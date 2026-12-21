//! The VM itself (macOS only): Virtualization.framework configuration, the
//! gvproxy network and vsock connections to the agent.
//!
//! The network is a virtio-net device attached to a connected unixgram
//! socket; gvproxy (gvisor-tap-vsock, `-listen-vfkit`) sits on the other end
//! and turns the guest's Ethernet frames into ordinary sockets of this user,
//! so the host's routing, DNS and VPNs are never touched.

use block2::RcBlock;
use dispatch2::{DispatchQueue, DispatchQueueAttr, DispatchRetained};
use objc2::AllocAnyThread;
use objc2::rc::Retained;
use objc2_foundation::{NSArray, NSError, NSFileHandle, NSString, NSURL};
use objc2_virtualization::*;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

/// Port the agent listens on inside the guest.
pub const AGENT_PORT: u32 = 1024;
/// gvproxy's default subnet expects the guest at 192.168.127.2 with this MAC.
const GUEST_MAC: &str = "5a:94:ef:e4:0c:ee";

pub struct Options {
    pub kernel: PathBuf,
    pub rootfs: PathBuf,
    pub dir: PathBuf,
    pub gvproxy: PathBuf,
    pub cpus: usize,
    pub memory_mib: u64,
    pub console: Option<PathBuf>,
}

/// `VZVirtualMachine` is only accessed on its dedicated serial `DispatchQueue`.
struct VmHandle(Retained<VZVirtualMachine>);
unsafe impl Send for VmHandle {}
unsafe impl Sync for VmHandle {}

pub struct Vm {
    vm: Option<Arc<VmHandle>>,
    queue: DispatchRetained<DispatchQueue>,
    gvproxy: Child,
}

fn ns_err(e: &NSError) -> String {
    e.localizedDescription().to_string()
}

/// Starts gvproxy and returns it with the datagram socket for the VM.
fn start_network(opts: &Options) -> io::Result<(Child, UnixDatagram)> {
    let gv_sock = opts.dir.join("gvproxy.sock");
    let vm_sock = opts.dir.join("net.sock");
    for p in [&gv_sock, &vm_sock] {
        let _ = std::fs::remove_file(p);
    }
    let log = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(opts.dir.join("gvproxy.log"))?;
    let mut child = Command::new(&opts.gvproxy)
        .arg("-listen-vfkit")
        .arg(format!("unixgram://{}", gv_sock.display()))
        .args(["-ssh-port", "-1"])
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log)
        .spawn()
        .map_err(|e| io::Error::new(e.kind(), msg!("can't launch gvproxy ({}): {e}", opts.gvproxy.display())))?;
    let setup = (|| -> io::Result<UnixDatagram> {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !gv_sock.exists() {
            if let Ok(Some(status)) = child.try_wait() {
                return Err(io::Error::other(msg!(
                    "gvproxy ended unexpectedly ({status}; see gvproxy.log)"
                )));
            }
            if Instant::now() > deadline {
                return Err(io::Error::other(msg!(
                    "gvproxy didn't create its socket (see gvproxy.log)"
                )));
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let sock = UnixDatagram::bind(&vm_sock)?;
        sock.connect(&gv_sock)?;
        for (opt, size) in [(libc::SO_SNDBUF, 1 << 20), (libc::SO_RCVBUF, 4 << 20)] {
            let size: libc::c_int = size;
            let fd = sock.as_raw_fd();
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    opt,
                    (&size as *const libc::c_int).cast(),
                    size_of_val(&size) as _,
                )
            };
            if rc != 0 {
                let e = io::Error::last_os_error();
                eprintln!(
                    "cefiro-terminal-vmm: {}",
                    msg!("warning: setsockopt({opt}, {size}): {e}")
                );
            }
        }
        // vfkit's greeting: lets gvproxy learn our address before the first frame.
        sock.send(b"VFKT")?;
        Ok(sock)
    })();
    match setup {
        Ok(sock) => Ok((child, sock)),
        Err(e) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(e)
        }
    }
}

fn file_url(p: &Path) -> Retained<NSURL> {
    NSURL::fileURLWithPath(&NSString::from_str(&p.to_string_lossy()))
}

fn configuration(opts: &Options, net: UnixDatagram) -> Result<Retained<VZVirtualMachineConfiguration>, String> {
    unsafe {
        let boot = VZLinuxBootLoader::initWithKernelURL(VZLinuxBootLoader::alloc(), &file_url(&opts.kernel));
        boot.setCommandLine(&NSString::from_str(
            "console=hvc0 root=/dev/vda rootfstype=erofs ro init=/sbin/cefiro-terminal-vm-agent panic=-1 quiet",
        ));
        let cfg = VZVirtualMachineConfiguration::new();
        let boot: &VZBootLoader = &boot;
        cfg.setBootLoader(Some(boot));
        cfg.setCPUCount(opts.cpus);
        cfg.setMemorySize(opts.memory_mib * 1024 * 1024);

        let disk = VZDiskImageStorageDeviceAttachment::initWithURL_readOnly_error(
            VZDiskImageStorageDeviceAttachment::alloc(),
            &file_url(&opts.rootfs),
            true,
        )
        .map_err(|e| format!("{}: {}", opts.rootfs.display(), ns_err(&e)))?;
        let disk: &VZStorageDeviceAttachment = &disk;
        let block =
            VZVirtioBlockDeviceConfiguration::initWithAttachment(VZVirtioBlockDeviceConfiguration::alloc(), disk);
        let block: &VZStorageDeviceConfiguration = &block;
        cfg.setStorageDevices(&NSArray::from_slice(&[block]));

        let console_out = match &opts.console {
            Some(path) => {
                // Appending, so that the daemon can shorten it (`cap_log`)
                // under the VM without leaving a hole.
                let f = std::fs::OpenOptions::new()
                    .append(true)
                    .create(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
                    .and_then(|f| f.set_len(0).map(|()| f))
                    .map_err(|e| format!("{}: {e}", path.display()))?;
                NSFileHandle::initWithFileDescriptor_closeOnDealloc(NSFileHandle::alloc(), f.into_raw_fd(), true)
            }
            None => NSFileHandle::fileHandleWithStandardOutput(),
        };
        let serial_att = VZFileHandleSerialPortAttachment::initWithFileHandleForReading_fileHandleForWriting(
            VZFileHandleSerialPortAttachment::alloc(),
            None,
            Some(&console_out),
        );
        let serial = VZVirtioConsoleDeviceSerialPortConfiguration::new();
        let serial_att: &VZSerialPortAttachment = &serial_att;
        serial.setAttachment(Some(serial_att));
        let serial: &VZSerialPortConfiguration = &serial;
        cfg.setSerialPorts(&NSArray::from_slice(&[serial]));

        let entropy = VZVirtioEntropyDeviceConfiguration::new();
        let entropy: &VZEntropyDeviceConfiguration = &entropy;
        cfg.setEntropyDevices(&NSArray::from_slice(&[entropy]));

        let vsock = VZVirtioSocketDeviceConfiguration::new();
        let vsock: &VZSocketDeviceConfiguration = &vsock;
        cfg.setSocketDevices(&NSArray::from_slice(&[vsock]));

        let balloon = VZVirtioTraditionalMemoryBalloonDeviceConfiguration::new();
        let balloon: &VZMemoryBalloonDeviceConfiguration = &balloon;
        cfg.setMemoryBalloonDevices(&NSArray::from_slice(&[balloon]));

        let handle =
            NSFileHandle::initWithFileDescriptor_closeOnDealloc(NSFileHandle::alloc(), net.into_raw_fd(), true);
        let att = VZFileHandleNetworkDeviceAttachment::initWithFileHandle(
            VZFileHandleNetworkDeviceAttachment::alloc(),
            &handle,
        );
        let nic = VZVirtioNetworkDeviceConfiguration::new();
        let mac =
            VZMACAddress::initWithString(VZMACAddress::alloc(), &NSString::from_str(GUEST_MAC)).expect("valid MAC");
        nic.setMACAddress(&mac);
        let att: &VZNetworkDeviceAttachment = &att;
        nic.setAttachment(Some(att));
        let nic: &VZNetworkDeviceConfiguration = &nic;
        cfg.setNetworkDevices(&NSArray::from_slice(&[nic]));

        cfg.validateWithError()
            .map_err(|e| msg!("invalid VM configuration: {}", ns_err(&e)))?;
        Ok(cfg)
    }
}

impl Vm {
    pub fn start(opts: &Options) -> Result<Vm, String> {
        if !unsafe { VZVirtualMachine::isSupported() } {
            return Err(msg!("this Mac doesn't support Virtualization.framework"));
        }
        let (gvproxy, net) = start_network(opts).map_err(|e| e.to_string())?;
        let mut gv = Some(gvproxy);
        let cleanup = |gv: &mut Option<Child>| {
            if let Some(mut c) = gv.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        };
        let cfg = match configuration(opts, net) {
            Ok(c) => c,
            Err(e) => {
                cleanup(&mut gv);
                return Err(e);
            }
        };
        let queue = DispatchQueue::new("cefiro-terminal.vm", DispatchQueueAttr::SERIAL);
        let vm = unsafe { VZVirtualMachine::initWithConfiguration_queue(VZVirtualMachine::alloc(), &cfg, &queue) };
        let vm = Arc::new(VmHandle(vm));
        let (tx, rx) = mpsc::channel::<Result<(), String>>();
        let tx = Mutex::new(Some(tx));
        let vm2 = vm.clone();
        queue.exec_async(move || {
            let block = RcBlock::new(move |err: *mut NSError| {
                let r = match unsafe { err.as_ref() } {
                    None => Ok(()),
                    Some(e) => Err(ns_err(e)),
                };
                if let Some(tx) = tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                    let _ = tx.send(r);
                }
            });
            unsafe { vm2.0.startWithCompletionHandler(&block) };
        });
        match rx.recv_timeout(Duration::from_secs(30)) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                cleanup(&mut gv);
                return Err(msg!("the VM doesn't start: {e}"));
            }
            Err(_) => {
                cleanup(&mut gv);
                return Err(msg!("the VM doesn't start (no answer)"));
            }
        }
        Ok(Vm {
            vm: Some(vm),
            queue,
            gvproxy: gv.take().unwrap(),
        })
    }

    /// A function that opens a new vsock connection to the agent.
    pub fn dialer(&self) -> crate::bridge::Dial {
        let vm = self.vm.as_ref().expect("vm alive").clone();
        let queue = self.queue.clone();
        Arc::new(move || {
            let (tx, rx) = mpsc::channel::<io::Result<UnixStream>>();
            let vm = vm.clone();
            queue.exec_async(move || {
                let tx = Mutex::new(Some(tx));
                let block = RcBlock::new(move |conn: *mut VZVirtioSocketConnection, err: *mut NSError| {
                    let r = match (unsafe { conn.as_ref() }, unsafe { err.as_ref() }) {
                        (Some(c), _) => {
                            // Duplicate with FD_CLOEXEC so vsock FDs never leak to child processes.
                            let fd = unsafe { libc::fcntl(c.fileDescriptor(), libc::F_DUPFD_CLOEXEC, 0) };
                            if fd < 0 {
                                Err(io::Error::last_os_error())
                            } else {
                                Ok(unsafe { UnixStream::from_raw_fd(fd) })
                            }
                        }
                        (None, Some(e)) => Err(io::Error::other(ns_err(e))),
                        (None, None) => Err(io::Error::other(msg!("vsock: no connection"))),
                    };
                    if let Some(tx) = tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        let _ = tx.send(r);
                    }
                });
                let devices = unsafe { vm.0.socketDevices() };
                let Some(dev) = devices.firstObject() else {
                    block.call((std::ptr::null_mut(), std::ptr::null_mut()));
                    return;
                };
                match dev.downcast::<VZVirtioSocketDevice>() {
                    Ok(dev) => unsafe { dev.connectToPort_completionHandler(AGENT_PORT, &block) },
                    Err(_) => block.call((std::ptr::null_mut(), std::ptr::null_mut())),
                }
            });
            rx.recv_timeout(Duration::from_secs(10))
                .map_err(|_| io::Error::other(msg!("vsock: no answer")))?
        })
    }

    pub fn state(&self) -> VZVirtualMachineState {
        let Some(vm) = self.vm.as_ref().cloned() else {
            return VZVirtualMachineState::Stopped;
        };
        let (tx, rx) = mpsc::channel();
        self.queue.exec_sync(move || {
            let _ = tx.send(unsafe { vm.0.state() });
        });
        rx.recv().unwrap_or(VZVirtualMachineState::Error)
    }

    pub fn is_running(&self) -> bool {
        matches!(
            self.state(),
            VZVirtualMachineState::Running | VZVirtualMachineState::Starting
        )
    }

    /// Whether the companion `gvproxy` network helper is still alive.
    pub fn gvproxy_alive(&mut self) -> bool {
        self.gvproxy.try_wait().ok().flatten().is_none()
    }

    /// Hard stop (the guest was asked to power off first, if possible).
    pub fn stop(&mut self) {
        if let Some(vm) = self.vm.as_ref().cloned() {
            let (tx, rx) = mpsc::channel::<()>();
            self.queue.exec_async(move || {
                // Check `canStop` on the VM queue right before stopping so we never
                // raise an Objective-C exception if the guest already halted.
                if !unsafe { vm.0.canStop() } {
                    let _ = tx.send(());
                    return;
                }
                let tx = Mutex::new(Some(tx));
                let block = RcBlock::new(move |_err: *mut NSError| {
                    if let Some(tx) = tx.lock().unwrap_or_else(|e| e.into_inner()).take() {
                        let _ = tx.send(());
                    }
                });
                unsafe { vm.0.stopWithCompletionHandler(&block) };
            });
            let _ = rx.recv_timeout(Duration::from_secs(10));
        }
        let _ = self.gvproxy.kill();
        let _ = self.gvproxy.wait();
    }
}

impl Drop for Vm {
    fn drop(&mut self) {
        let _ = self.gvproxy.kill();
        let _ = self.gvproxy.wait();
        if let Some(vm) = self.vm.take() {
            // Release the `VZVirtualMachine` on its serial queue.
            self.queue.exec_sync(move || drop(vm));
        }
    }
}
