//! `cefiro-terminal-vm-agent nsrun [--dir DIR] [--dns "IP…"] NETNS -- ARGV…`: runs a VPN client inside a gateway.
//!
//! Joins the gateway's network namespace and creates private mount and PID
//! namespaces, so the client gets its own `/etc` (an overlay), `/run`, `/tmp`,
//! and `/var/lib/cefiro-terminal` (only its own state dir when `--dir` is given), and
//! everything it starts dies with it. With `--dir` it is also left without
//! the capabilities and the writable `/proc/sys` that would let it reach the
//! rest of the VM: of the kernel's settings it can only change those of its
//! own network namespace (`/proc/sys/net`). With `--dns`, its `/etc/resolv.conf`
//! names those servers instead of the VM's uplink ones: a VPN inside another
//! gateway resolves its server through that gateway, never through the Mac
//! (an empty list leaves it without DNS).
//! The process forks: the child is PID 1 of the new PID namespace and execs
//! the client; the parent waits, forwarding signals and the exit code.
//!
//! `cefiro-terminal-vm-agent ovpn-up` / `ovpn-route-up` / `ovpn-down` are OpenVPN's hooks:
//! they write the DNS servers pushed by the server (`foreign_option_N=dhcp-option DNS …`)
//! to the gateway's private `/run/cefiro-terminal-dns` (leaving `/etc/resolv.conf` intact so
//! OpenVPN can re-resolve its server hostname on reconnect) and mark the tunnel up, once
//! it has its routes, or down via `/run/cefiro-terminal-vpn-up`.

use crate::util::{self, check, cstr, mount};
use std::path::Path;
use std::sync::atomic::{AtomicI32, Ordering};

pub const UP_MARKER: &str = "/run/cefiro-terminal-vpn-up";
pub const DNS_FILE: &str = "/run/cefiro-terminal-dns";

static CHILD: AtomicI32 = AtomicI32::new(0);

extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = CHILD.load(Ordering::Relaxed);
    if pid > 0 {
        unsafe { libc::kill(pid, sig) };
    }
}

pub fn run(args: &[String]) -> Result<(), String> {
    let mut gw_dir = None;
    let mut dns: Option<&str> = None;
    let mut rest = args;
    loop {
        match rest {
            [flag, dir, more @ ..] if flag == "--dir" => {
                gw_dir = Some(dir.as_str());
                rest = more;
            }
            [flag, servers, more @ ..] if flag == "--dns" => {
                dns = Some(servers.as_str());
                rest = more;
            }
            _ => break,
        }
    }
    let [netns, dashdash, argv @ ..] = rest else {
        return Err("usage: cefiro-terminal-vm-agent nsrun [--dir DIR] NETNS -- COMMAND…".into());
    };
    if dashdash != "--" || argv.is_empty() {
        return Err("usage: cefiro-terminal-vm-agent nsrun [--dir DIR] NETNS -- COMMAND…".into());
    }
    util::enter_netns(&util::open_netns(netns)?)?;
    check(
        unsafe { libc::unshare(libc::CLONE_NEWNS | libc::CLONE_NEWPID | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS) },
        "unshare",
    )?;
    // Mounts made from now on must not propagate back to the VM.
    mount("none", "/", "", libc::MS_REC | libc::MS_PRIVATE, None)?;
    private_etc()?;
    if let Some(servers) = dns {
        std::fs::write("/etc/resolv.conf", inherited_resolv_conf(servers))
            .map_err(|e| format!("/etc/resolv.conf: {e}"))?;
    }
    // Pid files, control sockets (pppd, charon) and cefiro-terminal-dns/marker live here.
    mount(
        "tmpfs",
        "/run",
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755,size=8m"),
    )?;
    if let Some(dir) = gw_dir {
        isolate_rootfs(dir)?;
    }

    let pid = unsafe { libc::fork() };
    if pid < 0 {
        return Err(format!("fork: {}", std::io::Error::last_os_error()));
    }
    if pid == 0 {
        // PID 1 of the gateway: its own /proc, without the kernel's settings
        // to write, drop dangerous capabilities, then the client.
        let r = (|| -> Result<(), String> {
            check(unsafe { libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) }, "prctl")?;
            mount("proc", "/proc", "proc", PROC_FLAGS, None)?;
            if gw_dir.is_some() {
                read_only_proc()?;
                drop_capabilities()?;
            }
            let c_args: Vec<_> = argv.iter().map(|a| cstr(a)).collect();
            let mut ptrs: Vec<*const libc::c_char> = c_args.iter().map(|a| a.as_ptr()).collect();
            ptrs.push(std::ptr::null());
            unsafe { libc::execvp(ptrs[0], ptrs.as_ptr()) };
            Err(format!("{}: {}", argv[0], std::io::Error::last_os_error()))
        })();
        eprintln!("cefiro-terminal-vm-agent nsrun: {}", r.unwrap_err());
        unsafe { libc::_exit(127) };
    }
    CHILD.store(pid, Ordering::Relaxed);
    unsafe {
        // SIGUSR1/SIGUSR2/SIGHUP: OpenVPN, openconnect and IPsec restart on them (`gateway::kick`)
        for sig in [libc::SIGTERM, libc::SIGINT, libc::SIGUSR1, libc::SIGUSR2, libc::SIGHUP] {
            libc::signal(sig, forward_signal as *const () as libc::sighandler_t);
        }
    }
    let mut status = 0;
    loop {
        let r = unsafe { libc::waitpid(pid, &mut status, 0) };
        if r == pid {
            break;
        }
        if r < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR) {
            return Err(format!("waitpid: {}", std::io::Error::last_os_error()));
        }
    }
    let code = if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        128 + libc::WTERMSIG(status)
    };
    std::process::exit(code);
}

/// The `/etc/resolv.conf` of a client whose DNS comes from the gateway it
/// goes through: `servers` separated by spaces (only addresses are kept).
fn inherited_resolv_conf(servers: &str) -> String {
    let mut out = String::from("# The DNS servers of the gateway this one goes through.\n");
    for ip in servers
        .split_whitespace()
        .filter(|s| s.parse::<std::net::IpAddr>().is_ok())
    {
        out.push_str(&format!("nameserver {ip}\n"));
    }
    out
}

/// Mounts a writable overlay over `/etc`, preserving `/etc/resolv.conf` so
/// VPN clients can resolve their VPN server hostnames via the VM's uplink DNS.
fn private_etc() -> Result<(), String> {
    mount(
        "tmpfs",
        "/mnt",
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755,size=16m"),
    )?;
    for d in ["/mnt/etc", "/mnt/work"] {
        std::fs::create_dir(d).map_err(|e| format!("{d}: {e}"))?;
    }
    mount(
        "overlay",
        "/etc",
        "overlay",
        0,
        Some("lowerdir=/etc,upperdir=/mnt/etc,workdir=/mnt/work"),
    )?;
    let _ = std::fs::remove_file("/etc/cefiro-terminal-vpn-up");
    Ok(())
}

/// Pivots the gateway into a minimal private rootfs before `fork()` so the
/// parent `nsrun` PID keeps `/proc/{pid}/root/{run,etc}` visible to the root
/// agent while hiding the host root, `/sys`, `/dev/vda`, `/dev/vsock`, and
/// every other gateway's state directory.
fn isolate_rootfs(gw_dir: &str) -> Result<(), String> {
    let newroot = "/mnt/newroot";
    std::fs::create_dir_all(newroot).map_err(|e| format!("{newroot}: {e}"))?;
    mount("tmpfs", newroot, "tmpfs", libc::MS_NOSUID, Some("mode=0755,size=4m"))?;
    for sub in ["bin", "sbin", "lib", "lib64", "usr"] {
        let src = format!("/{sub}");
        let Ok(meta) = std::fs::symlink_metadata(&src) else {
            continue;
        };
        let dst = format!("{newroot}/{sub}");
        if meta.file_type().is_symlink() {
            // Preserve Ubuntu usr-merge symlinks (`/bin -> usr/bin`, etc.).
            let target = std::fs::read_link(&src).map_err(|e| format!("readlink {src}: {e}"))?;
            std::os::unix::fs::symlink(&target, &dst).map_err(|e| format!("symlink {dst}: {e}"))?;
        } else if meta.is_dir() {
            std::fs::create_dir_all(&dst).map_err(|e| format!("{dst}: {e}"))?;
            mount(&src, &dst, "", libc::MS_BIND | libc::MS_REC, None)?;
            let _ = mount(
                "",
                &dst,
                "",
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_REC,
                None,
            );
        }
    }
    let root_home = format!("{newroot}/root");
    std::fs::create_dir_all(&root_home).map_err(|e| format!("{root_home}: {e}"))?;
    std::fs::set_permissions(&root_home, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .map_err(|e| format!("{root_home}: {e}"))?;
    // Bind the gateway's private `/etc` overlay and `/run` tmpfs.
    for sub in ["etc", "run"] {
        let dst = format!("{newroot}/{sub}");
        std::fs::create_dir_all(&dst).map_err(|e| format!("{dst}: {e}"))?;
        mount(&format!("/{sub}"), &dst, "", libc::MS_BIND | libc::MS_REC, None)?;
    }
    let _ = std::fs::create_dir_all(format!("{newroot}/run/lock"));
    // Empty `/proc` (child mounts its PID-ns proc after fork) and empty `/sys`.
    for sub in ["proc", "sys"] {
        let dst = format!("{newroot}/{sub}");
        std::fs::create_dir_all(&dst).map_err(|e| format!("{dst}: {e}"))?;
    }
    // Private `/tmp` and `/var` containing ONLY this gateway's state directory.
    let tmp_dst = format!("{newroot}/tmp");
    std::fs::create_dir_all(&tmp_dst).map_err(|e| format!("{tmp_dst}: {e}"))?;
    mount(
        "tmpfs",
        &tmp_dst,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=1777,size=16m"),
    )?;
    let var_dst = format!("{newroot}/var");
    std::fs::create_dir_all(&var_dst).map_err(|e| format!("{var_dst}: {e}"))?;
    mount(
        "tmpfs",
        &var_dst,
        "tmpfs",
        libc::MS_NOSUID | libc::MS_NODEV,
        Some("mode=0755,size=16m"),
    )?;
    let _ = std::os::unix::fs::symlink("/run", format!("{var_dst}/run"));
    let _ = std::os::unix::fs::symlink("/run/lock", format!("{var_dst}/lock"));
    let _ = std::fs::create_dir_all(format!("{var_dst}/log"));
    let vtmp = format!("{var_dst}/tmp");
    std::fs::create_dir_all(&vtmp).map_err(|e| format!("{vtmp}: {e}"))?;
    std::fs::set_permissions(&vtmp, std::os::unix::fs::PermissionsExt::from_mode(0o1777))
        .map_err(|e| format!("{vtmp}: {e}"))?;
    let state_root = format!("{var_dst}/lib/cefiro-terminal");
    std::fs::create_dir_all(&state_root).map_err(|e| format!("{state_root}: {e}"))?;
    std::fs::set_permissions(&state_root, std::os::unix::fs::PermissionsExt::from_mode(0o700))
        .map_err(|e| format!("{state_root}: {e}"))?;
    if Path::new(gw_dir).exists() {
        let gw_dst = format!("{newroot}{gw_dir}");
        std::fs::create_dir_all(&gw_dst).map_err(|e| format!("{gw_dst}: {e}"))?;
        std::fs::set_permissions(&gw_dst, std::os::unix::fs::PermissionsExt::from_mode(0o700))
            .map_err(|e| format!("{gw_dst}: {e}"))?;
        mount(gw_dir, &gw_dst, "", libc::MS_BIND, None)?;
    }
    // Minimal private `/dev` without `/dev/vda` or `/dev/vsock`.
    let dev_dst = format!("{newroot}/dev");
    std::fs::create_dir_all(&dev_dst).map_err(|e| format!("{dev_dst}: {e}"))?;
    mount("tmpfs", &dev_dst, "tmpfs", libc::MS_NOSUID, Some("mode=0755,size=1m"))?;
    let pts_dst = format!("{dev_dst}/pts");
    std::fs::create_dir_all(&pts_dst).map_err(|e| format!("{pts_dst}: {e}"))?;
    let _ = mount(
        "devpts",
        &pts_dst,
        "devpts",
        libc::MS_NOSUID | libc::MS_NOEXEC,
        Some("gid=5,mode=620,ptmxmode=0666"),
    );
    let _ = std::fs::create_dir_all(format!("{dev_dst}/net"));
    for dev in [
        "/dev/null",
        "/dev/zero",
        "/dev/random",
        "/dev/urandom",
        "/dev/net/tun",
        "/dev/ppp",
        "/dev/ptmx",
    ] {
        if Path::new(dev).exists() {
            let dst = format!("{newroot}{dev}");
            std::fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&dst)
                .map_err(|e| format!("{dst}: {e}"))?;
            mount(dev, &dst, "", libc::MS_BIND, None)?;
        }
    }
    let _ = std::os::unix::fs::symlink("/proc/self/fd", format!("{dev_dst}/fd"));
    let _ = std::os::unix::fs::symlink("/proc/self/fd/0", format!("{dev_dst}/stdin"));
    let _ = std::os::unix::fs::symlink("/proc/self/fd/1", format!("{dev_dst}/stdout"));
    let _ = std::os::unix::fs::symlink("/proc/self/fd/2", format!("{dev_dst}/stderr"));

    // Pivot into the new root and detach the old root filesystem completely.
    let oldroot = format!("{newroot}/oldroot");
    std::fs::create_dir_all(&oldroot).map_err(|e| format!("{oldroot}: {e}"))?;
    check(unsafe { libc::chdir(cstr(newroot).as_ptr()) }, "chdir newroot")?;
    let dot = cstr(".");
    let old = cstr("oldroot");
    check(
        unsafe { libc::syscall(libc::SYS_pivot_root, dot.as_ptr(), old.as_ptr()) as libc::c_int },
        "pivot_root",
    )?;
    check(unsafe { libc::chdir(cstr("/").as_ptr()) }, "chdir /")?;
    check(
        unsafe { libc::umount2(cstr("/oldroot").as_ptr(), libc::MNT_DETACH) },
        "umount2 /oldroot",
    )?;
    let _ = std::fs::remove_dir("/oldroot");
    Ok(())
}

const PROC_FLAGS: libc::c_ulong = libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC;

/// What the client may not write in its `/proc`, although it is root: the
/// settings of the whole VM (`/proc/sys`; `kernel/core_pattern` alone names
/// a program the kernel runs outside every namespace) and the SysRq trigger.
const PROC_READ_ONLY: [&str; 2] = ["/proc/sys", "/proc/sysrq-trigger"];
/// What stays writable under them: the settings of the gateway's own network
/// namespace, which charon and pppd may set and `CAP_NET_ADMIN` gives anyway.
const PROC_WRITABLE: &str = "/proc/sys/net";

/// Makes [`PROC_READ_ONLY`] read-only in the client's `/proc`, each with a
/// mount of its own, and leaves [`PROC_WRITABLE`] as it is with another one
/// on top. For good once [`drop_capabilities`] has taken `CAP_SYS_ADMIN`:
/// the client can't mount `/proc` again or change these mounts.
fn read_only_proc() -> Result<(), String> {
    let bind = |path: &str| mount(path, path, "", libc::MS_BIND, None);
    for path in PROC_READ_ONLY {
        if !Path::new(path).exists() {
            continue; // not in this kernel
        }
        bind(path)?;
        if path == "/proc/sys" && Path::new(PROC_WRITABLE).exists() {
            bind(PROC_WRITABLE)?;
        }
        mount(
            "",
            path,
            "",
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | PROC_FLAGS,
            None,
        )?;
    }
    Ok(())
}

/// Drops all capabilities except `CAP_DAC_OVERRIDE`, `CAP_NET_BIND_SERVICE`,
/// `CAP_NET_ADMIN`, and `CAP_NET_RAW` from bounding/permitted/effective sets,
/// clears ambient capabilities, and sets `PR_SET_NO_NEW_PRIVS`.
fn drop_capabilities() -> Result<(), String> {
    const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
    const KEEP_CAPS: [u32; 4] = [
        1,  // CAP_DAC_OVERRIDE
        10, // CAP_NET_BIND_SERVICE
        12, // CAP_NET_ADMIN
        13, // CAP_NET_RAW
    ];
    #[repr(C)]
    struct CapUserHeader {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct CapUserData {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    let last_cap: u32 = std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(63)
        .min(63);
    for cap in 0..=last_cap {
        if KEEP_CAPS.contains(&cap) {
            continue;
        }
        let r = unsafe { libc::prctl(libc::PR_CAPBSET_DROP, cap as libc::c_ulong, 0, 0, 0) };
        if r < 0 && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL) {
            return Err(format!("PR_CAPBSET_DROP({cap}): {}", std::io::Error::last_os_error()));
        }
    }
    let _ = unsafe { libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0) };
    let mut keep_mask: u32 = 0;
    for cap in KEEP_CAPS {
        keep_mask |= 1u32 << cap;
    }
    let hdr = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let data = [
        CapUserData {
            effective: keep_mask,
            permitted: keep_mask,
            inheritable: 0,
        },
        CapUserData {
            effective: 0,
            permitted: 0,
            inheritable: 0,
        },
    ];
    check(
        unsafe { libc::syscall(libc::SYS_capset, &hdr, data.as_ptr()) as libc::c_int },
        "capset",
    )?;
    check(
        unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) },
        "PR_SET_NO_NEW_PRIVS",
    )?;
    Ok(())
}

/// The `dhcp-option DNS`/`DNS6` and `DOMAIN`/`DOMAIN-SEARCH` values of
/// OpenVPN's `foreign_option_N` variables.
fn pushed_dns_and_domains(vars: impl Iterator<Item = (String, String)>) -> (Vec<String>, Vec<String>) {
    let mut opts: Vec<(u32, String)> = vars
        .filter_map(|(k, v)| Some((k.strip_prefix("foreign_option_")?.parse().ok()?, v)))
        .collect();
    opts.sort();
    let mut servers = Vec::new();
    let mut domains = Vec::new();
    for (_, v) in opts {
        let mut w = v.split_whitespace();
        if w.next() != Some("dhcp-option") {
            continue;
        }
        match w.next() {
            Some("DNS" | "DNS6") => {
                if let Some(ip) = w.next()
                    && ip.parse::<std::net::IpAddr>().is_ok()
                {
                    servers.push(ip.to_string());
                }
            }
            Some("DOMAIN" | "DOMAIN-SEARCH") => {
                for dom in w {
                    let dom = dom.trim_matches('.');
                    if !dom.is_empty()
                        && dom
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
                        && !domains.iter().any(|d: &String| d.eq_ignore_ascii_case(dom))
                    {
                        domains.push(dom.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    (servers, domains)
}

pub fn ovpn_up() -> Result<(), String> {
    let (servers, domains) = pushed_dns_and_domains(std::env::vars());
    let mut body = String::new();
    if !domains.is_empty() {
        body.push_str(&format!("search {}\n", domains.join(" ")));
    }
    for s in &servers {
        body.push_str(&format!("nameserver {s}\n"));
    }
    std::fs::write(DNS_FILE, body).map_err(|e| format!("{DNS_FILE}: {e}"))?;
    let dns = if servers.is_empty() {
        msg!("none")
    } else {
        servers.join(", ")
    };
    println!("cefiro-terminal-vm-agent: {}", msg!("tunnel up, DNS: {dns}"));
    if up_has_routes(std::env::var("script_context").ok().as_deref()) {
        ovpn_route_up()?;
    }
    Ok(())
}

/// Whether the tunnel already has its routes when OpenVPN runs `--up`: only
/// in a restart that keeps the interface (`persist-tun`), where the routes
/// stay and `--route-up` doesn't run again.
fn up_has_routes(script_context: Option<&str>) -> bool {
    script_context == Some("restart")
}

/// Before this the first connection would end in the kill switch.
pub fn ovpn_route_up() -> Result<(), String> {
    std::fs::write(UP_MARKER, "").map_err(|e| format!("{UP_MARKER}: {e}"))
}

pub fn ovpn_down() -> Result<(), String> {
    let _ = std::fs::remove_file(UP_MARKER);
    let _ = std::fs::remove_file(DNS_FILE);
    println!("cefiro-terminal-vm-agent: {}", msg!("OpenVPN tunnel closed"));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_dns() {
        assert_eq!(
            inherited_resolv_conf("10.0.0.53 bogus;rm 10.0.0.54"),
            "# The DNS servers of the gateway this one goes through.\nnameserver 10.0.0.53\nnameserver 10.0.0.54\n"
        );
        assert!(!inherited_resolv_conf("").contains("nameserver"));
    }

    #[test]
    fn up_waits_for_the_routes() {
        assert!(!up_has_routes(Some("init")), "--route-up comes after the routes");
        assert!(!up_has_routes(None));
        assert!(up_has_routes(Some("restart")), "persist-tun: --route-up doesn't run");
    }

    #[test]
    fn reads_pushed_dns() {
        let vars = [
            ("foreign_option_2", "dhcp-option DNS 10.0.0.2"),
            ("foreign_option_1", "dhcp-option DNS 10.0.0.1"),
            ("foreign_option_3", "dhcp-option DOMAIN corp"),
            ("foreign_option_4", "dhcp-option DOMAIN-SEARCH sub.corp"),
            ("foreign_option_10", "dhcp-option DNS6 fd00::53"),
            ("PATH", "/bin"),
        ]
        .map(|(k, v)| (k.to_string(), v.to_string()));
        let (dns, domains) = pushed_dns_and_domains(vars.into_iter());
        assert_eq!(dns, ["10.0.0.1", "10.0.0.2", "fd00::53"]);
        assert_eq!(domains, ["corp", "sub.corp"]);
    }
}
