//! Host side of the agent's control protocol, independent of how the VM is
//! reached: a [`Dial`] opens a fresh byte stream to the agent (a vsock
//! connection with Virtualization.framework, anything in tests).
//!
//! - [`request`]: one request, one JSON reply.
//! - [`serve_control`]: a Unix socket whose connections are piped to the agent,
//!   so other processes (Cefiro Terminal, `cefiro-terminal-vmm ctl`) can talk to it.
//! - [`serve_socks`]: a local SOCKS5 server whose connections leave through a
//!   gateway; this is how Cefiro Terminal's existing SOCKS5 gateways reach the VM.

use serde_json::Value;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::os::unix::net::{UnixListener, UnixStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub type Dial = Arc<dyn Fn() -> io::Result<UnixStream> + Send + Sync>;

const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_LINE_BYTES: usize = 1 << 20;
/// How much of a line that is too long is read to get to its end.
const MAX_SKIP_BYTES: usize = 64 << 20;
const MAX_BRIDGE_CONNS: usize = 256;

static ACTIVE_BRIDGE_CONNS: AtomicUsize = AtomicUsize::new(0);

struct BridgeGuard;
impl BridgeGuard {
    fn acquire() -> Option<Self> {
        let prev = ACTIVE_BRIDGE_CONNS.fetch_add(1, Ordering::Relaxed);
        if prev >= MAX_BRIDGE_CONNS {
            ACTIVE_BRIDGE_CONNS.fetch_sub(1, Ordering::Relaxed);
            None
        } else {
            Some(Self)
        }
    }
}
impl Drop for BridgeGuard {
    fn drop(&mut self) {
        ACTIVE_BRIDGE_CONNS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Whether the peer of a Unix socket runs as this user.
#[cfg(target_os = "macos")]
pub fn same_user(s: &UnixStream) -> bool {
    let (mut uid, mut gid) = (0, 0);
    let fd = std::os::fd::AsRawFd::as_raw_fd(s);
    unsafe { libc::getpeereid(fd, &mut uid, &mut gid) == 0 && uid == libc::getuid() }
}

#[cfg(not(target_os = "macos"))]
pub fn same_user(s: &UnixStream) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: 0,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let fd = std::os::fd::AsRawFd::as_raw_fd(s);
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    r == 0 && cred.uid == unsafe { libc::getuid() }
}

#[cfg(target_os = "macos")]
fn peer_executable_path(s: &UnixStream) -> Option<std::path::PathBuf> {
    use std::ffi::CStr;
    let fd = std::os::fd::AsRawFd::as_raw_fd(s);
    let mut pid: libc::pid_t = 0;
    let mut len = std::mem::size_of::<libc::pid_t>() as libc::socklen_t;
    let r = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut libc::pid_t).cast(),
            &mut len,
        )
    };
    if r != 0 || pid <= 0 {
        return None;
    }
    let mut buf = vec![0u8; libc::PROC_PIDPATHINFO_MAXSIZE as usize];
    let n = unsafe { libc::proc_pidpath(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    if n <= 0 {
        return None;
    }
    let cstr = CStr::from_bytes_until_nul(&buf[..=n as usize]).ok()?;
    let path = std::path::PathBuf::from(cstr.to_str().ok()?);
    std::fs::canonicalize(&path).ok().or(Some(path))
}

/// Whether the peer of a Unix control socket may talk to the daemon (what this
/// does and doesn't protect from: [`crate::identity`]):
/// same UID everywhere, and on macOS also Cefiro Terminal's own code, by its
/// signature: the daemon's designated requirement (the
/// same team and identifier for a signed app, the same binary for an ad hoc
/// one), or, for a dev-resigned daemon copy, a peer matching the stamped
/// SHA-256. Only if the signatures cannot be read at all does it fall back to
/// comparing executable paths.
pub fn authorized_peer(s: &UnixStream) -> bool {
    if !same_user(s) {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        if let Some(verdict) = crate::identity::check(s) {
            return verdict;
        }
        let (Ok(me), Some(peer)) = (
            std::env::current_exe().and_then(std::fs::canonicalize),
            peer_executable_path(s),
        ) else {
            return false;
        };
        if peer == me {
            return true;
        }
        if std::env::var_os("CEFIRO_TERMINAL_VM_RESIGNED").is_some()
            && let Some(name) = me.file_name().and_then(|n| n.to_str())
            && let Some(dir) = me.parent()
        {
            let stamp = dir.join(format!("{name}.sha256"));
            if let (Ok(expected), Ok(actual)) = (std::fs::read_to_string(stamp), crate::image::sha256_file(&peer))
                && actual.eq_ignore_ascii_case(expected.trim())
            {
                return true;
            }
        }
        false
    }
    #[cfg(not(target_os = "macos"))]
    {
        true
    }
}

/// Whether `e` is [`read_line_unbuffered`] giving up on a line over its limit.
pub fn too_long(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::FileTooLarge
}

/// Reads and drops the rest of a line that was over the limit, up to
/// [`MAX_SKIP_BYTES`]: whoever sent it is still writing it, and only reads an
/// answer once it is done.
pub fn skip_line(s: &mut impl Read) {
    let mut buf = [0u8; 8192];
    let mut left = MAX_SKIP_BYTES;
    while left > 0 {
        match s.read(&mut buf) {
            Ok(0) => return,
            Ok(n) if buf[..n].contains(&b'\n') => return,
            Ok(n) => left = left.saturating_sub(n),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return,
        }
    }
}

/// Reads one line without buffering past it (the rest of the stream may be
/// a raw pipe). A line over 1 MiB is an error ([`too_long`]).
pub fn read_line_unbuffered(s: &mut impl Read) -> io::Result<String> {
    let mut line = Vec::new();
    let mut b = [0u8; 1];
    loop {
        match s.read(&mut b) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    msg!("the agent closed the connection"),
                ));
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
        if b[0] == b'\n' {
            return String::from_utf8(line).map_err(|_| io::Error::other(msg!("answer isn't UTF-8")));
        }
        line.push(b[0]);
        if line.len() > MAX_LINE_BYTES {
            return Err(io::Error::new(io::ErrorKind::FileTooLarge, msg!("answer too long")));
        }
    }
}

/// Sends `req` on a new connection with an explicit timeout and returns the
/// agent's reply; an `{"ok":false}` reply becomes an error.
pub fn request_timeout(dial: &Dial, req: &Value, timeout: Duration) -> io::Result<Value> {
    let mut s = dial()?;
    let _ = s.set_read_timeout(Some(timeout));
    let _ = s.set_write_timeout(Some(timeout));
    writeln!(s, "{req}")?;
    let reply: Value = serde_json::from_str(&read_line_unbuffered(&mut s)?).map_err(io::Error::other)?;
    if reply["ok"] == true {
        Ok(reply)
    } else {
        Err(io::Error::other(
            reply["error"]
                .as_str()
                .map_or_else(|| msg!("unknown error"), str::to_string),
        ))
    }
}

/// Sends `req` on a new connection and returns the agent's reply; an
/// `{"ok":false}` reply becomes an error.
pub fn request(dial: &Dial, req: &Value) -> io::Result<Value> {
    request_timeout(dial, req, DEFAULT_REQUEST_TIMEOUT)
}

/// Copies both directions until both sides finish.
pub fn pipe(a: UnixStream, b: impl Into<Duplex>) {
    let b = b.into();
    let (Ok(mut a2), Ok(mut b2)) = (a.try_clone(), b.try_clone()) else {
        return;
    };
    let (mut a, mut b) = (a, b);
    let t = std::thread::spawn(move || {
        if io::copy(&mut a2, &mut b2).is_err() {
            b2.shutdown_both();
        } else {
            b2.shutdown_write();
        }
    });
    if io::copy(&mut b, &mut a).is_err() {
        let _ = a.shutdown(Shutdown::Both);
    } else {
        let _ = a.shutdown(Shutdown::Write);
    }
    let _ = t.join();
}

/// The client side of a pipe: a Unix or a TCP stream.
pub enum Duplex {
    Unix(UnixStream),
    Tcp(TcpStream),
}

impl From<UnixStream> for Duplex {
    fn from(s: UnixStream) -> Self {
        Duplex::Unix(s)
    }
}

impl From<TcpStream> for Duplex {
    fn from(s: TcpStream) -> Self {
        Duplex::Tcp(s)
    }
}

impl Duplex {
    fn try_clone(&self) -> io::Result<Duplex> {
        Ok(match self {
            Duplex::Unix(s) => Duplex::Unix(s.try_clone()?),
            Duplex::Tcp(s) => Duplex::Tcp(s.try_clone()?),
        })
    }
    fn shutdown_write(&self) {
        let _ = match self {
            Duplex::Unix(s) => s.shutdown(Shutdown::Write),
            Duplex::Tcp(s) => s.shutdown(Shutdown::Write),
        };
    }
    fn shutdown_both(&self) {
        let _ = match self {
            Duplex::Unix(s) => s.shutdown(Shutdown::Both),
            Duplex::Tcp(s) => s.shutdown(Shutdown::Both),
        };
    }
}

impl Read for Duplex {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Duplex::Unix(s) => s.read(buf),
            Duplex::Tcp(s) => s.read(buf),
        }
    }
}

impl Write for Duplex {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Duplex::Unix(s) => s.write(buf),
            Duplex::Tcp(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Pipes every connection of `listener` (from the same user) to a new agent connection.
pub fn serve_control(listener: UnixListener, dial: Dial) {
    for conn in listener.incoming() {
        let client = match conn {
            Ok(c) => c,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        if !same_user(&client) {
            continue;
        }
        let Some(guard) = BridgeGuard::acquire() else {
            continue;
        };
        let dial = dial.clone();
        if std::thread::Builder::new()
            .spawn(move || {
                let _guard = guard;
                match dial() {
                    Ok(agent) => pipe(agent, client),
                    Err(e) => eprintln!("cefiro-terminal-vmm: can't connect to the agent: {e}"),
                }
            })
            .is_err()
        {
            eprintln!("cefiro-terminal-vmm: couldn't create a control thread");
        }
    }
}

/// SOCKS5 (no authentication, CONNECT only) through gateway `gw`.
pub fn serve_socks(listener: TcpListener, gw: String, dial: Dial) {
    for conn in listener.incoming() {
        let client = match conn {
            Ok(c) => c,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        let Some(guard) = BridgeGuard::acquire() else {
            continue;
        };
        let (dial, gw) = (dial.clone(), gw.clone());
        let _ = std::thread::Builder::new().spawn(move || {
            let _guard = guard;
            if let Err(e) = socks_client(client, &gw, &dial) {
                eprintln!("cefiro-terminal-vmm: SOCKS [{gw}]: {e}");
            }
        });
    }
}

/// Reads a SOCKS5 greeting and CONNECT request; returns (host, port).
pub fn socks_handshake(s: &mut (impl Read + Write)) -> io::Result<(String, u16)> {
    let mut head = [0u8; 2];
    s.read_exact(&mut head)?;
    if head[0] != 5 {
        return Err(io::Error::other("not SOCKS5"));
    }
    let mut methods = vec![0u8; head[1] as usize];
    s.read_exact(&mut methods)?;
    if !methods.contains(&0) {
        s.write_all(&[5, 0xFF])?;
        return Err(io::Error::other("the client requires authentication"));
    }
    s.write_all(&[5, 0])?;
    let mut req = [0u8; 4];
    s.read_exact(&mut req)?;
    if req[0] != 5 {
        return Err(io::Error::other("invalid SOCKS5 version"));
    }
    if req[1] != 1 {
        s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0])?;
        return Err(io::Error::other("only CONNECT is supported"));
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            s.read_exact(&mut a)?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut len = [0u8; 1];
            s.read_exact(&mut len)?;
            if len[0] == 0 {
                return Err(io::Error::other("empty destination name"));
            }
            let mut name = vec![0u8; len[0] as usize];
            s.read_exact(&mut name)?;
            String::from_utf8(name).map_err(|_| io::Error::other("invalid name"))?
        }
        4 => {
            let mut a = [0u8; 16];
            s.read_exact(&mut a)?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            let _ = s.write_all(&[5, 8, 0, 1, 0, 0, 0, 0, 0, 0]);
            return Err(io::Error::other("unknown address type"));
        }
    };
    let mut port = [0u8; 2];
    s.read_exact(&mut port)?;
    let port = u16::from_be_bytes(port);
    if port == 0 {
        return Err(io::Error::other("invalid port 0"));
    }
    Ok((host, port))
}

fn socks_client(mut client: TcpStream, gw: &str, dial: &Dial) -> io::Result<()> {
    let _ = client.set_read_timeout(Some(DEFAULT_REQUEST_TIMEOUT));
    let _ = client.set_write_timeout(Some(DEFAULT_REQUEST_TIMEOUT));
    let (host, port) = socks_handshake(&mut client)?;
    let mut agent = dial()?;
    let _ = agent.set_read_timeout(Some(DEFAULT_REQUEST_TIMEOUT));
    let _ = agent.set_write_timeout(Some(DEFAULT_REQUEST_TIMEOUT));
    let req = serde_json::json!({ "op": "connect", "gw": gw, "host": host, "port": port });
    writeln!(agent, "{req}")?;
    let reply: Value = serde_json::from_str(&read_line_unbuffered(&mut agent)?).map_err(io::Error::other)?;
    if reply["ok"] != true {
        let _ = client.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]); // host unreachable
        let err = reply["error"].as_str().unwrap_or("unknown error");
        return Err(io::Error::other(format!("{host}:{port}: {err}")));
    }
    client.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0])?;
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = agent.set_read_timeout(None);
    let _ = agent.set_write_timeout(None);
    let _ = client.set_nodelay(true);
    pipe(agent, client);
    Ok(())
}

/// Sends one request line to a control socket and prints the reply.
pub fn ctl(path: &str, line: &str) -> io::Result<String> {
    let mut s = UnixStream::connect(path).map_err(|e| io::Error::new(e.kind(), format!("{path}: {e}")))?;
    let _ = s.set_read_timeout(Some(DEFAULT_REQUEST_TIMEOUT));
    let _ = s.set_write_timeout(Some(DEFAULT_REQUEST_TIMEOUT));
    writeln!(s, "{}", line.trim())?;
    let mut reply = String::new();
    let n = BufReader::new(s)
        .take((MAX_LINE_BYTES + 1) as u64)
        .read_line(&mut reply)?;
    if n > MAX_LINE_BYTES {
        return Err(io::Error::other("answer too long"));
    }
    Ok(reply)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A fake agent: answers `connect` with ok and then echoes, anything
    /// else with an error.
    fn fake_agent() -> Dial {
        Arc::new(|| {
            let (ours, theirs) = UnixStream::pair()?;
            std::thread::spawn(move || {
                let mut s = theirs;
                let line = read_line_unbuffered(&mut s).unwrap();
                let v: Value = serde_json::from_str(&line).unwrap();
                if v["op"] == "connect" && v["gw"] == "wg" {
                    writeln!(s, r#"{{"ok":true}}"#).unwrap();
                    let mut w = s.try_clone().unwrap();
                    let _ = io::copy(&mut s, &mut w);
                } else {
                    let error = format!("gateway {} doesn't exist", v["gw"].as_str().unwrap_or(""));
                    writeln!(s, "{}", serde_json::json!({ "ok": false, "error": error })).unwrap();
                }
            });
            Ok(ours)
        })
    }

    fn socks_server(gw: &str) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let gw = gw.to_string();
        std::thread::spawn(move || serve_socks(l, gw, fake_agent()));
        port
    }

    fn socks_connect(port: u16, host: &str) -> (TcpStream, u8) {
        let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
        s.write_all(&[5, 1, 0]).unwrap();
        let mut r = [0u8; 2];
        s.read_exact(&mut r).unwrap();
        assert_eq!(r, [5, 0]);
        let mut req = vec![5, 1, 0, 3, host.len() as u8];
        req.extend_from_slice(host.as_bytes());
        req.extend_from_slice(&22u16.to_be_bytes());
        s.write_all(&req).unwrap();
        let mut rep = [0u8; 10];
        s.read_exact(&mut rep).unwrap();
        (s, rep[1])
    }

    #[test]
    fn socks_through_agent() {
        let port = socks_server("wg");
        let (mut s, code) = socks_connect(port, "srv.corp");
        assert_eq!(code, 0);
        s.write_all(b"hola").unwrap();
        let mut buf = [0u8; 4];
        s.read_exact(&mut buf).unwrap();
        assert_eq!(&buf, b"hola");
    }

    #[test]
    fn socks_failure_is_reported() {
        let port = socks_server("nada");
        let (_s, code) = socks_connect(port, "srv.corp");
        assert_eq!(code, 4);
    }

    #[test]
    fn request_errors() {
        let dial = fake_agent();
        let e = request(&dial, &serde_json::json!({"op":"connect","gw":"x"})).unwrap_err();
        assert!(e.to_string().contains("doesn't exist"));
    }

    #[test]
    fn control_socket() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-vmm-test-{}", std::process::id()));
        let _ = std::fs::create_dir(&dir);
        let path = dir.join("c.sock");
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || serve_control(l, fake_agent()));
        let reply = ctl(path.to_str().unwrap(), r#"{"op":"connect","gw":"otro"}"#).unwrap();
        assert!(reply.contains("doesn't exist"), "{reply}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
