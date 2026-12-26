//! Control server: accepts connections on vsock (or TCP, for tests) and
//! answers the requests of `proto`, one thread per connection.
//!
//! A connection that asks for a stream (`connect`) stays for as long as the
//! stream, and there are at most [`MAX_STREAMS`] of those. The requests that
//! are answered and done have [`CONTROL_RESERVE`] connections more that no
//! stream can take: a VM with every stream in use still tells its host the
//! state of its gateways, and takes them down.

use crate::gateway;
use crate::proto::{self, Request};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

const MAX_REQUEST_BYTES: u64 = 1 << 20; // 1 MiB
/// Streams at once: connections that asked to `connect`, while they resolve
/// and connect and for as long as the stream is open.
const MAX_STREAMS: usize = 256;
/// Connections on top of those, for the other requests.
const CONTROL_RESERVE: usize = 32;

static ALLOW_EXEC: AtomicBool = AtomicBool::new(false);
/// Every connection, whatever it asks for.
static CONNS: Slots = Slots::new(MAX_STREAMS + CONTROL_RESERVE);
static STREAMS: Slots = Slots::new(MAX_STREAMS);

pub fn set_allow_exec(allow: bool) {
    ALLOW_EXEC.store(allow, Ordering::Relaxed);
}

pub fn allow_exec() -> bool {
    ALLOW_EXEC.load(Ordering::Relaxed)
}

/// How many of something there may be at once.
struct Slots {
    used: AtomicUsize,
    max: usize,
}

impl Slots {
    const fn new(max: usize) -> Self {
        Slots {
            used: AtomicUsize::new(0),
            max,
        }
    }

    /// Takes one until the guard is dropped, if there is one left.
    fn acquire(&self) -> Option<SlotGuard<'_>> {
        let prev = self.used.fetch_add(1, Ordering::Relaxed);
        if prev >= self.max {
            self.used.fetch_sub(1, Ordering::Relaxed);
            None
        } else {
            Some(SlotGuard(self))
        }
    }
}

struct SlotGuard<'a>(&'a Slots);

impl Drop for SlotGuard<'_> {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A bidirectional byte stream that can be split for the pipe mode.
pub trait Conn: Read + Write + Send + 'static {
    fn try_clone_conn(&self) -> std::io::Result<Box<dyn Conn>>;
    fn shutdown_write(&self);
}

impl Conn for TcpStream {
    fn try_clone_conn(&self) -> std::io::Result<Box<dyn Conn>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

impl Conn for vsock::VsockStream {
    fn try_clone_conn(&self) -> std::io::Result<Box<dyn Conn>> {
        Ok(Box::new(self.try_clone()?))
    }
    fn shutdown_write(&self) {
        let _ = self.shutdown(Shutdown::Write);
    }
}

fn spawn_conn(conn: Box<dyn Conn>) {
    let Some(guard) = CONNS.acquire() else {
        let mut conn = conn;
        let _ = writeln!(conn, "{}", proto::err(msg!("too many simultaneous connections")));
        return;
    };
    if std::thread::Builder::new()
        .spawn(move || {
            let _guard = guard;
            handle(conn, &STREAMS);
        })
        .is_err()
    {
        eprintln!(
            "cefiro-terminal-vm-agent: {}",
            msg!("couldn't create a connection thread")
        );
    }
}

/// Serves `listen`: `vsock:PORT` or `tcp:ADDR:PORT`. Never returns on success.
pub fn serve(listen: &str) -> Result<(), String> {
    if let Some(port) = listen.strip_prefix("vsock:") {
        let port: u32 = port.parse().map_err(|_| msg!("invalid vsock port: {port}"))?;
        let l = vsock::VsockListener::bind_with_cid_port(libc::VMADDR_CID_ANY, port)
            .map_err(|e| format!("vsock {port}: {e}"))?;
        println!("cefiro-terminal-vm-agent: {}", msg!("listening on vsock:{port}"));
        for c in l.incoming().flatten() {
            spawn_conn(Box::new(c));
        }
    } else if let Some(addr) = listen.strip_prefix("tcp:") {
        let l = std::net::TcpListener::bind(addr).map_err(|e| format!("tcp {addr}: {e}"))?;
        println!("cefiro-terminal-vm-agent: {}", msg!("listening on tcp:{addr}"));
        for c in l.incoming().flatten() {
            spawn_conn(Box::new(c));
        }
    } else {
        return Err(msg!("invalid address: {listen} (vsock:PORT or tcp:ADDR:PORT)"));
    }
    Err(msg!("the control server exited"))
}

/// Answers the requests of one connection; a `connect` takes one of
/// `streams` and turns the connection into its stream.
fn handle(conn: Box<dyn Conn>, streams: &Slots) {
    let Ok(writer) = conn.try_clone_conn() else { return };
    let mut writer = writer;
    let mut reader = BufReader::new(conn);
    let mut line = String::new();
    loop {
        line.clear();
        let n = match (&mut reader).take(MAX_REQUEST_BYTES + 1).read_line(&mut line) {
            Ok(0) | Err(_) => return,
            Ok(n) => n,
        };
        if n as u64 > MAX_REQUEST_BYTES {
            let _ = writeln!(writer, "{}", proto::err(msg!("request too long")));
            return;
        }
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Request>(&line) {
            Err(e) => proto::err(msg!("invalid request: {e}")),
            Ok(Request::Connect { gw, host, port }) => match streams.acquire() {
                None => proto::err(msg!("too many simultaneous connections")),
                // Held while it resolves and connects, and until the stream ends.
                Some(_stream) => match gateway::connect(&gw, &host, port) {
                    Ok(target) => {
                        if writeln!(writer, "{}", proto::ok(serde_json::json!({}))).is_ok() {
                            pipe(reader, writer, target);
                        }
                        return;
                    }
                    Err(e) => proto::err(e),
                },
            },
            Ok(req) => dispatch(req),
        };
        if writeln!(writer, "{reply}").is_err() {
            return;
        }
    }
}

fn dispatch(req: Request) -> String {
    let done = |r: Result<(), String>| r.map_or_else(proto::err, |()| proto::ok(serde_json::json!({})));
    match req {
        Request::Ping => proto::ok(serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "protocol": proto::shared::PROTOCOL,
            "features": proto::shared::features(),
        })),
        Request::SetTime { unix_ms } => done(set_time(unix_ms)),
        Request::GwUp {
            id,
            vpn,
            parent,
            routing,
        } => done(gateway::up_with(&id, vpn, parent.as_deref(), routing)),
        Request::GwDown { id } => done(gateway::down(&id)),
        Request::GwList => proto::ok(serde_json::json!({ "gateways": gateway::list() })),
        Request::GwLog { id } => {
            gateway::log(&id).map_or_else(proto::err, |l| proto::ok(serde_json::json!({ "lines": l })))
        }
        Request::GwInput { id, text } => done(gateway::input(&id, &text)),
        Request::GwKick => proto::ok(serde_json::json!({ "kicked": gateway::kick() })),
        Request::Stats => crate::stats::read().map_or_else(proto::err, |s| {
            proto::ok(serde_json::json!({
                "cpu_total": s.cpu_total,
                "cpu_idle": s.cpu_idle,
                "mem_total_kib": s.mem_total_kib,
                "mem_available_kib": s.mem_available_kib,
            }))
        }),
        Request::Exec { argv } => {
            if !ALLOW_EXEC.load(Ordering::Relaxed) {
                proto::err(msg!("exec is disabled"))
            } else {
                exec(&argv)
            }
        }
        Request::Poweroff => {
            println!("cefiro-terminal-vm-agent: {}", msg!("shutting down"));
            gateway::down_all();
            unsafe {
                libc::sync();
                libc::reboot(libc::RB_POWER_OFF);
            }
            proto::err(msg!("couldn't power off"))
        }
        Request::Connect { .. } => unreachable!("handled by the caller"),
    }
}

fn set_time(unix_ms: u64) -> Result<(), String> {
    let ts = libc::timespec {
        tv_sec: (unix_ms / 1000) as _,
        tv_nsec: ((unix_ms % 1000) * 1_000_000) as _,
    };
    crate::util::check(
        unsafe { libc::clock_settime(libc::CLOCK_REALTIME, &ts) },
        "clock_settime",
    )
}

fn exec(argv: &[String]) -> String {
    let Some((cmd, args)) = argv.split_first() else {
        return proto::err(msg!("empty command"));
    };
    match std::process::Command::new(cmd)
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
    {
        Ok(out) => proto::ok(serde_json::json!({
            "status": out.status.code().unwrap_or(-1),
            "stdout": String::from_utf8_lossy(&out.stdout),
            "stderr": String::from_utf8_lossy(&out.stderr),
        })),
        Err(e) => proto::err(format!("{cmd}: {e}")),
    }
}

/// Copies both directions until each side closes. `from_client` may hold
/// bytes the client sent right after the `connect` line.
fn pipe(mut from_client: BufReader<Box<dyn Conn>>, mut to_client: Box<dyn Conn>, target: TcpStream) {
    let Ok(mut to_target) = target.try_clone() else { return };
    let mut from_target = target;
    let up = std::thread::spawn(move || {
        let _ = std::io::copy(&mut from_client, &mut to_target);
        let _ = to_target.shutdown(Shutdown::Write);
    });
    let _ = std::io::copy(&mut from_target, &mut to_client);
    to_client.shutdown_write();
    let _ = up.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn start(streams: &'static Slots) -> u16 {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                std::thread::spawn(move || handle(Box::new(c), streams));
            }
        });
        port
    }

    fn request(s: &mut BufReader<TcpStream>, line: &str) -> serde_json::Value {
        writeln!(s.get_mut(), "{line}").unwrap();
        let mut reply = String::new();
        s.read_line(&mut reply).unwrap();
        serde_json::from_str(&reply).unwrap()
    }

    #[test]
    fn answers_requests() {
        let port = start(&STREAMS);
        let mut s = BufReader::new(TcpStream::connect(("127.0.0.1", port)).unwrap());
        let pong = request(&mut s, r#"{"op":"ping"}"#);
        assert_eq!(pong["ok"], true);
        assert_eq!(pong["protocol"], proto::shared::PROTOCOL);
        assert!(pong["features"].as_array().unwrap().iter().any(|f| f == "nested"));
        set_allow_exec(false);
        assert_eq!(request(&mut s, r#"{"op":"exec","argv":["true"]}"#)["ok"], false);
        set_allow_exec(true);
        let r = request(&mut s, r#"{"op":"exec","argv":["sh","-c","echo hola; exit 3"]}"#);
        assert_eq!((r["status"].as_i64(), r["stdout"].as_str()), (Some(3), Some("hola\n")));
        let r = request(&mut s, r#"{"op":"connect","gw":"nada","host":"x","port":1}"#);
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("doesn't exist"));
        assert_eq!(request(&mut s, "basura")["ok"], false);
        assert_eq!(
            request(&mut s, r#"{"op":"gw_list"}"#)["gateways"],
            serde_json::json!([])
        );
    }

    #[test]
    fn slots_are_given_back() {
        let slots = Slots::new(2);
        let (a, b) = (slots.acquire(), slots.acquire());
        assert!(a.is_some() && b.is_some());
        assert!(slots.acquire().is_none());
        assert!(slots.acquire().is_none(), "a refusal takes nothing");
        drop(a);
        assert!(slots.acquire().is_some());
        assert!(slots.acquire().is_some(), "and the guard above is gone already");
        assert!(Slots::new(0).acquire().is_none());
    }

    /// With every stream taken the host still gets its answers, and a stream
    /// that ends leaves its place to the next.
    #[test]
    fn requests_are_answered_with_every_stream_taken() {
        static ONE: Slots = Slots::new(1);
        let port = start(&ONE);
        let mut s = BufReader::new(TcpStream::connect(("127.0.0.1", port)).unwrap());
        let connect = r#"{"op":"connect","gw":"nada","host":"x","port":1}"#;
        let taken = ONE.acquire().unwrap();
        let r = request(&mut s, connect);
        assert_eq!(r["ok"], false);
        assert!(r["error"].as_str().unwrap().contains("too many"), "{r}");
        assert_eq!(request(&mut s, r#"{"op":"ping"}"#)["ok"], true);
        assert_eq!(
            request(&mut s, r#"{"op":"gw_list"}"#)["gateways"],
            serde_json::json!([])
        );
        drop(taken);
        // A `connect` that fails gives its place back too.
        for _ in 0..2 {
            let r = request(&mut s, connect);
            assert!(r["error"].as_str().unwrap().contains("doesn't exist"), "{r}");
        }
        assert!(ONE.acquire().is_some());
    }
}
