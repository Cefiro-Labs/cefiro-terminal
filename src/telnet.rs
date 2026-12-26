//! Telnet client: minimal option negotiation (ECHO, SGA, NAWS, TERMINAL-TYPE).
//! Through a gateway, the host name is resolved by the gateway, not the Mac.
//!
//! Each connection has a thread that reads and one that writes (keys, pastes,
//! resizes and the answers to the server's options), so reading never waits
//! for a write. Telnet has no keepalives: TCP's tell when a link has died in
//! silence (`remote::tune_socket`, also on the socket to a proxy gateway).

use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use crate::profiles::Launch;
use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter};

/// What Return sends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum Enter {
    /// CR NUL, as the protocol says.
    #[default]
    CrNul,
    CrLf,
    Lf,
    Cr,
}

impl Enter {
    pub const ALL: [Enter; 4] = [Enter::CrNul, Enter::CrLf, Enter::Lf, Enter::Cr];
    pub fn label(self) -> &'static str {
        match self {
            Enter::CrNul => tr!("Standard (CR NUL)"),
            Enter::CrLf => "CR+LF",
            Enter::Lf => "LF",
            Enter::Cr => "CR",
        }
    }
}

/// When to show typed text locally.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LocalEcho {
    /// Never: the server echoes.
    #[default]
    Off,
    /// Only while the server has not said it echoes.
    Auto,
    On,
}

impl LocalEcho {
    pub const ALL: [LocalEcho; 3] = [LocalEcho::Off, LocalEcho::Auto, LocalEcho::On];
    pub fn label(self) -> &'static str {
        match self {
            LocalEcho::Off => tr!("Off"),
            LocalEcho::Auto => tr!("If the server doesn't"),
            LocalEcho::On => tr!("Always"),
        }
    }
}

/// Settings of a telnet profile.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct TelnetOptions {
    pub enter: Enter,
    pub local_echo: LocalEcho,
    /// TERM sent to the server; empty = xterm-256color.
    pub term: String,
    /// No option negotiation: bytes go through untouched (raw TCP).
    pub raw: bool,
    /// Reconnect on its own when an established session drops.
    pub auto_reconnect: bool,
}

impl TelnetOptions {
    pub fn term_name(&self) -> &str {
        let t = self.term.trim();
        if t.is_empty() { "xterm-256color" } else { t }
    }
}

const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;
const ECHO: u8 = 1;
const SGA: u8 = 3;
const TTYPE: u8 = 24;
const NAWS: u8 = 31;

#[derive(Default, Clone, Copy, PartialEq)]
enum St {
    #[default]
    Data,
    Iac,
    Cmd(u8),
    Sb,
    SbIac,
    /// Saw CR in the data stream; a following NUL is dropped.
    Cr,
}

/// Telnet stream decoder. Feed it bytes from the server; it returns the
/// payload for the screen and the replies to send back.
pub struct Decoder {
    st: St,
    sb: Vec<u8>,
    pub naws: bool,
    /// The server said WILL ECHO.
    pub server_echo: bool,
    /// TERM to announce; empty = xterm-256color.
    pub term: String,
    /// RFC 1143 per-option negotiated states (`true` = enabled).
    us: [bool; 256],
    him: [bool; 256],
}

impl Default for Decoder {
    fn default() -> Self {
        Self {
            st: St::Data,
            sb: Vec::new(),
            naws: false,
            server_echo: false,
            term: String::new(),
            us: [false; 256],
            him: [false; 256],
        }
    }
}

impl Decoder {
    pub fn with_term(term: &str) -> Self {
        Self {
            term: term.to_string(),
            ..Default::default()
        }
    }

    pub fn feed(&mut self, input: &[u8], size: GridSize) -> (Vec<u8>, Vec<u8>) {
        let (mut out, mut reply) = (Vec::new(), Vec::new());
        for &b in input {
            self.st = match (self.st, b) {
                (St::Data | St::Cr, IAC) => St::Iac,
                (St::Cr, 0) => St::Data,
                (St::Data | St::Cr, b'\r') => {
                    out.push(b);
                    St::Cr
                }
                (St::Data | St::Cr, _) => {
                    out.push(b);
                    St::Data
                }
                (St::Iac, IAC) => {
                    out.push(IAC);
                    St::Data
                }
                (St::Iac, DO | DONT | WILL | WONT) => St::Cmd(b),
                (St::Iac, SB) => {
                    self.sb.clear();
                    St::Sb
                }
                (St::Iac, _) => St::Data, // NOP, GA, etc.
                (St::Cmd(cmd), opt) => {
                    let idx = opt as usize;
                    match cmd {
                        DO if opt == NAWS => {
                            if !self.us[idx] {
                                self.us[idx] = true;
                                self.naws = true;
                                reply.extend([IAC, WILL, NAWS]);
                                reply.extend(naws(size));
                            }
                        }
                        DO if opt == TTYPE => {
                            if !self.us[idx] {
                                self.us[idx] = true;
                                reply.extend([IAC, WILL, TTYPE]);
                            }
                        }
                        DO => reply.extend([IAC, WONT, opt]),
                        DONT => {
                            if self.us[idx] {
                                self.us[idx] = false;
                                if opt == NAWS {
                                    self.naws = false;
                                }
                                reply.extend([IAC, WONT, opt]);
                            }
                        }
                        WILL if opt == ECHO || opt == SGA => {
                            if !self.him[idx] {
                                self.him[idx] = true;
                                if opt == ECHO {
                                    self.server_echo = true;
                                }
                                reply.extend([IAC, DO, opt]);
                            }
                        }
                        WILL => reply.extend([IAC, DONT, opt]),
                        WONT if self.him[idx] => {
                            self.him[idx] = false;
                            if opt == ECHO {
                                self.server_echo = false;
                            }
                            reply.extend([IAC, DONT, opt]);
                        }
                        _ => {}
                    }
                    St::Data
                }
                (St::Sb, IAC) => St::SbIac,
                (St::Sb, _) => {
                    if self.sb.len() < 4096 {
                        self.sb.push(b);
                    }
                    St::Sb
                }
                (St::SbIac, SE) => {
                    // TERMINAL-TYPE SEND -> IS xterm-256color
                    if self.sb.as_slice() == [TTYPE, 1] {
                        reply.extend([IAC, SB, TTYPE, 0]);
                        let term = if self.term.trim().is_empty() {
                            "xterm-256color"
                        } else {
                            self.term.trim()
                        };
                        reply.extend(term.to_ascii_uppercase().bytes().filter(|&b| b != IAC));
                        reply.extend([IAC, SE]);
                    }
                    St::Data
                }
                (St::SbIac, IAC) => {
                    if self.sb.len() < 4096 {
                        self.sb.push(IAC);
                    }
                    St::Sb
                }
                (St::SbIac, _) => St::Sb,
            };
        }
        (out, reply)
    }
}

pub fn naws(size: GridSize) -> Vec<u8> {
    let mut v = vec![IAC, SB, NAWS];
    for n in [size.cols, size.rows] {
        for b in n.to_be_bytes() {
            v.push(b);
            if b == IAC {
                v.push(IAC);
            }
        }
    }
    v.extend([IAC, SE]);
    v
}

/// Escape IAC and send CR as CR NUL, as the protocol requires.
#[cfg(test)]
pub fn encode(input: &[u8]) -> Vec<u8> {
    encode_with(input, Enter::CrNul, false)
}

/// Bytes for the wire: Return as chosen, IAC escaped unless raw.
pub fn encode_with(input: &[u8], enter: Enter, raw: bool) -> Vec<u8> {
    let mut v = Vec::with_capacity(input.len());
    for (i, &b) in input.iter().enumerate() {
        if b == b'\r' && input.get(i + 1) != Some(&b'\n') {
            v.extend_from_slice(match enter {
                Enter::CrNul if raw => b"\r",
                Enter::CrNul => b"\r\0",
                Enter::CrLf => b"\r\n",
                Enter::Lf => b"\n",
                Enter::Cr => b"\r",
            });
            continue;
        }
        v.push(b);
        if b == IAC && !raw {
            v.push(IAC);
        }
    }
    v
}

/// Bytes of a file transfer for the wire. They are not text, so only what the
/// protocol itself asks for applies, not what Return sends.
fn encode_binary(input: &[u8], enter: Enter, raw: bool) -> Vec<u8> {
    if raw {
        return input.to_vec();
    }
    let mut v = Vec::with_capacity(input.len());
    for &b in input {
        v.push(b);
        match b {
            IAC => v.push(IAC),
            b'\r' if enter != Enter::Cr => v.push(0),
            _ => {}
        }
    }
    v
}

/// What local echo shows for typed bytes.
fn echo_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\r' => out.extend_from_slice(b"\r\n"),
            0x7f | 0x08 => out.extend_from_slice(b"\x08 \x08"),
            0x1b => {}
            _ => out.push(b),
        }
    }
    out
}

/// The connection: straight TCP, or a local socket joined to a gateway.
enum Sock {
    Tcp(TcpStream),
    Gateway(crate::gateway::BlockingSocket),
}

impl Sock {
    fn try_clone(&self) -> std::io::Result<Sock> {
        Ok(match self {
            Sock::Tcp(s) => Sock::Tcp(s.try_clone()?),
            Sock::Gateway(s) => Sock::Gateway(s.try_clone()?),
        })
    }

    fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        match self {
            Sock::Tcp(s) => s.shutdown(how),
            Sock::Gateway(s) => s.shutdown(how),
        }
    }
}

impl Read for Sock {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Sock::Tcp(s) => s.read(buf),
            Sock::Gateway(s) => s.read(buf),
        }
    }
}

impl Write for Sock {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Sock::Tcp(s) => s.write(buf),
            Sock::Gateway(s) => s.write(buf),
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Sock::Tcp(s) => s.flush(),
            Sock::Gateway(s) => s.flush(),
        }
    }
}

struct NawsResizer(flume::Sender<GridSize>);

impl Resizer for NawsResizer {
    fn resize(&self, size: GridSize, _w: u16, _h: u16) {
        let _ = self.0.send(size);
    }
}

#[cfg(test)]
pub fn connect_session(
    host: String,
    port: u16,
    opts: TelnetOptions,
    gateway: Option<crate::gateway::Gateway>,
) -> Session {
    connect_session_with_snapshot(host, port, opts, gateway, None)
}

/// Opens the connection, restoring a saved screen and scrollback first,
/// before anything the connection prints.
pub fn connect_session_with_snapshot(
    host: String,
    port: u16,
    opts: TelnetOptions,
    gateway: Option<crate::gateway::Gateway>,
    snapshot: Option<&[u8]>,
) -> Session {
    // Bounded: a flood of output blocks this reader (and so TCP) instead of
    // growing without limit.
    let (screen_tx, screen_rx) = flume::bounded::<Vec<u8>>(256);
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let backlog = keys_tx.downgrade();
    let (binary_tx, binary_rx) = flume::unbounded::<Vec<u8>>();
    let (resize_tx, resize_rx) = flume::unbounded::<GridSize>();
    let mut session = Session::from_streams_with_snapshot(
        GridSize { cols: 80, rows: 24 },
        Box::new(ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(ChanWriter(keys_tx)),
        Box::new(NawsResizer(resize_tx)),
        snapshot,
    );
    session.launch = Some(Launch::Telnet {
        host: host.clone(),
        port,
        options: opts.clone(),
        gateway: gateway.clone(),
    });
    session.set_binary_out(binary_tx);
    session.watch_backlog(backlog);
    session.watch_screen(screen_tx.downgrade());

    let link = session.link.clone();
    let down = session.down.clone();
    let secret_prompt = session.secret_prompt.clone();
    std::thread::spawn(move || {
        use crate::session::{
            AutoRetry, DownInfo, DownWait, LINK_CONNECTING, LINK_DOWN, auto_reconnect_hint, set_down, set_down_wait,
            set_link,
        };
        let say = |s: String| {
            let _ = screen_tx.send(s.replace('\n', "\r\n").into_bytes());
        };
        let size = Arc::new(Mutex::new(GridSize { cols: 80, rows: 24 }));
        // Prompts (an SSH gateway's password) use this tab's screen and keys.
        let mut tty = crate::ssh::Tty::new(screen_tx.clone(), keys_rx.clone());
        tty.secret_prompt = secret_prompt;
        let mut retry = AutoRetry::new(opts.auto_reconnect);
        loop {
            set_link(&link, LINK_CONNECTING);
            set_down(&down, None);
            tty.allow_retries();
            let failure = run_once(
                &host,
                port,
                &opts,
                gateway.as_ref(),
                &screen_tx,
                &keys_rx,
                &binary_rx,
                &resize_rx,
                size.clone(),
                &link,
                &tty,
                &say,
            );
            // A clean close ends the tab like a shell exit. A failure stays on
            // screen and offers to reconnect, or nobody would see why.
            let Some(e) = failure else { break };
            if keys_rx.is_disconnected() {
                break;
            }
            let up_for = link.up_for();
            let was_up = up_for.is_some();
            set_link(&link, LINK_DOWN);
            let info = DownInfo::new(&e, was_up || retry.is_retrying(), DownWait::Choice);
            let again = retry.after(up_for, was_up || !tty.retries_held());
            set_down(
                &down,
                Some(match again {
                    Some(wait) => info.retry_in(wait),
                    None => info,
                }),
            );
            say(format!("\n\x1b[31m{e}\x1b[0m\n"));
            if let Some(wait) = again {
                say(format!("\x1b[2m{}\x1b[0m\n", auto_reconnect_hint(wait)));
                if crate::session::auto_reconnect_wait_blocking(&keys_rx, wait, !was_up) {
                    say("\n".into());
                    continue;
                }
                retry.stop();
                set_down_wait(&down, DownWait::Choice);
            }
            say(format!(
                "\x1b[2m{}\x1b[0m\n",
                crate::i18n::tr(crate::session::RECONNECT_HINT)
            ));
            if !crate::session::wait_reconnect_choice(&keys_rx) {
                break;
            }
            say("\n".into());
        }
        // Dropping screen_tx closes the tab.
    });
    session
}

/// A direct connection to the server. Telnet has no keepalives of its own,
/// so TCP's tell when the link has died in silence (about a minute), instead
/// of the tab staying as it was for good.
fn dial(host: &str, port: u16) -> Result<TcpStream, String> {
    let mut last_err = tr!("address not found").to_string();
    for addr in (host, port).to_socket_addrs().map_err(|e| e.to_string())? {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(15)) {
            Ok(s) => {
                crate::remote::tune_socket(&s);
                return Ok(s);
            }
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(last_err)
}

/// One telnet connection, until it ends. `None` = closed cleanly (or the tab
/// was closed); `Some(reason)` = it could not connect or the connection broke.
#[allow(clippy::too_many_arguments)]
fn run_once(
    host: &str,
    port: u16,
    opts: &TelnetOptions,
    gateway: Option<&crate::gateway::Gateway>,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    binary_rx: &flume::Receiver<Vec<u8>>,
    resize_rx: &flume::Receiver<GridSize>,
    size: Arc<Mutex<GridSize>>,
    link: &crate::session::Link,
    tty: &crate::ssh::Tty,
    say: &dyn Fn(String),
) -> Option<String> {
    say(format!(
        "\x1b[2m{}\x1b[0m\n",
        tr!("Connecting to {host}:{port} (telnet)…", host = host, port = port)
    ));
    if !matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    ) {
        say(format!(
            "\x1b[33m{}\x1b[0m\n",
            tr!("Warning: Telnet sends all traffic (passwords included) unencrypted.")
        ));
    }
    let stream = match gateway {
        Some(gw) => {
            say(format!(
                "\x1b[2m{}\x1b[0m\n",
                tr!("Going through the gateway “{}”…", gw.name)
            ));
            crate::ssh::runtime()
                .block_on(crate::gateway::connect(gw, host, port, "", tty))
                .and_then(|s| crate::gateway::blocking_socket(s).map_err(|e| e.to_string()))
                .map(Sock::Gateway)
        }
        None => dial(host, port).map(Sock::Tcp),
    };
    let stream = match stream {
        Ok(s) => s,
        Err(e) => return Some(e),
    };
    crate::session::set_link(link, crate::session::LINK_UP);
    while let Ok(new) = resize_rx.try_recv() {
        *size.lock().unwrap_or_else(|e| e.into_inner()) = new;
    }
    let naws_on = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let server_echo = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (Ok(w_stream), Ok(s_stream)) = (stream.try_clone(), stream.try_clone()) else {
        return Some(tr!("Couldn't duplicate the socket.").into());
    };
    let writer = Mutex::new(w_stream);
    let (stop_tx, stop_rx) = flume::bounded::<()>(1);
    // What the reader answers to the server's options. Only one thread
    // writes: the reader doesn't wait for a long paste to go out, which would
    // stop it reading what the server sends back and leave both sides stuck.
    // Bounded, so a server that only asks and never reads can't fill memory.
    let (reply_tx, reply_rx) = flume::bounded::<Vec<u8>>(256);

    // Keys, resizes and those answers -> server.
    let keys_thread = {
        let (size, naws_on, server_echo) = (size.clone(), naws_on.clone(), server_echo.clone());
        let (keys_rx, binary_rx, resize_rx) = (keys_rx.clone(), binary_rx.clone(), resize_rx.clone());
        // What is left of a transfer cut by a disconnection.
        while binary_rx.try_recv().is_ok() {}
        let (o, echo_tx) = (opts.clone(), screen_tx.clone());
        std::thread::spawn(move || {
            let send = |wire: &[u8]| {
                let mut w = writer.lock().unwrap_or_else(|e| e.into_inner());
                w.write_all(wire)
                    .err()
                    .map(|e| Some(tr!("Connection lost: {e}", e = e)))
            };
            let write_err: Option<String>;
            loop {
                let stop: Option<Option<String>> = flume::Selector::new()
                    .recv(&stop_rx, |_| Some(None))
                    .recv(&reply_rx, |r| match r {
                        Ok(bytes) => send(&bytes),
                        Err(_) => Some(None),
                    })
                    .recv(&keys_rx, |k| match k {
                        Ok(bytes) => {
                            let echo = match o.local_echo {
                                LocalEcho::Off => false,
                                LocalEcho::On => true,
                                LocalEcho::Auto => !server_echo.load(std::sync::atomic::Ordering::Relaxed),
                            };
                            if echo {
                                let _ = echo_tx.send(echo_bytes(&bytes));
                            }
                            // A transfer that just ended goes out whole before what is typed next.
                            let rest: Vec<u8> = binary_rx.try_iter().flatten().collect();
                            let mut wire = encode_binary(&rest, o.enter, o.raw);
                            wire.extend(encode_with(&bytes, o.enter, o.raw));
                            send(&wire)
                        }
                        Err(_) => Some(None),
                    })
                    .recv(&binary_rx, |b| match b {
                        Ok(bytes) => send(&encode_binary(&bytes, o.enter, o.raw)),
                        Err(_) => Some(None),
                    })
                    .recv(&resize_rx, |r| match r {
                        Ok(s) => {
                            *size.lock().unwrap_or_else(|e| e.into_inner()) = s;
                            if naws_on.load(std::sync::atomic::Ordering::Relaxed) {
                                return send(&naws(s));
                            }
                            None
                        }
                        Err(_) => Some(None),
                    })
                    .wait();
                if let Some(err) = stop {
                    write_err = err;
                    // Tab closed or reader ended: unblock the reader too.
                    let _ = s_stream.shutdown(std::net::Shutdown::Both);
                    break;
                }
            }
            write_err
        })
    };

    // Server -> screen.
    let mut reader = stream;
    let mut dec = Decoder::with_term(opts.term_name());
    let mut buf = vec![0u8; 32 * 1024];
    let mut failure = None;
    loop {
        match reader.read(&mut buf) {
            Ok(0) => {
                if let Sock::Gateway(gs) = &reader
                    && let Some(err) = gs.relay_error()
                {
                    failure = Some(tr!("Connection lost (gateway): {err}", err = err));
                }
                break;
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                failure = Some(tr!("Connection lost: {e}", e = e));
                break;
            }
            Ok(n) if opts.raw => {
                if screen_tx.send(buf[..n].to_vec()).is_err() {
                    break;
                }
            }
            Ok(n) => {
                let cur_size = *size.lock().unwrap_or_else(|e| e.into_inner());
                let (out, reply) = dec.feed(&buf[..n], cur_size);
                naws_on.store(dec.naws, std::sync::atomic::Ordering::Relaxed);
                server_echo.store(dec.server_echo, std::sync::atomic::Ordering::Relaxed);
                // The writer thread is gone only when the connection is.
                if !reply.is_empty() && reply_tx.send(reply).is_err() {
                    break;
                }
                if !out.is_empty() && screen_tx.send(out).is_err() {
                    break;
                }
            }
        }
    }
    let _ = stop_tx.try_send(());
    // The key thread must be gone before the reconnect prompt reads keys.
    failure.or(keys_thread.join().ok().flatten())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SZ: GridSize = GridSize { cols: 100, rows: 30 };

    #[test]
    fn negotiation() {
        let mut d = Decoder::default();
        let (out, reply) = d.feed(&[IAC, WILL, ECHO, b'h', b'i', IAC, DO, NAWS, IAC, DO, 39], SZ);
        assert_eq!(out, b"hi");
        assert_eq!(reply[..3], [IAC, DO, ECHO]);
        assert_eq!(reply[3..6], [IAC, WILL, NAWS]);
        assert_eq!(reply[6..15], [IAC, SB, NAWS, 0, 100, 0, 30, IAC, SE]);
        assert_eq!(reply[15..], [IAC, WONT, 39]);
        assert!(d.naws);
    }

    #[test]
    fn ttype_and_escapes() {
        let mut d = Decoder::default();
        // Split across reads, with an escaped 255 and a CR NUL.
        let (o1, _) = d.feed(&[b'a', IAC], SZ);
        let (o2, r) = d.feed(&[IAC, b'\r', 0, b'b', IAC, SB, TTYPE, 1, IAC, SE], SZ);
        assert_eq!([o1, o2].concat(), vec![b'a', 255, b'\r', b'b']);
        assert!(r.windows(14).any(|w| w == b"XTERM-256COLOR"));
    }

    #[test]
    fn encoding() {
        assert_eq!(encode(b"ls\r"), vec![b'l', b's', b'\r', 0]);
        assert_eq!(encode(&[255]), vec![255, 255]);
        assert_eq!(encode(b"\r\n"), b"\r\n".to_vec());
        assert_eq!(encode_with(b"ls\r", Enter::CrLf, false), b"ls\r\n");
        assert_eq!(encode_with(b"ls\r", Enter::Lf, false), b"ls\n");
        assert_eq!(encode_with(&[b'\r', 255], Enter::CrNul, true), vec![b'\r', 255]);
        assert_eq!(encode_with(b"ls\r", Enter::CrLf, true), b"ls\r\n");
        assert_eq!(encode_with(b"ls\r", Enter::Lf, true), b"ls\n");
        // A file keeps its bytes whatever Return sends.
        let file = [b'\r', b'\n', 255, b'\n'];
        assert_eq!(encode_binary(&file, Enter::Lf, true), file);
        assert_eq!(
            encode_binary(&file, Enter::Lf, false),
            [b'\r', 0, b'\n', 255, 255, b'\n']
        );
    }

    #[test]
    fn options() {
        // The chosen TERM is announced, and WILL/WONT ECHO is tracked.
        let mut d = Decoder::with_term("vt100");
        let (_, r) = d.feed(&[IAC, SB, TTYPE, 1, IAC, SE, IAC, WILL, ECHO], SZ);
        assert!(r.windows(5).any(|w| w == b"VT100"), "{r:?}");
        assert!(d.server_echo);
        d.feed(&[IAC, WONT, ECHO], SZ);
        assert!(!d.server_echo);
        assert_eq!(echo_bytes(b"ab\r\x7f"), b"ab\r\n\x08 \x08");
    }

    #[test]
    fn against_local_server() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(&[IAC, DO, NAWS, IAC, WILL, ECHO]).unwrap();
            c.write_all(b"login: ").unwrap();
            let mut got = Vec::new();
            let mut b = [0u8; 256];
            while !got.ends_with(&[b'\r', 0]) {
                let n = c.read(&mut b).unwrap();
                got.extend_from_slice(&b[..n]);
            }
            c.write_all(b"\r\nhola ana\r\n").unwrap();
            got
        });
        let s = connect_session("127.0.0.1".into(), port, Default::default(), None);
        let screen = || s.screen_text();
        let start = std::time::Instant::now();
        while !screen().contains("login:") {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", screen());
            std::thread::sleep(Duration::from_millis(20));
        }
        s.write(b"ana\r".to_vec());
        let got = srv.join().unwrap();
        assert!(got.starts_with(&[IAC, WILL, NAWS]), "{got:?}");
        assert!(got.windows(5).any(|w| w == [b'a', b'n', b'a', b'\r', 0]));
        while !screen().contains("hola ana") {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", screen());
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn a_direct_socket_notices_a_dead_link() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let s = dial("127.0.0.1", l.local_addr().unwrap().port()).unwrap();
        assert!(s.nodelay().unwrap() && crate::proxy::keepalive_on(&s));
    }

    /// A paste larger than the sockets hold, to a server that asks for an
    /// option and answers at length before it reads any of it: the answer to
    /// the option waits for the paste, and reading doesn't wait for either.
    #[test]
    fn a_long_paste_does_not_stop_the_reader() {
        use std::net::TcpListener;
        const PASTE: usize = 24 << 20;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (done_tx, done) = flume::bounded::<()>(1);
        std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(b"ready").unwrap();
            // The paste has started; leave it until it fills what it can.
            let mut b = vec![0u8; 64 * 1024];
            let mut got = c.read(&mut b[..1]).unwrap();
            std::thread::sleep(Duration::from_millis(300));
            c.write_all(&[IAC, DO, NAWS]).unwrap();
            // Commands that say nothing, so the screen has nothing to draw.
            c.write_all(&[IAC, 241].repeat(PASTE / 2)).unwrap();
            while got < PASTE {
                match c.read(&mut b) {
                    Ok(n) if n > 0 => got += n,
                    _ => return,
                }
            }
            c.write_all(b" done").unwrap();
            let _ = done_tx.send(());
            // Until the test ends.
            let _ = c.read(&mut b);
        });
        let s = connect_session("127.0.0.1".into(), port, Default::default(), None);
        let start = std::time::Instant::now();
        while !s.screen_text().contains("ready") {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", s.screen_text());
            std::thread::sleep(Duration::from_millis(20));
        }
        s.write(vec![b'x'; PASTE]);
        assert!(
            done.recv_timeout(Duration::from_secs(30)).is_ok(),
            "the server is still waiting to be read"
        );
    }

    /// "Reconnect by itself" goes on while the server is down, not just once,
    /// and Esc stops it.
    #[test]
    fn reconnects_until_the_server_is_back() {
        use std::net::TcpListener;
        use std::os::fd::AsRawFd;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        // A reset, not a clean close (which ends the tab).
        let serve = |l: TcpListener, hello: &[u8]| {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(hello).unwrap();
            std::thread::sleep(Duration::from_millis(100));
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: sets a plain option from a valid struct on a socket we own.
            unsafe {
                libc::setsockopt(
                    c.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&raw const linger).cast(),
                    size_of::<libc::linger>() as libc::socklen_t,
                );
            }
        };
        let opts = TelnetOptions {
            auto_reconnect: true,
            ..Default::default()
        };
        let s = connect_session("127.0.0.1".into(), addr.port(), opts, None);
        let wait = |what: &str, ok: &dyn Fn(&str) -> bool| {
            let start = std::time::Instant::now();
            while !ok(&s.screen_text()) {
                assert!(start.elapsed() < Duration::from_secs(8), "{what}: {}", s.screen_text());
                std::thread::sleep(Duration::from_millis(10));
            }
        };
        serve(l, b"first");
        // Down for a few tries.
        wait("tries", &|t| t.matches("Reconnecting in").count() >= 4);
        serve(TcpListener::bind(addr).unwrap(), b"second");
        wait("back", &|t| t.contains("second"));
        // Dropped again: Esc leaves it to the user.
        wait("dropped", &|_| s.down_info().is_some());
        s.write(b"\x1b".to_vec());
        wait("stopped", &|t| t.contains("Press R"));
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            s.down_info()
                .is_some_and(|d| d.wait == crate::session::DownWait::Choice)
        );
    }

    /// Through a SOCKS5 gateway: the name only the gateway knows is resolved
    /// there, and the session works both ways.
    #[test]
    fn through_gateway() {
        use std::net::TcpListener;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let srv = std::thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(b"login: ").unwrap();
            let mut got = Vec::new();
            let mut b = [0u8; 256];
            while !got.ends_with(&[b'\r', 0]) {
                let n = c.read(&mut b).unwrap();
                got.extend_from_slice(&b[..n]);
            }
            c.write_all(b"\r\nhola por el gateway\r\n").unwrap();
            got
        });
        let (sport, seen) = crate::gateway::testing::socks5_server("router-interno");
        let gw = crate::gateway::testing::socks5_gateway(sport);
        let s = connect_session("router-interno".into(), port, Default::default(), Some(gw));
        let screen = || s.screen_text();
        let start = std::time::Instant::now();
        while !screen().contains("login:") {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", screen());
            std::thread::sleep(Duration::from_millis(20));
        }
        assert!(screen().contains("gateway “Prueba”"), "{}", screen());
        s.write(b"ana\r".to_vec());
        let got = srv.join().unwrap();
        assert!(got.windows(5).any(|w| w == [b'a', b'n', b'a', b'\r', 0]));
        while !screen().contains("hola por el gateway") {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", screen());
            std::thread::sleep(Duration::from_millis(20));
        }
        assert_eq!(seen.lock().unwrap().as_slice(), [format!("router-interno:{port}")]);
    }
}
