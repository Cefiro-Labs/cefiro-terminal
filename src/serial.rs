//! Serial port sessions (raw termios: data bits, parity, stop bits, flow control).

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};

use serde::{Deserialize, Serialize};

use crate::profiles::Launch;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Parity {
    #[default]
    None,
    Even,
    Odd,
}

impl Parity {
    pub const ALL: [Parity; 3] = [Parity::None, Parity::Even, Parity::Odd];
    pub fn label(self) -> &'static str {
        match self {
            Parity::None => tr!("None"),
            Parity::Even => tr!("Even"),
            Parity::Odd => tr!("Odd"),
        }
    }
    fn letter(self) -> char {
        match self {
            Parity::None => 'N',
            Parity::Even => 'E',
            Parity::Odd => 'O',
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum FlowControl {
    #[default]
    None,
    RtsCts,
    XonXoff,
}

impl FlowControl {
    pub const ALL: [FlowControl; 3] = [FlowControl::None, FlowControl::RtsCts, FlowControl::XonXoff];
    pub fn label(self) -> &'static str {
        match self {
            FlowControl::None => tr!("Disabled"),
            FlowControl::RtsCts => "Hardware (RTS/CTS)",
            FlowControl::XonXoff => "Software (XON/XOFF)",
        }
    }
}

/// What a line break is on the wire.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum NewLine {
    #[default]
    Cr,
    Lf,
    CrLf,
}

impl NewLine {
    pub const ALL: [NewLine; 3] = [NewLine::Cr, NewLine::Lf, NewLine::CrLf];
    pub fn label(self) -> &'static str {
        match self {
            NewLine::Cr => "CR",
            NewLine::Lf => "LF",
            NewLine::CrLf => "CR+LF",
        }
    }
    pub fn bytes(self) -> &'static [u8] {
        match self {
            NewLine::Cr => b"\r",
            NewLine::Lf => b"\n",
            NewLine::CrLf => b"\r\n",
        }
    }
}

/// Port settings and how text is sent and shown.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SerialOptions {
    /// 5 to 8.
    pub data_bits: u8,
    pub parity: Parity,
    /// 1 or 2.
    pub stop_bits: u8,
    pub flow: FlowControl,
    /// Sent for Return.
    pub send_newline: NewLine,
    /// Show a received LF on a new line (as CR+LF).
    pub lf_is_newline: bool,
    pub local_echo: bool,
    /// Modem lines raised when the port opens (low keeps an Arduino from resetting).
    pub dtr: bool,
    pub rts: bool,
    /// Pauses while sending, for devices that drop characters.
    pub char_delay_ms: u32,
    pub line_delay_ms: u32,
    /// Wait for the device to come back when it goes away (USB unplugged).
    pub auto_reopen: bool,
    /// Show received bytes in hexadecimal.
    pub hex_view: bool,
    /// Put the time at the start of each received line.
    pub timestamps: bool,
}

impl Default for SerialOptions {
    fn default() -> Self {
        Self {
            data_bits: 8,
            parity: Parity::None,
            stop_bits: 1,
            flow: FlowControl::None,
            send_newline: NewLine::Cr,
            lf_is_newline: false,
            local_echo: false,
            dtr: true,
            rts: true,
            char_delay_ms: 0,
            line_delay_ms: 0,
            auto_reopen: false,
            hex_view: false,
            timestamps: false,
        }
    }
}

impl SerialOptions {
    /// "8N1", "7E2"…
    pub fn frame(&self) -> String {
        format!("{}{}{}", self.data_bits, self.parity.letter(), self.stop_bits)
    }
}

pub const DATA_BITS: [u8; 4] = [5, 6, 7, 8];

/// Bytes typed by the user, ready for the wire: Return (and a CR+LF pair)
/// becomes the chosen line break. A lone LF is ⌃J and stays as it is.
pub fn encode_keys(o: &SerialOptions, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    let mut bytes = bytes.iter().copied().peekable();
    while let Some(b) = bytes.next() {
        if b == b'\r' {
            out.extend_from_slice(o.send_newline.bytes());
            bytes.next_if_eq(&b'\n');
        } else {
            out.push(b);
        }
    }
    out
}

/// Turns received bytes into what the terminal shows (line breaks, hex view,
/// timestamps). Keeps state between reads.
pub struct RxView {
    opts: SerialOptions,
    /// Next byte starts a line.
    line_start: bool,
    last: u8,
    /// Hex mode: bytes of the current row.
    row: Vec<u8>,
    clock: Box<dyn Fn() -> String + Send>,
}

impl RxView {
    pub fn new(opts: SerialOptions) -> Self {
        Self::with_clock(opts, Box::new(local_time))
    }

    fn with_clock(opts: SerialOptions, clock: Box<dyn Fn() -> String + Send>) -> Self {
        Self {
            opts,
            line_start: true,
            last: 0,
            row: Vec::new(),
            clock,
        }
    }

    fn stamp(&mut self, out: &mut Vec<u8>) {
        if self.line_start && self.opts.timestamps {
            out.extend_from_slice(format!("\x1b[2m[{}]\x1b[0m ", (self.clock)()).as_bytes());
        }
        self.line_start = false;
    }

    pub fn feed(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len() * 2);
        if self.opts.hex_view {
            for &b in data {
                self.stamp(&mut out);
                out.extend_from_slice(format!("{b:02X} ").as_bytes());
                self.row.push(b);
                if self.row.len() == 16 {
                    let text: String = self
                        .row
                        .iter()
                        .map(|&c| if (0x20..0x7f).contains(&c) { c as char } else { '.' })
                        .collect();
                    out.extend_from_slice(format!(" \x1b[2m{text}\x1b[0m\r\n").as_bytes());
                    self.row.clear();
                    self.line_start = true;
                }
            }
            return out;
        }
        for &b in data {
            if b == b'\n' {
                if self.opts.lf_is_newline && self.last != b'\r' {
                    out.push(b'\r');
                }
                out.push(b);
                self.line_start = true;
            } else if b == b'\r' {
                out.push(b);
            } else {
                self.stamp(&mut out);
                out.push(b);
            }
            self.last = b;
        }
        out
    }
}

/// Local wall-clock time as HH:MM:SS.mmm.
fn local_time() -> String {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let secs = now.as_secs() as libc::time_t;
    // SAFETY: localtime_r fills the struct we own.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&secs, &mut tm);
        tm
    };
    format!(
        "{:02}:{:02}:{:02}.{:03}",
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec,
        now.subsec_millis()
    )
}

/// Raise or lower DTR (and RTS when hardware flow control is off) in a single
/// `TIOCMSET` ioctl to avoid transient glitches that reset MCU boards.
fn set_modem_lines(fd: libc::c_int, dtr: bool, rts: bool, hw_flow: bool) {
    #[cfg(target_os = "macos")]
    {
        const TIOCMGET: libc::c_ulong = 0x4004_746a;
        const TIOCMSET: libc::c_ulong = 0x8004_746d;
        const TIOCM_DTR: libc::c_int = 0x2;
        const TIOCM_RTS: libc::c_int = 0x4;
        let mut bits: libc::c_int = 0;
        // SAFETY: plain ioctl on a descriptor we own, with an int pointer.
        unsafe {
            if libc::ioctl(fd, TIOCMGET, &mut bits) == 0 {
                if dtr {
                    bits |= TIOCM_DTR;
                } else {
                    bits &= !TIOCM_DTR;
                }
                if !hw_flow {
                    if rts {
                        bits |= TIOCM_RTS;
                    } else {
                        bits &= !TIOCM_RTS;
                    }
                }
                libc::ioctl(fd, TIOCMSET, &bits);
            }
        }
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (fd, dtr, rts, hw_flow);
}
use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter};

struct NoResize;
impl Resizer for NoResize {
    fn resize(&self, _: GridSize, _: u16, _: u16) {}
}

fn open_port(device: &str, baud: u32, o: &SerialOptions) -> std::io::Result<File> {
    let path = std::ffi::CString::new(device).map_err(|_| std::io::Error::other(tr!("invalid path")))?;
    // SAFETY: plain libc calls on a file descriptor we own.
    unsafe {
        let fd = libc::open(path.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_NONBLOCK);
        if fd < 0 {
            return Err(std::io::Error::last_os_error());
        }
        let file = File::from_raw_fd(fd);
        // Keep O_NONBLOCK enabled so writes under stalled CTS/XOFF can be polled
        // and cancelled cleanly without deadlocking tab close.
        let _ = libc::ioctl(fd, libc::TIOCEXCL as libc::c_ulong);

        let mut tio: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut tio) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        libc::cfmakeraw(&mut tio);
        tio.c_cflag &= !(libc::CSIZE | libc::PARENB | libc::PARODD | libc::CSTOPB | libc::CRTSCTS);
        tio.c_cflag |= libc::CLOCAL | libc::CREAD;
        if o.dtr {
            tio.c_cflag |= libc::HUPCL;
        } else {
            tio.c_cflag &= !libc::HUPCL;
        }
        tio.c_cflag |= match o.data_bits {
            5 => libc::CS5,
            6 => libc::CS6,
            7 => libc::CS7,
            _ => libc::CS8,
        };
        match o.parity {
            Parity::None => {}
            Parity::Even => {
                tio.c_cflag |= libc::PARENB;
                tio.c_iflag |= libc::INPCK;
            }
            Parity::Odd => {
                tio.c_cflag |= libc::PARENB | libc::PARODD;
                tio.c_iflag |= libc::INPCK;
            }
        }
        if o.stop_bits == 2 {
            tio.c_cflag |= libc::CSTOPB;
        }
        match o.flow {
            FlowControl::None => {}
            FlowControl::RtsCts => tio.c_cflag |= libc::CRTSCTS,
            FlowControl::XonXoff => {
                tio.c_iflag |= libc::IXON | libc::IXOFF;
                tio.c_cc[libc::VSTART] = 0x11;
                tio.c_cc[libc::VSTOP] = 0x13;
            }
        }
        tio.c_cc[libc::VMIN] = 1;
        tio.c_cc[libc::VTIME] = 0;

        // termios only takes the classic rates: tcsetattr rejects anything
        // else, so a custom rate is applied afterwards with IOSSIOSPEED and
        // the port is configured at a placeholder speed first.
        const STANDARD: [u32; 18] = [
            50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400,
        ];
        let custom = !STANDARD.contains(&baud);
        let termios_baud = if custom { 9600 } else { baud };
        let speed_ok = libc::cfsetspeed(&mut tio, termios_baud as libc::speed_t) == 0 && !custom;
        if libc::tcsetattr(fd, libc::TCSANOW, &tio) != 0 {
            return Err(std::io::Error::last_os_error());
        }
        if !speed_ok {
            // macOS IOSSIOSPEED ioctl (`_IOW('T', 2, speed_t)` with 64-bit `speed_t`).
            #[cfg(target_os = "macos")]
            {
                const IOSSIOSPEED: libc::c_ulong = 0x8008_5402;
                let speed = baud as libc::speed_t;
                if libc::ioctl(fd, IOSSIOSPEED, &speed) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            #[cfg(not(target_os = "macos"))]
            return Err(std::io::Error::last_os_error());
        }
        set_modem_lines(fd, o.dtr, o.rts, o.flow == FlowControl::RtsCts);
        Ok(file)
    }
}

#[cfg(test)]
pub fn connect_session(device: String, baud: u32, opts: SerialOptions) -> Session {
    connect_session_with_snapshot(device, baud, opts, None)
}

/// Opens the connection, restoring a saved screen and scrollback first,
/// before anything the port prints.
pub fn connect_session_with_snapshot(
    device: String,
    baud: u32,
    opts: SerialOptions,
    snapshot: Option<&[u8]>,
) -> Session {
    let (screen_tx, screen_rx) = flume::bounded::<Vec<u8>>(256);
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let (binary_tx, binary_rx) = flume::unbounded::<Vec<u8>>();
    let (break_tx, break_rx) = flume::unbounded::<()>();
    let mut session = Session::from_streams_with_snapshot(
        GridSize { cols: 80, rows: 24 },
        Box::new(ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(ChanWriter(keys_tx)),
        Box::new(NoResize),
        snapshot,
    );
    session.launch = Some(Launch::Serial {
        device: device.clone(),
        baud,
        options: opts.clone(),
    });
    session.serial_break = Some(break_tx);
    session.set_binary_out(binary_tx);

    let link = session.link.clone();
    let down = session.down.clone();
    std::thread::spawn(move || {
        use crate::session::{DownInfo, DownWait, LINK_CONNECTING, LINK_DOWN, set_down, set_down_wait, set_link};
        let say = |s: String| {
            let _ = screen_tx.send(s.replace('\n', "\r\n").into_bytes());
        };
        loop {
            set_link(&link, LINK_CONNECTING);
            set_down(&down, None);
            let Some(e) = run_once(
                &device, baud, &opts, &screen_tx, &keys_rx, &binary_rx, &break_rx, &link, &say,
            ) else {
                break;
            };
            if keys_rx.is_disconnected() {
                break;
            }
            // Stay on screen: closing at once would hide the reason. A drop
            // mid-session starts on a fresh line; a failed open is line one.
            let was_up = link.load(std::sync::atomic::Ordering::Relaxed) == crate::session::LINK_UP;
            set_link(&link, LINK_DOWN);
            let reopen = opts.auto_reopen && (was_up || !std::path::Path::new(&device).exists());
            let wait = if reopen { DownWait::Device } else { DownWait::Choice };
            set_down(&down, Some(DownInfo::new(&e, was_up, wait)));
            if reopen {
                say(format!(
                    "{}\x1b[31m{e}\x1b[0m\n\x1b[2m{}\x1b[0m\n",
                    if was_up { "\n" } else { "" },
                    tr!(
                        "Waiting for {device} to come back… · Esc to stop waiting.",
                        device = device
                    ),
                ));
                match wait_for_device(&device, &keys_rx) {
                    Some(true) => continue,
                    None => break,
                    Some(false) => set_down_wait(&down, DownWait::Choice),
                }
            } else {
                say(format!("{}\x1b[31m{e}\x1b[0m\n", if was_up { "\n" } else { "" },));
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
    });
    session
}

/// Wait until the device file is back. `Some(true)` = it is, `Some(false)` =
/// the user pressed Esc, `None` = the tab was closed.
fn wait_for_device(device: &str, keys_rx: &flume::Receiver<Vec<u8>>) -> Option<bool> {
    while keys_rx.try_recv().is_ok() {}
    loop {
        match keys_rx.recv_timeout(std::time::Duration::from_millis(500)) {
            Ok(k) if k == b"\x1b" => return Some(false),
            Ok(_) | Err(flume::RecvTimeoutError::Timeout) => {}
            Err(flume::RecvTimeoutError::Disconnected) => return None,
        }
        if std::path::Path::new(device).exists() {
            // Give the driver a moment to finish setting the port up.
            std::thread::sleep(std::time::Duration::from_millis(300));
            return Some(true);
        }
    }
}

/// Non-blocking write loop that polls `POLLOUT` so a stalled serial line
/// (CTS low / XOFF) never deadlocks tab close.
fn write_polled(w: &mut File, mut data: &[u8], stopped: &impl Fn() -> bool) -> std::io::Result<()> {
    let fd = w.as_raw_fd();
    while !data.is_empty() {
        if stopped() {
            // Flush unsent bytes so closing the descriptor won't block draining.
            unsafe { libc::tcflush(fd, libc::TCOFLUSH) };
            return Ok(());
        }
        match w.write(data) {
            Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero)),
            Ok(n) => data = &data[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLOUT,
                    revents: 0,
                };
                let r = unsafe { libc::poll(&mut pfd, 1, 50) };
                if r > 0 && pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Write bytes ready for the wire, pausing after each character or line when asked.
fn send_paced(w: &mut File, o: &SerialOptions, wire: &[u8], stopped: impl Fn() -> bool) -> std::io::Result<()> {
    if stopped() {
        return Ok(());
    }
    if o.char_delay_ms == 0 && o.line_delay_ms == 0 {
        return write_polled(w, wire, &stopped);
    }
    let last = o.send_newline.bytes().last().copied().unwrap_or(b'\r');
    for &b in wire {
        if stopped() {
            unsafe { libc::tcflush(w.as_raw_fd(), libc::TCOFLUSH) };
            break;
        }
        write_polled(w, &[b], &stopped)?;
        let pause = if b == last {
            o.line_delay_ms.max(o.char_delay_ms)
        } else {
            o.char_delay_ms
        };
        let deadline = std::time::Instant::now() + std::time::Duration::from_millis(u64::from(pause));
        while let Some(left) = deadline.checked_duration_since(std::time::Instant::now()) {
            if stopped() {
                unsafe { libc::tcflush(w.as_raw_fd(), libc::TCOFLUSH) };
                return Ok(());
            }
            std::thread::sleep(left.min(std::time::Duration::from_millis(10)));
        }
    }
    Ok(())
}

/// What local echo shows for typed bytes.
fn echo_bytes(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &b in bytes {
        match b {
            b'\r' => out.extend_from_slice(b"\r\n"),
            0x7f | 0x08 => out.extend_from_slice(b"\x08 \x08"),
            _ => out.push(b),
        }
    }
    out
}

/// One session on the port. `None` = the tab was closed; `Some(reason)` = the
/// port could not be opened or went away.
#[allow(clippy::too_many_arguments)]
fn run_once(
    device: &str,
    baud: u32,
    opts: &SerialOptions,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    binary_rx: &flume::Receiver<Vec<u8>>,
    break_rx: &flume::Receiver<()>,
    link: &crate::session::Link,
    say: &dyn Fn(String),
) -> Option<String> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let port = match open_port(device, baud, opts) {
        Ok(p) => p,
        Err(e) => return Some(tr!("Couldn't open {device}: {e}", device = device, e = e)),
    };
    crate::session::set_link(link, crate::session::LINK_UP);
    say(format!(
        "\x1b[2m{}\x1b[0m\n",
        tr!(
            "Connected to {device} at {baud} baud, {}.",
            opts.frame(),
            device = device,
            baud = baud
        )
    ));
    let Ok(mut writer) = port.try_clone() else {
        return Some(tr!("Couldn't duplicate the serial descriptor.").into());
    };
    while break_rx.try_recv().is_ok() {}
    // What is left of a transfer cut by a disconnection.
    while binary_rx.try_recv().is_ok() {}
    // Set when the tab is closed (the key channel disconnects).
    let closed = Arc::new(AtomicBool::new(false));
    // Set when this session ends, so the key thread stops taking keys that
    // belong to the reconnect prompt.
    let done = Arc::new(AtomicBool::new(false));
    let writer_thread = {
        let (closed, done, keys_rx, break_rx) = (closed.clone(), done.clone(), keys_rx.clone(), break_rx.clone());
        let binary_rx = binary_rx.clone();
        let (o, echo_tx) = (opts.clone(), screen_tx.clone());
        std::thread::spawn(move || {
            loop {
                if done.load(Ordering::Relaxed) || keys_rx.is_disconnected() {
                    closed.store(true, Ordering::Relaxed);
                    return None;
                }
                if break_rx.try_recv().is_ok() {
                    // SAFETY: tcsendbreak on a descriptor we own (0 = the default ~0.25-0.5 s).
                    unsafe { libc::tcsendbreak(writer.as_raw_fd(), 0) };
                }
                let (mut wire, typed) = flume::Selector::new()
                    .recv(&binary_rx, |b| (b.unwrap_or_default(), None))
                    .recv(&keys_rx, |k| (Vec::new(), k.ok()))
                    .wait_timeout(std::time::Duration::from_millis(100))
                    .unwrap_or_default();
                if let Some(bytes) = typed {
                    // A transfer that just ended goes out whole before what is typed next.
                    wire.extend(binary_rx.try_iter().flatten());
                    wire.extend(encode_keys(&o, &bytes));
                    if o.local_echo {
                        let _ = echo_tx.send(echo_bytes(&bytes));
                    }
                }
                if let Err(e) = send_paced(&mut writer, &o, &wire, || {
                    keys_rx.is_disconnected() || done.load(Ordering::Relaxed)
                }) {
                    closed.store(true, Ordering::Relaxed);
                    return Some(e.to_string());
                }
            }
        })
    };
    // Poll so a closed tab ends the loop.
    let mut view = RxView::new(opts.clone());
    let mut reader = port;
    let fd = reader.as_raw_fd();
    let mut buf = vec![0u8; 8192];
    let mut failure = None;
    loop {
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd.
        let r = unsafe { libc::poll(&mut pfd, 1, 200) };
        if closed.load(Ordering::Relaxed) {
            break;
        }
        if r == 0 {
            continue;
        }
        if r < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            failure = Some(tr!("Error reading the serial port.").to_string());
            break;
        }
        if pfd.revents & libc::POLLIN != 0 {
            match reader.read(&mut buf) {
                Ok(0) => {
                    failure = Some(tr!("The device was disconnected.").to_string());
                    break;
                }
                Ok(n) => {
                    if screen_tx.send(view.feed(&buf[..n])).is_err() {
                        break;
                    }
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => {
                    failure = Some(tr!("The device was disconnected: {e}", e = e));
                    break;
                }
            }
        }
        if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            failure = Some(tr!("The device was disconnected.").to_string());
            break;
        }
    }
    done.store(true, Ordering::Relaxed);
    failure.or(writer_thread.join().ok().flatten())
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::os::fd::FromRawFd;
    use std::time::{Duration, Instant};

    /// A pseudo-terminal pair stands in for a USB serial adapter.
    #[test]
    fn talks_to_a_pty() {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty fills two fds; ttyname returns a static buffer.
        let slave_path = unsafe {
            assert_eq!(
                libc::openpty(
                    &mut master,
                    &mut slave,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    std::ptr::null_mut()
                ),
                0
            );
            std::ffi::CStr::from_ptr(libc::ttyname(slave))
                .to_string_lossy()
                .to_string()
        };
        let mut master = unsafe { std::fs::File::from_raw_fd(master) };
        let s = super::connect_session(slave_path.clone(), 9600, Default::default());
        let screen = || s.screen_text();
        let start = Instant::now();
        while !screen().contains("Connected") {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", screen());
            std::thread::sleep(Duration::from_millis(20));
        }
        master.write_all(b"U-Boot 2026\r\n").unwrap();
        while !screen().contains("U-Boot 2026") {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", screen());
            std::thread::sleep(Duration::from_millis(20));
        }
        s.write(b"reset\r".to_vec());
        let mut got = Vec::new();
        let mut b = [0u8; 64];
        while !got.ends_with(b"reset\r") {
            let n = master.read(&mut b).unwrap();
            got.extend_from_slice(&b[..n]);
        }
        unsafe { libc::close(slave) };
    }

    /// A file sent with Zmodem arrives as it is whatever Return sends.
    #[test]
    fn zmodem_keeps_line_breaks_in_files() {
        use crate::session::SessionEvent;
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty fills two fds; ttyname returns a static buffer.
        let slave_path = unsafe {
            let null = std::ptr::null_mut();
            assert_eq!(
                libc::openpty(&mut master, &mut slave, null, null.cast(), null.cast()),
                0
            );
            std::ffi::CStr::from_ptr(libc::ttyname(slave))
                .to_string_lossy()
                .to_string()
        };
        let mut master = unsafe { std::fs::File::from_raw_fd(master) };
        let base = std::env::temp_dir().join(crate::profiles::new_id("serial-rz"));
        std::fs::create_dir(&base).unwrap();
        let data: Vec<u8> = (0..=255u8).chain(*b"\r\n\n\r\r\n").cycle().take(30_000).collect();
        let file = base.join("firmware.bin");
        std::fs::write(&file, &data).unwrap();

        let opts = super::SerialOptions {
            send_newline: super::NewLine::CrLf,
            ..Default::default()
        };
        let s = super::connect_session(slave_path, 9600, opts);
        let wait = |what: &str| {
            let start = Instant::now();
            while !s.screen_text().contains(what) {
                assert!(start.elapsed() < Duration::from_secs(20), "{}", s.screen_text());
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        wait("Connected");
        let remote = {
            let (mut input, mut output, dir) = (
                master.try_clone().unwrap(),
                master.try_clone().unwrap(),
                base.join("got"),
            );
            std::fs::create_dir(&dir).unwrap();
            std::thread::spawn(move || {
                let mut io = crate::zmodem::Io {
                    read: &mut |b| input.read(b),
                    write: &mut |b| output.write_all(b).unwrap(),
                    status: &mut |_| {},
                    cancelled: &|| false,
                };
                crate::zmodem::receive(&[], &mut io, &dir).map(|(files, _)| files)
            })
        };
        let start = Instant::now();
        while !matches!(
            s.events.recv_timeout(Duration::from_millis(100)),
            Ok(SessionEvent::ZmodemPick)
        ) {
            assert!(start.elapsed() < Duration::from_secs(20), "{}", s.screen_text());
        }
        s.zmodem_answer(Some(vec![file]));
        wait("file(s) sent");
        let got = remote.join().unwrap().unwrap();
        assert!(std::fs::read(&got[0]).unwrap() == data);
        // And Return is still what the port asks for.
        s.write(b"\r".to_vec());
        let mut b = [0u8; 64];
        let mut typed = Vec::new();
        while !typed.ends_with(b"\r\n") {
            let n = master.read(&mut b).unwrap();
            typed.extend_from_slice(&b[..n]);
        }
        unsafe { libc::close(slave) };
        std::fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn missing_device_shows_error() {
        let s = super::connect_session("/dev/cu.no-existe".into(), 9600, Default::default());
        let start = Instant::now();
        loop {
            let text = s.screen_text();
            if text.contains("Couldn't open") {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(5), "{text}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn return_becomes_the_chosen_line_break() {
        use super::{NewLine, SerialOptions, encode_keys};
        let mut o = SerialOptions::default();
        assert_eq!(encode_keys(&o, b"ls\r"), b"ls\r");
        o.send_newline = NewLine::CrLf;
        assert_eq!(encode_keys(&o, b"ls\r"), b"ls\r\n");
        assert_eq!(encode_keys(&o, b"a\r\nb"), b"a\r\nb");
        o.send_newline = NewLine::Lf;
        assert_eq!(encode_keys(&o, b"a\rb"), b"a\nb");
        // ⌃J sends LF whatever Return sends.
        assert_eq!(encode_keys(&SerialOptions::default(), b"\n"), b"\n");
    }

    #[test]
    fn frame_names() {
        use super::{Parity, SerialOptions};
        assert_eq!(SerialOptions::default().frame(), "8N1");
        let o = SerialOptions {
            data_bits: 7,
            parity: Parity::Even,
            stop_bits: 2,
            ..Default::default()
        };
        assert_eq!(o.frame(), "7E2");
    }

    #[test]
    fn received_text_views() {
        use super::{RxView, SerialOptions};
        let clock = || Box::new(|| "12:00:00.000".to_string()) as Box<dyn Fn() -> String + Send>;
        // LF alone starts a line only when asked.
        let mut v = RxView::with_clock(SerialOptions::default(), clock());
        assert_eq!(v.feed(b"a\nb"), b"a\nb");
        let o = SerialOptions {
            lf_is_newline: true,
            ..Default::default()
        };
        let mut v = RxView::with_clock(o, clock());
        assert_eq!(v.feed(b"a\nb\r\nc"), b"a\r\nb\r\nc");
        // Timestamps at the start of every line, even across reads.
        let o = SerialOptions {
            timestamps: true,
            ..Default::default()
        };
        let mut v = RxView::with_clock(o, clock());
        let stamp = "\x1b[2m[12:00:00.000]\x1b[0m ";
        assert_eq!(String::from_utf8(v.feed(b"ok\r\n")).unwrap(), format!("{stamp}ok\r\n"));
        assert_eq!(String::from_utf8(v.feed(b"x")).unwrap(), format!("{stamp}x"));
        // Hex: 16 bytes a row, then the printable text.
        let o = SerialOptions {
            hex_view: true,
            ..Default::default()
        };
        let mut v = RxView::with_clock(o, clock());
        let out = String::from_utf8(v.feed(b"ABCDEFGHIJKLMNO\n")).unwrap();
        assert!(out.starts_with("41 42 43 "), "{out}");
        assert!(out.ends_with(" \x1b[2mABCDEFGHIJKLMNO.\x1b[0m\r\n"), "{out}");
    }
}
