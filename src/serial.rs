//! Serial port sessions (raw termios: data bits, parity, stop bits, flow
//! control, custom rates with `IOSSIOSPEED`), with the port's USB identity
//! from IOKit (`usb`: follow an adapter that moved to another port, refuse
//! to reopen onto a different one) and its live modem lines (`modem`:
//! CTS/DSR/DCD/RI, and DTR/RTS where the driver allows them).

mod modem;
mod usb;
mod view;

use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::sync::Arc;

use serde::{Deserialize, Serialize};

pub use modem::{Output, SerialLines};
pub use usb::{SerialDevice, UsbIdentity, devices, identity_to_save};
pub use view::{lines_summary, private_facts, status_segment};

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
    /// The USB adapter the device was picked as, to find it at another path
    /// after it is plugged into another port.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub usb: Option<UsbIdentity>,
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
            usb: None,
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
    use modem::{Fd, Modem, TIOCM_DTR, TIOCM_RTS, TIOCMSET};
    // Ports without modem lines (a pseudo-terminal) refuse TIOCMGET.
    let Ok(mut bits) = Fd(fd).get() else {
        return;
    };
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
    // SAFETY: plain ioctl on a descriptor we own, with an int pointer.
    unsafe { libc::ioctl(fd, TIOCMSET, &bits) };
}

/// Rates every driver takes through termios. Anything else is set with
/// `IOSSIOSPEED` (or, where the driver lacks it, termios with the exact rate).
const STANDARD_BAUDS: [u32; 18] = [
    50, 75, 110, 134, 150, 200, 300, 600, 1200, 1800, 2400, 4800, 9600, 19200, 38400, 57600, 115200, 230400,
];

/// Configure `tio` at `baud` on `fd`. A custom rate goes through the
/// placeholder-then-`IOSSIOSPEED` steps that IOSerialFamily drivers need;
/// when the driver doesn't know `IOSSIOSPEED` (pseudo-terminals, some
/// third-party drivers), termios gets the exact rate instead, and the rate
/// counts as set only if termios reads it back.
fn apply_termios(fd: libc::c_int, tio: &mut libc::termios, baud: u32) -> std::io::Result<()> {
    let last = std::io::Error::last_os_error;
    // SAFETY (every block below): termios calls and ioctls on a descriptor,
    // with pointers to values we own.
    let tcset = |tio: &libc::termios| match unsafe { libc::tcsetattr(fd, libc::TCSANOW, tio) } {
        0 => Ok(()),
        _ => Err(last()),
    };
    if STANDARD_BAUDS.contains(&baud) {
        if unsafe { libc::cfsetspeed(tio, baud as libc::speed_t) } != 0 {
            return Err(last());
        }
        return tcset(tio);
    }
    unsafe { libc::cfsetspeed(tio, 9600) };
    tcset(tio)?;
    #[cfg(target_os = "macos")]
    {
        // `_IOW('T', 2, speed_t)` with 64-bit `speed_t`.
        const IOSSIOSPEED: libc::c_ulong = 0x8008_5402;
        let speed = baud as libc::speed_t;
        if unsafe { libc::ioctl(fd, IOSSIOSPEED, &speed) } == 0 {
            return Ok(());
        }
    }
    let refused = last();
    unsafe { libc::cfsetspeed(tio, baud as libc::speed_t) };
    let mut back: libc::termios = unsafe { std::mem::zeroed() };
    if tcset(tio).is_ok()
        && unsafe { libc::tcgetattr(fd, &mut back) } == 0
        && unsafe { libc::cfgetospeed(&back) } == baud as libc::speed_t
    {
        return Ok(());
    }
    Err(refused)
}

use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter};

struct NoResize;
impl Resizer for NoResize {
    fn resize(&self, _: GridSize, _: u16, _: u16) {}
}

/// Open and configure the port, raising DTR and RTS as `dtr` and `rts` say
/// (the profile's setting, or what the user changed them to in this tab).
fn open_port(device: &str, baud: u32, o: &SerialOptions, dtr: bool, rts: bool) -> std::io::Result<File> {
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
        if dtr {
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
        apply_termios(fd, &mut tio, baud)?;
        set_modem_lines(fd, dtr, rts, o.flow == FlowControl::RtsCts);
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
    let backlog = keys_tx.downgrade();
    let (binary_tx, binary_rx) = flume::unbounded::<Vec<u8>>();
    let (break_tx, break_rx) = flume::unbounded::<()>();
    let (lines, line_rx) = SerialLines::new(opts.dtr, opts.rts, opts.flow == FlowControl::RtsCts);
    let lines = Arc::new(lines);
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
    session.link.set_serial_line(!opts.hex_view);
    lines.set_waker(session.waker());
    session.serial_lines = Some(lines.clone());
    session.set_binary_out(binary_tx);
    session.watch_backlog(backlog);
    session.watch_screen(screen_tx.downgrade());
    let port = Port {
        baud,
        opts,
        screen_tx,
        keys_rx,
        binary_rx,
        break_rx,
        line_rx,
        lines,
        link: session.link.clone(),
        waker: session.waker(),
    };
    let down = session.down.clone();
    std::thread::spawn(move || port.run(&device, &down));
    session
}

/// How long to try to open a device that has just come back.
const SETTLE: std::time::Duration = std::time::Duration::from_secs(30);

/// What the threads of one serial tab share.
struct Port {
    baud: u32,
    opts: SerialOptions,
    screen_tx: flume::Sender<Vec<u8>>,
    keys_rx: flume::Receiver<Vec<u8>>,
    binary_rx: flume::Receiver<Vec<u8>>,
    break_rx: flume::Receiver<()>,
    line_rx: flume::Receiver<Output>,
    lines: Arc<SerialLines>,
    link: crate::session::Link,
    /// Makes the session look again once a long send is over.
    waker: flume::Sender<crate::session::SessionEvent>,
}

impl Port {
    /// The tab was closed: the key channel or the BREAK sender (both held by
    /// the `Session`) is gone.
    fn gone(&self) -> bool {
        self.keys_rx.is_disconnected() || self.break_rx.is_disconnected()
    }

    fn say(&self, s: String) {
        let _ = self.screen_tx.send(s.replace('\n', "\r\n").into_bytes());
    }

    fn run(self, device: &str, down: &crate::session::DownSlot) {
        use crate::session::{
            DownInfo, DownWait, LINK_CONNECTING, LINK_DOWN, LINK_UP, set_down, set_down_wait, set_link,
        };
        // The adapter this tab is for: the profile's, then the one it opened.
        let mut identity = self.opts.usb.clone();
        // The device has just come back: it may take a while to be ready.
        let mut came_back = false;
        loop {
            set_link(&self.link, LINK_CONNECTING);
            set_down(down, None);
            let (path, info) = self.locate(device, identity.as_ref());
            let Some(e) = self.run_once(&path, info.clone(), std::mem::take(&mut came_back)) else {
                break;
            };
            if self.gone() {
                break;
            }
            // Stay on screen: closing at once would hide the reason. A drop
            // mid-session starts on a fresh line; a failed open is line one.
            let was_up = self.link.load(std::sync::atomic::Ordering::Relaxed) == LINK_UP;
            if was_up && let Some(id) = info.as_ref().and_then(SerialDevice::identity) {
                identity = Some(id);
            }
            set_link(&self.link, LINK_DOWN);
            let reopen = self.opts.auto_reopen && (was_up || !std::path::Path::new(&path).exists());
            let wait = if reopen { DownWait::Device } else { DownWait::Choice };
            set_down(down, Some(DownInfo::new(&e, was_up, wait)));
            if reopen {
                self.say(format!(
                    "{}\x1b[31m{e}\x1b[0m\n\x1b[2m{}\x1b[0m\n",
                    if was_up { "\n" } else { "" },
                    tr!(
                        "Waiting for {device} to come back… · Esc to stop waiting.",
                        device = device
                    ),
                ));
                match self.wait_for_device(device, identity.as_ref()) {
                    Some(true) => {
                        came_back = true;
                        continue;
                    }
                    None => break,
                    Some(false) => set_down_wait(down, DownWait::Choice),
                }
            } else {
                self.say(format!("{}\x1b[31m{e}\x1b[0m\n", if was_up { "\n" } else { "" },));
            }
            self.say(format!(
                "\x1b[2m{}\x1b[0m\n",
                crate::i18n::tr(crate::session::RECONNECT_HINT)
            ));
            if !crate::session::wait_reconnect_choice(&self.keys_rx) {
                break;
            }
            self.say("\n".into());
        }
    }

    /// Where to open `device` now: the path itself or, when the adapter this
    /// tab is for moved to another port, its new path. Says so when it moved
    /// or when the path holds a different adapter.
    fn locate(&self, device: &str, identity: Option<&UsbIdentity>) -> (String, Option<SerialDevice>) {
        use usb::Located;
        let devices = usb::devices();
        let exists = std::path::Path::new(device).exists();
        let path = match usb::locate(device, identity, &devices, exists) {
            Located::Moved(d) => {
                self.say(format!(
                    "\x1b[2m{}\x1b[0m\n",
                    tr!("{device} is now {path}.", device = device, path = d.path)
                ));
                d.path
            }
            Located::Different(d) => {
                self.say(format!(
                    "\x1b[33m{}\x1b[0m\n",
                    tr!(
                        "{device} is a different adapter now: {desc}.",
                        device = device,
                        desc = d.description()
                    )
                ));
                device.to_string()
            }
            Located::Here | Located::Missing => device.to_string(),
        };
        let info = devices.into_iter().find(|d| d.path == path);
        (path, info)
    }

    /// Wait until the port is back: the adapter this tab was using (at its
    /// path or at another), or the path when the adapter can't be told apart.
    /// `Some(true)` = it is, `Some(false)` = the user pressed Esc, `None` =
    /// the tab was closed.
    fn wait_for_device(&self, device: &str, identity: Option<&UsbIdentity>) -> Option<bool> {
        use usb::Located;
        while self.keys_rx.try_recv().is_ok() {}
        let mut warned = false;
        loop {
            match self.keys_rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(k) if k == b"\x1b" => return Some(false),
                Ok(_) | Err(flume::RecvTimeoutError::Timeout) => {}
                Err(flume::RecvTimeoutError::Disconnected) => return None,
            }
            if self.gone() {
                return None;
            }
            // IOKit only matters when there is an adapter to recognize.
            let devices = if identity.is_some() { usb::devices() } else { Vec::new() };
            match usb::locate(device, identity, &devices, std::path::Path::new(device).exists()) {
                Located::Here | Located::Moved(_) => {
                    // Give the driver a moment to finish setting the port up.
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    return Some(true);
                }
                Located::Different(d) if !warned => {
                    warned = true;
                    self.say(format!(
                        "\x1b[2m{}\x1b[0m\n",
                        tr!(
                            "A different adapter is at {device} ({desc}). Still waiting for the one this tab was using.",
                            device = device,
                            desc = d.description()
                        )
                    ));
                }
                Located::Different(_) | Located::Missing => {}
            }
        }
    }

    /// Open the port. One that has just come back may still be busy or not
    /// ready: that one is tried for [`SETTLE`], unless it goes away again or
    /// the user presses Esc. `None` = the tab was closed.
    fn open(&self, device: &str, came_back: bool) -> Option<Result<File, String>> {
        let start = std::time::Instant::now();
        let mut warned = false;
        loop {
            let (dtr, rts) = self.lines.wanted();
            let why = match open_port(device, self.baud, &self.opts, dtr, rts) {
                Ok(p) => return Some(Ok(p)),
                Err(e) => e.to_string(),
            };
            if !came_back || start.elapsed() > SETTLE || !std::path::Path::new(device).exists() {
                return Some(Err(why));
            }
            if !std::mem::replace(&mut warned, true) {
                self.say(format!(
                    "\x1b[2m{}\x1b[0m\n",
                    tr!(
                        "{device} isn't ready yet ({e}). Trying again… · Esc to stop.",
                        device = device,
                        e = why
                    )
                ));
            }
            match self.keys_rx.recv_timeout(std::time::Duration::from_millis(500)) {
                Ok(k) if k == b"\x1b" => return Some(Err(why)),
                Ok(_) | Err(flume::RecvTimeoutError::Timeout) => {}
                Err(flume::RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    /// One session on the port. `None` = the tab was closed; `Some(reason)` =
    /// the port could not be opened or went away.
    fn run_once(&self, device: &str, info: Option<SerialDevice>, came_back: bool) -> Option<String> {
        use std::sync::atomic::{AtomicBool, Ordering};
        let port = match self.open(device, came_back)? {
            Ok(p) => p,
            Err(e) => return Some(tr!("Couldn't open {device}: {e}", device = device, e = e)),
        };
        crate::session::set_link(&self.link, crate::session::LINK_UP);
        self.say(format!(
            "\x1b[2m{}\x1b[0m\n",
            tr!(
                "Connected to {device} at {baud} baud, {}.",
                self.opts.frame(),
                device = device,
                baud = self.baud
            )
        ));
        if let Some(d) = info.as_ref().filter(|d| d.usb.is_some()) {
            self.say(format!("\x1b[2m{}\x1b[0m\n", d.description()));
        }
        let Ok(mut writer) = port.try_clone() else {
            return Some(tr!("Couldn't duplicate the serial descriptor.").into());
        };
        while self.break_rx.try_recv().is_ok() {}
        // What is left of a transfer cut by a disconnection.
        while self.binary_rx.try_recv().is_ok() {}
        // Clicks made while the port was closed don't apply to this one.
        while self.line_rx.try_recv().is_ok() {}
        self.lines.opened(device, info, &modem::Fd(port.as_raw_fd()));
        // Set when the writer stops (tab closed or write error).
        let closed = Arc::new(AtomicBool::new(false));
        // Set when this session ends, so the writer stops taking keys that
        // belong to the reconnect prompt; dropping `stop` wakes it at once.
        let done = Arc::new(AtomicBool::new(false));
        let (stop, stopped) = flume::bounded::<()>(0);
        let writer_thread = {
            let (closed, done) = (closed.clone(), done.clone());
            let (keys_rx, break_rx, binary_rx) = (self.keys_rx.clone(), self.break_rx.clone(), self.binary_rx.clone());
            let (line_rx, lines) = (self.line_rx.clone(), self.lines.clone());
            let (o, echo_tx) = (self.opts.clone(), self.screen_tx.clone());
            let (link, waker) = (self.link.clone(), self.waker.clone());
            std::thread::spawn(move || {
                enum Got {
                    Wire(Vec<u8>),
                    Keys(Vec<u8>),
                    Break,
                    Line(Output),
                    Stop,
                }
                let gone = || keys_rx.is_disconnected() || break_rx.is_disconnected();
                // Since when there has been something on its way out.
                let mut busy = None;
                loop {
                    if done.load(Ordering::Relaxed) || gone() {
                        closed.store(true, Ordering::Relaxed);
                        return None;
                    }
                    // Blocks until there is something to do: no timer while idle.
                    let got = flume::Selector::new()
                        .recv(&binary_rx, |b| b.map_or(Got::Stop, Got::Wire))
                        .recv(&keys_rx, |k| k.map_or(Got::Stop, Got::Keys))
                        .recv(&break_rx, |b| b.map_or(Got::Stop, |()| Got::Break))
                        .recv(&line_rx, |l| l.map_or(Got::Stop, Got::Line))
                        .recv(&stopped, |_| Got::Stop)
                        .wait();
                    let wire = match got {
                        // A channel closed: the tab or this session is over.
                        Got::Stop => {
                            closed.store(true, Ordering::Relaxed);
                            return None;
                        }
                        Got::Break => {
                            // SAFETY: tcsendbreak on a descriptor we own (0 = the default ~0.25-0.5 s).
                            unsafe { libc::tcsendbreak(writer.as_raw_fd(), 0) };
                            continue;
                        }
                        Got::Line(out) => {
                            lines.apply(out, &modem::Fd(writer.as_raw_fd()));
                            continue;
                        }
                        Got::Wire(wire) => wire,
                        Got::Keys(bytes) => {
                            // A transfer that just ended goes out whole before what is typed next.
                            let mut wire: Vec<u8> = binary_rx.try_iter().flatten().collect();
                            wire.extend(encode_keys(&o, &bytes));
                            if o.local_echo {
                                let _ = echo_tx.send(echo_bytes(&bytes));
                            }
                            wire
                        }
                    };
                    // A paced or held send takes its time, and the session types nothing
                    // of its own behind it: it is told while it lasts, what waits behind
                    // included, and woken up after a long one to look again.
                    link.set_sending(true);
                    let since = *busy.get_or_insert_with(std::time::Instant::now);
                    let sent = send_paced(&mut writer, &o, &wire, || gone() || done.load(Ordering::Relaxed));
                    if keys_rx.is_empty() {
                        link.set_sending(false);
                        busy = None;
                        if since.elapsed() >= crate::serial_fit::QUIET {
                            let _ = waker.send(crate::session::SessionEvent::Wakeup);
                        }
                    }
                    if let Err(e) = sent {
                        closed.store(true, Ordering::Relaxed);
                        return Some(e.to_string());
                    }
                }
            })
        };
        // Poll so a closed tab ends the loop, and sample the modem lines.
        let mut view = RxView::new(self.opts.clone());
        let mut reader = port;
        let fd = reader.as_raw_fd();
        let mut buf = vec![0u8; 8192];
        let mut failure = None;
        let every = modem::SAMPLE_EVERY;
        let mut sampled = std::time::Instant::now();
        loop {
            let mut pfd = libc::pollfd {
                fd,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            let r = unsafe { libc::poll(&mut pfd, 1, every.as_millis() as libc::c_int) };
            if closed.load(Ordering::Relaxed) {
                break;
            }
            if sampled.elapsed() >= every {
                self.lines.sample(&modem::Fd(fd));
                sampled = std::time::Instant::now();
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
                        if self.screen_tx.send(view.feed(&buf[..n])).is_err() {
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
        drop(stop);
        let writer_err = writer_thread.join().ok().flatten();
        // Whatever it left unsent is not going out any more.
        self.link.set_sending(false);
        self.lines.closed();
        failure.or(writer_err)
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
        let id = loop {
            if let Ok(SessionEvent::ZmodemPick(id)) = s.events.recv_timeout(Duration::from_millis(100)) {
                break id;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "{}", s.screen_text());
        };
        s.zmodem_answer(id, Some(vec![file]));
        wait("Files sent");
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

    // ---- V08 on virtual ports: pseudo-terminal pairs stand in for adapters.

    /// A pseudo-terminal pair: the master (the "device" side), the slave
    /// descriptor and its path.
    fn pty() -> (std::fs::File, std::fs::File, String) {
        let (mut master, mut slave) = (0, 0);
        // SAFETY: openpty fills two fds; ttyname returns a static buffer.
        unsafe {
            let null = std::ptr::null_mut();
            assert_eq!(
                libc::openpty(&mut master, &mut slave, null, null.cast(), null.cast()),
                0
            );
            let path = std::ffi::CStr::from_ptr(libc::ttyname(slave))
                .to_string_lossy()
                .to_string();
            (
                std::fs::File::from_raw_fd(master),
                std::fs::File::from_raw_fd(slave),
                path,
            )
        }
    }

    fn wait_until(what: &str, f: impl Fn() -> bool, s: &crate::session::Session) {
        let start = Instant::now();
        while !f() {
            assert!(start.elapsed() < Duration::from_secs(5), "{what}:\n{}", s.screen_text());
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// Bytes the master gets within `ms` milliseconds.
    fn read_for(master: &std::fs::File, ms: u64) -> Vec<u8> {
        use std::os::fd::AsRawFd;
        let mut got = Vec::new();
        let end = Instant::now() + Duration::from_millis(ms);
        let mut buf = [0u8; 4096];
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let mut p = libc::pollfd {
                fd: master.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: one valid pollfd.
            if unsafe { libc::poll(&mut p, 1, left.as_millis().max(1) as libc::c_int) } > 0 {
                match (&*master).read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => got.extend_from_slice(&buf[..n]),
                }
            }
        }
        got
    }

    fn up(s: &crate::session::Session) -> bool {
        s.link.load(std::sync::atomic::Ordering::Relaxed) == crate::session::LINK_UP
    }

    /// A rate termios doesn't list: drivers without IOSSIOSPEED (a pty)
    /// still get the exact rate.
    #[test]
    fn custom_baud_rates() {
        use std::os::fd::AsRawFd;
        let (_master, slave, path) = pty();
        let s = super::connect_session(path, 250_000, Default::default());
        wait_until("connected at 250000", || s.screen_text().contains("250000 baud"), &s);
        let mut tio: libc::termios = unsafe { std::mem::zeroed() };
        // SAFETY: valid descriptor and termios.
        assert_eq!(unsafe { libc::tcgetattr(slave.as_raw_fd(), &mut tio) }, 0);
        assert_eq!(unsafe { libc::cfgetospeed(&tio) }, 250_000);
        // A standard rate still goes through termios alone.
        drop(s);
        let (_m2, slave2, path2) = pty();
        let s = super::connect_session(path2, 57_600, Default::default());
        wait_until("connected at 57600", || s.screen_text().contains("57600 baud"), &s);
        assert_eq!(unsafe { libc::tcgetattr(slave2.as_raw_fd(), &mut tio) }, 0);
        assert_eq!(unsafe { libc::cfgetospeed(&tio) }, 57_600);
    }

    /// XOFF from the device holds what is typed until XON; neither byte is
    /// shown. A pty has no modem lines: the tab says so instead of guessing.
    #[test]
    fn xoff_holds_output_until_xon() {
        let (mut master, _slave, path) = pty();
        let opts = super::SerialOptions {
            flow: super::FlowControl::XonXoff,
            ..Default::default()
        };
        let s = super::connect_session(path, 115_200, opts);
        wait_until("connected", || up(&s), &s);
        let lines = s.serial_lines.clone().unwrap();
        wait_until("line state", || lines.snapshot().open, &s);
        assert_eq!(lines.snapshot().lines, None, "ptys report no modem lines");
        master.write_all(b"\x13").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        s.write(b"held\r".to_vec());
        assert!(read_for(&master, 400).is_empty(), "sent despite XOFF");
        master.write_all(b"\x11").unwrap();
        let got = read_for(&master, 1000);
        assert_eq!(got, b"held\r");
        master.write_all(b"after\r\n").unwrap();
        wait_until("output", || s.screen_text().contains("after"), &s);
        assert!(!s.screen_text().contains('\x13') && !s.screen_text().contains('\x11'));
    }

    /// Closing the tab while XOFF stalls a large paste discards what is still
    /// queued: nothing goes out once XON arrives.
    #[test]
    fn closing_during_a_stalled_write_discards_it() {
        let (mut master, _slave, path) = pty();
        let opts = super::SerialOptions {
            flow: super::FlowControl::XonXoff,
            ..Default::default()
        };
        let s = super::connect_session(path, 115_200, opts);
        wait_until("connected", || up(&s), &s);
        master.write_all(b"\x13").unwrap();
        std::thread::sleep(Duration::from_millis(100));
        s.write(vec![b'x'; 256 * 1024]);
        std::thread::sleep(Duration::from_millis(300));
        drop(s);
        std::thread::sleep(Duration::from_millis(600));
        master.write_all(b"\x11").unwrap();
        let got = read_for(&master, 500);
        assert!(got.is_empty(), "{} bytes left after closing", got.len());
    }

    /// While a paste is paced out the session knows that it is still on its
    /// way, and is woken up once all of it is out.
    #[test]
    fn a_paced_paste_is_on_its_way_until_it_is_out() {
        use crate::session::SessionEvent;
        let (master, _slave, path) = pty();
        let opts = super::SerialOptions {
            char_delay_ms: 20,
            ..Default::default()
        };
        let s = super::connect_session(path, 9600, opts);
        wait_until("connected", || up(&s), &s);
        assert!(!s.link.is_sending());
        // Some 800 ms, and a line behind it.
        s.write(vec![b'a'; 40]);
        s.write(b"b\r".to_vec());
        wait_until("sending", || s.link.is_sending(), &s);
        while s.events.try_recv().is_ok() {}
        let mut got = Vec::new();
        while got.len() < 42 {
            assert!(s.link.is_sending(), "{} bytes out", got.len());
            let chunk = read_for(&master, 100);
            got.extend(chunk);
        }
        wait_until("all of it out", || !s.link.is_sending(), &s);
        let end = Instant::now() + Duration::from_secs(2);
        let woken = std::iter::from_fn(|| s.events.recv_deadline(end).ok()).any(|e| matches!(e, SessionEvent::Wakeup));
        assert!(woken, "not woken up after the paste");
    }

    /// Unplugging during a paced write: the link drops at once, the tab waits
    /// for the device and the rest of the paste is not sent once it is back.
    /// A symlink stands for the `/dev/cu.*` name that comes and goes.
    #[test]
    fn device_goes_away_and_comes_back() {
        use crate::session::DownWait;
        let dir = std::env::temp_dir().join(crate::profiles::new_id("serial-replug"));
        std::fs::create_dir(&dir).unwrap();
        let link = dir.join("cu.virtual");
        let (master, slave, first) = pty();
        std::os::unix::fs::symlink(&first, &link).unwrap();
        let opts = super::SerialOptions {
            auto_reopen: true,
            char_delay_ms: 20,
            ..Default::default()
        };
        let s = super::connect_session(link.to_string_lossy().into_owned(), 9600, opts);
        wait_until("connected", || up(&s), &s);
        s.write(vec![b'a'; 200]);
        std::thread::sleep(Duration::from_millis(150));
        let sent = read_for(&master, 50).len();
        assert!(sent > 0 && sent < 200, "{sent} bytes before unplugging");
        // Unplug: the name goes away and so does the device.
        std::fs::remove_file(&link).unwrap();
        drop((master, slave));
        wait_until(
            "waiting for the device",
            || s.down_info().is_some_and(|d| d.wait == DownWait::Device && d.was_up),
            &s,
        );
        assert!(!s.serial_lines.as_ref().unwrap().snapshot().open);
        assert!(s.screen_text().contains("Waiting for"), "{}", s.screen_text());
        // Plug it back: at first the name is there but can't be opened as a port.
        std::fs::write(&link, b"").unwrap();
        wait_until("retrying", || s.screen_text().contains("isn't ready yet"), &s);
        std::thread::sleep(Duration::from_millis(600));
        assert_eq!(s.screen_text().matches("isn't ready yet").count(), 1);
        assert!(s.down_info().is_none(), "still trying: {}", s.screen_text());
        std::fs::remove_file(&link).unwrap();
        // Then it works (another pty behind the same name).
        let (mut master, _slave, second) = pty();
        std::os::unix::fs::symlink(&second, &link).unwrap();
        wait_until("reconnected", || up(&s), &s);
        let connections = || s.screen_text().matches("Connected").count();
        wait_until("a second message", || connections() == 2, &s);
        assert!(
            read_for(&master, 500).is_empty(),
            "the rest of the paste went to the new device"
        );
        master.write_all(b"back\r\n").unwrap();
        wait_until("output after replug", || s.screen_text().contains("back"), &s);
        s.write(b"ok\r".to_vec());
        let mut got = Vec::new();
        while !got.ends_with(b"ok\r") {
            let chunk = read_for(&master, 200);
            assert!(!chunk.is_empty(), "{got:?}");
            got.extend(chunk);
        }
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    /// Esc while waiting for the device stops waiting; R reconnects when the
    /// user chooses.
    #[test]
    fn stop_waiting_then_reconnect_by_hand() {
        use crate::session::DownWait;
        let dir = std::env::temp_dir().join(crate::profiles::new_id("serial-esc"));
        std::fs::create_dir(&dir).unwrap();
        let link = dir.join("cu.virtual");
        let opts = super::SerialOptions {
            auto_reopen: true,
            ..Default::default()
        };
        // Missing from the start: a failed open also waits when asked to.
        let s = super::connect_session(link.to_string_lossy().into_owned(), 9600, opts);
        wait_until(
            "waiting",
            || s.down_info().is_some_and(|d| d.wait == DownWait::Device && !d.was_up),
            &s,
        );
        s.write(b"\x1b".to_vec());
        wait_until(
            "choice",
            || s.down_info().is_some_and(|d| d.wait == DownWait::Choice),
            &s,
        );
        let (_master, _slave, path) = pty();
        std::os::unix::fs::symlink(&path, &link).unwrap();
        std::thread::sleep(Duration::from_millis(700));
        assert!(!up(&s), "Esc stopped waiting: no reconnection by itself");
        s.write(b"r".to_vec());
        wait_until("reconnected by hand", || up(&s), &s);
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
