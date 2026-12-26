//! Zmodem (`sz` / `rz` on the remote side), driven by the session's reader
//! thread. The protocol itself is the `zmodem2` crate.

use std::fs::File;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use zmodem2::{Action, Event, FileInfo, Position};

/// Start of a hex header: ZPAD ZPAD ZDLE 'B'.
const HEX: &[u8] = b"**\x18B";
/// Bytes `detect` needs to see: the header start plus the two-digit frame type.
pub const SIGNATURE_LEN: usize = 6;

/// Zmodem session abort: enough CANs to stop the peer, then backspaces to
/// erase them from a shell that is already back at its prompt.
pub const CANCEL: [u8; 20] = [
    0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8,
];

/// Why a transfer ended before its end.
enum Stopped {
    /// The other side cancelled it: there is nobody left to tell.
    ByPeer,
    /// Something failed here, or the user cancelled.
    Here(String),
}

impl From<String> for Stopped {
    fn from(e: String) -> Self {
        Stopped::Here(e)
    }
}

impl From<&str> for Stopped {
    fn from(e: &str) -> Self {
        Stopped::Here(e.into())
    }
}

/// A local failure (disk full, unreadable file…) must also stop the peer,
/// or it keeps pushing protocol bytes into the terminal.
fn cancel_peer_on_error<T>(res: Result<T, Stopped>, io: &mut Io) -> Result<T, String> {
    res.map_err(|stopped| match stopped {
        Stopped::ByPeer => tr!("the other side cancelled the transfer").into(),
        Stopped::Here(e) => {
            (io.write)(&CANCEL);
            e
        }
    })
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Detect {
    None,
    /// `sz` on the other side (ZRQINIT): we receive. Offset of the header.
    Receive(usize),
    /// `rz` on the other side (ZRINIT): we send.
    Send(usize),
}

impl Detect {
    pub fn is_receive(&self) -> bool {
        matches!(self, Detect::Receive(_))
    }
}

pub fn detect(buf: &[u8]) -> Detect {
    for (at, w) in buf.windows(HEX.len()).enumerate() {
        if w != HEX {
            continue;
        }
        match buf.get(at + 4..at + 6) {
            Some(b"00") => return Detect::Receive(at),
            Some(b"01") => return Detect::Send(at),
            _ => continue,
        }
    }
    Detect::None
}

/// Leaves out the requests (ZRQINIT of `sz`, ZRINIT of `rz`) repeated while
/// nobody answered: once refused, asking about them again would make no sense.
pub fn without_requests(mut buf: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(buf.len());
    while let Detect::Receive(at) | Detect::Send(at) = detect(buf) {
        // `sz` types "rz\r" before each header, for a shell without autostart.
        let before = &buf[..at];
        out.extend_from_slice(before.strip_suffix(b"rz\r").unwrap_or(before));
        // Type, four bytes of data and the CRC, all in hex; then the line end and XON.
        let mut end = at + HEX.len();
        end += buf[end..].iter().take(14).take_while(|b| b.is_ascii_hexdigit()).count();
        end += buf[end..]
            .iter()
            .take(3)
            .take_while(|b| matches!(**b & 0x7f, b'\r' | b'\n' | 0x11))
            .count();
        buf = &buf[end..];
    }
    out.extend_from_slice(buf);
    out
}

/// What the transfer needs from the session.
pub struct Io<'a> {
    pub read: &'a mut dyn FnMut(&mut [u8]) -> std::io::Result<usize>,
    pub write: &'a mut dyn FnMut(&[u8]),
    /// One-line progress shown in the terminal.
    pub status: &'a mut dyn FnMut(&str),
    pub cancelled: &'a dyn Fn() -> bool,
}

fn human(n: u64) -> String {
    crate::units::size(n)
}

/// Throttled progress line.
struct Progress {
    last: Instant,
    started: Instant,
}

impl Progress {
    fn new() -> Self {
        Self {
            last: Instant::now(),
            started: Instant::now(),
        }
    }

    fn line(&mut self, arrow: &str, name: &str, done: u64, total: Option<u64>, force: bool) -> Option<String> {
        if !force && self.last.elapsed().as_millis() < 150 {
            return None;
        }
        self.last = Instant::now();
        let speed = done as f64 / self.started.elapsed().as_secs_f64().max(0.001);
        let pct = total
            .filter(|t| *t > 0)
            .map(|t| format!(" {:>3}%", done * 100 / t))
            .unwrap_or_default();
        Some(format!(
            "{arrow} {name}{pct}  {} · {}/s",
            human(done),
            human(speed as u64)
        ))
    }
}

/// How long to wait for the end of the last header, and for the "OO" that
/// ends a session. What comes next is the shell's, and shown at once.
const LINE_END_WAIT: Duration = Duration::from_millis(300);
const OVER_AND_OUT_WAIT: Duration = Duration::from_secs(1);

/// Measures what the other side still sends after the last header (ZFIN):
/// its line end and, if it is the sender, "OO" (over and out). Returns how
/// many bytes of `b` that is, and whether nothing is missing.
fn trailer(b: &[u8], over_and_out: bool) -> (usize, bool) {
    let mut end = b.iter().take(2).take_while(|b| **b & 0x7f == b'\r').count();
    match b.get(end).map(|b| b & 0x7f) {
        None => return (0, false),
        Some(b'\n') => {
            end += 1;
            end += usize::from(b.get(end).is_some_and(|b| b & 0x7f == 0x11));
        }
        Some(_) => end = 0,
    }
    match &b[end..] {
        _ if !over_and_out => (end, true),
        [] | [b'O'] => (end, false),
        [b'O', b'O', ..] => (end + 2, true),
        _ => (end, true),
    }
}

/// Reads what is left of a session that has ended and returns what follows
/// it, for the terminal.
fn after_session(mut pending: Vec<u8>, io: &mut Io, over_and_out: bool) -> Vec<u8> {
    let wait = if over_and_out { OVER_AND_OUT_WAIT } else { LINE_END_WAIT };
    let until = Instant::now() + wait;
    let mut buf = [0u8; 1024];
    loop {
        let (end, complete) = trailer(&pending, over_and_out);
        if !complete && Instant::now() < until && !(io.cancelled)() {
            match (io.read)(&mut buf) {
                Ok(n) if n > 0 => {
                    pending.extend_from_slice(&buf[..n]);
                    continue;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                _ => {}
            }
        }
        pending.drain(..end);
        return pending;
    }
}

/// A cancelled transfer is over once nothing has come for this long…
const QUIET: Duration = Duration::from_millis(300);
/// …or at most after this time and these bytes.
const MAX_DISCARD_TIME: Duration = Duration::from_secs(10);
const MAX_DISCARD_BYTES: usize = 64 * 1024 * 1024;
/// More than the largest block of a file (8 KiB): so much without a Zmodem
/// mark is the output of something else.
const MAX_BLOCK: usize = 16 * 1024;

/// Finds the end of a transfer cut short. Every header and block of a file
/// carries a ZDLE, so what follows the last one (and the checksum after it)
/// is no longer the transfer but, say, the prompt of the shell.
struct InFlight {
    /// What came after the last mark.
    after: Vec<u8>,
    /// The last byte was a ZDLE.
    escaped: bool,
    /// Bytes of a header or checksum still to come.
    skip: usize,
    /// Size of the checksums, by the last header.
    crc: usize,
    /// A mark was just passed: line ends of headers, XON and the backspaces
    /// of an abort come before the text.
    edge: bool,
}

impl InFlight {
    fn new() -> Self {
        Self {
            after: Vec::new(),
            escaped: false,
            skip: 0,
            crc: 4,
            edge: true,
        }
    }

    fn feed(&mut self, bytes: &[u8]) {
        const ZDLE: u8 = 0x18;
        for &b in bytes {
            if std::mem::take(&mut self.escaped) {
                match b {
                    // Headers: binary with either checksum, and hex.
                    b'A' => (self.crc, self.skip) = (2, 7),
                    b'C' => (self.crc, self.skip) = (4, 9),
                    b'B' => self.skip = 14,
                    // End of a block: its checksum.
                    b'h'..=b'k' => self.skip = self.crc,
                    // An escaped byte, maybe of the above.
                    _ => self.skip = self.skip.saturating_sub(1),
                }
            } else if b == ZDLE {
                self.escaped = true;
                self.edge = true;
                self.after.clear();
            } else if self.skip > 0 {
                self.skip -= 1;
            } else if !(self.edge && matches!(b, b'\r' | b'\n' | 0x8a | 0x8d | 0x11 | 0x91 | 0x08)) {
                self.edge = false;
                self.after.push(b);
            }
        }
    }
}

/// After a transfer was cut short, discards what the other side had already
/// sent, until it goes quiet, and returns what came after it (the shell's
/// prompt), for the terminal. `read` must give up now and then
/// (`Interrupted`) when nothing comes.
pub fn discard_in_flight(read: &mut dyn FnMut(&mut [u8]) -> std::io::Result<usize>) -> Vec<u8> {
    let started = Instant::now();
    let mut last = started;
    let mut total = 0;
    let mut flight = InFlight::new();
    let mut buf = vec![0u8; 16 * 1024];
    while last.elapsed() < QUIET
        && started.elapsed() < MAX_DISCARD_TIME
        && total < MAX_DISCARD_BYTES
        && flight.after.len() <= MAX_BLOCK
    {
        match read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                flight.feed(&buf[..n]);
                total += n;
                last = Instant::now();
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
    flight.after
}

const MAX_RECEIVE_BYTES: u64 = 2 * 1024 * 1024 * 1024;
const MAX_RECEIVE_FILES: usize = 10_000;

fn is_bidi_control(c: char) -> bool {
    matches!(c, '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{200E}' | '\u{200F}' | '\u{061C}')
}

fn safe_name(raw: &[u8]) -> String {
    let s = String::from_utf8_lossy(raw);
    let mut base = s
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("")
        .chars()
        .filter(|&c| !c.is_control() && !is_bidi_control(c))
        .collect::<String>();
    if base.len() > 240 {
        let mut end = 240;
        while !base.is_char_boundary(end) {
            end -= 1;
        }
        base.truncate(end);
    }
    let base = base.trim().trim_start_matches('.');
    if base.is_empty() || base == "." || base == ".." {
        "file".into()
    } else {
        base.to_string()
    }
}

/// Atomically create a unique file in `dir` with `O_CREAT | O_EXCL` (never follows symlinks).
fn create_unique(dir: &Path, name: &str) -> Result<(File, PathBuf), String> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    let first = dir.join(name);
    match opts.open(&first) {
        Ok(f) => return Ok((f, first)),
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err(format!("{}: {e}", first.display()));
        }
        Err(_) => {}
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.to_string(), String::new()),
    };
    for i in 1..=10_000u32 {
        let p = dir.join(format!("{stem} ({i}){ext}"));
        match opts.open(&p) {
            Ok(f) => return Ok((f, p)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("{}: {e}", p.display())),
        }
    }
    Err(tr!("too many files with the same name").into())
}

/// Feed `pending` and read more when the engine is idle. Returns false at EOF.
fn refill(
    pending: &mut Vec<u8>,
    submit: &mut dyn FnMut(&[u8]) -> Result<usize, zmodem2::Error>,
    io: &mut Io,
) -> Result<(), String> {
    if pending.is_empty() {
        let mut buf = [0u8; 16 * 1024];
        let n = match (io.read)(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => return Ok(()),
            Err(e) => return Err(e.to_string()),
        };
        if n == 0 {
            return Err(tr!("the connection closed during the transfer").into());
        }
        pending.extend_from_slice(&buf[..n]);
    }
    let n = submit(pending).map_err(|e| format!("{e:?}"))?;
    pending.drain(..n);
    Ok(())
}

/// Receive files sent by `sz` into `dir`. Returns the files and any bytes
/// that came after the session (for the terminal).
pub fn receive(initial: &[u8], io: &mut Io, dir: &Path) -> Result<(Vec<PathBuf>, Vec<u8>), String> {
    let res = receive_inner(initial, io, dir);
    cancel_peer_on_error(res, io)
}

fn receive_inner(initial: &[u8], io: &mut Io, dir: &Path) -> Result<(Vec<PathBuf>, Vec<u8>), Stopped> {
    let mut rx = zmodem2::Receiver::with_flow_control(0, true).map_err(|e| format!("{e:?}"))?;
    let mut pending = initial.to_vec();
    let mut saved = Vec::new();
    let mut started = 0;
    let mut file: Option<(File, PathBuf, String, Option<u64>, u64)> = None;
    let mut total_received = 0u64;
    let mut progress = Progress::new();
    let cleanup = |file: &mut Option<(File, PathBuf, String, Option<u64>, u64)>| {
        if let Some((f, p, ..)) = file.take() {
            drop(f);
            let _ = std::fs::remove_file(p);
        }
    };
    loop {
        if (io.cancelled)() {
            rx.abort().ok();
            if let Action::WriteWire(b) = rx.poll() {
                (io.write)(b);
            }
            cleanup(&mut file);
            return Err(tr!("cancelled").into());
        }
        match rx.poll() {
            Action::WriteWire(b) => {
                let n = b.len();
                (io.write)(b);
                rx.wire_written(n);
            }
            Action::WriteFile(b) => {
                let n = b.len();
                total_received = total_received.saturating_add(n as u64);
                if total_received > MAX_RECEIVE_BYTES {
                    rx.abort().ok();
                    if let Action::WriteWire(w) = rx.poll() {
                        (io.write)(w);
                    }
                    cleanup(&mut file);
                    return Err(tr!("Zmodem transfer exceeds the maximum (2 GB)").into());
                }
                if let Some((f, _, name, total, done)) = file.as_mut() {
                    if let Err(e) = f.write_all(b) {
                        cleanup(&mut file);
                        return Err(e.to_string().into());
                    }
                    *done += n as u64;
                    if let Some(l) = progress.line("↓", name, *done, *total, false) {
                        (io.status)(&l);
                    }
                }
                if let Err(e) = rx.file_written(n) {
                    cleanup(&mut file);
                    return Err(format!("{e:?}").into());
                }
            }
            Action::Event(Event::FileStarted(info)) => {
                // The previous one never got its data (its header came again,
                // or the sender moved on): it is not left behind.
                cleanup(&mut file);
                started += 1;
                if started > MAX_RECEIVE_FILES {
                    rx.abort().ok();
                    if let Action::WriteWire(w) = rx.poll() {
                        (io.write)(w);
                    }
                    return Err(tr!("too many files in Zmodem transfer").into());
                }
                let name = safe_name(info.name);
                let (f, path) = create_unique(dir, &name)?;
                progress = Progress::new();
                file = Some((f, path, name, info.size.map(|s| s.get() as u64), 0));
            }
            Action::Event(Event::FileCompleted) => {
                if let Some((f, path, name, total, done)) = file.take() {
                    drop(f);
                    if let Some(l) = progress.line("↓", &name, done, total, true) {
                        (io.status)(&format!("{l}  ✓"));
                    }
                    saved.push(path);
                }
            }
            Action::Event(Event::SessionCompleted) => {
                // Ended without the rest of the file under way.
                cleanup(&mut file);
                // Events come before queued bytes: flush what is left.
                while let Action::WriteWire(b) = rx.poll() {
                    let n = b.len();
                    (io.write)(b);
                    rx.wire_written(n);
                }
                return Ok((saved, after_session(pending, io, true)));
            }
            Action::Event(Event::Aborted) => {
                cleanup(&mut file);
                return Err(Stopped::ByPeer);
            }
            Action::Idle => {
                if let Err(e) = refill(&mut pending, &mut |b| rx.submit_wire(b), io) {
                    cleanup(&mut file);
                    return Err(e.into());
                }
            }
            _ => {}
        }
    }
}

/// Send `files` to `rz`. Returns bytes that came after the session.
pub fn send(initial: &[u8], io: &mut Io, files: &[PathBuf]) -> Result<Vec<u8>, String> {
    let res = send_inner(initial, io, files);
    cancel_peer_on_error(res, io)
}

/// Blocks (1 KiB) sent before waiting for the peer to acknowledge them, for
/// peers that take them without pause: at the start, and the most it grows to.
const WINDOW: usize = 128;
const MAX_WINDOW: usize = 2048;
/// A window acknowledged sooner than this doubles the next ones. Waiting for
/// each caps the speed at one window per round trip; a slow line (serial)
/// takes longer than this and keeps the first, so ⌃C still stops it soon.
const GROW_BELOW: Duration = Duration::from_millis(500);
/// Lets a benchmark compare with a window that doesn't grow.
#[cfg(test)]
pub(crate) static FIXED_WINDOW: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn next_window(window: usize, sent: u64, took: Duration) -> usize {
    #[cfg(test)]
    if FIXED_WINDOW.load(std::sync::atomic::Ordering::Relaxed) {
        return window;
    }
    // Only a full window says how the link copes with it.
    if sent >= window as u64 * 1024 && took < GROW_BELOW {
        (window * 2).min(MAX_WINDOW)
    } else {
        window
    }
}

fn send_inner(initial: &[u8], io: &mut Io, files: &[PathBuf]) -> Result<Vec<u8>, Stopped> {
    let mut tx = zmodem2::Sender::new().map_err(|e| format!("{e:?}"))?;
    // The sender applies this only to peers advertising full streaming.
    let mut window = WINDOW;
    tx.set_streaming_window(window);
    // Where the window under way started in the file, and when.
    let mut started: Option<(u64, Instant)> = None;
    let mut waited = false;
    let mut pending = initial.to_vec();
    let mut queue: std::collections::VecDeque<PathBuf> = files.iter().cloned().collect();
    let mut current: Option<(File, String, u64, u64)> = None;
    let mut want_next = true;
    let mut backpressured = false;
    let mut finishing = false;
    let mut progress = Progress::new();
    let mut read_buf = Vec::new();
    loop {
        if (io.cancelled)() {
            tx.abort();
            if let Action::WriteWire(b) = tx.poll() {
                (io.write)(b);
            }
            return Err(tr!("cancelled").into());
        }
        // Offer the next file (or finish) as soon as the engine accepts it.
        if want_next {
            backpressured = false;
            match queue.front() {
                Some(path) => {
                    let f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
                    let meta = f.metadata().map_err(|e| e.to_string())?;
                    let size = u32::try_from(meta.len()).map_err(|_| tr!("Zmodem doesn't support files over 4 GB"))?;
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let mut info = FileInfo::new(name.as_bytes(), Some(Position::new(size)));
                    if let Ok(m) = meta
                        .modified()
                        .map(|t| t.duration_since(std::time::UNIX_EPOCH).unwrap_or_default())
                    {
                        info = info.with_modified(m.as_secs().min(u32::MAX as u64) as u32);
                    }
                    match tx.start_file(info) {
                        Ok(()) => {
                            queue.pop_front();
                            progress = Progress::new();
                            current = Some((f, name, meta.len(), 0));
                            want_next = false;
                        }
                        Err(zmodem2::Error::Backpressure) => backpressured = true,
                        Err(e) => return Err(format!("{e:?}").into()),
                    }
                }
                None if !finishing => match tx.finish() {
                    Ok(()) => {
                        finishing = true;
                        want_next = false;
                    }
                    Err(zmodem2::Error::Backpressure) => backpressured = true,
                    Err(e) => return Err(format!("{e:?}").into()),
                },
                None => want_next = false,
            }
        }
        match tx.poll() {
            Action::WriteWire(b) => {
                let n = b.len();
                (io.write)(b);
                tx.wire_written(n);
            }
            Action::ReadFile { offset, max_len } => {
                let Some((f, name, total, done)) = current.as_mut() else {
                    return Err(tr!("data request without a file").into());
                };
                let at = offset.get() as u64;
                if waited || started.is_none() {
                    // The first block after an acknowledgement.
                    if let Some((from, since)) = started {
                        window = next_window(window, at.saturating_sub(from), since.elapsed());
                        tx.set_streaming_window(window);
                    }
                    started = Some((at, Instant::now()));
                    waited = false;
                }
                f.seek(SeekFrom::Start(at)).map_err(|e| e.to_string())?;
                read_buf.resize(max_len, 0);
                let n = f.read(&mut read_buf).map_err(|e| e.to_string())?;
                *done = at + n as u64;
                if let Some(l) = progress.line("↑", name, *done, Some(*total), false) {
                    (io.status)(&l);
                }
                tx.submit_file(&read_buf[..n]).map_err(|e| format!("{e:?}"))?;
            }
            Action::Event(Event::FileCompleted) => {
                if let Some((_, name, total, _)) = current.take()
                    && let Some(l) = progress.line("↑", &name, total, Some(total), true)
                {
                    (io.status)(&format!("{l}  ✓"));
                }
                started = None;
                want_next = true;
            }
            Action::Event(Event::SessionCompleted) => {
                // Events come before queued bytes: send the final "OO".
                while let Action::WriteWire(b) = tx.poll() {
                    let n = b.len();
                    (io.write)(b);
                    tx.wire_written(n);
                }
                return Ok(after_session(pending, io, false));
            }
            Action::Event(Event::Aborted) => return Err(Stopped::ByPeer),
            Action::Idle if !want_next || backpressured => {
                waited = true;
                refill(&mut pending, &mut |b| tx.submit_wire(b), io)?;
            }
            _ => {}
        }
    }
}

/// Where received files go (never falls back to $HOME or CWD).
pub fn download_dir() -> PathBuf {
    std::env::var_os("CEFIRO_TERMINAL_ZMODEM_DIR")
        .map(PathBuf::from)
        .or_else(dirs::download_dir)
        .unwrap_or_else(|| {
            let d = std::env::temp_dir().join("cefiro-terminal-zmodem");
            let _ = std::fs::create_dir_all(&d);
            d
        })
}

/// A hex header of type `kind` with its four bytes at zero, as a peer sends
/// it.
#[cfg(test)]
pub(crate) fn hex_header(kind: u8, line_end: &[u8]) -> Vec<u8> {
    let mut crc = 0u16;
    for b in [kind, 0, 0, 0, 0] {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    [format!("**\x18B{kind:02x}00000000{crc:04x}").as_bytes(), line_end].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeated_requests_are_left_out() {
        const REQUEST: &[u8] = b"rz\r**\x18B00000000000000\r\x8a\x11";
        let mut buf = b"before ".to_vec();
        buf.extend_from_slice(REQUEST);
        buf.extend_from_slice(REQUEST);
        buf.extend_from_slice(b"$ ls 0a1b");
        assert_eq!(without_requests(&buf), b"before $ ls 0a1b");
        assert_eq!(without_requests(b"plain **text"), b"plain **text");
        // Cut short: nothing after it to show.
        assert_eq!(without_requests(&REQUEST[..12]), b"");
    }

    /// The window grows only when a full one is acknowledged quickly.
    #[test]
    fn send_window_grows_on_fast_links_only() {
        let (full, fast) = (WINDOW as u64 * 1024, Duration::from_millis(100));
        assert_eq!(next_window(WINDOW, full, fast), WINDOW * 2);
        assert_eq!(next_window(WINDOW, full - 1, fast), WINDOW);
        // 128 KiB at 115200 baud: some 11 s.
        assert_eq!(next_window(WINDOW, full, Duration::from_secs(11)), WINDOW);
        assert_eq!(next_window(MAX_WINDOW, full * 100, fast), MAX_WINDOW);
    }

    #[test]
    fn detection() {
        assert_eq!(detect(b"rz\r**\x18B00000000000000\r\x8a\x11"), Detect::Receive(3));
        assert_eq!(detect(b"**\x18B0100000023be50\r\x8a\x11"), Detect::Send(0));
        assert_eq!(detect(b"hola **B00"), Detect::None);
        assert_eq!(safe_name(b"../../etc/passwd"), "passwd");
        assert_eq!(safe_name(b".."), "file");
        assert_eq!(safe_name(b".zshenv"), "zshenv");
        assert_eq!(safe_name(b"..\\..\\evil\x1b[31m.txt"), "evil[31m.txt");
    }

    /// The header and metadata of a file, as `sz` sends them.
    fn zfile(name: &str, size: u32) -> Vec<u8> {
        let mut tx = zmodem2::Sender::new().unwrap();
        if let Action::WriteWire(b) = tx.poll() {
            let n = b.len();
            tx.wire_written(n);
        }
        tx.start_file(FileInfo::new(name.as_bytes(), Some(Position::new(size))))
            .unwrap();
        tx.submit_wire(b"**\x18B0100000023be50\r\x8a\x11").unwrap();
        match tx.poll() {
            Action::WriteWire(b) => b.to_vec(),
            a => panic!("{a:?}"),
        }
    }

    /// Reads one chunk at a time; then nothing comes.
    fn reads(chunks: Vec<Vec<u8>>) -> impl FnMut(&mut [u8]) -> std::io::Result<usize> {
        let mut chunks = chunks.into_iter();
        move |b| match chunks.next() {
            Some(c) => {
                b[..c.len()].copy_from_slice(&c);
                Ok(c.len())
            }
            None => {
                std::thread::sleep(Duration::from_millis(20));
                Err(std::io::ErrorKind::Interrupted.into())
            }
        }
    }

    type Received = Result<(Vec<PathBuf>, Vec<u8>), String>;

    /// Receives what `chunks` has; returns that and the files left behind.
    fn received(chunks: Vec<Vec<u8>>) -> (Received, Vec<String>) {
        let dir = std::env::temp_dir().join(crate::profiles::new_id("zmodem-in"));
        std::fs::create_dir(&dir).unwrap();
        let mut io = Io {
            read: &mut reads(chunks),
            write: &mut |_| {},
            status: &mut |_| {},
            cancelled: &|| false,
        };
        let res = receive(&hex_header(0, b"\r\x8a\x11"), &mut io, &dir);
        let files = std::fs::read_dir(&dir)
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        std::fs::remove_dir_all(dir).unwrap();
        (res, files)
    }

    /// The line end of the last header and "OO" are not shown, in whatever
    /// pieces they come; what follows is, and at once.
    #[test]
    fn the_end_of_a_download_leaves_nothing_before_the_prompt() {
        let end = |chunks: &[&[u8]]| {
            let mut all = vec![zfile("y.txt", 0), hex_header(11, b"\r\x8a\x11")];
            all.extend(chunks.iter().map(|c| c.to_vec()));
            let t = Instant::now();
            let rest = received(all).0.unwrap().1;
            (rest, t.elapsed())
        };
        let zfin = hex_header(8, b"");
        let whole = [zfin.as_slice(), b"\r\x8aOO$ "].concat();
        let cases: [&[&[u8]]; 6] = [
            &[&whole],
            &[&zfin, b"\r", b"\x8a", b"O", b"O$ "],
            &[&zfin, b"\r\x8a", b"OO$ "],
            &[&zfin, b"\r\n\x11", b"OO$ "],
            // Without "OO".
            &[&zfin, b"\r\x8a", b"$ "],
            &[&zfin, b"\r\x8a$ "],
        ];
        for chunks in cases {
            let (rest, took) = end(chunks);
            assert_eq!(rest, b"$ ", "{chunks:?}");
            assert!(took < Duration::from_millis(900), "{took:?}");
        }
        assert_eq!(end(&[&zfin, b"\r\x8a", b"Oh"]).0, b"Oh");
        // Nothing else comes: it does not wait for ever.
        let (rest, took) = end(&[&zfin, b"\r\x8a"]);
        assert_eq!(rest, b"");
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn the_end_of_an_upload_leaves_nothing_before_the_prompt() {
        for tail in [&[&b"\r\x8a$ "[..]][..], &[b"\r\x8a", b"$ "], &[b"\r", b"\x8a$ "]] {
            let mut chunks = vec![hex_header(8, b"")];
            chunks.extend(tail.iter().map(|c| c.to_vec()));
            let mut read = reads(chunks);
            let mut io = Io {
                read: &mut read,
                write: &mut |_| {},
                status: &mut |_| {},
                cancelled: &|| false,
            };
            let mut shown = send(b"**\x18B0100000023be50\r\x8a\x11", &mut io, &[]).unwrap();
            // The rest reaches the terminal by itself.
            let mut b = [0u8; 16];
            while let Ok(n) = read(&mut b) {
                shown.extend_from_slice(&b[..n]);
            }
            assert_eq!(shown, b"$ ", "{tail:?}");
        }
    }

    /// A header announced again, or a sender that never sends the data,
    /// leaves no empty files; every file announced counts for the limit.
    #[test]
    fn announced_files_without_data_are_not_left_behind() {
        let zeof = hex_header(11, b"\r\x8a\x11");
        let zfin = hex_header(8, b"\r\x8aOO");
        let (res, files) = received(vec![zfile("z.txt", 0), zfile("z.txt", 0), zeof, zfin.clone()]);
        assert_eq!(res.unwrap().0.len(), 1);
        assert_eq!(files, ["z.txt"]);
        let mut chunks: Vec<_> = (0..30).map(|i| zfile(&format!("x{i}"), 10)).collect();
        chunks.push(zfin);
        let (res, files) = received(chunks);
        assert_eq!(res.unwrap().0.len(), 0);
        assert!(files.is_empty(), "{files:?}");

        let chunks = vec![zfile("x", 10); MAX_RECEIVE_FILES + 1];
        let (res, files) = received(chunks);
        assert!(res.unwrap_err().contains("too many files"));
        assert!(files.is_empty(), "{files:?}");
    }

    /// Only what fails on this side is answered with the abort: the shell of
    /// a peer that has cancelled is back already, and would get it as text.
    #[test]
    fn only_a_failure_here_cancels_the_other_side() {
        /// Why a download ended, and whether the abort was sent.
        fn stopped(read: &mut dyn FnMut(&mut [u8]) -> std::io::Result<usize>, dir: &Path) -> (String, bool) {
            let mut sent = Vec::new();
            let mut io = Io {
                read,
                write: &mut |b: &[u8]| sent.extend_from_slice(b),
                status: &mut |_| {},
                cancelled: &|| false,
            };
            let why = receive(&hex_header(0, b"\r\x8a\x11"), &mut io, dir).unwrap_err();
            (why, sent.ends_with(&CANCEL))
        }
        let dir = std::env::temp_dir().join(crate::profiles::new_id("zmodem-stop"));
        std::fs::create_dir(&dir).unwrap();
        // ZABORT from the other side.
        let (why, cancelled) = stopped(&mut reads(vec![hex_header(7, b"\r\x8a\x11")]), &dir);
        assert_eq!(why, "the other side cancelled the transfer");
        assert!(!cancelled);
        // The connection closes.
        let (why, cancelled) = stopped(&mut |_| Ok(0), &dir);
        assert_eq!(why, "the connection closed during the transfer");
        assert!(cancelled);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn what_follows_a_cancelled_transfer_is_kept() {
        let block = |end: &[u8]| [b"text of a file\r\n".repeat(60).as_slice(), end].concat();
        let after = |chunks: Vec<Vec<u8>>| {
            let t = Instant::now();
            let rest = discard_in_flight(&mut reads(chunks));
            assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
            String::from_utf8(rest).unwrap()
        };
        // Blocks with a CRC of 32 bits, one of whose bytes is escaped.
        assert_eq!(after(vec![block(b"\x18iABCD"), block(b"\x18hA\x18XCD\r\n$ ")]), "$ ");
        assert_eq!(after(vec![block(b"\x18i"), b"AB".to_vec(), b"CD$ ".to_vec()]), "$ ");
        // Of 16 bits, by the header of the data.
        assert_eq!(after(vec![b"*\x18A\x0a\0\0\0\0AB".to_vec(), block(b"\x18kAB$ ")]), "$ ");
        // The other side aborts too, and says why.
        let abort = [&CANCEL[..], b"\r\nTransfer incomplete\r\n$ "].concat();
        assert_eq!(after(vec![block(&abort)]), "Transfer incomplete\r\n$ ");
        assert_eq!(after(vec![hex_header(0, b"\r\x8a\x11$ ")]), "$ ");
        assert_eq!(after(vec![]), "");
        // Output that is no transfer is not held back until it stops.
        let flood = vec![b"y\r\n".repeat(1000); 100];
        let mut read = reads(flood);
        let shown = discard_in_flight(&mut read);
        assert!(
            shown.len() > MAX_BLOCK && shown.len() < 2 * MAX_BLOCK,
            "{}",
            shown.len()
        );
        assert!(read(&mut [0u8; 4096]).is_ok());
    }
}

/// Against real rsz/rrz (`cargo install rzsz`), through a local shell.
/// CEFIRO_TERMINAL_RZSZ_BIN = folder with rsz and rrz.
#[cfg(test)]
mod real {
    use std::time::{Duration, Instant};

    use crate::profiles::LocalOpts;
    use crate::session::{GridSize, Session, SessionEvent};

    fn screen(s: &Session) -> String {
        s.screen_text()
    }

    fn run(cmd: &str) -> Session {
        let opts = LocalOpts {
            shell: Some("/bin/sh".into()),
            args: vec!["-c".into(), cmd.into()],
            ..Default::default()
        };
        Session::local_shell(GridSize { cols: 100, rows: 30 }, &opts).unwrap()
    }

    fn wait(s: &Session, needle: &str) {
        let start = Instant::now();
        while !screen(s).contains(needle) {
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "esperando {needle:?}:\n{}",
                screen(s)
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    #[test]
    #[ignore]
    fn with_rzsz() {
        let bin = std::env::var("CEFIRO_TERMINAL_RZSZ_BIN").unwrap();
        let base = std::env::temp_dir().join(format!("cefiro-terminal-zmodem-{}", std::process::id()));
        let (remote, local) = (base.join("remoto"), base.join("local"));
        std::fs::create_dir_all(&remote).unwrap();
        std::fs::create_dir_all(&local).unwrap();
        unsafe { std::env::set_var("CEFIRO_TERMINAL_ZMODEM_DIR", &local) };
        let data: Vec<u8> = (0..1_500_000u32)
            .map(|i| (i.wrapping_mul(2654435761) >> 13) as u8)
            .collect();
        std::fs::write(remote.join("datos ñ.bin"), &data).unwrap();

        // Remote `sz`: Cefiro Terminal receives into CEFIRO_TERMINAL_ZMODEM_DIR.
        let s = run(&format!(
            "cd '{}' && '{bin}/rsz' 'datos ñ.bin'; echo FIN-SZ; sleep 5",
            remote.display()
        ));
        wait(&s, "Return to accept");
        s.write(vec![b'\r']);
        wait(&s, "FIN-SZ");
        assert!(screen(&s).contains("Zmodem: received in"), "{}", screen(&s));
        assert_eq!(std::fs::read(local.join("datos ñ.bin")).unwrap(), data);

        // Remote `rz`: Cefiro Terminal asks for files, then sends them.
        let up = base.join("subir.txt");
        std::fs::write(&up, "hola desde Cefiro Terminal\n".repeat(5000)).unwrap();
        let s = run(&format!(
            "cd '{}' && '{bin}/rrz'; echo FIN-RZ; sleep 5",
            remote.display()
        ));
        let start = Instant::now();
        let id = loop {
            if let Ok(SessionEvent::ZmodemPick(id)) = s.events.recv_timeout(Duration::from_millis(100)) {
                break id;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "sin petición de archivos:\n{}",
                screen(&s)
            );
        };
        s.zmodem_answer(id, Some(vec![up.clone()]));
        wait(&s, "FIN-RZ");
        assert!(screen(&s).contains("sent"), "{}", screen(&s));
        assert_eq!(
            std::fs::read(remote.join("subir.txt")).unwrap(),
            std::fs::read(&up).unwrap()
        );

        // ⌃C in the middle of a big download cancels it; the shell carries on.
        let big: Vec<u8> = (0..60_000_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(remote.join("grande.bin"), &big).unwrap();
        let s = run(&format!(
            "cd '{}' && '{bin}/rsz' grande.bin; echo FIN-CANCEL; sleep 5",
            remote.display()
        ));
        wait(&s, "Return to accept");
        s.write(vec![b'\r']);
        wait(&s, "grande.bin");
        s.write(vec![0x03]);
        wait(&s, "FIN-CANCEL");
        assert!(screen(&s).contains("cancel"), "{}", screen(&s));
        assert!(!local.join("grande.bin").exists(), "el archivo a medias se borra");
        let _ = std::fs::remove_dir_all(&base);
    }
}
