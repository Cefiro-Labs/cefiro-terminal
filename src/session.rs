//! A terminal session: an emulated screen (`libghostty-vt`) fed by a byte
//! stream from some backend (local PTY, SSH, Telnet, serial). Remote
//! backends report their connection state (`Link`) and, while it is down,
//! why and what they wait for (`DownInfo`).

use std::io::{Read, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use portable_pty::{CommandBuilder, MasterPty, PtySize, native_pty_system};

use crate::vt::{CursorShape, PROGRAM_RESET, ProgressReport, SemanticPromptEvent, Terminal, TerminalCallbacks};

/// Safety ceiling for synchronized output (DEC 2026): past this, frames render anyway.
const RENDER_HOLD_CEILING: Duration = Duration::from_millis(150);

/// Events the UI may leave waiting before the reader stops taking output.
/// A program flooding titles, bells or progress reports while the window is
/// busy then waits on its own output (a full PTY, the SSH window) instead of
/// growing the queue; nothing is dropped and the order stays.
pub(crate) const UI_QUEUE_LIMIT: usize = 4096;

/// Messages waiting for the backend beyond which the terminal's own replies
/// (to DA, DSR, color queries…) are dropped: a remote flooding queries over a
/// stalled link would otherwise grow the queue without end. What the user
/// types is never dropped.
pub(crate) const REPLY_QUEUE_LIMIT: usize = 1024;

/// True while a DEC 2026 hold is active and still under [`RENDER_HOLD_CEILING`].
fn render_hold_active(hold: &AtomicBool, since: &Mutex<Option<Instant>>) -> bool {
    hold.load(Ordering::Acquire)
        && since
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_some_and(|t| t.elapsed() < RENDER_HOLD_CEILING)
}

/// Coalesced on-demand watchdog for synchronized output (DEC 2026): spawns at
/// most one timer task on the shared Tokio runtime while holds are occurring,
/// waking the UI if a hold outlives [`RENDER_HOLD_CEILING`].
fn arm_render_hold_watchdog(
    hold: Arc<AtomicBool>,
    since: Arc<Mutex<Option<Instant>>>,
    armed: Arc<AtomicBool>,
    ui: flume::Sender<SessionEvent>,
) {
    if armed.swap(true, Ordering::AcqRel) {
        return;
    }
    crate::ssh::runtime().spawn(async move {
        loop {
            if ui.is_disconnected() {
                armed.store(false, Ordering::Release);
                break;
            }
            let target = if hold.load(Ordering::Acquire) {
                *since.lock().unwrap_or_else(|e| e.into_inner())
            } else {
                None
            };
            let Some(start) = target else {
                armed.store(false, Ordering::Release);
                if hold.load(Ordering::Acquire) && !armed.swap(true, Ordering::AcqRel) {
                    continue;
                }
                break;
            };
            let deadline = start + RENDER_HOLD_CEILING + Duration::from_millis(5);
            if let Some(wait) = deadline.checked_duration_since(Instant::now()) {
                tokio::time::sleep(wait).await;
            }
            let current = if hold.load(Ordering::Acquire) {
                *since.lock().unwrap_or_else(|e| e.into_inner())
            } else {
                None
            };
            if current == Some(start) {
                let sent = ui.send(SessionEvent::Wakeup).is_ok();
                armed.store(false, Ordering::Release);
                if !sent {
                    break;
                }
                let newer =
                    hold.load(Ordering::Acquire) && *since.lock().unwrap_or_else(|e| e.into_inner()) != Some(start);
                if newer && !armed.swap(true, Ordering::AcqRel) {
                    continue;
                }
                break;
            }
        }
    });
}

/// Events the UI cares about.
#[derive(Debug)]
pub enum SessionEvent {
    /// New content to draw.
    Wakeup,
    Title(String),
    Bell,
    /// Remote/local program wrote text to the clipboard via OSC 52, with the
    /// pane's clipboard policy at that moment.
    SetClipboard(crate::vt::ClipboardWrite),
    /// The VM keyboard can't type all the text. Never include clipboard contents.
    PasteUnrepresentable,
    /// Desktop notification (OSC 9 / OSC 777).
    Notify {
        title: String,
        body: String,
    },
    /// Progress bar report (ConEmu OSC 9;4).
    Progress(ProgressReport),
    ProgramStatus(crate::program_status::Report),
    /// Semantic prompt lifecycle event (OSC 133 A/B/C/D).
    SemanticPrompt(SemanticPromptEvent),
    /// The process or connection on the other side is gone.
    Exited,
    /// `rz` started on the other side: pick files to send
    /// (answer with `Session::zmodem_answer`, giving back this number).
    ZmodemPick(u64),
}

/// The sessions with a log open.
static LOGGING: Mutex<Vec<std::sync::Weak<Shared>>> = Mutex::new(Vec::new());

/// Close every session log, whose text is already in its file: quitting the
/// app doesn't drop the sessions.
pub fn close_logs() {
    let open = std::mem::take(&mut *LOGGING.lock().unwrap_or_else(|e| e.into_inner()));
    for shared in open.iter().filter_map(std::sync::Weak::upgrade) {
        shared.log.lock().unwrap_or_else(|e| e.into_inner()).take();
    }
}

/// The login script of a session and its run on the connection there is now.
struct Login {
    steps: Vec<crate::script::Step>,
    /// The link whose connections it follows.
    link: Link,
    /// The connection the run is for ([`LinkState::connection`]).
    connection: u64,
    /// `None` once it is over ([`crate::script::Runner::over`]) or the link
    /// dropped.
    run: Option<crate::script::Runner>,
}

impl Login {
    /// The run that still goes on, if any. A new connection starts one from
    /// the first step; a drop of the link ends it, as its last step and its
    /// time limit do, so that no step is left waiting for a text that
    /// something else may print later.
    fn running(&mut self) -> Option<&mut crate::script::Runner> {
        let connection = self.link.connection();
        if std::mem::replace(&mut self.connection, connection) != connection {
            self.run = crate::script::Runner::new(&self.steps).ok();
        }
        let down = self.link.load(Ordering::Acquire) == LINK_DOWN;
        if down || self.run.as_ref().is_some_and(|r| r.over(Instant::now())) {
            self.run = None;
        }
        self.run.as_mut()
    }
}

/// State shared between the UI and the reader thread.
#[derive(Default)]
struct Shared {
    script: std::sync::Mutex<Option<Login>>,
    /// Recent output, so a script set just after start still sees the prompt.
    recent: std::sync::Mutex<Vec<u8>>,
    setup_done: std::sync::atomic::AtomicBool,
    zmodem_active: std::sync::atomic::AtomicBool,
    zmodem_cancel: std::sync::atomic::AtomicBool,
    /// Since when the user is being asked to accept an incoming Zmodem
    /// transfer.
    zmodem_confirm: std::sync::Mutex<Option<Instant>>,
    /// The question of [`ask`] waiting for its answer; 0 if there is none.
    zmodem_asking: std::sync::atomic::AtomicU64,
    /// Session log on disk, when the profile asks for one.
    log: std::sync::Mutex<Option<crate::term_options::SessionLog>>,
    /// Where file transfers write (see [`Session::set_binary_out`]).
    binary_out: std::sync::OnceLock<flume::Sender<Vec<u8>>>,
    /// The backend's own queue of typed bytes (see [`Session::watch_backlog`]).
    backlog: Arc<std::sync::OnceLock<flume::WeakSender<Vec<u8>>>>,
    /// Reads from the backend shown so far.
    reads: std::sync::atomic::AtomicU64,
    /// Writes from the user so far, and `reads` at the last one.
    writes: std::sync::atomic::AtomicU64,
    reads_at_write: std::sync::atomic::AtomicU64,
}

impl Shared {
    /// The login script is still running on this connection.
    fn script_running(&self) -> bool {
        let mut script = self.script.lock().unwrap_or_else(|e| e.into_inner());
        script.as_mut().and_then(Login::running).is_some()
    }

    /// Bytes of a file transfer, to send exactly as they are.
    fn send_binary(&self, to_backend: &flume::Sender<BackendMsg>, bytes: &[u8]) {
        match self.binary_out.get() {
            Some(tx) => {
                let _ = tx.send(bytes.to_vec());
            }
            None => {
                let _ = to_backend.send(BackendMsg::Data(bytes.to_vec()));
            }
        }
    }
}

/// Size of the terminal grid in cells.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GridSize {
    pub cols: u16,
    pub rows: u16,
}

impl GridSize {
    /// A serial link has no standard guest resize message: this is typed in
    /// the guest's shell, by the user or where `serial_fit` says it is safe.
    pub fn guest_resize_command(self) -> String {
        format!("stty rows {} cols {}", self.rows, self.cols)
    }
}

/// Messages for the writer thread.
pub enum BackendMsg {
    Data(Vec<u8>),
    /// The session is gone: release the backend so the connection/process ends.
    Close,
}

/// Connection state of a remote session, shared with its backend thread.
pub type Link = Arc<LinkState>;

#[derive(Default)]
pub struct LinkState {
    state: std::sync::atomic::AtomicU8,
    generation: std::sync::atomic::AtomicU64,
    pub refreshed: Mutex<Option<Instant>>,
    pub history: Mutex<std::collections::VecDeque<(Instant, u8)>>,
    shell_size: Mutex<(ShellSize, Option<GridSize>)>,
    /// The other end is a serial line, which never learns the pane's size.
    serial_line: AtomicBool,
    /// Connections tried after a drop (see [`LinkState::connection`]).
    connections: std::sync::atomic::AtomicU64,
    /// The backend is still writing out what was typed (see
    /// [`LinkState::set_sending`]).
    sending: AtomicBool,
    /// Where the backend writes its output (see [`Session::watch_screen`]).
    screen: std::sync::OnceLock<flume::WeakSender<Vec<u8>>>,
}
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum ShellSize {
    #[default]
    Unknown,
    Pending,
    Confirmed(GridSize),
    Unavailable,
}
impl LinkState {
    pub fn load(&self, order: Ordering) -> u8 {
        self.state.load(order)
    }
    pub fn epoch(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }
    /// Which connection this is. It changes when a link that was down is
    /// tried again, and not while one attempt goes from connecting to up.
    pub fn connection(&self) -> u64 {
        self.connections.load(Ordering::Acquire)
    }
    /// A backend that takes its time to write out what is typed (a serial
    /// port that paces a paste) says so while it does: anything typed
    /// meanwhile only reaches the other side after all of it.
    pub fn set_sending(&self, on: bool) {
        self.sending.store(on, Ordering::Release);
    }
    pub fn is_sending(&self) -> bool {
        self.sending.load(Ordering::Acquire)
    }
    /// How long this connection has been up (or was, until the link is set
    /// down); `None` if it never was.
    pub fn up_for(&self) -> Option<Duration> {
        let history = self.history.lock().unwrap_or_else(|e| e.into_inner());
        let (since, state) = history.back()?;
        (*state == LINK_UP).then(|| since.elapsed())
    }
    pub fn inventory_updated(&self) {
        *self.refreshed.lock().unwrap_or_else(|e| e.into_inner()) = Some(Instant::now());
    }
    pub fn is_serial_line(&self) -> bool {
        self.serial_line.load(Ordering::Relaxed)
    }
    pub fn set_serial_line(&self, on: bool) {
        self.serial_line.store(on, Ordering::Relaxed);
    }
    pub fn shell(&self) -> ShellSize {
        self.shell_size.lock().unwrap_or_else(|e| e.into_inner()).0
    }
    pub fn last_confirmed(&self) -> Option<GridSize> {
        self.shell_size.lock().unwrap_or_else(|e| e.into_inner()).1
    }
    pub fn set_shell(&self, size: ShellSize) {
        let mut state = self.shell_size.lock().unwrap_or_else(|e| e.into_inner());
        state.0 = size;
        match size {
            ShellSize::Confirmed(g) => state.1 = Some(g),
            ShellSize::Unknown => state.1 = None,
            _ => {}
        }
    }
}
/// Local shell, or a backend that does not report its state.
#[allow(dead_code)]
pub const LINK_NONE: u8 = 0;
pub const LINK_CONNECTING: u8 = 1;
pub const LINK_UP: u8 = 2;
/// Connection failed or dropped; waiting for the user to reconnect or close.
pub const LINK_DOWN: u8 = 3;

pub fn set_link(link: &Link, state: u8) {
    let before = link.state.swap(state, Ordering::AcqRel);
    if before != state {
        // The program that was running is gone: whatever it left on (alternate
        // screen, mouse, keyboard modes) must not reach the next shell. It goes
        // behind its last output and before the reason, on the same channel.
        if before == LINK_UP
            && state == LINK_DOWN
            && let Some(screen) = link.screen.get().and_then(|s| s.upgrade())
        {
            // Its reader may be waiting for the user (a Zmodem question) with the
            // channel full, and this can be a runtime thread: not for long.
            let _ = screen.send_timeout(PROGRAM_RESET.to_vec(), Duration::from_secs(1));
        }
        if before == LINK_DOWN {
            link.connections.fetch_add(1, Ordering::Release);
        }
        link.generation.fetch_add(1, Ordering::Release);
        if state != LINK_UP {
            link.set_shell(ShellSize::Unknown);
        }
        let mut history = link.history.lock().unwrap_or_else(|e| e.into_inner());
        if history.len() == 12 {
            history.pop_front();
        }
        history.push_back((Instant::now(), state));
    }
}

/// Shown when a connection fails or drops.
pub const RECONNECT_HINT: &str = "Press R or Return to reconnect · Esc to close the tab.";

/// What a key typed at the reconnect prompt means: `Some(true)` reconnect,
/// `Some(false)` close the tab, `None` ignore it (so a stray key typed
/// without noticing the drop does not throw the tab and its history away).
pub fn reconnect_choice(key: &[u8]) -> Option<bool> {
    match key {
        [b'r' | b'R' | b'\r'] => Some(true),
        // Esc, or Ctrl+D as in a shell.
        [0x1b] | [0x04] => Some(false),
        _ => None,
    }
}

/// Block until the user picks reconnect (true) or close (false). A closed
/// tab (disconnected key channel) counts as close.
pub fn wait_reconnect_choice(keys: &flume::Receiver<Vec<u8>>) -> bool {
    // Ignore anything typed before the prompt.
    while keys.try_recv().is_ok() {}
    loop {
        match keys.recv() {
            Ok(k) => {
                if let Some(c) = reconnect_choice(&k) {
                    return c;
                }
            }
            Err(_) => return false,
        }
    }
}

/// Shown while a dropped connection comes back on its own ([`AutoRetry`]).
pub fn auto_reconnect_hint(wait: Duration) -> String {
    tr!(
        "Reconnecting in {secs} s… · R to reconnect now · Esc to cancel.",
        secs = wait.as_secs().max(1)
    )
}

/// When "Reconnect by itself" tries again: once a connection was established,
/// after every failure until it is back or the user presses Esc, waiting 3 s
/// at first and up to a minute.
pub struct AutoRetry {
    enabled: bool,
    established: bool,
    tries: u32,
}

impl AutoRetry {
    /// The first wait; short in the tests.
    const FIRST: Duration = Duration::from_millis(if cfg!(test) { 100 } else { 3000 });
    const LONGEST: Duration = Duration::from_secs(60);

    pub fn new(enabled: bool) -> Self {
        AutoRetry {
            enabled,
            established: false,
            tries: 0,
        }
    }

    /// It was up, and is being tried again on its own.
    pub fn is_retrying(&self) -> bool {
        self.established
    }

    /// The attempt ended. How long to wait before the next one, or `None` to
    /// leave it to the user. `up_for`: how long it was up, if it was
    /// ([`LinkState::up_for`]). `may_retry`: false if trying again alone would
    /// only repeat what happened (a refused sign-in or host key, a wrong
    /// setting) or ask the user again.
    pub fn after(&mut self, up_for: Option<Duration>, may_retry: bool) -> Option<Duration> {
        self.established |= up_for.is_some();
        // One that lasted starts over; one that drops at once does not.
        if up_for.is_some_and(|t| t >= Self::LONGEST) {
            self.tries = 0;
        }
        if !self.enabled || !self.established || !may_retry {
            self.stop();
            return None;
        }
        let wait = Self::LONGEST.min(Self::FIRST * 2u32.pow(self.tries.min(10)));
        self.tries += 1;
        Some(wait)
    }

    /// The user cancelled: only a new connection makes it start again.
    pub fn stop(&mut self) {
        self.established = false;
        self.tries = 0;
    }
}

/// Wait before reconnecting on its own. `true` = go ahead (at once if the
/// user pressed R or Return), `false` = the user pressed Esc (or the tab
/// closed). With `trying`, an Esc typed during the attempt that just failed
/// counts too.
pub async fn auto_reconnect_wait(keys: &flume::Receiver<Vec<u8>>, wait: Duration, trying: bool) -> bool {
    auto_reconnect_asked(keys, wait, trying).await.is_some()
}

/// [`auto_reconnect_wait`], saying who ended the countdown: `Some(true)` the
/// user, with R or Return; `Some(false)` nobody, it ran out; `None` when it
/// was cancelled. For a backend that does less on a retry nobody asked for.
pub async fn auto_reconnect_asked(keys: &flume::Receiver<Vec<u8>>, wait: Duration, trying: bool) -> Option<bool> {
    if typed_ahead(keys, trying) {
        return None;
    }
    let choice = tokio::time::timeout(wait, async {
        loop {
            match keys.recv_async().await {
                Ok(k) => {
                    if let Some(now) = reconnect_choice(&k) {
                        return now;
                    }
                }
                Err(_) => return false,
            }
        }
    })
    .await;
    match choice {
        Ok(true) => Some(true),
        Ok(false) => None,
        Err(_) => Some(false),
    }
}

/// Empty the keys typed before a countdown; whether they cancel it.
fn typed_ahead(keys: &flume::Receiver<Vec<u8>>, trying: bool) -> bool {
    let mut cancelled = false;
    while let Ok(k) = keys.try_recv() {
        cancelled |= trying && reconnect_choice(&k) == Some(false);
    }
    cancelled
}

/// What a backend whose link is down waits for (see [`DownInfo`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum DownWait {
    /// The user's choice: R or Return reconnects, Esc closes the tab
    /// ([`RECONNECT_HINT`]).
    #[default]
    Choice,
    /// The countdown before reconnecting on its own; Esc cancels it
    /// ([`auto_reconnect_hint`]).
    AutoRetry,
    /// A serial port waiting for its device to come back; Esc stops waiting.
    Device,
}

/// Why a remote link went down and what its backend waits for, so the pane
/// can explain the drop and offer the right buttons. The backend fills it in
/// just before it prints the reason, and clears it when it connects again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DownInfo {
    /// The error, as printed in the terminal.
    pub reason: String,
    /// It had connected before (a drop, not a failed connection).
    pub was_up: bool,
    pub wait: DownWait,
    /// The countdown of [`DownWait::AutoRetry`].
    pub retry_in: Duration,
}

impl DownInfo {
    pub fn new(reason: &str, was_up: bool, wait: DownWait) -> Self {
        DownInfo {
            reason: reason.trim().to_string(),
            was_up,
            wait,
            retry_in: Duration::from_secs(3),
        }
    }

    /// Reconnecting on its own after `wait` ([`AutoRetry`]).
    pub fn retry_in(mut self, wait: Duration) -> Self {
        self.wait = DownWait::AutoRetry;
        self.retry_in = wait;
        self
    }
}

/// Shared between a backend loop and the view: `Some` while the link is down.
pub type DownSlot = Arc<Mutex<Option<DownInfo>>>;

pub fn set_down(slot: &DownSlot, info: Option<DownInfo>) {
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = info;
}

/// Change what a down link waits for (nothing if it is not down).
pub fn set_down_wait(slot: &DownSlot, wait: DownWait) {
    if let Some(info) = slot.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        info.wait = wait;
    }
}

/// Blocking version of [`auto_reconnect_wait`], for thread-based sessions.
pub fn auto_reconnect_wait_blocking(keys: &flume::Receiver<Vec<u8>>, wait: Duration, trying: bool) -> bool {
    if typed_ahead(keys, trying) {
        return false;
    }
    let end = Instant::now() + wait;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return true;
        }
        match keys.recv_timeout(left) {
            Ok(k) => {
                if let Some(now) = reconnect_choice(&k) {
                    return now;
                }
            }
            Err(flume::RecvTimeoutError::Timeout) => return true,
            Err(flume::RecvTimeoutError::Disconnected) => return false,
        }
    }
}

/// Async version of [`wait_reconnect_choice`].
pub async fn wait_reconnect_choice_async(keys: &flume::Receiver<Vec<u8>>) -> bool {
    while keys.try_recv().is_ok() {}
    loop {
        match keys.recv_async().await {
            Ok(k) => {
                if let Some(c) = reconnect_choice(&k) {
                    return c;
                }
            }
            Err(_) => return false,
        }
    }
}

/// Something that can be resized (the PTY, or later the SSH channel).
pub trait Resizer: Send {
    fn resize(&self, size: GridSize, cell_w: u16, cell_h: u16);
    /// Process group in the foreground of a local PTY.
    fn foreground_pid(&self) -> Option<i32> {
        None
    }
    /// Exit code of a local process that has ended.
    fn exit_code(&self) -> Option<u32> {
        None
    }
    /// True when the local PTY is in canonical no-echo mode (password prompt).
    fn is_password_prompt(&self) -> bool {
        false
    }
    /// Wake a blocked reader (e.g. when Zmodem transfer is cancelled).
    fn wake(&self) {}
}

/// What a new tab carries over from its profile besides how to connect.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct TabSetup {
    pub script: Vec<crate::script::Step>,
    pub terminal: crate::term_options::TermOptions,
    /// Id of the saved profile the tab was opened from, if any.
    pub profile_id: Option<String>,
}

pub struct Session {
    pub term: Arc<Mutex<Terminal>>,
    /// Synchronized output (DEC mode 2026) hold state & timestamp for timeout guard.
    render_hold: Arc<AtomicBool>,
    render_hold_since: Arc<Mutex<Option<Instant>>>,
    to_backend: flume::Sender<BackendMsg>,
    /// How this session was started (used to clone it on split).
    pub launch: Option<crate::profiles::Launch>,
    /// Transient tabs (e.g. a VPN connect console) are not persisted to session.toml.
    pub transient: bool,
    /// The live SSH connection, once authenticated (shared with SFTP).
    /// Replaced on reconnect.
    pub ssh_handle: crate::ssh::HandleSlot,
    /// Local shell process (for its current directory).
    pub pid: Option<u32>,
    /// SSH port forwards of this tab.
    pub forwards: Option<Arc<crate::forward::Forwards>>,
    /// Sends a BREAK on a serial line.
    pub serial_break: Option<flume::Sender<()>>,
    /// Modem lines of a serial port (live CTS/DSR/DCD/RI, DTR/RTS changes).
    pub serial_lines: Option<Arc<crate::serial::SerialLines>>,
    /// Remote desktop (VNC / RDP) shown instead of the text grid once connected.
    pub remote: Option<Arc<crate::remote::Remote>>,
    /// Connection state of a remote backend (`LINK_*`), shown on the tab.
    pub link: Link,
    /// Why the link is down and what the backend waits for, while it is.
    pub down: DownSlot,
    ui: flume::Sender<SessionEvent>,
    /// Login script of the profile (kept for splits and restore).
    pub script: Vec<crate::script::Step>,
    /// Theme, font, log... of the profile (kept for splits and restore).
    pub terminal: crate::term_options::TermOptions,
    /// Saved profile this session was opened from (kept for splits, restore,
    /// "edit profile" and the sidebar's open-session marks).
    pub profile_id: Option<String>,
    shared: Arc<Shared>,
    zmodem_pick: flume::Sender<ZmodemAnswer>,
    /// Directory reported by the shell with OSC 7 (`file://host/path`).
    pub reported_cwd: Arc<Mutex<Option<String>>>,
    /// Set by Cefiro Terminal's own interactive secret prompts (SSH/VNC/RDP/VPN password).
    pub secret_prompt: Arc<AtomicBool>,
    settings_gen: u64,
    resizer: Box<dyn Resizer>,
    size: GridSize,
    cells: Option<(u16, u16)>,
    fitted: crate::serial_fit::Fitted,
    pub events: flume::Receiver<SessionEvent>,
}

impl Session {
    /// Build a session around any reader/writer pair.
    pub fn from_streams(
        size: GridSize,
        reader: Box<dyn Read + Send>,
        writer: Box<dyn Write + Send>,
        resizer: Box<dyn Resizer>,
    ) -> Self {
        Self::from_streams_with_snapshot(size, reader, writer, resizer, None)
    }

    /// Build a session around any reader/writer pair, optionally restoring an
    /// encoded `libghostty-vt` screen/scrollback snapshot before reading live output.
    pub fn from_streams_with_snapshot(
        size: GridSize,
        mut reader: Box<dyn Read + Send>,
        mut writer: Box<dyn Write + Send>,
        resizer: Box<dyn Resizer>,
        snapshot: Option<&[u8]>,
    ) -> Self {
        let (ui_tx, ui_rx) = flume::unbounded();
        let (backend_tx, backend_rx) = flume::unbounded::<BackendMsg>();
        let reported_cwd: Arc<Mutex<Option<String>>> = Arc::default();
        let render_hold = Arc::new(AtomicBool::new(false));
        let render_hold_since: Arc<Mutex<Option<Instant>>> = Arc::default();

        let cb_backend = backend_tx.clone();
        let shared: Arc<Shared> = Arc::default();
        let cb_backlog = shared.backlog.clone();
        let cb_ui_bell = ui_tx.clone();
        let cb_ui_title = ui_tx.clone();
        let cb_ui_clip = ui_tx.clone();
        let cb_ui_hold = ui_tx.clone();
        let cb_ui_notify = ui_tx.clone();
        let cb_ui_progress = ui_tx.clone();
        let cb_ui_status = ui_tx.clone();
        let cb_ui_prompt = ui_tx.clone();
        let cb_cwd = reported_cwd.clone();
        let cb_hold = render_hold.clone();
        let cb_hold_since = render_hold_since.clone();
        let cb_hold_armed = Arc::new(AtomicBool::new(false));

        let mut raw_term = Terminal::new(
            size.cols,
            size.rows,
            TerminalCallbacks {
                write_pty: Box::new(move |bytes| {
                    // This queue first: a reply the writer moves to the
                    // backend's between both reads counts twice, not zero times.
                    let waiting = cb_backend.len();
                    let passed_on = cb_backlog.get().and_then(|tx| tx.upgrade()).map_or(0, |tx| tx.len());
                    if waiting + passed_on < REPLY_QUEUE_LIMIT {
                        let _ = cb_backend.send(BackendMsg::Data(bytes.to_vec()));
                    }
                }),
                on_bell: Box::new(move || {
                    let _ = cb_ui_bell.send(SessionEvent::Bell);
                }),
                on_title: Box::new(move |title| {
                    let t = if title.is_empty() {
                        "Cefiro Terminal".into()
                    } else {
                        title
                    };
                    let _ = cb_ui_title.send(SessionEvent::Title(t));
                }),
                on_pwd: Box::new(move |path| {
                    *cb_cwd.lock().unwrap_or_else(|e| e.into_inner()) = Some(path);
                }),
                on_clipboard_write: Box::new(move |text| {
                    let _ = cb_ui_clip.send(SessionEvent::SetClipboard(text));
                }),
                on_render_hold: Box::new(move |held| {
                    if !held {
                        cb_hold.store(false, Ordering::Release);
                        *cb_hold_since.lock().unwrap_or_else(|e| e.into_inner()) = None;
                        let _ = cb_ui_hold.send(SessionEvent::Wakeup);
                    } else if !cb_hold.load(Ordering::Acquire) {
                        // A repeated `?2026h` keeps the original start. Arm the watchdog:
                        // if the app never ends the frame, the UI still gets a repaint
                        // once the safety ceiling expires.
                        let t = Instant::now();
                        *cb_hold_since.lock().unwrap_or_else(|e| e.into_inner()) = Some(t);
                        cb_hold.store(true, Ordering::Release);
                        arm_render_hold_watchdog(
                            cb_hold.clone(),
                            cb_hold_since.clone(),
                            cb_hold_armed.clone(),
                            cb_ui_hold.clone(),
                        );
                    }
                }),
                on_notify: Box::new(move |title, body| {
                    let _ = cb_ui_notify.send(SessionEvent::Notify { title, body });
                }),
                on_status: Box::new(move |report| {
                    let _ = cb_ui_status.send(SessionEvent::ProgramStatus(report));
                }),
                on_progress: Box::new(move |report| {
                    let _ = cb_ui_progress.send(SessionEvent::Progress(report));
                }),
                on_semantic_prompt: Box::new(move |ev| {
                    let _ = cb_ui_prompt.send(SessionEvent::SemanticPrompt(ev));
                }),
            },
        );
        if let Some(snap) = snapshot {
            let _ = raw_term.restore_snapshot(snap);
        }
        apply_term_settings(&mut raw_term, &Default::default());
        let term = Arc::new(Mutex::new(raw_term));

        let shared_r = shared.clone();
        let to_backend_r = backend_tx.clone();
        let (pick_tx, pick_rx) = flume::unbounded::<ZmodemAnswer>();

        // Reader: bytes from the backend -> emulator.
        let term_r = term.clone();
        let ui_r = ui_tx.clone();
        let hold_r = render_hold.clone();
        let hold_since_r = render_hold_since.clone();
        thread::Builder::new()
            .name("cefiro-terminal-reader".into())
            .spawn(move || {
                let mut buf = vec![0u8; 64 * 1024];
                let mut zmodem_tail: Vec<u8> = Vec::new();
                // The last transfer refused or cut short: when, and whether
                // it was an incoming one.
                let mut refused: Option<(Instant, bool)> = None;
                let show = |bytes: &[u8]| {
                    if bytes.is_empty() {
                        return;
                    }
                    let mut t = term_r.lock().unwrap_or_else(|e| e.into_inner());
                    match bytes.strip_suffix(PROGRAM_RESET) {
                        Some(before) => {
                            t.vt_write(before);
                            t.reset_program();
                        }
                        None => t.vt_write(bytes),
                    }
                };
                loop {
                    // The UI has fallen far behind: let it catch up first.
                    while ui_r.len() >= UI_QUEUE_LIMIT && !ui_r.is_disconnected() {
                        thread::sleep(Duration::from_millis(5));
                    }
                    match reader.read(&mut buf) {
                        Ok(0) => break,
                        Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(_) => break,
                        Ok(n) => {
                            let raw = &buf[..n];
                            let mut log = shared_r.log.lock().unwrap_or_else(|e| e.into_inner());
                            if let Some(writer) = log.as_mut()
                                && let Err(e) = writer.write(raw)
                            {
                                *log = None;
                                show(format!("\r\n{}\r\n", tr!("Log stopped: {}", e)).as_bytes());
                            }
                            {
                                let mut script = shared_r.script.lock().unwrap_or_else(|e| e.into_inner());
                                match script.as_mut() {
                                    Some(login) => {
                                        if let Some(run) = login.running() {
                                            for reply in run.feed(raw) {
                                                let _ = to_backend_r.send(BackendMsg::Data(reply));
                                            }
                                        }
                                    }
                                    None if !shared_r.setup_done.load(std::sync::atomic::Ordering::Relaxed) => {
                                        let mut recent = shared_r.recent.lock().unwrap_or_else(|e| e.into_inner());
                                        let tail = &raw[raw.len().saturating_sub(8192)..];
                                        let cut = (recent.len() + tail.len()).saturating_sub(8192);
                                        recent.drain(..cut);
                                        recent.extend_from_slice(tail);
                                    }
                                    None => {}
                                }
                            }
                            drop(log);
                            // A Zmodem header split across multiple reads: accumulate the
                            // tail across reads so even 1-byte chunks still match.
                            let combined = if zmodem_tail.is_empty() {
                                None
                            } else {
                                let mut c = Vec::with_capacity(zmodem_tail.len() + raw.len());
                                c.extend_from_slice(&zmodem_tail);
                                c.extend_from_slice(raw);
                                Some(c)
                            };
                            let mut chunk = combined.map_or(std::borrow::Cow::Borrowed(raw), std::borrow::Cow::Owned);
                            // How much of `chunk` is on screen already: what the last
                            // read ended with.
                            let mut shown = chunk.len() - raw.len();
                            zmodem_tail.clear();
                            // More than once when a transfer starts right behind another
                            // (`sz a; sz b`): what follows the first is looked at as well.
                            loop {
                                let d = crate::zmodem::detect(&chunk);
                                let (crate::zmodem::Detect::Receive(at) | crate::zmodem::Detect::Send(at)) = d else {
                                    show(&chunk[shown..]);
                                    let keep = chunk.len().min(crate::zmodem::SIGNATURE_LEN - 1);
                                    zmodem_tail.extend_from_slice(&chunk[chunk.len() - keep..]);
                                    break;
                                };
                                // `sz` and `rz` repeat their request while the question
                                // waits; those still queued after a refusal are not asked
                                // about again.
                                if refused.is_some_and(|(when, incoming)| {
                                    when.elapsed() < Duration::from_secs(1) && incoming == d.is_receive()
                                }) {
                                    show(&crate::zmodem::without_requests(&chunk[at.min(shown)..]));
                                    break;
                                }
                                if at > shown {
                                    show(&chunk[shown..at]);
                                }
                                let _ = ui_r.send(SessionEvent::Wakeup);
                                let incoming = d.is_receive();
                                let (rest, declined) = run_zmodem(
                                    d,
                                    &chunk[at..],
                                    &mut reader,
                                    &to_backend_r,
                                    &shared_r,
                                    &ui_r,
                                    &pick_rx,
                                    &mut |text: &str| {
                                        let mut t = term_r.lock().unwrap_or_else(|e| e.into_inner());
                                        t.vt_write(text.as_bytes());
                                        drop(t);
                                        let _ = ui_r.send(SessionEvent::Wakeup);
                                    },
                                );
                                refused = declined.then(|| (Instant::now(), incoming));
                                chunk = std::borrow::Cow::Owned(rest);
                                shown = 0;
                            }
                            shared_r.reads.fetch_add(1, Ordering::Release);
                            // Any queued event already causes a repaint. Keep ordered events
                            // intact but avoid building a backlog of redundant wakeups.
                            if !render_hold_active(&hold_r, &hold_since_r) && ui_r.is_empty() {
                                let _ = ui_r.send(SessionEvent::Wakeup);
                            }
                        }
                    }
                }
                let _ = ui_r.send(SessionEvent::Exited);
            })
            .expect("spawn reader thread");

        // Writer: keyboard input and terminal replies -> backend.
        thread::Builder::new()
            .name("cefiro-terminal-writer".into())
            .spawn(move || {
                while let Ok(BackendMsg::Data(bytes)) = backend_rx.recv() {
                    if writer.write_all(&bytes).is_err() {
                        break;
                    }
                    let _ = writer.flush();
                }
            })
            .expect("spawn writer thread");

        Self {
            term,
            render_hold,
            render_hold_since,
            to_backend: backend_tx,
            resizer,
            size,
            cells: None,
            fitted: Default::default(),
            events: ui_rx,
            launch: None,
            transient: false,
            ssh_handle: Arc::default(),
            pid: None,
            forwards: None,
            serial_break: None,
            serial_lines: None,
            remote: None,
            link: Link::default(),
            down: DownSlot::default(),
            ui: ui_tx.clone(),
            reported_cwd,
            secret_prompt: Arc::new(AtomicBool::new(false)),
            script: Vec::new(),
            terminal: Default::default(),
            profile_id: None,
            shared,
            zmodem_pick: pick_tx,
            settings_gen: crate::settings::generation(),
        }
    }

    /// True while synchronized output (DEC mode 2026) is actively holding frames,
    /// with a 150 ms safety ceiling so a crashed app can never freeze the view.
    pub fn is_render_held(&self) -> bool {
        render_hold_active(&self.render_hold, &self.render_hold_since)
    }

    /// Why the link is down and what the backend waits for (`None` while it
    /// is not, or for a backend that does not report it).
    pub fn down_info(&self) -> Option<DownInfo> {
        self.down.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// True when the local PTY or Cefiro Terminal's own interactive prompt is awaiting a password.
    pub fn is_password_prompt(&self) -> bool {
        self.secret_prompt.load(Ordering::Relaxed) || self.resizer.is_password_prompt()
    }

    /// Encode the current terminal screen and scrollback for session persistence.
    pub fn encode_snapshot(&self) -> Option<Vec<u8>> {
        self.term.lock().unwrap_or_else(|e| e.into_inner()).encode_snapshot()
    }

    /// Plain text currently visible on screen (used by tests and diagnostics).
    #[allow(dead_code)]
    pub fn screen_text(&self) -> String {
        self.term.lock().unwrap_or_else(|e| e.into_inner()).format_plain()
    }

    /// Sends repaint requests to the view (for remote desktops).
    pub fn waker(&self) -> flume::Sender<SessionEvent> {
        self.ui.clone()
    }

    /// Re-apply scrollback, cursor and theme settings if they changed.
    pub fn refresh_settings(&mut self) -> bool {
        let g = crate::settings::generation();
        if g != self.settings_gen {
            self.settings_gen = g;
            let mut t = self.term.lock().unwrap_or_else(|e| e.into_inner());
            apply_term_settings(&mut t, &self.terminal);
            return true;
        }
        false
    }

    /// Apply the profile's terminal options: scrollback, theme and session log.
    pub fn set_terminal(&mut self, opts: crate::term_options::TermOptions, title: &str) {
        {
            let mut t = self.term.lock().unwrap_or_else(|e| e.into_inner());
            apply_term_settings(&mut t, &opts);
        }
        if opts.log && self.remote.is_none() {
            let dir = opts.log_folder();
            match crate::term_options::SessionLog::create(&dir, title) {
                Ok(mut log) => {
                    let path = log.path.clone();
                    {
                        // Output that came before the log was opened (the
                        // reader keeps the log locked while it files a chunk).
                        let mut slot = self.shared.log.lock().unwrap_or_else(|e| e.into_inner());
                        if let Err(e) = log.write(&self.shared.recent.lock().unwrap_or_else(|e| e.into_inner())) {
                            self.write_to_screen(format!("{}\r\n", tr!("Log stopped: {}", e)));
                        } else {
                            *slot = Some(log);
                            let mut open = LOGGING.lock().unwrap_or_else(|e| e.into_inner());
                            open.retain(|s| s.strong_count() > 0);
                            open.push(Arc::downgrade(&self.shared));
                        }
                    }
                    self.write_to_screen(format!("\x1b[2m{}\x1b[0m\r\n", tr!("Log: {}", path.display())));
                }
                Err(e) => self.write_to_screen(format!(
                    "\x1b[31m{}\x1b[0m\r\n",
                    tr!("Couldn't create the log in {}: {e}", dir.display(), e = e)
                )),
            }
        }
        self.terminal = opts;
    }

    /// Non-blocking. The shell can still be exiting when the PTY reaches EOF.
    pub fn exit_code(&self) -> Option<u32> {
        self.resizer.exit_code()
    }

    /// Current directory of the local shell.
    pub fn local_cwd(&self) -> Option<std::path::PathBuf> {
        process_cwd(self.pid?)
    }

    /// A tab with nothing behind it: shows `message` and closes on a key press.
    pub fn failed(size: GridSize, message: String) -> Self {
        struct NoResize;
        impl Resizer for NoResize {
            fn resize(&self, _: GridSize, _: u16, _: u16) {}
        }
        let (screen_tx, screen_rx) = flume::unbounded::<Vec<u8>>();
        let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
        let _ = screen_tx.send(message.into_bytes());
        thread::spawn(move || {
            let _ = keys_rx.recv();
            drop(screen_tx);
        });
        Self::from_streams(
            size,
            Box::new(crate::ssh::ChanReader {
                rx: screen_rx,
                pending: Vec::new(),
            }),
            Box::new(crate::ssh::ChanWriter(keys_tx)),
            Box::new(NoResize),
        )
    }

    /// Spawn the user's login shell in a local PTY.
    #[cfg(test)]
    pub fn local_shell(size: GridSize, opts: &crate::profiles::LocalOpts) -> Result<Self> {
        Self::local_shell_with_snapshot(size, opts, None)
    }

    /// Spawn the user's login shell in a local PTY, optionally pre-populating
    /// screen & scrollback from a saved snapshot before the shell writes.
    pub fn local_shell_with_snapshot(
        size: GridSize,
        opts: &crate::profiles::LocalOpts,
        snapshot: Option<&[u8]>,
    ) -> Result<Self> {
        let pty = native_pty_system().openpty(PtySize {
            rows: size.rows,
            cols: size.cols,
            pixel_width: 0,
            pixel_height: 0,
        })?;
        let st = crate::settings::get();
        let configured_default = st.default_shell.trim();
        let shell_override: Option<String> = opts
            .shell
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(String::from)
            .or_else(|| {
                (!configured_default.is_empty()).then(|| {
                    crate::ssh_config::expand_tilde(configured_default)
                        .to_string_lossy()
                        .to_string()
                })
            });
        let effective_shell = shell_override.unwrap_or_else(crate::settings::effective_default_shell);
        let want_login = !opts.no_login && crate::profiles::is_login_shell_bin(&effective_shell);
        let mut cmd = CommandBuilder::new(&effective_shell);
        cmd.env("TERM", "xterm-256color");
        cmd.env("COLORTERM", "truecolor");
        cmd.env("TERM_PROGRAM", "cefiro-terminal");
        if !opts.env.iter().any(|(k, _)| k == "SHELL") {
            cmd.env("SHELL", &effective_shell);
        }
        // Launched from Finder there is no LANG: UTF-8 would break.
        if std::env::var_os("LANG").is_none_or(|v| v.is_empty()) {
            cmd.env("LANG", default_lang());
        }
        for (k, v) in &opts.env {
            cmd.env(k, v);
        }
        let si_handled_args = if st.shell_integration {
            crate::shell_integration::configure_command(
                &mut cmd,
                &effective_shell,
                want_login,
                !opts.args.is_empty(),
                &opts.env,
            )
        } else {
            false
        };
        if !opts.args.is_empty() {
            cmd.args(&opts.args);
        } else if want_login && !si_handled_args {
            cmd.arg("-l");
        }
        match opts.cwd.as_ref().filter(|d| d.is_dir()) {
            Some(dir) => cmd.cwd(dir),
            None => {
                // portable-pty falls back to $HOME by itself, so always give a real folder.
                match std::env::var_os("HOME").filter(|h| std::path::Path::new(h).is_dir()) {
                    Some(home) => cmd.cwd(home),
                    None => cmd.cwd("/"),
                }
            }
        }
        let child = pty.slave.spawn_command(cmd)?;
        let pid = child.process_id();
        drop(pty.slave);
        // A reader that can be told to stop: background jobs that outlive the
        // shell keep the PTY open, and a plain blocking read would then pin
        // the reader thread and the terminal state forever.
        let closed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (wake_read, wake_write) = match make_wake_pipe() {
            Some((r, w)) => (Some(r), Some(w)),
            None => (None, None),
        };
        let reader: Box<dyn Read + Send> = match PtyReader::new(pty.master.as_ref(), closed.clone(), wake_read) {
            Some(r) => Box::new(r),
            None => pty.master.try_clone_reader()?,
        };
        // Duplicate the master FD directly so dropping the writer never injects
        // synthetic `\n` + VEOF (as `portable_pty::UnixMasterWriter::drop` does).
        let writer: Box<dyn Write + Send> = match dup_cloexec_file(pty.master.as_ref()) {
            Some(f) => Box::new(f),
            None => pty.master.take_writer()?,
        };
        // Keep the child handle alive alongside the master.
        let resizer = Box::new(LocalPty {
            master: Some(pty.master),
            child: std::sync::Mutex::new(Some(child)),
            closed,
            wake_write: std::sync::Mutex::new(wake_write),
            pid,
        });
        let mut s = Self::from_streams_with_snapshot(size, reader, writer, resizer, snapshot);
        s.launch = Some(crate::profiles::Launch::Local(opts.clone()));
        s.pid = pid;
        let startup = opts.startup_command.trim();
        if !startup.is_empty() {
            // The shell reads it once it is ready, as if typed.
            s.write(format!("{startup}\r"));
        }
        Ok(s)
    }

    /// Show text on screen directly (not sent to the backend).
    /// Name of a program running in the foreground of a local shell (not the
    /// shell itself), e.g. `vim` or `npm`: closing the tab would kill it.
    pub fn busy_program(&self) -> Option<String> {
        let shell = self.pid? as i32;
        let fg = self.resizer.foreground_pid()?;
        if fg <= 0 || fg == shell {
            return None;
        }
        Some(process_name(fg).unwrap_or_else(|| tr!("a program").into()))
    }

    pub fn write_to_screen(&self, text: impl AsRef<[u8]>) {
        self.term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .vt_write(text.as_ref());
    }

    /// A backend that rewrites what is typed (Return on a serial port or in
    /// Telnet) takes the bytes of file transfers here instead, untouched.
    pub fn set_binary_out(&self, tx: flume::Sender<Vec<u8>>) {
        let _ = self.shared.binary_out.set(tx);
    }

    /// A backend that takes what is typed through a channel of its own: what
    /// waits there counts for [`REPLY_QUEUE_LIMIT`] too. Weak, so that closing
    /// the tab still closes the channel.
    pub fn watch_backlog(&self, tx: flume::WeakSender<Vec<u8>>) {
        let _ = self.shared.backlog.set(tx);
    }

    /// The channel the backend sends its output through: when a link that was
    /// up drops, [`set_link`] uses it to undo what the program left on.
    /// Weak, so that the backend can still close the tab. To be called once
    /// `link` is the one the backend reports to.
    pub fn watch_screen(&self, tx: flume::WeakSender<Vec<u8>>) {
        let _ = self.link.screen.set(tx);
    }

    pub fn transferring(&self) -> bool {
        self.shared.zmodem_active.load(std::sync::atomic::Ordering::Relaxed)
    }

    pub fn write(&self, bytes: impl Into<Vec<u8>>) {
        let bytes = bytes.into();
        if self.shared.zmodem_active.load(std::sync::atomic::Ordering::Relaxed) {
            let confirming = *self.shared.zmodem_confirm.lock().unwrap_or_else(|e| e.into_inner());
            let asking = self.shared.zmodem_asking.load(std::sync::atomic::Ordering::Acquire);
            let is_ctrl_c = bytes.contains(&0x03)
                || bytes == b"\x1b[99;5u"
                || (bytes.starts_with(b"\x1b[99;5:") && bytes.ends_with(b"u") && !bytes.ends_with(b":3u"));
            if let Some(since) = confirming
                && !is_ctrl_c
            {
                // Return accepts the incoming transfer; Esc declines it.
                match receive_choice(&bytes, since.elapsed(), ACCEPT_AFTER) {
                    Some(true) => self.zmodem_answer(asking, Some(Vec::new())),
                    Some(false) => self.zmodem_answer(asking, None),
                    None => {}
                }
                return;
            }
            // During a transfer, or while its files are chosen, the keyboard
            // only cancels (⌃C).
            if is_ctrl_c {
                self.zmodem_answer(asking, None);
                self.shared
                    .zmodem_cancel
                    .store(true, std::sync::atomic::Ordering::Relaxed);
                self.resizer.wake();
                self.shared.send_binary(&self.to_backend, &crate::zmodem::CANCEL);
            }
            return;
        }
        self.note_write();
        self.note_typed();
        let _ = self.to_backend.send(BackendMsg::Data(bytes));
    }

    fn note_write(&self) {
        let reads = self.shared.reads.load(Ordering::Acquire);
        self.shared.reads_at_write.store(reads, Ordering::Relaxed);
        self.shared.writes.fetch_add(1, Ordering::Relaxed);
    }

    /// The user typed something for the other side: a login script that is
    /// still waiting has [`crate::script::AFTER_A_KEY`] left from the first
    /// time. What is typed while the link connects or is down answers this
    /// app's own questions, and doesn't count.
    fn note_typed(&self) {
        if matches!(self.link.load(Ordering::Relaxed), LINK_CONNECTING | LINK_DOWN) {
            return;
        }
        let mut script = self.shared.script.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(run) = script.as_mut().and_then(Login::running) {
            run.typed(Instant::now());
        }
    }

    /// Changes with every read, write and resize: the same value twice means
    /// a quiet pane.
    pub fn activity(&self) -> (u64, u64, GridSize) {
        (
            self.shared.reads.load(Ordering::Acquire),
            self.shared.writes.load(Ordering::Relaxed),
            self.size,
        )
    }

    /// Tell a machine behind a serial line the size of the pane, if its shell
    /// is waiting at an empty prompt and doesn't know it yet (see
    /// `serial_fit`). To be called once the pane is quiet.
    pub fn fit_serial_guest(&mut self) -> bool {
        let sh = &self.shared;
        // The last key has to have had its answer: it may not show yet.
        let answered = sh.writes.load(Ordering::Relaxed) == 0
            || sh.reads.load(Ordering::Acquire) > sh.reads_at_write.load(Ordering::Relaxed);
        // Nothing typed is still on its way (a paste that a serial port paces
        // out): the command would reach the shell behind it, at whatever is
        // on its line by then.
        let passed_on = sh.backlog.get().and_then(|tx| tx.upgrade()).map_or(0, |tx| tx.len());
        let on_its_way = !self.to_backend.is_empty() || passed_on > 0 || self.link.is_sending();
        if !self.link.is_serial_line()
            || self.link.load(Ordering::Relaxed) != LINK_UP
            || self.cells.is_none()
            || !answered
            || on_its_way
            || sh.zmodem_active.load(Ordering::Relaxed)
            || sh.script_running()
            || self.is_password_prompt()
        {
            return false;
        }
        let line = {
            let t = self.term.lock().unwrap_or_else(|e| e.into_inner());
            t.cursor_line().filter(|_| nothing_below_cursor(&t))
        };
        let Some(line) = line else { return false };
        let Some(command) = self.fitted.next(self.link.epoch(), &line, self.size) else {
            return false;
        };
        self.note_write();
        let _ = self.to_backend.send(BackendMsg::Data(command));
        true
    }

    /// Script, terminal options and profile, to open another tab like this one.
    pub fn setup(&self) -> TabSetup {
        TabSetup {
            script: self.script.clone(),
            terminal: self.terminal.clone(),
            profile_id: self.profile_id.clone(),
        }
    }

    /// Run a login script on this session's output from now on, and from its
    /// first step again on every connection that follows a drop (see
    /// [`Login`]). To be called once `link` is the one the backend reports to.
    pub fn set_login_script(&mut self, steps: Vec<crate::script::Step>) {
        // The script mutex also serializes the last pre-setup read.
        let mut script = self.shared.script.lock().unwrap_or_else(|e| e.into_inner());
        self.shared.setup_done.store(true, std::sync::atomic::Ordering::Relaxed);
        let recent = std::mem::take(&mut *self.shared.recent.lock().unwrap_or_else(|e| e.into_inner()));
        if steps.is_empty() {
            return;
        }
        match crate::script::Runner::new(&steps) {
            Ok(run) => {
                let login = script.insert(Login {
                    steps: steps.clone(),
                    link: self.link.clone(),
                    connection: self.link.connection(),
                    run: Some(run),
                });
                if let Some(run) = login.running() {
                    for reply in run.feed(&recent) {
                        let _ = self.to_backend.send(BackendMsg::Data(reply));
                    }
                }
            }
            Err(e) => self.write_to_screen(format!("\x1b[31m{}\x1b[0m\r\n", tr!("Login script: {e}", e = e))),
        }
        self.script = steps;
    }

    /// Files chosen for a Zmodem upload (None = cancel), in answer to the
    /// question `id` of [`SessionEvent::ZmodemPick`]. Too late, it counts for
    /// nothing: not for the next question either.
    pub fn zmodem_answer(&self, id: u64, files: Option<Vec<std::path::PathBuf>>) {
        if self.zmodem_asks(id) {
            let _ = self.zmodem_pick.send((id, files));
        }
    }

    /// The question `id` still waits for its answer.
    pub fn zmodem_asks(&self, id: u64) -> bool {
        id != 0 && self.shared.zmodem_asking.load(std::sync::atomic::Ordering::Acquire) == id
    }

    pub fn size(&self) -> GridSize {
        self.size
    }

    pub fn resize(&mut self, size: GridSize, cell_w: u16, cell_h: u16) {
        if (size == self.size && self.cells == Some((cell_w, cell_h))) || size.cols == 0 || size.rows == 0 {
            return;
        }
        self.size = size;
        self.cells = Some((cell_w, cell_h));
        self.term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .resize(size.cols, size.rows, cell_w as u32, cell_h as u32);
        self.resizer.resize(size, cell_w, cell_h);
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if let Some(r) = &self.remote {
            let _ = r.input.send(crate::remote::Input::Close);
        }
        let _ = self.to_backend.send(BackendMsg::Close);
    }
}

struct LocalPty {
    master: Option<Box<dyn MasterPty + Send>>,
    child: std::sync::Mutex<Option<Box<dyn portable_pty::Child + Send + Sync>>>,
    /// Tells the reader thread the tab is gone.
    closed: Arc<std::sync::atomic::AtomicBool>,
    /// Write end of the self-pipe that wakes [`PtyReader`] immediately on drop.
    wake_write: std::sync::Mutex<Option<std::fs::File>>,
    pid: Option<u32>,
}

fn dup_cloexec_file(master: &(dyn MasterPty + Send)) -> Option<std::fs::File> {
    use std::os::fd::FromRawFd;
    let fd = master.as_raw_fd()?;
    // SAFETY: duplicating a descriptor we know is open; the copy is ours.
    let dup = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return None;
    }
    // SAFETY: `dup` is a fresh descriptor owned by nobody else.
    Some(unsafe { std::fs::File::from_raw_fd(dup) })
}

fn make_wake_pipe() -> Option<(std::fs::File, std::fs::File)> {
    use std::os::fd::FromRawFd;
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: valid two-element fd buffer.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    for fd in fds {
        // SAFETY: newly created pipe descriptors owned by us.
        unsafe {
            let _ = libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            let flags = libc::fcntl(fd, libc::F_GETFL);
            if flags >= 0 {
                let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
            }
        }
    }
    // SAFETY: each descriptor is wrapped in exactly one `File`.
    Some(unsafe { (std::fs::File::from_raw_fd(fds[0]), std::fs::File::from_raw_fd(fds[1])) })
}

/// Reads the PTY master through its own descriptor, waking immediately on close
/// via a self-pipe (or polling every 250 ms if pipe creation failed).
struct PtyReader {
    file: std::fs::File,
    closed: Arc<std::sync::atomic::AtomicBool>,
    wake_read: Option<std::fs::File>,
    /// poll() misbehaved once: read without it from then on.
    plain: bool,
}

impl PtyReader {
    fn new(
        master: &(dyn MasterPty + Send),
        closed: Arc<std::sync::atomic::AtomicBool>,
        wake_read: Option<std::fs::File>,
    ) -> Option<Self> {
        let file = dup_cloexec_file(master)?;
        Some(Self {
            file,
            closed,
            wake_read,
            plain: false,
        })
    }
}

impl Read for PtyReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        use std::os::fd::AsRawFd;
        let polling = crate::ssh::PollReads::active();
        while !self.plain {
            if self.closed.load(Ordering::Acquire) {
                return Ok(0);
            }
            let (r, woke) = if let Some(wake) = &self.wake_read {
                let mut pfds = [
                    libc::pollfd {
                        fd: self.file.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: wake.as_raw_fd(),
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let timeout = if polling { 100 } else { -1 };
                // SAFETY: two valid pollfds.
                let r = unsafe { libc::poll(pfds.as_mut_ptr(), 2, timeout) };
                let woke = (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0;
                (r, woke)
            } else {
                let mut pfd = libc::pollfd {
                    fd: self.file.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                };
                // SAFETY: one valid pollfd.
                let r = unsafe { libc::poll(&mut pfd, 1, 250) };
                (r, false)
            };
            if self.closed.load(Ordering::Acquire) {
                return Ok(0);
            }
            if woke {
                if let Some(wake) = &self.wake_read {
                    let mut drain = [0u8; 64];
                    let _ = unsafe { libc::read(wake.as_raw_fd(), drain.as_mut_ptr().cast(), drain.len()) };
                }
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "wake"));
            }
            if r == 0 && polling {
                return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "poll"));
            }
            if r > 0 {
                break;
            }
            if r < 0 && std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
                self.plain = true;
            }
        }
        self.file.read(buf)
    }
}

impl Resizer for LocalPty {
    fn resize(&self, size: GridSize, cell_w: u16, cell_h: u16) {
        if let Some(master) = &self.master {
            let _ = master.resize(PtySize {
                rows: size.rows,
                cols: size.cols,
                pixel_width: size.cols.saturating_mul(cell_w),
                pixel_height: size.rows.saturating_mul(cell_h),
            });
        }
    }

    fn foreground_pid(&self) -> Option<i32> {
        self.master.as_ref()?.process_group_leader()
    }

    fn exit_code(&self) -> Option<u32> {
        let mut child = self.child.lock().unwrap_or_else(|e| e.into_inner());
        child.as_mut()?.try_wait().ok().flatten().map(|s| s.exit_code())
    }

    fn is_password_prompt(&self) -> bool {
        let Some(fd) = self.master.as_ref().and_then(|m| m.as_raw_fd()) else {
            return false;
        };
        let mut termios = std::mem::MaybeUninit::<libc::termios>::uninit();
        // SAFETY: `fd` is the open PTY master descriptor; `termios` is initialized by `tcgetattr`.
        if unsafe { libc::tcgetattr(fd, termios.as_mut_ptr()) } != 0 {
            return false;
        }
        let t = unsafe { termios.assume_init() };
        (t.c_lflag & libc::ICANON) != 0 && (t.c_lflag & libc::ECHO) == 0
    }

    fn wake(&self) {
        if let Some(mut wake) = self.wake_write.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
            let _ = wake.write_all(&[1]);
        }
    }
}

impl Drop for LocalPty {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        if let Some(mut wake) = self.wake_write.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
            let _ = wake.write_all(&[1]);
        }
        // Close master first so the shell gets SIGHUP and can flush history.
        drop(self.master.take());
        if let Some(mut child) = self.child.get_mut().unwrap_or_else(|e| e.into_inner()).take() {
            let still_running = child.try_wait().ok().flatten().is_none();
            if still_running && let Some(pid) = self.pid {
                // SAFETY: `child` has not been reaped yet, so `pid` is still our process group leader.
                unsafe {
                    libc::kill(-(pid as libc::pid_t), libc::SIGHUP);
                }
            }
            // Reap off the UI thread to prevent zombie processes without blocking.
            let _ = thread::Builder::new()
                .name("cefiro-terminal-reaper".into())
                .spawn(move || {
                    for _ in 0..20 {
                        if child.try_wait().ok().flatten().is_some() {
                            return;
                        }
                        thread::sleep(std::time::Duration::from_millis(20));
                    }
                    let _ = child.kill();
                    let _ = child.wait();
                });
        }
    }
}

/// The answer to a question of [`ask`]: its number, and the files (`None` = no).
type ZmodemAnswer = (u64, Option<Vec<std::path::PathBuf>>);

/// Ask the user something about a Zmodem transfer: `announce` shows the
/// question, which has the number it is given, and this waits for the answer
/// to that one. `None` if it is no, ⌃C, or none came in time.
fn ask(
    shared: &Shared,
    pick: &flume::Receiver<ZmodemAnswer>,
    timeout: Duration,
    announce: impl FnOnce(u64),
) -> Option<Vec<std::path::PathBuf>> {
    static LAST: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let id = LAST.fetch_add(1, Ordering::Relaxed) + 1;
    shared.zmodem_asking.store(id, Ordering::Release);
    announce(id);
    let end = Instant::now() + timeout;
    let cancelled = || shared.zmodem_cancel.load(Ordering::Relaxed);
    let answer = loop {
        if cancelled() || Instant::now() >= end {
            break None;
        }
        match pick.recv_timeout(Duration::from_millis(100)) {
            Ok((to, files)) if to == id => break files,
            // The late answer to an earlier question.
            Ok(_) | Err(flume::RecvTimeoutError::Timeout) => {}
            Err(flume::RecvTimeoutError::Disconnected) => break None,
        }
    };
    shared.zmodem_asking.store(0, Ordering::Release);
    answer.filter(|_| !cancelled())
}

/// Ask before receiving: any remote output can start a Zmodem download (for
/// instance `cat` of a crafted file), so files never land on disk unasked.
fn confirm_receive(shared: &Shared, pick: &flume::Receiver<ZmodemAnswer>, show: &mut dyn FnMut(&str)) -> bool {
    let asked = |since| *shared.zmodem_confirm.lock().unwrap_or_else(|e| e.into_inner()) = since;
    let answer = ask(shared, pick, Duration::from_secs(60), |_| {
        show(&format!(
            "\r\n\x1b[2m{}\x1b[0m",
            tr!(
                "Zmodem: the other side wants to send files to {}. Return to accept, Esc or ⌃C to refuse.",
                crate::zmodem::download_dir().display()
            )
        ));
        asked(Some(Instant::now()));
    });
    asked(None);
    answer.is_some()
}

/// How long the question of [`confirm_receive`] has to be on screen before
/// Return accepts: one pressed sooner was typed for something else. Nothing
/// in the tests, which answer at once.
const ACCEPT_AFTER: Duration = Duration::from_millis(if cfg!(test) { 0 } else { 500 });

/// What a key means while that question waits: `Some(true)` accept,
/// `Some(false)` refuse, `None` nothing. Only Return as a key of its own
/// accepts, not one that comes inside something pasted or typed ahead for
/// the shell, and not before the question has been there for `accept_after`.
fn receive_choice(key: &[u8], asked_for: Duration, accept_after: Duration) -> Option<bool> {
    match key {
        b"\r" | b"\n" | b"\x1b[13u" | b"\x1b[13;1u" | b"\x1b[13;1:1u" => (asked_for >= accept_after).then_some(true),
        b"\x1b" | b"\x1b[27u" | b"\x1b[27;1u" | b"\x1b[27;1:1u" => Some(false),
        _ => None,
    }
}

/// Run a Zmodem transfer that started in this chunk; returns the bytes after
/// it, and whether it was refused, cancelled or failed.
#[allow(clippy::too_many_arguments)]
fn run_zmodem(
    kind: crate::zmodem::Detect,
    initial: &[u8],
    reader: &mut Box<dyn Read + Send>,
    to_backend: &flume::Sender<BackendMsg>,
    shared: &Shared,
    ui: &flume::Sender<SessionEvent>,
    pick: &flume::Receiver<ZmodemAnswer>,
    show: &mut dyn FnMut(&str),
) -> (Vec<u8>, bool) {
    use std::sync::atomic::Ordering::Relaxed;
    // Refused before it started: nothing is on its way.
    let mut refused = false;
    shared.zmodem_cancel.store(false, Relaxed);
    shared.zmodem_active.store(true, Relaxed);
    // Reads time out during the transfer so ⌃C is seen.
    let _poll = crate::ssh::PollReads::start();
    // The link dropped: the transfer ends here, and what follows (the reason)
    // is for the terminal.
    let lost = std::cell::Cell::new(false);
    let mut read = |b: &mut [u8]| {
        if lost.get() {
            return Ok(0);
        }
        let n = reader.read(b)?;
        lost.set(&b[..n] == PROGRAM_RESET);
        Ok(if lost.get() { 0 } else { n })
    };
    let mut write = |b: &[u8]| {
        if !lost.get() {
            shared.send_binary(to_backend, b);
        }
    };
    let cancelled = || shared.zmodem_cancel.load(Relaxed);
    let result = match kind {
        crate::zmodem::Detect::Receive(_) if !confirm_receive(shared, pick, show) => {
            // Tell sz to stop.
            write(&crate::zmodem::CANCEL);
            refused = true;
            Err(tr!("receive refused").into())
        }
        crate::zmodem::Detect::Receive(_) => {
            let dir = crate::zmodem::download_dir();
            show("\r\n");
            let mut line = |text: &str| show(&format!("\r\x1b[2K\x1b[2mZmodem\x1b[0m {text}"));
            let mut io = crate::zmodem::Io {
                read: &mut read,
                write: &mut write,
                status: &mut line,
                cancelled: &cancelled,
            };
            crate::zmodem::receive(initial, &mut io, &dir).map(|(files, rest)| {
                let names: Vec<String> = files.iter().map(|f| f.display().to_string()).collect();
                (tr!("received in {}", names.join(", ")), rest)
            })
        }
        _ => {
            show(&format!(
                "\r\n\x1b[2m{}\x1b[0m",
                tr!("Zmodem: choose the files to send…")
            ));
            let files = ask(shared, pick, Duration::from_secs(600), |id| {
                let _ = ui.send(SessionEvent::ZmodemPick(id));
            });
            match files {
                Some(files) if !files.is_empty() => {
                    let mut line = |text: &str| show(&format!("\r\x1b[2K\x1b[2mZmodem\x1b[0m {text}"));
                    let mut io = crate::zmodem::Io {
                        read: &mut read,
                        write: &mut write,
                        status: &mut line,
                        cancelled: &cancelled,
                    };
                    crate::zmodem::send(initial, &mut io, &files).map(|rest| (tr!("Files sent: {}", files.len()), rest))
                }
                _ => {
                    // Tell rz to stop.
                    write(&crate::zmodem::CANCEL);
                    refused = true;
                    Err(tr!("send cancelled").into())
                }
            }
        }
    };
    // The keyboard is back, also while what is left on its way is discarded.
    shared.zmodem_active.store(false, Relaxed);
    let failed = result.is_err();
    let mut rest = match result {
        Ok((msg, rest)) => {
            show(&format!("\r\n\x1b[32mZmodem: {msg}\x1b[0m\r\n"));
            rest
        }
        Err(e) => {
            show(&format!("\r\n\x1b[31mZmodem: {e}\x1b[0m\r\n"));
            if refused {
                Vec::new()
            } else {
                crate::zmodem::discard_in_flight(&mut read)
            }
        }
    };
    if lost.get() {
        rest.extend_from_slice(PROGRAM_RESET);
    }
    (rest, failed)
}

/// Whether every row under the cursor's is empty, as it is under the prompt
/// of a shell. A program that draws the whole screen without the alternate
/// one, which is all a `vt100`, `vt220` or `linux` console gives it, nearly
/// always has something there: tmux its status line, nano its help, vi its
/// `~`. Wherever the viewport is.
fn nothing_below_cursor(t: &Terminal) -> bool {
    let bar = t.scrollbar();
    // Rows of history from the top of the viewport down to the screen.
    let above = bar.total.saturating_sub(bar.len).saturating_sub(bar.offset);
    let Ok(above) = i64::try_from(above) else {
        return false;
    };
    let (_, y) = t.cursor_pos();
    (i64::from(y) + 1..i64::from(t.rows())).all(|row| {
        t.wrapped_row(above + row)
            .is_some_and(|(chars, _)| chars.iter().all(|(_, c)| *c == ' '))
    })
}

fn apply_term_settings(term: &mut Terminal, opts: &crate::term_options::TermOptions) {
    let st = crate::settings::get();
    term.set_scrollback_lines(opts.scrollback_or(st.scrollback));
    let shape = match st.cursor {
        crate::settings::CursorKind::Block => CursorShape::Block,
        crate::settings::CursorKind::Beam => CursorShape::Bar,
        crate::settings::CursorKind::Underline => CursorShape::Underline,
    };
    term.set_default_cursor(shape, false);
    term.apply_theme(opts.theme());
}

/// e.g. "es_ES.UTF-8" from the macOS locale (cached once).
#[cfg(target_os = "macos")]
fn process_name(pid: i32) -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is valid for its whole length.
    let n = unsafe { libc::proc_name(pid, buf.as_mut_ptr().cast(), buf.len() as u32) };
    (n > 0).then(|| String::from_utf8_lossy(&buf[..n as usize]).into_owned())
}

#[cfg(not(target_os = "macos"))]
fn process_name(pid: i32) -> Option<String> {
    std::fs::read_to_string(format!("/proc/{pid}/comm"))
        .ok()
        .map(|s| s.trim().to_string())
}

pub fn default_lang() -> String {
    static CACHED: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            std::process::Command::new("/usr/bin/defaults")
                .args(["read", "-g", "AppleLocale"])
                .output()
                .ok()
                .and_then(|o| o.status.success().then_some(o.stdout))
                .and_then(|b| String::from_utf8(b).ok())
                .map(|l| l.trim().split('@').next().unwrap_or("").to_string())
                .filter(|l| {
                    l.contains('_')
                        && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                        && std::path::Path::new(&format!("/usr/share/locale/{l}.UTF-8")).is_dir()
                })
                .map(|l| format!("{l}.UTF-8"))
                .unwrap_or_else(|| "en_US.UTF-8".into())
        })
        .clone()
}

/// Current directory of a process (macOS).
pub fn process_cwd(pid: u32) -> Option<std::path::PathBuf> {
    use std::os::unix::ffi::OsStrExt;
    // SAFETY: proc_pidinfo writes at most `size` bytes into `info`.
    unsafe {
        let mut info: libc::proc_vnodepathinfo = std::mem::zeroed();
        let size = std::mem::size_of::<libc::proc_vnodepathinfo>() as i32;
        let n = libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            &mut info as *mut _ as *mut libc::c_void,
            size,
        );
        if n != size {
            return None;
        }
        let raw = &info.pvi_cdir.vip_path;
        let bytes: Vec<u8> = raw
            .iter()
            .flatten()
            .take_while(|&&c| c != 0)
            .map(|&c| c as u8)
            .collect();
        let p = std::path::PathBuf::from(std::ffi::OsStr::from_bytes(&bytes));
        p.is_dir().then_some(p)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only deliberate keys decide; anything else is ignored, not "close".
    #[test]
    fn reconnect_keys() {
        assert_eq!(reconnect_choice(b"r"), Some(true));
        assert_eq!(reconnect_choice(b"R"), Some(true));
        assert_eq!(reconnect_choice(b"\r"), Some(true));
        assert_eq!(reconnect_choice(b"\x1b"), Some(false));
        assert_eq!(reconnect_choice(b"\x04"), Some(false));
        assert_eq!(reconnect_choice(b"x"), None);
        assert_eq!(reconnect_choice(b" "), None);
        // An arrow key arrives as one escape sequence: not a bare Esc.
        assert_eq!(reconnect_choice(b"\x1b[A"), None);
    }

    #[test]
    fn wait_choice_skips_noise_and_closes_on_disconnect() {
        let (tx, rx) = flume::unbounded();
        tx.send(b"x".to_vec()).unwrap();
        // Typed before the prompt: drained, so this does not count.
        let t = std::thread::spawn(move || wait_reconnect_choice(&rx));
        std::thread::sleep(std::time::Duration::from_millis(50));
        tx.send(b"q".to_vec()).unwrap();
        drop(tx);
        assert!(!t.join().unwrap());
    }

    #[test]
    fn auto_retry_keeps_trying_until_told_to_stop() {
        let secs = |t| Some(Duration::from_secs(t));
        let mut r = AutoRetry::new(true);
        // Nothing was established yet: the user decides.
        assert_eq!(r.after(None, true), None);
        let first = r.after(secs(3600), true).unwrap();
        // Failed attempts go on, further apart, up to a minute.
        let waits: Vec<_> = (0..12).map(|_| r.after(None, true).unwrap()).collect();
        assert!(r.is_retrying());
        assert_eq!(waits[0], first * 2);
        assert!(waits.windows(2).all(|w| w[0] <= w[1]));
        assert_eq!(waits[11], Duration::from_secs(60));
        // Back for a moment is not back; for a while, it is.
        assert_eq!(r.after(secs(2), true), secs(60));
        assert_eq!(r.after(secs(90), true), Some(first));
        // A refusal ends it, and so does the next failure after that.
        assert_eq!(r.after(None, false), None);
        assert_eq!(r.after(None, true), None);
        r.after(secs(1), true);
        r.stop();
        assert_eq!(r.after(None, true), None);
        assert_eq!(AutoRetry::new(false).after(secs(90), true), None);
    }

    #[test]
    fn esc_during_an_attempt_cancels_the_next_one() {
        let (tx, rx) = flume::unbounded();
        let soon = Duration::from_millis(1);
        tx.send(b"x\x1b".to_vec()).unwrap();
        assert!(auto_reconnect_wait_blocking(&rx, soon, true));
        tx.send(b"\x1b".to_vec()).unwrap();
        assert!(!auto_reconnect_wait_blocking(&rx, soon, true));
        // Typed into the session just before it dropped.
        tx.send(b"\x1b".to_vec()).unwrap();
        assert!(auto_reconnect_wait_blocking(&rx, soon, false));
    }

    #[test]
    fn down_info_is_set_changed_and_cleared() {
        struct NoResize;
        impl Resizer for NoResize {
            fn resize(&self, _: GridSize, _: u16, _: u16) {}
        }
        let s = Session::from_streams(
            GridSize { cols: 80, rows: 10 },
            Box::new(std::io::empty()),
            Box::new(std::io::sink()),
            Box::new(NoResize),
        );
        assert_eq!(s.down_info(), None);
        // Nothing to change while the link is not down.
        set_down_wait(&s.down, DownWait::Choice);
        assert_eq!(s.down_info(), None);
        set_down(
            &s.down,
            Some(DownInfo::new("\nThe connection was lost.\n", true, DownWait::AutoRetry)),
        );
        set_down_wait(&s.down, DownWait::Choice);
        let info = s.down_info().unwrap();
        assert_eq!(info.wait, DownWait::Choice);
        assert!(info.was_up && info.reason == "The connection was lost.");
        set_down(&s.down, None);
        assert_eq!(s.down_info(), None);
    }

    #[test]
    fn osc7() {
        struct NoResize;
        impl Resizer for NoResize {
            fn resize(&self, _: GridSize, _: u16, _: u16) {}
        }
        let s = Session::from_streams(
            GridSize { cols: 80, rows: 10 },
            Box::new(std::io::empty()),
            Box::new(std::io::sink()),
            Box::new(NoResize),
        );
        s.write_to_screen(b"x\x1b]7;file://web1/var/log\x07$ ");
        assert_eq!(s.reported_cwd.lock().unwrap().as_deref(), Some("/var/log"));
        s.write_to_screen(b"\x1b]7;file://h/home/ana/Mis%20cosas\x1b\\");
        assert_eq!(s.reported_cwd.lock().unwrap().as_deref(), Some("/home/ana/Mis cosas"));
    }

    /// An app that starts synchronized output and never ends it must not freeze
    /// the view: the watchdog wakes the UI once the safety ceiling has passed.
    #[test]
    fn unreleased_sync_output_still_wakes_ui() {
        struct NoResize;
        impl Resizer for NoResize {
            fn resize(&self, _: GridSize, _: u16, _: u16) {}
        }
        let s = Session::from_streams(
            GridSize { cols: 80, rows: 10 },
            Box::new(std::io::empty()),
            Box::new(std::io::sink()),
            Box::new(NoResize),
        );
        // Let the reader hit EOF so its own events are out of the way.
        std::thread::sleep(Duration::from_millis(50));
        while s.events.try_recv().is_ok() {}

        let start = Instant::now();
        s.write_to_screen(b"\x1b[?2026hframe without end");
        assert!(s.is_render_held());
        let woke = loop {
            match s.events.recv_timeout(Duration::from_secs(2)) {
                Ok(SessionEvent::Wakeup) => break start.elapsed(),
                Ok(_) => {}
                Err(e) => panic!("no wakeup after an unreleased hold: {e:?}"),
            }
        };
        assert!(woke >= RENDER_HOLD_CEILING, "woke too early: {woke:?}");
        assert!(!s.is_render_held());

        // Subsequent normal holds followed by another unreleased hold still re-arm cleanly.
        s.write_to_screen(b"\x1b[?2026l");
        while s.events.try_recv().is_ok() {}
        for _ in 0..5 {
            s.write_to_screen(b"\x1b[?2026hshort\x1b[?2026l");
        }
        while s.events.try_recv().is_ok() {}
        let start2 = Instant::now();
        s.write_to_screen(b"\x1b[?2026hsecond unreleased");
        assert!(s.is_render_held());
        let woke2 = loop {
            match s.events.recv_timeout(Duration::from_secs(2)) {
                Ok(SessionEvent::Wakeup) => break start2.elapsed(),
                Ok(_) => {}
                Err(e) => panic!("no wakeup after second unreleased hold: {e:?}"),
            }
        };
        assert!(woke2 >= RENDER_HOLD_CEILING, "second woke too early: {woke2:?}");
        assert!(!s.is_render_held());
    }

    #[test]
    fn startup_command_exit_code_and_log() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-session-log-{}", std::process::id()));
        let opts = crate::profiles::LocalOpts {
            shell: Some("/bin/sh".into()),
            no_login: true,
            startup_command: "echo HOLA-$((1+2)); exit 3".into(),
            ..Default::default()
        };
        let mut s = Session::local_shell(GridSize { cols: 80, rows: 10 }, &opts).unwrap();
        s.set_terminal(
            crate::term_options::TermOptions {
                log: true,
                log_dir: dir.display().to_string(),
                scrollback: 123,
                ..Default::default()
            },
            "prueba",
        );
        let start = std::time::Instant::now();
        loop {
            match s.events.recv_timeout(std::time::Duration::from_secs(5)) {
                Ok(SessionEvent::Exited) => break,
                Ok(_) => {}
                Err(e) => panic!("{e:?}"),
            }
            assert!(start.elapsed().as_secs() < 5);
        }
        let until = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while s.exit_code().is_none() && std::time::Instant::now() < until {
            thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(s.exit_code(), Some(3));
        drop(s);
        let logs: Vec<_> = std::fs::read_dir(&dir).unwrap().flatten().collect();
        assert_eq!(logs.len(), 1);
        let text = std::fs::read_to_string(logs[0].path()).unwrap();
        assert!(text.contains("HOLA-3"), "{text:?}");
        assert!(!text.contains('\x1b'), "{text:?}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn login_script_answers_prompts() {
        use crate::script::Step;
        let opts = crate::profiles::LocalOpts {
            shell: Some("/bin/sh".into()),
            args: vec![
                "-c".into(),
                "printf 'usuario: '; read u; printf 'Clave: '; read p; echo \"OK-$u-$p\"; sleep 3".into(),
            ],
            ..Default::default()
        };
        let mut s = Session::local_shell(GridSize { cols: 80, rows: 10 }, &opts).unwrap();
        // Set late on purpose: the first prompt may already be out.
        std::thread::sleep(std::time::Duration::from_millis(300));
        s.set_login_script(vec![
            Step {
                expect: "usuario:".into(),
                send: "ana".into(),
            },
            Step {
                expect: "/[Cc]lave: $/".into(),
                send: "s3cr3t".into(),
            },
        ]);
        let start = std::time::Instant::now();
        loop {
            let text = s.screen_text();
            if text.contains("OK-ana-s3cr3t") {
                break;
            }
            assert!(start.elapsed().as_secs() < 5, "{text}");
            std::thread::sleep(std::time::Duration::from_millis(30));
        }
    }

    #[test]
    fn lang_is_utf8_locale() {
        let l = default_lang();
        assert!(l.ends_with(".UTF-8") && l.contains('_'), "{l}");
    }

    #[test]
    fn own_cwd() {
        let cwd = process_cwd(std::process::id()).unwrap();
        assert_eq!(
            cwd.canonicalize().unwrap(),
            std::env::current_dir().unwrap().canonicalize().unwrap()
        );
    }

    #[test]
    fn closing_local_shell_does_not_execute_unsubmitted_line() {
        let marker = std::env::temp_dir().join(format!("cefiro-pty-noexec-{}", crate::profiles::new_id("m")));
        let _ = std::fs::remove_file(&marker);
        let opts = crate::profiles::LocalOpts {
            shell: Some("/bin/sh".into()),
            no_login: true,
            ..Default::default()
        };
        let s = Session::local_shell(GridSize { cols: 120, rows: 10 }, &opts).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(150));
        let line = format!("touch '{}'", marker.display());
        s.write(line.as_bytes().to_vec());
        let start = std::time::Instant::now();
        while !s.screen_text().contains("touch ") {
            assert!(start.elapsed().as_secs() < 5, "{}", s.screen_text());
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(s);
        std::thread::sleep(std::time::Duration::from_millis(300));
        assert!(!marker.exists(), "closing the tab executed an unsubmitted command");
    }

    #[test]
    fn closing_local_shell_delivers_sighup_before_sigkill() {
        let marker = std::env::temp_dir().join(format!("cefiro-pty-hup-{}", crate::profiles::new_id("h")));
        let _ = std::fs::remove_file(&marker);
        let cmd = format!(
            "trap 'echo hup > \"{}\"; exit 0' HUP; echo READY; sleep 30",
            marker.display()
        );
        let opts = crate::profiles::LocalOpts {
            shell: Some("/bin/sh".into()),
            args: vec!["-c".into(), cmd],
            ..Default::default()
        };
        let s = Session::local_shell(GridSize { cols: 80, rows: 10 }, &opts).unwrap();
        let start = std::time::Instant::now();
        while !s.screen_text().contains("READY") {
            assert!(start.elapsed().as_secs() < 5, "{}", s.screen_text());
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        drop(s);
        let wait = std::time::Instant::now();
        while !marker.exists() && wait.elapsed().as_secs() < 2 {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        let body = std::fs::read_to_string(&marker).unwrap_or_default();
        let _ = std::fs::remove_file(&marker);
        assert!(body.contains("hup"), "expected SIGHUP trap output, got {body:?}");
    }

    /// A session fed by a channel, as the remote backends do it.
    fn channel_session(rows: u16) -> (Session, flume::Sender<Vec<u8>>, flume::Receiver<Vec<u8>>) {
        struct NoResize;
        impl Resizer for NoResize {
            fn resize(&self, _: GridSize, _: u16, _: u16) {}
        }
        let (screen_tx, screen_rx) = flume::unbounded::<Vec<u8>>();
        let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
        let s = Session::from_streams(
            GridSize { cols: 80, rows },
            Box::new(crate::ssh::ChanReader {
                rx: screen_rx,
                pending: Vec::new(),
            }),
            Box::new(crate::ssh::ChanWriter(keys_tx)),
            Box::new(NoResize),
        );
        s.watch_screen(screen_tx.downgrade());
        (s, screen_tx, keys_rx)
    }

    fn wait(s: &Session, needle: &str) {
        let start = Instant::now();
        while !s.screen_text().contains(needle) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "waiting for {needle:?}:\n{}",
                s.screen_text()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// The number of the next question about the files to send.
    fn picker(s: &Session) -> u64 {
        loop {
            match s.events.recv_timeout(Duration::from_secs(5)) {
                Ok(SessionEvent::ZmodemPick(id)) => return id,
                Ok(_) => {}
                Err(e) => panic!("{e}: {}", s.screen_text()),
            }
        }
    }

    const VIM: &[u8] = b"$ vim\r\n\x1b[?1049h\x1b[?1003h\x1b[?1006h\x1b[?2004h\x1b[>1u\x1b(0vim text";

    fn assert_clean(s: &Session) {
        let t = s.term.lock().unwrap();
        assert!(!t.is_alt_screen());
        assert!(!t.mouse_tracking());
        assert_eq!(t.kitty_keyboard_flags(), 0);
        assert!(!t.mode(crate::vt::sys::GHOSTTY_MODE_BRACKETED_PASTE));
    }

    /// What a program left on goes with it when the link drops, even if its
    /// output was still waiting to be shown; the primary screen stays.
    #[test]
    fn a_dropped_link_leaves_the_modes_of_its_program() {
        let (s, screen_tx, _keys) = channel_session(10);
        set_link(&s.link, LINK_UP);
        // The reader is held here, so everything queues up behind it.
        let held = s.term.lock().unwrap();
        screen_tx.send(VIM.to_vec()).unwrap();
        for _ in 0..50 {
            screen_tx.send(b"\x1b[?1000h\x1b[>5umore".to_vec()).unwrap();
        }
        // Cut in the middle of a title.
        screen_tx.send(b"\x1b]0;half a ti".to_vec()).unwrap();
        set_link(&s.link, LINK_DOWN);
        screen_tx.send(b"\r\nThe connection was lost.\r\n".to_vec()).unwrap();
        drop(held);
        wait(&s, "The connection was lost.");
        assert_clean(&s);
        let text = s.screen_text();
        assert!(text.contains("$ vim") && !text.contains("vim text"), "{text}");

        // A failed connection had no program: nothing is sent.
        set_link(&s.link, LINK_CONNECTING);
        screen_tx.send(b"\x1b[?1049hstill here".to_vec()).unwrap();
        set_link(&s.link, LINK_DOWN);
        wait(&s, "still here");
        assert!(s.term.lock().unwrap().is_alt_screen());
    }

    /// Against a real server that breaks the connection.
    #[test]
    fn telnet_reconnects_to_a_clean_screen() {
        use std::os::fd::AsRawFd;
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (cut_tx, cut_rx) = flume::bounded::<()>(1);
        let server = thread::spawn(move || {
            let (mut c, _) = l.accept().unwrap();
            c.write_all(VIM).unwrap();
            cut_rx.recv().unwrap();
            // Closing with SO_LINGER at 0 resets the connection.
            let now = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: a valid option of the size given.
            unsafe {
                libc::setsockopt(
                    c.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    (&raw const now).cast(),
                    size_of::<libc::linger>() as u32,
                )
            };
            drop(c);
            let (mut c, _) = l.accept().unwrap();
            c.write_all(b"new shell $ ").unwrap();
            c
        });
        let s = crate::telnet::connect_session("127.0.0.1".into(), port, Default::default(), None);
        let start = Instant::now();
        while !s.term.lock().unwrap().is_alt_screen() {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", s.screen_text());
            thread::sleep(Duration::from_millis(5));
        }
        cut_tx.send(()).unwrap();
        wait(&s, "Press R");
        assert_clean(&s);
        assert!(s.screen_text().contains("$ vim"));
        thread::sleep(Duration::from_millis(50));
        s.write(b"r".to_vec());
        wait(&s, "new shell $");
        drop(server.join().unwrap());
    }

    /// Every backend with a shell behind it says where its output goes.
    #[test]
    fn backends_with_a_shell_undo_its_modes() {
        // Bound but never accepting: nobody else gets the port.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (host, port) = ("127.0.0.1".to_string(), l.local_addr().unwrap().port());
        let ssh = crate::ssh::SshTarget {
            host: host.clone(),
            port,
            user: "ana".into(),
            ..Default::default()
        };
        let proxmox = toml::from_str(&format!("mode = \"machine\"\nhost = \"{host}\"\nport = {port}")).unwrap();
        let truenas = crate::nas::NasTarget {
            mode: crate::nas::NasMode::Machine,
            host: host.clone(),
            port,
            ..Default::default()
        };
        for (name, s) in [
            ("ssh", crate::ssh::connect_session(ssh)),
            (
                "telnet",
                crate::telnet::connect_session(host, port, Default::default(), None),
            ),
            (
                "serial",
                crate::serial::connect_session("/dev/cu.none".into(), 9600, Default::default()),
            ),
            ("proxmox", crate::proxmox::connect_session_with_snapshot(proxmox, None)),
            (
                "unraid",
                crate::nas::connect_session_with_snapshot(crate::nas::Nas::Unraid, truenas.clone(), None),
            ),
            (
                "truenas",
                crate::nas::connect_session_with_snapshot(crate::nas::Nas::TrueNas, truenas, None),
            ),
        ] {
            assert!(s.link.screen.get().is_some(), "{name}");
        }
    }

    const RZ: &[u8] = b"**\x18B0100000023be50\r\x8a\x11";

    /// ⌃C works while the files are being chosen, `rz` repeating itself does
    /// not ask again, and an answer that comes late is for nobody.
    #[test]
    fn zmodem_upload_question_can_be_cancelled() {
        let (s, screen_tx, keys_rx) = channel_session(20);
        screen_tx.send(RZ.to_vec()).unwrap();
        let first = picker(&s);
        assert!(s.zmodem_asks(first));
        // Typing does nothing meanwhile.
        s.write(b"x\r".to_vec());
        screen_tx.send(RZ.to_vec()).unwrap();
        screen_tx.send([RZ, RZ, b"$ ready"].concat()).unwrap();
        let start = Instant::now();
        s.write(vec![0x03]);
        wait(&s, "$ ready");
        assert!(start.elapsed() < Duration::from_secs(3), "{:?}", start.elapsed());
        let text = s.screen_text();
        assert_eq!(text.matches("choose the files").count(), 1, "{text}");
        assert!(text.contains("send cancelled") && !text.contains("B01"), "{text}");
        assert!(!s.transferring() && !s.zmodem_asks(first));
        assert!(!s.events.try_iter().any(|e| matches!(e, SessionEvent::ZmodemPick(_))));
        let sent: Vec<u8> = keys_rx.try_iter().flatten().collect();
        assert!(sent.starts_with(&crate::zmodem::CANCEL) && !sent.contains(&b'x'));

        // Another `rz` later. The panel of the first one is still open, and is
        // answered both before and after the second question.
        let secret = vec![std::path::PathBuf::from("/etc/hosts")];
        s.zmodem_answer(first, Some(secret.clone()));
        thread::sleep(Duration::from_millis(1000));
        screen_tx.send(RZ.to_vec()).unwrap();
        let second = picker(&s);
        assert_ne!(first, second);
        s.zmodem_answer(first, Some(secret));
        s.zmodem_answer(first, None);
        thread::sleep(Duration::from_millis(250));
        assert!(s.transferring() && s.zmodem_asks(second), "{}", s.screen_text());
        s.zmodem_answer(second, None);
        let start = Instant::now();
        while s.transferring() {
            assert!(start.elapsed() < Duration::from_secs(5));
            thread::sleep(Duration::from_millis(5));
        }
        assert!(keys_rx.try_iter().flatten().all(|b| b == 0x18 || b == 8));
    }

    /// The link drops in the middle of a transfer: it ends, and the reason
    /// shows instead of being taken for file data.
    #[test]
    fn a_dropped_link_ends_the_zmodem_transfer() {
        let (s, screen_tx, _keys) = channel_session(20);
        set_link(&s.link, LINK_UP);
        screen_tx.send(b"rz\r**\x18B00000000000000\r\x8a\x11".to_vec()).unwrap();
        wait(&s, "to refuse.");
        s.write(vec![b'\r']);
        thread::sleep(Duration::from_millis(50));
        set_link(&s.link, LINK_DOWN);
        screen_tx.send(b"\r\nThe reason.\r\n".to_vec()).unwrap();
        wait(&s, "The reason.");
        assert!(s.screen_text().contains("connection closed"), "{}", s.screen_text());
        assert!(!s.transferring());
    }

    /// ⌃C in a local shell in the middle of a download: the blocks on their
    /// way are not printed, the prompt is, and nothing waits for more output.
    #[test]
    fn cancelled_download_in_a_local_shell_shows_only_the_prompt() {
        let dir = std::env::temp_dir().join(crate::profiles::new_id("zmodem-pty"));
        std::fs::create_dir(&dir).unwrap();
        let mut block = Vec::new();
        for _ in 0..20 {
            block.extend_from_slice(&[b"junk-line\r\n".repeat(90).as_slice(), b"\x18iABCD"].concat());
        }
        std::fs::write(dir.join("block"), &block).unwrap();
        // The other side: a request and, once accepted, blocks that go on
        // for a while after ⌃C.
        let cmd = format!(
            "stty raw -echo; printf 'rz\\r**\\030B00000000000000\\r\\212\\021'; dd bs=1 count=1 2>/dev/null >/dev/null; \
             for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do cat '{0}/block'; sleep 0.02; done; \
             printf '$ prompt'; sleep 20",
            dir.display()
        );
        let opts = crate::profiles::LocalOpts {
            shell: Some("/bin/sh".into()),
            args: vec!["-c".into(), cmd],
            ..Default::default()
        };
        let s = Session::local_shell(GridSize { cols: 80, rows: 20 }, &opts).unwrap();
        wait(&s, "to refuse.");
        s.write(vec![b'\r']);
        thread::sleep(Duration::from_millis(50));
        s.write(vec![0x03]);
        wait(&s, "$ prompt");
        let text = s.screen_text();
        assert!(text.contains("cancelled") && !text.contains("junk"), "{text}");
        drop(s);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_return_as_a_key_of_its_own_accepts_a_download() {
        let (late, after) = (Duration::from_secs(2), Duration::from_millis(500));
        for key in [&b"\r"[..], b"\n", b"\x1b[13u", b"\x1b[13;1u", b"\x1b[13;1:1u"] {
            assert_eq!(receive_choice(key, late, after), Some(true), "{key:?}");
            // Pressed before the question could be read.
            assert_eq!(receive_choice(key, Duration::from_millis(100), after), None, "{key:?}");
        }
        // Pasted or typed ahead for the shell, with its Return.
        for text in [&b"ls -l\r"[..], b"\r\r", b"make\rmake install\r", b"y", b"\x1b[13;2u"] {
            assert_eq!(receive_choice(text, late, after), None, "{text:?}");
        }
        for key in [&b"\x1b"[..], b"\x1b[27u", b"\x1b[27;1u"] {
            assert_eq!(receive_choice(key, Duration::ZERO, after), Some(false), "{key:?}");
        }
    }

    /// A line pasted while the question about a download waits is not its
    /// answer, and is not typed either.
    #[test]
    fn a_pasted_line_does_not_accept_a_download() {
        let (s, screen_tx, keys_rx) = channel_session(20);
        screen_tx.send(b"rz\r**\x18B00000000000000\r\x8a\x11".to_vec()).unwrap();
        wait(&s, "to refuse.");
        s.write(b"cat notes.txt\r".to_vec());
        thread::sleep(Duration::from_millis(200));
        assert!(s.transferring(), "{}", s.screen_text());
        assert_eq!(keys_rx.try_iter().flatten().collect::<Vec<u8>>(), b"");
        s.write(vec![0x1b]);
        wait(&s, "receive refused");
        assert_eq!(typed(&keys_rx), crate::zmodem::CANCEL);
    }

    /// A transfer that starts in the read where another one ends (`rz; sz x`
    /// on one line) is a transfer too, not text for the screen.
    #[test]
    fn a_transfer_right_behind_another_is_seen() {
        let (s, screen_tx, keys_rx) = channel_session(20);
        let file = std::env::temp_dir().join(crate::profiles::new_id("zmodem-up"));
        std::fs::write(&file, b"").unwrap();
        // `rz` on the other side takes an empty file: from its start, and done.
        screen_tx.send(RZ.to_vec()).unwrap();
        s.zmodem_answer(picker(&s), Some(vec![file.clone()]));
        let from_the_start = crate::zmodem::hex_header(9, b"\r\x8a\x11");
        screen_tx.send([&from_the_start[..], RZ].concat()).unwrap();
        // It ends when this side says so, and `sz` starts at once.
        let mut sent = Vec::new();
        while !sent.windows(4).any(|w| w == b"\x18B08") {
            sent.extend(keys_rx.recv_timeout(Duration::from_secs(5)).unwrap());
        }
        let end = crate::zmodem::hex_header(8, b"\r\x8a");
        screen_tx
            .send([&end[..], b"rz\r**\x18B00000000000000\r\x8a\x11"].concat())
            .unwrap();
        wait(&s, "to refuse.");
        s.write(vec![0x1b]);
        wait(&s, "receive refused");
        let text = s.screen_text();
        assert!(text.contains("Files sent: 1") && !text.contains("B0000"), "{text}");
        let _ = std::fs::remove_file(file);
    }

    fn steps(pairs: &[(&str, &str)]) -> Vec<crate::script::Step> {
        let step = |(expect, send): &(&str, &str)| crate::script::Step {
            expect: (*expect).into(),
            send: (*send).into(),
        };
        pairs.iter().map(step).collect()
    }

    /// What reaches the other side next.
    fn typed(keys: &flume::Receiver<Vec<u8>>) -> Vec<u8> {
        keys.recv_timeout(Duration::from_secs(5)).unwrap()
    }

    /// Nothing reaches the other side for a moment.
    fn nothing_typed(keys: &flume::Receiver<Vec<u8>>, s: &Session) {
        thread::sleep(Duration::from_millis(200));
        let sent: Vec<u8> = keys.try_iter().flatten().collect();
        assert_eq!(sent, b"", "{}", s.screen_text());
    }

    /// A login script answers on the connection it runs on and no later: a
    /// step that never matched doesn't wait across a drop of the link, and
    /// each new connection starts from the first step.
    #[test]
    fn login_script_runs_once_on_each_connection() {
        let (mut s, screen_tx, keys) = channel_session(10);
        set_link(&s.link, LINK_CONNECTING);
        set_link(&s.link, LINK_UP);
        s.set_login_script(steps(&[("login:", "ana"), ("Password:", "s3cr3t")]));
        screen_tx.send(b"host login: ".to_vec()).unwrap();
        assert_eq!(typed(&keys), b"ana\r");
        // The link drops before the second step: nothing answers it later.
        set_link(&s.link, LINK_DOWN);
        screen_tx.send(b"\r\nPassword: ".to_vec()).unwrap();
        nothing_typed(&keys, &s);
        // The next connection starts from the first step, not from there.
        set_link(&s.link, LINK_CONNECTING);
        set_link(&s.link, LINK_UP);
        screen_tx.send(b"\r\nPassword: ".to_vec()).unwrap();
        nothing_typed(&keys, &s);
        screen_tx.send(b"\r\nhost login: ".to_vec()).unwrap();
        assert_eq!(typed(&keys), b"ana\r");
        screen_tx.send(b"\r\nPassword: ".to_vec()).unwrap();
        assert_eq!(typed(&keys), b"s3cr3t\r");
        // Done: the same texts later are for the user.
        screen_tx.send(b"\r\n$ sudo -s\r\nPassword: ".to_vec()).unwrap();
        nothing_typed(&keys, &s);
        // And all of it again after another drop.
        set_link(&s.link, LINK_DOWN);
        set_link(&s.link, LINK_CONNECTING);
        set_link(&s.link, LINK_UP);
        screen_tx.send(b"\r\nhost login: ".to_vec()).unwrap();
        assert_eq!(typed(&keys), b"ana\r");
    }

    /// Once the user types for the other side, the steps still waiting have
    /// a limit. What is typed while connecting, which answers this app's own
    /// questions, doesn't start it.
    #[test]
    fn login_script_stops_waiting_some_time_after_a_key() {
        let long_enough = crate::script::AFTER_A_KEY + Duration::from_millis(100);
        let (mut s, screen_tx, keys) = channel_session(10);
        set_link(&s.link, LINK_CONNECTING);
        s.set_login_script(steps(&[("login:", "ana"), ("Password:", "s3cr3t")]));
        s.write(b"yes\r".to_vec());
        assert_eq!(typed(&keys), b"yes\r");
        set_link(&s.link, LINK_UP);
        thread::sleep(long_enough);
        screen_tx.send(b"host login: ".to_vec()).unwrap();
        assert_eq!(typed(&keys), b"ana\r");
        // Return, to wake the console up: the step left has until then.
        s.write(b"\r".to_vec());
        assert_eq!(typed(&keys), b"\r");
        thread::sleep(long_enough);
        screen_tx.send(b"\r\n[sudo] Password: ".to_vec()).unwrap();
        nothing_typed(&keys, &s);
    }

    /// A serial console is fitted at a prompt with nothing under it, and not
    /// while something typed is still on its way to the other side.
    #[test]
    fn a_serial_console_is_fitted_only_at_a_bare_prompt() {
        fn show(s: &Session, screen: &flume::Sender<Vec<u8>>, bytes: &[u8], until: &str) {
            screen.send(bytes.to_vec()).unwrap();
            wait(s, until);
        }
        let (mut s, screen_tx, keys) = channel_session(10);
        s.link.set_serial_line(true);
        set_link(&s.link, LINK_UP);
        s.resize(GridSize { cols: 100, rows: 10 }, 9, 18);
        // History above, and the prompt in the middle of the screen.
        let history: Vec<u8> = (0..30).flat_map(|i| format!("line {i}\r\n").into_bytes()).collect();
        let prompt = [&history[..], b"\x1b[5;1H\x1b[Jana@vm:~$ "].concat();
        show(&s, &screen_tx, &prompt, "ana@vm");
        // tmux draws its status line on the last row, wherever the cursor is.
        show(&s, &screen_tx, b"\x1b7\x1b[10;1H[0] 0:bash*\x1b8", "0:bash");
        assert!(!s.fit_serial_guest(), "over a status line");
        let look_at_history = |s: &Session| {
            let mut t = s.term.lock().unwrap();
            t.scroll_viewport(crate::vt::ScrollViewport::Top);
        };
        look_at_history(&s);
        assert!(!s.fit_serial_guest(), "over a status line, looking at the history");
        let no_status = b"\x1b7\x1b[10;1H\x1b[2K\x1b[1;1Hcleared\x1b8";
        show(&s, &screen_tx, no_status, "cleared");
        // A paste that the port is still pacing out, or that waits for it.
        s.link.set_sending(true);
        assert!(!s.fit_serial_guest(), "behind a paste under way");
        s.link.set_sending(false);
        let (backlog, queued) = flume::unbounded::<Vec<u8>>();
        s.watch_backlog(backlog.downgrade());
        backlog.send(b"ls\r".to_vec()).unwrap();
        assert!(!s.fit_serial_guest(), "behind a paste that waits");
        queued.recv().unwrap();
        look_at_history(&s);
        assert!(s.fit_serial_guest(), "{}", s.screen_text());
        let command = typed(&keys);
        assert!(command.starts_with(b" stty rows 10 cols 100"), "{command:?}");
    }
}
