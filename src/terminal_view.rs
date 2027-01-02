//! Draws a `Session` (`libghostty-vt` via `GhosttyRenderState`) with incremental
//! dirty-row shaping cache, Kitty Graphics rendering, and forwards keyboard,
//! text input, mouse, focus and scroll events to it. When a remote link drops
//! it shows why in a band at the foot of the pane, with Reconnect / Close
//! buttons that send the same keys as the keyboard. A remote desktop (VNC,
//! RDP, Proxmox noVNC, TrueNAS SPICE or VNC) is drawn under a toolbar band, and can be
//! switched to view-only while connected; a Proxmox, TrueNAS or Unraid server pane
//! shows its dashboard instead. Reports what the status bar shows about the
//! pane (`PaneStatus`).
//!
//! Terminal side: copies selections as plain text and HTML with their colors,
//! selects prompt-aware lines and moves the shell's cursor on ⌥-click at an
//! editable prompt (OSC 133), applies the clipboard-write policy for
//! programs (OSC 52: the focused, writable pane writes; others ask or are
//! refused), shows where links really go before opening or copying them, and
//! drives the incremental find bar. Selection anchors are tracked references
//! and every handle is rebuilt if the terminal underneath is replaced.
//!
//! What floats over a pane (search bar, pills, notices, the clipboard
//! question, the link under the pointer) goes in one of two columns, at its
//! head and at its foot ([`pane_foot`]), and never on a position of its own:
//! so nothing covers anything else. It is drawn in the pane's theme.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use gpui::prelude::FluentBuilder;
use gpui::*;
use regex::Regex;

use crate::keys::{self, KeyAction};
use crate::menu::{Entry, context_menu};
use crate::profiles::Launch;
use crate::remote::keyboard;
use crate::remote::picture::{Placement, TextDrag};
use crate::remote::{Input as RemoteInput, Mod, Remote};
use crate::session::{DownInfo, DownWait, GridSize, Session, SessionEvent};
use crate::settings::RightClick;
use crate::term_options::{Bell, TermOptions};
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{Rgb, Theme, to_hsla};
use crate::ui::OneLine;
use crate::vt::sys;
use crate::vt::{
    CellWide, ClipboardPolicy, ClipboardWrite, CompressionResult, CursorShape, ImageLayer, ImagePlacement, KeyEncoder,
    MouseEncoder, MouseShape, ProgressReport, ProgressState, RenderCursor, RenderDirty, RenderState, ScrollViewport,
    Search as VtSearch, Selection, SemanticPromptEvent, TrackedRef, UnderlineKind, ViewportSpan,
};

const PADDING_X: f32 = 16.0;
const PADDING_Y: f32 = 12.0;
const MIN_FONT_SIZE: f32 = 8.0;
const MAX_FONT_SIZE: f32 = 36.0;
const ZOOM_STEP: f32 = 1.0;
/// Time the find bar may spend searching per frame, and at once when the
/// query changes (see `Search::refresh`).
const SEARCH_FRAME_BUDGET: std::time::Duration = std::time::Duration::from_millis(4);
/// Rows a soft-wrapped address is followed for, up and down from the pointer.
const MAX_LINK_ROWS: i64 = 64;
/// How often a selection dragged past the top or bottom scrolls.
const DRAG_SCROLL_EVERY: std::time::Duration = std::time::Duration::from_millis(50);
/// Reading text from a remote desktop for longer than this shows a hint.
const OCR_SLOW: std::time::Duration = std::time::Duration::from_secs(3);

actions!(
    terminal,
    [
        Copy,
        Paste,
        SelectAll,
        Find,
        ClearBuffer,
        SendBreak,
        ToggleReadOnly,
        ZoomIn,
        ZoomOut,
        ZoomReset,
        JumpToPrevPrompt,
        JumpToNextPrompt,
        SelectLastOutput
    ]
);

/// Shortcuts that only apply while a terminal (not a remote desktop) has
/// focus, and ⇧⌘L on a remote desktop (view-only). Bound after the
/// workspace's, so they win ties with its global shortcuts.
pub fn bind_keys(cx: &mut App) {
    cx.bind_keys(key_bindings());
}

/// What [`bind_keys`] binds.
pub(crate) fn key_bindings() -> Vec<KeyBinding> {
    vec![
        KeyBinding::new("cmd-c", Copy, Some("Terminal")),
        KeyBinding::new("cmd-v", Paste, Some("Terminal")),
        KeyBinding::new("cmd-a", SelectAll, Some("Terminal")),
        KeyBinding::new("cmd-f", Find, Some("Terminal")),
        KeyBinding::new("cmd-k", ClearBuffer, Some("Terminal")),
        KeyBinding::new("cmd-shift-b", SendBreak, Some("Terminal")),
        KeyBinding::new("cmd-shift-l", ToggleReadOnly, Some("Terminal")),
        KeyBinding::new("cmd-=", ZoomIn, Some("Terminal")),
        KeyBinding::new("cmd-shift-=", ZoomIn, Some("Terminal")),
        KeyBinding::new("cmd-+", ZoomIn, Some("Terminal")),
        KeyBinding::new("cmd--", ZoomOut, Some("Terminal")),
        KeyBinding::new("cmd-0", ZoomReset, Some("Terminal")),
        KeyBinding::new("cmd-up", JumpToPrevPrompt, Some("Terminal")),
        KeyBinding::new("cmd-down", JumpToNextPrompt, Some("Terminal")),
        KeyBinding::new("cmd-shift-o", SelectLastOutput, Some("Terminal")),
        KeyBinding::new("cmd-shift-l", ToggleReadOnly, Some("RemoteDesktop")),
        // ⌘I is Session Details, but with ⌘ sent as Ctrl a remote desktop
        // gets it as Ctrl+I (`remote_key`). Unbound here, the key reaches the
        // pane; when the pane leaves it, the menu's ⌘I still opens the sheet.
        KeyBinding::new("cmd-i", gpui::NoAction, Some("RemoteDesktop")),
    ]
}

pub enum TerminalEvent {
    TitleChanged,
    ProgressChanged,
    Exited,
    OpenLaunch {
        launch: Box<Launch>,
        title: Option<String>,
        in_split: bool,
    },
    ProfilesChanged,
    /// Something [`TerminalView::status`] reports changed without new output
    /// (link, read-only, view-only, secure input, why the link is down).
    StatusChanged,
    /// The user asked to edit the profile this pane was opened from
    /// (`Session::profile_id`).
    EditProfile,
}

impl EventEmitter<TerminalEvent> for TerminalView {}

/// Connection state of a pane, for the status bar and the tabs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaneLink {
    /// A local shell (or a backend that does not report its state).
    Local,
    Connecting,
    Connected,
    /// The connection failed or dropped; waiting to reconnect or close.
    Down,
    /// The shell or program ended and the pane is kept open to read it.
    Ended,
}

/// What the status bar shows about a pane; see [`TerminalView::status`].
#[derive(Clone, Debug, PartialEq)]
pub struct PaneStatus {
    /// Kind of connection (`Local` when the session has no launch).
    pub kind: crate::profiles::KindTag,
    pub title: SharedString,
    pub link: PaneLink,
    /// `Launch::address` (empty when the session has no launch).
    pub address: String,
    /// Current directory: the one the shell reported (OSC 7), else the local
    /// shell's own; `~`-abbreviated for local shells.
    pub cwd: Option<String>,
    /// Gateway the connection goes out through, with its `via` chain.
    pub gateway: Option<crate::gateway::Gateway>,
    /// Hops the connection adds itself, after the gateway's (SSH ProxyJump
    /// hosts or proxy): `SshTarget::own_hops`.
    pub own_hops: Vec<String>,
    /// Keyboard, paste and mouse input to the terminal are blocked (⇧⌘L).
    pub read_only: bool,
    /// `Some` only while a remote desktop (VNC, RDP, a display of Proxmox or
    /// TrueNAS) is shown instead of the text grid: whether input to the desktop is blocked.
    pub view_only: Option<bool>,
    /// macOS Secure Keyboard Input is held by this pane (password prompt).
    pub secure_input: bool,
    /// How much of the way a remote desktop's traffic is encrypted
    /// (`remote::Encryption::summary`); `None` if not reported.
    pub encryption: Option<String>,
    /// A remote desktop is shown (its connect console, before, is text).
    pub is_remote_desktop: bool,
    /// A Proxmox launch (server dashboard or machine console).
    pub is_proxmox: bool,
    /// The pane shows a server dashboard (Proxmox server/cluster or
    /// TrueNAS) instead of a terminal (no read-only toggle there).
    pub is_dashboard: bool,
    /// An SSH session, which the SFTP panel can browse.
    pub can_sftp: bool,
    /// Saved profile the pane was opened from.
    pub profile_id: Option<String>,
}

/// `path` with the home directory `home` shown as `~`.
fn abbreviate_home(path: &str, home: Option<&std::path::Path>) -> String {
    let Some(home) = home.and_then(|h| h.to_str()).map(|h| h.trim_end_matches('/')) else {
        return path.to_string();
    };
    if home.is_empty() {
        return path.to_string();
    }
    match path.strip_prefix(home) {
        Some("") | Some("/") => "~".into(),
        Some(rest) if rest.starts_with('/') => format!("~{rest}"),
        _ => path.to_string(),
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SelectionKind {
    Simple,
    Word,
    Line,
    Block,
}

/// Short bottom pill about the clipboard: a copy, or a paste that did not go.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ClipboardNotice {
    OfferTooLarge(usize),
    TooLong,
    Unrepresentable,
    /// Triggered by the user (e.g. right-click on a selection or OCR copy).
    Copied,
    /// Triggered by the program inside the terminal via OSC 52.
    ProgramCopied,
    /// OCR capture finished without detecting readable text.
    OcrNoText,
    /// The text could not be recognized, and why.
    OcrFailed(String),
    /// Paste refused: the pane is read-only.
    PasteReadOnly,
    /// Paste refused: the connection is down (keys go to the reconnect prompt).
    PasteOffline,
    /// A program's clipboard write refused: the pane is read-only.
    ProgramCopyBlocked,
}

/// Where the shell is, from its OSC 133 marks: only `Editing` accepts a
/// ⌥-click to move the cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PromptPhase {
    /// No marks yet (no shell integration), or the command ended.
    Unknown,
    /// Drawing the prompt.
    Prompt,
    /// The line editor is reading a command.
    Editing,
    /// A command is running.
    Running,
}

/// A program's clipboard write held for the user (the pane was not focused).
struct PendingClipboard {
    text: String,
    /// What the card shows, worked out once: the text can take megabytes.
    count: usize,
    preview: String,
    /// The connection it came from: a reconnect drops it.
    epoch: u64,
}

impl PendingClipboard {
    fn new(text: String, epoch: u64) -> Self {
        PendingClipboard {
            count: text.chars().count(),
            preview: display_uri(&text.split_whitespace().collect::<Vec<_>>().join(" "), 80),
            text,
            epoch,
        }
    }
}

/// Last focus report (DEC mode 1004) sent, so that a window that stops being
/// active, which is both a blur and a deactivation, says so only once.
#[derive(Default)]
struct FocusReport(Option<(u64, bool)>);

impl FocusReport {
    /// Whether `focused` has to be reported on connection `epoch`. `wants`:
    /// the program asked for it; one that did not starts over.
    fn due(&mut self, wants: bool, epoch: u64, focused: bool) -> bool {
        let now = wants.then_some((epoch, focused));
        std::mem::replace(&mut self.0, now) != now && wants
    }
}

/// The mouse buttons a program that tracks the mouse was told are down, in
/// the order they were pressed: each one gets its own release, whichever
/// goes up first.
#[derive(Debug, Default)]
struct ReportedButtons(Vec<MouseButton>);

impl ReportedButtons {
    fn press(&mut self, button: MouseButton) {
        if !self.0.contains(&button) {
            self.0.push(button);
        }
    }

    /// Whether `button` was down for the program, which is then told.
    fn release(&mut self, button: MouseButton) -> bool {
        let held = self.0.len();
        self.0.retain(|b| *b != button);
        self.0.len() != held
    }

    /// The button a move is reported with: the first one still down.
    fn first(&self) -> Option<MouseButton> {
        self.0.first().copied()
    }

    fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// All of them, to release those whose release never came.
    fn take(&mut self) -> Vec<MouseButton> {
        std::mem::take(&mut self.0)
    }
}

/// The part of [`PaneStatus`] that can change without new output, to emit
/// [`TerminalEvent::StatusChanged`] once per change.
#[derive(Clone, Debug, PartialEq)]
struct StatusSig {
    link: PaneLink,
    read_only: bool,
    view_only: Option<bool>,
    secure_input: bool,
    down: Option<DownInfo>,
    /// Changes with a serial port's modem lines (`SerialLines::generation`).
    serial: Option<u64>,
}

pub struct TerminalView {
    session: Session,
    pub(crate) sftp_panel: Option<Entity<crate::sftp_panel::SftpPanel>>,
    focus: FocusHandle,
    scroll_accum: f32,
    /// The same sideways (only remote desktops scroll that way).
    scroll_accum_x: f32,
    pub title: SharedString,
    /// The name the pane was opened with (profile or connection), which,
    /// unlike `title`, the program inside cannot change.
    origin: SharedString,
    pub exited: bool,
    /// In-progress IME / dead-key composition (e.g. "´" before "a").
    marked: Option<String>,
    /// Where the grid was last painted, for mouse hit-testing.
    grid_origin: Point<Pixels>,
    grid_size_px: Size<Pixels>,
    metrics: Option<Metrics>,
    /// Mouse buttons held down while reporting to the app (vim, htop...).
    reporting_buttons: ReportedButtons,
    selecting: bool,
    /// When the selection being dragged last scrolled the pane.
    drag_scrolled: Option<std::time::Instant>,
    /// Selection anchor: a tracked reference that follows its cell while
    /// output scrolls, history is evicted or the pane reflows.
    sel_anchor: Option<TrackedRef>,
    /// Initial word/line selection span (tracked) so dragging keeps the
    /// original double/triple-clicked span anchored.
    sel_init_span: Option<(TrackedRef, TrackedRef)>,
    /// Shell state from OSC 133, for ⌥-click cursor moves.
    prompt_phase: PromptPhase,
    /// Generation of the terminal the render state, images and search were
    /// built for; a different one (restored snapshot) rebuilds them.
    term_generation: u64,
    /// When the next self-requested redraw is due (see [`Self::redraw_in`]).
    redraw_at: Option<std::time::Instant>,
    /// Terminal revision `hover_link` was looked up at: it is looked up again
    /// when the contents change under a still pointer.
    hover_revision: u64,
    /// The link under the pointer when the context menu opened.
    menu_link: Option<Link>,
    /// A program's clipboard write waiting for the user.
    pending_clipboard: Option<PendingClipboard>,
    sel_kind: SelectionKind,
    sel_dragged: bool,
    /// Cell the selection started on (viewport `col`, `row`), for ⌥-click.
    sel_click: Option<(usize, usize)>,
    search: Option<Search>,
    /// URL under the mouse while ⌘ is held.
    hover_link: Option<Link>,
    /// Viewport cell (`row`, `col`) the pointer was on when it was looked up.
    hover_cell: (usize, usize),
    /// Context menu position, while open.
    menu: Option<Point<Pixels>>,
    /// Remote desktop: last uploaded frame and where it was drawn.
    video: Option<(u64, Arc<RenderImage>)>,
    picture: Option<Placement>,
    /// The remote pointer image, uploaded (by its generation).
    cursor_img: Option<(u64, Arc<RenderImage>)>,
    /// Keys, modifiers and buttons held on the remote desktop, let go when
    /// the window or the pane stops being active.
    remote_held: keyboard::Held,
    /// The on-screen keys of a remote desktop are open, and their modifiers
    /// waiting for the next key.
    screen_keys: bool,
    latched: keyboard::Latched,
    /// The key being held went with on-screen modifiers: its repeats would
    /// arrive without them.
    chord_held: bool,
    /// Asking whether to send Ctrl+Alt+Del.
    asking_cad: bool,
    /// The connection (`Link::epoch`) that `remote_held` is about.
    held_epoch: u64,
    /// True while the pointer is hovering the remote desktop pane (not behind a modal).
    remote_hovered: bool,
    /// True while the pointer is hovering the floating remote toolbar.
    remote_toolbar_hovered: bool,
    /// True while the local macOS cursor is replaced with a transparent cursor over the picture.
    remote_over_video: bool,
    /// Remote desktop OCR capture mode (`⇧⌘C` or toolbar button): next drag copies text via Vision.
    ocr_mode: bool,
    /// The ⌥ or OCR press on the desktop: until it moves, it may be a click.
    ocr_drag: Option<TextDrag>,
    /// True while a background Vision OCR request is in flight.
    ocr_busy: bool,
    /// That reading is taking long (`OCR_SLOW`): a hint says why.
    ocr_slow: bool,
    /// Counts the OCR requests: only the last one goes to the clipboard.
    ocr_runs: u64,
    /// Highlighted words of the profile, and those currently on screen.
    words: Option<Regex>,
    words_visible: Vec<ViewportSpan>,
    /// Visual bell: flash the pane until then.
    flash_until: Option<std::time::Instant>,
    /// Short pill shown when copying via right-click or OSC 52.
    clipboard_notice: Option<(std::time::Instant, ClipboardNotice)>,
    /// The shell ended and the tab stays open until Intro or Esc.
    exit_hold: bool,
    /// `libghostty-vt` incremental render state & input encoders.
    render_state: RenderState,
    key_encoder: KeyEncoder,
    /// What programs in this pane may do with the clipboard right now.
    clipboard_gate: crate::vt::ClipboardGate,
    mouse_encoder: MouseEncoder,
    /// Cached per-row cell data + GPUI `ShapedLine` segments.
    row_cache: Vec<CachedRow>,
    cached_cols: usize,
    cached_cursor: Option<RenderCursor>,
    cached_password_input: bool,
    cached_bg: Rgb,
    cached_cursor_color: Rgb,
    cached_font_sig: FontSig,
    /// Kitty Graphics uploaded textures keyed by `(image_id, src_rect)`.
    kitty_images: HashMap<KittyImageKey, (u64, Arc<RenderImage>)>,
    kitty_placements: Vec<ImagePlacement>,
    kitty_placements_gen: u64,
    /// Last known scroll state (updated on render) so the pill doesn't re-lock.
    scrolled_up: bool,
    /// When true, blocks keyboard, paste and mouse input to the PTY.
    read_only: bool,
    /// Per-pane font size offset (⌘+/⌘-/⌘0) without mutating global settings.
    font_size_delta: f32,
    /// Active OSC 9;4 progress bar reported by the running program.
    progress: Option<ProgressReport>,
    pub(crate) programs: crate::program_status::Records,
    /// Clipboard paste awaiting user confirmation (multiline or escape injection).
    pending_paste: Option<PendingPaste>,
    broadcast: std::rc::Weak<Broadcast>,
    /// Pointer shape requested by the running program (OSC 22).
    mouse_shape: MouseShape,
    /// Pointer hidden while typing (when `mouse_hide_while_typing` is enabled).
    mouse_hidden: bool,
    /// Running shell command tracked via OSC 133 C/D for long-command notifications.
    running_cmd: Option<(std::time::Instant, String)>,
    /// True while this pane has focus inside the active window.
    is_pane_focused: bool,
    focus_report: FocusReport,
    /// Drawn in the last frame of its window, instead of in a hidden tab or
    /// behind a zoomed pane (see [`Self::leave_screen`]).
    on_screen: bool,
    /// Owner token for balanced macOS Secure Keyboard Input tracking.
    secure_id: u64,
    /// True while Carbon Secure Keyboard Input is actively held by this pane.
    secure_input_on: bool,
    /// The profile this pane was opened from (`Session::profile_id`) is no
    /// longer saved: there is nothing to edit.
    profile_missing: bool,
    /// Proxmox Server/Cluster interactive dashboard (mounted when `Launch::Proxmox` has `ProxmoxMode::Server`).
    proxmox_browser: Option<Entity<crate::proxmox_view::ProxmoxView>>,
    /// TrueNAS or Unraid server dashboard.
    nas_browser: Option<Entity<crate::nas_view::NasView>>,
    /// Last status sent with [`TerminalEvent::StatusChanged`].
    last_status: Option<StatusSig>,
    _window_subs: Vec<Subscription>,
    _entity_subs: Vec<Subscription>,
    /// Waits for the pane to go quiet to fit a serial console.
    fit: Option<Task<()>>,
    _events: Task<()>,
    _compress: Task<()>,
}

impl Drop for TerminalView {
    fn drop(&mut self) {
        crate::secure_input::release(self.secure_id);
        if self.remote_over_video {
            crate::remote::restore_local_cursor();
        }
    }
}

/// Only the owning tab holds a strong reference. Removing, splitting or
/// detaching panes invalidates the group without touching any other tab.
pub(crate) struct Broadcast {
    members: Vec<(WeakEntity<TerminalView>, u64)>,
    stopped: std::cell::Cell<bool>,
    /// Only relay releases for presses sent to this group. In particular,
    /// Return or Escape used to dismiss a paste preview belong to the UI.
    pressed: std::cell::RefCell<HashSet<(EntityId, String)>>,
}

impl Broadcast {
    pub fn start(leaves: Vec<Entity<TerminalView>>, cx: &mut App) -> Option<std::rc::Rc<Self>> {
        let eligible: Vec<_> = leaves.into_iter().filter(|v| v.read(cx).can_broadcast()).collect();
        if eligible.len() < 2 {
            return None;
        }
        let group = std::rc::Rc::new(Self {
            members: eligible
                .iter()
                .map(|t| (t.downgrade(), t.read(cx).session.link.epoch()))
                .collect(),
            stopped: std::cell::Cell::new(false),
            pressed: Default::default(),
        });
        for pane in eligible {
            pane.update(cx, |v, _| v.broadcast = std::rc::Rc::downgrade(&group));
        }
        Some(group)
    }

    pub fn active(&self) -> bool {
        !self.stopped.get()
    }
    pub fn count(&self) -> usize {
        self.members.len()
    }
}

/// Why [`TerminalView::insert_text_with_preview`] did not open its card.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InsertRefused {
    /// A remote desktop or a server dashboard: there is no terminal to type in.
    NotATerminal,
    /// Another paste awaits confirmation, or the session ended.
    Busy,
    /// Read-only or disconnected; the pane shows why.
    Blocked,
    Empty,
}

#[derive(PartialEq)]
struct PastePeer {
    id: EntityId,
    epoch: u64,
    bracketed: bool,
    destination: (SharedString, String),
}

struct PendingPaste {
    peers: Vec<PastePeer>,
    epoch: u64,
    text: String,
    bracketed: bool,
    has_escape: bool,
    /// Characters that cannot be seen or reorder the text (`hidden_chars`).
    has_hidden: bool,
    line_count: usize,
    /// Who receives it: the pane's name and address, taken when the card
    /// opens so they cannot change under it.
    dest_name: SharedString,
    dest_address: String,
    /// The broadcast group changed while the card was open: it shows the
    /// new destinations and must be confirmed again.
    destinations_changed: bool,
}

impl PendingPaste {
    fn new(text: String, bracketed: bool, (dest_name, dest_address): (SharedString, String)) -> Self {
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        PendingPaste {
            peers: Vec::new(),
            epoch: 0,
            has_escape: text.contains("\x1b[201~") || text.contains("\u{009b}201~"),
            has_hidden: has_hidden_chars(&text),
            line_count: normalized.lines().count().max(1),
            text,
            bracketed,
            dest_name,
            dest_address,
            destinations_changed: false,
        }
    }

    /// One line with no line break: only shown when asked for a preview.
    fn is_plain_line(&self) -> bool {
        self.line_count <= 1 && !self.text.ends_with(['\n', '\r'])
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct FontSig {
    family: String,
    size_bits: u32,
    weight: u16,
    theme_name: &'static str,
    cell_w_bits: u32,
    line_h_bits: u32,
    min_contrast_bits: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct KittyImageKey {
    image_id: u32,
    sx: u32,
    sy: u32,
    sw: u32,
    sh: u32,
}

struct Search {
    input: Entity<TextInput>,
    engine: VtSearch,
    has_needle: bool,
    visible: Vec<ViewportSpan>,
    current: Vec<ViewportSpan>,
    total: usize,
    index: Option<usize>,
    not_found: bool,
    /// Still going through the history.
    searching: bool,
    /// Match to select once the search gets to it: the newest one for a new
    /// query, or the one chosen in Find in All Panes.
    pending_jump: Option<usize>,
    _sub: Subscription,
}

/// The part of a link in one row of the viewport, `end` not included.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct LinkSpan {
    row: usize,
    start: usize,
    end: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    /// From top to bottom, only what is on screen: never empty.
    spans: Vec<LinkSpan>,
    uri: String,
    /// Set by the program (OSC 8) rather than found in the text.
    osc8: bool,
    /// The visible text of the link, to spot text that names another address.
    text: String,
}

impl Link {
    fn contains(&self, row: usize, col: usize) -> bool {
        self.spans
            .iter()
            .any(|s| s.row == row && (s.start..s.end).contains(&col))
    }

    /// Whether it may be opened or copied (see [`is_safe_url`]).
    fn allowed(&self) -> bool {
        is_safe_url(&self.uri)
    }

    /// What to say next to the destination when it could be misread: the text
    /// names another address, or the host is too long to be shown whole.
    fn warning(&self) -> Option<String> {
        let real = url_host(&self.uri)?;
        if self.osc8
            && let Some(shown) = misleading_host(&self.text, &self.uri)
        {
            return Some(tr!(
                "⚠ Opens {real}, not {shown}",
                real = short_host(&real),
                shown = short_host(&shown)
            ));
        }
        (real.chars().count() > MAX_HOST_CHARS).then(|| tr!("⚠ Opens {}", short_host(&real)))
    }
}

#[derive(Clone, Copy)]
pub struct Metrics {
    pub cell_w: Pixels,
    pub line_h: Pixels,
    /// GPUI lays out points. Kitty and terminal pixel reports use device pixels.
    scale: f32,
}

fn metrics(window: &Window, opts: &TermOptions, delta: f32) -> Metrics {
    let st = crate::settings::get();
    let (family, base_size) = opts.font(&st);
    let font_size = (base_size + delta).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
    let ts = window.text_system();
    let mut f = font(family);
    f.weight = st.font_weight.to_gpui();
    let font_id = ts.resolve_font(&f);
    let size = px(font_size);
    let cell_w = ts
        .advance(font_id, size, 'm')
        .map(|s| s.width)
        .unwrap_or(px(font_size * 0.6));
    Metrics {
        scale: window.scale_factor(),
        cell_w,
        line_h: px((font_size * st.line_height).round()),
    }
}

/// Characters that hide or reorder what a link shows: zero-width, joiners,
/// bidi controls and other invisible format characters.
fn is_deceptive_char(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}'
        | '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}'
        | '\u{3164}' | '\u{FE00}'..='\u{FE0F}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}'
        | '\u{E0000}'..='\u{E0FFF}')
}

/// Characters drawn as emoji, or that can be with a variation selector.
fn is_emoji(c: char) -> bool {
    matches!(c,
        '©' | '®' | '\u{203C}' | '\u{2049}' | '\u{2122}' | '\u{2139}' | '\u{2194}'..='\u{21AA}'
        | '\u{231A}'..='\u{23FF}' | '\u{24C2}' | '\u{25AA}'..='\u{27BF}' | '\u{2934}' | '\u{2935}'
        | '\u{2B05}'..='\u{2B55}' | '\u{3030}' | '\u{303D}' | '\u{3297}' | '\u{3299}'
        | '\u{1F000}'..='\u{1FAFF}')
}

/// The characters of `text`, each with whether it is one that hides or
/// reorders what a paste shows ([`is_deceptive_char`]). Those that make up an
/// emoji do not count: the joiner between two (👩‍💻), and the selector that
/// draws one in color (❤️) or as a keycap (1️⃣). In running text they do, also
/// where a language uses them (Persian's non-joiner): the preview shows them
/// and it is up to the user.
fn hidden_chars(text: &str) -> impl Iterator<Item = (char, bool)> {
    let mut prev = None;
    let mut chars = text.chars().peekable();
    std::iter::from_fn(move || {
        let c = chars.next()?;
        let next = chars.peek().copied();
        let in_emoji = match c {
            '\u{200D}' => prev.is_some_and(|p| p == '\u{FE0F}' || is_emoji(p)) && next.is_some_and(is_emoji),
            '\u{FE0E}' | '\u{FE0F}' => {
                prev.is_some_and(is_emoji)
                    || (next == Some('\u{20E3}') && prev.is_some_and(|p| matches!(p, '0'..='9' | '#' | '*')))
            }
            _ => false,
        };
        prev = Some(c);
        Some((c, is_deceptive_char(c) && !in_emoji))
    })
}

fn has_hidden_chars(text: &str) -> bool {
    // Most pastes are plain ASCII, which has none.
    !text.is_ascii() && hidden_chars(text).any(|(_, hidden)| hidden)
}

/// Only allow safe web/mail URI schemes to be launched via macOS LaunchServices
/// (or copied from a link): no control, blank or invisible characters.
pub fn is_safe_url(uri: &str) -> bool {
    if uri
        .chars()
        .any(|c| c.is_control() || c.is_whitespace() || is_deceptive_char(c))
    {
        return false;
    }
    let lower = uri.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://")) {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        !host.is_empty()
    } else if let Some(rest) = lower.strip_prefix("mailto:") {
        !rest.is_empty()
    } else {
        false
    }
}

/// A link destination as the menu and the hover pill show it: control and
/// invisible characters made visible (␛, `\u{202E}`…) and, past `max`
/// characters, the middle replaced by «…» so both ends stay readable.
pub fn display_uri(uri: &str, max: usize) -> String {
    let mut chars: Vec<char> = Vec::with_capacity(uri.len());
    for c in uri.chars() {
        match c {
            '\u{0}'..='\u{1f}' => chars.push(char::from_u32(0x2400 + c as u32).unwrap_or('\u{FFFD}')),
            '\u{7f}' => chars.push('\u{2421}'),
            c if c.is_control() || is_deceptive_char(c) || (c.is_whitespace() && c != ' ') => {
                chars.extend(format!("\\u{{{:04X}}}", c as u32).chars())
            }
            c => chars.push(c),
        }
    }
    let max = max.max(8);
    if chars.len() <= max {
        return chars.into_iter().collect();
    }
    let head = max * 2 / 3;
    let tail = max - head - 1;
    let mut out: String = chars[..head].iter().collect();
    out.push('…');
    out.extend(&chars[chars.len() - tail..]);
    out
}

/// The host a `scheme://` URL goes to: lowercased, without user, port,
/// trailing dot or `www.`.
fn url_host(uri: &str) -> Option<String> {
    let lower = uri.trim().to_lowercase();
    let rest = lower.split_once("://")?.1;
    let authority = rest.split(['/', '?', '#', '\\']).next()?;
    let host_port = authority.rsplit('@').next()?;
    let host = if let Some(v6) = host_port.strip_prefix('[') {
        v6.split(']').next()?
    } else {
        host_port.split(':').next()?
    };
    let host = host.trim_end_matches('.');
    let host = host.strip_prefix("www.").unwrap_or(host);
    (!host.is_empty()).then(|| host.to_string())
}

/// Longest host shown whole.
const MAX_HOST_CHARS: usize = 32;

/// A host for a warning: a long one keeps its end, which is the part that
/// says who owns it (`bank.com.….evil.example`).
fn short_host(host: &str) -> String {
    let host = display_uri(host, usize::MAX);
    let n = host.chars().count();
    if n <= MAX_HOST_CHARS {
        return host;
    }
    let tail: String = host.chars().skip(n - (MAX_HOST_CHARS - 1)).collect();
    format!("…{tail}")
}

/// Whether a bare name such as `bank.com` reads as a web address rather than
/// as a file (`README.md`, `main.rs` and `build.sh` are far more common in a
/// terminal than domains of those countries).
fn reads_as_domain(host: &str) -> bool {
    const GENERIC: &[&str] = &[
        "app", "biz", "cloud", "com", "dev", "edu", "gov", "info", "int", "mil", "net", "online", "org", "shop",
        "site", "store", "tech", "xyz",
    ];
    const FILES: &[&str] = &[
        "am", "as", "cc", "cs", "db", "gz", "go", "hs", "in", "js", "kt", "lz", "md", "ml", "mm", "pl", "pm", "ps",
        "py", "rb", "rs", "sh", "so", "st", "ts", "vb", "xz", "zz",
    ];
    let Some((name, tld)) = host.rsplit_once('.') else {
        return false;
    };
    let country = tld.len() == 2 && tld.chars().all(|c| c.is_ascii_alphabetic()) && !FILES.contains(&tld);
    !name.is_empty() && (country || GENERIC.contains(&tld))
}

/// When the visible text of a program's link (OSC 8) names an address that
/// is not where it goes, that address (the link text cannot be trusted).
fn misleading_host(text: &str, uri: &str) -> Option<String> {
    let real = url_host(uri)?;
    let shown = text.split_whitespace().find_map(|word| {
        let w = word
            .trim_matches(|c: char| "()[]{}<>\"'.,;:!?".contains(c))
            .to_lowercase();
        if w.contains("://") {
            url_host(&w)
        } else if w.starts_with("www.") {
            url_host(&format!("https://{w}"))
        } else if w.contains('@') {
            None
        } else {
            url_host(&format!("https://{w}")).filter(|h| reads_as_domain(h))
        }
    })?;
    // The address itself, or part of it (docs.example.com for example.com).
    (shown != real && !real.ends_with(&format!(".{shown}"))).then_some(shown)
}

/// Characters no URL found in the text goes past.
fn ends_url(c: char) -> bool {
    c.is_whitespace() || "<>\"'`|".contains(c)
}

/// What [`find_wrapped_url`] finds: `(row, start, end)` in each row, and the URL.
type UrlRows = (Vec<(i64, usize, usize)>, String);

/// The URL at column `col` of `row`, followed across the rows its line was
/// soft-wrapped into: where it is in each one, as `(row, start, end)`, and
/// whole. `read` gives a row's `(col, char)` pairs and whether its line goes
/// on in the next; only rows the text under the pointer reaches are read.
/// One that goes on past [`MAX_LINK_ROWS`] is refused rather than cut short.
fn find_wrapped_url(
    row: i64,
    col: usize,
    cols: usize,
    mut read: impl FnMut(i64) -> Option<(Vec<(usize, char)>, bool)>,
) -> Option<UrlRows> {
    let ends = |chars: &[(usize, char)]| chars.iter().any(|(_, c)| ends_url(*c));
    let (chars, mut wraps) = read(row)?;
    let at = chars.iter().rposition(|(c, _)| *c <= col)?;
    let (mut up, mut down) = (!ends(&chars[..=at]), !ends(&chars[at..]));
    let mut rows = std::collections::VecDeque::from([chars]);
    let (mut first, mut last) = (row, row);
    while up && let Some((chars, true)) = read(first - 1) {
        if row - first == MAX_LINK_ROWS {
            return None;
        }
        up = !ends(&chars);
        rows.push_front(chars);
        first -= 1;
    }
    while down
        && wraps
        && let Some((chars, more)) = read(last + 1)
    {
        if last - row == MAX_LINK_ROWS {
            return None;
        }
        down = !ends(&chars);
        wraps = more;
        rows.push_back(chars);
        last += 1;
    }
    // Columns of one long row.
    let line: Vec<(usize, char)> = rows
        .iter()
        .enumerate()
        .flat_map(|(i, chars)| chars.iter().map(move |&(c, ch)| (i * cols + c, ch)))
        .collect();
    let (start, end, uri) = find_url_cols(&line, (row - first) as usize * cols + col)?;
    let spans = (start / cols..=(end - 1) / cols)
        .map(|i| {
            let from = i * cols;
            (first + i as i64, start.max(from) - from, end.min(from + cols) - from)
        })
        .collect();
    Some((spans, uri))
}

/// The link at a viewport cell: the program's own (OSC 8) or an address in
/// the text.
fn link_in(term: &crate::vt::Terminal, row: usize, col: usize) -> Option<Link> {
    let (rows, cols) = (term.rows() as usize, term.cols() as usize);
    if row >= rows || col >= cols {
        return None;
    }
    if let Some((start, end, uri)) = term.osc8_link_at(col as u16, row as u16) {
        // Kept even when its scheme is refused, so the menu and the
        // hover pill can say where it would go instead of hiding it.
        let text = term
            .viewport_row_chars(row as u16)
            .iter()
            .filter(|(c, _)| (start..end).contains(c))
            .map(|(_, ch)| *ch)
            .collect();
        return Some(Link {
            spans: vec![LinkSpan { row, start, end }],
            uri,
            osc8: true,
            text,
        });
    }
    let (spans, uri) = find_wrapped_url(row as i64, col, cols, |r| term.wrapped_row(r))?;
    Some(Link {
        spans: spans
            .into_iter()
            .filter_map(|(r, start, end)| {
                let row = usize::try_from(r).ok().filter(|r| *r < rows)?;
                Some(LinkSpan { row, start, end })
            })
            .collect(),
        text: uri.clone(),
        uri,
        osc8: false,
    })
}

/// URL around column `col` of a row of `(col, char)` pairs (wide-char safe).
pub fn find_url_cols(row: &[(usize, char)], col: usize) -> Option<(usize, usize, String)> {
    let text: String = row.iter().map(|&(_, c)| c).collect();
    let idx: Vec<usize> = text.char_indices().map(|(b, _)| b).collect();
    for scheme in ["https://", "http://"] {
        let mut from = 0;
        while let Some(pos) = text[from..].find(scheme) {
            let bstart = from + pos;
            let start_i = idx.iter().position(|&b| b == bstart)?;
            let mut end_i = start_i;
            while end_i < row.len() && !ends_url(row[end_i].1) {
                end_i += 1;
            }
            while end_i > start_i && ".,;:!?".contains(row[end_i - 1].1) {
                end_i -= 1;
            }
            let url: String = row[start_i..end_i].iter().map(|&(_, c)| c).collect();
            let (url, end_i) = if url.ends_with(')') && !url.contains('(') {
                (url[..url.len() - 1].to_string(), end_i - 1)
            } else {
                (url, end_i)
            };
            if end_i > start_i {
                let start_col = row[start_i].0;
                let end_col = row[end_i - 1].0 + 1;
                if col >= start_col && col < end_col && url.len() > scheme.len() {
                    return Some((start_col, end_col, url));
                }
            }
            from = bstart + scheme.len();
        }
    }
    None
}

/// Convenience helper for ASCII/narrow char slices (kept for tests).
#[cfg(test)]
pub fn find_url(row: &[char], col: usize) -> Option<(usize, usize, String)> {
    let pairs: Vec<(usize, char)> = row.iter().copied().enumerate().collect();
    find_url_cols(&pairs, col)
}

/// One axis of a mouse position for the encoder, which counts in cells of
/// `cell` whole pixels: the size of the grid and the position on it. `raw` and
/// `area` are in points, where a cell takes `exact`. The space left past the
/// last cell belongs to it, and outside the grid stays outside.
fn cell_axis(raw: f32, area: f32, exact: f32, cell: u32, cells: u16) -> (u32, f32) {
    let size = cell * u32::from(cells);
    let at = raw * (cell as f32 / exact);
    let at = if raw < area { at.min(size as f32 - 0.5) } else { at };
    (size, at)
}

/// Whether these events need a new frame. Drawing one takes the whole window,
/// so output alone does not while the pane is hidden: it draws what is there
/// when it is shown. What the tab bar shows of it comes with other events, or
/// through [`TerminalEvent`]s.
fn needs_redraw(batch: &[SessionEvent], on_screen: bool) -> bool {
    on_screen || batch.iter().any(|e| !matches!(e, SessionEvent::Wakeup))
}

/// Whole lines (or columns) scrolled once `delta` is added to what was left
/// over, which keeps the rest: slow scrolling comes in fractions.
fn whole_steps(accum: &mut f32, delta: f32) -> i32 {
    *accum += delta;
    let whole = accum.trunc();
    *accum -= whole;
    whole as i32
}

/// Lines to scroll (negative: up into history) while a selection is dragged
/// with the pointer at `y` of a grid of that `height`: none until it is well
/// into the padding, and more the farther it goes.
fn drag_scroll_lines(y: f32, height: f32, line_h: f32) -> isize {
    let edge = PADDING_Y / 2.0;
    let past = if y < -edge {
        y + edge
    } else {
        (y - height - edge).max(0.0)
    };
    if past == 0.0 {
        return 0;
    }
    let lines = (1.0 + past.abs() / (2.0 * line_h.max(1.0))).min(10.0) as isize;
    if past < 0.0 { -lines } else { lines }
}

/// Whether ⌘K also sends ^L, for the shell to clear the screen and draw its
/// prompt again. Not into a password, nor to a program that is running.
fn clear_sends_form_feed(password: bool, phase: PromptPhase) -> bool {
    !password && phase != PromptPhase::Running
}

impl TerminalView {
    pub fn new(session: Session, title: impl Into<SharedString>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.on_release(|view, cx| view.release_images(cx, None)).detach();
        let events = session.events.clone();
        let clipboard_gate = session.term.lock().unwrap_or_else(|e| e.into_inner()).clipboard_gate();
        let words = session
            .terminal
            .highlight_pattern()
            .and_then(|p| Regex::new(&format!("(?i){p}")).ok());
        // Not tied to a window: a terminal can move to another window.
        let task = cx.spawn(async move |this, cx| {
            while let Ok(first) = events.recv_async().await {
                // Coalesce bursts of output into a single repaint.
                let mut batch = vec![first];
                batch.extend(events.try_iter().take(255));
                // EOF can precede waitpid by a few milliseconds. Yield between
                // checks so an exiting shell never blocks other windows.
                if batch.iter().any(|e| matches!(e, SessionEvent::Exited)) {
                    for _ in 0..25 {
                        let waiting = this.read_with(cx, |v, _| {
                            matches!(&v.session.launch, Some(Launch::Local(o)) if o.on_exit != crate::profiles::OnExit::Close)
                                && v.session.exit_code().is_none()
                        });
                        if !matches!(waiting, Ok(true)) {
                            break;
                        }
                        cx.background_executor().timer(std::time::Duration::from_millis(10)).await;
                    }
                }
                let keep_going = this.update(cx, |view, cx| {
                    if view
                        .pending_paste
                        .as_ref()
                        .is_some_and(|p| p.epoch != view.session.link.epoch())
                    {
                        view.pending_paste = None;
                    }
                    if view
                        .pending_clipboard
                        .as_ref()
                        .is_some_and(|p| p.epoch != view.session.link.epoch())
                    {
                        view.pending_clipboard = None;
                    }
                    // A new connection has nothing held down: what still is
                    // here has to be pressed there again.
                    let epoch = view.session.link.epoch();
                    if std::mem::replace(&mut view.held_epoch, epoch) != epoch {
                        view.remote_held = Default::default();
                        view.latched.clear();
                    }
                    let redraw = needs_redraw(&batch, view.on_screen);
                    for ev in batch {
                        match ev {
                            SessionEvent::Wakeup => {}
                            SessionEvent::Bell => view.ring(cx),
                            SessionEvent::Title(t) => {
                                view.title = t.into();
                                cx.emit(TerminalEvent::TitleChanged);
                            }
                            SessionEvent::SetClipboard(write) => view.deliver_program_clipboard(write, cx),
                            SessionEvent::PasteUnrepresentable => view.show_clipboard_notice(ClipboardNotice::Unrepresentable, cx),
                            SessionEvent::Notify { title, body } => {
                                let heading = if title.is_empty() {
                                    view.title.as_ref()
                                } else {
                                    title.as_str()
                                };
                                crate::term_options::desktop_notify(heading, &body);
                            }
                            SessionEvent::ProgramStatus(report) => {
                                if view.programs.update(report) && !view.is_pane_focused {
                                    view.programs.notify(cx.entity_id(), &view.origin);
                                }
                                cx.emit(TerminalEvent::ProgressChanged);
                            }
                            SessionEvent::Progress(report) => {
                                let next = (report.state != ProgressState::Remove).then_some(report);
                                if view.progress != next {
                                    view.progress = next;
                                    cx.emit(TerminalEvent::ProgressChanged);
                                }
                            }
                            SessionEvent::SemanticPrompt(ev) => match ev {
                                SemanticPromptEvent::OutputStart { command } => {
                                    view.prompt_phase = PromptPhase::Running;
                                    view.running_cmd = Some((std::time::Instant::now(), command));
                                }
                                SemanticPromptEvent::CommandEnd { exit_code } => {
                                    view.prompt_phase = PromptPhase::Unknown;
                                    if let Some((started, cmd)) = view.running_cmd.take() {
                                        let threshold = crate::settings::get().notify_command_secs;
                                        let elapsed = started.elapsed().as_secs();
                                        if threshold > 0 && elapsed >= threshold && !view.is_pane_focused {
                                            let heading = if cmd.is_empty() {
                                                view.title.as_ref()
                                            } else {
                                                cmd.as_str()
                                            };
                                            let dur = crate::units::duration(elapsed);
                                            let body = match exit_code {
                                                Some(c) if c != 0 => {
                                                    tr!("Failed (exit {c}) in {dur}", c = c, dur = dur)
                                                }
                                                _ => tr!("Finished in {dur}", dur = dur),
                                            };
                                            crate::term_options::desktop_notify(heading, &body);
                                        }
                                    }
                                }
                                SemanticPromptEvent::PromptStart => {
                                    view.prompt_phase = PromptPhase::Prompt;
                                    view.running_cmd = None;
                                    if view.programs.finish(view.is_pane_focused) {
                                        cx.emit(TerminalEvent::ProgressChanged);
                                    }
                                }
                                SemanticPromptEvent::InputStart => view.prompt_phase = PromptPhase::Editing,
                            },
                            SessionEvent::ZmodemPick(id) => view.pick_zmodem_files(id, cx),
                            SessionEvent::Exited => {
                                view.pending_paste = None;
                                view.pending_clipboard = None;
                                view.prompt_phase = PromptPhase::Unknown;
                                view.running_cmd = None;
                                view.sync_secure_input(false);
                                if view.programs.finish(view.is_pane_focused) | view.progress.take().is_some() {
                                    cx.emit(TerminalEvent::ProgressChanged);
                                }
                                if !view.exited {
                                    view.exited = true;
                                    if view.keep_after_exit() {
                                        view.exit_hold = true;
                                    } else {
                                        cx.emit(TerminalEvent::Exited);
                                    }
                                }
                            }
                        }
                    }
                    // Background tabs may not render for hours. Release desktop
                    // textures on the disconnect event even when the pane is hidden.
                    if (view.video.is_some() || view.cursor_img.is_some()) && view.active_remote().is_none() {
                        for (_, image) in view.video.take().into_iter().chain(view.cursor_img.take()) {
                            cx.drop_image(image, None);
                        }
                        view.picture = None;
                    }
                    view.sync_status(cx);
                    view.schedule_fit(cx);
                    if redraw {
                        cx.notify();
                    }
                    !view.exited
                });
                if !matches!(keep_going, Ok(true)) {
                    break;
                }
            }
        });
        // Idle LZ4 compression of cold scrollback pages off the UI thread.
        let term_weak = Arc::downgrade(&session.term);
        let compress = cx.spawn(async move |this, cx| {
            let mut last_activity: Option<u64> = None;
            let mut compressed_at: Option<u64> = None;
            loop {
                cx.background_executor().timer(std::time::Duration::from_secs(5)).await;
                let Some(term) = term_weak.upgrade() else {
                    break;
                };
                let alive = this.read_with(cx, |v, _| !v.exited).unwrap_or(false);
                if !alive {
                    break;
                }
                let act = term.lock().unwrap_or_else(|e| e.into_inner()).compression_activity();
                if last_activity == Some(act) && compressed_at != Some(act) {
                    loop {
                        let term_bg = term.clone();
                        let (more, cur_act) = cx
                            .background_executor()
                            .spawn(async move {
                                let mut t = term_bg.lock().unwrap_or_else(|e| e.into_inner());
                                if t.compression_activity() != act {
                                    return (false, t.compression_activity());
                                }
                                let res = t.compress_incremental();
                                (res == CompressionResult::Pending, t.compression_activity())
                            })
                            .await;
                        if cur_act != act {
                            last_activity = Some(cur_act);
                            break;
                        }
                        if !more {
                            compressed_at = Some(act);
                            break;
                        }
                        cx.background_executor()
                            .timer(std::time::Duration::from_millis(40))
                            .await;
                    }
                } else {
                    last_activity = Some(act);
                }
            }
        });
        let focus = cx.focus_handle();
        let secure_id = cx.entity_id().as_u64();
        let window_subs = Self::bind_window_subs(&focus, window, cx);
        let mut entity_subs = Vec::new();
        let proxmox_browser = match &session.launch {
            Some(Launch::Proxmox(t)) if t.mode == crate::proxmox::ProxmoxMode::Server => {
                let target = t.clone();
                let link = session.link.clone();
                let view = cx.new(|cx| crate::proxmox_view::ProxmoxView::new(target, link, focus.clone(), window, cx));
                let sub = cx.subscribe(&view, |_, _, ev: &crate::proxmox_view::ProxmoxViewEvent, cx| match ev {
                    crate::proxmox_view::ProxmoxViewEvent::OpenMachine { target, in_split } => {
                        let title = Some(target.label());
                        cx.emit(TerminalEvent::OpenLaunch {
                            launch: Box::new(Launch::Proxmox(target.as_ref().clone())),
                            title,
                            in_split: *in_split,
                        });
                    }
                    crate::proxmox_view::ProxmoxViewEvent::ProfilesChanged => {
                        cx.emit(TerminalEvent::ProfilesChanged);
                    }
                });
                entity_subs.push(sub);
                Some(view)
            }
            _ => None,
        };
        let nas_browser = match &session.launch {
            Some(Launch::TrueNas(t) | Launch::Unraid(t)) if t.mode == crate::nas::NasMode::Server => {
                let nas = if matches!(&session.launch, Some(Launch::Unraid(_))) {
                    crate::nas::Nas::Unraid
                } else {
                    crate::nas::Nas::TrueNas
                };
                let target = t.clone();
                let link = session.link.clone();
                let view = cx.new(|cx| crate::nas_view::NasView::new(nas, target, link, focus.clone(), window, cx));
                let sub = cx.subscribe(&view, move |_, _, ev: &crate::nas_view::NasViewEvent, cx| match ev {
                    crate::nas_view::NasViewEvent::OpenMachine { target, in_split } => {
                        let title = Some(target.label(nas));
                        cx.emit(TerminalEvent::OpenLaunch {
                            launch: Box::new(nas.launch(target.as_ref().clone())),
                            title,
                            in_split: *in_split,
                        });
                    }
                    crate::nas_view::NasViewEvent::ProfilesChanged => {
                        cx.emit(TerminalEvent::ProfilesChanged);
                    }
                });
                entity_subs.push(sub);
                Some(view)
            }
            _ => None,
        };
        let th = session.terminal.theme();
        let title = title.into();
        Self {
            session,
            sftp_panel: None,
            focus,
            proxmox_browser,
            nas_browser,
            last_status: None,
            _window_subs: window_subs,
            _entity_subs: entity_subs,
            scroll_accum: 0.0,
            scroll_accum_x: 0.0,
            origin: title.clone(),
            title,
            exited: false,
            marked: None,
            grid_origin: Point::default(),
            grid_size_px: Size::default(),
            metrics: None,
            reporting_buttons: ReportedButtons::default(),
            selecting: false,
            drag_scrolled: None,
            sel_anchor: None,
            sel_init_span: None,
            prompt_phase: PromptPhase::Unknown,
            term_generation: 0,
            redraw_at: None,
            hover_revision: 0,
            menu_link: None,
            pending_clipboard: None,
            sel_kind: SelectionKind::Simple,
            sel_dragged: false,
            sel_click: None,
            search: None,
            hover_link: None,
            hover_cell: (0, 0),
            menu: None,
            video: None,
            picture: None,
            cursor_img: None,
            remote_held: Default::default(),
            screen_keys: false,
            latched: Default::default(),
            chord_held: false,
            asking_cad: false,
            held_epoch: 0,
            remote_hovered: false,
            remote_toolbar_hovered: false,
            remote_over_video: false,
            ocr_mode: false,
            ocr_drag: None,
            ocr_busy: false,
            ocr_slow: false,
            ocr_runs: 0,
            words,
            words_visible: Vec::new(),
            flash_until: None,
            clipboard_notice: None,
            exit_hold: false,
            render_state: RenderState::new(),
            key_encoder: KeyEncoder::new(),
            clipboard_gate,
            mouse_encoder: MouseEncoder::new(),
            row_cache: Vec::new(),
            cached_cols: 0,
            cached_cursor: None,
            cached_password_input: false,
            cached_bg: th.background,
            cached_cursor_color: th.cursor,
            cached_font_sig: FontSig::default(),
            kitty_images: HashMap::new(),
            kitty_placements: Vec::new(),
            kitty_placements_gen: 0,
            scrolled_up: false,
            read_only: false,
            font_size_delta: 0.0,
            progress: None,
            programs: Default::default(),
            pending_paste: None,
            broadcast: Default::default(),
            mouse_shape: MouseShape::Text,
            mouse_hidden: false,
            running_cmd: None,
            is_pane_focused: false,
            focus_report: FocusReport::default(),
            on_screen: false,
            secure_id,
            secure_input_on: false,
            profile_missing: false,
            fit: None,
            _events: task,
            _compress: compress,
        }
    }

    /// Report focus gained/lost when the running program enabled DEC mode 1004.
    fn send_focus(&mut self, focused: bool) {
        if self.active_remote().is_some() {
            return;
        }
        let wants = self
            .session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mode(sys::GHOSTTY_MODE_FOCUS_EVENT);
        if self.focus_report.due(wants, self.session.link.epoch(), focused)
            && let Some(seq) = crate::vt::encode_focus(focused)
        {
            self.session.write(seq);
        }
    }

    /// The window is about to be drawn: a pane that is in it says so when its
    /// turn comes (`render`). Called by the workspace for all of its panes.
    pub fn leave_screen(&mut self) {
        self.on_screen = false;
    }

    /// Bell from the program: sound or a short flash, as the profile says.
    fn ring(&mut self, cx: &mut Context<Self>) {
        match self.session.terminal.bell {
            Bell::Off => {}
            Bell::Sound => crate::term_options::beep(),
            Bell::Visual => {
                let d = std::time::Duration::from_millis(150);
                self.flash_until = Some(std::time::Instant::now() + d);
                cx.spawn(async move |this, cx| {
                    cx.background_executor().timer(d).await;
                    let _ = this.update(cx, |v, cx| {
                        v.flash_until = None;
                        cx.notify();
                    });
                })
                .detach();
            }
        }
    }

    /// Shows a brief clipboard confirmation pill at the bottom of the pane.
    fn show_clipboard_notice(&mut self, kind: ClipboardNotice, cx: &mut Context<Self>) {
        let d = match kind {
            ClipboardNotice::OcrFailed(_) | ClipboardNotice::Unrepresentable => std::time::Duration::from_secs(5),
            ClipboardNotice::Copied => std::time::Duration::from_millis(1200),
            ClipboardNotice::ProgramCopied
            | ClipboardNotice::ProgramCopyBlocked
            | ClipboardNotice::OfferTooLarge(_)
            | ClipboardNotice::TooLong
            | ClipboardNotice::OcrNoText
            | ClipboardNotice::PasteReadOnly
            | ClipboardNotice::PasteOffline => std::time::Duration::from_millis(1800),
        };
        let until = std::time::Instant::now() + d;
        self.clipboard_notice = Some((until, kind.clone()));
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(d).await;
            let _ = this.update(cx, |v, cx| {
                if v.clipboard_notice.as_ref() == Some(&(until, kind)) {
                    v.clipboard_notice = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Tell the terminal whether this pane is focused and writable, which
    /// decides what programs may do with the clipboard (see `ClipboardGate`).
    fn sync_clipboard_gate(&self) {
        crate::vt::set_background_clipboard_writes(crate::settings::get().clipboard_write_background);
        self.clipboard_gate.set_pane(self.is_pane_focused, self.read_only);
    }

    /// A program wrote to the clipboard (OSC 52). It goes through only if the
    /// pane allowed it both when the program sent it and now, since focus can
    /// change in between: a pane without focus asks, a read-only one refuses.
    fn deliver_program_clipboard(&mut self, write: ClipboardWrite, cx: &mut Context<Self>) {
        let background = crate::settings::get().clipboard_write_background;
        crate::vt::set_background_clipboard_writes(background);
        let now = ClipboardPolicy::for_pane(self.is_pane_focused, self.read_only, background);
        match write.policy.min(now) {
            ClipboardPolicy::Allow => {
                self.pending_clipboard = None;
                cx.write_to_clipboard(ClipboardItem::new_string(write.text));
                self.show_clipboard_notice(ClipboardNotice::ProgramCopied, cx);
            }
            ClipboardPolicy::Ask => {
                // Only the latest request waits: each one replaces the last.
                self.pending_clipboard = Some(PendingClipboard::new(write.text, self.session.link.epoch()));
                cx.notify();
            }
            ClipboardPolicy::Deny => {
                self.pending_clipboard = None;
                self.show_clipboard_notice(ClipboardNotice::ProgramCopyBlocked, cx);
            }
        }
    }

    fn accept_pending_clipboard(&mut self, cx: &mut Context<Self>) {
        if let Some(p) = self.pending_clipboard.take() {
            if self.read_only {
                self.show_clipboard_notice(ClipboardNotice::ProgramCopyBlocked, cx);
                return;
            }
            cx.write_to_clipboard(ClipboardItem::new_string(p.text));
            self.show_clipboard_notice(ClipboardNotice::Copied, cx);
        }
    }

    fn dismiss_pending_clipboard(&mut self, cx: &mut Context<Self>) {
        if self.pending_clipboard.take().is_some() {
            cx.notify();
        }
    }

    /// Card asking whether a program in a pane that was not focused may copy,
    /// for [`pane_foot`].
    fn render_clipboard_ask(&self, p: &PendingClipboard, th: &Theme, cx: &mut Context<Self>) -> AnyElement {
        div()
            .flex()
            .justify_center()
            .child(
                div()
                    .id("clipboard-ask")
                    .max_w_full()
                    .w(px(460.))
                    .px(px(12.))
                    .py(px(8.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .rounded(px(12.))
                    .bg(crate::theme::surface_elevated(th))
                    .border_1()
                    .border_color(crate::theme::hairline_strong(th))
                    .shadow_md()
                    .font_family(".SystemUIFont")
                    .occlude()
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(crate::ui::icon("clipboard", 14., to_hsla(th.ansi[3])))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(to_hsla(th.foreground))
                                    .child(tr!("A program in this pane wants to copy {} characters", p.count)),
                            )
                            .child(
                                div()
                                    .one_line(p.preview.clone())
                                    .font_family(crate::theme::mono_font())
                                    .text_size(px(11.))
                                    .text_color(to_hsla(th.muted)),
                            ),
                    )
                    .child(
                        crate::ui::btn_with(th, "clipboard-ignore", tr!("Ignore"), crate::ui::ButtonKind::Secondary)
                            .on_click(cx.listener(|v, _, _, cx| v.dismiss_pending_clipboard(cx))),
                    )
                    .child(
                        crate::ui::btn_with(th, "clipboard-allow", tr!("Copy"), crate::ui::ButtonKind::Primary)
                            .on_click(cx.listener(|v, _, _, cx| v.accept_pending_clipboard(cx))),
                    ),
            )
            .into_any_element()
    }

    /// A local shell ended: whether its profile keeps the tab open. If so,
    /// says how it ended and how to close it.
    fn keep_after_exit(&self) -> bool {
        let Some(Launch::Local(o)) = &self.session.launch else {
            return false;
        };
        if o.on_exit == crate::profiles::OnExit::Close {
            return false;
        }
        let code = self.session.exit_code();
        if o.on_exit.closes(code) {
            return false;
        }
        let how = match code {
            Some(c) if c != 0 => format!("\x1b[31m{}", tr!("The process exited with code {c}", c = c)),
            _ => format!("\x1b[2m{}", tr!("The process exited")),
        };
        let close = tr!("Press Return or Esc to close the tab.");
        self.session.write_to_screen(format!("\r\n{how}. {close}\x1b[0m\r\n"));
        true
    }

    /// `rz` on the other side: ask which files to send.
    fn pick_zmodem_files(&mut self, id: u64, cx: &mut Context<Self>) {
        if !self.session.zmodem_asks(id) {
            return; // Already cancelled with ⌃C.
        }
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some(tr!("Send with Zmodem").into()),
        });
        cx.spawn(async move |this, cx| {
            let files = rx.await.ok().and_then(|r| r.ok()).flatten();
            let _ = this.update(cx, |v, _| v.session.zmodem_answer(id, files));
        })
        .detach();
    }

    /// Directory of the local shell, if this is one.
    pub fn local_cwd(&self) -> Option<std::path::PathBuf> {
        self.session.local_cwd()
    }

    pub fn is_ssh(&self) -> bool {
        matches!(self.session.launch, Some(Launch::Ssh(_)))
    }

    pub fn is_read_only(&self) -> bool {
        self.read_only
    }

    pub fn progress(&self) -> Option<ProgressReport> {
        self.progress
    }

    /// Once the pane has been quiet for a moment, tell the machine behind a
    /// serial line its size (see `serial_fit`). At most one wait at a time.
    fn schedule_fit(&mut self, cx: &mut Context<Self>) {
        if self.fit.is_some() || !self.session.link.is_serial_line() {
            return;
        }
        let mut seen = self.session.activity();
        self.fit = Some(cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(crate::serial_fit::QUIET).await;
                let quiet = this.update(cx, |v, _| {
                    let now = v.session.activity();
                    if std::mem::replace(&mut seen, now) != now {
                        return false;
                    }
                    v.fit = None;
                    if !v.read_only
                        && !v.exited
                        && v.pending_paste.is_none()
                        && v.marked.is_none()
                        && crate::settings::get().fit_serial
                    {
                        v.session.fit_serial_guest();
                    }
                    true
                });
                if !matches!(quiet, Ok(false)) {
                    return;
                }
            }
        }));
    }

    pub fn toggle_read_only(&mut self, cx: &mut Context<Self>) {
        self.read_only = !self.read_only;
        self.schedule_fit(cx);
        if self.read_only {
            if let Some(group) = self.broadcast.upgrade() {
                group.stopped.set(true);
            }
            self.pending_paste = None;
            self.pending_clipboard = None;
            self.drop_composition(cx);
        }
        self.sync_clipboard_gate();
        self.sync_status(cx);
        cx.notify();
    }

    fn status_sig(&self) -> StatusSig {
        StatusSig {
            link: self.pane_link(),
            read_only: self.read_only,
            view_only: self
                .active_remote()
                .map(|r| r.view_only.load(std::sync::atomic::Ordering::Relaxed)),
            secure_input: self.secure_input_on,
            down: self.down_info(),
            serial: self.session.serial_lines.as_ref().map(|l| l.generation()),
        }
    }

    /// Emit [`TerminalEvent::StatusChanged`] if the status changed since it
    /// was last sent (call it where it can change without new output).
    fn sync_status(&mut self, cx: &mut Context<Self>) {
        let sig = self.status_sig();
        if self.last_status.as_ref() != Some(&sig) {
            if (sig.secure_input || !matches!(sig.link, PaneLink::Local | PaneLink::Connected))
                && let Some(group) = self.broadcast.upgrade()
            {
                group.stopped.set(true);
            }
            self.last_status = Some(sig);
            cx.emit(TerminalEvent::StatusChanged);
        }
    }

    /// Why the remote link is down and what its backend waits for, while it
    /// is (what the incident band shows).
    pub fn down_info(&self) -> Option<DownInfo> {
        (self.pane_link() == PaneLink::Down)
            .then(|| self.session.down_info())
            .flatten()
    }

    /// The link is down and its backend waits for R (reconnect) or Esc.
    pub fn can_reconnect(&self) -> bool {
        self.down_info().is_some_and(|d| d.wait == DownWait::Choice)
    }

    /// Reconnect a dropped link: the same key as pressing R, also in
    /// read-only mode (a click is deliberate).
    pub fn reconnect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.can_reconnect() {
            return;
        }
        // Answered: the band goes away, and a second click sends nothing.
        crate::session::set_down(&self.session.down, None);
        self.input(b"r".to_vec());
        window.focus(&self.focus);
        self.sync_status(cx);
        cx.notify();
    }

    /// Esc to a dropped link: closes the pane when it waits for a choice,
    /// cancels the countdown of an automatic reconnect, or stops waiting for
    /// a serial device.
    pub fn dismiss_drop(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.down_info().is_none() {
            return;
        }
        self.input(vec![0x1b]);
        window.focus(&self.focus);
        cx.notify();
    }

    /// Connection state of the pane (cheap: an atomic load).
    pub fn pane_link(&self) -> PaneLink {
        if self.exited || self.exit_hold {
            return PaneLink::Ended;
        }
        match self.session.link.load(std::sync::atomic::Ordering::Relaxed) {
            crate::session::LINK_CONNECTING => PaneLink::Connecting,
            crate::session::LINK_UP => PaneLink::Connected,
            crate::session::LINK_DOWN => PaneLink::Down,
            _ => PaneLink::Local,
        }
    }

    /// Everything the status bar shows about this pane. Cheap enough to call
    /// on every frame: atomics, small clones and, for a local shell that has
    /// not reported its directory (OSC 7), one `proc_pidinfo` call.
    pub fn status(&self) -> PaneStatus {
        let launch = self.session.launch.as_ref();
        let kind = launch.map_or(crate::profiles::KindTag::Local, Launch::tag);
        let local = kind == crate::profiles::KindTag::Local;
        let desktop = self.active_remote();
        let reported = self
            .session
            .reported_cwd
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|c| !c.is_empty());
        let cwd = reported
            .or_else(|| {
                local
                    .then(|| self.local_cwd())
                    .flatten()
                    .map(|p| p.to_string_lossy().into_owned())
            })
            .map(|c| {
                if local {
                    abbreviate_home(&c, dirs::home_dir().as_deref())
                } else {
                    c
                }
            });
        PaneStatus {
            kind,
            title: self.title.clone(),
            link: self.pane_link(),
            address: launch.map(Launch::address).unwrap_or_default(),
            cwd,
            gateway: launch.and_then(|l| l.gateway().cloned()),
            own_hops: match launch {
                Some(Launch::Ssh(t)) => t.own_hops(),
                _ => Vec::new(),
            },
            read_only: self.read_only,
            view_only: desktop
                .as_ref()
                .map(|r| r.view_only.load(std::sync::atomic::Ordering::Relaxed)),
            secure_input: self.secure_input_on,
            encryption: desktop
                .as_ref()
                .and_then(|r| r.encryption.lock().unwrap_or_else(|e| e.into_inner()).summary()),
            is_remote_desktop: desktop.is_some(),
            is_proxmox: kind == crate::profiles::KindTag::Proxmox,
            is_dashboard: self.proxmox_browser.is_some() || self.nas_browser.is_some(),
            can_sftp: self.is_ssh(),
            profile_id: self.session.profile_id.clone(),
        }
    }

    /// The lock of the status bar and of ⇧⌘L: read-only for a terminal;
    /// while a remote desktop is shown, view-only (input to the desktop
    /// blocked or not; not saved to the profile).
    pub fn toggle_input_lock(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.active_remote() {
            Some(r) => {
                let on = !r.view_only.load(std::sync::atomic::Ordering::Relaxed);
                self.set_view_only(&r, on, window, cx);
            }
            None => self.toggle_read_only(cx),
        }
    }

    /// Only watch the remote desktop (no keyboard, mouse or clipboard goes
    /// to it; OCR still works) or control it again. For this connection
    /// only: the profile's setting is just how it starts.
    fn set_view_only(&mut self, r: &Remote, on: bool, window: &mut Window, cx: &mut Context<Self>) {
        r.set_view_only(on);
        if on {
            // Leave nothing typing or held down on the desktop.
            if r.typing_paste.load(std::sync::atomic::Ordering::Relaxed) {
                Self::send_remote(r, RemoteInput::CancelType);
            }
            self.drop_composition(cx);
            self.release_remote_input();
        }
        self.sync_remote_cursor(r, window.mouse_position(), window.is_window_active(), cx);
        self.sync_status(cx);
        cx.notify();
    }

    /// Paste the clipboard through the confirmation card, whatever it holds
    /// (a plain ⌘V only asks for multi-line or unsafe text). Does nothing on
    /// a remote desktop, nor (saying why) in read-only mode or while the
    /// link is down. A card that is already open stays as it is: it is the
    /// one being answered, and with it open this pane is no destination for
    /// its broadcast group, which asking for the others would stop.
    pub fn paste_with_preview(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if self.active_remote().is_some() || self.pending_paste.is_some() || self.paste_blocked(cx) {
            return;
        }
        let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) else {
            return;
        };
        if text.is_empty() {
            return;
        }
        let bracketed = self.bracketed_paste();
        self.pending_paste = Some(PendingPaste {
            peers: self.paste_peers(cx),
            epoch: self.session.link.epoch(),
            ..PendingPaste::new(text, bracketed, self.paste_destination())
        });
        cx.notify();
    }

    /// Insert `text` (a snippet) through the paste confirmation card, always
    /// shown and listing the broadcast group's other panes, like ⋯ › Safe
    /// paste. It types `text` and nothing more: no Return is added. Read-only
    /// and disconnected panes say why themselves and refuse it.
    pub fn insert_text_with_preview(&mut self, text: String, cx: &mut Context<Self>) -> Result<(), InsertRefused> {
        if self.active_remote().is_some() || self.proxmox_browser.is_some() || self.nas_browser.is_some() {
            return Err(InsertRefused::NotATerminal);
        }
        if self.pending_paste.is_some() || self.exited || self.exit_hold {
            return Err(InsertRefused::Busy);
        }
        if self.paste_blocked(cx) {
            return Err(InsertRefused::Blocked);
        }
        if text.is_empty() {
            return Err(InsertRefused::Empty);
        }
        let bracketed = self.bracketed_paste();
        self.pending_paste = Some(PendingPaste {
            peers: self.paste_peers(cx),
            epoch: self.session.link.epoch(),
            ..PendingPaste::new(text, bracketed, self.paste_destination())
        });
        cx.notify();
        Ok(())
    }

    /// Whether this pane was opened from a saved profile that can be edited.
    pub fn can_edit_profile(&self) -> bool {
        self.session.profile_id.is_some() && !self.profile_missing
    }

    /// Whether the profile this pane was opened from was deleted.
    /// The name the pane was opened with (profile or connection), which the
    /// program inside can't change, unlike its title.
    pub fn origin(&self) -> &SharedString {
        &self.origin
    }

    pub fn profile_missing(&self) -> bool {
        self.profile_missing
    }

    /// Mark the profile this pane was opened from as deleted (or back), which
    /// hides "Edit connection…". Returns whether it changed.
    pub fn set_profile_missing(&mut self, missing: bool) -> bool {
        let changed = self.profile_missing != missing;
        self.profile_missing = missing;
        changed
    }

    /// Ask the workspace to open this pane's profile in the editor
    /// ([`TerminalEvent::EditProfile`]); nothing without a profile.
    pub fn request_edit_profile(&mut self, cx: &mut Context<Self>) {
        if self.can_edit_profile() {
            cx.emit(TerminalEvent::EditProfile);
        }
    }

    fn effective_font(&self, st: &crate::settings::Settings) -> (String, f32) {
        let (family, base) = self.session.terminal.font(st);
        (
            family,
            (base + self.font_size_delta).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE),
        )
    }

    fn zoom_by(&mut self, step: f32, cx: &mut Context<Self>) {
        let st = crate::settings::get();
        let (_, base) = self.session.terminal.font(&st);
        let cur = (base + self.font_size_delta).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        let next = (cur + step).clamp(MIN_FONT_SIZE, MAX_FONT_SIZE);
        let next_delta = next - base;
        if (next_delta - self.font_size_delta).abs() > f32::EPSILON {
            self.font_size_delta = next_delta;
            self.invalidate_all_rows();
            cx.notify();
        }
    }

    fn zoom_reset(&mut self, cx: &mut Context<Self>) {
        if self.font_size_delta != 0.0 {
            self.font_size_delta = 0.0;
            self.invalidate_all_rows();
            cx.notify();
        }
    }

    pub fn session_mut(&mut self) -> &mut Session {
        &mut self.session
    }

    fn bind_window_subs(focus: &FocusHandle, window: &mut Window, cx: &mut Context<Self>) -> Vec<Subscription> {
        vec![
            cx.on_focus(focus, window, |view, window, cx| {
                let active = window.is_window_active();
                view.set_pane_focused(active);
                if active && view.programs.seen() {
                    cx.emit(TerminalEvent::ProgressChanged);
                }
                view.send_focus(true);
                view.sync_secure_input(active);
                view.sync_status(cx);
                cx.notify();
            }),
            cx.on_blur(focus, window, |view, _, cx| {
                view.set_pane_focused(false);
                view.mouse_hidden = false;
                view.ocr_drag = None;
                view.stop_selecting();
                view.drop_composition(cx);
                view.release_remote_input();
                view.send_focus(false);
                view.sync_secure_input(false);
                view.sync_status(cx);
                cx.notify();
            }),
            cx.observe_window_activation(window, |view, window, cx| {
                let active = window.is_window_active();
                if !active {
                    view.ocr_drag = None;
                    view.remote_toolbar_hovered = false;
                    view.stop_selecting();
                    view.drop_composition(cx);
                    view.release_remote_input();
                    if view.remote_over_video {
                        view.remote_over_video = false;
                        crate::remote::restore_local_cursor();
                    }
                }
                let focused_here = active && view.focus.is_focused(window);
                view.set_pane_focused(focused_here);
                if focused_here && view.programs.seen() {
                    cx.emit(TerminalEvent::ProgressChanged);
                }
                if view.focus.is_focused(window) {
                    view.send_focus(active);
                }
                view.sync_secure_input(focused_here);
                view.sync_status(cx);
                cx.notify();
            }),
        ]
    }

    /// Rebind focus/activation subscriptions when this pane moves to another window.
    pub fn rebind_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.release_images(cx, Some(window));
        self.drop_composition(cx);
        self._window_subs = Self::bind_window_subs(&self.focus, window, cx);
        if let Some(panel) = &self.sftp_panel {
            panel.update(cx, |p, cx| p.rebind_window(window, cx));
        }
        if let Some(input) = self.search.as_ref().map(|s| s.input.clone()) {
            let sub = Self::bind_search(&input, window, cx);
            if let Some(s) = self.search.as_mut() {
                s._sub = sub;
            }
        }
        if let Some(v) = &self.proxmox_browser {
            v.update(cx, |v, cx| v.rebind_window(window, cx));
        }
        if let Some(v) = &self.nas_browser {
            v.update(cx, |v, cx| v.rebind_window(window, cx));
        }
        let active = window.is_window_active() && self.focus.is_focused(window);
        self.set_pane_focused(active);
        self.sync_secure_input(active);
    }

    /// This pane has the keyboard in the active window, or no longer. A remote
    /// desktop without it gets less access to the Mac's clipboard.
    fn set_pane_focused(&mut self, on: bool) {
        self.is_pane_focused = on;
        self.sync_clipboard_gate();
        if let Some(r) = &self.session.remote {
            r.set_focused(on);
        }
    }

    /// Hold macOS Secure Keyboard Input while this pane, focused in the
    /// active window, is at a password prompt. `true` if that changed.
    fn sync_secure_input(&mut self, focused_and_active: bool) -> bool {
        let password = !self.exited
            && self.active_remote().is_none()
            && (self.session.is_password_prompt() || self.cached_password_input);
        let want = focused_and_active && password;
        if want == self.secure_input_on {
            return false;
        }
        crate::secure_input::set_active(self.secure_id, want);
        self.secure_input_on = want;
        true
    }

    fn hide_mouse_while_typing(&mut self, cx: &mut Context<Self>) {
        if crate::settings::get().mouse_hide_while_typing && !self.mouse_hidden {
            self.mouse_hidden = true;
            cx.notify();
        }
    }

    fn jump_prompt(&mut self, delta: isize, cx: &mut Context<Self>) {
        self.session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .scroll_viewport(ScrollViewport::DeltaPrompt(delta));
        cx.notify();
    }

    fn select_output_or_last(&mut self, row: usize, col: usize, cx: &mut Context<Self>) {
        let ok = self
            .session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .select_output(col as u16, row as u16)
            .is_some();
        if ok {
            if crate::settings::get().copy_on_select {
                self.copy(cx);
            }
            cx.notify();
        } else {
            self.select_last_output(cx);
        }
    }

    fn select_last_output(&mut self, cx: &mut Context<Self>) {
        let ok = self
            .session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .select_last_output()
            .is_some();
        if ok {
            if crate::settings::get().copy_on_select {
                self.copy(cx);
            }
            cx.notify();
        }
    }

    // ---- remote desktop -----------------------------------------------------------

    /// The remote desktop, when it is being shown.
    fn active_remote(&self) -> Option<Arc<Remote>> {
        self.session.remote.clone().filter(|r| r.is_active())
    }

    /// Input for the remote desktop; while it is view-only, only what lets
    /// go of keys and buttons (or closes) goes out.
    fn send_remote(r: &Remote, input: RemoteInput) {
        if r.view_only.load(std::sync::atomic::Ordering::Relaxed) && !input.passes_view_only() {
            return;
        }
        let _ = r.input.send(input);
    }

    /// Window position -> remote pixel, if over the picture (or clamped when `clamp` is true).
    fn remote_point_opt(&self, r: &Remote, pos: Point<Pixels>, clamp: bool) -> Option<(u16, u16)> {
        let picture = self.picture?;
        if !clamp && !picture.visible().contains(&pos) {
            return None;
        }
        let (w, h) = {
            let s = r.screen.lock().unwrap_or_else(|e| e.into_inner());
            (s.width, s.height)
        };
        if w == 0 || h == 0 {
            return None;
        }
        let (x, y) = picture.pixel(pos);
        Some((x.min(w as f32 - 1.0) as u16, y.min(h as f32 - 1.0) as u16))
    }

    fn remote_point(&self, r: &Remote, pos: Point<Pixels>) -> Option<(u16, u16)> {
        self.remote_point_opt(r, pos, false)
    }

    fn remote_mouse(&mut self, r: &Remote, pos: Point<Pixels>) {
        if let Some((x, y)) = self.remote_point(r, pos) {
            self.remote_held.pointer = Some((x, y));
            Self::send_remote(
                r,
                RemoteInput::Mouse {
                    x,
                    y,
                    buttons: self.remote_held.buttons,
                },
            );
        }
    }

    fn wants_hidden_remote_cursor(&self, r: &Remote, pos: Point<Pixels>, active: bool) -> bool {
        active
            && self.remote_hovered
            && !self.remote_toolbar_hovered
            && !self.ocr_active()
            && !r.view_only.load(std::sync::atomic::Ordering::Relaxed)
            && !r.default_pointer.load(std::sync::atomic::Ordering::Relaxed)
            && self.picture.is_some_and(|p| p.visible().contains(&pos))
    }

    /// Choosing text to copy: the mode is on, or ⌥ is dragging.
    fn ocr_active(&self) -> bool {
        self.ocr_mode || self.ocr_drag.is_some_and(|d| d.dragged())
    }

    /// Hide the local macOS cursor with a transparent `NSCursor` while the
    /// pointer is over an active, interactive remote desktop picture so only
    /// the remote cursor is visible.
    fn sync_remote_cursor(&mut self, r: &Remote, pos: Point<Pixels>, active: bool, cx: &mut Context<Self>) {
        let want = self.wants_hidden_remote_cursor(r, pos, active);
        if want {
            crate::remote::hide_local_cursor();
        } else if self.remote_over_video {
            crate::remote::restore_local_cursor();
        }
        if want != self.remote_over_video {
            self.remote_over_video = want;
            cx.notify();
        }
    }

    /// Type the macOS clipboard into the remote desktop as paced keystrokes so
    /// pasting works even without guest clipboard agents (Proxmox noVNC, BIOS,
    /// GRUB, Linux TTYs, login screens).
    fn type_clipboard_to_remote(&mut self, r: &Remote, cx: &mut Context<Self>) {
        if r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) else {
            return;
        };
        if t.is_empty() {
            return;
        }
        if t.chars().nth(10_000).is_some() {
            self.show_clipboard_notice(ClipboardNotice::TooLong, cx);
            return;
        }
        self.release_remote_alt(r);
        Self::send_remote(r, RemoteInput::TypeText(t));
        cx.notify();
    }

    /// Run macOS Vision text recognition on that part of the remote picture
    /// on a background thread, and copy the text.
    fn copy_remote_text(&mut self, r: &Remote, crop: Option<(u32, u32, u32, u32)>, cx: &mut Context<Self>) {
        let cropped = crop.and_then(|(x, y, w, h)| {
            let s = r.screen.lock().unwrap_or_else(|e| e.into_inner());
            s.crop_rgba(x, y, w, h)
        });
        let Some((cw, ch, rgba)) = cropped else {
            self.show_clipboard_notice(ClipboardNotice::OcrNoText, cx);
            return;
        };
        self.ocr_busy = true;
        self.ocr_slow = false;
        self.ocr_runs += 1;
        let run = self.ocr_runs;
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(OCR_SLOW).await;
            let _ = this.update(cx, |v, cx| {
                if v.ocr_busy && v.ocr_runs == run {
                    v.ocr_slow = true;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { crate::remote::recognize_text_rgba(cw, ch, &rgba) })
                .await;
            let _ = this.update(cx, |v, cx| {
                // Another selection was made since: that one goes.
                if v.ocr_runs != run {
                    return;
                }
                v.ocr_busy = false;
                v.ocr_slow = false;
                let notice = match result {
                    Ok(text) if text.trim().is_empty() => ClipboardNotice::OcrNoText,
                    Ok(text) => {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        ClipboardNotice::Copied
                    }
                    Err(e) => ClipboardNotice::OcrFailed(e),
                };
                v.show_clipboard_notice(notice, cx);
            });
        })
        .detach();
    }

    /// Hand the Mac's clipboard to the desktop on a click there, if it takes
    /// it. Not when the desktop copied something later: that would undo it.
    fn offer_clipboard(r: &Remote, cx: &mut Context<Self>) {
        if !r.remote_copied_last()
            && (r.clipboard_sync.load(std::sync::atomic::Ordering::Relaxed)
                || r.offer_clipboard.load(std::sync::atomic::Ordering::Relaxed))
            && let Some(t) = cx.read_from_clipboard().and_then(|c| c.text())
        {
            Self::send_remote(r, RemoteInput::Clipboard(t.to_string()));
        }
    }

    /// The brief clipboard confirmation, for [`pane_foot`].
    fn render_clipboard_notice(&self, th: &Theme) -> Option<Div> {
        let (_, kind) = self.clipboard_notice.as_ref()?;
        let (icon_name, icon_color, text): (_, _, SharedString) = match kind {
            ClipboardNotice::Copied => ("check", to_hsla(th.ansi[2]), tr!("Copied to clipboard").into()),
            ClipboardNotice::ProgramCopied => (
                "check",
                to_hsla(th.ansi[2]),
                tr!("Copied to clipboard by the program").into(),
            ),
            ClipboardNotice::Unrepresentable => (
                "alert",
                to_hsla(th.ansi[3]),
                tr!("Nothing pasted. The selected VM keyboard can't type all the characters.").into(),
            ),
            ClipboardNotice::OfferTooLarge(limit) => (
                "alert",
                to_hsla(th.ansi[3]),
                tr!("Nothing pasted. The clipboard limit is {} MiB.", limit).into(),
            ),
            ClipboardNotice::TooLong => (
                "alert",
                to_hsla(th.ansi[3]),
                tr!("Paste up to 10,000 characters at a time.").into(),
            ),
            ClipboardNotice::OcrNoText => ("scan-text", to_hsla(th.muted), tr!("No text found").into()),
            ClipboardNotice::OcrFailed(e) => (
                "alert",
                to_hsla(th.ansi[1]),
                tr!("The text couldn't be read: {}", e).into(),
            ),
            ClipboardNotice::PasteReadOnly => ("lock", to_hsla(th.ansi[3]), tr!("Read-only: paste blocked").into()),
            ClipboardNotice::PasteOffline => ("alert", to_hsla(th.ansi[1]), tr!("No connection: paste blocked").into()),
            ClipboardNotice::ProgramCopyBlocked => (
                "lock",
                to_hsla(th.ansi[3]),
                tr!("Read-only: the program's copy was blocked").into(),
            ),
        };
        Some(
            div().flex().justify_center().child(
                crate::ui::floating_pill(th)
                    .child(crate::ui::icon(icon_name, 12., icon_color))
                    .child(div().one_line(text)),
            ),
        )
    }

    fn button_bit(b: MouseButton) -> u8 {
        match b {
            MouseButton::Left => 1,
            MouseButton::Middle => 2,
            MouseButton::Right => 4,
            _ => 0,
        }
    }

    /// Keys for the remote desktop. Text goes through the input handler
    /// (accents, dead keys); here go special keys and Ctrl combinations.
    fn remote_key(&mut self, ev: &KeyDownEvent, r: &Remote, window: &mut Window, cx: &mut Context<Self>) {
        let k = &ev.keystroke;
        let m = k.modifiers;
        if !m.platform && k.key == "escape" {
            if self.ocr_drag.is_some() || self.ocr_mode {
                self.ocr_drag = None;
                self.ocr_mode = false;
                self.sync_remote_cursor(r, window.mouse_position(), window.is_window_active(), cx);
                cx.notify();
                cx.stop_propagation();
                return;
            }
            if r.typing_paste.load(std::sync::atomic::Ordering::Relaxed) {
                Self::send_remote(r, RemoteInput::CancelType);
                cx.stop_propagation();
                return;
            }
        }
        if m.platform && m.shift && !m.alt && !m.control && k.key.eq_ignore_ascii_case("c") {
            self.ocr_mode = !self.ocr_mode;
            self.ocr_drag = None;
            self.sync_remote_cursor(r, window.mouse_position(), window.is_window_active(), cx);
            cx.notify();
            cx.stop_propagation();
            return;
        }
        // Only watching: nothing else goes to the desktop, and ⌘ shortcuts
        // stay Cefiro Terminal's.
        if r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        if m.platform && m.shift && !m.alt && !m.control && k.key.eq_ignore_ascii_case("v") {
            self.type_clipboard_to_remote(r, cx);
            cx.stop_propagation();
            return;
        }
        let native = keyboard::native_key();
        let code = native.map(|n| n.code);
        if !native.map_or(ev.is_held, |n| n.repeat) {
            self.chord_held = false;
        } else if self.chord_held {
            cx.stop_propagation();
            return;
        }
        let as_ctrl =
            m.platform && r.cmd_as_ctrl.load(std::sync::atomic::Ordering::Relaxed) && !cefiro_terminal_shortcut(k);
        let control = m.control
            || native.is_some_and(|n| n.control)
            || as_ctrl
            || self.latched.has(Mod::Control)
            || self.remote_held.holds(Mod::Control);
        let alt = m.alt || self.latched.has(Mod::Alt) || self.remote_held.holds(Mod::Alt);
        if keyboard::secure_attention(&k.key, code, control, alt) {
            self.chord_held = true;
            self.release_remote_input();
            if !native.map_or(ev.is_held, |n| n.repeat) {
                self.ask_ctrl_alt_del(window, cx);
            }
            cx.stop_propagation();
            return;
        }
        let sync = r.clipboard_sync.load(std::sync::atomic::Ordering::Relaxed);
        if m.platform
            && k.key == "v"
            && (sync || (as_ctrl && r.offer_clipboard.load(std::sync::atomic::Ordering::Relaxed)))
        {
            let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) else {
                cx.stop_propagation();
                return;
            };
            let limit = if sync {
                crate::rdp_client::CLIPBOARD_LIMIT
            } else {
                crate::vnc_client::MAX_COPY_TEXT
            };
            let oversized = text.len() > limit;
            // Deliver even a rejected offer: RDP and SPICE must retire the old one.
            Self::send_remote(r, RemoteInput::Clipboard(text.to_string()));
            if oversized {
                self.latched.clear();
                self.show_clipboard_notice(ClipboardNotice::OfferTooLarge(limit / (1024 * 1024)), cx);
                cx.stop_propagation();
                return;
            }
        }
        if as_ctrl {
            if !self.latched.is_empty() {
                if !self.latched.has(Mod::Control) {
                    self.latched.click(Mod::Control);
                }
                self.chord_held = true;
                self.send_chord(r, &k.key, code, false, window, cx);
                cx.stop_propagation();
                return;
            }
            // With the real ⌃ held too, the desktop's Ctrl is already down
            // and stays down afterwards.
            let key = keyboard::key_with_shift(&k.key, m.shift);
            for input in self.remote_held.chord(&[Mod::Control], &key, code) {
                Self::send_remote(r, input);
            }
            cx.stop_propagation();
            return;
        }
        if m.platform {
            if k.key == "v" {
                // It pastes: the on-screen modifiers are not for what comes next.
                self.latched.clear();
                cx.notify();
                if sync {
                    for input in self.remote_held.chord(&[Mod::Control], "v", code) {
                        Self::send_remote(r, input);
                    }
                } else {
                    self.type_clipboard_to_remote(r, cx);
                }
                cx.stop_propagation();
            }
            return;
        }
        // With an on-screen modifier waiting, a letter is a shortcut (Win+R).
        let with_latched = !self.latched.is_empty() && self.marked.is_none();
        if !with_latched && !keyboard::goes_as_key(&k.key, m.control, m.alt, self.marked.is_some()) {
            return;
        }
        // Back in this window with ⌃ or ⇧ already held, no change is reported.
        if let Some(n) = native {
            for input in self.remote_held.set_modifiers(n.shift, n.control) {
                Self::send_remote(r, input);
            }
        }
        if !m.alt {
            self.release_remote_alt(r);
        }
        if with_latched {
            self.chord_held = true;
            self.send_chord(r, &k.key, code, m.alt, window, cx);
            cx.stop_propagation();
            return;
        }
        let key = keyboard::key_with_shift(&k.key, m.shift);
        // Alt goes down with the first key ⌥ is held for and stays down
        // until ⌥ is let go (`remote_modifiers`): let go after each key,
        // Alt+Tab could not walk the window switcher.
        if m.alt
            && let Some(alt) = self.remote_held.set_alt(true)
        {
            Self::send_remote(r, alt);
        }
        Self::send_remote(r, self.remote_held.press(key, code));
        cx.stop_propagation();
    }

    /// Let go of the desktop's Alt, held since a key pressed with ⌥: ⌥ went
    /// up, or what comes next is text, which is never typed with Alt down
    /// (⌥ on its own writes symbols such as @).
    fn release_remote_alt(&mut self, r: &Remote) {
        if let Some(up) = self.remote_held.set_alt(false) {
            Self::send_remote(r, up);
        }
    }

    /// Forget a composition (an accent waiting for its letter, an input
    /// method) left half way: while there is one, Return and ⌃C are not sent.
    /// macOS has to forget it too, or it would go into the next key typed.
    fn drop_composition(&mut self, cx: &mut Context<Self>) {
        if self.marked.take().is_some() {
            crate::text_input::discard_abandoned_compositions(cx);
        }
    }

    /// Confirm before sending Ctrl+Alt+Del, since some systems reboot immediately.
    fn ask_ctrl_alt_del(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if std::mem::replace(&mut self.asking_cad, true) {
            return;
        }
        self.latched.clear();
        cx.notify();
        let epoch = self.session.link.epoch();
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Send Ctrl+Alt+Del to “{}”?", self.origin),
            Some(tr!(
                "Some systems restart immediately on Ctrl+Alt+Del, losing any unsaved work."
            )),
            &[
                PromptButton::ok(tr!("Send Ctrl+Alt+Del")),
                PromptButton::cancel(tr!("Cancel")),
            ],
            cx,
        );
        cx.spawn(async move |this, cx| {
            let yes = answer.await == Ok(0);
            let _ = this.update(cx, |v, _| {
                v.asking_cad = false;
                // Do not send to a connection that replaced the original one.
                if yes
                    && v.session.link.epoch() == epoch
                    && let Some(r) = v.active_remote()
                    && !r.view_only.load(std::sync::atomic::Ordering::Relaxed)
                {
                    Self::send_remote(&r, RemoteInput::CtrlAltDel);
                }
            });
        })
        .detach();
    }

    /// Send a key chord using the latched on-screen modifiers (plus ⌥ if held).
    fn send_chord(
        &mut self,
        r: &Remote,
        key: &str,
        code: Option<u16>,
        alt: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut mods = self.latched.take();
        if alt && !mods.contains(&Mod::Alt) {
            mods.push(Mod::Alt);
        }
        cx.notify();
        let has = |m| mods.contains(&m) || self.remote_held.holds(m);
        if keyboard::secure_attention(key, code, has(Mod::Control), has(Mod::Alt)) {
            self.release_remote_input();
            self.ask_ctrl_alt_del(window, cx);
            return;
        }
        let shifted = (code.is_some() && mods.contains(&Mod::Shift) && key.chars().count() == 1)
            .then(keyboard::shifted_char)
            .flatten();
        let key = match shifted {
            Some(c) => c.to_string(),
            None => keyboard::key_with_shift(key, has(Mod::Shift)),
        };
        for input in self.remote_held.chord(&mods, &key, code) {
            Self::send_remote(r, input);
        }
    }

    /// On-screen key tray below the remote desktop toolbar.
    fn render_screen_keys(&self, th: &crate::theme::Theme, cx: &mut Context<Self>) -> Div {
        let fg = to_hsla(th.foreground);
        let accent = to_hsla(th.accent);
        let accent_fg = crate::theme::accent_text(th);
        let active_fg = crate::theme::tone_text(th.accent, th);
        let mod_label = |m: Mod| match m {
            Mod::Control => "Ctrl",
            Mod::Shift => tr!("Shift"),
            Mod::Alt => "Alt",
            Mod::Win => "Win",
        };
        let key_label = |text: &'static str| match text {
            "PrtSc" => tr!("PrtSc"),
            "Ins" => tr!("Ins"),
            "Del" => tr!("Del"),
            "Home" => tr!("Home"),
            "End" => tr!("End"),
            "PgUp" => tr!("PgUp"),
            "PgDn" => tr!("PgDn"),
            same => same,
        };
        let key_tip = |key: &'static str| -> Option<&'static str> {
            match key {
                "escape" => Some(tr!("Escape")),
                "printscreen" => Some(tr!("Print Screen")),
                "insert" => Some(tr!("Insert")),
                "delete" => Some(tr!("Delete key")),
                "pageup" => Some(tr!("Page Up")),
                "pagedown" => Some(tr!("Page Down")),
                _ => None,
            }
        };
        let keycap = |id: SharedString, text: &'static str, active: bool| {
            div()
                .id(id)
                .flex_none()
                .h(px(24.))
                .min_w(px(26.))
                .px(px(7.))
                .flex()
                .items_center()
                .justify_center()
                .whitespace_nowrap()
                .rounded(px(4.))
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .cursor_pointer()
                .border_1()
                .when(active, |d| {
                    d.border_color(accent.opacity(0.75))
                        .bg(accent.opacity(0.14))
                        .text_color(active_fg)
                })
                .when(!active, |d| {
                    d.border_color(crate::theme::hairline_strong(th))
                        .bg(crate::theme::surface_elevated(th))
                        .text_color(fg)
                        .hover(|d| d.bg(crate::theme::surface_elevated_hover(th)))
                })
                .child(text)
        };

        let row = div()
            .w_full()
            .px(px(8.))
            .py(px(6.))
            .border_t_1()
            .border_color(crate::theme::hairline(th))
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(4.));
        let modifiers = [Mod::Control, Mod::Shift, Mod::Alt, Mod::Win];
        let row = row.children(modifiers.into_iter().map(|m| {
            let active = self.latched.has(m);
            let tip = if !active {
                tr!("Hold for the next key; click twice to send alone")
            } else if self.latched.len() == 1 {
                tr!("Active for the next key · Click again to send alone")
            } else {
                tr!("Active for the next key · Click again to release")
            };
            keycap(SharedString::from(format!("remote-mod-{m:?}")), mod_label(m), active)
                .tooltip(crate::ui::tooltip(tip))
                .on_click(cx.listener(move |v, _, window, cx| {
                    if v.latched.click(m)
                        && let Some(r) = v.active_remote()
                    {
                        for down in [true, false] {
                            Self::send_remote(&r, RemoteInput::Modifier { which: m, down });
                        }
                    }
                    window.focus(&v.focus);
                    cx.notify();
                }))
        }));
        let row = keyboard::SCREEN_KEYS.into_iter().fold(row, |row, group| {
            row.child(crate::ui::vsep()).children(group.iter().map(|&(key, text)| {
                keycap(SharedString::from(format!("remote-key-{key}")), key_label(text), false)
                    .when_some(key_tip(key), |d, tip| d.tooltip(crate::ui::tooltip(tip)))
                    .on_click(cx.listener(move |v, ev: &ClickEvent, window, cx| {
                        window.focus(&v.focus);
                        if let Some(r) = v.active_remote() {
                            if key == "escape" && r.typing_paste.load(std::sync::atomic::Ordering::Relaxed) {
                                Self::send_remote(&r, RemoteInput::CancelType);
                                return;
                            }
                            v.send_chord(&r, key, None, ev.modifiers().alt, window, cx);
                        }
                    }))
            }))
        });
        row.when(!self.latched.is_empty(), |d| {
            let combo = self.latched.iter().map(mod_label).collect::<Vec<_>>().join(" + ");
            d.child(
                div()
                    .ml_auto()
                    .pl(px(6.))
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(accent_fg)
                            .child(format!("{combo} + …")),
                    )
                    .child(
                        crate::ui::icon_btn("remote-clear-mods", "close", 20., false)
                            .tooltip(crate::ui::tooltip(tr!("Release active modifiers")))
                            .on_click(cx.listener(|v, _, window, cx| {
                                v.latched.clear();
                                window.focus(&v.focus);
                                cx.notify();
                            })),
                    ),
            )
        })
    }

    /// Let go of every key and modifier held on the remote desktop.
    fn release_remote_input(&mut self) {
        self.latched.clear();
        let Some(r) = self.session.remote.clone() else { return };
        for input in self.remote_held.release_all() {
            Self::send_remote(&r, input);
        }
    }

    fn on_key_up(&mut self, ev: &KeyUpEvent, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(r) = self.active_remote() {
            let code = keyboard::native_key().map(|n| n.code);
            if let Some(input) = self.remote_held.release(&ev.keystroke.key, code) {
                Self::send_remote(&r, input);
                cx.stop_propagation();
            }
            return;
        }
        if !self.focus.is_focused(window) || self.marked.is_some() || self.read_only || self.pending_paste.is_some() {
            return;
        }
        let encoded = {
            let t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            keys::encode(
                &mut self.key_encoder,
                &t,
                &ev.keystroke,
                KeyAction::Release,
                crate::settings::get().option_as_meta,
                self.session.terminal.backspace_ctrl_h,
            )
        };
        self.broadcast_key(&ev.keystroke, KeyAction::Release, cx);
        if let Some(bytes) = encoded {
            self.session.write(bytes);
            cx.stop_propagation();
        }
    }

    /// Shift and Ctrl follow the local keys; not while only watching. Alt
    /// only goes down with a key that takes it (`remote_key`), so ⌥-typed
    /// symbols like @ arrive as text, and comes up here, when ⌥ does.
    fn remote_modifiers(&mut self, ev: &ModifiersChangedEvent, r: &Remote) {
        let m = ev.modifiers;
        r.sync_caps_lock(ev.capslock.on);
        if r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        for input in self.remote_held.set_modifiers(m.shift, m.control) {
            Self::send_remote(r, input);
        }
        if !m.alt {
            self.release_remote_alt(r);
        }
        // macOS doesn't say which keys are released while ⌘ is down.
        if m.platform {
            for input in self.remote_held.release_keys() {
                Self::send_remote(r, input);
            }
        }
    }

    // ---- search --------------------------------------------------------------

    fn bind_search(input: &Entity<TextInput>, window: &mut Window, cx: &mut Context<Self>) -> Subscription {
        cx.subscribe_in(input, window, |v, input, ev: &InputEvent, window, cx| {
            match ev {
                InputEvent::Changed => {
                    let text = input.read(cx).text().to_string();
                    v.set_query(&text);
                }
                InputEvent::Submit | InputEvent::Up => v.search_step(true),
                InputEvent::Down => v.search_step(false),
                InputEvent::Cancel => v.close_search(window, cx),
            }
            cx.notify();
        })
    }

    pub fn open_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(s) = &self.search {
            s.input.update(cx, |i, cx| {
                i.select_all();
                cx.notify();
            });
            s.input.read(cx).focus(window);
            return;
        }
        // Start with the selected text, if any.
        let initial = self
            .session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .selection_to_string()
            .filter(|t| !t.contains('\n'))
            .unwrap_or_default();
        let input = cx.new(|cx| TextInput::new(tr!("Search"), cx).with_text(initial.clone()));
        let sub = Self::bind_search(&input, window, cx);
        input.update(cx, |i, _| i.select_all());
        input.read(cx).focus(window);
        self.search = Some(Search {
            input,
            engine: VtSearch::new(self.session.term.clone()),
            has_needle: false,
            visible: Vec::new(),
            current: Vec::new(),
            total: 0,
            index: None,
            not_found: false,
            searching: false,
            pending_jump: None,
            _sub: sub,
        });
        self.set_query(&initial);
        cx.notify();
    }

    pub fn find_query(&mut self, query: &str, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        self.open_search(window, cx);
        if let Some(s) = &self.search {
            s.input.update(cx, |i, cx| {
                i.set_text(query.to_owned());
                i.select_all();
                cx.notify();
            });
        }
        // Restart even if a pane already had this exact search open.
        self.set_query("");
        self.set_query(query);
        // Match numbers count the whole history: step once it is all searched.
        if let Some(s) = self.search.as_mut() {
            s.pending_jump = Some(index);
        }
        cx.notify();
    }

    fn close_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.search = None;
        self.invalidate_all_rows();
        window.focus(&self.focus);
        cx.notify();
    }

    fn set_query(&mut self, text: &str) {
        let Some(s) = self.search.as_mut() else { return };
        s.visible.clear();
        s.current.clear();
        s.not_found = false;
        s.total = 0;
        s.index = None;
        s.searching = false;
        s.pending_jump = None;
        s.has_needle = !text.is_empty();
        s.engine.set_needle(text);
        if s.has_needle {
            // A first look now, before the bar is laid out: a short history
            // is searched whole in it, and a long one is known to be still
            // going. Without it nothing has been searched yet, which the bar
            // would show as "No results" until the next frame.
            {
                let term = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
                s.searching = s.engine.refresh(&term, SEARCH_FRAME_BUDGET).searching;
            }
            self.search_step(true);
            if let Some(s) = self.search.as_mut() {
                s.pending_jump = Some(0);
            }
        }
        self.invalidate_all_rows();
    }

    /// After the find bar's refresh (outside the terminal lock): replace a
    /// search whose terminal was replaced, select the match that was waiting
    /// for the search to reach it, and come back while it is still catching up.
    fn after_search_refresh(&mut self, mut wake: Option<std::time::Duration>, cx: &mut Context<Self>) {
        let Some(s) = self.search.as_mut() else { return };
        if s.engine.is_stale() {
            s.engine = VtSearch::new(self.session.term.clone());
            let text = s.input.read(cx).text().to_string();
            self.set_query(&text);
            wake = Some(std::time::Duration::ZERO);
        } else if let Some(n) = s.pending_jump
            // The newest match can be shown as soon as there is one.
            && (!s.searching || (n == 0 && s.total > 0))
        {
            s.pending_jump = None;
            if s.index != Some(n) && s.total > 0 {
                s.engine.select_index(n);
                s.total = s.engine.total_matches();
                s.index = s.engine.selected_index();
                self.invalidate_all_rows();
                wake = Some(std::time::Duration::ZERO);
            }
        }
        if let Some(d) = wake {
            self.redraw_in(d, cx);
        }
    }

    /// Draw again after `d`: what changes while drawing shows on the next
    /// frame. One request at a time; the earliest wins.
    fn redraw_in(&mut self, d: std::time::Duration, cx: &mut Context<Self>) {
        let d = d.max(std::time::Duration::from_millis(4));
        let at = std::time::Instant::now() + d;
        if self.redraw_at.is_some_and(|t| t <= at) {
            return;
        }
        self.redraw_at = Some(at);
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(d).await;
            let _ = this.update(cx, |v, cx| {
                if v.redraw_at == Some(at) {
                    v.redraw_at = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Jump to the next match: `older == true` moves upward into history, `false` downward.
    fn search_step(&mut self, older: bool) {
        let Some(s) = self.search.as_mut() else { return };
        if !s.has_needle {
            return;
        }
        s.pending_jump = None;
        let ok = if older {
            s.engine.select_next()
        } else {
            s.engine.select_prev()
        };
        s.total = s.engine.total_matches();
        s.index = s.engine.selected_index();
        s.not_found = !ok || s.total == 0;
        self.invalidate_all_rows();
    }

    // ---- links ---------------------------------------------------------------

    fn link_at(&self, row: usize, col: usize) -> Option<Link> {
        link_in(&self.session.term.lock().unwrap_or_else(|e| e.into_inner()), row, col)
    }

    /// ⌥-click at an editable shell prompt: move the line editor's cursor to
    /// the clicked character with as many arrow keys as it takes. Only while
    /// shell integration (OSC 133) says a command is being edited, on the
    /// line being edited, with the pane writable and connected, and with the
    /// viewport at the bottom (the cursor's screen, not history).
    fn move_prompt_cursor(&mut self, col: usize, row: usize) {
        if self.prompt_phase != PromptPhase::Editing
            || self.read_only
            || self.pending_paste.is_some()
            || self.marked.is_some()
            // The other panes would not follow: their lines can differ.
            || self.broadcast.upgrade().is_some_and(|g| g.active())
            || matches!(
                self.pane_link(),
                PaneLink::Down | PaneLink::Connecting | PaneLink::Ended
            )
        {
            return;
        }
        let bytes = {
            let t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            let Some(delta) = t.prompt_click(col, row).filter(|d| *d != 0) else {
                return;
            };
            let st = crate::settings::get();
            keys::encode_taps(
                &mut self.key_encoder,
                &t,
                if delta < 0 { "left" } else { "right" },
                delta.unsigned_abs().min(4096),
                st.option_as_meta,
                self.session.terminal.backspace_ctrl_h,
            )
        };
        if !bytes.is_empty() {
            self.session.write(bytes);
        }
    }

    /// Open the context menu at `pos`, remembering the link under it now:
    /// output that arrives while the menu is open must not change it.
    fn open_menu(&mut self, pos: Point<Pixels>, row: usize, col: usize, cx: &mut Context<Self>) {
        self.menu_link = self
            .hover_link
            .clone()
            .filter(|l| l.contains(row, col))
            .or_else(|| self.link_at(row, col));
        self.menu = Some(pos);
        cx.notify();
    }

    /// Where a link goes, for the menu: its destination, a warning when its
    /// text names another address, and whether it was refused.
    fn link_menu_entries(link: &Link) -> Vec<Entry> {
        let mut entries = vec![Entry::label(display_uri(&link.uri, 52))];
        if let Some(warning) = link.warning() {
            entries.push(Entry::label(warning));
        }
        let allowed = link.allowed();
        if !allowed {
            entries.push(Entry::label(tr!("Blocked: only http, https and mailto links open")));
        }
        let (u1, u2) = (link.uri.clone(), link.uri.clone());
        entries.push(Entry::item(tr!("Open link"), move |_, cx| cx.open_url(&u1)).enabled(allowed));
        entries.push(
            Entry::item(tr!("Copy link"), move |_, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(u2.clone()))
            })
            .enabled(allowed),
        );
        entries
    }

    // ---- context menu --------------------------------------------------------

    fn render_menu(&self, pos: Point<Pixels>, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        use crate::workspace::{CloseActive, EqualizeSplits, SplitDown, SplitRight, ToggleSftp, ToggleSplitZoom};
        let weak = cx.entity().downgrade();
        let has_selection = self
            .session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .selection()
            .is_some();
        let w = weak.clone();
        let on_close = std::rc::Rc::new(move |_: &mut Window, cx: &mut App| {
            let _ = w.update(cx, |v, cx| {
                v.menu = None;
                v.menu_link = None;
                cx.notify();
            });
        });
        let act = |f: fn(&mut TerminalView, &mut Window, &mut Context<TerminalView>)| {
            let w = weak.clone();
            move |window: &mut Window, cx: &mut App| {
                let _ = w.update(cx, |v, cx| f(v, window, cx));
            }
        };
        let mut entries = Vec::new();
        if self.can_reconnect() {
            entries.push(Entry::item(tr!("Reconnect"), act(|v, w, cx| v.reconnect(w, cx))).shortcut("R"));
            entries.push(Entry::Separator);
        }
        if let Some(link) = &self.menu_link {
            entries.extend(Self::link_menu_entries(link));
            entries.push(Entry::Separator);
        }
        entries.extend([
            Entry::item(tr!("Copy"), act(|v, _, cx| v.copy(cx)))
                .shortcut("⌘C")
                .enabled(has_selection),
            Entry::item(tr!("Paste"), act(|v, _, cx| v.paste(cx)))
                .shortcut("⌘V")
                .enabled(!self.read_only),
            Entry::item(tr!("Select all"), act(|v, _, cx| v.select_all(cx))).shortcut("⌘A"),
            {
                let w = weak.clone();
                if let Some((row, col)) = self.cell_at(pos) {
                    Entry::item(tr!("Select command output"), move |_, cx| {
                        let _ = w.update(cx, |v, cx| v.select_output_or_last(row, col, cx));
                    })
                    .shortcut("⇧⌘O")
                } else {
                    Entry::item(tr!("Select command output"), act(|v, _, cx| v.select_last_output(cx))).shortcut("⇧⌘O")
                }
            },
            Entry::item(tr!("Find…"), act(|v, w, cx| v.open_search(w, cx))).shortcut("⌘F"),
            Entry::Separator,
            Entry::item(tr!("Split right"), |w, cx| w.dispatch_action(Box::new(SplitRight), cx)).shortcut("⌘D"),
            Entry::item(tr!("Split down"), |w, cx| w.dispatch_action(Box::new(SplitDown), cx)).shortcut("⇧⌘D"),
            Entry::item(tr!("Zoom pane"), |w, cx| {
                w.dispatch_action(Box::new(ToggleSplitZoom), cx)
            })
            .shortcut("⇧⌘↵"),
            Entry::item(tr!("Equalize panes"), |w, cx| {
                w.dispatch_action(Box::new(EqualizeSplits), cx)
            })
            .shortcut("⌥⌘="),
        ]);
        if let (Some(fw), Some(Launch::Ssh(target))) = (self.session.forwards.clone(), self.session.launch.clone()) {
            let slot = self.session.ssh_handle.clone();
            entries.push(Entry::item(tr!("Port forwarding…"), move |w, cx| {
                let (fw, slot, label) = (fw.clone(), slot.clone(), target.label());
                w.defer(cx, move |w, cx| crate::forwards_dialog::open(label, fw, slot, w, cx));
            }));
        }
        if self.is_ssh() {
            entries.push(
                Entry::item(tr!("Files (SFTP)"), |w, cx| w.dispatch_action(Box::new(ToggleSftp), cx)).shortcut("⇧⌘F"),
            );
        }
        if self.can_edit_profile() {
            entries.push(Entry::item(
                tr!("Edit connection…"),
                act(|v, _, cx| v.request_edit_profile(cx)),
            ));
        }
        entries.extend([
            Entry::Separator,
            Entry::item(
                if self.read_only {
                    tr!("Unlock input")
                } else {
                    tr!("Read-only mode")
                },
                act(|v, w, cx| v.toggle_input_lock(w, cx)),
            )
            .shortcut("⇧⌘L"),
            Entry::item(tr!("Clear buffer"), act(|v, _, cx| v.clear(cx)))
                .shortcut("⌘K")
                .enabled(!self.read_only),
            Entry::item(tr!("Close pane"), |w, cx| w.dispatch_action(Box::new(CloseActive), cx))
                .shortcut("⌘W")
                .danger(),
        ]);
        context_menu(window, pos, entries, on_close).into_any_element()
    }

    /// Edit actions act on the terminal only when it has the focus; in the
    /// search box they fall through to the text field.
    fn terminal_focused(&self, window: &Window, cx: &mut Context<Self>) -> bool {
        let yes = self.focus.is_focused(window);
        if !yes {
            cx.propagate();
        }
        yes
    }

    fn select_all(&mut self, cx: &mut Context<Self>) {
        self.session.term.lock().unwrap_or_else(|e| e.into_inner()).select_all();
        cx.notify();
    }

    fn clear(&mut self, cx: &mut Context<Self>) {
        if self.read_only || self.pending_paste.is_some() {
            return;
        }
        let password = self.session.is_password_prompt() || self.cached_password_input;
        let form_feed = clear_sends_form_feed(password, self.prompt_phase);
        {
            let mut t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            if form_feed {
                t.clear_history();
            } else {
                t.clear_above_cursor();
            }
        }
        if form_feed {
            self.input(b"\x0c".to_vec());
        }
        cx.notify();
    }

    pub fn session(&self) -> &Session {
        &self.session
    }

    pub(crate) fn can_broadcast(&self) -> bool {
        matches!(
            self.session.launch,
            Some(Launch::Local(_) | Launch::Ssh(_) | Launch::Serial { .. } | Launch::Telnet { .. })
        ) && !self.read_only
            && self.pending_paste.is_none()
            && self.marked.is_none()
            && matches!(self.pane_link(), PaneLink::Local | PaneLink::Connected)
            && !self.cached_password_input
            && !self.session.is_password_prompt()
            && !self.session.transferring()
    }

    fn broadcast_peers(&self, cx: &mut Context<Self>) -> Vec<Entity<Self>> {
        let Some(group) = self.broadcast.upgrade().filter(|g| g.active()) else {
            return Vec::new();
        };
        let mut peers = Vec::new();
        for (weak, epoch) in &group.members {
            if let Some(pane) = weak.upgrade() {
                let source = pane.entity_id() == cx.entity_id();
                let view = if source { self } else { pane.read(cx) };
                if view.can_broadcast() && view.session.link.epoch() == *epoch {
                    if !source {
                        peers.push(pane);
                    }
                    continue;
                }
            }
            group.stopped.set(true);
            cx.emit(TerminalEvent::ProgressChanged);
            return Vec::new();
        }
        peers
    }

    fn paste_peers(&self, cx: &mut Context<Self>) -> Vec<PastePeer> {
        self.broadcast_peers(cx)
            .into_iter()
            .map(|pane| {
                let view = pane.read(cx);
                PastePeer {
                    id: pane.entity_id(),
                    epoch: view.session.link.epoch(),
                    bracketed: view.bracketed_paste(),
                    destination: view.paste_destination(),
                }
            })
            .collect()
    }

    fn broadcast_key(&self, key: &Keystroke, action: KeyAction, cx: &mut Context<Self>) {
        let Some(group) = self.broadcast.upgrade().filter(|g| g.active()) else {
            return;
        };
        let id = (cx.entity_id(), key.key.clone());
        match action {
            KeyAction::Press => {
                group.pressed.borrow_mut().insert(id);
            }
            KeyAction::Repeat if !group.pressed.borrow().contains(&id) => return,
            KeyAction::Release if !group.pressed.borrow_mut().remove(&id) => return,
            _ => {}
        }
        for peer in self.broadcast_peers(cx) {
            peer.update(cx, |v, cx| {
                let encoded = {
                    let term = v.session.term.lock().unwrap_or_else(|e| e.into_inner());
                    keys::encode_or_text(
                        &mut v.key_encoder,
                        &term,
                        key,
                        action,
                        crate::settings::get().option_as_meta,
                        v.session.terminal.backspace_ctrl_h,
                    )
                };
                if let Some(bytes) = encoded {
                    if action == KeyAction::Release {
                        v.session.write(bytes);
                    } else {
                        v.input(bytes);
                    }
                    cx.notify();
                }
            });
        }
    }

    /// Send user input: jump to the bottom and drop any selection first.
    fn input(&mut self, bytes: impl Into<Vec<u8>>) {
        {
            let mut t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            t.scroll_viewport(ScrollViewport::Bottom);
            t.set_selection(None);
        }
        self.session.write(bytes);
    }

    fn on_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        // Keys typed in the search box bubble up here: not for the shell.
        if !self.focus.is_focused(window) {
            if ev.keystroke.modifiers.platform && ev.keystroke.key == "f" {
                self.open_search(window, cx);
                cx.stop_propagation();
            }
            return;
        }
        if let Some(r) = self.active_remote() {
            self.remote_key(ev, &r, window, cx);
            return;
        }
        let k = &ev.keystroke;
        if self.pending_paste.is_some() {
            match k.key.as_str() {
                "enter" if !k.modifiers.platform => self.confirm_pending_paste(cx),
                "escape" => self.cancel_pending_paste(cx),
                _ => {}
            }
            cx.stop_propagation();
            return;
        }
        if self.exit_hold && !k.modifiers.platform {
            if matches!(k.key.as_str(), "enter" | "escape") {
                self.exit_hold = false;
                cx.emit(TerminalEvent::Exited);
            }
            cx.stop_propagation();
            return;
        }
        if k.modifiers.platform {
            if k.modifiers.alt || k.modifiers.control {
                return;
            }
            match k.key.as_str() {
                "v" if !k.modifiers.shift => self.paste(cx),
                "c" if !k.modifiers.shift => self.copy(cx),
                "a" if !k.modifiers.shift => self.select_all(cx),
                "k" if !k.modifiers.shift => self.clear(cx),
                "f" if !k.modifiers.shift => self.open_search(window, cx),
                _ => return,
            }
            cx.stop_propagation();
            return;
        }
        if self.read_only {
            cx.stop_propagation();
            return;
        }
        if self.marked.is_some() {
            // Let the platform IME handle navigation/commit/cancel during composition.
            return;
        }
        // A dropped link: the same as the band's buttons, whatever keyboard
        // protocol the program that dropped left on.
        if self.down_info().is_some() {
            match reconnect_key(k) {
                Some(true) if self.can_reconnect() => {
                    self.reconnect(window, cx);
                    cx.stop_propagation();
                    return;
                }
                Some(false) => {
                    self.dismiss_drop(window, cx);
                    cx.stop_propagation();
                    return;
                }
                _ => {}
            }
        }
        let action = if ev.is_held {
            KeyAction::Repeat
        } else {
            KeyAction::Press
        };
        let encoded = {
            let t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            keys::encode(
                &mut self.key_encoder,
                &t,
                k,
                action,
                crate::settings::get().option_as_meta,
                self.session.terminal.backspace_ctrl_h,
            )
        };
        if let Some(bytes) = encoded {
            self.hide_mouse_while_typing(cx);
            self.broadcast_key(k, action, cx);
            self.input(bytes);
            cx.stop_propagation();
        }
    }

    fn paste(&mut self, cx: &mut Context<Self>) {
        if self.pending_paste.is_some() || self.paste_blocked(cx) {
            return;
        }
        let Some(text) = cx.read_from_clipboard().and_then(|c| c.text()) else {
            return;
        };
        if text.is_empty() {
            return;
        }
        let bracketed = self.bracketed_paste();
        let peers = self.paste_peers(cx);
        if !peers.is_empty() || crate::vt::paste_needs_confirm(&text, bracketed) || has_hidden_chars(&text) {
            self.pending_paste = Some(PendingPaste {
                peers,
                epoch: self.session.link.epoch(),
                ..PendingPaste::new(text, bracketed, self.paste_destination())
            });
            cx.notify();
            return;
        }
        self.commit_paste(&text, bracketed);
    }

    /// Read-only, or a link that is down (its keys answer the reconnect
    /// prompt): say so instead of pasting.
    fn paste_blocked(&mut self, cx: &mut Context<Self>) -> bool {
        let notice = if self.read_only {
            ClipboardNotice::PasteReadOnly
        } else if self.pane_link() == PaneLink::Down {
            ClipboardNotice::PasteOffline
        } else {
            return false;
        };
        self.show_clipboard_notice(notice, cx);
        true
    }

    /// Who would receive a paste: the pane's name and where it goes.
    fn paste_destination(&self) -> (SharedString, String) {
        (self.origin.clone(), paste_address(self.session.launch.as_ref()))
    }

    /// The program asked for bracketed paste (DEC 2004).
    fn bracketed_paste(&self) -> bool {
        self.session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mode(sys::GHOSTTY_MODE_BRACKETED_PASTE)
    }

    fn commit_paste(&mut self, text: &str, bracketed: bool) {
        let bytes = crate::vt::encode_paste(text, bracketed);
        if !bytes.is_empty() {
            self.input(bytes);
        }
    }

    fn confirm_pending_paste(&mut self, cx: &mut Context<Self>) {
        if let Some(p) = self.pending_paste.take() {
            if self.paste_blocked(cx) || self.session.link.epoch() != p.epoch || self.exited || self.exit_hold {
                cx.notify();
                return;
            }
            // Reject the whole operation if a recipient, connection,
            // destination or bracketed-paste mode changed during preview:
            // a changed group asks again, listing who would receive it now.
            let peers = self.paste_peers(cx);
            if peers != p.peers {
                self.pending_paste = Some(PendingPaste {
                    peers,
                    epoch: p.epoch,
                    destinations_changed: true,
                    ..PendingPaste::new(p.text, self.bracketed_paste(), self.paste_destination())
                });
                cx.notify();
                return;
            }
            if self.bracketed_paste() != p.bracketed
                || self.paste_destination() != (p.dest_name.clone(), p.dest_address.clone())
            {
                self.pending_paste = Some(PendingPaste {
                    peers: p.peers,
                    epoch: p.epoch,
                    ..PendingPaste::new(p.text, self.bracketed_paste(), self.paste_destination())
                });
            } else {
                let peers = self.broadcast_peers(cx);
                if peers.len() == p.peers.len() {
                    for (peer, snapshot) in peers.into_iter().zip(&p.peers) {
                        peer.update(cx, |v, cx| {
                            v.commit_paste(&p.text, snapshot.bracketed);
                            cx.notify();
                        });
                    }
                    self.commit_paste(&p.text, p.bracketed);
                }
            }
            cx.notify();
        }
    }

    fn cancel_pending_paste(&mut self, cx: &mut Context<Self>) {
        if self.pending_paste.take().is_some() {
            cx.notify();
        }
    }

    fn render_paste_confirm(&self, p: &PendingPaste, th: &Theme, cx: &mut Context<Self>) -> AnyElement {
        let (title, subtitle): (String, String) = if p.has_escape {
            (
                tr!("Paste potentially unsafe text?").into(),
                tr!("This text contains an escape sequence that can end bracketed paste early.").into(),
            )
        } else if p.has_hidden {
            (
                tr!("Paste potentially unsafe text?").into(),
                tr!("This text contains characters that are invisible or change the order it is read in. Here they are shown as codes.").into(),
            )
        } else if p.is_plain_line() {
            (
                tr!("Paste this text?").into(),
                tr!("Check it before it is sent to the terminal.").into(),
            )
        } else if p.line_count <= 1 {
            (
                tr!("Paste command with line break?").into(),
                tr!("This text ends with a line break and will run immediately.").into(),
            )
        } else {
            (
                tr!("Paste {} lines?", p.line_count),
                if p.bracketed && p.peers.iter().all(|peer| peer.bracketed) {
                    tr!("Check it before it is sent to the terminal.").into()
                } else {
                    tr!("The commands could run immediately.").into()
                },
            )
        };
        let title = if p.peers.is_empty() {
            title
        } else {
            tr!("Paste to {} panes?", p.peers.len() + 1)
        };
        let subtitle = if p.peers.is_empty() {
            subtitle
        } else {
            let others = p
                .peers
                .iter()
                .map(|peer| format!("{} {}", peer.destination.0, peer.destination.1))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{} · {}", tr!("Also sending to {}", others), subtitle)
        };
        let subtitle = if p.destinations_changed {
            format!("{} {}", tr!("The destinations changed: check them again."), subtitle)
        } else {
            subtitle
        };
        let preview = format_paste_preview(&p.text);
        let kind = self
            .session
            .launch
            .as_ref()
            .map_or(crate::profiles::KindTag::Local, Launch::tag);
        let destination = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .min_w_0()
            .text_size(px(12.))
            .child(crate::ui::icon(kind.icon(), 12., to_hsla(th.muted)))
            .child(
                div()
                    .flex_shrink_0()
                    .max_w(relative(0.6))
                    .one_line(tr!("Destination: {dest_label}", dest_label = p.dest_name))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(to_hsla(th.foreground)),
            )
            .child(
                div()
                    .flex_1()
                    .one_line(p.dest_address.clone())
                    .font_family(crate::theme::mono_font())
                    .text_size(px(11.))
                    .text_color(to_hsla(th.muted)),
            );
        div()
            .id("paste-confirm-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(hsla(0., 0., 0., 0.42))
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|v, _, _, cx| {
                    v.cancel_pending_paste(cx);
                    cx.stop_propagation();
                }),
            )
            .child(
                div()
                    .id("paste-confirm-card")
                    .w(px(420.))
                    .max_w(relative(0.92))
                    .p(px(16.))
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .rounded(px(12.))
                    .bg(crate::theme::surface_elevated(th))
                    .border_1()
                    .border_color(crate::theme::hairline_strong(th))
                    .shadow_lg()
                    .font_family(".SystemUIFont")
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(to_hsla(th.foreground))
                            .child(title),
                    )
                    .child(destination)
                    .child(div().text_size(px(12.)).text_color(to_hsla(th.muted)).child(subtitle))
                    .child(
                        div()
                            .w_full()
                            .max_h(px(130.))
                            .overflow_hidden()
                            .p(px(12.))
                            .rounded(px(8.))
                            .bg(to_hsla(th.background))
                            .border_1()
                            .border_color(crate::theme::hairline(th))
                            .font_family(crate::theme::mono_font())
                            .text_size(px(12.))
                            .line_height(px(16.))
                            .text_color(to_hsla(th.foreground))
                            .child(preview),
                    )
                    .child(
                        div()
                            .pt(px(4.))
                            .flex()
                            .items_center()
                            .justify_end()
                            .gap(px(8.))
                            .child(
                                crate::ui::btn_with(
                                    th,
                                    "paste-cancel",
                                    tr!("Cancel"),
                                    crate::ui::ButtonKind::Secondary,
                                )
                                .on_click(cx.listener(|v, _, _, cx| v.cancel_pending_paste(cx))),
                            )
                            .child(
                                crate::ui::btn_with(
                                    th,
                                    "paste-confirm",
                                    if p.line_count > 1 {
                                        tr!("Paste {} lines", p.line_count)
                                    } else {
                                        tr!("Paste").into()
                                    },
                                    if p.has_escape || p.has_hidden {
                                        crate::ui::ButtonKind::Danger
                                    } else {
                                        crate::ui::ButtonKind::Primary
                                    },
                                )
                                .on_click(cx.listener(|v, _, _, cx| v.confirm_pending_paste(cx))),
                            ),
                    ),
            )
            .into_any_element()
    }

    /// The band at the foot of a pane whose remote link dropped or could not
    /// connect: why (naming a VPN gateway that is down, or a gateway that no
    /// longer exists) and buttons for what the backend waits for. They send
    /// the keys the reconnect prompt reads, and work in read-only mode too.
    fn render_incident_band(&self, th: &Theme, cx: &mut Context<Self>) -> Option<AnyElement> {
        use crate::gateway::{Gateway, GatewayKind};
        use crate::ui::ButtonKind;
        let info = self.down_info()?;
        let gateway = self.session.launch.as_ref().and_then(Launch::gateway);
        let hops = gateway.map(Gateway::hops).unwrap_or_default();
        let hop_name = |g: &Gateway| {
            if g.name.trim().is_empty() {
                g.id.clone()
            } else {
                g.name.clone()
            }
        };
        let vpn_down = hops
            .iter()
            .find(|g| g.kind.in_vm() && matches!(crate::vmd::state(&g.id), crate::vmd::TunnelState::Down(_)));
        let missing = hops.iter().find(|g| matches!(g.kind, GatewayKind::Missing));
        let (icon_name, title): (&'static str, String) = if let Some(g) = vpn_down {
            ("shield", tr!("VPN “{}” is down", hop_name(g)))
        } else if let Some(g) = missing {
            ("gateway", tr!("The gateway “{}” no longer exists", hop_name(g)))
        } else {
            match info.wait {
                DownWait::AutoRetry => ("refresh", tr!("Connection lost").into()),
                DownWait::Device => ("cpu", tr!("Device disconnected").into()),
                DownWait::Choice if info.was_up => ("alert", tr!("Connection lost").into()),
                DownWait::Choice => ("alert", tr!("Couldn't connect").into()),
            }
        };
        // The whole route, unless the title already names its only hop.
        let route = gateway
            .filter(|_| hops.len() > 1 || (vpn_down.is_none() && missing.is_none()))
            .map(|g| format!(" · {}", tr!("via {}", g.route_label())));
        let first_line = info.reason.lines().next().unwrap_or_default().to_string();
        let body: String = match (info.wait, &self.session.launch) {
            (DownWait::AutoRetry, _) => crate::session::auto_reconnect_hint(info.retry_in),
            (DownWait::Device, Some(Launch::Serial { device, .. })) => tr!(
                "Waiting for {device} to come back… · Esc to stop waiting.",
                device = device
            ),
            (DownWait::Choice, _) if vpn_down.is_some() => {
                tr!("The session is paused: it never connects without its VPN.").into()
            }
            _ => first_line,
        };
        let tone = to_hsla(if info.wait == DownWait::Choice {
            th.ansi[1]
        } else {
            th.ansi[3]
        });
        let actions = match info.wait {
            DownWait::Choice => div()
                .child(
                    crate::ui::btn_with(th, "incident-close", tr!("Close"), ButtonKind::Ghost)
                        .tooltip(crate::ui::tooltip("Esc"))
                        .on_click(cx.listener(|v, _, window, cx| {
                            v.dismiss_drop(window, cx);
                            cx.stop_propagation();
                        })),
                )
                .child(
                    crate::ui::btn_with(th, "incident-reconnect", tr!("Reconnect"), ButtonKind::Primary)
                        .tooltip(crate::ui::tooltip(crate::i18n::tr(crate::session::RECONNECT_HINT)))
                        .on_click(cx.listener(|v, _, window, cx| {
                            v.reconnect(window, cx);
                            cx.stop_propagation();
                        })),
                ),
            DownWait::AutoRetry | DownWait::Device => div().child(
                crate::ui::btn_with(
                    th,
                    "incident-stop",
                    if info.wait == DownWait::AutoRetry {
                        tr!("Cancel")
                    } else {
                        tr!("Stop waiting")
                    },
                    ButtonKind::Secondary,
                )
                .tooltip(crate::ui::tooltip("Esc"))
                .on_click(cx.listener(|v, _, window, cx| {
                    v.dismiss_drop(window, cx);
                    cx.stop_propagation();
                })),
            ),
        };
        Some(
            div()
                .id("incident-band")
                .flex_none()
                .w_full()
                .min_h(px(48.))
                .px(px(PADDING_X))
                .py(px(8.))
                .flex()
                .items_center()
                .gap(px(12.))
                .bg(crate::theme::surface_elevated(th).blend(tone.opacity(0.12)))
                .border_t_1()
                .border_color(tone.opacity(0.45))
                .font_family(".SystemUIFont")
                .cursor(CursorStyle::Arrow)
                // Not the terminal's: no selection or menu from here. (No
                // `occlude`: a drag that ends here must still reach the pane.)
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                .on_mouse_down(MouseButton::Middle, |_, _, cx| cx.stop_propagation())
                .child(crate::ui::icon(icon_name, 16., tone))
                .child(
                    div()
                        .id("incident-text")
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .when(!info.reason.is_empty(), |d| {
                            d.tooltip(crate::ui::tooltip(info.reason.clone()))
                        })
                        .child(
                            div()
                                .flex()
                                .min_w_0()
                                .text_size(px(13.))
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .max_w(relative(0.75))
                                        .one_line(title)
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(to_hsla(th.foreground)),
                                )
                                .children(route.map(|r| div().flex_1().one_line(r).text_color(to_hsla(th.muted)))),
                        )
                        .child(div().one_line(body).text_size(px(12.)).text_color(to_hsla(th.muted))),
                )
                .child(actions.flex_none().flex().items_center().gap(px(8.)))
                .into_any_element(),
        )
    }

    fn copy(&mut self, cx: &mut Context<Self>) {
        if let Some((text, html)) = self.selection_for_copy(false) {
            self.write_copy(text, html, cx);
        }
    }

    /// Copy the active selection to the clipboard and clear it; returns `true`
    /// when non-empty text was copied.
    fn copy_and_clear_selection(&mut self, cx: &mut Context<Self>) -> bool {
        if let Some((text, html)) = self.selection_for_copy(true) {
            self.write_copy(text, html, cx);
            cx.notify();
            true
        } else {
            false
        }
    }

    /// The selection as plain text and as the formatter's HTML, from one lock.
    fn selection_for_copy(&self, clear: bool) -> Option<(String, Option<String>)> {
        let mut t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
        let sel = t.selection()?;
        let text = t.format_selection(&sel).filter(|s| !s.is_empty())?;
        let html = t.format_selection_html(&sel);
        if clear {
            t.set_selection(None);
        }
        Some((text, html))
    }

    /// Put `text` on the clipboard and, with it, the same selection as HTML in
    /// the pane's colors and font, so apps that take rich text keep them.
    fn write_copy(&self, text: String, raw_html: Option<String>, cx: &mut Context<Self>) {
        let rich = raw_html.map(|raw| {
            let st = crate::settings::get();
            let (family, size) = self.effective_font(&st);
            let colors = self.render_state.colors();
            let style = crate::vt::html::FragmentStyle {
                foreground: colors.foreground,
                background: colors.background,
                font_family: &family,
                font_size_px: size,
            };
            crate::vt::html::fragment(&raw, &style, &is_safe_url)
        });
        if !rich
            .as_deref()
            .is_some_and(|html| pasteboard::write_text_and_html(&text, html))
        {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }

    // ---- mouse -------------------------------------------------------------

    /// Pixel position -> (viewport row, col).
    fn cell_at(&self, pos: Point<Pixels>) -> Option<(usize, usize)> {
        let m = self.metrics?;
        let size = self.session.size();
        if size.cols == 0 || size.rows == 0 {
            return None;
        }
        let x = f32::from(pos.x - self.grid_origin.x).max(0.0);
        let y = f32::from(pos.y - self.grid_origin.y).max(0.0);
        let cw = f32::from(m.cell_w).max(1.0);
        let lh = f32::from(m.line_h).max(1.0);
        let col = ((x / cw) as usize).min(size.cols as usize - 1);
        let row = ((y / lh) as usize).min(size.rows as usize - 1);
        Some((row, col))
    }

    fn wants_mouse(&self, mods: &Modifiers) -> bool {
        // Read-only mode and Shift force local selection even when the app grabs the mouse.
        !self.read_only
            && !mods.shift
            && self
                .session
                .term
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .mouse_tracking()
    }

    fn ghostty_button(b: MouseButton) -> Option<sys::GhosttyMouseButton> {
        match b {
            MouseButton::Left => Some(sys::GHOSTTY_MOUSE_BUTTON_LEFT),
            MouseButton::Middle => Some(sys::GHOSTTY_MOUSE_BUTTON_MIDDLE),
            MouseButton::Right => Some(sys::GHOSTTY_MOUSE_BUTTON_RIGHT),
            _ => None,
        }
    }

    fn report_mouse_event(
        &mut self,
        action: sys::GhosttyMouseAction,
        button: Option<sys::GhosttyMouseButton>,
        pos: Point<Pixels>,
        mods: &Modifiers,
    ) {
        let Some(m) = self.metrics else { return };
        let screen_w = (f32::from(self.grid_size_px.width) * m.scale).round().max(1.0) as u32;
        let screen_h = (f32::from(self.grid_size_px.height) * m.scale).round().max(1.0) as u32;
        let exact_w = f32::from(m.cell_w).max(1.0);
        let exact_h = f32::from(m.line_h).max(1.0);
        let cell_w = (exact_w * m.scale).round().max(1.0) as u32;
        let cell_h = (exact_h * m.scale).round().max(1.0) as u32;
        let raw_x = f32::from(pos.x - self.grid_origin.x).max(0.0);
        let raw_y = f32::from(pos.y - self.grid_origin.y).max(0.0);
        let grid = self.session.size();
        let any_pressed = !self.reporting_buttons.is_empty();
        let encoded = {
            let t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            let sgr_pixels = t.mode(sys::ghostty_mode_new(1016, false));
            let (screen_w, screen_h, rel_x, rel_y) = if sgr_pixels {
                (screen_w, screen_h, raw_x * m.scale, raw_y * m.scale)
            } else {
                // Compensate for rounding `cell_w`/`cell_h` to u32 so cell coordinates match hit-testing.
                let (w, x) = cell_axis(raw_x, self.grid_size_px.width.into(), exact_w, cell_w, grid.cols);
                let (h, y) = cell_axis(raw_y, self.grid_size_px.height.into(), exact_h, cell_h, grid.rows);
                (w, h, x, y)
            };
            self.mouse_encoder.encode(
                &t,
                screen_w,
                screen_h,
                cell_w,
                cell_h,
                any_pressed,
                action,
                button,
                keys::gpui_mods(mods),
                rel_x,
                rel_y,
            )
        };
        if let Some(seq) = encoded {
            self.session.write(seq);
        }
    }

    fn on_mouse_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.mouse_hidden {
            self.mouse_hidden = false;
            cx.notify();
        }
        window.focus(&self.focus);
        if let Some(r) = self.active_remote() {
            self.remote_hovered = true;
            if ev.button == MouseButton::Right && self.ocr_mode {
                self.ocr_mode = false;
                self.ocr_drag = None;
                self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
                cx.notify();
                return;
            }
            // In copy mode a drag may also start on the black bands: it counts
            // from the edge of the picture.
            if ev.button == MouseButton::Left
                && (self.ocr_mode || ev.modifiers.alt)
                && let Some(picture) = self.picture
                && (self.ocr_mode || picture.visible().contains(&ev.position))
            {
                self.ocr_drag = Some(TextDrag::new(ev.position, &picture));
                self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
                cx.notify();
                return;
            }
            self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
            if r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            Self::offer_clipboard(&r, cx);
            self.remote_held.buttons |= Self::button_bit(ev.button);
            self.remote_mouse(&r, ev.position);
            return;
        }
        let Some((row, col)) = self.cell_at(ev.position) else {
            return;
        };
        if ev.button == MouseButton::Left
            && ev.modifiers.platform
            && let Some(link) = self.link_at(row, col)
            && link.allowed()
        {
            cx.open_url(&link.uri);
            return;
        }
        if ev.button == MouseButton::Right {
            // Shift+right-click or Cmd+right-click always opens the context menu,
            // even in Copy/Paste mode or when an app captures mouse events.
            if ev.modifiers.shift || ev.modifiers.platform {
                self.open_menu(ev.position, row, col, cx);
                return;
            }
            if !self.wants_mouse(&ev.modifiers) {
                match crate::settings::get().right_click {
                    RightClick::CopyPaste => {
                        if self.copy_and_clear_selection(cx) {
                            self.show_clipboard_notice(ClipboardNotice::Copied, cx);
                        } else {
                            self.paste(cx);
                        }
                    }
                    RightClick::Menu => self.open_menu(ev.position, row, col, cx),
                }
                return;
            }
        }
        if self.wants_mouse(&ev.modifiers) {
            if let Some(btn) = Self::ghostty_button(ev.button) {
                self.reporting_buttons.press(ev.button);
                self.mouse_encoder.reset();
                self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_PRESS, Some(btn), ev.position, &ev.modifiers);
            }
            return;
        }
        if ev.button != MouseButton::Left {
            return;
        }
        let kind = match ev.click_count {
            2 => SelectionKind::Word,
            n if n >= 3 => SelectionKind::Line,
            _ if ev.modifiers.alt => SelectionKind::Block,
            _ => SelectionKind::Simple,
        };
        let mut t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
        self.sel_kind = kind;
        self.sel_dragged = false;
        self.sel_click = Some((col, row));
        // Tracked, so the anchor stays on its cell while output keeps coming.
        self.sel_anchor = t.track_viewport(col as u16, row as u16);
        let span = match kind {
            SelectionKind::Word => t.select_word(col as u16, row as u16),
            SelectionKind::Line => t.select_line(col as u16, row as u16),
            SelectionKind::Simple | SelectionKind::Block => {
                t.set_selection(None);
                None
            }
        };
        self.sel_init_span = span.and_then(|sel| {
            let (sx, sy) = t.grid_ref_to_screen(&sel.0.start)?;
            let (ex, ey) = t.grid_ref_to_screen(&sel.0.end)?;
            Some((t.track_screen(sx, sy)?, t.track_screen(ex, ey)?))
        });
        drop(t);
        self.selecting = true;
        cx.notify();
    }

    fn on_mouse_move(&mut self, ev: &MouseMoveEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.mouse_hidden {
            self.mouse_hidden = false;
            cx.notify();
        }
        if let Some(r) = self.active_remote() {
            self.remote_hovered = true;
            if let (Some(drag), Some(picture)) = (&mut self.ocr_drag, &self.picture) {
                drag.move_to(ev.position, picture);
                self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
                cx.notify();
                return;
            }
            self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
            if self.ocr_mode {
                return;
            }
            if !r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
                self.remote_mouse(&r, ev.position);
            }
            if r.actual_size.load(std::sync::atomic::Ordering::Relaxed)
                || r.cursor.lock().unwrap_or_else(|e| e.into_inner()).is_some()
            {
                cx.notify();
            }
            return;
        }
        let Some((row, col)) = self.cell_at(ev.position) else {
            return;
        };
        let link = if ev.modifiers.platform && ev.pressed_button.is_none() {
            self.hover_cell = (row, col);
            self.link_at(row, col)
        } else {
            None
        };
        if link != self.hover_link {
            self.hover_link = link;
            cx.notify();
        }
        if ev.pressed_button.is_none() {
            // Released where nobody said so: the program still gets it.
            for button in self.reporting_buttons.take() {
                let btn = Self::ghostty_button(button);
                self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_RELEASE, btn, ev.position, &ev.modifiers);
            }
        }
        if let Some(button) = self.reporting_buttons.first() {
            let btn = Self::ghostty_button(button);
            self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_MOTION, btn, ev.position, &ev.modifiers);
            return;
        }
        if ev.pressed_button.is_none() && self.wants_mouse(&ev.modifiers) {
            self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_MOTION, None, ev.position, &ev.modifiers);
        }
    }

    /// The mouse moved anywhere, in the pane or out of it (even out of the
    /// window), while selecting: extend the selection, and scroll when it is
    /// above or below. gpui repeats the last move about every 16 ms while the
    /// button is down, so holding the pointer still past the edge goes on
    /// scrolling, and nothing is left running when the selection ends.
    fn on_selection_drag(&mut self, ev: &MouseMoveEvent, cx: &mut Context<Self>) {
        if !self.selecting {
            return;
        }
        if ev.pressed_button.is_none() || self.active_remote().is_some() {
            // Released where nobody said so.
            self.stop_selecting();
            return;
        }
        if ev.pressed_button != Some(MouseButton::Left) {
            return;
        }
        let Some(m) = self.metrics else { return };
        let y = f32::from(ev.position.y - self.grid_origin.y);
        let lines = drag_scroll_lines(y, self.grid_size_px.height.into(), m.line_h.into());
        if lines != 0 && self.drag_scrolled.is_none_or(|t| t.elapsed() >= DRAG_SCROLL_EVERY) {
            self.drag_scrolled = Some(std::time::Instant::now());
            self.session
                .term
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .scroll_viewport(ScrollViewport::Delta(lines));
        }
        if let Some((row, col)) = self.cell_at(ev.position) {
            self.extend_selection(row, col);
        }
        cx.notify();
    }

    /// Select from where the press was to that cell of the viewport.
    fn extend_selection(&mut self, row: usize, col: usize) {
        let mut t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
        let Some(end_ref) = t.viewport_grid_ref(col as u16, row as u16) else {
            return;
        };
        let end_screen = t.grid_ref_to_screen(&end_ref);
        // Still on the word or line that was clicked: it stays whole.
        let span = self.sel_init_span.as_ref().and_then(|(s0, e0)| {
            let (s, e) = (t.tracked_to_screen(s0)?, t.tracked_to_screen(e0)?);
            let cur = end_screen.map(|c| (c.1, c.0))?;
            ((s.1, s.0) <= cur && cur <= (e.1, e.0)).then(|| t.resolve(s0).zip(t.resolve(e0)))?
        });
        if let Some((start, end)) = span {
            if self.sel_dragged {
                t.set_selection(Some(&Selection(sys::GhosttySelection {
                    start,
                    end,
                    rectangle: false,
                })));
            }
            return;
        }
        let anchor_ref = match (&self.sel_init_span, end_screen) {
            (Some((s0, e0)), Some(cur)) if matches!(self.sel_kind, SelectionKind::Word | SelectionKind::Line) => {
                match t.tracked_to_screen(s0) {
                    Some(s) if (cur.1, cur.0) < (s.1, s.0) => t.resolve(e0),
                    _ => t.resolve(s0),
                }
            }
            _ => self.sel_anchor.as_ref().and_then(|a| t.resolve(a)),
        };
        if let Some(anchor) = anchor_ref {
            if anchor != end_ref {
                self.sel_dragged = true;
            }
            if self.sel_dragged {
                t.set_selection(Some(&Selection(sys::GhosttySelection {
                    start: anchor,
                    end: end_ref,
                    rectangle: self.sel_kind == SelectionKind::Block,
                })));
            }
        }
    }

    /// The mouse no longer extends the selection, which stays as it is.
    fn stop_selecting(&mut self) {
        self.selecting = false;
        self.drag_scrolled = None;
        self.sel_anchor = None;
        self.sel_init_span = None;
    }

    fn on_mouse_up(&mut self, ev: &MouseUpEvent, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(r) = self.active_remote() {
            if ev.button == MouseButton::Left
                && let Some(mut drag) = self.ocr_drag.take()
            {
                if let Some(picture) = &self.picture {
                    drag.move_to(ev.position, picture);
                }
                if drag.dragged() {
                    self.ocr_mode = false;
                    self.copy_remote_text(&r, drag.crop(), cx);
                } else if !self.ocr_mode && !r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
                    // ⌥ without dragging: that click is for the desktop.
                    Self::offer_clipboard(&r, cx);
                    if let Some((x, y)) = self.remote_point_opt(&r, ev.position, true) {
                        self.remote_held.pointer = Some((x, y));
                        // An Alt already down there (⌥ held since a key) stays down.
                        let alt_held = self.remote_held.holds(Mod::Alt);
                        for input in crate::remote::alt_click(x, y, self.remote_held.buttons) {
                            if !(alt_held && matches!(input, RemoteInput::Modifier { .. })) {
                                Self::send_remote(&r, input);
                            }
                        }
                    }
                }
                self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
                cx.notify();
                return;
            }
            let bit = Self::button_bit(ev.button);
            // Not pressed on the desktop (a click on the band above it): no
            // release to send, or the pointer would jump to the picture's
            // edge. A drag from the desktop released over the band still is.
            if self.remote_held.buttons & bit == 0 {
                return;
            }
            self.remote_held.buttons &= !bit;
            if r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            if let Some((x, y)) = self.remote_point_opt(&r, ev.position, true) {
                self.remote_held.pointer = Some((x, y));
                Self::send_remote(
                    &r,
                    RemoteInput::Mouse {
                        x,
                        y,
                        buttons: self.remote_held.buttons,
                    },
                );
            }
            return;
        }
        if self.reporting_buttons.release(ev.button) {
            if let Some(btn) = Self::ghostty_button(ev.button) {
                self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_RELEASE, Some(btn), ev.position, &ev.modifiers);
            }
            return;
        }
        if self.selecting {
            self.stop_selecting();
            let click = self.sel_click.take();
            if ev.button == MouseButton::Left
                && self.sel_kind == SelectionKind::Block
                && !self.sel_dragged
                && ev.modifiers.alt
                && let Some((col, row)) = click
            {
                self.move_prompt_cursor(col, row);
            }
            let has_sel = self
                .session
                .term
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .selection()
                .is_some();
            if has_sel && crate::settings::get().copy_on_select {
                self.copy(cx);
            }
            cx.notify();
        }
    }

    fn on_scroll(&mut self, ev: &ScrollWheelEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.mouse_hidden {
            self.mouse_hidden = false;
            cx.notify();
        }
        let m = self
            .metrics
            .unwrap_or_else(|| metrics(window, &self.session.terminal, self.font_size_delta));
        let delta = ev.delta.pixel_delta(m.line_h);
        let dy: f32 = delta.y.into();
        let dx: f32 = delta.x.into();
        let lines = whole_steps(&mut self.scroll_accum, dy / f32::from(m.line_h));
        let cols_dx = whole_steps(&mut self.scroll_accum_x, dx / f32::from(m.cell_w).max(1.0));
        if lines == 0 && cols_dx == 0 {
            return;
        }
        if let Some(r) = self.active_remote() {
            if let Some((x, y)) = self.remote_point(&r, ev.position) {
                Self::send_remote(
                    &r,
                    RemoteInput::Wheel {
                        x,
                        y,
                        dy: lines,
                        dx: cols_dx,
                    },
                );
            }
            return;
        }
        if lines == 0 {
            return;
        }
        if self.wants_mouse(&ev.modifiers) {
            let btn = if lines > 0 {
                sys::GHOSTTY_MOUSE_BUTTON_FOUR
            } else {
                sys::GHOSTTY_MOUSE_BUTTON_FIVE
            };
            for _ in 0..lines.unsigned_abs() {
                self.mouse_encoder.reset();
                self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_PRESS, Some(btn), ev.position, &ev.modifiers);
            }
        } else {
            let alt_scroll = {
                let t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
                if t.is_alt_screen() && t.mode(sys::GHOSTTY_MODE_MOUSE_ALTERNATE_SCROLL) {
                    Some(t.mode(sys::GHOSTTY_MODE_CURSOR_KEYS))
                } else {
                    None
                }
            };
            if let Some(app_cursor) = alt_scroll {
                if !self.read_only {
                    // Full-screen apps without mouse support (less, man...) get arrows.
                    let seq: &[u8] = match (lines > 0, app_cursor) {
                        (true, true) => b"\x1bOA",
                        (true, false) => b"\x1b[A",
                        (false, true) => b"\x1bOB",
                        (false, false) => b"\x1b[B",
                    };
                    self.session.write(seq.repeat(lines.unsigned_abs() as usize));
                }
            } else {
                // In libghostty-vt negative delta scrolls up into older history.
                self.session
                    .term
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .scroll_viewport(ScrollViewport::Delta(-(lines as isize)));
            }
        }
        cx.notify();
    }

    fn invalidate_all_rows(&mut self) {
        self.render_state.mark_full_dirty();
        for row in &mut self.row_cache {
            row.shaped_dirty = true;
        }
    }
}

impl Focusable for TerminalView {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

// ---- text input (IME, dead keys, Option-symbols) ----------------------------

impl EntityInputHandler for TerminalView {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted: &mut Option<Range<usize>>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let marked = self.marked.as_ref()?;
        let utf16: Vec<u16> = marked.encode_utf16().collect();
        let r = range.start.min(utf16.len())..range.end.min(utf16.len());
        *adjusted = Some(r.clone());
        Some(String::from_utf16_lossy(&utf16[r]))
    }

    fn selected_text_range(
        &mut self,
        _ignore: bool,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let len = self.marked.as_ref().map_or(0, |m| m.encode_utf16().count());
        Some(UTF16Selection {
            range: len..len,
            reversed: false,
        })
    }

    fn marked_text_range(&self, _w: &mut Window, _cx: &mut Context<Self>) -> Option<Range<usize>> {
        self.marked.as_ref().map(|m| 0..m.encode_utf16().count())
    }

    fn unmark_text(&mut self, _w: &mut Window, cx: &mut Context<Self>) {
        self.marked = None;
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        text: &str,
        _w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.marked = None;
        if !text.is_empty() {
            match self.active_remote() {
                Some(r) => {
                    self.release_remote_alt(&r);
                    Self::send_remote(&r, RemoteInput::Text(text.to_string()));
                }
                None if !self.read_only && self.pending_paste.is_none() => {
                    self.hide_mouse_while_typing(cx);
                    for peer in self.broadcast_peers(cx) {
                        peer.update(cx, |v, cx| {
                            v.input(text.as_bytes().to_vec());
                            cx.notify();
                        });
                    }
                    self.input(text.as_bytes().to_vec());
                }
                None => {}
            }
        }
        cx.notify();
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        new_text: &str,
        _sel: Option<Range<usize>>,
        _w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.active_remote().is_none() && (self.read_only || self.pending_paste.is_some()) {
            self.marked = None;
        } else {
            self.marked = (!new_text.is_empty()).then(|| new_text.to_string());
        }
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        _range: Range<usize>,
        element_bounds: Bounds<Pixels>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        // Over a remote desktop, below what is being composed (see
        // `render_remote`): where its text cursor is isn't known.
        if self.active_remote().is_some() {
            let b = self.picture?.visible().intersect(&element_bounds);
            return Some(Bounds::new(
                point(b.center().x, b.bottom() - px(14.)),
                size(px(1.), px(14.)),
            ));
        }
        // Place the IME candidate window at the cursor.
        let m = self.metrics?;
        let (cx, cy) = self.session.term.lock().unwrap_or_else(|e| e.into_inner()).cursor_pos();
        Some(Bounds::new(
            point(
                self.grid_origin.x + m.cell_w * cx as f32,
                self.grid_origin.y + m.line_h * cy as f32,
            ),
            size(m.cell_w, m.line_h),
        ))
    }

    fn character_index_for_point(
        &mut self,
        _p: Point<Pixels>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        None
    }
}

// ---- incremental cached rendering -------------------------------------------

/// One cell, with full grapheme text and resolved colors.
#[derive(Clone, PartialEq)]
struct VCell {
    text: String,
    wide: CellWide,
    fg: Rgb,
    bg: Rgb,
    ul_color: Option<Rgb>,
    underline: UnderlineKind,
    bold: bool,
    italic: bool,
    strike: bool,
    overline: bool,
    selected: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExtraDecorKind {
    DoubleUnderline,
    DottedUnderline,
    DashedUnderline,
    Overline,
}

#[derive(Clone, Copy)]
struct ExtraDecor {
    start_col: usize,
    end_col: usize,
    color: Rgb,
    kind: ExtraDecorKind,
}

#[derive(Default)]
struct RowPaint {
    bg_runs: Vec<(usize, usize, Rgb)>,
    extra_decors: Vec<ExtraDecor>,
    segments: Vec<(usize, ShapedLine)>,
}

#[derive(Default)]
struct CachedRow {
    cells: Vec<VCell>,
    /// Plain text & column map for profile word-highlight regexes.
    plain_text: String,
    plain_cols: Vec<usize>,
    paint: Arc<RowPaint>,
    /// Signature of transient overlays affecting this row so clean rows skip shaping.
    last_cursor_inv: Option<usize>,
    last_link: Option<(usize, usize)>,
    last_overlay_hash: u64,
    shaped_dirty: bool,
}

struct PaintFrame {
    rows: Vec<Arc<RowPaint>>,
    cursor: Option<RenderCursor>,
    cursor_wide: bool,
    cursor_color: Rgb,
    bg: Rgb,
    marked: Option<String>,
    effective_font_size: f32,
    kitty_placements: Vec<ImagePlacement>,
    kitty_images: Vec<(KittyImageKey, Arc<RenderImage>)>,
}

/// Sanitize and truncate clipboard text for the unsafe-paste confirmation preview.
fn format_paste_preview(text: &str) -> String {
    const MAX_LINES: usize = 6;
    const MAX_CHARS: usize = 360;
    let mut out = String::new();
    let mut lines = 0usize;
    let mut chars = 0usize;
    let mut truncated = false;
    let mut chars_it = hidden_chars(text).peekable();
    while let Some((ch, hidden)) = chars_it.next() {
        if chars >= MAX_CHARS {
            truncated = true;
            break;
        }
        match ch {
            '\r' => {
                if chars_it.peek() == Some(&('\n', false)) {
                    continue;
                }
                lines += 1;
                if lines >= MAX_LINES {
                    truncated = true;
                    break;
                }
                out.push_str("^M\n");
                chars += 3;
            }
            '\n' => {
                lines += 1;
                if lines >= MAX_LINES {
                    truncated = true;
                    break;
                }
                out.push('\n');
                chars += 1;
            }
            // Caret notation: ^@ to ^_ (ESC is ^[), and ^? for DEL. A tab is
            // shown as it is.
            '\0'..='\x08' | '\x0b'..='\x1f' => {
                out.push('^');
                out.push((b'@' + ch as u8) as char);
                chars += 2;
            }
            '\x7f' => {
                out.push_str("^?");
                chars += 2;
            }
            // The C1 controls (U+0080 to U+009F) have no caret name: by
            // their code, like what is hidden.
            c if hidden || (c.is_control() && c != '\t') => {
                let code = format!("\\u{{{:04X}}}", c as u32);
                chars += code.len();
                out.push_str(&code);
            }
            c => {
                out.push(c);
                chars += 1;
            }
        }
    }
    if truncated {
        out.push('…');
    }
    out
}

fn blend(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Rgb {
        r: m(a.r, b.r),
        g: m(a.g, b.g),
        b: m(a.b, b.b),
    }
}

/// Highlights on screen in row order, to get each row's without going
/// through all of them.
struct SpansByRow(Vec<ViewportSpan>);

impl SpansByRow {
    fn new(spans: &[ViewportSpan]) -> Self {
        let mut spans = spans.to_vec();
        spans.sort_by_key(|s| s.row);
        SpansByRow(spans)
    }

    fn row(&self, row: usize) -> &[ViewportSpan] {
        let from = self.0.partition_point(|s| s.row < row);
        let rest = &self.0[from..];
        &rest[..rest.partition_point(|s| s.row == row)]
    }
}

/// Overlay highlights of a single row (search matches + profile highlighted words).
struct RowOverlays<'a> {
    words: &'a [ViewportSpan],
    matches: &'a [ViewportSpan],
    current: &'a [ViewportSpan],
    link: Option<(usize, usize)>,
}

/// What covers a cell, in [`RowOverlays::columns`].
const ON_WORD: u8 = 1;
const ON_MATCH: u8 = 2;
const ON_CURRENT: u8 = 4;

impl RowOverlays<'_> {
    /// The highlights over each of the row's `cols` columns.
    fn columns(&self, cols: usize) -> Vec<u8> {
        let mut out = vec![0; cols];
        for (spans, flag) in [
            (self.words, ON_WORD),
            (self.matches, ON_MATCH),
            (self.current, ON_CURRENT),
        ] {
            for s in spans {
                for col in out.iter_mut().take(s.end_col + 1).skip(s.start_col) {
                    *col |= flag;
                }
            }
        }
        out
    }
}

fn hash_row_overlays(ov: &RowOverlays<'_>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for (kind, spans) in [(0u8, ov.words), (1, ov.matches), (2, ov.current)] {
        for s in spans {
            (kind, s.start_col, s.end_col).hash(&mut h);
        }
    }
    ov.link.hash(&mut h);
    h.finish()
}

fn compute_word_spans(regex: &Regex, rows: &[CachedRow]) -> Vec<ViewportSpan> {
    let mut out = Vec::new();
    for (r, row) in rows.iter().enumerate() {
        if row.plain_text.is_empty() {
            continue;
        }
        for m in regex.find_iter(&row.plain_text) {
            let start_char = row.plain_text[..m.start()].chars().count();
            let char_len = row.plain_text[m.start()..m.end()].chars().count();
            if char_len == 0 {
                continue;
            }
            let Some(&start_col) = row.plain_cols.get(start_char) else {
                continue;
            };
            let end_col = row
                .plain_cols
                .get(start_char + char_len - 1)
                .copied()
                .unwrap_or(start_col);
            out.push(ViewportSpan {
                row: r,
                start_col,
                end_col,
            });
            if out.len() >= 1000 {
                return out;
            }
        }
    }
    out
}

impl TerminalView {
    fn release_images(&mut self, cx: &mut App, mut window: Option<&mut Window>) {
        for (_, img) in self
            .video
            .take()
            .into_iter()
            .chain(self.cursor_img.take())
            .chain(self.kitty_images.drain().map(|(_, value)| value))
        {
            cx.drop_image(img, window.as_deref_mut());
        }
        // A moved pane can retain the same placements generation.
        self.kitty_placements_gen = 0;
        self.kitty_placements.clear();
    }

    /// Uploads new or changed Kitty Graphics textures for the current placements
    /// and drops cached textures that no placement references any more.
    fn sync_kitty_textures(&mut self, window: &mut Window) {
        let key_of = |p: &ImagePlacement| KittyImageKey {
            image_id: p.image_id,
            sx: p.source_x,
            sy: p.source_y,
            sw: p.source_width,
            sh: p.source_height,
        };
        let mut active = HashSet::new();
        let mut needed = HashMap::<u32, Vec<KittyImageKey>>::new();
        for p in &self.kitty_placements {
            let key = key_of(p);
            if active.insert(key) && self.kitty_images.get(&key).is_none_or(|(g, _)| *g != p.generation) {
                needed.entry(p.image_id).or_default().push(key);
            }
        }
        // Virtual placements can span hundreds of rows. Copy and swizzle
        // one source at a time, cropping outside the terminal lock.
        for (id, keys) in needed {
            let pixels = self
                .session
                .term
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .kitty_image_rgba(id);
            let Some((iw, ih, generation, mut rgba)) = pixels else {
                continue;
            };
            for px in rgba.as_chunks_mut::<4>().0 {
                px.swap(0, 2);
            }
            let Some(full) = image::RgbaImage::from_raw(iw, ih, rgba) else {
                continue;
            };
            let mut uncropped = None;
            for key in keys {
                if key.sx == 0
                    && key.sy == 0
                    && (key.sw == 0 || key.sw == iw)
                    && (key.sh == 0 || key.sh == ih)
                    && uncropped.is_none()
                {
                    uncropped = Some(key);
                    continue;
                }
                if let Some(img) = build_kitty_render_image(&full, key)
                    && let Some((_, old)) = self.kitty_images.insert(key, (generation, img))
                {
                    let _ = window.drop_image(old);
                }
            }
            // The common single, full-image placement owns the original pixels.
            if let Some(key) = uncropped {
                let img = Arc::new(RenderImage::new(vec![image::Frame::new(full)]));
                if let Some((_, old)) = self.kitty_images.insert(key, (generation, img)) {
                    let _ = window.drop_image(old);
                }
            }
        }
        let stale: Vec<KittyImageKey> = self
            .kitty_images
            .keys()
            .copied()
            .filter(|k| !active.contains(k))
            .collect();
        for k in stale {
            if let Some((_, old)) = self.kitty_images.remove(&k) {
                let _ = window.drop_image(old);
            }
        }
    }

    /// Two-phase snapshot + incremental row cache update:
    /// 1. Under a single brief terminal lock: `render_state.begin_update`, search spans
    ///    and scrollbar state.
    /// 2. Outside the lock: `render_state.end_update`, Kitty Graphics
    ///    textures, dirty-row cell copy, and
    ///    `ShapedLine` rebuilding ONLY for rows whose cells or overlays changed.
    fn sync_render_cache(
        &mut self,
        bounds: Bounds<Pixels>,
        m: Metrics,
        focused: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let st = crate::settings::get();
        let th = self.session.terminal.theme();
        let (family, font_size) = self.effective_font(&st);
        let font_sig = FontSig {
            family: family.clone(),
            size_bits: font_size.to_bits(),
            weight: st.font_weight.to_gpui().0 as u16,
            theme_name: th.name,
            cell_w_bits: f32::from(m.cell_w).to_bits(),
            line_h_bits: f32::from(m.line_h).to_bits(),
            min_contrast_bits: st.minimum_contrast.to_bits(),
        };
        let settings_changed = self.session.refresh_settings();
        let font_or_theme_changed = font_sig != self.cached_font_sig || settings_changed;
        if font_or_theme_changed {
            self.cached_font_sig = font_sig;
            self.invalidate_all_rows();
        }

        let cols = (f32::from(bounds.size.width) / f32::from(m.cell_w)).floor().max(2.0) as u16;
        let rows = (f32::from(bounds.size.height) / f32::from(m.line_h)).floor().max(1.0) as u16;
        let cell_w_px = (f32::from(m.cell_w) * m.scale).round().max(1.0) as u16;
        let cell_h_px = (f32::from(m.line_h) * m.scale).round().max(1.0) as u16;
        let before = self.session.size();
        self.session.resize(GridSize { cols, rows }, cell_w_px, cell_h_px);
        if settings_changed || self.session.size() != before {
            self.schedule_fit(cx);
        }

        // Synchronized output (DEC mode 2026): keep showing the previous complete frame.
        if self.session.is_render_held() && !self.row_cache.is_empty() && !font_or_theme_changed {
            return;
        }

        // ---- Phase 1: brief terminal lock -----------------------------------
        let mut search_wake = None;
        let revision;
        {
            let term = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            if term.generation() != self.term_generation {
                // Another C terminal (a restored snapshot): nothing taken from
                // the old one may be used with it.
                if self.term_generation != 0 {
                    self.render_state = RenderState::new();
                    for (_, (_, img)) in self.kitty_images.drain() {
                        cx.drop_image(img, Some(window));
                    }
                    self.kitty_placements.clear();
                    self.kitty_placements_gen = u64::MAX;
                    self.sel_anchor = None;
                    self.sel_init_span = None;
                    self.hover_link = None;
                    self.menu_link = None;
                    self.render_state.mark_full_dirty();
                    for row in &mut self.row_cache {
                        row.shaped_dirty = true;
                    }
                }
                self.term_generation = term.generation();
            }
            revision = term.revision();
            self.scrolled_up = term.scrollbar().is_scrolled_up();
            self.mouse_shape = term.mouse_shape();
            self.render_state.begin_update(&term);

            if let Some(s) = self.search.as_mut() {
                if s.has_needle && !s.engine.is_stale() {
                    // A few milliseconds per frame: a long history is searched
                    // over several frames instead of freezing one.
                    let f = s.engine.refresh(&term, SEARCH_FRAME_BUDGET);
                    s.visible = f.visible;
                    s.current = f.current;
                    // The bar was laid out before this: draw its new count.
                    let changed = (s.total, s.index, s.searching) != (f.total, f.index, f.searching);
                    s.total = f.total;
                    s.index = f.index;
                    s.searching = f.searching;
                    search_wake = if changed {
                        Some(std::time::Duration::ZERO)
                    } else {
                        f.wake_in
                    };
                } else {
                    s.visible.clear();
                    s.current.clear();
                    s.searching = false;
                }
            }
        }
        self.after_search_refresh(search_wake, cx);
        if revision != self.hover_revision {
            self.hover_revision = revision;
            if let Some(old) = self.hover_link.take() {
                // What is under the pointer now: the screen may have moved
                // the link it was on elsewhere, and put another in its place.
                let (row, col) = self.hover_cell;
                self.hover_link = self.link_at(row, col);
                if self.hover_link.as_ref() != Some(&old) {
                    self.redraw_in(std::time::Duration::ZERO, cx);
                }
            }
        }

        // ---- Phase 2: work outside the terminal lock ------------------------
        // The render state is incomplete until `end_update`, so image placements
        // (like everything else in it) are only read afterwards.
        self.render_state.end_update();

        let img_gen = self.render_state.image_placements_generation();
        if img_gen != self.kitty_placements_gen {
            self.kitty_placements_gen = img_gen;
            self.kitty_placements = self.render_state.image_placements();
            self.sync_kitty_textures(window);
        }

        let dirty = self.render_state.dirty();
        let (rcols, rrows) = self.render_state.dimensions();
        let (rcols, rrows) = (rcols as usize, rrows as usize);
        let colors = self.render_state.colors();
        self.cached_bg = colors.background;
        self.cached_cursor_color = colors.cursor.unwrap_or(th.cursor);
        (self.cached_cursor, self.cached_password_input) = self.render_state.cursor();

        let resized = rrows != self.row_cache.len() || rcols != self.cached_cols;
        let full = dirty == RenderDirty::Full || resized || font_or_theme_changed;
        if resized {
            self.row_cache.resize_with(rrows, CachedRow::default);
            self.cached_cols = rcols;
        }

        let mut any_row_cells_changed = full;
        if dirty != RenderDirty::Clean || full {
            let row_cache = &mut self.row_cache;
            self.render_state.visit_rows(
                &colors,
                |r, row_dirty| r < rrows && (full || row_dirty),
                |r, ev| {
                    let row = &mut row_cache[r];
                    match ev {
                        None => {
                            row.cells.clear();
                            row.cells.reserve(rcols);
                            row.plain_text.clear();
                            row.plain_cols.clear();
                            row.shaped_dirty = true;
                            any_row_cells_changed = true;
                        }
                        Some(cell) => {
                            let mut fg = cell.fg;
                            let mut bg = cell.bg;
                            if cell.faint {
                                fg = blend(fg, colors.background, 0.35);
                            }
                            if cell.inverse {
                                std::mem::swap(&mut fg, &mut bg);
                            }
                            let text =
                                if cell.invisible || matches!(cell.wide, CellWide::SpacerTail | CellWide::SpacerHead) {
                                    String::new()
                                } else if cell.text.is_empty() {
                                    " ".to_string()
                                } else {
                                    cell.text.to_string()
                                };
                            if !matches!(cell.wide, CellWide::SpacerTail | CellWide::SpacerHead) {
                                let ch = text.chars().next().unwrap_or(' ');
                                row.plain_text.push(ch);
                                row.plain_cols.push(cell.col);
                            }
                            row.cells.push(VCell {
                                text,
                                wide: cell.wide,
                                fg,
                                bg,
                                ul_color: cell.underline_color,
                                underline: cell.underline,
                                bold: cell.bold,
                                italic: cell.italic,
                                strike: cell.strike,
                                overline: cell.overline,
                                selected: cell.selected,
                            });
                        }
                    }
                },
            );
            self.render_state.clean();
        }

        if any_row_cells_changed {
            self.words_visible = match &self.words {
                Some(rx) => compute_word_spans(rx, &self.row_cache),
                None => Vec::new(),
            };
        }

        // Rebuild GPUI `ShapedLine`s ONLY for rows whose cells, cursor inversion or overlays changed.
        let mut base_font = font(family);
        base_font.weight = st.font_weight.to_gpui();
        let fsize = px(font_size);
        let words = SpansByRow::new(&self.words_visible);
        let search_visible = SpansByRow::new(self.search.as_ref().map_or(&[], |s| &s.visible));
        let search_current = SpansByRow::new(self.search.as_ref().map_or(&[], |s| &s.current));

        for (r, row) in self.row_cache.iter_mut().enumerate() {
            let cursor_inv = self.cached_cursor.and_then(|c| {
                (focused && self.marked.is_none() && c.shape == CursorShape::Block && c.viewport_y as usize == r)
                    .then_some(c.viewport_x as usize)
            });
            let link_span = self
                .hover_link
                .as_ref()
                .and_then(|l| l.spans.iter().find(|s| s.row == r))
                .map(|s| (s.start, s.end));
            let ov = RowOverlays {
                words: words.row(r),
                matches: search_visible.row(r),
                current: search_current.row(r),
                link: link_span,
            };
            let ov_hash = hash_row_overlays(&ov);

            if !row.shaped_dirty
                && row.last_cursor_inv == cursor_inv
                && row.last_link == link_span
                && row.last_overlay_hash == ov_hash
            {
                continue;
            }

            row.last_cursor_inv = cursor_inv;
            row.last_link = link_span;
            row.last_overlay_hash = ov_hash;
            row.shaped_dirty = false;

            rebuild_cached_row(
                row,
                th,
                colors.background,
                st.minimum_contrast,
                cursor_inv,
                &ov,
                &base_font,
                fsize,
                m.cell_w,
                window,
            );
        }
    }
}

fn build_kitty_render_image(full: &image::RgbaImage, key: KittyImageKey) -> Option<Arc<RenderImage>> {
    let (iw, ih) = full.dimensions();
    let sx = key.sx.min(iw);
    let sy = key.sy.min(ih);
    let sw = if key.sw == 0 {
        iw.saturating_sub(sx)
    } else {
        key.sw.min(iw.saturating_sub(sx))
    };
    let sh = if key.sh == 0 {
        ih.saturating_sub(sy)
    } else {
        key.sh.min(ih.saturating_sub(sy))
    };
    if sw == 0 || sh == 0 {
        return None;
    }
    let final_img = image::imageops::crop_imm(full, sx, sy, sw, sh).to_image();
    Some(Arc::new(RenderImage::new(vec![image::Frame::new(final_img)])))
}

#[allow(clippy::too_many_arguments)]
fn rebuild_cached_row(
    row: &mut CachedRow,
    theme: &Theme,
    default_bg: Rgb,
    min_contrast: f32,
    cursor_inv: Option<usize>,
    ov: &RowOverlays<'_>,
    base_font: &Font,
    fsize: Pixels,
    cell_w: Pixels,
    window: &Window,
) {
    let mut paint = RowPaint::default();

    let n = row.cells.len();
    if n == 0 {
        row.paint = Arc::new(paint);
        return;
    }

    // Effective per-cell colors (applying selection, word highlight, search highlight).
    let mut eff_bg: Vec<Rgb> = Vec::with_capacity(n);
    let mut eff_fg: Vec<Rgb> = Vec::with_capacity(n);
    let highlights = ov.columns(n);
    for (c, cell) in row.cells.iter().enumerate() {
        let orig_bg = cell.bg;
        let mut bg = cell.bg;
        let mut fg = cell.fg;
        if cell.selected {
            bg = theme.selection;
        }
        if highlights[c] & ON_WORD != 0 {
            bg = theme.ansi[5];
            fg = default_bg;
        }
        if highlights[c] & ON_CURRENT != 0 {
            bg = theme.ansi[3];
            fg = default_bg;
        } else if highlights[c] & ON_MATCH != 0 {
            bg = blend(default_bg, theme.ansi[3], 0.35);
        }
        if cursor_inv == Some(c) {
            fg = default_bg;
        } else if cell.selected {
            fg = crate::theme::ensure_min_contrast(fg, bg, min_contrast.max(3.0));
        } else if fg != orig_bg {
            fg = crate::theme::ensure_min_contrast(fg, bg, min_contrast);
        }
        eff_bg.push(bg);
        eff_fg.push(fg);
    }

    // Merge contiguous non-default background runs.
    let mut c = 0;
    while c < n {
        let bg = eff_bg[c];
        let start = c;
        while c < n && eff_bg[c] == bg {
            c += 1;
        }
        if bg != default_bg {
            paint.bg_runs.push((start, c, bg));
        }
    }

    // Record extra decorations (double/dotted/dashed underline and overline).
    for (c, cell) in row.cells.iter().enumerate() {
        if matches!(cell.wide, CellWide::SpacerTail | CellWide::SpacerHead) {
            continue;
        }
        let span_cols = if cell.wide == CellWide::Wide { 2 } else { 1 };
        let ul_col = cell.ul_color.unwrap_or(eff_fg[c]);
        let extra = match cell.underline {
            UnderlineKind::Double => Some(ExtraDecorKind::DoubleUnderline),
            UnderlineKind::Dotted => Some(ExtraDecorKind::DottedUnderline),
            UnderlineKind::Dashed => Some(ExtraDecorKind::DashedUnderline),
            _ => None,
        };
        if let Some(kind) = extra {
            paint.extra_decors.push(ExtraDecor {
                start_col: c,
                end_col: c + span_cols,
                color: ul_col,
                kind,
            });
        }
        if cell.overline {
            paint.extra_decors.push(ExtraDecor {
                start_col: c,
                end_col: c + span_cols,
                color: eff_fg[c],
                kind: ExtraDecorKind::Overline,
            });
        }
    }

    // Trim trailing blank unstyled cells.
    let Some(last_col) = row.cells.iter().enumerate().rposition(|(ci, cell)| {
        let in_link = ov.link.is_some_and(|(s, e)| ci >= s && ci < e);
        (!cell.text.is_empty() && cell.text != " ")
            || cell.underline != UnderlineKind::None
            || cell.strike
            || in_link
            || cursor_inv == Some(ci)
    }) else {
        row.paint = Arc::new(paint);
        return;
    };

    // Build positioned `ShapedLine` segments:
    // - Runs of simple single-codepoint narrow cells share ONE `shape_line(..., Some(cell_w))` call.
    // - Wide characters and multi-codepoint graphemes (NFD combining marks, ZWJ emojis) get their
    //   own segment at `col * cell_w` with `force_width: None` so GPUI doesn't misalign wide
    //   advances or push combining marks into the next cell.
    let make_run = |len: usize, cell: &VCell, fg: Rgb, in_link: bool| -> TextRun {
        let mut f = base_font.clone();
        if cell.bold {
            f.weight = FontWeight::BOLD;
        }
        if cell.italic {
            f.style = FontStyle::Italic;
        }
        let color = to_hsla(fg);
        let underline = if in_link {
            Some(UnderlineStyle {
                thickness: px(1.),
                color: Some(color),
                wavy: false,
            })
        } else {
            match cell.underline {
                UnderlineKind::Single => Some(UnderlineStyle {
                    thickness: px(1.),
                    color: Some(to_hsla(cell.ul_color.unwrap_or(fg))),
                    wavy: false,
                }),
                UnderlineKind::Curly => Some(UnderlineStyle {
                    thickness: px(1.),
                    color: Some(to_hsla(cell.ul_color.unwrap_or(fg))),
                    wavy: true,
                }),
                _ => None,
            }
        };
        let strikethrough = cell.strike.then(|| StrikethroughStyle {
            thickness: px(1.),
            color: Some(color),
        });
        TextRun {
            len,
            font: f,
            color,
            background_color: None,
            underline,
            strikethrough,
        }
    };

    let ts = window.text_system();
    let mut i = 0usize;
    while i <= last_col {
        let cell = &row.cells[i];
        if matches!(cell.wide, CellWide::SpacerTail | CellWide::SpacerHead) {
            i += 1;
            continue;
        }
        let is_complex = cell.wide == CellWide::Wide || cell.text.chars().count() > 1;
        if is_complex {
            let text_str = if cell.text.is_empty() { " " } else { cell.text.as_str() };
            let in_link = ov.link.is_some_and(|(s, e)| i >= s && i < e);
            let run = make_run(text_str.len(), cell, eff_fg[i], in_link);
            let shaped = ts.shape_line(text_str.to_string().into(), fsize, &[run], None);
            paint.segments.push((i, shaped));
            i += 1;
            continue;
        }

        // Fast path: collect contiguous simple narrow cells.
        #[derive(Clone, Copy, PartialEq)]
        struct RunKey {
            bold: bool,
            italic: bool,
            fg: Rgb,
            underline: UnderlineKind,
            ul_color: Option<Rgb>,
            strike: bool,
            in_link: bool,
        }
        let start_col = i;
        let mut text = String::new();
        let mut runs: Vec<TextRun> = Vec::new();
        let mut prev_key: Option<RunKey> = None;

        while i <= last_col {
            let c = &row.cells[i];
            if matches!(c.wide, CellWide::SpacerTail | CellWide::SpacerHead)
                || c.wide == CellWide::Wide
                || c.text.chars().count() > 1
            {
                break;
            }
            let s = if c.text.is_empty() { " " } else { c.text.as_str() };
            let in_link = ov.link.is_some_and(|(st, en)| i >= st && i < en);
            let fg = eff_fg[i];
            let key = RunKey {
                bold: c.bold,
                italic: c.italic,
                fg,
                underline: c.underline,
                ul_color: c.ul_color,
                strike: c.strike,
                in_link,
            };
            text.push_str(s);
            if prev_key == Some(key)
                && let Some(last) = runs.last_mut()
            {
                last.len += s.len();
            } else {
                prev_key = Some(key);
                runs.push(make_run(s.len(), c, fg, in_link));
            }
            i += 1;
        }
        if !text.is_empty() {
            let shaped = ts.shape_line(text.into(), fsize, &runs, Some(cell_w));
            paint.segments.push((start_col, shaped));
        }
    }
    row.paint = Arc::new(paint);
}

fn paint_kitty_layer(
    placements: &[ImagePlacement],
    images: &[(KittyImageKey, Arc<RenderImage>)],
    layer: ImageLayer,
    origin: Point<Pixels>,
    m: Metrics,
    bounds: Bounds<Pixels>,
    window: &mut Window,
) {
    let mut matching: Vec<&ImagePlacement> = placements.iter().filter(|p| p.layer == layer).collect();
    if matching.is_empty() {
        return;
    }
    matching.sort_by_key(|p| p.z);
    let cw = f32::from(m.cell_w);
    let lh = f32::from(m.line_h);
    window.with_content_mask(Some(ContentMask { bounds }), |window| {
        for p in matching {
            let key = KittyImageKey {
                image_id: p.image_id,
                sx: p.source_x,
                sy: p.source_y,
                sw: p.source_width,
                sh: p.source_height,
            };
            let Some((_, img)) = images.iter().find(|(k, _)| *k == key) else {
                continue;
            };
            let x = origin.x + px(p.viewport_col as f32 * cw + p.cell_offset_x as f32 / m.scale);
            let y = origin.y + px(p.viewport_row as f32 * lh + p.cell_offset_y as f32 / m.scale);
            let w = if p.pixel_width > 0 {
                px(p.pixel_width as f32 / m.scale)
            } else {
                px(p.grid_cols as f32 * cw)
            };
            let h = if p.pixel_height > 0 {
                px(p.pixel_height as f32 / m.scale)
            } else {
                px(p.grid_rows as f32 * lh)
            };
            let _ = window.paint_image(
                Bounds::new(point(x, y), size(w, h)),
                Corners::default(),
                img.clone(),
                0,
                false,
            );
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn paint_cached_rows(
    frame: PaintFrame,
    bounds: Bounds<Pixels>,
    m: Metrics,
    focused: bool,
    th: &Theme,
    opts: &TermOptions,
    window: &mut Window,
    cx: &mut App,
) {
    let origin = bounds.origin;
    let cw = m.cell_w;
    let lh = m.line_h;

    // Layer 1: Kitty images below cell backgrounds.
    paint_kitty_layer(
        &frame.kitty_placements,
        &frame.kitty_images,
        ImageLayer::BelowBackground,
        origin,
        m,
        bounds,
        window,
    );

    // Layer 2: Cell backgrounds.
    for (r, row) in frame.rows.iter().enumerate() {
        let y = origin.y + lh * r as f32;
        for &(start, end, bg) in &row.bg_runs {
            window.paint_quad(fill(
                Bounds::new(
                    point(origin.x + cw * start as f32, y),
                    size(cw * (end - start) as f32, lh),
                ),
                to_hsla(bg),
            ));
        }
    }

    // Layer 3: Kitty images between backgrounds and text.
    paint_kitty_layer(
        &frame.kitty_placements,
        &frame.kitty_images,
        ImageLayer::BelowText,
        origin,
        m,
        bounds,
        window,
    );

    // Block cursor drawn under the glyph when focused.
    let cursor = frame.cursor;
    let cursor_w = if frame.cursor_wide { cw * 2.0 } else { cw };
    let cursor_color = to_hsla(frame.cursor_color);
    if let Some(c) = cursor
        && frame.marked.is_none()
        && focused
        && c.shape == CursorShape::Block
    {
        let cb = Bounds::new(
            point(origin.x + cw * c.viewport_x as f32, origin.y + lh * c.viewport_y as f32),
            size(cursor_w, lh),
        );
        window.paint_quad(fill(cb, cursor_color));
    }

    // Layer 4: Cached text segments & extra decorations.
    for (r, row) in frame.rows.iter().enumerate() {
        let y = origin.y + lh * r as f32;
        for (start_col, shaped) in &row.segments {
            let _ = shaped.paint(point(origin.x + cw * *start_col as f32, y), lh, window, cx);
        }
        for d in &row.extra_decors {
            let x = origin.x + cw * d.start_col as f32;
            let w = cw * (d.end_col - d.start_col) as f32;
            let col = to_hsla(d.color);
            match d.kind {
                ExtraDecorKind::DoubleUnderline => {
                    window.paint_quad(fill(Bounds::new(point(x, y + lh - px(3.)), size(w, px(1.))), col));
                    window.paint_quad(fill(Bounds::new(point(x, y + lh - px(1.)), size(w, px(1.))), col));
                }
                ExtraDecorKind::DottedUnderline => {
                    let mut dx = 0.0f32;
                    let wf = f32::from(w);
                    while dx < wf {
                        window.paint_quad(fill(
                            Bounds::new(point(x + px(dx), y + lh - px(1.5)), size(px(1.5), px(1.))),
                            col,
                        ));
                        dx += 3.0;
                    }
                }
                ExtraDecorKind::DashedUnderline => {
                    let mut dx = 0.0f32;
                    let wf = f32::from(w);
                    while dx < wf {
                        let seg = (wf - dx).min(4.0);
                        window.paint_quad(fill(
                            Bounds::new(point(x + px(dx), y + lh - px(1.5)), size(px(seg), px(1.))),
                            col,
                        ));
                        dx += 6.0;
                    }
                }
                ExtraDecorKind::Overline => {
                    window.paint_quad(fill(Bounds::new(point(x, y), size(w, px(1.))), col));
                }
            }
        }
    }

    // Non-block or unfocused cursor drawn over the glyph.
    if let Some(c) = cursor
        && frame.marked.is_none()
        && !(focused && c.shape == CursorShape::Block)
    {
        let cb = Bounds::new(
            point(origin.x + cw * c.viewport_x as f32, origin.y + lh * c.viewport_y as f32),
            size(cursor_w, lh),
        );
        match (c.shape, focused) {
            (CursorShape::Bar, true) => window.paint_quad(fill(Bounds::new(cb.origin, size(px(2.), lh)), cursor_color)),
            (CursorShape::Underline, true) => window.paint_quad(fill(
                Bounds::new(point(cb.origin.x, cb.origin.y + lh - px(2.)), size(cursor_w, px(2.))),
                cursor_color,
            )),
            _ => window.paint_quad(quad(
                cb,
                px(0.),
                transparent_black(),
                px(1.),
                cursor_color,
                BorderStyle::Solid,
            )),
        }
    }

    // Layer 5: Kitty images above text.
    paint_kitty_layer(
        &frame.kitty_placements,
        &frame.kitty_images,
        ImageLayer::AboveText,
        origin,
        m,
        bounds,
        window,
    );

    // In-progress composition (dead key / IME) drawn at the cursor, underlined.
    if let (Some(marked), Some(c)) = (&frame.marked, cursor) {
        let st = crate::settings::get();
        let (family, _) = opts.font(&st);
        let mut base = font(family);
        base.weight = st.font_weight.to_gpui();
        let color = to_hsla(th.foreground);
        let o = point(origin.x + cw * c.viewport_x as f32, origin.y + lh * c.viewport_y as f32);
        let run = TextRun {
            len: marked.len(),
            font: base,
            color,
            background_color: None,
            underline: Some(UnderlineStyle {
                thickness: px(1.),
                color: Some(color),
                wavy: false,
            }),
            strikethrough: None,
        };
        let line = window
            .text_system()
            .shape_line(marked.clone().into(), px(frame.effective_font_size), &[run], None);
        window.paint_quad(fill(Bounds::new(o, size(line.width, lh)), to_hsla(frame.bg)));
        let _ = line.paint(o, lh, window, cx);
    }
}

impl Render for TerminalView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.on_screen = true;
        if let Some(browser) = self.proxmox_browser.clone() {
            if self.sync_secure_input(false) {
                cx.defer_in(window, |v, _, cx| v.sync_status(cx));
            }
            return div()
                .id("proxmox-pane")
                .size_full()
                .track_focus(&self.focus)
                .child(browser)
                .into_any_element();
        }
        if let Some(browser) = self.nas_browser.clone() {
            if self.sync_secure_input(false) {
                cx.defer_in(window, |v, _, cx| v.sync_status(cx));
            }
            return div()
                .id("nas-pane")
                .size_full()
                .track_focus(&self.focus)
                .child(browser)
                .into_any_element();
        }
        if let Some(r) = self.active_remote() {
            if self.sync_secure_input(false) {
                cx.defer_in(window, |v, _, cx| v.sync_status(cx));
            }
            let focused = window.is_window_active() && self.focus.is_focused(window);
            if focused != self.is_pane_focused {
                self.set_pane_focused(focused);
            }
            if focused {
                r.sync_caps_lock(window.capslock().on);
            }
            return self.render_remote(r, window, cx).into_any_element();
        }
        for (_, image) in self.video.take().into_iter().chain(self.cursor_img.take()) {
            let _ = window.drop_image(image);
        }
        if self.remote_over_video
            || self.remote_hovered
            || self.remote_toolbar_hovered
            || self.ocr_mode
            || self.ocr_drag.is_some()
        {
            self.remote_hovered = false;
            self.remote_toolbar_hovered = false;
            self.ocr_mode = false;
            self.ocr_drag = None;
            // Only the pointer this pane hid: another desktop may be hiding it now.
            if std::mem::take(&mut self.remote_over_video) {
                crate::remote::restore_local_cursor();
            }
        }
        let th = self.session.terminal.theme();
        let own_theme = !self.session.terminal.theme.is_empty();
        let flash = self.flash_until.is_some_and(|t| t > std::time::Instant::now());
        let entity = cx.entity();
        let focused = self.focus.is_focused(window);
        let active_focused = focused && window.is_window_active();
        self.set_pane_focused(active_focused);
        if self.sync_secure_input(active_focused) {
            // Not from inside the draw: the workspace repaints on the event.
            cx.defer_in(window, |v, _, cx| v.sync_status(cx));
        }
        let focus = self.focus.clone();
        let link_cursor = self.hover_link.as_ref().is_some_and(Link::allowed);
        let hide_cursor = self.mouse_hidden && !link_cursor && self.menu.is_none() && self.pending_paste.is_none();
        let cursor_style = if hide_cursor {
            CursorStyle::None
        } else if link_cursor {
            CursorStyle::PointingHand
        } else {
            match self.mouse_shape {
                MouseShape::Default => CursorStyle::Arrow,
                MouseShape::Text => CursorStyle::IBeam,
                MouseShape::Pointer => CursorStyle::PointingHand,
                MouseShape::Crosshair => CursorStyle::Crosshair,
                MouseShape::NotAllowed => CursorStyle::OperationNotAllowed,
                MouseShape::Grab => CursorStyle::OpenHand,
                MouseShape::Grabbing => CursorStyle::ClosedHand,
                MouseShape::ColResize => CursorStyle::ResizeColumn,
                MouseShape::RowResize => CursorStyle::ResizeRow,
            }
        };
        let scrolled_up = self.scrolled_up;
        let progress_bar = self.progress.and_then(|p| {
            let color = match p.state {
                ProgressState::Error => to_hsla(th.ansi[1]),
                ProgressState::Pause => to_hsla(th.ansi[3]),
                ProgressState::Set | ProgressState::Indeterminate => to_hsla(th.accent),
                ProgressState::Remove => return None,
            };
            let is_indet = p.state == ProgressState::Indeterminate;
            let frac = if is_indet {
                0.35
            } else {
                f32::from(p.progress.unwrap_or(100).min(100)) / 100.0
            };
            Some(
                div()
                    .absolute()
                    .top_0()
                    .left_0()
                    .right_0()
                    .h(px(2.5))
                    .bg(color.opacity(0.18))
                    .child(
                        div()
                            .h_full()
                            .w(relative(frac))
                            .when(is_indet, |d| d.mx_auto())
                            .bg(if is_indet { color.opacity(0.85) } else { color }),
                    ),
            )
        });
        // The status bar shows the lock; floating here only while it is hidden.
        let read_only_pill = (self.read_only && !crate::settings::get().show_status_bar).then(|| {
            div().flex().justify_end().child(
                crate::ui::floating_pill(th)
                    .id("read-only-pill")
                    .border_color(to_hsla(th.ansi[3]).opacity(0.5))
                    .cursor_pointer()
                    .occlude()
                    .hover(|d| d.bg(crate::theme::surface_elevated_hover(th)))
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(crate::ui::icon("lock", 12., to_hsla(th.ansi[3])))
                    .child(div().one_line(tr!("Read-only")))
                    .tooltip(crate::ui::tooltip(tr!("Read-only · ⇧⌘L to allow typing")))
                    .on_click(cx.listener(|v, _, _, cx| v.toggle_read_only(cx))),
            )
        });
        let secure_input_pill = self.secure_input_on.then(|| {
            div().flex().justify_end().child(
                crate::ui::floating_pill(th)
                    .id("secure-input-pill")
                    .child(crate::ui::icon("key", 12., to_hsla(th.ansi[2])))
                    .child(div().one_line(tr!("Secure input")))
                    .tooltip(crate::ui::tooltip(tr!(
                        "macOS Secure Keyboard Input is on: other apps can't read what you type here."
                    ))),
            )
        });
        let font_zoom_pill = (self.font_size_delta.abs() > 0.01).then(|| {
            let st = crate::settings::get();
            let (_, eff_size) = self.effective_font(&st);
            crate::ui::floating_pill(th)
                .id("font-zoom-pill")
                .cursor_pointer()
                .occlude()
                .hover(|d| d.bg(crate::theme::surface_elevated_hover(th)))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(div().one_line(format!("{} pt · ⌘0", eff_size.round() as i32)))
                .on_click(cx.listener(|v, _, _, cx| v.zoom_reset(cx)))
        });
        let clipboard_ask = self
            .pending_clipboard
            .as_ref()
            .map(|p| self.render_clipboard_ask(p, th, cx));
        let clipboard_notice = self.render_clipboard_notice(th);
        let paste_modal = self
            .pending_paste
            .as_ref()
            .map(|p| self.render_paste_confirm(p, th, cx));
        let search_bar = self.search.as_ref().map(|s| {
            let status = if !s.has_needle {
                String::new()
            } else if s.searching && s.index.is_none() {
                // Still going through the history: the count can grow.
                if s.total == 0 {
                    tr!("Searching…").into()
                } else {
                    format!("{}…", s.total)
                }
            } else if s.not_found && s.total == 0 {
                tr!("No results").into()
            } else {
                match s.index {
                    Some(i) => format!("{}/{}", i + 1, s.total),
                    None => format!("{}", s.total),
                }
            };
            let ink = if s.total == 0 && !s.searching {
                crate::theme::tone_text(th.ansi[1], th)
            } else {
                to_hsla(th.muted)
            };
            let bar = div()
                .id("search-bar")
                .w(px(340.))
                .max_w_full()
                .min_w_0()
                .flex()
                .items_center()
                .gap(px(4.))
                .p(px(4.))
                .rounded(px(12.))
                .bg(crate::theme::surface_elevated(th))
                .border_1()
                .border_color(crate::theme::hairline_strong(th))
                .shadow_lg()
                .font_family(".SystemUIFont")
                .occlude()
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(div().flex_1().min_w_0().child(s.input.clone()))
                .when(!status.is_empty(), |d| {
                    d.child(
                        div()
                            .flex_none()
                            .px(px(4.))
                            .whitespace_nowrap()
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(ink)
                            .child(status),
                    )
                })
                .child(
                    pane_icon_btn(th, "s-up", "arrow-up", tr!("Previous match (↑)")).on_click(cx.listener(
                        |v, _, _, cx| {
                            v.search_step(true);
                            cx.notify();
                        },
                    )),
                )
                .child(
                    pane_icon_btn(th, "s-down", "arrow-down", tr!("Next match (↓)")).on_click(cx.listener(
                        |v, _, _, cx| {
                            v.search_step(false);
                            cx.notify();
                        },
                    )),
                )
                .child(
                    pane_icon_btn(th, "s-close", "close", tr!("Close (Esc)"))
                        .on_click(cx.listener(|v, _, window, cx| v.close_search(window, cx))),
                );
            div().flex().justify_end().child(bar)
        });
        let scroll_bottom_pill = scrolled_up.then(|| {
            crate::ui::floating_pill(th)
                .id("scroll-bottom")
                .cursor_pointer()
                // No click on it is for the terminal below. (No `occlude`, as in
                // the incident band: the wheel and a divider being dragged go on.)
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
                .on_mouse_down(MouseButton::Middle, |_, _, cx| cx.stop_propagation())
                .hover(|d| d.bg(crate::theme::surface_elevated_hover(th)))
                .child(crate::ui::icon("arrow-down", 12., to_hsla(th.muted)))
                .child(div().one_line(tr!("Jump to bottom")))
                .on_click(cx.listener(|v, _, window, cx| {
                    window.focus(&v.focus);
                    v.session
                        .term
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .scroll_viewport(ScrollViewport::Bottom);
                    cx.notify();
                }))
        });
        let menu = self.menu.map(|pos| self.render_menu(pos, window, cx));
        let hover_uri_pill = self.hover_link.as_ref().map(|l| {
            let shown = display_uri(&l.uri, 72);
            let uri = if !l.allowed() {
                tr!("Blocked link: {}", shown)
            } else if let Some(warning) = l.warning() {
                format!("{warning} · {shown}")
            } else {
                shown
            };
            // In a row of its own: straight in the column it would stretch
            // instead of fitting its text.
            div().flex().child(
                div()
                    .max_w(px(520.))
                    .px(px(8.))
                    .py(px(4.))
                    .rounded(px(6.))
                    .bg(crate::theme::surface_elevated(th))
                    .border_1()
                    .border_color(crate::theme::hairline_strong(th))
                    .text_size(px(12.))
                    .text_color(to_hsla(th.foreground))
                    .one_line(uri),
            )
        });
        let head = div()
            .absolute()
            .top(px(PADDING_Y))
            .left(px(PADDING_X))
            .right(px(PADDING_X))
            .flex()
            .flex_col()
            .gap(px(8.))
            .children(search_bar)
            .children(read_only_pill)
            .children(secure_input_pill);
        let last_row = (font_zoom_pill.is_some() || scroll_bottom_pill.is_some()).then(|| {
            div()
                .flex()
                .items_center()
                .children(font_zoom_pill)
                .child(div().flex_1().min_w(px(8.)))
                .children(scroll_bottom_pill)
        });
        // The clipboard question stays where it is while a notice or a link
        // shows up over it.
        let foot = pane_foot()
            .children(clipboard_notice)
            .children(hover_uri_pill)
            .children(clipboard_ask)
            .children(last_row);
        let incident_band = self.render_incident_band(th, cx);

        div()
            .id("terminal")
            .relative()
            .track_focus(&self.focus)
            .key_context("Terminal")
            .on_action(cx.listener(|v, _: &Copy, window, cx| {
                if v.terminal_focused(window, cx) {
                    v.copy(cx);
                }
            }))
            .on_action(cx.listener(|v, _: &Paste, window, cx| {
                if v.terminal_focused(window, cx) {
                    v.paste(cx);
                }
            }))
            .on_action(cx.listener(|v, _: &SelectAll, window, cx| {
                if v.terminal_focused(window, cx) {
                    v.select_all(cx);
                }
            }))
            .on_action(cx.listener(|v, _: &Find, window, cx| v.open_search(window, cx)))
            .on_action(cx.listener(|v, _: &SendBreak, _, _| {
                if !v.read_only
                    && v.pending_paste.is_none()
                    && let Some(tx) = &v.session.serial_break
                {
                    let _ = tx.send(());
                }
            }))
            .on_action(cx.listener(|v, _: &ClearBuffer, window, cx| {
                if v.terminal_focused(window, cx) {
                    v.clear(cx);
                }
            }))
            .on_action(cx.listener(|v, _: &ToggleReadOnly, window, cx| v.toggle_input_lock(window, cx)))
            .on_action(cx.listener(|v, _: &ZoomIn, _, cx| v.zoom_by(ZOOM_STEP, cx)))
            .on_action(cx.listener(|v, _: &ZoomOut, _, cx| v.zoom_by(-ZOOM_STEP, cx)))
            .on_action(cx.listener(|v, _: &ZoomReset, _, cx| v.zoom_reset(cx)))
            .on_action(cx.listener(|v, _: &JumpToPrevPrompt, _, cx| v.jump_prompt(-1, cx)))
            .on_action(cx.listener(|v, _: &JumpToNextPrompt, _, cx| v.jump_prompt(1, cx)))
            .on_action(cx.listener(|v, _: &SelectLastOutput, _, cx| v.select_last_output(cx)))
            .on_key_down(cx.listener(Self::on_key))
            .on_scroll_wheel(cx.listener(Self::on_scroll))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_down(MouseButton::Right, cx.listener(Self::on_mouse_down))
            .on_mouse_down(MouseButton::Middle, cx.listener(Self::on_mouse_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up(MouseButton::Right, cx.listener(Self::on_mouse_up))
            .on_mouse_up(MouseButton::Middle, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Right, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Middle, cx.listener(Self::on_mouse_up))
            .on_modifiers_changed(cx.listener(|v, ev: &ModifiersChangedEvent, _, cx| {
                if let Some(r) = v.active_remote() {
                    v.remote_modifiers(ev, &r);
                    return;
                }
                if !ev.modifiers.platform && v.hover_link.take().is_some() {
                    cx.notify();
                }
            }))
            .on_key_up(cx.listener(Self::on_key_up))
            .cursor(cursor_style)
            .size_full()
            .flex()
            .flex_col()
            .when(own_theme, |d| d.bg(to_hsla(th.background)))
            .child(
                div()
                    .id("terminal-grid")
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .px(px(PADDING_X))
                    .py(px(PADDING_Y))
                    .child(
                        canvas(
                            {
                                let entity = entity.clone();
                                move |bounds, window, cx| {
                                    let (m, eff_size) = {
                                        let v = entity.read(cx);
                                        let st = crate::settings::get();
                                        let (_, s) = v.effective_font(&st);
                                        (metrics(window, &v.session.terminal, v.font_size_delta), s)
                                    };
                                    let scale = window.scale_factor();
                                    let (frame, opts) = entity.update(cx, |view, cx| {
                                        if let Some(r) = &view.session.remote {
                                            *r.viewport.lock().unwrap_or_else(|e| e.into_inner()) =
                                                (f32::from(bounds.size.width), f32::from(bounds.size.height), scale);
                                        }
                                        view.metrics = Some(m);
                                        view.grid_origin = bounds.origin;
                                        view.grid_size_px = bounds.size;
                                        view.sync_render_cache(bounds, m, focused, window, cx);
                                        let cursor_wide = view.cached_cursor.is_some_and(|c| {
                                            view.row_cache
                                                .get(c.viewport_y as usize)
                                                .and_then(|r| r.cells.get(c.viewport_x as usize))
                                                .is_some_and(|cell| cell.wide == CellWide::Wide)
                                        });
                                        let frame = PaintFrame {
                                            rows: view.row_cache.iter().map(|r| r.paint.clone()).collect(),
                                            cursor: view.cached_cursor,
                                            cursor_wide,
                                            cursor_color: view.cached_cursor_color,
                                            bg: view.cached_bg,
                                            marked: view.marked.clone(),
                                            effective_font_size: eff_size,
                                            kitty_placements: view.kitty_placements.clone(),
                                            kitty_images: view
                                                .kitty_images
                                                .iter()
                                                .map(|(k, (_, img))| (*k, img.clone()))
                                                .collect(),
                                        };
                                        (frame, view.session.terminal.clone())
                                    });
                                    (m, frame, opts)
                                }
                            },
                            move |bounds, (m, frame, opts), window, cx| {
                                window.handle_input(&focus, ElementInputHandler::new(bounds, entity.clone()), cx);
                                window.on_mouse_event(move |ev: &MouseMoveEvent, phase, _, cx| {
                                    if phase == DispatchPhase::Capture {
                                        entity.update(cx, |v, cx| v.on_selection_drag(ev, cx));
                                    }
                                });
                                paint_cached_rows(frame, bounds, m, focused, th, &opts, window, cx);
                            },
                        )
                        .size_full(),
                    )
                    .when(flash, |d| {
                        d.child(div().absolute().inset_0().bg(to_hsla(th.foreground).opacity(0.18)))
                    })
                    .children(progress_bar)
                    .child(foot)
                    .child(head),
            )
            .children(incident_band)
            .children(paste_modal)
            .children(menu)
            .into_any_element()
    }
}

/// What floats at the foot of a pane, one over the other, on the margins of
/// the terminal's own text.
fn pane_foot() -> Div {
    div()
        .absolute()
        .bottom(px(PADDING_Y))
        .left(px(PADDING_X))
        .right(px(PADDING_X))
        .flex()
        .flex_col()
        .gap(px(8.))
}

/// A 26 px `ui::icon_btn` on a raised surface of a pane, in the colors of the
/// pane: it can have a theme of its own.
fn pane_icon_btn(t: &Theme, id: &'static str, icon_name: &'static str, tip: &'static str) -> Stateful<Div> {
    let fg = to_hsla(t.foreground);
    let hover_bg = crate::theme::surface_elevated_hover(t);
    div()
        .id(id)
        .group(id)
        .flex_none()
        .size(px(26.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(6.))
        .cursor_pointer()
        .hover(move |d| d.bg(hover_bg))
        .tooltip(crate::ui::tooltip(tip))
        .child(crate::ui::icon(icon_name, 14., to_hsla(t.muted)).group_hover(id, move |s| s.text_color(fg)))
}

/// What a key means to a dropped link (see `session::reconnect_choice`):
/// R or Return reconnect (`true`), Esc closes or stops waiting (`false`).
fn reconnect_key(k: &Keystroke) -> Option<bool> {
    let m = k.modifiers;
    if m.control || m.alt || m.platform {
        return None;
    }
    match k.key.as_str() {
        "r" => Some(true),
        "enter" if !m.shift => Some(true),
        "escape" if !m.shift => Some(false),
        _ => None,
    }
}

/// Where a paste goes, for its confirmation card: the address of the
/// connection and the gateways it goes through, or this Mac and the shell.
fn paste_address(launch: Option<&Launch>) -> String {
    match launch {
        None => tr!("This Mac").to_string(),
        Some(l @ Launch::Local(_)) => format!("{} · {}", tr!("This Mac"), l.address()),
        Some(l) => match l.gateway() {
            Some(g) => format!("{} · {}", l.address(), tr!("via {}", g.route_label())),
            None => l.address(),
        },
    }
}

/// ⌘ keys Cefiro Terminal keeps for itself even when ⌘ goes to the remote desktop as Ctrl.
fn cefiro_terminal_shortcut(k: &Keystroke) -> bool {
    let m = k.modifiers;
    m.shift
        || m.alt
        || matches!(
            k.key.as_str(),
            "t" | "n"
                | "w"
                | "q"
                | "d"
                | "p"
                | "b"
                | "m"
                | "h"
                | ","
                | "["
                | "]"
                | "1"
                | "2"
                | "3"
                | "4"
                | "5"
                | "6"
                | "7"
                | "8"
                | "9"
                | "tab"
        )
}

impl TerminalView {
    /// The remote desktop, fitted to the pane.
    fn render_remote(&mut self, r: Arc<Remote>, window: &mut Window, cx: &mut Context<Self>) -> AnyElement {
        let th = crate::theme::theme();
        let entity = cx.entity();
        let focus = self.focus.clone();
        let rp = r.clone();
        let view_only = r.view_only.load(std::sync::atomic::Ordering::Relaxed);
        let typing_paste = r.typing_paste.load(std::sync::atomic::Ordering::Relaxed);
        let ocr_mode = self.ocr_mode;
        let ocr_busy = self.ocr_busy;
        let ocr_active = self.ocr_active();
        let mouse = window.mouse_position();
        let over_video = self.wants_hidden_remote_cursor(&r, mouse, window.is_window_active());
        // The Mac's pointer is one for all the panes: this one shows it again
        // only if it was the one that hid it, not when it is over another desktop.
        if over_video {
            crate::remote::hide_local_cursor();
        } else if self.remote_over_video {
            crate::remote::restore_local_cursor();
        }
        self.remote_over_video = over_video;
        let accent = to_hsla(th.accent);
        let muted = to_hsla(th.muted);
        // Pane width of the last frame: narrow panes leave out the shortcut
        // hints (⇧⌘C, ⇧⌘V), and the band wraps rather than spill over the
        // pane next to it.
        let band_w = r.viewport.lock().unwrap_or_else(|e| e.into_inner()).0;
        let hints = band_w == 0. || band_w >= 460.;
        let shortcut = |keys: &'static str| hints.then(|| div().text_size(px(11.)).text_color(muted).child(keys));
        let r_paste = r.clone();
        let red = to_hsla(th.ansi[1]);
        let tool = |id: &'static str, icon: &'static str, label: &'static str, on: bool| {
            crate::ui::toggle_btn(id, icon, Some(label.into()), on)
        };
        // Which part of the way is encrypted: a quiet shield when all of it,
        // a word when not.
        let encryption = r.encryption.lock().unwrap_or_else(|e| e.into_inner()).clone();
        let shield = encryption.summary().map(|tip| {
            use crate::remote::Encryption;
            let (color, word) = match &encryption {
                Encryption::EndToEnd(_) => (to_hsla(th.ansi[2]), None),
                Encryption::ToGateway(_) => (to_hsla(th.ansi[3]), Some(tr!("Partly encrypted"))),
                _ => (to_hsla(th.ansi[3]), Some(tr!("Not encrypted"))),
            };
            div()
                .id("remote-encryption")
                .flex_none()
                .h(px(26.))
                .px(px(6.))
                .flex()
                .items_center()
                .gap(px(6.))
                .text_size(px(12.))
                .text_color(muted)
                .child(crate::ui::icon("shield", 14., color))
                .children(word.filter(|_| hints))
                .tooltip(crate::ui::tooltip(tip))
        });
        let keys_tip = if self.screen_keys {
            tr!("Hide on-screen keys")
        } else {
            tr!("Show on-screen keys (F1–F12, Win, PrtSc…)")
        };
        // A band above the picture, so it never hides part of the desktop.
        let main_bar = div()
            .w_full()
            .min_h(px(36.))
            .py(px(5.))
            .px(px(8.))
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(4.))
            .overflow_hidden()
            .child(
                tool(
                    "remote-ocr",
                    "scan-text",
                    if ocr_busy { tr!("Reading…") } else { tr!("Copy text") },
                    ocr_mode,
                )
                .children(shortcut("⇧⌘C"))
                .when(ocr_busy, crate::ui::disabled)
                .on_click(cx.listener(|v, _, window, cx| {
                    if v.ocr_busy {
                        return;
                    }
                    v.ocr_mode = !v.ocr_mode;
                    v.ocr_drag = None;
                    if let Some(r) = v.active_remote() {
                        v.sync_remote_cursor(&r, window.mouse_position(), window.is_window_active(), cx);
                    }
                    window.focus(&v.focus);
                    cx.notify();
                })),
            )
            .when(!view_only, |d| {
                let paste = if typing_paste {
                    // As big as the tools beside it, in the color of what it stops.
                    div()
                        .id("remote-cancel-paste")
                        .flex_none()
                        .h(px(26.))
                        .px(px(8.))
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .rounded(px(6.))
                        .whitespace_nowrap()
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(crate::theme::tone_text(th.ansi[1], th))
                        .bg(red.opacity(0.14))
                        .cursor_pointer()
                        .hover(move |d| d.bg(red.opacity(0.20)))
                        .child(crate::ui::icon("close", 14., red))
                        .child(tr!("Stop pasting"))
                        .on_click(cx.listener(move |v, _, window, cx| {
                            Self::send_remote(&r_paste, RemoteInput::CancelType);
                            window.focus(&v.focus);
                            cx.notify();
                        }))
                } else {
                    tool("remote-paste", "clipboard", tr!("Paste"), false)
                        .children(shortcut("⇧⌘V"))
                        .on_click(cx.listener(move |v, _, window, cx| {
                            v.latched.clear();
                            v.type_clipboard_to_remote(&r_paste, cx);
                            window.focus(&v.focus);
                        }))
                };
                d.child(paste)
                    .child(crate::ui::vsep())
                    .child(
                        tool("remote-cad", "zap", tr!("Ctrl+Alt+Del"), false)
                            .tooltip(crate::ui::tooltip(tr!("Send Ctrl+Alt+Del to “{}”", self.origin)))
                            .on_click(cx.listener(|v, _, window, cx| {
                                window.focus(&v.focus);
                                v.ask_ctrl_alt_del(window, cx);
                            })),
                    )
                    .child(
                        tool("remote-keys", "keyboard", tr!("Keys"), self.screen_keys)
                            .tooltip(crate::ui::tooltip(keys_tip))
                            .on_click(cx.listener(|v, _, window, cx| {
                                v.screen_keys = !v.screen_keys;
                                v.latched.clear();
                                window.focus(&v.focus);
                                cx.notify();
                            })),
                    )
            })
            .child(div().flex_1())
            .children(shield)
            // The status bar has the switch: here it only says why Paste,
            // Ctrl+Alt+Del and Keys are gone, unless the bar is hidden.
            .map(|d| {
                if !crate::settings::get().show_status_bar {
                    d.child(
                        crate::ui::toggle_btn(
                            "remote-view-only",
                            if view_only { "lock" } else { "unlock" },
                            Some(if view_only {
                                tr!("View only").into()
                            } else {
                                tr!("Remote control").into()
                            }),
                            view_only,
                        )
                        .tooltip(crate::ui::tooltip("⇧⌘L"))
                        .on_click(cx.listener(|v, _, window, cx| {
                            v.toggle_input_lock(window, cx);
                            window.focus(&v.focus);
                        })),
                    )
                } else if view_only {
                    d.child(
                        div()
                            .id("remote-view-only")
                            .flex_none()
                            .px(px(6.))
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .text_size(px(12.))
                            .text_color(muted)
                            .child(crate::ui::icon("lock", 14., muted))
                            .child(tr!("View only"))
                            .tooltip(crate::ui::tooltip("⇧⌘L")),
                    )
                } else {
                    d
                }
            })
            .when(self.can_edit_profile(), |d| {
                d.child(
                    crate::ui::icon_btn("remote-edit", "sliders", 26., false)
                        .tooltip(crate::ui::tooltip(tr!("Edit connection…")))
                        .on_click(cx.listener(|v, _, _, cx| v.request_edit_profile(cx))),
                )
            });
        let toolbar = div()
            .id("remote-toolbar")
            .flex_none()
            .w_full()
            .flex()
            .flex_col()
            .bg(crate::theme::chrome_bg(th))
            .border_b_1()
            .border_color(crate::theme::hairline(th))
            .font_family(".SystemUIFont")
            .cursor(CursorStyle::Arrow)
            .on_hover(cx.listener(|v, &hovered, window, cx| {
                v.remote_toolbar_hovered = hovered;
                if let Some(r) = v.active_remote() {
                    v.sync_remote_cursor(&r, window.mouse_position(), window.is_window_active(), cx);
                }
                cx.notify();
            }))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Middle, |_, _, cx| cx.stop_propagation())
            .on_mouse_move(|_, _, cx| cx.stop_propagation())
            .child(main_bar)
            .when(self.screen_keys && !view_only, |d| {
                d.child(self.render_screen_keys(th, cx))
            });
        let hint = |id: &'static str, border: Hsla, mark: Option<(&'static str, Hsla)>, text: SharedString| {
            div().flex().justify_center().child(
                crate::ui::floating_pill(th)
                    .id(id)
                    .border_color(border)
                    .children(mark.map(|(name, color)| crate::ui::icon(name, 12., color)))
                    .child(div().one_line(text)),
            )
        };
        let quiet = crate::theme::hairline_strong(th);
        let ocr_hint = (ocr_active && self.clipboard_notice.is_none()).then(|| {
            hint(
                "ocr-hint",
                quiet,
                Some(("scan-text", accent)),
                tr!("Drag over text to copy · Esc to cancel").into(),
            )
        });
        // macOS prepares its text recognition the first time an app uses it.
        let ocr_slow = (self.ocr_slow && !ocr_active && !typing_paste && self.clipboard_notice.is_none()).then(|| {
            hint(
                "ocr-slow",
                quiet,
                Some(("scan-text", muted)),
                tr!("macOS is preparing text recognition · Only the first time").into(),
            )
        });
        // Where the clipboard is being typed, and how to stop it.
        let typing_hint = (typing_paste && !ocr_active && self.clipboard_notice.is_none()).then(|| {
            let amber = to_hsla(th.ansi[3]);
            hint(
                "typing-hint",
                amber.opacity(0.5),
                Some(("clipboard", amber)),
                tr!("Typing the clipboard into “{}”… · Esc to stop", self.origin).into(),
            )
        });
        // What an input method is composing: the desktop only gets the result.
        // Not a dead key waiting for its letter.
        let composing = self
            .marked
            .clone()
            .filter(|m| m.chars().any(char::is_alphanumeric) && !ocr_active)
            .map(|m| hint("composing", quiet, None, m.into()));
        let clipboard_notice = self.render_clipboard_notice(th).filter(|_| composing.is_none());
        let foot = pane_foot()
            .children(ocr_hint)
            .children(ocr_slow)
            .children(typing_hint)
            .children(composing)
            .children(clipboard_notice);
        div()
            .id("remote")
            .track_focus(&self.focus)
            .key_context("RemoteDesktop")
            .on_action(cx.listener(|v, _: &ToggleReadOnly, window, cx| v.toggle_input_lock(window, cx)))
            .on_hover(cx.listener(|v, &hovered, window, cx| {
                v.remote_hovered = hovered;
                if !hovered {
                    v.remote_toolbar_hovered = false;
                }
                if let Some(r) = v.active_remote() {
                    v.sync_remote_cursor(&r, window.mouse_position(), window.is_window_active(), cx);
                } else if v.remote_over_video {
                    v.remote_over_video = false;
                    crate::remote::restore_local_cursor();
                    cx.notify();
                }
            }))
            .on_key_down(cx.listener(Self::on_key))
            .on_key_up(cx.listener(Self::on_key_up))
            .on_modifiers_changed(cx.listener(|v, ev: &ModifiersChangedEvent, _, _| {
                if let Some(r) = v.active_remote() {
                    v.remote_modifiers(ev, &r);
                }
            }))
            .on_scroll_wheel(cx.listener(Self::on_scroll))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_down(MouseButton::Right, cx.listener(Self::on_mouse_down))
            .on_mouse_down(MouseButton::Middle, cx.listener(Self::on_mouse_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up(MouseButton::Right, cx.listener(Self::on_mouse_up))
            .on_mouse_up(MouseButton::Middle, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Right, cx.listener(Self::on_mouse_up))
            .on_mouse_up_out(MouseButton::Middle, cx.listener(Self::on_mouse_up))
            .size_full()
            .flex()
            .flex_col()
            .cursor(if ocr_active {
                CursorStyle::Crosshair
            } else if over_video {
                CursorStyle::None
            } else {
                CursorStyle::Arrow
            })
            .child(toolbar)
            .child(
                div()
                    .id("remote-video")
                    .relative()
                    .flex_1()
                    .min_h_0()
                    .w_full()
                    .bg(black())
                    .child(
                        canvas(
                            {
                                let (entity, r) = (entity.clone(), r.clone());
                                move |bounds, window, cx| {
                                    let scale = window.scale_factor();
                                    *r.viewport.lock().unwrap_or_else(|e| e.into_inner()) =
                                        (f32::from(bounds.size.width), f32::from(bounds.size.height), scale);
                                    let generation = r.generation.load(std::sync::atomic::Ordering::Relaxed);
                                    let cached = entity.read(cx).video.clone();
                                    if let Some((g, img)) = &cached
                                        && *g == generation
                                    {
                                        return Some(img.clone());
                                    }
                                    // New frame: upload it, free the previous one.
                                    let img = {
                                        let s = r.screen.lock().unwrap_or_else(|e| e.into_inner());
                                        if s.width == 0 || s.height == 0 {
                                            return None;
                                        }
                                        let buf = image::RgbaImage::from_raw(s.width, s.height, s.bgra.clone())?;
                                        Arc::new(RenderImage::new(vec![image::Frame::new(buf)]))
                                    };
                                    if let Some((_, old)) = cached {
                                        let _ = window.drop_image(old);
                                    }
                                    entity.update(cx, |v, _| v.video = Some((generation, img.clone())));
                                    Some(img)
                                }
                            },
                            move |bounds, img, window, cx| {
                                window.handle_input(&focus, ElementInputHandler::new(bounds, entity.clone()), cx);
                                let Some(img) = img else { return };
                                let isize = img.size(0);
                                let actual = rp.actual_size.load(std::sync::atomic::Ordering::Relaxed);
                                let image = (isize.width.0 as u32, isize.height.0 as u32);
                                let Some(picture) = Placement::new(bounds, image, actual) else {
                                    return;
                                };
                                let k = picture.scale();
                                let mouse = window.mouse_position();
                                let dest = picture.rect(mouse);
                                let ocr_drag = entity.read(cx).ocr_drag.filter(|d| d.dragged());
                                window.with_content_mask(Some(ContentMask { bounds }), |window| {
                                    let _ = window.paint_image(dest, Corners::default(), img, 0, false);
                                    if let Some(drag) = ocr_drag {
                                        window.paint_quad(quad(
                                            drag.rect(dest, k),
                                            px(3.),
                                            accent.opacity(0.18),
                                            px(1.5),
                                            accent,
                                            BorderStyle::Solid,
                                        ));
                                    }
                                });
                                let hide_remote_pointer = entity.update(cx, |v, cx| {
                                    v.picture = Some(picture);
                                    let want = v.wants_hidden_remote_cursor(&rp, mouse, window.is_window_active());
                                    if want != v.remote_over_video {
                                        v.remote_over_video = want;
                                        if want {
                                            crate::remote::hide_local_cursor();
                                        } else {
                                            crate::remote::restore_local_cursor();
                                        }
                                        cx.notify();
                                    }
                                    v.ocr_active() || v.remote_toolbar_hovered
                                });
                                // The remote pointer, where the mouse is.
                                let cursor = rp.cursor.lock().unwrap_or_else(|e| e.into_inner()).clone();
                                if cursor.is_none()
                                    && let Some((_, img)) = entity.update(cx, |v, _| v.cursor_img.take())
                                {
                                    let _ = window.drop_image(img);
                                }
                                if !hide_remote_pointer
                                    && !rp.view_only.load(std::sync::atomic::Ordering::Relaxed)
                                    && let Some(c) = cursor
                                    && dest.contains(&mouse)
                                {
                                    let cached = entity.read(cx).cursor_img.clone();
                                    let cimg = match cached {
                                        Some((g, i)) if g == c.generation => Some(i),
                                        old => {
                                            if let Some((_, o)) = old {
                                                let _ = window.drop_image(o);
                                            }
                                            // With a clear border, cut off below: scaled up, its edge
                                            // would show what lies next to it on the graphics card.
                                            let made = image::RgbaImage::from_raw(c.width, c.height, c.bgra.clone())
                                                .map(|b| {
                                                    let mut framed = image::RgbaImage::new(c.width + 2, c.height + 2);
                                                    image::imageops::replace(&mut framed, &b, 1, 1);
                                                    Arc::new(RenderImage::new(vec![image::Frame::new(framed)]))
                                                });
                                            entity.update(cx, |v, _| {
                                                v.cursor_img = made.clone().map(|i| (c.generation, i))
                                            });
                                            made
                                        }
                                    };
                                    if let Some(cimg) = cimg {
                                        let at =
                                            point(mouse.x - px(c.hot_x as f32 * k), mouse.y - px(c.hot_y as f32 * k));
                                        let csize = size(px(c.width as f32 * k), px(c.height as f32 * k));
                                        let bounds = Bounds::new(at, csize);
                                        window.with_content_mask(Some(ContentMask { bounds }), |window| {
                                            let framed = bounds.dilate(px(k));
                                            let _ = window.paint_image(framed, Corners::default(), cimg, 0, false);
                                        });
                                    }
                                }
                            },
                        )
                        .size_full(),
                    )
                    .child(foot),
            )
            .into_any_element()
    }
}

/// Writes the general pasteboard directly, since gpui's clipboard only
/// carries plain text: one item with both the text and its HTML.
mod pasteboard {
    use std::ffi::{CStr, c_char, c_void};

    type Id = *mut c_void;
    type Sel = *mut c_void;

    #[link(name = "AppKit", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
        fn objc_msgSend();
    }

    const NS_UTF8_STRING_ENCODING: usize = 4;

    fn sel(name: &CStr) -> Sel {
        unsafe { sel_registerName(name.as_ptr()) }
    }

    unsafe fn msg_id(obj: Id, sel: Sel) -> Id {
        let f: unsafe extern "C" fn(Id, Sel) -> Id = unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        unsafe { f(obj, sel) }
    }

    /// An autoreleased `NSString`, or null.
    unsafe fn ns_string(s: &str) -> Id {
        let cls = unsafe { objc_getClass(c"NSString".as_ptr()) };
        if cls.is_null() {
            return std::ptr::null_mut();
        }
        let obj = unsafe { msg_id(cls, sel(c"alloc")) };
        let init: unsafe extern "C" fn(Id, Sel, *const c_void, usize, usize) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        let obj = unsafe {
            init(
                obj,
                sel(c"initWithBytes:length:encoding:"),
                s.as_ptr().cast(),
                s.len(),
                NS_UTF8_STRING_ENCODING,
            )
        };
        if obj.is_null() {
            return obj;
        }
        unsafe { msg_id(obj, sel(c"autorelease")) }
    }

    /// `false` if the pasteboard did not take both.
    pub fn write_text_and_html(text: &str, html: &str) -> bool {
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let ok = write(board(c"generalPasteboard"), text, html);
            objc_autoreleasePoolPop(pool);
            ok
        }
    }

    unsafe fn board(which: &CStr) -> Id {
        let cls = unsafe { objc_getClass(c"NSPasteboard".as_ptr()) };
        if cls.is_null() {
            return std::ptr::null_mut();
        }
        unsafe { msg_id(cls, sel(which)) }
    }

    unsafe fn write(board: Id, text: &str, html: &str) -> bool {
        if board.is_null() {
            return false;
        }
        let strings = unsafe {
            [
                ns_string(text),
                ns_string("public.utf8-plain-text"),
                ns_string(html),
                ns_string("public.html"),
            ]
        };
        if strings.iter().any(|s| s.is_null()) {
            return false;
        }
        let clear: unsafe extern "C" fn(Id, Sel) -> isize =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        let set: unsafe extern "C" fn(Id, Sel, Id, Id) -> u8 =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        unsafe {
            clear(board, sel(c"clearContents"));
            let plain = set(board, sel(c"setString:forType:"), strings[0], strings[1]) != 0;
            let rich = set(board, sel(c"setString:forType:"), strings[2], strings[3]) != 0;
            plain && rich
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        unsafe fn read(board: Id, kind: &str) -> Option<String> {
            unsafe {
                let get: unsafe extern "C" fn(Id, Sel, Id) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
                let s = get(board, sel(c"stringForType:"), ns_string(kind));
                if s.is_null() {
                    return None;
                }
                let utf8: unsafe extern "C" fn(Id, Sel) -> *const c_char =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let p = utf8(s, sel(c"UTF8String"));
                (!p.is_null()).then(|| CStr::from_ptr(p).to_string_lossy().into_owned())
            }
        }

        /// On a private pasteboard, never the user's.
        #[test]
        fn one_copy_offers_plain_text_and_html() {
            unsafe {
                let pool = objc_autoreleasePoolPush();
                let board = board(c"pasteboardWithUniqueName");
                let (text, html) = ("日本 <b>\n👩‍👧", "<pre>日本 &lt;b&gt;\n👩‍👧</pre>");
                assert!(write(board, text, html));
                assert_eq!(read(board, "public.utf8-plain-text").as_deref(), Some(text));
                assert_eq!(read(board, "public.html").as_deref(), Some(html));
                // The next copy replaces both.
                assert!(write(board, "a", "<pre>a</pre>"));
                assert_eq!(read(board, "public.html").as_deref(), Some("<pre>a</pre>"));
                let release: unsafe extern "C" fn(Id, Sel) = std::mem::transmute(objc_msgSend as *const c_void);
                release(board, sel(c"releaseGlobally"));
                objc_autoreleasePoolPop(pool);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        FocusReport, Link, LinkSpan, MAX_LINK_ROWS, ON_CURRENT, ON_MATCH, ON_WORD, PendingClipboard, PendingPaste,
        PromptPhase, RowOverlays, SpansByRow, abbreviate_home, cell_axis, clear_sends_form_feed, display_uri,
        drag_scroll_lines, find_url, find_wrapped_url, format_paste_preview, has_hidden_chars, hash_row_overlays,
        is_safe_url, link_in, misleading_host, needs_redraw, paste_address, reconnect_key, url_host, whole_steps,
    };
    use crate::session::{GridSize, Session, SessionEvent};
    use crate::vt::{ScrollViewport, Search as VtSearch, ViewportSpan};

    struct NoResize;
    impl crate::session::Resizer for NoResize {
        fn resize(&self, _: GridSize, _: u16, _: u16) {}
    }

    /// A session of that size with `text` on its screen.
    fn screen(cols: u16, rows: u16, text: &str) -> Session {
        let s = Session::from_streams(
            GridSize { cols, rows },
            Box::new(std::io::empty()),
            Box::new(std::io::sink()),
            Box::new(NoResize),
        );
        s.write_to_screen(text);
        s
    }

    type Spans = Vec<(usize, usize, usize)>;

    fn link_on(s: &Session, row: usize, col: usize) -> Option<(String, Spans)> {
        link_in(&s.term.lock().unwrap(), row, col)
            .map(|l| (l.uri, l.spans.iter().map(|s| (s.row, s.start, s.end)).collect()))
    }

    /// An address the terminal wrapped is the whole one from any of its rows,
    /// underlined in each; a line break written by the program ends it.
    #[test]
    fn links_follow_soft_wrapped_rows() {
        let url = "https://example.com/a/long/path?with=a&query=1";
        let s = screen(20, 8, &format!("go to {url}. ok\r\nhttps://example.com/\r\nnext\r\n"));
        let spans = vec![(0, 6, 20), (1, 0, 20), (2, 0, 12)];
        for (row, col) in [(0, 6), (0, 19), (1, 0), (1, 10), (2, 0), (2, 11)] {
            assert_eq!(link_on(&s, row, col), Some((url.into(), spans.clone())), "{row},{col}");
        }
        for (row, col) in [(0, 0), (0, 5), (2, 12), (2, 14), (4, 0), (9, 0), (0, 20)] {
            assert_eq!(link_on(&s, row, col), None, "{row},{col}");
        }
        assert_eq!(
            link_on(&s, 3, 4),
            Some(("https://example.com/".into(), vec![(3, 0, 20)]))
        );
    }

    /// Also when part of it scrolled out of the viewport: only what is on
    /// screen is underlined, but the address is whole.
    #[test]
    fn links_reach_past_the_viewport() {
        let url = "https://example.com/a/long/path?with=a&query=1";
        let s = screen(20, 2, url);
        assert_eq!(link_on(&s, 0, 3), Some((url.into(), vec![(0, 0, 20), (1, 0, 6)])));
        s.term.lock().unwrap().scroll_viewport(ScrollViewport::Top);
        assert_eq!(link_on(&s, 1, 3), Some((url.into(), vec![(0, 0, 20), (1, 0, 20)])));
    }

    #[test]
    fn wrapped_links_with_wide_characters_and_osc8() {
        // «語» does not fit in the last column and goes to the next row.
        let url = "https://a.example/日本語/x";
        let s = screen(23, 4, url);
        assert_eq!(s.term.lock().unwrap().viewport_row_chars(1)[0], (0, '語'));
        let spans = vec![(0, 0, 23), (1, 0, 4)];
        for (row, col) in [(0, 0), (0, 18), (0, 19), (0, 22), (1, 0), (1, 1), (1, 3)] {
            assert_eq!(link_on(&s, row, col), Some((url.into(), spans.clone())), "{row},{col}");
        }

        let s = screen(20, 4, "\x1b]8;;https://real.example/\x1b\\bank.com\x1b]8;;\x1b\\ x");
        let link = link_in(&s.term.lock().unwrap(), 0, 3).unwrap();
        assert!(link.osc8 && link.uri == "https://real.example/" && link.text == "bank.com");
        assert_eq!(
            link.spans,
            [LinkSpan {
                row: 0,
                start: 0,
                end: 8
            }]
        );
        assert!(link.contains(0, 7) && !link.contains(0, 8) && !link.contains(1, 0));
    }

    /// The screen moves under a still pointer: the link to show is the one at
    /// the pointer's cell now, not whatever is where the old one started.
    #[test]
    fn a_still_pointer_gets_the_link_now_under_it() {
        let (a, b) = ("https://a.example/one/long/path/x", "https://b.example/");
        let s = screen(40, 3, &format!("see {a}\r\ngo  {b} and more\r\n"));
        // The pointer stays on row 0, column 30.
        assert_eq!(link_on(&s, 0, 30), Some((a.into(), vec![(0, 4, 37)])));
        s.write_to_screen("\r\n");
        assert_eq!(link_on(&s, 0, 30), None);
        assert_eq!(link_on(&s, 0, 4), Some((b.into(), vec![(0, 4, 22)])));
    }

    /// Text that never ends is neither read whole nor opened cut short.
    #[test]
    fn endless_links_are_refused() {
        let mut read = 0;
        let mut row = |r: i64| {
            read += 1;
            let text = if r == 0 {
                "https://a.example/"
            } else {
                "xxxxxxxxxxxxxxxxxx"
            };
            (r >= 0).then(|| (text.chars().enumerate().collect(), true))
        };
        assert_eq!(find_wrapped_url(1, 0, 18, &mut row), None);
        assert!(read <= MAX_LINK_ROWS + 5, "{read}");
    }

    /// Output in a hidden pane does not draw its window; anything else does.
    #[test]
    fn hidden_panes_do_not_draw_output() {
        let output = || SessionEvent::Wakeup;
        assert!(needs_redraw(&[output()], true));
        assert!(!needs_redraw(&[output(), output()], false));
        assert!(needs_redraw(&[output(), SessionEvent::Bell], false));
        assert!(needs_redraw(&[SessionEvent::Title("x".into())], false));
        assert!(needs_redraw(&[SessionEvent::Exited], false));
    }

    #[test]
    fn highlights_by_row_and_column() {
        let span = |row, start_col, end_col| ViewportSpan {
            row,
            start_col,
            end_col,
        };
        // Out of order, side by side, and past the last column.
        let words = [span(2, 0, 1), span(0, 3, 5), span(2, 8, 20)];
        let matches = [span(0, 4, 4), span(1, 0, 9), span(0, 7, 8)];
        let current = [span(0, 7, 8)];
        let (w, m, c) = (
            SpansByRow::new(&words),
            SpansByRow::new(&matches),
            SpansByRow::new(&current),
        );
        let covers = |spans: &[ViewportSpan], row, col| {
            spans
                .iter()
                .any(|s| s.row == row && (s.start_col..=s.end_col).contains(&col))
        };
        let mut hashes = std::collections::HashSet::new();
        for row in 0..4 {
            let ov = RowOverlays {
                words: w.row(row),
                matches: m.row(row),
                current: c.row(row),
                link: None,
            };
            let columns = ov.columns(10);
            assert_eq!(columns.len(), 10);
            for (col, flags) in columns.into_iter().enumerate() {
                assert_eq!(flags & ON_WORD != 0, covers(&words, row, col), "{row},{col}");
                assert_eq!(flags & ON_MATCH != 0, covers(&matches, row, col), "{row},{col}");
                assert_eq!(flags & ON_CURRENT != 0, covers(&current, row, col), "{row},{col}");
            }
            assert!(hashes.insert(hash_row_overlays(&ov)));
        }
    }

    /// Losing the window is both a blur and a deactivation: one report.
    #[test]
    fn focus_is_reported_once() {
        let mut f = FocusReport::default();
        assert!(f.due(true, 1, true));
        assert!(f.due(true, 1, false));
        assert!(!f.due(true, 1, false));
        assert!(f.due(true, 1, true));
        assert!(!f.due(true, 1, true));
        // Another connection, or the mode off and on again.
        assert!(f.due(true, 2, true));
        assert!(!f.due(false, 2, true));
        assert!(f.due(true, 2, true));
    }

    /// Left, then right, and left goes up first: each button is released by
    /// itself, and moves are reported with the first one still down.
    #[test]
    fn each_reported_button_is_released() {
        use gpui::MouseButton::{Left, Middle, Right};
        let mut held = super::ReportedButtons::default();
        assert!(held.is_empty() && held.first().is_none());
        held.press(Left);
        held.press(Right);
        held.press(Left);
        assert_eq!(held.first(), Some(Left));
        assert!(held.release(Left));
        assert!(!held.release(Left) && !held.release(Middle));
        assert_eq!(held.first(), Some(Right));
        assert!(held.release(Right) && held.is_empty());
        // Those whose release never came.
        held.press(Middle);
        held.press(Left);
        assert_eq!(held.take(), [Middle, Left]);
        assert!(held.is_empty());
    }

    #[test]
    fn slow_scrolling_adds_up() {
        let mut left = 0.0;
        let steps: Vec<i32> = (0..8).map(|_| whole_steps(&mut left, 0.25)).collect();
        assert_eq!(steps, [0, 0, 0, 1, 0, 0, 0, 1]);
        assert_eq!(whole_steps(&mut left, -2.5), -2);
        assert_eq!(left, -0.5);
    }

    #[test]
    fn selections_past_the_edge_scroll() {
        let lines = |y| drag_scroll_lines(y, 400.0, 16.0);
        for inside in [-5.0, 0.0, 200.0, 400.0, 405.0] {
            assert_eq!(lines(inside), 0, "{inside}");
        }
        assert_eq!((lines(-10.0), lines(410.0)), (-1, 1));
        assert!(lines(-120.0) < -2 && lines(520.0) > 2);
        assert_eq!((lines(-9000.0), lines(9000.0)), (-10, 10));
    }

    /// ⌘K types nothing into a password or a running program, and still
    /// clears what is above the cursor's line, wrapped or not.
    #[test]
    fn clearing_without_typing() {
        assert!(clear_sends_form_feed(false, PromptPhase::Unknown));
        assert!(clear_sends_form_feed(false, PromptPhase::Editing));
        assert!(!clear_sends_form_feed(false, PromptPhase::Running));
        assert!(!clear_sends_form_feed(true, PromptPhase::Unknown));

        let s = screen(10, 4, "1\r\n2\r\n3\r\n4\r\n5\r\nPassword: ab");
        let mut t = s.term.lock().unwrap();
        t.clear_above_cursor();
        assert_eq!(t.format_plain().trim_end(), "Password:\nab");
        assert_eq!(t.cursor_pos(), (2, 1));
        t.scroll_viewport(ScrollViewport::Top);
        assert!(!t.scrollbar().is_scrolled_up());
        // A full-screen program keeps its screen.
        t.vt_write(b"\x1b[?1049h\x1b[Htop\r\nrow");
        t.clear_above_cursor();
        assert_eq!(t.format_plain().trim_end(), "top\nrow");
    }

    #[test]
    fn clipboard_card_is_worked_out_once() {
        let p = PendingClipboard::new("añ\n  b\u{202e}".into(), 3);
        assert_eq!((p.count, p.preview.as_str(), p.epoch), (7, "añ b\\u{202E}", 3));
        assert_eq!(p.text, "añ\n  b\u{202e}");
        assert_eq!(PendingClipboard::new("x".repeat(9000), 0).preview.chars().count(), 80);
    }

    /// What a paste hides is shown and asked about, but not emoji.
    #[test]
    fn paste_shows_hidden_characters() {
        for (text, shown) in [
            ("ls \u{202e}fr- mr", "ls \\u{202E}fr- mr"),
            ("a\u{200b}b\u{200d}c", "a\\u{200B}b\\u{200D}c"),
            ("x\u{fe0f}", "x\\u{FE0F}"),
            ("👩\u{200d}x", "👩\\u{200D}x"),
            ("❤\u{fe0f}\u{fe0f}", "❤\u{fe0f}\\u{FE0F}"),
            ("ok\u{e0041}", "ok\\u{E0041}"),
        ] {
            assert!(has_hidden_chars(text), "{text:?}");
            assert_eq!(format_paste_preview(text), shown);
            let p = PendingPaste::new(text.into(), true, ("web".into(), String::new()));
            assert!(p.has_hidden && !p.has_escape);
        }
        for text in ["ls -la", "¡años! 日本語 العربية", "👩‍💻 👩🏽‍💻 ❤️ ❤️‍🔥 1️⃣ 🏳️‍🌈 ✔︎ 🇪🇸", "a\r\n\tb"]
        {
            assert!(!has_hidden_chars(text), "{text:?}");
        }
        assert_eq!(format_paste_preview("👩‍💻\r\n❤️"), "👩‍💻\n❤️");
    }

    /// Cells of 7.8 points, rounded to 8 pixels: the last columns still get
    /// their clicks, and what is outside the grid stays outside.
    #[test]
    fn mouse_positions_reach_the_last_cells() {
        let (exact, cell, cells, area) = (7.8_f32, 8, 100_u16, 785.0);
        for col in 0..cells {
            let (size, at) = cell_axis((f32::from(col) + 0.5) * exact, area, exact, cell, cells);
            assert_eq!((size, at as u32 / cell), (800, u32::from(col)));
        }
        // The space left past the last column.
        let (size, at) = cell_axis(784.0, area, exact, cell, cells);
        assert!(at < size as f32 && at as u32 / cell == 99);
        let (size, at) = cell_axis(900.0, area, exact, cell, cells);
        assert!(at > size as f32);
    }

    #[test]
    fn urls() {
        let row: Vec<char> = "ver https://ejemplo.com/a?b=1. y (http://x.io/p) fin".chars().collect();
        let (s, e, u) = find_url(&row, 8).unwrap();
        assert_eq!(u, "https://ejemplo.com/a?b=1");
        assert_eq!((s, e), (4, 4 + u.chars().count()));
        assert_eq!(find_url(&row, 40).unwrap().2, "http://x.io/p");
        assert!(find_url(&row, 1).is_none());
    }

    #[test]
    fn only_plain_web_and_mail_links_are_allowed() {
        for ok in [
            "https://example.com/a?b=1",
            "HTTP://EXAMPLE.com",
            "mailto:a@b.c",
            "https://ñandú.es/á",
        ] {
            assert!(is_safe_url(ok), "{ok}");
        }
        for bad in [
            "javascript:alert(1)",
            "file:///etc/passwd",
            "ssh://host",
            "x-apple.systempreferences:",
            "https://",
            "https:///path",
            "",
            "https://a.com/\u{1b}[31m",
            "https://a.com/\u{85}",
            "https://a.com/ b",
            "https://a.com/\u{202e}gpj.exe",
            "https://a\u{200b}pple.com",
            "\u{feff}https://a.com",
        ] {
            assert!(!is_safe_url(bad), "{bad:?}");
        }
    }

    #[test]
    fn destinations_are_shown_without_tricks() {
        assert_eq!(display_uri("https://a.com/x", 64), "https://a.com/x");
        assert_eq!(
            display_uri("https://a.com/\u{1b}[2J\u{7f}\u{202e}\u{9b}\n", 64),
            "https://a.com/␛[2J␡\\u{202E}\\u{009B}␊"
        );
        let long = format!("https://a.com/{}/end", "x".repeat(500));
        let shown = display_uri(&long, 60);
        assert_eq!(shown.chars().count(), 60);
        assert!(shown.starts_with("https://a.com/") && shown.contains('…') && shown.ends_with("/end"));
        // Escapes cannot push it past the limit either.
        assert_eq!(display_uri(&"\u{202e}".repeat(100), 40).chars().count(), 40);
    }

    #[test]
    fn link_text_that_names_another_address_is_noticed() {
        let evil = "https://evil.example/login";
        assert_eq!(
            misleading_host("https://bank.com/login", evil).as_deref(),
            Some("bank.com")
        );
        assert_eq!(
            misleading_host("go to www.Bank.com now", evil).as_deref(),
            Some("bank.com")
        );
        assert_eq!(misleading_host("(bank.com)", evil).as_deref(), Some("bank.com"));
        // The user part of a URL is not where it goes.
        assert_eq!(
            misleading_host("bank.com", "https://bank.com@evil.example/").as_deref(),
            Some("bank.com")
        );
        assert_eq!(
            misleading_host("bаnk.com", "https://bank.com").as_deref(),
            Some("bаnk.com")
        );
        for (text, uri) in [
            ("click here", evil),
            ("README.md", "https://github.com/x/README.md#a"),
            ("src/main.rs:12", "https://github.com/x/main.rs"),
            ("app.tar.gz", evil),
            ("v1.2", evil),
            ("bank.com", "https://www.bank.com/x"),
            ("bank.com", "https://online.bank.com:8443/x"),
            ("user@bank.com", "mailto:user@bank.com"),
        ] {
            assert_eq!(misleading_host(text, uri), None, "{text} → {uri}");
        }
        assert_eq!(url_host("https://u:p@Host.COM.:8080/x?y").as_deref(), Some("host.com"));
        assert_eq!(url_host("http://[::1]:80/").as_deref(), Some("::1"));
        assert_eq!(url_host("mailto:a@b.c"), None);

        let link = |text: &str, uri: &str| Link {
            spans: vec![LinkSpan {
                row: 0,
                start: 0,
                end: 1,
            }],
            uri: uri.into(),
            osc8: true,
            text: text.into(),
        };
        assert!(link("bank.com", "https://bank.com/").warning().is_none());
        let w = link("bank.com", evil).warning().unwrap();
        assert!(w.contains("evil.example") && w.contains("bank.com"), "{w}");
        // The owner of a long host stays visible.
        let long = format!("https://bank.com.{}evil.example/", "login.".repeat(20));
        let w = link("click", &long).warning().unwrap();
        assert!(w.ends_with("evil.example") && w.contains('…'), "{w}");
        assert!(!link("click", "file:///etc/passwd").allowed());
    }

    /// Stepping through matches walks upwards (older first), then down again.
    #[test]
    fn search_navigation() {
        let s = screen(40, 10, "uno error\r\ndos\r\ntres Error\r\ncuatro\r\n");
        let mut search = VtSearch::new(s.term.clone());
        search.set_needle("error");
        search.run();
        assert_eq!(search.total_matches(), 2);

        assert!(search.select_next());
        assert_eq!(search.selected_index(), Some(0)); // newest ("Error" on line 2)
        let cur1 = search
            .refresh(&s.term.lock().unwrap(), std::time::Duration::from_millis(50))
            .current;
        assert_eq!(cur1[0].row, 2);

        assert!(search.select_next());
        assert_eq!(search.selected_index(), Some(1)); // older ("error" on line 0)
        let cur2 = search
            .refresh(&s.term.lock().unwrap(), std::time::Duration::from_millis(50))
            .current;
        assert_eq!(cur2[0].row, 0);

        assert!(search.select_prev());
        assert_eq!(search.selected_index(), Some(0)); // back to line 2
        let cur3 = search
            .refresh(&s.term.lock().unwrap(), std::time::Duration::from_millis(50))
            .current;
        assert_eq!(cur3[0].row, 2);
    }

    /// A new query is looked at once before the bar is drawn (`set_query`).
    /// Setting it only searches the last lines: with its matches far up the
    /// history nothing is found until then, which is not the same as no
    /// results, and after it the newest match is there to select.
    #[test]
    fn a_new_search_is_looked_at_before_it_is_shown() {
        let s = screen(80, 3, "");
        s.term.lock().unwrap().set_scrollback_lines(10_000);
        s.write_to_screen(format!("uno error\r\n{}", "x\r\n".repeat(4000)));
        let mut search = VtSearch::new(s.term.clone());
        search.set_needle("error");
        search.select_next();
        assert_eq!((search.total_matches(), search.selected_index()), (0, None));
        let first = search.refresh(&s.term.lock().unwrap(), std::time::Duration::from_secs(5));
        assert!(!first.searching);
        assert!(search.select_next());
        assert_eq!((search.total_matches(), search.selected_index()), (1, Some(0)));
    }

    #[test]
    fn home_is_abbreviated() {
        let home = std::path::Path::new("/Users/ana");
        assert_eq!(abbreviate_home("/Users/ana", Some(home)), "~");
        assert_eq!(abbreviate_home("/Users/ana/", Some(home)), "~");
        assert_eq!(
            abbreviate_home("/Users/ana/src/cefiro-terminal", Some(home)),
            "~/src/cefiro-terminal"
        );
        assert_eq!(abbreviate_home("/Users/anabel", Some(home)), "/Users/anabel");
        assert_eq!(abbreviate_home("/tmp", Some(home)), "/tmp");
        assert_eq!(abbreviate_home("/tmp", None), "/tmp");
        assert_eq!(
            abbreviate_home("/Users/ana/x", Some(std::path::Path::new("/Users/ana/"))),
            "~/x"
        );
    }

    #[test]
    fn pending_paste_kinds() {
        let to = || ("web-1".into(), "ana@10.0.0.5".to_string());
        let p = PendingPaste::new("ls -la".into(), false, to());
        assert!(p.is_plain_line() && !p.has_escape && p.line_count == 1);
        assert_eq!(
            (p.dest_name.as_ref(), p.dest_address.as_str()),
            ("web-1", "ana@10.0.0.5")
        );
        assert!(!PendingPaste::new("ls -la\n".into(), false, to()).is_plain_line());
        let p = PendingPaste::new("a\nb\nc".into(), true, to());
        assert!(!p.is_plain_line() && p.line_count == 3);
        assert!(PendingPaste::new("x\x1b[201~y".into(), true, to()).has_escape);
    }

    #[test]
    fn paste_names_its_destination() {
        use crate::profiles::{Launch, LocalOpts};
        assert_eq!(paste_address(None), "This Mac");
        let local = Launch::Local(LocalOpts {
            shell: Some("/bin/zsh".into()),
            ..Default::default()
        });
        assert_eq!(paste_address(Some(&local)), "This Mac · /bin/zsh");
        let mut ssh = Launch::Ssh(crate::ssh::SshTarget {
            host: "10.0.0.5".into(),
            port: 22,
            user: "ana".into(),
            ..Default::default()
        });
        assert_eq!(paste_address(Some(&ssh)), "ana@10.0.0.5");
        let vpn = crate::gateway::Gateway {
            id: "gwa".into(),
            name: "Office VPN".into(),
            ..crate::gateway::Gateway::new_socks5()
        };
        let bastion = crate::gateway::Gateway {
            id: "gwb".into(),
            name: "Bastion".into(),
            via: Some(Box::new(vpn)),
            ..crate::gateway::Gateway::new_socks5()
        };
        ssh.set_gateway(Some(bastion));
        assert_eq!(paste_address(Some(&ssh)), "ana@10.0.0.5 · via Office VPN → Bastion");
    }

    #[test]
    fn dropped_link_keys() {
        let key = |s: &str| reconnect_key(&gpui::Keystroke::parse(s).unwrap());
        assert_eq!(key("r"), Some(true));
        assert_eq!(key("shift-r"), Some(true));
        assert_eq!(key("enter"), Some(true));
        assert_eq!(key("escape"), Some(false));
        for other in ["shift-enter", "shift-escape", "cmd-r", "ctrl-r", "alt-r", "x", "space"] {
            assert_eq!(key(other), None, "{other}");
        }
    }

    #[test]
    fn paste_preview_sanitizes_and_truncates() {
        assert_eq!(format_paste_preview("echo hi\x1b[201~"), "echo hi^[[201~");
        let many = "1\n2\n3\n4\n5\n6\n7\n8";
        let preview = format_paste_preview(many);
        assert!(preview.ends_with('…'));
        assert_eq!(preview.lines().count(), 6);
    }

    /// Control characters by the name each one has: DEL is ^?, not the ^_ of
    /// another, and a C1 control is its code, not the name of a C0 one.
    #[test]
    fn paste_preview_names_control_characters() {
        for (text, shown) in [
            ("a\x7fb", "a^?b"),
            ("\0\x03\x1f", "^@^C^_"),
            ("\x1b[2J", "^[[2J"),
            ("\u{9b}201~", "\\u{009B}201~"),
            ("\u{80}\u{85}\u{9f}", "\\u{0080}\\u{0085}\\u{009F}"),
            ("a\tb", "a\tb"),
            ("a\rb\r\nc", "a^M\nb\nc"),
        ] {
            assert_eq!(format_paste_preview(text), shown, "{text:?}");
        }
    }
}
