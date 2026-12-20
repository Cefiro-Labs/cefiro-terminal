//! Draws a `Session` (`libghostty-vt` via `GhosttyRenderState`) with incremental
//! dirty-row shaping cache, Kitty Graphics rendering, and forwards keyboard,
//! text input, mouse, focus and scroll events to it. When a remote link drops
//! it shows why in a band at the foot of the pane, with Reconnect / Close
//! buttons that send the same keys as the keyboard. A remote desktop (VNC,
//! RDP, Proxmox noVNC, TrueNAS VNC) is drawn under a toolbar band, and can be
//! switched to view-only while connected; a Proxmox or TrueNAS server pane
//! shows its dashboard instead. Reports what the status bar shows about the
//! pane (`PaneStatus`).

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::Arc;

use gpui::prelude::FluentBuilder;
use gpui::*;
use regex::Regex;

use crate::keys::{self, KeyAction};
use crate::menu::{Entry, context_menu};
use crate::profiles::Launch;
use crate::remote::{Input as RemoteInput, Mod, Remote};
use crate::session::{DownInfo, DownWait, GridSize, Session, SessionEvent};
use crate::settings::RightClick;
use crate::term_options::{Bell, TermOptions};
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{Rgb, Theme, to_hsla};
use crate::vt::sys;
use crate::vt::{
    CellWide, CompressionResult, CursorShape, ImageLayer, ImagePlacement, KeyEncoder, MouseEncoder, MouseShape,
    ProgressReport, ProgressState, RenderCursor, RenderDirty, RenderState, ScrollViewport, Search as VtSearch,
    Selection, SemanticPromptEvent, UnderlineKind, ViewportSpan,
};

const PADDING_X: f32 = 16.0;
const PADDING_Y: f32 = 12.0;
const MIN_FONT_SIZE: f32 = 8.0;
const MAX_FONT_SIZE: f32 = 36.0;
const ZOOM_STEP: f32 = 1.0;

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
    /// `Some` only while a remote desktop (VNC, RDP, Proxmox noVNC, TrueNAS
    /// VNC) is shown
    /// instead of the text grid: whether input to the desktop is blocked.
    pub view_only: Option<bool>,
    /// macOS Secure Keyboard Input is held by this pane (password prompt).
    pub secure_input: bool,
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ClipboardNotice {
    TooLong,
    /// Triggered by the user (e.g. right-click on a selection or OCR copy).
    Copied,
    /// Triggered by the program inside the terminal via OSC 52.
    ProgramCopied,
    /// OCR capture finished without detecting readable text.
    OcrNoText,
    /// Paste refused: the pane is read-only.
    PasteReadOnly,
    /// Paste refused: the connection is down (keys go to the reconnect prompt).
    PasteOffline,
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
}

pub struct TerminalView {
    session: Session,
    pub(crate) sftp_panel: Option<Entity<crate::sftp_panel::SftpPanel>>,
    focus: FocusHandle,
    scroll_accum: f32,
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
    /// Mouse button held down while reporting to the app (vim, htop...).
    reporting_button: Option<MouseButton>,
    selecting: bool,
    /// Selection anchor in screen coordinates (column, row incl. scrollback).
    /// Grid refs are untracked and go stale on the next write, so only the
    /// coordinates are kept between mouse events.
    sel_anchor: Option<(u16, u32)>,
    /// Initial word/line selection span in screen coordinates so dragging keeps
    /// the original double/triple-clicked span anchored.
    sel_init_span: Option<((u16, u32), (u16, u32))>,
    sel_kind: SelectionKind,
    sel_dragged: bool,
    search: Option<Search>,
    /// URL under the mouse while ⌘ is held.
    hover_link: Option<Link>,
    /// Context menu position, while open.
    menu: Option<Point<Pixels>>,
    /// Remote desktop: last uploaded frame and where it was drawn.
    video: Option<(u64, Arc<RenderImage>)>,
    video_rect: Option<Bounds<Pixels>>,
    /// The remote pointer image, uploaded (by its generation).
    cursor_img: Option<(u64, Arc<RenderImage>)>,
    remote_buttons: u8,
    /// Where the remote desktop last saw the pointer, to let go of the buttons
    /// there when the window or the pane stops being active.
    remote_pointer: Option<(u16, u16)>,
    remote_mods: Modifiers,
    /// Keys sent as key-down, to send their key-up.
    remote_keys: HashSet<String>,
    /// True while the pointer is hovering the remote desktop pane (not behind a modal).
    remote_hovered: bool,
    /// True while the pointer is hovering the floating remote toolbar.
    remote_toolbar_hovered: bool,
    /// True while the local macOS cursor is replaced with a transparent cursor over `video_rect`.
    remote_over_video: bool,
    /// Remote desktop OCR capture mode (`⇧⌘C` or toolbar button): next drag copies text via Vision.
    ocr_mode: bool,
    /// Active OCR drag rectangle in window coordinates `(start, end)`.
    ocr_drag: Option<(Point<Pixels>, Point<Pixels>)>,
    /// True while a background Vision OCR request is in flight.
    ocr_busy: bool,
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
    /// Owner token for balanced macOS Secure Keyboard Input tracking.
    secure_id: u64,
    /// True while Carbon Secure Keyboard Input is actively held by this pane.
    secure_input_on: bool,
    /// The profile this pane was opened from (`Session::profile_id`) is no
    /// longer saved: there is nothing to edit.
    profile_missing: bool,
    /// Proxmox Server/Cluster interactive dashboard (mounted when `Launch::Proxmox` has `ProxmoxMode::Server`).
    proxmox_browser: Option<Entity<crate::proxmox_view::ProxmoxView>>,
    /// TrueNAS server dashboard (mounted when `Launch::TrueNas` has `TrueNasMode::Server`).
    truenas_browser: Option<Entity<crate::truenas_view::TrueNasView>>,
    /// Last status sent with [`TerminalEvent::StatusChanged`].
    last_status: Option<StatusSig>,
    _window_subs: Vec<Subscription>,
    _entity_subs: Vec<Subscription>,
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
    line_count: usize,
    /// Who receives it: the pane's name and address, taken when the card
    /// opens so they cannot change under it.
    dest_name: SharedString,
    dest_address: String,
}

impl PendingPaste {
    fn new(text: String, bracketed: bool, (dest_name, dest_address): (SharedString, String)) -> Self {
        let normalized = text.replace("\r\n", "\n").replace('\r', "\n");
        PendingPaste {
            peers: Vec::new(),
            epoch: 0,
            has_escape: text.contains("\x1b[201~") || text.contains("\u{009b}201~"),
            line_count: normalized.lines().count().max(1),
            text,
            bracketed,
            dest_name,
            dest_address,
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
    _sub: Subscription,
}

#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    row: usize,
    start: usize,
    end: usize,
    uri: String,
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

/// Only allow safe web/mail URI schemes to be launched via macOS LaunchServices.
pub fn is_safe_url(uri: &str) -> bool {
    let trimmed = uri.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("https://").or_else(|| lower.strip_prefix("http://")) {
        let host = rest.split(['/', '?', '#']).next().unwrap_or("");
        !host.is_empty()
    } else if let Some(rest) = lower.strip_prefix("mailto:") {
        !rest.is_empty()
    } else {
        false
    }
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
            while end_i < row.len() && !row[end_i].1.is_whitespace() && !"<>\"'`|".contains(row[end_i].1) {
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

impl TerminalView {
    pub fn new(session: Session, title: impl Into<SharedString>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        cx.on_release(|view, cx| view.release_images(cx, None)).detach();
        let events = session.events.clone();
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
                    for ev in batch {
                        match ev {
                            SessionEvent::Wakeup => {}
                            SessionEvent::Bell => view.ring(cx),
                            SessionEvent::Title(t) => {
                                view.title = t.into();
                                cx.emit(TerminalEvent::TitleChanged);
                            }
                            SessionEvent::SetClipboard(text) => {
                                cx.write_to_clipboard(ClipboardItem::new_string(text));
                                view.show_clipboard_notice(ClipboardNotice::ProgramCopied, cx);
                            }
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
                                    view.running_cmd = Some((std::time::Instant::now(), command));
                                }
                                SemanticPromptEvent::CommandEnd { exit_code } => {
                                    if let Some((started, cmd)) = view.running_cmd.take() {
                                        let threshold = crate::settings::get().notify_command_secs;
                                        let elapsed = started.elapsed().as_secs();
                                        if threshold > 0 && elapsed >= threshold && !view.is_pane_focused {
                                            let heading = if cmd.is_empty() {
                                                view.title.as_ref()
                                            } else {
                                                cmd.as_str()
                                            };
                                            let dur = fmt_cmd_duration(elapsed);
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
                                    view.running_cmd = None;
                                    if view.programs.finish(view.is_pane_focused) {
                                        cx.emit(TerminalEvent::ProgressChanged);
                                    }
                                }
                                SemanticPromptEvent::InputStart => {}
                            },
                            SessionEvent::ZmodemPick => view.pick_zmodem_files(cx),
                            SessionEvent::Exited => {
                                view.pending_paste = None;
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
                        view.video_rect = None;
                    }
                    view.sync_status(cx);
                    cx.notify();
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
                let view = cx.new(|cx| crate::proxmox_view::ProxmoxView::new(target, link, window, cx));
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
        let truenas_browser = match &session.launch {
            Some(Launch::TrueNas(t)) if t.mode == crate::truenas::TrueNasMode::Server => {
                let target = t.clone();
                let link = session.link.clone();
                let view = cx.new(|cx| crate::truenas_view::TrueNasView::new(target, link, window, cx));
                let sub = cx.subscribe(&view, |_, _, ev: &crate::truenas_view::TrueNasViewEvent, cx| match ev {
                    crate::truenas_view::TrueNasViewEvent::OpenMachine { target, in_split } => {
                        let title = Some(target.label());
                        cx.emit(TerminalEvent::OpenLaunch {
                            launch: Box::new(Launch::TrueNas(target.as_ref().clone())),
                            title,
                            in_split: *in_split,
                        });
                    }
                    crate::truenas_view::TrueNasViewEvent::ProfilesChanged => {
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
            truenas_browser,
            last_status: None,
            _window_subs: window_subs,
            _entity_subs: entity_subs,
            scroll_accum: 0.0,
            origin: title.clone(),
            title,
            exited: false,
            marked: None,
            grid_origin: Point::default(),
            grid_size_px: Size::default(),
            metrics: None,
            reporting_button: None,
            selecting: false,
            sel_anchor: None,
            sel_init_span: None,
            sel_kind: SelectionKind::Simple,
            sel_dragged: false,
            search: None,
            hover_link: None,
            menu: None,
            video: None,
            video_rect: None,
            cursor_img: None,
            remote_buttons: 0,
            remote_pointer: None,
            remote_mods: Modifiers::default(),
            remote_keys: Default::default(),
            remote_hovered: false,
            remote_toolbar_hovered: false,
            remote_over_video: false,
            ocr_mode: false,
            ocr_drag: None,
            ocr_busy: false,
            words,
            words_visible: Vec::new(),
            flash_until: None,
            clipboard_notice: None,
            exit_hold: false,
            render_state: RenderState::new(),
            key_encoder: KeyEncoder::new(),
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
            secure_id,
            secure_input_on: false,
            profile_missing: false,
            _events: task,
            _compress: compress,
        }
    }

    /// Report focus gained/lost when the running program enabled DEC mode 1004.
    fn send_focus(&self, focused: bool) {
        if self.active_remote().is_some() {
            return;
        }
        let wants = self
            .session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .mode(sys::GHOSTTY_MODE_FOCUS_EVENT);
        if wants && let Some(seq) = crate::vt::encode_focus(focused) {
            self.session.write(seq);
        }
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
            ClipboardNotice::Copied => std::time::Duration::from_millis(1200),
            ClipboardNotice::ProgramCopied
            | ClipboardNotice::TooLong
            | ClipboardNotice::OcrNoText
            | ClipboardNotice::PasteReadOnly
            | ClipboardNotice::PasteOffline => std::time::Duration::from_millis(1800),
        };
        let until = std::time::Instant::now() + d;
        self.clipboard_notice = Some((until, kind));
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(d).await;
            let _ = this.update(cx, |v, cx| {
                if v.clipboard_notice == Some((until, kind)) {
                    v.clipboard_notice = None;
                    cx.notify();
                }
            });
        })
        .detach();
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
    fn pick_zmodem_files(&mut self, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: true,
            prompt: Some(tr!("Send with Zmodem").into()),
        });
        cx.spawn(async move |this, cx| {
            let files = rx.await.ok().and_then(|r| r.ok()).flatten();
            let _ = this.update(cx, |v, _| v.session.zmodem_answer(files));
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

    pub fn toggle_read_only(&mut self, cx: &mut Context<Self>) {
        self.read_only = !self.read_only;
        if self.read_only {
            if let Some(group) = self.broadcast.upgrade() {
                group.stopped.set(true);
            }
            self.pending_paste = None;
            self.marked = None;
        }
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
            is_remote_desktop: desktop.is_some(),
            is_proxmox: kind == crate::profiles::KindTag::Proxmox,
            is_dashboard: self.proxmox_browser.is_some() || self.truenas_browser.is_some(),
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
        r.view_only.store(on, std::sync::atomic::Ordering::Relaxed);
        if on {
            // Leave nothing typing or held down on the desktop.
            if r.typing_paste.load(std::sync::atomic::Ordering::Relaxed) {
                Self::send_remote(r, RemoteInput::CancelType);
            }
            self.release_remote_input();
        }
        self.sync_remote_cursor(r, window.mouse_position(), window.is_window_active(), cx);
        self.sync_status(cx);
        cx.notify();
    }

    /// Paste the clipboard through the confirmation card, whatever it holds
    /// (a plain ⌘V only asks for multi-line or unsafe text). Does nothing on
    /// a remote desktop, nor (saying why) in read-only mode or while the
    /// link is down.
    pub fn paste_with_preview(&mut self, _window: &mut Window, cx: &mut Context<Self>) {
        if self.active_remote().is_some() || self.paste_blocked(cx) {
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
                view.is_pane_focused = active;
                if active && view.programs.seen() {
                    cx.emit(TerminalEvent::ProgressChanged);
                }
                view.send_focus(true);
                view.sync_secure_input(active);
                view.sync_status(cx);
                cx.notify();
            }),
            cx.on_blur(focus, window, |view, _, cx| {
                view.is_pane_focused = false;
                view.mouse_hidden = false;
                view.ocr_drag = None;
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
                    view.release_remote_input();
                    if view.remote_over_video {
                        view.remote_over_video = false;
                        crate::remote::restore_local_cursor();
                    }
                }
                let focused_here = active && view.focus.is_focused(window);
                view.is_pane_focused = focused_here;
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
        self._window_subs = Self::bind_window_subs(&self.focus, window, cx);
        let active = window.is_window_active() && self.focus.is_focused(window);
        self.is_pane_focused = active;
        self.sync_secure_input(active);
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
        let rect = self.video_rect?;
        let (w, h) = {
            let s = r.screen.lock().unwrap_or_else(|e| e.into_inner());
            (s.width, s.height)
        };
        let rw = f32::from(rect.size.width);
        let rh = f32::from(rect.size.height);
        if w == 0 || h == 0 || rw <= 0.0 || rh <= 0.0 {
            return None;
        }
        if !clamp && !rect.contains(&pos) {
            return None;
        }
        let x = f32::from(pos.x - rect.origin.x) / rw * w as f32;
        let y = f32::from(pos.y - rect.origin.y) / rh * h as f32;
        Some((x.clamp(0.0, w as f32 - 1.0) as u16, y.clamp(0.0, h as f32 - 1.0) as u16))
    }

    fn remote_point(&self, r: &Remote, pos: Point<Pixels>) -> Option<(u16, u16)> {
        self.remote_point_opt(r, pos, false)
    }

    fn remote_mouse(&mut self, r: &Remote, pos: Point<Pixels>) {
        if let Some((x, y)) = self.remote_point(r, pos) {
            self.remote_pointer = Some((x, y));
            Self::send_remote(
                r,
                RemoteInput::Mouse {
                    x,
                    y,
                    buttons: self.remote_buttons,
                },
            );
        }
    }

    fn wants_hidden_remote_cursor(&self, r: &Remote, pos: Point<Pixels>, active: bool) -> bool {
        active
            && self.remote_hovered
            && !self.remote_toolbar_hovered
            && !self.ocr_mode
            && self.ocr_drag.is_none()
            && !r.view_only.load(std::sync::atomic::Ordering::Relaxed)
            && !r.default_pointer.load(std::sync::atomic::Ordering::Relaxed)
            && self.video_rect.is_some_and(|rect| rect.contains(&pos))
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
        Self::send_remote(r, RemoteInput::TypeText(t));
        cx.notify();
    }

    /// Crop the selected region of the remote framebuffer and run macOS Vision
    /// text recognition on a background thread, copying recognized text.
    fn finish_ocr_drag(&mut self, r: &Remote, start: Point<Pixels>, end: Point<Pixels>, cx: &mut Context<Self>) {
        let Some(rect) = self.video_rect else {
            return;
        };
        let rw = f32::from(rect.size.width);
        let rh = f32::from(rect.size.height);
        if rw <= 0.0 || rh <= 0.0 {
            return;
        }
        let lx0 = f32::from(start.x.min(end.x) - rect.origin.x).clamp(0.0, rw);
        let ly0 = f32::from(start.y.min(end.y) - rect.origin.y).clamp(0.0, rh);
        let lx1 = f32::from(start.x.max(end.x) - rect.origin.x).clamp(0.0, rw);
        let ly1 = f32::from(start.y.max(end.y) - rect.origin.y).clamp(0.0, rh);
        if lx1 - lx0 < 4.0 || ly1 - ly0 < 4.0 {
            return;
        }
        let cropped = {
            let s = r.screen.lock().unwrap_or_else(|e| e.into_inner());
            if s.width == 0 || s.height == 0 {
                None
            } else {
                let sx = ((lx0 / rw) * s.width as f32).floor().clamp(0.0, (s.width - 1) as f32) as u32;
                let sy = ((ly0 / rh) * s.height as f32).floor().clamp(0.0, (s.height - 1) as f32) as u32;
                let sx2 = ((lx1 / rw) * s.width as f32).ceil().clamp(0.0, s.width as f32) as u32;
                let sy2 = ((ly1 / rh) * s.height as f32).ceil().clamp(0.0, s.height as f32) as u32;
                s.crop_rgba(sx, sy, sx2.saturating_sub(sx), sy2.saturating_sub(sy))
            }
        };
        let Some((cw, ch, rgba)) = cropped else {
            self.show_clipboard_notice(ClipboardNotice::OcrNoText, cx);
            return;
        };
        self.ocr_busy = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            let result = cx
                .background_executor()
                .spawn(async move { crate::remote::recognize_text_rgba(cw, ch, &rgba) })
                .await;
            let _ = this.update(cx, |v, cx| {
                v.ocr_busy = false;
                match result {
                    Ok(text) if !text.trim().is_empty() => {
                        cx.write_to_clipboard(ClipboardItem::new_string(text));
                        v.show_clipboard_notice(ClipboardNotice::Copied, cx);
                    }
                    _ => {
                        v.show_clipboard_notice(ClipboardNotice::OcrNoText, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn render_clipboard_notice(&self, bottom: Pixels, th: &Theme) -> Option<AnyElement> {
        let (_, kind) = self.clipboard_notice?;
        let (icon_name, icon_color, text) = match kind {
            ClipboardNotice::Copied => ("check", to_hsla(th.ansi[2]), tr!("Copied to clipboard")),
            ClipboardNotice::ProgramCopied => ("check", to_hsla(th.ansi[2]), tr!("Copied to clipboard by the program")),
            ClipboardNotice::TooLong => (
                "alert",
                to_hsla(th.ansi[3]),
                tr!("Paste up to 10,000 characters at a time."),
            ),
            ClipboardNotice::OcrNoText => ("scan-text", to_hsla(th.muted), tr!("No text found")),
            ClipboardNotice::PasteReadOnly => ("lock", to_hsla(th.ansi[3]), tr!("Read-only: paste blocked")),
            ClipboardNotice::PasteOffline => ("alert", to_hsla(th.ansi[1]), tr!("Disconnected: paste blocked")),
        };
        Some(
            div()
                .absolute()
                .bottom(bottom)
                .left_0()
                .right_0()
                .flex()
                .justify_center()
                .child(
                    div()
                        .id("clipboard-notice")
                        .px(px(10.))
                        .h(px(26.))
                        .flex()
                        .items_center()
                        .gap(px(5.))
                        .rounded_full()
                        .bg(crate::theme::surface_elevated(th))
                        .border_1()
                        .border_color(crate::theme::hairline_strong(th))
                        .shadow_md()
                        .font_family(".SystemUIFont")
                        .text_size(px(11.5))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(to_hsla(th.foreground))
                        .child(crate::ui::icon(icon_name, 12., icon_color))
                        .child(text),
                )
                .into_any_element(),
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
        if m.platform && r.cmd_as_ctrl.load(std::sync::atomic::Ordering::Relaxed) && !cefiro_terminal_shortcut(k) {
            if k.key == "v"
                && (r.offer_clipboard.load(std::sync::atomic::Ordering::Relaxed)
                    || r.clipboard_sync.load(std::sync::atomic::Ordering::Relaxed))
                && let Some(t) = cx.read_from_clipboard().and_then(|c| c.text())
            {
                Self::send_remote(r, RemoteInput::Clipboard(t.to_string()));
            }
            Self::send_remote(
                r,
                RemoteInput::Modifier {
                    which: Mod::Control,
                    down: true,
                },
            );
            for down in [true, false] {
                Self::send_remote(
                    r,
                    RemoteInput::Key {
                        key: k.key.clone(),
                        down,
                    },
                );
            }
            Self::send_remote(
                r,
                RemoteInput::Modifier {
                    which: Mod::Control,
                    down: false,
                },
            );
            cx.stop_propagation();
            return;
        }
        if m.platform {
            if k.key == "v" {
                if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) {
                    if r.clipboard_sync.load(std::sync::atomic::Ordering::Relaxed) {
                        Self::send_remote(r, RemoteInput::Clipboard(t.to_string()));
                        Self::send_remote(
                            r,
                            RemoteInput::Modifier {
                                which: Mod::Control,
                                down: true,
                            },
                        );
                        for down in [true, false] {
                            Self::send_remote(r, RemoteInput::Key { key: "v".into(), down });
                        }
                        Self::send_remote(
                            r,
                            RemoteInput::Modifier {
                                which: Mod::Control,
                                down: false,
                            },
                        );
                    } else {
                        self.type_clipboard_to_remote(r, cx);
                    }
                }
                cx.stop_propagation();
            }
            return;
        }
        if self.marked.is_some() {
            return;
        }
        if !m.control && !m.alt && k.key == "space" {
            return;
        }
        let special = k.key.chars().count() > 1;
        if !special && !m.control {
            return;
        }
        if m.alt {
            Self::send_remote(
                r,
                RemoteInput::Modifier {
                    which: Mod::Alt,
                    down: true,
                },
            );
        }
        Self::send_remote(
            r,
            RemoteInput::Key {
                key: k.key.clone(),
                down: true,
            },
        );
        if !ev.is_held {
            self.remote_keys.insert(k.key.clone());
        }
        if m.alt {
            Self::send_remote(
                r,
                RemoteInput::Key {
                    key: k.key.clone(),
                    down: false,
                },
            );
            Self::send_remote(
                r,
                RemoteInput::Modifier {
                    which: Mod::Alt,
                    down: false,
                },
            );
            self.remote_keys.remove(&k.key);
        }
        cx.stop_propagation();
    }

    /// Let go of every key and modifier held on the remote desktop.
    fn release_remote_input(&mut self) {
        let Some(r) = self.session.remote.clone() else { return };
        for key in self.remote_keys.drain() {
            Self::send_remote(&r, RemoteInput::Key { key, down: false });
        }
        for (held, which) in [
            (self.remote_mods.shift, Mod::Shift),
            (self.remote_mods.control, Mod::Control),
        ] {
            if held {
                Self::send_remote(&r, RemoteInput::Modifier { which, down: false });
            }
        }
        self.remote_mods = Modifiers::default();
        if self.remote_buttons != 0 {
            self.remote_buttons = 0;
            if let Some((x, y)) = self.remote_pointer {
                Self::send_remote(&r, RemoteInput::Mouse { x, y, buttons: 0 });
            }
        }
    }

    fn on_key_up(&mut self, ev: &KeyUpEvent, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(r) = self.active_remote() {
            if self.remote_keys.remove(&ev.keystroke.key) {
                Self::send_remote(
                    &r,
                    RemoteInput::Key {
                        key: ev.keystroke.key.clone(),
                        down: false,
                    },
                );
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

    /// Shift and Ctrl follow the local keys (Alt only around special keys,
    /// so ⌥-typed symbols like @ arrive as text); not while only watching.
    fn remote_modifiers(&mut self, m: Modifiers, r: &Remote) {
        if r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
            return;
        }
        for (old, new, which) in [
            (self.remote_mods.shift, m.shift, Mod::Shift),
            (self.remote_mods.control, m.control, Mod::Control),
        ] {
            if old != new {
                Self::send_remote(r, RemoteInput::Modifier { which, down: new });
            }
        }
        self.remote_mods = m;
    }

    // ---- search --------------------------------------------------------------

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
        let sub = cx.subscribe_in(&input, window, |v, input, ev: &InputEvent, window, cx| {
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
        });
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
        for _ in 0..index {
            self.search_step(true);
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
        s.has_needle = !text.is_empty();
        s.engine.set_needle(text);
        if s.has_needle {
            self.search_step(true);
        }
        self.invalidate_all_rows();
    }

    /// Jump to the next match: `older == true` moves upward into history, `false` downward.
    fn search_step(&mut self, older: bool) {
        let Some(s) = self.search.as_mut() else { return };
        if !s.has_needle {
            return;
        }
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
        let term = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
        if row >= term.rows() as usize || col >= term.cols() as usize {
            return None;
        }
        if let Some((start, end, uri)) = term.osc8_link_at(col as u16, row as u16) {
            return is_safe_url(&uri).then_some(Link { row, start, end, uri });
        }
        let chars = term.viewport_row_chars(row as u16);
        find_url_cols(&chars, col).map(|(start, end, uri)| Link { row, start, end, uri })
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
        if let Some(link) = self.hover_link.clone().or_else(|| {
            let (row, col) = self.cell_at(pos)?;
            self.link_at(row, col)
        }) {
            let (u1, u2) = (link.uri.clone(), link.uri.clone());
            if is_safe_url(&u1) {
                entries.push(Entry::item(tr!("Open link"), move |_, cx| cx.open_url(&u1)));
            }
            entries.push(Entry::item(tr!("Copy link"), move |_, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(u2.clone()))
            }));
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
            Entry::item(tr!("Clear Buffer"), act(|v, _, cx| v.clear(cx)))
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
        self.session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clear_history();
        self.input(b"\x0c".to_vec());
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
                    keys::encode(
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
        if !peers.is_empty() || crate::vt::paste_needs_confirm(&text, bracketed) {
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
            // destination or bracketed-paste mode changed during preview.
            if self.paste_peers(cx) != p.peers {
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
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(to_hsla(th.foreground))
                    .child(tr!("Destination: {dest_label}", dest_label = p.dest_name)),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_family(crate::theme::mono_font())
                    .text_size(px(11.5))
                    .text_color(to_hsla(th.muted))
                    .child(p.dest_address.clone()),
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
                    .gap(px(10.))
                    .rounded(px(12.))
                    .bg(crate::theme::surface_elevated(th))
                    .border_1()
                    .border_color(crate::theme::hairline_strong(th))
                    .shadow_lg()
                    .font_family(".SystemUIFont")
                    .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                    .child(
                        div()
                            .text_size(px(14.))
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
                            .p(px(10.))
                            .rounded(px(7.))
                            .bg(to_hsla(th.background))
                            .border_1()
                            .border_color(crate::theme::hairline(th))
                            .font_family(crate::theme::mono_font())
                            .text_size(px(11.5))
                            .line_height(px(16.))
                            .text_color(to_hsla(th.foreground))
                            .child(preview),
                    )
                    .child(
                        div()
                            .pt(px(2.))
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
                                    if p.has_escape {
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
            (DownWait::AutoRetry, _) => crate::i18n::tr(crate::session::AUTO_RECONNECT_HINT).into(),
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
                .px(px(14.))
                .py(px(8.))
                .flex()
                .items_center()
                .gap(px(10.))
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
                .child(crate::ui::icon(icon_name, 15., tone))
                .child(
                    div()
                        .id("incident-text")
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(1.))
                        .when(!info.reason.is_empty(), |d| {
                            d.tooltip(crate::ui::tooltip(info.reason.clone()))
                        })
                        .child(
                            div()
                                .flex()
                                .min_w_0()
                                .text_size(px(12.5))
                                .child(
                                    div()
                                        .flex_shrink_0()
                                        .max_w(relative(0.75))
                                        .truncate()
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .text_color(to_hsla(th.foreground))
                                        .child(title),
                                )
                                .children(route.map(|r| {
                                    div()
                                        .flex_1()
                                        .min_w_0()
                                        .truncate()
                                        .text_color(to_hsla(th.muted))
                                        .child(r)
                                })),
                        )
                        .child(
                            div()
                                .truncate()
                                .text_size(px(11.5))
                                .text_color(to_hsla(th.muted))
                                .child(body),
                        ),
                )
                .child(actions.flex_none().flex().items_center().gap(px(8.)))
                .into_any_element(),
        )
    }

    fn copy(&mut self, cx: &mut Context<Self>) {
        let text = self
            .session
            .term
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .selection_to_string();
        if let Some(text) = text
            && !text.is_empty()
        {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
        }
    }

    /// Copy the active selection to the clipboard and clear it; returns `true`
    /// when non-empty text was copied.
    fn copy_and_clear_selection(&mut self, cx: &mut Context<Self>) -> bool {
        let text = {
            let mut t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            let text = t.selection_to_string().filter(|s| !s.is_empty());
            if text.is_some() {
                t.set_selection(None);
            }
            text
        };
        if let Some(text) = text {
            cx.write_to_clipboard(ClipboardItem::new_string(text));
            cx.notify();
            true
        } else {
            false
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
        let any_pressed = self.reporting_button.is_some();
        let encoded = {
            let t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            let sgr_pixels = t.mode(sys::ghostty_mode_new(1016, false));
            let (rel_x, rel_y) = if sgr_pixels {
                (raw_x * m.scale, raw_y * m.scale)
            } else {
                // Compensate for rounding `cell_w`/`cell_h` to u32 so cell coordinates match hit-testing.
                (raw_x * (cell_w as f32 / exact_w), raw_y * (cell_h as f32 / exact_h))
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
            if ev.button == MouseButton::Left
                && (self.ocr_mode || ev.modifiers.alt)
                && self.video_rect.is_some_and(|rect| rect.contains(&ev.position))
            {
                self.ocr_drag = Some((ev.position, ev.position));
                self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
                cx.notify();
                return;
            }
            self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
            if r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            if (r.clipboard_sync.load(std::sync::atomic::Ordering::Relaxed)
                || r.offer_clipboard.load(std::sync::atomic::Ordering::Relaxed))
                && let Some(t) = cx.read_from_clipboard().and_then(|c| c.text())
            {
                Self::send_remote(&r, RemoteInput::Clipboard(t.to_string()));
            }
            self.remote_buttons |= Self::button_bit(ev.button);
            self.remote_mouse(&r, ev.position);
            return;
        }
        let Some((row, col)) = self.cell_at(ev.position) else {
            return;
        };
        if ev.button == MouseButton::Left
            && ev.modifiers.platform
            && let Some(link) = self.link_at(row, col)
            && is_safe_url(&link.uri)
        {
            cx.open_url(&link.uri);
            return;
        }
        if ev.button == MouseButton::Right {
            // Shift+right-click or Cmd+right-click always opens the context menu,
            // even in Copy/Paste mode or when an app captures mouse events.
            if ev.modifiers.shift || ev.modifiers.platform {
                self.menu = Some(ev.position);
                cx.notify();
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
                    RightClick::Menu => {
                        self.menu = Some(ev.position);
                        cx.notify();
                    }
                }
                return;
            }
        }
        if self.wants_mouse(&ev.modifiers) {
            if let Some(btn) = Self::ghostty_button(ev.button) {
                self.reporting_button = Some(ev.button);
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
        self.sel_anchor = t
            .viewport_grid_ref(col as u16, row as u16)
            .and_then(|r| t.grid_ref_to_screen(&r));
        self.sel_init_span = match kind {
            SelectionKind::Word => t
                .select_word(col as u16, row as u16)
                .and_then(|sel| Some((t.grid_ref_to_screen(&sel.0.start)?, t.grid_ref_to_screen(&sel.0.end)?))),
            SelectionKind::Line => t
                .select_line(col as u16, row as u16)
                .and_then(|sel| Some((t.grid_ref_to_screen(&sel.0.start)?, t.grid_ref_to_screen(&sel.0.end)?))),
            SelectionKind::Simple | SelectionKind::Block => {
                t.set_selection(None);
                None
            }
        };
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
            if let Some((start, _)) = self.ocr_drag {
                self.ocr_drag = Some((start, ev.position));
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
            self.link_at(row, col)
        } else {
            None
        };
        if link != self.hover_link {
            self.hover_link = link;
            cx.notify();
        }
        if let Some(button) = self.reporting_button {
            let btn = Self::ghostty_button(button);
            self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_MOTION, btn, ev.position, &ev.modifiers);
            return;
        }
        if ev.pressed_button.is_none() && self.wants_mouse(&ev.modifiers) {
            self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_MOTION, None, ev.position, &ev.modifiers);
            return;
        }
        if self.selecting && ev.pressed_button == Some(MouseButton::Left) {
            let mut t = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(end_ref) = t.viewport_grid_ref(col as u16, row as u16) {
                let end_screen = t.grid_ref_to_screen(&end_ref);
                let anchor_coords = match (self.sel_init_span, end_screen) {
                    (Some((s0, e0)), Some(cur))
                        if matches!(self.sel_kind, SelectionKind::Word | SelectionKind::Line) =>
                    {
                        if (cur.1, cur.0) < (s0.1, s0.0) {
                            Some(e0)
                        } else {
                            Some(s0)
                        }
                    }
                    _ => self.sel_anchor,
                };
                if let Some(anchor) = anchor_coords.and_then(|(x, y)| t.screen_grid_ref(x, y)) {
                    if anchor != end_ref {
                        self.sel_dragged = true;
                    }
                    if self.sel_dragged {
                        let sel = Selection(sys::GhosttySelection {
                            start: anchor,
                            end: end_ref,
                            rectangle: self.sel_kind == SelectionKind::Block,
                        });
                        t.set_selection(Some(&sel));
                    }
                }
            }
            drop(t);
            cx.notify();
        }
    }

    fn on_mouse_up(&mut self, ev: &MouseUpEvent, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(r) = self.active_remote() {
            if ev.button == MouseButton::Left
                && let Some((start, end)) = self.ocr_drag.take()
            {
                self.ocr_mode = false;
                self.finish_ocr_drag(&r, start, end, cx);
                self.sync_remote_cursor(&r, ev.position, window.is_window_active(), cx);
                cx.notify();
                return;
            }
            let bit = Self::button_bit(ev.button);
            // Not pressed on the desktop (a click on the band above it): no
            // release to send, or the pointer would jump to the picture's
            // edge. A drag from the desktop released over the band still is.
            if self.remote_buttons & bit == 0 {
                return;
            }
            self.remote_buttons &= !bit;
            if r.view_only.load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            if let Some((x, y)) = self.remote_point_opt(&r, ev.position, true) {
                self.remote_pointer = Some((x, y));
                Self::send_remote(
                    &r,
                    RemoteInput::Mouse {
                        x,
                        y,
                        buttons: self.remote_buttons,
                    },
                );
            }
            return;
        }
        if self.reporting_button == Some(ev.button)
            && let Some(button) = self.reporting_button.take()
        {
            if let Some(btn) = Self::ghostty_button(button) {
                self.report_mouse_event(sys::GHOSTTY_MOUSE_ACTION_RELEASE, Some(btn), ev.position, &ev.modifiers);
            }
            return;
        }
        if self.selecting {
            self.selecting = false;
            self.sel_anchor = None;
            self.sel_init_span = None;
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
        self.scroll_accum += dy / f32::from(m.line_h);
        let lines = self.scroll_accum.trunc() as i32;
        let cols_dx = (dx / f32::from(m.cell_w).max(1.0)).trunc() as i32;
        if lines == 0 && cols_dx == 0 {
            return;
        }
        self.scroll_accum -= lines as f32;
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
                Some(r) => Self::send_remote(&r, RemoteInput::Text(text.to_string())),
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
        _element_bounds: Bounds<Pixels>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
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

/// Format a command elapsed time compactly (e.g. `"14s"`, `"2m 15s"`, `"1h 4m"`).
fn fmt_cmd_duration(secs: u64) -> String {
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        let (m, s) = (secs / 60, secs % 60);
        if s == 0 { format!("{m}m") } else { format!("{m}m {s}s") }
    } else {
        let (h, m) = (secs / 3600, (secs % 3600) / 60);
        if m == 0 { format!("{h}h") } else { format!("{h}h {m}m") }
    }
}

/// Sanitize and truncate clipboard text for the unsafe-paste confirmation preview.
fn format_paste_preview(text: &str) -> String {
    const MAX_LINES: usize = 6;
    const MAX_CHARS: usize = 360;
    let mut out = String::new();
    let mut lines = 0usize;
    let mut chars = 0usize;
    let mut truncated = false;
    let mut chars_it = text.chars().peekable();
    while let Some(ch) = chars_it.next() {
        if chars >= MAX_CHARS {
            truncated = true;
            break;
        }
        match ch {
            '\r' => {
                if chars_it.peek() == Some(&'\n') {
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
            '\x1b' => {
                out.push_str("^[");
                chars += 2;
            }
            c if c.is_control() && c != '\t' => {
                out.push('^');
                out.push((b'@' + (c as u8 & 0x1f)) as char);
                chars += 2;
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

/// Overlay highlights for a single row (search matches + profile highlighted words).
struct RowOverlays<'a> {
    words: &'a [ViewportSpan],
    matches: &'a [ViewportSpan],
    current: &'a [ViewportSpan],
    link: Option<(usize, usize)>,
}

fn span_contains_col(spans: &[ViewportSpan], row: usize, col: usize) -> bool {
    spans
        .iter()
        .any(|s| s.row == row && col >= s.start_col && col <= s.end_col)
}

fn hash_row_overlays(row: usize, ov: &RowOverlays<'_>) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    for s in ov.words.iter().filter(|s| s.row == row) {
        (0u8, s.start_col, s.end_col).hash(&mut h);
    }
    for s in ov.matches.iter().filter(|s| s.row == row) {
        (1u8, s.start_col, s.end_col).hash(&mut h);
    }
    for s in ov.current.iter().filter(|s| s.row == row) {
        (2u8, s.start_col, s.end_col).hash(&mut h);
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
    fn sync_render_cache(&mut self, bounds: Bounds<Pixels>, m: Metrics, focused: bool, window: &mut Window) {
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
        self.session.resize(GridSize { cols, rows }, cell_w_px, cell_h_px);

        // Synchronized output (DEC mode 2026): keep showing the previous complete frame.
        if self.session.is_render_held() && !self.row_cache.is_empty() && !font_or_theme_changed {
            return;
        }

        // ---- Phase 1: brief terminal lock -----------------------------------
        {
            let term = self.session.term.lock().unwrap_or_else(|e| e.into_inner());
            self.scrolled_up = term.scrollbar().is_scrolled_up();
            self.mouse_shape = term.mouse_shape();
            self.render_state.begin_update(&term);

            if let Some(s) = self.search.as_mut() {
                if s.has_needle {
                    let (vis, cur) = s.engine.collect_viewport_spans(&term);
                    s.visible = vis;
                    s.current = cur;
                    s.total = s.engine.total_matches();
                    s.index = s.engine.selected_index();
                } else {
                    s.visible.clear();
                    s.current.clear();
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
        self.cached_cursor = self.render_state.cursor();
        self.cached_password_input = self.render_state.password_input();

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
        let search_visible: &[ViewportSpan] = self.search.as_ref().map(|s| s.visible.as_slice()).unwrap_or(&[]);
        let search_current: &[ViewportSpan] = self.search.as_ref().map(|s| s.current.as_slice()).unwrap_or(&[]);

        for (r, row) in self.row_cache.iter_mut().enumerate() {
            let cursor_inv = self.cached_cursor.and_then(|c| {
                (focused && self.marked.is_none() && c.shape == CursorShape::Block && c.viewport_y as usize == r)
                    .then_some(c.viewport_x as usize)
            });
            let link_span = self
                .hover_link
                .as_ref()
                .filter(|l| l.row == r)
                .map(|l| (l.start, l.end));
            let ov = RowOverlays {
                words: &self.words_visible,
                matches: search_visible,
                current: search_current,
                link: link_span,
            };
            let ov_hash = hash_row_overlays(r, &ov);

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
                r,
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
    r: usize,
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
    for (c, cell) in row.cells.iter().enumerate() {
        let orig_bg = cell.bg;
        let mut bg = cell.bg;
        let mut fg = cell.fg;
        if cell.selected {
            bg = theme.selection;
        }
        if span_contains_col(ov.words, r, c) {
            bg = theme.ansi[5];
            fg = default_bg;
        }
        if span_contains_col(ov.current, r, c) {
            bg = theme.ansi[3];
            fg = default_bg;
        } else if span_contains_col(ov.matches, r, c) {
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
        if let Some(browser) = self.truenas_browser.clone() {
            if self.sync_secure_input(false) {
                cx.defer_in(window, |v, _, cx| v.sync_status(cx));
            }
            return div()
                .id("truenas-pane")
                .size_full()
                .track_focus(&self.focus)
                .child(browser)
                .into_any_element();
        }
        if let Some(r) = self.active_remote() {
            if self.sync_secure_input(false) {
                cx.defer_in(window, |v, _, cx| v.sync_status(cx));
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
            self.remote_over_video = false;
            self.ocr_mode = false;
            self.ocr_drag = None;
            crate::remote::restore_local_cursor();
        }
        let th = self.session.terminal.theme();
        let own_theme = !self.session.terminal.theme.is_empty();
        let flash = self.flash_until.is_some_and(|t| t > std::time::Instant::now());
        let entity = cx.entity();
        let focused = self.focus.is_focused(window);
        let active_focused = focused && window.is_window_active();
        self.is_pane_focused = active_focused;
        if self.sync_secure_input(active_focused) {
            // Not from inside the draw: the workspace repaints on the event.
            cx.defer_in(window, |v, _, cx| v.sync_status(cx));
        }
        let focus = self.focus.clone();
        let link_cursor = self.hover_link.is_some();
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
            div()
                .id("read-only-pill")
                .absolute()
                .top(px(if self.search.is_some() { 58. } else { 12. }))
                .right(px(16.))
                .px(px(10.))
                .h(px(26.))
                .flex()
                .items_center()
                .gap(px(5.))
                .rounded_full()
                .bg(crate::theme::surface_elevated(th))
                .border_1()
                .border_color(to_hsla(th.ansi[3]).opacity(0.5))
                .shadow_md()
                .font_family(".SystemUIFont")
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(th.foreground))
                .cursor_pointer()
                .occlude()
                .hover(|d| d.bg(to_hsla(th.surface_hover)))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(crate::ui::icon("lock", 12., to_hsla(th.ansi[3])))
                .child(tr!("Read-only"))
                .tooltip(crate::ui::tooltip(tr!("Read-only · ⇧⌘L to allow typing")))
                .on_click(cx.listener(|v, _, _, cx| v.toggle_read_only(cx)))
        });
        let secure_input_pill = self.secure_input_on.then(|| {
            let top_px =
                if self.search.is_some() { 58. } else { 12. } + if read_only_pill.is_some() { 34. } else { 0. };
            div()
                .id("secure-input-pill")
                .absolute()
                .top(px(top_px))
                .right(px(16.))
                .px(px(10.))
                .h(px(26.))
                .flex()
                .items_center()
                .gap(px(5.))
                .rounded_full()
                .bg(crate::theme::surface_elevated(th))
                .border_1()
                .border_color(to_hsla(th.ansi[2]).opacity(0.5))
                .shadow_md()
                .font_family(".SystemUIFont")
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(th.foreground))
                .child(crate::ui::icon("key", 12., to_hsla(th.ansi[2])))
                .child(tr!("Secure input"))
                .tooltip(crate::ui::tooltip(tr!(
                    "macOS Secure Keyboard Input is on: other apps can't read what you type here."
                )))
        });
        let font_zoom_pill = (self.font_size_delta.abs() > 0.01).then(|| {
            let st = crate::settings::get();
            let (_, eff_size) = self.effective_font(&st);
            div()
                .id("font-zoom-pill")
                .absolute()
                .bottom(px(14.))
                .left(px(16.))
                .px(px(9.))
                .h(px(24.))
                .flex()
                .items_center()
                .gap(px(5.))
                .rounded_full()
                .bg(crate::theme::surface_elevated(th))
                .border_1()
                .border_color(crate::theme::hairline_strong(th))
                .shadow_md()
                .font_family(".SystemUIFont")
                .text_size(px(11.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(th.muted))
                .cursor_pointer()
                .occlude()
                .hover(|d| d.bg(to_hsla(th.surface_hover)).text_color(to_hsla(th.foreground)))
                .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                .child(format!("{} pt · ⌘0", eff_size.round() as i32))
                .on_click(cx.listener(|v, _, _, cx| v.zoom_reset(cx)))
        });
        let notice_bottom = if scrolled_up || self.font_size_delta.abs() > 0.01 {
            px(48.)
        } else {
            px(14.)
        };
        let clipboard_notice = self.render_clipboard_notice(notice_bottom, th);
        let paste_modal = self
            .pending_paste
            .as_ref()
            .map(|p| self.render_paste_confirm(p, th, cx));
        let search_bar = self.search.as_ref().map(|s| {
            let status = if !s.has_needle {
                String::new()
            } else if s.not_found && s.total == 0 {
                tr!("No results").into()
            } else {
                match s.index {
                    Some(i) => format!("{}/{}", i + 1, s.total),
                    None => format!("{}", s.total),
                }
            };
            div()
                .id("search-bar")
                .absolute()
                .top(px(12.))
                .right(px(16.))
                .w(px(340.))
                .flex()
                .items_center()
                .gap(px(4.))
                .p(px(6.))
                .rounded(px(10.))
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
                            .px(px(6.))
                            .py(px(2.))
                            .rounded(px(5.))
                            .bg(to_hsla(th.surface_hover))
                            .text_size(px(11.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(to_hsla(if s.total == 0 { th.ansi[1] } else { th.muted }))
                            .child(status),
                    )
                })
                .child(
                    crate::ui::icon_btn("s-up", "arrow-up", 26., false).on_click(cx.listener(|v, _, _, cx| {
                        v.search_step(true);
                        cx.notify();
                    })),
                )
                .child(
                    crate::ui::icon_btn("s-down", "arrow-down", 26., false).on_click(cx.listener(|v, _, _, cx| {
                        v.search_step(false);
                        cx.notify();
                    })),
                )
                .child(
                    crate::ui::icon_btn("s-close", "close", 26., false)
                        .on_click(cx.listener(|v, _, window, cx| v.close_search(window, cx))),
                )
        });
        let scroll_bottom_pill = scrolled_up.then(|| {
            div()
                .id("scroll-bottom")
                .absolute()
                .bottom(px(14.))
                .right(px(16.))
                .px(px(10.))
                .h(px(28.))
                .flex()
                .items_center()
                .gap(px(5.))
                .rounded_full()
                .bg(crate::theme::surface_elevated(th))
                .border_1()
                .border_color(crate::theme::hairline_strong(th))
                .shadow_md()
                .font_family(".SystemUIFont")
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(th.foreground))
                .cursor_pointer()
                .hover(|d| d.bg(to_hsla(th.surface_hover)))
                .child(crate::ui::icon("arrow-down", 13., to_hsla(th.accent)))
                .child(tr!("Jump to bottom"))
                .on_click(cx.listener(|v, _, _, cx| {
                    v.session
                        .term
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .scroll_viewport(ScrollViewport::Bottom);
                    cx.notify();
                }))
        });
        let menu = self.menu.map(|pos| self.render_menu(pos, window, cx));
        let hover_uri_pill = self.hover_link.as_ref().filter(|l| is_safe_url(&l.uri)).map(|l| {
            let uri = l.uri.clone();
            div()
                .absolute()
                .bottom(px(8.))
                .left(px(10.))
                .max_w(px(520.))
                .px(px(8.))
                .py(px(3.))
                .rounded(px(6.))
                .bg(crate::theme::surface_elevated(th))
                .border_1()
                .border_color(crate::theme::hairline_strong(th))
                .text_size(px(11.5))
                .text_color(to_hsla(th.foreground))
                .truncate()
                .child(uri)
        });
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
                    v.remote_modifiers(ev.modifiers, &r);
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
                                    let (frame, opts) = entity.update(cx, |view, _| {
                                        if let Some(r) = &view.session.remote {
                                            *r.viewport.lock().unwrap_or_else(|e| e.into_inner()) =
                                                (f32::from(bounds.size.width), f32::from(bounds.size.height), scale);
                                        }
                                        view.metrics = Some(m);
                                        view.grid_origin = bounds.origin;
                                        view.grid_size_px = bounds.size;
                                        view.sync_render_cache(bounds, m, focused, window);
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
                                paint_cached_rows(frame, bounds, m, focused, th, &opts, window, cx);
                            },
                        )
                        .size_full(),
                    )
                    .when(flash, |d| {
                        d.child(div().absolute().inset_0().bg(to_hsla(th.foreground).opacity(0.18)))
                    })
                    .children(progress_bar)
                    .children(read_only_pill)
                    .children(secure_input_pill)
                    .children(font_zoom_pill)
                    .children(clipboard_notice)
                    .children(search_bar)
                    .children(scroll_bottom_pill)
                    .children(hover_uri_pill),
            )
            .children(incident_band)
            .children(paste_modal)
            .children(menu)
            .into_any_element()
    }
}

/// Where a picture of length `content` starts inside `view`: centred when it
/// fits, else panned so `pointer` (0..1 across the view) shows that part.
fn pan_offset(view: f32, content: f32, pointer: f32) -> f32 {
    if content <= view {
        (view - content) / 2.0
    } else {
        -(content - view) * pointer.clamp(0.0, 1.0)
    }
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
        let ocr_active = ocr_mode || self.ocr_drag.is_some();
        let mouse = window.mouse_position();
        let over_video = self.wants_hidden_remote_cursor(&r, mouse, window.is_window_active());
        self.remote_over_video = over_video;
        if over_video {
            crate::remote::hide_local_cursor();
        } else {
            crate::remote::restore_local_cursor();
        }
        let accent = to_hsla(th.accent);
        let accent_fg = crate::theme::accent_text(th);
        let fg = to_hsla(th.foreground);
        let muted = to_hsla(th.muted);
        let red = to_hsla(th.ansi[1]);
        let tool_btn = |id: &'static str, active: bool, danger: bool| {
            let hover_bg = to_hsla(th.surface_hover);
            div()
                .id(id)
                .flex_none()
                .h(px(26.))
                .px(px(9.))
                .flex()
                .items_center()
                .gap(px(6.))
                .rounded(px(6.))
                .whitespace_nowrap()
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(if danger {
                    red
                } else if active {
                    accent_fg
                } else {
                    fg
                })
                .when(danger, |d| d.bg(red.opacity(0.14)))
                .when(active && !danger, |d| d.bg(accent.opacity(0.14)))
                .cursor_pointer()
                .hover(move |d| d.bg(hover_bg))
        };
        // Pane width of the last frame: narrow panes leave out the shortcut
        // hints (⇧⌘C, ⇧⌘V), and the band wraps rather than spill over the
        // pane next to it.
        let band_w = r.viewport.lock().unwrap_or_else(|e| e.into_inner()).0;
        let hints = band_w == 0. || band_w >= 460.;
        let shortcut = |keys: &'static str| hints.then(|| div().text_size(px(10.5)).text_color(muted).child(keys));
        let r_paste = r.clone();
        let r_cad = r.clone();
        // A band above the picture, so it never hides part of the desktop.
        let toolbar = div()
            .id("remote-toolbar")
            .flex_none()
            .w_full()
            .min_h(px(36.))
            .py(px(5.))
            .px(px(8.))
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(4.))
            .overflow_hidden()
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
            .child(
                tool_btn("remote-ocr", ocr_mode, false)
                    .when(ocr_busy, |d| d.opacity(0.6).cursor_default())
                    .child(crate::ui::icon("scan-text", 14., if ocr_mode { accent_fg } else { fg }))
                    .child(if ocr_busy { tr!("Reading…") } else { tr!("Copy text") })
                    .children(shortcut("⇧⌘C"))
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
                    tool_btn("remote-cancel-paste", false, true)
                        .child(crate::ui::icon("close", 14., red))
                        .child(tr!("Stop pasting"))
                        .on_click(cx.listener(move |v, _, window, cx| {
                            Self::send_remote(&r_paste, RemoteInput::CancelType);
                            window.focus(&v.focus);
                            cx.notify();
                        }))
                } else {
                    tool_btn("remote-paste", false, false)
                        .child(crate::ui::icon("clipboard", 14., fg))
                        .child(tr!("Paste"))
                        .children(shortcut("⇧⌘V"))
                        .on_click(cx.listener(move |v, _, window, cx| {
                            v.type_clipboard_to_remote(&r_paste, cx);
                            window.focus(&v.focus);
                        }))
                };
                d.child(paste).child(crate::ui::vsep()).child(
                    tool_btn("remote-cad", false, false)
                        .child(crate::ui::icon("keyboard", 14., fg))
                        .child(tr!("Ctrl+Alt+Del"))
                        .tooltip(crate::ui::tooltip(tr!("Send Ctrl+Alt+Del to “{}”", self.origin)))
                        .on_click(cx.listener(move |v, _, window, _| {
                            Self::send_remote(&r_cad, RemoteInput::CtrlAltDel);
                            window.focus(&v.focus);
                        })),
                )
            })
            .child(div().flex_1())
            // The status bar has the switch: here it only says why Paste and
            // Ctrl+Alt+Del are gone, unless the bar is hidden.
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
                            .gap(px(5.))
                            .text_size(px(12.))
                            .text_color(muted)
                            .child(crate::ui::icon("eye", 14., muted))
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
        let pill = |id: &'static str, border: Hsla| {
            div()
                .id(id)
                .px(px(10.))
                .h(px(26.))
                .flex()
                .items_center()
                .gap(px(5.))
                .rounded_full()
                .bg(crate::theme::surface_elevated(th))
                .border_1()
                .border_color(border)
                .shadow_md()
                .font_family(".SystemUIFont")
                .text_size(px(11.5))
                .font_weight(FontWeight::MEDIUM)
                .text_color(fg)
        };
        let bottom_center = || {
            div()
                .absolute()
                .bottom(px(14.))
                .left_0()
                .right_0()
                .flex()
                .justify_center()
        };
        let ocr_hint = (ocr_active && self.clipboard_notice.is_none()).then(|| {
            bottom_center().child(
                pill("ocr-hint", accent.opacity(0.55))
                    .child(crate::ui::icon("scan-text", 12., accent))
                    .child(tr!("Drag over text to copy · Esc to cancel")),
            )
        });
        // Where the clipboard is being typed, and how to stop it.
        let typing_hint = (typing_paste && !ocr_active && self.clipboard_notice.is_none()).then(|| {
            let amber = to_hsla(th.ansi[3]);
            bottom_center().child(
                pill("typing-hint", amber.opacity(0.55))
                    .child(crate::ui::icon("clipboard", 12., amber))
                    .child(tr!("Typing the clipboard into “{}”… · Esc to stop", self.origin)),
            )
        });
        let clipboard_notice = self.render_clipboard_notice(px(14.), th);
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
                    v.remote_modifiers(ev.modifiers, &r);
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
                                let (iw, ih) = (isize.width.0 as f32, isize.height.0 as f32);
                                if iw <= 0.0 || ih <= 0.0 {
                                    return;
                                }
                                let (bw, bh) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
                                let actual = rp.actual_size.load(std::sync::atomic::Ordering::Relaxed);
                                let k = if actual { 1.0 } else { (bw / iw).min(bh / ih) };
                                let (dw, dh) = (iw * k, ih * k);
                                let mouse = window.mouse_position();
                                let mx = f32::from(mouse.x - bounds.origin.x) / bw;
                                let my = f32::from(mouse.y - bounds.origin.y) / bh;
                                let dest = Bounds::new(
                                    point(
                                        bounds.origin.x + px(pan_offset(bw, dw, mx)),
                                        bounds.origin.y + px(pan_offset(bh, dh, my)),
                                    ),
                                    size(px(dw), px(dh)),
                                );
                                let ocr_drag = entity.read(cx).ocr_drag;
                                window.with_content_mask(Some(ContentMask { bounds }), |window| {
                                    let _ = window.paint_image(dest, Corners::default(), img, 0, false);
                                    if let Some((start, end)) = ocr_drag {
                                        let x0 = start.x.min(end.x).max(dest.origin.x);
                                        let y0 = start.y.min(end.y).max(dest.origin.y);
                                        let x1 = start.x.max(end.x).min(dest.origin.x + dest.size.width);
                                        let y1 = start.y.max(end.y).min(dest.origin.y + dest.size.height);
                                        if x1 > x0 && y1 > y0 {
                                            window.paint_quad(quad(
                                                Bounds::new(point(x0, y0), size(x1 - x0, y1 - y0)),
                                                px(3.),
                                                accent.opacity(0.18),
                                                px(1.5),
                                                accent,
                                                BorderStyle::Solid,
                                            ));
                                        }
                                    }
                                });
                                let hide_remote_pointer = entity.update(cx, |v, cx| {
                                    v.video_rect = Some(dest);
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
                                    v.ocr_mode || v.ocr_drag.is_some() || v.remote_toolbar_hovered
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
                                            let made = image::RgbaImage::from_raw(c.width, c.height, c.bgra.clone())
                                                .map(|b| Arc::new(RenderImage::new(vec![image::Frame::new(b)])));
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
                                        let _ = window.paint_image(
                                            Bounds::new(at, csize),
                                            Corners::default(),
                                            cimg,
                                            0,
                                            false,
                                        );
                                    }
                                }
                            },
                        )
                        .size_full(),
                    )
                    .children(ocr_hint)
                    .children(typing_hint)
                    .children(clipboard_notice),
            )
            .into_any_element()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PendingPaste, abbreviate_home, find_url, format_paste_preview, pan_offset, paste_address, reconnect_key,
    };
    use crate::session::{GridSize, Session};
    use crate::vt::Search as VtSearch;

    #[test]
    fn panning() {
        assert_eq!(pan_offset(100.0, 60.0, 0.9), 20.0);
        assert_eq!(pan_offset(100.0, 300.0, 0.0), 0.0);
        assert_eq!(pan_offset(100.0, 300.0, 1.0), -200.0);
        assert_eq!(pan_offset(100.0, 300.0, 0.5), -100.0);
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

    /// Stepping through matches walks upwards (older first), then down again.
    #[test]
    fn search_navigation() {
        struct NoResize;
        impl crate::session::Resizer for NoResize {
            fn resize(&self, _: GridSize, _: u16, _: u16) {}
        }
        let s = Session::from_streams(
            GridSize { cols: 40, rows: 10 },
            Box::new(std::io::empty()),
            Box::new(std::io::sink()),
            Box::new(NoResize),
        );
        s.write_to_screen("uno error\r\ndos\r\ntres Error\r\ncuatro\r\n");
        let mut search = VtSearch::new(s.term.clone());
        search.set_needle("error");
        search.run();
        assert_eq!(search.total_matches(), 2);

        assert!(search.select_next());
        assert_eq!(search.selected_index(), Some(0)); // newest ("Error" on line 2)
        let (_, cur1) = search.collect_viewport_spans(&s.term.lock().unwrap());
        assert_eq!(cur1[0].row, 2);

        assert!(search.select_next());
        assert_eq!(search.selected_index(), Some(1)); // older ("error" on line 0)
        let (_, cur2) = search.collect_viewport_spans(&s.term.lock().unwrap());
        assert_eq!(cur2[0].row, 0);

        assert!(search.select_prev());
        assert_eq!(search.selected_index(), Some(0)); // back to line 2
        let (_, cur3) = search.collect_viewport_spans(&s.term.lock().unwrap());
        assert_eq!(cur3[0].row, 2);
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
}
