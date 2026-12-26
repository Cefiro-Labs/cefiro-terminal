//! Safe Rust wrapper around `libghostty-vt` (C ABI 1.0).
//!
//! Owns the opaque `GhosttyTerminal`, `GhosttyRenderState`, `GhosttySearch`,
//! `GhosttyKeyEncoder` and `GhosttyMouseEncoder` handles and enforces FFI
//! lifetime, panic-boundary and struct-sizing invariants.
//!
//! Handle lifetime: every `Terminal` has a [`Terminal::generation`] that is
//! unique per underlying C terminal (a restored snapshot gets a new one) and a
//! [`Terminal::revision`] bumped by every change to its contents or viewport.
//! Untracked grid references and selections are only valid under the lock
//! they were taken with; anything kept across writes is a [`TrackedRef`] or a
//! [`Search`], which are tied to the generation that created them and resolve
//! to nothing against any other terminal. Searches advance incrementally
//! ([`Search::refresh`]) so large histories never block a frame for long.
//! `html` turns the formatter's HTML into a self-contained fragment for
//! rich copy, and the OSC 52 clipboard writes go through a [`ClipboardGate`].

pub mod html;
pub mod sys;

use std::ffi::{CStr, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, Once};
use std::time::{Duration, Instant};

use crate::theme::{Rgb, Theme};

// ---- Library initialization -------------------------------------------------

static INIT_SYS: Once = Once::new();

/// Register process-wide `libghostty-vt` system hooks (PNG decoder for Kitty Graphics).
pub fn init_sys() {
    INIT_SYS.call_once(|| unsafe {
        let cb: sys::GhosttySysDecodePngFn = decode_png_cb;
        let _ = sys::ghostty_sys_set(sys::GHOSTTY_SYS_OPT_DECODE_PNG, cb as *const c_void);
    });
}

/// Returns the linked `libghostty-vt` version string (e.g. `"1.0.2"`).
#[allow(dead_code)]
pub fn version() -> &'static str {
    unsafe {
        let p = sys::ghostty_version();
        if p.is_null() {
            ""
        } else {
            CStr::from_ptr(p).to_str().unwrap_or("")
        }
    }
}

const MAX_KITTY_PNG_DIM: u32 = 8192;
const MAX_KITTY_PNG_BYTES: u64 = 64 * 1024 * 1024;
const MAX_CLIPBOARD_WRITE_BYTES: usize = 4 * 1024 * 1024;
const MAX_CONTINUATION_BYTES: usize = 4096;

/// Undoes what a program that is gone may have left on, so that the next
/// shell starts clean: a sequence cut short, the alternate screen, mouse,
/// focus, paste and keyboard modes, margins, charset, colors and cursor. The
/// primary screen, its history and the cursor's place stay. Written as
/// [`Terminal::reset_program`], which also sees to what these bytes can't do
/// by themselves, or sent by a backend behind the last output.
pub const PROGRAM_RESET: &[u8] = concat!(
    // CAN ends an unfinished sequence. The Kitty flags belong to each screen.
    "\x18\x1b[<99u\x1b[=0;1u",
    // Back to the primary screen and the cursor it had; already there, that is
    // the one just saved.
    "\x1b7\x1b[?1049l\x1b[<99u\x1b[=0;1u\x1b[>4;0m",
    "\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?9l",
    "\x1b[?1l\x1b[?66l\x1b[?1004l\x1b[?2004l\x1b[?2026l\x1b[?2031l\x1b[?2048l",
    // Reverse video, wrapping, insert mode and margins (which move the cursor).
    "\x1b[?5l\x1b[?7h\x1b[4l\x1b7\x1b[?69l\x1b[r\x1b8",
    // Charset, link, attributes, cursor shape.
    "\x1b(B\x0f\x1b]8;;\x1b\\\x1b[0m\x1b[0 q\x1b[?25h",
)
.as_bytes();

/// Decodes a PNG into RGBA8 after enforcing dimension and total-byte caps
/// before allocating pixel buffers.
fn decode_png_rgba_bounded(slice: &[u8]) -> Option<(u32, u32, Vec<u8>)> {
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_KITTY_PNG_DIM);
    limits.max_image_height = Some(MAX_KITTY_PNG_DIM);
    limits.max_alloc = Some(MAX_KITTY_PNG_BYTES);

    let mut probe = image::ImageReader::with_format(std::io::Cursor::new(slice), image::ImageFormat::Png);
    probe.limits(limits.clone());
    let (w, h) = probe.into_dimensions().ok()?;
    if w == 0 || h == 0 || w > MAX_KITTY_PNG_DIM || h > MAX_KITTY_PNG_DIM {
        return None;
    }
    if u64::from(w).checked_mul(u64::from(h))?.checked_mul(4)? > MAX_KITTY_PNG_BYTES {
        return None;
    }

    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(slice), image::ImageFormat::Png);
    reader.limits(limits);
    let rgba = reader.decode().ok()?.into_rgba8();
    if rgba.dimensions() != (w, h) || (rgba.as_raw().len() as u64) > MAX_KITTY_PNG_BYTES {
        return None;
    }
    Some((w, h, rgba.into_raw()))
}

unsafe extern "C" fn decode_png_cb(
    _userdata: *mut c_void,
    allocator: *const sys::GhosttyAllocator,
    data: *const u8,
    data_len: usize,
    out: *mut sys::GhosttySysImage,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if data.is_null() || out.is_null() || data_len == 0 {
            return false;
        }
        let slice = unsafe { std::slice::from_raw_parts(data, data_len) };
        let Some((w, h, raw)) = decode_png_rgba_bounded(slice) else {
            return false;
        };
        let dst = unsafe { sys::ghostty_alloc(allocator, raw.len()) };
        if dst.is_null() {
            return false;
        }
        unsafe {
            ptr::copy_nonoverlapping(raw.as_ptr(), dst, raw.len());
            (*out) = sys::GhosttySysImage {
                width: w,
                height: h,
                data: dst,
                data_len: raw.len(),
            };
        }
        true
    }))
    .unwrap_or(false)
}

// ---- Conversions & basic types ----------------------------------------------

#[inline]
pub fn rgb_to_c(c: Rgb) -> sys::GhosttyColorRgb {
    sys::GhosttyColorRgb { r: c.r, g: c.g, b: c.b }
}

#[inline]
pub fn rgb_from_c(c: sys::GhosttyColorRgb) -> Rgb {
    Rgb { r: c.r, g: c.g, b: c.b }
}

/// WCAG contrast ratio (1.0..=21.0) computed by `libghostty-vt`.
#[cfg(test)]
pub fn color_contrast(a: Rgb, b: Rgb) -> f64 {
    let ca = rgb_to_c(a);
    let cb = rgb_to_c(b);
    unsafe { sys::ghostty_color_contrast(&ca, &cb) }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CursorShape {
    Bar,
    Block,
    Underline,
    HollowBlock,
}

impl CursorShape {
    fn from_c(v: sys::GhosttyCursorStyle) -> Self {
        match v {
            sys::GHOSTTY_CURSOR_STYLE_BAR => Self::Bar,
            sys::GHOSTTY_CURSOR_STYLE_UNDERLINE => Self::Underline,
            sys::GHOSTTY_CURSOR_STYLE_BLOCK_HOLLOW => Self::HollowBlock,
            _ => Self::Block,
        }
    }

    fn to_c(self) -> sys::GhosttyCursorStyle {
        match self {
            Self::Bar => sys::GHOSTTY_CURSOR_STYLE_BAR,
            Self::Block => sys::GHOSTTY_CURSOR_STYLE_BLOCK,
            Self::Underline => sys::GHOSTTY_CURSOR_STYLE_UNDERLINE,
            Self::HollowBlock => sys::GHOSTTY_CURSOR_STYLE_BLOCK_HOLLOW,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnderlineKind {
    None,
    Single,
    Double,
    Curly,
    Dotted,
    Dashed,
}

impl UnderlineKind {
    fn from_style_flags(flags: sys::GhosttyStyleFlags) -> Self {
        let raw = ((flags & sys::GHOSTTY_STYLE_UNDERLINE_MASK) >> sys::GHOSTTY_STYLE_UNDERLINE_SHIFT) as i32;
        match raw {
            sys::GHOSTTY_SGR_UNDERLINE_SINGLE => Self::Single,
            sys::GHOSTTY_SGR_UNDERLINE_DOUBLE => Self::Double,
            sys::GHOSTTY_SGR_UNDERLINE_CURLY => Self::Curly,
            sys::GHOSTTY_SGR_UNDERLINE_DOTTED => Self::Dotted,
            sys::GHOSTTY_SGR_UNDERLINE_DASHED => Self::Dashed,
            _ => Self::None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellWide {
    Narrow,
    Wide,
    SpacerTail,
    SpacerHead,
}

impl CellWide {
    fn from_c(v: sys::GhosttyCellWide) -> Self {
        match v {
            sys::GHOSTTY_CELL_WIDE_WIDE => Self::Wide,
            sys::GHOSTTY_CELL_WIDE_SPACER_TAIL => Self::SpacerTail,
            sys::GHOSTTY_CELL_WIDE_SPACER_HEAD => Self::SpacerHead,
            _ => Self::Narrow,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScrollViewport {
    #[allow(dead_code)]
    Top,
    Bottom,
    /// Negative scrolls up into older history; positive scrolls down toward bottom.
    Delta(isize),
    #[allow(dead_code)]
    Row(usize),
    /// Negative jumps to earlier prompts (OSC 133); positive jumps forward.
    DeltaPrompt(isize),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Scrollbar {
    pub total: u64,
    pub offset: u64,
    pub len: u64,
}

impl Scrollbar {
    pub fn is_scrolled_up(self) -> bool {
        self.offset.saturating_add(self.len) < self.total
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Selection(pub sys::GhosttySelection);

// ---- Callbacks & Terminal ---------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProgressState {
    Remove,
    Set,
    Error,
    Indeterminate,
    Pause,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProgressReport {
    pub state: ProgressState,
    /// `0..=100` when the program reported an explicit percentage.
    pub progress: Option<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompressionResult {
    Unsupported,
    Pending,
    Complete,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MouseShape {
    Default,
    Pointer,
    Crosshair,
    Text,
    NotAllowed,
    Grab,
    Grabbing,
    ColResize,
    RowResize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SemanticPromptEvent {
    PromptStart,
    InputStart,
    OutputStart { command: String },
    CommandEnd { exit_code: Option<i32> },
}

/// OSC 133 role of a cell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CellSemantic {
    Output,
    Input,
    Prompt,
}

/// A viewport row as a shell's line editor sees it (see [`prompt_click_delta`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PromptRow {
    /// One entry per column: the cell's role, or `None` for the spacer half
    /// of a wide character.
    pub cells: Vec<Option<CellSemantic>>,
    /// The line continues on the next row (soft wrap).
    pub wraps: bool,
}

/// Arrow presses (negative: Left, positive: Right) that take a shell's line
/// editor from the cursor to the clicked cell; both are `(col, row)` in
/// `rows`. Each character the editor typed is one press (a wide character
/// too) and a soft wrap is none. `None` when the click is not on the line
/// being edited: on the prompt, on another line of a multi-line command
/// (bash and zsh no longer edit those), or on output.
pub fn prompt_click_delta(rows: &[PromptRow], cursor: (usize, usize), target: (usize, usize)) -> Option<isize> {
    let (cur_col, cur_row) = cursor;
    let (tgt_col, tgt_row) = target;
    if cur_row >= rows.len() || tgt_row >= rows.len() {
        return None;
    }
    // The logical line that holds the cursor: soft-wrapped rows around it.
    let mut first = cur_row;
    while first > 0 && rows[first - 1].wraps {
        first -= 1;
    }
    let mut last = cur_row;
    while last + 1 < rows.len() && rows[last].wraps {
        last += 1;
    }
    if !(first..=last).contains(&tgt_row) {
        return None;
    }
    // Every character typed on that line, in order. A gap (cells erased back
    // to output) ends it: what follows, like a right prompt, is not text.
    let mut stops: Vec<(usize, usize)> = Vec::new();
    let mut ended = false;
    for (r, row) in rows.iter().enumerate().take(last + 1).skip(first) {
        for (c, cell) in row.cells.iter().enumerate() {
            match cell {
                Some(CellSemantic::Input) if !ended => stops.push((r, c)),
                Some(CellSemantic::Output | CellSemantic::Prompt) if !stops.is_empty() => ended = true,
                _ => {}
            }
        }
    }
    let index_of = |col: usize, row: usize| -> Option<usize> {
        if let Some(i) = stops.iter().position(|&s| s == (row, col)) {
            return Some(i);
        }
        let cell = rows[row].cells.get(col).copied().flatten();
        if cell == Some(CellSemantic::Prompt) {
            return None;
        }
        // The right half of a wide character is that character.
        if cell.is_none()
            && col > 0
            && let Some(i) = stops.iter().position(|&s| s == (row, col - 1))
        {
            return Some(i);
        }
        let after_prompt = rows[first..=row].iter().enumerate().any(|(i, r)| {
            r.cells
                .iter()
                .take(if first + i == row { col } else { usize::MAX })
                .any(|c| matches!(c, Some(CellSemantic::Prompt | CellSemantic::Input)))
        });
        match stops.iter().position(|&s| s > (row, col)) {
            // Before the first character: on the prompt, or no prompt at all.
            Some(0) => None,
            Some(i) => Some(i),
            None => after_prompt.then_some(stops.len()),
        }
    };
    let from = index_of(cur_col, cur_row)?;
    let to = index_of(tgt_col, tgt_row)?;
    Some(to as isize - from as isize)
}

pub type BytesCallback = Box<dyn Fn(&[u8]) + Send + Sync>;
pub type NotifyCallback = Box<dyn Fn(String, String) + Send + Sync>;
pub type ProgressCallback = Box<dyn Fn(ProgressReport) + Send + Sync>;
pub type SemanticPromptCallback = Box<dyn Fn(SemanticPromptEvent) + Send + Sync>;

/// What a pane lets a program do with the clipboard (OSC 52 and OSC 5522
/// writes). Ordered from strictest to most permissive, so the decision for a
/// write is the `min` of its value when the program sent it and when the UI
/// delivers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ClipboardPolicy {
    /// Refuse: the pane is read-only.
    Deny = 0,
    /// Hold it for the user to confirm: the pane is not focused.
    Ask = 1,
    /// Write it: the pane is focused and writable (or background writes are allowed).
    Allow = 2,
}

impl ClipboardPolicy {
    /// Policy for a pane in this state. `background` is the Settings override
    /// that lets panes without focus write without asking.
    pub fn for_pane(focused: bool, read_only: bool, background: bool) -> Self {
        if read_only {
            Self::Deny
        } else if focused || background {
            Self::Allow
        } else {
            Self::Ask
        }
    }
}

/// Settings › Behavior: panes without focus may write without asking.
static BACKGROUND_CLIPBOARD_WRITES: AtomicBool = AtomicBool::new(false);

/// Follow the Settings override for every pane (see [`ClipboardPolicy::for_pane`]).
pub fn set_background_clipboard_writes(allow: bool) {
    BACKGROUND_CLIPBOARD_WRITES.store(allow, Ordering::SeqCst);
}

#[cfg(test)]
pub(crate) static CLIPBOARD_TEST_LOCK: Mutex<()> = Mutex::new(());

#[cfg(test)]
pub(crate) fn background_clipboard_writes() -> bool {
    BACKGROUND_CLIPBOARD_WRITES.load(Ordering::SeqCst)
}

const GATE_FOCUSED: u8 = 1;
const GATE_READ_ONLY: u8 = 2;

/// Lock-free state of a pane shared between its view and the terminal's
/// callbacks: the view updates it on focus and read-only changes, and each
/// write is stamped with the resulting policy the moment the program sends
/// it. A pane starts unfocused (so [`ClipboardPolicy::Ask`]) until its view
/// says otherwise.
#[derive(Clone, Debug)]
pub struct ClipboardGate(Arc<AtomicU8>);

impl ClipboardGate {
    fn new() -> Self {
        Self(Arc::new(AtomicU8::new(0)))
    }

    pub fn set_pane(&self, focused: bool, read_only: bool) {
        let bits = if focused { GATE_FOCUSED } else { 0 } | if read_only { GATE_READ_ONLY } else { 0 };
        self.0.store(bits, Ordering::SeqCst);
    }

    /// The policy for a write arriving now.
    pub fn policy(&self) -> ClipboardPolicy {
        let bits = self.0.load(Ordering::SeqCst);
        ClipboardPolicy::for_pane(
            bits & GATE_FOCUSED != 0,
            bits & GATE_READ_ONLY != 0,
            BACKGROUND_CLIPBOARD_WRITES.load(Ordering::SeqCst),
        )
    }
}

/// A clipboard write a program asked for, with the pane's policy when it arrived.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClipboardWrite {
    pub text: String,
    pub policy: ClipboardPolicy,
}

pub struct TerminalCallbacks {
    pub write_pty: BytesCallback,
    pub on_bell: Box<dyn Fn() + Send + Sync>,
    pub on_title: Box<dyn Fn(String) + Send + Sync>,
    pub on_pwd: Box<dyn Fn(String) + Send + Sync>,
    /// A program wrote to the clipboard. Only `Allow` writes are confirmed to
    /// the program (OSC 5522 gets `EPERM` otherwise); the UI decides the rest.
    pub on_clipboard_write: Box<dyn Fn(ClipboardWrite) + Send + Sync>,
    pub on_render_hold: Box<dyn Fn(bool) + Send + Sync>,
    pub on_notify: NotifyCallback,
    pub on_progress: ProgressCallback,
    pub on_status: Box<dyn Fn(crate::program_status::Report) + Send + Sync>,
    pub on_semantic_prompt: SemanticPromptCallback,
}

struct CallbackState {
    cb: TerminalCallbacks,
    /// (rows, cols, cell_w_px, cell_h_px) for XTWINOPS / mode 2048 size queries.
    size: Mutex<(u16, u16, u32, u32)>,
    is_dark: AtomicBool,
    clipboard: ClipboardGate,
}

unsafe extern "C" fn cb_write_pty(_term: sys::GhosttyTerminal, userdata: *mut c_void, data: *const u8, len: usize) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || data.is_null() || len == 0 {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let bytes = unsafe { std::slice::from_raw_parts(data, len) };
        (state.cb.write_pty)(bytes);
    }));
}

unsafe extern "C" fn cb_bell(_term: sys::GhosttyTerminal, userdata: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        (state.cb.on_bell)();
    }));
}

unsafe extern "C" fn cb_title_changed(term: sys::GhosttyTerminal, userdata: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let mut s = sys::GhosttyString {
            ptr: ptr::null(),
            len: 0,
        };
        let r =
            unsafe { sys::ghostty_terminal_get(term, sys::GHOSTTY_TERMINAL_DATA_TITLE, ptr::from_mut(&mut s).cast()) };
        if r == sys::GHOSTTY_SUCCESS && !s.ptr.is_null() {
            let bytes = unsafe { std::slice::from_raw_parts(s.ptr, s.len) };
            let title = String::from_utf8_lossy(bytes).into_owned();
            (state.cb.on_title)(title);
        }
    }));
}

unsafe extern "C" fn cb_pwd_changed(term: sys::GhosttyTerminal, userdata: *mut c_void) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let mut s = sys::GhosttyString {
            ptr: ptr::null(),
            len: 0,
        };
        let r =
            unsafe { sys::ghostty_terminal_get(term, sys::GHOSTTY_TERMINAL_DATA_PWD, ptr::from_mut(&mut s).cast()) };
        if r == sys::GHOSTTY_SUCCESS && !s.ptr.is_null() && s.len > 0 {
            let bytes = unsafe { std::slice::from_raw_parts(s.ptr, s.len) };
            let raw = String::from_utf8_lossy(bytes);
            if let Some(path) = parse_osc7_url(&raw) {
                (state.cb.on_pwd)(path);
            }
        }
    }));
}

unsafe extern "C" fn cb_clipboard_write(
    _term: sys::GhosttyTerminal,
    userdata: *mut c_void,
    write: *const sys::GhosttyClipboardWrite,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || write.is_null() {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let w = unsafe { &*write };
        // Stamp the write with the pane's policy now, not when the UI gets to it.
        let policy = state.clipboard.policy();
        let mut delivered = false;
        if !w.contents.is_null() && w.contents_len > 0 {
            let items = unsafe { std::slice::from_raw_parts(w.contents, w.contents_len) };
            for item in items {
                let mime = if !item.mime.ptr.is_null() {
                    unsafe { std::slice::from_raw_parts(item.mime.ptr, item.mime.len) }
                } else {
                    b""
                };
                if mime.is_empty() || mime == b"text/plain" || mime.starts_with(b"text/plain;") {
                    let data = if !item.data.ptr.is_null() {
                        unsafe { std::slice::from_raw_parts(item.data.ptr, item.data.len) }
                    } else {
                        b""
                    };
                    if data.len() <= MAX_CLIPBOARD_WRITE_BYTES
                        && let Ok(text) = std::str::from_utf8(data)
                    {
                        (state.cb.on_clipboard_write)(ClipboardWrite {
                            text: text.to_string(),
                            policy,
                        });
                        delivered = true;
                    }
                    break;
                }
            }
        }
        if let Some(reply_fn) = w.reply {
            let result = if delivered && policy == ClipboardPolicy::Allow {
                sys::GHOSTTY_CLIPBOARD_WRITE_RESULT_SUCCESS
            } else {
                sys::GHOSTTY_CLIPBOARD_WRITE_RESULT_DENIED
            };
            let reply = sys::GhosttyClipboardWriteReply {
                size: std::mem::size_of::<sys::GhosttyClipboardWriteReply>(),
                result,
                remember: false,
            };
            unsafe { reply_fn(write, &reply) };
        }
    }));
}

unsafe extern "C" fn cb_clipboard_read(
    _term: sys::GhosttyTerminal,
    _userdata: *mut c_void,
    read: *const sys::GhosttyClipboardRead,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if read.is_null() {
            return;
        }
        let r = unsafe { &*read };
        if let Some(reply_fn) = r.reply {
            let reply = sys::GhosttyClipboardReadReply {
                size: std::mem::size_of::<sys::GhosttyClipboardReadReply>(),
                result: sys::GHOSTTY_CLIPBOARD_READ_RESULT_DENIED,
                contents: ptr::null(),
                contents_len: 0,
                available: ptr::null(),
                available_len: 0,
                remember: false,
            };
            unsafe { reply_fn(read, &reply) };
        }
    }));
}

unsafe extern "C" fn cb_render_hold(_term: sys::GhosttyTerminal, userdata: *mut c_void, held: bool) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        (state.cb.on_render_hold)(held);
    }));
}

unsafe extern "C" fn cb_desktop_notification(
    _term: sys::GhosttyTerminal,
    userdata: *mut c_void,
    notif: *const sys::GhosttyTerminalDesktopNotification,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || notif.is_null() {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let n = unsafe { &*notif };
        let title = if !n.title.ptr.is_null() && n.title.len > 0 {
            let b = unsafe { std::slice::from_raw_parts(n.title.ptr, n.title.len) };
            String::from_utf8_lossy(b).into_owned()
        } else {
            String::new()
        };
        let body = if !n.body.ptr.is_null() && n.body.len > 0 {
            let b = unsafe { std::slice::from_raw_parts(n.body.ptr, n.body.len) };
            String::from_utf8_lossy(b).into_owned()
        } else {
            String::new()
        };
        if !title.is_empty() || !body.is_empty() {
            (state.cb.on_notify)(title, body);
        }
    }));
}

unsafe extern "C" fn cb_program_status(
    _: sys::GhosttyTerminal,
    userdata: *mut c_void,
    report: *const sys::GhosttyTerminalProgramStatus,
) {
    use crate::program_status::{Report, State};
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || report.is_null() {
            return;
        }
        let callbacks = unsafe { &*(userdata as *const CallbackState) };
        let r = unsafe { &*report };
        let state = match r.state {
            0 => State::Idle,
            1 => State::Working,
            2 => State::Done,
            3 => State::Blocked(r.kind),
            4 => State::Error,
            5 => State::Clear,
            _ => return,
        };
        // All strings expire when the C callback returns.
        let copy = |s: sys::GhosttyString| {
            if s.len == 0 || s.ptr.is_null() {
                return String::new();
            }
            String::from_utf8_lossy(unsafe { std::slice::from_raw_parts(s.ptr, s.len) }).into_owned()
        };
        (callbacks.cb.on_status)(Report {
            state,
            progress: u8::try_from(r.progress).ok().filter(|n| *n <= 100),
            id: copy(r.id),
            app: copy(r.app),
            title: copy(r.title),
            message: copy(r.message),
        });
    }));
}

unsafe extern "C" fn cb_progress_report(
    _term: sys::GhosttyTerminal,
    userdata: *mut c_void,
    report: *const sys::GhosttyTerminalProgressReport,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || report.is_null() {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let r = unsafe { &*report };
        let p_state = match r.state {
            sys::GHOSTTY_TERMINAL_PROGRESS_STATE_SET => ProgressState::Set,
            sys::GHOSTTY_TERMINAL_PROGRESS_STATE_ERROR => ProgressState::Error,
            sys::GHOSTTY_TERMINAL_PROGRESS_STATE_INDETERMINATE => ProgressState::Indeterminate,
            sys::GHOSTTY_TERMINAL_PROGRESS_STATE_PAUSE => ProgressState::Pause,
            _ => ProgressState::Remove,
        };
        let progress = (r.progress >= 0).then(|| (r.progress as u8).min(100));
        (state.cb.on_progress)(ProgressReport {
            state: p_state,
            progress,
        });
    }));
}

unsafe extern "C" fn cb_semantic_prompt(
    _term: sys::GhosttyTerminal,
    userdata: *mut c_void,
    event: *const sys::GhosttyTerminalSemanticPrompt,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || event.is_null() {
            return;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let e = unsafe { &*event };
        let mapped = match e.kind {
            sys::GHOSTTY_SEMANTIC_PROMPT_PROMPT_START => {
                if e.prompt_kind != sys::GHOSTTY_SEMANTIC_PROMPT_PROMPT_PRIMARY {
                    return;
                }
                SemanticPromptEvent::PromptStart
            }
            sys::GHOSTTY_SEMANTIC_PROMPT_INPUT_START => SemanticPromptEvent::InputStart,
            sys::GHOSTTY_SEMANTIC_PROMPT_OUTPUT_START => {
                let command = if !e.command.ptr.is_null() && e.command.len > 0 {
                    let b = unsafe { std::slice::from_raw_parts(e.command.ptr, e.command.len) };
                    String::from_utf8_lossy(b).into_owned()
                } else {
                    String::new()
                };
                SemanticPromptEvent::OutputStart { command }
            }
            sys::GHOSTTY_SEMANTIC_PROMPT_COMMAND_END => SemanticPromptEvent::CommandEnd {
                exit_code: e.has_exit_code.then_some(e.exit_code),
            },
            _ => return,
        };
        (state.cb.on_semantic_prompt)(mapped);
    }));
}

unsafe extern "C" fn cb_xtversion(_term: sys::GhosttyTerminal, _userdata: *mut c_void) -> sys::GhosttyString {
    const VER: &[u8] = concat!("Cefiro Terminal ", env!("CARGO_PKG_VERSION")).as_bytes();
    sys::GhosttyString {
        ptr: VER.as_ptr(),
        len: VER.len(),
    }
}

unsafe extern "C" fn cb_size(
    _term: sys::GhosttyTerminal,
    userdata: *mut c_void,
    out_size: *mut sys::GhosttySizeReportSize,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || out_size.is_null() {
            return false;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let (rows, cols, cell_w, cell_h) = *state.size.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            *out_size = sys::GhosttySizeReportSize {
                rows,
                columns: cols,
                cell_width: cell_w,
                cell_height: cell_h,
            };
        }
        true
    }))
    .unwrap_or(false)
}

unsafe extern "C" fn cb_color_scheme(
    _term: sys::GhosttyTerminal,
    userdata: *mut c_void,
    out_scheme: *mut sys::GhosttyColorScheme,
) -> bool {
    catch_unwind(AssertUnwindSafe(|| {
        if userdata.is_null() || out_scheme.is_null() {
            return false;
        }
        let state = unsafe { &*(userdata as *const CallbackState) };
        let dark = state.is_dark.load(Ordering::Relaxed);
        unsafe {
            *out_scheme = if dark {
                sys::GHOSTTY_COLOR_SCHEME_DARK
            } else {
                sys::GHOSTTY_COLOR_SCHEME_LIGHT
            };
        }
        true
    }))
    .unwrap_or(false)
}

/// Parse an OSC 7 `file://host/path` (or `kitty-shell-cwd://host/path` / raw absolute path) into a decoded path.
pub fn parse_osc7_url(url: &str) -> Option<String> {
    if let Some(rest) = url
        .strip_prefix("file://")
        .or_else(|| url.strip_prefix("kitty-shell-cwd://"))
    {
        let slash = rest.find('/')?;
        return Some(percent_decode(&rest[slash..]));
    }
    if url.starts_with('/') {
        return Some(percent_decode(url));
    }
    None
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(hi), Some(lo)) = (hex_val(b[i + 1]), hex_val(b[i + 2]))
        {
            let byte = (hi << 4) | lo;
            // Keep percent-encoded '/' encoded so it cannot become a path separator.
            if byte == b'/' {
                out.extend_from_slice(&b[i..i + 3]);
            } else {
                out.push(byte);
            }
            i += 3;
            continue;
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

static NEXT_GENERATION: AtomicU64 = AtomicU64::new(1);

fn next_generation() -> u64 {
    NEXT_GENERATION.fetch_add(1, Ordering::Relaxed)
}

/// Tracked references dropped while their terminal may still be alive wait
/// here until the terminal frees them under its lock (freeing one touches the
/// terminal's page list).
struct Graveyard(Mutex<Vec<usize>>);

impl Drop for Graveyard {
    fn drop(&mut self) {
        // Only reached once the terminal, which holds one of these `Arc`s, is
        // gone: a tracked reference may be freed after its terminal.
        let pending = std::mem::take(self.0.get_mut().unwrap_or_else(|e| e.into_inner()));
        for p in pending {
            unsafe { sys::ghostty_tracked_grid_ref_free(p as sys::GhosttyTrackedGridRef) };
        }
    }
}

/// A cell reference that follows its cell through scrolling, history eviction
/// and reflow. It belongs to the terminal generation that created it:
/// [`Terminal::resolve`] gives nothing for it on any other terminal, after a
/// snapshot restore, or once its cell has left the history.
pub struct TrackedRef {
    raw: sys::GhosttyTrackedGridRef,
    generation: u64,
    graveyard: Arc<Graveyard>,
}

impl std::fmt::Debug for TrackedRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TrackedRef")
            .field("generation", &self.generation)
            .finish_non_exhaustive()
    }
}

impl Drop for TrackedRef {
    fn drop(&mut self) {
        self.graveyard
            .0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(self.raw as usize);
    }
}

pub struct Terminal {
    raw: sys::GhosttyTerminal,
    state: Box<CallbackState>,
    /// Unique per C terminal handle; a restored snapshot gets a new one.
    generation: u64,
    /// Bumped by every change to the contents or the viewport.
    revision: u64,
    graveyard: Arc<Graveyard>,
}

// SAFETY: `GhosttyTerminal` has no thread affinity; callers serialize all access
// through a `Mutex` as required by the `libghostty-vt` contract.
unsafe impl Send for Terminal {}

impl Terminal {
    unsafe fn attach_callbacks(raw: sys::GhosttyTerminal, state: &CallbackState) {
        let userdata = (state as *const CallbackState).cast::<c_void>();
        unsafe {
            let _ = sys::ghostty_terminal_set(raw, sys::GHOSTTY_TERMINAL_OPT_USERDATA, userdata);
            let _ = sys::ghostty_terminal_set(raw, sys::GHOSTTY_TERMINAL_OPT_WRITE_PTY, cb_write_pty as *const c_void);
            let _ = sys::ghostty_terminal_set(raw, sys::GHOSTTY_TERMINAL_OPT_BELL, cb_bell as *const c_void);
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_TITLE_CHANGED,
                cb_title_changed as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_PWD_CHANGED,
                cb_pwd_changed as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_CLIPBOARD_WRITE,
                cb_clipboard_write as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_CLIPBOARD_READ,
                cb_clipboard_read as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_RENDER_HOLD,
                cb_render_hold as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_DESKTOP_NOTIFICATION,
                cb_desktop_notification as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_PROGRAM_STATUS,
                cb_program_status as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_PROGRESS_REPORT,
                cb_progress_report as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_SEMANTIC_PROMPT,
                cb_semantic_prompt as *const c_void,
            );
            let _ = sys::ghostty_terminal_set(raw, sys::GHOSTTY_TERMINAL_OPT_XTVERSION, cb_xtversion as *const c_void);
            let _ = sys::ghostty_terminal_set(raw, sys::GHOSTTY_TERMINAL_OPT_SIZE, cb_size as *const c_void);
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_COLOR_SCHEME,
                cb_color_scheme as *const c_void,
            );
            // Enable grapheme clustering (mode 2027) by default so emoji ZWJ / VS16 work out of the box.
            let mode_cfg = sys::GhosttyTerminalModeConfig {
                mode: sys::GHOSTTY_MODE_GRAPHEME_CLUSTER,
                value: true,
            };
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_MODE_DEFAULT,
                ptr::from_ref(&mode_cfg).cast(),
            );
            let _ = sys::ghostty_terminal_set(raw, sys::GHOSTTY_TERMINAL_OPT_MODE, ptr::from_ref(&mode_cfg).cast());
        }
    }

    unsafe fn apply_safety_limits(raw: sys::GhosttyTerminal) {
        let gfx_limit: u64 = MAX_KITTY_PNG_BYTES;
        let cont_limit: usize = MAX_CONTINUATION_BYTES;
        let clip_limit: usize = MAX_CLIPBOARD_WRITE_BYTES;
        let no = false;
        unsafe {
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_KITTY_IMAGE_STORAGE_LIMIT,
                ptr::from_ref(&gfx_limit).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_KITTY_IMAGE_MEDIUM_FILE,
                ptr::from_ref(&no).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_KITTY_IMAGE_MEDIUM_SHARED_MEM,
                ptr::from_ref(&no).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_CONTINUATION_MAX_BYTES,
                ptr::from_ref(&cont_limit).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                raw,
                sys::GHOSTTY_TERMINAL_OPT_CLIPBOARD_WRITE_MAX_BYTES,
                ptr::from_ref(&clip_limit).cast(),
            );
        }
    }

    pub fn new(cols: u16, rows: u16, callbacks: TerminalCallbacks) -> Self {
        init_sys();
        let cols = cols.max(2);
        let rows = rows.max(1);
        let mut raw: sys::GhosttyTerminal = ptr::null_mut();
        let res = unsafe { sys::ghostty_terminal_new(ptr::null(), &mut raw, cols, rows) };
        assert_eq!(res, sys::GHOSTTY_SUCCESS, "ghostty_terminal_new failed: {res}");

        let state = Box::new(CallbackState {
            cb: callbacks,
            size: Mutex::new((rows, cols, 8, 16)),
            is_dark: AtomicBool::new(true),
            clipboard: ClipboardGate::new(),
        });
        unsafe {
            Self::attach_callbacks(raw, &state);
            Self::apply_safety_limits(raw);
        }

        Self {
            raw,
            state,
            generation: next_generation(),
            revision: 0,
            graveyard: Arc::new(Graveyard(Mutex::new(Vec::new()))),
        }
    }

    pub fn raw(&self) -> sys::GhosttyTerminal {
        self.raw
    }

    /// Identity of the underlying C terminal. Different for every terminal and
    /// for each snapshot restored into one, so anything derived from an older
    /// handle can tell it is stale.
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Changes whenever the contents or the viewport may have changed.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    fn touch(&mut self) {
        self.revision = self.revision.wrapping_add(1);
        self.reap();
    }

    /// Free tracked references dropped since the last change (we hold the lock).
    fn reap(&mut self) {
        let pending = std::mem::take(&mut *self.graveyard.0.lock().unwrap_or_else(|e| e.into_inner()));
        for p in pending {
            unsafe { sys::ghostty_tracked_grid_ref_free(p as sys::GhosttyTrackedGridRef) };
        }
    }

    /// The switch that decides what programs may do with the clipboard.
    pub fn clipboard_gate(&self) -> ClipboardGate {
        self.state.clipboard.clone()
    }

    pub fn vt_write(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        self.touch();
        unsafe {
            sys::ghostty_terminal_vt_write(self.raw, bytes.as_ptr(), bytes.len());
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16, cell_w_px: u32, cell_h_px: u32) {
        let cols = cols.max(2);
        let rows = rows.max(1);
        if (cols, rows) != (self.cols(), self.rows()) {
            self.touch();
        }
        *self.state.size.lock().unwrap_or_else(|e| e.into_inner()) = (rows, cols, cell_w_px, cell_h_px);
        // With DEC 2048 on, libghostty-vt already sends the in-band size report
        // through `write_pty` on resize; encoding another one here duplicated it.
        unsafe {
            let _ = sys::ghostty_terminal_resize(self.raw, cols, rows, cell_w_px, cell_h_px);
        }
    }

    pub fn cols(&self) -> u16 {
        let mut v: u16 = 0;
        unsafe {
            let _ = sys::ghostty_terminal_get(self.raw, sys::GHOSTTY_TERMINAL_DATA_COLS, ptr::from_mut(&mut v).cast());
        }
        v
    }

    pub fn rows(&self) -> u16 {
        let mut v: u16 = 0;
        unsafe {
            let _ = sys::ghostty_terminal_get(self.raw, sys::GHOSTTY_TERMINAL_DATA_ROWS, ptr::from_mut(&mut v).cast());
        }
        v
    }

    pub fn cursor_pos(&self) -> (u16, u16) {
        let (mut x, mut y) = (0u16, 0u16);
        unsafe {
            let _ = sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_CURSOR_X,
                ptr::from_mut(&mut x).cast(),
            );
            let _ = sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_CURSOR_Y,
                ptr::from_mut(&mut y).cast(),
            );
        }
        (x, y)
    }

    pub fn set_scrollback_lines(&mut self, lines: usize) {
        // Use a generous byte ceiling (256 MiB) while letting the configured
        // line count govern scrollback eviction.
        let max_bytes: usize = 256 * 1024 * 1024;
        self.touch();
        unsafe {
            let _ = sys::ghostty_terminal_set(
                self.raw,
                sys::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_BYTES,
                ptr::from_ref(&max_bytes).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                self.raw,
                sys::GHOSTTY_TERMINAL_OPT_SCROLLBACK_MAX_LINES,
                ptr::from_ref(&lines).cast(),
            );
        }
    }

    pub fn set_default_cursor(&mut self, shape: CursorShape, blink: bool) {
        let c_shape = shape.to_c();
        unsafe {
            let _ = sys::ghostty_terminal_set(
                self.raw,
                sys::GHOSTTY_TERMINAL_OPT_DEFAULT_CURSOR_STYLE,
                ptr::from_ref(&c_shape).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                self.raw,
                sys::GHOSTTY_TERMINAL_OPT_DEFAULT_CURSOR_BLINK,
                ptr::from_ref(&blink).cast(),
            );
        }
    }

    /// Synchronize Cefiro Terminal's active theme palette into `libghostty-vt` so OSC 10/11/12/4
    /// queries and `RenderState` color resolution match the UI theme.
    pub fn apply_theme(&mut self, theme: &Theme) {
        let fg = rgb_to_c(theme.foreground);
        let bg = rgb_to_c(theme.background);
        let cursor = rgb_to_c(theme.cursor);
        let mut palette = [sys::GhosttyColorRgb::default(); 256];
        unsafe {
            sys::ghostty_color_palette_default(palette.as_mut_ptr());
        }
        for (i, c) in theme.ansi.iter().enumerate() {
            palette[i] = rgb_to_c(*c);
        }
        let lum = unsafe { sys::ghostty_color_luminance(&bg) };
        let is_dark = lum < 0.4;
        let prev_dark = self.state.is_dark.swap(is_dark, Ordering::Relaxed);
        unsafe {
            let _ = sys::ghostty_terminal_set(
                self.raw,
                sys::GHOSTTY_TERMINAL_OPT_COLOR_FOREGROUND,
                ptr::from_ref(&fg).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                self.raw,
                sys::GHOSTTY_TERMINAL_OPT_COLOR_BACKGROUND,
                ptr::from_ref(&bg).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                self.raw,
                sys::GHOSTTY_TERMINAL_OPT_COLOR_CURSOR,
                ptr::from_ref(&cursor).cast(),
            );
            let _ = sys::ghostty_terminal_set(
                self.raw,
                sys::GHOSTTY_TERMINAL_OPT_COLOR_PALETTE,
                palette.as_ptr().cast(),
            );
        }
        if prev_dark != is_dark
            && self.mode(sys::GHOSTTY_MODE_REPORT_COLOR_SCHEME)
            && let Some(seq) = encode_color_scheme(is_dark)
        {
            (self.state.cb.write_pty)(&seq);
        }
    }

    pub fn mode(&self, mode: sys::GhosttyMode) -> bool {
        let mut cfg = sys::GhosttyTerminalModeConfig { mode, value: false };
        let res = unsafe {
            sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_MODE,
                ptr::from_mut(&mut cfg).cast(),
            )
        };
        res == sys::GHOSTTY_SUCCESS && cfg.value
    }

    pub fn is_alt_screen(&self) -> bool {
        let mut screen: sys::GhosttyTerminalScreen = sys::GHOSTTY_TERMINAL_SCREEN_PRIMARY;
        unsafe {
            let _ = sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_ACTIVE_SCREEN,
                ptr::from_mut(&mut screen).cast(),
            );
        }
        screen == sys::GHOSTTY_TERMINAL_SCREEN_ALTERNATE
    }

    pub fn mouse_tracking(&self) -> bool {
        let mut v = false;
        unsafe {
            let _ = sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_MOUSE_TRACKING,
                ptr::from_mut(&mut v).cast(),
            );
        }
        v
    }

    pub fn kitty_keyboard_flags(&self) -> u8 {
        let mut v: u8 = 0;
        unsafe {
            let _ = sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_KITTY_KEYBOARD_FLAGS,
                ptr::from_mut(&mut v).cast(),
            );
        }
        v
    }

    pub fn scrollbar(&self) -> Scrollbar {
        let mut sb = sys::GhosttyTerminalScrollbar::default();
        unsafe {
            let _ = sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_SCROLLBAR,
                ptr::from_mut(&mut sb).cast(),
            );
        }
        Scrollbar {
            total: sb.total,
            offset: sb.offset,
            len: sb.len,
        }
    }

    pub fn scroll_viewport(&mut self, behavior: ScrollViewport) {
        let c = match behavior {
            ScrollViewport::Top => sys::GhosttyTerminalScrollViewport {
                tag: sys::GHOSTTY_TERMINAL_SCROLL_VIEWPORT_TOP,
                value: sys::GhosttyTerminalScrollViewportValue { _padding: [0; 2] },
            },
            ScrollViewport::Bottom => sys::GhosttyTerminalScrollViewport {
                tag: sys::GHOSTTY_TERMINAL_SCROLL_VIEWPORT_BOTTOM,
                value: sys::GhosttyTerminalScrollViewportValue { _padding: [0; 2] },
            },
            ScrollViewport::Delta(delta) => sys::GhosttyTerminalScrollViewport {
                tag: sys::GHOSTTY_TERMINAL_SCROLL_VIEWPORT_DELTA,
                value: sys::GhosttyTerminalScrollViewportValue { delta },
            },
            ScrollViewport::Row(row) => sys::GhosttyTerminalScrollViewport {
                tag: sys::GHOSTTY_TERMINAL_SCROLL_VIEWPORT_ROW,
                value: sys::GhosttyTerminalScrollViewportValue { row },
            },
            ScrollViewport::DeltaPrompt(delta_prompt) => sys::GhosttyTerminalScrollViewport {
                tag: sys::GHOSTTY_TERMINAL_SCROLL_VIEWPORT_DELTA_PROMPT,
                value: sys::GhosttyTerminalScrollViewportValue { delta_prompt },
            },
        };
        self.touch();
        unsafe {
            let _ = sys::ghostty_terminal_scroll_viewport(self.raw, c);
        }
    }

    /// Clear scrollback history (CSI 3 J).
    pub fn clear_history(&mut self) {
        self.vt_write(b"\x1b[3J");
    }

    /// Clear the history and what is above the cursor's line, which moves to
    /// the top as it is: for ⌘K while a program that cannot be asked to draw
    /// again is running. A full-screen one keeps its screen.
    pub fn clear_above_cursor(&mut self) {
        if !self.is_alt_screen() {
            let mut above = self.cursor_pos().1;
            while above > 0
                && self
                    .grid_ref_at(sys::GHOSTTY_POINT_TAG_ACTIVE, 0, u32::from(above) - 1)
                    .is_some_and(|r| Self::row_wraps(&r))
            {
                above -= 1;
            }
            if above > 0 {
                self.vt_write(format!("\x1b[{above}S\x1b[{above}A").as_bytes());
            }
        }
        self.clear_history();
    }

    /// Untracked reference to the cell at `col`/`row` of the viewport. Valid
    /// only until the terminal is next modified: never keep it across writes.
    pub fn viewport_grid_ref(&self, col: u16, row: u16) -> Option<sys::GhosttyGridRef> {
        self.grid_ref_at(sys::GHOSTTY_POINT_TAG_VIEWPORT, col, row as u32)
    }

    /// Untracked reference to the cell at `col`/`row` of the whole screen
    /// (scrollback included), as returned by [`Self::grid_ref_to_screen`].
    /// Screen rows shift when history is evicted: to find a cell again after
    /// writes, keep a [`TrackedRef`] instead.
    #[allow(dead_code)]
    pub fn screen_grid_ref(&self, col: u16, row: u32) -> Option<sys::GhosttyGridRef> {
        self.grid_ref_at(sys::GHOSTTY_POINT_TAG_SCREEN, col, row)
    }

    fn grid_ref_at(&self, tag: sys::GhosttyPointTag, col: u16, row: u32) -> Option<sys::GhosttyGridRef> {
        let pt = sys::GhosttyPoint {
            tag,
            value: sys::GhosttyPointValue {
                coordinate: sys::GhosttyPointCoordinate { x: col, y: row },
            },
        };
        let mut out = sys::GhosttyGridRef::default();
        let res = unsafe { sys::ghostty_terminal_grid_ref(self.raw, pt, &mut out) };
        (res == sys::GHOSTTY_SUCCESS).then_some(out)
    }

    pub fn grid_ref_to_screen(&self, r: &sys::GhosttyGridRef) -> Option<(u16, u32)> {
        let mut coord = sys::GhosttyPointCoordinate::default();
        let res = unsafe {
            sys::ghostty_terminal_point_from_grid_ref(self.raw, r, sys::GHOSTTY_POINT_TAG_SCREEN, &mut coord)
        };
        (res == sys::GHOSTTY_SUCCESS).then_some((coord.x, coord.y))
    }

    // ---- Tracked references ---------------------------------------------------

    /// Track the cell at `col`/`row` of the viewport so it can be found again
    /// after later writes, scrolling or a resize.
    pub fn track_viewport(&mut self, col: u16, row: u16) -> Option<TrackedRef> {
        self.track_point(sys::GHOSTTY_POINT_TAG_VIEWPORT, col, row as u32)
    }

    /// Track the cell at `col`/`row` of the whole screen (scrollback included).
    pub fn track_screen(&mut self, col: u16, row: u32) -> Option<TrackedRef> {
        self.track_point(sys::GHOSTTY_POINT_TAG_SCREEN, col, row)
    }

    fn track_point(&mut self, tag: sys::GhosttyPointTag, col: u16, row: u32) -> Option<TrackedRef> {
        self.reap();
        let pt = sys::GhosttyPoint {
            tag,
            value: sys::GhosttyPointValue {
                coordinate: sys::GhosttyPointCoordinate { x: col, y: row },
            },
        };
        let mut raw: sys::GhosttyTrackedGridRef = ptr::null_mut();
        let res = unsafe { sys::ghostty_terminal_grid_ref_track(self.raw, pt, &mut raw) };
        (res == sys::GHOSTTY_SUCCESS && !raw.is_null()).then(|| TrackedRef {
            raw,
            generation: self.generation,
            graveyard: self.graveyard.clone(),
        })
    }

    /// Untracked reference to where `t` points now, valid under this lock only.
    /// `None` if `t` came from another terminal or generation, or its cell is gone.
    pub fn resolve(&self, t: &TrackedRef) -> Option<sys::GhosttyGridRef> {
        if t.generation != self.generation {
            return None;
        }
        let mut out = sys::GhosttyGridRef::default();
        let res = unsafe { sys::ghostty_tracked_grid_ref_snapshot(t.raw, &mut out) };
        (res == sys::GHOSTTY_SUCCESS).then_some(out)
    }

    /// Screen coordinates of `t` now (see [`Self::resolve`]).
    pub fn tracked_to_screen(&self, t: &TrackedRef) -> Option<(u16, u32)> {
        if t.generation != self.generation || !unsafe { sys::ghostty_tracked_grid_ref_has_value(t.raw) } {
            return None;
        }
        let mut coord = sys::GhosttyPointCoordinate::default();
        let res = unsafe { sys::ghostty_tracked_grid_ref_point(t.raw, sys::GHOSTTY_POINT_TAG_SCREEN, &mut coord) };
        (res == sys::GHOSTTY_SUCCESS).then_some((coord.x, coord.y))
    }

    // ---- Selection ----------------------------------------------------------

    pub fn selection(&self) -> Option<Selection> {
        let mut sel = sys::GhosttySelection::default();
        let res = unsafe {
            sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_SELECTION,
                ptr::from_mut(&mut sel).cast(),
            )
        };
        (res == sys::GHOSTTY_SUCCESS).then_some(Selection(sel))
    }

    pub fn set_selection(&mut self, sel: Option<&Selection>) {
        let ptr = match sel {
            Some(s) => (&s.0 as *const sys::GhosttySelection).cast::<c_void>(),
            None => ptr::null(),
        };
        unsafe {
            let _ = sys::ghostty_terminal_set(self.raw, sys::GHOSTTY_TERMINAL_OPT_SELECTION, ptr);
        }
    }

    pub fn select_all(&mut self) -> bool {
        let mut sel = sys::GhosttySelection::default();
        let res = unsafe { sys::ghostty_terminal_select_all(self.raw, &mut sel) };
        if res == sys::GHOSTTY_SUCCESS {
            self.set_selection(Some(&Selection(sel)));
            true
        } else {
            false
        }
    }

    pub fn select_word(&mut self, col: u16, row: u16) -> Option<Selection> {
        let r = self.viewport_grid_ref(col, row)?;
        let opts = sys::GhosttyTerminalSelectWordOptions {
            size: std::mem::size_of::<sys::GhosttyTerminalSelectWordOptions>(),
            r#ref: r,
            boundary_codepoints: ptr::null(),
            boundary_codepoints_len: 0,
        };
        let mut sel = sys::GhosttySelection::default();
        let res = unsafe { sys::ghostty_terminal_select_word(self.raw, &opts, &mut sel) };
        if res == sys::GHOSTTY_SUCCESS {
            let s = Selection(sel);
            self.set_selection(Some(&s));
            Some(s)
        } else {
            None
        }
    }

    /// Select the line at `col`/`row`. With shell integration (OSC 133), a
    /// click on a prompt selects just the prompt and a click on a command just
    /// the command (all of it when it wraps); past the end of a command it
    /// still selects that command. Output and screens without marks keep
    /// whole-line selection.
    pub fn select_line(&mut self, col: u16, row: u16) -> Option<Selection> {
        let (col, semantic) = match self.cell_semantic(col, row) {
            Some(CellSemantic::Input | CellSemantic::Prompt) => (col, true),
            // libghostty would take a blank cell after a command (erased
            // cells revert to output) as output and select everything up to
            // the previous prompt: aim at the command instead.
            _ => match (0..col).rev().find(|&c| {
                matches!(
                    self.cell_semantic(c, row),
                    Some(CellSemantic::Input | CellSemantic::Prompt)
                )
            }) {
                Some(c) => (c, true),
                None => (col, false),
            },
        };
        let r = self.viewport_grid_ref(col, row)?;
        let opts = sys::GhosttyTerminalSelectLineOptions {
            size: std::mem::size_of::<sys::GhosttyTerminalSelectLineOptions>(),
            r#ref: r,
            whitespace: ptr::null(),
            whitespace_len: 0,
            semantic_prompt_boundary: semantic,
        };
        let mut sel = sys::GhosttySelection::default();
        let res = unsafe { sys::ghostty_terminal_select_line(self.raw, &opts, &mut sel) };
        if res == sys::GHOSTTY_SUCCESS {
            let s = Selection(sel);
            self.set_selection(Some(&s));
            Some(s)
        } else {
            None
        }
    }

    fn cell_at_ref(r: &sys::GhosttyGridRef) -> Option<(CellSemantic, CellWide)> {
        let mut cell: sys::GhosttyCell = 0;
        if unsafe { sys::ghostty_grid_ref_cell(r, &mut cell) } != sys::GHOSTTY_SUCCESS {
            return None;
        }
        let mut sem: sys::GhosttyCellSemanticContent = sys::GHOSTTY_CELL_SEMANTIC_OUTPUT;
        let mut wide: sys::GhosttyCellWide = sys::GHOSTTY_CELL_WIDE_NARROW;
        unsafe {
            let _ = sys::ghostty_cell_get(
                cell,
                sys::GHOSTTY_CELL_DATA_SEMANTIC_CONTENT,
                ptr::from_mut(&mut sem).cast(),
            );
            let _ = sys::ghostty_cell_get(cell, sys::GHOSTTY_CELL_DATA_WIDE, ptr::from_mut(&mut wide).cast());
        }
        let sem = match sem {
            sys::GHOSTTY_CELL_SEMANTIC_INPUT => CellSemantic::Input,
            sys::GHOSTTY_CELL_SEMANTIC_PROMPT => CellSemantic::Prompt,
            _ => CellSemantic::Output,
        };
        Some((sem, CellWide::from_c(wide)))
    }

    /// OSC 133 role of the viewport cell at `col`/`row`.
    pub fn cell_semantic(&self, col: u16, row: u16) -> Option<CellSemantic> {
        Self::cell_at_ref(&self.viewport_grid_ref(col, row)?).map(|(sem, _)| sem)
    }

    /// The viewport rows as the shell's line editor sees them, for
    /// [`prompt_click_delta`]. Rows past the end of the screen are omitted.
    pub fn viewport_prompt_rows(&self) -> Vec<PromptRow> {
        let (cols, rows) = (self.cols(), self.rows());
        (0..rows)
            .map(|row| {
                let cells = (0..cols)
                    .map(|col| {
                        let (sem, wide) = self.viewport_grid_ref(col, row).and_then(|r| Self::cell_at_ref(&r))?;
                        (!matches!(wide, CellWide::SpacerTail | CellWide::SpacerHead)).then_some(sem)
                    })
                    .collect();
                let wraps = self.viewport_grid_ref(0, row).is_some_and(|r| Self::row_wraps(&r));
                PromptRow { cells, wraps }
            })
            .collect()
    }

    /// Arrow presses that take the shell's cursor to the viewport cell clicked
    /// (see [`prompt_click_delta`]). `None` too while a full-screen program or
    /// one that uses the mouse is in charge, or when scrolled into history.
    pub fn prompt_click(&self, col: usize, row: usize) -> Option<isize> {
        if self.is_alt_screen() || self.mouse_tracking() || self.scrollbar().is_scrolled_up() {
            return None;
        }
        let (x, y) = self.cursor_pos();
        prompt_click_delta(&self.viewport_prompt_rows(), (x as usize, y as usize), (col, row))
    }

    /// Select the semantic command output (OSC 133) covering `(col, row)`.
    pub fn select_output(&mut self, col: u16, row: u16) -> Option<Selection> {
        let r = self.viewport_grid_ref(col, row)?;
        self.select_output_at(r)
    }

    fn select_output_at(&mut self, r: sys::GhosttyGridRef) -> Option<Selection> {
        let mut sel = sys::GhosttySelection::default();
        let res = unsafe { sys::ghostty_terminal_select_output(self.raw, &r, &mut sel) };
        if res == sys::GHOSTTY_SUCCESS {
            let s = Selection(sel);
            self.set_selection(Some(&s));
            Some(s)
        } else {
            None
        }
    }

    /// Select the most recent command output, walking up the active area from
    /// the cursor row (the cursor is in active coordinates, whatever the
    /// viewport scroll position is).
    pub fn select_last_output(&mut self) -> Option<Selection> {
        let rows = self.rows();
        if rows == 0 {
            return None;
        }
        let (_, cy) = self.cursor_pos();
        let start_row = cy.min(rows - 1);
        for row in (0..=start_row).rev() {
            let Some(r) = self.grid_ref_at(sys::GHOSTTY_POINT_TAG_ACTIVE, 0, row as u32) else {
                continue;
            };
            if let Some(sel) = self.select_output_at(r) {
                // The output ends next to the cursor: bring it into view.
                self.scroll_viewport(ScrollViewport::Bottom);
                return Some(sel);
            }
        }
        None
    }

    /// Leave behind the modes of a program that is gone ([`PROGRAM_RESET`]).
    pub fn reset_program(&mut self) {
        // `?47h` and `?1047h` save no cursor for the primary screen: the one
        // that comes back with it is an older one, or home.
        let unsaved = self.is_alt_screen() && !self.mode(sys::ghostty_mode_new(1049, false));
        self.vt_write(PROGRAM_RESET);
        // Leaving origin mode sends the cursor home: put it back.
        if self.mode(sys::GHOSTTY_MODE_ORIGIN) {
            let (col, row) = self.cursor_pos();
            self.vt_write(format!("\x1b[?6l\x1b[{};{}H", row + 1, col + 1).as_bytes());
        }
        if unsaved {
            // Unless it is already below the text, to the line after the last
            // one with any, as when a program ends: a line feed there makes
            // room if that was the last row.
            let last = (0..self.rows()).rev().find(|&row| {
                let chars = self.row_chars(sys::GHOSTTY_POINT_TAG_ACTIVE, u32::from(row));
                chars.iter().any(|&(_, c)| c != ' ')
            });
            if let Some(row) = last.filter(|&row| self.cursor_pos().1 <= row) {
                self.vt_write(format!("\x1b[{};1H\n", row + 1).as_bytes());
            }
        }
    }

    /// Encode the complete terminal screen & scrollback into a binary snapshot.
    pub fn encode_snapshot(&self) -> Option<Vec<u8>> {
        let mut ptr_out: *mut u8 = ptr::null_mut();
        let mut len_out: usize = 0;
        let res = unsafe { sys::ghostty_snapshot_encode_alloc(self.raw, ptr::null(), &mut ptr_out, &mut len_out) };
        if res != sys::GHOSTTY_SUCCESS || ptr_out.is_null() || len_out == 0 {
            return None;
        }
        let bytes = unsafe { std::slice::from_raw_parts(ptr_out, len_out).to_vec() };
        unsafe { sys::ghostty_free(ptr::null(), ptr_out, len_out) };
        Some(bytes)
    }

    /// Restore screen & scrollback from a saved binary snapshot, normalizing transient
    /// modes (alternate screen, mouse tracking, kitty keyboard, synchronized output)
    /// so a freshly spawned shell resumes cleanly below the restored history.
    pub fn restore_snapshot(&mut self, bytes: &[u8]) -> bool {
        if bytes.is_empty() {
            return false;
        }
        let mut decoder: sys::GhosttySnapshotDecoder = ptr::null_mut();
        let res =
            unsafe { sys::ghostty_snapshot_decoder_new_buf(ptr::null(), &mut decoder, bytes.as_ptr(), bytes.len()) };
        if res != sys::GHOSTTY_SUCCESS || decoder.is_null() {
            return false;
        }
        let compress = true;
        let gfx_limit: u64 = MAX_KITTY_PNG_BYTES;
        unsafe {
            let _ = sys::ghostty_snapshot_decoder_set(
                decoder,
                sys::GHOSTTY_SNAPSHOT_DECODER_OPT_COMPRESS_HISTORY,
                ptr::from_ref(&compress).cast(),
            );
            let _ = sys::ghostty_snapshot_decoder_set(
                decoder,
                sys::GHOSTTY_SNAPSHOT_DECODER_OPT_KITTY_IMAGE_STORAGE_LIMIT,
                ptr::from_ref(&gfx_limit).cast(),
            );
        }
        let mut new_raw: sys::GhosttyTerminal = ptr::null_mut();
        let dec_res = unsafe { sys::ghostty_snapshot_decoder_decode(decoder, &mut new_raw) };
        unsafe { sys::ghostty_snapshot_decoder_free(decoder) };
        if dec_res != sys::GHOSTTY_SUCCESS || new_raw.is_null() {
            return false;
        }

        // Re-apply safety limits & Cefiro Terminal callbacks on the restored terminal.
        unsafe {
            Self::attach_callbacks(new_raw, &self.state);
            Self::apply_safety_limits(new_raw);
        }

        self.reap();
        let old_raw = std::mem::replace(&mut self.raw, new_raw);
        unsafe { sys::ghostty_terminal_free(old_raw) };
        // Everything taken from the old handle (tracked references, searches,
        // render state) must now see that it is stale.
        self.generation = next_generation();
        self.touch();

        let (cols, rows) = (self.cols(), self.rows());
        {
            let mut sz = self.state.size.lock().unwrap_or_else(|e| e.into_inner());
            sz.0 = rows;
            sz.1 = cols;
        }

        // Leave alternate screen / dead-app input modes cleanly before the new shell starts.
        self.reset_program();
        self.scroll_viewport(ScrollViewport::Bottom);
        self.set_selection(None);
        if self.cursor_pos().0 > 0 {
            self.vt_write(b"\r\n");
        }
        true
    }

    /// Format the current active selection as unwrapped, trimmed plain text (for Copy).
    pub fn selection_to_string(&self) -> Option<String> {
        let sel = self.selection()?;
        self.format_selection(&sel)
    }

    pub fn format_selection(&self, sel: &Selection) -> Option<String> {
        self.format_selection_as(sel, sys::GHOSTTY_FORMATTER_FORMAT_PLAIN)
    }

    /// The selection as HTML with its colors and styles, for rich copy; see
    /// [`html::fragment`] to make it something other apps can paste.
    pub fn format_selection_html(&self, sel: &Selection) -> Option<String> {
        self.format_selection_as(sel, sys::GHOSTTY_FORMATTER_FORMAT_HTML)
    }

    fn format_selection_as(&self, sel: &Selection, format: sys::GhosttyFormatterFormat) -> Option<String> {
        let mut fmt: sys::GhosttyFormatter = ptr::null_mut();
        if unsafe { sys::ghostty_formatter_terminal_new(ptr::null(), &mut fmt, self.raw) } != sys::GHOSTTY_SUCCESS {
            return None;
        }
        let yes = true;
        unsafe {
            let _ = sys::ghostty_formatter_set(fmt, sys::GHOSTTY_FORMATTER_OPT_EMIT, ptr::from_ref(&format).cast());
            let _ = sys::ghostty_formatter_set(fmt, sys::GHOSTTY_FORMATTER_OPT_UNWRAP, ptr::from_ref(&yes).cast());
            let _ = sys::ghostty_formatter_set(fmt, sys::GHOSTTY_FORMATTER_OPT_TRIM, ptr::from_ref(&yes).cast());
            let _ = sys::ghostty_formatter_set(fmt, sys::GHOSTTY_FORMATTER_OPT_SELECTION, ptr::from_ref(&sel.0).cast());
        }
        let mut ptr_out: *mut u8 = ptr::null_mut();
        let mut len_out: usize = 0;
        let res = unsafe { sys::ghostty_formatter_format_alloc(fmt, ptr::null(), &mut ptr_out, &mut len_out) };
        unsafe { sys::ghostty_formatter_free(fmt) };
        if res != sys::GHOSTTY_SUCCESS {
            return None;
        }
        if ptr_out.is_null() || len_out == 0 {
            return Some(String::new());
        }
        let text = unsafe { String::from_utf8_lossy(std::slice::from_raw_parts(ptr_out, len_out)).into_owned() };
        unsafe { sys::ghostty_free(ptr::null(), ptr_out, len_out) };
        Some(text)
    }

    /// Format the whole screen as plain text (used by tests and diagnostics).
    pub fn format_plain(&self) -> String {
        let mut fmt: sys::GhosttyFormatter = ptr::null_mut();
        if unsafe { sys::ghostty_formatter_terminal_new(ptr::null(), &mut fmt, self.raw) } != sys::GHOSTTY_SUCCESS {
            return String::new();
        }
        let plain = sys::GHOSTTY_FORMATTER_FORMAT_PLAIN;
        let mut ptr_out: *mut u8 = ptr::null_mut();
        let mut len_out: usize = 0;
        unsafe {
            let _ = sys::ghostty_formatter_set(fmt, sys::GHOSTTY_FORMATTER_OPT_EMIT, ptr::from_ref(&plain).cast());
        }
        let res = unsafe { sys::ghostty_formatter_format_alloc(fmt, ptr::null(), &mut ptr_out, &mut len_out) };
        unsafe { sys::ghostty_formatter_free(fmt) };
        if res != sys::GHOSTTY_SUCCESS || ptr_out.is_null() || len_out == 0 {
            return String::new();
        }
        let text = unsafe { String::from_utf8_lossy(std::slice::from_raw_parts(ptr_out, len_out)).into_owned() };
        unsafe { sys::ghostty_free(ptr::null(), ptr_out, len_out) };
        text
    }

    // ---- Hyperlinks & Row Text ----------------------------------------------

    fn cell_hyperlink_uri(&self, col: u16, row: u16) -> Option<String> {
        let r = self.viewport_grid_ref(col, row)?;
        let mut needed: usize = 0;
        let res = unsafe { sys::ghostty_grid_ref_hyperlink_uri(&r, ptr::null_mut(), 0, &mut needed) };
        if res == sys::GHOSTTY_NO_VALUE || needed == 0 {
            return None;
        }
        let mut buf = vec![0u8; needed];
        let mut written: usize = 0;
        let res = unsafe { sys::ghostty_grid_ref_hyperlink_uri(&r, buf.as_mut_ptr(), buf.len(), &mut written) };
        if res != sys::GHOSTTY_SUCCESS || written == 0 {
            return None;
        }
        buf.truncate(written);
        String::from_utf8(buf).ok()
    }

    /// OSC 8 hyperlink span `(start_col, end_col_excl, uri)` covering `(col, row)`.
    pub fn osc8_link_at(&self, col: u16, row: u16) -> Option<(usize, usize, String)> {
        let uri = self.cell_hyperlink_uri(col, row)?;
        let cols = self.cols();
        let mut start = col;
        while start > 0 && self.cell_hyperlink_uri(start - 1, row).as_deref() == Some(uri.as_str()) {
            start -= 1;
        }
        let mut end = col + 1;
        while end < cols && self.cell_hyperlink_uri(end, row).as_deref() == Some(uri.as_str()) {
            end += 1;
        }
        Some((start as usize, end as usize, uri))
    }

    /// Plain characters of a viewport row along with their starting column index,
    /// skipping wide-char spacer cells so URL detection maps cleanly to columns.
    pub fn viewport_row_chars(&self, row: u16) -> Vec<(usize, char)> {
        self.row_chars(sys::GHOSTTY_POINT_TAG_VIEWPORT, u32::from(row))
    }

    /// [`Self::viewport_row_chars`] of a row counted from the top of the
    /// viewport, also above it (negative) or below, and whether its line goes
    /// on in the next one. `None` past the ends of the history.
    pub fn wrapped_row(&self, row: i64) -> Option<(Vec<(usize, char)>, bool)> {
        let (tag, y) = match u16::try_from(row) {
            Ok(y) if y < self.rows() => (sys::GHOSTTY_POINT_TAG_VIEWPORT, u32::from(y)),
            _ => {
                let (_, top) = self.grid_ref_to_screen(&self.viewport_grid_ref(0, 0)?)?;
                (sys::GHOSTTY_POINT_TAG_SCREEN, u32::try_from(i64::from(top) + row).ok()?)
            }
        };
        let wraps = Self::row_wraps(&self.grid_ref_at(tag, 0, y)?);
        Some((self.row_chars(tag, y), wraps))
    }

    /// The cursor's line up to the cursor, wherever the viewport is. `None`
    /// with text at the cursor or after it, on a row that continues the one
    /// above, or while a full-screen program or one that uses the mouse runs.
    pub fn cursor_line(&self) -> Option<String> {
        if self.is_alt_screen() || self.mouse_tracking() {
            return None;
        }
        let (x, y) = self.cursor_pos();
        if y > 0
            && self
                .grid_ref_at(sys::GHOSTTY_POINT_TAG_ACTIVE, 0, u32::from(y) - 1)
                .is_some_and(|r| Self::row_wraps(&r))
        {
            return None;
        }
        let chars = self.row_chars(sys::GHOSTTY_POINT_TAG_ACTIVE, u32::from(y));
        let at = chars.partition_point(|(c, _)| *c < usize::from(x));
        let (before, after) = chars.split_at(at);
        after
            .iter()
            .all(|(_, ch)| *ch == ' ')
            .then(|| before.iter().map(|(_, ch)| *ch).collect())
    }

    /// Whether the line of a row goes on in the next one.
    fn row_wraps(r: &sys::GhosttyGridRef) -> bool {
        let mut wraps = false;
        let mut raw_row: sys::GhosttyRow = 0;
        if unsafe { sys::ghostty_grid_ref_row(r, &mut raw_row) } == sys::GHOSTTY_SUCCESS {
            unsafe {
                let _ = sys::ghostty_row_get(raw_row, sys::GHOSTTY_ROW_DATA_WRAP, ptr::from_mut(&mut wraps).cast());
            }
        }
        wraps
    }

    fn row_chars(&self, tag: sys::GhosttyPointTag, row: u32) -> Vec<(usize, char)> {
        let cols = self.cols();
        let mut out = Vec::with_capacity(cols as usize);
        for c in 0..cols {
            let Some(r) = self.grid_ref_at(tag, c, row) else {
                continue;
            };
            let mut cell: sys::GhosttyCell = 0;
            if unsafe { sys::ghostty_grid_ref_cell(&r, &mut cell) } != sys::GHOSTTY_SUCCESS {
                continue;
            }
            let mut wide: sys::GhosttyCellWide = sys::GHOSTTY_CELL_WIDE_NARROW;
            unsafe {
                let _ = sys::ghostty_cell_get(cell, sys::GHOSTTY_CELL_DATA_WIDE, ptr::from_mut(&mut wide).cast());
            }
            if matches!(CellWide::from_c(wide), CellWide::SpacerTail | CellWide::SpacerHead) {
                continue;
            }
            let mut cp: u32 = 0;
            unsafe {
                let _ = sys::ghostty_cell_get(cell, sys::GHOSTTY_CELL_DATA_CODEPOINT, ptr::from_mut(&mut cp).cast());
            }
            let ch = if cp == 0 {
                ' '
            } else {
                char::from_u32(cp).unwrap_or(' ')
            };
            out.push((c as usize, ch));
        }
        out
    }

    /// Monotonic counter bumped by `libghostty-vt` whenever activity makes cold
    /// scrollback pages eligible for compression or resets idle tracking.
    pub fn compression_activity(&self) -> u64 {
        let mut act: u64 = 0;
        unsafe {
            let _ = sys::ghostty_terminal_compression_activity(self.raw, &mut act);
        }
        act
    }

    /// Compress one batch of cold scrollback pages incrementally with LZ4 when idle.
    pub fn compress_incremental(&mut self) -> CompressionResult {
        let mut res = sys::GHOSTTY_TERMINAL_COMPRESSION_RESULT_UNSUPPORTED;
        self.touch();
        unsafe {
            let _ =
                sys::ghostty_terminal_compress(self.raw, sys::GHOSTTY_TERMINAL_COMPRESSION_MODE_INCREMENTAL, &mut res);
        }
        match res {
            sys::GHOSTTY_TERMINAL_COMPRESSION_RESULT_PENDING => CompressionResult::Pending,
            sys::GHOSTTY_TERMINAL_COMPRESSION_RESULT_COMPLETE => CompressionResult::Complete,
            _ => CompressionResult::Unsupported,
        }
    }

    /// Pointer shape requested by the running program via OSC 22.
    pub fn mouse_shape(&self) -> MouseShape {
        let mut s: sys::GhosttyMouseShape = sys::GHOSTTY_MOUSE_SHAPE_DEFAULT;
        unsafe {
            let _ = sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_MOUSE_SHAPE,
                ptr::from_mut(&mut s).cast(),
            );
        }
        match s {
            sys::GHOSTTY_MOUSE_SHAPE_POINTER => MouseShape::Pointer,
            sys::GHOSTTY_MOUSE_SHAPE_CROSSHAIR => MouseShape::Crosshair,
            sys::GHOSTTY_MOUSE_SHAPE_TEXT => MouseShape::Text,
            sys::GHOSTTY_MOUSE_SHAPE_NOT_ALLOWED => MouseShape::NotAllowed,
            sys::GHOSTTY_MOUSE_SHAPE_GRAB => MouseShape::Grab,
            sys::GHOSTTY_MOUSE_SHAPE_GRABBING => MouseShape::Grabbing,
            sys::GHOSTTY_MOUSE_SHAPE_COL_RESIZE => MouseShape::ColResize,
            sys::GHOSTTY_MOUSE_SHAPE_ROW_RESIZE => MouseShape::RowResize,
            _ => MouseShape::Default,
        }
    }

    /// Look up RGBA8 pixel data for a Kitty Graphics image ID.
    pub fn kitty_image_rgba(&self, image_id: u32) -> Option<(u32, u32, u64, Vec<u8>)> {
        let mut gfx: sys::GhosttyKittyGraphics = ptr::null_mut();
        if unsafe {
            sys::ghostty_terminal_get(
                self.raw,
                sys::GHOSTTY_TERMINAL_DATA_KITTY_GRAPHICS,
                ptr::from_mut(&mut gfx).cast(),
            )
        } != sys::GHOSTTY_SUCCESS
            || gfx.is_null()
        {
            return None;
        }
        let img = unsafe { sys::ghostty_kitty_graphics_image(gfx, image_id) };
        if img.is_null() {
            return None;
        }
        let (mut w, mut h, mut generation, mut fmt) = (0u32, 0u32, 0u64, sys::GHOSTTY_KITTY_IMAGE_FORMAT_RGBA);
        let mut pixels = sys::GhosttyString {
            ptr: ptr::null(),
            len: 0,
        };
        unsafe {
            if sys::ghostty_kitty_graphics_image_get(
                img,
                sys::GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_WIDTH,
                ptr::from_mut(&mut w).cast(),
            ) != sys::GHOSTTY_SUCCESS
                || sys::ghostty_kitty_graphics_image_get(
                    img,
                    sys::GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_HEIGHT,
                    ptr::from_mut(&mut h).cast(),
                ) != sys::GHOSTTY_SUCCESS
                || sys::ghostty_kitty_graphics_image_get(
                    img,
                    sys::GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_FORMAT,
                    ptr::from_mut(&mut fmt).cast(),
                ) != sys::GHOSTTY_SUCCESS
                || sys::ghostty_kitty_graphics_image_get(
                    img,
                    sys::GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_PIXELS,
                    ptr::from_mut(&mut pixels).cast(),
                ) != sys::GHOSTTY_SUCCESS
            {
                return None;
            }
            let _ = sys::ghostty_kitty_graphics_image_get(
                img,
                sys::GHOSTTY_KITTY_GRAPHICS_IMAGE_DATA_GENERATION,
                ptr::from_mut(&mut generation).cast(),
            );
        }
        if w == 0 || h == 0 || pixels.ptr.is_null() || pixels.len == 0 {
            return None;
        }
        let src = unsafe { std::slice::from_raw_parts(pixels.ptr, pixels.len) };
        // GPUI RenderImage expects BGRA (same as remote.rs / image::RgbaImage -> BGRA).
        // Return RGBA here so callers can convert or crop with `image::RgbaImage`.
        let px_count = (w as usize).checked_mul(h as usize)?;
        let rgba = match fmt {
            sys::GHOSTTY_KITTY_IMAGE_FORMAT_RGBA => {
                if src.len() < px_count * 4 {
                    return None;
                }
                src[..px_count * 4].to_vec()
            }
            sys::GHOSTTY_KITTY_IMAGE_FORMAT_RGB => {
                if src.len() < px_count * 3 {
                    return None;
                }
                let mut out = Vec::with_capacity(px_count * 4);
                for c in src[..px_count * 3].as_chunks::<3>().0 {
                    out.extend_from_slice(&[c[0], c[1], c[2], 255]);
                }
                out
            }
            sys::GHOSTTY_KITTY_IMAGE_FORMAT_GRAY_ALPHA => {
                if src.len() < px_count * 2 {
                    return None;
                }
                let mut out = Vec::with_capacity(px_count * 4);
                for c in src[..px_count * 2].as_chunks::<2>().0 {
                    out.extend_from_slice(&[c[0], c[0], c[0], c[1]]);
                }
                out
            }
            sys::GHOSTTY_KITTY_IMAGE_FORMAT_GRAY => {
                if src.len() < px_count {
                    return None;
                }
                let mut out = Vec::with_capacity(px_count * 4);
                for &g in &src[..px_count] {
                    out.extend_from_slice(&[g, g, g, 255]);
                }
                out
            }
            _ => return None,
        };
        Some((w, h, generation, rgba))
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        self.reap();
        // Free the C terminal before `self.state` is dropped so callbacks can
        // never see a dangling userdata pointer.
        unsafe {
            sys::ghostty_terminal_free(self.raw);
        }
    }
}

// ---- RenderState ------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RenderDirty {
    Clean,
    Partial,
    Full,
}

#[derive(Clone, Copy, Debug)]
pub struct RenderCursor {
    pub viewport_x: u16,
    pub viewport_y: u16,
    pub shape: CursorShape,
    #[allow(dead_code)]
    pub password_input: bool,
}

#[derive(Clone, Copy)]
pub struct RenderColors {
    pub background: Rgb,
    pub foreground: Rgb,
    pub cursor: Option<Rgb>,
    pub palette: [Rgb; 256],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageLayer {
    BelowBackground,
    BelowText,
    AboveText,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImagePlacement {
    pub image_id: u32,
    pub generation: u64,
    pub layer: ImageLayer,
    pub z: i32,
    pub viewport_col: i32,
    pub viewport_row: i32,
    pub grid_cols: u32,
    pub grid_rows: u32,
    pub cell_offset_x: u32,
    pub cell_offset_y: u32,
    pub pixel_width: u32,
    pub pixel_height: u32,
    pub source_x: u32,
    pub source_y: u32,
    pub source_width: u32,
    pub source_height: u32,
}

pub struct CellData<'a> {
    pub col: usize,
    pub text: &'a str,
    pub wide: CellWide,
    pub fg: Rgb,
    pub bg: Rgb,
    pub underline_color: Option<Rgb>,
    pub underline: UnderlineKind,
    pub bold: bool,
    pub italic: bool,
    pub faint: bool,
    pub inverse: bool,
    pub invisible: bool,
    pub strike: bool,
    pub overline: bool,
    pub selected: bool,
}

pub struct RenderState {
    raw: sys::GhosttyRenderState,
    row_iter: sys::GhosttyRenderStateRowIterator,
    cells: sys::GhosttyRenderStateRowCells,
    img_iter: sys::GhosttyRenderStateImageIterator,
    utf8_buf: Vec<u8>,
}

unsafe impl Send for RenderState {}

impl RenderState {
    pub fn new() -> Self {
        init_sys();
        let (mut raw, mut row_iter, mut cells, mut img_iter) =
            (ptr::null_mut(), ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
        unsafe {
            assert_eq!(
                sys::ghostty_render_state_new(ptr::null(), &mut raw),
                sys::GHOSTTY_SUCCESS
            );
            assert_eq!(
                sys::ghostty_render_state_row_iterator_new(ptr::null(), &mut row_iter),
                sys::GHOSTTY_SUCCESS
            );
            assert_eq!(
                sys::ghostty_render_state_row_cells_new(ptr::null(), &mut cells),
                sys::GHOSTTY_SUCCESS
            );
            assert_eq!(
                sys::ghostty_render_state_image_iterator_new(ptr::null(), &mut img_iter),
                sys::GHOSTTY_SUCCESS
            );
        }
        Self {
            raw,
            row_iter,
            cells,
            img_iter,
            utf8_buf: vec![0u8; 256],
        }
    }

    pub fn begin_update(&mut self, term: &Terminal) {
        unsafe {
            let _ = sys::ghostty_render_state_begin_update(self.raw, term.raw());
        }
    }

    pub fn end_update(&mut self) {
        unsafe {
            let _ = sys::ghostty_render_state_end_update(self.raw);
        }
    }

    pub fn clean(&mut self) {
        unsafe {
            let _ = sys::ghostty_render_state_clean(self.raw);
        }
    }

    pub fn mark_full_dirty(&mut self) {
        let full = sys::GHOSTTY_RENDER_STATE_DIRTY_FULL;
        unsafe {
            let _ = sys::ghostty_render_state_set(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_OPT_DIRTY,
                ptr::from_ref(&full).cast(),
            );
        }
    }

    pub fn dirty(&self) -> RenderDirty {
        let mut d = sys::GHOSTTY_RENDER_STATE_DIRTY_FALSE;
        unsafe {
            let _ = sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_DIRTY,
                ptr::from_mut(&mut d).cast(),
            );
        }
        match d {
            sys::GHOSTTY_RENDER_STATE_DIRTY_FULL => RenderDirty::Full,
            sys::GHOSTTY_RENDER_STATE_DIRTY_PARTIAL => RenderDirty::Partial,
            _ => RenderDirty::Clean,
        }
    }

    pub fn dimensions(&self) -> (u16, u16) {
        let (mut cols, mut rows) = (0u16, 0u16);
        unsafe {
            let _ = sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_COLS,
                ptr::from_mut(&mut cols).cast(),
            );
            let _ = sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_ROWS,
                ptr::from_mut(&mut rows).cast(),
            );
        }
        (cols, rows)
    }

    pub fn cursor(&self) -> Option<RenderCursor> {
        let mut c = sys::GhosttyRenderStateCursor {
            size: std::mem::size_of::<sys::GhosttyRenderStateCursor>(),
            viewport_has_value: false,
            viewport_x: 0,
            viewport_y: 0,
            wide_tail: false,
            visible: false,
            blinking: false,
            password_input: false,
            visual_style: sys::GHOSTTY_CURSOR_STYLE_BLOCK,
        };
        let res = unsafe {
            sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_CURSOR,
                ptr::from_mut(&mut c).cast(),
            )
        };
        if res != sys::GHOSTTY_SUCCESS || !c.visible || !c.viewport_has_value {
            return None;
        }
        Some(RenderCursor {
            viewport_x: c.viewport_x,
            viewport_y: c.viewport_y,
            shape: CursorShape::from_c(c.visual_style),
            password_input: c.password_input,
        })
    }

    /// True when the terminal cursor reports password input, even if the cursor is hidden.
    pub fn password_input(&self) -> bool {
        let mut c = sys::GhosttyRenderStateCursor {
            size: std::mem::size_of::<sys::GhosttyRenderStateCursor>(),
            viewport_has_value: false,
            viewport_x: 0,
            viewport_y: 0,
            wide_tail: false,
            visible: false,
            blinking: false,
            password_input: false,
            visual_style: sys::GHOSTTY_CURSOR_STYLE_BLOCK,
        };
        let res = unsafe {
            sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_CURSOR,
                ptr::from_mut(&mut c).cast(),
            )
        };
        res == sys::GHOSTTY_SUCCESS && c.password_input
    }

    pub fn colors(&self) -> RenderColors {
        let mut c = sys::GhosttyRenderStateColors {
            size: std::mem::size_of::<sys::GhosttyRenderStateColors>(),
            background: sys::GhosttyColorRgb::default(),
            foreground: sys::GhosttyColorRgb::default(),
            cursor: sys::GhosttyColorRgb::default(),
            cursor_has_value: false,
            palette: [sys::GhosttyColorRgb::default(); 256],
        };
        unsafe {
            let _ = sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_COLORS,
                ptr::from_mut(&mut c).cast(),
            );
        }
        let mut palette = [Rgb { r: 0, g: 0, b: 0 }; 256];
        for (dst, src) in palette.iter_mut().zip(c.palette.iter()) {
            *dst = rgb_from_c(*src);
        }
        RenderColors {
            background: rgb_from_c(c.background),
            foreground: rgb_from_c(c.foreground),
            cursor: c.cursor_has_value.then(|| rgb_from_c(c.cursor)),
            palette,
        }
    }

    pub fn image_placements_generation(&self) -> u64 {
        let mut g: u64 = 0;
        unsafe {
            let _ = sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_IMAGE_PLACEMENTS_GENERATION,
                ptr::from_mut(&mut g).cast(),
            );
        }
        g
    }

    pub fn image_placements(&mut self) -> Vec<ImagePlacement> {
        let mut out = Vec::new();
        let res = unsafe {
            sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_IMAGE_ITERATOR,
                ptr::from_mut(&mut self.img_iter).cast(),
            )
        };
        if res != sys::GHOSTTY_SUCCESS {
            return out;
        }
        while unsafe { sys::ghostty_render_state_image_iterator_next(self.img_iter) } {
            let (mut image_id, mut generation, mut layer_c, mut z) = (0u32, 0u64, 0, 0i32);
            let (mut vcol, mut vrow, mut gcols, mut grows) = (0i32, 0i32, 0u32, 0u32);
            let (mut ox, mut oy, mut pw, mut ph) = (0u32, 0u32, 0u32, 0u32);
            let (mut sx, mut sy, mut sw, mut sh) = (0u32, 0u32, 0u32, 0u32);
            unsafe {
                let it = self.img_iter;
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_IMAGE_ID,
                    ptr::from_mut(&mut image_id).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_IMAGE_GENERATION,
                    ptr::from_mut(&mut generation).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_LAYER,
                    ptr::from_mut(&mut layer_c).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_Z,
                    ptr::from_mut(&mut z).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_VIEWPORT_COL,
                    ptr::from_mut(&mut vcol).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_VIEWPORT_ROW,
                    ptr::from_mut(&mut vrow).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_GRID_COLS,
                    ptr::from_mut(&mut gcols).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_GRID_ROWS,
                    ptr::from_mut(&mut grows).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_CELL_OFFSET_X,
                    ptr::from_mut(&mut ox).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_CELL_OFFSET_Y,
                    ptr::from_mut(&mut oy).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_PIXEL_WIDTH,
                    ptr::from_mut(&mut pw).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_PIXEL_HEIGHT,
                    ptr::from_mut(&mut ph).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_SOURCE_X,
                    ptr::from_mut(&mut sx).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_SOURCE_Y,
                    ptr::from_mut(&mut sy).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_SOURCE_WIDTH,
                    ptr::from_mut(&mut sw).cast(),
                );
                let _ = sys::ghostty_render_state_image_get(
                    it,
                    sys::GHOSTTY_RENDER_STATE_IMAGE_DATA_SOURCE_HEIGHT,
                    ptr::from_mut(&mut sh).cast(),
                );
            }
            let layer = match layer_c {
                sys::GHOSTTY_IMAGE_LAYER_BELOW_BACKGROUND => ImageLayer::BelowBackground,
                sys::GHOSTTY_IMAGE_LAYER_BELOW_TEXT => ImageLayer::BelowText,
                _ => ImageLayer::AboveText,
            };
            out.push(ImagePlacement {
                image_id,
                generation,
                layer,
                z,
                viewport_col: vcol,
                viewport_row: vrow,
                grid_cols: gcols,
                grid_rows: grows,
                cell_offset_x: ox,
                cell_offset_y: oy,
                pixel_width: pw,
                pixel_height: ph,
                source_x: sx,
                source_y: sy,
                source_width: sw,
                source_height: sh,
            });
        }
        out
    }

    /// Visit each viewport row matching `should_visit_row(row_idx, dirty)`,
    /// invoking `on_event` with `None` at the start of a row and `Some(CellData)`
    /// for each cell in that row.
    pub fn visit_rows(
        &mut self,
        colors: &RenderColors,
        mut should_visit_row: impl FnMut(usize, bool) -> bool,
        mut on_event: impl FnMut(usize, Option<CellData<'_>>),
    ) {
        let res = unsafe {
            sys::ghostty_render_state_get(
                self.raw,
                sys::GHOSTTY_RENDER_STATE_DATA_ROW_ITERATOR,
                ptr::from_mut(&mut self.row_iter).cast(),
            )
        };
        if res != sys::GHOSTTY_SUCCESS {
            return;
        }
        let mut row_idx = 0usize;
        while unsafe { sys::ghostty_render_state_row_iterator_next(self.row_iter) } {
            let mut row_dirty = false;
            unsafe {
                let _ = sys::ghostty_render_state_row_get(
                    self.row_iter,
                    sys::GHOSTTY_RENDER_STATE_ROW_DATA_DIRTY,
                    ptr::from_mut(&mut row_dirty).cast(),
                );
            }
            if should_visit_row(row_idx, row_dirty) {
                on_event(row_idx, None);
                let cells_res = unsafe {
                    sys::ghostty_render_state_row_get(
                        self.row_iter,
                        sys::GHOSTTY_RENDER_STATE_ROW_DATA_CELLS,
                        ptr::from_mut(&mut self.cells).cast(),
                    )
                };
                if cells_res == sys::GHOSTTY_SUCCESS {
                    let mut col = 0usize;
                    while unsafe { sys::ghostty_render_state_row_cells_next(self.cells) } {
                        let mut raw_cell: sys::GhosttyCell = 0;
                        let mut wide_c: sys::GhosttyCellWide = sys::GHOSTTY_CELL_WIDE_NARROW;
                        let mut has_styling = false;
                        let mut selected = false;
                        unsafe {
                            let _ = sys::ghostty_render_state_row_cells_get(
                                self.cells,
                                sys::GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_RAW,
                                ptr::from_mut(&mut raw_cell).cast(),
                            );
                            let _ = sys::ghostty_cell_get(
                                raw_cell,
                                sys::GHOSTTY_CELL_DATA_WIDE,
                                ptr::from_mut(&mut wide_c).cast(),
                            );
                            let _ = sys::ghostty_render_state_row_cells_get(
                                self.cells,
                                sys::GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_HAS_STYLING,
                                ptr::from_mut(&mut has_styling).cast(),
                            );
                            let _ = sys::ghostty_render_state_row_cells_get(
                                self.cells,
                                sys::GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_SELECTED,
                                ptr::from_mut(&mut selected).cast(),
                            );
                        }
                        let mut bg_c = sys::GhosttyColorRgb::default();
                        let bg = if unsafe {
                            sys::ghostty_render_state_row_cells_get(
                                self.cells,
                                sys::GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_BG_COLOR,
                                ptr::from_mut(&mut bg_c).cast(),
                            )
                        } == sys::GHOSTTY_SUCCESS
                        {
                            rgb_from_c(bg_c)
                        } else {
                            colors.background
                        };

                        let mut fg = colors.foreground;
                        let mut underline_color = None;
                        let mut underline = UnderlineKind::None;
                        let (mut bold, mut italic, mut faint, mut inverse, mut invisible, mut strike, mut overline) =
                            (false, false, false, false, false, false, false);

                        if has_styling {
                            let mut fg_c = sys::GhosttyColorRgb::default();
                            if unsafe {
                                sys::ghostty_render_state_row_cells_get(
                                    self.cells,
                                    sys::GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_FG_COLOR,
                                    ptr::from_mut(&mut fg_c).cast(),
                                )
                            } == sys::GHOSTTY_SUCCESS
                            {
                                fg = rgb_from_c(fg_c);
                            }
                            let mut style = sys::GhosttyStyle {
                                fg_color: sys::GhosttyStyleColor {
                                    tag: 0,
                                    value: sys::GhosttyStyleColorValue { palette: 0 },
                                },
                                bg_color: sys::GhosttyStyleColor {
                                    tag: 0,
                                    value: sys::GhosttyStyleColorValue { palette: 0 },
                                },
                                underline_color: sys::GhosttyStyleColor {
                                    tag: 0,
                                    value: sys::GhosttyStyleColorValue { palette: 0 },
                                },
                                flags: 0,
                                reserved: 0,
                            };
                            if unsafe {
                                sys::ghostty_render_state_row_cells_get(
                                    self.cells,
                                    sys::GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_STYLE,
                                    ptr::from_mut(&mut style).cast(),
                                )
                            } == sys::GHOSTTY_SUCCESS
                            {
                                let f = style.flags;
                                bold = (f & sys::GHOSTTY_STYLE_FLAG_BOLD) != 0;
                                italic = (f & sys::GHOSTTY_STYLE_FLAG_ITALIC) != 0;
                                faint = (f & sys::GHOSTTY_STYLE_FLAG_FAINT) != 0;
                                inverse = (f & sys::GHOSTTY_STYLE_FLAG_INVERSE) != 0;
                                invisible = (f & sys::GHOSTTY_STYLE_FLAG_INVISIBLE) != 0;
                                strike = (f & sys::GHOSTTY_STYLE_FLAG_STRIKETHROUGH) != 0;
                                overline = (f & sys::GHOSTTY_STYLE_FLAG_OVERLINE) != 0;
                                underline = UnderlineKind::from_style_flags(f);
                                underline_color = resolve_style_color(style.underline_color, &colors.palette);
                            }
                        }

                        // Read full grapheme UTF-8 bytes into reusable scratch buffer.
                        let mut gbuf = sys::GhosttyBuffer {
                            ptr: self.utf8_buf.as_mut_ptr(),
                            cap: self.utf8_buf.len(),
                            len: 0,
                        };
                        let mut r = unsafe {
                            sys::ghostty_render_state_row_cells_get(
                                self.cells,
                                sys::GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_GRAPHEMES_UTF8,
                                ptr::from_mut(&mut gbuf).cast(),
                            )
                        };
                        if r == sys::GHOSTTY_OUT_OF_SPACE && gbuf.len > self.utf8_buf.len() {
                            self.utf8_buf.resize(gbuf.len, 0);
                            gbuf.ptr = self.utf8_buf.as_mut_ptr();
                            gbuf.cap = self.utf8_buf.len();
                            r = unsafe {
                                sys::ghostty_render_state_row_cells_get(
                                    self.cells,
                                    sys::GHOSTTY_RENDER_STATE_ROW_CELLS_DATA_GRAPHEMES_UTF8,
                                    ptr::from_mut(&mut gbuf).cast(),
                                )
                            };
                        }
                        let text = if r == sys::GHOSTTY_SUCCESS && gbuf.len > 0 {
                            std::str::from_utf8(&self.utf8_buf[..gbuf.len]).unwrap_or(" ")
                        } else {
                            ""
                        };

                        on_event(
                            row_idx,
                            Some(CellData {
                                col,
                                text,
                                wide: CellWide::from_c(wide_c),
                                fg,
                                bg,
                                underline_color,
                                underline,
                                bold,
                                italic,
                                faint,
                                inverse,
                                invisible,
                                strike,
                                overline,
                                selected,
                            }),
                        );
                        col += 1;
                    }
                }
            }
            row_idx += 1;
        }
    }
}

fn resolve_style_color(c: sys::GhosttyStyleColor, palette: &[Rgb; 256]) -> Option<Rgb> {
    match c.tag {
        sys::GHOSTTY_STYLE_COLOR_PALETTE => Some(palette[unsafe { c.value.palette } as usize]),
        sys::GHOSTTY_STYLE_COLOR_RGB => Some(rgb_from_c(unsafe { c.value.rgb })),
        _ => None,
    }
}

impl Drop for RenderState {
    fn drop(&mut self) {
        unsafe {
            sys::ghostty_render_state_image_iterator_free(self.img_iter);
            sys::ghostty_render_state_row_cells_free(self.cells);
            sys::ghostty_render_state_row_iterator_free(self.row_iter);
            sys::ghostty_render_state_free(self.raw);
        }
    }
}

// ---- Search -----------------------------------------------------------------

/// A highlight range clipped to viewport coordinates: `(row, start_col, end_col_inclusive)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ViewportSpan {
    pub row: usize,
    pub start_col: usize,
    pub end_col: usize,
}

/// What the find bar shows after [`Search::refresh`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchFrame {
    /// Matches in the viewport.
    pub visible: Vec<ViewportSpan>,
    /// The selected match, where it is in the viewport.
    pub current: Vec<ViewportSpan>,
    pub total: usize,
    pub index: Option<usize>,
    /// Still going through the history: `total` can grow.
    pub searching: bool,
    /// Call `refresh` again after this long to catch up (`None`: up to date).
    pub wake_in: Option<Duration>,
}

/// After catching up with a change in `c`, wait `REFEED_FACTOR × c` before
/// the next catch-up, so searching never takes more than ~10 % of the time
/// while output streams in (a catch-up costs more the more matches there are).
const REFEED_FACTOR: u32 = 9;

/// `(screen_row, start_col, end_col_inclusive)`.
type ScreenSpan = (u32, u16, u16);

/// Search over a terminal's screen and history. It works in bounded steps:
/// [`Self::refresh`] advances it a little each frame and [`Self::run`] lets
/// go of the terminal between steps. It belongs to the terminal generation
/// it was created for; against any other it finds nothing.
pub struct Search {
    raw: sys::GhosttySearch,
    term: Arc<Mutex<Terminal>>,
    generation: u64,
    /// The terminal was replaced (snapshot restore): results are not shown.
    stale: bool,
    has_needle: bool,
    /// Revision the cached highlights were taken at (right after a feed).
    cache_revision: Option<u64>,
    cached: Vec<ScreenSpan>,
    cached_selected: Vec<ScreenSpan>,
    /// Throttle for catching up with terminal changes.
    next_feed: Option<Instant>,
    /// Catch up on the next refresh whatever the throttle says.
    force: bool,
}

impl Search {
    pub fn new(term: Arc<Mutex<Terminal>>) -> Self {
        let (raw, generation) = {
            let t = term.lock().unwrap_or_else(|e| e.into_inner());
            let mut s: sys::GhosttySearch = ptr::null_mut();
            let res = unsafe { sys::ghostty_search_new(ptr::null(), &mut s, t.raw()) };
            assert_eq!(res, sys::GHOSTTY_SUCCESS, "ghostty_search_new failed: {res}");
            (s, t.generation())
        };
        Self {
            raw,
            term,
            generation,
            stale: false,
            has_needle: false,
            cache_revision: None,
            cached: Vec::new(),
            cached_selected: Vec::new(),
            next_feed: None,
            force: true,
        }
    }

    /// Whether this search was made for `term` as it is now.
    fn check(&mut self, term: &Terminal) -> bool {
        if term.generation() != self.generation && !self.stale {
            self.stale = true;
            self.cached.clear();
            self.cached_selected.clear();
        }
        !self.stale
    }

    /// The terminal it searched was replaced: make a new search.
    pub fn is_stale(&self) -> bool {
        self.stale
    }

    pub fn set_needle(&mut self, needle: &str) {
        let term = self.term.clone();
        let t = term.lock().unwrap_or_else(|e| e.into_inner());
        if !self.check(&t) {
            return;
        }
        self.has_needle = !needle.is_empty();
        self.cache_revision = None;
        self.cached.clear();
        self.cached_selected.clear();
        self.force = true;
        self.next_feed = None;
        if needle.is_empty() {
            unsafe {
                let _ = sys::ghostty_search_set(self.raw, sys::GHOSTTY_SEARCH_OPT_NEEDLE, ptr::null());
            }
            return;
        }
        let s = sys::GhosttyString {
            ptr: needle.as_ptr(),
            len: needle.len(),
        };
        unsafe {
            let _ = sys::ghostty_search_set(self.raw, sys::GHOSTTY_SEARCH_OPT_NEEDLE, ptr::from_ref(&s).cast());
        }
    }

    fn status(&self) -> sys::GhosttySearchStatus {
        let mut st: sys::GhosttySearchStatus = sys::GHOSTTY_SEARCH_STATUS_COMPLETE;
        unsafe {
            let _ = sys::ghostty_search_get(self.raw, sys::GHOSTTY_SEARCH_DATA_STATUS, ptr::from_mut(&mut st).cast());
        }
        st
    }

    /// Bounded progress on data the search already copied; never reads the
    /// terminal, so it needs no lock.
    fn tick(&mut self) -> sys::GhosttySearchStatus {
        let mut st: sys::GhosttySearchStatus = sys::GHOSTTY_SEARCH_STATUS_COMPLETE;
        if unsafe { sys::ghostty_search_tick(self.raw, &mut st) } != sys::GHOSTTY_SUCCESS {
            return sys::GHOSTTY_SEARCH_STATUS_COMPLETE;
        }
        st
    }

    /// Catch up with the terminal completely. Unlike `ghostty_search_run`, the
    /// terminal is locked only for each bounded feed, so its reader thread and
    /// the UI keep going while a large history is searched.
    pub fn run(&mut self) {
        let term = self.term.clone();
        let feed = |s: &mut Self| {
            let t = term.lock().unwrap_or_else(|e| e.into_inner());
            if !s.check(&t) {
                return false;
            }
            unsafe { sys::ghostty_search_feed(s.raw) == sys::GHOSTTY_SUCCESS }
        };
        if !feed(self) {
            return;
        }
        loop {
            match self.tick() {
                sys::GHOSTTY_SEARCH_STATUS_RUNNING => {}
                sys::GHOSTTY_SEARCH_STATUS_FEED_REQUIRED => {
                    if !feed(self) {
                        return;
                    }
                }
                _ => return,
            }
        }
    }

    /// Advance for about `budget` (`term` is this search's terminal, already
    /// locked by the caller) and return what to draw. Catching up with new
    /// output is throttled (see [`REFEED_FACTOR`]); between catch-ups the
    /// highlights of the last one are shown where they were on the screen.
    pub fn refresh(&mut self, term: &Terminal, budget: Duration) -> SearchFrame {
        if !self.check(term) || !self.has_needle {
            return SearchFrame::default();
        }
        let start = Instant::now();
        let mut fed = false;
        loop {
            let status = self.status();
            if status == sys::GHOSTTY_SEARCH_STATUS_RUNNING {
                self.tick();
                if self.status() == sys::GHOSTTY_SEARCH_STATUS_COMPLETE {
                    self.force = true;
                }
            } else {
                let changed = self.force || self.cache_revision != Some(term.revision());
                let throttled =
                    status == sys::GHOSTTY_SEARCH_STATUS_COMPLETE && self.next_feed.is_some_and(|t| Instant::now() < t);
                if status == sys::GHOSTTY_SEARCH_STATUS_COMPLETE && (!changed || (throttled && !self.force)) {
                    break;
                }
                let t0 = Instant::now();
                if unsafe { sys::ghostty_search_feed(self.raw) } != sys::GHOSTTY_SUCCESS {
                    break;
                }
                if status == sys::GHOSTTY_SEARCH_STATUS_COMPLETE {
                    self.next_feed = Some(Instant::now() + t0.elapsed() * REFEED_FACTOR);
                }
                self.force = false;
                self.cache_revision = Some(term.revision());
                fed = true;
            }
            if start.elapsed() >= budget {
                break;
            }
        }
        if fed {
            self.cache_highlights(term);
        }
        let status = self.status();
        let wake_in = if status != sys::GHOSTTY_SEARCH_STATUS_COMPLETE || self.force {
            Some(Duration::ZERO)
        } else if self.cache_revision != Some(term.revision()) {
            Some(
                self.next_feed
                    .map_or(Duration::ZERO, |t| t.saturating_duration_since(Instant::now())),
            )
        } else {
            None
        };
        let (visible, current) = self.viewport_spans(term);
        SearchFrame {
            visible,
            current,
            total: self.total_matches(),
            index: self.selected_index(),
            searching: status != sys::GHOSTTY_SEARCH_STATUS_COMPLETE,
            wake_in,
        }
    }

    /// Catch up completely and return `(viewport matches, selected match)`.
    /// Blocks for as long as the history takes: the UI uses [`Self::refresh`].
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn collect_viewport_spans(&mut self, term: &Terminal) -> (Vec<ViewportSpan>, Vec<ViewportSpan>) {
        self.force = true;
        let f = self.refresh(term, Duration::MAX);
        (f.visible, f.current)
    }

    /// Keep the highlights of the feed just done in screen coordinates: the
    /// grid references behind them are only valid until the next write.
    fn cache_highlights(&mut self, term: &Terminal) {
        self.cached.clear();
        self.cached_selected.clear();
        let mut needed_buf = sys::GhosttySelectionBuffer {
            ptr: ptr::null_mut(),
            cap: 0,
            len: 0,
        };
        let r = unsafe {
            sys::ghostty_search_get(
                self.raw,
                sys::GHOSTTY_SEARCH_DATA_VIEWPORT_MATCHES,
                ptr::from_mut(&mut needed_buf).cast(),
            )
        };
        let mut raw_matches = Vec::new();
        if (r == sys::GHOSTTY_OUT_OF_SPACE || r == sys::GHOSTTY_SUCCESS) && needed_buf.len > 0 {
            raw_matches.resize(needed_buf.len, sys::GhosttySelection::default());
            let mut fill_buf = sys::GhosttySelectionBuffer {
                ptr: raw_matches.as_mut_ptr(),
                cap: raw_matches.len(),
                len: 0,
            };
            if unsafe {
                sys::ghostty_search_get(
                    self.raw,
                    sys::GHOSTTY_SEARCH_DATA_VIEWPORT_MATCHES,
                    ptr::from_mut(&mut fill_buf).cast(),
                )
            } == sys::GHOSTTY_SUCCESS
            {
                raw_matches.truncate(fill_buf.len);
            } else {
                raw_matches.clear();
            }
        }
        for m in &raw_matches {
            selection_to_screen_spans(term, m, &mut self.cached);
        }
        let mut selected = sys::GhosttySelection::default();
        if unsafe {
            sys::ghostty_search_get(
                self.raw,
                sys::GHOSTTY_SEARCH_DATA_SELECTED_MATCH,
                ptr::from_mut(&mut selected).cast(),
            )
        } == sys::GHOSTTY_SUCCESS
        {
            selection_to_screen_spans(term, &selected, &mut self.cached_selected);
        }
    }

    fn viewport_spans(&self, term: &Terminal) -> (Vec<ViewportSpan>, Vec<ViewportSpan>) {
        let top = term.scrollbar().offset;
        let rows = term.rows() as u64;
        let to_viewport = |spans: &[ScreenSpan]| {
            spans
                .iter()
                .filter(|(y, _, _)| (*y as u64) >= top && (*y as u64) < top + rows)
                .map(|&(y, x0, x1)| ViewportSpan {
                    row: (y as u64 - top) as usize,
                    start_col: x0 as usize,
                    end_col: x1 as usize,
                })
                .collect::<Vec<_>>()
        };
        (to_viewport(&self.cached), to_viewport(&self.cached_selected))
    }

    /// Return the first match index, count and OSC 133 output row of each
    /// adjacent group. Bound both the allocation and the cost of jumping to a
    /// group. Larger result sets still have a single, searchable pane entry.
    pub fn output_groups(&self) -> Vec<(usize, usize, Option<u32>)> {
        let term = self.term.lock().unwrap_or_else(|e| e.into_inner());
        if self.stale || term.generation() != self.generation {
            return vec![];
        }
        // Prune what new output evicted since the last feed: the grid
        // references read below must be valid under this lock.
        unsafe {
            let _ = sys::ghostty_search_feed(self.raw);
        }
        let n = self.total_matches();
        if !(1..=256).contains(&n) {
            return vec![];
        }
        let mut matches = vec![sys::GhosttySelection::default(); n];
        let mut buf = sys::GhosttySelectionBuffer {
            ptr: matches.as_mut_ptr(),
            cap: n,
            len: 0,
        };
        // These grid references borrow the live screen. Never let them out of the lock.
        if unsafe {
            sys::ghostty_search_get(
                self.raw,
                sys::GHOSTTY_SEARCH_DATA_MATCHES,
                ptr::from_mut(&mut buf).cast(),
            )
        } != sys::GHOSTTY_SUCCESS
        {
            return vec![];
        }
        let mut groups: Vec<(usize, usize, Option<u32>)> = vec![];
        for (index, m) in matches.iter().take(buf.len).enumerate() {
            let mut output = sys::GhosttySelection::default();
            let row = if unsafe { sys::ghostty_terminal_select_output(term.raw(), &m.start, &mut output) }
                == sys::GHOSTTY_SUCCESS
            {
                term.grid_ref_to_screen(&output.start).map(|(_, y)| y)
            } else {
                None
            };
            if let Some((_, count, last)) = groups.last_mut()
                && *last == row
            {
                *count += 1;
            } else {
                groups.push((index, 1, row));
            }
        }
        groups
    }

    fn select(&mut self, older: bool) -> bool {
        let term = self.term.clone();
        let mut t = term.lock().unwrap_or_else(|e| e.into_inner());
        if !self.check(&t) {
            return false;
        }
        let ok = unsafe {
            if older {
                sys::ghostty_search_select_next(self.raw) == sys::GHOSTTY_SUCCESS
            } else {
                sys::ghostty_search_select_prev(self.raw) == sys::GHOSTTY_SUCCESS
            }
        };
        // It may have scrolled to the match: show it on the next refresh.
        t.touch();
        self.force = true;
        ok
    }

    /// Move to older match (upwards).
    pub fn select_next(&mut self) -> bool {
        self.select(true)
    }

    /// Move to newer match (downwards).
    pub fn select_prev(&mut self) -> bool {
        self.select(false)
    }

    /// Select match `n`, counting from the newest, by stepping to it from the
    /// selected one. The numbers are final only once the search is complete.
    pub fn select_index(&mut self, n: usize) -> bool {
        let mut at = self.selected_index();
        while at.is_none_or(|i| i < n) {
            if !self.select_next() {
                return false;
            }
            let next = self.selected_index();
            // Past the oldest match it wraps around to the newest one.
            if next.is_none() || (at.is_some() && next <= at) {
                return false;
            }
            at = next;
        }
        while at.is_some_and(|i| i > n) {
            if !self.select_prev() {
                return false;
            }
            let next = self.selected_index();
            // Past the newest match it wraps around to the oldest one.
            if next.is_none() || next >= at {
                return false;
            }
            at = next;
        }
        at == Some(n)
    }

    pub fn total_matches(&self) -> usize {
        if self.stale {
            return 0;
        }
        let mut total: usize = 0;
        unsafe {
            let _ = sys::ghostty_search_get(
                self.raw,
                sys::GHOSTTY_SEARCH_DATA_TOTAL_MATCHES,
                ptr::from_mut(&mut total).cast(),
            );
        }
        total
    }

    pub fn selected_index(&self) -> Option<usize> {
        if self.stale {
            return None;
        }
        let mut idx: usize = 0;
        let res = unsafe {
            sys::ghostty_search_get(
                self.raw,
                sys::GHOSTTY_SEARCH_DATA_SELECTED_INDEX,
                ptr::from_mut(&mut idx).cast(),
            )
        };
        (res == sys::GHOSTTY_SUCCESS).then_some(idx)
    }
}

fn selection_to_screen_spans(term: &Terminal, sel: &sys::GhosttySelection, out: &mut Vec<ScreenSpan>) {
    let cols = term.cols();
    if cols == 0 {
        return;
    }
    let (Some((sx, sy)), Some((ex, ey))) = (term.grid_ref_to_screen(&sel.start), term.grid_ref_to_screen(&sel.end))
    else {
        return;
    };
    let ((sy, sx), (ey, ex)) = if (sy, sx) > (ey, ex) {
        ((ey, ex), (sy, sx))
    } else {
        ((sy, sx), (ey, ex))
    };
    for y in sy..=ey {
        let c0 = if y == sy { sx } else { 0 };
        let c1 = if y == ey { ex.min(cols - 1) } else { cols - 1 };
        if c0 <= c1 {
            out.push((y, c0, c1));
        }
    }
}

impl Drop for Search {
    fn drop(&mut self) {
        let _guard = self.term.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            sys::ghostty_search_free(self.raw);
        }
    }
}

// ---- Key & Mouse Encoders, Paste, Focus, ColorScheme ------------------------

pub struct KeyEncoder {
    encoder: sys::GhosttyKeyEncoder,
    event: sys::GhosttyKeyEvent,
}

unsafe impl Send for KeyEncoder {}

impl KeyEncoder {
    pub fn new() -> Self {
        init_sys();
        let (mut encoder, mut event) = (ptr::null_mut(), ptr::null_mut());
        unsafe {
            assert_eq!(
                sys::ghostty_key_encoder_new(ptr::null(), &mut encoder),
                sys::GHOSTTY_SUCCESS
            );
            assert_eq!(
                sys::ghostty_key_event_new(ptr::null(), &mut event),
                sys::GHOSTTY_SUCCESS
            );
        }
        Self { encoder, event }
    }

    pub fn sync_from_terminal(&mut self, term: &Terminal, option_as_meta: bool, backspace_ctrl_h: bool) {
        let opt_alt = if option_as_meta {
            sys::GHOSTTY_OPTION_AS_ALT_TRUE
        } else {
            sys::GHOSTTY_OPTION_AS_ALT_FALSE
        };
        unsafe {
            let _ = sys::ghostty_key_encoder_set_from_terminal(self.encoder, term.raw());
            let _ = sys::ghostty_key_encoder_set(
                self.encoder,
                sys::GHOSTTY_KEY_ENCODER_OPT_MACOS_OPTION_AS_ALT,
                ptr::from_ref(&opt_alt).cast(),
            );
            if backspace_ctrl_h {
                let yes = true;
                let _ = sys::ghostty_key_encoder_set(
                    self.encoder,
                    sys::GHOSTTY_KEY_ENCODER_OPT_BACKARROW_KEY_MODE,
                    ptr::from_ref(&yes).cast(),
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn encode(
        &mut self,
        action: sys::GhosttyKeyAction,
        key: sys::GhosttyKey,
        mods: sys::GhosttyMods,
        consumed_mods: sys::GhosttyMods,
        composing: bool,
        utf8: &str,
        unshifted_cp: u32,
    ) -> Option<Vec<u8>> {
        let mut buf = [0u8; 128];
        let mut written: usize = 0;
        let s = sys::GhosttyString {
            ptr: if utf8.is_empty() { ptr::null() } else { utf8.as_ptr() },
            len: utf8.len(),
        };
        let res = unsafe {
            let _ = sys::ghostty_key_event_set_action(self.event, action);
            let _ = sys::ghostty_key_event_set_key(self.event, key);
            let _ = sys::ghostty_key_event_set_mods(self.event, mods);
            let _ = sys::ghostty_key_event_set_consumed_mods(self.event, consumed_mods);
            let _ = sys::ghostty_key_event_set_composing(self.event, composing);
            let _ = sys::ghostty_key_event_set_utf8(self.event, s);
            let _ = sys::ghostty_key_event_set_unshifted_codepoint(self.event, unshifted_cp);
            sys::ghostty_key_encoder_encode(self.encoder, self.event, buf.as_mut_ptr(), buf.len(), &mut written)
        };
        if res == sys::GHOSTTY_SUCCESS && written > 0 {
            Some(buf[..written].to_vec())
        } else {
            None
        }
    }
}

impl Drop for KeyEncoder {
    fn drop(&mut self) {
        unsafe {
            sys::ghostty_key_event_free(self.event);
            sys::ghostty_key_encoder_free(self.encoder);
        }
    }
}

pub struct MouseEncoder {
    encoder: sys::GhosttyMouseEncoder,
    event: sys::GhosttyMouseEvent,
}

unsafe impl Send for MouseEncoder {}

impl MouseEncoder {
    pub fn new() -> Self {
        init_sys();
        let (mut encoder, mut event) = (ptr::null_mut(), ptr::null_mut());
        unsafe {
            assert_eq!(
                sys::ghostty_mouse_encoder_new(ptr::null(), &mut encoder),
                sys::GHOSTTY_SUCCESS
            );
            assert_eq!(
                sys::ghostty_mouse_event_new(ptr::null(), &mut event),
                sys::GHOSTTY_SUCCESS
            );
            let track = true;
            let _ = sys::ghostty_mouse_encoder_set(
                encoder,
                sys::GHOSTTY_MOUSE_ENCODER_OPT_TRACK_LAST_CELL,
                ptr::from_ref(&track).cast(),
            );
        }
        Self { encoder, event }
    }

    pub fn reset(&mut self) {
        unsafe {
            let _ = sys::ghostty_mouse_encoder_reset(self.encoder);
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn encode(
        &mut self,
        term: &Terminal,
        screen_w: u32,
        screen_h: u32,
        cell_w: u32,
        cell_h: u32,
        any_button_pressed: bool,
        action: sys::GhosttyMouseAction,
        button: Option<sys::GhosttyMouseButton>,
        mods: sys::GhosttyMods,
        x: f32,
        y: f32,
    ) -> Option<Vec<u8>> {
        let size = sys::GhosttyMouseEncoderSize {
            size: std::mem::size_of::<sys::GhosttyMouseEncoderSize>(),
            screen_width: screen_w.max(1),
            screen_height: screen_h.max(1),
            cell_width: cell_w.max(1),
            cell_height: cell_h.max(1),
            padding_top: 0,
            padding_bottom: 0,
            padding_right: 0,
            padding_left: 0,
        };
        let mut buf = [0u8; 64];
        let mut written: usize = 0;
        let res = unsafe {
            let _ = sys::ghostty_mouse_encoder_set_from_terminal(self.encoder, term.raw());
            let _ = sys::ghostty_mouse_encoder_set(
                self.encoder,
                sys::GHOSTTY_MOUSE_ENCODER_OPT_SIZE,
                ptr::from_ref(&size).cast(),
            );
            let _ = sys::ghostty_mouse_encoder_set(
                self.encoder,
                sys::GHOSTTY_MOUSE_ENCODER_OPT_ANY_BUTTON_PRESSED,
                ptr::from_ref(&any_button_pressed).cast(),
            );
            let _ = sys::ghostty_mouse_event_set_action(self.event, action);
            match button {
                Some(b) => {
                    let _ = sys::ghostty_mouse_event_set_button(self.event, b);
                }
                None => {
                    let _ = sys::ghostty_mouse_event_clear_button(self.event);
                }
            }
            let _ = sys::ghostty_mouse_event_set_mods(self.event, mods);
            let _ = sys::ghostty_mouse_event_set_position(self.event, sys::GhosttyMousePosition { x, y });
            sys::ghostty_mouse_encoder_encode(self.encoder, self.event, buf.as_mut_ptr(), buf.len(), &mut written)
        };
        if res == sys::GHOSTTY_SUCCESS && written > 0 {
            Some(buf[..written].to_vec())
        } else {
            None
        }
    }
}

impl Drop for MouseEncoder {
    fn drop(&mut self) {
        unsafe {
            sys::ghostty_mouse_event_free(self.event);
            sys::ghostty_mouse_encoder_free(self.encoder);
        }
    }
}

/// Returns `true` if `text` is safe to paste without risking command injection
/// (no CR/LF line terminators and no `\x1b[201~` bracketed-paste escape).
pub fn paste_is_safe(text: &str) -> bool {
    init_sys();
    unsafe { sys::ghostty_paste_is_safe(text.as_ptr().cast::<c_char>(), text.len()) }
}

/// Terminal-state-aware paste check:
/// - Without bracketed paste (mode 2004 off): any unsafe paste (newlines or `\x1b[201~`) warns.
/// - With bracketed paste (mode 2004 on): newlines are safely framed; only `\x1b[201~` warns.
pub fn paste_needs_confirm(text: &str, bracketed: bool) -> bool {
    let breaks_bracket = text.contains("\x1b[201~") || text.contains("\u{009b}201~");
    if bracketed {
        breaks_bracket
    } else {
        breaks_bracket || text.contains('\r') || !paste_is_safe(text)
    }
}

/// Encode clipboard text for pasting (with bracketed paste escaping when `bracketed` is true).
pub fn encode_paste(text: &str, bracketed: bool) -> Vec<u8> {
    init_sys();
    let mut src = text.as_bytes().to_vec();
    let mut needed: usize = 0;
    let r = unsafe {
        sys::ghostty_paste_encode(
            src.as_mut_ptr().cast::<c_char>(),
            src.len(),
            bracketed,
            ptr::null_mut(),
            0,
            &mut needed,
        )
    };
    if r != sys::GHOSTTY_OUT_OF_SPACE && r != sys::GHOSTTY_SUCCESS {
        return Vec::new();
    }
    if needed == 0 {
        return Vec::new();
    }
    // `ghostty_paste_encode` may mutate `src`, so re-clone before the real call.
    let mut src = text.as_bytes().to_vec();
    let mut out = vec![0u8; needed];
    let mut written: usize = 0;
    let r = unsafe {
        sys::ghostty_paste_encode(
            src.as_mut_ptr().cast::<c_char>(),
            src.len(),
            bracketed,
            out.as_mut_ptr(),
            out.len(),
            &mut written,
        )
    };
    if r == sys::GHOSTTY_SUCCESS {
        out.truncate(written);
        out
    } else {
        Vec::new()
    }
}

/// Encode a focus gained (`\x1b[I`) or focus lost (`\x1b[O`) sequence.
pub fn encode_focus(focused: bool) -> Option<Vec<u8>> {
    init_sys();
    let ev = if focused {
        sys::GHOSTTY_FOCUS_GAINED
    } else {
        sys::GHOSTTY_FOCUS_LOST
    };
    let mut buf = [0u8; 16];
    let mut written: usize = 0;
    let r = unsafe { sys::ghostty_focus_encode(ev, buf.as_mut_ptr(), buf.len(), &mut written) };
    (r == sys::GHOSTTY_SUCCESS && written > 0).then(|| buf[..written].to_vec())
}

/// Encode an unsolicited color-scheme report (`CSI ? 997 ; 1|2 n`) for mode 2031.
pub fn encode_color_scheme(is_dark: bool) -> Option<Vec<u8>> {
    let scheme = if is_dark {
        sys::GHOSTTY_COLOR_SCHEME_DARK
    } else {
        sys::GHOSTTY_COLOR_SCHEME_LIGHT
    };
    let mut buf = [0u8; 32];
    let mut written: usize = 0;
    let r = unsafe { sys::ghostty_color_scheme_report_encode(scheme, buf.as_mut_ptr(), buf.len(), &mut written) };
    (r == sys::GHOSTTY_SUCCESS && written > 0).then(|| buf[..written].to_vec())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    pub(crate) fn dummy_callbacks() -> TerminalCallbacks {
        TerminalCallbacks {
            write_pty: Box::new(|_| {}),
            on_bell: Box::new(|| {}),
            on_title: Box::new(|_| {}),
            on_pwd: Box::new(|_| {}),
            on_clipboard_write: Box::new(|_| {}),
            on_render_hold: Box::new(|_| {}),
            on_notify: Box::new(|_, _| {}),
            on_progress: Box::new(|_| {}),
            on_status: Box::new(|_| {}),
            on_semantic_prompt: Box::new(|_| {}),
        }
    }

    /// Verify every `#[repr(C)]` FFI struct against `libghostty-vt`'s live ABI manifest.
    #[test]
    fn abi_matches_type_json() {
        let json_str = unsafe { CStr::from_ptr(sys::ghostty_type_json()) }
            .to_str()
            .expect("valid utf-8 type json");
        let v: serde_json::Value = serde_json::from_str(json_str).expect("parse type json");
        let types = v["types"].as_object().expect("types object");

        let check = |name: &str, sz: usize, al: usize| {
            let t = types.get(name).unwrap_or_else(|| panic!("missing type {name}"));
            assert_eq!(t["size"].as_u64().unwrap() as usize, sz, "{name} size");
            assert_eq!(t["align"].as_u64().unwrap() as usize, al, "{name} align");
        };

        check(
            "GhosttyColorRgb",
            size_of::<sys::GhosttyColorRgb>(),
            align_of::<sys::GhosttyColorRgb>(),
        );
        check(
            "GhosttyStyleColor",
            size_of::<sys::GhosttyStyleColor>(),
            align_of::<sys::GhosttyStyleColor>(),
        );
        check(
            "GhosttyStyle",
            size_of::<sys::GhosttyStyle>(),
            align_of::<sys::GhosttyStyle>(),
        );
        check(
            "GhosttyPointCoordinate",
            size_of::<sys::GhosttyPointCoordinate>(),
            align_of::<sys::GhosttyPointCoordinate>(),
        );
        check(
            "GhosttyPoint",
            size_of::<sys::GhosttyPoint>(),
            align_of::<sys::GhosttyPoint>(),
        );
        check(
            "GhosttyGridRef",
            size_of::<sys::GhosttyGridRef>(),
            align_of::<sys::GhosttyGridRef>(),
        );
        check(
            "GhosttySelection",
            size_of::<sys::GhosttySelection>(),
            align_of::<sys::GhosttySelection>(),
        );
        check(
            "GhosttyTerminalScrollViewport",
            size_of::<sys::GhosttyTerminalScrollViewport>(),
            align_of::<sys::GhosttyTerminalScrollViewport>(),
        );
        check(
            "GhosttyTerminalScrollbar",
            size_of::<sys::GhosttyTerminalScrollbar>(),
            align_of::<sys::GhosttyTerminalScrollbar>(),
        );
        check(
            "GhosttyTerminalModeConfig",
            size_of::<sys::GhosttyTerminalModeConfig>(),
            align_of::<sys::GhosttyTerminalModeConfig>(),
        );
        check(
            "GhosttyRenderStateCursor",
            size_of::<sys::GhosttyRenderStateCursor>(),
            align_of::<sys::GhosttyRenderStateCursor>(),
        );
        check(
            "GhosttyRenderStateColors",
            size_of::<sys::GhosttyRenderStateColors>(),
            align_of::<sys::GhosttyRenderStateColors>(),
        );
        check(
            "GhosttyRenderStateRowSelection",
            size_of::<sys::GhosttyRenderStateRowSelection>(),
            align_of::<sys::GhosttyRenderStateRowSelection>(),
        );
        check(
            "GhosttyMouseEncoderSize",
            size_of::<sys::GhosttyMouseEncoderSize>(),
            align_of::<sys::GhosttyMouseEncoderSize>(),
        );
        check(
            "GhosttySizeReportSize",
            size_of::<sys::GhosttySizeReportSize>(),
            align_of::<sys::GhosttySizeReportSize>(),
        );
        check(
            "GhosttyClipboardWrite",
            size_of::<sys::GhosttyClipboardWrite>(),
            align_of::<sys::GhosttyClipboardWrite>(),
        );
        check(
            "GhosttyClipboardWriteReply",
            size_of::<sys::GhosttyClipboardWriteReply>(),
            align_of::<sys::GhosttyClipboardWriteReply>(),
        );
        check(
            "GhosttyClipboardRead",
            size_of::<sys::GhosttyClipboardRead>(),
            align_of::<sys::GhosttyClipboardRead>(),
        );
        check(
            "GhosttyClipboardReadReply",
            size_of::<sys::GhosttyClipboardReadReply>(),
            align_of::<sys::GhosttyClipboardReadReply>(),
        );
        check(
            "GhosttyTerminalDesktopNotification",
            size_of::<sys::GhosttyTerminalDesktopNotification>(),
            align_of::<sys::GhosttyTerminalDesktopNotification>(),
        );
        check(
            "GhosttyTerminalProgressReport",
            size_of::<sys::GhosttyTerminalProgressReport>(),
            align_of::<sys::GhosttyTerminalProgressReport>(),
        );
        check(
            "GhosttyTerminalSemanticPrompt",
            size_of::<sys::GhosttyTerminalSemanticPrompt>(),
            align_of::<sys::GhosttyTerminalSemanticPrompt>(),
        );
        check(
            "GhosttySysImage",
            size_of::<sys::GhosttySysImage>(),
            align_of::<sys::GhosttySysImage>(),
        );
    }

    #[test]
    fn osc7_title_graphemes_and_clear_history() {
        let got_title = Arc::new(Mutex::new(String::new()));
        let got_pwd = Arc::new(Mutex::new(String::new()));
        let got_clip = Arc::new(Mutex::new(String::new()));
        let t_c = got_title.clone();
        let p_c = got_pwd.clone();
        let c_c = got_clip.clone();

        let mut term = Terminal::new(
            40,
            5,
            TerminalCallbacks {
                on_title: Box::new(move |s| *t_c.lock().unwrap() = s),
                on_pwd: Box::new(move |s| *p_c.lock().unwrap() = s),
                on_clipboard_write: Box::new(move |w| *c_c.lock().unwrap() = w.text),
                ..dummy_callbacks()
            },
        );
        term.set_scrollback_lines(100);
        term.vt_write(b"\x1b]2;Hola Cefiro Terminal\x07");
        term.vt_write(b"\x1b]7;file://web1/home/ana/Mis%20cosas\x1b\\");
        // OSC 52 write "hola" (aG9sYQ==)
        term.vt_write(b"\x1b]52;c;aG9sYQ==\x07");
        // Multi-codepoint ZWJ family emoji + NFD combining accent
        term.vt_write("cafe\u{0301} \u{1F468}\u{200D}\u{1F469}\u{200D}\u{1F467}\r\n".as_bytes());
        for i in 0..10 {
            term.vt_write(format!("line {i}\r\n").as_bytes());
        }

        assert_eq!(*got_title.lock().unwrap(), "Hola Cefiro Terminal");
        assert_eq!(*got_pwd.lock().unwrap(), "/home/ana/Mis cosas");
        assert_eq!(*got_clip.lock().unwrap(), "hola");
        assert!(term.scrollbar().total > 5);

        term.clear_history();
        assert_eq!(term.scrollbar().total, 5);
    }

    #[test]
    fn paste_and_focus_encode() {
        assert_eq!(encode_focus(true), Some(b"\x1b[I".to_vec()));
        assert_eq!(encode_focus(false), Some(b"\x1b[O".to_vec()));
        let p = encode_paste("a\x1b[201~b\nc", true);
        assert!(p.starts_with(b"\x1b[200~"));
        assert!(p.ends_with(b"\x1b[201~"));
        // Inner payload must not contain an unescaped end bracket.
        let inner = &p[6..p.len() - 6];
        assert!(!inner.windows(6).any(|w| w == b"\x1b[201~"));
    }

    #[test]
    fn osc11_color_query_and_sync_output() {
        let replies = Arc::new(Mutex::new(Vec::<u8>::new()));
        let holds = Arc::new(Mutex::new(Vec::<bool>::new()));
        let r_c = replies.clone();
        let h_c = holds.clone();
        let mut term = Terminal::new(
            40,
            10,
            TerminalCallbacks {
                write_pty: Box::new(move |b| r_c.lock().unwrap().extend_from_slice(b)),
                on_render_hold: Box::new(move |held| h_c.lock().unwrap().push(held)),
                ..dummy_callbacks()
            },
        );
        term.apply_theme(crate::theme::theme());
        term.vt_write(b"\x1b]11;?\x07");
        let reply = String::from_utf8(replies.lock().unwrap().clone()).unwrap();
        assert!(reply.starts_with("\x1b]11;rgb:"), "unexpected OSC 11 reply: {reply:?}");

        term.vt_write(b"\x1b[?2026hhello\x1b[?2026l");
        assert_eq!(*holds.lock().unwrap(), vec![true, false]);
    }

    #[test]
    fn render_state_dirty_tracking_and_reflow() {
        let mut term = Terminal::new(10, 5, dummy_callbacks());
        let mut rs = RenderState::new();
        term.vt_write(b"0123456789abcdefghij");
        rs.begin_update(&term);
        rs.end_update();
        assert_eq!(rs.dirty(), RenderDirty::Full);
        rs.clean();

        // No writes -> Clean.
        rs.begin_update(&term);
        rs.end_update();
        assert_eq!(rs.dirty(), RenderDirty::Clean);

        // Reflow wider: wrapped 20-char line unwraps onto 1 line.
        term.resize(30, 5, 8, 16);
        assert!(term.format_plain().contains("0123456789abcdefghij"));
        rs.begin_update(&term);
        rs.end_update();
        assert_ne!(rs.dirty(), RenderDirty::Clean);
    }

    #[test]
    fn kitty_graphics_png_decode_and_placement() {
        use base64::Engine;
        let mut term = Terminal::new(40, 10, dummy_callbacks());
        term.resize(40, 10, 10, 20);
        let mut png_bytes = Vec::new();
        let img = image::RgbaImage::from_pixel(2, 2, image::Rgba([0x12, 0x34, 0x56, 0xff]));
        img.write_to(&mut std::io::Cursor::new(&mut png_bytes), image::ImageFormat::Png)
            .unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(&png_bytes);
        term.vt_write(format!("\x1b_Gf=100,a=T,i=7;{b64}\x1b\\").as_bytes());

        let mut rs = RenderState::new();
        rs.begin_update(&term);
        rs.end_update();
        let placements = rs.image_placements();
        assert_eq!(placements.len(), 1);
        assert_eq!(placements[0].image_id, 7);

        let (w, h, _, rgba) = term.kitty_image_rgba(7).expect("decoded PNG image");
        assert_eq!((w, h), (2, 2));
        assert_eq!(&rgba[..4], &[0x12, 0x34, 0x56, 0xff]);
    }

    #[test]
    fn kitty_graphics_rejects_oversized_png_before_decoding() {
        fn header_png(w: u32, h: u32) -> Vec<u8> {
            let mut png = Vec::from([0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
            let mut ihdr = Vec::with_capacity(13);
            ihdr.extend_from_slice(&w.to_be_bytes());
            ihdr.extend_from_slice(&h.to_be_bytes());
            ihdr.extend_from_slice(&[8, 0, 0, 0, 0]); // 8-bit grayscale
            png.extend_from_slice(&(ihdr.len() as u32).to_be_bytes());
            png.extend_from_slice(b"IHDR");
            png.extend_from_slice(&ihdr);
            png.extend_from_slice(&[0; 4]);
            png
        }
        assert!(decode_png_rgba_bounded(&header_png(5000, 5000)).is_none());
        assert!(decode_png_rgba_bounded(&header_png(10000, 10000)).is_none());

        let mut valid = Vec::new();
        let img = image::RgbaImage::from_pixel(2, 2, image::Rgba([1, 2, 3, 255]));
        img.write_to(&mut std::io::Cursor::new(&mut valid), image::ImageFormat::Png)
            .unwrap();
        let (w, h, raw) = decode_png_rgba_bounded(&valid).expect("small PNG allowed");
        assert_eq!((w, h), (2, 2));
        assert_eq!(&raw[..4], &[1, 2, 3, 255]);
    }

    #[test]
    fn mouse_encoder_sgr() {
        let mut term = Terminal::new(80, 24, dummy_callbacks());
        term.vt_write(b"\x1b[?1000h\x1b[?1006h");
        assert!(term.mouse_tracking());
        let mut me = MouseEncoder::new();
        let seq = me
            .encode(
                &term,
                800,
                480,
                10,
                20,
                true,
                sys::GHOSTTY_MOUSE_ACTION_PRESS,
                Some(sys::GHOSTTY_MOUSE_BUTTON_LEFT),
                0,
                25.0,
                45.0,
            )
            .expect("SGR mouse sequence");
        assert_eq!(seq, b"\x1b[<0;3;3M");
    }

    #[test]
    fn program_status_from_fragmented_osc_and_reset() {
        let (tx, rx) = flume::unbounded();
        let mut term = Terminal::new(
            80,
            10,
            TerminalCallbacks {
                on_status: Box::new(move |r| tx.send(r).unwrap()),
                ..dummy_callbacks()
            },
        );
        term.vt_write(b"\x1b]7501;state=blocked:kind=per");
        term.vt_write(b"mission:app=terraform:msg=QXBwbHk/\x07");
        let report = rx.try_recv().unwrap();
        assert_eq!(report.state, crate::program_status::State::Blocked(1));
        assert_eq!(report.message, "Apply?");
        term.vt_write(b"\x1bc");
        assert_eq!(rx.try_recv().unwrap().state, crate::program_status::State::Clear);
    }

    #[test]
    fn progress_notify_paste_safety_and_lz4_compression() {
        let progress_events = Arc::new(Mutex::new(Vec::new()));
        let notifs = Arc::new(Mutex::new(Vec::new()));
        let p_c = progress_events.clone();
        let n_c = notifs.clone();

        let mut term = Terminal::new(
            80,
            10,
            TerminalCallbacks {
                on_progress: Box::new(move |r| p_c.lock().unwrap().push(r)),
                on_notify: Box::new(move |t, b| n_c.lock().unwrap().push((t, b))),
                ..dummy_callbacks()
            },
        );
        // OSC 9;4 progress set 42%, indeterminate, error 80%, remove
        term.vt_write(b"\x1b]9;4;1;42\x07\x1b]9;4;3\x07\x1b]9;4;2;80\x07\x1b]9;4;0\x07");
        let evs = progress_events.lock().unwrap();
        assert_eq!(
            *evs,
            vec![
                ProgressReport {
                    state: ProgressState::Set,
                    progress: Some(42),
                },
                ProgressReport {
                    state: ProgressState::Indeterminate,
                    progress: None,
                },
                ProgressReport {
                    state: ProgressState::Error,
                    progress: Some(80),
                },
                ProgressReport {
                    state: ProgressState::Remove,
                    progress: None,
                },
            ]
        );
        drop(evs);

        // OSC 777 desktop notification
        term.vt_write(b"\x1b]777;notify;Build done;All tests passed\x07");
        assert_eq!(
            *notifs.lock().unwrap(),
            vec![("Build done".to_string(), "All tests passed".to_string())]
        );

        // Paste safety
        assert!(paste_is_safe("echo hello"));
        assert!(!paste_is_safe("echo a\necho b"));
        assert!(!paste_is_safe("rm -rf /\r"));
        assert!(paste_needs_confirm("line1\nline2", false));
        assert!(!paste_needs_confirm("line1\nline2", true));
        assert!(paste_needs_confirm("x\x1b[201~y", true));

        // LZ4 incremental compression executes cleanly on scrollback
        term.set_scrollback_lines(5000);
        for i in 0..400 {
            term.vt_write(format!("scrollback line {i} padding padding padding\r\n").as_bytes());
        }
        let act = term.compression_activity();
        assert!(act > 0);
        let res = term.compress_incremental();
        assert!(matches!(res, CompressionResult::Pending | CompressionResult::Complete));
    }

    #[test]
    fn semantic_prompts_jump_select_output_and_snapshots() {
        let prompt_evs = Arc::new(Mutex::new(Vec::new()));
        let pe = prompt_evs.clone();
        let mut term = Terminal::new(
            40,
            6,
            TerminalCallbacks {
                on_semantic_prompt: Box::new(move |ev| pe.lock().unwrap().push(ev)),
                ..dummy_callbacks()
            },
        );
        term.set_scrollback_lines(200);

        // Simulate 3 commands with OSC 133 A/B/C/D so prompts scroll into history.
        term.vt_write(b"\x1b]133;A\x07$ \x1b]133;B\x07echo first\r\n\x1b]133;C;cmdline_url=echo%20first\x07first-out-1\r\nfirst-out-2\r\n\x1b]133;D;0\x07");
        term.vt_write(
            b"\x1b]133;A\x07$ \x1b]133;B\x07false\r\n\x1b]133;C;cmdline=false\x07err-line\r\n\x1b]133;D;1\x07",
        );
        term.vt_write(b"\x1b]133;A\x07$ \x1b]133;B\x07echo last\r\n\x1b]133;C\x07last-a\r\nlast-b\r\n\x1b]133;D;0\x07");
        term.vt_write(b"\x1b]133;A\x07$ \x1b]133;B\x07");

        let evs = prompt_evs.lock().unwrap();
        assert!(evs.contains(&SemanticPromptEvent::OutputStart {
            command: "echo first".into(),
        }));
        assert!(evs.contains(&SemanticPromptEvent::CommandEnd { exit_code: Some(1) }));
        drop(evs);

        // Select last command output.
        assert!(term.select_last_output().is_some());
        let selected = term.selection_to_string().unwrap_or_default();
        assert!(
            selected.contains("last-a") && selected.contains("last-b"),
            "selected={selected:?}"
        );

        // Jump up by prompt into scrollback.
        assert!(!term.scrollbar().is_scrolled_up());
        term.scroll_viewport(ScrollViewport::DeltaPrompt(-2));
        assert!(term.scrollbar().is_scrolled_up());
        term.scroll_viewport(ScrollViewport::Bottom);
        assert!(!term.scrollbar().is_scrolled_up());

        // Snapshot encode + restore preserves scrollback and exits alt screen cleanly.
        term.vt_write(b"\x1b[?1049hALT SCREEN CONTENT");
        assert!(term.is_alt_screen());
        let snap = term.encode_snapshot().expect("snapshot bytes");
        assert!(!snap.is_empty());

        let mut restored = Terminal::new(40, 6, dummy_callbacks());
        assert!(restored.restore_snapshot(&snap));
        assert!(!restored.is_alt_screen());
        assert!(restored.scrollbar().total > 6);
        let text = restored.format_plain();
        assert!(text.contains("last-a") && text.contains("last-b"), "restored={text:?}");
    }

    #[test]
    fn a_program_that_is_gone_leaves_no_modes() {
        const MODES: &[u8] = b"\x1b[?1h\x1b[?66h\x1b[?1000h\x1b[?1002h\x1b[?1003h\x1b[?1004h\x1b[?1006h\x1b[?2004h\x1b[?2031h\
            \x1b[?2048h\x1b[?5h\x1b[?7l\x1b[4h\x1b[>4;2m\x1b[>31u\x1b[1;31m\x1b(0\x1b[5 q\x1b[?25l\x1b]8;;http://x\x1b\\\x1b[2;4r";
        let fresh = |alt: bool| {
            let mut t = Terminal::new(20, 6, dummy_callbacks());
            t.set_scrollback_lines(100);
            for i in 0..10 {
                t.vt_write(format!("line {i}\r\n").as_bytes());
            }
            t.vt_write(b"$ prog");
            if alt {
                t.vt_write(b"\x1b[?1049h");
            }
            t.vt_write(MODES);
            t
        };
        let check = |t: &mut Terminal, what: &str| {
            t.reset_program();
            assert!(!t.is_alt_screen() && !t.mouse_tracking(), "{what}");
            assert_eq!(t.kitty_keyboard_flags(), 0, "{what}");
            for m in [1, 5, 6, 66, 69, 1000, 1002, 1003, 1004, 1006, 2004, 2031, 2048] {
                assert!(!t.mode(sys::ghostty_mode_new(m, false)), "{what}: {m}");
            }
            assert!(t.mode(sys::ghostty_mode_new(7, false)), "{what}");
            assert!(!t.mode(sys::ghostty_mode_new(4, true)), "{what}");
            assert!(t.mode(sys::GHOSTTY_MODE_CURSOR_VISIBLE), "{what}");
            assert!(t.scrollbar().total > 6, "{what}");
            // Text goes where the cursor was, plain, and scrolls the whole screen.
            t.vt_write(b"\r\nlqk\r\n1\r\n2\r\n3");
            let text = t.format_plain();
            assert!(
                text.contains("line 0\n") && text.ends_with("line 9\n$ prog\nlqk\n1\n2\n3"),
                "{what}: {text:?}"
            );
            t.vt_write(b"\x1b[>1u\x1b[?1049h");
            assert_eq!(t.kitty_keyboard_flags(), 0, "{what}: the other screen");
        };
        let mut t = fresh(true);
        t.vt_write(b"\x1b[3;3Hinside\x1b]0;half");
        check(&mut t, "alternate screen");
        let mut t = fresh(false);
        // Its margins sent the cursor home.
        t.vt_write(b"\x1b[6;7H");
        check(&mut t, "primary screen");
        // Origin mode, whose end moves the cursor.
        let mut t = fresh(false);
        t.vt_write(b"\x1b[r\x1b[?6h\x1b[6;7H");
        check(&mut t, "origin mode");
    }

    /// `?47h` and `?1047h` save no cursor for the primary screen. The reset
    /// leaves it below the text there: not at home, and not where an older
    /// DECSC was.
    #[test]
    fn a_program_that_saved_no_cursor_leaves_it_below_the_text() {
        for (enter, before) in [
            ("\x1b[?47h", ""),
            ("\x1b[?1047h", ""),
            ("\x1b[?1047h", "\x1b[2;3H\x1b7"),
            // The old way: saved by hand, where the program started.
            ("\x1b7\x1b[?47h", ""),
            ("\x1b[?1049h", "\x1b[2;3H\x1b7"),
        ] {
            let mut t = Terminal::new(20, 6, dummy_callbacks());
            t.set_scrollback_lines(100);
            t.vt_write(before.as_bytes());
            t.vt_write(b"\x1b[1;1Hline 0\r\nline 1\r\n$ prog\r\n");
            t.vt_write(enter.as_bytes());
            t.vt_write(b"\x1b[5;3Hinside");
            t.reset_program();
            assert!(!t.is_alt_screen(), "{enter:?}");
            assert_eq!(t.cursor_pos(), (0, 3), "{enter:?} after {before:?}");
            t.vt_write(b"Connection lost");
            assert_eq!(t.format_plain(), "line 0\nline 1\n$ prog\nConnection lost", "{enter:?}");
        }
        // Text down to the last row: the screen moves up to make room.
        let mut t = Terminal::new(20, 6, dummy_callbacks());
        t.set_scrollback_lines(100);
        for i in 0..5 {
            t.vt_write(format!("line {i}\r\n").as_bytes());
        }
        t.vt_write(b"$ prog\x1b[?47h\x1b[2;2Hinside");
        t.reset_program();
        assert_eq!(t.cursor_pos(), (0, 5));
        t.vt_write(b"lost");
        let text = t.format_plain();
        assert!(
            text.starts_with("line 0\n") && text.ends_with("line 4\n$ prog\nlost"),
            "{text:?}"
        );
        // `?1049h` did save it: back to the very cell.
        let mut t = Terminal::new(20, 6, dummy_callbacks());
        t.vt_write(b"line 0\r\n$ prog\x1b[?1049h\x1b[4;4Hinside");
        t.reset_program();
        assert_eq!(t.cursor_pos(), (6, 1));
    }

    #[test]
    fn in_band_size_report_sent_once_per_resize() {
        let replies = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        let r_c = replies.clone();
        let mut term = Terminal::new(
            80,
            24,
            TerminalCallbacks {
                write_pty: Box::new(move |b| r_c.lock().unwrap().push(b.to_vec())),
                ..dummy_callbacks()
            },
        );
        term.vt_write(b"\x1b[?2048h");
        replies.lock().unwrap().clear();
        term.resize(100, 30, 9, 18);
        let got = replies.lock().unwrap().concat();
        assert_eq!(got, b"\x1b[48;30;100;540;900t".to_vec());
    }

    #[test]
    fn cmdline_url_keeps_semicolons() {
        let evs = Arc::new(Mutex::new(Vec::new()));
        let e_c = evs.clone();
        let mut term = Terminal::new(
            40,
            6,
            TerminalCallbacks {
                on_semantic_prompt: Box::new(move |ev| e_c.lock().unwrap().push(ev)),
                ..dummy_callbacks()
            },
        );
        // What the zsh/bash/fish integration scripts send for `sleep 11; false`.
        term.vt_write(b"\x1b]133;A\x07$ \x1b]133;B\x07\x1b]133;C;cmdline_url=sleep 11%3B false%2550\x07");
        assert!(evs.lock().unwrap().contains(&SemanticPromptEvent::OutputStart {
            command: "sleep 11; false%50".into(),
        }));
    }

    #[test]
    fn select_last_output_while_scrolled_up() {
        let mut term = Terminal::new(40, 6, dummy_callbacks());
        term.set_scrollback_lines(200);
        for i in 0..20 {
            term.vt_write(format!("noise {i}\r\n").as_bytes());
        }
        term.vt_write(b"\x1b]133;A\x07$ \x1b]133;B\x07ls\r\n\x1b]133;C\x07out-1\r\nout-2\r\n\x1b]133;D;0\x07");
        term.vt_write(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        term.scroll_viewport(ScrollViewport::Top);
        assert!(term.scrollbar().is_scrolled_up());
        assert!(term.select_last_output().is_some());
        assert!(!term.scrollbar().is_scrolled_up());
        let selected = term.selection_to_string().unwrap_or_default();
        assert!(
            selected.contains("out-1") && selected.contains("out-2"),
            "selected={selected:?}"
        );
    }

    #[test]
    fn screen_grid_ref_round_trips() {
        let mut term = Terminal::new(20, 4, dummy_callbacks());
        term.set_scrollback_lines(100);
        for i in 0..10 {
            term.vt_write(format!("line {i}\r\n").as_bytes());
        }
        let r = term.viewport_grid_ref(3, 1).unwrap();
        let (x, y) = term.grid_ref_to_screen(&r).unwrap();
        // More output scrolls the viewport; the screen coordinate still names the cell.
        term.vt_write(b"more\r\nmore\r\n");
        let again = term.screen_grid_ref(x, y).unwrap();
        assert_eq!(term.grid_ref_to_screen(&again), Some((x, y)));
    }

    #[test]
    fn sync_output_hold_stays_until_released() {
        // libghostty-vt has no timeout of its own: the session's watchdog relies on
        // getting exactly one `true` per hold so it can wake the UI after the ceiling.
        let holds = Arc::new(Mutex::new(Vec::<bool>::new()));
        let h_c = holds.clone();
        let mut term = Terminal::new(
            40,
            10,
            TerminalCallbacks {
                on_render_hold: Box::new(move |held| h_c.lock().unwrap().push(held)),
                ..dummy_callbacks()
            },
        );
        term.vt_write(b"\x1b[?2026hframe");
        term.vt_write(b"more");
        assert_eq!(*holds.lock().unwrap(), vec![true]);
        term.vt_write(b"\x1b[?2026l");
        assert_eq!(*holds.lock().unwrap(), vec![true, false]);
    }

    #[test]
    fn search_groups_unicode_by_command_without_changing_selection() {
        let mut t = Terminal::new(40, 12, dummy_callbacks());
        for text in ["café café", "café"] {
            t.vt_write(b"\x1b]133;A\x07$ \x1b]133;B\x07cmd\r\n\x1b]133;C\x07");
            t.vt_write(text.as_bytes());
            t.vt_write(b"\r\n\x1b]133;D;0\x07");
        }
        t.vt_write(b"\x1b]133;A\x07$ \x1b]133;B\x07");
        let term = Arc::new(Mutex::new(t));
        let mut search = Search::new(term.clone());
        search.set_needle("café");
        search.run();
        let groups = search.output_groups();
        assert_eq!(
            groups.iter().map(|(i, n, _)| (*i, *n)).collect::<Vec<_>>(),
            [(0, 1), (1, 2)]
        );
        assert!(groups.iter().all(|(_, _, row)| row.is_some()));
        assert!(term.lock().unwrap().selection().is_none());
    }

    // ---- Handle lifetime (E05) ----------------------------------------------

    fn cell_text(term: &Terminal, r: &sys::GhosttyGridRef) -> char {
        let mut cell: sys::GhosttyCell = 0;
        let mut cp: u32 = 0;
        unsafe {
            assert_eq!(sys::ghostty_grid_ref_cell(r, &mut cell), sys::GHOSTTY_SUCCESS);
            let _ = sys::ghostty_cell_get(cell, sys::GHOSTTY_CELL_DATA_CODEPOINT, ptr::from_mut(&mut cp).cast());
        }
        assert!(term.grid_ref_to_screen(r).is_some());
        char::from_u32(cp).unwrap_or(' ')
    }

    #[test]
    fn tracked_refs_follow_their_cell_through_output_and_reflow() {
        let mut term = Terminal::new(20, 4, dummy_callbacks());
        term.set_scrollback_lines(1000);
        term.vt_write(b"aaaaaaaaaaaaaaaZbb\r\nnext\r\n");
        let t = term.track_viewport(15, 0).unwrap();
        assert_eq!(term.tracked_to_screen(&t), Some((15, 0)));
        for i in 0..50 {
            term.vt_write(format!("line {i}\r\n").as_bytes());
        }
        assert_eq!(cell_text(&term, &term.resolve(&t).unwrap()), 'Z');
        // Narrower: the line wraps, so the cell moves to another row.
        term.resize(10, 4, 8, 16);
        assert_eq!(term.tracked_to_screen(&t), Some((5, 1)));
        assert_eq!(cell_text(&term, &term.resolve(&t).unwrap()), 'Z');
        term.resize(40, 6, 8, 16);
        assert_eq!(cell_text(&term, &term.resolve(&t).unwrap()), 'Z');
    }

    #[test]
    fn tracked_refs_end_when_their_cell_is_evicted() {
        let mut term = Terminal::new(80, 4, dummy_callbacks());
        term.set_scrollback_lines(100);
        term.vt_write(b"first line\r\n");
        let t = term.track_viewport(0, 0).unwrap();
        for i in 0..20_000 {
            term.vt_write(format!("line {i}\r\n").as_bytes());
        }
        assert!(term.scrollbar().total < 20_000, "history was not evicted");
        assert!(term.resolve(&t).is_none());
        assert!(term.tracked_to_screen(&t).is_none());
        term.vt_write(b"\x1b[2J\x1b[H");
        let again = term.track_viewport(0, 0).unwrap();
        assert!(term.resolve(&again).is_some());
    }

    #[test]
    fn tracked_refs_only_resolve_on_the_terminal_that_made_them() {
        let mut a = Terminal::new(20, 4, dummy_callbacks());
        let mut b = Terminal::new(20, 4, dummy_callbacks());
        a.vt_write(b"in a");
        b.vt_write(b"in b");
        assert_ne!(a.generation(), b.generation());
        let t = a.track_viewport(0, 0).unwrap();
        assert!(a.resolve(&t).is_some());
        assert!(b.resolve(&t).is_none() && b.tracked_to_screen(&t).is_none());

        // A restored snapshot is another terminal, even with the same contents.
        let snap = a.encode_snapshot().unwrap();
        let before = a.generation();
        assert!(a.restore_snapshot(&snap));
        assert_ne!(a.generation(), before);
        assert!(a.resolve(&t).is_none() && a.tracked_to_screen(&t).is_none());
        let fresh = a.track_viewport(0, 0).unwrap();
        assert!(a.resolve(&fresh).is_some());

        // Outliving the terminal is fine; so is dropping before the next write.
        drop(a);
        drop(t);
        drop(fresh);
        let short = b.track_viewport(1, 0).unwrap();
        drop(short);
        assert_eq!(b.graveyard.0.lock().unwrap().len(), 1);
        b.vt_write(b"x");
        assert!(b.graveyard.0.lock().unwrap().is_empty());
    }

    #[test]
    fn selection_survives_output_and_reflow_and_ends_with_a_restore() {
        let mut term = Terminal::new(30, 4, dummy_callbacks());
        term.set_scrollback_lines(1000);
        term.vt_write(b"alpha bravo charlie\r\n");
        term.select_word(7, 0).unwrap();
        for i in 0..100 {
            term.vt_write(format!("line {i}\r\n").as_bytes());
        }
        assert_eq!(term.selection_to_string().as_deref(), Some("bravo"));
        term.resize(9, 4, 8, 16);
        assert_eq!(term.selection_to_string().as_deref(), Some("bravo"));
        let snap = term.encode_snapshot().unwrap();
        assert!(term.restore_snapshot(&snap));
        assert!(term.selection().is_none());
    }

    // ---- Search lifetime and increments (E05, E18) -----------------------------

    fn lock(t: &Arc<Mutex<Terminal>>) -> std::sync::MutexGuard<'_, Terminal> {
        t.lock().unwrap()
    }

    fn search_all(search: &mut Search, term: &Arc<Mutex<Terminal>>) -> SearchFrame {
        for _ in 0..100_000 {
            let f = search.refresh(&lock(term), Duration::ZERO);
            match f.wake_in {
                None => return f,
                Some(d) => std::thread::sleep(d),
            }
        }
        panic!("the search never caught up");
    }

    #[test]
    fn search_drops_its_results_when_the_terminal_is_replaced() {
        let mut t = Terminal::new(40, 6, dummy_callbacks());
        t.vt_write(b"needle one\r\nneedle two\r\n");
        let snap = t.encode_snapshot().unwrap();
        let term = Arc::new(Mutex::new(t));
        let mut search = Search::new(term.clone());
        search.set_needle("needle");
        assert_eq!(search_all(&mut search, &term).total, 2);
        assert!(search.select_next());

        assert!(lock(&term).restore_snapshot(&snap));
        assert_eq!(search.refresh(&lock(&term), Duration::MAX), SearchFrame::default());
        assert!(search.is_stale());
        assert_eq!((search.total_matches(), search.selected_index()), (0, None));
        assert!(!search.select_next() && !search.select_prev());
        assert!(search.output_groups().is_empty());
        search.run();
        search.set_needle("one");
        assert_eq!(search.total_matches(), 0);

        // A new search sees the restored contents.
        let mut again = Search::new(term.clone());
        again.set_needle("needle");
        assert_eq!(search_all(&mut again, &term).total, 2);
    }

    #[test]
    fn search_finds_nothing_in_another_terminal() {
        let make = |text: &[u8]| {
            let mut t = Terminal::new(40, 6, dummy_callbacks());
            t.vt_write(text);
            Arc::new(Mutex::new(t))
        };
        let (a, b) = (make(b"needle in a\r\n"), make(b"needle in b\r\n"));
        let mut search = Search::new(a.clone());
        search.set_needle("needle");
        assert_eq!(search_all(&mut search, &a).total, 1);
        assert_eq!(search.refresh(&lock(&b), Duration::MAX), SearchFrame::default());
    }

    #[test]
    fn search_in_small_steps_matches_a_full_run() {
        let mut t = Terminal::new(60, 10, dummy_callbacks());
        t.set_scrollback_lines(20_000);
        for i in 0..5_000 {
            let text = if i % 50 == 0 { "needle" } else { "other" };
            t.vt_write(format!("{text} {i}\r\n").as_bytes());
        }
        let term = Arc::new(Mutex::new(t));
        let mut search = Search::new(term.clone());
        search.set_needle("needle");
        // The first step does not reach the whole history, and says so.
        let first = search.refresh(&lock(&term), Duration::ZERO);
        assert!(first.searching && first.wake_in == Some(Duration::ZERO));
        assert_eq!(search_all(&mut search, &term).total, 100);
        let mut whole = Search::new(term.clone());
        whole.set_needle("needle");
        whole.run();
        assert_eq!(whole.total_matches(), 100);

        // Nothing changed: no work and nothing to come back for.
        assert_eq!(search.refresh(&lock(&term), Duration::MAX).wake_in, None);
        // New output is picked up, now or when the throttle allows.
        lock(&term).vt_write(b"needle again\r\n");
        let f = search_all(&mut search, &term);
        assert_eq!(f.total, 101);
        assert_eq!(f.visible.len(), 1);

        // Another needle halfway through abandons the first one.
        search.set_needle("other");
        let _ = search.refresh(&lock(&term), Duration::ZERO);
        search.set_needle("needle 4950");
        assert_eq!(search_all(&mut search, &term).total, 1);
        search.set_needle("");
        assert_eq!(search.refresh(&lock(&term), Duration::MAX), SearchFrame::default());
    }

    #[test]
    fn search_selects_a_match_that_is_only_in_old_history() {
        let mut t = Terminal::new(80, 6, dummy_callbacks());
        t.set_scrollback_lines(50_000);
        for i in 0..4 {
            t.vt_write(format!("needle {i}\r\n").as_bytes());
        }
        for i in 0..20_000 {
            t.vt_write(format!("line {i}\r\n").as_bytes());
        }
        let term = Arc::new(Mutex::new(t));
        let mut search = Search::new(term.clone());
        search.set_needle("needle");
        let _ = search.select_next();
        assert_eq!(search_all(&mut search, &term).total, 4);
        assert!(search.select_index(0));
        let f = search_all(&mut search, &term);
        assert_eq!((f.index, f.current.len()), (Some(0), 1));
        assert!(lock(&term).scrollbar().is_scrolled_up());
        assert!(search.select_index(2));
        assert_eq!(search.selected_index(), Some(2));
        assert!(search.select_index(2), "already there");
        assert!(!search.select_index(9), "there are only four");
    }

    #[test]
    fn search_refresh_caches_viewport_highlights_when_tick_finishes() {
        let mut t = Terminal::new(60, 10, dummy_callbacks());
        t.set_scrollback_lines(20_000);
        t.vt_write(b"topneedle\r\n");
        for i in 0..5_000 {
            t.vt_write(format!("other {i}\r\n").as_bytes());
        }
        t.vt_write(b"botneedle\r\n");
        let term = Arc::new(Mutex::new(t));

        // Scrolled to the very top: the match is in the viewport, at the far end of scrollback.
        lock(&term).scroll_viewport(ScrollViewport::Top);
        let mut search = Search::new(term.clone());
        search.set_needle("topneedle");
        let f = search_all(&mut search, &term);
        assert_eq!(f.total, 1);
        assert_eq!(f.visible.len(), 1);
        assert_eq!(f.visible[0].row, 0);

        // Same with an unbounded budget so completion happens inside a single refresh() loop.
        let mut whole = Search::new(term.clone());
        whole.set_needle("topneedle");
        let f = whole.refresh(&lock(&term), Duration::MAX);
        assert_eq!(f.wake_in, None);
        assert_eq!(f.total, 1);
        assert_eq!(f.visible.len(), 1);
        assert_eq!(f.visible[0].row, 0);

        // Scrolled to the bottom: verify the opposite end of history too.
        lock(&term).scroll_viewport(ScrollViewport::Bottom);
        let mut bottom = Search::new(term.clone());
        bottom.set_needle("botneedle");
        let f = search_all(&mut bottom, &term);
        assert_eq!(f.total, 1);
        assert_eq!(f.visible.len(), 1);
    }

    #[test]
    fn search_select_index_steps_backwards_to_newer_matches() {
        let mut t = Terminal::new(60, 10, dummy_callbacks());
        for i in 0..4 {
            t.vt_write(format!("needle {i}\r\n").as_bytes());
        }
        let term = Arc::new(Mutex::new(t));
        let mut search = Search::new(term.clone());
        search.set_needle("needle");
        assert_eq!(search_all(&mut search, &term).total, 4);

        assert!(search.select_index(3));
        assert_eq!(search.selected_index(), Some(3));
        assert!(search.select_index(1));
        assert_eq!(search.selected_index(), Some(1));
        assert!(search.select_index(0));
        assert_eq!(search.selected_index(), Some(0));
        assert!(search.select_index(2));
        assert_eq!(search.selected_index(), Some(2));
        assert!(!search.select_index(4));
    }

    #[test]
    fn search_forgets_matches_that_left_the_history() {
        let mut t = Terminal::new(80, 6, dummy_callbacks());
        t.set_scrollback_lines(100);
        t.vt_write(b"needle\r\n");
        let term = Arc::new(Mutex::new(t));
        let mut search = Search::new(term.clone());
        search.set_needle("needle");
        assert!(search.select_next());
        assert_eq!(search_all(&mut search, &term).current.len(), 1);
        for i in 0..20_000 {
            lock(&term).vt_write(format!("line {i}\r\n").as_bytes());
        }
        let f = search_all(&mut search, &term);
        assert_eq!((f.total, f.index), (0, None));
        assert!(f.visible.is_empty() && f.current.is_empty());
    }

    /// Time a find bar takes from the UI thread on large histories. Run with
    /// `cargo test --locked --release search_large_history_probe -- --ignored --nocapture`.
    #[test]
    #[ignore = "performance probe"]
    fn search_large_history_probe() {
        let ms = |d: Duration| d.as_secs_f64() * 1000.0;
        for lines in [10_000usize, 100_000] {
            let mut t = Terminal::new(120, 40, dummy_callbacks());
            t.set_scrollback_lines(lines);
            for i in 0..lines {
                let rare = if i % 1000 == 0 { "needle" } else { "" };
                t.vt_write(format!("{i:>7} lorem ipsum dolor sit amet {rare} consectetur\r\n").as_bytes());
            }
            let term = Arc::new(Mutex::new(t));
            for needle in ["absent", "needle", "ipsum"] {
                for run in 0..3 {
                    let mut old = Search::new(term.clone());
                    old.set_needle(needle);
                    let t0 = Instant::now();
                    let g = lock(&term);
                    unsafe { sys::ghostty_search_run(old.raw) };
                    drop(g);
                    let blocking = t0.elapsed();

                    let mut search = Search::new(term.clone());
                    search.set_needle(needle);
                    let (mut frames, mut worst, mut total) = (0, Duration::ZERO, Duration::ZERO);
                    loop {
                        let t0 = Instant::now();
                        let f = search.refresh(&lock(&term), Duration::from_millis(4));
                        let d = t0.elapsed();
                        (frames, worst, total) = (frames + 1, worst.max(d), total + d);
                        if f.wake_in.is_none() {
                            break;
                        }
                    }
                    let t0 = Instant::now();
                    let g = lock(&term);
                    unsafe { sys::ghostty_search_run(old.raw) };
                    drop(g);
                    let idle_before = t0.elapsed();
                    let t0 = Instant::now();
                    let _ = search.refresh(&lock(&term), Duration::from_millis(4));
                    let idle_after = t0.elapsed();
                    // 60 frames of streaming output, 16 ms apart in spirit.
                    let mut busy = Duration::ZERO;
                    for i in 0..60 {
                        lock(&term).vt_write(format!("streaming {i}\r\n").as_bytes());
                        let t0 = Instant::now();
                        let _ = search.refresh(&lock(&term), Duration::from_millis(4));
                        busy += t0.elapsed();
                    }
                    println!(
                        "lines={lines} needle={needle} run={run} matches={} | blocking first={:.2} ms | \
                         stepped: frames={frames} worst={:.2} ms total={:.2} ms | idle frame before={:.3} after={:.4} ms | \
                         60 streaming frames={:.2} ms",
                        search.total_matches(),
                        ms(blocking),
                        ms(worst),
                        ms(total),
                        ms(idle_before),
                        ms(idle_after),
                        ms(busy),
                    );
                }
            }
        }
    }

    // ---- Rich copy (W5.8) -------------------------------------------------------

    fn copy_html(term: &mut Terminal) -> (String, String) {
        assert!(term.select_all());
        let sel = term.selection().unwrap();
        let style = html::FragmentStyle {
            foreground: Rgb { r: 1, g: 2, b: 3 },
            background: Rgb { r: 250, g: 250, b: 250 },
            font_family: "Menlo",
            font_size_px: 13.0,
        };
        let raw = term.format_selection_html(&sel).unwrap();
        let rich = html::fragment(&raw, &style, &|u| u.starts_with("https://"));
        (term.format_selection(&sel).unwrap(), rich)
    }

    #[test]
    fn rich_copy_keeps_colors_and_escapes_markup() {
        let mut term = Terminal::new(60, 6, dummy_callbacks());
        term.vt_write(b"\x1b]4;1;rgb:aa/11/22\x07\x1b[31m<b>&amp;\x1b[0m plain \x1b[38;2;1;200;3mtrue\x1b[0m\r\n");
        term.vt_write(b"\x1b[7mrev\x1b[0m \x1b[1;4mbold\x1b[0m\r\n");
        term.vt_write(
            b"\x1b]8;;javascript:alert(1)\x07bad\x1b]8;;\x07 \x1b]8;;https://example.com/a\x07good\x1b]8;;\x07",
        );
        let (text, rich) = copy_html(&mut term);
        assert_eq!(text, "<b>&amp; plain true\nrev bold\nbad good");
        for part in [
            "<span style=\"color: #aa1122\">&lt;b&gt;&amp;amp;</span> plain ",
            "color: #01c803",
            "<span style=\"color: #fafafa; background-color: #010203\">rev</span>",
            "font-weight: bold",
            "underline",
            "<a href=\"https://example.com/a\">",
            "bad",
        ] {
            assert!(rich.contains(part), "missing {part:?} in {rich}");
        }
        for part in ["<b>", "javascript", "var(", "<style", "<div", "invert"] {
            assert!(!rich.contains(part), "unexpected {part:?} in {rich}");
        }
    }

    /// Paste it the way macOS rich-text apps do: through Cocoa's HTML reader.
    #[test]
    fn rich_copy_reads_back_in_cocoa() {
        use std::io::Write;
        let mut term = Terminal::new(12, 8, dummy_callbacks());
        term.vt_write("\x1b[38;2;170;17;34m<i>rojo</i>\x1b[0m\r\n  café 日本 & long line\r\n👩‍👩‍👧 fin".as_bytes());
        let (text, rich) = copy_html(&mut term);
        let convert = |to: &str| {
            let mut child = std::process::Command::new("/usr/bin/textutil")
                .args([
                    "-stdin",
                    "-stdout",
                    "-format",
                    "html",
                    "-encoding",
                    "UTF-8",
                    "-convert",
                    to,
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            child.stdin.take().unwrap().write_all(rich.as_bytes()).unwrap();
            String::from_utf8_lossy(&child.wait_with_output().unwrap().stdout).into_owned()
        };
        assert_eq!(convert("txt").trim_end(), text);
        let rtf = convert("rtf");
        // The three colors, in sRGB percentages: the run's, the block's and its background.
        for color in [
            "\\c66667\\c6667\\c13333",
            "\\c392\\c784\\c1176",
            "\\c98039\\c98039\\c98039",
        ] {
            assert!(rtf.contains(color), "missing {color} in {rtf}");
        }
        assert!(rtf.contains("Menlo"), "{rtf}");
    }

    #[test]
    fn rich_copy_joins_wrapped_lines_and_keeps_unicode() {
        let mut term = Terminal::new(10, 6, dummy_callbacks());
        term.vt_write("0123456789abcde\r\ncafé 日本 👩‍👩‍👧\r\n".as_bytes());
        let (text, rich) = copy_html(&mut term);
        assert!(text.starts_with("0123456789abcde\ncafé"), "{text:?}");
        assert!(rich.contains("0123456789abcde\n"), "{rich}");
        // Non-ASCII arrives as numeric entities, whatever charset the reader assumes.
        for c in "é日本👩👧".chars() {
            assert!(
                rich.contains(&format!("&#{};", c as u32)) || rich.contains(c),
                "missing {c} in {rich}"
            );
        }
    }

    // ---- Prompt-aware lines and clicks (W6.14) ---------------------------------

    const A: &str = "\x1b]133;A\x07";
    const B: &str = "\x1b]133;B\x07";
    const C: &str = "\x1b]133;C\x07";
    const A2: &str = "\x1b]133;A;k=s\x07";

    fn line_at(term: &mut Terminal, col: u16, row: u16) -> String {
        term.select_line(col, row).unwrap();
        term.selection_to_string().unwrap()
    }

    fn click(term: &Terminal, col: usize, row: usize) -> Option<isize> {
        term.prompt_click(col, row)
    }

    #[test]
    fn line_selection_stops_at_the_prompt() {
        let mut term = Terminal::new(20, 10, dummy_callbacks());
        term.vt_write(format!("{A}me@host:~$ {B}echo one two\r\n{C}one two\r\nmore out\r\n").as_bytes());
        // 0-1: the command wraps; 2-3: its output; 4..: next prompt.
        term.vt_write(format!("\x1b]133;D;0\x07{A}dir\r\n$ {B}日本 x").as_bytes());
        assert_eq!(line_at(&mut term, 2, 0), "me@host:~$");
        assert_eq!(line_at(&mut term, 12, 0), "echo one two");
        assert_eq!(line_at(&mut term, 1, 1), "echo one two");
        assert_eq!(line_at(&mut term, 15, 1), "echo one two", "past the end of the command");
        assert_eq!(line_at(&mut term, 1, 2), "one two");
        assert_eq!(line_at(&mut term, 15, 2), "one two", "past the end of output");
        assert_eq!(line_at(&mut term, 3, 3), "more out");
        assert_eq!(line_at(&mut term, 3, 5), "日本 x", "right half of a wide character");
        assert_eq!(line_at(&mut term, 15, 5), "日本 x");
        assert!(!line_at(&mut term, 0, 5).contains('日'));
    }

    #[test]
    fn line_selection_without_marks_takes_the_whole_line() {
        let mut term = Terminal::new(20, 6, dummy_callbacks());
        term.vt_write(b"$ echo one\r\none\r\n$ ");
        assert_eq!(line_at(&mut term, 4, 0), "$ echo one");
        assert_eq!(line_at(&mut term, 15, 0), "$ echo one");
        assert_eq!(click(&term, 0, 2), None);
        assert_eq!(click(&term, 4, 0), None);
    }

    #[test]
    fn clicks_move_within_the_line_being_edited() {
        let mut term = Terminal::new(10, 8, dummy_callbacks());
        term.vt_write(format!("old out\r\n{A}$ {B}ls 日本 abcdefg").as_bytes());
        // Row 1 "$ ls 日本 " and row 2 "abcdefg": 13 characters, cursor after them.
        assert_eq!(term.cursor_pos(), (7, 2));
        assert_eq!(click(&term, 7, 2), Some(0));
        assert_eq!(click(&term, 3, 2), Some(-4));
        assert_eq!(click(&term, 9, 2), Some(0), "past the end is the end");
        assert_eq!(click(&term, 7, 1), Some(-9), "本: one press per wide character");
        assert_eq!(click(&term, 8, 1), Some(-9), "its right half too");
        assert_eq!(click(&term, 5, 1), Some(-10));
        assert_eq!(click(&term, 2, 1), Some(-13));
        assert_eq!(click(&term, 0, 1), None, "the prompt");
        assert_eq!(click(&term, 1, 0), None, "output above");
        assert_eq!(click(&term, 1, 5), None, "blank screen below");
        // From the middle, rightwards.
        term.vt_write(b"\x1b[2;4H");
        assert_eq!(click(&term, 5, 1), Some(2));
        assert_eq!(click(&term, 9, 2), Some(12));
        // An empty command has nowhere to go.
        term.vt_write(format!("\x1b[2J\x1b[H{A}$ {B}").as_bytes());
        assert_eq!(click(&term, 6, 0), Some(0));
        assert_eq!(click(&term, 1, 0), None);
    }

    #[test]
    fn clicks_stay_out_of_other_lines_and_right_prompts() {
        let mut term = Terminal::new(30, 8, dummy_callbacks());
        // A continuation line: the shell only edits the last one.
        term.vt_write(format!("{A}$ {B}for x in 1\r\n{A2}> {B}do ls").as_bytes());
        assert_eq!(click(&term, 5, 0), None);
        assert_eq!(click(&term, 2, 1), Some(-5));
        // A right prompt after a gap is not text.
        term.vt_write(format!("\x1b[2J\x1b[H{A}$ {B}ls\x1b[1;25H12:34\x1b[1;5H").as_bytes());
        assert_eq!(click(&term, 26, 0), Some(0));
        assert_eq!(click(&term, 3, 0), Some(-1));
        // Off-screen coordinates are refused.
        assert_eq!(click(&term, 0, 99), None);
    }

    #[test]
    fn clicks_are_left_alone_by_full_screen_programs_and_history() {
        let mut term = Terminal::new(30, 4, dummy_callbacks());
        term.set_scrollback_lines(100);
        for i in 0..20 {
            term.vt_write(format!("line {i}\r\n").as_bytes());
        }
        term.vt_write(format!("{A}$ {B}ls -la").as_bytes());
        let row = term.cursor_pos().1 as usize;
        assert_eq!(click(&term, 2, row), Some(-6));
        term.scroll_viewport(ScrollViewport::Delta(-3));
        assert_eq!(click(&term, 2, row), None, "scrolled into history");
        term.scroll_viewport(ScrollViewport::Bottom);
        term.vt_write(b"\x1b[?1000h");
        assert_eq!(click(&term, 2, row), None, "the program uses the mouse");
        term.vt_write(b"\x1b[?1000l\x1b[?1049h\x1b[Hls -la");
        assert_eq!(click(&term, 2, 0), None, "alternate screen");
        term.vt_write(b"\x1b[?1049l");
        assert_eq!(click(&term, 2, row), Some(-6));
    }

    // ---- Clipboard policy (E01) --------------------------------------------------

    #[test]
    fn clipboard_policy_follows_the_pane() {
        use ClipboardPolicy::{Allow, Ask, Deny};
        for (focused, read_only, background, want) in [
            (true, false, false, Allow),
            (false, false, false, Ask),
            (false, false, true, Allow),
            (true, true, false, Deny),
            (false, true, true, Deny),
        ] {
            assert_eq!(ClipboardPolicy::for_pane(focused, read_only, background), want);
        }
        // Both moments must agree: the stricter one wins.
        assert_eq!((Allow.min(Ask), Allow.min(Deny), Ask.min(Allow)), (Ask, Deny, Ask));
    }

    #[test]
    fn clipboard_writes_carry_the_policy_of_when_they_were_sent() {
        let _lock = CLIPBOARD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev_bg = background_clipboard_writes();
        set_background_clipboard_writes(false);
        let got = Arc::new(Mutex::new(Vec::<ClipboardWrite>::new()));
        let g = got.clone();
        let mut term = Terminal::new(
            40,
            5,
            TerminalCallbacks {
                on_clipboard_write: Box::new(move |w| g.lock().unwrap().push(w)),
                ..dummy_callbacks()
            },
        );
        let gate = term.clipboard_gate();
        let osc = b"\x1b]52;c;aG9sYQ==\x07";
        term.vt_write(osc);
        gate.set_pane(true, false);
        term.vt_write(osc);
        gate.set_pane(false, false);
        term.vt_write(osc);
        gate.set_pane(true, true);
        term.vt_write(osc);
        set_background_clipboard_writes(prev_bg);
        let got = got.lock().unwrap();
        assert!(got.iter().all(|w| w.text == "hola"));
        assert_eq!(
            got.iter().map(|w| w.policy).collect::<Vec<_>>(),
            [
                ClipboardPolicy::Ask,
                ClipboardPolicy::Allow,
                ClipboardPolicy::Ask,
                ClipboardPolicy::Deny
            ]
        );
    }
}
