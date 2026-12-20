//! Safe Rust wrapper around `libghostty-vt` (C ABI 1.0).
//!
//! Owns the opaque `GhosttyTerminal`, `GhosttyRenderState`, `GhosttySearch`,
//! `GhosttyKeyEncoder` and `GhosttyMouseEncoder` handles and enforces FFI
//! lifetime, panic-boundary and struct-sizing invariants.

pub mod sys;

use std::ffi::{CStr, c_char, c_void};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once};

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

pub type BytesCallback = Box<dyn Fn(&[u8]) + Send + Sync>;
pub type NotifyCallback = Box<dyn Fn(String, String) + Send + Sync>;
pub type ProgressCallback = Box<dyn Fn(ProgressReport) + Send + Sync>;
pub type SemanticPromptCallback = Box<dyn Fn(SemanticPromptEvent) + Send + Sync>;

pub struct TerminalCallbacks {
    pub write_pty: BytesCallback,
    pub on_bell: Box<dyn Fn() + Send + Sync>,
    pub on_title: Box<dyn Fn(String) + Send + Sync>,
    pub on_pwd: Box<dyn Fn(String) + Send + Sync>,
    pub on_clipboard_write: Box<dyn Fn(String) + Send + Sync>,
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
                        (state.cb.on_clipboard_write)(text.to_string());
                    }
                    break;
                }
            }
        }
        if let Some(reply_fn) = w.reply {
            let reply = sys::GhosttyClipboardWriteReply {
                size: std::mem::size_of::<sys::GhosttyClipboardWriteReply>(),
                result: sys::GHOSTTY_CLIPBOARD_WRITE_RESULT_SUCCESS,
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

pub struct Terminal {
    raw: sys::GhosttyTerminal,
    state: Box<CallbackState>,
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
        });
        unsafe {
            Self::attach_callbacks(raw, &state);
            Self::apply_safety_limits(raw);
        }

        Self { raw, state }
    }

    pub fn raw(&self) -> sys::GhosttyTerminal {
        self.raw
    }

    pub fn vt_write(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        unsafe {
            sys::ghostty_terminal_vt_write(self.raw, bytes.as_ptr(), bytes.len());
        }
    }

    pub fn resize(&mut self, cols: u16, rows: u16, cell_w_px: u32, cell_h_px: u32) {
        let cols = cols.max(2);
        let rows = rows.max(1);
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
        unsafe {
            let _ = sys::ghostty_terminal_scroll_viewport(self.raw, c);
        }
    }

    /// Clear scrollback history (CSI 3 J).
    pub fn clear_history(&mut self) {
        self.vt_write(b"\x1b[3J");
    }

    /// Untracked reference to the cell at `col`/`row` of the viewport. Valid
    /// only until the terminal is next modified: never keep it across writes.
    pub fn viewport_grid_ref(&self, col: u16, row: u16) -> Option<sys::GhosttyGridRef> {
        self.grid_ref_at(sys::GHOSTTY_POINT_TAG_VIEWPORT, col, row as u32)
    }

    /// Untracked reference to the cell at `col`/`row` of the whole screen
    /// (scrollback included), as returned by [`Self::grid_ref_to_screen`].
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

    pub fn select_line(&mut self, col: u16, row: u16) -> Option<Selection> {
        let r = self.viewport_grid_ref(col, row)?;
        let opts = sys::GhosttyTerminalSelectLineOptions {
            size: std::mem::size_of::<sys::GhosttyTerminalSelectLineOptions>(),
            r#ref: r,
            whitespace: ptr::null(),
            whitespace_len: 0,
            semantic_prompt_boundary: false,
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

        let old_raw = std::mem::replace(&mut self.raw, new_raw);
        unsafe { sys::ghostty_terminal_free(old_raw) };

        let (cols, rows) = (self.cols(), self.rows());
        {
            let mut sz = self.state.size.lock().unwrap_or_else(|e| e.into_inner());
            sz.0 = rows;
            sz.1 = cols;
        }

        // Leave alternate screen / dead-app input modes cleanly before the new shell starts.
        if self.is_alt_screen() {
            self.vt_write(b"\x1b[?1049l");
        }
        self.vt_write(
            b"\x1b[?1000l\x1b[?1002l\x1b[?1003l\x1b[?1005l\x1b[?1006l\x1b[?1015l\x1b[?1016l\x1b[?9l\x1b[?1l\x1b[?66l\x1b[?1004l\x1b[?2004l\x1b[?2026l\x1b[?2031l\x1b[?2048l\x1b[>4;0m\x1b[<99u\x1b[=0;1u\x1b7\x1b[r\x1b8\x1b[0m\x1b[?25h",
        );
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
        let mut fmt: sys::GhosttyFormatter = ptr::null_mut();
        if unsafe { sys::ghostty_formatter_terminal_new(ptr::null(), &mut fmt, self.raw) } != sys::GHOSTTY_SUCCESS {
            return None;
        }
        let plain = sys::GHOSTTY_FORMATTER_FORMAT_PLAIN;
        let yes = true;
        unsafe {
            let _ = sys::ghostty_formatter_set(fmt, sys::GHOSTTY_FORMATTER_OPT_EMIT, ptr::from_ref(&plain).cast());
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
        let cols = self.cols();
        let mut out = Vec::with_capacity(cols as usize);
        for c in 0..cols {
            let Some(r) = self.viewport_grid_ref(c, row) else {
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

pub struct Search {
    raw: sys::GhosttySearch,
    term: Arc<Mutex<Terminal>>,
}

impl Search {
    pub fn new(term: Arc<Mutex<Terminal>>) -> Self {
        let raw = {
            let t = term.lock().unwrap_or_else(|e| e.into_inner());
            let mut s: sys::GhosttySearch = ptr::null_mut();
            let res = unsafe { sys::ghostty_search_new(ptr::null(), &mut s, t.raw()) };
            assert_eq!(res, sys::GHOSTTY_SUCCESS, "ghostty_search_new failed: {res}");
            s
        };
        Self { raw, term }
    }

    pub fn set_needle(&mut self, needle: &str) {
        let _guard = self.term.lock().unwrap_or_else(|e| e.into_inner());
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

    pub fn run(&mut self) {
        let _guard = self.term.lock().unwrap_or_else(|e| e.into_inner());
        unsafe {
            let _ = sys::ghostty_search_run(self.raw);
        }
    }

    /// Return the first match index, count and OSC 133 output row of each
    /// adjacent group. Bound both the allocation and the cost of jumping to a
    /// group. Larger result sets still have a single, searchable pane entry.
    pub fn output_groups(&self) -> Vec<(usize, usize, Option<u32>)> {
        let term = self.term.lock().unwrap_or_else(|e| e.into_inner());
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

    /// Move to older match (upwards).
    pub fn select_next(&mut self) -> bool {
        let _guard = self.term.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { sys::ghostty_search_select_next(self.raw) == sys::GHOSTTY_SUCCESS }
    }

    /// Move to newer match (downwards).
    pub fn select_prev(&mut self) -> bool {
        let _guard = self.term.lock().unwrap_or_else(|e| e.into_inner());
        unsafe { sys::ghostty_search_select_prev(self.raw) == sys::GHOSTTY_SUCCESS }
    }

    pub fn total_matches(&self) -> usize {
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

    /// Run search update and collect `(all_viewport_spans, selected_spans)` under a single terminal lock.
    pub fn collect_viewport_spans(&mut self, term: &Terminal) -> (Vec<ViewportSpan>, Vec<ViewportSpan>) {
        unsafe {
            let _ = sys::ghostty_search_run(self.raw);
        }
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

        let mut selected = sys::GhosttySelection::default();
        let has_selected = unsafe {
            sys::ghostty_search_get(
                self.raw,
                sys::GHOSTTY_SEARCH_DATA_SELECTED_MATCH,
                ptr::from_mut(&mut selected).cast(),
            )
        } == sys::GHOSTTY_SUCCESS;

        let mut all_spans = Vec::new();
        for m in &raw_matches {
            selection_to_viewport_spans(term, m, &mut all_spans);
        }
        let mut sel_spans = Vec::new();
        if has_selected {
            selection_to_viewport_spans(term, &selected, &mut sel_spans);
        }
        (all_spans, sel_spans)
    }
}

fn selection_to_viewport_spans(term: &Terminal, sel: &sys::GhosttySelection, out: &mut Vec<ViewportSpan>) {
    let cols = term.cols() as usize;
    let rows = term.rows() as usize;
    if cols == 0 || rows == 0 {
        return;
    }
    let sb = term.scrollbar();
    let vp_top = sb.offset as usize;
    let vp_bot = vp_top + rows;

    let (Some((sx, sy)), Some((ex, ey))) = (term.grid_ref_to_screen(&sel.start), term.grid_ref_to_screen(&sel.end))
    else {
        return;
    };
    let (mut start_y, mut start_x) = (sy as usize, sx as usize);
    let (mut end_y, mut end_x) = (ey as usize, ex as usize);
    if (start_y, start_x) > (end_y, end_x) {
        std::mem::swap(&mut start_y, &mut end_y);
        std::mem::swap(&mut start_x, &mut end_x);
    }
    if end_y < vp_top || start_y >= vp_bot {
        return;
    }
    let y0 = start_y.max(vp_top);
    let y1 = end_y.min(vp_bot - 1);
    for y in y0..=y1 {
        let c0 = if y == start_y { start_x } else { 0 };
        let c1 = if y == end_y { end_x.min(cols - 1) } else { cols - 1 };
        if c0 <= c1 {
            out.push(ViewportSpan {
                row: y - vp_top,
                start_col: c0,
                end_col: c1,
            });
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
mod tests {
    use super::*;
    use std::mem::{align_of, size_of};

    fn dummy_callbacks() -> TerminalCallbacks {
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
                on_clipboard_write: Box::new(move |s| *c_c.lock().unwrap() = s),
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
}
