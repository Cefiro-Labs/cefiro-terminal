//! Shared pieces for remote desktops (VNC, RDP): the framebuffer the view
//! paints, the input events it sends back (and which of them a view-only
//! desktop still lets through), key tables, and how a backend learns that
//! its pane was closed (`until_closed`, `until_pane_gone`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::session::SessionEvent;

/// The remote screen, BGRA, top-down.
#[derive(Default)]
pub struct Screen {
    pub width: u32,
    pub height: u32,
    pub bgra: Vec<u8>,
}

const MAX_SCREEN_DIM: u32 = 16_384;
/// Allow 8K desktops while bounding a single BGRA surface at 256 MiB.
pub fn screen_fits(w: u32, h: u32) -> bool {
    w <= MAX_SCREEN_DIM && h <= MAX_SCREEN_DIM && u64::from(w) * u64::from(h) <= 64 * 1024 * 1024
}

impl Screen {
    pub fn resize(&mut self, w: u32, h: u32) {
        if !screen_fits(w, h) {
            *self = Self::default();
            return;
        }
        let Some(bytes) = (w as usize).checked_mul(h as usize).and_then(|p| p.checked_mul(4)) else {
            return;
        };
        self.width = w;
        self.height = h;
        self.bgra = vec![0; bytes];
    }

    /// Copy a BGRA rectangle into the screen (clipped, overflow-safe).
    pub fn blit(&mut self, x: u32, y: u32, w: u32, h: u32, data: &[u8]) {
        let (sw, sh) = (self.width, self.height);
        if x >= sw || y >= sh || w == 0 || h == 0 {
            return;
        }
        let cw = w.min(sw - x) as usize;
        let ch = h.min(sh - y) as usize;
        let Some(row_bytes) = cw.checked_mul(4) else { return };
        let Some(src_stride) = (w as usize).checked_mul(4) else {
            return;
        };
        let Some(dst_stride) = (sw as usize).checked_mul(4) else {
            return;
        };
        for row in 0..ch {
            let Some(src) = row.checked_mul(src_stride) else { break };
            let Some(dst) = (y as usize + row)
                .checked_mul(dst_stride)
                .and_then(|o| o.checked_add((x as usize) * 4))
            else {
                break;
            };
            if src.saturating_add(row_bytes) <= data.len() && dst.saturating_add(row_bytes) <= self.bgra.len() {
                let out = &mut self.bgra[dst..dst + row_bytes];
                out.copy_from_slice(&data[src..src + row_bytes]);
                // Servers leave the padding byte at 0: make it opaque.
                for a in out.iter_mut().skip(3).step_by(4) {
                    *a = 255;
                }
            }
        }
    }

    /// Move a rectangle within the screen (VNC CopyRect).
    pub fn copy_rect(&mut self, sx: u32, sy: u32, dx: u32, dy: u32, w: u32, h: u32) {
        let w = w.min(self.width.saturating_sub(sx.max(dx)));
        let h = h.min(self.height.saturating_sub(sy.max(dy)));
        if w == 0 || h == 0 {
            return;
        }
        // Like memmove, preserve overlapping rows by copying in the right direction.
        for i in 0..h {
            let row = if dy > sy { h - 1 - i } else { i };
            let from = (((sy + row) * self.width + sx) * 4) as usize;
            let to = (((dy + row) * self.width + dx) * 4) as usize;
            self.bgra.copy_within(from..from + (w as usize) * 4, to);
        }
    }

    /// Crop a clamped rectangle from the BGRA framebuffer and return it as RGBA8.
    pub fn crop_rgba(&self, x: u32, y: u32, w: u32, h: u32) -> Option<(u32, u32, Vec<u8>)> {
        if self.width == 0 || self.height == 0 || x >= self.width || y >= self.height || w == 0 || h == 0 {
            return None;
        }
        let cw = w.min(self.width - x);
        let ch = h.min(self.height - y);
        let cap = (cw as usize).checked_mul(ch as usize)?.checked_mul(4)?;
        let mut rgba = Vec::with_capacity(cap);
        let stride = (self.width as usize).checked_mul(4)?;
        for row in 0..ch as usize {
            let start = (y as usize + row)
                .checked_mul(stride)?
                .checked_add((x as usize).checked_mul(4)?)?;
            let end = start.checked_add((cw as usize).checked_mul(4)?)?;
            let slice = self.bgra.get(start..end)?;
            for px in slice.as_chunks::<4>().0 {
                // BGRA -> RGBA (opaque)
                rgba.extend_from_slice(&[px[2], px[1], px[0], 255]);
            }
        }
        Some((cw, ch, rgba))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Input {
    /// Absolute position in remote pixels, buttons: bit0 left, bit1 middle, bit2 right.
    Mouse {
        x: u16,
        y: u16,
        buttons: u8,
    },
    /// Wheel notches: positive = up / right.
    Wheel {
        x: u16,
        y: u16,
        dy: i32,
        dx: i32,
    },
    /// A non-text key (gpui key name: "enter", "left", "f5", "a" with ctrl…).
    Key {
        key: String,
        down: bool,
    },
    /// Modifier keys.
    Modifier {
        which: Mod,
        down: bool,
    },
    /// Typed text (after IME, accents, dead keys).
    Text(String),
    /// Multi-character clipboard paste typed with pacing so QEMU/VNC doesn't drop keys.
    TypeText(String),
    /// Cancel an in-progress paced [`Input::TypeText`].
    CancelType,
    /// Send Ctrl+Alt+Del to the remote desktop.
    CtrlAltDel,
    /// The Mac clipboard's text, offered to the remote clipboard.
    Clipboard(String),
    Close,
}

impl Input {
    /// Whether it still goes out while the desktop is view-only: closing,
    /// stopping a typed paste, and letting go of keys, modifiers and mouse
    /// buttons (so switching to view-only never leaves anything held down).
    pub fn passes_view_only(&self) -> bool {
        matches!(
            self,
            Input::Close
                | Input::CancelType
                | Input::Key { down: false, .. }
                | Input::Modifier { down: false, .. }
                | Input::Mouse { buttons: 0, .. }
        )
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mod {
    Shift,
    Control,
    Alt,
}

/// One remote desktop session, shared by the network task and the view.
pub struct Remote {
    pub screen: Mutex<Screen>,
    /// Bumped on every change, so the view knows when to re-upload.
    pub generation: AtomicU64,
    /// Showing the desktop (vs. the text console while connecting).
    pub active: AtomicBool,
    pub input: flume::Sender<Input>,
    /// Pane size in points and the display scale, for the desktop size.
    pub viewport: Mutex<(f32, f32, f32)>,
    /// Connection state shown on the tab (shared with the session).
    pub link: crate::session::Link,
    /// The session shares the Mac clipboard with the remote one (RDP).
    pub clipboard_sync: AtomicBool,
    /// Hand the Mac clipboard to the remote one on each click, without
    /// pressing its paste keys (VNC).
    pub offer_clipboard: AtomicBool,
    /// ⌘ shortcuts go to the remote desktop as Ctrl (a PC or Linux).
    pub cmd_as_ctrl: AtomicBool,
    /// One remote pixel per point, panned with the pointer, instead of fitted.
    pub actual_size: AtomicBool,
    /// Watch-only session (no keyboard or mouse goes to the server). Starts
    /// as the profile says; ⇧⌘L switches it while connected (not saved).
    pub view_only: AtomicBool,
    /// True while a paced clipboard paste (`Input::TypeText`) is actively typing.
    pub typing_paste: AtomicBool,
    /// The remote pointer, drawn locally where the mouse is.
    pub cursor: Mutex<Option<Arc<RemoteCursor>>>,
    /// Monotonic counter for cursor generations (never reused across clears).
    pub cursor_gen: AtomicU64,
    pub default_pointer: AtomicBool,
    wake: flume::Sender<SessionEvent>,
}

/// A pointer image sent by the server (BGRA) and its hot spot.
#[derive(Clone, Default)]
pub struct RemoteCursor {
    pub width: u32,
    pub height: u32,
    pub hot_x: u32,
    pub hot_y: u32,
    pub bgra: Vec<u8>,
    /// Bumped when the image changes.
    pub generation: u64,
}

/// Resolves when the tab is closed, so a handshake still in flight can be
/// abandoned instead of leaking. Input that arrives before the desktop is up
/// has nowhere to go and is dropped.
pub async fn until_closed(input: &flume::Receiver<Input>) {
    loop {
        match input.recv_async().await {
            Ok(Input::Close) | Err(_) => return,
            Ok(_) => {}
        }
    }
}

/// Resolves once the pane is gone: its session dropped the sending end of
/// `keys` (the keyboard). Unlike [`until_closed`] it takes nothing from any
/// channel, so a whole connection, prompts and desktop included, can be
/// raced against it: closing the pane then stops it at any step (TLS, API
/// calls…), not only where it waits for input.
pub async fn until_pane_gone(keys: &flume::Receiver<Vec<u8>>) {
    while !keys.is_disconnected() {
        tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    }
}

impl Remote {
    pub fn new(wake: flume::Sender<SessionEvent>) -> (Arc<Remote>, flume::Receiver<Input>) {
        let (tx, rx) = flume::unbounded();
        let r = Arc::new(Remote {
            screen: Mutex::default(),
            generation: AtomicU64::new(0),
            active: AtomicBool::new(false),
            input: tx,
            viewport: Mutex::new((0.0, 0.0, 1.0)),
            link: crate::session::Link::default(),
            clipboard_sync: AtomicBool::new(false),
            offer_clipboard: AtomicBool::new(false),
            cmd_as_ctrl: AtomicBool::new(false),
            actual_size: AtomicBool::new(false),
            view_only: AtomicBool::new(false),
            typing_paste: AtomicBool::new(false),
            cursor: Mutex::new(None),
            cursor_gen: AtomicU64::new(0),
            default_pointer: AtomicBool::new(false),
            wake,
        });
        (r, rx)
    }

    /// Mark the screen changed and ask the view to repaint.
    pub fn changed(&self) {
        self.generation.fetch_add(1, Ordering::Relaxed);
        let _ = self.wake.send(SessionEvent::Wakeup);
    }

    /// Cursor-only updates never invalidate the framebuffer texture.
    pub fn set_pointer(&self, cursor: Option<RemoteCursor>, default: bool) {
        self.default_pointer.store(default, Ordering::Relaxed);
        *self.cursor.lock().unwrap_or_else(|e| e.into_inner()) = cursor.map(Arc::new);
        self.wake_view();
    }

    pub fn wake_view(&self) {
        let _ = self.wake.send(SessionEvent::Wakeup);
    }

    pub fn set_active(&self, on: bool) {
        self.active.store(on, Ordering::Relaxed);
        if on {
            crate::session::set_link(&self.link, crate::session::LINK_UP);
        } else {
            // A disconnected tab can sit at a reconnect prompt indefinitely.
            *self.screen.lock().unwrap_or_else(|e| e.into_inner()) = Screen::default();
            *self.cursor.lock().unwrap_or_else(|e| e.into_inner()) = None;
            self.default_pointer.store(false, Ordering::Relaxed);
            self.typing_paste.store(false, Ordering::Relaxed);
        }
        self.changed();
    }

    pub fn is_active(&self) -> bool {
        self.active.load(Ordering::Relaxed)
    }

    /// Pane size in points and its backing scale.
    pub fn pane(&self) -> (f32, f32, f32) {
        *self.viewport.lock().unwrap_or_else(|e| e.into_inner())
    }
}

/// Extract text from an RGBA8 image crop using macOS Vision (`VNRecognizeTextRequest`).
///
/// Runs offline with `usesLanguageCorrection = false` so IP addresses, paths,
/// UUIDs and CLI output aren't autocorrected into prose. Small crops are
/// upscaled 2× so crisp 10–14 px console fonts recognize reliably.
pub fn recognize_text_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<String, String> {
    #[cfg(target_os = "macos")]
    {
        mac_ocr::recognize_text_rgba(width, height, rgba)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (width, height, rgba);
        Err("OCR is only available on macOS".into())
    }
}

#[cfg(target_os = "macos")]
mod mac_ocr {
    use std::ffi::{CStr, c_char, c_void};
    use std::io::Cursor;

    type Id = *mut c_void;
    type Sel = *mut c_void;

    #[link(name = "Vision", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
        fn objc_msgSend();
    }

    unsafe fn msg_id(obj: Id, sel: Sel) -> Id {
        let f: unsafe extern "C" fn(Id, Sel) -> Id = unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        unsafe { f(obj, sel) }
    }

    unsafe fn msg_void(obj: Id, sel: Sel) {
        let f: unsafe extern "C" fn(Id, Sel) = unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        unsafe { f(obj, sel) }
    }

    pub fn recognize_text_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<String, String> {
        let img = image::RgbaImage::from_raw(width, height, rgba.to_vec())
            .ok_or_else(|| "invalid image buffer".to_string())?;
        // Upscale small terminal crops (e.g. a single 16px-tall console line) so
        // Vision has enough pixel height per glyph.
        let prepared = if width < 400 || height < 120 {
            image::imageops::resize(
                &img,
                width.saturating_mul(2).min(4096),
                height.saturating_mul(2).min(4096),
                image::imageops::FilterType::CatmullRom,
            )
        } else {
            img
        };
        let mut png = Vec::new();
        prepared
            .write_to(&mut Cursor::new(&mut png), image::ImageFormat::Png)
            .map_err(|e| format!("PNG encode failed: {e}"))?;

        unsafe {
            let pool = objc_autoreleasePoolPush();
            let result = recognize_png(&png);
            objc_autoreleasePoolPop(pool);
            result
        }
    }

    unsafe fn recognize_png(png: &[u8]) -> Result<String, String> {
        let ns_data = unsafe { objc_getClass(c"NSData".as_ptr()) };
        let ns_dict = unsafe { objc_getClass(c"NSDictionary".as_ptr()) };
        let ns_array = unsafe { objc_getClass(c"NSArray".as_ptr()) };
        let vn_req_cls = unsafe { objc_getClass(c"VNRecognizeTextRequest".as_ptr()) };
        let vn_handler_cls = unsafe { objc_getClass(c"VNImageRequestHandler".as_ptr()) };
        if ns_data.is_null()
            || ns_dict.is_null()
            || ns_array.is_null()
            || vn_req_cls.is_null()
            || vn_handler_cls.is_null()
        {
            return Err("Vision framework unavailable".into());
        }

        let alloc_sel = unsafe { sel_registerName(c"alloc".as_ptr()) };
        let init_sel = unsafe { sel_registerName(c"init".as_ptr()) };
        let release_sel = unsafe { sel_registerName(c"release".as_ptr()) };

        let data_fn: unsafe extern "C" fn(Id, Sel, *const c_void, usize) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        let data = unsafe {
            data_fn(
                ns_data,
                sel_registerName(c"dataWithBytes:length:".as_ptr()),
                png.as_ptr().cast(),
                png.len(),
            )
        };
        if data.is_null() {
            return Err("NSData allocation failed".into());
        }

        let req = unsafe { msg_id(msg_id(vn_req_cls, alloc_sel), init_sel) };
        if req.is_null() {
            return Err("VNRecognizeTextRequest init failed".into());
        }
        // VNRequestTextRecognitionLevelAccurate = 0
        let set_level_fn: unsafe extern "C" fn(Id, Sel, isize) =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        unsafe { set_level_fn(req, sel_registerName(c"setRecognitionLevel:".as_ptr()), 0) };
        // Disable prose autocorrection so IPs, commands, and hex strings stay exact.
        let set_corr_fn: unsafe extern "C" fn(Id, Sel, u8) =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        unsafe { set_corr_fn(req, sel_registerName(c"setUsesLanguageCorrection:".as_ptr()), 0) };

        let empty_dict = unsafe { msg_id(ns_dict, sel_registerName(c"dictionary".as_ptr())) };
        let init_handler_fn: unsafe extern "C" fn(Id, Sel, Id, Id) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        let handler = unsafe {
            init_handler_fn(
                msg_id(vn_handler_cls, alloc_sel),
                sel_registerName(c"initWithData:options:".as_ptr()),
                data,
                empty_dict,
            )
        };
        if handler.is_null() {
            unsafe { msg_void(req, release_sel) };
            return Err("VNImageRequestHandler init failed".into());
        }

        let array_with_obj_fn: unsafe extern "C" fn(Id, Sel, Id) -> Id =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        let requests = unsafe { array_with_obj_fn(ns_array, sel_registerName(c"arrayWithObject:".as_ptr()), req) };

        let perform_fn: unsafe extern "C" fn(Id, Sel, Id, *mut Id) -> u8 =
            unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        let mut err: Id = std::ptr::null_mut();
        let ok = unsafe {
            perform_fn(
                handler,
                sel_registerName(c"performRequests:error:".as_ptr()),
                requests,
                &mut err,
            )
        };

        let mut lines = Vec::new();
        if ok != 0 {
            let results = unsafe { msg_id(req, sel_registerName(c"results".as_ptr())) };
            if !results.is_null() {
                let count_fn: unsafe extern "C" fn(Id, Sel) -> usize =
                    unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
                let obj_at_fn: unsafe extern "C" fn(Id, Sel, usize) -> Id =
                    unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
                let top_fn: unsafe extern "C" fn(Id, Sel, usize) -> Id =
                    unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
                let utf8_fn: unsafe extern "C" fn(Id, Sel) -> *const c_char =
                    unsafe { std::mem::transmute(objc_msgSend as *const c_void) };

                let count_sel = unsafe { sel_registerName(c"count".as_ptr()) };
                let obj_at_sel = unsafe { sel_registerName(c"objectAtIndex:".as_ptr()) };
                let top_sel = unsafe { sel_registerName(c"topCandidates:".as_ptr()) };
                let first_sel = unsafe { sel_registerName(c"firstObject".as_ptr()) };
                let string_sel = unsafe { sel_registerName(c"string".as_ptr()) };
                let utf8_sel = unsafe { sel_registerName(c"UTF8String".as_ptr()) };

                let n = unsafe { count_fn(results, count_sel) };
                for i in 0..n {
                    let obs = unsafe { obj_at_fn(results, obj_at_sel, i) };
                    if obs.is_null() {
                        continue;
                    }
                    let cands = unsafe { top_fn(obs, top_sel, 1) };
                    if cands.is_null() {
                        continue;
                    }
                    let top = unsafe { msg_id(cands, first_sel) };
                    if top.is_null() {
                        continue;
                    }
                    let ns_str = unsafe { msg_id(top, string_sel) };
                    if ns_str.is_null() {
                        continue;
                    }
                    let ptr = unsafe { utf8_fn(ns_str, utf8_sel) };
                    if !ptr.is_null() {
                        let s = unsafe { CStr::from_ptr(ptr) }.to_string_lossy().into_owned();
                        if !s.is_empty() {
                            lines.push(s);
                        }
                    }
                }
            }
        }

        let err_msg = if ok == 0 {
            if !err.is_null() {
                let desc = unsafe { msg_id(err, sel_registerName(c"localizedDescription".as_ptr())) };
                let utf8_fn: unsafe extern "C" fn(Id, Sel) -> *const c_char =
                    unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
                let p = if !desc.is_null() {
                    unsafe { utf8_fn(desc, sel_registerName(c"UTF8String".as_ptr())) }
                } else {
                    std::ptr::null()
                };
                if !p.is_null() {
                    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
                } else {
                    "Vision OCR failed".into()
                }
            } else {
                "Vision OCR failed".into()
            }
        } else {
            String::new()
        };

        unsafe {
            msg_void(handler, release_sel);
            msg_void(req, release_sel);
        }

        if ok == 0 { Err(err_msg) } else { Ok(lines.join("\n")) }
    }
}

/// Replace the local macOS pointer with a 1×1 transparent `NSCursor` so only
/// the remote desktop cursor is visible over an active RDP/VNC screen.
///
/// Unlike `[NSCursor setHiddenUntilMouseMoves:YES]` (what GPUI 0.2 uses for
/// `CursorStyle::None`), a transparent `NSCursor` stays invisible while moving
/// the mouse and automatically resets whenever the pointer leaves the window
/// or GPUI sets another cursor style.
pub fn hide_local_cursor() {
    #[cfg(target_os = "macos")]
    mac_cursor::set_transparent();
}

/// Restore the default arrow cursor if our transparent remote cursor is still
/// active (leaving any cursor already set by GPUI untouched).
pub fn restore_local_cursor() {
    #[cfg(target_os = "macos")]
    mac_cursor::restore_if_transparent();
}

#[cfg(target_os = "macos")]
mod mac_cursor {
    use std::ffi::{c_char, c_void};
    use std::sync::OnceLock;

    /// 1×1 fully-transparent RGBA8 PNG (`[0, 0, 0, 0]`).
    pub(super) const TRANSPARENT_PNG_1X1: [u8; 68] = [
        0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4, 0x89, 0x00, 0x00, 0x00,
        0x0b, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x63, 0x60, 0x00, 0x02, 0x00, 0x00, 0x05, 0x00, 0x01, 0x7a, 0x5e,
        0xab, 0x3f, 0x00, 0x00, 0x00, 0x00, 0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
    ];

    type Id = *mut c_void;
    type Sel = *mut c_void;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct NSPoint {
        x: f64,
        y: f64,
    }

    #[link(name = "AppKit", kind = "framework")]
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
        fn objc_msgSend();
    }

    struct CursorPtr(Id);
    // SAFETY: only accessed from the AppKit main thread (GPUI UI callbacks).
    unsafe impl Send for CursorPtr {}
    unsafe impl Sync for CursorPtr {}

    static TRANSPARENT: OnceLock<CursorPtr> = OnceLock::new();

    unsafe fn msg_id(obj: Id, sel: Sel) -> Id {
        let f: unsafe extern "C" fn(Id, Sel) -> Id = unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        unsafe { f(obj, sel) }
    }

    unsafe fn msg_void(obj: Id, sel: Sel) {
        let f: unsafe extern "C" fn(Id, Sel) = unsafe { std::mem::transmute(objc_msgSend as *const c_void) };
        unsafe { f(obj, sel) }
    }

    pub(super) unsafe fn transparent_cursor() -> Id {
        TRANSPARENT
            .get_or_init(|| unsafe {
                let pool = objc_autoreleasePoolPush();
                let ns_data = objc_getClass(c"NSData".as_ptr());
                let ns_image = objc_getClass(c"NSImage".as_ptr());
                let ns_cursor = objc_getClass(c"NSCursor".as_ptr());
                if ns_data.is_null() || ns_image.is_null() || ns_cursor.is_null() {
                    objc_autoreleasePoolPop(pool);
                    return CursorPtr(std::ptr::null_mut());
                }

                let data_fn: unsafe extern "C" fn(Id, Sel, *const c_void, usize) -> Id =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let data = data_fn(
                    ns_data,
                    sel_registerName(c"dataWithBytes:length:".as_ptr()),
                    TRANSPARENT_PNG_1X1.as_ptr().cast(),
                    TRANSPARENT_PNG_1X1.len(),
                );
                if data.is_null() {
                    objc_autoreleasePoolPop(pool);
                    return CursorPtr(std::ptr::null_mut());
                }

                let alloc_sel = sel_registerName(c"alloc".as_ptr());
                let init_data_fn: unsafe extern "C" fn(Id, Sel, Id) -> Id =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let img = init_data_fn(
                    msg_id(ns_image, alloc_sel),
                    sel_registerName(c"initWithData:".as_ptr()),
                    data,
                );
                if img.is_null() {
                    objc_autoreleasePoolPop(pool);
                    return CursorPtr(std::ptr::null_mut());
                }

                let init_cursor_fn: unsafe extern "C" fn(Id, Sel, Id, NSPoint) -> Id =
                    std::mem::transmute(objc_msgSend as *const c_void);
                let cursor = init_cursor_fn(
                    msg_id(ns_cursor, alloc_sel),
                    sel_registerName(c"initWithImage:hotSpot:".as_ptr()),
                    img,
                    NSPoint { x: 0.0, y: 0.0 },
                );
                // `NSCursor` retains the image; balance our `alloc`/`initWithData:`.
                msg_void(img, sel_registerName(c"release".as_ptr()));
                objc_autoreleasePoolPop(pool);
                CursorPtr(cursor)
            })
            .0
    }

    pub fn set_transparent() {
        unsafe {
            let cursor = transparent_cursor();
            if !cursor.is_null() {
                msg_void(cursor, sel_registerName(c"set".as_ptr()));
            }
        }
    }

    pub fn restore_if_transparent() {
        unsafe {
            let Some(CursorPtr(cursor)) = TRANSPARENT.get() else {
                return;
            };
            if cursor.is_null() {
                return;
            }
            let ns_cursor = objc_getClass(c"NSCursor".as_ptr());
            let current = msg_id(ns_cursor, sel_registerName(c"currentCursor".as_ptr()));
            if current == *cursor {
                let arrow = msg_id(ns_cursor, sel_registerName(c"arrowCursor".as_ptr()));
                if !arrow.is_null() {
                    msg_void(arrow, sel_registerName(c"set".as_ptr()));
                }
            }
        }
    }
}

// ---- key tables --------------------------------------------------------------------

/// X11 keysym for a gpui key name (VNC).
pub fn keysym(key: &str) -> Option<u32> {
    Some(match key {
        "backspace" => 0xff08,
        "tab" => 0xff09,
        "enter" => 0xff0d,
        "escape" => 0xff1b,
        "delete" => 0xffff,
        "home" => 0xff50,
        "left" => 0xff51,
        "up" => 0xff52,
        "right" => 0xff53,
        "down" => 0xff54,
        "pageup" => 0xff55,
        "pagedown" => 0xff56,
        "end" => 0xff57,
        "insert" => 0xff63,
        "space" => 0x20,
        k if k.len() > 1 && k.starts_with('f') => {
            let n: u32 = k[1..].parse().ok()?;
            if !(1..=24).contains(&n) {
                return None;
            }
            0xffbe + n - 1
        }
        k => {
            let mut it = k.chars();
            let c = it.next()?;
            if it.next().is_some() {
                return None;
            }
            char_keysym(c)
        }
    })
}

pub fn char_keysym(c: char) -> u32 {
    let cp = c as u32;
    if (0x20..0x7f).contains(&cp) || (0xa0..0x100).contains(&cp) {
        cp
    } else {
        0x0100_0000 + cp
    }
}

pub fn mod_keysym(m: Mod) -> u32 {
    match m {
        Mod::Shift => 0xffe1,
        Mod::Control => 0xffe3,
        Mod::Alt => 0xffe9,
    }
}

/// PC set-1 scancode (with the 0xE0 prefix as 0xE0xx) for a gpui key name (RDP).
pub fn scancode(key: &str) -> Option<u16> {
    const ROWS: [(&str, u16); 4] = [
        ("1234567890", 0x02),
        ("qwertyuiop", 0x10),
        ("asdfghjkl", 0x1e),
        ("zxcvbnm", 0x2c),
    ];
    Some(match key {
        "escape" => 0x01,
        "-" => 0x0c,
        "=" => 0x0d,
        "backspace" => 0x0e,
        "tab" => 0x0f,
        "[" => 0x1a,
        "]" => 0x1b,
        "enter" => 0x1c,
        ";" => 0x27,
        "'" => 0x28,
        "`" => 0x29,
        "\\" => 0x2b,
        "," => 0x33,
        "." => 0x34,
        "/" => 0x35,
        "space" => 0x39,
        "home" => 0xe047,
        "up" => 0xe048,
        "pageup" => 0xe049,
        "left" => 0xe04b,
        "right" => 0xe04d,
        "end" => 0xe04f,
        "down" => 0xe050,
        "pagedown" => 0xe051,
        "insert" => 0xe052,
        "delete" => 0xe053,
        "f11" => 0x57,
        "f12" => 0x58,
        k if k.len() > 1 && k.starts_with('f') => {
            let n: u16 = k[1..].parse().ok()?;
            if !(1..=10).contains(&n) {
                return None;
            }
            0x3b + n - 1
        }
        k if k.chars().count() == 1 => {
            let c = k.chars().next()?.to_ascii_lowercase();
            ROWS.iter()
                .find_map(|(row, base)| row.find(c).map(|i| base + i as u16))?
        }
        _ => return None,
    })
}

pub fn mod_scancode(m: Mod) -> u16 {
    match m {
        Mod::Shift => 0x2a,
        Mod::Control => 0x1d,
        Mod::Alt => 0x38,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cursor_changes_wake_view_without_reuploading_the_desktop() {
        let (tx, rx) = flume::unbounded();
        let (r, _) = Remote::new(tx);
        r.set_pointer(Some(RemoteCursor::default()), false);
        assert!(matches!(rx.try_recv(), Ok(SessionEvent::Wakeup)));
        r.set_pointer(None, true);
        assert!(r.default_pointer.load(Ordering::Relaxed));
        assert!(r.cursor.lock().unwrap().is_none());
        assert_eq!(r.generation.load(Ordering::Relaxed), 0);
        r.changed();
        assert_eq!(r.generation.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn disconnect_releases_pixels_while_waiting_to_reconnect() {
        let (tx, _) = flume::unbounded();
        let (r, _) = Remote::new(tx);
        r.set_active(true);
        r.screen.lock().unwrap().resize(800, 600);
        r.set_pointer(Some(RemoteCursor::default()), false);
        r.set_active(false);
        assert!(r.cursor.lock().unwrap().is_none());
        assert_eq!(r.screen.lock().unwrap().bgra.capacity(), 0);
        assert!(!r.is_active());
    }

    #[test]
    fn pane_gone_takes_nothing_from_the_keyboard() {
        crate::ssh::runtime().block_on(async {
            let (tx, rx) = flume::unbounded::<Vec<u8>>();
            tx.send(b"typed".to_vec()).unwrap();
            let short = std::time::Duration::from_millis(400);
            assert!(tokio::time::timeout(short, until_pane_gone(&rx)).await.is_err());
            assert_eq!(rx.try_recv().unwrap(), b"typed");
            drop(tx);
            let soon = std::time::Duration::from_secs(2);
            assert!(tokio::time::timeout(soon, until_pane_gone(&rx)).await.is_ok());
        });
    }

    #[test]
    fn keys() {
        assert_eq!(keysym("enter"), Some(0xff0d));
        assert_eq!(keysym("f5"), Some(0xffc2));
        assert_eq!(keysym("a"), Some(0x61));
        assert_eq!(char_keysym('ñ'), 0xf1);
        assert_eq!(char_keysym('€'), 0x0100_20ac);
        assert_eq!(scancode("a"), Some(0x1e));
        assert_eq!(scancode("m"), Some(0x32));
        assert_eq!(scancode("0"), Some(0x0b));
        assert_eq!(scancode("f10"), Some(0x44));
        assert_eq!(scancode("left"), Some(0xe04b));
        assert_eq!(scancode("ñ"), None);
    }

    #[test]
    fn view_only_lets_go_but_never_acts() {
        let release = [
            Input::Close,
            Input::CancelType,
            Input::Key {
                key: "a".into(),
                down: false,
            },
            Input::Modifier {
                which: Mod::Shift,
                down: false,
            },
            Input::Mouse { x: 1, y: 2, buttons: 0 },
        ];
        assert!(release.iter().all(Input::passes_view_only));
        let act = [
            Input::Mouse { x: 1, y: 2, buttons: 1 },
            Input::Wheel {
                x: 1,
                y: 2,
                dy: 1,
                dx: 0,
            },
            Input::Key {
                key: "a".into(),
                down: true,
            },
            Input::Modifier {
                which: Mod::Control,
                down: true,
            },
            Input::Text("x".into()),
            Input::TypeText("x".into()),
            Input::CtrlAltDel,
            Input::Clipboard("x".into()),
        ];
        assert!(!act.iter().any(Input::passes_view_only));
    }

    #[test]
    fn blits() {
        let mut s = Screen::default();
        s.resize(4, 3);
        s.blit(1, 1, 2, 1, &[1, 1, 1, 1, 2, 2, 2, 2]);
        assert_eq!(&s.bgra[(4 + 1) * 4..(4 + 3) * 4], &[1, 1, 1, 255, 2, 2, 2, 255]);
        s.copy_rect(1, 1, 0, 2, 2, 1);
        assert_eq!(&s.bgra[(8) * 4..(10) * 4], &[1, 1, 1, 255, 2, 2, 2, 255]);
        // Clipped at the edge.
        s.blit(3, 0, 2, 1, &[9; 8]);
        assert_eq!(&s.bgra[12..16], &[9, 9, 9, 255]);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn transparent_cursor_png_decodes_to_clear_pixel() {
        let img = image::load_from_memory(&mac_cursor::TRANSPARENT_PNG_1X1)
            .expect("valid 1x1 PNG")
            .to_rgba8();
        assert_eq!(img.dimensions(), (1, 1));
        assert_eq!(img.get_pixel(0, 0).0, [0, 0, 0, 0]);
        assert!(!unsafe { mac_cursor::transparent_cursor() }.is_null());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn vision_ocr_reads_screen_crop() {
        // Minimal crisp 5x7 bitmap glyphs for digits & dot, rendered onto a white Screen.
        fn glyph(c: char) -> [u8; 7] {
            match c {
                '0' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
                '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
                '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
                '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
                '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
                _ => [0; 7],
            }
        }
        let text = "10.0.1.42";
        let scale = 6u32;
        let pad = 32u32;
        let step = 7 * scale;
        let w = pad * 2 + (text.len() as u32) * step;
        let h = pad * 2 + 7 * scale;
        let mut s = Screen::default();
        s.resize(w, h);
        // White background in BGRA.
        for px in s.bgra.as_chunks_mut::<4>().0 {
            px.copy_from_slice(&[255, 255, 255, 255]);
        }
        for (i, ch) in text.chars().enumerate() {
            let rows = glyph(ch);
            let gx = pad + (i as u32) * step;
            for (ry, bits) in rows.iter().enumerate() {
                for rx in 0..5u32 {
                    if (bits & (1 << (4 - rx))) != 0 {
                        for dy in 0..scale {
                            for dx in 0..scale {
                                let px_x = gx + rx * scale + dx;
                                let px_y = pad + (ry as u32) * scale + dy;
                                let off = ((px_y * w + px_x) * 4) as usize;
                                s.bgra[off..off + 4].copy_from_slice(&[0, 0, 0, 255]);
                            }
                        }
                    }
                }
            }
        }
        let (cw, ch, rgba) = s.crop_rgba(8, 8, w - 16, h - 16).expect("crop");
        let recognized = recognize_text_rgba(cw, ch, &rgba).expect("Vision OCR");
        let compact: String = recognized.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            compact.contains("10.0.1.42"),
            "expected Vision OCR to recognize 10.0.1.42, got: {recognized:?}"
        );
    }
}
