//! Shared pieces for remote desktops (VNC, RDP, SPICE): the framebuffer the view
//! paints, the input events it sends back (and which of them a view-only
//! desktop still lets through), when the remote may use the Mac's clipboard
//! (`Remote::clipboard_open`), key tables (layouts in `remote/keyboard.rs`),
//! paced paste on a VM (`remote/typing.rs`), where the picture is in the pane
//! (`remote/picture.rs`), copying the text in it (`remote/ocr.rs`),
//! which failures are not worth trying again by
//! itself (`Final`), and how a backend learns that its pane was closed
//! (`until_closed`, `until_pane_gone`).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::session::SessionEvent;

pub mod keyboard;
mod ocr;
pub mod picture;
pub mod typing;

pub use ocr::recognize_text_rgba;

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

/// What a desktop that doesn't fit ([`screen_fits`]) says.
pub(crate) fn too_large(w: u32, h: u32) -> anyhow::Error {
    Final(tr!(
        "The remote desktop is {w}×{h} pixels, more than can be shown here (64 megapixels in all, 16384 per side). Lower its resolution on the server.",
        w = w,
        h = h
    ))
    .into()
}

/// A failure that connecting again on its own would only repeat, or make
/// worse: the server turned the credentials down, its key isn't the known
/// one, the two can't agree on how to connect…
#[derive(Debug)]
pub(crate) struct Final(pub String);

impl std::fmt::Display for Final {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Final {}

/// [`Final`], keeping the message (with its causes) of `e`.
pub(crate) fn final_error(e: anyhow::Error) -> anyhow::Error {
    Final(format!("{e:#}")).into()
}

/// Whether it was the connection that broke or couldn't be made, rather than
/// something the server said (what TLS refuses comes as `InvalidData`).
pub(crate) fn is_io_trouble(e: &(dyn std::error::Error + 'static)) -> bool {
    let mut next = Some(e);
    while let Some(e) = next {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            return io.kind() != std::io::ErrorKind::InvalidData;
        }
        next = e.source();
    }
    false
}

/// For the socket of a remote desktop: keys and mouse moves go out at once,
/// and a link that died in silence is noticed (about a minute, also with
/// something on its way), instead of showing a frozen desktop. Also for the
/// TCP socket (Tokio's or a blocking one) of anything else that has no
/// keepalives of its own: Telnet, and what reaches them through a proxy.
pub(crate) fn tune_socket(tcp: &impl std::os::fd::AsRawFd) {
    /// `<netinet/tcp.h>`: seconds retransmitting before the connection drops.
    const TCP_RXT_CONNDROPTIME: libc::c_int = 0x80;
    for (level, option, value) in [
        (libc::IPPROTO_TCP, libc::TCP_NODELAY, 1),
        (libc::SOL_SOCKET, libc::SO_KEEPALIVE, 1),
        (libc::IPPROTO_TCP, libc::TCP_KEEPALIVE, 30),
        (libc::IPPROTO_TCP, libc::TCP_KEEPINTVL, 10),
        (libc::IPPROTO_TCP, libc::TCP_KEEPCNT, 3),
        (libc::IPPROTO_TCP, TCP_RXT_CONNDROPTIME, 60),
    ] {
        let value: libc::c_int = value;
        // SAFETY: the descriptor is open while `tcp` is borrowed, and the
        // option is an int of the size given. Failing leaves the default.
        unsafe {
            libc::setsockopt(
                tcp.as_raw_fd(),
                level,
                option,
                (&raw const value).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            );
        }
    }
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
    /// A non-text key (gpui key name: "enter", "left", "f5", "a" with ctrl…)
    /// and the Mac key pressed (`keyboard::NativeKey`), when there is one.
    Key {
        key: String,
        code: Option<u16>,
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
    /// Apply the focused Mac keyboard's current lock state.
    SyncCapsLock,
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

    /// Whether the user is doing something there: not the pointer passing
    /// over the desktop, nor what is let go when the pane loses the focus.
    pub fn is_deliberate(&self) -> bool {
        !self.passes_view_only() && !matches!(self, Input::SyncCapsLock)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mod {
    Shift,
    Control,
    Alt,
    /// The Windows key (Super); only from the on-screen keys.
    Win,
}

/// A click with Alt held at that pixel, while `held` buttons stay down.
pub fn alt_click(x: u16, y: u16, held: u8) -> [Input; 4] {
    let alt = |down| Input::Modifier { which: Mod::Alt, down };
    let mouse = |buttons| Input::Mouse { x, y, buttons };
    [alt(true), mouse(held | 1), mouse(held & !1), alt(false)]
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
    /// How much of the way to the server is encrypted, once connected.
    pub encryption: Mutex<Encryption>,
    /// The pane has the keyboard, in the active window.
    focused: AtomicBool,
    /// Mac Caps Lock for this connection and focus interval.
    caps_lock: Mutex<Option<bool>>,
    /// The last thing the user did on the desktop ([`Input::is_deliberate`]).
    last_input: Mutex<Option<Instant>>,
    /// Bumped each time view-only is switched on or off.
    mode_changes: AtomicU64,
    /// Where the Mac's clipboard was when something was last copied on the
    /// remote (`clipboard_mark`).
    remote_copy: Mutex<Option<isize>>,
    wake: flume::Sender<SessionEvent>,
}

/// How much of the way to the server is encrypted, for the pane's lock and
/// the session details.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum Encryption {
    /// Not reported (consoles that Proxmox VE or TrueNAS open).
    #[default]
    Unknown,
    /// All the way to the server; how (TLS version and method, SSH tunnel).
    EndToEnd(String),
    /// Only as far as the gateway named; from there on in the clear.
    ToGateway(String),
    /// In the clear all the way.
    None,
}

impl Encryption {
    /// One line for people; `None` when nothing is known.
    pub fn summary(&self) -> Option<String> {
        match self {
            Encryption::Unknown => None,
            Encryption::EndToEnd(how) => Some(tr!("Encrypted to the server ({})", how)),
            Encryption::ToGateway(gw) => Some(tr!("Encrypted only as far as the gateway “{}”", gw)),
            Encryption::None => Some(tr!("Not encrypted").to_string()),
        }
    }
}

/// How long after the user's last input the remote may still use the Mac's
/// clipboard: with the keyboard in the pane, and without it.
const CLIPBOARD_ACTIVE: Duration = Duration::from_secs(60);
const CLIPBOARD_INACTIVE: Duration = Duration::from_secs(10);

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
            encryption: Mutex::default(),
            focused: AtomicBool::new(false),
            caps_lock: Mutex::new(None),
            last_input: Mutex::new(None),
            mode_changes: AtomicU64::new(0),
            remote_copy: Mutex::new(None),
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
        let was = self.active.swap(on, Ordering::Relaxed);
        if on {
            if !was {
                // What was done on the previous connection says nothing about this one.
                *self.last_input.lock().unwrap_or_else(|e| e.into_inner()) = None;
                *self.remote_copy.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
            crate::session::set_link(&self.link, crate::session::LINK_UP);
        } else {
            self.forget_caps_lock();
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

    /// Watch only, or control the desktop again. What was asked of the
    /// remote clipboard before no longer counts.
    pub fn set_view_only(&self, on: bool) {
        if self.view_only.swap(on, Ordering::AcqRel) != on {
            self.forget_caps_lock();
            self.mode_changes.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub fn mode_changes(&self) -> u64 {
        self.mode_changes.load(Ordering::Acquire)
    }

    pub fn set_focused(&self, on: bool) {
        if self.focused.swap(on, Ordering::Relaxed) && !on {
            self.forget_caps_lock();
        }
    }

    pub fn forget_caps_lock(&self) {
        *self.caps_lock.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    fn controls_keyboard(&self) -> bool {
        self.is_active() && self.is_focused() && !self.view_only.load(Ordering::Acquire)
    }

    /// The first frame after connection or focus, then only changes. A queued
    /// request reads the latest value so losing control also cancels it.
    pub fn sync_caps_lock(&self, on: bool) {
        let mut last = self.caps_lock.lock().unwrap_or_else(|e| e.into_inner());
        if self.controls_keyboard() && *last != Some(on) {
            *last = Some(on);
            let _ = self.input.send(Input::SyncCapsLock);
        }
    }

    pub fn wanted_caps_lock(&self) -> Option<bool> {
        let last = self.caps_lock.lock().unwrap_or_else(|e| e.into_inner());
        last.filter(|_| self.controls_keyboard())
    }

    pub fn is_focused(&self) -> bool {
        self.focused.load(Ordering::Relaxed)
    }

    /// The network task calls this with every input it takes.
    pub fn note_input(&self, input: &Input) {
        if input.is_deliberate() {
            self.note_input_at(Instant::now());
        }
    }

    pub(crate) fn note_input_at(&self, at: Instant) {
        *self.last_input.lock().unwrap_or_else(|e| e.into_inner()) = Some(at);
    }

    /// Something was copied on the remote desktop. What a server announces on
    /// connecting, before the user does anything there, doesn't count.
    pub fn note_remote_copy(&self) {
        if self.last_input.lock().unwrap_or_else(|e| e.into_inner()).is_some() {
            *self.remote_copy.lock().unwrap_or_else(|e| e.into_inner()) = Some(crate::vnc_client::clipboard_mark());
        }
    }

    /// Whether the last thing copied, here or there, was on the remote desktop.
    pub fn remote_copied_last(&self) -> bool {
        let mark = *self.remote_copy.lock().unwrap_or_else(|e| e.into_inner());
        mark.is_some_and(|m| !crate::vnc_client::copied_on_mac_since(m))
    }

    /// Whether the remote may read or replace the Mac's clipboard right now:
    /// only while the user controls the desktop and is working on it. A pane
    /// without the keyboard gets a short margin, enough to copy there and go
    /// straight to another window.
    pub fn clipboard_open(&self) -> bool {
        let margin = if self.is_focused() {
            CLIPBOARD_ACTIVE
        } else {
            CLIPBOARD_INACTIVE
        };
        let last = *self.last_input.lock().unwrap_or_else(|e| e.into_inner());
        !self.view_only.load(Ordering::Acquire) && last.is_some_and(|t| t.elapsed() < margin)
    }

    /// Pane size in points and its backing scale.
    pub fn pane(&self) -> (f32, f32, f32) {
        *self.viewport.lock().unwrap_or_else(|e| e.into_inner())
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

/// How many times the Mac's clipboard has changed hands
/// (`-[NSPasteboard changeCount]`): tells whether something was copied on
/// the Mac in between.
#[cfg(not(test))]
pub fn pasteboard_change_count() -> isize {
    #[cfg(target_os = "macos")]
    return mac_cursor::pasteboard_change_count();
    #[cfg(not(target_os = "macos"))]
    0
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

    #[cfg_attr(test, allow(dead_code))]
    pub fn pasteboard_change_count() -> isize {
        unsafe {
            let class = objc_getClass(c"NSPasteboard".as_ptr());
            if class.is_null() {
                return 0;
            }
            let pool = objc_autoreleasePoolPush();
            let general = msg_id(class, sel_registerName(c"generalPasteboard".as_ptr()));
            let count_fn: unsafe extern "C" fn(Id, Sel) -> isize = std::mem::transmute(objc_msgSend as *const c_void);
            let count = if general.is_null() {
                0
            } else {
                count_fn(general, sel_registerName(c"changeCount".as_ptr()))
            };
            objc_autoreleasePoolPop(pool);
            count
        }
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
        "printscreen" => 0xff61,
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
        Mod::Win => 0xffeb,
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
        "printscreen" => 0xe037,
        "f11" => 0x57,
        "f12" => 0x58,
        "f24" => 0x76,
        k if k.len() > 1 && k.starts_with('f') => match k[1..].parse().ok()? {
            n @ 1..=10 => 0x3b + n - 1,
            n @ 13..=23 => 0x64 + n - 13,
            _ => return None,
        },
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
        Mod::Win => 0xe05b,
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
    fn a_broken_connection_is_told_from_a_refusal() {
        use std::io::{Error, ErrorKind};
        let io = |kind| anyhow::Error::from(Error::from(kind)).context("TLS");
        assert!(is_io_trouble(io(ErrorKind::ConnectionReset).as_ref()));
        assert!(!is_io_trouble(io(ErrorKind::InvalidData).as_ref()));
        assert!(!is_io_trouble(anyhow::anyhow!("wrong password").as_ref()));
        assert!(final_error(io(ErrorKind::InvalidData)).is::<Final>());
        assert!(too_large(16385, 1).to_string().contains("16385×1"));
    }

    #[test]
    fn sockets_send_at_once_and_notice_a_dead_link() {
        use std::os::fd::AsRawFd;
        crate::ssh::runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tcp = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            tune_socket(&tcp);
            assert!(tcp.nodelay().unwrap());
            let get = |level, option| {
                let (mut value, mut len): (libc::c_int, _) = (0, size_of::<libc::c_int>() as libc::socklen_t);
                let r =
                    unsafe { libc::getsockopt(tcp.as_raw_fd(), level, option, (&raw mut value).cast(), &raw mut len) };
                assert_eq!(r, 0);
                value
            };
            assert_ne!(get(libc::SOL_SOCKET, libc::SO_KEEPALIVE), 0);
            assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPALIVE), 30);
            assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPINTVL), 10);
            assert_eq!(get(libc::IPPROTO_TCP, libc::TCP_KEEPCNT), 3);
            assert_eq!(get(libc::IPPROTO_TCP, 0x80), 60);
        });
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
        assert_eq!(scancode("f13"), Some(0x64));
        assert_eq!(scancode("f23"), Some(0x6e));
        assert_eq!(scancode("f25"), None);
        // Every on-screen key exists on both sides.
        for (key, _) in keyboard::SCREEN_KEYS.iter().copied().flatten() {
            assert!(keysym(key).is_some() && scancode(key).is_some(), "{key}");
        }
        assert_eq!(scancode("left"), Some(0xe04b));
        assert_eq!(scancode("ñ"), None);
    }

    #[test]
    fn caps_lock_follows_control_without_opening_the_clipboard() {
        let (r, rx) = Remote::new(flume::unbounded().0);
        r.set_active(true);
        r.sync_caps_lock(true);
        assert!(rx.is_empty());
        r.set_focused(true);
        for on in [true, false] {
            r.sync_caps_lock(on);
            r.sync_caps_lock(on);
            let event = rx.try_recv().unwrap();
            assert_eq!(event, Input::SyncCapsLock);
            assert!(!event.passes_view_only());
            r.note_input(&event);
            assert!(!r.clipboard_open());
            assert!(rx.is_empty());
            assert_eq!(r.wanted_caps_lock(), Some(on));
        }
        r.set_view_only(true);
        r.sync_caps_lock(true);
        assert_eq!(r.wanted_caps_lock(), None);
        assert!(rx.is_empty());
        r.set_view_only(false);
        r.sync_caps_lock(false);
        r.set_focused(false);
        assert_eq!(r.wanted_caps_lock(), None);
        r.set_focused(true);
        r.sync_caps_lock(false);
        r.set_active(false);
        r.set_active(true);
        r.sync_caps_lock(false);
        assert_eq!(rx.len(), 3);
    }

    #[test]
    fn view_only_lets_go_but_never_acts() {
        let release = [
            Input::Close,
            Input::CancelType,
            Input::Key {
                key: "a".into(),
                code: None,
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
                code: None,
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
        assert!(act.iter().all(Input::is_deliberate));
        assert!(!release.iter().any(Input::is_deliberate));
    }

    /// A click hands over the Mac's clipboard unless the desktop copied
    /// something later; what it announces on connecting doesn't count.
    #[test]
    fn who_copied_last() {
        let mark = |n| crate::vnc_client::TEST_MARK.with(|m| m.set(n));
        let (r, _) = Remote::new(flume::unbounded().0);
        mark(1);
        r.set_active(true);
        r.note_remote_copy();
        assert!(!r.remote_copied_last(), "the user did nothing there yet");
        r.note_input(&Input::Mouse { x: 1, y: 1, buttons: 1 });
        r.note_remote_copy();
        assert!(r.remote_copied_last());
        // Then something is copied on the Mac.
        mark(2);
        assert!(!r.remote_copied_last());
        r.note_remote_copy();
        assert!(r.remote_copied_last());
        // A new connection starts over.
        r.set_active(false);
        r.set_active(true);
        assert!(!r.remote_copied_last() && !r.clipboard_open());
        mark(0);
    }

    /// The remote only reaches the Mac's clipboard while the user works on
    /// that desktop, with less margin when the keyboard is elsewhere.
    #[test]
    fn clipboard_needs_recent_input() {
        let (r, _) = Remote::new(flume::unbounded().0);
        let ago = |s: u64| Instant::now().checked_sub(Duration::from_secs(s)).unwrap();
        r.set_focused(true);
        assert!(!r.clipboard_open(), "nothing done there yet");
        // The pointer passing over it is not work.
        r.note_input(&Input::Mouse { x: 1, y: 1, buttons: 0 });
        assert!(!r.clipboard_open());
        r.note_input(&Input::Mouse { x: 1, y: 1, buttons: 1 });
        assert!(r.clipboard_open());
        for (focused, seconds, open) in [
            (true, 50, true),
            (true, 61, false),
            (false, 5, true),
            (false, 11, false),
            (false, 50, false),
        ] {
            r.set_focused(focused);
            r.note_input_at(ago(seconds));
            assert_eq!(r.clipboard_open(), open, "focused {focused}, {seconds} s ago");
        }
        r.note_input_at(Instant::now());
        r.set_view_only(true);
        assert!(!r.clipboard_open());
        r.set_view_only(true);
        assert_eq!(r.mode_changes(), 1);
        r.set_view_only(false);
        assert_eq!(r.mode_changes(), 2);
        assert!(r.clipboard_open());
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

    #[test]
    fn alt_click_keeps_what_is_held() {
        let alt = |down| Input::Modifier { which: Mod::Alt, down };
        let mouse = |buttons| Input::Mouse { x: 3, y: 4, buttons };
        assert_eq!(alt_click(3, 4, 0), [alt(true), mouse(1), mouse(0), alt(false)]);
        // The right button, held meanwhile.
        assert_eq!(alt_click(3, 4, 4), [alt(true), mouse(5), mouse(4), alt(false)]);
    }
}
