//! VNC sessions (RFB via `vnc-rs`): VNC password or Apple Remote Desktop
//! (macOS user + password), Tight/ZRLE/CopyRect/Raw and optional ExtendedDesktopSize.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use vnc::{PixelFormat, VncConnector, VncEncoding, VncEvent, X11Event};

use crate::profiles::Launch;
use crate::remote::{Input, Mod, Remote, char_keysym, keysym, mod_keysym};
use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter, Tty, runtime};

/// How many colours to ask the server for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VncQuality {
    /// Millions of colours; Tight (JPEG) when the server has it.
    #[default]
    Full,
    /// Thousands of colours (16 bits), lossless: about half the data.
    Reduced,
}

impl VncQuality {
    pub const ALL: [VncQuality; 2] = [VncQuality::Full, VncQuality::Reduced];
    pub fn label(self) -> &'static str {
        match self {
            VncQuality::Full => tr!("Millions of colors"),
            VncQuality::Reduced => tr!("Thousands of colors (faster)"),
        }
    }
}

/// Settings of a VNC profile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VncOptions {
    /// Watch only: no keyboard or mouse goes to the server. Only the
    /// starting state: ⇧⌘L switches it while connected.
    pub view_only: bool,
    /// Real size (one remote pixel per point) instead of fitting the pane.
    pub actual_size: bool,
    /// Opt in because changes to a shared desktop affect other viewers.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub follow_resize: bool,
    pub clipboard: crate::rdp_client::ClipboardMode,
    pub auto_reconnect: bool,
    /// Let other viewers stay connected.
    pub shared: bool,
    pub quality: VncQuality,
    /// ⌘ shortcuts arrive as Ctrl (for a PC or Linux desktop).
    pub cmd_as_ctrl: bool,
    /// Draw the remote pointer here, so it follows the mouse without lag.
    pub local_cursor: bool,
}

impl Default for VncOptions {
    fn default() -> Self {
        Self {
            view_only: false,
            actual_size: false,
            follow_resize: false,
            clipboard: crate::rdp_client::ClipboardMode::Both,
            auto_reconnect: false,
            shared: true,
            quality: VncQuality::Full,
            cmd_as_ctrl: false,
            local_cursor: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct VncTarget {
    pub host: String,
    pub port: u16,
    /// macOS account for Apple Remote Desktop auth; empty = VNC password.
    #[serde(default)]
    pub user: String,
    /// Profile id whose password is in the Keychain.
    #[serde(default)]
    pub keychain_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub options: VncOptions,
    /// Where the connection leaves from (see `gateway.rs`); `None` = from the Mac.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<crate::gateway::Gateway>,
}

impl VncTarget {
    pub fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| format!("vnc {}", self.host))
    }
}

struct NoResize;
impl Resizer for NoResize {
    fn resize(&self, _: GridSize, _: u16, _: u16) {}
}

pub fn connect_session(target: VncTarget) -> Session {
    let (screen_tx, screen_rx) = flume::unbounded::<Vec<u8>>();
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let mut session = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(ChanWriter(keys_tx)),
        Box::new(NoResize),
    );
    session.launch = Some(Launch::Vnc(target.clone()));
    let (remote, input) = Remote::new(session.waker());
    {
        use std::sync::atomic::Ordering::Relaxed;
        let o = &target.options;
        // Only while not watching only: the view checks `view_only` live.
        remote.offer_clipboard.store(o.clipboard.to_remote(), Relaxed);
        remote.cmd_as_ctrl.store(o.cmd_as_ctrl, Relaxed);
        remote.actual_size.store(o.actual_size, Relaxed);
        remote.view_only.store(o.view_only, Relaxed);
    }
    session.remote = Some(remote.clone());
    session.link = remote.link.clone();
    let down = session.down.clone();
    let tty = Tty::new(screen_tx, keys_rx);
    session.secret_prompt = tty.secret_prompt.clone();

    runtime().spawn(async move {
        use crate::session::{DownInfo, DownWait, set_down, set_down_wait};
        loop {
            crate::session::set_link(&remote.link, crate::session::LINK_CONNECTING);
            set_down(&down, None);
            // A panic in the connection must not leave the tab stuck.
            let (t, y, rm, i) = (target.clone(), tty.clone(), remote.clone(), input.clone());
            let r = match runtime().spawn(async move { run(&t, &y, &rm, &i).await }).await {
                Ok(r) => r,
                Err(e) => Err(anyhow!("{}", tr!("internal VNC connection error: {e}", e = e))),
            };
            remote.set_active(false);
            let was_up = remote.link.load(std::sync::atomic::Ordering::Relaxed) == crate::session::LINK_UP;
            let why = match r {
                Ok(()) => {
                    crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
                    break;
                }
                Err(e) => format!("{e:#}"),
            };
            crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
            let auto = was_up && target.options.auto_reconnect;
            let wait = if auto { DownWait::AutoRetry } else { DownWait::Choice };
            set_down(&down, Some(DownInfo::new(&why, was_up, wait)));
            tty.error(&format!("\n{why}"));
            if auto {
                tty.info(crate::i18n::tr(crate::session::AUTO_RECONNECT_HINT));
                if crate::session::auto_reconnect_countdown(&tty.keys).await {
                    continue;
                }
                set_down_wait(&down, DownWait::Choice);
            }
            tty.info(crate::i18n::tr(crate::session::RECONNECT_HINT));
            if !crate::session::wait_reconnect_choice_async(&tty.keys).await {
                break;
            }
        }
    });
    session
}

/// Maximum clipboard text accepted for macOS `pbcopy`.
const MAX_CLIP: usize = 4 * 1024 * 1024;
/// Maximum RFB `CopyText` payload supported by `vnc-rs`.
const MAX_COPY_TEXT: usize = 1024 * 1024;

/// Copy text to the macOS clipboard off the async executor (capped at 4 MiB),
/// coalescing rapid updates onto a single background worker thread.
pub fn set_clipboard(text: &str) {
    if text.len() > MAX_CLIP {
        return;
    }
    static TX: OnceLock<flume::Sender<String>> = OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = flume::unbounded::<String>();
        std::thread::spawn(move || {
            use std::io::Write;
            while let Ok(mut latest) = rx.recv() {
                while let Ok(newer) = rx.try_recv() {
                    latest = newer;
                }
                if let Ok(mut p) = std::process::Command::new("/usr/bin/pbcopy")
                    .env("LC_CTYPE", "UTF-8")
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                {
                    if let Some(mut i) = p.stdin.take() {
                        let _ = i.write_all(latest.as_bytes());
                    }
                    let _ = p.wait();
                }
            }
        });
        tx
    });
    let _ = tx.send(text.to_owned());
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

async fn run(target: &VncTarget, tty: &Tty, remote: &Arc<Remote>, input: &flume::Receiver<Input>) -> Result<()> {
    tty.info(&tr!("Connecting to {}:{} (VNC)…", target.host, target.port));
    if let Some(gw) = &target.gateway {
        tty.info(&tr!(
            "Warning: VNC doesn't encrypt traffic. From the gateway “{}” to the server it travels in the clear.",
            gw.name
        ));
    } else if !is_loopback_host(&target.host) {
        tty.info(tr!(
            "Warning: VNC doesn't encrypt screen or keyboard traffic. Use an SSH tunnel on untrusted networks."
        ));
    }
    let tcp = match &target.gateway {
        Some(gw) => {
            tty.info(&tr!("Going through the gateway “{}”…", gw.name));
            let s = crate::gateway::connect(gw, &target.host, target.port, &target.user, tty)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            crate::gateway::SyncStream::new(s)
        }
        None => crate::gateway::SyncStream::new(Box::new(
            tokio::time::timeout(
                Duration::from_secs(15),
                tokio::net::TcpStream::connect((target.host.as_str(), target.port)),
            )
            .await
            .map_err(|_| anyhow!("{}", tr!("timed out")))??,
        )),
    };

    let saved = crate::keychain::get_async(target.keychain_id.clone()).await;
    let typed: Arc<Mutex<Option<String>>> = Arc::default();
    // Set once the server has actually been handed the password.
    let password_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let user_wait = Arc::new(crate::ssh::UserWait::default());
    let mut connector = VncConnector::new(tcp);
    if target.user.is_empty() {
        // Asked only if the server wants a VNC password.
        let (t, saved, typed) = (tty.clone(), saved.clone(), typed.clone());
        let (sent, waiting) = (password_sent.clone(), user_wait.clone());
        connector = connector.set_auth_method(async move {
            sent.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(p) = saved {
                return Ok(p);
            }
            let _waiting = crate::ssh::UserWaitGuard::new(&waiting);
            let p = t
                .read_line(tr!("VNC password: "), false)
                .await
                .map_err(|_| vnc::VncError::NoPassword)?;
            *typed.lock().unwrap_or_else(|e| e.into_inner()) = Some(p.clone());
            Ok(p)
        });
    } else {
        let pass = match saved.clone() {
            Some(p) => p,
            None => {
                let p = tty
                    .read_line(&tr!("Password for {} on {}: ", target.user, target.host), false)
                    .await?;
                *typed.lock().unwrap_or_else(|e| e.into_inner()) = Some(p.clone());
                p
            }
        };
        connector = connector.set_ard_credentials(target.user.clone(), pass);
    }
    let o = &target.options;
    let reduced = o.quality == VncQuality::Reduced;
    // Tight and the pointer shape only come in 32 bits.
    if !reduced {
        connector = connector.add_encoding(VncEncoding::Tight);
    }
    connector = connector
        .add_encoding(VncEncoding::Zrle)
        .add_encoding(VncEncoding::CopyRect)
        .add_encoding(VncEncoding::Raw)
        .add_encoding(VncEncoding::DesktopSizePseudo);
    if o.follow_resize {
        connector = connector.add_encoding(VncEncoding::ExtendedDesktopSizePseudo);
    }
    if o.local_cursor && !reduced {
        connector = connector.add_encoding(VncEncoding::CursorPseudo);
    }
    let starting = connector
        .allow_shared(o.shared)
        .set_pixel_format(if reduced { rgb565() } else { PixelFormat::bgra() })
        .build()?
        .try_start();
    // The handshake has no timeout of its own, and must stop if the tab closes.
    let started = tokio::select! {
        r = crate::ssh::timeout_excluding_prompts(Duration::from_secs(20), &user_wait, starting) => {
            r.ok_or_else(|| anyhow!("{}", tr!("timed out in the VNC handshake")))?
        }
        _ = crate::remote::until_closed(input) => return Ok(()),
    };
    let vnc = started
        .map_err(|e| {
            // By error type, not message text: a rejection right after the
            // password went out, or an explicit auth failure.
            let is_auth_err = match &e {
                vnc::VncError::WrongPassword | vnc::VncError::ArdAuthFailed(_) => true,
                vnc::VncError::General(_) => password_sent.load(std::sync::atomic::Ordering::SeqCst),
                _ => false,
            };
            if is_auth_err
                && saved.is_some()
                && let Some(id) = &target.keychain_id
            {
                crate::keychain::forget(id);
            }
            anyhow!("VNC: {e}")
        })?
        .finish()?;
    if let (Some(id), Some(p)) = (
        &target.keychain_id,
        typed.lock().unwrap_or_else(|e| e.into_inner()).take(),
    ) {
        crate::keychain::set(id, &p);
    }
    tty.info(tr!("Connected."));
    run_vnc_loop(vnc, o, reduced, remote, input).await
}

/// Run an RFB (VNC) session over an already-established async stream (used by
/// Proxmox VE `noVNC` WebSocket connections).
pub(crate) async fn run_rfb_stream<S>(
    stream: S,
    password: Option<String>,
    o: &VncOptions,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    let reduced = o.quality == VncQuality::Reduced;
    let mut connector = VncConnector::new(stream);
    if let Some(pass) = password {
        connector = connector.set_auth_method(async move { Ok(pass) });
    }
    if !reduced {
        connector = connector.add_encoding(VncEncoding::Tight);
    }
    connector = connector
        .add_encoding(VncEncoding::Zrle)
        .add_encoding(VncEncoding::CopyRect)
        .add_encoding(VncEncoding::Raw)
        .add_encoding(VncEncoding::DesktopSizePseudo);
    if o.follow_resize {
        connector = connector.add_encoding(VncEncoding::ExtendedDesktopSizePseudo);
    }
    if o.local_cursor && !reduced {
        connector = connector.add_encoding(VncEncoding::CursorPseudo);
    }
    let starting = connector
        .allow_shared(o.shared)
        .set_pixel_format(if reduced { rgb565() } else { PixelFormat::bgra() })
        .build()?
        .try_start();
    let started = tokio::select! {
        r = tokio::time::timeout(Duration::from_secs(20), starting) => {
            r.map_err(|_| anyhow!("{}", tr!("timed out in the VNC handshake")))?
        }
        _ = crate::remote::until_closed(input) => return Ok(()),
    };
    let vnc = started.map_err(|e| anyhow!("VNC: {e}"))?.finish()?;
    tty.info(tr!("Connected."));
    run_vnc_loop(vnc, o, reduced, remote, input).await
}

fn char_to_keysym(c: char) -> u32 {
    match c {
        '\n' | '\r' => 0xff0d,
        '\t' => 0xff09,
        _ => char_keysym(c),
    }
}

fn resize_target(pane: (f32, f32, f32), view_only: bool) -> Option<(u16, u16)> {
    let (w, h, _) = pane;
    if view_only || !w.is_finite() || !h.is_finite() || w < 320. || h < 200. {
        return None;
    }
    Some((w.round().min(7680.) as u16, h.round().min(4320.) as u16))
}

async fn run_vnc_loop(
    vnc: vnc::VncClient,
    o: &VncOptions,
    reduced: bool,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
) -> Result<()> {
    use tokio::time::Instant;
    let mut refresh = Instant::now();
    let mut last_request = refresh;
    let mut resize_tick = tokio::time::interval(Duration::from_millis(250));
    resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut candidate = None;
    let mut requested = None;
    let mut resize_enabled = o.follow_resize && !o.actual_size;
    let mut resizing = None;
    let mut buttons = 0u8;
    // The server may push clipboard text at any time. It only replaces the
    // local clipboard while the user is working on this desktop (never while
    // only watching it).
    let mut last_input: Option<std::time::Instant> = None;
    let to_local = o.clipboard.to_local();
    let clipboard_ok = |last: Option<std::time::Instant>| {
        to_local
            && !remote.view_only.load(Ordering::Relaxed)
            && last.is_some_and(|t| t.elapsed() < Duration::from_secs(60))
    };
    let pf = if reduced { Pixels::Rgb565 } else { Pixels::Bgra };
    // Paced clipboard-typing queue so QEMU's PS/2 buffer doesn't drop characters.
    let mut type_queue: VecDeque<char> = VecDeque::new();
    let mut type_next: Option<tokio::time::Instant> = None;
    // The text the remote clipboard has, as far as we know.
    let mut remote_clip: Option<String> = None;

    let res = loop {
        tokio::select! {
            ev = vnc.recv_event() => {
                let ev = match ev {
                    Ok(ev) => ev,
                    Err(e) => break Err(anyhow!("VNC: {e}")),
                };
                let pixels = |ev: &VncEvent| {
                    matches!(ev, VncEvent::RawImage(..) | VncEvent::Copy(..) | VncEvent::JpegImage(..))
                };
                // A pointer alone also answers the pending request: the server
                // sends no pixels until the next one.
                let answers = |ev: &VncEvent| pixels(ev) || matches!(ev, VncEvent::SetCursor(..));
                let mut dirty = pixels(&ev);
                let mut answered = answers(&ev);
                if let VncEvent::Text(t) = &ev {
                    remote_clip = Some(t.clone());
                }
                let mut need_full_refresh = match handle_event(ev, remote, clipboard_ok(last_input), pf) {
                    Ok(resized) => resized,
                    Err(e) => break Err(e),
                };
                // Drain what is already there before repainting.
                while let Ok(Some(ev)) = vnc.poll_event().await {
                    dirty |= pixels(&ev);
                    answered |= answers(&ev);
                    if let VncEvent::Text(t) = &ev {
                        remote_clip = Some(t.clone());
                    }
                    match handle_event(ev, remote, clipboard_ok(last_input), pf) {
                        Ok(resized) => need_full_refresh |= resized,
                        Err(e) => {
                            remote.typing_paste.store(false, Ordering::Relaxed);
                            return Err(e);
                        }
                    }
                }
                if need_full_refresh
                    && let Err(e) = vnc.input(X11Event::FullRefresh).await
                {
                    break Err(anyhow!("VNC: {e}"));
                }
                if dirty || need_full_refresh {
                    remote.changed();
                }
                if answered || need_full_refresh {
                    refresh = (last_request + Duration::from_millis(33)).max(Instant::now());
                }
            }
            // Keep consuming framebuffer events during negotiation, including
            // the acknowledgement. Stop trying after a refusal or timeout.
            _ = resize_tick.tick(), if resize_enabled && resizing.is_none() => {
                let target = resize_target(remote.pane(), remote.view_only.load(Ordering::Relaxed));
                if target != candidate {
                    candidate = target;
                    continue;
                }
                if let Some((w, h)) = target
                    && target != requested
                    && let Some(layout) = vnc.desktop_layout()
                    && layout.screens.len() == 1
                    && (layout.width, layout.height) != (w, h)
                {
                    requested = target;
                    resizing = Some(Box::pin(vnc.resize_desktop(w, h)));
                }
            }
            result = async { resizing.as_mut().unwrap().await }, if resizing.is_some() => {
                resizing = None;
                resize_enabled = result.is_ok();
            }
            _ = async {
                if let Some(deadline) = type_next {
                    tokio::time::sleep_until(deadline).await;
                }
            }, if type_next.is_some() => {
                if let Some(c) = type_queue.pop_front() {
                    let k = char_to_keysym(c);
                    for down in [true, false] {
                        if let Err(e) = vnc.input(X11Event::KeyEvent((k, down).into())).await {
                            remote.typing_paste.store(false, Ordering::Relaxed);
                            return Err(anyhow!("VNC: {e}"));
                        }
                    }
                    if type_queue.is_empty() {
                        type_next = None;
                        remote.typing_paste.store(false, Ordering::Relaxed);
                        remote.wake_view();
                    } else {
                        let gap = if c == '\n' {
                            Duration::from_millis(25)
                        } else {
                            Duration::from_millis(10)
                        };
                        type_next = Some(tokio::time::Instant::now() + gap);
                    }
                } else {
                    type_next = None;
                    remote.typing_paste.store(false, Ordering::Relaxed);
                    remote.wake_view();
                }
            }
            i = input.recv_async() => {
                let Ok(i) = i else { break Ok(()) };
                // Watching only (switchable while connected): nothing that
                // acts on the desktop goes out, only letting go and closing.
                if remote.view_only.load(Ordering::Relaxed) {
                    if !i.passes_view_only() {
                        continue;
                    }
                } else {
                    last_input = Some(std::time::Instant::now());
                }
                let events: Vec<X11Event> = match i {
                    Input::Mouse { x, y, buttons: b } => {
                        buttons = b;
                        vec![X11Event::PointerEvent((x, y, b).into())]
                    }
                    Input::Wheel { x, y, dy, dx } => {
                        let mut v = Vec::new();
                        let mut push = |bit: u8, n: i32| {
                            for _ in 0..n.unsigned_abs().min(20) {
                                v.push(X11Event::PointerEvent((x, y, buttons | bit).into()));
                                v.push(X11Event::PointerEvent((x, y, buttons).into()));
                            }
                        };
                        push(if dy > 0 { 8 } else { 16 }, dy);
                        push(if dx > 0 { 64 } else { 32 }, dx);
                        v
                    }
                    Input::Key { key, down } => {
                        if down && key == "escape" && !type_queue.is_empty() {
                            type_queue.clear();
                            type_next = None;
                            remote.typing_paste.store(false, Ordering::Relaxed);
                            remote.wake_view();
                            Vec::new()
                        } else {
                            keysym(&key).map(|k| vec![X11Event::KeyEvent((k, down).into())]).unwrap_or_default()
                        }
                    }
                    Input::Modifier { which, down } => vec![X11Event::KeyEvent((mod_keysym(which), down).into())],
                    Input::Text(t) => {
                        let norm = t.replace("\r\n", "\n").replace('\r', "\n");
                        if norm.chars().count() > 4 {
                            // Release held modifiers before paced typing.
                            type_queue.extend(norm.chars().take(10_000));
                            if !type_queue.is_empty() {
                                type_next = Some(tokio::time::Instant::now() + Duration::from_millis(15));
                                remote.typing_paste.store(true, Ordering::Relaxed);
                                remote.wake_view();
                            }
                            vec![
                                X11Event::KeyEvent((mod_keysym(Mod::Shift), false).into()),
                                X11Event::KeyEvent((mod_keysym(Mod::Control), false).into()),
                                X11Event::KeyEvent((mod_keysym(Mod::Alt), false).into()),
                            ]
                        } else {
                            norm.chars()
                                .flat_map(|c| {
                                    let k = char_to_keysym(c);
                                    [X11Event::KeyEvent((k, true).into()), X11Event::KeyEvent((k, false).into())]
                                })
                                .collect()
                        }
                    }
                    Input::TypeText(t) => {
                        let norm = t.replace("\r\n", "\n").replace('\r', "\n");
                        type_queue.clear();
                        type_queue.extend(norm.chars().take(10_000));
                        if !type_queue.is_empty() {
                            type_next = Some(tokio::time::Instant::now() + Duration::from_millis(15));
                            remote.typing_paste.store(true, Ordering::Relaxed);
                            remote.wake_view();
                            // Ensure no held Shift/Ctrl/Alt corrupts the typed text.
                            vec![
                                X11Event::KeyEvent((mod_keysym(Mod::Shift), false).into()),
                                X11Event::KeyEvent((mod_keysym(Mod::Control), false).into()),
                                X11Event::KeyEvent((mod_keysym(Mod::Alt), false).into()),
                            ]
                        } else {
                            Vec::new()
                        }
                    }
                    Input::CancelType => {
                        if !type_queue.is_empty() || remote.typing_paste.load(Ordering::Relaxed) {
                            type_queue.clear();
                            type_next = None;
                            remote.typing_paste.store(false, Ordering::Relaxed);
                            remote.wake_view();
                        }
                        Vec::new()
                    }
                    Input::CtrlAltDel => vec![
                        X11Event::KeyEvent((mod_keysym(Mod::Control), true).into()),
                        X11Event::KeyEvent((mod_keysym(Mod::Alt), true).into()),
                        X11Event::KeyEvent((0xffff, true).into()),
                        X11Event::KeyEvent((0xffff, false).into()),
                        X11Event::KeyEvent((mod_keysym(Mod::Alt), false).into()),
                        X11Event::KeyEvent((mod_keysym(Mod::Control), false).into()),
                    ],
                    Input::Clipboard(t) if o.clipboard.to_remote() => {
                        let text = latin1(&t);
                        if text.len() > MAX_COPY_TEXT || remote_clip.as_deref() == Some(text.as_str()) {
                            Vec::new()
                        } else {
                            remote_clip = Some(text.clone());
                            vec![X11Event::CopyText(text)]
                        }
                    }
                    Input::Clipboard(_) => Vec::new(),
                    Input::Close => {
                        let _ = vnc.close().await;
                        break Ok(());
                    }
                };
                for e in events {
                    if let Err(e) = vnc.input(e).await {
                        remote.typing_paste.store(false, Ordering::Relaxed);
                        return Err(anyhow!("VNC: {e}"));
                    }
                }
            }
            _ = tokio::time::sleep_until(refresh) => {
                // Leave an incremental request outstanding. An idle server
                // holds it until damage arrives. Retry at most once a second.
                last_request = Instant::now();
                refresh = last_request + Duration::from_secs(1);
                if let Err(e) = vnc.input(X11Event::Refresh).await {
                    break Err(anyhow!("VNC: {e}"));
                }
            }
        }
    };
    remote.typing_paste.store(false, Ordering::Relaxed);
    res
}

/// The pixel layout asked of the server.
#[derive(Clone, Copy, PartialEq)]
enum Pixels {
    Bgra,
    Rgb565,
}

/// 16-bit colour, little endian: 5 red, 6 green, 5 blue.
fn rgb565() -> PixelFormat {
    let mut pf = PixelFormat::bgra();
    pf.bits_per_pixel = 16;
    pf.depth = 16;
    pf.big_endian_flag = 0;
    pf.true_color_flag = 1;
    pf.red_max = 31;
    pf.green_max = 63;
    pf.blue_max = 31;
    pf.red_shift = 11;
    pf.green_shift = 5;
    pf.blue_shift = 0;
    pf
}

/// RGB565 (little endian) to BGRA.
fn rgb565_to_bgra(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() * 2);
    for px in data.as_chunks::<2>().0 {
        let v = u16::from_le_bytes([px[0], px[1]]);
        let (r, g, b) = ((v >> 11) & 0x1f, (v >> 5) & 0x3f, v & 0x1f);
        // Spread to 8 bits so white stays white.
        out.extend_from_slice(&[
            (b << 3 | b >> 2) as u8,
            (g << 2 | g >> 4) as u8,
            (r << 3 | r >> 2) as u8,
            255,
        ]);
    }
    out
}

/// The RFB clipboard is Latin-1: other characters become "?".
fn latin1(s: &str) -> String {
    s.chars().map(|c| if (c as u32) < 256 { c } else { '?' }).collect()
}

fn update_resolution(remote: &Remote, width: u16, height: u16) -> Result<bool> {
    let (w, h) = (u32::from(width), u32::from(height));
    if !crate::remote::screen_fits(w, h) || w == 0 || h == 0 {
        return Err(anyhow!("{}", tr!("Remote desktop exceeds the memory limit.")));
    }
    let first = !remote.is_active();
    let mut screen = remote.screen.lock().unwrap_or_else(|e| e.into_inner());
    if !first && (screen.width, screen.height) == (w, h) {
        return Ok(false);
    }
    screen.resize(w, h);
    drop(screen);
    if first {
        remote.set_active(true);
    }
    Ok(true)
}

fn handle_event(ev: VncEvent, remote: &Remote, allow_clipboard: bool, pf: Pixels) -> Result<bool> {
    let mut resized = false;
    match ev {
        VncEvent::DesktopUpdate(update) => {
            if let Some(layout) = update.layout {
                resized = update_resolution(remote, layout.width, layout.height)?;
            }
        }
        VncEvent::SetResolution(s) => {
            resized = update_resolution(remote, s.width, s.height)?;
        }
        VncEvent::RawImage(r, data) => {
            let data = if pf == Pixels::Rgb565 {
                rgb565_to_bgra(&data)
            } else {
                data
            };
            remote.screen.lock().unwrap_or_else(|e| e.into_inner()).blit(
                r.x as u32,
                r.y as u32,
                r.width as u32,
                r.height as u32,
                &data,
            );
        }
        VncEvent::SetCursor(r, data) => {
            let generation = remote.cursor_gen.fetch_add(1, Ordering::Relaxed) + 1;
            let (w, h) = (r.width as u32, r.height as u32);
            remote.set_pointer(
                (w > 0 && h > 0 && data.len() == w as usize * h as usize * 4).then_some(crate::remote::RemoteCursor {
                    width: w,
                    height: h,
                    hot_x: r.x as u32,
                    hot_y: r.y as u32,
                    bgra: data,
                    generation,
                }),
                false,
            );
        }
        VncEvent::Copy(dst, src) => {
            remote.screen.lock().unwrap_or_else(|e| e.into_inner()).copy_rect(
                src.x as u32,
                src.y as u32,
                dst.x as u32,
                dst.y as u32,
                dst.width as u32,
                dst.height as u32,
            );
        }
        VncEvent::JpegImage(r, data) => {
            if r.width == 0 || r.height == 0 {
                return Ok(false);
            }
            let (rw, rh) = (u32::from(r.width), u32::from(r.height));
            // Decoding is CPU work: tell the runtime so other connections keep moving.
            let decoded = tokio::task::block_in_place(|| {
                let mut reader = image::ImageReader::with_format(std::io::Cursor::new(&data), image::ImageFormat::Jpeg);
                let mut limits = image::Limits::default();
                limits.max_image_width = Some(rw);
                limits.max_image_height = Some(rh);
                limits.max_alloc = Some((u64::from(rw) * u64::from(rh) * 4 + 4 * 1024 * 1024).min(64 * 1024 * 1024));
                reader.limits(limits);
                let img = reader.decode().ok()?;
                let (iw, ih) = (img.width(), img.height());
                if iw != rw || ih != rh {
                    return None;
                }
                let mut rgba = img.to_rgba8().into_raw();
                for px in rgba.as_chunks_mut::<4>().0 {
                    px.swap(0, 2);
                }
                Some((iw, ih, rgba))
            });
            if let Some((iw, ih, rgba)) = decoded {
                remote
                    .screen
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .blit(r.x as u32, r.y as u32, iw, ih, &rgba);
            }
        }
        VncEvent::Text(t) => {
            if allow_clipboard {
                set_clipboard(&t);
            }
        }
        VncEvent::Error(e) => return Err(anyhow!("VNC: {e}")),
        _ => {}
    }
    Ok(resized)
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use rustvncserver::VncServer;
    use rustvncserver::server::ServerEvent;

    use super::{VncTarget, connect_session};
    use crate::remote::Input;
    use crate::session::Session;
    use crate::ssh::runtime;

    fn screen(s: &Session) -> String {
        s.screen_text()
    }

    /// Against rustvncserver (an independent RFB server): VNC password asked in
    /// the terminal, picture received, mouse and keys sent back.
    #[test]
    fn against_rustvncserver() {
        let (w, h) = (320u16, 200u16);
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (server, mut events) = VncServer::new(w, h, "prueba".into(), Some("clave1".into()));
        let mut rgba = vec![0u8; w as usize * h as usize * 4];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let o = (y * w as usize + x) * 4;
                rgba[o] = x as u8; // R
                rgba[o + 1] = y as u8; // G
                rgba[o + 2] = 200; // B
                rgba[o + 3] = 255;
            }
        }
        let server = std::sync::Arc::new(server);
        let srv = server.clone();
        runtime().block_on(async { srv.framebuffer().update_cropped(&rgba, 0, 0, w, h).await.unwrap() });
        let srv = server.clone();
        runtime().spawn(async move {
            let _ = srv.listen(port).await;
        });
        std::thread::sleep(Duration::from_millis(200));

        let s = connect_session(VncTarget {
            host: "127.0.0.1".into(),
            port,
            ..Default::default()
        });
        let start = Instant::now();
        while !screen(&s).contains("VNC password") {
            assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }
        s.write(b"clave1\r".to_vec());
        let r = s.remote.clone().unwrap();
        // Wait for the full picture.
        loop {
            {
                let sc = r.screen.lock().unwrap();
                if r.is_active() && sc.width == w as u32 {
                    let px = |x: usize, y: usize| {
                        let o = (y * w as usize + x) * 4;
                        [sc.bgra[o], sc.bgra[o + 1], sc.bgra[o + 2], sc.bgra[o + 3]]
                    };
                    // BGRA, opaque.
                    if px(10, 20) == [200, 20, 10, 255] && px(300, 150) == [200, 150, 44, 255] {
                        break;
                    }
                }
            }
            assert!(start.elapsed() < Duration::from_secs(10), "sin imagen:\n{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }

        r.input
            .send(Input::Mouse {
                x: 40,
                y: 30,
                buttons: 1,
            })
            .unwrap();
        r.input.send(Input::Text("ñ".into())).unwrap();
        let (mut mouse, mut key) = (false, false);
        let start = Instant::now();
        while !(mouse && key) {
            match events.try_recv() {
                Ok(ServerEvent::PointerMove {
                    x: 40,
                    y: 30,
                    button_mask: 1,
                    ..
                }) => mouse = true,
                Ok(ServerEvent::KeyPress {
                    key: 0xf1, down: true, ..
                }) => key = true,
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
            assert!(start.elapsed() < Duration::from_secs(5), "ratón={mouse} tecla={key}");
        }
    }

    /// Thousands of colours (16-bit pixels) and watching only: the picture
    /// arrives close to the original, and the mouse is not sent.
    #[test]
    fn reduced_colours_view_only() {
        let (w, h) = (64u16, 48u16);
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (server, mut events) = VncServer::new(w, h, "prueba".into(), None);
        let mut rgba = vec![0u8; w as usize * h as usize * 4];
        for px in rgba.as_chunks_mut::<4>().0 {
            px.copy_from_slice(&[240, 120, 16, 255]);
        }
        let server = std::sync::Arc::new(server);
        let srv = server.clone();
        runtime().block_on(async { srv.framebuffer().update_cropped(&rgba, 0, 0, w, h).await.unwrap() });
        let srv = server.clone();
        runtime().spawn(async move {
            let _ = srv.listen(port).await;
        });
        std::thread::sleep(Duration::from_millis(200));

        let s = connect_session(VncTarget {
            host: "127.0.0.1".into(),
            port,
            options: super::VncOptions {
                quality: super::VncQuality::Reduced,
                view_only: true,
                ..Default::default()
            },
            ..Default::default()
        });
        let r = s.remote.clone().unwrap();
        let start = Instant::now();
        loop {
            {
                let sc = r.screen.lock().unwrap();
                if r.is_active() && sc.width == w as u32 {
                    let o = (10 * w as usize + 10) * 4;
                    let (b, g, rr) = (sc.bgra[o], sc.bgra[o + 1], sc.bgra[o + 2]);
                    // 5/6/5 bits: within a few steps of the original.
                    if rr.abs_diff(240) <= 8 && g.abs_diff(120) <= 4 && b.abs_diff(16) <= 8 {
                        break;
                    }
                }
            }
            assert!(start.elapsed() < Duration::from_secs(10), "sin imagen:\n{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }
        r.input.send(Input::Mouse { x: 5, y: 5, buttons: 1 }).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        while let Ok(ev) = events.try_recv() {
            assert!(
                !matches!(ev, ServerEvent::PointerMove { .. }),
                "solo ver: no debe llegar el ratón"
            );
        }
        // ⇧⌘L while connected: the same session takes the mouse again.
        r.view_only.store(false, std::sync::atomic::Ordering::Relaxed);
        r.input.send(Input::Mouse { x: 7, y: 9, buttons: 1 }).unwrap();
        let start = Instant::now();
        loop {
            if let Ok(ServerEvent::PointerMove { .. }) = events.try_recv() {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "control remoto: debe llegar el ratón"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Through a SOCKS5 gateway: the name is resolved by the proxy and the
    /// picture arrives.
    #[test]
    fn through_gateway() {
        // A gradient, not a flat colour: for flat areas rustvncserver sends
        // Tight "fill" pixels in memory order (B, G, R) where the RFB spec
        // says R, G, B, so its colours come out swapped with any spec-following
        // client (direct or not). Real servers follow the spec.
        let (w, h) = (320u16, 200u16);
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let (server, _events) = VncServer::new(w, h, "prueba".into(), None);
        let mut rgba = vec![0u8; w as usize * h as usize * 4];
        for y in 0..h as usize {
            for x in 0..w as usize {
                let o = (y * w as usize + x) * 4;
                rgba[o..o + 4].copy_from_slice(&[x as u8, y as u8, 200, 255]);
            }
        }
        let server = std::sync::Arc::new(server);
        let srv = server.clone();
        runtime().block_on(async { srv.framebuffer().update_cropped(&rgba, 0, 0, w, h).await.unwrap() });
        let srv = server.clone();
        runtime().spawn(async move {
            let _ = srv.listen(port).await;
        });
        std::thread::sleep(Duration::from_millis(200));

        let (sport, seen) = crate::gateway::testing::socks5_server("escritorio-interno");
        let s = connect_session(VncTarget {
            host: "escritorio-interno".into(),
            port,
            gateway: Some(crate::gateway::testing::socks5_gateway(sport)),
            ..Default::default()
        });
        let r = s.remote.clone().unwrap();
        let start = Instant::now();
        loop {
            {
                let sc = r.screen.lock().unwrap();
                let o = (20 * w as usize + 10) * 4;
                // BGRA, opaque.
                if r.is_active() && sc.width == w as u32 && sc.bgra[o..o + 4] == [200, 20, 10, 255] {
                    break;
                }
            }
            assert!(start.elapsed() < Duration::from_secs(10), "sin imagen:\n{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }
        assert!(screen(&s).contains("gateway “Prueba”"), "{}", screen(&s));
        assert_eq!(seen.lock().unwrap().as_slice(), [format!("escritorio-interno:{port}")]);
    }

    /// Speak RFB directly so we can inspect SetDesktopSize, including the
    /// monitor id the server supplied. The independent test server above
    /// does not implement this extension.
    #[test]
    fn extended_desktop_size_over_loopback() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        fn layout(reason: u16, w: u16, h: u16) -> Vec<u8> {
            let mut msg = vec![0, 0, 0, 1]; // framebuffer update, one rectangle
            for field in [reason, 0, w, h] {
                msg.extend(field.to_be_bytes());
            }
            msg.extend((-308i32).to_be_bytes());
            msg.extend([1, 0, 0, 0]); // one monitor
            msg.extend(71u32.to_be_bytes());
            for field in [0, 0, w, h] {
                msg.extend(field.to_be_bytes());
            }
            msg.extend(0u32.to_be_bytes());
            msg
        }
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                options: super::VncOptions {
                    follow_resize: true,
                    ..Default::default()
                },
                ..Default::default()
            });
            let remote = session.remote.as_ref().unwrap();
            *remote.viewport.lock().unwrap() = (640., 400., 2.);
            tokio::time::timeout(Duration::from_secs(8), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                peer.write_all(b"RFB 003.008\n").await.unwrap();
                let mut version = [0; 12];
                peer.read_exact(&mut version).await.unwrap();
                assert_eq!(&version, b"RFB 003.008\n");
                peer.write_all(&[1, 1]).await.unwrap();
                assert_eq!(peer.read_u8().await.unwrap(), 1);
                peer.write_u32(0).await.unwrap();
                assert_eq!(peer.read_u8().await.unwrap(), 1);
                peer.write_u16(320).await.unwrap();
                peer.write_u16(200).await.unwrap();
                peer.write_all(&Vec::from(vnc::PixelFormat::bgra())).await.unwrap();
                peer.write_u32(0).await.unwrap();
                peer.read_exact(&mut [0; 20]).await.unwrap(); // SetPixelFormat
                assert_eq!(peer.read_u16().await.unwrap(), 0x0200); // SetEncodings
                let mut extended = false;
                for _ in 0..peer.read_u16().await.unwrap() {
                    extended |= peer.read_i32().await.unwrap() == -308;
                }
                assert!(extended);
                peer.write_all(&layout(0, 320, 200)).await.unwrap();
                loop {
                    match peer.read_u8().await.unwrap() {
                        3 => {
                            peer.read_exact(&mut [0; 9]).await.unwrap();
                        }
                        251 => break,
                        msg => panic!("unexpected RFB message {msg}"),
                    }
                }
                let mut request = [0; 23];
                peer.read_exact(&mut request).await.unwrap();
                assert_eq!(&request[1..6], &[2, 128, 1, 144, 1]); // 640 × 400
                assert_eq!(&request[7..11], &71u32.to_be_bytes());
                assert_eq!(remote.screen.lock().unwrap().width, 320);
                peer.write_all(&layout(1, 640, 400)).await.unwrap();
                while remote.screen.lock().unwrap().width != 640 {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                assert_eq!(remote.screen.lock().unwrap().height, 400);
            })
            .await
            .expect("VNC resize negotiation timed out");
        });
    }

    #[test]
    fn resize_is_opt_in_and_respects_view_only() {
        assert!(!super::VncOptions::default().follow_resize);
        assert_eq!(super::resize_target((1024., 768., 2.), true), None);
        assert_eq!(super::resize_target((0., 0., 1.), false), None);
        assert_eq!(super::resize_target((1024., 768., 2.), false), Some((1024, 768)));
    }

    #[test]
    fn colours_and_clipboard_text() {
        // White, pure red and pure blue in RGB565 (little endian) -> BGRA.
        let px = [0xff, 0xff, 0x00, 0xf8, 0x1f, 0x00];
        assert_eq!(
            super::rgb565_to_bgra(&px),
            vec![255, 255, 255, 255, 0, 0, 255, 255, 255, 0, 0, 255]
        );
        assert_eq!(super::latin1("año €5"), "año ?5");
        let o = super::VncOptions::default();
        assert!(o.shared && !o.view_only && !o.actual_size);
    }
}
