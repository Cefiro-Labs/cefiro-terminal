//! VNC sessions (RFB via `vnc-rs`): VNC password or Apple Remote Desktop
//! (macOS user + password), Tight/ZRLE/CopyRect/Raw and optional ExtendedDesktopSize.
//! TLS with the server's certificate pinned when it offers VeNCrypt
//! (`vencrypt`), or an SSH tunnel to its host, and the pane says which part
//! of the way is encrypted (`remote::Encryption`). VM consoles can negotiate
//! QEMU extended keys for paced paste and LED state for Caps Lock.

mod vencrypt;

use std::collections::VecDeque;
#[cfg(not(test))]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Result, anyhow};
use serde::{Deserialize, Serialize};
use vnc::{PixelFormat, VncConnector, VncEncoding, VncEvent, X11Event};

use crate::profiles::Launch;
use crate::remote::keyboard::{TextStroke, mac_layout};
use crate::remote::typing::{Typing, goes_after_text, next_input, until};
use crate::remote::{Final, Input, Mod, Remote, char_keysym, final_error, is_io_trouble, keysym, mod_keysym};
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

/// Whether a VNC session goes inside TLS (VeNCrypt with a certificate).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum VncEncryption {
    /// TLS when the server offers it with a certificate; otherwise in the clear.
    #[default]
    IfOffered,
    /// Only inside TLS: fails if the server can't encrypt.
    Required,
    /// Never ask for TLS (servers that misbehave with VeNCrypt).
    Off,
}

impl VncEncryption {
    pub const ALL: [VncEncryption; 3] = [VncEncryption::IfOffered, VncEncryption::Required, VncEncryption::Off];
    pub fn label(self) -> &'static str {
        match self {
            VncEncryption::IfOffered => tr!("When the server offers it"),
            VncEncryption::Required => tr!("Required"),
            VncEncryption::Off => tr!("Never"),
        }
    }
    pub fn is_default(&self) -> bool {
        *self == VncEncryption::default()
    }
}

/// Settings of a VNC profile, and of the displays of Proxmox and TrueNAS.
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
    /// Guest layout for SPICE and VNC paste with QEMU extended keys.
    /// 0 follows the Mac's current input source.
    #[serde(default, skip_serializing_if = "is_mac_layout")]
    pub keyboard_layout: u32,
    /// TLS with the server (VeNCrypt), pinning its certificate on first use.
    #[serde(default, skip_serializing_if = "VncEncryption::is_default")]
    pub encryption: VncEncryption,
    /// Go through SSH to the VNC server's own host, and from there to
    /// `localhost:port` (a server that only listens there, as `-localhost`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub ssh_tunnel: bool,
    /// SSH user for the tunnel; empty = `~/.ssh/config` or the Mac's user.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ssh_user: String,
}

impl VncOptions {
    pub(crate) fn vm_layout(&self) -> u32 {
        [self.keyboard_layout, mac_layout()]
            .into_iter()
            .find(|&id| id != 0)
            .unwrap_or(0x0409)
    }
}

fn is_mac_layout(layout: &u32) -> bool {
    *layout == 0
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
            keyboard_layout: 0,
            encryption: VncEncryption::IfOffered,
            ssh_tunnel: false,
            ssh_user: String::new(),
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
    /// Resolved SSH tunnel destination at launch, including indirect jumps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tunnel_route: Option<String>,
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
        remote.view_only.store(o.view_only, Ordering::Release);
    }
    session.remote = Some(remote.clone());
    session.link = remote.link.clone();
    let down = session.down.clone();
    let tty = Tty::new(screen_tx, keys_rx);
    session.secret_prompt = tty.secret_prompt.clone();

    runtime().spawn(async move {
        use crate::session::{DownInfo, DownWait, set_down, set_down_wait};
        let mut auto = crate::session::AutoRetry::new(target.options.auto_reconnect);
        // The password typed for the desktop that dropped, for as long as it
        // is tried again on its own. In memory only.
        let mut typed: Option<String> = None;
        loop {
            crate::session::set_link(&remote.link, crate::session::LINK_CONNECTING);
            set_down(&down, None);
            // A panic in the connection must not leave the tab stuck.
            let (t, y, rm, i) = (target.clone(), tty.clone(), remote.clone(), input.clone());
            let password = Arc::new(Mutex::new(typed.take()));
            let p = password.clone();
            tty.allow_retries();
            let r = match runtime()
                .spawn(async move {
                    // Closing the pane stops it wherever it is, also while it
                    // waits to send to a server that reads nothing.
                    tokio::select! {
                        r = run(&t, &y, &rm, &i, &p) => r,
                        _ = crate::remote::until_pane_gone(&y.keys) => Ok(()),
                    }
                })
                .await
            {
                Ok(r) => r,
                Err(e) => Err(anyhow!("{}", tr!("internal VNC connection error: {e}", e = e))),
            };
            remote.set_active(false);
            let up_for = remote.link.up_for();
            let was_up = up_for.is_some();
            // Trying again must not repeat a refusal, nor a question.
            let held = !was_up && tty.retries_held();
            let may_retry = !held && r.as_ref().is_err_and(|e| !e.is::<Final>());
            let why = match r {
                Ok(()) => {
                    crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
                    break;
                }
                Err(e) => format!("{e:#}"),
            };
            crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
            let info = DownInfo::new(&why, was_up || auto.is_retrying(), DownWait::Choice);
            tty.error(&format!("\n{why}"));
            if let Some(wait) = auto.after(up_for, may_retry) {
                set_down(&down, Some(info.retry_in(wait)));
                tty.info(&crate::session::auto_reconnect_hint(wait));
                if crate::session::auto_reconnect_wait(&tty.keys, wait, up_for.is_none()).await {
                    typed = password.lock().unwrap_or_else(|e| e.into_inner()).take();
                    continue;
                }
                set_down_wait(&down, DownWait::Choice);
                auto.stop();
            } else {
                set_down(&down, Some(info));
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
/// Maximum RFB clipboard text, either way (`vnc-rs` skips larger server text).
pub(crate) const MAX_COPY_TEXT: usize = 1024 * 1024;

/// What tests would have put on the Mac clipboard: they never touch the real one.
#[cfg(test)]
pub(crate) static TEST_CLIPBOARD: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// Copy text to the macOS clipboard off the async executor (capped at 4 MiB),
/// coalescing rapid updates onto a single background worker thread.
pub fn set_clipboard(text: &str) {
    if text.len() > MAX_CLIP {
        return;
    }
    #[cfg(test)]
    TEST_CLIPBOARD
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(text.to_owned());
    #[cfg(not(test))]
    pbcopy(text);
}

/// Tracks our own background `pbcopy` writes so [`copied_on_mac_since`] never
/// mistakes them for a user copy, and never blocks callers across `/usr/bin/pbcopy`
/// spawn, stdin I/O, or `wait()`.
struct OwnClipboard {
    in_flight: AtomicUsize,
    last_change: Mutex<Option<isize>>,
}

impl OwnClipboard {
    const fn new() -> Self {
        Self {
            in_flight: AtomicUsize::new(0),
            last_change: Mutex::new(None),
        }
    }

    fn begin_write(&self) {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
    }

    fn finish_write(&self, count: usize, change: Option<isize>) {
        if let Some(change) = change {
            *self.last_change.lock().unwrap_or_else(|e| e.into_inner()) = Some(change);
        }
        self.in_flight.fetch_sub(count, Ordering::Release);
    }

    fn copied_since(&self, mark: isize, read_now: impl FnOnce() -> isize) -> bool {
        if self.in_flight.load(Ordering::Acquire) > 0 {
            return false;
        }
        let now = read_now();
        if now == mark {
            return false;
        }
        if self.in_flight.load(Ordering::Acquire) > 0 {
            return false;
        }
        let own = *self.last_change.lock().unwrap_or_else(|e| e.into_inner());
        own != Some(now)
    }
}

#[cfg(not(test))]
static OWN_CLIPBOARD: OwnClipboard = OwnClipboard::new();

/// Where the Mac's clipboard is now, for [`copied_on_mac_since`].
pub(crate) fn clipboard_mark() -> isize {
    #[cfg(test)]
    return TEST_MARK.with(std::cell::Cell::get);
    #[cfg(not(test))]
    crate::remote::pasteboard_change_count()
}

/// Whether something was copied on the Mac after `mark`, other than what
/// this app itself put there from a remote.
pub(crate) fn copied_on_mac_since(mark: isize) -> bool {
    #[cfg(test)]
    return clipboard_mark() != mark;
    #[cfg(not(test))]
    OWN_CLIPBOARD.copied_since(mark, clipboard_mark)
}

#[cfg(test)]
thread_local! {
    /// Tests that copy something "on the Mac" bump it, in their own thread.
    pub(crate) static TEST_MARK: std::cell::Cell<isize> = const { std::cell::Cell::new(0) };
}

#[cfg(not(test))]
fn pbcopy(text: &str) {
    static TX: OnceLock<flume::Sender<String>> = OnceLock::new();
    let tx = TX.get_or_init(|| {
        let (tx, rx) = flume::unbounded::<String>();
        std::thread::spawn(move || {
            use std::io::Write;
            while let Ok(mut latest) = rx.recv() {
                let mut count = 1usize;
                while let Ok(newer) = rx.try_recv() {
                    latest = newer;
                    count += 1;
                }
                let changed = if let Ok(mut p) = std::process::Command::new("/usr/bin/pbcopy")
                    .env("LC_CTYPE", "UTF-8")
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                {
                    if let Some(mut i) = p.stdin.take() {
                        let _ = i.write_all(latest.as_bytes());
                    }
                    let _ = p.wait();
                    Some(clipboard_mark())
                } else {
                    None
                };
                OWN_CLIPBOARD.finish_write(count, changed);
            }
        });
        tx
    });
    OWN_CLIPBOARD.begin_write();
    if tx.send(text.to_owned()).is_err() {
        OWN_CLIPBOARD.finish_write(1, None);
    }
}

fn is_loopback_host(host: &str) -> bool {
    matches!(
        host.trim().to_ascii_lowercase().as_str(),
        "localhost" | "127.0.0.1" | "::1"
    )
}

/// `user@host` for the SSH tunnel to the VNC server's host.
pub(crate) fn ssh_tunnel_login(target: &VncTarget) -> String {
    let host = target.host.trim();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match target.options.ssh_user.trim() {
        "" => host,
        user => format!("{user}@{host}"),
    }
}

/// The byte stream to the server: through the SSH tunnel, the gateway or
/// straight from the Mac.
async fn open_stream(target: &VncTarget, tty: &Tty) -> Result<Box<dyn crate::proxy::Stream>> {
    if target.options.ssh_tunnel {
        let login = ssh_tunnel_login(target);
        tty.info(&tr!("SSH tunnel to {}, then to its port {}…", login, target.port));
        return crate::ssh::open_tunnel(
            &login,
            target.tunnel_route.as_deref(),
            "127.0.0.1",
            target.port,
            crate::ssh::HostKeyPolicy::Ask,
            target.gateway.as_ref(),
            tty,
        )
        .await
        .map_err(|e| anyhow!("{}", tr!("SSH tunnel: {e}", e = format!("{e:#}"))));
    }
    if let Some(gw) = &target.gateway {
        tty.info(&tr!("Going through the gateway “{}”…", gw.name));
        return crate::gateway::connect(gw, &target.host, target.port, &target.user, tty)
            .await
            .map_err(|e| anyhow!("{e}"));
    }
    let tcp = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::net::TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| anyhow!("{}", tr!("timed out")))??;
    crate::remote::tune_socket(&tcp);
    Ok(Box::new(tcp))
}

/// How much of the way to the server is encrypted: TLS, the SSH tunnel to
/// its host, or the gateway (SSH or VPN) up to where it leaves for the server.
fn route_encryption(target: &VncTarget, tls: Option<&str>) -> crate::remote::Encryption {
    use crate::remote::Encryption;
    if let Some(how) = tls {
        return Encryption::EndToEnd(how.to_string());
    }
    if target.options.ssh_tunnel {
        return Encryption::EndToEnd(tr!("SSH tunnel").to_string());
    }
    match &target.gateway {
        Some(gw)
            if !matches!(
                gw.kind,
                crate::gateway::GatewayKind::Proxy { .. } | crate::gateway::GatewayKind::Missing
            ) =>
        {
            Encryption::ToGateway(gw.name.clone())
        }
        _ => Encryption::None,
    }
}

/// The macOS account's password: saved, typed earlier in this attempt, or asked.
async fn user_password(
    target: &VncTarget,
    saved: &Option<String>,
    typed: &Mutex<Option<String>>,
    tty: &Tty,
    wait: &Arc<crate::ssh::UserWait>,
) -> Result<String> {
    if let Some(p) = saved {
        return Ok(p.clone());
    }
    if let Some(p) = typed.lock().unwrap_or_else(|e| e.into_inner()).clone() {
        return Ok(p);
    }
    let _asking = crate::ssh::UserWaitGuard::new(wait);
    let p = tty
        .read_line(&tr!("Password for {} on {}: ", target.user, target.host), false)
        .await?;
    *typed.lock().unwrap_or_else(|e| e.into_inner()) = Some(p.clone());
    Ok(p)
}

/// `typed`: the password, if it was typed for this same desktop before (or
/// once it is, for a reconnection).
async fn run(
    target: &VncTarget,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
    typed: &Arc<Mutex<Option<String>>>,
) -> Result<()> {
    tty.info(&tr!("Connecting to {}:{} (VNC)…", target.host, target.port));
    let o = &target.options;
    let saved = crate::route::saved(target.keychain_id.clone(), crate::profiles::Launch::Vnc(target.clone())).await;
    // Set once the server has actually been handed the password.
    let password_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let user_wait = Arc::new(crate::ssh::UserWait::default());
    let forget_saved = || {
        if let (Some(id), Some(value)) = (&target.keychain_id, saved.as_deref()) {
            crate::route::refused(id, crate::profiles::Launch::Vnc(target.clone()), value);
        }
    };

    // The handshake has no timeout of its own, and must stop if the tab closes.
    let mut in_clear = false;
    let negotiated = loop {
        let stream = tokio::select! {
            r = open_stream(target, tty) => r?,
            _ = crate::remote::until_closed(input) => return Ok(()),
        };
        let peer = vencrypt::Peer {
            mode: o.encryption,
            host: &target.host,
            port: target.port,
            gateway: target.gateway.as_ref(),
            user: &target.user,
            in_clear,
        };
        let password = async {
            let p = user_password(target, &saved, typed, tty, &user_wait).await?;
            password_sent.store(true, Ordering::SeqCst);
            Ok(p)
        };
        let step = vencrypt::negotiate(stream, &peer, password, tty, &user_wait);
        let r = tokio::select! {
            r = crate::ssh::timeout_excluding_prompts(Duration::from_secs(20), &user_wait, step) => {
                r.ok_or_else(|| anyhow!("{}", tr!("timed out in the VNC handshake")))?
            }
            _ = crate::remote::until_closed(input) => return Ok(()),
        };
        match r {
            Ok(vencrypt::Outcome::Ready(n)) => break n,
            Ok(vencrypt::Outcome::Again) => in_clear = true,
            Err(e) => {
                if e.downcast_ref::<vencrypt::Rejected>().is_some() {
                    forget_saved();
                }
                let text = format!("VNC: {e:#}");
                return Err(if is_io_trouble(e.as_ref()) && !password_sent.load(Ordering::SeqCst) {
                    anyhow!(text)
                } else {
                    Final(text).into()
                });
            }
        }
    };
    let route = route_encryption(target, negotiated.tls.as_deref());
    match &route {
        crate::remote::Encryption::EndToEnd(how) => tty.info(&tr!("Encrypted: {}.", how)),
        _ if target.gateway.is_some() => tty.info(&tr!(
            "Warning: VNC doesn't encrypt traffic. From the gateway “{}” to the server it travels in the clear.",
            target.gateway.as_ref().map(|g| g.name.as_str()).unwrap_or_default()
        )),
        _ if !is_loopback_host(&target.host) => tty.info(tr!(
            "Warning: VNC doesn't encrypt screen or keyboard traffic. Use an SSH tunnel on untrusted networks."
        )),
        _ => {}
    }
    let tcp = crate::gateway::SyncStream::new(negotiated.stream);

    let mut connector = VncConnector::new(tcp);
    if negotiated.authenticated {
        // Signed in inside TLS already (X509None, X509Plain).
    } else if target.user.is_empty() {
        // Asked only if the server wants a VNC password.
        let (t, saved, typed) = (tty.clone(), saved.clone(), typed.clone());
        let (sent, waiting) = (password_sent.clone(), user_wait.clone());
        connector = connector.set_auth_method(async move {
            sent.store(true, std::sync::atomic::Ordering::SeqCst);
            let known = saved.or_else(|| typed.lock().unwrap_or_else(|e| e.into_inner()).clone());
            if let Some(p) = known {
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
        let pass = tokio::select! {
            r = user_password(target, &saved, typed, tty, &user_wait) => r?,
            _ = crate::remote::until_closed(input) => return Ok(()),
        };
        password_sent.store(true, Ordering::SeqCst);
        connector = connector.set_ard_credentials(target.user.clone(), pass);
    }
    let reduced = o.quality == VncQuality::Reduced;
    connector = add_encodings(connector, o, reduced);
    let starting = connector
        .allow_shared(o.shared)
        .set_pixel_format(if reduced { rgb565() } else { PixelFormat::bgra() })
        .build()?
        .try_start();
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
            if is_auth_err {
                forget_saved();
            }
            start_error(e, password_sent.load(Ordering::SeqCst))
        })?
        .finish()?;
    install_clipboard_policy(&vnc, o, remote).await;
    if let (Some(id), Some(p)) = (
        &target.keychain_id,
        typed.lock().unwrap_or_else(|e| e.into_inner()).as_deref(),
    ) {
        crate::route::remember(id, crate::profiles::Launch::Vnc(target.clone()), p, None);
    }
    *remote.encryption.lock().unwrap_or_else(|e| e.into_inner()) = route;
    tty.info(tr!("Connected."));
    // Desktop servers (including TigerVNC) can also offer extended keys.
    // Keep their layout-independent keysyms unless a VM layout was chosen.
    let vm = vnc.server_name() == "QEMU" || vnc.server_name().starts_with("QEMU (");
    run_vnc_loop(vnc, o, reduced, vm, remote, input).await
}

/// Why a session didn't start. Only a connection that broke is worth trying
/// again without the user, and not after a password went out: some servers
/// just hang up on a wrong one.
fn start_error(e: vnc::VncError, password_sent: bool) -> anyhow::Error {
    match &e {
        vnc::VncError::DesktopTooLarge(w, h) => crate::remote::too_large((*w).into(), (*h).into()),
        vnc::VncError::IoError(io) if is_io_trouble(io) && !password_sent => anyhow!("VNC: {e}"),
        e => final_error(anyhow!("VNC: {e}")),
    }
}

/// Run an RFB (VNC) session over an already-established async stream (used by
/// Proxmox VE `noVNC` and TrueNAS VM displays).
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
    rfb(stream, password, false, o, tty, remote, input).await
}

/// A VM reached over SSH. Ask for its own password only when RFB requests one.
pub(crate) async fn run_tunneled_rfb<S>(
    stream: S,
    o: &VncOptions,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
{
    rfb(stream, None, true, o, tty, remote, input).await
}

async fn rfb<S>(
    stream: S,
    password: Option<String>,
    prompt: bool,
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
    let waiting = Arc::new(crate::ssh::UserWait::default());
    let password_sent = Arc::new(std::sync::atomic::AtomicBool::new(false));
    if password.is_some() || prompt {
        let t = tty.clone();
        let wait = waiting.clone();
        let sent = password_sent.clone();
        connector = connector.set_auth_method(async move {
            let pass = if let Some(pass) = password {
                pass
            } else {
                let _waiting = crate::ssh::UserWaitGuard::new(&wait);
                t.read_line(tr!("VNC password: "), false)
                    .await
                    .map_err(|_| vnc::VncError::NoPassword)?
            };
            sent.store(true, Ordering::Release);
            Ok(pass)
        });
    }
    connector = add_encodings(connector, o, reduced);
    let starting = connector
        .allow_shared(o.shared)
        .set_pixel_format(if reduced { rgb565() } else { PixelFormat::bgra() })
        .build()?
        .try_start();
    let started = tokio::select! {
        r = crate::ssh::timeout_excluding_prompts(Duration::from_secs(20), &waiting, starting) => {
            r.ok_or_else(|| anyhow!("{}", tr!("timed out in the VNC handshake")))?
        }
        _ = crate::remote::until_closed(input) => return Ok(()),
    };
    let vnc = started
        .map_err(|e| start_error(e, password_sent.load(Ordering::Acquire)))?
        .finish()?;
    install_clipboard_policy(&vnc, o, remote).await;
    tty.info(tr!("Connected."));
    run_vnc_loop(vnc, o, reduced, true, remote, input).await
}

/// Gate `vnc-rs` Extended Clipboard protocol replies against the session's
/// live clipboard mode, view-only state and activity window.
async fn install_clipboard_policy(vnc: &vnc::VncClient, o: &VncOptions, remote: &Arc<Remote>) {
    let to_remote = o.clipboard.to_remote();
    let to_local = o.clipboard.to_local();
    let r_out = Arc::clone(remote);
    let r_in = Arc::clone(remote);
    vnc.set_clipboard_policy(
        Arc::new(move || to_remote && !r_out.view_only.load(Ordering::Acquire) && r_out.clipboard_open()),
        Arc::new(move || to_local && !r_in.view_only.load(Ordering::Acquire) && r_in.clipboard_open()),
    )
    .await;
}

/// The encodings asked of the server, best first.
fn add_encodings<S, F>(mut connector: VncConnector<S, F>, o: &VncOptions, reduced: bool) -> VncConnector<S, F>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + Sync + 'static,
    F: std::future::Future<Output = Result<String, vnc::VncError>> + Send + Sync + 'static,
{
    // Tight and the pointer shape only come in 32 bits.
    if !reduced {
        connector = connector.add_encoding(VncEncoding::Tight);
    }
    connector = connector
        .add_encoding(VncEncoding::Zrle)
        .add_encoding(VncEncoding::CopyRect)
        .add_encoding(VncEncoding::Raw)
        .add_encoding(VncEncoding::DesktopSizePseudo)
        .add_encoding(VncEncoding::QemuExtendedKeyEvent)
        .add_encoding(VncEncoding::QemuLedState);
    if o.follow_resize {
        connector = connector.add_encoding(VncEncoding::ExtendedDesktopSizePseudo);
    }
    if o.local_cursor && !reduced {
        connector = connector.add_encoding(VncEncoding::CursorPseudo);
    }
    // UTF-8 clipboard text where the server has it; classic cut text is Latin-1.
    if o.clipboard != crate::rdp_client::ClipboardMode::Off {
        connector = connector.add_encoding(VncEncoding::ExtendedClipboardPseudo);
    }
    connector
}

fn char_to_keysym(c: char) -> u32 {
    match c {
        '\n' | '\r' => 0xff0d,
        '\t' => 0xff09,
        _ => char_keysym(c),
    }
}

/// One complete character per timer tick. Release Shift and right Alt
/// before accepting a cancellation, including after a dead key.
fn paste_events(c: char, strokes: &[TextStroke], caps: bool) -> Vec<X11Event> {
    if strokes.is_empty() {
        let k = char_to_keysym(c);
        return vec![
            X11Event::KeyEvent((k, true).into()),
            X11Event::KeyEvent((k, false).into()),
        ];
    }
    let mut events = Vec::new();
    let mut key = |keysym, code, down| events.push(X11Event::ExtendedKeyEvent { keysym, code, down });
    for s in strokes {
        let shift = s.shift_for_caps(caps);
        // RFB folds the E0 prefix of right Alt (E0 38) into bit 7.
        if shift {
            key(0xffe1, 0x2a, true);
        }
        if s.altgr {
            key(0xffea, 0xb8, true);
        }
        let sym = char_to_keysym(s.symbol);
        key(sym, s.code as u8, true);
        key(sym, s.code as u8, false);
        if s.altgr {
            key(0xffea, 0xb8, false);
        }
        if shift {
            key(0xffe1, 0x2a, false);
        }
    }
    events
}

/// Classic RFB can toggle a lock, but cannot set it. Only do that after
/// the first LED report, once per local change or acquisition of focus.
/// Later reports update the state without starting a feedback loop.
fn sync_caps_lock(caps: &mut Option<bool>, remote: &Remote) -> Vec<X11Event> {
    if let (Some(current), Some(wanted)) = (caps, remote.wanted_caps_lock())
        && *current != wanted
    {
        *current = wanted;
        return [true, false]
            .map(|down| X11Event::KeyEvent((0xffe5, down).into()))
            .into();
    }
    Vec::new()
}

/// The size to ask for a desktop that follows a pane of this one.
pub(crate) fn resize_target(pane: (f32, f32, f32), view_only: bool) -> Option<(u16, u16)> {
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
    vm: bool,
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
    let to_local = o.clipboard.to_local();
    let clipboard_ok = || to_local && remote.clipboard_open();
    let pf = if reduced { Pixels::Rgb565 } else { Pixels::Bgra };
    // Paced clipboard-typing queue so QEMU's PS/2 buffer doesn't drop characters.
    let mut typing = Typing::default();
    let mut waiting = VecDeque::new();
    let mut remote_clip = RemoteClip::default();
    let mut caps = None;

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
                let unknown = caps.is_none();
                let mut dirty = pixels(&ev);
                let mut answered = answers(&ev);
                let echo = remote_clip.note(&ev, remote);
                let mut need_full_refresh = match handle_event(ev, remote, !echo && clipboard_ok(), pf, &mut caps) {
                    Ok(resized) => resized,
                    Err(e) => break Err(e),
                };
                // Drain what is already there before repainting.
                while let Ok(Some(ev)) = vnc.poll_event().await {
                    dirty |= pixels(&ev);
                    answered |= answers(&ev);
                    let echo = remote_clip.note(&ev, remote);
                    match handle_event(ev, remote, !echo && clipboard_ok(), pf, &mut caps) {
                        Ok(resized) => need_full_refresh |= resized,
                        Err(e) => {
                            remote.typing_paste.store(false, Ordering::Release);
                            return Err(e);
                        }
                    }
                }
                if unknown && caps.is_some() {
                    for event in sync_caps_lock(&mut caps, remote) {
                        vnc.input(event).await.map_err(|e| anyhow!("VNC: {e}"))?;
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
                let target = resize_target(remote.pane(), remote.view_only.load(Ordering::Acquire));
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
            _ = until(typing.next), if typing.next.is_some() => {
                if remote.view_only.load(Ordering::Acquire) {
                    waiting.clear();
                    typing.stop(remote);
                    continue;
                }
                let (c, strokes) = typing.current();
                for event in paste_events(c, strokes, caps == Some(true)) {
                    if let Err(e) = vnc.input(event).await {
                        typing.stop(remote);
                        return Err(anyhow!("VNC: {e}"));
                    }
                }
                typing.advance(remote);
            }
            i = next_input(&mut waiting, typing.next.is_some(), input) => {
                let Some(i) = i else { break Ok(()) };
                // Watching only (switchable while connected): nothing that
                // acts on the desktop goes out, only letting go and closing.
                if remote.view_only.load(Ordering::Acquire) && !i.passes_view_only() {
                    continue;
                }
                if typing.next.is_some() && goes_after_text(&i, &waiting) {
                    waiting.push_back(i);
                    continue;
                }
                remote.note_input(&i);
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
                    Input::Key { key, down, .. } => {
                        if down && key == "escape" && typing.next.is_some() {
                            waiting.clear();
                            typing.stop(remote);
                            Vec::new()
                        } else {
                            keysym(&key).map(|k| vec![X11Event::KeyEvent((k, down).into())]).unwrap_or_default()
                        }
                    }
                    Input::SyncCapsLock => sync_caps_lock(&mut caps, remote),
                    Input::Modifier { which, down } => vec![X11Event::KeyEvent((mod_keysym(which), down).into())],
                    Input::Text(t) if t.chars().count() <= 4 => {
                        t.replace("\r\n", "\n").chars().flat_map(|c| paste_events(c, &[], false)).collect()
                    }
                    Input::Text(t) | Input::TypeText(t) => {
                        let physical = (vm || o.keyboard_layout != 0) && vnc.extended_keys();
                        if typing.start(&t, physical.then(|| (o.vm_layout(), false)), remote) {
                            // Ensure no held Shift/Ctrl/Alt corrupts the typed text.
                            [Mod::Shift, Mod::Control, Mod::Alt, Mod::Win].into_iter()
                                .map(|m| X11Event::KeyEvent((mod_keysym(m), false).into()))
                                .collect()
                        } else {
                            Vec::new()
                        }
                    }
                    Input::CancelType => {
                        waiting.clear();
                        typing.stop(remote);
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
                        let text = clipboard_for_remote(&t, vnc.unicode_clipboard().await);
                        if text.len() > MAX_COPY_TEXT || remote_clip.known.as_deref() == Some(text.as_str()) {
                            Vec::new()
                        } else {
                            remote_clip.sent(text.clone());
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
                        remote.typing_paste.store(false, Ordering::Release);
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
    remote.typing_paste.store(false, Ordering::Release);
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

/// Mac clipboard text as the server gets it: LF line endings, and, unless the
/// Extended Clipboard was negotiated (UTF-8), only Latin-1, the character set
/// of classic RFB cut text. Outside it, typographic quotes, dashes and spaces
/// become their ASCII forms, `…` three dots, `€` "EUR" and `™` "(TM)";
/// zero-width characters are dropped and anything else becomes `?`.
fn clipboard_for_remote(s: &str, unicode: bool) -> String {
    let s = s.replace("\r\n", "\n").replace('\r', "\n");
    if unicode {
        return s;
    }
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            c if (c as u32) < 0x100 => out.push(c),
            '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}' | '\u{2032}' | '\u{2039}' | '\u{203A}' => out.push('\''),
            '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{201F}' | '\u{2033}' => out.push('"'),
            '\u{2010}'..='\u{2015}' | '\u{2212}' => out.push('-'),
            '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}' => out.push(' '),
            '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{FEFF}' => {}
            '\u{2026}' => out.push_str("..."),
            '\u{2022}' | '\u{2023}' | '\u{2043}' => out.push('*'),
            '\u{20AC}' => out.push_str("EUR"),
            '\u{2122}' => out.push_str("(TM)"),
            _ => out.push('?'),
        }
    }
    out
}

/// Server clipboard text for the Mac: LF line endings, no trailing NUL
/// (some servers terminate the text with one).
fn clipboard_from_remote(s: &str) -> String {
    s.trim_end_matches('\0').replace("\r\n", "\n")
}

fn update_resolution(remote: &Remote, width: u16, height: u16) -> Result<bool> {
    let (w, h) = (u32::from(width), u32::from(height));
    if !crate::remote::screen_fits(w, h) || w == 0 || h == 0 {
        return Err(crate::remote::too_large(w, h));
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

/// The clipboard of the remote desktop, as far as is known.
#[derive(Default)]
struct RemoteClip {
    /// The text it has.
    known: Option<String>,
    /// The last text it got from the Mac, unless another came from there since.
    ours: Option<Sent>,
}

struct Sent {
    text: String,
    at: std::time::Instant,
    /// `clipboard_mark` then.
    mac: isize,
}

/// A server that sends back what it was given does it within this time.
const ECHO: Duration = Duration::from_secs(3);

impl RemoteClip {
    /// The Mac's clipboard goes to the remote as `text`.
    fn sent(&mut self, text: String) {
        self.known = Some(text.clone());
        self.ours = Some(Sent {
            text,
            at: std::time::Instant::now(),
            mac: clipboard_mark(),
        });
    }

    /// Keeps track of an event, and of who copied last. `true` if it is only
    /// the text the Mac sent coming back, often with fewer characters than
    /// the Mac's copy: that one must stay. The same text copied there later
    /// counts as new once something else was copied on the Mac.
    fn note(&mut self, ev: &VncEvent, remote: &Remote) -> bool {
        match ev {
            VncEvent::Text(t) => {
                let text = clipboard_from_remote(t);
                self.ours.take_if(|sent| !came_back(&sent.text, &text));
                let echo = self
                    .ours
                    .as_ref()
                    .is_some_and(|sent| sent.at.elapsed() < ECHO || clipboard_mark() == sent.mac);
                // Some servers send back the text they were just given.
                if !echo && self.known.as_deref() != Some(text.as_str()) {
                    remote.note_remote_copy();
                }
                self.known = Some(text);
                echo
            }
            // Something else was copied there, whether its text comes or not.
            VncEvent::ClipboardAnnounced => {
                remote.note_remote_copy();
                self.known = None;
                false
            }
            _ => false,
        }
    }
}

/// Whether `got` is `sent` as a server may return it: whole, or in Latin-1.
fn came_back(sent: &str, got: &str) -> bool {
    let latin1 = |s: &str| -> String { s.chars().map(|c| if (c as u32) < 0x100 { c } else { '?' }).collect() };
    got == sent || got == clipboard_for_remote(sent, false) || got == latin1(sent)
}

fn handle_event(
    ev: VncEvent,
    remote: &Remote,
    allow_clipboard: bool,
    pf: Pixels,
    caps: &mut Option<bool>,
) -> Result<bool> {
    let mut resized = false;
    match ev {
        VncEvent::CapsLock(on) => *caps = Some(on),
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
                limits.max_alloc = Some((u64::from(rw) * u64::from(rh) * 4 + 4 * 1024 * 1024).min(128 * 1024 * 1024));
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
            let t = clipboard_from_remote(&t);
            if allow_clipboard && !t.is_empty() {
                set_clipboard(&t);
            }
        }
        VncEvent::DesktopTooLarge(s) => return Err(crate::remote::too_large(s.width.into(), s.height.into())),
        VncEvent::Stalled => {
            return Err(anyhow!(
                "VNC: {}",
                tr!("the server has stopped reading what is sent to it")
            ));
        }
        VncEvent::Error(e) => return Err(anyhow!("VNC: {e}")),
        _ => {}
    }
    Ok(resized)
}

#[cfg(test)]
pub(crate) mod tests {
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
            tunnel_route: None,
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
        // Win+F10, from the on-screen keys.
        for input in crate::remote::keyboard::Held::default().chord(&[crate::remote::Mod::Win], "f10", None) {
            r.input.send(input).unwrap();
        }
        let mut chord = Vec::new();
        let (mut mouse, mut key) = (false, false);
        let start = Instant::now();
        while !(mouse && key && chord.len() == 4) {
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
                Ok(ServerEvent::KeyPress {
                    key: k @ (0xffeb | 0xffc7),
                    down,
                    ..
                }) => chord.push((k, down)),
                Ok(_) => {}
                Err(_) => std::thread::sleep(Duration::from_millis(20)),
            }
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "ratón={mouse} tecla={key} {chord:?}"
            );
        }
        assert_eq!(
            chord,
            [(0xffeb, true), (0xffc7, true), (0xffc7, false), (0xffeb, false)]
        );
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
            tunnel_route: None,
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
            tunnel_route: None,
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
                tunnel_route: None,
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

    /// The security part of a hand-written RFB 3.8 server: no authentication,
    /// or a VNC password that is taken or refused.
    async fn rfb_security(peer: &mut tokio::net::TcpStream, password: Option<bool>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        peer.write_all(b"RFB 003.008\n").await.unwrap();
        let mut version = [0; 12];
        peer.read_exact(&mut version).await.unwrap();
        let kind = if password.is_some() { 2 } else { 1 };
        peer.write_all(&[1, kind]).await.unwrap();
        assert_eq!(peer.read_u8().await.unwrap(), kind);
        if password.is_some() {
            peer.write_all(&[7; 16]).await.unwrap();
            peer.read_exact(&mut [0; 16]).await.unwrap();
        }
        if password == Some(false) {
            peer.write_all(&[0, 0, 0, 1, 0, 0, 0, 2, b'n', b'o']).await.unwrap();
        } else {
            peer.write_u32(0).await.unwrap();
        }
    }

    /// The desktop it has, once signed in.
    async fn rfb_init(peer: &mut tokio::net::TcpStream, w: u16, h: u16) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        peer.read_u8().await.unwrap(); // shared flag
        peer.write_u16(w).await.unwrap();
        peer.write_u16(h).await.unwrap();
        peer.write_all(&Vec::from(vnc::PixelFormat::bgra())).await.unwrap();
        peer.write_u32(0).await.unwrap();
    }

    fn reconnecting(listener: &tokio::net::TcpListener) -> VncTarget {
        VncTarget {
            tunnel_route: None,
            host: "127.0.0.1".into(),
            port: listener.local_addr().unwrap().port(),
            options: super::VncOptions {
                auto_reconnect: true,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    async fn wait_for_down(s: &Session, wait: crate::session::DownWait) {
        let start = Instant::now();
        while s.down_info().is_none_or(|d| d.wait != wait) {
            assert!(start.elapsed() < Duration::from_secs(5), "{}", screen(s));
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Both without a password. Returns the encodings the client asked for.
    pub(crate) async fn rfb_handshake(peer: &mut tokio::net::TcpStream, w: u16, h: u16) -> Vec<i32> {
        rfb_security(peer, None).await;
        rfb_init(peer, w, h).await;
        loop {
            if let ClientMsg::Encodings(e) = next_msg(peer).await {
                return e;
            }
        }
    }

    /// The app sends nothing to a desktop that isn't shown yet: input that
    /// comes earlier is dropped, or doesn't count as the user working there,
    /// and then the server's clipboard stays off the Mac.
    async fn wait_until_shown(remote: &crate::remote::Remote) {
        let start = Instant::now();
        while !remote.is_active() {
            assert!(start.elapsed() < Duration::from_secs(5), "the desktop never came up");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    #[derive(Debug)]
    enum ClientMsg {
        Encodings(Vec<i32>),
        Key(u32, bool),
        ExtendedKey(u32, u32, bool),
        Pointer,
        CutText(Vec<u8>),
        Extended(u32, Vec<u8>),
        Other,
    }

    /// The next client message, decoded as far as these tests need.
    async fn next_msg(peer: &mut tokio::net::TcpStream) -> ClientMsg {
        use tokio::io::AsyncReadExt;
        let skip = |n: usize| vec![0u8; n];
        match peer.read_u8().await.unwrap() {
            0 => {
                peer.read_exact(&mut skip(19)).await.unwrap();
                ClientMsg::Other
            }
            2 => {
                peer.read_u8().await.unwrap();
                let n = peer.read_u16().await.unwrap();
                let mut e = Vec::new();
                for _ in 0..n {
                    e.push(peer.read_i32().await.unwrap());
                }
                ClientMsg::Encodings(e)
            }
            3 => {
                peer.read_exact(&mut skip(9)).await.unwrap();
                ClientMsg::Other
            }
            4 => {
                let down = peer.read_u8().await.unwrap() != 0;
                peer.read_u16().await.unwrap();
                ClientMsg::Key(peer.read_u32().await.unwrap(), down)
            }
            255 => {
                assert_eq!(peer.read_u8().await.unwrap(), 0);
                let down = peer.read_u16().await.unwrap();
                assert!(down <= 1);
                ClientMsg::ExtendedKey(
                    peer.read_u32().await.unwrap(),
                    peer.read_u32().await.unwrap(),
                    down == 1,
                )
            }
            5 => {
                peer.read_exact(&mut skip(5)).await.unwrap();
                ClientMsg::Pointer
            }
            6 => {
                peer.read_exact(&mut skip(3)).await.unwrap();
                let len = peer.read_i32().await.unwrap();
                let mut data = vec![0; len.unsigned_abs() as usize];
                peer.read_exact(&mut data).await.unwrap();
                if len < 0 {
                    let flags = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
                    ClientMsg::Extended(flags, data[4..].to_vec())
                } else {
                    ClientMsg::CutText(data)
                }
            }
            msg => panic!("unexpected client message {msg}"),
        }
    }

    async fn next_extended(peer: &mut tokio::net::TcpStream) -> (u32, Vec<u8>) {
        loop {
            if let ClientMsg::Extended(f, d) = next_msg(peer).await {
                return (f, d);
            }
        }
    }

    fn server_cut_text(text: &[u8]) -> Vec<u8> {
        let mut m = vec![3, 0, 0, 0];
        m.extend((text.len() as u32).to_be_bytes());
        m.extend_from_slice(text);
        m
    }

    fn server_extended(flags: u32, data: &[u8]) -> Vec<u8> {
        let mut m = vec![3, 0, 0, 0];
        m.extend((-((data.len() + 4) as i32)).to_be_bytes());
        m.extend(flags.to_be_bytes());
        m.extend_from_slice(data);
        m
    }

    async fn wait_for_clipboard(text: &str) {
        let start = Instant::now();
        while !super::TEST_CLIPBOARD.lock().unwrap().iter().any(|t| t == text) {
            assert!(
                start.elapsed() < Duration::from_secs(5),
                "{text:?} never reached the Mac clipboard"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// D02: classic cut text is Latin-1 on the wire both ways (not UTF-8),
    /// with the documented fallback for what Latin-1 lacks; oversized server
    /// text is skipped without ending the session; view-only keeps the
    /// remote clipboard off the Mac.
    #[test]
    fn classic_clipboard_is_latin1_both_ways() {
        use tokio::io::AsyncWriteExt;
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                ..Default::default()
            });
            let remote = session.remote.clone().unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                let encodings = rfb_handshake(&mut peer, 320, 200).await;
                wait_until_shown(&remote).await;
                assert!(encodings.contains(&(0xC0A1_E5CE_u32 as i32)), "{encodings:?}");
                remote.input.send(Input::Clipboard("año café “€”".into())).unwrap();
                let sent = loop {
                    if let ClientMsg::CutText(b) = next_msg(&mut peer).await {
                        break b;
                    }
                };
                assert_eq!(sent, b"a\xf1o caf\xe9 \"EUR\"");
                // Too big to keep: read past, and the next text still arrives.
                peer.write_all(&server_cut_text(&vec![b'x'; super::MAX_COPY_TEXT + 1]))
                    .await
                    .unwrap();
                peer.write_all(&server_cut_text(b"caf\xe9 a\xf1o")).await.unwrap();
                wait_for_clipboard("café año").await;
                // A server that sends UTF-8 there instead is recognised.
                peer.write_all(&server_cut_text("señal".as_bytes())).await.unwrap();
                wait_for_clipboard("señal").await;
                // Watching only: nothing reaches the Mac.
                remote.view_only.store(true, std::sync::atomic::Ordering::Relaxed);
                peer.write_all(&server_cut_text(b"s\xf3lo ver")).await.unwrap();
                peer.write_all(&server_cut_text(b"")).await.unwrap();
                tokio::time::sleep(Duration::from_millis(300)).await;
                assert!(!super::TEST_CLIPBOARD.lock().unwrap().iter().any(|t| t == "sólo ver"));
                assert!(!session.screen_text().contains("VNC:"), "{}", session.screen_text());
            })
            .await
            .expect("VNC clipboard exchange timed out");
        });
    }

    /// D02: with the Extended Clipboard negotiated, text is UTF-8 both ways
    /// (CRLF and NUL on the wire, zlib-compressed), so nothing is replaced.
    #[test]
    fn extended_clipboard_is_utf8_both_ways() {
        use std::io::{Read, Write};
        use tokio::io::AsyncWriteExt;
        const CAPS: u32 = 1 << 24;
        const REQUEST: u32 = 1 << 25;
        const NOTIFY: u32 = 1 << 27;
        const PROVIDE: u32 = 1 << 28;
        const TEXT: u32 = 1;
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                ..Default::default()
            });
            let remote = session.remote.clone().unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                rfb_handshake(&mut peer, 320, 200).await;
                wait_until_shown(&remote).await;
                let ours = CAPS | REQUEST | NOTIFY | PROVIDE | TEXT;
                peer.write_all(&server_extended(ours, &(1u32 << 20).to_be_bytes()))
                    .await
                    .unwrap();
                let (flags, data) = next_extended(&mut peer).await;
                assert_eq!(flags & (CAPS | TEXT), CAPS | TEXT, "client caps {flags:#x}");
                assert_eq!(data, (1u32 << 20).to_be_bytes());

                // Mac → server: announced, then provided when asked for.
                remote.input.send(Input::Clipboard("año ✓\n“café”".into())).unwrap();
                assert_eq!(next_extended(&mut peer).await.0, NOTIFY | TEXT);
                peer.write_all(&server_extended(REQUEST | TEXT, &[])).await.unwrap();
                let (flags, z) = next_extended(&mut peer).await;
                assert_eq!(flags, PROVIDE | TEXT);
                let mut raw = Vec::new();
                flate2::read::ZlibDecoder::new(z.as_slice())
                    .read_to_end(&mut raw)
                    .unwrap();
                let text = "año ✓\r\n“café”\0".as_bytes();
                assert_eq!(&raw[..4], &(text.len() as u32).to_be_bytes());
                assert_eq!(&raw[4..], text);

                // Server → Mac: announced, asked for, provided.
                peer.write_all(&server_extended(NOTIFY | TEXT, &[])).await.unwrap();
                assert_eq!(next_extended(&mut peer).await.0, REQUEST | TEXT);
                let body = "naïve 😀\r\nline\0".as_bytes();
                let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                z.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
                z.write_all(body).unwrap();
                peer.write_all(&server_extended(PROVIDE | TEXT, &z.finish().unwrap()))
                    .await
                    .unwrap();
                wait_for_clipboard("naïve 😀\nline").await;
                // Classic messages still work alongside.
                peer.write_all(&server_cut_text(b"cl\xe1sico")).await.unwrap();
                wait_for_clipboard("clásico").await;
            })
            .await
            .expect("VNC extended clipboard exchange timed out");
        });
    }

    #[test]
    fn extended_clipboard_respects_live_view_only_policy() {
        use tokio::io::AsyncWriteExt;
        const CAPS: u32 = 1 << 24;
        const REQUEST: u32 = 1 << 25;
        const PEEK: u32 = 1 << 26;
        const NOTIFY: u32 = 1 << 27;
        const PROVIDE: u32 = 1 << 28;
        const TEXT: u32 = 1;
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                ..Default::default()
            });
            let remote = session.remote.clone().unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                rfb_handshake(&mut peer, 320, 200).await;
                wait_until_shown(&remote).await;
                let ours = CAPS | REQUEST | PEEK | NOTIFY | PROVIDE | TEXT;
                peer.write_all(&server_extended(ours, &(1u32 << 20).to_be_bytes()))
                    .await
                    .unwrap();
                let _ = next_extended(&mut peer).await;

                // Offer clipboard text while in control, then switch to view-only.
                remote.input.send(Input::Clipboard("private".into())).unwrap();
                assert_eq!(next_extended(&mut peer).await.0, NOTIFY | TEXT);
                remote.set_view_only(true);

                // Request gets an empty PROVIDE, Peek gets NOTIFY(0), and Notify
                // does not send REQUEST (the following Peek proves Notify produced nothing).
                peer.write_all(&server_extended(REQUEST | TEXT, &[])).await.unwrap();
                assert_eq!(next_extended(&mut peer).await.0, PROVIDE);
                peer.write_all(&server_extended(NOTIFY | TEXT, &[])).await.unwrap();
                peer.write_all(&server_extended(PEEK, &[])).await.unwrap();
                assert_eq!(next_extended(&mut peer).await.0, NOTIFY);
            })
            .await
            .expect("VNC extended clipboard policy check timed out");
        });
    }

    /// R3: a server that gives back the text it was sent, with what Latin-1
    /// lacks already lost, doesn't replace the Mac's copy with it.
    #[test]
    fn an_echoed_clipboard_leaves_the_macs_alone() {
        use tokio::io::AsyncWriteExt;
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                ..Default::default()
            });
            let remote = session.remote.clone().unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                rfb_handshake(&mut peer, 320, 200).await;
                wait_until_shown(&remote).await;
                remote.input.send(Input::Clipboard("“echoed” – ✓".into())).unwrap();
                let sent = loop {
                    if let ClientMsg::CutText(b) = next_msg(&mut peer).await {
                        break b;
                    }
                };
                assert_eq!(sent, b"\"echoed\" - ?");
                peer.write_all(&server_cut_text(&sent)).await.unwrap();
                peer.write_all(&server_cut_text(b"copied after the echo"))
                    .await
                    .unwrap();
                wait_for_clipboard("copied after the echo").await;
                assert!(
                    !super::TEST_CLIPBOARD
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|t| t.contains("echoed"))
                );
            })
            .await
            .expect("VNC clipboard echo timed out");
        });
    }

    /// A server that stops reading: what waits to be sent to it doesn't keep
    /// the connection of a pane that was closed.
    #[test]
    fn closing_the_pane_ends_a_session_whose_server_reads_nothing() {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                ..Default::default()
            });
            let remote = session.remote.clone().unwrap();
            tokio::time::timeout(Duration::from_secs(40), async move {
                let (mut peer, _) = listener.accept().await.unwrap();
                rfb_handshake(&mut peer, 320, 200).await;
                wait_until_shown(&remote).await;
                // More than the socket takes, then more than the client queues.
                for n in 0..64 {
                    let text = format!("{n:02}{}", "x".repeat(super::MAX_COPY_TEXT / 2));
                    remote.input.send(Input::Clipboard(text)).unwrap();
                }
                for n in 0..6000u16 {
                    let moved = Input::Mouse {
                        x: n % 300,
                        y: 0,
                        buttons: 0,
                    };
                    remote.input.send(moved).unwrap();
                }
                // With its queue full, it takes no more input.
                let start = Instant::now();
                let mut waiting = remote.input.len();
                loop {
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let now = remote.input.len();
                    if now == waiting && now > 0 {
                        break;
                    }
                    waiting = now;
                    assert!(start.elapsed() < Duration::from_secs(20), "never blocked");
                }
                let gone = std::sync::Arc::downgrade(&remote);
                drop(remote);
                drop(session);
                let start = Instant::now();
                while gone.strong_count() > 0 {
                    assert!(
                        start.elapsed() < Duration::from_secs(5),
                        "the connection outlived its pane"
                    );
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                drop(peer);
            })
            .await
            .expect("VNC stalled-server test timed out");
        });
    }

    #[test]
    fn the_same_text_copied_on_the_remote_later_is_new() {
        use vnc::VncEvent;
        let copy_on_mac = || super::TEST_MARK.with(|m| m.set(m.get() + 1));
        let text = |t: &str| VncEvent::Text(t.into());
        let (remote, _input) = crate::remote::Remote::new(flume::unbounded().0);
        remote.note_input_at(Instant::now());
        let mut clip = super::RemoteClip::default();
        let long_ago = |clip: &mut super::RemoteClip| {
            clip.ours.as_mut().unwrap().at -= super::ECHO * 2;
        };

        // As sent, in Latin-1 or announced first: an echo.
        for back in ["it’s ✓", "it's ?", "it?s ?"] {
            clip.sent("it’s ✓".into());
            assert!(!clip.note(&VncEvent::ClipboardAnnounced, &remote));
            assert!(clip.note(&text(back), &remote), "{back}");
        }
        // Late, but the Mac still has it: nothing to bring.
        long_ago(&mut clip);
        assert!(clip.note(&text("it's ?"), &remote));
        // Something else was copied on the Mac: now it is a copy like any.
        copy_on_mac();
        assert!(!clip.note(&text("it's ?"), &remote));
        // Right after sending it, though, it is the echo, and doesn't undo
        // what was copied on the Mac meanwhile.
        clip.sent("again".into());
        copy_on_mac();
        assert!(clip.note(&text("again"), &remote));
        // Another text from there, and then the first: both copied there.
        assert!(!clip.note(&text("other"), &remote));
        assert!(!clip.note(&text("again"), &remote));
        assert!(remote.remote_copied_last());
    }

    /// A desktop over the limit says so, with its size, and isn't tried again.
    #[test]
    fn a_desktop_too_large_to_show_says_so() {
        use tokio::io::AsyncWriteExt;
        runtime().block_on(async {
            for later in [false, true] {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let session = connect_session(reconnecting(&listener));
                let (mut peer, _) = listener.accept().await.unwrap();
                if later {
                    rfb_handshake(&mut peer, 320, 200).await;
                    let mut msg = vec![0, 0, 0, 1, 0, 0, 0, 0];
                    msg.extend(9000u16.to_be_bytes());
                    msg.extend(9000u16.to_be_bytes());
                    msg.extend((-223i32).to_be_bytes()); // DesktopSize
                    peer.write_all(&msg).await.unwrap();
                } else {
                    rfb_security(&mut peer, None).await;
                    rfb_init(&mut peer, 9000, 9000).await;
                }
                wait_for_down(&session, crate::session::DownWait::Choice).await;
                let reason = session.down_info().unwrap().reason;
                assert!(reason.contains("9000×9000 pixels"), "{reason}");
            }
        });
    }

    /// S3: “Reconnect by itself” goes on while the server is away, with the
    /// password typed at first, and stops when that password is refused.
    #[test]
    fn a_dropped_desktop_comes_back_after_several_failures() {
        use crate::session::DownWait;
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(reconnecting(&listener));
            tokio::time::timeout(Duration::from_secs(10), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                tokio::join!(rfb_security(&mut peer, Some(true)), async {
                    while !screen(&session).contains("VNC password") {
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    session.write(b"clave1\r".to_vec());
                });
                rfb_init(&mut peer, 320, 200).await;
                let remote = session.remote.clone().unwrap();
                while !remote.is_active() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                drop(peer);
                for _ in 0..3 {
                    drop(listener.accept().await.unwrap());
                }
                let (mut peer, _) = listener.accept().await.unwrap();
                rfb_security(&mut peer, Some(true)).await;
                rfb_init(&mut peer, 320, 200).await;
                while !remote.is_active() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                assert_eq!(session.down_info(), None);
                drop(peer);
                let (mut peer, _) = listener.accept().await.unwrap();
                rfb_security(&mut peer, Some(false)).await;
                wait_for_down(&session, DownWait::Choice).await;
                assert!(session.down_info().unwrap().was_up);
                assert_eq!(
                    screen(&session).matches("VNC password").count(),
                    1,
                    "{}",
                    screen(&session)
                );
                let quiet = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
                assert!(quiet.is_err(), "it must not connect again");
            })
            .await
            .unwrap_or_else(|_| panic!("{}", screen(&session)));
        });
    }

    /// On a Spanish VM, a US translation of `-:/|` gave `'ñ-ç`.
    /// Check the wire before and after the server opts in to raw keys.
    #[test]
    fn vnc_caps_lock_waits_for_the_guest_and_toggles_once() {
        use tokio::io::AsyncWriteExt;
        async fn key(peer: &mut tokio::net::TcpStream) -> (u32, bool) {
            loop {
                if let ClientMsg::Key(sym, down) = next_msg(peer).await {
                    return (sym, down);
                }
            }
        }
        let leds = |mask| {
            let mut update = vec![0, 0, 0, 1];
            update.extend([0; 8]);
            update.extend((-261i32).to_be_bytes());
            update.push(mask);
            update
        };
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                ..Default::default()
            });
            let remote = session.remote.as_ref().unwrap();
            tokio::time::timeout(Duration::from_secs(8), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                assert!(rfb_handshake(&mut peer, 320, 200).await.contains(&-261));
                wait_until_shown(remote).await;
                remote.set_focused(true);
                remote.sync_caps_lock(true);
                // No guess before a report. A server without LEDs stops here.
                remote.input.send(Input::Text("1".into())).unwrap();
                assert_eq!(key(&mut peer).await, (49, true));
                assert_eq!(key(&mut peer).await, (49, false));
                peer.write_all(&leds(3)).await.unwrap();
                assert_eq!(key(&mut peer).await, (0xffe5, true));
                assert_eq!(key(&mut peer).await, (0xffe5, false));
                peer.write_all(&leds(7)).await.unwrap();
                remote.set_focused(false);
                remote.set_focused(true);
                remote.sync_caps_lock(true);
                remote.input.send(Input::Text("2".into())).unwrap();
                assert_eq!(key(&mut peer).await, (50, true));
                assert_eq!(key(&mut peer).await, (50, false));
                remote.sync_caps_lock(false);
                assert_eq!(key(&mut peer).await, (0xffe5, true));
                assert_eq!(key(&mut peer).await, (0xffe5, false));
            })
            .await
            .unwrap();
        });
    }

    #[test]
    fn vnc_paste_on_a_spanish_vm() {
        use tokio::io::AsyncWriteExt;
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                options: super::VncOptions {
                    keyboard_layout: 0x040a,
                    clipboard: crate::rdp_client::ClipboardMode::Off,
                    ..Default::default()
                },
                ..Default::default()
            });
            let remote = session.remote.as_ref().unwrap();
            tokio::time::timeout(Duration::from_secs(8), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                assert!(rfb_handshake(&mut peer, 320, 200).await.contains(&-258));
                wait_until_shown(remote).await;
                remote.input.send(Input::TypeText("|".into())).unwrap();
                loop {
                    if let ClientMsg::Key(sym, true) = next_msg(&mut peer).await {
                        assert_eq!(sym, 124);
                        break;
                    }
                }
                // Follow the acknowledgement with a resize as a barrier.
                let mut update = vec![0, 0, 0, 2];
                for (width, height, encoding) in [(0u16, 0u16, -258i32), (321, 200, -223)] {
                    update.extend([0; 4]);
                    update.extend(width.to_be_bytes());
                    update.extend(height.to_be_bytes());
                    update.extend(encoding.to_be_bytes());
                }
                peer.write_all(&update).await.unwrap();
                while remote.screen.lock().unwrap().width != 321 {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                remote.input.send(Input::TypeText("-S:/|".into())).unwrap();
                let mut expected = Vec::new();
                let mut key = |sym: char, code, modifier: Option<(u32, u32)>| {
                    if let Some((m, k)) = modifier {
                        expected.push((m, k, true));
                    }
                    expected.extend([(sym as u32, code, true), (sym as u32, code, false)]);
                    if let Some((m, k)) = modifier {
                        expected.push((m, k, false));
                    }
                };
                let shift = Some((0xffe1, 0x2a));
                key('-', 0x35, None);
                key('S', 0x1f, shift);
                key(':', 0x34, shift);
                key('/', 0x08, shift);
                key('|', 0x02, Some((0xffea, 0xb8)));
                for want in expected {
                    loop {
                        match next_msg(&mut peer).await {
                            ClientMsg::ExtendedKey(sym, code, down) => {
                                assert_eq!((sym, code, down), want);
                                break;
                            }
                            ClientMsg::Key(_, true) => panic!("sent a standard key during extended paste"),
                            _ => {}
                        }
                    }
                }
            })
            .await
            .expect("VNC keyboard negotiation timed out");
        });
    }

    #[test]
    fn view_only_stops_in_progress_typed_paste() {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let session = connect_session(VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port: listener.local_addr().unwrap().port(),
                ..Default::default()
            });
            let remote = session.remote.clone().unwrap();
            tokio::time::timeout(Duration::from_secs(10), async {
                let (mut peer, _) = listener.accept().await.unwrap();
                rfb_handshake(&mut peer, 320, 200).await;
                wait_until_shown(&remote).await;
                remote
                    .input
                    .send(Input::TypeText("abcdefghijklmnopqrst".into()))
                    .unwrap();
                let start = Instant::now();
                while !remote.typing_paste.load(std::sync::atomic::Ordering::Acquire) {
                    assert!(start.elapsed() < Duration::from_secs(5), "typing_paste never started");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                remote.set_view_only(true);
                let start = Instant::now();
                while remote.typing_paste.load(std::sync::atomic::Ordering::Acquire) {
                    assert!(start.elapsed() < Duration::from_secs(5), "typing_paste never cleared");
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                // Count KeyEvent messages (type 4) for 150 ms; there must be far
                // fewer than the 40 down/up events for 20 chars (+ 3 modifier releases).
                let mut key_msgs = 0usize;
                let drain = tokio::time::sleep(Duration::from_millis(150));
                tokio::pin!(drain);
                loop {
                    tokio::select! {
                        _ = &mut drain => break,
                        tag = tokio::io::AsyncReadExt::read_u8(&mut peer) => {
                            let tag = tag.unwrap();
                            match tag {
                                0 => { tokio::io::AsyncReadExt::read_exact(&mut peer, &mut [0; 19]).await.unwrap(); }
                                3 => { tokio::io::AsyncReadExt::read_exact(&mut peer, &mut [0; 9]).await.unwrap(); }
                                4 => {
                                    tokio::io::AsyncReadExt::read_exact(&mut peer, &mut [0; 7]).await.unwrap();
                                    key_msgs += 1;
                                }
                                5 => { tokio::io::AsyncReadExt::read_exact(&mut peer, &mut [0; 5]).await.unwrap(); }
                                other => panic!("unexpected RFB msg {other}"),
                            }
                        }
                    }
                }
                assert!(
                    key_msgs < 20,
                    "typed paste kept sending keys after view_only: {key_msgs}"
                );
            })
            .await
            .expect("view_only paste stop timed out");
        });
    }

    #[test]
    fn own_clipboard_ignores_in_flight_and_own_writes_without_blocking() {
        let own = super::OwnClipboard::new();
        assert!(!own.copied_since(10, || 10));
        assert!(own.copied_since(10, || 11));

        // While a write is in flight, copied_since returns false without locking.
        own.begin_write();
        own.begin_write();
        assert!(!own.copied_since(10, || 11));

        // Coalesced finish records our changeCount and clears in_flight.
        own.finish_write(2, Some(11));
        assert!(!own.copied_since(10, || 11));
        // A later user copy (changeCount = 12) is detected.
        assert!(own.copied_since(10, || 12));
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
        assert_eq!(super::clipboard_for_remote("año €5 ✓", false), "año EUR5 ?");
        assert_eq!(
            super::clipboard_for_remote("“café” — it’s…\u{200B}\r\n", false),
            "\"café\" - it's...\n"
        );
        assert_eq!(super::clipboard_for_remote("año ✓\r\n", true), "año ✓\n");
        assert_eq!(super::clipboard_from_remote("a\r\nb\0"), "a\nb");
        let o = super::VncOptions::default();
        assert!(o.shared && !o.view_only && !o.actual_size);
    }

    fn target(host: &str, ssh_tunnel: bool, ssh_user: &str) -> super::VncTarget {
        super::VncTarget {
            tunnel_route: None,
            host: host.into(),
            port: 5900,
            user: String::new(),
            options: super::VncOptions {
                ssh_tunnel,
                ssh_user: ssh_user.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn ssh_tunnel_destination() {
        for (host, user, login) in [
            ("mac.example", "", "mac.example"),
            (" mac.example ", " ana ", "ana@mac.example"),
            ("fe80::1", "ana", "ana@[fe80::1]"),
            ("[fe80::1]", "", "[fe80::1]"),
        ] {
            assert_eq!(super::ssh_tunnel_login(&target(host, true, user)), login);
        }
    }

    #[test]
    fn encrypted_part_of_the_route() {
        use crate::remote::Encryption;
        let how = |t: &super::VncTarget, tls| super::route_encryption(t, tls);
        let direct = target("h", false, "");
        assert_eq!(how(&direct, None), Encryption::None);
        assert_eq!(how(&direct, Some("TLS 1.3")), Encryption::EndToEnd("TLS 1.3".into()));
        assert!(matches!(how(&target("h", true, ""), None), Encryption::EndToEnd(_)));
        // Behind a gateway, the last stretch is in the clear without TLS; a
        // proxy encrypts nothing.
        let through = |kind: &str| {
            let gateway = toml::from_str(&format!("id = \"g\"\nname = \"Office\"\ntype = \"{kind}\"\n")).unwrap();
            super::VncTarget {
                gateway: Some(gateway),
                ..target("h", false, "")
            }
        };
        assert_eq!(how(&through("ssh"), None), Encryption::ToGateway("Office".into()));
        assert_eq!(how(&through("wireguard"), None), Encryption::ToGateway("Office".into()));
        assert_eq!(how(&through("proxy"), None), Encryption::None);
        assert!(matches!(
            how(&through("proxy"), Some("TLS 1.3")),
            Encryption::EndToEnd(_)
        ));
    }

    /// Against a real TigerVNC (opt-in; see `docs/reviews/backlog/vnc-test-server`):
    /// `CEFIRO_TERMINAL_TIGERVNC="<port> <container>"` is a server with
    /// `-SecurityTypes X509Vnc` and the password `clave1`, running in Docker
    /// with `xclip`. TLS with the pinned certificate, the UTF-8 extended
    /// clipboard both ways and the desktop following the pane. With
    /// `CEFIRO_TERMINAL_TIGERVNC_ANON=<port>` (its default `TLSVnc,VncAuth`),
    /// anonymous TLS is refused when required and skipped when not.
    #[test]
    #[ignore]
    fn against_tigervnc() {
        use crate::remote::Encryption;
        let spec = std::env::var("CEFIRO_TERMINAL_TIGERVNC").expect("CEFIRO_TERMINAL_TIGERVNC=\"<port> <container>\"");
        let mut it = spec.split_whitespace();
        let port: u16 = it.next().unwrap().parse().unwrap();
        let container = it.next().unwrap().to_string();
        let sh = |cmd: &str| -> String {
            let out = std::process::Command::new("docker")
                .args(["exec", &container, "sh", "-c", &format!("export DISPLAY=:1; {cmd}")])
                .output()
                .unwrap();
            String::from_utf8_lossy(&out.stdout).into_owned()
        };
        let wait = |s: &Session, text: &str| {
            let start = Instant::now();
            while !screen(s).contains(text) {
                assert!(start.elapsed() < Duration::from_secs(15), "no «{text}»:\n{}", screen(s));
                std::thread::sleep(Duration::from_millis(50));
            }
        };
        let s = connect_session(VncTarget {
            tunnel_route: None,
            host: "127.0.0.1".into(),
            port,
            options: super::VncOptions {
                encryption: super::VncEncryption::Required,
                follow_resize: true,
                ..Default::default()
            },
            ..Default::default()
        });
        let r = s.remote.clone().unwrap();
        *r.viewport.lock().unwrap() = (800., 600., 1.);
        let start = Instant::now();
        loop {
            let text = screen(&s);
            if text.contains("(yes/no)?") {
                assert!(!text.contains("VNC password"), "{text}");
                s.write(b"yes\r".to_vec());
                break;
            }
            // Pinned by an earlier run of this test process: straight on.
            if text.contains("VNC password") {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(15), "{text}");
            std::thread::sleep(Duration::from_millis(50));
        }
        wait(&s, "VNC password");
        s.write(b"clave1\r".to_vec());
        let start = Instant::now();
        while !(r.is_active() && r.screen.lock().unwrap().width == 800) {
            assert!(start.elapsed() < Duration::from_secs(15), "{}", screen(&s));
            std::thread::sleep(Duration::from_millis(50));
        }
        let how = r.encryption.lock().unwrap().clone();
        assert!(
            matches!(&how, Encryption::EndToEnd(h) if h.ends_with("X509Vnc") && h.starts_with("TLS 1.")),
            "{how:?}"
        );

        // Remote → Mac (only after local input): UTF-8 arrives.
        for buttons in [1, 0] {
            r.input.send(Input::Mouse { x: 5, y: 5, buttons }).unwrap();
        }
        std::thread::sleep(Duration::from_millis(200));
        sh("printf 'año café ✓ 😀' | xclip -selection clipboard");
        runtime().block_on(wait_for_clipboard("año café ✓ 😀"));
        // Mac → remote.
        r.input.send(Input::Clipboard("naïve “quoted” ✓\nline".into())).unwrap();
        let start = Instant::now();
        loop {
            let got = sh("timeout 3 xclip -o -selection clipboard");
            if got == "naïve “quoted” ✓\nline" {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "remote clipboard: {got:?}");
            std::thread::sleep(Duration::from_millis(200));
        }

        // The desktop follows the pane (ExtendedDesktopSize).
        *r.viewport.lock().unwrap() = (1024., 700., 1.);
        let start = Instant::now();
        loop {
            let (w, h) = {
                let sc = r.screen.lock().unwrap();
                (sc.width, sc.height)
            };
            if (w, h) == (1024, 700) && sh("xdpyinfo | grep dimensions").contains("1024x700") {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "still {w}×{h}");
            std::thread::sleep(Duration::from_millis(100));
        }

        if let Ok(anon) = std::env::var("CEFIRO_TERMINAL_TIGERVNC_ANON") {
            let port: u16 = anon.trim().parse().unwrap();
            let target = |encryption| VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port,
                options: super::VncOptions {
                    encryption,
                    ..Default::default()
                },
                ..Default::default()
            };
            let s2 = connect_session(target(super::VncEncryption::Required));
            wait(&s2, "without a certificate (TLSVnc");
            assert!(!screen(&s2).contains("VNC password"), "{}", screen(&s2));
            let s3 = connect_session(target(super::VncEncryption::IfOffered));
            wait(&s3, "Connecting again without TLS");
            wait(&s3, "VNC password");
            s3.write(b"clave1\r".to_vec());
            let r3 = s3.remote.clone().unwrap();
            let start = Instant::now();
            while !r3.is_active() {
                assert!(start.elapsed() < Duration::from_secs(15), "{}", screen(&s3));
                std::thread::sleep(Duration::from_millis(50));
            }
            assert_eq!(*r3.encryption.lock().unwrap(), Encryption::None);
        }
    }
}
