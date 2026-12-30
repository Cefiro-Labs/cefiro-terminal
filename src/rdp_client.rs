//! RDP sessions with IronRDP: TLS + NLA (CredSSP/NTLM), or TLS alone with servers
//! that have no NLA (xrdp), desktop sized to the pane (Retina aware), keyboard
//! (scancodes, Unicode and lock synchronization) and mouse.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_connector::{ClientConnector, Credentials, DesktopSize, ServerName};
use ironrdp_displaycontrol::client::DisplayControlClient;
use ironrdp_dvc::DrdynvcClient;
use ironrdp_graphics::image_processing::PixelFormat;
use ironrdp_input::{Database, MouseButton, MousePosition, Operation, Scancode, WheelRotations};
use ironrdp_pdu::gcc::KeyboardType;
use ironrdp_pdu::rdp::capability_sets::MajorPlatformType;
use ironrdp_pdu::rdp::client_info::{PerformanceFlags, TimezoneInfo};
use ironrdp_session::image::DecodedImage;
use ironrdp_session::{ActiveStage, ActiveStageBuilder, ActiveStageOutput};
use ironrdp_svc::SvcMessage;
use ironrdp_tokio::{NetworkClient, TokioFramed, split_tokio_framed};
use serde::{Deserialize, Serialize};
use sha2::Digest;

mod clipboard;
mod uplink;

use self::clipboard::{ChannelGuard, ClipBackend, ClipEvent, ClipState, Verdict};
use self::uplink::{Lane, Uplink};
use crate::profiles::Launch;
use crate::remote::keyboard::rdp_stroke;
use crate::remote::{Final, Input, Mod, Remote, final_error, is_io_trouble, mod_scancode};
use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter, Tty, runtime};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RdpTarget {
    pub host: String,
    pub port: u16,
    #[serde(default)]
    pub user: String,
    #[serde(default)]
    pub domain: String,
    #[serde(default)]
    pub keychain_id: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub options: RdpOptions,
    /// Where the connection leaves from (see `gateway.rs`); `None` = from the Mac.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<crate::gateway::Gateway>,
}

/// Where the clipboard may flow.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ClipboardMode {
    Off,
    /// Mac → remote only.
    ToRemote,
    /// Remote → Mac only.
    ToLocal,
    #[default]
    Both,
}

impl ClipboardMode {
    pub const ALL: [ClipboardMode; 4] = [Self::Both, Self::ToRemote, Self::ToLocal, Self::Off];
    pub fn label(self) -> &'static str {
        match self {
            Self::Both => tr!("Both ways"),
            Self::ToRemote => tr!("From the Mac to the remote"),
            Self::ToLocal => tr!("From the remote to the Mac"),
            Self::Off => tr!("Disabled"),
        }
    }
    pub fn to_remote(self) -> bool {
        matches!(self, Self::Both | Self::ToRemote)
    }
    pub fn to_local(self) -> bool {
        matches!(self, Self::Both | Self::ToLocal)
    }
}

/// Link quality hint sent to the server (it tunes its encoding to it).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LinkSpeed {
    #[default]
    Auto,
    Lan,
    Broadband,
    Slow,
}

impl LinkSpeed {
    pub const ALL: [LinkSpeed; 4] = [Self::Auto, Self::Lan, Self::Broadband, Self::Slow];
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => tr!("Detect"),
            Self::Lan => tr!("Local network"),
            Self::Broadband => tr!("Broadband"),
            Self::Slow => tr!("Slow or mobile"),
        }
    }
}

/// Everything the macOS RDP app lets you tune per connection, or near it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct RdpOptions {
    /// Fixed desktop size in pixels; 0 × 0 = fit the pane.
    pub width: u16,
    pub height: u16,
    /// While fitting the pane, follow it when the window is resized.
    pub follow_resize: bool,
    /// Ask for the pane in device pixels (sharp on Retina) rather than points.
    pub retina: bool,
    /// Windows scale factor in percent; 0 = from the display.
    pub scale: u32,
    /// 32, 24, 16 or 15 bits per pixel.
    pub color_depth: u32,
    pub clipboard: ClipboardMode,
    /// Play the remote sound on this Mac (otherwise no sound).
    pub audio: bool,
    /// Send this Mac's microphone to the remote.
    pub microphone: bool,
    /// A Mac folder shown on the remote as a drive; empty = none.
    pub shared_folder: String,
    /// Remote print jobs go to the Mac's default printer.
    pub printer: bool,
    pub speed: LinkSpeed,
    pub wallpaper: bool,
    pub font_smoothing: bool,
    pub composition: bool,
    pub menu_animations: bool,
    pub window_drag: bool,
    pub themes: bool,
    pub cursor_shadow: bool,
    /// Bulk compression of the session data.
    pub compression: bool,
    /// Windows keyboard layout id (e.g. 0x040A); 0 = the server's own.
    pub keyboard_layout: u32,
    pub swap_mouse_buttons: bool,
    /// Reconnect on its own when an established session drops.
    pub auto_reconnect: bool,
    /// Give up on a server without NLA/CredSSP instead of going on over TLS.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub require_nla: bool,
}

impl Default for RdpOptions {
    fn default() -> Self {
        RdpOptions {
            width: 0,
            height: 0,
            follow_resize: true,
            retina: true,
            scale: 0,
            color_depth: 32,
            clipboard: ClipboardMode::Both,
            audio: true,
            microphone: false,
            shared_folder: String::new(),
            printer: false,
            speed: LinkSpeed::Auto,
            wallpaper: true,
            font_smoothing: true,
            composition: true,
            menu_animations: false,
            window_drag: true,
            themes: true,
            cursor_shadow: true,
            compression: true,
            keyboard_layout: 0,
            swap_mouse_buttons: false,
            auto_reconnect: true,
            require_nla: false,
        }
    }
}

/// Fixed sizes offered in the editor.
pub const RESOLUTIONS: [(u16, u16); 7] = [
    (1280, 720),
    (1366, 768),
    (1440, 900),
    (1600, 900),
    (1920, 1080),
    (2560, 1440),
    (3840, 2160),
];

pub const SCALES: [u32; 8] = [0, 100, 125, 150, 175, 200, 250, 300];

pub const COLOR_DEPTHS: [(u32, &str); 4] = [
    (32, "Millions (32 bits)"),
    (24, "True color (24 bits)"),
    (16, "Thousands (16 bits)"),
    (15, "15 bits"),
];

/// Windows keyboard layouts (KLID) offered in the editor.
pub const KEYBOARD_LAYOUTS: [(u32, &str); 10] = [
    (0, "The server's"),
    (0x040A, "Spanish"),
    (0x0403, "Catalan"),
    (0x0409, "English (US)"),
    (0x0809, "English (UK)"),
    (0x080A, "Spanish (Latin America)"),
    (0x040C, "French"),
    (0x0407, "German"),
    (0x0410, "Italian"),
    (0x0816, "Portuguese"),
];

impl RdpOptions {
    /// Experience settings that suit a link speed, like mstsc's presets.
    pub fn apply_speed(&mut self, speed: LinkSpeed) {
        self.speed = speed;
        let (rich, mid) = match speed {
            LinkSpeed::Auto | LinkSpeed::Lan => (true, true),
            LinkSpeed::Broadband => (false, true),
            LinkSpeed::Slow => (false, false),
        };
        self.wallpaper = rich;
        self.composition = rich;
        self.menu_animations = false;
        self.window_drag = rich;
        self.themes = mid;
        self.font_smoothing = mid;
        self.cursor_shadow = mid;
        self.compression = speed != LinkSpeed::Lan;
    }

    fn performance_flags(&self) -> PerformanceFlags {
        let mut f = PerformanceFlags::empty();
        f.set(PerformanceFlags::DISABLE_WALLPAPER, !self.wallpaper);
        f.set(PerformanceFlags::DISABLE_FULLWINDOWDRAG, !self.window_drag);
        f.set(PerformanceFlags::DISABLE_MENUANIMATIONS, !self.menu_animations);
        f.set(PerformanceFlags::DISABLE_THEMING, !self.themes);
        f.set(PerformanceFlags::DISABLE_CURSOR_SHADOW, !self.cursor_shadow);
        f.set(PerformanceFlags::ENABLE_FONT_SMOOTHING, self.font_smoothing);
        f.set(PerformanceFlags::ENABLE_DESKTOP_COMPOSITION, self.composition);
        f
    }

    fn connection_type(&self) -> ironrdp_pdu::gcc::ConnectionType {
        use ironrdp_pdu::gcc::ConnectionType as C;
        match self.speed {
            LinkSpeed::Auto => C::Autodetect,
            LinkSpeed::Lan => C::Lan,
            LinkSpeed::Broadband => C::BroadbandHigh,
            LinkSpeed::Slow => C::BroadbandLow,
        }
    }

    /// Desktop size and scale to ask for, from the pane (w, h in points, s = backing scale).
    pub fn desktop_size(&self, pane: (f32, f32, f32)) -> (u16, u16, u32) {
        let (w, h, s) = pane;
        let s = s.clamp(1.0, 3.0);
        let auto_scale = if self.retina { (s * 100.0) as u32 } else { 100 };
        let scale = if self.scale == 0 {
            auto_scale
        } else {
            self.scale.clamp(100, 500)
        };
        if self.width >= 200 && self.height >= 200 {
            return ((self.width & !1).min(8192), self.height.min(8192), scale);
        }
        if w < 64.0 || h < 64.0 {
            return (1280, 800, scale);
        }
        let px = if self.retina { s } else { 1.0 };
        let even = |v: f32| ((v * px) as u32 & !1).clamp(200, 8192) as u16;
        (even(w), even(h), scale)
    }

    pub fn fits_pane(&self) -> bool {
        !(self.width >= 200 && self.height >= 200)
    }
}

impl RdpTarget {
    pub fn label(&self) -> String {
        self.name.clone().unwrap_or_else(|| format!("rdp {}", self.host))
    }
}

struct NoResize;
impl Resizer for NoResize {
    fn resize(&self, _: GridSize, _: u16, _: u16) {}
}

/// Kerberos would need network access to a KDC; NTLM does not.
struct NoNetwork;
impl NetworkClient for NoNetwork {
    async fn send(
        &mut self,
        _req: &ironrdp_connector::sspi::generator::NetworkRequest,
    ) -> ironrdp_connector::ConnectorResult<Vec<u8>> {
        Err(ironrdp_connector::general_err!(tr!(
            "Kerberos isn't supported; NTLM is used"
        )))
    }
}

/// Marker error for a session the server ended in an orderly way (sign-out,
/// another client took it, an administrator closed it…). It is not a dropped
/// connection: coming back on its own would undo what was asked for.
#[derive(Debug)]
struct SessionEnded(String);

impl std::fmt::Display for SessionEnded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SessionEnded {}

/// What a pane carries from one connection to the next one of the same
/// session, in memory only (never saved).
#[derive(Default)]
struct Continuity {
    /// The latest auto-reconnect cookie ([MS-RDPBCGR] 2.2.4.2), only handed
    /// back to the server that issued it: same entry in `rdp_known_hosts`
    /// and same key, checked before it goes out.
    cookie: Option<Cookie>,
    /// Where the server sent the pane on (an RDS broker to a session host),
    /// followed by the next attempt.
    redirect: Option<Redirect>,
    /// The user and password of the attempt that was redirected, for the
    /// next hop only: a broker's redirection never asks again.
    handover: Option<(String, String)>,
    /// The user and password of the desktop now open: if it drops, the
    /// automatic reconnection doesn't ask for them again. In memory only.
    session: Option<(String, String)>,
    /// Redirections in a row without a desktop that lasts ([`Self::settle`]).
    hops: u8,
}

struct Cookie {
    server: String,
    fingerprint: String,
    cookie: ironrdp_pdu::rdp::session_info::ServerAutoReconnect,
}

impl Continuity {
    /// The cookie to resume with on `server`, whose key has `fingerprint`.
    fn cookie_for(
        &self,
        server: &str,
        fingerprint: &str,
    ) -> Option<ironrdp_pdu::rdp::session_info::ServerAutoReconnect> {
        self.cookie
            .as_ref()
            .filter(|c| c.server == server && c.fingerprint == fingerprint)
            .map(|c| c.cookie.clone())
    }

    /// Reached the server's desktop. That alone ends no chain of
    /// redirections: a broker signs the user in before sending them on.
    fn signed_in(&mut self, user: &str, password: &str) {
        self.session = Some((user.to_string(), password.to_string()));
    }

    /// The desktop is the one meant for the user: they logged on to it, or it
    /// has been up for a while. A redirection from here starts a new chain.
    fn settle(&mut self) {
        self.hops = 0;
    }

    /// Take note of a redirection; `false` once there were too many in a row.
    fn follow(&mut self, to: Redirect) -> bool {
        self.hops += 1;
        if self.hops > MAX_REDIRECTS {
            *self = Self {
                cookie: self.cookie.take(),
                ..Default::default()
            };
            return false;
        }
        self.redirect = Some(to);
        true
    }
}

/// A redirection to follow ([MS-RDPBCGR] 2.2.13.1).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Redirect {
    /// The machine to connect to, through the same gateway.
    host: String,
    /// The load-balancing info, sent back as the X.224 routing token.
    routing_token: Option<String>,
    /// The session to attach to, in the Client Cluster Data.
    session_id: u32,
    /// The password cookie for the Client Info PDU (not the RDSTLS one).
    password_cookie: Option<Vec<u8>>,
}

/// Redirections followed in a row before giving up (a loop between brokers).
const MAX_REDIRECTS: u8 = 4;
/// A desktop up for this long was no stop on the way to another.
const SETTLED: Duration = Duration::from_secs(30);

/// Channel data waiting to be sent from which nothing more is read from the
/// server, which could ask for more without end. The largest clipboard text
/// takes a quarter.
const MAX_BACKLOG: usize = 32 * 1024 * 1024;
/// The same for the microphone: what can't go out now is no use later.
const MAX_AUDIO_BACKLOG: usize = 128 * 1024;

/// The server asked for the connection to go elsewhere.
#[derive(Debug)]
struct Redirected(Redirect);

impl std::fmt::Display for Redirected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&tr!("the server redirected the connection to {}", self.0.host))
    }
}

impl std::error::Error for Redirected {}

impl Redirect {
    /// Where a Server Redirection PDU sends the client; `None` when it only
    /// informs (`LB_NOREDIRECT`). Without an address, the same server again,
    /// with the routing token. The FQDN goes first: it is what the target's
    /// certificate and `rdp_known_hosts` name.
    fn from_pdu(pdu: &ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu, current: &str) -> Option<Self> {
        use ironrdp_pdu::rdp::server_redirection::ServerRedirectionFlags as F;
        if pdu.is_informational() {
            return None;
        }
        let clean = |s: &str| {
            let s = s.trim_matches(|c: char| c == '\0' || c.is_whitespace());
            (!s.is_empty() && !s.bytes().any(|b| b < 0x20 || b == 0x7f)).then(|| s.to_string())
        };
        let host = pdu
            .target_fqdn
            .as_deref()
            .and_then(clean)
            .or_else(|| pdu.target_net_address.as_deref().and_then(clean))
            .or_else(|| pdu.target_net_addresses.iter().flatten().find_map(|a| clean(a)))
            .or_else(|| pdu.target_netbios_name.as_deref().and_then(clean))
            .unwrap_or_else(|| current.to_string());
        let routing_token = pdu
            .load_balance_info
            .as_deref()
            .and_then(|b| std::str::from_utf8(b).ok())
            .map(|t| t.trim_end_matches(['\r', '\n', '\0']).to_string())
            .filter(|t| !t.is_empty());
        let password_cookie = pdu
            .password
            .clone()
            .filter(|_| !pdu.flags.contains(F::PASSWORD_IS_PK_ENCRYPTED));
        Some(Redirect {
            host,
            routing_token,
            session_id: pdu.session_id,
            password_cookie,
        })
    }
}

/// Servers (by their key in `rdp_known_hosts`) that turned out to have no NLA,
/// until the app quits: their next connections offer TLS from the start. NLA
/// is still offered, in case they get it.
static WITHOUT_NLA: std::sync::Mutex<std::collections::BTreeSet<String>> =
    std::sync::Mutex::new(std::collections::BTreeSet::new());

/// Whether the negotiation failed because the server would not do NLA when it
/// was the only security offered (xrdp, say).
fn lacks_nla(kind: &ironrdp_connector::ConnectorErrorKind) -> bool {
    use ironrdp_connector::ConnectorErrorKind as Kind;
    match kind {
        Kind::Negotiation(f) => f.code() == ironrdp_pdu::nego::FailureCode::SSL_REQUIRED_BY_SERVER,
        // The connector gives no other sign that the server picked something
        // that was not offered.
        Kind::Reason(r) => r.contains("but server selected"),
        _ => false,
    }
}

pub fn connect_session(target: RdpTarget) -> Session {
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
    session.launch = Some(Launch::Rdp(target.clone()));
    let (remote, input) = Remote::new(session.waker());
    session.remote = Some(remote.clone());
    session.link = remote.link.clone();
    let down = session.down.clone();
    let tty = Tty::new(screen_tx, keys_rx);
    session.secret_prompt = tty.secret_prompt.clone();

    runtime().spawn(async move {
        use crate::session::{DownInfo, DownWait, set_down, set_down_wait};
        let continuity = Arc::new(std::sync::Mutex::new(Continuity::default()));
        let mut auto = crate::session::AutoRetry::new(target.options.auto_reconnect);
        // The user and password of the desktop that dropped, for as long as
        // it is tried again on its own.
        let mut session = None;
        loop {
            crate::session::set_link(&remote.link, crate::session::LINK_CONNECTING);
            set_down(&down, None);
            // A panic in the connection must not leave the tab stuck.
            let (t, y, rm, i) = (target.clone(), tty.clone(), remote.clone(), input.clone());
            let c = continuity.clone();
            tty.allow_retries();
            let r = match runtime().spawn(async move { run(&t, &y, &rm, &i, &c).await }).await {
                Ok(r) => r,
                Err(e) => Err(anyhow!("{}", tr!("internal RDP connection error: {e}", e = e))),
            };
            remote.set_active(false);
            // Redirected (an RDS broker to its session host): straight on,
            // unless it goes round in circles.
            let r = match r {
                Err(e) if e.downcast_ref::<Redirected>().is_some() => {
                    let Ok(Redirected(to)) = e.downcast::<Redirected>() else {
                        unreachable!()
                    };
                    let line = tr!(
                        "The server sends the connection on to {} (session {}).",
                        to.host,
                        to.session_id
                    );
                    if continuity.lock().unwrap_or_else(|e| e.into_inner()).follow(to) {
                        tty.info(&line);
                        continue;
                    }
                    Err(Final(tr!("RDP: too many redirections in a row").to_string()).into())
                }
                r => {
                    continuity.lock().unwrap_or_else(|e| e.into_inner()).settle();
                    r
                }
            };
            let up_for = remote.link.up_for();
            let was_up = up_for.is_some();
            // Trying again must not repeat a refusal, nor a question.
            let held = !was_up && tty.retries_held();
            let may_retry = !held && r.as_ref().is_err_and(|e| !e.is::<SessionEnded>() && !e.is::<Final>());
            let why = match r {
                Ok(()) => {
                    crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
                    break;
                }
                Err(e) => format!("{e:#}"),
            };
            crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
            if let Some(s) = continuity.lock().unwrap_or_else(|e| e.into_inner()).session.take() {
                session = Some(s);
            }
            let info = DownInfo::new(&why, was_up || auto.is_retrying(), DownWait::Choice);
            tty.error(&format!("\n{why}"));
            // A session that was working and dropped comes back on its own,
            // unless the user says no.
            if let Some(wait) = auto.after(up_for, may_retry) {
                set_down(&down, Some(info.retry_in(wait)));
                tty.info(&crate::session::auto_reconnect_hint(wait));
                if crate::session::auto_reconnect_wait(&tty.keys, wait, up_for.is_none()).await {
                    continuity.lock().unwrap_or_else(|e| e.into_inner()).handover = session.clone();
                    continue;
                }
                set_down_wait(&down, DownWait::Choice);
                auto.stop();
            } else {
                set_down(&down, Some(info));
            }
            session = None;
            tty.info(crate::i18n::tr(crate::session::RECONNECT_HINT));
            if !crate::session::wait_reconnect_choice_async(&tty.keys).await {
                break;
            }
        }
    });
    session
}

/// Where a server's key is pinned on first use: RDP and VNC (VeNCrypt) keep
/// their own files, with the same format and rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum KeyStore {
    Rdp,
    Vnc,
}

impl KeyStore {
    fn file_name(self) -> &'static str {
        match self {
            KeyStore::Rdp => "rdp_known_hosts",
            KeyStore::Vnc => "vnc_known_hosts",
        }
    }

    fn path(self) -> Option<std::path::PathBuf> {
        // Tests never read or write the user's real files.
        #[cfg(test)]
        return Some(
            std::env::temp_dir()
                .join(format!("cefiro-terminal-test-kh-{}", std::process::id()))
                .join(self.file_name()),
        );
        #[cfg(not(test))]
        dirs::home_dir().map(|h| h.join(".config/cefiro-terminal").join(self.file_name()))
    }

    #[cfg(test)]
    pub(crate) fn path_for_tests(self) -> std::path::PathBuf {
        self.path().unwrap_or_default()
    }
}

/// Entry name in `rdp_known_hosts` (or `vnc_known_hosts`) for a server.
pub(crate) fn known_hosts_key(gateway: Option<&crate::gateway::Gateway>, clean_host: &str, port: u16) -> String {
    let prefix = gateway.map(|g| g.rdp_key_prefix()).unwrap_or_default();
    format!("{prefix}{clean_host}:{port}")
}

/// The file where `id` already has a trusted key, if it has one. Fails if
/// that can't be known.
pub(crate) fn pinned_in(store: KeyStore, id: &str) -> Result<Option<std::path::PathBuf>> {
    let Some(path) = store.path() else {
        return Ok(None);
    };
    pinned_at(path, id)
}

fn pinned_at(path: std::path::PathBuf, id: &str) -> Result<Option<std::path::PathBuf>> {
    let _guard = RDP_KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let text = read_known(&path)?;
    Ok(lookup_known(&text, id).map(|_| path))
}

/// The text of a file of trusted keys; empty when there is none yet. One
/// that is there but can't be read is an error: taking it as empty would
/// trust any server again, and saving the next one would lose the rest.
fn read_known(path: &std::path::Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => bail!(
            "{}",
            tr!(
                "couldn't read the servers already trusted, in {}: {e}. Without it there is no telling whether this is the same server as before.",
                path.display(),
                e = e
            )
        ),
    }
}

pub(crate) fn fingerprint(key: &[u8]) -> String {
    let d = sha2::Sha256::digest(key);
    d.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

/// Trust on first use, like SSH: remember the server key's fingerprint.
/// Servers behind a gateway are kept apart (`gw/<id>/host:port`), since the
/// same address can be a different machine on each gateway's network.
static RDP_KH_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

async fn check_server_key(
    tty: &Tty,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    key: &[u8],
) -> Result<()> {
    check_pinned_key(KeyStore::Rdp, tty, gateway, host, port, key).await
}

/// [`check_server_key`] for either store: asks before trusting a new key and
/// refuses a changed one. Called before any credentials go out.
pub(crate) async fn check_pinned_key(
    store: KeyStore,
    tty: &Tty,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    key: &[u8],
) -> Result<()> {
    let clean_host = host.trim().to_ascii_lowercase();
    if clean_host.is_empty() || clean_host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        match store {
            KeyStore::Rdp => bail!("{}", tr!("invalid RDP host name: “{host}”", host = host)),
            KeyStore::Vnc => bail!("{}", tr!("invalid VNC host name: “{host}”", host = host)),
        }
    }
    let path = store
        .path()
        .ok_or_else(|| anyhow!("{}", tr!("couldn't find the HOME folder")))?;
    check_key_at(store, path, tty, gateway, (&clean_host, port), key).await
}

/// [`check_pinned_key`] in the file `path`.
async fn check_key_at(
    store: KeyStore,
    path: std::path::PathBuf,
    tty: &Tty,
    gateway: Option<&crate::gateway::Gateway>,
    (clean_host, port): (&str, u16),
    key: &[u8],
) -> Result<()> {
    let id = known_hosts_key(gateway, clean_host, port);
    // Earlier versions named a gateway's entries differently: a key trusted
    // there still counts, and is saved again under the current name.
    let legacy_id = gateway
        .filter(|_| store == KeyStore::Rdp)
        .map(|g| format!("{}{clean_host}:{port}", g.legacy_rdp_key_prefix()));
    let fp = fingerprint(key);
    let (existing, from_legacy) = {
        let _guard = RDP_KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let text = read_known(&path)?;
        match lookup_known(&text, &id) {
            Some(f) => (Some(f), false),
            None => match legacy_id.as_deref().and_then(|l| lookup_known(&text, l)) {
                Some(f) => (Some(f), true),
                None => (None, false),
            },
        }
    };
    match existing {
        Some(known) if known == fp => {
            if from_legacy {
                let _guard = RDP_KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                let _ = remember_in(store, &path, &id, &fp);
            }
            Ok(())
        }
        Some(_) => match store {
            KeyStore::Rdp => bail!(
                "{}",
                tr!(
                    "WARNING! THE RDP SERVER KEY HAS CHANGED.\nSomeone could be intercepting the connection. If the change is legitimate,\ndelete the line for {id} in {}.",
                    id = id,
                    path.display()
                )
            ),
            KeyStore::Vnc => bail!(
                "{}",
                tr!(
                    "WARNING! THE VNC SERVER'S CERTIFICATE HAS CHANGED.\nSomeone could be intercepting the connection. If the change is legitimate,\ndelete the line for {id} in {}.",
                    id = id,
                    path.display()
                )
            ),
        },
        None => {
            tty.print(&tr!(
                "The server '{clean_host}' is unknown.\nSHA256 fingerprint of its key:\n{fp}\n",
                clean_host = clean_host,
                fp = fp
            ));
            loop {
                let a = tty
                    .read_line(tr!("Are you sure you want to continue connecting (yes/no)? "), true)
                    .await?;
                match a.trim().to_ascii_lowercase().as_str() {
                    "yes" | "y" | "si" | "sí" => break,
                    "no" | "n" => bail!("{}", tr!("connection cancelled")),
                    _ => {}
                }
            }
            let _guard = RDP_KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            match remember_in(store, &path, &id, &fp) {
                Ok(()) => Ok(()),
                Err(NotSaved::Refused(e)) => Err(e),
                // The user accepted this key: the connection goes on, and
                // says that the next one will ask again.
                Err(NotSaved::Unwritable(e)) => {
                    tty.error(&tr!(
                        "Couldn't save this server's key in {}: {e}. It is trusted for this connection only; you will be asked again next time.",
                        path.display(),
                        e = e
                    ));
                    Ok(())
                }
            }
        }
    }
}

/// Why [`remember_in`] didn't save a key.
#[derive(Debug)]
enum NotSaved {
    /// The connection must not go on: what was trusted can't be read, or
    /// this server already has another key there.
    Refused(anyhow::Error),
    /// The file couldn't be written: the key is not remembered.
    Unwritable(std::io::Error),
}

/// The fingerprint saved for `id` in the text of `rdp_known_hosts`.
fn lookup_known(text: &str, id: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.split_once(' ').filter(|(h, _)| *h == id).map(|(_, f)| f.to_string()))
}

#[cfg(test)]
fn remember_key(path: &std::path::Path, id: &str, fp: &str) -> Result<(), NotSaved> {
    remember_in(KeyStore::Rdp, path, id, fp)
}

/// Saves `id fp` in `rdp_known_hosts` (call with `RDP_KH_LOCK` held). The
/// file is read again first: another connection may have saved this server
/// meanwhile, and then its key must be the same one. A file that can't be
/// written is an error too: a key that only looks saved would be asked for
/// again, and a later change of it would pass for a first visit.
fn remember_in(store: KeyStore, path: &std::path::Path, id: &str, fp: &str) -> Result<(), NotSaved> {
    let mut next = read_known(path).map_err(NotSaved::Refused)?;
    match lookup_known(&next, id) {
        Some(known) if known == fp => return Ok(()),
        Some(_) => {
            return Err(NotSaved::Refused(match store {
                KeyStore::Rdp => anyhow!(
                    "{}",
                    tr!("the key of RDP server {id} changed while connecting", id = id)
                ),
                KeyStore::Vnc => anyhow!(
                    "{}",
                    tr!("the certificate of VNC server {id} changed while connecting", id = id)
                ),
            }));
        }
        None => {}
    }
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(&format!("{id} {fp}\n"));
    write_known(path, &next).map_err(NotSaved::Unwritable)
}

/// Replaces the file of trusted keys with `text`, through a private
/// temporary file so that a failed write leaves the old one whole.
fn write_known(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    use std::io::Write;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", crate::profiles::new_id("kh")));
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
    }
    let written = f
        .write_all(text.as_bytes())
        .and_then(|()| f.sync_all())
        .and_then(|()| std::fs::rename(&tmp, path));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
}

fn config(
    user: String,
    password: String,
    domain: Option<String>,
    size: (u16, u16, u32),
    o: &RdpOptions,
    nla_only: bool,
) -> ironrdp_connector::Config {
    ironrdp_connector::Config {
        desktop_size: DesktopSize {
            width: size.0,
            height: size.1,
        },
        monitor_layout: None,
        desktop_scale_factor: size.2,
        desktop_physical_size: None,
        desktop_orientation: None,
        device_scale_factor: None,
        monitor_extended_layout: None,
        relative_mouse_input: false,
        enable_tls: !nla_only,
        enable_credssp: true,
        enable_standard_rdp_security: false,
        // Without NLA the server reads the password only if asked to sign in
        // with it; otherwise it shows its own sign-in window.
        autologon: !nla_only && !password.is_empty(),
        credentials: Credentials::UsernamePassword {
            username: user,
            password,
        },
        domain,
        client_build: 0,
        client_name: "Cefiro Terminal".into(),
        keyboard_type: KeyboardType::IBM_ENHANCED,
        keyboard_subtype: 0,
        keyboard_functional_keys_count: 12,
        keyboard_layout: o.keyboard_layout,
        connection_type: o.connection_type(),
        ime_file_name: String::new(),
        bitmap: (o.color_depth != 32).then(|| ironrdp_connector::BitmapConfig {
            lossy_compression: true,
            color_depth: o.color_depth,
            codecs: ironrdp_pdu::rdp::capability_sets::client_codecs_capabilities(&[]).unwrap_or_default(),
        }),
        dig_product_id: String::new(),
        client_dir: "C:\\Windows\\System32\\mstscax.dll".into(),
        alternate_shell: String::new(),
        work_dir: String::new(),
        remote_application_mode: false,
        rail_support_level: ironrdp_pdu::rdp::capability_sets::RailSupportLevel::empty(),
        platform: MajorPlatformType::MACINTOSH,
        hardware_id: None,
        request_data: None,
        enable_audio_playback: o.audio,
        enable_audio_capture: o.microphone,
        performance_flags: o.performance_flags(),
        license_cache: None,
        timezone_info: TimezoneInfo::default(),
        compression_type: o
            .compression
            .then_some(ironrdp_pdu::rdp::client_info::CompressionType::Rdp61),
        enable_server_pointer: true,
        pointer_software_rendering: false,
        multitransport_flags: None,
        support_dyn_vc_gfx_protocol: o.color_depth == 32,
    }
}

/// Verifies TLS handshake signatures cryptographically while deferring
/// certificate identity pinning to TOFU (`rdp_known_hosts`).
///
/// What is pinned is the server's key, so the signature is checked with that
/// key and the rest of the certificate is not read: servers sign their own in
/// forms webpki refuses (X.509 v1, critical extensions it doesn't know).
#[derive(Debug)]
struct RdpTofuVerifier {
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
    /// Why the server was refused, in words for the user.
    refused: std::sync::Mutex<Option<String>>,
}

impl RdpTofuVerifier {
    fn new(algs: rustls::crypto::WebPkiSupportedAlgorithms) -> Self {
        Self {
            algs,
            refused: std::sync::Mutex::default(),
        }
    }

    /// Checks the server's handshake signature with the key of its certificate.
    fn verify(
        &self,
        message: &[u8],
        cert: &[u8],
        dss: &rustls::DigitallySignedStruct,
        tls13: bool,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        use rustls::{CertificateError, PeerMisbehaved, SignatureScheme as Scheme};
        let pkcs1 = matches!(
            dss.scheme,
            Scheme::RSA_PKCS1_SHA256 | Scheme::RSA_PKCS1_SHA384 | Scheme::RSA_PKCS1_SHA512
        );
        let algs = self.algs.mapping.iter().find(|(s, _)| *s == dss.scheme);
        let Some((_, algs)) = algs.filter(|_| !(tls13 && pkcs1)) else {
            return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
        };
        let (alg_id, key) = certificate_key(cert).ok_or(CertificateError::BadEncoding)?;
        // TLS 1.3 ties each scheme to a curve; TLS 1.2 doesn't.
        algs.iter()
            .take(if tls13 { 1 } else { algs.len() })
            .find(|a| a.public_key_alg_id().as_ref() == alg_id)
            .ok_or(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme)?
            .verify_signature(key, message, dss.signature())
            .map_err(|_| CertificateError::BadSignature)?;
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
}

/// The shortest RSA key a server may have: shorter ones can be broken, and
/// then anybody can pass for the server.
const MIN_RSA_BITS: usize = 2048;

/// Bits of an RSA public key (`RSAPublicKey`); `None` for any other kind.
fn rsa_bits(alg_id: &[u8], key: &[u8]) -> Option<usize> {
    const RSA: &[u8] = &[0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
    if !alg_id.starts_with(RSA) {
        return None;
    }
    let (0x30, body, _) = der_tlv(key)? else { return None };
    let (0x02, modulus, _) = der_tlv(body)? else {
        return None;
    };
    let zeros = modulus.iter().take_while(|&&b| b == 0).count();
    let modulus = &modulus[zeros..];
    Some(modulus.len() * 8 - modulus.first()?.leading_zeros() as usize)
}

impl rustls::client::danger::ServerCertVerifier for RdpTofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Real verification happens immediately after the TLS handshake against
        // `rdp_known_hosts`, before CredSSP or any credentials are sent.
        if let Some(bits) = certificate_key(end_entity).and_then(|(alg, key)| rsa_bits(alg, key))
            && bits < MIN_RSA_BITS
        {
            *self.refused.lock().unwrap_or_else(|e| e.into_inner()) = Some(tr!(
                "the server's certificate has a {bits}-bit RSA key, too short to be safe (at least {min} bits are needed). Give the server a new certificate.",
                bits = bits,
                min = MIN_RSA_BITS
            ));
            return Err(rustls::CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, dss, false)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        self.verify(message, cert, dss, true)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Reads one ASN.1 DER TLV `(tag, body, rest)`.
fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, mut rest) = rest.split_first()?;
    let len = if first_len < 0x80 {
        first_len as usize
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut n = 0usize;
        for &b in &rest[..count] {
            n = (n << 8) | b as usize;
        }
        rest = &rest[count..];
        n
    };
    if rest.len() < len {
        return None;
    }
    let (body, tail) = rest.split_at(len);
    Some((tag, body, tail))
}

/// Extracts the raw `subjectPublicKey` bit-string bytes from an X.509 DER certificate
/// (matching `ironrdp_tls::extract_tls_server_public_key` for CredSSP and TOFU pinning).
fn extract_spki_public_key(cert_der: &[u8]) -> Option<&[u8]> {
    certificate_key(cert_der).map(|(_, key)| key)
}

/// The kind of key of a certificate (its `AlgorithmIdentifier`, without the
/// outer tag) and the key itself.
fn certificate_key(cert_der: &[u8]) -> Option<(&[u8], &[u8])> {
    let (cert_tag, cert_body, _) = der_tlv(cert_der)?;
    if cert_tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version.
    if tbs.first() == Some(&0xa0) {
        let (_, _, rest) = der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer, validity, subject.
    for _ in 0..5 {
        let (_, _, rest) = der_tlv(tbs)?;
        tbs = rest;
    }
    // subjectPublicKeyInfo SEQUENCE { algorithm, subjectPublicKey BIT STRING }.
    let (spki_tag, spki_body, _) = der_tlv(tbs)?;
    if spki_tag != 0x30 {
        return None;
    }
    let (0x30, alg_id, after_alg) = der_tlv(spki_body)? else {
        return None;
    };
    let (pk_tag, pk_body, _) = der_tlv(after_alg)?;
    if pk_tag != 0x03 || pk_body.first() != Some(&0) || pk_body.len() < 2 {
        return None;
    }
    Some((alg_id, &pk_body[1..]))
}

/// «TLS 1.3 · NLA» when CredSSP/NLA was negotiated, else «TLS 1.3».
fn encryption_label(tls: &str, nla: bool) -> String {
    if nla { format!("{tls} · NLA") } else { tls.to_string() }
}

/// «TLS 1.3», for the pane's lock.
pub(crate) fn tls_version(conn: &rustls::ClientConnection) -> &'static str {
    match conn.protocol_version() {
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLS 1.3",
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLS 1.2",
        _ => "TLS",
    }
}

pub(crate) async fn upgrade_tls<S>(stream: S, host: &str) -> Result<(tokio_rustls::client::TlsStream<S>, Vec<u8>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let verifier = Arc::new(RdpTofuVerifier::new(provider.signature_verification_algorithms));
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(verifier.clone())
        .with_no_client_auth();
    // CredSSP binds to the fresh TLS handshake; never resume or write SSLKEYLOGFILE.
    cfg.resumption = rustls::client::Resumption::disabled();
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let domain = rustls::pki_types::ServerName::try_from(clean.to_string())
        .or_else(|_| rustls::pki_types::ServerName::try_from("rdp.local".to_string()))
        .map_err(|e| anyhow!("invalid host: {e}"))?;
    let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(domain, stream)
        .await
        .map_err(
            |e| match verifier.refused.lock().unwrap_or_else(|e| e.into_inner()).take() {
                Some(why) => anyhow!("TLS: {why}"),
                None => anyhow::Error::new(e).context("TLS"),
            },
        )?;
    tls.flush().await.map_err(|e| anyhow!("TLS: {e}"))?;
    let cert = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first())
        .ok_or_else(|| anyhow!("{}", tr!("the server didn't present a public key")))?;
    let key = extract_spki_public_key(cert.as_ref())
        .ok_or_else(|| anyhow!("{}", tr!("the server didn't present a public key")))?
        .to_vec();
    Ok((tls, key))
}

/// Drops captured microphone packets while the pane is in view-only mode.
struct ViewOnlyCaptureHandler {
    inner: ironrdp_rdpsnd_native::capture::RdpeaiCaptureBackend,
    remote: Arc<Remote>,
}

impl ironrdp_rdpeai::client::RdpeaiCaptureHandler for ViewOnlyCaptureHandler {
    fn supported_formats(&self) -> &[ironrdp_rdpsnd::pdu::AudioFormat] {
        self.inner.supported_formats()
    }

    fn choose_formats(
        &self,
        server_formats: &[ironrdp_rdpsnd::pdu::AudioFormat],
    ) -> Vec<ironrdp_rdpsnd::pdu::AudioFormat> {
        self.inner.choose_formats(server_formats)
    }

    fn open(
        &mut self,
        capture_format: &ironrdp_rdpsnd::pdu::AudioFormat,
        encode_format: &ironrdp_rdpsnd::pdu::AudioFormat,
        packet_size: usize,
        mut sink: ironrdp_rdpeai::client::AudioPacketSink,
    ) -> i32 {
        let remote = self.remote.clone();
        let gated: ironrdp_rdpeai::client::AudioPacketSink = Box::new(move |packet| {
            if !remote.view_only.load(std::sync::atomic::Ordering::Relaxed) {
                sink(packet);
            }
        });
        self.inner.open(capture_format, encode_format, packet_size, gated)
    }

    fn set_format(&mut self, encode_format: &ironrdp_rdpsnd::pdu::AudioFormat, packet_size: usize) -> bool {
        self.inner.set_format(encode_format, packet_size)
    }

    fn close(&mut self) {
        self.inner.close();
    }
}

/// rustls is built with two crypto backends here; pick one, once.
fn init_tls() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
    });
}

/// Say that this client follows redirections (Client Cluster Data, as
/// mstsc does), and follow `r`: its session, routing token and cookie.
fn with_redirect(connector: ClientConnector, r: Option<&Redirect>) -> ClientConnector {
    use ironrdp_pdu::gcc::{ClientClusterData, RedirectionFlags, RedirectionVersion};
    let mut flags = RedirectionFlags::REDIRECTION_SUPPORTED;
    if r.is_some() {
        flags |= RedirectionFlags::REDIRECTED_SESSION_FIELD_VALID;
    }
    let mut c = connector.with_cluster_data(ClientClusterData {
        flags,
        redirection_version: RedirectionVersion::V4,
        redirected_session_id: r.map_or(0, |r| r.session_id),
    });
    if let Some(r) = r {
        if let Some(t) = &r.routing_token {
            c = c.with_load_balance_info(t.clone());
        }
        if let Some(p) = &r.password_cookie {
            c = c.with_redirection_password_cookie(p.clone());
        }
    }
    c
}

/// A connection to the server, through its gateway if it has one, and our
/// address on it.
async fn open_stream(
    target: &RdpTarget,
    host: &str,
    user: &str,
    tty: &Tty,
) -> Result<(crate::gateway::SyncStream, std::net::SocketAddr)> {
    if let Some(gw) = &target.gateway {
        tty.info(&tr!("Going through the gateway “{}”…", gw.name));
        let s = crate::gateway::connect(gw, host, target.port, user, tty)
            .await
            .map_err(|e| anyhow!("{e}"))?;
        // Our address on the gateway's network is unknown here; the server
        // only shows it in its logs.
        return Ok((
            crate::gateway::SyncStream::new(s),
            std::net::SocketAddr::from(([0, 0, 0, 0], 0)),
        ));
    }
    let tcp = tokio::time::timeout(
        Duration::from_secs(15),
        tokio::net::TcpStream::connect((host, target.port)),
    )
    .await
    .map_err(|_| anyhow!("{}", tr!("timed out")))??;
    crate::remote::tune_socket(&tcp);
    let addr = tcp.local_addr()?;
    Ok((crate::gateway::SyncStream::new(Box::new(tcp)), addr))
}

async fn run(
    target: &RdpTarget,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
    continuity: &std::sync::Mutex<Continuity>,
) -> Result<()> {
    init_tls();
    // A redirection the server asked for is followed once, by this attempt.
    let (redirect, handover) = {
        let mut c = continuity.lock().unwrap_or_else(|e| e.into_inner());
        (c.redirect.take(), c.handover.take())
    };
    let host = redirect.as_ref().map_or(target.host.clone(), |r| r.host.clone());
    // Validate the gateway up front before asking the user for RDP credentials.
    if let Some(gw) = &target.gateway
        && let Some(why) = gw.problem()
    {
        return Err(Final(why).into());
    }
    let saved = crate::keychain::get_async(target.keychain_id.clone()).await;
    let (user, password) = match handover {
        Some(typed) => typed,
        None => {
            let user = if target.user.is_empty() {
                tty.read_line(tr!("User: "), true).await?
            } else {
                target.user.clone()
            };
            let password = match saved.clone() {
                Some(p) => p,
                None => {
                    tty.read_line(&tr!("Password for {user} on {}: ", user = user, target.host), false)
                        .await?
                }
            };
            (user, password)
        }
    };
    let send_on = |to: Redirect| {
        continuity.lock().unwrap_or_else(|e| e.into_inner()).handover = Some((user.clone(), password.clone()));
        anyhow::Error::new(Redirected(to))
    };
    let domain = (!target.domain.is_empty()).then(|| target.domain.clone());
    let o = &target.options;
    // Channel traffic that starts outside `ActiveStage::process`.
    let (clip_tx, clip_rx) = flume::unbounded::<ClipEvent>();
    let (dvc_tx, dvc_rx) = flume::bounded::<Vec<SvcMessage>>(64);
    remote
        .clipboard_sync
        .store(o.clipboard.to_remote(), std::sync::atomic::Ordering::Relaxed);

    // Give the pane a moment to report its size.
    tokio::time::sleep(Duration::from_millis(100)).await;
    let size = target.options.desktop_size(remote.pane());
    tty.info(&tr!(
        "Connecting to {}:{} (RDP, {}×{})…",
        host,
        target.port,
        size.0,
        size.1
    ));

    // Every network step of the handshake is bounded, and the whole of it is
    // abandoned if the tab closes meanwhile.
    let step = Duration::from_secs(20);
    let late = || anyhow!("{}", tr!("timed out"));
    let handshake = async {
        let server_id = known_hosts_key(target.gateway.as_ref(), &host.trim().to_ascii_lowercase(), target.port);
        // NLA alone first, so nobody on the way can talk the server out of it
        // unnoticed. Without it the password goes inside TLS, and only once
        // the server's key has been checked below.
        let mut nla_only = o.require_nla
            || !WITHOUT_NLA
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&server_id);
        let (framed, mut connector, should_upgrade) = loop {
            let (stream, client_addr) = open_stream(target, &host, &user, tty).await?;
            let mut framed = TokioFramed::new(stream);
            let connector = ClientConnector::new(
                config(user.clone(), password.clone(), domain.clone(), size, o, nla_only),
                client_addr,
            );
            let mut connector = with_redirect(connector, redirect.as_ref());
            match tokio::time::timeout(step, ironrdp_tokio::connect_begin(&mut framed, &mut connector))
                .await
                .map_err(|_| late())?
            {
                Ok(should_upgrade) => break (framed, connector, should_upgrade),
                Err(e) if nla_only && lacks_nla(e.kind()) => {
                    if o.require_nla {
                        return Err(Final(tr!(
                            "This server doesn't support NLA, and the connection requires it (“Require NLA”, in its Keyboard section)."
                        ).to_string())
                        .into());
                    }
                    tty.info(tr!("This server doesn't support NLA. Trying again with TLS only…"));
                    nla_only = false;
                }
                Err(e) if is_io_trouble(&e) => bail!("{e}"),
                Err(e) => return Err(Final(e.to_string()).into()),
            }
        };
        attach_channels(&mut connector, o, remote, &clip_tx, &dvc_tx);
        let (stream, leftover) = framed.into_inner();
        let (tls, key) = tokio::time::timeout(step, upgrade_tls(stream, &host))
            .await
            .map_err(|_| late())?
            .map_err(|e| if is_io_trouble(e.as_ref()) { e } else { final_error(e) })?;
        check_server_key(tty, target.gateway.as_ref(), &host, target.port, &key)
            .await
            .map_err(final_error)?;
        // The cookie goes back only to the server that issued it, now that
        // its key is known to be the same.
        let fp = fingerprint(&key);
        let cookie = continuity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .cookie_for(&server_id, &fp);
        if let Some(c) = cookie {
            connector.auto_reconnect_cookie = Some(c);
            tty.info(tr!("Resuming the session with its reconnection cookie…"));
        }
        let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
        let nla = connector.should_perform_credssp();
        let how = encryption_label(tls_version(tls.get_ref().1), nla);
        *remote.encryption.lock().unwrap_or_else(|e| e.into_inner()) = crate::remote::Encryption::EndToEnd(how);
        if nla {
            WITHOUT_NLA.lock().unwrap_or_else(|e| e.into_inner()).remove(&server_id);
        } else {
            WITHOUT_NLA
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(server_id.clone());
        }
        let mut framed = TokioFramed::new_with_leftover(tls, leftover);
        let mut no_network = NoNetwork;
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            ironrdp_tokio::connect_finalize(
                upgraded,
                connector,
                &mut framed,
                &mut no_network,
                ServerName::new(host.clone()),
                key,
                None,
            ),
        )
        .await
        .map_err(|_| late())?
        .map_err(|e| {
            // Forget the saved password only when the server rejected the
            // credentials, judged by error kind: other CredSSP failures (clock
            // skew, no domain controller, protocol trouble) say nothing about it.
            use ironrdp_connector::sspi::ErrorKind as Sspi;
            use ironrdp_connector::sspi::credssp::NStatusCode as Nt;
            let is_auth_err = match e.kind() {
                ironrdp_connector::ConnectorErrorKind::AccessDenied => true,
                ironrdp_connector::ConnectorErrorKind::Credssp(c) => match c.nstatus {
                    // The server's own verdict, when it sends one.
                    Some(status) => [
                        Nt::WRONG_PASSWORD,
                        Nt::LOGON_FAILURE,
                        Nt::PASSWORD_EXPIRED,
                        Nt::INVALID_ACCOUNT_NAME,
                    ]
                    .contains(&status),
                    None => matches!(
                        c.error_type,
                        Sspi::LogonDenied | Sspi::UnknownCredentials | Sspi::NoCredentials
                    ),
                },
                _ => false,
            };
            if is_auth_err
                && saved.is_some()
                && let Some(id) = &target.keychain_id
            {
                crate::keychain::forget(id);
            }
            let text = format!("RDP: {e}");
            // Some servers just hang up on a wrong password. Never try one
            // over and over: that can lock the account.
            if is_io_trouble(&e) && !nla {
                anyhow!(text)
            } else {
                Final(text).into()
            }
        })?;
        let result = match outcome {
            ironrdp_connector::ConnectionOutcome::Connected(r) => r,
            ironrdp_connector::ConnectionOutcome::Redirected(pdu) => match Redirect::from_pdu(&pdu, &host) {
                Some(r) => return Err(send_on(r)),
                None => {
                    let why = tr!("RDP: the server sent redirection details without a destination");
                    return Err(Final(why.to_string()).into());
                }
            },
        };
        Ok::<_, anyhow::Error>((framed, result, server_id, fp, nla))
    };
    let (framed, result, server_id, fp, nla) = tokio::select! {
        r = handshake => r?,
        _ = crate::remote::until_closed(input) => return Ok(()),
    };
    // A password that isn't saved yet. With NLA the server has just checked it.
    // Without, only its logon tells, and only while nothing was typed on its
    // own sign-in window.
    let mut to_save = target.keychain_id.as_ref().filter(|_| saved.is_none());
    if nla && let Some(id) = to_save.take() {
        crate::keychain::set(id, &password);
    }
    continuity
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .signed_in(&user, &password);

    let ds = result.desktop_size;
    let activation_factory = result.activation_factory;
    if !crate::remote::screen_fits(ds.width.into(), ds.height.into()) {
        return Err(crate::remote::too_large(ds.width.into(), ds.height.into()));
    }
    let mut image = DecodedImage::new(PixelFormat::BgrA32, ds.width, ds.height);
    remote
        .screen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .resize(ds.width as u32, ds.height as u32);
    remote.set_pointer(None, true);
    remote.set_active(true);
    let mut guard = ChannelGuard::new(&result.static_channels);
    let mut stage: ActiveStage = ActiveStageBuilder {
        static_channels: result.static_channels,
        user_channel_id: result.user_channel_id,
        io_channel_id: result.io_channel_id,
        message_channel_id: result.message_channel_id,
        share_id: result.share_id,
        compression_type: result.compression_type,
        enable_server_pointer: result.enable_server_pointer,
        pointer_software_rendering: result.pointer_software_rendering,
    }
    .build();
    let (mut reader, writer) = split_tokio_framed(framed);
    // Sent apart from everything else below, only while this waits.
    let uplink = Uplink::default();
    let mut sending = std::pin::pin!(uplink.send(writer.into_inner_no_leftover(), uplink::STALLED));
    let mut db = Database::new();
    let mut clip = ClipState::default();
    // Follow the pane: ask for a new size once it has held still for a tick.
    let follow = o.fits_pane() && o.follow_resize;
    let mut tick = tokio::time::interval(Duration::from_millis(400));
    let mut asked = (ds.width, ds.height, size.2);
    let mut pending: Option<(u16, u16, u32)> = None;
    use std::sync::atomic::Ordering;
    let mut typing = std::collections::VecDeque::<char>::new();
    let mut next = tokio::time::Instant::now();

    loop {
        let mut closing = false;
        let mut lane = Lane::Channels;
        let backlog = uplink.backlog();
        let outputs = tokio::select! {
            e = &mut sending => return Err(e),
            _ = uplink.below(if backlog < MAX_BACKLOG { MAX_AUDIO_BACKLOG } else { MAX_BACKLOG }),
                if backlog >= MAX_AUDIO_BACKLOG => continue,
            ev = clip_rx.recv_async(), if backlog < MAX_BACKLOG => {
                let Ok(ev) = ev else { continue };
                if matches!(ev, ClipEvent::Ready) {
                    lane = Lane::Offer;
                }
                clip.on_event(ev, o.clipboard, remote, &mut stage)?
            }
            msgs = dvc_rx.recv_async(), if backlog < MAX_AUDIO_BACKLOG => {
                let Ok(msgs) = msgs else { continue };
                frame_output(stage.encode_dvc_messages(msgs).map_err(|e| anyhow!("RDP: {e}"))?)
            }
            _ = tick.tick(), if follow => {
                let want = o.desktop_size(remote.pane());
                if want == asked {
                    pending = None;
                    Vec::new()
                } else if pending != Some(want) {
                    pending = Some(want);
                    Vec::new()
                } else {
                    match stage.encode_resize(u32::from(want.0), u32::from(want.1), Some(want.2), None) {
                        Some(Ok(frame)) => {
                            asked = want;
                            pending = None;
                            frame_output(frame)
                        }
                        Some(Err(e)) => {
                            tty.info(&tr!("RDP resize failed: {e}", e = e));
                            asked = want;
                            pending = None;
                            Vec::new()
                        }
                        // The display channel is not up yet: try again later.
                        None => Vec::new(),
                    }
                }
            }
            frame = reader.read_pdu(), if backlog < MAX_BACKLOG => {
                let received_at = reader.last_read_at();
                let (action, payload) = frame.map_err(|e| anyhow!("{}", tr!("connection: {e}", e = e)))?;
                // Before IronRDP keeps any of it: messages too large to join.
                let verdict = if action == ironrdp_pdu::Action::X224 {
                    guard.check(&payload)?
                } else {
                    Verdict::Pass
                };
                let payload: &[u8] = match &verdict {
                    Verdict::Pass => &payload,
                    Verdict::Drop => continue,
                    Verdict::Replace(frame) => frame,
                };
                stage.process(&mut image, action, payload, received_at).map_err(|e| anyhow!("RDP: {e}"))?
            }
            i = async {
                tokio::select! {
                    biased;
                    input = input.recv_async() => input.ok(),
                    _ = tokio::time::sleep_until(next), if !typing.is_empty() => typing.pop_front().map(|ch| {
                        let delay = if ch == '\n' { 25 } else { 10 };
                        next = tokio::time::Instant::now() + Duration::from_millis(delay);
                        Input::Text(ch.to_string())
                    }),
                }
            } => {
                let Some(i) = i else { break };
                lane = if matches!(i, Input::Clipboard(_)) { Lane::Offer } else { Lane::Input };
                let view_only = remote.view_only.load(Ordering::Acquire);
                if view_only || i == Input::CancelType {
                    typing.clear();
                }
                if typing.is_empty() && remote.typing_paste.swap(false, Ordering::AcqRel) {
                    remote.wake_view();
                }
                if (view_only && !i.passes_view_only()) || i == Input::CancelType {
                    continue;
                }
                remote.note_input(&i);
                if matches!(i, Input::Key { .. } | Input::Text(_) | Input::TypeText(_)) {
                    to_save = None;
                }
                if let Input::TypeText(text) = i {
                    typing = normalize_newlines(&text).chars().take(10_000).collect();
                    next = tokio::time::Instant::now() + Duration::from_millis(15);
                    remote.typing_paste.store(!typing.is_empty(), Ordering::Release);
                    remote.wake_view();
                    // ⇧⌘V: the Shift still held would turn its Enter into Shift+Enter.
                    let events = db.apply(
                        [Mod::Shift, Mod::Control, Mod::Alt, Mod::Win]
                            .map(|m| Operation::KeyReleased(Scancode::from_u16(mod_scancode(m)))),
                    );
                    if events.is_empty() {
                        continue;
                    }
                    stage.process_fastpath_input(&mut image, &events).map_err(|e| anyhow!("RDP: {e}"))?
                } else if i == Input::SyncCapsLock {
                    let Some(on) = remote.wanted_caps_lock() else { continue };
                    // RDP sends all four flags together. A Mac keypad types numbers.
                    let sync = ironrdp_input::synchronize_event(false, true, on, false);
                    stage.process_fastpath_input(&mut image, &[sync]).map_err(|e| anyhow!("RDP: {e}"))?
                } else if i == Input::Close {
                    closing = true;
                    stage.graceful_shutdown().map_err(|e| anyhow!("{e}"))?
                } else if let Input::Clipboard(text) = i {
                    clip.offer_local(text, o.clipboard, &mut stage)?
                } else {
                    let ops = operations(&i, &db, o);
                    let events = db.apply(ops);
                    if events.is_empty() {
                        Vec::new()
                    } else {
                        stage.process_fastpath_input(&mut image, &events).map_err(|e| anyhow!("RDP: {e}"))?
                    }
                }
            }
        };
        let mut dirty_rects = Vec::new();
        for out in outputs {
            match out {
                ActiveStageOutput::ResponseFrame(frame) if closing => uplink.push_urgent(frame),
                ActiveStageOutput::ResponseFrame(frame) => uplink.push(lane, frame),
                ActiveStageOutput::PointerDefault => remote.set_pointer(None, true),
                ActiveStageOutput::PointerHidden => remote.set_pointer(None, false),
                ActiveStageOutput::PointerBitmap(pointer) => {
                    let mut bgra = pointer.bitmap_data.clone();
                    for px in bgra.as_chunks_mut::<4>().0 {
                        px.swap(0, 2);
                    }
                    remote.set_pointer(
                        Some(crate::remote::RemoteCursor {
                            width: pointer.width.into(),
                            height: pointer.height.into(),
                            hot_x: pointer.hotspot_x.into(),
                            hot_y: pointer.hotspot_y.into(),
                            bgra,
                            generation: remote.cursor_gen.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1,
                        }),
                        false,
                    );
                }
                ActiveStageOutput::GraphicsUpdate(rect) => dirty_rects.push(rect),
                ActiveStageOutput::AutoReconnectCookie(cookie) => {
                    continuity.lock().unwrap_or_else(|e| e.into_inner()).cookie = Some(Cookie {
                        server: server_id.clone(),
                        fingerprint: fp.clone(),
                        cookie,
                    });
                }
                ActiveStageOutput::SaveSessionInfo { logon_complete: true } => {
                    continuity.lock().unwrap_or_else(|e| e.into_inner()).settle();
                    if let Some(id) = to_save.take() {
                        crate::keychain::set(id, &password);
                    }
                }
                ActiveStageOutput::AutoReconnectFailed => {
                    continuity.lock().unwrap_or_else(|e| e.into_inner()).cookie = None;
                    tty.info(tr!("The server didn't take the reconnection cookie: signing in again."));
                }
                ActiveStageOutput::ServerRedirection(pdu) => {
                    if let Some(r) = Redirect::from_pdu(&pdu, &host) {
                        if remote.link.up_for().is_some_and(|t| t >= SETTLED) {
                            continuity.lock().unwrap_or_else(|e| e.into_inner()).settle();
                        }
                        return Err(send_on(r));
                    }
                }
                ActiveStageOutput::Terminate(reason) => {
                    // The session is over: its cookie with it.
                    continuity.lock().unwrap_or_else(|e| e.into_inner()).cookie = None;
                    let msg = tr!("RDP session ended: {reason}", reason = reason);
                    if closing {
                        tty.info(&msg);
                        return Ok(());
                    }
                    return Err(anyhow::Error::new(SessionEnded(msg)));
                }
                ActiveStageOutput::DeactivateAll => {
                    // Deactivation-Reactivation: the server renegotiates the
                    // session (a resolution change, typically) on this same
                    // connection, and then carries on.
                    use ironrdp_connector::connection_activation::ConnectionActivationState as Activation;
                    let mut sequence = activation_factory.create();
                    let mut buf = ironrdp_pdu::ironrdp_core::WriteBuf::new();
                    let negotiating = tokio::time::timeout(Duration::from_secs(20), async {
                        loop {
                            let written =
                                ironrdp_tokio::single_sequence_step_read(&mut reader, &mut sequence, &mut buf)
                                    .await
                                    .map_err(|e| anyhow!("RDP: {e}"))?;
                            if written.size().is_some() {
                                uplink.push_urgent(buf.filled().to_vec());
                            }
                            if let Activation::Finalized {
                                desktop_size,
                                share_id,
                                static_channel_chunk_size,
                                enable_server_pointer,
                                pointer_software_rendering,
                                ..
                            } = sequence.connection_activation_state()
                            {
                                break Ok::<_, anyhow::Error>((
                                    desktop_size,
                                    share_id,
                                    static_channel_chunk_size,
                                    enable_server_pointer,
                                    pointer_software_rendering,
                                ));
                            }
                        }
                    });
                    let negotiated = tokio::select! {
                        e = &mut sending => return Err(e),
                        r = negotiating => r.map_err(|_| anyhow!("{}", tr!("timed out reactivating the RDP session")))??,
                    };
                    let (size, share_id, chunk_size, server_pointer, software_pointer) = negotiated;
                    if !stage.reactivate(
                        sequence.io_channel_id(),
                        sequence.user_channel_id(),
                        share_id,
                        server_pointer,
                        software_pointer,
                        chunk_size,
                    ) {
                        bail!(
                            "{}",
                            tr!("RDP: the server negotiated an invalid channel size on reactivation")
                        );
                    }
                    if !crate::remote::screen_fits(size.width.into(), size.height.into()) {
                        return Err(crate::remote::too_large(size.width.into(), size.height.into()));
                    }
                    image = DecodedImage::new(PixelFormat::BgrA32, size.width, size.height);
                    remote
                        .screen
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .resize(size.width as u32, size.height as u32);
                    dirty_rects.clear();
                    remote.forget_caps_lock();
                    remote.changed();
                }
                _ => {}
            }
        }
        if closing {
            // Say goodbye if it can be done right away.
            tokio::select! {
                _ = &mut sending => {}
                _ = tokio::time::timeout(Duration::from_secs(2), uplink.input_sent()) => {}
            }
            return Ok(());
        }
        if !dirty_rects.is_empty() {
            let mut s = remote.screen.lock().unwrap_or_else(|e| e.into_inner());
            let (w, h) = (image.width() as u32, image.height() as u32);
            let resized = s.width != w || s.height != h;
            if resized {
                s.resize(w, h);
            }
            let src = image.data();
            if src.len() == s.bgra.len() {
                let stride = (w as usize) * 4;
                if resized {
                    s.bgra.copy_from_slice(src);
                    for a in s.bgra.iter_mut().skip(3).step_by(4) {
                        *a = 255;
                    }
                } else {
                    for rect in dirty_rects {
                        let x0 = (rect.left as usize).min(w as usize);
                        let x1 = ((rect.right as usize) + 1).min(w as usize);
                        let y0 = (rect.top as usize).min(h as usize);
                        let y1 = ((rect.bottom as usize) + 1).min(h as usize);
                        if x0 >= x1 || y0 >= y1 {
                            continue;
                        }
                        for y in y0..y1 {
                            let start = y * stride + x0 * 4;
                            let end = y * stride + x1 * 4;
                            s.bgra[start..end].copy_from_slice(&src[start..end]);
                            for a in s.bgra[start..end].iter_mut().skip(3).step_by(4) {
                                *a = 255;
                            }
                        }
                    }
                }
            }
            drop(s);
            remote.changed();
        }
    }
    Ok(())
}

fn frame_output(frame: Vec<u8>) -> Vec<ActiveStageOutput> {
    if frame.is_empty() {
        Vec::new()
    } else {
        vec![ActiveStageOutput::ResponseFrame(frame)]
    }
}

/// Clipboard, sound, microphone, display control, shared folder and printer.
fn attach_channels(
    connector: &mut ClientConnector,
    o: &RdpOptions,
    remote: &Arc<Remote>,
    clip_tx: &flume::Sender<ClipEvent>,
    dvc_tx: &flume::Sender<Vec<SvcMessage>>,
) {
    let mut dvc = DrdynvcClient::new();
    if o.color_depth == 32 {
        // ActiveStage drains and composites the EGFX output into DecodedImage.
        // Without an AVC decoder IronRDP advertises only non-AVC capabilities.
        struct Graphics;
        impl ironrdp_egfx::client::GraphicsPipelineHandler for Graphics {}
        dvc = dvc.with_dynamic_channel(ironrdp_egfx::client::GraphicsPipelineClient::new(
            Box::new(Graphics),
            None,
        ));
    }
    if o.fits_pane() && o.follow_resize {
        dvc = dvc.with_dynamic_channel(DisplayControlClient::new(|_| Ok(Vec::new())));
    }
    if o.microphone {
        let tx = dvc_tx.clone();
        let uplink: ironrdp_rdpeai::client::DvcUplink = Box::new(move |_, messages| {
            tx.try_send(messages).map_err(|e| match e {
                flume::TrySendError::Full(_) => ironrdp_pdu::pdu_other_err!("AUDIO_INPUT uplink full"),
                flume::TrySendError::Disconnected(_) => ironrdp_pdu::pdu_other_err!("AUDIO_INPUT uplink closed"),
            })
        });
        let handler = ViewOnlyCaptureHandler {
            inner: ironrdp_rdpsnd_native::capture::RdpeaiCaptureBackend::new(),
            remote: remote.clone(),
        };
        dvc = dvc.with_dynamic_channel(ironrdp_rdpeai::client::RdpeaiClient::new(Box::new(handler), uplink));
    }
    connector.attach_static_channel(dvc);
    if o.clipboard != ClipboardMode::Off {
        connector.attach_static_channel(CliprdrClient::new(Box::new(ClipBackend::new(clip_tx.clone()))));
    }
    if o.audio {
        connector.attach_static_channel(ironrdp_rdpsnd::client::Rdpsnd::new(Box::new(
            ironrdp_rdpsnd_native::cpal::RdpsndBackend::new(),
        )));
    }
    // Windows only redirects sound when the device channel is there too.
    let folder = shared_folder(o);
    let mut backend = ironrdp_rdpdr_native::backend::NixRdpdrBackend::new(
        folder.as_ref().map(|(path, _)| path.clone()).unwrap_or_default(),
    );
    if o.printer {
        backend = backend.with_printer(PRINTER_ID, ironrdp_rdpdr_native::printer::PrintTarget::DefaultPrinter);
    }
    let mut rdpdr = ironrdp_rdpdr::Rdpdr::new(Box::new(backend), "Cefiro Terminal".into());
    if let Some((_, name)) = folder {
        rdpdr = rdpdr.with_drives(Some(vec![(DRIVE_ID, name)]));
    }
    if o.printer {
        rdpdr = rdpdr.with_printer(PRINTER_ID, tr!("Mac printer").into());
    }
    connector.attach_static_channel(rdpdr);
}

const DRIVE_ID: u32 = 1;
const PRINTER_ID: u32 = u32::MAX - 1;

/// The shared folder (absolute path, drive name), if set and present.
fn shared_folder(o: &RdpOptions) -> Option<(String, String)> {
    let raw = o.shared_folder.trim();
    if raw.is_empty() {
        return None;
    }
    let path = crate::ssh_config::expand_tilde(raw);
    if !path.is_dir() {
        return None;
    }
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().replace('\0', ""))
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| "Mac".into());
    Some((path.to_string_lossy().into_owned(), name))
}

/// Translate one input event into IronRDP operations. `db` knows which keys
/// are down on the remote.
fn operations(i: &Input, db: &Database, o: &RdpOptions) -> Vec<Operation> {
    let sc = |code: u16| Scancode::from_u16(code);
    let shift = sc(mod_scancode(Mod::Shift));
    match i {
        Input::Mouse { x, y, buttons } => {
            let mut ops = vec![Operation::MouseMove(MousePosition { x: *x, y: *y })];
            // Left-handed: the Mac's left button is the remote's right one.
            let buttons = if o.swap_mouse_buttons {
                (buttons & !0b101) | ((buttons & 1) << 2) | ((buttons & 4) >> 2)
            } else {
                *buttons
            };
            for (bit, b) in [
                (1u8, MouseButton::Left),
                (2, MouseButton::Middle),
                (4, MouseButton::Right),
            ] {
                ops.push(if buttons & bit != 0 {
                    Operation::MouseButtonPressed(b)
                } else {
                    Operation::MouseButtonReleased(b)
                });
            }
            ops
        }
        Input::Wheel { x, y, dy, dx } => {
            let mut ops = vec![Operation::MouseMove(MousePosition { x: *x, y: *y })];
            // An event holds up to two notches: one each, as a mouse sends them.
            for (notches, is_vertical) in [(*dy, true), (*dx, false)] {
                let notch = Operation::WheelRotations(WheelRotations {
                    is_vertical,
                    rotation_units: 120 * notches.signum() as i16,
                });
                ops.extend(std::iter::repeat_n(
                    notch,
                    notches.unsigned_abs().min(MAX_NOTCHES) as usize,
                ));
            }
            ops
        }
        Input::Key { key, code, down } => {
            let Some(stroke) = rdp_stroke(key, *code, o.keyboard_layout) else {
                return Vec::new();
            };
            let key = sc(stroke.code);
            if !down {
                return vec![Operation::KeyReleased(key)];
            }
            // The server's layout may need Shift for a symbol the Mac's
            // doesn't, or the other way around.
            let held = db.is_key_pressed(shift);
            match stroke.shift {
                Some(true) if !held => vec![
                    Operation::KeyPressed(shift),
                    Operation::KeyPressed(key),
                    Operation::KeyReleased(shift),
                ],
                Some(false) if held => vec![
                    Operation::KeyReleased(shift),
                    Operation::KeyPressed(key),
                    Operation::KeyPressed(shift),
                ],
                _ => vec![Operation::KeyPressed(key)],
            }
        }
        Input::Modifier { which, down } => {
            let code = sc(mod_scancode(*which));
            vec![if *down {
                Operation::KeyPressed(code)
            } else {
                Operation::KeyReleased(code)
            }]
        }
        Input::Text(t) | Input::TypeText(t) => normalize_newlines(t)
            .chars()
            .flat_map(|c| {
                if c == '\n' {
                    [Operation::KeyPressed(sc(0x1c)), Operation::KeyReleased(sc(0x1c))]
                } else {
                    [Operation::UnicodeKeyPressed(c), Operation::UnicodeKeyReleased(c)]
                }
            })
            .collect(),
        Input::CtrlAltDel => vec![
            Operation::KeyPressed(sc(mod_scancode(crate::remote::Mod::Control))),
            Operation::KeyPressed(sc(mod_scancode(crate::remote::Mod::Alt))),
            Operation::KeyPressed(sc(0xe053)),
            Operation::KeyReleased(sc(0xe053)),
            Operation::KeyReleased(sc(mod_scancode(crate::remote::Mod::Alt))),
            Operation::KeyReleased(sc(mod_scancode(crate::remote::Mod::Control))),
        ],
        Input::SyncCapsLock | Input::CancelType | Input::Clipboard(_) | Input::Close => Vec::new(),
    }
}

/// Wheel notches sent for one scroll event of the Mac, however fast.
const MAX_NOTCHES: u32 = 20;

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_to_operations() {
        let db = Database::new();
        let o = RdpOptions::default();
        let ops = operations(&Input::Text("ñA\n".into()), &db, &o);
        assert_eq!(ops.len(), 6);
        assert!(matches!(ops[0], Operation::UnicodeKeyPressed('ñ')));
        assert!(matches!(ops[4], Operation::KeyPressed(_)));
        let ops = operations(
            &Input::Key {
                key: "left".into(),
                code: None,
                down: true,
            },
            &db,
            &o,
        );
        assert!(matches!(ops.as_slice(), [Operation::KeyPressed(sc)] if *sc == Scancode::from_u16(0xe04b)));
        assert_eq!(fingerprint(b"x").len(), 32 * 3 - 1);
    }

    /// ⌃/ from a US Mac on a Spanish Windows, where it is Shift+7, and ⌃⇧7
    /// from a Spanish Mac on a US one, where it has a key of its own.
    #[test]
    fn shift_follows_the_server_layout() {
        use Operation::{KeyPressed, KeyReleased};
        let sc = Scancode::from_u16;
        let slash = |down| Input::Key {
            key: "/".into(),
            code: None,
            down,
        };
        let on = |keyboard_layout| RdpOptions {
            keyboard_layout,
            ..Default::default()
        };
        let mut db = Database::new();
        let ops = operations(&slash(true), &db, &on(0x040A));
        assert!(matches!(ops.as_slice(), [KeyPressed(a), KeyPressed(b), KeyReleased(c)]
                if *a == sc(0x2a) && *b == sc(0x08) && *c == sc(0x2a)));
        assert!(matches!(operations(&slash(false), &db, &on(0x040A)).as_slice(), [KeyReleased(k)] if *k == sc(0x08)));
        db.apply([KeyPressed(sc(0x2a))]);
        assert!(matches!(operations(&slash(true), &db, &on(0x040A)).as_slice(), [KeyPressed(k)] if *k == sc(0x08)));
        let ops = operations(&slash(true), &db, &on(0x0409));
        assert!(matches!(ops.as_slice(), [KeyReleased(a), KeyPressed(b), KeyPressed(c)]
                if *a == sc(0x2a) && *b == sc(0x35) && *c == sc(0x2a)));
    }

    /// Left-handed mouse: the left button reaches the remote as the right one.
    #[test]
    fn swapped_buttons() {
        let db = Database::new();
        let o = RdpOptions {
            swap_mouse_buttons: true,
            ..Default::default()
        };
        let ops = operations(&Input::Mouse { x: 1, y: 1, buttons: 1 }, &db, &o);
        assert!(
            ops.iter()
                .any(|o| matches!(o, Operation::MouseButtonPressed(MouseButton::Right)))
        );
        assert!(
            ops.iter()
                .any(|o| matches!(o, Operation::MouseButtonReleased(MouseButton::Left)))
        );
    }

    #[test]
    fn desktop_size_options() {
        let mut o = RdpOptions::default();
        // Fit the pane, Retina: device pixels and the display's scale.
        assert_eq!(o.desktop_size((800.0, 600.0, 2.0)), (1600, 1200, 200));
        // Without Retina: points, 100 %.
        o.retina = false;
        assert_eq!(o.desktop_size((800.0, 600.0, 2.0)), (800, 600, 100));
        // A fixed size wins over the pane; width is kept even.
        o.width = 1921;
        o.height = 1080;
        o.scale = 150;
        assert_eq!(o.desktop_size((800.0, 600.0, 2.0)), (1920, 1080, 150));
        assert!(!o.fits_pane());
    }

    /// Old profiles without options get the defaults.
    #[test]
    fn options_default_from_old_profiles() {
        let t: RdpTarget = toml::from_str("host = \"w\"\nport = 3389\n").unwrap();
        assert_eq!(t.options, RdpOptions::default());
        let o: RdpOptions = toml::from_str("clipboard = \"to-local\"\n").unwrap();
        assert_eq!(o.clipboard, ClipboardMode::ToLocal);
        assert!(o.audio);
    }

    #[test]
    fn speed_presets() {
        let mut o = RdpOptions::default();
        o.apply_speed(LinkSpeed::Slow);
        assert!(!o.wallpaper && !o.font_smoothing && o.compression);
        o.apply_speed(LinkSpeed::Lan);
        assert!(o.wallpaper && o.font_smoothing && !o.compression);
        let f = o.performance_flags();
        assert!(f.contains(PerformanceFlags::ENABLE_FONT_SMOOTHING));
        assert!(!f.contains(PerformanceFlags::DISABLE_WALLPAPER));
    }

    #[test]
    fn extract_spki_public_key_parses_v1_and_v3_certs() {
        fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
            let mut out = vec![tag];
            if body.len() < 0x80 {
                out.push(body.len() as u8);
            } else {
                out.extend([0x81, body.len() as u8]);
            }
            out.extend_from_slice(body);
            out
        }
        let key_bytes = [0x04u8, 0xaa, 0xbb, 0xcc, 0xdd];
        let mut bit_string = vec![0u8];
        bit_string.extend_from_slice(&key_bytes);
        let spki = tlv(0x30, &[tlv(0x30, &[]), tlv(0x03, &bit_string)].concat());
        let build = |with_version: bool, bad_unused: bool| {
            let mut tbs = Vec::new();
            if with_version {
                tbs.extend(tlv(0xa0, &tlv(0x02, &[2])));
            }
            for _ in 0..5 {
                tbs.extend(tlv(0x30, &[]));
            }
            if bad_unused {
                let mut bad = vec![1u8];
                bad.extend_from_slice(&key_bytes);
                tbs.extend(tlv(0x30, &[tlv(0x30, &[]), tlv(0x03, &bad)].concat()));
            } else {
                tbs.extend_from_slice(&spki);
            }
            tlv(0x30, &tlv(0x30, &tbs))
        };
        assert_eq!(extract_spki_public_key(&build(true, false)), Some(key_bytes.as_slice()));
        assert_eq!(
            extract_spki_public_key(&build(false, false)),
            Some(key_bytes.as_slice())
        );
        assert_eq!(extract_spki_public_key(&build(true, true)), None);
        assert_eq!(extract_spki_public_key(&[0x30, 0x01]), None);
    }

    /// X.509 v1, as some servers sign their own, for a P-256 key.
    const V1_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBFDCBuwIJAO/JuHf0VgjSMAkGByqGSM49BAEwEjEQMA4GA1UEAwwHdjEudGVz
dDAgFw0yNjEyMjExMTI3MTBaGA8yMTI2MTEyNzExMjcxMFowEjEQMA4GA1UEAwwH
djEudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABDPX/gH7e2WD9wyyS3Lx
wIiPvDkHaigBDWG+cp9fmrPIAe7hWKzB35WnSjTDPF7YqCNRSaoEIAoImyNRizAI
pq4wCQYHKoZIzj0EAQNJADBGAiEAsi0N+AzLADPlg83wZVHIDhvDjPdqky5n1K5y
pCiRNWkCIQD5HpWQTvHzH1SLLkHihHhrtLvuILqeyHsH/bnUPhpj7Q==
-----END CERTIFICATE-----
";
    const V1_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQglEujt6Fe/Mkzjf5e
DplYL9aR4zin/ngTrvr1r3rvhjuhRANCAAQz1/4B+3tlg/cMskty8cCIj7w5B2oo
AQ1hvnKfX5qzyAHu4Viswd+Vp0o0wzxe2KgjUUmqBCAKCJsjUYswCKau
-----END PRIVATE KEY-----
";
    /// 1024-bit RSA.
    const SHORT_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBozCCAQwCCQCXOKDcBJwm4zANBgkqhkiG9w0BAQsFADAVMRMwEQYDVQQDDApz
aG9ydC50ZXN0MCAXDTI2MTIyMTExMjcxMFoYDzIxMjYxMTI3MTEyNzEwWjAVMRMw
EQYDVQQDDApzaG9ydC50ZXN0MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDv
Aho4/e46vb178SnFm7bqSnx78COLQNe81ukT7Au0rSp39KzfOG7VmXRDIPD0D7Uh
1SiAebENo6JXu0/3JABSg69ax2jzmFwb3blT6sPNGk/QY0bs7tGmbdUggDz6ro0/
CyMLicTCCNoYl7Q4delyMRlAsCwZj2NysRYqBe6ZYQIDAQABMA0GCSqGSIb3DQEB
CwUAA4GBAJgyurKIeK4AyMaVz/at4gYIhQyRANgYAt4ggWCKS18AtM1LorSUvH0R
htAAH1KR9bU3WmQCy5zWpsAL0Ieb+H02sOQp2CCM+ToLrUz4wyabSirFXoqv6gw/
vjTQ2I9gp12nhHRwtQ4tjdkF7xWRRaLyZyz28ZFj8VV/NGAtshKf
-----END CERTIFICATE-----
";

    fn der(pem: &str) -> rustls::pki_types::CertificateDer<'static> {
        use rustls::pki_types::pem::PemObject;
        rustls::pki_types::CertificateDer::from_pem_slice(pem.as_bytes()).unwrap()
    }

    /// What is pinned is the key: a certificate webpki can't read still works,
    /// and only for the server that has its key.
    #[test]
    fn servers_with_old_certificates_connect() {
        use rustls::pki_types::pem::PemObject;
        #[derive(Debug)]
        struct Fixed(Arc<rustls::sign::CertifiedKey>);
        impl rustls::server::ResolvesServerCert for Fixed {
            fn resolve(&self, _: rustls::server::ClientHello<'_>) -> Option<Arc<rustls::sign::CertifiedKey>> {
                Some(self.0.clone())
            }
        }
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let private = rustls::pki_types::PrivateKeyDer::from_pem_slice(V1_KEY.as_bytes()).unwrap();
        let mine = provider.key_provider.load_private_key(private).unwrap();
        let other = rustls::pki_types::PrivateKeyDer::from_pem_slice(
            "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgKM2CMWTxTEQj6rSF
q17an2sQ38Oej5YfewvgtTysDpOhRANCAASGRLnPe77d/AOapd1i5LGYU/OJVtRY
avNSgBvtGfZ8gAyvrdTXg9mhaqbRLc36jHhx9/d/SwgPdRNct8zWY7h9
-----END PRIVATE KEY-----
"
            .as_bytes(),
        )
        .unwrap();
        let other = provider.key_provider.load_private_key(other).unwrap();
        for (version, name) in [
            (&rustls::version::TLS12, "TLS 1.2"),
            (&rustls::version::TLS13, "TLS 1.3"),
        ] {
            for (key, good) in [(&mine, true), (&other, false)] {
                let cert = Arc::new(rustls::sign::CertifiedKey::new(vec![der(V1_CERT)], key.clone()));
                let cfg = rustls::ServerConfig::builder_with_provider(provider.clone())
                    .with_protocol_versions(&[version])
                    .unwrap()
                    .with_no_client_auth()
                    .with_cert_resolver(Arc::new(Fixed(cert)));
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
                runtime().block_on(async {
                    let (a, b) = tokio::io::duplex(1 << 16);
                    let server = tokio::spawn(async move { acceptor.accept(b).await.map(|_| ()) });
                    let r = upgrade_tls(a, "v1.test").await;
                    if good {
                        let (tls, pinned) = r.unwrap();
                        assert_eq!(tls_version(tls.get_ref().1), name);
                        assert_eq!(pinned, extract_spki_public_key(&der(V1_CERT)).unwrap());
                    } else {
                        assert!(r.is_err(), "{name}: another key's signature was taken");
                    }
                    let _ = server.await;
                });
            }
        }
    }

    #[test]
    fn short_rsa_keys_are_refused_saying_so() {
        use rustls::client::danger::ServerCertVerifier;
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let verifier = RdpTofuVerifier::new(provider.signature_verification_algorithms);
        let check = |pem: &str| {
            verifier.verify_server_cert(
                &der(pem),
                &[],
                &"short.test".try_into().unwrap(),
                &[],
                rustls::pki_types::UnixTime::now(),
            )
        };
        assert!(check(V1_CERT).is_ok());
        assert!(check(SHORT_CERT).is_err());
        let why = verifier.refused.lock().unwrap().take().unwrap();
        assert!(why.contains("1024-bit"), "{why}");
    }

    #[test]
    fn rdp_tofu_verifier_rejects_invalid_tls_signatures() {
        use rustls::client::danger::ServerCertVerifier;
        use rustls::pki_types::CertificateDer;
        use rustls::{DigitallySignedStruct, SignatureScheme};

        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let verifier = RdpTofuVerifier::new(provider.signature_verification_algorithms);
        let bogus_cert = CertificateDer::from(vec![0x30, 0x03, 0x02, 0x01, 0x01]);
        use rustls::internal::msgs::codec::{Codec, Reader};
        let mut raw = Vec::with_capacity(68);
        raw.extend_from_slice(&u16::from(SignatureScheme::ED25519).to_be_bytes());
        raw.extend_from_slice(&64u16.to_be_bytes());
        raw.extend_from_slice(&[0u8; 64]);
        let dss = DigitallySignedStruct::read(&mut Reader::init(&raw)).unwrap();
        assert!(
            verifier
                .verify_tls12_signature(b"handshake", &bogus_cert, &dss)
                .is_err()
        );
        assert!(
            verifier
                .verify_tls13_signature(b"handshake", &bogus_cert, &dss)
                .is_err()
        );
    }

    #[test]
    fn graphics_pipeline_requires_full_color_and_separate_pointer() {
        for color_depth in [15, 16, 24, 32] {
            let opts = RdpOptions {
                color_depth,
                ..Default::default()
            };
            let cfg = config("u".into(), "p".into(), None, (1280, 720, 100), &opts, true);
            // With NLA the server has the password already; without, it has
            // to be told to sign in with it.
            assert!(!cfg.autologon);
            assert!(config("u".into(), "p".into(), None, (1280, 720, 100), &opts, false).autologon);
            assert!(!config("u".into(), String::new(), None, (1280, 720, 100), &opts, false).autologon);
            assert_eq!(cfg.support_dyn_vc_gfx_protocol, color_depth == 32);
            assert!(cfg.enable_server_pointer && !cfg.pointer_software_rendering);
        }
    }

    #[test]
    fn a_server_without_nla_is_recognized() {
        use ironrdp_connector::ConnectorErrorKind as Kind;
        use ironrdp_pdu::nego::FailureCode;
        assert!(lacks_nla(&Kind::Negotiation(
            FailureCode::SSL_REQUIRED_BY_SERVER.into()
        )));
        assert!(!lacks_nla(&Kind::Negotiation(
            FailureCode::SSL_CERT_NOT_ON_SERVER.into()
        )));
        assert!(!lacks_nla(&Kind::AccessDenied));
        // The connector's own answer to a server that picks another protocol,
        // so a change in its wording does not go unnoticed.
        use ironrdp_connector::{ClientConnector, ClientConnectorState, Sequence as _};
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let cfg = config(
            "u".into(),
            "p".into(),
            None,
            (1280, 720, 100),
            &RdpOptions::default(),
            true,
        );
        let mut connector = ClientConnector::new(cfg, addr);
        connector.state = ClientConnectorState::ConnectionInitiationWaitConfirm {
            requested_protocol: ironrdp_pdu::nego::SecurityProtocol::HYBRID,
        };
        let confirm = ironrdp_pdu::ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(
            ironrdp_pdu::nego::ConnectionConfirm::Response {
                flags: ironrdp_pdu::nego::ResponseFlags::empty(),
                protocol: ironrdp_pdu::nego::SecurityProtocol::empty(),
            },
        ))
        .unwrap();
        let err = connector.step(&confirm, None, &mut Default::default()).unwrap_err();
        assert!(lacks_nla(err.kind()), "{err}");
    }

    #[test]
    fn nla_is_always_offered_and_the_old_rdp_security_never() {
        let opts = RdpOptions::default();
        assert!(!opts.require_nla);
        for nla_only in [true, false] {
            let cfg = config("u".into(), "p".into(), None, (1280, 720, 100), &opts, nla_only);
            assert_eq!(cfg.enable_tls, !nla_only);
            assert!(cfg.enable_credssp && !cfg.enable_standard_rdp_security);
        }
    }

    #[test]
    fn encryption_label_follows_the_negotiated_protocol() {
        use ironrdp_connector::{ClientConnector, ClientConnectorState, Sequence as _};
        use ironrdp_pdu::nego::{ConnectionConfirm, ResponseFlags, SecurityProtocol};

        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 0));
        let offered = SecurityProtocol::SSL | SecurityProtocol::HYBRID | SecurityProtocol::HYBRID_EX;
        for (selected, expect_nla, expect_label) in [
            (SecurityProtocol::HYBRID, true, "TLS 1.3 · NLA"),
            (SecurityProtocol::HYBRID_EX, true, "TLS 1.3 · NLA"),
            (SecurityProtocol::SSL, false, "TLS 1.3"),
        ] {
            let cfg = config(
                "u".into(),
                "p".into(),
                None,
                (1280, 720, 100),
                &RdpOptions::default(),
                false,
            );
            let mut connector = ClientConnector::new(cfg, addr);
            connector.state = ClientConnectorState::ConnectionInitiationWaitConfirm {
                requested_protocol: offered,
            };
            let confirm =
                ironrdp_pdu::ironrdp_core::encode_vec(&ironrdp_pdu::x224::X224(ConnectionConfirm::Response {
                    flags: ResponseFlags::empty(),
                    protocol: selected,
                }))
                .unwrap();
            connector.step(&confirm, None, &mut Default::default()).unwrap();
            connector.mark_security_upgrade_as_done();
            assert_eq!(connector.should_perform_credssp(), expect_nla);
            assert_eq!(
                encryption_label("TLS 1.3", connector.should_perform_credssp()),
                expect_label
            );
        }
    }

    /// A server that only does TLS, like xrdp: the answers to a client that
    /// offers NLA alone are the two it gives, depending on its settings.
    #[test]
    fn a_server_without_nla_is_tried_again_over_tls() {
        use ironrdp_pdu::nego::{ConnectionConfirm, ConnectionRequest, FailureCode, ResponseFlags, SecurityProtocol};
        use ironrdp_pdu::{ironrdp_core, x224::X224};
        use std::io::{Read, Write};

        let read_offer = |sock: &mut std::net::TcpStream| {
            let mut head = [0u8; 4];
            sock.read_exact(&mut head).unwrap();
            let mut pdu = head.to_vec();
            pdu.resize(usize::from(u16::from_be_bytes([head[2], head[3]])), 0);
            sock.read_exact(&mut pdu[4..]).unwrap();
            ironrdp_core::decode::<X224<ConnectionRequest>>(&pdu)
                .unwrap()
                .0
                .protocol
        };
        let confirm = |protocol| ConnectionConfirm::Response {
            flags: ResponseFlags::empty(),
            protocol,
        };
        let refusals = [
            confirm(SecurityProtocol::empty()),
            ConnectionConfirm::Failure {
                code: FailureCode::SSL_REQUIRED_BY_SERVER,
            },
        ];
        for (refusal, require_nla) in refusals.into_iter().flat_map(|r| [(r.clone(), false), (r, true)]) {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let target = RdpTarget {
                host: "127.0.0.1".into(),
                port,
                user: "ana".into(),
                options: RdpOptions {
                    require_nla,
                    ..Default::default()
                },
                ..Default::default()
            };
            let s = connect_session(target);
            let wait = |what: &str| {
                let start = std::time::Instant::now();
                while !s.screen_text().contains(what) {
                    assert!(start.elapsed() < Duration::from_secs(15), "{what}: {}", s.screen_text());
                    std::thread::sleep(Duration::from_millis(20));
                }
            };
            wait("Password for ana");
            s.write(b"s3cr3t\r".to_vec());

            let (mut sock, _) = listener.accept().unwrap();
            assert!(!read_offer(&mut sock).intersects(SecurityProtocol::SSL));
            sock.write_all(&ironrdp_core::encode_vec(&X224(refusal)).unwrap())
                .unwrap();
            drop(sock);
            if require_nla {
                wait("Require NLA");
                listener.set_nonblocking(true).unwrap();
                assert!(listener.accept().is_err(), "it must not connect again");
                continue;
            }
            let (mut sock, _) = listener.accept().unwrap();
            let offer = read_offer(&mut sock);
            assert!(
                offer.contains(SecurityProtocol::SSL | SecurityProtocol::HYBRID),
                "{offer}"
            );
            sock.write_all(&ironrdp_core::encode_vec(&X224(confirm(SecurityProtocol::SSL))).unwrap())
                .unwrap();
            // Next comes the TLS handshake, not the password.
            let mut hello = [0u8; 3];
            sock.read_exact(&mut hello).unwrap();
            assert_eq!(hello[..2], [0x16, 0x03]);
        }
    }

    fn redirection(session_id: u32) -> ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu {
        ironrdp_pdu::rdp::server_redirection::ServerRedirectionPdu {
            session_id,
            flags: ironrdp_pdu::rdp::server_redirection::ServerRedirectionFlags::empty(),
            target_net_address: None,
            load_balance_info: None,
            username: None,
            domain: None,
            password: None,
            target_fqdn: None,
            target_netbios_name: None,
            tsv_url: None,
            redirection_guid: None,
            target_certificate: None,
            target_net_addresses: None,
        }
    }

    /// W6.7: where a Server Redirection PDU sends the pane. The FQDN first
    /// (what `rdp_known_hosts` and the certificate name), then the
    /// addresses, the NetBIOS name, and else the same server with the
    /// routing token; an informational one is not followed.
    #[test]
    fn redirection_destination_and_routing_token() {
        use ironrdp_pdu::rdp::server_redirection::ServerRedirectionFlags as F;
        let mut pdu = redirection(7);
        pdu.target_net_address = Some("10.0.0.21\0".into());
        pdu.target_net_addresses = Some(vec!["10.0.0.22".into()]);
        pdu.target_netbios_name = Some("SH02".into());
        pdu.target_fqdn = Some("sh02.corp.example".into());
        pdu.load_balance_info = Some(b"Cookie: msts=3640205228.15629.0000\r\n".to_vec());
        pdu.password = Some(vec![1, 2, 3]);
        let r = super::Redirect::from_pdu(&pdu, "broker").unwrap();
        assert_eq!(r.host, "sh02.corp.example");
        assert_eq!(r.session_id, 7);
        assert_eq!(r.routing_token.as_deref(), Some("Cookie: msts=3640205228.15629.0000"));
        assert_eq!(r.password_cookie, Some(vec![1, 2, 3]));

        pdu.target_fqdn = Some("  ".into());
        assert_eq!(super::Redirect::from_pdu(&pdu, "broker").unwrap().host, "10.0.0.21");
        pdu.target_net_address = None;
        assert_eq!(super::Redirect::from_pdu(&pdu, "broker").unwrap().host, "10.0.0.22");
        pdu.target_net_addresses = None;
        assert_eq!(super::Redirect::from_pdu(&pdu, "broker").unwrap().host, "SH02");
        pdu.target_netbios_name = Some("bad\nname".into());
        assert_eq!(super::Redirect::from_pdu(&pdu, "broker").unwrap().host, "broker");

        // RDSTLS's encrypted password is not a Client Info cookie.
        pdu.flags = F::PASSWORD_IS_PK_ENCRYPTED;
        assert_eq!(super::Redirect::from_pdu(&pdu, "broker").unwrap().password_cookie, None);
        // A token that isn't text can't travel as the X.224 cookie.
        pdu.load_balance_info = Some(vec![0xff, 0xfe, b'\r', b'\n']);
        assert_eq!(super::Redirect::from_pdu(&pdu, "broker").unwrap().routing_token, None);
        pdu.flags = F::NO_REDIRECT;
        assert_eq!(super::Redirect::from_pdu(&pdu, "broker"), None);
    }

    /// The routing token goes in the first packet to the session host.
    #[test]
    fn redirected_connection_sends_the_routing_token() {
        use ironrdp_connector::Sequence;
        let r = super::Redirect {
            host: "sh02".into(),
            routing_token: Some("Cookie: msts=3640205228.15629.0000".into()),
            session_id: 7,
            password_cookie: None,
        };
        let config = super::config(
            "ana".into(),
            "x".into(),
            None,
            (1024, 768, 100),
            &super::RdpOptions::default(),
            true,
        );
        let mut c = super::with_redirect(
            ironrdp_connector::ClientConnector::new(config, std::net::SocketAddr::from(([127, 0, 0, 1], 0))),
            Some(&r),
        );
        let mut buf = ironrdp_pdu::ironrdp_core::WriteBuf::new();
        c.step_no_input(&mut buf).unwrap();
        let sent = buf.filled();
        let token = b"Cookie: msts=3640205228.15629.0000\r\n";
        assert!(sent.windows(token.len()).any(|w| w == token), "{sent:?}");
    }

    /// The reconnection cookie only goes back to the server that issued it,
    /// with the same key; redirections stop after a few in a row.
    #[test]
    fn reconnection_cookie_and_redirect_limit() {
        let cookie = ironrdp_pdu::rdp::session_info::ServerAutoReconnect {
            logon_id: 3,
            random_bits: [9; 16],
        };
        let mut c = super::Continuity {
            cookie: Some(super::Cookie {
                server: "gw/a/sh02:3389".into(),
                fingerprint: "aa".into(),
                cookie: cookie.clone(),
            }),
            ..Default::default()
        };
        assert_eq!(c.cookie_for("gw/a/sh02:3389", "aa"), Some(cookie));
        assert_eq!(c.cookie_for("gw/a/sh02:3389", "bb"), None);
        assert_eq!(c.cookie_for("sh02:3389", "aa"), None);
        assert_eq!(c.cookie_for("gw/a/broker:3389", "aa"), None);

        let to = super::Redirect {
            host: "sh02".into(),
            routing_token: None,
            session_id: 1,
            password_cookie: None,
        };
        for _ in 0..super::MAX_REDIRECTS {
            assert!(c.follow(to.clone()));
        }
        assert!(!c.follow(to.clone()));
        assert_eq!(c.redirect, None);
        assert!(c.follow(to.clone()));

        // A broker that signs the user in each time before sending them on
        // is still going round in circles; a desktop they used isn't.
        c.settle();
        for _ in 0..super::MAX_REDIRECTS {
            assert!(c.follow(to.clone()));
            c.signed_in("ana", "x");
        }
        assert!(!c.follow(to.clone()));
        for _ in 0..=super::MAX_REDIRECTS {
            assert!(c.follow(to.clone()));
            c.settle();
        }
    }

    /// Fast scrolling: every notch arrives, in events that hold it (the wire
    /// has 9 bits), up to a cap.
    #[test]
    fn fast_scrolling_sends_every_notch() {
        use ironrdp_pdu::input::fast_path::FastPathInputEvent;
        use ironrdp_pdu::input::mouse::PointerFlags;
        let sent = |dy, dx| {
            let mut db = Database::new();
            let wheel = Input::Wheel { x: 5, y: 6, dy, dx };
            let events = db.apply(operations(&wheel, &db, &RdpOptions::default()));
            let (mut vertical, mut horizontal) = (0, 0);
            for e in &events {
                let bytes = ironrdp_pdu::ironrdp_core::encode_vec(e).unwrap();
                let FastPathInputEvent::MouseEvent(m) = ironrdp_pdu::ironrdp_core::decode(&bytes).unwrap() else {
                    panic!("{e:?}");
                };
                let units = i32::from(m.number_of_wheel_rotation_units);
                if m.flags.contains(PointerFlags::VERTICAL_WHEEL) {
                    vertical += units;
                } else if m.flags.contains(PointerFlags::HORIZONTAL_WHEEL) {
                    horizontal += units;
                }
            }
            (vertical, horizontal)
        };
        assert_eq!(sent(1, 0), (120, 0));
        assert_eq!(sent(-7, 3), (-840, 360));
        assert_eq!(sent(0, -5), (0, -600));
        assert_eq!(sent(i32::MIN, i32::MAX), (-2400, 2400));
    }

    /// What was trusted can't be read: nobody is trusted, nobody is asked,
    /// and the file stays as it was. Only a file that isn't there is empty.
    #[test]
    fn unreadable_known_hosts_refuse_the_connection() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-badkh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rdp_known_hosts");
        assert_eq!(pinned_at(path.clone(), "h:3389").unwrap(), None);
        let damaged = b"h:3389 aa\n\xff\xfe\n";
        std::fs::write(&path, damaged).unwrap();
        let e = pinned_at(path.clone(), "h:3389").unwrap_err();
        assert!(e.to_string().contains("rdp_known_hosts"), "{e}");
        assert!(remember_in(KeyStore::Rdp, &path, "other:3389", "bb").is_err());
        let (screen, shown) = flume::unbounded();
        let (_keys, keys) = flume::unbounded();
        let tty = Tty::new(screen, keys);
        let check = |store, port| {
            let r = check_key_at(store, path.clone(), &tty, None, ("h", port), b"key");
            runtime().block_on(async { tokio::time::timeout(Duration::from_secs(2), r).await.unwrap() })
        };
        for (store, port) in [(KeyStore::Rdp, 3389), (KeyStore::Vnc, 5900)] {
            assert!(check(store, port).is_err());
        }
        assert!(shown.is_empty(), "nothing to ask");
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A key that can't be saved isn't taken as saved: the user accepted it,
    /// so the connection goes on, but it says the key was not remembered.
    #[cfg(unix)]
    #[test]
    fn a_key_that_cannot_be_saved_is_not_remembered() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-rokh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("rdp_known_hosts");
        std::fs::write(&path, "old:3389 aa\n").unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500)).unwrap();
        let restore = || std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
        // Nothing stops the administrator from writing there.
        if std::fs::write(dir.join("probe"), b"").is_ok() {
            let _ = restore();
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        assert!(matches!(
            remember_in(KeyStore::Rdp, &path, "h:3389", "bb"),
            Err(NotSaved::Unwritable(_))
        ));
        // Another key for a server already there is still a refusal.
        assert!(matches!(
            remember_in(KeyStore::Rdp, &path, "old:3389", "bb"),
            Err(NotSaved::Refused(_))
        ));
        let (screen, shown) = flume::unbounded();
        let (keys_tx, keys) = flume::unbounded();
        let tty = Tty::new(screen, keys);
        keys_tx.send(b"yes\r".to_vec()).unwrap();
        let r = check_key_at(KeyStore::Rdp, path.clone(), &tty, None, ("h", 3389), b"key");
        runtime()
            .block_on(async { tokio::time::timeout(Duration::from_secs(2), r).await.unwrap() })
            .expect("accepted for this connection");
        let said = String::from_utf8_lossy(&shown.drain().flatten().collect::<Vec<u8>>()).into_owned();
        assert!(said.contains("rdp_known_hosts"), "{said}");
        restore().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "old:3389 aa\n");
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1, "no temporary file left");
        // Once the folder can be written, the same answer saves the key.
        keys_tx.send(b"yes\r".to_vec()).unwrap();
        let r = check_key_at(KeyStore::Rdp, path.clone(), &tty, None, ("h", 3389), b"key");
        runtime()
            .block_on(async { tokio::time::timeout(Duration::from_secs(2), r).await.unwrap() })
            .unwrap();
        assert_eq!(
            lookup_known(&std::fs::read_to_string(&path).unwrap(), "h:3389"),
            Some(fingerprint(b"key"))
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// Against a real RDP server process (IronRDP's server, NLA):
/// CEFIRO_TERMINAL_RDP_SERVER="<binary> <cert.pem> <key.pem>".
#[cfg(test)]
mod real {
    use std::io::BufRead;
    use std::time::{Duration, Instant};

    use super::{RdpTarget, connect_session};
    use crate::remote::{Input, Mod};
    use crate::session::Session;

    fn screen(s: &Session) -> String {
        s.screen_text()
    }

    fn wait(s: &Session, needle: &str) {
        let start = Instant::now();
        while !screen(s).contains(needle) {
            assert!(
                start.elapsed() < Duration::from_secs(15),
                "esperando {needle:?}:\n{}",
                screen(s)
            );
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    /// The server process, stopped also when the test fails.
    struct Server(std::process::Child);

    impl Drop for Server {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn known_hosts_key_per_gateway() {
        let gw = crate::gateway::testing::socks5_gateway(1080);
        assert_eq!(super::known_hosts_key(None, "10.0.0.5", 3389), "10.0.0.5:3389");
        assert!(gw.rdp_key_prefix().starts_with("gw/gwtest-"));
        assert_eq!(
            super::known_hosts_key(Some(&gw), "10.0.0.5", 3389),
            format!("{}10.0.0.5:3389", gw.rdp_key_prefix())
        );
        // Gateways whose sanitized prefixes match must still stay distinct.
        let mut a = gw.clone();
        a.id = "corp.a".into();
        let mut b = gw.clone();
        b.id = "corp_a".into();
        let mut c = gw;
        c.id = "Corp_a".into();
        let ka = super::known_hosts_key(Some(&a), "10.0.0.5", 3389);
        let kb = super::known_hosts_key(Some(&b), "10.0.0.5", 3389);
        let kc = super::known_hosts_key(Some(&c), "10.0.0.5", 3389);
        assert_ne!(ka, kb);
        assert_ne!(kb.to_lowercase(), kc.to_lowercase());
    }

    /// Saving a server never overwrites a different key saved meanwhile.
    #[test]
    fn remember_key_checks_the_saved_one() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-rdpkh-{}", std::process::id()));
        let path = dir.join("rdp_known_hosts");
        super::remember_key(&path, "gw/a/h:3389", "aa").unwrap();
        super::remember_key(&path, "gw/a/h:3389", "aa").unwrap();
        assert!(super::remember_key(&path, "gw/a/h:3389", "bb").is_err());
        super::remember_key(&path, "h:3389", "cc").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "gw/a/h:3389 aa\nh:3389 cc\n");
        assert_eq!(super::lookup_known(&text, "h:3389").as_deref(), Some("cc"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Against a real xrdp, which has no NLA: CEFIRO_TERMINAL_XRDP_PORT is its
    /// port on localhost.
    #[test]
    #[ignore]
    fn against_xrdp() {
        let home = std::env::temp_dir().join(format!("cefiro-terminal-xrdp-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        unsafe { std::env::set_var("HOME", &home) };
        let target = RdpTarget {
            host: "127.0.0.1".into(),
            port: std::env::var("CEFIRO_TERMINAL_XRDP_PORT").unwrap().parse().unwrap(),
            user: "ana".into(),
            ..Default::default()
        };
        // The second time it goes straight to TLS, with the key already known.
        for first in [true, false] {
            let s = connect_session(target.clone());
            wait(&s, "Password for ana");
            s.write(b"s3cr3t\r".to_vec());
            if first {
                wait(&s, "Trying again with TLS only");
                wait(&s, "(yes/no)");
                s.write(b"yes\r".to_vec());
            }
            let r = s.remote.clone().unwrap();
            let start = Instant::now();
            // Its login window, or the log of the failed login: not a blank screen.
            while !r.is_active() || r.screen.lock().unwrap().bgra.chunks(4).all(|p| p[..3] == [0, 0, 0]) {
                assert!(start.elapsed() < Duration::from_secs(20), "no image:\n{}", screen(&s));
                std::thread::sleep(Duration::from_millis(30));
            }
            assert_eq!(screen(&s).contains("Trying again"), first, "{}", screen(&s));
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    #[test]
    #[ignore]
    fn against_ironrdp_server() {
        let spec = std::env::var("CEFIRO_TERMINAL_RDP_SERVER").unwrap();
        let mut parts = spec.split_whitespace();
        let (bin, cert, key) = (parts.next().unwrap(), parts.next().unwrap(), parts.next().unwrap());
        let home = std::env::temp_dir().join(format!("cefiro-terminal-rdp-{}", std::process::id()));
        std::fs::create_dir_all(&home).unwrap();
        unsafe { std::env::set_var("HOME", &home) };
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = Server(
            std::process::Command::new(bin)
                .args([&port.to_string(), cert, key, "ana", "s3cr3t"])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let (tx, rx) = flume::unbounded::<String>();
        let out = child.0.stdout.take().unwrap();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), "READY");

        let target = RdpTarget {
            host: "127.0.0.1".into(),
            port,
            user: "ana".into(),
            ..Default::default()
        };
        let s = connect_session(target.clone());
        wait(&s, "Password for ana");
        s.write(b"s3cr3t\r".to_vec());
        wait(&s, "(yes/no)");
        s.write(b"yes\r".to_vec());
        let r = s.remote.clone().unwrap();
        let start = Instant::now();
        loop {
            {
                let sc = r.screen.lock().unwrap();
                if r.is_active() && sc.width == 640 && sc.height == 400 {
                    let px = |x: usize, y: usize| {
                        let o = (y * 640 + x) * 4;
                        [sc.bgra[o], sc.bgra[o + 1], sc.bgra[o + 2], sc.bgra[o + 3]]
                    };
                    if px(10, 10) == [0, 0, 255, 255]
                        && px(600, 10) == [0, 255, 0, 255]
                        && px(10, 390) == [255, 0, 0, 255]
                        && px(600, 390) == [255, 255, 255, 255]
                    {
                        break;
                    }
                }
            }
            assert!(start.elapsed() < Duration::from_secs(15), "sin imagen:\n{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }

        r.input
            .send(Input::Mouse {
                x: 123,
                y: 45,
                buttons: 1,
            })
            .unwrap();
        r.input
            .send(Input::Modifier {
                which: Mod::Control,
                down: true,
            })
            .unwrap();
        r.input
            .send(Input::Key {
                key: "c".into(),
                code: None,
                down: true,
            })
            .unwrap();
        r.input.send(Input::Text("ñ".into())).unwrap();
        let (mut moved, mut clicked, mut ctrl, mut c, mut enye) = (false, false, false, false, false);
        let start = Instant::now();
        while !(moved && clicked && ctrl && c && enye) {
            if let Ok(l) = rx.recv_timeout(Duration::from_millis(200)) {
                moved |= l.contains("Move") && l.contains("x: 123") && l.contains("y: 45");
                clicked |= l.contains("LeftPressed");
                ctrl |= l.starts_with("KEY Pressed") && l.contains("code: 29");
                c |= l.starts_with("KEY Pressed") && l.contains("code: 46");
                enye |= l.contains("UnicodePressed") && l.contains("241");
            }
            assert!(
                start.elapsed() < Duration::from_secs(10),
                "movido={moved} clic={clicked} ctrl={ctrl} c={c} ñ={enye}"
            );
        }

        // Second time: same server key, no question; a wrong password is refused.
        drop(s);
        let s = connect_session(target.clone());
        wait(&s, "Password for ana");
        s.write(b"mala\r".to_vec());
        wait(&s, "Press R");
        assert!(!screen(&s).contains("(yes/no)"), "{}", screen(&s));
        drop(s);

        // Through a gateway the same address is another server: asked again,
        // and the name is resolved by the gateway.
        let (sport, seen) = crate::gateway::testing::socks5_server("rdp-interno");
        let gateway = crate::gateway::testing::socks5_gateway(sport);
        let expected_key = format!("{}rdp-interno:{port}", gateway.rdp_key_prefix());
        let s = connect_session(RdpTarget {
            host: "rdp-interno".into(),
            gateway: Some(gateway),
            ..target
        });
        wait(&s, "Password for ana");
        s.write(b"s3cr3t\r".to_vec());
        wait(&s, "(yes/no)");
        assert_eq!(seen.lock().unwrap().as_slice(), [format!("rdp-interno:{port}")]);
        let known = super::KeyStore::Rdp.path_for_tests();
        let kh = std::fs::read_to_string(&known).unwrap();
        assert!(!kh.contains("rdp-interno"), "aún no aceptado: {kh}");
        s.write(b"yes\r".to_vec());
        let start = Instant::now();
        while !std::fs::read_to_string(&known)
            .unwrap()
            .lines()
            .any(|line| line.split_whitespace().next() == Some(expected_key.as_str()))
        {
            assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }
        let _ = std::fs::remove_dir_all(&home);
    }

    /// E04 end to end, against the server of
    /// `docs/reviews/backlog/rdp-test-server`, which copies back what it is
    /// given: text both ways, 9 MiB refused with the next copy still
    /// arriving, a copy made just before leaving the pane, and nothing while
    /// only watching.
    #[test]
    #[ignore]
    fn against_ironrdp_server_clipboard() {
        use crate::vnc_client::TEST_CLIPBOARD;
        let spec = std::env::var("CEFIRO_TERMINAL_RDP_SERVER").unwrap();
        let parts: Vec<&str> = spec.split_whitespace().collect();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = Server(
            std::process::Command::new(parts[0])
                .args([&port.to_string(), parts[1], parts[2], "ana", "s3cr3t"])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let (tx, rx) = flume::unbounded::<String>();
        let out = child.0.stdout.take().unwrap();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), "READY");
        let s = connect_session(RdpTarget {
            host: "127.0.0.1".into(),
            port,
            user: "ana".into(),
            ..Default::default()
        });
        wait(&s, "Password for ana");
        s.write(b"s3cr3t\r".to_vec());
        wait(&s, "(yes/no)");
        s.write(b"yes\r".to_vec());
        let r = s.remote.clone().unwrap();
        let server_says = |text: &str| {
            let start = Instant::now();
            loop {
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(l) if l == text => return,
                    _ => assert!(
                        start.elapsed() < Duration::from_secs(10),
                        "no «{text}»:\n{}",
                        screen(&s)
                    ),
                }
            }
        };
        let on_mac = |text: &str| TEST_CLIPBOARD.lock().unwrap().iter().any(|t| t == text);
        let arrives = |text: &str| {
            let start = Instant::now();
            while !on_mac(text) {
                assert!(start.elapsed() < Duration::from_secs(10), "no «{text}» on the Mac");
                std::thread::sleep(Duration::from_millis(20));
            }
        };
        // The channel is ready once the (empty) list of formats got there.
        server_says("CLIP formats 0");
        r.set_focused(true);
        r.input.send(Input::Clipboard("año ✓".into())).unwrap();
        server_says("CLIP año ✓");
        arrives("server: año ✓");

        r.input.send(Input::Clipboard("big".into())).unwrap();
        server_says("CLIP big");
        arrives("server: big");
        assert!(!TEST_CLIPBOARD.lock().unwrap().iter().any(|t| t.starts_with("bbbb")));

        // Just left the pane: what was copied there still arrives.
        r.set_focused(false);
        r.input.send(Input::Clipboard("on the way out".into())).unwrap();
        server_says("CLIP on the way out");
        arrives("server: on the way out");

        r.set_view_only(true);
        r.input.send(Input::Clipboard("only watching".into())).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        while let Ok(l) = rx.try_recv() {
            assert!(!l.starts_with("CLIP"), "{l}");
        }
        assert!(r.is_active());
    }

    /// R2 end to end, against the same server through a slow uplink: a large
    /// paste arrives whole, however long it takes, and a key pressed
    /// meanwhile gets there first.
    #[test]
    #[ignore]
    fn against_ironrdp_server_slow_uplink() {
        use std::io::{Read, Write};
        use std::net::{TcpListener, TcpStream};
        let spec = std::env::var("CEFIRO_TERMINAL_RDP_SERVER").unwrap();
        let parts: Vec<&str> = spec.split_whitespace().collect();
        let free = || TcpListener::bind("127.0.0.1:0").unwrap();
        let server_port = free().local_addr().unwrap().port();
        let mut child = Server(
            std::process::Command::new(parts[0])
                .args([&server_port.to_string(), parts[1], parts[2], "ana", "s3cr3t"])
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let (tx, rx) = flume::unbounded::<String>();
        let out = child.0.stdout.take().unwrap();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        assert_eq!(rx.recv_timeout(Duration::from_secs(10)).unwrap(), "READY");
        // About 400 KB/s towards the server, once the desktop is up.
        let proxy = free();
        let port = proxy.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let (client, _) = proxy.accept().unwrap();
            let server = TcpStream::connect(("127.0.0.1", server_port)).unwrap();
            let (mut from, mut to) = (server.try_clone().unwrap(), client.try_clone().unwrap());
            std::thread::spawn(move || std::io::copy(&mut from, &mut to));
            let (mut from, mut to) = (client, server);
            let mut buf = [0; 8 * 1024];
            while let Ok(n @ 1..) = from.read(&mut buf) {
                if to.write_all(&buf[..n]).is_err() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(n as u64 * 20 / 8192));
            }
        });
        let s = connect_session(RdpTarget {
            host: "127.0.0.1".into(),
            port,
            user: "ana".into(),
            ..Default::default()
        });
        wait(&s, "Password for ana");
        s.write(b"s3cr3t\r".to_vec());
        wait(&s, "(yes/no)");
        s.write(b"yes\r".to_vec());
        let r = s.remote.clone().unwrap();
        let log = |what: &str| {
            let start = Instant::now();
            loop {
                assert!(
                    start.elapsed() < Duration::from_secs(60),
                    "no «{what}»:\n{}",
                    screen(&s)
                );
                match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(l) if l.starts_with(what) => return l,
                    _ => {}
                }
            }
        };
        log("CLIP formats 0");
        r.set_focused(true);
        let text = "0123456789".repeat(400_000);
        let start = Instant::now();
        r.input.send(Input::Clipboard(text.clone())).unwrap();
        log("CLIP formats 1");
        std::thread::sleep(Duration::from_secs(1));
        for down in [true, false] {
            let (key, code) = ("c".into(), None);
            r.input.send(Input::Key { key, code, down }).unwrap();
        }
        log("KEY Pressed");
        let key_after = start.elapsed();
        assert_eq!(log("CLIP 0")["CLIP ".len()..], text);
        assert!(start.elapsed() > Duration::from_secs(11), "{:?}", start.elapsed());
        assert!(key_after * 2 < start.elapsed(), "{key_after:?}");
        assert!(r.is_active());
    }

    /// W6.7 end to end, against the server of
    /// `docs/reviews/backlog/rdp-test-server`: the reconnection cookie goes
    /// back to the server that issued it when the pane reconnects, and a
    /// redirection is followed with its routing token and session, asking
    /// for the new host's key but not for the password again.
    #[test]
    #[ignore]
    fn against_ironrdp_server_cookie_and_redirect() {
        let spec = std::env::var("CEFIRO_TERMINAL_RDP_SERVER").unwrap();
        let parts: Vec<&str> = spec.split_whitespace().collect();
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let mut child = Server(
            std::process::Command::new(parts[0])
                .args([&port.to_string(), parts[1], parts[2], "ana", "s3cr3t"])
                .env("RDP_TEST_SCRIPT", "cookie,redirect,plain")
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap(),
        );
        let (tx, rx) = flume::unbounded::<String>();
        let out = child.0.stdout.take().unwrap();
        std::thread::spawn(move || {
            for l in std::io::BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(l);
            }
        });
        // The next line starting with `tag`.
        let log = |tag: &str| loop {
            let l = rx
                .recv_timeout(Duration::from_secs(15))
                .unwrap_or_else(|_| panic!("the server never logged {tag}"));
            if l.starts_with(tag) {
                break l;
            }
        };
        assert_eq!(log("READY"), "READY");
        let s = connect_session(RdpTarget {
            host: "127.0.0.1".into(),
            port,
            user: "ana".into(),
            ..Default::default()
        });
        wait(&s, "Password for ana");
        s.write(b"s3cr3t\r".to_vec());
        wait(&s, "(yes/no)");
        s.write(b"yes\r".to_vec());
        // First connection: supports redirection, has no cookie; then it drops.
        let cluster = log("CLUSTER");
        assert!(cluster.contains("REDIRECTION_SUPPORTED"), "{cluster}");
        assert!(!cluster.contains("REDIRECTED_SESSION_FIELD_VALID"), "{cluster}");
        assert_eq!(log("ARC"), "ARC None");
        assert_eq!(log("SCRIPT"), "SCRIPT 0 cookie");
        wait(&s, "Reconnecting in");

        // On its own, the same server gets its cookie back (logon id 77),
        // without asking for the password again; then it sends the pane on to
        // "localhost".
        let arc = log("ARC");
        assert!(
            arc.starts_with("ARC Some([28, 0, 0, 0, 1, 0, 0, 0, 77, 0, 0, 0, "),
            "{arc}"
        );
        assert_eq!(log("SCRIPT"), "SCRIPT 1 redirect");
        wait(&s, "on to localhost (session 42)");
        let start = Instant::now();
        while !screen(&s).contains("'localhost' is unknown") {
            assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }
        assert_eq!(screen(&s).matches("Password for ana").count(), 1, "{}", screen(&s));
        s.write(b"yes\r".to_vec());
        let nego = log("NEGO");
        // IronRDP prints the token without its "Cookie: msts=" prefix.
        assert!(
            nego.contains("RoutingToken") && nego.contains("16777343.15629.0000"),
            "{nego}"
        );
        let cluster = log("CLUSTER");
        assert!(cluster.contains("REDIRECTED_SESSION_FIELD_VALID"), "{cluster}");
        assert!(cluster.contains("redirected_session_id: 42"), "{cluster}");
        // The cookie belongs to the other server entry: not sent here.
        assert_eq!(log("ARC"), "ARC None");
        let r = s.remote.clone().unwrap();
        let start = Instant::now();
        while !(r.is_active() && r.screen.lock().unwrap().width == 640) {
            assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }
    }
}
