//! RDP sessions with IronRDP: TLS + NLA (CredSSP/NTLM), or TLS alone with servers
//! that have no NLA (xrdp), desktop sized to the pane (Retina aware), keyboard
//! (scancodes + Unicode) and mouse.

use std::sync::Arc;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use ironrdp_cliprdr::CliprdrClient;
use ironrdp_cliprdr::backend::CliprdrBackend;
use ironrdp_cliprdr::pdu::{
    ClipboardFormat, ClipboardFormatId, ClipboardGeneralCapabilityFlags, FileContentsRequest, FileContentsResponse,
    FormatDataRequest, FormatDataResponse, LockDataId, OwnedFormatDataResponse,
};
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
use ironrdp_tokio::{FramedWrite, NetworkClient, TokioFramed, split_tokio_framed};
use serde::{Deserialize, Serialize};
use sha2::Digest;

use crate::profiles::Launch;
use crate::remote::{Input, Remote, mod_scancode, scancode};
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

// ---- shared clipboard ----------------------------------------------------------------

/// What the CLIPRDR channel tells the session loop. The backend is called from
/// inside `ActiveStage::process`, so it only queues work for the loop.
#[derive(Debug)]
enum ClipEvent {
    /// The channel is up (or the server asks for our formats again).
    Ready,
    /// Something was copied on the remote, in these formats.
    RemoteCopy(Vec<ClipboardFormatId>),
    /// The remote wants our clipboard data, in this format.
    DataRequest(ClipboardFormatId),
    /// The remote's clipboard text arrived (None = it failed).
    Data(Option<String>),
}

#[derive(Debug)]
struct ClipBackend {
    tx: flume::Sender<ClipEvent>,
    /// Formats asked for in pastes currently in flight (FIFO).
    asked: std::collections::VecDeque<ClipboardFormatId>,
}

ironrdp_pdu::ironrdp_core::impl_as_any!(ClipBackend);

impl CliprdrBackend for ClipBackend {
    fn temporary_directory(&self) -> &str {
        ".cliprdr"
    }

    fn client_capabilities(&self) -> ClipboardGeneralCapabilityFlags {
        ClipboardGeneralCapabilityFlags::USE_LONG_FORMAT_NAMES
    }

    fn on_ready(&mut self) {
        self.asked.clear();
        let _ = self.tx.send(ClipEvent::Ready);
    }

    fn on_request_format_list(&mut self) {
        let _ = self.tx.send(ClipEvent::Ready);
    }

    fn on_process_negotiated_capabilities(&mut self, _: ClipboardGeneralCapabilityFlags) {}

    fn on_remote_copy(&mut self, formats: &[ClipboardFormat]) {
        let _ = self
            .tx
            .send(ClipEvent::RemoteCopy(formats.iter().map(|f| f.id()).collect()));
    }

    fn on_format_data_request(&mut self, request: FormatDataRequest) {
        let _ = self.tx.send(ClipEvent::DataRequest(request.format));
    }

    fn on_format_data_response(&mut self, response: FormatDataResponse<'_>) {
        let Some(asked) = self.asked.pop_front() else {
            return;
        };
        let text = if response.is_error() {
            None
        } else if asked == ClipboardFormatId::CF_TEXT {
            if response.data().len() > MAX_CLIP {
                None
            } else {
                response.to_string().ok()
            }
        } else if response.data().len() > MAX_CLIP * 2 {
            None
        } else {
            response.to_unicode_string().ok()
        };
        let _ = self.tx.send(ClipEvent::Data(text));
    }

    fn on_file_contents_request(&mut self, _: FileContentsRequest) {}
    fn on_file_contents_response(&mut self, _: FileContentsResponse<'_>) {}
    fn on_lock(&mut self, _: LockDataId) {}
    fn on_unlock(&mut self, _: LockDataId) {}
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

/// Largest clipboard text passed either way.
const MAX_CLIP: usize = 4 * 1024 * 1024;

/// Text formats we read from the remote, best first.
fn pick_text_format(formats: &[ClipboardFormatId]) -> Option<ClipboardFormatId> {
    [ClipboardFormatId::CF_UNICODETEXT, ClipboardFormatId::CF_TEXT]
        .into_iter()
        .find(|f| formats.contains(f))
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
        loop {
            crate::session::set_link(&remote.link, crate::session::LINK_CONNECTING);
            set_down(&down, None);
            // A panic in the connection must not leave the tab stuck.
            let (t, y, rm, i) = (target.clone(), tty.clone(), remote.clone(), input.clone());
            let r = match runtime().spawn(async move { run(&t, &y, &rm, &i).await }).await {
                Ok(r) => r,
                Err(e) => Err(anyhow!("{}", tr!("internal RDP connection error: {e}", e = e))),
            };
            remote.set_active(false);
            let was_up = remote.link.load(std::sync::atomic::Ordering::Relaxed) == crate::session::LINK_UP;
            let ended = r.as_ref().is_err_and(|e| e.downcast_ref::<SessionEnded>().is_some());
            let why = match r {
                Ok(()) => {
                    crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
                    break;
                }
                Err(e) => format!("{e:#}"),
            };
            crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
            let auto = was_up && target.options.auto_reconnect && !ended;
            let wait = if auto { DownWait::AutoRetry } else { DownWait::Choice };
            set_down(&down, Some(DownInfo::new(&why, was_up, wait)));
            tty.error(&format!("\n{why}"));
            // A session that was working and dropped comes back on its own,
            // unless the user says no.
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

fn known_hosts_path() -> Option<std::path::PathBuf> {
    dirs::home_dir().map(|h| h.join(".config/cefiro-terminal/rdp_known_hosts"))
}

/// Entry name in `rdp_known_hosts` for a server.
fn known_hosts_key(gateway: Option<&crate::gateway::Gateway>, clean_host: &str, port: u16) -> String {
    let prefix = gateway.map(|g| g.rdp_key_prefix()).unwrap_or_default();
    format!("{prefix}{clean_host}:{port}")
}

fn fingerprint(key: &[u8]) -> String {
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
    let clean_host = host.trim().to_ascii_lowercase();
    if clean_host.is_empty() || clean_host.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("{}", tr!("invalid RDP host name: “{host}”", host = host));
    }
    let id = known_hosts_key(gateway, &clean_host, port);
    let fp = fingerprint(key);
    let path = known_hosts_path().ok_or_else(|| anyhow!("{}", tr!("couldn't find the HOME folder")))?;
    // Earlier versions named a gateway's entries differently: a key trusted
    // there still counts, and is saved again under the current name.
    let legacy_id = gateway.map(|g| format!("{}{clean_host}:{port}", g.legacy_rdp_key_prefix()));
    let (existing, from_legacy) = {
        let _guard = RDP_KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let text = std::fs::read_to_string(&path).unwrap_or_default();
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
                let _ = remember_key(&path, &id, &fp);
            }
            Ok(())
        }
        Some(_) => bail!(
            "{}",
            tr!(
                "WARNING! THE RDP SERVER KEY HAS CHANGED.\nSomeone could be intercepting the connection. If the change is legitimate,\ndelete the line for {id} in {}.",
                id = id,
                path.display()
            )
        ),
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
            remember_key(&path, &id, &fp)
        }
    }
}

/// The fingerprint saved for `id` in the text of `rdp_known_hosts`.
fn lookup_known(text: &str, id: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.split_once(' ').filter(|(h, _)| *h == id).map(|(_, f)| f.to_string()))
}

/// Saves `id fp` in `rdp_known_hosts` (call with `RDP_KH_LOCK` held). The
/// file is read again first: another connection may have saved this server
/// meanwhile, and then its key must be the same one.
fn remember_key(path: &std::path::Path, id: &str, fp: &str) -> Result<()> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mut next = std::fs::read_to_string(path).unwrap_or_default();
    match lookup_known(&next, id) {
        Some(known) if known == fp => return Ok(()),
        Some(_) => bail!(
            "{}",
            tr!("the key of RDP server {id} changed while connecting", id = id)
        ),
        None => {}
    }
    if !next.is_empty() && !next.ends_with('\n') {
        next.push('\n');
    }
    next.push_str(&format!("{id} {fp}\n"));
    let tmp = path.with_extension(format!("tmp-{}", crate::profiles::new_id("kh")));
    if let Ok(mut f) = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        }
        use std::io::Write;
        if f.write_all(next.as_bytes()).is_ok() && f.sync_all().is_ok() {
            let _ = std::fs::rename(&tmp, path);
        } else {
            let _ = std::fs::remove_file(&tmp);
        }
    }
    Ok(())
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
        autologon: false,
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
#[derive(Debug)]
struct RdpTofuVerifier {
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for RdpTofuVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp_response: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> std::result::Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        // Real verification happens immediately after the TLS handshake against
        // `rdp_known_hosts`, before CredSSP or any credentials are sent.
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> std::result::Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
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
    let (_, _, after_alg) = der_tlv(spki_body)?;
    let (pk_tag, pk_body, _) = der_tlv(after_alg)?;
    if pk_tag != 0x03 || pk_body.first() != Some(&0) || pk_body.len() < 2 {
        return None;
    }
    Some(&pk_body[1..])
}

async fn upgrade_tls<S>(stream: S, host: &str) -> Result<(tokio_rustls::client::TlsStream<S>, Vec<u8>)>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .map_err(|e| anyhow!("TLS: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(RdpTofuVerifier {
            algs: provider.signature_verification_algorithms,
        }))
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
        .map_err(|e| anyhow!("TLS: {e}"))?;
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
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

/// A connection to the server, through its gateway if it has one, and our
/// address on it.
async fn open_stream(
    target: &RdpTarget,
    user: &str,
    tty: &Tty,
) -> Result<(crate::gateway::SyncStream, std::net::SocketAddr)> {
    if let Some(gw) = &target.gateway {
        tty.info(&tr!("Going through the gateway “{}”…", gw.name));
        let s = crate::gateway::connect(gw, &target.host, target.port, user, tty)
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
        tokio::net::TcpStream::connect((target.host.as_str(), target.port)),
    )
    .await
    .map_err(|_| anyhow!("{}", tr!("timed out")))??;
    let addr = tcp.local_addr()?;
    Ok((crate::gateway::SyncStream::new(Box::new(tcp)), addr))
}

async fn run(target: &RdpTarget, tty: &Tty, remote: &Arc<Remote>, input: &flume::Receiver<Input>) -> Result<()> {
    init_tls();
    // Validate the gateway up front before asking the user for RDP credentials.
    if let Some(gw) = &target.gateway
        && let Some(why) = gw.problem()
    {
        bail!("{why}");
    }
    let user = if target.user.is_empty() {
        tty.read_line(tr!("User: "), true).await?
    } else {
        target.user.clone()
    };
    let saved = crate::keychain::get_async(target.keychain_id.clone()).await;
    let password = match saved.clone() {
        Some(p) => p,
        None => {
            tty.read_line(&tr!("Password for {user} on {}: ", user = user, target.host), false)
                .await?
        }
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
        target.host,
        target.port,
        size.0,
        size.1
    ));

    // Every network step of the handshake is bounded, and the whole of it is
    // abandoned if the tab closes meanwhile.
    let step = Duration::from_secs(20);
    let late = || anyhow!("{}", tr!("timed out"));
    let handshake = async {
        let server_id = known_hosts_key(
            target.gateway.as_ref(),
            &target.host.trim().to_ascii_lowercase(),
            target.port,
        );
        // NLA alone first, so nobody on the way can talk the server out of it
        // unnoticed. Without it the password goes inside TLS, and only once
        // the server's key has been checked below.
        let mut nla_only = o.require_nla
            || !WITHOUT_NLA
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains(&server_id);
        let (framed, mut connector, should_upgrade) = loop {
            let (stream, client_addr) = open_stream(target, &user, tty).await?;
            let mut framed = TokioFramed::new(stream);
            let mut connector = ClientConnector::new(
                config(user.clone(), password.clone(), domain.clone(), size, o, nla_only),
                client_addr,
            );
            match tokio::time::timeout(step, ironrdp_tokio::connect_begin(&mut framed, &mut connector))
                .await
                .map_err(|_| late())?
            {
                Ok(should_upgrade) => break (framed, connector, should_upgrade),
                Err(e) if nla_only && lacks_nla(e.kind()) => {
                    if o.require_nla {
                        bail!(
                            "{}",
                            tr!(
                                "This server doesn't support NLA, and the connection requires it (“Require NLA”, in its Keyboard section)."
                            )
                        );
                    }
                    tty.info(tr!("This server doesn't support NLA. Trying again with TLS only…"));
                    nla_only = false;
                }
                Err(e) => bail!("{e}"),
            }
        };
        attach_channels(&mut connector, o, remote, &clip_tx, &dvc_tx);
        let (stream, leftover) = framed.into_inner();
        let (tls, key) = tokio::time::timeout(step, upgrade_tls(stream, &target.host))
            .await
            .map_err(|_| late())??;
        check_server_key(tty, target.gateway.as_ref(), &target.host, target.port, &key).await?;
        if !nla_only {
            WITHOUT_NLA.lock().unwrap_or_else(|e| e.into_inner()).insert(server_id);
        }
        let upgraded = ironrdp_tokio::mark_as_upgraded(should_upgrade, &mut connector);
        let mut framed = TokioFramed::new_with_leftover(tls, leftover);
        let mut no_network = NoNetwork;
        let outcome = tokio::time::timeout(
            Duration::from_secs(30),
            ironrdp_tokio::connect_finalize(
                upgraded,
                connector,
                &mut framed,
                &mut no_network,
                ServerName::new(target.host.clone()),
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
            anyhow!("RDP: {e}")
        })?;
        let result = outcome.into_connected().map_err(|e| anyhow!("RDP: {e}"))?;
        Ok::<_, anyhow::Error>((framed, result))
    };
    let (framed, result) = tokio::select! {
        r = handshake => r?,
        _ = crate::remote::until_closed(input) => return Ok(()),
    };
    if saved.is_none()
        && let Some(id) = &target.keychain_id
    {
        crate::keychain::set(id, &password);
    }

    let ds = result.desktop_size;
    let activation_factory = result.activation_factory;
    if !crate::remote::screen_fits(ds.width.into(), ds.height.into()) {
        bail!("{}", tr!("Remote desktop exceeds the memory limit."));
    }
    let mut image = DecodedImage::new(PixelFormat::BgrA32, ds.width, ds.height);
    remote
        .screen
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .resize(ds.width as u32, ds.height as u32);
    remote.set_pointer(None, true);
    remote.set_active(true);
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
    let (mut reader, mut writer) = split_tokio_framed(framed);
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
        let outputs = tokio::select! {
            ev = clip_rx.recv_async() => {
                let Ok(ev) = ev else { continue };
                let view_only = remote.view_only.load(Ordering::Acquire);
                clip.on_event(ev, o.clipboard, view_only, &mut stage)?
            }
            msgs = dvc_rx.recv_async() => {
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
            frame = reader.read_pdu() => {
                let received_at = reader.last_read_at();
                let (action, payload) = frame.map_err(|e| anyhow!("{}", tr!("connection: {e}", e = e)))?;
                stage.process(&mut image, action, &payload, received_at).map_err(|e| anyhow!("RDP: {e}"))?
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
                if let Input::TypeText(text) = i {
                    typing = normalize_newlines(&text).chars().take(10_000).collect();
                    next = tokio::time::Instant::now() + Duration::from_millis(15);
                    remote.typing_paste.store(!typing.is_empty(), Ordering::Release);
                    remote.wake_view();
                    continue;
                }
                if i == Input::Close {
                    closing = true;
                    stage.graceful_shutdown().map_err(|e| anyhow!("{e}"))?
                } else if let Input::Clipboard(text) = i {
                    clip.offer_local(text, o.clipboard, &mut stage)?
                } else {
                    let ops = operations(&i, &db, o.swap_mouse_buttons);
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
                ActiveStageOutput::ResponseFrame(frame) => {
                    tokio::time::timeout(Duration::from_secs(10), writer.write_all(&frame))
                        .await
                        .map_err(|_| anyhow!("{}", tr!("timed out sending an RDP frame")))?
                        .map_err(|e| anyhow!("{}", tr!("connection: {e}", e = e)))?;
                }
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
                ActiveStageOutput::Terminate(reason) => {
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
                    let negotiated = tokio::time::timeout(Duration::from_secs(20), async {
                        loop {
                            let written =
                                ironrdp_tokio::single_sequence_step_read(&mut reader, &mut sequence, &mut buf)
                                    .await
                                    .map_err(|e| anyhow!("RDP: {e}"))?;
                            if written.size().is_some() {
                                writer
                                    .write_all(buf.filled())
                                    .await
                                    .map_err(|e| anyhow!("{}", tr!("connection: {e}", e = e)))?;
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
                    })
                    .await
                    .map_err(|_| anyhow!("{}", tr!("timed out reactivating the RDP session")))??;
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
                        bail!("{}", tr!("Remote desktop exceeds the memory limit."));
                    }
                    image = DecodedImage::new(PixelFormat::BgrA32, size.width, size.height);
                    remote
                        .screen
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .resize(size.width as u32, size.height as u32);
                    dirty_rects.clear();
                    remote.changed();
                }
                _ => {}
            }
        }
        if closing {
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
        connector.attach_static_channel(CliprdrClient::new(Box::new(ClipBackend {
            tx: clip_tx.clone(),
            asked: std::collections::VecDeque::new(),
        })));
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

/// Text on each side, to avoid bouncing the same copy back and forth.
#[derive(Default)]
struct ClipState {
    /// Mac text currently offered to the remote.
    local: Option<String>,
    /// Last text the remote put on the Mac.
    from_remote: Option<String>,
}

impl ClipState {
    fn send(
        stage: &mut ActiveStage,
        f: impl FnOnce(
            &mut CliprdrClient,
        ) -> ironrdp_pdu::PduResult<ironrdp_cliprdr::CliprdrSvcMessages<ironrdp_cliprdr::Client>>,
    ) -> Result<Vec<ActiveStageOutput>> {
        let Some(c) = stage.get_svc_processor_mut::<CliprdrClient>() else {
            return Ok(Vec::new());
        };
        let messages = f(c).map_err(|e| anyhow!("{}", tr!("clipboard: {e}", e = e)))?;
        let frame = stage
            .process_svc_processor_messages(messages)
            .map_err(|e| anyhow!("{}", tr!("clipboard: {e}", e = e)))?;
        Ok(frame_output(frame))
    }

    fn formats(&self, mode: ClipboardMode) -> Vec<ClipboardFormat> {
        if mode.to_remote() && self.local.is_some() {
            vec![ClipboardFormat::new(ClipboardFormatId::CF_UNICODETEXT)]
        } else {
            Vec::new()
        }
    }

    /// The Mac clipboard as the view saw it (on a click or ⌘V).
    fn offer_local(
        &mut self,
        text: String,
        mode: ClipboardMode,
        stage: &mut ActiveStage,
    ) -> Result<Vec<ActiveStageOutput>> {
        if !mode.to_remote()
            || text.len() > MAX_CLIP
            || self.local.as_deref() == Some(text.as_str())
            || self.from_remote.as_deref() == Some(text.as_str())
        {
            return Ok(Vec::new());
        }
        self.from_remote = None;
        self.local = Some(text);
        let formats = self.formats(mode);
        Self::send(stage, |c| {
            if c.is_ready() {
                c.initiate_copy(&formats)
            } else {
                Ok(Vec::new().into())
            }
        })
    }

    fn on_event(
        &mut self,
        ev: ClipEvent,
        mode: ClipboardMode,
        view_only: bool,
        stage: &mut ActiveStage,
    ) -> Result<Vec<ActiveStageOutput>> {
        match ev {
            ClipEvent::Ready => {
                let formats = self.formats(mode);
                Self::send(stage, |c| c.initiate_copy(&formats))
            }
            ClipEvent::RemoteCopy(formats) => {
                self.local = None;
                let Some(format) = pick_text_format(&formats).filter(|_| mode.to_local() && !view_only) else {
                    return Ok(Vec::new());
                };
                Self::send(stage, |c| {
                    if !c.is_ready() {
                        return Ok(Vec::new().into());
                    }
                    if let Some(b) = c.downcast_backend_mut::<ClipBackend>() {
                        if b.asked.len() >= 16 {
                            return Ok(Vec::new().into());
                        }
                        b.asked.push_back(format);
                    }
                    let res = c.initiate_paste(format);
                    if res.is_err()
                        && let Some(b) = c.downcast_backend_mut::<ClipBackend>()
                    {
                        b.asked.pop_back();
                    }
                    res
                })
            }
            ClipEvent::DataRequest(format) => {
                let reply = match (&self.local, format) {
                    (Some(t), ClipboardFormatId::CF_UNICODETEXT) if mode.to_remote() => {
                        OwnedFormatDataResponse::new_unicode_string(t)
                    }
                    (Some(t), ClipboardFormatId::CF_TEXT) if mode.to_remote() => OwnedFormatDataResponse::new_string(t),
                    _ => OwnedFormatDataResponse::new_error(),
                };
                Self::send(stage, |c| c.submit_format_data(reply))
            }
            ClipEvent::Data(Some(text)) => {
                let text = text.trim_end_matches('\0').to_string();
                if mode.to_local() && !view_only && !text.is_empty() && text.len() <= MAX_CLIP {
                    set_mac_clipboard(&text);
                    self.from_remote = Some(text);
                }
                Ok(Vec::new())
            }
            ClipEvent::Data(None) => Ok(Vec::new()),
        }
    }
}

fn set_mac_clipboard(text: &str) {
    crate::vnc_client::set_clipboard(text);
}

/// Translate one input event into IronRDP operations.
fn operations(i: &Input, db: &Database, swap_buttons: bool) -> Vec<Operation> {
    let _ = db;
    let sc = |code: u16| Scancode::from_u16(code);
    match i {
        Input::Mouse { x, y, buttons } => {
            let mut ops = vec![Operation::MouseMove(MousePosition { x: *x, y: *y })];
            // Left-handed: the Mac's left button is the remote's right one.
            let buttons = if swap_buttons {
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
            if *dy != 0 {
                let units = (*dy).saturating_mul(120).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: true,
                    rotation_units: units,
                }));
            }
            if *dx != 0 {
                let units = (*dx).saturating_mul(120).clamp(i16::MIN as i32, i16::MAX as i32) as i16;
                ops.push(Operation::WheelRotations(WheelRotations {
                    is_vertical: false,
                    rotation_units: units,
                }));
            }
            ops
        }
        Input::Key { key, down } => match scancode(key) {
            Some(code) if *down => vec![Operation::KeyPressed(sc(code))],
            Some(code) => vec![Operation::KeyReleased(sc(code))],
            None => Vec::new(),
        },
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
        Input::CancelType | Input::Clipboard(_) | Input::Close => Vec::new(),
    }
}

fn normalize_newlines(s: &str) -> String {
    s.replace("\r\n", "\n").replace('\r', "\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_to_operations() {
        let db = Database::new();
        let ops = operations(&Input::Text("ñA\n".into()), &db, false);
        assert_eq!(ops.len(), 6);
        assert!(matches!(ops[0], Operation::UnicodeKeyPressed('ñ')));
        assert!(matches!(ops[4], Operation::KeyPressed(_)));
        let ops = operations(
            &Input::Key {
                key: "left".into(),
                down: true,
            },
            &db,
            false,
        );
        assert!(matches!(ops.as_slice(), [Operation::KeyPressed(sc)] if *sc == Scancode::from_u16(0xe04b)));
        assert_eq!(fingerprint(b"x").len(), 32 * 3 - 1);
    }

    /// Left-handed mouse: the left button reaches the remote as the right one.
    #[test]
    fn swapped_buttons() {
        let db = Database::new();
        let ops = operations(&Input::Mouse { x: 1, y: 1, buttons: 1 }, &db, true);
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

    #[test]
    fn rdp_tofu_verifier_rejects_invalid_tls_signatures() {
        use rustls::client::danger::ServerCertVerifier;
        use rustls::pki_types::CertificateDer;
        use rustls::{DigitallySignedStruct, SignatureScheme};

        let provider = rustls::crypto::ring::default_provider();
        let verifier = RdpTofuVerifier {
            algs: provider.signature_verification_algorithms,
        };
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
        let mut child = std::process::Command::new(bin)
            .args([&port.to_string(), cert, key, "ana", "s3cr3t"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let (tx, rx) = flume::unbounded::<String>();
        let out = child.stdout.take().unwrap();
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
        let kh = std::fs::read_to_string(home.join(".config/cefiro-terminal/rdp_known_hosts")).unwrap();
        assert!(!kh.contains("rdp-interno"), "aún no aceptado: {kh}");
        s.write(b"yes\r".to_vec());
        let start = Instant::now();
        while !std::fs::read_to_string(home.join(".config/cefiro-terminal/rdp_known_hosts"))
            .unwrap()
            .lines()
            .any(|line| line.split_whitespace().next() == Some(expected_key.as_str()))
        {
            assert!(start.elapsed() < Duration::from_secs(10), "{}", screen(&s));
            std::thread::sleep(Duration::from_millis(30));
        }
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&home);
    }
}
