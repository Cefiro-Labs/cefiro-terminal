//! Proxmox VE integration: direct `noVNC` (RFB over WebSocket) and native
//! `termproxy` (xterm.js PTY over WebSocket) sessions for QEMU VMs, LXC
//! containers and cluster nodes, plus cluster resource discovery.
//!
//! Supports both API Tokens (`PVEAPIToken`) and username/password (with TOTP
//! 2FA), routes through Cefiro Terminal gateways (VPN, SSH jump, proxy), and verifies
//! self-signed Proxmox TLS certificates via Trust-On-First-Use (TOFU) pinned
//! per gateway in `~/.config/cefiro-terminal/proxmox_known_hosts`.

use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::profiles::Launch;
use crate::remote::{Input, Remote};
use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter, Tty, runtime};
pub use crate::web::ListError;
use crate::web::{
    HttpResponse, Service, TlsStream, WsConn, WsMsg, connect_tls, host_header, http_request_keepalive,
    open_verified_tls, url_encode, verify_tofu_interactive, verify_tofu_non_interactive, ws_into_byte_stream,
};

/// Certificates of Proxmox servers are pinned in `~/.config/cefiro-terminal/proxmox_known_hosts`.
pub const SERVICE: Service = Service {
    name: "Proxmox",
    known_hosts: "proxmox_known_hosts",
    fallback_sni: "proxmox.local",
};

/// Default Proxmox VE API/web port.
pub const DEFAULT_PORT: u16 = 8006;

pub fn default_port() -> u16 {
    DEFAULT_PORT
}

/// What kind of resource on a Proxmox node to connect to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResourceKind {
    #[default]
    Qemu,
    Lxc,
    Node,
}

impl ResourceKind {
    pub const ALL: [ResourceKind; 3] = [ResourceKind::Qemu, ResourceKind::Lxc, ResourceKind::Node];

    pub fn label(self) -> &'static str {
        match self {
            ResourceKind::Qemu => "QEMU (VM)",
            ResourceKind::Lxc => "LXC",
            ResourceKind::Node => tr!("Node"),
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            ResourceKind::Qemu => "VM",
            ResourceKind::Lxc => "LXC",
            ResourceKind::Node => tr!("Node"),
        }
    }
}

/// Whether a Proxmox profile opens the Server/Cluster dashboard or connects
/// directly to one VM, LXC container, or node console.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxmoxMode {
    /// Connects to a standalone host or cluster and opens the interactive browser.
    Server,
    /// Connects directly to a single VM, LXC container, or node console.
    #[default]
    Machine,
}

impl ProxmoxMode {
    pub const ALL: [ProxmoxMode; 2] = [ProxmoxMode::Server, ProxmoxMode::Machine];

    pub fn label(self) -> &'static str {
        match self {
            ProxmoxMode::Server => tr!("Server / Cluster"),
            ProxmoxMode::Machine => tr!("Machine"),
        }
    }
}

/// Console transport preference for a Proxmox resource.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsoleKind {
    /// Automatically inspect hardware (`vga`, `serial0`, LXC `cmode`) and adapt.
    #[default]
    Auto,
    /// Force graphical noVNC console (RFB over WebSocket).
    Novnc,
    /// Force native text terminal via Proxmox `termproxy` (LXC, Node shell, or QEMU serial0).
    Terminal,
}

impl ConsoleKind {
    pub const ALL: [ConsoleKind; 3] = [ConsoleKind::Auto, ConsoleKind::Novnc, ConsoleKind::Terminal];

    pub fn label(self) -> &'static str {
        match self {
            ConsoleKind::Auto => tr!("Auto (adaptive)"),
            ConsoleKind::Novnc => "noVNC",
            ConsoleKind::Terminal => tr!("Terminal (xterm)"),
        }
    }
}

/// Concrete console transport resolved after inspecting a machine's hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedConsole {
    Novnc,
    Terminal,
}

impl ResolvedConsole {
    pub fn as_kind(self) -> ConsoleKind {
        match self {
            ResolvedConsole::Novnc => ConsoleKind::Novnc,
            ResolvedConsole::Terminal => ConsoleKind::Terminal,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            ResolvedConsole::Novnc => "noVNC",
            ResolvedConsole::Terminal => tr!("Terminal"),
        }
    }
}

/// Classification badge for a Proxmox resource's detected video/console hardware.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VideoTag {
    Novnc,
    NovncQxl,
    NovncAndSerial,
    Serial,
    SerialHeadless,
    LxcTerminal,
    NodeShell,
    AutoUnknown,
    NoConsole,
    Template,
}

impl VideoTag {
    pub fn badge(self) -> &'static str {
        match self {
            VideoTag::Novnc => "noVNC",
            VideoTag::NovncQxl => "noVNC (QXL)",
            VideoTag::NovncAndSerial => "noVNC · Serial",
            VideoTag::Serial => "Serial",
            VideoTag::SerialHeadless => tr!("Serial (headless)"),
            VideoTag::LxcTerminal => "LXC · Terminal",
            VideoTag::NodeShell => tr!("Node shell"),
            VideoTag::AutoUnknown => "Auto",
            VideoTag::NoConsole => tr!("No display"),
            VideoTag::Template => tr!("Template"),
        }
    }
}

/// Detected video/console capability for a Proxmox resource.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleProbe {
    /// Whether Cefiro Terminal can open a console to this resource.
    pub compatible: bool,
    /// Primary console transport when `compatible == true`.
    pub primary: Option<ResolvedConsole>,
    /// Optional secondary console transport (e.g. Serial alongside graphical VGA).
    pub secondary: Option<ResolvedConsole>,
    pub tag: VideoTag,
    /// Short hardware explanation (e.g. `vga: virtio + serial0` or `vga: none`).
    pub detail: String,
    /// Preferred serial socket device (`serial0`..`serial3`) when present.
    pub serial_device: Option<String>,
}

impl Default for ConsoleProbe {
    fn default() -> Self {
        Self {
            compatible: true,
            primary: Some(ResolvedConsole::Novnc),
            secondary: None,
            tag: VideoTag::AutoUnknown,
            detail: String::new(),
            serial_device: None,
        }
    }
}

/// Power management operation on a QEMU VM or LXC container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    Start,
    Shutdown,
    Reboot,
    Resume,
}

impl PowerAction {
    fn api_segment(self) -> &'static str {
        match self {
            PowerAction::Start => "start",
            PowerAction::Shutdown => "shutdown",
            PowerAction::Reboot => "reboot",
            PowerAction::Resume => "resume",
        }
    }
}

/// One node in a Proxmox cluster or standalone host.
#[derive(Debug, Clone, PartialEq)]
pub struct ClusterNode {
    pub name: String,
    pub ip: Option<String>,
    pub online: bool,
    pub cpu: Option<f32>,
    pub mem: Option<u64>,
    pub maxmem: Option<u64>,
}

/// Detected Proxmox server topology (standalone host vs multi-node cluster).
#[derive(Debug, Clone, PartialEq)]
pub enum ClusterTopology {
    Standalone {
        node: String,
        online: bool,
    },
    Cluster {
        name: Option<String>,
        quorate: Option<bool>,
        nodes: Vec<ClusterNode>,
    },
}

impl ClusterTopology {
    pub fn is_cluster(&self) -> bool {
        matches!(self, ClusterTopology::Cluster { .. })
    }
}

/// Full live snapshot returned by [`discover_cluster`].
#[derive(Debug, Clone)]
pub struct ClusterSnapshot {
    pub topology: ClusterTopology,
    pub resources: Vec<ProxmoxResource>,
    /// Host that answered (primary host or a cluster failover node).
    pub active_host: String,
    pub(crate) probes: ProbeCache,
    /// Additional node IPs discovered in a cluster (for automatic failover).
    pub fallback_hosts: Vec<String>,
}

/// Authentication method against the Proxmox VE API.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProxmoxAuth {
    /// API Token (`Authorization: PVEAPIToken=user@realm!tokenid=secret`).
    #[default]
    ApiToken,
    /// Username + password (`POST /api2/json/access/ticket`, supports TOTP 2FA).
    Password,
}

impl ProxmoxAuth {
    pub const ALL: [ProxmoxAuth; 2] = [ProxmoxAuth::ApiToken, ProxmoxAuth::Password];

    pub fn label(self) -> &'static str {
        match self {
            ProxmoxAuth::ApiToken => tr!("API Token"),
            ProxmoxAuth::Password => tr!("Password"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ProxmoxTarget {
    #[serde(default)]
    pub mode: ProxmoxMode,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Additional cluster node hosts/IPs tried if `host` is unreachable.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fallback_hosts: Vec<String>,
    /// Saved Proxmox Server profile id this target belongs to (or represents).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    /// Cluster node name (e.g. `pve`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub node: String,
    #[serde(default)]
    pub resource: ResourceKind,
    /// VMID for QEMU or LXC (unused for [`ResourceKind::Node`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vmid: Option<u32>,
    #[serde(default)]
    pub console: ConsoleKind,
    /// Automatically start a stopped VM/LXC when opening a Machine profile.
    #[serde(default)]
    pub auto_start: bool,
    #[serde(default)]
    pub auth: ProxmoxAuth,
    /// User (`root@pam`) or API token id (`root@pam!cefiro-terminal`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// Profile id whose password or API token secret is stored in the Keychain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Display & input options for `noVNC` sessions.
    #[serde(default)]
    pub vnc_options: crate::vnc_client::VncOptions,
    /// Where the connection leaves from (see `gateway.rs`); `None` = from the Mac.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<crate::gateway::Gateway>,
}

impl Default for ProxmoxTarget {
    fn default() -> Self {
        Self {
            mode: ProxmoxMode::Machine,
            host: String::new(),
            port: DEFAULT_PORT,
            fallback_hosts: Vec::new(),
            server_id: None,
            node: String::new(),
            resource: ResourceKind::Qemu,
            vmid: None,
            console: ConsoleKind::Auto,
            auto_start: false,
            auth: ProxmoxAuth::ApiToken,
            user: String::new(),
            keychain_id: None,
            name: None,
            vnc_options: crate::vnc_client::VncOptions::default(),
            gateway: None,
        }
    }
}

impl ProxmoxTarget {
    pub fn label(&self) -> String {
        if let Some(n) = &self.name
            && !n.trim().is_empty()
        {
            return n.clone();
        }
        if self.mode == ProxmoxMode::Server {
            return format!("pve {}", self.host);
        }
        match (self.resource, self.vmid) {
            (ResourceKind::Qemu, Some(id)) => format!("pve {}/vm-{id}", self.node),
            (ResourceKind::Lxc, Some(id)) => format!("pve {}/ct-{id}", self.node),
            (ResourceKind::Node, _) if !self.node.is_empty() => format!("pve {}", self.node),
            _ => format!("pve {}", self.host),
        }
    }

    /// Derive a single-machine console target from this server target.
    pub fn machine_target(&self, res: &ProxmoxResource, console: ConsoleKind) -> ProxmoxTarget {
        ProxmoxTarget {
            mode: ProxmoxMode::Machine,
            host: self.host.clone(),
            port: self.port,
            fallback_hosts: self.fallback_hosts.clone(),
            server_id: self.server_id.clone(),
            node: res.node.clone(),
            resource: res.resource,
            vmid: res.vmid,
            console,
            auto_start: false,
            auth: self.auth,
            user: self.user.clone(),
            keychain_id: self.keychain_id.clone(),
            name: Some(res.name.clone()),
            vnc_options: self.vnc_options.clone(),
            gateway: self.gateway.clone(),
        }
    }
}

/// One discoverable resource returned by [`discover_cluster`].
#[derive(Debug, Clone, PartialEq)]
pub struct ProxmoxResource {
    pub node: String,
    pub resource: ResourceKind,
    pub vmid: Option<u32>,
    pub name: String,
    pub status: String,
    pub template: bool,
    pub cpu: Option<f32>,
    pub mem: Option<u64>,
    pub maxmem: Option<u64>,
    pub probe: ConsoleProbe,
}

// ---- Session entry points ---------------------------------------------------

struct TermResizer(flume::Sender<GridSize>);
impl Resizer for TermResizer {
    fn resize(&self, size: GridSize, _: u16, _: u16) {
        let _ = self.0.send(size);
    }
}

/// Open a Proxmox VE machine session (`Auto`, `noVNC`, or `termproxy` native
/// terminal), optionally restoring a saved terminal snapshot first.
///
/// The session always carries both a `TermResizer` and an inactive `Remote`
/// handle so `ConsoleKind::Auto` can inspect the VM's video/serial hardware
/// after authenticating and seamlessly enter either graphical noVNC or native
/// terminal mode.
pub fn connect_session_with_snapshot(target: ProxmoxTarget, snapshot: Option<&[u8]>) -> Session {
    if target.mode == ProxmoxMode::Server {
        let (screen_tx, screen_rx) = flume::bounded::<Vec<u8>>(1);
        let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
        struct IdleResize;
        impl Resizer for IdleResize {
            fn resize(&self, _: GridSize, _: u16, _: u16) {}
        }
        let mut session = Session::from_streams(
            GridSize { cols: 80, rows: 24 },
            Box::new(ChanReader {
                rx: screen_rx,
                pending: Vec::new(),
            }),
            Box::new(ChanWriter(keys_tx)),
            Box::new(IdleResize),
        );
        session.launch = Some(Launch::Proxmox(target));
        // Keep the stream open until the dashboard pane is closed.
        runtime().spawn(async move {
            let _hold = screen_tx;
            while keys_rx.recv_async().await.is_ok() {}
        });
        return session;
    }
    let (screen_tx, screen_rx) = flume::bounded::<Vec<u8>>(256);
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let (resize_tx, resize_rx) = flume::unbounded::<GridSize>();
    let snap = (target.console != ConsoleKind::Novnc).then_some(snapshot).flatten();
    let mut session = Session::from_streams_with_snapshot(
        GridSize { cols: 80, rows: 24 },
        Box::new(ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(ChanWriter(keys_tx)),
        Box::new(TermResizer(resize_tx)),
        snap,
    );
    session.launch = Some(Launch::Proxmox(target.clone()));
    let (remote, input) = Remote::new(session.waker());
    {
        let o = &target.vnc_options;
        // Only while not watching only: the view checks `view_only` live.
        remote.offer_clipboard.store(o.clipboard.to_remote(), Ordering::Relaxed);
        remote.cmd_as_ctrl.store(o.cmd_as_ctrl, Ordering::Relaxed);
        remote.actual_size.store(o.actual_size, Ordering::Relaxed);
        remote.view_only.store(o.view_only, Ordering::Relaxed);
    }
    session.remote = Some(remote.clone());
    session.link = remote.link.clone();
    let down = session.down.clone();
    let tty = Tty::new(screen_tx.clone(), keys_rx.clone());
    session.secret_prompt = tty.secret_prompt.clone();

    runtime().spawn(async move {
        use crate::session::{DownInfo, DownWait, set_down, set_down_wait};
        let mut last_size = GridSize { cols: 80, rows: 24 };
        loop {
            crate::session::set_link(&remote.link, crate::session::LINK_CONNECTING);
            set_down(&down, None);
            while let Ok(sz) = resize_rx.try_recv() {
                last_size = sz;
            }
            let (t, y, rm, i, stx, krx, rrx) = (
                target.clone(),
                tty.clone(),
                remote.clone(),
                input.clone(),
                screen_tx.clone(),
                keys_rx.clone(),
                resize_rx.clone(),
            );
            let sz_init = last_size;
            let r = match runtime()
                .spawn(async move {
                    let mut sz = sz_init;
                    // Closing the pane stops it wherever it is.
                    let res = tokio::select! {
                        r = run_machine(&t, &y, &rm, &i, &stx, &krx, &rrx, &mut sz) => r,
                        _ = crate::remote::until_pane_gone(&krx) => Ok(()),
                    };
                    (res, sz)
                })
                .await
            {
                Ok((res, sz)) => {
                    last_size = sz;
                    res
                }
                Err(e) => Err(anyhow!("{}", tr!("internal Proxmox connection error: {e}", e = e))),
            };
            remote.set_active(false);
            let was_up = remote.link.load(Ordering::Relaxed) == crate::session::LINK_UP;
            let why = match r {
                Ok(()) => {
                    crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
                    break;
                }
                Err(e) => format!("{e:#}"),
            };
            crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
            let auto = was_up && target.vnc_options.auto_reconnect;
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

// ---- Proxmox REST API helpers -----------------------------------------------

/// Trust and save a Proxmox server's SHA-256 certificate fingerprint (used by
/// the dashboard and the profile editor's VM picker after explicit user
/// confirmation).
pub fn trust_host_fingerprint(
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    fingerprint: &str,
) -> Result<()> {
    crate::web::trust_host_fingerprint(&SERVICE, gateway, host, port, fingerprint)
}

/// Reusable HTTP/1.1 Keep-Alive TLS session to a Proxmox VE host.
struct ApiClient {
    host: String,
    port: u16,
    hh: String,
    user: String,
    gateway: Option<crate::gateway::Gateway>,
    conn: Option<(TlsStream, Vec<u8>)>,
}

impl ApiClient {
    fn new(host: String, port: u16, user: String, gateway: Option<crate::gateway::Gateway>) -> Self {
        let hh = host_header(&host, port);
        Self {
            host,
            port,
            hh,
            user,
            gateway,
            conn: None,
        }
    }

    async fn request_non_interactive(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> std::result::Result<HttpResponse, ListError> {
        for attempt in 0..2 {
            let reused = self.conn.is_some();
            if self.conn.is_none() {
                let (stream, obs) =
                    connect_tls(&SERVICE, self.gateway.as_ref(), &self.host, self.port, &self.user, None)
                        .await
                        .map_err(|e| ListError::Other(format!("{e:#}")))?;
                verify_tofu_non_interactive(&SERVICE, self.gateway.as_ref(), &self.host, self.port, &obs)?;
                self.conn = Some((stream, Vec::with_capacity(2048)));
            }
            let (stream, buf) = self.conn.as_mut().unwrap();
            match http_request_keepalive(stream, buf, method, path, &self.hh, headers, body, true).await {
                Ok(resp) => {
                    if !resp.keep_alive {
                        self.conn = None;
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    self.conn = None;
                    if reused && attempt == 0 && method == "GET" {
                        continue;
                    }
                    return Err(ListError::Other(format!("{e:#}")));
                }
            }
        }
        Err(ListError::Other("Proxmox API request failed".into()))
    }

    async fn request_interactive(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
        tty: &Tty,
    ) -> Result<HttpResponse> {
        for attempt in 0..2 {
            let reused = self.conn.is_some();
            if self.conn.is_none() {
                let stream =
                    open_verified_tls(&SERVICE, self.gateway.as_ref(), &self.host, self.port, &self.user, tty).await?;
                self.conn = Some((stream, Vec::with_capacity(2048)));
            }
            let (stream, buf) = self.conn.as_mut().unwrap();
            match http_request_keepalive(stream, buf, method, path, &self.hh, headers, body, true).await {
                Ok(resp) => {
                    if !resp.keep_alive {
                        self.conn = None;
                    }
                    return Ok(resp);
                }
                Err(e) => {
                    self.conn = None;
                    if reused && attempt == 0 && method == "GET" {
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        bail!("Proxmox API request failed")
    }
}

#[derive(Clone)]
enum AuthCreds {
    ApiToken { header: String },
    Ticket { cookie: String, csrf: String },
}

impl AuthCreds {
    fn headers(&self, is_post: bool) -> Vec<(&'static str, &str)> {
        match self {
            AuthCreds::ApiToken { header } => vec![("Authorization", header.as_str())],
            AuthCreds::Ticket { cookie, csrf } => {
                if is_post && !csrf.is_empty() {
                    vec![("Cookie", cookie.as_str()), ("CSRFPreventionToken", csrf.as_str())]
                } else {
                    vec![("Cookie", cookie.as_str())]
                }
            }
        }
    }
}

fn parse_pve_json(resp: &HttpResponse) -> Result<serde_json::Value> {
    if resp.status == 401 {
        bail!(
            "{}",
            tr!(
                "Proxmox authentication failed (HTTP 401: {})",
                if resp.reason.is_empty() {
                    "Unauthorized"
                } else {
                    &resp.reason
                }
            )
        );
    }
    if resp.status == 403 {
        bail!(
            "{}",
            tr!(
                "Proxmox permission denied (HTTP 403: {})",
                if resp.reason.is_empty() {
                    "Forbidden"
                } else {
                    &resp.reason
                }
            )
        );
    }
    if !(200..300).contains(&resp.status) {
        let snippet = String::from_utf8_lossy(&resp.body);
        let detail = snippet.trim();
        if detail.is_empty() {
            bail!("Proxmox HTTP {} {}", resp.status, resp.reason);
        } else {
            bail!("Proxmox HTTP {} {}: {detail}", resp.status, resp.reason);
        }
    }
    let val: serde_json::Value = serde_json::from_slice(&resp.body).context("invalid JSON from Proxmox")?;
    Ok(val.get("data").cloned().unwrap_or(val))
}

// ---- Video / console auto-detection & topology parsing ----------------------

fn json_is_truthy(v: &serde_json::Value) -> bool {
    v.as_i64().is_some_and(|n| n != 0)
        || v.as_bool() == Some(true)
        || v.as_str().is_some_and(|s| s == "1" || s.eq_ignore_ascii_case("true"))
}

/// Inspect a QEMU VM `/config` JSON payload and determine its video/serial
/// console compatibility and preferred transport.
pub fn analyze_qemu_config(cfg: &serde_json::Value) -> ConsoleProbe {
    if cfg.get("template").is_some_and(json_is_truthy) {
        return ConsoleProbe {
            compatible: false,
            primary: None,
            secondary: None,
            tag: VideoTag::Template,
            detail: tr!("VM template (cannot be started or connected)").into(),
            serial_device: None,
        };
    }
    let raw_vga = cfg.get("vga").and_then(|v| v.as_str()).unwrap_or("").trim();
    let vga_type = raw_vga.split(',').next().unwrap_or("").trim().to_ascii_lowercase();
    let has_socket = |k: &str| {
        cfg.get(k)
            .and_then(|v| v.as_str())
            .is_some_and(|s| s.trim().starts_with("socket"))
    };
    let has_serial0 = has_socket("serial0");
    let first_serial = ["serial0", "serial1", "serial2", "serial3"]
        .into_iter()
        .find(|k| has_socket(k))
        .map(str::to_string);
    let has_any_serial_socket = first_serial.is_some();

    if vga_type.starts_with("serial") {
        let matched = if has_socket(vga_type.as_str()) {
            Some(vga_type.clone())
        } else if has_serial0 {
            Some("serial0".to_string())
        } else {
            None
        };
        if let Some(dev) = matched {
            return ConsoleProbe {
                compatible: true,
                primary: Some(ResolvedConsole::Terminal),
                secondary: None,
                tag: VideoTag::Serial,
                detail: format!("vga: {vga_type} + serial socket"),
                serial_device: Some(dev),
            };
        }
        return ConsoleProbe {
            compatible: false,
            primary: None,
            secondary: None,
            tag: VideoTag::NoConsole,
            detail: format!("vga: {vga_type} (missing socket)"),
            serial_device: None,
        };
    }

    if vga_type == "none" {
        if has_serial0 || has_any_serial_socket {
            return ConsoleProbe {
                compatible: true,
                primary: Some(ResolvedConsole::Terminal),
                secondary: None,
                tag: VideoTag::SerialHeadless,
                detail: "vga: none + serial0: socket".into(),
                serial_device: first_serial,
            };
        }
        return ConsoleProbe {
            compatible: false,
            primary: None,
            secondary: None,
            tag: VideoTag::NoConsole,
            detail: tr!("vga: none without serial0 socket").into(),
            serial_device: None,
        };
    }

    if vga_type.starts_with("qxl") {
        let detail = if has_serial0 {
            format!("vga: {vga_type} (SPICE/noVNC) + serial0")
        } else {
            format!("vga: {vga_type} (SPICE/noVNC)")
        };
        return ConsoleProbe {
            compatible: true,
            primary: Some(ResolvedConsole::Novnc),
            secondary: has_serial0.then_some(ResolvedConsole::Terminal),
            tag: VideoTag::NovncQxl,
            detail,
            serial_device: first_serial,
        };
    }

    let vga_display = if vga_type.is_empty() { "std" } else { vga_type.as_str() };
    if has_serial0 {
        ConsoleProbe {
            compatible: true,
            primary: Some(ResolvedConsole::Novnc),
            secondary: Some(ResolvedConsole::Terminal),
            tag: VideoTag::NovncAndSerial,
            detail: format!("vga: {vga_display} + serial0: socket"),
            serial_device: first_serial,
        }
    } else {
        ConsoleProbe {
            compatible: true,
            primary: Some(ResolvedConsole::Novnc),
            secondary: None,
            tag: VideoTag::Novnc,
            detail: format!("vga: {vga_display}"),
            serial_device: first_serial,
        }
    }
}

/// Inspect an LXC container `/config` JSON payload.
pub fn analyze_lxc_config(cfg: &serde_json::Value) -> ConsoleProbe {
    if cfg.get("template").is_some_and(json_is_truthy) {
        return ConsoleProbe {
            compatible: false,
            primary: None,
            secondary: None,
            tag: VideoTag::Template,
            detail: tr!("Container template (cannot be started or connected)").into(),
            serial_device: None,
        };
    }
    let cmode = cfg
        .get("cmode")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("tty");
    ConsoleProbe {
        compatible: true,
        primary: Some(ResolvedConsole::Terminal),
        secondary: Some(ResolvedConsole::Novnc),
        tag: VideoTag::LxcTerminal,
        detail: format!("LXC cmode: {cmode}"),
        serial_device: None,
    }
}

pub fn probe_for_node() -> ConsoleProbe {
    ConsoleProbe {
        compatible: true,
        primary: Some(ResolvedConsole::Terminal),
        secondary: Some(ResolvedConsole::Novnc),
        tag: VideoTag::NodeShell,
        detail: tr!("Proxmox host shell").into(),
        serial_device: None,
    }
}

fn fallback_probe_without_config(resource: ResourceKind, template: bool) -> ConsoleProbe {
    if template {
        return ConsoleProbe {
            compatible: false,
            primary: None,
            secondary: None,
            tag: VideoTag::Template,
            detail: tr!("Template").into(),
            serial_device: None,
        };
    }
    match resource {
        ResourceKind::Node => probe_for_node(),
        ResourceKind::Lxc => ConsoleProbe {
            compatible: true,
            primary: Some(ResolvedConsole::Terminal),
            secondary: Some(ResolvedConsole::Novnc),
            tag: VideoTag::LxcTerminal,
            detail: "LXC".into(),
            serial_device: None,
        },
        ResourceKind::Qemu => ConsoleProbe {
            compatible: true,
            primary: Some(ResolvedConsole::Novnc),
            secondary: None,
            tag: VideoTag::AutoUnknown,
            detail: tr!("Auto (config unreadable; requires VM.Audit)").into(),
            serial_device: None,
        },
    }
}

/// Parse `/api2/json/cluster/status` into standalone vs multi-node cluster topology.
pub fn parse_cluster_status(data: &serde_json::Value) -> Option<ClusterTopology> {
    let arr = data.as_array()?;
    let mut cluster_name: Option<String> = None;
    let mut quorate: Option<bool> = None;
    let mut is_cluster = false;
    let mut nodes: Vec<ClusterNode> = Vec::new();
    for item in arr {
        match item.get("type").and_then(|v| v.as_str()) {
            Some("cluster") => {
                is_cluster = true;
                cluster_name = item
                    .get("name")
                    .and_then(|v| v.as_str())
                    .filter(|s| !s.is_empty())
                    .map(String::from);
                quorate = item.get("quorate").map(json_is_truthy);
            }
            Some("node") => {
                if let Some(name) = item.get("name").and_then(|v| v.as_str()) {
                    let ip = item
                        .get("ip")
                        .and_then(|v| v.as_str())
                        .filter(|s| !s.is_empty())
                        .map(String::from);
                    let online = item.get("online").map(json_is_truthy).unwrap_or(true);
                    nodes.push(ClusterNode {
                        name: name.to_string(),
                        ip,
                        online,
                        cpu: None,
                        mem: None,
                        maxmem: None,
                    });
                }
            }
            _ => {}
        }
    }
    nodes.sort_by(|a, b| a.name.cmp(&b.name));
    if is_cluster || nodes.len() > 1 {
        Some(ClusterTopology::Cluster {
            name: cluster_name,
            quorate,
            nodes,
        })
    } else if let Some(only) = nodes.into_iter().next() {
        Some(ClusterTopology::Standalone {
            node: only.name,
            online: only.online,
        })
    } else {
        None
    }
}

fn candidate_hosts(primary: &str, fallbacks: &[String]) -> Vec<String> {
    let mut hosts = Vec::new();
    let p = primary.trim();
    if !p.is_empty() {
        hosts.push(p.to_string());
    }
    for h in fallbacks {
        let h = h.trim();
        if !h.is_empty() && !hosts.iter().any(|x| x.eq_ignore_ascii_case(h)) {
            hosts.push(h.to_string());
        }
    }
    hosts
}

fn proxy_endpoint(
    resource: ResourceKind,
    node: &str,
    vmid: Option<u32>,
    console: ResolvedConsole,
) -> Result<(String, &'static str)> {
    let n = url_encode(node.trim());
    if n.is_empty() {
        bail!("{}", tr!("Proxmox node name is required"));
    }
    let need_vmid = || vmid.ok_or_else(|| anyhow!("{}", tr!("VMID is required")));
    Ok(match (resource, console) {
        (ResourceKind::Qemu, ResolvedConsole::Novnc) => (
            format!("/api2/json/nodes/{n}/qemu/{}/vncproxy", need_vmid()?),
            "websocket=1&generate-password=1",
        ),
        (ResourceKind::Lxc, ResolvedConsole::Novnc) => (
            format!("/api2/json/nodes/{n}/lxc/{}/vncproxy", need_vmid()?),
            "websocket=1",
        ),
        (ResourceKind::Node, ResolvedConsole::Novnc) => (format!("/api2/json/nodes/{n}/vncshell"), "websocket=1"),
        (ResourceKind::Qemu, ResolvedConsole::Terminal) => {
            (format!("/api2/json/nodes/{n}/qemu/{}/termproxy", need_vmid()?), "")
        }
        (ResourceKind::Lxc, ResolvedConsole::Terminal) => {
            (format!("/api2/json/nodes/{n}/lxc/{}/termproxy", need_vmid()?), "")
        }
        (ResourceKind::Node, ResolvedConsole::Terminal) => (format!("/api2/json/nodes/{n}/termproxy"), ""),
    })
}

fn ws_endpoint(resource: ResourceKind, node: &str, vmid: Option<u32>, port: &str, ticket: &str) -> Result<String> {
    let n = url_encode(node.trim());
    let enc_ticket = url_encode(ticket);
    let enc_port = url_encode(port);
    let need_vmid = || vmid.ok_or_else(|| anyhow!("{}", tr!("VMID is required")));
    Ok(match resource {
        ResourceKind::Qemu => {
            format!(
                "/api2/json/nodes/{n}/qemu/{}/vncwebsocket?port={enc_port}&vncticket={enc_ticket}",
                need_vmid()?
            )
        }
        ResourceKind::Lxc => {
            format!(
                "/api2/json/nodes/{n}/lxc/{}/vncwebsocket?port={enc_port}&vncticket={enc_ticket}",
                need_vmid()?
            )
        }
        ResourceKind::Node => {
            format!("/api2/json/nodes/{n}/vncwebsocket?port={enc_port}&vncticket={enc_ticket}")
        }
    })
}

struct ProxyTicket {
    port: String,
    ticket: String,
    /// One-time VNC password when `generate-password=1` was returned (QEMU).
    password: Option<String>,
    user: String,
}

fn parse_proxy_ticket(data: &serde_json::Value) -> Result<ProxyTicket> {
    let port = data
        .get("port")
        .and_then(|v| {
            v.as_str()
                .map(String::from)
                .or_else(|| v.as_u64().map(|n| n.to_string()))
        })
        .ok_or_else(|| anyhow!("Proxmox proxy response missing port"))?;
    let ticket = data
        .get("ticket")
        .and_then(|v| v.as_str())
        .map(String::from)
        .ok_or_else(|| anyhow!("Proxmox proxy response missing ticket"))?;
    let password = data.get("password").and_then(|v| v.as_str()).map(String::from);
    let user = data.get("user").and_then(|v| v.as_str()).unwrap_or("").to_string();
    Ok(ProxyTicket {
        port,
        ticket,
        password,
        user,
    })
}

async fn open_interactive_client(target: &ProxmoxTarget, tty: &Tty) -> Result<ApiClient> {
    let hosts = candidate_hosts(&target.host, &target.fallback_hosts);
    if hosts.is_empty() {
        bail!("{}", tr!("Host is required"));
    }
    let mut last_err: Option<anyhow::Error> = None;
    for (idx, host) in hosts.iter().enumerate() {
        if idx > 0 {
            tty.info(&tr!(
                "Primary node unreachable; trying cluster node {host}…",
                host = host
            ));
        }
        match connect_tls(
            &SERVICE,
            target.gateway.as_ref(),
            host,
            target.port,
            &target.user,
            Some(tty),
        )
        .await
        {
            Ok((stream, obs)) => {
                // Never fall back past a certificate mismatch or user refusal.
                verify_tofu_interactive(&SERVICE, target.gateway.as_ref(), host, target.port, &obs, tty).await?;
                let mut api = ApiClient::new(host.clone(), target.port, target.user.clone(), target.gateway.clone());
                api.conn = Some((stream, Vec::with_capacity(2048)));
                return Ok(api);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("{}", tr!("Host is required"))))
}

async fn authenticate_interactive(
    target: &ProxmoxTarget,
    api: &mut ApiClient,
    tty: &Tty,
) -> Result<(AuthCreds, Option<String>)> {
    let saved = crate::keychain::get_async(target.keychain_id.clone()).await;
    let user = target.user.trim();
    if user.is_empty() {
        bail!("{}", tr!("Proxmox user or API token ID is required"));
    }
    let mut newly_typed: Option<String> = None;
    let secret = match saved.clone() {
        Some(s) if !s.is_empty() => s,
        _ => {
            let prompt = match target.auth {
                ProxmoxAuth::ApiToken => tr!("API token secret for {}: ", user),
                ProxmoxAuth::Password => tr!("Password for {} on {}: ", user, api.host),
            };
            let s = tty.read_line(&prompt, false).await?;
            newly_typed = Some(s.clone());
            s
        }
    };

    match target.auth {
        ProxmoxAuth::ApiToken => {
            let trimmed = secret.trim();
            let newly_typed = newly_typed.map(|s| s.trim().to_string());
            let header = format!("PVEAPIToken={user}={trimmed}");
            Ok((AuthCreds::ApiToken { header }, newly_typed))
        }
        ProxmoxAuth::Password => {
            let username = if user.contains('@') {
                user.to_string()
            } else {
                format!("{user}@pam")
            };
            let body = format!("username={}&password={}", url_encode(&username), url_encode(&secret));
            let resp = api
                .request_interactive("POST", "/api2/json/access/ticket", &[], &body, tty)
                .await?;
            if resp.status == 401
                && saved.is_some()
                && let Some(id) = &target.keychain_id
            {
                crate::keychain::forget(id);
            }
            let mut data = parse_pve_json(&resp)?;

            // Handle optional Proxmox 2FA / TOTP challenge.
            let need_tfa = data.get("NeedTFA").is_some_and(json_is_truthy);
            if need_tfa {
                let challenge = data
                    .get("ticket")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("Proxmox TFA challenge missing ticket"))?;
                let code = tty.read_line(tr!("Proxmox 2FA / TOTP code: "), true).await?;
                let code = code.trim();
                let tfa_pass = if code.contains(':') {
                    code.to_string()
                } else {
                    format!("totp:{code}")
                };
                let body2 = format!(
                    "username={}&password={}&tfa-challenge={}",
                    url_encode(&username),
                    url_encode(&tfa_pass),
                    url_encode(challenge)
                );
                let resp2 = api
                    .request_interactive("POST", "/api2/json/access/ticket", &[], &body2, tty)
                    .await?;
                data = parse_pve_json(&resp2)?;
            }

            let ticket = data
                .get("ticket")
                .and_then(|v| v.as_str())
                .ok_or_else(|| anyhow!("Proxmox login response missing ticket"))?;
            let csrf = data
                .get("CSRFPreventionToken")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            Ok((
                AuthCreds::Ticket {
                    cookie: format!("PVEAuthCookie={ticket}"),
                    csrf,
                },
                newly_typed,
            ))
        }
    }
}

fn resource_api_segment(resource: ResourceKind) -> Option<&'static str> {
    match resource {
        ResourceKind::Qemu => Some("qemu"),
        ResourceKind::Lxc => Some("lxc"),
        ResourceKind::Node => None,
    }
}

fn parse_vmid(v: &serde_json::Value) -> Option<u32> {
    v.as_u64()
        .and_then(|n| u32::try_from(n).ok())
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u32>().ok()))
}

/// If a VM/LXC migrated to another node in a cluster, look up its current node.
async fn relocate_vm_node(
    api: &mut ApiClient,
    auth: &AuthCreds,
    resource: ResourceKind,
    vmid: u32,
    tty: &Tty,
) -> Option<String> {
    let want_type = resource_api_segment(resource)?;
    let resp = api
        .request_interactive(
            "GET",
            "/api2/json/cluster/resources?type=vm",
            &auth.headers(false),
            "",
            tty,
        )
        .await
        .ok()?;
    let data = parse_pve_json(&resp).ok()?;
    for item in data.as_array()? {
        let same_id = item.get("vmid").and_then(parse_vmid) == Some(vmid);
        let same_kind = item.get("type").and_then(|v| v.as_str()) == Some(want_type);
        if same_id && same_kind {
            return item.get("node").and_then(|v| v.as_str()).map(String::from);
        }
    }
    None
}

/// Unified Proxmox machine session: handles failover, HA node relocation,
/// stopped-VM startup, hardware console auto-detection (`Auto`), and opens
/// either `noVNC` or native `termproxy`.
#[allow(clippy::too_many_arguments)]
async fn run_machine(
    target: &ProxmoxTarget,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    resize_rx: &flume::Receiver<GridSize>,
    last_size: &mut GridSize,
) -> Result<()> {
    tty.info(&tr!(
        "Connecting to {}:{} (Proxmox — {})…",
        target.host,
        target.port,
        target.label()
    ));
    let mut api = tokio::select! {
        r = open_interactive_client(target, tty) => r?,
        _ = crate::remote::until_closed(input) => return Ok(()),
    };
    let (auth, mut newly_typed) = tokio::select! {
        r = authenticate_interactive(target, &mut api, tty) => r?,
        _ = crate::remote::until_closed(input) => return Ok(()),
    };

    let mut node = target.node.trim().to_string();
    if node.is_empty() {
        bail!("{}", tr!("Proxmox node name is required"));
    }
    let mut token_verified = false;

    // 1. Check live VM/LXC status, relocate if migrated in cluster, and offer to start if stopped.
    if let (Some(seg), Some(vmid)) = (resource_api_segment(target.resource), target.vmid) {
        let status_path = |n: &str| format!("/api2/json/nodes/{}/{seg}/{vmid}/status/current", url_encode(n));
        let mut resp = api
            .request_interactive("GET", &status_path(&node), &auth.headers(false), "", tty)
            .await?;
        if resp.status == 401
            && !token_verified
            && matches!(target.auth, ProxmoxAuth::ApiToken)
            && newly_typed.is_none()
            && let Some(id) = &target.keychain_id
        {
            crate::keychain::forget(id);
        }
        if resp.status == 401 {
            parse_pve_json(&resp)?;
        }
        if matches!(resp.status, 404 | 500 | 595 | 596)
            && let Some(new_node) = relocate_vm_node(&mut api, &auth, target.resource, vmid, tty).await
            && new_node != node
        {
            tty.info(&tr!(
                "VM {vmid} moved to node “{new_node}”; connecting there…",
                vmid = vmid,
                new_node = new_node
            ));
            node = new_node;
            resp = api
                .request_interactive("GET", &status_path(&node), &auth.headers(false), "", tty)
                .await?;
        }
        if (200..300).contains(&resp.status)
            && let Ok(data) = parse_pve_json(&resp)
        {
            token_verified = true;
            if let (Some(id), Some(secret)) = (&target.keychain_id, newly_typed.take()) {
                crate::keychain::set(id, &secret);
            }
            let status = data.get("status").and_then(|v| v.as_str()).unwrap_or("");
            if status == "stopped" || status == "paused" {
                let action = if status == "paused" {
                    PowerAction::Resume
                } else {
                    PowerAction::Start
                };
                let should_start = if target.auto_start {
                    tty.info(&tr!("“{}” is stopped; starting it automatically…", target.label()));
                    true
                } else {
                    let prompt = tr!("“{}” is stopped. Start it now? (y/N) ", target.label());
                    let ans = tokio::select! {
                        r = tty.read_line(&prompt, true) => r?,
                        _ = crate::remote::until_closed(input) => return Ok(()),
                    };
                    let a = ans.trim().to_ascii_lowercase();
                    matches!(a.as_str(), "y" | "yes" | "s" | "si" | "sí")
                };
                if !should_start {
                    bail!("{}", tr!("The machine is stopped."));
                }
                let start_path = format!(
                    "/api2/json/nodes/{}/{seg}/{vmid}/status/{}",
                    url_encode(&node),
                    action.api_segment()
                );
                let sresp = api
                    .request_interactive("POST", &start_path, &auth.headers(true), "", tty)
                    .await?;
                parse_pve_json(&sresp)?;
                tty.info(tr!("Waiting for the machine to start…"));
                let deadline = std::time::Instant::now() + Duration::from_secs(45);
                loop {
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                        _ = crate::remote::until_closed(input) => return Ok(()),
                    }
                    let poll = api
                        .request_interactive("GET", &status_path(&node), &auth.headers(false), "", tty)
                        .await?;
                    if let Ok(d) = parse_pve_json(&poll)
                        && d.get("status").and_then(|v| v.as_str()) == Some("running")
                    {
                        break;
                    }
                    if std::time::Instant::now() >= deadline {
                        bail!("{}", tr!("Timed out waiting for the machine to start."));
                    }
                }
            }
        }
    }

    // 2. Resolve console format (auto-detecting video/serial hardware when `Auto`).
    let mut allow_serial_fallback = false;
    let mut serial_device: Option<String> = None;
    let resolved = match target.console {
        ConsoleKind::Novnc => ResolvedConsole::Novnc,
        ConsoleKind::Terminal => {
            if target.resource == ResourceKind::Qemu
                && let Some(vmid) = target.vmid
            {
                let cfg_path = format!("/api2/json/nodes/{}/qemu/{vmid}/config", url_encode(&node));
                if let Ok(cfg_resp) = api
                    .request_interactive("GET", &cfg_path, &auth.headers(false), "", tty)
                    .await
                    && (200..300).contains(&cfg_resp.status)
                    && let Ok(cfg) = parse_pve_json(&cfg_resp)
                {
                    token_verified = true;
                    serial_device = analyze_qemu_config(&cfg).serial_device;
                }
            }
            ResolvedConsole::Terminal
        }
        ConsoleKind::Auto => match (resource_api_segment(target.resource), target.vmid) {
            (None, _) => ResolvedConsole::Terminal, // Node shell
            (Some(seg), Some(vmid)) => {
                let cfg_path = format!("/api2/json/nodes/{}/{seg}/{vmid}/config", url_encode(&node));
                let cfg_resp = api
                    .request_interactive("GET", &cfg_path, &auth.headers(false), "", tty)
                    .await?;
                if (200..300).contains(&cfg_resp.status)
                    && let Ok(cfg) = parse_pve_json(&cfg_resp)
                {
                    token_verified = true;
                    let probe = match target.resource {
                        ResourceKind::Qemu => analyze_qemu_config(&cfg),
                        ResourceKind::Lxc => analyze_lxc_config(&cfg),
                        ResourceKind::Node => probe_for_node(),
                    };
                    if !probe.compatible {
                        bail!(
                            "{}",
                            tr!(
                                "This machine has no compatible console ({detail}).",
                                detail = probe.detail
                            )
                        );
                    }
                    serial_device = probe.serial_device;
                    let chosen = probe.primary.unwrap_or(ResolvedConsole::Novnc);
                    tty.info(&tr!("Console: {} ({})", probe.tag.badge(), probe.detail));
                    chosen
                } else if target.resource == ResourceKind::Lxc {
                    ResolvedConsole::Terminal
                } else {
                    // Missing VM.Audit permission on /config: try noVNC first, fall back to serial if rejected.
                    allow_serial_fallback = true;
                    ResolvedConsole::Novnc
                }
            }
            _ => bail!("{}", tr!("VMID is required")),
        },
    };

    // 3. Request proxy ticket (with automatic fallback to serial termproxy if Auto lacked VM.Audit).
    let (mut active_console, pt) = {
        let (proxy_path, base_body) = proxy_endpoint(target.resource, &node, target.vmid, resolved)?;
        let proxy_body = if resolved == ResolvedConsole::Terminal
            && target.resource == ResourceKind::Qemu
            && let Some(dev) = serial_device.as_deref()
        {
            format!("serial={}", url_encode(dev))
        } else {
            base_body.to_string()
        };
        let resp = api
            .request_interactive("POST", &proxy_path, &auth.headers(true), &proxy_body, tty)
            .await?;
        if resp.status == 401
            && !token_verified
            && matches!(target.auth, ProxmoxAuth::ApiToken)
            && newly_typed.is_none()
            && let Some(id) = &target.keychain_id
        {
            crate::keychain::forget(id);
        }
        match parse_pve_json(&resp) {
            Ok(data) => {
                if let (Some(id), Some(secret)) = (&target.keychain_id, newly_typed.take()) {
                    crate::keychain::set(id, &secret);
                }
                (resolved, parse_proxy_ticket(&data)?)
            }
            Err(first_err) if allow_serial_fallback && resolved == ResolvedConsole::Novnc => {
                tty.info(tr!("noVNC unavailable; switching automatically to serial terminal…"));
                let (tp_path, base_tp_body) =
                    proxy_endpoint(target.resource, &node, target.vmid, ResolvedConsole::Terminal)?;
                let tp_body = if target.resource == ResourceKind::Qemu
                    && let Some(dev) = serial_device.as_deref()
                {
                    format!("serial={}", url_encode(dev))
                } else {
                    base_tp_body.to_string()
                };
                let resp2 = api
                    .request_interactive("POST", &tp_path, &auth.headers(true), &tp_body, tty)
                    .await?;
                let data2 = parse_pve_json(&resp2).map_err(|_| first_err)?;
                if let (Some(id), Some(secret)) = (&target.keychain_id, newly_typed.take()) {
                    crate::keychain::set(id, &secret);
                }
                (ResolvedConsole::Terminal, parse_proxy_ticket(&data2)?)
            }
            Err(e) => return Err(e),
        }
    };

    let ws_path = ws_endpoint(target.resource, &node, target.vmid, &pt.port, &pt.ticket)?;
    api.conn.take();
    let ws_tls = open_verified_tls(
        &SERVICE,
        target.gateway.as_ref(),
        &api.host,
        api.port,
        &target.user,
        tty,
    )
    .await?;
    let ws = WsConn::connect(ws_tls, &ws_path, &api.hh, &auth.headers(false), Some("binary")).await?;
    match active_console {
        ResolvedConsole::Novnc => {
            let vnc_password = pt.password.or(Some(pt.ticket));
            let byte_stream = ws_into_byte_stream(ws);
            crate::vnc_client::run_rfb_stream(byte_stream, vnc_password, &target.vnc_options, tty, remote, input).await
        }
        ResolvedConsole::Terminal => {
            // Avoid accidentally triggering `active_console` mut warning while keeping match clean.
            active_console = ResolvedConsole::Terminal;
            let _ = active_console;
            run_termproxy_ws(ws, &pt, screen_tx, keys_rx, resize_rx, last_size, &remote.link).await
        }
    }
}

async fn run_termproxy_ws<S: AsyncRead + AsyncWrite + Unpin>(
    mut ws: WsConn<S>,
    pt: &ProxyTicket,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    resize_rx: &flume::Receiver<GridSize>,
    last_size: &mut GridSize,
    link: &crate::session::Link,
) -> Result<()> {
    // Proxmox termproxy initial authentication frame: "<user>:<ticket>\n".
    let hello = format!("{}:{}\n", pt.user, pt.ticket);
    ws.write_binary(hello.as_bytes()).await?;

    // Wait for server "OK" acknowledgement.
    let ack = tokio::time::timeout(Duration::from_secs(10), ws.read_msg())
        .await
        .map_err(|_| anyhow!("Proxmox terminal handshake timed out"))??;
    match ack {
        Some(WsMsg::Binary(b) | WsMsg::Text(b)) if b.starts_with(b"OK") => {
            crate::session::set_link(link, crate::session::LINK_UP);
            if b.len() > 2 {
                let _ = screen_tx.send_async(b[2..].to_vec()).await;
            }
        }
        Some(WsMsg::Binary(b) | WsMsg::Text(b)) => {
            bail!(
                "Proxmox terminal rejected ticket: {}",
                String::from_utf8_lossy(&b).trim()
            );
        }
        None => bail!("Proxmox terminal closed during handshake"),
    }

    // Drain any pending resize and announce initial terminal size.
    while let Ok(sz) = resize_rx.try_recv() {
        *last_size = sz;
    }
    let resize_msg = format!("1:{}:{}:", last_size.cols, last_size.rows);
    ws.write_binary(resize_msg.as_bytes()).await?;

    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // consume immediate tick

    loop {
        tokio::select! {
            msg = ws.read_msg() => {
                // The shell ended: pveproxy sends no close frame.
                if msg.as_ref().is_err_and(|e| e.is::<crate::web::ClosedWithoutFrame>()) {
                    return Ok(());
                }
                match msg? {
                    Some(WsMsg::Binary(data) | WsMsg::Text(data)) => {
                        if !data.is_empty() && screen_tx.send_async(data).await.is_err() {
                            ws.write_close().await;
                            return Ok(());
                        }
                    }
                    None => return Ok(()),
                }
            }
            keys = keys_rx.recv_async() => {
                let Ok(bytes) = keys else {
                    ws.write_close().await;
                    return Ok(());
                };
                if bytes.is_empty() {
                    continue;
                }
                let mut frame = Vec::with_capacity(bytes.len() + 16);
                let _ = write!(frame, "0:{}:", bytes.len());
                frame.extend_from_slice(&bytes);
                ws.write_binary(&frame).await?;
            }
            sz = resize_rx.recv_async() => {
                let Ok(mut sz) = sz else { break };
                while let Ok(newer) = resize_rx.try_recv() {
                    sz = newer;
                }
                *last_size = sz;
                let msg = format!("1:{}:{}:", sz.cols, sz.rows);
                ws.write_binary(msg.as_bytes()).await?;
            }
            _ = keepalive.tick() => {
                ws.write_binary(b"2").await?;
            }
        }
    }
    Ok(())
}

// ---- Non-interactive API helpers (Dashboard, Editor, Power Actions) ---------

async fn connect_non_interactive_client(
    host: &str,
    port: u16,
    fallback_hosts: &[String],
    auth: ProxmoxAuth,
    user: &str,
    secret: &str,
    gateway: Option<&crate::gateway::Gateway>,
) -> std::result::Result<(ApiClient, AuthCreds), ListError> {
    let hosts = candidate_hosts(host, fallback_hosts);
    let secret = if auth == ProxmoxAuth::ApiToken {
        secret.trim()
    } else {
        secret
    };
    let user = user.trim();
    if hosts.is_empty() {
        return Err(ListError::Other(tr!("Host is required").into()));
    }
    if user.is_empty() || secret.is_empty() {
        return Err(ListError::Other(tr!("User and password/token are required").into()));
    }

    let mut last_err: Option<ListError> = None;
    let mut chosen: Option<ApiClient> = None;
    for h in hosts {
        match connect_tls(&SERVICE, gateway, &h, port, user, None).await {
            Ok((stream, obs)) => {
                // Certificate errors never silently fall back to another host.
                verify_tofu_non_interactive(&SERVICE, gateway, &h, port, &obs)?;
                let mut client = ApiClient::new(h, port, user.to_string(), gateway.cloned());
                client.conn = Some((stream, Vec::with_capacity(2048)));
                chosen = Some(client);
                break;
            }
            Err(e) => last_err = Some(ListError::Other(format!("{e:#}"))),
        }
    }
    let mut api = chosen.ok_or_else(|| last_err.unwrap_or_else(|| ListError::Other(tr!("Host is required").into())))?;

    let creds = match auth {
        ProxmoxAuth::ApiToken => AuthCreds::ApiToken {
            header: format!("PVEAPIToken={user}={secret}"),
        },
        ProxmoxAuth::Password => {
            let username = if user.contains('@') {
                user.to_string()
            } else {
                format!("{user}@pam")
            };
            let body = format!("username={}&password={}", url_encode(&username), url_encode(secret));
            let resp = api
                .request_non_interactive("POST", "/api2/json/access/ticket", &[], &body)
                .await?;
            if resp.status == 401 {
                return Err(ListError::Rejected(tr!("Proxmox rejected the credentials.").into()));
            }
            let data = parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")))?;
            if data.get("NeedTFA").is_some_and(json_is_truthy) {
                return Err(ListError::Other(
                    tr!("This account requires 2FA; use an API token to load the VM list, or enter node & VMID manually.")
                        .into(),
                ));
            }
            let ticket = data
                .get("ticket")
                .and_then(|v| v.as_str())
                .ok_or_else(|| ListError::Other("Proxmox login missing ticket".into()))?;
            let csrf = data
                .get("CSRFPreventionToken")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .to_string();
            AuthCreds::Ticket {
                cookie: format!("PVEAuthCookie={ticket}"),
                csrf,
            }
        }
    };
    Ok((api, creds))
}

// Only a dashboard retains probes. Manual detection and console opens
// always read fresh configuration. Never cache a denied or failed request.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProbeCache {
    host: String,
    entries: std::collections::BTreeMap<String, (std::time::Instant, ConsoleProbe)>,
}

impl ProbeCache {
    fn lookup(&self, host: &str, path: &str) -> Option<(std::time::Instant, ConsoleProbe)> {
        let (when, probe) = self.entries.get(path)?;
        (self.host == host && when.elapsed().as_secs() < 60).then(|| (*when, probe.clone()))
    }
}

/// Discover topology (standalone vs multi-node cluster), all nodes/VMs/LXCs,
/// live status/CPU/RAM, and auto-detected video/console hardware (`vga`,
/// `serial0`, LXC `cmode`) over reusable HTTP/1.1 Keep-Alive connections.
#[allow(clippy::too_many_arguments)]
pub async fn discover_cluster(
    host: &str,
    port: u16,
    fallback_hosts: &[String],
    auth: ProxmoxAuth,
    user: &str,
    secret: &str,
    gateway: Option<&crate::gateway::Gateway>,
    probe_configs: bool,
    previous: Option<&ProbeCache>,
) -> std::result::Result<ClusterSnapshot, ListError> {
    let (mut api, creds) =
        connect_non_interactive_client(host, port, fallback_hosts, auth, user, secret, gateway).await?;

    // 1. Detect cluster vs standalone topology via `/cluster/status` (with `/nodes` fallback).
    let mut topology: Option<ClusterTopology> = None;
    {
        let resp = api
            .request_non_interactive("GET", "/api2/json/cluster/status", &creds.headers(false), "")
            .await?;
        if resp.status == 401 {
            return Err(ListError::Rejected(tr!("Proxmox rejected the credentials.").into()));
        }
        if (200..300).contains(&resp.status)
            && let Ok(data) = parse_pve_json(&resp)
        {
            topology = parse_cluster_status(&data);
        }
    }

    // 2. Fetch `/nodes` for per-node CPU/RAM metrics (and fallback topology if `/cluster/status` was 403).
    let mut out: Vec<ProxmoxResource> = Vec::new();
    let mut node_list: Vec<ClusterNode> = Vec::new();
    {
        let resp = api
            .request_non_interactive("GET", "/api2/json/nodes", &creds.headers(false), "")
            .await?;
        if resp.status == 401 {
            return Err(ListError::Rejected(tr!("Proxmox rejected the credentials.").into()));
        }
        let data = parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")))?;
        if let Some(arr) = data.as_array() {
            for item in arr {
                if let Some(node) = item.get("node").and_then(|v| v.as_str()) {
                    let status = item.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
                    let online = status == "online";
                    let cpu = item.get("cpu").and_then(|v| v.as_f64()).map(|c| c as f32);
                    let mem = item.get("mem").and_then(|v| v.as_u64());
                    let maxmem = item.get("maxmem").and_then(|v| v.as_u64());
                    node_list.push(ClusterNode {
                        name: node.to_string(),
                        ip: None,
                        online,
                        cpu,
                        mem,
                        maxmem,
                    });
                    out.push(ProxmoxResource {
                        node: node.to_string(),
                        resource: ResourceKind::Node,
                        vmid: None,
                        name: node.to_string(),
                        status,
                        template: false,
                        cpu,
                        mem,
                        maxmem,
                        probe: probe_for_node(),
                    });
                }
            }
        }
    }

    // Merge CPU/RAM from `/nodes` into `/cluster/status` topology, or build fallback topology.
    let topology = match topology {
        Some(ClusterTopology::Cluster {
            name,
            quorate,
            mut nodes,
        }) => {
            for n in &mut nodes {
                if let Some(m) = node_list.iter().find(|x| x.name == n.name) {
                    n.cpu = m.cpu;
                    n.mem = m.mem;
                    n.maxmem = m.maxmem;
                    n.online = n.online || m.online;
                }
            }
            ClusterTopology::Cluster { name, quorate, nodes }
        }
        Some(standalone) => standalone,
        None => {
            node_list.sort_by(|a, b| a.name.cmp(&b.name));
            if node_list.len() > 1 {
                ClusterTopology::Cluster {
                    name: None,
                    quorate: None,
                    nodes: node_list.clone(),
                }
            } else if let Some(only) = node_list.first() {
                ClusterTopology::Standalone {
                    node: only.name.clone(),
                    online: only.online,
                }
            } else {
                ClusterTopology::Standalone {
                    node: api.host.clone(),
                    online: true,
                }
            }
        }
    };

    // Merge manual failover hosts first, then discovered cluster node IPs (excluding primary host).
    let mut learned_fallbacks: Vec<String> = Vec::new();
    let mut push_fallback = |h: &str| {
        let h = h.trim();
        if !h.is_empty()
            && !h.eq_ignore_ascii_case(host.trim())
            && !learned_fallbacks.iter().any(|x| x.eq_ignore_ascii_case(h))
        {
            learned_fallbacks.push(h.to_string());
        }
    };
    for h in fallback_hosts {
        push_fallback(h);
    }
    if let ClusterTopology::Cluster { nodes, .. } = &topology {
        for n in nodes {
            if let Some(ip) = &n.ip {
                push_fallback(ip);
            }
        }
    }

    // 3. List all VMs and LXC containers via `/cluster/resources?type=vm` (fallback: per-node endpoints).
    let parse_vm_item = |item: &serde_json::Value,
                         fallback_node: Option<&str>,
                         fallback_kind: Option<ResourceKind>|
     -> Option<ProxmoxResource> {
        let node = item.get("node").and_then(|v| v.as_str()).or(fallback_node)?;
        let vmid = item.get("vmid").and_then(parse_vmid)?;
        let kind = match item.get("type").and_then(|v| v.as_str()) {
            Some("qemu") => ResourceKind::Qemu,
            Some("lxc") => ResourceKind::Lxc,
            _ => fallback_kind?,
        };
        let name = item
            .get("name")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .unwrap_or_else(|| format!("{} {vmid}", kind.short()));
        let status = item.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
        let template = item.get("template").is_some_and(json_is_truthy);
        let cpu = item.get("cpu").and_then(|v| v.as_f64()).map(|c| c as f32);
        let mem = item.get("mem").and_then(|v| v.as_u64());
        let maxmem = item.get("maxmem").and_then(|v| v.as_u64());
        Some(ProxmoxResource {
            node: node.to_string(),
            resource: kind,
            vmid: Some(vmid),
            name,
            status,
            template,
            cpu,
            mem,
            maxmem,
            probe: fallback_probe_without_config(kind, template),
        })
    };

    let cluster_ok = {
        let resp = api
            .request_non_interactive("GET", "/api2/json/cluster/resources?type=vm", &creds.headers(false), "")
            .await?;
        if resp.status == 401 {
            return Err(ListError::Rejected(tr!("Proxmox rejected the credentials.").into()));
        }
        if (200..300).contains(&resp.status) {
            let data = parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")))?;
            if let Some(arr) = data.as_array() {
                for item in arr {
                    if let Some(res) = parse_vm_item(item, None, None) {
                        out.push(res);
                    }
                }
            }
            true
        } else {
            false
        }
    };

    if !cluster_ok {
        let mut any_ok = false;
        let mut last_err: Option<ListError> = None;
        for n in &node_list {
            if !n.online {
                continue;
            }
            for (kind, seg) in [(ResourceKind::Qemu, "qemu"), (ResourceKind::Lxc, "lxc")] {
                let path = format!("/api2/json/nodes/{}/{seg}", url_encode(&n.name));
                let resp = api
                    .request_non_interactive("GET", &path, &creds.headers(false), "")
                    .await?;
                if resp.status == 401 {
                    return Err(ListError::Rejected(tr!("Proxmox rejected the credentials.").into()));
                }
                if matches!(resp.status, 595 | 596) {
                    last_err = Some(ListError::Other(format!("HTTP {} on node {}", resp.status, n.name)));
                    continue;
                }
                match parse_pve_json(&resp) {
                    Ok(data) => {
                        any_ok = true;
                        if let Some(arr) = data.as_array() {
                            for item in arr {
                                if let Some(res) = parse_vm_item(item, Some(&n.name), Some(kind)) {
                                    out.push(res);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        last_err = Some(ListError::Other(format!("{e:#}")));
                    }
                }
            }
        }
        if !any_ok && let Some(err) = last_err {
            return Err(err);
        }
    }

    // 4. Probe `/config` over Keep-Alive for non-template QEMU/LXC resources to detect video/serial compatibility.
    let mut probes = ProbeCache {
        host: api.host.clone(),
        ..Default::default()
    };
    if probe_configs {
        for r in &mut out {
            if r.template {
                continue;
            }
            let Some(seg) = resource_api_segment(r.resource) else {
                continue;
            };
            let Some(vmid) = r.vmid else {
                continue;
            };
            // Skip probing guests on nodes known to be offline (would hang/500).
            if let ClusterTopology::Cluster { nodes, .. } = &topology
                && nodes.iter().any(|n| n.name == r.node && !n.online)
            {
                continue;
            }
            let path = format!("/api2/json/nodes/{}/{seg}/{vmid}/config", url_encode(&r.node));
            let key = format!("{path}:{}:{}", r.name, r.status);
            if let Some((started, probe)) = previous.and_then(|cache| cache.lookup(&api.host, &key)) {
                r.probe = probe.clone();
                r.template = probe.tag == VideoTag::Template;
                probes.entries.insert(key, (started, probe));
                continue;
            }
            let resp = match api
                .request_non_interactive("GET", &path, &creds.headers(false), "")
                .await
            {
                Ok(resp) => resp,
                // Stop probing further configs on transport failure instead of hanging per VM.
                Err(_) => break,
            };
            if resp.status == 403 {
                // Token lacks VM.Audit — stop probing further configs to save roundtrips.
                break;
            }
            if (200..300).contains(&resp.status)
                && let Ok(cfg) = parse_pve_json(&resp)
            {
                r.probe = match r.resource {
                    ResourceKind::Qemu => analyze_qemu_config(&cfg),
                    ResourceKind::Lxc => analyze_lxc_config(&cfg),
                    ResourceKind::Node => probe_for_node(),
                };
                probes.entries.insert(key, (std::time::Instant::now(), r.probe.clone()));
                if r.probe.tag == VideoTag::Template {
                    r.template = true;
                }
            }
        }
    }

    out.sort_by(|a, b| {
        a.node
            .cmp(&b.node)
            .then_with(|| a.resource.cmp(&b.resource))
            .then_with(|| a.vmid.cmp(&b.vmid))
    });
    Ok(ClusterSnapshot {
        probes,
        topology,
        resources: out,
        active_host: api.host,
        fallback_hosts: learned_fallbacks,
    })
}

/// Whether a finished task did its job: `OK`, or `WARNINGS: N` (done, with
/// something to look at in its log).
fn task_succeeded(exitstatus: &str) -> bool {
    exitstatus == "OK" || exitstatus.starts_with("WARNINGS:")
}

/// Trigger a power action and poll its UPID task (reusing a single HTTP/1.1 connection),
/// falling back to `status/current` on `403` or an empty UPID.
#[allow(clippy::too_many_arguments)]
pub async fn power_action_and_wait(
    host: &str,
    port: u16,
    fallback_hosts: &[String],
    auth: ProxmoxAuth,
    user: &str,
    secret: &str,
    gateway: Option<&crate::gateway::Gateway>,
    resource: ResourceKind,
    node: &str,
    vmid: u32,
    action: PowerAction,
    timeout: Duration,
) -> std::result::Result<(), ListError> {
    let seg = resource_api_segment(resource)
        .ok_or_else(|| ListError::Other(tr!("Power actions apply only to VMs and containers.").into()))?;
    let (mut api, creds) =
        connect_non_interactive_client(host, port, fallback_hosts, auth, user, secret, gateway).await?;
    let act_path = format!(
        "/api2/json/nodes/{}/{seg}/{vmid}/status/{}",
        url_encode(node),
        action.api_segment()
    );
    let resp = api
        .request_non_interactive("POST", &act_path, &creds.headers(true), "")
        .await?;
    let data = parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")))?;
    let upid = data.as_str().unwrap_or("").trim();
    let deadline = std::time::Instant::now() + timeout;
    let poll_status = matches!(action, PowerAction::Start | PowerAction::Resume);

    if !upid.is_empty() {
        let task_path = format!(
            "/api2/json/nodes/{}/tasks/{}/status",
            url_encode(node),
            url_encode(upid)
        );
        loop {
            let tresp = api
                .request_non_interactive("GET", &task_path, &creds.headers(false), "")
                .await?;
            if tresp.status == 403 {
                break;
            }
            let tdata = parse_pve_json(&tresp).map_err(|e| ListError::Other(format!("{e:#}")))?;
            if tdata.get("status").and_then(|v| v.as_str()) == Some("stopped") {
                if let Some(exit) = tdata.get("exitstatus").and_then(|v| v.as_str())
                    && !task_succeeded(exit)
                {
                    return Err(ListError::Other(exit.to_string()));
                }
                if !poll_status {
                    return Ok(());
                }
                break;
            }
            if std::time::Instant::now() >= deadline {
                return Err(ListError::Other(tr!("Timed out waiting for the Proxmox task.").into()));
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    }

    if !poll_status {
        return Ok(());
    }
    let path = format!("/api2/json/nodes/{}/{seg}/{vmid}/status/current", url_encode(node));
    loop {
        let resp = api
            .request_non_interactive("GET", &path, &creds.headers(false), "")
            .await?;
        let data = parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")))?;
        if data.get("status").and_then(|v| v.as_str()) == Some("running") {
            return Ok(());
        }
        if std::time::Instant::now() >= deadline {
            return Err(ListError::Other(
                tr!("Timed out waiting for the machine to start.").into(),
            ));
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tasks_with_warnings_succeeded() {
        assert!(task_succeeded("OK") && task_succeeded("WARNINGS: 2"));
        assert!(!task_succeeded("unable to find configuration file") && !task_succeeded("unexpected status"));
    }

    #[test]
    fn dashboard_probes_expire_and_do_not_follow_host_or_node_changes() {
        let mut probes = ProbeCache {
            host: "cluster-a".into(),
            ..Default::default()
        };
        let path = "/nodes/node1/qemu/101/config";
        let now = std::time::Instant::now();
        probes.entries.insert(path.into(), (now, ConsoleProbe::default()));
        assert!(probes.lookup("cluster-a", path).is_some());
        assert!(probes.lookup("cluster-b", path).is_none());
        assert!(probes.lookup("cluster-a", "/nodes/node2/qemu/101/config").is_none());
        probes.entries.get_mut(path).unwrap().0 = now - std::time::Duration::from_secs(61);
        assert!(probes.lookup("cluster-a", path).is_none());
    }
    use crate::web::tests::{accept_ws, server_send_ws_bin};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn url_encoding_and_endpoints() {
        assert_eq!(url_encode("PVEVNC:a+b/c=d"), "PVEVNC%3Aa%2Bb%2Fc%3Dd");
        assert_eq!(
            proxy_endpoint(ResourceKind::Qemu, "pve1", Some(100), ResolvedConsole::Novnc).unwrap(),
            (
                "/api2/json/nodes/pve1/qemu/100/vncproxy".into(),
                "websocket=1&generate-password=1"
            )
        );
        assert_eq!(
            proxy_endpoint(ResourceKind::Lxc, "pve1", Some(105), ResolvedConsole::Novnc).unwrap(),
            ("/api2/json/nodes/pve1/lxc/105/vncproxy".into(), "websocket=1")
        );
        assert_eq!(
            proxy_endpoint(ResourceKind::Node, "pve1", None, ResolvedConsole::Novnc).unwrap(),
            ("/api2/json/nodes/pve1/vncshell".into(), "websocket=1")
        );
        assert_eq!(
            proxy_endpoint(ResourceKind::Lxc, "pve1", Some(105), ResolvedConsole::Terminal).unwrap(),
            ("/api2/json/nodes/pve1/lxc/105/termproxy".into(), "")
        );
        assert_eq!(
            ws_endpoint(ResourceKind::Qemu, "pve1", Some(100), "5900", "PVEVNC:a+b=").unwrap(),
            "/api2/json/nodes/pve1/qemu/100/vncwebsocket?port=5900&vncticket=PVEVNC%3Aa%2Bb%3D"
        );
    }

    #[test]
    fn video_and_console_auto_detection() {
        // Default QEMU (no vga field) -> noVNC
        let p = analyze_qemu_config(&serde_json::json!({ "memory": 2048 }));
        assert!(p.compatible);
        assert_eq!(p.primary, Some(ResolvedConsole::Novnc));
        assert_eq!(p.secondary, None);
        assert_eq!(p.tag, VideoTag::Novnc);

        // Cloud-Init hybrid (virtio + serial0) -> noVNC primary, Terminal secondary
        let p = analyze_qemu_config(&serde_json::json!({ "vga": "virtio,memory=64", "serial0": "socket" }));
        assert!(p.compatible);
        assert_eq!(p.primary, Some(ResolvedConsole::Novnc));
        assert_eq!(p.secondary, Some(ResolvedConsole::Terminal));
        assert_eq!(p.tag, VideoTag::NovncAndSerial);

        // Serial-only VM -> Terminal only
        let p = analyze_qemu_config(&serde_json::json!({ "vga": "serial0", "serial0": "socket" }));
        assert!(p.compatible);
        assert_eq!(p.primary, Some(ResolvedConsole::Terminal));
        assert_eq!(p.secondary, None);
        assert_eq!(p.tag, VideoTag::Serial);

        // Headless vga:none + serial0 -> Terminal
        let p = analyze_qemu_config(&serde_json::json!({ "vga": "none", "serial0": "socket" }));
        assert!(p.compatible);
        assert_eq!(p.primary, Some(ResolvedConsole::Terminal));
        assert_eq!(p.tag, VideoTag::SerialHeadless);

        // GPU passthrough (vga:none, no serial0) -> incompatible
        let p = analyze_qemu_config(&serde_json::json!({ "vga": "none" }));
        assert!(!p.compatible);
        assert_eq!(p.primary, None);
        assert_eq!(p.tag, VideoTag::NoConsole);

        // QXL / SPICE -> noVNC (QXL)
        let p = analyze_qemu_config(&serde_json::json!({ "vga": "qxl,memory=32" }));
        assert!(p.compatible);
        assert_eq!(p.primary, Some(ResolvedConsole::Novnc));
        assert_eq!(p.tag, VideoTag::NovncQxl);

        // VM template -> incompatible
        let p = analyze_qemu_config(&serde_json::json!({ "template": 1, "vga": "std" }));
        assert!(!p.compatible);
        assert_eq!(p.tag, VideoTag::Template);

        // LXC container -> Terminal primary, noVNC secondary
        let p = analyze_lxc_config(&serde_json::json!({ "cmode": "tty", "ostype": "debian" }));
        assert!(p.compatible);
        assert_eq!(p.primary, Some(ResolvedConsole::Terminal));
        assert_eq!(p.secondary, Some(ResolvedConsole::Novnc));
        assert_eq!(p.tag, VideoTag::LxcTerminal);

        // LXC template -> incompatible
        let p = analyze_lxc_config(&serde_json::json!({ "template": 1 }));
        assert!(!p.compatible);
        assert_eq!(p.tag, VideoTag::Template);
    }

    #[test]
    fn topology_cluster_vs_standalone() {
        let standalone = parse_cluster_status(&serde_json::json!([
            { "type": "node", "name": "pve", "online": 1, "ip": "192.168.1.10" }
        ]))
        .unwrap();
        assert!(!standalone.is_cluster());
        assert_eq!(
            standalone,
            ClusterTopology::Standalone {
                node: "pve".into(),
                online: true,
            }
        );

        let cluster = parse_cluster_status(&serde_json::json!([
            { "type": "cluster", "name": "homelab", "quorate": 1, "nodes": 2 },
            { "type": "node", "name": "pve2", "online": 0, "ip": "10.0.0.12" },
            { "type": "node", "name": "pve1", "online": 1, "ip": "10.0.0.11" },
        ]))
        .unwrap();
        assert!(cluster.is_cluster());
        match cluster {
            ClusterTopology::Cluster { name, quorate, nodes } => {
                assert_eq!(name.as_deref(), Some("homelab"));
                assert_eq!(quorate, Some(true));
                assert_eq!(nodes.len(), 2);
                assert_eq!(nodes[0].name, "pve1");
                assert!(nodes[0].online);
                assert_eq!(nodes[1].name, "pve2");
                assert!(!nodes[1].online);
            }
            _ => panic!("expected cluster"),
        }
    }

    #[test]
    fn termproxy_websocket_e2e() {
        runtime().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();

            let server = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let (req_line, headers, mut ws) = accept_ws(sock).await;
                assert!(req_line.contains("/api2/json/nodes/pve/lxc/101/vncwebsocket"));
                assert_eq!(
                    headers.get("authorization").map(String::as_str),
                    Some("PVEAPIToken=root@pam!t=sec")
                );
                // Client sends "<user>:<ticket>\n".
                let Some(WsMsg::Binary(hello)) = ws.read_msg().await.unwrap() else {
                    panic!("expected hello frame");
                };
                assert_eq!(hello, b"root@pam:TICKET123\n");
                server_send_ws_bin(&mut ws.stream, b"OKWelcome to LXC\r\n").await;

                // Expect initial resize "1:100:30:".
                let Some(WsMsg::Binary(r)) = ws.read_msg().await.unwrap() else {
                    panic!("expected resize frame");
                };
                assert_eq!(r, b"1:100:30:");

                // Expect typed input "0:4:ls\r\n" -> echo back.
                let Some(WsMsg::Binary(inp)) = ws.read_msg().await.unwrap() else {
                    panic!("expected input frame");
                };
                assert_eq!(inp, b"0:3:ls\r");
                server_send_ws_bin(&mut ws.stream, b"file1.txt\r\n").await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });

            let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            let ws = WsConn::connect(
                sock,
                "/api2/json/nodes/pve/lxc/101/vncwebsocket?port=5900&vncticket=TICKET123",
                &addr.to_string(),
                &[("Authorization", "PVEAPIToken=root@pam!t=sec")],
                Some("binary"),
            )
            .await
            .unwrap();

            let (screen_tx, screen_rx) = flume::bounded(32);
            let (keys_tx, keys_rx) = flume::unbounded();
            let (_rtx, resize_rx) = flume::unbounded();
            let link = crate::session::Link::default();
            let pt = ProxyTicket {
                port: "5900".into(),
                ticket: "TICKET123".into(),
                password: None,
                user: "root@pam".into(),
            };
            let mut size = GridSize { cols: 100, rows: 30 };

            let client = tokio::spawn(async move {
                run_termproxy_ws(ws, &pt, &screen_tx, &keys_rx, &resize_rx, &mut size, &link)
                    .await
                    .unwrap();
            });

            let first = screen_rx.recv_async().await.unwrap();
            assert_eq!(first, b"Welcome to LXC\r\n");
            keys_tx.send(b"ls\r".to_vec()).unwrap();
            let second = screen_rx.recv_async().await.unwrap();
            assert_eq!(second, b"file1.txt\r\n");

            // Typing `exit` ends the console as pveproxy does: the stream
            // closes with no close frame, and that is not an error.
            server.await.unwrap();
            client.await.unwrap();
            drop(keys_tx);
        });
    }

    #[test]
    fn novnc_websocket_to_real_vnc_server_and_paced_typing() {
        use rustvncserver::VncServer;
        use rustvncserver::server::ServerEvent;
        runtime().block_on(async {
            // 1. Start a real localhost VNC server (no password, like QEMU socket behind proxy).
            let vnc_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let vnc_port = vnc_listener.local_addr().unwrap().port();
            drop(vnc_listener);
            let (vnc_srv, mut vnc_events) = VncServer::new(64, 48, "pve-vm".into(), None);
            let mut rgba = vec![0u8; 64 * 48 * 4];
            for px in rgba.as_chunks_mut::<4>().0 {
                px.copy_from_slice(&[10, 20, 30, 255]);
            }
            let vnc_srv = Arc::new(vnc_srv);
            vnc_srv.framebuffer().update_cropped(&rgba, 0, 0, 64, 48).await.unwrap();
            let vnc_srv_c = vnc_srv.clone();
            tokio::spawn(async move {
                let _ = vnc_srv_c.listen(vnc_port).await;
            });
            tokio::time::sleep(Duration::from_millis(120)).await;

            // 2. Start a WebSocket-to-TCP proxy mimicking Proxmox `vncwebsocket`.
            let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let ws_addr = ws_listener.local_addr().unwrap();
            tokio::spawn(async move {
                let (sock, _) = ws_listener.accept().await.unwrap();
                let (_req, _hdrs, mut ws) = accept_ws(sock).await;
                let mut vnc_tcp = tokio::net::TcpStream::connect(("127.0.0.1", vnc_port)).await.unwrap();
                let mut buf = [0u8; 32 * 1024];
                loop {
                    tokio::select! {
                        msg = ws.read_msg() => match msg {
                            Ok(Some(WsMsg::Binary(d) | WsMsg::Text(d))) => {
                                if vnc_tcp.write_all(&d).await.is_err() { break; }
                            }
                            _ => break,
                        },
                        n = vnc_tcp.read(&mut buf) => match n {
                            Ok(0) | Err(_) => break,
                            Ok(n) => server_send_ws_bin(&mut ws.stream, &buf[..n]).await,
                        }
                    }
                }
            });

            // 3. Connect through our WebSocket adapter + shared `vnc_client::run_rfb_stream`.
            let sock = tokio::net::TcpStream::connect(ws_addr).await.unwrap();
            let ws = WsConn::connect(
                sock,
                "/api2/json/nodes/pve/qemu/100/vncwebsocket?port=5900&vncticket=T",
                &ws_addr.to_string(),
                &[],
                Some("binary"),
            )
            .await
            .unwrap();
            let stream = ws_into_byte_stream(ws);
            let (ui_tx, _ui_rx) = flume::unbounded();
            let (remote, input) = Remote::new(ui_tx);
            let (stx, _srx) = flume::unbounded();
            let (_ktx, krx) = flume::unbounded();
            let tty = Tty::new(stx, krx);
            let remote_c = remote.clone();
            let rfb_task = tokio::spawn(async move {
                crate::vnc_client::run_rfb_stream(
                    stream,
                    None,
                    &crate::vnc_client::VncOptions::default(),
                    &tty,
                    &remote_c,
                    &input,
                )
                .await
            });

            // Wait for framebuffer active.
            let start = std::time::Instant::now();
            while !remote.is_active() {
                assert!(
                    start.elapsed() < Duration::from_secs(5),
                    "noVNC framebuffer never activated"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(remote.screen.lock().unwrap().width, 64);

            // Send paced multi-line clipboard paste (`\r\n` normalized to single Enter).
            remote.input.send(Input::TypeText("ab\r\nc".into())).unwrap();

            let mut keys_down = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(5);
            while keys_down.len() < 4 && std::time::Instant::now() < deadline {
                if let Ok(Some(ServerEvent::KeyPress { key, down, .. })) =
                    tokio::time::timeout(Duration::from_millis(200), vnc_events.recv()).await
                    && down
                {
                    keys_down.push(key);
                }
            }
            assert_eq!(keys_down, vec![b'a' as u32, b'b' as u32, 0xff0d, b'c' as u32]);
            let _ = remote.input.send(Input::Close);
            let _ = tokio::time::timeout(Duration::from_secs(2), rfb_task).await;
        });
    }
}
