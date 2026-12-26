//! Proxmox VE integration: direct `noVNC` (RFB over WebSocket) and native
//! `termproxy` (xterm.js PTY over WebSocket) sessions for QEMU VMs, LXC
//! containers and cluster nodes, plus cluster resource discovery.
//!
//! Supports both API Tokens (`PVEAPIToken`) and username/password (with TOTP
//! 2FA), routes through Cefiro Terminal gateways (VPN, SSH jump, proxy), and verifies
//! self-signed Proxmox TLS certificates via Trust-On-First-Use (TOFU) pinned
//! per gateway in `~/.config/cefiro-terminal/proxmox_known_hosts`.
//!
//! Password sign-ins get an API ticket that is kept in memory only, per
//! account, host, port and route, and reused and renewed by the dashboard,
//! the editor and consoles (so a 2FA code is typed once per ticket). A ticket
//! that expires while reading is replaced once; a request that changes
//! something (a power action, a snapshot, an ISO) is sent once and never
//! repeated; a console that reconnects by itself doesn't start or resume its
//! machine. Also here: snapshots and CD/DVD media of a guest, followed as
//! server tasks (UPID) to their end, and SPICE viewer files routed through
//! the gateway.

use std::collections::HashMap;
use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::profiles::Launch;
use crate::remote::{Input, Remote};
use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter, Tty, runtime};
pub use crate::web::AccessError;
pub use crate::web::ListError;
use crate::web::{
    Attempt, BoxStream, HttpResponse, Refused, Service, Wake, WsConn, WsMsg, WsNext, ask, connect_unchecked,
    error_body, host_header, http_request_keepalive, next_typed, open_checked, open_verified, retry_countdown,
    url_encode, verify_tofu_interactive, ws_into_byte_stream,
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

/// What a guest is doing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuestState {
    Running,
    /// Its CPUs are held; it goes on with [`PowerAction::Resume`].
    Paused,
    Stopped,
    /// Proxmox can't tell (its node doesn't answer), or something in between.
    Unknown,
}

impl GuestState {
    fn of(status: &str) -> Self {
        match status {
            "running" => GuestState::Running,
            "paused" | "prelaunch" | "suspended" => GuestState::Paused,
            "stopped" => GuestState::Stopped,
            _ => GuestState::Unknown,
        }
    }

    /// The state in a `…/status/current` answer: the `status` of a paused VM
    /// is `running`, and only `qmpstatus` tells.
    fn current(data: &serde_json::Value) -> Self {
        let text = |k: &str| data.get(k).and_then(|v| v.as_str());
        let status = GuestState::of(text("status").unwrap_or_default());
        match text("qmpstatus").map(GuestState::of) {
            Some(GuestState::Paused) if status == GuestState::Running => GuestState::Paused,
            _ => status,
        }
    }

    fn status(self) -> &'static str {
        match self {
            GuestState::Running => "running",
            GuestState::Paused => "paused",
            GuestState::Stopped => "stopped",
            GuestState::Unknown => "unknown",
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
    /// Console detections still being read (see [`discover`]).
    pub pending_probes: Vec<ProbeResult>,
    /// What reading it took.
    pub stats: RefreshStats,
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
            ProxmoxAuth::ApiToken => tr!("API token"),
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

impl ProxmoxResource {
    pub fn state(&self) -> GuestState {
        GuestState::of(&self.status)
    }

    pub fn set_state(&mut self, state: GuestState) {
        self.status = state.status().into();
    }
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
    let backlog = keys_tx.downgrade();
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
    session.watch_backlog(backlog);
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
    session.watch_screen(screen_tx.downgrade());
    let down = session.down.clone();
    let tty = Tty::new(screen_tx.clone(), keys_rx.clone());
    session.secret_prompt = tty.secret_prompt.clone();

    runtime().spawn(async move {
        use crate::session::{DownInfo, DownWait, set_down, set_down_wait};
        let mut last_size = GridSize { cols: 80, rows: 24 };
        let mut auto = crate::session::AutoRetry::new(target.vnc_options.auto_reconnect);
        // Who is behind each attempt: the user, until a countdown runs out.
        let mut attempt = Attempt::Asked;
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
            tty.allow_retries();
            let sz_init = last_size;
            let r = match runtime()
                .spawn(async move {
                    let mut sz = sz_init;
                    // Closing the pane stops it wherever it is.
                    let res = tokio::select! {
                        r = run_machine(&t, attempt, &y, &rm, &i, &stx, &krx, &rrx, &mut sz) => r,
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
            let up_for = remote.link.up_for();
            let e = match r {
                Ok(()) => {
                    crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
                    break;
                }
                Err(e) => e,
            };
            let why = format!("{e:#}");
            crate::session::set_link(&remote.link, crate::session::LINK_DOWN);
            let info = DownInfo::new(&why, up_for.is_some() || auto.is_retrying(), DownWait::Choice);
            tty.error(&format!("\n{why}"));
            // Trying again must not repeat a refusal, nor a question.
            let may_retry = !e.is::<Refused>() && (up_for.is_some() || !tty.retries_held());
            if let Some(wait) = auto.after(up_for, may_retry) {
                set_down(&down, Some(info.retry_in(wait)));
                tty.info(&crate::session::auto_reconnect_hint(wait));
                if let Some(next) = retry_countdown(&tty.keys, wait, up_for.is_none()).await {
                    attempt = next;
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
            attempt = Attempt::Asked;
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
    conn: Option<(BoxStream, Vec<u8>)>,
    /// When the connection last carried something.
    used: Instant,
    /// Requests sent, for the dashboard's request count.
    sent: usize,
}

/// Proxmox closes a connection that is idle for 5 seconds.
#[cfg(not(test))]
const MAX_IDLE: Duration = Duration::from_secs(3);
#[cfg(test)]
const MAX_IDLE: Duration = Duration::from_millis(300);

impl ApiClient {
    /// Forget a connection that has been idle too long (while the user was
    /// answering something): a request that changes things is sent only once,
    /// so it must not go out on one the server may have closed.
    fn drop_idle(&mut self, method: &str) {
        if method != "GET" && self.used.elapsed() > MAX_IDLE {
            self.conn = None;
        }
    }

    fn new(host: String, port: u16, user: String, gateway: Option<crate::gateway::Gateway>) -> Self {
        let hh = host_header(&host, port);
        Self {
            host,
            port,
            hh,
            user,
            gateway,
            conn: None,
            used: Instant::now(),
            sent: 0,
        }
    }

    /// Another connection to the same host, for requests in parallel.
    async fn sibling(&self) -> std::result::Result<ApiClient, ListError> {
        let mut other = ApiClient::new(self.host.clone(), self.port, self.user.clone(), self.gateway.clone());
        let stream = open_checked(
            &SERVICE,
            other.gateway.as_ref(),
            &other.host,
            other.port,
            &other.user,
            None,
        )
        .await?;
        other.conn = Some((stream, Vec::with_capacity(2048)));
        Ok(other)
    }

    async fn request_non_interactive(
        &mut self,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
        body: &str,
    ) -> std::result::Result<HttpResponse, ListError> {
        self.drop_idle(method);
        for attempt in 0..2 {
            let reused = self.conn.is_some();
            if self.conn.is_none() {
                let stream =
                    open_checked(&SERVICE, self.gateway.as_ref(), &self.host, self.port, &self.user, None).await?;
                self.conn = Some((stream, Vec::with_capacity(2048)));
            }
            self.sent += 1;
            let (stream, buf) = self.conn.as_mut().unwrap();
            match http_request_keepalive(stream, buf, method, path, &self.hh, headers, body, true).await {
                Ok(resp) => {
                    self.used = Instant::now();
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
        self.drop_idle(method);
        for attempt in 0..2 {
            let reused = self.conn.is_some();
            if self.conn.is_none() {
                let stream =
                    open_verified(&SERVICE, self.gateway.as_ref(), &self.host, self.port, &self.user, tty).await?;
                self.conn = Some((stream, Vec::with_capacity(2048)));
            }
            self.sent += 1;
            let (stream, buf) = self.conn.as_mut().unwrap();
            match http_request_keepalive(stream, buf, method, path, &self.hh, headers, body, true).await {
                Ok(resp) => {
                    self.used = Instant::now();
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
    /// The ticket signed in with (none with an API token).
    fn ticket(&self) -> Option<&str> {
        match self {
            AuthCreds::ApiToken { .. } => None,
            AuthCreds::Ticket { cookie, .. } => cookie.strip_prefix("PVEAuthCookie="),
        }
    }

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
        return Err(Refused(tr!(
            "Proxmox authentication failed (HTTP 401: {})",
            if resp.reason.is_empty() {
                "Unauthorized"
            } else {
                &resp.reason
            }
        ))
        .into());
    }
    if resp.status == 403 {
        return Err(Refused(tr!(
            "Proxmox permission denied (HTTP 403: {})",
            if resp.reason.is_empty() {
                "Forbidden"
            } else {
                &resp.reason
            }
        ))
        .into());
    }
    if !(200..300).contains(&resp.status) {
        let detail = error_body(&resp.body);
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
        detail: tr!("Node shell").into(),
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
        match connect_unchecked(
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
                let connected = Instant::now();
                // Never fall back past a certificate mismatch or user refusal.
                verify_tofu_interactive(&SERVICE, target.gateway.as_ref(), host, target.port, &obs, tty).await?;
                let mut api = ApiClient::new(host.clone(), target.port, target.user.clone(), target.gateway.clone());
                api.conn = Some((stream, Vec::with_capacity(2048)));
                api.used = connected;
                return Ok(api);
            }
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow!("{}", tr!("Host is required"))))
}

/// Sign in for a console, asking in the terminal for what is missing. A saved
/// secret the server refuses is asked for again, and replaced in the Keychain
/// only by one that works.
async fn authenticate_interactive(target: &ProxmoxTarget, api: &mut ApiClient, tty: &Tty) -> Result<AuthCreds> {
    let saved = crate::keychain::get_async(target.keychain_id.clone()).await;
    let user = target.user.trim();
    if user.is_empty() {
        bail!("{}", tr!("Proxmox user or API token ID is required"));
    }
    // A ticket the dashboard (or another console) holds for this account,
    // host and route: renewed, it needs neither the password nor a code.
    if target.auth == ProxmoxAuth::Password {
        let username = pve_username(user);
        let slot = TicketSlot::new(&username, &api.host, target.port, target.gateway.as_ref());
        let digest = saved.as_deref().filter(|s| !s.is_empty()).map(secret_digest);
        if let Some(Cached::Fresh(t) | Cached::Renew(t)) = cached_ticket(&slot, digest.as_ref()) {
            let body = format!(
                "username={}&password={}",
                url_encode(&t.username),
                url_encode(&t.ticket)
            );
            let resp = api
                .request_interactive("POST", "/api2/json/access/ticket", &[], &body, tty)
                .await?;
            if (200..300).contains(&resp.status)
                && let Ok(data) = parse_pve_json(&resp)
                && let Ok(renewed) = ticket_from(&data, &t.username, t.secret)
            {
                let creds = renewed.creds();
                keep_ticket(&slot, renewed);
                return Ok(creds);
            }
            forget_ticket(&slot, &t.ticket);
        }
    }
    let prompt = match target.auth {
        ProxmoxAuth::ApiToken => tr!("API token secret for {}: ", user),
        ProxmoxAuth::Password => tr!("Password for {} on {}: ", user, api.host),
    };
    if let Some(secret) = saved.filter(|s| !s.is_empty()) {
        match sign_in(target, api, &secret, tty).await? {
            Some((creds, _)) => return Ok(creds),
            // Kept: the server may be the one that is wrong (a realm that is
            // down answers the same). One that works replaces it.
            None => tty.error(tr!("Proxmox didn't accept the saved password or token secret.")),
        }
    }
    let secret = ask(tty, &prompt, false).await?;
    let secret = match target.auth {
        ProxmoxAuth::ApiToken => secret.trim(),
        ProxmoxAuth::Password => secret.as_str(),
    };
    let Some((creds, proved)) = sign_in(target, api, secret, tty).await? else {
        return Err(Refused(tr!("Proxmox rejected the credentials.").into()).into());
    };
    if proved && let Some(id) = &target.keychain_id {
        crate::keychain::set(id, secret);
    }
    Ok(creds)
}

/// Sign in to `api` with `secret`, asking for the one-time code if the account
/// has 2FA: the credentials, and whether Proxmox did take them (a token is
/// only known to be good once a request goes through). `None`: it refused them.
async fn sign_in(
    target: &ProxmoxTarget,
    api: &mut ApiClient,
    secret: &str,
    tty: &Tty,
) -> Result<Option<(AuthCreds, bool)>> {
    let user = target.user.trim();
    match target.auth {
        ProxmoxAuth::ApiToken => {
            let creds = AuthCreds::ApiToken {
                header: format!("PVEAPIToken={user}={}", secret.trim()),
            };
            // Any account may read the version.
            let resp = api
                .request_interactive("GET", "/api2/json/version", &creds.headers(false), "", tty)
                .await?;
            Ok((resp.status != 401).then_some((creds, (200..300).contains(&resp.status))))
        }
        ProxmoxAuth::Password => {
            let username = pve_username(user);
            let slot = TicketSlot::new(&username, &api.host, target.port, target.gateway.as_ref());
            let body = format!("username={}&password={}", url_encode(&username), url_encode(secret));
            let resp = api
                .request_interactive("POST", "/api2/json/access/ticket", &[], &body, tty)
                .await?;
            if resp.status == 401 {
                return Ok(None);
            }
            let mut data = parse_pve_json(&resp)?;

            // Handle optional Proxmox 2FA / TOTP challenge.
            let need_tfa = data.get("NeedTFA").is_some_and(json_is_truthy);
            if need_tfa {
                let challenge = data
                    .get("ticket")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| anyhow!("Proxmox TFA challenge missing ticket"))?;
                if tfa_takes_code(challenge) == Some(false) {
                    return Err(Refused(
                        tr!(
                            "This account's second factor is a security key (WebAuthn), which only a browser can use. Use an API token for the dashboard."
                        )
                        .into(),
                    )
                    .into());
                }
                let code = ask(tty, tr!("Proxmox 2FA / TOTP code: "), true).await?;
                let body2 = format!(
                    "username={}&password={}&tfa-challenge={}",
                    url_encode(&username),
                    url_encode(&tfa_response(&code)),
                    url_encode(challenge)
                );
                let resp2 = api
                    .request_interactive("POST", "/api2/json/access/ticket", &[], &body2, tty)
                    .await?;
                data = parse_pve_json(&resp2)?;
            }

            let ticket = ticket_from(&data, &username, secret_digest(secret))?;
            let creds = ticket.creds();
            // Kept for the dashboard and other consoles of this account and route.
            keep_ticket(&slot, ticket);
            Ok(Some((creds, true)))
        }
    }
}

// ---- API tickets -------------------------------------------------------------

/// A Proxmox user as the API spells it (`root` → `root@pam`).
fn pve_username(user: &str) -> String {
    let user = user.trim();
    if user.contains('@') {
        user.to_string()
    } else {
        format!("{user}@pam")
    }
}

/// The `password` of a second-factor answer: `totp:123456` for digits, a
/// YubiKey OTP (44 modhex letters) as `yubico:…`, anything else as a
/// recovery key; `type:value` as typed.
fn tfa_response(code: &str) -> String {
    let code: String = code.split_whitespace().collect();
    if code.contains(':') {
        code
    } else if code.chars().all(|c| c.is_ascii_digit()) {
        format!("totp:{code}")
    } else if code.len() == 44 && code.chars().all(|c| "cbdefghijklnrtuv".contains(c)) {
        format!("yubico:{code}")
    } else {
        format!("recovery:{code}")
    }
}

/// Whether the 2FA challenge in `ticket` (`PVE:!tfa!{json}:…`) takes a
/// typed code (TOTP, YubiKey OTP or a recovery key). `None` when it can't
/// tell (an older server), so the code is asked for anyway.
fn tfa_takes_code(ticket: &str) -> Option<bool> {
    let raw = ticket.split(':').find_map(|p| p.strip_prefix("!tfa!"))?;
    let mut bytes = Vec::with_capacity(raw.len());
    let mut it = raw.bytes();
    while let Some(b) = it.next() {
        if b == b'%' {
            let hex = [it.next()?, it.next()?];
            bytes.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
        } else {
            bytes.push(b);
        }
    }
    let challenge: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    let obj = challenge.as_object()?;
    Some(["totp", "yubico", "recovery"].iter().any(|k| {
        obj.get(*k).is_some_and(|v| {
            json_is_truthy(v)
                || v.as_str().is_some_and(|s| s != "unavailable")
                || v.as_array().is_some_and(|a| !a.is_empty())
        })
    }))
}

/// Whose a ticket is: one account on one host and port, reached one way (the
/// gateway chain). Tickets are kept in memory only.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TicketKey {
    user: String,
    host: String,
    port: u16,
    route: String,
}

#[derive(Default)]
struct Tickets {
    kept: HashMap<TicketKey, Ticket>,
    /// How many times each account was signed out.
    signed_out: HashMap<TicketKey, u64>,
}

/// Where a request keeps the ticket it signs in with: nowhere, if the
/// account is signed out while it is under way.
#[derive(Debug, Clone)]
struct TicketSlot {
    key: TicketKey,
    signed_out: u64,
}

impl TicketSlot {
    fn new(username: &str, host: &str, port: u16, gateway: Option<&crate::gateway::Gateway>) -> Self {
        let key = TicketKey::new(username, host, port, gateway);
        let signed_out = tickets().signed_out.get(&key).copied().unwrap_or_default();
        TicketSlot { key, signed_out }
    }
}

impl TicketKey {
    fn new(username: &str, host: &str, port: u16, gateway: Option<&crate::gateway::Gateway>) -> Self {
        TicketKey {
            user: username.to_string(),
            host: host
                .trim()
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase(),
            port,
            route: route_id(gateway),
        }
    }
}

/// The gateways a connection crosses, as an id (empty: from the Mac).
fn route_id(gateway: Option<&crate::gateway::Gateway>) -> String {
    gateway
        .map(|g| g.hops().iter().map(|h| h.rdp_key_prefix()).collect::<String>())
        .unwrap_or_default()
}

#[derive(Debug, Clone)]
struct Ticket {
    ticket: String,
    csrf: String,
    /// The user as Proxmox spells it, to renew the ticket.
    username: String,
    issued: Instant,
    /// SHA-256 of the password it was obtained with: another password means
    /// the credentials changed, and the ticket is dropped.
    secret: [u8; 32],
}

impl Ticket {
    fn creds(&self) -> AuthCreds {
        AuthCreds::Ticket {
            cookie: format!("PVEAuthCookie={}", self.ticket),
            csrf: self.csrf.clone(),
        }
    }
}

/// Proxmox tickets last two hours. One is used as it is for an hour, then
/// renewed (a valid ticket stands in for the password and asks for no
/// second factor) until shortly before it expires, and dropped after.
const TICKET_REUSE: Duration = Duration::from_secs(60 * 60);
const TICKET_LIFETIME: Duration = Duration::from_secs(115 * 60);

static TICKETS: LazyLock<Mutex<Tickets>> = LazyLock::new(Default::default);

fn tickets() -> std::sync::MutexGuard<'static, Tickets> {
    TICKETS.lock().unwrap_or_else(|e| e.into_inner())
}

fn secret_digest(secret: &str) -> [u8; 32] {
    use sha2::Digest as _;
    sha2::Sha256::digest(secret.as_bytes()).into()
}

enum Cached {
    /// Use it as it is.
    Fresh(Ticket),
    /// Renew it first.
    Renew(Ticket),
}

/// The ticket kept for `slot`, if it has not expired and came from `secret`
/// (`None`: whichever). An expired one is forgotten; one from another
/// password stays for whoever has that password, which may be the good one.
fn cached_ticket(slot: &TicketSlot, secret: Option<&[u8; 32]>) -> Option<Cached> {
    let mut map = tickets();
    let t = map.kept.get(&slot.key)?;
    let age = t.issued.elapsed();
    if age >= TICKET_LIFETIME {
        map.kept.remove(&slot.key);
        return None;
    }
    if secret.is_some_and(|s| *s != t.secret) {
        return None;
    }
    let t = t.clone();
    Some(if age < TICKET_REUSE {
        Cached::Fresh(t)
    } else {
        Cached::Renew(t)
    })
}

fn keep_ticket(slot: &TicketSlot, ticket: Ticket) {
    let mut map = tickets();
    if map.signed_out.get(&slot.key).copied().unwrap_or_default() == slot.signed_out {
        map.kept.insert(slot.key.clone(), ticket);
    }
}

/// Forget `ticket`, which Proxmox turned down. Another request may have
/// signed in again meanwhile: the ticket it got stays.
fn forget_ticket(slot: &TicketSlot, ticket: &str) {
    let mut map = tickets();
    if map.kept.get(&slot.key).is_some_and(|t| t.ticket == ticket) {
        map.kept.remove(&slot.key);
    }
}

/// Sign `target`'s account out: forget its tickets on its hosts (and
/// `also`, the host that last answered) through its route. The next request
/// signs in again, with a new code if the account has 2FA.
pub fn sign_out(target: &ProxmoxTarget, also: Option<&str>) {
    let username = pve_username(&target.user);
    let mut hosts: Vec<String> = candidate_hosts(&target.host, &target.fallback_hosts);
    hosts.extend(also.map(String::from));
    let mut map = tickets();
    for h in &hosts {
        let key = TicketKey::new(&username, h, target.port, target.gateway.as_ref());
        map.kept.remove(&key);
        *map.signed_out.entry(key).or_default() += 1;
    }
}

/// The ticket in a `/access/ticket` answer.
fn ticket_from(data: &serde_json::Value, username: &str, secret: [u8; 32]) -> Result<Ticket> {
    if data.get("NeedTFA").is_some_and(json_is_truthy) {
        bail!("Proxmox login still needs a second factor");
    }
    let ticket = data
        .get("ticket")
        .and_then(|v| v.as_str())
        .filter(|t| !t.is_empty())
        .ok_or_else(|| anyhow!("Proxmox login response missing ticket"))?;
    Ok(Ticket {
        ticket: ticket.to_string(),
        csrf: data
            .get("CSRFPreventionToken")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        username: data
            .get("username")
            .and_then(|v| v.as_str())
            .filter(|u| !u.is_empty())
            .unwrap_or(username)
            .to_string(),
        issued: Instant::now(),
        secret,
    })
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
/// either `noVNC` or native `termproxy`. `attempt`: who is behind it; one
/// nobody asked for leaves a stopped or paused machine as it is.
#[allow(clippy::too_many_arguments)]
async fn run_machine(
    target: &ProxmoxTarget,
    attempt: Attempt,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    resize_rx: &flume::Receiver<GridSize>,
    last_size: &mut GridSize,
) -> Result<()> {
    // The API and the console's WebSocket sign in to an SSH gateway once.
    let tty = &tty.sharing_tunnels();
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
    let auth = tokio::select! {
        r = authenticate_interactive(target, &mut api, tty) => r?,
        _ = crate::remote::until_closed(input) => return Ok(()),
    };

    let mut node = target.node.trim().to_string();
    if node.is_empty() {
        bail!("{}", tr!("Proxmox node name is required"));
    }

    // 1. Check live VM/LXC status, relocate if migrated in cluster, and offer to start if stopped.
    if let (Some(seg), Some(vmid)) = (resource_api_segment(target.resource), target.vmid) {
        let status_path = |n: &str| format!("/api2/json/nodes/{}/{seg}/{vmid}/status/current", url_encode(n));
        let mut resp = api
            .request_interactive("GET", &status_path(&node), &auth.headers(false), "", tty)
            .await?;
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
            let state = GuestState::current(&data);
            let action = match state {
                GuestState::Stopped => Some(PowerAction::Start),
                GuestState::Paused => Some(PowerAction::Resume),
                _ => None,
            };
            if let Some(action) = action {
                let paused = state == GuestState::Paused;
                let go = match attempt.wake(target.auto_start) {
                    Wake::Alone => {
                        tty.info(&if paused {
                            tr!("“{}” is paused; resuming it automatically…", target.label())
                        } else {
                            tr!("“{}” is stopped; starting it automatically…", target.label())
                        });
                        true
                    }
                    Wake::Ask => {
                        let prompt = if paused {
                            tr!("“{}” is paused. Resume it now? (y/N) ", target.label())
                        } else {
                            tr!("“{}” is stopped. Start it now? (y/N) ", target.label())
                        };
                        let ans = tokio::select! {
                            r = ask(tty, &prompt, true) => r?,
                            _ = crate::remote::until_closed(input) => return Ok(()),
                        };
                        let a = ans.trim().to_ascii_lowercase();
                        matches!(a.as_str(), "y" | "yes" | "s" | "si" | "sí")
                    }
                    // Reconnecting by itself sends no power action: the pane
                    // says how the machine is and waits for the user.
                    Wake::Never => false,
                };
                if go {
                    tty.info(tr!("Waiting for the machine to start…"));
                    let mut pve = Pve {
                        api,
                        creds: auth.clone(),
                        relogin: None,
                    };
                    let done = tokio::select! {
                        r = run_power(&mut pve, target.resource, &node, vmid, action, POWER_TIMEOUT) => r,
                        _ = crate::remote::until_closed(input) => return Ok(()),
                    };
                    // Not tried again by itself: the machine was told once.
                    done.map_err(|e| Refused(format!("{:#}", access_err(e))))?;
                    api = pve.api;
                } else if !paused {
                    return Err(Refused(tr!("The machine is stopped.").into()).into());
                }
                // A paused machine left as it is still shows its screen.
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
                    let probe = match target.resource {
                        ResourceKind::Qemu => analyze_qemu_config(&cfg),
                        ResourceKind::Lxc => analyze_lxc_config(&cfg),
                        ResourceKind::Node => probe_for_node(),
                    };
                    if !probe.compatible {
                        return Err(Refused(tr!(
                            "This machine has no compatible console ({detail}).",
                            detail = probe.detail
                        ))
                        .into());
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
        match parse_pve_json(&resp) {
            Ok(data) => (resolved, parse_proxy_ticket(&data)?),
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
                (ResolvedConsole::Terminal, parse_proxy_ticket(&data2)?)
            }
            Err(e) => return Err(e),
        }
    };

    let pings = active_console == ResolvedConsole::Terminal && takes_pings(&mut api, &auth, tty).await;
    let ws_path = ws_endpoint(target.resource, &node, target.vmid, &pt.port, &pt.ticket)?;
    api.conn.take();
    let ws_tls = open_verified(
        &SERVICE,
        target.gateway.as_ref(),
        &api.host,
        api.port,
        &target.user,
        tty,
    )
    .await?;
    let mut ws = WsConn::connect(ws_tls, &ws_path, &api.hh, &auth.headers(false), Some("binary")).await?;
    ws.silence.pings = pings;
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
            // The size sent to termproxy stops at the host's side of a VM's console.
            remote.link.set_serial_line(target.resource == ResourceKind::Qemu);
            run_termproxy_ws(ws, &pt, screen_tx, keys_rx, resize_rx, last_size, &remote.link).await
        }
    }
}

/// Pump a `termproxy` console. A connection that stops answering pings is a
/// dropped link.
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

    let mut keepalive = tokio::time::interval(ws.silence.every);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await; // consume immediate tick

    // Typed, not yet handed to the connection.
    let mut typed: Vec<u8> = Vec::new();
    loop {
        // One piece at a time, each a message of its own; `ws.next()` writes
        // it while it reads, so neither end waits for the other.
        if ws.idle() && !typed.is_empty() {
            let piece = next_typed(&mut typed);
            let mut msg = Vec::with_capacity(piece.len() + 16);
            let _ = write!(msg, "0:{}:", piece.len());
            msg.extend_from_slice(&piece);
            ws.queue_binary(&msg);
        }
        tokio::select! {
            msg = ws.next() => {
                // The shell ended: pveproxy sends no close frame.
                if msg.as_ref().is_err_and(|e| e.is::<crate::web::ClosedWithoutFrame>()) {
                    return Ok(());
                }
                match msg? {
                    WsNext::Msg(WsMsg::Binary(data) | WsMsg::Text(data)) => {
                        if !data.is_empty() && screen_tx.send_async(data).await.is_err() {
                            ws.write_close().await;
                            return Ok(());
                        }
                    }
                    WsNext::Written => {}
                    WsNext::Closed => return Ok(()),
                }
            }
            keys = keys_rx.recv_async(), if typed.is_empty() => {
                let Ok(bytes) = keys else {
                    ws.write_close().await;
                    return Ok(());
                };
                typed = bytes;
            }
            sz = resize_rx.recv_async() => {
                let Ok(mut sz) = sz else { break };
                while let Ok(newer) = resize_rx.try_recv() {
                    sz = newer;
                }
                *last_size = sz;
                ws.queue_binary(format!("1:{}:{}:", sz.cols, sz.rows).as_bytes());
            }
            _ = keepalive.tick() => {
                ws.queue_binary(b"2");
                if !ws.queue_ping() {
                    bail!("{}", tr!("The connection stopped answering."));
                }
            }
        }
    }
    Ok(())
}

/// Whether the server's WebSocket answers pings: Proxmox VE 6.2 and later
/// (before, one closed the console).
async fn takes_pings(api: &mut ApiClient, auth: &AuthCreds, tty: &Tty) -> bool {
    let resp = api
        .request_interactive("GET", "/api2/json/version", &auth.headers(false), "", tty)
        .await;
    resp.ok()
        .and_then(|r| parse_pve_json(&r).ok())
        .and_then(|v| v.get("version").and_then(|v| v.as_str()).map(version_takes_pings))
        .unwrap_or(false)
}

/// `8.2.4`, `6.1-3`…
fn version_takes_pings(version: &str) -> bool {
    let mut parts = version
        .split(|c: char| !c.is_ascii_digit())
        .map(|n| n.parse::<u32>().unwrap_or(0));
    (parts.next().unwrap_or(0), parts.next().unwrap_or(0)) >= (6, 2)
}

// ---- Non-interactive API helpers (Dashboard, Editor, Power Actions) ---------

/// How the dashboard and the editor reach a Proxmox account.
#[derive(Clone, Copy)]
pub struct Access<'a> {
    pub host: &'a str,
    pub port: u16,
    pub fallback_hosts: &'a [String],
    pub auth: ProxmoxAuth,
    pub user: &'a str,
    pub secret: &'a str,
    /// One-time code for an account with 2FA (`123456`, or `recovery:…`).
    pub otp: Option<&'a str>,
    pub gateway: Option<&'a crate::gateway::Gateway>,
}

impl<'a> Access<'a> {
    pub fn of(target: &'a ProxmoxTarget, secret: &'a str) -> Self {
        Access {
            host: &target.host,
            port: target.port,
            fallback_hosts: &target.fallback_hosts,
            auth: target.auth,
            user: &target.user,
            secret,
            otp: None,
            gateway: target.gateway.as_ref(),
        }
    }
}

/// What the editor says when an account asks for a code it can't type.
fn needs_code_message() -> &'static str {
    tr!("This account requires 2FA; use an API token to load the VM list, or enter node & VMID manually.")
}

fn rejected_credentials() -> AccessError {
    ListError::Rejected(tr!("Proxmox rejected the credentials.").into()).into()
}

/// A signed-in connection of the dashboard or the editor.
struct Pve {
    api: ApiClient,
    creds: AuthCreds,
    /// With a password: the ticket's key, the user and the password, to sign
    /// in again once if the ticket expires while reading.
    relogin: Option<(TicketSlot, String, String)>,
}

impl Pve {
    /// Connect to the first host that answers (a certificate problem stops
    /// there, never falling back to another host) and sign in, reusing or
    /// renewing the account's ticket.
    async fn open(a: &Access<'_>) -> std::result::Result<Pve, AccessError> {
        let hosts = candidate_hosts(a.host, a.fallback_hosts);
        let secret = if a.auth == ProxmoxAuth::ApiToken {
            a.secret.trim()
        } else {
            a.secret
        };
        let user = a.user.trim();
        if hosts.is_empty() {
            return Err(ListError::Other(tr!("Host is required").into()).into());
        }
        if user.is_empty() || secret.is_empty() {
            return Err(ListError::Other(tr!("User and password/token are required").into()).into());
        }
        let mut last_err: Option<ListError> = None;
        let mut chosen: Option<ApiClient> = None;
        for h in hosts {
            match open_checked(&SERVICE, a.gateway, &h, a.port, user, None).await {
                Ok(stream) => {
                    let mut client = ApiClient::new(h, a.port, user.to_string(), a.gateway.cloned());
                    client.conn = Some((stream, Vec::with_capacity(2048)));
                    chosen = Some(client);
                    break;
                }
                Err(e @ ListError::UntrustedCert { .. }) => return Err(e.into()),
                Err(e) => last_err = Some(e),
            }
        }
        let mut api =
            chosen.ok_or_else(|| last_err.unwrap_or_else(|| ListError::Other(tr!("Host is required").into())))?;
        match a.auth {
            ProxmoxAuth::ApiToken => Ok(Pve {
                api,
                creds: AuthCreds::ApiToken {
                    header: format!("PVEAPIToken={user}={secret}"),
                },
                relogin: None,
            }),
            ProxmoxAuth::Password => {
                let username = pve_username(user);
                let slot = TicketSlot::new(&username, &api.host, a.port, a.gateway);
                let digest = secret_digest(secret);
                let creds = match cached_ticket(&slot, Some(&digest)) {
                    Some(Cached::Fresh(t)) => t.creds(),
                    Some(Cached::Renew(t)) => match renew_ticket(&mut api, &slot, &t).await? {
                        Some(c) => c,
                        None => ticket_login(&mut api, &slot, &username, secret, a.otp).await?,
                    },
                    None => ticket_login(&mut api, &slot, &username, secret, a.otp).await?,
                };
                Ok(Pve {
                    api,
                    creds,
                    relogin: Some((slot, username, secret.to_string())),
                })
            }
        }
    }

    /// Another connection with the same sign-in, for reading in parallel.
    async fn sibling(&self) -> std::result::Result<Pve, ListError> {
        Ok(Pve {
            api: self.api.sibling().await?,
            creds: self.creds.clone(),
            relogin: None,
        })
    }

    /// Read `path`. A ticket that expired (or was revoked) meanwhile is
    /// replaced once, signing in again; a second refusal means the
    /// credentials are no good.
    async fn get(&mut self, path: &str) -> std::result::Result<HttpResponse, AccessError> {
        let resp = self
            .api
            .request_non_interactive("GET", path, &self.creds.headers(false), "")
            .await?;
        if resp.status != 401 {
            return Ok(resp);
        }
        if let Some((slot, username, secret)) = self.relogin.take() {
            if let Some(refused) = self.creds.ticket() {
                forget_ticket(&slot, refused);
            }
            self.creds = ticket_login(&mut self.api, &slot, &username, &secret, None).await?;
            let resp = self
                .api
                .request_non_interactive("GET", path, &self.creds.headers(false), "")
                .await?;
            if resp.status != 401 {
                return Ok(resp);
            }
        }
        Err(rejected_credentials())
    }

    /// Read `path` and its `data`.
    async fn get_json(&mut self, path: &str) -> std::result::Result<serde_json::Value, AccessError> {
        let resp = self.get(path).await?;
        parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")).into())
    }

    /// Send a request that changes something: once, and never again — not
    /// after an expired ticket (nothing was done then: sign in and retry),
    /// nor after a dropped connection (it may have been done).
    async fn change(
        &mut self,
        method: &str,
        path: &str,
        body: &str,
    ) -> std::result::Result<serde_json::Value, AccessError> {
        let resp = self
            .api
            .request_non_interactive(method, path, &self.creds.headers(true), body)
            .await?;
        if resp.status == 401 {
            if let (Some((slot, ..)), Some(refused)) = (&self.relogin, self.creds.ticket()) {
                forget_ticket(slot, refused);
            }
            return Err(ListError::Other(
                tr!("The Proxmox session expired before the request was carried out; nothing was changed. Try again.")
                    .into(),
            )
            .into());
        }
        parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")).into())
    }

    fn requests(&self) -> usize {
        self.api.sent
    }
}

/// Sign in with the password (and `otp` when the account has 2FA) for a new
/// ticket, kept in `slot`.
async fn ticket_login(
    api: &mut ApiClient,
    slot: &TicketSlot,
    username: &str,
    secret: &str,
    otp: Option<&str>,
) -> std::result::Result<AuthCreds, AccessError> {
    let body = format!("username={}&password={}", url_encode(username), url_encode(secret));
    let resp = api
        .request_non_interactive("POST", "/api2/json/access/ticket", &[], &body)
        .await?;
    if resp.status == 401 {
        return Err(rejected_credentials());
    }
    let mut data = parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")))?;
    if data.get("NeedTFA").is_some_and(json_is_truthy) {
        let challenge = data
            .get("ticket")
            .and_then(|v| v.as_str())
            .ok_or_else(|| ListError::Other("Proxmox TFA challenge missing ticket".into()))?;
        if tfa_takes_code(challenge) == Some(false) {
            return Err(ListError::Other(
                tr!("This account's second factor is a security key (WebAuthn), which only a browser can use. Use an API token for the dashboard.").into(),
            )
            .into());
        }
        let Some(code) = otp.map(str::trim).filter(|c| !c.is_empty()) else {
            return Err(AccessError::NeedsCode { rejected: false });
        };
        let body = format!(
            "username={}&password={}&tfa-challenge={}",
            url_encode(username),
            url_encode(&tfa_response(code)),
            url_encode(challenge)
        );
        let resp = api
            .request_non_interactive("POST", "/api2/json/access/ticket", &[], &body)
            .await?;
        if matches!(resp.status, 401 | 403) {
            return Err(AccessError::NeedsCode { rejected: true });
        }
        data = parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")))?;
        if data.get("NeedTFA").is_some_and(json_is_truthy) {
            return Err(AccessError::NeedsCode { rejected: true });
        }
    }
    let ticket = ticket_from(&data, username, secret_digest(secret))?;
    let creds = ticket.creds();
    keep_ticket(slot, ticket);
    Ok(creds)
}

/// Renew ticket `t`; `None` when Proxmox no longer takes it (it is then
/// forgotten, and the caller signs in again).
async fn renew_ticket(
    api: &mut ApiClient,
    slot: &TicketSlot,
    t: &Ticket,
) -> std::result::Result<Option<AuthCreds>, AccessError> {
    let body = format!(
        "username={}&password={}",
        url_encode(&t.username),
        url_encode(&t.ticket)
    );
    let resp = api
        .request_non_interactive("POST", "/api2/json/access/ticket", &[], &body)
        .await?;
    let renewed = (200..300)
        .contains(&resp.status)
        .then(|| parse_pve_json(&resp).ok())
        .flatten()
        .and_then(|data| ticket_from(&data, &t.username, t.secret).ok());
    match renewed {
        Some(n) => {
            let creds = n.creds();
            keep_ticket(slot, n);
            Ok(Some(creds))
        }
        None => {
            forget_ticket(slot, &t.ticket);
            Ok(None)
        }
    }
}

// Only a dashboard retains probes. Manual detection and console opens
// always read fresh configuration. Never cache a denied or failed request.
#[derive(Debug, Clone, Default)]
pub(crate) struct ProbeCache {
    host: String,
    entries: std::collections::BTreeMap<String, (std::time::Instant, ConsoleProbe)>,
}

/// How long the dashboard trusts a console detection while the guest keeps
/// its name and state (a start or stop reads it again).
const PROBE_TTL: Duration = Duration::from_secs(5 * 60);

impl ProbeCache {
    fn lookup(&self, host: &str, path: &str) -> Option<(std::time::Instant, ConsoleProbe)> {
        let (when, probe) = self.entries.get(path)?;
        (self.host == host && when.elapsed() < PROBE_TTL).then(|| (*when, probe.clone()))
    }

    fn insert(&mut self, key: String, probe: ConsoleProbe) {
        self.entries.insert(key, (std::time::Instant::now(), probe));
    }
}

/// A console detection the dashboard still has to make (or has made).
#[derive(Debug, Clone)]
pub struct ProbeResult {
    pub node: String,
    pub vmid: u32,
    pub resource: ResourceKind,
    /// `None` while not yet read.
    pub probe: Option<ConsoleProbe>,
    key: String,
    path: String,
}

impl ClusterSnapshot {
    /// Apply a console detection the dashboard made after the inventory.
    pub fn apply_probe(&mut self, r: &ProbeResult) {
        let Some(probe) = r.probe.clone() else { return };
        if let Some(res) = self
            .resources
            .iter_mut()
            .find(|x| x.node == r.node && x.vmid == Some(r.vmid) && x.resource == r.resource)
        {
            res.template = res.template || probe.tag == VideoTag::Template;
            res.probe = probe.clone();
        }
        self.probes.insert(r.key.clone(), probe);
        self.pending_probes
            .retain(|p| !(p.node == r.node && p.vmid == r.vmid && p.resource == r.resource));
    }
}

/// Requests a refresh made and how long it took.
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct RefreshStats {
    pub requests: usize,
    pub probes: usize,
    pub elapsed: Duration,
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
    let access = Access {
        host,
        port,
        fallback_hosts,
        auth,
        user,
        secret,
        otp: None,
        gateway,
    };
    discover(&access, probe_configs, previous, None)
        .await
        .map_err(|e| e.into_list(needs_code_message()))
}

/// Like [`discover_cluster`], for the dashboard: with a 2FA code, and with
/// `progress`, the inventory is sent there as soon as it is read (with the
/// detections still valid from `previous`) and each new console detection
/// after it, so the list shows before every configuration is read.
pub async fn discover(
    access: &Access<'_>,
    probe_configs: bool,
    previous: Option<&ProbeCache>,
    progress: Option<flume::Sender<DiscoverEvent>>,
) -> std::result::Result<ClusterSnapshot, AccessError> {
    let started = Instant::now();
    let mut pve = Pve::open(access).await?;
    let mut snap = read_inventory(&mut pve, access, previous).await?;
    snap.stats = RefreshStats {
        requests: pve.requests(),
        probes: 0,
        elapsed: started.elapsed(),
    };
    if !probe_configs {
        snap.pending_probes.clear();
        return Ok(snap);
    }
    if let Some(tx) = &progress
        && tx.send(DiscoverEvent::Inventory(Box::new(snap.clone()))).is_err()
    {
        return Ok(snap);
    }
    let pending = std::mem::take(&mut snap.pending_probes);
    let (probed, requests) = probe_configs_parallel(pve, pending, progress.as_ref()).await;
    for r in &probed {
        snap.apply_probe(r);
    }
    snap.stats = RefreshStats {
        requests: snap.stats.requests + requests,
        probes: probed.len(),
        elapsed: started.elapsed(),
    };
    Ok(snap)
}

/// What a dashboard refresh sends while it goes on.
pub enum DiscoverEvent {
    /// The inventory, before the remaining console detections.
    Inventory(Box<ClusterSnapshot>),
    /// One more console detection.
    Probe(ProbeResult),
}

/// Topology, nodes and guests; the console detections still valid in
/// `previous` are applied, and the rest are left in `pending_probes`.
async fn read_inventory(
    pve: &mut Pve,
    access: &Access<'_>,
    previous: Option<&ProbeCache>,
) -> std::result::Result<ClusterSnapshot, AccessError> {
    // 1. Detect cluster vs standalone topology via `/cluster/status`.
    let mut topology: Option<ClusterTopology> = None;
    {
        let resp = pve.get("/api2/json/cluster/status").await?;
        if (200..300).contains(&resp.status)
            && let Ok(data) = parse_pve_json(&resp)
        {
            topology = parse_cluster_status(&data);
        }
    }

    // 2. Nodes and guests from one `/cluster/resources`; `/nodes` only when it
    //    lists no node (no `Sys.Audit`) or is refused, and per-node lists then.
    let mut out: Vec<ProxmoxResource> = Vec::new();
    let mut node_list: Vec<ClusterNode> = Vec::new();
    let resources = {
        let resp = pve.get("/api2/json/cluster/resources").await?;
        if (200..300).contains(&resp.status) {
            Some(parse_pve_json(&resp).map_err(|e| ListError::Other(format!("{e:#}")))?)
        } else {
            None
        }
    };
    if let Some(arr) = resources.as_ref().and_then(|d| d.as_array()) {
        for item in arr {
            if item.get("type").and_then(|v| v.as_str()) == Some("node")
                && let Some((n, r)) = parse_node_item(item)
            {
                node_list.push(n);
                out.push(r);
            }
        }
    }
    if node_list.is_empty() {
        let data = pve.get_json("/api2/json/nodes").await?;
        for item in data.as_array().into_iter().flatten() {
            if let Some((n, r)) = parse_node_item(item) {
                node_list.push(n);
                out.push(r);
            }
        }
    }

    // Merge CPU/RAM of the nodes into `/cluster/status` topology, or build fallback topology.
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
                    node: pve.api.host.clone(),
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
            && !h.eq_ignore_ascii_case(access.host.trim())
            && !learned_fallbacks.iter().any(|x| x.eq_ignore_ascii_case(h))
        {
            learned_fallbacks.push(h.to_string());
        }
    };
    for h in access.fallback_hosts {
        push_fallback(h);
    }
    if let ClusterTopology::Cluster { nodes, .. } = &topology {
        for n in nodes {
            if let Some(ip) = &n.ip {
                push_fallback(ip);
            }
        }
    }

    // 3. The VMs and containers (from `/cluster/resources`, else per node).
    if let Some(arr) = resources.as_ref().and_then(|d| d.as_array()) {
        out.extend(arr.iter().filter_map(|item| parse_vm_item(item, None, None)));
    } else {
        let mut any_ok = false;
        let mut last_err: Option<ListError> = None;
        for n in &node_list {
            if !n.online {
                continue;
            }
            for (kind, seg) in [(ResourceKind::Qemu, "qemu"), (ResourceKind::Lxc, "lxc")] {
                let path = format!("/api2/json/nodes/{}/{seg}", url_encode(&n.name));
                let resp = pve.get(&path).await?;
                if matches!(resp.status, 595 | 596) {
                    last_err = Some(ListError::Other(format!("HTTP {} on node {}", resp.status, n.name)));
                    continue;
                }
                match parse_pve_json(&resp) {
                    Ok(data) => {
                        any_ok = true;
                        out.extend(
                            data.as_array()
                                .into_iter()
                                .flatten()
                                .filter_map(|item| parse_vm_item(item, Some(&n.name), Some(kind))),
                        );
                    }
                    Err(e) => last_err = Some(ListError::Other(format!("{e:#}"))),
                }
            }
        }
        if !any_ok && let Some(err) = last_err {
            return Err(err.into());
        }
    }

    // 4. Console detections still valid; the rest wait in `pending_probes`.
    let mut probes = ProbeCache {
        host: pve.api.host.clone(),
        ..Default::default()
    };
    let mut pending = Vec::new();
    for r in &mut out {
        if r.template {
            continue;
        }
        let (Some(seg), Some(vmid)) = (resource_api_segment(r.resource), r.vmid) else {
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
        if let Some((started, probe)) = previous.and_then(|cache| cache.lookup(&pve.api.host, &key)) {
            r.probe = probe.clone();
            r.template = probe.tag == VideoTag::Template;
            probes.entries.insert(key, (started, probe));
            continue;
        }
        pending.push(ProbeResult {
            node: r.node.clone(),
            vmid,
            resource: r.resource,
            probe: None,
            key,
            path,
        });
    }
    // Running guests first: they are the ones a console opens on.
    let running = |p: &ProbeResult| {
        out.iter()
            .any(|r| r.node == p.node && r.vmid == Some(p.vmid) && r.status == "running")
    };
    pending.sort_by_key(|p| !running(p));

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
        active_host: pve.api.host.clone(),
        fallback_hosts: learned_fallbacks,
        pending_probes: pending,
        stats: RefreshStats::default(),
    })
}

/// A node in `/cluster/resources` (`type: node`) or `/nodes`.
fn parse_node_item(item: &serde_json::Value) -> Option<(ClusterNode, ProxmoxResource)> {
    let node = item.get("node").and_then(|v| v.as_str())?;
    let status = item.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let online = status == "online";
    let cpu = item.get("cpu").and_then(|v| v.as_f64()).map(|c| c as f32);
    let mem = item.get("mem").and_then(|v| v.as_u64());
    let maxmem = item.get("maxmem").and_then(|v| v.as_u64());
    Some((
        ClusterNode {
            name: node.to_string(),
            ip: None,
            online,
            cpu,
            mem,
            maxmem,
        },
        ProxmoxResource {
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
        },
    ))
}

/// A VM or container in `/cluster/resources` or a node's list.
fn parse_vm_item(
    item: &serde_json::Value,
    fallback_node: Option<&str>,
    fallback_kind: Option<ResourceKind>,
) -> Option<ProxmoxResource> {
    let node = item.get("node").and_then(|v| v.as_str()).or(fallback_node)?;
    let vmid = item.get("vmid").and_then(parse_vmid)?;
    let kind = match item.get("type").and_then(|v| v.as_str()) {
        Some("qemu") => ResourceKind::Qemu,
        Some("lxc") => ResourceKind::Lxc,
        Some(_) if fallback_kind.is_none() => return None,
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
}

/// Read the configurations in `pending` (up to four connections at once:
/// `pve` and three more with the same sign-in). Stops at the first `403`
/// (no `VM.Audit`: the rest would be refused too). Returns the detections
/// made and the requests sent.
async fn probe_configs_parallel(
    pve: Pve,
    pending: Vec<ProbeResult>,
    progress: Option<&flume::Sender<DiscoverEvent>>,
) -> (Vec<ProbeResult>, usize) {
    use std::sync::atomic::{AtomicBool, AtomicUsize};
    if pending.is_empty() || progress.is_some_and(|tx| tx.is_disconnected()) {
        return (Vec::new(), 0);
    }
    let extra = match pending.len() {
        0..=16 => 0,
        17..=48 => 1,
        _ => 3,
    };
    let queue = Arc::new(Mutex::new(std::collections::VecDeque::from(pending)));
    let denied = Arc::new(AtomicBool::new(false));
    let cancelled = Arc::new(AtomicBool::new(false));
    let sent = Arc::new(AtomicUsize::new(0));
    let (done_tx, done_rx) = flume::unbounded::<ProbeResult>();

    async fn worker(
        mut pve: Pve,
        queue: Arc<Mutex<std::collections::VecDeque<ProbeResult>>>,
        denied: Arc<AtomicBool>,
        cancelled: Arc<AtomicBool>,
        sent: Arc<AtomicUsize>,
        done: flume::Sender<ProbeResult>,
        progress: Option<flume::Sender<DiscoverEvent>>,
    ) {
        let before = pve.requests();
        loop {
            if denied.load(Ordering::SeqCst)
                || cancelled.load(Ordering::SeqCst)
                || progress.as_ref().is_some_and(|tx| tx.is_disconnected())
            {
                break;
            }
            let Some(mut job) = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front() else {
                break;
            };
            let resp = match pve.get(&job.path).await {
                Ok(r) => r,
                // Stop on a transport failure instead of waiting on each VM.
                Err(_) => break,
            };
            if resp.status == 403 {
                denied.store(true, Ordering::SeqCst);
                break;
            }
            if (200..300).contains(&resp.status)
                && let Ok(cfg) = parse_pve_json(&resp)
            {
                job.probe = Some(match job.resource {
                    ResourceKind::Qemu => analyze_qemu_config(&cfg),
                    ResourceKind::Lxc => analyze_lxc_config(&cfg),
                    ResourceKind::Node => probe_for_node(),
                });
                if let Some(tx) = &progress
                    && tx.send(DiscoverEvent::Probe(job.clone())).is_err()
                {
                    cancelled.store(true, Ordering::SeqCst);
                    break;
                }
                let _ = done.send(job);
            }
        }
        sent.fetch_add(pve.requests() - before, Ordering::SeqCst);
    }

    let mut set = tokio::task::JoinSet::new();
    for _ in 0..extra {
        if cancelled.load(Ordering::SeqCst) || progress.is_some_and(|tx| tx.is_disconnected()) {
            break;
        }
        if let Ok(other) = pve.sibling().await {
            set.spawn(worker(
                other,
                queue.clone(),
                denied.clone(),
                cancelled.clone(),
                sent.clone(),
                done_tx.clone(),
                progress.cloned(),
            ));
        }
    }
    worker(
        pve,
        queue,
        denied,
        cancelled,
        sent.clone(),
        done_tx.clone(),
        progress.cloned(),
    )
    .await;
    while set.join_next().await.is_some() {}
    drop(done_tx);
    let probed: Vec<ProbeResult> = done_rx.drain().collect();
    (probed, sent.load(Ordering::SeqCst))
}

/// Whether a finished task did its job: `OK`, or `WARNINGS: N` (done, with
/// something to look at in its log).
fn task_succeeded(exitstatus: &str) -> bool {
    exitstatus == "OK" || exitstatus.starts_with("WARNINGS:")
}

/// The node a task runs on, from its UPID (`UPID:node:pid:…`).
fn upid_node(upid: &str) -> Option<&str> {
    let mut parts = upid.split(':');
    (parts.next()? == "UPID").then_some(())?;
    parts.next().filter(|n| !n.is_empty())
}

/// How following a server task ended (failures are errors).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TaskOutcome {
    /// It ended well (`warnings`: `WARNINGS: N`).
    Done { warnings: Option<String> },
    /// It went through but can't be followed (no task, or no right to read it).
    Untracked,
    /// Still running when we stopped waiting; it goes on in Proxmox.
    StillRunning,
}

/// Once a state-changing request has already succeeded, a failure while
/// polling its task or status must not read as if nothing was done
/// (`AccessError::NeedsCode`), nor as if the action itself had failed.
fn unverified(e: AccessError) -> AccessError {
    match e {
        AccessError::NeedsCode { .. } | AccessError::List(ListError::Rejected(_)) => ListError::Other(
            tr!("The action was sent to Proxmox, but the session expired before its completion could be checked.")
                .into(),
        )
        .into(),
        AccessError::List(ListError::Other(why)) => ListError::Other(tr!(
            "The action was sent to Proxmox, but its result couldn't be checked: {why}",
            why = why
        ))
        .into(),
        other => other,
    }
}

/// Follow task `upid` (on `node`, unless its UPID names another) until it
/// ends or `deadline`, telling `progress` what it is doing.
async fn wait_task(
    pve: &mut Pve,
    node: &str,
    upid: &str,
    deadline: Instant,
    progress: Option<&flume::Sender<String>>,
) -> std::result::Result<TaskOutcome, AccessError> {
    if upid.is_empty() {
        return Ok(TaskOutcome::Untracked);
    }
    let node = upid_node(upid).unwrap_or(node);
    let path = format!(
        "/api2/json/nodes/{}/tasks/{}/status",
        url_encode(node),
        url_encode(upid)
    );
    let mut wait = Duration::from_millis(400);
    loop {
        let resp = pve.get(&path).await.map_err(unverified)?;
        if resp.status == 403 {
            return Ok(TaskOutcome::Untracked);
        }
        let data = parse_pve_json(&resp).map_err(|e| unverified(ListError::Other(format!("{e:#}")).into()))?;
        if data.get("status").and_then(|v| v.as_str()) == Some("stopped") {
            let exit = data.get("exitstatus").and_then(|v| v.as_str()).unwrap_or("OK");
            if !task_succeeded(exit) {
                return Err(ListError::Other(exit.to_string()).into());
            }
            return Ok(TaskOutcome::Done {
                warnings: exit.starts_with("WARNINGS:").then(|| exit.to_string()),
            });
        }
        if let Some(tx) = progress {
            let _ = tx.send(tr!("Proxmox task running ({upid})…", upid = upid).to_string());
        }
        if Instant::now() >= deadline {
            return Ok(TaskOutcome::StillRunning);
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_secs(2));
    }
}

/// How long a power action is followed (Proxmox goes on by itself after).
pub const POWER_TIMEOUT: Duration = Duration::from_secs(45);

/// An API error as a console session reports it.
fn access_err(e: AccessError) -> anyhow::Error {
    match e.into_list(needs_code_message()) {
        ListError::Other(m) => anyhow!("{m}"),
        ListError::Rejected(m) => Refused(m).into(),
        ListError::UntrustedCert { .. } => {
            Refused(tr!("{product} TLS certificate mismatch", product = SERVICE.name)).into()
        }
    }
}

/// Trigger a power action from the dashboard and follow it (see
/// [`run_power`]): the state the guest was left in, if the action ended.
pub async fn power_action_and_wait(
    access: &Access<'_>,
    resource: ResourceKind,
    node: &str,
    vmid: u32,
    action: PowerAction,
    timeout: Duration,
) -> std::result::Result<Option<GuestState>, AccessError> {
    let mut pve = Pve::open(access).await?;
    run_power(&mut pve, resource, node, vmid, action, timeout).await
}

/// The state of a guest now, from its own node (the inventory of the cluster
/// is some seconds late); `None` if it can't be read soon.
pub async fn guest_state(access: &Access<'_>, resource: ResourceKind, node: &str, vmid: u32) -> Option<GuestState> {
    let read = async {
        let mut pve = Pve::open(access).await.ok()?;
        read_state(&mut pve, resource, node, vmid).await.ok()
    };
    tokio::time::timeout(Duration::from_secs(5), read).await.ok().flatten()
}

async fn read_state(
    pve: &mut Pve,
    resource: ResourceKind,
    node: &str,
    vmid: u32,
) -> std::result::Result<GuestState, AccessError> {
    let seg = resource_api_segment(resource).unwrap_or("qemu");
    let path = format!("/api2/json/nodes/{}/{seg}/{vmid}/status/current", url_encode(node));
    Ok(GuestState::current(&pve.get_json(&path).await?))
}

/// Send a power action and follow its UPID task on the same connection, with
/// the task's exit status as the error, falling back to `status/current` on
/// `403` or an empty UPID. The action is sent once: an expired session or a
/// dropped connection never repeats it. Returns the state the guest was left
/// in, if the action ended.
async fn run_power(
    pve: &mut Pve,
    resource: ResourceKind,
    node: &str,
    vmid: u32,
    action: PowerAction,
    timeout: Duration,
) -> std::result::Result<Option<GuestState>, AccessError> {
    let seg = resource_api_segment(resource)
        .ok_or_else(|| ListError::Other(tr!("Power actions apply only to VMs and containers.").into()))?;
    let act_path = format!(
        "/api2/json/nodes/{}/{seg}/{vmid}/status/{}",
        url_encode(node),
        action.api_segment()
    );
    let data = pve.change("POST", &act_path, "").await?;
    let upid = data.as_str().unwrap_or("").trim().to_string();
    let deadline = Instant::now() + timeout;
    let poll_status = matches!(action, PowerAction::Start | PowerAction::Resume);
    let outcome = wait_task(pve, node, &upid, deadline, None).await?;
    // A guest takes its time to shut down: Proxmox goes on by itself.
    if !poll_status {
        return Ok(match outcome {
            TaskOutcome::Done { .. } => read_state(pve, resource, node, vmid).await.ok(),
            _ => None,
        });
    }
    loop {
        let state = read_state(pve, resource, node, vmid).await.map_err(unverified)?;
        // A VM may be set to start with its CPUs held.
        if state == GuestState::Running || (action == PowerAction::Start && state == GuestState::Paused) {
            return Ok(Some(state));
        }
        if Instant::now() >= deadline {
            return Err(ListError::Other(tr!("Timed out waiting for the machine to start.").into()).into());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

// ---- Snapshots and CD/DVD media ---------------------------------------------------

/// A snapshot of a VM or container.
#[derive(Debug, Clone, PartialEq)]
pub struct Snapshot {
    pub name: String,
    pub description: String,
    /// When it was taken (Unix time).
    pub taken: Option<i64>,
    pub parent: Option<String>,
    /// It saved the VM's memory too.
    pub vmstate: bool,
}

/// The privileges an account has on a guest (`/access/permissions`).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct GuestPermissions {
    /// Proxmox said; otherwise every operation is offered and Proxmox decides.
    pub known: bool,
    privs: std::collections::BTreeSet<String>,
}

impl GuestPermissions {
    pub fn has(&self, privilege: &str) -> bool {
        !self.known || self.privs.contains(privilege)
    }

    pub fn snapshot(&self) -> bool {
        self.has("VM.Snapshot")
    }

    pub fn rollback(&self) -> bool {
        self.has("VM.Snapshot") || self.has("VM.Snapshot.Rollback")
    }

    pub fn cdrom(&self) -> bool {
        self.has("VM.Config.CDROM")
    }
}

/// A CD/DVD drive of a VM (`ide2`…) and what is in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CdDrive {
    pub slot: String,
    /// The image in it (`local:iso/debian.iso`); `None` when empty.
    pub media: Option<String>,
    /// The host's physical drive (`cdrom`), not an image.
    pub physical: bool,
}

/// An ISO image on a storage of the node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IsoImage {
    pub volid: String,
    pub storage: String,
    /// File name (`debian-12.iso`).
    pub name: String,
    pub size: Option<u64>,
}

/// What the snapshot and media sheet shows of a guest.
#[derive(Debug, Clone, Default)]
pub struct GuestDetails {
    pub perms: GuestPermissions,
    /// Newest last; without the `current` placeholder.
    pub snapshots: Vec<Snapshot>,
    /// The snapshot the guest runs on top of.
    pub current: Option<String>,
    pub snapshots_error: Option<String>,
    pub drives: Vec<CdDrive>,
    pub isos: Vec<IsoImage>,
    pub isos_error: Option<String>,
    /// `digest` of the configuration read, so a media change fails rather
    /// than overwrite a configuration changed meanwhile.
    pub config_digest: Option<String>,
    pub status: String,
}

/// An operation on a guest's snapshots or media.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuestOp {
    CreateSnapshot {
        name: String,
        description: String,
        vmstate: bool,
    },
    Rollback {
        name: String,
    },
    DeleteSnapshot {
        name: String,
    },
    Insert {
        slot: String,
        volid: String,
    },
    Eject {
        slot: String,
    },
}

/// Whether `name` can name a snapshot (Proxmox: a letter, then letters,
/// digits, `-` and `_`; 2 to 40 characters).
pub fn valid_snapshot_name(name: &str) -> bool {
    let mut chars = name.chars();
    (2..=40).contains(&name.len())
        && chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        && name != "current"
}

/// The privileges in an `/access/permissions?path=…` answer for `path`.
fn parse_permissions(data: &serde_json::Value, path: &str) -> GuestPermissions {
    let privs = data
        .get(path)
        .and_then(|v| v.as_object())
        .map(|m| m.keys().cloned().collect())
        .unwrap_or_default();
    GuestPermissions { known: true, privs }
}

/// The snapshots in a `…/snapshot` answer (oldest first), and the one the
/// guest runs on top of.
fn parse_snapshots(data: &serde_json::Value) -> (Vec<Snapshot>, Option<String>) {
    let mut list = Vec::new();
    let mut current = None;
    for item in data.as_array().into_iter().flatten() {
        let Some(name) = item.get("name").and_then(|v| v.as_str()) else {
            continue;
        };
        let parent = item
            .get("parent")
            .and_then(|v| v.as_str())
            .filter(|p| !p.is_empty())
            .map(String::from);
        if name == "current" {
            current = parent;
            continue;
        }
        list.push(Snapshot {
            name: name.to_string(),
            description: item
                .get("description")
                .and_then(|v| v.as_str())
                .unwrap_or("")
                .trim()
                .to_string(),
            taken: item.get("snaptime").and_then(|v| v.as_i64()),
            parent,
            vmstate: item.get("vmstate").is_some_and(json_is_truthy),
        });
    }
    list.sort_by_key(|s| s.taken.unwrap_or(0));
    (list, current)
}

/// A cloud-init drive (`local-lvm:vm-101-cloudinit`, `local:101/vm-101-cloudinit.qcow2`):
/// Proxmox marks it as a CD, but taking it out leaves the guest without its setup.
fn is_cloud_init(volume: &str) -> bool {
    let name = volume.rsplit([':', '/']).next().unwrap_or(volume);
    let name = name.split_once('.').map_or(name, |(n, _)| n);
    let own = name
        .strip_prefix("vm-")
        .and_then(|n| n.split_once('-'))
        .filter(|(id, _)| !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit()))
        .map_or(name, |(_, rest)| rest);
    own == "cloudinit"
}

/// The CD/DVD drives in a VM `/config` (`ide2: local:iso/x.iso,media=cdrom`),
/// except the cloud-init one.
fn parse_cd_drives(cfg: &serde_json::Value) -> Vec<CdDrive> {
    let mut drives: Vec<CdDrive> = cfg
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(k, _)| {
            let bus = k.trim_end_matches(|c: char| c.is_ascii_digit());
            matches!(bus, "ide" | "sata" | "scsi") && bus.len() < k.len()
        })
        .filter_map(|(k, v)| {
            let v = v.as_str()?;
            let mut parts = v.split(',');
            let volume = parts.next()?.trim();
            let cd = parts.any(|p| p.trim() == "media=cdrom") && !is_cloud_init(volume);
            cd.then(|| CdDrive {
                slot: k.clone(),
                media: (!matches!(volume, "none" | "cdrom" | "")).then(|| volume.to_string()),
                physical: volume == "cdrom",
            })
        })
        .collect();
    drives.sort_by(|a, b| a.slot.cmp(&b.slot));
    drives
}

/// The ISO images in a storage's `content` answer.
fn parse_isos(data: &serde_json::Value, storage: &str) -> Vec<IsoImage> {
    data.as_array()
        .into_iter()
        .flatten()
        .filter_map(|item| {
            let volid = item.get("volid").and_then(|v| v.as_str())?;
            let is_iso = item.get("content").and_then(|v| v.as_str()).is_none_or(|c| c == "iso");
            is_iso.then(|| IsoImage {
                volid: volid.to_string(),
                storage: storage.to_string(),
                name: volid.rsplit(['/', ':']).next().unwrap_or(volid).to_string(),
                size: item.get("size").and_then(|v| v.as_u64()),
            })
        })
        .collect()
}

/// Read what the snapshot and media sheet shows of guest `vmid` on `node`:
/// the account's privileges on it, its snapshots and, for a VM, its CD/DVD
/// drives and the node's ISO images.
pub async fn guest_details(
    access: &Access<'_>,
    resource: ResourceKind,
    node: &str,
    vmid: u32,
) -> std::result::Result<GuestDetails, AccessError> {
    let seg = resource_api_segment(resource)
        .ok_or_else(|| ListError::Other(tr!("Snapshots apply only to VMs and containers.").into()))?;
    let n = url_encode(node);
    let mut pve = Pve::open(access).await?;
    let mut out = GuestDetails::default();

    let vm_path = format!("/vms/{vmid}");
    let resp = pve
        .get(&format!("/api2/json/access/permissions?path={}", url_encode(&vm_path)))
        .await?;
    if (200..300).contains(&resp.status)
        && let Ok(data) = parse_pve_json(&resp)
    {
        out.perms = parse_permissions(&data, &vm_path);
    }

    if let Ok(data) = pve
        .get_json(&format!("/api2/json/nodes/{n}/{seg}/{vmid}/status/current"))
        .await
    {
        out.status = data.get("status").and_then(|v| v.as_str()).unwrap_or("").to_string();
    }

    let resp = pve.get(&format!("/api2/json/nodes/{n}/{seg}/{vmid}/snapshot")).await?;
    match parse_pve_json(&resp) {
        Ok(data) => (out.snapshots, out.current) = parse_snapshots(&data),
        Err(e) => out.snapshots_error = Some(format!("{e:#}")),
    }

    if resource == ResourceKind::Qemu {
        let resp = pve.get(&format!("/api2/json/nodes/{n}/qemu/{vmid}/config")).await?;
        match parse_pve_json(&resp) {
            Ok(cfg) => {
                out.drives = parse_cd_drives(&cfg);
                out.config_digest = cfg.get("digest").and_then(|v| v.as_str()).map(String::from);
            }
            Err(e) => out.isos_error = Some(format!("{e:#}")),
        }
        if !out.drives.is_empty() {
            let resp = pve
                .get(&format!("/api2/json/nodes/{n}/storage?content=iso&enabled=1"))
                .await?;
            match parse_pve_json(&resp) {
                Ok(data) => {
                    let storages: Vec<String> = data
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|s| s.get("storage").and_then(|v| v.as_str()).map(String::from))
                        .collect();
                    for st in storages {
                        let resp = pve
                            .get(&format!(
                                "/api2/json/nodes/{n}/storage/{}/content?content=iso",
                                url_encode(&st)
                            ))
                            .await?;
                        // A storage the account may not read is left out.
                        if let Ok(data) = parse_pve_json(&resp) {
                            out.isos.extend(parse_isos(&data, &st));
                        }
                    }
                    out.isos.sort_by_key(|i| i.name.to_ascii_lowercase());
                }
                Err(e) => out.isos_error = Some(format!("{e:#}")),
            }
        }
    }
    Ok(out)
}

/// Carry out `op` on guest `vmid` of `node` (once: never repeated) and
/// follow its task until it ends or `timeout`, telling `progress` how it goes.
#[allow(clippy::too_many_arguments)]
pub async fn guest_operation(
    access: &Access<'_>,
    resource: ResourceKind,
    node: &str,
    vmid: u32,
    op: &GuestOp,
    config_digest: Option<&str>,
    timeout: Duration,
    progress: Option<flume::Sender<String>>,
) -> std::result::Result<TaskOutcome, AccessError> {
    let seg = resource_api_segment(resource)
        .ok_or_else(|| ListError::Other(tr!("Snapshots apply only to VMs and containers.").into()))?;
    let base = format!("/api2/json/nodes/{}/{seg}/{vmid}", url_encode(node));
    let (method, path, body) = match op {
        GuestOp::CreateSnapshot {
            name,
            description,
            vmstate,
        } => {
            if !valid_snapshot_name(name) {
                return Err(ListError::Other(tr!("Invalid snapshot name.").into()).into());
            }
            let mut body = format!("snapname={}", url_encode(name));
            if !description.trim().is_empty() {
                body.push_str(&format!("&description={}", url_encode(description.trim())));
            }
            if *vmstate && resource == ResourceKind::Qemu {
                body.push_str("&vmstate=1");
            }
            ("POST", format!("{base}/snapshot"), body)
        }
        GuestOp::Rollback { name } => (
            "POST",
            format!("{base}/snapshot/{}/rollback", url_encode(name)),
            String::new(),
        ),
        GuestOp::DeleteSnapshot { name } => ("DELETE", format!("{base}/snapshot/{}", url_encode(name)), String::new()),
        GuestOp::Insert { slot, .. } | GuestOp::Eject { slot } if resource == ResourceKind::Qemu => {
            let media = match op {
                GuestOp::Insert { volid, .. } => volid.as_str(),
                _ => "none",
            };
            let mut body = format!("{}={}", url_encode(slot), url_encode(&format!("{media},media=cdrom")));
            if let Some(d) = config_digest.filter(|d| !d.is_empty()) {
                body.push_str(&format!("&digest={}", url_encode(d)));
            }
            ("POST", format!("{base}/config"), body)
        }
        GuestOp::Insert { .. } | GuestOp::Eject { .. } => {
            return Err(ListError::Other(tr!("Only VMs have CD/DVD drives.").into()).into());
        }
    };
    let mut pve = Pve::open(access).await?;
    let data = pve.change(method, &path, &body).await?;
    let upid = data.as_str().unwrap_or("").trim().to_string();
    wait_task(&mut pve, node, &upid, Instant::now() + timeout, progress.as_ref()).await
}

// ---- SPICE ---------------------------------------------------------------------------

/// Port of `spiceproxy` on every Proxmox node.
pub const SPICE_PROXY_PORT: u16 = 3128;

/// The SPICE connection file (`.vv`) of VM `vmid`: Proxmox's answer with its
/// `proxy` pointing at `proxy` when one is given (a [`crate::web::Tunnel`] on
/// this Mac through the gateway). Returns it and the host that answered.
pub async fn spice_file(
    access: &Access<'_>,
    node: &str,
    vmid: u32,
) -> std::result::Result<(Vec<(String, String)>, String), AccessError> {
    let mut pve = Pve::open(access).await?;
    let host = pve.api.host.clone();
    let path = format!("/api2/json/nodes/{}/qemu/{vmid}/spiceproxy", url_encode(node));
    let data = pve
        .change("POST", &path, &format!("proxy={}", url_encode(&host)))
        .await?;
    let entries = data
        .as_object()
        .ok_or_else(|| ListError::Other("Proxmox SPICE answer is not an object".into()))?
        .iter()
        .map(|(k, v)| {
            let value = match v {
                serde_json::Value::String(s) => s.clone(),
                other => other.to_string(),
            };
            (k.clone(), value)
        })
        .collect();
    Ok((entries, host))
}

/// A `.vv` file from `entries`, with `proxy` replaced when given.
pub fn vv_file(entries: &[(String, String)], proxy: Option<&str>) -> String {
    let mut out = String::from("[virt-viewer]\n");
    let mut replaced_proxy = false;
    for (k, v) in entries {
        let k: String = k
            .chars()
            .filter(|c| !c.is_control() && *c != '=')
            .collect::<String>()
            .trim()
            .to_string();
        if k.is_empty() {
            continue;
        }
        if k.eq_ignore_ascii_case("proxy")
            && let Some(p) = proxy
        {
            if !replaced_proxy {
                out.push_str(&format!("proxy={}\n", p.replace('\r', "").replace('\n', "\\n")));
                replaced_proxy = true;
            }
            continue;
        }
        let v = v.replace('\r', "").replace('\n', "\\n");
        out.push_str(&format!("{k}={v}\n"));
    }
    if let Some(p) = proxy
        && !replaced_proxy
    {
        out.push_str(&format!("proxy={}\n", p.replace('\r', "").replace('\n', "\\n")));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cloud_init_drives_are_not_offered_as_cds() {
        let drives = parse_cd_drives(&serde_json::json!({
            "ide0": "local:iso/cloudinit-tools.iso,media=cdrom",
            "ide1": "local:101/vm-101-cloudinit.qcow2,media=cdrom",
            "ide2": "local-lvm:vm-101-cloudinit,media=cdrom,size=4M",
            "sata0": "none,media=cdrom",
            "scsi0": "local-lvm:vm-101-disk-0,size=8G"
        }));
        let slots: Vec<_> = drives.iter().map(|d| d.slot.as_str()).collect();
        assert_eq!(slots, ["ide0", "sata0"]);
        assert!(is_cloud_init("local:cloudinit") && !is_cloud_init("local-lvm:vm-x-cloudinit"));
    }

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
        probes.entries.get_mut(path).unwrap().0 = now - std::time::Duration::from_secs(4 * 60);
        assert!(probes.lookup("cluster-a", path).is_some());
        probes.entries.get_mut(path).unwrap().0 = now - PROBE_TTL - std::time::Duration::from_secs(1);
        assert!(probes.lookup("cluster-a", path).is_none());
    }
    use crate::web::tests::{accept_ws, server_send_ws_bin};
    use std::collections::HashSet;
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

    // ---- A fake Proxmox API on localhost -------------------------------------

    /// One request the fake received.
    #[derive(Debug, Clone)]
    pub(crate) struct Req {
        pub method: String,
        pub path: String,
        pub headers: HashMap<String, String>,
        pub body: String,
        /// Which connection it came on.
        pub conn: usize,
    }

    fn url_decode(s: &str) -> String {
        let mut out = Vec::new();
        let b = s.as_bytes();
        let mut i = 0;
        while i < b.len() {
            match b[i] {
                b'%' if i + 2 < b.len() => {
                    out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap_or(b'?'));
                    i += 3;
                }
                b'+' => {
                    out.push(b' ');
                    i += 1;
                }
                c => {
                    out.push(c);
                    i += 1;
                }
            }
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    impl Req {
        pub fn form(&self, key: &str) -> Option<String> {
            self.body.split('&').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                (k == key).then(|| url_decode(v))
            })
        }

        fn ticket(&self) -> Option<String> {
            let c = self.headers.get("cookie")?;
            c.split(';')
                .find_map(|p| p.trim().strip_prefix("PVEAuthCookie="))
                .map(url_decode)
        }

        fn line(&self) -> String {
            format!("{} {}", self.method, self.path)
        }
    }

    /// Every request a fake got.
    type Log = Arc<Mutex<Vec<Req>>>;
    type Handler = Arc<dyn Fn(&Req) -> (u16, serde_json::Value) + Send + Sync>;

    /// Serve `handler` on 127.0.0.1 for `host` (dialed in the clear), each
    /// answer after `delay`. Returns its port and every request it got.
    pub(crate) fn serve_pve(host: &str, delay: Duration, handler: Handler) -> (u16, Log) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        crate::web::fake::register(host, port);
        let log = Log::default();
        let seen = log.clone();
        runtime().spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let mut conns = 0;
            while let Ok((mut s, _)) = listener.accept().await {
                conns += 1;
                let conn = conns;
                let (handler, seen) = (handler.clone(), seen.clone());
                tokio::spawn(async move {
                    let mut buf: Vec<u8> = Vec::new();
                    loop {
                        let end = loop {
                            if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                break i;
                            }
                            let mut tmp = [0u8; 4096];
                            // Like pveproxy, it closes idle connections (sooner).
                            match tokio::time::timeout(MAX_IDLE * 2, s.read(&mut tmp)).await {
                                Err(_) | Ok(Ok(0) | Err(_)) => return,
                                Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
                            }
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
                        buf.drain(..end + 4);
                        let mut lines = head.split("\r\n");
                        let mut first = lines.next().unwrap_or("").split(' ');
                        let (method, path) = (first.next().unwrap_or("").to_string(), first.next().unwrap_or("").to_string());
                        let headers: HashMap<String, String> = lines
                            .filter_map(|l| l.split_once(':'))
                            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
                            .collect();
                        let len = headers.get("content-length").and_then(|v| v.parse().ok()).unwrap_or(0usize);
                        while buf.len() < len {
                            let mut tmp = [0u8; 4096];
                            match s.read(&mut tmp).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&tmp[..n]),
                            }
                        }
                        let body = String::from_utf8_lossy(&buf[..len]).into_owned();
                        buf.drain(..len);
                        let req = Req {
                            method,
                            path,
                            headers,
                            body,
                            conn,
                        };
                        seen.lock().unwrap().push(req.clone());
                        if !delay.is_zero() {
                            tokio::time::sleep(delay).await;
                        }
                        let (status, json) = handler(&req);
                        // The connection drops instead of answering.
                        if status == 0 {
                            return;
                        }
                        let body = json.to_string();
                        let reason = match status {
                            200 => "OK",
                            401 => "authentication failure",
                            403 => "Permission check failed",
                            _ => "Error",
                        };
                        let resp = format!(
                            "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n{body}",
                            body.len()
                        );
                        if s.write_all(resp.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        (port, log)
    }

    fn ok(data: serde_json::Value) -> (u16, serde_json::Value) {
        (200, serde_json::json!({ "data": data }))
    }

    /// A Proxmox VE server: one account (with 2FA when `totp` is set), its
    /// tickets, and `guests` (`node`, `vmid`, running) on `nodes`.
    #[derive(Default)]
    struct Sim {
        passwords: Vec<String>,
        totp: Option<String>,
        challenge: String,
        issued: usize,
        valid: HashSet<String>,
        nodes: Vec<String>,
        guests: Vec<(String, u32, bool)>,
        config_status: u16,
        /// What `tasks/{upid}/status` answers, in turn (the last one stays).
        task: Vec<(&'static str, &'static str)>,
        task_polls: usize,
        /// What `status/current` answers (`Null`: running); an action whose
        /// task ends well changes it.
        current: serde_json::Value,
        /// Expire every issued ticket right after answering a mutating request.
        expire_after_change: bool,
        /// Drop the connection when asked for `tasks/{upid}/status`.
        drop_tasks: bool,
        /// Expire every issued ticket right after answering `tasks/{upid}/status`.
        expire_after_task: bool,
    }

    impl Sim {
        fn new(nodes: usize, guests: usize) -> Sim {
            let nodes: Vec<String> = (1..=nodes).map(|n| format!("pve{n}")).collect();
            let guests = (0..guests)
                .map(|i| (nodes[i % nodes.len()].clone(), 100 + i as u32, i % 3 != 0))
                .collect();
            Sim {
                passwords: vec!["pw".into()],
                nodes,
                guests,
                config_status: 200,
                task: vec![("running", ""), ("stopped", "OK")],
                ..Default::default()
            }
        }

        fn new_ticket(&mut self) -> serde_json::Value {
            self.issued += 1;
            let t = format!("PVE:root@pam:{:08X}::sig", self.issued);
            self.valid.insert(t.clone());
            serde_json::json!({ "ticket": t, "CSRFPreventionToken": "csrf", "username": "root@pam" })
        }

        fn handle(&mut self, r: &Req) -> (u16, serde_json::Value) {
            let path = r.path.split('?').next().unwrap_or("");
            if r.method == "POST" && path == "/api2/json/access/ticket" {
                let password = r.form("password").unwrap_or_default();
                if let Some(challenge) = r.form("tfa-challenge") {
                    let good = challenge == self.challenge
                        && self.totp.as_ref().is_some_and(|c| password == format!("totp:{c}"));
                    return if good {
                        ok(self.new_ticket())
                    } else {
                        (401, serde_json::json!({ "data": null }))
                    };
                }
                if password.starts_with("PVE:") {
                    return if self.valid.contains(&password) {
                        ok(self.new_ticket())
                    } else {
                        (401, serde_json::json!({ "data": null }))
                    };
                }
                if !self.passwords.contains(&password) {
                    return (401, serde_json::json!({ "data": null }));
                }
                if self.totp.is_some() {
                    return ok(serde_json::json!({
                        "ticket": self.challenge, "NeedTFA": 1, "username": "root@pam"
                    }));
                }
                return ok(self.new_ticket());
            }
            if !r.ticket().is_some_and(|t| self.valid.contains(&t)) {
                return (401, serde_json::json!({ "data": null }));
            }
            if r.method != "GET" && r.headers.get("csrfpreventiontoken").map(String::as_str) != Some("csrf") {
                return (401, serde_json::json!({ "data": null }));
            }
            let parts: Vec<&str> = path.trim_start_matches("/api2/json/").split('/').collect();
            if self.drop_tasks && parts.get(2) == Some(&"tasks") {
                return (0, serde_json::Value::Null);
            }
            match (r.method.as_str(), parts.as_slice()) {
                ("GET", ["cluster", "status"]) => ok(serde_json::Value::Array(
                    self.nodes
                        .iter()
                        .map(|n| serde_json::json!({ "type": "node", "name": n, "online": 1 }))
                        .chain(
                            (self.nodes.len() > 1)
                                .then(|| serde_json::json!({ "type": "cluster", "name": "lab", "quorate": 1 })),
                        )
                        .collect(),
                )),
                ("GET", ["cluster", "resources"]) => ok(serde_json::Value::Array(
                    self.nodes
                        .iter()
                        .map(|n| serde_json::json!({ "type": "node", "node": n, "status": "online" }))
                        .chain(self.guests.iter().map(|(n, id, on)| {
                            serde_json::json!({
                                "type": "qemu", "node": n, "vmid": id, "name": format!("vm{id}"),
                                "status": if *on { "running" } else { "stopped" }, "template": 0,
                                "id": format!("qemu/{id}"), "cpu": 0.0213, "maxcpu": 4, "mem": 2147483648u64,
                                "maxmem": 4294967296u64, "disk": 0, "maxdisk": 34359738368u64, "uptime": 86400,
                                "netin": 123456789, "netout": 987654321, "diskread": 1234567, "diskwrite": 7654321
                            })
                        }))
                        .chain([serde_json::json!({ "type": "storage", "node": "pve1", "storage": "local" })])
                        .collect(),
                )),
                ("GET", ["nodes"]) => ok(serde_json::Value::Array(
                    self.nodes
                        .iter()
                        .map(|n| serde_json::json!({ "node": n, "status": "online", "cpu": 0.1, "maxcpu": 16 }))
                        .collect(),
                )),
                ("GET", ["nodes", _, "qemu", _, "config"]) if self.config_status != 200 => {
                    (self.config_status, serde_json::json!({ "data": null }))
                }
                ("GET", ["nodes", _, "qemu", _, "config"]) => ok(serde_json::json!({
                    "vga": "qxl", "serial0": "socket", "digest": "d1",
                    "ide2": "local:iso/debian.iso,media=cdrom", "scsi0": "local-lvm:vm-disk-0,size=8G"
                })),
                ("POST", ["nodes", n, "qemu", id, "status", _])
                | ("POST", ["nodes", n, "qemu", id, "snapshot", ..])
                | ("DELETE", ["nodes", n, "qemu", id, "snapshot", _])
                | ("POST", ["nodes", n, "qemu", id, "config"]) => {
                    if self.expire_after_change {
                        self.valid.clear();
                    }
                    if self.task.last().is_some_and(|t| t.1 == "OK") {
                        match parts.last() {
                            Some(&"start" | &"resume") => {
                                self.current = serde_json::json!({ "status": "running", "qmpstatus": "running" })
                            }
                            Some(&"stop" | &"shutdown") => {
                                self.current = serde_json::json!({ "status": "stopped", "qmpstatus": "stopped" })
                            }
                            _ => {}
                        }
                    }
                    ok(serde_json::json!(format!(
                        "UPID:{n}:0000AAAA:0000BBBB:65000000:qmtask:{id}:root@pam:"
                    )))
                }
                ("GET", ["nodes", _, "qemu", _, "status", "current"]) if !self.current.is_null() => {
                    ok(self.current.clone())
                }
                ("GET", ["nodes", _, "qemu", _, "status", "current"]) => ok(serde_json::json!({ "status": "running" })),
                ("GET", ["nodes", _, "tasks", _, "status"]) => {
                    let (status, exit) = self.task[self.task_polls.min(self.task.len() - 1)];
                    self.task_polls += 1;
                    if self.expire_after_task {
                        self.valid.clear();
                    }
                    ok(serde_json::json!({ "status": status, "exitstatus": exit }))
                }
                ("GET", ["access", "permissions"]) => ok(serde_json::json!({
                    "/vms/101": { "VM.Audit": 1, "VM.Snapshot": 1, "VM.Config.CDROM": 1 }
                })),
                ("GET", ["nodes", _, "qemu", _, "snapshot"]) => ok(serde_json::json!([
                    { "name": "before-upgrade", "description": "clean\n", "snaptime": 1700000000, "vmstate": 1 },
                    { "name": "current", "parent": "before-upgrade", "running": 1 }
                ])),
                ("GET", ["nodes", _, "storage"]) => ok(serde_json::json!([
                    { "storage": "local", "content": "iso,vztmpl" }, { "storage": "nfs" }
                ])),
                ("GET", ["nodes", _, "storage", "local", "content"]) => ok(serde_json::json!([
                    { "volid": "local:iso/debian.iso", "content": "iso", "size": 650_000_000u64 },
                    { "volid": "local:iso/alpine.iso", "content": "iso", "size": 60_000_000u64 }
                ])),
                ("GET", ["nodes", _, "storage", "nfs", "content"]) => (403, serde_json::json!({ "data": null })),
                ("POST", ["nodes", _, "qemu", _, "spiceproxy"]) => ok(serde_json::json!({
                    "type": "spice", "host": "pvespiceproxy:abc:101:pve1::x", "proxy": "http://pve1.lan:3128",
                    "password": "secret", "tls-port": 61000, "ca": "-----BEGIN CERTIFICATE-----\nabc\n-----END CERTIFICATE-----"
                })),
                _ => (501, serde_json::json!({ "data": null, "message": "not in the fake" })),
            }
        }
    }

    /// A fake Proxmox for `host` with `sim`, and its request log.
    fn fake_pve(host: &str, delay: Duration, sim: Sim) -> (u16, Arc<Mutex<Sim>>, Log) {
        let sim = Arc::new(Mutex::new(sim));
        let s2 = sim.clone();
        let (port, log) = serve_pve(host, delay, Arc::new(move |r| s2.lock().unwrap().handle(r)));
        (port, sim, log)
    }

    fn lines(log: &Log) -> Vec<String> {
        std::mem::take(&mut *log.lock().unwrap())
            .iter()
            .map(Req::line)
            .collect()
    }

    fn logins(lines: &[String]) -> usize {
        lines
            .iter()
            .filter(|l| l.as_str() == "POST /api2/json/access/ticket")
            .count()
    }

    fn access<'a>(host: &'a str, port: u16, secret: &'a str, otp: Option<&'a str>) -> Access<'a> {
        Access {
            host,
            port,
            fallback_hosts: &[],
            auth: ProxmoxAuth::Password,
            user: "root",
            secret,
            otp,
            gateway: None,
        }
    }

    fn age_tickets(host: &str, by: Duration) {
        for (k, t) in tickets().kept.iter_mut() {
            if k.host == host {
                t.issued = Instant::now() - by;
            }
        }
    }

    #[test]
    fn tickets_are_reused_renewed_and_signed_in_again_once() {
        let host = "pve-tickets.test";
        let (port, sim, log) = fake_pve(host, Duration::ZERO, Sim::new(1, 3));
        runtime().block_on(async {
            // Cold: one sign-in, then the inventory (no `/nodes`) and the configs.
            let snap = discover(&access(host, port, "pw", None), true, None, None)
                .await
                .unwrap();
            let l = lines(&log);
            assert_eq!(logins(&l), 1);
            assert!(!l.iter().any(|x| x.ends_with("/nodes")), "{l:?}");
            assert_eq!(snap.stats.requests, l.len());
            assert_eq!(l.len(), 1 + 2 + 3);
            assert!(snap.resources.iter().any(|r| r.probe.tag == VideoTag::NovncQxl));

            // Warm: the ticket and the detections are reused.
            let warm = discover(&access(host, port, "pw", None), true, Some(&snap.probes), None)
                .await
                .unwrap();
            let l = lines(&log);
            assert_eq!(l, ["GET /api2/json/cluster/status", "GET /api2/json/cluster/resources"]);
            assert_eq!(warm.stats.requests, 2);

            // An hour on, the ticket is renewed with itself (no password, no code).
            age_tickets(host, TICKET_REUSE + Duration::from_secs(1));
            discover(&access(host, port, "pw", None), false, None, None)
                .await
                .unwrap();
            let posts: Vec<Req> = log
                .lock()
                .unwrap()
                .iter()
                .filter(|r| r.method == "POST")
                .cloned()
                .collect();
            assert_eq!(posts.len(), 1);
            assert!(posts[0].form("password").unwrap().starts_with("PVE:"));
            lines(&log);

            // Expired on the server during a refresh: signed in again once, and the GET repeated.
            sim.lock().unwrap().valid.clear();
            discover(&access(host, port, "pw", None), false, None, None)
                .await
                .unwrap();
            let l = lines(&log);
            assert_eq!(logins(&l), 1);
            assert_eq!(l.iter().filter(|x| x.ends_with("/cluster/status")).count(), 2, "{l:?}");

            // Expired before a power action: it is sent once, never again, and reported.
            sim.lock().unwrap().valid.clear();
            let err = power_action_and_wait(
                &access(host, port, "pw", None),
                ResourceKind::Qemu,
                "pve1",
                101,
                PowerAction::Start,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            assert!(matches!(&err, AccessError::List(ListError::Other(m)) if m.contains("nothing was changed")));
            let l = lines(&log);
            assert_eq!(l, ["POST /api2/json/nodes/pve1/qemu/101/status/start"]);
            // The next one signs in first, then sends it (once) and follows it.
            power_action_and_wait(
                &access(host, port, "pw", None),
                ResourceKind::Qemu,
                "pve1",
                101,
                PowerAction::Start,
                Duration::from_secs(5),
            )
            .await
            .unwrap();
            let l = lines(&log);
            assert_eq!(logins(&l), 1);
            assert_eq!(l.iter().filter(|x| x.ends_with("/status/start")).count(), 1);

            // Another password: the ticket of the old one is not used.
            sim.lock().unwrap().passwords.push("pw2".into());
            discover(&access(host, port, "pw2", None), false, None, None)
                .await
                .unwrap();
            assert_eq!(logins(&lines(&log)), 1);
            discover(&access(host, port, "pw2", None), false, None, None)
                .await
                .unwrap();
            assert_eq!(logins(&lines(&log)), 0);

            // Signing out forgets it; a wrong password is refused.
            let target = ProxmoxTarget {
                host: host.into(),
                port,
                auth: ProxmoxAuth::Password,
                user: "root".into(),
                ..Default::default()
            };
            sign_out(&target, None);
            discover(&access(host, port, "pw2", None), false, None, None)
                .await
                .unwrap();
            assert_eq!(logins(&lines(&log)), 1);
            sign_out(&target, None);
            let bad = discover(&access(host, port, "nope", None), false, None, None)
                .await
                .unwrap_err();
            assert!(matches!(bad, AccessError::List(ListError::Rejected(_))));
        });
    }

    /// A sign-in under way when the user signs out isn't kept, and one with
    /// another password leaves the ticket of the good one alone.
    #[test]
    fn signing_out_and_other_passwords_leave_the_right_ticket() {
        let host = "pve-signout.test";
        let (port, _sim, log) = fake_pve(host, Duration::from_millis(100), Sim::new(1, 1));
        let target = ProxmoxTarget {
            host: host.into(),
            port,
            auth: ProxmoxAuth::Password,
            user: "root".into(),
            ..Default::default()
        };
        runtime().block_on(async {
            let under_way = tokio::spawn(async move {
                discover(&access(host, port, "pw", None), false, None, None)
                    .await
                    .is_ok()
            });
            tokio::time::sleep(Duration::from_millis(50)).await;
            sign_out(&target, None);
            assert!(under_way.await.unwrap());
            assert!(!tickets().kept.keys().any(|k| k.host == host));

            lines(&log);
            discover(&access(host, port, "pw", None), false, None, None)
                .await
                .unwrap();
            let bad = discover(&access(host, port, "old", None), false, None, None).await;
            assert!(matches!(bad, Err(AccessError::List(ListError::Rejected(_)))));
            assert_eq!(logins(&lines(&log)), 2);
            discover(&access(host, port, "pw", None), false, None, None)
                .await
                .unwrap();
            assert_eq!(logins(&lines(&log)), 0);
        });
    }

    /// Once sent, an action never reads as failed because it takes long or
    /// because its task can't be followed.
    #[test]
    fn actions_already_sent_are_not_reported_as_failed() {
        let host = "pve-sent.test";
        let (port, sim, log) = fake_pve(host, Duration::ZERO, Sim::new(1, 1));
        sim.lock().unwrap().task = vec![("running", "")];
        let shutdown = || async move {
            power_action_and_wait(
                &access(host, port, "pw", None),
                ResourceKind::Qemu,
                "pve1",
                100,
                PowerAction::Shutdown,
                Duration::from_millis(500),
            )
            .await
        };
        runtime().block_on(async {
            shutdown().await.unwrap();
            sim.lock().unwrap().drop_tasks = true;
            let err = shutdown().await.unwrap_err();
            assert!(
                matches!(&err, AccessError::List(ListError::Other(m)) if m.contains("couldn't be checked")),
                "{err:?}"
            );
            let sent = lines(&log).iter().filter(|l| l.ends_with("/status/shutdown")).count();
            assert_eq!(sent, 2);
        });
    }

    #[test]
    fn guest_states_are_told_apart() {
        let state = |v: serde_json::Value| GuestState::current(&v);
        assert_eq!(state(serde_json::json!({ "status": "running" })), GuestState::Running);
        assert_eq!(
            state(serde_json::json!({ "status": "running", "qmpstatus": "running" })),
            GuestState::Running
        );
        for held in ["paused", "prelaunch", "suspended"] {
            assert_eq!(
                state(serde_json::json!({ "status": "running", "qmpstatus": held })),
                GuestState::Paused
            );
        }
        assert_eq!(
            state(serde_json::json!({ "status": "stopped", "qmpstatus": "stopped" })),
            GuestState::Stopped
        );
        assert_eq!(state(serde_json::json!({ "status": "unknown" })), GuestState::Unknown);
        assert_eq!(state(serde_json::json!({})), GuestState::Unknown);
    }

    #[test]
    fn a_finished_action_tells_the_state_it_left() {
        let host = "pve-state.test";
        let (port, sim, _log) = fake_pve(host, Duration::ZERO, Sim::new(1, 1));
        let run = |action| async move {
            power_action_and_wait(
                &access(host, port, "pw", None),
                ResourceKind::Qemu,
                "pve1",
                100,
                action,
                Duration::from_secs(5),
            )
            .await
        };
        runtime().block_on(async {
            assert_eq!(run(PowerAction::Shutdown).await.unwrap(), Some(GuestState::Stopped));
            // The inventory still has it running, as the real one does for a while.
            assert!(sim.lock().unwrap().guests.iter().all(|g| g.0 == "pve1"));
            assert_eq!(run(PowerAction::Start).await.unwrap(), Some(GuestState::Running));
            // Not followed to its end: nothing is known.
            sim.lock().unwrap().task = vec![("running", "")];
            let a = access(host, port, "pw", None);
            let slow = power_action_and_wait(
                &a,
                ResourceKind::Qemu,
                "pve1",
                100,
                PowerAction::Shutdown,
                Duration::from_millis(100),
            );
            assert_eq!(slow.await.unwrap(), None);
        });
    }

    /// What a console prints, its keys and its end.
    type Console = (
        flume::Receiver<Vec<u8>>,
        flume::Sender<Vec<u8>>,
        tokio::task::JoinHandle<Result<()>>,
    );

    /// A machine session against the fake, as the user asks for it.
    fn machine_session(target: ProxmoxTarget) -> Console {
        machine_attempt(target, Attempt::Asked)
    }

    /// One attempt of a machine session against the fake.
    fn machine_attempt(target: ProxmoxTarget, attempt: Attempt) -> Console {
        let (stx, srx) = flume::unbounded();
        let (ktx, krx) = flume::unbounded();
        let task = runtime().spawn(async move {
            let (ui_tx, _ui_rx) = flume::unbounded();
            let (remote, input) = Remote::new(ui_tx);
            let (_rtx, rrx) = flume::unbounded();
            let tty = Tty::new(stx.clone(), krx.clone());
            let mut size = GridSize { cols: 80, rows: 24 };
            run_machine(&target, attempt, &tty, &remote, &input, &stx, &krx, &rrx, &mut size).await
        });
        (srx, ktx, task)
    }

    fn machine(host: &str, port: u16, id: &str) -> ProxmoxTarget {
        ProxmoxTarget {
            mode: ProxmoxMode::Machine,
            host: host.into(),
            port,
            node: "pve1".into(),
            resource: ResourceKind::Qemu,
            vmid: Some(100),
            auth: ProxmoxAuth::Password,
            user: "root".into(),
            keychain_id: Some(id.into()),
            ..Default::default()
        }
    }

    /// Wait until the session has printed `text`.
    async fn printed(screen: &flume::Receiver<Vec<u8>>, text: &str) {
        let mut seen = String::new();
        while !seen.contains(text) {
            let more = tokio::time::timeout(Duration::from_secs(5), screen.recv_async())
                .await
                .unwrap_or_else(|_| panic!("no “{text}” in {seen:?}"))
                .unwrap_or_else(|_| panic!("ended without “{text}”: {seen:?}"));
            seen.push_str(&String::from_utf8_lossy(&more));
        }
    }

    #[test]
    fn a_machine_that_does_not_start_says_why() {
        let host = "pve-nostart.test";
        let id = crate::profiles::new_id("pve-nostart");
        crate::keychain::set(&id, "pw");
        let mut sim = Sim::new(1, 1);
        sim.current = serde_json::json!({ "status": "stopped" });
        sim.task = vec![
            ("running", ""),
            ("stopped", "volume 'local-lvm:vm-100-disk-0' does not exist"),
        ];
        let (port, _sim, log) = fake_pve(host, Duration::ZERO, sim);
        runtime().block_on(async {
            let target = ProxmoxTarget {
                auto_start: true,
                ..machine(host, port, &id)
            };
            let (_screen, _keys, task) = machine_session(target);
            let e = task.await.unwrap().unwrap_err();
            assert!(e.to_string().contains("vm-100-disk-0' does not exist"), "{e:#}");
            assert!(e.is::<Refused>(), "it is not started over and over by itself");
            let starts = lines(&log).iter().filter(|l| l.ends_with("/status/start")).count();
            assert_eq!(starts, 1);
        });
    }

    /// Proxmox says `running` of a paused VM.
    #[test]
    fn a_paused_machine_is_resumed() {
        let host = "pve-paused.test";
        let id = crate::profiles::new_id("pve-paused");
        crate::keychain::set(&id, "pw");
        let mut sim = Sim::new(1, 1);
        sim.current = serde_json::json!({ "status": "running", "qmpstatus": "paused" });
        let (port, _sim, log) = fake_pve(host, Duration::ZERO, sim);
        runtime().block_on(async {
            let (screen, keys, task) = machine_session(machine(host, port, &id));
            printed(&screen, "is paused").await;
            keys.send(b"y\r".to_vec()).unwrap();
            // The fake has no consoles: it gets as far as asking for one.
            let e = task.await.unwrap().unwrap_err();
            assert!(e.to_string().contains("not in the fake") && !e.is::<Refused>(), "{e:#}");
            let lines = lines(&log);
            assert_eq!(lines.iter().filter(|l| l.ends_with("/status/resume")).count(), 1);
            assert!(!lines.iter().any(|l| l.ends_with("/status/start")));
        });
    }

    /// "Start automatically" is for the attempts the user asks for: a console
    /// that reconnects by itself sends no power action.
    #[test]
    fn reconnecting_by_itself_never_starts_or_resumes_a_machine() {
        let host = "pve-retry.test";
        let id = crate::profiles::new_id("pve-retry");
        crate::keychain::set(&id, "pw");
        let mut sim = Sim::new(1, 1);
        sim.current = serde_json::json!({ "status": "stopped" });
        let (port, sim, log) = fake_pve(host, Duration::ZERO, sim);
        runtime().block_on(async {
            let target = ProxmoxTarget {
                auto_start: true,
                ..machine(host, port, &id)
            };
            // Power actions sent.
            let power = |lines: &[String]| {
                let action = |l: &&String| l.starts_with("POST") && l.contains("/status/");
                lines.iter().filter(action).count()
            };
            // Shut down from inside: the retry finds it stopped, says so and waits.
            let (_screen, _keys, task) = machine_attempt(target.clone(), Attempt::Alone);
            let e = task.await.unwrap().unwrap_err();
            assert!(e.is::<Refused>() && e.to_string().contains("is stopped"), "{e:#}");
            assert_eq!(power(&lines(&log)), 0);
            // Paused: left so, and its screen is asked for (the fake has none).
            sim.lock().unwrap().current = serde_json::json!({ "status": "running", "qmpstatus": "paused" });
            let (_screen, _keys, task) = machine_attempt(target.clone(), Attempt::Alone);
            let e = task.await.unwrap().unwrap_err();
            assert!(e.to_string().contains("not in the fake") && !e.is::<Refused>(), "{e:#}");
            assert_eq!(power(&lines(&log)), 0);
            // The user reconnects: started, once.
            sim.lock().unwrap().current = serde_json::json!({ "status": "stopped" });
            let (_screen, _keys, task) = machine_attempt(target, Attempt::Asked);
            let e = task.await.unwrap().unwrap_err();
            assert!(e.to_string().contains("not in the fake"), "{e:#}");
            let lines = lines(&log);
            assert_eq!(power(&lines), 1, "{lines:?}");
            assert!(lines.iter().any(|l| l.ends_with("/status/start")));
        });
    }

    #[test]
    fn a_refused_ticket_is_forgotten_but_not_the_one_that_replaced_it() {
        let slot = TicketSlot::new("root@pam", "pve-forget.test", DEFAULT_PORT, None);
        let ticket = |t: &str| Ticket {
            ticket: t.into(),
            csrf: String::new(),
            username: "root@pam".into(),
            issued: Instant::now(),
            secret: secret_digest("pw"),
        };
        let kept = || match cached_ticket(&slot, None) {
            Some(Cached::Fresh(t) | Cached::Renew(t)) => Some(t.ticket),
            None => None,
        };
        keep_ticket(&slot, ticket("old"));
        // Another request signs in again before this one hears that "old" is no good.
        keep_ticket(&slot, ticket("new"));
        forget_ticket(&slot, "old");
        assert_eq!(kept().as_deref(), Some("new"));
        forget_ticket(&slot, "new");
        assert_eq!(kept(), None);
        // The ticket a console or the dashboard signed in with.
        assert_eq!(ticket("new").creds().ticket(), Some("new"));
        assert_eq!(AuthCreds::ApiToken { header: "x".into() }.ticket(), None);
    }

    #[test]
    fn a_refused_saved_password_is_replaced_only_by_one_that_works() {
        let host = "pve-saved.test";
        let id = crate::profiles::new_id("pve-saved");
        crate::keychain::set(&id, "old");
        let mut sim = Sim::new(1, 1);
        sim.passwords = vec!["new".into()];
        sim.current = serde_json::json!({ "status": "stopped" });
        let (port, sim, _log) = fake_pve(host, Duration::ZERO, sim);
        runtime().block_on(async {
            for (typed, kept) in [("bad\r", "old"), ("new\r", "new")] {
                let (screen, keys, task) = machine_session(machine(host, port, &id));
                printed(&screen, "Password for root").await;
                keys.send(typed.into()).unwrap();
                if kept == "new" {
                    printed(&screen, "Start it now?").await;
                    keys.send(b"n\r".to_vec()).unwrap();
                }
                assert!(task.await.unwrap().unwrap_err().is::<Refused>());
                assert_eq!(crate::keychain::get(&id).as_deref(), Some(kept));
            }
            // An API token is only known to be good once it is used.
            sim.lock().unwrap().valid.clear();
            let token = ProxmoxTarget {
                auth: ProxmoxAuth::ApiToken,
                user: "root@pam!t".into(),
                ..machine(host, port, &id)
            };
            let (screen, keys, task) = machine_session(token);
            printed(&screen, "API token secret").await;
            keys.send(b"wrong\r".to_vec()).unwrap();
            assert!(task.await.unwrap().unwrap_err().is::<Refused>());
            assert_eq!(crate::keychain::get(&id).as_deref(), Some("new"));
        });
    }

    #[test]
    fn versions_that_answer_pings() {
        for (version, pings) in [
            ("5.4-15", false),
            ("6.1-3", false),
            ("6.2-4", true),
            ("8.2.4", true),
            ("", false),
        ] {
            assert_eq!(version_takes_pings(version), pings, "{version}");
        }
    }

    /// A connected `termproxy` console on localhost, its keepalive every 60 ms.
    async fn termproxy_console() -> (
        WsConn<tokio::net::TcpStream>,
        flume::Receiver<Vec<u8>>,
        flume::Sender<Vec<u8>>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let sock = tokio::net::TcpStream::connect(&addr).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let (ws, (_, _, mut server)) = tokio::join!(
            WsConn::connect(sock, "/ws", &addr, &[], Some("binary")),
            accept_ws(peer)
        );
        let mut ws = ws.unwrap();
        ws.silence.every = Duration::from_millis(60);
        let (screen_tx, screen_rx) = flume::bounded(32);
        let (keys_tx, keys_rx) = flume::unbounded();
        let client = tokio::spawn(async move {
            let (_rtx, resize_rx) = flume::unbounded();
            let pt = ProxyTicket {
                port: "5900".into(),
                ticket: "T".into(),
                password: None,
                user: "root@pam".into(),
            };
            let link = crate::session::Link::default();
            let mut size = GridSize { cols: 80, rows: 24 };
            run_termproxy_ws(ws, &pt, &screen_tx, &keys_rx, &resize_rx, &mut size, &link).await
        });
        let Some(WsMsg::Binary(_)) = server.read_msg().await.unwrap() else {
            panic!("expected the ticket");
        };
        server_send_ws_bin(&mut server.stream, b"OK").await;
        (server, screen_rx, keys_tx, client)
    }

    #[test]
    fn long_pastes_go_in_messages_pveproxy_takes() {
        runtime().block_on(async {
            let (mut server, _screen, keys, client) = termproxy_console().await;
            let paste: String = (0..40_000).map(|i| format!("{i:04} ñ\r")).collect();
            assert!(paste.len() > 256 * 1024);
            keys.send(paste.clone().into_bytes()).unwrap();
            let mut got = Vec::new();
            while got.len() < paste.len() {
                let msg = tokio::time::timeout(Duration::from_secs(5), server.read_msg()).await;
                let Some(WsMsg::Binary(b)) = msg.expect("the paste stopped").unwrap() else {
                    panic!("expected a message");
                };
                assert!(b.len() < 64 * 1024, "{} bytes in a message", b.len());
                let Some(rest) = b.strip_prefix(b"0:") else { continue };
                let colon = rest.iter().position(|c| *c == b':').unwrap();
                let len: usize = std::str::from_utf8(&rest[..colon]).unwrap().parse().unwrap();
                let data = &rest[colon + 1..];
                assert_eq!(data.len(), len);
                std::str::from_utf8(data).expect("whole characters");
                got.extend_from_slice(data);
            }
            assert!(got == paste.as_bytes());
            drop(keys);
            client.await.unwrap().unwrap();
        });
    }

    #[test]
    fn a_console_that_stops_answering_is_a_dropped_link() {
        runtime().block_on(async {
            let (mut server, _screen, _keys, client) = termproxy_console().await;
            // It answers for a while (reading does), then the network goes.
            let _ = tokio::time::timeout(Duration::from_millis(200), async {
                while server.read_msg().await.is_ok() {}
            })
            .await;
            assert!(!client.is_finished());
            let end = tokio::time::timeout(Duration::from_secs(5), client).await;
            let e = end.expect("still connected").unwrap().unwrap_err();
            assert!(e.to_string().contains("stopped answering"), "{e:#}");
        });
    }

    #[test]
    fn an_idle_console_whose_server_ignores_pings_stays() {
        runtime().block_on(async {
            let (mut server, screen, _keys, client) = termproxy_console().await;
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert!(!client.is_finished());
            server_send_ws_bin(&mut server.stream, b"still here").await;
            assert_eq!(screen.recv_async().await.unwrap(), b"still here");
            client.abort();
        });
    }

    /// The server closed the connection while the user was answering
    /// something: what changes things goes out on a new one.
    #[test]
    fn changes_never_go_out_on_an_idle_connection() {
        let host = "pve-idle.test";
        let (port, _sim, log) = fake_pve(host, Duration::ZERO, Sim::new(1, 1));
        runtime().block_on(async {
            let mut pve = Pve::open(&access(host, port, "pw", None)).await.unwrap();
            pve.get_json("/api2/json/cluster/status").await.unwrap();
            tokio::time::sleep(MAX_IDLE * 3).await;
            pve.change("POST", "/api2/json/nodes/pve1/qemu/100/status/start", "")
                .await
                .unwrap();
            let conns: Vec<usize> = log.lock().unwrap().iter().map(|r| r.conn).collect();
            assert_eq!(conns, [1, 1, 2]);
        });
    }

    #[test]
    fn two_factor_asks_for_the_code_once_and_again_when_refused() {
        let host = "pve-2fa.test";
        let mut sim = Sim::new(1, 1);
        sim.totp = Some("123456".into());
        sim.challenge = "PVE:!tfa!%7B%22totp%22%3Atrue%2C%22recovery%22%3A%22available%22%7D:65000000::sig".into();
        let (port, sim, log) = fake_pve(host, Duration::ZERO, sim);
        runtime().block_on(async {
            let a = |otp| access(host, port, "pw", otp);
            let e = discover(&a(None), false, None, None).await.unwrap_err();
            assert!(matches!(e, AccessError::NeedsCode { rejected: false }));
            let e = discover(&a(Some("000000")), false, None, None).await.unwrap_err();
            assert!(matches!(e, AccessError::NeedsCode { rejected: true }));
            discover(&a(Some("123 456")), false, None, None).await.unwrap();
            lines(&log);
            // Signed in: the next refreshes need no code.
            discover(&a(None), false, None, None).await.unwrap();
            assert_eq!(logins(&lines(&log)), 0);
            // Expired on the server: asks for the code, sends nothing else.
            sim.lock().unwrap().valid.clear();
            let e = discover(&a(None), false, None, None).await.unwrap_err();
            assert!(matches!(e, AccessError::NeedsCode { rejected: false }));
            // A security key only: said so, no code asked.
            sim.lock().unwrap().challenge = "PVE:!tfa!%7B%22webauthn%22%3A%7B%7D%7D:65000000::sig".into();
            let e = discover(&a(None), false, None, None).await.unwrap_err();
            assert!(matches!(e, AccessError::List(ListError::Other(m)) if m.contains("WebAuthn")));
        });
        // The editor's wrapper turns a code into a message.
        assert_eq!(tfa_response("123 456"), "totp:123456");
        assert_eq!(tfa_response("ab12-cd34-ef56-0789"), "recovery:ab12-cd34-ef56-0789");
        assert_eq!(tfa_response("recovery:xyz"), "recovery:xyz");
        assert_eq!(tfa_response(&"c".repeat(44)), format!("yubico:{}", "c".repeat(44)));
        assert_eq!(tfa_takes_code("PVE:root@pam:65000000::sig"), None);
        assert_eq!(
            tfa_takes_code("PVE:!tfa!%7B%22recovery%22%3A%22available%22%7D:1::s"),
            Some(true)
        );
        // Proxmox 8+ sends recovery indices as a JSON array alongside WebAuthn.
        assert_eq!(
            tfa_takes_code("PVE:!tfa!%7B%22webauthn%22%3A%7B%7D%2C%22recovery%22%3A%5B0%2C1%2C2%5D%7D:1::s"),
            Some(true)
        );
        assert_eq!(
            tfa_takes_code("PVE:!tfa!%7B%22webauthn%22%3A%7B%7D%2C%22recovery%22%3A%5B%5D%7D:1::s"),
            Some(false)
        );
    }

    #[test]
    fn post_change_session_expiry_does_not_return_needs_code() {
        let host = "pve-post-change-2fa.test";
        let mut sim = Sim::new(1, 1);
        sim.totp = Some("123456".into());
        sim.challenge = "PVE:!tfa!%7B%22totp%22%3Atrue%7D:65000000::sig".into();
        let (port, sim, log) = fake_pve(host, Duration::ZERO, sim);
        runtime().block_on(async {
            let a = |otp| access(host, port, "pw", otp);
            // Sign in once with 2FA so the ticket is cached.
            discover(&a(Some("123456")), false, None, None).await.unwrap();
            lines(&log);

            // Ticket expires right after POST /snapshot succeeds, before wait_task polls.
            sim.lock().unwrap().expire_after_change = true;
            let op = GuestOp::CreateSnapshot {
                name: "snap1".into(),
                description: String::new(),
                vmstate: false,
            };
            let err = guest_operation(
                &a(None),
                ResourceKind::Qemu,
                "pve1",
                100,
                &op,
                None,
                Duration::from_secs(5),
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, AccessError::List(ListError::Other(m)) if m.contains("sent to Proxmox")),
                "expected post-change expiry error, got {err:?}"
            );
            sim.lock().unwrap().expire_after_change = false;

            // Re-sign in, then expire after wait_task completes before status/current polling.
            discover(&a(Some("123456")), false, None, None).await.unwrap();
            {
                let mut s = sim.lock().unwrap();
                s.task = vec![("stopped", "OK")];
                s.task_polls = 0;
                s.expire_after_task = true;
            }
            let err = power_action_and_wait(
                &a(None),
                ResourceKind::Qemu,
                "pve1",
                100,
                PowerAction::Start,
                Duration::from_secs(5),
            )
            .await
            .unwrap_err();
            assert!(
                matches!(&err, AccessError::List(ListError::Other(m)) if m.contains("sent to Proxmox")),
                "expected post-change status polling error, got {err:?}"
            );
        });
    }

    #[test]
    fn large_inventories_show_first_and_probe_in_parallel() {
        let host = "pve-large.test";
        let (port, sim, log) = fake_pve(host, Duration::from_millis(2), Sim::new(3, 60));
        runtime().block_on(async {
            let (tx, rx) = flume::unbounded();
            let snap = discover(&access(host, port, "pw", None), true, None, Some(tx))
                .await
                .unwrap();
            let events: Vec<DiscoverEvent> = rx.drain().collect();
            let DiscoverEvent::Inventory(first) = &events[0] else {
                panic!("the inventory comes first");
            };
            assert_eq!(first.resources.len(), 63);
            assert_eq!(first.pending_probes.len(), 60);
            // Running guests are detected first.
            assert!(first.pending_probes[..40].iter().all(|p| (p.vmid - 100) % 3 != 0));
            assert_eq!(events.len(), 61);
            assert!(snap.pending_probes.is_empty());
            let reqs: Vec<Req> = std::mem::take(&mut *log.lock().unwrap());
            assert_eq!(reqs.len(), 1 + 2 + 60);
            assert_eq!(snap.stats.requests, reqs.len());
            assert_eq!(snap.stats.probes, 60);
            // Several connections read the configurations.
            let conns: HashSet<usize> = reqs
                .iter()
                .filter(|r| r.path.ends_with("/config"))
                .map(|r| r.conn)
                .collect();
            assert_eq!(conns.len(), 4);

            // Refused configurations stop the detections.
            sim.lock().unwrap().config_status = 403;
            let denied = discover(&access(host, port, "pw", None), true, None, None)
                .await
                .unwrap();
            let l = lines(&log);
            assert!(l.iter().filter(|x| x.ends_with("/config")).count() <= 4, "{l:?}");
            assert_eq!(denied.resources.len(), 63);

            // Dropping the progress receiver stops probing early.
            sim.lock().unwrap().config_status = 200;
            let (tx, rx) = flume::unbounded();
            let a = access(host, port, "pw", None);
            let (res, ()) = tokio::join!(discover(&a, true, None, Some(tx)), async move {
                assert!(matches!(rx.recv_async().await, Ok(DiscoverEvent::Inventory(_))));
                drop(rx);
            });
            res.unwrap();
            let config_reqs = lines(&log).iter().filter(|x| x.ends_with("/config")).count();
            assert!(
                config_reqs < 60,
                "expected early cancellation, got {config_reqs} /config requests"
            );
        });
    }

    #[test]
    fn vv_file_replaces_proxy_variants_and_skips_empty_keys() {
        let entries = vec![
            ("host".into(), "pve1".into()),
            ("Proxy".into(), "http://old1:3128".into()),
            ("proxy\r".into(), "http://old2:3128".into()),
            ("proxy=".into(), "http://old3:3128".into()),
            ("".into(), "ignored".into()),
            ("\r\n=\t ".into(), "ignored".into()),
        ];
        let vv = vv_file(&entries, Some("http://127.0.0.1:4242"));
        assert_eq!(vv, "[virt-viewer]\nhost=pve1\nproxy=http://127.0.0.1:4242\n");
        // When no proxy entry exists, it is appended once.
        let no_proxy = vec![("host".into(), "pve1".into())];
        assert_eq!(
            vv_file(&no_proxy, Some("http://127.0.0.1:4242")),
            "[virt-viewer]\nhost=pve1\nproxy=http://127.0.0.1:4242\n"
        );
    }

    #[test]
    fn snapshots_and_media_follow_their_task() {
        let host = "pve-guest.test";
        let (port, sim, log) = fake_pve(host, Duration::ZERO, Sim::new(1, 2));
        runtime().block_on(async {
            let a = access(host, port, "pw", None);
            let d = guest_details(&a, ResourceKind::Qemu, "pve1", 101).await.unwrap();
            assert!(d.perms.known && d.perms.snapshot() && d.perms.cdrom() && d.perms.rollback());
            assert!(!d.perms.has("VM.PowerMgmt"));
            assert_eq!(d.snapshots.len(), 1);
            assert_eq!(d.snapshots[0].name, "before-upgrade");
            assert!(d.snapshots[0].vmstate);
            assert_eq!(d.current.as_deref(), Some("before-upgrade"));
            assert_eq!(
                d.drives,
                vec![CdDrive {
                    slot: "ide2".into(),
                    media: Some("local:iso/debian.iso".into()),
                    physical: false
                }]
            );
            // The storage this account can't read is left out.
            let names: Vec<&str> = d.isos.iter().map(|i| i.name.as_str()).collect();
            assert_eq!(names, ["alpine.iso", "debian.iso"]);
            assert_eq!(d.config_digest.as_deref(), Some("d1"));
            lines(&log);

            let (ptx, prx) = flume::unbounded();
            let op = GuestOp::CreateSnapshot {
                name: "pre-test".into(),
                description: "before the test".into(),
                vmstate: true,
            };
            let out = guest_operation(
                &a,
                ResourceKind::Qemu,
                "pve1",
                101,
                &op,
                None,
                Duration::from_secs(10),
                Some(ptx),
            )
            .await
            .unwrap();
            assert_eq!(out, TaskOutcome::Done { warnings: None });
            assert_eq!(prx.drain().count(), 1);
            let reqs: Vec<Req> = std::mem::take(&mut *log.lock().unwrap());
            let sent: Vec<&Req> = reqs.iter().filter(|r| r.method != "GET").collect();
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].path, "/api2/json/nodes/pve1/qemu/101/snapshot");
            assert_eq!(sent[0].form("snapname").as_deref(), Some("pre-test"));
            assert_eq!(sent[0].form("vmstate").as_deref(), Some("1"));
            // The task is read on the node its UPID names.
            assert!(
                reqs.iter()
                    .any(|r| r.path.starts_with("/api2/json/nodes/pve1/tasks/UPID%3Apve1%3A"))
            );

            // A failed task is an error with Proxmox's reason.
            {
                let mut s = sim.lock().unwrap();
                s.task = vec![("stopped", "snapshot 'pre-test' does not exist")];
                s.task_polls = 0;
            }
            let op = GuestOp::Rollback {
                name: "pre-test".into(),
            };
            let e = guest_operation(
                &a,
                ResourceKind::Qemu,
                "pve1",
                101,
                &op,
                None,
                Duration::from_secs(10),
                None,
            )
            .await
            .unwrap_err();
            assert!(matches!(e, AccessError::List(ListError::Other(m)) if m.contains("does not exist")));
            assert_eq!(
                lines(&log)[0],
                "POST /api2/json/nodes/pve1/qemu/101/snapshot/pre-test/rollback"
            );

            // Media: the drive's new contents and the digest read.
            {
                let mut s = sim.lock().unwrap();
                s.task = vec![("stopped", "WARNINGS: 1")];
                s.task_polls = 0;
            }
            let op = GuestOp::Insert {
                slot: "ide2".into(),
                volid: "local:iso/alpine.iso".into(),
            };
            let out = guest_operation(
                &a,
                ResourceKind::Qemu,
                "pve1",
                101,
                &op,
                Some("d1"),
                Duration::from_secs(10),
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                out,
                TaskOutcome::Done {
                    warnings: Some("WARNINGS: 1".into())
                }
            );
            let reqs: Vec<Req> = std::mem::take(&mut *log.lock().unwrap());
            assert_eq!(
                reqs[0].form("ide2").as_deref(),
                Some("local:iso/alpine.iso,media=cdrom")
            );
            assert_eq!(reqs[0].form("digest").as_deref(), Some("d1"));
            let op = GuestOp::Eject { slot: "ide2".into() };
            guest_operation(
                &a,
                ResourceKind::Qemu,
                "pve1",
                101,
                &op,
                None,
                Duration::from_secs(10),
                None,
            )
            .await
            .unwrap();
            assert_eq!(
                std::mem::take(&mut *log.lock().unwrap())[0].form("ide2").as_deref(),
                Some("none,media=cdrom")
            );

            // Checked before anything is sent.
            let bad = GuestOp::CreateSnapshot {
                name: "1bad name".into(),
                description: String::new(),
                vmstate: false,
            };
            assert!(
                guest_operation(
                    &a,
                    ResourceKind::Qemu,
                    "pve1",
                    101,
                    &bad,
                    None,
                    Duration::from_secs(1),
                    None
                )
                .await
                .is_err()
            );
            let ct = GuestOp::Eject { slot: "ide2".into() };
            assert!(
                guest_operation(
                    &a,
                    ResourceKind::Lxc,
                    "pve1",
                    101,
                    &ct,
                    None,
                    Duration::from_secs(1),
                    None
                )
                .await
                .is_err()
            );
            assert!(log.lock().unwrap().is_empty());

            // SPICE: Proxmox's file, its proxy through a local tunnel.
            let (entries, answered) = spice_file(&a, "pve1", 101).await.unwrap();
            assert_eq!(answered, host);
            assert_eq!(
                std::mem::take(&mut *log.lock().unwrap())[0].form("proxy").as_deref(),
                Some(host)
            );
            let vv = vv_file(&entries, Some("http://127.0.0.1:4242"));
            assert!(vv.starts_with("[virt-viewer]\n"));
            assert!(vv.contains("proxy=http://127.0.0.1:4242\n"));
            assert!(vv.contains("ca=-----BEGIN CERTIFICATE-----\\nabc\\n-----END CERTIFICATE-----\n"));
            assert!(vv_file(&entries, None).contains("proxy=http://pve1.lan:3128\n"));
        });
        assert!(valid_snapshot_name("pre-upgrade_2") && !valid_snapshot_name("current"));
        assert!(!valid_snapshot_name("a") && !valid_snapshot_name("9lives") && !valid_snapshot_name("has space"));
    }

    /// Backlog E21: requests and times of the dashboard with large
    /// inventories (`docs/reviews/backlog/E21.md`).
    #[test]
    #[ignore = "a measurement: cargo test --release dashboard_timings -- --ignored --nocapture"]
    fn proxmox_dashboard_timings() {
        for (guests, delay, reps) in crate::web::fake::cases(&[(50, 5, 5), (200, 5, 5), (1000, 5, 5), (200, 40, 5)]) {
            let (mut cold, mut warm, mut later) = (Vec::new(), Vec::new(), Vec::new());
            for rep in 0..reps {
                let host = format!("pve-{guests}-{delay}-{rep}.test");
                let (port, _, log) = fake_pve(&host, Duration::from_millis(delay), Sim::new(3, guests));
                runtime().block_on(async {
                    let mut snap = None;
                    for (n, scenario) in [&mut cold, &mut warm, &mut later].into_iter().enumerate() {
                        let mut probes = snap.take().map(|s: ClusterSnapshot| s.probes);
                        if n == 2
                            && let Some(p) = &mut probes
                        {
                            // The same refresh two minutes on.
                            for (when, _) in p.entries.values_mut() {
                                *when -= Duration::from_secs(120);
                            }
                        }
                        let (first, all, read) = timed_reading(&host, port, probes.as_ref()).await;
                        let reqs = std::mem::take(&mut *log.lock().unwrap());
                        let conns: HashSet<usize> = reqs.iter().map(|r| r.conn).collect();
                        assert_eq!(read.resources.len(), guests + 3);
                        scenario.push((reqs.len(), conns.len(), first, all));
                        snap = Some(read);
                    }
                });
            }
            for (name, rows) in [("cold", &cold), ("refresh", &warm), ("refresh 2 min later", &later)] {
                crate::web::fake::report("proxmox", guests, delay, name, rows);
            }
        }
    }

    /// One reading as the dashboard makes it: how long until it shows the
    /// inventory, and until every console is detected.
    async fn timed_reading(
        host: &str,
        port: u16,
        previous: Option<&ProbeCache>,
    ) -> (Duration, Duration, ClusterSnapshot) {
        let started = Instant::now();
        let (tx, rx) = flume::unbounded();
        let a = access(host, port, "pw", None);
        let (snap, first) = tokio::join!(discover(&a, true, previous, Some(tx)), async {
            assert!(matches!(rx.recv_async().await, Ok(DiscoverEvent::Inventory(_))));
            started.elapsed()
        });
        (first, started.elapsed(), snap.unwrap())
    }
}
