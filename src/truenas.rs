//! TrueNAS integration: a live dashboard of a TrueNAS server and direct
//! console sessions to what it runs — the serial console or VNC display of
//! its VMs, a shell in its containers (Incus in 25.04/25.10, LXC from 27) and
//! app containers (Docker), and the system shell of the host itself.
//!
//! Talks to the TrueNAS middleware over a WebSocket: JSON-RPC 2.0 at
//! `/api/current` (25.04 and later) or the older `/websocket` protocol
//! (24.10 and CORE). Text consoles go through the web shell at
//! `/websocket/shell` with a single-use token, resized through the API; VNC
//! displays (25.10 and later) are reached directly on the address and port
//! TrueNAS opens for them, and SPICE displays only through TrueNAS's web
//! client, in the browser. Signs in
//! with an API key or a user and password (with a one-time code when 2FA is
//! on), goes through Cefiro Terminal gateways (VPN, SSH jump, proxy), and pins
//! self-signed certificates Trust-On-First-Use per gateway in
//! `~/.config/cefiro-terminal/truenas_known_hosts`.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::profiles::Launch;
use crate::remote::{Input, Remote};
use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter, Tty, runtime};
pub use crate::web::ListError;
use crate::web::{
    Service, TlsStream, UpgradeRefused, WsConn, WsMsg, connect_tls, host_header, verify_tofu_interactive,
    verify_tofu_non_interactive,
};

/// Certificates of TrueNAS servers are pinned in `~/.config/cefiro-terminal/truenas_known_hosts`.
pub const SERVICE: Service = Service {
    name: "TrueNAS",
    known_hosts: "truenas_known_hosts",
    fallback_sni: "truenas.local",
};

/// Default TrueNAS web/API port (HTTPS).
pub const DEFAULT_PORT: u16 = 443;

pub fn default_port() -> u16 {
    DEFAULT_PORT
}

/// How long one API call may take before giving up.
const CALL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long to wait for a started machine to run.
const START_TIMEOUT: Duration = Duration::from_secs(90);
/// Command of a shell opened in a container.
const CONTAINER_SHELL: &str = "/bin/sh";

// ---- Profile model ------------------------------------------------------------

/// Whether a TrueNAS profile opens the server dashboard or connects directly
/// to one VM, container, app or the system shell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrueNasMode {
    /// Opens the dashboard of the server.
    Server,
    /// Connects directly to one VM, container, app or the system shell.
    #[default]
    Machine,
}

impl TrueNasMode {
    pub const ALL: [TrueNasMode; 2] = [TrueNasMode::Server, TrueNasMode::Machine];

    pub fn label(self) -> &'static str {
        match self {
            TrueNasMode::Server => tr!("Server"),
            TrueNasMode::Machine => tr!("Machine"),
        }
    }
}

/// What a TrueNAS machine profile connects to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResourceKind {
    /// A virtual machine (`vm.*`, or an Incus VM in 25.04).
    #[default]
    Vm,
    /// An Incus / LXC container.
    Container,
    /// An app (Docker Compose project): a shell in one of its containers.
    App,
    /// The system shell of TrueNAS itself.
    Host,
}

impl ResourceKind {
    pub const ALL: [ResourceKind; 4] = [
        ResourceKind::Vm,
        ResourceKind::Container,
        ResourceKind::App,
        ResourceKind::Host,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ResourceKind::Vm => "VM",
            ResourceKind::Container => tr!("Container"),
            ResourceKind::App => "App",
            ResourceKind::Host => tr!("System shell"),
        }
    }

    /// First segment of the machine's path (`vm/web`, `ct/db`, `app/plex`).
    fn segment(self) -> &'static str {
        match self {
            ResourceKind::Vm => "vm",
            ResourceKind::Container => "ct",
            ResourceKind::App => "app",
            ResourceKind::Host => "",
        }
    }
}

/// Console of a VM (containers, apps and the host always open a shell).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsoleKind {
    /// VNC when the VM has a VNC display, else its serial console.
    #[default]
    Auto,
    /// The VNC display.
    Vnc,
    /// The serial console (text).
    Serial,
}

impl ConsoleKind {
    pub const ALL: [ConsoleKind; 3] = [ConsoleKind::Auto, ConsoleKind::Vnc, ConsoleKind::Serial];

    pub fn label(self) -> &'static str {
        match self {
            ConsoleKind::Auto => tr!("Auto (adaptive)"),
            ConsoleKind::Vnc => "VNC",
            ConsoleKind::Serial => tr!("Serial console"),
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            ConsoleKind::Auto => "auto",
            ConsoleKind::Vnc => "vnc",
            ConsoleKind::Serial => "serial",
        }
    }
}

/// How to sign in to the TrueNAS API.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrueNasAuth {
    /// API key (`auth.login_ex` `API_KEY_PLAIN`, or `auth.login_with_api_key`).
    #[default]
    ApiKey,
    /// User and password, with a one-time code when the account has 2FA.
    Password,
}

impl TrueNasAuth {
    pub const ALL: [TrueNasAuth; 2] = [TrueNasAuth::ApiKey, TrueNasAuth::Password];

    pub fn label(self) -> &'static str {
        match self {
            TrueNasAuth::ApiKey => tr!("API key"),
            TrueNasAuth::Password => tr!("Password"),
        }
    }
}

/// `vm/name`, `ct/name`, `app/name[/service]`; `None` for the system shell
/// (or a machine without a name).
pub fn machine_path(resource: ResourceKind, machine: &str, service: &str) -> Option<String> {
    let m = machine.trim();
    let s = service.trim();
    match resource {
        ResourceKind::Host => None,
        _ if m.is_empty() => None,
        ResourceKind::App if !s.is_empty() => Some(format!("app/{m}/{s}")),
        r => Some(format!("{}/{m}", r.segment())),
    }
}

/// Where and how a TrueNAS session connects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TrueNasTarget {
    pub mode: TrueNasMode,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// Saved TrueNAS Server profile id this target belongs to (or represents).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub server_id: Option<String>,
    pub resource: ResourceKind,
    /// Name of the VM, container or app.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub machine: String,
    /// App container (Compose service); empty = the app's first one.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub service: String,
    pub console: ConsoleKind,
    /// Start a stopped machine without asking.
    pub auto_start: bool,
    pub auth: TrueNasAuth,
    /// TrueNAS user (also the owner of an API key).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub user: String,
    /// Profile id whose password or API key is stored in the Keychain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub keychain_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Display & input options for VNC sessions.
    pub vnc_options: crate::vnc_client::VncOptions,
    /// API family (`vm`, `virt`, `container`, `app`) disambiguating resources with the same name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api: Option<Api>,
    /// Where the connection leaves from (see `gateway.rs`); `None` = from the Mac.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<crate::gateway::Gateway>,
}

impl Default for TrueNasTarget {
    fn default() -> Self {
        Self {
            mode: TrueNasMode::Machine,
            host: String::new(),
            port: DEFAULT_PORT,
            server_id: None,
            resource: ResourceKind::Vm,
            machine: String::new(),
            service: String::new(),
            console: ConsoleKind::Auto,
            auto_start: false,
            auth: TrueNasAuth::ApiKey,
            user: String::new(),
            keychain_id: None,
            name: None,
            vnc_options: crate::vnc_client::VncOptions::default(),
            api: None,
            gateway: None,
        }
    }
}

impl TrueNasTarget {
    pub fn label(&self) -> String {
        if let Some(n) = &self.name
            && !n.trim().is_empty()
        {
            return n.clone();
        }
        match (self.mode, self.machine_path()) {
            (TrueNasMode::Machine, Some(path)) => format!("truenas {path}"),
            _ => format!("truenas {}", self.host),
        }
    }

    /// See [`machine_path`].
    pub fn machine_path(&self) -> Option<String> {
        if self.mode == TrueNasMode::Server {
            return None;
        }
        machine_path(self.resource, &self.machine, &self.service)
    }

    /// A console target for `res` (an app's `service`, or its first
    /// container) on this server.
    pub fn machine_target(&self, res: &TrueNasResource, console: ConsoleKind, service: Option<&str>) -> TrueNasTarget {
        let short_service = service
            .filter(|s| !s.is_empty() && res.containers.len() > 1)
            .map(|s| {
                res.containers
                    .iter()
                    .find(|c| c.id == s && !c.service.is_empty())
                    .map(|c| c.service.as_str())
                    .unwrap_or(s)
            })
            .map(|s| {
                if s.len() > 20 && s.chars().all(|ch| ch.is_ascii_hexdigit()) {
                    &s[..12]
                } else {
                    s
                }
            });
        TrueNasTarget {
            mode: TrueNasMode::Machine,
            resource: res.kind,
            machine: if res.kind == ResourceKind::Host {
                String::new()
            } else {
                res.name.clone()
            },
            service: service.unwrap_or_default().to_string(),
            console,
            auto_start: false,
            name: Some(match short_service {
                Some(s) => format!("{} · {s}", res.name),
                None => res.name.clone(),
            }),
            api: Some(res.api),
            ..self.clone()
        }
    }

    /// The system shell of this server.
    pub fn host_shell_target(&self, hostname: &str) -> TrueNasTarget {
        TrueNasTarget {
            mode: TrueNasMode::Machine,
            resource: ResourceKind::Host,
            machine: String::new(),
            service: String::new(),
            console: ConsoleKind::Auto,
            auto_start: false,
            name: Some(if hostname.is_empty() {
                format!("truenas {}", self.host)
            } else {
                hostname.to_string()
            }),
            api: None,
            ..self.clone()
        }
    }
}

// ---- What the server runs -------------------------------------------------------

/// The screen of a VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Display {
    /// VNC on `port` of the server, or of `bind` when it listens on one address.
    Vnc {
        port: u16,
        /// Address it listens on; `None` = all of them.
        bind: Option<String>,
        /// Known only to admins (others get it masked).
        password: Option<String>,
        /// It has a password (perhaps masked).
        password_set: bool,
    },
    /// SPICE: only TrueNAS's web client (in a browser) shows it.
    Spice,
}

/// One container of an app.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppContainer {
    /// Docker container id.
    pub id: String,
    /// Compose service name.
    pub service: String,
    pub image: String,
    /// Lower-case: running, exited, starting…
    pub state: String,
}

/// A console Cefiro Terminal opens itself.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResolvedConsole {
    /// The VNC display.
    Vnc,
    /// A text console: a VM's serial console, or a shell.
    Text,
}

impl ResolvedConsole {
    pub fn as_kind(self) -> ConsoleKind {
        match self {
            ResolvedConsole::Vnc => ConsoleKind::Vnc,
            ResolvedConsole::Text => ConsoleKind::Serial,
        }
    }
}

/// What can be opened on a VM, container, app or the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleProbe {
    pub compatible: bool,
    pub primary: Option<ResolvedConsole>,
    pub secondary: Option<ResolvedConsole>,
    /// A SPICE display: TrueNAS's web client can show it in a browser.
    pub browser_display: bool,
    /// Short badge (`VNC · Serial`, `Shell`…).
    pub badge: &'static str,
    /// Why it can't be opened, or what was found.
    pub detail: String,
}

/// Which API lists and runs a VM, container or app.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Api {
    /// `vm.*`: libvirt VMs (all versions but 25.04.0 and 25.04.1).
    Vm,
    /// `virt.instance.*`: Incus containers and VMs (25.04 and 25.10).
    Virt,
    /// `container.*`: LXC containers (27 and later).
    Container,
    /// `app.*`: Docker apps.
    App,
}

/// A VM, container or app on the server.
#[derive(Debug, Clone, PartialEq)]
pub struct TrueNasResource {
    pub kind: ResourceKind,
    /// What the API calls it by: the VM's number, the container's or app's name.
    pub id: String,
    pub name: String,
    /// Lower-case state: running, stopped, suspended, deploying, crashed…
    pub status: String,
    /// vCPUs (VMs and containers).
    pub cpus: Option<u32>,
    /// Memory in bytes.
    pub memory: Option<u64>,
    /// OS image (containers), app version, VM description.
    pub detail: String,
    pub display: Option<Display>,
    /// App containers (Compose services) while the app runs.
    pub containers: Vec<AppContainer>,
    pub api: Api,
}

impl TrueNasResource {
    pub fn running(&self) -> bool {
        self.status == "running"
    }

    /// A suspended VM: resumed rather than started.
    pub fn paused(&self) -> bool {
        self.api == Api::Vm && self.status == "suspended"
    }

    /// Busy with a change of state the server is making on its own
    /// (deploying an app, stopping…): no power action meanwhile.
    pub fn transitioning(&self) -> bool {
        self.starting() || self.stopping()
    }

    /// On its way up.
    pub fn starting(&self) -> bool {
        matches!(self.status.as_str(), "deploying" | "starting")
    }

    /// On its way down (or to a pause).
    pub fn stopping(&self) -> bool {
        matches!(self.status.as_str(), "stopping" | "freezing" | "aborting")
    }

    /// What it is doing while it changes state, in the interface language.
    pub fn transition_label(&self) -> Option<&'static str> {
        Some(match self.status.as_str() {
            "starting" => tr!("Starting…"),
            "deploying" => tr!("Deploying…"),
            "stopping" | "aborting" => tr!("Stopping…"),
            "freezing" => tr!("Pausing…"),
            _ => return None,
        })
    }

    /// The container a shell in this app opens in: matching `id` first,
    /// then `service` (preferring running ones), else the first running one.
    pub fn app_container(&self, service: &str) -> Option<&AppContainer> {
        let s = service.trim();
        if !s.is_empty() {
            return self
                .containers
                .iter()
                .find(|c| c.id == s)
                .or_else(|| self.containers.iter().find(|c| c.service == s && c.state == "running"))
                .or_else(|| self.containers.iter().find(|c| c.service == s));
        }
        self.containers
            .iter()
            .find(|c| c.state == "running")
            .or_else(|| self.containers.first())
    }

    /// What Cefiro Terminal can open on it.
    pub fn probe(&self) -> ConsoleProbe {
        let text = |badge: &'static str, detail: String| ConsoleProbe {
            compatible: true,
            primary: Some(ResolvedConsole::Text),
            secondary: None,
            browser_display: false,
            badge,
            detail,
        };
        match self.kind {
            ResourceKind::Host => text("Shell", tr!("TrueNAS system shell").into()),
            ResourceKind::Container => text("Shell", self.detail.clone()),
            ResourceKind::App => {
                if self.running() && self.containers.is_empty() {
                    ConsoleProbe {
                        compatible: false,
                        primary: None,
                        secondary: None,
                        browser_display: false,
                        badge: tr!("No containers"),
                        detail: tr!("The app has no running containers.").into(),
                    }
                } else {
                    let n = self.containers.len();
                    let detail = if n > 1 {
                        tr!("{n} containers", n = n)
                    } else {
                        self.detail.clone()
                    };
                    text("Shell", detail)
                }
            }
            ResourceKind::Vm => match &self.display {
                // TrueNAS's default: reachable only from the server itself.
                Some(Display::Vnc { bind: Some(b), .. }) if is_loopback(b) => {
                    text("Serial", tr!("VNC only on {bind}", bind = b))
                }
                Some(Display::Vnc { port, .. }) => ConsoleProbe {
                    compatible: true,
                    primary: Some(ResolvedConsole::Vnc),
                    secondary: Some(ResolvedConsole::Text),
                    browser_display: false,
                    badge: "VNC · Serial",
                    detail: format!("VNC :{port}"),
                },
                Some(Display::Spice) => ConsoleProbe {
                    compatible: true,
                    primary: Some(ResolvedConsole::Text),
                    secondary: None,
                    browser_display: true,
                    badge: "Serial · SPICE",
                    detail: tr!("SPICE display (in the browser)").into(),
                },
                None => text("Serial", tr!("No display").into()),
            },
        }
    }
}

/// The server itself.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SystemInfo {
    pub hostname: String,
    pub version: String,
    pub uptime_secs: Option<u64>,
    pub cores: Option<u32>,
    pub physmem: Option<u64>,
    /// Spoke the older `/websocket` protocol (SCALE before 25.04, CORE).
    pub legacy_api: bool,
}

/// What [`discover`] found.
#[derive(Debug, Clone)]
pub struct ServerSnapshot {
    pub info: SystemInfo,
    pub resources: Vec<TrueNasResource>,
    pub unavailable: Vec<String>,
}

/// Power operation on a VM, container or app.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    Start,
    Resume,
    Stop,
    Restart,
}

// ---- Session entry points ---------------------------------------------------------

struct TermResizer(flume::Sender<GridSize>);
impl Resizer for TermResizer {
    fn resize(&self, size: GridSize, _: u16, _: u16) {
        let _ = self.0.send(size);
    }
}

/// Open a TrueNAS session: the dashboard of a server (drawn by
/// `truenas_view.rs`), or the console of one machine, optionally restoring
/// a saved terminal snapshot first.
///
/// A machine session carries both a terminal resizer and an inactive
/// `Remote`, so `ConsoleKind::Auto` can look at the VM after signing in and
/// enter either its VNC display or a text console.
pub fn connect_session_with_snapshot(target: TrueNasTarget, snapshot: Option<&[u8]>) -> Session {
    if target.mode == TrueNasMode::Server {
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
        session.launch = Some(Launch::TrueNas(target));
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
    let snap = (target.console != ConsoleKind::Vnc).then_some(snapshot).flatten();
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
    session.launch = Some(Launch::TrueNas(target.clone()));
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
                Err(e) => Err(anyhow!("{}", tr!("internal TrueNAS connection error: {e}", e = e))),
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

// ---- Middleware API client ------------------------------------------------------------

/// Which middleware protocol the server speaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Flavor {
    /// JSON-RPC 2.0 at `/api/current` (25.04 and later).
    JsonRpc,
    /// The older protocol at `/websocket` (24.10 and CORE).
    Legacy,
}

/// An error the middleware answered a call with.
#[derive(Debug, Clone)]
struct RpcError {
    code: Option<i64>,
    errname: Option<String>,
    reason: String,
}

impl std::fmt::Display for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.reason)
    }
}

impl std::error::Error for RpcError {}

impl RpcError {
    /// The method does not exist on this version.
    fn no_such_method(&self) -> bool {
        self.code == Some(-32601)
            || self.errname.as_deref() == Some("ENOMETHOD")
            || (self.reason.contains("Method")
                && (self.reason.contains("not found") || self.reason.contains("not exist")))
    }

    fn not_authenticated(&self) -> bool {
        self.errname.as_deref() == Some("ENOTAUTHENTICATED") || self.reason.contains("Not authenticated")
    }
}

fn rpc_error(v: &Value) -> RpcError {
    // JSON-RPC: {code, message, data: {error, errname, reason, …}};
    // older protocol and the web shell: {error, errname, reason, …}.
    let data = v.get("data").filter(|d| d.is_object()).unwrap_or(v);
    let reason = data
        .get("reason")
        .and_then(Value::as_str)
        .or_else(|| v.get("message").and_then(Value::as_str))
        .unwrap_or("TrueNAS error")
        .trim()
        .to_string();
    RpcError {
        code: v.get("code").and_then(Value::as_i64),
        errname: data.get("errname").and_then(Value::as_str).map(String::from),
        reason,
    }
}

/// Major version from `system.version`: `TrueNAS-SCALE-24.10.2` → 24,
/// `TrueNAS-27.0.1` → 27, `TrueNAS-13.3-U1.2` (CORE) → 13.
fn major_version(v: &str) -> Option<u32> {
    let rest = v.trim().trim_start_matches("TrueNAS-").trim_start_matches("SCALE-");
    rest.split(|c: char| !c.is_ascii_digit()).next()?.parse().ok()
}

/// A middleware connection.
struct Rpc<S> {
    ws: WsConn<S>,
    flavor: Flavor,
    next_id: u64,
    /// Major version of the server, once known (see [`Rpc::learn_version`]).
    major: Option<u32>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> Rpc<S> {
    /// The protocol's opening handshake (only the older one has one).
    async fn handshake(ws: WsConn<S>, flavor: Flavor) -> Result<Self> {
        let mut rpc = Rpc {
            ws,
            flavor,
            next_id: 0,
            major: None,
        };
        if flavor == Flavor::Legacy {
            let deadline = tokio::time::Instant::now() + CALL_TIMEOUT;
            rpc.ws
                .write_text(&json!({"msg": "connect", "version": "1", "support": ["1"]}).to_string())
                .await?;
            loop {
                let v = rpc.next_json_before(deadline).await?;
                match v.get("msg").and_then(Value::as_str) {
                    Some("connected") => break,
                    Some("failed") => bail!("{}", tr!("TrueNAS refused the API connection.")),
                    _ => {}
                }
            }
        }
        Ok(rpc)
    }

    /// TrueNAS CORE (13.x): its web shell takes text frames.
    fn is_core(&self) -> bool {
        self.flavor == Flavor::Legacy && self.major.is_some_and(|m| m < 20)
    }

    /// Ask the version (any signed-in user may); returns it in full.
    async fn learn_version(&mut self) -> String {
        let v = self
            .call("system.version", json!([]))
            .await
            .ok()
            .and_then(|v| v.as_str().map(String::from))
            .unwrap_or_default();
        self.major = major_version(&v);
        v
    }

    /// The next JSON message from the server before `deadline`.
    async fn next_json_before(&mut self, deadline: tokio::time::Instant) -> Result<Value> {
        loop {
            let msg = tokio::time::timeout_at(deadline, self.ws.read_msg())
                .await
                .map_err(|_| anyhow!("{}", tr!("TrueNAS didn't answer in time.")))??;
            match msg {
                Some(WsMsg::Text(b) | WsMsg::Binary(b)) => {
                    if let Ok(v) = serde_json::from_slice::<Value>(&b) {
                        return Ok(v);
                    }
                }
                None => bail!("{}", tr!("TrueNAS closed the API connection.")),
            }
        }
    }

    /// Send a call without waiting for its answer; returns its id.
    async fn send(&mut self, method: &str, params: Value) -> Result<u64> {
        self.next_id += 1;
        let id = self.next_id;
        let msg = match self.flavor {
            Flavor::JsonRpc => json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}),
            Flavor::Legacy => json!({"id": id.to_string(), "msg": "method", "method": method, "params": params}),
        };
        self.ws.write_text(&msg.to_string()).await?;
        Ok(id)
    }

    /// The answer to call `id` if `v` is it.
    fn answer(&self, v: &Value, id: u64) -> Option<std::result::Result<Value, RpcError>> {
        let same = match self.flavor {
            Flavor::JsonRpc => v.get("id").and_then(Value::as_u64) == Some(id),
            Flavor::Legacy => {
                v.get("msg").and_then(Value::as_str) == Some("result")
                    && v.get("id").and_then(Value::as_str) == Some(id.to_string().as_str())
            }
        };
        if !same {
            return None;
        }
        Some(match v.get("error").filter(|e| !e.is_null()) {
            Some(e) => Err(rpc_error(e)),
            None => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
        })
    }

    /// Call `method` and wait for its answer (other messages are skipped).
    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let deadline = tokio::time::Instant::now() + CALL_TIMEOUT;
        let id = self.send(method, params).await?;
        loop {
            let v = self.next_json_before(deadline).await?;
            if let Some(r) = self.answer(&v, id) {
                return r.map_err(anyhow::Error::from);
            }
        }
    }

    /// Call a method that runs as a job (it answers with the job's id) and
    /// wait for the job to end, polling `core.get_jobs`.
    async fn call_job(&mut self, method: &str, params: Value, timeout: Duration) -> Result<Value> {
        let r = self.call(method, params).await?;
        let Some(job) = r.as_u64() else {
            return Ok(r);
        };
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let jobs = match self.call("core.get_jobs", json!([[["id", "=", job]]])).await {
                Ok(v) => v,
                Err(e)
                    if e.downcast_ref::<RpcError>()
                        .is_some_and(|re| matches!(re.errname.as_deref(), Some("EACCES" | "EPERM"))) =>
                {
                    // Without permission to read jobs, assume it went through.
                    return Ok(Value::Null);
                }
                Err(e) => return Err(e),
            };
            let Some(j) = jobs.as_array().and_then(|a| a.first()) else {
                // Job record unavailable (e.g. restricted visibility); assume submitted.
                return Ok(Value::Null);
            };
            match j.get("state").and_then(Value::as_str).unwrap_or("") {
                "SUCCESS" => return Ok(j.get("result").cloned().unwrap_or(Value::Null)),
                "FAILED" | "ABORTED" => {
                    let why = j
                        .get("error")
                        .and_then(Value::as_str)
                        .map(|e| e.lines().last().unwrap_or(e).trim().to_string())
                        .filter(|e| !e.is_empty())
                        .unwrap_or_else(|| tr!("The TrueNAS job failed.").into());
                    bail!("{why}");
                }
                _ => {}
            }
            if std::time::Instant::now() >= deadline {
                bail!("{}", tr!("Timed out waiting for TrueNAS."));
            }
            tokio::time::sleep(Duration::from_millis(800)).await;
        }
    }
}

/// Whether an error says the method does not exist on this version.
fn is_no_such_method(e: &anyhow::Error) -> bool {
    e.downcast_ref::<RpcError>().is_some_and(RpcError::no_such_method)
}

type ApiConn = Rpc<TlsStream>;

/// Open the API of `host:port`, checking its certificate (asking in `tty`
/// when there is one): JSON-RPC at `/api/current`, else the older
/// `/websocket` (24.10 and CORE have no `/api/current`).
async fn open_api(
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    user: &str,
    tty: Option<&Tty>,
) -> std::result::Result<ApiConn, ListError> {
    let hh = host_header(host, port);
    // A short-lived hint only changes which path we try first. Both
    // attempts always repeat TLS and route-specific certificate checks.
    static LEGACY: std::sync::LazyLock<std::sync::Mutex<std::collections::HashMap<String, std::time::Instant>>> =
        std::sync::LazyLock::new(Default::default);
    let id = crate::web::known_hosts_key(gateway, host, port);
    let mut paths = [("/api/current", Flavor::JsonRpc), ("/websocket", Flavor::Legacy)];
    if LEGACY
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(&id)
        .is_some_and(|t| t.elapsed().as_secs() < 300)
    {
        paths.reverse();
    }
    for (index, (path, flavor)) in paths.into_iter().enumerate() {
        let (stream, obs) = connect_tls(&SERVICE, gateway, host, port, user, tty).await?;
        match tty {
            Some(t) => verify_tofu_interactive(&SERVICE, gateway, host, port, &obs, t).await?,
            None => verify_tofu_non_interactive(&SERVICE, gateway, host, port, &obs)?,
        }
        match WsConn::connect(stream, path, &hh, &[], None).await {
            Ok(ws) => {
                let api = Rpc::handshake(ws, flavor).await?;
                let mut hints = LEGACY.lock().unwrap_or_else(|e| e.into_inner());
                if flavor == Flavor::Legacy {
                    if hints.len() >= 128 {
                        hints.clear();
                    }
                    hints
                        .entry(id)
                        .and_modify(|t| {
                            if t.elapsed().as_secs() >= 300 {
                                *t = std::time::Instant::now()
                            }
                        })
                        .or_insert_with(std::time::Instant::now);
                } else {
                    hints.remove(&id);
                }
                return Ok(api);
            }
            Err(e) if index == 0 && e.downcast_ref::<UpgradeRefused>().is_some() => continue,
            Err(e) => {
                return Err(match e.downcast_ref::<UpgradeRefused>() {
                    Some(r) => ListError::Other(tr!(
                        "{host} doesn't look like TrueNAS (HTTP {status} at {path}).",
                        host = host,
                        status = r.status,
                        path = path
                    )),
                    None => e.into(),
                });
            }
        }
    }
    Err(ListError::Other(tr!("{host} doesn't look like TrueNAS.", host = host)))
}

/// How signing in went.
enum Login {
    Ok,
    /// The password was right; the account wants a one-time code.
    NeedsOtp,
}

/// TrueNAS turned the API key or password down (wrong, expired or revoked),
/// as opposed to signing in failing for another reason (a dropped
/// connection, a timeout, an account without API access): only then is a
/// saved secret forgotten.
#[derive(Debug)]
struct Rejected(String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Rejected {}

fn rejected() -> anyhow::Error {
    Rejected(tr!("TrueNAS rejected the credentials.").into()).into()
}

/// Sign in with `secret` (API key or password).
async fn login<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    auth: TrueNasAuth,
    user: &str,
    secret: &str,
) -> Result<Login> {
    let user = user.trim();
    match (auth, api.flavor) {
        // `API_KEY_PLAIN` needs the key's owner; without one, the older call
        // finds it from the key (until TrueNAS 28).
        (TrueNasAuth::ApiKey, Flavor::JsonRpc) if !user.is_empty() => {
            let r = api
                .call(
                    "auth.login_ex",
                    json!([{"mechanism": "API_KEY_PLAIN", "username": user, "api_key": secret}]),
                )
                .await?;
            login_ex_result(&r)
        }
        (TrueNasAuth::ApiKey, _) => match api.call("auth.login_with_api_key", json!([secret])).await? {
            Value::Bool(true) => Ok(Login::Ok),
            _ => Err(rejected()),
        },
        (TrueNasAuth::Password, Flavor::JsonRpc) => {
            let r = api
                .call(
                    "auth.login_ex",
                    json!([{"mechanism": "PASSWORD_PLAIN", "username": user, "password": secret}]),
                )
                .await?;
            login_ex_result(&r)
        }
        (TrueNasAuth::Password, Flavor::Legacy) => {
            // The older protocol says beforehand whether the account wants a code.
            let two_factor = api
                .call("auth.two_factor_auth", json!([user, secret]))
                .await
                .ok()
                .and_then(|v| v.as_bool())
                .unwrap_or(false);
            if two_factor {
                return Ok(Login::NeedsOtp);
            }
            match api.call("auth.login", json!([user, secret])).await? {
                Value::Bool(true) => Ok(Login::Ok),
                _ => Err(rejected()),
            }
        }
    }
}

/// Finish signing in with a one-time code.
async fn login_otp<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    user: &str,
    password: &str,
    code: &str,
) -> Result<()> {
    let code = code.trim();
    let refused = || anyhow!("{}", tr!("TrueNAS rejected the one-time code."));
    match api.flavor {
        Flavor::JsonRpc => {
            let r = api
                .call(
                    "auth.login_ex_continue",
                    json!([{"mechanism": "OTP_TOKEN", "otp_token": code}]),
                )
                .await?;
            match login_ex_result(&r) {
                Ok(Login::Ok) => Ok(()),
                _ => Err(refused()),
            }
        }
        Flavor::Legacy => match api.call("auth.login", json!([user.trim(), password, code])).await? {
            Value::Bool(true) => Ok(()),
            _ => Err(refused()),
        },
    }
}

/// What an `auth.login_ex` answer means ([`Rejected`] when the secret is
/// no good).
fn login_ex_result(r: &Value) -> Result<Login> {
    match r.get("response_type").and_then(Value::as_str).unwrap_or("") {
        "SUCCESS" => Ok(Login::Ok),
        "OTP_REQUIRED" => Ok(Login::NeedsOtp),
        "EXPIRED" => {
            Err(Rejected(tr!("The TrueNAS API key or password has expired (or the key was revoked).").into()).into())
        }
        "AUTH_ERR" => Err(rejected()),
        "DENIED" => bail!("{}", tr!("This TrueNAS account isn't allowed to use the API.")),
        "REDIRECT" => bail!(
            "{}",
            tr!("This TrueNAS is the standby controller; connect to the active one.")
        ),
        other => bail!("{}", tr!("TrueNAS sign-in failed ({what}).", what = other)),
    }
}

/// Sign in for a session, asking in the terminal for what's missing (the
/// secret if none is saved, a one-time code). Returns a secret typed now,
/// to save in the Keychain once it proved right.
async fn login_interactive(target: &TrueNasTarget, api: &mut ApiConn, tty: &Tty) -> Result<Option<String>> {
    let saved = crate::keychain::get_async(target.keychain_id.clone()).await;
    let user = target.user.trim();
    if user.is_empty() && target.auth == TrueNasAuth::Password {
        bail!("{}", tr!("The TrueNAS user is missing."));
    }
    let mut newly_typed = None;
    let secret = match saved.clone() {
        Some(s) if !s.is_empty() => s,
        _ => {
            let who = if user.is_empty() {
                target.host.clone()
            } else {
                format!("{user}@{}", target.host)
            };
            let prompt = match target.auth {
                TrueNasAuth::ApiKey => tr!("TrueNAS API key for {}: ", who),
                TrueNasAuth::Password => tr!("Password for {} on {}: ", user, target.host),
            };
            let s = tty.read_line(&prompt, false).await?;
            newly_typed = Some(s.clone());
            s
        }
    };
    let secret = if target.auth == TrueNasAuth::ApiKey {
        secret.trim()
    } else {
        secret.as_str()
    };
    let res = login(api, target.auth, user, secret).await;
    // Only a secret TrueNAS turned down is forgotten: not one that met a
    // dropped connection, a timeout or an account without API access.
    if let Err(e) = &res
        && e.downcast_ref::<Rejected>().is_some()
        && saved.is_some()
        && let Some(id) = &target.keychain_id
    {
        crate::keychain::forget(id);
    }
    if let Login::NeedsOtp = res? {
        let code = tty.read_line(tr!("TrueNAS one-time code (2FA): "), true).await?;
        login_otp(api, user, secret, &code).await?;
    }
    Ok(newly_typed)
}

/// Open the API and sign in without asking anything (dashboard, editor).
async fn open_quiet(
    host: &str,
    port: u16,
    auth: TrueNasAuth,
    user: &str,
    secret: &str,
    gateway: Option<&crate::gateway::Gateway>,
) -> std::result::Result<ApiConn, ListError> {
    if host.trim().is_empty() {
        return Err(ListError::Other(tr!("Host is required").into()));
    }
    let secret = if auth == TrueNasAuth::ApiKey {
        secret.trim()
    } else {
        secret
    };
    if secret.is_empty() {
        return Err(ListError::Other(match auth {
            TrueNasAuth::ApiKey => tr!("The API key is required.").into(),
            TrueNasAuth::Password => tr!("The password is required.").into(),
        }));
    }
    if auth == TrueNasAuth::Password && user.trim().is_empty() {
        return Err(ListError::Other(tr!("The TrueNAS user is missing.").into()));
    }
    let mut api = open_api(gateway, host.trim(), port, user, None).await?;
    match login(&mut api, auth, user, secret).await.map_err(|e| {
        if e.is::<Rejected>() {
            ListError::Rejected(e.to_string())
        } else {
            ListError::from(e)
        }
    })? {
        Login::Ok => Ok(api),
        Login::NeedsOtp => Err(ListError::Other(
            tr!("This account asks for a one-time code (2FA); use an API key to list what the server runs.").into(),
        )),
    }
}

// ---- Parsing what the server runs ------------------------------------------------

fn str_of<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

fn lower_state(s: &str) -> String {
    s.trim().to_ascii_lowercase()
}

/// `TrueNAS-SCALE-24.10.2` → `24.10.2`.
fn short_version(v: &str) -> String {
    v.trim()
        .trim_start_matches("TrueNAS-")
        .trim_start_matches("SCALE-")
        .to_string()
}

/// `system.info`.
fn parse_system_info(v: &Value, legacy_api: bool) -> SystemInfo {
    SystemInfo {
        hostname: str_of(v, "hostname").to_string(),
        version: short_version(str_of(v, "version")),
        uptime_secs: v.get("uptime_seconds").and_then(Value::as_f64).map(|s| s as u64),
        cores: v.get("cores").and_then(Value::as_u64).map(|c| c as u32),
        physmem: v.get("physmem").and_then(Value::as_u64),
        legacy_api,
    }
}

/// A display password as the API gives it: `None` if there is none or it
/// is masked (`********`, for users who may not see it).
fn clear_password(v: Option<&Value>) -> (Option<String>, bool) {
    match v.and_then(Value::as_str).filter(|p| !p.is_empty()) {
        Some(p) if p.chars().all(|c| c == '*') => (None, true),
        Some(p) => (Some(p.to_string()), true),
        None => (None, false),
    }
}

/// The display of a VM, from its devices (`dtype` `DISPLAY` inside the
/// attributes from 25.04.2, beside them before; `VNC` in CORE).
fn vm_display(devices: &[Value]) -> Option<Display> {
    let mut spice = false;
    for d in devices {
        let a = d.get("attributes").cloned().unwrap_or(Value::Null);
        let dtype = a
            .get("dtype")
            .or_else(|| d.get("dtype"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let kind = match dtype {
            "DISPLAY" => str_of(&a, "type").to_ascii_uppercase(),
            "VNC" => "VNC".into(),
            _ => continue,
        };
        if kind == "SPICE" {
            spice = true;
            continue;
        }
        if kind != "VNC" {
            continue;
        }
        let Some(port) = a
            .get("port")
            .or_else(|| a.get("vnc_port"))
            .and_then(Value::as_u64)
            .filter(|p| (1..=65535).contains(p))
        else {
            continue;
        };
        let bind = a
            .get("bind")
            .or_else(|| a.get("vnc_bind"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|b| !b.is_empty() && !matches!(*b, "0.0.0.0" | "::" | "[::]"))
            .map(String::from);
        let (password, password_set) = clear_password(a.get("password").or_else(|| a.get("vnc_password")));
        return Some(Display::Vnc {
            port: port as u16,
            bind,
            password,
            password_set,
        });
    }
    spice.then_some(Display::Spice)
}

/// Host CPUs a set like `0-3,6` names (4 + 1 = 5), or a plain count.
fn cpu_count(v: Option<&Value>) -> Option<u32> {
    match v? {
        Value::Number(n) => n.as_u64().map(|c| c as u32),
        Value::String(s) => s.trim().parse::<u32>().ok().or_else(|| {
            let count: u32 = s
                .split(',')
                .map(|part| match part.split_once('-') {
                    Some((a, b)) => match (a.trim().parse::<u32>(), b.trim().parse::<u32>()) {
                        (Ok(a), Ok(b)) if b >= a => b - a + 1,
                        _ => 0,
                    },
                    None => u32::from(part.trim().parse::<u32>().is_ok()),
                })
                .sum();
            (count > 0).then_some(count)
        }),
        _ => None,
    }
}

/// `status` of a VM or container: `{"state": "RUNNING", …}` or a bare string.
fn status_of(v: &Value) -> String {
    v.get("status")
        .map(|s| {
            s.get("state")
                .and_then(Value::as_str)
                .unwrap_or(s.as_str().unwrap_or(""))
        })
        .map(lower_state)
        .unwrap_or_default()
}

/// One record of `vm.query`.
fn parse_vm(v: &Value) -> Option<TrueNasResource> {
    let id = v.get("id").and_then(Value::as_u64)?;
    let name = str_of(v, "name").to_string();
    let n = |k: &str| v.get(k).and_then(Value::as_u64).unwrap_or(1).max(1);
    let cpus = v
        .get("vcpus")
        .and_then(Value::as_u64)
        .map(|vc| (vc.max(1) * n("cores") * n("threads")) as u32);
    let devices = v.get("devices").and_then(Value::as_array).cloned().unwrap_or_default();
    Some(TrueNasResource {
        kind: ResourceKind::Vm,
        id: id.to_string(),
        name: if name.is_empty() { format!("VM {id}") } else { name },
        status: status_of(v),
        cpus,
        // MiB.
        memory: v.get("memory").and_then(Value::as_u64).map(|mib| mib * 1024 * 1024),
        detail: str_of(v, "description").trim().to_string(),
        display: vm_display(&devices),
        containers: Vec::new(),
        api: Api::Vm,
    })
}

/// One record of `virt.instance.query` (Incus, 25.04 and 25.10): a
/// container or a VM.
fn parse_instance(v: &Value) -> Option<TrueNasResource> {
    let name = v
        .get("name")
        .or_else(|| v.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_string();
    let id = v.get("id").and_then(Value::as_str).unwrap_or(&name).to_string();
    let kind = match str_of(v, "type").to_ascii_uppercase().as_str() {
        "VM" => ResourceKind::Vm,
        _ => ResourceKind::Container,
    };
    let image = v.get("image").cloned().unwrap_or(Value::Null);
    let detail = [str_of(&image, "os"), str_of(&image, "release")]
        .iter()
        .filter(|s| !s.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    let display = match v.get("vnc_port").and_then(Value::as_u64) {
        Some(port)
            if kind == ResourceKind::Vm
                && v.get("vnc_enabled").and_then(Value::as_bool) == Some(true)
                && (1..=65535).contains(&port) =>
        {
            let (password, password_set) = clear_password(v.get("vnc_password"));
            Some(Display::Vnc {
                port: port as u16,
                bind: None,
                password,
                password_set,
            })
        }
        _ => None,
    };
    Some(TrueNasResource {
        kind,
        id,
        name,
        status: status_of(v),
        cpus: cpu_count(v.get("cpu")),
        // Bytes.
        memory: v.get("memory").and_then(Value::as_u64),
        detail,
        display,
        containers: Vec::new(),
        api: Api::Virt,
    })
}

/// One record of `container.query` (LXC, 27 and later).
fn parse_container(v: &Value) -> Option<TrueNasResource> {
    let id = v.get("id").and_then(Value::as_u64)?;
    let name = str_of(v, "name").to_string();
    Some(TrueNasResource {
        kind: ResourceKind::Container,
        id: id.to_string(),
        name: if name.is_empty() {
            format!("container {id}")
        } else {
            name
        },
        status: status_of(v),
        cpus: cpu_count(v.get("cpuset")),
        // MiB.
        memory: v.get("memory").and_then(Value::as_u64).map(|mib| mib * 1024 * 1024),
        detail: str_of(v, "description").trim().to_string(),
        display: None,
        containers: Vec::new(),
        api: Api::Container,
    })
}

/// One record of `app.query`.
fn parse_app(v: &Value) -> Option<TrueNasResource> {
    let name = v
        .get("name")
        .or_else(|| v.get("id"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())?
        .to_string();
    let containers = v
        .get("active_workloads")
        .and_then(|w| w.get("container_details"))
        .and_then(Value::as_array)
        .map(|list| {
            list.iter()
                .filter_map(|c| {
                    let id = str_of(c, "id");
                    (!id.is_empty()).then(|| AppContainer {
                        id: id.to_string(),
                        service: str_of(c, "service_name").to_string(),
                        image: str_of(c, "image").to_string(),
                        state: lower_state(str_of(c, "state")),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let version = v
        .get("human_version")
        .or_else(|| v.get("version"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let title = v
        .get("metadata")
        .and_then(|m| m.get("title"))
        .and_then(Value::as_str)
        .filter(|t| !t.eq_ignore_ascii_case(&name))
        .unwrap_or("");
    let detail = [title, version]
        .iter()
        .filter(|s| !s.is_empty())
        .copied()
        .collect::<Vec<_>>()
        .join(" ");
    Some(TrueNasResource {
        kind: ResourceKind::App,
        id: name.clone(),
        name,
        status: lower_state(str_of(v, "state")),
        cpus: None,
        memory: None,
        detail,
        display: None,
        containers,
        api: Api::App,
    })
}

/// Unsupported services are expected across releases. Report unavailable
/// services separately from an empty list and abort on a lost API session.
async fn list_resources<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
) -> Result<(Vec<TrueNasResource>, Vec<String>)> {
    let mut out = Vec::new();
    let mut unavailable = vec![];
    let mut first_error = None;
    let mut answered = false;
    type Parse = fn(&Value) -> Option<TrueNasResource>;
    let lists: [(&str, Parse); 4] = [
        ("vm.query", parse_vm),
        ("virt.instance.query", parse_instance),
        ("container.query", parse_container),
        ("app.query", parse_app),
    ];
    for (method, parse) in lists {
        match api.call(method, json!([])).await {
            Ok(v) => {
                out.extend(
                    v.as_array()
                        .ok_or_else(|| anyhow!("{}", tr!("Invalid inventory response.")))?
                        .iter()
                        .filter_map(parse),
                );
                answered = true;
            }
            Err(e) if is_no_such_method(&e) => {}
            Err(e) => {
                if e.downcast_ref::<RpcError>().is_none_or(RpcError::not_authenticated) {
                    return Err(e);
                }
                unavailable.push(method.to_string());
                first_error.get_or_insert(e);
            }
        }
    }
    if !answered && let Some(e) = first_error {
        return Err(e);
    }
    out.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
    Ok((out, unavailable))
}

/// The resource a machine target names (by name, as profiles store it),
/// prioritizing exact `name` matches and optional `api_hint`.
async fn find_resource<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    kind: ResourceKind,
    name: &str,
    api_hint: Option<Api>,
) -> Result<TrueNasResource> {
    let name = name.trim();
    if name.is_empty() {
        bail!("{}", tr!("The name of the VM, container or app is missing."));
    }
    let (list, missing) = list_resources(api).await?;
    let matches_kind = |r: &TrueNasResource| r.kind == kind && api_hint.is_none_or(|a| r.api == a);
    let found = list
        .iter()
        .find(|r| matches_kind(r) && r.name == name)
        .or_else(|| list.iter().find(|r| matches_kind(r) && r.id == name))
        .or_else(|| list.iter().find(|r| r.kind == kind && r.name == name))
        .or_else(|| list.iter().find(|r| r.kind == kind && r.id == name))
        .cloned();
    if found.is_none() && !missing.is_empty() {
        bail!(
            "{}",
            tr!("Incomplete inventory. Unavailable services: {}", missing.join(", "))
        );
    }
    found.ok_or_else(|| {
        anyhow!(
            "{}",
            tr!(
                "TrueNAS has no {kind} named “{name}”.",
                kind = kind.label(),
                name = name
            )
        )
    })
}

/// Poll the single API endpoint corresponding to `target_api` for one resource.
async fn poll_resource<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    res: &TrueNasResource,
) -> Result<Option<TrueNasResource>> {
    let (method, parse): (&str, fn(&Value) -> Option<TrueNasResource>) = match res.api {
        Api::Vm => ("vm.query", parse_vm),
        Api::Virt => ("virt.instance.query", parse_instance),
        Api::Container => ("container.query", parse_container),
        Api::App => ("app.query", parse_app),
    };
    let v = api.call(method, json!([])).await?;
    let arr = v
        .as_array()
        .ok_or_else(|| anyhow!("{}", tr!("Invalid inventory response.")))?;
    Ok(arr
        .iter()
        .filter_map(parse)
        .find(|r| r.api == res.api && r.kind == res.kind && r.id == res.id))
}

/// Run a power action on `res`, waiting for it when it runs as a job.
async fn power<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    res: &TrueNasResource,
    action: PowerAction,
) -> Result<()> {
    let wait = Duration::from_secs(180);
    let num_id = || res.id.parse::<u64>().map_err(|_| anyhow!("id {}", res.id));
    match res.api {
        Api::Vm => {
            let id = num_id()?;
            match action {
                PowerAction::Start => api.call("vm.start", json!([id, {"overcommit": false}])).await,
                PowerAction::Resume => api.call("vm.resume", json!([id])).await,
                PowerAction::Stop => {
                    let opts = json!({"force": false, "force_after_timeout": false});
                    api.call_job("vm.stop", json!([id, opts]), wait).await
                }
                PowerAction::Restart => api.call_job("vm.restart", json!([id]), wait).await,
            }
        }
        Api::Virt => {
            let id = res.id.as_str();
            let opts = json!({"timeout": 30, "force": false});
            match action {
                PowerAction::Start | PowerAction::Resume => {
                    api.call_job("virt.instance.start", json!([id]), wait).await
                }
                PowerAction::Stop => api.call_job("virt.instance.stop", json!([id, opts]), wait).await,
                PowerAction::Restart => api.call_job("virt.instance.restart", json!([id, opts]), wait).await,
            }
        }
        Api::Container => {
            let id = num_id()?;
            let opts = json!({"force": false, "force_after_timeout": true});
            match action {
                PowerAction::Start | PowerAction::Resume => api.call("container.start", json!([id])).await,
                PowerAction::Stop => api.call_job("container.stop", json!([id, opts]), wait).await,
                // No `container.restart`: stop, then start.
                PowerAction::Restart => {
                    api.call_job("container.stop", json!([id, opts]), wait).await?;
                    api.call("container.start", json!([id])).await
                }
            }
        }
        Api::App => {
            let name = res.name.as_str();
            match action {
                PowerAction::Start | PowerAction::Resume => api.call_job("app.start", json!([name]), wait).await,
                PowerAction::Stop => api.call_job("app.stop", json!([name]), wait).await,
                PowerAction::Restart => api.call_job("app.redeploy", json!([name]), wait).await,
            }
        }
    }
    .map(|_| ())
}

/// Wait until `res` runs (an app also needs its containers up); `None` if
/// the session was closed meanwhile.
async fn wait_running<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    res: &TrueNasResource,
    timeout: Duration,
    input: Option<&flume::Receiver<Input>>,
) -> Result<Option<TrueNasResource>> {
    let up = |now: &TrueNasResource| now.running() && (now.kind != ResourceKind::App || !now.containers.is_empty());
    let timed_out = tr!("Timed out waiting for the machine to start.");
    wait_until(api, res, timeout, input, up, timed_out).await
}

/// Wait until `res` is no longer on its way down, and say how it ended up;
/// `None` if the session was closed meanwhile.
async fn wait_settled<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    res: &TrueNasResource,
    timeout: Duration,
    input: Option<&flume::Receiver<Input>>,
) -> Result<Option<TrueNasResource>> {
    let settled = |now: &TrueNasResource| !now.stopping();
    let timed_out = tr!("Timed out waiting for the machine to stop.");
    wait_until(api, res, timeout, input, settled, timed_out).await
}

/// Look at `res` every second until `done`; `None` if the session was
/// closed meanwhile.
async fn wait_until<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    res: &TrueNasResource,
    timeout: Duration,
    input: Option<&flume::Receiver<Input>>,
    done: impl Fn(&TrueNasResource) -> bool,
    timed_out: &str,
) -> Result<Option<TrueNasResource>> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        if let Some(now) = poll_resource(api, res).await?
            && done(&now)
        {
            return Ok(Some(now));
        }
        if std::time::Instant::now() >= deadline {
            bail!("{timed_out}");
        }
        match input {
            Some(i) => tokio::select! {
                _ = tokio::time::sleep(Duration::from_secs(1)) => {}
                _ = crate::remote::until_closed(i) => return Ok(None),
            },
            None => tokio::time::sleep(Duration::from_secs(1)).await,
        }
    }
}

// ---- Machine sessions --------------------------------------------------------------

/// The `options` the web shell takes to open a console on `res` (the system
/// shell with `None`); `major` is the server's major version.
fn shell_options(res: Option<&TrueNasResource>, service: &str, major: Option<u32>) -> Result<Value> {
    let Some(res) = res.filter(|r| r.kind != ResourceKind::Host) else {
        return Ok(json!({}));
    };
    let num_id = || res.id.parse::<u64>().map_err(|_| anyhow!("id {}", res.id));
    Ok(match res.api {
        Api::Vm => json!({"vm_id": num_id()?}),
        // Incus picks the container's own shell (bash, zsh, sh…).
        Api::Virt => json!({"virt_instance_id": res.id, "use_console": res.kind == ResourceKind::Vm}),
        Api::Container => json!({"container_id": num_id()?}),
        Api::App => {
            let c = res.app_container(service).ok_or_else(|| {
                if service.trim().is_empty() {
                    anyhow!("{}", tr!("The app has no running containers."))
                } else {
                    anyhow!(
                        "{}",
                        tr!("The app has no container “{service}”.", service = service.trim())
                    )
                }
            })?;
            // From 27 TrueNAS picks bash or sh; before, it runs `command`
            // (bash by default, missing from many images).
            if major.is_some_and(|m| m >= 27) {
                json!({"app_name": res.name, "container_id": c.id})
            } else {
                json!({"app_name": res.name, "container_id": c.id, "command": CONTAINER_SHELL})
            }
        }
    })
}

/// The console to open on `res` (`None` = host shell).
fn resolve_console(target: &TrueNasTarget, res: Option<&TrueNasResource>) -> Result<ResolvedConsole> {
    let Some(res) = res.filter(|r| r.kind == ResourceKind::Vm) else {
        return Ok(ResolvedConsole::Text);
    };
    Ok(match target.console {
        ConsoleKind::Serial => ResolvedConsole::Text,
        ConsoleKind::Vnc => {
            if !matches!(res.display, Some(Display::Vnc { .. })) {
                bail!("{}", tr!("“{}” has no VNC display.", res.name));
            }
            ResolvedConsole::Vnc
        }
        ConsoleKind::Auto => res.probe().primary.unwrap_or(ResolvedConsole::Text),
    })
}

/// A loopback address (TrueNAS's default for a display's `bind`).
fn is_loopback(addr: &str) -> bool {
    let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
    a.eq_ignore_ascii_case("localhost") || a.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Where to look for a VNC display: the IP address it listens on, when it is a
/// single one, and then the server's (the only one that works behind NAT).
fn display_hosts(bind: Option<&str>, host: &str) -> Vec<String> {
    let host = host.trim();
    bind.map(str::trim)
        .filter(|b| {
            let ip = b.trim_start_matches('[').trim_end_matches(']');
            ip.parse::<std::net::IpAddr>().is_ok() && !b.eq_ignore_ascii_case(host)
        })
        .into_iter()
        .chain([host])
        .map(String::from)
        .collect()
}

/// One machine session: signs in, finds the machine, offers to start it,
/// and opens its VNC display or a text console.
#[allow(clippy::too_many_arguments)]
async fn run_machine(
    target: &TrueNasTarget,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    resize_rx: &flume::Receiver<GridSize>,
    last_size: &mut GridSize,
) -> Result<()> {
    tty.info(&tr!(
        "Connecting to {}:{} (TrueNAS — {})…",
        target.host,
        target.port,
        target.label()
    ));
    let gw = target.gateway.as_ref();
    let mut api = tokio::select! {
        r = open_api(gw, &target.host, target.port, &target.user, Some(tty)) => r.map_err(|e| match e {
            ListError::Other(m)|ListError::Rejected(m) => anyhow!("{m}"),
            ListError::UntrustedCert { key_id, .. } => {
                anyhow!("{}", tr!("TrueNAS TLS certificate mismatch ({id})", id = key_id))
            }
        })?,
        _ = crate::remote::until_closed(input) => return Ok(()),
    };
    let mut newly_typed = tokio::select! {
        r = login_interactive(target, &mut api, tty) => r?,
        _ = crate::remote::until_closed(input) => return Ok(()),
    };
    if let (Some(id), Some(secret)) = (&target.keychain_id, newly_typed.take()) {
        crate::keychain::set(id, &secret);
    }
    api.learn_version().await;

    // 1. Find the machine; offer to start it when it is stopped.
    let mut res = match target.resource {
        ResourceKind::Host => None,
        kind => Some(find_resource(&mut api, kind, &target.machine, target.api).await?),
    };
    // On its way down: wait until it has stopped, and go on from how it ended
    // up (a restart comes back up by itself).
    if let Some(r) = res.as_ref().filter(|r| r.stopping()) {
        tty.info(&tr!("“{}” is stopping; waiting for it to stop…", r.name));
        match wait_settled(&mut api, r, START_TIMEOUT, Some(input)).await? {
            Some(now) => res = Some(now),
            None => return Ok(()),
        }
    }
    if let Some(r) = res.clone()
        && !r.running()
    {
        if r.starting() {
            tty.info(&tr!("“{}” is starting; waiting for it…", r.name));
        } else {
            let should_start = if target.auto_start {
                tty.info(&tr!("“{}” is stopped; starting it automatically…", r.name));
                true
            } else {
                let prompt = tr!("“{}” is stopped. Start it now? (y/N) ", r.name);
                let ans = tokio::select! {
                    a = tty.read_line(&prompt, true) => a?,
                    _ = crate::remote::until_closed(input) => return Ok(()),
                };
                matches!(
                    ans.trim().to_ascii_lowercase().as_str(),
                    "y" | "yes" | "s" | "si" | "sí"
                )
            };
            if !should_start {
                bail!("{}", tr!("The machine is stopped."));
            }
            let action = if r.paused() {
                PowerAction::Resume
            } else {
                PowerAction::Start
            };
            tokio::select! {
                p = power(&mut api, &r, action) => p?,
                _ = crate::remote::until_closed(input) => return Ok(()),
            }
            tty.info(tr!("Waiting for the machine to start…"));
        }
        match wait_running(&mut api, &r, START_TIMEOUT, Some(input)).await? {
            Some(now) => res = Some(now),
            None => return Ok(()),
        }
    }

    // 2. Open the console.
    match resolve_console(target, res.as_ref())? {
        ResolvedConsole::Vnc => {
            let Some(r) = res.as_ref() else {
                bail!("{}", tr!("The machine has no VNC display."));
            };
            let Some(Display::Vnc {
                port,
                bind,
                password,
                password_set,
            }) = r.display.clone()
            else {
                bail!("{}", tr!("“{}” has no VNC display.", r.name));
            };
            // The API is not needed while the display is shown.
            drop(api);
            if let Some(b) = bind.as_deref().filter(|b| is_loopback(b)) {
                bail!(
                    "{}",
                    tr!(
                        "The VNC display of “{}” only listens on {bind}; in TrueNAS, set its bind address to one this Mac can reach (or 0.0.0.0).",
                        r.name,
                        bind = b
                    )
                );
            }
            let mut hosts = display_hosts(bind.as_deref(), &target.host).into_iter();
            let mut host = hosts.next().unwrap_or_default();
            if gw.is_none()
                && !matches!(
                    host.trim().to_ascii_lowercase().as_str(),
                    "localhost" | "127.0.0.1" | "::1"
                )
            {
                tty.info(tr!(
                    "Warning: VNC doesn't encrypt screen or keyboard traffic. Use an SSH tunnel on untrusted networks."
                ));
            }
            // Users who may not see the password type it.
            let password = match password {
                Some(p) => Some(p),
                None if password_set || r.api == Api::Vm => {
                    let prompt = tr!("VNC password of “{}”: ", r.name);
                    let p = tokio::select! {
                        p = tty.read_line(&prompt, false) => p?,
                        _ = crate::remote::until_closed(input) => return Ok(()),
                    };
                    Some(p)
                }
                None => None,
            };
            let stream = loop {
                tty.info(&tr!("Opening the VNC display of “{}” ({}:{})…", r.name, host, port));
                let opened = tokio::select! {
                    s = crate::web::connect_tcp(gw, &host, port, &target.user, Some(tty)) => s,
                    _ = crate::remote::until_closed(input) => return Ok(()),
                };
                match (opened, hosts.next()) {
                    (Ok(s), _) => break s,
                    (Err(e), None) => return Err(e),
                    (Err(e), Some(next)) => {
                        tty.info(&tr!("Couldn't connect to {}: {}", host, format!("{e:#}")));
                        host = next;
                    }
                }
            };
            crate::vnc_client::run_rfb_stream(stream, password, &target.vnc_options, tty, remote, input).await
        }
        ResolvedConsole::Text => {
            let options = shell_options(res.as_ref(), &target.service, api.major)?;
            // Single-use, and only from this Mac's address, from 25.04.
            let token_args = match api.flavor {
                Flavor::JsonRpc => json!([300, {}, true, true]),
                Flavor::Legacy => json!([300, {}]),
            };
            let token = api
                .call("auth.generate_token", token_args)
                .await?
                .as_str()
                .map(String::from)
                .ok_or_else(|| anyhow!("{}", tr!("TrueNAS didn't give a shell token.")))?;
            if let Some(r) = res.as_ref().filter(|r| r.kind == ResourceKind::Vm) {
                let leave = if r.api == Api::Virt { "Ctrl+A Q" } else { "Ctrl+]" };
                tty.info(&tr!("Serial console of “{}” ({keys} closes it).", r.name, keys = leave));
            }
            let tls = crate::web::open_verified_tls(&SERVICE, gw, &target.host, target.port, &target.user, tty).await?;
            let hh = host_header(&target.host, target.port);
            let ws = WsConn::connect(tls, "/websocket/shell/", &hh, &[], None).await?;
            let (ws, shell_id) = match shell_handshake(ws, &token, options).await {
                Ok(ok) => ok,
                // 24.10 opens no shells for API-key sessions.
                Err(e) if api.flavor == Flavor::Legacy && !api.is_core() && target.auth == TrueNasAuth::ApiKey => {
                    bail!(
                        "{e:#}\n{}",
                        tr!("TrueNAS 24.10 opens shells only for users signed in with a password.")
                    )
                }
                Err(e) => return Err(e),
            };
            let text_input = api.is_core();
            let link = remote.link.clone();
            run_shell(
                ws, &shell_id, text_input, &mut api, screen_tx, keys_rx, resize_rx, last_size, &link,
            )
            .await
        }
    }
}

/// Authenticate a web shell with its token and options; returns the shell
/// id (for `core.resize_shell`).
async fn shell_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    mut ws: WsConn<S>,
    token: &str,
    options: Value,
) -> Result<(WsConn<S>, String)> {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    ws.write_text(&json!({"token": token, "options": options}).to_string())
        .await?;
    loop {
        let msg = tokio::time::timeout_at(deadline, ws.read_msg())
            .await
            .map_err(|_| anyhow!("{}", tr!("The TrueNAS shell didn't answer.")))??;
        let Some(WsMsg::Text(b) | WsMsg::Binary(b)) = msg else {
            bail!("{}", tr!("TrueNAS closed the shell."));
        };
        let Ok(v) = serde_json::from_slice::<Value>(&b) else {
            continue;
        };
        match v.get("msg").and_then(Value::as_str) {
            Some("connected") => {
                let id = str_of(&v, "id").to_string();
                return Ok((ws, id));
            }
            Some("failed") => {
                let why = v
                    .get("error")
                    .map(|e| rpc_error(e).reason)
                    .unwrap_or_else(|| "?".into());
                bail!("{}", tr!("TrueNAS refused the shell: {why}", why = why));
            }
            _ => {}
        }
    }
}

/// Pump a web shell: its output to the screen, keys to it (binary frames;
/// text for CORE), and terminal sizes to `core.resize_shell` on the API
/// connection, whose answers are read on the way and which `core.ping`
/// keeps alive.
#[allow(clippy::too_many_arguments)]
async fn run_shell<S, A>(
    mut ws: WsConn<S>,
    shell_id: &str,
    text_input: bool,
    api: &mut Rpc<A>,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    resize_rx: &flume::Receiver<GridSize>,
    last_size: &mut GridSize,
    link: &crate::session::Link,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    A: AsyncRead + AsyncWrite + Unpin,
{
    crate::session::set_link(link, crate::session::LINK_UP);
    while let Ok(sz) = resize_rx.try_recv() {
        *last_size = sz;
    }
    use crate::session::ShellSize;
    let mut api_alive = true;
    let mut pending = None;
    let mut queued = (!shell_id.is_empty()).then_some(*last_size);
    let mut deadline = tokio::time::Instant::now();
    if shell_id.is_empty() {
        link.set_shell(ShellSize::Unavailable);
    }
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;
    loop {
        if api_alive
            && pending.is_none()
            && let Some(size) = queued.take()
        {
            match tokio::time::timeout(
                Duration::from_secs(5),
                api.send("core.resize_shell", json!([shell_id, size.cols, size.rows])),
            )
            .await
            {
                Ok(Ok(id)) => {
                    pending = Some((id, size));
                    deadline = tokio::time::Instant::now() + Duration::from_secs(10);
                    link.set_shell(ShellSize::Pending);
                }
                _ => api_alive = false,
            }
        }
        if !api_alive {
            pending = None;
            link.set_shell(ShellSize::Unavailable);
        }
        tokio::select! {
            _ = tokio::time::sleep_until(deadline), if pending.is_some() => {
                pending = None;
                link.set_shell(ShellSize::Unavailable);
            }

            msg = ws.read_msg() => match msg? {
                Some(WsMsg::Binary(data) | WsMsg::Text(data)) => {
                    if !data.is_empty() && screen_tx.send_async(data).await.is_err() {
                        ws.write_close().await;
                        return Ok(());
                    }
                }
                None => return Ok(()),
            },
            keys = keys_rx.recv_async() => {
                let Ok(bytes) = keys else {
                    ws.write_close().await;
                    return Ok(());
                };
                if bytes.is_empty() {
                    continue;
                }
                if text_input {
                    ws.write_text(&String::from_utf8_lossy(&bytes)).await?;
                } else {
                    ws.write_binary(&bytes).await?;
                }
            }
            sz = resize_rx.recv_async() => {
                let Ok(mut sz) = sz else {
                    ws.write_close().await;
                    return Ok(());
                };
                while let Ok(newer) = resize_rx.try_recv() {
                    sz = newer;
                }
                *last_size = sz;
                if api_alive && !shell_id.is_empty() {
                    queued = Some(sz);
                }
            }
            msg = api.ws.read_msg(), if api_alive => {
                match msg {
                    Ok(Some(WsMsg::Text(data) | WsMsg::Binary(data))) => {
                        if let Some((id, size)) = pending
                            && let Ok(v) = serde_json::from_slice::<Value>(&data)
                            && let Some(result) = api.answer(&v, id)
                        {
                            pending = None;
                            let accepted = v.get("result").is_some() && result.is_ok_and(|r| r != Value::Bool(false));
                            link.set_shell(if accepted {
                                ShellSize::Confirmed(size)
                            } else {
                                ShellSize::Unavailable
                            });
                        }
                    }
                    _ => api_alive = false,
                }
            }
            _ = keepalive.tick() => {
                if api_alive {
                    api_alive = matches!(
                        tokio::time::timeout(Duration::from_secs(5), api.send("core.ping", json!([]))).await,
                        Ok(Ok(_))
                    );
                }
            }
        }
    }
}

// ---- Non-interactive helpers (dashboard, editor) -----------------------------------

/// Sign in and read the server and everything it runs.
pub async fn discover(
    host: &str,
    port: u16,
    auth: TrueNasAuth,
    user: &str,
    secret: &str,
    gateway: Option<&crate::gateway::Gateway>,
) -> std::result::Result<ServerSnapshot, ListError> {
    let mut api = open_quiet(host, port, auth, user, secret, gateway).await?;
    let legacy_api = api.flavor == Flavor::Legacy;
    // `system.info` needs a read-only admin at least; the version, anyone.
    let info = match api.call("system.info", json!([])).await {
        Ok(v) => parse_system_info(&v, legacy_api),
        Err(_) => SystemInfo {
            version: short_version(&api.learn_version().await),
            legacy_api,
            ..Default::default()
        },
    };
    let (resources, unavailable) = list_resources(&mut api).await?;
    Ok(ServerSnapshot {
        info,
        resources,
        unavailable,
    })
}

/// Run a power action on `res` (and, for a start, wait until it runs).
#[allow(clippy::too_many_arguments)]
pub async fn power_action(
    host: &str,
    port: u16,
    auth: TrueNasAuth,
    user: &str,
    secret: &str,
    gateway: Option<&crate::gateway::Gateway>,
    res: &TrueNasResource,
    action: PowerAction,
) -> std::result::Result<(), ListError> {
    let mut api = open_quiet(host, port, auth, user, secret, gateway).await?;
    power(&mut api, res, action).await?;
    if matches!(action, PowerAction::Start | PowerAction::Resume) {
        wait_running(&mut api, res, START_TIMEOUT, None).await?;
    }
    Ok(())
}

/// The address of TrueNAS's web client for the SPICE display of VM `res`,
/// to open in a browser.
pub async fn display_web_uri(
    host: &str,
    port: u16,
    auth: TrueNasAuth,
    user: &str,
    secret: &str,
    gateway: Option<&crate::gateway::Gateway>,
    res: &TrueNasResource,
) -> std::result::Result<String, ListError> {
    let id: u64 = res
        .id
        .parse()
        .map_err(|_| ListError::Other(format!("VM id {}", res.id)))?;
    let mut api = open_quiet(host, port, auth, user, secret, gateway).await?;
    let hh = host_header(host, port);
    let v = api
        .call("vm.get_display_web_uri", json!([id, hh, {"protocol": "HTTPS"}]))
        .await?;
    web_uri_from(&v, &hh)
}

/// Extract the host portion (with brackets preserved for IPv6) from an authority string.
fn authority_host(authority: &str) -> Option<String> {
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    if let Some(rest) = authority.strip_prefix('[') {
        let (ip, tail) = rest.split_once(']')?;
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(|p| p.parse::<u16>().is_ok()) {
            return None;
        }
        Some(format!("[{ip}]"))
    } else {
        let (h, port) = authority
            .split_once(':')
            .map_or((authority, None), |(h, p)| (h, Some(p)));
        if h.is_empty() || port.is_some_and(|p| p.parse::<u16>().is_err()) {
            return None;
        }
        Some(h.to_string())
    }
}

/// The address in a `vm.get_display_web_uri` answer: `{uri, error}` (or,
/// in older versions, a map of device id → `{uri, error}`).
fn web_uri_from(v: &Value, host_header: &str) -> std::result::Result<String, ListError> {
    let entries: Vec<&Value> = if v.get("uri").is_some() || v.get("error").is_some() {
        vec![v]
    } else {
        v.as_object().map(|m| m.values().collect()).unwrap_or_default()
    };
    let uri = entries
        .iter()
        .find_map(|o| o.get("uri").and_then(Value::as_str).filter(|u| !u.is_empty()));
    let error = entries
        .iter()
        .find_map(|o| o.get("error").and_then(Value::as_str).filter(|e| !e.is_empty()));
    let Some(u) = uri else {
        return Err(ListError::Other(
            error
                .map(String::from)
                .unwrap_or_else(|| tr!("TrueNAS has no web display for this VM.").into()),
        ));
    };
    if u.bytes().any(|b| b <= 0x20 || b == 0x7f) || u.contains('@') {
        return Err(ListError::Other(
            tr!("TrueNAS returned an untrusted display address.").into(),
        ));
    }
    if let Some(rest) = u.strip_prefix("https://") {
        let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
        let auth = &rest[..end];
        let want = authority_host(host_header);
        let got = authority_host(auth);
        if want.is_some() && got.zip(want).is_some_and(|(g, w)| g.eq_ignore_ascii_case(&w)) {
            return Ok(u.to_string());
        }
        return Err(ListError::Other(
            tr!("TrueNAS returned an untrusted display address.").into(),
        ));
    }
    if u.starts_with('/') && !u.starts_with("//") {
        return Ok(format!("https://{host_header}{u}"));
    }
    Err(ListError::Other(
        tr!("TrueNAS returned an untrusted display address.").into(),
    ))
}

/// Trust and save a TrueNAS server's SHA-256 certificate fingerprint (after
/// the user confirmed it in the dashboard or the profile editor).
pub fn trust_host_fingerprint(
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    fingerprint: &str,
) -> Result<()> {
    crate::web::trust_host_fingerprint(&SERVICE, gateway, host, port, fingerprint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::tests::{accept_ws, server_send_ws, server_send_ws_bin};

    #[test]
    fn machine_paths_and_labels() {
        assert_eq!(machine_path(ResourceKind::Vm, "web", ""), Some("vm/web".into()));
        assert_eq!(machine_path(ResourceKind::Container, " db ", ""), Some("ct/db".into()));
        assert_eq!(
            machine_path(ResourceKind::App, "plex", "plex"),
            Some("app/plex/plex".into())
        );
        assert_eq!(machine_path(ResourceKind::App, "", "x"), None);
        assert_eq!(machine_path(ResourceKind::Host, "ignored", ""), None);
        let t = TrueNasTarget {
            host: "nas.lan".into(),
            resource: ResourceKind::App,
            machine: "plex".into(),
            ..Default::default()
        };
        assert_eq!(t.label(), "truenas app/plex");
        let server = TrueNasTarget {
            mode: TrueNasMode::Server,
            ..t.clone()
        };
        assert_eq!(server.label(), "truenas nas.lan");
        assert_eq!(server.machine_path(), None);
    }

    #[test]
    fn versions() {
        assert_eq!(major_version("TrueNAS-SCALE-24.10.2.4"), Some(24));
        assert_eq!(major_version("TrueNAS-25.04.2.6"), Some(25));
        assert_eq!(major_version("TrueNAS-27.0.1"), Some(27));
        assert_eq!(major_version("TrueNAS-13.3-U1.2"), Some(13));
        assert_eq!(major_version(""), None);
        assert_eq!(short_version("TrueNAS-SCALE-24.10.2"), "24.10.2");
    }

    #[test]
    fn a_display_on_one_address_is_tried_there_first() {
        assert_eq!(display_hosts(Some("10.0.5.2"), "nas.lan"), ["10.0.5.2", "nas.lan"]);
        assert_eq!(display_hosts(Some("10.0.5.2"), " 10.0.5.2 "), ["10.0.5.2"]);
        assert_eq!(display_hosts(Some("fd00::2"), "nas.lan"), ["fd00::2", "nas.lan"]);
        assert_eq!(display_hosts(None, "nas.lan"), ["nas.lan"]);
        // Only an address: the server does not get to name another host.
        assert_eq!(display_hosts(Some("evil.example"), "nas.lan"), ["nas.lan"]);
    }

    #[test]
    fn vms_with_vnc_spice_or_no_display() {
        let vnc = parse_vm(&json!({
            "id": 3, "name": "ubuntu", "vcpus": 1, "cores": 2, "threads": 2, "memory": 2048,
            "status": {"state": "RUNNING", "pid": 10},
            "devices": [
                {"attributes": {"dtype": "DISK"}},
                {"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5901, "bind": "0.0.0.0", "password": "pw"}}
            ]
        }))
        .unwrap();
        assert_eq!(vnc.id, "3");
        assert_eq!(vnc.status, "running");
        assert_eq!(vnc.cpus, Some(4));
        assert_eq!(vnc.memory, Some(2048 * 1024 * 1024));
        assert_eq!(
            vnc.display,
            Some(Display::Vnc {
                port: 5901,
                bind: None,
                password: Some("pw".into()),
                password_set: true,
            })
        );
        let p = vnc.probe();
        assert_eq!(p.primary, Some(ResolvedConsole::Vnc));
        assert_eq!(p.secondary, Some(ResolvedConsole::Text));
        assert_eq!(shell_options(Some(&vnc), "", Some(25)).unwrap(), json!({"vm_id": 3}));

        // A masked password, a loopback bind (TrueNAS's default).
        let local = parse_vm(&json!({
            "id": 6, "name": "lab", "status": {"state": "RUNNING"},
            "devices": [{"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5900, "bind": "127.0.0.1", "password": "********"}}]
        }))
        .unwrap();
        let Some(Display::Vnc {
            bind,
            password,
            password_set,
            ..
        }) = local.display.clone()
        else {
            panic!("expected VNC");
        };
        assert_eq!(
            (bind.as_deref(), password, password_set),
            (Some("127.0.0.1"), None, true)
        );
        // Unreachable from the Mac: the serial console instead.
        assert_eq!(local.probe().primary, Some(ResolvedConsole::Text));
        assert!(is_loopback("127.0.0.1") && is_loopback("[::1]") && !is_loopback("192.168.1.5"));

        // 24.10: the device type beside the attributes; SPICE only.
        let spice = parse_vm(&json!({
            "id": 4, "name": "win", "status": {"state": "STOPPED"},
            "devices": [{"dtype": "DISPLAY", "attributes": {"type": "SPICE", "port": 5900, "web_port": 5901}}]
        }))
        .unwrap();
        assert_eq!(spice.display, Some(Display::Spice));
        let p = spice.probe();
        assert_eq!(p.primary, Some(ResolvedConsole::Text));
        assert!(p.browser_display);
        assert!(!spice.running());

        let headless = parse_vm(&json!({"id": 5, "name": "", "status": {"state": "SUSPENDED"}})).unwrap();
        assert_eq!(headless.name, "VM 5");
        assert!(headless.paused());
        assert_eq!(headless.probe().primary, Some(ResolvedConsole::Text));
    }

    #[test]
    fn containers_and_apps() {
        // Incus (25.04, 25.10).
        let ct = parse_instance(&json!({
            "id": "db", "name": "db", "type": "CONTAINER", "status": "RUNNING",
            "cpu": "0-3", "memory": 1073741824, "image": {"os": "Debian", "release": "bookworm"}
        }))
        .unwrap();
        assert_eq!(ct.kind, ResourceKind::Container);
        assert_eq!(ct.cpus, Some(4));
        assert_eq!(ct.memory, Some(1 << 30));
        assert_eq!(ct.detail, "Debian bookworm");
        assert_eq!(
            shell_options(Some(&ct), "", Some(25)).unwrap(),
            json!({"virt_instance_id": "db", "use_console": false})
        );
        let vm = parse_instance(&json!({
            "id": "win", "name": "win", "type": "VM", "status": "STOPPED",
            "vnc_enabled": true, "vnc_port": 5902, "vnc_password": null
        }))
        .unwrap();
        assert_eq!(vm.kind, ResourceKind::Vm);
        assert_eq!(
            vm.display,
            Some(Display::Vnc {
                port: 5902,
                bind: None,
                password: None,
                password_set: false,
            })
        );
        assert_eq!(
            shell_options(Some(&vm), "", Some(25)).unwrap(),
            json!({"virt_instance_id": "win", "use_console": true})
        );

        // LXC (27).
        let lxc = parse_container(&json!({
            "id": 5, "name": "pihole", "cpuset": "0,2-3", "memory": 512,
            "status": {"state": "RUNNING", "pid": 1, "domain_state": "RUNNING"}
        }))
        .unwrap();
        assert_eq!((lxc.cpus, lxc.memory), (Some(3), Some(512 * 1024 * 1024)));
        assert!(lxc.running());
        assert_eq!(
            shell_options(Some(&lxc), "", Some(27)).unwrap(),
            json!({"container_id": 5})
        );

        // Docker apps.
        let app = parse_app(&json!({
            "name": "immich", "id": "immich", "state": "RUNNING", "version": "1.2.3",
            "metadata": {"title": "Immich"},
            "active_workloads": {"container_details": [
                {"id": "c1", "service_name": "server", "image": "ghcr.io/immich", "state": "running"},
                {"id": "c2", "service_name": "redis", "image": "redis", "state": "running"}
            ]}
        }))
        .unwrap();
        assert_eq!(app.containers.len(), 2);
        assert_eq!(app.app_container("").unwrap().service, "server");
        assert_eq!(app.app_container("redis").unwrap().id, "c2");
        assert!(app.app_container("nope").is_none());
        assert_eq!(
            shell_options(Some(&app), "redis", Some(25)).unwrap(),
            json!({"app_name": "immich", "container_id": "c2", "command": "/bin/sh"})
        );
        assert_eq!(
            shell_options(Some(&app), "redis", Some(27)).unwrap(),
            json!({"app_name": "immich", "container_id": "c2"})
        );
        assert!(shell_options(Some(&app), "nope", Some(25)).is_err());

        let stopped = parse_app(&json!({"name": "plex", "state": "STOPPED"})).unwrap();
        assert!(stopped.probe().compatible);
        let empty = parse_app(&json!({"name": "x", "state": "RUNNING"})).unwrap();
        assert!(!empty.probe().compatible);

        assert_eq!(shell_options(None, "", None).unwrap(), json!({}));
    }

    #[test]
    fn answers_and_errors() {
        assert!(matches!(
            login_ex_result(&json!({"response_type": "SUCCESS"})),
            Ok(Login::Ok)
        ));
        assert!(matches!(
            login_ex_result(&json!({"response_type": "OTP_REQUIRED", "username": "a"})),
            Ok(Login::NeedsOtp)
        ));
        // Only a secret TrueNAS turned down is forgotten from the Keychain.
        let rejected = |kind: &str| {
            login_ex_result(&json!({"response_type": kind}))
                .err()
                .map(|e| e.downcast_ref::<Rejected>().is_some())
        };
        assert_eq!(rejected("AUTH_ERR"), Some(true));
        assert_eq!(rejected("EXPIRED"), Some(true));
        assert_eq!(rejected("DENIED"), Some(false));
        assert_eq!(rejected("REDIRECT"), Some(false));
        let e = rpc_error(&json!({"code": -32601, "message": "Method does not exist"}));
        assert!(e.no_such_method());
        let e = rpc_error(&json!({"code": -32001, "message": "Method call error",
            "data": {"error": 207, "errname": "ENOTAUTHENTICATED", "reason": "Not authenticated"}}));
        assert_eq!(e.reason, "Not authenticated");
        assert!(e.not_authenticated() && !e.no_such_method());

        let uri = "https://nas:443/vm/display/7/spice_auto.html?path=vm/display/7/&autoconnect=1";
        assert_eq!(
            web_uri_from(&json!({"error": null, "uri": uri}), "nas:443").unwrap(),
            uri
        );
        assert_eq!(
            web_uri_from(
                &json!({"7": {"error": null, "uri": "/vm/display/7/spice_auto.html"}}),
                "nas:443"
            )
            .unwrap(),
            "https://nas:443/vm/display/7/spice_auto.html"
        );
        assert!(web_uri_from(&json!({"error": "no display", "uri": null}), "nas:443").is_err());
    }

    /// A fake middleware (JSON-RPC, or the older protocol) answering with
    /// `answer`; returns the methods it was called with.
    async fn serve_api(
        listener: tokio::net::TcpListener,
        legacy: bool,
        answer: fn(&str, &Value) -> Value,
    ) -> Vec<String> {
        let (sock, _) = listener.accept().await.unwrap();
        let (req_line, _, mut ws) = accept_ws(sock).await;
        assert!(req_line.contains(if legacy { "/websocket " } else { "/api/current " }));
        let mut methods = Vec::new();
        loop {
            let Ok(Some(WsMsg::Text(b))) = ws.read_msg().await else {
                break;
            };
            let v: Value = serde_json::from_slice(&b).unwrap();
            if legacy && v["msg"] == "connect" {
                server_send_ws(&mut ws.stream, 0x01, br#"{"msg":"connected","session":"s"}"#).await;
                continue;
            }
            let method = v["method"].as_str().unwrap().to_string();
            methods.push(method.clone());
            // A notification first: it must be skipped.
            let note = if legacy {
                json!({"msg": "changed", "collection": "core.get_jobs", "id": 1, "fields": {}})
            } else {
                json!({"jsonrpc": "2.0", "method": "collection_update", "params": {"msg": "changed"}})
            };
            server_send_ws(&mut ws.stream, 0x01, note.to_string().as_bytes()).await;
            let result = answer(&method, &v["params"]);
            let missing = result.get("__missing").is_some();
            let reply = match (legacy, missing) {
                (true, true) => {
                    json!({"msg": "result", "id": v["id"], "error": {"error": 2, "errname": "ENOMETHOD", "reason": "Method not found"}})
                }
                (true, false) => json!({"msg": "result", "id": v["id"], "result": result}),
                (false, true) => {
                    json!({"jsonrpc": "2.0", "id": v["id"], "error": {"code": -32601, "message": "Method does not exist"}})
                }
                (false, false) => json!({"jsonrpc": "2.0", "id": v["id"], "result": result}),
            };
            server_send_ws(&mut ws.stream, 0x01, reply.to_string().as_bytes()).await;
        }
        methods
    }

    fn fake_answers(method: &str, params: &Value) -> Value {
        match method {
            "auth.login_ex" => {
                assert_eq!(params[0]["mechanism"], "API_KEY_PLAIN");
                assert_eq!(params[0]["username"], "truenas_admin");
                json!({"response_type": "SUCCESS"})
            }
            "auth.login_with_api_key" => json!(true),
            "vm.query" => json!([{"id": 1, "name": "web", "status": {"state": "RUNNING"}, "devices": []}]),
            "app.query" => json!([{"name": "plex", "state": "STOPPED"}]),
            "app.stop" => json!(41),
            "core.get_jobs" => {
                assert_eq!(params, &json!([[["id", "=", 41]]]));
                json!([{"id": 41, "state": "SUCCESS", "result": null}])
            }
            _ => json!({"__missing": true}),
        }
    }

    async fn audit_pair(path: &str) -> (WsConn<tokio::net::TcpStream>, WsConn<tokio::net::TcpStream>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (peer, _) = listener.accept().await.unwrap();
        let host = addr.to_string();
        let (client, (_, _, server)) = tokio::join!(WsConn::connect(sock, path, &host, &[], None), accept_ws(peer));
        (client.unwrap(), server)
    }

    /// Drive the same resize, emulator and WebSocket path as a VM console.
    /// The peer is local. It has no guest OS and cannot establish the guest's TTY size.
    async fn audit_console(reject_second: bool) {
        let (api_ws, mut control) = audit_pair("/api/current").await;
        let (shell, mut peer) = audit_pair("/websocket/shell/").await;
        let mut api = Rpc::handshake(api_ws, Flavor::JsonRpc).await.unwrap();
        let (screen_tx, screen_rx) = flume::bounded(256);
        let (keys_tx, keys_rx) = flume::unbounded();
        let (resize_tx, resize_rx) = flume::unbounded();
        let initial = GridSize { cols: 80, rows: 24 };
        let mut session = Session::from_streams(
            initial,
            Box::new(ChanReader {
                rx: screen_rx,
                pending: Vec::new(),
            }),
            Box::new(ChanWriter(keys_tx)),
            Box::new(TermResizer(resize_tx)),
        );
        let link = session.link.clone();
        let client = tokio::spawn(async move {
            let mut size = initial;
            run_shell(
                shell, "sh-1", false, &mut api, &screen_tx, &keys_rx, &resize_rx, &mut size, &link,
            )
            .await
        });
        for (i, (cols, rows)) in [(80, 24), (112, 35), (65, 18), (132, 43)].into_iter().enumerate() {
            session.resize(GridSize { cols, rows }, 9, 18);
            let Some(WsMsg::Text(b)) = control.read_msg().await.unwrap() else {
                panic!("missing resize request")
            };
            let v: Value = serde_json::from_slice(&b).unwrap();
            assert_eq!(v["method"], "core.resize_shell");
            assert_eq!(v["params"], json!(["sh-1", cols, rows]));
            println!("TrueNAS resize {:?}", v["params"]);
            if reject_second && i == 1 {
                let err = json!({"jsonrpc":"2.0","id":v["id"],"error":{"code":-32001,"message":"resize denied","data":{"error":1,"reason":"resize denied"}}});
                server_send_ws(&mut control.stream, 0x01, err.to_string().as_bytes()).await;
                let start = tokio::time::Instant::now();
                while start.elapsed() < Duration::from_secs(1) {
                    if session.link.shell() == crate::session::ShellSize::Unavailable || client.is_finished() {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                let visible = session.link.shell() == crate::session::ShellSize::Unavailable;
                peer.write_close().await;
                let result = client.await.unwrap();
                assert!(
                    visible || result.is_err(),
                    "resize RPC refusal disappeared, screen={:?}, result={result:?}",
                    session.screen_text()
                );
                return;
            }
            let ok = json!({"jsonrpc":"2.0","id":v["id"],"result":null});
            server_send_ws(&mut control.stream, 0x01, ok.to_string().as_bytes()).await;
            // Ask for character dimensions, then move to the bottom right and request cursor position.
            for (query, expected) in [
                (b"\x1b[18t".as_slice(), format!("\x1b[8;{rows};{cols}t")),
                (b"\x1b[999;999H\x1b[6n".as_slice(), format!("\x1b[{rows};{cols}R")),
            ] {
                server_send_ws_bin(&mut peer.stream, query).await;
                let Some(WsMsg::Binary(answer)) = peer.read_msg().await.unwrap() else {
                    panic!("missing terminal reply")
                };
                println!("VT response {:?}", String::from_utf8_lossy(&answer));
                assert_eq!(answer, expected.as_bytes());
            }
            // The screen and API are independent sockets. Wait for the
            // acknowledgement before asserting what Session details reports.
            let expected = crate::session::ShellSize::Confirmed(GridSize { cols, rows });
            tokio::time::timeout(Duration::from_secs(1), async {
                while session.link.shell() != expected {
                    tokio::task::yield_now().await;
                }
            })
            .await
            .unwrap();
        }
        peer.write_close().await;
        client.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn audit_tests_console_size_roundtrip() {
        tokio::time::timeout(Duration::from_secs(5), audit_console(false))
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn audit_tests_resize_rejection_is_visible() {
        tokio::time::timeout(Duration::from_secs(5), audit_console(true))
            .await
            .unwrap();
    }

    #[test]
    fn audit_tests_restored_grid_matches_initial_layout() {
        let initial = GridSize { cols: 80, rows: 24 };
        let (tx, _rx) = flume::unbounded();
        let make = |snapshot: Option<&[u8]>| {
            Session::from_streams_with_snapshot(
                initial,
                Box::new(std::io::empty()),
                Box::new(std::io::sink()),
                Box::new(TermResizer(tx.clone())),
                snapshot,
            )
        };
        let mut previous = make(None);
        previous.resize(GridSize { cols: 48, rows: 12 }, 9, 18);
        previous.write_to_screen("saved output");
        let snapshot = previous.encode_snapshot().unwrap();
        let mut restored = make(Some(&snapshot));
        restored.resize(initial, 9, 18);
        assert!(restored.screen_text().contains("saved output"));
        assert_eq!(restored.size(), initial);
        let term = restored.term.lock().unwrap();
        assert_eq!((term.cols(), term.rows()), (initial.cols, initial.rows));
    }

    #[tokio::test]
    async fn audit_tests_disconnected_inventory_is_an_error() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (_, _, mut ws) = accept_ws(sock).await;
            assert!(matches!(ws.read_msg().await.unwrap(), Some(WsMsg::Text(_))));
            ws.write_close().await;
        });
        let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
        let ws = WsConn::connect(sock, "/api/current", &addr.to_string(), &[], None)
            .await
            .unwrap();
        let mut api = Rpc::handshake(ws, Flavor::JsonRpc).await.unwrap();
        let inventory = list_resources(&mut api).await;
        server.await.unwrap();
        assert!(inventory.is_err(), "closed WebSocket returned {inventory:?}");
    }

    #[test]
    fn json_rpc_and_legacy_api() {
        for legacy in [false, true] {
            runtime().block_on(async {
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                let server = tokio::spawn(serve_api(listener, legacy, fake_answers));
                let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
                let path = if legacy { "/websocket" } else { "/api/current" };
                let ws = WsConn::connect(sock, path, &addr.to_string(), &[], None).await.unwrap();
                let flavor = if legacy { Flavor::Legacy } else { Flavor::JsonRpc };
                let mut api = Rpc::handshake(ws, flavor).await.unwrap();
                assert!(matches!(
                    login(&mut api, TrueNasAuth::ApiKey, "truenas_admin", "1-abc")
                        .await
                        .unwrap(),
                    Login::Ok
                ));
                let (list, _) = list_resources(&mut api).await.unwrap();
                assert_eq!(list.len(), 2);
                assert_eq!((list[0].kind, list[0].name.as_str()), (ResourceKind::Vm, "web"));
                assert_eq!((list[1].kind, list[1].status.as_str()), (ResourceKind::App, "stopped"));
                // A job: its id, then its state.
                power(&mut api, &list[1], PowerAction::Stop).await.unwrap();
                drop(api);
                let methods = server.await.unwrap();
                let login_method = if legacy {
                    "auth.login_with_api_key"
                } else {
                    "auth.login_ex"
                };
                assert_eq!(
                    methods,
                    [
                        login_method,
                        "vm.query",
                        "virt.instance.query",
                        "container.query",
                        "app.query",
                        "app.stop",
                        "core.get_jobs"
                    ]
                );
            });
        }
    }

    #[test]
    fn web_shell_handshake_io_and_resize() {
        runtime().block_on(async {
            // The web shell.
            let shell_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let shell_addr = shell_l.local_addr().unwrap();
            let shell = tokio::spawn(async move {
                let (sock, _) = shell_l.accept().await.unwrap();
                let (req_line, _, mut ws) = accept_ws(sock).await;
                assert!(req_line.contains("/websocket/shell/"));
                let Some(WsMsg::Text(hello)) = ws.read_msg().await.unwrap() else {
                    panic!("expected the token");
                };
                let hello: Value = serde_json::from_slice(&hello).unwrap();
                assert_eq!(hello, json!({"token": "TOK", "options": {"vm_id": 7}}));
                server_send_ws(&mut ws.stream, 0x01, br#"{"msg":"connected","id":"sh-1"}"#).await;
                server_send_ws_bin(&mut ws.stream, b"login: ").await;
                // Keys come as binary frames (SCALE writes them as they are).
                let Some(WsMsg::Binary(typed)) = ws.read_msg().await.unwrap() else {
                    panic!("expected binary keys");
                };
                assert_eq!(typed, b"root\r");
                server_send_ws_bin(&mut ws.stream, b"root\r\n# ").await;
                // Clean WebSocket close frame before dropping the socket.
                server_send_ws(&mut ws.stream, 0x08, &[]).await;
                tokio::time::sleep(Duration::from_millis(50)).await;
            });
            // The API, which gets the resize.
            let api_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let api_addr = api_l.local_addr().unwrap();
            let api_srv = tokio::spawn(async move {
                let (sock, _) = api_l.accept().await.unwrap();
                let (_, _, mut ws) = accept_ws(sock).await;
                let Some(WsMsg::Text(b)) = ws.read_msg().await.unwrap() else {
                    panic!("expected a call");
                };
                let v: Value = serde_json::from_slice(&b).unwrap();
                assert_eq!(v["method"], "core.resize_shell");
                assert_eq!(v["params"], json!(["sh-1", 100, 30]));
                let reply = json!({"jsonrpc": "2.0", "id": v["id"], "result": null});
                server_send_ws(&mut ws.stream, 0x01, reply.to_string().as_bytes()).await;
                while let Ok(Some(_)) = ws.read_msg().await {}
            });

            let sock = tokio::net::TcpStream::connect(api_addr).await.unwrap();
            let ws = WsConn::connect(sock, "/api/current", &api_addr.to_string(), &[], None)
                .await
                .unwrap();
            let mut api = Rpc::handshake(ws, Flavor::JsonRpc).await.unwrap();
            let sock = tokio::net::TcpStream::connect(shell_addr).await.unwrap();
            let ws = WsConn::connect(sock, "/websocket/shell/", &shell_addr.to_string(), &[], None)
                .await
                .unwrap();
            let (ws, id) = shell_handshake(ws, "TOK", json!({"vm_id": 7})).await.unwrap();
            assert_eq!(id, "sh-1");

            let (screen_tx, screen_rx) = flume::bounded(32);
            let (keys_tx, keys_rx) = flume::unbounded();
            let (_resize_tx, resize_rx) = flume::unbounded();
            let link = crate::session::Link::default();
            let client = tokio::spawn(async move {
                let mut size = GridSize { cols: 100, rows: 30 };
                run_shell(
                    ws, &id, false, &mut api, &screen_tx, &keys_rx, &resize_rx, &mut size, &link,
                )
                .await
            });
            assert_eq!(screen_rx.recv_async().await.unwrap(), b"login: ");
            keys_tx.send(b"root\r".to_vec()).unwrap();
            assert_eq!(screen_rx.recv_async().await.unwrap(), b"root\r\n# ");
            shell.await.unwrap();
            client.await.unwrap().unwrap();
            api_srv.abort();
        });
    }

    #[test]
    fn web_shell_refusal_is_reported() {
        runtime().block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            tokio::spawn(async move {
                let (sock, _) = l.accept().await.unwrap();
                let (_, _, mut ws) = accept_ws(sock).await;
                let _ = ws.read_msg().await;
                server_send_ws(
                    &mut ws.stream,
                    0x01,
                    br#"{"msg":"failed","error":{"error":207,"reason":"Invalid token"}}"#,
                )
                .await;
            });
            let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            let ws = WsConn::connect(sock, "/websocket/shell/", &addr.to_string(), &[], None)
                .await
                .unwrap();
            let Err(e) = shell_handshake(ws, "BAD", json!({})).await else {
                panic!("expected a refusal");
            };
            assert!(format!("{e:#}").contains("Invalid token"));
        });
    }
}
