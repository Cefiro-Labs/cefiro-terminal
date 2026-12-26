//! TrueNAS integration: a live dashboard of a TrueNAS server and direct
//! console sessions to what it runs — the serial console and the SPICE and
//! VNC displays of its VMs, a shell in its containers (Incus in 25.04/25.10, LXC from 27) and
//! app containers (Docker), and the system shell of the host itself.
//!
//! Talks to the TrueNAS middleware over a WebSocket: JSON-RPC 2.0 at
//! `/api/current` (25.04 and later) or the older `/websocket` protocol
//! (24.10 and CORE). Text consoles go through the web shell at
//! `/websocket/shell` with a single-use token, resized through the API.
//!
//! A display is reached on the port TrueNAS opens for it (at the server's
//! address, then at the one it listens on: [`display_hosts`]) or
//! through its web display, a WebSocket on the API's address that takes the
//! gateway too ([`Display::web`]). SPICE goes through the web display when it
//! is on, because it encrypts; VNC only when it listens on the server's
//! loopback alone. The password comes with the display, and is asked for only
//! if the account may not see it. With the console in `Auto`, one that can't
//! be opened gives way to the next. A console that reconnects by itself
//! doesn't start or resume its machine. The logs of an app's
//! container follow `app.container_log_follow` (read-only, [`run_logs`]).
//!
//! The dashboard stays live on one connection ([`watch`]): it subscribes to
//! the events of its lists (`core.subscribe`, or `sub` in the older
//! protocol), reads again only what changed, and everything after a
//! reconnection or when more events came at once than it keeps; servers or
//! accounts without events are refreshed by hand.
//!
//! Signs in
//! with an API key or a user and password (with a one-time code when 2FA is
//! on), goes through Cefiro Terminal gateways (VPN, SSH jump, proxy), and pins
//! self-signed certificates Trust-On-First-Use per gateway in
//! `~/.config/cefiro-terminal/truenas_known_hosts`. A console never forgets a
//! saved secret that the server turns down: it asks for another, and only one
//! that works replaces it.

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
    Attempt, BoxStream, Refused, Service, UpgradeRefused, Wake, WsConn, WsMsg, WsNext, ask, host_header, next_typed,
    open_checked, retry_countdown, short_text,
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
    /// The VM's VNC or SPICE display, else its serial console.
    #[default]
    Auto,
    /// The VNC display.
    Vnc,
    /// The SPICE display.
    Spice,
    /// The serial console (text).
    Serial,
    /// The live log of an app container (`service`: its id), read-only.
    /// Opened from the dashboard; not offered for profiles.
    Logs,
}

impl ConsoleKind {
    pub const ALL: [ConsoleKind; 4] = [
        ConsoleKind::Auto,
        ConsoleKind::Spice,
        ConsoleKind::Vnc,
        ConsoleKind::Serial,
    ];

    pub fn label(self) -> &'static str {
        match self {
            ConsoleKind::Auto => tr!("Auto (adaptive)"),
            ConsoleKind::Vnc => "VNC",
            ConsoleKind::Spice => "SPICE",
            ConsoleKind::Serial => tr!("Serial console"),
            ConsoleKind::Logs => tr!("Container logs"),
        }
    }

    pub fn short(self) -> &'static str {
        match self {
            ConsoleKind::Auto => "auto",
            ConsoleKind::Vnc => "vnc",
            ConsoleKind::Spice => "spice",
            ConsoleKind::Serial => "serial",
            ConsoleKind::Logs => "logs",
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
    /// Display & input options for VNC and SPICE sessions.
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

/// A display of a VM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Display {
    pub kind: DisplayKind,
    pub port: u16,
    /// The one address it listens on; `None` = all of them.
    pub bind: Option<String>,
    /// Known only to admins (others get it masked).
    pub password: Option<String>,
    /// It has a password (perhaps masked).
    pub password_set: bool,
    /// TrueNAS's web display is on: its WebSocket proxy on the API's address
    /// reaches a display that only listens on loopback.
    pub web: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayKind {
    Vnc,
    Spice,
}

impl DisplayKind {
    pub fn label(self) -> &'static str {
        match self {
            DisplayKind::Vnc => "VNC",
            DisplayKind::Spice => "SPICE",
        }
    }
}

impl Display {
    /// The address, if only the server itself reaches it.
    fn loopback(&self) -> Option<&str> {
        self.bind.as_deref().filter(|b| is_loopback(b))
    }

    /// Whether Cefiro Terminal can get to it.
    fn reachable(&self) -> bool {
        self.web || self.loopback().is_none()
    }

    /// It is opened through the web display before trying its own port.
    fn web_first(&self) -> bool {
        self.web && (self.kind == DisplayKind::Spice || self.loopback().is_some())
    }

    /// Where it is, in a few words.
    fn place(&self) -> String {
        let kind = self.kind.label();
        match self.loopback() {
            Some(b) if !self.web => tr!("{kind} only on {bind}", kind = kind, bind = b),
            _ if self.web_first() => tr!("{kind} through the web display", kind = kind),
            _ => format!("{kind} :{}", self.port),
        }
    }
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
    /// A VM's display.
    Display(DisplayKind),
    /// A text console: a VM's serial console, or a shell.
    Text,
}

impl ResolvedConsole {
    pub fn as_kind(self) -> ConsoleKind {
        match self {
            ResolvedConsole::Display(DisplayKind::Vnc) => ConsoleKind::Vnc,
            ResolvedConsole::Display(DisplayKind::Spice) => ConsoleKind::Spice,
            ResolvedConsole::Text => ConsoleKind::Serial,
        }
    }
}

/// What can be opened on a VM, container, app or the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleProbe {
    pub compatible: bool,
    /// All of them, the one `Auto` opens first.
    pub consoles: Vec<ResolvedConsole>,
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
    /// VNC before SPICE.
    pub displays: Vec<Display>,
    /// App containers (Compose services) while the app runs.
    pub containers: Vec<AppContainer>,
    pub api: Api,
}

impl TrueNasResource {
    pub fn running(&self) -> bool {
        self.status == "running"
    }

    /// A VM TrueNAS calls suspended, shown as paused: resumed rather than started.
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
            "stopping" | "aborting" if self.kind == ResourceKind::App => tr!("Stopping…"),
            "stopping" | "aborting" => tr!("Shutting down…"),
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

    pub fn display(&self, kind: DisplayKind) -> Option<&Display> {
        self.displays.iter().find(|d| d.kind == kind)
    }

    /// What Cefiro Terminal can open on it.
    pub fn probe(&self) -> ConsoleProbe {
        let shell = |detail: String| ConsoleProbe {
            compatible: true,
            consoles: vec![ResolvedConsole::Text],
            badge: "Shell",
            detail,
        };
        match self.kind {
            ResourceKind::Host => shell(tr!("TrueNAS system shell").into()),
            ResourceKind::Container => shell(self.detail.clone()),
            ResourceKind::App => {
                if self.running() && self.containers.is_empty() {
                    ConsoleProbe {
                        compatible: false,
                        consoles: Vec::new(),
                        badge: tr!("No containers"),
                        detail: tr!("The app has no running containers.").into(),
                    }
                } else {
                    let n = self.containers.len();
                    shell(if n > 1 {
                        tr!("{n} containers", n = n)
                    } else {
                        self.detail.clone()
                    })
                }
            }
            ResourceKind::Vm => {
                let shown = |kind| self.display(kind).is_some_and(Display::reachable);
                let (vnc, spice) = (shown(DisplayKind::Vnc), shown(DisplayKind::Spice));
                let consoles = [(vnc, DisplayKind::Vnc), (spice, DisplayKind::Spice)]
                    .into_iter()
                    .filter_map(|(shown, kind)| shown.then_some(ResolvedConsole::Display(kind)))
                    .chain([ResolvedConsole::Text])
                    .collect();
                let places: Vec<String> = self.displays.iter().map(Display::place).collect();
                ConsoleProbe {
                    compatible: true,
                    consoles,
                    badge: match (vnc, spice) {
                        (true, true) => "VNC · SPICE · Serial",
                        (true, false) => "VNC · Serial",
                        (false, true) => "SPICE · Serial",
                        (false, false) => "Serial",
                    },
                    detail: if places.is_empty() {
                        tr!("No display").into()
                    } else {
                        places.join(", ")
                    },
                }
            }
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
/// enter either one of its displays or a text console.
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
    let backlog = keys_tx.downgrade();
    let (resize_tx, resize_rx) = flume::unbounded::<GridSize>();
    // A display has no text to restore; logs are read again from their tail.
    let snap = (!matches!(
        target.console,
        ConsoleKind::Vnc | ConsoleKind::Spice | ConsoleKind::Logs
    ))
    .then_some(snapshot)
    .flatten();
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
                Err(e) => Err(anyhow!("{}", tr!("internal TrueNAS connection error: {e}", e = e))),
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
            // Nor take a display back from whoever opened it.
            let settled = e.is::<Refused>() || e.is::<crate::spice::Unfit>() || e.is::<crate::spice::Ended>();
            let may_retry = !settled && (up_for.is_some() || !tty.retries_held());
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
        .unwrap_or("TrueNAS error");
    RpcError {
        code: v.get("code").and_then(Value::as_i64),
        errname: data.get("errname").and_then(Value::as_str).map(String::from),
        reason: short_text(reason),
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
    /// Route, host and port it reached (`known_hosts` key); empty in tests
    /// that build it by hand. With the version, keys [`MISSING`].
    route: String,
    version: String,
    /// Subscription events that arrived while waiting for an answer, kept
    /// for the live dashboard (`None`: dropped, as anywhere else).
    events: Option<Vec<Value>>,
    /// Some of them didn't fit ([`MAX_STASHED_EVENTS`]): what they said is
    /// only known by reading everything again.
    events_lost: bool,
}

/// Methods a server version doesn't have, per route and version, so a
/// refresh doesn't ask for them again (`vm.query` on 25.04.0,
/// `container.query` before 27…).
static MISSING: std::sync::LazyLock<
    std::sync::Mutex<std::collections::HashMap<String, std::collections::HashSet<String>>>,
> = std::sync::LazyLock::new(Default::default);

/// Events kept while a call waits. Those beyond are dropped and noted
/// ([`Rpc::events_lost`]), and the dashboard reads everything again.
const MAX_STASHED_EVENTS: usize = 4096;

/// What a subscription event says happened to an item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Change {
    Added,
    Changed,
    Removed,
}

/// A subscription event: `collection_update` and `notify_unsubscribed` in
/// JSON-RPC; `added`/`changed`/`removed` and `nosub` in the older protocol.
#[derive(Debug, Clone, PartialEq)]
enum Event {
    Item {
        collection: String,
        change: Change,
        id: Value,
        fields: Value,
    },
    /// A subscription was refused or ended (`sub`: its id, older protocol).
    Ended {
        collection: Option<String>,
        sub: Option<String>,
        reason: String,
    },
}

impl Event {
    fn of(v: &Value) -> Option<Event> {
        let (msg, body) = match v.get("method").and_then(Value::as_str) {
            Some("collection_update") => {
                let p = v.get("params")?;
                (p.get("msg").and_then(Value::as_str)?, p)
            }
            Some("notify_unsubscribed") => {
                let p = v.get("params").unwrap_or(&Value::Null);
                return Some(Event::Ended {
                    collection: p.get("collection").and_then(Value::as_str).map(String::from),
                    sub: None,
                    reason: p
                        .get("error")
                        .filter(|e| !e.is_null())
                        .map(|e| rpc_error(e).reason)
                        .unwrap_or_default(),
                });
            }
            Some(_) => return None,
            None => (v.get("msg").and_then(Value::as_str)?, v),
        };
        let change = match msg {
            "added" => Change::Added,
            "changed" => Change::Changed,
            "removed" => Change::Removed,
            "nosub" => {
                return Some(Event::Ended {
                    collection: None,
                    sub: v.get("id").and_then(Value::as_str).map(String::from),
                    reason: v
                        .get("error")
                        .filter(|e| !e.is_null())
                        .map(|e| rpc_error(e).reason)
                        .unwrap_or_default(),
                });
            }
            _ => return None,
        };
        Some(Event::Item {
            collection: body.get("collection").and_then(Value::as_str)?.to_string(),
            change,
            id: body.get("id").cloned().unwrap_or(Value::Null),
            fields: body.get("fields").cloned().unwrap_or(Value::Null),
        })
    }
}

/// An id as the dashboard keys it (`7`, `plex`).
fn id_text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> Rpc<S> {
    /// The protocol's opening handshake (only the older one has one).
    async fn handshake(ws: WsConn<S>, flavor: Flavor) -> Result<Self> {
        let mut rpc = Rpc {
            ws,
            flavor,
            next_id: 0,
            major: None,
            route: String::new(),
            version: String::new(),
            events: None,
            events_lost: false,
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
        self.set_version(&v);
        v
    }

    fn set_version(&mut self, v: &str) {
        self.major = major_version(v);
        self.version = v.trim().to_string();
    }

    /// The [`MISSING`] key of this server, once its version is known.
    fn missing_key(&self) -> Option<String> {
        (!self.route.is_empty() && !self.version.is_empty()).then(|| format!("{}|{}", self.route, self.version))
    }

    /// This server's version is known to lack `method`.
    fn known_missing(&self, method: &str) -> bool {
        self.missing_key().is_some_and(|k| {
            MISSING
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .get(&k)
                .is_some_and(|m| m.contains(method))
        })
    }

    /// Subscribe to the events `names`, all at once; for each, its
    /// subscription id. JSON-RPC answers whether it took; the older protocol
    /// says only when it doesn't (a later `nosub` for the id returned).
    async fn subscribe(&mut self, names: &[&str]) -> Result<Vec<std::result::Result<String, RpcError>>> {
        match self.flavor {
            Flavor::JsonRpc => {
                let calls = names.iter().map(|n| ("core.subscribe", json!([n]))).collect();
                let answers = self.call_many(calls).await?;
                Ok(answers.into_iter().map(|r| r.map(|id| id_text(&id))).collect())
            }
            Flavor::Legacy => {
                let mut ids = Vec::with_capacity(names.len());
                for name in names {
                    self.next_id += 1;
                    let id = format!("sub-{}", self.next_id);
                    self.ws
                        .write_text(&json!({"msg": "sub", "id": id, "name": name}).to_string())
                        .await?;
                    ids.push(Ok(id));
                }
                Ok(ids)
            }
        }
    }

    fn note_missing(&self, method: &str) {
        if let Some(k) = self.missing_key() {
            let mut map = MISSING.lock().unwrap_or_else(|e| e.into_inner());
            if map.len() >= 256 {
                map.clear();
            }
            map.entry(k).or_default().insert(method.to_string());
        }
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

    /// Call `method` and wait for its answer (other messages are skipped,
    /// or kept in `events` for the live dashboard).
    async fn call(&mut self, method: &str, params: Value) -> Result<Value> {
        let answer = self.call_many(vec![(method, params)]).await?.pop();
        answer.ok_or_else(|| anyhow!("{method}"))?.map_err(anyhow::Error::from)
    }

    /// Send several calls at once and wait for all their answers, in the
    /// order of `calls`: one round trip instead of one each. `Err` only when
    /// the connection fails.
    async fn call_many(&mut self, calls: Vec<(&str, Value)>) -> Result<Vec<std::result::Result<Value, RpcError>>> {
        let deadline = tokio::time::Instant::now() + CALL_TIMEOUT;
        let mut ids = Vec::with_capacity(calls.len());
        for (method, params) in calls {
            ids.push(self.send(method, params).await?);
        }
        let mut answers: Vec<_> = ids.iter().map(|_| None).collect();
        while answers.iter().any(Option::is_none) {
            let v = self.next_json_before(deadline).await?;
            if let Some((i, r)) = ids
                .iter()
                .enumerate()
                .find_map(|(i, id)| self.answer(&v, *id).map(|r| (i, r)))
            {
                answers[i] = Some(r);
            } else if let Some(events) = &mut self.events
                && Event::of(&v).is_some()
            {
                if events.len() < MAX_STASHED_EVENTS {
                    events.push(v);
                } else {
                    self.events_lost = true;
                }
            }
        }
        Ok(answers.into_iter().flatten().collect())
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

type ApiConn = Rpc<BoxStream>;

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
        let stream = open_checked(&SERVICE, gateway, host, port, user, tty).await?;
        match WsConn::connect(stream, path, &hh, &[], None).await {
            Ok(ws) => {
                let mut api = Rpc::handshake(ws, flavor).await?;
                api.route = id.clone();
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
    let refused = || Refused(tr!("TrueNAS rejected the one-time code.").into()).into();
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
        "DENIED" => Err(Refused(tr!("This TrueNAS account isn't allowed to use the API.").into()).into()),
        "REDIRECT" => bail!(
            "{}",
            tr!("This TrueNAS is the standby controller; connect to the active one.")
        ),
        other => bail!("{}", tr!("TrueNAS sign-in failed ({what}).", what = other)),
    }
}

/// Sign in for a session, asking in the terminal for what's missing (the
/// secret if none is saved, a one-time code). A saved secret that TrueNAS
/// turns down is asked for again, and stays in the Keychain until one that
/// works replaces it. Returns a secret typed now, to save in the Keychain
/// once it proved right.
async fn login_interactive(target: &TrueNasTarget, api: &mut ApiConn, tty: &Tty) -> Result<Option<String>> {
    let saved = crate::keychain::get_async(target.keychain_id.clone()).await;
    let user = target.user.trim();
    if user.is_empty() && target.auth == TrueNasAuth::Password {
        bail!("{}", tr!("The TrueNAS user is missing."));
    }
    // As it is sent: a pasted API key may bring spaces around it.
    let sent = |secret: String| match target.auth {
        TrueNasAuth::ApiKey => secret.trim().to_string(),
        TrueNasAuth::Password => secret,
    };
    let mut signed_in = None;
    if let Some(secret) = saved.filter(|s| !s.is_empty()).map(&sent) {
        match login(api, target.auth, user, &secret).await {
            Ok(step) => signed_in = Some((step, secret, None)),
            // Kept: the server may be the one that is wrong (a directory
            // that is down or an account locked for a while answers the
            // same). One that works replaces it.
            Err(e) if e.is::<Rejected>() => tty.error(&e.to_string()),
            Err(e) => return Err(e),
        }
    }
    let (step, secret, newly_typed) = match signed_in {
        Some(done) => done,
        None => {
            let who = if user.is_empty() {
                target.host.clone()
            } else {
                format!("{user}@{}", target.host)
            };
            let prompt = match target.auth {
                TrueNasAuth::ApiKey => tr!("TrueNAS API key for {}: ", who),
                TrueNasAuth::Password => tr!("Password for {} on {}: ", user, target.host),
            };
            let typed = ask(tty, &prompt, false).await?;
            let secret = sent(typed.clone());
            let step = login(api, target.auth, user, &secret)
                .await
                .map_err(|e| match e.downcast::<Rejected>() {
                    Ok(Rejected(why)) => Refused(why).into(),
                    Err(e) => e,
                })?;
            (step, secret, Some(typed))
        }
    };
    if let Login::NeedsOtp = step {
        let code = ask(tty, tr!("TrueNAS one-time code (2FA): "), true).await?;
        login_otp(api, user, &secret, &code).await?;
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

/// The displays of a VM, from its devices (`dtype` `DISPLAY` inside the
/// attributes from 25.04.2, beside them before; `VNC` in CORE).
fn vm_displays(devices: &[Value]) -> Vec<Display> {
    let mut displays: Vec<Display> = devices.iter().filter_map(vm_display).collect();
    displays.sort_by_key(|d| d.kind != DisplayKind::Vnc);
    displays
}

fn vm_display(d: &Value) -> Option<Display> {
    let a = d.get("attributes").cloned().unwrap_or(Value::Null);
    let dtype = a.get("dtype").or_else(|| d.get("dtype")).and_then(Value::as_str)?;
    let kind = match (dtype, str_of(&a, "type").to_ascii_uppercase().as_str()) {
        ("DISPLAY", "SPICE") => DisplayKind::Spice,
        ("DISPLAY", "VNC") | ("VNC", _) => DisplayKind::Vnc,
        _ => return None,
    };
    let port = a
        .get("port")
        .or_else(|| a.get("vnc_port"))
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0)?;
    let bind = a
        .get("bind")
        .or_else(|| a.get("vnc_bind"))
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|b| !b.is_empty() && !matches!(*b, "0.0.0.0" | "::" | "[::]"))
        .map(String::from);
    let (password, set) = clear_password(a.get("password").or_else(|| a.get("vnc_password")));
    Some(Display {
        kind,
        port,
        bind,
        password,
        password_set: set || a.get("password_configured").and_then(Value::as_bool) == Some(true),
        web: a
            .get("web")
            .or_else(|| a.get("vnc_web"))
            .is_some_and(|w| w.as_bool() == Some(true)),
    })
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
        displays: vm_displays(&devices),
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
    let vnc = v
        .get("vnc_port")
        .and_then(Value::as_u64)
        .and_then(|p| u16::try_from(p).ok())
        .filter(|p| *p > 0 && kind == ResourceKind::Vm && v.get("vnc_enabled").and_then(Value::as_bool) == Some(true))
        .map(|port| {
            let (password, password_set) = clear_password(v.get("vnc_password"));
            Display {
                kind: DisplayKind::Vnc,
                port,
                bind: None,
                password,
                password_set,
                web: false,
            }
        });
    Some(TrueNasResource {
        kind,
        id,
        name,
        status: status_of(v),
        cpus: cpu_count(v.get("cpu")),
        // Bytes.
        memory: v.get("memory").and_then(Value::as_u64),
        detail,
        displays: vnc.into_iter().collect(),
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
        displays: Vec::new(),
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
        displays: Vec::new(),
        containers,
        api: Api::App,
    })
}

type Parse = fn(&Value) -> Option<TrueNasResource>;

/// The lists of what a server runs: the method (and its events), the API
/// it belongs to, and how to read its items.
const LISTS: [(&str, Api, Parse); 4] = [
    ("vm.query", Api::Vm, parse_vm),
    ("virt.instance.query", Api::Virt, parse_instance),
    ("container.query", Api::Container, parse_container),
    ("app.query", Api::App, parse_app),
];

/// The order the dashboard lists things in: by type, then name.
pub fn sort_resources(list: &mut [TrueNasResource]) {
    list.sort_by(|a, b| {
        a.kind
            .cmp(&b.kind)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
    });
}

/// Unsupported services are expected across releases. Report unavailable
/// services separately from an empty list and abort on a lost API session.
async fn list_resources<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
) -> Result<(Vec<TrueNasResource>, Vec<String>)> {
    list_answered(api).await.map(|(out, unavailable, _)| (out, unavailable))
}

/// Like [`list_resources`], with the lists that answered.
async fn list_answered<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
) -> Result<(Vec<TrueNasResource>, Vec<String>, Vec<&'static str>)> {
    let mut out = Vec::new();
    let mut unavailable = vec![];
    let mut first_error = None;
    let mut answered = Vec::new();
    let asked: Vec<_> = LISTS
        .into_iter()
        .filter(|(method, ..)| !api.known_missing(method))
        .collect();
    let calls = asked.iter().map(|(method, ..)| (*method, json!([]))).collect();
    let answers = api.call_many(calls).await?;
    for ((method, _, parse), answer) in asked.into_iter().zip(answers) {
        match answer {
            Ok(v) => {
                out.extend(
                    v.as_array()
                        .ok_or_else(|| anyhow!("{}", tr!("Invalid inventory response.")))?
                        .iter()
                        .filter_map(parse),
                );
                answered.push(method);
            }
            Err(e) if e.no_such_method() => api.note_missing(method),
            Err(e) if e.not_authenticated() => return Err(e.into()),
            Err(e) => {
                unavailable.push(method.to_string());
                first_error.get_or_insert(e);
            }
        }
    }
    if answered.is_empty()
        && let Some(e) = first_error
    {
        return Err(e.into());
    }
    sort_resources(&mut out);
    Ok((out, unavailable, answered))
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
    let (method, parse): (&str, Parse) = match res.api {
        Api::Vm => ("vm.query", parse_vm),
        Api::Virt => ("virt.instance.query", parse_instance),
        Api::Container => ("container.query", parse_container),
        Api::App => ("app.query", parse_app),
    };
    let find = |v: Value| -> Result<Option<TrueNasResource>> {
        Ok(v.as_array()
            .ok_or_else(|| anyhow!("{}", tr!("Invalid inventory response.")))?
            .iter()
            .filter_map(parse)
            .find(|r| r.api == res.api && r.kind == res.kind && r.id == res.id))
    };
    // Only this one; the whole list for a version that doesn't take the
    // filter, or that finds nothing with it.
    let id = match res.api {
        Api::Vm | Api::Container => res.id.parse::<u64>().map_or_else(|_| json!(res.id), |n| json!(n)),
        Api::Virt | Api::App => json!(res.id),
    };
    match api.call(method, json!([[["id", "in", [id]]]])).await {
        Ok(v) => {
            if let Some(found) = find(v)? {
                return Ok(Some(found));
            }
        }
        Err(e) if e.downcast_ref::<RpcError>().is_some_and(|e| !e.not_authenticated()) => {}
        Err(e) => return Err(e),
    }
    find(api.call(method, json!([])).await?)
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

/// [`wait_running`] for a console. `told`: this attempt told the machine to
/// start; one that then doesn't get to run is a refusal, like a start that
/// TrueNAS turns down: the pane says so and waits for the user.
async fn wait_started<S: AsyncRead + AsyncWrite + Unpin>(
    api: &mut Rpc<S>,
    res: &TrueNasResource,
    timeout: Duration,
    input: Option<&flume::Receiver<Input>>,
    told: bool,
) -> Result<Option<TrueNasResource>> {
    match wait_running(api, res, timeout, input).await {
        Err(e) if told => Err(Refused(format!("{e:#}")).into()),
        waited => waited,
    }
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

/// The consoles to open on `res` (`None` = host shell): each one only if the
/// one before can't be opened.
fn resolve_consoles(target: &TrueNasTarget, res: Option<&TrueNasResource>) -> Result<Vec<ResolvedConsole>> {
    let Some(res) = res.filter(|r| r.kind == ResourceKind::Vm) else {
        return Ok(vec![ResolvedConsole::Text]);
    };
    let kind = match target.console {
        ConsoleKind::Auto => return Ok(res.probe().consoles),
        ConsoleKind::Serial | ConsoleKind::Logs => return Ok(vec![ResolvedConsole::Text]),
        ConsoleKind::Vnc => DisplayKind::Vnc,
        ConsoleKind::Spice => DisplayKind::Spice,
    };
    if res.display(kind).is_none() {
        bail!("{}", tr!("“{}” has no {kind} display.", res.name, kind = kind.label()));
    }
    Ok(vec![ResolvedConsole::Display(kind)])
}

/// A loopback address (TrueNAS's default for a display's `bind`).
fn is_loopback(addr: &str) -> bool {
    let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
    a.eq_ignore_ascii_case("localhost") || a.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Where to look for a display: the server's address, the one the profile
/// names and whose certificate was checked (and the only one that works
/// behind NAT), and then the IP address the display listens on, when it is a
/// single one and nothing answered at the server's. In that order: seen from
/// this Mac's network, the display's own address may be another machine.
fn display_hosts(bind: Option<&str>, host: &str) -> Vec<String> {
    let host = host.trim();
    let own = bind.map(str::trim).filter(|b| {
        let ip = b.trim_start_matches('[').trim_end_matches(']');
        ip.parse::<std::net::IpAddr>().is_ok() && !b.eq_ignore_ascii_case(host)
    });
    [host].into_iter().chain(own).map(String::from).collect()
}

/// A [`ListError`] as a console session reports it.
fn list_err(e: ListError) -> anyhow::Error {
    match e {
        ListError::Other(m) => anyhow!("{m}"),
        ListError::Rejected(m) => Refused(m).into(),
        ListError::UntrustedCert { key_id, .. } => {
            Refused(tr!("TrueNAS TLS certificate mismatch ({id})", id = key_id)).into()
        }
    }
}

/// What to say of a display that only the server itself reaches.
fn unreachable_display(res: &TrueNasResource, d: &Display) -> String {
    let bind = d.bind.as_deref().unwrap_or_default();
    match d.kind {
        DisplayKind::Spice => tr!(
            "The SPICE display of “{}” only listens on {bind}; in TrueNAS, turn on its web display, or set its bind address to one this Mac can reach (or 0.0.0.0).",
            res.name,
            bind = bind
        ),
        // TrueNAS has no web display for it.
        DisplayKind::Vnc => tr!(
            "The VNC display of “{}” only listens on {bind}; in TrueNAS, set its bind address to one this Mac can reach (or 0.0.0.0), or use a SPICE display.",
            res.name,
            bind = bind
        ),
    }
}

/// What to warn of before opening display `kind` on its own port at `host`,
/// where nothing encrypts it: all the way, or from the gateway on. Nothing
/// for a loopback address, which no network carries.
fn unencrypted_warning(kind: DisplayKind, host: &str, gateway: Option<&crate::gateway::Gateway>) -> Option<String> {
    if is_loopback(host) {
        return None;
    }
    Some(match gateway {
        Some(gw) => tr!(
            "Warning: {kind} doesn't encrypt traffic. From the gateway “{}” to the server it travels in the clear.",
            gw.name,
            kind = kind.label()
        ),
        None => tr!(
            "Warning: {kind} doesn't encrypt screen or keyboard traffic. Use an SSH tunnel on untrusted networks.",
            kind = kind.label()
        ),
    })
}

/// Connect to the port of display `d`: on the server's address, then the one
/// it listens on ([`display_hosts`]), through the gateway when there is one.
/// Returns the address that worked too.
async fn open_port(
    target: &TrueNasTarget,
    res: &TrueNasResource,
    d: &Display,
    tty: &Tty,
) -> Result<(String, BoxStream)> {
    let gw = target.gateway.as_ref();
    let mut hosts = display_hosts(d.bind.as_deref(), &target.host).into_iter();
    let mut host = hosts.next().unwrap_or_default();
    let mut warned = false;
    loop {
        if !warned && let Some(warning) = unencrypted_warning(d.kind, &host, gw) {
            tty.info(&warning);
            warned = true;
        }
        tty.info(&tr!(
            "Opening the {kind} display of “{}” ({}:{})…",
            res.name,
            host,
            d.port,
            kind = d.kind.label()
        ));
        match (
            crate::web::connect_tcp(gw, &host, d.port, &target.user, Some(tty)).await,
            hosts.next(),
        ) {
            (Ok(s), _) => return Ok((host, Box::new(s))),
            (Err(e), None) => return Err(e),
            (Err(e), Some(next)) => {
                tty.info(&tr!("Couldn't connect to {}: {}", host, format!("{e:#}")));
                host = next;
            }
        }
    }
}

/// The WebSocket path of TrueNAS's web display page at `uri` (noVNC, spice): its
/// `path` parameter, else `websockify` beside the page.
fn display_ws_path(uri: &str) -> Option<String> {
    let rest = match uri.strip_prefix("https://") {
        Some(r) => &r[r.find('/')?..],
        None => uri,
    };
    let (page, query) = rest.split_once('?').unwrap_or((rest, ""));
    let decoded = |v: &str| -> Option<String> {
        let mut out = Vec::new();
        let mut it = v.bytes();
        while let Some(b) = it.next() {
            match b {
                b'%' => {
                    let hex = [it.next()?, it.next()?];
                    out.push(u8::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?);
                }
                b'+' => out.push(b' '),
                b => out.push(b),
            }
        }
        String::from_utf8(out).ok()
    };
    let path = match query.split('&').find_map(|kv| kv.strip_prefix("path=")) {
        Some(p) => {
            let p = decoded(p)?;
            if p.starts_with('/') { p } else { format!("/{p}") }
        }
        None => format!("{}websockify", &page[..page.rfind('/')? + 1]),
    };
    (path.starts_with('/') && !path.starts_with("//") && !path.bytes().any(|b| b <= 0x20 || b == 0x7f)).then_some(path)
}

/// How a display is reached.
enum Route {
    /// TrueNAS's web display: the WebSocket its page uses, on the API's
    /// address (through the gateway), so a display that only listens on the
    /// server's loopback is reached too.
    Web { path: String, port: u16 },
    /// Its own port.
    Port { host: String, port: u16 },
}

impl Route {
    /// The web display of the `kind` display of `res`.
    async fn web(api: &mut ApiConn, target: &TrueNasTarget, res: &TrueNasResource, kind: DisplayKind) -> Result<Route> {
        let id: u64 = res.id.parse().map_err(|_| anyhow!("VM id {}", res.id))?;
        let hh = host_header(&target.host, target.port);
        let v = api
            .call("vm.get_display_web_uri", json!([id, hh, {"protocol": "HTTPS"}]))
            .await?;
        let uri = web_uri_from(&v, &hh, kind).map_err(list_err)?;
        Ok(Route::Web {
            path: display_ws_path(&uri)
                .ok_or_else(|| anyhow!("{}", tr!("TrueNAS returned an untrusted display address.")))?,
            port: display_uri_port(&uri, target.port),
        })
    }

    /// Connect once more.
    async fn open(&self, target: &TrueNasTarget, tty: &Tty) -> Result<BoxStream> {
        let (gw, user) = (target.gateway.as_ref(), &target.user);
        match self {
            Route::Web { path, port } => {
                let stream = open_checked(&SERVICE, gw, &target.host, *port, user, Some(tty))
                    .await
                    .map_err(list_err)?;
                let hh = host_header(&target.host, *port);
                let ws = WsConn::connect(stream, path, &hh, &[], Some("binary")).await?;
                Ok(Box::new(crate::web::ws_into_byte_stream(ws)))
            }
            Route::Port { host, port } => {
                let s = crate::web::connect_tcp(gw, host, *port, user, Some(tty)).await?;
                Ok(Box::new(s))
            }
        }
    }
}

/// Why a display that goes through `gw` ended: the gateway may be what did.
async fn ended_through(gw: &crate::gateway::Gateway, tty: &Tty) -> anyhow::Error {
    use crate::gateway::GatewayKind;
    use crate::vmd::{TunnelState, state};
    let hops = gw.hops();
    let vpn_down = |g: &&crate::gateway::Gateway| g.kind.in_vm() && state(&g.id) != TunnelState::Up;
    if tty.lost_a_tunnel().await || hops.iter().any(vpn_down) {
        return anyhow!("{}", tr!("The connection to the gateway was lost."));
    }
    // An SSH one is still there; the others can't be told.
    let gateway = hops.iter().any(|g| !matches!(g.kind, GatewayKind::Ssh { .. }));
    crate::spice::Ended { gateway }.into()
}

/// A display ready to be shown.
enum OpenDisplay {
    Vnc(BoxStream, Option<String>),
    Spice(Box<crate::spice::Opened>),
}

/// Times a refused password is asked for.
const PASSWORD_TRIES: u32 = 3;

/// Open display `d` of `res`, through the web display or on its port.
async fn open_display(
    api: &mut ApiConn,
    target: &TrueNasTarget,
    res: &TrueNasResource,
    d: &Display,
    tty: &Tty,
) -> Result<OpenDisplay> {
    if !d.reachable() {
        bail!("{}", unreachable_display(res, d));
    }
    let kind = d.kind.label();
    let ask_password = || async { ask(tty, &tr!("{kind} password of “{}”: ", res.name, kind = kind), false).await };
    // Before opening it: nothing sits waiting for someone to type.
    let mut password = match &d.password {
        Some(p) => Some(p.clone()),
        None if d.password_set => Some(ask_password().await?),
        None => None,
    };
    let (route, stream) = if d.web_first() {
        tty.info(&tr!(
            "Opening the {kind} display of “{}” through TrueNAS's web display…",
            res.name,
            kind = kind
        ));
        let web = Route::web(api, target, res, d.kind).await?;
        let stream = web.open(target, tty).await?;
        (web, stream)
    } else {
        let (host, stream) = open_port(target, res, d, tty).await?;
        (Route::Port { host, port: d.port }, stream)
    };
    if d.kind == DisplayKind::Vnc {
        return Ok(OpenDisplay::Vnc(stream, password));
    }
    // SPICE connects once per channel. Through a gateway, one at a time: each
    // may ask something.
    let first = std::sync::Mutex::new(Some(stream));
    let turn = tokio::sync::Mutex::new(());
    let open = || async {
        if let Some(s) = first.lock().unwrap_or_else(|e| e.into_inner()).take() {
            return Ok(s);
        }
        let _turn = match &target.gateway {
            Some(_) => Some(turn.lock().await),
            None => None,
        };
        route.open(target, tty).await
    };
    let mut tries = 0;
    loop {
        match crate::spice::connect(open, password.as_deref().unwrap_or_default()).await {
            Err(e) if e.is::<crate::spice::WrongPassword>() && tries < PASSWORD_TRIES => {
                tty.info(if tries == 0 && d.password.is_some() {
                    tr!(
                        "The display refused the password that TrueNAS has for it: a new one only applies when the VM starts again."
                    )
                } else {
                    tr!("Wrong password.")
                });
                tries += 1;
                password = Some(ask_password().await?);
            }
            r => return Ok(OpenDisplay::Spice(Box::new(r?))),
        }
    }
}

/// One machine session: signs in, finds the machine, offers to start it,
/// and opens a display or a text console (or follows the log of an app
/// container). `attempt`: who is behind it; one nobody asked for doesn't
/// start or resume the machine.
#[allow(clippy::too_many_arguments)]
async fn run_machine(
    target: &TrueNasTarget,
    attempt: Attempt,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    resize_rx: &flume::Receiver<GridSize>,
    last_size: &mut GridSize,
) -> Result<()> {
    // The API, and a display's channels.
    let tty = &tty.sharing_tunnels();
    tty.info(&tr!(
        "Connecting to {}:{} (TrueNAS — {})…",
        target.host,
        target.port,
        target.label()
    ));
    let gw = target.gateway.as_ref();
    let mut api = tokio::select! {
        r = open_api(gw, &target.host, target.port, &target.user, Some(tty)) => r.map_err(list_err)?,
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
    if target.console == ConsoleKind::Logs {
        let Some(r) = res else {
            bail!("{}", tr!("Logs are only for app containers."));
        };
        return run_logs(&mut api, target, &r, tty, screen_tx, keys_rx, input, &remote.link).await;
    }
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
        // This attempt told it to start.
        let mut told = false;
        if r.starting() {
            tty.info(&tr!("“{}” is starting; waiting for it…", r.name));
        } else {
            let paused = r.paused();
            let should_start = match attempt.wake(target.auto_start) {
                Wake::Alone => {
                    tty.info(&if paused {
                        tr!("“{}” is paused; resuming it automatically…", r.name)
                    } else {
                        tr!("“{}” is stopped; starting it automatically…", r.name)
                    });
                    true
                }
                Wake::Ask => {
                    let prompt = if paused {
                        tr!("“{}” is paused. Resume it now? (y/N) ", r.name)
                    } else {
                        tr!("“{}” is stopped. Start it now? (y/N) ", r.name)
                    };
                    let ans = tokio::select! {
                        a = ask(tty, &prompt, true) => a?,
                        _ = crate::remote::until_closed(input) => return Ok(()),
                    };
                    matches!(
                        ans.trim().to_ascii_lowercase().as_str(),
                        "y" | "yes" | "s" | "si" | "sí"
                    )
                }
                // Reconnecting by itself sends no power action: the pane
                // says how the machine is and waits for the user.
                Wake::Never => false,
            };
            if !should_start {
                let why = if paused {
                    tr!("The machine is paused.")
                } else {
                    tr!("The machine is stopped.")
                };
                return Err(Refused(why.into()).into());
            }
            let action = if paused {
                PowerAction::Resume
            } else {
                PowerAction::Start
            };
            tokio::select! {
                // Not tried again by itself: the machine was told once.
                p = power(&mut api, &r, action) => p.map_err(|e| Refused(format!("{e:#}")))?,
                _ = crate::remote::until_closed(input) => return Ok(()),
            }
            told = true;
            tty.info(tr!("Waiting for the machine to start…"));
        }
        match wait_started(&mut api, &r, START_TIMEOUT, Some(input), told).await? {
            Some(now) => res = Some(now),
            None => return Ok(()),
        }
    }

    // 2. Open the first of its consoles that can be opened.
    let consoles = resolve_consoles(target, res.as_ref())?;
    if let ([ResolvedConsole::Text], ConsoleKind::Auto, Some(r)) = (&consoles[..], target.console, &res)
        && let Some(d) = r.displays.first()
    {
        tty.info(&unreachable_display(r, d));
    }
    for (i, console) in consoles.iter().enumerate() {
        let (ResolvedConsole::Display(kind), Some(r)) = (*console, &res) else {
            break;
        };
        let Some(d) = r.display(kind) else { continue };
        let opened = tokio::select! {
            o = open_display(&mut api, target, r, d, tty) => o,
            _ = crate::remote::until_closed(input) => return Ok(()),
        };
        let e = match opened {
            Ok(display) => {
                // The API is not needed while the display is shown.
                drop(api);
                let o = &target.vnc_options;
                return match display {
                    OpenDisplay::Vnc(stream, password) => {
                        crate::vnc_client::run_rfb_stream(stream, password, o, tty, remote, input).await
                    }
                    OpenDisplay::Spice(opened) => match crate::spice::show(*opened, o, tty, remote, input).await {
                        // On its own port, a gateway that goes looks the same.
                        Err(e) if e.is::<crate::spice::Ended>() && !d.web_first() => match gw {
                            Some(gw) => Err(ended_through(gw, tty).await),
                            None => Err(e),
                        },
                        r => r,
                    },
                };
            }
            Err(e) => e,
        };
        let next = match consoles.get(i + 1) {
            Some(ResolvedConsole::Display(k)) => tr!("the {kind} display", kind = k.label()),
            Some(ResolvedConsole::Text) => tr!("the serial console").to_string(),
            None => return Err(e),
        };
        // The user turned down a question: that isn't for the next one.
        if e.is::<Refused>() {
            return Err(e);
        }
        tty.info(&tr!(
            "Couldn't open the {kind} display ({}); opening {} instead.",
            format!("{e:#}"),
            next,
            kind = kind.label()
        ));
    }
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
    let tls = open_checked(&SERVICE, gw, &target.host, target.port, &target.user, Some(tty))
        .await
        .map_err(list_err)?;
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
    // Resizing the web shell only reaches the host's side of a VM's console.
    link.set_serial_line(res.as_ref().is_some_and(|r| r.kind == ResourceKind::Vm));
    run_shell(
        ws, &shell_id, text_input, &mut api, screen_tx, keys_rx, resize_rx, last_size, &link,
    )
    .await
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
    let mut keepalive = tokio::time::interval(ws.silence.every);
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;
    // Typed, not yet handed to the connection: a piece at a time, which
    // `ws.next()` writes while it reads.
    let mut typed: Vec<u8> = Vec::new();
    loop {
        if ws.idle() && !typed.is_empty() {
            let piece = next_typed(&mut typed);
            if text_input {
                ws.queue_text(&String::from_utf8_lossy(&piece));
            } else {
                ws.queue_binary(&piece);
            }
        }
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

            msg = ws.next() => match msg? {
                WsNext::Msg(WsMsg::Binary(data) | WsMsg::Text(data)) => {
                    if !data.is_empty() && screen_tx.send_async(data).await.is_err() {
                        ws.write_close().await;
                        return Ok(());
                    }
                }
                WsNext::Written => {}
                WsNext::Closed => return Ok(()),
            },
            keys = keys_rx.recv_async(), if typed.is_empty() => {
                let Ok(bytes) = keys else {
                    ws.write_close().await;
                    return Ok(());
                };
                typed = bytes;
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
                        // Even the answer to `core.ping`.
                        api.ws.silence.answered();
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
                // The network can go without a word. A server that doesn't
                // answer pings on the shell still tells by the API, which goes
                // the same way: down only if both are silent.
                let api_silent = api_alive && api.ws.silence.ping();
                if !ws.queue_ping() || (api_silent && ws.silence.quiet()) {
                    bail!("{}", tr!("The connection stopped answering."));
                }
                if api_silent {
                    api_alive = false;
                }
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

/// Lines of a container log shown when it opens (then it follows).
const LOG_TAIL: u32 = 500;
/// Longest piece of log shown at once (a longer one is cut).
const MAX_LOG_CHUNK: usize = 64 * 1024;

/// The container of app `res` whose log a pane follows: the one with id
/// `wanted` (as the dashboard opens it), else the service named so. Never
/// another one: a container recreated by a redeploy has a new id, and the
/// pane says so instead of following a different container.
fn log_container<'a>(res: &'a TrueNasResource, wanted: &str) -> Result<&'a AppContainer> {
    let wanted = wanted.trim();
    if wanted.is_empty() && res.containers.len() > 1 {
        bail!(
            "{}",
            tr!(
                "“{}” has several containers; open the logs of one from the dashboard.",
                res.name
            )
        );
    }
    let found = if wanted.is_empty() {
        res.containers.first()
    } else {
        res.containers
            .iter()
            .find(|c| c.id == wanted)
            .or_else(|| res.containers.iter().find(|c| c.service == wanted))
    };
    found.ok_or_else(|| {
        anyhow!(
            "{}",
            tr!(
                "Container {id} of “{app}” is gone (the app was redeployed or changed); open its logs again from the dashboard.",
                id = short_id(wanted),
                app = res.name
            )
        )
    })
}

/// The first 12 characters of a container's id (or of the name it was asked
/// for by), as Docker shortens them.
fn short_id(id: &str) -> &str {
    id.char_indices().nth(12).map_or(id, |(end, _)| &id[..end])
}

/// A piece of log as the terminal shows it: one line, `\r\n` ended.
fn log_text(data: &str) -> Vec<u8> {
    let mut text: String = data.chars().take(MAX_LOG_CHUNK).collect();
    text = text.replace("\r\n", "\n").replace('\n', "\r\n");
    if !text.ends_with("\r\n") {
        text.push_str("\r\n");
    }
    text.into_bytes()
}

/// Follow the log of one container of app `res` (`target.service`: its id)
/// until the pane closes, with `app.container_log_follow`: its last
/// [`LOG_TAIL`] lines, then each new one. Read-only: keys do nothing.
/// Closing the pane closes the API connection, which ends the subscription.
#[allow(clippy::too_many_arguments)]
async fn run_logs(
    api: &mut ApiConn,
    target: &TrueNasTarget,
    res: &TrueNasResource,
    tty: &Tty,
    screen_tx: &flume::Sender<Vec<u8>>,
    keys_rx: &flume::Receiver<Vec<u8>>,
    input: &flume::Receiver<Input>,
    link: &crate::session::Link,
) -> Result<()> {
    if res.kind != ResourceKind::App {
        bail!("{}", tr!("Logs are only for app containers."));
    }
    let c = log_container(res, &target.service)?.clone();
    let short = short_id(&c.id);
    tty.info(&tr!(
        "Logs of {service} in “{app}” · container {id} · {image}",
        service = if c.service.is_empty() {
            short
        } else {
            c.service.as_str()
        },
        app = res.name,
        id = short,
        image = c.image
    ));
    tty.info(tr!("Read-only; they follow until this pane closes."));
    let name = format!(
        "app.container_log_follow:{}",
        json!({"app_name": res.name, "container_id": c.id, "tail_lines": LOG_TAIL})
    );
    // Lines may come before the answer to the subscription: they are kept.
    api.events = Some(Vec::new());
    let answer = api.subscribe(&[&name]).await?.pop();
    let early = api.events.take().unwrap_or_default();
    let sub = match answer.ok_or_else(|| anyhow!("core.subscribe"))? {
        Ok(id) => id,
        Err(e) => {
            if e.no_such_method() {
                bail!(
                    "{}",
                    tr!("This TrueNAS can't follow container logs (app.container_log_follow).")
                );
            }
            if matches!(e.errname.as_deref(), Some("EACCES" | "EPERM")) {
                bail!(
                    "{}",
                    tr!(
                        "TrueNAS doesn't let this account read the logs of “{app}”: {why}",
                        app = res.name,
                        why = e.reason
                    )
                );
            }
            return Err(e.into());
        }
    };
    crate::session::set_link(link, crate::session::LINK_UP);
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;
    for v in early {
        if let Some(text) = log_event(&v, &sub, &res.name)?
            && screen_tx.send_async(text).await.is_err()
        {
            return Ok(());
        }
    }
    loop {
        tokio::select! {
            msg = api.ws.read_msg() => {
                let Some(WsMsg::Text(b) | WsMsg::Binary(b)) = msg? else {
                    bail!("{}", tr!("TrueNAS closed the API connection."));
                };
                api.ws.silence.answered();
                if let Ok(v) = serde_json::from_slice::<Value>(&b)
                    && let Some(text) = log_event(&v, &sub, &res.name)?
                    && screen_tx.send_async(text).await.is_err()
                {
                    return Ok(());
                }
            }
            keys = keys_rx.recv_async() => {
                if keys.is_err() {
                    return Ok(());
                }
            }
            _ = crate::remote::until_closed(input) => return Ok(()),
            _ = keepalive.tick() => {
                if api.ws.silence.ping() {
                    bail!("{}", tr!("The connection stopped answering."));
                }
                tokio::time::timeout(Duration::from_secs(5), api.send("core.ping", json!([]))).await??;
            }
        }
    }
}

/// What `v` says of log subscription `sub` of `app`: a line to show, that it
/// ended (an error), or nothing (`None`).
fn log_event(v: &Value, sub: &str, app: &str) -> Result<Option<Vec<u8>>> {
    const SOURCE: &str = "app.container_log_follow";
    match Event::of(v) {
        Some(Event::Item { collection, fields, .. }) if collection.starts_with(SOURCE) => {
            Ok(fields.get("data").and_then(Value::as_str).map(log_text))
        }
        Some(Event::Ended {
            collection,
            sub: id,
            reason,
        }) if id.as_deref().is_none_or(|i| i == sub) && collection.as_deref().is_none_or(|c| c.starts_with(SOURCE)) => {
            let lower = reason.to_ascii_lowercase();
            if lower.contains("permission") || lower.contains("not authorized") {
                bail!(
                    "{}",
                    tr!(
                        "TrueNAS doesn't let this account read the logs of “{app}”: {why}",
                        app = app,
                        why = reason
                    )
                );
            }
            if reason.is_empty() {
                bail!("{}", tr!("The log stream of the container ended."));
            }
            bail!("{}", tr!("The log stream of the container ended: {}", reason));
        }
        _ => Ok(None),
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
    Ok(load(&mut api).await?.0)
}

/// Read the server and everything it runs on `api`; with the lists that answered.
async fn load(api: &mut ApiConn) -> Result<(ServerSnapshot, Vec<&'static str>)> {
    let info = load_info(api).await?;
    load_lists(api, info).await
}

/// Read the server's own information, and learn its version.
async fn load_info(api: &mut ApiConn) -> Result<SystemInfo> {
    let legacy_api = api.flavor == Flavor::Legacy;
    // `system.info` needs a read-only admin at least; the version, anyone.
    Ok(match api.call("system.info", json!([])).await {
        Ok(v) => {
            api.set_version(str_of(&v, "version"));
            parse_system_info(&v, legacy_api)
        }
        Err(e) if e.downcast_ref::<RpcError>().is_none() => return Err(e),
        Err(_) => SystemInfo {
            version: short_version(&api.learn_version().await),
            legacy_api,
            ..Default::default()
        },
    })
}

async fn load_lists(api: &mut ApiConn, info: SystemInfo) -> Result<(ServerSnapshot, Vec<&'static str>)> {
    let (resources, unavailable, answered) = list_answered(api).await?;
    Ok((
        ServerSnapshot {
            info,
            resources,
            unavailable,
        },
        answered,
    ))
}

// ---- Live dashboard ---------------------------------------------------------------

/// How the live dashboard is doing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LiveState {
    /// Signing in and reading for the first time.
    Connecting,
    /// Following changes; `manual`: lists TrueNAS sends no events for,
    /// refreshed by hand only.
    Live { manual: Vec<String> },
    /// The connection dropped; the next attempt in `in_secs`.
    Reconnecting { in_secs: u64 },
    /// No events from this server (older, or the account may not
    /// subscribe): the dashboard refreshes by hand.
    Unavailable(String),
}

impl LiveState {
    /// Changes to what `api` lists show by themselves.
    pub fn follows(&self, api: Api) -> bool {
        matches!(self, LiveState::Live { manual }
            if LISTS.iter().any(|(list, a, _)| *a == api && !manual.iter().any(|m| m == list)))
    }
}

/// What the live dashboard is told.
#[derive(Debug, Clone)]
pub enum LiveEvent {
    /// Everything, read again: the first time, on [`LiveCommand::Reload`],
    /// and after reconnecting, which reconciles whatever was missed
    /// meanwhile. `calls`: API calls it took (signing in included, on a new
    /// connection).
    Snapshot {
        snapshot: ServerSnapshot,
        calls: usize,
        elapsed: Duration,
    },
    /// These changed (or appeared).
    Changed(Vec<TrueNasResource>),
    /// Every item of `api`, read again (many changed at once).
    Replace {
        api: Api,
        items: Vec<TrueNasResource>,
    },
    /// These went away: `(api, id)`.
    Removed(Vec<(Api, String)>),
    State(LiveState),
    /// Signing in or the first reading failed: the watch has ended.
    Failed(ListError),
}

/// What the dashboard asks the watch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LiveCommand {
    /// Read everything again now (or, while reconnecting, try now).
    Reload,
}

/// How long changes are gathered before reading them (one query for many).
const LIVE_DEBOUNCE: Duration = Duration::from_millis(300);
/// More changed items than this in one list read the whole list.
const LIVE_TARGETED_MAX: usize = 8;
/// A connection that has said nothing for this long (despite pings) is dead.
const LIVE_SILENCE: Duration = Duration::from_secs(75);
const LIVE_BACKOFF: [u64; 6] = [2, 4, 8, 16, 32, 60];

fn api_of(collection: &str) -> Option<(&'static str, Api, Parse)> {
    LISTS.iter().copied().find(|(m, ..)| *m == collection)
}

/// The subscriptions of one connection.
#[derive(Default)]
struct Subs {
    /// Lists followed.
    live: Vec<&'static str>,
    /// Subscription id → list (the older protocol says `nosub` by id).
    ids: std::collections::HashMap<String, &'static str>,
    /// Why one was refused.
    refused: Option<String>,
}

/// Subscribe to the events of every list this server may have.
async fn subscribe_lists(api: &mut ApiConn) -> Result<Subs> {
    let mut subs = Subs::default();
    if api.known_missing("core.subscribe") {
        subs.refused = Some(tr!("This TrueNAS has no event subscriptions.").into());
        return Ok(subs);
    }
    let lists: Vec<&'static str> = LISTS
        .iter()
        .map(|(list, ..)| *list)
        .filter(|list| !api.known_missing(list) && !api.known_missing(&format!("event:{list}")))
        .collect();
    let answers = api.subscribe(&lists).await?;
    for (list, answer) in lists.into_iter().zip(answers) {
        match answer {
            Ok(id) => {
                subs.live.push(list);
                subs.ids.insert(id, list);
            }
            Err(e) => {
                if e.no_such_method() {
                    api.note_missing("core.subscribe");
                } else if e.errname.as_deref() == Some("ENOENT") {
                    api.note_missing(&format!("event:{list}"));
                }
                subs.refused.get_or_insert(e.reason);
            }
        }
    }
    Ok(subs)
}

/// Read everything on a new connection, following its changes: the
/// subscriptions come before the lists, so nothing that changes after a
/// list was read goes unnoticed.
async fn load_live(api: &mut ApiConn) -> Result<(ServerSnapshot, Vec<&'static str>, Subs)> {
    api.events = Some(Vec::new());
    let info = load_info(api).await?;
    let mut subs = subscribe_lists(api).await?;
    let (snapshot, answered) = load_lists(api, info).await?;
    // Some versions take a subscription to a list they don't have.
    subs.live.retain(|l| answered.contains(l));
    Ok((snapshot, answered, subs))
}

/// How following a connection ended.
enum Followed {
    /// The dashboard is gone.
    Closed,
    /// The connection dropped.
    Lost,
    /// No list is followed any more (`nosub`, `notify_unsubscribed`).
    Unavailable(String),
}

/// Follow the events of `subs` on `api`, reading what changed, until the
/// connection drops or the dashboard goes away.
async fn follow(
    api: &mut ApiConn,
    subs: &mut Subs,
    answered: &[&'static str],
    events: &flume::Sender<LiveEvent>,
    commands: &flume::Receiver<LiveCommand>,
) -> Followed {
    let mut dirty: Vec<(&'static str, Vec<Value>)> = Vec::new();
    let mut flush_at: Option<tokio::time::Instant> = None;
    let mut keepalive = tokio::time::interval(Duration::from_secs(30));
    keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    keepalive.tick().await;
    let mut heard = tokio::time::Instant::now();
    loop {
        // What arrived while a call waited, then what arrives now.
        let stashed = api.events.as_mut().map(std::mem::take).unwrap_or_default();
        for v in stashed {
            if let Some(end) = note_event(&v, subs, answered, &mut dirty, &mut flush_at, events) {
                return end;
            }
        }
        tokio::select! {
            // More arrived than are kept: nobody knows what the rest said, so
            // everything is read again.
            _ = std::future::ready(()), if api.events_lost => {
                api.events_lost = false;
                if let Some(end) = reload(api, events).await {
                    return end;
                }
                heard = tokio::time::Instant::now();
                dirty.clear();
                flush_at = None;
            }
            msg = api.ws.read_msg() => match msg {
                Ok(Some(WsMsg::Text(b) | WsMsg::Binary(b))) => {
                    heard = tokio::time::Instant::now();
                    if let Ok(v) = serde_json::from_slice::<Value>(&b)
                        && let Some(end) = note_event(&v, subs, answered, &mut dirty, &mut flush_at, events)
                    {
                        return end;
                    }
                }
                _ => return Followed::Lost,
            },
            cmd = commands.recv_async() => match cmd {
                Err(_) => return Followed::Closed,
                Ok(LiveCommand::Reload) => {
                    if let Some(end) = reload(api, events).await {
                        return end;
                    }
                    heard = tokio::time::Instant::now();
                    // Events that arrived meanwhile are still read: their
                    // list may have been answered before the change.
                    dirty.clear();
                    flush_at = None;
                }
            },
            _ = tokio::time::sleep_until(flush_at.unwrap_or_else(tokio::time::Instant::now)), if flush_at.is_some() => {
                flush_at = None;
                for (list, ids) in std::mem::take(&mut dirty) {
                    // Changed and then removed.
                    if ids.is_empty() {
                        continue;
                    }
                    match read_changed(api, list, ids).await {
                        Ok(evs) => {
                            heard = tokio::time::Instant::now();
                            for ev in evs {
                                if events.send(ev).is_err() {
                                    return Followed::Closed;
                                }
                            }
                        }
                        Err(_) => return Followed::Lost,
                    }
                }
            }
            _ = keepalive.tick() => {
                if heard.elapsed() > LIVE_SILENCE {
                    return Followed::Lost;
                }
                if !matches!(
                    tokio::time::timeout(Duration::from_secs(5), api.send("core.ping", json!([]))).await,
                    Ok(Ok(_))
                ) {
                    return Followed::Lost;
                }
            }
        }
    }
}

/// Read everything again on `api` and pass it on. `Some` when following has
/// to end.
async fn reload(api: &mut ApiConn, events: &flume::Sender<LiveEvent>) -> Option<Followed> {
    let (started, before) = (std::time::Instant::now(), api.next_id);
    let Ok((snapshot, _)) = load(api).await else {
        return Some(Followed::Lost);
    };
    let ev = LiveEvent::Snapshot {
        snapshot,
        calls: (api.next_id - before) as usize,
        elapsed: started.elapsed(),
    };
    events.send(ev).is_err().then_some(Followed::Closed)
}

/// Take note of event `v`: a removal is passed on at once, a change waits
/// in `dirty` to be read. `Some` when following has to end.
fn note_event(
    v: &Value,
    subs: &mut Subs,
    answered: &[&'static str],
    dirty: &mut Vec<(&'static str, Vec<Value>)>,
    flush_at: &mut Option<tokio::time::Instant>,
    events: &flume::Sender<LiveEvent>,
) -> Option<Followed> {
    match Event::of(v)? {
        Event::Item {
            collection, change, id, ..
        } => {
            let list = *subs.live.iter().find(|l| **l == collection)?;
            let (_, api, _) = api_of(list)?;
            if change == Change::Removed {
                if let Some((_, ids)) = dirty.iter_mut().find(|(l, _)| *l == list) {
                    ids.retain(|x| *x != id);
                }
                if events.send(LiveEvent::Removed(vec![(api, id_text(&id))])).is_err() {
                    return Some(Followed::Closed);
                }
                return None;
            }
            match dirty.iter_mut().find(|(l, _)| *l == list) {
                Some((_, ids)) if !ids.contains(&id) => ids.push(id),
                Some(_) => {}
                None => dirty.push((list, vec![id])),
            }
            flush_at.get_or_insert_with(|| tokio::time::Instant::now() + LIVE_DEBOUNCE);
            None
        }
        Event::Ended {
            collection,
            sub,
            reason,
        } => {
            let list = match (&collection, &sub) {
                (Some(c), _) => subs.live.iter().copied().find(|l| l == c),
                (None, Some(id)) => subs.ids.get(id).copied(),
                (None, None) => None,
            }?;
            // One for a list this server doesn't have says nothing new.
            if !subs.live.contains(&list) {
                return None;
            }
            subs.live.retain(|l| *l != list);
            if subs.live.is_empty() {
                return Some(Followed::Unavailable(reason));
            }
            let manual = answered
                .iter()
                .filter(|l| !subs.live.contains(l))
                .map(|l| l.to_string())
                .collect();
            events
                .send(LiveEvent::State(LiveState::Live { manual }))
                .is_err()
                .then_some(Followed::Closed)
        }
    }
}

/// Read the items of `list` with these `ids` again: by id when they are
/// few (those not found are gone), else the whole list.
async fn read_changed(api: &mut ApiConn, list: &'static str, ids: Vec<Value>) -> Result<Vec<LiveEvent>> {
    let Some((method, kind, parse)) = api_of(list) else {
        return Ok(Vec::new());
    };
    if ids.len() <= LIVE_TARGETED_MAX {
        match api.call(method, json!([[["id", "in", ids]]])).await {
            Ok(v) => {
                let items: Vec<TrueNasResource> = v.as_array().into_iter().flatten().filter_map(parse).collect();
                let gone: Vec<(Api, String)> = ids
                    .iter()
                    .map(id_text)
                    .filter(|id| !items.iter().any(|r| &r.id == id))
                    .map(|id| (kind, id))
                    .collect();
                let mut out = vec![LiveEvent::Changed(items)];
                if !gone.is_empty() {
                    out.push(LiveEvent::Removed(gone));
                }
                return Ok(out);
            }
            // A filter this version doesn't take: the whole list.
            Err(e) if e.downcast_ref::<RpcError>().is_some() => {}
            Err(e) => return Err(e),
        }
    }
    let v = api.call(method, json!([])).await?;
    let mut items: Vec<TrueNasResource> = v.as_array().into_iter().flatten().filter_map(parse).collect();
    sort_resources(&mut items);
    Ok(vec![LiveEvent::Replace { api: kind, items }])
}

/// Wait before reconnecting (`attempt` counts the tries); a Reload tries
/// now. `false` when the dashboard is gone.
async fn reconnect_wait(
    attempt: &mut usize,
    events: &flume::Sender<LiveEvent>,
    commands: &flume::Receiver<LiveCommand>,
) -> bool {
    let secs = LIVE_BACKOFF[(*attempt).min(LIVE_BACKOFF.len() - 1)];
    *attempt += 1;
    if events
        .send(LiveEvent::State(LiveState::Reconnecting { in_secs: secs }))
        .is_err()
    {
        return false;
    }
    tokio::select! {
        _ = tokio::time::sleep(Duration::from_secs(secs)) => true,
        cmd = commands.recv_async() => cmd.is_ok(),
    }
}

/// Keep a dashboard up to date: sign in, subscribe to the events of the
/// lists (`core.subscribe`, or `sub` in the older protocol), read everything
/// and, from then on, only what changed. A dropped connection is reopened
/// with a growing wait and read in full again, which reconciles whatever was
/// missed. Without events (older or restricted servers) it says so and ends,
/// and the dashboard refreshes by hand. Ends when `commands` is dropped.
pub async fn watch(
    target: TrueNasTarget,
    secret: String,
    events: flume::Sender<LiveEvent>,
    commands: flume::Receiver<LiveCommand>,
) {
    let mut first = true;
    let mut attempt = 0;
    loop {
        let started = std::time::Instant::now();
        let opened = tokio::select! {
            r = open_quiet(&target.host, target.port, target.auth, &target.user, &secret, target.gateway.as_ref()) => r,
            _ = commands_closed(&commands) => return,
        };
        let mut api = match opened {
            Ok(api) => api,
            Err(e) if first || matches!(e, ListError::Rejected(_) | ListError::UntrustedCert { .. }) => {
                let _ = events.send(LiveEvent::Failed(e));
                return;
            }
            Err(_) => {
                if !reconnect_wait(&mut attempt, &events, &commands).await {
                    return;
                }
                continue;
            }
        };
        let (snapshot, answered, mut subs) = match load_live(&mut api).await {
            Ok(x) => x,
            Err(e) if first => {
                let _ = events.send(LiveEvent::Failed(ListError::from(e)));
                return;
            }
            Err(_) => {
                if !reconnect_wait(&mut attempt, &events, &commands).await {
                    return;
                }
                continue;
            }
        };
        let ev = LiveEvent::Snapshot {
            snapshot,
            calls: api.next_id as usize,
            elapsed: started.elapsed(),
        };
        if events.send(ev).is_err() {
            return;
        }
        first = false;
        if subs.live.is_empty() {
            let why = subs
                .refused
                .take()
                .unwrap_or_else(|| tr!("TrueNAS sends no events for these lists.").into());
            let _ = events.send(LiveEvent::State(LiveState::Unavailable(why)));
            return;
        }
        let manual = answered
            .iter()
            .filter(|l| !subs.live.contains(l))
            .map(|l| l.to_string())
            .collect();
        if events.send(LiveEvent::State(LiveState::Live { manual })).is_err() {
            return;
        }
        attempt = 0;
        match follow(&mut api, &mut subs, &answered, &events, &commands).await {
            Followed::Closed => return,
            Followed::Unavailable(why) => {
                let _ = events.send(LiveEvent::State(LiveState::Unavailable(why)));
                return;
            }
            Followed::Lost => {
                drop(api);
                if !reconnect_wait(&mut attempt, &events, &commands).await {
                    return;
                }
            }
        }
    }
}

/// Resolves once the dashboard has dropped its end (commands sent meanwhile
/// are kept for later).
async fn commands_closed(commands: &flume::Receiver<LiveCommand>) {
    while !commands.is_disconnected() {
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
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

/// Which display the web display page at `uri` shows, when its name says so
/// (noVNC's `vnc.html`, `spice_auto.html`).
fn web_page_kind(uri: &str) -> Option<DisplayKind> {
    let page = uri.split(['?', '#']).next().unwrap_or(uri);
    let name = page.rsplit('/').next().unwrap_or(page).to_ascii_lowercase();
    if name.starts_with("vnc") {
        Some(DisplayKind::Vnc)
    } else if name.starts_with("spice") {
        Some(DisplayKind::Spice)
    } else {
        None
    }
}

/// The address of the web display of a VM's `kind` display in a
/// `vm.get_display_web_uri` answer: `{uri, error}` (or, in older versions, a
/// map of device id → `{uri, error}`). TrueNAS answers for the VM, with the
/// first of its displays that has one: the page of the other display is not
/// taken for this one's.
fn web_uri_from(v: &Value, host_header: &str, kind: DisplayKind) -> std::result::Result<String, ListError> {
    let entries: Vec<&Value> = if v.get("uri").is_some() || v.get("error").is_some() {
        vec![v]
    } else {
        v.as_object().map(|m| m.values().collect()).unwrap_or_default()
    };
    let mut uris = entries
        .iter()
        .filter_map(|o| o.get("uri").and_then(Value::as_str).filter(|u| !u.is_empty()))
        .peekable();
    let has_pages = uris.peek().is_some();
    let uri = uris.find(|u| web_page_kind(u).is_none_or(|shown| shown == kind));
    let error = entries
        .iter()
        .find_map(|o| o.get("error").and_then(Value::as_str).filter(|e| !e.is_empty()));
    let Some(u) = uri else {
        // Only the other display's.
        return Err(ListError::Other(if has_pages {
            tr!(
                "TrueNAS has no web display for the {kind} display of this VM.",
                kind = kind.label()
            )
        } else {
            error
                .map(String::from)
                .unwrap_or_else(|| tr!("TrueNAS has no web display for this VM.").into())
        }));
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

/// The TCP port of a display URI: its explicit `:port`, `443` when an explicit
/// `https://` URI omits `:port`, or `default_port` for a relative URI before
/// normalization.
fn display_uri_port(uri: &str, default_port: u16) -> u16 {
    let Some(rest) = uri.strip_prefix("https://") else {
        return default_port;
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let auth = &rest[..end];
    if let Some(after_bracket) = auth.strip_prefix('[') {
        match after_bracket.split_once(']') {
            Some((_, "")) => 443,
            Some((_, tail)) => tail
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .filter(|&p| p > 0)
                .unwrap_or(default_port),
            None => default_port,
        }
    } else {
        match auth.split_once(':') {
            Some((_, p)) => p.parse::<u16>().ok().filter(|&p| p > 0).unwrap_or(default_port),
            None => 443,
        }
    }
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
    fn a_display_is_looked_for_at_the_server_before_its_own_address() {
        assert_eq!(display_hosts(Some("10.0.5.2"), "nas.lan"), ["nas.lan", "10.0.5.2"]);
        assert_eq!(display_hosts(Some("10.0.5.2"), " 10.0.5.2 "), ["10.0.5.2"]);
        assert_eq!(display_hosts(Some("fd00::2"), "nas.lan"), ["nas.lan", "fd00::2"]);
        assert_eq!(display_hosts(None, "nas.lan"), ["nas.lan"]);
        // Only an address: the server does not get to name another host.
        assert_eq!(display_hosts(Some("evil.example"), "nas.lan"), ["nas.lan"]);
    }

    #[test]
    fn an_unencrypted_display_is_warned_of_with_and_without_a_gateway() {
        let direct = unencrypted_warning(DisplayKind::Vnc, "nas.lan", None).unwrap();
        assert!(direct.contains("VNC") && direct.contains("SSH tunnel"), "{direct}");
        let gw = crate::gateway::Gateway {
            name: "office".into(),
            ..crate::gateway::testing::socks5_gateway(1080)
        };
        let behind = unencrypted_warning(DisplayKind::Spice, "nas.lan", Some(&gw)).unwrap();
        assert!(behind.contains("SPICE") && behind.contains("“office”"), "{behind}");
        assert!(
            behind.contains("in the clear") && !behind.contains("SSH tunnel"),
            "{behind}"
        );
        // No network carries it.
        assert_eq!(unencrypted_warning(DisplayKind::Vnc, "127.0.0.1", Some(&gw)), None);
        assert_eq!(unencrypted_warning(DisplayKind::Vnc, "localhost", None), None);
    }

    #[test]
    fn short_ids_are_cut_at_characters() {
        assert_eq!(short_id("0123456789abcdef"), "0123456789ab");
        assert_eq!(short_id("short"), "short");
        // Twelve characters, whatever each one takes.
        assert_eq!(short_id("контейнер-базы-данных"), "контейнер-ба");
        assert_eq!(short_id("データベースのコンテナ"), "データベースのコンテナ");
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
            vnc.displays,
            [Display {
                kind: DisplayKind::Vnc,
                port: 5901,
                bind: None,
                password: Some("pw".into()),
                password_set: true,
                web: false,
            }]
        );
        let p = vnc.probe();
        const VNC: ResolvedConsole = ResolvedConsole::Display(DisplayKind::Vnc);
        const SPICE: ResolvedConsole = ResolvedConsole::Display(DisplayKind::Spice);
        assert_eq!(p.consoles, [VNC, ResolvedConsole::Text]);
        assert_eq!(shell_options(Some(&vnc), "", Some(25)).unwrap(), json!({"vm_id": 3}));

        // A masked password, a loopback bind (TrueNAS's default).
        let local = parse_vm(&json!({
            "id": 6, "name": "lab", "status": {"state": "RUNNING"},
            "devices": [{"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5900, "bind": "127.0.0.1", "password": "********"}}]
        }))
        .unwrap();
        let d = local.display(DisplayKind::Vnc).unwrap();
        assert_eq!(
            (d.bind.as_deref(), d.password.as_deref(), d.password_set),
            (Some("127.0.0.1"), None, true)
        );
        // Redacted password indicated via `password_configured: true`, and passwordless VM.
        let redacted = parse_vm(&json!({
            "id": 8, "name": "redacted", "status": {"state": "RUNNING"},
            "devices": [{"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5900, "password": "", "password_configured": true}}]
        }))
        .unwrap();
        assert_eq!(
            redacted.displays,
            [Display {
                kind: DisplayKind::Vnc,
                port: 5900,
                bind: None,
                password: None,
                password_set: true,
                web: false,
            }]
        );
        let passwordless = parse_vm(&json!({
            "id": 9, "name": "open", "status": {"state": "RUNNING"},
            "devices": [{"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5900, "password": "", "password_configured": false}}]
        }))
        .unwrap();
        assert_eq!(
            passwordless.displays,
            [Display {
                kind: DisplayKind::Vnc,
                port: 5900,
                bind: None,
                password: None,
                password_set: false,
                web: false,
            }]
        );
        // Unreachable from the Mac: the serial console instead…
        assert_eq!(local.probe().consoles, [ResolvedConsole::Text]);
        assert_eq!(local.probe().detail, "VNC only on 127.0.0.1");
        // …unless TrueNAS's web display reaches it.
        let web = parse_vm(&json!({
            "id": 7, "name": "lab", "status": {"state": "RUNNING"},
            "devices": [{"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5900, "bind": "127.0.0.1", "web": true}}]
        }))
        .unwrap();
        assert_eq!(web.probe().consoles, [VNC, ResolvedConsole::Text]);
        assert!(is_loopback("127.0.0.1") && is_loopback("[::1]") && !is_loopback("192.168.1.5"));

        // 24.10: the device type beside the attributes; SPICE as TrueNAS sets it up.
        let spice = |web: bool, bind: &str| {
            parse_vm(&json!({
                "id": 4, "name": "win", "status": {"state": "STOPPED"},
                "devices": [{"dtype": "DISPLAY", "attributes": {"type": "SPICE", "port": 5900, "web_port": 5901,
                    "bind": bind, "password": "clave1", "web": web}}]
            }))
            .unwrap()
        };
        let usual = spice(true, "127.0.0.1");
        assert!(!usual.running());
        let p = usual.probe();
        assert_eq!(
            (&p.consoles[..], p.badge),
            (&[SPICE, ResolvedConsole::Text][..], "SPICE · Serial")
        );
        assert_eq!(p.detail, "SPICE through the web display");
        assert_eq!(usual.displays[0].password.as_deref(), Some("clave1"));
        // The web display encrypts: it comes before the port, also when both reach it.
        assert!(spice(true, "0.0.0.0").displays[0].web_first());
        let direct = spice(false, "0.0.0.0");
        assert!(!direct.displays[0].web_first());
        assert_eq!(direct.probe().consoles, [SPICE, ResolvedConsole::Text]);
        assert_eq!(spice(false, "127.0.0.1").probe().consoles, [ResolvedConsole::Text]);

        // One of each (25.10): all are offered.
        let both = parse_vm(&json!({
            "id": 10, "name": "both", "status": {"state": "RUNNING"},
            "devices": [
                {"attributes": {"dtype": "DISPLAY", "type": "SPICE", "port": 5900, "bind": "127.0.0.1", "web": true}},
                {"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5902, "bind": "0.0.0.0"}}
            ]
        }))
        .unwrap();
        assert_eq!(both.probe().consoles, [VNC, SPICE, ResolvedConsole::Text]);
        let on = |console| {
            let target = TrueNasTarget {
                console,
                ..Default::default()
            };
            resolve_consoles(&target, Some(&both)).unwrap()
        };
        assert_eq!(on(ConsoleKind::Auto), both.probe().consoles);
        assert_eq!(on(ConsoleKind::Spice), [SPICE]);
        assert_eq!(on(ConsoleKind::Serial), [ResolvedConsole::Text]);

        let headless = parse_vm(&json!({"id": 5, "name": "", "status": {"state": "SUSPENDED"}})).unwrap();
        assert_eq!(headless.name, "VM 5");
        assert!(headless.paused());
        assert_eq!(headless.probe().consoles, [ResolvedConsole::Text]);
        let target = TrueNasTarget {
            console: ConsoleKind::Spice,
            ..Default::default()
        };
        let e = resolve_consoles(&target, Some(&headless)).unwrap_err();
        assert_eq!(e.to_string(), "“VM 5” has no SPICE display.");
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
            vm.displays,
            [Display {
                kind: DisplayKind::Vnc,
                port: 5902,
                bind: None,
                password: None,
                password_set: false,
                web: false,
            }]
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
        let spice = DisplayKind::Spice;
        assert_eq!(
            web_uri_from(&json!({"error": null, "uri": uri}), "nas:443", spice).unwrap(),
            uri
        );
        assert_eq!(
            web_uri_from(
                &json!({"7": {"error": null, "uri": "/vm/display/7/spice_auto.html"}}),
                "nas:443",
                spice
            )
            .unwrap(),
            "https://nas:443/vm/display/7/spice_auto.html"
        );
        assert!(web_uri_from(&json!({"error": "no display", "uri": null}), "nas:443", spice).is_err());

        // TrueNAS answers for the VM: the page of its other display isn't this one's.
        assert_eq!(web_page_kind(uri), Some(spice));
        assert_eq!(
            web_page_kind("/vm/display/8/vnc.html?autoconnect=1"),
            Some(DisplayKind::Vnc)
        );
        assert_eq!(web_page_kind("/vm/display/8/"), None);
        let Err(ListError::Other(why)) = web_uri_from(&json!({"error": null, "uri": uri}), "nas:443", DisplayKind::Vnc)
        else {
            panic!("the SPICE page was taken for the VNC display");
        };
        assert!(why.contains("VNC"), "{why}");
        let both = json!({
            "7": {"error": null, "uri": "/vm/display/7/spice_auto.html"},
            "8": {"error": null, "uri": "/vm/display/8/vnc.html"}
        });
        assert_eq!(
            web_uri_from(&both, "nas:443", DisplayKind::Vnc).unwrap(),
            "https://nas:443/vm/display/8/vnc.html"
        );
        assert_eq!(
            web_uri_from(&both, "nas:443", spice).unwrap(),
            "https://nas:443/vm/display/7/spice_auto.html"
        );
        // A page that doesn't say which one it shows is taken as before.
        assert_eq!(
            web_uri_from(&json!({"error": null, "uri": "/vm/display/9/"}), "nas:443", spice).unwrap(),
            "https://nas:443/vm/display/9/"
        );

        // Subscription-ended events treat JSON `error: null` as an empty reason.
        assert_eq!(
            Event::of(&json!({
                "jsonrpc": "2.0",
                "method": "notify_unsubscribed",
                "params": {"collection": "vm.query", "error": null}
            })),
            Some(Event::Ended {
                collection: Some("vm.query".into()),
                sub: None,
                reason: String::new(),
            })
        );
        assert_eq!(
            Event::of(&json!({"msg": "nosub", "id": "s1", "error": null})),
            Some(Event::Ended {
                collection: None,
                sub: Some("s1".into()),
                reason: String::new(),
            })
        );
        assert_eq!(
            Event::of(&json!({"msg": "nosub", "id": "s2", "error": {"reason": "denied"}})),
            Some(Event::Ended {
                collection: None,
                sub: Some("s2".into()),
                reason: "denied".into(),
            })
        );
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

    /// A shell and its API connection on localhost, their keepalive every 60 ms.
    async fn idle_shell() -> (
        WsConn<tokio::net::TcpStream>,
        WsConn<tokio::net::TcpStream>,
        flume::Sender<Vec<u8>>,
        tokio::task::JoinHandle<Result<()>>,
    ) {
        let (api_ws, control) = audit_pair("/api/current").await;
        let (mut shell, peer) = audit_pair("/websocket/shell/").await;
        shell.silence.every = Duration::from_millis(60);
        let mut api = Rpc::handshake(api_ws, Flavor::JsonRpc).await.unwrap();
        let (keys_tx, keys_rx) = flume::unbounded();
        let client = tokio::spawn(async move {
            let (screen_tx, _screen_rx) = flume::unbounded();
            let (_resize_tx, resize_rx) = flume::unbounded();
            let link = crate::session::Link::default();
            let mut size = GridSize { cols: 80, rows: 24 };
            run_shell(
                shell, "", false, &mut api, &screen_tx, &keys_rx, &resize_rx, &mut size, &link,
            )
            .await
        });
        (control, peer, keys_tx, client)
    }

    /// Answer the calls of the API for `time`.
    async fn answer_for(control: &mut WsConn<tokio::net::TcpStream>, time: Duration) {
        let _ = tokio::time::timeout(time, async {
            while let Ok(Some(WsMsg::Text(b))) = control.read_msg().await {
                let v: Value = serde_json::from_slice(&b).unwrap();
                let pong = json!({"jsonrpc": "2.0", "id": v["id"], "result": "pong"});
                server_send_ws(&mut control.stream, 0x01, pong.to_string().as_bytes()).await;
            }
        })
        .await;
    }

    #[test]
    fn a_shell_is_down_only_when_nothing_answers_any_more() {
        let time = Duration::from_millis(400);
        runtime().block_on(async {
            let dropped = |client: tokio::task::JoinHandle<Result<()>>| async move {
                let end = tokio::time::timeout(Duration::from_secs(5), client).await;
                let e = end.expect("still connected").unwrap().unwrap_err();
                assert!(e.to_string().contains("stopped answering"), "{e:#}");
            };
            // The shell answers pings, then the network goes.
            let (_control, mut peer, _keys, client) = idle_shell().await;
            let _ = tokio::time::timeout(time, async { while peer.read_msg().await.is_ok() {} }).await;
            assert!(!client.is_finished());
            dropped(client).await;
            // Only the API answers: an idle shell stays, until that stops too.
            let (mut control, _peer, _keys, client) = idle_shell().await;
            answer_for(&mut control, time).await;
            assert!(!client.is_finished());
            dropped(client).await;
            // Nothing ever answered: nothing can be told.
            let (_control, _peer, _keys, client) = idle_shell().await;
            tokio::time::sleep(time).await;
            assert!(!client.is_finished());
            client.abort();
        });
    }

    #[test]
    fn long_pastes_reach_the_shell_in_pieces() {
        runtime().block_on(async {
            let (_control, mut peer, keys, client) = idle_shell().await;
            let paste = "año\r".repeat(60_000).into_bytes();
            keys.send(paste.clone()).unwrap();
            let mut got = Vec::new();
            while got.len() < paste.len() {
                let msg = tokio::time::timeout(Duration::from_secs(5), peer.read_msg()).await;
                let Some(WsMsg::Binary(b)) = msg.expect("the paste stopped").unwrap() else {
                    panic!("expected keys");
                };
                assert!(b.len() <= crate::web::MAX_TYPED);
                got.extend_from_slice(&b);
            }
            assert!(got == paste);
            client.abort();
        });
    }

    #[test]
    fn a_machine_that_starts_is_polled_alone() {
        let host = "nas-poll.test";
        let (port, nas) = fake_nas(host, Nas::new(false));
        runtime().block_on(async {
            let mut api = open_quiet(host, port, TrueNasAuth::ApiKey, "admin", "1-key", None)
                .await
                .map_err(|_| ())
                .unwrap();
            let vm = parse_vm(&nas.lock().unwrap().vms[1]).unwrap();
            nas.lock().unwrap().log.clear();
            assert_eq!(poll_resource(&mut api, &vm).await.unwrap().unwrap().name, "db");
            assert_eq!(nas.lock().unwrap().log, ["call:vm.query[filtered]"]);
            // A version whose apps have no `id` to filter by.
            let app = parse_app(&nas.lock().unwrap().apps[0]).unwrap();
            nas.lock().unwrap().apps[0].as_object_mut().unwrap().remove("id");
            assert_eq!(poll_resource(&mut api, &app).await.unwrap().unwrap().name, "plex");
            // Gone.
            nas.lock().unwrap().vms.pop();
            assert!(poll_resource(&mut api, &vm).await.unwrap().is_none());
            assert_eq!(
                nas.lock().unwrap().log,
                [
                    "call:vm.query[filtered]",
                    "call:app.query[filtered]",
                    "call:app.query",
                    "call:vm.query[filtered]",
                    "call:vm.query"
                ]
            );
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

    // ---- A fake TrueNAS middleware on localhost ----------------------------------

    /// What the fake runs and what it was asked.
    struct Nas {
        legacy: bool,
        version: &'static str,
        vms: Vec<Value>,
        apps: Vec<Value>,
        /// `core.subscribe` (or `sub`) is allowed.
        subscribe_ok: bool,
        /// `call:<method>` / `sub:<name>`, in order, on every connection.
        log: Vec<String>,
        /// Shell options received.
        shells: Vec<Value>,
        display_uri: String,
        /// One sender per open connection: a message to push, `None` drops it.
        conns: Vec<flume::Sender<Option<Value>>>,
        closed: usize,
        /// Subscription ids of the older protocol, by name.
        sub_ids: Vec<(String, String)>,
        /// VM 2 stops while the next full `vm.query` is being answered.
        stops_meanwhile: bool,
        /// Every answer comes this much later (answers don't wait for each other).
        delay: Duration,
        /// Connections taken so far.
        accepted: usize,
        /// The only API key or password that signs in (`None`: any does).
        secret: Option<&'static str>,
    }

    impl Nas {
        fn new(legacy: bool) -> Nas {
            Nas {
                legacy,
                version: if legacy {
                    "TrueNAS-SCALE-24.10.2"
                } else {
                    "TrueNAS-25.10.1"
                },
                vms: vec![
                    json!({"id": 1, "name": "web", "status": {"state": "RUNNING"}, "devices": []}),
                    json!({"id": 2, "name": "db", "status": {"state": "RUNNING"}, "devices": []}),
                ],
                apps: vec![json!({
                    "id": "plex", "name": "plex", "state": "RUNNING",
                    "active_workloads": {"container_details": [
                        {"id": "aaaaaaaaaaaaaaaa1", "service_name": "plex", "image": "plex:1", "state": "running"},
                        {"id": "bbbbbbbbbbbbbbbb2", "service_name": "db", "image": "postgres:16", "state": "running"}
                    ]}
                })],
                subscribe_ok: true,
                log: Vec::new(),
                shells: Vec::new(),
                display_uri: "/vm/display/7/vnc.html?autoconnect=1&path=vm%2Fdisplay%2F7%2Fwebsockify".into(),
                conns: Vec::new(),
                closed: 0,
                sub_ids: Vec::new(),
                stops_meanwhile: false,
                delay: Duration::ZERO,
                accepted: 0,
                secret: None,
            }
        }

        fn note(&self, msg: &str, collection: &str, id: Value) -> Value {
            if self.legacy {
                json!({"msg": msg, "collection": collection, "id": id, "fields": {}})
            } else {
                json!({"jsonrpc": "2.0", "method": "collection_update",
                       "params": {"msg": msg, "collection": collection, "id": id, "fields": {}}})
            }
        }

        fn push(&mut self, v: Value) {
            self.conns.retain(|c| c.send(Some(v.clone())).is_ok());
        }

        fn drop_all(&mut self) {
            for c in self.conns.drain(..) {
                let _ = c.send(None);
            }
        }

        fn calls(&self, method: &str) -> usize {
            self.log.iter().filter(|l| *l == &format!("call:{method}")).count()
        }
    }

    fn filtered(list: &[Value], params: &Value) -> Vec<Value> {
        match params[0][0].as_array() {
            Some(f) if f[0] == "id" && f[1] == "in" => {
                let ids = f[2].as_array().cloned().unwrap_or_default();
                list.iter().filter(|v| ids.contains(&v["id"])).cloned().collect()
            }
            _ => list.to_vec(),
        }
    }

    /// Answer a call: `Ok(result)` or `Err((errname, reason, json-rpc code))`.
    fn nas_answer(
        nas: &mut Nas,
        method: &str,
        params: &Value,
    ) -> std::result::Result<Value, (&'static str, &'static str, i64)> {
        let filter = params[0].is_array() && !params[0].as_array().unwrap().is_empty();
        nas.log
            .push(format!("call:{method}{}", if filter { "[filtered]" } else { "" }));
        match method {
            "auth.login_ex" => {
                let given = &params[0];
                let right = nas
                    .secret
                    .is_none_or(|s| given["api_key"] == s || given["password"] == s);
                Ok(json!({"response_type": if right { "SUCCESS" } else { "AUTH_ERR" }}))
            }
            "auth.login_with_api_key" => Ok(json!(nas.secret.is_none_or(|s| params[0] == s))),
            "system.info" => Ok(json!({"hostname": "nas", "version": nas.version, "cores": 4})),
            "vm.query" => Ok(Value::Array(filtered(&nas.vms, params))),
            // Told to start or resume: it runs from then on.
            "vm.start" | "vm.resume" => {
                for vm in nas.vms.iter_mut().filter(|vm| vm["id"] == params[0]) {
                    vm["status"]["state"] = json!("RUNNING");
                }
                Ok(Value::Null)
            }
            "app.query" => Ok(Value::Array(filtered(&nas.apps, params))),
            // Some versions take a subscription to a list they lack, others don't.
            "core.subscribe" if params[0] == "virt.instance.query" => Err(("ENOENT", "Not found", -32001)),
            "core.subscribe" if nas.subscribe_ok => {
                nas.log.push(format!("sub:{}", params[0].as_str().unwrap_or("")));
                Ok(json!(format!("sub-{}", nas.log.len())))
            }
            "core.subscribe" => Err(("EACCES", "Not allowed to subscribe", -32001)),
            "core.ping" => Ok(json!("pong")),
            "vm.get_display_web_uri" => Ok(json!({"uri": nas.display_uri, "error": null})),
            "auth.generate_token" => Ok(json!("tok")),
            "core.resize_shell" => Ok(json!(true)),
            _ => Err(("ENOMETHOD", "Method does not exist", -32601)),
        }
    }

    /// One connection to the fake: the API, the web shell or a web display.
    async fn nas_conn(sock: tokio::net::TcpStream, nas: Arc<std::sync::Mutex<Nas>>) {
        let (legacy, delay) = {
            let mut n = nas.lock().unwrap();
            n.accepted += 1;
            (n.legacy, n.delay)
        };
        tokio::time::sleep(delay).await;
        let api_path = if legacy { "/websocket" } else { "/api/current" };
        let paths = [api_path, "/websocket/shell/", "/vm/display/7/websockify"];
        let Some((req_line, _, mut ws)) = crate::web::tests::accept_ws_at(sock, &paths).await else {
            return;
        };
        if req_line.contains("/vm/display/") {
            server_send_ws_bin(&mut ws.stream, b"RFB 003.008\n").await;
            let _ = ws.read_msg().await;
            return;
        }
        if req_line.contains("/websocket/shell/") {
            let Ok(Some(WsMsg::Text(b) | WsMsg::Binary(b))) = ws.read_msg().await else {
                return;
            };
            let v: Value = serde_json::from_slice(&b).unwrap();
            nas.lock().unwrap().shells.push(v["options"].clone());
            server_send_ws(&mut ws.stream, 0x01, br#"{"msg":"connected","id":"shell-1"}"#).await;
            server_send_ws_bin(&mut ws.stream, b"login: ").await;
            while let Ok(Some(_)) = ws.read_msg().await {}
            return;
        }
        let (ptx, prx) = flume::unbounded::<Option<Value>>();
        nas.lock().unwrap().conns.push(ptx);
        let mut late: std::collections::VecDeque<(tokio::time::Instant, String)> = Default::default();
        loop {
            let due = late.front().map(|(at, _)| *at);
            tokio::select! {
                _ = tokio::time::sleep_until(due.unwrap_or_else(tokio::time::Instant::now)), if due.is_some() => {
                    let (_, text) = late.pop_front().unwrap();
                    server_send_ws(&mut ws.stream, 0x01, text.as_bytes()).await;
                }
                msg = ws.read_msg() => {
                    let Ok(Some(WsMsg::Text(b))) = msg else { break };
                    let v: Value = serde_json::from_slice(&b).unwrap();
                    if v["msg"] == "connect" {
                        server_send_ws(&mut ws.stream, 0x01, br#"{"msg":"connected","session":"s"}"#).await;
                        continue;
                    }
                    if v["msg"] == "sub" {
                        let (name, id) = (v["name"].as_str().unwrap().to_string(), v["id"].as_str().unwrap().to_string());
                        let ok = {
                            let mut n = nas.lock().unwrap();
                            n.log.push(format!("sub:{name}"));
                            n.sub_ids.push((name.clone(), id.clone()));
                            n.subscribe_ok
                        };
                        if !ok {
                            let nosub = json!({"msg": "nosub", "id": id, "error": {"error": 13, "errname": "EACCES", "reason": "Not allowed to subscribe"}});
                            server_send_ws(&mut ws.stream, 0x01, nosub.to_string().as_bytes()).await;
                        } else if name.starts_with("app.container_log_follow") {
                            for line in ["first line", "second line\n"] {
                                let ev = json!({"msg": "added", "collection": name, "fields": {"data": line}});
                                server_send_ws(&mut ws.stream, 0x01, ev.to_string().as_bytes()).await;
                            }
                        }
                        continue;
                    }
                    let method = v["method"].as_str().unwrap_or("").to_string();
                    let answer = nas_answer(&mut nas.lock().unwrap(), &method, &v["params"]);
                    let reply = match (legacy, answer) {
                        (true, Ok(r)) => json!({"msg": "result", "id": v["id"], "result": r}),
                        (true, Err((errname, reason, _))) => {
                            json!({"msg": "result", "id": v["id"], "error": {"error": 2, "errname": errname, "reason": reason}})
                        }
                        (false, Ok(r)) => json!({"jsonrpc": "2.0", "id": v["id"], "result": r}),
                        (false, Err((errname, reason, code))) => json!({"jsonrpc": "2.0", "id": v["id"],
                            "error": {"code": code, "message": reason, "data": {"errname": errname, "reason": reason}}}),
                    };
                    let meanwhile = {
                        let mut n = nas.lock().unwrap();
                        let stops = method == "vm.query" && std::mem::take(&mut n.stops_meanwhile);
                        if stops {
                            n.vms[1]["status"]["state"] = json!("STOPPED");
                        }
                        stops.then(|| n.note("changed", "vm.query", json!(2)))
                    };
                    if let Some(ev) = meanwhile {
                        server_send_ws(&mut ws.stream, 0x01, ev.to_string().as_bytes()).await;
                    }
                    let name = v["params"][0].as_str().unwrap_or("");
                    let logs = method == "core.subscribe"
                        && reply.get("result").is_some()
                        && name.starts_with("app.container_log_follow");
                    let line = |text: &str| {
                        json!({"jsonrpc": "2.0", "method": "collection_update",
                               "params": {"msg": "added", "collection": name, "fields": {"data": text}}})
                        .to_string()
                    };
                    // The first line comes even before the answer.
                    if logs {
                        server_send_ws(&mut ws.stream, 0x01, line("first line").as_bytes()).await;
                    }
                    if delay.is_zero() {
                        server_send_ws(&mut ws.stream, 0x01, reply.to_string().as_bytes()).await;
                    } else {
                        late.push_back((tokio::time::Instant::now() + delay, reply.to_string()));
                    }
                    if logs {
                        server_send_ws(&mut ws.stream, 0x01, line("second line\n").as_bytes()).await;
                    }
                }
                push = prx.recv_async() => match push {
                    Ok(Some(v)) => server_send_ws(&mut ws.stream, 0x01, v.to_string().as_bytes()).await,
                    _ => break,
                },
            }
        }
        nas.lock().unwrap().closed += 1;
    }

    /// Serve `nas` for `host` (dialed in the clear on 127.0.0.1).
    fn fake_nas(host: &str, nas: Nas) -> (u16, Arc<std::sync::Mutex<Nas>>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        crate::web::fake::register(host, port);
        let nas = Arc::new(std::sync::Mutex::new(nas));
        let n = nas.clone();
        runtime().spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            while let Ok((sock, _)) = listener.accept().await {
                tokio::spawn(nas_conn(sock, n.clone()));
            }
        });
        (port, nas)
    }

    fn nas_target(host: &str, port: u16) -> TrueNasTarget {
        TrueNasTarget {
            mode: TrueNasMode::Server,
            host: host.into(),
            port,
            user: "admin".into(),
            ..Default::default()
        }
    }

    async fn next_event(rx: &flume::Receiver<LiveEvent>) -> LiveEvent {
        tokio::time::timeout(Duration::from_secs(5), rx.recv_async())
            .await
            .expect("no live event in time")
            .expect("the watch ended")
    }

    #[test]
    fn live_dashboard_follows_events_and_reconciles_after_a_drop() {
        let host = "nas-live.test";
        let mut busy = Nas::new(false);
        busy.stops_meanwhile = true;
        let (port, nas) = fake_nas(host, busy);
        let (etx, erx) = flume::unbounded();
        let (ctx, crx) = flume::unbounded();
        runtime().spawn(watch(nas_target(host, port), "1-key".into(), etx, crx));
        runtime().block_on(async {
            let LiveEvent::Snapshot { snapshot, calls, .. } = next_event(&erx).await else {
                panic!("a full reading first");
            };
            assert_eq!(snapshot.resources.len(), 3);
            assert!(calls >= 6);
            let LiveEvent::State(LiveState::Live { manual }) = next_event(&erx).await else {
                panic!("then live");
            };
            assert!(manual.is_empty());
            {
                let n = nas.lock().unwrap();
                let subs: Vec<&String> = n.log.iter().filter(|l| l.starts_with("sub:")).collect();
                assert_eq!(subs, ["sub:vm.query", "sub:container.query", "sub:app.query"]);
            }
            // What changed while the lists were being read is not missed.
            let LiveEvent::Changed(items) = next_event(&erx).await else {
                panic!("expected the change made meanwhile");
            };
            assert_eq!((items[0].id.as_str(), items[0].status.as_str()), ("2", "stopped"));

            // A VM stops: only it is read again.
            {
                let mut n = nas.lock().unwrap();
                n.vms[0]["status"]["state"] = json!("STOPPED");
                let ev = n.note("changed", "vm.query", json!(1));
                n.push(ev);
            }
            let LiveEvent::Changed(items) = next_event(&erx).await else {
                panic!("expected a change");
            };
            assert_eq!((items[0].id.as_str(), items[0].status.as_str()), ("1", "stopped"));
            assert_eq!(nas.lock().unwrap().log.last().unwrap(), "call:vm.query[filtered]");

            // Refreshed by hand: the same connection, only what this version has.
            ctx.send(LiveCommand::Reload).unwrap();
            let LiveEvent::Snapshot { calls, .. } = next_event(&erx).await else {
                panic!("expected a full reading");
            };
            assert_eq!(calls, 3, "{:?}", nas.lock().unwrap().log);

            // An app goes away: passed on without asking.
            {
                let mut n = nas.lock().unwrap();
                n.apps.clear();
                let ev = n.note("removed", "app.query", json!("plex"));
                n.push(ev);
            }
            let LiveEvent::Removed(gone) = next_event(&erx).await else {
                panic!("expected a removal");
            };
            assert_eq!(gone, [(Api::App, "plex".to_string())]);

            // Many at once: the whole list.
            {
                let mut n = nas.lock().unwrap();
                for id in 1..=10 {
                    let ev = n.note("changed", "vm.query", json!(id));
                    n.push(ev);
                }
            }
            let LiveEvent::Replace { api, items } = next_event(&erx).await else {
                panic!("expected the whole list");
            };
            assert_eq!((api, items.len()), (Api::Vm, 2));

            // The connection drops; meanwhile a VM appears and another goes.
            {
                let mut n = nas.lock().unwrap();
                n.drop_all();
                n.vms.remove(1);
                n.vms
                    .push(json!({"id": 3, "name": "new", "status": {"state": "RUNNING"}, "devices": []}));
                n.log.clear();
            }
            let LiveEvent::State(LiveState::Reconnecting { in_secs: 2 }) = next_event(&erx).await else {
                panic!("expected a reconnection");
            };
            ctx.send(LiveCommand::Reload).unwrap();
            let LiveEvent::Snapshot { snapshot, .. } = next_event(&erx).await else {
                panic!("a full reading after reconnecting");
            };
            let names: Vec<&str> = snapshot.resources.iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, ["new", "web"]);
            assert!(matches!(
                next_event(&erx).await,
                LiveEvent::State(LiveState::Live { .. })
            ));
            {
                let n = nas.lock().unwrap();
                // Subscribed before reading; what the version lacks is not asked again.
                let sub = n.log.iter().position(|l| l == "sub:vm.query").unwrap();
                let list = n.log.iter().position(|l| l == "call:vm.query").unwrap();
                assert!(sub < list, "{:?}", n.log);
                assert_eq!(
                    n.calls("container.query") + n.calls("virt.instance.query"),
                    0,
                    "{:?}",
                    n.log
                );
            }

            // The dashboard goes away: so does its connection.
            let closed = nas.lock().unwrap().closed;
            drop(ctx);
            assert!(
                tokio::time::timeout(Duration::from_secs(5), erx.recv_async())
                    .await
                    .unwrap()
                    .is_err()
            );
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(nas.lock().unwrap().closed, closed + 1);
        });
    }

    #[test]
    fn older_and_restricted_servers_are_refreshed_by_hand() {
        // The older protocol: events by `sub`, refused by `nosub`.
        let host = "nas-legacy.test";
        let (port, nas) = fake_nas(host, Nas::new(true));
        let (etx, erx) = flume::unbounded();
        let (_ctx, crx) = flume::unbounded();
        runtime().spawn(watch(nas_target(host, port), "1-key".into(), etx, crx));
        runtime().block_on(async {
            assert!(matches!(next_event(&erx).await, LiveEvent::Snapshot { .. }));
            assert!(matches!(
                next_event(&erx).await,
                LiveEvent::State(LiveState::Live { .. })
            ));
            {
                let mut n = nas.lock().unwrap();
                n.vms[1]["status"]["state"] = json!("STOPPED");
                let ev = n.note("changed", "vm.query", json!(2));
                n.push(ev);
            }
            let LiveEvent::Changed(items) = next_event(&erx).await else {
                panic!("expected a change");
            };
            assert_eq!(items[0].status, "stopped");
            // TrueNAS ends one subscription, then the other (those of lists it lacks don't count).
            let mut ids = nas.lock().unwrap().sub_ids.clone();
            ids.sort_by_key(|(name, _)| ["vm.query", "app.query"].iter().position(|l| l == name));
            let lacked = ids.iter().filter(|(n, _)| n != "vm.query" && n != "app.query").count();
            assert_eq!(lacked, 2);
            for (_, id) in &ids[..lacked] {
                nas.lock()
                    .unwrap()
                    .push(json!({"msg": "nosub", "id": id, "error": {"reason": "no such list"}}));
            }
            for (i, (_, id)) in ids[lacked..].iter().enumerate() {
                let nosub = json!({"msg": "nosub", "id": id, "error": {"errname": "EPERM", "reason": "gone"}});
                nas.lock().unwrap().push(nosub);
                match next_event(&erx).await {
                    LiveEvent::State(state) if i == 0 => {
                        assert_eq!(
                            state,
                            LiveState::Live {
                                manual: vec!["vm.query".into()]
                            }
                        );
                        assert!(!state.follows(Api::Vm) && state.follows(Api::App));
                    }
                    LiveEvent::State(LiveState::Unavailable(why)) if i == 1 => assert_eq!(why, "gone"),
                    other => panic!("unexpected {other:?}"),
                }
            }
            assert!(
                tokio::time::timeout(Duration::from_secs(5), erx.recv_async())
                    .await
                    .unwrap()
                    .is_err()
            );
        });

        // An account that may not subscribe: the reading, then refresh by hand.
        let host = "nas-restricted.test";
        let mut restricted = Nas::new(false);
        restricted.subscribe_ok = false;
        let (port, _nas) = fake_nas(host, restricted);
        let (etx, erx) = flume::unbounded();
        let (_ctx, crx) = flume::unbounded();
        runtime().spawn(watch(nas_target(host, port), "1-key".into(), etx, crx));
        runtime().block_on(async {
            assert!(matches!(next_event(&erx).await, LiveEvent::Snapshot { .. }));
            let LiveEvent::State(LiveState::Unavailable(why)) = next_event(&erx).await else {
                panic!("expected no live updates");
            };
            assert!(why.contains("Not allowed"), "{why}");
        });

        // A server that doesn't answer ends the watch with the reason.
        let host = "nas-down.test";
        let closed = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        crate::web::fake::register(host, closed);
        let (etx, erx) = flume::unbounded();
        let (_ctx, crx) = flume::unbounded();
        runtime().spawn(watch(nas_target(host, closed), "1-key".into(), etx, crx));
        runtime().block_on(async {
            assert!(matches!(next_event(&erx).await, LiveEvent::Failed(_)));
        });
    }

    #[test]
    fn container_logs_follow_the_container_asked_for() {
        let host = "nas-logs.test";
        let (port, nas) = fake_nas(host, Nas::new(false));
        runtime().block_on(async {
            let app = parse_app(&nas.lock().unwrap().apps[0]).unwrap();
            let target = |service: &str| TrueNasTarget {
                mode: TrueNasMode::Machine,
                resource: ResourceKind::App,
                machine: "plex".into(),
                service: service.into(),
                console: ConsoleKind::Logs,
                ..nas_target(host, port)
            };
            let (screen_tx, screen_rx) = flume::bounded(256);
            let (keys_tx, keys_rx) = flume::unbounded();
            let (_itx, input) = flume::unbounded();
            let tty = Tty::new(screen_tx.clone(), keys_rx.clone());
            let link = crate::session::Link::default();
            let mut api = open_quiet(host, port, TrueNasAuth::ApiKey, "admin", "1-key", None).await.unwrap();
            let t = target("bbbbbbbbbbbbbbbb2");
            let logs = run_logs(&mut api, &t, &app, &tty, &screen_tx, &keys_rx, &input, &link);
            let read = async {
                let mut text = String::new();
                while !text.contains("second line\r\n") {
                    let chunk = tokio::time::timeout(Duration::from_secs(5), screen_rx.recv_async()).await.unwrap().unwrap();
                    text.push_str(&String::from_utf8_lossy(&chunk));
                }
                // Closing the pane stops it.
                drop(keys_tx);
                text
            };
            let (r, text) = tokio::join!(logs, read);
            r.unwrap();
            assert!(text.contains("Logs of db in “plex” · container bbbbbbbbbbbb · postgres:16"), "{text}");
            assert!(text.contains("first line\r\nsecond line\r\n"), "{text}");
            assert_eq!(link.load(Ordering::Relaxed), crate::session::LINK_UP);
            let sub = nas.lock().unwrap().log.iter().find(|l| l.starts_with("sub:app.container_log_follow")).cloned().unwrap();
            assert!(sub.contains(r#""container_id":"bbbbbbbbbbbbbbbb2""#) && sub.contains(r#""tail_lines":500"#), "{sub}");
            let closed = nas.lock().unwrap().closed;
            drop(api);
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(nas.lock().unwrap().closed, closed + 1);

            // Another container, never: one that is gone, or an ambiguous choice.
            let (_k, keys_rx) = flume::unbounded();
            let mut api = open_quiet(host, port, TrueNasAuth::ApiKey, "admin", "1-key", None).await.unwrap();
            for (service, says) in [("cccccccccccccccc3", "is gone"), ("", "several containers")] {
                let e = run_logs(&mut api, &target(service), &app, &tty, &screen_tx, &keys_rx, &input, &link)
                    .await
                    .unwrap_err();
                assert!(format!("{e:#}").contains(says), "{e:#}");
            }
            // Not allowed: said so.
            nas.lock().unwrap().subscribe_ok = false;
            let e = run_logs(&mut api, &target("plex"), &app, &tty, &screen_tx, &keys_rx, &input, &link)
                .await
                .unwrap_err();
            assert!(format!("{e:#}").contains("doesn't let this account read the logs"), "{e:#}");
            // The stream ends: said so too.
            nas.lock().unwrap().subscribe_ok = true;
            let plex = target("plex");
            let (ended, push) = tokio::join!(
                run_logs(&mut api, &plex, &app, &tty, &screen_tx, &keys_rx, &input, &link),
                async {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    nas.lock().unwrap().push(json!({"jsonrpc": "2.0", "method": "notify_unsubscribed",
                        "params": {"collection": "app.container_log_follow:x", "error": {"reason": "container exited"}}}));
                }
            );
            let () = push;
            assert!(format!("{:#}", ended.unwrap_err()).contains("container exited"));
        });
        assert_eq!(log_text("a\r\nb"), b"a\r\nb\r\n");
    }

    #[test]
    fn loopback_displays_go_through_the_web_display_or_fall_back_to_serial() {
        assert_eq!(
            display_ws_path("https://nas:443/vm/display/7/vnc.html?autoconnect=1&path=vm%2Fdisplay%2F7%2Fwebsockify")
                .as_deref(),
            Some("/vm/display/7/websockify")
        );
        assert_eq!(
            display_ws_path("/vm/display/7/vnc.html").as_deref(),
            Some("/vm/display/7/websockify")
        );
        assert_eq!(display_ws_path("/a/vnc.html?path=%2F%2Fevil"), None);
        assert_eq!(
            display_ws_path("https://nas/vm/display/4/spice_auto.html?path=vm%2Fdisplay%2F4%2F&autoconnect=1")
                .as_deref(),
            Some("/vm/display/4/")
        );

        // Display URI port extraction: IPv4, IPv6, explicit port, omitted port (443), relative.
        assert_eq!(
            display_uri_port("https://192.168.1.10:5901/vm/display/7/vnc.html", 8443),
            5901
        );
        assert_eq!(
            display_uri_port("https://192.168.1.10/vm/display/7/vnc.html", 8443),
            443
        );
        assert_eq!(
            display_uri_port("https://[fd00::1]:5901/vm/display/7/vnc.html", 8443),
            5901
        );
        assert_eq!(display_uri_port("https://[fd00::1]/vm/display/7/vnc.html", 8443), 443);
        assert_eq!(display_uri_port("/vm/display/7/vnc.html", 8443), 8443);
        assert_eq!(
            display_uri_port("https://nas.lan:8443/vm/display/7/vnc.html", 443),
            8443
        );

        // The web display: TrueNAS's WebSocket, on the port returned by vm.get_display_web_uri.
        let host = "127.0.0.1";
        let (port, nas) = fake_nas(host, Nas::new(false));
        let display_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        display_listener.set_nonblocking(true).unwrap();
        let display_port = display_listener.local_addr().unwrap().port();
        crate::web::fake::register(host, display_port);
        nas.lock().unwrap().display_uri = format!(
            "https://{host}:{display_port}/vm/display/7/vnc.html?autoconnect=1&path=vm%2Fdisplay%2F7%2Fwebsockify"
        );
        runtime().block_on(async {
            use tokio::io::AsyncReadExt;
            let disp_server = tokio::spawn(async move {
                let listener = tokio::net::TcpListener::from_std(display_listener).unwrap();
                let (sock, _) = listener.accept().await.unwrap();
                let (_, headers, mut ws) = crate::web::tests::accept_ws_at(sock, &["/vm/display/7/websockify"])
                    .await
                    .unwrap();
                let expected_host = format!("{host}:{display_port}");
                assert_eq!(headers.get("host").map(String::as_str), Some(expected_host.as_str()));
                server_send_ws_bin(&mut ws.stream, b"RFB 003.008\n").await;
                let _ = ws.read_msg().await;
            });
            let mut api = open_quiet(host, port, TrueNasAuth::ApiKey, "admin", "1-key", None)
                .await
                .unwrap();
            let target = nas_target(host, port);
            let res = parse_vm(&json!({"id": 7, "name": "lab", "status": {"state": "RUNNING"}})).unwrap();
            let (stx, _srx) = flume::unbounded();
            let (_ktx, krx) = flume::unbounded();
            let tty = Tty::new(stx, krx);
            let route = Route::web(&mut api, &target, &res, DisplayKind::Vnc).await.unwrap();
            let mut stream = route.open(&target, &tty).await.unwrap();
            let mut banner = [0u8; 12];
            stream.read_exact(&mut banner).await.unwrap();
            assert_eq!(&banner, b"RFB 003.008\n");
            drop(stream);
            disp_server.await.unwrap();
        });

        // Loopback VNC with web=false fails before prompting for VNC password.
        nas.lock().unwrap().vms = vec![json!({"id": 7, "name": "lab", "status": {"state": "RUNNING"},
            "devices": [{"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5900, "bind": "127.0.0.1", "web": false, "password_configured": true}}]})];
        runtime().block_on(async {
            let target = TrueNasTarget {
                mode: TrueNasMode::Machine,
                resource: ResourceKind::Vm,
                machine: "lab".into(),
                console: ConsoleKind::Vnc,
                ..nas_target(host, port)
            };
            let (screen_tx, screen_rx) = flume::bounded(256);
            let (keys_tx, keys_rx) = flume::unbounded();
            let (resize_tx, resize_rx) = flume::unbounded();
            keys_tx.send(b"1-key\r".to_vec()).unwrap();
            let session = Session::from_streams(
                GridSize { cols: 80, rows: 24 },
                Box::new(ChanReader {
                    rx: flume::unbounded().1,
                    pending: Vec::new(),
                }),
                Box::new(ChanWriter(flume::unbounded().0)),
                Box::new(TermResizer(resize_tx)),
            );
            let (remote, input) = Remote::new(session.waker());
            let tty = Tty::new(screen_tx.clone(), keys_rx.clone());
            let mut size = GridSize { cols: 80, rows: 24 };
            let err = tokio::time::timeout(
                Duration::from_secs(5),
                run_machine(
                    &target,
                    Attempt::Asked,
                    &tty,
                    &remote,
                    &input,
                    &screen_tx,
                    &keys_rx,
                    &resize_rx,
                    &mut size,
                ),
            )
            .await
            .expect("must not block prompting for VNC password")
            .unwrap_err();
            assert!(format!("{err:#}").contains("only listens on 127.0.0.1"), "{err:#}");
            let output: String = screen_rx
                .drain()
                .map(|c| String::from_utf8_lossy(&c).into_owned())
                .collect();
            assert!(
                !output.contains("VNC password"),
                "must not prompt before loopback check: {output}"
            );
        });

        // VNC that can't be reached, in Auto: the serial console instead.
        let closed_port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        nas.lock().unwrap().vms = vec![json!({"id": 7, "name": "lab", "status": {"state": "RUNNING"},
            "devices": [{"attributes": {"dtype": "DISPLAY", "type": "VNC", "port": closed_port}}]})];
        runtime().block_on(async {
            let target = TrueNasTarget {
                mode: TrueNasMode::Machine,
                resource: ResourceKind::Vm,
                machine: "lab".into(),
                ..nas_target(host, port)
            };
            let (screen_tx, screen_rx) = flume::bounded(256);
            let (keys_tx, keys_rx) = flume::unbounded();
            let (resize_tx, resize_rx) = flume::unbounded();
            keys_tx.send(b"1-key\r".to_vec()).unwrap();
            let session = Session::from_streams(
                GridSize { cols: 80, rows: 24 },
                Box::new(ChanReader {
                    rx: flume::unbounded().1,
                    pending: Vec::new(),
                }),
                Box::new(ChanWriter(flume::unbounded().0)),
                Box::new(TermResizer(resize_tx)),
            );
            let (remote, input) = Remote::new(session.waker());
            let tty = Tty::new(screen_tx.clone(), keys_rx.clone());
            let mut size = GridSize { cols: 80, rows: 24 };
            let run = run_machine(
                &target,
                Attempt::Asked,
                &tty,
                &remote,
                &input,
                &screen_tx,
                &keys_rx,
                &resize_rx,
                &mut size,
            );
            let read = async {
                let mut text = String::new();
                while !text.contains("login: ") {
                    let chunk = tokio::time::timeout(Duration::from_secs(10), screen_rx.recv_async())
                        .await
                        .unwrap()
                        .unwrap();
                    text.push_str(&String::from_utf8_lossy(&chunk));
                }
                drop(keys_tx);
                text
            };
            let (r, text) = tokio::join!(run, read);
            r.unwrap();
            assert!(text.contains("opening the serial console instead"), "{text}");
            assert_eq!(nas.lock().unwrap().shells, [json!({"vm_id": 7})]);
        });
    }

    /// The SPICE display as TrueNAS sets it up: each channel is a WebSocket of
    /// its own on the web display, and TrueNAS's password goes by itself; one
    /// the display refuses is asked for.
    #[test]
    fn spice_displays_open_through_the_web_display() {
        let host = "nas-spice.test";
        let (port, nas) = fake_nas(host, Nas::new(false));
        let display = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        display.set_nonblocking(true).unwrap();
        let display_port = display.local_addr().unwrap().port();
        crate::web::fake::register(host, display_port);
        {
            let mut nas = nas.lock().unwrap();
            nas.display_uri = format!(
                "https://{host}:{display_port}/vm/display/3/spice_auto.html?path=vm%2Fdisplay%2F3%2F&autoconnect=1"
            );
            nas.vms = vec![
                json!({"id": 7, "name": "lab", "status": {"state": "RUNNING"}, "devices": [{"attributes":
                {"dtype": "DISPLAY", "type": "SPICE", "port": 5900, "bind": "127.0.0.1", "web": true, "password": "clave1"}}]}),
            ];
        }
        // Channels that linked; the first password is refused.
        let linked = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = linked.clone();
        runtime().spawn(async move {
            let listener = tokio::net::TcpListener::from_std(display).unwrap();
            let mut refuse = true;
            while let Ok((sock, _)) = listener.accept().await {
                let (_, _, ws) = crate::web::tests::accept_ws_at(sock, &["/vm/display/3/"])
                    .await
                    .unwrap();
                let (bytes, seen) = (crate::web::tests::server_byte_stream(ws), seen.clone());
                let refused = std::mem::take(&mut refuse);
                tokio::spawn(crate::spice::testing::serve(bytes, refused, move |channel| {
                    seen.lock().unwrap().push(channel)
                }));
            }
        });
        runtime().block_on(async {
            let target = TrueNasTarget {
                mode: TrueNasMode::Machine,
                machine: "lab".into(),
                ..nas_target(host, port)
            };
            let (screen_tx, screen_rx) = flume::unbounded();
            let (keys_tx, keys_rx) = flume::unbounded();
            let (_resize, resize_rx) = flume::unbounded();
            let (wake, _woken) = flume::unbounded();
            let (remote, input) = Remote::new(wake);
            let shown = remote.clone();
            keys_tx.send(b"1-key\r".to_vec()).unwrap();
            let run = tokio::spawn(async move {
                let tty = Tty::new(screen_tx.clone(), keys_rx.clone());
                let mut size = GridSize { cols: 80, rows: 24 };
                run_machine(
                    &target,
                    Attempt::Asked,
                    &tty,
                    &shown,
                    &input,
                    &screen_tx,
                    &keys_rx,
                    &resize_rx,
                    &mut size,
                )
                .await
            });
            let mut text = String::new();
            while !text.contains("SPICE password of “lab”: ") {
                let chunk = tokio::time::timeout(Duration::from_secs(10), screen_rx.recv_async()).await;
                text.push_str(&String::from_utf8_lossy(&chunk.expect(&text).unwrap()));
            }
            assert!(text.contains("through TrueNAS's web display"), "{text}");
            assert!(text.contains("refused the password that TrueNAS has for it"), "{text}");
            keys_tx.send(b"clave2\r".to_vec()).unwrap();
            let start = std::time::Instant::now();
            while !remote.is_active() {
                assert!(start.elapsed() < Duration::from_secs(10), "nothing was shown");
                assert!(!run.is_finished());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            assert_eq!(remote.screen.lock().unwrap().width, 4);
            let mut channels = linked.lock().unwrap().clone();
            assert_eq!(channels.remove(0), 1, "main goes first");
            channels.sort();
            assert_eq!(channels, [2, 3, 4], "display, inputs and cursor");
            // The connection to the API isn't kept meanwhile.
            assert_eq!(nas.lock().unwrap().closed, 1);
            remote.input.send(Input::Close).unwrap();
            run.await.unwrap().unwrap();
        });
    }

    /// One attempt at the console `target` names, typing `typed` when asked:
    /// how it ended (it leaves once its shell is up) and what it printed.
    fn machine_attempt(target: &TrueNasTarget, attempt: Attempt, typed: &[&str]) -> (Result<()>, String) {
        runtime().block_on(async {
            let (screen_tx, screen_rx) = flume::unbounded();
            let (keys_tx, keys_rx) = flume::unbounded();
            let (_resize, resize_rx) = flume::unbounded();
            let (wake, _woken) = flume::unbounded();
            let (remote, input) = Remote::new(wake);
            for line in typed {
                keys_tx.send(format!("{line}\r").into_bytes()).unwrap();
            }
            let tty = Tty::new(screen_tx.clone(), keys_rx.clone());
            let mut size = GridSize { cols: 80, rows: 24 };
            let run = run_machine(
                target, attempt, &tty, &remote, &input, &screen_tx, &keys_rx, &resize_rx, &mut size,
            );
            tokio::pin!(run);
            let (mut keys, mut text) = (Some(keys_tx), String::new());
            let ended = tokio::time::timeout(Duration::from_secs(20), async {
                loop {
                    tokio::select! {
                        r = &mut run => break r,
                        chunk = screen_rx.recv_async() => {
                            text.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
                            if text.contains("login: ") {
                                keys.take();
                            }
                        }
                    }
                }
            })
            .await
            .expect("the attempt didn't end");
            text.extend(screen_rx.drain().map(|c| String::from_utf8_lossy(&c).into_owned()));
            (ended, text)
        })
    }

    #[test]
    fn reconnecting_by_itself_never_starts_or_resumes_a_machine() {
        let host = "nas-retry.test";
        let mut off = Nas::new(false);
        off.vms[0]["status"]["state"] = json!("STOPPED");
        off.vms[1]["status"]["state"] = json!("SUSPENDED");
        let (port, nas) = fake_nas(host, off);
        let console = |machine: &str| TrueNasTarget {
            mode: TrueNasMode::Machine,
            machine: machine.into(),
            auto_start: true,
            ..nas_target(host, port)
        };
        let told = || {
            let n = nas.lock().unwrap();
            (n.calls("vm.start"), n.calls("vm.resume"))
        };
        // "Start automatically" is for an attempt the user asked for.
        for (machine, how) in [("web", "is stopped"), ("db", "is paused")] {
            let (ended, text) = machine_attempt(&console(machine), Attempt::Alone, &["1-key"]);
            let e = ended.unwrap_err();
            assert!(e.is::<Refused>() && format!("{e:#}").contains(how), "{e:#}\n{text}");
            assert_eq!(told(), (0, 0), "{text}");
        }
        // The first one of a tab, or R: started, once.
        let (ended, text) = machine_attempt(&console("web"), Attempt::Asked, &["1-key"]);
        ended.unwrap();
        assert!(text.contains("starting it automatically"), "{text}");
        assert_eq!(told(), (1, 0));
        let (ended, text) = machine_attempt(&console("db"), Attempt::Asked, &["1-key"]);
        ended.unwrap();
        assert!(text.contains("resuming it automatically"), "{text}");
        assert_eq!(told(), (1, 1));
        // Running: nothing to start, whoever is behind the attempt.
        machine_attempt(&console("web"), Attempt::Alone, &["1-key"]).0.unwrap();
        assert_eq!(told(), (1, 1));
    }

    #[test]
    fn a_start_that_times_out_is_a_refusal_for_the_attempt_that_asked_for_it() {
        let host = "nas-slow.test";
        let mut off = Nas::new(false);
        off.vms[0]["status"]["state"] = json!("STOPPED");
        let (port, _nas) = fake_nas(host, off);
        runtime().block_on(async {
            let mut api = open_quiet(host, port, TrueNasAuth::ApiKey, "admin", "1-key", None)
                .await
                .unwrap();
            let res = parse_vm(&json!({"id": 1, "name": "web", "status": {"state": "STOPPED"}})).unwrap();
            // Told to start by this attempt: the next one must not tell it again by itself.
            let e = wait_started(&mut api, &res, Duration::ZERO, None, true)
                .await
                .unwrap_err();
            assert!(e.is::<Refused>(), "{e:#}");
            assert!(format!("{e:#}").contains("Timed out waiting for the machine to start"));
            // It was starting already: waiting for it again tells it nothing.
            let e = wait_started(&mut api, &res, Duration::ZERO, None, false)
                .await
                .unwrap_err();
            assert!(!e.is::<Refused>(), "{e:#}");
        });
    }

    #[test]
    fn a_refused_saved_secret_is_replaced_only_by_one_that_works() {
        let host = "nas-saved.test";
        let id = crate::profiles::new_id("nas-saved");
        crate::keychain::set(&id, "old");
        let mut strict = Nas::new(false);
        strict.secret = Some("new");
        let (port, _nas) = fake_nas(host, strict);
        let target = TrueNasTarget {
            mode: TrueNasMode::Machine,
            resource: ResourceKind::Host,
            keychain_id: Some(id.clone()),
            ..nas_target(host, port)
        };
        // TrueNAS turns down the saved one: it is asked for, and stays saved.
        let (ended, text) = machine_attempt(&target, Attempt::Asked, &["bad"]);
        assert!(ended.unwrap_err().is::<Refused>(), "{text}");
        assert!(text.contains("TrueNAS API key for admin@nas-saved.test: "), "{text}");
        assert_eq!(crate::keychain::get(&id).as_deref(), Some("old"));
        // One that works takes its place…
        let (ended, text) = machine_attempt(&target, Attempt::Asked, &["new"]);
        ended.unwrap();
        assert!(text.contains("TrueNAS rejected the credentials."), "{text}");
        assert_eq!(crate::keychain::get(&id).as_deref(), Some("new"));
        // …and signs in by itself from then on.
        let (ended, text) = machine_attempt(&target, Attempt::Asked, &[]);
        ended.unwrap();
        assert!(!text.contains("TrueNAS API key for"), "{text}");
    }

    #[test]
    fn more_events_than_are_kept_read_everything_again() {
        runtime().block_on(async {
            // As many as are kept, and then one more, before the answer to a call.
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let server = tokio::spawn(async move {
                let (sock, _) = listener.accept().await.unwrap();
                let (_, _, mut ws) = accept_ws(sock).await;
                let event = json!({"jsonrpc": "2.0", "method": "collection_update",
                    "params": {"msg": "changed", "collection": "vm.query", "id": 1, "fields": {}}})
                .to_string();
                for extra in [0, 1] {
                    let Ok(Some(WsMsg::Text(b))) = ws.read_msg().await else {
                        panic!("expected a call");
                    };
                    let call: Value = serde_json::from_slice(&b).unwrap();
                    for _ in 0..MAX_STASHED_EVENTS + extra {
                        server_send_ws(&mut ws.stream, 0x01, event.as_bytes()).await;
                    }
                    let answer = json!({"jsonrpc": "2.0", "id": call["id"], "result": "pong"});
                    server_send_ws(&mut ws.stream, 0x01, answer.to_string().as_bytes()).await;
                }
            });
            let sock = tokio::net::TcpStream::connect(addr).await.unwrap();
            let ws = WsConn::connect(sock, "/api/current", &addr.to_string(), &[], None)
                .await
                .unwrap();
            let mut api = Rpc::handshake(ws, Flavor::JsonRpc).await.unwrap();
            for lost in [false, true] {
                api.events = Some(Vec::new());
                api.call("core.ping", json!([])).await.unwrap();
                assert_eq!(api.events.as_ref().map(Vec::len), Some(MAX_STASHED_EVENTS));
                assert_eq!(api.events_lost, lost);
            }
            server.await.unwrap();

            // The dashboard then reads everything again, without being asked.
            let host = "nas-flood.test";
            let (port, nas) = fake_nas(host, Nas::new(false));
            let mut api = open_quiet(host, port, TrueNasAuth::ApiKey, "admin", "1-key", None)
                .await
                .unwrap();
            let (_, answered, mut subs) = load_live(&mut api).await.unwrap();
            let lists = nas.lock().unwrap().calls("vm.query");
            api.events_lost = true;
            let (etx, erx) = flume::unbounded();
            let (ctx, crx) = flume::unbounded();
            let told = async {
                let ev = next_event(&erx).await;
                drop(ctx);
                ev
            };
            let (end, ev) = tokio::join!(follow(&mut api, &mut subs, &answered, &etx, &crx), told);
            assert!(matches!(ev, LiveEvent::Snapshot { .. }), "{ev:?}");
            assert!(matches!(end, Followed::Closed));
            assert!(!api.events_lost);
            assert_eq!(nas.lock().unwrap().calls("vm.query"), lists + 1);
        });
    }

    /// Backlog E21: requests and times of the dashboard with large
    /// inventories (`docs/reviews/backlog/E21.md`).
    #[test]
    #[ignore = "a measurement: cargo test --release dashboard_timings -- --ignored --nocapture"]
    fn truenas_dashboard_timings() {
        for (items, delay, reps) in crate::web::fake::cases(&[(50, 5, 10), (200, 5, 10), (1000, 5, 10), (200, 40, 10)])
        {
            let mut rows: [Vec<crate::web::fake::Measured>; 3] = Default::default();
            for rep in 0..reps {
                let host = format!("nas-{items}-{delay}-{rep}.test");
                let (port, nas) = fake_nas(&host, big_nas(items, delay));
                let taken = || {
                    let mut n = nas.lock().unwrap();
                    let calls = n.log.iter().filter(|l| l.starts_with("call:")).count();
                    n.log.clear();
                    (calls, std::mem::take(&mut n.accepted))
                };
                runtime().block_on(measure_dashboard(&host, port, items, &nas, &taken, &mut rows));
            }
            for (name, rows) in ["cold", "refresh", "one VM changes"].iter().zip(&rows) {
                crate::web::fake::report("truenas", items, delay, name, rows);
            }
        }
    }

    /// `items` things (four VMs for each app), answered after `delay` ms.
    fn big_nas(items: usize, delay: u64) -> Nas {
        let mut nas = Nas::new(false);
        let apps = items / 5;
        nas.vms = (0..items - apps)
            .map(|i| {
                json!({"id": i + 1, "name": format!("vm{i}"), "description": "", "vcpus": 2, "cores": 2, "threads": 1,
                       "memory": 4096, "autostart": true, "bootloader": "UEFI", "uuid": format!("{i:032x}"),
                       "status": {"state": "RUNNING", "pid": 1000 + i, "domain_state": "RUNNING"},
                       "devices": [
                           {"id": i, "attributes": {"dtype": "DISK", "path": format!("/dev/zvol/tank/vm{i}"), "type": "VIRTIO"}},
                           {"id": i, "attributes": {"dtype": "NIC", "nic_attach": "br0", "type": "VIRTIO"}},
                           {"id": i, "attributes": {"dtype": "DISPLAY", "type": "VNC", "port": 5900 + i, "web": true}}]})
            })
            .collect();
        let app = nas.apps[0].clone();
        nas.apps = (0..apps)
            .map(|i| {
                let mut a = app.clone();
                a["id"] = json!(format!("app{i}"));
                a["name"] = json!(format!("app{i}"));
                a
            })
            .collect();
        nas.delay = Duration::from_millis(delay);
        nas
    }

    /// The dashboard's own cycle: opened, refreshed by hand, and a VM that
    /// changes (from its event to its row).
    async fn measure_dashboard(
        host: &str,
        port: u16,
        items: usize,
        nas: &Arc<std::sync::Mutex<Nas>>,
        taken: &(dyn Fn() -> (usize, usize) + Sync),
        rows: &mut [Vec<crate::web::fake::Measured>; 3],
    ) {
        let (etx, erx) = flume::unbounded();
        let (ctx, crx) = flume::unbounded();
        let mut push = |scenario: usize, started: std::time::Instant| {
            let took = started.elapsed();
            let (calls, conns) = taken();
            rows[scenario].push((calls, conns, took, took));
        };

        let started = std::time::Instant::now();
        runtime().spawn(watch(nas_target(host, port), "1-key".into(), etx, crx));
        let LiveEvent::Snapshot { snapshot, .. } = next_event(&erx).await else {
            panic!("expected a reading");
        };
        push(0, started);
        assert_eq!(snapshot.resources.len(), items);
        assert!(matches!(
            next_event(&erx).await,
            LiveEvent::State(LiveState::Live { .. })
        ));

        let started = std::time::Instant::now();
        ctx.send(LiveCommand::Reload).unwrap();
        let LiveEvent::Snapshot { snapshot, .. } = next_event(&erx).await else {
            panic!("expected a reading");
        };
        push(1, started);
        assert_eq!(snapshot.resources.len(), items);

        let started = std::time::Instant::now();
        {
            let mut n = nas.lock().unwrap();
            n.vms[0]["status"]["state"] = json!("STOPPED");
            let ev = n.note("changed", "vm.query", json!(1));
            n.push(ev);
        }
        assert!(matches!(next_event(&erx).await, LiveEvent::Changed(v) if v.len() == 1));
        push(2, started);
    }
}
