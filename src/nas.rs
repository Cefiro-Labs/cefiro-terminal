//! Shared profile fields, inventory rows and session lifecycle for TrueNAS and Unraid.
//! The launch variant selects the backend. A dashboard has no shell, and a
//! machine may switch from text to a remote desktop after discovering its display.

use crate::profiles::Launch;
use crate::remote::Remote;
use crate::session::{GridSize, Resizer, Session};
use crate::ssh::{ChanReader, ChanWriter, Tty, runtime};
use crate::web::{Attempt, Refused, retry_countdown};
use anyhow::anyhow;
use serde::{Deserialize, Serialize};
use std::sync::atomic::Ordering;

pub const DEFAULT_PORT: u16 = 443;
fn default_port() -> u16 {
    DEFAULT_PORT
}
pub fn default_ssh_port() -> u16 {
    22
}
pub fn standard_ssh(port: &u16) -> bool {
    *port == default_ssh_port()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Nas {
    TrueNas,
    Unraid,
}

impl Nas {
    pub fn service(self) -> &'static crate::web::Service {
        match self {
            Self::TrueNas => &crate::truenas::SERVICE,
            Self::Unraid => &crate::unraid::SERVICE,
        }
    }

    pub fn launch(self, target: NasTarget) -> Launch {
        match self {
            Self::TrueNas => Launch::TrueNas(target),
            Self::Unraid => Launch::Unraid(target),
        }
    }

    /// A tab keeps its own sign-in. A key read later from disk must still
    /// belong to this address, even after an edit or a session restore.
    pub async fn secret(self, target: &NasTarget, typed: Option<String>) -> Option<String> {
        if let Some(s) = typed.filter(|s| !s.is_empty()) {
            return Some(s);
        }
        let id = target.keychain_id.clone()?;
        match self {
            Self::TrueNas => crate::keychain::get_async(Some(id)).await,
            Self::Unraid => {
                let target = target.clone();
                tokio::task::spawn_blocking(move || {
                    crate::keychain::try_get_for(&id, |store| {
                        store
                            .unraid_key_owner(&id, &target)
                            .is_some_and(|owner| owner.kind.keeps_password())
                    })
                    .ok()
                    .flatten()
                })
                .await
                .ok()
                .flatten()
            }
        }
    }

    /// Replace a saved Unraid API key once a newly typed one has worked, if the
    /// profile on disk still owns that destination and keeps its key.
    pub(crate) async fn save_unraid_secret(target: &NasTarget, secret: &str) {
        let Some(id) = target.keychain_id.clone() else {
            return;
        };
        let secret = secret.trim().to_owned();
        if secret.is_empty() {
            return;
        }
        let target = target.clone();
        let _ = tokio::task::spawn_blocking(move || {
            let _ = crate::keychain::try_set_for(&id, &secret, |store| {
                store
                    .unraid_key_owner(&id, &target)
                    .is_some_and(|owner| owner.kind.keeps_password())
            });
        })
        .await;
    }

    pub fn loading(self) -> &'static str {
        match self {
            Self::TrueNas => tr!("Loading VMs, containers and apps from TrueNAS…"),
            Self::Unraid => tr!("Loading VMs and Docker containers from Unraid…"),
        }
    }

    pub fn empty(self) -> &'static str {
        match self {
            Self::TrueNas => tr!("No VMs, containers or apps on this server"),
            Self::Unraid => tr!("No VMs or containers on this server"),
        }
    }
}

// ---- Profile model ------------------------------------------------------------

/// Whether a NAS profile opens the server dashboard or connects directly
/// to one VM, container, app or the system shell.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NasMode {
    /// Opens the dashboard of the server.
    Server,
    /// Connects directly to one VM, container, app or the system shell.
    #[default]
    Machine,
}

impl NasMode {
    pub const ALL: [NasMode; 2] = [NasMode::Server, NasMode::Machine];

    pub fn label(self) -> &'static str {
        match self {
            NasMode::Server => tr!("Server"),
            NasMode::Machine => tr!("Machine"),
        }
    }
}

/// What a NAS machine profile connects to.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ResourceKind {
    /// A virtual machine (`vm.*`, or an Incus VM in 25.04).
    #[default]
    Vm,
    /// An Incus, LXC or Docker container.
    Container,
    /// An app (Docker Compose project): a shell in one of its containers.
    App,
    /// The system shell of the NAS.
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

/// Where and how a NAS session connects.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct NasTarget {
    pub mode: NasMode,
    pub host: String,
    #[serde(default = "default_port")]
    pub port: u16,
    /// SSH on the same host, for Unraid consoles only.
    #[serde(default = "default_ssh_port", skip_serializing_if = "standard_ssh")]
    pub ssh_port: u16,
    /// Unraid dashboard consoles follow the selected ID, even across a rename.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_id: Option<String>,
    /// Saved NAS Server profile id this target belongs to (or represents).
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
    /// TrueNAS API user or Unraid SSH user.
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

impl Default for NasTarget {
    fn default() -> Self {
        Self {
            mode: NasMode::Machine,
            host: String::new(),
            port: DEFAULT_PORT,
            ssh_port: default_ssh_port(),
            resource_id: None,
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

impl NasTarget {
    pub fn label(&self, nas: Nas) -> String {
        let prefix = nas.service().name.to_ascii_lowercase();
        if let Some(n) = &self.name
            && !n.trim().is_empty()
        {
            return n.clone();
        }
        match (self.mode, self.machine_path()) {
            (NasMode::Machine, Some(path)) => format!("{prefix} {path}"),
            _ => format!("{prefix} {}", self.host),
        }
    }

    /// See [`machine_path`].
    pub fn machine_path(&self) -> Option<String> {
        if self.mode == NasMode::Server {
            return None;
        }
        machine_path(self.resource, &self.machine, &self.service)
    }

    /// A console target for `res` (an app's `service`, or its first
    /// container) on this server.
    pub fn machine_target(&self, res: &NasResource, console: ConsoleKind, service: Option<&str>) -> NasTarget {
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
        NasTarget {
            mode: NasMode::Machine,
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
            resource_id: (res.api == Api::Unraid).then(|| res.id.clone()),
            ..self.clone()
        }
    }

    /// The system shell of this server.
    pub fn host_shell_target(&self, hostname: &str, nas: Nas) -> NasTarget {
        NasTarget {
            mode: NasMode::Machine,
            resource: ResourceKind::Host,
            machine: String::new(),
            service: String::new(),
            console: ConsoleKind::Auto,
            auto_start: false,
            name: Some(if hostname.is_empty() {
                self.label(nas)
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
    pub(crate) fn reachable(&self) -> bool {
        self.web || self.loopback().is_none()
    }

    /// It is opened through the web display before trying its own port.
    pub(crate) fn web_first(&self) -> bool {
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
    /// GraphQL domains and Docker containers.
    Unraid,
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
pub struct NasResource {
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

impl NasResource {
    pub fn running(&self) -> bool {
        self.status == "running"
    }

    /// A paused VM or container can be resumed.
    pub fn paused(&self) -> bool {
        matches!(self.api, Api::Vm | Api::Unraid) && self.status == "suspended"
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
            ResourceKind::Host => shell(
                if self.api == Api::Unraid {
                    tr!("System shell")
                } else {
                    tr!("TrueNAS system shell")
                }
                .into(),
            ),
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
            ResourceKind::Vm if self.api == Api::Unraid => ConsoleProbe {
                compatible: true,
                // The API doesn't say which display is configured. Auto
                // discovers it on the SSH connection when the VM is opened.
                consoles: vec![
                    ResolvedConsole::Display(DisplayKind::Vnc),
                    ResolvedConsole::Display(DisplayKind::Spice),
                    ResolvedConsole::Text,
                ],
                badge: tr!("Auto"),
                detail: tr!("VNC or SPICE over SSH, otherwise serial").into(),
            },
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

/// What a read of the server found.
#[derive(Debug, Clone)]
pub struct ServerSnapshot {
    pub info: SystemInfo,
    pub resources: Vec<NasResource>,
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

pub(crate) struct TermResizer(pub flume::Sender<GridSize>);
impl Resizer for TermResizer {
    fn resize(&self, size: GridSize, _: u16, _: u16) {
        let _ = self.0.send(size);
    }
}

/// Open a NAS session: the dashboard of a server (drawn by
/// `nas_view.rs`), or the console of one machine, optionally restoring
/// a saved terminal snapshot first.
///
/// A machine session carries both a terminal resizer and an inactive
/// `Remote`, so `ConsoleKind::Auto` can look at the VM after signing in and
/// enter either one of its displays or a text console.
pub fn connect_session_with_snapshot(nas: Nas, target: NasTarget, snapshot: Option<&[u8]>) -> Session {
    if target.mode == NasMode::Server {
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
        session.launch = Some(nas.launch(target));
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
    session.launch = Some(nas.launch(target.clone()));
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
                        r = async {
                            match nas {
                                Nas::TrueNas => crate::truenas::run_machine(&t, attempt, &y, &rm, &i, &stx, &krx, &rrx, &mut sz).await,
                                Nas::Unraid => crate::unraid::run_machine(&t, &y, &rm, &i, &rrx, &mut sz, attempt == Attempt::Alone).await,
                            }
                        } => r,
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
                Err(e) => Err(anyhow!(
                    "{}",
                    tr!(
                        "internal {service} connection error: {e}",
                        service = nas.service().name,
                        e = e
                    )
                )),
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
            set_down(&down, Some(info.clone()));
            tty.error(&format!("\n{why}"));
            // Trying again must not repeat a refusal, nor a question.
            // Nor take a display back from whoever opened it.
            let settled = e.is::<Refused>()
                || e.is::<crate::remote::Final>()
                || e.is::<crate::spice::WrongPassword>()
                || e.is::<crate::spice::Unfit>()
                || e.is::<crate::spice::Ended>();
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

/// A loopback address (TrueNAS's default for a display's `bind`).
pub(crate) fn is_loopback(addr: &str) -> bool {
    let a = addr.trim().trim_start_matches('[').trim_end_matches(']');
    a.eq_ignore_ascii_case("localhost") || a.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback())
}
