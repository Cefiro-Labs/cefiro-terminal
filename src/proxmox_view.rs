//! Interactive Proxmox VE Server / Cluster dashboard tab.
//!
//! A header with the live topology (standalone server or cluster, nodes
//! online, quorum) and the node shell; filters by state, node and text pinned
//! above the list; and the VMs/containers in aligned rows (name, type and
//! VMID, node, state) with their auto-detected video/console hardware. Each
//! machine shows one action (open its console, or start it); its ⋯ button and
//! right click open a menu with the rest: other console modes, splits, start
//! and connect, snapshots and CD/DVD media (in a sheet, [`guest_sheet`]),
//! SPICE in Remote Viewer (through the gateway when there is one), save as a
//! linked profile, and reboot / shut down after a confirmation naming the
//! machine, its ID and its node.
//!
//! A refresh shows the list as soon as the inventory is read and fills in
//! the console detections as they arrive. An account with 2FA is asked for
//! its one-time code in the pane; the sign-in is then reused (and renewed) in
//! memory, and “Sign out” forgets it.

mod guest_sheet;

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::dashboard::{Outcome, Refresh, Row, Rows, UntrustedPrompt};
use crate::menu::{Entry, context_menu_at};
use crate::profiles::{Profile, ProfileKind, Store, new_id};
use crate::proxmox::{
    Access, AccessError, ClusterSnapshot, ClusterTopology, ConsoleKind, DiscoverEvent, GuestState, ListError,
    POWER_TIMEOUT, PowerAction, ProbeResult, ProxmoxAuth, ProxmoxMode, ProxmoxResource, ProxmoxTarget, ResolvedConsole,
    ResourceKind, VideoTag,
};
use crate::session::Link;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{
    Rgb, accent_text, ensure_min_contrast, hairline, hairline_strong, mono_font, surface_elevated, theme, to_hsla,
};
use crate::ui::ButtonKind;

pub enum ProxmoxViewEvent {
    OpenMachine { target: Box<ProxmoxTarget>, in_split: bool },
    ProfilesChanged,
}

impl EventEmitter<ProxmoxViewEvent> for ProxmoxView {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusFilter {
    All,
    Running,
    Stopped,
    Unknown,
}

/// The open ⋯ / right-click menu of a machine.
struct VmMenu {
    /// `(node, vmid)` of the machine.
    key: (String, u32),
    /// Where it opened (window coordinates)…
    position: Point<Pixels>,
    /// …and which corner of the menu sits there.
    corner: Corner,
}

/// What a refresh sends to the view while it goes on.
enum RefreshMsg {
    /// The inventory (and the secret that read it), before the consoles.
    Inventory(Box<ClusterSnapshot>, String),
    /// One more console detection.
    Probe(ProbeResult),
    /// The end of the refresh.
    Done(Result<(ClusterSnapshot, String), Option<AccessError>>),
}

/// Console detections are gathered this long before showing them.
const PROBE_BATCH: Duration = Duration::from_millis(100);

/// The state a guest was left in, read from its own node when an action
/// ended. The cluster's inventory takes some seconds to catch up, so until
/// then this is what counts.
struct FreshState {
    state: GuestState,
    read: std::time::Instant,
}

const FRESH_FOR: Duration = Duration::from_secs(15);

type GuestKey = (String, u32);

/// Put the states read lately over those of the inventory `resources`,
/// forgetting the ones it has had time to learn.
fn apply_fresh(resources: &mut [ProxmoxResource], fresh: &mut HashMap<GuestKey, FreshState>) {
    fresh.retain(|_, f| f.read.elapsed() < FRESH_FOR);
    for r in resources {
        let Some(vmid) = r.vmid else { continue };
        if let Some(f) = fresh.get(&(r.node.clone(), vmid)) {
            r.set_state(f.state);
        }
    }
}

/// How long a SPICE tunnel waits for (or after) Remote Viewer's connections.
const SPICE_TUNNEL_IDLE: Duration = Duration::from_secs(60);

/// Write `vv` to a private temporary file and open it with the app that
/// opens `.vv` files; the file goes away two minutes later.
fn open_vv(vmid: u32, vv: &str) -> Result<(), AccessError> {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let path = std::env::temp_dir().join(format!("cefiro-terminal-spice-{vmid}-{nanos}.vv"));
    let io = |e: std::io::Error| AccessError::List(ListError::Other(format!("{e}")));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(io)?;
    f.write_all(vv.as_bytes()).map_err(io)?;
    drop(f);
    let opened = std::process::Command::new("/usr/bin/open")
        .arg(&path)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !opened {
        let _ = std::fs::remove_file(&path);
        return Err(ListError::Other(
            tr!("No app on this Mac opens SPICE files (.vv). Install a SPICE viewer such as virt-viewer (Remote Viewer), then try again.").into(),
        )
        .into());
    }
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(120));
        let _ = std::fs::remove_file(&path);
    });
    Ok(())
}

/// The section (and the filter) of machine `r` by its state; what is paused
/// goes with the stopped ones.
fn section_of(r: &ProxmoxResource) -> StatusFilter {
    match r.state() {
        GuestState::Running => StatusFilter::Running,
        GuestState::Paused | GuestState::Stopped => StatusFilter::Stopped,
        GuestState::Unknown => StatusFilter::Unknown,
    }
}

/// Widths of the fixed columns of a machine row, so rows line up.
const NODE_COL_W: f32 = 110.;
const STATE_COL_W: f32 = 124.;
const ACTION_COL_W: f32 = 160.;
const MORE_BTN: f32 = 28.;

pub struct ProxmoxView {
    /// The window it is in, only to give the focus to its fields.
    window: AnyWindowHandle,
    target: ProxmoxTarget,
    link: Link,
    dashboard: Refresh,
    snapshot: Option<ClusterSnapshot>,
    notice: Option<(std::time::Instant, String)>,
    secret_input: Entity<TextInput>,
    save_secret: bool,
    /// One-time code field (accounts with 2FA).
    code_input: Entity<TextInput>,
    /// The code typed, for the next sign-in (used once).
    otp: Option<String>,
    /// Loopback listeners that take Remote Viewer through the gateway to
    /// `spiceproxy`; each closes by itself once idle, and all with the view.
    spice_tunnels: Vec<crate::web::Tunnel>,
    /// Filters.
    search: Entity<TextInput>,
    node_filter: Option<String>,
    status_filter: StatusFilter,
    show_incompatible: bool,
    rows: Rows,
    /// `(node, vmid)` with a power action in flight, and which one.
    busy_vms: HashMap<GuestKey, PowerAction>,
    fresh: HashMap<GuestKey, FreshState>,
    /// Saved machine profile VMIDs already linked to this server (for visual feedback).
    saved_vmids: HashSet<GuestKey>,
    /// Those whose profile is being saved.
    saving: HashSet<GuestKey>,
    menu: Option<VmMenu>,
    _subs: Vec<Subscription>,
}

fn fmt_mem(used: Option<u64>, max: Option<u64>) -> Option<String> {
    let max = max.filter(|&m| m > 0)?;
    let gib = |b: u64| b as f64 / (1024.0 * 1024.0 * 1024.0);
    let mib = |b: u64| b as f64 / (1024.0 * 1024.0);
    let fmt = |b: u64| {
        if b >= 1024 * 1024 * 1024 {
            format!("{:.1} GB", gib(b))
        } else {
            format!("{:.0} MB", mib(b))
        }
    };
    match used {
        Some(u) if u > 0 => Some(format!("{} / {}", fmt(u), fmt(max))),
        _ => Some(fmt(max)),
    }
}

fn video_badge_color(tag: VideoTag, t: &crate::theme::Theme) -> Rgb {
    match tag {
        VideoTag::Serial | VideoTag::SerialHeadless | VideoTag::LxcTerminal | VideoTag::NodeShell => t.accent,
        VideoTag::NovncAndSerial => t.ansi[2],
        VideoTag::NovncQxl => t.ansi[3],
        VideoTag::NoConsole | VideoTag::Template => t.ansi[1],
        VideoTag::Novnc | VideoTag::AutoUnknown => t.foreground,
    }
}

/// Second line of a machine row: type and VMID, CPU and memory use while it
/// runs, and the detected hardware.
fn machine_meta(res: &ProxmoxResource) -> String {
    let mut parts = vec![res.resource.short().to_string()];
    if let Some(id) = res.vmid {
        parts.push(id.to_string());
    }
    if res.state() == GuestState::Running {
        if let Some(cpu) = res.cpu {
            parts.push(format!("CPU {:.0}%", cpu * 100.0));
        }
        if let Some(mem) = fmt_mem(res.mem, res.maxmem) {
            parts.push(format!("RAM {mem}"));
        }
    }
    if !res.probe.detail.is_empty() {
        parts.push(res.probe.detail.clone());
    }
    parts.join(" · ")
}

/// What a machine shows while a power action runs on it.
fn busy_label(action: PowerAction) -> &'static str {
    match action {
        PowerAction::Start => tr!("Starting…"),
        PowerAction::Resume => tr!("Resuming…"),
        PowerAction::Shutdown => tr!("Shutting down…"),
        PowerAction::Reboot => tr!("Rebooting…"),
    }
}

/// Whether an action that ended in `e` may have been carried out: it went as
/// far as Proxmox (the rest say no before anything is sent).
fn may_have_changed(e: &AccessError) -> bool {
    matches!(e, AccessError::List(ListError::Other(_)))
}

/// Icon of a console transport in menus.
fn console_icon(console: Option<ResolvedConsole>) -> &'static str {
    match console {
        Some(ResolvedConsole::Terminal) => "terminal",
        _ => "monitor",
    }
}

/// A menu action on machine `res` of the dashboard `view`.
fn vm_action(
    view: &WeakEntity<ProxmoxView>,
    res: &ProxmoxResource,
    f: impl Fn(&mut ProxmoxView, ProxmoxResource, &mut Window, &mut Context<ProxmoxView>) + 'static,
) -> impl Fn(&mut Window, &mut App) + 'static {
    let (view, res) = (view.clone(), res.clone());
    move |window, cx| {
        let _ = view.update(cx, |v, cx| f(v, res.clone(), window, cx));
    }
}

impl ProxmoxView {
    /// What the fields do, in the window the dashboard is in.
    fn bind_inputs(
        search: &Entity<TextInput>,
        secret_input: &Entity<TextInput>,
        code_input: &Entity<TextInput>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Subscription> {
        let mut subs = Vec::new();
        subs.push(cx.subscribe_in(search, window, |_v, input, ev: &InputEvent, _, cx| {
            match ev {
                InputEvent::Cancel => {
                    input.update(cx, |i, cx| {
                        i.set_text("");
                        cx.notify();
                    });
                }
                InputEvent::Changed => {}
                _ => return,
            }
            cx.notify();
        }));
        subs.push(cx.subscribe_in(secret_input, window, |v, _, ev: &InputEvent, _, cx| {
            if matches!(ev, InputEvent::Submit) {
                v.submit_secret(cx);
            } else if matches!(ev, InputEvent::Changed) && v.dashboard.error.take().is_some() {
                cx.notify();
            }
        }));
        subs.push(
            cx.subscribe_in(code_input, window, |v, _, ev: &InputEvent, _, cx| match ev {
                InputEvent::Submit => v.submit_code(cx),
                InputEvent::Cancel => v.sign_out(cx),
                InputEvent::Changed if v.dashboard.error.take().is_some() => cx.notify(),
                _ => {}
            }),
        );
        subs
    }

    /// The dashboard's tab moved to another window.
    pub fn rebind_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.window = window.window_handle();
        self._subs = Self::bind_inputs(&self.search, &self.secret_input, &self.code_input, window, cx);
    }

    /// Give the focus to `input`, in whichever window the dashboard is now.
    fn focus_input(&self, input: &Entity<TextInput>, cx: &mut Context<Self>) {
        let (window, input) = (self.window, input.clone());
        cx.defer(move |cx| {
            let _ = window.update(cx, |_, window, cx| input.read(cx).focus(window));
        });
    }

    pub fn new(target: ProxmoxTarget, link: Link, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| TextInput::new(tr!("Filter by name, VMID, node or video…"), cx));
        let secret_ph = match target.auth {
            ProxmoxAuth::ApiToken => tr!("API token secret"),
            ProxmoxAuth::Password => tr!("Password"),
        };
        let secret_input = cx.new(|cx| TextInput::new(secret_ph, cx).masked().revealable());
        let code_input = cx.new(|cx| TextInput::new(tr!("One-time code"), cx));

        let subs = Self::bind_inputs(&search, &secret_input, &code_input, window, cx);

        let mut this = Self {
            window: window.window_handle(),
            target,
            link,
            dashboard: Refresh::default(),
            snapshot: None,
            notice: None,
            secret_input,
            save_secret: true,
            code_input,
            otp: None,
            spice_tunnels: Vec::new(),
            search,
            node_filter: None,
            status_filter: StatusFilter::All,
            show_incompatible: false,
            rows: Rows::default(),
            busy_vms: HashMap::new(),
            fresh: HashMap::new(),
            saved_vmids: HashSet::new(),
            saving: HashSet::new(),
            menu: None,
            _subs: subs,
        };
        this.refresh_saved_vmids();
        this.refresh(cx);
        this
    }

    fn refresh_saved_vmids(&mut self) {
        self.saved_vmids.clear();
        let Ok(store) = Store::load() else { return };
        for p in &store.profiles {
            if let ProfileKind::Proxmox {
                mode: ProxmoxMode::Machine,
                server_id,
                host,
                node,
                vmid: Some(id),
                ..
            } = &p.kind
            {
                let same_server = (self.target.server_id.is_some() && *server_id == self.target.server_id)
                    || (!host.is_empty() && host.eq_ignore_ascii_case(&self.target.host));
                if same_server {
                    self.saved_vmids.insert((node.clone(), *id));
                }
            }
        }
    }

    fn show_notice(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        let msg = text.into();
        let until = std::time::Instant::now() + Duration::from_millis(2400);
        self.notice = Some((until, msg.clone()));
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(2400)).await;
            let _ = this.update(cx, |v, cx| {
                if v.notice.as_ref().is_some_and(|(u, _)| *u == until) {
                    v.notice = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn submit_secret(&mut self, cx: &mut Context<Self>) {
        let text = self.secret_input.read(cx).text();
        let s = match self.target.auth {
            ProxmoxAuth::ApiToken => text.trim(),
            _ => text,
        }
        .to_owned();
        if s.is_empty() {
            self.dashboard.error = Some(tr!("Enter the API token secret or password.").into());
            cx.notify();
            return;
        }
        let remember = self.save_secret && self.keychain_target().is_some();
        self.dashboard.submit(s, remember);
        self.refresh(cx);
    }

    /// Where a typed secret is saved: the profile's Keychain entry, or the
    /// saved server profile's (`None` when it comes from no profile).
    fn keychain_target(&self) -> Option<String> {
        self.target
            .keychain_id
            .clone()
            .or_else(|| self.target.server_id.clone())
    }

    /// Save the secret typed with “Save in the macOS Keychain” now that
    /// `used` signed in, and have the profile keep it from now on.
    fn keep_pending_secret(&mut self, used: &str, cx: &mut Context<Self>) {
        let Some(secret) = self.dashboard.pending_save.take_if(|s| s.as_str() == used) else {
            return;
        };
        let Some(id) = self.keychain_target() else { return };
        match crate::profiles::keep_server_secret(&id, self.target.server_id.as_deref(), &secret) {
            Ok(changed) => {
                self.target.keychain_id = Some(id);
                if changed {
                    cx.emit(ProxmoxViewEvent::ProfilesChanged);
                }
            }
            Err(e) => self.dashboard.error = Some(tr!("Couldn't save: {e}", e = e)),
        }
    }

    /// Sign in with the one-time code typed (accounts with 2FA).
    fn submit_code(&mut self, cx: &mut Context<Self>) {
        let code: String = self.code_input.read(cx).text().split_whitespace().collect();
        if code.is_empty() {
            self.dashboard.error = Some(tr!("Enter the one-time code.").into());
            cx.notify();
            return;
        }
        self.code_input.update(cx, |i, cx| {
            i.set_text("");
            cx.notify();
        });
        self.otp = Some(code);
        self.dashboard.submit_code();
        self.refresh(cx);
    }

    /// Forget this account's sign-in (its ticket, here and on the host that
    /// last answered) and ask for the secret again.
    fn sign_out(&mut self, cx: &mut Context<Self>) {
        let active = self.snapshot.as_ref().map(|s| s.active_host.clone());
        crate::proxmox::sign_out(&self.target, active.as_deref());
        self.otp = None;
        self.dashboard.sign_in_again();
        crate::session::set_link(&self.link, crate::session::LINK_DOWN);
        self.snapshot = None;
        // Nothing of the sign-in stays, not even in the field.
        self.secret_input.update(cx, |i, cx| {
            i.set_text("");
            cx.notify();
        });
        self.focus_input(&self.secret_input, cx);
        cx.notify();
    }

    /// The secret to sign in with: the one typed in this pane, or the
    /// profile's from the Keychain.
    async fn secret_for(target: &ProxmoxTarget, typed: Option<String>) -> String {
        match typed {
            Some(s) if !s.is_empty() => s,
            _ => crate::keychain::get_async(target.keychain_id.clone())
                .await
                .unwrap_or_default(),
        }
    }

    fn refresh(&mut self, cx: &mut Context<Self>) {
        let req_id = self.dashboard.start(&self.link);
        cx.notify();

        let target = self.target.clone();
        let cached_secret = self.dashboard.session_secret.clone();
        let otp = self.otp.take();
        let probes = self.snapshot.as_ref().map(|s| s.probes.clone());
        let (tx, rx) = flume::unbounded();
        crate::ssh::runtime().spawn(async move {
            let secret = Self::secret_for(&target, cached_secret).await;
            if secret.is_empty() {
                let _ = tx.send(RefreshMsg::Done(Err(None)));
                return;
            }
            // The list shows as soon as the inventory is read; the console
            // detections follow it one by one.
            let (ptx, prx) = flume::unbounded();
            let (fwd, used) = (tx.clone(), secret.clone());
            let forward = tokio::spawn(async move {
                while let Ok(ev) = prx.recv_async().await {
                    let msg = match ev {
                        DiscoverEvent::Inventory(snap) => RefreshMsg::Inventory(snap, used.clone()),
                        DiscoverEvent::Probe(p) => RefreshMsg::Probe(p),
                    };
                    if fwd.send(msg).is_err() {
                        break;
                    }
                }
            });
            let access = Access {
                otp: otp.as_deref(),
                ..Access::of(&target, &secret)
            };
            let res = crate::proxmox::discover(&access, true, probes.as_ref(), Some(ptx)).await;
            let _ = forward.await;
            let _ = tx.send(RefreshMsg::Done(res.map(|s| (s, secret)).map_err(Some)));
        });

        // Not tied to a window: the tab may move to another one meanwhile.
        cx.spawn(async move |this, cx| {
            let mut shown = false;
            while let Ok(msg) = rx.recv_async().await {
                // Many consoles are detected at once: one redraw for all.
                if matches!(msg, RefreshMsg::Probe(_)) {
                    cx.background_executor().timer(PROBE_BATCH).await;
                }
                let batch: Vec<RefreshMsg> = std::iter::once(msg).chain(rx.try_iter()).collect();
                let go_on = this
                    .update(cx, |v, cx| {
                        cx.notify();
                        batch.into_iter().all(|msg| v.on_refresh(req_id, msg, &mut shown, cx))
                    })
                    .unwrap_or(false);
                if !go_on {
                    return;
                }
            }
            // It ended without saying how.
            let _ = this.update(cx, |v, cx| {
                let why = ListError::Other(tr!("The request to the server ended unexpectedly.").into());
                v.finish_refresh(req_id, Err(Some(why.into())), cx);
            });
        })
        .detach();
    }

    /// One message of refresh `req_id`; `false` once it no longer matters.
    fn on_refresh(&mut self, req_id: u64, msg: RefreshMsg, shown: &mut bool, cx: &mut Context<Self>) -> bool {
        match msg {
            RefreshMsg::Inventory(snap, used) => {
                *shown = true;
                self.finish_refresh(req_id, Ok((*snap, used)), cx)
            }
            RefreshMsg::Probe(p) => {
                if !self.dashboard.is_current(req_id) {
                    return false;
                }
                if let Some(snap) = &mut self.snapshot {
                    snap.apply_probe(&p);
                }
                true
            }
            // The list is already up: only what the refresh took is new (a
            // state changed here meanwhile, by a power action, stays).
            RefreshMsg::Done(res) if *shown => {
                if self.dashboard.is_current(req_id)
                    && let (Ok((done, _)), Some(snap)) = (res, &mut self.snapshot)
                {
                    snap.stats = done.stats;
                    snap.pending_probes.clear();
                }
                false
            }
            RefreshMsg::Done(res) => {
                self.finish_refresh(req_id, res, cx);
                false
            }
        }
    }

    /// Show what refresh `req_id` read (or why it failed); `true` when the
    /// list it read is the one shown.
    fn finish_refresh(
        &mut self,
        req_id: u64,
        res: Result<(ClusterSnapshot, String), Option<AccessError>>,
        cx: &mut Context<Self>,
    ) -> bool {
        let shown = match self.dashboard.finish(req_id, &self.link, self.snapshot.is_some(), res) {
            Outcome::Obsolete => return false,
            Outcome::Ready(mut snap, used_secret) => {
                apply_fresh(&mut snap.resources, &mut self.fresh);
                self.keep_pending_secret(&used_secret, cx);
                // Persist discovered cluster failover node IPs if this is a saved Server profile.
                if !snap.fallback_hosts.is_empty() {
                    self.target.fallback_hosts = snap.fallback_hosts.clone();
                    if let Some(sid) = self.target.server_id.clone() {
                        let fbs = snap.fallback_hosts.clone();
                        let t = &self.target;
                        let (host, port, gateway) = (t.host.clone(), t.port, t.gateway.clone());
                        cx.background_executor()
                            .spawn(async move {
                                let _ = Store::edit(|st| {
                                    st.update_proxmox_fallbacks(&sid, (&host, port, gateway.as_ref()), fbs);
                                    Ok(())
                                });
                            })
                            .detach();
                    }
                }
                self.snapshot = Some(snap);
                true
            }
            Outcome::SignIn => {
                self.secret_input.update(cx, |i, cx| {
                    i.select_all();
                    cx.notify();
                });
                self.focus_input(&self.secret_input, cx);
                false
            }
            Outcome::Code => {
                self.focus_input(&self.code_input, cx);
                false
            }
            Outcome::Failed => false,
        };
        cx.notify();
        shown
    }

    fn trust_cert_and_retry(&mut self, cx: &mut Context<Self>) {
        let Some(u) = self.dashboard.untrusted.take() else {
            return;
        };
        if let Err(e) = crate::proxmox::trust_host_fingerprint(
            self.target.gateway.as_ref(),
            &u.host,
            self.target.port,
            &u.fingerprint,
        ) {
            self.dashboard.error = Some(format!("{e:#}"));
            cx.notify();
            return;
        }
        self.refresh(cx);
    }

    fn open_console(&mut self, res: &ProxmoxResource, console: ConsoleKind, in_split: bool, cx: &mut Context<Self>) {
        let mut machine = self.target.machine_target(res, console);
        if let Some(snap) = &self.snapshot
            && !snap.active_host.is_empty()
        {
            machine.host = snap.active_host.clone();
        }
        cx.emit(ProxmoxViewEvent::OpenMachine {
            target: Box::new(machine),
            in_split,
        });
    }

    fn open_node_shell(&mut self, node: String, in_split: bool, cx: &mut Context<Self>) {
        let res = ProxmoxResource {
            node: node.clone(),
            resource: ResourceKind::Node,
            vmid: None,
            name: node,
            status: "online".into(),
            template: false,
            cpu: None,
            mem: None,
            maxmem: None,
            probe: crate::proxmox::probe_for_node(),
        };
        self.open_console(&res, ConsoleKind::Terminal, in_split, cx);
    }

    fn trigger_power(&mut self, res: ProxmoxResource, action: PowerAction, auto_connect: bool, cx: &mut Context<Self>) {
        let Some(vmid) = res.vmid else { return };
        let key = (res.node.clone(), vmid);
        if self.busy_vms.contains_key(&key) {
            return;
        }
        self.busy_vms.insert(key.clone(), action);
        self.fresh.remove(&key);
        self.dashboard.error = None;
        cx.notify();

        let target = self.active_target();
        let cached_secret = self.dashboard.session_secret.clone();
        let node = res.node.clone();
        let kind = res.resource;
        let (tx, rx) = flume::bounded(1);
        crate::ssh::runtime().spawn(async move {
            let secret = Self::secret_for(&target, cached_secret).await;
            let access = Access::of(&target, &secret);
            let mut res =
                crate::proxmox::power_action_and_wait(&access, kind, &node, vmid, action, POWER_TIMEOUT).await;
            let mut state = res.as_mut().ok().and_then(Option::take);
            if res.as_ref().is_err_and(may_have_changed) {
                state = crate::proxmox::guest_state(&access, kind, &node, vmid).await;
            }
            let _ = tx.send((res.map(|_| ()), state));
        });

        cx.spawn(async move |this, cx| {
            let (result, state) = rx.recv_async().await.unwrap_or_else(|_| {
                let why = tr!("The request to the server ended unexpectedly.");
                (Err(ListError::Other(why.into()).into()), None)
            });
            let _ = this.update(cx, |v, cx| {
                v.busy_vms.remove(&key);
                v.learn_state(key, state);
                match result {
                    Ok(()) => match action {
                        PowerAction::Start | PowerAction::Resume => {
                            if auto_connect {
                                v.open_console(&res, ConsoleKind::Auto, false, cx);
                            } else {
                                v.show_notice(tr!("Started “{}”.", res.name), cx);
                            }
                        }
                        PowerAction::Shutdown => {
                            v.show_notice(tr!("Sent shutdown signal to “{}”.", res.name), cx);
                            v.refresh(cx);
                        }
                        PowerAction::Reboot => {
                            v.show_notice(tr!("Rebooting “{}”…", res.name), cx);
                            v.refresh(cx);
                        }
                    },
                    Err(e) => v.access_failed(e, true, cx),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// A guest is in `state`, read from its own node just now.
    fn learn_state(&mut self, key: GuestKey, state: Option<GuestState>) {
        let Some(state) = state else { return };
        self.fresh.insert(
            key,
            FreshState {
                state,
                read: std::time::Instant::now(),
            },
        );
        if let Some(snap) = &mut self.snapshot {
            apply_fresh(&mut snap.resources, &mut self.fresh);
        }
    }

    /// Read the state of a guest an operation of its sheet may have changed,
    /// then the inventory.
    fn recheck(&mut self, res: &ProxmoxResource, cx: &mut Context<Self>) {
        let Some(vmid) = res.vmid else { return };
        let (target, typed) = (self.active_target(), self.dashboard.session_secret.clone());
        let (kind, node) = (res.resource, res.node.clone());
        let key = (node.clone(), vmid);
        let (tx, rx) = flume::bounded(1);
        crate::ssh::runtime().spawn(async move {
            let secret = Self::secret_for(&target, typed).await;
            let _ = tx.send(crate::proxmox::guest_state(&Access::of(&target, &secret), kind, &node, vmid).await);
        });
        cx.spawn(async move |this, cx| {
            let state = rx.recv_async().await.ok().flatten();
            let _ = this.update(cx, |v, cx| {
                v.learn_state(key, state);
                v.refresh(cx);
            });
        })
        .detach();
    }

    /// An action failed. Nothing was carried out when Proxmox asks for a code:
    /// the action is never repeated by itself. Otherwise it may have been, if
    /// it `changes` something: the list is read again, with the error in sight.
    fn access_failed(&mut self, e: AccessError, changes: bool, cx: &mut Context<Self>) {
        let reread = changes && may_have_changed(&e);
        match e {
            AccessError::List(ListError::Other(e)) if reread => {
                self.dashboard.action_failed(e);
                self.refresh(cx);
            }
            AccessError::List(ListError::Other(e) | ListError::Rejected(e)) => self.dashboard.error = Some(e),
            AccessError::List(ListError::UntrustedCert {
                host,
                key_id,
                fingerprint,
                changed,
            }) => {
                self.dashboard.untrusted = Some(UntrustedPrompt {
                    host,
                    key_id,
                    fingerprint,
                    changed,
                });
            }
            AccessError::NeedsCode { .. } => {
                self.dashboard.needs_code = true;
                self.dashboard.error = Some(
                    tr!("The Proxmox sign-in expired and the account asks for its one-time code. Nothing was done: enter the code, then try again.").into(),
                );
                self.focus_input(&self.code_input, cx);
            }
        }
        cx.notify();
    }

    /// Shut down or reboot `res` once the user confirms it in an alert that
    /// names the machine, its ID and its node (other actions run directly).
    fn confirm_power(
        &mut self,
        res: ProxmoxResource,
        action: PowerAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(vmid) = res.vmid else { return };
        let (kind, node) = (res.resource.short(), res.node.clone());
        let (title, detail, confirm) = match action {
            PowerAction::Shutdown => (
                tr!("Shut down “{}”?", res.name),
                tr!(
                    "Proxmox will ask {kind} {vmid} on node {node} to shut down. Open consoles to it will be disconnected.",
                    kind = kind,
                    vmid = vmid,
                    node = node
                ),
                tr!("Shut down"),
            ),
            PowerAction::Reboot => (
                tr!("Reboot “{}”?", res.name),
                tr!(
                    "Proxmox will restart {kind} {vmid} on node {node}. Open consoles to it will be disconnected.",
                    kind = kind,
                    vmid = vmid,
                    node = node
                ),
                tr!("Reboot"),
            ),
            PowerAction::Start | PowerAction::Resume => return self.trigger_power(res, action, false, cx),
        };
        let answer = window.prompt(
            PromptLevel::Warning,
            &title,
            Some(&detail),
            &[PromptButton::ok(confirm), PromptButton::cancel(tr!("Cancel"))],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await == Ok(0) {
                let _ = this.update(cx, |v, cx| v.trigger_power(res, action, false, cx));
            }
        })
        .detach();
    }

    /// The dashboard's target, aimed at the host that answered last.
    fn active_target(&self) -> ProxmoxTarget {
        let mut target = self.target.clone();
        if let Some(snap) = &self.snapshot
            && !snap.active_host.is_empty()
        {
            target.host = snap.active_host.clone();
        }
        target
    }

    fn open_guest_sheet(
        &mut self,
        res: ProxmoxResource,
        page: guest_sheet::Page,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let secret = self.dashboard.session_secret.clone();
        guest_sheet::open(
            cx.entity().downgrade(),
            self.active_target(),
            secret,
            res,
            page,
            window,
            cx,
        );
    }

    /// Open VM `res` in the Mac's SPICE viewer (Remote Viewer): Proxmox's
    /// `.vv` file, with its proxy through a loopback tunnel when the server
    /// is reached through a gateway (`spiceproxy` is not reachable directly
    /// then). The file is deleted shortly after: its ticket lasts seconds.
    fn open_spice(&mut self, res: ProxmoxResource, cx: &mut Context<Self>) {
        let Some(vmid) = res.vmid else { return };
        let target = self.active_target();
        let cached = self.dashboard.session_secret.clone();
        let node = res.node.clone();
        let (tx, rx) = flume::bounded(1);
        crate::ssh::runtime().spawn(async move {
            let r = async {
                let secret = Self::secret_for(&target, cached).await;
                let (entries, host) = crate::proxmox::spice_file(&Access::of(&target, &secret), &node, vmid).await?;
                let tunnel = match target.gateway.clone() {
                    Some(gw) => Some(
                        crate::web::Tunnel::open(
                            Some(gw),
                            host,
                            crate::proxmox::SPICE_PROXY_PORT,
                            target.user.clone(),
                            SPICE_TUNNEL_IDLE,
                        )
                        .await
                        .map_err(|e| ListError::Other(format!("{e:#}")))?,
                    ),
                    None => None,
                };
                let proxy = tunnel.as_ref().map(|t| format!("http://127.0.0.1:{}", t.local_port));
                let vv = crate::proxmox::vv_file(&entries, proxy.as_deref());
                tokio::task::spawn_blocking(move || open_vv(vmid, &vv))
                    .await
                    .map_err(|e| ListError::Other(e.to_string()))??;
                Ok::<_, AccessError>(tunnel)
            }
            .await;
            let _ = tx.send(r);
        });
        cx.spawn(async move |this, cx| {
            let Ok(r) = rx.recv_async().await else { return };
            let _ = this.update(cx, |v, cx| match r {
                Ok(tunnel) => {
                    v.spice_tunnels.retain(|t| t.is_open());
                    v.spice_tunnels.extend(tunnel);
                    v.show_notice(tr!("Opening “{}” in Remote Viewer…", res.name), cx);
                }
                Err(e) => v.access_failed(e, false, cx),
            });
        })
        .detach();
    }

    fn save_as_machine_profile(&mut self, res: &ProxmoxResource, cx: &mut Context<Self>) {
        let Some(vmid) = res.vmid else { return };
        let key = (res.node.clone(), vmid);
        if !self.saving.insert(key.clone()) {
            return;
        }
        cx.notify();
        let linked = self.target.server_id.clone();
        let profile = Profile {
            id: new_id("p"),
            name: res.name.clone(),
            group: None,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind: ProfileKind::Proxmox {
                mode: ProxmoxMode::Machine,
                host: if linked.is_some() {
                    String::new()
                } else {
                    self.target.host.clone()
                },
                port: self.target.port,
                fallback_hosts: if linked.is_some() {
                    Vec::new()
                } else {
                    self.target.fallback_hosts.clone()
                },
                server_id: linked,
                node: res.node.clone(),
                resource: res.resource,
                vmid: Some(vmid),
                console: ConsoleKind::Auto,
                auto_start: false,
                auth: self.target.auth,
                user: if self.target.server_id.is_some() {
                    String::new()
                } else {
                    self.target.user.clone()
                },
                save_password: false,
                vnc_options: self.target.vnc_options.clone(),
            },
        };
        // Off the UI thread: writing the profiles may wait for the Keychain.
        let server = self.target.server_id.clone();
        let saved = cx
            .background_executor()
            .spawn(async move { crate::dashboard::save_machine_profile(profile, server.as_deref()) });
        let name = res.name.clone();
        cx.spawn(async move |this, cx| {
            let saved = saved.await;
            let _ = this.update(cx, |v, cx| {
                v.saving.remove(&key);
                match saved {
                    Ok(()) => {
                        v.saved_vmids.insert(key);
                        cx.emit(ProxmoxViewEvent::ProfilesChanged);
                        v.show_notice(tr!("Saved profile “{}”.", name), cx);
                    }
                    Err(e) => v.dashboard.error = Some(tr!("Couldn't save: {e}", e = e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// One machine: name, type · VMID and hardware; node (clusters); state;
    /// its one visible action; and the ⋯ menu with everything else.
    fn render_machine_row(&self, res: &ProxmoxResource, show_node: bool, cx: &mut Context<Self>) -> AnyElement {
        let t = theme();
        let muted = to_hsla(t.muted);
        let vmid = res.vmid.unwrap_or(0);
        let key = (res.node.clone(), vmid);
        let busy = self.busy_vms.get(&key).copied();
        let running = res.state() == GuestState::Running;
        let paused = res.state() == GuestState::Paused;
        let unknown = res.state() == GuestState::Unknown;
        let compat = res.probe.compatible;
        let menu_here = self.menu.as_ref().is_some_and(|m| m.key == key);
        let id = |what: &str| SharedString::from(format!("pve-{what}-{}-{vmid}", res.node));

        let (dot, state) = match busy {
            Some(action) => (Some(to_hsla(t.ansi[3])), busy_label(action)),
            None if running => (Some(to_hsla(t.ansi[2])), tr!("Running")),
            None if paused => (Some(to_hsla(t.ansi[3])), tr!("Paused")),
            None if unknown => (Some(to_hsla(t.ansi[3])), tr!("Unknown")),
            None => (None, tr!("Stopped")),
        };
        let badge_col = to_hsla(video_badge_color(res.probe.tag, t));

        // The one visible action; inert while a power action runs.
        let action: AnyElement = if !compat {
            div()
                .id(id("na"))
                .text_size(px(11.5))
                .text_color(muted)
                .child(tr!("Not connectable"))
                .when(!res.probe.detail.is_empty(), |d| {
                    d.tooltip(crate::ui::tooltip(res.probe.detail.clone()))
                })
                .into_any_element()
        } else if running {
            let mode = res.probe.primary.map(ResolvedConsole::label).unwrap_or("Auto");
            let b = crate::ui::btn(id("con"), tr!("Connect · {mode}", mode = mode), ButtonKind::Secondary);
            if busy.is_some() {
                b.opacity(0.55).cursor_default().into_any_element()
            } else {
                let r = res.clone();
                b.tooltip(crate::ui::tooltip(tr!("⌥-click opens it in a split")))
                    .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| {
                        v.open_console(&r, ConsoleKind::Auto, ev.modifiers().alt, cx);
                    }))
                    .into_any_element()
            }
        } else if unknown {
            // Nothing to open or start until Proxmox can tell.
            div().into_any_element()
        } else {
            let act = if paused {
                PowerAction::Resume
            } else {
                PowerAction::Start
            };
            let b = crate::ui::btn(
                id("start"),
                if paused { tr!("Resume") } else { tr!("Start") },
                ButtonKind::Secondary,
            );
            if busy.is_some() {
                b.opacity(0.55).cursor_default().into_any_element()
            } else {
                let r = res.clone();
                b.on_click(cx.listener(move |v, _, _, cx| {
                    v.trigger_power(r.clone(), act, false, cx);
                }))
                .into_any_element()
            }
        };

        let more: AnyElement = if compat {
            let k = key.clone();
            crate::ui::icon_btn(id("more"), "more", MORE_BTN, menu_here)
                .tooltip(crate::ui::tooltip(tr!("More actions")))
                .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| {
                    cx.stop_propagation();
                    v.menu = Some(VmMenu {
                        key: k.clone(),
                        position: ev.position(),
                        corner: Corner::TopRight,
                    });
                    cx.notify();
                }))
                .into_any_element()
        } else {
            div().flex_none().w(px(MORE_BTN)).into_any_element()
        };

        div()
            .id(id("vm"))
            .flex_none()
            .min_h(px(56.))
            .px(px(8.))
            .flex()
            .items_center()
            .gap(px(12.))
            .border_b_1()
            .border_color(hairline(t))
            .when(menu_here, |d| d.bg(to_hsla(t.surface_hover).opacity(0.6)))
            .hover(|d| d.bg(to_hsla(t.surface_hover).opacity(0.6)))
            .when(!compat, |d| d.opacity(0.65))
            .when(compat, |d| {
                d.on_mouse_down(
                    MouseButton::Right,
                    cx.listener(move |v, ev: &MouseDownEvent, _, cx| {
                        cx.stop_propagation();
                        v.menu = Some(VmMenu {
                            key: key.clone(),
                            position: ev.position,
                            corner: Corner::TopLeft,
                        });
                        cx.notify();
                    }),
                )
            })
            .child(
                div()
                    .flex_grow()
                    .flex_basis(px(160.))
                    .min_w(px(64.))
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(to_hsla(t.foreground))
                                    .child(res.name.clone()),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .px(px(6.))
                                    .py(px(1.))
                                    .rounded(px(5.))
                                    .bg(to_hsla(t.background))
                                    .border_1()
                                    .border_color(badge_col.opacity(0.35))
                                    .font_family(mono_font())
                                    .text_size(px(10.5))
                                    .text_color(badge_col)
                                    .child(res.probe.tag.badge()),
                            ),
                    )
                    .child(
                        div()
                            .truncate()
                            .text_size(px(11.5))
                            .text_color(muted)
                            .child(machine_meta(res)),
                    ),
            )
            .when(show_node, |d| {
                d.child(
                    div()
                        .w(px(NODE_COL_W))
                        .min_w_0()
                        .truncate()
                        .font_family(mono_font())
                        .text_size(px(12.))
                        .text_color(muted)
                        .child(res.node.clone()),
                )
            })
            .child(
                div()
                    .id(id("state"))
                    .w(px(STATE_COL_W))
                    .min_w_0()
                    .flex()
                    .items_center()
                    .gap(px(7.))
                    .text_size(px(12.))
                    .child(crate::ui::status_dot(dot, 8.))
                    .child(div().min_w_0().truncate().child(state))
                    .when(busy == Some(PowerAction::Start), |d| {
                        d.tooltip(crate::ui::tooltip(tr!("Starting… waiting for VM to boot")))
                    })
                    .when(busy.is_none() && unknown, |d| {
                        d.tooltip(crate::ui::tooltip(tr!(
                            "Proxmox can't tell its state: its node may be off or not answering"
                        )))
                    }),
            )
            .child(div().flex_none().w(px(ACTION_COL_W)).flex().justify_end().child(action))
            .child(more)
            .into_any_element()
    }

    /// The ⋯ / right-click menu of machine `res`: every action on it.
    fn render_vm_menu(
        &self,
        res: &ProxmoxResource,
        menu: &VmMenu,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let vmid = res.vmid.unwrap_or(0);
        let busy = self.busy_vms.contains_key(&menu.key);
        let running = res.state() == GuestState::Running;
        let paused = res.state() == GuestState::Paused;
        let unknown = res.state() == GuestState::Unknown;
        let view = cx.entity().downgrade();
        let on_close: crate::menu::Callback = {
            let view = view.clone();
            Rc::new(move |_, cx| {
                let _ = view.update(cx, |v, cx| {
                    v.menu = None;
                    cx.notify();
                });
            })
        };

        let mut items = vec![Entry::label(format!("{} · {vmid} · {}", res.name, res.node))];
        if running {
            let primary = res.probe.primary;
            let mode = primary.map(ResolvedConsole::label).unwrap_or("Auto");
            items.push(
                Entry::item(
                    tr!("Connect · {mode}", mode = mode),
                    vm_action(&view, res, |v, r, _, cx| {
                        v.open_console(&r, ConsoleKind::Auto, false, cx)
                    }),
                )
                .icon(console_icon(primary))
                .enabled(!busy),
            );
            items.push(
                Entry::item(
                    tr!("Open in a split"),
                    vm_action(&view, res, |v, r, _, cx| {
                        v.open_console(&r, ConsoleKind::Auto, true, cx)
                    }),
                )
                .icon("split")
                .enabled(!busy),
            );
            if let Some(sec) = res.probe.secondary {
                items.push(
                    Entry::item(
                        tr!("Open with {mode}", mode = sec.label()),
                        vm_action(&view, res, move |v, r, _, cx| {
                            v.open_console(&r, sec.as_kind(), false, cx)
                        }),
                    )
                    .icon(console_icon(Some(sec)))
                    .enabled(!busy),
                );
                items.push(
                    Entry::item(
                        tr!("Open with {mode} in a split", mode = sec.label()),
                        vm_action(&view, res, move |v, r, _, cx| {
                            v.open_console(&r, sec.as_kind(), true, cx)
                        }),
                    )
                    .icon("split")
                    .enabled(!busy),
                );
            }
        } else if !unknown {
            let act = if paused {
                PowerAction::Resume
            } else {
                PowerAction::Start
            };
            items.push(
                Entry::item(
                    if paused { tr!("Resume") } else { tr!("Start") },
                    vm_action(&view, res, move |v, r, _, cx| v.trigger_power(r, act, false, cx)),
                )
                .icon("play")
                .enabled(!busy),
            );
            items.push(
                Entry::item(
                    if paused {
                        tr!("Resume & connect")
                    } else {
                        tr!("Start & connect")
                    },
                    vm_action(&view, res, move |v, r, _, cx| v.trigger_power(r, act, true, cx)),
                )
                .icon(console_icon(res.probe.primary))
                .enabled(!busy),
            );
        }
        if items.len() > 1 {
            items.push(Entry::Separator);
        }
        if running && res.resource == ResourceKind::Qemu && res.probe.tag == VideoTag::NovncQxl {
            items.push(
                Entry::item(
                    tr!("Open in Remote Viewer (SPICE)"),
                    vm_action(&view, res, |v, r, _, cx| v.open_spice(r, cx)),
                )
                .icon("remote-desktop")
                .enabled(!busy),
            );
        }
        items.push(
            Entry::item(
                tr!("Snapshots…"),
                vm_action(&view, res, |v, r, w, cx| {
                    v.open_guest_sheet(r, guest_sheet::Page::Snapshots, w, cx)
                }),
            )
            .icon("layers")
            .enabled(!busy),
        );
        if res.resource == ResourceKind::Qemu {
            items.push(
                Entry::item(
                    tr!("CD/DVD…"),
                    vm_action(&view, res, |v, r, w, cx| {
                        v.open_guest_sheet(r, guest_sheet::Page::Media, w, cx)
                    }),
                )
                .icon("folder")
                .enabled(!busy),
            );
        }
        items.push(Entry::Separator);
        let save = Entry::item(
            tr!("Save as profile"),
            vm_action(&view, res, |v, r, _, cx| v.save_as_machine_profile(&r, cx)),
        )
        .icon("plus");
        items.push(if self.saving.contains(&menu.key) {
            save.shortcut(tr!("Saving…")).enabled(false)
        } else if self.saved_vmids.contains(&menu.key) {
            save.shortcut(tr!("Saved"))
        } else {
            save
        });
        if running {
            items.extend([
                Entry::Separator,
                Entry::item(
                    tr!("Reboot…"),
                    vm_action(&view, res, |v, r, w, cx| v.confirm_power(r, PowerAction::Reboot, w, cx)),
                )
                .icon("refresh")
                .enabled(!busy),
                Entry::item(
                    tr!("Shut down…"),
                    vm_action(&view, res, |v, r, w, cx| {
                        v.confirm_power(r, PowerAction::Shutdown, w, cx)
                    }),
                )
                .icon("power")
                .danger()
                .enabled(!busy),
            ]);
        }
        context_menu_at(window, menu.position, menu.corner, items, on_close).into_any_element()
    }
}

impl Render for ProxmoxView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let accent = to_hsla(t.accent);
        let muted = to_hsla(t.muted);

        // Header data from the live snapshot (or the target before it loads):
        // topology text and dot, quorum, nodes and the node for "Node shell".
        let (topology, topo_dot, quorum, is_cluster, cluster_nodes, default_shell_node) = match &self.snapshot {
            Some(snap) => match &snap.topology {
                ClusterTopology::Standalone { node, online } => (
                    if *online {
                        tr!("Standalone server · {node} · online", node = node)
                    } else {
                        tr!("Standalone server · {node} · offline", node = node)
                    },
                    Some(to_hsla(if *online { t.ansi[2] } else { t.ansi[3] })),
                    None,
                    false,
                    Vec::new(),
                    Some(node.clone()),
                ),
                ClusterTopology::Cluster { name, quorate, nodes } => {
                    let online_n = nodes.iter().filter(|n| n.online).count();
                    let total_n = nodes.len();
                    let text = match name.as_deref() {
                        Some(cname) => tr!(
                            "Cluster “{cname}” · {online_n}/{total_n} nodes",
                            cname = cname,
                            online_n = online_n,
                            total_n = total_n
                        ),
                        None => tr!(
                            "Cluster · {online_n}/{total_n} nodes",
                            online_n = online_n,
                            total_n = total_n
                        ),
                    };
                    let ok = quorate.unwrap_or(true) && online_n > 0;
                    let quorum = quorate.map(|q| {
                        let (text, color) = if q {
                            (tr!("Quorum OK"), t.ansi[2])
                        } else {
                            (tr!("No quorum"), t.ansi[3])
                        };
                        (text, to_hsla(ensure_min_contrast(color, t.surface, 4.5)))
                    });
                    let shell_node = self
                        .node_filter
                        .clone()
                        .or_else(|| nodes.iter().find(|n| n.online).map(|n| n.name.clone()))
                        .or_else(|| nodes.first().map(|n| n.name.clone()));
                    (
                        text,
                        Some(to_hsla(if ok { t.ansi[2] } else { t.ansi[3] })),
                        quorum,
                        true,
                        nodes.clone(),
                        shell_node,
                    )
                }
            },
            None if self.dashboard.loading => (
                tr!("Connecting…").to_string(),
                Some(to_hsla(t.ansi[3])),
                None,
                false,
                Vec::new(),
                None,
            ),
            None => (tr!("Proxmox VE").to_string(), None, None, false, Vec::new(), None),
        };

        let active_host = self
            .snapshot
            .as_ref()
            .map(|s| s.active_host.as_str())
            .unwrap_or(self.target.host.as_str());
        let subtitle = format!(
            "https://{}:{active_port} · {}",
            active_host,
            self.target.user,
            active_port = self.target.port
        );

        let pending_probes = self
            .snapshot
            .as_ref()
            .filter(|_| !self.dashboard.loading)
            .map_or(0, |s| s.pending_probes.len());
        let refresh_tip = self
            .snapshot
            .as_ref()
            .map(|s| s.stats)
            .filter(|s| s.requests > 0)
            .map(|s| {
                tr!(
                    "Last refresh: {requests} requests, {ms} ms",
                    requests = s.requests,
                    ms = s.elapsed.as_millis()
                )
            });
        let signed_in = self.target.auth == ProxmoxAuth::Password
            && self.snapshot.is_some()
            && !self.dashboard.needs_secret
            && !self.dashboard.needs_code;
        let header = div()
            .flex_none()
            .px(px(22.))
            .pt(px(16.))
            .pb(px(14.))
            .border_b_1()
            .border_color(hairline(t))
            .bg(to_hsla(t.surface).opacity(0.65))
            .flex()
            .items_center()
            .gap(px(12.))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(5.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.))
                            .child(crate::ui::icon("proxmox", 16., accent_text(t)))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(15.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(to_hsla(t.foreground))
                                    .child(self.target.label()),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .gap_x(px(6.))
                            .gap_y(px(2.))
                            .text_size(px(12.))
                            .text_color(muted)
                            .child(crate::ui::status_dot(topo_dot, 7.))
                            .child(topology)
                            .when_some(quorum, |d, (text, color)| {
                                d.child("·")
                                    .child(div().font_weight(FontWeight::MEDIUM).text_color(color).child(text))
                            })
                            .child("·")
                            .child(div().font_family(mono_font()).text_size(px(11.5)).child(subtitle))
                            .when(pending_probes > 0, |d| {
                                d.child("·").child(tr!("detecting consoles ({n} left)…", n = pending_probes))
                            }),
                    ),
            )
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(
                        crate::ui::btn_icon(
                            "pve-refresh",
                            "refresh",
                            if self.dashboard.loading {
                                tr!("Loading…")
                            } else {
                                tr!("Refresh")
                            },
                            ButtonKind::Ghost,
                        )
                        .when(self.dashboard.loading, |d| d.opacity(0.55).cursor_default())
                        .tooltip(crate::ui::tooltip(match refresh_tip {
                            Some(tip) => tr!("{} · ⌥-click also reads every console again", tip),
                            None => tr!("⌥-click also reads every console again").to_string(),
                        }))
                        .on_click(cx.listener(|v, ev: &ClickEvent, _, cx| {
                            if v.dashboard.loading {
                                return;
                            }
                            // Console detections are kept a few minutes; ⌥ drops them.
                            if ev.modifiers().alt
                                && let Some(snap) = &mut v.snapshot
                            {
                                snap.probes = Default::default();
                            }
                            v.refresh(cx);
                        })),
                    )
                    .when(signed_in, |d| {
                        d.child(
                            crate::ui::icon_btn("pve-sign-out", "lock", 28., false)
                                .tooltip(crate::ui::tooltip(tr!(
                                    "Sign out: forget this sign-in (the next one asks for the password, and the code with 2FA)"
                                )))
                                .on_click(cx.listener(|v, _, _, cx| v.sign_out(cx))),
                        )
                    })
                    .when_some(default_shell_node, |d, n| {
                        d.child(
                            crate::ui::btn_icon("pve-node-shell", "terminal", tr!("Node shell"), ButtonKind::Secondary)
                                .tooltip(crate::ui::tooltip(tr!(
                                    "Shell on {node} · ⌥-click opens it in a split",
                                    node = n
                                )))
                                .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| {
                                    v.open_node_shell(n.clone(), ev.modifiers().alt, cx);
                                })),
                        )
                    }),
            );

        // The menu of a machine that is still listed (it closes otherwise).
        let list_shown =
            self.dashboard.untrusted.is_none() && !self.dashboard.needs_secret && !self.dashboard.needs_code;
        let menu_target = self
            .menu
            .as_ref()
            .filter(|_| list_shown)
            .and_then(|m| {
                self.snapshot.as_ref()?.resources.iter().find(|r| {
                    r.probe.compatible
                        && r.resource != ResourceKind::Node
                        && r.node == m.key.0
                        && r.vmid == Some(m.key.1)
                })
            })
            .cloned();
        if menu_target.is_none() {
            self.menu = None;
        }
        let menu = menu_target
            .zip(self.menu.as_ref())
            .map(|(res, m)| self.render_vm_menu(&res, m, window, cx));

        // Body: Untrusted cert prompt, secret prompt, loading spinner, or live machine list.
        let body: AnyElement = if let Some(u) = &self.dashboard.untrusted {
            let warn_col = to_hsla(if u.changed { t.ansi[1] } else { t.ansi[3] });
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(
                    div()
                        .w(px(500.))
                        .max_w(relative(0.95))
                        .p(px(20.))
                        .rounded(px(12.))
                        .bg(surface_elevated(t))
                        .border_1()
                        .border_color(hairline_strong(t))
                        .flex()
                        .flex_col()
                        .gap(px(12.))
                        .child(
                            div()
                                .text_size(px(14.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(warn_col)
                                .child(if u.changed {
                                    tr!("The Proxmox server certificate has changed!")
                                } else {
                                    tr!("Untrusted Proxmox certificate")
                                }),
                        )
                        .child(div().text_size(px(12.5)).text_color(muted).child(if u.changed {
                            tr!(
                                "Server {id} presented a different TLS certificate. Only trust it if you regenerated it.",
                                id = u.key_id
                            )
                        } else {
                            tr!(
                                "Server {id} uses a self-signed certificate. Verify its SHA-256 fingerprint before trusting it.",
                                id = u.key_id
                            )
                        }))
                        .child(
                            div()
                                .p(px(10.))
                                .rounded(px(7.))
                                .bg(to_hsla(t.background))
                                .border_1()
                                .border_color(hairline(t))
                                .font_family(mono_font())
                                .text_size(px(11.5))
                                .child(u.fingerprint.clone()),
                        )
                        .child(
                            div().flex().justify_end().gap(px(8.)).child(
                                crate::ui::btn(
                                    "pve-dash-trust",
                                    tr!("Trust certificate"),
                                    if u.changed {
                                        ButtonKind::Danger
                                    } else {
                                        ButtonKind::Primary
                                    },
                                )
                                .on_click(cx.listener(|v, _, _, cx| v.trust_cert_and_retry(cx))),
                            ),
                        ),
                )
                .into_any_element()
        } else if self.dashboard.needs_secret {
            let label = match self.target.auth {
                ProxmoxAuth::ApiToken => tr!("API token secret"),
                ProxmoxAuth::Password => tr!("Password"),
            };
            // Saving is offered where there is a profile to keep it for.
            let can_save = self.keychain_target().is_some();
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(
                    div()
                        .w(px(440.))
                        .max_w(relative(0.95))
                        .p(px(20.))
                        .rounded(px(12.))
                        .bg(surface_elevated(t))
                        .border_1()
                        .border_color(hairline_strong(t))
                        .flex()
                        .flex_col()
                        .gap(px(12.))
                        .child(
                            div()
                                .text_size(px(14.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(tr!("Sign in to Proxmox")),
                        )
                        .child(div().text_size(px(12.)).text_color(muted).child(label))
                        .child(self.secret_input.clone())
                        .when(can_save, |d| {
                            d.child(
                                div()
                                    .id("pve-dash-save-sec")
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .cursor_pointer()
                                    .text_size(px(12.))
                                    .on_click(cx.listener(|v, _, _, cx| {
                                        v.save_secret = !v.save_secret;
                                        cx.notify();
                                    }))
                                    .child(
                                        div()
                                            .size(px(16.))
                                            .rounded(px(4.))
                                            .border_1()
                                            .border_color(if self.save_secret { accent } else { hairline_strong(t) })
                                            .when(self.save_secret, |d| {
                                                d.bg(accent)
                                                    .flex()
                                                    .items_center()
                                                    .justify_center()
                                                    .child(crate::ui::icon("check", 10., crate::theme::on_accent(t)))
                                            }),
                                    )
                                    .child(tr!("Save in the macOS Keychain")),
                            )
                        })
                        .child(
                            div().flex().justify_end().child(
                                crate::ui::btn("pve-dash-login", tr!("Connect"), ButtonKind::Primary)
                                    .on_click(cx.listener(|v, _, _, cx| v.submit_secret(cx))),
                            ),
                        ),
                )
                .into_any_element()
        } else if self.dashboard.needs_code {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(
                    div()
                        .w(px(440.))
                        .max_w(relative(0.95))
                        .p(px(20.))
                        .rounded(px(12.))
                        .bg(surface_elevated(t))
                        .border_1()
                        .border_color(hairline_strong(t))
                        .flex()
                        .flex_col()
                        .gap(px(12.))
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(8.))
                                .child(crate::ui::icon("shield", 15., accent_text(t)))
                                .child(
                                    div()
                                        .text_size(px(14.))
                                        .font_weight(FontWeight::SEMIBOLD)
                                        .child(tr!("Two-factor authentication")),
                                ),
                        )
                        .child(div().text_size(px(12.)).text_color(muted).child(tr!(
                            "{user} has two-factor authentication. Enter the code from the authenticator app, or a recovery code.",
                            user = self.target.user
                        )))
                        .child(self.code_input.clone())
                        .child(
                            div()
                                .flex()
                                .justify_end()
                                .gap(px(8.))
                                .child(
                                    crate::ui::btn("pve-code-cancel", tr!("Sign in again"), ButtonKind::Secondary)
                                        .on_click(cx.listener(|v, _, _, cx| v.sign_out(cx))),
                                )
                                .child(
                                    crate::ui::btn("pve-code-ok", tr!("Verify"), ButtonKind::Primary)
                                        .when(self.dashboard.loading, |b| b.opacity(0.55).cursor_default())
                                        .on_click(cx.listener(|v, _, _, cx| {
                                            if !v.dashboard.loading {
                                                v.submit_code(cx);
                                            }
                                        })),
                                ),
                        ),
                )
                .into_any_element()
        } else if self.snapshot.is_none() && self.dashboard.loading {
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.))
                .text_color(muted)
                .child(tr!("Loading VMs and containers from Proxmox…"))
                .into_any_element()
        } else if let Some(snap) = &self.snapshot {
            let query = self.search.read(cx).text().trim().to_ascii_lowercase();
            let guests: Vec<&ProxmoxResource> = snap
                .resources
                .iter()
                .filter(|r| r.resource != ResourceKind::Node)
                .collect();
            let no_guests = guests.is_empty();
            let compat_guests: Vec<&ProxmoxResource> = guests.iter().copied().filter(|r| r.probe.compatible).collect();
            let count = |s: GuestState| compat_guests.iter().filter(|r| r.state() == s).count();
            let running_count = count(GuestState::Running);
            let unknown_count = count(GuestState::Unknown);
            let stopped_count = compat_guests.len() - running_count - unknown_count;
            let incompat_count = guests.len().saturating_sub(compat_guests.len());

            let matches = |r: &ProxmoxResource| -> bool {
                if !self.show_incompatible && !r.probe.compatible {
                    return false;
                }
                if is_cluster
                    && let Some(nf) = &self.node_filter
                    && r.node != *nf
                {
                    return false;
                }
                match self.status_filter {
                    StatusFilter::All => {}
                    f if f != section_of(r) => return false,
                    _ => {}
                }
                if !query.is_empty() {
                    let hit = r.name.to_ascii_lowercase().contains(&query)
                        || r.node.to_ascii_lowercase().contains(&query)
                        || r.vmid.is_some_and(|id| id.to_string().contains(&query))
                        || r.probe.tag.badge().to_ascii_lowercase().contains(&query)
                        || r.probe.detail.to_ascii_lowercase().contains(&query);
                    if !hit {
                        return false;
                    }
                }
                true
            };

            let mut running_rows = Vec::new();
            let mut stopped_rows = Vec::new();
            let mut unknown_rows = Vec::new();
            let mut incompat_rows = Vec::new();
            for (i, r) in snap.resources.iter().enumerate() {
                if r.resource == ResourceKind::Node || !matches(r) {
                    continue;
                }
                match section_of(r) {
                    _ if !r.probe.compatible => &mut incompat_rows,
                    StatusFilter::Running => &mut running_rows,
                    StatusFilter::Unknown => &mut unknown_rows,
                    _ => &mut stopped_rows,
                }
                .push(Row::Machine(i));
            }
            let mut rows = Vec::new();
            for (title, machines) in [
                (tr!("READY TO CONNECT ({n})", n = running_rows.len()), running_rows),
                (tr!("STOPPED ({n})", n = stopped_rows.len()), stopped_rows),
                (tr!("UNKNOWN STATE ({n})", n = unknown_rows.len()), unknown_rows),
                (
                    tr!("INCOMPATIBLE / TEMPLATES ({n})", n = incompat_rows.len()),
                    incompat_rows,
                ),
            ] {
                if !machines.is_empty() {
                    rows.push(Row::Heading(title));
                    rows.extend(machines);
                }
            }
            if rows.is_empty() {
                rows.push(Row::Empty(if no_guests {
                    tr!("No VMs or containers on this server.")
                } else {
                    tr!("No matching machines.")
                }));
            }
            self.rows.show(&rows);

            // Cluster node chips (only shown in cluster mode).
            let node_bar = is_cluster.then(|| {
                let mut bar = div().flex().flex_wrap().items_center().gap(px(6.)).child(
                    crate::ui::chip(
                        "pve-node-all",
                        tr!("All nodes ({n})", n = cluster_nodes.len()),
                        self.node_filter.is_none(),
                    )
                    .on_click(cx.listener(|v, _, _, cx| {
                        v.node_filter = None;
                        cx.notify();
                    })),
                );
                for (i, n) in cluster_nodes.iter().enumerate() {
                    let selected = self.node_filter.as_deref() == Some(n.name.as_str());
                    let nname = n.name.clone();
                    let label = if !n.online {
                        format!("{} ({})", n.name, tr!("offline"))
                    } else if let Some(cpu) = n.cpu {
                        format!("{} · {:.0}%", n.name, cpu * 100.0)
                    } else {
                        n.name.clone()
                    };
                    bar = bar.child(crate::ui::chip(("pve-node", i), label, selected).on_click(cx.listener(
                        move |v, _, _, cx| {
                            v.node_filter = Some(nname.clone());
                            cx.notify();
                        },
                    )));
                }
                bar
            });

            // Filters stay put above the list while it scrolls.
            let toolbar = div()
                .flex_none()
                .px(px(22.))
                .pt(px(12.))
                .pb(px(10.))
                .flex()
                .flex_col()
                .gap(px(8.))
                .border_b_1()
                .border_color(hairline(t))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(6.))
                        .child(
                            crate::ui::chip(
                                "pve-st-all",
                                tr!("All ({n})", n = compat_guests.len()),
                                self.status_filter == StatusFilter::All,
                            )
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.status_filter = StatusFilter::All;
                                cx.notify();
                            })),
                        )
                        .child(
                            crate::ui::chip(
                                "pve-st-run",
                                tr!("Running ({n})", n = running_count),
                                self.status_filter == StatusFilter::Running,
                            )
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.status_filter = StatusFilter::Running;
                                cx.notify();
                            })),
                        )
                        .child(
                            crate::ui::chip(
                                "pve-st-stop",
                                tr!("Stopped ({n})", n = stopped_count),
                                self.status_filter == StatusFilter::Stopped,
                            )
                            .on_click(cx.listener(|v, _, _, cx| {
                                v.status_filter = StatusFilter::Stopped;
                                cx.notify();
                            })),
                        )
                        .when(unknown_count > 0 || self.status_filter == StatusFilter::Unknown, |d| {
                            d.child(
                                crate::ui::chip(
                                    "pve-st-unknown",
                                    tr!("Unknown ({n})", n = unknown_count),
                                    self.status_filter == StatusFilter::Unknown,
                                )
                                .on_click(cx.listener(|v, _, _, cx| {
                                    v.status_filter = StatusFilter::Unknown;
                                    cx.notify();
                                })),
                            )
                        })
                        .when(incompat_count > 0, |d| {
                            d.child(div().flex_1()).child(
                                crate::ui::chip(
                                    "pve-toggle-incompat",
                                    tr!("Incompatible ({n})", n = incompat_count),
                                    self.show_incompatible,
                                )
                                .on_click(cx.listener(|v, _, _, cx| {
                                    v.show_incompatible = !v.show_incompatible;
                                    cx.notify();
                                })),
                            )
                        }),
                )
                .children(node_bar)
                .child(self.search.clone());

            // Only the rows in sight are built.
            let view = cx.entity();
            let list = list(self.rows.state.clone(), move |i, _, cx| {
                view.update(cx, |v, cx| match rows.get(i) {
                    Some(Row::Machine(at)) => {
                        let machine = v.snapshot.as_ref().and_then(|s| s.resources.get(*at));
                        let row = machine.map(|r| v.render_machine_row(r, is_cluster, cx));
                        crate::dashboard::list_row().children(row)
                    }
                    Some(row) => crate::dashboard::plain_row(row),
                    None => div(),
                })
                .into_any_element()
            })
            .flex_1()
            .min_h_0()
            .pb(px(14.));
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .child(toolbar)
                .child(list)
                .into_any_element()
        } else {
            div()
                .flex_1()
                .flex()
                .flex_col()
                .items_center()
                .justify_center()
                .gap(px(10.))
                .p(px(24.))
                .child(
                    div()
                        .text_size(px(13.))
                        .text_color(muted)
                        .child(tr!("Couldn't connect to Proxmox.")),
                )
                .child(
                    crate::ui::btn("pve-retry-empty", tr!("Retry"), ButtonKind::Primary)
                        .on_click(cx.listener(|v, _, _, cx| v.refresh(cx))),
                )
                .child(
                    crate::ui::btn("pve-sign-in", tr!("Sign in again"), ButtonKind::Secondary)
                        .on_click(cx.listener(|v, _, _, cx| v.sign_out(cx))),
                )
                .into_any_element()
        };

        let notice_pill = self
            .notice
            .as_ref()
            .map(|(_, text)| crate::ui::notice_pill(text.clone()));

        // No background of its own: like a terminal, the pane shows the
        // window's (theme, opacity, animated gradient).
        div()
            .id("proxmox-dashboard")
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .font_family(".SystemUIFont")
            .text_color(to_hsla(t.foreground))
            .child(header)
            .child(body)
            .when_some(self.dashboard.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            .children(notice_pill)
            .children(menu)
    }
}

#[cfg(test)]
mod tests {
    use super::{FRESH_FOR, FreshState, StatusFilter, apply_fresh, fmt_mem, machine_meta, section_of};
    use crate::proxmox::{ConsoleProbe, GuestState, ProxmoxResource, ResourceKind};

    fn vm(status: &str) -> ProxmoxResource {
        ProxmoxResource {
            node: "pve1".into(),
            resource: ResourceKind::Qemu,
            vmid: Some(101),
            name: "web".into(),
            status: status.into(),
            template: false,
            cpu: Some(0.034),
            mem: Some(512 * 1024 * 1024),
            maxmem: Some(2 * 1024 * 1024 * 1024),
            probe: ConsoleProbe {
                detail: "vga: std".into(),
                ..Default::default()
            },
        }
    }

    #[test]
    fn a_state_just_read_wins_over_a_late_inventory() {
        let now = std::time::Instant::now();
        let stopped = |read| FreshState {
            state: GuestState::Stopped,
            read,
        };
        let key = ("pve1".to_string(), 101);
        let mut fresh = std::collections::HashMap::from([(key.clone(), stopped(now))]);
        let mut other = vm("running");
        other.vmid = Some(102);
        let mut list = [vm("running"), other];
        apply_fresh(&mut list, &mut fresh);
        assert_eq!(
            (list[0].status.as_str(), list[1].status.as_str()),
            ("stopped", "running")
        );
        // Later the inventory knows better.
        if let Some(past) = now.checked_sub(FRESH_FOR) {
            fresh.insert(key, stopped(past));
            let mut list = [vm("running")];
            apply_fresh(&mut list, &mut fresh);
            assert_eq!(list[0].status, "running");
            assert!(fresh.is_empty());
        }
    }

    #[test]
    fn an_unknown_state_is_not_a_stopped_machine() {
        assert!(section_of(&vm("running")) == StatusFilter::Running);
        assert!(section_of(&vm("stopped")) == StatusFilter::Stopped);
        assert!(section_of(&vm("paused")) == StatusFilter::Stopped);
        for status in ["unknown", "", "io-error"] {
            assert!(section_of(&vm(status)) == StatusFilter::Unknown, "{status}");
        }
    }

    #[test]
    fn memory_is_used_over_total() {
        assert_eq!(
            fmt_mem(Some(512 * 1024 * 1024), Some(1 << 31)).unwrap(),
            "512 MB / 2.0 GB"
        );
        assert_eq!(fmt_mem(None, Some(1 << 30)).unwrap(), "1.0 GB");
        assert_eq!(fmt_mem(Some(1), Some(0)), None);
    }

    #[test]
    fn meta_line_shows_usage_only_while_running() {
        assert_eq!(
            machine_meta(&vm("running")),
            "VM · 101 · CPU 3% · RAM 512 MB / 2.0 GB · vga: std"
        );
        assert_eq!(machine_meta(&vm("stopped")), "VM · 101 · vga: std");
    }
}
