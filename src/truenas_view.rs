//! Interactive TrueNAS server dashboard tab.
//!
//! A header with the server (host name, version, uptime) and its system
//! shell; filters by state, type (VMs, containers, apps) and text pinned
//! above the list; and what the server runs in aligned rows (name, type,
//! console, state). Each one shows one action (open its console, or start
//! it); its ⋯ button and right click open a menu with the rest: the other
//! console of a VM, splits, a shell in each container of an app, a SPICE
//! display in the browser, start and connect, save as a linked profile, and
//! restart / stop after a confirmation naming it.
//!
//! The list is live: one API connection per dashboard follows TrueNAS's
//! events (`truenas::watch`) and reads again only what changed; it
//! reconnects by itself and reconciles what it missed. Servers without
//! events (older or restricted) are refreshed by hand. App containers also
//! open their live log (read-only) in a pane, and a SPICE display opened in
//! the browser goes through the gateway on a loopback tunnel.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::dashboard::{Outcome, Refresh, Row, Rows, UntrustedPrompt};
use crate::menu::{Entry, context_menu_at};
use crate::profiles::{Profile, ProfileKind, Store, new_id};
use crate::session::Link;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{Rgb, accent_text, hairline, hairline_strong, mono_font, surface_elevated, theme, to_hsla};
use crate::truenas::{
    AppContainer, ConsoleKind, Display, ListError, LiveCommand, LiveEvent, LiveState, PowerAction, ResolvedConsole,
    ResourceKind, ServerSnapshot, TrueNasAuth, TrueNasMode, TrueNasResource, TrueNasTarget,
};
use crate::ui::ButtonKind;

pub enum TrueNasViewEvent {
    OpenMachine { target: Box<TrueNasTarget>, in_split: bool },
    ProfilesChanged,
}

impl EventEmitter<TrueNasViewEvent> for TrueNasView {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusFilter {
    All,
    Running,
    Stopped,
}

/// What identifies a VM, container or app on the server.
type Key = (crate::truenas::Api, ResourceKind, String);

fn key_of(res: &TrueNasResource) -> Key {
    (res.api, res.kind, res.id.clone())
}

/// The open ⋯ / right-click menu of a machine.
struct RowMenu {
    key: Key,
    /// Where it opened (window coordinates)…
    position: Point<Pixels>,
    /// …and which corner of the menu sits there.
    corner: Corner,
}

/// What the live connection of the dashboard sends to the view.
enum LiveMsg {
    /// The secret it signs in with.
    Secret(String),
    /// None to sign in with: ask for it.
    NoSecret,
    Event(LiveEvent),
}

/// How long a display tunnel to the browser stays without connections.
const DISPLAY_TUNNEL_IDLE: Duration = Duration::from_secs(10 * 60);

/// Widths of the fixed columns of a row, so rows line up.
const STATE_COL_W: f32 = 124.;
const ACTION_COL_W: f32 = 160.;
const MORE_BTN: f32 = 28.;

pub struct TrueNasView {
    /// The window it is in, only to give the focus to its fields.
    window: AnyWindowHandle,
    target: TrueNasTarget,
    link: Link,
    dashboard: Refresh,
    snapshot: Option<ServerSnapshot>,
    notice: Option<(std::time::Instant, String)>,
    secret_input: Entity<TextInput>,
    save_secret: bool,
    /// Filters.
    search: Entity<TextInput>,
    kind_filter: Option<ResourceKind>,
    status_filter: StatusFilter,
    /// Machines with a power action in flight, and which one.
    busy: HashMap<Key, PowerAction>,
    /// `(type, name)` of machine profiles already linked to this server.
    saved: HashSet<(ResourceKind, String)>,
    /// Those whose profile is being saved.
    saving: HashSet<(ResourceKind, String)>,
    rows: Rows,
    menu: Option<RowMenu>,
    /// The live connection (dropping it ends it), which one it is, the
    /// request waiting for its next full reading, and how it is doing.
    live: Option<flume::Sender<LiveCommand>>,
    live_gen: u64,
    live_req: Option<u64>,
    live_state: Option<LiveState>,
    live_secret: Option<String>,
    /// API calls and time of the last full reading.
    stats: Option<(usize, Duration)>,
    /// Loopback tunnels through the gateway for displays in the browser.
    display_tunnels: Vec<crate::web::Tunnel>,
    _subs: Vec<Subscription>,
}

/// How a menu names a container of app `res`: its service, with its short
/// id when two share it (or only the id).
fn container_label(res: &TrueNasResource, c: &AppContainer) -> String {
    let short_id: String = c.id.chars().take(12).collect();
    let duplicate = !c.service.is_empty() && res.containers.iter().filter(|x| x.service == c.service).count() > 1;
    if c.service.is_empty() {
        short_id
    } else if duplicate {
        format!("{} ({short_id})", c.service)
    } else {
        c.service.clone()
    }
}

fn fmt_bytes(b: u64) -> String {
    const GIB: u64 = 1024 * 1024 * 1024;
    if b >= GIB {
        format!("{:.1} GB", b as f64 / GIB as f64)
    } else {
        format!("{:.0} MB", b as f64 / (1024.0 * 1024.0))
    }
}

/// `3d 4h`, `5h 12m`, `12m`.
fn fmt_uptime(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, secs % 86_400 / 3600, secs % 3600 / 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else {
        format!("{m}m")
    }
}

/// Singular name of a type.
fn kind_name(kind: ResourceKind) -> &'static str {
    match kind {
        ResourceKind::Vm => "VM",
        ResourceKind::Container => tr!("Container"),
        ResourceKind::App => "App",
        ResourceKind::Host => tr!("System shell"),
    }
}

/// Second line of a row: type (and VM number), size, and what was found.
fn machine_meta(res: &TrueNasResource) -> String {
    let mut parts = vec![match res.kind {
        ResourceKind::Vm if res.api == crate::truenas::Api::Vm => format!("VM {}", res.id),
        k => kind_name(k).to_string(),
    }];
    if let Some(c) = res.cpus {
        parts.push(format!("{c} vCPU"));
    }
    if let Some(m) = res.memory.filter(|m| *m > 0) {
        parts.push(fmt_bytes(m));
    }
    let detail = res.probe().detail;
    if !detail.is_empty() {
        parts.push(detail);
    }
    parts.join(" · ")
}

/// What a row shows while a power action runs on it.
fn busy_label(action: PowerAction) -> &'static str {
    match action {
        PowerAction::Start => tr!("Starting…"),
        PowerAction::Resume => tr!("Resuming…"),
        PowerAction::Stop => tr!("Stopping…"),
        PowerAction::Restart => tr!("Restarting…"),
    }
}

/// Name of a console of `res` in buttons and menus.
fn console_label(res: &TrueNasResource, console: Option<ResolvedConsole>) -> &'static str {
    match (console, res.kind) {
        (Some(ResolvedConsole::Vnc), _) => "VNC",
        (_, ResourceKind::Vm) => tr!("Serial"),
        _ => tr!("Shell"),
    }
}

fn console_icon(console: Option<ResolvedConsole>) -> &'static str {
    match console {
        Some(ResolvedConsole::Vnc) => "monitor",
        _ => "terminal",
    }
}

fn badge_color(res: &TrueNasResource, t: &crate::theme::Theme) -> Rgb {
    match &res.display {
        Some(Display::Vnc { .. }) if res.probe().primary == Some(ResolvedConsole::Vnc) => t.ansi[2],
        Some(Display::Spice) => t.ansi[3],
        _ if !res.probe().compatible => t.ansi[1],
        _ => t.accent,
    }
}

/// A menu action on machine `res` of the dashboard `view`.
fn row_action(
    view: &WeakEntity<TrueNasView>,
    res: &TrueNasResource,
    f: impl Fn(&mut TrueNasView, TrueNasResource, &mut Window, &mut Context<TrueNasView>) + 'static,
) -> impl Fn(&mut Window, &mut App) + 'static {
    let (view, res) = (view.clone(), res.clone());
    move |window, cx| {
        let _ = view.update(cx, |v, cx| f(v, res.clone(), window, cx));
    }
}

impl TrueNasView {
    /// What the fields do, in the window the dashboard is in.
    fn bind_inputs(
        search: &Entity<TextInput>,
        secret_input: &Entity<TextInput>,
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
        subs
    }

    /// The dashboard's tab moved to another window.
    pub fn rebind_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.window = window.window_handle();
        self._subs = Self::bind_inputs(&self.search, &self.secret_input, window, cx);
    }

    /// Give the focus to the secret's field, in whichever window the dashboard
    /// is now.
    fn focus_secret(&self, cx: &mut Context<Self>) {
        let (window, input) = (self.window, self.secret_input.clone());
        cx.defer(move |cx| {
            let _ = window.update(cx, |_, window, cx| input.read(cx).focus(window));
        });
    }

    pub fn new(target: TrueNasTarget, link: Link, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let search = cx.new(|cx| TextInput::new(tr!("Filter by name, type or image…"), cx));
        let secret_ph = match target.auth {
            TrueNasAuth::ApiKey => tr!("API key"),
            TrueNasAuth::Password => tr!("Password"),
        };
        let secret_input = cx.new(|cx| TextInput::new(secret_ph, cx).masked().revealable());

        let subs = Self::bind_inputs(&search, &secret_input, window, cx);

        let mut this = Self {
            window: window.window_handle(),
            target,
            link,
            dashboard: Refresh::default(),
            snapshot: None,
            notice: None,
            secret_input,
            save_secret: true,
            search,
            kind_filter: None,
            status_filter: StatusFilter::All,
            busy: HashMap::new(),
            saved: HashSet::new(),
            saving: HashSet::new(),
            rows: Rows::default(),
            menu: None,
            live: None,
            live_gen: 0,
            live_req: None,
            live_state: None,
            live_secret: None,
            stats: None,
            display_tunnels: Vec::new(),
            _subs: subs,
        };
        this.refresh_saved();
        this.refresh(cx);
        this
    }

    fn refresh_saved(&mut self) {
        self.saved.clear();
        let Ok(store) = Store::load() else { return };
        for p in &store.profiles {
            if let ProfileKind::TrueNas {
                mode: TrueNasMode::Machine,
                server_id,
                host,
                resource,
                machine,
                ..
            } = &p.kind
            {
                let same_server = (self.target.server_id.is_some() && *server_id == self.target.server_id)
                    || (!host.is_empty() && host.eq_ignore_ascii_case(&self.target.host));
                if same_server {
                    self.saved.insert((*resource, machine.clone()));
                }
            }
        }
    }

    fn show_notice(&mut self, text: impl Into<String>, cx: &mut Context<Self>) {
        let msg = text.into();
        let until = std::time::Instant::now() + Duration::from_millis(2400);
        self.notice = Some((until, msg));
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
            TrueNasAuth::ApiKey => text.trim(),
            _ => text,
        }
        .to_owned();
        if s.is_empty() {
            self.dashboard.error = Some(
                match self.target.auth {
                    TrueNasAuth::ApiKey => tr!("Enter the API key."),
                    TrueNasAuth::Password => tr!("Enter the password."),
                }
                .into(),
            );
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
                    cx.emit(TrueNasViewEvent::ProfilesChanged);
                }
            }
            Err(e) => self.dashboard.error = Some(tr!("Couldn't save: {e}", e = e)),
        }
    }

    /// The secret to sign in with: the one typed in this tab, else the Keychain's.
    fn secret_source(&self) -> (Option<String>, Option<String>) {
        (self.dashboard.session_secret.clone(), self.target.keychain_id.clone())
    }

    /// Read everything again: on the live connection when there is one,
    /// else on a new one (which then follows the server's events).
    fn refresh(&mut self, cx: &mut Context<Self>) {
        let req_id = self.dashboard.start(&self.link);
        cx.notify();
        if let Some(tx) = &self.live
            && tx.send(LiveCommand::Reload).is_ok()
        {
            self.live_req = Some(req_id);
            return;
        }
        self.start_live(req_id, cx);
    }

    /// Changes to what `api` lists arrive by themselves.
    fn follows(&self, api: crate::truenas::Api) -> bool {
        self.live.is_some() && self.live_state.as_ref().is_some_and(|s| s.follows(api))
    }

    /// Open the live connection; its first reading answers request `req_id`.
    fn start_live(&mut self, req_id: u64, cx: &mut Context<Self>) {
        self.live_gen += 1;
        let generation = self.live_gen;
        self.live_req = Some(req_id);
        self.live_state = Some(LiveState::Connecting);
        let (cmd_tx, cmd_rx) = flume::unbounded();
        self.live = Some(cmd_tx);
        let target = self.target.clone();
        let (cached, keychain_id) = self.secret_source();
        let (tx, rx) = flume::unbounded();
        crate::ssh::runtime().spawn(async move {
            let secret = match cached {
                Some(s) if !s.is_empty() => s,
                _ => crate::keychain::get_async(keychain_id).await.unwrap_or_default(),
            };
            if secret.is_empty() {
                let _ = tx.send(LiveMsg::NoSecret);
                return;
            }
            let _ = tx.send(LiveMsg::Secret(secret.clone()));
            let (etx, erx) = flume::unbounded();
            let forward = tokio::spawn(async move {
                while let Ok(ev) = erx.recv_async().await {
                    if tx.send(LiveMsg::Event(ev)).is_err() {
                        break;
                    }
                }
            });
            crate::truenas::watch(target, secret, etx, cmd_rx).await;
            let _ = forward.await;
        });
        // Not tied to a window: the tab may move to another one meanwhile.
        cx.spawn(async move |this, cx| {
            let mut answered = false;
            while let Ok(msg) = rx.recv_async().await {
                answered |= matches!(msg, LiveMsg::Event(_));
                let go_on = this
                    .update(cx, |v, cx| {
                        if v.live_gen != generation {
                            return false;
                        }
                        v.on_live(msg, cx);
                        true
                    })
                    .unwrap_or(false);
                if !go_on {
                    break;
                }
            }
            // The watch ended (without events, or it failed): refreshes by hand.
            let _ = this.update(cx, |v, cx| {
                if v.live_gen == generation {
                    v.live = None;
                    let pending = v.live_req.take();
                    if let Some(req) = pending.filter(|_| !answered) {
                        // It broke before saying anything: no use trying again.
                        let why = ListError::Other(tr!("The request to the server ended unexpectedly.").into());
                        let outcome = v
                            .dashboard
                            .finish(req, &v.link, v.snapshot.is_some(), Err(Some(why.into())));
                        v.after_outcome(outcome, cx);
                    } else if let Some(req) = pending {
                        // Asked for just as it was ending.
                        v.start_live(req, cx);
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// The request waiting for a reading, or a new one (a failure while
    /// reconnecting still goes through the dashboard's prompts).
    fn pending_req(&mut self) -> u64 {
        match self.live_req.take() {
            Some(id) => id,
            None => self.dashboard.start(&self.link),
        }
    }

    fn on_live(&mut self, msg: LiveMsg, cx: &mut Context<Self>) {
        match msg {
            LiveMsg::Secret(s) => self.live_secret = Some(s),
            LiveMsg::NoSecret => {
                self.live = None;
                let req = self.pending_req();
                let outcome = self
                    .dashboard
                    .finish(req, &self.link, self.snapshot.is_some(), Err(None));
                self.after_outcome(outcome, cx);
            }
            LiveMsg::Event(LiveEvent::Snapshot {
                snapshot,
                calls,
                elapsed,
            }) => {
                self.stats = Some((calls, elapsed));
                match self.live_req.take() {
                    Some(req) => {
                        let used = self.live_secret.clone().unwrap_or_default();
                        let outcome =
                            self.dashboard
                                .finish(req, &self.link, self.snapshot.is_some(), Ok((snapshot, used)));
                        self.after_outcome(outcome, cx);
                    }
                    // Back after a drop: what was missed meanwhile.
                    None => {
                        crate::session::set_link(&self.link, crate::session::LINK_UP);
                        self.link.inventory_updated();
                        self.dashboard.error = None;
                        self.show_snapshot(snapshot);
                    }
                }
            }
            LiveMsg::Event(LiveEvent::Changed(items)) => {
                if let Some(snap) = &mut self.snapshot {
                    for item in items {
                        match snap.resources.iter_mut().find(|r| key_of(r) == key_of(&item)) {
                            Some(r) => *r = item,
                            None => snap.resources.push(item),
                        }
                    }
                    crate::truenas::sort_resources(&mut snap.resources);
                }
            }
            LiveMsg::Event(LiveEvent::Replace { api, items }) => {
                if let Some(snap) = &mut self.snapshot {
                    snap.resources.retain(|r| r.api != api);
                    snap.resources.extend(items);
                    crate::truenas::sort_resources(&mut snap.resources);
                }
            }
            LiveMsg::Event(LiveEvent::Removed(gone)) => {
                if let Some(snap) = &mut self.snapshot {
                    snap.resources
                        .retain(|r| !gone.iter().any(|(api, id)| r.api == *api && r.id == *id));
                }
            }
            LiveMsg::Event(LiveEvent::State(state)) => {
                match &state {
                    LiveState::Reconnecting { in_secs } => {
                        // A refresh that was waiting ends here; the watch keeps trying.
                        if let Some(req) = self.live_req.take() {
                            let why = tr!("TrueNAS isn't answering; trying again in {n} s.", n = in_secs);
                            let outcome = self.dashboard.finish(
                                req,
                                &self.link,
                                self.snapshot.is_some(),
                                Err(Some(ListError::Other(why).into())),
                            );
                            self.after_outcome(outcome, cx);
                        }
                        crate::session::set_link(&self.link, crate::session::LINK_CONNECTING)
                    }
                    LiveState::Unavailable(_) => {
                        self.live = None;
                        // A refresh it was asked for reads the lists by itself.
                        if let Some(req) = self.live_req.take() {
                            self.start_live(req, cx);
                            return;
                        }
                    }
                    _ => {}
                }
                self.live_state = Some(state);
            }
            LiveMsg::Event(LiveEvent::Failed(e)) => {
                self.live = None;
                self.live_state = None;
                let req = self.pending_req();
                let outcome = self
                    .dashboard
                    .finish(req, &self.link, self.snapshot.is_some(), Err(Some(e.into())));
                self.after_outcome(outcome, cx);
            }
        }
        cx.notify();
    }

    /// Show what a reading found.
    fn show_snapshot(&mut self, snap: ServerSnapshot) {
        // Why an action failed goes first.
        if !snap.unavailable.is_empty() && self.dashboard.error.is_none() {
            self.dashboard.error = Some(tr!(
                "Incomplete inventory. Unavailable services: {}",
                snap.unavailable.join(", ")
            ));
        }
        if self
            .kind_filter
            .is_some_and(|k| !snap.resources.iter().any(|r| r.kind == k))
        {
            self.kind_filter = None;
        }
        self.snapshot = Some(snap);
    }

    fn after_outcome(&mut self, outcome: Outcome<ServerSnapshot>, cx: &mut Context<Self>) {
        match outcome {
            Outcome::Obsolete => {}
            Outcome::Ready(snap, used_secret) => {
                self.keep_pending_secret(&used_secret, cx);
                self.show_snapshot(snap);
            }
            Outcome::SignIn => {
                self.live = None;
                self.secret_input.update(cx, |i, cx| {
                    i.select_all();
                    cx.notify();
                });
                self.focus_secret(cx);
            }
            Outcome::Code | Outcome::Failed => {}
        }
    }

    fn trust_cert_and_retry(&mut self, cx: &mut Context<Self>) {
        let Some(u) = self.dashboard.untrusted.take() else {
            return;
        };
        if let Err(e) = crate::truenas::trust_host_fingerprint(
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

    fn open_console(
        &mut self,
        res: &TrueNasResource,
        console: ConsoleKind,
        service: Option<&str>,
        in_split: bool,
        cx: &mut Context<Self>,
    ) {
        let machine = self.target.machine_target(res, console, service);
        cx.emit(TrueNasViewEvent::OpenMachine {
            target: Box::new(machine),
            in_split,
        });
    }

    /// The live log of container `id` of app `res`, in a pane of its own.
    fn open_logs(&mut self, res: &TrueNasResource, id: &str, in_split: bool, cx: &mut Context<Self>) {
        let mut target = self.target.machine_target(res, ConsoleKind::Logs, Some(id));
        let what = res
            .containers
            .iter()
            .find(|c| c.id == id)
            .map(|c| container_label(res, c))
            .unwrap_or_else(|| res.name.clone());
        target.name = Some(if res.containers.len() > 1 {
            tr!("{app} · {service} logs", app = res.name, service = what)
        } else {
            tr!("{app} logs", app = res.name)
        });
        cx.emit(TrueNasViewEvent::OpenMachine {
            target: Box::new(target),
            in_split,
        });
    }

    fn open_host_shell(&mut self, in_split: bool, cx: &mut Context<Self>) {
        let hostname = self
            .snapshot
            .as_ref()
            .map(|s| s.info.hostname.clone())
            .unwrap_or_default();
        cx.emit(TrueNasViewEvent::OpenMachine {
            target: Box::new(self.target.host_shell_target(&hostname)),
            in_split,
        });
    }

    fn open_display_in_browser(&mut self, res: TrueNasResource, cx: &mut Context<Self>) {
        let target = self.target.clone();
        let (cached, keychain_id) = self.secret_source();
        let (tx, rx) = flume::bounded(1);
        crate::ssh::runtime().spawn(async move {
            let secret = match cached {
                Some(s) if !s.is_empty() => s,
                _ => crate::keychain::get_async(keychain_id).await.unwrap_or_default(),
            };
            let r = async {
                let url = crate::truenas::display_web_uri(
                    &target.host,
                    target.port,
                    target.auth,
                    &target.user,
                    &secret,
                    target.gateway.as_ref(),
                    &res,
                )
                .await?;
                // Through the gateway: the browser goes to a loopback tunnel.
                let Some(gw) = target.gateway.clone() else {
                    return Ok((url, None));
                };
                let display_port = crate::truenas::display_uri_port(&url, target.port);
                let tunnel = crate::web::Tunnel::open(
                    Some(gw),
                    target.host.clone(),
                    display_port,
                    target.user.clone(),
                    DISPLAY_TUNNEL_IDLE,
                )
                .await
                .map_err(|e| ListError::Other(format!("{e:#}")))?;
                let local = crate::truenas::via_local_port(&url, tunnel.local_port)
                    .ok_or_else(|| ListError::Other(tr!("TrueNAS returned an untrusted display address.").into()))?;
                Ok((local, Some(tunnel)))
            }
            .await;
            let _ = tx.send(r);
        });
        cx.spawn(async move |this, cx| {
            let Ok(r) = rx.recv_async().await else { return };
            let _ = this.update(cx, |v, cx| match r {
                Ok((url, tunnel)) => {
                    cx.open_url(&url);
                    match tunnel {
                        Some(t) => {
                            v.show_notice(
                                tr!(
                                    "Opened in the browser through the gateway (local port {port}).",
                                    port = t.local_port
                                ),
                                cx,
                            );
                            v.display_tunnels.retain(|t| t.is_open());
                            v.display_tunnels.push(t);
                        }
                        None => v.show_notice(tr!("Opened in the browser."), cx),
                    }
                }
                Err(ListError::Other(e) | ListError::Rejected(e)) => {
                    v.dashboard.error = Some(e);
                    cx.notify();
                }
                Err(ListError::UntrustedCert {
                    host,
                    key_id,
                    fingerprint,
                    changed,
                }) => {
                    v.dashboard.untrusted = Some(UntrustedPrompt {
                        host,
                        key_id,
                        fingerprint,
                        changed,
                    });
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn trigger_power(&mut self, res: TrueNasResource, action: PowerAction, auto_connect: bool, cx: &mut Context<Self>) {
        let key = key_of(&res);
        if self.busy.contains_key(&key) {
            return;
        }
        self.busy.insert(key.clone(), action);
        self.dashboard.error = None;
        cx.notify();

        let target = self.target.clone();
        let (cached, keychain_id) = self.secret_source();
        let (tx, rx) = flume::bounded(1);
        let r = res.clone();
        crate::ssh::runtime().spawn(async move {
            let secret = match cached {
                Some(s) if !s.is_empty() => s,
                _ => crate::keychain::get_async(keychain_id).await.unwrap_or_default(),
            };
            let act = crate::truenas::power_action(
                &target.host,
                target.port,
                target.auth,
                &target.user,
                &secret,
                target.gateway.as_ref(),
                &r,
                action,
            )
            .await;
            let _ = tx.send(act);
        });

        cx.spawn(async move |this, cx| {
            let result = rx.recv_async().await.unwrap_or_else(|_| {
                let why = tr!("The request to the server ended unexpectedly.");
                Err(ListError::Other(why.into()))
            });
            let _ = this.update(cx, |v, cx| {
                v.busy.remove(&key);
                match result {
                    Ok(()) => {
                        match action {
                            PowerAction::Start | PowerAction::Resume => {
                                if auto_connect {
                                    v.open_console(&res, ConsoleKind::Auto, None, false, cx);
                                } else {
                                    v.show_notice(tr!("Started “{}”.", res.name), cx);
                                }
                            }
                            PowerAction::Stop => v.show_notice(tr!("Stopped “{}”.", res.name), cx),
                            PowerAction::Restart => v.show_notice(tr!("Restarted “{}”.", res.name), cx),
                        }
                        // Live, the change arrives by itself.
                        if !v.follows(res.api) {
                            v.refresh(cx);
                        }
                    }
                    // It may have been carried out, in part or later: read the
                    // list again, with the error in sight.
                    Err(ListError::Other(e)) => {
                        v.dashboard.action_failed(e);
                        v.refresh(cx);
                    }
                    Err(ListError::Rejected(e)) => v.dashboard.error = Some(e),
                    Err(ListError::UntrustedCert {
                        host,
                        key_id,
                        fingerprint,
                        changed,
                    }) => {
                        v.dashboard.untrusted = Some(UntrustedPrompt {
                            host,
                            key_id,
                            fingerprint,
                            changed,
                        });
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Stop or restart `res` once the user confirms it in an alert that
    /// names it (other actions run directly).
    fn confirm_power(
        &mut self,
        res: TrueNasResource,
        action: PowerAction,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let kind = kind_name(res.kind);
        let (title, detail, confirm) = match action {
            PowerAction::Stop => (
                tr!("Stop “{}”?", res.name),
                if res.kind == ResourceKind::App {
                    tr!(
                        "TrueNAS will stop the containers of app {name}. Open shells in them will be disconnected.",
                        name = res.name
                    )
                } else {
                    tr!(
                        "TrueNAS will ask {kind} {name} to shut down. Open consoles to it will be disconnected.",
                        kind = kind,
                        name = res.name
                    )
                },
                tr!("Stop"),
            ),
            PowerAction::Restart => (
                tr!("Restart “{}”?", res.name),
                if res.kind == ResourceKind::App {
                    tr!(
                        "TrueNAS will redeploy app {name}, recreating its containers. Open shells in them will be disconnected.",
                        name = res.name
                    )
                } else {
                    tr!(
                        "TrueNAS will restart {kind} {name}. Open consoles to it will be disconnected.",
                        kind = kind,
                        name = res.name
                    )
                },
                tr!("Restart"),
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

    fn save_as_machine_profile(&mut self, res: &TrueNasResource, cx: &mut Context<Self>) {
        let key = (res.kind, res.name.clone());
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
            kind: ProfileKind::TrueNas {
                mode: TrueNasMode::Machine,
                host: if linked.is_some() {
                    String::new()
                } else {
                    self.target.host.clone()
                },
                port: self.target.port,
                server_id: linked.clone(),
                resource: res.kind,
                machine: res.name.clone(),
                service: String::new(),
                console: ConsoleKind::Auto,
                auto_start: false,
                auth: self.target.auth,
                user: if linked.is_some() {
                    String::new()
                } else {
                    self.target.user.clone()
                },
                save_password: false,
                vnc_options: self.target.vnc_options.clone(),
            },
        };
        // Off the UI thread: writing the profiles may wait for the Keychain.
        let saved = cx
            .background_executor()
            .spawn(async move { crate::dashboard::save_machine_profile(profile, linked.as_deref()) });
        cx.spawn(async move |this, cx| {
            let saved = saved.await;
            let _ = this.update(cx, |v, cx| {
                v.saving.remove(&key);
                match saved {
                    Ok(()) => {
                        cx.emit(TrueNasViewEvent::ProfilesChanged);
                        v.show_notice(tr!("Saved profile “{}”.", key.1), cx);
                        v.saved.insert(key);
                    }
                    Err(e) => v.dashboard.error = Some(tr!("Couldn't save: {e}", e = e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// One machine: name, console badge, type and size; state; its one
    /// visible action; and the ⋯ menu with everything else.
    fn render_row(&self, res: &TrueNasResource, cx: &mut Context<Self>) -> AnyElement {
        let t = theme();
        let muted = to_hsla(t.muted);
        let key = key_of(res);
        let busy = self.busy.get(&key).copied();
        let running = res.running();
        let paused = res.paused();
        let moving = res.transitioning();
        let probe = res.probe();
        let compat = probe.compatible;
        let menu_here = self.menu.as_ref().is_some_and(|m| m.key == key);
        let slug = format!("{:?}-{:?}-{}", res.api, res.kind, res.id);
        let id = |what: &str| SharedString::from(format!("tn-{what}-{slug}"));

        let (dot, state): (Option<Hsla>, String) = match busy {
            Some(action) => (Some(to_hsla(t.ansi[3])), busy_label(action).into()),
            None if running => (Some(to_hsla(t.ansi[2])), tr!("Running").into()),
            None if paused => (Some(to_hsla(t.ansi[3])), tr!("Suspended").into()),
            None if res.status == "crashed" || res.status == "error" => {
                (Some(to_hsla(t.ansi[1])), tr!("Crashed").into())
            }
            None if moving => (Some(to_hsla(t.ansi[3])), res.transition_label().unwrap_or("…").into()),
            None => (None, tr!("Stopped").into()),
        };
        let badge_col = to_hsla(badge_color(res, t));

        // The one visible action; inert while a power action runs.
        let inert = busy.is_some() || moving;
        let action: AnyElement = if !compat {
            div()
                .id(id("na"))
                .text_size(px(11.5))
                .text_color(muted)
                .child(tr!("Not connectable"))
                .when(!probe.detail.is_empty(), |d| {
                    d.tooltip(crate::ui::tooltip(probe.detail.clone()))
                })
                .into_any_element()
        } else if running {
            let mode = console_label(res, probe.primary);
            let b = crate::ui::btn(id("con"), tr!("Connect · {mode}", mode = mode), ButtonKind::Secondary);
            if inert {
                b.opacity(0.55).cursor_default().into_any_element()
            } else {
                let r = res.clone();
                b.tooltip(crate::ui::tooltip(tr!("⌥-click opens it in a split")))
                    .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| {
                        v.open_console(&r, ConsoleKind::Auto, None, ev.modifiers().alt, cx);
                    }))
                    .into_any_element()
            }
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
            if inert {
                b.opacity(0.55).cursor_default().into_any_element()
            } else {
                let r = res.clone();
                b.on_click(cx.listener(move |v, _, _, cx| {
                    v.trigger_power(r.clone(), act, false, cx);
                }))
                .into_any_element()
            }
        };

        let more: AnyElement = {
            let k = key.clone();
            crate::ui::icon_btn(id("more"), "more", MORE_BTN, menu_here)
                .tooltip(crate::ui::tooltip(tr!("More actions")))
                .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| {
                    cx.stop_propagation();
                    v.menu = Some(RowMenu {
                        key: k.clone(),
                        position: ev.position(),
                        corner: Corner::TopRight,
                    });
                    cx.notify();
                }))
                .into_any_element()
        };

        div()
            .id(id("row"))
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
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |v, ev: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    v.menu = Some(RowMenu {
                        key: key.clone(),
                        position: ev.position,
                        corner: Corner::TopLeft,
                    });
                    cx.notify();
                }),
            )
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
                                    .child(probe.badge),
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
                    .child(div().min_w_0().truncate().child(state)),
            )
            .child(div().flex_none().w(px(ACTION_COL_W)).flex().justify_end().child(action))
            .child(more)
            .into_any_element()
    }

    /// The ⋯ / right-click menu of `res`: every action on it.
    fn render_menu(
        &self,
        res: &TrueNasResource,
        menu: &RowMenu,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let busy = self.busy.contains_key(&menu.key) || res.transitioning();
        let running = res.running();
        let paused = res.paused();
        let probe = res.probe();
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

        let mut items = vec![Entry::label(format!("{} · {}", res.name, kind_name(res.kind)))];
        if running && probe.compatible {
            let primary = probe.primary;
            let mode = console_label(res, primary);
            items.push(
                Entry::item(
                    tr!("Connect · {mode}", mode = mode),
                    row_action(&view, res, |v, r, _, cx| {
                        v.open_console(&r, ConsoleKind::Auto, None, false, cx)
                    }),
                )
                .icon(console_icon(primary))
                .enabled(!busy),
            );
            items.push(
                Entry::item(
                    tr!("Open in a split"),
                    row_action(&view, res, |v, r, _, cx| {
                        v.open_console(&r, ConsoleKind::Auto, None, true, cx)
                    }),
                )
                .icon("split")
                .enabled(!busy),
            );
            if let Some(sec) = probe.secondary {
                let label = console_label(res, Some(sec));
                items.push(
                    Entry::item(
                        tr!("Open with {mode}", mode = label),
                        row_action(&view, res, move |v, r, _, cx| {
                            v.open_console(&r, sec.as_kind(), None, false, cx)
                        }),
                    )
                    .icon(console_icon(Some(sec)))
                    .enabled(!busy),
                );
                items.push(
                    Entry::item(
                        tr!("Open with {mode} in a split", mode = label),
                        row_action(&view, res, move |v, r, _, cx| {
                            v.open_console(&r, sec.as_kind(), None, true, cx)
                        }),
                    )
                    .icon("split")
                    .enabled(!busy),
                );
            }
            // A shell in each container of a multi-container app.
            if res.kind == ResourceKind::App && res.containers.len() > 1 {
                items.push(Entry::Separator);
                for c in &res.containers {
                    let duplicate =
                        !c.service.is_empty() && res.containers.iter().filter(|x| x.service == c.service).count() > 1;
                    let service = if c.service.is_empty() || duplicate {
                        c.id.clone()
                    } else {
                        c.service.clone()
                    };
                    let short_id: String = c.id.chars().take(12).collect();
                    let label = if c.service.is_empty() {
                        short_id
                    } else if duplicate {
                        format!("{} ({short_id})", c.service)
                    } else {
                        c.service.clone()
                    };
                    items.push(
                        Entry::item(
                            tr!("Shell in {service}", service = label),
                            row_action(&view, res, move |v, r, _, cx| {
                                v.open_console(&r, ConsoleKind::Auto, Some(&service), false, cx)
                            }),
                        )
                        .icon("terminal")
                        .enabled(!busy && c.state == "running"),
                    );
                }
            }
        }
        // The live log of each container of an app (also of exited ones).
        if res.kind == ResourceKind::App && !res.containers.is_empty() {
            items.push(Entry::Separator);
            for c in &res.containers {
                let label = container_label(res, c);
                let id = c.id.clone();
                items.push(
                    Entry::item(
                        if res.containers.len() > 1 {
                            tr!("Logs of {service}", service = label)
                        } else {
                            tr!("Logs").to_string()
                        },
                        row_action(&view, res, move |v, r, _, cx| v.open_logs(&r, &id, false, cx)),
                    )
                    .icon("scan-text"),
                );
            }
        }
        if !running {
            let act = if paused {
                PowerAction::Resume
            } else {
                PowerAction::Start
            };
            items.push(
                Entry::item(
                    if paused { tr!("Resume") } else { tr!("Start") },
                    row_action(&view, res, move |v, r, _, cx| v.trigger_power(r, act, false, cx)),
                )
                .icon("play")
                .enabled(!busy),
            );
            if probe.compatible {
                items.push(
                    Entry::item(
                        if paused {
                            tr!("Resume & connect")
                        } else {
                            tr!("Start & connect")
                        },
                        row_action(&view, res, move |v, r, _, cx| v.trigger_power(r, act, true, cx)),
                    )
                    .icon(console_icon(probe.primary))
                    .enabled(!busy),
                );
            }
        }
        if probe.browser_display {
            items.push(
                Entry::item(
                    tr!("Open display in the browser"),
                    row_action(&view, res, |v, r, _, cx| v.open_display_in_browser(r, cx)),
                )
                .icon("link")
                .enabled(running && !busy),
            );
        }
        items.push(Entry::Separator);
        let save = Entry::item(
            tr!("Save as profile"),
            row_action(&view, res, |v, r, _, cx| v.save_as_machine_profile(&r, cx)),
        )
        .icon("plus");
        let name = (res.kind, res.name.clone());
        items.push(if self.saving.contains(&name) {
            save.shortcut(tr!("Saving…")).enabled(false)
        } else if self.saved.contains(&name) {
            save.shortcut(tr!("Saved"))
        } else {
            save
        });
        if running {
            items.extend([
                Entry::Separator,
                Entry::item(
                    tr!("Restart…"),
                    row_action(&view, res, |v, r, w, cx| {
                        v.confirm_power(r, PowerAction::Restart, w, cx)
                    }),
                )
                .icon("refresh")
                .enabled(!busy),
                Entry::item(
                    tr!("Stop…"),
                    row_action(&view, res, |v, r, w, cx| v.confirm_power(r, PowerAction::Stop, w, cx)),
                )
                .icon("power")
                .danger()
                .enabled(!busy),
            ]);
        }
        context_menu_at(window, menu.position, menu.corner, items, on_close).into_any_element()
    }
}

impl Render for TrueNasView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let accent = to_hsla(t.accent);
        let muted = to_hsla(t.muted);

        // Header: the server once it answered (or the target before).
        let (summary, dot) = match &self.snapshot {
            Some(snap) => {
                let i = &snap.info;
                let mut parts = Vec::new();
                parts.push(if i.version.is_empty() {
                    "TrueNAS".to_string()
                } else {
                    format!("TrueNAS {}", i.version)
                });
                if !i.hostname.is_empty() {
                    parts.push(i.hostname.clone());
                }
                if let Some(up) = i.uptime_secs {
                    parts.push(tr!("up {time}", time = fmt_uptime(up)));
                }
                if let Some(c) = i.cores {
                    parts.push(tr!("{n} cores", n = c));
                }
                if let Some(m) = i.physmem {
                    parts.push(fmt_bytes(m));
                }
                (parts.join(" · "), Some(to_hsla(t.ansi[2])))
            }
            None if self.dashboard.loading => (tr!("Connecting…").to_string(), Some(to_hsla(t.ansi[3]))),
            None => ("TrueNAS".to_string(), None),
        };
        let address = {
            let hh = crate::web::host_header(&self.target.host, self.target.port);
            if self.target.user.trim().is_empty() {
                format!("https://{hh}")
            } else {
                format!("https://{hh} · {}", self.target.user.trim())
            }
        };
        let connected = self.snapshot.is_some();
        // Whether the list follows the server by itself.
        let live_badge: Option<(Option<Hsla>, String, String)> = match &self.live_state {
            Some(LiveState::Live { manual }) if self.live.is_some() && connected => Some((
                Some(to_hsla(t.ansi[2])),
                tr!("Live").into(),
                if manual.is_empty() {
                    tr!("Changes on the server show here as they happen.").into()
                } else {
                    tr!(
                        "Changes on the server show here as they happen, except for {lists} (refresh by hand).",
                        lists = manual.join(", ")
                    )
                },
            )),
            Some(LiveState::Reconnecting { in_secs }) if self.live.is_some() => Some((
                Some(to_hsla(t.ansi[3])),
                tr!("Reconnecting…").into(),
                tr!(
                    "The live connection dropped; trying again in {n} s. Refresh tries now.",
                    n = in_secs
                ),
            )),
            Some(LiveState::Unavailable(why)) if connected => Some((
                None,
                tr!("Not live").into(),
                tr!(
                    "This server sends this account no change events ({why}); refresh by hand.",
                    why = why
                ),
            )),
            _ => None,
        };
        let refresh_tip = self.stats.map(|(calls, elapsed)| {
            tr!(
                "Last full reading: {calls} API calls, {ms} ms",
                calls = calls,
                ms = elapsed.as_millis()
            )
        });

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
                            .child(crate::ui::icon("truenas", 16., accent_text(t)))
                            .child(
                                div()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(15.5))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(to_hsla(t.foreground))
                                    .child(self.target.label()),
                            )
                            .when_some(live_badge, |d, (dot, text, tip)| {
                                d.child(
                                    div()
                                        .id("tn-live")
                                        .flex_none()
                                        .flex()
                                        .items_center()
                                        .gap(px(5.))
                                        .text_size(px(12.))
                                        .text_color(muted)
                                        .child(crate::ui::status_dot(dot, 7.))
                                        .child(text)
                                        .tooltip(crate::ui::tooltip(tip)),
                                )
                            }),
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
                            .child(crate::ui::status_dot(dot, 7.))
                            .child(summary)
                            .child("·")
                            .child(div().font_family(mono_font()).text_size(px(11.5)).child(address)),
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
                            "tn-refresh",
                            "refresh",
                            if self.dashboard.loading {
                                tr!("Loading…")
                            } else {
                                tr!("Refresh")
                            },
                            ButtonKind::Ghost,
                        )
                        .when(self.dashboard.loading, |d| d.opacity(0.55).cursor_default())
                        .when_some(refresh_tip, |d, tip| d.tooltip(crate::ui::tooltip(tip)))
                        .on_click(cx.listener(|v, _, _, cx| {
                            if !v.dashboard.loading {
                                v.refresh(cx);
                            }
                        })),
                    )
                    .when(connected, |d| {
                        d.child(
                            crate::ui::btn_icon(
                                "tn-host-shell",
                                "terminal",
                                tr!("System shell"),
                                ButtonKind::Secondary,
                            )
                            .tooltip(crate::ui::tooltip(tr!(
                                "Shell on the TrueNAS server · ⌥-click opens it in a split"
                            )))
                            .on_click(cx.listener(|v, ev: &ClickEvent, _, cx| {
                                v.open_host_shell(ev.modifiers().alt, cx);
                            })),
                        )
                    }),
            );

        // The menu of a machine that is still listed (it closes otherwise).
        let list_shown = self.dashboard.untrusted.is_none() && !self.dashboard.needs_secret;
        let menu_target = self
            .menu
            .as_ref()
            .filter(|_| list_shown)
            .and_then(|m| self.snapshot.as_ref()?.resources.iter().find(|r| key_of(r) == m.key))
            .cloned();
        if menu_target.is_none() {
            self.menu = None;
        }
        let menu = menu_target
            .zip(self.menu.as_ref())
            .map(|(res, m)| self.render_menu(&res, m, window, cx));

        let card = || {
            div()
                .max_w(relative(0.95))
                .p(px(20.))
                .rounded(px(12.))
                .bg(surface_elevated(t))
                .border_1()
                .border_color(hairline_strong(t))
                .flex()
                .flex_col()
                .gap(px(12.))
        };

        let body: AnyElement = if let Some(u) = &self.dashboard.untrusted {
            let warn_col = to_hsla(if u.changed { t.ansi[1] } else { t.ansi[3] });
            div()
                .flex_1()
                .flex()
                .items_center()
                .justify_center()
                .p(px(24.))
                .child(
                    card()
                        .w(px(500.))
                        .child(
                            div()
                                .text_size(px(14.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(warn_col)
                                .child(if u.changed {
                                    tr!("The TrueNAS server certificate has changed!")
                                } else {
                                    tr!("Untrusted TrueNAS certificate")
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
                                    "tn-dash-trust",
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
                TrueNasAuth::ApiKey => tr!("API key"),
                TrueNasAuth::Password => tr!("Password"),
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
                    card()
                        .w(px(440.))
                        .child(
                            div()
                                .text_size(px(14.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .child(tr!("Sign in to TrueNAS")),
                        )
                        .child(div().text_size(px(12.)).text_color(muted).child(label))
                        .child(self.secret_input.clone())
                        .when(can_save, |d| {
                            d.child(
                                div()
                                    .id("tn-dash-save-sec")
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
                                crate::ui::btn("tn-dash-login", tr!("Connect"), ButtonKind::Primary)
                                    .on_click(cx.listener(|v, _, _, cx| v.submit_secret(cx))),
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
                .child(tr!("Loading VMs, containers and apps from TrueNAS…"))
                .into_any_element()
        } else if let Some(snap) = &self.snapshot {
            let query = self.search.read(cx).text().trim().to_ascii_lowercase();
            let all = &snap.resources;
            let count = |k: ResourceKind| all.iter().filter(|r| r.kind == k).count();
            let in_kind = |r: &&TrueNasResource| self.kind_filter.is_none_or(|k| r.kind == k);
            let running_count = all.iter().filter(in_kind).filter(|r| r.running()).count();
            let kind_total = all.iter().filter(in_kind).count();
            let stopped_count = kind_total - running_count;

            let matches = |r: &TrueNasResource| -> bool {
                if !in_kind(&r) {
                    return false;
                }
                match self.status_filter {
                    StatusFilter::All => {}
                    StatusFilter::Running if !r.running() => return false,
                    StatusFilter::Stopped if r.running() => return false,
                    _ => {}
                }
                if !query.is_empty() {
                    let hit = r.name.to_ascii_lowercase().contains(&query)
                        || kind_name(r.kind).to_ascii_lowercase().contains(&query)
                        || r.detail.to_ascii_lowercase().contains(&query)
                        || r.probe().badge.to_ascii_lowercase().contains(&query)
                        || r.containers.iter().any(|c| {
                            c.service.to_ascii_lowercase().contains(&query)
                                || c.image.to_ascii_lowercase().contains(&query)
                        });
                    if !hit {
                        return false;
                    }
                }
                true
            };
            let mut rows = Vec::new();
            let listed: Vec<usize> = (0..all.len()).filter(|i| matches(&all[*i])).collect();
            for kind in [ResourceKind::Vm, ResourceKind::Container, ResourceKind::App] {
                let of_kind: Vec<Row> = listed
                    .iter()
                    .filter(|i| all[**i].kind == kind)
                    .map(|i| Row::Machine(*i))
                    .collect();
                let n = of_kind.len();
                if n == 0 {
                    continue;
                }
                rows.push(Row::Heading(match kind {
                    ResourceKind::Vm => tr!("VIRTUAL MACHINES ({n})", n = n),
                    ResourceKind::Container => tr!("CONTAINERS ({n})", n = n),
                    _ => tr!("APPS ({n})", n = n),
                }));
                rows.extend(of_kind);
            }
            if rows.is_empty() {
                rows.push(Row::Empty(if all.is_empty() {
                    tr!("No VMs, containers or apps on this server.")
                } else {
                    tr!("No matching machines.")
                }));
            }
            self.rows.show(&rows);

            let mut status_chips = div()
                .flex()
                .flex_wrap()
                .items_center()
                .gap(px(6.))
                .child(
                    crate::ui::chip(
                        "tn-st-all",
                        tr!("All ({n})", n = kind_total),
                        self.status_filter == StatusFilter::All,
                    )
                    .on_click(cx.listener(|v, _, _, cx| {
                        v.status_filter = StatusFilter::All;
                        cx.notify();
                    })),
                )
                .child(
                    crate::ui::chip(
                        "tn-st-run",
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
                        "tn-st-stop",
                        tr!("Stopped ({n})", n = stopped_count),
                        self.status_filter == StatusFilter::Stopped,
                    )
                    .on_click(cx.listener(|v, _, _, cx| {
                        v.status_filter = StatusFilter::Stopped;
                        cx.notify();
                    })),
                );
            // Type chips, only for the types the server has.
            let kinds = [
                (ResourceKind::Vm, tr!("VMs ({n})", n = count(ResourceKind::Vm))),
                (
                    ResourceKind::Container,
                    tr!("Containers ({n})", n = count(ResourceKind::Container)),
                ),
                (ResourceKind::App, tr!("Apps ({n})", n = count(ResourceKind::App))),
            ];
            let present: Vec<_> = kinds
                .into_iter()
                .filter(|(k, _)| count(*k) > 0 || self.kind_filter == Some(*k))
                .collect();
            if present.len() > 1 || self.kind_filter.is_some() {
                status_chips = status_chips.child(div().flex_1());
                for (i, (k, label)) in present.into_iter().enumerate() {
                    let on = self.kind_filter == Some(k);
                    status_chips = status_chips.child(crate::ui::chip(("tn-kind", i), label, on).on_click(
                        cx.listener(move |v, _, _, cx| {
                            v.kind_filter = if v.kind_filter == Some(k) { None } else { Some(k) };
                            cx.notify();
                        }),
                    ));
                }
            }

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
                .child(status_chips)
                .child(self.search.clone());

            // Only the rows in sight are built.
            let view = cx.entity();
            let list = list(self.rows.state.clone(), move |i, _, cx| {
                view.update(cx, |v, cx| match rows.get(i) {
                    Some(Row::Machine(at)) => {
                        let machine = v.snapshot.as_ref().and_then(|s| s.resources.get(*at));
                        crate::dashboard::list_row().children(machine.map(|r| v.render_row(r, cx)))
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
                        .child(tr!("Couldn't connect to TrueNAS.")),
                )
                .child(
                    div()
                        .flex()
                        .gap(px(8.))
                        .child(
                            // When the saved key or password is the problem.
                            crate::ui::btn("tn-sign-in-again", tr!("Sign in again…"), ButtonKind::Secondary).on_click(
                                cx.listener(|v, _, _, cx| {
                                    v.dashboard.sign_in_again();
                                    v.focus_secret(cx);
                                    cx.notify();
                                }),
                            ),
                        )
                        .child(
                            crate::ui::btn("tn-retry-empty", tr!("Retry"), ButtonKind::Primary)
                                .on_click(cx.listener(|v, _, _, cx| v.refresh(cx))),
                        ),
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
            .id("truenas-dashboard")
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
    use super::{fmt_uptime, machine_meta};
    use crate::truenas::{Api, ResourceKind, TrueNasResource};

    #[test]
    fn uptime_and_meta() {
        assert_eq!(fmt_uptime(3 * 86_400 + 4 * 3600 + 59), "3d 4h");
        assert_eq!(fmt_uptime(5 * 3600 + 12 * 60), "5h 12m");
        assert_eq!(fmt_uptime(90), "1m");
        let vm = TrueNasResource {
            kind: ResourceKind::Vm,
            id: "3".into(),
            name: "web".into(),
            status: "running".into(),
            cpus: Some(2),
            memory: Some(2 << 30),
            detail: String::new(),
            display: None,
            containers: Vec::new(),
            api: Api::Vm,
        };
        assert_eq!(machine_meta(&vm), "VM 3 · 2 vCPU · 2.0 GB · No display");
    }
}
