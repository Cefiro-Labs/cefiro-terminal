//! Shared TrueNAS and Unraid server dashboard tabs.
//!
//! A header with the server (host name, version, uptime) and its system
//! shell; filters by state, type (VMs, containers, apps) and text pinned
//! above the list; and what the server runs in aligned rows (name, type,
//! console, state). Each one shows one action (open its console, or start
//! it); its ⋯ button and right click open a menu with the rest: the other
//! consoles of a VM, splits, a shell in each container of an app, start and
//! connect, save as a linked profile, and restart / shut down (stop, for an
//! app) after a confirmation naming it.
//!
//! The list is live: one API connection per dashboard follows TrueNAS's
//! events (`truenas::watch`) and reads again only what changed; it
//! reconnects by itself and reconciles what it missed. Servers without
//! events (older or restricted) are refreshed by hand. App containers also
//! open their live log (read-only) in a pane. Unraid polls GraphQL and opens
//! consoles through SSH, including the logs of individual Docker containers.
//!
//! A power action marks its row from the click until it has ended and the
//! list has said how the machine is ([`BusyRows`]): the old state with live
//! buttons would invite a second one, and none is ever sent by itself.
//!
//! The keyboard is the workspace's to give. The form that asks for the secret
//! when the server refuses a sign-in takes it only when this pane already has
//! it; otherwise its field has it as soon as the pane does.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::dashboard::{self, Asked, MORE_BTN, Outcome, Refresh, Row, Rows, UntrustedPrompt};
use crate::menu::{Entry, context_menu_at};
use crate::nas::{
    AppContainer, ConsoleKind, Nas, NasMode, NasResource, NasTarget, PowerAction, ResolvedConsole, ResourceKind,
    ServerSnapshot, TrueNasAuth,
};
use crate::profiles::{Profile, ProfileKind, Store, new_id};
use crate::session::Link;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{theme, to_hsla};
use crate::truenas::{LiveCommand, LiveEvent, LiveState};
use crate::ui::ButtonKind;
use crate::ui::OneLine;
use crate::web::ListError;

pub enum NasViewEvent {
    OpenMachine { target: Box<NasTarget>, in_split: bool },
    ProfilesChanged,
}

impl EventEmitter<NasViewEvent> for NasView {}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StatusFilter {
    All,
    Running,
    Stopped,
}

/// What identifies a VM, container or app on the server.
type Key = (crate::nas::Api, ResourceKind, String);

fn key_of(res: &NasResource) -> Key {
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

/// How long a row waits for the list after its power action ended. It then
/// shows what the list has: the machine may not have changed at all.
const SETTLE: Duration = Duration::from_secs(5);

/// A power action on a machine, from the click on.
struct Busy {
    action: PowerAction,
    /// Which one it is, for the wait that follows it.
    serial: u64,
    /// The state the list had at the click.
    was: String,
    /// The server has answered it.
    ended: bool,
    /// The list has shown another state since the click.
    told: bool,
}

/// The rows with a power action under way. One stays marked until its
/// action has ended and the list has caught up with it: it showed another
/// state since the click (before or after the answer: they come by different
/// connections), or it was read again after the answer. Until then the row
/// would show the old state, with its buttons live.
#[derive(Default)]
struct BusyRows {
    rows: HashMap<Key, Busy>,
    serial: u64,
}

impl BusyRows {
    /// The action under way on `key`.
    fn get(&self, key: &Key) -> Option<PowerAction> {
        self.rows.get(key).map(|b| b.action)
    }

    fn contains(&self, key: &Key) -> bool {
        self.rows.contains_key(key)
    }

    /// Mark `key`, which the list has in state `was`, for `action`; `None`
    /// when it already has one under way.
    fn start(&mut self, key: Key, action: PowerAction, was: &str) -> Option<u64> {
        if self.rows.contains_key(&key) {
            return None;
        }
        self.serial += 1;
        let busy = Busy {
            action,
            serial: self.serial,
            was: was.to_owned(),
            ended: false,
            told: false,
        };
        self.rows.insert(key, busy);
        Some(self.serial)
    }

    /// Action `serial` on `key` ended. With `wait` (it may have changed the
    /// machine) the row stays until the list catches up: `true` is returned
    /// then, and [`Self::give_up`] is due after [`SETTLE`].
    fn ended(&mut self, key: &Key, serial: u64, wait: bool) -> bool {
        match self.rows.get_mut(key) {
            Some(b) if b.serial == serial && wait && !b.told => {
                b.ended = true;
                true
            }
            Some(b) if b.serial == serial => {
                self.rows.remove(key);
                false
            }
            _ => false,
        }
    }

    /// The list says `key` is in state `status` now.
    fn saw(&mut self, key: &Key, status: &str) {
        let Some(b) = self.rows.get_mut(key) else { return };
        b.told |= b.was != status;
        if b.ended && b.told {
            self.rows.remove(key);
        }
    }

    /// The machines `which` picks were read again (or are gone): whatever
    /// the list shows of those whose action has ended is what came of it.
    fn read(&mut self, which: impl Fn(&Key) -> bool) {
        self.rows.retain(|key, b| !(b.ended && which(key)));
    }

    /// The list said nothing of `key` after action `serial`; `true` when its
    /// row was still waiting.
    fn give_up(&mut self, key: &Key, serial: u64) -> bool {
        let waiting = self.rows.get(key).is_some_and(|b| b.serial == serial && b.ended);
        if waiting {
            self.rows.remove(key);
        }
        waiting
    }
}

/// What the live connection of the dashboard sends to the view.
enum LiveMsg {
    /// The secret it signs in with.
    Secret(String),
    /// None to sign in with: ask for it.
    NoSecret,
    Event(LiveEvent),
}

pub struct NasView {
    /// The window it is in, only to give the focus to its fields.
    window: AnyWindowHandle,
    /// The keyboard focus of the pane the dashboard fills: what the
    /// workspace focuses to give it the keyboard.
    pane: FocusHandle,
    /// In a narrow Unraid split the status goes under the machine's name.
    compact: bool,
    nas: Nas,
    target: NasTarget,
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
    /// Machines with a power action under way, and which one.
    busy: BusyRows,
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
    _subs: Vec<Subscription>,
}

/// How a menu names a container of app `res`: its service, with its short
/// id when two share it (or only the id).
fn container_label(res: &NasResource, c: &AppContainer) -> String {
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
fn machine_meta(res: &NasResource) -> String {
    let mut parts = vec![match res.kind {
        ResourceKind::Vm if res.api == crate::nas::Api::Vm => format!("VM {}", res.id),
        k => kind_name(k).to_string(),
    }];
    if let Some(c) = res.cpus {
        parts.push(format!("{c} vCPU"));
    }
    if let Some(m) = res.memory.filter(|m| *m > 0) {
        parts.push(crate::units::size(m));
    }
    let detail = res.probe().detail;
    if !detail.is_empty() {
        parts.push(detail);
    }
    parts.join(" · ")
}

/// What a row shows while a power action runs on it. An app or Unraid Docker
/// container is stopped; a VM or system container is shut down, as in Proxmox.
fn busy_label(action: PowerAction, kind: ResourceKind, nas: Nas) -> &'static str {
    match action {
        PowerAction::Start => tr!("Starting…"),
        PowerAction::Resume => tr!("Resuming…"),
        PowerAction::Stop if kind == ResourceKind::App || (nas == Nas::Unraid && kind == ResourceKind::Container) => {
            tr!("Stopping…")
        }
        PowerAction::Stop => tr!("Shutting down…"),
        PowerAction::Restart => tr!("Restarting…"),
    }
}

/// Name of a console of `res` in buttons and menus.
fn console_label(res: &NasResource, console: Option<ResolvedConsole>) -> &'static str {
    match (console, res.kind) {
        (Some(ResolvedConsole::Display(kind)), _) => kind.label(),
        (_, ResourceKind::Vm) => tr!("Serial"),
        _ => tr!("Shell"),
    }
}

fn connect_label(res: &NasResource, console: Option<ResolvedConsole>) -> String {
    if res.api == crate::nas::Api::Unraid && res.kind == ResourceKind::Vm {
        tr!("Connect").to_owned()
    } else {
        tr!("Connect · {mode}", mode = console_label(res, console))
    }
}

fn console_icon(console: Option<ResolvedConsole>) -> &'static str {
    match console {
        Some(ResolvedConsole::Display(_)) => "monitor",
        _ => "terminal",
    }
}

/// Whether the form in sight is the one that asks for the secret: its field
/// has the keyboard when the pane does. The question about a certificate
/// comes before it.
fn asks_for_secret(dashboard: &Refresh) -> bool {
    dashboard.untrusted.is_none() && dashboard.needs_secret
}

/// A menu action on machine `res` of the dashboard `view`.
fn row_action(
    view: &WeakEntity<NasView>,
    res: &NasResource,
    f: impl Fn(&mut NasView, NasResource, &mut Window, &mut Context<NasView>) + 'static,
) -> impl Fn(&mut Window, &mut App) + 'static {
    let (view, res) = (view.clone(), res.clone());
    move |window, cx| {
        let _ = view.update(cx, |v, cx| f(v, res.clone(), window, cx));
    }
}

impl NasView {
    /// What the fields do, in the window the dashboard is in.
    fn bind_inputs(
        search: &Entity<TextInput>,
        secret_input: &Entity<TextInput>,
        pane: &FocusHandle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Vec<Subscription> {
        let mut subs = Vec::new();
        // The pane was given the keyboard (a click on it, its tab or its
        // turn in a split, a sheet that closed): the form in sight has it.
        subs.push(cx.on_focus(pane, window, |v, window, cx| {
            if asks_for_secret(&v.dashboard) {
                v.secret_input.read(cx).focus(window);
            }
        }));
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
        self._subs = Self::bind_inputs(&self.search, &self.secret_input, &self.pane, window, cx);
    }

    /// Give the focus to the secret's field, in whichever window the dashboard
    /// is now. When it is an answer of the server that asks for it, only if
    /// the keyboard is already in this pane ([`dashboard::takes_keyboard`]):
    /// the field has it otherwise as soon as the pane does (see `bind_inputs`).
    fn focus_secret(&self, asked: Asked, cx: &mut Context<Self>) {
        let (window, pane, input) = (self.window, self.pane.clone(), self.secret_input.clone());
        cx.defer(move |cx| {
            let _ = window.update(cx, |_, window, cx| {
                if dashboard::takes_keyboard(asked, pane.contains_focused(window, cx)) {
                    input.read(cx).focus(window);
                }
            });
        });
    }

    /// `pane`: the focus of the pane the dashboard is shown in.
    pub fn new(
        nas: Nas,
        target: NasTarget,
        link: Link,
        pane: FocusHandle,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let search = cx.new(|cx| TextInput::new(tr!("Filter"), cx));
        let auth = if nas == Nas::Unraid {
            TrueNasAuth::ApiKey
        } else {
            target.auth
        };
        let secret_ph = match auth {
            TrueNasAuth::ApiKey => tr!("API key"),
            TrueNasAuth::Password => tr!("Password"),
        };
        let secret_input = cx.new(|cx| TextInput::new(secret_ph, cx).masked().revealable());

        let subs = Self::bind_inputs(&search, &secret_input, &pane, window, cx);

        let mut this = Self {
            window: window.window_handle(),
            pane,
            compact: false,
            nas,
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
            busy: BusyRows::default(),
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
            if (self.nas == Nas::Unraid) != matches!(p.kind, ProfileKind::Unraid { .. }) {
                continue;
            }
            if let ProfileKind::Unraid {
                mode: NasMode::Machine,
                server_id,
                host,
                resource,
                machine,
                ..
            }
            | ProfileKind::TrueNas {
                mode: NasMode::Machine,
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
        let auth = if self.nas == Nas::Unraid {
            TrueNasAuth::ApiKey
        } else {
            self.target.auth
        };
        let s = match auth {
            TrueNasAuth::ApiKey => text.trim(),
            _ => text,
        }
        .to_owned();
        if s.is_empty() {
            self.dashboard.error = Some(
                match auth {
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
    ///
    /// Off the UI thread: the Keychain may wait for a system dialog. The
    /// save holds the lock of the catalogue from its start, and whoever reads
    /// the entry afterwards waits for that lock to find it: the tab goes on
    /// with the secret it has in memory, and what it opens is pointed at the
    /// entry (and the profiles are read again) only once it is written.
    fn keep_pending_secret(&mut self, used: &str, cx: &mut Context<Self>) {
        let Some(secret) = self.dashboard.pending_save.take_if(|s| s.as_str() == used) else {
            return;
        };
        let Some(id) = self.keychain_target() else { return };
        let (entry, target, nas) = (id.clone(), self.target.clone(), self.nas);
        let kept = cx.background_executor().spawn(async move {
            match nas {
                Nas::TrueNas => crate::profiles::keep_server_secret(&entry, nas.launch(target), &secret),
                Nas::Unraid => Store::edit_credentials(|store, changes| {
                    if store.unraid_key_owner(&entry, &target).is_none() {
                        return Err(tr!("Connections changed on disk. Reload and try again.").into());
                    }
                    changes.insert(entry.clone(), Some(secret));
                    Ok(store.enable_save_password(&entry))
                }),
            }
        });
        cx.spawn(async move |this, cx| {
            let kept = kept.await;
            let _ = this.update(cx, |v, cx| {
                match kept {
                    Ok(changed) => {
                        v.target.keychain_id = Some(id);
                        if changed {
                            cx.emit(NasViewEvent::ProfilesChanged);
                        }
                    }
                    Err(e) => v.dashboard.error = Some(tr!("Couldn't save: {e}", e = e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Read everything again: on the live connection when there is one,
    /// else on a new one (which then follows the server's events).
    fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.dashboard.needs_secret {
            self.focus_secret(Asked::ByUser, cx);
            return;
        }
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
    fn follows(&self, api: crate::nas::Api) -> bool {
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
        let nas = self.nas;
        let target = self.target.clone();
        let cached = self.dashboard.session_secret.clone();
        let (tx, rx) = flume::unbounded();
        crate::ssh::runtime().spawn(async move {
            let secret = nas.secret(&target, cached).await.unwrap_or_default();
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
            match nas {
                Nas::TrueNas => crate::truenas::watch(target, secret, etx, cmd_rx).await,
                Nas::Unraid => crate::unraid::watch(target, secret, etx, cmd_rx).await,
            }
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
                        self.busy.saw(&key_of(&item), &item.status);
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
                    for item in &items {
                        self.busy.saw(&key_of(item), &item.status);
                    }
                    self.busy.read(|key| key.0 == api);
                    snap.resources.retain(|r| r.api != api);
                    snap.resources.extend(items);
                    crate::truenas::sort_resources(&mut snap.resources);
                }
            }
            LiveMsg::Event(LiveEvent::Removed(gone)) => {
                if let Some(snap) = &mut self.snapshot {
                    self.busy
                        .read(|key| gone.iter().any(|(api, id)| key.0 == *api && key.2 == *id));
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
        for r in &snap.resources {
            self.busy.saw(&key_of(r), &r.status);
        }
        self.busy.read(|_| true);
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
                self.focus_secret(Asked::ByAnswer, cx);
            }
            Outcome::Code | Outcome::Failed => {}
        }
    }

    fn trust_cert_and_retry(&mut self, cx: &mut Context<Self>) {
        let Some(u) = self.dashboard.untrusted.take() else {
            return;
        };
        if let Err(e) = crate::web::trust_host_fingerprint(
            self.nas.service(),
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
        res: &NasResource,
        console: ConsoleKind,
        service: Option<&str>,
        in_split: bool,
        cx: &mut Context<Self>,
    ) {
        let machine = self.target.machine_target(res, console, service);
        cx.emit(NasViewEvent::OpenMachine {
            target: Box::new(machine),
            in_split,
        });
    }

    /// The live log of container `id` of app `res`, in a pane of its own.
    fn open_logs(&mut self, res: &NasResource, id: &str, in_split: bool, cx: &mut Context<Self>) {
        let service = (res.kind == ResourceKind::App).then_some(id);
        let mut target = self.target.machine_target(res, ConsoleKind::Logs, service);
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
        cx.emit(NasViewEvent::OpenMachine {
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
        cx.emit(NasViewEvent::OpenMachine {
            target: Box::new(self.target.host_shell_target(&hostname, self.nas)),
            in_split,
        });
    }

    fn trigger_power(&mut self, res: NasResource, action: PowerAction, auto_connect: bool, cx: &mut Context<Self>) {
        let key = key_of(&res);
        let Some(serial) = self.busy.start(key.clone(), action, &res.status) else {
            return;
        };
        self.dashboard.error = None;
        cx.notify();

        let nas = self.nas;
        let target = self.target.clone();
        let cached = self.dashboard.session_secret.clone();
        let (tx, rx) = flume::bounded(1);
        let r = res.clone();
        crate::ssh::runtime().spawn(async move {
            let secret = nas.secret(&target, cached).await.unwrap_or_default();
            let act = match nas {
                Nas::Unraid => crate::unraid::power_action(&target, &secret, &r, action).await,
                Nas::TrueNas => {
                    crate::truenas::power_action(
                        &target.host,
                        target.port,
                        target.auth,
                        &target.user,
                        &secret,
                        target.gateway.as_ref(),
                        &r,
                        action,
                    )
                    .await
                }
            };
            let _ = tx.send(act);
        });

        cx.spawn(async move |this, cx| {
            let result = rx.recv_async().await.unwrap_or_else(|_| {
                let why = tr!("The request to the server ended unexpectedly.");
                Err(ListError::Other(why.into()))
            });
            let _ = this.update(cx, |v, cx| {
                // Refused, nothing was done; otherwise the row waits for the
                // list, which is read again or follows the server's events.
                let changes = !matches!(result, Err(ListError::Rejected(_) | ListError::UntrustedCert { .. }));
                if v.busy.ended(&key, serial, changes) {
                    v.settle_later(key, serial, cx);
                }
                match result {
                    Ok(()) => {
                        match action {
                            PowerAction::Start | PowerAction::Resume => {
                                if auto_connect {
                                    v.open_console(&res, ConsoleKind::Auto, None, false, cx);
                                } else {
                                    v.show_notice(tr!("Started “{}”", res.name), cx);
                                }
                            }
                            PowerAction::Stop
                                if res.kind == ResourceKind::App
                                    || (v.nas == Nas::Unraid && res.kind == ResourceKind::Container) =>
                            {
                                v.show_notice(tr!("Stopped “{}”", res.name), cx);
                            }
                            PowerAction::Stop => v.show_notice(tr!("Shut down “{}”", res.name), cx),
                            PowerAction::Restart => v.show_notice(tr!("Restarted “{}”", res.name), cx),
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

    /// The row of `key` shows what the list has once [`SETTLE`] has passed
    /// since action `serial` ended, if the list has not caught up by then.
    fn settle_later(&mut self, key: Key, serial: u64, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(SETTLE).await;
            let _ = this.update(cx, |v, cx| {
                if v.busy.give_up(&key, serial) {
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Stop (or shut down) or restart `res` once the user confirms it in an alert that
    /// names it (other actions run directly).
    fn confirm_power(&mut self, res: NasResource, action: PowerAction, window: &mut Window, cx: &mut Context<Self>) {
        let kind = kind_name(res.kind);
        let (title, detail, confirm) = match action {
            PowerAction::Stop if self.nas == Nas::Unraid && res.kind == ResourceKind::Vm => (
                tr!("Shut down “{}”?", res.name),
                tr!("Unraid may force the VM off if it doesn't shut down in time. Unsaved work may be lost.")
                    .to_owned(),
                tr!("Shut down"),
            ),
            PowerAction::Stop if self.nas == Nas::Unraid => (
                tr!("Stop “{}”?", res.name),
                tr!("Unraid will stop this Docker container and disconnect its open shells.").to_owned(),
                tr!("Stop"),
            ),
            PowerAction::Restart if self.nas == Nas::Unraid => (
                tr!("Restart “{}”?", res.name),
                tr!(
                    "Unraid will restart {kind} {name} and disconnect its open consoles.",
                    kind = kind,
                    name = res.name
                ),
                tr!("Restart"),
            ),
            PowerAction::Stop if res.kind == ResourceKind::App => (
                tr!("Stop “{}”?", res.name),
                tr!(
                    "TrueNAS will stop the containers of app {name}. Open shells in them will be disconnected.",
                    name = res.name
                ),
                tr!("Stop"),
            ),
            PowerAction::Stop => (
                tr!("Shut down “{}”?", res.name),
                tr!(
                    "TrueNAS will ask {kind} {name} to shut down. Open consoles to it will be disconnected.",
                    kind = kind,
                    name = res.name
                ),
                tr!("Shut down"),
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

    fn save_as_machine_profile(&mut self, res: &NasResource, cx: &mut Context<Self>) {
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
            kind: if self.nas == Nas::Unraid {
                ProfileKind::Unraid {
                    mode: NasMode::Machine,
                    host: if linked.is_some() {
                        String::new()
                    } else {
                        self.target.host.clone()
                    },
                    port: if linked.is_some() {
                        crate::nas::DEFAULT_PORT
                    } else {
                        self.target.port
                    },
                    server_id: linked.clone(),
                    resource: res.kind,
                    machine: res.name.clone(),
                    console: ConsoleKind::Auto,
                    auto_start: false,
                    user: if linked.is_some() {
                        String::new()
                    } else {
                        self.target.user.clone()
                    },
                    ssh_port: if linked.is_some() {
                        crate::nas::default_ssh_port()
                    } else {
                        self.target.ssh_port
                    },
                    save_password: false,
                    vnc_options: self.target.vnc_options.clone(),
                }
            } else {
                ProfileKind::TrueNas {
                    mode: NasMode::Machine,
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
                }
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
                        cx.emit(NasViewEvent::ProfilesChanged);
                        v.show_notice(tr!("Saved as connection “{}”", key.1), cx);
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
    fn render_row(&self, res: &NasResource, cx: &mut Context<Self>) -> AnyElement {
        let t = theme();
        let muted = to_hsla(t.muted);
        let key = key_of(res);
        let busy = self.busy.get(&key);
        let running = res.running();
        let paused = res.paused();
        let moving = res.transitioning();
        let unknown = res.status == "unknown" && self.nas == Nas::Unraid;
        let probe = res.probe();
        let compat = probe.compatible;
        let menu_here = self.menu.as_ref().is_some_and(|m| m.key == key);
        let slug = format!("{:?}-{:?}-{}", res.api, res.kind, res.id);
        let id = |what: &str| SharedString::from(format!("tn-{what}-{slug}"));

        let (dot, state): (Option<Hsla>, String) = match busy {
            Some(action) => (Some(to_hsla(t.ansi[3])), busy_label(action, res.kind, self.nas).into()),
            None if running => (Some(to_hsla(t.ansi[2])), tr!("Running").into()),
            None if paused => (Some(to_hsla(t.ansi[3])), tr!("Paused").into()),
            None if res.status == "crashed" || res.status == "error" => {
                (Some(to_hsla(t.ansi[1])), tr!("Crashed").into())
            }
            None if unknown => (None, tr!("Unknown").into()),
            None if moving => (Some(to_hsla(t.ansi[3])), res.transition_label().unwrap_or("…").into()),
            None => (None, tr!("Stopped").into()),
        };
        // What it opens is a fact; only that it opens nothing is a warning.
        let tone = (!compat).then_some(t.ansi[3]);

        // The one visible action; inert while a power action runs.
        let inert = busy.is_some() || moving;
        let action: AnyElement = if self.nas == Nas::Unraid && !running && !paused && res.status != "stopped" {
            div().into_any_element()
        } else if !compat {
            div()
                .id(id("na"))
                .text_size(px(12.))
                .text_color(muted)
                .child(tr!("Not connectable"))
                .when(!probe.detail.is_empty(), |d| {
                    d.tooltip(crate::ui::tooltip(probe.detail.clone()))
                })
                .into_any_element()
        } else if running {
            let b = crate::ui::btn(
                id("con"),
                if self.compact {
                    tr!("Connect").to_owned()
                } else {
                    connect_label(res, probe.consoles.first().copied())
                },
                ButtonKind::Secondary,
            );
            if inert {
                crate::ui::disabled(b).into_any_element()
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
                crate::ui::disabled(b).into_any_element()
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

        let row = dashboard::machine(id("row"), menu_here).on_mouse_down(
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
        );
        let status = dashboard::machine_state(id("state"), dot, state);
        let row = if self.compact {
            row.child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .one_line(res.name.clone())
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM),
                    )
                    .child(status.w_full().tooltip(crate::ui::tooltip(machine_meta(res)))),
            )
            .child(action)
        } else {
            row.child(dashboard::machine_name(
                res.name.clone(),
                crate::ui::badge(t, probe.badge, tone),
                machine_meta(res),
                compat,
            ))
            .child(status)
            .child(dashboard::machine_action(action))
        };
        row.child(more).into_any_element()
    }

    /// The ⋯ / right-click menu of `res`: every action on it.
    fn render_menu(&self, res: &NasResource, menu: &RowMenu, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let busy = self.busy.contains(&menu.key) || res.transitioning();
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
            let primary = probe.consoles.first().copied();
            items.push(
                Entry::item(
                    connect_label(res, primary),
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
            let skip = usize::from(self.nas != Nas::Unraid || res.kind != ResourceKind::Vm);
            for sec in probe.consoles.iter().skip(skip).copied() {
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
        if self.nas == Nas::Unraid && res.kind == ResourceKind::Container {
            items.push(
                Entry::item(
                    tr!("Logs"),
                    row_action(&view, res, |v, r, _, cx| v.open_logs(&r, &r.id, false, cx)),
                )
                .icon("scan-text")
                .enabled(!busy),
            );
        }
        if !running && (self.nas != Nas::Unraid || paused || res.status == "stopped") {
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
                            tr!("Resume and connect")
                        } else {
                            tr!("Start and connect")
                        },
                        row_action(&view, res, move |v, r, _, cx| v.trigger_power(r, act, true, cx)),
                    )
                    .icon(console_icon(probe.consoles.first().copied()))
                    .enabled(!busy),
                );
            }
        }
        items.push(Entry::Separator);
        let save = Entry::item(
            tr!("Save as connection"),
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
                    if res.kind == ResourceKind::App || (self.nas == Nas::Unraid && res.kind == ResourceKind::Container)
                    {
                        tr!("Stop…")
                    } else {
                        tr!("Shut down…")
                    },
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

impl Render for NasView {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();

        let product = self.nas.service().name;
        let unraid = self.nas == Nas::Unraid;
        // Header: the server once it answered (or the target before).
        let (about, dot) = match &self.snapshot {
            Some(snap) => {
                let i = &snap.info;
                let mut parts = Vec::new();
                parts.push(if i.version.is_empty() {
                    product.to_string()
                } else {
                    format!("{product} {}", i.version)
                });
                if !i.hostname.is_empty() {
                    parts.push(i.hostname.clone());
                }
                if let Some(up) = i.uptime_secs {
                    parts.push(tr!("up {time}", time = crate::units::uptime(up)));
                }
                if let Some(c) = i.cores {
                    parts.push(tr!("{n} cores", n = c));
                }
                if let Some(m) = i.physmem {
                    parts.push(crate::units::size(m));
                }
                (parts, Some(to_hsla(t.ansi[2])))
            }
            None if self.dashboard.loading => (vec![tr!("Connecting…").to_string()], Some(to_hsla(t.ansi[3]))),
            None => (vec![product.to_string()], None),
        };
        let mut facts: Vec<Div> = about.into_iter().map(|f| div().one_line(f)).collect();
        let address = crate::web::host_header(&self.target.host, self.target.port);
        facts.push(dashboard::mono_fact(format!("https://{address}")));
        let user = self.target.user.trim();
        if !user.is_empty() && !unraid {
            facts.push(dashboard::mono_fact(user.to_string()));
        }
        let connected = self.snapshot.is_some();
        // Whether the list follows the server by itself.
        let live_badge: Option<(Option<Hsla>, String, String)> = match &self.live_state {
            _ if unraid && self.live.is_some() && connected => Some((
                Some(to_hsla(t.ansi[2])),
                tr!("Every 30 s").into(),
                tr!("Refreshes the Unraid inventory every 30 seconds.").into(),
            )),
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

        let live = live_badge.filter(|_| !self.compact).map(|(dot, text, tip)| {
            div()
                .id("tn-live")
                .flex_none()
                .flex()
                .items_center()
                .gap(px(6.))
                .text_size(px(12.))
                .text_color(to_hsla(t.muted))
                .child(crate::ui::status_dot(dot, 7.))
                .child(text)
                .tooltip(crate::ui::tooltip(tip))
        });
        let loading = self.dashboard.loading;
        let refresh = crate::ui::btn_icon(
            "tn-refresh",
            "refresh",
            if loading { tr!("Loading…") } else { tr!("Refresh") },
            ButtonKind::Ghost,
        )
        .on_click(cx.listener(|v, _, _, cx| {
            if !v.dashboard.loading {
                v.refresh(cx);
            }
        }));
        let blocked = loading || self.dashboard.needs_secret;
        let refresh = match refresh_tip {
            Some(tip) => crate::ui::with_tip(refresh, blocked, tip),
            None => refresh.when(blocked, crate::ui::disabled),
        };
        let buttons = div().child(refresh).when(connected, |d| {
            let shell = if self.compact {
                crate::ui::icon_btn("tn-host-shell", "terminal", MORE_BTN, false)
            } else {
                crate::ui::btn_icon("tn-host-shell", "terminal", tr!("System shell"), ButtonKind::Secondary)
            };
            d.child(
                shell
                    .tooltip(crate::ui::tooltip(if unraid {
                        tr!("SSH shell on Unraid · ⌥-click opens it in a split")
                    } else {
                        tr!("Shell on the TrueNAS server · ⌥-click opens it in a split")
                    }))
                    .on_click(cx.listener(|v, ev: &ClickEvent, _, cx| {
                        v.open_host_shell(ev.modifiers().alt, cx);
                    })),
            )
        });
        let header = dashboard::header(
            if unraid { "unraid" } else { "truenas" },
            self.target.label(self.nas),
            live,
            dashboard::facts(dot, facts),
            buttons,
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

        let body: AnyElement = if let Some(u) = &self.dashboard.untrusted {
            dashboard::certificate_prompt(
                u,
                if unraid && u.changed {
                    tr!("The Unraid server certificate has changed")
                } else if unraid {
                    tr!("Untrusted Unraid certificate")
                } else if u.changed {
                    tr!("The TrueNAS server certificate has changed")
                } else {
                    tr!("Untrusted TrueNAS certificate")
                },
                "tn-dash-trust",
                cx.listener(|v, _, _, cx| v.trust_cert_and_retry(cx)),
            )
            .into_any_element()
        } else if self.dashboard.needs_secret {
            let label = if unraid || self.target.auth == TrueNasAuth::ApiKey {
                tr!("API key")
            } else {
                tr!("Password")
            };
            // Saving is offered where there is a profile to keep it for.
            let can_save = self.keychain_target().is_some();
            dashboard::centered()
                .child(
                    dashboard::prompt_card(440.)
                        .child(dashboard::prompt_title(if unraid {
                            tr!("Sign in to Unraid")
                        } else {
                            tr!("Sign in to TrueNAS")
                        }))
                        .child(crate::ui::field(label, self.secret_input.clone()))
                        .when(can_save, |d| {
                            d.child(
                                crate::ui::checkbox(
                                    "tn-dash-save-sec",
                                    self.save_secret,
                                    tr!("Save in the macOS Keychain"),
                                )
                                .on_click(cx.listener(|v, _, _, cx| {
                                    v.save_secret = !v.save_secret;
                                    cx.notify();
                                })),
                            )
                        })
                        .child(
                            dashboard::prompt_buttons().child(
                                crate::ui::btn("tn-dash-login", tr!("Connect"), ButtonKind::Primary)
                                    .on_click(cx.listener(|v, _, _, cx| v.submit_secret(cx))),
                            ),
                        ),
                )
                .into_any_element()
        } else if self.snapshot.is_none() && loading {
            dashboard::centered()
                .text_color(to_hsla(t.muted))
                .child(self.nas.loading())
                .into_any_element()
        } else if let Some(snap) = &self.snapshot {
            let query = self.search.read(cx).text().trim().to_ascii_lowercase();
            let all = &snap.resources;
            let count = |k: ResourceKind| all.iter().filter(|r| r.kind == k).count();
            let in_kind = |r: &&NasResource| self.kind_filter.is_none_or(|k| r.kind == k);
            let running_count = all.iter().filter(in_kind).filter(|r| r.running()).count();
            let kind_total = all.iter().filter(in_kind).count();
            let stopped_count = kind_total - running_count;

            let matches = |r: &NasResource| -> bool {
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
                    ResourceKind::Vm => tr!("VMs ({n})", n = n),
                    ResourceKind::Container => tr!("Containers ({n})", n = n),
                    _ => tr!("Apps ({n})", n = n),
                }));
                rows.extend(of_kind);
            }
            if rows.is_empty() {
                rows.push(Row::Empty(if all.is_empty() {
                    self.nas.empty()
                } else {
                    tr!("No matching machines")
                }));
            }
            self.rows.show(&rows);

            let mut status_chips = dashboard::chips()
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

            let toolbar = dashboard::toolbar().child(status_chips).child(self.search.clone());

            // Only the rows in sight are built.
            let view = cx.entity();
            let list = list(self.rows.state.clone(), move |i, _, cx| {
                view.update(cx, |v, cx| match rows.get(i) {
                    Some(Row::Machine(at)) => {
                        let machine = v.snapshot.as_ref().and_then(|s| s.resources.get(*at));
                        dashboard::machine_row().children(machine.map(|r| v.render_row(r, cx)))
                    }
                    Some(row) => dashboard::plain_row(row),
                    None => div(),
                })
                .into_any_element()
            })
            .flex_1()
            .min_h_0()
            .pb(px(16.));
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .child(toolbar)
                .child(list)
                .into_any_element()
        } else {
            dashboard::no_answer(
                if unraid {
                    tr!("Couldn't connect to Unraid.")
                } else {
                    tr!("Couldn't connect to TrueNAS.")
                },
                // When the saved key or password is the problem.
                crate::ui::btn("tn-sign-in-again", tr!("Sign in again"), ButtonKind::Secondary).on_click(cx.listener(
                    |v, _, _, cx| {
                        v.dashboard.sign_in_again();
                        v.focus_secret(Asked::ByUser, cx);
                        cx.notify();
                    },
                )),
                crate::ui::btn("tn-retry-empty", tr!("Retry"), ButtonKind::Primary)
                    .on_click(cx.listener(|v, _, _, cx| v.refresh(cx))),
            )
            .into_any_element()
        };

        let notice_pill = self
            .notice
            .as_ref()
            .map(|(_, text)| crate::ui::notice_pill(text.clone()));

        // No background of its own: like a terminal, the pane shows the
        // window's (theme, opacity, animated gradient).
        let compact = self.compact;
        let view = cx.entity().downgrade();
        div()
            .when(unraid, |d| {
                d.on_children_prepainted(move |children, window, _| {
                    // Use the pane's width, not the window's. Only crossing
                    // the threshold requires an extra frame.
                    let Some(header) = children.first() else { return };
                    if header.size.width <= px(0.) {
                        return;
                    }
                    let narrow = header.size.width < px(580.);
                    if narrow != compact {
                        let view = view.clone();
                        window.on_next_frame(move |_, cx| {
                            let _ = view.update(cx, |v, cx| {
                                v.compact = narrow;
                                cx.notify();
                            });
                        });
                    }
                })
            })
            .id("nas-dashboard")
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .font_family(".SystemUIFont")
            .text_color(to_hsla(t.foreground))
            .child(header)
            .child(body)
            .when_some(self.dashboard.error.clone(), |d, e| {
                d.child(crate::ui::error_bar(e).px(px(dashboard::PAGE_X)))
            })
            .children(notice_pill)
            .children(menu)
    }
}

#[cfg(test)]
mod tests {
    use super::{BusyRows, Key, asks_for_secret, machine_meta};
    use crate::dashboard::{Refresh, UntrustedPrompt};
    use crate::nas::{Api, NasResource, PowerAction, ResourceKind};

    fn vm_key(id: &str) -> Key {
        (Api::Vm, ResourceKind::Vm, id.into())
    }

    #[test]
    fn a_row_stays_busy_until_the_list_shows_what_came_of_its_action() {
        let mut busy = BusyRows::default();
        let key = vm_key("3");
        let serial = busy.start(key.clone(), PowerAction::Stop, "running").unwrap();
        // A second click on the row sends nothing.
        assert!(busy.start(key.clone(), PowerAction::Stop, "running").is_none());
        // The answer arrives before the list has changed: the row would show
        // “Running” with live buttons, so it stays as it is.
        busy.saw(&key, "running");
        assert!(busy.ended(&key, serial, true));
        assert_eq!(busy.get(&key), Some(PowerAction::Stop));
        assert!(busy.start(key.clone(), PowerAction::Start, "running").is_none());
        // The event with the new state frees it.
        busy.saw(&key, "stopped");
        assert!(!busy.contains(&key));
        assert!(busy.start(key, PowerAction::Start, "stopped").is_some());
    }

    #[test]
    fn a_state_that_changed_before_the_answer_frees_the_row_with_it() {
        let mut busy = BusyRows::default();
        let key = vm_key("3");
        let serial = busy.start(key.clone(), PowerAction::Stop, "running").unwrap();
        busy.saw(&key, "stopped");
        // Still under way: the server has not answered.
        assert_eq!(busy.get(&key), Some(PowerAction::Stop));
        assert!(!busy.ended(&key, serial, true));
        assert!(!busy.contains(&key));
    }

    #[test]
    fn a_reading_after_the_answer_frees_the_row_whatever_it_shows() {
        let mut busy = BusyRows::default();
        let (key, other) = (vm_key("3"), (Api::App, ResourceKind::App, "web".to_string()));
        let serial = busy.start(key.clone(), PowerAction::Restart, "running").unwrap();
        let app = busy.start(other.clone(), PowerAction::Stop, "running").unwrap();
        // One that came before the answer says nothing of it.
        busy.read(|_| true);
        assert!(busy.contains(&key) && busy.contains(&other));
        assert!(busy.ended(&key, serial, true));
        assert!(busy.ended(&other, app, true));
        // Only the list that was read again.
        busy.read(|key| key.0 == Api::Vm);
        assert!(!busy.contains(&key) && busy.contains(&other));
    }

    #[test]
    fn a_row_the_list_says_nothing_of_is_freed_after_the_wait() {
        let mut busy = BusyRows::default();
        let key = vm_key("3");
        let first = busy.start(key.clone(), PowerAction::Stop, "running").unwrap();
        // The wait only counts once the action has ended.
        assert!(!busy.give_up(&key, first));
        assert!(busy.ended(&key, first, true));
        assert!(busy.give_up(&key, first));
        assert!(!busy.contains(&key));
        // The wait of an earlier action doesn't free the row of a later one.
        let second = busy.start(key.clone(), PowerAction::Stop, "running").unwrap();
        assert!(busy.ended(&key, second, true));
        assert!(!busy.give_up(&key, first));
        assert!(busy.contains(&key));
    }

    #[test]
    fn a_refused_action_frees_the_row_at_once() {
        let mut busy = BusyRows::default();
        let key = vm_key("3");
        let serial = busy.start(key.clone(), PowerAction::Stop, "running").unwrap();
        assert!(!busy.ended(&key, serial, false));
        assert!(!busy.contains(&key));
    }

    #[test]
    fn the_pane_gives_the_keyboard_to_the_secret_only_while_it_is_asked_for() {
        let mut d = Refresh::default();
        assert!(!asks_for_secret(&d));
        d.needs_secret = true;
        assert!(asks_for_secret(&d));
        // The question about the certificate is drawn instead of the form.
        d.untrusted = Some(UntrustedPrompt {
            host: "nas".into(),
            key_id: "nas:443".into(),
            fingerprint: "AA".into(),
            changed: false,
        });
        assert!(!asks_for_secret(&d));
    }

    #[test]
    fn meta_line() {
        let vm = NasResource {
            kind: ResourceKind::Vm,
            id: "3".into(),
            name: "web".into(),
            status: "running".into(),
            cpus: Some(2),
            memory: Some(2 << 30),
            detail: String::new(),
            displays: Vec::new(),
            containers: Vec::new(),
            api: Api::Vm,
        };
        assert_eq!(machine_meta(&vm), "VM 3 · 2 vCPU · 2 GB · No display");
    }
}
