//! A window's contents: the header (traffic-light zone, tabs, session tools
//! and their menus, and the Update button while an update is on offer),
//! split panes with their title rows, the status bar of the focused pane,
//! side panels, the welcome screen and modals, among them the Software
//! Update sheet and Settings › Updates (`open_update_sheet`,
//! `open_updates_page`, which wait for an open editor to close). Also the list of open windows, session save/restore (restored
//! once after an update even with `restore_session` off), restarting to
//! install an update (`restart_to_update`), and the map of the sessions open
//! in each window that the sidebar marks (`OpenSessions`). Quitting, from here
//! or from macOS, is in `quit.rs`. It opens the
//! command palette and the snippet sheet, and asks before opening what a
//! link or the command line requests (`serve_requests`).

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;

use crate::theme::Rgb;
use crate::ui::OneLine;
use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::gateway::{Gateway, GatewayKind};
use crate::menu::{Entry, context_menu_at, prompt_text};
use crate::profile_editor::{GroupDialog, ProfileEditor};
pub use crate::profiles::Launch;
use crate::profiles::{Group, KindTag, LocalOpts, Profile, Store};
use crate::session::{GridSize, Session};
use crate::sftp_panel::SftpPanel;
use crate::state::{SavedPane, SavedState, SavedTab, SavedWindow};
use crate::terminal_view::{PaneLink, TerminalEvent, TerminalView};
use crate::theme::{
    Theme, accent_text, chrome_bg, chrome_text, color_by_name, hairline, hairline_strong, mono_font, on_accent, theme,
    to_hsla,
};

mod quit;
mod tools;

pub use quit::{hook_terminate, quit, save_before_exit, watch_terminate};

pub const TITLEBAR_H: f32 = 36.0;
/// Room for the native macOS traffic lights when the sidebar is collapsed.
const TRAFFIC_LIGHTS_W: f32 = 90.0;
const GUTTER: f32 = 5.0;
/// Height of the status bar under the panes.
const STATUS_BAR_H: f32 = 28.0;
/// Height of a pane's title row in a split tab.
const PANE_TITLE_H: f32 = 26.0;

actions!(
    cefiro_terminal,
    [
        NewTab,
        NewWindow,
        CloseActive,
        SplitRight,
        SplitDown,
        ToggleSplitZoom,
        EqualizeSplits,
        NextTab,
        PrevTab,
        NextPane,
        PrevPane,
        Quit,
        ToggleSidebar,
        ToggleSftp,
        QuickConnect,
        SavedLayouts,
        FindInPanes,
        OpenSettings,
        OpenVmSettings,
        ShowSessionDetails,
        ToggleStatusBar,
        Minimize,
        Zoom,
        About,
        CheckForUpdates,
        Hide,
        HideOthers,
        ShowAll,
        CommandPalette,
        OpenSnippets
    ]
);

/// Gateways menu: connect a VM gateway in a tab of its own.
#[derive(Clone, PartialEq, Debug, gpui::Action)]
#[action(namespace = cefiro_terminal, no_json)]
pub struct ConnectGateway {
    pub id: String,
}

/// Gateways menu: bring a VM gateway down.
#[derive(Clone, PartialEq, Debug, gpui::Action)]
#[action(namespace = cefiro_terminal, no_json)]
pub struct DisconnectGateway {
    pub id: String,
}

// ---- open sessions (for the sidebar) --------------------------------------------

/// Where an open pane came from, as the sidebar lists it.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub enum SessionOrigin {
    /// A saved profile (by id).
    Profile(String),
    /// A host of `~/.ssh/config` (by alias), opened without a profile.
    SshHost(String),
    /// A local shell opened without a profile ("Local terminal").
    LocalDefault,
}

/// Connection state of an origin's panes, worst first when compared:
/// `Down > Connecting > Up`.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum SessionLink {
    /// Connected, or a local shell running.
    Up,
    Connecting,
    /// Failed, dropped, or a shell that ended and is kept open.
    Down,
}

impl From<crate::terminal_view::PaneLink> for SessionLink {
    fn from(l: crate::terminal_view::PaneLink) -> Self {
        use crate::terminal_view::PaneLink;
        match l {
            PaneLink::Local | PaneLink::Connected => SessionLink::Up,
            PaneLink::Connecting => SessionLink::Connecting,
            PaneLink::Down | PaneLink::Ended => SessionLink::Down,
        }
    }
}

/// The sessions open in one window: per origin, how many panes and their
/// worst link; and the origin of the focused pane.
#[derive(Default, Clone, PartialEq, Debug)]
pub struct OpenSessions {
    pub open: HashMap<SessionOrigin, (usize, SessionLink)>,
    pub active: Option<SessionOrigin>,
}

/// Where a pane came from: its profile, else the `~/.ssh/config` alias of an
/// SSH launch, else a local shell. Transient panes (a VPN's connect console),
/// panes without a launch and other profile-less connections have none.
pub fn session_origin(profile_id: Option<&str>, launch: Option<&Launch>, transient: bool) -> Option<SessionOrigin> {
    if transient {
        return None;
    }
    if let Some(id) = profile_id.filter(|id| !id.is_empty()) {
        return Some(SessionOrigin::Profile(id.to_string()));
    }
    match launch? {
        Launch::Ssh(t) => t
            .alias
            .as_deref()
            .filter(|a| !a.is_empty())
            .map(|a| SessionOrigin::SshHost(a.to_string())),
        Launch::Local(_) => Some(SessionOrigin::LocalDefault),
        _ => None,
    }
}

/// Whether a pane opened from profile `profile_id` outlived it (deleted while
/// open, or between runs): there is no connection left to edit.
fn profile_gone(profile_id: Option<&str>, store: &Store) -> bool {
    profile_id.is_some_and(|id| !store.profiles.iter().any(|p| p.id == id))
}

fn pane_origin(term: &Entity<TerminalView>, cx: &App) -> Option<SessionOrigin> {
    let s = term.read(cx).session();
    session_origin(s.profile_id.as_deref(), s.launch.as_ref(), s.transient)
}

// ---- pane state as the chrome shows it ---------------------------------------------

/// Tint of a tab's or pane's icon: the color the user gave it, softer while it
/// isn't the active one; without one it is neutral, like its name.
fn icon_tint(color: Option<Rgb>, active: bool, t: &Theme) -> Hsla {
    match color {
        Some(c) if active => to_hsla(c),
        Some(c) => to_hsla(c).opacity(0.75),
        None => to_hsla(if active { t.foreground } else { t.muted }),
    }
}

/// Dot color (`None`: a hollow ring) and label of a pane's link state.
pub(crate) fn link_look(link: PaneLink, t: &Theme) -> (Option<Rgb>, &'static str) {
    match link {
        PaneLink::Local => (Some(t.ansi[2]), tr!("Local")),
        PaneLink::Connected => (Some(t.ansi[2]), tr!("Connected")),
        PaneLink::Connecting => (Some(t.ansi[3]), tr!("Connecting…")),
        PaneLink::Down => (Some(t.ansi[1]), tr!("No connection")),
        PaneLink::Ended => (None, tr!("Ended")),
    }
}

/// One gateway of a pane's route.
pub(crate) struct RouteHop {
    pub id: String,
    pub name: String,
    /// A VPN of the micro-VM.
    pub vpn: bool,
    /// Gone from `profiles.toml`: the connection refuses to go out.
    pub missing: bool,
    /// Missing, or its VPN is down.
    pub alert: bool,
    /// Its VPN is coming up.
    pub connecting: bool,
}

/// The route a pane's connection takes through its gateways, as the tabs,
/// the status bar and the session details show it.
pub(crate) struct GatewayBadge {
    /// Outermost first (nearest the Mac), the gateway the target is reached
    /// from last.
    pub hops: Vec<RouteHop>,
    /// The hop names, e.g. `Office VPN → Bastion`.
    pub label: String,
    /// What is wrong on the way, else which gateways it goes through.
    pub tooltip: String,
    pub alert: bool,
    pub connecting: bool,
    /// Red when something is wrong, amber while a VPN comes up, else the
    /// color the user gave the gateway (muted without one).
    pub color: Rgb,
}

pub(crate) fn gateway_badge(g: &Gateway, t: &Theme) -> GatewayBadge {
    let mut problem: Option<String> = None;
    let mut waiting: Option<String> = None;
    let hops: Vec<RouteHop> = g
        .hops()
        .into_iter()
        .map(|h| {
            let missing = matches!(h.kind, GatewayKind::Missing);
            let state = h.kind.in_vm().then(|| crate::vmd::state(&h.id));
            let connecting = matches!(state, Some(crate::vmd::TunnelState::Connecting));
            if missing {
                problem.get_or_insert_with(|| tr!("The gateway “{}” no longer exists", h.id));
            }
            if let Some(crate::vmd::TunnelState::Down(reason)) = &state {
                problem.get_or_insert_with(|| tr!("Gateway “{}” · VPN down ({reason})", h.name, reason = reason));
            }
            if connecting {
                waiting.get_or_insert_with(|| tr!("Gateway “{}” · connecting VPN…", h.name));
            }
            RouteHop {
                id: h.id.clone(),
                name: if h.name.trim().is_empty() {
                    h.id.clone()
                } else {
                    h.name.clone()
                },
                vpn: h.kind.in_vm(),
                missing,
                alert: missing || matches!(state, Some(crate::vmd::TunnelState::Down(_))),
                connecting,
            }
        })
        .collect();
    let label = g.route_label();
    let (alert, connecting) = (problem.is_some(), problem.is_none() && waiting.is_some());
    let color = if alert {
        t.ansi[1]
    } else if connecting {
        t.ansi[3]
    } else {
        g.color.as_deref().map(color_by_name).unwrap_or(t.muted)
    };
    let tooltip = problem.or(waiting).unwrap_or_else(|| {
        if hops.len() > 1 {
            tr!("Goes through {}", label)
        } else {
            tr!("Goes through the gateway “{}”", label)
        }
    });
    GatewayBadge {
        hops,
        label,
        tooltip,
        alert,
        connecting,
        color,
    }
}

/// The current version of gateway `id` from `store`, with the gateways it is
/// reached through (`via`); a `Missing` one when it is gone, so the pane
/// refuses to connect instead of going out directly.
fn current_gateway(store: &Store, id: &str) -> Gateway {
    store
        .gateway_chain(Some(id))
        .filter(|g| g.id == id)
        .unwrap_or_else(|| Gateway::missing(id))
}

/// Send a new connection that repeats `launch` through its gateway as it is
/// now: one edited since then goes the new way, and a deleted one fails
/// instead of going direct.
fn refresh_gateway(launch: &mut Launch) {
    if launch.gateway().is_some() {
        refresh_gateway_from(launch, Store::load().ok().as_ref());
    }
}

/// [`refresh_gateway`] against a catalogue already read (`None`: it couldn't
/// be), for many launches at once.
fn refresh_gateway_from(launch: &mut Launch, store: Option<&Store>) {
    if let Some(id) = launch.gateway().map(|g| g.id.clone()) {
        launch.set_gateway(Some(match store {
            Some(store) => {
                let mut g = current_gateway(store, &id);
                if g.hops()
                    .iter()
                    .any(|h| matches!(h.kind, crate::gateway::GatewayKind::Ssh { .. }))
                {
                    g.pin_jumps(&crate::ssh_config::SshConfig::load_default());
                }
                g
            }
            None => Gateway::missing(&id),
        }));
    }
}

pub fn bind_keys(cx: &mut App) {
    cx.bind_keys(key_bindings());
    // Last: the pane's own bindings win ties with the global ones.
    crate::terminal_view::bind_keys(cx);
}

/// The window's shortcuts, wherever the focus is.
fn key_bindings() -> Vec<KeyBinding> {
    vec![
        KeyBinding::new("cmd-t", NewTab, None),
        KeyBinding::new("cmd-n", NewWindow, None),
        KeyBinding::new("cmd-w", CloseActive, None),
        KeyBinding::new("cmd-d", SplitRight, None),
        KeyBinding::new("cmd-shift-d", SplitDown, None),
        KeyBinding::new("cmd-shift-enter", ToggleSplitZoom, None),
        KeyBinding::new("alt-cmd-=", EqualizeSplits, None),
        KeyBinding::new("cmd-shift-]", NextTab, None),
        KeyBinding::new("cmd-shift-[", PrevTab, None),
        KeyBinding::new("ctrl-tab", NextTab, None),
        KeyBinding::new("ctrl-shift-tab", PrevTab, None),
        KeyBinding::new("cmd-]", NextPane, None),
        KeyBinding::new("cmd-[", PrevPane, None),
        KeyBinding::new("cmd-q", Quit, None),
        KeyBinding::new("cmd-b", ToggleSidebar, None),
        KeyBinding::new("cmd-shift-f", ToggleSftp, None),
        KeyBinding::new("cmd-p", QuickConnect, None),
        KeyBinding::new("cmd-shift-p", CommandPalette, None),
        KeyBinding::new("cmd-alt-f", FindInPanes, None),
        KeyBinding::new("cmd-alt-l", SavedLayouts, None),
        KeyBinding::new("cmd-i", ShowSessionDetails, None),
        KeyBinding::new("cmd-,", OpenSettings, None),
        KeyBinding::new("cmd-m", Minimize, None),
        KeyBinding::new("cmd-h", Hide, None),
        KeyBinding::new("alt-cmd-h", HideOthers, None),
    ]
}

// ---- windows -------------------------------------------------------------------

/// Every open workspace, in opening order.
#[derive(Default)]
struct Windows(Vec<WeakEntity<Workspace>>);
impl Global for Windows {}

/// The snapshot on disk of each pane, from the last full save or the session
/// it was restored from: saves of the layout alone go on naming it.
#[derive(Default)]
struct Snapshots(HashMap<EntityId, String>);
impl Global for Snapshots {}

fn workspaces(cx: &App) -> Vec<Entity<Workspace>> {
    cx.try_global::<Windows>()
        .map(|w| w.0.iter().filter_map(|w| w.upgrade()).collect())
        .unwrap_or_default()
}

/// What a new window starts with.
pub enum Initial {
    Default,
    Saved(SavedWindow),
    /// User-selected panes, freshly resolved and checked against the preview.
    Layout(SavedWindow),
    Tabs(Vec<Tab>, HashMap<EntityId, Rgb>),
}

/// A window frame saved on a display of size `display`, both relative to
/// that display: no bigger than it, and centered if the title bar can't be
/// reached there. `None` if the frame makes no sense.
fn frame_on(display: Size<Pixels>, saved: [f32; 4]) -> Option<Bounds<Pixels>> {
    let [x, y, width, height] = saved;
    if !(saved.iter().all(|v| v.is_finite()) && width >= 480.0 && height >= 300.0) {
        return None;
    }
    let size = size(px(width).min(display.width), px(height).min(display.height));
    let frame = Bounds::new(point(px(x), px(y)), size);
    // Enough of the title bar must be visible to grab it.
    let grab = Bounds::new(frame.origin, gpui::size(size.width.min(px(200.)), px(30.)));
    let screen = Bounds::new(Point::default(), display);
    Some(if screen.intersects(&grab) {
        frame
    } else {
        Bounds::centered_at(screen.center(), size)
    })
}

fn display_uuid(display: &dyn PlatformDisplay) -> Option<String> {
    display.uuid().ok().map(|u| u.to_string())
}

/// Where a saved window goes: its frame, and the display it is relative to
/// (the main one if `None`). With its display gone, centered on the main one.
fn saved_bounds(initial: &Initial, cx: &App) -> Option<(WindowBounds, Option<DisplayId>)> {
    let Initial::Saved(w) = initial else { return None };
    let own = w.display.as_ref().and_then(|id| {
        let mut displays = cx.displays().into_iter();
        displays.find(|d| display_uuid(d.as_ref()).as_ref() == Some(id))
    });
    let gone = w.display.is_some() && own.is_none();
    let screen = own.clone().or_else(|| cx.primary_display())?.bounds();
    let mut frame = frame_on(screen.size, w.bounds?)?;
    if gone {
        frame = Bounds::centered_at(screen.center(), frame.size);
    }
    let bounds = if w.maximized {
        WindowBounds::Maximized(frame)
    } else {
        WindowBounds::Windowed(frame)
    };
    Some((bounds, own.map(|d| d.id())))
}

/// Every Cefiro Terminal window: transparent title bar with the traffic lights
/// centered in the header, and a blurred background behind a translucent
/// theme.
fn window_options(bounds: WindowBounds, display_id: Option<DisplayId>) -> WindowOptions {
    WindowOptions {
        window_bounds: Some(bounds),
        display_id,
        titlebar: Some(TitlebarOptions {
            title: Some("Cefiro Terminal".into()),
            appears_transparent: true,
            // The buttons are 14 high; macOS would center them on its own
            // 28-point title bar, above the header's middle.
            traffic_light_position: Some(point(px(12.), px((TITLEBAR_H - 14.) / 2.))),
        }),
        window_min_size: Some(size(px(480.), px(300.))),
        window_background: if crate::settings::get().opacity < 1.0 {
            WindowBackgroundAppearance::Blurred
        } else {
            WindowBackgroundAppearance::Opaque
        },
        ..Default::default()
    }
}

fn install_should_close(weak: WeakEntity<Workspace>, window: &mut Window, cx: &mut App) {
    // Closing the last window keeps its tabs for next time; closing one of
    // several drops them.
    window.on_window_should_close(cx, move |window, cx| {
        let id = weak.entity_id();
        let reasons = weak
            .upgrade()
            .map(|ws| ws.read(cx).busy_in_window(cx))
            .unwrap_or_default();
        if reasons.is_empty() || !crate::settings::get().confirm_close {
            return forget_window(id, window, cx);
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            tr!("Close the window?"),
            Some(&close_detail(&reasons)),
            &[tr!("Close"), tr!("Cancel")],
            cx,
        );
        let handle = window.window_handle();
        cx.spawn(async move |cx| {
            if answer.await == Ok(0) {
                let _ = handle.update(cx, |_, window, cx| {
                    if forget_window(id, window, cx) {
                        window.remove_window();
                    }
                });
            }
        })
        .detach();
        false
    });
}

pub fn open_window(initial: Initial, cx: &mut App) {
    let (bounds, display) = saved_bounds(&initial, cx).unwrap_or_else(|| {
        let bounds = Bounds::centered(None, size(px(1220.), px(760.)), cx);
        (WindowBounds::Windowed(bounds), None)
    });
    let options = window_options(bounds, display);
    let initial = RefCell::new(Some(initial));
    let opened = cx.open_window(options, |window, cx| {
        let ws = cx.new(|cx| Workspace::new(initial.take().unwrap_or(Initial::Default), window, cx));
        let weak = ws.downgrade();
        cx.default_global::<Windows>().0.push(weak.clone());
        install_should_close(weak, window, cx);
        ws
    });
    if let Ok(w) = opened {
        let _ = w.update(cx, |_, window, _| window.activate_window());
    }
}

/// Runs `f` on the active window's `Workspace`. With no window open, the
/// windows open first as at launch, saved session included: a window of its
/// own would be saved over it. It runs once the current update ends: a global
/// action handler runs while the window that dispatched the action is being
/// updated, and that window can't be updated again until then.
pub fn with_active_or_new_window(
    cx: &mut App,
    f: impl FnOnce(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
) {
    let current = |cx: &App| {
        let handle = cx.active_window().or_else(|| cx.windows().into_iter().next())?;
        handle.downcast::<Workspace>()
    };
    let handle = current(cx).or_else(|| {
        open_initial_windows(cx);
        current(cx)
    });
    let Some(handle) = handle else { return };
    cx.defer(move |cx| {
        let _ = handle.update(cx, |ws, window, cx| {
            window.activate_window();
            f(ws, window, cx);
        });
    });
}

/// ⌘N. With no window open, the windows open as at launch, for the same
/// reason as in [`with_active_or_new_window`].
pub fn new_window(cx: &mut App) {
    if workspaces(cx).is_empty() {
        open_initial_windows(cx);
    } else {
        open_window(Initial::Default, cx);
    }
}

/// Requests from links and the command line, one at a time: each waits for
/// its confirmation (or error) to be answered before the next is shown.
pub fn serve_requests(rx: flume::Receiver<crate::cli::Incoming>, cx: &mut App) {
    cx.spawn(async move |cx| {
        while let Ok(msg) = rx.recv_async().await {
            let (done, answered) = flume::bounded::<()>(1);
            let shown = cx.update(|cx| {
                with_active_or_new_window(cx, move |ws, window, cx| ws.handle_incoming(msg, done, window, cx))
            });
            if shown.is_err() {
                break;
            }
            // Err once `done` is dropped: answered, or the window went away.
            let _ = answered.recv_async().await;
        }
    })
    .detach();
}

/// The question and details of the confirmation before opening a request:
/// what and where, the route, what a remote desktop from a link doesn't
/// share, and who asked.
pub(crate) fn request_prompt(
    resolved: &crate::cli::Resolved,
    launch: &Launch,
    source: crate::cli::Source,
) -> (String, String) {
    use crate::cli::printable;
    use crate::cli::{Resolved, Source};
    let kind = launch.tag().label();
    let (message, mut lines) = match resolved {
        Resolved::Profile(p) => (
            tr!("Open the connection “{}”?", p.name),
            vec![format!("{} · {kind} · {}", tr!("Saved connection"), launch.address())],
        ),
        Resolved::Launch { title, .. } => (
            tr!("Connect to {}?", title),
            vec![format!("{kind} · {}", launch.address())],
        ),
    };
    if let Launch::Ssh(t) = launch
        && let Some(alias) = t.alias.as_deref()
    {
        lines.push(tr!("Uses Host “{}” from ~/.ssh/config.", alias));
    }
    let own = match launch {
        Launch::Ssh(t) if launch.gateway().is_none() => t.own_hops(),
        _ => Vec::new(),
    };
    lines.push(match launch.gateway() {
        Some(g) => tr!("Goes through {}", g.route_label()),
        None if !own.is_empty() => tr!("Goes through {}", own.join(" → ")),
        None => tr!("Direct from this Mac.").to_string(),
    });
    if matches!(resolved, Resolved::Launch { .. }) && matches!(launch, Launch::Vnc(_) | Launch::Rdp(_)) {
        lines.push(tr!("The Mac's clipboard is not shared with this session.").to_string());
    }
    lines.push(match source {
        Source::Link => tr!("A link asked to open it. Connect only if you expected it.").to_string(),
        Source::CommandLine => tr!("Requested from the command line.").to_string(),
    });
    // Names and addresses that could pass for another are shown as they are.
    let lines: Vec<String> = lines.iter().map(|l| printable(l)).collect();
    (printable(&message), lines.join("\n"))
}

/// Restore the last session (or open one empty window). It comes back when
/// `restore_session` is on, or once after restarting to install an update.
pub fn open_initial_windows(cx: &mut App) {
    // Consume the update marker only after decoding a usable session.
    let once = crate::state::restore_requested();
    let saved = (crate::settings::get().restore_session || once)
        .then(crate::state::load)
        .flatten();
    // Read, even with no tabs: the mark was for this launch, not a later one.
    if once && saved.is_some() {
        crate::state::take_restore_once();
    }
    match saved.filter(|s| s.windows.iter().any(|w| !w.tabs.is_empty())) {
        Some(state) => {
            for w in state.windows.into_iter().filter(|w| !w.tabs.is_empty()) {
                open_window(Initial::Saved(w), cx);
            }
        }
        None => open_window(Initial::Default, cx),
    }
}

/// macOS asked to reopen the app (Dock icon clicked, or opened again) and no
/// window is visible: a minimized window comes back; with none open, the
/// windows open as at launch (the session the last window left, if restoring).
pub fn reopen(cx: &mut App) {
    match cx.windows().into_iter().find_map(|w| w.downcast::<Workspace>()) {
        Some(handle) => {
            let _ = handle.update(cx, |_, window, _| window.activate_window());
        }
        None => open_initial_windows(cx),
    }
    cx.activate(true);
}

/// Save the last window before removing it. On failure the prompt must still
/// have a window, and the user can keep working or explicitly close anyway.
fn forget_window(id: EntityId, window: &mut Window, cx: &mut App) -> bool {
    let last = workspaces(cx).len() <= 1;
    if last && let Err(e) = save_session_inner(cx, true) {
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Couldn't save the session: {}", e),
            None,
            &[tr!("Cancel"), tr!("Close without saving")],
            cx,
        );
        window
            .spawn(cx, async move |cx| {
                if answer.await == Ok(1) {
                    let _ = cx.update(|window, cx| {
                        unregister_window(id, cx);
                        window.remove_window();
                    });
                }
            })
            .detach();
        return false;
    }
    unregister_window(id, cx);
    if !last {
        save_session(cx);
    }
    true
}

fn unregister_window(id: EntityId, cx: &mut App) {
    if let Some(w) = cx.try_global::<Windows>() {
        let rest: Vec<_> = w.0.iter().filter(|x| x.entity_id() != id).cloned().collect();
        cx.set_global(Windows(rest));
    }
}

/// Body of the close confirmation: what would be interrupted.
fn close_detail(reasons: &[String]) -> String {
    let mut lines: Vec<String> = reasons.iter().take(4).map(|r| format!("• {r}")).collect();
    if reasons.len() > 4 {
        lines.push(tr!("• and {} more", reasons.len() - 4));
    }
    tr!("This will interrupt:\n{}", lines.join("\n"))
}

/// Everything open in every window that quitting would interrupt.
fn busy_everywhere(cx: &App) -> Vec<String> {
    workspaces(cx)
        .iter()
        .flat_map(|ws| ws.read(cx).busy_in_window(cx))
        .collect()
}

/// A restart to update is under way (asking first, or installing): the
/// Software update sheet keeps its Restart button off meanwhile, and
/// Settings its Check now.
static RESTARTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn restart_pending() -> bool {
    RESTARTING.load(std::sync::atomic::Ordering::Acquire)
}

/// The update is being put in place: from right before the installer starts
/// until the restart has dealt with its result. Set and read on the UI
/// thread. Nothing else quits meanwhile ([`quit`]): the swap of the bundle is
/// never cut in the middle, and the restart ends the app by itself.
static INSTALLING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

fn installing_update() -> bool {
    INSTALLING.load(std::sync::atomic::Ordering::Acquire)
}

/// Clears [`RESTARTING`] and [`INSTALLING`] whichever way the restart ends.
struct RestartPending;

impl Drop for RestartPending {
    fn drop(&mut self) {
        INSTALLING.store(false, std::sync::atomic::Ordering::Release);
        RESTARTING.store(false, std::sync::atomic::Ordering::Release);
    }
}

/// Restart to install the update that is ready (Software update sheet).
/// Like [`quit`], it asks first when connections or programs are
/// running, or VPN tunnels of the gateway VM are up (installing stops the
/// VM), unless confirmation is off in Settings. Then the update is installed
/// off the UI thread (the sheet and the header's button show `Installing`;
/// the sheet may be closed meanwhile), the session is saved and Cefiro Terminal
/// reopens as the new version ([`crate::updater::relaunch`]) with its
/// windows and tabs (restored once even if `restore_session` is off). If
/// installing fails, or the new version can't be reopened (then it is
/// installed and Cefiro Terminal must be quit and opened by hand), nothing quits and
/// the sheet opens again to say why. Never restarts when this copy can't
/// replace itself ([`crate::updater::install_blocking`] checks it again).
/// While it installs, quitting any other way is refused ([`INSTALLING`]).
/// Deferred like quitting: it reads every workspace.
pub fn restart_to_update(window: &mut Window, cx: &mut App) {
    use std::sync::atomic::Ordering;
    let st = crate::updater::state();
    if st.phase != crate::updater::Phase::Ready || st.blocker.is_some() || RESTARTING.swap(true, Ordering::AcqRel) {
        return;
    }
    let pending = RestartPending;
    let mut reasons = busy_everywhere(cx);
    let handle = window.window_handle();
    cx.spawn(async move |cx| {
        let _pending = pending;
        // Blocking: asks the VM daemon.
        let tunnels = cx
            .background_executor()
            .spawn(async { crate::vmd::live_tunnel_count() })
            .await;
        match tunnels {
            0 => {}
            1 => reasons.insert(0, tr!("1 VPN tunnel of the gateway VM").into()),
            n => reasons.insert(0, tr!("{n} VPN tunnels of the gateway VM", n = n)),
        }
        if !reasons.is_empty() && crate::settings::get().confirm_close {
            let detail = format!(
                "{}\n\n{}",
                close_detail(&reasons),
                tr!("Your windows and tabs come back when Cefiro Terminal reopens.")
            );
            let Ok(answer) = handle.update(cx, |_, window, cx| {
                window.prompt(
                    PromptLevel::Warning,
                    tr!("Restart Cefiro Terminal to update?"),
                    Some(&detail),
                    &[tr!("Restart"), tr!("Cancel")],
                    cx,
                )
            }) else {
                return;
            };
            if answer.await != Ok(0) {
                return;
            }
        }
        if !cx.update(save_session_with_snapshots).unwrap_or(false) {
            return;
        }
        // A quit agreed to meanwhile ends the app at any moment: nothing is
        // installed under it. From here on nothing else quits until this
        // restart has ended.
        if quit::decided() {
            return;
        }
        INSTALLING.store(true, Ordering::Release);
        // Seconds (it stops the VM first): on a thread of its own. On
        // failure the updater's state says why.
        let (tx, rx) = flume::bounded(1);
        let spawned = std::thread::Builder::new()
            .name("update-install".into())
            .spawn(move || {
                let _ = tx.send(crate::updater::install_blocking());
            });
        let installed = match rx.recv_async().await {
            Ok(Ok(())) => true,
            Ok(Err(_)) => false,
            Err(_) if spawned.is_ok() => {
                crate::updater::fail_install_if_stuck(
                    tr!("The update installer stopped unexpectedly.").into(),
                );
                false
            }
            Err(_) => false,
        };
        // The bundle has already been replaced. A save retry must never run the installer.
        if installed {
            loop {
                let error = match cx.update(|cx| save_session_inner(cx, true)) {
                    Ok(Ok(())) => break,
                    Ok(Err(e)) => e,
                    Err(_) => {
                        crate::updater::fail_install_if_stuck(tr!("Update installed. Restart pending.").into());
                        return;
                    }
                };
                let message = tr!("Update installed. The latest session could not be saved: {}", error);
                let choice = handle.update(cx, |_, window, cx| {
                    window.prompt(
                        PromptLevel::Warning,
                        &message,
                        Some(tr!("Reopening with the earlier session will lose changes made during installation.")),
                        &[tr!("Retry save"), tr!("Reopen earlier session"), tr!("Cancel")],
                        cx,
                    )
                });
                let action = match choice {
                    Ok(answer) => answer.await.ok(),
                    Err(_) => None,
                };
                match action {
                    Some(0) => continue,
                    Some(1) => break,
                    _ => {
                        crate::updater::fail_install_if_stuck(message);
                        let _ = handle.update(cx, |_, window, cx| crate::update_dialog::open(window, cx));
                        return;
                    }
                }
            }
        }
        let reopening = installed
            && cx
                .update(|cx| {
                    let app = match crate::updater::state().installed {
                        Some(app) => app,
                        None => {
                            crate::updater::fail_install_if_stuck(
                                tr!("The update is installed, but Cefiro Terminal couldn't locate it to reopen. Quit Cefiro Terminal and open it again.").into(),
                            );
                            return false;
                        }
                    };
                    let reopening = crate::updater::relaunch(&app).is_ok();
                    if reopening {
                        quit::quit_saved(cx);
                    }
                    reopening
                })
                .unwrap_or_else(|_| {
                    crate::updater::fail_install_if_stuck(
                        tr!("The update is installed, but Cefiro Terminal couldn't reopen itself. Quit Cefiro Terminal and open it again.").into(),
                    );
                    false
                });
        // Whatever went wrong, the sheet shows it (the user may have closed it).
        if !reopening {
            let _ = handle.update(cx, |_, window, cx| crate::update_dialog::open(window, cx));
        }
    })
    .detach();
}

pub fn save_session_later(cx: &mut App) {
    cx.defer(save_session);
}

pub fn save_session(cx: &mut App) {
    if let Err(e) = save_session_inner(cx, false) {
        eprintln!("Cefiro Terminal: {e}");
    }
}

pub fn save_session_with_snapshots(cx: &mut App) -> bool {
    if let Err(e) = save_session_inner(cx, true) {
        let msg = tr!("Couldn't save the session: {}", e);
        eprintln!("{msg}");
        if let Some(w) = cx.active_window() {
            cx.defer(move |cx| {
                let _ = w.update(cx, |_, window, cx| {
                    let _answer = window.prompt(PromptLevel::Warning, &msg, None, &[tr!("OK")], cx);
                });
            });
        }
        return false;
    }
    true
}

/// What saving the panes does with their history.
struct History<'a> {
    /// A full save: write each pane's screen and scrollback now.
    write: bool,
    /// Turned off in Settings: panes are saved without any.
    off: bool,
    /// The snapshot each pane already has on disk.
    current: &'a HashMap<EntityId, String>,
    /// Those just written.
    written: HashMap<EntityId, String>,
    /// One couldn't be written.
    failed: bool,
}

impl History<'_> {
    /// The snapshot to save pane `id` with; `encode` gives its contents.
    fn snapshot(&mut self, id: EntityId, encode: impl FnOnce() -> Option<Vec<u8>>) -> Option<String> {
        if self.off {
            return None;
        }
        if !self.write {
            return self.current.get(&id).cloned();
        }
        // A history that can't be encoded or is too big only costs this pane
        // its own. One that can't be written to disk stops the save, so the
        // previous session is kept.
        let bytes = encode().filter(|bytes| crate::state::snapshot_fits(bytes))?;
        let saved = crate::state::write_snapshot(&crate::profiles::new_id("snap"), &bytes);
        match &saved {
            Some(name) => {
                self.written.insert(id, name.clone());
            }
            None => self.failed = true,
        }
        saved
    }
}

fn save_session_inner(cx: &mut App, include_snapshots: bool) -> Result<(), String> {
    let none = HashMap::new();
    let mut history = History {
        write: include_snapshots,
        off: crate::settings::get().disable_history,
        current: cx.try_global::<Snapshots>().map_or(&none, |s| &s.0),
        written: HashMap::new(),
        failed: false,
    };
    let windows: Vec<SavedWindow> = workspaces(cx)
        .iter()
        .map(|ws| ws.read(cx).saved(&mut history, cx))
        .collect();
    let History { written, failed, .. } = history;
    // With no window left (last one closed, then Quit) there is nothing new to
    // record; writing would wipe the session saved when that window closed.
    if windows.is_empty() {
        return Ok(());
    }
    let state = SavedState { windows };
    if !include_snapshots {
        return crate::state::save_layout(state);
    }
    let staged = written.values().cloned().collect();
    if failed {
        crate::state::discard_staged(&staged);
        return Err(tr!("Couldn't save the terminal history. The previous session was kept.").into());
    }
    crate::state::save_generation(&state, &staged)?;
    cx.set_global(Snapshots(written));
    Ok(())
}

// ---- panes ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq)]
pub enum Axis {
    Row,
    Column,
}

pub enum Pane {
    Leaf(Entity<TerminalView>),
    Split {
        id: u64,
        axis: Axis,
        /// Share of the first child, 0.1..0.9.
        ratio: f32,
        a: Box<Pane>,
        b: Box<Pane>,
    },
}

fn next_split_id() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(1);
    N.fetch_add(1, Ordering::Relaxed)
}

type SplitBounds = Rc<RefCell<HashMap<u64, Bounds<Pixels>>>>;

impl Pane {
    fn leaves(&self, out: &mut Vec<Entity<TerminalView>>) {
        match self {
            Pane::Leaf(t) => out.push(t.clone()),
            Pane::Split { a, b, .. } => {
                a.leaves(out);
                b.leaves(out);
            }
        }
    }

    /// Replace leaf `target` with a split of itself and `new`.
    fn split(&mut self, target: EntityId, axis: Axis, new: Entity<TerminalView>) -> bool {
        match self {
            Pane::Leaf(t) if t.entity_id() == target => {
                let old = std::mem::replace(self, Pane::Leaf(new.clone()));
                *self = Pane::Split {
                    id: next_split_id(),
                    axis,
                    ratio: 0.5,
                    a: Box::new(old),
                    b: Box::new(Pane::Leaf(new)),
                };
                true
            }
            Pane::Leaf(_) => false,
            Pane::Split { a, b, .. } => a.split(target, axis, new.clone()) || b.split(target, axis, new),
        }
    }

    /// Remove leaf `target`; returns None if this whole subtree is gone.
    fn remove(self, target: EntityId) -> Option<Pane> {
        match self {
            Pane::Leaf(t) if t.entity_id() == target => None,
            Pane::Leaf(t) => Some(Pane::Leaf(t)),
            Pane::Split { id, axis, ratio, a, b } => match (a.remove(target), b.remove(target)) {
                (Some(a), Some(b)) => Some(Pane::Split {
                    id,
                    axis,
                    ratio,
                    a: Box::new(a),
                    b: Box::new(b),
                }),
                (Some(x), None) | (None, Some(x)) => Some(x),
                (None, None) => None,
            },
        }
    }

    fn set_ratio(&mut self, target: u64, value: f32) -> bool {
        if !value.is_finite() {
            return false;
        }
        match self {
            Pane::Leaf(_) => false,
            Pane::Split { id, ratio, a, b, .. } => {
                if *id == target {
                    *ratio = value.clamp(0.1, 0.9);
                    true
                } else {
                    a.set_ratio(target, value) || b.set_ratio(target, value)
                }
            }
        }
    }

    // Change the smallest split containing this leaf.
    fn rearrange(&mut self, target: EntityId, rotate: bool) -> bool {
        let Pane::Split { a, b, axis, ratio, .. } = self else {
            return false;
        };
        if [a.as_ref(), b.as_ref()]
            .iter()
            .any(|p| matches!(p, Pane::Leaf(v) if v.entity_id()==target))
        {
            if rotate {
                *axis = match axis {
                    Axis::Row => Axis::Column,
                    Axis::Column => Axis::Row,
                };
            } else {
                std::mem::swap(a, b);
                *ratio = 1. - *ratio;
            }
            true
        } else {
            a.rearrange(target, rotate) || b.rearrange(target, rotate)
        }
    }

    fn axis_of(&self, target: u64) -> Option<Axis> {
        match self {
            Pane::Leaf(_) => None,
            Pane::Split { id, axis, a, b, .. } => {
                if *id == target {
                    Some(*axis)
                } else {
                    a.axis_of(target).or_else(|| b.axis_of(target))
                }
            }
        }
    }

    fn count_along(&self, target_axis: Axis) -> usize {
        match self {
            Pane::Leaf(_) => 1,
            Pane::Split { axis, a, b, .. } => {
                if *axis == target_axis {
                    a.count_along(target_axis) + b.count_along(target_axis)
                } else {
                    1
                }
            }
        }
    }

    /// Recursively balance split ratios so sibling panes along each axis share space equally.
    fn equalize(&mut self) {
        if let Pane::Split { axis, ratio, a, b, .. } = self {
            let na = a.count_along(*axis) as f32;
            let nb = b.count_along(*axis) as f32;
            *ratio = (na / (na + nb)).clamp(0.1, 0.9);
            a.equalize();
            b.equalize();
        }
    }

    fn render(&self, pc: &PaneCtx, cx: &mut Context<Workspace>) -> AnyElement {
        let t = theme();
        match self {
            Pane::Leaf(term) => render_leaf(term, pc, cx),
            Pane::Split { id, axis, ratio, a, b } => {
                let (id, row) = (*id, *axis == Axis::Row);
                let line = div().bg(crate::theme::hairline(t));
                let line = if row {
                    line.w(px(1.)).h_full()
                } else {
                    line.h(px(1.)).w_full()
                };
                let gutter = div()
                    .id(SharedString::from(format!("gutter-{id}")))
                    .flex_none()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(transparent_black())
                    .hover(|d| d.bg(to_hsla(t.accent).opacity(0.28)))
                    .cursor(if row {
                        CursorStyle::ResizeLeftRight
                    } else {
                        CursorStyle::ResizeUpDown
                    })
                    .child(line)
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |ws, ev: &MouseDownEvent, _, cx| {
                            if ev.click_count >= 2 {
                                ws.equalize_splits(cx);
                            } else {
                                ws.dragging_split = Some(id);
                            }
                            cx.stop_propagation();
                        }),
                    );
                let gutter = if row {
                    gutter.w(px(GUTTER)).h_full()
                } else {
                    gutter.h(px(GUTTER)).w_full()
                };
                let first = div().flex().flex_none().min_w_0().min_h_0().child(a.render(pc, cx));
                let first = if row {
                    first.w(relative(*ratio)).h_full()
                } else {
                    first.h(relative(*ratio)).w_full()
                };
                let second = div().flex().flex_1().min_w_0().min_h_0().child(b.render(pc, cx));
                let store = pc.bounds.clone();
                let container = div().relative().flex().flex_1().min_w_0().min_h_0().size_full();
                let container = if row {
                    container.flex_row()
                } else {
                    container.flex_col()
                };
                container
                    .child(
                        canvas(
                            move |b, _, _| {
                                store.borrow_mut().insert(id, b);
                            },
                            |_, _, _, _| {},
                        )
                        .absolute()
                        .size_full(),
                    )
                    .child(first)
                    .child(gutter)
                    .child(second)
                    .into_any_element()
            }
        }
    }
}

/// What the panes of the active tab are drawn with.
struct PaneCtx<'a> {
    /// The pane with the keyboard focus (else the tab's last focused one).
    focused: Option<EntityId>,
    /// The tab has several panes: each gets a title row.
    multi: bool,
    /// The pane maximized with ⇧⌘↵.
    zoomed: Option<EntityId>,
    bounds: &'a SplitBounds,
    /// The color of each pane's profile, if the user chose one.
    colors: &'a HashMap<EntityId, Rgb>,
}

/// One pane: its title row in a split tab, then the terminal, veiled when
/// it does not have the focus (if the settings say so).
fn render_leaf(term: &Entity<TerminalView>, pc: &PaneCtx, cx: &mut Context<Workspace>) -> AnyElement {
    let t = theme();
    let id = term.entity_id();
    let focused = pc.focused == Some(id);
    let dim = pc.multi && !focused && crate::settings::get().dim_inactive_panes;
    div()
        .flex()
        .flex_col()
        .flex_1()
        .min_w_0()
        .min_h_0()
        .size_full()
        .when(pc.multi, |d| {
            d.child(pane_title_row(
                term,
                focused,
                pc.zoomed == Some(id),
                pc.colors.get(&id).copied(),
                cx,
            ))
        })
        .child(
            div()
                .relative()
                .flex_1()
                .w_full()
                .min_w_0()
                .min_h_0()
                .child(term.clone())
                // A veil over panes without focus (no listeners: clicks
                // go through to the terminal below).
                .when(dim, |d| {
                    d.child(div().absolute().inset_0().bg(to_hsla(t.background).opacity(0.32)))
                }),
        )
        .into_any_element()
}

/// A pane's title row in a split tab: what it is connected to, its state,
/// and a close button. The focused pane carries an accent stripe. A click
/// focuses the pane; a double click zooms it (⇧⌘↵).
fn pane_title_row(
    term: &Entity<TerminalView>,
    focused: bool,
    zoomed: bool,
    color: Option<Rgb>,
    cx: &mut Context<Workspace>,
) -> impl IntoElement {
    let t = theme();
    let st = term.read(cx).status();
    let id = term.entity_id();
    // Where it is: the directory of a local shell, the address of the rest.
    let place = match (&st.cwd, st.kind) {
        (Some(cwd), KindTag::Local) => cwd.clone(),
        _ => st.address.clone(),
    };
    let link_dot = matches!(st.link, PaneLink::Connecting | PaneLink::Down)
        .then(|| link_look(st.link, t).0)
        .flatten();
    let locked = !st.is_dashboard && st.view_only.unwrap_or(st.read_only);
    div()
        .id(("pane-title", id.as_u64()))
        .relative()
        .flex_none()
        .h(px(PANE_TITLE_H))
        .pl(px(12.))
        .pr(px(4.))
        .flex()
        .items_center()
        .gap(px(8.))
        .bg(chrome_bg(t))
        .border_b_1()
        .border_color(hairline(t))
        .text_size(px(12.))
        .whitespace_nowrap()
        .text_color(to_hsla(if focused { t.foreground } else { t.muted }))
        .when(focused, |d| {
            d.font_weight(FontWeight::MEDIUM).child(
                div()
                    .absolute()
                    .left_0()
                    .top_0()
                    .bottom_0()
                    .w(px(2.))
                    .bg(to_hsla(t.accent)),
            )
        })
        .child(crate::ui::icon(st.kind.icon(), 14., icon_tint(color, focused, t)))
        .child(div().flex_shrink().one_line(st.title.clone()))
        .when(!place.is_empty(), |d| {
            d.child(
                div()
                    .flex_shrink()
                    .one_line(place)
                    .font_family(mono_font())
                    .font_weight(FontWeight::NORMAL)
                    .text_size(px(11.))
                    .text_color(to_hsla(t.muted)),
            )
        })
        .when_some(link_dot, |d, c| d.child(crate::ui::status_dot(Some(to_hsla(c)), 6.)))
        // Read-only panes stay recognizable without the focus.
        .when(locked, |d| {
            d.child(crate::ui::icon("lock", 12., chrome_text(t.ansi[3], t)))
        })
        .child(div().flex_1())
        .when(zoomed, |d| {
            d.child(
                div()
                    .id(("pane-zoomed", id.as_u64()))
                    .flex_none()
                    .h(px(18.))
                    .px(px(6.))
                    .flex()
                    .items_center()
                    .gap(px(4.))
                    .rounded(px(4.))
                    .cursor_pointer()
                    .bg(to_hsla(t.accent).opacity(0.14))
                    .text_size(px(11.))
                    .text_color(to_hsla(t.foreground))
                    .tooltip(crate::ui::tooltip(tr!("Zoomed pane (⇧⌘↵ to restore)")))
                    .child(crate::ui::icon("maximize", 12., accent_text(t)))
                    .child(tr!("Zoomed"))
                    .on_click(cx.listener(|ws, _, window, cx| {
                        cx.stop_propagation();
                        ws.toggle_split_zoom(window, cx);
                    })),
            )
        })
        .child(
            crate::ui::icon_btn(("pane-close", id.as_u64()), "close", 18., false)
                .tooltip(crate::ui::tooltip(tr!("Close pane (⌘W)")))
                .on_click(cx.listener(move |ws, _, window, cx| {
                    cx.stop_propagation();
                    ws.request_close_pane(id, window, cx);
                })),
        )
        // The pane takes the focus, not the window's root, with any button.
        .on_any_mouse_down(cx.listener(move |ws, _, window, cx| {
            window.prevent_default();
            ws.focus_pane(id, window, cx);
        }))
        .on_click(cx.listener(|ws, ev: &ClickEvent, window, cx| {
            if ev.click_count() >= 2 {
                ws.toggle_split_zoom(window, cx);
            }
        }))
}

pub struct Tab {
    broadcast: Option<Rc<crate::terminal_view::Broadcast>>,
    pub root: Pane,
    /// Pane to refocus when coming back to this tab.
    pub last_focused: Option<Entity<TerminalView>>,
    /// Temporarily maximized split pane (⇧⌘↵).
    pub zoomed: Option<EntityId>,
    /// Name and color chosen by the user.
    pub title: Option<String>,
    pub color: Option<Rgb>,
}

impl Tab {
    pub fn leaves(&self) -> Vec<Entity<TerminalView>> {
        let mut v = Vec::new();
        self.root.leaves(&mut v);
        v
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum PanelEdge {
    Sidebar,
    Sftp,
}

/// Invisible strip on a side panel's inner edge that resizes it.
fn panel_handle(edge: PanelEdge, cx: &mut Context<Workspace>) -> Div {
    let t = theme();
    div().relative().w(px(0.)).h_full().flex_none().child(
        div()
            .id(match edge {
                PanelEdge::Sidebar => "sidebar-resize",
                PanelEdge::Sftp => "sftp-resize",
            })
            .absolute()
            .top_0()
            .bottom_0()
            .left(px(-5.))
            .w(px(6.))
            .cursor(CursorStyle::ResizeLeftRight)
            .hover(|d| d.bg(to_hsla(t.accent).opacity(0.28)))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |ws, _, _, cx| {
                    ws.dragging_panel = Some(edge);
                    cx.stop_propagation();
                }),
            ),
    )
}

/// Index of the tab that holds pane `id`, given the panes of each tab.
fn tab_holding<T: PartialEq>(tabs: impl IntoIterator<Item = Vec<T>>, id: &T) -> Option<usize> {
    tabs.into_iter().position(|panes| panes.contains(id))
}

/// Payload while dragging a tab.
#[derive(Clone)]
struct DraggedTab {
    source: EntityId,
    /// The tab, by its first pane ([`Workspace::tab_key`]).
    tab: Option<EntityId>,
    title: SharedString,
}

impl Render for DraggedTab {
    fn render(&mut self, _w: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        div()
            .px(px(12.))
            .h(px(26.))
            .flex()
            .items_center()
            .rounded(px(6.))
            .bg(crate::theme::surface_elevated(t))
            .border_1()
            .border_color(hairline_strong(t))
            .text_color(to_hsla(t.foreground))
            .text_size(px(12.))
            .font_family(".SystemUIFont")
            .shadow_md()
            .child(self.title.clone())
    }
}

// ---- workspace ---------------------------------------------------------------------------

/// The menus the workspace draws over its chrome.
#[derive(Clone, Copy, PartialEq)]
enum PopupMenu {
    /// Right click on a tab, known by its first pane ([`Workspace::tab_key`]).
    Tab(EntityId),
    /// Right click on "+".
    NewTab,
    /// The header's "⋯": actions on a pane.
    Session(EntityId),
    /// The header's split button.
    Split,
    /// The gateway route of a pane, from the status bar.
    Route(EntityId),
}

impl PopupMenu {
    /// The corner of the menu that sits at its position.
    fn corner(self) -> Corner {
        match self {
            PopupMenu::Tab(_) | PopupMenu::NewTab => Corner::TopLeft,
            PopupMenu::Session(_) | PopupMenu::Split => Corner::TopRight,
            PopupMenu::Route(_) => Corner::BottomLeft,
        }
    }
}

/// Window bounds of the controls that open a menu, recorded while painting
/// so the menu hangs from its control.
type Anchors = Rc<RefCell<HashMap<&'static str, Bounds<Pixels>>>>;

/// Records where the control it is put in lands (see [`Anchors`]).
fn anchor_probe(anchors: &Anchors, key: &'static str) -> impl IntoElement {
    let anchors = anchors.clone();
    canvas(
        move |b, _, _| {
            anchors.borrow_mut().insert(key, b);
        },
        |_, _, _, _| {},
    )
    .absolute()
    .size_full()
}

/// What the tab strip looked like on the last frame.
#[derive(Default)]
struct TabStripProbe {
    /// Room the strip may take: its width plus the free space after "+"
    /// (None before the first frame). It doesn't depend on the tabs' widths,
    /// so capping the active tab to it can't feed back.
    room: Cell<Option<Pixels>>,
    /// The strip's width and the active tab's left edge and width (layout
    /// bounds, without the scroll offset).
    seen: Cell<[Pixels; 3]>,
    /// What the header's update button took from the room on the last
    /// frame, margin included (zero without it): with the room, what the
    /// strip would have without the button, which decides whether its
    /// label fits ([`Workspace::update_label_fits`]).
    update_w: Cell<Pixels>,
}

/// The widest a tab gets (the narrowest is 88 pt).
const TAB_MAX_W: f32 = 200.;
/// The header's update button as an icon, and the space before it.
const UPDATE_ICON_W: f32 = 26.;
const UPDATE_BTN_GAP: f32 = 8.;

/// Fills the spacer after "+" and measures the strip (laid out just before).
/// When the room, the strip or the active tab changed (a resize, the
/// sidebar, a longer title, a tab switch that reflows the strip), it asks
/// for one more frame, so the active tab's cap follows, and scrolls the
/// active tab back into view: gpui only scrolls to it when asked, measuring
/// against the previous frame. A manual scroll changes none of these.
fn tab_strip_probe(probe: Rc<TabStripProbe>, strip: ScrollHandle, active: usize, ws: EntityId) -> impl IntoElement {
    canvas(
        move |spacer, window, _| {
            let bounds = strip.bounds();
            let tab = strip.bounds_for_item(active).unwrap_or_default();
            let r = bounds.size.width + spacer.size.width;
            let seen = [bounds.size.width, tab.left(), tab.size.width];
            let room_moved = probe.room.replace(Some(r)) != Some(r);
            let tabs_moved = probe.seen.replace(seen) != seen;
            if room_moved || tabs_moved {
                strip.scroll_to_item(active);
                window.on_next_frame(move |_, cx| cx.notify(ws));
            }
        },
        |_, _, _, _| {},
    )
    .absolute()
    .size_full()
}

/// Clicks on this chrome leave the keyboard focus where it was (in the
/// terminal) instead of moving it to the window's root.
fn keep_focus<E: InteractiveElement>(e: E) -> E {
    e.on_any_mouse_down(|_, window, _| window.prevent_default())
}

/// A menu choice that runs on the workspace, if it is still there.
fn on_ws(
    ws: WeakEntity<Workspace>,
    f: impl Fn(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
) -> impl Fn(&mut Window, &mut App) + 'static {
    move |window, cx| {
        let _ = ws.update(cx, |ws, cx| f(ws, window, cx));
    }
}

/// A sheet that waits for an open editor to close ([`Workspace::close_modal`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum PendingSheet {
    /// The Software update sheet ([`Workspace::open_update_sheet`]).
    Update,
    /// Settings › Updates ([`Workspace::open_updates_page`]).
    UpdatesPage,
}

pub struct Workspace {
    gradient: Option<Entity<GradientLayer>>,
    pub tabs: Vec<Tab>,
    pub active: usize,
    pub sidebar: Option<Entity<crate::sidebar::Sidebar>>,
    pub show_sidebar: bool,
    /// SFTP panel visible; one panel per SSH terminal, following focus.
    sftp_open: bool,
    /// The color of each terminal's profile or gateway: only those the user
    /// gave one.
    colors: HashMap<EntityId, Rgb>,
    /// Per terminal: its events, and the focus coming into it.
    subs: HashMap<EntityId, [Subscription; 2]>,
    modal: Option<AnyView>,
    popup: Option<(PopupMenu, Point<Pixels>)>,
    anchors: Anchors,
    dragging_split: Option<u64>,
    /// Side panel whose edge is being dragged.
    dragging_panel: Option<PanelEdge>,
    split_bounds: SplitBounds,
    applied_opacity: f32,
    shells: Vec<String>,
    window_handle: Option<AnyWindowHandle>,
    focus: FocusHandle,
    /// Horizontal scroll of the tab strip, so every tab stays reachable.
    tab_scroll: ScrollHandle,
    /// The tab strip as measured on the last frame: the active tab is
    /// capped to its room, and scrolled back into view when it moves.
    tab_probe: Rc<TabStripProbe>,
    /// The tab the first click of a possible double-click hit. That click
    /// switches tabs, which can reflow the strip under the pointer (the
    /// active tab is wider), so the second click renames this one, wherever
    /// it lands. Cleared on every other change of the tabs and on the first
    /// press of every click sequence.
    tab_click: Option<usize>,
    /// The first click of the sequence hit the bar's free space: only then
    /// does a double-click zoom the window (not when the second click lands
    /// there because a closed tab left the room).
    bar_click: bool,
    /// Last known window frame, saved with the session.
    bounds: WindowBounds,
    /// The display `bounds` is relative to, and its UUID.
    display: Option<(DisplayId, Option<String>)>,
    _bounds_sub: Option<Subscription>,
    _focus_lost_sub: Option<Subscription>,
    _appearance_sub: Option<Subscription>,
    /// The update the header's button offers ([`crate::update_dialog::offer`]).
    update_offer: Option<crate::update_dialog::Offer>,
    /// A sheet asked for while an editor was open: it opens once that
    /// closes ([`Self::close_modal`]).
    pending_sheet: Option<PendingSheet>,
    /// VPNs to connect in a tab of their own once the open editor closes
    /// ([`Self::request_gateway`]).
    pending_gateways: Vec<String>,
    /// Redraws the tab badges when a VPN tunnel changes state, and the
    /// header's update button when the update state does.
    _tunnels: Option<Task<()>>,
    /// Open sessions last handed to the sidebar.
    open_sessions_sent: OpenSessions,
}

impl Workspace {
    pub fn new(initial: Initial, window: &mut Window, cx: &mut Context<Self>) -> Self {
        // Read before the offer below, so a change in between is caught by the first poll.
        let updates_gen = crate::updater::generation();
        let mut ws = Self {
            tabs: Vec::new(),
            active: 0,
            sidebar: None,
            show_sidebar: true,
            sftp_open: false,
            colors: HashMap::new(),
            subs: HashMap::new(),
            modal: None,
            popup: None,
            anchors: Rc::default(),
            dragging_split: None,
            dragging_panel: None,
            split_bounds: Rc::default(),
            gradient: None,
            applied_opacity: crate::settings::get().opacity,
            shells: crate::profiles::available_shells(),
            window_handle: Some(window.window_handle()),
            focus: cx.focus_handle(),
            tab_scroll: ScrollHandle::new(),
            tab_probe: Rc::default(),
            tab_click: None,
            bar_click: false,
            bounds: window.window_bounds(),
            display: None,
            _bounds_sub: None,
            _focus_lost_sub: None,
            _appearance_sub: None,
            update_offer: crate::update_dialog::offer(&crate::updater::state()),
            pending_sheet: None,
            pending_gateways: Vec::new(),
            _tunnels: None,
            open_sessions_sent: OpenSessions::default(),
        };
        ws._tunnels = Some(cx.spawn_in(window, async move |this, cx| {
            let mut seen = crate::vmd::generation();
            let mut last_size = None;
            let mut updates_seen = updates_gen;
            loop {
                cx.background_executor().timer(std::time::Duration::from_secs(1)).await;
                let now = crate::vmd::generation();
                let tunnels_changed = now != seen;
                seen = now;
                let updates = crate::updater::generation();
                let offer = (updates != updates_seen).then(|| crate::update_dialog::offer(&crate::updater::state()));
                updates_seen = updates;
                // Also catches link changes no repaint brought to the sidebar.
                let alive = this.update_in(cx, |ws, window, cx| {
                    if let Some(offer) = offer
                        && offer != ws.update_offer
                    {
                        ws.update_offer = offer;
                        cx.notify();
                    }
                    let shell = ws
                        .focused_terminal(window, cx)
                        .map(|term| term.read(cx).session().link.shell());
                    if tunnels_changed || shell != last_size {
                        last_size = shell;
                        cx.notify();
                    }
                    ws.sync_open_sessions(window, cx);
                });
                if alive.is_err() {
                    break;
                }
            }
        }));
        ws.note_display(window, cx);
        ws._bounds_sub = Some(cx.observe_window_bounds(window, |ws, window, cx| {
            ws.bounds = window.window_bounds();
            ws.note_display(window, cx);
        }));
        // What had the keyboard is gone (the files of a pane that closed, a
        // hidden sidebar): the active pane gets it.
        ws._focus_lost_sub = Some(cx.on_focus_lost(window, |_, window, cx| {
            cx.defer_in(window, |ws, window, cx| {
                ws.focus_active(window, cx);
                cx.notify();
            });
        }));
        let dark_now = matches!(
            window.appearance(),
            WindowAppearance::Dark | WindowAppearance::VibrantDark
        );
        if crate::settings::set_system_dark(dark_now) {
            cx.refresh_windows();
        }
        ws._appearance_sub = Some(cx.observe_window_appearance(window, |_, window, cx| {
            let dark = matches!(
                window.appearance(),
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            );
            if crate::settings::set_system_dark(dark) {
                cx.refresh_windows();
            }
        }));
        let this = cx.entity();
        ws.sidebar = Some(cx.new(|cx| crate::sidebar::Sidebar::new(this.downgrade(), window, cx)));
        let from_layout = matches!(&initial, Initial::Layout(_));
        match initial {
            Initial::Default => ws.open_tab(Launch::local(), window, cx),
            Initial::Saved(saved) | Initial::Layout(saved) => {
                ws.show_sidebar = saved.show_sidebar;
                // Read once for all the panes of the window.
                let store = Store::load().ok();
                for tab in saved.tabs {
                    let root = ws.restore_pane(tab.root, from_layout, store.as_ref(), window, cx);
                    let first = {
                        let mut v = Vec::new();
                        root.leaves(&mut v);
                        v.first().cloned()
                    };
                    ws.tabs.push(Tab {
                        broadcast: None,
                        root,
                        last_focused: first,
                        zoomed: None,
                        title: tab.title,
                        color: tab.color.map(|[r, g, b]| Rgb { r, g, b }),
                    });
                }
                // Profiles deleted since the session was saved.
                if let Some(store) = &store {
                    ws.sync_pane_gateways(store, cx);
                }
                if ws.tabs.is_empty() {
                    ws.open_tab(Launch::local(), window, cx);
                }
                ws.active = saved.active.min(ws.tabs.len() - 1);
                ws.focus_active(window, cx);
            }
            Initial::Tabs(tabs, colors) => {
                for tab in &tabs {
                    for term in tab.leaves() {
                        ws.watch_terminal(&term, window, cx);
                    }
                }
                ws.colors = colors;
                ws.tabs = tabs;
                ws.active = 0;
                ws.focus_active(window, cx);
            }
        }
        ws
    }

    /// Where the window is, for the saved session. The UUID is asked for only
    /// when the display changes: this runs on every step of a drag.
    fn note_display(&mut self, window: &Window, cx: &App) {
        let Some(display) = window.display(cx) else { return };
        if self.display.as_ref().is_none_or(|(id, _)| *id != display.id()) {
            self.display = Some((display.id(), display_uuid(display.as_ref())));
        }
    }

    /// A saved pane and what hangs from it, as live panes. `store`: the
    /// catalogue as it is now (`None` if it can't be read).
    fn restore_pane(
        &mut self,
        p: SavedPane,
        from_layout: bool,
        store: Option<&Store>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Pane {
        match p {
            SavedPane::Leaf {
                title,
                // Older sessions saved a color for every pane, chosen or not:
                // the profile knows which.
                color: _,
                mut launch,
                script,
                script_revision,
                terminal,
                snapshot,
                profile,
            } => {
                // Restoring an Unraid console must not power on its VM
                // or container without the user's confirmation.
                if let Launch::Unraid(t) = &mut launch {
                    t.auto_start = false;
                }
                // Refresh persisted gateway snapshots against the current Store so edits or
                // deletions take effect on session restore (fail-closed if deleted), with the
                // gateways it is reached through.
                // Compare against the original route too: refreshing the gateway
                // can change the destination without changing the profile.
                let saved_route = (!from_layout && (script_revision.is_some() || !script.is_empty()))
                    .then(|| crate::route::route(&launch));
                if !from_layout {
                    refresh_gateway_from(&mut launch, store);
                }
                let saved_profile = profile
                    .as_ref()
                    .and_then(|id| store?.profiles.iter().find(|p| &p.id == id));
                let script = if from_layout {
                    script
                } else {
                    saved_profile
                        .filter(|p| {
                            let unchanged = script_revision.as_ref().map_or_else(
                                || p.login_script == script,
                                |rev| *rev == crate::route::fingerprint(&p.login_script),
                            );
                            unchanged
                                && !p.login_script.is_empty()
                                && saved_route.as_ref().is_some_and(|r| *r == crate::route::route(&launch))
                                && store.is_some_and(|s| {
                                    crate::route::route(&s.launch(p, &crate::ssh_config::SshConfig::load_default()))
                                        == crate::route::route(&launch)
                                })
                        })
                        .map(|p| p.login_script.clone())
                        .unwrap_or_default()
                };
                let color = saved_profile.and_then(|p| p.color.as_deref()).map(color_by_name);
                let excluded = crate::settings::get().disable_history
                    || terminal.exclude_history
                    || saved_profile.is_some_and(|p| p.terminal.exclude_history);
                let snap_bytes = snapshot
                    .as_deref()
                    .filter(|_| !excluded)
                    .and_then(crate::state::read_snapshot);
                // A local tab without its own shell starts the current default
                // shell: a saved title that is just the old shell's name would lie.
                let title = match &launch {
                    Launch::Local(o)
                        if o.shell.as_deref().is_none_or(|s| s.trim().is_empty())
                            && !title.contains('/')
                            && crate::profiles::is_login_shell_bin(&title) =>
                    {
                        None
                    }
                    _ => Some(title),
                };
                let term = self.make_terminal_with_snapshot(
                    launch,
                    title,
                    color,
                    crate::session::TabSetup {
                        script,
                        terminal,
                        profile_id: profile,
                    },
                    snap_bytes.as_deref(),
                    window,
                    cx,
                );
                if let Some(id) = snapshot.filter(|_| snap_bytes.is_some()) {
                    cx.default_global::<Snapshots>().0.insert(term.entity_id(), id);
                }
                Pane::Leaf(term)
            }
            SavedPane::Split { row, ratio, a, b } => Pane::Split {
                id: next_split_id(),
                axis: if row { Axis::Row } else { Axis::Column },
                ratio: if ratio.is_finite() { ratio.clamp(0.1, 0.9) } else { 0.5 },
                a: Box::new(self.restore_pane(*a, from_layout, store, window, cx)),
                b: Box::new(self.restore_pane(*b, from_layout, store, window, cx)),
            },
        }
    }

    /// This window as saved state.
    fn saved(&self, history: &mut History, cx: &App) -> SavedWindow {
        fn pane(p: &Pane, colors: &HashMap<EntityId, Rgb>, history: &mut History, cx: &App) -> Option<SavedPane> {
            match p {
                Pane::Leaf(term) => {
                    let v = term.read(cx);
                    if v.session().transient {
                        return None;
                    }
                    let mut launch = v.session().launch.clone().unwrap_or_else(Launch::local);
                    // Local shells come back in the directory they were in.
                    if let Launch::Local(opts) = &mut launch
                        && let Some(cwd) = v.local_cwd()
                    {
                        opts.cwd = Some(cwd);
                    }
                    let is_remote_or_browser = v.session().remote.as_ref().is_some_and(|r| r.is_active())
                        || matches!(
                            launch,
                            Launch::Vnc(_)
                                | Launch::Rdp(_)
                                | Launch::Proxmox(crate::proxmox::ProxmoxTarget {
                                    mode: crate::proxmox::ProxmoxMode::Server,
                                    ..
                                })
                                | Launch::Proxmox(crate::proxmox::ProxmoxTarget {
                                    console: crate::proxmox::ConsoleKind::Novnc,
                                    ..
                                })
                                | Launch::Unraid(crate::nas::NasTarget {
                                    mode: crate::nas::NasMode::Server,
                                    ..
                                })
                                | Launch::Unraid(crate::nas::NasTarget {
                                    console: crate::nas::ConsoleKind::Vnc
                                        | crate::nas::ConsoleKind::Spice
                                        | crate::nas::ConsoleKind::Logs,
                                    ..
                                })
                                | Launch::TrueNas(crate::nas::NasTarget {
                                    mode: crate::nas::NasMode::Server,
                                    ..
                                })
                                | Launch::TrueNas(crate::nas::NasTarget {
                                    console: crate::nas::ConsoleKind::Vnc | crate::nas::ConsoleKind::Spice,
                                    ..
                                })
                        );
                    let keep_history = !is_remote_or_browser && !v.session().terminal.exclude_history;
                    let snapshot = keep_history
                        .then(|| history.snapshot(term.entity_id(), || v.session().encode_snapshot()))
                        .flatten();
                    // Not read back (see `restore_pane`), but the file format has it.
                    let c = colors.get(&term.entity_id()).copied().unwrap_or(theme().muted);
                    Some(SavedPane::Leaf {
                        title: v.title.to_string(),
                        color: [c.r, c.g, c.b],
                        launch,
                        script: v.session().script.clone(),
                        script_revision: None,
                        terminal: v.session().terminal.clone(),
                        snapshot,
                        profile: v.session().profile_id.clone(),
                    })
                }
                Pane::Split { axis, ratio, a, b, .. } => {
                    match (pane(a, colors, history, cx), pane(b, colors, history, cx)) {
                        (Some(a), Some(b)) => Some(SavedPane::Split {
                            row: *axis == Axis::Row,
                            ratio: *ratio,
                            a: Box::new(a),
                            b: Box::new(b),
                        }),
                        (Some(only), None) | (None, Some(only)) => Some(only),
                        (None, None) => None,
                    }
                }
            }
        }
        let (b, maximized) = match self.bounds {
            WindowBounds::Windowed(b) => (b, false),
            WindowBounds::Maximized(b) | WindowBounds::Fullscreen(b) => (b, true),
        };
        let mut tabs = Vec::new();
        let mut active = 0;
        for (i, t) in self.tabs.iter().enumerate() {
            if let Some(root) = pane(&t.root, &self.colors, history, cx) {
                if i == self.active {
                    active = tabs.len();
                }
                tabs.push(SavedTab {
                    title: t.title.clone(),
                    color: t.color.map(|c| [c.r, c.g, c.b]),
                    root,
                });
            }
        }
        SavedWindow {
            bounds: Some([
                f32::from(b.origin.x),
                f32::from(b.origin.y),
                f32::from(b.size.width),
                f32::from(b.size.height),
            ]),
            maximized,
            display: self.display.as_ref().and_then(|(_, uuid)| uuid.clone()),
            show_sidebar: self.show_sidebar,
            active,
            tabs,
        }
    }

    fn make_terminal(
        &mut self,
        launch: Launch,
        title: Option<String>,
        color: Option<Rgb>,
        setup: crate::session::TabSetup,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<TerminalView> {
        self.make_terminal_with_snapshot(launch, title, color, setup, None, window, cx)
    }

    #[allow(clippy::too_many_arguments)]
    fn make_terminal_with_snapshot(
        &mut self,
        launch: Launch,
        title: Option<String>,
        color: Option<Rgb>,
        setup: crate::session::TabSetup,
        snapshot: Option<&[u8]>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<TerminalView> {
        let size = GridSize { cols: 80, rows: 24 };
        let title = title.unwrap_or_else(|| launch.default_title());
        let session = match &launch {
            Launch::Local(opts) => Session::local_shell_with_snapshot(size, opts, snapshot).unwrap_or_else(|e| {
                // Bad shell path etc.: fall back to the login shell, telling why.
                match Session::local_shell_with_snapshot(size, &Default::default(), snapshot) {
                    Ok(s) => {
                        let msg = tr!("Couldn't start the connection's shell: {e}", e = e);
                        s.write_to_screen(format!("\x1b[31m{msg}\x1b[0m\r\n"));
                        s
                    }
                    // Not even the default shell starts (no PTYs left, say):
                    // show why in the tab instead of bringing the app down.
                    Err(e2) => Session::failed(
                        size,
                        format!(
                            "\x1b[31m{}\r\n{}\x1b[0m\r\n\x1b[2m{}\x1b[0m\r\n",
                            tr!("Couldn't start the connection's shell: {e}", e = e),
                            tr!("Nor the default shell: {e2}", e2 = e2),
                            tr!("Press a key to close."),
                        ),
                    ),
                }
            }),
            // The snapshot goes in before the connection starts printing, so
            // "Connecting…" and the first output land below the old history.
            Launch::Ssh(target) => crate::ssh::connect_session_with_snapshot(target.clone(), snapshot),
            Launch::Telnet {
                host,
                port,
                options,
                gateway,
            } => crate::telnet::connect_session_with_snapshot(
                host.clone(),
                *port,
                options.clone(),
                gateway.clone(),
                snapshot,
            ),
            Launch::Serial { device, baud, options } => {
                crate::serial::connect_session_with_snapshot(device.clone(), *baud, options.clone(), snapshot)
            }
            Launch::Vnc(t) => crate::vnc_client::connect_session(t.clone()),
            Launch::Rdp(t) => crate::rdp_client::connect_session(t.clone()),
            Launch::Proxmox(t) => crate::proxmox::connect_session_with_snapshot(t.clone(), snapshot),
            Launch::TrueNas(t) => {
                crate::nas::connect_session_with_snapshot(crate::nas::Nas::TrueNas, t.clone(), snapshot)
            }
            Launch::Unraid(t) => {
                crate::nas::connect_session_with_snapshot(crate::nas::Nas::Unraid, t.clone(), snapshot)
            }
        };
        self.add_terminal(session, title, color, setup, window, cx)
    }

    /// The pane of an already started session.
    fn add_terminal(
        &mut self,
        mut session: Session,
        title: String,
        color: Option<Rgb>,
        setup: crate::session::TabSetup,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Entity<TerminalView> {
        session.profile_id = setup.profile_id;
        // The log first: it picks up what was printed before the script takes it.
        session.set_terminal(setup.terminal, &title);
        let protected = setup.script.iter().any(|s| s.secret.is_some());
        if protected {
            session.script = setup.script;
        } else {
            session.set_login_script(setup.script);
        }
        let term = cx.new(|cx| TerminalView::new(session, title, window, cx));
        if protected {
            let session = term.read(cx).session();
            let (id, launch, steps) = (
                session.profile_id.clone(),
                session.launch.clone(),
                session.script.clone(),
            );
            let weak = term.downgrade();
            let connection = session.link.connection();
            let writes = session.activity().1;
            let replies = cx.background_executor().spawn(async move {
                match (id, launch) {
                    (Some(id), Some(launch)) => crate::script::unlock(&id, &launch, &steps),
                    _ => Err(tr!("The connection no longer exists.").to_owned()),
                }
            });
            cx.spawn(async move |_, cx| {
                let result = replies.await;
                let _ = weak.update(cx, |v, cx| {
                    let session = v.session_mut();
                    let references = session.script.clone();
                    match result {
                        // A Keychain prompt may have been open while the user
                        // signed in manually. Never answer the old prompt then.
                        Ok(run) if session.link.connection() == connection && session.activity().1 == writes => {
                            session.set_login_script(run);
                        }
                        Ok(_) => session.set_login_script(vec![]),
                        Err(e) => {
                            session.set_login_script(vec![]);
                            session.write_to_screen(format!("\r\n{}\r\n", tr!("Login script: {e}", e = e)));
                        }
                    }
                    session.script = references;
                    cx.notify();
                });
            })
            .detach();
        }
        if let Some(color) = color {
            self.colors.insert(term.entity_id(), color);
        }
        self.watch_terminal(&term, window, cx);
        term
    }

    fn watch_terminal(&mut self, term: &Entity<TerminalView>, window: &mut Window, cx: &mut Context<Self>) {
        term.update(cx, |v, cx| v.rebind_window(window, cx));
        let sub = cx.subscribe_in(term, window, |ws, term, ev, window, cx| match ev {
            TerminalEvent::TitleChanged | TerminalEvent::ProgressChanged => cx.notify(),
            TerminalEvent::Exited => ws.close_pane(term.entity_id(), window, cx),
            TerminalEvent::OpenLaunch {
                launch,
                title,
                in_split,
            } => {
                if *in_split {
                    ws.open_in_split(
                        launch.as_ref().clone(),
                        title.clone(),
                        None,
                        Default::default(),
                        window,
                        cx,
                    );
                } else {
                    ws.open_tab_with(
                        launch.as_ref().clone(),
                        title.clone(),
                        None,
                        Default::default(),
                        window,
                        cx,
                    );
                }
            }
            TerminalEvent::ProfilesChanged => ws.profiles_changed(cx),
            TerminalEvent::StatusChanged => cx.notify(),
            TerminalEvent::EditProfile => {
                let Some(id) = term.read(cx).session().profile_id.clone() else {
                    return;
                };
                match Store::load() {
                    Ok(store) => {
                        if let Some(p) = store.profiles.into_iter().find(|p| p.id == id) {
                            ws.edit_profile(p, true, window, cx);
                        } else {
                            // Deleted behind our back: say so, and stop offering it.
                            term.update(cx, |v, cx| {
                                v.set_profile_missing(true);
                                cx.notify();
                            });
                            let name = term.read(cx).origin().to_string();
                            // Info only: nothing to do with the answer.
                            drop(window.prompt(
                                PromptLevel::Warning,
                                &tr!("The connection “{}” no longer exists.", name),
                                None,
                                &[tr!("OK")],
                                cx,
                            ));
                        }
                    }
                    Err(e) => eprintln!("cefiro-terminal: could not read the profiles: {e}"),
                }
            }
        });
        // A click (or anything else) that focuses a pane makes it its tab's
        // pane to come back to, which the status bar and the sidebar follow.
        let id = term.entity_id();
        let focus = term.read(cx).focus_handle(cx);
        let focus_sub = cx.on_focus_in(&focus, window, move |ws, _, cx| {
            ws.note_focused(id);
            cx.notify();
        });
        self.subs.insert(id, [sub, focus_sub]);
    }

    /// Pane `id` got the keyboard focus: remember it in its tab.
    fn note_focused(&mut self, id: EntityId) {
        for tab in &mut self.tabs {
            if let Some(term) = tab.leaves().into_iter().find(|l| l.entity_id() == id) {
                tab.last_focused = Some(term);
                return;
            }
        }
    }

    /// The pane `id`, in whichever tab of this window.
    fn find_pane(&self, id: EntityId) -> Option<Entity<TerminalView>> {
        self.tabs.iter().flat_map(|t| t.leaves()).find(|l| l.entity_id() == id)
    }

    /// Give `term` the keyboard. An open sheet keeps it: whatever opens or
    /// closes behind waits until that closes ([`Self::close_modal`]).
    fn focus_term(&self, term: &Entity<TerminalView>, window: &mut Window, cx: &App) {
        if self.modal.is_none() {
            window.focus(&term.read(cx).focus_handle(cx));
        }
    }

    /// Give pane `id` of the active tab the keyboard focus.
    fn focus_pane(&mut self, id: EntityId, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        let Some(term) = tab.leaves().into_iter().find(|l| l.entity_id() == id) else {
            return;
        };
        tab.last_focused = Some(term.clone());
        self.focus_term(&term, window, cx);
        cx.notify();
    }

    /// A new local shell in the focused shell's directory.
    fn local_here(&self, window: &Window, cx: &App) -> Launch {
        let mut opts = LocalOpts::default();
        if let Some(term) = self.focused_terminal(window, cx) {
            let v = term.read(cx);
            if let Some(Launch::Local(o)) = &v.session().launch {
                opts = o.clone();
            }
            opts.cwd = v.local_cwd().or(opts.cwd);
        }
        Launch::Local(opts)
    }

    pub fn open_tab(&mut self, launch: Launch, window: &mut Window, cx: &mut Context<Self>) {
        self.open_tab_with(launch, None, None, Default::default(), window, cx);
    }

    /// A local profile set to start where the focused shell is.
    fn inherit_cwd(&self, launch: &mut Launch, window: &Window, cx: &App) {
        if let Launch::Local(o) = launch
            && o.inherit_cwd
            && let Some(dir) = self.focused_terminal(window, cx).and_then(|t| t.read(cx).local_cwd())
        {
            o.cwd = Some(dir);
        }
    }

    pub fn open_profile(&mut self, p: &Profile, window: &mut Window, cx: &mut Context<Self>) {
        let (p, launch) = match crate::profiles::launch_of(p) {
            Ok(v) => v,
            Err(e) => {
                let _answer = window.prompt(
                    PromptLevel::Warning,
                    tr!("Can't open the connection"),
                    Some(&e),
                    &[tr!("OK")],
                    cx,
                );
                return;
            }
        };
        self.open_profile_launch(&p, launch, window, cx);
    }

    /// Open `launch`, what profile `p` starts, in a new tab.
    fn open_profile_launch(&mut self, p: &Profile, mut launch: Launch, window: &mut Window, cx: &mut Context<Self>) {
        self.inherit_cwd(&mut launch, window, cx);
        let color = p.color.as_deref().map(color_by_name);
        self.open_tab_with(launch, Some(p.name.clone()), color, p.setup(), window, cx);
    }

    pub fn open_in_split(
        &mut self,
        launch: Launch,
        title: Option<String>,
        color: Option<Rgb>,
        setup: crate::session::TabSetup,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(current) = self.focused_terminal(window, cx) else {
            self.open_tab_with(launch, title, color, setup, window, cx);
            return;
        };
        let new = self.make_terminal(launch, title, color, setup, window, cx);
        let tab = &mut self.tabs[self.active];
        // A pane left outside every tab could be neither seen nor closed.
        if !tab.root.split(current.entity_id(), Axis::Row, new.clone()) {
            self.push_tab(new, window, cx);
            return;
        }
        tab.broadcast = None;
        tab.zoomed = None;
        tab.last_focused = Some(new.clone());
        self.focus_term(&new, window, cx);
        self.changed(cx);
    }

    pub fn open_profile_in_split(&mut self, p: &Profile, window: &mut Window, cx: &mut Context<Self>) {
        let (p, mut launch) = match crate::profiles::launch_of(p) {
            Ok(v) => v,
            Err(e) => {
                let _answer = window.prompt(
                    PromptLevel::Warning,
                    tr!("Can't open the connection"),
                    Some(&e),
                    &[tr!("OK")],
                    cx,
                );
                return;
            }
        };
        self.inherit_cwd(&mut launch, window, cx);
        let color = p.color.as_deref().map(color_by_name);
        self.open_in_split(launch, Some(p.name.clone()), color, p.setup(), window, cx);
    }

    fn open_tab_with(
        &mut self,
        launch: Launch,
        title: Option<String>,
        color: Option<Rgb>,
        setup: crate::session::TabSetup,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let term = self.make_terminal(launch, title, color, setup, window, cx);
        self.push_tab(term, window, cx);
    }

    fn push_tab(&mut self, term: Entity<TerminalView>, window: &mut Window, cx: &mut Context<Self>) {
        self.focus_term(&term, window, cx);
        self.tabs.push(Tab {
            broadcast: None,
            root: Pane::Leaf(term.clone()),
            last_focused: Some(term),
            zoomed: None,
            title: None,
            color: None,
        });
        self.active = self.tabs.len() - 1;
        self.changed(cx);
    }

    /// Layout changed: repaint and remember it.
    fn changed(&mut self, cx: &mut Context<Self>) {
        self.tab_click = None;
        self.tab_scroll.scroll_to_item(self.active);
        cx.notify();
        save_session_later(cx);
    }

    /// The second click of a double-click on the tab bar: renames the tab
    /// the first click hit (see `tab_click`). False if the first click hit
    /// no tab.
    fn second_tab_click(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        match self.tab_click.take().filter(|&t| t < self.tabs.len()) {
            Some(t) => {
                self.rename_tab(t, window, cx);
                true
            }
            None => false,
        }
    }

    // ---- profiles, groups and modals ----

    /// Keep a live pane's actual route. Edits affect future connections.
    fn sync_pane_gateways(&mut self, store: &Store, cx: &mut Context<Self>) {
        let mut leaves = Vec::new();
        for tab in &self.tabs {
            leaves.clear();
            tab.root.leaves(&mut leaves);
            for term in &leaves {
                term.update(cx, |tv, cx| {
                    if let Some(p) = store
                        .profiles
                        .iter()
                        .find(|p| Some(&p.id) == tv.session().profile_id.as_ref())
                    {
                        tv.session_mut().terminal.exclude_history = p.terminal.exclude_history;
                    }
                    let gone = profile_gone(tv.session().profile_id.as_deref(), store);
                    if tv.set_profile_missing(gone) {
                        cx.notify();
                    }
                });
            }
        }
    }

    /// Reload each sidebar and synchronize retention and profile availability.
    pub fn profiles_changed(&mut self, cx: &mut Context<Self>) {
        // A failed read (e.g. another window saving right now) must not turn
        // every open tab's gateway into a missing one: keep the snapshots.
        let latest = Store::load().ok().map(Rc::new);
        if let Some(store) = &latest {
            self.sync_pane_gateways(store, cx);
        }
        let me = cx.entity_id();
        // Deferred: this is often reached from inside a sidebar handler, where
        // the sidebar entity is already leased and a nested update would panic.
        if let Some(sb) = self.sidebar.clone() {
            cx.defer(move |cx| {
                sb.update(cx, |sb, cx| {
                    sb.reload(cx);
                    cx.notify();
                });
            });
        }
        for ws in workspaces(cx).into_iter().filter(|w| w.entity_id() != me) {
            let latest = latest.clone();
            cx.defer(move |cx| {
                ws.update(cx, |ws, cx| {
                    if let Some(store) = &latest {
                        ws.sync_pane_gateways(store, cx);
                    }
                    if let Some(sb) = &ws.sidebar {
                        sb.update(cx, |sb, cx| {
                            sb.reload(cx);
                            cx.notify();
                        });
                    }
                    cx.notify();
                })
            });
        }
        cx.notify();
    }

    pub fn open_modal(&mut self, view: AnyView, cx: &mut Context<Self>) {
        self.modal = Some(view);
        self.popup = None;
        cx.notify();
    }

    pub fn close_modal(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.modal.take().is_some() {
            self.focus_active(window, cx);
            cx.notify();
            // Deferred: whoever closed it may open another sheet right away
            // (then the pending one waits for that one too).
            if self.pending_sheet.is_some() || !self.pending_gateways.is_empty() {
                cx.defer_in(window, |ws, window, cx| {
                    if ws.modal.is_none() {
                        for id in std::mem::take(&mut ws.pending_gateways) {
                            ws.connect_gateway(&id, window, cx);
                        }
                    }
                    match ws.pending_sheet {
                        Some(PendingSheet::Update) => ws.open_update_sheet(window, cx),
                        Some(PendingSheet::UpdatesPage) => ws.open_updates_page(window, cx),
                        None => {}
                    }
                });
            }
        }
    }

    pub fn edit_profile(&mut self, p: Profile, existing: bool, window: &mut Window, cx: &mut Context<Self>) {
        let this = cx.entity().downgrade();
        let ed = cx.new(|cx| ProfileEditor::new(this, p, existing, window, cx));
        self.open_modal(ed.into(), cx);
    }

    pub fn group_dialog(
        &mut self,
        group: Option<Group>,
        default_parent: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let this = cx.entity().downgrade();
        let d = cx.new(|cx| GroupDialog::new(this, group, default_parent, window, cx));
        self.open_modal(d.into(), cx);
    }

    pub fn gateway_dialog(
        &mut self,
        gateway: Option<crate::gateway::Gateway>,
        folder: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let this = cx.entity().downgrade();
        let d = cx.new(|cx| crate::gateway_dialog::GatewayDialog::new(this, gateway, folder, window, cx));
        self.open_modal(d.into(), cx);
    }

    /// Gateways menu / sidebar: a tab that connects the VPN `id` (and asks for its OTP).
    pub fn connect_gateway(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        let Some(gw) = Store::load()
            .ok()
            .and_then(|s| s.gateways.into_iter().find(|g| g.id == id))
            .filter(|g| g.kind.in_vm())
        else {
            return;
        };
        let color = gw.color.as_deref().map(color_by_name);
        let title = format!("VPN {}", gw.name);
        let session = crate::vmd::console_session(gw);
        let term = self.add_terminal(session, title, color, Default::default(), window, cx);
        self.push_tab(term, window, cx);
    }

    /// Gateways › Connect, also dispatched after Settings › Restart VM for a
    /// VPN that asks something: [`Self::connect_gateway`] in place of a sheet
    /// that only shows things (Settings), or as soon as an open editor closes.
    pub fn request_gateway(&mut self, id: &str, window: &mut Window, cx: &mut Context<Self>) {
        if self.modal_replaceable() {
            self.close_modal(window, cx);
            self.connect_gateway(id, window, cx);
        } else if !self.pending_gateways.iter().any(|p| p == id) {
            self.pending_gateways.push(id.to_string());
        }
    }

    pub fn delete_gateway(&mut self, g: crate::gateway::Gateway, window: &mut Window, cx: &mut Context<Self>) {
        // What hangs from it moves up a level, and stops going out through it.
        let inside = Store::load()
            .map(|s| {
                s.profiles
                    .iter()
                    .filter(|p| p.group.as_deref() == Some(g.id.as_str()))
                    .count()
                    + s.groups
                        .iter()
                        .filter(|f| f.parent.as_deref() == Some(g.id.as_str()))
                        .count()
                    + s.gateways
                        .iter()
                        .filter(|x| x.group.as_deref() == Some(g.id.as_str()))
                        .count()
            })
            .unwrap_or(0);
        let usage = if inside > 0 {
            if inside == 1 {
                tr!("What it holds (1 item) moves up a level and stops going through it. ").to_string()
            } else {
                tr!(
                    "What it holds ({inside} items) moves up a level and stops going through it. ",
                    inside = inside
                )
            }
        } else {
            String::new()
        };
        let detail = if g.kind.in_vm() {
            tr!(
                "{usage}Its VPN disconnects and its configuration is removed from the Keychain.",
                usage = usage
            )
        } else {
            tr!("{usage}Open tabs stay connected.", usage = usage)
        };
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Delete the gateway “{}”?", g.name),
            Some(&detail),
            &[tr!("Delete gateway"), tr!("Cancel")],
            cx,
        );
        // Its editor, when asked from there: it keeps its edits until this is confirmed.
        let editor = self.modal.as_ref().map(|m| m.entity_id());
        cx.spawn_in(window, async move |ws, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = ws.update_in(cx, |ws, window, cx| {
                if editor.is_some() && ws.modal.as_ref().map(|m| m.entity_id()) == editor {
                    ws.close_modal(window, cx);
                }
                ws.edit_catalogue(
                    move || {
                        Store::edit_credentials(|s, changes| {
                            if g.kind.in_vm() {
                                crate::profiles::clear_vpn_credentials(&g.id, changes);
                            }
                            s.remove_gateway(&g.id);
                            Ok(())
                        })?;
                        // Only delete Keychain secrets, VPN tunnel and known_hosts once saved.
                        let _ = std::fs::remove_file(g.known_hosts_path());
                        if g.kind.in_vm() {
                            crate::vmd::disconnect(&g);
                        }
                        Ok(())
                    },
                    cx,
                );
            });
        })
        .detach();
    }

    pub fn open_settings(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.open_settings_tab(crate::settings_dialog::Tab::Appearance, window, cx);
    }

    pub fn open_settings_tab(&mut self, tab: crate::settings_dialog::Tab, window: &mut Window, cx: &mut Context<Self>) {
        let d = cx.new(|cx| crate::settings_dialog::SettingsDialog::new_on(tab, window, cx));
        self.open_modal(d.into(), cx);
    }

    /// Settings… (⌘,), from this window or from the menu bar with no window
    /// active (all minimized): never over an open sheet.
    pub fn settings_from_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.modal.is_none() {
            self.open_settings(window, cx);
        }
    }

    /// Gateways › VM Settings…, from either place too: in place of a sheet
    /// that only shows things, never of an editor with changes to lose.
    pub fn vm_settings_from_menu(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.modal_replaceable() {
            self.open_settings_tab(crate::settings_dialog::Tab::Gateways, window, cx);
        }
    }

    /// No sheet is open, or the open one only shows things (Settings, the
    /// VM's logs, session details, the Software update sheet): another may
    /// take its place. Not an editor, with changes to lose.
    fn modal_replaceable(&self) -> bool {
        use std::any::TypeId;
        self.modal.as_ref().is_none_or(|m| {
            [
                TypeId::of::<crate::settings_dialog::SettingsDialog>(),
                TypeId::of::<crate::logs_dialog::LogsDialog>(),
                TypeId::of::<crate::session_details::SessionDetails>(),
                TypeId::of::<crate::update_dialog::UpdateDialog>(),
            ]
            .contains(&m.entity_type())
        })
    }

    /// The Software update sheet. It takes the place of a sheet that only
    /// shows things, never of an editor with changes to lose: then it opens
    /// as soon as that editor closes ([`Self::close_modal`]). Already open,
    /// it stays as it is.
    pub fn open_update_sheet(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.pending_sheet = None;
        let current = self.modal.as_ref().map(|m| m.entity_type());
        if current == Some(std::any::TypeId::of::<crate::update_dialog::UpdateDialog>()) {
            return;
        }
        if self.modal_replaceable() {
            let d = crate::update_dialog::build(window, cx);
            self.open_modal(d.into(), cx);
        } else {
            self.pending_sheet = Some(PendingSheet::Update);
        }
    }

    /// Settings › Updates, for Cefiro Terminal › Check for Updates…: open Settings
    /// moves to that page; otherwise Settings opens on it in place of a
    /// sheet that only shows things, or as soon as an open editor closes.
    pub fn open_updates_page(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        use crate::settings_dialog::{SettingsDialog, Tab};
        self.pending_sheet = None;
        if let Some(d) = self.modal.clone().and_then(|m| m.downcast::<SettingsDialog>().ok()) {
            d.update(cx, |d, cx| d.show_tab(Tab::Updates, cx));
        } else if self.modal_replaceable() {
            self.open_settings_tab(Tab::Updates, window, cx);
        } else {
            self.pending_sheet = Some(PendingSheet::UpdatesPage);
        }
    }

    pub fn new_connection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let p = Profile::new_ssh(None, "");
        self.edit_profile(p, false, window, cx);
    }

    pub fn new_local_profile(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let p = Profile::new_local(None);
        self.edit_profile(p, false, window, cx);
    }

    pub fn duplicate_profile(&mut self, p: Profile, cx: &mut Context<Self>) {
        let name = tr!("{} (copy)", p.name);
        self.edit_catalogue(
            move || {
                Store::duplicate_profile(&p, name)
                    .map_err(|e| tr!("Couldn't duplicate the connection: {e}", e = e).to_string())
            },
            cx,
        );
    }

    /// Run a change to the catalogue off the interface thread (it is written
    /// durably, and the Keychain may ask), then refresh the sidebar or show
    /// there why it failed.
    fn edit_catalogue(&mut self, job: impl FnOnce() -> Result<(), String> + Send + 'static, cx: &mut Context<Self>) {
        let job = cx.background_executor().spawn(async move { job() });
        cx.spawn(async move |ws, cx| {
            let res = job.await;
            let _ = ws.update(cx, |ws, cx| match res {
                Ok(()) => ws.profiles_changed(cx),
                Err(e) => {
                    if let Some(sb) = &ws.sidebar {
                        sb.update(cx, |sb, cx| sb.show_error(e, cx));
                    }
                }
            });
        })
        .detach();
    }

    pub fn delete_profile(&mut self, p: Profile, window: &mut Window, cx: &mut Context<Self>) {
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Delete the connection “{}”?", p.name),
            Some(&Store::delete_detail(&p.id)),
            &[tr!("Delete connection"), tr!("Cancel")],
            cx,
        );
        cx.spawn(async move |ws, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = ws.update(cx, |ws, cx| {
                ws.edit_catalogue(move || Store::delete_profile(&p.id), cx);
            });
        })
        .detach();
    }

    pub fn delete_group(&mut self, g: Group, window: &mut Window, cx: &mut Context<Self>) {
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Delete the folder “{}”?", g.name),
            Some(tr!(
                "Its connections and subfolders aren't deleted: they move to the parent folder."
            )),
            &[tr!("Delete folder"), tr!("Cancel")],
            cx,
        );
        cx.spawn(async move |ws, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = ws.update(cx, |ws, cx| {
                ws.edit_catalogue(
                    move || {
                        Store::edit(|s| {
                            s.remove_group(&g.id);
                            Ok(())
                        })
                    },
                    cx,
                );
            });
        })
        .detach();
    }

    // ---- tabs and panes ----

    /// The terminal that currently has keyboard focus (in the active tab),
    /// its search box or dashboard included; else the one focused last.
    pub fn focused_terminal(&self, window: &Window, cx: &App) -> Option<Entity<TerminalView>> {
        let tab = self.tabs.get(self.active)?;
        let leaves = tab.leaves();
        leaves
            .iter()
            .find(|t| t.read(cx).focus_handle(cx).contains_focused(window, cx))
            .cloned()
            .or_else(|| tab.last_focused.clone().filter(|l| leaves.contains(l)))
            .or_else(|| leaves.first().cloned())
    }

    /// The sessions open in this window, per origin (see [`session_origin`]),
    /// with the worst link of each and the origin of the focused pane.
    pub fn open_sessions(&self, window: &Window, cx: &App) -> OpenSessions {
        let mut out = OpenSessions::default();
        for tab in &self.tabs {
            for term in tab.leaves() {
                let Some(origin) = pane_origin(&term, cx) else { continue };
                let link = SessionLink::from(term.read(cx).pane_link());
                let e = out.open.entry(origin).or_insert((0, link));
                e.0 += 1;
                e.1 = e.1.max(link);
            }
        }
        out.active = self.focused_terminal(window, cx).and_then(|t| pane_origin(&t, cx));
        out
    }

    /// Show a pane of `origin`: switch to its tab and focus it (the focused
    /// pane if it is one already, else the first in tab order, preferring
    /// the active tab and each tab's last focused pane). False if this window
    /// has none.
    pub fn focus_origin(&mut self, origin: &SessionOrigin, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let matches = |t: &Entity<TerminalView>, cx: &App| pane_origin(t, cx).as_ref() == Some(origin);
        let focused = self.focused_terminal(window, cx).filter(|t| matches(t, cx));
        let order = std::iter::once(self.active).chain((0..self.tabs.len()).filter(|i| *i != self.active));
        let mut found = focused.map(|t| (self.active, t));
        for i in order {
            if found.is_some() {
                break;
            }
            let Some(tab) = self.tabs.get(i) else { continue };
            let leaves = tab.leaves();
            found = tab
                .last_focused
                .clone()
                .filter(|l| leaves.contains(l) && matches(l, cx))
                .or_else(|| leaves.into_iter().find(|l| matches(l, cx)))
                .map(|t| (i, t));
        }
        let Some((i, term)) = found else { return false };
        if i != self.active {
            self.switch_tab(i, window, cx);
        }
        let tab = &mut self.tabs[i];
        if tab.zoomed.is_some_and(|z| z != term.entity_id()) {
            tab.zoomed = None;
        }
        tab.last_focused = Some(term.clone());
        self.focus_term(&term, window, cx);
        self.changed(cx);
        true
    }

    /// Hand the open sessions to the sidebar when they changed. Runs on every
    /// render (and every second), so the sidebar follows tabs, panes, focus
    /// and links without a notify loop: it only hears about real changes.
    fn sync_open_sessions(&mut self, window: &Window, cx: &mut Context<Self>) {
        let next = self.open_sessions(window, cx);
        if next == self.open_sessions_sent {
            return;
        }
        self.open_sessions_sent = next.clone();
        if let Some(sb) = self.sidebar.clone() {
            // Deferred: this runs while rendering, or inside handlers that
            // may hold the sidebar.
            cx.defer(move |cx| sb.update(cx, |sb, cx| sb.set_open_sessions(next, cx)));
        }
    }

    fn split(&mut self, axis: Axis, window: &mut Window, cx: &mut Context<Self>) {
        let Some(current) = self.focused_terminal(window, cx) else {
            return;
        };
        // A split of an SSH pane opens another connection to the same host;
        // a local one starts in the same directory.
        let mut launch = current.read(cx).session().launch.clone().unwrap_or_else(Launch::local);
        if let Launch::Local(opts) = &mut launch {
            opts.cwd = current.read(cx).local_cwd().or(opts.cwd.take());
        }
        refresh_gateway(&mut launch);
        let title = current.read(cx).title.to_string();
        let color = self.colors.get(&current.entity_id()).copied();
        let setup = current.read(cx).session().setup();
        let profile_missing = current.read(cx).profile_missing();
        let new = self.make_terminal(launch, Some(title), color, setup, window, cx);
        new.update(cx, |v, _| v.set_profile_missing(profile_missing));
        let tab = &mut self.tabs[self.active];
        if !tab.root.split(current.entity_id(), axis, new.clone()) {
            self.push_tab(new, window, cx);
            return;
        }
        tab.broadcast = None;
        tab.zoomed = None;
        tab.last_focused = Some(new.clone());
        self.focus_term(&new, window, cx);
        self.changed(cx);
    }

    fn forget_terminal(&mut self, id: EntityId) {
        self.colors.remove(&id);
        self.subs.remove(&id);
    }

    /// Why closing this pane would lose something (a live connection, or a
    /// program running in a local shell), for the close confirmation.
    fn busy_reason(term: &Entity<TerminalView>, cx: &App) -> Option<String> {
        use crate::session::{LINK_CONNECTING, LINK_UP};
        let v = term.read(cx);
        if v.exited {
            return None;
        }
        let s = v.session();
        let name = v.title.to_string();
        let reason = match &s.launch {
            Some(Launch::Local(_)) | None => s
                .busy_program()
                .map(|p| tr!("“{p}” is still running in “{name}”", p = p, name = name)),
            Some(Launch::Proxmox(crate::proxmox::ProxmoxTarget {
                mode: crate::proxmox::ProxmoxMode::Server,
                ..
            }))
            | Some(Launch::Unraid(crate::nas::NasTarget {
                mode: crate::nas::NasMode::Server,
                ..
            }))
            | Some(Launch::TrueNas(crate::nas::NasTarget {
                mode: crate::nas::NasMode::Server,
                ..
            })) => None,
            Some(Launch::Vnc(_) | Launch::Rdp(_)) => matches!(
                s.link.load(std::sync::atomic::Ordering::Relaxed),
                LINK_UP | LINK_CONNECTING
            )
            .then(|| tr!("remote desktop “{name}”", name = name)),
            Some(Launch::Proxmox(_) | Launch::TrueNas(_) | Launch::Unraid(_)) => matches!(
                s.link.load(std::sync::atomic::Ordering::Relaxed),
                LINK_UP | LINK_CONNECTING
            )
            .then(|| {
                if s.remote.as_ref().is_some_and(|r| r.is_active()) {
                    tr!("remote desktop “{name}”", name = name)
                } else {
                    tr!("connection “{name}”", name = name)
                }
            }),
            Some(_) => matches!(
                s.link.load(std::sync::atomic::Ordering::Relaxed),
                LINK_UP | LINK_CONNECTING
            )
            .then(|| tr!("connection “{name}”", name = name)),
        };
        reason.or_else(|| v.is_read_only().then(|| tr!("read-only pane “{name}”", name = name)))
    }

    fn busy_reasons<'a>(terms: impl IntoIterator<Item = &'a Entity<TerminalView>>, cx: &App) -> Vec<String> {
        terms.into_iter().filter_map(|t| Self::busy_reason(t, cx)).collect()
    }

    /// Everything in this window that closing it would interrupt.
    pub fn busy_in_window(&self, cx: &App) -> Vec<String> {
        let leaves: Vec<_> = self.tabs.iter().flat_map(|t| t.leaves()).collect();
        let mut reasons = Self::busy_reasons(&leaves, cx);
        for leaf in &leaves {
            let v = leaf.read(cx);
            if let Some(panel) = &v.sftp_panel {
                reasons.extend(panel.read(cx).busy_reasons());
            }
            if let Some(fw) = &v.session().forwards {
                let n = fw.active_count();
                if n > 0 {
                    reasons.push(match n {
                        1 => tr!("1 active port forward on “{}”", v.title),
                        n => tr!("{n} active port forwards on “{name}”", n = n, name = v.title),
                    });
                }
            }
        }
        if let Some(m) = &self.modal {
            if let Ok(ed) = m.clone().downcast::<ProfileEditor>()
                && ed.read(cx).is_dirty(cx)
            {
                reasons.push(tr!("unsaved connection editor changes").into());
            } else if let Ok(gd) = m.clone().downcast::<crate::gateway_dialog::GatewayDialog>()
                && gd.read(cx).is_dirty(cx)
            {
                reasons.push(tr!("unsaved gateway editor changes").into());
            } else if let Ok(sd) = m.clone().downcast::<crate::snippets_dialog::SnippetsDialog>()
                && sd.read(cx).is_dirty(cx)
            {
                reasons.push(tr!("unsaved snippet changes").into());
            }
        }
        reasons
    }

    /// Run `action` now, or after the user confirms when `reasons` is not
    /// empty (and confirmation is on in Ajustes).
    fn confirm_then(
        &mut self,
        what: &str,
        reasons: Vec<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
        action: impl FnOnce(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
    ) {
        if reasons.is_empty() || !crate::settings::get().confirm_close {
            action(self, window, cx);
            return;
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("{what}?", what = what),
            Some(&close_detail(&reasons)),
            &[tr!("Close"), tr!("Cancel")],
            cx,
        );
        cx.spawn_in(window, async move |ws, cx| {
            if answer.await == Ok(0) {
                let _ = ws.update_in(cx, |ws, window, cx| action(ws, window, cx));
            }
        })
        .detach();
    }

    /// ⌘W / «Cerrar panel»: asks first if something is still running there.
    pub fn request_close_pane(&mut self, id: EntityId, window: &mut Window, cx: &mut Context<Self>) {
        let term = self.tabs.iter().flat_map(|t| t.leaves()).find(|l| l.entity_id() == id);
        let reasons = term.map(|t| Self::busy_reasons([&t], cx)).unwrap_or_default();
        self.confirm_then(tr!("Close the pane"), reasons, window, cx, move |ws, window, cx| {
            ws.close_pane(id, window, cx)
        });
    }

    fn request_close_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(i) else { return };
        let reasons = Self::busy_reasons(&tab.leaves(), cx);
        // By identity: the index can change while the prompt is open.
        let key = tab.leaves().first().map(|l| l.entity_id());
        self.confirm_then(tr!("Close the tab"), reasons, window, cx, move |ws, window, cx| {
            if let Some(i) = ws.tab_index_of(key) {
                ws.close_tab(i, window, cx);
            }
        });
    }

    fn request_close_other_tabs(&mut self, keep: usize, right_only: bool, window: &mut Window, cx: &mut Context<Self>) {
        let leaves: Vec<_> = self
            .tabs
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != keep && (!right_only || *i > keep))
            .flat_map(|(_, t)| t.leaves())
            .collect();
        let reasons = Self::busy_reasons(&leaves, cx);
        let key = self
            .tabs
            .get(keep)
            .and_then(|t| t.leaves().first().map(|l| l.entity_id()));
        let what = if right_only {
            tr!("Close the tabs to the right")
        } else {
            tr!("Close the other tabs")
        };
        self.confirm_then(what, reasons, window, cx, move |ws, window, cx| {
            if let Some(keep) = ws.tab_index_of(key) {
                ws.close_other_tabs(keep, right_only, window, cx);
            }
        });
    }

    /// Notification targets are resolved on click, even after moving a tab.
    pub(crate) fn reveal_program(&mut self, pane: u64, window: &mut Window, cx: &mut Context<Self>) -> bool {
        let Some((i, id)) = self.tabs.iter().enumerate().find_map(|(i, tab)| {
            tab.leaves()
                .into_iter()
                .map(|l| l.entity_id())
                .find(|id| id.as_u64() == pane)
                .map(|id| (i, id))
        }) else {
            return false;
        };
        window.activate_window();
        if self.modal.is_none() {
            self.tabs[i].zoomed = None;
            self.switch_tab(i, window, cx);
            self.focus_pane(id, window, cx);
        }
        true
    }

    /// Index of the tab holding pane `id`.
    fn tab_index_of(&self, id: Option<EntityId>) -> Option<usize> {
        let panes = |t: &Tab| t.leaves().iter().map(Entity::entity_id).collect::<Vec<_>>();
        tab_holding(self.tabs.iter().map(panes), &id?)
    }

    /// What tab `i` is known by while something waits on it (its menu, a
    /// drag): its first pane, found again with [`Self::tab_index_of`]. The
    /// index changes when another tab closes by itself.
    fn tab_key(&self, i: usize) -> Option<EntityId> {
        self.tabs.get(i)?.leaves().first().map(Entity::entity_id)
    }

    /// Whether closing `terms` leaves the keyboard with nobody: one of them
    /// has it, or nothing does. A pane can close by itself while the user
    /// types somewhere else, and must not take the keyboard along.
    fn leaves_no_focus(&self, terms: &[Entity<TerminalView>], window: &Window, cx: &App) -> bool {
        window.focused(cx).is_none_or(|focus| {
            focus == self.focus
                || terms
                    .iter()
                    .any(|t| t.read(cx).focus_handle(cx).contains_focused(window, cx))
        })
    }

    pub fn close_pane(&mut self, id: EntityId, window: &mut Window, cx: &mut Context<Self>) {
        let Some((ti, term)) = self.tabs.iter().enumerate().find_map(|(i, t)| {
            let term = t.leaves().into_iter().find(|l| l.entity_id() == id)?;
            Some((i, term))
        }) else {
            return;
        };
        let refocus = self.leaves_no_focus(&[term], window, cx);
        self.forget_terminal(id);
        let tab = self.tabs.remove(ti);
        let last = tab.last_focused.clone();
        match tab.root.remove(id) {
            Some(root) => {
                let mut new = Tab {
                    broadcast: None,
                    root,
                    last_focused: last.filter(|l| l.entity_id() != id),
                    zoomed: tab.zoomed.filter(|&z| z != id),
                    title: tab.title,
                    color: tab.color,
                };
                if new.leaves().len() <= 1 {
                    new.zoomed = None;
                }
                if new.last_focused.is_none() {
                    new.last_focused = new.leaves().first().cloned();
                }
                self.tabs.insert(ti, new);
            }
            None => {
                if self.active > ti || (self.active == ti && self.active > 0 && self.active >= self.tabs.len()) {
                    self.active -= 1;
                }
            }
        }
        self.after_tab_removed(refocus, window, cx);
    }

    /// `refocus`: what closed had the keyboard ([`Self::leaves_no_focus`]).
    fn after_tab_removed(&mut self, refocus: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.tabs.is_empty() {
            // Keep the window open on the Welcome view instead of closing the app.
            self.active = 0;
            self.sftp_open = false;
            self.popup = None;
        } else {
            self.active = self.active.min(self.tabs.len() - 1);
        }
        if refocus {
            self.focus_active(window, cx);
        }
        self.changed(cx);
    }

    fn leaving_tab_has_focus(&self, i: usize, window: &Window, cx: &App) -> bool {
        let leaves = self.tabs.get(i).map(Tab::leaves).unwrap_or_default();
        self.leaves_no_focus(&leaves, window, cx)
    }

    /// Remove a whole tab without closing its terminals.
    fn take_tab(&mut self, i: usize) -> Option<(Tab, HashMap<EntityId, Rgb>)> {
        if i >= self.tabs.len() {
            return None;
        }
        let tab = self.tabs.remove(i);
        let mut colors = HashMap::new();
        for term in tab.leaves() {
            let id = term.entity_id();
            if let Some(c) = self.colors.get(&id) {
                colors.insert(id, *c);
            }
            self.forget_terminal(id);
        }
        if self.active > i || self.active >= self.tabs.len() {
            self.active = self.active.saturating_sub(1);
        }
        Some((tab, colors))
    }

    fn close_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let refocus = self.leaving_tab_has_focus(i, window, cx);
        if self.take_tab(i).is_some() {
            self.after_tab_removed(refocus, window, cx);
        }
    }

    fn close_other_tabs(&mut self, keep: usize, right_only: bool, window: &mut Window, cx: &mut Context<Self>) {
        let mut refocus = false;
        for i in (0..self.tabs.len()).rev() {
            if i != keep && (!right_only || i > keep) {
                refocus |= self.leaving_tab_has_focus(i, window, cx);
                self.take_tab(i);
            }
        }
        self.active = if right_only { keep } else { 0 }.min(self.tabs.len().saturating_sub(1));
        self.after_tab_removed(refocus, window, cx);
    }

    fn move_tab(&mut self, from: usize, to: usize, cx: &mut Context<Self>) {
        if from == to || from >= self.tabs.len() {
            return;
        }
        let active_tab = self.active;
        let tab = self.tabs.remove(from);
        let to = to.min(self.tabs.len());
        self.tabs.insert(to, tab);
        // Keep the same tab active.
        self.active = if active_tab == from {
            to
        } else if from < active_tab && to >= active_tab {
            active_tab - 1
        } else if from > active_tab && to <= active_tab {
            active_tab + 1
        } else {
            active_tab
        };
        self.changed(cx);
    }

    fn move_tab_to_new_window(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let refocus = self.leaving_tab_has_focus(i, window, cx);
        let Some((tab, colors)) = self.take_tab(i) else { return };
        let initial = Initial::Tabs(vec![tab], colors);
        cx.defer(move |cx| open_window(initial, cx));
        self.after_tab_removed(refocus, window, cx);
    }

    fn move_tab_to(&mut self, i: usize, target: Entity<Workspace>, window: &mut Window, cx: &mut Context<Self>) {
        if target.read(cx).window_handle.is_none() {
            return;
        }
        let refocus = self.leaving_tab_has_focus(i, window, cx);
        let Some((tab, colors)) = self.take_tab(i) else { return };
        cx.defer(move |cx| {
            let Some(handle) = target.read(cx).window_handle else {
                return;
            };
            let _ = handle.update(cx, |_, window, cx| {
                target.update(cx, |ws, cx| {
                    for term in tab.leaves() {
                        ws.watch_terminal(&term, window, cx);
                    }
                    ws.colors.extend(colors);
                    ws.tabs.push(tab);
                    ws.active = ws.tabs.len() - 1;
                    ws.focus_active(window, cx);
                    ws.changed(cx);
                });
                window.activate_window();
            });
        });
        self.after_tab_removed(refocus, window, cx);
    }

    fn duplicate_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(i) else { return };
        let Some(term) = tab.last_focused.clone().or_else(|| tab.leaves().first().cloned()) else {
            return;
        };
        let v = term.read(cx);
        let mut launch = v.session().launch.clone().unwrap_or_else(Launch::local);
        if let Launch::Local(opts) = &mut launch {
            opts.cwd = v.local_cwd().or(opts.cwd.take());
        }
        refresh_gateway(&mut launch);
        let title = v.title.to_string();
        let setup = v.session().setup();
        let profile_missing = v.profile_missing();
        let color = self.colors.get(&term.entity_id()).copied();
        let new = self.make_terminal(launch, Some(title), color, setup, window, cx);
        new.update(cx, |v, _| v.set_profile_missing(profile_missing));
        self.push_tab(new, window, cx);
    }

    /// A new tab with its own shell on the live SSH connection of tab `i`'s
    /// pane (no new sign-in); explains why when that connection can't be shared.
    fn duplicate_tab_on_connection(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(i) else { return };
        let Some(term) = tab.last_focused.clone().or_else(|| tab.leaves().first().cloned()) else {
            return;
        };
        let v = term.read(cx);
        match crate::ssh::duplicate_session(v.session()) {
            Ok(session) => {
                let (title, setup, profile_missing) = (v.title.to_string(), v.session().setup(), v.profile_missing());
                let color = self.colors.get(&term.entity_id()).copied();
                let new = self.add_terminal(session, title, color, setup, window, cx);
                new.update(cx, |v, _| v.set_profile_missing(profile_missing));
                self.push_tab(new, window, cx);
            }
            // Info only: nothing to do with the answer.
            Err(e) => drop(window.prompt(
                PromptLevel::Info,
                tr!("Couldn't open a shell on this connection"),
                Some(&e),
                &[tr!("OK")],
                cx,
            )),
        }
    }

    fn rename_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let current = self.tab_title(i, window, cx).to_string();
        // By identity (any of its panes): the index can change, and panes
        // can close, while the prompt is open.
        let panes: Vec<EntityId> = self
            .tabs
            .get(i)
            .map_or_else(Vec::new, |t| t.leaves().iter().map(|l| l.entity_id()).collect());
        let ws = cx.entity().downgrade();
        window.defer(cx, move |window, cx| {
            prompt_text(
                window,
                cx,
                tr!("Rename tab"),
                current,
                tr!("Rename"),
                move |name, _, cx| {
                    let name = name.trim().to_string();
                    let _ = ws.update(cx, |ws, cx| {
                        let tab = panes.iter().find_map(|&id| ws.tab_index_of(Some(id)));
                        if let Some(t) = tab.and_then(|i| ws.tabs.get_mut(i)) {
                            // Empty name = back to the automatic title.
                            t.title = (!name.is_empty()).then_some(name);
                        }
                        ws.changed(cx);
                    });
                    Ok(())
                },
            );
        });
    }

    fn tab_title(&self, i: usize, window: &Window, cx: &App) -> SharedString {
        let Some(tab) = self.tabs.get(i) else {
            return SharedString::default();
        };
        if let Some(t) = &tab.title {
            return t.clone().into();
        }
        let shown = if i == self.active {
            self.focused_terminal(window, cx)
        } else {
            tab.last_focused.clone()
        }
        .or_else(|| tab.leaves().first().cloned());
        shown.map(|t| t.read(cx).title.clone()).unwrap_or_default()
    }

    fn switch_tab(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        if i >= self.tabs.len() {
            return;
        }
        if let Some(cur) = self.focused_terminal(window, cx)
            && let Some(tab) = self.tabs.get_mut(self.active)
        {
            tab.last_focused = Some(cur);
        }
        self.active = i;
        self.focus_active(window, cx);
        self.changed(cx);
    }

    /// The keyboard goes to the active tab's pane (the window itself on the
    /// welcome screen), unless a sheet is open.
    pub fn focus_active(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let pane = self.tabs.get(self.active).and_then(|tab| {
            let leaves = tab.leaves();
            let last = tab.last_focused.clone().filter(|l| leaves.contains(l));
            last.or_else(|| leaves.first().cloned())
        });
        match pane {
            Some(term) => self.focus_term(&term, window, cx),
            None if self.modal.is_none() => window.focus(&self.focus),
            None => {}
        }
    }

    fn cycle_pane(&mut self, delta: isize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get(self.active) else { return };
        let leaves = tab.leaves();
        let cur = self.focused_terminal(window, cx);
        let idx = cur.and_then(|c| leaves.iter().position(|l| l == &c)).unwrap_or(0) as isize;
        let next = (idx + delta).rem_euclid(leaves.len() as isize) as usize;
        let t = leaves[next].clone();
        self.tabs[self.active].zoomed = None;
        self.tabs[self.active].last_focused = Some(t.clone());
        window.focus(&t.read(cx).focus_handle(cx).clone());
        cx.notify();
    }

    fn toggle_split_zoom(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(current) = self.focused_terminal(window, cx) else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        if tab.leaves().len() <= 1 {
            tab.zoomed = None;
            return;
        }
        if tab.zoomed.is_some() {
            tab.zoomed = None;
        } else {
            tab.broadcast = None;
            tab.zoomed = Some(current.entity_id());
        }
        window.focus(&current.read(cx).focus_handle(cx).clone());
        cx.notify();
    }

    fn toggle_broadcast(&mut self, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        if !tab.broadcast.take().is_some_and(|group| group.active()) {
            tab.zoomed = None;
            tab.broadcast = crate::terminal_view::Broadcast::start(tab.leaves(), cx);
        }
        cx.notify();
    }

    fn rearrange(&mut self, rotate: bool, window: &mut Window, cx: &mut Context<Self>) {
        let Some(current) = self.focused_terminal(window, cx) else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        if tab.root.rearrange(current.entity_id(), rotate) {
            tab.zoomed = None;
            self.changed(cx);
        }
    }

    fn detach_pane(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(term) = self.focused_terminal(window, cx) else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        if tab.leaves().len() < 2 {
            return;
        }
        let root = std::mem::replace(&mut tab.root, Pane::Leaf(term.clone()));
        tab.root = root.remove(term.entity_id()).expect("the tab had another pane");
        tab.broadcast = None;
        tab.zoomed = None;
        tab.last_focused = tab.leaves().first().cloned();
        self.push_tab(term, window, cx);
    }

    fn equalize_splits(&mut self, cx: &mut Context<Self>) {
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        tab.root.equalize();
        self.changed(cx);
    }

    fn drag_split(&mut self, pos: Point<Pixels>, cx: &mut Context<Self>) {
        let Some(id) = self.dragging_split else { return };
        let Some(b) = self.split_bounds.borrow().get(&id).copied() else {
            return;
        };
        let Some(tab) = self.tabs.get_mut(self.active) else {
            return;
        };
        let Some(axis) = tab.root.axis_of(id) else { return };
        let (num, denom) = if axis == Axis::Row {
            (f32::from(pos.x - b.origin.x), f32::from(b.size.width))
        } else {
            (f32::from(pos.y - b.origin.y), f32::from(b.size.height))
        };
        if denom <= 0.0 {
            return;
        }
        let ratio = num / denom;
        if !ratio.is_finite() {
            return;
        }
        if tab.root.set_ratio(id, ratio) {
            cx.notify();
        }
    }

    fn active_is_ssh(&self, window: &Window, cx: &App) -> bool {
        self.focused_terminal(window, cx)
            .is_some_and(|term| matches!(term.read(cx).session().launch, Some(Launch::Ssh(_))))
    }

    pub fn toggle_sftp(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.active_is_ssh(window, cx) {
            self.sftp_open = false;
            cx.notify();
            return;
        }
        self.sftp_open = !self.sftp_open;
        if !self.sftp_open {
            self.focus_active(window, cx);
        }
        cx.notify();
    }

    /// The SFTP panel for the focused terminal (created on first use).
    fn sftp_panel(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Option<Entity<SftpPanel>> {
        let term = self.focused_terminal(window, cx)?;
        if let Some(p) = &term.read(cx).sftp_panel {
            return Some(p.clone());
        }
        let source = {
            let v = term.read(cx);
            let s = v.session();
            match &s.launch {
                Some(Launch::Ssh(target)) => Some(crate::sftp_panel::Source {
                    label: target.label(),
                    scope: crate::sftp_panel::edit_scope(target, s.profile_id.as_deref()),
                    profile_id: s.profile_id.clone(),
                    slot: s.ssh_handle.clone(),
                    terminal: term.downgrade(),
                    options: target.options.sftp.clone(),
                }),
                _ => None,
            }
        };
        let panel = cx.new(|cx| SftpPanel::new(source, window, cx));
        term.update(cx, |v, _| v.sftp_panel = Some(panel.clone()));
        Some(panel)
    }

    /// ⌘P: show the sidebar with the cursor in its search.
    fn quick_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.show_sidebar = true;
        if let Some(sb) = self.sidebar.clone() {
            sb.update(cx, |sb, cx| sb.focus_search(window, cx));
        }
        cx.notify();
    }

    // ---- command palette, snippets and requests from outside ----

    /// ⇧⌘P: open the command palette, or close it if it is open. Actions are
    /// enabled as the menu bar would show them for the focused element, so
    /// that is checked before the palette takes the focus.
    fn toggle_palette(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(p) = self
            .modal
            .clone()
            .and_then(|m| m.downcast::<crate::palette::Palette>().ok())
        {
            let restore = p.read(cx).restore().clone();
            self.close_palette(&restore, window, cx);
            return;
        }
        if self.modal.is_some() {
            return;
        }
        let pane = self.focused_terminal(window, cx);
        let restore = crate::palette::Restore {
            pane: pane.as_ref().map(|p| p.entity_id()),
            in_pane: pane.is_some_and(|p| p.read(cx).focus_handle(cx).contains_focused(window, cx)),
            handle: window.focused(cx),
        };
        let store = Store::load().unwrap_or_default();
        let vm: Vec<Gateway> = store.gateways.iter().filter(|g| g.kind.in_vm()).cloned().collect();
        let actions = crate::palette::menu_actions(&crate::app_menus(&vm), &CommandPalette);
        let handle = window.window_handle();
        let ws = cx.entity();
        // Outside any update, as the menu bar asks (global handlers included).
        cx.defer(move |cx| {
            // This window's own actions, even if macOS reports no active one.
            let here = handle.update(cx, |_, window, cx| {
                let each = |a: &crate::palette::MenuAction| window.is_action_available(a.action.as_ref(), cx);
                actions.iter().map(each).collect::<Vec<bool>>()
            });
            let here = here.unwrap_or_else(|_| vec![false; actions.len()]);
            let enabled: Vec<bool> = actions
                .iter()
                .zip(here)
                .map(|(a, here)| here || cx.is_action_available(a.action.as_ref()))
                .collect();
            let _ = handle.update(cx, |_, window, cx| {
                ws.update(cx, |ws, cx| {
                    if ws.modal.is_none() {
                        let items = ws.palette_items(actions, enabled, &store, &restore, window, cx);
                        let me = cx.weak_entity();
                        let view = cx.new(|cx| crate::palette::Palette::new(me, items, restore, window, cx));
                        ws.open_modal(view.into(), cx);
                    }
                })
            });
        });
    }

    /// What the palette lists: tabs, the panes of split tabs, menu actions,
    /// Settings pages, gateways and snippets.
    fn palette_items(
        &self,
        actions: Vec<crate::palette::MenuAction>,
        enabled: Vec<bool>,
        store: &Store,
        restore: &crate::palette::Restore,
        window: &Window,
        cx: &App,
    ) -> Vec<crate::palette::Item> {
        use crate::palette::{Item, Kind, Target};
        let mut items = Vec::new();
        for (i, tab) in self.tabs.iter().enumerate() {
            let leaves = tab.leaves();
            let Some(first) = leaves.first() else { continue };
            let st = first.read(cx).status();
            let detail = if leaves.len() > 1 {
                tr!("Tab {} · {} panes", i + 1, leaves.len())
            } else if st.address.is_empty() {
                tr!("Tab {}", i + 1)
            } else {
                format!("{} · {}", tr!("Tab {}", i + 1), st.address)
            };
            items.push(Item {
                kind: Kind::Tab,
                icon: st.kind.icon(),
                title: self.tab_title(i, window, cx).to_string(),
                detail,
                shortcut: (i < 8).then(|| format!("⌘{}", i + 1)),
                enabled: true,
                target: Target::Tab(first.entity_id()),
            });
            if leaves.len() > 1 {
                for (j, leaf) in leaves.iter().enumerate() {
                    let st = leaf.read(cx).status();
                    let mut detail = tr!("Tab {} · Pane {}", i + 1, j + 1);
                    if !st.address.is_empty() {
                        detail = format!("{detail} · {}", st.address);
                    }
                    items.push(Item {
                        kind: Kind::Pane,
                        icon: st.kind.icon(),
                        title: st.title.to_string(),
                        detail,
                        shortcut: None,
                        enabled: true,
                        target: Target::Pane(leaf.entity_id()),
                    });
                }
            }
        }
        for (a, on) in actions.into_iter().zip(enabled) {
            let detail = if a.path.is_empty() {
                a.menu
            } else {
                format!("{} › {}", a.menu, a.path)
            };
            let shortcut = window
                .highest_precedence_binding_for_action(a.action.as_ref())
                .map(|b| crate::palette::shortcut_label(&b));
            items.push(Item {
                kind: Kind::Action,
                icon: "chevron-right",
                title: a.name,
                detail,
                shortcut,
                enabled: on,
                target: Target::Action(a.action),
            });
        }
        for tab in crate::settings_dialog::Tab::ALL {
            let (label, icon) = tab.label_and_icon();
            items.push(Item {
                kind: Kind::Settings,
                icon,
                title: label.to_string(),
                detail: tr!("Settings").to_string(),
                shortcut: None,
                enabled: true,
                target: Target::Settings(tab),
            });
        }
        for g in &store.gateways {
            let name = if g.name.trim().is_empty() {
                g.id.clone()
            } else {
                g.name.clone()
            };
            items.push(Item {
                kind: Kind::Gateway,
                icon: g.kind.icon(),
                title: tr!("Edit gateway “{}”…", name),
                detail: g.kind.label().to_string(),
                shortcut: None,
                enabled: true,
                target: Target::Gateway(g.id.clone()),
            });
        }
        for s in crate::snippets::load().unwrap_or_default().snippets {
            items.push(Item {
                kind: Kind::Snippet,
                icon: "clipboard",
                title: s.name.clone(),
                detail: crate::snippets::summary(&s.text),
                shortcut: None,
                // Inserting needs a pane to type into.
                enabled: restore.pane.is_some(),
                target: Target::Snippet(s),
            });
        }
        items
    }

    /// Close the palette and give the focus back where it was, unless the
    /// pane it was in has closed (then the active tab's pane gets it).
    pub(crate) fn close_palette(
        &mut self,
        restore: &crate::palette::Restore,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.close_modal(window, cx);
        let pane_ok = !restore.in_pane
            || restore.pane.is_some_and(|id| {
                self.tabs
                    .get(self.active)
                    .is_some_and(|t| t.leaves().iter().any(|l| l.entity_id() == id))
            });
        if pane_ok && let Some(h) = &restore.handle {
            window.focus(h);
        }
    }

    /// Whether pane `id` is still open in this window.
    pub(crate) fn has_pane(&self, id: EntityId) -> bool {
        self.find_pane(id).is_some()
    }

    /// Bring pane `id`'s tab to the front; with `focus`, also focus that
    /// pane (leaving a zoom on another). False if it has closed.
    pub(crate) fn reveal_pane(
        &mut self,
        id: EntityId,
        focus: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> bool {
        let Some(i) = self
            .tabs
            .iter()
            .position(|t| t.leaves().iter().any(|l| l.entity_id() == id))
        else {
            return false;
        };
        if i != self.active {
            self.switch_tab(i, window, cx);
        }
        if focus {
            let tab = &mut self.tabs[i];
            if tab.zoomed.is_some_and(|z| z != id) {
                tab.zoomed = None;
            }
            self.focus_pane(id, window, cx);
        }
        cx.notify();
        true
    }

    /// Type snippet `text` into pane `pane` through its paste preview, with
    /// the pane in front and focused so Return and Esc reach the preview.
    pub(crate) fn insert_snippet_text(
        &mut self,
        pane: EntityId,
        text: &str,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use crate::terminal_view::InsertRefused;
        let Some(term) = self.find_pane(pane) else { return };
        self.reveal_pane(pane, true, window, cx);
        let text = crate::snippets::insertion_text(text);
        let refused = term.update(cx, |v, cx| v.insert_text_with_preview(text, cx)).err();
        let why = match refused {
            Some(InsertRefused::NotATerminal) => Some(tr!("Snippets can only be inserted into a terminal pane.")),
            Some(InsertRefused::Busy) => Some(tr!(
                "The pane can't take it now: answer its pending paste, or reopen the session."
            )),
            Some(InsertRefused::Empty) => Some(tr!("The snippet is empty.")),
            // The pane says why itself (read-only, disconnected).
            Some(InsertRefused::Blocked) | None => None,
        };
        if let Some(why) = why {
            drop(window.prompt(
                PromptLevel::Warning,
                tr!("Can't insert the snippet"),
                Some(why),
                &[tr!("OK")],
                cx,
            ));
        }
    }

    /// Edit › Snippets…: the snippet library, inserting into the focused pane.
    pub(crate) fn open_snippets(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.modal.is_some() {
            return;
        }
        let target = self.focused_terminal(window, cx).map(|t| t.entity_id());
        let me = cx.weak_entity();
        let d = cx.new(|cx| crate::snippets_dialog::SnippetsDialog::new(me, target, window, cx));
        self.open_modal(d.into(), cx);
    }

    /// A link or command-line request: a link that can't be used says why;
    /// anything else is confirmed before connecting. `done` is dropped once
    /// it is answered, so the next request waits for this one.
    fn handle_incoming(
        &mut self,
        msg: crate::cli::Incoming,
        done: flume::Sender<()>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        match msg {
            crate::cli::Incoming::Invalid(error) => {
                let answer = window.prompt(
                    PromptLevel::Warning,
                    tr!("Can't open this link"),
                    Some(&error),
                    &[tr!("OK")],
                    cx,
                );
                cx.spawn(async move |_, _| {
                    let _ = answer.await;
                    drop(done);
                })
                .detach();
            }
            crate::cli::Incoming::Request(req, source) => self.confirm_request(req, source, done, window, cx),
        }
    }

    /// Ask before opening `req`; open it in a new tab on Connect.
    fn confirm_request(
        &mut self,
        req: crate::cli::Request,
        source: crate::cli::Source,
        done: flume::Sender<()>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        use crate::cli::Resolved;
        let ssh = crate::ssh_config::SshConfig::load_default();
        let resolved = Store::load().and_then(|store| {
            let r = crate::cli::resolve(&req, &store, &ssh)?;
            let launch = match &r {
                Resolved::Profile(p) => store.launch(p, &ssh),
                Resolved::Launch { launch, .. } => (**launch).clone(),
            };
            Ok((r, launch))
        });
        let (resolved, launch) = match resolved {
            Ok(v) => v,
            Err(e) => {
                let answer = window.prompt(
                    PromptLevel::Warning,
                    tr!("Can't open the connection"),
                    Some(&e),
                    &[tr!("OK")],
                    cx,
                );
                cx.spawn(async move |_, _| {
                    let _ = answer.await;
                    drop(done);
                })
                .detach();
                return;
            }
        };
        let (message, detail) = request_prompt(&resolved, &launch, source);
        let answer = window.prompt(
            PromptLevel::Info,
            &message,
            Some(&detail),
            &[tr!("Connect"), tr!("Cancel")],
            cx,
        );
        cx.spawn_in(window, async move |ws, cx| {
            if answer.await == Ok(0) {
                let _ = ws.update_in(cx, move |ws, window, cx| {
                    match resolved {
                        // What was shown, even if the profile was edited since.
                        Resolved::Profile(p) => ws.open_profile_launch(&p, launch, window, cx),
                        Resolved::Launch { launch, title } => {
                            ws.open_tab_with(*launch, Some(title), None, Default::default(), window, cx)
                        }
                    }
                });
            }
            drop(done);
        })
        .detach();
    }

    /// The Session details sheet of pane `id`.
    pub fn open_session_details(&mut self, id: EntityId, window: &mut Window, cx: &mut Context<Self>) {
        let Some(term) = self.find_pane(id) else { return };
        // The sidebar already holds the profiles: no need to read the disk.
        let profile = term.read(cx).session().profile_id.clone().and_then(|pid| {
            let sb = self.sidebar.as_ref()?.read(cx);
            sb.local_profiles()
                .into_iter()
                .chain(sb.remote_profiles())
                .find(|p| p.id == pid)
                .map(|p| p.name)
        });
        let d = cx.new(|cx| crate::session_details::SessionDetails::new(term.downgrade(), profile, window, cx));
        self.open_modal(d.into(), cx);
    }

    fn open_popup(&mut self, menu: PopupMenu, at: Point<Pixels>, cx: &mut Context<Self>) {
        self.popup = Some((menu, at));
        cx.notify();
    }

    /// Where a menu opened from the control recorded as `key` goes: with its
    /// `corner` against that edge of the control, below it (`Top…`) or above
    /// it (`Bottom…`); at `fallback` if the control was never painted.
    fn anchor_of(&self, key: &'static str, corner: Corner, fallback: Point<Pixels>) -> Point<Pixels> {
        let Some(b) = self.anchors.borrow().get(key).copied() else {
            return fallback;
        };
        let gap = px(4.);
        match corner {
            Corner::TopLeft => point(b.left(), b.bottom() + gap),
            Corner::TopRight => point(b.right(), b.bottom() + gap),
            Corner::BottomLeft => point(b.left(), b.top() - gap),
            Corner::BottomRight => point(b.right(), b.top() - gap),
        }
    }

    // ---- rendering ----

    /// The open menu, if what it acts on is still there.
    fn render_popup(
        &self,
        menu: PopupMenu,
        at: Point<Pixels>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let entries = match menu {
            PopupMenu::Tab(key) => self.tab_menu(self.tab_index_of(Some(key))?, cx),
            PopupMenu::NewTab => self.new_tab_menu(cx),
            PopupMenu::Session(id) => self.session_menu(&self.find_pane(id)?, cx),
            PopupMenu::Split => self.split_menu(window, cx),
            PopupMenu::Route(id) => self.route_menu(&self.find_pane(id)?, cx)?,
        };
        let w = cx.entity().downgrade();
        let on_close = Rc::new(move |_: &mut Window, cx: &mut App| {
            let _ = w.update(cx, |ws, cx| {
                ws.popup = None;
                cx.notify();
            });
        });
        Some(context_menu_at(window, at, menu.corner(), entries, on_close).into_any_element())
    }

    fn tab_menu(&self, i: usize, cx: &mut Context<Self>) -> Vec<Entry> {
        let weak = cx.entity().downgrade();
        let w = weak.clone();
        let mut entries = vec![
            Entry::item(
                tr!("Rename…"),
                on_ws(weak.clone(), move |ws, w, cx| ws.rename_tab(i, w, cx)),
            ),
            Entry::Colors(Rc::new(move |c, _, cx| {
                let _ = w.update(cx, |ws, cx| {
                    if let Some(t) = ws.tabs.get_mut(i) {
                        t.color = c.map(color_by_name);
                    }
                    ws.changed(cx);
                });
            })),
            Entry::Separator,
            Entry::item(
                tr!("Duplicate"),
                on_ws(weak.clone(), move |ws, w, cx| ws.duplicate_tab(i, w, cx)),
            ),
            Entry::item(
                tr!("Duplicate over this connection"),
                on_ws(weak.clone(), move |ws, w, cx| ws.duplicate_tab_on_connection(i, w, cx)),
            )
            .enabled(self.tab_is_ssh(i, cx)),
            Entry::item(
                tr!("Move to a new window"),
                on_ws(weak.clone(), move |ws, w, cx| ws.move_tab_to_new_window(i, w, cx)),
            )
            .enabled(self.tabs.len() > 1),
        ];
        let me = cx.entity_id();
        for (n, other) in workspaces(cx).into_iter().enumerate() {
            if other.entity_id() == me {
                continue;
            }
            entries.push(Entry::item(
                tr!("Move to window {}", n + 1),
                on_ws(weak.clone(), move |ws, w, cx| ws.move_tab_to(i, other.clone(), w, cx)),
            ));
        }
        entries.extend([
            Entry::Separator,
            Entry::item(
                tr!("Close tab"),
                on_ws(weak.clone(), move |ws, w, cx| ws.request_close_tab(i, w, cx)),
            )
            .danger(),
            Entry::item(
                tr!("Close others"),
                on_ws(weak.clone(), move |ws, w, cx| {
                    ws.request_close_other_tabs(i, false, w, cx)
                }),
            )
            .enabled(self.tabs.len() > 1),
            Entry::item(
                tr!("Close tabs to the right"),
                on_ws(weak, move |ws, w, cx| ws.request_close_other_tabs(i, true, w, cx)),
            )
            .enabled(i + 1 < self.tabs.len()),
        ]);
        entries
    }

    /// Tab `i`'s pane is SSH (it may be able to share its connection).
    fn tab_is_ssh(&self, i: usize, cx: &App) -> bool {
        self.tabs
            .get(i)
            .and_then(|t| t.last_focused.clone().or_else(|| t.leaves().first().cloned()))
            .is_some_and(|term| matches!(term.read(cx).session().launch, Some(Launch::Ssh(_))))
    }

    fn new_tab_menu(&self, cx: &mut Context<Self>) -> Vec<Entry> {
        let weak = cx.entity().downgrade();
        let mut entries = Vec::new();
        // The sidebar already holds the profiles: no need to read the disk.
        let locals: Vec<Profile> = self
            .sidebar
            .as_ref()
            .map(|sb| sb.read(cx).local_profiles())
            .unwrap_or_default();

        if !locals.is_empty() {
            let def_shell = crate::settings::effective_default_shell();
            let covers_default = locals.iter().any(|p| p.is_plain_default_shell(&def_shell));
            if !covers_default {
                let label = tr!("Local terminal ({})", crate::profiles::shell_short_name(&def_shell));
                entries.push(Entry::item(
                    label,
                    on_ws(weak.clone(), |ws, window, cx| {
                        let cwd = ws.focused_terminal(window, cx).and_then(|t| t.read(cx).local_cwd());
                        ws.open_tab(
                            Launch::Local(LocalOpts {
                                cwd,
                                ..Default::default()
                            }),
                            window,
                            cx,
                        );
                    }),
                ));
            }
            for p in locals {
                let label = p.name.clone();
                entries.push(Entry::item(
                    label,
                    on_ws(weak.clone(), move |ws, window, cx| ws.open_profile(&p, window, cx)),
                ));
            }
        } else {
            let shells = crate::profiles::available_shells();
            for path in shells.iter().take(6) {
                let label = crate::profiles::shell_chip_label(path, &shells);
                let shell = path.clone();
                entries.push(Entry::item(
                    label,
                    on_ws(weak.clone(), move |ws, window, cx| {
                        let cwd = ws.focused_terminal(window, cx).and_then(|t| t.read(cx).local_cwd());
                        ws.open_tab(
                            Launch::Local(LocalOpts {
                                shell: Some(shell.clone()),
                                cwd,
                                ..Default::default()
                            }),
                            window,
                            cx,
                        );
                    }),
                ));
            }
        }

        entries.extend([
            Entry::Separator,
            Entry::item(
                tr!("New local terminal…"),
                on_ws(weak.clone(), |ws, window, cx| ws.new_local_profile(window, cx)),
            ),
            Entry::item(
                tr!("Change default shell…"),
                on_ws(weak, |ws, window, cx| {
                    ws.open_settings_tab(crate::settings_dialog::Tab::Behavior, window, cx)
                }),
            ),
        ]);
        entries
    }

    /// The header's "⋯": what can be done with pane `term`.
    fn session_menu(&self, term: &Entity<TerminalView>, cx: &mut Context<Self>) -> Vec<Entry> {
        let weak = cx.entity().downgrade();
        let id = term.entity_id();
        let st = term.read(cx).status();
        let mut entries = vec![
            Entry::label(st.title.clone()),
            Entry::item(
                tr!("Session details"),
                on_ws(weak.clone(), move |ws, w, cx| ws.open_session_details(id, w, cx)),
            )
            .icon("eye")
            .shortcut("⌘I"),
        ];
        if !st.is_dashboard {
            // Named after what choosing it does.
            let (label, icon) = match st.view_only {
                Some(true) => (tr!("Remote control"), "unlock"),
                Some(false) => (tr!("View only"), "lock"),
                None if st.read_only => (tr!("Unlock input"), "unlock"),
                None => (tr!("Read-only mode"), "lock"),
            };
            let lock = Entry::item(
                label,
                on_ws(weak.clone(), move |ws, w, cx| {
                    if let Some(t) = ws.find_pane(id) {
                        t.update(cx, |v, cx| v.toggle_input_lock(w, cx));
                    }
                }),
            )
            .icon(icon);
            entries.push(if st.view_only.is_none() {
                lock.shortcut("⇧⌘L")
            } else {
                lock
            });
        }
        if term.read(cx).can_edit_profile() {
            entries.push(
                Entry::item(
                    tr!("Edit connection…"),
                    on_ws(weak.clone(), move |ws, _, cx| {
                        if let Some(t) = ws.find_pane(id) {
                            t.update(cx, |v, cx| v.request_edit_profile(cx));
                        }
                    }),
                )
                .icon("sliders"),
            );
        }
        let session = term.read(cx).session();
        if let (Some(fw), Some(Launch::Ssh(target))) = (session.forwards.clone(), session.launch.as_ref()) {
            let (slot, label) = (session.ssh_handle.clone(), target.label());
            entries.push(
                Entry::item(tr!("Port forwarding…"), move |w, cx| {
                    let (fw, slot, label) = (fw.clone(), slot.clone(), label.clone());
                    w.defer(cx, move |w, cx| crate::forwards_dialog::open(label, fw, slot, w, cx));
                })
                .icon("link"),
            );
        }
        if let Some(Launch::Ssh(target)) = session.launch.as_ref() {
            let (target, slot) = (target.clone(), session.ssh_handle.clone());
            entries.push(
                Entry::item(tr!("Install public key…"), move |w, cx| {
                    let (target, slot) = (target.clone(), slot.clone());
                    w.defer(cx, move |w, cx| crate::ssh_keys_dialog::open(target, slot, w, cx));
                })
                .icon("key"),
            );
        }
        if !st.is_dashboard && !st.is_remote_desktop {
            entries.push(
                Entry::item(
                    tr!("Safe paste…"),
                    on_ws(weak.clone(), move |ws, w, cx| {
                        // The confirmation card answers to the keyboard of
                        // its pane.
                        ws.focus_pane(id, w, cx);
                        if let Some(t) = ws.find_pane(id) {
                            t.update(cx, |v, cx| v.paste_with_preview(w, cx));
                        }
                    }),
                )
                .icon("clipboard")
                .enabled(!st.read_only),
            );
        }
        entries.extend([
            Entry::Separator,
            Entry::item(tr!("Settings…"), on_ws(weak, |ws, w, cx| ws.open_settings(w, cx)))
                .icon("settings")
                .shortcut("⌘,"),
        ]);
        entries
    }

    /// The header's split button: split, zoom, move between and close panes.
    fn split_menu(&self, window: &Window, cx: &mut Context<Self>) -> Vec<Entry> {
        let weak = cx.entity().downgrade();
        let multi = self.tabs.get(self.active).is_some_and(|t| t.leaves().len() > 1);
        let broadcasting = self
            .tabs
            .get(self.active)
            .and_then(|t| t.broadcast.as_ref())
            .is_some_and(|g| g.active());
        let can_broadcast = self
            .tabs
            .get(self.active)
            .is_some_and(|t| t.leaves().iter().filter(|v| v.read(cx).can_broadcast()).take(2).count() == 2);
        let focused = self.focused_terminal(window, cx).map(|t| t.entity_id());
        vec![
            Entry::item(
                tr!("Split right"),
                on_ws(weak.clone(), |ws, w, cx| ws.split(Axis::Row, w, cx)),
            )
            .icon("split")
            .shortcut("⌘D"),
            Entry::item(
                tr!("Split down"),
                on_ws(weak.clone(), |ws, w, cx| ws.split(Axis::Column, w, cx)),
            )
            .icon("split-down")
            .shortcut("⇧⌘D"),
            Entry::Separator,
            Entry::item(
                tr!("Zoom pane"),
                on_ws(weak.clone(), |ws, w, cx| ws.toggle_split_zoom(w, cx)),
            )
            .icon("maximize")
            .shortcut("⇧⌘↵")
            .enabled(multi),
            Entry::item(
                tr!("Equalize panes"),
                on_ws(weak.clone(), |ws, _, cx| ws.equalize_splits(cx)),
            )
            .icon("equalize")
            .shortcut("⌥⌘=")
            .enabled(multi),
            Entry::item(
                tr!("Swap sides"),
                on_ws(weak.clone(), |ws, w, cx| ws.rearrange(false, w, cx)),
            )
            .enabled(multi),
            Entry::item(
                tr!("Rotate split"),
                on_ws(weak.clone(), |ws, w, cx| ws.rearrange(true, w, cx)),
            )
            .enabled(multi),
            Entry::item(
                tr!("Move pane to new tab"),
                on_ws(weak.clone(), |ws, w, cx| ws.detach_pane(w, cx)),
            )
            .enabled(multi),
            Entry::item(
                if broadcasting {
                    tr!("Stop broadcasting")
                } else {
                    tr!("Broadcast input")
                },
                on_ws(weak.clone(), |ws, _, cx| ws.toggle_broadcast(cx)),
            )
            .enabled(broadcasting || can_broadcast),
            Entry::item(
                tr!("Previous pane"),
                on_ws(weak.clone(), |ws, w, cx| ws.cycle_pane(-1, w, cx)),
            )
            .icon("arrow-left")
            .shortcut("⌘[")
            .enabled(multi),
            Entry::item(
                tr!("Next pane"),
                on_ws(weak.clone(), |ws, w, cx| ws.cycle_pane(1, w, cx)),
            )
            .icon("arrow-right")
            .shortcut("⌘]")
            .enabled(multi),
            Entry::Separator,
            Entry::item(
                tr!("Close pane"),
                on_ws(weak, move |ws, w, cx| {
                    if let Some(id) = focused {
                        ws.request_close_pane(id, w, cx);
                    }
                }),
            )
            .icon("close")
            .shortcut("⌘W")
            .danger()
            .enabled(multi && focused.is_some()),
        ]
    }

    /// The gateways pane `term` goes out through: edit them, and bring the
    /// VPN on the way up or down.
    fn route_menu(&self, term: &Entity<TerminalView>, cx: &mut Context<Self>) -> Option<Vec<Entry>> {
        let gateway = term.read(cx).session().launch.as_ref()?.gateway()?.clone();
        let badge = gateway_badge(&gateway, theme());
        let weak = cx.entity().downgrade();
        let mut entries = vec![Entry::label(badge.label.clone())];
        let several = badge.hops.len() > 1;
        // Innermost first: the gateway the target is reached from.
        for hop in badge.hops.iter().rev() {
            if hop.missing {
                entries.push(Entry::label(tr!("The gateway “{}” no longer exists", hop.id)));
                continue;
            }
            let label = if several {
                tr!("Edit gateway “{}”…", hop.name)
            } else {
                tr!("Edit gateway…").to_string()
            };
            let id = hop.id.clone();
            entries.push(
                Entry::item(
                    label,
                    on_ws(weak.clone(), move |ws, w, cx| {
                        if let Some(g) = Store::load()
                            .ok()
                            .and_then(|s| s.gateways.into_iter().find(|g| g.id == id))
                        {
                            ws.gateway_dialog(Some(g), None, w, cx);
                        }
                    }),
                )
                .icon(if hop.vpn { "shield" } else { "gateway" }),
            );
        }
        if let Some(vpn) = badge.hops.iter().find(|h| h.vpn && !h.missing) {
            let state = crate::vmd::state(&vpn.id);
            entries.push(Entry::Separator);
            if matches!(state, crate::vmd::TunnelState::Off | crate::vmd::TunnelState::Down(_)) {
                let label = if matches!(state, crate::vmd::TunnelState::Down(_)) {
                    tr!("Reconnect VPN")
                } else {
                    tr!("Connect VPN")
                };
                let id = vpn.id.clone();
                entries.push(
                    Entry::item(label, on_ws(weak, move |ws, w, cx| ws.connect_gateway(&id, w, cx))).icon("play"),
                );
            }
            if !matches!(state, crate::vmd::TunnelState::Off) {
                let id = vpn.id.clone();
                entries.push(
                    Entry::item(tr!("Disconnect VPN"), move |w, cx| {
                        w.dispatch_action(Box::new(DisconnectGateway { id: id.clone() }), cx)
                    })
                    .icon("power"),
                );
            }
            let log_of = Some((vpn.id.clone(), vpn.name.clone()));
            entries.push(
                Entry::item(tr!("Logs"), move |w, cx| {
                    let log_of = log_of.clone();
                    w.defer(cx, move |w, cx| crate::logs_dialog::open(log_of, w, cx));
                })
                .icon("file"),
            );
        }
        Some(entries)
    }

    /// Tab `i` of the header: kind icon, name, and only what needs attention
    /// (connecting, a dropped link or gateway, a zoomed pane, progress).
    /// One tab pill. `room` is the width the strip may take (None before the
    /// first frame), which caps the active tab.
    fn render_tab(&self, i: usize, room: Option<Pixels>, window: &Window, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let tab = &self.tabs[i];
        let active = i == self.active;
        let leaves = tab.leaves();
        let title = self.tab_title(i, window, cx);
        let shown = if active {
            self.focused_terminal(window, cx)
        } else {
            tab.last_focused.clone()
        }
        .or_else(|| leaves.first().cloned());
        let (kind, address, route, connecting) = shown
            .as_ref()
            .map(|tv| {
                let v = tv.read(cx);
                let launch = v.session().launch.as_ref();
                (
                    launch.map_or(KindTag::Local, Launch::tag),
                    launch.map(Launch::address).unwrap_or_default(),
                    launch.and_then(Launch::gateway).map(Gateway::route_label),
                    v.pane_link() == PaneLink::Connecting,
                )
            })
            .unwrap_or((KindTag::Local, String::new(), None, false));
        // A dropped link or a gateway in trouble, in any pane: background
        // tabs and panes must show it too.
        let alert = leaves.iter().find_map(|l| {
            let v = l.read(cx);
            let gateway = v
                .session()
                .launch
                .as_ref()
                .and_then(Launch::gateway)
                .map(|g| gateway_badge(g, t))
                .filter(|b| b.alert);
            match gateway {
                Some(b) => Some(b.tooltip),
                None => (v.pane_link() == PaneLink::Down).then(|| tr!("Connection lost").to_string()),
            }
        });
        let color = tab
            .color
            .or_else(|| shown.as_ref().and_then(|tv| self.colors.get(&tv.entity_id()).copied()));
        let mut tip = vec![title.to_string()];
        if !address.is_empty() {
            tip.push(format!("{} {address}", kind.label()));
        }
        tip.extend(route);
        if leaves.len() > 1 {
            tip.push(tr!("{} panes", leaves.len()));
        }
        let badge = leaves
            .iter()
            .filter_map(|v| v.read(cx).programs.badge())
            .max_by_key(|b| b.priority);
        if let Some(b) = &badge {
            tip.push(b.detail.clone());
        }
        let progress = shown
            .as_ref()
            .and_then(|tv| tv.read(cx).progress())
            .or_else(|| leaves.iter().find_map(|tv| tv.read(cx).progress()));
        let zoomed = tab.zoomed.is_some() && leaves.len() > 1;
        let drag_title = title.clone();
        let key = self.tab_key(i);

        div()
            .id(("tab", i))
            .group("tab")
            .relative()
            .flex()
            .items_center()
            .gap(px(6.))
            .h(px(26.))
            .pl(px(8.))
            .pr(px(4.))
            // Every tab is 88-200 pt. When they don't fit, the others shrink
            // down to 88 and then the strip scrolls: the active one keeps its
            // whole title, up to the room the strip has (so in a very narrow
            // window its title is cut instead of the tab running out of view;
            // with less than 88 pt of room it gets narrower than the others).
            .map(|d| {
                if active {
                    let cap = room.map_or(px(TAB_MAX_W), |r| r.min(px(TAB_MAX_W)));
                    d.flex_none().min_w(cap.min(px(88.))).max_w(cap)
                } else {
                    d.flex_shrink().min_w(px(88.)).max_w(px(TAB_MAX_W))
                }
            })
            .rounded(px(6.))
            .border_1()
            .cursor_pointer()
            .text_size(px(12.))
            .when(active, |d| {
                d.bg(to_hsla(t.surface_hover))
                    .border_color(hairline_strong(t))
                    .text_color(to_hsla(t.foreground))
                    .font_weight(FontWeight::MEDIUM)
            })
            .when(!active, |d| {
                d.border_color(transparent_black())
                    .text_color(to_hsla(t.muted))
                    .hover(|d| d.bg(to_hsla(t.surface_hover).opacity(0.65)))
            })
            // The color the user gave the tab.
            .when_some(tab.color, |d, c| {
                d.child(
                    div()
                        .absolute()
                        .top(px(1.))
                        .left(px(8.))
                        .right(px(8.))
                        .h(px(if active { 2. } else { 1.5 }))
                        .rounded_full()
                        .bg(if active { to_hsla(c) } else { to_hsla(c).opacity(0.55) }),
                )
            })
            .child(
                div()
                    .id(("tab-kind", i))
                    .tooltip(crate::ui::tooltip(tip.join(" · ")))
                    .relative()
                    .flex_none()
                    .child(crate::ui::icon(kind.icon(), 14., icon_tint(color, active, t)))
                    // Amber while the shown pane connects.
                    .when(connecting, |d| {
                        d.child(
                            div()
                                .absolute()
                                .right(px(-3.))
                                .bottom(px(-2.))
                                .size(px(8.))
                                .rounded_full()
                                .border_1()
                                .border_color(to_hsla(if active { t.surface_hover } else { t.surface }))
                                .bg(to_hsla(t.ansi[3])),
                        )
                    }),
            )
            .when_some(badge, |d, b| {
                d.child(
                    div()
                        .flex_none()
                        .font_weight(FontWeight::BOLD)
                        .text_size(px(11.))
                        .text_color(chrome_text(t.ansi[b.color], t))
                        .child(b.mark),
                )
            })
            .child(div().flex_1().one_line(title))
            .when_some(alert, |d, why| {
                d.child(
                    div()
                        .id(("tab-alert", i))
                        // In a squeezed tab the badges give way before the ×.
                        .flex_shrink()
                        .min_w_0()
                        .overflow_hidden()
                        .px(px(2.))
                        .text_size(px(13.))
                        .font_weight(FontWeight::BOLD)
                        .text_color(chrome_text(t.ansi[1], t))
                        .tooltip(crate::ui::tooltip(why))
                        .child("!"),
                )
            })
            .when(zoomed, |d| {
                d.child(
                    div()
                        .id(("tab-zoom", i))
                        .flex_shrink()
                        .min_w_0()
                        .overflow_hidden()
                        .size(px(16.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(4.))
                        .hover(|d| d.bg(hairline_strong(t)))
                        .tooltip(crate::ui::tooltip(tr!("Zoomed pane (⇧⌘↵ to restore)")))
                        .child(crate::ui::icon("maximize", 12., accent_text(t)))
                        .on_click(cx.listener(move |ws, ev: &ClickEvent, window, cx| {
                            cx.stop_propagation();
                            if ev.click_count() >= 2 && ws.second_tab_click(window, cx) {
                                return;
                            }
                            if ws.active == i {
                                ws.toggle_split_zoom(window, cx);
                            } else {
                                ws.switch_tab(i, window, cx);
                            }
                            // Unzooming drops the badge and the tab narrows:
                            // a second click is the tab's, not the ×'s.
                            ws.tab_click = (ev.click_count() == 1).then_some(i);
                        })),
                )
            })
            // OSC 9;4 progress of the shown pane, else of any other.
            .when_some(progress, |d, p| {
                let color = match p.state {
                    crate::vt::ProgressState::Error => to_hsla(t.ansi[1]),
                    crate::vt::ProgressState::Pause => to_hsla(t.ansi[3]),
                    crate::vt::ProgressState::Set | crate::vt::ProgressState::Indeterminate => to_hsla(t.accent),
                    crate::vt::ProgressState::Remove => return d,
                };
                let is_indet = p.state == crate::vt::ProgressState::Indeterminate;
                let frac = if is_indet {
                    0.35
                } else {
                    f32::from(p.progress.unwrap_or(100).min(100)) / 100.0
                };
                d.child(
                    div()
                        .absolute()
                        .bottom_0()
                        .left(px(6.))
                        .right(px(6.))
                        .h(px(2.))
                        .rounded_full()
                        .bg(color.opacity(0.20))
                        .child(
                            div()
                                .h_full()
                                .w(relative(frac))
                                .when(is_indet, |d| d.mx_auto())
                                .rounded_full()
                                .bg(if is_indet { color.opacity(0.85) } else { color }),
                        ),
                )
            })
            .child(
                div()
                    .id(("tab-close", i))
                    .flex_none()
                    .size(px(16.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded(px(4.))
                    .invisible()
                    .group_hover("tab", |s| s.visible())
                    .when(active, |d| d.visible())
                    .hover(|d| d.bg(hairline_strong(t)))
                    .child(crate::ui::icon("close", 12., to_hsla(t.muted)))
                    .on_click(cx.listener(move |ws, ev: &ClickEvent, window, cx| {
                        cx.stop_propagation();
                        // A double-click on the tab whose second click landed
                        // here: rename, don't close. (Quick clicks on one ×
                        // after another still close tab after tab.)
                        if ev.click_count() >= 2 && ws.second_tab_click(window, cx) {
                            return;
                        }
                        ws.request_close_tab(i, window, cx);
                    })),
            )
            .on_click(cx.listener(move |ws, ev: &ClickEvent, window, cx| {
                cx.stop_propagation();
                if ev.click_count() >= 2 && ws.second_tab_click(window, cx) {
                    return;
                }
                ws.switch_tab(i, window, cx);
                ws.tab_click = (ev.click_count() == 1).then_some(i);
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |ws, ev: &MouseDownEvent, _, cx| {
                    if let Some(key) = key {
                        ws.open_popup(PopupMenu::Tab(key), ev.position, cx);
                    }
                }),
            )
            .on_drag(
                DraggedTab {
                    source: cx.entity_id(),
                    tab: key,
                    title: drag_title,
                },
                |d, _, _, cx| cx.new(|_| d.clone()),
            )
            .drag_over::<DraggedTab>(move |s, _, _, _| s.bg(to_hsla(t.accent).opacity(0.18)))
            .on_drop(cx.listener(move |ws, d: &DraggedTab, _, cx| {
                // Where the dragged tab is now: another may have closed
                // since the drag began.
                if d.source == cx.entity_id()
                    && let Some(from) = ws.tab_index_of(d.tab)
                {
                    ws.move_tab(from, i, cx);
                }
            }))
    }

    /// The header: the traffic-light zone (as wide as the sidebar, with its
    /// toggle), the tabs and "+", then the tools of the focused pane.
    fn render_tab_bar(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let has_tabs = !self.tabs.is_empty();

        // Tabs take what they need and the inactive ones shrink down to their
        // minimum width, then the strip scrolls sideways. Its children are the
        // tabs, in order: the active one is scrolled into view on every change.
        // The strip has 2 pt of padding on each side.
        let room = self.tab_probe.room.get().map(|r| (r - px(4.)).max(px(0.)));
        let mut strip = div()
            .id("tab-strip")
            .flex_initial()
            .min_w_0()
            .h_full()
            .flex()
            .items_center()
            .gap(px(4.))
            .px(px(2.))
            .overflow_x_scroll()
            .track_scroll(&self.tab_scroll);
        for i in 0..self.tabs.len() {
            strip = strip.child(self.render_tab(i, room, window, cx));
        }

        let sidebar_btn = |cx: &mut Context<Self>| {
            crate::ui::toggle_btn("sidebar-toggle", "sidebar", None, false)
                .tooltip(crate::ui::tooltip(tr!("Show or hide the sidebar (⌘B)")))
                .on_click(cx.listener(|ws, _, _, cx| {
                    cx.stop_propagation();
                    ws.show_sidebar = !ws.show_sidebar;
                    cx.notify();
                }))
        };
        let lights_zone = self.show_sidebar.then(|| {
            div()
                .flex_none()
                .w(px(crate::settings::get().sidebar_width))
                .h_full()
                .pr(px(8.))
                .border_r_1()
                .border_color(hairline(t))
                .flex()
                .items_center()
                .justify_end()
                .child(sidebar_btn(cx))
        });
        // Without the sidebar the traffic lights sit over the bar itself
        // (and are hidden in full screen).
        let lead = if self.show_sidebar || window.is_fullscreen() {
            8.
        } else {
            TRAFFIC_LIGHTS_W
        };

        let new_tab_btn = crate::ui::toggle_btn("newtab", "plus", None, false)
            .tooltip(crate::ui::tooltip(tr!("New local tab (⌘T) · right click for more")))
            .on_click(cx.listener(|ws, ev: &ClickEvent, window, cx| {
                cx.stop_propagation();
                // The second click of a double-click on a tab that slid away.
                if ev.click_count() >= 2 && ws.second_tab_click(window, cx) {
                    return;
                }
                let launch = ws.local_here(window, cx);
                ws.open_tab(launch, window, cx)
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|ws, ev: &MouseDownEvent, _, cx| ws.open_popup(PopupMenu::NewTab, ev.position, cx)),
            );

        let focused = self.focused_terminal(window, cx).map(|t| t.entity_id());
        let split_open = matches!(self.popup, Some((PopupMenu::Split, _)));
        let session_open = matches!(self.popup, Some((PopupMenu::Session(_), _)));
        let sftp_btn = self.active_is_ssh(window, cx).then(|| {
            let label = (window.viewport_size().width >= px(640.)).then(|| SharedString::from("SFTP"));
            crate::ui::toggle_btn("sftp-toggle", "folder", label, self.sftp_open)
                .tooltip(crate::ui::tooltip(tr!("Files of this connection over SFTP (⇧⌘F)")))
                .on_click(cx.listener(|ws, ev: &ClickEvent, window, cx| {
                    cx.stop_propagation();
                    // Switching to an SSH tab adds this button, which can slide
                    // under the second click of a double-click on the tab.
                    if ev.click_count() >= 2 && ws.second_tab_click(window, cx) {
                        return;
                    }
                    ws.toggle_sftp(window, cx);
                }))
        });
        // Menus open on press. A press on the button of the open menu only
        // closes it (the menu closes itself on any press outside it).
        let split_btn = crate::ui::toggle_btn("split-menu", "split", None, split_open)
            .relative()
            .tooltip(crate::ui::tooltip(tr!("Split pane · ⌘D right, ⇧⌘D down")))
            .child(anchor_probe(&self.anchors, "split-menu"))
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |ws, ev: &MouseDownEvent, _, cx| {
                    if !split_open {
                        let at = ws.anchor_of("split-menu", PopupMenu::Split.corner(), ev.position);
                        ws.open_popup(PopupMenu::Split, at, cx);
                    }
                }),
            )
            .on_click(|_, _, cx| cx.stop_propagation());
        let session_btn = focused.map(|id| {
            let menu = PopupMenu::Session(id);
            crate::ui::toggle_btn("session-menu", "more", None, session_open)
                .relative()
                .tooltip(crate::ui::tooltip(tr!("Session actions")))
                .child(anchor_probe(&self.anchors, "session-menu"))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |ws, ev: &MouseDownEvent, _, cx| {
                        if !session_open {
                            let at = ws.anchor_of("session-menu", menu.corner(), ev.position);
                            ws.open_popup(menu, at, cx);
                        }
                    }),
                )
                .on_click(|_, _, cx| cx.stop_propagation())
        });
        let update_btn = self.update_button(window, cx);
        // With the sidebar shown, Settings is in its footer.
        let settings_btn = (!self.show_sidebar).then(|| {
            crate::ui::toggle_btn("settings", "settings", None, false)
                .tooltip(crate::ui::tooltip(tr!("Settings (⌘,)")))
                .on_click(cx.listener(|ws, _, window, cx| {
                    cx.stop_propagation();
                    ws.open_settings(window, cx);
                }))
        });
        let tools = div()
            .flex_none()
            .flex()
            .items_center()
            .gap(px(4.))
            .when(has_tabs, |d| {
                d.when_some(sftp_btn, |d, b| d.child(b).child(crate::ui::vsep()))
                    .child(split_btn)
                    .children(session_btn)
            })
            .when_some(update_btn, |d, b| d.child(b.ml(px(UPDATE_BTN_GAP - 4.))))
            .children(settings_btn);

        keep_focus(
            div()
                .id("tabbar")
                .h(px(TITLEBAR_H))
                .flex_none()
                .flex()
                .items_center()
                .bg(chrome_bg(t))
                .border_b_1()
                .border_color(hairline(t)),
        )
        // Double-click on the free space zooms the window. The second click
        // may land here because the strip reflowed: then it renames the tab
        // the first click hit, and after a × it does nothing. A tab dropped
        // on a gap is a drag, not a click.
        .on_click(cx.listener(|ws, ev: &ClickEvent, window, cx| {
            if let ClickEvent::Mouse(m) = ev {
                let moved = m.up.position - m.down.position;
                if moved.x.abs() > px(3.) || moved.y.abs() > px(3.) {
                    return;
                }
            }
            match ev.click_count() {
                1 => ws.bar_click = true,
                2 if !ws.second_tab_click(window, cx) && std::mem::take(&mut ws.bar_click) => window.zoom_window(),
                _ => {}
            }
        }))
        .children(lights_zone)
        .child(
            div()
                .flex_1()
                .min_w_0()
                .h_full()
                .flex()
                .items_center()
                .gap(px(4.))
                .pl(px(lead))
                .pr(px(8.))
                .when(!self.show_sidebar, |d| {
                    d.child(sidebar_btn(cx)).child(crate::ui::vsep())
                })
                .child(strip)
                .child(new_tab_btn)
                .child(div().flex_1().h_full().relative().child(tab_strip_probe(
                    self.tab_probe.clone(),
                    self.tab_scroll.clone(),
                    self.active,
                    cx.entity_id(),
                )))
                .child(tools),
        )
    }

    /// The header's button for an update on offer: "Update" (the percentage
    /// while it downloads, "Verifying…" while the download is checked),
    /// "Restart to update" in the accent once it is ready ("Installing…"
    /// meanwhile), and after a failure the alert icon, with the reason as
    /// its tooltip. It opens the Software update sheet. Only its icon when
    /// its label doesn't fit ([`Self::update_label_fits`]).
    fn update_button(&self, window: &Window, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        use crate::update_dialog::OfferKind;
        let Some(offer) = self.update_offer.as_ref() else {
            self.tab_probe.update_w.set(px(0.));
            return None;
        };
        let t = theme();
        let v = &offer.version;
        let (icon, label, tip): (&'static str, String, String) = match offer.kind {
            OfferKind::Get => (
                "download",
                tr!("Update").into(),
                tr!("Cefiro Terminal {} is available", v),
            ),
            OfferKind::Downloading(pct) => (
                "download",
                tr!("{pct}%", pct = pct),
                tr!("Downloading Cefiro Terminal {version} · {pct}%", version = v, pct = pct),
            ),
            OfferKind::Verifying => (
                "shield",
                tr!("Verifying…").into(),
                tr!("Verifying Cefiro Terminal {}…", v),
            ),
            OfferKind::Failed => (
                "alert",
                tr!("Update").into(),
                offer.error.clone().unwrap_or_else(|| tr!("The update failed.").into()),
            ),
            OfferKind::Restart => (
                "refresh",
                tr!("Restart to update").into(),
                tr!("Cefiro Terminal {} is ready to install", v),
            ),
            OfferKind::Installing => (
                "refresh",
                tr!("Installing…").into(),
                tr!("Installing Cefiro Terminal {}…", v),
            ),
        };
        let wide = self.update_label_fits(&label, window);
        let accent = to_hsla(t.accent);
        // Ready: the call to action, in solid accent; before, a tint of it
        // behind the neutral label.
        let solid = matches!(offer.kind, OfferKind::Restart | OfferKind::Installing);
        let (bg, hover, fg) = if solid {
            (accent, accent.opacity(0.88), on_accent(t))
        } else {
            (accent.opacity(0.14), accent.opacity(0.24), to_hsla(t.foreground))
        };
        let icon_color = if offer.kind == OfferKind::Failed {
            to_hsla(t.ansi[1])
        } else if solid {
            fg
        } else {
            accent_text(t)
        };
        let probe = self.tab_probe.clone();
        Some(
            div()
                .id("update-btn")
                .relative()
                .flex_none()
                .h(px(26.))
                .when(wide, |d| d.px(px(8.)))
                .when(!wide, |d| d.w(px(UPDATE_ICON_W)).justify_center())
                .flex()
                .items_center()
                .gap(px(6.))
                .rounded(px(6.))
                .bg(bg)
                .hover(move |d| d.bg(hover))
                .text_color(fg)
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .whitespace_nowrap()
                .cursor_pointer()
                .child(crate::ui::icon(icon, 14., icon_color))
                .when(wide, |d| d.child(label))
                .child(
                    canvas(
                        move |bounds, _, _| probe.update_w.set(bounds.size.width + px(UPDATE_BTN_GAP)),
                        |_, _, _, _| {},
                    )
                    .absolute()
                    .size_full(),
                )
                .tooltip(crate::ui::tooltip(tip))
                .on_click(cx.listener(|ws, _, window, cx| {
                    cx.stop_propagation();
                    ws.open_update_sheet(window, cx);
                })),
        )
    }

    /// Whether the update button's `label` fits in the header: only while
    /// the tab strip keeps room for a whole active tab besides it, so the
    /// label never takes width from the tab. Measured from the room the
    /// strip would have without the button (last frame's room plus what the
    /// button took then), which the choice doesn't change, so it can't
    /// flip back and forth. With the sidebar shown, that room is what is
    /// left of the window beside it.
    fn update_label_fits(&self, label: &str, window: &Window) -> bool {
        let Some(room) = self.tab_probe.room.get() else {
            return false;
        };
        let run = TextRun {
            len: label.len(),
            font: Font {
                weight: FontWeight::MEDIUM,
                ..font(".SystemUIFont")
            },
            color: to_hsla(theme().foreground),
            background_color: None,
            underline: None,
            strikethrough: None,
        };
        let text = window
            .text_system()
            .shape_line(SharedString::from(label.to_string()), px(12.), &[run], None);
        // Padding, icon and gap, then the text.
        let wide = px(8. + 14. + 6. + 8.) + text.width + px(UPDATE_BTN_GAP);
        // The strip has 2 pt of padding on each side.
        room + self.tab_probe.update_w.get() - wide >= px(TAB_MAX_W + 4.)
    }

    /// The bar under the panes, following the focused pane: its link state
    /// (click: Session details), kind and address, the gateways it goes
    /// through (click: their menu), its directory, and its input lock (⇧⌘L).
    /// Secure Keyboard Input is the pane's own pill.
    fn render_status_bar(&self, window: &Window, cx: &mut Context<Self>) -> Option<impl IntoElement + use<>> {
        if !crate::settings::get().show_status_bar {
            return None;
        }
        let term = self.focused_terminal(window, cx)?;
        let st = term.read(cx).status();
        let id = term.entity_id();
        let t = theme();
        let wide = window.viewport_size().width >= px(700.);
        let (dot, state) = link_look(st.link, t);
        let unconfirmed = term.read(cx).session().link.shell() == crate::session::ShellSize::Unavailable;
        let endpoint = if st.address.is_empty() {
            st.title.to_string()
        } else if st.kind == KindTag::Local {
            st.address.clone()
        } else {
            format!("{} · {}", st.kind.label(), st.address)
        };
        let badge = st.gateway.as_ref().map(|g| gateway_badge(g, t));
        let route_open = matches!(self.popup, Some((PopupMenu::Route(_), _)));
        // A serial port's modem lines (DTR and RTS can be clicked).
        let serial = wide
            .then(|| term.read(cx).session().serial_lines.clone())
            .flatten()
            .and_then(|l| crate::serial::status_segment(&l));
        // (locked, label, tooltip); a dashboard has no input to lock.
        let lock = (!st.is_dashboard).then(|| match st.view_only {
            Some(v) => (
                v,
                if v { tr!("View only") } else { tr!("Remote control") },
                tr!("Switch between remote control and view only"),
            ),
            None => (
                st.read_only,
                if st.read_only {
                    tr!("Read-only")
                } else {
                    tr!("Writable")
                },
                tr!("Read-only mode (⇧⌘L)"),
            ),
        });
        let control = |key: &'static str| {
            div()
                .id(key)
                .flex_none()
                .h(px(22.))
                .px(px(6.))
                .flex()
                .items_center()
                .gap(px(6.))
                .rounded(px(6.))
                .cursor_pointer()
                .hover(|d| d.bg(to_hsla(t.surface_hover)))
        };
        let mono = |text: String| div().one_line(text).font_family(mono_font()).text_size(px(12.));

        let route = badge.map(|b| {
            let text = if b.alert {
                chrome_text(t.ansi[1], t)
            } else if b.connecting {
                chrome_text(t.ansi[3], t)
            } else {
                to_hsla(t.muted)
            };
            let icon = if b.hops.iter().any(|h| h.vpn) {
                "shield"
            } else {
                "gateway"
            };
            let menu = PopupMenu::Route(id);
            control("sb-route")
                .relative()
                .flex_shrink()
                .min_w_0()
                .max_w(px(280.))
                .text_color(text)
                .when(route_open, |d| d.bg(to_hsla(t.surface_hover)))
                .tooltip(crate::ui::tooltip(b.tooltip))
                .child(crate::ui::icon(icon, 12., to_hsla(b.color)))
                .child(div().one_line(b.label))
                .child(anchor_probe(&self.anchors, "sb-route"))
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |ws, ev: &MouseDownEvent, _, cx| {
                        if !route_open {
                            let at = ws.anchor_of("sb-route", menu.corner(), ev.position);
                            ws.open_popup(menu, at, cx);
                        }
                    }),
                )
        });

        let bar = div()
            .flex_none()
            .h(px(STATUS_BAR_H))
            .w_full()
            .flex()
            .items_center()
            .gap(px(6.))
            .px(px(6.))
            .bg(chrome_bg(t))
            .border_t_1()
            .border_color(hairline(t))
            .text_size(px(12.))
            .text_color(to_hsla(t.muted))
            .whitespace_nowrap()
            .overflow_hidden()
            .child(
                control("sb-state")
                    .tooltip(crate::ui::tooltip(tr!("Session details")))
                    .child(crate::ui::status_dot(dot.map(to_hsla), 6.))
                    .child(
                        div()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(dot.map(|c| chrome_text(c, t)).unwrap_or(to_hsla(t.muted)))
                            .child(state),
                    )
                    .when(unconfirmed, |d| {
                        d.child(
                            div()
                                .text_color(chrome_text(t.ansi[3], t))
                                .child(tr!("Resize unconfirmed")),
                        )
                    })
                    .on_click(cx.listener(move |ws, _, window, cx| ws.open_session_details(id, window, cx))),
            )
            .child(crate::ui::vsep())
            .child(
                div()
                    .id("sb-endpoint")
                    .flex_shrink()
                    .min_w_0()
                    .px(px(6.))
                    .tooltip(crate::ui::tooltip(endpoint.clone()))
                    .child(mono(endpoint)),
            )
            .children(route)
            .when_some(st.cwd, |d, cwd| {
                d.child(
                    div()
                        .id("sb-cwd")
                        .flex_shrink()
                        .min_w_0()
                        .px(px(6.))
                        .flex()
                        .items_center()
                        .gap(px(6.))
                        .tooltip(crate::ui::tooltip(cwd.clone()))
                        .child(crate::ui::icon("folder", 12., to_hsla(t.muted)))
                        .child(mono(cwd)),
                )
            })
            .child(div().flex_1())
            .children(serial)
            .when_some(lock, |d, (locked, label, tip)| {
                let color = if locked {
                    chrome_text(t.ansi[3], t)
                } else {
                    to_hsla(t.muted)
                };
                d.child(
                    control("sb-lock")
                        .text_color(color)
                        .when(locked, |d| d.font_weight(FontWeight::MEDIUM))
                        .tooltip(crate::ui::tooltip(tip))
                        .child(crate::ui::icon(if locked { "lock" } else { "unlock" }, 12., color))
                        .when(locked || wide, |d| d.child(label))
                        .on_click(cx.listener(move |ws, _, window, cx| {
                            if let Some(t) = ws.find_pane(id) {
                                t.update(cx, |v, cx| v.toggle_input_lock(window, cx));
                            }
                        })),
                )
            });
        Some(keep_focus(bar))
    }

    /// The window with no tabs: the four things to do first, then, quieter,
    /// the rest of what used to be here (saved connections, local terminals,
    /// a new folder, the theme).
    fn render_welcome(&self, cx: &mut Context<Self>) -> AnyElement {
        /// Small outlined button for a shell on the welcome screen, its icon
        /// in the `color` the user gave the profile.
        fn shell_chip(id: impl Into<ElementId>, label: impl Into<SharedString>, color: Option<&str>) -> Stateful<Div> {
            let t = theme();
            div()
                .id(id)
                .max_w_full()
                .h(px(28.))
                .px(px(10.))
                .rounded(px(6.))
                .border_1()
                .border_color(hairline(t))
                .hover(|d| {
                    d.bg(to_hsla(t.surface_hover))
                        .border_color(hairline_strong(t))
                        .text_color(to_hsla(t.foreground))
                })
                .cursor_pointer()
                .flex()
                .items_center()
                .gap(px(6.))
                .text_size(px(12.))
                .text_color(to_hsla(t.muted))
                .child(crate::ui::icon(
                    "terminal",
                    14.,
                    to_hsla(color.map(color_by_name).unwrap_or(t.muted)),
                ))
                .child(div().one_line(label.into()))
        }

        let t = theme();
        let default_shell = crate::settings::effective_default_shell();
        let (locals, remotes) = self
            .sidebar
            .as_ref()
            .map(|sb| {
                let sb = sb.read(cx);
                (sb.local_profiles(), sb.remote_profiles())
            })
            .unwrap_or_default();
        let active_grad = crate::theme::active_gradient();
        // The theme, and the animated background when there is one.
        let theme_meta = match active_grad {
            Some(g) => format!("{} · {} · {}", t.name, g.name, crate::i18n::tr(g.effect_label)),
            None => tr!("{} · solid color", t.name),
        };

        let primary = |id: &'static str, icon_name: &'static str, label: &'static str, key: Option<&'static str>| {
            div()
                .id(id)
                .w_full()
                .h(px(36.))
                .px(px(10.))
                .rounded(px(6.))
                .cursor_pointer()
                .flex()
                .items_center()
                .gap(px(10.))
                .hover(|d| d.bg(to_hsla(t.surface_hover).opacity(0.75)))
                .child(crate::ui::icon(icon_name, 14., to_hsla(t.muted)))
                .child(
                    div()
                        .flex_1()
                        .one_line(label)
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(to_hsla(t.foreground)),
                )
                .when_some(key, |d, k| d.child(crate::ui::kbd(k)))
        };
        // The second level: smaller and muted, still one click away.
        let quiet = |id: ElementId, icon_name: &'static str, tint: Hsla, label: SharedString| {
            div()
                .id(id)
                .h(px(28.))
                .px(px(8.))
                .min_w_0()
                .rounded(px(6.))
                .cursor_pointer()
                .flex()
                .items_center()
                .gap(px(10.))
                .text_size(px(12.))
                .text_color(to_hsla(t.muted))
                .hover(|d| {
                    d.bg(to_hsla(t.surface_hover).opacity(0.65))
                        .text_color(to_hsla(t.foreground))
                })
                .child(crate::ui::icon(icon_name, 14., tint))
                .child(div().one_line(label))
        };
        let caption = |text: &'static str| crate::ui::heading_text(text).px(px(8.)).pt(px(16.)).pb(px(4.));

        let mut connections = div().flex().flex_col();
        let has_remotes = !remotes.is_empty();
        for (i, p) in remotes.into_iter().take(4).enumerate() {
            let tint = p.color.as_deref().map(color_by_name).unwrap_or(t.muted);
            let sub = p.subtitle();
            connections = connections.child(
                quiet(
                    ("welcome-rem", i).into(),
                    p.kind.tag().icon(),
                    to_hsla(tint),
                    p.name.clone().into(),
                )
                .child(
                    div()
                        .flex_1()
                        .one_line(sub)
                        .text_right()
                        .font_family(mono_font())
                        .text_size(px(11.)),
                )
                .on_click(cx.listener(move |ws, _, window, cx| ws.open_profile(&p, window, cx))),
            );
        }

        let local_caption = if locals.is_empty() {
            tr!("Shells")
        } else {
            tr!("Local terminals")
        };
        let mut shells = div().px(px(8.)).py(px(4.)).flex().flex_wrap().gap(px(8.));
        if !locals.is_empty() {
            for (i, p) in locals.into_iter().take(6).enumerate() {
                let label = p.name.clone();
                shells = shells.child(
                    shell_chip(("welcome-loc", i), label, p.color.as_deref())
                        .on_click(cx.listener(move |ws, _, window, cx| ws.open_profile(&p, window, cx))),
                );
            }
        } else {
            for (i, path) in self.shells.iter().take(5).enumerate() {
                let label = crate::profiles::shell_chip_label(path, &self.shells);
                let shell = path.clone();
                shells = shells.child(
                    shell_chip(("welcome-sh", i), label, None)
                        .font_family(mono_font())
                        .on_click(cx.listener(move |ws, _, window, cx| {
                            ws.open_tab(
                                Launch::Local(LocalOpts {
                                    shell: Some(shell.clone()),
                                    ..Default::default()
                                }),
                                window,
                                cx,
                            );
                        })),
                );
            }
        }
        div()
            .id("welcome-screen")
            .size_full()
            .overflow_y_scroll()
            .flex()
            .flex_col()
            .p(px(24.))
            .child(
                // Auto margins center it, and keep its top reachable by
                // scrolling when the window is too short for it.
                div()
                    .m_auto()
                    .w(px(340.))
                    .max_w_full()
                    .flex()
                    .flex_col()
                    .when(active_grad.is_some(), |d| {
                        d.p(px(20.))
                            .rounded(px(12.))
                            .bg(to_hsla(t.surface).opacity(0.92))
                            .border_1()
                            .border_color(hairline_strong(t))
                            .shadow_lg()
                    })
                    .child(
                        div()
                            .mb(px(16.))
                            .flex()
                            .items_center()
                            .gap(px(10.))
                            .child(crate::ui::cefiro_terminal_icon(40.))
                            .child(
                                div()
                                    .text_size(px(17.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(to_hsla(t.foreground))
                                    .child("Cefiro Terminal"),
                            ),
                    )
                    .child(
                        div()
                            .mx(px(-10.))
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                primary("welcome-local", "terminal", tr!("New local terminal"), Some("⌘T"))
                                    .tooltip(crate::ui::tooltip(default_shell))
                                    .on_click(cx.listener(|ws, _, window, cx| {
                                        ws.open_tab(Launch::local(), window, cx);
                                    })),
                            )
                            .child(
                                primary("welcome-search", "search", tr!("Search or connect…"), Some("⌘P"))
                                    .on_click(cx.listener(|ws, _, window, cx| ws.quick_connect(window, cx))),
                            )
                            .child(
                                primary("welcome-new-conn", "plus", tr!("New connection…"), None)
                                    .on_click(cx.listener(|ws, _, window, cx| ws.new_connection(window, cx))),
                            )
                            .child(
                                primary("welcome-settings", "settings", tr!("Settings…"), Some("⌘,"))
                                    .on_click(cx.listener(|ws, _, window, cx| ws.open_settings(window, cx))),
                            ),
                    )
                    .child(crate::ui::divider().mt(px(16.)))
                    .child(
                        div()
                            .mx(px(-8.))
                            .flex()
                            .flex_col()
                            .when(has_remotes, |d| d.child(caption(tr!("Connections"))).child(connections))
                            .child(caption(local_caption))
                            .child(shells)
                            .child(
                                div()
                                    .mt(px(12.))
                                    .flex()
                                    .items_center()
                                    .gap(px(4.))
                                    .child(
                                        quiet(
                                            "welcome-new-folder".into(),
                                            "folder-plus",
                                            to_hsla(t.muted),
                                            tr!("New folder…").into(),
                                        )
                                        .flex_none()
                                        .on_click(cx.listener(
                                            |ws, _, window, cx| {
                                                ws.group_dialog(None, None, window, cx);
                                            },
                                        )),
                                    )
                                    .child(div().flex_1())
                                    .child(
                                        quiet(
                                            "welcome-theme".into(),
                                            if active_grad.is_some() { "layers" } else { "palette" },
                                            to_hsla(t.muted),
                                            theme_meta.into(),
                                        )
                                        .tooltip(crate::ui::tooltip(tr!("Settings and themes…")))
                                        .on_click(cx.listener(|ws, _, window, cx| ws.open_settings(window, cx))),
                                    ),
                            ),
                    ),
            )
            .into_any_element()
    }
}

impl Focusable for Workspace {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

// Let GPUI reuse the vector scene between terminal frames. Its view
// cache also checks bounds and clipping. Opacity and DPI are baked into
// the scene, so invalidate the layer when either changes.
#[derive(PartialEq)]
struct GradientLayer(crate::gradients::GradientPaint, f32, f32);

impl Render for GradientLayer {
    fn render(&mut self, _: &mut Window, _: &mut Context<Self>) -> impl IntoElement {
        let cfg = self.0;
        canvas(
            |_, _, _| {},
            move |bounds, _, window, cx| {
                crate::gradients::paint_gradient(bounds, cfg, window, cx);
            },
        )
        .size_full()
    }
}

impl Render for Workspace {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.sync_open_sessions(window, cx);
        // The panes drawn below say so when their turn comes.
        for term in self.tabs.iter().flat_map(|tab| tab.leaves()) {
            term.update(cx, |v, _| v.leave_screen());
        }
        let t = theme();
        let st = crate::settings::get();
        let opacity = st.opacity;
        if opacity != self.applied_opacity {
            self.applied_opacity = opacity;
            window.set_background_appearance(if opacity < 1.0 {
                WindowBackgroundAppearance::Blurred
            } else {
                WindowBackgroundAppearance::Opaque
            });
        }
        let tab = self.tabs.get(self.active);
        let multi = tab.is_some_and(|t| t.leaves().len() > 1);
        self.split_bounds.borrow_mut().clear();
        let is_welcome = self.tabs.is_empty();
        let pc = PaneCtx {
            focused: self.focused_terminal(window, cx).map(|t| t.entity_id()),
            multi,
            zoomed: tab.and_then(|t| t.zoomed),
            bounds: &self.split_bounds,
            colors: &self.colors,
        };
        let body = match tab {
            Some(tab) => {
                let zoomed = pc
                    .zoomed
                    .filter(|_| multi)
                    .and_then(|z| tab.leaves().into_iter().find(|l| l.entity_id() == z));
                match zoomed {
                    Some(term) => render_leaf(&term, &pc, cx),
                    None => tab.root.render(&pc, cx),
                }
            }
            None => self.render_welcome(cx),
        };
        let gradient_layer = crate::theme::active_gradient().map(|preset| {
            let intensity = if is_welcome {
                (0.45 + 0.55 * st.gradient_intensity).clamp(0.45, 1.0)
            } else {
                st.gradient_intensity
            };
            let paint_cfg = crate::gradients::GradientPaint {
                preset,
                dir: st.gradient_direction,
                with_effect: st.gradient_effect,
                base_bg: t.background,
                intensity,
                scale: 1.0,
            };
            let next = GradientLayer(paint_cfg, opacity, window.scale_factor());
            if self.gradient.as_ref().is_none_or(|layer| layer.read(cx) != &next) {
                self.gradient = Some(cx.new(|_| next));
            }
            let layer = AnyView::from(self.gradient.clone().unwrap());
            use crate::gradients::Effect;
            // Grain already uses tiled textures. Repaint so texture
            // eviction never invalidates a reused scene.
            let layer = if matches!(preset.effect, Effect::FilmGrain | Effect::Mezzotint) {
                layer
            } else {
                layer.cached(div().size_full().style().clone())
            };
            div().absolute().inset_0().opacity(opacity).child(layer)
        });
        let sftp = if self.sftp_open && self.active_is_ssh(window, cx) {
            self.sftp_panel(window, cx)
        } else {
            None
        };
        let modal = self.modal.clone();
        let popup = self
            .popup
            .and_then(|(menu, at)| self.render_popup(menu, at, window, cx));
        if popup.is_none() {
            // What it acted on is gone.
            self.popup = None;
        }
        let status_bar = self.render_status_bar(window, cx);
        let broadcast = self
            .tabs
            .get(self.active)
            .and_then(|tab| tab.broadcast.as_ref())
            .filter(|g| g.active())
            .map(|g| g.count());

        div()
            .key_context("Workspace")
            .track_focus(&self.focus)
            .relative()
            .size_full()
            .flex()
            .flex_col()
            .bg(to_hsla(t.background).opacity(opacity))
            .text_color(to_hsla(t.foreground))
            .font_family(".SystemUIFont")
            .on_action(cx.listener(|ws, _: &NewTab, window, cx| {
                if ws.modal.is_some() {
                    return;
                }
                let launch = ws.local_here(window, cx);
                ws.open_tab(launch, window, cx)
            }))
            .on_action(cx.listener(|_, _: &NewWindow, _, cx| cx.defer(new_window)))
            .on_action(cx.listener(|ws, a: &ConnectGateway, window, cx| ws.request_gateway(&a.id, window, cx)))
            .on_action(|_: &Minimize, window, _| window.minimize_window())
            .on_action(|_: &Zoom, window, _| window.zoom_window())
            .on_action(|_: &About, window, cx| {
                // Info only: nothing to do with the answer.
                drop(window.prompt(
                    PromptLevel::Info,
                    &format!("Cefiro Terminal {}", env!("CARGO_PKG_VERSION")),
                    Some(tr!("Terminal and SSH, Telnet, serial, VNC and RDP client for macOS.")),
                    &[tr!("OK")],
                    cx,
                ));
            })
            .on_action(cx.listener(|ws, _: &CloseActive, window, cx| {
                if let Some(m) = ws.modal.clone() {
                    // Deferred: with nothing unsaved the sheet closes itself
                    // right away through this workspace, which is in use here.
                    if let Ok(ed) = m.clone().downcast::<ProfileEditor>() {
                        window.defer(cx, move |window, cx| {
                            ed.update(cx, |ed, cx| ed.request_close(window, cx));
                        });
                    } else if let Ok(gd) = m.clone().downcast::<crate::gateway_dialog::GatewayDialog>() {
                        window.defer(cx, move |window, cx| {
                            gd.update(cx, |gd, cx| gd.request_close(window, cx));
                        });
                    } else if let Ok(sd) = m.clone().downcast::<crate::snippets_dialog::SnippetsDialog>() {
                        window.defer(cx, move |window, cx| {
                            sd.update(cx, |sd, cx| sd.request_close(window, cx));
                        });
                    } else if let Ok(p) = m.clone().downcast::<crate::palette::Palette>() {
                        let restore = p.read(cx).restore().clone();
                        ws.close_palette(&restore, window, cx);
                    } else {
                        ws.close_modal(window, cx);
                    }
                } else if let Some(t) = ws.focused_terminal(window, cx) {
                    ws.request_close_pane(t.entity_id(), window, cx);
                } else if ws.tabs.is_empty() {
                    // Nothing left to close but the window itself. Deferred:
                    // saving the session reads this workspace.
                    let id = cx.entity_id();
                    window.defer(cx, move |window, cx| {
                        if forget_window(id, window, cx) {
                            window.remove_window();
                        }
                    });
                }
            }))
            .on_action(cx.listener(|ws, _: &SplitRight, window, cx| {
                if ws.modal.is_none() {
                    ws.split(Axis::Row, window, cx);
                }
            }))
            .on_action(cx.listener(|ws, _: &SplitDown, window, cx| {
                if ws.modal.is_none() {
                    ws.split(Axis::Column, window, cx);
                }
            }))
            .on_action(cx.listener(|ws, _: &ToggleSplitZoom, window, cx| {
                if ws.modal.is_none() {
                    ws.toggle_split_zoom(window, cx);
                }
            }))
            .on_action(cx.listener(|ws, _: &EqualizeSplits, _, cx| {
                if ws.modal.is_none() {
                    ws.equalize_splits(cx);
                }
            }))
            .on_action(cx.listener(|ws, _: &NextTab, window, cx| {
                if ws.modal.is_some() {
                    return;
                }
                let n = (ws.active + 1) % ws.tabs.len().max(1);
                ws.switch_tab(n, window, cx)
            }))
            .on_action(cx.listener(|ws, _: &PrevTab, window, cx| {
                if ws.modal.is_some() {
                    return;
                }
                let len = ws.tabs.len().max(1);
                let n = (ws.active + len - 1) % len;
                ws.switch_tab(n, window, cx)
            }))
            .on_action(cx.listener(|ws, _: &NextPane, window, cx| {
                if ws.modal.is_none() {
                    ws.cycle_pane(1, window, cx);
                }
            }))
            .on_action(cx.listener(|ws, _: &PrevPane, window, cx| {
                if ws.modal.is_none() {
                    ws.cycle_pane(-1, window, cx);
                }
            }))
            // Deferred: it reads every workspace, this one included.
            .on_action(cx.listener(|_, _: &Quit, _, cx| cx.defer(quit)))
            .on_action(cx.listener(|ws, _: &ToggleSidebar, _, cx| {
                if ws.modal.is_some() {
                    return;
                }
                ws.show_sidebar = !ws.show_sidebar;
                cx.notify();
            }))
            .on_action(cx.listener(|ws, _: &ToggleSftp, window, cx| {
                if ws.modal.is_none() {
                    ws.toggle_sftp(window, cx);
                }
            }))
            .on_action(cx.listener(|ws, _: &OpenSettings, window, cx| ws.settings_from_menu(window, cx)))
            .on_action(cx.listener(|ws, _: &OpenVmSettings, window, cx| ws.vm_settings_from_menu(window, cx)))
            // Settings › Updates with its Check now pressed (see main.rs for
            // when no window is open).
            .on_action(cx.listener(|ws, _: &CheckForUpdates, window, cx| {
                crate::settings_dialog::check_now();
                ws.open_updates_page(window, cx);
            }))
            .on_action(cx.listener(|ws, _: &FindInPanes, window, cx| {
                ws.open_tools(tools::Mode::Search, window, cx);
            }))
            .on_action(cx.listener(|ws, _: &SavedLayouts, window, cx| {
                ws.open_tools(tools::Mode::Layouts, window, cx);
            }))
            .on_action(cx.listener(|ws, _: &QuickConnect, window, cx| {
                if ws.modal.is_none() {
                    ws.quick_connect(window, cx);
                }
            }))
            .on_action(cx.listener(|ws, _: &CommandPalette, window, cx| ws.toggle_palette(window, cx)))
            .on_action(cx.listener(|ws, _: &OpenSnippets, window, cx| ws.open_snippets(window, cx)))
            .on_action(cx.listener(|ws, _: &ShowSessionDetails, window, cx| {
                if ws.modal.is_none()
                    && let Some(t) = ws.focused_terminal(window, cx)
                {
                    ws.open_session_details(t.entity_id(), window, cx);
                }
            }))
            .on_key_down(cx.listener(|ws, ev: &KeyDownEvent, window, cx| {
                let k = &ev.keystroke;
                if k.key == "escape" && ws.popup.take().is_some() {
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                if ws.modal.is_some() {
                    return;
                }
                // cmd-1..9 jump to a tab.
                if k.modifiers.platform
                    && !k.modifiers.shift
                    && let Ok(n @ 1..=9) = k.key.parse::<usize>()
                {
                    let i = if n == 9 { ws.tabs.len().saturating_sub(1) } else { n - 1 };
                    ws.switch_tab(i, window, cx);
                    cx.stop_propagation();
                }
            }))
            // Every click sequence starts clean (see `tab_click`).
            .capture_any_mouse_down(cx.listener(|ws, ev: &MouseDownEvent, _, _| {
                if ev.click_count <= 1 {
                    ws.tab_click = None;
                    ws.bar_click = false;
                }
            }))
            .on_mouse_move(cx.listener(|ws, ev: &MouseMoveEvent, window, cx| {
                if let Some(edge) = ws.dragging_panel {
                    if ev.pressed_button == Some(MouseButton::Left) {
                        let x = f32::from(ev.position.x);
                        let w = f32::from(window.viewport_size().width);
                        crate::settings::set_transient(|s| match edge {
                            PanelEdge::Sidebar => s.sidebar_width = x,
                            PanelEdge::Sftp => s.sftp_width = w - x,
                        });
                        cx.notify();
                    } else {
                        ws.dragging_panel = None;
                        crate::settings::update(|_| {});
                    }
                    return;
                }
                if ws.dragging_split.is_some() {
                    if ev.pressed_button == Some(MouseButton::Left) {
                        ws.drag_split(ev.position, cx);
                    } else {
                        ws.dragging_split = None;
                        ws.changed(cx);
                    }
                }
            }))
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|ws, _, _, cx| {
                    if ws.dragging_panel.take().is_some() {
                        // Save the width the drag left in memory.
                        crate::settings::update(|_| {});
                        cx.notify();
                    }
                    if ws.dragging_split.take().is_some() {
                        ws.changed(cx);
                    }
                }),
            )
            .child(self.render_tab_bar(window, cx))
            .when_some(broadcast, |d, count| {
                d.child(
                    div()
                        .id("stop-broadcast")
                        .flex()
                        .flex_none()
                        .items_center()
                        .justify_center()
                        .gap(px(12.))
                        .h(px(28.))
                        .bg(to_hsla(t.ansi[3]).opacity(0.23))
                        .text_color(to_hsla(t.foreground))
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .cursor_pointer()
                        .child(crate::ui::icon("split", 14., chrome_text(t.ansi[3], t)))
                        .child(tr!("Broadcasting input to {} panes", count))
                        .child(div().underline().child(tr!("Stop broadcasting")))
                        .on_click(cx.listener(|ws, _, _, cx| ws.toggle_broadcast(cx))),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_row()
                    .flex_1()
                    .min_h_0()
                    .when_some(self.sidebar.clone().filter(|_| self.show_sidebar), |d, sb| {
                        d.child(sb).child(panel_handle(PanelEdge::Sidebar, cx))
                    })
                    // Panes and the SFTP panel, with the status bar under both.
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .child(
                                div()
                                    .flex()
                                    .flex_row()
                                    .flex_1()
                                    .min_h_0()
                                    .child(
                                        div()
                                            .relative()
                                            .flex()
                                            .flex_1()
                                            .min_w_0()
                                            .min_h_0()
                                            .children(gradient_layer)
                                            .child(div().relative().flex().flex_1().min_w_0().min_h_0().child(body)),
                                    )
                                    .when_some(sftp, |d, p| d.child(panel_handle(PanelEdge::Sftp, cx)).child(p)),
                            )
                            .children(status_bar),
                    ),
            )
            .children(popup)
            .when_some(modal, |d, m| {
                d.child(
                    div()
                        .id("modal-backdrop")
                        .absolute()
                        .inset_0()
                        .flex()
                        .items_center()
                        .justify_center()
                        .bg(black().opacity(0.42))
                        // A stray click outside must not throw away what was
                        // typed in a dialog: Esc, ⌘W or its buttons close it.
                        .occlude()
                        .child(m),
                )
            })
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: gpui's `test` attribute would shadow the built-in one.
    use super::{
        Launch, SessionLink, SessionOrigin, current_gateway, gateway_badge, profile_gone, session_origin, tab_holding,
    };
    use crate::gateway::{Gateway, GatewayKind, testing::socks5_gateway};
    use crate::profiles::{Group, Profile, Store};
    use crate::ssh::SshTarget;

    /// A tab's menu and a tab being dragged follow their tab when another
    /// one closes by itself, and have no tab once theirs is gone: they never
    /// act on the neighbour that took its place.
    #[test]
    fn a_tab_is_found_by_its_pane_not_its_place() {
        // Three tabs; the menu is open on the third, whose first pane is 4.
        let tabs = vec![vec![1, 2], vec![3], vec![4, 5]];
        assert_eq!(tab_holding(tabs, &4), Some(2));
        // The second closes: the third is now where the second was.
        assert_eq!(tab_holding(vec![vec![1, 2], vec![4, 5]], &4), Some(1));
        // The menu's own tab closes: nothing takes its place.
        assert_eq!(tab_holding(vec![vec![1, 2], vec![3]], &4), None);
        // A tab moved to the front is still the same tab.
        assert_eq!(tab_holding(vec![vec![4, 5], vec![1, 2], vec![3]], &4), Some(0));
    }

    /// A restored or re-synced pane gets its gateway with the chain it is
    /// reached through (a jump inside a VPN keeps going through the VPN),
    /// and a gateway that is gone stays as `Missing`, never as "direct".
    #[test]
    fn current_gateway_keeps_its_chain() {
        let gw = |id: &str, group: Option<&str>| Gateway {
            id: id.into(),
            name: id.into(),
            group: group.map(Into::into),
            ..socks5_gateway(1)
        };
        let store = Store {
            credential_slots: Default::default(),
            groups: vec![Group {
                id: "f1".into(),
                name: "Lab".into(),
                parent: Some("gwouter".into()),
                gateway: None,
                icon: None,
            }],
            profiles: Vec::new(),
            gateways: vec![gw("gwouter", None), gw("gwinner", Some("f1"))],
        };
        let inner = current_gateway(&store, "gwinner");
        let ids: Vec<&str> = inner.hops().iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["gwouter", "gwinner"]);
        assert!(matches!(inner.kind, GatewayKind::Proxy { .. }));

        let outer = current_gateway(&store, "gwouter");
        assert!(outer.via.is_none());

        let gone = current_gateway(&store, "gwgone");
        assert_eq!(gone.kind, GatewayKind::Missing);
        assert_eq!(gone.id, "gwgone");
        // A folder id is not a gateway: still refused, never "direct".
        assert_eq!(current_gateway(&store, "f1").kind, GatewayKind::Missing);
    }

    /// The route badge lists the hops from the Mac outwards and turns red
    /// when one of them is gone.
    #[test]
    fn route_badge_flags_a_missing_hop() {
        let t = crate::theme::theme();
        let jump = Gateway {
            id: "gwjump".into(),
            name: "Bastion".into(),
            ..socks5_gateway(1)
        };
        let fine = Gateway {
            via: Some(Box::new(Gateway {
                id: "gwproxy".into(),
                name: "Proxy".into(),
                ..socks5_gateway(1)
            })),
            ..jump.clone()
        };
        let badge = gateway_badge(&fine, t);
        let names: Vec<&str> = badge.hops.iter().map(|h| h.name.as_str()).collect();
        assert_eq!(names, ["Proxy", "Bastion"]);
        assert!(!badge.alert && !badge.connecting);
        assert_eq!(badge.color, t.muted);

        let broken = Gateway {
            via: Some(Box::new(Gateway::missing("gwgone"))),
            ..jump
        };
        let badge = gateway_badge(&broken, t);
        assert!(badge.alert && badge.hops[0].missing && badge.hops[0].alert);
        assert!(!badge.hops[1].alert);
        assert_eq!(badge.color, t.ansi[1]);
    }

    #[test]
    fn origin_of_a_pane() {
        let local = Launch::local();
        let alias = Launch::Ssh(SshTarget {
            alias: Some("web".into()),
            host: "10.0.0.1".into(),
            ..Default::default()
        });
        let plain_ssh = Launch::Ssh(SshTarget {
            host: "10.0.0.1".into(),
            ..Default::default()
        });
        let serial = Launch::Serial {
            device: "/dev/cu.x".into(),
            baud: 9600,
            options: Default::default(),
        };
        // The profile wins over whatever the launch says.
        assert_eq!(
            session_origin(Some("p1"), Some(&alias), false),
            Some(SessionOrigin::Profile("p1".into()))
        );
        assert_eq!(
            session_origin(None, Some(&alias), false),
            Some(SessionOrigin::SshHost("web".into()))
        );
        assert_eq!(session_origin(None, Some(&plain_ssh), false), None);
        assert_eq!(
            session_origin(None, Some(&local), false),
            Some(SessionOrigin::LocalDefault)
        );
        assert_eq!(
            session_origin(Some(""), Some(&local), false),
            Some(SessionOrigin::LocalDefault)
        );
        assert_eq!(session_origin(None, Some(&serial), false), None);
        assert_eq!(session_origin(None, None, false), None);
        // Transient panes (a VPN's connect console) are nobody's session.
        assert_eq!(session_origin(Some("p1"), Some(&local), true), None);
    }

    #[test]
    fn worst_link_wins() {
        use crate::terminal_view::PaneLink;
        assert!(SessionLink::Down > SessionLink::Connecting && SessionLink::Connecting > SessionLink::Up);
        assert_eq!(SessionLink::from(PaneLink::Local), SessionLink::Up);
        assert_eq!(SessionLink::from(PaneLink::Connected), SessionLink::Up);
        assert_eq!(SessionLink::from(PaneLink::Connecting), SessionLink::Connecting);
        assert_eq!(SessionLink::from(PaneLink::Ended), SessionLink::Down);
        assert_eq!(SessionLink::Up.max(SessionLink::Down), SessionLink::Down);
    }

    /// "Edit connection…" is only offered while the pane's profile is saved.
    #[test]
    fn a_deleted_profile_is_gone() {
        let kept = Profile::new_local(None);
        let store = Store {
            credential_slots: Default::default(),
            groups: Vec::new(),
            profiles: vec![kept.clone()],
            gateways: Vec::new(),
        };
        assert!(!profile_gone(Some(&kept.id), &store));
        assert!(profile_gone(Some("p-deleted"), &store));
        // Opened from no profile: nothing gone (and nothing to edit either).
        assert!(!profile_gone(None, &store));
    }

    /// ⌘I opens Session Details, except on a remote desktop: there it is left
    /// to the pane, which sends it as Ctrl+I when ⌘ goes as Ctrl.
    #[test]
    fn cmd_i_is_left_to_remote_desktops() {
        use gpui::{KeyContext, Keymap, Keystroke};
        // In the order `bind_keys` registers them.
        let mut bindings = super::key_bindings();
        bindings.extend(crate::terminal_view::key_bindings());
        let keymap = Keymap::new(bindings);
        let cmd_i = [Keystroke::parse("cmd-i").unwrap()];
        let stack = |pane: &str| {
            [
                KeyContext::parse("Workspace").unwrap(),
                KeyContext::parse(pane).unwrap(),
            ]
        };
        let (terminal, _) = keymap.bindings_for_input(&cmd_i, &stack("Terminal"));
        assert_eq!(terminal.len(), 1);
        assert!(terminal[0].action().partial_eq(&super::ShowSessionDetails));
        let (remote, _) = keymap.bindings_for_input(&cmd_i, &stack("RemoteDesktop"));
        assert!(remote.is_empty());
    }

    /// ⇧⌘P opens the palette wherever the focus is; ⌘P stays quick connect.
    #[test]
    fn shift_cmd_p_is_the_palette_and_cmd_p_quick_connect() {
        use gpui::{KeyContext, Keymap, Keystroke};
        let mut bindings = super::key_bindings();
        bindings.extend(crate::terminal_view::key_bindings());
        let keymap = Keymap::new(bindings);
        for focus in ["Terminal", "RemoteDesktop", "TextInput", "TextArea"] {
            let stack = [
                KeyContext::parse("Workspace").unwrap(),
                KeyContext::parse(focus).unwrap(),
            ];
            let (palette, _) = keymap.bindings_for_input(&[Keystroke::parse("cmd-shift-p").unwrap()], &stack);
            assert_eq!(palette.len(), 1, "{focus}");
            assert!(palette[0].action().partial_eq(&super::CommandPalette), "{focus}");
            let (quick, _) = keymap.bindings_for_input(&[Keystroke::parse("cmd-p").unwrap()], &stack);
            assert_eq!(quick.len(), 1, "{focus}");
            assert!(quick[0].action().partial_eq(&super::QuickConnect), "{focus}");
        }
    }

    /// W6: a frame is relative to its own display: one saved on a big display
    /// comes back there, and never where it can't be grabbed.
    #[test]
    fn frames_fit_the_display_they_go_to() {
        use gpui::{Bounds, point, px, size};
        let big = size(px(2560.), px(1440.));
        let small = size(px(1440.), px(900.));
        let rect = |x: f32, y: f32, w: f32, h: f32| Some(Bounds::new(point(px(x), px(y)), size(px(w), px(h))));
        let saved = [1500., 700., 900., 600.];
        assert_eq!(super::frame_on(big, saved), rect(1500., 700., 900., 600.));
        // Off the small display: centered on it.
        assert_eq!(super::frame_on(small, saved), rect(270., 150., 900., 600.));
        // Bigger than the display: cut to it.
        assert_eq!(
            super::frame_on(small, [0., 0., 2000., 1200.]),
            rect(0., 0., 1440., 900.)
        );
        // Partly out to the left, as the user left it.
        assert_eq!(
            super::frame_on(small, [-100., 30., 900., 600.]),
            rect(-100., 30., 900., 600.)
        );
        assert_eq!(super::frame_on(small, [f32::NAN, 0., 900., 600.]), None);
        assert_eq!(super::frame_on(small, [0., 0., 100., 100.]), None);
    }

    /// W4: a save of the layout alone goes on naming the history each pane
    /// has on disk, and never one the user turned off; a full save writes it
    /// again.
    #[test]
    fn layout_saves_keep_the_history_of_the_last_full_one() {
        use gpui::EntityId;
        let _dir = crate::profiles::test_dir::fresh("layout-history");
        let (saved, new) = (EntityId::from(1u64), EntityId::from(2u64));
        let current = std::collections::HashMap::from([(saved, "snap-old".to_string())]);
        let history = |write, off| super::History {
            write,
            off,
            current: &current,
            written: Default::default(),
            failed: false,
        };
        let unread = || -> Option<Vec<u8>> { panic!("a layout save encodes nothing") };
        assert_eq!(
            history(false, false).snapshot(saved, unread).as_deref(),
            Some("snap-old")
        );
        assert_eq!(history(false, false).snapshot(new, unread), None);
        assert_eq!(history(false, true).snapshot(saved, unread), None);

        let mut full = history(true, false);
        let id = full.snapshot(saved, || Some(b"screen".to_vec())).unwrap();
        assert_ne!(id, "snap-old");
        assert_eq!(crate::state::read_snapshot(&id).unwrap(), b"screen");
        assert_eq!(full.written.get(&saved), Some(&id));
        assert_eq!(full.snapshot(new, || None), None, "nothing to encode");
        assert!(!full.failed && full.written.len() == 1);
    }

    /// A name can't pass for another in the confirmation by turning the text
    /// around or hiding part of it.
    #[test]
    fn requests_show_names_as_they_are() {
        use crate::cli::{Resolved, Source};
        let mut p = Profile::new_ssh(None, "db.example");
        p.name = "bank\u{202e}live\nDirect".into();
        let launch = Launch::Ssh(SshTarget {
            host: "db.example".into(),
            port: 22,
            user: "ana\u{200b}".into(),
            ..Default::default()
        });
        let (msg, detail) = super::request_prompt(&Resolved::Profile(Box::new(p)), &launch, Source::Link);
        assert_eq!(msg, "Open the connection “bank�live�Direct”?");
        assert!(
            detail.starts_with("Saved connection · SSH · ana�@db.example\n"),
            "{detail}"
        );
        assert_eq!(detail.lines().count(), 3);
    }

    /// The confirmation before opening a link or a command-line request says
    /// what and where, the route, what a remote desktop doesn't share, and
    /// who asked.
    #[test]
    fn requests_say_what_where_and_who_asked() {
        use crate::cli::{Resolved, Source, parse_link, parse_ssh_spec, target_launch};
        let ssh = crate::ssh_config::SshConfig::default();
        let launch = target_launch(&parse_link("rdp://u@win:3390").unwrap(), &ssh);
        let r = Resolved::Launch {
            launch: Box::new(launch.clone()),
            title: "u@win:3390".into(),
        };
        let (msg, detail) = super::request_prompt(&r, &launch, Source::Link);
        assert_eq!(msg, "Connect to u@win:3390?");
        let lines: Vec<&str> = detail.lines().collect();
        assert_eq!(
            lines,
            [
                "RDP · u@win:3390",
                "Direct from this Mac.",
                "The Mac's clipboard is not shared with this session.",
                "A link asked to open it. Connect only if you expected it.",
            ]
        );
        let launch = target_launch(&parse_ssh_spec("bob@[::1]:2222").unwrap(), &ssh);
        let r = Resolved::Launch {
            launch: Box::new(launch.clone()),
            title: "bob@::1".into(),
        };
        let (_, detail) = super::request_prompt(&r, &launch, Source::CommandLine);
        assert_eq!(
            detail.lines().collect::<Vec<_>>(),
            [
                "SSH · bob@[::1]:2222",
                "Direct from this Mac.",
                "Requested from the command line."
            ]
        );
        // A saved connection through a gateway names the gateway.
        let mut p = Profile::new_ssh(None, "db.example");
        p.name = "DB".into();
        let mut launch = Launch::Ssh(SshTarget::resolve("ana@db.example", &ssh));
        launch.set_gateway(Some(Gateway {
            name: "Office".into(),
            ..socks5_gateway(1)
        }));
        let (msg, detail) = super::request_prompt(&Resolved::Profile(Box::new(p)), &launch, Source::CommandLine);
        assert_eq!(msg, "Open the connection “DB”?");
        assert_eq!(
            detail.lines().collect::<Vec<_>>(),
            [
                "Saved connection · SSH · ana@db.example",
                "Goes through Office",
                "Requested from the command line."
            ]
        );
    }
}
