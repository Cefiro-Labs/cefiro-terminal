//! Connection sidebar behaving like a native macOS file explorer:
//! nested folders, left-click to select/expand, double-click to connect,
//! right-click context menus, drag-and-drop organization, and fuzzy search
//! with quick connect. Gateways sit in the same tree as profiles (in folders
//! or at the root). Rows are compact (one line) or detailed (with the
//! address) per Settings, and mark the sessions open in their window: a dot
//! per open connection and an accent stripe on the focused one. Icons are
//! neutral: only a color the user gave a connection or a gateway tints its
//! icon. Every row comes from [`list_row`] and [`row_label`], so chevrons,
//! icons, names, marks and counts share the same columns at every level. The
//! footer creates connections, folders and gateways and opens Settings.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::time::{Duration, SystemTime};

use crate::theme::Rgb;
use crate::ui::{OneLine, heading_text};
use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::menu::{Entry as MenuEntry, context_menu_at};
use crate::profiles::{Group, KindTag, Launch, Profile, Store};
use crate::ssh::SshTarget;
use crate::ssh_config::SshConfig;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{
    chrome_text, color_by_name, ensure_min_contrast, hairline, hairline_strong, mono_font, surface_elevated,
    surface_elevated_hover, theme, to_hsla,
};
use crate::workspace::{OpenSessions, SessionLink, SessionOrigin, Workspace};

const UNGROUPED: &str = "_none";
const SSH_CONFIG: &str = "_ssh_config";
/// Interval between background checks for changes to profiles.toml and ~/.ssh/config.
const AUTO_RELOAD_INTERVAL: Duration = Duration::from_secs(5);
/// Height of a one-line row (compact connections, folders, gateways).
const ROW_H: f32 = 32.;
/// Height of a connection with its address under the name.
const ROW_H_DETAILED: f32 = 44.;
/// Margin on both sides of the search box, the rows and the footer.
const SIDE: f32 = 8.;
/// Where what a row holds starts, and ends on the other side: its margin,
/// its border and its padding. Captions and messages line up with it.
const TEXT_X: f32 = SIDE + 1. + 8.;
/// What a level of the tree moves its rows.
const INDENT: f32 = 16.;
/// The column of the chevrons: one of 12 and the gap after it. Rows with no
/// chevron skip it, so their icons line up with those of folders.
const CHEVRON_COL: f32 = 20.;
/// Accent over the chrome that marks the row of the active session.
const ACTIVE_TINT: f32 = 0.14;

type WatchStamp = Vec<(PathBuf, Option<(SystemTime, u64, u64)>)>;

/// Share the parsed SSH configuration between window reloads. Called on
/// the background executor, including metadata checks on included files.
fn sidebar_ssh_config() -> std::sync::Arc<SshConfig> {
    use std::sync::{Arc, Mutex};
    struct Cached {
        config: Arc<SshConfig>,
        signature: WatchStamp,
    }
    static CACHE: Mutex<Option<Cached>> = Mutex::new(None);
    let mut slot = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(prev) = slot.as_ref()
        && prev.signature == watch_signature(prev.config.watch_paths())
    {
        return prev.config.clone();
    }
    let config = Arc::new(SshConfig::load_default());
    let signature = watch_signature(config.watch_paths());
    *slot = Some(Cached {
        config: config.clone(),
        signature,
    });
    config
}

fn watch_signature(paths: &[PathBuf]) -> WatchStamp {
    paths
        .iter()
        .map(|p| {
            let meta = std::fs::metadata(p).ok().map(|m| {
                #[cfg(unix)]
                let ino = std::os::unix::fs::MetadataExt::ino(&m);
                #[cfg(not(unix))]
                let ino = 0u64;
                (m.modified().unwrap_or(SystemTime::UNIX_EPOCH), m.len(), ino)
            });
            (p.clone(), meta)
        })
        .collect()
}

#[derive(Clone)]
struct Item {
    name: String,
    subtitle: String,
    group: String,
    folder_path: String,
    kind: KindTag,
    /// Saved profile, or None for a ~/.ssh/config host (and the generic
    /// "Local terminal" row).
    profile: Option<Profile>,
    launch: Launch,
}

/// The icon color of a row: the one the user gave its profile, else neutral
/// (brighter for the active session). Resolved when drawn, so it follows
/// theme changes.
fn item_color(item: &Item, active: bool) -> Rgb {
    let t = theme();
    let neutral = if active { t.foreground } else { t.muted };
    item.profile
        .as_ref()
        .and_then(|p| p.color.as_deref())
        .map_or(neutral, color_by_name)
}

/// The sessions a profile's row stands for. `default_cover` is the root
/// local profile shown instead of "Local terminal": it also stands for the
/// local shells opened without a profile.
fn profile_origins(id: &str, default_cover: Option<&str>) -> Vec<SessionOrigin> {
    let mut origins = vec![SessionOrigin::Profile(id.to_string())];
    if default_cover == Some(id) {
        origins.push(SessionOrigin::LocalDefault);
    }
    origins
}

/// The sessions the row of `item` stands for (see [`profile_origins`]).
fn item_origins(item: &Item, default_cover: Option<&str>) -> Vec<SessionOrigin> {
    match &item.profile {
        Some(p) => profile_origins(&p.id, default_cover),
        None if item.group == SSH_CONFIG => vec![SessionOrigin::SshHost(item.name.clone())],
        None => vec![SessionOrigin::LocalDefault],
    }
}

/// What a window has open of a row.
#[derive(Clone, Copy, Default, Debug, PartialEq)]
struct RowSession {
    /// Panes open, and the worst of their links.
    open: Option<(usize, SessionLink)>,
    /// The focused pane is one of them.
    active: bool,
}

impl RowSession {
    /// The line it adds to the row's tooltip.
    fn describe(&self) -> Option<String> {
        let (n, link) = self.open?;
        Some(match link {
            SessionLink::Down => tr!("No connection").to_string(),
            SessionLink::Connecting => tr!("Connecting…").to_string(),
            SessionLink::Up if n > 1 => tr!("{n} sessions open", n = n),
            SessionLink::Up => tr!("Session open").to_string(),
        })
    }
}

/// The sessions of `open` that a row standing for `origins` shows.
fn session_of(open: &OpenSessions, origins: &[SessionOrigin]) -> RowSession {
    let mut s = RowSession::default();
    for o in origins {
        if let Some(&(n, link)) = open.open.get(o) {
            s.open = Some(match s.open {
                Some((m, worst)) => (m + n, worst.max(link)),
                None => (n, link),
            });
        }
        s.active |= open.active.as_ref() == Some(o);
    }
    s
}

/// How a connection's row is drawn.
#[derive(Clone, Copy)]
struct RowState {
    /// The click or keyboard cursor.
    selected: bool,
    /// Accent ring on the selection: where the keyboard acts.
    ring: bool,
    session: RowSession,
}

/// How the rows of one frame are drawn.
#[derive(Clone, Copy)]
struct Look {
    /// One line per connection (Settings › Appearance); the address shows on hover.
    compact: bool,
    /// The list has the keyboard: its selected row gets a focus ring.
    list_focused: bool,
    /// The sidebar's width, in points.
    width: f32,
}

#[derive(Clone, PartialEq, Eq)]
enum SelectedNode {
    Folder(String),
    Profile(String),
    SshHost(String),
    Gateway(String),
}

/// The row that got the first click of the current multi-click. The list
/// can change under the pointer before the second click of a double-click
/// (the first opened a search hit, or folded a folder), and that click must
/// not then fold or open whatever row is there now.
#[derive(Default)]
struct ClickArm(Option<SelectedNode>);

impl ClickArm {
    /// A mouse button went down on the list: a first click starts over.
    fn press(&mut self, click_count: usize) {
        if click_count <= 1 {
            self.0 = None;
        }
    }

    /// Whether a click on the row of `node` acts: a first click always does
    /// (and arms the row), a later one only on the row the first landed on.
    fn click(&mut self, node: &SelectedNode, click_count: usize) -> bool {
        if click_count <= 1 {
            self.0 = Some(node.clone());
            true
        } else {
            self.0.as_ref() == Some(node)
        }
    }
}

#[derive(Clone)]
enum ContextTarget {
    Root,
    Local,
    LocalSection,
    LocalProfile(Box<Profile>),
    Folder(Group),
    Profile(Box<Profile>),
    SshHost(Box<Item>),
    Gateway(Box<crate::gateway::Gateway>),
    /// The footer's create menu, for things inside this folder or gateway.
    Create(Option<String>),
}

/// «Export…» for a folder or gateway (with what is inside it), or
/// «Export connections…» for a choice of everything.
fn export_entry(id: Option<String>) -> MenuEntry {
    let label = match id {
        Some(_) => tr!("Export…"),
        None => tr!("Export connections…"),
    };
    MenuEntry::item(label, move |window, cx| {
        let id = id.clone();
        window.defer(cx, move |window, cx| {
            crate::transfer_dialog::open(crate::transfer_dialog::Mode::Export, id, window, cx)
        });
    })
}

fn import_entry() -> MenuEntry {
    MenuEntry::item(tr!("Import connections…"), |window, cx| {
        window.defer(cx, |window, cx| {
            crate::transfer_dialog::open(crate::transfer_dialog::Mode::Import, None, window, cx)
        });
    })
}

#[derive(Clone)]
enum DraggedNode {
    Profile {
        id: String,
        label: String,
    },
    Folder {
        id: String,
        label: String,
    },
    Gateway {
        id: String,
        label: String,
        icon: &'static str,
    },
}

impl Render for DraggedNode {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let (icon_name, label) = match self {
            DraggedNode::Profile { label, .. } => ("server", label.clone()),
            DraggedNode::Folder { label, .. } => ("folder", label.clone()),
            DraggedNode::Gateway { label, icon, .. } => (*icon, label.clone()),
        };
        div()
            .px(px(10.))
            .h(px(28.))
            .flex()
            .items_center()
            .gap(px(6.))
            .rounded(px(6.))
            .bg(surface_elevated(t))
            .border_1()
            .border_color(hairline_strong(t))
            .shadow_md()
            .text_size(px(12.))
            .font_weight(FontWeight::MEDIUM)
            .text_color(to_hsla(t.foreground))
            .font_family(".SystemUIFont")
            .child(crate::ui::icon(icon_name, 14., to_hsla(t.muted)))
            .child(label)
    }
}

pub struct Sidebar {
    workspace: WeakEntity<Workspace>,
    groups: Vec<Group>,
    gateways: Vec<crate::gateway::Gateway>,
    items: Vec<Item>,
    error: Option<String>,
    /// A drag and drop is being saved (off the interface thread).
    moving: bool,
    search: Entity<TextInput>,
    query: String,
    /// Selected index while filtering with the search box.
    selected: usize,
    /// Selected node in file-explorer mode.
    selected_node: Option<SelectedNode>,
    /// Where the current multi-click began (see [`ClickArm`]).
    click_arm: ClickArm,
    collapsed: HashSet<String>,
    /// Profiles per folder, subfolders included (computed on reload).
    totals: std::collections::HashMap<String, usize>,
    menu: Option<(ContextTarget, Point<Pixels>)>,
    focus: FocusHandle,
    scroll: ScrollHandle,
    /// Children added to the list in the last render, and where each
    /// selectable node landed: for ↑ ↓ and scrolling it into view.
    child_count: Cell<usize>,
    rows: RefCell<Vec<(SelectedNode, usize)>>,
    /// Where each search row ↑ ↓ reach landed (hits, then quick connect).
    search_rows: RefCell<Vec<usize>>,
    /// The highlighted search row is scrolled into view once it is drawn.
    reveal_search_row: Cell<bool>,
    /// The footer's "New connection" button (window coordinates), where
    /// its menu opens.
    create_anchor: Rc<Cell<Bounds<Pixels>>>,
    /// The create menu was open when the press on its chevron began (and
    /// closed it): that click must not open it again.
    create_menu_was_open: bool,
    watch_paths: Vec<PathBuf>,
    watch_sig: WatchStamp,
    reload_task: Option<Task<()>>,
    /// Sessions open in this window (pushed by the workspace).
    pub(crate) open_sessions: OpenSessions,
    _sub: Subscription,
    _watch: Task<()>,
    _tunnels: Task<()>,
}

/// Subsequence match; lower score is better. None = no match.
fn fuzzy(query: &str, text: &str) -> Option<i32> {
    if query.trim().is_empty() {
        return None;
    }
    crate::palette::fuzzy_score(&crate::palette::fold(query.trim()), &crate::palette::fold(text)).map(|s| -s)
}

#[derive(PartialEq, Eq)]
enum SearchTarget {
    Profile(String, String),
    Alias(String, String),
    Gateway(String),
    Direct,
}
struct Results {
    hits: Vec<Item>,
    gateways: Vec<crate::gateway::Gateway>,
    direct: bool,
}
impl Results {
    fn len(&self) -> usize {
        self.hits.len() + self.gateways.len() + usize::from(self.direct)
    }
    fn target(&self, i: usize) -> Option<SearchTarget> {
        if let Some(item) = self.hits.get(i) {
            let route = crate::route::route(&item.launch);
            return Some(match &item.profile {
                Some(p) => SearchTarget::Profile(p.id.clone(), route),
                None => SearchTarget::Alias(item.name.clone(), route),
            });
        }
        if let Some(g) = self.gateways.get(i - self.hits.len()) {
            return Some(SearchTarget::Gateway(g.id.clone()));
        }
        (self.direct && i == self.len() - 1).then_some(SearchTarget::Direct)
    }
    fn initial(&self, q: &str) -> usize {
        let i = default_row(q, &self.hits);
        if is_address(q) && i == self.hits.len() {
            self.len().saturating_sub(1)
        } else {
            i
        }
    }
    fn restore(&self, old: Option<SearchTarget>) -> usize {
        (0..self.len()).find(|&i| self.target(i) == old).unwrap_or(usize::MAX)
    }
}

/// Whether what was typed in the search box is an address to connect to,
/// `user@host` or `user@host:port`, and not words to search for.
fn is_address(query: &str) -> bool {
    let query = query.trim();
    !query.contains(char::is_whitespace)
        && query
            .split_once('@')
            .is_some_and(|(user, host)| !user.is_empty() && !host.is_empty() && !host.contains('@'))
}

/// The search row that Return acts on until ↑ ↓ move it, for `hits` (the
/// results, in order; the row that connects to what was typed comes after
/// them). The first result, unless an address was typed: then the result
/// named exactly so or with that very SSH address (a saved profile brings its
/// settings), else what was typed. The other results only resemble it: a
/// profile is never opened in place of the address asked for.
fn default_row(query: &str, hits: &[Item]) -> usize {
    if !is_address(query) {
        return 0;
    }
    let typed = query.trim();
    let address = typed.strip_suffix(":22").unwrap_or(typed);
    hits.iter()
        .position(|hit| {
            hit.name.eq_ignore_ascii_case(typed)
                || (hit.kind == KindTag::Ssh && hit.subtitle.eq_ignore_ascii_case(address))
        })
        .unwrap_or(hits.len())
}

impl Sidebar {
    pub fn new(workspace: WeakEntity<Workspace>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        // The ⌘P hint and the clear button sit over the end of the field.
        let search = cx.new(|cx| {
            TextInput::new(tr!("Search or user@host"), cx)
                .with_icon("search")
                .with_trailing_room(26.)
        });
        let sub = cx.subscribe_in(&search, window, |sb, input, ev: &InputEvent, window, cx| {
            match ev {
                InputEvent::Changed => {
                    sb.query = input.read(cx).text().to_string();
                    sb.selected = sb.results().initial(&sb.query);
                    // Below the results it may be out of view.
                    sb.reveal_search_row.set(sb.selected > 0);
                }
                InputEvent::Up => {
                    if !sb.query.is_empty() {
                        sb.selected = sb.selected.min(sb.results().len()).saturating_sub(1);
                        sb.scroll_to_search_row();
                    }
                }
                InputEvent::Down => {
                    if !sb.query.is_empty() {
                        let last = sb.results().len().saturating_sub(1);
                        sb.selected = sb.selected.checked_add(1).unwrap_or(0).min(last);
                        sb.scroll_to_search_row();
                    }
                }
                InputEvent::Submit => sb.submit(window, cx),
                InputEvent::Cancel => {
                    sb.clear_search(cx);
                    if let Some(ws) = sb.workspace.upgrade() {
                        ws.update(cx, |ws, cx| ws.focus_active(window, cx));
                    }
                }
            }
            cx.notify();
        });
        // VPN tunnel states change on their own: redraw when they do.
        let tunnels = cx.spawn(async move |this, cx| {
            let mut seen = crate::vmd::generation();
            loop {
                cx.background_executor().timer(std::time::Duration::from_secs(1)).await;
                let now = crate::vmd::generation();
                if now != seen {
                    seen = now;
                    if this.update(cx, |_, cx| cx.notify()).is_err() {
                        break;
                    }
                }
            }
        });
        let watch = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(AUTO_RELOAD_INTERVAL).await;
                let Ok((paths, prev_sig)) = this.update(cx, |sb, _| (sb.watch_paths.clone(), sb.watch_sig.clone()))
                else {
                    break;
                };
                let next_sig = cx
                    .background_executor()
                    .spawn(async move { watch_signature(&paths) })
                    .await;
                if next_sig != prev_sig
                    && this
                        .update(cx, |sb, cx| {
                            sb.reload(cx);
                            cx.notify();
                        })
                        .is_err()
                {
                    break;
                }
            }
        });
        let mut s = Self {
            workspace,
            groups: Vec::new(),
            gateways: Vec::new(),
            items: Vec::new(),
            error: None,
            moving: false,
            search,
            query: String::new(),
            selected: 0,
            selected_node: None,
            click_arm: ClickArm::default(),
            collapsed: crate::settings::get().collapsed_folders.into_iter().collect(),
            totals: Default::default(),
            menu: None,
            focus: cx.focus_handle(),
            scroll: ScrollHandle::new(),
            child_count: Cell::new(0),
            rows: RefCell::new(Vec::new()),
            search_rows: RefCell::new(Vec::new()),
            reveal_search_row: Cell::new(false),
            create_anchor: Rc::new(Cell::new(Bounds::default())),
            create_menu_was_open: false,
            watch_paths: Vec::new(),
            watch_sig: Vec::new(),
            reload_task: None,
            open_sessions: Default::default(),
            _sub: sub,
            _watch: watch,
            _tunnels: tunnels,
        };
        s.reload(cx);
        s
    }

    /// The workspace's open sessions of this window; repaints only on a change.
    pub fn set_open_sessions(&mut self, s: OpenSessions, cx: &mut Context<Self>) {
        if self.open_sessions != s {
            self.open_sessions = s;
            cx.notify();
        }
    }

    fn counted(&self, list: Stateful<Div>) -> Stateful<Div> {
        self.child_count.set(self.child_count.get() + 1);
        list
    }

    /// Scroll the highlighted search row into view.
    fn scroll_to_search_row(&self) {
        if let Some(ix) = self.search_rows.borrow().get(self.selected) {
            self.scroll.scroll_to_item(*ix);
        }
    }

    /// The root local profile shown instead of "Local terminal": the first
    /// one that just opens the default shell.
    fn default_cover(&self) -> Option<String> {
        let shell = crate::settings::effective_default_shell();
        self.items
            .iter()
            .filter(|i| i.group == UNGROUPED && i.kind == KindTag::Local)
            .filter_map(|i| i.profile.as_ref())
            .find(|p| p.is_plain_default_shell(&shell))
            .map(|p| p.id.clone())
    }

    /// The name of the folder or gateway `id`, if it exists.
    fn container_name(&self, id: &str) -> Option<String> {
        self.groups
            .iter()
            .find(|g| g.id == id)
            .map(|g| g.name.clone())
            .or_else(|| self.gateways.iter().find(|g| g.id == id).map(|g| g.name.clone()))
    }

    /// Where the footer creates things: the selected folder or gateway, or
    /// the one holding the selected connection (else the root).
    fn create_target(&self) -> Option<String> {
        match self.selected_node.as_ref()? {
            SelectedNode::Folder(id) | SelectedNode::Gateway(id) => {
                Some(id.clone()).filter(|id| self.container_name(id).is_some())
            }
            n @ SelectedNode::Profile(_) => self.item_for(n).map(|i| i.group).filter(|g| g != UNGROUPED),
            SelectedNode::SshHost(_) => None,
        }
    }

    fn toggle_folder(&mut self, id: &str) {
        if !self.collapsed.remove(id) {
            self.collapsed.insert(id.to_string());
        }
        self.save_collapsed();
    }

    /// Folded folders survive restarts.
    fn save_collapsed(&self) {
        let mut v: Vec<String> = self.collapsed.iter().cloned().collect();
        v.sort();
        crate::settings::update(|s| s.collapsed_folders = v);
    }

    fn select_node(&mut self, node: SelectedNode) {
        if let Some((_, ix)) = self.rows.borrow().iter().find(|(n, _)| *n == node) {
            self.scroll.scroll_to_item(*ix);
        }
        self.selected_node = Some(node);
    }

    fn item_for(&self, node: &SelectedNode) -> Option<Item> {
        self.items
            .iter()
            .find(|i| match (node, &i.profile) {
                (SelectedNode::Profile(id), Some(p)) => &p.id == id,
                (SelectedNode::SshHost(name), None) => &i.name == name && i.group == SSH_CONFIG,
                _ => false,
            })
            .cloned()
    }

    /// Arrow keys walk the tree like Finder's list view: ← folds or goes to
    /// the parent folder, → unfolds, Intro opens a connection or toggles a folder.
    fn on_tree_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if !self.query.is_empty() || ev.keystroke.modifiers.modified() {
            return;
        }
        let order: Vec<SelectedNode> = self.rows.borrow().iter().map(|(n, _)| n.clone()).collect();
        if order.is_empty() {
            return;
        }
        let pos = self
            .selected_node
            .as_ref()
            .and_then(|s| order.iter().position(|n| n == s));
        // The folder or gateway a node hangs from, as a node.
        let folder_of = |sb: &Self, n: &SelectedNode| -> Option<SelectedNode> {
            let parent = match n {
                SelectedNode::Folder(id) => sb.groups.iter().find(|g| &g.id == id)?.parent.clone(),
                SelectedNode::Profile(_) => sb.item_for(n).map(|i| i.group),
                SelectedNode::Gateway(id) => sb.gateways.iter().find(|g| &g.id == id)?.group.clone(),
                SelectedNode::SshHost(_) => None,
            }?;
            if sb.gateways.iter().any(|g| g.id == parent) {
                Some(SelectedNode::Gateway(parent))
            } else if sb.groups.iter().any(|g| g.id == parent) {
                Some(SelectedNode::Folder(parent))
            } else {
                None
            }
        };
        match ev.keystroke.key.as_str() {
            "down" => {
                let next = pos.map_or(0, |p| (p + 1).min(order.len() - 1));
                self.select_node(order[next].clone());
            }
            "up" => {
                let next = pos.map_or(order.len() - 1, |p| p.saturating_sub(1));
                self.select_node(order[next].clone());
            }
            "left" => match self.selected_node.clone() {
                Some(SelectedNode::Folder(id) | SelectedNode::Gateway(id)) if !self.collapsed.contains(&id) => {
                    self.toggle_folder(&id)
                }
                Some(n) => {
                    if let Some(parent) = folder_of(self, &n) {
                        self.select_node(parent);
                    }
                }
                None => return,
            },
            "right" => match self.selected_node.clone() {
                Some(SelectedNode::Folder(id) | SelectedNode::Gateway(id)) if self.collapsed.contains(&id) => {
                    self.toggle_folder(&id)
                }
                Some(_) => {
                    if let Some(p) = pos.filter(|p| p + 1 < order.len()) {
                        self.select_node(order[p + 1].clone());
                    }
                }
                None => return,
            },
            "enter" => match self.selected_node.clone() {
                Some(SelectedNode::Folder(id)) => self.toggle_folder(&id),
                Some(SelectedNode::Gateway(id)) => {
                    if let Some(g) = self.gateways.iter().find(|g| g.id == id).cloned() {
                        self.with_ws(cx, |ws, cx| ws.gateway_dialog(Some(g), None, window, cx));
                    }
                }
                Some(n) => {
                    if let Some(item) = self.item_for(&n) {
                        self.open(&item, window, cx);
                    }
                }
                None => return,
            },
            _ => return,
        }
        cx.stop_propagation();
        cx.notify();
    }

    /// Show an error from an operation started elsewhere (e.g. the workspace).
    pub fn show_error(&mut self, error: String, cx: &mut Context<Self>) {
        self.error = Some(error);
        cx.notify();
    }

    pub fn reload(&mut self, cx: &mut Context<Self>) {
        // Replacing the task cancels delivery of an older configuration.
        self.reload_task = Some(cx.spawn(async move |this, cx| {
            let (ssh, watch_paths, sig, store, aliases) = cx
                .background_executor()
                .spawn(async move {
                    let ssh = sidebar_ssh_config();
                    let mut watch_paths = vec![crate::profiles::path()];
                    for p in ssh.watch_paths() {
                        if !watch_paths.contains(p) {
                            watch_paths.push(p.clone());
                        }
                    }
                    let sig = watch_signature(&watch_paths);
                    let mut aliases = Vec::new();
                    for alias in ssh.hosts() {
                        let t = SshTarget::resolve(&alias, &ssh);
                        aliases.push(Item {
                            subtitle: format!("{}@{}", t.user, t.host),
                            name: alias,
                            group: SSH_CONFIG.into(),
                            folder_path: "~/.ssh/config".into(),
                            kind: KindTag::Ssh,
                            profile: None,
                            launch: Launch::Ssh(t),
                        });
                    }
                    (ssh, watch_paths, sig, Store::load(), aliases)
                })
                .await;
            let _ = this.update(cx, |sb, cx| {
                let old = sb.results().target(sb.selected);
                sb.watch_sig = sig;
                sb.watch_paths = watch_paths;
                let mut items = Vec::new();
                match store {
                    Ok(store) => {
                        sb.error = None;
                        sb.groups = store.groups.clone();
                        sb.gateways = store.gateways.clone();
                        for p in &store.profiles {
                            let valid_folder = p.group.clone().filter(|g| store.container_exists(g));
                            let folder_path = valid_folder
                                .as_deref()
                                .map(|fid| store.folder_path(fid))
                                .unwrap_or_default();
                            let group = valid_folder.unwrap_or_else(|| UNGROUPED.into());
                            let launch = store.launch(p, &ssh);
                            let subtitle = p.subtitle();
                            items.push(Item {
                                name: p.name.clone(),
                                subtitle,
                                group,
                                folder_path,
                                kind: p.kind.tag(),
                                launch,
                                profile: Some(p.clone()),
                            });
                        }
                    }
                    Err(e) => sb.error = Some(e),
                }
                items.extend(aliases);
                sb.items = items;
                if !sb.query.trim().is_empty() {
                    sb.selected = sb.results().restore(old);
                    sb.reveal_search_row.set(true);
                }
                sb.totals = sb
                    .groups
                    .iter()
                    .map(|g| &g.id)
                    .chain(sb.gateways.iter().map(|g| &g.id))
                    .map(|id| (id.clone(), sb.folder_total(id, &mut HashSet::new())))
                    .collect();
                cx.notify();
            });
        }));
    }

    pub fn focus_search(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.clear_search(cx);
        self.search.read(cx).focus(window);
        cx.notify();
    }

    /// Configured local terminal profiles (cached from the last reload).
    pub fn local_profiles(&self) -> Vec<Profile> {
        self.items
            .iter()
            .filter_map(|i| i.profile.as_ref())
            .filter(|p| p.kind.tag() == KindTag::Local)
            .cloned()
            .collect()
    }

    /// Saved non-local connection profiles (cached from the last reload).
    pub fn remote_profiles(&self) -> Vec<Profile> {
        self.items
            .iter()
            .filter_map(|i| i.profile.as_ref())
            .filter(|p| p.kind.tag() != KindTag::Local)
            .cloned()
            .collect()
    }

    fn clear_search(&mut self, cx: &mut Context<Self>) {
        self.query.clear();
        self.selected = 0;
        self.search.update(cx, |s, cx| {
            s.set_text("");
            cx.notify();
        });
    }

    /// Items matching the query (name, subtitle, or folder path), best first.
    fn results(&self) -> Results {
        let query = self.query.trim();
        if query.is_empty() {
            return Results {
                hits: vec![],
                gateways: vec![],
                direct: false,
            };
        }
        let gateways = self
            .gateways
            .iter()
            .filter(|g| {
                fuzzy(query, &g.name).is_some()
                    || fuzzy(query, &g.subtitle()).is_some()
                    || fuzzy(query, g.kind.label()).is_some()
            })
            .cloned()
            .collect();
        let mut v: Vec<(i32, usize, Item)> = self
            .items
            .iter()
            .enumerate()
            .filter_map(|(i, h)| {
                let s = fuzzy(&self.query, &h.name)
                    .or_else(|| fuzzy(query, &h.subtitle).map(|s| 1000 + s))
                    .or_else(|| {
                        (!h.folder_path.is_empty())
                            .then(|| fuzzy(&self.query, &h.folder_path).map(|s| s + 2000))
                            .flatten()
                    })?;
                Some((s, i, h.clone()))
            })
            .collect();
        v.sort_by_key(|(s, i, _)| (*s, *i));
        Results {
            hits: v.into_iter().map(|(_, _, h)| h).collect(),
            gateways,
            direct: true,
        }
    }

    /// Only the visible, selected result can act on Return.
    fn submit(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let results = self.results();
        match results.target(self.selected) {
            Some(SearchTarget::Profile(..) | SearchTarget::Alias(..)) => {
                self.open(&results.hits[self.selected], window, cx)
            }
            Some(SearchTarget::Gateway(_)) => {
                let g = results.gateways[self.selected - results.hits.len()].clone();
                self.clear_search(cx);
                self.with_ws(cx, |ws, cx| ws.gateway_dialog(Some(g), None, window, cx));
            }
            Some(SearchTarget::Direct) => self.quick_connect(window, cx),
            None => {}
        }
    }

    /// SSH to what was typed: an alias, user@host or user@host:port
    /// (resolved against ~/.ssh/config).
    fn quick_connect(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.query.trim().is_empty() {
            return;
        }
        let t = SshTarget::resolve(self.query.trim(), &SshConfig::load_default());
        self.clear_search(cx);
        if let Some(ws) = self.workspace.upgrade() {
            ws.update(cx, |ws, cx| ws.open_tab(Launch::Ssh(t), window, cx));
        }
    }

    fn open(&mut self, item: &Item, window: &mut Window, cx: &mut Context<Self>) {
        self.clear_search(cx);
        let Some(ws) = self.workspace.upgrade() else { return };
        let item = item.clone();
        ws.update(cx, |ws, cx| match &item.profile {
            Some(p) => ws.open_profile(p, window, cx),
            None => ws.open_tab(item.launch.clone(), window, cx),
        });
        cx.notify();
    }

    fn with_ws(&self, cx: &mut Context<Self>, f: impl FnOnce(&mut Workspace, &mut Context<Workspace>)) {
        if let Some(ws) = self.workspace.upgrade() {
            ws.update(cx, f);
        }
    }

    fn handle_drop(&mut self, dragged: &DraggedNode, target_folder: Option<String>, cx: &mut Context<Self>) {
        // Moved off the interface thread (the catalogue is written durably);
        // a drop while the previous one is still saving is ignored.
        if self.moving {
            return;
        }
        self.moving = true;
        let dragged = dragged.clone();
        let target = target_folder.clone();
        let job = cx.background_executor().spawn(async move {
            Store::edit(|s| match &dragged {
                DraggedNode::Profile { id, .. } => s.move_profile(id, target.clone()),
                DraggedNode::Folder { id, .. } => s.move_folder(id, target.clone()),
                DraggedNode::Gateway { id, .. } => s.move_gateway(id, target.clone()),
            })
        });
        cx.spawn(async move |this, cx| {
            let res = job.await;
            let _ = this.update(cx, |this, cx| {
                this.moving = false;
                match res {
                    Ok(true) => {
                        if let Some(fid) = &target_folder
                            && this.collapsed.remove(fid)
                        {
                            this.save_collapsed();
                        }
                        this.error = None;
                        this.with_ws(cx, |ws, cx| ws.profiles_changed(cx));
                    }
                    Ok(false) => {}
                    Err(e) => {
                        this.error = Some(e);
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    fn new_profile(&self, group: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        let p = Profile::new_ssh(group, "");
        self.with_ws(cx, |ws, cx| ws.edit_profile(p, false, window, cx));
    }

    /// A ~/.ssh/config host copied into a new, editable profile.
    fn save_as_profile(&self, item: &Item, window: &mut Window, cx: &mut Context<Self>) {
        let p = Profile::new_ssh(None, item.name.clone());
        self.with_ws(cx, |ws, cx| ws.edit_profile(p, false, window, cx));
    }

    /// Connections and gateways inside the folder or gateway `folder_id`,
    /// counting everything nested in it.
    fn folder_total(&self, folder_id: &str, visited: &mut HashSet<String>) -> usize {
        if !visited.insert(folder_id.to_string()) {
            return 0;
        }
        let direct = self.items.iter().filter(|i| i.group == folder_id).count()
            + self
                .gateways
                .iter()
                .filter(|g| g.group.as_deref() == Some(folder_id))
                .count();
        let nested: usize = self
            .groups
            .iter()
            .filter(|g| g.parent.as_deref() == Some(folder_id))
            .map(|child| child.id.clone())
            .chain(
                self.gateways
                    .iter()
                    .filter(|g| g.group.as_deref() == Some(folder_id))
                    .map(|g| g.id.clone()),
            )
            .collect::<Vec<_>>()
            .iter()
            .map(|child| self.folder_total(child, visited))
            .sum();
        direct + nested
    }

    /// "Go to open session": shows a pane of `origins`, when this window has one.
    fn go_to_session(&self, origins: Vec<SessionOrigin>) -> Option<MenuEntry> {
        let mut origins: Vec<SessionOrigin> = origins
            .into_iter()
            .filter(|o| self.open_sessions.open.contains_key(o))
            .collect();
        if origins.is_empty() {
            return None;
        }
        // The focused one first, so going there stays put.
        origins.sort_by_key(|o| self.open_sessions.active.as_ref() != Some(o));
        Some(MenuEntry::item(tr!("Go to open session"), move |window, cx| {
            if let Some(Some(ws)) = window.root::<Workspace>() {
                ws.update(cx, |ws, cx| {
                    origins.iter().any(|o| ws.focus_origin(o, window, cx));
                });
            }
        }))
    }

    fn render_context_menu(
        &self,
        target: ContextTarget,
        pos: Point<Pixels>,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let weak = cx.entity().downgrade();
        let w = weak.clone();
        let on_close = Rc::new(move |_: &mut Window, cx: &mut App| {
            let _ = w.update(cx, |sb, cx| {
                sb.menu = None;
                cx.notify();
            });
        });
        // The create menu opens upward from the footer; the rest at the pointer.
        let corner = if matches!(target, ContextTarget::Create(_)) {
            Corner::BottomLeft
        } else {
            Corner::TopLeft
        };
        let cover = self.default_cover();

        let entries: Vec<MenuEntry> = match target {
            ContextTarget::Folder(g) => {
                let (w1, w2, w3, w4, w5) = (weak.clone(), weak.clone(), weak.clone(), weak.clone(), weak.clone());
                let (id_prof, id_sub, id_gw, id_exp) = (g.id.clone(), g.id.clone(), g.id.clone(), g.id.clone());
                let (g_edit, g_del) = (g.clone(), g);
                vec![
                    MenuEntry::item(tr!("New connection here…"), move |window, cx| {
                        let _ = w1.update(cx, |sb, cx| sb.new_profile(Some(id_prof.clone()), window, cx));
                    }),
                    MenuEntry::item(tr!("New gateway here…"), move |window, cx| {
                        let f = id_gw.clone();
                        let _ = w5.update(cx, |sb, cx| {
                            sb.with_ws(cx, |ws, cx| ws.gateway_dialog(None, Some(f), window, cx))
                        });
                    }),
                    MenuEntry::item(tr!("New subfolder…"), move |window, cx| {
                        let p = id_sub.clone();
                        let _ = w2.update(cx, |sb, cx| {
                            sb.with_ws(cx, |ws, cx| ws.group_dialog(None, Some(p), window, cx))
                        });
                    }),
                    MenuEntry::Separator,
                    MenuEntry::item(tr!("Rename / move…"), move |window, cx| {
                        let f = g_edit.clone();
                        let _ = w3.update(cx, |sb, cx| {
                            sb.with_ws(cx, |ws, cx| ws.group_dialog(Some(f), None, window, cx))
                        });
                    }),
                    export_entry(Some(id_exp)),
                    MenuEntry::item(tr!("Delete folder…"), move |window, cx| {
                        let f = g_del.clone();
                        let _ = w4.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.delete_group(f, window, cx)));
                    })
                    .danger(),
                ]
            }
            ContextTarget::Profile(p) => {
                let p = *p;
                let go_to = self.go_to_session(profile_origins(&p.id, cover.as_deref()));
                let (w1, w2, w3, w4, w5) = (weak.clone(), weak.clone(), weak.clone(), weak.clone(), weak.clone());
                let (p1, p2, p3, p4, p5) = (p.clone(), p.clone(), p.clone(), p.clone(), p);
                go_to
                    .into_iter()
                    .chain([
                        MenuEntry::item(tr!("Connect"), move |window, cx| {
                            let _ = w1.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.open_profile(&p1, window, cx)));
                        }),
                        MenuEntry::item(tr!("Open in a split"), move |window, cx| {
                            let _ = w2.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| ws.open_profile_in_split(&p2, window, cx))
                            });
                        }),
                        MenuEntry::Separator,
                        MenuEntry::item(tr!("Edit connection…"), move |window, cx| {
                            let p = p3.clone();
                            let _ = w3.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| ws.edit_profile(p, true, window, cx))
                            });
                        }),
                        MenuEntry::item(tr!("Duplicate"), move |_, cx| {
                            let p = p4.clone();
                            let _ = w4.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.duplicate_profile(p, cx)));
                        }),
                        MenuEntry::Separator,
                        MenuEntry::item(tr!("Delete connection…"), move |window, cx| {
                            let p = p5.clone();
                            let _ = w5.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.delete_profile(p, window, cx)));
                        })
                        .danger(),
                    ])
                    .collect()
            }
            ContextTarget::SshHost(item) => {
                let item = *item;
                let go_to = self.go_to_session(item_origins(&item, None));
                let (w1, w2, w3) = (weak.clone(), weak.clone(), weak.clone());
                let (i1, i2, i3) = (item.clone(), item.clone(), item);
                go_to
                    .into_iter()
                    .chain([
                        MenuEntry::item(tr!("Connect"), move |window, cx| {
                            let _ = w1.update(cx, |sb, cx| sb.open(&i1, window, cx));
                        }),
                        MenuEntry::item(tr!("Open in a split"), move |window, cx| {
                            let launch = i2.launch.clone();
                            let title = Some(i2.name.clone());
                            let _ = w2.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| {
                                    ws.open_in_split(launch, title, None, Default::default(), window, cx)
                                })
                            });
                        }),
                        MenuEntry::Separator,
                        MenuEntry::item(tr!("Save as connection…"), move |window, cx| {
                            let _ = w3.update(cx, |sb, cx| sb.save_as_profile(&i3, window, cx));
                        }),
                    ])
                    .collect()
            }
            ContextTarget::Local => {
                let go_to = self.go_to_session(vec![SessionOrigin::LocalDefault]);
                let (w1, w2, w4) = (weak.clone(), weak.clone(), weak.clone());
                go_to
                    .into_iter()
                    .chain([
                        MenuEntry::item(tr!("Open new tab"), move |window, cx| {
                            let _ = w1.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| ws.open_tab(Launch::local(), window, cx))
                            });
                        }),
                        MenuEntry::item(tr!("Open in a split"), move |window, cx| {
                            let _ = w2.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| {
                                    ws.open_in_split(Launch::local(), None, None, Default::default(), window, cx)
                                })
                            });
                        }),
                        MenuEntry::Separator,
                        MenuEntry::item(tr!("Change default shell…"), move |window, cx| {
                            let _ = w4.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| {
                                    ws.open_settings_tab(crate::settings_dialog::Tab::Behavior, window, cx)
                                })
                            });
                        }),
                    ])
                    .collect()
            }
            ContextTarget::LocalSection => {
                let w2 = weak.clone();
                vec![MenuEntry::item(tr!("Change default shell…"), move |window, cx| {
                    let _ = w2.update(cx, |sb, cx| {
                        sb.with_ws(cx, |ws, cx| {
                            ws.open_settings_tab(crate::settings_dialog::Tab::Behavior, window, cx)
                        })
                    });
                })]
            }
            ContextTarget::LocalProfile(p) => {
                let p = *p;
                let go_to = self.go_to_session(profile_origins(&p.id, cover.as_deref()));
                let (w1, w2, w3, w4, w6) = (weak.clone(), weak.clone(), weak.clone(), weak.clone(), weak.clone());
                let (p1, p2, p3, p4, p5) = (p.clone(), p.clone(), p.clone(), p.clone(), p);
                go_to
                    .into_iter()
                    .chain([
                        MenuEntry::item(tr!("Open new tab"), move |window, cx| {
                            let _ = w1.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.open_profile(&p1, window, cx)));
                        }),
                        MenuEntry::item(tr!("Open in a split"), move |window, cx| {
                            let _ = w2.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| ws.open_profile_in_split(&p2, window, cx))
                            });
                        }),
                        MenuEntry::Separator,
                        MenuEntry::item(tr!("Edit…"), move |window, cx| {
                            let p = p3.clone();
                            let _ = w3.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| ws.edit_profile(p, true, window, cx))
                            });
                        }),
                        MenuEntry::item(tr!("Duplicate"), move |_, cx| {
                            let p = p4.clone();
                            let _ = w4.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.duplicate_profile(p, cx)));
                        }),
                        MenuEntry::Separator,
                        MenuEntry::item(tr!("Delete…"), move |window, cx| {
                            let p = p5.clone();
                            let _ = w6.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.delete_profile(p, window, cx)));
                        })
                        .danger(),
                    ])
                    .collect()
            }
            ContextTarget::Gateway(g) => {
                let g = *g;
                let (w1, w2, w3) = (weak.clone(), weak.clone(), weak.clone());
                let in_vm = g.kind.in_vm();
                let st = in_vm.then(|| crate::vmd::state(&g.id));
                let can_connect = matches!(
                    st,
                    Some(crate::vmd::TunnelState::Off | crate::vmd::TunnelState::Down(_))
                );
                let connected = matches!(
                    st,
                    Some(
                        crate::vmd::TunnelState::Up
                            | crate::vmd::TunnelState::Connecting
                            | crate::vmd::TunnelState::Down(_)
                    )
                );
                let log_of = Some((g.id.clone(), g.name.clone()));
                let (g1, g2, g3, g4) = (g.clone(), g.clone(), g.clone(), g);
                let (w5, w6, w7) = (weak.clone(), weak.clone(), weak.clone());
                let (id_prof, id_gw, id_dir) = (g4.id.clone(), g4.id.clone(), g4.id.clone());
                let id_exp = g4.id.clone();
                // What hangs from a gateway goes out through it.
                let mut entries = vec![
                    MenuEntry::item(tr!("New connection here…"), move |window, cx| {
                        let _ = w5.update(cx, |sb, cx| sb.new_profile(Some(id_prof.clone()), window, cx));
                    }),
                    MenuEntry::item(tr!("New gateway here…"), move |window, cx| {
                        let f = id_gw.clone();
                        let _ = w6.update(cx, |sb, cx| {
                            sb.with_ws(cx, |ws, cx| ws.gateway_dialog(None, Some(f), window, cx))
                        });
                    }),
                    MenuEntry::item(tr!("New folder here…"), move |window, cx| {
                        let f = id_dir.clone();
                        let _ = w7.update(cx, |sb, cx| {
                            sb.with_ws(cx, |ws, cx| ws.group_dialog(None, Some(f), window, cx))
                        });
                    }),
                    MenuEntry::Separator,
                ];
                if can_connect {
                    let label = if matches!(st, Some(crate::vmd::TunnelState::Down(_))) {
                        tr!("Reconnect VPN")
                    } else {
                        tr!("Connect VPN")
                    };
                    entries.push(MenuEntry::item(label, move |window, cx| {
                        let id = g4.id.clone();
                        let _ = w3.update(cx, |sb, cx| {
                            sb.with_ws(cx, |ws, cx| ws.connect_gateway(&id, window, cx))
                        });
                    }));
                }
                if connected {
                    entries.push(MenuEntry::item(tr!("Disconnect VPN"), move |_, _| {
                        let g = g3.clone();
                        std::thread::spawn(move || crate::vmd::disconnect(&g));
                    }));
                }
                if can_connect || connected {
                    entries.push(MenuEntry::Separator);
                }
                entries.push(MenuEntry::item(tr!("Edit gateway…"), move |window, cx| {
                    let g = g1.clone();
                    let _ = w1.update(cx, |sb, cx| {
                        sb.with_ws(cx, |ws, cx| ws.gateway_dialog(Some(g), None, window, cx))
                    });
                }));
                if in_vm {
                    entries.push(MenuEntry::item(tr!("Logs"), move |window, cx| {
                        let log_of = log_of.clone();
                        window.defer(cx, move |window, cx| crate::logs_dialog::open(log_of, window, cx));
                    }));
                }
                entries.extend([
                    export_entry(Some(id_exp)),
                    MenuEntry::Separator,
                    MenuEntry::item(tr!("Delete gateway…"), move |window, cx| {
                        let g = g2.clone();
                        let _ = w2.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.delete_gateway(g, window, cx)));
                    })
                    .danger(),
                ]);
                entries
            }
            ContextTarget::Root => {
                let (w1, w3, w4) = (weak.clone(), weak.clone(), weak.clone());
                vec![
                    MenuEntry::item(tr!("New connection…"), move |window, cx| {
                        let _ = w1.update(cx, |sb, cx| sb.new_profile(None, window, cx));
                    }),
                    MenuEntry::item(tr!("New folder…"), move |window, cx| {
                        let _ = w3.update(cx, |sb, cx| {
                            sb.with_ws(cx, |ws, cx| ws.group_dialog(None, None, window, cx))
                        });
                    }),
                    MenuEntry::item(tr!("New gateway…"), move |window, cx| {
                        let _ = w4.update(cx, |sb, cx| {
                            sb.with_ws(cx, |ws, cx| ws.gateway_dialog(None, None, window, cx))
                        });
                    }),
                    MenuEntry::Separator,
                    import_entry(),
                    export_entry(None),
                ]
            }
            ContextTarget::Create(parent) => {
                let (w1, w2, w3, w4) = (weak.clone(), weak.clone(), weak.clone(), weak.clone());
                let (in_prof, in_dir, in_gw) = (parent.clone(), parent.clone(), parent.clone());
                // Names where the first three go; local terminals live under "On this Mac".
                let caption = parent
                    .as_deref()
                    .and_then(|id| self.container_name(id))
                    .map(|name| MenuEntry::label(tr!("In “{}”", name)));
                caption
                    .into_iter()
                    .chain([
                        MenuEntry::item(tr!("New connection…"), move |window, cx| {
                            let _ = w1.update(cx, |sb, cx| sb.new_profile(in_prof.clone(), window, cx));
                        })
                        .icon("server"),
                        MenuEntry::item(tr!("New folder…"), move |window, cx| {
                            let p = in_dir.clone();
                            let _ = w2.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| ws.group_dialog(None, p, window, cx))
                            });
                        })
                        .icon("folder-plus"),
                        MenuEntry::item(tr!("New gateway…"), move |window, cx| {
                            let f = in_gw.clone();
                            let _ = w3.update(cx, |sb, cx| {
                                sb.with_ws(cx, |ws, cx| ws.gateway_dialog(None, f, window, cx))
                            });
                        })
                        .icon("gateway"),
                        MenuEntry::Separator,
                        MenuEntry::item(tr!("New local terminal…"), move |window, cx| {
                            let _ = w4.update(cx, |sb, cx| sb.with_ws(cx, |ws, cx| ws.new_local_profile(window, cx)));
                        })
                        .icon("terminal"),
                        MenuEntry::Separator,
                        import_entry().icon("download"),
                        export_entry(None).icon("upload"),
                    ])
                    .collect()
            }
        };

        context_menu_at(window, pos, corner, entries, on_close).into_any_element()
    }

    /// A connection's row: kind icon, name (with the address under it when
    /// `detailed`, after the folder path with `show_path`) and, with
    /// sessions open in this window, their mark.
    fn row(
        &self,
        id: impl Into<ElementId>,
        item: &Item,
        st: RowState,
        indent_px: f32,
        detailed: bool,
        show_path: bool,
    ) -> Stateful<Div> {
        let subtitle = if show_path && !item.folder_path.is_empty() {
            match item.launch.gateway() {
                Some(gw) => format!("{} · {}", gw.name, item.subtitle),
                None => format!("{} · {}", item.subtitle, item.folder_path),
            }
        } else {
            item.subtitle.clone()
        };
        // Long names and addresses get cut with "…": show them whole on
        // hover, and always when the address is not shown at all.
        let long = show_path || !detailed || subtitle.chars().count() > 28 || item.name.chars().count() > 24;
        let session = st.session.describe();
        let tip = (long || session.is_some()).then(|| {
            let mut tip = format!("{}\n{}", item.name, item.subtitle);
            if show_path && !item.folder_path.is_empty() {
                tip.push('\n');
                tip.push_str(&item.folder_path);
            }
            if let Some(line) = &session {
                tip.push('\n');
                tip.push_str(line);
            }
            tip
        });
        let active = st.session.active;
        let row = list_row(id, indent_px, detailed).when_some(tip, |d, tip| d.tooltip(crate::ui::tooltip(tip)));
        let fill = row_fill(st.selected, active);
        row_state(row, st.selected, st.ring, active)
            .child(crate::ui::icon(
                item.kind.icon(),
                14.,
                to_hsla(item_color(item, active)),
            ))
            .child(row_label(item.name.clone(), detailed.then_some(subtitle), fill))
            .when(show_path && st.selected, |d| d.child(crate::ui::kbd("↩")))
            .when_some(st.session.open, |d, (_, link)| d.child(session_mark(link, fill)))
    }

    /// "SSH · query" at the end of the search results: connects to what was
    /// typed, like Return does when nothing matches or an address was typed.
    fn quick_row(&self, query: &str, highlighted: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        let row =
            list_row("quick-connect", 0., false).tooltip(crate::ui::tooltip(tr!("Connect over SSH to “{}”", query)));
        row_state(row, highlighted, highlighted, false)
            .child(crate::ui::icon("terminal", 14., to_hsla(theme().muted)))
            .child(row_label(format!("SSH · {query}"), None, row_fill(highlighted, false)))
            .when(highlighted, |d| d.child(crate::ui::kbd("↩")))
            .on_click(cx.listener(|sb, _, window, cx| {
                cx.stop_propagation();
                sb.quick_connect(window, cx);
            }))
    }

    /// A gateway in the tree (or in the search results). In the tree it is a
    /// container like a folder: a click folds it, what hangs from it goes out
    /// through it, and things can be dropped on it. Double-click edits it.
    /// VPN gateways show their tunnel's state: a dot, plus the word when it
    /// is connecting or down (in the address line of detailed rows; in a
    /// compact row only when it leaves room for the name).
    fn gateway_row(
        &self,
        i: usize,
        g: crate::gateway::Gateway,
        indent_px: f32,
        tree: bool,
        look: Look,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let t = theme();
        let detailed = !tree || !look.compact;
        let collapsed = self.collapsed.contains(&g.id);
        let has_children = self.container_has_children(&g.id);
        let total = self.totals.get(&g.id).copied().unwrap_or(0);
        let (gid_toggle, gid_drop) = (g.id.clone(), g.id.clone());
        let node_id = SelectedNode::Gateway(g.id.clone());
        let is_selected = if tree {
            self.selected_node.as_ref() == Some(&node_id)
        } else {
            self.selected == i
        };
        self.rows.borrow_mut().push((node_id.clone(), self.child_count.get()));
        let (sel_click, sel_right) = (node_id.clone(), node_id);
        let fill = row_fill(is_selected, false);
        let drag = DraggedNode::Gateway {
            id: g.id.clone(),
            label: g.name.clone(),
            icon: g.kind.icon(),
        };
        let color = g.color.as_deref().map_or(t.muted, color_by_name);
        let (edit, menu) = (g.clone(), g.clone());
        let raw_subtitle = g.subtitle();
        let mut subtitle = raw_subtitle.clone();
        // VPN gateways: the tunnel's state, with a high-contrast dot (or hollow ring when off).
        let tunnel = g.kind.in_vm().then(|| crate::vmd::state(&g.id));
        let mut tip = format!("{}\n{}", g.name, raw_subtitle);
        let badge = tunnel.as_ref().map(|st| {
            let (label, state_color) = match st {
                crate::vmd::TunnelState::Up => (tr!("connected"), Some(t.ansi[2])),
                crate::vmd::TunnelState::Connecting => (tr!("connecting"), Some(t.ansi[3])),
                crate::vmd::TunnelState::Down(reason) => {
                    tip = tr!("{}\n{}\nStatus: {}", g.name, raw_subtitle, reason);
                    (tr!("down"), Some(t.ansi[1]))
                }
                crate::vmd::TunnelState::Off => (tr!("disconnected"), None),
            };
            subtitle = tr!("{} · {label}", g.kind.label(), label = label);
            if !matches!(st, crate::vmd::TunnelState::Down(_)) {
                tip = tr!("{}\n{}\nStatus: {label}", g.name, raw_subtitle, label = label);
            }
            // Problems read without color too (detailed rows say it below the
            // name), when that leaves room for the name.
            let say = !detailed
                && matches!(
                    st,
                    crate::vmd::TunnelState::Connecting | crate::vmd::TunnelState::Down(_)
                )
                && fits_state_word(look.width - indent_px, label, total);
            state_mark(state_color, say.then_some(label), fill)
        });
        let id = (if tree { "gateway" } else { "gateway-hit" }, i);
        let row = list_row(id, indent_px, detailed).tooltip(crate::ui::tooltip(tip));
        row_state(row, is_selected, is_selected && (!tree || look.list_focused), false)
            .when(tree, |d| {
                d.drag_over::<DraggedNode>(move |s, _, _, _| {
                    s.bg(to_hsla(t.accent).opacity(0.14))
                        .border_color(to_hsla(t.accent).opacity(0.55))
                })
                .on_drop(cx.listener(move |sb, d: &DraggedNode, _, cx| {
                    sb.handle_drop(d, Some(gid_drop.clone()), cx);
                }))
                .child(expander(collapsed, has_children))
            })
            .child(crate::ui::icon(g.kind.icon(), 14., to_hsla(color)))
            .child(row_label(g.name.clone(), detailed.then_some(subtitle), fill))
            .when_some(badge, |d, badge| d.child(badge))
            .when(tree, |d| d.child(count_label(total, fill)))
            .when(!tree && is_selected, |d| d.child(crate::ui::kbd(tr!("Edit ↩"))))
            .on_click(cx.listener(move |sb, ev: &ClickEvent, window, cx| {
                cx.stop_propagation();
                if !sb.click_arm.click(&sel_click, ev.click_count()) {
                    return;
                }
                sb.selected_node = Some(sel_click.clone());
                sb.menu = None;
                // A click folds it like a folder; the second click of a
                // double-click undoes that and opens the editor.
                if tree && ev.click_count() <= 2 {
                    sb.toggle_folder(&gid_toggle);
                }
                if !tree || ev.click_count() >= 2 {
                    if !tree {
                        sb.clear_search(cx);
                    }
                    let g = edit.clone();
                    sb.with_ws(cx, |ws, cx| ws.gateway_dialog(Some(g), None, window, cx));
                } else {
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |sb, ev: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    sb.selected_node = Some(sel_right.clone());
                    sb.menu = Some((ContextTarget::Gateway(Box::new(menu.clone())), ev.position));
                    cx.notify();
                }),
            )
            .on_drag(drag, |d, _, _, cx| cx.new(|_| d.clone()))
            .into_any_element()
    }

    /// A connection of the tree or a ~/.ssh/config host: a click selects
    /// it, a double-click opens it in a new tab.
    fn profile_row(&self, i: usize, item: &Item, indent_px: f32, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let node_id = match &item.profile {
            Some(p) => SelectedNode::Profile(p.id.clone()),
            None => SelectedNode::SshHost(item.name.clone()),
        };
        let is_selected = self.selected_node.as_ref() == Some(&node_id);
        let st = RowState {
            selected: is_selected,
            ring: is_selected && look.list_focused,
            // Only root local profiles stand in for "Local terminal".
            session: session_of(&self.open_sessions, &item_origins(item, None)),
        };
        self.rows.borrow_mut().push((node_id.clone(), self.child_count.get()));
        let open_item = item.clone();
        let ctx_target = match &item.profile {
            Some(p) => ContextTarget::Profile(Box::new(p.clone())),
            None => ContextTarget::SshHost(Box::new(item.clone())),
        };
        let sel_click = node_id.clone();
        let sel_right = node_id;

        let base = self
            .row(("item", i), item, st, indent_px, !look.compact, false)
            .on_click(cx.listener(move |sb, ev: &ClickEvent, window, cx| {
                cx.stop_propagation();
                if !sb.click_arm.click(&sel_click, ev.click_count()) {
                    return;
                }
                sb.selected_node = Some(sel_click.clone());
                sb.menu = None;
                if ev.click_count() >= 2 {
                    sb.open(&open_item, window, cx);
                } else {
                    cx.notify();
                }
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |sb, ev: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    sb.selected_node = Some(sel_right.clone());
                    sb.menu = Some((ctx_target.clone(), ev.position));
                    cx.notify();
                }),
            );

        if let Some(p) = &item.profile {
            let drag = DraggedNode::Profile {
                id: p.id.clone(),
                label: p.name.clone(),
            };
            base.on_drag(drag, |d, _, _, cx| cx.new(|_| d.clone()))
                .into_any_element()
        } else {
            base.into_any_element()
        }
    }

    /// The row of folder `g` at `depth` in the tree.
    fn folder_row(&self, g: Group, depth: usize, look: Look, cx: &mut Context<Self>) -> AnyElement {
        let t = theme();
        let collapsed = self.collapsed.contains(&g.id);
        let has_children = self.container_has_children(&g.id);
        let is_selected = self.selected_node.as_ref() == Some(&SelectedNode::Folder(g.id.clone()));
        let total = self.totals.get(&g.id).copied().unwrap_or(0);
        let fill = row_fill(is_selected, false);
        let gid_toggle = g.id.clone();
        let gid_drop = g.id.clone();
        let g_ctx = g.clone();
        let drag_folder = DraggedNode::Folder {
            id: g.id.clone(),
            label: g.name.clone(),
        };

        let id = SharedString::from(format!("folder-{}", g.id));
        let folder_row = list_row(id, depth as f32 * INDENT, false);
        let folder_row = row_state(folder_row, is_selected, is_selected && look.list_focused, false)
            .drag_over::<DraggedNode>(move |s, _, _, _| {
                s.bg(to_hsla(t.accent).opacity(0.14))
                    .border_color(to_hsla(t.accent).opacity(0.55))
            })
            .on_drop(cx.listener(move |sb, d: &DraggedNode, _, cx| {
                sb.handle_drop(d, Some(gid_drop.clone()), cx);
            }))
            .on_drag(drag_folder, |d, _, _, cx| cx.new(|_| d.clone()))
            .child(expander(collapsed, has_children))
            .child(crate::ui::icon("folder", 14., to_hsla(t.muted)))
            .child(row_label(g.name.clone(), None, fill))
            .child(count_label(total, fill))
            .on_click(cx.listener(move |sb, ev: &ClickEvent, _, cx| {
                cx.stop_propagation();
                let node = SelectedNode::Folder(gid_toggle.clone());
                if !sb.click_arm.click(&node, ev.click_count()) {
                    return;
                }
                sb.selected_node = Some(node);
                sb.menu = None;
                sb.toggle_folder(&gid_toggle);
                cx.notify();
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |sb, ev: &MouseDownEvent, _, cx| {
                    cx.stop_propagation();
                    sb.selected_node = Some(SelectedNode::Folder(g_ctx.id.clone()));
                    sb.menu = Some((ContextTarget::Folder(g_ctx.clone()), ev.position));
                    cx.notify();
                }),
            );
        self.rows
            .borrow_mut()
            .push((SelectedNode::Folder(g.id.clone()), self.child_count.get()));
        folder_row.into_any_element()
    }

    /// The connections tree (see [`tree_rows`]).
    fn render_tree(&self, list: &mut Stateful<Div>, look: Look, cx: &mut Context<Self>) {
        let parents: Vec<&str> = self
            .items
            .iter()
            .map(|i| {
                // Local shells at the root have their own section.
                if i.group == UNGROUPED && i.kind == KindTag::Local {
                    ""
                } else {
                    i.group.as_str()
                }
            })
            .collect();
        let rows = tree_rows(&self.groups, &self.gateways, &parents, &self.collapsed);
        // With folders or gateways about, a connection's icon lines up with
        // theirs (past their chevron) at every level.
        let shift = if self.groups.is_empty() && self.gateways.is_empty() {
            0.
        } else {
            CHEVRON_COL
        };
        for (node, depth) in rows {
            let indent = depth as f32 * INDENT;
            let row = match node {
                TreeNode::Folder(i) => self.folder_row(self.groups[i].clone(), depth, look, cx),
                TreeNode::Gateway(i) => self.gateway_row(i, self.gateways[i].clone(), indent, true, look, cx),
                TreeNode::Item(i) => self.profile_row(i, &self.items[i].clone(), indent + shift, look, cx),
            };
            *list = self.counted(std::mem::replace(list, div().id("tmp"))).child(row);
        }
    }

    /// Whether anything hangs from the folder or gateway `id`.
    fn container_has_children(&self, id: &str) -> bool {
        self.groups.iter().any(|c| c.parent.as_deref() == Some(id))
            || self.gateways.iter().any(|g| g.group.as_deref() == Some(id))
            || self.items.iter().any(|i| i.group == id)
    }

    /// "New connection" with a menu for the rest of what can be created
    /// (opening upward), and Settings. New things go where
    /// [`Self::create_target`] says.
    fn render_footer(&self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let target = self.create_target();
        let tip = match target.as_deref().and_then(|id| self.container_name(id)) {
            Some(name) => tr!("New connection in “{}”", name),
            None => tr!("New connection").to_string(),
        };
        let menu_open = matches!(self.menu, Some((ContextTarget::Create(_), _)));
        let anchor = self.create_anchor.clone();
        let (in_new, in_menu) = (target.clone(), target);
        let new_btn = div()
            .id("new-profile")
            .flex_1()
            .min_w_0()
            .h(px(28.))
            .px(px(10.))
            .flex()
            .items_center()
            .justify_center()
            .gap(px(6.))
            .rounded_l(px(6.))
            .bg(surface_elevated(t))
            .border_1()
            .border_color(hairline_strong(t))
            .text_size(px(13.))
            .font_weight(FontWeight::MEDIUM)
            .text_color(to_hsla(t.foreground))
            .cursor_pointer()
            .hover(|d| d.bg(surface_elevated_hover(t)))
            .tooltip(crate::ui::tooltip(tip))
            .child(crate::ui::icon("plus", 14., to_hsla(t.foreground)))
            .child(div().one_line(tr!("New connection")))
            .on_click(cx.listener(move |sb, _, window, cx| sb.new_profile(in_new.clone(), window, cx)));
        let menu_btn = div()
            .id("new-menu")
            .flex_none()
            .w(px(26.))
            .h(px(28.))
            .flex()
            .items_center()
            .justify_center()
            .rounded_r(px(6.))
            .bg(if menu_open {
                surface_elevated_hover(t)
            } else {
                surface_elevated(t)
            })
            .border_t_1()
            .border_r_1()
            .border_b_1()
            .border_color(hairline_strong(t))
            .cursor_pointer()
            .hover(|d| d.bg(surface_elevated_hover(t)))
            .tooltip(crate::ui::tooltip(tr!("New folder, gateway or local terminal")))
            .child(crate::ui::icon("chevron-down", 12., to_hsla(t.muted)))
            // Runs before the open menu closes itself on this same press
            // (it is drawn later, so its capture handler comes after).
            .capture_any_mouse_down(cx.listener(|sb, _, _, _| {
                sb.create_menu_was_open = matches!(sb.menu, Some((ContextTarget::Create(_), _)));
            }))
            .on_click(cx.listener(move |sb, _, _, cx| {
                // A click on the chevron of the open menu just closes it.
                if std::mem::take(&mut sb.create_menu_was_open) {
                    cx.notify();
                    return;
                }
                // Above the split button, its left edges lined up.
                let b = sb.create_anchor.get();
                let at = point(b.left(), b.top() - px(4.));
                sb.menu = Some((ContextTarget::Create(in_menu.clone()), at));
                cx.notify();
            }));
        div()
            .flex_none()
            .w_full()
            .min_w_0()
            .overflow_hidden()
            .flex()
            .items_center()
            .gap(px(8.))
            .px(px(SIDE))
            .py(px(8.))
            .border_t_1()
            .border_color(hairline(t))
            .child(
                div()
                    .relative()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .child(
                        canvas(move |bounds, _, _| anchor.set(bounds), |_, _, _, _| {})
                            .absolute()
                            .size_full(),
                    )
                    .child(new_btn)
                    .child(menu_btn),
            )
            .child(
                crate::ui::icon_btn("sidebar-settings", "settings", 28., false)
                    .tooltip(crate::ui::tooltip(tr!("Settings (⌘,)")))
                    .on_click(cx.listener(|sb, _, window, cx| {
                        sb.with_ws(cx, |ws, cx| ws.open_settings(window, cx));
                    })),
            )
    }
}

/// A row of the connections tree: an index into the folders, gateways or
/// connections of the sidebar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TreeNode {
    Folder(usize),
    Gateway(usize),
    Item(usize),
}

/// The rows of the connections tree, in order, with their depth. At each
/// level come the folders, then the gateways, then the connections;
/// `item_parents[i]` is the container of connection `i` ([`UNGROUPED`] at
/// the root; anything else that is not a container leaves it out). What
/// hangs from a collapsed container is not shown. A container whose parent
/// does not exist, or whose parents loop, is shown at the root, so nothing
/// is ever lost from the tree.
fn tree_rows(
    groups: &[Group],
    gateways: &[crate::gateway::Gateway],
    item_parents: &[&str],
    collapsed: &HashSet<String>,
) -> Vec<(TreeNode, usize)> {
    struct Walk<'a> {
        groups: &'a [Group],
        gateways: &'a [crate::gateway::Gateway],
        item_parents: &'a [&'a str],
        collapsed: &'a HashSet<String>,
        valid: HashSet<&'a str>,
        reached: HashSet<&'a str>,
        out: Vec<(TreeNode, usize)>,
    }
    impl<'a> Walk<'a> {
        fn parent_of(&self, parent: Option<&'a str>, id: &str) -> Option<&'a str> {
            parent.filter(|p| *p != id && self.valid.contains(p))
        }
        /// Container `id` (already shown as `node` unless `hidden`) and what hangs from it.
        fn container(&mut self, node: TreeNode, id: &'a str, depth: usize, hidden: bool) {
            if !self.reached.insert(id) {
                return;
            }
            if !hidden {
                self.out.push((node, depth));
            }
            let hidden = hidden || self.collapsed.contains(id);
            self.level(Some(id), depth + 1, hidden);
        }
        fn level(&mut self, parent: Option<&'a str>, depth: usize, hidden: bool) {
            for (i, g) in self.groups.iter().enumerate() {
                if self.parent_of(g.parent.as_deref(), &g.id) == parent {
                    self.container(TreeNode::Folder(i), &g.id, depth, hidden);
                }
            }
            for (i, g) in self.gateways.iter().enumerate() {
                if self.parent_of(g.group.as_deref(), &g.id) == parent {
                    self.container(TreeNode::Gateway(i), &g.id, depth, hidden);
                }
            }
            if hidden {
                return;
            }
            for (i, p) in self.item_parents.iter().enumerate() {
                let here = match parent {
                    Some(c) => *p == c,
                    None => *p == UNGROUPED,
                };
                if here {
                    self.out.push((TreeNode::Item(i), depth));
                }
            }
        }
    }
    let mut w = Walk {
        groups,
        gateways,
        item_parents,
        collapsed,
        valid: groups
            .iter()
            .map(|g| g.id.as_str())
            .chain(gateways.iter().map(|g| g.id.as_str()))
            .collect(),
        reached: HashSet::new(),
        out: Vec::new(),
    };
    w.level(None, 0, false);
    // Loops of parents never reach the root: show them there.
    for (i, g) in groups.iter().enumerate() {
        w.container(TreeNode::Folder(i), &g.id, 0, false);
    }
    for (i, g) in gateways.iter().enumerate() {
        w.container(TreeNode::Gateway(i), &g.id, 0, false);
    }
    w.out
}

/// The chevron that opens or closes a folder or gateway; an empty one has
/// nothing to open, so it gets a blank of the same width instead.
fn expander(collapsed: bool, has_children: bool) -> AnyElement {
    if has_children {
        crate::ui::icon(
            if collapsed { "chevron-right" } else { "chevron-down" },
            12.,
            to_hsla(theme().muted),
        )
        .into_any_element()
    } else {
        div().flex_none().w(px(12.)).into_any_element()
    }
}

/// The box of every row of the list, `indent` points into the tree. Its
/// children go in this order, so they share columns: chevron (12), icon (14),
/// [`row_label`], and the state's dot and the count against the right edge.
fn list_row(id: impl Into<ElementId>, indent: f32, detailed: bool) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .mx(px(SIDE))
        .pl(px(8. + indent))
        .pr(px(8.))
        .h(px(if detailed { ROW_H_DETAILED } else { ROW_H }))
        .rounded(px(6.))
        .flex()
        .items_center()
        .gap(px(8.))
        .cursor_pointer()
}

/// The name of a row and, close under it so they read as a pair, its
/// address. Each ends in "…" when it doesn't fit. `fill` is [`row_fill`].
fn row_label(name: impl Into<SharedString>, address: Option<String>, fill: Option<Rgb>) -> Div {
    let t = theme();
    div()
        .flex_1()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(
            div()
                .one_line(name.into())
                .text_size(px(13.))
                .line_height(px(16.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(t.foreground)),
        )
        .when_some(address, |d, address| {
            d.child(
                div()
                    .one_line(address)
                    .font_family(mono_font())
                    .text_size(px(11.))
                    .line_height(px(14.))
                    .text_color(row_ink(t.muted, fill)),
            )
        })
}

/// What [`row_state`] paints a row with, if anything.
fn row_fill(selected: bool, active: bool) -> Option<Rgb> {
    let t = theme();
    let mix = |a: u8, b: u8| (a as f32 * ACTIVE_TINT + b as f32 * (1. - ACTIVE_TINT)).round() as u8;
    if selected {
        Some(t.surface_hover)
    } else if active {
        Some(Rgb {
            r: mix(t.accent.r, t.surface.r),
            g: mix(t.accent.g, t.surface.g),
            b: mix(t.accent.b, t.surface.b),
        })
    } else {
        None
    }
}

/// The small text of a row (address, count, state): `color` readable over the
/// row's `fill`, where the themes don't guarantee it, or over the chrome.
fn row_ink(color: Rgb, fill: Option<Rgb>) -> Hsla {
    match fill {
        Some(fill) => to_hsla(ensure_min_contrast(color, fill, 4.5)),
        None => chrome_text(color, theme()),
    }
}

/// The states every row of the list shows alike: the selection (hover fill
/// and a border, in the accent where the keyboard acts), the active session
/// (accent stripe and tint, kept on hover) and hover, fainter than both.
fn row_state(row: Stateful<Div>, selected: bool, ring: bool, active: bool) -> Stateful<Div> {
    let t = theme();
    row.relative()
        .border_1()
        .border_color(match (selected, ring) {
            (true, true) => to_hsla(t.accent).opacity(0.5),
            (true, false) => hairline_strong(t),
            (false, _) => gpui::transparent_black(),
        })
        .when(selected, |d| d.bg(to_hsla(t.surface_hover)))
        .when(!selected && active, |d| d.bg(to_hsla(t.accent).opacity(ACTIVE_TINT)))
        .when(!selected && !active, |d| {
            d.hover(|d| d.bg(to_hsla(t.surface_hover).opacity(0.5)))
        })
        .when(active, |d| {
            d.child(
                div()
                    .absolute()
                    .left_0()
                    .top(px(8.))
                    .bottom(px(8.))
                    .w(px(2.))
                    .rounded_full()
                    .bg(to_hsla(t.accent)),
            )
        })
}

/// The mark of a row with sessions open: a dot in the color of their worst
/// link, after the word "down" when they dropped.
fn session_mark(link: SessionLink, fill: Option<Rgb>) -> Div {
    let t = theme();
    let (color, word) = match link {
        SessionLink::Up => (t.ansi[2], None),
        SessionLink::Connecting => (t.ansi[3], None),
        SessionLink::Down => (t.ansi[1], Some(tr!("down"))),
    };
    state_mark(Some(color), word, fill)
}

/// The state of a row's sessions or tunnel: a dot (hollow with no `color`:
/// off), after a `word` when it has to read without color.
fn state_mark(color: Option<Rgb>, word: Option<&'static str>, fill: Option<Rgb>) -> Div {
    div()
        .flex_none()
        .flex()
        .items_center()
        .gap(px(6.))
        .when_some(color.zip(word), |d, (color, word)| {
            d.child(
                div()
                    .font_family(mono_font())
                    .text_size(px(11.))
                    .text_color(row_ink(color, fill))
                    .child(word),
            )
        })
        .child(crate::ui::status_dot(color.map(to_hsla), 6.))
}

/// How many connections and gateways a folder or gateway holds.
fn count_label(total: usize, fill: Option<Rgb>) -> Div {
    div()
        .flex_none()
        .font_family(mono_font())
        .text_size(px(11.))
        .text_color(row_ink(theme().muted, fill))
        .child(total.to_string())
}

/// Whether a compact gateway row `room` points wide (the sidebar's width
/// less the row's indent) fits the word of its tunnel's state and still
/// about seven characters of its name, next to the count `total`. When it
/// does not, the colored dot and the tooltip tell the state alone.
fn fits_state_word(room: f32, word: &str, total: usize) -> bool {
    // Margins, borders and paddings (35), chevron and icon (26), gaps (38) and dot (6).
    const CHROME: f32 = 105.;
    const MIN_NAME: f32 = 48.;
    // Mono digits of the count and letters of the word, at 11 pt.
    let count = total.to_string().len() as f32 * 6.6;
    let word = word.chars().count() as f32 * 6.6;
    room - CHROME - count - word >= MIN_NAME
}

/// The box of a caption over a part of the list ("On this Mac",
/// "Connections"…), in the columns of the rows and `top` points below what
/// comes before it.
fn section_label(id: impl Into<ElementId>, top: f32) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .mx(px(SIDE))
        .mt(px(top))
        .px(px(8.))
        .h(px(26.))
        .rounded(px(6.))
        .border_1()
        .border_color(gpui::transparent_black())
        .flex()
        .items_center()
        .gap(px(8.))
}

impl Render for Sidebar {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let settings = crate::settings::get();
        let filtering = !self.query.trim().is_empty();
        let look = Look {
            compact: settings.sidebar_compact,
            list_focused: self.focus.is_focused(window),
            width: settings.sidebar_width,
        };
        let cover = self.default_cover();
        self.child_count.set(0);
        self.rows.borrow_mut().clear();
        self.search_rows.borrow_mut().clear();
        let mut list = div()
            .id("hostlist")
            .track_focus(&self.focus)
            .track_scroll(&self.scroll)
            .on_key_down(cx.listener(Self::on_tree_key))
            // The later clicks of a multi-click keep the focus where the
            // first left it: that one may have opened a tab.
            .capture_any_mouse_down(cx.listener(|sb, ev: &MouseDownEvent, window, _| {
                if ev.click_count <= 1 {
                    window.focus(&sb.focus);
                }
                sb.click_arm.press(ev.click_count);
            }))
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .py(px(4.))
            .gap(px(2.))
            .on_click(cx.listener(|sb, _, _, cx| {
                sb.selected_node = None;
                sb.menu = None;
                cx.notify();
            }))
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(|sb, ev: &MouseDownEvent, _, cx| {
                    sb.menu = Some((ContextTarget::Root, ev.position));
                    cx.notify();
                }),
            );

        if filtering {
            list = self
                .counted(list)
                .child(section_label("results-label", 2.).child(heading_text(tr!("Results"))));
            let Results {
                hits: vis,
                gateways: matching_gws,
                ..
            } = self.results();
            for (i, item) in vis.iter().enumerate() {
                let it = item.clone();
                let highlighted = i == self.selected;
                let st = RowState {
                    selected: highlighted,
                    ring: highlighted,
                    session: session_of(&self.open_sessions, &item_origins(item, cover.as_deref())),
                };
                self.search_rows.borrow_mut().push(self.child_count.get());
                list = self
                    .counted(list)
                    .child(self.row(("hit", i), item, st, 0.0, true, true).on_click(cx.listener(
                        move |sb, ev: &ClickEvent, window, cx| {
                            cx.stop_propagation();
                            // It opens on the first click of a double-click.
                            if ev.click_count() > 1 {
                                return;
                            }
                            sb.open(&it, window, cx);
                        },
                    )));
            }
            if vis.is_empty() && matching_gws.is_empty() {
                list = self.counted(list).child(
                    div()
                        .px(px(TEXT_X))
                        .py(px(8.))
                        .text_size(px(12.))
                        .text_color(to_hsla(t.muted))
                        .child(tr!("No matches")),
                );
            }
            let quick_index = vis.len() + matching_gws.len();
            if !matching_gws.is_empty() {
                list = self
                    .counted(list)
                    .child(section_label("gateways-label", 10.).child(heading_text(tr!("Gateways"))));
                for (i, g) in matching_gws.into_iter().enumerate() {
                    self.search_rows.borrow_mut().push(self.child_count.get());
                    let row = self.gateway_row(vis.len() + i, g, 0.0, false, look, cx);
                    list = self.counted(list).child(row);
                }
            }
            let typed = self.query.trim().to_string();
            if !typed.is_empty() {
                self.search_rows.borrow_mut().push(self.child_count.get());
                let quick = self.quick_row(&typed, self.selected == quick_index, cx);
                list = self.counted(list).child(quick);
            }
            if self.reveal_search_row.take() {
                self.scroll_to_search_row();
            }
        } else {
            let root_locals: Vec<(usize, Item)> = self
                .items
                .iter()
                .enumerate()
                .filter(|(_, i)| i.group == UNGROUPED && i.kind == KindTag::Local)
                .map(|(i, x)| (i, x.clone()))
                .collect();

            // Local shells: there is always at least the generic one.
            list = self.counted(list).child(
                section_label("local-section-header", 2.)
                    .child(heading_text(tr!("On this Mac")))
                    .on_mouse_down(
                        MouseButton::Right,
                        cx.listener(|sb, ev: &MouseDownEvent, _, cx| {
                            cx.stop_propagation();
                            sb.menu = Some((ContextTarget::LocalSection, ev.position));
                            cx.notify();
                        }),
                    ),
            );

            // A root profile that just opens the default shell replaces it.
            if cover.is_none() {
                let item = Item {
                    name: tr!("Local terminal").into(),
                    subtitle: crate::settings::effective_default_shell(),
                    group: String::new(),
                    folder_path: String::new(),
                    kind: KindTag::Local,
                    profile: None,
                    launch: Launch::local(),
                };
                let st = RowState {
                    selected: false,
                    ring: false,
                    session: session_of(&self.open_sessions, &item_origins(&item, None)),
                };
                list = self.counted(list).child(
                    self.row("local", &item, st, 0.0, !look.compact, false)
                        .active(|d| d.bg(to_hsla(t.accent).opacity(0.16)))
                        .on_click(cx.listener(|sb, ev: &ClickEvent, window, cx| {
                            cx.stop_propagation();
                            // It opens on the first click of a double-click.
                            if ev.click_count() > 1 {
                                return;
                            }
                            sb.selected_node = None;
                            sb.menu = None;
                            sb.with_ws(cx, |ws, cx| ws.open_tab(Launch::local(), window, cx));
                            cx.notify();
                        }))
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(|sb, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                sb.selected_node = None;
                                sb.menu = Some((ContextTarget::Local, ev.position));
                                cx.notify();
                            }),
                        ),
                );
            }

            for (i, item) in root_locals {
                let open_item = item.clone();
                let st = RowState {
                    selected: false,
                    ring: false,
                    session: session_of(&self.open_sessions, &item_origins(&item, cover.as_deref())),
                };
                let mut row = self
                    .row(("local-prof", i), &item, st, 0.0, !look.compact, false)
                    .active(|d| d.bg(to_hsla(t.accent).opacity(0.16)))
                    .on_click(cx.listener(move |sb, ev: &ClickEvent, window, cx| {
                        cx.stop_propagation();
                        // It opens on the first click of a double-click.
                        if ev.click_count() > 1 {
                            return;
                        }
                        sb.selected_node = None;
                        sb.menu = None;
                        sb.open(&open_item, window, cx);
                        cx.notify();
                    }));
                if let Some(p) = item.profile.clone() {
                    let drag = DraggedNode::Profile {
                        id: p.id.clone(),
                        label: p.name.clone(),
                    };
                    row = row
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(move |sb, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                sb.selected_node = None;
                                sb.menu = Some((ContextTarget::LocalProfile(Box::new(p.clone())), ev.position));
                                cx.notify();
                            }),
                        )
                        .on_drag(drag, |d, _, _, cx| cx.new(|_| d.clone()));
                }
                list = self.counted(list).child(row);
            }

            // Root "Connections" header — drop zone for moving folders/profiles back to root.
            let has_root_remote = self
                .items
                .iter()
                .any(|i| i.group == UNGROUPED && i.kind != KindTag::Local);
            if !self.groups.is_empty() || has_root_remote || !self.gateways.is_empty() {
                list = self.counted(list).child(
                    section_label("connections-root-header", 10.)
                        .child(heading_text(tr!("Connections")))
                        .drag_over::<DraggedNode>(move |s, _, _, _| {
                            s.bg(to_hsla(t.accent).opacity(0.18))
                                .border_color(to_hsla(t.accent).opacity(0.55))
                        })
                        .on_drop(cx.listener(|sb, d: &DraggedNode, _, cx| {
                            sb.handle_drop(d, None, cx);
                        }))
                        .on_mouse_down(
                            MouseButton::Right,
                            cx.listener(|sb, ev: &MouseDownEvent, _, cx| {
                                cx.stop_propagation();
                                sb.menu = Some((ContextTarget::Root, ev.position));
                                cx.notify();
                            }),
                        ),
                );
            }

            // The tree: folders and gateways (containers), then connections.
            self.render_tree(&mut list, look, cx);

            // ~/.ssh/config section
            let ssh_items: Vec<(usize, Item)> = self
                .items
                .iter()
                .enumerate()
                .filter(|(_, i)| i.group == SSH_CONFIG)
                .map(|(i, x)| (i, x.clone()))
                .collect();
            if !ssh_items.is_empty() {
                let collapsed = self.collapsed.contains(SSH_CONFIG);
                list = self
                    .counted(list)
                    .child(div().flex_none().mx(px(SIDE)).mt(px(8.)).h(px(1.)).bg(hairline(t)));
                list = self.counted(list).child(
                    section_label("ssh-config-header", 4.)
                        .cursor_pointer()
                        .hover(|d| d.bg(to_hsla(t.surface_hover).opacity(0.5)))
                        .child(expander(collapsed, true))
                        .child(
                            div()
                                .flex_1()
                                .one_line("~/.ssh/config")
                                .font_family(mono_font())
                                .text_size(px(11.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(to_hsla(t.muted)),
                        )
                        .child(count_label(ssh_items.len(), None))
                        .on_click(cx.listener(|sb, ev: &ClickEvent, _, cx| {
                            cx.stop_propagation();
                            if !sb
                                .click_arm
                                .click(&SelectedNode::Folder(SSH_CONFIG.into()), ev.click_count())
                            {
                                return;
                            }
                            sb.toggle_folder(SSH_CONFIG);
                            cx.notify();
                        })),
                );
                if !collapsed {
                    for (i, item) in ssh_items {
                        let row = self.profile_row(i, &item, CHEVRON_COL, look, cx);
                        list = self.counted(list).child(row);
                    }
                }
            }
        }

        let footer = self.render_footer(cx);

        let search_bar = div()
            .relative()
            .flex()
            .items_center()
            .px(px(SIDE))
            .py(px(8.))
            .child(div().flex_1().min_w_0().child(self.search.clone()))
            .when(self.query.is_empty(), |d| {
                d.child(div().absolute().right(px(14.)).child(crate::ui::kbd("⌘P")))
            })
            .when(!self.query.is_empty(), |d| {
                d.child(
                    crate::ui::icon_btn("clear-search", "close", 20., false)
                        .absolute()
                        .right(px(14.))
                        .on_click(cx.listener(|sb, _, _, cx| {
                            sb.clear_search(cx);
                            cx.notify();
                        })),
                )
            });

        let menu = self
            .menu
            .clone()
            .map(|(target, pos)| self.render_context_menu(target, pos, window, cx));

        div()
            .w(px(settings.sidebar_width))
            .flex_none()
            .h_full()
            .overflow_hidden()
            .flex()
            .flex_col()
            .bg(crate::theme::chrome_bg(t))
            .border_r_1()
            .border_color(hairline(t))
            .on_key_down(cx.listener(|sb, ev: &KeyDownEvent, _, cx| {
                if ev.keystroke.key == "escape" && sb.menu.take().is_some() {
                    cx.stop_propagation();
                    cx.notify();
                }
            }))
            .child(search_bar)
            .when_some(self.error.clone(), |d, e| {
                d.child(
                    div()
                        .px(px(TEXT_X))
                        .pb(px(8.))
                        .text_size(px(12.))
                        .text_color(chrome_text(t.ansi[1], t))
                        .child(e),
                )
            })
            .child(list)
            .child(footer)
            .children(menu)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ClickArm, INDENT, Item, RowSession, SSH_CONFIG, SelectedNode, TreeNode, UNGROUPED, default_row,
        fits_state_word, fuzzy, is_address, item_origins, session_of, tree_rows, watch_signature,
    };
    use crate::gateway::Gateway;
    use crate::profiles::{Group, KindTag, Launch, Profile};
    use crate::workspace::{OpenSessions, SessionLink, SessionOrigin};
    use std::collections::HashSet;

    fn folder(id: &str, parent: Option<&str>) -> Group {
        Group {
            id: id.into(),
            name: id.into(),
            parent: parent.map(Into::into),
            gateway: None,
            icon: None,
        }
    }

    fn gateway(id: &str, group: Option<&str>) -> Gateway {
        let mut g = Gateway::missing(id);
        g.group = group.map(Into::into);
        g
    }

    fn closed(ids: &[&str]) -> HashSet<String> {
        ids.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn tree_orders_levels_and_depths() {
        use TreeNode::*;
        // f0 { f1 { item0 }, gw0 { item1 } }, gw1, item2
        let groups = [folder("f0", None), folder("f1", Some("f0"))];
        let gws = [gateway("gw0", Some("f0")), gateway("gw1", None)];
        let items = ["f1", "gw0", UNGROUPED];
        let rows = tree_rows(&groups, &gws, &items, &closed(&[]));
        assert_eq!(
            rows,
            vec![
                (Folder(0), 0),
                (Folder(1), 1),
                (Item(0), 2),
                (Gateway(0), 1),
                (Item(1), 2),
                (Gateway(1), 0),
                (Item(2), 0),
            ]
        );
    }

    #[test]
    fn closing_a_folder_hides_only_what_hangs_from_it() {
        use TreeNode::*;
        let groups = [folder("f0", None), folder("f1", Some("f0"))];
        let gws = [gateway("gw0", Some("f1")), gateway("gw1", None)];
        let items = ["gw0", "f0", UNGROUPED];
        let rows = tree_rows(&groups, &gws, &items, &closed(&["f0"]));
        assert_eq!(rows, vec![(Folder(0), 0), (Gateway(1), 0), (Item(2), 0)]);
        // A closed gateway hides its connections, not its siblings.
        let rows = tree_rows(&groups, &gws, &items, &closed(&["gw0"]));
        assert_eq!(
            rows,
            vec![
                (Folder(0), 0),
                (Folder(1), 1),
                (Gateway(0), 2),
                (Item(1), 1),
                (Gateway(1), 0),
                (Item(2), 0),
            ]
        );
    }

    #[test]
    fn broken_parents_end_up_at_the_root() {
        use TreeNode::*;
        // f0 and gw0 hang from each other; f1 from a folder that is gone.
        let groups = [folder("f0", Some("gw0")), folder("f1", Some("gone"))];
        let gws = [gateway("gw0", Some("f0"))];
        let items = ["gw0", "", UNGROUPED];
        let rows = tree_rows(&groups, &gws, &items, &closed(&[]));
        // Every container shows exactly once; the local shell ("") is left out.
        assert_eq!(
            rows,
            vec![
                (Folder(1), 0),
                (Item(2), 0),
                (Folder(0), 0),
                (Gateway(0), 1),
                (Item(0), 2)
            ]
        );
        // A folder that is its own parent is a root folder.
        let rows = tree_rows(&[folder("f0", Some("f0"))], &[], &["f0"], &closed(&[]));
        assert_eq!(rows, vec![(Folder(0), 0), (Item(0), 1)]);
    }

    #[test]
    fn fuzzy_matching() {
        assert!(fuzzy("produccion", "Producción").is_some());
        assert_eq!(fuzzy("prod", "1234prod"), fuzzy("prod", "á234prod"));
        assert!(fuzzy("abc", "---------abc") < fuzzy("abc", "a--------b-c"));
        assert!(fuzzy("pdb", "prod-db").is_some());
        assert!(fuzzy("xyz", "prod-db").is_none());
        assert!(fuzzy("prod", "prod-db").unwrap() < fuzzy("pdb", "prod-db").unwrap());
    }

    #[test]
    fn only_a_visible_search_target_can_be_submitted() {
        use super::{Results, SearchTarget};
        let mut r = Results {
            hits: vec![],
            gateways: vec![],
            direct: false,
        };
        assert!(r.target(0).is_none());
        r.direct = true;
        r.gateways.push(crate::gateway::Gateway::new_socks5());
        assert!(matches!(r.target(r.initial("gw")), Some(SearchTarget::Gateway(_))));
        assert!(matches!(r.target(r.initial("a@b")), Some(SearchTarget::Direct)));
        let old = r.target(0);
        r.gateways.clear();
        assert!(r.target(r.restore(old)).is_none());
    }

    #[test]
    fn an_address_is_told_from_words_to_search() {
        for address in ["root@db2", " alice@db.example:2222 ", "me@10.0.0.5"] {
            assert!(is_address(address), "{address}");
        }
        for words in [
            "",
            "db2",
            "db.example.com",
            "10.0.0.5:22",
            "@db2",
            "root@",
            "root@db 2",
            "a@b@c",
        ] {
            assert!(!is_address(words), "{words}");
        }
    }

    /// Return connects to the address typed, not to a result that only
    /// resembles it; a profile that is that address still opens as itself,
    /// and words keep opening the first result.
    #[test]
    fn a_typed_address_wins_over_results_that_resemble_it() {
        let hit = |name: &str, kind: KindTag, address: &str| Item {
            subtitle: address.into(),
            kind,
            ..item(None, name, UNGROUPED)
        };
        let hits = [
            hit("devbox", KindTag::Ssh, "root@devbox-02"),
            hit("screen", KindTag::Vnc, "vnc root@db2"),
            hit("db2", KindTag::Ssh, "root@db2"),
            hit("ops@bastion", KindTag::Ssh, "ops@10.0.0.9:2222"),
        ];
        let typed = hits.len();
        assert_eq!(default_row("db2", &hits), 0, "words: the first result");
        assert_eq!(default_row("root@db2", &hits), 2, "the profile with that address");
        assert_eq!(default_row(" Root@DB2:22 ", &hits), 2);
        assert_eq!(default_row("ops@bastion", &hits), 3, "the profile named so");
        assert_eq!(default_row("root@db", &hits), typed, "no result is it: what was typed");
        assert_eq!(
            default_row("root@db2:2222", &hits),
            typed,
            "another port is another address"
        );
        assert_eq!(
            default_row("root@db2", &hits[..2]),
            2,
            "resembled only, and by another protocol"
        );
        assert_eq!(default_row("root@db2", &[]), 0, "nothing but the typed row");
    }

    #[test]
    fn watch_signature_detects_changes() {
        let p = std::env::temp_dir().join(format!("cefiro-terminal-watch-sig-{}.toml", std::process::id()));
        let _ = std::fs::remove_file(&p);
        let missing = watch_signature(std::slice::from_ref(&p));
        std::fs::write(&p, "a = 1\n").unwrap();
        let created = watch_signature(std::slice::from_ref(&p));
        assert_ne!(missing, created);
        std::fs::write(&p, "a = 1234\n").unwrap();
        let edited = watch_signature(std::slice::from_ref(&p));
        assert_ne!(created, edited);
        let same = watch_signature(std::slice::from_ref(&p));
        assert_eq!(edited, same);
        let _ = std::fs::remove_file(&p);
    }

    fn item(profile: Option<Profile>, name: &str, group: &str) -> Item {
        Item {
            name: name.into(),
            subtitle: String::new(),
            group: group.into(),
            folder_path: String::new(),
            kind: KindTag::Local,
            profile,
            launch: Launch::local(),
        }
    }

    #[test]
    fn rows_stand_for_their_sessions() {
        let p = Profile::new_local(None);
        let of_p = SessionOrigin::Profile(p.id.clone());
        let saved = item(Some(p.clone()), "zsh", UNGROUPED);
        assert_eq!(item_origins(&saved, None), vec![of_p.clone()]);
        assert_eq!(item_origins(&saved, Some("other")), vec![of_p.clone()]);
        // The profile shown instead of "Local terminal" also has its shells.
        assert_eq!(
            item_origins(&saved, Some(&p.id)),
            vec![of_p, SessionOrigin::LocalDefault]
        );
        let host = item(None, "web", SSH_CONFIG);
        assert_eq!(item_origins(&host, None), vec![SessionOrigin::SshHost("web".into())]);
        let generic = item(None, "Local terminal", "");
        assert_eq!(item_origins(&generic, None), vec![SessionOrigin::LocalDefault]);
    }

    #[test]
    fn a_row_adds_its_panes_and_shows_the_worst_link() {
        use SessionOrigin::*;
        let mut open = OpenSessions::default();
        open.open.insert(Profile("p".into()), (2, SessionLink::Up));
        open.open.insert(LocalDefault, (1, SessionLink::Down));
        open.active = Some(LocalDefault);
        assert_eq!(session_of(&open, &[SshHost("web".into())]), RowSession::default());
        assert_eq!(
            session_of(&open, &[Profile("p".into())]),
            RowSession {
                open: Some((2, SessionLink::Up)),
                active: false
            }
        );
        assert_eq!(
            session_of(&open, &[Profile("p".into()), LocalDefault]),
            RowSession {
                open: Some((3, SessionLink::Down)),
                active: true
            }
        );
    }

    #[test]
    fn later_clicks_act_only_on_the_row_of_the_first() {
        let (a, b) = (SelectedNode::Profile("a".into()), SelectedNode::Folder("b".into()));
        let mut arm = ClickArm::default();
        // A double-click on a row.
        arm.press(1);
        assert!(arm.click(&a, 1));
        arm.press(2);
        assert!(arm.click(&a, 2));
        // Its first click changed the list and another row came under the pointer.
        arm.press(1);
        assert!(arm.click(&a, 1));
        arm.press(2);
        assert!(!arm.click(&b, 2));
        // The first click landed on a row that opens on a single click.
        arm.press(1);
        arm.press(2);
        assert!(!arm.click(&a, 2));
        // A new first click on the other row counts again.
        arm.press(1);
        assert!(arm.click(&b, 1));
        arm.press(2);
        assert!(arm.click(&b, 2));
    }

    #[test]
    fn the_state_word_leaves_room_for_the_name() {
        // Default width: at the root and one level down.
        assert!(fits_state_word(248., "connecting", 3));
        assert!(fits_state_word(248. - INDENT, "connecting", 3));
        // Narrowest sidebar: the name would vanish.
        assert!(!fits_state_word(180., "connecting", 3));
        assert!(!fits_state_word(180., "down", 3));
        // Short words fit sooner than long ones.
        assert!(fits_state_word(200., "down", 3));
        assert!(!fits_state_word(200., "connecting", 3));
    }
}
