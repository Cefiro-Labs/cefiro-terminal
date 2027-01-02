//! Window-wide search and offline layout previews. Layouts persist only the
//! split tree, profile references and a fingerprint of the original route.
use super::*;
use crate::route::route;
use crate::ssh_config::SshConfig;
use crate::text_input::{InputEvent, TextInput};
use crate::ui::{self, ButtonKind, OneLine};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
enum Node {
    Leaf {
        index: usize,
        profile: Option<String>,
        local: bool,
        route: String,
    },
    Split {
        row: bool,
        ratio: f32,
        a: Box<Node>,
        b: Box<Node>,
    },
}
type Layouts = BTreeMap<String, Vec<Node>>;

fn layout_path() -> std::path::PathBuf {
    crate::profiles::path().with_file_name("layouts.json")
}
fn load() -> Result<Layouts, String> {
    match std::fs::read(layout_path()) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| e.to_string()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Layouts::new()),
        Err(e) => Err(e.to_string()),
    }
}

/// Whether a layout takes a pane for a local terminal: one that starts a
/// local shell. Not one that only lives while it is open (a VPN console):
/// it has no launch either, and nothing to open it again from, so the layout
/// lists it as unavailable instead of opening a shell in its place.
fn is_local(launch: Option<&Launch>, transient: bool) -> bool {
    !transient && launch.is_none_or(|l| matches!(l, Launch::Local(_)))
}

struct Preview {
    index: usize,
    tab: usize,
    label: String,
    available: bool,
}
impl Node {
    fn capture(p: &Pane, index: &mut usize, cx: &App) -> Self {
        match p {
            Pane::Leaf(t) => {
                let s = t.read(cx).session();
                *index += 1;
                let local = is_local(s.launch.as_ref(), s.transient);
                Self::Leaf {
                    index: *index,
                    profile: s.profile_id.clone(),
                    local,
                    route: s.launch.as_ref().map(route).unwrap_or_default(),
                }
            }
            Pane::Split { axis, ratio, a, b, .. } => Self::Split {
                row: matches!(axis, Axis::Row),
                ratio: *ratio,
                a: Box::new(Self::capture(a, index, cx)),
                b: Box::new(Self::capture(b, index, cx)),
            },
        }
    }

    fn resolve(&self, store: &Store, ssh: &SshConfig) -> Result<(String, SavedPane), String> {
        let Self::Leaf {
            profile,
            local,
            route: expected,
            ..
        } = self
        else {
            unreachable!()
        };
        let (title, launch, script, terminal) = if let Some(id) = profile {
            let p = store
                .profiles
                .iter()
                .find(|p| &p.id == id)
                .ok_or_else(|| tr!("Missing connection · {}", id))?;
            let launch = store.launch(p, ssh);
            if let Some(problem) = launch.gateway().and_then(|g| g.hops().iter().find_map(|h| h.problem())) {
                return Err(format!("{} · {problem}", p.name));
            }
            if &route(&launch) != expected {
                return Err(tr!("{} · Destination or route changed", p.name));
            }
            (p.name.clone(), launch, p.login_script.clone(), p.terminal.clone())
        } else if *local {
            (
                tr!("Local terminal").to_owned(),
                Launch::local(),
                vec![],
                Default::default(),
            )
        } else {
            return Err(tr!("Unsaved connection").into());
        };
        let path = launch
            .gateway()
            .map(|g| g.route_label())
            .unwrap_or_else(|| tr!("Direct").into());
        let c = theme().muted;
        Ok((
            format!("{title} · {path}"),
            SavedPane::Leaf {
                title,
                launch,
                script,
                script_revision: None,
                terminal,
                profile: profile.clone(),
                snapshot: None,
                color: [c.r, c.g, c.b],
            },
        ))
    }

    fn preview(&self, tab: usize, store: &Store, ssh: &SshConfig, out: &mut Vec<Preview>) {
        match self {
            Self::Leaf { index, .. } => {
                let r = self.resolve(store, ssh);
                out.push(Preview {
                    index: *index,
                    tab,
                    available: r.is_ok(),
                    label: r.map(|(label, _)| label).unwrap_or_else(|e| e),
                });
            }
            Self::Split { a, b, .. } => {
                a.preview(tab, store, ssh, out);
                b.preview(tab, store, ssh, out);
            }
        }
    }

    fn selected(&self, ids: &HashSet<usize>, store: &Store, ssh: &SshConfig) -> Result<Option<SavedPane>, String> {
        Ok(match self {
            Self::Leaf { index, .. } if ids.contains(index) => Some(self.resolve(store, ssh)?.1),
            Self::Leaf { .. } => None,
            Self::Split { row, ratio, a, b } => match (a.selected(ids, store, ssh)?, b.selected(ids, store, ssh)?) {
                (Some(a), Some(b)) => Some(SavedPane::Split {
                    row: *row,
                    ratio: *ratio,
                    a: Box::new(a),
                    b: Box::new(b),
                }),
                (a, b) => a.or(b),
            },
        })
    }
}

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Mode {
    Layouts,
    Search,
}
struct Tools {
    ws: WeakEntity<Workspace>,
    mode: Mode,
    input: Entity<TextInput>,
    _subscription: Subscription,
    error: Option<String>,
    layouts: Layouts,
    preview: Option<(String, Vec<Preview>)>,
    selected: HashSet<usize>,
    hits: Vec<(EntityId, usize, String)>,
    by_command: bool,
    task: Option<Task<()>>,
    searching: bool,
    writing: bool,
}

impl Workspace {
    pub(super) fn open_tools(&mut self, mode: Mode, window: &mut Window, cx: &mut Context<Self>) {
        if self.modal.is_some() {
            return;
        }
        let ws = cx.weak_entity();
        let d = cx.new(|cx| Tools::new(ws, mode, window, cx));
        self.open_modal(d.into(), cx);
    }
}

impl Tools {
    fn new(ws: WeakEntity<Workspace>, mode: Mode, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let hint = if mode == Mode::Search {
            tr!("Search")
        } else {
            tr!("Layout name")
        };
        let input = cx.new(|cx| TextInput::new(hint, cx));
        input.read(cx).focus(window);
        let subscription = cx.subscribe_in(&input, window, |d, _, ev: &InputEvent, window, cx| {
            match ev {
                InputEvent::Changed => {
                    d.error = None;
                    if d.mode == Mode::Search {
                        d.search(cx);
                    }
                }
                InputEvent::Submit => {
                    if d.mode == Mode::Search {
                        if let Some((id, index, _)) = d.hits.first() {
                            d.jump(*id, *index, window, cx);
                        }
                    } else {
                        d.save(cx);
                    }
                }
                InputEvent::Cancel => ui::close_active_modal(window, cx),
                _ => {}
            }
            cx.notify();
        });
        let layouts = if mode == Mode::Layouts {
            load()
        } else {
            Ok(Layouts::new())
        };
        Self {
            ws,
            mode,
            input,
            _subscription: subscription,
            error: layouts.as_ref().err().cloned(),
            layouts: layouts.unwrap_or_default(),
            preview: None,
            selected: HashSet::new(),
            hits: vec![],
            by_command: false,
            task: None,
            searching: false,
            writing: false,
        }
    }

    fn search(&mut self, cx: &mut Context<Self>) {
        self.hits.clear();
        self.task = None;
        let needle = self.input.read(cx).text().to_string();
        self.searching = !needle.is_empty();
        if !self.searching {
            return;
        }
        let Some(ws) = self.ws.upgrade() else { return };
        let mut panes = vec![];
        for (i, tab) in ws.read(cx).tabs.iter().enumerate() {
            for (j, term) in tab.leaves().iter().enumerate() {
                let view = term.read(cx);
                let st = view.status();
                if st.is_remote_desktop || st.is_dashboard {
                    continue;
                }
                let label = tr!("Tab {} · Pane {} · {}", i + 1, j + 1, st.title);
                panes.push((term.entity_id(), label, view.session().term.clone()));
            }
        }
        let by_command = self.by_command;
        // Each job owns a fresh VT search and never selects or scrolls a pane.
        self.task = Some(cx.spawn(async move |this, cx| {
            cx.background_executor()
                .timer(std::time::Duration::from_millis(150))
                .await;
            for (id, label, term) in panes {
                let q = needle.clone();
                let (n, groups) = cx
                    .background_executor()
                    .spawn(async move {
                        let mut search = crate::vt::Search::new(term);
                        search.set_needle(&q);
                        search.run();
                        (
                            search.total_matches(),
                            if by_command { search.output_groups() } else { vec![] },
                        )
                    })
                    .await;
                if n > 0 {
                    let _ = this.update(cx, |d, cx| {
                        if groups.is_empty() {
                            d.hits.push((id, 0, format!("{label} · {n}")));
                        } else {
                            for (start, count, row) in groups {
                                let group = row
                                    .map(|y| tr!("Output at row {}", y + 1))
                                    .unwrap_or_else(|| tr!("Other text").into());
                                d.hits.push((id, start, format!("{label} · {group} · {count}")));
                            }
                        }
                        cx.notify();
                    });
                }
            }
            let _ = this.update(cx, |d, cx| {
                d.searching = false;
                cx.notify();
            });
        }));
    }

    fn jump(&mut self, id: EntityId, index: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(ws) = self.ws.upgrade() else { return };
        let q = self.input.read(cx).text().to_string();
        let ok = ws.update(cx, |ws, cx| {
            let Some(t) = ws.find_pane(id) else { return false };
            let Some(i) = ws.tabs.iter().position(|tab| tab.leaves().contains(&t)) else {
                return false;
            };
            ws.tabs[i].zoomed = None;
            ws.close_modal(window, cx);
            ws.switch_tab(i, window, cx);
            ws.focus_pane(id, window, cx);
            t.update(cx, |v, cx| v.find_query(&q, index, window, cx));
            true
        });
        if !ok {
            self.hits.retain(|(key, _, _)| *key != id);
            self.error = Some(tr!("This pane has closed.").into());
            cx.notify();
        }
    }

    fn mutate(
        &mut self,
        saved: Option<String>,
        cx: &mut Context<Self>,
        f: impl FnOnce(&mut Layouts) -> Result<(), String> + Send + 'static,
    ) {
        if self.writing {
            return;
        }
        self.writing = true;
        self.error = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move {
            static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
            let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
            let mut layouts = load()?;
            f(&mut layouts)?;
            let json = serde_json::to_string_pretty(&layouts).map_err(|e| e.to_string())?;
            crate::profiles::atomic_write_private(&layout_path(), &json)?;
            Ok::<_, String>(layouts)
        });
        cx.spawn(async move |this, cx| {
            let result = task.await;
            let _ = this.update(cx, |d, cx| {
                d.writing = false;
                match result {
                    Ok(layouts) => {
                        d.layouts = layouts;
                        d.preview = None;
                        d.selected.clear();
                        if let Some(name) = saved {
                            if d.input.read(cx).text().trim() == name {
                                d.input.update(cx, |i, cx| {
                                    i.set_text("");
                                    cx.notify();
                                });
                            }
                            d.show(name, cx);
                        }
                    }
                    Err(e) => d.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn save(&mut self, cx: &mut Context<Self>) {
        if self.writing {
            return;
        }
        let name = self.input.read(cx).text().trim().to_owned();
        let Some(ws) = self.ws.upgrade() else {
            return;
        };
        let mut index = 0;
        let nodes: Vec<_> = ws
            .read(cx)
            .tabs
            .iter()
            .map(|t| Node::capture(&t.root, &mut index, cx))
            .collect();
        self.mutate(Some(name.clone()), cx, move |layouts| {
            if name.is_empty() {
                return Err(tr!("Enter a layout name.").into());
            }
            if layouts.contains_key(&name) {
                return Err(tr!("That layout name is already in use.").into());
            }
            if nodes.is_empty() {
                return Err(tr!("Open a tab before saving the layout.").into());
            }
            layouts.insert(name, nodes);
            Ok(())
        });
    }

    fn remove(&mut self, name: String, window: &mut Window, cx: &mut Context<Self>) {
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Delete layout “{}”?", name),
            None,
            &[tr!("Delete"), tr!("Cancel")],
            cx,
        );
        let expected = self.layouts.get(&name).cloned();
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |d, cx| {
                d.mutate(None, cx, move |layouts| {
                    if layouts.get(&name) != expected.as_ref() {
                        return Err(tr!("Reopen the list to see the latest layouts.").into());
                    }
                    layouts.remove(&name);
                    Ok(())
                });
                cx.notify();
            });
        })
        .detach();
    }

    fn show(&mut self, name: String, cx: &mut Context<Self>) {
        self.error = None;
        self.selected.clear();
        self.preview = None;
        match Store::load() {
            Ok(store) => {
                let ssh = SshConfig::load_default();
                let mut rows = vec![];
                if let Some(nodes) = self.layouts.get(&name) {
                    for (i, node) in nodes.iter().enumerate() {
                        node.preview(i + 1, &store, &ssh, &mut rows);
                    }
                    self.preview = Some((name, rows));
                }
            }
            Err(e) => self.error = Some(e),
        }
        cx.notify();
    }

    fn open(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some((name, _)) = &self.preview else { return };
        let plan = (|| -> Result<SavedWindow, String> {
            let store = Store::load()?;
            let ssh = SshConfig::load_default();
            let mut tabs = vec![];
            let nodes = self
                .layouts
                .get(name)
                .ok_or_else(|| tr!("Saved layout not found.").to_string())?;
            for node in nodes {
                if let Some(root) = node.selected(&self.selected, &store, &ssh)? {
                    tabs.push(SavedTab {
                        root,
                        title: None,
                        color: None,
                    });
                }
            }
            Ok(SavedWindow {
                tabs,
                show_sidebar: true,
                ..Default::default()
            })
        })();
        match plan {
            Ok(saved) if !saved.tabs.is_empty() => {
                ui::close_active_modal(window, cx);
                cx.defer(move |cx| open_window(Initial::Layout(saved), cx));
            }
            Ok(_) => {}
            Err(e) => {
                self.error = Some(e);
                cx.notify();
            }
        }
    }
}

/// Side padding of a row of the list.
const ROW_X: f32 = 8.;

impl Render for Tools {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let searching = self.mode == Mode::Search;
        let (icon, title) = if searching {
            ("search", tr!("Find in all panes"))
        } else {
            ("layers", tr!("Saved layouts"))
        };
        let t = theme();
        let mut list = div()
            .id("pane-tool-list")
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_y_scroll()
            .gap(px(2.))
            // With the padding of its rows, their text starts at SHEET_X.
            .px(px(ui::SHEET_X - ROW_X))
            .pb(px(12.))
            .text_size(px(13.));
        let row = |i: usize| {
            div()
                .id(("tool-row", i))
                .flex_none()
                .min_h(px(36.))
                .px(px(ROW_X))
                .py(px(4.))
                .flex()
                .items_center()
                .gap(px(8.))
                .rounded(px(6.))
        };
        let clickable = |row: Stateful<Div>| row.cursor_pointer().hover(|d| d.bg(to_hsla(t.surface_hover)));
        let hint = |text: &'static str| ui::note(text).flex_none().px(px(ROW_X));
        if searching {
            list = list.child(
                ui::switch_row(
                    "search-command",
                    self.by_command,
                    tr!("Group by command output"),
                    Some(tr!("With shell integration, up to 256 matches per pane")),
                )
                .flex_none()
                .px(px(ROW_X))
                .mb(px(8.))
                .on_click(cx.listener(|d, _, _, cx| {
                    d.by_command = !d.by_command;
                    d.search(cx);
                    cx.notify();
                })),
            );
            for (i, (id, index, label)) in self.hits.iter().enumerate() {
                let (id, index) = (*id, *index);
                list = list.child(
                    clickable(row(i))
                        .child(div().flex_1().one_line(label.clone()))
                        .on_click(cx.listener(move |d, _, w, cx| d.jump(id, index, w, cx))),
                );
            }
            if self.searching {
                list = list.child(hint(tr!("Searching…")));
            } else if self.hits.is_empty() && !self.input.read(cx).text().is_empty() {
                list = list.child(hint(tr!("No matches")));
            }
        } else {
            for (i, name) in self.layouts.keys().enumerate() {
                let show = name.clone();
                let remove = name.clone();
                list = list.child(
                    row(i)
                        .child(div().flex_1().one_line(name.clone()))
                        .child(
                            ui::btn(("layout-show", i), tr!("Preview"), ButtonKind::Secondary)
                                .on_click(cx.listener(move |d, _, _, cx| d.show(show.clone(), cx))),
                        )
                        .child(
                            ui::btn(("layout-delete", i), tr!("Delete"), ButtonKind::Ghost)
                                .on_click(cx.listener(move |d, _, w, cx| d.remove(remove.clone(), w, cx)))
                                .when(self.writing, ui::disabled),
                        ),
                );
            }
            if let Some((name, items)) = &self.preview {
                list = list
                    .child(
                        div()
                            .flex_none()
                            .px(px(ROW_X))
                            .pt(px(16.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(tr!("{} · Disconnected preview", name)),
                    )
                    .child(hint(tr!("Only selected panes will connect in the new window.")).pb(px(4.)));
                for p in items {
                    let index = p.index;
                    let on = self.selected.contains(&index);
                    let label = tr!("Tab {} · {}", p.tab, p.label);
                    let row = row(self.layouts.len() + index);
                    list = list.child(if p.available {
                        clickable(row)
                            .child(ui::check_box(on, false))
                            .child(div().flex_1().one_line(label))
                            .on_click(cx.listener(move |d, _, _, cx| {
                                if !d.selected.insert(index) {
                                    d.selected.remove(&index);
                                }
                                cx.notify();
                            }))
                    } else {
                        // Its label says why it can't be opened: whole, even on two lines.
                        row.child(ui::check_box(false, false).opacity(0.4)).child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .text_color(chrome_text(t.ansi[3], t))
                                .child(label),
                        )
                    });
                }
            } else {
                list = list.child(hint(tr!("Preview a layout to choose which panes to connect.")));
            }
        }
        ui::sheet_frame(570.)
            .id("pane-tools")
            .on_key_down(|ev, window, cx| {
                if ev.keystroke.key == "escape" {
                    cx.stop_propagation();
                    ui::close_active_modal(window, cx);
                }
            })
            .child(ui::sheet_title_bar(
                icon,
                title,
                ui::sheet_close_btn("pane-tool-close").on_click(|_, w, cx| ui::close_active_modal(w, cx)),
            ))
            .child(
                div()
                    .flex_none()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .p(px(ui::SHEET_X))
                    .child(div().flex_1().min_w_0().child(self.input.clone()))
                    .when(!searching, |d| {
                        d.child(
                            ui::field_btn("layout-save", tr!("Save current window"), ButtonKind::Secondary)
                                .on_click(cx.listener(|d, _, _, cx| d.save(cx)))
                                .when(self.writing, ui::disabled),
                        )
                    }),
            )
            .child(list)
            .when_some(self.error.clone(), |d, e| d.child(ui::error_bar(e)))
            .child(
                ui::sheet_footer()
                    .child(div().flex_1())
                    .child(
                        ui::btn("tool-close", tr!("Close"), ButtonKind::Secondary)
                            .on_click(|_, w, cx| ui::close_active_modal(w, cx)),
                    )
                    .when(!self.selected.is_empty(), |d| {
                        d.child(
                            ui::btn("layout-open", tr!("Connect selected"), ButtonKind::Primary)
                                .on_click(cx.listener(|d, _, w, cx| d.open(w, cx))),
                        )
                    }),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{Gateway, HashSet, Launch, Node, Profile, SavedPane, SshConfig, Store, is_local, route};

    /// A VPN console has no launch, like a pane that is just a local shell,
    /// but a layout must not bring it back as one.
    #[test]
    fn a_vpn_console_is_not_a_local_terminal() {
        let (store, ssh) = (Store::default(), SshConfig::default());
        assert!(is_local(None, false));
        assert!(is_local(Some(&Launch::local()), false));
        assert!(!is_local(
            Some(&store.launch(&Profile::new_ssh(None, "example.test"), &ssh)),
            false
        ));
        assert!(!is_local(None, true));
        let console = Node::Leaf {
            index: 1,
            profile: None,
            local: is_local(None, true),
            route: String::new(),
        };
        assert!(console.resolve(&store, &ssh).is_err(), "listed as unavailable");
    }
    #[test]
    fn offline_layout_refuses_changed_routes_and_keeps_split_ratios() {
        let ssh = SshConfig::default();
        let mut store = Store::default();
        let mut p = Profile::new_ssh(None, "example.test");
        p.login_script.push(crate::script::Step {
            secret: None,
            expect: "x".into(),
            send: "do not serialize".into(),
        });
        let remote = Node::Leaf {
            index: 2,
            local: false,
            route: route(&store.launch(&p, &ssh)),
            profile: Some(p.id.clone()),
        };
        let both = HashSet::from([1, 2]);
        let layout = Node::Split {
            row: true,
            ratio: 0.31,
            a: Box::new(Node::Leaf {
                index: 1,
                profile: None,
                local: true,
                route: String::new(),
            }),
            b: Box::new(remote),
        };
        let json = serde_json::to_string(&layout).unwrap();
        assert!(!json.contains("example.test") && !json.contains("do not serialize"));
        let layout: Node = serde_json::from_str(&json).unwrap();
        assert!(layout.selected(&HashSet::new(), &store, &ssh).unwrap().is_none());
        assert!(layout.selected(&both, &store, &ssh).is_err());
        store.profiles.push(p);
        assert!(matches!(
            layout.selected(&both, &store, &ssh),
            Ok(Some(SavedPane::Split {
                row: true,
                ratio: 0.31,
                ..
            }))
        ));
        let g = Gateway::new_socks5();
        store.profiles[0].group = Some(g.id.clone());
        store.gateways.push(g);
        assert!(layout.selected(&both, &store, &ssh).is_err());
        assert!(matches!(
            layout.selected(&HashSet::from([1]), &store, &ssh),
            Ok(Some(SavedPane::Leaf { profile: None, .. }))
        ));
    }

    #[test]
    fn layouts_include_fallback_usb_and_resolved_jump() {
        use crate::{
            proxmox::ProxmoxTarget,
            serial::{SerialOptions, UsbIdentity},
        };
        let mut t = ProxmoxTarget {
            host: "pve.test".into(),
            node: "n".into(),
            vmid: Some(102),
            ..Default::default()
        };
        let a = route(&Launch::Proxmox(t.clone()));
        t.fallback_hosts.push("secondary.test".into());
        assert_ne!(a, route(&Launch::Proxmox(t)));
        let serial = |id: &str| Launch::Serial {
            device: "/dev/cu.example".into(),
            baud: 115200,
            options: SerialOptions {
                usb: Some(UsbIdentity {
                    vendor_id: 1,
                    product_id: 2,
                    serial: Some(id.to_string()),
                    location_id: None,
                    interface: None,
                }),
                ..Default::default()
            },
        };
        assert_ne!(route(&serial("A")), route(&serial("B")));
        let mut p = Profile::new_ssh(None, "server.example");
        if let crate::profiles::ProfileKind::Ssh { proxy_jump, .. } = &mut p.kind {
            *proxy_jump = "bastion".into()
        }
        let store = Store::default();
        let a = SshConfig::parse("Host bastion\n HostName first.example");
        let b = SshConfig::parse("Host bastion\n HostName second.example");
        assert_ne!(
            crate::ssh::SshTarget::resolve("bastion", &a).host,
            crate::ssh::SshTarget::resolve("bastion", &b).host
        );
        assert_ne!(route(&store.launch(&p, &a)), route(&store.launch(&p, &b)));
        p.kind = crate::profiles::ProfileKind::Vnc {
            host: "bastion".into(),
            port: 5900,
            user: String::new(),
            save_password: false,
            options: crate::vnc_client::VncOptions {
                ssh_tunnel: true,
                ..Default::default()
            },
        };
        assert_ne!(route(&store.launch(&p, &a)), route(&store.launch(&p, &b)));
    }
}
