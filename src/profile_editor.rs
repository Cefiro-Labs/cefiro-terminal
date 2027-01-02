//! Modal dialogs: the profile editor (a sheet with a title bar, a rail of the
//! sections that apply to the protocol, an error bar pinned above the footer),
//! the pickers it opens on top (folder, theme, what a server runs) and the
//! folder dialog.

use std::cell::Cell;
use std::collections::{BTreeMap, HashSet};
use std::rc::Rc;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::forward::{Forward, ForwardKind};
use crate::nas::Nas;
use crate::profiles::{
    AuthTarget, COLORS, Group, KindTag, Profile, ProfileKind, Store, available_shells, new_id, shell_chip_label,
    shell_short_name,
};
use crate::proxy::{Proxy, ProxyKind};
use crate::script::Step;
use crate::ssh::AuthMethod;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{THEMES, Theme, color_by_name, is_light, theme, to_hsla};
use crate::ui::{OneLine, SHEET_X, Stop, check_hint, checkbox, field, field_btn, field_hint, note};
use crate::workspace::Workspace;

const BAUDS: [u32; 8] = [9600, 19200, 38400, 57600, 115200, 230400, 460800, 921600];

// ---- small building blocks ---------------------------------------------------

/// A section of the profile editor (an entry of its left rail). Each protocol
/// shows the sections it needs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum EditorTab {
    General,
    /// SSH: ProxyJump and proxy.
    Network,
    /// SSH: port forwards, agent and X11.
    Forwards,
    /// SSH: host keys, which keys, old algorithms.
    Security,
    /// SSH: reconnect, TERM, environment.
    Session,
    /// SSH: the SFTP panel.
    Files,
    /// Terminals: the login script.
    Login,
    /// Local: startup command, login shell, what happens on exit.
    Startup,
    /// Text terminals: theme, font, log, keys, highlights, bell.
    Terminal,
    /// Serial pages.
    Port,
    Text,
    /// VNC: view only, clipboard, keys.
    Control,
    /// RDP pages (Display also for VNC).
    Display,
    Devices,
    Experience,
    Input,
}

impl EditorTab {
    fn label(self) -> &'static str {
        match self {
            EditorTab::General => tr!("General"),
            EditorTab::Network => tr!("Network"),
            EditorTab::Forwards => tr!("Forwarding"),
            EditorTab::Security => tr!("Security"),
            EditorTab::Session => tr!("Session"),
            EditorTab::Files => tr!("Files"),
            EditorTab::Login => tr!("Login"),
            EditorTab::Startup => tr!("Startup"),
            EditorTab::Terminal => "Terminal",
            EditorTab::Port => tr!("Port"),
            EditorTab::Text => tr!("Text"),
            EditorTab::Control => "Control",
            EditorTab::Display => tr!("Display"),
            EditorTab::Devices => tr!("Devices"),
            EditorTab::Experience => tr!("Experience"),
            EditorTab::Input => tr!("Keyboard"),
        }
    }

    /// Icon of its entry in the rail (see `src/icons.rs`).
    fn icon(self) -> &'static str {
        match self {
            EditorTab::General => "sliders",
            EditorTab::Network => "gateway",
            EditorTab::Security => "shield",
            EditorTab::Forwards => "link",
            EditorTab::Session => "terminal",
            EditorTab::Files => "folder",
            EditorTab::Login => "key",
            EditorTab::Startup => "play",
            EditorTab::Terminal => "palette",
            EditorTab::Port => "cpu",
            EditorTab::Text => "type",
            EditorTab::Control => "eye",
            EditorTab::Display => "monitor",
            EditorTab::Devices => "clipboard",
            EditorTab::Experience => "layers",
            EditorTab::Input => "keyboard",
        }
    }

    /// The sections a protocol shows, General first (`opens` matters only
    /// for Proxmox, TrueNAS and Unraid).
    fn for_kind(kind: KindTag, opens: Opens) -> &'static [EditorTab] {
        use EditorTab::*;
        match kind {
            KindTag::Ssh => &[General, Network, Security, Forwards, Session, Terminal, Files, Login],
            KindTag::Rdp => &[General, Display, Devices, Experience, Input],
            // The login script answers terminal output; VNC has none.
            KindTag::Vnc => &[General, Security, Display, Control],
            // A dashboard opens desktops (VNC) itself, with the profile's options.
            KindTag::Proxmox | KindTag::TrueNas | KindTag::Unraid => match opens {
                Opens::Dashboard | Opens::Desktop => &[General, Display, Control],
                Opens::Either => &[General, Display, Control, Terminal],
                Opens::Text => &[General, Terminal],
            },
            KindTag::Serial => &[General, Port, Text, Terminal, Login],
            KindTag::Telnet => &[General, Text, Terminal, Login],
            KindTag::Local => &[General, Startup, Terminal, Login],
        }
    }
}

/// What a Proxmox, TrueNAS or Unraid profile opens, which decides its sections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Opens {
    /// The server dashboard.
    Dashboard,
    /// A remote desktop (noVNC, VNC).
    Desktop,
    /// A text console.
    Text,
    /// Either, depending on what the machine has (`Auto`).
    Either,
}

impl Opens {
    #[cfg(test)]
    const ALL: [Opens; 4] = [Opens::Dashboard, Opens::Desktop, Opens::Text, Opens::Either];
}

/// Why the form can't be saved: the message, the section it belongs to and,
/// when one causes it, the field to focus.
struct Invalid {
    tab: EditorTab,
    field: Option<Entity<TextInput>>,
    message: String,
}

impl Invalid {
    fn new(tab: EditorTab, field: Option<&Entity<TextInput>>, message: impl Into<String>) -> Self {
        Invalid {
            tab,
            field: field.cloned(),
            message: message.into(),
        }
    }

    /// For `map_err`: an error about `field`, in section `tab`.
    fn at(tab: EditorTab, field: &Entity<TextInput>) -> impl FnOnce(String) -> Invalid {
        let field = field.clone();
        move |message| Invalid {
            tab,
            field: Some(field),
            message,
        }
    }
}

/// Between one field and the next.
const FIELD_GAP: Pixels = px(16.);

/// Check boxes that go together.
fn checks() -> Div {
    div().flex().flex_col().gap(px(8.))
}

/// Fields that share one explanation, under the last of them.
fn noted(fields: impl IntoElement, text: impl Into<SharedString>) -> Div {
    div().flex().flex_col().gap(px(6.)).child(fields).child(note(text))
}

/// A text field with its usual values as chips under it, which fill it in.
fn preset_field(label: &'static str, input: &Entity<TextInput>, chips: impl IntoElement) -> Div {
    field(
        label,
        div().flex().flex_col().gap(px(8.)).child(input.clone()).child(chips),
    )
}

/// A text field with a [`field_btn`] on its right.
fn with_button(input: &Entity<TextInput>, button: impl IntoElement) -> Div {
    div()
        .flex()
        .items_center()
        .gap(px(8.))
        .child(div().flex_1().min_w_0().child(input.clone()))
        .child(button)
}

/// What a server answered to a connection test that went well.
fn test_answer(summary: &str, detail: Option<String>) -> Div {
    let t = theme();
    let green = to_hsla(t.ansi[2]);
    div()
        .p(px(12.))
        .rounded(px(8.))
        .bg(green.opacity(0.1))
        .border_1()
        .border_color(green.opacity(0.4))
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(
            div()
                .text_size(px(13.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(crate::theme::tone_text(t.ansi[2], t))
                .child(summary.to_string()),
        )
        .children(detail.map(note))
}

/// The server a machine takes its host, credentials and gateway from.
fn linked_server_note(srv: &Profile) -> Div {
    let t = theme();
    div()
        .px(px(12.))
        .py(px(8.))
        .rounded(px(8.))
        .bg(to_hsla(t.background))
        .border_1()
        .border_color(crate::theme::hairline(t))
        .child(note(tr!(
            "Inherits host, credentials and gateway from “{}” ({}).",
            srv.name,
            srv.subtitle()
        )))
}

/// The frame of a field that opens a list to choose from, as tall as a text
/// field; it takes the accent while the list is `open`.
fn selector(id: &'static str, open: bool) -> Stateful<Div> {
    let t = theme();
    div()
        .id(id)
        .w_full()
        .h(px(32.))
        .px(px(10.))
        .rounded(px(8.))
        .bg(crate::theme::surface_input(t))
        .border_1()
        .border_color(if open {
            to_hsla(t.accent)
        } else {
            crate::theme::hairline_strong(t)
        })
        .when(!open, |d| d.hover(|d| d.border_color(to_hsla(t.muted).opacity(0.6))))
        .flex()
        .items_center()
        .gap(px(8.))
        .cursor_pointer()
}

/// Title of a picker opened over the editor, and a line about what it lists.
fn picker_header(title: &'static str, detail: Div) -> Div {
    let t = theme();
    div()
        .flex_none()
        .px(px(SHEET_X))
        .pt(px(16.))
        .pb(px(12.))
        .border_b_1()
        .border_color(crate::theme::hairline(t))
        .flex()
        .flex_col()
        .gap(px(2.))
        .text_size(px(12.))
        .text_color(to_hsla(t.muted))
        .child(
            div()
                .text_size(px(15.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(to_hsla(t.foreground))
                .child(title),
        )
        .child(detail)
}

fn close_modal(ws: &WeakEntity<Workspace>, window: &mut Window, cx: &mut App) {
    if let Some(ws) = ws.upgrade() {
        ws.update(cx, |ws, cx| ws.close_modal(window, cx));
    }
}

// ---- interactive folder tree picker --------------------------------------------

pub(crate) struct FolderPicker {
    pub(crate) selected: Option<String>,
    collapsed: HashSet<String>,
}

impl FolderPicker {
    pub(crate) fn new(selected: Option<String>) -> Self {
        Self {
            selected,
            collapsed: HashSet::new(),
        }
    }
}

/// What a location that names nothing any more shows as, in the selector and the picker.
fn missing_location() -> &'static str {
    tr!("Missing: choose another location")
}

/// Selector field showing the chosen folder path (or Root) and opening the tree picker.
/// A location that is gone shows as missing: it isn't the root.
pub(crate) fn folder_selector_control<V: 'static>(
    id: &'static str,
    selected: Option<&str>,
    groups: &[Group],
    on_open: impl Fn(&mut V, &mut Window, &mut Context<V>) + 'static,
    on_clear: impl Fn(&mut V, &mut Context<V>) + 'static,
    cx: &mut Context<V>,
) -> Stateful<Div> {
    let t = theme();
    let store = Store {
        groups: groups.to_vec(),
        ..Default::default()
    };
    let path_label = selected
        .filter(|id| groups.iter().any(|g| g.id == *id))
        .map(|id| store.folder_path(id));
    let missing = selected.is_some() && path_label.is_none();
    let path_label = path_label.or_else(|| missing.then(|| missing_location().into()));
    let has_folder = path_label.is_some();

    let red = crate::theme::tone_text(t.ansi[1], t);

    selector(id, false)
        .on_click(cx.listener(move |v, _, window, cx| on_open(v, window, cx)))
        .child(crate::ui::icon(
            groups
                .iter()
                .find(|g| Some(g.id.as_str()) == selected)
                .and_then(|g| g.icon)
                .unwrap_or("folder"),
            14.,
            if missing { red } else { to_hsla(t.muted) },
        ))
        .child(
            div()
                .flex_1()
                .one_line(path_label.unwrap_or_else(|| tr!("Root (no folder)").into()))
                .text_size(px(13.))
                .text_color(if missing {
                    red
                } else if has_folder {
                    to_hsla(t.foreground)
                } else {
                    to_hsla(t.muted)
                }),
        )
        .when(has_folder && !missing, |d| {
            d.child(
                crate::ui::icon_btn(SharedString::from(format!("{id}-clear")), "close", 20., false).on_click(
                    cx.listener(move |v, _, _, cx| {
                        cx.stop_propagation();
                        on_clear(v, cx);
                    }),
                ),
            )
        })
        .child(crate::ui::icon("chevron-down", 12., to_hsla(t.muted)))
}

#[allow(clippy::too_many_arguments)]
fn render_picker_branch<V: 'static>(
    parent: Option<&str>,
    depth: usize,
    allowed: &[Group],
    allowed_ids: &HashSet<&str>,
    visited: &mut HashSet<String>,
    picker: &FolderPicker,
    get_picker: fn(&mut V) -> &mut Option<FolderPicker>,
    apply: fn(&mut V, Option<String>),
    tree: &mut Stateful<Div>,
    cx: &mut Context<V>,
) {
    let t = theme();
    let children: Vec<Group> = allowed
        .iter()
        .filter(|g| {
            let eff_parent = g.parent.as_deref().filter(|p| allowed_ids.contains(p));
            eff_parent == parent
        })
        .cloned()
        .collect();

    for g in children {
        if !visited.insert(g.id.clone()) {
            continue;
        }
        let has_children = allowed.iter().any(|c| c.parent.as_deref() == Some(g.id.as_str()));
        let collapsed = picker.collapsed.contains(&g.id);
        let selected = picker.selected.as_deref() == Some(g.id.as_str());
        let indent = (depth as f32) * 16.0;
        let id_toggle = g.id.clone();
        let id_pick = g.id.clone();

        // A 12 px column, though the area to click is wider.
        let chevron: AnyElement = if has_children {
            div()
                .id(SharedString::from(format!("fp-chev-{}", g.id)))
                .flex_none()
                .size(px(20.))
                .mx(px(-4.))
                .rounded(px(4.))
                .flex()
                .items_center()
                .justify_center()
                .hover(|d| d.bg(to_hsla(t.surface_hover)))
                .child(crate::ui::icon(
                    if collapsed { "chevron-right" } else { "chevron-down" },
                    12.,
                    to_hsla(t.muted),
                ))
                .on_click(cx.listener(move |v, _, _, cx| {
                    cx.stop_propagation();
                    if let Some(p) = get_picker(v)
                        && !p.collapsed.remove(&id_toggle)
                    {
                        p.collapsed.insert(id_toggle.clone());
                    }
                    cx.notify();
                }))
                .into_any_element()
        } else {
            div().flex_none().size(px(12.)).into_any_element()
        };

        let row = div()
            .id(SharedString::from(format!("fp-row-{}", g.id)))
            .flex_none()
            .mx(px(8.))
            .pl(px(8. + indent))
            .pr(px(8.))
            .h(px(32.))
            .rounded(px(6.))
            .flex()
            .items_center()
            .gap(px(8.))
            .cursor_pointer()
            .when(selected, |d| d.bg(to_hsla(t.accent).opacity(0.16)))
            .when(!selected, |d| d.hover(|d| d.bg(to_hsla(t.surface_hover))))
            .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| {
                cx.stop_propagation();
                if ev.click_count() >= 2 {
                    *get_picker(v) = None;
                    apply(v, Some(id_pick.clone()));
                } else if let Some(p) = get_picker(v) {
                    p.selected = Some(id_pick.clone());
                }
                cx.notify();
            }))
            .child(chevron)
            .child(crate::ui::icon(
                g.icon.unwrap_or("folder"),
                14.,
                if selected {
                    crate::theme::accent_text(t)
                } else {
                    to_hsla(t.muted)
                },
            ))
            .child(
                div()
                    .flex_1()
                    .one_line(g.name.clone())
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(to_hsla(t.foreground)),
            )
            .when(selected, |d| {
                d.child(crate::ui::icon("check", 14., crate::theme::accent_text(t)))
            });

        *tree = std::mem::replace(tree, div().id("tmp")).child(row);

        if !collapsed {
            render_picker_branch(
                Some(g.id.as_str()),
                depth + 1,
                allowed,
                allowed_ids,
                visited,
                picker,
                get_picker,
                apply,
                tree,
                cx,
            );
        }
    }
}

pub(crate) fn render_folder_picker<V: 'static>(
    title: &'static str,
    groups: &[Group],
    excluded_root: Option<&str>,
    picker: &FolderPicker,
    get_picker: fn(&mut V) -> &mut Option<FolderPicker>,
    apply: fn(&mut V, Option<String>),
    cx: &mut Context<V>,
) -> Stateful<Div> {
    let t = theme();
    let full_store = Store {
        groups: groups.to_vec(),
        ..Default::default()
    };
    let allowed: Vec<Group> = groups
        .iter()
        .filter(|g| excluded_root.is_none_or(|ex| !full_store.is_descendant(&g.id, ex)))
        .cloned()
        .collect();
    let allowed_ids: HashSet<&str> = allowed.iter().map(|g| g.id.as_str()).collect();
    let dest_label = picker
        .selected
        .as_deref()
        .filter(|id| allowed_ids.contains(id))
        .map(|id| full_store.folder_path(id))
        .unwrap_or_else(|| {
            let missing = picker.selected.is_some();
            if missing { missing_location() } else { tr!("Root") }.into()
        });

    let root_selected = picker.selected.is_none();
    let mut tree = div()
        .id("folder-picker-tree")
        .flex_1()
        .min_h(px(140.))
        .max_h(px(300.))
        .overflow_y_scroll()
        .py(px(8.))
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(
            div()
                .id("fp-root")
                .flex_none()
                .mx(px(8.))
                .px(px(8.))
                .h(px(32.))
                .rounded(px(6.))
                .flex()
                .items_center()
                .gap(px(8.))
                .cursor_pointer()
                .when(root_selected, |d| d.bg(to_hsla(t.accent).opacity(0.16)))
                .when(!root_selected, |d| d.hover(|d| d.bg(to_hsla(t.surface_hover))))
                .on_click(cx.listener(move |v, ev: &ClickEvent, _, cx| {
                    cx.stop_propagation();
                    if ev.click_count() >= 2 {
                        *get_picker(v) = None;
                        apply(v, None);
                    } else if let Some(p) = get_picker(v) {
                        p.selected = None;
                    }
                    cx.notify();
                }))
                .child(crate::ui::icon(
                    "sidebar",
                    14.,
                    if root_selected {
                        crate::theme::accent_text(t)
                    } else {
                        to_hsla(t.muted)
                    },
                ))
                .child(
                    div()
                        .flex_1()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(to_hsla(t.foreground))
                        .child(tr!("Root")),
                )
                .when(!root_selected, |d| {
                    d.child(
                        div()
                            .text_size(px(11.))
                            .text_color(to_hsla(t.muted))
                            .child(tr!("No folder")),
                    )
                })
                .when(root_selected, |d| {
                    d.child(crate::ui::icon("check", 14., crate::theme::accent_text(t)))
                }),
        );

    let mut visited = HashSet::new();
    render_picker_branch(
        None,
        0,
        &allowed,
        &allowed_ids,
        &mut visited,
        picker,
        get_picker,
        apply,
        &mut tree,
        cx,
    );

    if allowed.is_empty() {
        tree = tree.child(
            div()
                .px(px(SHEET_X))
                .py(px(12.))
                .text_size(px(12.))
                .text_color(to_hsla(t.muted))
                .child(tr!(
                    "There are no folders yet. If you confirm, it will be saved at the root."
                )),
        );
    }

    let sheet = crate::ui::sheet_frame(420.)
        .id("folder-picker-dialog")
        .child(picker_header(
            title,
            div().one_line(tr!("Destination: {dest_label}", dest_label = dest_label)),
        ))
        .child(tree)
        .child(
            crate::ui::sheet_footer()
                .child(div().flex_1())
                .child(
                    crate::ui::btn("fp-cancel", tr!("Cancel"), crate::ui::ButtonKind::Ghost).on_click(cx.listener(
                        move |v, _, _, cx| {
                            *get_picker(v) = None;
                            cx.notify();
                        },
                    )),
                )
                .child(
                    crate::ui::btn("fp-ok", tr!("Select"), crate::ui::ButtonKind::Primary).on_click(cx.listener(
                        move |v, _, _, cx| {
                            if let Some(p) = get_picker(v).take() {
                                apply(v, p.selected);
                            }
                            cx.notify();
                        },
                    )),
                ),
        );

    div()
        .id("folder-picker-backdrop")
        .absolute()
        .inset_0()
        .flex()
        .items_center()
        .justify_center()
        .bg(black().opacity(0.45))
        .occlude()
        .on_mouse_down(
            MouseButton::Left,
            cx.listener(move |v, _, _, cx| {
                cx.stop_propagation();
                *get_picker(v) = None;
                cx.notify();
            }),
        )
        .child(sheet)
}

struct ProxmoxPicker {
    request_id: u64,
    host: String,
    port: u16,
    fallback_hosts: Vec<String>,
    auth: crate::proxmox::ProxmoxAuth,
    user: String,
    keychain_id: Option<String>,
    gateway: Option<crate::gateway::Gateway>,
    loading: bool,
    topology: Option<crate::proxmox::ClusterTopology>,
    resources: Vec<crate::proxmox::ProxmoxResource>,
    show_incompatible: bool,
    selected: Option<usize>,
    filter: Entity<TextInput>,
    /// `(host_to_trust, key_id, fingerprint, changed)`.
    untrusted_cert: Option<(String, String, String, bool)>,
    error: Option<String>,
    _sub: Subscription,
}

impl ProxmoxPicker {
    fn filtered_indices(&self, cx: &App) -> Vec<usize> {
        let q = self.filter.read(cx).text().trim().to_ascii_lowercase();
        self.resources
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                if !self.show_incompatible && !r.probe.compatible {
                    return false;
                }
                if q.is_empty() {
                    return true;
                }
                r.name.to_ascii_lowercase().contains(&q)
                    || r.node.to_ascii_lowercase().contains(&q)
                    || r.vmid.is_some_and(|id| id.to_string().contains(&q))
                    || r.resource.short().to_ascii_lowercase().contains(&q)
                    || r.status.to_ascii_lowercase().contains(&q)
                    || r.probe.tag.badge().to_ascii_lowercase().contains(&q)
                    || r.probe.detail.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }
}

/// The list of what a NAS server runs, to fill in a machine profile.
struct NasPicker {
    request_id: u64,
    host: String,
    port: u16,
    auth: crate::nas::TrueNasAuth,
    user: String,
    keychain_id: Option<String>,
    gateway: Option<crate::gateway::Gateway>,
    loading: bool,
    info: Option<crate::nas::SystemInfo>,
    resources: Vec<crate::nas::NasResource>,
    selected: Option<usize>,
    filter: Entity<TextInput>,
    /// `(host_to_trust, key_id, fingerprint, changed)`.
    untrusted_cert: Option<(String, String, String, bool)>,
    error: Option<String>,
    _sub: Subscription,
}

impl NasPicker {
    fn filtered_indices(&self, cx: &App) -> Vec<usize> {
        let q = self.filter.read(cx).text().trim().to_ascii_lowercase();
        self.resources
            .iter()
            .enumerate()
            .filter(|(_, r)| {
                q.is_empty()
                    || r.name.to_ascii_lowercase().contains(&q)
                    || r.kind.label().to_ascii_lowercase().contains(&q)
                    || r.status.contains(&q)
                    || r.detail.to_ascii_lowercase().contains(&q)
                    || r.probe().badge.to_ascii_lowercase().contains(&q)
            })
            .map(|(i, _)| i)
            .collect()
    }

    /// The first selectable row among `indices`.
    fn first_compatible(&self, indices: &[usize]) -> Option<usize> {
        indices
            .iter()
            .copied()
            .find(|&i| self.resources.get(i).is_some_and(|r| r.probe().compatible))
    }
}

/// The themes to choose from for the terminal of the connection.
struct ThemePicker {
    /// The name of a theme; empty is the app's.
    selected: String,
    filter: Entity<TextInput>,
    scroll: ScrollHandle,
    _sub: Subscription,
}

impl ThemePicker {
    fn query(&self, cx: &App) -> String {
        crate::palette::fold(self.filter.read(cx).text().trim())
    }
}

/// Cards in a row of the theme picker.
const THEME_COLS: usize = 3;

/// A row of the theme picker.
enum ThemeRow {
    /// The app's theme, whichever it is.
    App,
    Heading(SharedString),
    /// Up to [`THEME_COLS`] themes, with their place in [`THEMES`].
    Cards(Vec<(usize, &'static Theme)>),
}

impl ThemeRow {
    /// The names it offers; the app's is empty.
    fn names(&self) -> Vec<&'static str> {
        match self {
            ThemeRow::App => vec![""],
            ThemeRow::Heading(_) => Vec::new(),
            ThemeRow::Cards(themes) => themes.iter().map(|(_, th)| th.name).collect(),
        }
    }
}

/// The app's theme, only without a `query`, and the themes that match it
/// (folded), in the groups and the order of the gallery in Settings. The
/// effect of a gradient counts too, as its card shows it.
fn theme_rows(query: &str) -> Vec<ThemeRow> {
    let (mut gradients, mut dark, mut light) = (Vec::new(), Vec::new(), Vec::new());
    for (i, th) in THEMES.iter().enumerate() {
        let gradient = th.gradient.and_then(crate::gradients::by_id);
        let effect = gradient.map(|g| crate::palette::fold(crate::i18n::tr(g.effect_label)));
        if !crate::palette::fold(th.name).contains(query) && !effect.is_some_and(|e| e.contains(query)) {
            continue;
        }
        match gradient {
            Some(_) => gradients.push((i, th)),
            None if is_light(th) => light.push((i, th)),
            None => dark.push((i, th)),
        }
    }
    let mut rows = Vec::new();
    if query.is_empty() {
        rows.push(ThemeRow::App);
    }
    for (title, themes) in [
        (tr!("Gradient themes · {}", gradients.len()).into(), gradients),
        (tr!("Solid colors · dark").into(), dark),
        (tr!("Solid colors · light").into(), light),
    ] {
        if !themes.is_empty() {
            rows.push(ThemeRow::Heading(title));
            rows.extend(themes.chunks(THEME_COLS).map(|c| ThemeRow::Cards(c.to_vec())));
        }
    }
    rows
}

/// What Select takes in the theme picker: the `selected` theme while it is in
/// one of its `rows`, otherwise the first one there; `None` if there is none.
fn picked_theme(selected: &str, rows: &[ThemeRow]) -> Option<&'static str> {
    let names: Vec<_> = rows.iter().flat_map(ThemeRow::names).collect();
    names.iter().find(|n| **n == selected).or(names.first()).copied()
}

/// A theme in a line of text: its background with a dot of its accent.
fn theme_swatch(th: &Theme) -> Div {
    div()
        .flex_none()
        .w(px(24.))
        .h(px(16.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(4.))
        .border_1()
        .border_color(crate::theme::hairline_strong(theme()))
        .bg(to_hsla(th.background))
        .child(div().size(px(6.)).rounded_full().bg(to_hsla(th.accent)))
}

/// The Proxmox, TrueNAS or Unraid API an answer came from: a certificate, a test or
/// the cluster's nodes only count for the same host, port and route.
#[derive(Clone)]
struct ApiEndpoint {
    host: String,
    port: u16,
    gateway: Option<crate::gateway::Gateway>,
}

impl ApiEndpoint {
    fn same(&self, other: &ApiEndpoint) -> bool {
        self.port == other.port && self.host.eq_ignore_ascii_case(&other.host) && self.gateway == other.gateway
    }
}

/// The nodes a cluster told us about, which are tried with the same
/// credentials when its host doesn't answer: none once the form points at
/// another one (`current`) than the one they were learned `from`.
fn learned_nodes<'a>(nodes: &'a [String], from: Option<&ApiEndpoint>, current: Option<&ApiEndpoint>) -> &'a [String] {
    match (from, current) {
        (Some(from), Some(current)) if from.same(current) => nodes,
        _ => &[],
    }
}

/// What an API test signs in with, as a digest: the kind of credential, the
/// user, the secret typed, and the Keychain account a saved one comes from.
fn api_credentials(auth: &str, user: &str, typed_secret: &str, keychain_id: Option<&str>) -> crate::draft::Baseline {
    let mut draft = crate::draft::Draft::default();
    for value in [auth, user, typed_secret] {
        draft.field(value);
    }
    // No saved secret and one under an empty account are not the same.
    draft.field(if keychain_id.is_some() { "saved" } else { "" });
    draft.field(keychain_id.unwrap_or_default());
    draft.finish()
}

struct ApiTestState {
    request_id: u64,
    /// What was tested, and with which credentials. The result shows, and
    /// its certificate can be trusted, only while the form still says the
    /// same.
    endpoint: ApiEndpoint,
    credentials: crate::draft::Baseline,
    testing: bool,
    summary: Option<String>,
    detail: Option<String>,
    untrusted_cert: Option<(String, String, String, bool)>,
}

// ---- profile editor -------------------------------------------------------------

struct ScriptRow {
    expect: Entity<TextInput>,
    reply: Entity<TextInput>,
    secret: Option<String>,
}

pub struct ProfileEditor {
    workspace: WeakEntity<Workspace>,
    id: String,
    existing: bool,
    kind: KindTag,
    group: Option<String>,
    color: Option<String>,
    /// The gateways, to know whether `group` is behind one.
    gateways: Vec<crate::gateway::Gateway>,
    auth: AuthMethod,
    save_password: bool,
    groups: Vec<Group>,
    /// Serial ports present when the editor opened (or was refreshed).
    devices: Vec<crate::serial::SerialDevice>,
    shells: Vec<String>,
    /// `~/.ssh/config`, read when the editor opens: a host there may bring its
    /// own ProxyJump or ProxyCommand.
    ssh_config: crate::ssh_config::SshConfig,
    error: Option<String>,
    focus: FocusHandle,
    name: Entity<TextInput>,
    shell: Entity<TextInput>,
    ssh_shell: Entity<TextInput>,
    args: Entity<TextInput>,
    cwd: Entity<TextInput>,
    env: Entity<TextInput>,
    host: Entity<TextInput>,
    port: Entity<TextInput>,
    user: Entity<TextInput>,
    identity: Entity<TextInput>,
    jump: Entity<TextInput>,
    device: Entity<TextInput>,
    baud: Entity<TextInput>,
    domain: Entity<TextInput>,
    /// Machine profiles that took their connection from this one, a server,
    /// when the editor opened: it stays their server (saving checks again).
    linked_machines: usize,
    proxmox_mode: crate::proxmox::ProxmoxMode,
    proxmox_servers: Vec<Profile>,
    proxmox_server_id: Option<String>,
    /// Failover nodes, and the cluster they were learned from (see
    /// [`learned_nodes`]).
    proxmox_fallbacks: Vec<String>,
    proxmox_learned_from: Option<ApiEndpoint>,
    proxmox_auto_start: bool,
    proxmox_node: Entity<TextInput>,
    proxmox_vmid: Entity<TextInput>,
    api_secret: Entity<TextInput>,
    proxmox_resource: crate::proxmox::ResourceKind,
    proxmox_console: crate::proxmox::ConsoleKind,
    proxmox_auth: crate::proxmox::ProxmoxAuth,
    orig_has_saved_secret: bool,
    proxmox_auto_name: Option<String>,
    proxmox_detected_probe: Option<crate::proxmox::ConsoleProbe>,
    proxmox_test: Option<ApiTestState>,
    proxmox_picker: Option<ProxmoxPicker>,
    proxmox_req_seq: u64,
    unraid_ssh_port: Entity<TextInput>,
    nas_mode: crate::nas::NasMode,
    /// Saved NAS Server profiles a machine can take its connection from.
    nas_servers: Vec<Profile>,
    nas_server_id: Option<String>,
    nas_auto_start: bool,
    /// Name of the VM, container or app.
    nas_machine: Entity<TextInput>,
    /// App container (Compose service); empty = the first one.
    nas_service: Entity<TextInput>,
    nas_resource: crate::nas::ResourceKind,
    nas_console: crate::nas::ConsoleKind,
    nas_auth: crate::nas::TrueNasAuth,
    nas_auto_name: Option<String>,
    nas_detected_probe: Option<crate::nas::ConsoleProbe>,
    nas_test: Option<ApiTestState>,
    nas_picker: Option<NasPicker>,
    nas_req_seq: u64,
    forwards: Vec<(ForwardKind, Entity<TextInput>)>,
    agent_forward: bool,
    x11: bool,
    proxy_kind: ProxyKind,
    proxy: Entity<TextInput>,
    /// What was typed for the other group of proxy types, a command or an
    /// address, while the field has this one's.
    proxy_other: String,
    /// The proxy's password, typed now; empty keeps the one saved in the
    /// Keychain for the original destination unless `proxy_clear`.
    proxy_password: Entity<TextInput>,
    original: Profile,
    proxy_clear: bool,
    /// A save, duplicate or delete is running off the interface thread:
    /// the buttons wait, and a second click does nothing.
    saving: bool,
    /// «Test connection»: the probe running, or what it found.
    conn_test: Option<crate::conn_test::Run>,
    test_seq: u64,
    /// Prompt, reply and optional Keychain reference.
    script: Vec<ScriptRow>,
    tab: EditorTab,
    /// RDP display, devices and experience options.
    rdp: crate::rdp_client::RdpOptions,
    /// Typing a custom desktop size (instead of a preset).
    rdp_custom: bool,
    /// Serial port and text options.
    serial: crate::serial::SerialOptions,
    /// The device path `serial.usb` belongs to: the saved one, or the port
    /// last picked from the list.
    serial_usb_path: String,
    ssh: crate::ssh::SshOptions,
    telnet: crate::telnet::TelnetOptions,
    vnc: crate::vnc_client::VncOptions,
    /// TERM for SSH and Telnet.
    term: Entity<TextInput>,
    local: crate::profiles::LocalOptions,
    startup: Entity<TextInput>,
    /// Terminal page: options, and the inputs for font, log folder and words.
    term_opts: crate::term_options::TermOptions,
    font: Entity<TextInput>,
    log_dir: Entity<TextInput>,
    words: Entity<TextInput>,
    sftp_remote: Entity<TextInput>,
    sftp_local: Entity<TextInput>,
    rdp_w: Entity<TextInput>,
    rdp_h: Entity<TextInput>,
    rdp_folder: Entity<TextInput>,
    vnc_ssh_user: Entity<TextInput>,
    theme_picker: Option<ThemePicker>,
    folder_picker: Option<FolderPicker>,
    /// Where the protocol pop-up menu is open (window coordinates).
    kind_menu: Option<Point<Pixels>>,
    /// Bounds of the protocol selector in the last frame, to open its menu under it.
    kind_anchor: Rc<Cell<Bounds<Pixels>>>,
    /// Snapshot of the form when it opened, to warn about unsaved edits.
    initial: crate::draft::Baseline,
    _subs: Vec<Subscription>,
}

fn remove_btn(id: impl Into<ElementId>) -> Stateful<Div> {
    crate::ui::icon_btn(id, "trash", 28., false)
}

fn proxy_placeholder(k: ProxyKind) -> &'static str {
    match k {
        ProxyKind::Command => "nc -X connect -x proxy:3128 %h %p",
        _ => tr!("[user@]proxy.lan:1080"),
    }
}

impl ProfileEditor {
    /// `profile`: the profile to edit (or a pre-filled new one).
    /// `existing`: whether it is already saved (enables Delete/Duplicate).
    pub fn new(
        workspace: WeakEntity<Workspace>,
        profile: Profile,
        existing: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let store = Store::load().unwrap_or_default();
        // What is saved now: the caller's copy may be a little older, and
        // saving compares with this one (see `save_refused`).
        let profile = match store.profiles.iter().find(|p| existing && p.id == profile.id) {
            Some(saved) => saved.clone(),
            None => profile,
        };
        let linked_machines = if existing {
            linked_machines(&store.profiles, &profile)
        } else {
            0
        };
        let not_itself = |p: &Profile| p.id != profile.id;
        let proxmox_servers: Vec<Profile> = store.proxmox_servers().into_iter().filter(not_itself).collect();
        let nas_servers: Vec<Profile> = store.nas_servers().into_iter().filter(not_itself).collect();
        let (groups, gateways) = (store.groups, store.gateways);
        let mk = |ph: &str, text: String, cx: &mut Context<Self>| {
            cx.new(|cx| TextInput::new(ph.to_string(), cx).with_text(text))
        };
        let default_shell = crate::settings::effective_default_shell();

        let (mut shell, mut ssh_shell, mut args, mut cwd, mut env) = (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        );
        let (mut host, mut port, mut user, mut identity, mut jump) = (
            String::new(),
            String::new(),
            String::new(),
            String::new(),
            String::new(),
        );
        let (mut device, mut baud, mut domain) = (String::new(), String::new(), String::new());
        let (mut pve_node, mut pve_vmid) = (String::new(), String::new());
        let mut pve_mode = crate::proxmox::ProxmoxMode::Server;
        let mut pve_server_id: Option<String> = None;
        let mut pve_fallbacks: Vec<String> = Vec::new();
        let mut pve_auto_start = false;
        let mut pve_resource = crate::proxmox::ResourceKind::default();
        let mut pve_console = crate::proxmox::ConsoleKind::default();
        let mut pve_auth = crate::proxmox::ProxmoxAuth::default();
        let (mut tn_machine, mut tn_service) = (String::new(), String::new());
        let mut unraid_ssh_port = String::new();
        let mut tn_mode = crate::nas::NasMode::Server;
        let mut tn_server_id: Option<String> = None;
        let mut tn_auto_start = false;
        let mut tn_resource = crate::nas::ResourceKind::default();
        let mut tn_console = crate::nas::ConsoleKind::default();
        let mut tn_auth = crate::nas::TrueNasAuth::default();
        let (mut auth, mut save_password) = (AuthMethod::Auto, false);
        let (mut fwds, mut agent_forward, mut x11, mut proxy) = (Vec::new(), false, false, Proxy::default());
        let mut rdp = crate::rdp_client::RdpOptions::default();
        let mut serial = crate::serial::SerialOptions::default();
        let mut ssh = crate::ssh::SshOptions::default();
        let mut telnet = crate::telnet::TelnetOptions::default();
        let mut vnc = crate::vnc_client::VncOptions::default();
        let mut term = String::new();
        let mut local = crate::profiles::LocalOptions::default();
        match &profile.kind {
            ProfileKind::Local {
                shell: s,
                args: a,
                cwd: c,
                env: e,
                options,
            } => {
                local = options.clone();
                shell = s.clone();
                args = a.iter().map(|a| quote_word(a)).collect::<Vec<_>>().join(" ");
                cwd = c.clone();
                env = e
                    .iter()
                    .map(|(k, v)| quote_word(&format!("{k}={v}")))
                    .collect::<Vec<_>>()
                    .join(" ");
            }
            ProfileKind::Ssh {
                host: h,
                port: p,
                port_explicit,
                user: u,
                auth: a,
                identity_file,
                proxy_jump,
                save_password: sp,
                forwards: f,
                agent_forward: ag,
                x11: xx,
                proxy: pr,
                shell: sh,
                options,
            } => {
                ssh = options.clone();
                term = ssh.term.clone();
                env = ssh
                    .env
                    .iter()
                    .map(|(k, v)| quote_word(&format!("{k}={v}")))
                    .collect::<Vec<_>>()
                    .join(" ");
                fwds = f.clone();
                agent_forward = *ag;
                x11 = *xx;
                proxy = pr.clone();
                ssh_shell = sh.clone();
                host = h.clone();
                port = if *p == 22 && !*port_explicit {
                    String::new()
                } else {
                    p.to_string()
                };
                user = u.clone();
                auth = *a;
                identity = identity_file.clone();
                jump = proxy_jump.clone();
                save_password = *sp;
            }
            ProfileKind::Telnet {
                host: h,
                port: p,
                options,
            } => {
                telnet = options.clone();
                term = telnet.term.clone();
                host = h.clone();
                port = if *p == 23 { String::new() } else { p.to_string() };
            }
            ProfileKind::Serial {
                device: d,
                baud: b,
                options,
            } => {
                device = d.clone();
                baud = b.to_string();
                serial = options.clone();
            }
            ProfileKind::Vnc {
                host: h,
                port: p,
                user: u,
                save_password: sp,
                options,
            } => {
                vnc = options.clone();
                host = h.clone();
                port = if *p == 5900 { String::new() } else { p.to_string() };
                user = u.clone();
                save_password = *sp;
            }
            ProfileKind::Rdp {
                host: h,
                port: p,
                user: u,
                domain: d,
                save_password: sp,
                options,
            } => {
                host = h.clone();
                port = if *p == 3389 { String::new() } else { p.to_string() };
                user = u.clone();
                domain = d.clone();
                save_password = *sp;
                rdp = options.clone();
            }
            ProfileKind::Proxmox {
                mode,
                host: h,
                port: p,
                fallback_hosts,
                server_id,
                node,
                resource,
                vmid,
                console,
                auto_start,
                auth: pa,
                user: u,
                save_password: sp,
                vnc_options,
            } => {
                pve_mode = *mode;
                host = h.clone();
                port = if *p == crate::proxmox::DEFAULT_PORT {
                    String::new()
                } else {
                    p.to_string()
                };
                pve_fallbacks = fallback_hosts.clone();
                pve_server_id = server_id
                    .clone()
                    .filter(|sid| proxmox_servers.iter().any(|s| s.id == *sid));
                pve_node = node.clone();
                pve_vmid = vmid.map(|id| id.to_string()).unwrap_or_default();
                pve_resource = *resource;
                pve_console = *console;
                pve_auto_start = *auto_start;
                pve_auth = *pa;
                user = u.clone();
                save_password = *sp;
                vnc = vnc_options.clone();
            }
            ProfileKind::Unraid {
                mode,
                host: h,
                port: p,
                server_id,
                resource,
                machine,
                console,
                auto_start,
                user: u,
                ssh_port,
                save_password: sp,
                vnc_options,
            } => {
                tn_mode = *mode;
                host = h.clone();
                if *p != crate::nas::DEFAULT_PORT {
                    port = p.to_string();
                }
                if !crate::nas::standard_ssh(ssh_port) {
                    unraid_ssh_port = ssh_port.to_string();
                }
                tn_server_id = server_id.clone().filter(|sid| {
                    nas_servers
                        .iter()
                        .any(|s| s.id == *sid && s.kind.tag() == KindTag::Unraid)
                });
                tn_resource = if *resource == crate::nas::ResourceKind::App {
                    crate::nas::ResourceKind::Vm
                } else {
                    *resource
                };
                tn_machine = machine.clone();
                tn_console = if *console == crate::nas::ConsoleKind::Logs {
                    crate::nas::ConsoleKind::Auto
                } else {
                    *console
                };
                tn_auto_start = *auto_start;
                user = u.clone();
                save_password = *sp;
                vnc = vnc_options.clone();
            }
            ProfileKind::TrueNas {
                mode,
                host: h,
                port: p,
                server_id,
                resource,
                machine,
                service,
                console,
                auto_start,
                auth: ta,
                user: u,
                save_password: sp,
                vnc_options,
            } => {
                tn_mode = *mode;
                host = h.clone();
                port = if *p == crate::nas::DEFAULT_PORT {
                    String::new()
                } else {
                    p.to_string()
                };
                tn_server_id = server_id.clone().filter(|sid| {
                    nas_servers
                        .iter()
                        .any(|s| s.id == *sid && s.kind.tag() == KindTag::TrueNas)
                });
                tn_resource = *resource;
                tn_machine = machine.clone();
                tn_service = service.clone();
                tn_console = *console;
                tn_auto_start = *auto_start;
                tn_auth = *ta;
                user = u.clone();
                save_password = *sp;
                vnc = vnc_options.clone();
            }
        }

        let (sftp_remote, sftp_local) = (ssh.sftp.remote_dir.clone(), ssh.sftp.local_dir.clone());
        let this = Self {
            workspace,
            id: profile.id.clone(),
            existing,
            kind: profile.kind.tag(),
            group: profile.group.clone(),
            color: profile.color.clone(),
            gateways,
            auth,
            save_password,
            groups,
            devices: crate::serial::devices(),
            serial_usb_path: device.clone(),
            shells: available_shells(),
            ssh_config: crate::ssh_config::SshConfig::load_default(),
            error: None,
            focus: cx.focus_handle(),
            name: mk(tr!("My server"), profile.name.clone(), cx),
            shell: mk(&default_shell, shell, cx),
            ssh_shell: mk(tr!("Server default (e.g. zsh, bash, sh)"), ssh_shell, cx),
            args: mk(tr!("-l (automatic for shells)"), args, cx),
            cwd: mk(tr!("~ (home folder)"), cwd, cx),
            env: mk(tr!("KEY=value OTHER=value"), env, cx),
            host: mk(tr!("server.com, IP or ~/.ssh/config alias"), host, cx),
            port: mk("22", port, cx),
            user: mk(&std::env::var("USER").unwrap_or_default(), user, cx),
            identity: mk("~/.ssh/id_ed25519", identity, cx),
            jump: mk(tr!("bastion or user@bastion:22"), jump, cx),
            device: mk("/dev/cu.usbserial-…", device, cx),
            baud: mk("115200", baud, cx),
            domain: mk(tr!("COMPANY (optional)"), domain, cx),
            linked_machines,
            proxmox_mode: pve_mode,
            proxmox_servers,
            proxmox_server_id: pve_server_id,
            proxmox_fallbacks: pve_fallbacks,
            proxmox_learned_from: None,
            proxmox_auto_start: pve_auto_start,
            proxmox_node: mk("pve", pve_node, cx),
            proxmox_vmid: mk("100", pve_vmid, cx),
            api_secret: cx.new(|cx| {
                TextInput::new("xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx", cx)
                    .masked()
                    .revealable()
            }),
            proxmox_resource: pve_resource,
            proxmox_console: pve_console,
            proxmox_auth: pve_auth,
            orig_has_saved_secret: false,
            proxmox_auto_name: None,
            proxmox_detected_probe: None,
            proxmox_test: None,
            proxmox_picker: None,
            proxmox_req_seq: 0,
            unraid_ssh_port: mk("22", unraid_ssh_port, cx),
            nas_mode: tn_mode,
            nas_servers,
            nas_server_id: tn_server_id,
            nas_auto_start: tn_auto_start,
            nas_machine: mk("ubuntu, plex…", tn_machine, cx),
            nas_service: mk(tr!("First container"), tn_service, cx),
            nas_resource: tn_resource,
            nas_console: tn_console,
            nas_auth: tn_auth,
            nas_auto_name: None,
            nas_detected_probe: None,
            nas_test: None,
            nas_picker: None,
            nas_req_seq: 0,
            forwards: fwds
                .iter()
                .map(|f| (f.kind, mk(f.kind.example(), f.spec.clone(), cx)))
                .collect(),
            agent_forward,
            x11,
            proxy_kind: proxy.kind,
            proxy_other: String::new(),
            proxy: mk(proxy_placeholder(proxy.kind), proxy.without_password().value, cx),
            proxy_password: cx.new(|cx| {
                let placeholder = if proxy.keychain_id.is_some() {
                    tr!("•••••• (saved)")
                } else {
                    tr!("Password (optional)")
                };
                TextInput::new(placeholder, cx)
                    .masked()
                    .revealable()
                    .with_text(proxy.inline_password().unwrap_or_default())
            }),
            proxy_clear: false,
            saving: false,
            conn_test: None,
            test_seq: 0,
            script: profile
                .login_script
                .iter()
                .map(|st| ScriptRow {
                    expect: mk(tr!("login: or /regex/"), st.expect.clone(), cx),
                    reply: if st.secret.is_some() {
                        cx.new(|cx| TextInput::new(tr!("Saved in Keychain"), cx).masked())
                    } else {
                        mk(tr!("what to type"), st.send.clone(), cx)
                    },
                    secret: st.secret.clone(),
                })
                .collect(),
            tab: EditorTab::General,
            rdp_custom: !rdp.fits_pane() && !crate::rdp_client::RESOLUTIONS.contains(&(rdp.width, rdp.height)),
            rdp_w: mk(
                "1920",
                if rdp.fits_pane() {
                    String::new()
                } else {
                    rdp.width.to_string()
                },
                cx,
            ),
            rdp_h: mk(
                "1080",
                if rdp.fits_pane() {
                    String::new()
                } else {
                    rdp.height.to_string()
                },
                cx,
            ),
            rdp_folder: mk(tr!("None (e.g. ~/Shared)"), rdp.shared_folder.clone(), cx),
            vnc_ssh_user: mk(tr!("As in ~/.ssh/config, or your Mac user"), vnc.ssh_user.clone(), cx),
            rdp,
            serial,
            ssh,
            telnet,
            vnc,
            term: mk("xterm-256color", term, cx),
            startup: mk(
                tr!("htop, tmux attach, cd ~/project && git status"),
                local.startup_command.clone(),
                cx,
            ),
            local,
            font: mk(
                tr!("From Settings (e.g. Menlo, JetBrains Mono)"),
                profile.terminal.font_family.clone(),
                cx,
            ),
            log_dir: mk(
                "~/Documents/Cefiro Terminal/Registros",
                profile.terminal.log_dir.clone(),
                cx,
            ),
            words: mk(
                tr!("error, warning, failed"),
                profile.terminal.highlights.join(", "),
                cx,
            ),
            term_opts: profile.terminal.clone(),
            original: profile,
            sftp_remote: mk(tr!("The terminal's (e.g. /var/www or ~/project)"), sftp_remote, cx),
            sftp_local: mk("~/Downloads", sftp_local, cx),
            theme_picker: None,
            folder_picker: None,
            kind_menu: None,
            kind_anchor: Rc::default(),
            initial: Default::default(),
            _subs: Vec::new(),
        };
        let mut this = this;
        this.proxmox_learned_from = this.api_endpoint(cx);
        this.initial = this.fingerprint(cx);
        for input in this.inputs() {
            this.watch(&input, window, cx);
        }
        this.update_port_placeholder(cx);
        if existing && matches!(this.kind, KindTag::Proxmox | KindTag::TrueNas | KindTag::Unraid) && this.save_password
        {
            let pid = this.id.clone();
            cx.spawn_in(window, async move |ed, cx| {
                let has = cx
                    .background_executor()
                    .spawn(async move { crate::keychain::get(&pid).is_some() })
                    .await;
                let _ = ed.update(cx, |ed, cx| {
                    ed.orig_has_saved_secret = has;
                    ed.update_port_placeholder(cx);
                    cx.notify();
                });
            })
            .detach();
        }
        this.name.read(cx).focus(window);
        this
    }

    /// Enter saves, Esc closes, typing clears the error.
    fn watch(&mut self, input: &Entity<TextInput>, window: &mut Window, cx: &mut Context<Self>) {
        let sub = cx.subscribe_in(input, window, |ed, field, ev: &InputEvent, window, cx| match ev {
            InputEvent::Submit => {
                if ed.proxmox_picker.is_some() {
                    ed.confirm_proxmox_picker(cx);
                } else if ed.nas_picker.is_some() {
                    ed.confirm_nas_picker(cx);
                } else if ed.theme_picker.is_some() {
                    ed.confirm_theme_picker(window, cx);
                } else if let Some(p) = ed.folder_picker.take() {
                    ed.group = p.selected;
                    ed.update_port_placeholder(cx);
                    cx.notify();
                } else {
                    ed.save(false, window, cx);
                }
            }
            InputEvent::Cancel => {
                if ed.proxmox_picker.take().is_some()
                    || ed.nas_picker.take().is_some()
                    || ed.folder_picker.take().is_some()
                {
                    cx.notify();
                } else if ed.theme_picker.is_some() {
                    ed.close_theme_picker(window, cx);
                } else {
                    ed.request_close(window, cx);
                }
            }
            InputEvent::Changed => {
                // A test of the old draft says nothing about this one.
                if ed.orig_has_saved_secret && [&ed.host, &ed.user, &ed.port].contains(&field) {
                    ed.update_port_placeholder(cx);
                }
                if ed.error.take().is_some() | ed.conn_test.take().is_some() | (field == &ed.proxy) {
                    cx.notify();
                }
            }
            _ => {}
        });
        self._subs.push(sub);
    }

    fn add_forward(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let kind = ForwardKind::Local;
        let input = cx.new(|cx| TextInput::new(kind.example(), cx));
        self.watch(&input, window, cx);
        input.read(cx).focus(window);
        self.forwards.push((kind, input));
        cx.notify();
    }

    fn add_step(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let e = cx.new(|cx| TextInput::new(tr!("login: or /regex/"), cx));
        let s = cx.new(|cx| TextInput::new(tr!("what to type"), cx));
        self.watch(&e, window, cx);
        self.watch(&s, window, cx);
        e.read(cx).focus(window);
        self.script.push(ScriptRow {
            expect: e,
            reply: s,
            secret: None,
        });
        cx.notify();
    }

    fn inputs(&self) -> Vec<Entity<TextInput>> {
        let mut v = vec![
            self.proxy.clone(),
            self.proxy_password.clone(),
            self.name.clone(),
            self.shell.clone(),
            self.ssh_shell.clone(),
            self.args.clone(),
            self.cwd.clone(),
            self.env.clone(),
            self.term.clone(),
            self.startup.clone(),
            self.font.clone(),
            self.log_dir.clone(),
            self.words.clone(),
            self.sftp_remote.clone(),
            self.sftp_local.clone(),
            self.host.clone(),
            self.port.clone(),
            self.user.clone(),
            self.identity.clone(),
            self.jump.clone(),
            self.device.clone(),
            self.baud.clone(),
            self.domain.clone(),
            self.proxmox_node.clone(),
            self.proxmox_vmid.clone(),
            self.nas_machine.clone(),
            self.nas_service.clone(),
            self.unraid_ssh_port.clone(),
            self.api_secret.clone(),
            self.rdp_w.clone(),
            self.rdp_h.clone(),
            self.rdp_folder.clone(),
            self.vnc_ssh_user.clone(),
        ];
        v.extend(self.forwards.iter().map(|(_, i)| i.clone()));
        for ScriptRow {
            expect: e, reply: s, ..
        } in &self.script
        {
            v.push(e.clone());
            v.push(s.clone());
        }
        v
    }

    /// The folders and gateways it can hang from.
    fn containers(&self) -> Vec<Group> {
        Store {
            groups: self.groups.clone(),
            gateways: self.gateways.clone(),
            ..Default::default()
        }
        .containers()
    }

    /// Whether where it hangs goes out through a gateway.
    fn through_gateway(&self) -> bool {
        Store {
            groups: self.groups.clone(),
            gateways: self.gateways.clone(),
            ..Default::default()
        }
        .gateway_chain(self.group.as_deref())
        .is_some()
    }

    /// Why a connection that can't use a gateway can't hang where it is.
    fn gateway_conflict(&self) -> Option<String> {
        (!self.kind.uses_gateway() && self.through_gateway()).then(|| {
            tr!(
                "“{}” can't go through a gateway: choose a remote connection or another folder.",
                self.kind.label()
            )
        })
    }

    /// Compare the profile options and every text field with the opening draft.
    fn fingerprint(&self, cx: &App) -> crate::draft::Baseline {
        let mut out = format!(
            "{:?}|{:?}|{:?}|{:?}|{}|{}|{}|{:?}|{}|",
            self.kind,
            self.group,
            self.color,
            self.auth,
            self.save_password,
            self.agent_forward,
            self.x11,
            self.proxy_kind,
            self.proxy_clear,
        );
        for row in &self.script {
            out.push_str(if row.secret.is_some() { "secret|" } else { "text|" });
        }
        for (k, _) in &self.forwards {
            out.push_str(&format!("{k:?},"));
        }
        out.push_str(&format!("{:?}|{}|", self.rdp, self.rdp_custom));
        out.push_str(&format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{}|",
            self.local,
            self.term_opts,
            self.serial,
            self.ssh,
            self.telnet,
            self.vnc,
            self.proxmox_mode,
            self.proxmox_server_id,
            self.proxmox_resource,
            self.proxmox_console,
            self.proxmox_auth,
            self.proxmox_auto_start,
        ));
        out.push_str(&format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{}|",
            self.nas_mode, self.nas_server_id, self.nas_resource, self.nas_console, self.nas_auth, self.nas_auto_start,
        ));
        out.push_str(&format!("{:?}|", self.proxmox_nodes(cx)));
        let mut draft = crate::draft::Draft::default();
        draft.field(&out);
        for input in self.inputs() {
            draft.field(input.read(cx).text());
        }
        draft.finish()
    }

    pub(crate) fn is_dirty(&self, cx: &App) -> bool {
        self.fingerprint(cx) != self.initial
    }

    /// Cancel / Esc: asks before throwing away unsaved edits.
    pub(crate) fn request_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // A save in flight finishes first: it can't be taken back halfway.
        if self.saving {
            return;
        }
        self.cancel_test();
        if self.fingerprint(cx) == self.initial {
            close_modal(&self.workspace, window, cx);
            return;
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            tr!("Discard changes?"),
            Some(tr!("You changed this connection and haven't saved it.")),
            &[tr!("Discard"), tr!("Keep editing")],
            cx,
        );
        cx.spawn_in(window, async move |ed, cx| {
            if answer.await == Ok(0) {
                let _ = ed.update_in(cx, |ed, window, cx| close_modal(&ed.workspace, window, cx));
            }
        })
        .detach();
    }

    /// Why this profile has to stay the server it is: machine profiles take
    /// their host and credentials from it.
    fn must_stay_server(&self) -> Option<String> {
        (self.linked_machines > 0).then(|| machines_need_server(self.linked_machines))
    }

    /// Switch protocol. The fields typed for other protocols stay, in case
    /// it switches back.
    fn set_kind(&mut self, k: KindTag, window: &mut Window, cx: &mut Context<Self>) {
        if self.kind != k
            && let Some(why) = self.must_stay_server()
        {
            self.error = Some(why);
        } else if self.kind != k {
            if k == KindTag::Unraid || self.kind == KindTag::Unraid {
                self.nas_server_id = None;
                self.nas_auth = Default::default();
                if self.nas_resource == crate::nas::ResourceKind::App {
                    self.nas_resource = Default::default();
                }
                if self.nas_console == crate::nas::ConsoleKind::Logs {
                    self.nas_console = Default::default();
                }
                self.api_secret.update(cx, |field, cx| {
                    field.set_text("");
                    cx.notify();
                });
            }
            self.kind = k;
            self.proxmox_req_seq = self.proxmox_req_seq.wrapping_add(1);
            self.nas_req_seq = self.nas_req_seq.wrapping_add(1);
            self.proxmox_test = None;
            self.proxmox_detected_probe = None;
            self.proxmox_picker = None;
            self.nas_test = None;
            self.nas_detected_probe = None;
            self.nas_picker = None;
            if !self.existing && matches!(k, KindTag::Proxmox | KindTag::TrueNas | KindTag::Unraid) {
                self.save_password = true;
            }
            self.error = None;
            self.tab = EditorTab::General;
            self.update_port_placeholder(cx);
        }
        // The field that had the focus may belong to the old protocol.
        self.name.read(cx).focus(window);
        cx.notify();
    }

    fn update_port_placeholder(&mut self, cx: &mut Context<Self>) {
        let ph = match self.kind {
            KindTag::Telnet => "23",
            KindTag::Vnc => "5900",
            KindTag::Rdp => "3389",
            KindTag::Proxmox => "8006",
            KindTag::TrueNas | KindTag::Unraid => "443",
            _ => "22",
        };
        self.port.update(cx, |i, cx| {
            i.set_placeholder(ph);
            cx.notify();
        });
        let name_ph = match self.kind {
            KindTag::Local => tr!("zsh, sh, Project…"),
            KindTag::Proxmox => match self.proxmox_mode {
                crate::proxmox::ProxmoxMode::Server => tr!("Homelab cluster, pve…"),
                crate::proxmox::ProxmoxMode::Machine => tr!("Ubuntu VM, pve…"),
            },
            KindTag::Unraid => tr!("Tower, Plex…"),
            KindTag::TrueNas => match self.nas_mode {
                crate::nas::NasMode::Server => tr!("NAS, truenas…"),
                crate::nas::NasMode::Machine => tr!("Ubuntu VM, Plex…"),
            },
            _ => tr!("My server"),
        };
        self.name.update(cx, |i, cx| {
            i.set_placeholder(name_ph);
            cx.notify();
        });
        let host_ph = match self.kind {
            KindTag::Proxmox => tr!("pve.example.com or 192.168.1.10"),
            KindTag::Unraid => tr!("tower.local or 192.168.1.30"),
            KindTag::TrueNas => tr!("truenas.local or 192.168.1.20"),
            _ => tr!("server.com, IP or ~/.ssh/config alias"),
        };
        self.host.update(cx, |i, cx| {
            i.set_placeholder(host_ph);
            cx.notify();
        });
        let user_ph = match self.kind {
            KindTag::Proxmox => match self.proxmox_auth {
                crate::proxmox::ProxmoxAuth::ApiToken => "root@pam!cefiro-terminal".to_string(),
                crate::proxmox::ProxmoxAuth::Password => "root@pam".to_string(),
            },
            KindTag::Unraid => "root".to_string(),
            KindTag::TrueNas => "truenas_admin".to_string(),
            _ => std::env::var("USER").unwrap_or_default(),
        };
        self.user.update(cx, |i, cx| {
            i.set_placeholder(user_ph);
            cx.notify();
        });
        let secret_ph = if self.api_has_saved_secret(cx) && self.save_password {
            tr!("Saved in Keychain (leave blank to keep)")
        } else if self.kind == KindTag::Unraid {
            tr!("Leave blank to prompt on connect")
        } else if self.kind == KindTag::TrueNas {
            match self.nas_auth {
                crate::nas::TrueNasAuth::ApiKey => "1-xxxxxxxxxxxxxxxx…",
                crate::nas::TrueNasAuth::Password => tr!("Leave blank to prompt on connect"),
            }
        } else {
            match self.proxmox_auth {
                crate::proxmox::ProxmoxAuth::ApiToken => "xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx",
                crate::proxmox::ProxmoxAuth::Password => tr!("Leave blank to prompt on connect"),
            }
        };
        self.api_secret.update(cx, |i, cx| {
            i.set_placeholder(secret_ph);
            cx.notify();
        });
    }

    fn text(&self, e: &Entity<TextInput>, cx: &App) -> String {
        e.read(cx).text().trim().to_string()
    }

    /// The proxy password to save: the one typed, or one still written in
    /// the address the old way (`user:password@host:port`).
    fn proxy_typed_password(&self, cx: &App) -> String {
        let typed = self.proxy_password.read(cx).text().to_string();
        if !typed.is_empty() {
            return typed;
        }
        crate::proxy::split_password(&self.text(&self.proxy, cx))
            .1
            .unwrap_or_default()
    }

    /// Tests and resource pickers run before Save, so they must check the
    /// draft's endpoint themselves before looking up the original secret.
    fn api_has_saved_secret(&self, cx: &App) -> bool {
        if !self.orig_has_saved_secret || !self.same_original_route() {
            return false;
        }
        let host = self.text(&self.host, cx);
        let host = check_host(&host, false).unwrap_or(host);
        let user = self.text(&self.user, cx);
        let port = self.text(&self.port, cx);
        let target = match self.kind {
            KindTag::Proxmox => parse_port(&port, crate::proxmox::DEFAULT_PORT)
                .map(|p| AuthTarget::Proxmox(&host, p, &user, self.proxmox_auth, None)),
            KindTag::Unraid => parse_port(&port, crate::nas::DEFAULT_PORT).map(|p| AuthTarget::Unraid(&host, p, None)),
            KindTag::TrueNas => parse_port(&port, crate::nas::DEFAULT_PORT)
                .map(|p| AuthTarget::TrueNas(&host, p, &user, self.nas_auth, None)),
            _ => return false,
        };
        target.is_ok_and(|t| self.original.kind.auth_target() == Some(t))
    }

    fn same_original_route(&self) -> bool {
        self.original.group == self.group
            || self.gateway_for(self.original.group.as_deref()) == self.gateway_for(self.group.as_deref())
    }

    fn saved_proxy(&self) -> Option<&Proxy> {
        match &self.original.kind {
            ProfileKind::Ssh { proxy, .. } if self.existing && proxy.keychain_id.is_some() => Some(proxy),
            _ => None,
        }
    }

    /// The SSH proxy of the form: its address without a password, pointing
    /// at the profile's Keychain account when it keeps one.
    fn draft_proxy(&self, cx: &App) -> Result<Proxy, Invalid> {
        if self.proxy_kind == ProxyKind::None {
            return Ok(Proxy::default());
        }
        let value = self.text(&self.proxy, cx);
        if value.is_empty() {
            return Err(Invalid::new(
                EditorTab::Network,
                Some(&self.proxy),
                tr!("The proxy address or command is missing."),
            ));
        }
        if !self.proxy_kind.has_address() {
            return Ok(Proxy {
                kind: self.proxy_kind,
                value,
                keychain_id: None,
            });
        }
        crate::proxy::validate_address(&value).map_err(Invalid::at(EditorTab::Network, &self.proxy))?;
        let mut proxy = Proxy {
            kind: self.proxy_kind,
            value: crate::proxy::split_password(&value).0,
            keychain_id: None,
        };
        let typed = self.proxy_typed_password(cx);
        check_proxy_password(&proxy, &typed).map_err(Invalid::at(EditorTab::Network, &self.proxy))?;
        let saved = self.saved_proxy().filter(|_| !self.proxy_clear);
        proxy.bind_password(&self.id, !typed.is_empty(), saved, self.same_original_route());
        Ok(proxy)
    }

    /// What a save does to the proxy password of `profile`: `None` keeps
    /// the saved one, `Some(None)` removes it.
    fn proxy_change(&self, profile: &Profile, cx: &App) -> Option<Option<String>> {
        match &profile.kind {
            ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.is_some() => {
                let typed = self.proxy_typed_password(cx);
                (!typed.is_empty()).then_some(Some(typed))
            }
            _ => Some(None),
        }
    }

    /// The profile the form describes, or why it can't be saved.
    fn build(&self, cx: &App) -> Result<Profile, Invalid> {
        use EditorTab as Tab;
        let missing_host = || Invalid::new(Tab::General, Some(&self.host), tr!("The host is missing."));
        let missing_proxmox_user = || {
            Invalid::new(
                Tab::General,
                Some(&self.user),
                tr!("The Proxmox user or API token ID is missing."),
            )
        };
        let port = |default: u16| {
            parse_port(&self.text(&self.port, cx), default).map_err(Invalid::at(Tab::General, &self.port))
        };
        let kind = match self.kind {
            KindTag::Local => {
                let env = parse_env(&self.text(&self.env, cx)).map_err(Invalid::at(Tab::General, &self.env))?;
                ProfileKind::Local {
                    shell: self.text(&self.shell, cx),
                    args: split_words(&self.text(&self.args, cx)).map_err(Invalid::at(Tab::General, &self.args))?,
                    cwd: self.text(&self.cwd, cx),
                    env,
                    options: crate::profiles::LocalOptions {
                        startup_command: self.text(&self.startup, cx),
                        ..self.local.clone()
                    },
                }
            }
            KindTag::Ssh => {
                let host = self.text(&self.host, cx);
                if host.is_empty() {
                    return Err(missing_host());
                }
                let mut forwards = Vec::new();
                for (kind, input) in &self.forwards {
                    let spec = self.text(input, cx);
                    if spec.is_empty() {
                        continue;
                    }
                    let f = Forward { kind: *kind, spec };
                    f.parse()
                        .map_err(|e| tr!("Forwarding “{}”: {e}", f.spec, e = e))
                        .map_err(Invalid::at(Tab::Forwards, input))?;
                    forwards.push(f);
                }
                let proxy = self.draft_proxy(cx)?;
                check_jump(&self.text(&self.jump, cx)).map_err(Invalid::at(Tab::Network, &self.jump))?;
                check_host(&host, true).map_err(Invalid::at(Tab::General, &self.host))?;
                ProfileKind::Ssh {
                    host,
                    port: port(22)?,
                    port_explicit: !self.text(&self.port, cx).is_empty(),
                    user: self.text(&self.user, cx),
                    auth: self.auth,
                    identity_file: self.text(&self.identity, cx),
                    proxy_jump: self.text(&self.jump, cx),
                    save_password: self.save_password && matches!(self.auth, AuthMethod::Auto | AuthMethod::Password),
                    forwards,
                    agent_forward: self.agent_forward,
                    x11: self.x11,
                    proxy,
                    shell: self.text(&self.ssh_shell, cx),
                    options: crate::ssh::SshOptions {
                        env: parse_env(&self.text(&self.env, cx)).map_err(Invalid::at(Tab::Session, &self.env))?,
                        term: self.text(&self.term, cx),
                        sftp: crate::sftp_panel::SftpOptions {
                            remote_dir: self.text(&self.sftp_remote, cx),
                            local_dir: self.text(&self.sftp_local, cx),
                            ..self.ssh.sftp.clone()
                        },
                        ..self.ssh.clone()
                    },
                }
            }
            KindTag::Telnet => {
                let host = self.text(&self.host, cx);
                if host.is_empty() {
                    return Err(missing_host());
                }
                let host = check_host(&host, false).map_err(Invalid::at(Tab::General, &self.host))?;
                ProfileKind::Telnet {
                    host,
                    port: port(23)?,
                    options: crate::telnet::TelnetOptions {
                        term: self.text(&self.term, cx),
                        ..self.telnet.clone()
                    },
                }
            }
            KindTag::Serial => {
                let device = self.text(&self.device, cx);
                if device.is_empty() {
                    return Err(Invalid::new(
                        Tab::General,
                        Some(&self.device),
                        tr!("The device is missing."),
                    ));
                }
                let b = self.text(&self.baud, cx);
                let baud = if b.is_empty() {
                    115_200
                } else {
                    b.parse::<u32>()
                        .ok()
                        .filter(|&b| b > 0)
                        .ok_or_else(|| tr!("Invalid baud rate: “{b}”", b = b))
                        .map_err(Invalid::at(Tab::General, &self.baud))?
                };
                let usb = crate::serial::identity_to_save(
                    &device,
                    &self.devices,
                    self.serial.usb.as_ref(),
                    &self.serial_usb_path,
                );
                ProfileKind::Serial {
                    device,
                    baud,
                    options: crate::serial::SerialOptions {
                        usb,
                        ..self.serial.clone()
                    },
                }
            }
            KindTag::Vnc => {
                let host = self.text(&self.host, cx);
                if host.is_empty() {
                    return Err(missing_host());
                }
                let host = check_host(&host, false).map_err(Invalid::at(Tab::General, &self.host))?;
                let mut options = self.vnc.clone();
                options.ssh_user = self.text(&self.vnc_ssh_user, cx);
                ProfileKind::Vnc {
                    host,
                    port: port(5900)?,
                    user: self.text(&self.user, cx),
                    save_password: self.save_password,
                    options,
                }
            }
            KindTag::Rdp => {
                let host = self.text(&self.host, cx);
                if host.is_empty() {
                    return Err(missing_host());
                }
                let host = check_host(&host, false).map_err(Invalid::at(Tab::General, &self.host))?;
                let mut options = self.rdp.clone();
                options.shared_folder = self.text(&self.rdp_folder, cx);
                if self.rdp_custom {
                    let dim = |e: &Entity<TextInput>, what: &str| -> Result<u16, Invalid> {
                        let t = self.text(e, cx);
                        match t.parse::<u16>() {
                            Ok(v) if (200..=8192).contains(&v) => Ok(v),
                            _ => Err(Invalid::new(
                                Tab::Display,
                                Some(e),
                                tr!(
                                    "Invalid {what}: “{t}” (between 200 and 8192 pixels)",
                                    what = what,
                                    t = t
                                ),
                            )),
                        }
                    };
                    options.width = dim(&self.rdp_w, tr!("width"))?;
                    options.height = dim(&self.rdp_h, tr!("height"))?;
                }
                ProfileKind::Rdp {
                    host,
                    port: port(3389)?,
                    user: self.text(&self.user, cx),
                    domain: self.text(&self.domain, cx),
                    save_password: self.save_password,
                    options,
                }
            }
            KindTag::Proxmox => match self.proxmox_mode {
                crate::proxmox::ProxmoxMode::Server => {
                    let host = self.text(&self.host, cx);
                    if host.is_empty() {
                        return Err(missing_host());
                    }
                    let host = check_host(&host, false).map_err(Invalid::at(Tab::General, &self.host))?;
                    let port = port(crate::proxmox::DEFAULT_PORT)?;
                    let user = self.text(&self.user, cx);
                    if user.is_empty() {
                        return Err(missing_proxmox_user());
                    }
                    ProfileKind::Proxmox {
                        mode: crate::proxmox::ProxmoxMode::Server,
                        host,
                        port,
                        fallback_hosts: self.proxmox_nodes(cx).to_vec(),
                        server_id: None,
                        node: String::new(),
                        resource: crate::proxmox::ResourceKind::Qemu,
                        vmid: None,
                        console: crate::proxmox::ConsoleKind::Auto,
                        auto_start: false,
                        auth: self.proxmox_auth,
                        user,
                        save_password: self.save_password,
                        vnc_options: self.vnc.clone(),
                    }
                }
                crate::proxmox::ProxmoxMode::Machine => {
                    let linked = self
                        .proxmox_server_id
                        .clone()
                        .filter(|sid| self.proxmox_servers.iter().any(|s| s.id == *sid));
                    let (host, port, user, save_password) = if linked.is_some() {
                        (String::new(), crate::proxmox::DEFAULT_PORT, String::new(), false)
                    } else {
                        let host = self.text(&self.host, cx);
                        if host.is_empty() {
                            return Err(missing_host());
                        }
                        let host = check_host(&host, false).map_err(Invalid::at(Tab::General, &self.host))?;
                        let port = port(crate::proxmox::DEFAULT_PORT)?;
                        let user = self.text(&self.user, cx);
                        if user.is_empty() {
                            return Err(missing_proxmox_user());
                        }
                        (host, port, user, self.save_password)
                    };
                    let node = self.text(&self.proxmox_node, cx);
                    if node.is_empty() {
                        return Err(Invalid::new(
                            Tab::General,
                            Some(&self.proxmox_node),
                            tr!("The Proxmox node is missing."),
                        ));
                    }
                    let vmid = if self.proxmox_resource == crate::proxmox::ResourceKind::Node {
                        None
                    } else {
                        let s = self.text(&self.proxmox_vmid, cx);
                        match s.parse::<u32>() {
                            Ok(id) if id > 0 => Some(id),
                            _ => {
                                return Err(Invalid::new(
                                    Tab::General,
                                    Some(&self.proxmox_vmid),
                                    tr!("Enter a valid VMID (e.g. 100)."),
                                ));
                            }
                        }
                    };
                    ProfileKind::Proxmox {
                        mode: crate::proxmox::ProxmoxMode::Machine,
                        host,
                        port,
                        fallback_hosts: if linked.is_some() {
                            Vec::new()
                        } else {
                            self.proxmox_nodes(cx).to_vec()
                        },
                        server_id: linked,
                        node,
                        resource: self.proxmox_resource,
                        vmid,
                        console: self.proxmox_console,
                        auto_start: self.proxmox_auto_start
                            && self.proxmox_resource != crate::proxmox::ResourceKind::Node,
                        auth: self.proxmox_auth,
                        user,
                        save_password,
                        vnc_options: self.vnc.clone(),
                    }
                }
            },
            KindTag::TrueNas | KindTag::Unraid => {
                use crate::nas::{NasMode, ResourceKind, TrueNasAuth};
                let linked = (self.nas_mode == NasMode::Machine)
                    .then(|| self.nas_server_id.clone())
                    .flatten()
                    .filter(|sid| {
                        self.nas_servers
                            .iter()
                            .any(|s| s.id == *sid && s.kind.tag() == self.kind)
                    });
                let (host, port, user, save_password) = if linked.is_some() {
                    (String::new(), crate::nas::DEFAULT_PORT, String::new(), false)
                } else {
                    let host = self.text(&self.host, cx);
                    if host.is_empty() {
                        return Err(missing_host());
                    }
                    let host = check_host(&host, false).map_err(Invalid::at(Tab::General, &self.host))?;
                    let port = port(crate::nas::DEFAULT_PORT)?;
                    let user = self.text(&self.user, cx);
                    if self.kind == KindTag::TrueNas && user.is_empty() && self.nas_auth == TrueNasAuth::Password {
                        return Err(Invalid::new(
                            Tab::General,
                            Some(&self.user),
                            tr!("The TrueNAS user is missing."),
                        ));
                    }
                    (host, port, user, self.save_password)
                };
                let machine_mode = self.nas_mode == NasMode::Machine;
                let resource = if machine_mode {
                    self.nas_resource
                } else {
                    ResourceKind::Vm
                };
                let machine = self.text(&self.nas_machine, cx);
                if machine_mode && resource != ResourceKind::Host && machine.is_empty() {
                    return Err(Invalid::new(
                        Tab::General,
                        Some(&self.nas_machine),
                        if self.kind == KindTag::Unraid {
                            tr!("The name of the VM or container is missing.")
                        } else {
                            tr!("The name of the VM, container or app is missing.")
                        },
                    ));
                }
                let keep = |v: String, on: bool| if on { v } else { String::new() };
                if self.kind == KindTag::Unraid {
                    let ssh_port = if linked.is_some() {
                        crate::nas::default_ssh_port()
                    } else {
                        parse_port(&self.text(&self.unraid_ssh_port, cx), crate::nas::default_ssh_port())
                            .map_err(Invalid::at(Tab::General, &self.unraid_ssh_port))?
                    };
                    let resource = if resource == ResourceKind::App {
                        ResourceKind::Vm
                    } else {
                        resource
                    };
                    ProfileKind::Unraid {
                        mode: self.nas_mode,
                        host,
                        port,
                        server_id: linked,
                        resource,
                        machine: keep(machine, machine_mode && resource != ResourceKind::Host),
                        console: if machine_mode
                            && resource == ResourceKind::Vm
                            && self.nas_console != crate::nas::ConsoleKind::Logs
                        {
                            self.nas_console
                        } else {
                            Default::default()
                        },
                        auto_start: machine_mode && self.nas_auto_start && resource != ResourceKind::Host,
                        user,
                        ssh_port,
                        save_password,
                        vnc_options: self.vnc.clone(),
                    }
                } else {
                    ProfileKind::TrueNas {
                        mode: self.nas_mode,
                        host,
                        port,
                        server_id: linked,
                        resource,
                        machine: keep(machine, machine_mode && resource != ResourceKind::Host),
                        service: keep(
                            self.text(&self.nas_service, cx),
                            machine_mode && resource == ResourceKind::App,
                        ),
                        console: if machine_mode && resource == ResourceKind::Vm {
                            self.nas_console
                        } else {
                            crate::nas::ConsoleKind::Auto
                        },
                        auto_start: machine_mode && self.nas_auto_start && resource != ResourceKind::Host,
                        auth: self.nas_auth,
                        user,
                        save_password,
                        vnc_options: self.vnc.clone(),
                    }
                }
            }
        };
        if let Some(e) = self.gateway_conflict() {
            return Err(Invalid::new(Tab::General, None, e));
        }
        let mut name = self.text(&self.name, cx);
        if name.is_empty() {
            name = match &kind {
                ProfileKind::Local { shell, .. } => {
                    if shell.is_empty() {
                        tr!("Local terminal").into()
                    } else {
                        shell_short_name(shell)
                    }
                }
                ProfileKind::Ssh { host, .. }
                | ProfileKind::Telnet { host, .. }
                | ProfileKind::Vnc { host, .. }
                | ProfileKind::Rdp { host, .. } => host.clone(),
                ProfileKind::Proxmox {
                    mode,
                    host,
                    node,
                    resource,
                    vmid,
                    ..
                } => {
                    if *mode == crate::proxmox::ProxmoxMode::Server {
                        host.clone()
                    } else {
                        match (resource, vmid) {
                            (crate::proxmox::ResourceKind::Node, _) if !node.is_empty() => {
                                if host.is_empty() {
                                    node.clone()
                                } else {
                                    format!("{host}/{node}")
                                }
                            }
                            (_, Some(id)) if !node.is_empty() => format!("{node}/{id}"),
                            _ => host.clone(),
                        }
                    }
                }
                ProfileKind::Unraid {
                    host,
                    machine,
                    resource,
                    mode,
                    ..
                } => match (mode, resource) {
                    (crate::nas::NasMode::Server, _) => host.clone(),
                    (_, crate::nas::ResourceKind::Host) if host.is_empty() => tr!("System shell").to_owned(),
                    (_, crate::nas::ResourceKind::Host) => host.clone(),
                    _ => machine.clone(),
                },
                ProfileKind::TrueNas {
                    mode,
                    host,
                    resource,
                    machine,
                    service,
                    ..
                } => match (mode, crate::nas::machine_path(*resource, machine, service)) {
                    (crate::nas::NasMode::Machine, Some(_)) => machine.clone(),
                    (crate::nas::NasMode::Machine, None) if host.is_empty() => tr!("System shell").into(),
                    _ => host.clone(),
                },
                ProfileKind::Serial { device, .. } => device.trim_start_matches("/dev/").into(),
            };
        }
        let mut login_script: Vec<Step> = Vec::new();
        if EditorTab::for_kind(self.kind, self.opens()).contains(&EditorTab::Login) {
            for ScriptRow {
                expect: e,
                reply: s,
                secret,
            } in &self.script
            {
                let step = Step {
                    expect: e.read(cx).text().to_string(),
                    secret: secret.clone(),
                    send: if secret.is_some() {
                        String::new()
                    } else {
                        s.read(cx).text().to_string()
                    },
                };
                if step.secret.is_none() && step.expect.is_empty() && step.send.is_empty() {
                    continue;
                }
                // Step by step, to point at the row that fails.
                crate::script::Runner::new(std::slice::from_ref(&step))
                    .map_err(|err| tr!("Login script: {e}", e = err))
                    .map_err(Invalid::at(Tab::Login, e))?;
                login_script.push(step);
            }
        }
        Ok(Profile {
            id: self.id.clone(),
            name,
            group: self.group.clone(),
            color: self.color.clone(),
            gateway: None,
            login_script,
            terminal: if matches!(self.kind, KindTag::Vnc | KindTag::Rdp)
                || (matches!(self.kind, KindTag::Proxmox | KindTag::TrueNas | KindTag::Unraid)
                    && matches!(self.opens(), Opens::Dashboard | Opens::Desktop))
            {
                Default::default()
            } else {
                crate::term_options::TermOptions {
                    font_family: self.text(&self.font, cx),
                    log_dir: self.text(&self.log_dir, cx),
                    highlights: crate::term_options::parse_words(&self.text(&self.words, cx)),
                    ..self.term_opts.clone()
                }
            },
            kind,
        })
    }

    /// What a Proxmox, TrueNAS or Unraid profile opens (others: text), for its sections.
    fn opens(&self) -> Opens {
        match self.kind {
            KindTag::Proxmox => match (self.proxmox_mode, self.proxmox_console) {
                (crate::proxmox::ProxmoxMode::Server, _) => Opens::Dashboard,
                (_, crate::proxmox::ConsoleKind::Auto) => Opens::Either,
                (_, crate::proxmox::ConsoleKind::Novnc) => Opens::Desktop,
                (_, crate::proxmox::ConsoleKind::Terminal) => Opens::Text,
            },
            KindTag::TrueNas | KindTag::Unraid => {
                use crate::nas::{ConsoleKind, NasMode, ResourceKind};
                match (self.nas_mode, self.nas_resource, self.nas_console) {
                    (NasMode::Server, _, _) => Opens::Dashboard,
                    (_, ResourceKind::Vm, ConsoleKind::Auto) => Opens::Either,
                    (_, ResourceKind::Vm, ConsoleKind::Vnc | ConsoleKind::Spice) => Opens::Desktop,
                    _ => Opens::Text,
                }
            }
            _ => Opens::Text,
        }
    }

    /// Show a validation error: go to the section of the field that causes
    /// it and focus that field.
    fn invalid(&mut self, inv: Invalid, window: &mut Window, cx: &mut Context<Self>) {
        let shown = EditorTab::for_kind(self.kind, self.opens()).contains(&inv.tab);
        if shown {
            self.tab = inv.tab;
        }
        match inv.field.filter(|_| shown) {
            // Rendered with the section in the next frame, which keeps the focus.
            Some(field) => field.read(cx).focus(window),
            None => window.focus(&self.focus),
        }
        self.error = Some(inv.message);
        cx.notify();
    }

    fn save(&mut self, connect: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let profile = match self.build(cx) {
            Ok(p) => p,
            Err(e) => return self.invalid(e, window, cx),
        };
        let proxy_change = self.proxy_change(&profile, cx);
        let own_api = match self.kind {
            KindTag::Proxmox => {
                self.proxmox_mode == crate::proxmox::ProxmoxMode::Server || self.proxmox_server_id.is_none()
            }
            KindTag::TrueNas | KindTag::Unraid => self.linked_nas_server().is_none(),
            _ => false,
        };
        let api_secret = if !own_api {
            String::new()
        } else if self.kind == KindTag::Unraid {
            self.text(&self.api_secret, cx)
        } else {
            self.api_secret.read(cx).text().to_string()
        };
        let keep_password = profile.kind.keeps_password();
        let replies = self.script_replies(cx);
        let saved = profile.clone();
        let opened_in = self.original.group.clone();
        let opened = self.existing.then(|| self.original.clone());
        let job = move || {
            let mut profile = profile;
            Store::edit_credentials(|s, changes| {
                if let Some(why) = save_refused(s, opened.as_ref(), &profile) {
                    return Err(why);
                }
                profile.group = s.settle_location(&profile.id, opened_in.as_deref(), profile.group.take())?;
                let mut target_changed = false;
                if let Some(prev) = s.profiles.iter().find(|p| p.id == profile.id) {
                    let exit = |group: &Option<String>| s.gateway_chain(group.as_deref()).map(|g| g.id);
                    target_changed = prev.kind.auth_target() != profile.kind.auth_target()
                        || exit(&prev.group) != exit(&profile.group);
                }
                if keep_password && !api_secret.is_empty() {
                    changes.insert(profile.id.clone(), Some(api_secret.clone()));
                } else if (!keep_password || target_changed)
                    && s.profiles.iter().any(|x| x.id == profile.id && x.kind.keeps_password())
                {
                    changes.insert(profile.id.clone(), None);
                }
                crate::script::stage(s, &profile, replies, changes)?;
                apply_proxy_change(s, &mut profile, proxy_change, changes);
                s.upsert(profile);
                Ok(())
            })
        };
        self.run_save(
            job,
            move |ws, window, cx| {
                ws.close_modal(window, cx);
                if connect {
                    ws.open_profile(&saved, window, cx);
                }
            },
            window,
            cx,
        );
    }

    /// «Test connection»: check the draft and the route it inherits,
    /// without saving (see `conn_test`). Proxmox, TrueNAS and Unraid sign in to the
    /// API instead, one sign-in at a time: a server profile shows the answer
    /// in its General section and a machine profile above the footer (see
    /// [`Self::render_api_test`]).
    fn test_connection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        if self.conn_test.as_ref().is_some_and(|r| r.running()) {
            return self.cancel_test_and_notify(cx);
        }
        if matches!(self.kind, KindTag::Proxmox | KindTag::TrueNas | KindTag::Unraid) {
            if self.api_test(cx).is_some_and(|st| st.testing) {
                return;
            }
            self.tab = EditorTab::General;
            return if self.kind == KindTag::Proxmox {
                self.test_proxmox_connection(window, cx)
            } else {
                self.test_nas_connection(window, cx)
            };
        }
        let profile = match self.build(cx) {
            Ok(p) => p,
            Err(e) => return self.invalid(e, window, cx),
        };
        let store = Store {
            groups: self.groups.clone(),
            gateways: self.gateways.clone(),
            profiles: self.proxmox_servers.iter().chain(&self.nas_servers).cloned().collect(),
            ..Default::default()
        };
        let mut launch = store.launch(&profile, &self.ssh_config);
        // A password typed in the form is tested as typed; a saved one is
        // read from the Keychain when connecting, as a tab would.
        if let crate::profiles::Launch::Ssh(t) = &mut launch
            && self.proxy_kind.has_address()
            && t.proxy.kind.has_address()
        {
            let typed = self.proxy_typed_password(cx);
            if !typed.is_empty()
                && let Some((user, addr)) = t.proxy.value.rsplit_once('@')
            {
                t.proxy.value = format!("{user}:{typed}@{addr}");
                t.proxy.keychain_id = None;
            } else if t.proxy.keychain_id.is_some() && !self.existing {
                t.proxy.keychain_id = None;
            }
        }
        self.error = None;
        self.test_seq = self.test_seq.wrapping_add(1);
        let id = self.test_seq;
        let (task, rx) = crate::conn_test::start(launch);
        self.conn_test = Some(crate::conn_test::Run::new(id, self.fingerprint(cx), task));
        cx.notify();
        cx.spawn_in(window, async move |ed, cx| {
            let Ok(report) = rx.recv_async().await else { return };
            let _ = ed.update(cx, |ed, cx| {
                let current = ed.fingerprint(cx);
                let Some(run) = ed.conn_test.as_mut().filter(|r| r.id == id) else {
                    return;
                };
                if run.draft == current {
                    run.finish(report);
                } else {
                    ed.conn_test = None;
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn cancel_test(&mut self) {
        self.conn_test = None;
    }

    fn cancel_test_and_notify(&mut self, cx: &mut Context<Self>) {
        self.cancel_test();
        cx.notify();
    }

    /// The test's progress or report, pinned above the footer like the error bar.
    fn render_test(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let run = self.conn_test.as_ref()?;
        let t = theme();
        let (ok, warn, bad) = (t.ansi[2], t.ansi[3], t.ansi[1]);
        let line = |mark: &'static str, color: crate::theme::Rgb, text: String, detail: Option<String>| {
            div()
                .flex()
                .items_start()
                .gap(px(8.))
                // As far down as the middle of the first line of text.
                .child(
                    div()
                        .flex_none()
                        .pt(px(4.))
                        .child(crate::ui::icon(mark, 12., to_hsla(color))),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.))
                        .text_color(to_hsla(t.foreground))
                        .child(text)
                        .children(detail.map(note)),
                )
        };
        // On the line of the button beside it.
        let headline = || div().min_h(px(28.)).flex().items_center();
        let close = crate::ui::btn(
            "test-close",
            if run.running() { tr!("Cancel") } else { tr!("Close") },
            crate::ui::ButtonKind::Ghost,
        )
        .on_click(cx.listener(|ed, _, _, cx| ed.cancel_test_and_notify(cx)));
        let mut body = div().flex_1().min_w_0().flex().flex_col().gap(px(4.));
        let tone = match &run.report {
            None => {
                body = body.child(headline().child(note(tr!("Testing the connection…"))));
                t.muted
            }
            Some(r) => {
                let passed = r.passed();
                let tone = if passed { ok } else { bad };
                body = body.child(
                    headline()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(crate::theme::tone_text(tone, t))
                        .child(if passed {
                            tr!("Connection test passed")
                        } else {
                            tr!("Connection test failed")
                        }),
                );
                for c in &r.checks {
                    let (mark, color) = if c.ok { ("check", ok) } else { ("close", bad) };
                    body = body.child(line(mark, color, c.what.clone(), c.detail.clone()));
                }
                for u in &r.untested {
                    body = body.child(line("minus", warn, u.clone(), None));
                }
                tone
            }
        };
        Some(
            div()
                .id("conn-test")
                .flex_none()
                .max_h(px(180.))
                .overflow_y_scroll()
                .flex()
                .items_start()
                .gap(px(12.))
                .px(px(SHEET_X))
                .py(px(8.))
                .border_t_1()
                .border_color(to_hsla(tone).opacity(0.3))
                .bg(to_hsla(tone).opacity(0.06))
                .child(body)
                .child(close),
        )
    }

    /// Run a catalogue change off the interface thread (it may wait on a
    /// Keychain prompt), then `done` in the workspace. On failure the
    /// editor stays open with its edits and says why. If the editor is gone
    /// by then, only the sidebar refreshes.
    fn run_save(
        &mut self,
        job: impl FnOnce() -> Result<(), String> + Send + 'static,
        done: impl FnOnce(&mut Workspace, &mut Window, &mut Context<Workspace>) + 'static,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.saving = true;
        self.error = None;
        self.cancel_test();
        cx.notify();
        let ws = self.workspace.clone();
        let task = cx.background_executor().spawn(async move { job() });
        cx.spawn_in(window, async move |ed, cx| {
            let res = task.await;
            let ok = res.is_ok();
            let alive = ed
                .update_in(cx, |ed, window, cx| {
                    ed.saving = false;
                    match res {
                        Ok(()) => {
                            if let Some(ws) = ed.workspace.upgrade() {
                                ws.update(cx, |ws, cx| {
                                    ws.profiles_changed(cx);
                                    done(ws, window, cx);
                                });
                            }
                        }
                        Err(e) => {
                            ed.error = Some(tr!("Couldn't save: {e}", e = e));
                            cx.notify();
                        }
                    }
                })
                .is_ok();
            if !alive && ok {
                let _ = cx.update(|_, cx| {
                    if let Some(ws) = ws.upgrade() {
                        ws.update(cx, |ws, cx| ws.profiles_changed(cx));
                    }
                });
            }
        })
        .detach();
    }

    fn duplicate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let mut p = match self.build(cx) {
            Ok(p) => p,
            Err(e) => return self.invalid(e, window, cx),
        };
        let orig_id = self.id.clone();
        p.id = new_id("p");
        p.name = tr!("{} (copy)", p.name);
        // The copy keeps its own proxy password: the one typed, or a copy of the saved one.
        let proxy_typed = self.proxy_typed_password(cx);
        let copy_proxy = match &mut p.kind {
            ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.is_some() => {
                proxy.keychain_id = Some(crate::proxy::keychain_account(&p.id));
                true
            }
            _ => false,
        };
        let own_api = match self.kind {
            KindTag::Proxmox => {
                self.proxmox_mode == crate::proxmox::ProxmoxMode::Server || self.proxmox_server_id.is_none()
            }
            KindTag::TrueNas | KindTag::Unraid => self.linked_nas_server().is_none(),
            _ => false,
        };
        let typed_secret = if !own_api {
            String::new()
        } else if self.kind == KindTag::Unraid {
            self.text(&self.api_secret, cx)
        } else {
            self.api_secret.read(cx).text().to_string()
        };
        let keeps = p.kind.keeps_password() && own_api;
        let read_saved = keeps
            && typed_secret.is_empty()
            && self.orig_has_saved_secret
            && self.original.kind.auth_target() == p.kind.auth_target()
            && self.same_original_route();
        let replies = self.script_replies(cx);
        let mut copy = p.clone();
        let original = self.original.clone();
        let original_route = self.gateway_for(original.group.as_deref());
        let job = move || {
            Store::edit_credentials(|s, changes| {
                if let Some(why) = save_refused(s, None, &copy) {
                    return Err(why);
                }
                copy.group = s.settle_location(&orig_id, original.group.as_deref(), copy.group.take())?;
                // Check the source and destination under the same lock as
                // the Keychain reads. A stale draft cannot copy a new secret.
                if (read_saved || (copy_proxy && proxy_typed.is_empty()))
                    && !can_copy_credentials(s, &original, &original_route, &copy)
                {
                    return Err(changed_elsewhere());
                }
                let api = if !keeps {
                    None
                } else if !typed_secret.is_empty() {
                    Some(typed_secret)
                } else if read_saved {
                    crate::keychain::try_get_locked(&orig_id)?
                } else {
                    None
                };
                let proxy = if !copy_proxy {
                    None
                } else if !proxy_typed.is_empty() {
                    Some(proxy_typed)
                } else {
                    crate::keychain::try_get_locked(&crate::proxy::keychain_account(&orig_id))?
                };
                if copy_proxy
                    && proxy.is_none()
                    && let ProfileKind::Ssh { proxy: px, .. } = &mut copy.kind
                {
                    px.keychain_id = None;
                }
                if let Some(secret) = api {
                    changes.insert(copy.id.clone(), Some(secret));
                }
                if let Some(secret) = proxy {
                    changes.insert(crate::proxy::keychain_account(&copy.id), Some(secret));
                }
                crate::script::stage(s, &copy, replies, changes)?;
                s.upsert(copy.clone());
                Ok(())
            })
        };
        self.run_save(
            job,
            move |ws, window, cx| {
                let saved = Store::load()
                    .ok()
                    .and_then(|s| s.profiles.into_iter().find(|x| x.id == p.id))
                    .unwrap_or(p);
                ws.edit_profile(saved, true, window, cx);
            },
            window,
            cx,
        );
    }

    fn delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let name = self.text(&self.name, cx);
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Delete the connection “{name}”?", name = name),
            Some(&Store::delete_detail(&self.id)),
            &[tr!("Delete connection"), tr!("Cancel")],
            cx,
        );
        let id = self.id.clone();
        cx.spawn_in(window, async move |ed, cx| {
            if answer.await != Ok(0) {
                return;
            }
            // Still in the file on failure: the editor stays open and says why.
            let _ = ed.update_in(cx, |ed, window, cx| {
                if !ed.saving {
                    ed.run_save(
                        move || Store::delete_profile(&id),
                        |ws, window, cx| ws.close_modal(window, cx),
                        window,
                        cx,
                    );
                }
            });
        })
        .detach();
    }

    fn pick_cwd(&mut self, cx: &mut Context<Self>) {
        let input = self.cwd.clone();
        self.pick_folder_into(input, tr!("Choose starting folder"), cx);
    }

    /// Folder chooser that writes the path (with ~) into `input`.
    fn pick_folder_into(&mut self, input: Entity<TextInput>, title: &'static str, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: false,
            prompt: Some(title.into()),
        });
        let cwd = input;
        cx.spawn(async move |_, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(p) = paths.first()
            {
                let home = dirs::home_dir().unwrap_or_default();
                let shown = match p.strip_prefix(&home) {
                    Ok(rest) if rest.as_os_str().is_empty() => "~".into(),
                    Ok(rest) => format!("~/{}", rest.display()),
                    Err(_) => p.display().to_string(),
                };
                let _ = cwd.update(cx, |i, cx| {
                    i.set_text(shown);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn pick_key(&mut self, cx: &mut Context<Self>) {
        // Tip: ⇧⌘. in the panel shows hidden folders such as ~/.ssh.
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(tr!("Choose key").into()),
        });
        let identity = self.identity.clone();
        cx.spawn(async move |_, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(p) = paths.first()
            {
                let home = dirs::home_dir().unwrap_or_default();
                let shown = match p.strip_prefix(&home) {
                    Ok(rest) => format!("~/{}", rest.display()),
                    Err(_) => p.display().to_string(),
                };
                let _ = identity.update(cx, |i, cx| {
                    i.set_text(shown);
                    cx.notify();
                });
            }
        })
        .detach();
    }

    fn render_forwards(&self, cx: &mut Context<Self>) -> Div {
        let mut col = div().flex().flex_col().gap(px(8.));
        for (i, (kind, input)) in self.forwards.iter().enumerate() {
            let kinds = [ForwardKind::Local, ForwardKind::Remote, ForwardKind::Dynamic]
                .into_iter()
                .fold(div().flex().flex_none().gap(px(4.)), |d, k| {
                    d.child(
                        crate::ui::chip(
                            SharedString::from(format!("fk-{i}-{}", k.label())),
                            k.label(),
                            *kind == k,
                        )
                        .on_click(cx.listener(move |ed, _, _, cx| {
                            if let Some((kk, input)) = ed.forwards.get_mut(i) {
                                *kk = k;
                                input.update(cx, |inp, cx| {
                                    inp.set_placeholder(k.example());
                                    cx.notify();
                                });
                            }
                            cx.notify();
                        })),
                    )
                });
            col = col.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(kinds)
                    .child(div().flex_1().min_w_0().child(input.clone()))
                    .child(remove_btn(("fwd-del", i)).on_click(cx.listener(move |ed, _, _, cx| {
                        if i < ed.forwards.len() {
                            ed.forwards.remove(i);
                        }
                        cx.notify();
                    }))),
            );
        }
        col.child(
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    crate::ui::btn_icon("fwd-add", "plus", tr!("Add"), crate::ui::ButtonKind::Secondary)
                        .on_click(cx.listener(|ed, _, w, cx| ed.add_forward(w, cx))),
                )
                .child(
                    note(tr!("Local 8080:db:5432 · Remote 9000:localhost:3000 · SOCKS 1080"))
                        .flex_1()
                        .min_w_0(),
                ),
        )
    }

    fn render_proxy(&self, cx: &mut Context<Self>) -> Div {
        let chips = ProxyKind::ALL.into_iter().fold(div().flex().gap(px(6.)), |d, k| {
            d.child(
                crate::ui::chip(
                    SharedString::from(format!("px-{}", k.label())),
                    k.label(),
                    self.proxy_kind == k,
                )
                .on_click(cx.listener(move |ed, _, _, cx| {
                    let switch_command = (ed.proxy_kind == ProxyKind::Command) != (k == ProxyKind::Command);
                    ed.proxy_kind = k;
                    let mut other = std::mem::take(&mut ed.proxy_other);
                    ed.proxy.update(cx, |i, cx| {
                        if switch_command {
                            let typed = i.text().to_string();
                            i.set_text(std::mem::replace(&mut other, typed));
                        }
                        i.set_placeholder(proxy_placeholder(k));
                        cx.notify();
                    });
                    ed.proxy_other = other;
                    cx.notify();
                })),
            )
        });
        let has_saved = self.saved_proxy().is_some_and(|p| {
            p.kind == self.proxy_kind
                && self.same_original_route()
                && p.without_password().value == crate::proxy::split_password(&self.text(&self.proxy, cx)).0
        });
        let saved = has_saved && !self.proxy_clear;
        self.proxy_password.update(cx, |i, _| {
            i.set_placeholder(if saved {
                tr!("•••••• (saved)")
            } else {
                tr!("Password (optional)")
            });
        });
        let clear = saved.then(|| {
            field_btn("proxy-pw-clear", tr!("Clear"), crate::ui::ButtonKind::Secondary)
                .tooltip(crate::ui::tooltip(tr!("Delete the password saved in the Keychain")))
                .on_click(cx.listener(|ed, _, _, cx| {
                    ed.proxy_clear = true;
                    ed.proxy_password.update(cx, |i, cx| {
                        i.set_text("");
                        i.set_placeholder(tr!("Password (optional)"));
                        cx.notify();
                    });
                    cx.notify();
                }))
        });
        let keep = (!saved && has_saved).then(|| {
            field_btn("proxy-pw-keep", tr!("Keep saved"), crate::ui::ButtonKind::Ghost)
                .tooltip(crate::ui::tooltip(tr!("Keep the password saved in the Keychain")))
                .on_click(cx.listener(|ed, _, _, cx| {
                    ed.proxy_clear = false;
                    ed.proxy_password.update(cx, |i, cx| {
                        i.set_text("");
                        i.set_placeholder(tr!("•••••• (saved)"));
                        cx.notify();
                    });
                    cx.notify();
                }))
        });
        let password = match clear.or(keep) {
            Some(b) => with_button(&self.proxy_password, b),
            None => div().child(self.proxy_password.clone()),
        };
        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(chips)
            .when(self.proxy_kind != ProxyKind::None, |d| d.child(self.proxy.clone()))
            .when(self.proxy_kind.has_address(), |d| {
                // It starts another field: further from the address than the chips are.
                d.child(field(tr!("Proxy password (kept in the macOS Keychain)"), password).pt(px(4.)))
            })
    }

    fn script_replies(&self, cx: &App) -> Vec<(String, String)> {
        self.script
            .iter()
            .filter_map(|r| Some((r.secret.clone()?, r.reply.read(cx).text().to_owned())))
            .collect()
    }
    fn render_script(&self, cx: &mut Context<Self>) -> Div {
        let mut col = div().flex().flex_col().gap(px(8.));
        let word = |text: &'static str| note(text).flex_none().whitespace_nowrap();
        for (
            i,
            ScriptRow {
                expect: e,
                reply: s,
                secret,
            },
        ) in self.script.iter().enumerate()
        {
            col = col.child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(word(tr!("Wait for")))
                    .child(div().flex_1().min_w_0().child(e.clone()))
                    .child(word(tr!("type")))
                    .child(div().flex_1().min_w_0().child(s.clone()))
                    .child(
                        div()
                            .id(("script-secret", i))
                            .flex()
                            .items_center()
                            .gap(px(4.))
                            .cursor_pointer()
                            .child(crate::ui::check_box(secret.is_some(), false))
                            .child(word(tr!("Secret")))
                            .on_click(cx.listener(move |ed, _, window, cx| {
                                if ed.saving {
                                    return;
                                }
                                let Some(r) = ed.script.get_mut(i) else {
                                    return;
                                };
                                let protect = r.secret.is_none();
                                r.secret = protect.then(|| crate::profiles::new_id("reply"));
                                r.reply.update(cx, |field, cx| {
                                    field.protect(protect);
                                    field.set_placeholder(tr!("what to type"));
                                    field.focus(window);
                                    cx.notify();
                                });
                                ed.error = None;
                                cx.notify();
                            })),
                    )
                    .child(remove_btn(("step-del", i)).on_click(cx.listener(move |ed, _, _, cx| {
                        if i < ed.script.len() {
                            ed.script.remove(i);
                        }
                        cx.notify();
                    }))),
            );
        }
        col.child(
            div()
                .flex()
                .items_center()
                .gap(px(12.))
                .child(
                    crate::ui::btn_icon("step-add", "plus", tr!("Add step"), crate::ui::ButtonKind::Secondary)
                        .on_click(cx.listener(|ed, _, w, cx| ed.add_step(w, cx))),
                )
                .child(
                    note(tr!(
                        "Each step presses Return. Secret replies use the Keychain. Other replies are plain text."
                    ))
                    .flex_1()
                    .min_w_0(),
                ),
        )
    }

    /// RDP options, grouped like the macOS RDP app: display, devices and
    /// sound, experience, keyboard and mouse, session.
    fn render_rdp_page(&self, tab: EditorTab, col: Div, cx: &mut Context<Self>) -> Div {
        use crate::rdp_client::{COLOR_DEPTHS, ClipboardMode, KEYBOARD_LAYOUTS, LinkSpeed, RESOLUTIONS, SCALES};
        let o = &self.rdp;
        let row = || div().flex().flex_wrap().gap(px(6.));
        // A chip that edits the options when clicked.
        fn pick(
            id: impl Into<ElementId>,
            label: impl Into<SharedString>,
            on: bool,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut ProfileEditor) + 'static,
        ) -> Stateful<Div> {
            crate::ui::chip(id, label, on).on_click(cx.listener(move |ed, _, _, cx| {
                f(ed);
                cx.notify();
            }))
        }
        fn check(
            id: &'static str,
            on: bool,
            label: &'static str,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut crate::rdp_client::RdpOptions) + 'static,
        ) -> Stateful<Div> {
            checkbox(id, on, label).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.rdp);
                cx.notify();
            }))
        }

        // ---- display
        let fit = o.fits_pane() && !self.rdp_custom;
        let mut res = row().child(pick("rdp-res-fit", tr!("Fit the window"), fit, cx, |ed| {
            ed.rdp_custom = false;
            ed.rdp.width = 0;
            ed.rdp.height = 0;
        }));
        for (i, (w, h)) in RESOLUTIONS.iter().copied().enumerate() {
            let on = !self.rdp_custom && o.width == w && o.height == h;
            res = res.child(pick(("rdp-res", i), format!("{w} × {h}"), on, cx, move |ed| {
                ed.rdp_custom = false;
                ed.rdp.width = w;
                ed.rdp.height = h;
            }));
        }
        res = res.child(pick("rdp-res-custom", tr!("Custom…"), self.rdp_custom, cx, |ed| {
            ed.rdp_custom = true;
        }));
        let custom = self.rdp_custom.then(|| {
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(div().w(px(96.)).child(self.rdp_w.clone()))
                .child(note("×"))
                .child(div().w(px(96.)).child(self.rdp_h.clone()))
                .child(note(tr!("pixels")))
        });
        let mut scales = row();
        for (i, sc) in SCALES.iter().copied().enumerate() {
            let label = if sc == 0 {
                tr!("Automatic").to_string()
            } else {
                crate::units::percent(sc)
            };
            scales = scales.child(pick(("rdp-scale", i), label, o.scale == sc, cx, move |ed| {
                ed.rdp.scale = sc
            }));
        }
        let mut colors = row();
        for (i, (bits, label)) in COLOR_DEPTHS.iter().copied().enumerate() {
            colors = colors.child(pick(
                ("rdp-color", i),
                crate::i18n::tr(label),
                o.color_depth == bits,
                cx,
                move |ed| ed.rdp.color_depth = bits,
            ));
        }

        // ---- devices
        let mut clip = row();
        for (i, m) in ClipboardMode::ALL.iter().copied().enumerate() {
            clip = clip.child(pick(("rdp-clip", i), m.label(), o.clipboard == m, cx, move |ed| {
                ed.rdp.clipboard = m
            }));
        }
        let sound = row()
            .child(pick("rdp-audio-on", tr!("On this Mac"), o.audio, cx, |ed| {
                ed.rdp.audio = true
            }))
            .child(pick("rdp-audio-off", tr!("Don't play"), !o.audio, cx, |ed| {
                ed.rdp.audio = false
            }));

        // ---- experience
        let mut speeds = row();
        for (i, sp) in LinkSpeed::ALL.iter().copied().enumerate() {
            speeds = speeds.child(pick(("rdp-speed", i), sp.label(), o.speed == sp, cx, move |ed| {
                ed.rdp.apply_speed(sp)
            }));
        }
        let experience = checks()
            .child(check("rdp-wall", o.wallpaper, tr!("Desktop background"), cx, |o| {
                o.wallpaper = !o.wallpaper
            }))
            .child(check("rdp-font", o.font_smoothing, tr!("Font smoothing"), cx, |o| {
                o.font_smoothing = !o.font_smoothing
            }))
            .child(check(
                "rdp-comp",
                o.composition,
                tr!("Desktop composition (transparency)"),
                cx,
                |o| o.composition = !o.composition,
            ))
            .child(check(
                "rdp-drag",
                o.window_drag,
                tr!("Show contents while dragging windows"),
                cx,
                |o| o.window_drag = !o.window_drag,
            ))
            .child(check(
                "rdp-anim",
                o.menu_animations,
                tr!("Menu and window animations"),
                cx,
                |o| o.menu_animations = !o.menu_animations,
            ))
            .child(check("rdp-themes", o.themes, tr!("Visual styles"), cx, |o| {
                o.themes = !o.themes
            }))
            .child(check("rdp-shadow", o.cursor_shadow, tr!("Pointer shadow"), cx, |o| {
                o.cursor_shadow = !o.cursor_shadow
            }))
            .child(check(
                "rdp-compress",
                o.compression,
                tr!("Compress session data"),
                cx,
                |o| o.compression = !o.compression,
            ));

        // ---- keyboard
        let mut layouts = row();
        for (i, (id, label)) in KEYBOARD_LAYOUTS.iter().copied().enumerate() {
            layouts = layouts.child(pick(
                ("rdp-kbd", i),
                crate::i18n::tr(label),
                o.keyboard_layout == id,
                cx,
                move |ed| ed.rdp.keyboard_layout = id,
            ));
        }

        let reset = crate::ui::btn(
            ("rdp-defaults", tab as usize),
            tr!("Reset this section"),
            crate::ui::ButtonKind::Ghost,
        )
        .on_click(cx.listener(move |ed, _, _, cx| {
            ed.reset_rdp_page(tab, cx);
            cx.notify();
        }));

        let page = match tab {
            EditorTab::Display => col
                .child(field(
                    tr!("Resolution"),
                    div().flex().flex_col().gap(px(8.)).child(res).children(custom),
                ))
                .child(
                    checks()
                        .when(fit, |d| {
                            d.child(check(
                                "rdp-follow",
                                o.follow_resize,
                                tr!("Update the resolution when the window is resized"),
                                cx,
                                |o| o.follow_resize = !o.follow_resize,
                            ))
                        })
                        .child(check_hint(
                            check("rdp-retina", o.retina, tr!("Optimize for Retina displays"), cx, |o| {
                                o.retina = !o.retina
                            }),
                            tr!(
                                "With Retina, real pixels are requested (sharper); without it, the desktop is smaller and scaled up."
                            ),
                        )),
                )
                .child(field(tr!("Windows scaling"), scales))
                .child(field(tr!("Color quality"), colors)),
            EditorTab::Devices => col
                .child(field_hint(
                    tr!("Clipboard"),
                    clip,
                    tr!("Text. To paste on the remote, ⌘V or Ctrl+V inside the desktop."),
                ))
                .child(field(tr!("Sound"), sound))
                .child(check(
                    "rdp-mic",
                    o.microphone,
                    tr!("Use this Mac's microphone"),
                    cx,
                    |o| o.microphone = !o.microphone,
                ))
                .child(field_hint(
                    tr!("Shared folder"),
                    with_button(
                        &self.rdp_folder,
                        field_btn("rdp-folder-pick", tr!("Choose…"), crate::ui::ButtonKind::Secondary).on_click(
                            cx.listener(|ed, _, _, cx| {
                                let input = ed.rdp_folder.clone();
                                ed.pick_folder_into(input, tr!("Folder the remote computer will see"), cx);
                            }),
                        ),
                    ),
                    tr!("Shows up in Windows Explorer as another drive."),
                ))
                .child(check(
                    "rdp-printer",
                    o.printer,
                    tr!("Print to the Mac's default printer"),
                    cx,
                    |o| o.printer = !o.printer,
                )),
            EditorTab::Experience => col
                .child(field_hint(
                    tr!("Connection speed"),
                    speeds,
                    tr!("Choosing a speed sets the boxes below; you can change them afterwards."),
                ))
                .child(experience),
            EditorTab::Input => col
                .child(field(tr!("Keyboard layout"), layouts))
                .child(check(
                    "rdp-swap",
                    o.swap_mouse_buttons,
                    tr!("Swap mouse buttons"),
                    cx,
                    |o| o.swap_mouse_buttons = !o.swap_mouse_buttons,
                ))
                .child(crate::ui::divider())
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .child(crate::ui::section_heading(tr!("Session")))
                        .child(
                            checks()
                                .child(check(
                                    "rdp-reconnect",
                                    o.auto_reconnect,
                                    tr!("Reconnect only if the connection drops"),
                                    cx,
                                    |o| o.auto_reconnect = !o.auto_reconnect,
                                ))
                                .child(check_hint(
                                    check("rdp-require-nla", o.require_nla, tr!("Require NLA"), cx, |o| {
                                        o.require_nla = !o.require_nla
                                    }),
                                    tr!(
                                        "If off, servers without NLA (like xrdp) are tried over TLS only, after checking their key."
                                    ),
                                )),
                        ),
                ),
            _ => return col,
        };
        page.child(crate::ui::divider()).child(div().flex().child(reset))
    }

    /// Put one RDP section back to the defaults, leaving the others alone.
    fn reset_rdp_page(&mut self, tab: EditorTab, cx: &mut Context<Self>) {
        let d = crate::rdp_client::RdpOptions::default();
        let o = &mut self.rdp;
        match tab {
            EditorTab::Display => {
                o.width = d.width;
                o.height = d.height;
                o.follow_resize = d.follow_resize;
                o.retina = d.retina;
                o.scale = d.scale;
                o.color_depth = d.color_depth;
                self.rdp_custom = false;
            }
            EditorTab::Devices => {
                o.clipboard = d.clipboard;
                o.audio = d.audio;
                o.microphone = d.microphone;
                o.printer = d.printer;
                self.rdp_folder.update(cx, |i, cx| {
                    i.set_text("");
                    cx.notify();
                });
            }
            EditorTab::Experience => {
                o.speed = d.speed;
                o.wallpaper = d.wallpaper;
                o.font_smoothing = d.font_smoothing;
                o.composition = d.composition;
                o.menu_animations = d.menu_animations;
                o.window_drag = d.window_drag;
                o.themes = d.themes;
                o.cursor_shadow = d.cursor_shadow;
                o.compression = d.compression;
            }
            EditorTab::Input => {
                o.keyboard_layout = d.keyboard_layout;
                o.swap_mouse_buttons = d.swap_mouse_buttons;
                o.auto_reconnect = d.auto_reconnect;
                o.require_nla = d.require_nla;
            }
            _ => {}
        }
    }

    fn render_serial_page(&self, tab: EditorTab, col: Div, cx: &mut Context<Self>) -> Div {
        use crate::serial::{DATA_BITS, FlowControl, NewLine, Parity, SerialOptions};
        let o = &self.serial;
        let row = || div().flex().flex_wrap().gap(px(6.));
        fn pick(
            id: impl Into<ElementId>,
            label: impl Into<SharedString>,
            on: bool,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut SerialOptions) + 'static,
        ) -> Stateful<Div> {
            crate::ui::chip(id, label, on).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.serial);
                cx.notify();
            }))
        }
        fn check(
            id: &'static str,
            on: bool,
            label: &'static str,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut SerialOptions) + 'static,
        ) -> Stateful<Div> {
            checkbox(id, on, label).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.serial);
                cx.notify();
            }))
        }
        match tab {
            EditorTab::Port => {
                let bits = DATA_BITS.iter().copied().fold(row(), |d, b| {
                    d.child(pick(
                        ("ser-bits", b as usize),
                        b.to_string(),
                        o.data_bits == b,
                        cx,
                        move |o| o.data_bits = b,
                    ))
                });
                let parity = Parity::ALL.iter().copied().enumerate().fold(row(), |d, (i, p)| {
                    d.child(pick(("ser-parity", i), p.label(), o.parity == p, cx, move |o| {
                        o.parity = p
                    }))
                });
                let stop = [1u8, 2].into_iter().fold(row(), |d, b| {
                    d.child(pick(
                        ("ser-stop", b as usize),
                        b.to_string(),
                        o.stop_bits == b,
                        cx,
                        move |o| o.stop_bits = b,
                    ))
                });
                let flow = FlowControl::ALL.iter().copied().enumerate().fold(row(), |d, (i, f)| {
                    d.child(pick(("ser-flow", i), f.label(), o.flow == f, cx, move |o| o.flow = f))
                });
                col.child(noted(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(12.))
                        .child(
                            div()
                                .flex()
                                .gap(px(20.))
                                .child(field(tr!("Data bits"), bits))
                                .child(field(tr!("Stop bits"), stop)),
                        )
                        .child(field(tr!("Parity"), parity)),
                    tr!("The most common is 8 bits, no parity and 1 stop bit (8N1)."),
                ))
                .child(field(tr!("Flow control"), flow))
                .child(crate::ui::divider())
                .child(
                    checks()
                        .child(check_hint(
                            checks()
                                .child(check(
                                    "ser-dtr",
                                    o.dtr,
                                    tr!("Raise DTR when opening the port"),
                                    cx,
                                    |o| o.dtr = !o.dtr,
                                ))
                                .child(check(
                                    "ser-rts",
                                    o.rts,
                                    tr!("Raise RTS when opening the port"),
                                    cx,
                                    |o| o.rts = !o.rts,
                                )),
                            tr!("Turn them off if the board (Arduino, ESP32…) resets on connect."),
                        ))
                        .child(check(
                            "ser-reopen",
                            o.auto_reopen,
                            tr!("Reopen the port when the USB is plugged back in"),
                            cx,
                            |o| o.auto_reopen = !o.auto_reopen,
                        )),
                )
            }
            EditorTab::Text => {
                let nl = NewLine::ALL.iter().copied().enumerate().fold(row(), |d, (i, n)| {
                    d.child(pick(("ser-nl", i), n.label(), o.send_newline == n, cx, move |o| {
                        o.send_newline = n
                    }))
                });
                let delays = |id: &'static str,
                              current: u32,
                              values: &[u32],
                              set: fn(&mut SerialOptions, u32),
                              cx: &mut Context<Self>| {
                    values.iter().copied().fold(row(), |d, ms| {
                        let label = if ms == 0 {
                            tr!("No delay").to_string()
                        } else {
                            format!("{ms} ms")
                        };
                        d.child(pick((id, ms as usize), label, current == ms, cx, move |o| set(o, ms)))
                    })
                };
                let char_delay = delays(
                    "ser-cdelay",
                    o.char_delay_ms,
                    &[0, 1, 2, 5, 10, 20],
                    |o, v| o.char_delay_ms = v,
                    cx,
                );
                let line_delay = delays(
                    "ser-ldelay",
                    o.line_delay_ms,
                    &[0, 10, 50, 100, 250, 500],
                    |o, v| o.line_delay_ms = v,
                    cx,
                );
                col.child(field(tr!("Return sends"), nl))
                    .child(
                        checks()
                            .child(check_hint(
                                check("ser-lf", o.lf_is_newline, tr!("Start a new line on LF"), cx, |o| {
                                    o.lf_is_newline = !o.lf_is_newline
                                }),
                                tr!("Turn it on if the output staircases (the device only sends LF)."),
                            ))
                            .child(check(
                                "ser-echo",
                                o.local_echo,
                                tr!("Local echo (show what you type)"),
                                cx,
                                |o| o.local_echo = !o.local_echo,
                            )),
                    )
                    .child(crate::ui::divider())
                    .child(noted(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(12.))
                            .child(field(tr!("Delay between characters"), char_delay))
                            .child(field(tr!("Delay between lines"), line_delay)),
                        tr!("For slow devices that drop characters when pasting."),
                    ))
                    .child(crate::ui::divider())
                    .child(
                        checks()
                            .child(check(
                                "ser-hex",
                                o.hex_view,
                                tr!("Show received data in hex"),
                                cx,
                                |o| o.hex_view = !o.hex_view,
                            ))
                            .child(check(
                                "ser-time",
                                o.timestamps,
                                tr!("Put the time at the start of each received line"),
                                cx,
                                |o| o.timestamps = !o.timestamps,
                            )),
                    )
                    .child(note(tr!("BREAK: Edit menu › Send BREAK (⇧⌘B) with the tab open.")))
            }
            _ => col,
        }
    }

    /// Chips that write the TERM input.
    fn term_chips(&self, cx: &mut Context<Self>) -> Div {
        let cur = self.term.read(cx).text().trim().to_string();
        crate::ssh::TERM_NAMES
            .iter()
            .enumerate()
            .fold(div().flex().flex_wrap().gap(px(6.)), |d, (i, &name)| {
                let input = self.term.clone();
                let on = cur == name || (cur.is_empty() && i == 0);
                d.child(
                    crate::ui::chip(("term", i), name, on).on_click(cx.listener(move |_, _, _, cx| {
                        input.update(cx, |inp, cx| {
                            inp.set_text(if i == 0 { "" } else { name });
                            cx.notify();
                        });
                        cx.notify();
                    })),
                )
            })
    }

    fn render_ssh_page(&self, tab: EditorTab, col: Div, cx: &mut Context<Self>) -> Div {
        use crate::ssh::{CONNECT_TIMEOUTS, HostKeyPolicy, KEEPALIVES, SshOptions};
        let o = &self.ssh;
        let row = || div().flex().flex_wrap().gap(px(6.));
        fn pick(
            id: impl Into<ElementId>,
            label: impl Into<SharedString>,
            on: bool,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut SshOptions) + 'static,
        ) -> Stateful<Div> {
            crate::ui::chip(id, label, on).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.ssh);
                cx.notify();
            }))
        }
        fn check(
            id: &'static str,
            on: bool,
            label: &'static str,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut SshOptions) + 'static,
        ) -> Stateful<Div> {
            checkbox(id, on, label).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.ssh);
                cx.notify();
            }))
        }
        match tab {
            EditorTab::Network => {
                let keep = KEEPALIVES.iter().copied().fold(row(), |d, s| {
                    let label = if s == 0 {
                        tr!("Off").to_string()
                    } else {
                        format!("{s} s")
                    };
                    d.child(pick(
                        ("ssh-keep", s as usize),
                        label,
                        o.keepalive_secs == s,
                        cx,
                        move |o| o.keepalive_secs = s,
                    ))
                });
                let timeout = CONNECT_TIMEOUTS.iter().copied().fold(row(), |d, s| {
                    d.child(pick(
                        ("ssh-timeout", s as usize),
                        format!("{s} s"),
                        o.connect_timeout_secs == s,
                        cx,
                        move |o| o.connect_timeout_secs = s,
                    ))
                });
                col.child(field_hint(
                    tr!("Keep the connection alive every"),
                    keep,
                    tr!("Stops a router or firewall from dropping a session that has been idle."),
                ))
                .child(field(tr!("Connection timeout"), timeout))
                .child(check(
                    "ssh-compress",
                    o.compression,
                    tr!("Compress (for slow connections)"),
                    cx,
                    |o| o.compression = !o.compression,
                ))
            }
            EditorTab::Security => {
                let policy = HostKeyPolicy::ALL.iter().copied().enumerate().fold(row(), |d, (i, p)| {
                    d.child(pick(("ssh-hostkey", i), p.label(), o.host_key == p, cx, move |o| {
                        o.host_key = p
                    }))
                });
                col.child(field_hint(
                    tr!("New host keys"),
                    policy,
                    tr!("A key that has changed is always rejected, as in OpenSSH."),
                ))
                .child(
                    checks()
                        .child(check(
                            "ssh-idonly",
                            o.identities_only,
                            tr!("Only try the chosen private key (not every key in the agent)"),
                            cx,
                            |o| o.identities_only = !o.identities_only,
                        ))
                        .child(check_hint(
                            check(
                                "ssh-legacy",
                                o.legacy_algorithms,
                                tr!("Allow legacy algorithms (SHA-1, CBC)"),
                                cx,
                                |o| o.legacy_algorithms = !o.legacy_algorithms,
                            ),
                            tr!("Only for old servers that can't connect otherwise: they are less secure."),
                        )),
                )
            }
            EditorTab::Session => col
                .child(check(
                    "ssh-reconnect",
                    o.auto_reconnect,
                    tr!("Reconnect only if the connection drops"),
                    cx,
                    |o| o.auto_reconnect = !o.auto_reconnect,
                ))
                .child(preset_field(
                    tr!("Terminal type (TERM)"),
                    &self.term,
                    self.term_chips(cx),
                ))
                .child(field_hint(
                    tr!("Remote environment variables"),
                    self.env.clone(),
                    tr!("The server only accepts them if its AcceptEnv allows it (LANG and LC_* almost always)."),
                ))
                .child(note(tr!(
                    "To open a program instead of the shell (htop, tmux attach…), type it in “Shell” under General."
                ))),
            EditorTab::Files => {
                use crate::sftp_panel::{OnExists, PARALLEL};
                let s = &o.sftp;
                let exists = OnExists::ALL.iter().copied().enumerate().fold(row(), |d, (i, e)| {
                    d.child(pick(("sftp-exists", i), e.label(), s.on_exists == e, cx, move |o| {
                        o.sftp.on_exists = e
                    }))
                });
                let parallel = PARALLEL.iter().copied().fold(row(), |d, p| {
                    d.child(pick(
                        ("sftp-par", p as usize),
                        p.to_string(),
                        s.parallel.max(1) == p,
                        cx,
                        move |o| o.sftp.parallel = p,
                    ))
                });
                col.child(field(tr!("Remote folder on open"), self.sftp_remote.clone()))
                    .child(field(
                        tr!("Downloads folder"),
                        with_button(
                            &self.sftp_local,
                            field_btn("sftp-local-pick", tr!("Choose…"), crate::ui::ButtonKind::Secondary).on_click(
                                cx.listener(|ed, _, _, cx| {
                                    let input = ed.sftp_local.clone();
                                    ed.pick_folder_into(input, tr!("Downloads folder"), cx);
                                }),
                            ),
                        ),
                    ))
                    .child(check("sftp-hidden", s.show_hidden, tr!("Show hidden files"), cx, |o| {
                        o.sftp.show_hidden = !o.sftp.show_hidden
                    }))
                    .child(crate::ui::divider())
                    .child(field_hint(
                        tr!("If the file already exists"),
                        exists,
                        tr!("“Ask” warns on upload and, on download, saves a copy with another name."),
                    ))
                    .child(check(
                        "sftp-preserve",
                        s.preserve,
                        tr!("Keep the modification date and permissions"),
                        cx,
                        |o| o.sftp.preserve = !o.sftp.preserve,
                    ))
                    .child(field(tr!("Files at once when copying folders"), parallel))
            }
            _ => col,
        }
    }

    fn render_vnc_page(&self, tab: EditorTab, col: Div, cx: &mut Context<Self>) -> Div {
        use crate::nas::{ConsoleKind, NasMode};
        use crate::rdp_client::{ClipboardMode, KEYBOARD_LAYOUTS};
        use crate::vnc_client::{VncEncryption, VncOptions, VncQuality};
        let o = &self.vnc;
        // What a NAS connection may open says which options mean something.
        let (spice, vnc) = match (self.kind, self.nas_mode, self.nas_console) {
            (KindTag::TrueNas | KindTag::Unraid, NasMode::Machine, ConsoleKind::Spice) => (true, false),
            (KindTag::TrueNas | KindTag::Unraid, NasMode::Machine, ConsoleKind::Vnc) => (false, true),
            (KindTag::TrueNas | KindTag::Unraid, ..) => (true, true),
            _ => (false, true),
        };
        let row = || div().flex().flex_wrap().gap(px(6.));
        fn pick(
            id: impl Into<ElementId>,
            label: impl Into<SharedString>,
            on: bool,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut VncOptions) + 'static,
        ) -> Stateful<Div> {
            crate::ui::chip(id, label, on).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.vnc);
                cx.notify();
            }))
        }
        fn check(
            id: &'static str,
            on: bool,
            label: &'static str,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut VncOptions) + 'static,
        ) -> Stateful<Div> {
            checkbox(id, on, label).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.vnc);
                cx.notify();
            }))
        }
        if tab == EditorTab::Security {
            let tls = VncEncryption::ALL.iter().copied().enumerate().fold(row(), |d, (i, e)| {
                d.child(pick(("vnc-tls", i), e.label(), o.encryption == e, cx, move |o| {
                    o.encryption = e
                }))
            });
            return col
                .child(field_hint(
                    tr!("Encryption (TLS)"),
                    tls,
                    tr!(
                        "VeNCrypt with the server's certificate, remembered the first time and refused if it changes. TLS without a certificate (TigerVNC's default) can't prove who the server is and isn't used."
                    ),
                ))
                .child(check_hint(
                    check(
                        "vnc-ssh",
                        o.ssh_tunnel,
                        tr!("SSH tunnel to the server's host"),
                        cx,
                        |o| o.ssh_tunnel = !o.ssh_tunnel,
                    ),
                    tr!(
                        "Signs in with SSH to the same host and goes on to its VNC port on localhost: encrypted all the way, also with servers that only listen there."
                    ),
                ))
                .when(o.ssh_tunnel, |d| {
                    d.child(field(tr!("SSH user"), self.vnc_ssh_user.clone()))
                });
        }
        if tab == EditorTab::Display {
            let scale = row()
                .child(pick(
                    "vnc-fit",
                    tr!("Fit the window"),
                    !o.actual_size && !o.follow_resize,
                    cx,
                    |o| {
                        o.follow_resize = false;
                        o.actual_size = false
                    },
                ))
                .child(pick("vnc-real", tr!("Actual size"), o.actual_size, cx, |o| {
                    o.follow_resize = false;
                    o.actual_size = true
                }))
                .child(pick(
                    "vnc-resize",
                    tr!("Resize desktop"),
                    o.follow_resize && !o.actual_size,
                    cx,
                    |o| {
                        o.actual_size = false;
                        o.follow_resize = true;
                    },
                ));
            let quality = VncQuality::ALL.iter().copied().enumerate().fold(row(), |d, (i, q)| {
                d.child(pick(("vnc-quality", i), q.label(), o.quality == q, cx, move |o| {
                    o.quality = q
                }))
            });
            return col
                .child(
                    field_hint(
                        tr!("Scale"),
                        scale,
                        tr!("At actual size, the image scrolls when the pointer nears an edge."),
                    )
                    .when(o.follow_resize, |d| {
                        d.child(note(tr!(
                            "Resizing affects other viewers. If unsupported or view only, the image fits the pane."
                        )))
                    }),
                )
                .when(vnc, |d| {
                    d.child(field(tr!("Quality"), quality)).child(check_hint(
                        check(
                            "vnc-cursor",
                            o.local_cursor,
                            tr!("Draw the pointer here (no lag)"),
                            cx,
                            |o| o.local_cursor = !o.local_cursor,
                        ),
                        tr!("Only with millions of colors and if the server can send the pointer shape."),
                    ))
                });
        }
        let clip = ClipboardMode::ALL.iter().copied().enumerate().fold(row(), |d, (i, m)| {
            d.child(pick(("vnc-clip", i), m.label(), o.clipboard == m, cx, move |o| {
                o.clipboard = m
            }))
        });
        let layouts = KEYBOARD_LAYOUTS.iter().enumerate().fold(row(), |d, (i, (id, label))| {
            let label = if *id == 0 {
                tr!("Like this Mac's")
            } else {
                crate::i18n::tr(label)
            };
            let id = *id;
            d.child(pick(("vnc-kbd", i), label, o.keyboard_layout == id, cx, move |o| {
                o.keyboard_layout = id
            }))
        });
        let layouts = field_hint(
            tr!("Keyboard of the VM"),
            layouts,
            if vnc {
                tr!(
                    "Choose the layout used inside the VM if pasted symbols come out wrong. VNC needs support for QEMU extended keys."
                )
            } else {
                tr!(
                    "SPICE sends which key is pressed, not what it writes: with another layout than the VM's, other characters come out."
                )
            },
        );
        col.child(check(
            "vnc-view",
            o.view_only,
            tr!("View only (don't send keyboard or mouse)"),
            cx,
            |o| o.view_only = !o.view_only,
        ))
        .child(
            field(tr!("Clipboard"), clip)
                .when(vnc, |d| {
                    d.child(note(tr!(
                        "Any text with servers that have the extended clipboard; with the others, Latin-1, as classic VNC allows. What you copy on the Mac is sent when you click the desktop."
                    )))
                })
                .when(spice, |d| {
                    d.child(note(tr!(
                        "SPICE needs its agent in the VM: spice-vdagent on Linux, the SPICE guest tools on Windows."
                    )))
                }),
        )
        .child(layouts)
        .child(
            checks()
                .child(check(
                    "vnc-cmd",
                    o.cmd_as_ctrl,
                    tr!("Send ⌘ as Ctrl (for a PC or Linux)"),
                    cx,
                    |o| o.cmd_as_ctrl = !o.cmd_as_ctrl,
                ))
                .when(vnc, |d| {
                    d.child(check_hint(
                        check(
                            "vnc-shared",
                            o.shared,
                            tr!("Share the session with other viewers"),
                            cx,
                            |o| o.shared = !o.shared,
                        ),
                        tr!("If you turn it off, the server disconnects the other viewers."),
                    ))
                })
                .child(check(
                    "vnc-reconnect",
                    o.auto_reconnect,
                    tr!("Reconnect only if the connection drops"),
                    cx,
                    |o| o.auto_reconnect = !o.auto_reconnect,
                )),
        )
    }

    fn render_telnet_page(&self, col: Div, cx: &mut Context<Self>) -> Div {
        use crate::telnet::{Enter, LocalEcho, TelnetOptions};
        let o = &self.telnet;
        let row = || div().flex().flex_wrap().gap(px(6.));
        fn pick(
            id: impl Into<ElementId>,
            label: impl Into<SharedString>,
            on: bool,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut TelnetOptions) + 'static,
        ) -> Stateful<Div> {
            crate::ui::chip(id, label, on).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.telnet);
                cx.notify();
            }))
        }
        let enter = Enter::ALL.iter().copied().enumerate().fold(row(), |d, (i, e)| {
            d.child(pick(("tel-enter", i), e.label(), o.enter == e, cx, move |o| {
                o.enter = e
            }))
        });
        let echo = LocalEcho::ALL.iter().copied().enumerate().fold(row(), |d, (i, e)| {
            d.child(pick(("tel-echo", i), e.label(), o.local_echo == e, cx, move |o| {
                o.local_echo = e
            }))
        });
        col.child(field_hint(
            tr!("Return sends"),
            enter,
            tr!("Switch to CR+LF or LF if the device ignores Return or doubles lines."),
        ))
        .child(field(tr!("Local echo"), echo))
        .child(preset_field(tr!("Terminal type"), &self.term, self.term_chips(cx)))
        .child(crate::ui::divider())
        .child(
            checks()
                .child(check_hint(
                    checkbox("tel-raw", o.raw, tr!("Raw mode (TCP without Telnet negotiation)")).on_click(cx.listener(
                        |ed, _, _, cx| {
                            ed.telnet.raw = !ed.telnet.raw;
                            cx.notify();
                        },
                    )),
                    tr!("For ports that aren't Telnet, like a terminal server's console."),
                ))
                .child(
                    checkbox(
                        "tel-reconnect",
                        o.auto_reconnect,
                        tr!("Reconnect only if the connection drops"),
                    )
                    .on_click(cx.listener(|ed, _, _, cx| {
                        ed.telnet.auto_reconnect = !ed.telnet.auto_reconnect;
                        cx.notify();
                    })),
                ),
        )
    }

    fn render_startup_page(&self, col: Div, cx: &mut Context<Self>) -> Div {
        use crate::profiles::{LocalOptions, OnExit};
        let o = &self.local;
        fn check(
            id: &'static str,
            on: bool,
            label: &'static str,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut LocalOptions) + 'static,
        ) -> Stateful<Div> {
            checkbox(id, on, label).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.local);
                cx.notify();
            }))
        }
        let on_exit =
            OnExit::ALL
                .iter()
                .copied()
                .enumerate()
                .fold(div().flex().flex_wrap().gap(px(6.)), |d, (i, e)| {
                    d.child(
                        crate::ui::chip(("local-exit", i), e.label(), o.on_exit == e).on_click(cx.listener(
                            move |ed, _, _, cx| {
                                ed.local.on_exit = e;
                                cx.notify();
                            },
                        )),
                    )
                });
        col.child(field_hint(
            tr!("Command on open"),
            self.startup.clone(),
            tr!("Typed into the shell as soon as it starts, as if you typed it."),
        ))
        .child(
            checks()
                .child(check_hint(
                    check(
                        "local-login",
                        !o.no_login,
                        tr!("Login shell (reads .zprofile, .bash_profile…)"),
                        cx,
                        |o| o.no_login = !o.no_login,
                    ),
                    tr!("Only when there are no arguments: arguments are used as they are."),
                ))
                .child(check(
                    "local-inherit",
                    o.inherit_cwd,
                    tr!("Open in the current tab's folder"),
                    cx,
                    |o| o.inherit_cwd = !o.inherit_cwd,
                )),
        )
        .child(crate::ui::divider())
        .child(field_hint(
            tr!("When the shell exits"),
            on_exit,
            tr!("Keeping it open lets you read the last message; Return or Esc closes it."),
        ))
    }

    fn render_terminal_page(&self, col: Div, cx: &mut Context<Self>) -> Div {
        use crate::term_options::{Bell, FONT_SIZES, SCROLLBACKS, TermOptions};
        let o = &self.term_opts;
        let row = || div().flex().flex_wrap().gap(px(6.));
        fn pick(
            id: impl Into<ElementId>,
            label: impl Into<SharedString>,
            on: bool,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut TermOptions) + 'static,
        ) -> Stateful<Div> {
            crate::ui::chip(id, label, on).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.term_opts);
                cx.notify();
            }))
        }
        fn check(
            id: &'static str,
            on: bool,
            label: &'static str,
            cx: &mut Context<ProfileEditor>,
            f: impl Fn(&mut TermOptions) + 'static,
        ) -> Stateful<Div> {
            checkbox(id, on, label).on_click(cx.listener(move |ed, _, _, cx| {
                f(&mut ed.term_opts);
                cx.notify();
            }))
        }
        let sizes = FONT_SIZES.iter().copied().enumerate().fold(row(), |d, (i, sz)| {
            let label = if sz == 0.0 {
                tr!("Default size").to_string()
            } else {
                format!("{sz}")
            };
            d.child(pick(("term-size", i), label, o.font_size == sz, cx, move |o| {
                o.font_size = sz
            }))
        });
        let scroll = SCROLLBACKS.iter().copied().enumerate().fold(row(), |d, (i, n)| {
            let label = if n == 0 {
                tr!("The app's").to_string()
            } else {
                tr!("{n} lines", n = n)
            };
            d.child(pick(("term-scroll", i), label, o.scrollback == n, cx, move |o| {
                o.scrollback = n
            }))
        });
        let bell = Bell::ALL.iter().copied().enumerate().fold(row(), |d, (i, b)| {
            d.child(pick(("term-bell", i), b.label(), o.bell == b, cx, move |o| o.bell = b))
        });
        col.child(field_hint(
            tr!("Theme"),
            self.theme_selector(cx),
            tr!("A different theme helps tell production from testing at a glance."),
        ))
        .child(field(tr!("Font"), self.font.clone()))
        .child(field(tr!("Font size"), sizes))
        .child(crate::ui::divider())
        .child(field_hint(
            tr!("Highlighted words"),
            self.words.clone(),
            tr!("Comma-separated; case doesn't matter."),
        ))
        .child(field(tr!("Bell"), bell))
        .child(field(tr!("Scrollback"), scroll))
        .child(
            checks()
                .child(check(
                    "term-no-history",
                    o.exclude_history,
                    tr!("Exclude this connection from saved terminal history"),
                    cx,
                    |o| o.exclude_history = !o.exclude_history,
                ))
                .child(check(
                    "term-bs",
                    o.backspace_ctrl_h,
                    tr!("Backspace sends ^H (for old systems)"),
                    cx,
                    |o| o.backspace_ctrl_h = !o.backspace_ctrl_h,
                )),
        )
        .child(crate::ui::divider())
        .child(check(
            "term-log",
            o.log,
            tr!("Save the session to a text file"),
            cx,
            |o| o.log = !o.log,
        ))
        .when(o.log, |d| {
            d.child(field_hint(
                tr!("Log folder"),
                with_button(
                    &self.log_dir,
                    field_btn("term-log-pick", tr!("Choose…"), crate::ui::ButtonKind::Secondary).on_click(cx.listener(
                        |ed, _, _, cx| {
                            let input = ed.log_dir.clone();
                            ed.pick_folder_into(input, tr!("Log folder"), cx);
                        },
                    )),
                ),
                tr!("One file per tab, with the name and time, without colors or codes."),
            ))
        })
    }

    /// The contents of a section.
    fn render_tab_page(&self, tab: EditorTab, cx: &mut Context<Self>) -> Div {
        let col = div().flex().flex_col().gap(FIELD_GAP);
        match tab {
            EditorTab::General => self.render_general_page(cx),
            EditorTab::Network => self.render_ssh_page(
                tab,
                col.child(field(tr!("Jump through (ProxyJump)"), self.jump.clone()))
                    .child(field(tr!("Connect through"), self.render_proxy(cx)))
                    .child(crate::ui::divider()),
                cx,
            ),
            EditorTab::Security if self.kind == KindTag::Vnc => self.render_vnc_page(tab, col, cx),
            EditorTab::Security | EditorTab::Session | EditorTab::Files => self.render_ssh_page(tab, col, cx),
            EditorTab::Text if self.kind == KindTag::Telnet => self.render_telnet_page(col, cx),
            EditorTab::Forwards => col
                .child(field(tr!("Port forwarding"), self.render_forwards(cx)))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_x(px(20.))
                        .gap_y(px(8.))
                        .child(
                            checkbox("agent", self.agent_forward, tr!("Forward the SSH agent")).on_click(cx.listener(
                                |ed, _, _, cx| {
                                    ed.agent_forward = !ed.agent_forward;
                                    cx.notify();
                                },
                            )),
                        )
                        .child(
                            checkbox("x11", self.x11, tr!("Forward X11 (XQuartz)")).on_click(cx.listener(
                                |ed, _, _, cx| {
                                    ed.x11 = !ed.x11;
                                    cx.notify();
                                },
                            )),
                        ),
                ),
            EditorTab::Login => col.child(field(tr!("Login script"), self.render_script(cx))),
            EditorTab::Startup => self.render_startup_page(col, cx),
            EditorTab::Terminal => self.render_terminal_page(col, cx),
            EditorTab::Port | EditorTab::Text => self.render_serial_page(tab, col, cx),
            EditorTab::Display | EditorTab::Control
                if matches!(
                    self.kind,
                    KindTag::Vnc | KindTag::Proxmox | KindTag::TrueNas | KindTag::Unraid
                ) =>
            {
                self.render_vnc_page(tab, col, cx)
            }
            EditorTab::Control => col,
            EditorTab::Display | EditorTab::Devices | EditorTab::Experience | EditorTab::Input => {
                self.render_rdp_page(tab, col, cx)
            }
        }
    }

    /// How many settings in a section differ from the defaults, for its
    /// counter in the rail.
    fn tab_count(&self, tab: EditorTab, cx: &App) -> usize {
        let d = crate::rdp_client::RdpOptions::default();
        let o = &self.rdp;
        let n = |b: bool| usize::from(b);
        match tab {
            EditorTab::General => 0,
            EditorTab::Text if self.kind == KindTag::Telnet => {
                let d = crate::telnet::TelnetOptions::default();
                let o = &self.telnet;
                n(o.enter != d.enter)
                    + n(o.local_echo != d.local_echo)
                    + n(!self.term.read(cx).text().trim().is_empty())
                    + n(o.raw != d.raw)
                    + n(o.auto_reconnect != d.auto_reconnect)
            }
            EditorTab::Display | EditorTab::Control
                if matches!(
                    self.kind,
                    KindTag::Vnc | KindTag::Proxmox | KindTag::TrueNas | KindTag::Unraid
                ) =>
            {
                let d = crate::vnc_client::VncOptions::default();
                let o = &self.vnc;
                if tab == EditorTab::Display {
                    n(o.actual_size != d.actual_size || o.follow_resize != d.follow_resize)
                        + n(o.quality != d.quality)
                        + n(o.local_cursor != d.local_cursor)
                } else {
                    n(o.view_only != d.view_only)
                        + n(o.clipboard != d.clipboard)
                        + n(o.keyboard_layout != d.keyboard_layout)
                        + n(o.cmd_as_ctrl != d.cmd_as_ctrl)
                        + n(o.shared != d.shared)
                        + n(o.auto_reconnect != d.auto_reconnect)
                }
            }
            EditorTab::Security if self.kind == KindTag::Vnc => {
                let d = crate::vnc_client::VncOptions::default();
                let o = &self.vnc;
                n(o.encryption != d.encryption)
                    + n(o.ssh_tunnel != d.ssh_tunnel)
                    + n(o.ssh_tunnel && !self.vnc_ssh_user.read(cx).text().trim().is_empty())
            }
            EditorTab::Security => {
                let d = crate::ssh::SshOptions::default();
                let o = &self.ssh;
                n(o.host_key != d.host_key)
                    + n(o.identities_only != d.identities_only)
                    + n(o.legacy_algorithms != d.legacy_algorithms)
            }
            EditorTab::Files => {
                let d = crate::sftp_panel::SftpOptions::default();
                let o = &self.ssh.sftp;
                n(!self.sftp_remote.read(cx).text().trim().is_empty())
                    + n(!self.sftp_local.read(cx).text().trim().is_empty())
                    + n(o.show_hidden != d.show_hidden)
                    + n(o.on_exists != d.on_exists)
                    + n(o.preserve != d.preserve)
                    + n(o.parallel != d.parallel)
            }
            EditorTab::Session => {
                n(self.ssh.auto_reconnect)
                    + n(!self.term.read(cx).text().trim().is_empty())
                    + n(!self.env.read(cx).text().trim().is_empty())
            }
            EditorTab::Port | EditorTab::Text => {
                let d = crate::serial::SerialOptions::default();
                let s = &self.serial;
                if tab == EditorTab::Port {
                    n(s.data_bits != d.data_bits)
                        + n(s.parity != d.parity)
                        + n(s.stop_bits != d.stop_bits)
                        + n(s.flow != d.flow)
                        + n(s.dtr != d.dtr)
                        + n(s.rts != d.rts)
                        + n(s.auto_reopen != d.auto_reopen)
                } else {
                    n(s.send_newline != d.send_newline)
                        + n(s.lf_is_newline != d.lf_is_newline)
                        + n(s.local_echo != d.local_echo)
                        + n(s.char_delay_ms != d.char_delay_ms)
                        + n(s.line_delay_ms != d.line_delay_ms)
                        + n(s.hex_view != d.hex_view)
                        + n(s.timestamps != d.timestamps)
                }
            }
            EditorTab::Network => {
                let d = crate::ssh::SshOptions::default();
                let o = &self.ssh;
                n(!self.jump.read(cx).text().trim().is_empty())
                    + n(self.proxy_kind != ProxyKind::None)
                    + n(o.keepalive_secs != d.keepalive_secs)
                    + n(o.connect_timeout_secs != d.connect_timeout_secs)
                    + n(o.compression != d.compression)
            }
            EditorTab::Forwards => self.forwards.len() + n(self.agent_forward) + n(self.x11),
            EditorTab::Login => self.script.len(),
            EditorTab::Startup => {
                let d = crate::profiles::LocalOptions::default();
                let o = &self.local;
                n(!self.startup.read(cx).text().trim().is_empty())
                    + n(o.no_login != d.no_login)
                    + n(o.on_exit != d.on_exit)
                    + n(o.inherit_cwd != d.inherit_cwd)
            }
            EditorTab::Terminal => {
                let d = crate::term_options::TermOptions::default();
                let o = &self.term_opts;
                n(o.theme != d.theme)
                    + n(!self.font.read(cx).text().trim().is_empty())
                    + n(o.font_size != d.font_size)
                    + n(o.scrollback != d.scrollback)
                    + n(o.exclude_history)
                    + n(o.log != d.log)
                    + n(o.backspace_ctrl_h != d.backspace_ctrl_h)
                    + n(!self.words.read(cx).text().trim().is_empty())
                    + n(o.bell != d.bell)
            }
            EditorTab::Control => 0,
            EditorTab::Display => {
                n(o.width != d.width || o.height != d.height || self.rdp_custom)
                    + n(o.follow_resize != d.follow_resize)
                    + n(o.retina != d.retina)
                    + n(o.scale != d.scale)
                    + n(o.color_depth != d.color_depth)
            }
            EditorTab::Devices => {
                n(o.clipboard != d.clipboard)
                    + n(o.audio != d.audio)
                    + n(o.microphone != d.microphone)
                    + n(!self.rdp_folder.read(cx).text().trim().is_empty())
                    + n(o.printer != d.printer)
            }
            EditorTab::Experience => {
                n(o.speed != d.speed)
                    + n(o.wallpaper != d.wallpaper)
                    + n(o.font_smoothing != d.font_smoothing)
                    + n(o.composition != d.composition)
                    + n(o.menu_animations != d.menu_animations)
                    + n(o.window_drag != d.window_drag)
                    + n(o.themes != d.themes)
                    + n(o.cursor_shadow != d.cursor_shadow)
                    + n(o.compression != d.compression)
            }
            EditorTab::Input => {
                n(o.keyboard_layout != d.keyboard_layout)
                    + n(o.swap_mouse_buttons != d.swap_mouse_buttons)
                    + n(o.auto_reconnect != d.auto_reconnect)
                    + n(o.require_nla != d.require_nla)
            }
        }
    }

    /// General: name and protocol, the connection fields, then where it
    /// hangs in the sidebar (with the route that gives it) and its color.
    fn render_general_page(&self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let folder_field = folder_selector_control(
            "prof-folder-picker",
            self.group.as_deref(),
            &self.containers(),
            |ed, window, cx| {
                ed.folder_picker = Some(FolderPicker::new(ed.group.clone()));
                window.focus(&ed.focus);
                cx.notify();
            },
            |ed, cx| {
                ed.group = None;
                ed.update_port_placeholder(cx);
                cx.notify();
            },
            cx,
        );

        let mut colors = div().flex().items_center().gap(px(8.)).child(
            div()
                .id("color-none")
                .size(px(22.))
                .rounded_full()
                .cursor_pointer()
                .border_1()
                .border_color(if self.color.is_none() {
                    to_hsla(t.foreground)
                } else {
                    crate::theme::hairline_strong(t)
                })
                .flex()
                .items_center()
                .justify_center()
                .child(crate::ui::icon("close", 12., to_hsla(t.muted)))
                .on_click(cx.listener(|ed, _, _, cx| {
                    ed.color = None;
                    cx.notify();
                })),
        );
        for c in COLORS {
            let on = self.color.as_deref() == Some(c);
            colors = colors.child(
                div()
                    .id(SharedString::from(format!("color-{c}")))
                    .size(px(22.))
                    .rounded_full()
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(to_hsla(color_by_name(c)))
                    .when(on, |d| {
                        d.border_2().border_color(to_hsla(t.foreground)).child(crate::ui::icon(
                            "check",
                            12.,
                            to_hsla(t.background),
                        ))
                    })
                    .on_click(cx.listener(move |ed, _, _, cx| {
                        ed.color = Some(c.to_string());
                        cx.notify();
                    })),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap(FIELD_GAP)
            .child(
                // In a narrow sheet Protocol goes under Name instead of squeezing it.
                div()
                    .flex()
                    .flex_wrap()
                    .gap_x(px(12.))
                    .gap_y(FIELD_GAP)
                    .child(
                        div()
                            .flex_1()
                            .min_w(px(150.))
                            .child(field(tr!("Name"), self.name.clone())),
                    )
                    .child(
                        div()
                            .flex_none()
                            .w(px(172.))
                            .child(field(tr!("Protocol"), self.protocol_selector(cx))),
                    ),
            )
            .child(self.render_kind_fields(cx))
            .child(crate::ui::divider())
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(field(tr!("Location"), folder_field))
                    .children(self.route_hint(cx)),
            )
            .child(field(tr!("Color"), colors))
    }

    /// Pop-up button showing the protocol; its menu offers the others.
    fn protocol_selector(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let anchor = self.kind_anchor.clone();
        selector("prof-kind", self.kind_menu.is_some())
            .relative()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|ed, _: &MouseDownEvent, _, cx| {
                    ed.kind_menu = Some(ed.kind_anchor.get().bottom_right() + point(px(0.), px(4.)));
                    cx.notify();
                }),
            )
            .child(
                canvas(move |bounds, _, _| anchor.set(bounds), |_, _, _, _| {})
                    .absolute()
                    .inset_0(),
            )
            .child(crate::ui::icon(self.kind.icon(), 14., to_hsla(t.muted)))
            .child(
                div()
                    .flex_1()
                    .one_line(self.kind.label())
                    .text_size(px(13.))
                    .text_color(to_hsla(t.foreground)),
            )
            .child(crate::ui::icon("chevron-down", 12., to_hsla(t.muted)))
    }

    /// The protocol menu, open under its selector.
    fn render_kind_menu(&self, position: Point<Pixels>, window: &Window, cx: &mut Context<Self>) -> AnyElement {
        let weak = cx.entity().downgrade();
        let w = weak.clone();
        let on_close: crate::menu::Callback = Rc::new(move |_: &mut Window, cx: &mut App| {
            let _ = w.update(cx, |ed, cx| {
                ed.kind_menu = None;
                cx.notify();
            });
        });
        // Behind a gateway only remote connections make sense.
        let through_gateway = self.through_gateway();
        let entries = KindTag::ALL
            .into_iter()
            .filter(|k| k.uses_gateway() || !through_gateway || *k == self.kind)
            .map(|k| {
                let w = weak.clone();
                crate::menu::Entry::item(k.label(), move |window, cx| {
                    let _ = w.update(cx, |ed, cx| ed.set_kind(k, window, cx));
                })
                .icon(k.icon())
                .checked(k == self.kind)
            })
            .collect();
        crate::menu::context_menu_at(window, position, Corner::TopRight, entries, on_close).into_any_element()
    }

    /// The stops an SSH connection adds of its own after its gateway `gw`.
    fn own_hops(&self, gw: Option<&crate::gateway::Gateway>, cx: &App) -> Vec<String> {
        let host = self.text(&self.host, cx);
        let mut config = if host.is_empty() {
            crate::ssh::SshTarget::default()
        } else {
            crate::ssh::SshTarget::resolve(&host, &self.ssh_config)
        };
        config.gateway = gw.cloned();
        let proxy = Proxy {
            kind: self.proxy_kind,
            value: self.text(&self.proxy, cx),
            ..Default::default()
        };
        own_hops(self.kind, config, self.jump.read(cx).text(), proxy)
    }

    /// Under Location: the way its traffic takes, which it inherits from
    /// where it hangs (or, for a linked Proxmox machine, from its server).
    fn route_hint(&self, cx: &App) -> Option<Div> {
        let t = theme();
        if let Some(e) = self.gateway_conflict() {
            return Some(crate::ui::info_box("alert", to_hsla(t.ansi[3]), e, ""));
        }
        if !self.kind.uses_gateway() {
            return None;
        }
        let gw = self.exit_gateway();
        let own = self.own_hops(gw.as_ref(), cx);
        let detail = if self.gateway_for(self.group.as_deref()).is_some() {
            tr!("Inherited from its location. Choose another one to change it.")
        } else if gw.is_some() {
            if self.kind == KindTag::Unraid {
                tr!("Inherited from the linked Unraid server.")
            } else if self.kind == KindTag::TrueNas {
                tr!("Inherited from the linked TrueNAS server.")
            } else {
                tr!("Inherited from the linked Proxmox server.")
            }
        } else if !own.is_empty() {
            tr!("Goes through its own jump host or proxy (see Network).")
        } else {
            tr!("Direct connection")
        };
        let hops = gw.as_ref().map(crate::gateway::Gateway::hops).unwrap_or_default();
        // A deleted or unfinished hop: connecting fails instead of going direct.
        let problem = hops.iter().find_map(|h| h.problem());
        let gateways = hops.iter().map(|h| Stop {
            icon: h.kind.icon(),
            name: if h.name.trim().is_empty() { &h.id } else { &h.name }.clone().into(),
            tone: h.problem().map(|_| t.ansi[1]),
        });
        let own = own.into_iter().map(|h| Stop {
            icon: "gateway",
            name: h.into(),
            tone: None,
        });
        let target = Stop {
            icon: self.kind.icon(),
            name: self.shown_name(cx).into(),
            tone: None,
        };
        Some(
            crate::ui::card()
                .p(px(12.))
                .gap(px(8.))
                .child(crate::ui::route(t, gateways.chain(own).chain([target])))
                .child(match problem {
                    Some(p) => note(p).text_color(crate::theme::tone_text(t.ansi[1], t)),
                    None => note(detail),
                }),
        )
    }

    /// What to call the connection while it is being edited: its name or,
    /// until it has one, its host or its protocol.
    fn shown_name(&self, cx: &App) -> String {
        // The host of a linked machine is its server's, whatever the hidden field says.
        let linked = self.linked_proxmox_server().is_some() || self.linked_nas_server().is_some();
        let host = (!linked).then_some(&self.host);
        [Some(&self.name), host]
            .into_iter()
            .flatten()
            .map(|input| self.text(input, cx))
            .find(|s| !s.is_empty())
            .unwrap_or_else(|| self.kind.label().to_string())
    }

    /// Host, and the port that goes with it.
    fn host_port_row(&self) -> Div {
        div()
            .flex()
            .gap(px(12.))
            .child(div().flex_1().min_w_0().child(field("Host", self.host.clone())))
            .child(
                div()
                    .flex_none()
                    .w(px(96.))
                    .child(field(tr!("Port"), self.port.clone())),
            )
    }

    /// An untrusted certificate `(host, key id, fingerprint, changed)` of the
    /// server's API, with the button to trust it.
    fn cert_card(
        &self,
        id: &'static str,
        (_, key_id, fp, changed): &(String, String, String, bool),
        on_trust: impl Fn(&mut Self, &mut Window, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) -> Div {
        let t = theme();
        let tone = if *changed { t.ansi[1] } else { t.ansi[3] };
        let title = match (self.kind, *changed) {
            (KindTag::Unraid, true) => tr!("The Unraid server certificate has changed"),
            (KindTag::Unraid, false) => tr!("Untrusted Unraid certificate"),
            (KindTag::TrueNas, true) => tr!("The TrueNAS server certificate has changed"),
            (KindTag::TrueNas, false) => tr!("Untrusted TrueNAS certificate"),
            (_, true) => tr!("The Proxmox server certificate has changed"),
            (_, false) => tr!("Untrusted Proxmox certificate"),
        };
        div()
            .p(px(12.))
            .rounded(px(8.))
            .bg(to_hsla(t.background))
            .border_1()
            .border_color(to_hsla(tone).opacity(0.5))
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .text_size(px(13.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .text_color(crate::theme::tone_text(tone, t))
                    .child(title),
            )
            .child(note(if *changed {
                tr!(
                    "Server {id} presented a different TLS certificate. Only trust it if you regenerated it.",
                    id = key_id
                )
            } else {
                tr!(
                    "Server {id} uses a self-signed certificate. Verify its SHA-256 fingerprint before trusting it.",
                    id = key_id
                )
            }))
            .child(
                div()
                    .font_family(crate::theme::mono_font())
                    .text_size(px(11.))
                    .text_color(to_hsla(t.foreground))
                    .child(fp.clone()),
            )
            .child(
                div().flex().child(
                    crate::ui::btn(
                        id,
                        tr!("Trust certificate"),
                        if *changed {
                            crate::ui::ButtonKind::Danger
                        } else {
                            crate::ui::ButtonKind::Primary
                        },
                    )
                    .on_click(cx.listener(move |ed, _, window, cx| on_trust(ed, window, cx))),
                ),
            )
    }

    fn render_kind_fields(&self, cx: &mut Context<Self>) -> Div {
        let col = div().flex().flex_col().gap(FIELD_GAP);
        match self.kind {
            KindTag::Local => {
                let cur_shell = self.shell.read(cx).text().trim().to_string();
                let mut shell_chips = div().flex().flex_wrap().gap(px(6.)).child(
                    crate::ui::chip("shell-default", tr!("Default"), cur_shell.is_empty()).on_click(cx.listener(
                        |ed, _, _, cx| {
                            ed.shell.update(cx, |i, cx| {
                                i.set_text("");
                                cx.notify();
                            });
                            cx.notify();
                        },
                    )),
                );
                for (i, path) in self.shells.iter().enumerate() {
                    let label = shell_chip_label(path, &self.shells);
                    let short = shell_short_name(path);
                    let path_c = path.clone();
                    shell_chips =
                        shell_chips.child(crate::ui::chip(("shell-opt", i), label, cur_shell == *path).on_click(
                            cx.listener(move |ed, _, _, cx| {
                                ed.shell.update(cx, |inp, cx| {
                                    inp.set_text(path_c.clone());
                                    cx.notify();
                                });
                                let cur_name = ed.name.read(cx).text().trim().to_string();
                                if is_auto_local_name(&cur_name, &ed.shells) {
                                    ed.name.update(cx, |inp, cx| {
                                        inp.set_text(short.clone());
                                        cx.notify();
                                    });
                                }
                                cx.notify();
                            }),
                        ));
                }
                col.child(preset_field("Shell", &self.shell, shell_chips))
                    .child(field(
                        tr!("Starting folder"),
                        with_button(
                            &self.cwd,
                            field_btn("pick-cwd", tr!("Choose…"), crate::ui::ButtonKind::Secondary)
                                .on_click(cx.listener(|ed, _, _, cx| ed.pick_cwd(cx))),
                        ),
                    ))
                    .child(field(tr!("Arguments"), self.args.clone()))
                    .child(field(tr!("Environment variables"), self.env.clone()))
            }
            KindTag::Ssh => {
                let auth_row = AuthMethod::ALL
                    .iter()
                    .fold(div().flex().flex_wrap().gap(px(6.)), |d, &m| {
                        d.child(
                            crate::ui::chip(
                                SharedString::from(format!("auth-{}", m.label())),
                                m.label(),
                                self.auth == m,
                            )
                            .on_click(cx.listener(move |ed, _, _, cx| {
                                ed.auth = m;
                                cx.notify();
                            })),
                        )
                    });
                let show_key = matches!(self.auth, AuthMethod::Auto | AuthMethod::Key);
                let show_pw = matches!(self.auth, AuthMethod::Auto | AuthMethod::Password);
                let cur_ssh_shell = self.ssh_shell.read(cx).text().trim().to_string();
                let mut ssh_shell_chips = div().flex().flex_wrap().gap(px(6.)).child(
                    crate::ui::chip("ssh-sh-default", tr!("Default"), cur_ssh_shell.is_empty()).on_click(cx.listener(
                        |ed, _, _, cx| {
                            ed.ssh_shell.update(cx, |i, cx| {
                                i.set_text("");
                                cx.notify();
                            });
                            cx.notify();
                        },
                    )),
                );
                for sh in ["zsh", "bash", "sh", "fish"] {
                    ssh_shell_chips = ssh_shell_chips.child(
                        crate::ui::chip(SharedString::from(format!("ssh-sh-{sh}")), sh, cur_ssh_shell == sh).on_click(
                            cx.listener(move |ed, _, _, cx| {
                                ed.ssh_shell.update(cx, |i, cx| {
                                    i.set_text(sh);
                                    cx.notify();
                                });
                                cx.notify();
                            }),
                        ),
                    );
                }
                col.child(self.host_port_row())
                    .child(field(tr!("User"), self.user.clone()))
                    .child(preset_field("Shell", &self.ssh_shell, ssh_shell_chips))
                    .child(field(tr!("Authentication"), auth_row))
                    .when(show_key, |d| {
                        d.child(field(
                            tr!("Private key"),
                            with_button(
                                &self.identity,
                                field_btn("pick-key", tr!("Choose…"), crate::ui::ButtonKind::Secondary)
                                    .on_click(cx.listener(|ed, _, _, cx| ed.pick_key(cx))),
                            ),
                        ))
                    })
                    .when(show_pw, |d| {
                        d.child(
                            checkbox(
                                "save-pw",
                                self.save_password,
                                tr!("Save the password in the macOS Keychain"),
                            )
                            .on_click(cx.listener(|ed, _, _, cx| {
                                ed.save_password = !ed.save_password;
                                cx.notify();
                            })),
                        )
                    })
            }
            KindTag::Vnc | KindTag::Rdp => {
                let rdp = self.kind == KindTag::Rdp;
                let user_label = if rdp {
                    tr!("User")
                } else {
                    tr!("macOS user (empty = VNC password)")
                };
                col.child(self.host_port_row())
                    .child(field(user_label, self.user.clone()))
                    .when(rdp, |d| d.child(field(tr!("Domain"), self.domain.clone())))
                    .child(
                        checkbox(
                            "save-pw-remote",
                            self.save_password,
                            tr!("Save the password in the macOS Keychain"),
                        )
                        .on_click(cx.listener(|ed, _, _, cx| {
                            ed.save_password = !ed.save_password;
                            cx.notify();
                        })),
                    )
                    .child(note(if rdp {
                        tr!("Resolution, clipboard, sound and more in the sections on the left.")
                    } else {
                        tr!("For another Mac: turn on “Screen Sharing” and enter your macOS user.")
                    }))
            }
            KindTag::Telnet => col.child(self.host_port_row()),
            KindTag::Proxmox => {
                use crate::proxmox::{ConsoleKind, ProxmoxAuth, ProxmoxMode, ResourceKind};
                let mode_row = ProxmoxMode::ALL
                    .iter()
                    .copied()
                    .fold(div().flex().flex_wrap().gap(px(6.)), |d, m| {
                        d.child(
                            crate::ui::chip(
                                SharedString::from(format!("pve-mode-{}", m.label())),
                                m.label(),
                                self.proxmox_mode == m,
                            )
                            .on_click(cx.listener(move |ed, _, _, cx| {
                                if ed.proxmox_mode != m
                                    && let Some(why) = ed.must_stay_server()
                                {
                                    ed.error = Some(why);
                                    cx.notify();
                                    return;
                                }
                                ed.proxmox_mode = m;
                                if m == ProxmoxMode::Machine
                                    && ed.proxmox_server_id.is_none()
                                    && ed.host.read(cx).text().trim().is_empty()
                                    && let Some(first) = ed.proxmox_servers.first()
                                {
                                    ed.proxmox_server_id = Some(first.id.clone());
                                }
                                ed.error = None;
                                ed.proxmox_test = None;
                                ed.update_port_placeholder(cx);
                                cx.notify();
                            })),
                        )
                    });
                let mode_hint = match self.proxmox_mode {
                    ProxmoxMode::Server => tr!(
                        "Opens a live dashboard listing running and stopped machines, lets you start them and auto-detects cluster vs standalone."
                    ),
                    ProxmoxMode::Machine => tr!(
                        "Connects directly to one VM, LXC container, or node shell and adapts automatically to its video/serial hardware."
                    ),
                };

                let is_server_mode = self.proxmox_mode == ProxmoxMode::Server;
                let linked_server = if !is_server_mode {
                    self.proxmox_server_id
                        .as_deref()
                        .and_then(|sid| self.proxmox_servers.iter().find(|s| s.id == sid))
                } else {
                    None
                };

                let auth_row = ProxmoxAuth::ALL
                    .iter()
                    .copied()
                    .fold(div().flex().flex_wrap().gap(px(6.)), |d, m| {
                        d.child(
                            crate::ui::chip(
                                SharedString::from(format!("pve-auth-{}", m.label())),
                                m.label(),
                                self.proxmox_auth == m,
                            )
                            .on_click(cx.listener(move |ed, _, _, cx| {
                                ed.proxmox_auth = m;
                                ed.error = None;
                                ed.proxmox_test = None;
                                ed.update_port_placeholder(cx);
                                cx.notify();
                            })),
                        )
                    });

                let user_label = match self.proxmox_auth {
                    ProxmoxAuth::ApiToken => tr!("API token ID"),
                    ProxmoxAuth::Password => tr!("User"),
                };
                let secret_label = match self.proxmox_auth {
                    ProxmoxAuth::ApiToken => tr!("Token secret"),
                    ProxmoxAuth::Password => tr!("Password"),
                };
                let auth_hint = match self.proxmox_auth {
                    ProxmoxAuth::ApiToken => tr!(
                        "Format: user@realm!tokenid (e.g. root@pam!cefiro-terminal). Needs VM.Console / Sys.Console (plus VM.Audit for auto-detect & VM.PowerMgmt to start VMs)."
                    ),
                    ProxmoxAuth::Password => {
                        tr!("Supports 2FA (TOTP) when connecting. API tokens are recommended for instant login.")
                    }
                };

                let mut c = col.child(field_hint(tr!("Connection mode"), mode_row, mode_hint));

                if !is_server_mode && !self.proxmox_servers.is_empty() {
                    let mut srv_chips = div().flex().flex_wrap().gap(px(6.));
                    for (i, srv) in self.proxmox_servers.iter().enumerate() {
                        let sid = srv.id.clone();
                        let on = self.proxmox_server_id.as_deref() == Some(sid.as_str());
                        srv_chips =
                            srv_chips.child(crate::ui::chip(("pve-srv-pick", i), srv.name.clone(), on).on_click(
                                cx.listener(move |ed, _, _, cx| {
                                    ed.proxmox_server_id = Some(sid.clone());
                                    ed.proxmox_detected_probe = None;
                                    ed.error = None;
                                    cx.notify();
                                }),
                            ));
                    }
                    srv_chips = srv_chips.child(
                        crate::ui::chip(
                            "pve-srv-direct",
                            tr!("Direct connection"),
                            self.proxmox_server_id.is_none(),
                        )
                        .on_click(cx.listener(|ed, _, _, cx| {
                            ed.proxmox_server_id = None;
                            ed.proxmox_detected_probe = None;
                            ed.error = None;
                            ed.update_port_placeholder(cx);
                            cx.notify();
                        })),
                    );
                    c = c.child(field(tr!("Server / Cluster"), srv_chips));
                }

                if let Some(srv) = linked_server {
                    c = c.child(linked_server_note(srv));
                } else {
                    c = c
                        .child(self.host_port_row())
                        .children(self.render_proxmox_nodes(cx))
                        .child(field(tr!("Authentication"), auth_row))
                        .child(field_hint(user_label, self.user.clone(), auth_hint))
                        .child(field(secret_label, self.api_secret.clone()))
                        .child(
                            checkbox("save-pw-proxmox", self.save_password, tr!("Save in the macOS Keychain"))
                                .on_click(cx.listener(|ed, _, _, cx| {
                                    ed.save_password = !ed.save_password;
                                    ed.update_port_placeholder(cx);
                                    cx.notify();
                                })),
                        );
                }

                if is_server_mode {
                    let test = self.current_test(&self.proxmox_test, cx);
                    let testing = test.is_some_and(|st| st.testing);
                    c = c.child(crate::ui::divider()).child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.))
                            .child(
                                note(tr!("Verify connection and detect cluster vs standalone topology."))
                                    .flex_1()
                                    .min_w_0(),
                            )
                            .child(
                                crate::ui::btn(
                                    "pve-test-conn",
                                    if testing {
                                        tr!("Testing…")
                                    } else {
                                        tr!("Test and detect")
                                    },
                                    crate::ui::ButtonKind::Secondary,
                                )
                                .when(testing, crate::ui::disabled)
                                .on_click(cx.listener(move |ed, _, window, cx| {
                                    if !testing {
                                        ed.test_proxmox_connection(window, cx);
                                    }
                                })),
                            ),
                    );
                    if let Some(st) = test {
                        if let Some(cert) = &st.untrusted_cert {
                            c = c.child(self.cert_card(
                                "pve-test-trust",
                                cert,
                                |ed, window, cx| ed.trust_proxmox_test_cert_and_retry(window, cx),
                                cx,
                            ));
                        } else if let Some(summary) = &st.summary {
                            c = c.child(test_answer(summary, st.detail.clone()));
                        }
                    }
                    return c;
                }

                // Machine mode fields
                let res_row = ResourceKind::ALL
                    .iter()
                    .copied()
                    .fold(div().flex().flex_wrap().gap(px(6.)), |d, r| {
                        d.child(
                            crate::ui::chip(
                                SharedString::from(format!("pve-res-{}", r.label())),
                                r.label(),
                                self.proxmox_resource == r,
                            )
                            .on_click(cx.listener(move |ed, _, _, cx| {
                                ed.proxmox_resource = r;
                                ed.proxmox_detected_probe = None;
                                ed.error = None;
                                cx.notify();
                            })),
                        )
                    });
                let console_row =
                    ConsoleKind::ALL
                        .iter()
                        .copied()
                        .fold(div().flex().flex_wrap().gap(px(6.)), |d, c| {
                            d.child(
                                crate::ui::chip(
                                    SharedString::from(format!("pve-con-{}", c.label())),
                                    c.label(),
                                    self.proxmox_console == c,
                                )
                                .on_click(cx.listener(move |ed, _, _, cx| {
                                    ed.proxmox_console = c;
                                    ed.error = None;
                                    cx.notify();
                                })),
                            )
                        });
                let loading_vms = self.proxmox_picker.as_ref().is_some_and(|p| p.loading);
                let console_hint: String = match (self.proxmox_console, &self.proxmox_detected_probe) {
                    (ConsoleKind::Auto, Some(probe)) if probe.compatible => {
                        let primary = probe
                            .primary
                            .map(crate::proxmox::ResolvedConsole::label)
                            .unwrap_or("noVNC");
                        tr!(
                            "Detected: {} ({}). Opens {}, and adapts if you change the VM's display later.",
                            probe.tag.badge(),
                            probe.detail,
                            primary
                        )
                    }
                    (ConsoleKind::Auto, _) => tr!(
                        "Automatically inspects vga, serial0 and LXC settings on connect and opens noVNC or native Terminal."
                    )
                    .into(),
                    (ConsoleKind::Novnc, _) => tr!(
                        "Graphical console with paced paste (⌘V / ⇧⌘V) and Vision OCR text copy (⌥+drag / ⇧⌘C)."
                    )
                    .into(),
                    (ConsoleKind::Terminal, _) => tr!(
                        "Native terminal via termproxy (works on LXC, Node shell, and QEMU with serial0)."
                    )
                    .into(),
                };
                c.child(crate::ui::divider())
                    .child(field(
                        tr!("Resource"),
                        div()
                            .flex()
                            .flex_wrap()
                            .items_center()
                            .justify_between()
                            .gap(px(8.))
                            .child(res_row)
                            .child(
                                crate::ui::btn(
                                    "pve-load-vms",
                                    tr!("Detect compatible VMs…"),
                                    crate::ui::ButtonKind::Secondary,
                                )
                                .when(loading_vms, crate::ui::disabled)
                                .on_click(cx.listener(move |ed, _, window, cx| {
                                    if !loading_vms {
                                        ed.open_proxmox_picker(window, cx);
                                    }
                                })),
                            ),
                    ))
                    .child(
                        div()
                            .flex()
                            .gap(px(12.))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .child(field(tr!("Node"), self.proxmox_node.clone())),
                            )
                            .when(self.proxmox_resource != ResourceKind::Node, |d| {
                                d.child(
                                    div()
                                        .flex_none()
                                        .w(px(96.))
                                        .child(field("VMID", self.proxmox_vmid.clone())),
                                )
                            }),
                    )
                    .child(field_hint(tr!("Console"), console_row, console_hint))
                    .when(self.proxmox_resource != ResourceKind::Node, |d| {
                        d.child(
                            checkbox(
                                "pve-auto-start",
                                self.proxmox_auto_start,
                                tr!("Start automatically if stopped when connecting"),
                            )
                            .on_click(cx.listener(|ed, _, _, cx| {
                                ed.proxmox_auto_start = !ed.proxmox_auto_start;
                                cx.notify();
                            })),
                        )
                    })
            }
            KindTag::TrueNas | KindTag::Unraid => self.render_nas_fields(col, cx),
            KindTag::Serial => {
                let typed = self.device.read(cx).text();
                let devs = self
                    .devices
                    .iter()
                    .enumerate()
                    .fold(div().flex().flex_wrap().gap(px(6.)), |d, (i, dev)| {
                        let dev = dev.clone();
                        let input = self.device.clone();
                        let tip = format!("{}\n{}", dev.path, dev.description());
                        d.child(
                            crate::ui::chip(("dev", i), dev.label(), dev.path == typed)
                                .tooltip(crate::ui::tooltip(tip))
                                .on_click(cx.listener(move |ed, _, _, cx| {
                                    ed.serial.usb = dev.identity();
                                    ed.serial_usb_path = dev.path.clone();
                                    input.update(cx, |i, cx| {
                                        i.set_text(dev.path.clone());
                                        cx.notify();
                                    })
                                })),
                        )
                    })
                    .child(
                        crate::ui::icon_btn("dev-refresh", "refresh", 28., false)
                            .tooltip(crate::ui::tooltip(tr!("Look for serial ports again")))
                            .on_click(cx.listener(|ed, _, _, cx| {
                                ed.devices = crate::serial::devices();
                                cx.notify();
                            })),
                    );
                let bauds = BAUDS.iter().fold(div().flex().flex_wrap().gap(px(6.)), |d, &b| {
                    let input = self.baud.clone();
                    let current = self.baud.read(cx).text() == b.to_string()
                        || (self.baud.read(cx).text().is_empty() && b == 115_200);
                    d.child(
                        crate::ui::chip(("baud", b as usize), b.to_string(), current).on_click(cx.listener(
                            move |_, _, _, cx| {
                                input.update(cx, |i, cx| {
                                    i.set_text(b.to_string());
                                    cx.notify();
                                })
                            },
                        )),
                    )
                });
                let none_found = self.devices.is_empty();
                let devs = devs
                    .items_center()
                    .when(none_found, |d| d.child(note(tr!("No serial port found"))));
                col.child(preset_field(tr!("Device"), &self.device, devs))
                    .child(preset_field(tr!("Baud rate"), &self.baud, bauds))
            }
        }
    }

    fn gateway_for(&self, group: Option<&str>) -> Option<crate::gateway::Gateway> {
        Store {
            groups: self.groups.clone(),
            gateways: self.gateways.clone(),
            ..Default::default()
        }
        .gateway_chain(group)
    }

    /// The Proxmox server/cluster a machine takes its host, credentials and
    /// gateway from.
    fn linked_proxmox_server(&self) -> Option<&Profile> {
        if self.kind != KindTag::Proxmox || self.proxmox_mode != crate::proxmox::ProxmoxMode::Machine {
            return None;
        }
        let sid = self.proxmox_server_id.as_deref()?;
        self.proxmox_servers.iter().find(|s| s.id == sid)
    }

    /// The gateway it goes out through, as `Store::launch` resolves it: the
    /// one above its location or, for a machine linked to a Proxmox server,
    /// the one above the server.
    fn exit_gateway(&self) -> Option<crate::gateway::Gateway> {
        self.gateway_for(self.group.as_deref()).or_else(|| {
            self.linked_proxmox_server()
                .or_else(|| self.linked_nas_server())
                .and_then(|srv| self.gateway_for(srv.group.as_deref()))
        })
    }

    /// The API the form points at now: the linked server's, or its own host
    /// and port (`None` while the port isn't valid).
    fn api_endpoint(&self, cx: &App) -> Option<ApiEndpoint> {
        let linked = self.linked_proxmox_server().or_else(|| self.linked_nas_server());
        let (host, port) = match linked.map(|srv| &srv.kind) {
            Some(
                ProfileKind::Proxmox { host, port, .. }
                | ProfileKind::TrueNas { host, port, .. }
                | ProfileKind::Unraid { host, port, .. },
            ) => (host.clone(), *port),
            _ => {
                let default = if matches!(self.kind, KindTag::TrueNas | KindTag::Unraid) {
                    crate::nas::DEFAULT_PORT
                } else {
                    crate::proxmox::DEFAULT_PORT
                };
                let port = parse_port(&self.text(&self.port, cx), default).ok()?;
                let host = self.text(&self.host, cx);
                let host = if matches!(self.kind, KindTag::TrueNas | KindTag::Unraid) {
                    check_host(&host, false).ok()?
                } else {
                    host
                };
                (host, port)
            }
        };
        Some(ApiEndpoint {
            host,
            port,
            gateway: self.exit_gateway(),
        })
    }

    /// The failover nodes that go with what the form says now.
    fn proxmox_nodes(&self, cx: &App) -> &[String] {
        if self.proxmox_fallbacks.is_empty() {
            return &[];
        }
        learned_nodes(
            &self.proxmox_fallbacks,
            self.proxmox_learned_from.as_ref(),
            self.api_endpoint(cx).as_ref(),
        )
    }

    /// Take the `nodes` that the cluster at `from` listed, if the form still
    /// points there and has its own settings.
    fn learn_proxmox_nodes(&mut self, nodes: Vec<String>, from: ApiEndpoint, cx: &App) {
        let current = self.api_endpoint(cx).is_some_and(|now| now.same(&from));
        if current && !nodes.is_empty() && self.linked_proxmox_server().is_none() {
            self.proxmox_fallbacks = nodes;
            self.proxmox_learned_from = Some(from);
        }
    }

    /// What the form would sign in to the API with now (see
    /// [`api_credentials`]): the linked server's, or its own.
    fn api_credentials(&self, cx: &App) -> crate::draft::Baseline {
        let linked = self.linked_proxmox_server().or_else(|| self.linked_nas_server());
        let (auth, user, save_password): (String, &str, bool) = match linked.map(|srv| &srv.kind) {
            Some(ProfileKind::Proxmox {
                auth,
                user,
                save_password,
                ..
            }) => (format!("{auth:?}"), user, *save_password),
            Some(ProfileKind::TrueNas {
                auth,
                user,
                save_password,
                ..
            }) => (format!("{auth:?}"), user, *save_password),
            Some(ProfileKind::Unraid { save_password, .. }) => ("Unraid".to_string(), "", *save_password),
            _ => {
                let auth = if self.kind == KindTag::Unraid {
                    "Unraid".to_string()
                } else if self.kind == KindTag::TrueNas {
                    format!("{:?}", self.nas_auth)
                } else {
                    format!("{:?}", self.proxmox_auth)
                };
                let saved = self.api_has_saved_secret(cx).then_some(self.id.as_str());
                return api_credentials(
                    &auth,
                    &self.text(&self.user, cx),
                    &self.text(&self.api_secret, cx),
                    saved,
                );
            }
        };
        let saved = linked.filter(|_| save_password).map(|srv| srv.id.as_str());
        api_credentials(&auth, user, "", saved)
    }

    /// `test`, unless the form points somewhere else, or would sign in with
    /// something else, since.
    fn current_test<'a>(&self, test: &'a Option<ApiTestState>, cx: &App) -> Option<&'a ApiTestState> {
        let test = test.as_ref()?;
        (self.api_endpoint(cx).is_some_and(|now| now.same(&test.endpoint))
            && self.api_credentials(cx) == test.credentials)
            .then_some(test)
    }

    /// The API test of a Proxmox, TrueNAS or Unraid profile, while it stands for the form.
    fn api_test(&self, cx: &App) -> Option<&ApiTestState> {
        match self.kind {
            KindTag::Proxmox => self.current_test(&self.proxmox_test, cx),
            KindTag::TrueNas | KindTag::Unraid => self.current_test(&self.nas_test, cx),
            _ => None,
        }
    }

    /// What the API test of a machine profile found, pinned above the footer
    /// like the report of the other protocols. A server profile shows it in
    /// General, under its own button.
    fn render_api_test(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let nas = matches!(self.kind, KindTag::TrueNas | KindTag::Unraid);
        let machine = if nas {
            self.nas_mode == crate::nas::NasMode::Machine
        } else {
            self.proxmox_mode == crate::proxmox::ProxmoxMode::Machine
        };
        let st = self.api_test(cx).filter(|_| machine)?;
        let t = theme();
        let (body, tone) = if st.testing {
            let waiting = div()
                .min_h(px(28.))
                .flex()
                .items_center()
                .child(note(tr!("Testing the connection…")));
            (waiting, t.muted)
        } else if let Some(cert) = &st.untrusted_cert {
            let card = self.cert_card(
                "api-test-trust",
                cert,
                move |ed, window, cx| {
                    if nas {
                        ed.trust_nas_test_cert_and_retry(window, cx)
                    } else {
                        ed.trust_proxmox_test_cert_and_retry(window, cx)
                    }
                },
                cx,
            );
            (card, if cert.3 { t.ansi[1] } else { t.ansi[3] })
        } else {
            (test_answer(st.summary.as_deref()?, st.detail.clone()), t.ansi[2])
        };
        let close = crate::ui::btn("api-test-close", tr!("Close"), crate::ui::ButtonKind::Ghost).on_click(cx.listener(
            |ed, _, _, cx| {
                ed.proxmox_test = None;
                ed.nas_test = None;
                cx.notify();
            },
        ));
        Some(
            div()
                .id("api-test")
                .flex_none()
                .max_h(px(220.))
                .overflow_y_scroll()
                .flex()
                .items_start()
                .gap(px(12.))
                .px(px(SHEET_X))
                .py(px(8.))
                .border_t_1()
                .border_color(to_hsla(tone).opacity(0.3))
                .bg(to_hsla(tone).opacity(0.06))
                .child(div().flex_1().min_w_0().child(body))
                // A sign-in on its way is waited for, as in a server profile.
                .when(!st.testing, |d| d.child(close)),
        )
    }

    /// The failover nodes of a Proxmox cluster, each with a way to forget it.
    fn render_proxmox_nodes(&self, cx: &mut Context<Self>) -> Option<Div> {
        let nodes = self.proxmox_nodes(cx).to_vec();
        if nodes.is_empty() {
            return None;
        }
        let t = theme();
        let chips = nodes
            .into_iter()
            .enumerate()
            .fold(div().flex().flex_wrap().gap(px(6.)), |d, (i, node)| {
                let gone = node.clone();
                d.child(
                    div()
                        .h(px(28.))
                        .max_w_full()
                        .pl(px(10.))
                        .pr(px(4.))
                        .flex()
                        .items_center()
                        .gap(px(4.))
                        .rounded(px(6.))
                        .border_1()
                        .border_color(crate::theme::hairline_strong(t))
                        .text_size(px(12.))
                        .child(div().one_line(node))
                        .child(
                            crate::ui::icon_btn(("pve-node-forget", i), "close", 20., false)
                                .tooltip(crate::ui::tooltip(tr!("Forget this node")))
                                .on_click(cx.listener(move |ed, _, _, cx| {
                                    ed.proxmox_fallbacks.retain(|n| *n != gone);
                                    cx.notify();
                                })),
                        ),
                )
            });
        Some(field_hint(
            tr!("Failover nodes"),
            chips,
            tr!("Learned from this cluster. If the host doesn't answer, they are tried with the same credentials."),
        ))
    }

    #[allow(clippy::type_complexity)]
    fn resolve_proxmox_api_params(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<(
        String,
        u16,
        Vec<String>,
        crate::proxmox::ProxmoxAuth,
        String,
        String,
        Option<String>,
        Option<crate::gateway::Gateway>,
    )> {
        if let Some(srv) = self.linked_proxmox_server()
            && let ProfileKind::Proxmox {
                host,
                port,
                fallback_hosts,
                auth,
                user,
                save_password,
                ..
            } = &srv.kind
        {
            return Some((
                host.clone(),
                *port,
                fallback_hosts.clone(),
                *auth,
                user.clone(),
                String::new(),
                save_password.then(|| srv.id.clone()),
                self.exit_gateway(),
            ));
        }

        let host = self.text(&self.host, cx);
        if host.is_empty() {
            self.host.read(cx).focus(window);
            return None;
        }
        let Ok(port) = parse_port(&self.text(&self.port, cx), crate::proxmox::DEFAULT_PORT) else {
            self.port.read(cx).focus(window);
            return None;
        };
        let user = self.text(&self.user, cx);
        if user.is_empty() {
            self.user.read(cx).focus(window);
            return None;
        }
        let typed_secret = self.text(&self.api_secret, cx);
        if typed_secret.is_empty() && !self.api_has_saved_secret(cx) {
            self.api_secret.read(cx).focus(window);
            return None;
        }
        let keychain_id = self.api_has_saved_secret(cx).then(|| self.id.clone());
        Some((
            host,
            port,
            self.proxmox_nodes(cx).to_vec(),
            self.proxmox_auth,
            user,
            typed_secret,
            keychain_id,
            self.exit_gateway(),
        ))
    }

    fn validate_proxmox_inputs(&mut self, window: &mut Window, cx: &mut Context<Self>) -> bool {
        if self.proxmox_mode == crate::proxmox::ProxmoxMode::Machine
            && let Some(sid) = self.proxmox_server_id.as_deref()
            && self.proxmox_servers.iter().any(|s| s.id == sid)
        {
            return true;
        }
        if self.text(&self.host, cx).is_empty() {
            self.error = Some(tr!("The host is missing.").into());
            self.host.read(cx).focus(window);
            cx.notify();
            return false;
        }
        if let Err(e) = parse_port(&self.text(&self.port, cx), crate::proxmox::DEFAULT_PORT) {
            self.error = Some(e);
            self.port.read(cx).focus(window);
            cx.notify();
            return false;
        }
        if self.text(&self.user, cx).is_empty() {
            self.error = Some(tr!("The Proxmox user or API token ID is missing.").into());
            self.user.read(cx).focus(window);
            cx.notify();
            return false;
        }
        if self.text(&self.api_secret, cx).is_empty() && !self.api_has_saved_secret(cx) {
            self.error = Some(tr!("Enter the API token secret or password to load VMs.").into());
            self.api_secret.read(cx).focus(window);
            cx.notify();
            return false;
        }
        true
    }

    fn test_proxmox_connection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.validate_proxmox_inputs(window, cx) {
            return;
        }
        let Some((host, port, fallbacks, auth, user, typed_secret, keychain_id, gw)) =
            self.resolve_proxmox_api_params(window, cx)
        else {
            return;
        };
        let endpoint = ApiEndpoint {
            host: host.clone(),
            port,
            gateway: gw.clone(),
        };
        self.error = None;
        self.proxmox_req_seq = self.proxmox_req_seq.wrapping_add(1);
        let req_id = self.proxmox_req_seq;
        self.proxmox_test = Some(ApiTestState {
            request_id: req_id,
            endpoint: endpoint.clone(),
            credentials: self.api_credentials(cx),
            testing: true,
            summary: None,
            detail: None,
            untrusted_cert: None,
        });
        cx.notify();

        let (tx, rx) = flume::bounded(1);
        crate::ssh::runtime().spawn(async move {
            let secret = if !typed_secret.is_empty() {
                typed_secret
            } else {
                crate::route::saved(
                    keychain_id,
                    crate::profiles::Launch::Proxmox(crate::proxmox::ProxmoxTarget {
                        host: host.clone(),
                        port,
                        auth,
                        user: user.clone(),
                        gateway: gw.clone(),
                        fallback_hosts: fallbacks.clone(),
                        ..Default::default()
                    }),
                )
                .await
                .unwrap_or_default()
            };
            if secret.is_empty() {
                let _ = tx.send(Err(crate::proxmox::ListError::Other(
                    tr!("Enter the API token secret or password to load VMs.").into(),
                )));
                return;
            }
            let res = crate::proxmox::discover_cluster(
                &host,
                port,
                &fallbacks,
                auth,
                &user,
                &secret,
                gw.as_ref(),
                false,
                None,
            )
            .await;
            let _ = tx.send(res);
        });

        cx.spawn_in(window, async move |ed, cx| {
            let Ok(res) = rx.recv_async().await else { return };
            let _ = ed.update(cx, |ed, cx| {
                if ed.proxmox_test.as_ref().is_none_or(|st| st.request_id != req_id) {
                    return;
                }
                // It says nothing about a form that changed meanwhile.
                if ed.current_test(&ed.proxmox_test, cx).is_none() {
                    ed.proxmox_test = None;
                    cx.notify();
                    return;
                }
                if let Ok(snap) = &res {
                    ed.learn_proxmox_nodes(snap.fallback_hosts.clone(), endpoint, cx);
                }
                let Some(st) = &mut ed.proxmox_test else { return };
                st.testing = false;
                match res {
                    Ok(snap) => {
                        let guests: Vec<_> = snap
                            .resources
                            .iter()
                            .filter(|r| r.resource != crate::proxmox::ResourceKind::Node && !r.template)
                            .collect();
                        let running = guests.iter().filter(|r| r.status == "running").count();
                        let stopped = guests.len().saturating_sub(running);
                        let (summary, detail) = match &snap.topology {
                            crate::proxmox::ClusterTopology::Standalone { node, .. } => (
                                tr!("Standalone server detected: “{node}”", node = node),
                                tr!(
                                    "{total} machines ({running} running, {stopped} stopped)",
                                    total = guests.len(),
                                    running = running,
                                    stopped = stopped
                                ),
                            ),
                            crate::proxmox::ClusterTopology::Cluster { name, quorate, nodes } => {
                                let online = nodes.iter().filter(|n| n.online).count();
                                let cname = name.as_deref().unwrap_or("Proxmox");
                                let q = match quorate {
                                    Some(true) => tr!("Quorum OK"),
                                    Some(false) => tr!("No quorum"),
                                    None => "",
                                };
                                let sum = if q.is_empty() {
                                    tr!(
                                        "Cluster detected: “{cname}” ({online}/{total} nodes)",
                                        cname = cname,
                                        online = online,
                                        total = nodes.len()
                                    )
                                } else {
                                    tr!(
                                        "Cluster detected: “{cname}” ({online}/{total} nodes · {q})",
                                        cname = cname,
                                        online = online,
                                        total = nodes.len(),
                                        q = q
                                    )
                                };
                                (
                                    sum,
                                    tr!(
                                        "{total} machines ({running} running, {stopped} stopped) · failover nodes saved",
                                        total = guests.len(),
                                        running = running,
                                        stopped = stopped
                                    ),
                                )
                            }
                        };
                        st.summary = Some(summary);
                        st.detail = Some(detail);
                        st.untrusted_cert = None;
                        ed.error = None;
                    }
                    Err(crate::proxmox::ListError::UntrustedCert {
                        host,
                        key_id,
                        fingerprint,
                        changed,
                    }) => {
                        st.untrusted_cert = Some((host, key_id, fingerprint, changed));
                        ed.error = None;
                    }
                    Err(crate::proxmox::ListError::Other(msg)|crate::proxmox::ListError::Rejected(msg)) => {
                        ed.proxmox_test = None;
                        ed.error = Some(msg);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn trust_proxmox_test_cert_and_retry(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // The certificate is the one of what was tested, not of what the form
        // says now.
        let Some((at, (host, _, fp, _))) = self
            .current_test(&self.proxmox_test, cx)
            .and_then(|st| Some((st.endpoint.clone(), st.untrusted_cert.clone()?)))
        else {
            self.proxmox_test = None;
            cx.notify();
            return;
        };
        self.proxmox_test = None;
        if let Err(e) = crate::proxmox::trust_host_fingerprint(at.gateway.as_ref(), &host, at.port, &fp) {
            self.error = Some(format!("{e:#}"));
            cx.notify();
            return;
        }
        self.test_proxmox_connection(window, cx);
    }

    fn open_proxmox_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if !self.validate_proxmox_inputs(window, cx) {
            return;
        }
        let Some((host, port, fallbacks, auth, user, typed_secret, keychain_id, gw)) =
            self.resolve_proxmox_api_params(window, cx)
        else {
            return;
        };

        self.error = None;
        self.proxmox_req_seq = self.proxmox_req_seq.wrapping_add(1);
        let req_id = self.proxmox_req_seq;
        let filter = cx.new(|cx| TextInput::new(tr!("Filter"), cx));
        let sub = cx.subscribe_in(&filter, window, |ed, _, ev: &InputEvent, _, cx| match ev {
            InputEvent::Cancel => {
                ed.proxmox_picker = None;
                cx.notify();
            }
            InputEvent::Submit => ed.confirm_proxmox_picker(cx),
            InputEvent::Changed => {
                if let Some(p) = &mut ed.proxmox_picker {
                    let indices = p.filtered_indices(cx);
                    if p.selected.is_none_or(|s| !indices.contains(&s)) {
                        p.selected = indices
                            .iter()
                            .copied()
                            .find(|&i| p.resources.get(i).is_some_and(|r| r.probe.compatible));
                    }
                }
                cx.notify();
            }
            _ => {}
        });
        self.proxmox_picker = Some(ProxmoxPicker {
            request_id: req_id,
            host: host.clone(),
            port,
            fallback_hosts: fallbacks.clone(),
            auth,
            user: user.clone(),
            keychain_id: keychain_id.clone(),
            gateway: gw.clone(),
            loading: true,
            topology: None,
            resources: Vec::new(),
            show_incompatible: false,
            selected: None,
            filter,
            untrusted_cert: None,
            error: None,
            _sub: sub,
        });
        cx.notify();
        self.fetch_proxmox_resources(
            req_id,
            host,
            port,
            fallbacks,
            auth,
            user,
            typed_secret,
            keychain_id,
            gw,
            window,
            cx,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn fetch_proxmox_resources(
        &mut self,
        req_id: u64,
        host: String,
        port: u16,
        fallback_hosts: Vec<String>,
        auth: crate::proxmox::ProxmoxAuth,
        user: String,
        typed_secret: String,
        keychain_id: Option<String>,
        gw: Option<crate::gateway::Gateway>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let (tx, rx) = flume::bounded(1);
        crate::ssh::runtime().spawn(async move {
            let secret = if !typed_secret.is_empty() {
                typed_secret
            } else {
                crate::route::saved(
                    keychain_id,
                    crate::profiles::Launch::Proxmox(crate::proxmox::ProxmoxTarget {
                        host: host.clone(),
                        port,
                        auth,
                        user: user.clone(),
                        gateway: gw.clone(),
                        fallback_hosts: fallback_hosts.clone(),
                        ..Default::default()
                    }),
                )
                .await
                .unwrap_or_default()
            };
            if secret.is_empty() {
                let _ = tx.send(Err(crate::proxmox::ListError::Other(
                    tr!("Enter the API token secret or password to load VMs.").into(),
                )));
                return;
            }
            let res = crate::proxmox::discover_cluster(
                &host,
                port,
                &fallback_hosts,
                auth,
                &user,
                &secret,
                gw.as_ref(),
                true,
                None,
            )
            .await;
            let _ = tx.send(res);
        });
        cx.spawn_in(window, async move |ed, cx| {
            let Ok(res) = rx.recv_async().await else { return };
            let _ = ed.update_in(cx, |ed, window, cx| {
                let Some(p) = &mut ed.proxmox_picker else { return };
                if p.request_id != req_id {
                    return;
                }
                p.loading = false;
                match res {
                    Ok(snap) => {
                        p.untrusted_cert = None;
                        p.error = None;
                        p.topology = Some(snap.topology);
                        let from = ApiEndpoint {
                            host: p.host.clone(),
                            port: p.port,
                            gateway: p.gateway.clone(),
                        };
                        p.selected = snap.resources.iter().position(|r| r.probe.compatible);
                        p.resources = snap.resources;
                        p.filter.read(cx).focus(window);
                        ed.learn_proxmox_nodes(snap.fallback_hosts, from, cx);
                    }
                    Err(crate::proxmox::ListError::UntrustedCert {
                        host,
                        key_id,
                        fingerprint,
                        changed,
                    }) => {
                        p.error = None;
                        p.untrusted_cert = Some((host, key_id, fingerprint, changed));
                    }
                    Err(crate::proxmox::ListError::Other(msg) | crate::proxmox::ListError::Rejected(msg)) => {
                        p.untrusted_cert = None;
                        p.error = Some(msg);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn trust_proxmox_cert_and_retry(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(p) = &mut self.proxmox_picker else { return };
        if p.loading {
            return;
        }
        let Some((trust_host, _, fp, _)) = p.untrusted_cert.take() else {
            return;
        };
        let gw = p.gateway.clone();
        let port = p.port;
        if let Err(e) = crate::proxmox::trust_host_fingerprint(gw.as_ref(), &trust_host, port, &fp) {
            p.error = Some(format!("{e:#}"));
            cx.notify();
            return;
        }
        self.proxmox_req_seq = self.proxmox_req_seq.wrapping_add(1);
        let req_id = self.proxmox_req_seq;
        p.request_id = req_id;
        p.loading = true;
        p.error = None;
        let host = p.host.clone();
        let fallbacks = p.fallback_hosts.clone();
        let auth = p.auth;
        let user = p.user.clone();
        let keychain_id = p.keychain_id.clone();
        let typed_secret = if self.proxmox_server_id.is_none() {
            self.text(&self.api_secret, cx)
        } else {
            String::new()
        };
        cx.notify();
        self.fetch_proxmox_resources(
            req_id,
            host,
            port,
            fallbacks,
            auth,
            user,
            typed_secret,
            keychain_id,
            gw,
            window,
            cx,
        );
    }

    fn apply_proxmox_resource(&mut self, r: crate::proxmox::ProxmoxResource, cx: &mut Context<Self>) {
        if !r.probe.compatible {
            return;
        }
        self.proxmox_resource = r.resource;
        self.proxmox_detected_probe = Some(r.probe);
        self.proxmox_node.update(cx, |i, cx| {
            i.set_text(r.node.clone());
            cx.notify();
        });
        self.proxmox_vmid.update(cx, |i, cx| {
            i.set_text(r.vmid.map(|id| id.to_string()).unwrap_or_default());
            cx.notify();
        });
        let cur_name = self.name.read(cx).text().trim().to_string();
        let auto_ok = cur_name.is_empty() || self.proxmox_auto_name.as_deref() == Some(cur_name.as_str());
        if auto_ok && !r.name.trim().is_empty() {
            self.name.update(cx, |i, cx| {
                i.set_text(r.name.clone());
                cx.notify();
            });
            self.proxmox_auto_name = Some(r.name);
        }
        self.error = None;
        self.proxmox_picker = None;
        cx.notify();
    }

    fn confirm_proxmox_picker(&mut self, cx: &mut Context<Self>) {
        let picked = self.proxmox_picker.as_ref().and_then(|p| {
            if p.loading || p.untrusted_cert.is_some() {
                return None;
            }
            let visible = p.filtered_indices(cx);
            let idx = p.selected.filter(|s| visible.contains(s)).or_else(|| {
                visible
                    .iter()
                    .copied()
                    .find(|&i| p.resources.get(i).is_some_and(|r| r.probe.compatible))
            })?;
            p.resources.get(idx).filter(|r| r.probe.compatible).cloned()
        });
        if let Some(r) = picked {
            self.apply_proxmox_resource(r, cx);
        }
    }

    fn render_proxmox_picker(&self, picker: &ProxmoxPicker, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let visible = picker.filtered_indices(cx);
        let selected_idx = picker
            .selected
            .filter(|s| visible.contains(s) && picker.resources.get(*s).is_some_and(|r| r.probe.compatible))
            .or_else(|| {
                visible
                    .iter()
                    .copied()
                    .find(|&i| picker.resources.get(i).is_some_and(|r| r.probe.compatible))
            });
        let is_cluster = picker.topology.as_ref().is_some_and(|tp| tp.is_cluster());
        let incompat_count = picker.resources.iter().filter(|r| !r.probe.compatible).count();
        let subtitle = match &picker.topology {
            Some(crate::proxmox::ClusterTopology::Standalone { node, .. }) => {
                format!(
                    "{}:{} · {}",
                    picker.host,
                    picker.port,
                    tr!("Standalone server · {node}", node = node)
                )
            }
            Some(crate::proxmox::ClusterTopology::Cluster { name, nodes, .. }) => {
                let cname = name.as_deref().unwrap_or("cluster");
                format!(
                    "{}:{} · {}",
                    picker.host,
                    picker.port,
                    tr!("Cluster “{cname}” · {n} nodes", cname = cname, n = nodes.len())
                )
            }
            None => format!("{}:{}", picker.host, picker.port),
        };
        let can_select = !picker.loading && picker.untrusted_cert.is_none() && selected_idx.is_some();

        let body: AnyElement = if picker.loading {
            div()
                .flex_1()
                .min_h(px(200.))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.))
                .text_color(to_hsla(t.muted))
                .child(tr!("Detecting topology and compatible machines…"))
                .into_any_element()
        } else if let Some(cert) = &picker.untrusted_cert {
            div()
                .flex_1()
                .min_h(px(200.))
                .p(px(SHEET_X))
                .child(self.cert_card(
                    "pve-trust-cert",
                    cert,
                    |ed, window, cx| ed.trust_proxmox_cert_and_retry(window, cx),
                    cx,
                ))
                .into_any_element()
        } else {
            let mut list = div()
                .id("pve-picker-list")
                .flex_1()
                .min_h(px(190.))
                .max_h(px(310.))
                .overflow_y_scroll()
                .pt(px(4.))
                .pb(px(8.))
                .flex()
                .flex_col()
                .gap(px(2.));
            if visible.is_empty() {
                list = list.child(
                    div()
                        .px(px(SHEET_X))
                        .py(px(12.))
                        .text_size(px(12.))
                        .text_color(to_hsla(t.muted))
                        .child(if picker.resources.is_empty() {
                            tr!("No VMs, containers or nodes were returned")
                        } else {
                            tr!("No matching compatible resources")
                        }),
                );
            } else {
                for idx in visible {
                    let r = &picker.resources[idx];
                    let compat = r.probe.compatible;
                    let is_sel = selected_idx == Some(idx);
                    let online = matches!(r.status.as_str(), "running" | "online");
                    let r_click = r.clone();
                    list = list.child(
                        div()
                            .id(("pve-res-row", idx))
                            .flex_none()
                            .mx(px(8.))
                            .px(px(8.))
                            .py(px(6.))
                            .rounded(px(6.))
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .when(compat, |d| d.cursor_pointer())
                            .when(is_sel, |d| d.bg(to_hsla(t.accent).opacity(0.16)))
                            .when(!is_sel && compat, |d| d.hover(|d| d.bg(to_hsla(t.surface_hover))))
                            .on_click(cx.listener(move |ed, ev: &ClickEvent, _, cx| {
                                cx.stop_propagation();
                                if !r_click.probe.compatible {
                                    return;
                                }
                                if ev.click_count() >= 2 {
                                    ed.apply_proxmox_resource(r_click.clone(), cx);
                                } else if let Some(p) = &mut ed.proxmox_picker {
                                    p.selected = Some(idx);
                                    cx.notify();
                                }
                            }))
                            .child(crate::ui::status_dot(online.then_some(to_hsla(t.ansi[2])), 8.))
                            // The same columns in every row: nodes have no VMID.
                            .child(
                                crate::ui::badge(t, r.resource.short(), None)
                                    .w(px(44.))
                                    .flex()
                                    .justify_center(),
                            )
                            .child(
                                div()
                                    .flex_none()
                                    .w(px(44.))
                                    .font_family(crate::theme::mono_font())
                                    .text_size(px(11.))
                                    .text_color(to_hsla(t.muted))
                                    .children(r.vmid.map(|id| id.to_string())),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .one_line(r.name.clone())
                                            .text_size(px(13.))
                                            .font_weight(FontWeight::MEDIUM)
                                            .text_color(to_hsla(t.foreground)),
                                    )
                                    .when(!compat && !r.probe.detail.is_empty(), |d| {
                                        d.child(
                                            div()
                                                .text_size(px(11.))
                                                .text_color(crate::theme::tone_text(t.ansi[1], t))
                                                .one_line(r.probe.detail.clone()),
                                        )
                                    }),
                            )
                            .child(crate::ui::badge(t, r.probe.tag.badge(), None))
                            .when(is_cluster, |d| {
                                d.child(
                                    div()
                                        .flex_none()
                                        .font_family(crate::theme::mono_font())
                                        .text_size(px(11.))
                                        .text_color(to_hsla(t.muted))
                                        .child(r.node.clone()),
                                )
                            })
                            .when(!compat, crate::ui::disabled),
                    );
                }
            }
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex_none()
                        .px(px(SHEET_X))
                        .pt(px(12.))
                        .pb(px(4.))
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(div().flex_1().child(picker.filter.clone()))
                        .when(incompat_count > 0, |d| {
                            d.child(
                                crate::ui::chip(
                                    "pve-pk-incompat",
                                    tr!("Incompatible ({n})", n = incompat_count),
                                    picker.show_incompatible,
                                )
                                .on_click(cx.listener(|ed, _, _, cx| {
                                    if let Some(p) = &mut ed.proxmox_picker {
                                        p.show_incompatible = !p.show_incompatible;
                                    }
                                    cx.notify();
                                })),
                            )
                        }),
                )
                .child(list)
                .into_any_element()
        };

        let sheet = crate::ui::sheet_frame(540.)
            .id("proxmox-picker-dialog")
            .child(picker_header(
                tr!("Compatible Proxmox machines"),
                div()
                    .font_family(crate::theme::mono_font())
                    .text_size(px(11.))
                    .child(subtitle),
            ))
            .child(body)
            .when_some(picker.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            .child(
                crate::ui::sheet_footer()
                    .child(div().flex_1())
                    .child(
                        crate::ui::btn("pve-pk-cancel", tr!("Cancel"), crate::ui::ButtonKind::Ghost).on_click(
                            cx.listener(|ed, _, _, cx| {
                                ed.proxmox_picker = None;
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        crate::ui::btn("pve-pk-ok", tr!("Select"), crate::ui::ButtonKind::Primary)
                            .when(!can_select, crate::ui::disabled)
                            .on_click(cx.listener(move |ed, _, _, cx| {
                                if can_select {
                                    ed.confirm_proxmox_picker(cx);
                                }
                            })),
                    ),
            );

        div()
            .id("proxmox-picker-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(black().opacity(0.45))
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|ed, _, _, cx| {
                    cx.stop_propagation();
                    ed.proxmox_picker = None;
                    cx.notify();
                }),
            )
            .child(sheet)
    }
}

// ---- TrueNAS and Unraid ------------------------------------------------------------------------

/// Where to reach a NAS API from the editor, and with what.
struct NasApiParams {
    nas: Nas,
    host: String,
    port: u16,
    auth: crate::nas::TrueNasAuth,
    user: String,
    /// Typed in the form (empty: the Keychain's, under `keychain_id`).
    typed_secret: String,
    keychain_id: Option<String>,
    gateway: Option<crate::gateway::Gateway>,
}

impl ProfileEditor {
    fn nas(&self) -> Nas {
        if self.kind == KindTag::Unraid {
            Nas::Unraid
        } else {
            Nas::TrueNas
        }
    }

    /// The NAS server a machine takes its host, credentials and gateway from.
    fn linked_nas_server(&self) -> Option<&Profile> {
        if !matches!(self.kind, KindTag::TrueNas | KindTag::Unraid) || self.nas_mode != crate::nas::NasMode::Machine {
            return None;
        }
        let sid = self.nas_server_id.as_deref()?;
        self.nas_servers
            .iter()
            .find(|s| s.id == sid && s.kind.tag() == self.kind)
    }

    /// The API to ask, or why not (the field to fill in is focused).
    fn nas_api_params(&mut self, window: &mut Window, cx: &mut Context<Self>) -> Option<NasApiParams> {
        if let Some(srv) = self.linked_nas_server()
            && let ProfileKind::Unraid {
                host,
                port,
                save_password,
                ..
            } = &srv.kind
        {
            return Some(NasApiParams {
                nas: Nas::Unraid,
                host: host.clone(),
                port: *port,
                auth: Default::default(),
                user: String::new(),
                typed_secret: String::new(),
                keychain_id: save_password.then(|| srv.id.clone()),
                gateway: self.exit_gateway(),
            });
        }
        if let Some(srv) = self.linked_nas_server()
            && let ProfileKind::TrueNas {
                host,
                port,
                auth,
                user,
                save_password,
                ..
            } = &srv.kind
        {
            return Some(NasApiParams {
                nas: self.nas(),
                host: host.clone(),
                port: *port,
                auth: *auth,
                user: user.clone(),
                typed_secret: String::new(),
                keychain_id: save_password.then(|| srv.id.clone()),
                gateway: self.exit_gateway(),
            });
        }
        let fail =
            |ed: &mut Self, field: &Entity<TextInput>, msg: String, window: &mut Window, cx: &mut Context<Self>| {
                ed.error = Some(msg);
                field.read(cx).focus(window);
                cx.notify();
            };
        let host = self.text(&self.host, cx);
        if host.is_empty() {
            let f = self.host.clone();
            fail(self, &f, tr!("The host is missing.").into(), window, cx);
            return None;
        }
        let host = match check_host(&host, false) {
            Ok(h) => h,
            Err(e) => {
                let f = self.host.clone();
                fail(self, &f, e, window, cx);
                return None;
            }
        };
        let port = match parse_port(&self.text(&self.port, cx), crate::nas::DEFAULT_PORT) {
            Ok(p) => p,
            Err(e) => {
                let f = self.port.clone();
                fail(self, &f, e, window, cx);
                return None;
            }
        };
        let user = self.text(&self.user, cx);
        if self.kind == KindTag::TrueNas && user.is_empty() && self.nas_auth == crate::nas::TrueNasAuth::Password {
            let f = self.user.clone();
            fail(self, &f, tr!("The TrueNAS user is missing.").into(), window, cx);
            return None;
        }
        let typed_secret = self.text(&self.api_secret, cx);
        if typed_secret.is_empty() && !self.api_has_saved_secret(cx) {
            let f = self.api_secret.clone();
            let msg = match self.nas_auth {
                crate::nas::TrueNasAuth::ApiKey => tr!("Enter the API key to list what the server runs."),
                crate::nas::TrueNasAuth::Password => tr!("Enter the password to list what the server runs."),
            };
            fail(self, &f, msg.into(), window, cx);
            return None;
        }
        Some(NasApiParams {
            nas: self.nas(),
            host,
            port,
            auth: self.nas_auth,
            user,
            typed_secret,
            keychain_id: self.api_has_saved_secret(cx).then(|| self.id.clone()),
            gateway: self.exit_gateway(),
        })
    }

    /// Sign in and read the server, in the background.
    fn discover_nas(
        params: NasApiParams,
    ) -> flume::Receiver<Result<crate::nas::ServerSnapshot, crate::web::ListError>> {
        let (tx, rx) = flume::bounded(1);
        crate::ssh::runtime().spawn(async move {
            let t = crate::nas::NasTarget {
                host: params.host,
                port: params.port,
                gateway: params.gateway,
                keychain_id: params.keychain_id,
                user: params.user,
                auth: params.auth,
                ..Default::default()
            };
            let secret = params
                .nas
                .secret(&t, Some(params.typed_secret))
                .await
                .unwrap_or_default();
            let res = match params.nas {
                Nas::Unraid => crate::unraid::discover(&t, &secret).await,
                Nas::TrueNas => {
                    crate::truenas::discover(&t.host, t.port, t.auth, &t.user, &secret, t.gateway.as_ref()).await
                }
            };
            let _ = tx.send(res);
        });
        rx
    }

    fn test_nas_connection(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(params) = self.nas_api_params(window, cx) else {
            return;
        };
        self.error = None;
        self.nas_req_seq = self.nas_req_seq.wrapping_add(1);
        let req_id = self.nas_req_seq;
        self.nas_test = Some(ApiTestState {
            request_id: req_id,
            endpoint: ApiEndpoint {
                host: params.host.clone(),
                port: params.port,
                gateway: params.gateway.clone(),
            },
            credentials: self.api_credentials(cx),
            testing: true,
            summary: None,
            detail: None,
            untrusted_cert: None,
        });
        cx.notify();
        let rx = Self::discover_nas(params);
        cx.spawn_in(window, async move |ed, cx| {
            let Ok(res) = rx.recv_async().await else { return };
            let _ = ed.update(cx, |ed, cx| {
                if ed.nas_test.as_ref().is_none_or(|st| st.request_id != req_id) {
                    return;
                }
                if ed.current_test(&ed.nas_test, cx).is_none() {
                    ed.nas_test = None;
                    cx.notify();
                    return;
                }
                let Some(st) = &mut ed.nas_test else { return };
                st.testing = false;
                match res {
                    Ok(snap) => {
                        use crate::nas::ResourceKind;
                        let count = |k: ResourceKind| snap.resources.iter().filter(|r| r.kind == k).count();
                        let running = snap.resources.iter().filter(|r| r.running()).count();
                        let i = &snap.info;
                        let name = if i.hostname.is_empty() {
                            ed.kind.label().to_string()
                        } else {
                            i.hostname.clone()
                        };
                        st.summary = Some(if i.version.is_empty() {
                            tr!("Connected to “{name}”", name = name)
                        } else if ed.kind == KindTag::Unraid {
                            tr!(
                                "Connected to “{name}” (Unraid {version})",
                                name = name,
                                version = i.version
                            )
                        } else {
                            tr!(
                                "Connected to “{name}” (TrueNAS {version})",
                                name = name,
                                version = i.version
                            )
                        });
                        st.detail = Some(if ed.kind == KindTag::Unraid {
                            let mut detail = tr!(
                                "{vms} VMs and {cts} containers ({running} running)",
                                vms = count(ResourceKind::Vm),
                                cts = count(ResourceKind::Container),
                                running = running
                            );
                            if !snap.unavailable.is_empty() {
                                detail.push_str(&format!(
                                    " · {}",
                                    tr!(
                                        "Incomplete inventory. Unavailable services: {}",
                                        snap.unavailable.join(", ")
                                    )
                                ));
                            }
                            detail
                        } else {
                            tr!(
                                "{vms} VMs, {cts} containers and {apps} apps ({running} running)",
                                vms = count(ResourceKind::Vm),
                                cts = count(ResourceKind::Container),
                                apps = count(ResourceKind::App),
                                running = running
                            )
                        });
                        st.untrusted_cert = None;
                        ed.error = None;
                    }
                    Err(crate::web::ListError::UntrustedCert {
                        host,
                        key_id,
                        fingerprint,
                        changed,
                    }) => {
                        st.untrusted_cert = Some((host, key_id, fingerprint, changed));
                        ed.error = None;
                    }
                    Err(crate::web::ListError::Other(msg) | crate::web::ListError::Rejected(msg)) => {
                        ed.nas_test = None;
                        ed.error = Some(msg);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn trust_nas_test_cert_and_retry(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        // As for Proxmox: only what was tested.
        let Some((at, (host, _, fp, _))) = self
            .current_test(&self.nas_test, cx)
            .and_then(|st| Some((st.endpoint.clone(), st.untrusted_cert.clone()?)))
        else {
            self.nas_test = None;
            cx.notify();
            return;
        };
        self.nas_test = None;
        if let Err(e) =
            crate::web::trust_host_fingerprint(self.nas().service(), at.gateway.as_ref(), &host, at.port, &fp)
        {
            self.error = Some(format!("{e:#}"));
            cx.notify();
            return;
        }
        self.test_nas_connection(window, cx);
    }

    fn open_nas_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(params) = self.nas_api_params(window, cx) else {
            return;
        };
        self.error = None;
        self.nas_req_seq = self.nas_req_seq.wrapping_add(1);
        let req_id = self.nas_req_seq;
        let filter = cx.new(|cx| TextInput::new(tr!("Filter"), cx));
        let sub = cx.subscribe_in(&filter, window, |ed, _, ev: &InputEvent, _, cx| match ev {
            InputEvent::Cancel => {
                ed.nas_picker = None;
                cx.notify();
            }
            InputEvent::Submit => ed.confirm_nas_picker(cx),
            InputEvent::Changed => {
                if let Some(p) = &mut ed.nas_picker {
                    let indices = p.filtered_indices(cx);
                    if p.selected.is_none_or(|s| !indices.contains(&s)) {
                        p.selected = p.first_compatible(&indices);
                    }
                }
                cx.notify();
            }
            _ => {}
        });
        self.nas_picker = Some(NasPicker {
            request_id: req_id,
            host: params.host.clone(),
            port: params.port,
            auth: params.auth,
            user: params.user.clone(),
            keychain_id: params.keychain_id.clone(),
            gateway: params.gateway.clone(),
            loading: true,
            info: None,
            resources: Vec::new(),
            selected: None,
            filter,
            untrusted_cert: None,
            error: None,
            _sub: sub,
        });
        cx.notify();
        self.fetch_nas_resources(req_id, params, window, cx);
    }

    fn fetch_nas_resources(&mut self, req_id: u64, params: NasApiParams, window: &mut Window, cx: &mut Context<Self>) {
        let rx = Self::discover_nas(params);
        cx.spawn_in(window, async move |ed, cx| {
            let Ok(res) = rx.recv_async().await else { return };
            let _ = ed.update_in(cx, |ed, window, cx| {
                let Some(p) = &mut ed.nas_picker else { return };
                if p.request_id != req_id {
                    return;
                }
                p.loading = false;
                match res {
                    Ok(snap) => {
                        p.untrusted_cert = None;
                        p.error = (!snap.unavailable.is_empty()).then(|| {
                            tr!(
                                "Incomplete inventory. Unavailable services: {}",
                                snap.unavailable.join(", ")
                            )
                        });
                        p.info = Some(snap.info);
                        p.resources = snap.resources;
                        let all: Vec<usize> = (0..p.resources.len()).collect();
                        p.selected = p.first_compatible(&all);
                        p.filter.read(cx).focus(window);
                    }
                    Err(crate::web::ListError::UntrustedCert {
                        host,
                        key_id,
                        fingerprint,
                        changed,
                    }) => {
                        p.error = None;
                        p.untrusted_cert = Some((host, key_id, fingerprint, changed));
                    }
                    Err(crate::web::ListError::Other(msg) | crate::web::ListError::Rejected(msg)) => {
                        p.untrusted_cert = None;
                        p.error = Some(msg);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn trust_nas_cert_and_retry(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let typed_secret = if self.linked_nas_server().is_none() {
            self.text(&self.api_secret, cx)
        } else {
            String::new()
        };
        let nas = self.nas();
        let Some(p) = &mut self.nas_picker else { return };
        if p.loading {
            return;
        }
        let Some((trust_host, _, fp, _)) = p.untrusted_cert.take() else {
            return;
        };
        if let Err(e) = crate::web::trust_host_fingerprint(nas.service(), p.gateway.as_ref(), &trust_host, p.port, &fp)
        {
            p.error = Some(format!("{e:#}"));
            cx.notify();
            return;
        }
        self.nas_req_seq = self.nas_req_seq.wrapping_add(1);
        let req_id = self.nas_req_seq;
        p.request_id = req_id;
        p.loading = true;
        p.error = None;
        let params = NasApiParams {
            nas,
            host: p.host.clone(),
            port: p.port,
            auth: p.auth,
            user: p.user.clone(),
            typed_secret,
            keychain_id: p.keychain_id.clone(),
            gateway: p.gateway.clone(),
        };
        cx.notify();
        self.fetch_nas_resources(req_id, params, window, cx);
    }

    fn apply_nas_resource(&mut self, r: crate::nas::NasResource, cx: &mut Context<Self>) {
        let probe = r.probe();
        if !probe.compatible {
            return;
        }
        self.nas_resource = r.kind;
        self.nas_detected_probe = Some(probe);
        self.nas_machine.update(cx, |i, cx| {
            i.set_text(r.name.clone());
            cx.notify();
        });
        // Another app's container would not exist.
        self.nas_service.update(cx, |i, cx| {
            i.set_text("");
            cx.notify();
        });
        let cur_name = self.name.read(cx).text().trim().to_string();
        let auto_ok = cur_name.is_empty() || self.nas_auto_name.as_deref() == Some(cur_name.as_str());
        if auto_ok && !r.name.trim().is_empty() {
            self.name.update(cx, |i, cx| {
                i.set_text(r.name.clone());
                cx.notify();
            });
            self.nas_auto_name = Some(r.name);
        }
        self.error = None;
        self.nas_picker = None;
        cx.notify();
    }

    fn confirm_nas_picker(&mut self, cx: &mut Context<Self>) {
        let picked = self.nas_picker.as_ref().and_then(|p| {
            if p.loading || p.untrusted_cert.is_some() {
                return None;
            }
            let visible = p.filtered_indices(cx);
            let idx = p
                .selected
                .filter(|s| visible.contains(s))
                .or_else(|| p.first_compatible(&visible))?;
            p.resources.get(idx).filter(|r| r.probe().compatible).cloned()
        });
        if let Some(r) = picked {
            self.apply_nas_resource(r, cx);
        }
    }

    fn render_nas_fields(&self, col: Div, cx: &mut Context<Self>) -> Div {
        use crate::nas::{ConsoleKind, NasMode, ResourceKind, TrueNasAuth};
        let unraid = self.kind == KindTag::Unraid;
        let servers: Vec<_> = self.nas_servers.iter().filter(|s| s.kind.tag() == self.kind).collect();
        let mode_row = NasMode::ALL
            .iter()
            .copied()
            .fold(div().flex().flex_wrap().gap(px(6.)), |d, m| {
                d.child(
                    crate::ui::chip(
                        SharedString::from(format!("tn-mode-{m:?}")),
                        m.label(),
                        self.nas_mode == m,
                    )
                    .on_click(cx.listener(move |ed, _, _, cx| {
                        if ed.nas_mode != m
                            && let Some(why) = ed.must_stay_server()
                        {
                            ed.error = Some(why);
                            cx.notify();
                            return;
                        }
                        ed.nas_mode = m;
                        if m == NasMode::Machine
                            && ed.nas_server_id.is_none()
                            && ed.host.read(cx).text().trim().is_empty()
                            && let Some(first) = ed.nas_servers.iter().find(|s| s.kind.tag() == ed.kind)
                        {
                            ed.nas_server_id = Some(first.id.clone());
                        }
                        ed.error = None;
                        ed.nas_test = None;
                        ed.update_port_placeholder(cx);
                        cx.notify();
                    })),
                )
            });
        let mode_hint = match self.nas_mode {
            NasMode::Server if unraid => {
                tr!("Lists Unraid VMs and Docker containers. Use the dashboard to manage power and open consoles.")
            }
            NasMode::Machine if unraid => tr!("Connects to a VM, a Docker container or the Unraid system shell."),
            NasMode::Server => tr!(
                "Opens a live dashboard with the server's VMs, containers and apps, to connect to them, start or stop them, and open its system shell."
            ),
            NasMode::Machine => {
                tr!("Connects directly to one VM (its display or serial console), container, app or the system shell.")
            }
        };
        let is_server = self.nas_mode == NasMode::Server;
        let linked = self.linked_nas_server();

        let mut c = col.child(field_hint(tr!("Connection mode"), mode_row, mode_hint));

        if !is_server && !servers.is_empty() {
            let mut srv_chips = div().flex().flex_wrap().gap(px(6.));
            for (i, srv) in servers.iter().enumerate() {
                let sid = srv.id.clone();
                let on = self.nas_server_id.as_deref() == Some(sid.as_str());
                srv_chips = srv_chips.child(crate::ui::chip(("tn-srv-pick", i), srv.name.clone(), on).on_click(
                    cx.listener(move |ed, _, _, cx| {
                        ed.nas_server_id = Some(sid.clone());
                        ed.nas_detected_probe = None;
                        ed.error = None;
                        cx.notify();
                    }),
                ));
            }
            srv_chips = srv_chips.child(
                crate::ui::chip("tn-srv-direct", tr!("Direct connection"), self.nas_server_id.is_none()).on_click(
                    cx.listener(|ed, _, _, cx| {
                        ed.nas_server_id = None;
                        ed.nas_detected_probe = None;
                        ed.error = None;
                        ed.update_port_placeholder(cx);
                        cx.notify();
                    }),
                ),
            );
            c = c.child(field(tr!("Server"), srv_chips));
        }

        if let Some(srv) = linked {
            c = c.child(linked_server_note(srv));
        } else {
            let auth_row = TrueNasAuth::ALL
                .iter()
                .copied()
                .fold(div().flex().flex_wrap().gap(px(6.)), |d, m| {
                    d.child(
                        crate::ui::chip(
                            SharedString::from(format!("tn-auth-{m:?}")),
                            m.label(),
                            self.nas_auth == m,
                        )
                        .on_click(cx.listener(move |ed, _, _, cx| {
                            ed.nas_auth = m;
                            ed.error = None;
                            ed.nas_test = None;
                            ed.update_port_placeholder(cx);
                            cx.notify();
                        })),
                    )
                });
            let (user_label, secret_label, auth_hint) = match self.nas_auth {
                TrueNasAuth::ApiKey => (
                    tr!("User (the key's owner)"),
                    tr!("API key"),
                    tr!(
                        "Create it in TrueNAS under your user › API Keys. Cefiro Terminal only uses it over HTTPS (TrueNAS revokes keys sent without it)."
                    ),
                ),
                TrueNasAuth::Password => (
                    tr!("User"),
                    tr!("Password"),
                    tr!(
                        "Asks for the one-time code when the account has 2FA. The dashboard needs an API key or a user without 2FA."
                    ),
                ),
            };
            c = c
                .child(self.host_port_row())
                .when(!unraid, |d| {
                    d.child(field(tr!("Authentication"), auth_row))
                        .child(field(user_label, self.user.clone()))
                })
                .child(field_hint(
                    secret_label,
                    self.api_secret.clone(),
                    if unraid {
                        tr!(
                            "Create an API key in Unraid under Settings › Management Access › API Keys. Requires HTTPS."
                        )
                    } else {
                        auth_hint
                    },
                ))
                .child(
                    checkbox("save-pw-truenas", self.save_password, tr!("Save in the macOS Keychain")).on_click(
                        cx.listener(|ed, _, _, cx| {
                            ed.save_password = !ed.save_password;
                            ed.update_port_placeholder(cx);
                            cx.notify();
                        }),
                    ),
                );
        }

        if unraid && linked.is_none() {
            let ssh = div()
                .flex()
                .gap(px(12.))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .child(field(tr!("SSH user"), self.user.clone())),
                )
                .child(
                    div()
                        .flex_none()
                        .w(px(108.))
                        .child(field(tr!("SSH port"), self.unraid_ssh_port.clone())),
                );
            c = c.child(noted(ssh, tr!(
                "Consoles use SSH on the same host. Enable SSH in Unraid and sign in separately with a key or password."
            )));
        }
        if is_server {
            let test = self.current_test(&self.nas_test, cx);
            let testing = test.is_some_and(|st| st.testing);
            c = c.child(crate::ui::divider()).child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(
                        note(tr!("Check the connection and see what the server runs."))
                            .flex_1()
                            .min_w_0(),
                    )
                    .child(
                        crate::ui::btn(
                            "tn-test-conn",
                            if testing {
                                tr!("Testing…")
                            } else {
                                tr!("Test and detect")
                            },
                            crate::ui::ButtonKind::Secondary,
                        )
                        .when(testing, crate::ui::disabled)
                        .on_click(cx.listener(move |ed, _, window, cx| {
                            if !testing {
                                ed.test_nas_connection(window, cx);
                            }
                        })),
                    ),
            );
            if let Some(st) = test {
                if let Some(cert) = &st.untrusted_cert {
                    c = c.child(self.cert_card(
                        "tn-test-trust",
                        cert,
                        |ed, window, cx| ed.trust_nas_test_cert_and_retry(window, cx),
                        cx,
                    ));
                } else if let Some(summary) = &st.summary {
                    c = c.child(test_answer(summary, st.detail.clone()));
                }
            }
            return c;
        }

        // Machine mode.
        let res_row = ResourceKind::ALL
            .iter()
            .filter(|k| !unraid || **k != ResourceKind::App)
            .copied()
            .fold(div().flex().flex_wrap().gap(px(6.)), |d, r| {
                d.child(
                    crate::ui::chip(
                        SharedString::from(format!("tn-res-{r:?}")),
                        r.label(),
                        self.nas_resource == r,
                    )
                    .on_click(cx.listener(move |ed, _, _, cx| {
                        ed.nas_resource = r;
                        ed.nas_detected_probe = None;
                        ed.error = None;
                        cx.notify();
                    })),
                )
            });
        let loading = self.nas_picker.as_ref().is_some_and(|p| p.loading);
        let resource = self.nas_resource;
        let mut connects = field(
            tr!("Connects to"),
            div()
                .flex()
                .flex_wrap()
                .items_center()
                .justify_between()
                .gap(px(8.))
                .child(res_row)
                .child(
                    crate::ui::btn(
                        "tn-load",
                        tr!("Choose from the server…"),
                        crate::ui::ButtonKind::Secondary,
                    )
                    .when(loading, crate::ui::disabled)
                    .on_click(cx.listener(move |ed, _, window, cx| {
                        if !loading {
                            ed.open_nas_picker(window, cx);
                        }
                    })),
                ),
        );
        if resource == ResourceKind::Host {
            connects = connects.child(note(if unraid {
                tr!("Opens the Unraid system shell over SSH.")
            } else {
                tr!("Opens the TrueNAS system shell, as the signed-in user.")
            }));
        }
        c = c.child(crate::ui::divider()).child(connects);
        match resource {
            ResourceKind::Host => {}
            ResourceKind::App => {
                c = c.child(noted(
                    div()
                        .flex()
                        .flex_wrap()
                        .gap_x(px(12.))
                        .gap_y(FIELD_GAP)
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(120.))
                                .child(field(tr!("App"), self.nas_machine.clone())),
                        )
                        .child(
                            div()
                                .flex_none()
                                .w(px(200.))
                                .child(field(tr!("Container (service)"), self.nas_service.clone())),
                        ),
                    tr!("Opens a shell in the app's container: sh (from TrueNAS 27, bash if the image has it)."),
                ));
            }
            ResourceKind::Container => {
                c = c.child(field_hint(
                    tr!("Container"),
                    self.nas_machine.clone(),
                    tr!("Opens a shell in the container."),
                ));
            }
            ResourceKind::Vm => {
                let console_row =
                    ConsoleKind::ALL
                        .iter()
                        .copied()
                        .fold(div().flex().flex_wrap().gap(px(6.)), |d, k| {
                            d.child(
                                crate::ui::chip(
                                    SharedString::from(format!("tn-con-{k:?}")),
                                    k.label(),
                                    self.nas_console == k,
                                )
                                .on_click(cx.listener(move |ed, _, _, cx| {
                                    ed.nas_console = k;
                                    ed.error = None;
                                    cx.notify();
                                })),
                            )
                        });
                let console_hint: String = match (self.nas_console, &self.nas_detected_probe) {
                    (ConsoleKind::Auto, _) if unraid => {
                        tr!("Checks for VNC and SPICE over SSH. If neither is configured, opens the serial console.").into()
                    }
                    (ConsoleKind::Vnc | ConsoleKind::Spice, _) if unraid => {
                        tr!("Opens the VM's {kind} display through an SSH tunnel to Unraid.", kind = self.nas_console.label())
                    }
                    (ConsoleKind::Auto, Some(probe)) if probe.compatible => tr!(
                        "Detected: {} ({}). Opens {}, and adapts if you change the VM's display later.",
                        probe.badge,
                        probe.detail,
                        match probe.consoles.first() {
                            Some(crate::nas::ResolvedConsole::Display(kind)) => kind.label(),
                            _ => tr!("the serial console"),
                        }
                    ),
                    (ConsoleKind::Auto, _) => {
                        tr!("Opens the VM's display (VNC or SPICE), or its serial console if it has none that can be reached.")
                            .into()
                    }
                    (ConsoleKind::Spice, _) => tr!(
                        "The VM's SPICE display, TrueNAS's usual one: through its web display, or directly on its port if that is off. The password comes from TrueNAS."
                    )
                    .into(),
                    (ConsoleKind::Vnc, _) => tr!(
                        "The VM's VNC display (TrueNAS 25.10 and later), on its port. The password comes from TrueNAS."
                    )
                    .into(),
                    (ConsoleKind::Serial | ConsoleKind::Logs, _) => {
                        tr!("Text console of the VM (needs a getty on its serial port, ttyS0).").into()
                    }
                };
                c = c.child(field("VM", self.nas_machine.clone())).child(field_hint(
                    tr!("Console"),
                    console_row,
                    console_hint,
                ));
            }
        }
        c.when(resource != ResourceKind::Host, |d| {
            d.child(
                checkbox(
                    "tn-auto-start",
                    self.nas_auto_start,
                    tr!("Start automatically if stopped when connecting"),
                )
                .on_click(cx.listener(|ed, _, _, cx| {
                    ed.nas_auto_start = !ed.nas_auto_start;
                    cx.notify();
                })),
            )
        })
    }

    /// The theme of this connection's terminal, or the app's; opens the picker.
    fn theme_selector(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let name = self.term_opts.theme.as_str();
        let own = !name.is_empty();
        let missing = own && !THEMES.iter().any(|th| th.name == name);
        let (label, ink): (SharedString, _) = if missing {
            (
                tr!("“{}” no longer exists: it uses the app's", name).into(),
                crate::theme::tone_text(t.ansi[1], t),
            )
        } else if own {
            (name.to_string().into(), to_hsla(t.foreground))
        } else {
            (tr!("The app's").into(), to_hsla(t.muted))
        };
        selector("term-theme", self.theme_picker.is_some())
            .on_click(cx.listener(|ed, _, window, cx| ed.open_theme_picker(window, cx)))
            .child(theme_swatch(self.term_opts.theme()))
            .child(div().flex_1().one_line(label).text_size(px(13.)).text_color(ink))
            .when(own, |d| {
                d.child(
                    crate::ui::icon_btn("term-theme-clear", "close", 20., false).on_click(cx.listener(
                        |ed, _, _, cx| {
                            cx.stop_propagation();
                            ed.term_opts.theme.clear();
                            cx.notify();
                        },
                    )),
                )
            })
            .child(crate::ui::icon("chevron-down", 12., to_hsla(t.muted)))
    }

    fn open_theme_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let filter = cx.new(|cx| TextInput::new(tr!("Filter"), cx));
        let sub = cx.subscribe_in(&filter, window, |ed, _, ev: &InputEvent, window, cx| match ev {
            InputEvent::Submit => ed.confirm_theme_picker(window, cx),
            InputEvent::Cancel => ed.close_theme_picker(window, cx),
            InputEvent::Changed => {
                if let Some(p) = &ed.theme_picker {
                    p.scroll.set_offset(point(px(0.), px(0.)));
                }
                cx.notify();
            }
            _ => {}
        });
        filter.read(cx).focus(window);
        let selected = self.term_opts.theme.clone();
        let scroll = ScrollHandle::new();
        if let Some(row) = theme_rows("")
            .iter()
            .position(|r| r.names().contains(&selected.as_str()))
        {
            // Once the list has been drawn: until then gpui knows no row.
            let scroll = scroll.clone();
            window.on_next_frame(move |window, _| {
                window.on_next_frame(move |window, _| {
                    scroll.scroll_to_item(row);
                    window.refresh();
                });
            });
        }
        self.theme_picker = Some(ThemePicker {
            selected,
            filter,
            scroll,
            _sub: sub,
        });
        cx.notify();
    }

    /// Close the picker, whose filter had the keyboard.
    fn close_theme_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.theme_picker = None;
        window.focus(&self.focus);
        cx.notify();
    }

    fn confirm_theme_picker(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let picked = self
            .theme_picker
            .as_ref()
            .and_then(|p| picked_theme(&p.selected, &theme_rows(&p.query(cx))));
        if let Some(name) = picked {
            self.term_opts.theme = name.to_string();
            self.close_theme_picker(window, cx);
        }
    }

    fn render_theme_picker(&self, picker: &ThemePicker, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let rows = theme_rows(&picker.query(cx));
        let picked = picked_theme(&picker.selected, &rows);
        let choose = |name: &'static str| {
            cx.listener(move |ed: &mut Self, ev: &ClickEvent, window, cx| {
                if let Some(p) = &mut ed.theme_picker {
                    p.selected = name.to_string();
                }
                if ev.click_count() >= 2 {
                    ed.confirm_theme_picker(window, cx);
                }
                cx.notify();
            })
        };
        let st = crate::settings::get();
        // Its children are the rows, so that opening it can scroll to one.
        let mut list = div()
            .id("theme-picker-list")
            .flex_1()
            .min_h_0()
            .overflow_y_scroll()
            .track_scroll(&picker.scroll)
            .px(px(SHEET_X))
            .pb(px(4.))
            .flex()
            .flex_col();
        if rows.is_empty() {
            list = list.child(note(tr!("No matches")));
        }
        for row in rows {
            list = list.child(match row {
                ThemeRow::App => {
                    let on = picked == Some("");
                    div()
                        .id("theme-app")
                        .flex_none()
                        .mb(px(12.))
                        .px(px(8.))
                        .h(px(32.))
                        .rounded(px(6.))
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .cursor_pointer()
                        .when(on, |d| d.bg(to_hsla(t.accent).opacity(0.16)))
                        .when(!on, |d| d.hover(|d| d.bg(to_hsla(t.surface_hover))))
                        .on_click(choose(""))
                        .child(theme_swatch(t))
                        .child(
                            div()
                                .flex_1()
                                .one_line(tr!("The app's"))
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(to_hsla(t.foreground)),
                        )
                        .child(
                            div()
                                .flex_none()
                                .text_size(px(11.))
                                .text_color(to_hsla(t.muted))
                                .child(t.name),
                        )
                        .when(on, |d| {
                            d.child(crate::ui::icon("check", 14., crate::theme::accent_text(t)))
                        })
                        .into_any_element()
                }
                ThemeRow::Heading(title) => crate::ui::section_heading(title).flex_none().into_any_element(),
                ThemeRow::Cards(themes) => {
                    let cards = themes.into_iter().map(|(i, th)| {
                        let gradient = th.gradient.and_then(crate::gradients::by_id);
                        let on = picked == Some(th.name);
                        crate::settings_dialog::theme_card(i, th, gradient, on, &st, choose(th.name))
                    });
                    div()
                        .flex_none()
                        .pb(px(12.))
                        .grid()
                        .grid_cols(THEME_COLS as u16)
                        .gap(px(12.))
                        .children(cards)
                        .into_any_element()
                }
            });
        }

        let chosen = match picked.unwrap_or(&picker.selected) {
            "" => format!("{} · {}", tr!("The app's"), t.name),
            name => name.to_string(),
        };
        // As wide as three cards of the gallery in Settings, and as tall
        // whatever the filter leaves.
        let sheet = crate::ui::sheet_frame(544.)
            .id("theme-picker-dialog")
            .h(px(560.))
            .child(picker_header(tr!("Theme of this connection"), div().one_line(chosen)))
            .child(
                div()
                    .flex_none()
                    .px(px(SHEET_X))
                    .py(px(12.))
                    .child(picker.filter.clone()),
            )
            .child(list)
            .child(
                crate::ui::sheet_footer()
                    .child(div().flex_1())
                    .child(
                        crate::ui::btn("theme-pk-cancel", tr!("Cancel"), crate::ui::ButtonKind::Ghost)
                            .on_click(cx.listener(|ed, _, window, cx| ed.close_theme_picker(window, cx))),
                    )
                    .child(
                        crate::ui::btn("theme-pk-ok", tr!("Select"), crate::ui::ButtonKind::Primary)
                            .when(picked.is_none(), crate::ui::disabled)
                            .on_click(cx.listener(|ed, _, window, cx| ed.confirm_theme_picker(window, cx))),
                    ),
            );

        div()
            .id("theme-picker-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(black().opacity(0.45))
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|ed, _, window, cx| {
                    cx.stop_propagation();
                    ed.close_theme_picker(window, cx);
                }),
            )
            .child(sheet)
    }

    fn render_nas_picker(&self, picker: &NasPicker, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let muted = to_hsla(t.muted);
        let visible = picker.filtered_indices(cx);
        let selected_idx = picker
            .selected
            .filter(|s| visible.contains(s) && picker.resources.get(*s).is_some_and(|r| r.probe().compatible))
            .or_else(|| picker.first_compatible(&visible));
        let address = crate::web::host_header(&picker.host, picker.port);
        let subtitle = match &picker.info {
            Some(i) if !i.hostname.is_empty() => {
                if i.version.is_empty() {
                    format!("{address} · {} · {}", i.hostname, self.kind.label())
                } else {
                    format!("{address} · {} · {} {}", i.hostname, self.kind.label(), i.version)
                }
            }
            _ => address,
        };
        let can_select = !picker.loading && picker.untrusted_cert.is_none() && selected_idx.is_some();

        let body: AnyElement = if picker.loading {
            div()
                .flex_1()
                .min_h(px(200.))
                .flex()
                .items_center()
                .justify_center()
                .text_size(px(13.))
                .text_color(muted)
                .child(self.nas().loading())
                .into_any_element()
        } else if let Some(cert) = &picker.untrusted_cert {
            div()
                .flex_1()
                .min_h(px(200.))
                .p(px(SHEET_X))
                .child(self.cert_card(
                    "tn-trust-cert",
                    cert,
                    |ed, window, cx| ed.trust_nas_cert_and_retry(window, cx),
                    cx,
                ))
                .into_any_element()
        } else {
            let mut list = div()
                .id("tn-picker-list")
                .flex_1()
                .min_h(px(190.))
                .max_h(px(310.))
                .overflow_y_scroll()
                .pt(px(4.))
                .pb(px(8.))
                .flex()
                .flex_col()
                .gap(px(2.));
            if visible.is_empty() {
                list = list.child(
                    div()
                        .px(px(SHEET_X))
                        .py(px(12.))
                        .text_size(px(12.))
                        .text_color(muted)
                        .child(if picker.resources.is_empty() {
                            self.nas().empty()
                        } else {
                            tr!("No matching machines")
                        }),
                );
            }
            for idx in visible {
                let r = &picker.resources[idx];
                let probe = r.probe();
                let compat = probe.compatible;
                let is_sel = selected_idx == Some(idx);
                let r_click = r.clone();
                list = list.child(
                    div()
                        .id(("tn-res-row", idx))
                        .flex_none()
                        .mx(px(8.))
                        .px(px(8.))
                        .py(px(6.))
                        .rounded(px(6.))
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .when(compat, |d| d.cursor_pointer())
                        .when(is_sel, |d| d.bg(to_hsla(t.accent).opacity(0.16)))
                        .when(!is_sel && compat, |d| d.hover(|d| d.bg(to_hsla(t.surface_hover))))
                        .on_click(cx.listener(move |ed, ev: &ClickEvent, _, cx| {
                            cx.stop_propagation();
                            if !r_click.probe().compatible {
                                return;
                            }
                            if ev.click_count() >= 2 {
                                ed.apply_nas_resource(r_click.clone(), cx);
                            } else if let Some(p) = &mut ed.nas_picker {
                                p.selected = Some(idx);
                                cx.notify();
                            }
                        }))
                        .child(crate::ui::status_dot(r.running().then_some(to_hsla(t.ansi[2])), 8.))
                        .child(
                            crate::ui::badge(t, r.kind.label(), None)
                                .w(px(80.))
                                .flex()
                                .justify_center(),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .flex()
                                .flex_col()
                                .child(
                                    div()
                                        .one_line(r.name.clone())
                                        .text_size(px(13.))
                                        .font_weight(FontWeight::MEDIUM)
                                        .text_color(to_hsla(t.foreground)),
                                )
                                .when(!probe.detail.is_empty(), |d| {
                                    d.child(div().one_line(probe.detail.clone()).text_size(px(11.)).text_color(
                                        if compat {
                                            muted
                                        } else {
                                            crate::theme::tone_text(t.ansi[1], t)
                                        },
                                    ))
                                }),
                        )
                        .child(crate::ui::badge(t, probe.badge, None))
                        .when(!compat, crate::ui::disabled),
                );
            }
            div()
                .flex_1()
                .min_h_0()
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex_none()
                        .px(px(SHEET_X))
                        .pt(px(12.))
                        .pb(px(4.))
                        .child(picker.filter.clone()),
                )
                .child(list)
                .into_any_element()
        };

        let sheet = crate::ui::sheet_frame(540.)
            .id("truenas-picker-dialog")
            .child(picker_header(
                if self.kind == KindTag::Unraid {
                    tr!("What the Unraid server runs")
                } else {
                    tr!("What the TrueNAS server runs")
                },
                div()
                    .font_family(crate::theme::mono_font())
                    .text_size(px(11.))
                    .child(subtitle),
            ))
            .child(body)
            .when_some(picker.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            .child(
                crate::ui::sheet_footer()
                    .child(div().flex_1())
                    .child(
                        crate::ui::btn("tn-pk-cancel", tr!("Cancel"), crate::ui::ButtonKind::Ghost).on_click(
                            cx.listener(|ed, _, _, cx| {
                                ed.nas_picker = None;
                                cx.notify();
                            }),
                        ),
                    )
                    .child(
                        crate::ui::btn("tn-pk-ok", tr!("Select"), crate::ui::ButtonKind::Primary)
                            .when(!can_select, crate::ui::disabled)
                            .on_click(cx.listener(move |ed, _, _, cx| {
                                if can_select {
                                    ed.confirm_nas_picker(cx);
                                }
                            })),
                    ),
            );

        div()
            .id("truenas-picker-backdrop")
            .absolute()
            .inset_0()
            .flex()
            .items_center()
            .justify_center()
            .bg(black().opacity(0.45))
            .occlude()
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|ed, _, _, cx| {
                    cx.stop_propagation();
                    ed.nas_picker = None;
                    cx.notify();
                }),
            )
            .child(sheet)
    }
}

impl Focusable for ProfileEditor {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for ProfileEditor {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        // A report for a draft that has changed since (a chip, a checkbox…) is stale.
        if self.conn_test.as_ref().is_some_and(|r| !r.running()) {
            let current = self.fingerprint(cx);
            if self.conn_test.as_ref().is_some_and(|r| r.draft != current) {
                self.conn_test = None;
            }
        }
        let test_bar = self.render_test(cx);
        let api_test_bar = self.render_api_test(cx);
        // The sections this protocol needs; a counter shows on those with changes.
        let tabs = EditorTab::for_kind(self.kind, self.opens());
        let tab = if tabs.contains(&self.tab) {
            self.tab
        } else {
            EditorTab::General
        };
        let nav = tabs.iter().copied().fold(crate::ui::nav_rail("editor-nav"), |d, tb| {
            let count = self.tab_count(tb, cx);
            d.child(
                crate::ui::nav_item(
                    ("editor-nav", tb as usize),
                    tb.icon(),
                    tb.label(),
                    tb == tab,
                    (count > 0).then_some(count),
                )
                .on_click(cx.listener(move |ed, _, window, cx| {
                    ed.tab = tb;
                    // The error belongs to the section it pointed at.
                    ed.error = None;
                    // The focused field may belong to the section left behind.
                    window.focus(&ed.focus);
                    cx.notify();
                })),
            )
        });

        let body = div()
            // Keyed by section, so a change of section starts at the top.
            .id(("editor-body", (self.kind as usize) * 32 + tab as usize))
            .flex_1()
            .min_w_0()
            .min_h_0()
            .overflow_y_scroll()
            .p(px(SHEET_X))
            .child(self.render_tab_page(tab, cx));

        let group = || div().flex_none().flex().items_center().gap(px(8.));
        let busy = self.saving;
        let wait = |b: Stateful<Div>| b.when(busy, crate::ui::disabled);
        let testing = self.conn_test.as_ref().is_some_and(|r| r.running());
        let api_testing = self.api_test(cx).is_some_and(|st| st.testing);
        // In a narrow window Cancel / Save / Save and connect wrap to a row of
        // their own (on the right) instead of being cut off by the sheet.
        let footer = crate::ui::sheet_footer()
            .flex_wrap()
            .justify_end()
            .when(self.existing, |d| {
                d.child(
                    group()
                        .child(
                            wait(crate::ui::btn("delete", tr!("Delete…"), crate::ui::ButtonKind::Danger))
                                .on_click(cx.listener(|ed, _, window, cx| ed.delete(window, cx))),
                        )
                        .child(wait(
                            crate::ui::btn("duplicate", tr!("Duplicate"), crate::ui::ButtonKind::Ghost)
                                .on_click(cx.listener(|ed, _, window, cx| ed.duplicate(window, cx))),
                        )),
                )
            })
            .child(
                crate::ui::btn(
                    "test-connection",
                    if api_testing {
                        tr!("Testing…")
                    } else if testing {
                        tr!("Stop test")
                    } else {
                        tr!("Test connection")
                    },
                    crate::ui::ButtonKind::Ghost,
                )
                .tooltip(crate::ui::tooltip(
                    if matches!(self.kind, KindTag::Proxmox | KindTag::TrueNas | KindTag::Unraid) {
                        tr!("Check the route, the server's certificate and the sign-in to its API, without saving")
                    } else {
                        tr!("Check the route, the connection and what the server answers, without saving or signing in")
                    },
                ))
                .on_click(cx.listener(|ed, _, window, cx| ed.test_connection(window, cx)))
                .when(busy || api_testing, crate::ui::disabled),
            )
            .child(div().flex_1())
            .child(
                group()
                    .child(wait(
                        crate::ui::btn("cancel", tr!("Cancel"), crate::ui::ButtonKind::Ghost)
                            .min_w(px(80.))
                            .on_click(cx.listener(|ed, _, window, cx| ed.request_close(window, cx))),
                    ))
                    .child(wait(
                        crate::ui::btn(
                            "save",
                            if busy { tr!("Saving…") } else { tr!("Save") },
                            crate::ui::ButtonKind::Secondary,
                        )
                        .min_w(px(80.))
                        .on_click(cx.listener(|ed, _, window, cx| ed.save(false, window, cx))),
                    ))
                    .child(wait(
                        crate::ui::btn(
                            "save-connect",
                            if self.kind == KindTag::Local {
                                tr!("Save and open")
                            } else {
                                tr!("Save and connect")
                            },
                            crate::ui::ButtonKind::Primary,
                        )
                        .on_click(cx.listener(|ed, _, window, cx| ed.save(true, window, cx))),
                    )),
            );

        let picker_overlay = self.folder_picker.as_ref().map(|picker| {
            render_folder_picker(
                tr!("Choose folder"),
                &self.containers(),
                None,
                picker,
                |ed: &mut ProfileEditor| &mut ed.folder_picker,
                |ed: &mut ProfileEditor, chosen| ed.group = chosen,
                cx,
            )
        });

        let theme_overlay = self
            .theme_picker
            .as_ref()
            .map(|picker| self.render_theme_picker(picker, cx));
        let proxmox_overlay = self
            .proxmox_picker
            .as_ref()
            .map(|picker| self.render_proxmox_picker(picker, cx));
        let nas_overlay = self
            .nas_picker
            .as_ref()
            .map(|picker| self.render_nas_picker(picker, cx));

        let kind_menu = self.kind_menu.map(|pos| self.render_kind_menu(pos, window, cx));

        // As tall on every section, so the rail doesn't move under the pointer.
        let main_dialog = crate::ui::sheet_frame(740.)
            .id("profile-editor")
            .h(px(600.))
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|ed, ev: &KeyDownEvent, window, cx| {
                if ed.proxmox_picker.is_some() {
                    if ev.keystroke.key == "escape" {
                        ed.proxmox_picker = None;
                        cx.stop_propagation();
                        cx.notify();
                    } else if ev.keystroke.key == "enter" {
                        ed.confirm_proxmox_picker(cx);
                        cx.stop_propagation();
                    }
                    return;
                }
                if ed.nas_picker.is_some() {
                    if ev.keystroke.key == "escape" {
                        ed.nas_picker = None;
                        cx.stop_propagation();
                        cx.notify();
                    } else if ev.keystroke.key == "enter" {
                        ed.confirm_nas_picker(cx);
                        cx.stop_propagation();
                    }
                    return;
                }
                if ed.theme_picker.is_some() {
                    if ev.keystroke.key == "escape" {
                        ed.close_theme_picker(window, cx);
                        cx.stop_propagation();
                    } else if ev.keystroke.key == "enter" {
                        ed.confirm_theme_picker(window, cx);
                        cx.stop_propagation();
                    }
                    return;
                }
                if ed.folder_picker.is_some() {
                    if ev.keystroke.key == "escape" {
                        ed.folder_picker = None;
                        cx.stop_propagation();
                        cx.notify();
                    } else if ev.keystroke.key == "enter" {
                        if let Some(p) = ed.folder_picker.take() {
                            ed.group = p.selected;
                            ed.update_port_placeholder(cx);
                        }
                        cx.stop_propagation();
                        cx.notify();
                    }
                    return;
                }
                if ev.keystroke.key == "escape" {
                    ed.request_close(window, cx);
                    cx.stop_propagation();
                }
            }))
            .child(crate::ui::sheet_title_bar(
                self.kind.icon(),
                if self.existing {
                    tr!("Edit connection")
                } else {
                    tr!("New connection")
                },
                crate::ui::sheet_close_btn("pe-close")
                    .on_click(cx.listener(|ed, _, window, cx| ed.request_close(window, cx))),
            ))
            .child(div().flex_1().min_h_0().flex().flex_row().child(nav).child(body))
            .children(test_bar)
            .children(api_test_bar)
            .when_some(self.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            .child(footer);

        div()
            .size_full()
            .relative()
            .flex()
            .items_center()
            .justify_center()
            // ⌘W closes what is open on top first, and asks before
            // throwing away edits, like Cancel.
            .on_action(cx.listener(|ed, _: &crate::workspace::CloseActive, window, cx| {
                if ed.kind_menu.take().is_some()
                    || ed.proxmox_picker.take().is_some()
                    || ed.nas_picker.take().is_some()
                    || ed.folder_picker.take().is_some()
                {
                    cx.notify();
                } else if ed.theme_picker.is_some() {
                    ed.close_theme_picker(window, cx);
                } else {
                    ed.request_close(window, cx);
                }
            }))
            .child(main_dialog)
            .children(picker_overlay)
            .children(theme_overlay)
            .children(proxmox_overlay)
            .children(nas_overlay)
            .children(kind_menu)
    }
}

// ---- folder dialog ------------------------------------------------------------------

pub struct GroupDialog {
    workspace: WeakEntity<Workspace>,
    /// Some(id) when editing an existing folder.
    id: Option<String>,
    parent: Option<String>,
    /// Where it was when the dialog opened.
    opened_in: Option<String>,
    /// Folders and gateways it can hang from.
    containers: Vec<Group>,
    folder_picker: Option<FolderPicker>,
    name: Entity<TextInput>,
    error: Option<String>,
    /// The folder is being saved (off the interface thread).
    saving: bool,
    focus: FocusHandle,
    _sub: Subscription,
}

impl GroupDialog {
    pub fn new(
        workspace: WeakEntity<Workspace>,
        existing: Option<Group>,
        default_parent: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let store = Store::load().unwrap_or_default();
        let text = existing.as_ref().map(|g| g.name.clone()).unwrap_or_default();
        let parent = existing.as_ref().map(|g| g.parent.clone()).unwrap_or(default_parent);
        let id = existing.map(|g| g.id);
        let name = cx.new(|cx| TextInput::new(tr!("Production, Europe, Customers…"), cx).with_text(text));
        let sub = cx.subscribe_in(&name, window, |d, _, ev: &InputEvent, window, cx| match ev {
            InputEvent::Submit => {
                if let Some(p) = d.folder_picker.take() {
                    d.parent = p.selected;
                    cx.notify();
                } else {
                    d.save(window, cx);
                }
            }
            InputEvent::Cancel => {
                if d.folder_picker.take().is_some() {
                    cx.notify();
                } else {
                    close_modal(&d.workspace, window, cx);
                }
            }
            InputEvent::Changed if d.error.take().is_some() => cx.notify(),
            _ => {}
        });
        name.read(cx).focus(window);
        Self {
            workspace,
            id,
            opened_in: parent.clone(),
            parent,
            containers: store.containers(),
            folder_picker: None,
            name,
            error: None,
            saving: false,
            focus: cx.focus_handle(),
            _sub: sub,
        }
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        let name = self.name.read(cx).text().trim().to_string();
        if name.is_empty() {
            self.error = Some(tr!("Enter a name for the folder.").into());
            cx.notify();
            return;
        }
        let id = self.id.clone();
        let parent = self.parent.clone();
        let opened_in = self.opened_in.clone();
        let job = move || {
            Store::edit(|s| {
                let valid_parent =
                    s.settle_location(id.as_deref().unwrap_or_default(), opened_in.as_deref(), parent)?;
                if s.groups
                    .iter()
                    .any(|g| g.name == name && g.parent == valid_parent && Some(&g.id) != id.as_ref())
                {
                    return Err(tr!("There is already a folder “{name}” here.", name = name));
                }
                match &id {
                    Some(id) => {
                        if let Some(g) = s.groups.iter_mut().find(|g| &g.id == id) {
                            g.name = name.clone();
                        }
                        // Guards against cycles and local shells behind a gateway.
                        if s.groups.iter().any(|g| &g.id == id && g.parent != valid_parent) {
                            s.move_folder(id, valid_parent)?;
                        }
                    }
                    None => {
                        s.create_folder(&name, valid_parent);
                    }
                }
                Ok(())
            })
        };
        self.saving = true;
        self.error = None;
        cx.notify();
        let task = cx.background_executor().spawn(async move { job() });
        cx.spawn_in(window, async move |dlg, cx| {
            let res = task.await;
            let _ = dlg.update_in(cx, |dlg, window, cx| {
                dlg.saving = false;
                match res {
                    Ok(()) => {
                        if let Some(ws) = dlg.workspace.upgrade() {
                            ws.update(cx, |ws, cx| {
                                ws.profiles_changed(cx);
                                ws.close_modal(window, cx);
                            });
                        }
                    }
                    Err(e) => {
                        dlg.error = Some(e);
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }
}

impl Render for GroupDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let title = if self.id.is_some() {
            tr!("Edit folder")
        } else if self.parent.is_some() {
            tr!("New subfolder")
        } else {
            tr!("New folder")
        };

        let location_field = folder_selector_control(
            "grp-parent-picker",
            self.parent.as_deref(),
            &self.containers,
            |d, window, cx| {
                d.folder_picker = Some(FolderPicker::new(d.parent.clone()));
                window.focus(&d.focus);
                cx.notify();
            },
            |d, cx| {
                d.parent = None;
                cx.notify();
            },
            cx,
        );
        let picker_overlay = self.folder_picker.as_ref().map(|picker| {
            render_folder_picker(
                tr!("Choose location"),
                &self.containers,
                self.id.as_deref(),
                picker,
                |d: &mut GroupDialog| &mut d.folder_picker,
                |d: &mut GroupDialog, chosen| d.parent = chosen,
                cx,
            )
        });

        let main_dialog = crate::ui::sheet_frame(440.)
            .id("group-dialog")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|d, ev: &KeyDownEvent, window, cx| {
                if d.folder_picker.is_some() {
                    if ev.keystroke.key == "escape" {
                        d.folder_picker = None;
                        cx.stop_propagation();
                        cx.notify();
                    } else if ev.keystroke.key == "enter" {
                        if let Some(p) = d.folder_picker.take() {
                            d.parent = p.selected;
                        }
                        cx.stop_propagation();
                        cx.notify();
                    }
                    return;
                }
                if ev.keystroke.key == "escape" {
                    close_modal(&d.workspace, window, cx);
                    cx.stop_propagation();
                }
            }))
            .child(crate::ui::sheet_title_bar(
                "folder",
                title,
                crate::ui::sheet_close_btn("g-close")
                    .on_click(cx.listener(|d, _, window, cx| close_modal(&d.workspace, window, cx))),
            ))
            .child(
                div()
                    .id("group-dialog-body")
                    .flex_1()
                    .min_w_0()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(SHEET_X))
                    .flex()
                    .flex_col()
                    .gap(FIELD_GAP)
                    .child(field(tr!("Name"), self.name.clone()))
                    .child(field(tr!("Location"), location_field)),
            )
            .when_some(self.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            .child(
                crate::ui::sheet_footer()
                    .child(div().flex_1())
                    .child(
                        crate::ui::btn("g-cancel", tr!("Cancel"), crate::ui::ButtonKind::Ghost)
                            .on_click(cx.listener(|d, _, window, cx| close_modal(&d.workspace, window, cx))),
                    )
                    .child(
                        crate::ui::btn("g-save", tr!("Save"), crate::ui::ButtonKind::Primary)
                            .on_click(cx.listener(|d, _, window, cx| d.save(window, cx))),
                    ),
            );

        div()
            .size_full()
            .relative()
            .flex()
            .items_center()
            .justify_center()
            .child(main_dialog)
            .children(picker_overlay)
    }
}

/// The stops an SSH connection adds of its own before its target, after the
/// gateways: the ProxyJump or the proxy of the form (Network) or, without
/// them, those that `~/.ssh/config` gives its host (`config`, with its gateway).
fn own_hops(kind: KindTag, mut config: crate::ssh::SshTarget, jump: &str, proxy: Proxy) -> Vec<String> {
    if kind != KindTag::Ssh {
        return Vec::new();
    }
    let jump = jump.trim();
    if !jump.is_empty() {
        config.proxy_jump = Some(jump.to_string());
    }
    if proxy.kind != ProxyKind::None {
        config.proxy = proxy;
    }
    config.own_hops()
}

/// Whether `name` is one a local profile got by itself, so choosing another
/// shell may rename it: none, the name of a profile saved without one
/// (in whatever language the interface had then) or a shell's short name.
fn is_auto_local_name(name: &str, shells: &[String]) -> bool {
    use crate::i18n::{Lang, tr_in};
    name.is_empty()
        || Lang::ALL.into_iter().any(|l| name == tr_in(l, "Local terminal"))
        || shells.iter().any(|s| shell_short_name(s) == name)
}

/// The type whose machines a profile is the server of, if it is one.
fn server_of(kind: &ProfileKind) -> Option<KindTag> {
    match kind {
        ProfileKind::Proxmox {
            mode: crate::proxmox::ProxmoxMode::Server,
            ..
        } => Some(KindTag::Proxmox),
        ProfileKind::TrueNas {
            mode: crate::nas::NasMode::Server,
            ..
        } => Some(KindTag::TrueNas),
        ProfileKind::Unraid {
            mode: crate::nas::NasMode::Server,
            ..
        } => Some(KindTag::Unraid),
        _ => None,
    }
}

/// The server profile a machine takes its host and credentials from: its
/// type and its id.
fn linked_to(kind: &ProfileKind) -> Option<(KindTag, &str)> {
    match kind {
        ProfileKind::Proxmox {
            server_id: Some(id), ..
        } => Some((KindTag::Proxmox, id.as_str())),
        ProfileKind::TrueNas {
            server_id: Some(id), ..
        } => Some((KindTag::TrueNas, id.as_str())),
        ProfileKind::Unraid {
            server_id: Some(id), ..
        } => Some((KindTag::Unraid, id.as_str())),
        _ => None,
    }
}

/// How many machine profiles take their connection from `server`.
fn linked_machines(profiles: &[Profile], server: &Profile) -> usize {
    let Some(tag) = server_of(&server.kind) else { return 0 };
    profiles
        .iter()
        .filter(|p| linked_to(&p.kind) == Some((tag, server.id.as_str())))
        .count()
}

/// Why a server that `n` machines are linked to has to stay their server.
fn machines_need_server(n: usize) -> String {
    if n == 1 {
        tr!("A machine is linked to this server: give it another server or a direct connection first.").into()
    } else {
        tr!(
            "{} machines are linked to this server: give them another server or a direct connection first.",
            n
        )
    }
}

fn can_copy_credentials(
    store: &Store,
    original: &Profile,
    route: &Option<crate::gateway::Gateway>,
    copy: &Profile,
) -> bool {
    store.profiles.contains(original)
        && &store.gateway_chain(original.group.as_deref()) == route
        && &store.gateway_chain(copy.group.as_deref()) == route
}

/// Whether what is saved under the id of `opened` is no longer what an
/// editor opened: it was changed in another window, by an import or by its
/// dashboard. One that was deleted hasn't changed: saving it brings it back
/// and writes over nothing. Its place may differ when the folder it was in
/// is gone, which `Store::settle_location` follows.
fn changed_since(store: &Store, opened: &Profile) -> bool {
    let Some(now) = store.profiles.iter().find(|p| p.id == opened.id) else {
        return false;
    };
    let followed = opened.group.as_deref().is_some_and(|g| !store.container_exists(g));
    let elsewhere = now.group != opened.group && !followed;
    let unplaced = |p: &Profile| Profile {
        group: None,
        ..p.clone()
    };
    elsewhere || unplaced(now) != unplaced(opened)
}

/// What a save says when [`changed_since`] stops it.
fn changed_elsewhere() -> String {
    tr!("This connection was changed somewhere else after you opened it here. Close it and open it again to edit it.")
        .into()
}

/// Why the catalogue, as it is now, can't take `profile` from an editor that
/// opened `opened` (`None` for a new profile or a copy): the saved one
/// changed meanwhile and would be written over, the server it is linked to
/// is gone (deleting one copies its settings into its machines, which this
/// would wipe), or machines linked to it would be left without their server.
fn save_refused(store: &Store, opened: Option<&Profile>, profile: &Profile) -> Option<String> {
    if opened.is_some_and(|o| changed_since(store, o)) {
        return Some(changed_elsewhere());
    }
    if let Some((tag, id)) = linked_to(&profile.kind)
        && !store
            .profiles
            .iter()
            .any(|p| p.id == id && server_of(&p.kind) == Some(tag))
    {
        return Some(
            tr!("The server this machine is linked to no longer exists: choose another one or a direct connection.")
                .into(),
        );
    }
    let saved = store.profiles.iter().find(|p| p.id == profile.id)?;
    let n = linked_machines(&store.profiles, saved);
    (n > 0 && server_of(&profile.kind) != server_of(&saved.kind)).then(|| machines_need_server(n))
}

/// The port typed in the form (`default` when empty): 1 to 65535.
fn parse_port(s: &str, default: u16) -> Result<u16, String> {
    if s.is_empty() {
        return Ok(default);
    }
    match s.parse::<u16>() {
        Ok(p) if p > 0 => Ok(p),
        _ => Err(tr!("Invalid port: “{s}” (between 1 and 65535)", s = s)),
    }
}

/// Apply the form's proxy password change when saving `profile`: if an
/// existing SSH profile's proxy or gateway route changed and the user didn't
/// type a new proxy password, retire the saved password and clear
/// `proxy.keychain_id`.
fn apply_proxy_change(
    s: &Store,
    profile: &mut Profile,
    proxy_change: Option<Option<String>>,
    changes: &mut crate::profiles::SecretChanges,
) {
    let account = crate::proxy::keychain_account(&profile.id);
    let mut change = proxy_change;
    if change.is_none()
        && let Some(prev) = s.profiles.iter().find(|p| p.id == profile.id)
    {
        let route_changed = s.gateway_chain(prev.group.as_deref()) != s.gateway_chain(profile.group.as_deref());
        let proxy_changed = !matches!((&prev.kind, &profile.kind),
            (ProfileKind::Ssh { proxy: a, .. }, ProfileKind::Ssh { proxy: b, .. }) if a.same_target(b));
        if proxy_changed || route_changed {
            if let ProfileKind::Ssh { proxy, .. } = &mut profile.kind {
                proxy.keychain_id = None;
            }
            change = Some(None);
        }
    }
    let had_saved = s.credential_slots.contains_key(&account)
        || s.profiles.iter().any(|p| {
            p.id == profile.id && matches!(&p.kind, ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.is_some())
        });
    match change {
        Some(None) if !had_saved => {}
        Some(secret) => {
            changes.insert(account, secret);
        }
        None => {}
    }
}

/// A host name, IPv4 address, IPv6 address (bare or in brackets) or, for
/// SSH, what `SshTarget::resolve` takes (`alias`, `user@host`, `host:port`,
/// `[v6]:port`). Other protocols take the port in its own field: their
/// bracketed IPv6 address comes back without the brackets.
fn check_host(host: &str, ssh: bool) -> Result<String, String> {
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(tr!("Invalid host: “{host}”", host = host));
    }
    let rest = if ssh {
        match host.rsplit_once('@') {
            Some(("", _)) => return Err(tr!("Invalid host: “{host}”", host = host)),
            Some((_, rest)) => rest,
            None => host,
        }
    } else {
        host
    };
    if rest.is_empty() {
        return Err(tr!("Invalid host: “{host}”", host = host));
    }
    if let Some(inner) = rest.strip_prefix('[') {
        let Some((v6, tail)) = inner.split_once(']') else {
            return Err(tr!("Close the IPv6 address with “]”: [2001:db8::1]").into());
        };
        if !crate::proxy::is_ipv6(v6) {
            return Err(tr!("Invalid IPv6 address: “{v6}”", v6 = v6));
        }
        return match (tail, ssh) {
            ("", false) => Ok(v6.to_string()),
            ("", true) => Ok(host.to_string()),
            (t, true)
                if t.strip_prefix(':')
                    .is_some_and(|p| parse_port(p, 0).is_ok() && !p.is_empty()) =>
            {
                Ok(host.to_string())
            }
            (_, true) => Err(tr!("Invalid host: “{host}”", host = host)),
            (_, false) => Err(tr!("Put the port in the Port field.").into()),
        };
    }
    if rest.contains(']') {
        return Err(tr!("Invalid host: “{host}”", host = host));
    }
    if rest.matches(':').count() > 1 {
        // A bare IPv6 address never carries a port.
        return if crate::proxy::is_ipv6(rest) {
            Ok(host.to_string())
        } else {
            Err(tr!("Put an IPv6 address in brackets: [2001:db8::1]").into())
        };
    }
    match rest.split_once(':') {
        Some((h, p)) if ssh && !h.is_empty() && !p.is_empty() && parse_port(p, 0).is_ok() => Ok(host.to_string()),
        Some(_) if ssh => Err(tr!("Invalid host: “{host}”", host = host)),
        Some(_) => Err(tr!("Put the port in the Port field.").into()),
        None => Ok(host.to_string()),
    }
}

/// A proxy password goes with the user in the address: alone it would never
/// be sent (nor saved).
pub(crate) fn check_proxy_password(proxy: &Proxy, password: &str) -> Result<(), String> {
    if password.is_empty() || proxy.user().is_some() {
        Ok(())
    } else {
        Err(tr!("A proxy password needs a user in the address: user@host:port.").into())
    }
}

/// A ProxyJump as OpenSSH takes it: hops separated by commas, each
/// `[user@]host[:port]`, `[user@][v6]:port` or `ssh://…`.
pub(crate) fn check_jump(jump: &str) -> Result<(), String> {
    if jump.trim().is_empty() {
        return Ok(());
    }
    for hop in jump.split(',').map(str::trim) {
        if hop.is_empty() {
            return Err(tr!("The jump hosts have an empty entry: “{jump}”", jump = jump));
        }
        let hop = hop.strip_prefix("ssh://").unwrap_or(hop);
        check_host(hop, true).map_err(|_| tr!("Invalid jump host: “{hop}”", hop = hop))?;
    }
    Ok(())
}

/// Split a line into words like a shell would: whitespace separates, single
/// and double quotes group, and a backslash takes the next character as is.
/// "A=1 B='dos tres'" into a map. A variable needs a name, without spaces or
/// control characters.
fn parse_env(line: &str) -> Result<BTreeMap<String, String>, String> {
    let mut env = BTreeMap::new();
    for pair in split_words(line)? {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| tr!("Variable without “=”: “{pair}”", pair = pair))?;
        if k.is_empty() {
            return Err(tr!("A variable has no name: “{pair}”", pair = pair));
        }
        if k.chars().any(|c| c.is_whitespace() || c.is_control()) || v.contains('\0') {
            return Err(tr!("Invalid variable name: “{k}”", k = k));
        }
        env.insert(k.to_string(), v.to_string());
    }
    Ok(env)
}

fn split_words(line: &str) -> Result<Vec<String>, String> {
    let mut words = Vec::new();
    let mut word = String::new();
    let mut started = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some('"'), '\\') => match chars.next() {
                Some(n @ ('"' | '\\')) => word.push(n),
                Some(n) => {
                    word.push('\\');
                    word.push(n);
                }
                None => word.push('\\'),
            },
            (Some(_), c) => word.push(c),
            (None, '\'' | '"') => {
                quote = Some(c);
                started = true;
            }
            (None, '\\') => {
                word.push(chars.next().unwrap_or('\\'));
                started = true;
            }
            (None, c) if c.is_whitespace() => {
                if started {
                    words.push(std::mem::take(&mut word));
                    started = false;
                }
            }
            (None, c) => {
                word.push(c);
                started = true;
            }
        }
    }
    if quote.is_some() {
        return Err(tr!("Missing closing quote").into());
    }
    if started {
        words.push(word);
    }
    Ok(words)
}

/// The inverse of `split_words` for one word.
fn quote_word(word: &str) -> String {
    let plain = !word.is_empty()
        && !word
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '\'' | '"' | '\\'));
    if plain {
        word.to_string()
    } else if !word.contains('\'') {
        format!("'{word}'")
    } else {
        format!("\"{}\"", word.replace('\\', "\\\\").replace('"', "\\\""))
    }
}

#[cfg(test)]
mod tests {
    use gpui::AssetSource;

    use super::{
        ApiEndpoint, EditorTab, Opens, THEMES, api_credentials, apply_proxy_change, changed_since, check_host,
        check_jump, check_proxy_password, is_auto_local_name, learned_nodes, linked_machines, own_hops, parse_port,
        picked_theme, quote_word, save_refused, split_words, theme_rows,
    };
    use crate::gateway::Gateway;
    use crate::profiles::{KindTag, Profile, ProfileKind, SecretChanges, Store};
    use crate::proxy::{Proxy, ProxyKind};

    /// A Proxmox cluster with two machines, a TrueNAS and an Unraid server
    /// with one each, and a machine with a host of its own.
    fn servers() -> Store {
        toml::from_str(
            r#"
[[groups]]
id = "g1"
name = "Lab"

[[profiles]]
id = "pve"
name = "Cluster"
type = "proxmox"
mode = "server"
host = "pve.lan"
user = "root@pam"

[[profiles]]
id = "vm1"
name = "web"
group = "g1"
type = "proxmox"
mode = "machine"
server_id = "pve"
node = "pve"
vmid = 100

[[profiles]]
id = "vm2"
name = "db"
type = "proxmox"
mode = "machine"
server_id = "pve"
node = "pve"
vmid = 101

[[profiles]]
id = "nas"
name = "NAS"
type = "truenas"
mode = "server"
host = "nas.lan"

[[profiles]]
id = "app"
name = "plex"
type = "truenas"
mode = "machine"
server_id = "nas"
machine = "plex"

[[profiles]]
id = "tower"
name = "Tower"
type = "unraid"
mode = "server"
host = "tower.lan"

[[profiles]]
id = "docker"
name = "Docker"
type = "unraid"
mode = "machine"
server_id = "tower"
resource = "container"
machine = "nextcloud"

[[profiles]]
id = "own"
name = "standalone"
type = "proxmox"
mode = "machine"
host = "10.0.0.9"
user = "root@pam"
node = "n1"
vmid = 7
"#,
        )
        .unwrap()
    }

    fn saved(store: &Store, id: &str) -> Profile {
        store.profiles.iter().find(|p| p.id == id).unwrap().clone()
    }

    #[test]
    fn copying_credentials_rechecks_the_source_and_both_routes() {
        let mut s = servers();
        let original = saved(&s, "pve");
        let mut copy = original.clone();
        copy.id = "copy".into();
        let route = s.gateway_chain(original.group.as_deref());
        assert!(super::can_copy_credentials(&s, &original, &route, &copy));
        copy.group = Some("missing".into());
        assert!(!super::can_copy_credentials(&s, &original, &route, &copy));
        copy.group = original.group.clone();
        s.profiles.retain(|p| p.id != original.id);
        assert!(!super::can_copy_credentials(&s, &original, &route, &copy));
    }

    #[test]
    fn a_server_with_machines_stays_their_server() {
        let s = servers();
        let (pve, nas) = (saved(&s, "pve"), saved(&s, "nas"));
        assert_eq!(linked_machines(&s.profiles, &pve), 2);
        assert_eq!(linked_machines(&s.profiles, &nas), 1);
        let tower = saved(&s, "tower");
        assert_eq!(linked_machines(&s.profiles, &tower), 1);
        let other_nas = Profile {
            id: tower.id.clone(),
            ..nas.clone()
        };
        assert!(save_refused(&s, Some(&tower), &other_nas).is_some());
        assert_eq!(linked_machines(&s.profiles, &saved(&s, "vm1")), 0);
        // Its name or its host may change.
        let mut renamed = pve.clone();
        renamed.name = "Homelab".into();
        assert_eq!(save_refused(&s, Some(&pve), &renamed), None);
        // Another protocol, the other kind of server or a machine can't take its place.
        let ssh = Profile {
            id: "pve".into(),
            ..Profile::new_ssh(None, "pve.lan")
        };
        assert!(save_refused(&s, Some(&pve), &ssh).is_some());
        let as_truenas = Profile {
            id: "pve".into(),
            ..nas.clone()
        };
        assert!(save_refused(&s, Some(&pve), &as_truenas).is_some());
        let as_machine = Profile {
            id: "pve".into(),
            ..saved(&s, "own")
        };
        assert!(save_refused(&s, Some(&pve), &as_machine).is_some());
        // Without machines it can become anything.
        let mut alone = s.clone();
        alone.profiles.retain(|p| p.id != "app");
        let nas_ssh = Profile {
            id: "nas".into(),
            ..Profile::new_ssh(None, "nas.lan")
        };
        assert_eq!(save_refused(&alone, Some(&nas), &nas_ssh), None);
        assert!(save_refused(&s, Some(&nas), &nas_ssh).is_some());
    }

    /// Deleting a server copies its host and user into its machines. An
    /// editor that had one of them open, still linked, can't save over that.
    #[test]
    fn a_machine_is_not_saved_over_what_its_deleted_server_left() {
        let before = servers();
        let opened = saved(&before, "vm1");
        let mut edited = opened.clone();
        edited.name = "web (new)".into();
        assert_eq!(save_refused(&before, Some(&opened), &edited), None);

        let mut after = before.clone();
        after.remove_profile("pve");
        let left = saved(&after, "vm1");
        assert!(matches!(&left.kind, ProfileKind::Proxmox { server_id: None, host, .. } if host == "pve.lan"));
        assert!(changed_since(&after, &opened));
        assert!(save_refused(&after, Some(&opened), &edited).is_some());
        // Nor is a new machine, or a copy, saved with a link to nothing.
        let copy = Profile {
            id: "new".into(),
            ..edited.clone()
        };
        assert!(save_refused(&after, None, &copy).is_some());
        assert_eq!(save_refused(&before, None, &copy), None);
        // The other kind of server is not its server either.
        let ProfileKind::Proxmox { server_id, .. } = &mut edited.kind else {
            panic!("a Proxmox machine");
        };
        *server_id = Some("nas".into());
        assert!(save_refused(&before, Some(&opened), &edited).is_some());
        // Once opened again, as it is now, it saves.
        assert_eq!(save_refused(&after, Some(&left), &left), None);
    }

    #[test]
    fn a_save_never_writes_over_a_change_made_elsewhere() {
        let store = servers();
        let opened = saved(&store, "own");
        assert!(!changed_since(&store, &opened));
        // Renamed in another window.
        let mut other = store.clone();
        other.profiles.iter_mut().find(|p| p.id == "own").unwrap().name = "renamed".into();
        assert!(changed_since(&other, &opened));
        assert!(save_refused(&other, Some(&opened), &opened).is_some());
        // Moved in another window.
        let mut moved = store.clone();
        moved.move_profile("own", Some("g1".into())).unwrap();
        assert!(changed_since(&moved, &opened));
        // Its folder deleted in another window: it went up with the rest,
        // and `settle_location` follows it.
        let in_folder = saved(&store, "vm1");
        let mut gone = store.clone();
        gone.remove_group("g1");
        assert_eq!(saved(&gone, "vm1").group, None);
        assert!(!changed_since(&gone, &in_folder));
        // Deleted: saving brings it back.
        let mut deleted = store.clone();
        deleted.remove_profile("own");
        assert!(!changed_since(&deleted, &opened));
        assert_eq!(save_refused(&deleted, Some(&opened), &opened), None);
    }

    #[test]
    fn an_api_test_stands_for_the_credentials_it_used() {
        let tested = api_credentials("ApiToken", "root@pam!cefiro", "secret", None);
        assert!(tested == api_credentials("ApiToken", "root@pam!cefiro", "secret", None));
        assert!(tested != api_credentials("ApiToken", "ana@pam!cefiro", "secret", None));
        assert!(tested != api_credentials("ApiToken", "root@pam!cefiro", "other", None));
        assert!(tested != api_credentials("Password", "root@pam!cefiro", "secret", None));
        // The saved secret of one profile is not another's, nor none at all.
        let saved = api_credentials("ApiToken", "root@pam!cefiro", "", Some("p1"));
        assert!(saved != api_credentials("ApiToken", "root@pam!cefiro", "", Some("p2")));
        assert!(saved != api_credentials("ApiToken", "root@pam!cefiro", "", None));
        assert!(api_credentials("a", "", "", Some("")) != api_credentials("a", "", "", None));
    }

    /// The name a profile got by itself is told in any language, not only
    /// in the one the interface has now.
    #[test]
    fn automatic_local_names() {
        let shells = ["/bin/zsh".to_string(), "/opt/homebrew/bin/fish".to_string()];
        assert!(is_auto_local_name("", &shells));
        assert!(is_auto_local_name("Local terminal", &shells));
        assert!(is_auto_local_name("Terminal local", &shells));
        assert!(is_auto_local_name("fish", &shells));
        assert!(!is_auto_local_name("Project", &shells));
        assert!(!is_auto_local_name("bash", &shells));
    }

    #[test]
    fn host_and_jump_reject_empty_hosts() {
        for bad in ["", "user@", ":2222", "user@:2222", "@host"] {
            assert!(check_host(bad, true).is_err(), "{bad:?}");
        }
        for bad in ["", ":2222"] {
            assert!(check_host(bad, false).is_err(), "{bad:?}");
        }
        for bad in ["ssh://", "ssh://user@", "ssh://:2222", "ssh://user@:2222", "a, user@"] {
            assert!(check_jump(bad).is_err(), "{bad:?}");
        }
        assert_eq!(check_host("user@host:2222", true).as_deref(), Ok("user@host:2222"));
        assert_eq!(check_host("[2001:db8::1]", false).as_deref(), Ok("2001:db8::1"));
        assert_eq!(check_host("fe80::1%en0", false).as_deref(), Ok("fe80::1%en0"));
        assert_eq!(check_host("[fe80::1%en0]", false).as_deref(), Ok("fe80::1%en0"));
        assert_eq!(
            check_host("u@[fe80::1%en0]:22", true).as_deref(),
            Ok("u@[fe80::1%en0]:22")
        );
        assert!(check_host("fe80::1%", false).is_err());
        assert!(check_host("fe80::1%en0;x", false).is_err());
        assert!(check_jump("bastion, ssh://user@jump.lan:2222, [2001:db8::1]:22").is_ok());
    }

    #[test]
    fn saving_changed_proxy_or_route_retires_saved_proxy_password() {
        let mut store = Store::default();
        store.credential_slots.insert("p-1:proxy".into(), "k-1".into());
        let mut gw = Gateway::new_socks5();
        gw.id = "gw-1".into();
        gw.name = "Office".into();
        store.gateways.push(gw);

        let mut base = Profile::new_ssh(None, "srv.lan");
        base.id = "p-1".into();
        if let ProfileKind::Ssh { proxy, .. } = &mut base.kind {
            *proxy = Proxy {
                kind: ProxyKind::Socks5,
                value: "bob@proxy.lan:1080".into(),
                keychain_id: Some("p-1:proxy".into()),
            };
        }
        store.profiles.push(base.clone());

        // Unchanged proxy and route keeps the saved password.
        let mut edited = base.clone();
        let mut changes = SecretChanges::new();
        apply_proxy_change(&store, &mut edited, None, &mut changes);
        assert!(changes.is_empty());
        assert!(matches!(&edited.kind, ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.is_some()));

        // Changed proxy address without a new password clears keychain_id and retires the slot.
        let mut edited = base.clone();
        if let ProfileKind::Ssh { proxy, .. } = &mut edited.kind {
            proxy.value = "bob@other.lan:1080".into();
        }
        let mut changes = SecretChanges::new();
        apply_proxy_change(&store, &mut edited, None, &mut changes);
        assert_eq!(changes.get("p-1:proxy"), Some(&None));
        assert!(matches!(&edited.kind, ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.is_none()));

        // Changed proxy kind without a new password also retires the slot.
        let mut edited = base.clone();
        if let ProfileKind::Ssh { proxy, .. } = &mut edited.kind {
            proxy.kind = ProxyKind::Http;
        }
        let mut changes = SecretChanges::new();
        apply_proxy_change(&store, &mut edited, None, &mut changes);
        assert_eq!(changes.get("p-1:proxy"), Some(&None));
        assert!(matches!(&edited.kind, ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.is_none()));

        // Changed gateway route without a new password retires the slot.
        let mut edited = base.clone();
        edited.group = Some("gw-1".into());
        let mut changes = SecretChanges::new();
        apply_proxy_change(&store, &mut edited, None, &mut changes);
        assert_eq!(changes.get("p-1:proxy"), Some(&None));
        assert!(matches!(&edited.kind, ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.is_none()));

        // Changed proxy address WITH a newly typed password writes the new secret.
        let mut edited = base.clone();
        if let ProfileKind::Ssh { proxy, .. } = &mut edited.kind {
            proxy.value = "bob@other.lan:1080".into();
        }
        let mut changes = SecretChanges::new();
        apply_proxy_change(&store, &mut edited, Some(Some("new-secret".into())), &mut changes);
        assert_eq!(changes.get("p-1:proxy"), Some(&Some("new-secret".into())));
        assert!(matches!(&edited.kind, ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.is_some()));
    }

    /// The nodes of a cluster get its password, so they never go with another
    /// host, port or route; typing the old one back brings them back.
    #[test]
    fn learned_nodes_stay_with_their_cluster() {
        let at = |host: &str, port, gateway: Option<Gateway>| ApiEndpoint {
            host: host.into(),
            port,
            gateway,
        };
        let nodes = ["10.0.0.2".to_string()];
        let old = at("pve.lan", 8006, None);
        assert_eq!(
            learned_nodes(&nodes, Some(&old), Some(&at("PVE.lan", 8006, None))),
            nodes
        );
        for now in [
            Some(at("other.lan", 8006, None)),
            Some(at("pve.lan", 8007, None)),
            Some(at("pve.lan", 8006, Some(Gateway::missing("gw-1")))),
            // A port that isn't one.
            None,
        ] {
            assert!(learned_nodes(&nodes, Some(&old), now.as_ref()).is_empty());
        }
        assert!(learned_nodes(&nodes, None, Some(&old)).is_empty());
    }

    #[test]
    fn a_proxy_password_needs_its_user() {
        let proxy = |value: &str| Proxy {
            kind: ProxyKind::Http,
            value: value.into(),
            keychain_id: None,
        };
        assert!(check_proxy_password(&proxy("proxy.lan:3128"), "secret").is_err());
        assert!(check_proxy_password(&proxy("proxy.lan:3128"), "").is_ok());
        assert!(check_proxy_password(&proxy("ana@proxy.lan:3128"), "secret").is_ok());
    }

    #[test]
    fn quoting_round_trips() {
        assert_eq!(split_words("-l  -c 'echo hola'").unwrap(), ["-l", "-c", "echo hola"]);
        assert_eq!(split_words(r#"A="x y" B=z\ w ''"#).unwrap(), ["A=x y", "B=z w", ""]);
        assert!(split_words("'sin cerrar").is_err());
        for w in ["simple", "con espacio", "it's", r#"both ' and ""#, "", r"back\slash"] {
            assert_eq!(split_words(&quote_word(w)).unwrap(), [w], "{w:?}");
        }
    }

    #[test]
    fn ports_go_from_1_to_65535() {
        assert_eq!(parse_port("", 22), Ok(22));
        assert_eq!(parse_port("2222", 22), Ok(2222));
        assert_eq!(parse_port("65535", 8006), Ok(65535));
        for bad in ["0", "65536", "70000", "-1", "ssh"] {
            assert!(parse_port(bad, 22).is_err(), "{bad}");
        }
    }

    #[test]
    fn only_ssh_has_hops_of_its_own() {
        let hops = |kind, config_jump: Option<&str>, jump, proxy| {
            let config = crate::ssh::SshTarget {
                proxy_jump: config_jump.map(str::to_string),
                ..Default::default()
            };
            let proxy = Proxy {
                kind: proxy,
                value: "10.0.0.1:1080".into(),
                ..Default::default()
            };
            own_hops(kind, config, jump, proxy)
        };
        assert!(hops(KindTag::Ssh, None, "", ProxyKind::None).is_empty());
        assert!(hops(KindTag::Ssh, None, "  ", ProxyKind::None).is_empty());
        assert_eq!(hops(KindTag::Ssh, None, "bastion", ProxyKind::None), ["bastion"]);
        assert_eq!(
            hops(KindTag::Ssh, None, "", ProxyKind::Socks5),
            ["SOCKS5 10.0.0.1:1080"]
        );
        // A ProxyJump from ~/.ssh/config, until the form has its own.
        assert_eq!(hops(KindTag::Ssh, Some("gate"), "", ProxyKind::None), ["gate"]);
        assert_eq!(
            hops(KindTag::Ssh, Some("gate"), "bastion", ProxyKind::None),
            ["bastion"]
        );
        // What another protocol left in the hidden SSH fields doesn't count.
        assert!(hops(KindTag::Telnet, Some("gate"), "bastion", ProxyKind::Socks5).is_empty());
    }

    #[test]
    fn the_theme_picker_takes_what_it_shows() {
        let picked = |selected: &str, query: &str| picked_theme(selected, &theme_rows(query));
        let offered: usize = theme_rows("").iter().map(|r| r.names().len()).sum();
        assert_eq!(offered, THEMES.len() + 1);
        // Without a filter, the chosen one; a theme that is gone is the app's.
        assert_eq!(picked("", ""), Some(""));
        assert_eq!(picked("Nord", ""), Some("Nord"));
        assert_eq!(picked("Gone", ""), Some(""));
        // The filter hides the app's, and Select takes the first one left
        // unless the chosen one is still there.
        assert_eq!(picked("", "nord"), Some("Nord"));
        assert_eq!(picked("Dracula", "nord"), Some("Nord"));
        assert_eq!(picked("Solarized Light", "solarized"), Some("Solarized Light"));
        assert_eq!(picked("", "solarized"), Some("Solarized Dark"));
        assert_eq!(picked("Nord", "zzz"), None);
    }

    #[test]
    fn every_section_has_an_icon() {
        for kind in KindTag::ALL {
            let path = format!("icons/{}.svg", kind.icon());
            assert!(crate::icons::Assets.load(&path).unwrap().is_some(), "{kind:?}: {path}");
            for opens in Opens::ALL {
                for tab in EditorTab::for_kind(kind, opens) {
                    let path = format!("icons/{}.svg", tab.icon());
                    assert!(crate::icons::Assets.load(&path).unwrap().is_some(), "{tab:?}: {path}");
                }
            }
        }
    }
}
