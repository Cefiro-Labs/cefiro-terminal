//! Command palette (⇧⌘P): fuzzy search across the window's open tabs and
//! panes, every action of the menu bar (walked from the menus `main.rs`
//! installs, so labels and shortcuts are never repeated here), the Settings
//! pages, the gateways and the snippets. An action the menu bar would show
//! disabled is listed disabled and doesn't run. Escape closes it and gives
//! the focus back to where it was; a tab or pane is looked up again before
//! acting on it, in case it closed meanwhile. ⌘P stays quick connect.

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::text_input::{InputEvent, TextInput};
use crate::theme::{hairline, hairline_strong, theme, to_hsla};
use crate::ui::{self, OneLine};
use crate::workspace::Workspace;

/// At most this many results are listed.
const MAX_SHOWN: usize = 300;
const ROW_H: f32 = 32.;

// ---- matching -----------------------------------------------------------------

/// Normalize human labels without changing the displayed or inserted text.
pub(crate) fn fold(s: &str) -> String {
    use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};
    s.nfd()
        .filter(|c| !is_combining_mark(*c))
        .flat_map(char::to_lowercase)
        .collect()
}

/// How well `token` (folded, no spaces) matches `text` (folded) as a
/// subsequence: `None` if some char is missing. Starts of words and runs of
/// consecutive chars score higher; gaps and a late start lower.
pub(crate) fn fuzzy_score(token: &str, text: &str) -> Option<i32> {
    let t: Vec<char> = text.chars().collect();
    let q: Vec<char> = token.chars().collect();
    let first = *q.first()?;
    let word_start = |i: usize| i == 0 || !t[i - 1].is_alphanumeric();
    let mut best: Option<i32> = None;
    for start in (0..t.len()).filter(|&i| t[i] == first) {
        let mut score = 0;
        let mut prev: Option<usize> = None;
        let mut at = start;
        let mut ok = true;
        for &qc in &q {
            let Some(found) = (at..t.len()).find(|&i| t[i] == qc) else {
                ok = false;
                break;
            };
            score += 1;
            if word_start(found) {
                score += 8;
            }
            match prev {
                Some(p) if p + 1 == found => score += 9,
                Some(p) => score -= (found - p - 1).min(5) as i32,
                None => {}
            }
            prev = Some(found);
            at = found + 1;
        }
        if !ok {
            // A later start can't find what an earlier one could not.
            break;
        }
        score -= (start as i32).min(10) / 2;
        best = Some(best.map_or(score, |b| b.max(score)));
    }
    best
}

/// Score of `query` (free text) against an item's title and detail: every
/// word must match one of them; a match in the title counts more, and the
/// title starting with the whole query most.
pub(crate) fn item_score(query: &str, title: &str, detail: &str) -> Option<i32> {
    let q = fold(query);
    let (title, detail) = (fold(title), fold(detail));
    let mut total = 0;
    for token in q.split_whitespace() {
        let in_title = fuzzy_score(token, &title).map(|s| s + 10);
        let in_detail = fuzzy_score(token, &detail);
        total += in_title.max(in_detail)?;
    }
    if title.starts_with(q.trim()) {
        total += 20;
    }
    Some(total)
}

// ---- items ----------------------------------------------------------------------

/// What a result is, in the order they are listed with no query.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Kind {
    Tab,
    Pane,
    Action,
    Settings,
    Gateway,
    Snippet,
}

impl Kind {
    fn label(self) -> &'static str {
        match self {
            Kind::Tab => tr!("Tab"),
            Kind::Pane => tr!("Pane"),
            Kind::Action => tr!("Action"),
            Kind::Settings => tr!("Settings"),
            Kind::Gateway => tr!("Gateway"),
            Kind::Snippet => tr!("Snippet"),
        }
    }
}

/// What choosing a result does.
pub(crate) enum Target {
    /// Show the tab holding this pane.
    Tab(EntityId),
    /// Show and focus this pane.
    Pane(EntityId),
    Action(Box<dyn Action>),
    Settings(crate::settings_dialog::Tab),
    /// Edit the gateway with this id.
    Gateway(String),
    /// Insert the snippet with this id into the pane the palette was opened from.
    Snippet(crate::snippets::Snippet),
}

pub(crate) struct Item {
    pub kind: Kind,
    pub icon: &'static str,
    pub title: String,
    /// Muted text after the title (menu, tab, address…); searched too.
    pub detail: String,
    pub shortcut: Option<String>,
    /// False: listed, but it doesn't run (the menu bar shows it disabled too).
    pub enabled: bool,
    pub target: Target,
}

/// Indices of `items` matching `query`, best first; all of them, by kind,
/// for an empty query. Disabled items stay listed.
pub(crate) fn rank(items: &[Item], query: &str) -> Vec<usize> {
    if query.trim().is_empty() {
        let mut v: Vec<usize> = (0..items.len()).collect();
        v.sort_by_key(|&i| (items[i].kind, i));
        v.truncate(MAX_SHOWN);
        return v;
    }
    let mut scored: Vec<(i32, Kind, usize)> = items
        .iter()
        .enumerate()
        .filter_map(|(i, it)| item_score(query, &it.title, &it.detail).map(|s| (s, it.kind, i)))
        .collect();
    scored.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)).then(a.2.cmp(&b.2)));
    scored.into_iter().take(MAX_SHOWN).map(|(_, _, i)| i).collect()
}

/// One action of the menu bar: where it sits and its label.
pub(crate) struct MenuAction {
    /// The top menu (File, Edit…).
    pub menu: String,
    /// Submenus between the top menu and the item, joined with « › ».
    pub path: String,
    pub name: String,
    pub action: Box<dyn Action>,
}

/// Every action item of `menus`, in menu order, except `skip` (the
/// palette's own) and system menus (Services).
pub(crate) fn menu_actions(menus: &[Menu], skip: &dyn Action) -> Vec<MenuAction> {
    fn walk(items: &[MenuItem], top: &str, path: &mut Vec<String>, skip: &dyn Action, out: &mut Vec<MenuAction>) {
        for item in items {
            match item {
                MenuItem::Action { name, action, .. } if !action.partial_eq(skip) => out.push(MenuAction {
                    menu: top.to_string(),
                    path: path.join(" › "),
                    name: name.to_string(),
                    action: action.boxed_clone(),
                }),
                MenuItem::Submenu(m) => {
                    path.push(m.name.to_string());
                    walk(&m.items, top, path, skip, out);
                    path.pop();
                }
                _ => {}
            }
        }
    }
    let mut out = Vec::new();
    for m in menus {
        walk(&m.items, &m.name, &mut Vec::new(), skip, &mut out);
    }
    out
}

/// A binding as the menu bar shows it: `⇧⌘P`, `⌃⇥`…
pub(crate) fn shortcut_label(binding: &KeyBinding) -> String {
    binding
        .keystrokes()
        .iter()
        .map(|k| {
            let m = k.modifiers();
            let mut s = String::new();
            for (on, sym) in [(m.control, "⌃"), (m.alt, "⌥"), (m.shift, "⇧"), (m.platform, "⌘")] {
                if on {
                    s.push_str(sym);
                }
            }
            s.push_str(&match k.key() {
                "enter" => "↩".into(),
                "tab" => "⇥".into(),
                "escape" => "⎋".into(),
                "backspace" => "⌫".into(),
                "delete" => "⌦".into(),
                "up" => "↑".into(),
                "down" => "↓".into(),
                "left" => "←".into(),
                "right" => "→".into(),
                "space" => tr!("Space").into(),
                "pageup" => "⇞".into(),
                "pagedown" => "⇟".into(),
                "home" => "↖".into(),
                "end" => "↘".into(),
                key => key.to_uppercase(),
            });
            s
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// ---- the overlay -----------------------------------------------------------------

/// Where the focus was when the palette opened, to give it back.
#[derive(Clone)]
pub(crate) struct Restore {
    /// The active tab's focused pane (or the one focused last): where a
    /// snippet goes.
    pub pane: Option<EntityId>,
    /// The focus was inside that pane (its terminal, search box or
    /// dashboard), not elsewhere (the sidebar…).
    pub in_pane: bool,
    /// The focused element itself.
    pub handle: Option<FocusHandle>,
}

pub struct Palette {
    ws: WeakEntity<Workspace>,
    input: Entity<TextInput>,
    items: Vec<Item>,
    shown: Vec<usize>,
    selected: usize,
    scroll: ScrollHandle,
    error: Option<SharedString>,
    restore: Restore,
    _sub: Subscription,
}

impl Palette {
    pub(crate) fn new(
        ws: WeakEntity<Workspace>,
        items: Vec<Item>,
        restore: Restore,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let input = cx.new(|cx| TextInput::new(tr!("Search"), cx).with_icon("search"));
        input.read(cx).focus(window);
        let sub = cx.subscribe_in(&input, window, |p, _, ev: &InputEvent, window, cx| match ev {
            InputEvent::Changed => p.refilter(cx),
            InputEvent::Submit => p.run(p.selected, window, cx),
            InputEvent::Cancel => p.cancel(window, cx),
            InputEvent::Up => p.step(-1, cx),
            InputEvent::Down => p.step(1, cx),
        });
        let shown = rank(&items, "");
        Self {
            ws,
            input,
            items,
            shown,
            selected: 0,
            scroll: ScrollHandle::new(),
            error: None,
            restore,
            _sub: sub,
        }
    }

    pub(crate) fn restore(&self) -> &Restore {
        &self.restore
    }

    fn refilter(&mut self, cx: &mut Context<Self>) {
        self.error = None;
        self.shown = rank(&self.items, self.input.read(cx).text());
        self.selected = 0;
        self.scroll.scroll_to_item(0);
        cx.notify();
    }

    fn step(&mut self, delta: isize, cx: &mut Context<Self>) {
        if self.shown.is_empty() {
            return;
        }
        let n = self.shown.len() as isize;
        self.selected = (self.selected as isize + delta).clamp(0, n - 1) as usize;
        self.scroll.scroll_to_item(self.selected);
        self.error = None;
        cx.notify();
    }

    fn cancel(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let restore = self.restore.clone();
        if let Some(ws) = self.ws.upgrade() {
            ws.update(cx, |ws, cx| ws.close_palette(&restore, window, cx));
        }
    }

    /// Choose the `pos`-th result shown.
    fn run(&mut self, pos: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(&ix) = self.shown.get(pos) else { return };
        let Some(ws) = self.ws.upgrade() else { return };
        if let Target::Snippet(original) = &self.items[ix].target {
            match crate::snippets::load() {
                Ok(lib) if lib.find(&original.id) != Some(original) => {
                    if let Some(new) = lib.find(&original.id) {
                        let item = &mut self.items[ix];
                        item.title = new.name.clone();
                        item.detail = crate::snippets::summary(&new.text);
                        item.target = Target::Snippet(new.clone());
                    } else {
                        self.items.remove(ix);
                    }
                    self.refilter(cx);
                    self.error = Some(tr!("This snippet changed or was deleted.").into());
                    cx.notify();
                    return;
                }
                Err(e) => {
                    self.error = Some(e.into());
                    cx.notify();
                    return;
                }
                _ => {}
            }
        }
        let item = &self.items[ix];
        if !item.enabled {
            self.error = Some(tr!("“{}” is not available here.", item.title).into());
            cx.notify();
            return;
        }
        let restore = self.restore.clone();
        let result: Result<(), String> = ws.update(cx, |ws, cx| match &item.target {
            Target::Tab(id) | Target::Pane(id) => {
                // Looked up again: it may have closed while the palette was open.
                if !ws.has_pane(*id) {
                    return Err(tr!("That pane has closed.").into());
                }
                ws.close_palette(&restore, window, cx);
                ws.reveal_pane(*id, matches!(item.target, Target::Pane(_)), window, cx);
                Ok(())
            }
            Target::Action(action) => {
                ws.close_palette(&restore, window, cx);
                window.dispatch_action(action.boxed_clone(), cx);
                Ok(())
            }
            Target::Settings(tab) => {
                ws.close_palette(&restore, window, cx);
                ws.open_settings_tab(*tab, window, cx);
                Ok(())
            }
            Target::Gateway(id) => {
                let g = crate::profiles::Store::load()?
                    .gateways
                    .into_iter()
                    .find(|g| &g.id == id)
                    .ok_or_else(|| tr!("That gateway no longer exists.").to_string())?;
                ws.close_palette(&restore, window, cx);
                ws.gateway_dialog(Some(g), None, window, cx);
                Ok(())
            }
            Target::Snippet(snippet) => {
                let pane = restore
                    .pane
                    .filter(|p| ws.has_pane(*p))
                    .ok_or_else(|| tr!("Focus a terminal pane to insert a snippet.").to_string())?;
                let text = &snippet.text;
                ws.close_palette(&restore, window, cx);
                ws.insert_snippet_text(pane, text, window, cx);
                Ok(())
            }
        });
        if let Err(e) = result {
            self.error = Some(e.into());
            cx.notify();
        }
    }
}

impl Render for Palette {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let query_empty = self.input.read(cx).text().trim().is_empty();
        let mut list = div()
            .id("palette-list")
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .overflow_y_scroll()
            .track_scroll(&self.scroll)
            .px(px(8.))
            .pt(px(4.))
            .pb(px(8.));
        for (pos, &ix) in self.shown.iter().enumerate() {
            let item = &self.items[ix];
            let on = pos == self.selected;
            let secondary = if on { crate::theme::selected_muted(t) } else { t.muted };
            let fg = if item.enabled {
                to_hsla(t.foreground)
            } else {
                to_hsla(secondary)
            };
            list = list.child(
                div()
                    .id(("palette-row", pos))
                    .flex_none()
                    .h(px(ROW_H))
                    // With the list's margin and the border, the icon lands
                    // under the edge of the field (`SHEET_X`).
                    .px(px(7.))
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .rounded(px(6.))
                    .cursor_pointer()
                    .border_1()
                    .border_color(if on {
                        hairline_strong(t)
                    } else {
                        gpui::transparent_black()
                    })
                    .when(on, |d| d.bg(to_hsla(t.surface_hover)))
                    .when(!on, |d| d.hover(|d| d.bg(to_hsla(t.surface_hover).opacity(0.5))))
                    .child(ui::icon(
                        item.icon,
                        14.,
                        to_hsla(if on && item.enabled { t.foreground } else { secondary }),
                    ))
                    .child(
                        div()
                            .flex_shrink_0()
                            .max_w(relative(0.6))
                            .one_line(item.title.clone())
                            .text_size(px(13.))
                            .text_color(fg),
                    )
                    .child(
                        div()
                            .flex_1()
                            .one_line(if item.title.contains(&item.detail) {
                                String::new()
                            } else {
                                item.detail.clone()
                            })
                            .text_size(px(12.))
                            .text_color(to_hsla(secondary)),
                    )
                    .when(!item.enabled, |d| {
                        d.child(
                            div()
                                .flex_none()
                                .text_size(px(11.))
                                .text_color(to_hsla(secondary))
                                .child(tr!("Unavailable")),
                        )
                    })
                    .when_some(item.shortcut.clone().filter(|_| item.enabled), |d, s| {
                        d.child(ui::kbd(s))
                    })
                    .child(
                        div()
                            .flex_none()
                            .w(px(64.))
                            .text_right()
                            .text_size(px(11.))
                            .text_color(to_hsla(secondary))
                            .child(item.kind.label()),
                    )
                    .on_click(cx.listener(move |p, _, window, cx| {
                        p.selected = pos;
                        p.run(pos, window, cx);
                    })),
            );
        }
        if self.shown.is_empty() {
            list = list.child(
                div()
                    .px(px(8.))
                    .py(px(12.))
                    .text_size(px(13.))
                    .text_color(to_hsla(t.muted))
                    .child(if query_empty {
                        tr!("Nothing to show")
                    } else {
                        tr!("No matches")
                    }),
            );
        }
        ui::sheet_frame(640.)
            .id("command-palette")
            // Header, search, footer and nine complete results at the default scale.
            .h(px(138. + ROW_H * 9.))
            .on_key_down(cx.listener(|p, ev: &KeyDownEvent, window, cx| {
                let k = &ev.keystroke;
                let ctrl = k.modifiers.control;
                match k.key.as_str() {
                    "escape" => p.cancel(window, cx),
                    "n" if ctrl => p.step(1, cx),
                    "p" if ctrl => p.step(-1, cx),
                    "pagedown" => p.step(10, cx),
                    "pageup" => p.step(-10, cx),
                    _ => return,
                }
                cx.stop_propagation();
            }))
            .child(ui::sheet_title_bar(
                "search",
                tr!("Command palette"),
                ui::sheet_close_btn("palette-close").on_click(cx.listener(|p, _, window, cx| p.cancel(window, cx))),
            ))
            .child(
                div()
                    .flex_none()
                    .px(px(ui::SHEET_X))
                    .pt(px(12.))
                    .pb(px(8.))
                    .child(self.input.clone()),
            )
            .child(list)
            .when_some(self.error.clone(), |d, e| d.child(ui::error_bar(e)))
            .child(
                div()
                    .flex_none()
                    .px(px(ui::SHEET_X))
                    .py(px(8.))
                    .line_height(px(16.))
                    .border_t_1()
                    .border_color(hairline(t))
                    .text_size(px(11.))
                    .text_color(to_hsla(t.muted))
                    .child(tr!("↑↓ to move · Return to choose · Esc to close")),
            )
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: gpui's `test` attribute would shadow the built-in one.
    use super::{Item, Kind, Target, fold, fuzzy_score, item_score, menu_actions, rank, shortcut_label};
    use gpui::{KeyBinding, NoAction};

    fn item(kind: Kind, title: &str, detail: &str, enabled: bool) -> Item {
        Item {
            kind,
            icon: "terminal",
            title: title.into(),
            detail: detail.into(),
            shortcut: None,
            enabled,
            target: Target::Settings(crate::settings_dialog::Tab::Appearance),
        }
    }

    #[test]
    fn folding_ignores_case_and_accents() {
        assert_eq!(fold("Configuración ÑANDÚ"), "configuracion nandu");
        assert_eq!(fold("Árbol ü"), "arbol u");
    }

    #[test]
    fn fuzzy_prefers_word_starts_and_runs() {
        assert!(fuzzy_score("ns", "new split").is_some());
        assert!(fuzzy_score("xyz", "new split").is_none());
        // «sr» as the initials of «Split Right» beats a scattered match.
        let initials = fuzzy_score("sr", "split right").unwrap();
        let scattered = fuzzy_score("sr", "disarray").unwrap();
        assert!(initials > scattered, "{initials} vs {scattered}");
        // A consecutive run beats the same letters apart in one word.
        assert!(fuzzy_score("tab", "new tab").unwrap() > fuzzy_score("tab", "the label").unwrap());
        assert_eq!(fuzzy_score("", "abc"), None);
    }

    #[test]
    fn every_word_must_match_title_or_detail() {
        assert!(item_score("split down", "Split Down", "File").is_some());
        assert!(item_score("file down", "Split Down", "File").is_some());
        assert!(item_score("file zebra", "Split Down", "File").is_none());
        // Title matches outrank detail-only ones.
        assert!(item_score("file", "File Transfer", "View").unwrap() > item_score("file", "New Tab", "File").unwrap());
        // Accents and case don't matter in either language.
        assert!(item_score("configuracion", "Configuración…", "").is_some());
        assert!(item_score("AJUSTES", "Ajustes…", "Cefiro Terminal").is_some());
    }

    #[test]
    fn ranking_keeps_kinds_in_order_and_disabled_items_listed() {
        let items = vec![
            item(Kind::Snippet, "Deploy", "", true),
            item(Kind::Action, "Split Right", "File", true),
            item(Kind::Tab, "zsh", "Tab 1", true),
            item(Kind::Action, "Send BREAK (serial)", "Edit", false),
            item(Kind::Settings, "Appearance", "", true),
        ];
        assert_eq!(rank(&items, ""), [2, 1, 3, 4, 0]);
        assert_eq!(rank(&items, "break"), [3]);
        assert_eq!(rank(&items, "sr")[0], 1);
        assert!(rank(&items, "qqq").is_empty());
    }

    #[test]
    fn shortcuts_read_like_the_menu_bar() {
        let b = KeyBinding::new("cmd-shift-p", NoAction, None);
        assert_eq!(shortcut_label(&b), "⇧⌘P");
        let b = KeyBinding::new("ctrl-tab", NoAction, None);
        assert_eq!(shortcut_label(&b), "⌃⇥");
        let b = KeyBinding::new("alt-cmd-=", NoAction, None);
        assert_eq!(shortcut_label(&b), "⌥⌘=");
        let b = KeyBinding::new("cmd-up", NoAction, None);
        assert_eq!(shortcut_label(&b), "⌘↑");
    }

    /// Every menu bar action shows up once with its translated label, the
    /// palette's own item is left out, and submenus keep their path.
    #[test]
    fn walks_the_menu_bar() {
        let menus = crate::app_menus(&[]);
        let actions = menu_actions(&menus, &crate::workspace::CommandPalette);
        assert!(actions.len() > 30, "{}", actions.len());
        assert!(
            !actions
                .iter()
                .any(|a| a.action.partial_eq(&crate::workspace::CommandPalette))
        );
        assert!(actions.iter().all(|a| !a.name.is_empty() && !a.menu.is_empty()));
        let split = actions.iter().find(|a| a.name == "Split Right").unwrap();
        assert_eq!(split.menu, "File");
        assert!(actions.iter().any(|a| a.name == "Snippets…"));
        let mut names: Vec<&str> = actions.iter().map(|a| a.name.as_str()).collect();
        let before = names.len();
        names.sort();
        names.dedup();
        assert_eq!(names.len(), before, "a label appears twice in the menus");
    }
}
