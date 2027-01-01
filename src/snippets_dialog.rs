//! The Snippets sheet (Edit › Snippets…, or the command palette): a list
//! with a filter on the left and the selected snippet's name and text on the
//! right, to create, edit, search and delete them, and Insert, which types
//! the saved snippet into the pane that was focused when the sheet opened,
//! through that pane's Safe Paste preview. A sheet rather than a Settings
//! page because snippets are content acted on in a pane, like the saved
//! layouts, not a preference. Saving and deleting run off the UI thread and
//! reload the file first ([`crate::snippets::edit`]); unsaved changes are
//! never thrown away without asking.

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::snippets::{Invalid, Library, Snippet};
use crate::text_area::TextArea;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{theme, to_hsla};
use crate::ui::{self, ButtonKind};
use crate::workspace::Workspace;

const RAIL_W: f32 = 236.;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Field {
    Name,
    Text,
}

pub struct SnippetsDialog {
    ws: WeakEntity<Workspace>,
    /// The pane Insert types into.
    target: Option<EntityId>,
    library: Library,
    filter: Entity<TextInput>,
    name: Entity<TextInput>,
    text: Entity<TextArea>,
    /// The snippet shown: `None` while writing a new one.
    editing: Option<String>,
    /// Name and text as last loaded or saved, to tell unsaved changes.
    baseline: (String, String),
    error: Option<(Option<Field>, String)>,
    /// A save or delete is running.
    busy: bool,
    /// A short confirmation (“Saved”), with the generation that clears it.
    notice: Option<(u64, SharedString)>,
    notice_gen: u64,
    focus: FocusHandle,
    _subs: Vec<Subscription>,
}

impl SnippetsDialog {
    pub fn new(
        ws: WeakEntity<Workspace>,
        target: Option<EntityId>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let filter = cx.new(|cx| TextInput::new(tr!("Search snippets"), cx).with_icon("search"));
        let name = cx.new(|cx| TextInput::new(tr!("Restart the web server"), cx));
        let text = cx.new(|cx| TextArea::new(tr!("Text to insert, one or more lines"), 13, cx));
        let mut subs = Vec::new();
        subs.push(
            cx.subscribe_in(&filter, window, |d, _, ev: &InputEvent, window, cx| match ev {
                InputEvent::Changed => cx.notify(),
                InputEvent::Submit => {
                    let first = d.library.search(d.filter.read(cx).text()).first().map(|s| s.id.clone());
                    if let Some(id) = first {
                        d.select(Some(id), window, cx);
                    }
                }
                InputEvent::Cancel => d.request_close(window, cx),
                _ => {}
            }),
        );
        subs.push(
            cx.subscribe_in(&name, window, |d, _, ev: &InputEvent, window, cx| match ev {
                InputEvent::Changed => d.edited(cx),
                InputEvent::Submit => d.save(window, cx),
                InputEvent::Cancel => d.request_close(window, cx),
                _ => {}
            }),
        );
        subs.push(
            cx.subscribe_in(&text, window, |d, _, ev: &InputEvent, window, cx| match ev {
                InputEvent::Changed => d.edited(cx),
                InputEvent::Submit => d.save(window, cx),
                InputEvent::Cancel => d.request_close(window, cx),
                _ => {}
            }),
        );
        let (library, error) = match crate::snippets::load() {
            Ok(l) => (l, None),
            Err(e) => (Library::default(), Some((None, e))),
        };
        let mut d = Self {
            ws,
            target,
            library,
            filter,
            name,
            text,
            editing: None,
            baseline: (String::new(), String::new()),
            error,
            busy: false,
            notice: None,
            notice_gen: 0,
            focus: cx.focus_handle(),
            _subs: subs,
        };
        let first = d.library.snippets.first().map(|s| s.id.clone());
        d.show(first, window, cx);
        if d.editing.is_some() {
            d.filter.read(cx).focus(window);
        }
        d
    }

    fn draft(&self, cx: &App) -> (String, String) {
        (
            self.name.read(cx).text().to_string(),
            self.text.read(cx).text().to_string(),
        )
    }

    pub(crate) fn is_dirty(&self, cx: &App) -> bool {
        self.draft(cx) != self.baseline
    }

    fn edited(&mut self, cx: &mut Context<Self>) {
        if self.error.as_ref().is_some_and(|(f, _)| f.is_some()) {
            self.error = None;
        }
        self.notice = None;
        cx.notify();
    }

    /// Put snippet `id` (`None`: a blank new one) in the fields.
    fn show(&mut self, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        let snippet = id.as_deref().and_then(|id| self.library.find(id)).cloned();
        let (name, text) = snippet
            .as_ref()
            .map(|s| (s.name.clone(), s.text.clone()))
            .unwrap_or_default();
        self.editing = snippet.map(|s| s.id);
        self.name.update(cx, |i, cx| {
            i.set_text(name.clone());
            cx.notify();
        });
        self.text.update(cx, |a, cx| {
            a.set_text(text.clone());
            cx.notify();
        });
        // What the fields hold, as they normalize it.
        self.baseline = self.draft(cx);
        if self.error.as_ref().is_some_and(|(f, _)| f.is_some()) {
            self.error = None;
        }
        self.notice = None;
        if self.editing.is_none() {
            self.name.read(cx).focus(window);
        }
        cx.notify();
    }

    /// Ask before dropping unsaved changes, then run `then`.
    fn after_discard(
        &mut self,
        window: &mut Window,
        cx: &mut Context<Self>,
        then: impl FnOnce(&mut Self, &mut Window, &mut Context<Self>) + 'static,
    ) {
        if !self.is_dirty(cx) {
            then(self, window, cx);
            return;
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            tr!("Discard the changes to this snippet?"),
            None,
            &[tr!("Discard"), tr!("Cancel")],
            cx,
        );
        cx.spawn_in(window, async move |this, cx| {
            if answer.await == Ok(0) {
                let _ = this.update_in(cx, |d, window, cx| then(d, window, cx));
            }
        })
        .detach();
    }

    fn select(&mut self, id: Option<String>, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || (id.is_some() && id == self.editing) {
            return;
        }
        self.after_discard(window, cx, move |d, window, cx| d.show(id, window, cx));
    }

    pub(crate) fn request_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        self.after_discard(window, cx, |d, window, cx| {
            if let Some(ws) = d.ws.upgrade() {
                ws.update(cx, |ws, cx| ws.close_modal(window, cx));
            }
        });
    }

    fn fail(&mut self, invalid: Invalid, window: &mut Window, cx: &mut Context<Self>) {
        let field = match invalid {
            Invalid::Name(_) => {
                self.name.read(cx).focus(window);
                Field::Name
            }
            Invalid::Text(_) => {
                self.text.read(cx).focus(window);
                Field::Text
            }
        };
        self.error = Some((Some(field), invalid.message().to_string()));
        cx.notify();
    }

    fn flash(&mut self, text: SharedString, cx: &mut Context<Self>) {
        self.notice_gen += 1;
        let generation = self.notice_gen;
        self.notice = Some((generation, text));
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(std::time::Duration::from_secs(2)).await;
            let _ = this.update(cx, |d, cx| {
                if d.notice.as_ref().is_some_and(|(g, _)| *g == generation) {
                    d.notice = None;
                    cx.notify();
                }
            });
        })
        .detach();
        cx.notify();
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy || (self.editing.is_some() && !self.is_dirty(cx)) {
            return;
        }
        let (draft_name, text) = self.draft(cx);
        let id = self.editing.clone();
        if let Err(e) = self.library.validate(id.as_deref(), &draft_name, &text) {
            self.fail(e, window, cx);
            return;
        }
        self.busy = true;
        self.error = None;
        cx.notify();
        let saved_name = draft_name.trim().to_string();
        let saved_text = text.clone();
        let original = id.as_deref().and_then(|i| self.library.find(i)).cloned();
        let snippet = Snippet {
            id: id.clone().unwrap_or_else(crate::snippets::new_id),
            name: saved_name.clone(),
            text,
        };
        cx.spawn_in(window, async move |this, cx| {
            let saved_id = snippet.id.clone();
            let result = cx
                .background_executor()
                .spawn(async move {
                    crate::snippets::edit(|lib| {
                        if !lib.unchanged(&snippet.id, original.as_ref()) {
                            return Ok(Err(lib.clone()));
                        }
                        if let Err(e) = lib.validate(id.as_deref(), &snippet.name, &snippet.text) {
                            return Ok(Ok(Err(e)));
                        }
                        lib.upsert(snippet);
                        Ok(Ok(Ok(lib.clone())))
                    })
                })
                .await;
            let _ = this.update_in(cx, |d, window, cx| {
                d.busy = false;
                match result {
                    Ok(Ok(Ok(lib))) => {
                        d.library = lib;
                        d.editing = Some(saved_id);
                        let (trim_field, baseline) =
                            saved_baseline(d.name.read(cx).text(), &draft_name, saved_name, saved_text);
                        if trim_field {
                            let name = baseline.0.clone();
                            d.name.update(cx, |i, cx| {
                                i.set_text(name);
                                cx.notify();
                            });
                        }
                        d.baseline = baseline;
                        d.flash(tr!("Snippet saved").into(), cx);
                    }
                    Ok(Ok(Err(invalid))) => d.fail(invalid, window, cx),
                    Ok(Err(latest)) => d.conflict(latest, window, cx),
                    Err(e) => d.error = Some((None, e)),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn conflict(&mut self, latest: Library, window: &mut Window, cx: &mut Context<Self>) {
        let answer = window.prompt(
            PromptLevel::Warning,
            tr!("This snippet changed or was deleted."),
            Some(tr!("Reload to discard your draft or save a copy with another name.")),
            &[tr!("Save as copy"), tr!("Reload"), tr!("Cancel")],
            cx,
        );
        cx.spawn_in(window, async move |this, cx| {
            let choice = answer.await;
            let _ = this.update_in(cx, |d, window, cx| {
                match choice {
                    Ok(0) => {
                        d.library = latest;
                        d.editing = None;
                        d.baseline = Default::default();
                        d.name.read(cx).focus(window);
                        d.error = Some((Some(Field::Name), tr!("Choose a name for the copy.").into()));
                    }
                    Ok(1) => {
                        d.library = latest;
                        d.show(d.editing.clone(), window, cx);
                    }
                    _ => {}
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn delete(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(shown) = self.editing.as_deref().and_then(|id| self.library.find(id)).cloned() else {
            return;
        };
        if self.busy {
            return;
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Delete the snippet “{}”?", shown.name),
            None,
            &[tr!("Delete"), tr!("Cancel")],
            cx,
        );
        cx.spawn_in(window, async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |d, cx| {
                d.busy = true;
                cx.notify();
            });
            let result = cx
                .background_executor()
                .spawn(async move {
                    crate::snippets::edit(|lib| {
                        match lib.find(&shown.id) {
                            // Gone already: nothing to do.
                            None => {}
                            Some(now) if *now != shown => {
                                return Err(
                                    tr!("The snippet changed in another window. Check it before deleting.").into()
                                );
                            }
                            Some(_) => {
                                lib.remove(&shown.id);
                            }
                        }
                        Ok(lib.clone())
                    })
                })
                .await;
            let _ = this.update_in(cx, |d, window, cx| {
                d.busy = false;
                match result {
                    Ok(lib) => {
                        d.library = lib;
                        // Nothing to keep: the fields held the deleted snippet.
                        d.baseline = d.draft(cx);
                        let next = d.library.snippets.first().map(|s| s.id.clone());
                        d.show(next, window, cx);
                        d.flash(tr!("Snippet deleted").into(), cx);
                    }
                    Err(e) => {
                        if let Ok(lib) = crate::snippets::load() {
                            d.library = lib;
                            if !d.is_dirty(cx) {
                                let target = reload_target(&d.library, d.editing.as_deref());
                                d.show(target, window, cx);
                            }
                        }
                        d.error = Some((None, e));
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Why Insert can't run now, if it can't.
    fn insert_blocker(&self, cx: &App) -> Option<&'static str> {
        if self.editing.is_none() {
            Some(tr!("Save the snippet before inserting it."))
        } else if self.is_dirty(cx) {
            Some(tr!("Save or discard the changes before inserting."))
        } else if self.target.is_none() {
            Some(tr!("Focus a terminal pane to insert a snippet."))
        } else {
            None
        }
    }

    fn insert(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy {
            return;
        }
        if let Some(why) = self.insert_blocker(cx) {
            self.error = Some((None, why.into()));
            cx.notify();
            return;
        }
        let (Some(id), Some(target)) = (self.editing.clone(), self.target) else {
            return;
        };
        match crate::snippets::load() {
            Ok(lib) if lib.find(&id) != self.library.find(&id) => {
                self.library = lib;
                self.show(Some(id), window, cx);
                self.error = Some((None, tr!("This snippet changed or was deleted.").into()));
                cx.notify();
                return;
            }
            Err(e) => {
                self.error = Some((None, e));
                cx.notify();
                return;
            }
            _ => {}
        }
        let Some(text) = self.library.find(&id).map(|s| s.text.clone()) else {
            return;
        };
        let Some(ws) = self.ws.upgrade() else { return };
        let inserted = ws.update(cx, |ws, cx| {
            if !ws.has_pane(target) {
                return false;
            }
            ws.close_modal(window, cx);
            ws.insert_snippet_text(target, &text, window, cx);
            true
        });
        if !inserted {
            self.target = None;
            self.error = Some((None, tr!("That pane has closed.").into()));
            cx.notify();
        }
    }
}

impl Focusable for SnippetsDialog {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for SnippetsDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let query = self.filter.read(cx).text().to_string();
        let hits: Vec<(String, String)> = self
            .library
            .search(&query)
            .into_iter()
            .map(|s| (s.id.clone(), s.name.clone()))
            .collect();
        let mut list = div()
            .id("snippet-list")
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(4.))
            .overflow_y_scroll();
        for (i, (id, name)) in hits.iter().enumerate() {
            let on = self.editing.as_deref() == Some(id.as_str());
            let id = id.clone();
            list = list.child(
                ui::nav_item(("snippet-item", i), None, name.clone(), on, None)
                    .on_click(cx.listener(move |d, _, window, cx| d.select(Some(id.clone()), window, cx))),
            );
        }
        if hits.is_empty() {
            list = list.child(
                ui::note(if self.library.snippets.is_empty() {
                    tr!("No snippets yet")
                } else {
                    tr!("No matches")
                })
                .p(px(8.)),
            );
        }
        let count = self.library.snippets.len();
        let rail = div()
            .w(px(RAIL_W))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .gap(px(8.))
            .p(px(ui::SHEET_X))
            .bg(to_hsla(t.background).opacity(0.35))
            .border_r_1()
            .border_color(crate::theme::hairline(t))
            .child(self.filter.clone())
            .child(
                ui::btn_icon("snippet-new", "plus", tr!("New snippet"), ButtonKind::Secondary)
                    .w_full()
                    .on_click(cx.listener(|d, _, window, cx| d.select(None, window, cx)))
                    .when(self.busy, ui::disabled),
            )
            .child(list)
            .child(
                div()
                    .flex_none()
                    .text_size(px(11.))
                    .text_color(to_hsla(t.muted))
                    .child(if count == 1 {
                        tr!("1 snippet").to_string()
                    } else {
                        tr!("{} snippets", count)
                    }),
            );

        let body = div()
            .id(("snippet-body", self.editing.is_some() as usize))
            .flex_1()
            .min_w_0()
            .min_h_0()
            .p(px(ui::SHEET_X))
            .flex()
            .flex_col()
            .gap(px(16.))
            .child(ui::field(tr!("Name"), self.name.clone()))
            .child(ui::field_hint(
                tr!("Text"),
                self.text.clone(),
                tr!(
                    "Insert types it through the paste preview of the pane, which lists every destination. It never presses Return: line breaks at the end are left out."
                ),
            ));

        let is_new = self.editing.is_none();
        let dirty = self.is_dirty(cx);
        let blocked = self.insert_blocker(cx);
        let title = if is_new {
            tr!("New snippet").to_string()
        } else {
            format!("{} · {}", tr!("Snippets"), self.baseline.0.trim())
        };
        let insert = div()
            .flex_none()
            .relative()
            .child(
                ui::btn("snippet-insert", tr!("Insert"), ButtonKind::Secondary)
                    .on_click(cx.listener(|d, _, window, cx| d.insert(window, cx)))
                    .when(blocked.is_some() || self.busy, ui::disabled),
            )
            // While it is off, what is over it says why: on hover and on a click.
            .when_some(blocked, |d, why| {
                d.child(
                    div()
                        .id("snippet-insert-why")
                        .absolute()
                        .inset_0()
                        .tooltip(ui::tooltip(why))
                        .on_click(cx.listener(|d, _, window, cx| d.insert(window, cx))),
                )
            });
        let save_label = if self.busy { tr!("Saving…") } else { tr!("Save") };
        ui::sheet_frame(780.)
            .id("snippets-dialog")
            .h(px(580.))
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|d, ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key == "escape" {
                    d.request_close(window, cx);
                    cx.stop_propagation();
                }
            }))
            .child(ui::sheet_title_bar(
                "clipboard",
                title,
                ui::sheet_close_btn("snippets-close")
                    .on_click(cx.listener(|d, _, window, cx| d.request_close(window, cx))),
            ))
            .child(div().flex_1().min_h_0().flex().flex_row().child(rail).child(body))
            .when_some(self.error.clone(), |d, (_, e)| d.child(ui::error_bar(e)))
            .child(
                ui::sheet_footer()
                    .when(!is_new, |d| {
                        d.child(
                            ui::btn("snippet-delete", tr!("Delete…"), ButtonKind::Danger)
                                .on_click(cx.listener(|d, _, window, cx| d.delete(window, cx)))
                                .when(self.busy, ui::disabled),
                        )
                    })
                    .when_some(self.notice.clone(), |d, (_, n)| d.child(ui::notice_pill(n)))
                    .child(div().flex_1())
                    .child(
                        ui::btn("snippet-cancel", tr!("Close"), ButtonKind::Secondary)
                            .on_click(cx.listener(|d, _, window, cx| d.request_close(window, cx)))
                            .when(self.busy, ui::disabled),
                    )
                    .child(insert)
                    .child(
                        ui::btn("snippet-save", save_label, ButtonKind::Primary)
                            .on_click(cx.listener(|d, _, window, cx| d.save(window, cx)))
                            .when(!dirty || self.busy, ui::disabled),
                    ),
            )
    }
}

/// Which snippet to show after reloading `library`: the one already open if it
/// still exists, otherwise the first one in the library.
fn reload_target(library: &Library, editing: Option<&str>) -> Option<String> {
    editing
        .filter(|id| library.find(id).is_some())
        .map(str::to_owned)
        .or_else(|| library.snippets.first().map(|s| s.id.clone()))
}

/// After saving `(saved_name, saved_text)` from `draft_name`: whether the name
/// field should be updated to the trimmed `saved_name` (only when the user did
/// not edit it while saving), and the baseline to compare against future drafts.
fn saved_baseline(
    current_name: &str,
    draft_name: &str,
    saved_name: String,
    saved_text: String,
) -> (bool, (String, String)) {
    let trim_field = draft_name != saved_name && current_name == draft_name;
    (trim_field, (saved_name, saved_text))
}

#[cfg(test)]
mod tests {
    use super::{Library, Snippet, reload_target, saved_baseline};

    fn snip(id: &str, name: &str, text: &str) -> Snippet {
        Snippet {
            id: id.into(),
            name: name.into(),
            text: text.into(),
        }
    }

    #[test]
    fn reload_target_keeps_current_or_falls_back_to_first() {
        let lib = Library {
            snippets: vec![snip("a", "First", "echo 1"), snip("b", "Second", "echo 2")],
        };
        assert_eq!(reload_target(&lib, Some("b")).as_deref(), Some("b"));
        assert_eq!(reload_target(&lib, Some("gone")).as_deref(), Some("a"));
        assert_eq!(reload_target(&lib, None).as_deref(), Some("a"));
        assert_eq!(reload_target(&Library::default(), Some("gone")), None);
    }

    #[test]
    fn saved_baseline_keeps_in_flight_edits_dirty() {
        // No edits during save, already trimmed.
        let (trim, base) = saved_baseline("Deploy", "Deploy", "Deploy".into(), "make deploy".into());
        assert!(!trim);
        assert_eq!(base, ("Deploy".into(), "make deploy".into()));

        // Leading/trailing spaces trimmed on save, untouched during save: field is updated and clean.
        let (trim, base) = saved_baseline("  Deploy  ", "  Deploy  ", "Deploy".into(), "make deploy".into());
        assert!(trim);
        assert_eq!(base, ("Deploy".into(), "make deploy".into()));

        // User typed more text while fsync was in flight: baseline reflects what was saved, so draft stays dirty.
        let (trim, base) = saved_baseline("Deploy", "Deploy", "Deploy".into(), "make deploy".into());
        assert!(!trim);
        assert_ne!(("Deploy".to_string(), "make deploy --prod".to_string()), base);

        // User edited the name while fsync was in flight: don't clobber their edit, and draft stays dirty.
        let (trim, base) = saved_baseline("  Deploy 2", "  Deploy  ", "Deploy".into(), "make deploy".into());
        assert!(!trim);
        assert_ne!(("  Deploy 2".to_string(), "make deploy".to_string()), base);
    }
}
