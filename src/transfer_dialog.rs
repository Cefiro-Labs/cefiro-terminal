//! «Export connections» and «Import connections» sheets (see
//! [`crate::transfer`]).
//!
//! Export: tick folders, gateways and connections (a ticked folder or
//! gateway ticks what is inside it, and what they need goes with them,
//! marked «needed»), tick the saved secrets to take along and type a
//! password twice. The file is written off the interface thread. A catalogue
//! that can't be read is said to be so, not listed as empty.
//!
//! Import: choose a file and type its password. The preview lists every
//! item with what will happen to it (new, replaces, copy, skipped), what is
//! missing and how many secrets go to the Keychain, with a choice for the
//! items that are already here. Nothing changes until «Import»; if the
//! connections changed meanwhile, the import stops and the preview is
//! redone. The preview is worked out off the interface thread too.

use std::cell::Cell;
use std::collections::BTreeSet;
use std::ops::Range;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::profiles::Store;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{surface_elevated_hover, theme, to_hsla};
use crate::transfer::{self, Bundle, Exported, Fate, Outcome, Policy, Secret, TreeItem};
use crate::ui::{self, ButtonKind, OneLine};
use crate::workspace::Workspace;

const SHEET_H: f32 = 560.;
/// Height of a list row, with the line above it.
const ROW_H: f32 = 36.;
/// Rows drawn beyond each edge of what is in sight.
const OVERSCAN: usize = 8;

/// Which sheet.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Export,
    Import,
}

/// What is running off the interface thread; the buttons wait meanwhile.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Busy {
    Exporting,
    Opening,
    /// Working out what the import would do.
    Checking,
    Importing,
}

enum Done {
    Exported(PathBuf, Exported),
    Imported(Outcome),
}

/// Open the sheet over the window's workspace. `preselect`: a folder,
/// gateway or connection to start ticked (with what is inside it).
pub fn open(mode: Mode, preselect: Option<String>, window: &mut Window, cx: &mut App) {
    let Some(Some(ws)) = window.root::<Workspace>() else {
        return;
    };
    let weak = ws.downgrade();
    let dialog = cx.new(|cx| TransferDialog::new(weak, mode, preselect, window, cx));
    ws.update(cx, |ws, cx| ws.open_modal(dialog.into(), cx));
}

pub struct TransferDialog {
    workspace: WeakEntity<Workspace>,
    mode: Mode,
    /// The catalogue as it was read (export list; import preview).
    store: Arc<Store>,
    /// Export: why the catalogue couldn't be read, when it couldn't. Then
    /// there is nothing to export, which is not having no connections.
    unreadable: Option<String>,
    /// Export: ticked items and ticked secrets (Keychain accounts).
    selected: BTreeSet<String>,
    chosen: BTreeSet<String>,
    /// Export: the list, and the positions in it that match the filter.
    items: Vec<TreeItem>,
    shown: Vec<usize>,
    /// Export: what goes in the file for `selected`, and its saved secrets.
    needed: BTreeSet<String>,
    secrets: Vec<Secret>,
    include_scripts: bool,
    filter: Entity<TextInput>,
    password: Entity<TextInput>,
    confirm: Entity<TextInput>,
    /// Import: the chosen file, what it holds once opened and the preview.
    file: Option<PathBuf>,
    /// The file chooser is open (it doesn't block the window).
    choosing: bool,
    bundle: Option<Arc<Bundle>>,
    policy: Policy,
    plan: Option<Outcome>,
    busy: Option<Busy>,
    error: Option<String>,
    done: Option<Done>,
    /// Bumped by whatever makes the answer of a running task stale.
    seq: u64,
    scroll: ScrollHandle,
    item_list: ListTop,
    secret_list: ListTop,
    plan_list: ListTop,
    focus: FocusHandle,
    _subs: Vec<Subscription>,
}

impl TransferDialog {
    fn new(
        workspace: WeakEntity<Workspace>,
        mode: Mode,
        preselect: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let (store, unreadable) = load_catalogue();
        let mut selected = BTreeSet::new();
        if let Some(id) =
            preselect.filter(|id| store.container_exists(id) || store.profiles.iter().any(|p| p.id == *id))
        {
            selected.extend(transfer::contents(&store, &id));
            selected.insert(id);
        }
        let filter = cx.new(|cx| TextInput::new(tr!("Filter"), cx).with_icon("search"));
        let hint = match mode {
            Mode::Export => tr!("At least 8 characters"),
            Mode::Import => tr!("Password of the file"),
        };
        let password = cx.new(|cx| TextInput::new(hint, cx).masked().revealable());
        let confirm = cx.new(|cx| TextInput::new(tr!("Type it again"), cx).masked().revealable());
        let mut subs = Vec::new();
        for input in [&password, &confirm] {
            subs.push(
                cx.subscribe_in(input, window, |d, _, ev: &InputEvent, window, cx| match ev {
                    InputEvent::Submit => d.primary(window, cx),
                    InputEvent::Cancel => d.close(window, cx),
                    InputEvent::Changed if d.error.take().is_some() => cx.notify(),
                    _ => {}
                }),
            );
        }
        subs.push(
            cx.subscribe_in(&filter, window, |d, _, ev: &InputEvent, window, cx| match ev {
                InputEvent::Cancel => d.close(window, cx),
                InputEvent::Changed => {
                    d.filter_items(cx);
                    cx.notify();
                }
                _ => {}
            }),
        );
        let focus = cx.focus_handle();
        window.focus(&focus);
        if mode == Mode::Import {
            cx.defer_in(window, |d, window, cx| d.choose_file(window, cx));
        }
        let items = match mode {
            Mode::Export => transfer::tree(&store),
            Mode::Import => Vec::new(),
        };
        let mut this = Self {
            workspace,
            mode,
            store: Arc::new(store),
            unreadable,
            selected,
            chosen: BTreeSet::new(),
            shown: (0..items.len()).collect(),
            items,
            needed: BTreeSet::new(),
            secrets: Vec::new(),
            include_scripts: false,
            filter,
            password,
            confirm,
            file: None,
            choosing: false,
            bundle: None,
            policy: Policy::default(),
            plan: None,
            busy: None,
            error: None,
            done: None,
            seq: 0,
            scroll: ScrollHandle::new(),
            item_list: ListTop::default(),
            secret_list: ListTop::default(),
            plan_list: ListTop::default(),
            focus,
            _subs: subs,
        };
        this.selection_changed();
        this
    }

    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Some(ws) = self.workspace.upgrade() {
            ws.update(cx, |ws, cx| ws.close_modal(window, cx));
        }
    }

    /// Enter and the footer's main button.
    fn primary(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.done.is_some() {
            self.close(window, cx);
        } else if self.mode == Mode::Export {
            self.export(window, cx);
        } else if self.bundle.is_none() {
            self.open_file(window, cx);
        } else {
            self.import(window, cx);
        }
    }

    fn fail(
        &mut self,
        message: String,
        field: Option<&Entity<TextInput>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.error = Some(message);
        if let Some(field) = field {
            field.update(cx, |i, _| i.select_all());
            field.read(cx).focus(window);
        }
        cx.notify();
    }

    fn clear_passwords(&mut self, cx: &mut Context<Self>) {
        for input in [&self.password, &self.confirm] {
            input.update(cx, |i, cx| {
                i.set_text("");
                cx.notify();
            });
        }
    }

    // ----- Export -----

    /// `selected` changed: what goes with it is worked out once, not per frame.
    fn selection_changed(&mut self) {
        self.include_scripts = false;
        self.needed = transfer::closure(&self.store, &self.selected);
        self.secrets = transfer::secrets(&self.store, &self.needed);
    }

    fn filter_items(&mut self, cx: &App) {
        let query = self.query(cx);
        self.shown = (self.items.iter().enumerate())
            .filter(|(_, i)| {
                query.is_empty() || i.name.to_lowercase().contains(&query) || i.detail.to_lowercase().contains(&query)
            })
            .map(|(ix, _)| ix)
            .collect();
    }

    fn query(&self, cx: &App) -> String {
        self.filter.read(cx).text().trim().to_lowercase()
    }

    /// Tick or untick `id` with everything inside it.
    fn toggle(&mut self, id: &str, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let mut ids = transfer::contents(&self.store, id);
        ids.insert(id.to_string());
        if self.selected.contains(id) {
            for i in &ids {
                self.selected.remove(i);
            }
        } else {
            self.selected.extend(ids);
        }
        self.selection_changed();
        self.error = None;
        cx.notify();
    }

    fn toggle_secret(&mut self, account: &str, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        if !self.chosen.remove(account) {
            self.chosen.insert(account.to_string());
        }
        cx.notify();
    }

    fn export(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.unreadable.is_some() {
            return;
        }
        if self.needed.is_empty() {
            self.fail(tr!("Choose what to export.").into(), None, window, cx);
            return;
        }
        let password = self.password.read(cx).text().to_string();
        if password.chars().count() < transfer::MIN_PASSWORD {
            let message = tr!("The password needs at least {} characters.", transfer::MIN_PASSWORD);
            let field = self.password.clone();
            self.fail(message, Some(&field), window, cx);
            return;
        }
        if password != self.confirm.read(cx).text() {
            let field = self.confirm.clone();
            self.fail(tr!("The passwords don't match.").into(), Some(&field), window, cx);
            return;
        }
        let dir = dirs::document_dir().or_else(dirs::home_dir).unwrap_or_default();
        let name = format!("{}.{}", tr!("Cefiro Terminal connections"), transfer::EXTENSION);
        let rx = cx.prompt_for_new_path(&dir, Some(&name));
        let include_scripts = self.include_scripts;
        let displayed = self.store.clone();
        let (selected, chosen) = (self.selected.clone(), self.chosen.clone());
        self.seq += 1;
        let seq = self.seq;
        self.busy = Some(Busy::Exporting);
        self.error = None;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let path = match rx.await {
                Ok(Ok(Some(path))) => Some(path),
                _ => None,
            };
            let Some(path) = path else {
                let _ = this.update(cx, |d, cx| {
                    if d.seq == seq {
                        d.busy = None;
                        cx.notify();
                    }
                });
                return;
            };
            let result = cx
                .background_executor()
                .spawn(async move {
                    let store = Store::load()?;
                    if *displayed != store {
                        return Err(tr!("Connections changed on disk. Reload and try again.").into());
                    }
                    let (text, summary) = transfer::export_with_scripts(
                        &store,
                        &selected,
                        &chosen,
                        include_scripts,
                        &password,
                        transfer::Kdf::DEFAULT,
                        crate::keychain::try_get,
                    )?;
                    let target = write_export(path, &text)?;
                    Ok::<_, String>((target, summary))
                })
                .await;
            let _ = this.update(cx, |d, cx| {
                if d.seq != seq {
                    return;
                }
                d.busy = None;
                match result {
                    Ok((path, summary)) => {
                        d.done = Some(Done::Exported(path, summary));
                        d.scroll = ScrollHandle::new();
                        d.clear_passwords(cx);
                    }
                    Err(e) => d.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ----- Import -----

    fn choose_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.choosing {
            return;
        }
        self.choosing = true;
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(tr!("Import").into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let picked = match rx.await {
                Ok(Ok(Some(paths))) => paths.into_iter().next(),
                _ => None,
            };
            let _ = this.update_in(cx, |d, window, cx| {
                d.choosing = false;
                // An import that started meanwhile goes on with its file.
                let Some(path) = picked.filter(|_| d.busy != Some(Busy::Importing) && d.done.is_none()) else {
                    return;
                };
                d.seq += 1;
                d.busy = None;
                d.file = Some(path);
                d.bundle = None;
                d.plan = None;
                d.scroll = ScrollHandle::new();
                d.error = None;
                d.password.read(cx).focus(window);
                cx.notify();
            });
        })
        .detach();
    }

    fn open_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let Some(path) = self.file.clone() else {
            self.fail(tr!("Choose the file to import.").into(), None, window, cx);
            return;
        };
        let password = self.password.read(cx).text().to_string();
        if password.is_empty() {
            let field = self.password.clone();
            self.fail(tr!("Type the file's password.").into(), Some(&field), window, cx);
            return;
        }
        self.seq += 1;
        let seq = self.seq;
        self.busy = Some(Busy::Opening);
        self.error = None;
        cx.notify();
        let policy = self.policy;
        let task = cx.background_executor().spawn(async move {
            let text = transfer::read_file(&path)?;
            let bundle = transfer::open(&text, &password)?;
            let store = Store::load().map_err(transfer::OpenError::Io)?;
            let plan = transfer::preview(&bundle, &store, policy);
            Ok::<_, transfer::OpenError>((bundle, store, plan))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |d, window, cx| {
                if d.seq != seq {
                    return;
                }
                d.busy = None;
                match result {
                    Ok((bundle, store, plan)) => {
                        d.bundle = Some(Arc::new(bundle));
                        d.store = Arc::new(store);
                        d.scroll = ScrollHandle::new();
                        d.clear_passwords(cx);
                        d.take_plan(plan);
                        window.focus(&d.focus);
                    }
                    Err(e) => {
                        let field = (e == transfer::OpenError::WrongPassword).then(|| d.password.clone());
                        d.fail(e.message(), field.as_ref(), window, cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn take_plan(&mut self, plan: Result<Outcome, String>) {
        self.plan = None;
        match plan {
            Ok(plan) => self.plan = Some(plan),
            // Why the import itself failed, if it did, says more.
            Err(e) => self.error = Some(self.error.take().unwrap_or(e)),
        }
    }

    /// Work the preview out again, off the interface thread. The old one
    /// stays in sight, but can't be imported, until the new one is ready.
    fn refresh_plan(&mut self, cx: &mut Context<Self>) {
        let Some(bundle) = self.bundle.clone() else {
            return;
        };
        self.seq += 1;
        let seq = self.seq;
        self.busy = Some(Busy::Checking);
        cx.notify();
        let (store, policy) = (self.store.clone(), self.policy);
        let task = cx
            .background_executor()
            .spawn(async move { transfer::preview(&bundle, &store, policy) });
        cx.spawn(async move |this, cx| {
            let plan = task.await;
            let _ = this.update(cx, |d, cx| {
                // Another file or another choice meanwhile.
                if d.seq != seq {
                    return;
                }
                d.busy = None;
                d.take_plan(plan);
                cx.notify();
            });
        })
        .detach();
    }

    fn set_policy(&mut self, policy: Policy, cx: &mut Context<Self>) {
        if self.busy.is_some_and(|b| b != Busy::Checking) || self.policy == policy {
            return;
        }
        self.policy = policy;
        self.error = None;
        self.refresh_plan(cx);
    }

    fn import(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy.is_some() {
            return;
        }
        let (Some(bundle), Some(plan)) = (self.bundle.clone(), self.plan.clone()) else {
            return;
        };
        if !plan.changes_anything() {
            return;
        }
        let policy = self.policy;
        self.seq += 1;
        let seq = self.seq;
        self.busy = Some(Busy::Importing);
        self.error = None;
        cx.notify();
        let workspace = self.workspace.clone();
        let task = cx.background_executor().spawn(async move {
            let result = transfer::import(&bundle, policy, &plan);
            (result, Store::load())
        });
        cx.spawn_in(window, async move |this, cx| {
            let (result, store) = task.await;
            // The sidebars follow even if the sheet was closed meanwhile.
            if result.is_ok() {
                let _ = workspace.update(cx, |ws, cx| ws.profiles_changed(cx));
            }
            let _ = this.update(cx, |d, cx| {
                if d.seq != seq {
                    return;
                }
                d.busy = None;
                if let Ok(store) = store {
                    d.store = Arc::new(store);
                }
                match result {
                    Ok(outcome) => {
                        d.done = Some(Done::Imported(outcome));
                        d.scroll = ScrollHandle::new();
                    }
                    Err(e) => {
                        d.error = Some(e);
                        d.refresh_plan(cx);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ----- Drawing -----

    /// A card with `total` rows of the same height, of which only those in
    /// sight are built: the lists scroll with the whole sheet, and a
    /// catalogue may have thousands.
    fn rows_card(&self, top: &ListTop, total: usize, mut row: impl FnMut(usize) -> Stateful<Div>) -> Div {
        let viewport = f32::from(self.scroll.bounds().size.height);
        let above = -f32::from(self.scroll.offset().y) - top.0.get();
        let range = rows_in_sight(total, above, viewport);
        let (scroll, top) = (self.scroll.clone(), top.0.clone());
        let mut card = ui::card()
            .relative()
            .child(
                canvas(
                    move |bounds, window, _| {
                        let now = f32::from(bounds.top() - scroll.offset().y - scroll.bounds().top());
                        // Something above it changed size: draw again with the right rows.
                        if (now - top.replace(now)).abs() > 1. {
                            window.request_animation_frame();
                        }
                    },
                    |_, _, _, _| {},
                )
                .absolute()
                .size_full(),
            )
            .child(div().flex_none().h(px(range.start as f32 * ROW_H)));
        for ix in range.clone() {
            card = card.child(
                div()
                    .flex_none()
                    .h(px(ROW_H))
                    .flex()
                    .flex_col()
                    .when(ix > 0, |d| d.child(ui::divider()))
                    // The hover follows the corners of the card, which don't clip it.
                    .child(
                        row(ix)
                            .flex_1()
                            .when(ix == 0, |d| d.rounded_t(px(7.)))
                            .when(ix + 1 == total, |d| d.rounded_b(px(7.))),
                    ),
            );
        }
        card.child(div().flex_none().h(px((total - range.end) as f32 * ROW_H)))
    }

    fn render_export(&self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        if let Some(why) = &self.unreadable {
            return div().child(ui::info_box(
                "alert",
                to_hsla(t.ansi[1]),
                tr!("Your connections couldn't be read"),
                why.clone(),
            ));
        }
        let busy = self.busy.is_some();
        let what = if self.items.is_empty() {
            empty_card(tr!("There are no saved connections yet."))
        } else if self.shown.is_empty() {
            empty_card(tr!("Nothing matches “{}”", self.query(cx)))
        } else {
            self.rows_card(&self.item_list, self.shown.len(), |ix| {
                let item = &self.items[self.shown[ix]];
                let on = self.selected.contains(&item.id);
                let with = !on && self.needed.contains(&item.id);
                let id = item.id.clone();
                item_row(
                    ("tx-item", ix),
                    Some(ui::check_box(on, with)),
                    item.icon,
                    &item.name,
                    &item.detail,
                    item.depth,
                )
                .when(with, |d| {
                    d.child(
                        div()
                            .flex_none()
                            .text_size(px(11.))
                            .text_color(to_hsla(t.muted))
                            .child(tr!("needed")),
                    )
                    .tooltip(ui::tooltip(tr!(
                        "Goes with what you ticked: it holds it, or a linked machine takes its settings."
                    )))
                })
                .when(!busy, |d| d.on_click(cx.listener(move |d, _, _, cx| d.toggle(&id, cx))))
            })
        };
        let heading = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(ui::heading_text(tr!("What to export")).flex_1())
            .when(!self.items.is_empty(), |d| {
                d.child(
                    ui::btn("tx-all", tr!("Select all"), ButtonKind::Ghost).when(!busy, |b| {
                        b.on_click(cx.listener(|d, _, _, cx| {
                            d.selected = d.items.iter().map(|i| i.id.clone()).collect();
                            d.selection_changed();
                            cx.notify();
                        }))
                    }),
                )
                .child(
                    ui::btn("tx-none", tr!("Select none"), ButtonKind::Ghost).when(!busy, |b| {
                        b.on_click(cx.listener(|d, _, _, cx| {
                            d.selected.clear();
                            d.selection_changed();
                            cx.notify();
                        }))
                    }),
                )
            });

        let scripts = self
            .store
            .profiles
            .iter()
            .filter(|p| self.needed.contains(&p.id) && !p.login_script.is_empty())
            .collect::<Vec<_>>();
        let count = scripts
            .iter()
            .filter(|p| p.login_script.iter().all(|s| s.secret.is_none()))
            .count();
        let secret_list = if self.secrets.is_empty() {
            empty_card(tr!("Nothing you're exporting has a saved secret."))
        } else {
            self.rows_card(&self.secret_list, self.secrets.len(), |ix| {
                let s = &self.secrets[ix];
                let account = s.account.clone();
                item_row(
                    ("tx-secret", ix),
                    Some(ui::check_box(self.chosen.contains(&s.account), false)),
                    "key",
                    &s.name,
                    s.kind.label(),
                    0,
                )
                .when(!busy, |d| {
                    d.on_click(cx.listener(move |d, _, _, cx| d.toggle_secret(&account, cx)))
                })
            })
        };

        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(heading)
                    .when(self.items.len() > 10, |d| d.child(self.filter.clone()))
                    .child(what),
            )
            .child(
                group(tr!("Saved secrets"))
                    .child(ui::note(tr!(
                        "Passwords and keys go in the file only if you tick them, encrypted like the rest."
                    )))
                    .child(secret_list)
                    .when(count > 0, |d| {
                        d.child(
                            div()
                                .id("include-scripts")
                                .flex()
                                .gap(px(8.))
                                .items_center()
                                .cursor_pointer()
                                .child(ui::check_box(self.include_scripts, false))
                                .child(
                                    ui::note(tr!("Include login scripts with plain-text replies ({})", count)).flex_1(),
                                )
                                .when(!busy, |d| {
                                    d.on_click(cx.listener(|d, _, _, cx| {
                                        d.include_scripts = !d.include_scripts;
                                        cx.notify();
                                    }))
                                }),
                        )
                    })
                    .when(scripts.len() > count, |d| {
                        d.child(ui::note(tr!(
                            "Scripts with Keychain replies are excluded ({}).",
                            scripts.len() - count
                        )))
                    }),
            )
            .child(
                group(tr!("File password"))
                    .child(
                        ui::card()
                            .p(px(16.))
                            .gap(px(8.))
                            .child(self.password.clone())
                            .child(self.confirm.clone()),
                    )
                    .child(ui::note(tr!(
                        "The file can't be opened without it, and there's no way to recover it."
                    ))),
            )
    }

    fn render_import(&self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let busy = self.busy.is_some();
        let file_name = self
            .file
            .as_ref()
            .and_then(|f| f.file_name())
            .map(|n| n.to_string_lossy().to_string());
        let Some(bundle) = &self.bundle else {
            let file_row = div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(ui::icon("file", 14., to_hsla(t.muted)))
                .child(
                    div()
                        .flex_1()
                        .one_line(file_name.clone().unwrap_or_else(|| tr!("No file chosen").into()))
                        .text_size(px(13.))
                        .when(file_name.is_none(), |d| d.text_color(to_hsla(t.muted))),
                )
                .child(
                    ui::btn("tx-choose", tr!("Choose…"), ButtonKind::Secondary)
                        .on_click(cx.listener(|d, _, window, cx| d.choose_file(window, cx)))
                        .when(busy, ui::disabled),
                );
            return group(tr!("File"))
                .child(
                    ui::card()
                        .p(px(16.))
                        .gap(px(12.))
                        .child(file_row)
                        .child(self.password.clone()),
                )
                .child(ui::note(tr!("Nothing changes until you confirm the import.")));
        };
        let Some(plan) = &self.plan else {
            return div();
        };

        let rows = self.rows_card(&self.plan_list, plan.rows.len(), |ix| {
            let row = &plan.rows[ix];
            item_row(("tx-row", ix), None, row.icon, &row.name, "", row.depth).child(fate_badge(row.fate))
        });
        let locked = busy && self.busy != Some(Busy::Checking);
        let policy_chip = |id: &'static str, label: &'static str, p: Policy| {
            ui::chip(id, label, self.policy == p).when(!locked, |c| {
                c.on_click(cx.listener(move |d, _, _, cx| d.set_policy(p, cx)))
            })
        };
        let policy_note = match self.policy {
            Policy::Skip => tr!("The ones here stay as they are."),
            Policy::Replace => {
                tr!("The file's take their place. Secrets saved here stay unless the file brings its own.")
            }
            Policy::Copy => tr!("The file's are added next to them as copies."),
        };
        let mut notices = ui::card();
        for (ix, n) in plan.notices.iter().enumerate() {
            if ix > 0 {
                notices = notices.child(ui::divider());
            }
            notices = notices.child(
                ui::card_row()
                    .flex()
                    .items_start()
                    .gap(px(8.))
                    // On the middle of the first line of the text.
                    .child(div().pt(px(3.)).child(ui::icon("alert", 14., to_hsla(t.ansi[3]))))
                    .child(div().flex_1().min_w_0().text_size(px(12.)).child(n.clone())),
            );
        }
        let made = if bundle.app.is_empty() {
            None
        } else {
            Some(tr!(
                "“{file}”, written by Cefiro Terminal {version}.",
                file = file_name.unwrap_or_default(),
                version = bundle.app
            ))
        };

        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .when_some(made, |d, m| d.child(ui::note(m)))
            .when(plan.conflicts > 0, |d| {
                d.child(
                    group(tr!("Already here"))
                        .child(div().text_size(px(13.)).child(match plan.conflicts {
                            1 => tr!("1 item of the file is already here.").to_string(),
                            n => tr!("{} items of the file are already here.", n),
                        }))
                        .child(
                            div()
                                .flex()
                                .gap(px(6.))
                                .child(policy_chip("tx-skip", tr!("Keep mine"), Policy::Skip))
                                .child(policy_chip("tx-replace", tr!("Replace them"), Policy::Replace))
                                .child(policy_chip("tx-copy", tr!("Import copies"), Policy::Copy)),
                        )
                        .child(ui::note(policy_note)),
                )
            })
            // Before the list, which may be long: nothing here goes unread.
            .when(!plan.notices.is_empty(), |d| {
                d.child(group(tr!("To check")).child(notices))
            })
            .child(
                group(tr!("What the import does"))
                    .child(rows)
                    .when(plan.secrets > 0, |d| {
                        d.child(ui::note(match plan.secrets {
                            1 => tr!("1 saved secret goes to the macOS Keychain.").to_string(),
                            n => tr!("{} saved secrets go to the macOS Keychain.", n),
                        }))
                    }),
            )
    }

    fn render_done(&self, done: &Done) -> Div {
        let t = theme();
        let (title, detail) = match done {
            Done::Exported(path, s) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let mut detail = tr!(
                    "“{file}” · Items: {items} · Secrets: {secrets}.",
                    file = name,
                    items = s.folders + s.gateways + s.connections,
                    secrets = s.secrets
                );
                if s.not_found > 0 {
                    detail = format!(
                        "{detail} {}",
                        match s.not_found {
                            1 => tr!("1 ticked secret wasn't in the Keychain.").to_string(),
                            n => tr!("{} ticked secrets weren't in the Keychain.", n),
                        }
                    );
                }
                (tr!("Exported"), detail)
            }
            Done::Imported(o) => (
                tr!("Imported"),
                tr!(
                    "{new} new, {replaced} replaced, {copied} copied, {skipped} kept as they were.",
                    new = o.count(Fate::New),
                    replaced = o.count(Fate::Replace),
                    copied = o.count(Fate::Copy),
                    skipped = o.count(Fate::Skip)
                ),
            ),
        };
        div().child(ui::info_box("check", to_hsla(t.ansi[2]), title, detail))
    }
}

/// The catalogue a sheet starts with, and why it couldn't be read when it
/// couldn't: the sheet says so instead of showing it as empty.
fn load_catalogue() -> (Store, Option<String>) {
    match Store::load() {
        Ok(store) => (store, None),
        Err(e) => (Store::default(), Some(e)),
    }
}

/// Where a list starts in the scrolling body, measured on its last frame.
#[derive(Default)]
struct ListTop(Rc<Cell<f32>>);

/// The rows of a list of `total` to draw when `above` pixels of it (negative:
/// it starts lower) are scrolled out of a `viewport` pixels tall.
fn rows_in_sight(total: usize, above: f32, viewport: f32) -> Range<usize> {
    let viewport = if viewport > 0. { viewport } else { SHEET_H };
    let count = (viewport / ROW_H).ceil() as usize + 1 + 2 * OVERSCAN;
    let first = (above / ROW_H).max(0.) as usize;
    // A list that got shorter is drawn from its end, where the scroll stops.
    let start = first.saturating_sub(OVERSCAN).min(total.saturating_sub(count));
    start..(start + count).min(total)
}

/// The save panel can authorize replacement only for the path it returned.
/// A filename we complete ourselves (“office-2026.12” has no extension of
/// ours) must still be free at publication time.
fn write_export(mut path: PathBuf, text: &str) -> Result<PathBuf, String> {
    let explicit = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case(transfer::EXTENSION));
    if !explicit {
        let mut name = path.file_name().unwrap_or_default().to_os_string();
        name.push(".");
        name.push(transfer::EXTENSION);
        path.set_file_name(name);
    }
    crate::profiles::publish_private(&path, text, explicit).map_err(|e| {
        if e.kind() == std::io::ErrorKind::AlreadyExists {
            tr!("“{}” already exists. Choose another name.", path.display())
        } else {
            tr!("Couldn't write the file: {}", e)
        }
    })?;
    Ok(path)
}

/// A row of a list: indent, check box (`lead`, for rows that can be ticked),
/// icon, name and a muted detail; the caller adds what goes at the end.
fn item_row(
    id: impl Into<ElementId>,
    lead: Option<Div>,
    icon: &'static str,
    name: &str,
    detail: &str,
    depth: usize,
) -> Stateful<Div> {
    let t = theme();
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .flex()
        .items_center()
        .gap(px(8.))
        .pr(px(16.))
        .pl(px(16. + 16. * depth.min(8) as f32))
        .when(lead.is_some(), |d| {
            d.cursor_pointer().hover(|d| d.bg(surface_elevated_hover(t)))
        })
        .children(lead)
        .child(ui::icon(icon, 14., to_hsla(t.muted)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(div().one_line(name.to_string()).text_size(px(13.)))
                .when(!detail.is_empty(), |d| {
                    d.child(
                        div()
                            .flex_1()
                            .one_line(detail.to_string())
                            .text_size(px(12.))
                            .text_color(to_hsla(t.muted)),
                    )
                }),
        )
}

/// What the import does with an item. Only a replacement has a color: it is
/// the one that changes what is already here. In a column of its own, so the
/// tags of the list line up.
fn fate_badge(fate: Fate) -> Div {
    let t = theme();
    let (label, tone) = match fate {
        Fate::New => (tr!("New"), None),
        Fate::Replace => (tr!("Replaces"), Some(t.ansi[3])),
        Fate::Copy => (tr!("Copy"), None),
        Fate::Skip => (tr!("Kept"), None),
    };
    div().flex_none().w(px(88.)).flex().child(ui::badge(t, label, tone))
}

/// A heading; the caller adds what goes under it.
fn group(title: &'static str) -> Div {
    div().flex().flex_col().gap(px(8.)).child(ui::heading_text(title))
}

/// A card with one muted line, where a list has nothing to show.
fn empty_card(text: impl Into<SharedString>) -> Div {
    ui::card().child(ui::card_row().child(ui::note(text)))
}

impl Focusable for TransferDialog {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for TransferDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let (icon, title) = match self.mode {
            Mode::Export => ("upload", tr!("Export connections")),
            Mode::Import => ("download", tr!("Import connections")),
        };
        let body = match &self.done {
            Some(done) => self.render_done(done),
            None if self.mode == Mode::Export => self.render_export(cx),
            None => self.render_import(cx),
        };
        let busy = self.busy;
        let (label, enabled) = match (&self.done, self.mode) {
            (Some(_), _) => (tr!("Done"), true),
            (None, Mode::Export) => (
                if busy.is_some() {
                    tr!("Exporting…")
                } else {
                    tr!("Export…")
                },
                busy.is_none() && self.unreadable.is_none(),
            ),
            (None, Mode::Import) if self.bundle.is_none() => (
                if busy == Some(Busy::Opening) {
                    tr!("Opening…")
                } else {
                    tr!("Open")
                },
                busy.is_none(),
            ),
            (None, Mode::Import) => (
                match busy {
                    Some(Busy::Importing) => tr!("Importing…"),
                    Some(Busy::Checking) => tr!("Checking…"),
                    _ => tr!("Import"),
                },
                busy.is_none() && self.plan.as_ref().is_some_and(Outcome::changes_anything),
            ),
        };
        // Once done it only closes the sheet.
        let kind = if self.done.is_some() {
            ButtonKind::Secondary
        } else {
            ButtonKind::Primary
        };
        let summary = (self.done.is_none() && self.mode == Mode::Export && self.unreadable.is_none()).then(|| {
            let secrets = (self.secrets.iter())
                .filter(|s| self.chosen.contains(&s.account))
                .count();
            tr!(
                "Items: {items} · Secrets: {secrets}",
                items = self.needed.len(),
                secrets = secrets
            )
        });
        let back = self.done.is_none() && self.mode == Mode::Import && self.bundle.is_some();
        let reveal = match &self.done {
            Some(Done::Exported(path, _)) => Some(path.clone()),
            _ => None,
        };

        let footer = ui::sheet_footer()
            .when(back, |f| {
                f.child(
                    ui::btn("tx-back", tr!("Choose another file"), ButtonKind::Ghost)
                        .on_click(cx.listener(|d, _, window, cx| d.choose_file(window, cx)))
                        .when(busy.is_some(), ui::disabled),
                )
            })
            .child(
                div()
                    .flex_1()
                    .one_line(summary.unwrap_or_default())
                    .text_size(px(12.))
                    .text_color(to_hsla(t.muted)),
            )
            .when_some(reveal, |f, path| {
                f.child(
                    ui::btn("tx-reveal", tr!("Show in Finder"), ButtonKind::Secondary)
                        .on_click(move |_, _, cx| cx.reveal_path(&path)),
                )
            })
            .when(self.done.is_none(), |f| {
                f.child(
                    ui::btn("tx-cancel", tr!("Cancel"), ButtonKind::Secondary)
                        .on_click(cx.listener(|d, _, window, cx| d.close(window, cx))),
                )
            })
            .child(
                ui::btn("tx-primary", label, kind)
                    .when(enabled, |b| {
                        b.on_click(cx.listener(|d, _, window, cx| d.primary(window, cx)))
                    })
                    .when(!enabled, ui::disabled),
            );

        ui::sheet_frame(600.)
            .id("transfer-dialog")
            .h(px(SHEET_H))
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|d, ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key == "escape" {
                    d.close(window, cx);
                    cx.stop_propagation();
                }
            }))
            .child(ui::sheet_title_bar(
                icon,
                title,
                ui::sheet_close_btn("tx-close").on_click(cx.listener(|d, _, window, cx| d.close(window, cx))),
            ))
            .child(
                div()
                    // Keyed by step, so a new step starts at the top.
                    .id((
                        "transfer-body",
                        usize::from(self.bundle.is_some()) + 2 * usize::from(self.done.is_some()),
                    ))
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.scroll)
                    .p(px(ui::SHEET_X))
                    .child(body),
            )
            .when_some(self.error.clone(), |d, e| d.child(ui::error_bar(e)))
            .child(footer)
    }
}

#[cfg(test)]
mod tests {
    use super::{OVERSCAN, ROW_H, load_catalogue, rows_in_sight, transfer, write_export};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn lists_draw_only_the_rows_in_sight() {
        let view = 400.;
        let seen = |above: f32| {
            let first = (above / ROW_H).max(0.) as usize;
            first..(((above + view) / ROW_H).ceil() as usize)
        };
        for above in [-80., 0., 1000., 5000. * ROW_H - view] {
            let (drawn, seen) = (rows_in_sight(5000, above, view), seen(above));
            assert!(drawn.start <= seen.start && drawn.end >= seen.end, "{above}: {drawn:?}");
            assert!(drawn.len() <= 14 + 2 * OVERSCAN, "{above}: {drawn:?}");
        }
        assert_eq!(rows_in_sight(3, 0., view), 0..3);
        assert_eq!(rows_in_sight(0, 0., view), 0..0);
        // Filtered while scrolled far down: its end shows until the scroll catches up.
        assert_eq!(rows_in_sight(3, 9000., view), 0..3);
        assert_eq!(rows_in_sight(100, 9000., view).end, 100);
        // Before the first frame.
        assert_eq!(rows_in_sight(5000, 0., 0.).start, 0);
        assert!(rows_in_sight(5000, 0., 0.).len() >= 16);
    }

    /// A `profiles.toml` that can't be read is told apart from having no
    /// connections yet.
    #[test]
    fn an_unreadable_catalogue_is_not_an_empty_one() {
        let _dir = crate::profiles::test_dir::fresh("export-unreadable");
        let (store, why) = load_catalogue();
        assert!(store.profiles.is_empty() && why.is_none(), "{why:?}");
        fs::create_dir_all(crate::profiles::config_dir()).unwrap();
        fs::write(crate::profiles::path(), "[[profiles]]\nid = \"p-1\"\nname = ").unwrap();
        let (store, why) = load_catalogue();
        assert!(store.profiles.is_empty());
        assert!(why.is_some_and(|e| e.contains("profiles.toml")));
    }

    #[test]
    fn adding_an_extension_cannot_overwrite_an_unconfirmed_export() {
        let dir = crate::profiles::test_dir::fresh("export");
        let bare = dir.0.join("office");
        let target = bare.with_extension(transfer::EXTENSION);
        assert_eq!(write_export(bare.clone(), "first").unwrap(), target);
        assert_eq!(fs::metadata(&target).unwrap().permissions().mode() & 0o777, 0o600);
        assert!(write_export(bare.clone(), "unconfirmed").is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "first");
        assert_eq!(fs::read_dir(&dir.0).unwrap().count(), 1);
        write_export(target.clone(), "confirmed").unwrap();
        assert_eq!(fs::read_to_string(&target).unwrap(), "confirmed");

        let link = dir.0.join("link");
        symlink(&target, link.with_extension(transfer::EXTENSION)).unwrap();
        assert!(write_export(link, "unconfirmed").is_err());
        assert_eq!(fs::read_to_string(&target).unwrap(), "confirmed");
    }
}
