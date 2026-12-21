//! «Export connections» and «Import connections» sheets (see
//! [`crate::transfer`]).
//!
//! Export: tick folders, gateways and connections (a ticked folder or
//! gateway ticks what is inside it, and what they need goes with them,
//! marked «needed»), tick the saved secrets to take along and type a
//! password twice. The file is written off the interface thread.
//!
//! Import: choose a file and type its password. The preview lists every
//! item with what will happen to it (new, replaces, copy, skipped), what is
//! missing and how many secrets go to the Keychain, with a choice for the
//! items that are already here. Nothing changes until «Import»; if the
//! connections changed meanwhile, the import stops and the preview is
//! redone.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::profiles::Store;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{accent_text, hairline_strong, on_accent, theme, to_hsla};
use crate::transfer::{self, Bundle, Exported, Fate, Outcome, Policy, TreeItem};
use crate::ui::{self, ButtonKind};
use crate::workspace::Workspace;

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
    store: Store,
    /// Export: ticked items and ticked secrets (Keychain accounts).
    selected: BTreeSet<String>,
    chosen: BTreeSet<String>,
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
        let store = Store::load().unwrap_or_default();
        let mut selected = BTreeSet::new();
        if let Some(id) = preselect.filter(|id| transfer::name_of(&store, id) != *id) {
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
                InputEvent::Changed => cx.notify(),
                _ => {}
            }),
        );
        let focus = cx.focus_handle();
        window.focus(&focus);
        if mode == Mode::Import {
            cx.defer_in(window, |d, window, cx| d.choose_file(window, cx));
        }
        Self {
            workspace,
            mode,
            store,
            selected,
            chosen: BTreeSet::new(),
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
            focus,
            _subs: subs,
        }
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
        if self.busy.is_some() {
            return;
        }
        if transfer::closure(&self.store, &self.selected).is_empty() {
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
                    let (text, summary) = transfer::export(
                        &store,
                        &selected,
                        &chosen,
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
        let task = cx.background_executor().spawn(async move {
            let text = transfer::read_file(&path)?;
            let bundle = transfer::open(&text, &password)?;
            let store = Store::load().map_err(transfer::OpenError::Io)?;
            Ok::<_, transfer::OpenError>((bundle, store))
        });
        cx.spawn_in(window, async move |this, cx| {
            let result = task.await;
            let _ = this.update_in(cx, |d, window, cx| {
                if d.seq != seq {
                    return;
                }
                d.busy = None;
                match result {
                    Ok((bundle, store)) => {
                        d.bundle = Some(Arc::new(bundle));
                        d.store = store;
                        d.clear_passwords(cx);
                        d.refresh_plan();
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

    fn refresh_plan(&mut self) {
        self.plan = None;
        if let Some(bundle) = &self.bundle {
            match transfer::preview(bundle, &self.store, self.policy) {
                Ok(plan) => self.plan = Some(plan),
                Err(e) => self.error = Some(e),
            }
        }
    }

    fn set_policy(&mut self, policy: Policy, cx: &mut Context<Self>) {
        if self.busy.is_some() || self.policy == policy {
            return;
        }
        self.policy = policy;
        self.error = None;
        self.refresh_plan();
        cx.notify();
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
                    d.store = store;
                }
                match result {
                    Ok(outcome) => d.done = Some(Done::Imported(outcome)),
                    Err(e) => {
                        d.refresh_plan();
                        d.error = Some(e);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    // ----- Drawing -----

    fn render_export(&self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let needed = transfer::closure(&self.store, &self.selected);
        let items = transfer::tree(&self.store);
        let query = self.filter.read(cx).text().trim().to_lowercase();
        let shown: Vec<&TreeItem> = items
            .iter()
            .filter(|i| {
                query.is_empty() || i.name.to_lowercase().contains(&query) || i.detail.to_lowercase().contains(&query)
            })
            .collect();
        let busy = self.busy.is_some();

        let mut list = ui::card();
        for (ix, item) in shown.iter().enumerate() {
            let on = self.selected.contains(&item.id);
            let with = !on && needed.contains(&item.id);
            let id = item.id.clone();
            if ix > 0 {
                list = list.child(ui::divider());
            }
            list = list.child(
                item_row(
                    ("tx-item", ix),
                    Some(tick(on, with)),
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
                .when(!busy, |d| d.on_click(cx.listener(move |d, _, _, cx| d.toggle(&id, cx)))),
            );
        }
        let what = if items.is_empty() {
            note(tr!("There are no saved connections yet."))
        } else if shown.is_empty() {
            note(tr!("Nothing matches “{}”.", query))
        } else {
            list
        };
        let all_ids: BTreeSet<String> = items.iter().map(|i| i.id.clone()).collect();
        let heading = div()
            .flex()
            .items_center()
            .gap(px(6.))
            .child(div().flex_1().child(ui::section_heading(tr!("WHAT TO EXPORT"))))
            .when(!items.is_empty(), |d| {
                d.child(
                    ui::btn("tx-all", tr!("Select all"), ButtonKind::Ghost).when(!busy, |b| {
                        b.on_click(cx.listener(move |d, _, _, cx| {
                            d.selected = all_ids.clone();
                            cx.notify();
                        }))
                    }),
                )
                .child(
                    ui::btn("tx-none", tr!("Select none"), ButtonKind::Ghost).when(!busy, |b| {
                        b.on_click(cx.listener(|d, _, _, cx| {
                            d.selected.clear();
                            cx.notify();
                        }))
                    }),
                )
            });

        let secrets = transfer::secrets(&self.store, &needed);
        let mut secret_list = ui::card();
        for (ix, s) in secrets.iter().enumerate() {
            let account = s.account.clone();
            if ix > 0 {
                secret_list = secret_list.child(ui::divider());
            }
            secret_list = secret_list.child(
                item_row(
                    ("tx-secret", ix),
                    Some(tick(self.chosen.contains(&s.account), false)),
                    "key",
                    &transfer::name_of(&self.store, &s.owner),
                    s.kind.label(),
                    0,
                )
                .when(!busy, |d| {
                    d.on_click(cx.listener(move |d, _, _, cx| d.toggle_secret(&account, cx)))
                }),
            );
        }

        div()
            .flex()
            .flex_col()
            .gap(px(18.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(heading)
                    .when(items.len() > 10, |d| d.child(self.filter.clone()))
                    .child(what),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(ui::section_heading(tr!("SAVED SECRETS")))
                    .child(muted(tr!(
                        "Passwords and keys go in the file only if you tick them, encrypted like the rest."
                    )))
                    .child(if secrets.is_empty() {
                        note(tr!("Nothing you're exporting has a saved secret."))
                    } else {
                        secret_list
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(ui::section_heading(tr!("FILE PASSWORD")))
                    .child(
                        ui::card()
                            .p(px(12.))
                            .gap(px(8.))
                            .child(self.password.clone())
                            .child(self.confirm.clone()),
                    )
                    .child(muted(tr!(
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
                .gap(px(9.))
                .child(ui::icon("file", 15., to_hsla(t.muted)))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .text_size(px(12.5))
                        .when(file_name.is_none(), |d| d.text_color(to_hsla(t.muted)))
                        .child(file_name.clone().unwrap_or_else(|| tr!("No file chosen").into())),
                )
                .child(
                    ui::btn("tx-choose", tr!("Choose…"), ButtonKind::Secondary)
                        .when(busy, |b| b.opacity(0.5))
                        .when(!busy, |b| {
                            b.on_click(cx.listener(|d, _, window, cx| d.choose_file(window, cx)))
                        }),
                );
            return div()
                .flex()
                .flex_col()
                .gap(px(6.))
                .child(ui::section_heading(tr!("FILE")))
                .child(
                    ui::card()
                        .p(px(12.))
                        .gap(px(10.))
                        .child(file_row)
                        .child(self.password.clone()),
                )
                .child(muted(tr!("Nothing changes until you confirm the import.")));
        };
        let Some(plan) = &self.plan else {
            return div();
        };

        let mut rows = ui::card();
        for (ix, row) in plan.rows.iter().enumerate() {
            if ix > 0 {
                rows = rows.child(ui::divider());
            }
            rows = rows
                .child(item_row(("tx-row", ix), None, row.icon, &row.name, "", row.depth).child(fate_pill(row.fate)));
        }
        let policy_chip = |id: &'static str, label: &'static str, p: Policy| {
            ui::chip(id, label, self.policy == p).when(!busy, |c| {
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
                div()
                    .flex()
                    .items_start()
                    .gap(px(9.))
                    .px(px(12.))
                    .py(px(8.))
                    .child(div().pt(px(1.)).child(ui::icon("alert", 14., to_hsla(t.ansi[3]))))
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
            .gap(px(18.))
            .when_some(made, |d, m| d.child(muted(m)))
            .when(plan.conflicts > 0, |d| {
                d.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(ui::section_heading(tr!("ALREADY HERE")))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .child(tr!("{} item(s) of the file are already here.", plan.conflicts)),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(px(6.))
                                .child(policy_chip("tx-skip", tr!("Keep mine"), Policy::Skip))
                                .child(policy_chip("tx-replace", tr!("Replace them"), Policy::Replace))
                                .child(policy_chip("tx-copy", tr!("Import copies"), Policy::Copy)),
                        )
                        .child(muted(policy_note)),
                )
            })
            // Before the list, which may be long: nothing here goes unread.
            .when(!plan.notices.is_empty(), |d| {
                d.child(
                    div()
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(ui::section_heading(tr!("TO CHECK")))
                        .child(notices),
                )
            })
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(ui::section_heading(tr!("WHAT THE IMPORT DOES")))
                    .child(rows)
                    .when(plan.secrets > 0, |d| {
                        d.child(muted(tr!("{} saved secret(s) go to the macOS Keychain.", plan.secrets)))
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
                    "“{file}”: {items} item(s) and {secrets} secret(s).",
                    file = name,
                    items = s.folders + s.gateways + s.connections,
                    secrets = s.secrets
                );
                if s.not_found > 0 {
                    detail = format!(
                        "{detail} {}",
                        tr!("{} ticked secret(s) weren't in the Keychain.", s.not_found)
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
        .gap(px(9.))
        .pr(px(12.))
        .pl(px(12. + 16. * depth.min(8) as f32))
        .py(px(7.))
        .when(lead.is_some(), |d| {
            d.cursor_pointer().hover(|d| d.bg(to_hsla(t.surface_hover)))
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
                .child(div().min_w_0().truncate().text_size(px(12.5)).child(name.to_string()))
                .when(!detail.is_empty(), |d| {
                    d.child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .text_size(px(11.5))
                            .text_color(to_hsla(t.muted))
                            .child(detail.to_string()),
                    )
                }),
        )
}

/// A check box: ticked, ticked because something else needs it (`with`), or empty.
fn tick(on: bool, with: bool) -> Div {
    let t = theme();
    let accent = to_hsla(t.accent);
    div()
        .flex_none()
        .size(px(17.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(5.))
        .border_1()
        .border_color(if on || with { accent } else { hairline_strong(t) })
        .when(on, |d| d.bg(accent))
        .when(with, |d| d.bg(accent.opacity(0.4)))
        .when(on || with, |d| d.child(ui::icon("check", 11., on_accent(t))))
}

fn fate_pill(fate: Fate) -> Div {
    let t = theme();
    let (label, color) = match fate {
        Fate::New => (tr!("New"), to_hsla(t.ansi[2])),
        Fate::Replace => (tr!("Replaces"), to_hsla(t.ansi[3])),
        Fate::Copy => (tr!("Copy"), accent_text(t)),
        Fate::Skip => (tr!("Kept"), to_hsla(t.muted)),
    };
    div()
        .flex_none()
        .px(px(7.))
        .h(px(19.))
        .flex()
        .items_center()
        .rounded_full()
        .border_1()
        .border_color(color.opacity(0.45))
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(color)
        .child(label)
}

fn muted(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.5))
        .text_color(to_hsla(theme().muted))
        .child(text.into())
}

/// A card with one muted line, where a list has nothing to show.
fn note(text: impl Into<SharedString>) -> Div {
    ui::card().px(px(12.)).py(px(10.)).child(muted(text))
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
                busy.is_none(),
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
                if busy == Some(Busy::Importing) {
                    tr!("Importing…")
                } else {
                    tr!("Import")
                },
                busy.is_none() && self.plan.as_ref().is_some_and(Outcome::changes_anything),
            ),
        };
        let summary = (self.done.is_none() && self.mode == Mode::Export).then(|| {
            let needed = transfer::closure(&self.store, &self.selected);
            let secrets = transfer::secrets(&self.store, &needed)
                .into_iter()
                .filter(|s| self.chosen.contains(&s.account))
                .count();
            tr!(
                "{items} item(s) · {secrets} secret(s)",
                items = needed.len(),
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
                        .when(busy.is_some(), |b| b.opacity(0.5))
                        .when(busy.is_none(), |b| {
                            b.on_click(cx.listener(|d, _, window, cx| d.choose_file(window, cx)))
                        }),
                )
            })
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(11.5))
                    .text_color(to_hsla(t.muted))
                    .children(summary),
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
                ui::btn("tx-primary", label, ButtonKind::Primary)
                    .when(!enabled, |b| b.opacity(0.5).cursor_default())
                    .when(enabled, |b| {
                        b.on_click(cx.listener(|d, _, window, cx| d.primary(window, cx)))
                    }),
            );

        ui::sheet_frame(600.)
            .id("transfer-dialog")
            .h(px(560.))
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
                    .p(px(18.))
                    .child(body),
            )
            .when_some(self.error.clone(), |d, e| d.child(ui::error_bar(e)))
            .child(footer)
    }
}

#[cfg(test)]
mod tests {
    use super::{transfer, write_export};
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};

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
