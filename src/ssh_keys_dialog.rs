//! «Install public key» sheet of an SSH pane (`ssh-copy-id`): names the
//! server, account and route the key goes to, lets the user pick a public
//! key from `~/.ssh` (or another `.pub` file) or make a new Ed25519 pair, shows
//! the exact line and fingerprint that will be added, and installs it over
//! the tab's connection (see `ssh_keys.rs`). Only the public key is sent.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::ssh::{HandleSlot, SshTarget, runtime};
use crate::ssh_keys::{CancelInstall, Installed, PublicKeyInfo};
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{accent_text, hairline, mono_font, surface_input, theme, to_hsla};
use crate::ui::ButtonKind;
use crate::workspace::Workspace;

/// How long a confirmation ("Copied!") stays on its button.
const NOTICE_TIME: Duration = Duration::from_millis(1800);

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// A public key the Mac already has.
    Existing,
    /// Make a new pair first.
    Generate,
}

/// Where the install stands.
enum Run {
    Idle,
    Installing(CancelInstall),
    Done(Installed, String),
}

pub struct SshKeysDialog {
    target: SshTarget,
    /// Gateways and jump hosts, as text; empty = straight from this Mac.
    route: String,
    slot: HandleSlot,
    ssh_dir: PathBuf,
    keys: Vec<PublicKeyInfo>,
    chosen: Option<PathBuf>,
    mode: Mode,
    path: Entity<TextInput>,
    comment: Entity<TextInput>,
    pass: Entity<TextInput>,
    confirm: Entity<TextInput>,
    generating: bool,
    run: Run,
    error: Option<String>,
    copied: Option<Instant>,
    focus: FocusHandle,
    _subs: Vec<Subscription>,
}

/// Open the sheet for the SSH pane connected through `slot`.
pub fn open(target: SshTarget, route: String, slot: HandleSlot, window: &mut Window, cx: &mut App) {
    let Some(Some(ws)) = window.root::<Workspace>() else {
        return;
    };
    let dialog = cx.new(|cx| SshKeysDialog::new(target, route, slot, window, cx));
    ws.update(cx, |ws, cx| ws.open_modal(dialog.into(), cx));
}

impl SshKeysDialog {
    fn new(target: SshTarget, route: String, slot: HandleSlot, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let ssh_dir = dirs::home_dir().unwrap_or_default().join(".ssh");
        let keys = crate::ssh_keys::public_keys_in(&ssh_dir);
        let path = cx.new(|cx| {
            let mut i = TextInput::new("~/.ssh/id_ed25519", cx);
            i.set_text(tilde(&crate::ssh_keys::free_key_path(&ssh_dir)));
            i
        });
        let comment = cx.new(|cx| {
            let mut i = TextInput::new(tr!("Comment (optional)"), cx);
            i.set_text(crate::ssh_keys::default_comment());
            i
        });
        let pass = cx.new(|cx| {
            TextInput::new(tr!("Passphrase (recommended)"), cx)
                .masked()
                .revealable()
        });
        let confirm = cx.new(|cx| TextInput::new(tr!("Repeat the passphrase"), cx).masked());
        let mut subs = Vec::new();
        for input in [&path, &comment, &pass, &confirm] {
            subs.push(
                cx.subscribe_in(input, window, |d: &mut Self, _, ev: &InputEvent, window, cx| match ev {
                    InputEvent::Submit => d.generate(window, cx),
                    InputEvent::Cancel => d.close(window, cx),
                    InputEvent::Changed if d.error.take().is_some() => cx.notify(),
                    _ => {}
                }),
            );
        }
        // An Ed25519 key first, the usual choice.
        let chosen = keys
            .iter()
            .find(|k| k.kind == "ED25519")
            .or(keys.first())
            .map(|k| k.path.clone());
        let mode = if keys.is_empty() {
            Mode::Generate
        } else {
            Mode::Existing
        };
        let focus = cx.focus_handle();
        if mode == Mode::Generate {
            path.read(cx).focus(window);
        } else {
            window.focus(&focus);
        }
        Self {
            target,
            route,
            slot,
            ssh_dir,
            keys,
            chosen,
            mode,
            path,
            comment,
            pass,
            confirm,
            generating: false,
            run: Run::Idle,
            error: None,
            copied: None,
            focus,
            _subs: subs,
        }
    }

    fn busy(&self) -> bool {
        self.generating || matches!(self.run, Run::Installing(_))
    }

    /// Esc, ×, Cancel: an install under way is stopped before it writes.
    fn close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if let Run::Installing(c) = &self.run {
            c.cancel();
        }
        crate::ui::close_active_modal(window, cx);
    }

    fn selected(&self) -> Option<&PublicKeyInfo> {
        let path = self.chosen.as_ref()?;
        self.keys.iter().find(|k| &k.path == path)
    }

    fn set_mode(&mut self, mode: Mode, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        self.mode = mode;
        self.error = None;
        if mode == Mode::Generate {
            self.path.read(cx).focus(window);
        } else {
            window.focus(&self.focus);
        }
        cx.notify();
    }

    /// Another `.pub` file than those in `~/.ssh`.
    fn pick_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(tr!("Choose").into()),
        });
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(paths))) = rx.await else { return };
            let Some(path) = paths.into_iter().next() else { return };
            let _ = this.update(cx, |d, cx| {
                match crate::ssh_keys::read_public_key(&path) {
                    Ok(info) => {
                        d.chosen = Some(info.path.clone());
                        if !d.keys.iter().any(|k| k.path == info.path) {
                            d.keys.push(info);
                        }
                        d.error = None;
                        d.run = Run::Idle;
                    }
                    Err(e) => d.error = Some(e),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Where the new key goes, through the save panel.
    fn pick_destination(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        let current = expand(self.path.read(cx).text());
        let dir = current
            .parent()
            .filter(|p| p.is_dir())
            .map(PathBuf::from)
            .unwrap_or_else(|| self.ssh_dir.clone());
        let name = current
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| "id_ed25519".into());
        let rx = cx.prompt_for_new_path(&dir, Some(&name));
        cx.spawn_in(window, async move |this, cx| {
            let Ok(Ok(Some(path))) = rx.await else { return };
            let _ = this.update_in(cx, |d, window, cx| {
                d.path.update(cx, |i, cx| {
                    i.set_text(tilde(&path));
                    cx.notify();
                });
                d.error = None;
                d.path.read(cx).focus(window);
                cx.notify();
            });
        })
        .detach();
    }

    fn generate(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.mode != Mode::Generate || self.busy() {
            return;
        }
        let raw = self.path.read(cx).text().trim().to_string();
        if raw.is_empty() {
            self.error = Some(tr!("Choose where to save the key.").into());
            self.path.read(cx).focus(window);
            cx.notify();
            return;
        }
        let dest = expand(&raw);
        let pass = self.pass.read(cx).text().to_string();
        if pass != self.confirm.read(cx).text() {
            self.error = Some(tr!("The passphrases don't match.").into());
            self.confirm.read(cx).focus(window);
            cx.notify();
            return;
        }
        let comment = self.comment.read(cx).text().to_string();
        self.generating = true;
        self.error = None;
        cx.notify();
        // bcrypt-pbkdf takes a moment: off the UI thread.
        let task = cx.background_executor().spawn(async move {
            let r = crate::ssh_keys::generate_ed25519(&dest, &pass, &comment);
            drop(pass);
            r
        });
        cx.spawn_in(window, async move |this, cx| {
            let res = task.await;
            let _ = this.update_in(cx, |d, window, cx| {
                d.generating = false;
                match res {
                    Ok(info) => {
                        for i in [&d.pass, &d.confirm] {
                            i.update(cx, |i, cx| {
                                i.set_text("");
                                cx.notify();
                            });
                        }
                        let next = tilde(&crate::ssh_keys::free_key_path(&d.ssh_dir));
                        d.path.update(cx, |i, cx| {
                            i.set_text(next);
                            cx.notify();
                        });
                        d.chosen = Some(info.path.clone());
                        d.keys.retain(|k| k.path != info.path);
                        d.keys.push(info);
                        d.mode = Mode::Existing;
                        d.run = Run::Idle;
                        window.focus(&d.focus);
                    }
                    Err(e) => {
                        d.error = Some(e);
                        d.path.read(cx).focus(window);
                    }
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn install(&mut self, cx: &mut Context<Self>) {
        if self.busy() {
            return;
        }
        let Some(key) = self.selected().cloned() else {
            self.error = Some(tr!("Choose a public key first.").into());
            cx.notify();
            return;
        };
        let Some(handle) = self.slot.lock().unwrap_or_else(|e| e.into_inner()).clone() else {
            self.error = Some(tr!("The SSH tab isn't connected. Reconnect it, then try again.").into());
            cx.notify();
            return;
        };
        let cancel = CancelInstall::default();
        self.run = Run::Installing(cancel.clone());
        self.error = None;
        cx.notify();
        let (tx, rx) = tokio::sync::oneshot::channel();
        runtime().spawn(async move {
            let res = async {
                let ch = handle.channel_open_session().await.map_err(|e| e.to_string())?;
                ch.request_subsystem(true, "sftp").await.map_err(|e| e.to_string())?;
                let sftp = russh_sftp::client::SftpSession::new(ch.into_stream())
                    .await
                    .map_err(|e| e.to_string())?;
                let r = crate::ssh_keys::install_public_key(&sftp, &key.line, &cancel).await;
                let _ = sftp.close().await;
                r
            }
            .await;
            let _ = tx.send(res);
        });
        cx.spawn(async move |this, cx| {
            let res = rx.await.unwrap_or_else(|_| Err(tr!("Cancelled").into()));
            let _ = this.update(cx, |d, cx| {
                d.run = match res {
                    Ok((how, path)) => Run::Done(how, path),
                    Err(e) => {
                        d.error = Some(tr!("Couldn't install the key: {e}", e = e));
                        Run::Idle
                    }
                };
                cx.notify();
            });
        })
        .detach();
    }

    fn copy_line(&mut self, cx: &mut Context<Self>) {
        let Some(line) = self.selected().map(|k| k.line.clone()) else {
            return;
        };
        cx.write_to_clipboard(ClipboardItem::new_string(line));
        let at = Instant::now();
        self.copied = Some(at);
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(NOTICE_TIME).await;
            let _ = this.update(cx, |d, cx| {
                if d.copied == Some(at) {
                    d.copied = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }
}

impl Drop for SshKeysDialog {
    fn drop(&mut self) {
        if let Run::Installing(c) = &self.run {
            c.cancel();
        }
    }
}

fn expand(path: &str) -> PathBuf {
    crate::ssh_config::expand_tilde(path.trim())
}

/// `~/…` for paths in the home folder, as typed.
fn tilde(path: &std::path::Path) -> String {
    match dirs::home_dir().and_then(|h| path.strip_prefix(h).ok().map(PathBuf::from)) {
        Some(rest) => format!("~/{}", rest.display()),
        None => path.display().to_string(),
    }
}

fn field(label: impl Into<SharedString>, child: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .child(
            div()
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(theme().muted))
                .child(label.into()),
        )
        .child(child)
}

fn note(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(11.5))
        .text_color(to_hsla(theme().muted))
        .child(text.into())
}

/// A titled card, like those of the settings sheet.
fn section(title: &'static str, body: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(crate::ui::section_heading(title))
        .child(crate::ui::card().p(px(14.)).flex().flex_col().gap(px(12.)).child(body))
}

/// Name and value on one row of the server card.
fn fact(name: impl Into<SharedString>, value: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .gap(px(10.))
        .text_size(px(12.5))
        .child(
            div()
                .flex_none()
                .w(px(76.))
                .text_color(to_hsla(theme().muted))
                .child(name.into()),
        )
        .child(div().flex_1().min_w_0().font_family(mono_font()).child(value.into()))
}

impl Focusable for SshKeysDialog {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for SshKeysDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let muted = to_hsla(t.muted);
        let busy = self.busy();
        let installing = matches!(self.run, Run::Installing(_));
        let account = format!("{}@{}:{}", self.target.user, self.target.host, self.target.port);
        let route = if self.route.is_empty() {
            tr!("Straight from this Mac").to_string()
        } else {
            self.route.clone()
        };
        let server = div()
            .flex()
            .flex_col()
            .gap(px(6.))
            .child(fact(tr!("Account"), self.target.user.clone()))
            .child(fact(
                tr!("Server"),
                format!("{}:{}", self.target.host, self.target.port),
            ))
            .child(fact(tr!("Route"), route))
            .child(note(tr!(
                "The public key is added to ~/.ssh/authorized_keys of this account. Keys already there are kept."
            )));

        let modes = div()
            .flex()
            .gap(px(4.))
            .child(
                crate::ui::chip("keys-existing", tr!("Existing key"), self.mode == Mode::Existing)
                    .on_click(cx.listener(|d, _, w, cx| d.set_mode(Mode::Existing, w, cx))),
            )
            .child(
                crate::ui::chip("keys-generate", tr!("New key"), self.mode == Mode::Generate)
                    .on_click(cx.listener(|d, _, w, cx| d.set_mode(Mode::Generate, w, cx))),
            );

        let key_body = match self.mode {
            Mode::Existing => {
                let mut list = div()
                    .id("keys-list")
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .max_h(px(170.))
                    .overflow_y_scroll();
                if self.keys.is_empty() {
                    list = list.child(note(tr!("No public keys in ~/.ssh. Make a new one, or choose a file.")));
                }
                for (i, k) in self.keys.iter().enumerate() {
                    let on = self.chosen.as_ref() == Some(&k.path);
                    let path = k.path.clone();
                    let name = k
                        .path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    list = list.child(
                        div()
                            .id(("key", i))
                            .flex_none()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .px(px(8.))
                            .py(px(5.))
                            .rounded(px(6.))
                            .cursor_pointer()
                            .when(on, |d| d.bg(to_hsla(t.accent).opacity(0.14)))
                            .when(!on, |d| d.hover(|d| d.bg(to_hsla(t.surface_hover))))
                            .tooltip(crate::ui::tooltip(tilde(&k.path)))
                            .child(crate::ui::icon("key", 13., if on { accent_text(t) } else { muted }))
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .truncate()
                                            .text_size(px(12.5))
                                            .font_weight(FontWeight::MEDIUM)
                                            .when(on, |d| d.text_color(accent_text(t)))
                                            .child(name),
                                    )
                                    .child(
                                        div()
                                            .truncate()
                                            .text_size(px(11.))
                                            .text_color(muted)
                                            .child(if k.comment.is_empty() {
                                                k.kind.clone()
                                            } else {
                                                format!("{} · {}", k.kind, k.comment)
                                            }),
                                    ),
                            )
                            .on_click(cx.listener(move |d, _, _, cx| {
                                if !d.busy() {
                                    d.chosen = Some(path.clone());
                                    d.run = Run::Idle;
                                    d.error = None;
                                    cx.notify();
                                }
                            })),
                    );
                }
                div().flex().flex_col().gap(px(8.)).child(list).child(
                    div().child(
                        crate::ui::btn("keys-file", tr!("Choose another file…"), ButtonKind::Ghost)
                            .when(busy, |b| b.opacity(0.5).cursor_default())
                            .when(!busy, |b| b.on_click(cx.listener(|d, _, w, cx| d.pick_file(w, cx)))),
                    ),
                )
            }
            Mode::Generate => div()
                .flex()
                .flex_col()
                .gap(px(12.))
                .child(field(
                    tr!("Save to"),
                    div()
                        .flex()
                        .gap(px(6.))
                        .child(div().flex_1().min_w_0().child(self.path.clone()))
                        .child(
                            crate::ui::btn("keys-dest", tr!("Choose…"), ButtonKind::Secondary)
                                .when(busy, |b| b.opacity(0.5).cursor_default())
                                .when(!busy, |b| {
                                    b.on_click(cx.listener(|d, _, w, cx| d.pick_destination(w, cx)))
                                }),
                        ),
                ))
                .child(note(tr!(
                    "Ed25519. The private key stays on this Mac (readable only by you); the .pub next to it is what servers get."
                )))
                .child(field(tr!("Comment"), self.comment.clone()))
                .child(field(tr!("Passphrase"), self.pass.clone()))
                .child(self.confirm.clone())
                .child(note(tr!(
                    "Without a passphrase, anyone who gets a copy of the file can use it."
                )))
                .child(
                    div().child(
                        crate::ui::btn(
                            "keys-make",
                            if self.generating {
                                tr!("Making the key…")
                            } else {
                                tr!("Make key")
                            },
                            ButtonKind::Secondary,
                        )
                        .when(busy, |b| b.opacity(0.5).cursor_default())
                        .when(!busy, |b| b.on_click(cx.listener(|d, _, w, cx| d.generate(w, cx)))),
                    ),
                ),
        };

        // What exactly goes to the server.
        let preview = self.selected().filter(|_| self.mode == Mode::Existing).map(|k| {
            div()
                .flex()
                .flex_col()
                .gap(px(8.))
                .child(
                    div()
                        .p(px(8.))
                        .rounded(px(6.))
                        .bg(surface_input(t))
                        .border_1()
                        .border_color(hairline(t))
                        .font_family(mono_font())
                        .text_size(px(11.))
                        .child(k.line.clone()),
                )
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .font_family(mono_font())
                                .text_size(px(11.))
                                .text_color(muted)
                                .child(k.fingerprint.clone()),
                        )
                        .child(
                            crate::ui::btn_icon(
                                "keys-copy",
                                if self.copied.is_some() { "check" } else { "clipboard" },
                                if self.copied.is_some() {
                                    tr!("Copied!")
                                } else {
                                    tr!("Copy")
                                },
                                ButtonKind::Ghost,
                            )
                            .on_click(cx.listener(|d, _, _, cx| d.copy_line(cx))),
                        ),
                )
        });

        let outcome = match &self.run {
            Run::Done(Installed::Added, path) => Some((
                tr!(
                    "Added to {path} for {account}. Try signing in with this key.",
                    path = path,
                    account = account
                ),
                t.ansi[2],
            )),
            Run::Done(Installed::AlreadyThere, _) => Some((
                tr!("This key was already authorized for {}. Nothing changed.", account),
                t.ansi[2],
            )),
            Run::Installing(_) => Some((tr!("Installing on {}…", account), t.muted)),
            Run::Idle => None,
        };

        let can_install = !busy && self.mode == Mode::Existing && self.selected().is_some();
        let done = matches!(self.run, Run::Done(..));
        crate::ui::sheet_frame(560.)
            .id("ssh-keys-dialog")
            .track_focus(&self.focus)
            .on_key_down(
                cx.listener(|d, ev: &KeyDownEvent, window, cx| match ev.keystroke.key.as_str() {
                    "escape" => d.close(window, cx),
                    "enter" if d.mode == Mode::Existing => d.install(cx),
                    _ => {}
                }),
            )
            .child(crate::ui::sheet_title_bar(
                "key",
                tr!("Install public key · {}", self.target.label()),
                crate::ui::sheet_close_btn("keys-x").on_click(cx.listener(|d, _, w, cx| d.close(w, cx))),
            ))
            .child(
                div()
                    .id("keys-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(16.))
                    .flex()
                    .flex_col()
                    .gap(px(14.))
                    .child(section(tr!("SERVER"), server))
                    .child(section(
                        tr!("KEY"),
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(12.))
                            .child(modes)
                            .child(key_body)
                            .children(preview),
                    ))
                    .when_some(outcome, |d, (text, color)| {
                        d.child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(to_hsla(color))
                                .child(text),
                        )
                    }),
            )
            .when_some(self.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            .child(
                crate::ui::sheet_footer()
                    .child(div().flex_1())
                    .child(
                        crate::ui::btn(
                            "keys-cancel",
                            if done { tr!("Close") } else { tr!("Cancel") },
                            ButtonKind::Secondary,
                        )
                        .on_click(cx.listener(|d, _, w, cx| d.close(w, cx))),
                    )
                    .child(
                        crate::ui::btn(
                            "keys-install",
                            if installing {
                                tr!("Installing…")
                            } else {
                                tr!("Install")
                            },
                            ButtonKind::Primary,
                        )
                        .when(!can_install, |b| b.opacity(0.5).cursor_default())
                        .when(can_install, |b| b.on_click(cx.listener(|d, _, _, cx| d.install(cx)))),
                    ),
            )
    }
}
