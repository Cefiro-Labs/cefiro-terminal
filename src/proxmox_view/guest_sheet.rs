//! Snapshots and CD/DVD media of one Proxmox guest, in a sheet over the
//! window: two pages with a rail for a VM, only the snapshots for a container.
//! The account's privileges on the guest decide what is offered.
//! Taking, rolling back and deleting a snapshot, and inserting or ejecting
//! an ISO image, each ask first in an alert that names the guest, its node and
//! what they act on; they are sent once and their server task is followed to
//! its end (the dashboard reports how it ended if the sheet was closed).

use std::time::{Duration, Instant};

use gpui::prelude::FluentBuilder;
use gpui::*;

use super::ProxmoxView;
use crate::proxmox::{
    Access, AccessError, GuestDetails, GuestOp, IsoImage, ListError, ProxmoxResource, ProxmoxTarget, ResourceKind,
    Snapshot, TaskOutcome, valid_snapshot_name,
};
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{hairline, mono_font, surface_elevated_hover, theme, to_hsla, tone_text};
use crate::ui::ButtonKind;
use crate::ui::OneLine;
use crate::workspace::Workspace;

/// The page the sheet shows.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Page {
    Snapshots,
    Media,
}

/// How long a task is followed before the sheet says it still runs.
const TASK_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// ISO images listed at once (the filter finds the rest).
const ISO_LIMIT: usize = 60;
/// Width of the column with the slot of each drive.
const SLOT_COL_W: f32 = 64.;

pub struct GuestSheet {
    dashboard: WeakEntity<ProxmoxView>,
    target: ProxmoxTarget,
    /// The secret typed in the dashboard (else the Keychain's).
    secret: Option<String>,
    guest: ProxmoxResource,
    page: Page,
    details: Option<GuestDetails>,
    loading: bool,
    load_seq: u64,
    /// What runs (and what its task says last).
    running: Option<(String, Option<String>)>,
    error: Option<String>,
    notice: Option<(Instant, String)>,
    name: Entity<TextInput>,
    description: Entity<TextInput>,
    iso_filter: Entity<TextInput>,
    /// Take the snapshot with the VM's memory.
    vmstate: bool,
    /// ISO image picked (its volid) and the drive it goes into.
    iso: Option<String>,
    drive: Option<String>,
    focus: FocusHandle,
    _subs: Vec<Subscription>,
}

/// Open the sheet for `guest` over this window's workspace.
pub fn open(
    dashboard: WeakEntity<ProxmoxView>,
    target: ProxmoxTarget,
    secret: Option<String>,
    guest: ProxmoxResource,
    page: Page,
    window: &mut Window,
    cx: &mut App,
) {
    let Some(Some(ws)) = window.root::<Workspace>() else {
        return;
    };
    let sheet = cx.new(|cx| GuestSheet::new(dashboard, target, secret, guest, page, window, cx));
    ws.update(cx, |ws, cx| ws.open_modal(sheet.into(), cx));
}

/// The day ([`crate::units::day`]) and `HH:MM`, in local time.
fn fmt_taken(secs: i64) -> String {
    let t = secs as libc::time_t;
    // SAFETY: localtime_r fills the struct we own.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&t, &mut tm);
        tm
    };
    let day = crate::units::day(((tm.tm_year + 1900) as u32, (tm.tm_mon + 1) as u32, tm.tm_mday as u32));
    format!("{day} {:02}:{:02}", tm.tm_hour, tm.tm_min)
}

/// The file name of an image (`local:iso/debian.iso` → `debian.iso`).
fn volid_name(volid: &str) -> &str {
    volid.rsplit(['/', ':']).next().unwrap_or(volid)
}

/// `rows` in a card under `title`, with a line between them.
fn list_section(title: String, rows: Vec<Div>) -> Div {
    let last = rows.len().saturating_sub(1);
    div()
        .child(crate::ui::section_heading(title))
        .child(crate::ui::card().children(rows.into_iter().enumerate().map(|(i, row)| {
            crate::ui::card_row()
                .when(i < last, |d| d.border_b_1().border_color(hairline(theme())))
                .child(row)
        })))
}

/// `body`, a column of controls, in a card under `title`.
fn section(title: String, body: Div) -> Div {
    list_section(title, vec![body.flex().flex_col().gap(px(12.))])
}

/// Why something can't be read, in the place where it would be.
fn failure(why: String) -> Div {
    div()
        .text_size(px(12.))
        .text_color(tone_text(theme().ansi[1], theme()))
        .child(why)
}

impl GuestSheet {
    fn new(
        dashboard: WeakEntity<ProxmoxView>,
        target: ProxmoxTarget,
        secret: Option<String>,
        guest: ProxmoxResource,
        page: Page,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let name = cx.new(|cx| TextInput::new(tr!("Name (letters, digits, - and _)"), cx));
        let description = cx.new(|cx| TextInput::new(tr!("Description (optional)"), cx));
        let iso_filter = cx.new(|cx| TextInput::new(tr!("Filter images"), cx).with_icon("search"));
        let mut subs = Vec::new();
        for input in [&name, &description] {
            subs.push(
                cx.subscribe_in(input, window, |s: &mut Self, _, ev: &InputEvent, window, cx| match ev {
                    InputEvent::Submit => s.take_snapshot(window, cx),
                    InputEvent::Cancel => crate::ui::close_active_modal(window, cx),
                    InputEvent::Changed if s.error.take().is_some() => cx.notify(),
                    _ => {}
                }),
            );
        }
        subs.push(cx.subscribe_in(
            &iso_filter,
            window,
            |s: &mut Self, _, ev: &InputEvent, window, cx| match ev {
                InputEvent::Submit => s.insert_iso(window, cx),
                InputEvent::Cancel => crate::ui::close_active_modal(window, cx),
                InputEvent::Changed => cx.notify(),
                _ => {}
            },
        ));
        let focus = cx.focus_handle();
        match page {
            Page::Snapshots => name.read(cx).focus(window),
            Page::Media => window.focus(&focus),
        }
        let mut sheet = GuestSheet {
            dashboard,
            target,
            secret,
            guest,
            page,
            details: None,
            loading: false,
            load_seq: 0,
            running: None,
            error: None,
            notice: None,
            name,
            description,
            iso_filter,
            vmstate: false,
            iso: None,
            drive: None,
            focus,
            _subs: subs,
        };
        sheet.load(cx);
        sheet
    }

    fn vmid(&self) -> u32 {
        self.guest.vmid.unwrap_or(0)
    }

    fn is_vm(&self) -> bool {
        self.guest.resource == ResourceKind::Qemu
    }

    /// What the guest is, for the alerts: `VM 101` / `CT 200`.
    fn who(&self) -> String {
        format!("{} {}", self.guest.resource.short(), self.vmid())
    }

    /// Read (again) the guest's privileges, snapshots and media.
    fn load(&mut self, cx: &mut Context<Self>) {
        self.read_details(false, cx);
    }

    /// The same after an operation failed: its error stays in sight.
    fn reload_after_failure(&mut self, cx: &mut Context<Self>) {
        self.read_details(true, cx);
    }

    fn read_details(&mut self, keep_error: bool, cx: &mut Context<Self>) {
        self.load_seq += 1;
        let seq = self.load_seq;
        self.loading = true;
        cx.notify();
        let (target, secret) = (self.target.clone(), self.secret.clone());
        let (kind, node, vmid) = (self.guest.resource, self.guest.node.clone(), self.vmid());
        let (tx, rx) = flume::bounded(1);
        crate::ssh::runtime().spawn(async move {
            let secret = ProxmoxView::secret_for(&target, secret).await;
            let res = crate::proxmox::guest_details(&Access::of(&target, &secret), kind, &node, vmid).await;
            let _ = tx.send(res);
        });
        cx.spawn(async move |this, cx| {
            let res = rx.recv_async().await.unwrap_or_else(|_| {
                let why = tr!("The request to the server ended unexpectedly.");
                Err(ListError::Other(why.into()).into())
            });
            let _ = this.update(cx, |s, cx| {
                if s.load_seq != seq {
                    return;
                }
                s.loading = false;
                match res {
                    Ok(d) => {
                        // The drive picked stays while it exists; else the first.
                        if !s
                            .drive
                            .as_ref()
                            .is_some_and(|x| d.drives.iter().any(|dr| &dr.slot == x))
                        {
                            s.drive = d.drives.iter().find(|dr| !dr.physical).map(|dr| dr.slot.clone());
                        }
                        if !s.iso.as_ref().is_some_and(|x| d.isos.iter().any(|i| &i.volid == x)) {
                            s.iso = None;
                        }
                        if d.status != "running" {
                            s.vmstate = false;
                        }
                        s.details = Some(d);
                    }
                    Err(_) if keep_error && s.error.is_some() => {}
                    Err(e) => s.failed(e, cx),
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// Say why something failed. A code Proxmox asks for is typed in the
    /// dashboard, which asks for it now.
    fn failed(&mut self, e: AccessError, cx: &mut Context<Self>) {
        self.error = Some(match e {
            AccessError::List(ListError::Other(m) | ListError::Rejected(m)) => m,
            AccessError::List(ListError::UntrustedCert { .. }) => {
                tr!("The server's certificate isn't trusted yet: check it in the dashboard, then try again.").into()
            }
            AccessError::NeedsCode { .. } => {
                let _ = self.dashboard.update(cx, |v, cx| {
                    v.dashboard.needs_code = true;
                    cx.notify();
                });
                tr!("Proxmox asks for the one-time code again. Nothing was done: close this, enter the code in the dashboard, and try again.").into()
            }
        });
        cx.notify();
    }

    fn show_notice(&mut self, text: String, cx: &mut Context<Self>) {
        let until = Instant::now() + Duration::from_millis(2400);
        self.notice = Some((until, text));
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(2400)).await;
            let _ = this.update(cx, |s, cx| {
                if s.notice.as_ref().is_some_and(|(u, _)| *u == until) {
                    s.notice = None;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn take_snapshot(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.running.is_some() || !self.details.as_ref().is_some_and(|d| d.perms.snapshot()) {
            return;
        }
        let name = self.name.read(cx).text().trim().to_string();
        let error = if name.is_empty() {
            Some(tr!("Enter a name for the snapshot.").to_string())
        } else if !valid_snapshot_name(&name) {
            Some(tr!("A snapshot name starts with a letter and has 2 to 40 letters, digits, - or _.").to_string())
        } else if self
            .details
            .as_ref()
            .is_some_and(|d| d.snapshots.iter().any(|s| s.name == name))
        {
            Some(tr!("There already is a snapshot named “{}”.", name))
        } else {
            None
        };
        if let Some(e) = error {
            self.error = Some(e);
            self.page = Page::Snapshots;
            self.name.read(cx).focus(window);
            cx.notify();
            return;
        }
        let description = self.description.read(cx).text().trim().to_string();
        let vmstate = self.vmstate && self.is_vm();
        self.confirm(
            GuestOp::CreateSnapshot {
                name,
                description,
                vmstate,
            },
            window,
            cx,
        );
    }

    fn insert_iso(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.running.is_some() || !self.details.as_ref().is_some_and(|d| d.perms.cdrom()) {
            return;
        }
        match (self.drive.clone(), self.iso.clone()) {
            (Some(slot), Some(volid)) => self.confirm(GuestOp::Insert { slot, volid }, window, cx),
            (None, _) => {
                self.error = Some(tr!("This VM has no CD/DVD drive to put an image in.").into());
                cx.notify();
            }
            (_, None) => {
                self.error = Some(tr!("Pick an ISO image from the list.").into());
                cx.notify();
            }
        }
    }

    /// The alert for `op`: title, what happens, and its button.
    fn describe(&self, op: &GuestOp) -> (String, String, String) {
        let (guest, who, node) = (self.guest.name.as_str(), self.who(), self.guest.node.as_str());
        match op {
            GuestOp::CreateSnapshot { name, vmstate, .. } => (
                tr!("Take snapshot “{snap}” of “{guest}”?", snap = name, guest = guest),
                if *vmstate {
                    tr!(
                        "{who} on node {node}. The snapshot includes its memory, so the VM is paused briefly while it is saved.",
                        who = who,
                        node = node
                    )
                } else {
                    tr!("{who} on node {node}.", who = who, node = node)
                },
                tr!("Take snapshot").into(),
            ),
            GuestOp::Rollback { name } => (
                tr!("Roll back “{guest}” to “{snap}”?", guest = guest, snap = name),
                tr!(
                    "{who} on node {node} returns to snapshot “{snap}”: everything since it is lost. Unless the snapshot saved its memory, a running guest is stopped.",
                    who = who,
                    node = node,
                    snap = name
                ),
                tr!("Roll back").into(),
            ),
            GuestOp::DeleteSnapshot { name } => (
                tr!("Delete snapshot “{snap}” of “{guest}”?", snap = name, guest = guest),
                tr!(
                    "{who} on node {node} stays as it is; only the snapshot goes away, and it can't be restored.",
                    who = who,
                    node = node
                ),
                tr!("Delete").into(),
            ),
            GuestOp::Insert { slot, volid } => (
                tr!(
                    "Insert “{iso}” into {slot} of “{guest}”?",
                    iso = volid_name(volid),
                    slot = slot,
                    guest = guest
                ),
                tr!(
                    "{who} on node {node}: {volid} replaces what is in {slot}.",
                    who = who,
                    node = node,
                    volid = volid,
                    slot = slot
                ),
                tr!("Insert").into(),
            ),
            GuestOp::Eject { slot } => {
                let media = self
                    .details
                    .as_ref()
                    .and_then(|d| d.drives.iter().find(|d| &d.slot == slot))
                    .and_then(|d| d.media.clone())
                    .unwrap_or_default();
                (
                    tr!("Eject {slot} of “{guest}”?", slot = slot, guest = guest),
                    tr!(
                        "{who} on node {node}: {media} comes out of {slot}.",
                        who = who,
                        node = node,
                        media = volid_name(&media),
                        slot = slot
                    ),
                    tr!("Eject").into(),
                )
            }
        }
    }

    /// What the footer says while `op` runs, and once it went well.
    fn labels(&self, op: &GuestOp) -> (String, String) {
        let guest = self.guest.name.as_str();
        match op {
            GuestOp::CreateSnapshot { name, .. } => (
                tr!("Taking snapshot “{}”…", name),
                tr!("Snapshot “{snap}” of “{guest}” taken", snap = name, guest = guest),
            ),
            GuestOp::Rollback { name } => (
                tr!("Rolling back to “{}”…", name),
                tr!("“{guest}” rolled back to “{snap}”", guest = guest, snap = name),
            ),
            GuestOp::DeleteSnapshot { name } => (
                tr!("Deleting snapshot “{}”…", name),
                tr!("Snapshot “{snap}” of “{guest}” deleted", snap = name, guest = guest),
            ),
            GuestOp::Insert { slot, volid } => (
                tr!("Inserting “{}”…", volid_name(volid)),
                tr!(
                    "“{iso}” is in {slot} of “{guest}”",
                    iso = volid_name(volid),
                    slot = slot,
                    guest = guest
                ),
            ),
            GuestOp::Eject { slot } => (
                tr!("Ejecting {}…", slot),
                tr!("{slot} of “{guest}” ejected", slot = slot, guest = guest),
            ),
        }
    }

    /// Ask, naming the guest, its node and the target; then run `op`.
    fn confirm(&mut self, op: GuestOp, window: &mut Window, cx: &mut Context<Self>) {
        let (title, detail, button) = self.describe(&op);
        let level = match op {
            GuestOp::Rollback { .. } | GuestOp::DeleteSnapshot { .. } => PromptLevel::Warning,
            _ => PromptLevel::Info,
        };
        let answer = window.prompt(
            level,
            &title,
            Some(&detail),
            &[PromptButton::ok(button), PromptButton::cancel(tr!("Cancel"))],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await == Ok(0) {
                let _ = this.update(cx, |s, cx| s.run(op, cx));
            }
        })
        .detach();
    }

    /// Send `op` once and follow its task.
    fn run(&mut self, op: GuestOp, cx: &mut Context<Self>) {
        if self.running.is_some() {
            return;
        }
        let (running, done) = self.labels(&op);
        self.running = Some((running, None));
        self.error = None;
        cx.notify();

        let (target, secret) = (self.target.clone(), self.secret.clone());
        let (kind, node, vmid) = (self.guest.resource, self.guest.node.clone(), self.vmid());
        let digest = self.details.as_ref().and_then(|d| d.config_digest.clone());
        let (ptx, prx) = flume::unbounded::<String>();
        let (tx, rx) = flume::bounded(1);
        let sent = op.clone();
        crate::ssh::runtime().spawn(async move {
            let secret = ProxmoxView::secret_for(&target, secret).await;
            let res = crate::proxmox::guest_operation(
                &Access::of(&target, &secret),
                kind,
                &node,
                vmid,
                &sent,
                digest.as_deref(),
                TASK_TIMEOUT,
                Some(ptx),
            )
            .await;
            let _ = tx.send(res);
        });
        cx.spawn(async move |this, cx| {
            while let Ok(p) = prx.recv_async().await {
                let alive = this.update(cx, |s, cx| {
                    if let Some(r) = &mut s.running {
                        r.1 = Some(p);
                        cx.notify();
                    }
                });
                if alive.is_err() {
                    break;
                }
            }
        })
        .detach();

        let (dashboard, guest) = (self.dashboard.clone(), self.guest.clone());
        // Not tied to this window: it may close while the task runs.
        cx.spawn(async move |this, cx| {
            let res = rx.recv_async().await.unwrap_or_else(|_| {
                let why = tr!("The request to the server ended unexpectedly.");
                Err(ListError::Other(why.into()).into())
            });
            let outcome: Result<String, AccessError> = match res {
                Ok(TaskOutcome::Done { warnings: None }) => Ok(done),
                Ok(TaskOutcome::Done { warnings: Some(w) }) => Ok(format!("{done} ({w})")),
                Ok(TaskOutcome::Untracked) => Ok(tr!("Sent to Proxmox; this account can't follow the task.").into()),
                Ok(TaskOutcome::StillRunning) => {
                    Ok(tr!("Still running in Proxmox after 15 minutes; it carries on there.").into())
                }
                Err(e) => Err(e),
            };
            let in_sheet = this
                .update(cx, |s, cx| {
                    s.running = None;
                    match &outcome {
                        Ok(text) => {
                            if matches!(op, GuestOp::CreateSnapshot { .. }) {
                                for input in [&s.name, &s.description] {
                                    input.update(cx, |i, cx| {
                                        i.set_text("");
                                        cx.notify();
                                    });
                                }
                            }
                            s.show_notice(text.clone(), cx);
                            s.load(cx);
                        }
                        Err(e) => {
                            // Something may have changed, here or on the server
                            // (a configuration edited meanwhile): show it as it is.
                            let reload = matches!(e, AccessError::List(ListError::Other(_)));
                            s.failed(e.clone(), cx);
                            if reload {
                                s.reload_after_failure(cx);
                            }
                        }
                    }
                })
                .is_ok();
            // A rollback changes the guest's state; the sheet closed, the
            // dashboard says how it ended.
            let _ = dashboard.update(cx, |v, cx| {
                let rolled_back = matches!(op, GuestOp::Rollback { .. });
                if !in_sheet {
                    match outcome {
                        Ok(text) => v.show_notice(text, cx),
                        // Read again below, with the error in sight.
                        Err(AccessError::List(ListError::Other(e))) if rolled_back => {
                            v.dashboard.action_failed(e);
                            cx.notify();
                        }
                        Err(e) => v.access_failed(e, false, cx),
                    }
                }
                if rolled_back {
                    v.recheck(&guest, cx);
                }
            });
        })
        .detach();
    }

    fn render_snapshots(&self, d: Option<&GuestDetails>, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let idle = self.running.is_none();
        let can = d.is_some_and(|d| d.perms.snapshot());
        let can_roll = d.is_some_and(|d| d.perms.rollback());
        let running_vm = self.is_vm() && d.is_some_and(|d| d.status == "running");
        let mut page = div().flex().flex_col().gap(px(20.));

        if let Some(d) = d
            && d.perms.known
            && !d.perms.snapshot()
        {
            page = page.child(crate::ui::note(if d.perms.rollback() {
                tr!("This account may roll back the snapshots of this guest, but not take or delete them (VM.Snapshot).")
            } else {
                tr!("This account may see the snapshots of this guest, but not take, roll back or delete them (VM.Snapshot).")
            }));
        }

        let create = div()
            .child(self.name.clone())
            .child(self.description.clone())
            .when(running_vm, |c| {
                c.child(
                    crate::ui::checkbox(
                        "pve-snap-ram",
                        self.vmstate,
                        tr!("Include the VM's memory (it resumes where it was)"),
                    )
                    .on_click(cx.listener(|s, _, _, cx| {
                        s.vmstate = !s.vmstate;
                        cx.notify();
                    })),
                )
            })
            .child(
                div().flex().justify_end().child(
                    crate::ui::btn("pve-snap-take", tr!("Take snapshot"), ButtonKind::Primary)
                        .when(idle && can, |b| {
                            b.on_click(cx.listener(|s, _, window, cx| s.take_snapshot(window, cx)))
                        })
                        .when(!(idle && can), crate::ui::disabled),
                ),
            );
        page = page.child(section(tr!("New snapshot").into(), create));

        let snaps: &[Snapshot] = d.map(|d| d.snapshots.as_slice()).unwrap_or_default();
        let mut list = Vec::new();
        if let Some(e) = d.and_then(|d| d.snapshots_error.clone()) {
            list.push(failure(e));
        } else if snaps.is_empty() {
            list.push(crate::ui::note(if d.is_none() {
                tr!("Reading snapshots…")
            } else {
                tr!("No snapshots yet")
            }));
        }
        let current = d.and_then(|d| d.current.clone());
        for (i, snap) in snaps.iter().enumerate().rev() {
            let mut meta = Vec::new();
            if let Some(at) = snap.taken {
                meta.push(fmt_taken(at));
            }
            if snap.vmstate {
                meta.push(tr!("with memory").to_string());
            }
            let here = current.as_deref() == Some(snap.name.as_str());
            let (roll, del) = (snap.name.clone(), snap.name.clone());
            list.push(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(
                                        div()
                                            .one_line(snap.name.clone())
                                            .font_family(mono_font())
                                            .text_size(px(13.))
                                            .font_weight(FontWeight::MEDIUM),
                                    )
                                    .when(here, |d| d.child(crate::ui::badge(t, tr!("Current"), None))),
                            )
                            .when(!meta.is_empty(), |d| d.child(crate::ui::note(meta.join(" · "))))
                            .when(!snap.description.trim().is_empty(), |d| {
                                d.child(crate::ui::note(snap.description.clone()))
                            }),
                    )
                    .child(
                        crate::ui::btn(("pve-snap-roll", i), tr!("Roll back…"), ButtonKind::Secondary)
                            .when(idle && can_roll, |b| {
                                b.on_click(cx.listener(move |s, _, window, cx| {
                                    s.confirm(GuestOp::Rollback { name: roll.clone() }, window, cx)
                                }))
                            })
                            .when(!(idle && can_roll), crate::ui::disabled),
                    )
                    .child(crate::ui::with_tip(
                        crate::ui::icon_btn(("pve-snap-del", i), "trash", 28., false).when(idle && can, |b| {
                            b.on_click(cx.listener(move |s, _, window, cx| {
                                s.confirm(GuestOp::DeleteSnapshot { name: del.clone() }, window, cx)
                            }))
                        }),
                        !(idle && can),
                        tr!("Delete snapshot…"),
                    )),
            );
        }
        page.child(list_section(tr!("Snapshots ({n})", n = snaps.len()), list))
    }

    fn render_media(&self, d: Option<&GuestDetails>, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let muted = to_hsla(t.muted);
        let idle = self.running.is_none();
        let can = d.is_some_and(|d| d.perms.cdrom());
        let mut page = div().flex().flex_col().gap(px(20.));
        let Some(d) = d else {
            return page.child(crate::ui::note(tr!("Reading the drives…")));
        };
        if d.perms.known && !can {
            page = page.child(crate::ui::note(tr!(
                "This account may not change the CD/DVD drives of this VM (VM.Config.CDROM)."
            )));
        }

        let mut drives = Vec::new();
        if d.drives.is_empty() {
            drives.push(crate::ui::note(tr!(
                "This VM has no CD/DVD drive. Add one in Proxmox (Hardware › Add › CD/DVD Drive)."
            )));
        }
        for (i, drive) in d.drives.iter().enumerate() {
            let slot = drive.slot.clone();
            let picked = self.drive.as_deref() == Some(drive.slot.as_str());
            let what = match (&drive.media, drive.physical) {
                (_, true) => tr!("The host's drive").to_string(),
                (Some(m), _) => volid_name(m).to_string(),
                (None, _) => tr!("Empty").to_string(),
            };
            let ejectable = drive.media.is_some() && !drive.physical;
            let pick = slot.clone();
            let slot_name: AnyElement = if d.drives.len() > 1 && !drive.physical {
                crate::ui::chip(("pve-drive", i), slot.clone(), picked)
                    .on_click(cx.listener(move |s, _, _, cx| {
                        s.drive = Some(pick.clone());
                        cx.notify();
                    }))
                    .into_any_element()
            } else {
                div()
                    .font_family(mono_font())
                    .text_size(px(11.))
                    .child(slot.clone())
                    .into_any_element()
            };
            drives.push(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(div().flex_none().w(px(SLOT_COL_W)).flex().child(slot_name))
                    .child(
                        div()
                            .flex_1()
                            .one_line(what)
                            .text_size(px(13.))
                            .when(drive.media.is_none() || drive.physical, |d| d.text_color(muted)),
                    )
                    .child(
                        crate::ui::btn(("pve-eject", i), tr!("Eject…"), ButtonKind::Secondary)
                            .when(idle && can && ejectable, |b| {
                                b.on_click(cx.listener(move |s, _, window, cx| {
                                    s.confirm(GuestOp::Eject { slot: slot.clone() }, window, cx)
                                }))
                            })
                            .when(!(idle && can && ejectable), crate::ui::disabled),
                    ),
            );
        }
        page = page.child(list_section(tr!("CD/DVD drives ({n})", n = d.drives.len()), drives));

        if d.drives.iter().any(|dr| !dr.physical) {
            let query = self.iso_filter.read(cx).text().trim().to_ascii_lowercase();
            let hits: Vec<&IsoImage> = d
                .isos
                .iter()
                .filter(|i| {
                    query.is_empty()
                        || i.name.to_ascii_lowercase().contains(&query)
                        || i.storage.to_ascii_lowercase().contains(&query)
                })
                .collect();
            let mut isos = div().child(self.iso_filter.clone());
            let mut rows = div().flex().flex_col();
            if let Some(e) = &d.isos_error {
                rows = rows.child(failure(e.clone()));
            } else if d.isos.is_empty() {
                rows = rows.child(crate::ui::note(tr!(
                    "No ISO images on the storages of this node that this account can read."
                )));
            } else if hits.is_empty() {
                rows = rows.child(crate::ui::note(tr!("No matching images")));
            }
            for (i, iso) in hits.iter().take(ISO_LIMIT).enumerate() {
                let picked = self.iso.as_deref() == Some(iso.volid.as_str());
                let volid = iso.volid.clone();
                let meta = match iso.size {
                    Some(b) => format!("{} · {}", iso.storage, crate::units::size(b)),
                    None => iso.storage.clone(),
                };
                rows = rows.child(
                    div()
                        .id(("pve-iso", i))
                        .relative()
                        .h(px(32.))
                        .px(px(12.))
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .rounded(px(6.))
                        .cursor_pointer()
                        // Its stripe, so the choice isn't told by color alone.
                        .when(picked, |d| {
                            d.bg(to_hsla(t.accent).opacity(0.14)).child(
                                div()
                                    .absolute()
                                    .left_0()
                                    .top(px(6.))
                                    .bottom(px(6.))
                                    .w(px(2.))
                                    .rounded_full()
                                    .bg(to_hsla(t.accent)),
                            )
                        })
                        .when(!picked, |d| d.hover(|d| d.bg(surface_elevated_hover(t))))
                        .on_click(cx.listener(move |s, _, _, cx| {
                            s.iso = Some(volid.clone());
                            s.error = None;
                            cx.notify();
                        }))
                        .child(
                            div()
                                .flex_1()
                                .one_line(iso.name.clone())
                                .text_size(px(13.))
                                .when(picked, |d| d.text_color(tone_text(t.accent, t))),
                        )
                        .child(div().flex_none().text_size(px(11.)).text_color(muted).child(meta)),
                );
            }
            if hits.len() > ISO_LIMIT {
                rows = rows.child(
                    crate::ui::note(tr!("{n} more: filter to find them.", n = hits.len() - ISO_LIMIT)).pt(px(8.)),
                );
            }
            let ready = idle && can && self.iso.is_some() && self.drive.is_some();
            let label = match &self.drive {
                Some(slot) => tr!("Insert into {}…", slot),
                None => tr!("Insert…").to_string(),
            };
            isos = isos.child(rows).child(
                div().flex().justify_end().child(
                    crate::ui::btn("pve-iso-insert", label, ButtonKind::Primary)
                        .when(ready, |b| {
                            b.on_click(cx.listener(|s, _, window, cx| s.insert_iso(window, cx)))
                        })
                        .when(!ready, crate::ui::disabled),
                ),
            );
            page = page.child(section(tr!("ISO images ({n})", n = d.isos.len()), isos));
        }
        page
    }
}

impl Focusable for GuestSheet {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for GuestSheet {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let muted = to_hsla(t.muted);
        let d = self.details.clone();
        let is_vm = self.is_vm();
        if !is_vm {
            self.page = Page::Snapshots;
        }
        let state = d
            .as_ref()
            .map(|d| d.status.clone())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| self.guest.status.clone());
        let identity = tr!(
            "{who} · node {node} · {state}",
            who = self.who(),
            node = self.guest.node,
            state = state
        );

        // A container only has snapshots: one page needs no rail.
        let rail = is_vm.then(|| {
            crate::ui::nav_rail("pve-guest-rail")
                .child(
                    crate::ui::nav_item(
                        "pve-guest-snaps",
                        "layers",
                        tr!("Snapshots"),
                        self.page == Page::Snapshots,
                        d.as_ref().map(|d| d.snapshots.len()),
                    )
                    .on_click(cx.listener(|s, _, _, cx| {
                        s.page = Page::Snapshots;
                        cx.notify();
                    })),
                )
                .child(
                    crate::ui::nav_item(
                        "pve-guest-media",
                        "disc",
                        tr!("CD/DVD"),
                        self.page == Page::Media,
                        d.as_ref().map(|d| d.drives.len()),
                    )
                    .on_click(cx.listener(|s, _, _, cx| {
                        s.page = Page::Media;
                        cx.notify();
                    })),
                )
        });
        let page = match self.page {
            Page::Snapshots => self.render_snapshots(d.as_ref(), cx),
            Page::Media => self.render_media(d.as_ref(), cx),
        };
        let body = div()
            .id(match self.page {
                Page::Snapshots => "pve-guest-body-snaps",
                Page::Media => "pve-guest-body-media",
            })
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_y_scroll()
            .p(px(crate::ui::SHEET_X))
            .flex()
            .flex_col()
            .child(page);

        let status: Option<String> = match &self.running {
            Some((what, Some(progress))) => Some(format!("{what} {progress}")),
            Some((what, None)) => Some(what.clone()),
            None if self.loading => Some(tr!("Reading…").into()),
            None => None,
        };
        let idle = self.running.is_none() && !self.loading;

        crate::ui::sheet_frame(if is_vm { 720. } else { 560. })
            .id("pve-guest-sheet")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|_, ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key == "escape" {
                    crate::ui::close_active_modal(window, cx);
                }
            }))
            .child(crate::ui::sheet_title_bar(
                "layers",
                if is_vm {
                    tr!("Snapshots and media · {}", self.guest.name)
                } else {
                    tr!("Snapshots · {}", self.guest.name)
                },
                crate::ui::sheet_close_btn("pve-guest-x")
                    .on_click(|_, window, cx| crate::ui::close_active_modal(window, cx)),
            ))
            .child(
                div()
                    .flex_none()
                    .px(px(crate::ui::SHEET_X))
                    .py(px(8.))
                    .border_b_1()
                    .border_color(hairline(t))
                    .font_family(mono_font())
                    .text_size(px(11.))
                    .text_color(muted)
                    .child(identity),
            )
            .child(
                div()
                    .flex()
                    .h(px(470.))
                    .flex_shrink()
                    .min_h_0()
                    .children(rail)
                    .child(body),
            )
            .when_some(self.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            .child(
                crate::ui::sheet_footer()
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .items_center()
                            .gap(px(8.))
                            .when_some(status, |d, s| {
                                d.child(crate::ui::status_dot(Some(to_hsla(t.ansi[3])), 7.))
                                    .child(div().one_line(s).text_size(px(12.)).text_color(muted))
                            })
                            .when_some(self.notice.as_ref().map(|(_, n)| n.clone()), |d, n| {
                                d.child(crate::ui::icon("check", 12., to_hsla(t.ansi[2])))
                                    .child(div().one_line(n).text_size(px(12.)).text_color(muted))
                            }),
                    )
                    .child(
                        crate::ui::btn("pve-guest-reload", tr!("Refresh"), ButtonKind::Secondary)
                            .when(idle, |b| b.on_click(cx.listener(|s, _, _, cx| s.load(cx))))
                            .when(!idle, crate::ui::disabled),
                    )
                    .child(
                        crate::ui::btn("pve-guest-close", tr!("Close"), ButtonKind::Secondary)
                            .on_click(|_, window, cx| crate::ui::close_active_modal(window, cx)),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::volid_name;

    #[test]
    fn image_names_and_sizes() {
        assert_eq!(volid_name("local:iso/debian-12.iso"), "debian-12.iso");
        assert_eq!(volid_name("nfs:iso/sub/alpine.iso"), "alpine.iso");
        assert_eq!(volid_name("cdrom"), "cdrom");
    }
}
