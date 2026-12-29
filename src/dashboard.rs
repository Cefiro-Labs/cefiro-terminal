//! Shared inventory request ordering, credential retry and connection state for
//! the Proxmox, TrueNAS and Unraid dashboards. Network requests and views stay separate.
//! An account that asks for a one-time code (2FA) keeps its secret while the
//! code is asked for; a refused code asks again, never replaying anything.
//! A field of theirs that an answer of the server brings up takes the keyboard
//! only inside the pane that already has it ([`takes_keyboard`]).
//! Also the rows of their lists ([`Rows`]), of which only those in sight are built,
//! and the parts both draw alike: header, filters, columns of a machine, questions
//! and the state without a list. Text and buttons start and end at [`PAGE_X`].
use gpui::prelude::*;
use gpui::{
    App, ClickEvent, Div, ElementId, FontWeight, Hsla, ListAlignment, ListState, SharedString, Stateful, Window, div,
    px,
};

use crate::profiles::{Profile, Store};
use crate::session::{LINK_CONNECTING, LINK_DOWN, LINK_UP, Link, set_link};
use crate::theme::{hairline, hairline_strong, mono_font, surface_elevated, theme, to_hsla, tone_text};
use crate::ui::{self, ButtonKind, OneLine};
use crate::web::{AccessError, ListError};

/// Side margin of a dashboard: header, filters, list and error.
pub const PAGE_X: f32 = 24.;
/// How far the background of a machine's row goes past its text.
const ROW_X: f32 = 8.;
/// Widths of the fixed columns of a machine, so rows line up.
const STATE_COL_W: f32 = 124.;
const ACTION_COL_W: f32 = 160.;
pub const MORE_BTN: f32 = 28.;

pub struct UntrustedPrompt {
    pub host: String,
    pub key_id: String,
    pub fingerprint: String,
    pub changed: bool,
}

/// Save `profile`, of a machine, in the folder of the server profile `server`
/// it is linked to. It may wait for the Keychain: never on the UI thread.
pub fn save_machine_profile(mut profile: Profile, server: Option<&str>) -> Result<(), String> {
    Store::edit(|store| {
        profile.group = server.and_then(|id| store.profiles.iter().find(|p| p.id == id)?.group.clone());
        store.upsert(profile);
        Ok(())
    })
}

/// Top of a dashboard: the mark and the name of its server, with `live` after
/// them, its [`facts`] and, at the end, its buttons.
pub fn header(mark: &'static str, name: String, live: Option<Stateful<Div>>, facts: Div, buttons: Div) -> Div {
    let t = theme();
    div()
        .flex_none()
        .px(px(PAGE_X))
        .py(px(16.))
        .border_b_1()
        .border_color(hairline(t))
        .bg(to_hsla(t.surface).opacity(0.65))
        .flex()
        .items_center()
        .gap(px(12.))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(ui::icon(mark, 16., to_hsla(t.muted)))
                        .child(
                            div()
                                .one_line(name)
                                .text_size(px(15.))
                                .font_weight(FontWeight::SEMIBOLD),
                        )
                        .children(live),
                )
                .child(facts),
        )
        .child(buttons.flex_none().flex().items_center().gap(px(8.)))
}

/// The line under the name in a [`header`]: a state dot under the mark and,
/// under the name, what is known of the server.
pub fn facts(dot: Option<Hsla>, facts: Vec<Div>) -> Div {
    let last = facts.len().saturating_sub(1);
    div()
        .flex()
        .gap(px(8.))
        .text_size(px(12.))
        .line_height(px(20.))
        .text_color(to_hsla(theme().muted))
        .child(
            div()
                .flex_none()
                .w(px(16.))
                .h(px(20.))
                .flex()
                .items_center()
                .justify_center()
                .child(ui::status_dot(dot, 7.)),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_wrap()
                .gap_x(px(6.))
                .children(facts.into_iter().enumerate().map(|(i, fact)| {
                    div()
                        .max_w_full()
                        .min_w_0()
                        .flex()
                        .gap(px(6.))
                        .child(fact)
                        .when(i < last, |d| d.child(div().flex_none().child("·")))
                })),
        )
}

/// A fact in the monospace font: an address or a user.
pub fn mono_fact(text: impl Into<SharedString>) -> Div {
    div().font_family(mono_font()).text_size(px(11.)).one_line(text)
}

/// The filters, pinned above the list while it scrolls.
pub fn toolbar() -> Div {
    div()
        .flex_none()
        .px(px(PAGE_X))
        .py(px(12.))
        .flex()
        .flex_col()
        .gap(px(8.))
        .border_b_1()
        .border_color(hairline(theme()))
}

/// A row of filter chips in a [`toolbar`].
pub fn chips() -> Div {
    div().flex().flex_wrap().items_center().gap(px(8.))
}

/// What holds a [`machine`] in the list: its text starts at [`PAGE_X`] and its
/// background goes a little past it.
pub fn machine_row() -> Div {
    div().w_full().px(px(PAGE_X - ROW_X))
}

/// The row of a machine, for its columns: [`machine_name`], [`machine_state`],
/// [`machine_action`] and its ⋯ button.
pub fn machine(id: impl Into<ElementId>, menu_open: bool) -> Stateful<Div> {
    let t = theme();
    let lit = to_hsla(t.surface_hover).opacity(0.6);
    div()
        .id(id)
        .flex_none()
        .min_h(px(56.))
        .px(px(ROW_X))
        .flex()
        .items_center()
        .gap(px(12.))
        .border_b_1()
        .border_color(hairline(t))
        .when(menu_open, |d| d.bg(lit))
        .hover(|d| d.bg(lit))
}

/// Name of a machine with its console `badge` and, under them, what it is.
/// Muted if it can't be connected to.
pub fn machine_name(name: String, badge: Div, meta: String, connectable: bool) -> Div {
    let t = theme();
    div()
        .flex_grow()
        .flex_basis(px(160.))
        .min_w(px(64.))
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
                        .one_line(name)
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(to_hsla(if connectable { t.foreground } else { t.muted })),
                )
                .child(badge),
        )
        .child(div().one_line(meta).text_size(px(12.)).text_color(to_hsla(t.muted)))
}

pub fn machine_state(id: impl Into<ElementId>, dot: Option<Hsla>, state: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id)
        .w(px(STATE_COL_W))
        .min_w_0()
        .flex()
        .items_center()
        .gap(px(8.))
        .text_size(px(12.))
        .child(ui::status_dot(dot, 7.))
        .child(div().one_line(state.into()))
}

pub fn machine_action(action: impl IntoElement) -> Div {
    div().flex_none().w(px(ACTION_COL_W)).flex().justify_end().child(action)
}

/// A row that is not a machine.
pub fn plain_row(row: &Row) -> Div {
    let margins = || div().w_full().px(px(PAGE_X));
    match row {
        Row::Heading(title) => margins().pt(px(16.)).pb(px(8.)).child(ui::heading_text(title.clone())),
        Row::Empty(why) => margins()
            .py(px(36.))
            .flex()
            .justify_center()
            .text_size(px(13.))
            .text_color(to_hsla(theme().muted))
            .child(*why),
        Row::Machine(_) => machine_row(),
    }
}

/// What takes the place of the list, in its middle: a question, or why there
/// is no list.
pub fn centered() -> Div {
    div()
        .flex_1()
        .flex()
        .flex_col()
        .items_center()
        .justify_center()
        .gap(px(12.))
        .p(px(PAGE_X))
        .text_size(px(13.))
}

/// The card of a question in the pane: its [`prompt_title`], what it needs and
/// its buttons ([`prompt_buttons`]).
pub fn prompt_card(width: f32) -> Div {
    let t = theme();
    div()
        .w(px(width))
        .max_w_full()
        .p(px(20.))
        .rounded(px(12.))
        .bg(surface_elevated(t))
        .border_1()
        .border_color(hairline_strong(t))
        .flex()
        .flex_col()
        .gap(px(12.))
}

pub fn prompt_title(title: &'static str) -> Div {
    div().text_size(px(15.)).font_weight(FontWeight::SEMIBOLD).child(title)
}

pub fn prompt_buttons() -> Div {
    div().flex().justify_end().gap(px(8.))
}

/// Ask whether to trust the certificate of `u`: a new one, or one that changed.
pub fn certificate_prompt(
    u: &UntrustedPrompt,
    title: &'static str,
    button_id: &'static str,
    on_trust: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let t = theme();
    let (tone, kind, text) = if u.changed {
        (
            t.ansi[1],
            ButtonKind::Danger,
            tr!(
                "Server {id} presented a different TLS certificate. Only trust it if you regenerated it.",
                id = u.key_id
            ),
        )
    } else {
        (
            t.ansi[3],
            ButtonKind::Primary,
            tr!(
                "Server {id} uses a self-signed certificate. Verify its SHA-256 fingerprint before trusting it.",
                id = u.key_id
            ),
        )
    };
    centered().child(
        prompt_card(500.)
            .child(prompt_title(title).text_color(tone_text(tone, t)))
            .child(div().text_color(to_hsla(t.muted)).child(text))
            .child(
                div()
                    .p(px(12.))
                    .rounded(px(8.))
                    .bg(to_hsla(t.background))
                    .border_1()
                    .border_color(hairline(t))
                    .font_family(mono_font())
                    .text_size(px(11.))
                    .child(u.fingerprint.clone()),
            )
            .child(prompt_buttons().child(ui::btn(button_id, tr!("Trust certificate"), kind).on_click(on_trust))),
    )
}

/// The server didn't answer and there is no list to show: `why`, and the two
/// ways out.
pub fn no_answer(why: &'static str, sign_in_again: Stateful<Div>, retry: Stateful<Div>) -> Div {
    centered()
        .child(div().text_color(to_hsla(theme().muted)).child(why))
        .child(div().flex().gap(px(8.)).child(sign_in_again).child(retry))
}

#[derive(Default)]
pub struct Refresh {
    sequence: u64,
    pub loading: bool,
    pub error: Option<String>,
    pub untrusted: Option<UntrustedPrompt>,
    pub needs_secret: bool,
    /// The account asks for a one-time code (2FA) to sign in.
    pub needs_code: bool,
    pub session_secret: Option<String>,
    /// A typed secret may only be saved after it succeeds.
    pub pending_save: Option<String>,
    /// Why an action failed: it stays in sight through the refresh that
    /// follows it (see [`Refresh::action_failed`]).
    kept: Option<String>,
}

/// A row of a dashboard's list, told apart only by what it takes on screen.
#[derive(Debug, Clone, PartialEq)]
pub enum Row {
    Heading(String),
    /// A machine: its place in the inventory.
    Machine(usize),
    /// Nothing to list, and why.
    Empty(&'static str),
}

/// The rows of a dashboard's list and where it is scrolled to: only those in
/// sight are built, however many machines there are.
pub struct Rows {
    pub state: ListState,
    kinds: Vec<std::mem::Discriminant<Row>>,
}

impl Default for Rows {
    fn default() -> Self {
        Rows {
            state: ListState::new(0, ListAlignment::Top, px(600.)),
            kinds: Vec::new(),
        }
    }
}

impl Rows {
    /// Show `rows` from now on. Rows of one kind have the same height, so only
    /// where headings and machines trade places does the list change; the
    /// rest keeps its measure, and the scroll stays put.
    pub fn show(&mut self, rows: &[Row]) {
        let kinds: Vec<_> = rows.iter().map(std::mem::discriminant).collect();
        if kinds == self.kinds {
            return;
        }
        let same = |(a, b): &(&_, &_)| a == b;
        let head = self.kinds.iter().zip(&kinds).take_while(same).count();
        let tail = self.kinds[head..]
            .iter()
            .rev()
            .zip(kinds[head..].iter().rev())
            .take_while(same)
            .count();
        self.state
            .splice(head..self.kinds.len() - tail, kinds.len() - tail - head);
        self.kinds = kinds;
    }
}

pub enum Outcome<T> {
    Obsolete,
    Ready(T, String),
    SignIn,
    /// Ask for the one-time code (the secret is kept).
    Code,
    Failed,
}

/// Who asks for the keyboard to go to a field of a dashboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Asked {
    /// The user, with what they have just done in the dashboard itself
    /// (“Sign out”, “Sign in again”).
    ByUser,
    /// An answer of the server, whenever it arrives: a sign-in it refused, a
    /// ticket that expired, an account that wants its one-time code.
    ByAnswer,
}

/// Whether the field takes the keyboard now. An answer moves it only inside
/// the pane that already has it: with the keyboard in a sheet, in another
/// pane or in another tab, what is being typed there would end in the field
/// (and a one-time code is not masked, and Return sends it). The field waits
/// otherwise, until the user gives its pane the keyboard.
pub fn takes_keyboard(asked: Asked, pane_has_keyboard: bool) -> bool {
    match asked {
        Asked::ByUser => true,
        Asked::ByAnswer => pane_has_keyboard,
    }
}

impl Refresh {
    pub fn submit(&mut self, secret: String, remember: bool) {
        self.pending_save = remember.then(|| secret.clone());
        self.session_secret = Some(secret);
        self.needs_secret = false;
    }

    /// A one-time code was typed: the next request signs in with it.
    pub fn submit_code(&mut self) {
        self.needs_code = false;
    }

    /// An action failed, but it may have been carried out: the inventory is
    /// read again with its error still in sight.
    pub fn action_failed(&mut self, message: String) {
        self.error = Some(message.clone());
        self.kept = Some(message);
    }

    /// The answer of request `id` is still awaited (none started since).
    pub fn is_current(&self, id: u64) -> bool {
        id == self.sequence
    }

    pub fn sign_in_again(&mut self) {
        self.sequence = self.sequence.wrapping_add(1);
        self.loading = false;
        self.needs_secret = true;
        self.needs_code = false;
        self.session_secret = None;
        self.pending_save = None;
        self.untrusted = None;
        self.error = None;
        self.kept = None;
    }

    pub fn start(&mut self, link: &Link) -> u64 {
        self.sequence = self.sequence.wrapping_add(1);
        self.loading = true;
        self.error = self.kept.clone();
        self.untrusted = None;
        set_link(link, LINK_CONNECTING);
        self.sequence
    }

    pub fn finish<T>(
        &mut self,
        id: u64,
        link: &Link,
        has_snapshot: bool,
        result: Result<(T, String), Option<AccessError>>,
    ) -> Outcome<T> {
        if id != self.sequence || !self.loading {
            return Outcome::Obsolete;
        }
        self.loading = false;
        let kept = self.kept.take();
        let error = match result {
            Ok((snapshot, used)) => {
                self.needs_secret = false;
                self.needs_code = false;
                self.error = kept;
                self.untrusted = None;
                self.session_secret = Some(used.clone());
                set_link(link, LINK_UP);
                link.inventory_updated();
                return Outcome::Ready(snapshot, used);
            }
            Err(Some(AccessError::NeedsCode { rejected })) => {
                set_link(link, LINK_DOWN);
                self.needs_code = true;
                self.needs_secret = false;
                self.error = rejected.then(|| tr!("The one-time code was rejected.").to_string());
                return Outcome::Code;
            }
            Err(Some(AccessError::List(e))) => Some(e),
            Err(None) => None,
        };
        set_link(link, LINK_DOWN);
        match error {
            None => {
                self.sign_in_again();
                return Outcome::SignIn;
            }
            Some(ListError::Rejected(message)) => {
                self.sign_in_again();
                self.error = Some(message);
                return Outcome::SignIn;
            }
            Some(ListError::UntrustedCert {
                host,
                key_id,
                fingerprint,
                changed,
            }) => {
                self.untrusted = Some(UntrustedPrompt {
                    host,
                    key_id,
                    fingerprint,
                    changed,
                });
            }
            Some(ListError::Other(message)) => {
                let message = if has_snapshot {
                    tr!("Showing the last inventory. {}", message)
                } else {
                    message
                };
                self.error = Some(match kept {
                    Some(kept) => format!("{kept}\n{message}"),
                    None => message,
                });
            }
        }
        Outcome::Failed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_answer_takes_the_keyboard_only_in_the_pane_that_has_it() {
        // A restored tab that wants a code, a ticket that expired behind a
        // sheet, a refused reconnect in the other pane of a split: all wait.
        assert!(!takes_keyboard(Asked::ByAnswer, false));
        assert!(takes_keyboard(Asked::ByAnswer, true));
        // What the user clicks in the dashboard is theirs to follow.
        assert!(takes_keyboard(Asked::ByUser, false));
        assert!(takes_keyboard(Asked::ByUser, true));
    }

    #[test]
    fn only_a_current_rejection_discards_a_typed_password() {
        let link = Link::default();
        let mut r = Refresh::default();
        r.submit("wrong".into(), true);
        let id = r.start(&link);
        let rejected = || Err::<((), String), _>(Some(ListError::Rejected("rejected".into()).into()));
        assert!(matches!(r.finish(id, &link, false, rejected()), Outcome::SignIn));
        assert!(r.needs_secret && r.pending_save.is_none() && r.session_secret.is_none());
        let password = "  with spaces  ";
        r.submit(password.into(), true);
        let stale = r.start(&link);
        let current = r.start(&link);
        assert!(matches!(r.finish(stale, &link, true, rejected()), Outcome::Obsolete));
        assert!(r.loading);
        let timeout = Err::<((), String), _>(Some(ListError::Other("timeout".into()).into()));
        assert!(matches!(r.finish(current, &link, true, timeout), Outcome::Failed));
        assert!(r.error.as_ref().unwrap().contains("timeout"));
        assert_eq!(r.session_secret.as_deref(), Some(password));
        assert_eq!(r.pending_save.as_deref(), Some(password));
        let retry = r.start(&link);
        assert!(matches!(
            r.finish(retry, &link, true, Ok(((), password.into()))),
            Outcome::Ready(_, _)
        ));
        assert!(r.error.is_none());
        assert!(link.refreshed.lock().unwrap().is_some());
        let last = r.start(&link);
        r.sign_in_again();
        assert!(matches!(
            r.finish(last, &link, true, Ok(((), password.into()))),
            Outcome::Obsolete
        ));
        assert!(r.needs_secret && r.session_secret.is_none());
    }

    #[test]
    fn why_an_action_failed_stays_through_the_refresh_after_it() {
        let link = Link::default();
        let mut r = Refresh::default();
        r.action_failed("no quorum".into());
        let id = r.start(&link);
        assert_eq!(r.error.as_deref(), Some("no quorum"));
        let ok = || Ok::<_, Option<AccessError>>(((), String::new()));
        assert!(matches!(r.finish(id, &link, true, ok()), Outcome::Ready(..)));
        assert_eq!(r.error.as_deref(), Some("no quorum"));
        // Only that one: the next refresh clears it.
        let id = r.start(&link);
        assert!(r.error.is_none());
        assert!(matches!(r.finish(id, &link, true, ok()), Outcome::Ready(..)));
        assert!(r.error.is_none());
        // The refresh fails too: both are told.
        r.action_failed("no quorum".into());
        let id = r.start(&link);
        let down = Err::<((), String), _>(Some(ListError::Other("timeout".into()).into()));
        assert!(matches!(r.finish(id, &link, true, down), Outcome::Failed));
        let error = r.error.unwrap();
        assert!(error.contains("no quorum") && error.contains("timeout"), "{error}");
    }

    #[test]
    fn a_list_that_changes_keeps_its_scroll() {
        use gpui::ListOffset;
        let mut rows = Rows::default();
        let list = |running: usize, stopped: usize| {
            let mut v = vec![Row::Heading("READY".into())];
            v.extend((0..running).map(Row::Machine));
            v.push(Row::Heading("STOPPED".into()));
            v.extend((0..stopped).map(|i| Row::Machine(running + i)));
            v
        };
        rows.show(&list(500, 500));
        assert_eq!(rows.state.item_count(), 1002);
        rows.state.scroll_to(ListOffset {
            item_ix: 300,
            offset_in_item: px(7.),
        });
        // Refreshed, one stopped, and with more machines: it does not jump.
        for (running, stopped) in [(500, 500), (499, 501), (520, 501)] {
            rows.show(&list(running, stopped));
            assert_eq!(rows.state.item_count(), 2 + running + stopped);
            let top = rows.state.logical_scroll_top();
            assert_eq!((top.item_ix, top.offset_in_item), (300, px(7.)));
        }
        // Filtered down to nothing.
        rows.show(&[Row::Empty("none")]);
        assert_eq!(rows.state.item_count(), 1);
        assert_eq!(rows.state.logical_scroll_top().item_ix, 0);
    }

    #[test]
    fn a_one_time_code_keeps_the_secret_and_a_refused_one_asks_again() {
        let link = Link::default();
        let mut r = Refresh::default();
        r.submit("pw".into(), true);
        let id = r.start(&link);
        let code = |rejected| Err::<((), String), _>(Some(AccessError::NeedsCode { rejected }));
        assert!(matches!(r.finish(id, &link, false, code(false)), Outcome::Code));
        assert!(r.needs_code && !r.needs_secret && r.error.is_none());
        assert_eq!(r.session_secret.as_deref(), Some("pw"));
        assert_eq!(r.pending_save.as_deref(), Some("pw"));
        r.submit_code();
        let id = r.start(&link);
        assert!(matches!(r.finish(id, &link, false, code(true)), Outcome::Code));
        assert!(r.needs_code && r.error.is_some());
        r.submit_code();
        let id = r.start(&link);
        assert!(r.is_current(id));
        assert!(matches!(
            r.finish(id, &link, false, Ok(((), "pw".into()))),
            Outcome::Ready(..)
        ));
        assert!(!r.needs_code && r.error.is_none());
        r.sign_in_again();
        assert!(!r.is_current(id) && !r.needs_code);
    }
}
