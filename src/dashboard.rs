//! Shared inventory request ordering, credential retry and connection state for
//! the Proxmox and TrueNAS dashboards. Network requests and views stay separate.
//! An account that asks for a one-time code (2FA) keeps its secret while the
//! code is asked for; a refused code asks again, never replaying anything.
//! Also the rows of their lists ([`Rows`]), of which only those in sight are built.
use gpui::prelude::*;
use gpui::{Div, FontWeight, ListAlignment, ListState, div, px};

use crate::profiles::{Profile, Store};
use crate::session::{LINK_CONNECTING, LINK_DOWN, LINK_UP, Link, set_link};
use crate::web::{AccessError, ListError};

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

/// What holds a row of the list, at its margins.
pub fn list_row() -> Div {
    div().w_full().px(px(22.))
}

/// A row that is not a machine.
pub fn plain_row(row: &Row) -> Div {
    let muted = crate::theme::to_hsla(crate::theme::theme().muted);
    match row {
        Row::Heading(title) => list_row()
            .pt(px(14.))
            .pb(px(6.))
            .text_size(px(11.))
            .font_weight(FontWeight::SEMIBOLD)
            .text_color(muted)
            .child(title.clone()),
        Row::Empty(why) => list_row()
            .py(px(36.))
            .flex()
            .justify_center()
            .text_size(px(12.5))
            .text_color(muted)
            .child(*why),
        Row::Machine(_) => list_row(),
    }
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
