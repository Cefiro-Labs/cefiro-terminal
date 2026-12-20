//! Shared inventory request ordering, credential retry and connection state for
//! the Proxmox and TrueNAS dashboards. Network requests and views stay separate.
use crate::session::{LINK_CONNECTING, LINK_DOWN, LINK_UP, Link, set_link};
use crate::web::ListError;

pub struct UntrustedPrompt {
    pub host: String,
    pub key_id: String,
    pub fingerprint: String,
    pub changed: bool,
}

#[derive(Default)]
pub struct Refresh {
    sequence: u64,
    pub loading: bool,
    pub error: Option<String>,
    pub untrusted: Option<UntrustedPrompt>,
    pub needs_secret: bool,
    pub session_secret: Option<String>,
    /// A typed secret may only be saved after it succeeds.
    pub pending_save: Option<String>,
}

pub enum Outcome<T> {
    Obsolete,
    Ready(T, String),
    SignIn,
    Failed,
}

impl Refresh {
    pub fn submit(&mut self, secret: String, remember: bool) {
        self.pending_save = remember.then(|| secret.clone());
        self.session_secret = Some(secret);
        self.needs_secret = false;
    }

    pub fn sign_in_again(&mut self) {
        self.sequence = self.sequence.wrapping_add(1);
        self.loading = false;
        self.needs_secret = true;
        self.session_secret = None;
        self.pending_save = None;
        self.untrusted = None;
        self.error = None;
    }

    pub fn start(&mut self, link: &Link) -> u64 {
        self.sequence = self.sequence.wrapping_add(1);
        self.loading = true;
        self.error = None;
        self.untrusted = None;
        set_link(link, LINK_CONNECTING);
        self.sequence
    }

    pub fn finish<T>(
        &mut self,
        id: u64,
        link: &Link,
        has_snapshot: bool,
        result: Result<(T, String), Option<ListError>>,
    ) -> Outcome<T> {
        if id != self.sequence || !self.loading {
            return Outcome::Obsolete;
        }
        self.loading = false;
        let error = match result {
            Ok((snapshot, used)) => {
                self.needs_secret = false;
                self.error = None;
                self.untrusted = None;
                self.session_secret = Some(used.clone());
                set_link(link, LINK_UP);
                link.inventory_updated();
                return Outcome::Ready(snapshot, used);
            }
            Err(error) => error,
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
                self.error = Some(if has_snapshot {
                    tr!("Showing the last inventory. {}", message)
                } else {
                    message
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
        let rejected = || Err::<((), String), _>(Some(ListError::Rejected("rejected".into())));
        assert!(matches!(r.finish(id, &link, false, rejected()), Outcome::SignIn));
        assert!(r.needs_secret && r.pending_save.is_none() && r.session_secret.is_none());
        let password = "  with spaces  ";
        r.submit(password.into(), true);
        let stale = r.start(&link);
        let current = r.start(&link);
        assert!(matches!(r.finish(stale, &link, true, rejected()), Outcome::Obsolete));
        assert!(r.loading);
        let timeout = Err::<((), String), _>(Some(ListError::Other("timeout".into())));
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
}
