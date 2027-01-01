//! Versioned credentials in the macOS Keychain (service «Cefiro Terminal»).
//!
//! A credential has a logical account (a profile id, `gateway:<id>…` for a
//! VPN, `<owner>:proxy` for a proxy password). `profiles.toml` maps it to an
//! opaque revision in `credential_slots`, and the item lives under
//! `<account>:rev:<revision>`; an account without a revision is a legacy
//! item stored under the account itself. Catalogue edits stage a new
//! revision, publish it and only then retire the old item (see
//! `Store::edit_credentials`).
//!
//! Resolving the slot and writing or deleting the item happen under the
//! catalogue writer lock, so a backend saving a password after signing in
//! never writes into a slot that a concurrent save is retiring. A read that
//! misses resolves the slot again, in case a save moved it meanwhile.
//!
//! A tab outlives changes to the profile it was opened from, so a backend
//! that signs in for a tab uses the `_for` functions ([`try_get_for`]): they
//! touch the profile's secret only while the catalogue still keeps it for
//! what the tab connects to.
//!
//! Tests never touch the user's Keychain: under `cfg(test)` the item
//! operations go to an in-memory store ([`mock`]) that can also simulate a
//! locked Keychain, a denied prompt or a failed write.

#[cfg_attr(test, allow(dead_code))]
const SERVICE: &str = "Cefiro Terminal";

/// `errSecItemNotFound`.
const NOT_FOUND: i32 = -25300;

/// A Keychain status code and its description.
type Failure = (i32, String);

/// The raw item operations on the real Keychain, for any service.
mod real {
    use super::{Failure, NOT_FOUND};
    use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};

    pub fn get(service: &str, account: &str) -> Result<Option<Vec<u8>>, Failure> {
        match get_generic_password(service, account) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(e) if e.code() == NOT_FOUND => Ok(None),
            Err(e) => Err((e.code(), e.to_string())),
        }
    }

    pub fn set(service: &str, account: &str, secret: &[u8]) -> Result<(), Failure> {
        set_generic_password(service, account, secret).map_err(|e| (e.code(), e.to_string()))
    }

    pub fn delete(service: &str, account: &str) -> Result<(), Failure> {
        match delete_generic_password(service, account) {
            Ok(()) => Ok(()),
            Err(e) if e.code() == NOT_FOUND => Ok(()),
            Err(e) => Err((e.code(), e.to_string())),
        }
    }
}

#[cfg(not(test))]
mod items {
    use super::{Failure, SERVICE, real};

    pub fn get(account: &str) -> Result<Option<Vec<u8>>, Failure> {
        real::get(SERVICE, account)
    }
    pub fn set(account: &str, secret: &[u8]) -> Result<(), Failure> {
        real::set(SERVICE, account, secret)
    }
    pub fn delete(account: &str) -> Result<(), Failure> {
        real::delete(SERVICE, account)
    }
}

#[cfg(test)]
use mock as items;

/// In-memory stand-in for the Keychain used by every test. Accounts are
/// global to the test process, so each test uses its own ids.
#[cfg(test)]
pub(crate) mod mock {
    use super::Failure;
    use std::collections::BTreeMap;
    use std::sync::{LazyLock, Mutex};

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    pub enum Op {
        Get,
        Set,
        Delete,
    }

    #[derive(Default)]
    struct State {
        items: BTreeMap<String, Vec<u8>>,
        /// Accounts starting with the prefix fail this operation with the code.
        failures: Vec<(String, Op, i32)>,
    }

    static STATE: LazyLock<Mutex<State>> = LazyLock::new(Default::default);

    fn state() -> std::sync::MutexGuard<'static, State> {
        STATE.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn check(account: &str, op: Op) -> Result<(), Failure> {
        match state()
            .failures
            .iter()
            .find(|(prefix, o, _)| *o == op && account.starts_with(prefix.as_str()))
        {
            Some((_, _, code)) => Err((*code, format!("simulated Keychain failure {code}"))),
            None => Ok(()),
        }
    }

    pub fn get(account: &str) -> Result<Option<Vec<u8>>, Failure> {
        check(account, Op::Get)?;
        Ok(state().items.get(account).cloned())
    }

    pub fn set(account: &str, secret: &[u8]) -> Result<(), Failure> {
        check(account, Op::Set)?;
        state().items.insert(account.to_owned(), secret.to_vec());
        Ok(())
    }

    pub fn delete(account: &str) -> Result<(), Failure> {
        check(account, Op::Delete)?;
        state().items.remove(account);
        Ok(())
    }

    /// Make `op` fail with `code` (e.g. `-128`, the user cancelled) for
    /// accounts starting with `prefix`, until [`heal`].
    pub fn fail(prefix: &str, op: Op, code: i32) {
        state().failures.push((prefix.to_owned(), op, code));
    }

    pub fn heal(prefix: &str) {
        state().failures.retain(|(p, _, _)| p != prefix);
    }

    /// Items whose account starts with `prefix`, by account.
    pub fn items(prefix: &str) -> BTreeMap<String, String> {
        state()
            .items
            .iter()
            .filter(|(k, _)| k.starts_with(prefix))
            .map(|(k, v)| (k.clone(), String::from_utf8_lossy(v).into_owned()))
            .collect()
    }

    /// Store an item as it would be found in the Keychain, bypassing the catalogue.
    pub fn put(account: &str, secret: &str) {
        state().items.insert(account.to_owned(), secret.as_bytes().to_vec());
    }
}

/// The Keychain item that holds `id` now, per the catalogue at `path`.
fn account_at(path: &std::path::Path, id: &str) -> Result<String, String> {
    let slots = crate::profiles::credential_slots_at(path)?;
    Ok(slot(id, slots.get(id)))
}

fn account_unlocked(id: &str) -> Result<String, String> {
    account_at(&crate::profiles::path(), id)
}

fn account(id: &str) -> Result<String, String> {
    let _guard = crate::profiles::writer_lock();
    account_unlocked(id)
}

/// The item name of `id` at `revision` (`None`: a legacy item).
pub fn slot(id: &str, revision: Option<&String>) -> String {
    revision.map_or_else(|| id.to_owned(), |rev| format!("{id}:rev:{rev}"))
}

/// A message for a failed read, telling a locked Keychain or a denied
/// prompt apart from other errors.
fn read_error((code, e): Failure) -> String {
    match code {
        -128 => tr!("Access to the Keychain was cancelled.").into(),
        -25308 | -25293 | -25291 => tr!("The Keychain is locked or denied access: {e}", e = e),
        _ => tr!("couldn't read from the Keychain: {e}", e = e),
    }
}

fn write_error((code, e): Failure) -> String {
    match code {
        -128 => tr!("Access to the Keychain was cancelled.").into(),
        -25308 | -25293 | -25291 => tr!("The Keychain is locked or denied access: {e}", e = e),
        _ => tr!("couldn't save to the Keychain: {e}", e = e),
    }
}

fn decode(bytes: Vec<u8>) -> Result<String, String> {
    String::from_utf8(bytes).map_err(|e| tr!("couldn't read from the Keychain: {e}", e = e))
}

/// Distinguish a missing Keychain item (`Ok(None)`) from Keychain or index errors (`Err`).
pub fn try_get(id: &str) -> Result<Option<String>, String> {
    let first = account(id)?;
    if let Some(bytes) = items::get(&first).map_err(read_error)? {
        return decode(bytes).map(Some);
    }
    // A save may have published a new revision between resolving and
    // reading: resolve again, this time without letting another save in.
    let _guard = crate::profiles::writer_lock();
    if account_unlocked(id)? == first {
        return Ok(None);
    }
    try_get_locked(id)
}

pub fn get(id: &str) -> Option<String> {
    try_get(id).ok().flatten()
}

/// `try_get` off the async threads.
pub async fn try_get_async(id: String) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || try_get(&id))
        .await
        .map_err(|e| e.to_string())?
}

/// Overwrite the item `id` resolves to now. The slot cannot be retired
/// between resolving and writing it.
#[cfg(test)]
pub fn try_set(id: &str, password: &str) -> Result<(), String> {
    let _guard = crate::profiles::writer_lock();
    write_slot(&account_unlocked(id)?, password)
}

/// Change the item `id` in one step, so that a value saved meanwhile (by an
/// editor) is never put back. `f` returns `None` to leave it as it is; a
/// missing item is left missing.
pub fn try_update(id: &str, f: impl FnOnce(String) -> Option<String>) -> Result<(), String> {
    let _guard = crate::profiles::writer_lock();
    match try_get_locked(id)?.and_then(f) {
        Some(new) => write_slot(&account_unlocked(id)?, &new),
        None => Ok(()),
    }
}

/// `try_get` for a caller that holds the catalogue lock (inside
/// `Store::edit_credentials`).
pub fn try_get_locked(id: &str) -> Result<Option<String>, String> {
    items::get(&account_unlocked(id)?)
        .map_err(read_error)?
        .map(decode)
        .transpose()
}

/// Write the item `slot` (already resolved by the caller, who holds the catalogue lock).
pub fn write_slot(slot: &str, password: &str) -> Result<(), String> {
    items::set(slot, password.as_bytes()).map_err(write_error)
}

#[cfg(test)]
pub fn set(id: &str, password: &str) {
    if let Err(e) = try_set(id, password) {
        eprintln!("cefiro-terminal: {e}");
    }
}

/// Delete the item `id` resolves to now (a wrong saved password).
#[cfg(test)]
pub fn forget(id: &str) {
    let _guard = crate::profiles::writer_lock();
    if let Ok(account) = account_unlocked(id) {
        remove_slot(&account);
    }
}

/// The item that holds `id` now, if `still` says that the catalogue, as it is
/// now, keeps it for what the caller connects to. For a caller that holds
/// the catalogue lock.
fn slot_if(id: &str, still: impl FnOnce(&crate::profiles::Store) -> bool) -> Result<Option<String>, String> {
    let store = crate::profiles::Store::load()?;
    Ok(still(&store).then(|| slot(id, store.credential_slots.get(id))))
}

/// The secret `id` of a saved profile, for a tab opened from it. The tab
/// outlives changes to its profile: by the time it signs in (again), the
/// profile may be gone, or point at another server or user. `still` is asked,
/// with the catalogue as it is now and under its lock, whether the profile
/// still keeps this secret for what the tab connects to; if not there is
/// none, so the password saved for one server is never sent to another.
pub fn try_get_for(id: &str, still: impl Fn(&crate::profiles::Store) -> bool) -> Result<Option<String>, String> {
    let resolve = || {
        let _guard = crate::profiles::writer_lock();
        slot_if(id, &still)
    };
    // The item is read by the name it had while `still` held: an edit that
    // changes what the profile points at retires that item.
    let Some(first) = resolve()? else { return Ok(None) };
    if let Some(bytes) = items::get(&first).map_err(read_error)? {
        return decode(bytes).map(Some);
    }
    // As in `try_get`: a save may have published a new revision meanwhile.
    match resolve()? {
        Some(now) if now != first => items::get(&now).map_err(read_error)?.map(decode).transpose(),
        _ => Ok(None),
    }
}

/// Save a secret typed in a tab as `id`, once the server took it, unless the
/// profile no longer keeps it for that destination (see [`try_get_for`]): it
/// would be saved for another server, or for a profile that is gone, whose
/// item nothing would ever delete. `Ok(false)` when it wasn't saved.
pub fn try_set_for(
    id: &str,
    password: &str,
    still: impl FnOnce(&crate::profiles::Store) -> bool,
) -> Result<bool, String> {
    let _guard = crate::profiles::writer_lock();
    match slot_if(id, still)? {
        Some(slot) => write_slot(&slot, password).map(|()| true),
        None => Ok(false),
    }
}

/// Only change the value used by this sign-in. A later successful sign-in
/// or profile edit may already have published a replacement.
pub fn replace_for(
    id: &str,
    previous: Option<&str>,
    new: Option<&str>,
    still: impl FnOnce(&crate::profiles::Store) -> bool,
) -> Result<bool, String> {
    let _guard = crate::profiles::writer_lock();
    let Some(slot) = slot_if(id, still)? else {
        return Ok(false);
    };
    let now = items::get(&slot).map_err(read_error)?.map(decode).transpose()?;
    if now.as_deref() != previous {
        return Ok(false);
    }
    match new {
        Some(s) => write_slot(&slot, s)?,
        None => try_remove_slot(&slot)?,
    }
    Ok(true)
}

/// Delete the secret `id` that the server of a tab refused, unless it is no
/// longer the one kept for that destination (see [`try_get_for`]).
#[cfg(test)]
pub fn forget_for(id: &str, still: impl FnOnce(&crate::profiles::Store) -> bool) {
    let _guard = crate::profiles::writer_lock();
    if let Ok(Some(slot)) = slot_if(id, still) {
        remove_slot(&slot);
    }
}

/// Delete the item `slot`; a missing item is not an error.
pub fn try_remove_slot(slot: &str) -> Result<(), String> {
    items::delete(slot).map_err(write_error)
}

pub fn remove_slot(slot: &str) {
    if let Err(e) = try_remove_slot(slot) {
        eprintln!("cefiro-terminal: couldn't delete Keychain item {slot}: {e}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_reports_missing_denied_and_cancelled() {
        let id = crate::profiles::new_id("kc-test");
        assert_eq!(try_get(&id), Ok(None));
        try_set(&id, "synthetic-1").unwrap();
        assert_eq!(try_get(&id).unwrap().as_deref(), Some("synthetic-1"));
        mock::fail(&id, mock::Op::Get, -25308);
        assert!(try_get(&id).unwrap_err().contains("locked"));
        assert_eq!(get(&id), None, "a denied read is no saved password");
        mock::heal(&id);
        mock::fail(&id, mock::Op::Set, -128);
        assert!(try_set(&id, "x").unwrap_err().contains("cancelled"));
        mock::heal(&id);
        assert_eq!(
            get(&id).as_deref(),
            Some("synthetic-1"),
            "a failed write keeps the item"
        );
        forget(&id);
        assert_eq!(try_get(&id), Ok(None));
    }

    /// What a tab does with its profile's secret depends on the catalogue
    /// as it is at that moment, and goes to the item the catalogue names.
    #[test]
    fn a_tab_uses_a_secret_only_while_the_catalogue_keeps_it_for_it() {
        use crate::profiles::{Profile, Store};
        let _dir = crate::profiles::test_dir::fresh("kc-for");
        let mut profile = Profile::new_ssh(None, "web.example");
        let id = profile.id.clone();
        profile.name = "Web".into();
        Store::edit(|s| {
            s.upsert(profile);
            Ok(())
        })
        .unwrap();
        let here = |store: &Store| store.profiles.iter().any(|p| p.id == id && p.name == "Web");
        let elsewhere = |_: &Store| false;

        // Nothing saved yet; then saved, in the item the catalogue names.
        assert_eq!(try_get_for(&id, here), Ok(None));
        assert_eq!(try_set_for(&id, "synthetic-1", here), Ok(true));
        assert_eq!(mock::items(&id).len(), 1);
        assert_eq!(try_get_for(&id, here).unwrap().as_deref(), Some("synthetic-1"));
        Store::edit_credentials(|_, changes| {
            changes.insert(id.clone(), Some("synthetic-2".into()));
            Ok(())
        })
        .unwrap();
        let slot = account(&id).unwrap();
        assert_ne!(slot, id, "a revision of its own");
        assert_eq!(try_get_for(&id, here).unwrap().as_deref(), Some("synthetic-2"));
        assert_eq!(try_set_for(&id, "synthetic-3", here), Ok(true));
        assert_eq!(mock::items(&id), [(slot.clone(), "synthetic-3".to_string())].into());

        // The profile no longer keeps it for that tab: as if there were none,
        // and what is saved stays as it is.
        assert_eq!(try_get_for(&id, elsewhere), Ok(None));
        assert_eq!(try_set_for(&id, "typed-for-another", elsewhere), Ok(false));
        forget_for(&id, elsewhere);
        assert_eq!(mock::items(&id), [(slot.clone(), "synthetic-3".to_string())].into());
        // The check sees the catalogue as it is now.
        Store::edit(|s| {
            s.profiles[0].name = "Other".into();
            Ok(())
        })
        .unwrap();
        assert_eq!(try_set_for(&id, "typed-for-another", here), Ok(false));
        assert_eq!(try_get_for(&id, here), Ok(None));
        // A profile that is gone gets no item nobody would ever delete.
        Store::edit(|s| {
            s.profiles.clear();
            Ok(())
        })
        .unwrap();
        assert!(mock::items(&id).is_empty(), "its secret went with it");
        assert_eq!(try_set_for(&id, "typed-for-nobody", here), Ok(false));
        assert!(mock::items(&id).is_empty());

        // A refused password is forgotten while it is still the one kept.
        let again = Profile::new_ssh(None, "db.example");
        let id = again.id.clone();
        Store::edit(|s| {
            s.upsert(again);
            Ok(())
        })
        .unwrap();
        let kept = |store: &Store| store.profiles.iter().any(|p| p.id == id);
        assert_eq!(try_set_for(&id, "synthetic-4", kept), Ok(true));
        mock::fail(&id, mock::Op::Get, -25308);
        assert!(try_get_for(&id, kept).unwrap_err().contains("locked"));
        mock::heal(&id);
        forget_for(&id, kept);
        assert!(mock::items(&id).is_empty());
    }

    /// Only against the real Keychain, with a synthetic service and account
    /// that are removed afterwards: `cargo test real_keychain -- --ignored`.
    #[test]
    #[ignore]
    fn real_keychain_roundtrip_with_a_synthetic_service() {
        let service = "Cefiro Terminal Tests";
        let account = crate::profiles::new_id("synthetic");
        assert_eq!(real::get(service, &account), Ok(None));
        real::set(service, &account, b"synthetic-password").unwrap();
        assert_eq!(
            real::get(service, &account).unwrap().as_deref(),
            Some(&b"synthetic-password"[..])
        );
        real::delete(service, &account).unwrap();
        assert_eq!(real::get(service, &account), Ok(None));
        real::delete(service, &account).unwrap();
    }
}
