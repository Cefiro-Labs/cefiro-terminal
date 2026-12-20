//! Versioned credentials in the macOS Keychain. Legacy entries use the profile ID.

use security_framework::passwords::{delete_generic_password, get_generic_password, set_generic_password};

const SERVICE: &str = "Cefiro Terminal";

fn account_unlocked(id: &str) -> Result<String, String> {
    #[derive(serde::Deserialize)]
    struct Index {
        #[serde(default)]
        credential_slots: std::collections::BTreeMap<String, String>,
    }
    match std::fs::read_to_string(crate::profiles::path()) {
        Ok(text) => {
            let index: Index = toml::from_str(&text).map_err(|e| e.to_string())?;
            Ok(slot(id, index.credential_slots.get(id)))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(id.to_string()),
        Err(e) => Err(e.to_string()),
    }
}

fn account(id: &str) -> Result<String, String> {
    let _guard = crate::profiles::WRITER.lock().unwrap_or_else(|e| e.into_inner());
    account_unlocked(id)
}

pub fn slot(id: &str, revision: Option<&String>) -> String {
    revision.map_or_else(|| id.to_owned(), |rev| format!("{id}:rev:{rev}"))
}

/// Distinguish a missing Keychain item (`Ok(None)`) from Keychain or index errors (`Err`).
pub fn try_get(id: &str) -> Result<Option<String>, String> {
    let account = account(id)?;
    match get_generic_password(SERVICE, account.as_str()) {
        Ok(bytes) => String::from_utf8(bytes)
            .map(Some)
            .map_err(|e| tr!("couldn't read from the Keychain: {e}", e = e)),
        Err(e) if e.code() == -25300 => Ok(None), // errSecItemNotFound
        Err(e) => Err(tr!("couldn't read from the Keychain: {e}", e = e)),
    }
}

pub fn get(id: &str) -> Option<String> {
    try_get(id).ok().flatten()
}

/// `get` off the async threads: the Keychain can block on a system dialog,
/// and the runtime is shared by every connection.
pub async fn get_async(id: Option<String>) -> Option<String> {
    let id = id?;
    tokio::task::spawn_blocking(move || get(&id)).await.ok().flatten()
}

pub fn try_set(id: &str, password: &str) -> Result<(), String> {
    write_slot(&account(id)?, password)
}

pub fn write_slot(id: &str, password: &str) -> Result<(), String> {
    set_generic_password(SERVICE, id, password.as_bytes()).map_err(|e| tr!("couldn't save to the Keychain: {e}", e = e))
}

pub fn set(id: &str, password: &str) {
    if let Err(e) = try_set(id, password) {
        eprintln!("cefiro-terminal: {e}");
    }
}

pub fn forget(id: &str) {
    if let Ok(account) = account(id) {
        remove_slot(&account);
    }
}

pub fn remove_slot(id: &str) {
    if let Err(e) = delete_generic_password(SERVICE, id)
        && e.code() != -25300
    {
        eprintln!("cefiro-terminal: couldn't delete Keychain item {id}: {e}");
    }
}
