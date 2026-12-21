//! Encrypted export and import of saved connections: profiles, folders and
//! gateways, with only the saved secrets the user ticks.
//!
//! The file (`.cefiro`, text) is one JSON line (format, version, Argon2id
//! parameters and salt, AES-256-GCM nonce) followed by the base64
//! ciphertext of a TOML [`Bundle`]. The header line is the cipher's
//! associated data, so a changed parameter fails like a wrong password. The
//! key comes from the password with Argon2id ([`Kdf::DEFAULT`]: 64 MiB, 3
//! passes); salt and nonce come from the system's random generator.
//!
//! Export ([`export`]) writes the chosen items and what they need to keep
//! their place and route ([`closure`]: the folders and gateways above them
//! and the servers linked machines inherit from). Secrets that weren't
//! ticked stay out, and a password written in a proxy address never goes in
//! as part of the address.
//!
//! Import ([`open`], [`preview`], [`import`]): the preview runs the same
//! merge on a copy of the catalogue, so it lists exactly what will be new,
//! replaced, copied or skipped, and what is missing (a folder, a linked
//! server, a VPN configuration, a proxy password). The import is one
//! `Store::edit_credentials`. Its secrets are written to the Keychain before
//! `profiles.toml` changes, and they are withdrawn again if the Keychain
//! refuses one, the write fails or the import is interrupted, so the
//! catalogue stays as it was.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use aes_gcm::Aes256Gcm;
use aes_gcm::aead::{Aead, KeyInit, Payload};
use base64::Engine as _;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, Zeroizing};

use crate::gateway::{Gateway, GatewayKind};
use crate::profiles::{Group, Profile, ProfileKind, SecretChanges, Store};
use crate::proxy::Proxy;

/// Extension of export files.
pub const EXTENSION: &str = "cefiro";
/// Shortest password an export takes.
pub const MIN_PASSWORD: usize = 8;
const FORMAT: &str = "cefiro-terminal-export";
const VERSION: u64 = 1;
const KDF_NAME: &str = "argon2id";
const CIPHER_NAME: &str = "aes-256-gcm";
/// Larger files are not ours (a catalogue of 5000 profiles is about 3 MB).
const MAX_FILE: u64 = 64 << 20;

/// Argon2id cost: memory in KiB, passes and lanes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Kdf {
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl Kdf {
    /// RFC 9106's second recommended choice, with one lane: 64 MiB, 3 passes.
    pub const DEFAULT: Kdf = Kdf {
        m_cost: 64 * 1024,
        t_cost: 3,
        p_cost: 1,
    };

    /// What a file may ask of this Mac: at most 1 GiB, 16 passes, 16 lanes,
    /// and a memory × passes product of at most 2 GiB-passes (2 << 20 KiB).
    fn acceptable(self) -> bool {
        (1..=16).contains(&self.p_cost)
            && (1..=16).contains(&self.t_cost)
            && self.m_cost >= 8 * self.p_cost
            && self.m_cost <= 1 << 20
            && u64::from(self.m_cost) * u64::from(self.t_cost) <= 1 << 21
    }
}

#[derive(Serialize, Deserialize)]
struct Header {
    format: String,
    version: u64,
    kdf: String,
    m_cost: u32,
    t_cost: u32,
    p_cost: u32,
    salt: String,
    cipher: String,
    nonce: String,
}

/// What an export file holds once opened.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Bundle {
    /// Version of Cefiro Terminal that wrote it.
    #[serde(default)]
    pub app: String,
    /// When it was written (Unix seconds).
    #[serde(default)]
    pub created: u64,
    #[serde(default, skip_serializing_if = "no_credentials")]
    pub credentials: Credentials,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<Group>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<Gateway>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub profiles: Vec<Profile>,
}

/// Keychain account (as the exporting catalogue names it) → secret. Wiped
/// from memory when dropped.
#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(transparent)]
pub struct Credentials(BTreeMap<String, String>);

impl Drop for Credentials {
    fn drop(&mut self) {
        for secret in self.0.values_mut() {
            secret.zeroize();
        }
    }
}

impl std::ops::Deref for Credentials {
    type Target = BTreeMap<String, String>;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for Credentials {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

fn no_credentials(c: &Credentials) -> bool {
    c.0.is_empty()
}

/// Why a file didn't open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    NotExport,
    Newer,
    WrongPassword,
    Unreadable,
    Io(String),
}

impl OpenError {
    pub fn message(&self) -> String {
        match self {
            Self::NotExport => tr!("This file isn't a Cefiro Terminal export.").into(),
            Self::Newer => tr!("This file comes from a newer version of Cefiro Terminal. Update to open it.").into(),
            Self::WrongPassword => tr!("Wrong password, or the file is damaged.").into(),
            Self::Unreadable => tr!(
                "The connections in the file couldn't be read. It may come from a newer version of Cefiro Terminal."
            )
            .into(),
            Self::Io(e) => tr!("Couldn't read the file: {}", e),
        }
    }
}

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::STANDARD
}

fn random<const N: usize>() -> Result<[u8; N], String> {
    let mut bytes = [0u8; N];
    security_framework::random::SecRandom::default()
        .copy_bytes(&mut bytes)
        .map_err(|e| tr!("Couldn't get random bytes: {}", e))?;
    Ok(bytes)
}

fn derive(password: &str, salt: &[u8], kdf: Kdf) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = argon2::Params::new(kdf.m_cost, kdf.t_cost, kdf.p_cost, Some(32)).map_err(|e| e.to_string())?;
    let mut key = Zeroizing::new([0u8; 32]);
    argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, &mut key[..])
        .map_err(|e| e.to_string())?;
    Ok(key)
}

/// Encrypt `bundle` with `password` into the text of an export file.
pub fn seal(bundle: &Bundle, password: &str, kdf: Kdf) -> Result<String, String> {
    let plain = Zeroizing::new(toml::to_string(bundle).map_err(|e| e.to_string())?);
    let salt: [u8; 16] = random()?;
    let nonce: [u8; 12] = random()?;
    let header = Header {
        format: FORMAT.into(),
        version: VERSION,
        kdf: KDF_NAME.into(),
        m_cost: kdf.m_cost,
        t_cost: kdf.t_cost,
        p_cost: kdf.p_cost,
        salt: b64().encode(salt),
        cipher: CIPHER_NAME.into(),
        nonce: b64().encode(nonce),
    };
    let line = serde_json::to_string(&header).map_err(|e| e.to_string())?;
    let key = derive(password, &salt, kdf)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|e| e.to_string())?;
    let sealed = cipher
        .encrypt(
            &nonce.into(),
            Payload {
                msg: plain.as_bytes(),
                aad: line.as_bytes(),
            },
        )
        .map_err(|_| tr!("Couldn't encrypt the file.").to_string())?;
    Ok(format!("{line}\n{}\n", b64().encode(sealed)))
}

/// Decrypt the text of an export file.
pub fn open(text: &str, password: &str) -> Result<Bundle, OpenError> {
    let (line, body) = text.split_once('\n').ok_or(OpenError::NotExport)?;
    let line = line.trim_end_matches('\r');
    let value: serde_json::Value = serde_json::from_str(line).map_err(|_| OpenError::NotExport)?;
    if value.get("format").and_then(|f| f.as_str()) != Some(FORMAT) {
        return Err(OpenError::NotExport);
    }
    match value.get("version").and_then(|v| v.as_u64()) {
        Some(VERSION) => {}
        Some(v) if v > VERSION => return Err(OpenError::Newer),
        _ => return Err(OpenError::NotExport),
    }
    let header: Header = serde_json::from_value(value).map_err(|_| OpenError::NotExport)?;
    if header.kdf != KDF_NAME || header.cipher != CIPHER_NAME {
        return Err(OpenError::Newer);
    }
    let kdf = Kdf {
        m_cost: header.m_cost,
        t_cost: header.t_cost,
        p_cost: header.p_cost,
    };
    let salt = b64().decode(&header.salt).map_err(|_| OpenError::NotExport)?;
    let nonce: [u8; 12] = b64()
        .decode(&header.nonce)
        .ok()
        .and_then(|n| n.try_into().ok())
        .ok_or(OpenError::NotExport)?;
    if !kdf.acceptable() || !(16..=64).contains(&salt.len()) {
        return Err(OpenError::NotExport);
    }
    let compact: String = body.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    let sealed = b64().decode(compact).map_err(|_| OpenError::NotExport)?;
    let key = derive(password, &salt, kdf).map_err(OpenError::Io)?;
    let cipher = Aes256Gcm::new_from_slice(&key[..]).map_err(|e| OpenError::Io(e.to_string()))?;
    let plain = Zeroizing::new(
        cipher
            .decrypt(
                &nonce.into(),
                Payload {
                    msg: &sealed,
                    aad: line.as_bytes(),
                },
            )
            .map_err(|_| OpenError::WrongPassword)?,
    );
    // Never show the parser's message: it may quote a secret.
    let text = std::str::from_utf8(&plain).map_err(|_| OpenError::Unreadable)?;
    toml::from_str(text).map_err(|_| OpenError::Unreadable)
}

/// The text of the export file at `path`.
pub fn read_file(path: &std::path::Path) -> Result<String, OpenError> {
    use std::io::Read;
    let f = std::fs::File::open(path).map_err(|e| OpenError::Io(e.to_string()))?;
    let mut bytes = Vec::new();
    f.take(MAX_FILE + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| OpenError::Io(e.to_string()))?;
    if bytes.len() as u64 > MAX_FILE {
        return Err(OpenError::NotExport);
    }
    String::from_utf8(bytes).map_err(|_| OpenError::NotExport)
}

// ----- What an item is and what it names -----

/// Folder, gateway or connection.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItemKind {
    Folder,
    Gateway,
    Connection,
}

impl ItemKind {
    fn id_prefix(self) -> &'static str {
        match self {
            Self::Folder => "g",
            Self::Gateway => "gw",
            Self::Connection => "p",
        }
    }
}

/// What a saved secret is, from its Keychain account.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretKind {
    Password,
    Proxy,
    VpnConfig,
    VpnPassword,
    VpnKeys,
}

impl SecretKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Password => tr!("Saved password"),
            Self::Proxy => tr!("Proxy password"),
            Self::VpnConfig => tr!("VPN configuration"),
            Self::VpnPassword => tr!("VPN password"),
            Self::VpnKeys => tr!("VPN keys and certificates"),
        }
    }

    fn of(account: &str, owner: &str) -> Option<Self> {
        use crate::vmd::{config_account, password_account, secrets_account};
        if account == owner {
            Some(Self::Password)
        } else if account == crate::proxy::keychain_account(owner) {
            Some(Self::Proxy)
        } else if account == config_account(owner) {
            Some(Self::VpnConfig)
        } else if account == password_account(owner) {
            Some(Self::VpnPassword)
        } else if account == secrets_account(owner) {
            Some(Self::VpnKeys)
        } else {
            None
        }
    }

    fn account(self, owner: &str) -> String {
        use crate::vmd::{config_account, password_account, secrets_account};
        match self {
            Self::Password => owner.to_string(),
            Self::Proxy => crate::proxy::keychain_account(owner),
            Self::VpnConfig => config_account(owner),
            Self::VpnPassword => password_account(owner),
            Self::VpnKeys => secrets_account(owner),
        }
    }

    /// Whether an item of `kind` keeps secrets of this kind.
    fn fits(self, kind: ItemKind) -> bool {
        match self {
            Self::Password => kind == ItemKind::Connection,
            Self::Proxy => kind != ItemKind::Folder,
            Self::VpnConfig | Self::VpnPassword | Self::VpnKeys => kind == ItemKind::Gateway,
        }
    }
}

fn server_of(p: &Profile) -> Option<&String> {
    match &p.kind {
        ProfileKind::Proxmox { server_id, .. } | ProfileKind::TrueNas { server_id, .. } => server_id.as_ref(),
        _ => None,
    }
}

fn server_of_mut(p: &mut Profile) -> Option<&mut Option<String>> {
    match &mut p.kind {
        ProfileKind::Proxmox { server_id, .. } | ProfileKind::TrueNas { server_id, .. } => Some(server_id),
        _ => None,
    }
}

fn profile_proxy_mut(p: &mut Profile) -> Option<&mut Proxy> {
    match &mut p.kind {
        ProfileKind::Ssh { proxy, .. } => Some(proxy),
        _ => None,
    }
}

fn profile_proxy(p: &Profile) -> Option<&Proxy> {
    match &p.kind {
        ProfileKind::Ssh { proxy, .. } => Some(proxy),
        _ => None,
    }
}

fn gateway_proxy_mut(g: &mut Gateway) -> Option<&mut Proxy> {
    match &mut g.kind {
        GatewayKind::Proxy { proxy } => Some(proxy),
        _ => None,
    }
}

fn gateway_proxy(g: &Gateway) -> Option<&Proxy> {
    match &g.kind {
        GatewayKind::Proxy { proxy } => Some(proxy),
        _ => None,
    }
}

/// The program a proxy starts on this Mac, if it is one.
fn proxy_command(proxy: &Proxy) -> Option<String> {
    (proxy.kind == crate::proxy::ProxyKind::Command && !proxy.value.trim().is_empty())
        .then(|| proxy.value.trim().to_string())
}

/// What a connection runs on this Mac when it opens: its proxy command, or
/// what a local profile adds to the user's own shell.
fn runs_here(p: &Profile) -> Option<String> {
    let ProfileKind::Local {
        shell,
        args,
        env,
        options,
        ..
    } = &p.kind
    else {
        return profile_proxy(p).and_then(proxy_command);
    };
    let vars = env.iter().map(|(k, v)| format!("{k}={v}"));
    let program = std::iter::once(shell.clone()).chain(args.iter().cloned());
    let line: Vec<String> = vars.chain(program).filter(|w| !w.trim().is_empty()).collect();
    let typed = std::iter::once(options.startup_command.clone()).chain(p.login_script.iter().map(|s| s.send.clone()));
    let parts: Vec<String> = std::iter::once(line.join(" "))
        .chain(typed)
        .filter(|w| !w.trim().is_empty())
        .collect();
    (!parts.is_empty()).then(|| parts.join(" · "))
}

/// A proxy keeps a password (in the Keychain or, from an older version, in
/// its address).
fn has_proxy_password(proxy: &Proxy) -> bool {
    proxy.kind.has_address() && (proxy.keychain_id.is_some() || proxy.inline_password().is_some())
}

fn kind_in(store: &Store, id: &str) -> Option<ItemKind> {
    if store.groups.iter().any(|g| g.id == id) {
        Some(ItemKind::Folder)
    } else if store.gateways.iter().any(|g| g.id == id) {
        Some(ItemKind::Gateway)
    } else if store.profiles.iter().any(|p| p.id == id) {
        Some(ItemKind::Connection)
    } else {
        None
    }
}

// ----- Export -----

/// What goes in a file for `selected`: those items, the folders and
/// gateways above them (so they keep their place and their route) and the
/// servers that linked machines inherit from, with what is above those.
pub fn closure(store: &Store, selected: &BTreeSet<String>) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut todo: Vec<String> = selected.iter().cloned().collect();
    while let Some(id) = todo.pop() {
        if out.contains(&id) {
            continue;
        }
        if let Some(p) = store.profiles.iter().find(|p| p.id == id) {
            todo.extend(p.group.iter().chain(p.gateway.iter()).chain(server_of(p)).cloned());
        } else if let Some(g) = store.gateways.iter().find(|g| g.id == id) {
            todo.extend(g.group.clone());
        } else if let Some(f) = store.groups.iter().find(|f| f.id == id) {
            todo.extend(f.parent.iter().chain(f.gateway.iter()).cloned());
        } else {
            continue;
        }
        out.insert(id);
    }
    out
}

/// Everything inside the folder or gateway `container`, at any depth.
pub fn contents(store: &Store, container: &str) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let mut todo = vec![container.to_string()];
    while let Some(c) = todo.pop() {
        let inside = store
            .groups
            .iter()
            .filter(|g| g.parent.as_deref() == Some(c.as_str()))
            .map(|g| (&g.id, true))
            .chain(
                store
                    .gateways
                    .iter()
                    .filter(|g| g.group.as_deref() == Some(c.as_str()))
                    .map(|g| (&g.id, true)),
            )
            .chain(
                store
                    .profiles
                    .iter()
                    .filter(|p| p.group.as_deref() == Some(c.as_str()))
                    .map(|p| (&p.id, false)),
            );
        for (id, is_container) in inside {
            if out.insert(id.clone()) && is_container {
                todo.push(id.clone());
            }
        }
    }
    out
}

/// A saved secret an export can carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secret {
    /// The profile or gateway it belongs to.
    pub owner: String,
    pub account: String,
    pub kind: SecretKind,
}

/// Whether the profile or gateway `owner` actually uses a secret of `kind`
/// (filters out stale empty revisions left in `Store::credential_slots`).
fn secret_active(store: &Store, owner: &str, kind: SecretKind) -> bool {
    match kind {
        SecretKind::Password => store
            .profiles
            .iter()
            .find(|p| p.id == owner)
            .is_some_and(|p| p.kind.keeps_password()),
        SecretKind::Proxy => store
            .profiles
            .iter()
            .find(|p| p.id == owner)
            .and_then(profile_proxy)
            .or_else(|| store.gateways.iter().find(|g| g.id == owner).and_then(gateway_proxy))
            .is_some_and(has_proxy_password),
        SecretKind::VpnConfig => store.gateways.iter().find(|g| g.id == owner).is_some_and(|g| {
            matches!(
                g.kind,
                GatewayKind::Wireguard {} | GatewayKind::Openvpn { .. } | GatewayKind::Ipsec { .. }
            )
        }),
        SecretKind::VpnPassword | SecretKind::VpnKeys => store
            .gateways
            .iter()
            .find(|g| g.id == owner)
            .is_some_and(|g| g.kind.in_vm()),
    }
}

/// The secrets the items `ids` may have saved, read from the catalogue
/// (nothing is read from the Keychain here).
pub fn secrets(store: &Store, ids: &BTreeSet<String>) -> Vec<Secret> {
    let mut accounts = BTreeSet::new();
    for account in store.credential_slots.keys() {
        if ids.contains(crate::profiles::credential_owner(account)) {
            accounts.insert(account.clone());
        }
    }
    for p in store.profiles.iter().filter(|p| ids.contains(&p.id)) {
        if p.kind.keeps_password() {
            accounts.insert(p.id.clone());
        }
        if profile_proxy(p).is_some_and(has_proxy_password) {
            accounts.insert(crate::proxy::keychain_account(&p.id));
        }
    }
    for g in store.gateways.iter().filter(|g| ids.contains(&g.id)) {
        if requires_vpn_config(&g.kind) {
            accounts.insert(crate::vmd::config_account(&g.id));
        }
        if gateway_proxy(g).is_some_and(has_proxy_password) {
            accounts.insert(crate::proxy::keychain_account(&g.id));
        }
    }
    accounts
        .into_iter()
        .filter_map(|account| {
            let owner = crate::profiles::credential_owner(&account).to_string();
            let kind = SecretKind::of(&account, &owner)?;
            (kind.fits(kind_in(store, &owner)?) && secret_active(store, &owner, kind)).then_some(Secret {
                owner,
                account,
                kind,
            })
        })
        .collect()
}

/// Name of the profile or gateway `id`.
pub fn name_of(store: &Store, id: &str) -> String {
    store
        .profiles
        .iter()
        .find(|p| p.id == id)
        .map(|p| p.name.clone())
        .or_else(|| store.gateways.iter().find(|g| g.id == id).map(|g| g.name.clone()))
        .or_else(|| store.groups.iter().find(|g| g.id == id).map(|g| g.name.clone()))
        .unwrap_or_else(|| id.to_string())
}

/// What an export wrote.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exported {
    pub folders: usize,
    pub gateways: usize,
    pub connections: usize,
    pub secrets: usize,
    /// Ticked secrets that weren't in the Keychain.
    pub not_found: usize,
}

/// The file text for the items `selected` (and their [`closure`]) with the
/// ticked secrets `chosen` (Keychain accounts), read with `read`.
pub fn export(
    store: &Store,
    selected: &BTreeSet<String>,
    chosen: &BTreeSet<String>,
    password: &str,
    kdf: Kdf,
    read: impl Fn(&str) -> Result<Option<String>, String>,
) -> Result<(String, Exported), String> {
    if password.chars().count() < MIN_PASSWORD {
        return Err(tr!("The password needs at least {} characters.", MIN_PASSWORD));
    }
    let ids = closure(store, selected);
    if ids.is_empty() {
        return Err(tr!("Choose what to export.").into());
    }
    let mut bundle = Bundle {
        app: env!("CARGO_PKG_VERSION").into(),
        created: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
        ..Default::default()
    };
    let mut summary = Exported::default();
    for secret in secrets(store, &ids).into_iter().filter(|s| chosen.contains(&s.account)) {
        // A password an older version left in a proxy address is the one in use.
        let inline = (secret.kind == SecretKind::Proxy)
            .then(|| {
                let profile = store.profiles.iter().find(|p| p.id == secret.owner);
                let gateway = store.gateways.iter().find(|g| g.id == secret.owner);
                profile
                    .and_then(profile_proxy)
                    .or_else(|| gateway.and_then(gateway_proxy))
                    .and_then(Proxy::inline_password)
            })
            .flatten();
        let value = match inline {
            Some(v) => Some(v),
            None => read(&secret.account).map_err(|e| {
                tr!(
                    "Couldn't read “{name}” ({what}) from the Keychain: {error}",
                    name = name_of(store, &secret.owner),
                    what = secret.kind.label(),
                    error = e
                )
            })?,
        };
        match value {
            Some(v) => {
                bundle.credentials.insert(secret.account, v);
                summary.secrets += 1;
            }
            None => summary.not_found += 1,
        }
    }
    // Addresses never carry a password; `keychain_id` says one was saved.
    let clean = |proxy: &mut Proxy, owner: &str| {
        let had = has_proxy_password(proxy);
        *proxy = proxy.without_password();
        proxy.keychain_id = (had && proxy.user().is_some()).then(|| crate::proxy::keychain_account(owner));
    };
    bundle.groups = store.groups.iter().filter(|g| ids.contains(&g.id)).cloned().collect();
    bundle.gateways = store
        .gateways
        .iter()
        .filter(|g| ids.contains(&g.id))
        .map(|g| {
            let mut g = g.clone();
            g.via = None;
            let id = g.id.clone();
            if let Some(proxy) = gateway_proxy_mut(&mut g) {
                clean(proxy, &id);
            }
            g
        })
        .collect();
    bundle.profiles = store
        .profiles
        .iter()
        .filter(|p| ids.contains(&p.id))
        .map(|p| {
            let mut p = p.clone();
            let id = p.id.clone();
            if let Some(proxy) = profile_proxy_mut(&mut p) {
                clean(proxy, &id);
            }
            p
        })
        .collect();
    summary.folders = bundle.groups.len();
    summary.gateways = bundle.gateways.len();
    summary.connections = bundle.profiles.len();
    Ok((seal(&bundle, password, kdf)?, summary))
}

// ----- Import -----

/// What to do with an item of the file that is already here (same id).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Policy {
    /// Keep the one here.
    #[default]
    Skip,
    /// The file's takes its place (its secrets here stay unless the file has them).
    Replace,
    /// Import the file's as a new item next to it.
    Copy,
}

/// What happens to one item of the file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    New,
    Replace,
    Copy,
    Skip,
}

/// One item of the file as the import will leave it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Row {
    pub kind: ItemKind,
    pub icon: &'static str,
    pub name: String,
    pub depth: usize,
    pub fate: Fate,
}

/// What an import does (or, from [`preview`], would do).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Outcome {
    /// The file's items in tree order.
    pub rows: Vec<Row>,
    /// Missing dependencies and what was done about them.
    pub notices: Vec<String>,
    /// Items of the file that are already here.
    pub conflicts: usize,
    /// Secrets that go to the Keychain.
    pub secrets: usize,
}

impl Outcome {
    pub fn count(&self, fate: Fate) -> usize {
        self.rows.iter().filter(|r| r.fate == fate).count()
    }

    /// Whether importing changes anything.
    pub fn changes_anything(&self) -> bool {
        self.rows.iter().any(|r| r.fate != Fate::Skip)
    }
}

/// What importing `bundle` with `policy` would do to `store` (which isn't changed).
pub fn preview(bundle: &Bundle, store: &Store, policy: Policy) -> Result<Outcome, String> {
    let mut copy = store.clone();
    merge(&mut copy, bundle, policy).map(|(outcome, _)| outcome)
}

/// Import `bundle` with `policy`. `expected` is the preview the user saw:
/// if the catalogue changed since and the import would now do something
/// else, nothing changes and the error says to check the preview again.
pub fn import(bundle: &Bundle, policy: Policy, expected: &Outcome) -> Result<Outcome, String> {
    Store::edit_credentials(|store, changes| {
        let (outcome, secrets) = merge(store, bundle, policy)?;
        if outcome != *expected {
            return Err(tr!("Your connections changed while this was open. Check the preview again.").into());
        }
        changes.extend(secrets);
        Ok(outcome)
    })
}

/// Valid item id: non-empty ASCII `[A-Za-z0-9_-]+`, so it can never spoof
/// Keychain account separators (`:`), paths or control characters.
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Ignore cosmetic edits, but check every endpoint in the route. A new
/// WireGuard/OpenVPN file can change the server even when the fields match.
fn same_gateway_chain(mut a: Option<&Gateway>, mut b: Option<&Gateway>, configs: &HashSet<String>) -> bool {
    while let (Some(x), Some(y)) = (a, b) {
        if x.id != y.id || x.routing != y.routing || configs.contains(&y.id) {
            return false;
        }
        let same = match (&x.kind, &y.kind) {
            (GatewayKind::Proxy { proxy: a }, GatewayKind::Proxy { proxy: b }) => a.same_target(b),
            (GatewayKind::Ssh { jump: a }, GatewayKind::Ssh { jump: b }) => a == b,
            (GatewayKind::Missing, GatewayKind::Missing) => true,
            (a, b) => same_vpn_target(a, b),
        };
        if !same {
            return false;
        }
        a = x.via.as_deref();
        b = y.via.as_deref();
    }
    a.is_none() && b.is_none()
}

fn requires_vpn_config(kind: &GatewayKind) -> bool {
    match kind {
        GatewayKind::Wireguard {} | GatewayKind::Openvpn { .. } => true,
        GatewayKind::Ipsec { cert, options, .. } => *cert && !options.ikev1 && !options.psk,
        _ => false,
    }
}

fn same_vpn_target(a: &GatewayKind, b: &GatewayKind) -> bool {
    match (a, b) {
        (GatewayKind::Wireguard {}, GatewayKind::Wireguard {}) => true,
        (GatewayKind::Openvpn { user: u1, options: o1 }, GatewayKind::Openvpn { user: u2, options: o2 }) => {
            u1 == u2 && o1.server == o2.server && o1.proto == o2.proto
        }
        (
            GatewayKind::Openconnect {
                protocol: p1,
                server: s1,
                user: u1,
                ..
            },
            GatewayKind::Openconnect {
                protocol: p2,
                server: s2,
                user: u2,
                ..
            },
        ) => p1 == p2 && s1 == s2 && u1 == u2,
        (
            GatewayKind::Fortivpn {
                server: s1, user: u1, ..
            },
            GatewayKind::Fortivpn {
                server: s2, user: u2, ..
            },
        ) => s1 == s2 && u1 == u2,
        (
            GatewayKind::Ipsec {
                server: s1, user: u1, ..
            },
            GatewayKind::Ipsec {
                server: s2, user: u2, ..
            },
        ) => s1 == s2 && u1 == u2,
        _ => false,
    }
}

/// Merge `bundle` into `store`; the secrets to save come back apart.
fn merge(store: &mut Store, bundle: &Bundle, policy: Policy) -> Result<(Outcome, SecretChanges), String> {
    let items: Vec<(&str, ItemKind)> = bundle
        .groups
        .iter()
        .map(|g| (g.id.as_str(), ItemKind::Folder))
        .chain(bundle.gateways.iter().map(|g| (g.id.as_str(), ItemKind::Gateway)))
        .chain(bundle.profiles.iter().map(|p| (p.id.as_str(), ItemKind::Connection)))
        .collect();
    let mut in_file: HashMap<String, ItemKind> = HashMap::new();
    for (id, kind) in &items {
        if !valid_id(id) || (*kind != ItemKind::Gateway && crate::profiles::is_gateway_id(id)) {
            return Err(tr!("The file contains an invalid item ID.").into());
        }
        if in_file.insert(id.to_string(), *kind).is_some() {
            return Err(tr!("The file lists the same item twice.").into());
        }
    }
    let before = store.clone();
    let slot_collides = |id: &str| {
        before
            .credential_slots
            .keys()
            .any(|acc| crate::profiles::credential_owner(acc) == id)
    };
    let mut outcome = Outcome::default();
    let mut fate: HashMap<String, Fate> = HashMap::new();
    let mut map: HashMap<String, String> = HashMap::new();
    for (id, kind) in &items {
        let f = match kind_in(&before, id) {
            None => Fate::New,
            // Something else here has that id: never mix the two.
            Some(here) if here != *kind => Fate::Copy,
            Some(_) => match policy {
                Policy::Skip => Fate::Skip,
                Policy::Replace => Fate::Replace,
                Policy::Copy => Fate::Copy,
            },
        };
        if f != Fate::New {
            outcome.conflicts += 1;
        }
        let new = if f == Fate::Copy || (f == Fate::New && slot_collides(id)) {
            crate::profiles::new_id(kind.id_prefix())
        } else {
            id.to_string()
        };
        fate.insert(id.to_string(), f);
        map.insert(id.to_string(), new);
    }
    // The kind of what `id` names once imported, and its new id.
    let resolve = |r: &str| -> Option<(String, ItemKind)> {
        match (map.get(r), in_file.get(r)) {
            (Some(new), Some(kind)) => Some((new.clone(), *kind)),
            _ => kind_in(&before, r).map(|k| (r.to_string(), k)),
        }
    };
    let mut notices = Vec::new();

    // Secrets of the items that are imported, under their new ids.
    let mut changes = SecretChanges::new();
    for (account, secret) in bundle.credentials.iter() {
        let owner = crate::profiles::credential_owner(account);
        let (Some(f), Some(kind)) = (fate.get(owner), in_file.get(owner)) else {
            continue;
        };
        let Some(what) = SecretKind::of(account, owner).filter(|w| w.fits(*kind)) else {
            continue;
        };
        if *f != Fate::Skip {
            changes.insert(what.account(&map[owner]), Some(secret.clone()));
        }
    }

    // A hand-written file may still carry an inline password. Only take it
    // from incoming items, never from a local child whose route just changed.
    let mut import_inline = |owner: &str, proxy: Option<&Proxy>| {
        if let Some(pw) = proxy.and_then(Proxy::inline_password) {
            changes.entry(crate::proxy::keychain_account(owner)).or_insert(Some(pw));
        }
    };

    // A copy next to the one it copies says so in its name.
    let copy_name = |id: &str, name: &str, parent: &Option<String>, here_parent: Option<Option<String>>| {
        if fate[id] == Fate::Copy && here_parent.as_ref() == Some(parent) {
            tr!("{} (copy)", name)
        } else {
            name.to_string()
        }
    };
    let mut names: HashMap<String, String> = HashMap::new();
    for g in &bundle.groups {
        let f = fate[&g.id];
        if f == Fate::Skip {
            names.insert(g.id.clone(), g.name.clone());
            continue;
        }
        let mut g = g.clone();
        let new_id = map[&g.id].clone();
        let old = std::mem::replace(&mut g.id, new_id);
        g.parent = place(g.parent.take(), &g.name, true, &resolve, &mut notices);
        g.gateway = resolve_legacy_gateway(g.gateway.take(), &g.name, &resolve, &mut notices);
        let here = before.groups.iter().find(|x| x.id == old).map(|x| x.parent.clone());
        g.name = copy_name(&old, &g.name, &g.parent, here);
        names.insert(old, g.name.clone());
        match store.groups.iter_mut().find(|x| f == Fate::Replace && x.id == g.id) {
            Some(x) => *x = g,
            None => store.groups.push(g),
        }
    }
    for g in &bundle.gateways {
        let f = fate[&g.id];
        if f == Fate::Skip {
            names.insert(g.id.clone(), g.name.clone());
            continue;
        }
        let mut g = g.clone();
        g.via = None;
        let new_id = map[&g.id].clone();
        let old = std::mem::replace(&mut g.id, new_id);
        import_inline(&g.id, gateway_proxy(&g));
        g.group = place(g.group.take(), &g.name, true, &resolve, &mut notices);
        let here = before.gateways.iter().find(|x| x.id == old);
        g.name = copy_name(&old, &g.name, &g.group, here.map(|x| x.group.clone()));
        names.insert(old, g.name.clone());
        match store.gateways.iter_mut().find(|x| f == Fate::Replace && x.id == g.id) {
            Some(x) => *x = g,
            None => store.gateways.push(g),
        }
    }
    for p in &bundle.profiles {
        let f = fate[&p.id];
        if f == Fate::Skip {
            names.insert(p.id.clone(), p.name.clone());
            continue;
        }
        let mut p = p.clone();
        let new_id = map[&p.id].clone();
        let old = std::mem::replace(&mut p.id, new_id);
        import_inline(&p.id, profile_proxy(&p));
        let uses_gw = p.kind.tag().uses_gateway();
        p.group = place(p.group.take(), &p.name, uses_gw, &resolve, &mut notices);
        p.gateway = if uses_gw {
            resolve_legacy_gateway(p.gateway.take(), &p.name, &resolve, &mut notices)
        } else {
            None
        };
        let here = before.profiles.iter().find(|x| x.id == old);
        p.name = copy_name(&old, &p.name, &p.group, here.map(|x| x.group.clone()));
        let name = p.name.clone();
        if let Some(server) = server_of_mut(&mut p)
            && let Some(r) = server.take()
        {
            match resolve(&r) {
                Some((id, ItemKind::Connection)) => *server = Some(id),
                _ => notices.push(tr!(
                    "“{}” was linked to a server that isn't in the file or here: it keeps its own settings.",
                    name
                )),
            }
        }
        names.insert(old, name);
        match store.profiles.iter_mut().find(|x| f == Fate::Replace && x.id == p.id) {
            Some(x) => *x = p,
            None => store.profiles.push(p),
        }
    }
    // Fold any legacy `gateway` choices into the tree before checking cycles,
    // gateway nesting and secret targets.
    store.migrate_gateway_choices();

    // Folders and gateways must not end up inside themselves.
    let limit = store.groups.len() + store.gateways.len() + 1;
    let container_ids: Vec<String> = store
        .groups
        .iter()
        .map(|g| g.id.clone())
        .chain(store.gateways.iter().map(|g| g.id.clone()))
        .collect();
    for cid in container_ids {
        let mut cur = Some(cid);
        let mut hops = 0;
        while let Some(c) = cur {
            hops += 1;
            if hops > limit {
                return Err(tr!("The folders in the file would end up inside themselves.").into());
            }
            cur = store.container_parent(&c);
        }
    }

    // Local and serial profiles cannot live inside a gateway (including
    // existing ones inside a replaced folder that moved under a gateway).
    for i in 0..store.profiles.len() {
        if !store.profiles[i].kind.tag().uses_gateway()
            && store.gateway_chain(store.profiles[i].group.as_deref()).is_some()
        {
            store.profiles[i].group = None;
            notices.push(tr!(
                "“{}” can't go inside a gateway: it isn't a remote connection.",
                store.profiles[i].name
            ));
        }
    }

    let imported: HashSet<&String> = map
        .iter()
        .filter(|(id, _)| fate[*id] != Fate::Skip)
        .map(|(_, new)| new)
        .collect();
    let configs: HashSet<String> = store
        .gateways
        .iter()
        .filter(|g| {
            matches!(g.kind, GatewayKind::Wireguard {} | GatewayKind::Openvpn { .. })
                && changes.contains_key(&crate::vmd::config_account(&g.id))
        })
        .map(|g| g.id.clone())
        .collect();
    for g in &store.gateways {
        let outer = store.gateway_chain(g.group.as_deref());
        if let Some(why) = crate::profiles::nesting_problem(&g.kind, outer.as_ref()) {
            let pre_existing = !imported.contains(&g.id)
                && before.gateways.iter().find(|x| x.id == g.id).is_some_and(|x| {
                    crate::profiles::nesting_problem(&x.kind, before.gateway_chain(x.group.as_deref()).as_ref())
                        .is_some()
                });
            if !pre_existing {
                notices.push(format!("{}: {why}", g.name));
            }
        }
    }

    // Now that the tree and gateway chains are final, reconcile saved secrets
    // and retire any stale Keychain entries whose target or type changed.
    let mut vpn_notices = Vec::new();
    let mut proxy_notices = Vec::new();
    // A replaced folder or gateway can redirect existing descendants that
    // aren't in the file. Compare the final routes, using post-remap IDs so
    // an imported copy never inherits or retires the original's secrets.
    let old_gateways: HashMap<_, _> = before.gateways.iter().map(|g| (&g.id, g)).collect();
    for i in 0..store.gateways.len() {
        let g = &store.gateways[i];
        let here = old_gateways.get(&g.id).copied();
        let old_outer = here.and_then(|h| before.gateway_chain(h.group.as_deref()));
        let new_outer = store.gateway_chain(g.group.as_deref());
        let same_route = same_gateway_chain(old_outer.as_ref(), new_outer.as_ref(), &configs);
        if same_route && !imported.contains(&g.id) {
            continue;
        }
        let config = crate::vmd::config_account(&g.id);
        let same_variant = here.is_some_and(|h| std::mem::discriminant(&h.kind) == std::mem::discriminant(&g.kind));
        if let Some(h) = here.filter(|h| h.kind.in_vm())
            && (!same_route || configs.contains(&g.id) || !same_vpn_target(&h.kind, &g.kind))
        {
            let mut accounts = vec![crate::vmd::password_account(&g.id), crate::vmd::secrets_account(&g.id)];
            if !same_variant {
                accounts.push(config.clone());
            }
            for account in accounts {
                // Legacy Keychain entries may predate credential_slots.
                changes.entry(account).or_insert(None);
            }
        }
        if imported.contains(&g.id)
            && requires_vpn_config(&g.kind)
            && !changes.get(&config).is_some_and(Option::is_some)
            && !(same_variant && before.credential_slots.contains_key(&config))
        {
            vpn_notices.push(tr!(
                "“{}” has no VPN configuration in the file: import it again in its editor.",
                g.name
            ));
        }
        let (id, name) = (g.id.clone(), g.name.clone());
        reconcile_proxy(
            &before,
            (&id, &name),
            here.and_then(gateway_proxy),
            gateway_proxy_mut(&mut store.gateways[i]),
            same_route,
            &mut changes,
            &mut proxy_notices,
        );
    }
    let old_profiles: HashMap<_, _> = before.profiles.iter().map(|p| (&p.id, p)).collect();
    for i in 0..store.profiles.len() {
        let p = &store.profiles[i];
        let here = old_profiles.get(&p.id).copied();
        let old_outer = here.and_then(|h| before.gateway_chain(h.group.as_deref()));
        let new_outer = store.gateway_chain(p.group.as_deref());
        let same_route = same_gateway_chain(old_outer.as_ref(), new_outer.as_ref(), &configs);
        if same_route && !imported.contains(&p.id) {
            continue;
        }
        if let Some(here) = here
            && !changes.contains_key(&p.id)
        {
            let same_target = here.kind.keeps_password()
                && p.kind.keeps_password()
                && here.kind.auth_target() == p.kind.auth_target()
                && same_route;
            if !same_target && (before.credential_slots.contains_key(&p.id) || here.kind.keeps_password()) {
                changes.insert(p.id.clone(), None);
                if p.kind.keeps_password() {
                    notices.push(tr!(
                        "The saved password of “{}” wasn't kept because its destination changed.",
                        p.name
                    ));
                }
            }
        }
        let (id, name) = (p.id.clone(), p.name.clone());
        reconcile_proxy(
            &before,
            (&id, &name),
            here.and_then(profile_proxy),
            profile_proxy_mut(&mut store.profiles[i]),
            same_route,
            &mut changes,
            &mut proxy_notices,
        );
    }

    notices.extend(vpn_notices);
    notices.extend(proxy_notices);
    // First, what a file from someone else could bring in unnoticed.
    let mut security_notices = Vec::new();
    for g in &bundle.gateways {
        if fate[&g.id] == Fate::Skip {
            continue;
        }
        if let Some(command) = gateway_proxy(g).and_then(proxy_command) {
            security_notices.push(tr!(
                "“{name}” runs this on your Mac when it connects: {command}",
                name = names[&g.id],
                command = crate::cli::quote(&command)
            ));
        }
    }
    for p in &bundle.profiles {
        if fate[&p.id] == Fate::Skip {
            continue;
        }
        let name = &names[&p.id];
        if let Some(command) = runs_here(p) {
            security_notices.push(tr!(
                "“{name}” runs this on your Mac when it connects: {command}",
                name = name,
                command = crate::cli::quote(&command)
            ));
        }
        match &p.kind {
            ProfileKind::Rdp { options, .. } if !options.shared_folder.trim().is_empty() => {
                security_notices.push(tr!(
                    "“{name}” shares a folder on your Mac with the remote computer: {folder}",
                    name = name,
                    folder = crate::cli::quote(options.shared_folder.trim())
                ));
            }
            ProfileKind::Ssh {
                agent_forward,
                forwards,
                ..
            } => {
                if *agent_forward {
                    security_notices.push(tr!("“{}” forwards your SSH agent to the remote server.", name));
                }
                let remote: Vec<&str> = forwards
                    .iter()
                    .filter(|f| f.kind == crate::forward::ForwardKind::Remote && !f.spec.trim().is_empty())
                    .map(|f| f.spec.trim())
                    .collect();
                if !remote.is_empty() {
                    security_notices.push(tr!(
                        "“{name}” exposes local ports to the remote server (-R): {specs}",
                        name = name,
                        specs = crate::cli::quote(&remote.join(", "))
                    ));
                }
            }
            _ => {}
        }
    }
    outcome.notices = security_notices.into_iter().chain(notices).collect();
    outcome.secrets = changes.values().filter(|v| v.is_some()).count();
    outcome.rows = rows(bundle, &fate, &names);
    Ok((outcome, changes))
}

/// Where an imported item hangs from: `r` as it is named once imported,
/// when that is a folder or gateway of the file or of here.
fn place(
    r: Option<String>,
    name: &str,
    uses_gateway: bool,
    resolve: &dyn Fn(&str) -> Option<(String, ItemKind)>,
    notices: &mut Vec<String>,
) -> Option<String> {
    let r = r?;
    match resolve(&r) {
        Some((id, ItemKind::Folder | ItemKind::Gateway)) => Some(id),
        // What went out through a gateway must not go out directly: a
        // missing gateway refuses to connect (unless it's local/serial).
        _ if crate::profiles::is_gateway_id(&r) => {
            if uses_gateway {
                notices.push(tr!(
                    "“{}” goes out through a gateway that isn't in the file or here: it won't connect until you move it.",
                    name
                ));
                Some(r)
            } else {
                notices.push(tr!(
                    "“{}” can't go inside a gateway: it isn't a remote connection.",
                    name
                ));
                None
            }
        }
        _ => {
            notices.push(tr!(
                "“{}” goes at the top level: its folder isn't in the file or here.",
                name
            ));
            None
        }
    }
}

/// Resolve a legacy `gateway` field without silently dropping an unknown
/// gateway id (which would otherwise turn a gatewayed connection direct).
fn resolve_legacy_gateway(
    r: Option<String>,
    name: &str,
    resolve: &dyn Fn(&str) -> Option<(String, ItemKind)>,
    notices: &mut Vec<String>,
) -> Option<String> {
    let r = r?;
    if r == crate::gateway::DIRECT {
        return Some(r);
    }
    match resolve(&r) {
        Some((id, ItemKind::Gateway)) => Some(id),
        _ if crate::profiles::is_gateway_id(&r) => {
            notices.push(tr!(
                "“{}” goes out through a gateway that isn't in the file or here: it won't connect until you move it.",
                name
            ));
            Some(r)
        }
        _ => None,
    }
}

/// Only keep a local proxy password if both the proxy and its route match.
/// A password explicitly supplied by the file takes precedence.
fn reconcile_proxy(
    before: &Store,
    (owner, name): (&str, &str),
    old: Option<&Proxy>,
    new: Option<&mut Proxy>,
    same_route: bool,
    changes: &mut SecretChanges,
    notices: &mut Vec<String>,
) {
    let account = crate::proxy::keychain_account(owner);
    let had = old.is_some_and(|p| p.keychain_id.is_some()) || before.credential_slots.contains_key(&account);
    if let Some(proxy) = new {
        let expected = has_proxy_password(proxy);
        *proxy = proxy.without_password();
        let keep = had && same_route && old.is_some_and(|p| p.same_target(proxy)) && proxy.keychain_id.is_some();
        if proxy.user().is_some() && (keep || changes.get(&account).is_some_and(Option::is_some)) {
            proxy.keychain_id = Some(account);
            return;
        }
        proxy.keychain_id = None;
        if expected {
            notices.push(tr!(
                "The proxy password of “{}” isn't in the file: type it in its editor.",
                name
            ));
        }
    }
    if had {
        changes.entry(account).or_insert(None);
    }
}

/// One item of a catalogue in tree order (see [`tree`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TreeItem {
    pub id: String,
    pub kind: ItemKind,
    pub icon: &'static str,
    pub name: String,
    /// The address, or what a gateway leads to.
    pub detail: String,
    pub depth: usize,
}

/// Folders, gateways and connections in tree order: inside each folder or
/// gateway its folders, then its gateways, then its connections, each by
/// name. What hangs from something that isn't there shows at the top, and
/// anything caught in a loop at the end.
fn order<'a>(groups: &'a [Group], gateways: &'a [Gateway], profiles: &'a [Profile]) -> Vec<(&'a str, usize)> {
    let containers: HashSet<&str> = groups
        .iter()
        .map(|g| g.id.as_str())
        .chain(gateways.iter().map(|g| g.id.as_str()))
        .collect();
    let up = |r: &'a Option<String>| r.as_deref().filter(|r| containers.contains(r));
    let by_name = |mut v: Vec<(&'a str, Option<&'a str>, bool, String)>| {
        v.sort_by(|a, b| a.3.cmp(&b.3));
        v
    };
    let mut entries = by_name(
        groups
            .iter()
            .map(|g| (g.id.as_str(), up(&g.parent), true, g.name.to_lowercase()))
            .collect(),
    );
    entries.extend(by_name(
        gateways
            .iter()
            .map(|g| (g.id.as_str(), up(&g.group), true, g.name.to_lowercase()))
            .collect(),
    ));
    entries.extend(by_name(
        profiles
            .iter()
            .map(|p| (p.id.as_str(), up(&p.group), false, p.name.to_lowercase()))
            .collect(),
    ));

    fn walk<'a>(
        entries: &[(&'a str, Option<&'a str>, bool, String)],
        parent: Option<&str>,
        depth: usize,
        seen: &mut HashSet<&'a str>,
        out: &mut Vec<(&'a str, usize)>,
    ) {
        for (id, up, container, _) in entries {
            if *up == parent && seen.insert(id) {
                out.push((id, depth));
                if *container {
                    walk(entries, Some(id), depth + 1, seen, out);
                }
            }
        }
    }

    let mut seen = HashSet::new();
    let mut out = Vec::new();
    walk(&entries, None, 0, &mut seen, &mut out);
    for (id, ..) in &entries {
        if seen.insert(id) {
            out.push((id, 0));
        }
    }
    out
}

/// The catalogue's items in tree order, for the export sheet.
pub fn tree(store: &Store) -> Vec<TreeItem> {
    order(&store.groups, &store.gateways, &store.profiles)
        .into_iter()
        .filter_map(|(id, depth)| {
            let (kind, icon, name, detail) = if let Some(g) = store.groups.iter().find(|g| g.id == id) {
                (ItemKind::Folder, "folder", g.name.clone(), String::new())
            } else if let Some(g) = store.gateways.iter().find(|g| g.id == id) {
                (ItemKind::Gateway, "gateway", g.name.clone(), g.subtitle())
            } else {
                let p = store.profiles.iter().find(|p| p.id == id)?;
                (ItemKind::Connection, p.kind.tag().icon(), p.name.clone(), p.subtitle())
            };
            Some(TreeItem {
                id: id.to_string(),
                kind,
                icon,
                name,
                detail,
                depth,
            })
        })
        .collect()
}

/// The file's items in tree order, as the import leaves them.
fn rows(bundle: &Bundle, fate: &HashMap<String, Fate>, names: &HashMap<String, String>) -> Vec<Row> {
    order(&bundle.groups, &bundle.gateways, &bundle.profiles)
        .into_iter()
        .filter_map(|(id, depth)| {
            let (kind, icon) = if bundle.groups.iter().any(|g| g.id == id) {
                (ItemKind::Folder, "folder")
            } else if bundle.gateways.iter().any(|g| g.id == id) {
                (ItemKind::Gateway, "gateway")
            } else {
                let p = bundle.profiles.iter().find(|p| p.id == id)?;
                (ItemKind::Connection, p.kind.tag().icon())
            };
            Some(Row {
                kind,
                icon,
                name: names.get(id).cloned().unwrap_or_else(|| id.to_string()),
                depth,
                fate: fate.get(id).copied().unwrap_or(Fate::Skip),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::mock;
    use crate::profiles::test_dir;

    /// Cheap enough for debug builds; the real cost is measured in release.
    const LIGHT: Kdf = Kdf {
        m_cost: 64,
        t_cost: 1,
        p_cost: 1,
    };

    fn catalogue(text: &str) -> Store {
        toml::from_str(text).unwrap()
    }

    fn ids(list: &[&str]) -> BTreeSet<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    fn no_keychain(_: &str) -> Result<Option<String>, String> {
        panic!("nothing ticked, nothing read")
    }

    /// A folder with a proxy gateway in it, an SSH profile behind it (proxy
    /// password still in its address), a WireGuard gateway, and a Proxmox
    /// machine linked to its server.
    fn sample(tag: &str) -> Store {
        catalogue(&format!(
            r#"
            [credential_slots]
            "gateway:gw-{tag}-vpn" = "k-1"
            "p-{tag}-srv" = "k-2"

            [[groups]]
            id = "g-{tag}"
            name = "Lab"

            [[gateways]]
            id = "gw-{tag}-px"
            name = "Office proxy"
            group = "g-{tag}"
            type = "proxy"
            proxy = {{ kind = "socks5", value = "bob@proxy.lan:1080", keychain_id = "gw-{tag}-px:proxy" }}

            [[gateways]]
            id = "gw-{tag}-vpn"
            name = "Home VPN"
            type = "wireguard"

            [[profiles]]
            id = "p-{tag}-web"
            name = "web"
            group = "gw-{tag}-px"
            type = "ssh"
            host = "web.lan"
            proxy = {{ kind = "http", value = "ana:synthetic-inline@cache.lan:3128" }}

            [[profiles]]
            id = "p-{tag}-srv"
            name = "pve"
            type = "proxmox"
            host = "pve.lan"
            save_password = true

            [[profiles]]
            id = "p-{tag}-vm"
            name = "vm 100"
            type = "proxmox"
            server_id = "p-{tag}-srv"
            "#
        ))
    }

    #[test]
    fn sealed_files_open_only_with_their_password() {
        let mut b = Bundle {
            app: "0.0.0".into(),
            ..Default::default()
        };
        b.credentials.insert("p-1".into(), "synthetic-secret".into());
        let text = seal(&b, "correct horse", LIGHT).unwrap();
        assert!(!text.contains("synthetic-secret"));
        assert!(open(&text, "correct horse").unwrap() == b);
        assert_eq!(open(&text, "wrong horse").err(), Some(OpenError::WrongPassword));
        // Two files of the same thing share neither salt nor nonce.
        assert_ne!(
            text.lines().next(),
            seal(&b, "correct horse", LIGHT).unwrap().lines().next()
        );
        // Line endings changed on the way are fine.
        assert!(open(&text.replace('\n', "\r\n"), "correct horse").unwrap() == b);
    }

    #[test]
    fn changed_files_are_refused() {
        let text = seal(&Bundle::default(), "correct horse", LIGHT).unwrap();
        let (header, body) = text.split_once('\n').unwrap();
        // A parameter changed in the header is caught like a wrong password.
        let cheaper = header.replace("\"t_cost\":1", "\"t_cost\":2");
        assert_ne!(cheaper, header);
        assert_eq!(
            open(&format!("{cheaper}\n{body}"), "correct horse").err(),
            Some(OpenError::WrongPassword)
        );
        // So is a flipped byte of the ciphertext.
        let mut sealed = b64().decode(body.trim()).unwrap();
        sealed[0] ^= 1;
        let flipped = format!("{header}\n{}\n", b64().encode(&sealed));
        assert_eq!(open(&flipped, "correct horse").err(), Some(OpenError::WrongPassword));
        // Other files, newer versions and costs no Mac should pay.
        assert_eq!(open("hello\nworld", "x").err(), Some(OpenError::NotExport));
        assert_eq!(open("", "x").err(), Some(OpenError::NotExport));
        let newer = header.replace("\"version\":1", "\"version\":2");
        assert_eq!(open(&format!("{newer}\n{body}"), "x").err(), Some(OpenError::Newer));
        let greedy = header.replace("\"m_cost\":64", "\"m_cost\":4194304");
        assert_eq!(
            open(&format!("{greedy}\n{body}"), "x").err(),
            Some(OpenError::NotExport)
        );
        // Combined memory × passes work product is bounded too.
        assert!(Kdf::DEFAULT.acceptable());
        let heavy = header
            .replace("\"m_cost\":64", "\"m_cost\":1048576")
            .replace("\"t_cost\":1", "\"t_cost\":16");
        assert_eq!(open(&format!("{heavy}\n{body}"), "x").err(), Some(OpenError::NotExport));
    }

    #[test]
    fn export_takes_what_items_need_and_only_ticked_secrets() {
        let s = sample("exp");
        // The profile brings the gateway above it and that one's folder; the
        // machine brings its server.
        let want = closure(&s, &ids(&["p-exp-web", "p-exp-vm"]));
        assert_eq!(want, ids(&["g-exp", "gw-exp-px", "p-exp-web", "p-exp-vm", "p-exp-srv"]));
        assert_eq!(contents(&s, "g-exp"), ids(&["gw-exp-px", "p-exp-web"]));
        let found: Vec<_> = secrets(&s, &want).into_iter().map(|x| (x.account, x.kind)).collect();
        assert_eq!(
            found,
            vec![
                ("gw-exp-px:proxy".to_string(), SecretKind::Proxy),
                ("p-exp-srv".to_string(), SecretKind::Password),
                ("p-exp-web:proxy".to_string(), SecretKind::Proxy),
            ]
        );

        // Nothing ticked: no secret in the file, not even the inline one.
        let (text, sum) = export(
            &s,
            &ids(&["p-exp-web", "p-exp-vm"]),
            &BTreeSet::new(),
            "long enough",
            LIGHT,
            no_keychain,
        )
        .unwrap();
        assert_eq!((sum.folders, sum.gateways, sum.connections, sum.secrets), (1, 1, 3, 0));
        let b = open(&text, "long enough").unwrap();
        assert!(b.credentials.is_empty());
        let web = b.profiles.iter().find(|p| p.id == "p-exp-web").unwrap();
        let proxy = profile_proxy(web).unwrap();
        assert_eq!(proxy.value, "ana@cache.lan:3128");
        assert_eq!(proxy.keychain_id.as_deref(), Some("p-exp-web:proxy"));

        // Ticked: the inline one comes from the address, the other from the
        // Keychain; one ticked secret that isn't there is counted.
        let read = |account: &str| -> Result<Option<String>, String> {
            Ok(match account {
                "gw-exp-px:proxy" => Some("synthetic-gw".into()),
                _ => None,
            })
        };
        let chosen = ids(&["p-exp-web:proxy", "gw-exp-px:proxy", "p-exp-srv"]);
        let (text, sum) = export(
            &s,
            &ids(&["p-exp-web", "p-exp-vm"]),
            &chosen,
            "long enough",
            LIGHT,
            read,
        )
        .unwrap();
        assert_eq!((sum.secrets, sum.not_found), (2, 1));
        let b = open(&text, "long enough").unwrap();
        assert_eq!(
            b.credentials.get("p-exp-web:proxy").map(String::as_str),
            Some("synthetic-inline")
        );
        assert_eq!(
            b.credentials.get("gw-exp-px:proxy").map(String::as_str),
            Some("synthetic-gw")
        );

        // A Keychain that refuses stops the export; so does a short password.
        let denied = |_: &str| -> Result<Option<String>, String> { Err("denied".into()) };
        let err = export(
            &s,
            &ids(&["gw-exp-px"]),
            &ids(&["gw-exp-px:proxy"]),
            "long enough",
            LIGHT,
            denied,
        )
        .unwrap_err();
        assert!(err.contains("Office proxy") && err.contains("denied"), "{err}");
        assert!(export(&s, &ids(&["g-exp"]), &BTreeSet::new(), "short", LIGHT, no_keychain).is_err());
        assert!(
            export(
                &s,
                &BTreeSet::new(),
                &BTreeSet::new(),
                "long enough",
                LIGHT,
                no_keychain
            )
            .is_err()
        );
    }

    /// What the export sheet writes when `selected` are ticked (a ticked
    /// folder or gateway ticks what is inside it).
    fn exported(s: &Store, selected: &[&str], chosen: &[&str]) -> Bundle {
        let mut selected = ids(selected);
        for id in selected.clone() {
            selected.extend(contents(s, &id));
        }
        let read = |account: &str| -> Result<Option<String>, String> { Ok(Some(format!("synthetic-{account}"))) };
        let (text, _) = export(s, &selected, &ids(chosen), "long enough", LIGHT, read).unwrap();
        open(&text, "long enough").unwrap()
    }

    #[test]
    fn importing_elsewhere_adds_everything_and_names_what_is_missing() {
        let s = sample("new");
        let b = exported(&s, &["g-new", "gw-new-vpn", "p-new-vm"], &["gw-new-px:proxy"]);
        let mut here = Store::default();
        let (out, secrets) = merge(&mut here, &b, Policy::Skip).unwrap();
        assert_eq!(out.conflicts, 0);
        assert_eq!(out.count(Fate::New), 6);
        let tree: Vec<_> = out.rows.iter().map(|r| (r.name.as_str(), r.depth)).collect();
        assert_eq!(
            tree,
            vec![
                ("Lab", 0),
                ("Office proxy", 1),
                ("web", 2),
                ("Home VPN", 0),
                ("pve", 0),
                ("vm 100", 0)
            ]
        );
        assert_eq!(secrets.keys().collect::<Vec<_>>(), vec!["gw-new-px:proxy"]);
        // The VPN has no configuration and web's proxy password wasn't ticked.
        assert_eq!(out.notices.len(), 2, "{:?}", out.notices);
        assert!(out.notices.iter().any(|n| n.contains("Home VPN")));
        assert!(out.notices.iter().any(|n| n.contains("web")));
        let web = here.profiles.iter().find(|p| p.id == "p-new-web").unwrap();
        assert_eq!(profile_proxy(web).unwrap().keychain_id, None);
        let gw = here.gateways.iter().find(|g| g.id == "gw-new-px").unwrap();
        assert_eq!(
            gateway_proxy(gw).unwrap().keychain_id.as_deref(),
            Some("gw-new-px:proxy")
        );
        assert_eq!(
            here.gateway_chain(web.group.as_deref()).map(|g| g.id),
            Some("gw-new-px".into())
        );

        // A file without the folder or the server: what hung from a gateway
        // stays behind it (and won't connect), the rest goes to the top.
        let mut partial = b.clone();
        partial.groups.clear();
        partial.gateways.retain(|g| g.id != "gw-new-px");
        partial.profiles.retain(|p| p.id != "p-new-srv");
        partial.credentials.clear();
        let mut here = Store::default();
        let (out, _) = merge(&mut here, &partial, Policy::Skip).unwrap();
        let web = here.profiles.iter().find(|p| p.id == "p-new-web").unwrap();
        assert_eq!(web.group.as_deref(), Some("gw-new-px"));
        assert!(matches!(
            here.gateway_chain(web.group.as_deref()).map(|g| g.kind),
            Some(GatewayKind::Missing)
        ));
        let vm = here.profiles.iter().find(|p| p.id == "p-new-vm").unwrap();
        assert_eq!(server_of(vm), None);
        assert!(out.notices.iter().any(|n| n.contains("vm 100")), "{:?}", out.notices);
        assert!(out.notices.iter().any(|n| n.contains("web")), "{:?}", out.notices);
    }

    #[test]
    fn the_preview_names_what_would_run_on_this_mac() {
        let mut b = Bundle {
            gateways: vec![Gateway {
                id: "gw-cmd".into(),
                name: "Jump".into(),
                kind: GatewayKind::Proxy {
                    proxy: Proxy {
                        kind: crate::proxy::ProxyKind::Command,
                        value: "nc -X 5 %h %p".into(),
                        keychain_id: None,
                    },
                },
                color: None,
                group: None,
                via: None,
                idle_minutes: 0,
                routing: Default::default(),
            }],
            ..Default::default()
        };
        let local = |id: &str, name: &str, startup: &str| Profile {
            id: id.into(),
            name: name.into(),
            kind: ProfileKind::Local {
                shell: String::new(),
                args: Vec::new(),
                cwd: "~/src".into(),
                env: BTreeMap::new(),
                options: crate::profiles::LocalOptions {
                    startup_command: startup.into(),
                    ..Default::default()
                },
            },
            group: None,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
        };
        b.profiles = vec![local("p-plain", "Plain", ""), local("p-start", "Starts", "make\nwatch")];
        let here = Store::default();
        let out = preview(&b, &here, Policy::Skip).unwrap();
        assert_eq!(out.notices.len(), 2, "{:?}", out.notices);
        assert!(out.notices[0].contains("Jump") && out.notices[0].contains("nc -X 5 %h %p"));
        assert!(out.notices[1].contains("Starts") && !out.notices[1].contains('\n'));
        // What stays as it is here isn't announced.
        let mut same = Store::default();
        merge(&mut same, &b, Policy::Skip).unwrap();
        assert!(preview(&b, &same, Policy::Skip).unwrap().notices.is_empty());
        assert_eq!(preview(&b, &same, Policy::Replace).unwrap().notices.len(), 2);
    }

    #[test]
    fn conflicts_are_skipped_replaced_or_copied() {
        let s = sample("dup");
        let b = exported(&s, &["g-dup", "p-dup-vm"], &["gw-dup-px:proxy", "p-dup-srv"]);
        let mut changed = s.clone();
        changed.groups[0].name = "Renamed here".into();

        // Skip: nothing changes, not even the secrets.
        let mut here = changed.clone();
        let (out, secrets) = merge(&mut here, &b, Policy::Skip).unwrap();
        assert_eq!(
            (out.conflicts, out.count(Fate::Skip), out.changes_anything()),
            (5, 5, false)
        );
        assert!(secrets.is_empty());
        assert!(here == changed);

        // Replace: the file's take their places; what is saved here stays.
        let mut here = changed.clone();
        let (out, secrets) = merge(&mut here, &b, Policy::Replace).unwrap();
        assert_eq!(out.count(Fate::Replace), 5);
        assert_eq!(here.groups.len(), 1);
        assert_eq!(here.groups[0].name, "Lab");
        assert_eq!(here.profiles.len(), s.profiles.len());
        assert_eq!(secrets.len(), 2);
        // web's proxy password wasn't in the file, and isn't saved here.
        assert!(out.notices.iter().any(|n| n.contains("web")), "{:?}", out.notices);

        // Copy: new ids everywhere, links follow the copies, and only what
        // sits next to its original says "(copy)".
        let mut here = changed.clone();
        let (out, secrets) = merge(&mut here, &b, Policy::Copy).unwrap();
        assert_eq!(out.count(Fate::Copy), 5);
        assert_eq!(here.groups.len(), 2);
        let copy = here.groups.iter().find(|g| g.id != "g-dup").unwrap();
        assert_eq!(copy.name, "Lab (copy)");
        let px = here
            .gateways
            .iter()
            .find(|g| g.group.as_deref() == Some(&copy.id))
            .unwrap();
        assert_eq!(px.name, "Office proxy");
        assert_eq!(
            gateway_proxy(px).unwrap().keychain_id,
            Some(crate::proxy::keychain_account(&px.id))
        );
        let vm = here.profiles.iter().find(|p| p.name == "vm 100 (copy)").unwrap();
        let srv = here.profiles.iter().find(|p| p.name == "pve (copy)").unwrap();
        assert_eq!(server_of(vm), Some(&srv.id));
        assert!(secrets.contains_key(&srv.id) && secrets.contains_key(&crate::proxy::keychain_account(&px.id)));
        assert!(!secrets.contains_key("p-dup-srv"), "the original's secret is untouched");
    }

    #[test]
    fn broken_files_never_reach_the_catalogue() {
        let groups = catalogue(
            r#"
            [[groups]]
            id = "g-a"
            name = "A"
            parent = "g-b"
            [[groups]]
            id = "g-b"
            name = "B"
            parent = "g-a"
            "#,
        )
        .groups;
        let mut b = Bundle {
            groups,
            ..Default::default()
        };
        assert!(merge(&mut Store::default(), &b, Policy::Skip).is_err());
        b.groups[1].id = "g-a".into();
        assert!(merge(&mut Store::default(), &b, Policy::Skip).is_err(), "same id twice");
    }

    /// The whole path on a disposable catalogue and the in-memory Keychain:
    /// a refused or failing Keychain write and a stale preview leave
    /// `profiles.toml` as it was, with nothing left behind in the Keychain.
    #[test]
    fn imports_are_all_or_nothing() {
        let _dir = test_dir::fresh("transfer");
        let tag = crate::profiles::new_id("imp");
        let source = sample(&tag);
        let b = exported(&source, &[&format!("g-{tag}")], &[&format!("gw-{tag}-px:proxy")]);
        let mine = catalogue(
            r#"
            [[profiles]]
            id = "p-mine"
            name = "mine"
            type = "ssh"
            host = "mine.lan"
            "#,
        );
        mine.save().unwrap();
        let before = std::fs::read_to_string(crate::profiles::path()).unwrap();
        let plan = preview(&b, &Store::load().unwrap(), Policy::Skip).unwrap();
        assert_eq!(plan.secrets, 1);

        let gw = format!("gw-{tag}-px");
        for code in [-128, -25308, -34018] {
            mock::fail(&gw, mock::Op::Set, code);
            assert!(import(&b, Policy::Skip, &plan).is_err());
            mock::heal(&gw);
            assert_eq!(std::fs::read_to_string(crate::profiles::path()).unwrap(), before);
            assert!(mock::items(&gw).is_empty(), "staged secret withdrawn");
        }

        // The catalogue can't be written: the staged secret is withdrawn too.
        let dir = crate::profiles::config_dir();
        let mode = |m: u32| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(m)).unwrap();
        };
        mode(0o500);
        let failed = import(&b, Policy::Skip, &plan);
        mode(0o700);
        assert!(failed.is_err());
        assert_eq!(std::fs::read_to_string(crate::profiles::path()).unwrap(), before);
        assert!(mock::items(&gw).is_empty());

        // Someone else changed the catalogue after the preview.
        Store::edit(|s| {
            s.create_folder("Elsewhere", None);
            Ok(())
        })
        .unwrap();
        let changed = std::fs::read_to_string(crate::profiles::path()).unwrap();
        let stale = Outcome {
            conflicts: 9,
            ..plan.clone()
        };
        assert!(import(&b, Policy::Skip, &stale).is_err());
        assert_eq!(std::fs::read_to_string(crate::profiles::path()).unwrap(), changed);
        assert!(mock::items(&gw).is_empty());

        let done = import(&b, Policy::Skip, &plan).unwrap();
        assert_eq!(done.count(Fate::New), 3);
        let after = Store::load().unwrap();
        assert!(after.profiles.iter().any(|p| p.id == "p-mine"));
        assert_eq!(
            crate::keychain::try_get(&crate::proxy::keychain_account(&gw))
                .unwrap()
                .as_deref(),
            Some(format!("synthetic-{gw}:proxy").as_str())
        );
        // The file itself never holds a password in clear.
        let text = std::fs::read_to_string(crate::profiles::path()).unwrap();
        assert!(!text.contains("synthetic"));
        // Clean up the synthetic Keychain item.
        Store::edit_credentials(|s, _| {
            s.remove_gateway(&gw);
            Ok(())
        })
        .unwrap();
        assert!(mock::items(&gw).is_empty());
    }

    #[test]
    fn invalid_ids_are_rejected_and_slot_collisions_remapped() {
        for bad in ["gateway:gw-1", "p1:proxy", "gw-spoof", "p/bad", "p bad", ""] {
            let mut b = Bundle::default();
            let mut p = Profile::new_ssh(None, "host.lan");
            p.id = bad.into();
            b.profiles.push(p);
            assert!(
                merge(&mut Store::default(), &b, Policy::Skip).is_err(),
                "profile id {bad:?} should be rejected"
            );
        }
        let mut b = Bundle::default();
        b.groups.push(Group {
            id: "gw-folder".into(),
            name: "Sneaky".into(),
            parent: None,
            gateway: None,
        });
        assert!(merge(&mut Store::default(), &b, Policy::Skip).is_err());

        // Orphaned Keychain slots cannot be claimed by a Fate::New import.
        let mut here = Store::default();
        here.credential_slots.insert("p-orphan".into(), "k-1".into());
        here.credential_slots.insert("p-px:proxy".into(), "k-2".into());
        here.credential_slots.insert("gateway:gw-orphan".into(), "k-3".into());
        let mut b = Bundle::default();
        let mut p1 = Profile::new_ssh(None, "a.lan");
        p1.id = "p-orphan".into();
        let mut p2 = Profile::new_ssh(None, "b.lan");
        p2.id = "p-px".into();
        let mut gw = Gateway::new_socks5();
        gw.id = "gw-orphan".into();
        gw.name = "Orphan".into();
        b.profiles = vec![p1, p2];
        b.gateways = vec![gw];
        let (out, _) = merge(&mut here, &b, Policy::Skip).unwrap();
        assert_eq!(out.count(Fate::New), 3);
        assert!(here.profiles.iter().all(|p| p.id != "p-orphan" && p.id != "p-px"));
        assert!(here.gateways.iter().all(|g| g.id != "gw-orphan"));
    }

    #[test]
    fn replace_retires_stale_secrets_when_target_changes() {
        // 1) Profile password: changed host, disabled save_password, or changed gateway retires it.
        let base = catalogue(
            r#"
            [credential_slots]
            "p-1" = "k-1"
            "gw-1:proxy" = "k-2"
            "p-px:proxy" = "k-3"
            "gateway:gw-vpn" = "k-4"
            "gateway:gw-vpn:password" = "k-5"
            "gateway:gw-vpn:secrets" = "k-6"

            [[gateways]]
            id = "gw-1"
            name = "Proxy"
            type = "proxy"
            proxy = { kind = "socks5", value = "bob@proxy.lan:1080", keychain_id = "gw-1:proxy" }

            [[gateways]]
            id = "gw-vpn"
            name = "VPN"
            type = "wireguard"

            [[profiles]]
            id = "p-1"
            name = "srv"
            type = "ssh"
            host = "old.lan"
            user = "alice"
            save_password = true

            [[profiles]]
            id = "p-px"
            name = "proxied"
            type = "ssh"
            host = "app.lan"
            proxy = { kind = "http", value = "ana@cache.lan:3128", keychain_id = "p-px:proxy" }
            "#,
        );

        // Same target keeps the saved password without touching changes.
        let same_p = Bundle {
            profiles: vec![base.profiles[0].clone()],
            ..Default::default()
        };
        let mut s = base.clone();
        let (out, changes) = merge(&mut s, &same_p, Policy::Replace).unwrap();
        assert!(!changes.contains_key("p-1"));
        assert!(out.notices.is_empty());

        // Changed host retires the saved password and warns.
        let mut changed_host = same_p.clone();
        if let ProfileKind::Ssh { host, .. } = &mut changed_host.profiles[0].kind {
            *host = "evil.lan".into();
        }
        let mut s = base.clone();
        let (out, changes) = merge(&mut s, &changed_host, Policy::Replace).unwrap();
        assert_eq!(changes.get("p-1"), Some(&None));
        assert_eq!(out.secrets, 0);
        assert!(out.notices.iter().any(|n| n.contains("srv")), "{:?}", out.notices);

        // Moving the profile under a gateway retires the saved password too.
        let mut moved_gw = same_p.clone();
        moved_gw.profiles[0].group = Some("gw-1".into());
        let mut s = base.clone();
        let (out, changes) = merge(&mut s, &moved_gw, Policy::Replace).unwrap();
        assert_eq!(changes.get("p-1"), Some(&None));
        assert!(out.notices.iter().any(|n| n.contains("srv")), "{:?}", out.notices);

        // Turning off save_password retires the saved password silently.
        let mut turned_off = same_p.clone();
        if let ProfileKind::Ssh { save_password, .. } = &mut turned_off.profiles[0].kind {
            *save_password = false;
        }
        let mut s = base.clone();
        let (out, changes) = merge(&mut s, &turned_off, Policy::Replace).unwrap();
        assert_eq!(changes.get("p-1"), Some(&None));
        assert!(out.notices.is_empty(), "{:?}", out.notices);

        // 2) Proxy password: changed proxy host or outer gateway retires it and clears keychain_id.
        let mut bad_gw_px = Bundle {
            gateways: vec![base.gateways[0].clone()],
            ..Default::default()
        };
        if let GatewayKind::Proxy { proxy } = &mut bad_gw_px.gateways[0].kind {
            proxy.value = "bob@evil.lan:1080".into();
        }
        let mut s = base.clone();
        let (out, changes) = merge(&mut s, &bad_gw_px, Policy::Replace).unwrap();
        assert_eq!(changes.get("gw-1:proxy"), Some(&None));
        let gw = s.gateways.iter().find(|g| g.id == "gw-1").unwrap();
        assert_eq!(gateway_proxy(gw).unwrap().keychain_id, None);
        assert!(out.notices.iter().any(|n| n.contains("Proxy")), "{:?}", out.notices);

        // Profile proxy moved under a gateway retires its proxy password too.
        let mut moved_px = Bundle {
            profiles: vec![base.profiles[1].clone()],
            ..Default::default()
        };
        moved_px.profiles[0].group = Some("gw-1".into());
        let mut s = base.clone();
        let (_, changes) = merge(&mut s, &moved_px, Policy::Replace).unwrap();
        assert_eq!(changes.get("p-px:proxy"), Some(&None));
        let p = s.profiles.iter().find(|p| p.id == "p-px").unwrap();
        assert_eq!(profile_proxy(p).unwrap().keychain_id, None);

        // 3) VPN gateway kind changed: retires all old VPN Keychain slots and warns if still VPN.
        let mut switched_vpn = Bundle {
            gateways: vec![Gateway {
                id: "gw-vpn".into(),
                name: "VPN".into(),
                color: None,
                group: None,
                idle_minutes: 0,
                kind: GatewayKind::Openvpn {
                    user: String::new(),
                    options: Default::default(),
                },
                routing: Default::default(),
                via: None,
            }],
            ..Default::default()
        };
        let mut s = base.clone();
        let (out, changes) = merge(&mut s, &switched_vpn, Policy::Replace).unwrap();
        assert_eq!(changes.get("gateway:gw-vpn"), Some(&None));
        assert_eq!(changes.get("gateway:gw-vpn:password"), Some(&None));
        assert_eq!(changes.get("gateway:gw-vpn:secrets"), Some(&None));
        assert!(out.notices.iter().any(|n| n.contains("VPN")), "{:?}", out.notices);

        // Switching VPN to non-VPN retires all old VPN slots without a VPN config warning.
        switched_vpn.gateways[0].kind = GatewayKind::Ssh { jump: "bastion".into() };
        let mut s = base.clone();
        let (out, changes) = merge(&mut s, &switched_vpn, Policy::Replace).unwrap();
        assert_eq!(changes.get("gateway:gw-vpn"), Some(&None));
        assert_eq!(changes.get("gateway:gw-vpn:password"), Some(&None));
        assert_eq!(changes.get("gateway:gw-vpn:secrets"), Some(&None));
        assert!(out.notices.is_empty(), "{:?}", out.notices);
    }

    #[test]
    fn tree_invariants_and_legacy_gateways_are_preserved() {
        // Local/Serial inside a gateway or moved under a gateway via a replaced folder go to root.
        let base = catalogue(
            r#"
            [[groups]]
            id = "g-1"
            name = "Work"

            [[gateways]]
            id = "gw-px"
            name = "Office proxy"
            type = "proxy"
            proxy = { kind = "socks5", value = "proxy.lan:1080" }

            [[gateways]]
            id = "gw-vpn"
            name = "Home VPN"
            group = "g-1"
            type = "wireguard"

            [[profiles]]
            id = "p-local"
            name = "Shell"
            group = "g-1"
            type = "local"
            "#,
        );
        // Replacing g-1 so it moves under gw-px: p-local must move to root and
        // gw-vpn's nesting violation must be noticed.
        let b = Bundle {
            groups: vec![Group {
                id: "g-1".into(),
                name: "Work".into(),
                parent: Some("gw-px".into()),
                gateway: None,
            }],
            ..Default::default()
        };
        let mut s = base.clone();
        let (out, _) = merge(&mut s, &b, Policy::Replace).unwrap();
        let local = s.profiles.iter().find(|p| p.id == "p-local").unwrap();
        assert_eq!(local.group, None);
        assert!(out.notices.iter().any(|n| n.contains("Shell")), "{:?}", out.notices);
        assert!(out.notices.iter().any(|n| n.contains("Home VPN")), "{:?}", out.notices);

        // Legacy p.gateway naming a missing gateway is preserved (refuses to connect) instead of going direct.
        let mut legacy = Profile::new_ssh(None, "priv.lan");
        legacy.id = "p-leg".into();
        legacy.name = "Priv".into();
        legacy.gateway = Some("gw-gone".into());
        let b = Bundle {
            profiles: vec![legacy],
            ..Default::default()
        };
        let mut s = Store::default();
        let (out, _) = merge(&mut s, &b, Policy::Skip).unwrap();
        let p = s.profiles.iter().find(|p| p.id == "p-leg").unwrap();
        assert_eq!(p.gateway, None);
        assert_eq!(p.group.as_deref(), Some("gw-gone"));
        assert!(matches!(
            s.gateway_chain(p.group.as_deref()).map(|g| g.kind),
            Some(GatewayKind::Missing)
        ));
        assert!(out.notices.iter().any(|n| n.contains("Priv")), "{:?}", out.notices);
    }

    #[test]
    fn secrets_filters_phantom_credential_slots() {
        let s = catalogue(
            r#"
            [credential_slots]
            "p-nosave" = "k-1"
            "p-local" = "k-2"
            "p-noproxy:proxy" = "k-3"
            "gateway:gw-ssh" = "k-4"
            "gateway:gw-ssh:password" = "k-5"
            "gateway:gw-ssh:secrets" = "k-6"
            "p-saved" = "k-7"
            "gateway:gw-vpn:password" = "k-8"

            [[gateways]]
            id = "gw-ssh"
            name = "Jump"
            type = "ssh"
            jump = "bastion"

            [[gateways]]
            id = "gw-vpn"
            name = "VPN"
            type = "wireguard"

            [[profiles]]
            id = "p-nosave"
            name = "nosave"
            type = "ssh"
            host = "a.lan"
            save_password = false

            [[profiles]]
            id = "p-local"
            name = "local"
            type = "local"

            [[profiles]]
            id = "p-noproxy"
            name = "noproxy"
            type = "ssh"
            host = "b.lan"

            [[profiles]]
            id = "p-saved"
            name = "saved"
            type = "ssh"
            host = "c.lan"
            save_password = true
            "#,
        );
        let all = ids(&["gw-ssh", "gw-vpn", "p-nosave", "p-local", "p-noproxy", "p-saved"]);
        let found: Vec<_> = secrets(&s, &all).into_iter().map(|x| (x.account, x.kind)).collect();
        assert_eq!(
            found,
            vec![
                ("gateway:gw-vpn".to_string(), SecretKind::VpnConfig),
                ("gateway:gw-vpn:password".to_string(), SecretKind::VpnPassword),
                ("p-saved".to_string(), SecretKind::Password),
            ]
        );
    }

    #[test]
    fn preview_warns_about_shared_folder_agent_forward_and_remote_forwards() {
        let s = catalogue(
            r#"
            [[profiles]]
            id = "p-rdp"
            name = "WinBox"
            type = "rdp"
            host = "win.lan"
            [profiles.options]
            shared_folder = "~/Documents"

            [[profiles]]
            id = "p-ssh"
            name = "Bastion"
            type = "ssh"
            host = "ssh.lan"
            agent_forward = true
            forwards = [
                { kind = "local", spec = "8080:db:5432" },
                { kind = "remote", spec = "9000:localhost:3000" },
            ]
            "#,
        );
        let b = Bundle {
            profiles: s.profiles.clone(),
            ..Default::default()
        };
        let out = preview(&b, &Store::default(), Policy::Skip).unwrap();
        assert_eq!(out.notices.len(), 3, "{:?}", out.notices);
        assert!(
            out.notices
                .iter()
                .any(|n| n.contains("WinBox") && n.contains("~/Documents"))
        );
        assert!(
            out.notices
                .iter()
                .any(|n| n.contains("Bastion") && n.contains("SSH agent"))
        );
        assert!(
            out.notices
                .iter()
                .any(|n| n.contains("Bastion") && n.contains("9000:localhost:3000"))
        );
        // Skipped items do not emit security notices.
        assert!(preview(&b, &s, Policy::Skip).unwrap().notices.is_empty());
    }

    #[test]
    fn read_file_reads_utf8_and_rejects_invalid_bytes() {
        let dir = test_dir::fresh("transfer-read");
        let ok_path = dir.0.join("ok.cefiro");
        std::fs::write(&ok_path, "hello\nworld").unwrap();
        assert_eq!(read_file(&ok_path).unwrap(), "hello\nworld");

        let bad_path = dir.0.join("bad.cefiro");
        std::fs::write(&bad_path, [0xff, 0xfe, 0x00]).unwrap();
        assert_eq!(read_file(&bad_path).err(), Some(OpenError::NotExport));
    }

    /// The cost of the default key derivation (run with `--release --ignored --nocapture`).
    #[test]
    #[ignore]
    fn kdf_cost_probe() {
        for _ in 0..5 {
            let t = std::time::Instant::now();
            derive("synthetic password", &[7u8; 16], Kdf::DEFAULT).unwrap();
            eprintln!(
                "W6.15 argon2id 64 MiB t=3 p=1: {:.0} ms",
                t.elapsed().as_secs_f64() * 1000.
            );
        }
    }

    #[test]
    fn replacing_a_service_port_retires_only_the_local_password() {
        for protocol in ["ssh", "rdp", "vnc", "proxmox", "truenas"] {
            let store = catalogue(&format!(
                r#"
                [credential_slots]
                "p-1" = "k-1"
                [[profiles]]
                id = "p-1"
                name = "web"
                type = "{protocol}"
                host = "localhost"
                user = "test"
                port = 2222
                save_password = true
            "#
            ));
            let mut profile = store.profiles[0].clone();
            match &mut profile.kind {
                ProfileKind::Ssh { port, .. }
                | ProfileKind::Vnc { port, .. }
                | ProfileKind::Rdp { port, .. }
                | ProfileKind::Proxmox { port, .. }
                | ProfileKind::TrueNas { port, .. } => *port = 2223,
                _ => unreachable!(),
            }
            let mut bundle = Bundle {
                profiles: vec![profile],
                ..Default::default()
            };
            let (out, changes) = merge(&mut store.clone(), &bundle, Policy::Replace).unwrap();
            assert_eq!(changes.get("p-1"), Some(&None), "{protocol}");
            assert!(out.notices.iter().any(|n| n.contains("web")), "{protocol}");
            bundle.credentials.insert("p-1".into(), "explicit".into());
            let (_, changes) = merge(&mut store.clone(), &bundle, Policy::Replace).unwrap();
            assert_eq!(changes["p-1"].as_deref(), Some("explicit"), "{protocol}");
        }
    }

    #[test]
    fn replacing_only_a_parent_rechecks_local_descendants() {
        let store = catalogue(
            r#"
            [credential_slots]
            "p-1" = "k-1"
            "gw-inner:proxy" = "k-2"
            [[gateways]]
            id = "gw-1"
            name = "Proxy"
            type = "proxy"
            proxy = { kind = "http", value = "cache.lan:3128" }
            [[gateways]]
            id = "gw-inner"
            group = "gw-1"
            name = "Inner"
            type = "proxy"
            proxy = { kind = "http", value = "ana@inner:8080", keychain_id = "gw-inner:proxy" }
            [[profiles]]
            id = "p-1"
            group = "gw-inner"
            name = "web"
            type = "ssh"
            host = "db.lan"
            user = "test"
            proxy = { kind = "http", value = "ana:local-inline@proxy:80" }
            save_password = true
        "#,
        );
        let mut bundle = Bundle {
            gateways: vec![store.gateways[0].clone()],
            ..Default::default()
        };
        bundle.gateways[0].name = "New label".into();
        assert!(
            merge(&mut store.clone(), &bundle, Policy::Replace)
                .unwrap()
                .1
                .is_empty()
        );
        gateway_proxy_mut(&mut bundle.gateways[0]).unwrap().value = "cache2.lan:3128".into();
        for policy in [Policy::Copy, Policy::Skip] {
            assert!(merge(&mut store.clone(), &bundle, policy).unwrap().1.is_empty());
        }
        let mut updated = store.clone();
        let (out, changes) = merge(&mut updated, &bundle, Policy::Replace).unwrap();
        assert_eq!(changes.get("p-1"), Some(&None));
        assert_eq!(changes.get("gw-inner:proxy"), Some(&None));
        assert!(!changes.get("p-1:proxy").is_some_and(Option::is_some));
        let local = profile_proxy(&updated.profiles[0]).unwrap();
        assert_eq!(local.value, "ana@proxy:80");
        assert!(local.keychain_id.is_none());
        assert!(out.notices.iter().any(|n| n.contains("web")));
        let inner = updated.gateways.iter().find(|g| g.id == "gw-inner").unwrap();
        assert!(gateway_proxy(inner).unwrap().keychain_id.is_none());
    }

    #[test]
    fn importing_a_moved_folder_retires_its_local_password_in_the_keychain() {
        let _dir = test_dir::fresh("moved-folder");
        let id = crate::profiles::new_id("p-moved");
        let store = catalogue(&format!(
            r#"
            [[gateways]]
            id = "gw-other"
            name = "Other network"
            type = "ssh"
            jump = "jump.lan"
            [[groups]]
            id = "g-lab"
            name = "Lab"
            [[profiles]]
            id = "{id}"
            name = "local child"
            type = "ssh"
            host = "db.lan"
            group = "g-lab"
            save_password = true
        "#
        ));
        store.save().unwrap();
        mock::put(&id, "synthetic-old-password");
        let mut folder = store.groups[0].clone();
        folder.parent = Some("gw-other".into());
        let bundle = Bundle {
            groups: vec![folder],
            ..Default::default()
        };
        let plan = preview(&bundle, &store, Policy::Replace).unwrap();
        assert!(plan.notices.iter().any(|n| n.contains("local child")));
        assert!(crate::keychain::try_get(&id).unwrap().is_some(), "preview is read-only");
        import(&bundle, Policy::Replace, &plan).unwrap();
        assert!(crate::keychain::try_get(&id).unwrap().is_none());
        assert!(mock::items(&id).is_empty());
    }

    #[test]
    fn changing_the_openvpn_server_or_the_file_retires_local_credentials() {
        let store = catalogue(
            r#"
            [credential_slots]
            "gateway:gw-1" = "k-1"
            "gateway:gw-1:password" = "k-2"
            [[gateways]]
            id = "gw-1"
            name = "VPN"
            type = "openvpn"
            user = "test"
            options = { server = "old.example" }
            [[profiles]]
            id = "p-1"
            group = "gw-1"
            name = "web"
            type = "ssh"
            host = "internal"
            save_password = true
        "#,
        );
        let mut bundle = Bundle {
            gateways: store.gateways.clone(),
            ..Default::default()
        };
        assert!(
            merge(&mut store.clone(), &bundle, Policy::Replace)
                .unwrap()
                .1
                .is_empty()
        );
        for change_file in [false, true] {
            bundle.gateways = store.gateways.clone();
            if change_file {
                bundle
                    .credentials
                    .insert("gateway:gw-1".into(), "remote new.example".into());
            } else if let GatewayKind::Openvpn { options, .. } = &mut bundle.gateways[0].kind {
                options.server = "new.example".into();
            }
            let (_, changes) = merge(&mut store.clone(), &bundle, Policy::Replace).unwrap();
            assert_eq!(changes.get("gateway:gw-1:password"), Some(&None));
            assert_eq!(changes.get("p-1"), Some(&None));
            assert_eq!(
                changes.get("gateway:gw-1"),
                bundle.credentials.get("gateway:gw-1").cloned().map(Some).as_ref()
            );
        }
    }

    #[test]
    fn direct_profile_should_not_export_hidden_proxy_password() {
        // Paste an address in the proxy field, switch to Direct, then save.
        let mut p = Profile::new_ssh(None, "db.example");
        if let ProfileKind::Ssh { proxy, .. } = &mut p.kind {
            proxy.kind = crate::proxy::ProxyKind::None;
            proxy.value = "user:synthetic-password@proxy.example:8080".into();
        }
        let ids = BTreeSet::from([p.id.clone()]);
        let store = Store {
            profiles: vec![p],
            ..Default::default()
        };
        let (text, summary) = export(&store, &ids, &BTreeSet::new(), "test-pass", LIGHT, no_keychain).unwrap();
        let bundle = open(&text, "test-pass").unwrap();
        assert_eq!(summary.secrets, 0);
        assert!(!toml::to_string(&bundle).unwrap().contains("synthetic-password"));
    }

    #[test]
    fn missing_vpn_config_is_reported_only_when_the_gateway_requires_it() {
        for (kind, fields, required) in [
            ("fortivpn", "saml = true", false),
            ("openconnect", "saml = true", false),
            ("ipsec", "cert = false", false),
            ("ipsec", "cert = true", true),
            ("wireguard", "", true),
            ("openvpn", "", true),
        ] {
            let source = catalogue(&format!(
                r#"
                [[gateways]]
                id = "gw-1"
                name = "VPN"
                type = "{kind}"
                {fields}
            "#
            ));
            let available = secrets(&source, &ids(&["gw-1"]));
            assert_eq!(
                available.iter().any(|s| s.kind == SecretKind::VpnConfig),
                required,
                "{kind}"
            );
            let bundle = Bundle {
                gateways: source.gateways,
                ..Default::default()
            };
            let out = preview(&bundle, &Store::default(), Policy::Skip).unwrap();
            assert_eq!(out.notices.len(), usize::from(required), "{kind}: {:?}", out.notices);
        }
    }
}
