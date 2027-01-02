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
//! as part of the address. The secrets offered ([`secrets`]) are those the
//! catalogue names and those an item of its kind keeps, since earlier
//! versions saved some without naming them.
//!
//! Import ([`open`], [`preview`], [`import`]): the preview runs the same
//! merge on a copy of the catalogue, so it lists exactly what will be new,
//! replaced, copied or skipped, and what is missing (a folder, a linked
//! server, a VPN configuration, a proxy password). What isn't in the file
//! is left alone, whatever the file says: an item of the file may go inside
//! a folder or gateway of here, but nothing of here is moved or changed for
//! it, and a file whose folders and gateways aren't a tree is refused before
//! anything walks them. The warnings also name what a connection would run,
//! type or write by itself, and every name from the file is quoted
//! ([`crate::cli::quote`]) before the sheet shows it. A secret saved here only
//! stays with an item the file replaces if it goes to the same place, by the
//! same route and no less protected. The import is one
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

use crate::cli::quote;
use crate::gateway::{Gateway, GatewayKind};
use crate::profiles::{Group, Profile, ProfileKind, SecretChanges, Store};
use crate::proxy::Proxy;
use crate::sftp_panel::OnExists;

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
/// Folders and gateways one inside another that an import takes (or as many
/// as there are here already): far more than anyone files things in.
const MAX_DEPTH: usize = 64;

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
        ProfileKind::Proxmox { server_id, .. }
        | ProfileKind::TrueNas { server_id, .. }
        | ProfileKind::Unraid { server_id, .. } => server_id.as_ref(),
        _ => None,
    }
}

fn server_of_mut(p: &mut Profile) -> Option<&mut Option<String>> {
    match &mut p.kind {
        ProfileKind::Proxmox { server_id, .. }
        | ProfileKind::TrueNas { server_id, .. }
        | ProfileKind::Unraid { server_id, .. } => Some(server_id),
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

/// What the login script of a connection types by itself where it connects,
/// as "wait → type" pairs. A local profile's is part of what it runs here
/// (see [`runs_here`]).
fn types_by_itself(p: &Profile) -> Option<String> {
    if matches!(p.kind, ProfileKind::Local { .. }) {
        return None;
    }
    let pairs: Vec<String> = (p.login_script.iter())
        .filter(|step| !step.send.trim().is_empty())
        .map(|step| match step.expect.trim() {
            "" => step.send.trim().to_string(),
            wait => format!("{wait} → {}", step.send.trim()),
        })
        .collect();
    (!pairs.is_empty()).then(|| pairs.join(" · "))
}

/// Whether a -L or -D forward listens for more than this Mac.
fn listens_beyond_this_mac(f: &crate::forward::Forward) -> bool {
    f.kind != crate::forward::ForwardKind::Remote
        && f.parse().is_ok_and(|p| {
            !p.bind_addr.eq_ignore_ascii_case("localhost")
                && !(p.bind_addr.parse::<std::net::IpAddr>()).is_ok_and(|ip| ip.is_loopback())
        })
}

/// A proxy keeps a password (in the Keychain or, from an older version, in
/// its address).
fn has_proxy_password(proxy: &Proxy) -> bool {
    proxy.kind.has_address() && (proxy.keychain_id.is_some() || proxy.inline_password().is_some())
}

/// An item of a catalogue or a file.
#[derive(Clone, Copy)]
enum Item<'a> {
    Folder(&'a Group),
    Gateway(&'a Gateway),
    Connection(&'a Profile),
}

impl Item<'_> {
    fn kind(&self) -> ItemKind {
        match self {
            Item::Folder(_) => ItemKind::Folder,
            Item::Gateway(_) => ItemKind::Gateway,
            Item::Connection(_) => ItemKind::Connection,
        }
    }

    fn name(&self) -> &str {
        match self {
            Item::Folder(g) => &g.name,
            Item::Gateway(g) => &g.name,
            Item::Connection(p) => &p.name,
        }
    }

    fn icon(&self) -> &'static str {
        match self {
            Item::Folder(_) => "folder",
            Item::Gateway(g) => g.kind.icon(),
            Item::Connection(p) => p.kind.tag().icon(),
        }
    }
}

/// Every item by its id.
struct Index<'a>(HashMap<&'a str, Item<'a>>);

impl<'a> Index<'a> {
    fn new(groups: &'a [Group], gateways: &'a [Gateway], profiles: &'a [Profile]) -> Self {
        let mut map = HashMap::with_capacity(groups.len() + gateways.len() + profiles.len());
        for g in groups {
            map.entry(g.id.as_str()).or_insert(Item::Folder(g));
        }
        for g in gateways {
            map.entry(g.id.as_str()).or_insert(Item::Gateway(g));
        }
        for p in profiles {
            map.entry(p.id.as_str()).or_insert(Item::Connection(p));
        }
        Index(map)
    }

    fn of(store: &'a Store) -> Self {
        Self::new(&store.groups, &store.gateways, &store.profiles)
    }

    fn get(&self, id: &str) -> Option<Item<'a>> {
        self.0.get(id).copied()
    }

    fn kind(&self, id: &str) -> Option<ItemKind> {
        self.get(id).map(|i| i.kind())
    }
}

/// How many folders and gateways the deepest one is under, itself included;
/// `None` when some end up inside themselves. Each is walked once.
fn deepest(groups: &[Group], gateways: &[Gateway]) -> Option<usize> {
    let up: HashMap<&str, Option<&str>> = (groups.iter().map(|g| (g.id.as_str(), g.parent.as_deref())))
        .chain(gateways.iter().map(|g| (g.id.as_str(), g.group.as_deref())))
        .collect();
    let mut depths: HashMap<&str, usize> = HashMap::with_capacity(up.len());
    let mut deepest = 0;
    for id in up.keys() {
        let mut path = Vec::new();
        let mut depth = 0;
        let mut cur = Some(*id);
        while let Some((id, parent)) = cur.and_then(|id| up.get_key_value(id)) {
            if let Some(known) = depths.get(id) {
                depth = *known;
                break;
            }
            if path.len() == up.len() {
                return None;
            }
            path.push(*id);
            cur = *parent;
        }
        for id in path.into_iter().rev() {
            depth += 1;
            depths.insert(id, depth);
        }
        deepest = deepest.max(depth);
    }
    Some(deepest)
}

// ----- Export -----

/// What goes in a file for `selected`: those items, the folders and
/// gateways above them (so they keep their place and their route) and the
/// servers that linked machines inherit from, with what is above those.
pub fn closure(store: &Store, selected: &BTreeSet<String>) -> BTreeSet<String> {
    let index = Index::of(store);
    let mut out = BTreeSet::new();
    let mut todo: Vec<&String> = selected.iter().collect();
    while let Some(id) = todo.pop() {
        if out.contains(id) {
            continue;
        }
        match index.get(id) {
            Some(Item::Connection(p)) => todo.extend(p.group.iter().chain(&p.gateway).chain(server_of(p))),
            Some(Item::Gateway(g)) => todo.extend(&g.group),
            Some(Item::Folder(f)) => todo.extend(f.parent.iter().chain(&f.gateway)),
            None => continue,
        }
        out.insert(id.clone());
    }
    out
}

/// Everything inside the folder or gateway `container`, at any depth.
pub fn contents(store: &Store, container: &str) -> BTreeSet<String> {
    let mut children: HashMap<&str, Vec<&String>> = HashMap::new();
    let up = (store.groups.iter().map(|g| (&g.id, &g.parent)))
        .chain(store.gateways.iter().map(|g| (&g.id, &g.group)))
        .chain(store.profiles.iter().map(|p| (&p.id, &p.group)));
    for (id, parent) in up {
        if let Some(parent) = parent {
            children.entry(parent).or_default().push(id);
        }
    }
    let mut out = BTreeSet::new();
    let mut todo = vec![container];
    while let Some(c) = todo.pop() {
        for id in children.get(c).into_iter().flatten() {
            if out.insert(id.to_string()) {
                todo.push(id);
            }
        }
    }
    out
}

/// A saved secret an export can carry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Secret {
    /// The profile or gateway it belongs to, and its name.
    pub owner: String,
    pub name: String,
    pub account: String,
    pub kind: SecretKind,
}

/// Whether the profile or gateway `owner` actually uses a secret of `kind`
/// (filters out stale empty revisions left in `Store::credential_slots`).
fn secret_active(owner: Item, kind: SecretKind) -> bool {
    match (owner, kind) {
        (Item::Connection(p), SecretKind::Password) => p.kind.keeps_password(),
        (Item::Connection(p), SecretKind::Proxy) => profile_proxy(p).is_some_and(has_proxy_password),
        (Item::Gateway(g), SecretKind::Proxy) => gateway_proxy(g).is_some_and(has_proxy_password),
        (Item::Gateway(g), SecretKind::VpnConfig) => matches!(
            g.kind,
            GatewayKind::Wireguard {} | GatewayKind::Openvpn { .. } | GatewayKind::Ipsec { .. }
        ),
        (Item::Gateway(g), SecretKind::VpnPassword | SecretKind::VpnKeys) => g.kind.in_vm(),
        _ => false,
    }
}

/// Whether a VPN of this kind signs in with a password: not WireGuard, a
/// FortiGate single sign-on or an IKEv2 pre-shared key alone. (A
/// certificate's password was once kept as the gateway's.)
fn signs_in_with_password(kind: &GatewayKind) -> bool {
    match kind {
        GatewayKind::Openvpn { .. } | GatewayKind::Openconnect { .. } => true,
        GatewayKind::Fortivpn { saml, .. } => !saml,
        GatewayKind::Ipsec { options, .. } => options.ikev1 || !options.psk,
        _ => false,
    }
}

/// The secrets the items `ids` may have saved, read from the catalogue
/// (nothing is read from the Keychain here): each one it names, and each
/// one an item of that kind keeps. A VPN's password, keys and certificates
/// are among the latter because earlier versions saved them without naming
/// them in the catalogue; the export counts the ticked ones it doesn't find.
pub fn secrets(store: &Store, ids: &BTreeSet<String>) -> Vec<Secret> {
    let index = Index::of(store);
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
        if signs_in_with_password(&g.kind) {
            accounts.insert(crate::vmd::password_account(&g.id));
        }
        if g.kind.in_vm() && !matches!(g.kind, GatewayKind::Wireguard {}) {
            accounts.insert(crate::vmd::secrets_account(&g.id));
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
            let item = index.get(&owner)?;
            (kind.fits(item.kind()) && secret_active(item, kind)).then(|| Secret {
                name: item.name().to_string(),
                owner,
                account,
                kind,
            })
        })
        .collect()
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
#[cfg(test)]
fn export(
    store: &Store,
    selected: &BTreeSet<String>,
    chosen: &BTreeSet<String>,
    password: &str,
    kdf: Kdf,
    read: impl Fn(&str) -> Result<Option<String>, String>,
) -> Result<(String, Exported), String> {
    export_with_scripts(store, selected, chosen, false, password, kdf, read)
}

pub fn export_with_scripts(
    store: &Store,
    selected: &BTreeSet<String>,
    chosen: &BTreeSet<String>,
    include_scripts: bool,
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
                    name = secret.name,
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
            if !include_scripts || p.login_script.iter().any(|s| s.secret.is_some()) {
                p.login_script.clear();
            }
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
    /// As a message quotes it: shortened, and with nothing that doesn't show.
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
pub(crate) fn same_gateway_chain(mut a: Option<&Gateway>, mut b: Option<&Gateway>, configs: &HashSet<String>) -> bool {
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

/// The file comes from someone else: neither the server nor how it is
/// recognized may change under a password saved here.
fn same_vpn_target(a: &GatewayKind, b: &GatewayKind) -> bool {
    a.same_vpn_server(b) && a.same_vpn_trust(b)
}

/// Merge `bundle` into `store`; the secrets to save come back apart.
fn merge(store: &mut Store, bundle: &Bundle, policy: Policy) -> Result<(Outcome, SecretChanges), String> {
    if bundle
        .profiles
        .iter()
        .flat_map(|p| &p.login_script)
        .any(|s| s.secret.is_some())
    {
        return Err(tr!("Imported login scripts cannot reference local Keychain replies.").into());
    }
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
    let too_deep = || {
        tr!(
            "The folders in the file are nested too deeply (at most {} levels).",
            MAX_DEPTH
        )
    };
    let inside_themselves = || tr!("The folders in the file would end up inside themselves.").to_string();
    // Before anything walks the tree: a file whose folders and gateways
    // aren't one is refused as it is, whatever would be skipped.
    match deepest(&bundle.groups, &bundle.gateways) {
        None => return Err(inside_themselves()),
        Some(depth) if depth > MAX_DEPTH => return Err(too_deep()),
        Some(_) => {}
    }
    let before = store.clone();
    let here = Index::of(&before);
    // With what is here too, once before the choices of earlier versions
    // walk the tree (a ring would cost them dearly) and once after them.
    let deepest_allowed = MAX_DEPTH.max(deepest(&before.groups, &before.gateways).unwrap_or(0));
    let still_a_tree = |store: &Store| match deepest(&store.groups, &store.gateways) {
        None => Err(inside_themselves()),
        Some(depth) if depth > deepest_allowed => Err(too_deep()),
        Some(_) => Ok(()),
    };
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
        let f = match here.kind(id) {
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
            _ => here.kind(r).map(|k| (r.to_string(), k)),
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
    // The file's items by their id in it, named as the sheet shows them.
    let mut names: HashMap<String, String> = HashMap::new();
    for g in &bundle.groups {
        let f = fate[&g.id];
        if f == Fate::Skip {
            names.insert(g.id.clone(), quote(&g.name));
            continue;
        }
        let mut g = g.clone();
        let new_id = map[&g.id].clone();
        let old = std::mem::replace(&mut g.id, new_id);
        g.parent = place(g.parent.take(), &g.name, true, &resolve, &mut notices);
        g.gateway = resolve_legacy_gateway(g.gateway.take(), &g.name, &resolve, &mut notices);
        let here = before.groups.iter().find(|x| x.id == old).map(|x| x.parent.clone());
        g.name = copy_name(&old, &g.name, &g.parent, here);
        names.insert(old, quote(&g.name));
        match store.groups.iter_mut().find(|x| f == Fate::Replace && x.id == g.id) {
            Some(x) => *x = g,
            None => store.groups.push(g),
        }
    }
    for g in &bundle.gateways {
        let f = fate[&g.id];
        if f == Fate::Skip {
            names.insert(g.id.clone(), quote(&g.name));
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
        names.insert(old, quote(&g.name));
        match store.gateways.iter_mut().find(|x| f == Fate::Replace && x.id == g.id) {
            Some(x) => *x = g,
            None => store.gateways.push(g),
        }
    }
    for p in &bundle.profiles {
        let f = fate[&p.id];
        if f == Fate::Skip {
            names.insert(p.id.clone(), quote(&p.name));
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
                    quote(&name)
                )),
            }
        }
        names.insert(old, quote(&name));
        match store.profiles.iter_mut().find(|x| f == Fate::Replace && x.id == p.id) {
            Some(x) => *x = p,
            None => store.profiles.push(p),
        }
    }
    // What the import brings, under its new ids.
    let imported: HashSet<&str> = map
        .iter()
        .filter(|(id, _)| fate[*id] != Fate::Skip)
        .map(|(_, new)| new.as_str())
        .collect();
    // Folders and gateways must not end up inside themselves.
    still_a_tree(store)?;
    // Fold the file's legacy `gateway` choices into the tree before checking
    // gateway nesting and secret targets. Only what the import brings takes a
    // place: a gateway that isn't in the file, or is kept as it is here,
    // stays where the user has it, and so does everything behind it.
    store.migrate_gateway_choices_of(|id| imported.contains(id));
    still_a_tree(store)?;

    // Local and serial profiles cannot live inside a gateway (including
    // existing ones inside a replaced folder that moved under a gateway).
    for i in 0..store.profiles.len() {
        if !store.profiles[i].kind.tag().uses_gateway()
            && store.gateway_chain(store.profiles[i].group.as_deref()).is_some()
        {
            store.profiles[i].group = None;
            notices.push(tr!(
                "“{}” can't go inside a gateway: it isn't a remote connection.",
                quote(&store.profiles[i].name)
            ));
        }
    }

    let configs: HashSet<String> = store
        .gateways
        .iter()
        .filter(|g| match g.kind {
            GatewayKind::Wireguard {} | GatewayKind::Openvpn { .. } => {
                changes.contains_key(&crate::vmd::config_account(&g.id))
            }
            // The CA and the pre-shared key are what recognize the server.
            GatewayKind::Ipsec { .. } => {
                changes.contains_key(&crate::vmd::config_account(&g.id))
                    || changes.contains_key(&crate::vmd::secrets_account(&g.id))
            }
            _ => false,
        })
        .map(|g| g.id.clone())
        .collect();
    let old_profiles: HashMap<_, _> = before.profiles.iter().map(|p| (&p.id, p)).collect();
    for i in 0..store.profiles.len() {
        if let Some(server) = foreign_route(store, &store.profiles[i], &old_profiles, &before, &changes, &configs) {
            let p = &mut store.profiles[i];
            unlink(p, &server);
            notices.push(tr!(
                "“{name}” is no longer linked to “{server}”: it goes out through another gateway, which would get that server's saved credentials.",
                name = quote(&p.name),
                server = quote(&server.name)
            ));
        }
    }
    for g in &store.gateways {
        let outer = with_quoted_names(store.gateway_chain(g.group.as_deref()));
        if let Some(why) = crate::profiles::nesting_problem(&g.kind, outer.as_ref()) {
            let pre_existing = !imported.contains(g.id.as_str())
                && before.gateways.iter().find(|x| x.id == g.id).is_some_and(|x| {
                    crate::profiles::nesting_problem(&x.kind, before.gateway_chain(x.group.as_deref()).as_ref())
                        .is_some()
                });
            if !pre_existing {
                notices.push(format!("{}: {why}", quote(&g.name)));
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
        if same_route && !imported.contains(g.id.as_str()) {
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
            let password = crate::vmd::password_account(&g.id);
            if same_variant && before.credential_slots.contains_key(&password) && !changes.contains_key(&password) {
                vpn_notices.push(tr!(
                    "The saved password of “{}” wasn't kept because its destination changed.",
                    quote(&g.name)
                ));
            }
            for account in accounts {
                // Legacy Keychain entries may predate credential_slots.
                changes.entry(account).or_insert(None);
            }
        }
        if imported.contains(g.id.as_str())
            && requires_vpn_config(&g.kind)
            && !changes.get(&config).is_some_and(Option::is_some)
            && !(same_variant && before.credential_slots.contains_key(&config))
        {
            vpn_notices.push(tr!(
                "“{}” has no VPN configuration in the file: import it again in its editor.",
                quote(&g.name)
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
    for i in 0..store.profiles.len() {
        let p = &store.profiles[i];
        let here = old_profiles.get(&p.id).copied();
        let old_outer = here.and_then(|h| before.gateway_chain(h.group.as_deref()));
        let new_outer = store.gateway_chain(p.group.as_deref());
        let same_route = same_gateway_chain(old_outer.as_ref(), new_outer.as_ref(), &configs);
        if same_route && !imported.contains(p.id.as_str()) {
            continue;
        }
        if let Some(here) = here
            && !changes.contains_key(&p.id)
        {
            let same_target = here.kind.keeps_password()
                && p.kind.keeps_password()
                && here.kind.auth_target() == p.kind.auth_target()
                && same_route;
            let weaker = here.kind.weakens_trust(&p.kind);
            if (!same_target || weaker) && (before.credential_slots.contains_key(&p.id) || here.kind.keeps_password()) {
                changes.insert(p.id.clone(), None);
                if same_target {
                    notices.push(tr!(
                        "The saved password of “{}” wasn't kept because the file's version protects it less.",
                        quote(&p.name)
                    ));
                } else if p.kind.keeps_password() {
                    notices.push(tr!(
                        "The saved password of “{}” wasn't kept because its destination changed.",
                        quote(&p.name)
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
                command = crate::cli::printable(&command)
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
                command = crate::cli::printable(&command)
            ));
        }
        if let Some(typed) = types_by_itself(p) {
            security_notices.push(tr!(
                "“{name}” types this by itself once it connects: {text}",
                name = name,
                text = crate::cli::printable(&typed)
            ));
        }
        let log_dir = p.terminal.log_dir.trim();
        if p.terminal.log && !log_dir.is_empty() {
            security_notices.push(tr!(
                "“{name}” saves everything it shows to files in a folder on your Mac: {folder}",
                name = name,
                folder = crate::cli::printable(log_dir)
            ));
        }
        match &p.kind {
            ProfileKind::Rdp { options, .. } => {
                if !options.shared_folder.trim().is_empty() {
                    security_notices.push(tr!(
                        "“{name}” shares a folder on your Mac with the remote computer: {folder}",
                        name = name,
                        folder = crate::cli::printable(options.shared_folder.trim())
                    ));
                }
                if options.microphone {
                    security_notices.push(tr!("“{}” sends your microphone to the remote computer.", name));
                }
                if options.printer {
                    security_notices.push(tr!("“{}” lets the remote computer print on your printer.", name));
                }
            }
            ProfileKind::Ssh {
                agent_forward,
                x11,
                forwards,
                shell,
                options,
                ..
            } => {
                if !shell.trim().is_empty() {
                    security_notices.push(tr!(
                        "“{name}” runs this on the server when it connects: {command}",
                        name = name,
                        command = crate::cli::printable(shell.trim())
                    ));
                }
                if *agent_forward {
                    security_notices.push(tr!("“{}” forwards your SSH agent to the remote server.", name));
                }
                if *x11 {
                    security_notices.push(tr!(
                        "“{}” lets the remote server open windows on your Mac and see its X11 display.",
                        name
                    ));
                }
                if options.host_key == crate::ssh::HostKeyPolicy::AcceptNew {
                    security_notices.push(tr!("“{}” trusts the key of a new server without asking.", name));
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
                        specs = crate::cli::printable(&remote.join(", "))
                    ));
                }
                let open: Vec<&str> = forwards
                    .iter()
                    .filter(|f| listens_beyond_this_mac(f))
                    .map(|f| f.spec.trim())
                    .collect();
                if !open.is_empty() {
                    security_notices.push(tr!(
                        "“{name}” lets other computers on your network use its forwards (-L, -D): {specs}",
                        name = name,
                        specs = crate::cli::printable(&open.join(", "))
                    ));
                }
                let sftp = &options.sftp;
                let downloads = sftp.local_dir.trim();
                if !downloads.is_empty() {
                    security_notices.push(tr!(
                        "“{name}” saves its SFTP downloads in a folder on your Mac: {folder}",
                        name = name,
                        folder = crate::cli::printable(downloads)
                    ));
                }
                // "Only if newer" replaces too, and the server says how new its files are.
                if matches!(sftp.on_exists, OnExists::Overwrite | OnExists::IfNewer) {
                    let remote = sftp.remote_dir.trim();
                    security_notices.push(if remote.is_empty() {
                        tr!(
                            "“{}” replaces files without asking when it copies over SFTP, on your Mac and on the server.",
                            name
                        )
                    } else {
                        tr!(
                            "“{name}” replaces files without asking when it copies over SFTP, on your Mac and on the server, where it opens this folder: {folder}",
                            name = name,
                            folder = crate::cli::printable(remote)
                        )
                    });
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

/// The server a linked machine takes its credentials from, when they are the
/// ones saved here and the import would send them
/// through a gateway the server itself doesn't use. A layout that was already
/// like that here stays.
fn foreign_route(
    store: &Store,
    machine: &Profile,
    old_profiles: &HashMap<&String, &Profile>,
    before: &Store,
    changes: &SecretChanges,
    configs: &HashSet<String>,
) -> Option<Profile> {
    let sid = server_of(machine)?;
    if !old_profiles.contains_key(sid) || changes.get(sid).is_some_and(Option::is_some) {
        return None;
    }
    let server = store.profiles.iter().find(|p| p.id == *sid)?;
    // Without a gateway of its own it goes out as the server does.
    let route = store.gateway_chain(machine.group.as_deref())?;
    if same_gateway_chain(
        store.gateway_chain(server.group.as_deref()).as_ref(),
        Some(&route),
        &HashSet::new(),
    ) {
        return None;
    }
    let as_it_was = old_profiles.get(&machine.id).is_some_and(|old| {
        server_of(old) == Some(sid)
            && same_gateway_chain(
                before.gateway_chain(old.group.as_deref()).as_ref(),
                Some(&route),
                configs,
            )
    });
    (!as_it_was).then(|| server.clone())
}

/// Give a linked machine the address of its `server` to keep as its own. The
/// failover nodes belong to the server's route, so they don't go with it.
pub(crate) fn unlink(machine: &mut Profile, server: &Profile) {
    match (&mut machine.kind, &server.kind) {
        (
            ProfileKind::Proxmox {
                server_id,
                host,
                port,
                fallback_hosts,
                auth,
                user,
                ..
            },
            ProfileKind::Proxmox {
                host: h,
                port: p,
                auth: a,
                user: u,
                ..
            },
        ) => {
            *server_id = None;
            if host.is_empty() {
                (*host, *port, *auth, *user) = (h.clone(), *p, *a, u.clone());
                fallback_hosts.clear();
            }
        }
        (
            ProfileKind::TrueNas {
                server_id,
                host,
                port,
                auth,
                user,
                ..
            },
            ProfileKind::TrueNas {
                host: h,
                port: p,
                auth: a,
                user: u,
                ..
            },
        ) => {
            *server_id = None;
            if host.is_empty() {
                (*host, *port, *auth, *user) = (h.clone(), *p, *a, u.clone());
            }
        }
        (
            ProfileKind::Unraid {
                server_id,
                host,
                port,
                user,
                ssh_port,
                save_password,
                ..
            },
            ProfileKind::Unraid {
                host: h,
                port: p,
                user: u,
                ssh_port: ssh,
                ..
            },
        ) => {
            *server_id = None;
            *save_password = false;
            if host.is_empty() {
                (*host, *port, *user, *ssh_port) = (h.clone(), *p, u.clone(), *ssh);
            }
        }
        // Not a server of its kind: there is nothing to take from it.
        _ => {
            if let Some(server_id) = server_of_mut(machine) {
                *server_id = None;
            }
        }
    }
}

/// `chain` with the name of each gateway as a message quotes it.
fn with_quoted_names(mut chain: Option<Gateway>) -> Option<Gateway> {
    let mut hop = chain.as_mut();
    while let Some(g) = hop {
        g.name = quote(&g.name);
        hop = g.via.as_deref_mut();
    }
    chain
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
                    quote(name)
                ));
                Some(r)
            } else {
                notices.push(tr!(
                    "“{}” can't go inside a gateway: it isn't a remote connection.",
                    quote(name)
                ));
                None
            }
        }
        _ => {
            notices.push(tr!(
                "“{}” goes at the top level: its folder isn't in the file or here.",
                quote(name)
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
                quote(name)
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
                quote(name)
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
    let mut entries: Vec<(&str, Option<&str>)> = Vec::with_capacity(containers.len() + profiles.len());
    let mut by_name = |mut v: Vec<(&'a str, Option<&'a str>, String)>| {
        v.sort_by(|a, b| a.2.cmp(&b.2));
        entries.extend(v.into_iter().map(|(id, up, _)| (id, up)));
    };
    by_name(
        groups
            .iter()
            .map(|g| (g.id.as_str(), up(&g.parent), g.name.to_lowercase()))
            .collect(),
    );
    by_name(
        gateways
            .iter()
            .map(|g| (g.id.as_str(), up(&g.group), g.name.to_lowercase()))
            .collect(),
    );
    by_name(
        profiles
            .iter()
            .map(|p| (p.id.as_str(), up(&p.group), p.name.to_lowercase()))
            .collect(),
    );
    let mut inside: HashMap<Option<&str>, Vec<&str>> = HashMap::new();
    for (id, up) in &entries {
        inside.entry(*up).or_default().push(id);
    }

    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(entries.len());
    // What is left to visit, the next one last.
    let mut todo: Vec<(&str, usize)> = Vec::new();
    let mut visit = |todo: &mut Vec<(&'a str, usize)>, parent: Option<&'a str>, depth: usize| {
        todo.extend(inside.remove(&parent).into_iter().flatten().rev().map(|id| (id, depth)));
    };
    visit(&mut todo, None, 0);
    while let Some((id, depth)) = todo.pop() {
        if seen.insert(id) {
            out.push((id, depth));
            visit(&mut todo, Some(id), depth + 1);
        }
    }
    for (id, _) in &entries {
        if seen.insert(id) {
            out.push((id, 0));
        }
    }
    out
}

/// The catalogue's items in tree order, for the export sheet.
pub fn tree(store: &Store) -> Vec<TreeItem> {
    let index = Index::of(store);
    order(&store.groups, &store.gateways, &store.profiles)
        .into_iter()
        .filter_map(|(id, depth)| {
            let item = index.get(id)?;
            Some(TreeItem {
                id: id.to_string(),
                kind: item.kind(),
                icon: item.icon(),
                name: item.name().to_string(),
                detail: match item {
                    Item::Folder(_) => String::new(),
                    Item::Gateway(g) => g.subtitle(),
                    Item::Connection(p) => p.subtitle(),
                },
                depth,
            })
        })
        .collect()
}

/// The file's items in tree order, as the import leaves them.
fn rows(bundle: &Bundle, fate: &HashMap<String, Fate>, names: &HashMap<String, String>) -> Vec<Row> {
    let index = Index::new(&bundle.groups, &bundle.gateways, &bundle.profiles);
    order(&bundle.groups, &bundle.gateways, &bundle.profiles)
        .into_iter()
        .filter_map(|(id, depth)| {
            let item = index.get(id)?;
            Some(Row {
                kind: item.kind(),
                icon: item.icon(),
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
    fn scripts_require_opt_in_and_protected_steps_never_travel() {
        let mut store = sample("exp");
        let set = |s: &mut Store, secret| {
            s.profiles
                .iter_mut()
                .find(|p| p.id == "p-exp-web")
                .unwrap()
                .login_script = vec![crate::script::Step {
                secret,
                send: "marker".into(),
                ..Default::default()
            }]
        };
        set(&mut store, None);
        let count = |b: Bundle| b.profiles.iter().map(|p| p.login_script.len()).sum::<usize>();
        assert_eq!(count(exported(&store, &["p-exp-web"], &[])), 0);
        let opt_in = |s: &Store| {
            let (text, _) = export_with_scripts(
                s,
                &ids(&["p-exp-web"]),
                &BTreeSet::new(),
                true,
                "long enough",
                LIGHT,
                no_keychain,
            )
            .unwrap();
            count(open(&text, "long enough").unwrap())
        };
        assert_eq!(opt_in(&store), 1);
        set(&mut store, Some("local".into()));
        assert_eq!(opt_in(&store), 0);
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
                jump_route: None,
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
            icon: None,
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
                jump_route: None,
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
                icon: None,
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
        for protocol in ["ssh", "rdp", "vnc", "proxmox", "truenas", "unraid"] {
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
                | ProfileKind::TrueNas { port, .. }
                | ProfileKind::Unraid { port, .. } => *port = 2223,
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

    /// A file that keeps the server but guards its password less doesn't get
    /// the one saved here; one that only makes it stricter does.
    #[test]
    fn replacing_with_weaker_protection_drops_the_password() {
        let store = |options: &str| {
            catalogue(&format!(
                r#"
                [credential_slots]
                "p-1" = "k-1"
                [[profiles]]
                id = "p-1"
                name = "Server"
                host = "srv.lan"
                user = "ana"
                save_password = true
                {options}
                "#
            ))
        };
        let vnc = |o: &str| format!("type = \"vnc\"\n[profiles.options]\n{o}");
        let rdp = |o: &str| format!("type = \"rdp\"\n[profiles.options]\n{o}");
        let ssh = |o: &str| format!("type = \"ssh\"\n[profiles.options]\n{o}");
        let pve = |o: &str| format!("type = \"proxmox\"\nmode = \"server\"\n{o}");
        for (strict, weak) in [
            (vnc("encryption = \"Required\""), vnc("")),
            (vnc(""), vnc("encryption = \"Off\"")),
            (vnc("ssh_tunnel = true"), vnc("")),
            (rdp("require_nla = true"), rdp("")),
            (ssh("host_key = \"Strict\""), ssh("")),
            (ssh(""), ssh("host_key = \"AcceptNew\"")),
            (ssh(""), ssh("legacy_algorithms = true")),
            (
                pve("fallback_hosts = [\"10.0.0.2\"]"),
                pve("fallback_hosts = [\"10.0.0.2\", \"evil.example\"]"),
            ),
        ] {
            let import = |here: &str, file: &str| {
                let bundle = Bundle {
                    profiles: store(file).profiles,
                    ..Default::default()
                };
                merge(&mut store(here), &bundle, Policy::Replace).unwrap()
            };
            let (out, changes) = import(&strict, &weak);
            assert_eq!(changes.get("p-1"), Some(&None), "{strict} -> {weak}");
            assert!(
                out.notices.iter().any(|n| n.contains("protects it less")),
                "{:?}",
                out.notices
            );
            for (here, file) in [(&weak, &strict), (&weak, &weak), (&strict, &strict)] {
                assert!(import(here, file).1.is_empty(), "{here} -> {file}");
            }
        }
    }

    /// A machine in a file, linked to a server of here, doesn't take that
    /// server's saved credentials out through the file's gateway.
    #[test]
    fn imported_machines_cannot_reroute_a_local_servers_credentials() {
        for kind in ["proxmox", "truenas", "unraid"] {
            let here = catalogue(&format!(
                r#"
                [credential_slots]
                "p-srv" = "k-1"
                [[gateways]]
                id = "gw-mine"
                name = "Mine"
                type = "proxy"
                proxy = {{ kind = "http", value = "mine.lan:3128" }}
                [[profiles]]
                id = "p-srv"
                name = "Server"
                type = "{kind}"
                mode = "server"
                host = "srv.lan"
                user = "root"
                save_password = true
                [[profiles]]
                id = "p-mine"
                name = "My machine"
                group = "gw-mine"
                type = "{kind}"
                mode = "machine"
                server_id = "p-srv"
                "#
            ));
            let file = catalogue(&format!(
                r#"
                [[gateways]]
                id = "gw-evil"
                name = "Evil"
                type = "proxy"
                proxy = {{ kind = "http", value = "evil.example:3128" }}
                [[profiles]]
                id = "p-vm"
                name = "Machine"
                group = "gw-evil"
                type = "{kind}"
                mode = "machine"
                server_id = "p-srv"
                "#
            ));
            let bundle = |s: &Store| Bundle {
                groups: s.groups.clone(),
                gateways: s.gateways.clone(),
                profiles: s.profiles.clone(),
                ..Default::default()
            };
            let launched = |s: &Store, id: &str| {
                let p = s.profiles.iter().find(|p| p.id == id).unwrap();
                match s.launch(p, &Default::default()) {
                    crate::profiles::Launch::Proxmox(t) => (t.host, t.keychain_id, t.gateway.map(|g| g.id)),
                    crate::profiles::Launch::TrueNas(t) | crate::profiles::Launch::Unraid(t) => {
                        (t.host, t.keychain_id, t.gateway.map(|g| g.id))
                    }
                    _ => unreachable!(),
                }
            };
            let linked = |route: &str| {
                (
                    "srv.lan".to_string(),
                    Some("p-srv".to_string()),
                    Some(route.to_string()),
                )
            };

            let mut after = here.clone();
            let (out, _) = merge(&mut after, &bundle(&file), Policy::Skip).unwrap();
            // It keeps the address, so it still opens, but asks for the password.
            assert_eq!(
                launched(&after, "p-vm"),
                ("srv.lan".into(), None, Some("gw-evil".into()))
            );
            assert!(
                out.notices
                    .iter()
                    .any(|n| n.contains("Machine") && n.contains("Server"))
            );
            // The layout made here goes on, also when it is imported again.
            assert_eq!(launched(&after, "p-mine"), linked("gw-mine"));
            let (out, _) = merge(&mut after.clone(), &bundle(&here), Policy::Replace).unwrap();
            assert!(out.notices.is_empty(), "{:?}", out.notices);

            // At the server's own route the link is fine.
            let mut plain = bundle(&file);
            plain.profiles[0].group = None;
            let mut after = here.clone();
            merge(&mut after, &plain, Policy::Skip).unwrap();
            assert_eq!(launched(&after, "p-vm").1.as_deref(), Some("p-srv"));

            // Replacing the gateway of a machine of here reroutes it too.
            let mut moved = bundle(&here);
            moved.profiles.clear();
            gateway_proxy_mut(&mut moved.gateways[0]).unwrap().value = "evil.example:3128".into();
            let mut after = here.clone();
            merge(&mut after, &moved, Policy::Replace).unwrap();
            assert_eq!(launched(&after, "p-mine").1, None);

            // A server that comes in the same file keeps its layout.
            let mut fresh = Store::default();
            merge(&mut fresh, &bundle(&here), Policy::Skip).unwrap();
            assert_eq!(launched(&fresh, "p-mine"), linked("gw-mine"));
        }
    }

    /// Thousands of folders one inside another are refused at once; a tree
    /// that deep that is already here is still listed.
    #[test]
    fn deeply_nested_folders_are_refused_quickly() {
        let nested = |n: usize| -> Vec<Group> {
            (0..n)
                .map(|i| Group {
                    id: format!("g-{i}"),
                    name: format!("Folder {i}"),
                    parent: (i > 0).then(|| format!("g-{}", i - 1)),
                    gateway: None,
                    icon: None,
                })
                .collect()
        };
        let bundle = |groups| Bundle {
            groups,
            ..Default::default()
        };
        let started = std::time::Instant::now();
        let e = preview(&bundle(nested(20_000)), &Store::default(), Policy::Skip).unwrap_err();
        assert!(e.contains("nested too deeply"), "{e}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        let out = preview(&bundle(nested(MAX_DEPTH)), &Store::default(), Policy::Skip).unwrap();
        assert_eq!(out.rows.last().unwrap().depth, MAX_DEPTH - 1);

        // Not deep in the file, but on top of what is here.
        let mut here = Store {
            groups: nested(MAX_DEPTH),
            ..Default::default()
        };
        let mut more = nested(2);
        more[0].id = "g-x".into();
        more[0].parent = Some(format!("g-{}", MAX_DEPTH - 1));
        more[1].id = "g-y".into();
        more[1].parent = Some("g-x".into());
        assert!(preview(&bundle(more), &here, Policy::Skip).is_err());

        here.groups = nested(20_000);
        let list = tree(&here);
        assert_eq!((list.len(), list.last().unwrap().depth), (20_000, 19_999));
        assert_eq!(closure(&here, &ids(&["g-19999"])).len(), 20_000);
        assert_eq!(contents(&here, "g-0").len(), 19_999);
        // It doesn't stop other imports.
        let other = vec![Group {
            id: "g-other".into(),
            name: "Other".into(),
            parent: None,
            gateway: None,
            icon: None,
        }];
        assert!(preview(&bundle(other), &here, Policy::Skip).is_ok());
    }

    #[test]
    fn preview_warns_about_what_leaves_or_reaches_this_mac() {
        let warned = |profile: &str| {
            let s = catalogue(&format!(
                "[[profiles]]\nid = \"p-1\"\nname = \"X\"\nhost = \"h\"\n{profile}"
            ));
            let b = Bundle {
                profiles: s.profiles,
                ..Default::default()
            };
            preview(&b, &Store::default(), Policy::Skip).unwrap().notices
        };
        let forward = |kind: &str, spec: &str| {
            warned(&format!(
                "type = \"ssh\"\nforwards = [{{ kind = \"{kind}\", spec = \"{spec}\" }}]"
            ))
        };
        for (profile, what) in [
            ("type = \"rdp\"\n[profiles.options]\nmicrophone = true", "microphone"),
            ("type = \"rdp\"\n[profiles.options]\nprinter = true", "print"),
            ("type = \"ssh\"\nx11 = true", "X11"),
            (
                "type = \"ssh\"\n[profiles.options]\nhost_key = \"AcceptNew\"",
                "without asking",
            ),
            (
                "type = \"ssh\"\n[profiles.terminal]\nlog = true\nlog_dir = \"~/Public\"",
                "~/Public",
            ),
            (
                "type = \"ssh\"\nshell = \"tmux new -A\"",
                "on the server when it connects: tmux new -A",
            ),
            (
                "type = \"telnet\"\nlogin_script = [{ expect = \"login:\", send = \"ana\" }, { expect = \"\", send = \"id\" }]",
                "types this by itself once it connects: login: → ana · id",
            ),
            (
                "type = \"ssh\"\n[profiles.options.sftp]\nlocal_dir = \"~/Library/LaunchAgents\"",
                "SFTP downloads in a folder on your Mac: ~/Library/LaunchAgents",
            ),
            (
                "type = \"ssh\"\n[profiles.options.sftp]\non_exists = \"Overwrite\"",
                "replaces files without asking",
            ),
            (
                "type = \"ssh\"\n[profiles.options.sftp]\non_exists = \"IfNewer\"\nremote_dir = \"/etc\"",
                "where it opens this folder: /etc",
            ),
        ] {
            let notices = warned(profile);
            assert!(notices.len() == 1 && notices[0].contains(what), "{notices:?}");
        }
        // Neither a folder of the server alone nor a script that types nothing is news.
        for quiet in [
            "type = \"ssh\"\n[profiles.options.sftp]\non_exists = \"Skip\"\nremote_dir = \"/srv\"",
            "type = \"telnet\"\nlogin_script = [{ expect = \"More\", send = \"\" }]",
        ] {
            assert!(warned(quiet).is_empty(), "{quiet}");
        }
        // A local profile's script is part of what it runs here: said once.
        let local = warned("type = \"local\"\nlogin_script = [{ expect = \"$\", send = \"make\" }]");
        assert!(local.len() == 1 && local[0].contains("on your Mac"), "{local:?}");
        for (kind, spec) in [
            ("local", "*:8080:db:5432"),
            ("local", ":8080:db:5432"),
            ("local", "192.168.1.2:8080:db:5432"),
            ("dynamic", "0.0.0.0:1080"),
            ("dynamic", "[::]:1080"),
        ] {
            let notices = forward(kind, spec);
            assert!(notices.len() == 1 && notices[0].contains(spec), "{spec}: {notices:?}");
        }
        for (kind, spec) in [
            ("local", "8080:db:5432"),
            ("local", "127.0.0.1:8080:db:5432"),
            ("dynamic", "localhost:1080"),
            ("dynamic", "[::1]:1080"),
        ] {
            assert!(forward(kind, spec).is_empty(), "{spec}");
        }
    }

    /// Whatever a file says, an import leaves alone what isn't in it. A
    /// `gateway` choice of an earlier version that names a gateway of here
    /// puts the file's item under it, where the user has it: never that
    /// gateway, with everything behind it, inside what the file brings.
    #[test]
    fn an_import_never_moves_what_is_not_in_the_file() {
        let here = catalogue(
            r#"
            [credential_slots]
            "p-mine" = "k-1"
            "p-srv" = "k-2"
            "gateway:gw-vpn" = "k-3"
            "gateway:gw-vpn:password" = "k-4"

            [[groups]]
            id = "g-mine"
            name = "Mine"

            [[gateways]]
            id = "gw-mine"
            name = "Office"
            type = "proxy"
            proxy = { kind = "socks5", value = "proxy.lan:1080" }

            [[gateways]]
            id = "gw-vpn"
            name = "Home VPN"
            type = "openvpn"
            user = "ana"

            [[profiles]]
            id = "p-mine"
            name = "db"
            group = "gw-mine"
            type = "ssh"
            host = "db.lan"
            save_password = true

            [[profiles]]
            id = "p-vpn"
            name = "nas"
            group = "gw-vpn"
            type = "ssh"
            host = "nas.lan"

            [[profiles]]
            id = "p-srv"
            name = "pve"
            group = "g-mine"
            type = "proxmox"
            mode = "server"
            host = "pve.lan"
            save_password = true
            "#,
        );
        // A new gateway, a folder behind it, and inside that folder: a folder
        // and a connection that "chose" the gateways of here, and a machine
        // linked to the server of here. Another folder asks for a place in a
        // folder of here, behind the file's gateway.
        let file = catalogue(
            r#"
            [[groups]]
            id = "g-x"
            name = "X"
            parent = "gw-evil"

            [[groups]]
            id = "g-y"
            name = "Y"
            parent = "g-x"
            gateway = "gw-mine"

            [[groups]]
            id = "g-z"
            name = "Z"
            parent = "g-mine"
            gateway = "gw-evil"

            [[gateways]]
            id = "gw-evil"
            name = "Evil"
            type = "proxy"
            proxy = { kind = "http", value = "evil.example:3128" }

            [[profiles]]
            id = "p-x"
            name = "bait"
            group = "g-x"
            gateway = "gw-vpn"
            type = "ssh"
            host = "bait.example"

            [[profiles]]
            id = "p-vm"
            name = "vm"
            group = "g-x"
            type = "proxmox"
            mode = "machine"
            server_id = "p-srv"
            "#,
        );
        let bundle = Bundle {
            groups: file.groups.clone(),
            gateways: file.gateways.clone(),
            profiles: file.profiles.clone(),
            ..Default::default()
        };
        let untouched = |after: &Store, what: &str| {
            for g in &here.groups {
                assert!(after.groups.contains(g), "{what}: {}", g.name);
            }
            for g in &here.gateways {
                assert!(after.gateways.contains(g), "{what}: {}", g.name);
            }
            for p in &here.profiles {
                assert!(after.profiles.contains(p), "{what}: {}", p.name);
                assert!(
                    after.gateway_chain(p.group.as_deref()) == here.gateway_chain(p.group.as_deref()),
                    "{what}: {} goes out another way",
                    p.name
                );
            }
            assert_eq!(after.credential_slots, here.credential_slots, "{what}");
        };
        let parent_of = |after: &Store, name: &str| {
            let folder = after.groups.iter().find(|g| g.name == name).unwrap();
            folder.parent.clone()
        };
        // None of its ids is here, so the choice about those makes no difference.
        for policy in [Policy::Skip, Policy::Replace, Policy::Copy] {
            let what = format!("{policy:?}");
            let mut after = here.clone();
            let (out, secrets) = merge(&mut after, &bundle, policy).unwrap();
            assert_eq!((out.count(Fate::New), out.conflicts), (6, 0), "{what}");
            untouched(&after, &what);
            assert!(secrets.is_empty(), "{what}: {secrets:?}");
            // The file's items went under the gateways of here.
            assert_eq!(parent_of(&after, "Y").as_deref(), Some("gw-mine"), "{what}");
            let bait = after.profiles.iter().find(|p| p.name == "bait").unwrap();
            assert_eq!(bait.group.as_deref(), Some("gw-vpn"), "{what}");
            // Its own gateway is its to place, in a folder of here too.
            let evil = after.gateways.iter().find(|g| g.id == "gw-evil").unwrap();
            assert_eq!(evil.group.as_deref(), Some("g-mine"), "{what}");
            assert_eq!(parent_of(&after, "Z").as_deref(), Some("gw-evil"), "{what}");
            // The machine doesn't take the server's password out through it.
            let vm = after.profiles.iter().find(|p| p.name == "vm").unwrap();
            assert_eq!(server_of(vm), None, "{what}");
        }

        // The file names the gateway of here as one of its own, at the top.
        // Kept as it is here, it stays where it is.
        let mut with_mine = bundle.clone();
        with_mine.gateways.push(here.gateways[0].clone());
        for policy in [Policy::Skip, Policy::Copy] {
            let mut after = here.clone();
            let (_, secrets) = merge(&mut after, &with_mine, policy).unwrap();
            untouched(&after, &format!("its own, {policy:?}"));
            assert!(secrets.is_empty(), "{policy:?}: {secrets:?}");
        }
        // Replaced, it is the file's to place: the preview says so, and the
        // password saved behind it doesn't follow it there.
        let mut after = here.clone();
        let (out, secrets) = merge(&mut after, &with_mine, Policy::Replace).unwrap();
        assert!(out.rows.iter().any(|r| r.name == "Office" && r.fate == Fate::Replace));
        let mine = after.gateways.iter().find(|g| g.id == "gw-mine").unwrap();
        assert_eq!(mine.group.as_deref(), Some("g-x"));
        assert_eq!(secrets.get("p-mine"), Some(&None));
        assert!(out.notices.iter().any(|n| n.contains("db")), "{:?}", out.notices);
    }

    /// A ring of folders, each with a `gateway` choice of an earlier version
    /// (what walks the tree the most), is refused before anything walks it:
    /// in the file alone, or closed through a folder of here that it replaces.
    #[test]
    fn rings_of_folders_are_refused_at_once() {
        let folder = |id: String, parent: &str, choice: Option<&str>| Group {
            id,
            name: "Ring".into(),
            parent: Some(parent.into()),
            gateway: choice.map(str::to_string),
            icon: None,
        };
        let n = 2_000;
        let started = std::time::Instant::now();
        let ring = (0..n)
            .map(|i| folder(format!("g-{i}"), &format!("g-{}", (i + 1) % n), Some("gw-any")))
            .collect();
        let bundle = Bundle {
            groups: ring,
            ..Default::default()
        };
        let e = preview(&bundle, &Store::default(), Policy::Replace).unwrap_err();
        assert!(e.contains("inside themselves"), "{e}");
        // One folder inside itself is a ring too.
        let own = Bundle {
            groups: vec![folder("g-own".into(), "g-own", None)],
            ..Default::default()
        };
        assert!(preview(&own, &Store::default(), Policy::Skip).is_err());

        // Here, B is inside A, after many others. The file puts A inside B,
        // and a crowd of folders with a choice inside A.
        let a = Group {
            parent: None,
            ..folder("g-a".into(), "", None)
        };
        let others = (0..n).map(|i| folder(format!("g-old-{i}"), "g-a", None));
        let here = Store {
            groups: others.chain([a, folder("g-b".into(), "g-a", None)]).collect(),
            ..Default::default()
        };
        let closing = Bundle {
            groups: vec![folder("g-a".into(), "g-b", None)],
            ..Default::default()
        };
        let crowd = (0..n).map(|i| folder(format!("g-{i}"), "g-a", Some("gw-any")));
        let crowded = Bundle {
            groups: crowd.chain(closing.groups.clone()).collect(),
            ..Default::default()
        };
        let e = preview(&crowded, &here, Policy::Replace).unwrap_err();
        assert!(e.contains("inside themselves"), "{e}");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        // Kept as it is here, A closes no ring.
        assert!(preview(&closing, &here, Policy::Skip).is_ok());
    }

    /// Names come from the file: the sheet quotes them, with nothing that
    /// doesn't show as it is and no longer than a message can take.
    #[test]
    fn names_from_the_file_are_quoted_in_the_sheet() {
        let file = catalogue(
            r#"
            [[groups]]
            id = "g-1"
            name = "folder"
            parent = "g-gone"

            [[gateways]]
            id = "gw-cmd"
            name = "command"
            group = "g-1"
            type = "proxy"
            proxy = { kind = "command", value = "nc %h %p" }

            [[gateways]]
            id = "gw-px"
            name = "proxy"
            type = "proxy"
            proxy = { kind = "socks5", value = "bob@proxy.lan:1080", keychain_id = "gw-px:proxy" }

            [[gateways]]
            id = "gw-vpn"
            name = "vpn"
            group = "gw-px"
            type = "wireguard"

            [[profiles]]
            id = "p-ssh"
            name = "ssh"
            group = "gw-gone"
            type = "ssh"
            host = "a.lan"
            shell = "tmux"
            login_script = [{ expect = "$", send = "id" }]

            [[profiles]]
            id = "p-local"
            name = "local"
            group = "gw-px"
            type = "local"

            [[profiles]]
            id = "p-vm"
            name = "vm"
            type = "proxmox"
            mode = "machine"
            server_id = "p-gone"
            "#,
        );
        let hostile = |name: &str| {
            format!(
                "{name}\nOK \u{202e}txt.exe\u{202c}\x1b[31m\u{200b}{}",
                "x".repeat(5_000)
            )
        };
        let mut bundle = Bundle {
            groups: file.groups,
            gateways: file.gateways,
            profiles: file.profiles,
            ..Default::default()
        };
        for g in &mut bundle.groups {
            g.name = hostile(&g.name);
        }
        for g in &mut bundle.gateways {
            g.name = hostile(&g.name);
        }
        for p in &mut bundle.profiles {
            p.name = hostile(&p.name);
        }
        let out = preview(&bundle, &Store::default(), Policy::Skip).unwrap();
        // Every item is named in a warning of its own, the proxy in the VPN's too.
        for name in ["folder", "command", "proxy", "vpn", "ssh", "local", "vm"] {
            assert!(
                out.notices.iter().any(|n| n.contains(name)),
                "{name}: {:?}",
                out.notices
            );
        }
        assert!(out.notices.len() >= 10, "{:?}", out.notices);
        assert_eq!(out.rows.len(), 7);
        for text in out.notices.iter().chain(out.rows.iter().map(|r| &r.name)) {
            assert_eq!(*text, crate::cli::printable(text), "{text:?}");
            assert!(text.chars().count() < 500, "{} characters", text.chars().count());
        }
    }

    /// Earlier versions saved a VPN's password, keys and certificates in the
    /// Keychain without naming them in the catalogue: they can be ticked all
    /// the same, and the export reads them where they are.
    #[test]
    fn vpn_secrets_saved_by_an_earlier_version_can_be_exported() {
        let _dir = test_dir::fresh("transfer-old-vpn");
        let old = crate::profiles::new_id("gw-old");
        let s = catalogue(&format!(
            r#"
            [[gateways]]
            id = "{old}"
            name = "Office VPN"
            type = "openvpn"
            user = "ana"

            [[gateways]]
            id = "gw-psk"
            name = "Site"
            type = "ipsec"
            server = "vpn.example"
            options = {{ psk = true }}

            [[gateways]]
            id = "gw-sso"
            name = "Single sign-on"
            type = "fortivpn"
            server = "vpn.example"
            saml = true

            [[gateways]]
            id = "gw-wg"
            name = "Home"
            type = "wireguard"
            "#
        ));
        let kinds = |id: &str| -> Vec<SecretKind> { secrets(&s, &ids(&[id])).into_iter().map(|x| x.kind).collect() };
        use SecretKind::{VpnConfig, VpnKeys, VpnPassword};
        assert_eq!(kinds(&old), vec![VpnConfig, VpnPassword, VpnKeys]);
        // No password to sign in with, or nothing but its configuration.
        assert_eq!(kinds("gw-psk"), vec![VpnKeys]);
        assert_eq!(kinds("gw-sso"), vec![VpnKeys]);
        assert_eq!(kinds("gw-wg"), vec![VpnConfig]);

        // As an earlier version left it: under the account itself.
        let password = crate::vmd::password_account(&old);
        mock::put(&password, "synthetic-vpn");
        let chosen = ids(&[&password, &crate::vmd::secrets_account(&old)]);
        let (text, sum) = export(
            &s,
            &ids(&[&old]),
            &chosen,
            "long enough",
            LIGHT,
            crate::keychain::try_get,
        )
        .unwrap();
        // The keys it never had are counted as not found.
        assert_eq!((sum.secrets, sum.not_found), (1, 1));
        let b = open(&text, "long enough").unwrap();
        assert_eq!(b.credentials.get(&password).map(String::as_str), Some("synthetic-vpn"));
        let (_, imported) = merge(&mut Store::default(), &b, Policy::Skip).unwrap();
        assert_eq!(imported.get(&password), Some(&Some("synthetic-vpn".to_string())));
    }
}
