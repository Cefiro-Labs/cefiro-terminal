//! Open windows, tabs and splits, saved to ~/.config/cefiro-terminal/session.toml so
//! they come back on the next launch (or only on the next one, after
//! [`mark_restore_once`]: restarting to install an update).
//!
//! Each pane keeps a copy of its launch, gateways and proxies included, but
//! never a proxy password: those live in the Keychain (see `proxy.rs`).
//! Saving leaves passwords out of every proxy address, loading gives a pane
//! opened from a profile the proxy credentials that profile has now, and a
//! session file written by an older version is rewritten without them.

use std::collections::HashSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::profiles::Launch;

/// Maximum per-pane terminal snapshot size persisted to disk (16 MiB).
pub const MAX_SNAPSHOT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SavedState {
    #[serde(default)]
    pub windows: Vec<SavedWindow>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct SavedWindow {
    #[serde(default)]
    pub active: usize,
    #[serde(default)]
    pub tabs: Vec<SavedTab>,
    /// Where the window was: x, y, width, height (points).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bounds: Option<[f32; 4]>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub maximized: bool,
    #[serde(default = "yes")]
    pub show_sidebar: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SavedTab {
    /// Name given by the user (tab rename).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<[u8; 3]>,
    pub root: SavedPane,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
// Lives only while a session is saved or restored: not worth boxing the leaf.
#[allow(clippy::large_enum_variant)]
pub enum SavedPane {
    Leaf {
        title: String,
        color: [u8; 3],
        launch: Launch,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        script: Vec<crate::script::Step>,
        #[serde(default, skip_serializing_if = "crate::term_options::TermOptions::is_default")]
        terminal: crate::term_options::TermOptions,
        /// Optional snapshot id under `~/.config/cefiro-terminal/snapshots/<id>.bin`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        snapshot: Option<String>,
        /// Id of the saved profile the pane was opened from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        profile: Option<String>,
    },
    Split {
        /// true = side by side.
        row: bool,
        ratio: f32,
        a: Box<SavedPane>,
        b: Box<SavedPane>,
    },
}

pub fn path() -> Option<PathBuf> {
    Some(crate::profiles::config_dir().join("session.toml"))
}

/// Serializes writes of `session.toml` (the interface saving, and the
/// background clean-up of an old file).
static SESSION_WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Every proxy a launch carries: its own (SSH) and those of its gateways.
fn proxies_mut(launch: &mut Launch, mut f: impl FnMut(&mut crate::proxy::Proxy)) {
    if let Launch::Ssh(t) = launch {
        f(&mut t.proxy);
    }
    if let Some(mut gw) = launch.gateway().cloned() {
        let mut g = Some(&mut gw);
        while let Some(cur) = g {
            if let crate::gateway::GatewayKind::Proxy { proxy } = &mut cur.kind {
                f(proxy);
            }
            g = cur.via.as_deref_mut();
        }
        launch.set_gateway(Some(gw));
    }
}

fn leaves_mut(pane: &mut SavedPane, f: &mut impl FnMut(&mut Launch, Option<&str>)) {
    match pane {
        SavedPane::Leaf { launch, profile, .. } => f(launch, profile.as_deref()),
        SavedPane::Split { a, b, .. } => {
            leaves_mut(a, f);
            leaves_mut(b, f);
        }
    }
}

fn each_launch(state: &mut SavedState, mut f: impl FnMut(&mut Launch, Option<&str>)) {
    for w in &mut state.windows {
        for t in &mut w.tabs {
            leaves_mut(&mut t.root, &mut f);
        }
    }
}

/// The state without any proxy password; `true` if one was removed.
fn scrub(state: &mut SavedState) -> bool {
    let mut found = false;
    each_launch(state, |launch, _| {
        proxies_mut(launch, |p| {
            if p.inline_password().is_some() {
                found = true;
                *p = p.without_password();
            }
        })
    });
    found
}

/// A pane opened from an SSH profile whose proxy is still the same takes
/// that profile's proxy credentials (its Keychain account, or its old
/// address until the profile is migrated).
fn refresh_proxies(state: &mut SavedState, store: &crate::profiles::Store) {
    each_launch(state, |launch, profile| {
        let (Launch::Ssh(t), Some(pid)) = (launch, profile) else {
            return;
        };
        let Some(crate::profiles::ProfileKind::Ssh { proxy, .. }) =
            store.profiles.iter().find(|p| p.id == pid).map(|p| &p.kind)
        else {
            return;
        };
        if proxy.kind == t.proxy.kind && proxy.without_password().value == t.proxy.without_password().value {
            t.proxy = proxy.clone();
        }
    });
}

/// Rewrite a `session.toml` left by an older version without its proxy
/// passwords. Only if the file is still the one read: a save made in the
/// meantime is newer, and already clean.
pub fn scrub_saved_file() {
    if let Some(p) = path() {
        scrub_file_at(&p);
    }
}

fn scrub_file_at(p: &Path) {
    let _guard = SESSION_WRITER.lock().unwrap_or_else(|e| e.into_inner());
    let Ok(text) = std::fs::read_to_string(p) else { return };
    let Some(mut state) = codec::from_str::<SavedState>(&text) else {
        return;
    };
    if scrub(&mut state)
        && let Some(clean) = codec::to_string(&state)
        && let Err(e) = crate::profiles::atomic_write_private(p, &clean)
    {
        eprintln!("cefiro-terminal: session.toml: {e}");
    }
}

/// Marker next to `session.toml`: restore the session on the next launch
/// even if `restore_session` is off.
fn restore_once_path() -> Option<PathBuf> {
    path().map(|p| p.with_file_name("restore-once"))
}

/// Restores the saved session on the next launch only (restarting to
/// install an update brings the tabs back whatever the setting).
pub fn mark_restore_once() -> Result<(), String> {
    let p = restore_once_path().ok_or_else(|| tr!("No session folder.").to_string())?;
    mark_at(&p).map_err(|e| e.to_string())
}

pub fn restore_requested() -> bool {
    restore_once_path().is_some_and(|p| p.exists())
}

/// Whether the next launch was marked to restore the session; removes the
/// mark, so it counts once.
pub fn take_restore_once() -> bool {
    restore_once_path().is_some_and(|p| take_at(&p))
}

fn mark_at(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
        .map(drop)
}

fn take_at(path: &Path) -> bool {
    std::fs::remove_file(path).is_ok()
}

pub fn snapshots_dir() -> Option<PathBuf> {
    Some(crate::profiles::config_dir().join("snapshots"))
}

fn is_valid_snapshot_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 64 && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn atomic_write_bytes_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};

    if let Some(dir) = path.parent() {
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true).mode(0o700);
        b.create(dir)?;
    }
    let tmp = path.with_extension(crate::profiles::new_id("bin.tmp"));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = f
        .write_all(bytes)
        .and_then(|_| f.sync_all())
        .and_then(|_| std::fs::rename(&tmp, path));
    if result.is_err() {
        let _ = std::fs::remove_file(tmp);
    }
    result
}

/// Whether a snapshot can be saved. One that is too big is left out, and its
/// pane comes back without history.
pub fn snapshot_fits(bytes: &[u8]) -> bool {
    !bytes.is_empty() && bytes.len() <= MAX_SNAPSHOT_BYTES
}

/// Persist a binary terminal snapshot under `~/.config/cefiro-terminal/snapshots/<id>.bin`.
pub fn write_snapshot(id: &str, bytes: &[u8]) -> Option<String> {
    if !snapshot_fits(bytes) || !is_valid_snapshot_id(id) {
        return None;
    }
    let dir = snapshots_dir()?;
    let file = dir.join(format!("{id}.bin"));
    atomic_write_bytes_private(&file, bytes).ok()?;
    Some(id.to_string())
}

/// Read a previously saved terminal snapshot by id.
pub fn read_snapshot(id: &str) -> Option<Vec<u8>> {
    if !is_valid_snapshot_id(id) {
        return None;
    }
    let file = snapshots_dir()?.join(format!("{id}.bin"));
    let meta = std::fs::metadata(&file).ok()?;
    if meta.len() == 0 || meta.len() as usize > MAX_SNAPSHOT_BYTES {
        return None;
    }
    std::fs::read(&file).ok()
}

/// Only collect files created by the snapshot writer.
fn snapshot_name(path: &Path) -> Option<&str> {
    if path.extension()? != "bin" {
        return None;
    }
    let id = path.file_stem()?.to_str()?;
    (id.starts_with("snap") && is_valid_snapshot_id(id)).then_some(id)
}

/// Remove only newly staged snapshots on a failed save. The previous manifest
/// can still reference any of the other files, even if it is unreadable.
pub fn discard_staged(staged: &HashSet<String>) {
    let Some(dir) = snapshots_dir() else { return };
    for id in staged {
        if id.starts_with("snap") && is_valid_snapshot_id(id) {
            let _ = std::fs::remove_file(dir.join(format!("{id}.bin")));
        }
    }
}

/// A layout-only save leaves the snapshot collection alone. For a full save,
/// publish the manifest before garbage collecting the previous generation.
pub fn save_generation(state: &SavedState, staged: Option<&HashSet<String>>) -> Result<(), String> {
    if let Err(e) = save(state) {
        if let Some(ids) = staged {
            discard_staged(ids);
        }
        return Err(e);
    }
    if let Some(ids) = staged
        && let Some(entries) = snapshots_dir().and_then(|dir| std::fs::read_dir(dir).ok())
    {
        for entry in entries.flatten() {
            let path = entry.path();
            if snapshot_name(&path).is_some_and(|id| !ids.contains(id)) {
                let _ = std::fs::remove_file(path);
            }
        }
    }
    Ok(())
}

pub fn load() -> Option<SavedState> {
    let file = path()?;
    let text = std::fs::read_to_string(&file).ok()?;
    let mut state: SavedState = codec::from_str(&text)?;
    if let Ok(store) = crate::profiles::Store::load() {
        refresh_proxies(&mut state, &store);
    }
    // This run keeps what it read (an orphan pane's old address still
    // connects once); the file loses it now, off the interface thread.
    if scrub(&mut state.clone()) {
        std::thread::spawn(move || scrub_file_at(&file));
    }
    Some(state)
}

fn save(state: &SavedState) -> Result<(), String> {
    let p = path().ok_or_else(|| tr!("No session folder.").to_string())?;
    let mut clean = state.clone();
    scrub(&mut clean);
    let text = codec::to_string(&clean).ok_or_else(|| tr!("Could not encode the session.").to_string())?;
    let _guard = SESSION_WRITER.lock().unwrap_or_else(|e| e.into_inner());
    crate::profiles::atomic_write_private(&p, &text)
}

/// A deliberate purge reports failures, unlike background garbage collection.
pub fn clear_history() -> Result<(), String> {
    let Some(dir) = snapshots_dir() else {
        return Err(tr!("No session folder.").into());
    };
    if !dir.try_exists().map_err(|e| e.to_string())? {
        return Ok(());
    }
    for entry in std::fs::read_dir(dir).map_err(|e| e.to_string())? {
        let p = entry.map_err(|e| e.to_string())?.path();
        if snapshot_name(&p).is_some() {
            std::fs::remove_file(p).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// TOML needs a table at the top level: the state goes under `state`.
mod codec {
    use serde::{Serialize, de::DeserializeOwned};

    #[derive(serde::Serialize, serde::Deserialize)]
    struct Wrap<T> {
        state: T,
    }

    pub fn to_string<T: Serialize>(v: &T) -> Option<String> {
        toml::to_string(&Wrap { state: v }).ok()
    }

    pub fn from_str<T: DeserializeOwned>(s: &str) -> Option<T> {
        toml::from_str::<Wrap<T>>(s).ok().map(|w| w.state)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::LocalOpts;
    use crate::ssh::{AuthMethod, SshTarget};

    #[test]
    fn old_sessions_keep_the_sidebar() {
        let s: SavedState = codec::from_str("[state]\n[[state.windows]]\nactive = 0\n").unwrap();
        assert!(s.windows[0].show_sidebar);
        assert_eq!(s.windows[0].bounds, None);
    }

    /// Sessions saved before panes knew their profile still load.
    #[test]
    fn old_leaves_have_no_profile() {
        let text = "[state]\n[[state.windows]]\nactive = 0\n[[state.windows.tabs]]\n[state.windows.tabs.root]\n\
                    kind = \"leaf\"\ntitle = \"zsh\"\ncolor = [1, 2, 3]\n\
                    [state.windows.tabs.root.launch]\ntype = \"local\"\n";
        let s: SavedState = codec::from_str(text).unwrap();
        let SavedPane::Leaf { profile, title, .. } = &s.windows[0].tabs[0].root else {
            panic!("not a leaf")
        };
        assert_eq!(title, "zsh");
        assert_eq!(*profile, None);
        // And a pane without a profile writes no `profile` key.
        assert!(!codec::to_string(&s).unwrap().contains("profile"));
    }

    #[test]
    fn roundtrip() {
        let leaf = |launch| SavedPane::Leaf {
            script: vec![crate::script::Step {
                expect: "$ ".into(),
                send: "cd /srv".into(),
            }],
            title: "t".into(),
            color: [1, 2, 3],
            launch,
            terminal: crate::term_options::TermOptions {
                font_family: "Menlo".into(),
                bell: crate::term_options::Bell::Sound,
                ..Default::default()
            },
            snapshot: None,
            profile: None,
        };
        let with_profile = |mut p: SavedPane| {
            if let SavedPane::Leaf { profile, .. } = &mut p {
                *profile = Some("p-web".into());
            }
            p
        };
        let s = SavedState {
            windows: vec![SavedWindow {
                bounds: Some([10.0, 20.0, 900.0, 600.0]),
                maximized: false,
                show_sidebar: false,
                active: 1,
                tabs: vec![
                    SavedTab {
                        title: Some("Mi pestaña".into()),
                        color: None,
                        root: leaf(Launch::Local(LocalOpts {
                            cwd: Some("/tmp".into()),
                            ..Default::default()
                        })),
                    },
                    SavedTab {
                        title: None,
                        color: Some([9, 9, 9]),
                        root: SavedPane::Split {
                            row: true,
                            ratio: 0.3,
                            a: Box::new(with_profile(leaf(Launch::Ssh(SshTarget {
                                alias: Some("web".into()),
                                host: "10.0.0.1".into(),
                                port: 22,
                                user: "ana".into(),
                                identity_files: vec![],
                                proxy_jump: None,
                                auth: AuthMethod::Auto,
                                keychain_id: Some("p1".into()),
                                forwards: vec![crate::forward::Forward {
                                    kind: crate::forward::ForwardKind::Local,
                                    spec: "8080:db:5432".into(),
                                }],
                                agent_forward: true,
                                ..Default::default()
                            })))),
                            b: Box::new(leaf(Launch::Serial {
                                device: "/dev/cu.x".into(),
                                baud: 9600,
                                options: Default::default(),
                            })),
                        },
                    },
                ],
            }],
        };
        let text = codec::to_string(&s).unwrap();
        assert!(text.contains("profile = \"p-web\""), "{text}");
        assert_eq!(codec::from_str::<SavedState>(&text), Some(s), "{text}");
    }

    #[test]
    fn restore_once_counts_once() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-restore-once-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let marker = dir.join("cefiro-terminal/restore-once");
        assert!(!take_at(&marker), "no mark yet");
        mark_at(&marker).unwrap();
        mark_at(&marker).unwrap();
        assert!(take_at(&marker));
        assert!(!take_at(&marker), "only once");
        assert!(!marker.exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshot_id_validation_rejects_traversal() {
        assert!(is_valid_snapshot_id("snap-abc_123"));
        assert!(!is_valid_snapshot_id(""));
        assert!(!is_valid_snapshot_id("../etc/passwd"));
        assert!(!is_valid_snapshot_id("a/b"));
        assert!(!is_valid_snapshot_id("a.bin"));
    }

    fn proxied_leaf(profile: Option<&str>) -> SavedPane {
        let mut gw = crate::gateway::Gateway::new_socks5();
        gw.name = "outer".into();
        if let crate::gateway::GatewayKind::Proxy { proxy } = &mut gw.kind {
            proxy.value = "gwuser:synthetic-gw@10.0.0.2:1080".into();
        }
        let mut inner = gw.clone();
        inner.via = Some(Box::new(gw));
        if let crate::gateway::GatewayKind::Proxy { proxy } = &mut inner.kind {
            proxy.value = "inner:synthetic-inner@10.0.0.3:1080".into();
        }
        SavedPane::Leaf {
            title: "t".into(),
            color: [1, 2, 3],
            launch: Launch::Ssh(SshTarget {
                host: "10.0.0.1".into(),
                port: 22,
                user: "ana".into(),
                proxy: crate::proxy::Proxy {
                    kind: crate::proxy::ProxyKind::Http,
                    value: "ana:synthetic-own@10.0.0.9:3128".into(),
                    keychain_id: None,
                },
                gateway: Some(inner),
                ..Default::default()
            }),
            script: vec![],
            terminal: Default::default(),
            snapshot: None,
            profile: profile.map(Into::into),
        }
    }

    fn one_window(root: SavedPane) -> SavedState {
        SavedState {
            windows: vec![SavedWindow {
                tabs: vec![SavedTab {
                    title: None,
                    color: None,
                    root,
                }],
                ..Default::default()
            }],
        }
    }

    /// D01: no proxy password (own, gateway or nested gateway) reaches
    /// session.toml, while the addresses and accounts stay.
    #[test]
    fn sessions_never_store_proxy_passwords() {
        let _dir = crate::profiles::test_dir::fresh("session-scrub");
        let state = one_window(proxied_leaf(None));
        save(&state).unwrap();
        let text = std::fs::read_to_string(path().unwrap()).unwrap();
        assert!(!text.contains("synthetic"), "{text}");
        assert!(text.contains("ana@10.0.0.9:3128"), "{text}");
        assert!(
            text.contains("inner@10.0.0.3:1080") && text.contains("gwuser@10.0.0.2:1080"),
            "{text}"
        );
    }

    /// D01: an older session file is cleaned, and a pane opened from a
    /// profile gets that profile's proxy (its Keychain account) back.
    #[test]
    fn old_sessions_are_cleaned_and_refilled_from_profiles() {
        let _dir = crate::profiles::test_dir::fresh("session-refill");
        let pid = crate::profiles::new_id("psess");
        let mut store = crate::profiles::Store::default();
        let mut p = crate::profiles::Profile::new_ssh(None, "10.0.0.1");
        p.id = pid.clone();
        let account = crate::proxy::keychain_account(&pid);
        if let crate::profiles::ProfileKind::Ssh { proxy, .. } = &mut p.kind {
            *proxy = crate::proxy::Proxy {
                kind: crate::proxy::ProxyKind::Http,
                value: "ana@10.0.0.9:3128".into(),
                keychain_id: Some(account.clone()),
            };
        }
        store.profiles.push(p);
        store.save().unwrap();
        let old = codec::to_string(&one_window(SavedPane::Split {
            row: true,
            ratio: 0.5,
            a: Box::new(proxied_leaf(Some(&pid))),
            b: Box::new(proxied_leaf(None)),
        }))
        .unwrap();
        let file = path().unwrap();
        crate::profiles::atomic_write_private(&file, &old).unwrap();

        let loaded = load().unwrap();
        let SavedPane::Split { a, b, .. } = &loaded.windows[0].tabs[0].root else {
            panic!()
        };
        let own = |p: &SavedPane| match p {
            SavedPane::Leaf {
                launch: Launch::Ssh(t), ..
            } => t.proxy.clone(),
            _ => panic!(),
        };
        assert_eq!(own(a).keychain_id.as_deref(), Some(account.as_str()));
        assert_eq!(own(a).value, "ana@10.0.0.9:3128");
        // An orphan pane keeps its old address for this run only.
        assert_eq!(own(b).inline_password().as_deref(), Some("synthetic-own"));
        scrub_file_at(&file);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(!text.contains("synthetic"), "{text}");
        // A file saved meanwhile is newer: the clean-up leaves it alone.
        scrub_file_at(&file);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    }
}
