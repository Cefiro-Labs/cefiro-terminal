//! Persistent SFTP editor checkouts. A lease belongs to one terminal at a time.
//! Restored checkouts never send data until the user explicitly retries.
//! Each records the remote content it started from (SHA-256), so a save never
//! replaces a file someone else changed, even with the same size and second.
//! Unsent edits outlive their profile or route: they are offered again, never
//! sent, until saved elsewhere, used with the current connection or discarded.
use super::*;
use std::fs::{DirBuilder, File};
use std::os::unix::fs::DirBuilderExt;

/// Size and modification time of a file on the server.
pub(super) type Stamp = (Option<u64>, Option<u32>);

pub(super) async fn remote_stamp(s: &SftpSession, path: &str) -> Result<Stamp, String> {
    let a = s.symlink_metadata(path.to_owned()).await.map_err(|e| e.to_string())?;
    if a.is_symlink() || (a.permissions.is_some() && !a.is_regular()) {
        return Err(tr!("Choose a regular file to edit locally.").into());
    }
    Ok((a.size, a.mtime))
}

pub fn edit_scope(target: &crate::ssh::SshTarget, profile: Option<&str>) -> String {
    crate::route::fingerprint(&(profile, crate::route::route(&Launch::Ssh(target.clone()))))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile_id: Option<String>,
    remote: String,
    stamp: Stamp,
    modified: Option<SystemTime>,
    /// SHA-256 (hex) of the remote content the local copy started from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    digest: Option<String>,
    /// `user@host:port` it was edited on, to name it and find it again once
    /// its profile or route is gone.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    host: String,
    /// Its profile was deleted while it had unsent changes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    orphaned: bool,
    /// Temporary copy on the server of a save the connection cut off, to
    /// remove once there is a connection again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    leftover: Option<String>,
}

/// Where a checkout was edited, compared with the panel showing it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Origin {
    /// This connection and route: its saves go to this server.
    Here,
    /// The same profile or address through another route: never sent from here
    /// unless the user chooses to use it with this connection.
    OtherRoute,
    /// Its profile was deleted: it can only be saved elsewhere or discarded.
    Deleted,
}

/// An exclusive lock on a checkout directory. A concurrently starting shell
/// can inherit the descriptor between fork and exec. Closing our copy alone
/// would leave the lock held and a subsequent recovery could skip the edit.
struct Lease(File);

impl Lease {
    fn try_acquire(dir: &Path) -> Option<Self> {
        let file = File::open(dir).ok()?;
        file.try_lock().ok()?;
        Some(Self(file))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

pub(super) struct Editing {
    pub local: PathBuf,
    pub remote: String,
    pub busy: bool,
    pub paused: bool,
    pub conflict: bool,
    /// The last save failed because the server doesn't let a finished copy
    /// take its place.
    pub no_room: bool,
    /// The user agreed to write straight into the file.
    pub in_place: bool,
    pub origin: Origin,
    dir: PathBuf,
    lease: Option<Lease>,
    observed: Option<FileState>,
    record: Record,
    discard: bool,
}

fn root() -> std::io::Result<PathBuf> {
    dirs::data_local_dir()
        .map(|p| p.join("Cefiro Terminal/edits"))
        .ok_or_else(|| std::io::Error::other(tr!("Application Support is unavailable.")))
}

// An atomic replacement or a write restoring mtime still changes inode or ctime.
#[derive(PartialEq, Eq)]
struct FileState(u64, u64, u64, i64, i64);
fn state(path: &Path) -> Option<FileState> {
    use std::os::unix::fs::MetadataExt;
    let m = path.symlink_metadata().ok()?;
    m.is_file()
        .then(|| FileState(m.dev(), m.ino(), m.len(), m.ctime(), m.ctime_nsec()))
}

// Only a stable, byte-for-byte match authorizes automatic removal. The caller
// holds the directory lease throughout and runs on a worker.
fn verified(path: &Path, digest: Option<&str>) -> Option<FileState> {
    use sha2::{Digest, Sha256};
    let expected = digest?;
    let before = state(path)?;
    if path.parent()?.is_symlink() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = std::io::Read::read(&mut file, &mut buffer).ok()?;
        if n == 0 {
            break;
        }
        hash.update(&buffer[..n]);
    }
    if hex(&hash.finalize()) != expected || state(path)? != before {
        return None;
    }
    Some(before)
}

impl Editing {
    pub fn new(scope: &str, profile_id: Option<&str>, host: &str, remote: &str, name: &str) -> std::io::Result<Self> {
        Self::create(root()?, scope, profile_id, host, remote, name)
    }
    pub(super) fn create(
        root: PathBuf,
        scope: &str,
        profile_id: Option<&str>,
        host: &str,
        remote: &str,
        name: &str,
    ) -> std::io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(&root)?;
        let dir = root.join(crate::profiles::new_id("e"));
        DirBuilder::new().mode(0o700).create(&dir)?;
        let lease = File::open(&dir)?;
        lease.lock()?;
        let lease = Lease(lease);
        DirBuilder::new().mode(0o700).create(dir.join("data"))?;
        let local = dir.join("data").join(&*local_name(name));
        let record = Record {
            scope: scope.into(),
            profile_id: profile_id.map(str::to_owned),
            remote: remote.into(),
            stamp: (None, None),
            modified: None,
            digest: None,
            host: host.into(),
            orphaned: false,
            leftover: None,
        };
        Ok(Self {
            dir,
            local,
            remote: remote.into(),
            record,
            lease: Some(lease),
            observed: None,
            busy: false,
            paused: false,
            conflict: false,
            no_room: false,
            in_place: false,
            origin: Origin::Here,
            discard: true,
        })
    }
    pub fn stamp(&self) -> Stamp {
        self.record.stamp
    }
    /// SHA-256 (hex) of the remote content the local copy started from, when known.
    pub fn digest(&self) -> Option<String> {
        self.record.digest.clone()
    }
    /// `user@host:port` it was edited on (empty for checkouts older than this field).
    pub fn host(&self) -> &str {
        &self.record.host
    }
    pub fn leftover(&self) -> Option<String> {
        self.record.leftover.clone()
    }
    /// Note (or forget) what a cut-off save left on the server.
    pub fn set_leftover(&mut self, part: Option<String>) {
        if self.record.leftover != part {
            self.record.leftover = part;
            let _ = self.save();
        }
    }
    pub fn dirty(&self) -> bool {
        self.observed.is_none() || state(&self.local) != self.observed || mtime(&self.local) != self.record.modified
    }
    pub fn check_route(&mut self, scope: &str) {
        if self.origin == Origin::Here && self.record.scope != scope {
            self.origin = Origin::OtherRoute;
            self.paused = true;
        }
    }
    /// The local copy now matches the server's `stamp` and content `digest`.
    pub fn record(&mut self, stamp: Stamp, digest: Option<String>, modified: Option<SystemTime>) -> Result<(), String> {
        if modified.is_none() {
            return Err(tr!("Local copy is unavailable.").into());
        }
        self.observed = state(&self.local);
        self.record.modified = modified;
        self.record.stamp = stamp;
        self.record.digest = digest;
        self.save()?;
        self.discard = false;
        Ok(())
    }
    fn save(&self) -> Result<(), String> {
        let json = serde_json::to_string(&self.record).map_err(|e| e.to_string())?;
        crate::profiles::atomic_write_private(&self.dir.join("edit.json"), &json)?;
        Ok(())
    }
    /// Use a checkout from another route (or a deleted profile) with this
    /// connection. It stays paused: the next retry compares the server's file
    /// with what the copy started from and asks before replacing a changed one.
    pub fn adopt(&mut self, scope: &str, profile_id: Option<&str>, host: &str) -> Result<(), String> {
        let before = (
            std::mem::replace(&mut self.record.scope, scope.into()),
            std::mem::replace(&mut self.record.profile_id, profile_id.map(str::to_owned)),
            std::mem::replace(&mut self.record.host, host.into()),
            std::mem::replace(&mut self.record.orphaned, false),
        );
        // A temporary remote file belongs to the old server only.
        let leftover = (before.0 != scope).then(|| self.record.leftover.take());
        if let Err(e) = self.save() {
            if let Some(part) = leftover {
                self.record.leftover = part;
            }
            (
                self.record.scope,
                self.record.profile_id,
                self.record.host,
                self.record.orphaned,
            ) = before;
            return Err(e);
        }
        self.origin = Origin::Here;
        self.paused = true;
        Ok(())
    }
    pub fn discard(mut self) {
        self.discard = true;
    }
    /// The checkouts of this connection (`scope`), paused, followed by those
    /// with unsent changes from another route of the same profile or address
    /// (`host`) or from a deleted profile.
    pub fn recover(scope: &str, profile_id: Option<&str>, host: &str) -> Vec<Self> {
        let Ok(dirs) = root().and_then(std::fs::read_dir) else {
            return vec![];
        };
        Self::recover_in(dirs, scope, profile_id, host)
    }
    pub(super) fn recover_in(dirs: std::fs::ReadDir, scope: &str, profile_id: Option<&str>, host: &str) -> Vec<Self> {
        let mut found: Vec<Self> = dirs
            .flatten()
            .filter(|d| d.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|d| Self::load(d.path()))
            .filter_map(|mut e| {
                e.observed = verified(&e.local, e.record.digest.as_deref());
                e.origin = if e.record.orphaned {
                    Origin::Deleted
                } else if e.record.scope == scope {
                    Origin::Here
                } else if !e.dirty() {
                    // Nothing unsent: nothing to offer from elsewhere.
                    return None;
                } else if profile_id.is_some_and(|p| e.record.profile_id.as_deref() == Some(p))
                    || (!e.record.host.is_empty() && e.record.host == host)
                {
                    Origin::OtherRoute
                } else {
                    return None;
                };
                Some(e)
            })
            .collect();
        found.sort_by_key(|e| e.origin != Origin::Here);
        found
    }
    fn load(dir: PathBuf) -> Option<Self> {
        let lease = Lease::try_acquire(&dir)?;
        let record: Record = serde_json::from_slice(&std::fs::read(dir.join("edit.json")).ok()?).ok()?;
        let name = validate_remote_name(record.remote.rsplit('/').next()?).ok()?;
        let local = dir.join("data").join(&*local_name(name));
        if !local.symlink_metadata().ok()?.is_file() || dir.join("data").is_symlink() {
            return None;
        }
        Some(Self {
            dir,
            local,
            remote: record.remote.clone(),
            record,
            lease: Some(lease),
            observed: None,
            busy: false,
            paused: true,
            conflict: false,
            no_room: false,
            in_place: false,
            origin: Origin::Here,
            discard: false,
        })
    }
}

/// Copy the local copy of an edit to `to` (recovery to a file of the user's
/// choosing). The bytes go to a new file next to it first, so `to` is either
/// left as it was or replaced whole; the save panel already asked before
/// replacing it.
pub(super) fn save_copy(from: &Path, to: &Path) -> std::io::Result<()> {
    let mut src = File::open(from)?;
    let name = to.file_name().ok_or_else(|| std::io::Error::other("no file name"))?;
    let tmp = to.with_file_name(format!(
        ".{}.{}",
        name.to_string_lossy(),
        crate::profiles::new_id("part")
    ));
    let mut dst = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    quarantine(&dst);
    let res = std::io::copy(&mut src, &mut dst)
        .and_then(|_| dst.sync_all())
        .and_then(|_| std::fs::rename(&tmp, to));
    if res.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    res
}

/// A profile was deleted: drop its unlocked editor checkouts that have
/// nothing unsent, and keep the others (marked as such) to be recovered.
pub(crate) fn delete_profile_checkouts(profile_id: &str) {
    // Those open in a tab are locked: they are marked when it closes.
    let mut gone = GONE.lock().unwrap_or_else(|e| e.into_inner());
    if !gone.iter().any(|p| p == profile_id) {
        gone.push(profile_id.to_owned());
    }
    drop(gone);
    let Ok(dirs) = root().and_then(std::fs::read_dir) else {
        return;
    };
    let id = profile_id.to_owned();
    runtime().spawn_blocking(move || forget_profile_in(dirs, &id));
}

/// Profiles deleted since Cefiro Terminal started.
static GONE: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

fn forget_profile_in(dirs: std::fs::ReadDir, profile_id: &str) {
    for entry in dirs.flatten() {
        let dir = entry.path();
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Some(_lease) = Lease::try_acquire(&dir) else {
            continue;
        };
        let Ok(bytes) = std::fs::read(dir.join("edit.json")) else {
            continue;
        };
        let Ok(mut record) = serde_json::from_slice::<Record>(&bytes) else {
            continue;
        };
        if record.profile_id.as_deref() != Some(profile_id) {
            continue;
        }
        let clean = validate_remote_name(record.remote.rsplit('/').next().unwrap_or_default())
            .ok()
            .map(|name| dir.join("data").join(&*local_name(name)))
            .is_some_and(|local| verified(&local, record.digest.as_deref()).is_some());
        if !clean {
            record.orphaned = true;
            if let Ok(json) = serde_json::to_string(&record) {
                let _ = crate::profiles::atomic_write_private(&dir.join("edit.json"), &json);
            }
        } else {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
impl Drop for Editing {
    fn drop(&mut self) {
        if self.discard {
            let _ = std::fs::remove_dir_all(&self.dir);
            return;
        }
        let gone = self
            .record
            .profile_id
            .as_ref()
            .is_some_and(|p| GONE.lock().unwrap_or_else(|e| e.into_inner()).contains(p));
        if gone && !self.record.orphaned {
            self.record.orphaned = true;
            let _ = self.save();
        }
        if !self.paused && !self.busy && !self.dirty() {
            let lease = self.lease.take();
            let (dir, local, digest) = (self.dir.clone(), self.local.clone(), self.record.digest.take());
            let cleanup = move || {
                let _lease = lease;
                if verified(&local, digest.as_deref()).is_some() {
                    let _ = std::fs::remove_dir_all(dir);
                }
            };
            #[cfg(test)]
            cleanup();
            #[cfg(not(test))]
            runtime().spawn_blocking(cleanup);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[::core::prelude::v1::test]
    fn failed_edit_is_private_recoverable_and_paused() {
        let root = std::env::temp_dir().join(crate::profiles::new_id("test-edit"));
        let mut e = Editing::create(root.clone(), "host1", Some("p1"), "u@h:22", "/x/a", "a").unwrap();
        let dir = e.dir.clone();
        std::fs::write(&e.local, b"first").unwrap();
        e.record((Some(5), Some(1)), Some("ab".into()), mtime(&e.local))
            .unwrap();
        std::fs::write(&e.local, b"pending").unwrap();
        e.paused = true;
        assert!(Editing::load(dir.clone()).is_none(), "locked while open");
        drop(e);
        let all = |scope: &str, p: Option<&str>, host: &str| {
            Editing::recover_in(std::fs::read_dir(&root).unwrap(), scope, p, host)
        };
        assert!(all("host2", Some("p2"), "v@w:22").is_empty());
        let e = all("host1", Some("p1"), "u@h:22").pop().unwrap();
        assert!(e.paused && e.origin == Origin::Here);
        assert_eq!(e.digest().as_deref(), Some("ab"));
        assert_eq!(std::fs::read(&e.local).unwrap(), b"pending");
        e.discard();
        assert!(!dir.exists());
        std::fs::remove_dir(root).unwrap();
    }

    /// A profile deleted while its tab was open (its checkout locked) leaves
    /// the unsent changes marked when the tab closes.
    #[::core::prelude::v1::test]
    fn edits_open_when_their_profile_goes() {
        let root = std::env::temp_dir().join(crate::profiles::new_id("test-edit-open"));
        let id = crate::profiles::new_id("p");
        let mut e = Editing::create(root.clone(), "s1", Some(&id), "u@h:22", "/x/a", "a").unwrap();
        std::fs::write(&e.local, b"first").unwrap();
        e.record((Some(5), Some(1)), None, Some(SystemTime::UNIX_EPOCH))
            .unwrap();
        delete_profile_checkouts(&id);
        assert!(!e.record.orphaned && e.dirty());
        drop(e);
        let found = Editing::recover_in(std::fs::read_dir(&root).unwrap(), "s2", None, "other").pop();
        let found = found.expect("offered from any connection");
        assert_eq!(found.origin, Origin::Deleted);
        found.discard();
        std::fs::remove_dir(root).unwrap();
    }

    /// A route change or a deleted profile never loses unsent changes: the
    /// checkout comes back from elsewhere (never to be sent from there), its
    /// bytes intact, and can be saved to a file or used with this connection.
    #[::core::prelude::v1::test]
    fn unsent_edits_outlive_their_route_and_profile() {
        let root = std::env::temp_dir().join(crate::profiles::new_id("test-edit-route"));
        let all = |scope: &str, p: Option<&str>, host: &str| {
            Editing::recover_in(std::fs::read_dir(&root).unwrap(), scope, p, host)
        };
        let mut sent = Editing::create(root.clone(), "via-vpn", Some("p1"), "u@h:22", "/etc/clean", "clean").unwrap();
        std::fs::write(&sent.local, b"saved").unwrap();
        sent.record(
            (Some(5), Some(1)),
            Some(runtime().block_on(local_digest_hex(&sent.local)).unwrap()),
            mtime(&sent.local),
        )
        .unwrap();
        let sent_dir = sent.dir.clone();
        sent.paused = true;
        drop(sent);
        let mut e = Editing::create(
            root.clone(),
            "via-vpn",
            Some("p1"),
            "u@h:22",
            "/etc/app.conf",
            "app.conf",
        )
        .unwrap();
        std::fs::write(&e.local, b"base").unwrap();
        e.record((Some(4), Some(1)), Some("cafe".into()), mtime(&e.local))
            .unwrap();
        std::fs::write(&e.local, b"unsent change").unwrap();
        File::options()
            .write(true)
            .open(&e.local)
            .unwrap()
            .set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000))
            .unwrap();
        e.paused = true;
        let dir = e.dir.clone();
        drop(e);

        // The profile now goes through a jump host: another scope, same profile.
        let mut found = all("via-jump", Some("p1"), "u@h:22");
        assert_eq!(found.len(), 1, "only the one with unsent changes");
        let e = found.pop().unwrap();
        assert_eq!(e.origin, Origin::OtherRoute);
        drop(e);
        // Another profile at the same address sees it too; an unrelated one doesn't.
        let same_host = all("x", None, "u@h:22");
        assert_eq!(same_host.len(), 1);
        // A shell starting concurrently can inherit the open directory until
        // exec. Keep a duplicate descriptor alive across the profile deletion.
        let inherited = same_host[0].lease.as_ref().unwrap().0.try_clone().unwrap();
        drop(same_host);
        assert!(all("x", Some("p9"), "z@q:22").is_empty());

        // The profile is deleted: the clean checkout goes, the unsent one stays.
        forget_profile_in(std::fs::read_dir(&root).unwrap(), "p1");
        assert!(!sent_dir.exists() && dir.exists());
        drop(inherited);
        let mut e = all("x", Some("p9"), "z@q:22")
            .pop()
            .expect("an unsent edit must be recoverable after deleting its profile");
        assert_eq!(e.origin, Origin::Deleted);
        let copy = root.join("recovered.conf");
        save_copy(&e.local, &copy).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"unsent change");
        // Replacing (the save panel asked) is whole, and leaves nothing behind.
        std::fs::write(&copy, b"older file").unwrap();
        save_copy(&e.local, &copy).unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"unsent change");
        let litter: Vec<_> = std::fs::read_dir(&root)
            .unwrap()
            .flatten()
            .filter(|d| d.file_name().to_string_lossy().starts_with(".recovered"))
            .collect();
        assert!(litter.is_empty());
        // A copy that can't be written leaves the destination alone.
        assert!(save_copy(&root.join("missing"), &copy).is_err());
        assert_eq!(std::fs::read(&copy).unwrap(), b"unsent change");
        std::fs::remove_file(&copy).unwrap();

        // Used here: it belongs to this connection now, paused, its base kept.
        e.set_leftover(Some("/tmp/old-server.part".into()));
        e.adopt("new-scope", Some("p9"), "z@q:22").unwrap();
        assert_eq!(e.leftover(), None);
        assert!(e.paused && e.origin == Origin::Here);
        drop(e);
        let e = all("new-scope", Some("p9"), "z@q:22").pop().unwrap();
        assert_eq!(e.origin, Origin::Here);
        assert_eq!(e.digest().as_deref(), Some("cafe"));
        assert_eq!(std::fs::read(&e.local).unwrap(), b"unsent change");
        e.discard();
        std::fs::remove_dir_all(root).unwrap();
    }

    #[::core::prelude::v1::test]
    fn gateway_endpoint_changes_scope() {
        let mut g = crate::gateway::Gateway::new_socks5();
        let scoped = |gw| {
            super::edit_scope(
                &crate::ssh::SshTarget {
                    host: "db.lan".into(),
                    port: 22,
                    user: "a".into(),
                    gateway: Some(gw),
                    ..Default::default()
                },
                Some("p"),
            )
        };
        let before = scoped(g.clone());
        let crate::gateway::GatewayKind::Proxy { proxy } = &mut g.kind else {
            panic!()
        };
        proxy.value = "new-gateway.example:1080".into();
        assert_ne!(before, scoped(g));
    }

    #[::core::prelude::v1::test]
    fn restoring_mtime_cannot_discard_unsent_bytes() {
        let root = std::env::temp_dir().join(crate::profiles::new_id("checkout-probe"));
        let mut edit = Editing::create(root.clone(), "route", Some("profile"), "a@db", "/d/c", "c").unwrap();
        let file = edit.local.clone();
        std::fs::write(&file, b"base").unwrap();
        let original = mtime(&file).unwrap();
        let digest = crate::ssh::runtime()
            .block_on(crate::sftp_panel::local_digest_hex(&file))
            .unwrap();
        edit.record((Some(4), Some(42)), Some(digest), Some(original)).unwrap();
        std::fs::write(&file, b"edit").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(original)
            .unwrap();
        assert_eq!(mtime(&file), Some(original));
        assert_eq!(std::fs::read(&file).unwrap(), b"edit");
        assert!(edit.dirty());
        drop(edit);
        assert!(file.exists());
        let recovered = Editing::recover_in(std::fs::read_dir(&root).unwrap(), "route", None, "a@db")
            .pop()
            .unwrap();
        assert!(recovered.dirty());
        recovered.discard();
        std::fs::remove_dir(root).unwrap();
    }
}
