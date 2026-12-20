//! Persistent SFTP editor checkouts. A lease belongs to one terminal at a time.
//! Restored checkouts never send data until the user explicitly retries.
use super::*;
use std::fs::{DirBuilder, File};
use std::os::unix::fs::DirBuilderExt;

type Stamp = (Option<u64>, Option<u32>);

pub(super) async fn remote_stamp(s: &SftpSession, path: &str) -> Result<Stamp, String> {
    let a = s.symlink_metadata(path.to_owned()).await.map_err(|e| e.to_string())?;
    if a.is_symlink() || (a.permissions.is_some() && !a.is_regular()) {
        return Err(tr!("Choose a regular file to edit locally.").into());
    }
    Ok((a.size, a.mtime))
}

pub fn edit_scope(target: &crate::ssh::SshTarget, profile: Option<&str>) -> String {
    use sha2::{Digest, Sha256};
    let route = target
        .gateway
        .as_ref()
        .map(|g| g.hops().into_iter().map(|h| &h.id).collect::<Vec<_>>());
    let bytes = serde_json::to_vec(&(
        profile,
        &target.host,
        target.port,
        &target.user,
        route,
        &target.proxy_jump,
        &target.proxy,
    ))
    .expect("SSH route is serializable");
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Record {
    scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    profile_id: Option<String>,
    remote: String,
    stamp: Stamp,
    modified: Option<SystemTime>,
}

pub(super) struct Editing {
    pub local: PathBuf,
    pub remote: String,
    pub busy: bool,
    pub paused: bool,
    pub conflict: bool,
    dir: PathBuf,
    _lease: File,
    record: Record,
    discard: bool,
}

fn root() -> std::io::Result<PathBuf> {
    dirs::data_local_dir()
        .map(|p| p.join("Cefiro Terminal/edits"))
        .ok_or_else(|| std::io::Error::other(tr!("Application Support is unavailable.")))
}

impl Editing {
    pub fn new(scope: &str, profile_id: Option<&str>, remote: &str, name: &str) -> std::io::Result<Self> {
        Self::create(root()?, scope, profile_id, remote, name)
    }
    fn create(root: PathBuf, scope: &str, profile_id: Option<&str>, remote: &str, name: &str) -> std::io::Result<Self> {
        DirBuilder::new().recursive(true).mode(0o700).create(&root)?;
        let dir = root.join(crate::profiles::new_id("e"));
        DirBuilder::new().mode(0o700).create(&dir)?;
        let lease = File::open(&dir)?;
        lease.lock()?;
        DirBuilder::new().mode(0o700).create(dir.join("data"))?;
        let local = dir.join("data").join(name);
        let record = Record {
            scope: scope.into(),
            profile_id: profile_id.map(str::to_owned),
            remote: remote.into(),
            stamp: (None, None),
            modified: None,
        };
        Ok(Self {
            dir,
            local,
            remote: remote.into(),
            record,
            _lease: lease,
            busy: false,
            paused: false,
            conflict: false,
            discard: true,
        })
    }
    pub fn stamp(&self) -> Stamp {
        self.record.stamp
    }
    pub fn dirty(&self) -> bool {
        mtime(&self.local) != self.record.modified
    }
    pub fn record(&mut self, stamp: Stamp, modified: Option<SystemTime>) -> Result<(), String> {
        if modified.is_none() {
            return Err(tr!("Local copy is unavailable.").into());
        }
        self.record.modified = modified;
        self.record.stamp = stamp;
        let json = serde_json::to_string(&self.record).map_err(|e| e.to_string())?;
        crate::profiles::atomic_write_private(&self.dir.join("edit.json"), &json)?;
        self.discard = false;
        Ok(())
    }
    pub fn discard(mut self) {
        self.discard = true;
    }
    pub fn recover(scope: &str) -> Vec<Self> {
        let Ok(dirs) = root().and_then(std::fs::read_dir) else {
            return vec![];
        };
        dirs.flatten()
            .filter(|d| d.file_type().is_ok_and(|t| t.is_dir()))
            .filter_map(|d| Self::load(d.path(), scope))
            .collect()
    }
    fn load(dir: PathBuf, scope: &str) -> Option<Self> {
        let lease = File::open(&dir).ok()?;
        lease.try_lock().ok()?;
        let record: Record = serde_json::from_slice(&std::fs::read(dir.join("edit.json")).ok()?).ok()?;
        if record.scope != scope {
            return None;
        }
        let name = validate_remote_name(record.remote.rsplit('/').next()?).ok()?;
        let local = dir.join("data").join(name);
        if !local.symlink_metadata().ok()?.is_file() || dir.join("data").is_symlink() {
            return None;
        }
        Some(Self {
            dir,
            local,
            remote: record.remote.clone(),
            record,
            _lease: lease,
            busy: false,
            paused: true,
            conflict: false,
            discard: false,
        })
    }
}

/// Remove unlocked editor checkouts belonging to a deleted profile.
pub(crate) fn delete_profile_checkouts(profile_id: &str) {
    let Ok(dirs) = root().and_then(std::fs::read_dir) else {
        return;
    };
    for entry in dirs.flatten() {
        let dir = entry.path();
        if !entry.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let Ok(lease) = File::open(&dir) else {
            continue;
        };
        if lease.try_lock().is_err() {
            continue;
        }
        let Ok(bytes) = std::fs::read(dir.join("edit.json")) else {
            continue;
        };
        let Ok(record) = serde_json::from_slice::<Record>(&bytes) else {
            continue;
        };
        if record.profile_id.as_deref() == Some(profile_id) {
            let _ = std::fs::remove_dir_all(&dir);
        }
    }
}
impl Drop for Editing {
    fn drop(&mut self) {
        if self.discard || (!self.paused && !self.busy && !self.dirty()) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[::core::prelude::v1::test]
    fn failed_edit_is_private_recoverable_and_paused() {
        let root = std::env::temp_dir().join(crate::profiles::new_id("test-edit"));
        let mut e = Editing::create(root.clone(), "host1", Some("p1"), "/x/a", "a").unwrap();
        let dir = e.dir.clone();
        std::fs::write(&e.local, b"first").unwrap();
        e.record((Some(5), Some(1)), mtime(&e.local)).unwrap();
        std::fs::write(&e.local, b"pending").unwrap();
        e.paused = true;
        assert!(Editing::load(dir.clone(), "host1").is_none());
        drop(e);
        assert!(Editing::load(dir.clone(), "host2").is_none());
        let e = Editing::load(dir.clone(), "host1").unwrap();
        assert!(e.paused);
        assert_eq!(std::fs::read(&e.local).unwrap(), b"pending");
        e.discard();
        assert!(!dir.exists());
        std::fs::remove_dir(root).unwrap();
    }
}
