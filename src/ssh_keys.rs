//! SSH keys from Cefiro Terminal: make an Ed25519 pair (optionally protected
//! by a passphrase) at a path the user chooses, and add a public key to
//! `~/.ssh/authorized_keys` on a server over the tab's SFTP (what
//! `ssh-copy-id` does).
//!
//! Only public keys leave the Mac: installing reads a `.pub` file, parses it
//! as a public key and sends that line alone. The server's file is appended
//! to, never rewritten: a key already there is reported and nothing changes,
//! and the result is read back to check the existing keys are intact.

use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use russh::keys::ssh_key::{Algorithm, HashAlg, LineEnding, PrivateKey, PublicKey, rand_core};
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::{FileAttributes, OpenFlags, StatusCode};

/// Largest `authorized_keys` read back; a bigger one is left for the user.
const MAX_AUTHORIZED_KEYS: u64 = 1024 * 1024;

/// The system's random generator (`arc4random_buf`, seeded by the kernel).
struct MacRng;

impl rand_core::TryRng for MacRng {
    type Error = core::convert::Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
        let mut b = [0u8; 4];
        self.try_fill_bytes(&mut b)?;
        Ok(u32::from_ne_bytes(b))
    }

    fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
        let mut b = [0u8; 8];
        self.try_fill_bytes(&mut b)?;
        Ok(u64::from_ne_bytes(b))
    }

    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
        // SAFETY: arc4random_buf writes exactly `len` bytes into the buffer.
        unsafe { libc::arc4random_buf(dst.as_mut_ptr().cast(), dst.len()) };
        Ok(())
    }
}

impl rand_core::TryCryptoRng for MacRng {}

/// A public key ready to install: its line and how it is told apart.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// `.pub` file it was read from.
    pub path: PathBuf,
    /// `type base64 comment`, as written to `authorized_keys`.
    pub line: String,
    /// `SHA256:…`
    pub fingerprint: String,
    /// `ED25519`, `RSA`… for the picker.
    pub kind: String,
    pub comment: String,
}

impl PublicKeyInfo {
    fn from_key(path: PathBuf, key: &PublicKey) -> Result<Self, String> {
        Ok(Self {
            path,
            line: key.to_openssh().map_err(|e| e.to_string())?,
            fingerprint: key.fingerprint(HashAlg::Sha256).to_string(),
            kind: match key.algorithm() {
                Algorithm::Ed25519 => "ED25519".into(),
                Algorithm::Rsa { .. } => "RSA".into(),
                Algorithm::Ecdsa { .. } => "ECDSA".into(),
                other => other.as_str().to_uppercase(),
            },
            comment: key.comment().to_string(),
        })
    }
}

/// Read a public key file. Anything else (a private key above all) is refused
/// before its content is looked at beyond the first line.
pub fn read_public_key(path: &Path) -> Result<PublicKeyInfo, String> {
    if path.extension().and_then(|e| e.to_str()) != Some("pub") {
        return Err(tr!("Choose a public key file (.pub).").into());
    }
    let meta = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if !meta.is_file() || meta.len() > 64 * 1024 {
        return Err(tr!("Choose a public key file (.pub).").into());
    }
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let line = text
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty() && !l.starts_with('#'));
    let Some(line) = line.filter(|l| !l.starts_with("-----")) else {
        return Err(tr!("This file doesn't hold an OpenSSH public key.").into());
    };
    let key =
        PublicKey::from_openssh(line).map_err(|_| tr!("This file doesn't hold an OpenSSH public key.").to_string())?;
    PublicKeyInfo::from_key(path.to_owned(), &key)
}

/// The public keys in `dir` (normally `~/.ssh`), by file name; unreadable
/// or invalid ones are left out.
pub fn public_keys_in(dir: &Path) -> Vec<PublicKeyInfo> {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut keys: Vec<PublicKeyInfo> = rd
        .flatten()
        .map(|d| d.path())
        .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("pub"))
        .filter_map(|p| read_public_key(&p).ok())
        .collect();
    keys.sort_by(|a, b| a.path.cmp(&b.path));
    keys
}

/// A free path for a new key in `dir`: `id_ed25519`, else `id_ed25519_2`…
pub fn free_key_path(dir: &Path) -> PathBuf {
    (1..)
        .map(|n| {
            if n == 1 {
                dir.join("id_ed25519")
            } else {
                dir.join(format!("id_ed25519_{n}"))
            }
        })
        .find(|p| p.symlink_metadata().is_err() && pub_path(p).symlink_metadata().is_err())
        .expect("some name is free")
}

/// `key` with `.pub` added.
pub fn pub_path(key: &Path) -> PathBuf {
    let mut s = key.as_os_str().to_owned();
    s.push(".pub");
    PathBuf::from(s)
}

/// `user@this-mac`, the usual comment of a new key.
pub fn default_comment() -> String {
    let user = std::env::var("USER").unwrap_or_default();
    let mut buf = [0u8; 256];
    // SAFETY: gethostname writes at most `len` bytes, NUL-terminated when it fits.
    let host = if unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len()) } == 0 {
        let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[..end])
            .trim_end_matches(".local")
            .to_string()
    } else {
        String::new()
    };
    match (user.is_empty(), host.is_empty()) {
        (false, false) => format!("{user}@{host}"),
        (false, true) => user,
        _ => host,
    }
}

/// Make an Ed25519 key pair at `dest` (private, 0600) and `dest.pub` (0644),
/// encrypted with `passphrase` unless it is empty. Never replaces a file: if
/// either exists it fails before writing anything. A missing folder is made
/// private (0700).
pub fn generate_ed25519(dest: &Path, passphrase: &str, comment: &str) -> Result<PublicKeyInfo, String> {
    let public = pub_path(dest);
    if dest.file_name().is_none() {
        return Err(tr!("Choose where to save the key.").into());
    }
    for p in [dest, &public] {
        if p.symlink_metadata().is_ok() {
            return Err(tr!("“{}” already exists. Choose another name.", p.display()));
        }
    }
    if let Some(parent) = dest.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let mut key = PrivateKey::random(&mut MacRng, Algorithm::Ed25519).map_err(|e| e.to_string())?;
    key.set_comment(comment.trim());
    let stored = if passphrase.is_empty() {
        key.clone()
    } else {
        key.encrypt(&mut MacRng, passphrase).map_err(|e| e.to_string())?
    };
    let private_text = stored.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?;
    let info = PublicKeyInfo::from_key(public.clone(), key.public_key())?;
    let write = |path: &Path, mode: u32, bytes: &[u8]| -> std::io::Result<()> {
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()
    };
    // A file that got there first is somebody else's: it stays.
    let discard = |path: &Path, e: &std::io::Error| {
        if e.kind() != std::io::ErrorKind::AlreadyExists {
            let _ = std::fs::remove_file(path);
        }
    };
    if let Err(e) = write(dest, 0o600, private_text.as_bytes()) {
        discard(dest, &e);
        return Err(format!("{}: {e}", dest.display()));
    }
    if let Err(e) = write(&public, 0o644, format!("{}\n", info.line).as_bytes()) {
        discard(&public, &e);
        let _ = std::fs::remove_file(dest);
        return Err(format!("{}: {e}", public.display()));
    }
    Ok(info)
}

/// What installing a key did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Installed {
    Added,
    /// The key was already in `authorized_keys`: nothing changed.
    AlreadyThere,
}

/// Stops an install before it writes.
#[derive(Clone, Default)]
pub struct CancelInstall(Arc<AtomicBool>);

impl CancelInstall {
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }

    fn check(&self) -> Result<(), String> {
        if self.0.load(Ordering::Relaxed) {
            Err(tr!("Cancelled").into())
        } else {
            Ok(())
        }
    }
}

/// The key's base64 blob, how `authorized_keys` lines are told apart
/// (whatever options or comment they carry).
fn key_blob(line: &str) -> Option<&str> {
    line.split_whitespace().nth(1)
}

/// Lines of `authorized_keys` that hold the key with this blob.
fn has_key(content: &str, blob: &str) -> bool {
    content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .any(|l| l.split_whitespace().any(|tok| tok == blob))
}

fn not_found(e: &russh_sftp::client::error::Error) -> bool {
    matches!(e, russh_sftp::client::error::Error::Status(s) if s.status_code == StatusCode::NoSuchFile)
}

/// Add the public key `line` to `~/.ssh/authorized_keys` of the SFTP
/// session's account. Makes `~/.ssh` (0700) and the file (0600) when they
/// are missing; otherwise appends after the existing keys, which it checks
/// are still there afterwards. Refuses a file that isn't a regular one.
pub async fn install_public_key(
    sftp: &SftpSession,
    line: &str,
    cancel: &CancelInstall,
) -> Result<(Installed, String), String> {
    // Only a public key goes out, rewritten from what was parsed.
    let key = PublicKey::from_openssh(line.trim()).map_err(|_| tr!("This isn't an OpenSSH public key.").to_string())?;
    let line = key.to_openssh().map_err(|e| e.to_string())?;
    let blob = key_blob(&line)
        .ok_or_else(|| tr!("This isn't an OpenSSH public key.").to_string())?
        .to_string();
    let home = sftp
        .canonicalize(".".to_string())
        .await
        .map_err(|e| e.to_string())?
        .to_string();
    let dir = format!("{}/.ssh", home.trim_end_matches('/'));
    let path = format!("{dir}/authorized_keys");
    cancel.check()?;
    match sftp.metadata(dir.clone()).await {
        Ok(a) if a.is_dir() => {}
        Ok(_) => return Err(tr!("{} on the server isn't a folder.", dir)),
        Err(e) if not_found(&e) => {
            sftp.create_dir(dir.clone()).await.map_err(|e| format!("{dir}: {e}"))?;
            let private = FileAttributes {
                permissions: Some(0o700),
                ..FileAttributes::empty()
            };
            sftp.set_metadata(dir.clone(), private)
                .await
                .map_err(|e| format!("{dir}: {e}"))?;
        }
        Err(e) => return Err(format!("{dir}: {e}")),
    }
    let existing = match sftp.symlink_metadata(path.clone()).await {
        Ok(a) => Some(a),
        Err(e) if not_found(&e) => None,
        Err(e) => return Err(format!("{path}: {e}")),
    };
    use tokio::io::{AsyncSeekExt, AsyncWriteExt};
    let Some(attrs) = existing else {
        cancel.check()?;
        // New file: nobody else's keys to keep.
        let mut f = sftp
            .open_with_flags_and_attributes(
                path.clone(),
                OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                FileAttributes {
                    permissions: Some(0o600),
                    ..FileAttributes::empty()
                },
            )
            .await
            .map_err(|e| format!("{path}: {e}"))?;
        f.write_all(format!("{line}\n").as_bytes())
            .await
            .map_err(|e| e.to_string())?;
        f.shutdown().await.map_err(|e| e.to_string())?;
        let after = sftp.read(path.clone()).await.map_err(|e| e.to_string())?;
        if after != format!("{line}\n").as_bytes() {
            return Err(tr!(
                "{} changed while the key was being added. Check it on the server.",
                path
            ));
        }
        return Ok((Installed::Added, path));
    };
    if !attrs.is_regular() {
        return Err(tr!("{} on the server isn't a regular file. Add the key by hand.", path));
    }
    if attrs.size.is_some_and(|n| n > MAX_AUTHORIZED_KEYS) {
        return Err(tr!(
            "{} on the server is too large to check. Add the key by hand.",
            path
        ));
    }
    let before = sftp.read(path.clone()).await.map_err(|e| format!("{path}: {e}"))?;
    let text = String::from_utf8_lossy(&before);
    if has_key(&text, &blob) {
        return Ok((Installed::AlreadyThere, path));
    }
    let addition = if before.is_empty() || before.ends_with(b"\n") {
        format!("{line}\n")
    } else {
        format!("\n{line}\n")
    };
    cancel.check()?;
    // At the end whether or not the server honours APPEND: never over a key.
    let mut f = sftp
        .open_with_flags(path.clone(), OpenFlags::WRITE | OpenFlags::APPEND)
        .await
        .map_err(|e| format!("{path}: {e}"))?;
    f.seek(std::io::SeekFrom::Start(before.len() as u64))
        .await
        .map_err(|e| e.to_string())?;
    f.write_all(addition.as_bytes()).await.map_err(|e| e.to_string())?;
    f.shutdown().await.map_err(|e| e.to_string())?;
    let after = sftp.read(path.clone()).await.map_err(|e| e.to_string())?;
    if !after.starts_with(&before) || !has_key(&String::from_utf8_lossy(&after[before.len()..]), &blob) {
        return Err(tr!(
            "{} changed while the key was being added. Check it on the server.",
            path
        ));
    }
    Ok((Installed::Added, path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(crate::profiles::new_id(name));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// A pair is made private, with the passphrase it was given, and never
    /// over an existing file.
    #[test]
    fn generates_private_keys_with_passphrase_and_never_overwrites() {
        let root = tmp("keys-gen");
        let dest = root.join("new/id_ed25519");
        let info = generate_ed25519(&dest, "correct horse", "tester@mac").unwrap();
        assert!(info.line.starts_with("ssh-ed25519 ") && info.line.ends_with(" tester@mac"));
        assert!(info.fingerprint.starts_with("SHA256:"));
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&dest), 0o600);
        assert_eq!(mode(&pub_path(&dest)), 0o644);
        assert_eq!(mode(dest.parent().unwrap()), 0o700);

        let stored = PrivateKey::read_openssh_file(&dest).unwrap();
        assert!(stored.is_encrypted());
        assert!(stored.decrypt("wrong").is_err());
        let plain = stored.decrypt("correct horse").unwrap();
        assert_eq!(plain.public_key().to_openssh().unwrap(), info.line);
        assert_eq!(read_public_key(&pub_path(&dest)).unwrap(), info);
        // OpenSSH reads it with the passphrase, and agrees on the fingerprint.
        let keygen = std::path::Path::new("/usr/bin/ssh-keygen");
        if keygen.exists() {
            let out = std::process::Command::new(keygen)
                .args(["-y", "-P", "correct horse", "-f"])
                .arg(&dest)
                .output()
                .unwrap();
            assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
            let derived = String::from_utf8_lossy(&out.stdout);
            assert_eq!(key_blob(derived.trim()), key_blob(&info.line));
            let wrong = std::process::Command::new(keygen)
                .args(["-y", "-P", "wrong", "-f"])
                .arg(&dest)
                .output()
                .unwrap();
            assert!(!wrong.status.success());
            let out = std::process::Command::new(keygen)
                .args(["-l", "-E", "sha256", "-f"])
                .arg(pub_path(&dest))
                .output()
                .unwrap();
            assert!(String::from_utf8_lossy(&out.stdout).contains(&info.fingerprint));
        }

        // Neither file is replaced, and nothing is half-written.
        let before = std::fs::read(&dest).unwrap();
        assert!(generate_ed25519(&dest, "", "x").is_err());
        assert_eq!(std::fs::read(&dest).unwrap(), before);
        let other = root.join("other");
        std::fs::write(pub_path(&other), "keep me").unwrap();
        assert!(generate_ed25519(&other, "", "x").is_err());
        assert!(!other.exists());
        assert_eq!(std::fs::read_to_string(pub_path(&other)).unwrap(), "keep me");

        // No passphrase: a plain key, and the next free name.
        let next = free_key_path(&root.join("new"));
        assert_eq!(next, root.join("new/id_ed25519_2"));
        generate_ed25519(&next, "", "").unwrap();
        assert!(!PrivateKey::read_openssh_file(&next).unwrap().is_encrypted());
        // Private keys are never taken for public ones.
        assert!(read_public_key(&dest).is_err());
        let disguised = root.join("leak.pub");
        std::fs::copy(&dest, &disguised).unwrap();
        assert!(read_public_key(&disguised).is_err());
        let found: Vec<_> = public_keys_in(&root.join("new")).into_iter().map(|k| k.path).collect();
        assert_eq!(found, vec![pub_path(&dest), pub_path(&next)]);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn duplicates_are_found_whatever_the_options_or_comment() {
        let blob = "AAAAC3NzaC1lZDI1NTE5AAAAIGq";
        let file =
            format!("# mine\nssh-rsa AAAAB3Nza other@x\nfrom=\"10.0.0.0/8\",no-pty ssh-ed25519 {blob} old comment\n");
        assert!(has_key(&file, blob));
        assert!(!has_key(&file, "AAAAC3NzaC1lZDI1NTE5AAAAIGz"));
        assert!(
            !has_key(&format!("# ssh-ed25519 {blob}\n"), blob),
            "comments don't count"
        );
    }

    async fn local_sftp(root: &Path) -> (SftpSession, tokio::process::Child) {
        use std::{os::fd::OwnedFd, os::unix::net::UnixStream};
        let (client, server) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        // sftp-server starts in the folder it is given: that is "home".
        let child = tokio::process::Command::new("/usr/libexec/sftp-server")
            .kill_on_drop(true)
            .current_dir(root)
            .stdin(OwnedFd::from(server.try_clone().unwrap()))
            .stdout(OwnedFd::from(server))
            .spawn()
            .unwrap();
        let sftp = SftpSession::new(tokio::net::UnixStream::from_std(client).unwrap())
            .await
            .unwrap();
        (sftp, child)
    }

    /// Installing makes ~/.ssh and the file private when missing, appends
    /// after existing keys (even without a final newline), finds duplicates,
    /// refuses a link and stops when cancelled.
    #[tokio::test]
    async fn installs_keys_without_touching_existing_ones() {
        let root = tmp("keys-install");
        let home = root.join("home");
        std::fs::create_dir(&home).unwrap();
        let a = generate_ed25519(&root.join("a"), "", "a@mac").unwrap();
        let b = generate_ed25519(&root.join("b"), "", "b@mac").unwrap();
        let (sftp, _child) = local_sftp(&home).await;
        let none = CancelInstall::default();

        let (r, path) = install_public_key(&sftp, &a.line, &none).await.unwrap();
        assert_eq!(r, Installed::Added);
        let ak = home.join(".ssh/authorized_keys");
        assert_eq!(
            std::fs::canonicalize(&path).unwrap(),
            std::fs::canonicalize(&ak).unwrap()
        );
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&home.join(".ssh")), 0o700);
        assert_eq!(mode(&ak), 0o600);
        assert_eq!(std::fs::read_to_string(&ak).unwrap(), format!("{}\n", a.line));

        // Again: found, nothing written, even with another comment or options.
        let again = format!("{} renamed", a.line.rsplit_once(' ').unwrap().0);
        assert_eq!(
            install_public_key(&sftp, &again, &none).await.unwrap().0,
            Installed::AlreadyThere
        );
        assert_eq!(std::fs::read_to_string(&ak).unwrap(), format!("{}\n", a.line));

        // Someone else's keys, with options and no final newline, stay first.
        let theirs = "# keep\ncommand=\"/bin/true\" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther them@x";
        std::fs::write(&ak, theirs).unwrap();
        assert_eq!(
            install_public_key(&sftp, &b.line, &none).await.unwrap().0,
            Installed::Added
        );
        assert_eq!(std::fs::read_to_string(&ak).unwrap(), format!("{theirs}\n{}\n", b.line));
        assert_eq!(mode(&ak), 0o600);

        // Cancelled before writing: unchanged.
        let stop = CancelInstall::default();
        stop.cancel();
        assert!(install_public_key(&sftp, &a.line, &stop).await.is_err());
        assert_eq!(std::fs::read_to_string(&ak).unwrap(), format!("{theirs}\n{}\n", b.line));

        // Not a public key, or not a regular file: refused.
        let private = std::fs::read_to_string(root.join("a")).unwrap();
        assert!(install_public_key(&sftp, &private, &none).await.is_err());
        std::fs::remove_file(&ak).unwrap();
        std::os::unix::fs::symlink(root.join("elsewhere"), &ak).unwrap();
        assert!(install_public_key(&sftp, &a.line, &none).await.is_err());
        assert!(!root.join("elsewhere").exists());
        std::fs::remove_dir_all(root).unwrap();
    }
}
