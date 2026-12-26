//! OpenSSH-compatible `known_hosts` verification and atomic appending.
//!
//! Unlike `russh::keys::check_known_hosts_path`, this verifier:
//! - Reports `Verify::Changed` when *any* recorded key for the host differs,
//!   even if the server switched host-key algorithms (e.g. Ed25519 -> ECDSA).
//!   A server with several keys is asked for the recorded one (`recorded_first`).
//! - Evaluates every matching line so key rotations still match later entries.
//! - Enforces `@revoked` entries across both gateway and user `known_hosts`,
//!   failing closed on I/O errors other than `NotFound`.
//! - Supports space/tab separators, wildcards (`*`, `?`), `!` negations, and
//!   `|1|` HMAC-SHA1 hashed hostnames.
//! - Takes lines without a port for other ports as OpenSSH does (see
//!   `matches_any_port`).
//! - Serializes appends with both an in-process mutex and `flock` using `0600`.

use std::fs::{DirBuilder, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

use base64::Engine;
use russh::keys::{Algorithm, PublicKey};
use sha1::Digest as _;

static KH_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    Matched,
    Unknown,
    Changed { line: usize },
    Revoked { line: usize },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LearnError {
    Changed { line: usize },
    Revoked { line: usize },
    Io(String),
}

fn clean_host(host: &str) -> &str {
    host.trim().trim_start_matches('[').trim_end_matches(']')
}

fn candidate_names(host: &str, port: u16) -> Vec<String> {
    let h = clean_host(host);
    if port == 22 {
        vec![h.to_string(), format!("[{h}]:22")]
    } else {
        vec![format!("[{h}]:{port}")]
    }
}

/// Iterative ASCII case-insensitive glob matcher supporting `*` and `?`.
pub(crate) fn glob_match_ci(pattern: &str, text: &str) -> bool {
    let p = pattern.as_bytes();
    let t = text.as_bytes();
    let (mut pi, mut ti) = (0usize, 0usize);
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    while ti < t.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi].eq_ignore_ascii_case(&t[ti])) {
            pi += 1;
            ti += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star_pi = Some(pi);
            pi += 1;
            star_ti = ti;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let digest = sha1::Sha1::digest(key);
        k[..digest.len()].copy_from_slice(&digest);
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK];
    let mut opad = [0x5cu8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] ^= k[i];
        opad[i] ^= k[i];
    }
    let mut inner = sha1::Sha1::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();
    let mut outer = sha1::Sha1::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

/// Match an OpenSSH `|1|<salt>|<hash>` hostname entry.
fn hashed_host_matches(entry: &str, name: &str) -> bool {
    let Some(rest) = entry.strip_prefix("|1|") else {
        return false;
    };
    let Some((salt_b64, hash_b64)) = rest.split_once('|') else {
        return false;
    };
    let Ok(salt) = base64::engine::general_purpose::STANDARD.decode(salt_b64) else {
        return false;
    };
    let Ok(expected) = base64::engine::general_purpose::STANDARD.decode(hash_b64) else {
        return false;
    };
    if expected.len() != 20 {
        return false;
    }
    let lower = name.to_ascii_lowercase();
    hmac_sha1(&salt, name.as_bytes()).as_slice() == expected.as_slice()
        || (lower != name && hmac_sha1(&salt, lower.as_bytes()).as_slice() == expected.as_slice())
}

fn single_pattern_matches(pattern: &str, names: &[String]) -> bool {
    if pattern.starts_with("|1|") {
        names.iter().any(|n| hashed_host_matches(pattern, n))
    } else {
        names.iter().any(|n| glob_match_ci(pattern, n))
    }
}

/// Whether an OpenSSH `known_hosts` pattern list matches `host`/`port`.
pub fn matches_patterns(patterns: &str, host: &str, port: u16) -> bool {
    matches_names(patterns, &candidate_names(host, port))
}

fn matches_names(patterns: &str, names: &[String]) -> bool {
    let mut matched = false;
    for pat in patterns.split(',') {
        if pat.is_empty() {
            continue;
        }
        if let Some(neg) = pat.strip_prefix('!') {
            if single_pattern_matches(neg, names) {
                return false;
            }
        } else if single_pattern_matches(pat, names) {
            matched = true;
        }
    }
    matched
}

/// Like [`matches_patterns`], also for a line without a port when connecting
/// to another one than 22: OpenSSH looks there ("checking without port
/// identifier") when no line with the port has the key. Such a line may
/// trust, sign for or revoke a key, but never says that it changed.
fn matches_any_port(patterns: &str, host: &str, port: u16) -> bool {
    matches_patterns(patterns, host, port) || matches_names(patterns, &[clean_host(host).to_string()])
}

fn read_known_hosts(path: &Path) -> Result<Option<String>, String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

fn unique_paths<'a>(paths: &[&'a Path]) -> Vec<&'a Path> {
    let mut out: Vec<&'a Path> = Vec::with_capacity(paths.len());
    for &p in paths {
        if !out.contains(&p) {
            out.push(p);
        }
    }
    out
}

/// Returns the 1-indexed line number if `key` is marked `@revoked` for `host:port`
/// in any of `paths`. Non-`NotFound` read errors fail closed.
pub fn is_revoked(paths: &[&Path], host: &str, port: u16, key: &PublicKey) -> Result<Option<usize>, String> {
    for path in unique_paths(paths) {
        let Some(text) = read_known_hosts(path)? else {
            continue;
        };
        for (idx, line) in text.lines().enumerate() {
            let mut f = line.split_whitespace();
            if f.next() != Some("@revoked") {
                continue;
            }
            let (Some(patterns), Some(_alg), Some(b64)) = (f.next(), f.next(), f.next()) else {
                continue;
            };
            if !matches_any_port(patterns, host, port) {
                continue;
            }
            if let Ok(parsed) = russh::keys::parse_public_key_base64(b64)
                && parsed.key_data() == key.key_data()
            {
                return Ok(Some(idx + 1));
            }
        }
    }
    Ok(None)
}

/// Collects CA keys from `@cert-authority` lines covering `host:port`.
/// Non-`NotFound` read errors fail closed.
pub fn cert_authorities(paths: &[&Path], host: &str, port: u16) -> Result<Vec<PublicKey>, String> {
    let mut out = Vec::new();
    for path in unique_paths(paths) {
        let Some(text) = read_known_hosts(path)? else {
            continue;
        };
        for line in text.lines() {
            let mut f = line.split_whitespace();
            if f.next() != Some("@cert-authority") {
                continue;
            }
            let (Some(patterns), Some(_alg), Some(b64)) = (f.next(), f.next(), f.next()) else {
                continue;
            };
            if !matches_any_port(patterns, host, port) {
                continue;
            }
            if let Ok(parsed) = russh::keys::parse_public_key_base64(b64) {
                out.push(parsed);
            }
        }
    }
    Ok(out)
}

fn check_text(text: &str, host: &str, port: u16, key: &PublicKey) -> Verify {
    match check_names(text, &candidate_names(host, port), key) {
        // The same server may listen on several ports: a line without one can
        // vouch for its key there, not call another key a change.
        Verify::Unknown if check_names(text, &[clean_host(host).to_string()], key) == Verify::Matched => {
            Verify::Matched
        }
        v => v,
    }
}

fn check_names(text: &str, names: &[String], key: &PublicKey) -> Verify {
    let mut first_mismatch: Option<usize> = None;
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with('@') {
            continue;
        }
        let mut f = line.split_whitespace();
        let (Some(patterns), Some(_alg), Some(b64)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if !matches_names(patterns, names) {
            continue;
        }
        // Skip unsupported or corrupt keys (e.g. legacy ssh-dss) so later lines still check.
        let Ok(parsed) = russh::keys::parse_public_key_base64(b64) else {
            continue;
        };
        if parsed.key_data() == key.key_data() {
            return Verify::Matched;
        }
        first_mismatch.get_or_insert(idx + 1);
    }
    match first_mismatch {
        Some(line) => Verify::Changed { line },
        None => Verify::Unknown,
    }
}

/// `algorithms` with those of the keys recorded for `host:port` first, so a
/// server that has several keys presents the one we know. Any other would look
/// like a changed identity.
pub fn recorded_first(path: &Path, host: &str, port: u16, algorithms: &[Algorithm]) -> Vec<Algorithm> {
    let text = read_known_hosts(path).ok().flatten().unwrap_or_default();
    let recorded_at = |names: &[String]| -> Vec<Algorithm> {
        text.lines()
            .filter_map(|line| {
                let mut f = line.split_whitespace();
                let (patterns, _alg, b64) = (f.next()?, f.next()?, f.next()?);
                if patterns.starts_with(['#', '@']) || !matches_names(patterns, names) {
                    return None;
                }
                Some(russh::keys::parse_public_key_base64(b64).ok()?.algorithm())
            })
            .collect()
    };
    let mut recorded = recorded_at(&candidate_names(host, port));
    if recorded.is_empty() {
        recorded = recorded_at(&[clean_host(host).to_string()]);
    }
    // An RSA key is the same one whatever hash signs with it.
    let rsa = |a: &Algorithm| matches!(a, Algorithm::Rsa { .. });
    let known = |a: &Algorithm| recorded.iter().any(|r| r == a || (rsa(r) && rsa(a)));
    let (mut first, rest): (Vec<_>, Vec<_>) = algorithms.iter().cloned().partition(known);
    first.extend(rest);
    first
}

/// Checks `key` against `primary_path`, enforcing `@revoked` entries from both
/// `primary_path` and `extra_revocation_path` (e.g. `~/.ssh/known_hosts` when
/// connecting through a gateway).
pub fn check_host_key(
    primary_path: &Path,
    extra_revocation_path: Option<&Path>,
    host: &str,
    port: u16,
    key: &PublicKey,
) -> Result<Verify, String> {
    let mut rev_paths = vec![primary_path];
    if let Some(extra) = extra_revocation_path
        && extra != primary_path
    {
        rev_paths.push(extra);
    }
    if let Some(line) = is_revoked(&rev_paths, host, port, key)? {
        return Ok(Verify::Revoked { line });
    }
    let Some(text) = read_known_hosts(primary_path)? else {
        return Ok(Verify::Unknown);
    };
    Ok(check_text(&text, host, port, key))
}

/// The host as a line of `known_hosts` names it. A name that the file would
/// read as something else is refused, since there is no way to escape it:
/// `*`, `?` and `!` make a pattern and a comma a list (here and in OpenSSH),
/// so the line would vouch for other hosts too; `|`, `@` and `#` start a
/// hashed name, a marker and a comment.
fn format_host_entry(host: &str, port: u16) -> Result<String, String> {
    let h = clean_host(host);
    let not_a_name = |b: u8| b <= 0x20 || b == 0x7f || matches!(b, b',' | b'*' | b'?' | b'!' | b'[' | b']');
    if h.is_empty() || h.bytes().any(not_a_name) || h.starts_with(['|', '@', '#']) {
        return Err(tr!("invalid host name for known_hosts: “{host}”", host = host));
    }
    Ok(if port == 22 {
        h.to_string()
    } else {
        format!("[{h}]:{port}")
    })
}

/// Appends `host key` to `path` with mode `0600` under both an in-process mutex
/// and `flock`, refusing to overwrite a conflicting or revoked host entry.
pub fn learn_host_key(path: &Path, host: &str, port: u16, key: &PublicKey) -> Result<(), LearnError> {
    let entry = format_host_entry(host, port).map_err(LearnError::Io)?;
    let openssh = key
        .to_openssh()
        .map_err(|e| LearnError::Io(format!("couldn't encode host key: {e}")))?;
    let _guard = KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
        && !parent.exists()
    {
        DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|e| LearnError::Io(format!("{}: {e}", parent.display())))?;
    }
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(path)
        .map_err(|e| LearnError::Io(format!("{}: {e}", path.display())))?;
    file.lock()
        .map_err(|e| LearnError::Io(format!("{}: {e}", path.display())))?;
    let mut existing = String::new();
    file.read_to_string(&mut existing)
        .map_err(|e| LearnError::Io(format!("{}: {e}", path.display())))?;
    if let Some(line) = is_revoked_text(&existing, host, port, key) {
        return Err(LearnError::Revoked { line });
    }
    match check_text(&existing, host, port, key) {
        Verify::Matched => return Ok(()),
        Verify::Changed { line } => return Err(LearnError::Changed { line }),
        Verify::Revoked { line } => return Err(LearnError::Revoked { line }),
        Verify::Unknown => {}
    }
    file.seek(SeekFrom::End(0))
        .map_err(|e| LearnError::Io(format!("{}: {e}", path.display())))?;
    if !existing.is_empty() && !existing.ends_with('\n') {
        file.write_all(b"\n")
            .map_err(|e| LearnError::Io(format!("{}: {e}", path.display())))?;
    }
    file.write_all(format!("{entry} {openssh}\n").as_bytes())
        .map_err(|e| LearnError::Io(format!("{}: {e}", path.display())))?;
    file.flush()
        .map_err(|e| LearnError::Io(format!("{}: {e}", path.display())))?;
    file.sync_all()
        .map_err(|e| LearnError::Io(format!("{}: {e}", path.display())))
}

fn is_revoked_text(text: &str, host: &str, port: u16, key: &PublicKey) -> Option<usize> {
    for (idx, line) in text.lines().enumerate() {
        let mut f = line.split_whitespace();
        if f.next() != Some("@revoked") {
            continue;
        }
        let (Some(patterns), Some(_alg), Some(b64)) = (f.next(), f.next(), f.next()) else {
            continue;
        };
        if !matches_any_port(patterns, host, port) {
            continue;
        }
        if let Ok(parsed) = russh::keys::parse_public_key_base64(b64)
            && parsed.key_data() == key.key_data()
        {
            return Some(idx + 1);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn gen_ed25519(seed: u8) -> PublicKey {
        let privk =
            russh::keys::PrivateKey::from(russh::keys::ssh_key::private::Ed25519Keypair::from_seed(&[seed; 32]));
        privk.public_key().clone()
    }

    fn gen_ecdsa() -> PublicKey {
        // Throwaway test-only ECDSA P-256 public key (no corresponding private key is retained).
        PublicKey::from_openssh(
            "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBC91cmUTiLQbRuqXqNpViF6+IpxobrA4RGxssc+swLA5DGyBUKioQ3ghxL1q6HSdddngGIrxs4HJxkIX/peyukU= test",
        )
        .unwrap()
    }

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("cefiro-kh-{tag}-{}", crate::profiles::new_id("t")));
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn recorded_algorithms_are_asked_for_first() {
        let dir = temp_dir("prefer");
        let path = dir.join("known_hosts");
        let all = russh::Preferred::default().key.to_vec();
        assert_eq!(recorded_first(&path, "server.example", 22, &all), all);
        // Throwaway test-only RSA public key (no private key is retained).
        std::fs::write(
            &path,
            "# server.example\nrsa.example ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQDydCSU7Yb6dMBHDb/dJmYHishdd24pjDvuJi7poRLaabiWODgMXUc8Obo3TX8tNsZ9hWv4emQpM3pctTbwMl1WhW7n6NKOaUDo0w68RRKOFMWW/FzG1P2oCUk7YJhugxJgqdOXyknpM8YwYfOD2nCCexoke5HoR+wFKEvHj9TUdcGAsWeph7Rn1/Fy0i8hw3P0c1hE8EeSDZJ78wiaI3+RKdNzxgMrrhBZphcTNGNtLSgsqxzCFHpaA1hYhOhu5JV6j3gKvpQC/0+vOWsexKkrtZpS6NrDC6/cw1uXAQdCFkGx3Lp4w2g2xl2YqkWn3ShneJgiMmj+ilNk3BCw/B43\n",
        )
        .unwrap();
        learn_host_key(&path, "server.example", 22, &gen_ecdsa()).unwrap();
        let order = recorded_first(&path, "server.example", 22, &all);
        assert_eq!(order[0], gen_ecdsa().algorithm());
        assert_eq!(order[1], Algorithm::Ed25519);
        let order = recorded_first(&path, "rsa.example", 22, &all);
        assert!(
            order[..2].iter().all(|a| matches!(a, Algorithm::Rsa { .. })),
            "{order:?}"
        );
        assert_eq!(order.len(), all.len());
        assert_eq!(recorded_first(&path, "other.example", 22, &all), all);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn algorithm_switch_reports_changed_not_unknown() {
        let dir = temp_dir("alg");
        let path = dir.join("known_hosts");
        let ed = gen_ed25519(1);
        let ec = gen_ecdsa();
        learn_host_key(&path, "server.example", 22, &ed).unwrap();
        assert_eq!(
            check_host_key(&path, None, "server.example", 22, &ed).unwrap(),
            Verify::Matched
        );
        assert_eq!(
            check_host_key(&path, None, "server.example", 22, &ec).unwrap(),
            Verify::Changed { line: 1 }
        );
        assert_eq!(
            learn_host_key(&path, "server.example", 22, &ec),
            Err(LearnError::Changed { line: 1 })
        );
        // Key comments (ec has comment "test") must not cause a false Changed mismatch.
        let ec_path = dir.join("ec_known_hosts");
        learn_host_key(&ec_path, "ec.example", 22, &ec).unwrap();
        assert_eq!(
            check_host_key(&ec_path, None, "ec.example", 22, &ec).unwrap(),
            Verify::Matched
        );
        // Revoked key already in the file returns LearnError::Revoked.
        let rev_path = dir.join("rev_known_hosts");
        std::fs::write(&rev_path, format!("@revoked * {}\n", ec.to_openssh().unwrap())).unwrap();
        assert_eq!(
            learn_host_key(&rev_path, "ec.example", 22, &ec),
            Err(LearnError::Revoked { line: 1 })
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_tabs_wildcards_negation_and_corrupt_lines() {
        let dir = temp_dir("parse");
        let path = dir.join("known_hosts");
        let k1 = gen_ed25519(3);
        let k2 = gen_ed25519(4);
        let content = format!(
            "*.example.com,!bad.example.com\t{}\n\
             *.example.com ssh-dss INVALID_BASE64\n\
             server.example.com\t{}\n",
            k1.to_openssh().unwrap(),
            k2.to_openssh().unwrap()
        );
        std::fs::write(&path, content).unwrap();
        assert_eq!(
            check_host_key(&path, None, "server.example.com", 22, &k2).unwrap(),
            Verify::Matched
        );
        assert_eq!(
            check_host_key(&path, None, "bad.example.com", 22, &k1).unwrap(),
            Verify::Unknown
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn revoked_blocks_plain_and_extra_path() {
        let dir = temp_dir("revoked");
        let primary = dir.join("gw_known_hosts");
        let user_kh = dir.join("known_hosts");
        let key = gen_ed25519(5);
        learn_host_key(&primary, "10.0.0.1", 2222, &key).unwrap();
        std::fs::write(&user_kh, format!("@revoked * {}\n", key.to_openssh().unwrap())).unwrap();
        assert_eq!(
            check_host_key(&primary, Some(&user_kh), "10.0.0.1", 2222, &key).unwrap(),
            Verify::Revoked { line: 1 }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn lines_without_port_cover_other_ports_as_in_openssh() {
        let dir = temp_dir("ports");
        let path = dir.join("known_hosts");
        let (host, ca, revoked, other) = (gen_ed25519(7), gen_ed25519(8), gen_ed25519(9), gen_ed25519(10));
        let line = |k: &PublicKey| k.to_openssh().unwrap();
        std::fs::write(
            &path,
            format!(
                "srv.example {}\n@cert-authority *.example,!bad.example {}\n@revoked srv.example {}\n\
                 [srv.example]:2022 {}\n",
                line(&host),
                line(&ca),
                line(&revoked),
                line(&other),
            ),
        )
        .unwrap();
        let check = |port, key: &PublicKey| check_host_key(&path, None, "srv.example", port, key).unwrap();
        assert_eq!(check(2222, &host), Verify::Matched);
        // Another key there is new, not a change: only port 22 has a record.
        assert_eq!(check(2222, &other), Verify::Unknown);
        assert_eq!(check(22, &other), Verify::Changed { line: 1 });
        // A line with the port goes first.
        assert_eq!(check(2022, &other), Verify::Matched);
        assert_eq!(check(2022, &host), Verify::Changed { line: 4 });
        for port in [22, 2222] {
            assert_eq!(check(port, &revoked), Verify::Revoked { line: 3 });
            let cas = |h| cert_authorities(&[&path], h, port).unwrap();
            assert_eq!(cas("srv.example"), std::slice::from_ref(&ca));
            assert!(cas("bad.example").is_empty());
        }
        // A new key on another port is saved for that port only.
        learn_host_key(&path, "srv.example", 2222, &other).unwrap();
        assert_eq!(check(2222, &other), Verify::Matched);
        assert_eq!(check(22, &host), Verify::Matched);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn hashed_host_matches_openssh_format() {
        let salt = b"01234567890123456789";
        let host = "[10.0.0.5]:2222";
        let digest = hmac_sha1(salt, host.as_bytes());
        let b64 = base64::engine::general_purpose::STANDARD;
        let pat = format!("|1|{}|{}", b64.encode(salt), b64.encode(digest));
        assert!(matches_patterns(&pat, "10.0.0.5", 2222));
        assert!(!matches_patterns(&pat, "10.0.0.5", 22));
    }

    /// A name taken from a profile or the address bar is written as a name
    /// or not at all: never as a line that would match other hosts.
    #[test]
    fn a_host_named_as_a_pattern_is_never_written() {
        let dir = temp_dir("kh-patterns");
        let path = dir.join("known_hosts");
        let key = gen_ed25519(7);
        for host in [
            "*",
            "*.corp",
            "web?.corp",
            "!web.corp",
            "a,b",
            "web.corp,*",
            "|1|c2FsdA==|aGFzaA==",
            "@cert-authority",
            "#web",
            "we[b]",
            "",
        ] {
            for port in [22, 2222] {
                assert!(
                    matches!(learn_host_key(&path, host, port, &key), Err(LearnError::Io(_))),
                    "{host}:{port}"
                );
            }
        }
        assert!(!path.exists() || std::fs::read_to_string(&path).unwrap().is_empty());
        // So that key vouches for nobody.
        assert_eq!(
            check_host_key(&path, None, "db.corp", 22, &key).unwrap(),
            Verify::Unknown
        );
        // Real names, bracketed or not, are written as before.
        for (host, port, line) in [
            ("web.corp", 22, "web.corp "),
            ("[2001:db8::1]", 22, "2001:db8::1 "),
            ("fe80::1%en0", 2222, "[fe80::1%en0]:2222 "),
            ("servidor_ñ.corp", 22, "servidor_ñ.corp "),
        ] {
            learn_host_key(&path, host, port, &key).unwrap();
            assert!(
                std::fs::read_to_string(&path)
                    .unwrap()
                    .lines()
                    .any(|l| l.starts_with(line)),
                "{host}"
            );
            assert_eq!(check_host_key(&path, None, host, port, &key).unwrap(), Verify::Matched);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fails_closed_on_io_error_and_writes_private_mode() {
        let dir = temp_dir("io");
        let key = gen_ed25519(6);
        // Passing a directory triggers an I/O error (EISDIR), not `NotFound`.
        assert!(check_host_key(&dir, None, "host", 22, &key).is_err());
        assert!(is_revoked(&[&dir], "host", 22, &key).is_err());
        assert!(cert_authorities(&[&dir], "host", 22).is_err());

        let file = dir.join("sub").join("known_hosts");
        learn_host_key(&file, "host", 22, &key).unwrap();
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        let text = std::fs::read_to_string(&file).unwrap();
        assert!(text.starts_with("host ssh-ed25519 "));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
