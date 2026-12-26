//! In-app updates from the GitHub releases of Cefiro Terminal.
//!
//! Everything runs off the UI thread, in this order:
//!
//! 1. **Check** ([`check`]): `/usr/bin/curl` fetches the release list from the
//!    GitHub API and [`pick_release`] chooses the newest version above the
//!    running one that has a disk image for this Mac
//!    (`Cefiro-Terminal-<version>-<arch>.dmg`). Drafts are ignored, and prereleases too
//!    unless `settings.update_prereleases` is on. [`start`] checks ~5 s after
//!    launch and every 6 h while `settings.check_updates` is on; the UI can
//!    also check on demand.
//! 2. **Download** ([`download`], started by an automatic check itself when
//!    `settings.download_updates` is on, and only in a copy that
//!    [`install_target`] allows to install): the image goes to
//!    `$TMPDIR/cefiro-terminal-update` (per user, 0700) as a `.part` file, with
//!    progress, resumed after a dropped connection, and can be cancelled
//!    ([`cancel`]). A copy that can't install (`cargo run`) never touches
//!    that folder.
//! 3. **Verify and stage**: the size and the SHA-256 must match the digest the
//!    API publishes and the release's `.sha256` asset (whichever exist, at
//!    least one). The image is mounted read-only, `Cefiro Terminal.app` is copied out
//!    with `ditto` to `Cefiro-Terminal-<version>.app`, and that copy must pass
//!    `codesign --verify --deep --strict`, have Cefiro Terminal's bundle id, version and
//!    executable and the virtualization entitlement the gateway VM needs,
//!    and, when the running app is signed with a Team ID, satisfy a code
//!    requirement anchored at Apple's CA with that team (an ad hoc signature
//!    can claim any Team ID). A version for a newer macOS than this Mac's is
//!    not staged: it stays on offer with [`Blocker::NeedsMacOs`], and
//!    `~/.config/cefiro-terminal/update-blocked` remembers it, so later
//!    launches don't download it again until macOS is new enough
//!    ([`recall_blocked`]).
//! 4. **Install** ([`install_blocking`], right before restarting): checks that
//!    the bundle to replace is still the running version and the update is
//!    newer, moves the staged copy next to it (a real folder, never a
//!    symlink) and verifies it all over again, then swaps the two directories
//!    at once (`renamex_np(RENAME_SWAP)`, or two renames with rollback).
//!    Nothing is overwritten in place, so the running app keeps its open
//!    files, and the bundle path is never left empty. Only once swapped does
//!    it stop the gateway VM daemon (`cefiro-terminal --vmd` outlives the app and would
//!    keep running the old binary and image; no new one starts until Cefiro Terminal
//!    reopens), so a swap macOS refuses never cuts the tunnels; if the VM
//!    can't be stopped, the old bundle goes back. It also leaves the marker
//!    that restores the open tabs once
//!    ([`crate::state::mark_restore_once`]); back on the UI thread, the UI
//!    then saves the session (`workspace::save_session_with_snapshots`),
//!    calls [`relaunch`] with [`State::installed`] and quits only if that
//!    worked.
//!
//! One operation runs at a time. A request while another runs is not lost:
//! the latest one waits and runs next ([`busy`] says whether one runs).
//! Quitting Cefiro Terminal stops a download at once ([`start`] registers it).
//!
//! Every Cefiro Terminal of the user shares the update folder, so a download
//! with its staging, and an install, take it first ([`lock_dir`]). A second
//! copy running at once stands back: its update stays `Available` and
//! [`State::error`] says why. The system tools (`hdiutil`, `ditto`,
//! `codesign`, `plutil`) get a time limit each ([`run_tool`]): one that hangs
//! is killed and the operation fails like any other.
//!
//! The UI reads [`state`] and polls [`generation`], which changes with every
//! change of the state and of [`busy`]. What each [`Phase`] offers:
//!
//! - `Checking`: a manual check with nothing on offer. A manual check while
//!   an update is offered keeps the phase and sets [`State::checking`].
//! - `Available`: download (unless [`State::blocker`] says it can't install).
//! - `Downloading`: progress and cancel.
//! - `Verifying`: checksum, disk image and signature (no progress).
//! - `Ready`: restart to update (ask first; [`crate::vmd::live_tunnel_count`]
//!   says how many VPN tunnels it closes).
//! - `Installing`: [`install_blocking`] runs, or it installed and Cefiro Terminal is
//!   about to reopen ([`State::installed`]).
//! - `Failed`: [`State::error`]; retry with [`download`] when
//!   [`State::release`] is known, otherwise with [`check`]. With
//!   [`State::installed`] set, the update is installed but Cefiro Terminal couldn't
//!   reopen itself: the only way on is to quit and open it again.
//! - `UpToDate`: [`State::no_build`] names a newer version that has no build
//!   for this Mac, if there is one.
//!
//! The update source is fixed: GitHub over HTTPS, ignoring curl's
//! configuration files and CA overrides. Only tests can point the code at a
//! plain-HTTP server on localhost.

use std::cmp::Ordering as Cmp;
use std::io::Read as _;
use std::os::unix::ffi::OsStrExt as _;
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use serde_json::Value;

/// The release list: the 20 newest are plenty to find the latest one.
const RELEASES_URL: &str = "https://api.github.com/repos/Cefiro-Labs/cefiro-terminal/releases?per_page=20";
const BUNDLE_ID: &str = "io.cefiro.terminal";
const EXECUTABLE: &str = "cefiro-terminal";
/// The gateway micro-VM can't start without it (see `scripts/bundle.sh`).
const VIRTUALIZATION: &str = "com.apple.security.virtualization";

const FIRST_CHECK: Duration = Duration::from_secs(5);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 3600);
/// After a failed automatic check (offline, rate limited), try again sooner.
const RETRY_AFTER_FAILURE: Duration = Duration::from_secs(30 * 60);
const TICK: Duration = Duration::from_secs(60);
const POLL: Duration = Duration::from_millis(200);
const VM_STOP_TIMEOUT: Duration = Duration::from_secs(20);

const CURL: &str = "/usr/bin/curl";
const HDIUTIL: &str = "/usr/bin/hdiutil";
const CODESIGN: &str = "/usr/bin/codesign";
const DITTO: &str = "/usr/bin/ditto";
const PLUTIL: &str = "/usr/bin/plutil";

/// How long each of those tools may take ([`run_tool`]). Generous: a busy Mac
/// is slow, not stuck.
const ATTACH_LIMIT: Duration = Duration::from_secs(5 * 60);
const DETACH_LIMIT: Duration = Duration::from_secs(30);
const DITTO_LIMIT: Duration = Duration::from_secs(10 * 60);
const CODESIGN_LIMIT: Duration = Duration::from_secs(5 * 60);
const PLUTIL_LIMIT: Duration = Duration::from_secs(30);
/// How long an install waits for another copy of Cefiro Terminal that has
/// the update folder ([`lock_dir`]): staging takes seconds.
const INSTALL_LOCK_WAIT: Duration = Duration::from_secs(30);

/// The running version (`Cargo.toml`).
pub fn current_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// This Mac's architecture as release assets name it (`uname -m`).
pub fn arch() -> &'static str {
    arch_name(std::env::consts::ARCH)
}

fn arch_name(rust_arch: &'static str) -> &'static str {
    match rust_arch {
        "aarch64" => "arm64",
        other => other,
    }
}

// ---------------------------------------------------------------------------
// Versions
// ---------------------------------------------------------------------------

/// A semantic version (`1.2.3`, `v1.2.3-beta.1`, `1.2.3+build`), ordered by
/// semver precedence: a prerelease is below its release, numeric identifiers
/// compare as numbers and below text ones, and with equal identifiers the
/// shorter list is lower. Build metadata is ignored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Vec<PreIdent>,
}

/// One dot-separated identifier of a prerelease (`beta`, `1`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreIdent {
    Num(u64),
    Text(String),
}

impl Version {
    /// `None` unless it is `MAJOR.MINOR.PATCH`, optionally with a leading `v`,
    /// a `-prerelease` and a `+build` made of `[0-9A-Za-z-]` identifiers (so
    /// it is always safe in a file name).
    pub fn parse(text: &str) -> Option<Version> {
        let s = text.strip_prefix('v').unwrap_or(text);
        let s = match s.split_once('+') {
            Some((s, build)) => valid_idents(build).then_some(s)?,
            None => s,
        };
        let (core, pre) = match s.split_once('-') {
            Some((core, pre)) => (core, Some(pre)),
            None => (s, None),
        };
        let mut nums = core.split('.').map(number);
        let (Some(Some(major)), Some(Some(minor)), Some(Some(patch)), None) =
            (nums.next(), nums.next(), nums.next(), nums.next())
        else {
            return None;
        };
        let pre = match pre {
            None => Vec::new(),
            Some(pre) if valid_idents(pre) => pre
                .split('.')
                .map(|id| {
                    if id.bytes().all(|b| b.is_ascii_digit()) {
                        number(id).map(PreIdent::Num)
                    } else {
                        Some(PreIdent::Text(id.to_string()))
                    }
                })
                .collect::<Option<Vec<_>>>()?,
            Some(_) => return None,
        };
        Some(Version {
            major,
            minor,
            patch,
            pre,
        })
    }

    pub fn is_prerelease(&self) -> bool {
        !self.pre.is_empty()
    }
}

fn number(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn valid_idents(s: &str) -> bool {
    s.split('.')
        .all(|id| !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-'))
}

impl Ord for Version {
    fn cmp(&self, other: &Self) -> Cmp {
        (self.major, self.minor, self.patch)
            .cmp(&(other.major, other.minor, other.patch))
            .then_with(|| match (self.pre.is_empty(), other.pre.is_empty()) {
                (true, true) => Cmp::Equal,
                (true, false) => Cmp::Greater,
                (false, true) => Cmp::Less,
                // Lexicographic, and a prefix is lower: exactly semver's rule.
                (false, false) => self.pre.cmp(&other.pre),
            })
    }
}

impl PartialOrd for Version {
    fn partial_cmp(&self, other: &Self) -> Option<Cmp> {
        Some(self.cmp(other))
    }
}

// ---------------------------------------------------------------------------
// Releases
// ---------------------------------------------------------------------------

/// The disk image of a release for this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// `Cefiro-Terminal-<version>-<arch>.dmg`.
    pub name: String,
    pub url: String,
    /// Bytes.
    pub size: u64,
    /// SHA-256 the API publishes for it (lowercase hex), if any.
    pub sha256: Option<String>,
    /// URL of the release's `<name>.sha256` asset, if any.
    pub sha256_url: Option<String>,
}

/// A release newer than the running app, with a build for this Mac.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Release {
    /// Without the `v`: `0.3.0`.
    pub version: String,
    /// The git tag: `v0.3.0`.
    pub tag: String,
    pub name: String,
    /// Release notes (Markdown).
    pub notes: String,
    /// The release's page on GitHub.
    pub html_url: String,
    /// ISO 8601, as GitHub gives it.
    pub published_at: String,
    pub prerelease: bool,
    pub asset: Asset,
}

/// What [`pick_release`] found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pick {
    /// The newest version above the running one with a build for this Mac
    /// (`None`: up to date).
    pub release: Option<Release>,
    /// An even newer version that has no build for this Mac (yet).
    pub no_build: Option<String>,
}

/// Chooses the update from the GitHub release list (`json`): the highest
/// version strictly above `current` with an asset `Cefiro-Terminal-<version>-<arch>.dmg`.
/// Drafts and tags that are not versions are skipped, and prereleases (the
/// flag or a `-` in the tag) unless `include_prereleases`.
pub fn pick_release(json: &str, current: &str, arch: &str, include_prereleases: bool) -> Result<Pick, String> {
    let current = Version::parse(current).ok_or_else(|| tr!("Invalid version “{}”.", current))?;
    let list = serde_json::from_str::<Value>(json)
        .ok()
        .and_then(|v| v.as_array().cloned())
        .ok_or_else(|| tr!("The update server sent an unexpected answer.").to_string())?;
    let mut best: Option<(Version, Release)> = None;
    let mut best_without_build: Option<(Version, String)> = None;
    for r in &list {
        if r["draft"].as_bool().unwrap_or(false) {
            continue;
        }
        let Some(tag) = r["tag_name"].as_str() else { continue };
        let Some(version) = Version::parse(tag) else { continue };
        let prerelease = r["prerelease"].as_bool().unwrap_or(false) || version.is_prerelease();
        if (prerelease && !include_prereleases) || version <= current {
            continue;
        }
        let text = tag.strip_prefix('v').unwrap_or(tag);
        match find_asset(r, text, arch) {
            Some(asset) => {
                if best.as_ref().is_none_or(|(v, _)| version > *v) {
                    let field = |k: &str| r[k].as_str().unwrap_or_default().to_string();
                    let mut name = field("name");
                    if name.trim().is_empty() {
                        name = tag.to_string();
                    }
                    let release = Release {
                        version: text.to_string(),
                        tag: tag.to_string(),
                        name,
                        notes: field("body"),
                        html_url: field("html_url"),
                        published_at: field("published_at"),
                        prerelease,
                        asset,
                    };
                    best = Some((version, release));
                }
            }
            None => {
                if best_without_build.as_ref().is_none_or(|(v, _)| version > *v) {
                    best_without_build = Some((version, text.to_string()));
                }
            }
        }
    }
    let no_build = best_without_build
        .filter(|(v, _)| best.as_ref().is_none_or(|(b, _)| v > b))
        .map(|(_, text)| text);
    Ok(Pick {
        release: best.map(|(_, r)| r),
        no_build,
    })
}

fn find_asset(release: &Value, version: &str, arch: &str) -> Option<Asset> {
    let assets = release["assets"].as_array()?;
    let name = format!("Cefiro-Terminal-{version}-{arch}.dmg");
    let sum_name = format!("{name}.sha256");
    let url_of = |a: &Value| {
        a["browser_download_url"]
            .as_str()
            .filter(|u| !u.is_empty())
            .map(str::to_string)
    };
    let dmg = assets.iter().find(|a| a["name"].as_str() == Some(name.as_str()))?;
    let url = url_of(dmg)?;
    let size = dmg["size"].as_u64().filter(|s| *s > 0 && *s <= MAX_DMG_SIZE)?;
    let sha256 = dmg["digest"]
        .as_str()
        .and_then(|d| d.strip_prefix("sha256:"))
        .and_then(valid_sha256);
    let sha256_url = assets
        .iter()
        .find(|a| a["name"].as_str() == Some(sum_name.as_str()))
        .and_then(url_of);
    Some(Asset {
        name,
        url,
        size,
        sha256,
        sha256_url,
    })
}

/// Lowercase hex if `s` is a SHA-256 (64 hex digits).
fn valid_sha256(s: &str) -> Option<String> {
    (s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())).then(|| s.to_ascii_lowercase())
}

/// The hash in a `shasum -a 256` line: `<hex>  Cefiro-Terminal-x.y.z-arm64.dmg`.
fn parse_sha256_file(bytes: &[u8]) -> Option<String> {
    valid_sha256(std::str::from_utf8(bytes).ok()?.split_whitespace().next()?)
}

/// The SHA-256 the download must have: the API's and the `.sha256` file's,
/// whichever exist, which must agree; at least one of them.
fn combine_checksums(api: Option<&str>, file: Option<&str>) -> Result<String, String> {
    match (api, file) {
        (Some(a), Some(f)) if a == f => Ok(a.to_string()),
        (Some(_), Some(_)) => Err(tr!("The checksums published for the update don't match.").into()),
        (Some(x), None) | (None, Some(x)) => Ok(x.to_string()),
        (None, None) => Err(tr!("The update has no checksum to verify it with.").into()),
    }
}

// ---------------------------------------------------------------------------
// Network (curl)
// ---------------------------------------------------------------------------

/// Where updates come from: GitHub, over HTTPS only. Production code only
/// builds [`Endpoint::github`]; tests can also use a plain-HTTP local server.
#[derive(Debug, Clone)]
struct Endpoint {
    releases: String,
    #[cfg(test)]
    plain_http: bool,
}

impl Endpoint {
    fn github() -> Endpoint {
        Endpoint {
            releases: RELEASES_URL.into(),
            #[cfg(test)]
            plain_http: false,
        }
    }

    #[cfg(test)]
    fn local(releases: String) -> Endpoint {
        Endpoint {
            releases,
            plain_http: true,
        }
    }

    /// curl's protocol restriction, redirects included.
    fn protocols(&self) -> [&'static str; 4] {
        #[cfg(test)]
        {
            if self.plain_http {
                return ["--proto", "=http", "--proto-redir", "=http"];
            }
        }
        ["--proto", "=https", "--proto-redir", "=https"]
    }

    /// curl with what every request shares. `-q` first (curl ignores it
    /// anywhere else): no `~/.curlrc`, which could turn off certificate
    /// checks or change the output, and no CA or TLS overrides from the
    /// environment either. No `--retry`: the system curl (8.14) then exits 0
    /// after errors it doesn't retry, such as a 404, so [`fetch`] and
    /// [`download_file`] retry by themselves.
    fn curl(&self) -> Command {
        let mut cmd = Command::new(CURL);
        cmd.arg("-q");
        for var in CURL_ENV {
            cmd.env_remove(var);
        }
        cmd.args(self.protocols())
            .args(["--connect-timeout", "15", "-w", "%{http_code}"])
            // Generic: never anything about the user.
            .args(["-A", &format!("Cefiro-Terminal/{}", current_version())])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        cmd
    }
}

/// What curl would read from the environment to trust other certificates
/// or read another configuration.
const CURL_ENV: [&str; 5] = [
    "CURL_CA_BUNDLE",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CURL_SSL_BACKEND",
    "CURL_HOME",
];

/// Tries per request; transient failures wait 1 s, then 2 s.
const ATTEMPTS: u32 = 3;

/// A small GET (the release list, a checksum file) into memory.
fn fetch(ep: &Endpoint, url: &str, github_api: bool) -> Result<Vec<u8>, String> {
    for attempt in 1..=ATTEMPTS {
        let mut cmd = ep.curl();
        cmd.args(["-fsSL", "--max-time", "30", "--max-filesize", "10000000"]);
        if github_api {
            cmd.args([
                "-H",
                "Accept: application/vnd.github+json",
                "-H",
                "X-GitHub-Api-Version: 2022-11-28",
            ]);
        }
        let out = cmd
            .arg("--")
            .arg(url)
            .output()
            .map_err(|e| tr!("Can't run curl: {e}", e = e))?;
        let (body, http) = split_status(out.stdout);
        match failure(out.status.code(), http) {
            None => return Ok(body),
            Some((exit, http)) if attempt < ATTEMPTS && transient(exit, http) => {
                std::thread::sleep(Duration::from_secs(attempt.into()));
            }
            Some((exit, http)) => return Err(curl_error(exit, http)),
        }
    }
    unreachable!("the last attempt returns")
}

fn fetch_releases(ep: &Endpoint) -> Result<String, String> {
    String::from_utf8(fetch(ep, &ep.releases, true)?)
        .map_err(|_| tr!("The update server sent an unexpected answer.").to_string())
}

/// curl's output with `-w %{http_code}` at the end: (body, HTTP status).
fn split_status(mut out: Vec<u8>) -> (Vec<u8>, u16) {
    let Some(at) = out.len().checked_sub(3) else {
        return (out, 0);
    };
    let code = std::str::from_utf8(&out[at..])
        .ok()
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    out.truncate(at);
    (out, code)
}

/// `None` when a curl run worked (exit 0 and a 2xx answer), else its exit
/// code and HTTP status. An error answer counts as `--fail`'s exit 22 even
/// if curl exited 0.
fn failure(exit: Option<i32>, http: u16) -> Option<(Option<i32>, u16)> {
    match exit {
        Some(0) if (200..300).contains(&http) => None,
        Some(0) => Some((Some(22), http)),
        other => Some((other, http)),
    }
}

/// Worth another try (a download resumes): no connection, a timeout, a
/// connection dropped halfway (a short body, an HTTP/2 stream reset, a TLS
/// handshake cut off), a busy server.
fn transient(exit: Option<i32>, http: u16) -> bool {
    match exit {
        Some(6 | 7 | 16 | 18 | 28 | 35 | 52 | 55 | 56 | 92) => true,
        Some(22) => matches!(http, 408 | 500 | 502 | 503 | 504),
        _ => false,
    }
}

/// A short message for a failed curl run (exit code and HTTP status).
fn curl_error(exit: Option<i32>, http: u16) -> String {
    match exit {
        Some(22) if matches!(http, 403 | 429) => tr!("GitHub is limiting requests right now. Try again later.").into(),
        Some(22) => tr!("The update server answered with error {code}.", code = http),
        Some(5 | 6 | 7 | 16 | 18 | 28 | 52 | 55 | 56 | 92) => {
            tr!("Can't reach the update server. Check your internet connection.").into()
        }
        Some(35 | 51 | 53 | 54 | 58 | 59 | 60 | 77 | 80 | 82 | 83 | 90 | 91) => {
            tr!("Couldn't establish a secure connection to the update server.").into()
        }
        Some(1) => tr!("The update server tried to redirect to an insecure address.").into(),
        Some(23) => tr!("The update couldn't be saved. The disk may be full: free some space and try again.").into(),
        Some(63) => tr!("The update server sent an unexpected answer.").into(),
        Some(code) => tr!("Network error (curl {code}).", code = code),
        None => tr!("The download was interrupted.").into(),
    }
}

fn part_path(dest: &Path) -> PathBuf {
    let mut p = dest.as_os_str().to_owned();
    p.push(".part");
    PathBuf::from(p)
}

fn cancelled_message() -> String {
    tr!("Download cancelled.").into()
}

fn damaged_message() -> String {
    tr!("The download is incomplete or damaged. Try again.").into()
}

fn save_error(e: &std::io::Error) -> String {
    tr!("Couldn't save the download: {e}", e = e)
}

/// The curl downloading right now (0: none), so quitting can stop it at once.
static CURL_PID: AtomicI32 = AtomicI32::new(0);

/// Sleeps `d` unless `cancel` is set meanwhile (then returns `false`).
fn pause(d: Duration, cancel: &AtomicBool) -> bool {
    let start = std::time::Instant::now();
    while start.elapsed() < d {
        if cancel.load(Ordering::Relaxed) {
            return false;
        }
        std::thread::sleep(POLL);
    }
    !cancel.load(Ordering::Relaxed)
}

const MAX_DMG_SIZE: u64 = 512 * 1024 * 1024;

/// Whether a resumed download failed because the server won't continue it: no
/// byte ranges (33, or 416), or the whole file instead of the rest. Before
/// 8.14, curl checks that answer against `--max-filesize` first (63).
fn resume_refused(exit: Option<i32>, http: u16) -> bool {
    matches!(exit, Some(33 | 63)) || http == 416
}

/// Downloads `url` to `dest` through `dest.part` (resumed when it is there,
/// and after a transient failure), reporting the bytes so far every ~200 ms.
/// Setting `cancel` kills curl. The `.part` stays for next time, also when
/// every attempt fails. A `.part`
/// that ends up another size than `total` (a server that ignored the range)
/// is thrown away and the download starts over.
fn download_file(
    ep: &Endpoint,
    url: &str,
    dest: &Path,
    total: u64,
    cancel: &AtomicBool,
    progress: &dyn Fn(u64),
) -> Result<(), String> {
    if total == 0 || total > MAX_DMG_SIZE {
        return Err(damaged_message());
    }
    let part = part_path(dest);
    let size_of = |p: &Path| std::fs::metadata(p).map_or(0, |m| m.len());
    let mut can_resume = true;
    for attempt in 1..=ATTEMPTS {
        let have = size_of(&part);
        if have > total {
            let _ = std::fs::remove_file(&part);
        } else if have == total && total > 0 {
            // Complete but not renamed (interrupted right at the end).
            return std::fs::rename(&part, dest).map_err(|e| save_error(&e));
        }
        let resume = can_resume && have > 0 && have < total;
        let max_bytes = total.saturating_sub(if resume { have } else { 0 }).min(MAX_DMG_SIZE);
        let max_bytes_str = max_bytes.to_string();
        let mut cmd = ep.curl();
        cmd.args([
            "-fL",
            "-sS",
            "--speed-limit",
            "1024",
            "--speed-time",
            "60",
            "--max-filesize",
            &max_bytes_str,
        ]);
        if resume {
            cmd.args(["-C", "-"]);
        }
        let mut child = cmd
            .arg("-o")
            .arg(&part)
            .arg("--")
            .arg(url)
            .spawn()
            .map_err(|e| tr!("Can't run curl: {e}", e = e))?;
        CURL_PID.store(i32::try_from(child.id()).unwrap_or(0), Ordering::Release);
        let mut oversized = false;
        let status = loop {
            if cancel.load(Ordering::Relaxed) {
                let _ = child.kill();
                let _ = child.wait();
                CURL_PID.store(0, Ordering::Release);
                return Err(cancelled_message());
            }
            let cur_size = size_of(&part);
            if cur_size > total || cur_size > MAX_DMG_SIZE {
                let _ = child.kill();
                let _ = child.wait();
                CURL_PID.store(0, Ordering::Release);
                let _ = std::fs::remove_file(&part);
                oversized = true;
                break None;
            }
            match child.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => {}
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    CURL_PID.store(0, Ordering::Release);
                    return Err(tr!("The download was interrupted: {e}", e = e));
                }
            }
            progress(cur_size);
            std::thread::sleep(POLL);
        };
        CURL_PID.store(0, Ordering::Release);
        if oversized {
            return Err(damaged_message());
        }
        let status = status.expect("status present when not oversized");
        let mut out = Vec::new();
        if let Some(mut stdout) = child.stdout.take() {
            let _ = stdout.read_to_end(&mut out);
        }
        let (_, http) = split_status(out);
        let Some((exit, http)) = failure(status.code(), http) else {
            let have = size_of(&part);
            progress(have.min(total));
            if have == total {
                return std::fs::rename(&part, dest).map_err(|e| save_error(&e));
            }
            // Appended to a body that started over, or cut short: from scratch.
            let _ = std::fs::remove_file(&part);
            can_resume = false;
            if attempt == ATTEMPTS {
                return Err(damaged_message());
            }
            continue;
        };
        if resume && resume_refused(exit, http) {
            // Start over, now or next time.
            let _ = std::fs::remove_file(&part);
            can_resume = false;
            if attempt == ATTEMPTS {
                return Err(curl_error(exit, http));
            }
        } else if attempt == ATTEMPTS || !transient(exit, http) {
            return Err(curl_error(exit, http));
        } else if !pause(Duration::from_secs(attempt.into()), cancel) {
            return Err(cancelled_message());
        }
    }
    unreachable!("the last attempt returns")
}

/// The SHA-256 the image must have (fetches the `.sha256` asset if any).
fn expected_sha256(ep: &Endpoint, asset: &Asset) -> Result<String, String> {
    let from_file = match &asset.sha256_url {
        Some(url) => Some(
            parse_sha256_file(&fetch(ep, url, false)?)
                .ok_or_else(|| tr!("The checksum file of the update isn't valid.").to_string())?,
        ),
        None => None,
    };
    combine_checksums(asset.sha256.as_deref(), from_file.as_deref())
}

/// Size and hash of a downloaded image; a bad file is deleted.
fn verify_download(path: &Path, size: u64, sha256: &str) -> Result<(), String> {
    let ok = std::fs::metadata(path).is_ok_and(|m| m.len() == size)
        && cefiro_terminal_vmm::image::sha256_file(path).is_ok_and(|h| h == sha256);
    if ok {
        Ok(())
    } else {
        let _ = std::fs::remove_file(path);
        Err(damaged_message())
    }
}

// ---------------------------------------------------------------------------
// Disk image and bundle checks
// ---------------------------------------------------------------------------

/// Runs a system tool to its end and returns what it wrote to the pipes it
/// was given, like [`Command::output`], but for `limit` at most: one that is
/// still running then (a disk image that never mounts) is killed, and the
/// error says so.
fn run_tool(cmd: &mut Command, limit: Duration) -> std::io::Result<std::process::Output> {
    feed_tool(cmd, Vec::new(), limit)
}

/// [`run_tool`], writing `input` to the tool's standard input if it is a pipe.
fn feed_tool(cmd: &mut Command, input: Vec<u8>, limit: Duration) -> std::io::Result<std::process::Output> {
    use std::io::Write as _;
    let mut child = cmd.spawn()?;
    // Each pipe on a thread of its own: a full one would stop the tool, and
    // a tool that hangs may never read or close its end.
    if let Some(mut stdin) = child.stdin.take() {
        let _ = std::thread::Builder::new().name("updater-pipe".into()).spawn(move || {
            let _ = stdin.write_all(&input);
        });
    }
    let (out, err) = (drain(child.stdout.take()), drain(child.stderr.take()));
    let start = std::time::Instant::now();
    let mut nap = Duration::from_millis(1);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if start.elapsed() < limit => {
                std::thread::sleep(nap);
                nap = (nap * 2).min(POLL);
            }
            waited => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(waited.err().unwrap_or_else(|| {
                    let tool = Path::new(cmd.get_program())
                        .file_name()
                        .unwrap_or(cmd.get_program())
                        .to_string_lossy()
                        .into_owned();
                    std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        tr!("{tool} took too long and was stopped", tool = tool),
                    )
                }));
            }
        }
    };
    // The tool ended, so its pipes are at their end, unless something it
    // started keeps one open: no waiting for that.
    let rest = |pipe: flume::Receiver<Vec<u8>>| pipe.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    Ok(std::process::Output {
        status,
        stdout: rest(out),
        stderr: rest(err),
    })
}

/// Reads `pipe` to its end on a thread of its own.
fn drain(pipe: Option<impl std::io::Read + Send + 'static>) -> flume::Receiver<Vec<u8>> {
    let (tx, rx) = flume::bounded(1);
    if let Some(mut pipe) = pipe {
        let _ = std::thread::Builder::new().name("updater-pipe".into()).spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
    }
    rx
}

/// A disk image mounted read-only on a private folder, detached on drop.
struct Mounted {
    point: PathBuf,
}

impl Mounted {
    fn attach(dmg: &Path, point: PathBuf) -> Result<Mounted, String> {
        // Left mounted by a crash: let go of it first.
        detach(&point);
        let _ = std::fs::remove_dir(&point);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&point)
            .map_err(|e| tr!("Can't open the update's disk image: {e}", e = e))?;
        let out = run_tool(
            Command::new(HDIUTIL)
                // Not `-quiet`: it hides why attaching failed.
                .args(["attach", "-nobrowse", "-noautoopen", "-readonly", "-mountpoint"])
                .arg(&point)
                .arg(dmg)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::piped()),
            ATTACH_LIMIT,
        );
        match out {
            Ok(o) if o.status.success() => Ok(Mounted { point }),
            Ok(o) => {
                let _ = std::fs::remove_dir(&point);
                let e = attach_error(&String::from_utf8_lossy(&o.stderr));
                Err(tr!("Can't open the update's disk image: {e}", e = e))
            }
            Err(e) => {
                // Stopped halfway, it may have mounted the image all the
                // same. One that mounts later goes with the next attach,
                // on quitting or at the next launch.
                detach(&point);
                let _ = std::fs::remove_dir(&point);
                Err(tr!("Can't open the update's disk image: {e}", e = e))
            }
        }
    }
}

/// Why `hdiutil attach` failed, from its stderr: without its deprecation
/// warnings and the `hdiutil: ` prefix.
fn attach_error(stderr: &str) -> String {
    let lines: Vec<&str> = stderr
        .lines()
        .map(|l| l.trim())
        .map(|l| l.strip_prefix("hdiutil:").map_or(l, str::trim_start))
        .filter(|l| !l.is_empty() && !l.starts_with("WARNING") && !l.contains("deprecated"))
        .collect();
    if lines.is_empty() {
        tr!("hdiutil gave no reason").into()
    } else {
        lines.join(" ")
    }
}

impl Drop for Mounted {
    fn drop(&mut self) {
        detach(&self.point);
        let _ = std::fs::remove_dir(&self.point);
    }
}

/// True if something is mounted on `dir` (another device than its parent's).
fn is_mounted(dir: &Path) -> bool {
    let dev = |p: &Path| std::fs::symlink_metadata(p).ok().map(|m| m.dev());
    match (dev(dir), dir.parent().and_then(dev)) {
        (Some(a), Some(b)) => a != b,
        _ => false,
    }
}

fn detach(point: &Path) {
    for force in [false, true] {
        if !is_mounted(point) {
            return;
        }
        let mut cmd = Command::new(HDIUTIL);
        cmd.args(["detach", "-quiet"]);
        if force {
            cmd.arg("-force");
        }
        let _ = run_tool(
            cmd.arg(point)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null()),
            DETACH_LIMIT,
        );
    }
}

/// Removes a file or a whole folder (never following a symlink).
fn remove_path(p: &Path) {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => {
            let _ = std::fs::remove_dir_all(p);
        }
        Ok(_) => {
            let _ = std::fs::remove_file(p);
        }
        Err(_) => {}
    }
}

/// Where this process mounts the image, in the update folder `dir`.
fn mount_point(dir: &Path) -> PathBuf {
    dir.join(format!("mnt-{}", std::process::id()))
}

/// Copies `Cefiro Terminal.app` out of the image to `staged`.
fn stage(dmg: &Path, dir: &Path, staged: &Path) -> Result<(), String> {
    let mount = Mounted::attach(dmg, mount_point(dir))?;
    let app = mount.point.join("Cefiro Terminal.app");
    if !std::fs::symlink_metadata(&app).is_ok_and(|m| m.is_dir()) {
        return Err(tr!("The disk image doesn't contain Cefiro Terminal.app.").into());
    }
    remove_path(staged);
    ditto(&app, staged)
}

/// `ditto`: keeps signatures, extended attributes and permissions intact.
fn ditto(from: &Path, to: &Path) -> Result<(), String> {
    let out = run_tool(
        Command::new(DITTO)
            .arg(from)
            .arg(to)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        DITTO_LIMIT,
    );
    let error = match out {
        Ok(o) if o.status.success() => return Ok(()),
        Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
        Err(e) => e.to_string(),
    };
    remove_path(to);
    Err(tr!("Can't copy the update: {e}", e = error))
}

/// `codesign --verify --deep --strict`, also against `requirement` if any.
fn codesign_verify(app: &Path, requirement: Option<&str>) -> Result<(), String> {
    let mut cmd = Command::new(CODESIGN);
    cmd.args(["--verify", "--deep", "--strict"]);
    if let Some(req) = requirement {
        // `=`: the requirement itself, not a file with it.
        cmd.arg(format!("-R={req}"));
    }
    let out = run_tool(
        cmd.arg(app)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null()),
        CODESIGN_LIMIT,
    )
    // Not checked is not the same as not valid: say which.
    .map_err(|e| tr!("Can't check the update's signature: {e}", e = e))?;
    match out.status.code() {
        Some(0) => Ok(()),
        // The signature is fine, but not from whom the requirement says.
        Some(3) if requirement.is_some() => Err(other_developer()),
        _ => Err(tr!("The update's signature isn't valid.").into()),
    }
}

fn other_developer() -> String {
    tr!("The update is signed by a different developer.").into()
}

/// An Apple Team ID: 10 characters, `A-Z0-9` (safe inside a requirement).
fn valid_team(team: &str) -> bool {
    team.len() == 10 && team.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
}

/// What an update of a copy signed by `team` must satisfy: a certificate
/// chain up to Apple's Developer ID CA, issued to that team, and Cefiro Terminal's identifier.
fn team_requirement(team: &str) -> String {
    format!(
        "anchor apple generic and identifier \"{BUNDLE_ID}\" and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"{team}\""
    )
}

/// A string value of an `Info.plist`.
fn plist_string(plist: &Path, key: &str) -> Option<String> {
    let out = run_tool(
        Command::new(PLUTIL)
            .args(["-extract", key, "raw", "-o", "-"])
            .arg(plist)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
        PLUTIL_LIMIT,
    )
    .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).trim_end_matches('\n').to_string())
}

/// The Team ID updates of the installed bundle `app` must be signed by
/// (`None`: it is ad hoc signed, so there is none to compare with). Fails
/// when it has a certificate but no Team ID can be read from it.
fn running_team(app: &Path) -> Result<Option<String>, String> {
    let unreadable = || tr!("Can't read the signature of the installed Cefiro Terminal.").to_string();
    let out = run_tool(
        Command::new(CODESIGN)
            .args(["-dv", "--verbose=2"])
            .arg(app)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped()),
        CODESIGN_LIMIT,
    )
    .map_err(|_| unreadable())?;
    team_pin(&String::from_utf8_lossy(&out.stderr)).ok_or_else(unreadable)
}

/// [`running_team`] from `codesign -dv --verbose=2` output: `Some(None)` for
/// an ad hoc or unsigned bundle, `Some(team)` for one with a valid Team ID,
/// `None` otherwise (signed with a certificate, or unreadable: fail closed).
/// An ad hoc signature may claim a Team ID; it doesn't count.
fn team_pin(text: &str) -> Option<Option<String>> {
    let lines = || text.lines().map(str::trim);
    if lines().any(|l| l == "Signature=adhoc") || text.contains("is not signed at all") {
        return Some(None);
    }
    lines()
        .find_map(|l| l.strip_prefix("TeamIdentifier="))
        .map(str::trim)
        .filter(|t| valid_team(t))
        .map(|t| Some(t.to_string()))
}

fn has_entitlement(app: &Path, key: &str) -> bool {
    run_tool(
        Command::new(CODESIGN)
            .args(["-d", "--entitlements", "-", "--xml"])
            .arg(app)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
        CODESIGN_LIMIT,
    )
    .is_ok_and(|o| o.status.success() && entitlement_enabled(&String::from_utf8_lossy(&o.stdout), key))
}

/// Whether an entitlements plist (XML) sets `key` to true, parsed structurally
/// via `plutil -convert json` (avoiding XML comment/nesting spoofing and dotted key paths).
fn entitlement_enabled(xml: &str, key: &str) -> bool {
    let Ok(out) = feed_tool(
        Command::new(PLUTIL)
            .args(["-convert", "json", "-o", "-", "--", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null()),
        xml.as_bytes().to_vec(),
        PLUTIL_LIMIT,
    ) else {
        return false;
    };
    out.status.success()
        && serde_json::from_slice::<Value>(&out.stdout)
            .ok()
            .and_then(|v| v.as_object()?.get(key)?.as_bool())
            == Some(true)
}

/// The version of macOS this Mac runs ("15.2").
fn running_macos() -> Option<String> {
    let mut buf = [0u8; 32];
    let mut len = buf.len();
    // SAFETY: the buffer goes with its length, which the call updates.
    let r = unsafe {
        libc::sysctlbyname(
            c"kern.osproductversion".as_ptr(),
            buf.as_mut_ptr().cast(),
            &mut len,
            std::ptr::null_mut(),
            0,
        )
    };
    let text = std::ffi::CStr::from_bytes_until_nul(&buf).ok()?.to_str().ok()?;
    (r == 0 && !text.is_empty()).then(|| text.to_owned())
}

/// Whether macOS `running` can open an app whose `LSMinimumSystemVersion` is
/// `needed`. What isn't a version is left for macOS to decide.
fn macos_is_enough(needed: &str, running: &str) -> bool {
    let parse = |v: &str| {
        let mut parts = v.trim().split('.').map(|n| n.parse::<u32>().ok());
        let mut next = || parts.next().unwrap_or(Some(0));
        Some((next()?, next()?, next()?))
    };
    match (parse(needed), parse(running)) {
        (Some(needed), Some(running)) => running >= needed,
        _ => true,
    }
}

/// Why an update that was downloaded can't go on.
#[derive(Debug, PartialEq, Eq)]
enum Refused {
    /// It isn't what it should be, or something failed (translated).
    Failed(String),
    /// It is fine, but not for this Mac as it is now.
    Blocked(Blocker),
    /// Another copy of Cefiro Terminal has the update folder ([`lock_dir`]).
    InUse,
}

impl From<String> for Refused {
    fn from(e: String) -> Self {
        Refused::Failed(e)
    }
}

impl Refused {
    fn message(&self) -> String {
        match self {
            Refused::Failed(e) => e.clone(),
            Refused::Blocked(b) => b.message(),
            Refused::InUse => in_use_message(),
        }
    }
}

fn in_use_message() -> String {
    tr!(
        "Another copy of Cefiro Terminal that is running is downloading or installing an update. Try again when it has finished."
    )
    .into()
}

/// Everything a staged update must be before it replaces the app; `team`
/// is the running app's ([`running_team`]).
fn verify_bundle(app: &Path, version: &str, team: Option<&str>) -> Result<(), Refused> {
    let requirement = match team {
        Some(t) if valid_team(t) => Some(team_requirement(t)),
        Some(_) => return Err(other_developer().into()),
        None => None,
    };
    codesign_verify(app, requirement.as_deref())?;
    let plist = app.join("Contents/Info.plist");
    let not_cefiro_terminal = || Err(Refused::Failed(tr!("The update isn't a Cefiro Terminal app.").into()));
    if plist_string(&plist, "CFBundleIdentifier").as_deref() != Some(BUNDLE_ID) {
        return not_cefiro_terminal();
    }
    let found = plist_string(&plist, "CFBundleShortVersionString").unwrap_or_default();
    if found != version {
        return Err(tr!(
            "The update is version “{found}” instead of {version}.",
            found = found,
            version = version
        )
        .into());
    }
    if plist_string(&plist, "CFBundleExecutable").as_deref() != Some(EXECUTABLE)
        || !app.join("Contents/MacOS").join(EXECUTABLE).is_file()
    {
        return not_cefiro_terminal();
    }
    if !has_entitlement(app, VIRTUALIZATION) {
        return Err(Refused::Failed(
            tr!("The update lacks the virtualization entitlement the gateway VM needs.").into(),
        ));
    }
    // Last: only what a genuine update asks for counts. Once in place, macOS
    // would refuse to open it.
    if let Some(needed) = plist_string(&plist, "LSMinimumSystemVersion")
        && let Some(running) = running_macos()
        && !macos_is_enough(&needed, &running)
    {
        return Err(Refused::Blocked(Blocker::NeedsMacOs { needed, running }));
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// The update folder
// ---------------------------------------------------------------------------

/// Downloads and staged copies: `$TMPDIR/cefiro-terminal-update` (per-user, 0700).
pub fn update_dir() -> PathBuf {
    std::env::temp_dir().join("cefiro-terminal-update")
}

fn staged_path(dir: &Path, version: &str) -> PathBuf {
    dir.join(format!("Cefiro-Terminal-{version}.app"))
}

/// The update folder taken by this process, until dropped. Every Cefiro
/// Terminal of the user shares that folder, so whoever downloads, stages or
/// installs takes it first: two copies running at once never write the same
/// `.part`, nor stage over the copy the other is installing. It is an
/// advisory lock on the folder itself: it leaves no file behind, and the
/// system lets go of it if the process dies.
#[derive(Debug)]
struct DirLock(std::fs::File);

/// Takes the folder `dir` for this process, waiting up to `wait` for whoever
/// has it. `None`: another copy of Cefiro Terminal still has it.
fn lock_dir(dir: &Path, wait: Duration) -> std::io::Result<Option<DirLock>> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let folder = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(dir)?;
    let fd = std::os::fd::AsRawFd::as_raw_fd(&folder);
    let start = std::time::Instant::now();
    loop {
        if unsafe { libc::flock(fd, libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(DirLock(folder)));
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(libc::EWOULDBLOCK) if start.elapsed() >= wait => return Ok(None),
            Some(libc::EWOULDBLOCK) => std::thread::sleep(POLL),
            Some(libc::EINTR) => {}
            _ => return Err(e),
        }
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        // Not left to closing the descriptor: a tool another thread starts
        // right now holds a copy of it for an instant, and with it the lock.
        unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.0), libc::LOCK_UN) };
    }
}

/// The version an entry of the update folder is for: `Cefiro-Terminal-<v>.app`,
/// `Cefiro-Terminal-<v>-<arch>.dmg` or `Cefiro-Terminal-<v>-<arch>.dmg.part`.
fn entry_version(name: &str) -> Option<String> {
    let rest = name.strip_prefix("Cefiro-Terminal-")?;
    let version = match rest.strip_suffix(".app") {
        Some(v) => v,
        None => {
            let stem = rest.strip_suffix(".dmg.part").or_else(|| rest.strip_suffix(".dmg"))?;
            stem.rsplit_once('-')?.0
        }
    };
    (!version.starts_with('v') && Version::parse(version).is_some()).then(|| version.to_string())
}

fn pid_is_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    let r = unsafe { libc::kill(pid, 0) };
    r == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Empties the update folder except what is for version `keep`. Mount
/// points left by a crash are detached, never deleted with their contents;
/// mounts owned by another live process are left alone.
fn retain_version(dir: &Path, keep: Option<&str>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if let Some(pid_str) = name.strip_prefix("mnt-") {
            if let Ok(pid) = pid_str.parse::<i32>()
                && pid_is_alive(pid)
            {
                continue;
            }
            detach(&path);
            let _ = std::fs::remove_dir(&path);
            continue;
        }
        if keep.is_some() && entry_version(&name).as_deref() == keep {
            continue;
        }
        remove_path(&path);
    }
}

/// At launch: keeps only the newest version waiting to be installed, and
/// nothing when it isn't newer than the running app.
fn clean_update_dir(dir: &Path, current: &str) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    let newest = entries
        .flatten()
        .filter_map(|e| entry_version(&e.file_name().to_string_lossy()))
        .filter_map(|text| Version::parse(&text).map(|v| (v, text)))
        .max_by(|a, b| a.0.cmp(&b.0));
    let current = Version::parse(current);
    let keep = newest
        .filter(|(v, _)| current.as_ref().is_some_and(|c| v > c))
        .map(|(_, text)| text);
    retain_version(dir, keep.as_deref());
}

/// Names [`install_into`] leaves next to the app if it can't finish:
/// `.Cefiro-Terminal-<version>.incoming.app` and `.Cefiro-Terminal-<version>.old.app`.
fn is_leftover_bundle(name: &str) -> bool {
    let Some(rest) = name.strip_prefix(".Cefiro-Terminal-") else {
        return false;
    };
    let version = rest
        .strip_suffix(".incoming.app")
        .or_else(|| rest.strip_suffix(".old.app"));
    version.is_some_and(|v| !v.starts_with('v') && Version::parse(v).is_some())
}

/// Deletes what [`install_into`] left next to `target` (in `parent`), never
/// `target` itself: run from such a leftover, it is the only copy there is.
fn clean_leftovers(parent: &Path, target: &Path) {
    if target
        .file_name()
        .is_some_and(|n| is_leftover_bundle(&n.to_string_lossy()))
    {
        return;
    }
    let Ok(entries) = std::fs::read_dir(parent) else { return };
    for entry in entries.flatten() {
        if entry.path() != target
            && is_leftover_bundle(&entry.file_name().to_string_lossy())
            && entry.file_type().is_ok_and(|t| t.is_dir())
        {
            let _ = std::fs::remove_dir_all(entry.path());
        }
    }
}

/// [`update_dir`] if it exists and is a folder of this user (never
/// another's, nor a symlink), so it is safe to empty.
fn own_update_dir() -> Option<PathBuf> {
    let dir = update_dir();
    let meta = std::fs::symlink_metadata(&dir).ok()?;
    (meta.is_dir() && meta.uid() == unsafe { libc::geteuid() }).then_some(dir)
}

/// [`own_update_dir`], only for a copy that can install updates: the
/// folder is shared by every Cefiro Terminal of this user, and a development build
/// (`cargo run`) must not delete what the installed app downloaded.
fn installable_update_dir() -> Option<PathBuf> {
    install_target().ok().and_then(|_| own_update_dir())
}

fn startup_cleanup() {
    let Ok(target) = install_target() else { return };
    if let Some(dir) = own_update_dir() {
        clean_update_dir(&dir, current_version());
    }
    if let Some(parent) = target.parent() {
        clean_leftovers(parent, &target);
    }
}

/// Where the version that needs a newer macOS than this Mac's is kept from
/// one launch to the next, next to the session's `restore-once`: one line,
/// `<version> <the macOS it needs>`.
fn blocked_path() -> PathBuf {
    crate::profiles::config_dir().join("update-blocked")
}

/// Remembers at `path` that `version` needs macOS `needed`, so the next
/// launches don't download and stage it only to refuse it again.
fn remember_blocked(path: &Path, version: &str, needed: &str) {
    let line = format!("{version} {}\n", needed.trim());
    if let Err(e) = crate::profiles::atomic_write_private(path, &line) {
        eprintln!("cefiro-terminal: {}: {e}", path.display());
    }
}

/// Why `version` can't be installed on macOS `running`, if an earlier launch
/// found out ([`remember_blocked`]). It ends by itself: what is remembered
/// is for one version, so a newer one is tried, and so is that one as soon
/// as macOS is new enough for it.
fn recall_blocked(path: &Path, version: &str, running: &str) -> Option<Blocker> {
    let text = std::fs::read_to_string(path).ok()?;
    let mut words = text.split_whitespace();
    let (Some(blocked), Some(needed), None) = (words.next(), words.next(), words.next()) else {
        return None;
    };
    (blocked == version && !macos_is_enough(needed, running)).then(|| Blocker::NeedsMacOs {
        needed: needed.into(),
        running: running.into(),
    })
}

/// Forgets what [`remember_blocked`] wrote at `path`, if anything.
fn forget_blocked(path: &Path) {
    let _ = std::fs::remove_file(path);
}

/// A real folder: not a symlink, nor a file.
fn is_real_dir(p: &Path) -> bool {
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_dir())
}

/// A downloaded, verified update, ready to install.
#[derive(Debug, Clone)]
struct Prepared {
    staged: PathBuf,
    dmg: PathBuf,
}

/// Download, verification and staging of `release` in `dir`, reusing what
/// an earlier run left there when it still checks out.
fn prepare(
    ep: &Endpoint,
    release: &Release,
    dir: &Path,
    team: Option<&str>,
    cancel: &AtomicBool,
    phase: &dyn Fn(Phase),
) -> Result<Prepared, Refused> {
    cefiro_terminal_vmm::daemon::ensure_private_dir(dir).map_err(|e| {
        tr!(
            "Can't prepare the update folder: {e}",
            e = crate::vm_text::translate(&e)
        )
    })?;
    // Held to the end: no other copy of Cefiro Terminal downloads or stages
    // there meanwhile. What it left is checked like anything found there.
    let _folder = match lock_dir(dir, Duration::ZERO) {
        Ok(Some(lock)) => lock,
        Ok(None) => return Err(Refused::InUse),
        Err(e) => return Err(tr!("Can't prepare the update folder: {e}", e = e).into()),
    };
    let asset = &release.asset;
    let staged = staged_path(dir, &release.version);
    let dmg = dir.join(&asset.name);
    // Always verify the DMG against the release's SHA-256; never reuse an
    // unverified staged `.app` from `$TMPDIR` on ad-hoc builds (`team == None`).
    let sha256 = expected_sha256(ep, asset)?;
    let have = dmg.is_file() && {
        phase(Phase::Verifying);
        verify_download(&dmg, asset.size, &sha256).is_ok()
    };
    if have && team.is_some() && is_real_dir(&staged) {
        phase(Phase::Verifying);
        if verify_bundle(&staged, &release.version, team).is_ok() {
            return Ok(Prepared { staged, dmg });
        }
    }
    remove_path(&staged);
    if !have {
        let total = asset.size;
        phase(Phase::Downloading { done: 0, total });
        download_file(ep, &asset.url, &dmg, total, cancel, &|done| {
            phase(Phase::Downloading {
                done: done.min(total),
                total,
            })
        })?;
        phase(Phase::Verifying);
        verify_download(&dmg, asset.size, &sha256)?;
    }
    if cancel.load(Ordering::Relaxed) {
        return Err(cancelled_message().into());
    }
    stage(&dmg, dir, &staged)?;
    if let Err(e) = verify_bundle(&staged, &release.version, team) {
        remove_path(&staged);
        return Err(e);
    }
    Ok(Prepared { staged, dmg })
}

// ---------------------------------------------------------------------------
// Install
// ---------------------------------------------------------------------------

/// Why this copy of Cefiro Terminal can't replace itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Blocker {
    /// Not running from a `Cefiro Terminal.app` bundle (`cargo run`, a dev build).
    NotBundled,
    /// Run straight from a quarantined download: macOS moved it to a
    /// random read-only path (App Translocation).
    Translocated,
    /// The folder that holds the app can't be written (e.g. the mounted DMG).
    ReadOnly(PathBuf),
    /// The new version has no build for this Mac.
    NoBuild,
    /// The new version is for a newer macOS (known once it is downloaded).
    NeedsMacOs { needed: String, running: String },
}

impl Blocker {
    /// What to tell the user, translated.
    pub fn message(&self) -> String {
        match self {
            Blocker::NotBundled => {
                tr!("Updates can only be installed in Cefiro Terminal.app (this is a development build).").into()
            }
            Blocker::Translocated => tr!(
                "macOS is running Cefiro Terminal from a temporary location. Move it to the Applications folder and open it again to install updates."
            )
            .into(),
            // Already there: only an administrator can write in it.
            Blocker::ReadOnly(dir) if is_applications(dir) => tr!(
                "Replacing Cefiro Terminal in {} needs an administrator account. Install the update manually from its disk image.",
                dir.display()
            ),
            Blocker::ReadOnly(dir) => tr!(
                "Cefiro Terminal can't replace itself in {}. Move it to the Applications folder or install the update manually.",
                dir.display()
            ),
            Blocker::NoBuild => tr!("This version has no build for this Mac yet.").into(),
            Blocker::NeedsMacOs { needed, running } => tr!(
                "This version needs macOS {needed} or later, and this Mac has macOS {running}. Update macOS to install it.",
                needed = needed,
                running = running
            ),
        }
    }
}

/// `/Applications` or `~/Applications`.
fn is_applications(dir: &Path) -> bool {
    dir == Path::new("/Applications") || dirs::home_dir().is_some_and(|h| dir == h.join("Applications"))
}

/// The running `Cefiro Terminal.app` an update would replace, or why it can't be.
pub fn install_target() -> Result<PathBuf, Blocker> {
    let exe = std::env::current_exe()
        .and_then(std::fs::canonicalize)
        .map_err(|_| Blocker::NotBundled)?;
    bundle_of(&exe)
}

/// The bundle of executable `exe` (`<X>.app/Contents/MacOS/<exe>`), if it is
/// Cefiro Terminal's and its folder can take the new copy.
fn bundle_of(exe: &Path) -> Result<PathBuf, Blocker> {
    fn named<'a>(p: Option<&'a Path>, name: &str) -> Option<&'a Path> {
        p.filter(|p| p.file_name().is_some_and(|n| n == name))
    }
    let macos = named(exe.parent(), "MacOS").ok_or(Blocker::NotBundled)?;
    let contents = named(macos.parent(), "Contents").ok_or(Blocker::NotBundled)?;
    let app = contents
        .parent()
        .filter(|p| p.extension().is_some_and(|e| e == "app"))
        .ok_or(Blocker::NotBundled)?;
    if plist_string(&contents.join("Info.plist"), "CFBundleIdentifier").as_deref() != Some(BUNDLE_ID) {
        return Err(Blocker::NotBundled);
    }
    if app.to_string_lossy().contains("/AppTranslocation/") {
        return Err(Blocker::Translocated);
    }
    let parent = app.parent().ok_or(Blocker::NotBundled)?;
    if !writable(parent) {
        return Err(Blocker::ReadOnly(parent.to_path_buf()));
    }
    Ok(app.to_path_buf())
}

fn writable(dir: &Path) -> bool {
    std::ffi::CString::new(dir.as_os_str().as_bytes())
        .is_ok_and(|c| unsafe { libc::access(c.as_ptr(), libc::W_OK) } == 0)
}

fn device(p: &Path) -> Option<u64> {
    std::fs::metadata(p).ok().map(|m| m.dev())
}

/// Exchanges two directories in one step (APFS and HFS+).
fn swap_dirs(a: &Path, b: &Path) -> std::io::Result<()> {
    let a = std::ffi::CString::new(a.as_os_str().as_bytes())?;
    let b = std::ffi::CString::new(b.as_os_str().as_bytes())?;
    if unsafe { libc::renamex_np(a.as_ptr(), b.as_ptr(), libc::RENAME_SWAP) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

fn install_error(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EPERM | libc::EACCES) => tr!(
            "macOS blocked replacing the app. Allow Cefiro Terminal in System Settings › Privacy & Security › App Management, or install the downloaded update manually."
        )
        .into(),
        _ => tr!("Couldn't replace the app: {e}", e = e),
    }
}

type FsOp<'a> = &'a dyn Fn(&Path, &Path) -> std::io::Result<()>;

/// Puts `incoming` at `target`: one atomic swap, or (where the volume can't
/// swap) `target` → `aside` and `incoming` → `target`, rolling back if the
/// second rename fails. Returns where the old bundle ended up.
fn replace_bundle(incoming: &Path, target: &Path, aside: &Path, swap: FsOp, rename: FsOp) -> Result<PathBuf, String> {
    match swap(incoming, target) {
        Ok(()) => return Ok(incoming.to_path_buf()),
        Err(e) if !matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::EOPNOTSUPP | libc::EINVAL)) => {
            return Err(install_error(&e));
        }
        Err(_) => {}
    }
    if std::fs::symlink_metadata(aside).is_ok() {
        std::fs::remove_dir_all(aside).map_err(|e| install_error(&e))?;
    }
    rename(target, aside).map_err(|e| install_error(&e))?;
    if let Err(e) = rename(incoming, target) {
        if rename(aside, target).is_err() {
            return Err(tr!("Couldn't put the app back in place; it is at {}.", aside.display()));
        }
        return Err(install_error(&e));
    }
    Ok(aside.to_path_buf())
}

/// Unless `new` is above `running`: an update never downgrades.
fn check_newer(new: &str, running: &str) -> Result<(), String> {
    match (Version::parse(new), Version::parse(running)) {
        (Some(n), Some(r)) if n > r => Ok(()),
        _ => Err(tr!(
            "Cefiro Terminal {new} isn't newer than the running version ({running}).",
            new = new,
            running = running
        )),
    }
}

/// Unless the bundle at `target` is still the running version: one that
/// was replaced meanwhile (by hand, by a newer copy) is never overwritten.
fn check_target(target: &Path, running: &str) -> Result<(), String> {
    let found = is_real_dir(target)
        .then(|| plist_string(&target.join("Contents/Info.plist"), "CFBundleShortVersionString"))
        .flatten()
        .unwrap_or_default();
    if found == running {
        Ok(())
    } else {
        Err(tr!(
            "Cefiro Terminal changed on disk since it started (now “{found}”). Quit and reopen Cefiro Terminal to check for updates again.",
            found = found
        ))
    }
}

/// The new bundle next to the app must be a real folder (a symlink would be
/// swapped in as it is) and pass every check of [`verify_bundle`] again.
fn check_incoming(incoming: &Path, version: &str, team: Option<&str>) -> Result<(), String> {
    if !is_real_dir(incoming) {
        return Err(tr!("The update was changed after it was verified.").into());
    }
    verify_bundle(incoming, version, team).map_err(|e| e.message())
}

/// Puts the staged copy next to the app as `.Cefiro-Terminal-<new>.incoming.app`,
/// moved when on the same volume (else copied), and verifies it there.
/// Returns its path and whether it was moved.
fn place_incoming(
    staged: &Path,
    parent: &Path,
    new_version: &str,
    team: Option<&str>,
) -> Result<(PathBuf, bool), String> {
    if !is_real_dir(staged) {
        return Err(tr!("The downloaded update is gone. Download it again.").into());
    }
    let incoming = parent.join(format!(".Cefiro-Terminal-{new_version}.incoming.app"));
    match std::fs::symlink_metadata(&incoming) {
        Ok(m) if m.is_dir() => std::fs::remove_dir_all(&incoming).map_err(|e| install_error(&e))?,
        Ok(_) => std::fs::remove_file(&incoming).map_err(|e| install_error(&e))?,
        Err(_) => {}
    }
    let mut moved = false;
    if staged.parent().and_then(device).is_some() && staged.parent().and_then(device) == device(parent) {
        match std::fs::rename(staged, &incoming) {
            Ok(()) => moved = true,
            Err(e) if e.raw_os_error() == Some(libc::EXDEV) => {}
            Err(e) => return Err(install_error(&e)),
        }
    }
    if !moved {
        ditto(staged, &incoming)?;
    }
    if let Err(e) = check_incoming(&incoming, new_version, team) {
        remove_path(&incoming);
        return Err(e);
    }
    Ok((incoming, moved))
}

/// Undoes [`replace_bundle`], which left the old bundle at `old`: the old
/// bundle goes back to `target` and the new one to `incoming`. The path of
/// the app is never left empty.
fn restore_bundle(incoming: &Path, target: &Path, old: &Path, swap: FsOp, rename: FsOp) -> Result<(), String> {
    let stuck = || tr!("Couldn't put the app back in place; it is at {}.", old.display());
    if old == incoming {
        // Swapped: swap back.
        return swap(incoming, target).map_err(|_| stuck());
    }
    // Moved aside: the new bundle out of the way, the old one back.
    rename(target, incoming).map_err(|_| stuck())?;
    if rename(old, target).is_err() {
        let _ = rename(incoming, target);
        return Err(stuck());
    }
    Ok(())
}

fn rename_path(a: &Path, b: &Path) -> std::io::Result<()> {
    std::fs::rename(a, b)
}

/// How [`install_into`] moves bundles (tests make these fail).
#[derive(Clone, Copy)]
struct Fs<'a> {
    /// Exchanges two directories ([`swap_dirs`]).
    swap: FsOp<'a>,
    rename: FsOp<'a>,
}

const REAL_FS: Fs<'static> = Fs {
    swap: &swap_dirs,
    rename: &rename_path,
};

/// Replaces the bundle at `target` (running version `old_version`) with the
/// staged copy of `new_version`, signed by `team` if the running app is.
///
/// Everything that can fail without touching the app comes first: the
/// versions, the bundle at `target`, and the copy put next to it and
/// verified ([`place_incoming`]). Then the two are swapped with `fs`, and
/// only once that worked does `after_swap` run (it stops the gateway VM,
/// whose daemon goes on running the old binary it already mapped): a swap
/// that macOS refuses leaves the VM and its tunnels alone. If `after_swap`
/// fails, the old bundle goes back. Then the old bundle is deleted; if
/// macOS doesn't let it, the next launch tries again. On failure the app is
/// untouched and the staged copy is back in place (unless it didn't pass
/// the checks).
fn install_into(
    staged: &Path,
    target: &Path,
    new_version: &str,
    old_version: &str,
    team: Option<&str>,
    fs: Fs,
    after_swap: &dyn Fn() -> Result<(), String>,
) -> Result<(), String> {
    check_newer(new_version, old_version)?;
    check_target(target, old_version)?;
    let parent = target
        .parent()
        .ok_or_else(|| tr!("Couldn't replace the app: {e}", e = target.display()))?;
    let (incoming, moved) = place_incoming(staged, parent, new_version, team)?;
    // Back where it was, so a retry doesn't need to stage it again.
    let put_back = || {
        if !(moved && (fs.rename)(&incoming, staged).is_ok()) {
            remove_path(&incoming);
        }
    };
    // Copying it may have taken a while: still the running version?
    if let Err(e) = check_target(target, old_version) {
        put_back();
        return Err(e);
    }
    let aside = parent.join(format!(".Cefiro-Terminal-{old_version}.old.app"));
    let old = match replace_bundle(&incoming, target, &aside, fs.swap, fs.rename) {
        Ok(old) => old,
        Err(e) => {
            put_back();
            return Err(e);
        }
    };
    if let Err(e) = after_swap() {
        restore_bundle(&incoming, target, &old, fs.swap, fs.rename)?;
        put_back();
        return Err(e);
    }
    let _ = std::fs::remove_dir_all(old);
    Ok(())
}

/// The command that opens `app` once process `pid` (this app) has exited:
/// a shell of its own process group, so quitting doesn't take it along.
fn relaunch_command(pid: u32, app: &Path) -> Command {
    let mut cmd = Command::new("/bin/bash");
    cmd.arg("-c")
        .arg(r#"while kill -0 "$0" 2>/dev/null; do sleep 0.1; done; exec /usr/bin/open "$1""#)
        .arg(pid.to_string())
        .arg(app)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cmd
}

/// After [`install_blocking`], before quitting: starts what opens `app`
/// ([`State::installed`]) again once this process has exited. Quit only on
/// `Ok`. On `Err` the update is installed all the same, but Cefiro Terminal must be
/// reopened by hand: the state is `Failed`, says so, and keeps
/// [`State::installed`]; nothing else runs until then.
pub fn fail_install_if_stuck(msg: String) {
    set(|s| {
        if s.phase == Phase::Installing {
            s.phase = Phase::Failed;
            s.error = Some(msg);
            s.checking = false;
        }
    });
}

pub fn relaunch(app: &Path) -> Result<(), String> {
    match relaunch_command(std::process::id(), app).spawn() {
        // Reaped by launchd once this process is gone.
        Ok(_) => Ok(()),
        Err(e) => {
            let msg = tr!(
                "The update is installed, but Cefiro Terminal couldn't reopen itself ({e}). Quit Cefiro Terminal and open it again.",
                e = e
            );
            set(|s| {
                s.phase = Phase::Failed;
                s.error = Some(msg.clone());
                s.checking = false;
            });
            Err(msg)
        }
    }
}

// ---------------------------------------------------------------------------
// Shared state and operations
// ---------------------------------------------------------------------------

/// Where the update stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// Not checked yet in this run (or an offered prerelease was withdrawn).
    Idle,
    /// A check asked for by the user while nothing is on offer (automatic
    /// ones keep the phase, and so do manual ones while an update is
    /// offered: see [`State::checking`]).
    Checking,
    UpToDate,
    /// [`State::release`] can be downloaded.
    Available,
    /// Bytes so far of `total`.
    Downloading {
        done: u64,
        total: u64,
    },
    /// Checksum, disk image and signature (after `Downloading`, or when an
    /// earlier download is reused; there is no progress).
    Verifying,
    /// Staged and verified: restart to install it.
    Ready,
    /// [`install_blocking`] runs, or has installed ([`State::installed`])
    /// and Cefiro Terminal is about to reopen.
    Installing,
    /// See [`State::error`] (and [`State::installed`]).
    Failed,
}

/// What the UI shows about updates ([`state`]).
#[derive(Debug, Clone, PartialEq)]
pub struct State {
    pub phase: Phase,
    /// The update found (kept on failure, so it can be retried).
    pub release: Option<Release>,
    /// When the last successful check ended.
    pub checked_at: Option<SystemTime>,
    /// Why the last operation failed (translated). Mostly with `Failed`, but
    /// also with the phase kept when a manual check fails while an update is
    /// on offer, an install can't start while another operation runs, or a
    /// download stands back for another copy of Cefiro Terminal (`Available`).
    pub error: Option<String>,
    /// A newer version without a build for this Mac.
    pub no_build: Option<String>,
    /// The verified copy of the new `Cefiro Terminal.app`, when `Ready`.
    pub staged: Option<PathBuf>,
    /// The downloaded disk image (to install by hand if replacing fails).
    pub dmg: Option<PathBuf>,
    /// Why this copy can't install updates (as of the last check):
    /// [`install_target`]'s reason, `NoBuild` when the only newer
    /// version ([`State::no_build`]) has no build for this Mac, or
    /// `NeedsMacOs` when the one on offer turned out to be for a newer macOS.
    pub blocker: Option<Blocker>,
    /// A check the user asked for is running (whatever the phase).
    pub checking: bool,
    /// The bundle the update was installed into: Cefiro Terminal must reopen it
    /// ([`relaunch`]). Nothing else runs from then on.
    pub installed: Option<PathBuf>,
}

impl State {
    const IDLE: State = State {
        phase: Phase::Idle,
        release: None,
        checked_at: None,
        error: None,
        no_build: None,
        staged: None,
        dmg: None,
        blocker: None,
        checking: false,
        installed: None,
    };
}

static STATE: Mutex<State> = Mutex::new(State::IDLE);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static CANCEL: AtomicBool = AtomicBool::new(false);
/// Installed: wait for the restart, start nothing else.
static INSTALLED: AtomicBool = AtomicBool::new(false);
/// When the last check started, and whether it worked.
static LAST_CHECK: Mutex<Option<(SystemTime, bool)>> = Mutex::new(None);
/// A version whose download the user cancelled: later checks in this run
/// don't download it again on their own.
static CANCELLED_VERSION: Mutex<Option<String>> = Mutex::new(None);
/// A version this Mac can't run, and why: later checks in this run still
/// offer it, but don't download it again. Nor do the next launches
/// ([`remember_blocked`]).
static BLOCKED_VERSION: Mutex<Option<(String, Blocker)>> = Mutex::new(None);

/// A copy of the current state.
pub fn state() -> State {
    STATE.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

/// Changes whenever [`state`] or [`busy`] does.
pub fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

fn bump() {
    GENERATION.fetch_add(1, Ordering::Relaxed);
}

fn set(f: impl FnOnce(&mut State)) {
    let mut st = STATE.lock().unwrap_or_else(|e| e.into_inner());
    let before = st.clone();
    f(&mut st);
    if *st != before {
        bump();
    }
}

/// What the update thread does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Op {
    /// What earlier runs left behind ([`startup_cleanup`]).
    Cleanup,
    Check {
        manual: bool,
    },
    Download,
}

/// The request to keep when `new` comes while `queued` already waits: the
/// later one, except that an automatic check or the cleanup never replaces
/// what the user asked for, and two checks make one (manual if either is).
fn merge_ops(queued: Option<Op>, new: Op) -> Op {
    match (queued, new) {
        (Some(Op::Check { manual: a }), Op::Check { manual: b }) => Op::Check { manual: a || b },
        (Some(q), Op::Check { manual: false } | Op::Cleanup) => q,
        _ => new,
    }
}

/// The operation slot: one runs at a time, on a thread of its own, and the
/// latest request made meanwhile ([`merge_ops`]) runs right after it.
struct Worker {
    slot: Mutex<Slot>,
}

struct Slot {
    busy: bool,
    queued: Option<Op>,
    /// [`Worker::acquire`] waits for the slot: queued operations wait too.
    reserved: bool,
}

impl Worker {
    const fn new() -> Worker {
        Worker {
            slot: Mutex::new(Slot {
                busy: false,
                queued: None,
                reserved: false,
            }),
        }
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Runs `op` with `run` on a thread of its own, or keeps it for when
    /// the operation running now ends.
    fn request(&'static self, op: Op, run: fn(Op)) {
        {
            let mut s = self.slot();
            if s.busy || s.reserved {
                s.queued = Some(merge_ops(s.queued, op));
                return;
            }
            s.busy = true;
        }
        bump();
        self.spawn(op, run);
    }

    /// Runs `op`, then whatever was asked for meanwhile, with the slot taken.
    fn spawn(&'static self, op: Op, run: fn(Op)) {
        let spawned = std::thread::Builder::new().name("updater".into()).spawn(move || {
            let mut op = op;
            loop {
                run(op);
                match self.next() {
                    Some(next) => op = next,
                    None => break,
                }
            }
        });
        if spawned.is_err() {
            self.slot().busy = false;
            bump();
        }
    }

    /// The queued operation to run now (keeping the slot), or `None` after
    /// freeing the slot.
    fn next(&self) -> Option<Op> {
        let mut s = self.slot();
        if !s.reserved
            && let Some(op) = s.queued.take()
        {
            return Some(op);
        }
        s.busy = false;
        drop(s);
        bump();
        None
    }

    /// Takes the slot for the caller, waiting up to `timeout` for the
    /// operation running now; what is queued runs once the guard drops.
    fn acquire(&'static self, timeout: Duration, run: fn(Op)) -> Option<SlotGuard> {
        let start = std::time::Instant::now();
        loop {
            {
                let mut s = self.slot();
                if !s.busy {
                    s.busy = true;
                    s.reserved = false;
                    drop(s);
                    bump();
                    return Some(SlotGuard { worker: self, run });
                }
                if start.elapsed() >= timeout {
                    s.reserved = false;
                    return None;
                }
                s.reserved = true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

/// The slot taken by [`Worker::acquire`]; dropping it runs what was queued.
struct SlotGuard {
    worker: &'static Worker,
    run: fn(Op),
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        if let Some(op) = self.worker.next() {
            self.worker.spawn(op, self.run);
        }
    }
}

static WORKER: Worker = Worker::new();

/// Whether an operation (check, download, cleanup, install) is running.
/// Requests made meanwhile aren't lost: the latest runs next.
pub fn busy() -> bool {
    WORKER.slot().busy
}

fn request(op: Op) {
    if !INSTALLED.load(Ordering::Acquire) {
        WORKER.request(op, run_op);
    }
}

fn run_op(op: Op) {
    if INSTALLED.load(Ordering::Acquire) {
        return;
    }
    match op {
        Op::Cleanup => startup_cleanup(),
        Op::Check { manual } => {
            CANCEL.store(false, Ordering::Relaxed);
            run_check(manual);
        }
        Op::Download => {
            CANCEL.store(false, Ordering::Relaxed);
            run_download();
        }
    }
}

/// Looks for an update in the background (after the operation running now,
/// if any). `manual` reports failures and shows that it checks
/// ([`State::checking`], and `Checking` while nothing is on offer);
/// automatic checks fail silently. When an update is found, automatic
/// checks and downloads are both on in Settings and this copy can install
/// it, the download starts on its own; otherwise (e.g. a manual check with
/// automatic checks off) it is only offered.
pub fn check(manual: bool) {
    request(Op::Check { manual });
}

/// Downloads, verifies and stages [`State::release`] in the background
/// (after the operation running now, if any).
pub fn download() {
    request(Op::Download);
}

/// Stops a download in progress (the phase goes back to `Available`, and
/// later automatic checks leave that version for [`download`]).
pub fn cancel() {
    CANCEL.store(true, Ordering::Relaxed);
}

/// Call when `settings.update_prereleases` changes. Turned off while a
/// prerelease is on offer (downloading, ready or failed): its download stops,
/// it is withdrawn (its files go, and the state forgets it) and a quiet
/// check looks for a release instead, whatever `check_updates` says. Turned
/// on: a quiet check, when automatic checks are on. Queued while another
/// operation runs.
pub fn prereleases_changed() {
    let settings = crate::settings::get();
    let st = state();
    if unwanted_prerelease(&st, settings.update_prereleases) {
        if matches!(st.phase, Phase::Downloading { .. } | Phase::Verifying) {
            CANCEL.store(true, Ordering::Relaxed);
        }
        check(false);
    } else if settings.update_prereleases && settings.check_updates {
        check(false);
    }
}

/// Whether the release on offer is a prerelease although they are off.
fn unwanted_prerelease(st: &State, prereleases: bool) -> bool {
    !prereleases && st.release.as_ref().is_some_and(|r| r.prerelease)
}

/// Forgets the release on offer and deletes its files (an unwanted
/// prerelease). The phase goes back to `Idle` until the next check.
fn withdraw() {
    set(|s| {
        *s = State {
            checked_at: s.checked_at,
            blocker: s.blocker.clone(),
            ..State::IDLE
        }
    });
    if let Some(dir) = installable_update_dir() {
        retain_version(&dir, None);
    }
}

/// The phase a manual check shows while it runs: an update already on
/// offer stays on offer ([`State::checking`] says it checks).
fn checking_phase(before: Phase) -> Phase {
    match before {
        Phase::Idle | Phase::UpToDate | Phase::Failed | Phase::Checking => Phase::Checking,
        other => other,
    }
}

/// Whether a check that found an update downloads it on its own: only with
/// automatic checks and downloads on, in a copy that can install it, and
/// unless the user cancelled that version's download in this run.
fn auto_download(check_updates: bool, download_updates: bool, installable: bool, cancelled_before: bool) -> bool {
    check_updates && download_updates && installable && !cancelled_before
}

fn run_check(manual: bool) {
    // The user is restarting to install what is ready: leave it alone.
    if crate::workspace::restart_pending() {
        return;
    }
    if manual {
        set(|s| {
            s.phase = checking_phase(s.phase);
            s.checking = true;
            s.error = None;
        });
    }
    check_now(manual);
    set(|s| {
        s.checking = false;
        // `Checking` only while a check runs: never left behind.
        if s.phase == Phase::Checking {
            s.phase = Phase::Idle;
        }
    });
}

fn check_now(manual: bool) {
    let started = SystemTime::now();
    if unwanted_prerelease(&state(), crate::settings::get().update_prereleases) {
        withdraw();
    }
    let st = state();
    let found = fetch_and_pick(
        &|| fetch_releases(&Endpoint::github()),
        current_version(),
        arch(),
        &|| crate::settings::get().update_prereleases,
    );
    // As they are now: they may have changed while the list downloaded.
    let settings = crate::settings::get();
    *LAST_CHECK.lock().unwrap_or_else(|e| e.into_inner()) = Some((started, found.is_ok()));
    let pick = match found {
        Ok(pick) => pick,
        Err(e) => {
            if manual {
                set(|s| {
                    // An update already found stays on offer.
                    if s.phase == Phase::Checking {
                        s.phase = Phase::Failed;
                    }
                    s.error = Some(e);
                    s.checking = false;
                });
            } else {
                eprintln!("cefiro-terminal: update check: {e}");
            }
            return;
        }
    };
    let target = install_target();
    let blocker = target.as_ref().err().cloned();
    let installable = blocker.is_none();
    let checked_at = Some(SystemTime::now());
    let Some(release) = pick.release else {
        let blocker = blocker.or(pick.no_build.as_ref().map(|_| Blocker::NoBuild));
        set(|s| {
            *s = State {
                phase: Phase::UpToDate,
                checked_at,
                no_build: pick.no_build,
                blocker,
                ..State::IDLE
            }
        });
        if let Some(dir) = installable.then(own_update_dir).flatten() {
            retain_version(&dir, None);
        }
        if installable {
            forget_blocked(&blocked_path());
        }
        return;
    };
    let same = st.release.as_ref().is_some_and(|r| r.version == release.version);
    if same && st.phase == Phase::Ready && st.staged.as_deref().is_some_and(is_real_dir) {
        set(|s| {
            s.phase = Phase::Ready;
            s.release = Some(release);
            s.checked_at = checked_at;
            s.no_build = pick.no_build;
            s.blocker = blocker;
            s.error = None;
            s.checking = false;
        });
        return;
    }
    if !same && let Some(dir) = installable.then(own_update_dir).flatten() {
        retain_version(&dir, Some(&release.version));
    }
    let blocker = blocker.or_else(|| {
        let blocked = BLOCKED_VERSION.lock().unwrap_or_else(|e| e.into_inner());
        blocked
            .as_ref()
            .filter(|(v, _)| *v == release.version)
            .map(|(_, b)| b.clone())
    });
    // What an earlier launch found out, while it still holds. Only a copy
    // that can install gets here, and only it writes or forgets it.
    let blocker = blocker.or_else(|| {
        let path = blocked_path();
        let remembered = running_macos().and_then(|running| recall_blocked(&path, &release.version, &running));
        if remembered.is_none() {
            forget_blocked(&path);
        }
        remembered
    });
    let cancelled_before = CANCELLED_VERSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .is_some_and(|v| *v == release.version);
    let auto = auto_download(
        settings.check_updates,
        settings.download_updates,
        blocker.is_none(),
        cancelled_before,
    );
    set(|s| {
        *s = State {
            phase: Phase::Available,
            release: Some(release),
            checked_at,
            no_build: pick.no_build,
            blocker,
            ..State::IDLE
        }
    });
    // Prereleases were turned off right after the list was picked, before
    // `prereleases_changed` could see this one: a check right after this
    // one withdraws it.
    if unwanted_prerelease(&state(), crate::settings::get().update_prereleases) {
        check(false);
        return;
    }
    if auto {
        run_download();
    }
}

/// Gets the release list with `fetch` and picks from it, with prereleases
/// as `prereleases` says once the list is in: the setting may change while
/// it downloads.
fn fetch_and_pick(
    fetch: &dyn Fn() -> Result<String, String>,
    current: &str,
    arch: &str,
    prereleases: &dyn Fn() -> bool,
) -> Result<Pick, String> {
    let json = fetch()?;
    pick_release(&json, current, arch, prereleases())
}

fn run_download() {
    let st = state();
    if unwanted_prerelease(&st, crate::settings::get().update_prereleases) {
        withdraw();
        return;
    }
    let Some(release) = st.release else { return };
    // Only a copy that can install downloads (`cargo run` never does).
    let target = match install_target() {
        Ok(t) => t,
        Err(b) => {
            set(|s| s.blocker = Some(b));
            return;
        }
    };
    let team = match running_team(&target) {
        Ok(team) => team,
        Err(e) => {
            set(|s| {
                s.phase = Phase::Failed;
                s.error = Some(e);
            });
            return;
        }
    };
    set(|s| {
        s.phase = Phase::Downloading {
            done: 0,
            total: release.asset.size,
        };
        s.error = None;
    });
    let result = prepare(
        &Endpoint::github(),
        &release,
        &update_dir(),
        team.as_deref(),
        &CANCEL,
        &|phase| set(|s| s.phase = phase),
    );
    let unwanted = release.prerelease && !crate::settings::get().update_prereleases;
    match result {
        Ok(_) | Err(_) if unwanted => withdraw(),
        Ok(p) => set(|s| {
            s.phase = Phase::Ready;
            s.staged = Some(p.staged);
            s.dmg = Some(p.dmg);
            s.error = None;
        }),
        // Still on offer: once the other copy is done, what it downloaded
        // is checked and used.
        Err(Refused::InUse) => set(|s| {
            s.phase = Phase::Available;
            s.error = Some(in_use_message());
        }),
        Err(_) if CANCEL.load(Ordering::Relaxed) => {
            *CANCELLED_VERSION.lock().unwrap_or_else(|e| e.into_inner()) = Some(release.version.clone());
            set(|s| {
                s.phase = Phase::Available;
                s.error = None;
            })
        }
        Err(Refused::Blocked(b)) => {
            if let Blocker::NeedsMacOs { needed, .. } = &b {
                remember_blocked(&blocked_path(), &release.version, needed);
            }
            let blocked = Some((release.version.clone(), b.clone()));
            *BLOCKED_VERSION.lock().unwrap_or_else(|e| e.into_inner()) = blocked;
            set(|s| {
                s.phase = Phase::Available;
                s.blocker = Some(b);
                s.error = None;
            })
        }
        Err(Refused::Failed(e)) => set(|s| {
            s.phase = Phase::Failed;
            s.error = Some(e);
        }),
    }
}

/// Installs the `Ready` update: checks the bundle to replace and the staged
/// copy, swaps the bundle, then stops the gateway VM (swapping back if it
/// can't), and marks the session to be restored once. Blocking (seconds): call it from a background thread once
/// the user agreed. On `Ok` the phase stays `Installing` and
/// [`State::installed`] is the bundle: on the UI thread, save the session,
/// call [`relaunch`] with it and quit if that worked. On error the state says
/// why ([`State::error`]): `Failed` (retry with [`download`], which reuses
/// the staged copy) and the installed app is untouched; when it couldn't
/// even start (another operation didn't end, nothing ready) the phase of
/// that other operation stays.
pub fn install_blocking() -> Result<(), String> {
    let Some(_slot) = WORKER.acquire(Duration::from_secs(120), run_op) else {
        return Err(early_install_error(tr!("Another update task is still running.").into()));
    };
    let st = state();
    let (Phase::Ready, Some(release), Some(staged)) = (st.phase, st.release, st.staged) else {
        return Err(early_install_error(tr!("No update is ready to install.").into()));
    };
    set(|s| {
        s.phase = Phase::Installing;
        s.error = None;
    });
    let result = install_target().map_err(|b| b.message()).and_then(|target| {
        let team = running_team(&target)?;
        // Until it is in place: another copy of Cefiro Terminal would stage
        // over the copy being installed, or delete it to stage it again.
        let _folder = match staged.parent().map(|dir| lock_dir(dir, INSTALL_LOCK_WAIT)) {
            Some(Ok(None)) => return Err(in_use_message()),
            // A folder that can't be opened: `install_into` says what is
            // wrong with the staged copy.
            other => other.and_then(Result::ok).flatten(),
        };
        crate::state::mark_restore_once()?;
        install_into(
            &staged,
            &target,
            &release.version,
            current_version(),
            team.as_deref(),
            REAL_FS,
            &|| {
                crate::vmd::stop_for_update(VM_STOP_TIMEOUT)
                    .map_err(|e| tr!("Couldn't stop the gateway VM: {e}", e = e))
            },
        )?;
        Ok(target)
    });
    match result {
        Ok(target) => {
            INSTALLED.store(true, Ordering::Release);

            set(|s| {
                s.staged = None;
                s.installed = Some(target);
            });
            Ok(())
        }
        Err(e) => {
            crate::state::take_restore_once();
            // The VM may start again: this app stays.
            crate::vmd::release_update_hold();
            set(|s| {
                s.phase = Phase::Failed;
                s.error = Some(e.clone());
                if !is_real_dir(&staged) {
                    s.staged = None;
                }
            });
            Err(e)
        }
    }
}

/// An install that couldn't start: the state says why. A phase of another
/// operation (checking, downloading) stays; anything else becomes `Failed`.
fn early_install_error(e: String) -> String {
    set(|s| {
        s.error = Some(e.clone());
        if !matches!(
            s.phase,
            Phase::Checking | Phase::Downloading { .. } | Phase::Verifying | Phase::Idle | Phase::UpToDate
        ) {
            s.phase = Phase::Failed;
        }
    });
    e
}

/// Whether an automatic check is due, given when the last one started and
/// whether it worked.
fn check_due(last: Option<(SystemTime, bool)>, now: SystemTime) -> bool {
    let Some((at, ok)) = last else { return true };
    let every = if ok { CHECK_EVERY } else { RETRY_AFTER_FAILURE };
    // A clock moved backwards also checks.
    now.duration_since(at).map_or(true, |d| d >= every)
}

/// Quitting: a download stops now (curl would go on without Cefiro Terminal) and the
/// disk image this process mounted is detached.
fn on_quit() {
    CANCEL.store(true, Ordering::Relaxed);
    let pid = CURL_PID.swap(0, Ordering::AcqRel);
    if pid > 1 {
        unsafe { libc::kill(pid, libc::SIGKILL) };
    }
    detach(&mount_point(&update_dir()));
}

/// Called once at launch (never from `cefiro-terminal --vmd`): cleans what earlier
/// updates left behind, then checks ~5 s later and every 6 h while
/// `settings.check_updates` is on (read again each minute), and stops a
/// download when Cefiro Terminal quits.
pub fn start(cx: &mut gpui::App) {
    request(Op::Cleanup);
    cx.on_app_quit(|_| {
        on_quit();
        async {}
    })
    .detach();
    cx.spawn(async move |cx| {
        cx.background_executor().timer(FIRST_CHECK).await;
        loop {
            let last = *LAST_CHECK.lock().unwrap_or_else(|e| e.into_inner());
            if crate::settings::get().check_updates
                && check_due(last, SystemTime::now())
                && !crate::workspace::restart_pending()
            {
                check(false);
            }
            cx.background_executor().timer(TICK).await;
        }
    })
    .detach();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::io::{BufRead, BufReader, Write};
    use std::sync::atomic::AtomicUsize;

    /// A folder under `$TMPDIR` removed at the end of the test.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            static N: AtomicUsize = AtomicUsize::new(0);
            let n = N.fetch_add(1, Ordering::Relaxed);
            let p = std::env::temp_dir().join(format!("cefiro-terminal-upd-{name}-{}-{n}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            // Canonical (/private/var/…), like the paths the code computes.
            TempDir(std::fs::canonicalize(&p).unwrap())
        }
    }

    impl std::ops::Deref for TempDir {
        type Target = Path;
        fn deref(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn v(s: &str) -> Version {
        Version::parse(s).unwrap_or_else(|| panic!("{s} should parse"))
    }

    #[test]
    fn parses_versions() {
        assert_eq!(
            v("v1.2.3"),
            Version {
                major: 1,
                minor: 2,
                patch: 3,
                pre: vec![]
            }
        );
        assert_eq!(
            v("1.2.3-beta.11").pre,
            vec![PreIdent::Text("beta".into()), PreIdent::Num(11)]
        );
        assert_eq!(v("1.2.3-rc-1+build.5").pre, vec![PreIdent::Text("rc-1".into())]);
        for bad in [
            "",
            "v",
            "1",
            "1.2",
            "1.2.3.4",
            "1.2.x",
            "1..3",
            "1.2.3-",
            "1.2.3-a..b",
            "1.2.3+",
            "1.2.3-a/b",
            "x1.2.3",
            " 1.2.3",
            "1.2.3-é",
            "99999999999999999999.0.0",
        ] {
            assert_eq!(Version::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn orders_versions_like_semver() {
        // The example list of semver.org, in increasing order.
        let list = [
            "1.0.0-alpha",
            "1.0.0-alpha.1",
            "1.0.0-alpha.beta",
            "1.0.0-beta",
            "1.0.0-beta.2",
            "1.0.0-beta.11",
            "1.0.0-rc.1",
            "1.0.0",
            "1.0.1",
            "1.1.0",
            "1.10.0",
            "2.0.0",
        ];
        for pair in list.windows(2) {
            assert!(v(pair[0]) < v(pair[1]), "{} < {}", pair[0], pair[1]);
        }
        assert_eq!(v("v1.0.0").cmp(&v("1.0.0+abc")), Cmp::Equal);
        assert!(v("0.10.0") > v("0.9.9"));
        assert!(v("1.0.0-2") < v("1.0.0-10"));
        assert!(v("1.0.0-a") > v("1.0.0-9"));
    }

    #[test]
    fn maps_architectures() {
        assert_eq!(arch_name("aarch64"), "arm64");
        assert_eq!(arch_name("x86_64"), "x86_64");
        assert!(matches!(arch(), "arm64" | "x86_64"));
    }

    const SHA_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    fn asset_json(name: &str, digest: Option<&str>) -> Value {
        let mut a = serde_json::json!({
            "name": name,
            "size": 1234,
            "browser_download_url": format!("https://github.com/Cefiro-Labs/cefiro-terminal/releases/download/x/{name}"),
        });
        if let Some(d) = digest {
            a["digest"] = d.into();
        }
        a
    }

    fn release_json(tag: &str, draft: bool, prerelease: bool, assets: Vec<Value>) -> Value {
        serde_json::json!({
            "tag_name": tag,
            "name": format!("Cefiro Terminal {tag}"),
            "body": format!("Notas de {tag}"),
            "html_url": format!("https://github.com/Cefiro-Labs/cefiro-terminal/releases/tag/{tag}"),
            "draft": draft,
            "prerelease": prerelease,
            "published_at": "2026-12-01T10:00:00Z",
            "assets": assets,
        })
    }

    fn dmg(tag: &str, arch: &str) -> Value {
        let ver = tag.trim_start_matches('v');
        asset_json(
            &format!("Cefiro-Terminal-{ver}-{arch}.dmg"),
            Some(&format!("sha256:{}", SHA_A.to_uppercase())),
        )
    }

    fn pick(list: &[Value], current: &str, pre: bool) -> Pick {
        pick_release(&Value::from(list.to_vec()).to_string(), current, "arm64", pre).unwrap()
    }

    #[test]
    fn picks_the_newest_release_with_a_build() {
        let list = [
            release_json("v0.2.0", false, false, vec![dmg("v0.2.0", "arm64")]),
            release_json("v0.4.0", true, false, vec![dmg("v0.4.0", "arm64")]),
            release_json("v0.3.1", false, false, vec![dmg("v0.3.1", "arm64")]),
            release_json("v0.3.0", false, false, vec![dmg("v0.3.0", "arm64")]),
            release_json("v0.5.0-beta.1", false, false, vec![dmg("v0.5.0-beta.1", "arm64")]),
            release_json("v0.6.0", false, true, vec![dmg("v0.6.0", "arm64")]),
            release_json("nightly", false, false, vec![dmg("nightly", "arm64")]),
            release_json("v0.1.0", false, false, vec![dmg("v0.1.0", "arm64")]),
        ];
        let p = pick(&list, "0.2.0", false);
        let r = p.release.unwrap();
        assert_eq!((r.version.as_str(), r.tag.as_str()), ("0.3.1", "v0.3.1"));
        assert_eq!(r.name, "Cefiro Terminal v0.3.1");
        assert_eq!(r.notes, "Notas de v0.3.1");
        assert_eq!(
            r.html_url,
            "https://github.com/Cefiro-Labs/cefiro-terminal/releases/tag/v0.3.1"
        );
        assert_eq!(r.published_at, "2026-12-01T10:00:00Z");
        assert!(!r.prerelease);
        assert_eq!(r.asset.name, "Cefiro-Terminal-0.3.1-arm64.dmg");
        assert_eq!(r.asset.size, 1234);
        assert_eq!(r.asset.sha256.as_deref(), Some(SHA_A));
        assert_eq!(r.asset.sha256_url, None);
        assert_eq!(p.no_build, None);

        // With prereleases: the flagged one and the one with '-' in the tag.
        let r = pick(&list, "0.2.0", true).release.unwrap();
        assert_eq!(r.version, "0.6.0");
        assert!(r.prerelease);
        let without_06: Vec<Value> = list.iter().filter(|r| r["tag_name"] != "v0.6.0").cloned().collect();
        let r = pick(&without_06, "0.2.0", true).release.unwrap();
        assert_eq!(r.version, "0.5.0-beta.1");
        assert!(r.prerelease);

        // Up to date, and ahead of every release.
        assert_eq!(pick(&list, "0.3.1", false), Pick::default());
        assert_eq!(pick(&list, "1.0.0", true), Pick::default());
        // A prerelease of the running version is older than it.
        assert_eq!(pick(&list, "0.5.0", true).release.unwrap().version, "0.6.0");
        assert_eq!(pick(&list, "0.6.0", true), Pick::default());
    }

    #[test]
    fn needs_the_exact_asset_for_this_mac() {
        let list = [
            release_json("v0.3.0", false, false, vec![dmg("v0.3.0", "arm64")]),
            release_json(
                "v0.4.0",
                false,
                false,
                vec![
                    dmg("v0.4.0", "x86_64"),
                    asset_json("Cefiro-Terminal-0.4.0-arm64.dmg.sha256", None),
                    asset_json("Cefiro-Terminal-0.4.0-vm-sources.tar", None),
                    asset_json("cefiro-terminal-0.4.0-arm64.dmg", None),
                    asset_json("Rusty-0.4.0-arm64.dmg", None),
                    asset_json("Cefiro-Terminal-0.4.0-arm64.zip", None),
                ],
            ),
        ];
        let p = pick(&list, "0.2.0", false);
        assert_eq!(p.release.unwrap().version, "0.3.0");
        assert_eq!(p.no_build.as_deref(), Some("0.4.0"));
        // The Intel build is found on Intel.
        let json = Value::from(list.to_vec()).to_string();
        let intel = pick_release(&json, "0.2.0", "x86_64", false).unwrap();
        assert_eq!(intel.release.unwrap().version, "0.4.0");
        assert_eq!(intel.no_build, None);
        // Only a version without a build: up to date, but say so.
        let p = pick(&list, "0.3.0", false);
        assert_eq!((p.release, p.no_build.as_deref()), (None, Some("0.4.0")));
        // An older version without a build doesn't matter.
        let list = [
            release_json("v0.4.0", false, false, vec![dmg("v0.4.0", "arm64")]),
            release_json("v0.3.0", false, false, vec![]),
        ];
        assert_eq!(pick(&list, "0.2.0", false).no_build, None);
    }

    #[test]
    fn reads_checksums_of_the_asset() {
        let sums = asset_json("Cefiro-Terminal-0.3.0-arm64.dmg.sha256", None);
        let cases = [
            (Some(format!("sha256:{SHA_A}")), Some(SHA_A)),
            (Some(format!("sha256:{}", &SHA_A[1..])), None),
            (Some(format!("sha512:{SHA_A}")), None),
            (Some(format!("sha256:{}g", &SHA_A[1..])), None),
            (None, None),
        ];
        for (digest, want) in cases {
            let dmg = asset_json("Cefiro-Terminal-0.3.0-arm64.dmg", digest.as_deref());
            let list = [release_json("v0.3.0", false, false, vec![dmg, sums.clone()])];
            let a = pick(&list, "0.2.0", false).release.unwrap().asset;
            assert_eq!(a.sha256.as_deref(), want, "{digest:?}");
            assert_eq!(
                a.sha256_url.as_deref(),
                Some(
                    "https://github.com/Cefiro-Labs/cefiro-terminal/releases/download/x/Cefiro-Terminal-0.3.0-arm64.dmg.sha256"
                )
            );
        }
        // An asset with no size or no URL is not a build.
        let mut empty = asset_json("Cefiro-Terminal-0.3.0-arm64.dmg", None);
        empty["size"] = 0.into();
        let p = pick(&[release_json("v0.3.0", false, false, vec![empty])], "0.2.0", false);
        assert_eq!(p.no_build.as_deref(), Some("0.3.0"));
    }

    #[test]
    fn rejects_answers_that_are_not_a_release_list() {
        for json in ["", "{\"message\":\"Not Found\"}", "<html>", "null"] {
            assert!(pick_release(json, "0.2.0", "arm64", false).is_err(), "{json}");
        }
        assert!(pick_release("[]", "not a version", "arm64", false).is_err());
        assert_eq!(pick_release("[]", "0.2.0", "arm64", false).unwrap(), Pick::default());
        // Odd entries are skipped, not fatal.
        let json = r#"[{"tag_name": 3}, {"assets": "x"}, 7, {"tag_name": "v0.3.0", "assets": null}]"#;
        let p = pick_release(json, "0.2.0", "arm64", false).unwrap();
        assert_eq!((p.release, p.no_build.as_deref()), (None, Some("0.3.0")));
    }

    #[test]
    fn checksum_files_and_their_agreement() {
        let line = format!("{}  Cefiro-Terminal-0.3.0-arm64.dmg\n", SHA_A.to_uppercase());
        assert_eq!(parse_sha256_file(line.as_bytes()).as_deref(), Some(SHA_A));
        assert_eq!(parse_sha256_file(b""), None);
        assert_eq!(parse_sha256_file(b"abc  file"), None);
        assert_eq!(parse_sha256_file(&[0xff, 0xfe]), None);

        let b = "b".repeat(64);
        assert_eq!(combine_checksums(Some(SHA_A), Some(SHA_A)).unwrap(), SHA_A);
        assert_eq!(combine_checksums(Some(SHA_A), None).unwrap(), SHA_A);
        assert_eq!(combine_checksums(None, Some(&b)).unwrap(), b);
        assert!(combine_checksums(Some(SHA_A), Some(&b)).is_err());
        assert!(combine_checksums(None, None).is_err());
    }

    #[test]
    fn curl_output_and_errors() {
        assert_eq!(split_status(b"[1]200".to_vec()), (b"[1]".to_vec(), 200));
        assert_eq!(split_status(b"404".to_vec()), (vec![], 404));
        assert_eq!(split_status(b"x".to_vec()), (b"x".to_vec(), 0));

        assert_eq!(failure(Some(0), 200), None);
        assert_eq!(failure(Some(0), 206), None);
        assert_eq!(failure(Some(0), 404), Some((Some(22), 404)), "curl 8.14 with --retry");
        assert_eq!(failure(Some(0), 0), Some((Some(22), 0)));
        assert_eq!(failure(Some(7), 0), Some((Some(7), 0)));
        assert_eq!(failure(None, 0), Some((None, 0)));
        assert!(transient(Some(7), 0) && transient(Some(28), 0) && transient(Some(22), 503));
        // Dropped halfway: a short body, an HTTP/2 stream reset, a cut handshake.
        for exit in [16, 18, 35, 92] {
            assert!(transient(Some(exit), 200), "curl {exit}");
        }
        assert!(!transient(Some(22), 404) && !transient(Some(22), 403) && !transient(Some(60), 0));
        assert!(!transient(Some(33), 0) && !transient(None, 0));
        assert_eq!(
            curl_error(Some(18), 200),
            curl_error(Some(6), 0),
            "both: can't reach it"
        );
        assert_eq!(curl_error(Some(92), 0), curl_error(Some(6), 0));

        let msgs = [
            curl_error(Some(22), 403),
            curl_error(Some(22), 429),
            curl_error(Some(22), 500),
            curl_error(Some(6), 0),
            curl_error(Some(60), 0),
            curl_error(Some(1), 0),
            curl_error(Some(99), 0),
            curl_error(None, 0),
            curl_error(Some(23), 200),
        ];
        assert_eq!(msgs[0], msgs[1], "403 and 429 are both rate limits");
        let distinct: std::collections::HashSet<&String> = msgs[1..].iter().collect();
        assert_eq!(distinct.len(), msgs.len() - 1, "{msgs:#?}");
        assert!(msgs[2].contains("500") && msgs[6].contains("99"), "{msgs:#?}");
    }

    #[test]
    fn curl_ignores_its_configuration() {
        let cmd = Endpoint::github().curl();
        let args: Vec<&std::ffi::OsStr> = cmd.get_args().collect();
        assert_eq!(
            args.first().copied(),
            Some(std::ffi::OsStr::new("-q")),
            "only first counts"
        );
        assert_eq!(&args[1..5], ["--proto", "=https", "--proto-redir", "=https"]);
        let removed: Vec<&std::ffi::OsStr> = cmd.get_envs().filter(|(_, v)| v.is_none()).map(|(k, _)| k).collect();
        for var in CURL_ENV {
            assert!(removed.contains(&std::ffi::OsStr::new(var)), "{var}");
        }
    }

    #[test]
    fn reads_codesign_output() {
        let adhoc = "Executable=/x\nIdentifier=io.cefiro.terminal\nSignature=adhoc\nTeamIdentifier=not set\n";
        assert_eq!(team_pin(adhoc), Some(None));
        // An ad hoc signature can claim any team: no pin from it.
        let claimed = "Signature=adhoc\nTeamIdentifier=ABCDE12345\n";
        assert_eq!(team_pin(claimed), Some(None));
        let dev = "Authority=Developer ID Application: X (ABCDE12345)\nAuthority=Developer ID Certification Authority\nTeamIdentifier=ABCDE12345\n";
        assert_eq!(team_pin(dev), Some(Some("ABCDE12345".into())));
        assert_eq!(team_pin("x: code object is not signed at all"), Some(None));
        // A certificate without a usable team, or nothing readable: fail closed.
        let no_team = "Authority=Developer ID Application: X (ABCDE12345)\nTeamIdentifier=not set\n";
        assert_eq!(team_pin(no_team), None);
        assert_eq!(
            team_pin("Authority=Developer ID Application: X\nTeamIdentifier=AB\"CDE1234\n"),
            None
        );
        assert_eq!(team_pin(""), None);

        assert!(valid_team("ABCDE12345") && valid_team("0123456789"));
        for bad in [
            "",
            "ABCDE1234",
            "ABCDE123456",
            "abcde12345",
            "ABCDE 2345",
            "ABCDE\"2345",
        ] {
            assert!(!valid_team(bad), "{bad}");
        }
        assert_eq!(
            team_requirement("ABCDE12345"),
            "anchor apple generic and identifier \"io.cefiro.terminal\" and certificate 1[field.1.2.840.113635.100.6.2.6] and certificate leaf[field.1.2.840.113635.100.6.1.13] and certificate leaf[subject.OU] = \"ABCDE12345\""
        );

        let key = VIRTUALIZATION;
        let compact = format!("<plist version=\"1.0\"><dict><key>{key}</key><true/></dict></plist>");
        let pretty = format!("<plist version=\"1.0\"><dict>\n\t<key>{key}</key>\n\t<true />\n</dict></plist>");
        let spoofed = format!("<plist version=\"1.0\"><dict><!-- <key>{key}</key><true/> --></dict></plist>");
        assert!(entitlement_enabled(&compact, key) && entitlement_enabled(&pretty, key));
        assert!(!entitlement_enabled(&spoofed, key));
        assert!(!entitlement_enabled(
            &format!("<plist version=\"1.0\"><dict><key>{key}</key><false/></dict></plist>"),
            key
        ));
        assert!(!entitlement_enabled(
            "<plist version=\"1.0\"><dict><key>com.apple.security.app-sandbox</key><true/></dict></plist>",
            key
        ));
        assert!(!entitlement_enabled("", key));
    }

    #[test]
    fn schedules_checks() {
        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let after = |d: u64| t0 + Duration::from_secs(d);
        assert!(check_due(None, t0));
        assert!(!check_due(Some((t0, true)), after(3600)));
        assert!(check_due(Some((t0, true)), after(6 * 3600)));
        assert!(!check_due(Some((t0, false)), after(60)));
        assert!(check_due(Some((t0, false)), after(30 * 60)));
        assert!(check_due(Some((after(60), true)), t0), "clock moved backwards");
    }

    #[test]
    fn names_in_the_update_folder() {
        assert_eq!(entry_version("Cefiro-Terminal-0.3.0.app").as_deref(), Some("0.3.0"));
        assert_eq!(
            entry_version("Cefiro-Terminal-0.3.0-arm64.dmg").as_deref(),
            Some("0.3.0")
        );
        assert_eq!(
            entry_version("Cefiro-Terminal-1.0.0-beta.1-arm64.dmg.part").as_deref(),
            Some("1.0.0-beta.1")
        );
        assert_eq!(
            entry_version("Cefiro-Terminal-1.0.0-rc.1.app").as_deref(),
            Some("1.0.0-rc.1")
        );
        for other in [
            "Cefiro Terminal.app",
            "Cefiro-Terminal-x.app",
            "Cefiro-Terminal-0.3.0.dmg",
            "notes.txt",
            "Cefiro-Terminal-v0.3.0.app",
            "mnt-12",
        ] {
            assert_eq!(entry_version(other), None, "{other}");
        }
        assert!(is_leftover_bundle(".Cefiro-Terminal-0.3.0.incoming.app"));
        assert!(is_leftover_bundle(".Cefiro-Terminal-0.2.0.old.app"));
        assert!(is_leftover_bundle(".Cefiro-Terminal-1.0.0-beta.1.old.app"));
        for other in [
            "Cefiro Terminal.app",
            ".Cefiro Terminal.app",
            ".Cefiro-Terminal-x.old.app",
            ".Cefiro-Terminal-0.3.0.app",
            "Cefiro-Terminal-0.3.0.old.app",
        ] {
            assert!(!is_leftover_bundle(other), "{other}");
        }
    }

    fn touch(p: &Path) {
        if let Some(d) = p.parent() {
            std::fs::create_dir_all(d).unwrap();
        }
        std::fs::write(p, b"x").unwrap();
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        v.sort();
        v
    }

    #[test]
    fn cleans_the_update_folder() {
        let dir = TempDir::new("clean");
        let fill = || {
            touch(&dir.join("Cefiro-Terminal-0.1.0-arm64.dmg"));
            touch(&dir.join("Cefiro-Terminal-0.1.0.app/Contents/Info.plist"));
            touch(&dir.join("Cefiro-Terminal-0.3.0-arm64.dmg.part"));
            touch(&dir.join("Cefiro-Terminal-0.4.0-arm64.dmg"));
            touch(&dir.join("Cefiro-Terminal-0.4.0.app/Contents/Info.plist"));
            touch(&dir.join("stray.txt"));
            std::fs::create_dir_all(dir.join("mnt-99999999")).unwrap();
        };
        fill();
        clean_update_dir(&dir, "0.2.0");
        assert_eq!(
            names(&dir),
            ["Cefiro-Terminal-0.4.0-arm64.dmg", "Cefiro-Terminal-0.4.0.app"]
        );
        fill();
        clean_update_dir(&dir, "0.4.0");
        assert!(names(&dir).is_empty(), "{:?}", names(&dir));
        fill();
        retain_version(&dir, Some("0.3.0"));
        assert_eq!(names(&dir), ["Cefiro-Terminal-0.3.0-arm64.dmg.part"]);
        // A missing folder is fine.
        clean_update_dir(&dir.join("missing"), "0.2.0");
    }

    #[test]
    fn explains_why_attaching_failed() {
        let stderr = "hdiutil: WARNING: 'hdiutil attach -nobrowse -readonly -mountpoint ...' is deprecated. Please use 'diskutil image attach' instead.\nhdiutil: attach failed - image not recognized\n";
        assert_eq!(attach_error(stderr), "attach failed - image not recognized");
        assert!(!attach_error("").is_empty());
        assert!(!attach_error("hdiutil: WARNING: x is deprecated\n").contains("WARNING"));
    }

    #[test]
    fn cleans_leftovers_next_to_the_app() {
        let apps = TempDir::new("leftovers");
        for d in [
            "Cefiro Terminal.app/Contents",
            ".Cefiro-Terminal-0.3.0.incoming.app/Contents",
            ".Cefiro-Terminal-0.2.0.old.app/Contents",
            ".Cefiro-Terminal-notes.old.app",
            "Other.app",
        ] {
            std::fs::create_dir_all(apps.join(d)).unwrap();
        }
        touch(&apps.join(".Cefiro-Terminal-0.1.0.old.app"));
        // Running from a leftover (an install that couldn't finish): it stays.
        clean_leftovers(&apps, &apps.join(".Cefiro-Terminal-0.2.0.old.app"));
        assert_eq!(names(&apps).len(), 6, "{:?}", names(&apps));
        clean_leftovers(&apps, &apps.join("Cefiro Terminal.app"));
        assert_eq!(
            names(&apps),
            [
                ".Cefiro-Terminal-0.1.0.old.app",
                ".Cefiro-Terminal-notes.old.app",
                "Cefiro Terminal.app",
                "Other.app"
            ]
        );
    }

    const PLIST: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Cefiro Terminal</string>
  <key>CFBundleIdentifier</key><string>ID</string>
  <key>CFBundleExecutable</key><string>cefiro-terminal</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>VERSION</string>
  <key>CFBundleVersion</key><string>VERSION</string>
</dict>
</plist>
"#;

    const ENTITLEMENTS: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.virtualization</key><true/>
</dict>
</plist>
"#;

    /// A minimal `Cefiro Terminal.app` at `app`; with `sign`, ad hoc signed like
    /// `scripts/bundle.sh` does (entitlements need a Mach-O executable, so
    /// it is a copy of `/usr/bin/true`).
    fn fake_app(app: &Path, version: &str, id: &str, sign: Option<bool>) {
        std::fs::create_dir_all(app.join("Contents/MacOS")).unwrap();
        let plist = PLIST.replace("VERSION", version).replace(">ID<", &format!(">{id}<"));
        std::fs::write(app.join("Contents/Info.plist"), plist).unwrap();
        let exe = app.join("Contents/MacOS/cefiro-terminal");
        let Some(entitled) = sign else {
            std::fs::write(&exe, "#!/bin/sh\nexit 0\n").unwrap();
            return;
        };
        std::fs::copy("/usr/bin/true", &exe).unwrap();
        sign_app(app, entitled, None);
    }

    /// Ad hoc signs `app` again, claiming Team ID `team` if given (which an
    /// ad hoc signature can do: only a requirement anchored at Apple's CA
    /// tells it apart).
    fn sign_app(app: &Path, entitled: bool, team: Option<&str>) {
        let ent = app.parent().unwrap().join(".entitlements.plist");
        std::fs::write(&ent, ENTITLEMENTS).unwrap();
        let mut cmd = Command::new(CODESIGN);
        cmd.args(["--force", "--sign", "-"]);
        if entitled {
            cmd.arg("--entitlements").arg(&ent);
        }
        if let Some(team) = team {
            cmd.args(["--team-identifier", team]);
        }
        let out = cmd.arg(app).output().expect("codesign is needed for this test");
        std::fs::remove_file(&ent).unwrap();
        assert!(
            out.status.success(),
            "codesign: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    /// `codesign -dv --verbose=2` of `app`, as [`running_team`] reads it.
    fn codesign_dv(app: &Path) -> String {
        let out = Command::new(CODESIGN)
            .args(["-dv", "--verbose=2"])
            .arg(app)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    #[test]
    fn finds_the_bundle_to_replace() {
        let tmp = TempDir::new("target");
        let app = tmp.join("Applications/Cefiro Terminal.app");
        fake_app(&app, "0.2.0", BUNDLE_ID, None);
        let exe = app.join("Contents/MacOS/cefiro-terminal");
        assert_eq!(bundle_of(&exe), Ok(app.clone()));

        // Not a bundle, or someone else's.
        assert_eq!(
            bundle_of(&tmp.join("target/release/cefiro-terminal")),
            Err(Blocker::NotBundled)
        );
        assert_eq!(
            bundle_of(&app.join("Contents/Resources/cefiro-terminal")),
            Err(Blocker::NotBundled)
        );
        let other = tmp.join("Applications/Other.app");
        fake_app(&other, "1.0.0", "com.example.other", None);
        assert_eq!(
            bundle_of(&other.join("Contents/MacOS/cefiro-terminal")),
            Err(Blocker::NotBundled)
        );
        let plain = tmp.join("Applications/Cefiro Terminal/Contents/MacOS/cefiro-terminal");
        assert_eq!(bundle_of(&plain), Err(Blocker::NotBundled));

        let moved = tmp.join("AppTranslocation/ABC/d/Cefiro Terminal.app");
        fake_app(&moved, "0.2.0", BUNDLE_ID, None);
        assert_eq!(
            bundle_of(&moved.join("Contents/MacOS/cefiro-terminal")),
            Err(Blocker::Translocated)
        );

        let ro = tmp.join("ro");
        fake_app(&ro.join("Cefiro Terminal.app"), "0.2.0", BUNDLE_ID, None);
        let perms = |mode| {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        perms(0o555);
        let res = bundle_of(&ro.join("Cefiro Terminal.app/Contents/MacOS/cefiro-terminal"));
        perms(0o755);
        // root can write anywhere.
        if unsafe { libc::geteuid() } != 0 {
            assert_eq!(res, Err(Blocker::ReadOnly(ro.clone())));
        }

        for b in [
            Blocker::NotBundled,
            Blocker::Translocated,
            Blocker::ReadOnly(ro.clone()),
            Blocker::NoBuild,
            Blocker::NeedsMacOs {
                needed: "99.0".into(),
                running: "15.2".into(),
            },
        ] {
            assert!(!b.message().is_empty());
        }
        // Already in /Applications: moving it there is no advice.
        let apps = Blocker::ReadOnly(PathBuf::from("/Applications")).message();
        assert!(apps.contains("/Applications"));
        let generic = Blocker::ReadOnly(PathBuf::from("/Volumes/Cefiro Terminal")).message();
        assert_ne!(
            apps.replace("/Applications", "X"),
            generic.replace("/Volumes/Cefiro Terminal", "X")
        );
        assert!(is_applications(Path::new("/Applications")) && !is_applications(&ro));
    }

    #[test]
    fn updates_for_a_newer_macos_are_blocked() {
        let tmp = TempDir::new("macos");
        let running = running_macos().expect("macOS says its version");
        assert!(running.split('.').all(|n| n.parse::<u32>().is_ok()), "{running}");
        let app = tmp.join("Cefiro Terminal.app");
        let needing = |min: &str| {
            fake_app(&app, "9.9.9", BUNDLE_ID, None);
            let plist = app.join("Contents/Info.plist");
            let text = std::fs::read_to_string(&plist).unwrap();
            let key = format!("<dict>\n  <key>LSMinimumSystemVersion</key><string>{min}</string>");
            std::fs::write(&plist, text.replacen("<dict>", &key, 1)).unwrap();
            std::fs::copy("/usr/bin/true", app.join("Contents/MacOS/cefiro-terminal")).unwrap();
            sign_app(&app, true, None);
            verify_bundle(&app, "9.9.9", None)
        };
        assert_eq!(needing("11.0"), Ok(()));
        assert_eq!(needing(&running), Ok(()));
        let needed = "999.1".to_string();
        assert_eq!(
            needing(&needed),
            Err(Refused::Blocked(Blocker::NeedsMacOs { needed, running }))
        );

        assert!(macos_is_enough("13.0", "13") && macos_is_enough("13", "13.0.1"));
        assert!(macos_is_enough("9.0", "15.2") && macos_is_enough("15.2", "15.10"));
        assert!(!macos_is_enough("15.10", "15.2") && !macos_is_enough("26.0", "15.7.1"));
        assert!(macos_is_enough("", "15.2") && macos_is_enough("later", "15.2"));
    }

    #[test]
    fn never_downgrades_nor_replaces_another_version() {
        assert!(check_newer("0.3.0", "0.2.0").is_ok());
        assert!(check_newer("0.3.0-beta.1", "0.2.9").is_ok());
        for (new, running) in [
            ("0.2.0", "0.2.0"),
            ("0.1.9", "0.2.0"),
            ("0.3.0-rc.1", "0.3.0"),
            ("x", "0.2.0"),
        ] {
            assert!(check_newer(new, running).is_err(), "{new} over {running}");
        }
        let tmp = TempDir::new("check-target");
        let app = tmp.join("Cefiro Terminal.app");
        fake_app(&app, "0.2.0", BUNDLE_ID, None);
        assert!(check_target(&app, "0.2.0").is_ok());
        assert!(check_target(&app, "0.1.0").is_err(), "replaced by another version");
        assert!(check_target(&tmp.join("Missing.app"), "0.2.0").is_err());
        let link = tmp.join("Link.app");
        std::os::unix::fs::symlink(&app, &link).unwrap();
        assert!(check_target(&link, "0.2.0").is_err(), "a symlink is not the app");
    }

    #[test]
    fn reopens_the_app_once_this_process_is_gone() {
        let cmd = relaunch_command(4242, Path::new("/Applications/Cefiro Terminal.app"));
        assert_eq!(cmd.get_program(), "/bin/bash");
        let args: Vec<String> = cmd.get_args().map(|a| a.to_string_lossy().into_owned()).collect();
        assert_eq!(args.len(), 4, "{args:?}");
        assert_eq!(args[0], "-c");
        assert!(args[1].starts_with(r#"while kill -0 "$0""#), "{}", args[1]);
        assert!(args[1].ends_with(r#"exec /usr/bin/open "$1""#), "{}", args[1]);
        assert_eq!(
            (args[2].as_str(), args[3].as_str()),
            ("4242", "/Applications/Cefiro Terminal.app")
        );
    }

    #[test]
    fn merges_requests_made_while_busy() {
        let auto = Op::Check { manual: false };
        let manual = Op::Check { manual: true };
        assert_eq!(merge_ops(None, auto), auto);
        assert_eq!(merge_ops(Some(auto), manual), manual);
        assert_eq!(merge_ops(Some(manual), auto), manual, "a manual check stays manual");
        assert_eq!(
            merge_ops(Some(Op::Download), auto),
            Op::Download,
            "nor does it replace a download"
        );
        assert_eq!(merge_ops(Some(Op::Download), manual), manual, "the latest request wins");
        assert_eq!(merge_ops(Some(auto), Op::Download), Op::Download);
        assert_eq!(merge_ops(Some(Op::Download), Op::Cleanup), Op::Download);
        assert_eq!(merge_ops(None, Op::Cleanup), Op::Cleanup);
    }

    #[test]
    fn runs_what_was_asked_for_meanwhile() {
        static W: Worker = Worker::new();
        static RAN: Mutex<Vec<Op>> = Mutex::new(Vec::new());
        static HOLD: AtomicBool = AtomicBool::new(false);
        fn run(op: Op) {
            RAN.lock().unwrap().push(op);
            while HOLD.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        }
        let ran = || RAN.lock().unwrap().clone();
        let wait = |what: &str, f: &dyn Fn() -> bool| {
            let start = std::time::Instant::now();
            while !f() {
                assert!(start.elapsed() < Duration::from_secs(10), "waiting for {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };

        // Busy: later requests wait, merged, and run right after.
        HOLD.store(true, Ordering::Release);
        W.request(Op::Cleanup, run);
        wait("the cleanup", &|| ran() == [Op::Cleanup]);
        assert!(W.slot().busy);
        W.request(Op::Check { manual: false }, run);
        W.request(Op::Download, run);
        W.request(Op::Check { manual: false }, run);
        assert_eq!(W.slot().queued, Some(Op::Download));
        HOLD.store(false, Ordering::Release);
        wait("the slot", &|| !W.slot().busy);
        assert_eq!(ran(), [Op::Cleanup, Op::Download]);

        // An install waits for the slot; what is asked meanwhile waits for it.
        HOLD.store(true, Ordering::Release);
        W.request(Op::Cleanup, run);
        wait("the second cleanup", &|| ran().len() == 3);
        let helper = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_millis(250));
            W.request(Op::Check { manual: true }, run);
            HOLD.store(false, Ordering::Release);
        });
        let guard = W.acquire(Duration::from_secs(10), run).expect("the slot frees up");
        helper.join().unwrap();
        assert_eq!(ran().len(), 3, "the check waits for the install: {:?}", ran());
        assert_eq!(W.slot().queued, Some(Op::Check { manual: true }));
        drop(guard);
        wait("the queued check", &|| ran().len() == 4 && !W.slot().busy);
        assert_eq!(ran()[3], Op::Check { manual: true });

        // Giving up on the slot leaves the queue to the operation running.
        HOLD.store(true, Ordering::Release);
        W.request(Op::Cleanup, run);
        wait("the third cleanup", &|| ran().len() == 5);
        assert!(W.acquire(Duration::from_millis(150), run).is_none());
        assert!(!W.slot().reserved);
        W.request(Op::Download, run);
        HOLD.store(false, Ordering::Release);
        wait("the download", &|| ran().len() == 6 && !W.slot().busy);
        assert_eq!(ran()[5], Op::Download);
    }

    fn release(version: &str, prerelease: bool) -> Release {
        Release {
            version: version.into(),
            tag: format!("v{version}"),
            name: String::new(),
            notes: String::new(),
            html_url: String::new(),
            published_at: String::new(),
            prerelease,
            asset: Asset {
                name: format!("Cefiro-Terminal-{version}-arm64.dmg"),
                url: String::new(),
                size: 1,
                sha256: None,
                sha256_url: None,
            },
        }
    }

    #[test]
    fn manual_checks_keep_what_is_on_offer() {
        for phase in [Phase::Idle, Phase::UpToDate, Phase::Failed, Phase::Checking] {
            assert_eq!(checking_phase(phase), Phase::Checking, "{phase:?}");
        }
        for phase in [
            Phase::Available,
            Phase::Ready,
            Phase::Verifying,
            Phase::Installing,
            Phase::Downloading { done: 1, total: 2 },
        ] {
            assert_eq!(checking_phase(phase), phase);
        }
    }

    #[test]
    fn downloads_on_its_own_only_when_allowed() {
        assert!(auto_download(true, true, true, false));
        assert!(!auto_download(false, true, true, false), "automatic checks off");
        assert!(!auto_download(true, false, true, false), "downloads off");
        assert!(!auto_download(true, true, false, false), "can't install");
        assert!(!auto_download(true, true, true, true), "cancelled by the user");
    }

    #[test]
    fn picks_with_prereleases_as_they_are_once_the_list_is_in() {
        let list = Value::from(vec![
            release_json("v0.3.0", false, false, vec![dmg("v0.3.0", "arm64")]),
            release_json("v0.4.0-beta.1", false, true, vec![dmg("v0.4.0-beta.1", "arm64")]),
        ])
        .to_string();
        let prereleases = AtomicBool::new(true);
        let pick = |turned: bool| {
            prereleases.store(true, Ordering::Relaxed);
            fetch_and_pick(
                &|| {
                    // The user flips the switch while the list downloads.
                    prereleases.store(turned, Ordering::Relaxed);
                    Ok(list.clone())
                },
                "0.2.0",
                "arm64",
                &|| prereleases.load(Ordering::Relaxed),
            )
            .unwrap()
            .release
            .unwrap()
            .version
        };
        assert_eq!(pick(false), "0.3.0", "turned off meanwhile");
        assert_eq!(pick(true), "0.4.0-beta.1");
        let failed = fetch_and_pick(&|| Err("offline".into()), "0.2.0", "arm64", &|| true);
        assert_eq!(failed, Err("offline".into()));
    }

    #[test]
    fn withdraws_prereleases_turned_off() {
        let offering = |r: Option<Release>| State {
            phase: Phase::Ready,
            release: r,
            ..State::IDLE
        };
        let beta = offering(Some(release("0.3.0-beta.1", true)));
        assert!(unwanted_prerelease(&beta, false));
        assert!(!unwanted_prerelease(&beta, true));
        assert!(!unwanted_prerelease(&offering(Some(release("0.3.0", false))), false));
        assert!(!unwanted_prerelease(&offering(None), false));
    }

    #[test]
    fn tools_that_hang_are_stopped() {
        use std::io::ErrorKind::TimedOut;
        let soon = Duration::from_millis(300);
        let start = std::time::Instant::now();
        let err = run_tool(Command::new("/bin/sleep").arg("30").stdin(Stdio::null()), soon).unwrap_err();
        assert_eq!(err.kind(), TimedOut);
        assert!(err.to_string().contains("sleep"), "{err}");
        // More input than a pipe holds, for a tool that reads none of it.
        let unread = feed_tool(
            Command::new("/bin/sleep").arg("30").stdin(Stdio::piped()),
            vec![b'x'; 1 << 20],
            soon,
        );
        assert_eq!(unread.unwrap_err().kind(), TimedOut);
        assert!(start.elapsed() < Duration::from_secs(15), "killed, not waited for");

        // One that ends in time gives its status and what it wrote.
        let plenty = Duration::from_secs(30);
        let out = run_tool(
            Command::new("/bin/sh")
                .args(["-c", "echo out; echo err >&2; exit 3"])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
            plenty,
        )
        .unwrap();
        assert_eq!(out.status.code(), Some(3));
        assert_eq!(
            (out.stdout.as_slice(), out.stderr.as_slice()),
            (&b"out\n"[..], &b"err\n"[..])
        );
        let echoed = feed_tool(
            Command::new("/bin/cat").stdin(Stdio::piped()).stdout(Stdio::piped()),
            b"hello".to_vec(),
            plenty,
        )
        .unwrap();
        assert_eq!(echoed.stdout, b"hello");
        assert!(run_tool(&mut Command::new("/nonexistent/tool"), plenty).is_err());
    }

    #[test]
    fn one_copy_at_a_time_has_the_update_folder() {
        let dir = TempDir::new("lock");
        let first = lock_dir(&dir, Duration::ZERO).unwrap().expect("the folder is free");
        // Another copy (here, the folder opened again) stands back, at once
        // or after waiting.
        assert!(lock_dir(&dir, Duration::ZERO).unwrap().is_none());
        let start = std::time::Instant::now();
        assert!(lock_dir(&dir, Duration::from_millis(300)).unwrap().is_none());
        assert!(start.elapsed() >= Duration::from_millis(300));
        // It gets the folder as soon as the first one lets go.
        let helper = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(250));
            drop(first);
        });
        let second = lock_dir(&dir, Duration::from_secs(10)).unwrap();
        helper.join().unwrap();
        assert!(second.is_some());
        drop(second);
        assert!(lock_dir(&dir, Duration::ZERO).unwrap().is_some());
        // Only a real folder is taken.
        assert!(lock_dir(&dir.join("missing"), Duration::ZERO).is_err());
        let link = dir.join("link");
        std::os::unix::fs::symlink(&*dir, &link).unwrap();
        assert!(lock_dir(&link, Duration::ZERO).is_err());
    }

    #[test]
    fn remembers_a_version_for_a_newer_macos() {
        let tmp = TempDir::new("blocked");
        let path = tmp.join("config/update-blocked");
        assert_eq!(recall_blocked(&path, "0.9.0", "15.2"), None);
        remember_blocked(&path, "0.9.0", " 26.0\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "0.9.0 26.0\n");
        let blocked = Blocker::NeedsMacOs {
            needed: "26.0".into(),
            running: "15.2".into(),
        };
        assert_eq!(recall_blocked(&path, "0.9.0", "15.2"), Some(blocked));
        // It ends by itself: a newer version is tried, and so is that one
        // once macOS is new enough.
        assert_eq!(recall_blocked(&path, "0.9.1", "15.2"), None);
        assert_eq!(recall_blocked(&path, "0.9.0", "26.0"), None);
        assert_eq!(recall_blocked(&path, "0.9.0", "26.1"), None);
        // The latest one counts.
        remember_blocked(&path, "0.9.1", "27.0");
        assert_eq!(recall_blocked(&path, "0.9.0", "15.2"), None);
        assert!(recall_blocked(&path, "0.9.1", "26.4").is_some());
        // Anything else in the file blocks nothing.
        for other in ["", "0.9.1", "0.9.1 later", "0.9.1 27.0 more", "0.9.1\u{0}27.0"] {
            std::fs::write(&path, other).unwrap();
            assert_eq!(recall_blocked(&path, "0.9.1", "15.2"), None, "{other:?}");
        }
        forget_blocked(&path);
        assert!(!path.exists());
        forget_blocked(&path);
    }

    /// Fake bundles with a marker file, to see which one ends up where.
    fn bundle_with(dir: &Path, marker: &str) {
        std::fs::create_dir_all(dir.join("Contents")).unwrap();
        std::fs::write(dir.join("Contents/marker"), marker).unwrap();
    }

    fn marker(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("Contents/marker")).unwrap()
    }

    fn rename(a: &Path, b: &Path) -> std::io::Result<()> {
        std::fs::rename(a, b)
    }

    #[test]
    fn swaps_the_bundle_atomically() {
        let apps = TempDir::new("swap");
        let (incoming, target, aside) = (
            apps.join(".Cefiro-Terminal-0.3.0.incoming.app"),
            apps.join("Cefiro Terminal.app"),
            apps.join(".Cefiro-Terminal-0.2.0.old.app"),
        );
        bundle_with(&target, "old");
        bundle_with(&incoming, "new");
        let old = replace_bundle(&incoming, &target, &aside, &swap_dirs, &rename).unwrap();
        assert_eq!(old, incoming);
        assert_eq!((marker(&target), marker(&old)), ("new".into(), "old".into()));
        assert!(!aside.exists());
    }

    #[test]
    fn falls_back_to_two_renames() {
        let apps = TempDir::new("fallback");
        let (incoming, target, aside) = (
            apps.join(".Cefiro-Terminal-0.3.0.incoming.app"),
            apps.join("Cefiro Terminal.app"),
            apps.join(".Cefiro-Terminal-0.2.0.old.app"),
        );
        for errno in [libc::ENOTSUP, libc::EOPNOTSUPP, libc::EINVAL] {
            let _ = std::fs::remove_dir_all(&target);
            bundle_with(&target, "old");
            bundle_with(&incoming, "new");
            // A leftover from an earlier attempt is replaced.
            bundle_with(&aside, "stale");
            let no_swap = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(errno));
            let old = replace_bundle(&incoming, &target, &aside, &no_swap, &rename).unwrap();
            assert_eq!(old, aside);
            assert_eq!((marker(&target), marker(&aside)), ("new".into(), "old".into()));
            assert!(!incoming.exists());
            std::fs::remove_dir_all(&aside).unwrap();
        }
    }

    #[test]
    fn rolls_back_when_the_second_rename_fails() {
        let apps = TempDir::new("rollback");
        let (incoming, target, aside) = (
            apps.join(".Cefiro-Terminal-0.3.0.incoming.app"),
            apps.join("Cefiro Terminal.app"),
            apps.join(".Cefiro-Terminal-0.2.0.old.app"),
        );
        bundle_with(&target, "old");
        bundle_with(&incoming, "new");
        let no_swap = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
        let failing = |a: &Path, b: &Path| {
            if a.ends_with(".Cefiro-Terminal-0.3.0.incoming.app") {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            } else {
                std::fs::rename(a, b)
            }
        };
        assert!(replace_bundle(&incoming, &target, &aside, &no_swap, &failing).is_err());
        assert_eq!((marker(&target), marker(&incoming)), ("old".into(), "new".into()));
        assert!(!aside.exists());

        // Blocked by macOS (App Management): nothing moves.
        let blocked = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(libc::EPERM));
        let err = replace_bundle(&incoming, &target, &aside, &blocked, &rename).unwrap_err();
        assert_eq!(err, install_error(&std::io::Error::from_raw_os_error(libc::EACCES)));
        assert_ne!(err, install_error(&std::io::Error::from_raw_os_error(libc::EIO)));
        assert_eq!((marker(&target), marker(&incoming)), ("old".into(), "new".into()));
        assert!(!aside.exists());
    }

    #[test]
    fn puts_the_old_bundle_back() {
        let apps = TempDir::new("restore");
        let (incoming, target, aside) = (
            apps.join(".Cefiro-Terminal-0.3.0.incoming.app"),
            apps.join("Cefiro Terminal.app"),
            apps.join(".Cefiro-Terminal-0.2.0.old.app"),
        );
        // Swapped: swapped back.
        bundle_with(&target, "new");
        bundle_with(&incoming, "old");
        restore_bundle(&incoming, &target, &incoming, &swap_dirs, &rename).unwrap();
        assert_eq!((marker(&target), marker(&incoming)), ("old".into(), "new".into()));
        std::fs::remove_dir_all(&incoming).unwrap();
        std::fs::remove_dir_all(&target).unwrap();

        // Moved aside: the new one out of the way, the old one back.
        let no_swap = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
        bundle_with(&target, "new");
        bundle_with(&aside, "old");
        restore_bundle(&incoming, &target, &aside, &no_swap, &rename).unwrap();
        assert_eq!((marker(&target), marker(&incoming)), ("old".into(), "new".into()));
        assert!(!aside.exists());
        std::fs::remove_dir_all(&incoming).unwrap();
        std::fs::remove_dir_all(&target).unwrap();

        // The old one can't go back: the new one stays, never an empty path.
        bundle_with(&target, "new");
        bundle_with(&aside, "old");
        let failing = |a: &Path, b: &Path| {
            if a.ends_with(".Cefiro-Terminal-0.2.0.old.app") {
                Err(std::io::Error::from_raw_os_error(libc::EIO))
            } else {
                std::fs::rename(a, b)
            }
        };
        let err = restore_bundle(&incoming, &target, &aside, &no_swap, &failing).unwrap_err();
        assert!(err.contains(&aside.display().to_string()), "{err}");
        assert_eq!((marker(&target), marker(&aside)), ("new".into(), "old".into()));
        assert!(!incoming.exists());
    }

    /// A tiny HTTP/1.1 server on 127.0.0.1 serving `routes` (path → body),
    /// with `Range: bytes=N-`. Under `/cut/` and `/cut-norange/` the first
    /// answer stops halfway through the body (the connection drops), and
    /// `/cut-norange/` ignores ranges, like some servers do.
    fn serve(listener: std::net::TcpListener, routes: HashMap<String, Vec<u8>>) {
        std::thread::spawn(move || {
            let mut hits: HashMap<String, usize> = HashMap::new();
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { continue };
                let Ok(clone) = stream.try_clone() else { continue };
                let mut reader = BufReader::new(clone);
                let mut request = String::new();
                if reader.read_line(&mut request).is_err() {
                    continue;
                }
                let mut from = None;
                loop {
                    let mut line = String::new();
                    match reader.read_line(&mut line) {
                        Ok(0) | Err(_) => break,
                        Ok(_) if line.trim().is_empty() => break,
                        Ok(_) => {
                            let lower = line.trim().to_ascii_lowercase();
                            if let Some(spec) = lower.strip_prefix("range: bytes=") {
                                from = spec.strip_suffix('-').and_then(|n| n.parse::<usize>().ok());
                            }
                        }
                    }
                }
                let path = request.split_whitespace().nth(1).unwrap_or("/").to_string();
                let hit = {
                    let n = hits.entry(path.clone()).or_default();
                    *n += 1;
                    *n
                };
                let (cut, ranges) = if path.starts_with("/cut/") {
                    (hit == 1, true)
                } else if path.starts_with("/cut-norange/") {
                    (hit == 1, false)
                } else {
                    (false, true)
                };
                let body = routes
                    .get(&path)
                    .or_else(|| routes.get(path.rsplit('/').next().map(|n| format!("/{n}")).as_ref()?));
                let Some(body) = body else {
                    let _ = write!(
                        stream,
                        "HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found"
                    );
                    continue;
                };
                let head = match from.filter(|n| ranges && *n < body.len()) {
                    Some(n) => format!(
                        "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {n}-{}/{}\r\nContent-Length: {}\r\n",
                        body.len() - 1,
                        body.len(),
                        body.len() - n
                    ),
                    None => format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n", body.len()),
                };
                let part = &body[from.filter(|n| ranges && *n < body.len()).unwrap_or(0)..];
                let _ = write!(stream, "{head}Connection: close\r\n\r\n");
                let _ = stream.write_all(if cut { &part[..part.len() / 2] } else { part });
            }
        });
    }

    /// Check, download, verification, staging and install against a local
    /// server, with real disk images and signatures.
    #[test]
    fn a_server_that_will_not_resume_is_recognized() {
        assert!(resume_refused(Some(33), 200) && resume_refused(Some(22), 416));
        // curl before 8.14 (macOS 15 and older).
        assert!(resume_refused(Some(63), 200));
        assert!(!resume_refused(Some(22), 404) && !resume_refused(Some(56), 206));
    }

    #[test]
    fn updates_end_to_end_from_a_local_server() {
        assert!(
            Path::new(HDIUTIL).exists() && Path::new(CODESIGN).exists(),
            "this test needs /usr/bin/hdiutil and /usr/bin/codesign (macOS)"
        );
        let tmp = TempDir::new("e2e");
        let arch = arch();
        let dmg_name = format!("Cefiro-Terminal-9.9.9-{arch}.dmg");

        // The release: a signed Cefiro Terminal.app 9.9.9 in a disk image like scripts/dmg.sh makes.
        let src = tmp.join("dmg-src");
        fake_app(&src.join("Cefiro Terminal.app"), "9.9.9", BUNDLE_ID, Some(true));
        std::os::unix::fs::symlink("/Applications", src.join("Applications")).unwrap();
        let served = tmp.join("served");
        std::fs::create_dir_all(&served).unwrap();
        let dmg_file = served.join(&dmg_name);
        let out = Command::new(HDIUTIL)
            .args([
                "create",
                "-quiet",
                "-format",
                "UDZO",
                "-volname",
                "Cefiro Terminal 9.9.9",
                "-srcfolder",
            ])
            .arg(&src)
            .arg(&dmg_file)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "hdiutil create: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let dmg_bytes = std::fs::read(&dmg_file).unwrap();
        let sha = cefiro_terminal_vmm::image::sha256_file(&dmg_file).unwrap();

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        let asset = |name: &str, size: usize, digest: Option<&str>| {
            serde_json::json!({
                "name": name,
                "size": size,
                "digest": digest,
                "browser_download_url": format!("{base}/{name}"),
            })
        };
        let releases = serde_json::json!([
            {"tag_name": "v10.0.0", "draft": true, "prerelease": false, "assets": [asset(&dmg_name, 1, None)]},
            {"tag_name": "v9.9.9", "name": "Cefiro Terminal 9.9.9", "body": "Novedades", "draft": false, "prerelease": false,
             "html_url": format!("{base}/tag/v9.9.9"), "published_at": "2026-12-16T00:00:00Z",
             "assets": [
                asset(&dmg_name, dmg_bytes.len(), Some(&format!("sha256:{sha}"))),
                asset(&format!("{dmg_name}.sha256"), 90, None),
                asset("Cefiro-Terminal-9.9.9-vm-sources.tar", 10, None),
             ]},
            {"tag_name": "v0.1.0", "draft": false, "prerelease": false, "assets": []},
        ]);
        let routes = HashMap::from([
            ("/releases".to_string(), releases.to_string().into_bytes()),
            (format!("/{dmg_name}"), dmg_bytes.clone()),
            (
                format!("/{dmg_name}.sha256"),
                format!("{sha}  {dmg_name}\n").into_bytes(),
            ),
        ]);
        serve(listener, routes);
        let ep = Endpoint::local(format!("{base}/releases"));

        // Check.
        let json = fetch_releases(&ep).unwrap();
        let pick = pick_release(&json, "0.2.0", arch, false).unwrap();
        let release = pick.release.expect("9.9.9 should be offered");
        assert_eq!(
            (release.version.as_str(), release.notes.as_str()),
            ("9.9.9", "Novedades")
        );
        assert_eq!(release.asset.sha256.as_deref(), Some(sha.as_str()));
        assert!(release.asset.sha256_url.is_some());
        assert!(
            fetch(&ep, &format!("{base}/missing"), false)
                .unwrap_err()
                .contains("404")
        );
        assert_eq!(expected_sha256(&ep, &release.asset).unwrap(), sha);

        let never = AtomicBool::new(false);
        let no_phase = |_: Phase| {};

        // A connection dropped halfway resumes; a server that then ignores the
        // range makes it start over, never append the whole file to the half.
        for route in ["cut", "cut-norange"] {
            let dest = tmp.join(format!("{route}.dmg"));
            let url = format!("{base}/{route}/{dmg_name}");
            download_file(&ep, &url, &dest, dmg_bytes.len() as u64, &never, &|_| {}).unwrap();
            assert!(std::fs::read(&dest).unwrap() == dmg_bytes, "{route}");
            assert!(!part_path(&dest).exists());
        }

        // A cancelled download stages nothing.
        let dir = tmp.join("cancelled");
        let cancelled = prepare(&ep, &release, &dir, None, &AtomicBool::new(true), &no_phase);
        assert_eq!(cancelled.unwrap_err(), cancelled_message().into());
        assert!(!staged_path(&dir, "9.9.9").exists());

        // A download that doesn't match its checksum is deleted.
        let dir = tmp.join("corrupt");
        let mut bad = release.clone();
        bad.asset.sha256 = Some("0".repeat(64));
        bad.asset.sha256_url = None;
        assert!(prepare(&ep, &bad, &dir, None, &never, &no_phase).is_err());
        assert!(names(&dir).is_empty(), "{:?}", names(&dir));
        // Nor is anything trusted when the two published checksums disagree.
        let mut both = release.clone();
        both.asset.sha256 = Some("0".repeat(64));
        assert!(prepare(&ep, &both, &dir, None, &never, &no_phase).is_err());

        // While another copy of Cefiro Terminal has the folder, this one
        // downloads nothing; once it is free, it goes on as usual.
        let dir = tmp.join("cefiro-terminal-update");
        std::fs::create_dir_all(&dir).unwrap();
        let other = lock_dir(&dir, Duration::ZERO).unwrap().expect("nobody has it");
        assert_eq!(
            prepare(&ep, &release, &dir, None, &never, &no_phase).unwrap_err(),
            Refused::InUse
        );
        assert!(names(&dir).is_empty(), "{:?}", names(&dir));
        drop(other);

        // Download, verify, stage.
        let phases = Mutex::new(Vec::new());
        let prepared = prepare(&ep, &release, &dir, None, &never, &|p| phases.lock().unwrap().push(p)).unwrap();
        let phases = phases.into_inner().unwrap();
        let total = dmg_bytes.len() as u64;
        assert_eq!(phases.first(), Some(&Phase::Downloading { done: 0, total }));
        assert!(
            phases.contains(&Phase::Downloading { done: total, total }),
            "{phases:?}"
        );
        assert_eq!(phases.last(), Some(&Phase::Verifying));
        assert_eq!(prepared.staged, staged_path(&dir, "9.9.9"));
        assert_eq!(prepared.dmg, dir.join(&dmg_name));
        assert_eq!(
            plist_string(
                &prepared.staged.join("Contents/Info.plist"),
                "CFBundleShortVersionString"
            )
            .as_deref(),
            Some("9.9.9")
        );
        assert_eq!(
            names(&dir),
            [dmg_name.clone(), "Cefiro-Terminal-9.9.9.app".into()],
            "detached and clean"
        );
        // Ad-hoc staged copy is re-verified against the release SHA-256 and re-staged (not blindly reused).
        let again = prepare(&ep, &release, &dir, None, &AtomicBool::new(false), &no_phase).unwrap();
        assert_eq!(again.staged, prepared.staged);

        // What the staged copy must be.
        assert!(verify_bundle(&prepared.staged, "9.9.8", None).is_err(), "other version");
        assert_eq!(
            verify_bundle(&prepared.staged, "9.9.9", Some("ABCDE12345")),
            Err(other_developer().into()),
            "other team"
        );
        assert!(verify_bundle(&prepared.staged, "9.9.9", Some("not a team")).is_err());
        let unentitled = tmp.join("unentitled/Cefiro Terminal.app");
        fake_app(&unentitled, "9.9.9", BUNDLE_ID, Some(false));
        assert!(verify_bundle(&unentitled, "9.9.9", None).is_err(), "no virtualization");
        let legacy = tmp.join("legacy/Cefiro Terminal.app");
        fake_app(&legacy, "9.9.9", "dev.rusty.terminal", Some(true));
        assert!(
            verify_bundle(&legacy, "9.9.9", None).is_err(),
            "previous Cefiro Terminal identity"
        );
        let foreign = tmp.join("foreign/Cefiro Terminal.app");
        fake_app(&foreign, "9.9.9", "com.example.other", Some(true));
        assert!(verify_bundle(&foreign, "9.9.9", None).is_err(), "other bundle id");
        // Ad hoc, claiming the running app's Team ID: only the pin rejects it.
        let claims = tmp.join("claims/Cefiro Terminal.app");
        fake_app(&claims, "9.9.9", BUNDLE_ID, Some(true));
        sign_app(&claims, true, Some("ABCDE12345"));
        assert_eq!(team_pin(&codesign_dv(&claims)), Some(None), "ad hoc all the same");
        assert!(verify_bundle(&claims, "9.9.9", None).is_ok());
        assert_eq!(
            verify_bundle(&claims, "9.9.9", Some("ABCDE12345")),
            Err(other_developer().into())
        );

        // A symlink where the staged copy goes is never reused.
        let evil = tmp.join("evil/Cefiro Terminal.app");
        fake_app(&evil, "9.9.9", BUNDLE_ID, Some(true));
        assert!(verify_bundle(&evil, "9.9.9", None).is_ok(), "a valid bundle elsewhere");
        remove_path(&prepared.staged);
        std::os::unix::fs::symlink(&evil, &prepared.staged).unwrap();
        let restaged = prepare(&ep, &release, &dir, None, &never, &no_phase).unwrap();
        assert!(is_real_dir(&restaged.staged), "staged again from the image");
        assert!(evil.exists());

        // Install over an older Cefiro Terminal.app.
        let apps = tmp.join("Applications");
        let target = apps.join("Cefiro Terminal.app");
        fake_app(&target, "0.2.0", BUNDLE_ID, Some(true));
        assert_eq!(
            bundle_of(&target.join("Contents/MacOS/cefiro-terminal")),
            Ok(target.clone())
        );
        let version_at = |p: &Path| plist_string(&p.join("Contents/Info.plist"), "CFBundleShortVersionString");
        let ok = || Ok(());
        let untouched = |why: &str| {
            assert_eq!(version_at(&target).as_deref(), Some("0.2.0"), "{why}");
            assert_eq!(names(&apps), ["Cefiro Terminal.app"], "{why}");
        };
        let real = REAL_FS;
        // Never a downgrade, nor over a bundle that isn't the running version.
        assert!(install_into(&prepared.staged, &target, "0.1.0", "0.2.0", None, real, &ok).is_err());
        untouched("downgrade");
        assert!(install_into(&prepared.staged, &target, "9.9.9", "0.1.0", None, real, &ok).is_err());
        untouched("replaced meanwhile");
        assert!(is_real_dir(&prepared.staged));
        // Nor from a symlink to the staged copy.
        let link = tmp.join("link.app");
        std::os::unix::fs::symlink(&prepared.staged, &link).unwrap();
        assert!(install_into(&link, &target, "9.9.9", "0.2.0", None, real, &ok).is_err());
        untouched("symlink");
        // Nor with another team than the running app's (that copy is dropped).
        assert!(
            install_into(
                &prepared.staged,
                &target,
                "9.9.9",
                "0.2.0",
                Some("ABCDE12345"),
                real,
                &ok
            )
            .is_err()
        );
        untouched("other team");
        assert!(!prepared.staged.exists());
        let prepared = prepare(&ep, &release, &dir, None, &never, &no_phase).unwrap();

        // macOS refuses the swap (App Management): the VM is left alone.
        let blocked = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(libc::EPERM));
        let refused = Fs {
            swap: &blocked,
            rename: &rename,
        };
        let vm_untouched = || -> Result<(), String> { panic!("the VM stopped for a swap that didn't happen") };
        assert_eq!(
            install_into(
                &prepared.staged,
                &target,
                "9.9.9",
                "0.2.0",
                None,
                refused,
                &vm_untouched
            ),
            Err(install_error(&std::io::Error::from_raw_os_error(libc::EPERM)))
        );
        untouched("swap refused");
        assert!(is_real_dir(&prepared.staged), "back in the update folder");

        // The VM won't stop once swapped: the old bundle goes back.
        let incoming = apps.join(".Cefiro-Terminal-9.9.9.incoming.app");
        let vm_refuses = || {
            assert_eq!(version_at(&target).as_deref(), Some("9.9.9"), "swapped first");
            assert_eq!(version_at(&incoming).as_deref(), Some("0.2.0"));
            Err("vm".to_string())
        };
        assert_eq!(
            install_into(&prepared.staged, &target, "9.9.9", "0.2.0", None, real, &vm_refuses),
            Err("vm".into())
        );
        untouched("vm");
        assert!(is_real_dir(&prepared.staged), "back in the update folder");
        assert!(verify_bundle(&prepared.staged, "9.9.9", None).is_ok());
        // Also where the volume can't swap (two renames).
        let aside = apps.join(".Cefiro-Terminal-0.2.0.old.app");
        let no_swap = |_: &Path, _: &Path| Err(std::io::Error::from_raw_os_error(libc::ENOTSUP));
        let renames = Fs {
            swap: &no_swap,
            rename: &rename,
        };
        let vm_refuses = || {
            assert_eq!(version_at(&target).as_deref(), Some("9.9.9"), "swapped first");
            assert_eq!(version_at(&aside).as_deref(), Some("0.2.0"));
            Err("vm".to_string())
        };
        assert_eq!(
            install_into(&prepared.staged, &target, "9.9.9", "0.2.0", None, renames, &vm_refuses),
            Err("vm".into())
        );
        untouched("vm, without swap");
        assert!(is_real_dir(&prepared.staged), "back in the update folder");

        let stopped = AtomicUsize::new(0);
        let stop = || {
            stopped.fetch_add(1, Ordering::Relaxed);
            Ok(())
        };
        install_into(&prepared.staged, &target, "9.9.9", "0.2.0", None, real, &stop).unwrap();
        assert_eq!(stopped.load(Ordering::Relaxed), 1);
        assert_eq!(version_at(&target).as_deref(), Some("9.9.9"));
        assert!(codesign_verify(&target, None).is_ok());
        assert_eq!(names(&apps), ["Cefiro Terminal.app"], "no leftovers next to the app");
        assert!(!prepared.staged.exists(), "moved, not copied");

        // Once installed, the next launch empties the update folder.
        clean_update_dir(&dir, "9.9.9");
        assert!(names(&dir).is_empty(), "{:?}", names(&dir));
    }
}
