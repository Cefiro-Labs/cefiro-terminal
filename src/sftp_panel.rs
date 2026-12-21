//! SFTP side panel. Reuses the SSH tab's authenticated connection and
//! follows it across reconnects.
//!
//! From top to bottom: the title ("name · SFTP", close), the path row (parent,
//! editable path, home, the terminal's folder), the actions (Upload, New folder,
//! filter, hidden files, refresh), the filter opened with `/`, the file list
//! (keyboard, ⌘-click and ⇧-click selection), a pinned error bar, the selection
//! footer (Download, Copy path, ⋯ for one row or several; dimmed while nothing
//! is picked), the files being edited locally (with those left by another
//! route or a deleted connection) and the transfers, which name the host they
//! go to.
//!
//! Transfers run a few at a time ([`TRANSFER_SLOTS`]); the rest wait queued.
//! A file transfer that stops part-way keeps what it copied ([`Partial`]) and
//! resumes on the same host and route once that part checks out against the
//! source; the destination is only replaced by a complete copy.

use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

use gpui::prelude::FluentBuilder;
use gpui::*;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::FileAttributes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::menu::{Entry as MenuEntry, context_menu_at, prompt_text};
use crate::profiles::Launch;
use crate::ssh::{HandleSlot, SshHandle, runtime};
use crate::terminal_view::TerminalView;
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{accent_text, hairline, mono_font, theme, to_hsla};
use crate::ui::ButtonKind;
use crate::workspace::Workspace;

const CHUNK: usize = 256 * 1024;

/// How long a confirmation ("Path copied") stays on screen.
const NOTICE_TIME: Duration = Duration::from_millis(2400);

/// The SSH tab this panel belongs to.
pub struct Source {
    pub scope: String,
    pub profile_id: Option<String>,
    pub label: String,
    pub slot: HandleSlot,
    pub terminal: WeakEntity<TerminalView>,
    pub options: SftpOptions,
}

/// What to do when the destination already has a file with that name.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum OnExists {
    /// Uploads ask first; downloads get a new name ("a (1).txt").
    #[default]
    Ask,
    Overwrite,
    Skip,
    /// Only when the source is newer.
    IfNewer,
}

impl OnExists {
    pub const ALL: [OnExists; 4] = [OnExists::Ask, OnExists::Overwrite, OnExists::Skip, OnExists::IfNewer];
    pub fn label(self) -> &'static str {
        match self {
            OnExists::Ask => tr!("Ask"),
            OnExists::Overwrite => tr!("Overwrite"),
            OnExists::Skip => tr!("Skip"),
            OnExists::IfNewer => tr!("Only if newer"),
        }
    }
}

/// SFTP panel settings of an SSH profile.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SftpOptions {
    /// Remote folder to open; empty = the terminal's folder, else home.
    pub remote_dir: String,
    /// Where downloads go; empty = ~/Downloads.
    pub local_dir: String,
    pub show_hidden: bool,
    pub on_exists: OnExists,
    /// Keep modification time and permissions.
    pub preserve: bool,
    /// Files copied at once inside a folder (1 to 8).
    pub parallel: u8,
}

impl Default for SftpOptions {
    fn default() -> Self {
        Self {
            remote_dir: String::new(),
            local_dir: String::new(),
            show_hidden: false,
            on_exists: OnExists::Ask,
            preserve: false,
            parallel: 1,
        }
    }
}

pub const PARALLEL: [u8; 4] = [1, 2, 4, 8];

/// How one transfer treats existing files and metadata.
#[derive(Debug, Clone, Default)]
pub struct XferOpts {
    pub on_exists: OnExists,
    pub preserve: bool,
    /// Create local temporary files with mode 0600 (used for editor checkouts).
    pub(crate) private: bool,
    /// 0 or 1 = one file at a time.
    pub parallel: usize,
    /// Remote revision of an editor checkout, verified again before rename.
    pub(crate) expected: Option<(Option<u64>, Option<u32>)>,
    /// SHA-256 (hex) of the content an editor checkout started from: the
    /// remote file must still hold it before it is replaced.
    pub(crate) expected_digest: Option<String>,
    /// Write straight into the existing file instead of swapping a finished
    /// copy in, where the server allows no new file. Only once the user agreed.
    pub(crate) in_place: bool,
}

impl From<&SftpOptions> for XferOpts {
    fn from(o: &SftpOptions) -> Self {
        Self {
            on_exists: o.on_exists,
            preserve: o.preserve,
            private: false,
            parallel: o.parallel as usize,
            expected: None,
            expected_digest: None,
            in_place: false,
        }
    }
}

/// Copy over an existing file? `dst` = None when there is none; times in
/// seconds since the epoch.
pub fn should_copy(on: OnExists, src: Option<u64>, dst: Option<Option<u64>>) -> bool {
    match dst {
        None => true,
        Some(d) => match on {
            OnExists::Ask | OnExists::Overwrite => true,
            OnExists::Skip => false,
            OnExists::IfNewer => match (src, d) {
                (Some(s), Some(d)) => s > d,
                _ => true,
            },
        },
    }
}

fn secs(t: SystemTime) -> Option<u64> {
    t.duration_since(SystemTime::UNIX_EPOCH).ok().map(|d| d.as_secs())
}

/// Run a future on the SSH runtime and await it from gpui.
async fn on_tokio<T: Send + 'static>(f: impl std::future::Future<Output = T> + Send + 'static) -> T {
    let (tx, rx) = tokio::sync::oneshot::channel();
    runtime().spawn(async move {
        let _ = tx.send(f.await);
    });
    rx.await.expect("tokio task dropped")
}

#[derive(Clone)]
struct Entry {
    name: String,
    is_dir: bool,
    is_link: bool,
    size: u64,
    mode: Option<u32>,
}

/// Automatic relists reflect a completed operation. Its error must remain
/// visible even when the new directory listing succeeds.
#[derive(Clone, Copy, PartialEq)]
enum Listing {
    Manual,
    Automatic,
}

impl Listing {
    fn reconcile(
        self,
        same_directory: bool,
        entries: &[Entry],
        selected: &mut std::collections::HashSet<String>,
        error: &mut Option<String>,
    ) {
        if same_directory {
            selected.retain(|n| entries.iter().any(|e| &e.name == n));
        } else {
            selected.clear();
        }
        if !same_directory || self == Self::Manual {
            *error = None;
        }
    }
}

fn delete_error(results: &[(String, Result<(), String>)]) -> Option<String> {
    let failed: Vec<_> = results
        .iter()
        .filter_map(|(name, r)| r.as_ref().err().map(|e| format!("{name}: {e}")))
        .collect();
    (!failed.is_empty()).then(|| {
        format!(
            "{}\n{}",
            tr!(
                "Deleted {ok} of {n} items. These couldn't be deleted:",
                ok = results.len() - failed.len(),
                n = results.len()
            ),
            failed.join("\n")
        )
    })
}

#[derive(Clone, Copy, PartialEq)]
enum Dir {
    Up,
    Down,
}

struct Transfer {
    /// Stable handle for progress messages (positions shift when old rows go).
    id: usize,
    cancel: Cancel,
    name: String,
    /// The file or folder on the server.
    remote: String,
    dir: Dir,
    done: u64,
    /// Bytes already copied before a resumed attempt started (excluded from rate/ETA).
    resumed_from: u64,
    total: u64,
    status: Option<Result<(), String>>,
    retry: Vec<UploadJob>,
    /// Something worth telling about a transfer that otherwise went well.
    note: Option<String>,
    local: Option<PathBuf>,
    started: Instant,
    /// Waiting for one of the panel's transfer slots.
    queued: bool,
    /// It stopped part-way and can go on from what it already copied.
    partial: Option<Box<Partial>>,
}

/// What the actions menu acts on: one entry, or the rows picked together.
#[derive(Clone)]
enum Picked {
    One(Entry),
    Many(Vec<Entry>),
}

/// Asks a running transfer to stop at its next chunk.
#[derive(Clone, Default)]
pub struct Cancel(Arc<std::sync::atomic::AtomicBool>);

impl Cancel {
    pub fn cancel(&self) {
        self.0.store(true, std::sync::atomic::Ordering::Relaxed);
    }

    fn check(&self) -> Result<(), String> {
        if self.0.load(std::sync::atomic::Ordering::Relaxed) {
            Err(CANCELLED.into())
        } else {
            Ok(())
        }
    }
}

/// Why a save of a local edit didn't get there.
#[derive(Clone, Copy, PartialEq)]
enum EditFail {
    /// The file on the server changed.
    Conflict,
    /// The server lets no file be created next to it.
    NoRoom,
    /// It was saved again while it was being sent.
    SavedAgain,
    Other,
}

const CANCELLED: &str = "cancelado";

/// Finished transfers kept in the list before the oldest are dropped.
const MAX_FINISHED_TRANSFERS: usize = 50;

/// Uploads and downloads that run at once; the rest are queued.
const TRANSFER_SLOTS: usize = 4;

enum Progress {
    /// It got a transfer slot and starts now.
    Started(usize),
    /// It stopped part-way; this is what can resume it.
    Resumable(usize, Box<Partial>),
    Total(usize, u64),
    Bytes(usize, u64),
    Note(usize, String),
    Retry(usize, Vec<UploadJob>),
    Finished(usize, Result<(), String>),
}

mod edits;
#[cfg(test)]
mod lab_tests;
pub(crate) use edits::delete_profile_checkouts;
pub use edits::edit_scope;
use edits::{Editing, Origin, remote_stamp, save_copy};

pub struct SftpPanel {
    label: String,
    /// `user@host[:port]` of the SSH tab, so transfers name their host.
    address: String,
    source: Option<Source>,
    sftp: Option<Arc<SftpSession>>,
    /// The connection the current SFTP session runs on.
    handle: Option<SshHandle>,
    /// Shown in place of the list while no folder is listed: progress
    /// ("Opening SFTP…") or why it failed.
    status: Option<String>,
    /// SFTP couldn't open: `status` is the error and Retry is offered.
    failed: bool,
    /// The last operation that failed once a folder is listed, pinned under the list.
    error: Option<String>,
    /// Brief confirmation and when it goes away.
    notice: Option<(Instant, SharedString)>,
    home: String,
    cwd: String,
    path_input: Entity<TextInput>,
    entries: Vec<Entry>,
    /// Indices into `entries` of the rows listed: hidden files and the filter applied.
    rows: Vec<usize>,
    show_hidden: bool,
    /// The filter opened with `/`, and what it holds (lowercase).
    filter: Entity<TextInput>,
    filter_open: bool,
    query: String,
    /// The list's keyboard focus and scroll, to keep the cursor row in view.
    focus: FocusHandle,
    scroll: UniformListScrollHandle,
    loading: bool,
    /// The folder loading is another one, not a refresh of the listed one.
    navigating: bool,
    transfers: Vec<Transfer>,
    next_transfer: usize,
    editing: Vec<Editing>,
    /// Actions menu: what it acts on, where it opens and which of its corners sits there.
    menu: Option<(Picked, Point<Pixels>, Corner)>,
    /// Rows picked (by name), kept while the filter hides some of them.
    selected: std::collections::HashSet<String>,
    /// Where a ⇧-click or ⇧-arrow range starts.
    anchor: Option<String>,
    /// The row the arrow keys move from.
    cursor: Option<String>,
    /// Top-level transfers run a few at a time; the others wait their turn.
    slots: Arc<tokio::sync::Semaphore>,
    /// Transfers to resume once SFTP opens again on the new connection.
    pending_resume: Vec<usize>,
    /// Local edits queued for forced overwrite once SFTP opens again.
    pending_overwrites: Vec<PathBuf>,
    /// What was asked while SFTP opened again after a reconnection.
    pending_ops: Vec<PendingOp>,
    /// A refresh asked for while another folder was loading.
    refresh_due: bool,
    progress_tx: flume::Sender<Progress>,
    connect_task: Option<Task<()>>,
    connect_gen: u64,
    cd_task: Option<Task<()>>,
    cd_gen: u64,
    _tasks: Vec<Task<()>>,
    _subs: Vec<Subscription>,
    /// Bound to a window: made again when the tab moves to another.
    _filter_sub: Subscription,
}

type PendingOp = Box<dyn FnOnce(&mut SftpPanel, &mut Context<SftpPanel>)>;

pub fn human_size(n: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", U[i])
    }
}

/// "50% · 512.0 KB · 256.0 KB/s · 2 s left" for a transfer `secs` seconds in;
/// the percentage and the time left only once the total is known. When resumed
/// from `resumed_from` bytes, rate and ETA measure only the newly copied bytes.
fn progress_text(done: u64, total: u64, resumed_from: u64, secs: f32) -> String {
    let secs = secs.max(0.001);
    let rate = done.saturating_sub(resumed_from) as f32 / secs;
    let pct = if total > 0 {
        let frac = (done as f32 / total as f32).min(1.0);
        format!("{} · ", tr!("{pct}%", pct = (frac * 100.0).floor() as u32))
    } else {
        String::new()
    };
    let eta = if total > done && rate > 1.0 && secs > 1.0 {
        tr!(" · {} left", human_duration((total - done) as f32 / rate))
    } else {
        String::new()
    };
    format!("{pct}{} · {}/s{eta}", human_size(done), human_size(rate as u64))
}

/// "3 s", "2 min 5 s", "1 h 4 min".
pub fn human_duration(secs: f32) -> String {
    let s = secs.max(0.0).round() as u64;
    match s {
        0..=59 => format!("{s} s"),
        60..=3599 => format!("{} min {} s", s / 60, s % 60),
        _ => format!("{} h {} min", s / 3600, (s % 3600) / 60),
    }
}

pub fn join_remote(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub fn parent_remote(dir: &str) -> String {
    match dir.trim_end_matches('/').rsplit_once('/') {
        Some(("", _)) | None => "/".into(),
        Some((p, _)) => p.into(),
    }
}

/// "rwxr-xr-x" from a mode.
pub fn mode_string(mode: u32) -> String {
    let mut s = String::with_capacity(9);
    for shift in [6, 3, 0] {
        let b = (mode >> shift) & 7;
        s.push(if b & 4 != 0 { 'r' } else { '-' });
        s.push(if b & 2 != 0 { 'w' } else { '-' });
        s.push(if b & 1 != 0 { 'x' } else { '-' });
    }
    s
}

/// The remote directory a shell is in, from its window title
/// ("user@host: ~/dir", "user@host:/var/log"). `~` uses `home`.
pub fn dir_from_title(title: &str, home: &str) -> Option<String> {
    let (_, rest) = title.split_once('@')?;
    let (_, path) = rest.split_once(':')?;
    let path = path.trim();
    let path = if path == "~" {
        home.to_string()
    } else if let Some(r) = path.strip_prefix("~/") {
        join_remote(home, r)
    } else {
        path.to_string()
    };
    path.starts_with('/').then_some(path)
}

// ---- transfers (plain async, also used by tests) ----------------------------------

/// Bound per-file buffering. The client queues reads and writes internally
/// and awaits the outstanding acknowledgements on shutdown.
pub(crate) fn transfer_config() -> russh_sftp::client::Config {
    russh_sftp::client::Config {
        max_concurrent_writes: 32,
        max_concurrent_reads: 16,
        // A disk that has to spin up or a busy NAS answers late, not never;
        // the connection's own keepalives tell when it is gone.
        request_timeout_secs: 60,
        ..Default::default()
    }
}

/// Apply metadata to the open file before publishing it. Network mounts
/// can block for seconds even on a timestamp or permission change.
async fn finish_download(dst: tokio::fs::File, attrs: Option<&FileAttributes>, private: bool) -> std::io::Result<()> {
    let dst = dst.into_std().await;
    let mtime = attrs.and_then(|a| a.mtime);
    let permissions = attrs.and_then(|a| a.permissions).filter(|_| !private);
    tokio::task::spawn_blocking(move || {
        use std::os::unix::fs::PermissionsExt;
        if let Some(t) = mtime {
            let _ = dst.set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(t)));
        }
        if let Some(mode) = permissions {
            let _ = dst.set_permissions(std::fs::Permissions::from_mode(mode & 0o777));
        }
        dst.sync_all()
    })
    .await?
}

/// Bytes of each window compared between a source and a partial copy
/// before resuming, and how many windows, spread over the part already copied.
const SAMPLE: u64 = 64 * 1024;
const SAMPLES: u64 = 8;
/// A resumable upload waits for the server to confirm what it has written
/// (and flush it) every so often: what it can resume from after a drop.
const CHECKPOINT_BYTES: u64 = 8 * 1024 * 1024;
#[cfg(not(test))]
const CHECKPOINT_TIME: Duration = Duration::from_secs(2);
/// Local test transfers take milliseconds: they check in on every 8 MiB,
/// unless a benchmark sets another interval (in ms).
#[cfg(test)]
static TEST_CHECKPOINT_MS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn checkpoint_time() -> Duration {
    #[cfg(test)]
    return Duration::from_millis(TEST_CHECKPOINT_MS.load(std::sync::atomic::Ordering::Relaxed));
    #[cfg(not(test))]
    CHECKPOINT_TIME
}
/// Largest remote file whose content is compared before an edit replaces it.
pub(crate) const CONTENT_CHECK_MAX: u64 = 16 * 1024 * 1024;

/// Keep the full local timestamp. Only the SFTP v3 side is limited to seconds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStamp {
    pub len: u64,
    pub mtime: Option<SystemTime>,
}

impl FileStamp {
    fn remote(a: &FileAttributes) -> Self {
        Self {
            len: a.size.unwrap_or(0),
            mtime: a
                .mtime
                .map(|t| SystemTime::UNIX_EPOCH + Duration::from_secs(u64::from(t))),
        }
    }

    fn local(m: &std::fs::Metadata) -> Self {
        Self {
            len: m.len(),
            mtime: m.modified().ok(),
        }
    }
}

/// What a transfer of one file that stopped part-way left behind: enough to
/// resume it from the bytes already copied once they check out.
#[derive(Clone, Debug)]
pub struct Partial {
    pub up: bool,
    /// The file on the server: the source of a download, the destination of an upload.
    pub remote: String,
    /// The file on the Mac: the destination of a download, the source of an upload.
    pub local: PathBuf,
    /// The temporary copy: next to `local` for a download.
    pub local_part: PathBuf,
    /// The temporary copy: next to `remote` for an upload.
    pub remote_part: String,
    /// Bytes of the temporary copy known to be right.
    pub offset: u64,
    /// SHA-256 of the source's first `offset` bytes.
    pub digest: [u8; 32],
    /// The source when the transfer started.
    pub source: FileStamp,
    /// The destination when it started (`None` = there was none).
    pub target: Option<FileStamp>,
    pub opts: XferOpts,
    /// Host and route it ran on (see [`SftpPanel::transfer_scope`]).
    pub scope: String,
}

/// How a transfer failed.
#[derive(Debug)]
pub(crate) enum Fail {
    /// Nothing left behind worth keeping.
    Plain(String),
    /// The destination (or what an edit expects there) changed.
    Changed(String),
    /// It stopped part-way; the temporary copy can be resumed.
    Partial(String, Box<Partial>),
    /// The server lets no file be created next to the one to replace.
    NoRoom(String),
}

impl Fail {
    pub(crate) fn message(&self) -> &str {
        match self {
            Fail::Plain(m) | Fail::Changed(m) | Fail::Partial(m, _) | Fail::NoRoom(m) => m,
        }
    }
}

impl From<String> for Fail {
    fn from(m: String) -> Self {
        Fail::Plain(m)
    }
}

/// SHA-256 of a local file's first `len` bytes (all of it with `None`), and
/// the hasher to go on from there.
async fn local_digest(path: &Path, len: Option<u64>) -> std::io::Result<([u8; 32], sha2::Sha256)> {
    use sha2::Digest;
    use std::io::Read;
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || {
        let f = std::fs::File::open(&path)?;
        let mut h = sha2::Sha256::new();
        let mut buf = vec![0u8; CHUNK];
        let mut r: Box<dyn Read> = match len {
            Some(n) => Box::new(f.take(n)),
            None => Box::new(f),
        };
        let mut seen = 0u64;
        loop {
            let n = r.read(&mut buf)?;
            if n == 0 {
                break;
            }
            h.update(&buf[..n]);
            seen += n as u64;
        }
        if len.is_some_and(|n| n != seen) {
            return Err(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "short file"));
        }
        Ok((h.clone().finalize().into(), h))
    })
    .await?
}

/// SHA-256 of a whole local file, as lowercase hex.
pub(crate) async fn local_digest_hex(path: &Path) -> std::io::Result<String> {
    Ok(hex(&local_digest(path, None).await?.0))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// SHA-256 of a remote file as lowercase hex, read in full; `None` when it
/// is bigger than `limit` (too slow to read before every save).
pub(crate) async fn remote_digest_hex(sftp: &SftpSession, path: &str, limit: u64) -> Result<Option<String>, String> {
    use sha2::Digest;
    let a = sftp
        .symlink_metadata(path.to_owned())
        .await
        .map_err(|e| e.to_string())?;
    if a.size.is_some_and(|n| n > limit) {
        return Ok(None);
    }
    let mut f = sftp.open(path.to_owned()).await.map_err(|e| e.to_string())?;
    let mut h = sha2::Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut seen = 0u64;
    loop {
        let n = f.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        seen += n as u64;
        if seen > limit {
            return Ok(None);
        }
        h.update(&buf[..n]);
    }
    Ok(Some(hex(&h.finalize())))
}

/// Where the windows compared before resuming start, for `offset` bytes copied.
fn sample_starts(offset: u64) -> Vec<u64> {
    let w = SAMPLE.min(offset);
    if w == 0 {
        return vec![];
    }
    let span = offset - w;
    let mut v: Vec<u64> = (0..SAMPLES).map(|k| span * k / (SAMPLES - 1)).collect();
    v.dedup();
    v
}

/// Whether `a` and `b` hold the same bytes in the sampled windows of the first `offset`.
async fn same_samples<A, B>(a: &mut A, b: &mut B, offset: u64) -> std::io::Result<bool>
where
    A: tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncSeek + Unpin,
{
    use tokio::io::AsyncSeekExt;
    let w = SAMPLE.min(offset) as usize;
    let (mut x, mut y) = (vec![0u8; w], vec![0u8; w]);
    for at in sample_starts(offset) {
        a.seek(std::io::SeekFrom::Start(at)).await?;
        b.seek(std::io::SeekFrom::Start(at)).await?;
        a.read_exact(&mut x).await?;
        b.read_exact(&mut y).await?;
        if x != y {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Download `remote` to `local`, reporting bytes as they arrive. Removes the
/// partial file on error.
pub async fn download_file(
    sftp: &SftpSession,
    remote: String,
    local: &Path,
    cancel: &Cancel,
    x: &XferOpts,
    on_bytes: impl FnMut(u64),
) -> Result<bool, String> {
    match download_core(sftp, remote, local, cancel, x, None, on_bytes).await {
        Ok(v) => Ok(v),
        Err(Fail::Partial(m, p)) => {
            let _ = tokio::fs::remove_file(&p.local_part).await;
            Err(m)
        }
        Err(f) => Err(f.message().to_owned()),
    }
}

/// Check that a download can go on from `p`: same file on the server, the
/// partial copy as it was left and the destination as it was found. Returns
/// the partial copy open for appending and the hash of its bytes.
async fn check_download_resume(
    src: &mut russh_sftp::client::fs::File,
    source: FileStamp,
    original: Option<FileStamp>,
    p: &Partial,
) -> Result<(tokio::fs::File, sha2::Sha256), Fail> {
    let again = |m: &str| Fail::Changed(format!("{m} {}", tr!("Download it again.")));
    if source != p.source {
        return Err(again(tr!("The file on the server changed since the download started.")));
    }
    if original != p.target {
        return Err(Fail::Changed(tr!("Destination changed during the transfer.").into()));
    }
    let part_meta = tokio::fs::symlink_metadata(&p.local_part).await.ok();
    if !part_meta.is_some_and(|m| m.is_file() && m.len() == p.offset) {
        return Err(again(tr!("The part already downloaded is missing or changed.")));
    }
    let (digest, hasher) = local_digest(&p.local_part, Some(p.offset))
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    if digest != p.digest {
        return Err(again(tr!("The part already downloaded is missing or changed.")));
    }
    let mut part = tokio::fs::File::open(&p.local_part)
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    let same = same_samples(src, &mut part, p.offset)
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    if !same {
        return Err(again(tr!(
            "The file on the server no longer matches the part already downloaded."
        )));
    }
    use tokio::io::AsyncSeekExt;
    src.seek(std::io::SeekFrom::Start(p.offset))
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    let dst = tokio::fs::OpenOptions::new()
        .append(true)
        .open(&p.local_part)
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    Ok((dst, hasher))
}

/// [`download_file`] that keeps what it copied when it stops part-way
/// (`Fail::Partial`), and goes on from such a copy with `resume`.
pub(crate) async fn download_core(
    sftp: &SftpSession,
    remote: String,
    local: &Path,
    cancel: &Cancel,
    x: &XferOpts,
    resume: Option<&Partial>,
    mut on_bytes: impl FnMut(u64),
) -> Result<bool, Fail> {
    use sha2::Digest;
    let attrs = sftp.metadata(remote.clone()).await.ok();
    let original = tokio::fs::symlink_metadata(local).await.ok();
    if let Some(m) = original.as_ref().filter(|_| resume.is_none()) {
        let src = attrs.as_ref().and_then(|a| a.mtime).map(u64::from);
        if !should_copy(x.on_exists, src, Some(m.modified().ok().and_then(secs))) {
            on_bytes(attrs.as_ref().and_then(|a| a.size).unwrap_or(0));
            return Ok(false);
        }
    }
    cancel.check()?;
    let source = attrs
        .as_ref()
        .map(FileStamp::remote)
        .unwrap_or(FileStamp { len: 0, mtime: None });
    let target = original.as_ref().map(FileStamp::local);
    let mut src = sftp.open(remote.clone()).await.map_err(|e| e.to_string())?;
    let (tmp, mut dst, mut hasher, start) = match resume {
        None => {
            let tmp = local.with_file_name(crate::profiles::new_id(".cefiro-download-"));
            let local_mode = if x.private { 0o600 } else { 0o666 };
            let dst = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(local_mode)
                .open(&tmp)
                .await
                .map_err(|e| e.to_string())?;
            (tmp, dst, sha2::Sha256::new(), 0)
        }
        Some(p) => {
            let (dst, hasher) = check_download_resume(&mut src, source, target, p).await?;
            on_bytes(p.offset);
            (p.local_part.clone(), dst, hasher, p.offset)
        }
    };
    let mut received = start;
    let copied: Result<(), String> = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            cancel.check()?;
            let n = src.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
            hasher.update(&buf[..n]);
            received += n as u64;
            on_bytes(n as u64);
        }
        dst.flush().await.map_err(|e| e.to_string())
    }
    .await;
    if let Err(e) = copied {
        // What reached the disk can be resumed; a cancel throws it away.
        let _ = dst.flush().await;
        drop(dst);
        let on_disk = tokio::fs::metadata(&tmp).await.map(|m| m.len()).unwrap_or(0);
        if e != CANCELLED && cancel.check().is_ok() && on_disk > 0 {
            let digest = if on_disk == received {
                Some(hasher.finalize().into())
            } else {
                local_digest(&tmp, Some(on_disk)).await.ok().map(|d| d.0)
            };
            if let Some(digest) = digest {
                return Err(Fail::Partial(
                    e,
                    Box::new(Partial {
                        up: false,
                        remote,
                        local: local.to_owned(),
                        local_part: tmp,
                        remote_part: String::new(),
                        offset: on_disk,
                        digest,
                        source,
                        target,
                        opts: x.clone(),
                        scope: String::new(),
                    }),
                ));
            }
        }
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(Fail::Plain(e));
    }
    let r: Result<bool, String> = async {
        // More than announced is fine: a log that grows, or a file that says
        // it is empty (/proc). Less means that part of it is missing.
        if attrs.as_ref().and_then(|a| a.size).is_some_and(|size| received < size) {
            return Err(tr!("Remote file changed during download.").into());
        }
        // A resumed copy is the file as it was checked: exactly its size.
        if resume.is_some() && received != source.len {
            return Err(tr!("Remote file changed during download.").into());
        }
        finish_download(dst, attrs.as_ref().filter(|_| x.preserve), x.private)
            .await
            .map_err(|e| e.to_string())?;
        cancel.check()?;
        if matches!(x.on_exists, OnExists::Skip | OnExists::Ask) {
            let commit_res = commit_exclusive(&tmp, local, x.private, x.preserve, attrs.as_ref()).await;
            match commit_res {
                Ok(()) => (),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && x.on_exists == OnExists::Skip => {
                    return Ok(false);
                }
                Err(e) => return Err(e.to_string()),
            }
        } else {
            {
                let current = tokio::fs::symlink_metadata(local).await.ok();
                if current.as_ref().map(FileStamp::local) != target {
                    return Err(tr!("Destination changed during the transfer.").into());
                }
            }
            tokio::fs::rename(&tmp, local).await.map_err(|e| e.to_string())?;
        }
        Ok(true)
    }
    .await;
    if !matches!(r, Ok(true)) || matches!(x.on_exists, OnExists::Skip | OnExists::Ask) {
        let _ = tokio::fs::remove_file(&tmp).await;
    }
    r.map_err(Fail::Plain)
}

/// Atomically publish `tmp` at `local` without overwriting an existing entry.
async fn commit_exclusive(
    tmp: &Path,
    local: &Path,
    private: bool,
    preserve: bool,
    attrs: Option<&FileAttributes>,
) -> std::io::Result<()> {
    #[cfg(target_os = "macos")]
    let res = {
        let (src, dst) = (tmp.to_owned(), local.to_owned());
        let outcome = tokio::task::spawn_blocking(move || crate::profiles::rename_exclusive(&src, &dst)).await?;
        let Err(err) = outcome else { return Ok(()) };
        match err.raw_os_error() {
            Some(libc::ENOTSUP | libc::EINVAL | libc::EPERM) => tokio::fs::hard_link(tmp, local).await,
            _ => return Err(err),
        }
    };
    #[cfg(not(target_os = "macos"))]
    let res = tokio::fs::hard_link(tmp, local).await;
    match res {
        Ok(()) => Ok(()),
        #[cfg(unix)]
        Err(e) if matches!(e.raw_os_error(), Some(libc::ENOTSUP | libc::EINVAL | libc::EPERM)) => {
            let mode = if private {
                0o600
            } else if preserve {
                attrs.and_then(|a| a.permissions).map(|m| m & 0o777).unwrap_or(0o666)
            } else {
                0o666
            };
            let mut src = tokio::fs::File::open(tmp).await?;
            let mut dst = tokio::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .open(local)
                .await?;
            let copy_res = async {
                tokio::io::copy(&mut src, &mut dst).await?;
                dst.flush().await?;
                finish_download(dst, attrs.filter(|_| preserve), private).await
            }
            .await;
            if let Err(err) = copy_res {
                let _ = tokio::fs::remove_file(local).await;
                return Err(err);
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}

/// Upload `local` to `remote`, reporting bytes as they are sent.
pub async fn upload_file(
    sftp: &SftpSession,
    local: &Path,
    remote: String,
    cancel: &Cancel,
    x: &XferOpts,
    on_bytes: impl FnMut(u64),
) -> Result<bool, String> {
    match upload_core(sftp, local, remote, cancel, x, None, on_bytes).await {
        Ok(v) => Ok(v),
        Err(Fail::Partial(m, p)) => {
            let _ = sftp.remove_file(p.remote_part).await;
            Err(m)
        }
        Err(f) => Err(f.message().to_owned()),
    }
}

/// Check that an upload can go on from `p`: the same local file (same bytes
/// in the part already sent), the destination as it was found and the
/// temporary copy on the server holding those bytes. Returns the temporary
/// copy open for writing at the offset, and the hash so far.
async fn check_upload_resume(
    sftp: &SftpSession,
    src: &mut tokio::fs::File,
    source: FileStamp,
    target: Option<FileStamp>,
    p: &Partial,
) -> Result<(russh_sftp::client::fs::File, sha2::Sha256), Fail> {
    use russh_sftp::protocol::OpenFlags;
    use tokio::io::AsyncSeekExt;
    let again = |m: &str| Fail::Changed(format!("{m} {}", tr!("Upload it again.")));
    if source != p.source {
        return Err(again(tr!("The local file changed since the upload started.")));
    }
    let (digest, hasher) = local_digest(&p.local, Some(p.offset))
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    if digest != p.digest {
        return Err(again(tr!("The local file changed since the upload started.")));
    }
    if target != p.target {
        return Err(Fail::Changed(tr!("Destination changed during the transfer.").into()));
    }
    let part_ok = sftp
        .symlink_metadata(p.remote_part.clone())
        .await
        .is_ok_and(|a| a.is_regular() && a.size.is_some_and(|n| n >= p.offset));
    if !part_ok {
        return Err(again(tr!("The part already sent is no longer on the server.")));
    }
    let mut part = sftp
        .open_with_flags(p.remote_part.clone(), OpenFlags::READ | OpenFlags::WRITE)
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    let same = same_samples(src, &mut part, p.offset)
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    if !same {
        return Err(again(tr!("The part on the server doesn't match the local file.")));
    }
    src.seek(std::io::SeekFrom::Start(p.offset))
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    part.seek(std::io::SeekFrom::Start(p.offset))
        .await
        .map_err(|e| Fail::Plain(e.to_string()))?;
    Ok((part, hasher))
}

/// What [`upload_core_inner`] actually sent: the SHA-256 (lowercase hex) of
/// the uploaded bytes and the verified local modification time.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Uploaded {
    digest: String,
    modified: Option<SystemTime>,
}

/// [`upload_file`] that keeps the temporary copy on the server when it stops
/// part-way (`Fail::Partial`, from the last bytes the server confirmed), and
/// goes on from such a copy with `resume`. A changed destination, or one that
/// no longer has what an edit expects, is `Fail::Changed`.
pub(crate) async fn upload_core(
    sftp: &SftpSession,
    local: &Path,
    remote: String,
    cancel: &Cancel,
    x: &XferOpts,
    resume: Option<&Partial>,
    on_bytes: impl FnMut(u64),
) -> Result<bool, Fail> {
    upload_core_inner(sftp, local, remote, cancel, x, resume, on_bytes)
        .await
        .map(|u| u.is_some())
}

/// Core upload implementation returning the digest and verified mtime of the
/// exact bytes read and uploaded (`None` when skipped by `should_copy`).
async fn upload_core_inner(
    sftp: &SftpSession,
    local: &Path,
    remote: String,
    cancel: &Cancel,
    x: &XferOpts,
    resume: Option<&Partial>,
    mut on_bytes: impl FnMut(u64),
) -> Result<Option<Uploaded>, Fail> {
    use sha2::Digest;
    let local_meta = tokio::fs::symlink_metadata(local)
        .await
        .map_err(|e| format!("{}: {e}", local.display()))?;
    if !local_meta.is_file() {
        return Err(Fail::Plain(tr!(
            "Cannot upload this path. Symbolic links are skipped. {}",
            local.display()
        )));
    }
    cancel.check()?;
    let existing = match sftp.symlink_metadata(remote.clone()).await {
        Ok(a) => Some(a),
        Err(russh_sftp::client::error::Error::Status(s))
            if s.status_code == russh_sftp::protocol::StatusCode::NoSuchFile =>
        {
            None
        }
        Err(e) => return Err(Fail::Plain(e.to_string())),
    };
    if x.expected.is_some() && existing.as_ref().map(|a| (a.size, a.mtime)) != x.expected {
        return Err(Fail::Changed(
            tr!("Remote file changed. Reveal your copy and compare before uploading.").into(),
        ));
    }
    if let Some(m) = existing.as_ref().filter(|_| resume.is_none()) {
        let src = local_meta.modified().ok().and_then(secs);
        if !should_copy(x.on_exists, src, Some(m.mtime.map(u64::from))) {
            on_bytes(local_meta.len());
            return Ok(None);
        }
        if x.on_exists == OnExists::Ask {
            return Err(Fail::Changed(tr!("Destination changed during the transfer.").into()));
        }
    }
    if existing
        .as_ref()
        .is_some_and(|m| m.permissions.is_some() && !m.is_regular())
    {
        return Err(Fail::Plain(
            tr!("Choose a regular file as the upload destination.").into(),
        ));
    }
    let source = FileStamp::local(&local_meta);
    let target = existing.as_ref().map(FileStamp::remote);
    // Times and mode to give the copy, when keeping them.
    let keep = x.preserve.then(|| {
        let t = local_meta.modified().ok().and_then(secs).map(|s| s as u32);
        #[cfg(unix)]
        let mode = {
            use std::os::unix::fs::PermissionsExt;
            Some(local_meta.permissions().mode() & 0o777)
        };
        #[cfg(not(unix))]
        let mode = None;
        FileAttributes {
            mtime: t,
            atime: t,
            permissions: mode,
            ..FileAttributes::empty()
        }
    });
    let mut src = tokio::fs::File::open(local).await.map_err(|e| e.to_string())?;
    if x.in_place && existing.is_some() {
        return write_in_place(sftp, src, local, &local_meta, remote, cancel, x, on_bytes)
            .await
            .map(Some);
    }
    // A write failure must never truncate the destination.
    use russh_sftp::protocol::OpenFlags;
    cancel.check()?;
    // Set when the server refuses to change a mode: the copy is created with it.
    let mut mode_set = false;
    let (tmp, mut dst, mut hasher, start) = match resume {
        None => {
            let tmp_name = format!(".cefiro-terminal-part-{:08x}", upload_nonce());
            let tmp = remote
                .rsplit_once('/')
                .map_or_else(|| tmp_name.clone(), |(dir, _)| format!("{dir}/{tmp_name}"));
            // Private until it gets its final mode. A new file that keeps none gets
            // the server's default, and nothing would widen it later.
            let mode = match &keep {
                Some(k) => k.permissions,
                None => existing.as_ref().and_then(|m| m.permissions).map(|m| m & 0o777),
            };
            let with_mode = |permissions| FileAttributes {
                permissions,
                ..FileAttributes::empty()
            };
            let create = |permissions| {
                sftp.open_with_flags_and_attributes(
                    tmp.clone(),
                    OpenFlags::WRITE | OpenFlags::CREATE | OpenFlags::EXCLUDE,
                    with_mode(permissions),
                )
            };
            let mut dst = match create(mode.map(|_| 0o600)).await {
                Ok(f) => f,
                Err(russh_sftp::client::error::Error::Status(s))
                    if existing.is_some() && s.status_code == russh_sftp::protocol::StatusCode::PermissionDenied =>
                {
                    return Err(Fail::NoRoom(tr!(
                        "The server doesn't let files be created in “{dir}”, so “{name}” can't be replaced in one step.",
                        dir = parent_remote(&remote),
                        name = remote.rsplit('/').next().unwrap_or_default()
                    )));
                }
                Err(e) => return Err(Fail::Plain(e.to_string())),
            };
            // A server that never changes modes would leave it private: there
            // it gets its mode on creation (less what the server masks).
            if let Some(m) = mode
                && m != 0o600
                && let Err(russh_sftp::client::error::Error::Status(_)) =
                    sftp.set_metadata(tmp.clone(), with_mode(Some(0o600))).await
            {
                drop(dst);
                sftp.remove_file(tmp.clone()).await.map_err(|e| e.to_string())?;
                dst = create(Some(m)).await.map_err(|e| e.to_string())?;
                mode_set = true;
            }
            (tmp, dst, sha2::Sha256::new(), 0)
        }
        Some(p) => {
            let (dst, hasher) = check_upload_resume(sftp, &mut src, source, target, p).await?;
            on_bytes(p.offset);
            (p.remote_part.clone(), dst, hasher, p.offset)
        }
    };
    // What the server has confirmed: where a resume would go on from.
    let mut acked = (start, hasher.clone(), Instant::now());
    let mut sent = start;
    let copied: Result<(), String> = async {
        let mut buf = vec![0u8; CHUNK];
        loop {
            cancel.check()?;
            let n = src.read(&mut buf).await.map_err(|e| e.to_string())?;
            if n == 0 {
                break;
            }
            dst.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
            hasher.update(&buf[..n]);
            sent += n as u64;
            on_bytes(n as u64);
            if sent - acked.0 >= CHECKPOINT_BYTES && acked.2.elapsed() >= checkpoint_time() {
                dst.flush().await.map_err(|e| e.to_string())?;
                acked = (sent, hasher.clone(), Instant::now());
            }
        }
        dst.shutdown().await.map_err(|e| e.to_string())
    }
    .await;
    drop(dst);
    if let Err(e) = copied {
        // Kept when there is something to resume, or when the connection went
        // before it could be removed (then it resumes from the start).
        if e != CANCELLED && cancel.check().is_ok() && (acked.0 > 0 || !remove_remote_part(sftp, &tmp).await) {
            return Err(Fail::Partial(
                e,
                Box::new(Partial {
                    up: true,
                    remote,
                    local: local.to_owned(),
                    local_part: PathBuf::new(),
                    remote_part: tmp,
                    offset: acked.0,
                    digest: acked.1.finalize().into(),
                    source,
                    target,
                    opts: x.clone(),
                    scope: String::new(),
                }),
            ));
        }
        let _ = sftp.remove_file(tmp).await;
        return Err(Fail::Plain(e));
    }
    let wanted = match &keep {
        Some(k) => k.permissions,
        None => existing.as_ref().and_then(|m| m.permissions),
    };
    let meta_res = if let Some(a) = keep {
        let restrictive = !mode_set && a.permissions.is_some_and(|m| m & 0o077 == 0);
        sftp.set_metadata(tmp.clone(), a).await.err().map(|e| (restrictive, e))
    } else if let Some(mode) = existing.as_ref().and_then(|m| m.permissions).filter(|_| !mode_set) {
        let restrictive = mode & 0o077 == 0;
        let attrs = FileAttributes {
            permissions: Some(mode & 0o777),
            ..FileAttributes::empty()
        };
        sftp.set_metadata(tmp.clone(), attrs)
            .await
            .err()
            .map(|e| (restrictive, e))
    } else {
        None
    };
    // Refused, but the copy was already created with that mode: nothing is missing.
    if let Some((true, e)) = meta_res
        && (sftp.symlink_metadata(tmp.clone()).await.ok())
            .and_then(|m| m.permissions)
            .zip(wanted)
            .is_none_or(|(now, wanted)| now & 0o777 != wanted & 0o777)
    {
        let _ = sftp.remove_file(tmp).await;
        return Err(Fail::Plain(tr!(
            "Could not restore restrictive file permissions: {e}",
            e = e
        )));
    }
    let commit = async {
        cancel.check()?;
        let current = tokio::fs::symlink_metadata(local).await.map_err(|e| e.to_string())?;
        if !current.is_file()
            || local_meta.modified().ok() != current.modified().ok()
            || local_meta.len() != current.len()
        {
            return Err(Fail::Plain(
                tr!("Local file changed during upload. Retry to send the latest version.").into(),
            ));
        }
        // Every byte of the source is in the copy, and no more.
        let copy = sftp.symlink_metadata(tmp.clone()).await.map_err(|e| e.to_string())?;
        if copy.size.is_some_and(|n| n != local_meta.len()) {
            return Err(Fail::Plain(
                tr!("The copy on the server isn't complete. Retry the upload.").into(),
            ));
        }
        if let Some(a) = &existing {
            let b = sftp.symlink_metadata(remote.clone()).await.map_err(|e| e.to_string())?;
            if (a.size, a.mtime) != (b.size, b.mtime) || (b.permissions.is_some() && !b.is_regular()) {
                return Err(Fail::Changed(tr!("Destination changed during the transfer.").into()));
            }
        }
        // Same size and second, other content: only the bytes tell.
        if let Some(want) = &x.expected_digest
            && existing.is_some()
            && remote_digest_hex(sftp, &remote, CONTENT_CHECK_MAX)
                .await?
                .is_some_and(|have| &have != want)
        {
            return Err(Fail::Changed(
                tr!("Remote file changed. Reveal your copy and compare before uploading.").into(),
            ));
        }
        cancel.check()?;
        // Never overwrite a file that appeared after the initial check.
        if existing.is_some()
            && sftp
                .posix_rename(tmp.clone(), remote.clone())
                .await
                .map_err(|e| e.to_string())?
        {
            return Ok(());
        }
        // Standard SFTP rename cannot replace an existing file. Preserve it even on a denied rename.
        sftp.rename(tmp.clone(), remote)
            .await
            .map_err(|e| tr!("Could not rename the upload. Try a new name. {}", e))?;
        Ok(())
    }
    .await;
    if let Err(e) = commit {
        let _ = sftp.remove_file(tmp).await;
        return Err(e);
    }
    Ok(Some(Uploaded {
        digest: hex(&hasher.finalize()),
        modified: local_meta.modified().ok(),
    }))
}

/// Write `src` straight into the existing file `remote`, checking first that
/// it still has what an edit expects. If it stops half-way the file on the
/// server is left incomplete, which is why it is only done when asked for.
#[allow(clippy::too_many_arguments)]
async fn write_in_place(
    sftp: &SftpSession,
    mut src: tokio::fs::File,
    local: &Path,
    local_meta: &std::fs::Metadata,
    remote: String,
    cancel: &Cancel,
    x: &XferOpts,
    mut on_bytes: impl FnMut(u64),
) -> Result<Uploaded, Fail> {
    use russh_sftp::protocol::OpenFlags;
    use sha2::Digest;
    if let Some(want) = &x.expected_digest
        && remote_digest_hex(sftp, &remote, CONTENT_CHECK_MAX)
            .await?
            .is_some_and(|have| &have != want)
    {
        return Err(Fail::Changed(
            tr!("Remote file changed. Reveal your copy and compare before uploading.").into(),
        ));
    }
    // From here on a cancel would leave the file cut short: it goes on.
    cancel.check()?;
    let mut dst = sftp
        .open_with_flags(remote.clone(), OpenFlags::WRITE | OpenFlags::TRUNCATE)
        .await
        .map_err(|e| e.to_string())?;
    let mut hasher = sha2::Sha256::new();
    let mut buf = vec![0u8; CHUNK];
    let mut sent = 0;
    loop {
        let n = src.read(&mut buf).await.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        dst.write_all(&buf[..n]).await.map_err(|e| e.to_string())?;
        hasher.update(&buf[..n]);
        sent += n as u64;
        on_bytes(n as u64);
    }
    dst.shutdown().await.map_err(|e| e.to_string())?;
    let current = tokio::fs::symlink_metadata(local).await.map_err(|e| e.to_string())?;
    if local_meta.modified().ok() != current.modified().ok() || sent != local_meta.len() {
        return Err(Fail::Plain(
            tr!("Local file changed during upload. Retry to send the latest version.").into(),
        ));
    }
    Ok(Uploaded {
        digest: hex(&hasher.finalize()),
        modified: local_meta.modified().ok(),
    })
}

fn upload_nonce() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNTER: AtomicU32 = AtomicU32::new(0);
    let t = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    t ^ std::process::id().rotate_left(16) ^ COUNTER.fetch_add(1, Ordering::Relaxed).wrapping_mul(0x9e37_79b9)
}

/// Every file under a local folder: dirs, and (path, relative path, size).
type LocalTree = (Vec<PathBuf>, Vec<(PathBuf, String, u64)>, usize);
fn walk_local(root: &Path, cancel: &Cancel) -> Result<LocalTree, String> {
    let mut skipped = 0;
    let (mut dirs, mut files) = (Vec::new(), Vec::new());
    let mut stack = vec![root.to_path_buf()];
    while let Some(d) = stack.pop() {
        cancel.check()?;
        if !std::fs::symlink_metadata(&d)
            .map_err(|e| format!("{}: {e}", d.display()))?
            .is_dir()
        {
            return Err(tr!(
                "Cannot upload this path. Symbolic links are skipped. {}",
                d.display()
            ));
        }
        dirs.push(d.clone());
        for entry in std::fs::read_dir(&d).map_err(|e| format!("{}: {e}", d.display()))? {
            cancel.check()?;
            let p = entry.map_err(|e| format!("{}: {e}", d.display()))?.path();
            let m = std::fs::symlink_metadata(&p).map_err(|e| format!("{}: {e}", p.display()))?;
            if m.is_dir() {
                stack.push(p);
            } else if m.is_file() {
                let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy().to_string();
                files.push((p, rel, m.len()));
            } else {
                skipped += 1;
            }
        }
    }
    Ok((dirs, files, skipped))
}

/// Copy `$jobs` with up to `$x.parallel` at once, in this task (so nothing
/// has to be `'static`). `$copy` gets a job and a byte reporter and returns
/// `Result<bool>` (false = skipped). Evaluates to how many were skipped.
macro_rules! run_jobs {
    ($jobs:expr, $x:expr, $cancel:expr, $on_bytes:expr, |$job:pat_param, $report:ident| $copy:expr) => {{
        use std::sync::Mutex;
        let queue = Mutex::new(std::collections::VecDeque::from($jobs));
        let on_bytes = Mutex::new($on_bytes);
        let skipped = std::sync::atomic::AtomicUsize::new(0);
        // Set by the first failure so the other workers stop taking files.
        let stop = Cancel::default();
        let n = $x.parallel.clamp(1, 8);
        let worker = |slot: usize| {
            let (queue, on_bytes, skipped, stop) = (&queue, &on_bytes, &skipped, &stop);
            async move {
                if slot >= n {
                    return Ok::<(), String>(());
                }
                loop {
                    $cancel.check()?;
                    stop.check()?;
                    let Some($job) = queue.lock().unwrap_or_else(|e| e.into_inner()).pop_front() else {
                        return Ok(());
                    };
                    let $report = |b: u64| (on_bytes.lock().unwrap_or_else(|e| e.into_inner()))(b);
                    match $copy.await {
                        Ok(true) => {}
                        Ok(false) => {
                            skipped.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        }
                        Err(e) => {
                            stop.cancel();
                            return Err(e);
                        }
                    }
                }
            }
        };
        let r = tokio::join!(
            worker(0),
            worker(1),
            worker(2),
            worker(3),
            worker(4),
            worker(5),
            worker(6),
            worker(7)
        );
        let all = [r.0, r.1, r.2, r.3, r.4, r.5, r.6, r.7];
        // The first real error wins over the stop the others saw.
        let first = all
            .iter()
            .find_map(|r| r.as_ref().err().filter(|e| e.as_str() != CANCELLED))
            .or_else(|| all.iter().find_map(|r| r.as_ref().err()))
            .cloned();
        match first {
            Some(e) => Err(e),
            None => Ok(skipped.into_inner()),
        }
    }};
}

type UploadJob = (PathBuf, String);
#[derive(Default)]
pub struct UploadReport {
    pub skipped: usize,
    copied: usize,
    failed: Vec<(UploadJob, String)>,
}

impl UploadReport {
    fn finish(self, idx: usize, tx: &flume::Sender<Progress>) -> Result<(), String> {
        if self.failed.is_empty() && self.skipped == 0 {
            return Ok(());
        }
        let summary = tr!(
            "Copied {}, skipped {}, failed {}",
            self.copied,
            self.skipped,
            self.failed.len()
        );
        if self.failed.is_empty() {
            let _ = tx.send(Progress::Note(idx, summary));
            return Ok(());
        }
        let paths = self
            .failed
            .iter()
            .map(|((_, path), error)| format!("{path} · {error}"))
            .collect::<Vec<_>>()
            .join("\n");
        let jobs = self.failed.into_iter().map(|(job, _)| job).collect();
        let _ = tx.send(Progress::Retry(idx, jobs));
        Err(format!("{summary}\n{paths}"))
    }
}

async fn upload_jobs(
    sftp: &SftpSession,
    jobs: Vec<UploadJob>,
    cancel: &Cancel,
    x: &XferOpts,
    on_bytes: impl FnMut(u64) + Send,
) -> Result<UploadReport, String> {
    let count = jobs.len();
    let failures = std::sync::Mutex::new(vec![]);
    let errors = &failures;
    let skipped = run_jobs!(jobs, x, cancel, on_bytes, |(path, remote), report| async {
        match upload_file(sftp, &path, remote.clone(), cancel, x, report).await {
            Err(e) if e != CANCELLED => {
                errors
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(((path, remote), e));
                Ok(true)
            }
            res => res,
        }
    })?;
    let failed = failures.into_inner().unwrap_or_else(|e| e.into_inner());
    Ok(UploadReport {
        copied: count - skipped - failed.len(),
        skipped,
        failed,
    })
}

/// Scan before starting transfers. Keep per-file failures for an explicit retry.
pub async fn upload_dir(
    sftp: &SftpSession,
    local: &Path,
    remote_parent: &str,
    cancel: &Cancel,
    x: &XferOpts,
    mut on_total: impl FnMut(u64),
    on_bytes: impl FnMut(u64) + Send,
) -> Result<UploadReport, String> {
    let name = local
        .file_name()
        .map(|n| n.to_string_lossy().to_string())
        .ok_or(tr!("folder without a name"))?;
    let root = local.to_owned();
    let stop = cancel.clone();
    let (dirs, files, excluded) = tokio::task::spawn_blocking(move || walk_local(&root, &stop))
        .await
        .map_err(|e| e.to_string())??;
    on_total(files.iter().map(|f| f.2).sum());
    let base = join_remote(remote_parent, &name);
    for d in dirs {
        cancel.check()?;
        let rel = d.strip_prefix(local).unwrap_or(&d).to_string_lossy().to_string();
        let target = if rel.is_empty() {
            base.clone()
        } else {
            join_remote(&base, &rel)
        };
        // Merge with a directory, never a link into an unrelated tree.
        if sftp.create_dir(target.clone()).await.is_err()
            && !sftp.symlink_metadata(target.clone()).await.is_ok_and(|a| a.is_dir())
        {
            return Err(tr!("couldn't create {target}", target = target));
        }
    }
    let jobs: Vec<(PathBuf, String)> = files
        .into_iter()
        .map(|(p, rel, _)| (p, join_remote(&base, &rel)))
        .collect();
    let mut report = upload_jobs(sftp, jobs, cancel, x, on_bytes).await?;
    report.skipped += excluded;
    Ok(report)
}

/// Validate a single remote filename before joining it onto any local path.
/// Rejects path traversal (`..`, `.`), the separator `/`, NUL bytes, and absolute paths.
/// A backslash is an ordinary character in a name, both on the server and on macOS.
fn validate_remote_name(name: &str) -> Result<&str, String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(tr!("invalid remote file name: “{name}”", name = name));
    }
    let mut comps = Path::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(std::path::Component::Normal(_)), None) => Ok(name),
        _ => Err(tr!("unsafe remote file name: “{name}”", name = name)),
    }
}

type RemoteTree = (Vec<String>, Vec<(String, String, u64)>, Vec<String>, Vec<String>);

/// Everything under a remote folder: relative dirs, regular files (path, rel, size),
/// symlinks, and non-regular special entries (FIFOs, sockets, devices).
/// Enforces max depth and skips symlinks instead of recursing into them.
async fn walk_remote(sftp: &SftpSession, root: &str, cancel: &Cancel) -> Result<RemoteTree, String> {
    const MAX_DEPTH: usize = 64;
    const MAX_ENTRIES: usize = 50_000;
    let (mut dirs, mut files, mut symlinks, mut specials) = (Vec::new(), Vec::new(), Vec::new(), Vec::new());
    let mut stack = vec![(root.to_string(), String::new(), 0usize)];
    let mut seen = 0usize;
    while let Some((dir, rel, depth)) = stack.pop() {
        cancel.check()?;
        if depth > MAX_DEPTH {
            return Err(tr!("folder tree too deep (>64 levels)").into());
        }
        dirs.push(rel.clone());
        for e in sftp.read_dir(dir.clone()).await.map_err(|e| e.to_string())? {
            cancel.check()?;
            let name = e.file_name();
            if name == "." || name == ".." {
                continue;
            }
            validate_remote_name(&name)?;
            seen += 1;
            if seen > MAX_ENTRIES {
                return Err(tr!("too many items in the folder (>50,000)").into());
            }
            let m = e.metadata();
            let r = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            let full = join_remote(&dir, &name);
            if m.is_symlink() {
                symlinks.push(full);
            } else if m.is_dir() {
                stack.push((full, r, depth + 1));
            } else if m.permissions.is_some() && !m.is_regular() {
                specials.push(full);
            } else {
                files.push((full, r, m.len()));
            }
        }
    }
    Ok((dirs, files, symlinks, specials))
}

/// Download a remote folder into `local`. Symlinks and special files are skipped
/// for safety; returns how many were left out.
/// What a folder download left out.
#[derive(Debug, Default, Clone, Copy, PartialEq)]
pub struct DirDownload {
    pub symlinks: usize,
    pub skipped: usize,
}

pub async fn download_dir(
    sftp: &SftpSession,
    remote: &str,
    local: &Path,
    cancel: &Cancel,
    x: &XferOpts,
    mut on_total: impl FnMut(u64),
    on_bytes: impl FnMut(u64) + Send,
) -> Result<DirDownload, String> {
    let (dirs, files, symlinks, _specials) = walk_remote(sftp, remote, cancel).await?;
    on_total(files.iter().map(|f| f.2).sum());
    for d in dirs {
        cancel.check()?;
        // Parents appear before children. Check each component without
        // following a pre-existing link out of the selected destination.
        let path = if d.is_empty() { local.to_owned() } else { local.join(d) };
        if let Err(e) = tokio::fs::create_dir(&path).await
            && !(e.kind() == std::io::ErrorKind::AlreadyExists
                && tokio::fs::symlink_metadata(&path).await.is_ok_and(|m| m.is_dir()))
        {
            return Err(format!("{}: {e}", path.display()));
        }
    }
    let jobs: Vec<(String, PathBuf)> = files.into_iter().map(|(p, rel, _)| (p, local.join(rel))).collect();
    let skipped: usize = run_jobs!(jobs, x, cancel, on_bytes, |(path, dst), report| download_file(
        sftp, path, &dst, cancel, x, report
    ))?;
    Ok(DirDownload {
        symlinks: symlinks.len(),
        skipped,
    })
}

/// Delete a remote folder and everything in it (symlinks are unlinked, never followed).
pub async fn remove_dir_all(sftp: &SftpSession, remote: &str) -> Result<(), String> {
    let (mut dirs, files, symlinks, specials) = walk_remote(sftp, remote, &Cancel::default()).await?;
    for path in symlinks {
        sftp.remove_file(path).await.map_err(|e| e.to_string())?;
    }
    for path in specials {
        sftp.remove_file(path).await.map_err(|e| e.to_string())?;
    }
    for (path, _, _) in files {
        sftp.remove_file(path).await.map_err(|e| e.to_string())?;
    }
    // Deepest first; "" (the root itself) last.
    dirs.sort_by_key(|d| std::cmp::Reverse(if d.is_empty() { 0 } else { d.matches('/').count() + 1 }));
    for d in dirs {
        let p = if d.is_empty() {
            remote.to_string()
        } else {
            join_remote(remote, &d)
        };
        sftp.remove_dir(p).await.map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// Where the downloads under way will go: a file there doesn't exist yet.
static RESERVED: std::sync::Mutex<Vec<PathBuf>> = std::sync::Mutex::new(Vec::new());

/// A name no other download takes while this lives.
struct Reserved(PathBuf);

impl Reserved {
    /// `p`, or with `unique` the first free name like it.
    fn new(p: PathBuf, unique: bool) -> Reserved {
        let mut taken = RESERVED.lock().unwrap_or_else(|e| e.into_inner());
        let p = if unique { unique_path(p, &taken) } else { p };
        taken.push(p.clone());
        Reserved(p)
    }
}

impl Drop for Reserved {
    fn drop(&mut self) {
        let mut taken = RESERVED.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(i) = taken.iter().position(|p| *p == self.0) {
            taken.swap_remove(i);
        }
    }
}

fn unique_path(p: PathBuf, taken: &[PathBuf]) -> PathBuf {
    let free = |c: &PathBuf| !c.exists() && !taken.contains(c);
    if free(&p) {
        return p;
    }
    let stem = p
        .file_stem()
        .map(|s| s.to_string_lossy().to_string())
        .unwrap_or_default();
    let ext = p
        .extension()
        .map(|e| format!(".{}", e.to_string_lossy()))
        .unwrap_or_default();
    let dir = p.parent().map(|d| d.to_path_buf()).unwrap_or_default();
    (1..)
        .map(|i| dir.join(format!("{stem} ({i}){ext}")))
        .find(free)
        .unwrap()
}

fn mtime(p: &Path) -> Option<SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

fn open_in_editor(path: &Path) {
    let path = path.to_path_buf();
    // Run off the UI thread so LaunchServices never blocks rendering.
    std::thread::spawn(move || {
        let ok = std::process::Command::new("open")
            .arg(&path)
            .status()
            .is_ok_and(|s| s.success());
        if !ok {
            let _ = std::process::Command::new("open").arg("-t").arg(&path).spawn();
        }
    });
}

// ---- panel ---------------------------------------------------------------------------

/// Indices of the entries to list: dotfiles only with `show_hidden`, and
/// only names containing `query` (lowercase) when there is one.
fn filter_rows(entries: &[Entry], show_hidden: bool, query: &str) -> Vec<usize> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, e)| show_hidden || !e.name.starts_with('.'))
        .filter(|(_, e)| query.is_empty() || e.name.to_lowercase().contains(query))
        .map(|(i, _)| i)
        .collect()
}

/// Wait for a transfer slot, then run `job(true)`; cancelled while it waits,
/// `job(false)` only cleans up. Reports `Started` and `Finished` for row `id`.
async fn queued<F, Fut>(
    slots: Arc<tokio::sync::Semaphore>,
    cancel: Cancel,
    tx: flume::Sender<Progress>,
    id: usize,
    job: F,
) where
    F: FnOnce(bool) -> Fut,
    Fut: std::future::Future<Output = Result<(), String>>,
{
    let acquire = slots.acquire_owned();
    tokio::pin!(acquire);
    let permit = loop {
        tokio::select! {
            p = &mut acquire => break p.ok(),
            _ = tokio::time::sleep(Duration::from_millis(150)) => {
                if cancel.check().is_err() {
                    break None;
                }
            }
        }
    };
    let go = permit.is_some() && cancel.check().is_ok();
    if go {
        let _ = tx.send(Progress::Started(id));
    }
    let r = job(go).await;
    drop(permit);
    let _ = tx.send(Progress::Finished(id, r));
}

/// Remove the temporary copy of an upload; false if it may still be there
/// (no connection).
async fn remove_remote_part(sftp: &SftpSession, part: &str) -> bool {
    match sftp.remove_file(part.to_owned()).await {
        Ok(()) => true,
        Err(russh_sftp::client::error::Error::Status(s)) => {
            s.status_code == russh_sftp::protocol::StatusCode::NoSuchFile
        }
        Err(_) => false,
    }
}

/// Remove the temporary copy a stopped transfer left (on the server for an
/// upload, when there is a session to do it with).
async fn remove_partial(sftp: Option<&SftpSession>, part: &Partial) {
    if part.up {
        if let Some(sftp) = sftp {
            let _ = sftp.remove_file(part.remote_part.clone()).await;
        }
    } else {
        let _ = tokio::fs::remove_file(&part.local_part).await;
    }
}

/// Whether the temporary copy can still be there: with no connection to ask
/// over, it is taken to be.
async fn partial_exists(sftp: &SftpSession, part: &Partial) -> bool {
    if part.up {
        !matches!(
            sftp.symlink_metadata(part.remote_part.clone()).await,
            Err(russh_sftp::client::error::Error::Status(s))
                if s.status_code == russh_sftp::protocol::StatusCode::NoSuchFile
        )
    } else {
        tokio::fs::symlink_metadata(&part.local_part).await.is_ok()
    }
}

impl SftpPanel {
    pub fn new(source: Option<Source>, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let (progress_tx, progress_rx) = flume::unbounded::<Progress>();
        let progress_task = cx.spawn(async move |this, cx| {
            while let Ok(first) = progress_rx.recv_async().await {
                let mut batch = vec![first];
                batch.extend(progress_rx.try_iter().take(255));
                let refresh = this.update(cx, |p, cx| {
                    let mut refresh = false;
                    for msg in batch {
                        match msg {
                            Progress::Started(i) => {
                                if let Some(t) = p.transfers.iter_mut().find(|t| t.id == i) {
                                    t.queued = false;
                                    t.started = Instant::now();
                                }
                            }
                            Progress::Resumable(i, part) => {
                                if let Some(t) = p.transfers.iter_mut().find(|t| t.id == i) {
                                    t.partial = Some(part);
                                } else {
                                    // Its row was cleared meanwhile: nothing will resume it.
                                    p.discard_partial(*part);
                                }
                            }
                            Progress::Total(i, n) => {
                                if let Some(t) = p.transfers.iter_mut().find(|t| t.id == i) {
                                    t.total = n;
                                }
                            }
                            Progress::Bytes(i, n) => {
                                if let Some(t) = p.transfers.iter_mut().find(|t| t.id == i) {
                                    t.done += n;
                                }
                            }
                            Progress::Retry(i, jobs) => {
                                if let Some(t) = p.transfers.iter_mut().find(|t| t.id == i) {
                                    t.retry = jobs;
                                }
                            }
                            Progress::Note(i, note) => {
                                if let Some(t) = p.transfers.iter_mut().find(|t| t.id == i) {
                                    t.note = Some(note);
                                }
                            }
                            Progress::Finished(i, r) => {
                                if let Some(t) = p.transfers.iter_mut().find(|t| t.id == i) {
                                    refresh |= t.dir == Dir::Up && r.is_ok();
                                    t.queued = false;
                                    t.status = Some(r);
                                }
                            }
                        }
                    }
                    cx.notify();
                    refresh
                });
                match refresh {
                    Ok(true) => {
                        let _ = this.update(cx, |p, cx| p.refresh(cx));
                    }
                    Ok(false) => {}
                    Err(_) => break,
                }
            }
        });
        // Uploads edited files when they are saved.
        let watch_task = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_secs(1)).await;
                let Ok(()) = this.update(cx, |p, cx| p.check_edits(cx)) else {
                    break;
                };
            }
        });

        let path_input = cx.new(|cx| TextInput::new(tr!("/remote/path"), cx));
        let sub = cx.subscribe(&path_input, |p, input, ev: &InputEvent, cx| match ev {
            InputEvent::Submit => {
                let path = input.read(cx).text().trim().to_string();
                let path = if path == "~" {
                    p.home.clone()
                } else if let Some(r) = path.strip_prefix("~/") {
                    join_remote(&p.home, r)
                } else {
                    path
                };
                if !path.is_empty() {
                    p.cd(path, cx);
                }
            }
            InputEvent::Cancel => {
                let cwd = p.cwd.clone();
                input.update(cx, |i, cx| {
                    i.set_text(cwd);
                    cx.notify();
                });
            }
            _ => {}
        });

        let filter = cx.new(|cx| TextInput::new(tr!("Filter this folder"), cx).with_icon("search"));
        let filter_sub = Self::bind_filter(&filter, window, cx);

        let mut panel = Self {
            label: String::new(),
            address: String::new(),
            source: None,
            sftp: None,
            handle: None,
            status: None,
            failed: false,
            error: None,
            notice: None,
            home: String::new(),
            cwd: String::new(),
            path_input,
            entries: Vec::new(),
            rows: Vec::new(),
            show_hidden: false,
            filter,
            filter_open: false,
            query: String::new(),
            focus: cx.focus_handle(),
            scroll: UniformListScrollHandle::new(),
            loading: false,
            navigating: false,
            transfers: Vec::new(),
            next_transfer: 0,
            editing: Vec::new(),
            menu: None,
            selected: Default::default(),
            anchor: None,
            cursor: None,
            slots: Arc::new(tokio::sync::Semaphore::new(TRANSFER_SLOTS)),
            pending_resume: Vec::new(),
            pending_overwrites: Vec::new(),
            pending_ops: Vec::new(),
            refresh_due: false,
            progress_tx,
            connect_task: None,
            connect_gen: 0,
            cd_task: None,
            cd_gen: 0,
            _tasks: vec![progress_task, watch_task],
            _subs: vec![sub],
            _filter_sub: filter_sub,
        };
        match source {
            None => panel.status = Some(tr!("This tab isn't SSH. Focus an SSH tab to see its files.").into()),
            Some(src) => {
                panel.label = src.label.clone();
                panel.address = src
                    .terminal
                    .upgrade()
                    .and_then(|t| t.read(cx).session().launch.as_ref().map(Launch::address))
                    .unwrap_or_default();
                panel.editing = Editing::recover(&src.scope, src.profile_id.as_deref(), &panel.address);
                panel.show_hidden = src.options.show_hidden;
                panel.source = Some(src);
                panel.connect(cx);
            }
        }
        panel
    }

    fn bind_filter(filter: &Entity<TextInput>, window: &mut Window, cx: &mut Context<Self>) -> Subscription {
        cx.subscribe_in(filter, window, |p, input, ev: &InputEvent, window, cx| match ev {
            InputEvent::Changed => {
                p.query = input.read(cx).text().trim().to_lowercase();
                p.update_rows();
                p.reveal_cursor();
                cx.notify();
            }
            // Return keeps the filter and goes back to the list; Escape clears it.
            InputEvent::Submit | InputEvent::Down => {
                if p.cursor_row().is_none()
                    && let Some(first) = p.rows.first().and_then(|&i| p.entries.get(i)).map(|e| e.name.clone())
                {
                    p.select_only(first);
                }
                window.focus(&p.focus);
                cx.notify();
            }
            InputEvent::Cancel => p.close_filter(window, cx),
            InputEvent::Up => {}
        })
    }

    /// The panel's tab moved to another window.
    pub fn rebind_window(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self._filter_sub = Self::bind_filter(&self.filter.clone(), window, cx);
    }

    /// The profile's SFTP settings (defaults when there is no SSH tab).
    fn options(&self) -> SftpOptions {
        self.source.as_ref().map(|s| s.options.clone()).unwrap_or_default()
    }

    fn current_handle(&self) -> Option<SshHandle> {
        self.source
            .as_ref()?
            .slot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|h| !h.is_closed())
    }

    /// Whether `self.handle` no longer matches the tab's live SSH connection.
    fn handle_stale(&self) -> bool {
        match (&self.handle, self.current_handle()) {
            (Some(a), Some(b)) => !Arc::ptr_eq(a, &b),
            (Some(_), None) => true,
            _ => false,
        }
    }

    /// Ensure `self.sftp` is open on the tab's current SSH connection.
    /// Reopens SFTP if the handle changed or dropped (or, when `retry_failed`
    /// is true, if the previous open attempt failed). Returns `true` when
    /// `self.sftp` is ready to use on the current handle.
    fn ensure_fresh_sftp(&mut self, retry_failed: bool, cx: &mut Context<Self>) -> bool {
        if self.sftp.is_some() && !self.handle_stale() {
            return true;
        }
        if self.source.is_none() {
            return false;
        }
        let reconnect = self.sftp.is_some()
            || self.handle_stale()
            || (retry_failed && self.failed)
            || (!self.failed && self.connect_task.is_none() && self.current_handle().is_some());
        if reconnect {
            self.sftp = None;
            self.connect(cx);
        }
        false
    }

    /// Runs `op` with SFTP open on the tab's current connection: now, or as
    /// soon as it opens there again after a reconnection.
    fn when_fresh(&mut self, cx: &mut Context<Self>, op: impl FnOnce(&mut Self, &mut Context<Self>) + 'static) {
        if self.ensure_fresh_sftp(true, cx) {
            op(self, cx);
        } else if self.current_handle().is_some() {
            self.pending_ops.push(Box::new(op));
        } else if self.source.is_some() {
            self.error = Some(tr!("The SSH tab isn't connected. Reconnect it, then try again.").into());
            cx.notify();
        }
    }

    /// Open SFTP on the tab's connection, waiting for it to authenticate.
    fn connect(&mut self, cx: &mut Context<Self>) {
        if self.source.is_none() {
            return;
        }
        if let Some(handle) = self.current_handle() {
            self.open(handle, cx);
            return;
        }
        self.handle = None;
        self.connect_gen = self.connect_gen.wrapping_add(1);
        let epoch = self.connect_gen;
        self.status = Some(tr!("Waiting for the SSH tab to finish connecting…").into());
        self.failed = false;
        cx.notify();
        let task = cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor().timer(Duration::from_millis(250)).await;
                let Ok(handle) = this.update(cx, |p, _| {
                    if p.connect_gen != epoch {
                        None
                    } else {
                        Some(p.current_handle())
                    }
                }) else {
                    return;
                };
                let Some(handle) = handle else {
                    return;
                };
                if let Some(handle) = handle {
                    let _ = this.update(cx, |p, cx| {
                        if p.connect_gen == epoch {
                            p.open(handle, cx);
                        }
                    });
                    return;
                }
            }
        });
        self.connect_task = Some(task);
    }

    fn open(&mut self, handle: SshHandle, cx: &mut Context<Self>) {
        self.connect_gen = self.connect_gen.wrapping_add(1);
        let epoch = self.connect_gen;
        self.cd_gen = self.cd_gen.wrapping_add(1);
        self.cd_task = None;
        self.failed = false;
        self.loading = true;
        self.status = Some(tr!("Opening SFTP…").into());
        self.handle = Some(handle.clone());
        let task = cx.spawn(async move |this, cx| {
            let res = on_tokio(async move {
                let ch = handle.channel_open_session().await.map_err(|e| e.to_string())?;
                ch.request_subsystem(true, "sftp").await.map_err(|e| e.to_string())?;
                let sftp = SftpSession::new_with_config(ch.into_stream(), transfer_config())
                    .await
                    .map_err(|e| e.to_string())?;
                let home = sftp.canonicalize(".".to_string()).await.map_err(|e| e.to_string())?;
                Ok::<_, String>((Arc::new(sftp), home.to_string()))
            })
            .await;
            let _ = this.update(cx, |p, cx| {
                if p.connect_gen != epoch {
                    return;
                }
                match res {
                    Ok((sftp, home)) => {
                        p.sftp = Some(sftp);
                        p.status = None;
                        p.home = home.clone();
                        // Start in the profile's folder, else where the shell is.
                        let chosen = p.options().remote_dir.trim().to_string();
                        let start = if !p.cwd.is_empty() {
                            p.cwd.clone()
                        } else if chosen == "~" {
                            home
                        } else if let Some(r) = chosen.strip_prefix("~/") {
                            join_remote(&home, r)
                        } else if !chosen.is_empty() {
                            chosen
                        } else {
                            p.terminal_dir(cx).unwrap_or(home)
                        };
                        p.cd(start, cx);
                        for id in std::mem::take(&mut p.pending_resume) {
                            p.start_resume(id, cx);
                        }
                        for path in std::mem::take(&mut p.pending_overwrites) {
                            if let Some(i) = p.editing.iter().position(|e| e.local == path && !e.busy) {
                                p.upload_edit(i, true, cx);
                            }
                        }
                        for op in std::mem::take(&mut p.pending_ops) {
                            op(p, cx);
                        }
                        p.check_edits(cx);
                    }
                    Err(e) => {
                        p.loading = false;
                        let message = tr!("Couldn't open SFTP: {e}", e = e);
                        for id in std::mem::take(&mut p.pending_resume) {
                            if let Some(t) = p.transfers.iter_mut().find(|t| t.id == id && t.status.is_none()) {
                                t.queued = false;
                                t.status = Some(Err(message.clone()));
                            }
                        }
                        p.pending_overwrites.clear();
                        p.pending_ops.clear();
                        p.status = Some(message);
                        p.failed = true;
                        cx.notify();
                    }
                }
            });
        });
        self.connect_task = Some(task);
    }

    /// The shell's current directory (OSC 7, else the window title).
    fn terminal_dir(&self, cx: &App) -> Option<String> {
        let term = self.source.as_ref()?.terminal.upgrade()?;
        let v = term.read(cx);
        if let Some(d) = v
            .session()
            .reported_cwd
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
        {
            return Some(d);
        }
        dir_from_title(&v.title, &self.home)
    }

    /// After a reconnect, errors come from the old session: reopen on the new one.
    fn handle_error(&mut self, e: String, cx: &mut Context<Self>) {
        if self.handle_stale() {
            self.sftp = None;
            self.connect(cx);
        } else if self.cwd.is_empty() {
            // Nothing listed yet (e.g. the start folder is missing): say why in its place.
            self.status = Some(e);
            cx.notify();
        } else {
            self.error = Some(e);
            cx.notify();
        }
    }

    fn cd(&mut self, path: String, cx: &mut Context<Self>) {
        self.list_directory(path, Listing::Manual, cx);
    }

    fn list_directory(&mut self, path: String, listing: Listing, cx: &mut Context<Self>) {
        let Some(sftp) = self.sftp.clone() else { return };
        self.cd_gen = self.cd_gen.wrapping_add(1);
        let epoch = self.cd_gen;
        self.navigating = path != self.cwd;
        self.loading = true;
        cx.notify();
        let task = cx.spawn(async move |this, cx| {
            let p = path.clone();
            let res = on_tokio(async move {
                // Resolve symlinks and "..".
                let p = sftp.canonicalize(p).await.map_err(|e| e.to_string())?.to_string();
                let rd = sftp.read_dir(p.clone()).await.map_err(|e| e.to_string())?;
                let mut v: Vec<Entry> = rd
                    .map(|e| {
                        let m = e.metadata();
                        Entry {
                            name: e.file_name().to_string(),
                            is_dir: m.is_dir(),
                            is_link: m.is_symlink(),
                            size: m.len(),
                            mode: m.permissions,
                        }
                    })
                    .filter(|e| e.name != "." && e.name != "..")
                    .collect();
                v.sort_by_cached_key(|e| (!e.is_dir, e.name.to_lowercase()));
                Ok::<_, String>((p, v))
            })
            .await;
            let _ = this.update(cx, |p, cx| {
                if p.cd_gen != epoch {
                    return;
                }
                p.loading = false;
                p.navigating = false;
                let refresh_due = std::mem::take(&mut p.refresh_due);
                match res {
                    Ok((dir, entries)) => {
                        // A refresh keeps the picked rows while they are still there;
                        // another folder starts with none and without a filter.
                        let same = dir == p.cwd;
                        listing.reconcile(same, &entries, &mut p.selected, &mut p.error);
                        if same {
                            let listed = |n: &Option<String>| {
                                n.as_ref().filter(|n| entries.iter().any(|e| &e.name == *n)).cloned()
                            };
                            p.anchor = listed(&p.anchor);
                            p.cursor = listed(&p.cursor);
                        } else {
                            p.anchor = None;
                            p.cursor = None;
                            p.query.clear();
                            p.filter_open = false;
                            p.filter.update(cx, |i, cx| {
                                i.set_text("");
                                cx.notify();
                            });
                            p.scroll.scroll_to_item_strict(0, ScrollStrategy::Top);
                        }
                        p.cwd = dir.clone();
                        p.entries = entries;
                        p.update_rows();
                        p.status = None;
                        p.path_input.update(cx, |i, cx| {
                            i.set_text(dir);
                            cx.notify();
                        });
                    }
                    Err(e) => {
                        p.handle_error(format!("{path}: {e}"), cx);
                        if refresh_due {
                            p.refresh(cx);
                        }
                    }
                }
                cx.notify();
            });
        });
        self.cd_task = Some(task);
    }

    /// List the folder again, unless another one is on its way.
    fn refresh(&mut self, cx: &mut Context<Self>) {
        if self.loading && self.navigating {
            self.refresh_due = true;
            return;
        }
        let cwd = self.cwd.clone();
        if !cwd.is_empty() {
            self.list_directory(cwd, Listing::Automatic, cx);
        }
    }

    fn new_transfer(
        &mut self,
        name: String,
        remote: String,
        dir: Dir,
        total: u64,
        local: Option<PathBuf>,
    ) -> (usize, Cancel) {
        // Drop the oldest finished rows so a long session doesn't pile them up.
        let finished = self.transfers.iter().filter(|t| t.status.is_some()).count();
        let mut excess = finished.saturating_sub(MAX_FINISHED_TRANSFERS);
        let mut dropped = Vec::new();
        self.transfers.retain_mut(|t| {
            if excess > 0 && t.status.is_some() {
                excess -= 1;
                dropped.extend(t.partial.take());
                false
            } else {
                true
            }
        });
        for part in dropped {
            self.discard_partial(*part);
        }
        let id = self.next_transfer;
        self.next_transfer += 1;
        let cancel = Cancel::default();
        self.transfers.push(Transfer {
            id,
            cancel: cancel.clone(),
            name,
            remote,
            dir,
            done: 0,
            resumed_from: 0,
            total,
            status: None,
            retry: vec![],
            note: None,
            local,
            started: Instant::now(),
            queued: false,
            partial: None,
        });
        (id, cancel)
    }

    fn cancel_transfer(&mut self, id: usize, cx: &mut Context<Self>) {
        let Some(t) = self.transfers.iter_mut().find(|t| t.id == id && t.status.is_none()) else {
            return;
        };
        t.cancel.cancel();
        // A queued one never started: it ends now.
        if t.queued {
            t.queued = false;
            t.status = Some(Err(CANCELLED.into()));
            let part = t.partial.take();
            self.pending_resume.retain(|&p| p != id);
            if let Some(part) = part {
                self.discard_partial(*part);
            }
        }
        cx.notify();
    }

    fn download(&mut self, entry: &Entry, cx: &mut Context<Self>) {
        let (entry, remote) = (entry.clone(), join_remote(&self.cwd, &entry.name));
        self.when_fresh(cx, move |p, cx| p.start_download(&entry, remote, cx));
    }

    fn start_download(&mut self, entry: &Entry, remote: String, cx: &mut Context<Self>) {
        let Some(sftp) = self.sftp.clone() else { return };
        let Ok(safe_name) = validate_remote_name(&entry.name) else {
            self.error = Some(tr!("Invalid remote name: {}", entry.name));
            cx.notify();
            return;
        };
        self.error = None;
        let o = self.options();
        let chosen = o.local_dir.trim();
        let downloads = if chosen.is_empty() {
            dirs::download_dir()
        } else {
            Some(crate::ssh_config::expand_tilde(chosen))
        }
        .filter(|d| std::fs::create_dir_all(d).is_ok())
        .unwrap_or_else(|| {
            let d = std::env::temp_dir().join("cefiro-terminal-downloads");
            let _ = std::fs::create_dir_all(&d);
            d
        });
        let x = XferOpts::from(&o);
        // "Ask" keeps both copies; the other choices act on the same name.
        let reserved = Reserved::new(downloads.join(safe_name), x.on_exists == OnExists::Ask);
        let local = reserved.0.clone();
        let is_dir = entry.is_dir;
        let label = if is_dir {
            format!("{}/", entry.name)
        } else {
            entry.name.clone()
        };
        let (idx, cancel) = self.new_transfer(label, remote.clone(), Dir::Down, entry.size, Some(local.clone()));
        let tx = self.progress_tx.clone();
        let scope = self.transfer_scope();
        self.run_queued(idx, cancel.clone(), move |go| async move {
            let _reserved = reserved;
            if !go {
                return Err(CANCELLED.into());
            }
            let (t1, t2) = (tx.clone(), tx.clone());
            let total = |n| {
                let _ = t1.send(Progress::Total(idx, n));
            };
            let bytes = |n| {
                let _ = t2.send(Progress::Bytes(idx, n));
            };
            if is_dir {
                download_dir(&sftp, &remote, &local, &cancel, &x, total, bytes)
                    .await
                    .map(|d| {
                        let mut notes = Vec::new();
                        if d.symlinks > 0 {
                            notes.push(tr!("{} symbolic link(s) not downloaded", d.symlinks));
                        }
                        if d.skipped > 0 {
                            notes.push(tr!("{} file(s) skipped (already present or unsupported)", d.skipped));
                        }
                        if !notes.is_empty() {
                            let _ = tx.send(Progress::Note(idx, notes.join(" · ")));
                        }
                    })
            } else {
                match download_core(&sftp, remote, &local, &cancel, &x, None, bytes).await {
                    Ok(copied) => {
                        if !copied {
                            let _ = tx.send(Progress::Note(idx, tr!("Already existed; not downloaded").into()));
                        }
                        Ok(())
                    }
                    Err(Fail::Partial(m, mut part)) => {
                        part.scope = scope;
                        let _ = tx.send(Progress::Resumable(idx, part));
                        Err(m)
                    }
                    Err(f) => Err(f.message().to_owned()),
                }
            }
        });
        cx.notify();
    }

    fn upload(&mut self, paths: Vec<PathBuf>, approved: &[String], cx: &mut Context<Self>) {
        // No folder listed yet: there is nowhere to put them.
        if self.cwd.is_empty() {
            return;
        }
        let (approved, cwd) = (approved.to_vec(), self.cwd.clone());
        self.when_fresh(cx, move |p, cx| p.start_upload(paths, &approved, cwd, cx));
    }

    fn start_upload(&mut self, paths: Vec<PathBuf>, approved: &[String], cwd: String, cx: &mut Context<Self>) {
        let Some(sftp) = self.sftp.clone() else { return };
        self.error = None;
        for local in paths {
            let mut x = XferOpts::from(&self.options());
            let name = local
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            if x.on_exists == OnExists::Ask && approved.contains(&name) {
                x.on_exists = OnExists::Overwrite;
            }
            let is_dir = local.is_dir();
            if local.is_symlink() || (!is_dir && !local.is_file()) {
                self.error = Some(tr!(
                    "Cannot upload this path. Symbolic links are skipped. {}",
                    local.display()
                ));
                continue;
            }
            let total = if is_dir {
                0
            } else {
                std::fs::metadata(&local).map(|m| m.len()).unwrap_or(0)
            };
            let cwd = cwd.clone();
            let (idx, cancel) = self.new_transfer(
                if is_dir { format!("{name}/") } else { name.clone() },
                join_remote(&cwd, &name),
                Dir::Up,
                total,
                None,
            );
            let tx = self.progress_tx.clone();
            let sftp = sftp.clone();
            let scope = self.transfer_scope();
            self.run_queued(idx, cancel.clone(), move |go| async move {
                if !go {
                    return Err(CANCELLED.into());
                }
                let (t1, t2) = (tx.clone(), tx.clone());
                let total = |n| {
                    let _ = t1.send(Progress::Total(idx, n));
                };
                let bytes = |n| {
                    let _ = t2.send(Progress::Bytes(idx, n));
                };
                if is_dir {
                    upload_dir(&sftp, &local, &cwd, &cancel, &x, total, bytes)
                        .await
                        .and_then(|report| report.finish(idx, &tx))
                } else {
                    match upload_core(&sftp, &local, join_remote(&cwd, &name), &cancel, &x, None, bytes).await {
                        Ok(copied) => {
                            if !copied {
                                let _ = tx.send(Progress::Note(idx, tr!("Already existed; not uploaded").into()));
                            }
                            Ok(())
                        }
                        Err(Fail::Partial(m, mut part)) => {
                            part.scope = scope;
                            let _ = tx.send(Progress::Resumable(idx, part));
                            Err(m)
                        }
                        Err(f) => Err(f.message().to_owned()),
                    }
                }
            });
        }
        cx.notify();
    }

    fn retry_failed(&mut self, id: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(t) = self.transfers.iter().find(|t| t.id == id) else {
            return;
        };
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Retry {} failed uploads?", t.retry.len()),
            Some(tr!("If you continue, files with the same name will be overwritten.")),
            &[tr!("Retry"), tr!("Cancel")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let retry = move |p: &mut Self, cx: &mut Context<Self>| {
                let Some(sftp) = p.sftp.clone() else { return };
                let mut x = XferOpts::from(&p.options());
                if x.on_exists == OnExists::Ask {
                    x.on_exists = OnExists::Overwrite;
                }
                let Some(t) = p.transfers.iter_mut().find(|t| t.id == id && !t.retry.is_empty()) else {
                    return;
                };
                let jobs = std::mem::take(&mut t.retry);
                t.done = 0;
                t.resumed_from = 0;
                t.total = jobs
                    .iter()
                    .filter_map(|(path, _)| path.metadata().ok())
                    .map(|m| m.len())
                    .sum();
                t.status = None;
                t.started = Instant::now();
                t.cancel = Cancel::default();
                let cancel = t.cancel.clone();
                let tx = p.progress_tx.clone();
                p.run_queued(id, cancel.clone(), move |go| async move {
                    if !go {
                        return Err(CANCELLED.into());
                    }
                    upload_jobs(&sftp, jobs, &cancel, &x, |n| {
                        let _ = tx.send(Progress::Bytes(id, n));
                    })
                    .await
                    .and_then(|report| report.finish(id, &tx))
                });
                cx.notify();
            };
            let _ = this.update(cx, |p, cx| p.when_fresh(cx, retry));
        })
        .detach();
    }

    /// Upload after asking, when something with the same name is already there.
    fn confirm_upload(&mut self, paths: Vec<PathBuf>, window: &mut Window, cx: &mut Context<Self>) {
        if self.options().on_exists != OnExists::Ask {
            self.upload(paths, &[], cx);
            return;
        }
        let clashes: Vec<String> = paths
            .iter()
            .filter_map(|p| p.file_name().map(|n| n.to_string_lossy().to_string()))
            .filter(|n| self.entries.iter().any(|e| &e.name == n))
            .collect();
        if clashes.is_empty() {
            self.upload(paths, &[], cx);
            return;
        }
        let cwd = self.cwd.clone();
        let title = if clashes.len() == 1 {
            tr!("“{}” already exists on the server", clashes[0])
        } else {
            tr!("{} items already exist on the server", clashes.len())
        };
        let answer = window.prompt(
            PromptLevel::Warning,
            &title,
            Some(tr!("If you continue, files with the same name will be overwritten.")),
            &[tr!("Overwrite"), tr!("Cancel")],
            cx,
        );
        let task = cx.spawn(async move |this, cx| {
            if answer.await == Ok(0) {
                let _ = this.update(cx, |p, cx| {
                    if p.cwd == cwd {
                        p.upload(paths, &clashes, cx);
                    } else {
                        p.error = Some(tr!("Destination changed during the transfer.").into());
                        cx.notify();
                    }
                });
            }
        });
        // One-shot: runs to completion on its own (it only holds a weak panel).
        task.detach();
    }

    /// One picker for files and folders: `upload` handles each path by its kind.
    fn pick_upload(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: true,
            multiple: true,
            prompt: Some(tr!("Upload").into()),
        });
        let task = cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await {
                let _ = this.update_in(cx, |p, window, cx| p.confirm_upload(paths, window, cx));
            }
        });
        // One-shot: runs to completion on its own (it only holds a weak panel).
        task.detach();
    }

    /// Run a remote operation, then refresh (or show the error).
    fn remote_op<F, Fut>(&mut self, what: &'static str, f: F, cx: &mut Context<Self>)
    where
        F: FnOnce(Arc<SftpSession>) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
    {
        self.when_fresh(cx, move |p, cx| {
            let Some(sftp) = p.sftp.clone() else { return };
            p.error = None;
            cx.notify();
            let task = cx.spawn(async move |this, cx| {
                let res = on_tokio(f(sftp)).await;
                let _ = this.update(cx, |p, cx| match res {
                    Ok(()) => p.refresh(cx),
                    Err(e) => {
                        p.handle_error(format!("{what}: {e}"), cx);
                        cx.notify();
                    }
                });
            });
            // One-shot: runs to completion on its own (it only holds a weak panel).
            task.detach();
        });
    }

    fn mkdir(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let this = cx.entity().downgrade();
        let cwd = self.cwd.clone();
        window.defer(cx, move |window, cx| {
            prompt_text(window, cx, tr!("New folder"), "", tr!("Create"), move |name, _, cx| {
                let name = name.trim().to_string();
                if validate_remote_name(&name).is_err() {
                    return Err(tr!("Invalid name.").into());
                }
                let path = join_remote(&cwd, &name);
                let _ = this.update(cx, |p, cx| {
                    p.remote_op(
                        tr!("Couldn't create"),
                        move |s| async move { s.create_dir(path).await.map_err(|e| e.to_string()) },
                        cx,
                    )
                });
                Ok(())
            });
        });
    }

    fn rename(&mut self, entry: Entry, window: &mut Window, cx: &mut Context<Self>) {
        let this = cx.entity().downgrade();
        let cwd = self.cwd.clone();
        window.defer(cx, move |window, cx| {
            let old = entry.name.clone();
            let title = tr!("Rename “{old}”", old = old);
            prompt_text(window, cx, title, old.clone(), tr!("Rename"), move |name, _, cx| {
                let name = name.trim().to_string();
                if name.is_empty() {
                    return Err(tr!("Invalid name.").into());
                }
                // A path moves the file; a plain name renames it here.
                let to = if name.starts_with('/') {
                    name
                } else {
                    join_remote(&cwd, &name)
                };
                let from = join_remote(&cwd, &old);
                let _ = this.update(cx, |p, cx| {
                    p.remote_op(
                        tr!("Couldn't rename"),
                        move |s| async move { s.rename(from, to).await.map_err(|e| e.to_string()) },
                        cx,
                    )
                });
                Ok(())
            });
        });
    }

    fn chmod(&mut self, entry: Entry, window: &mut Window, cx: &mut Context<Self>) {
        let this = cx.entity().downgrade();
        let path = join_remote(&self.cwd, &entry.name);
        let mode = entry.mode.map(|m| m & 0o7777);
        let current = mode.map(|m| format!("{m:o}")).unwrap_or_else(|| "644".into());
        let shown = mode.map(|m| format!(" ({})", mode_string(m))).unwrap_or_default();
        window.defer(cx, move |window, cx| {
            let title = tr!("Permissions of “{}”{shown}", entry.name, shown = shown);
            prompt_text(window, cx, title, current, tr!("Apply"), move |text, _, cx| {
                let mode = u32::from_str_radix(text.trim(), 8)
                    .ok()
                    .filter(|m| *m <= 0o7777)
                    .ok_or_else(|| tr!("Enter the permissions in octal, e.g. 644 or 755.").to_string())?;
                let path = path.clone();
                let _ = this.update(cx, |p, cx| {
                    p.remote_op(
                        tr!("Couldn't change the permissions"),
                        move |s| async move {
                            let attrs = FileAttributes {
                                permissions: Some(mode),
                                ..FileAttributes::empty()
                            };
                            s.set_metadata(path, attrs).await.map_err(|e| e.to_string())
                        },
                        cx,
                    )
                });
                Ok(())
            });
        });
    }

    fn delete(&mut self, entry: Entry, window: &mut Window, cx: &mut Context<Self>) {
        let remote = join_remote(&self.cwd, &entry.name);
        let detail = if entry.is_dir {
            tr!("The folder and everything in it will be deleted on the server. This can't be undone.")
        } else {
            tr!("It will be deleted on the server and can't be undone.")
        };
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Delete “{}”?", entry.name),
            Some(detail),
            &[tr!("Delete"), tr!("Cancel")],
            cx,
        );
        let task = cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let is_dir = entry.is_dir;
            let _ = this.update(cx, |p, cx| {
                p.remote_op(
                    tr!("Couldn't delete"),
                    move |s| async move {
                        if is_dir {
                            remove_dir_all(&s, &remote).await
                        } else {
                            s.remove_file(remote).await.map_err(|e| e.to_string())
                        }
                    },
                    cx,
                )
            });
        });
        // One-shot: runs to completion on its own (it only holds a weak panel).
        task.detach();
    }

    /// Download to a private (0700/0600) cache folder and open with the default editor;
    /// saves are uploaded back by `check_edits` and cleaned up on stop/drop.
    fn edit(&mut self, entry: &Entry, cx: &mut Context<Self>) {
        let (entry, remote) = (entry.clone(), join_remote(&self.cwd, &entry.name));
        self.when_fresh(cx, move |p, cx| {
            if entry.is_link {
                p.edit_target(remote, cx);
            } else {
                p.start_edit(&entry, remote, cx);
            }
        });
    }

    /// Edit the file a symbolic link points at, where it is: the link stays.
    fn edit_target(&mut self, link: String, cx: &mut Context<Self>) {
        let Some(sftp) = self.sftp.clone() else { return };
        self.error = None;
        cx.spawn(async move |this, cx| {
            let res = on_tokio(async move {
                let path = sftp.canonicalize(link).await.map_err(|e| e.to_string())?.to_string();
                let a = sftp.metadata(path.clone()).await.map_err(|e| e.to_string())?;
                if a.permissions.is_some() && !a.is_regular() {
                    return Err(tr!("Choose a regular file to edit locally.").to_string());
                }
                let name = path.rsplit('/').next().unwrap_or_default().to_string();
                let entry = Entry {
                    name,
                    is_dir: false,
                    is_link: false,
                    size: a.len(),
                    mode: a.permissions,
                };
                Ok((entry, path))
            })
            .await;
            let _ = this.update(cx, |p, cx| match res {
                Ok((entry, path)) => p.start_edit(&entry, path, cx),
                Err(e) => p.handle_error(e, cx),
            });
        })
        .detach();
    }

    fn start_edit(&mut self, entry: &Entry, remote: String, cx: &mut Context<Self>) {
        let Some(sftp) = self.sftp.clone() else { return };
        let Ok(safe_name) = validate_remote_name(&entry.name) else {
            self.error = Some(tr!("Invalid remote name: {}", entry.name));
            cx.notify();
            return;
        };
        self.error = None;
        if let Some(e) = self
            .editing
            .iter()
            .find(|e| e.remote == remote && e.origin == Origin::Here)
        {
            open_in_editor(&e.local);
            return;
        }
        let Some(src) = &self.source else { return };
        let mut edit = match Editing::new(&src.scope, src.profile_id.as_deref(), &self.address, &remote, safe_name) {
            Ok(e) => e,
            Err(e) => {
                self.error = Some(e.to_string());
                cx.notify();
                return;
            }
        };
        let local = edit.local.clone();
        let (idx, cancel) = self.new_transfer(
            tr!("{safe_name} (edit)", safe_name = safe_name),
            remote.clone(),
            Dir::Down,
            entry.size,
            None,
        );
        let tx = self.progress_tx.clone();
        let (l, r) = (local.clone(), remote.clone());
        let task = cx.spawn(async move |this, cx| {
            let tx2 = tx.clone();
            let res = on_tokio(async move {
                let overwrite = XferOpts {
                    on_exists: OnExists::Overwrite,
                    private: true,
                    ..Default::default()
                };
                let stamp = remote_stamp(&sftp, &r).await?;
                download_file(&sftp, r.clone(), &l, &cancel, &overwrite, |n| {
                    let _ = tx2.send(Progress::Bytes(idx, n));
                })
                .await?;
                if stamp != remote_stamp(&sftp, &r).await? {
                    return Err(tr!("Remote file changed during download.").to_string());
                }
                // What a save checks is still on the server before replacing it.
                let digest = local_digest_hex(&l).await.map_err(|e| e.to_string())?;
                Ok((stamp, digest))
            })
            .await
            .and_then(|(stamp, digest)| edit.record(stamp, Some(digest), mtime(&local)));
            let ok = res.is_ok();
            let _ = tx.send(Progress::Finished(idx, res));
            if ok {
                let _ = this.update(cx, |p, cx| {
                    if !p.editing.iter().any(|e| e.remote == remote && e.origin == Origin::Here) {
                        p.editing.push(edit);
                        open_in_editor(&local);
                        cx.notify();
                    }
                });
            }
        });
        task.detach();
    }

    fn upload_edit(&mut self, i: usize, force: bool, cx: &mut Context<Self>) {
        let Some(e) = self.editing.get(i) else { return };
        // Edits from another route or a deleted connection are never sent from here.
        if e.busy || e.origin != Origin::Here {
            return;
        }
        let local = e.local.clone();
        if !self.ensure_fresh_sftp(force, cx) {
            if force && !self.pending_overwrites.contains(&local) {
                self.pending_overwrites.push(local);
            }
            cx.notify();
            return;
        }
        let Some(sftp) = self.sftp.clone() else { return };
        let Some(e) = self.editing.get_mut(i) else { return };
        let Some(modified) = mtime(&e.local) else { return };
        e.busy = true;
        e.paused = false;
        e.conflict = false;
        e.no_room = false;
        let in_place = e.in_place;
        let (local, remote, stamp, base) = (e.local.clone(), e.remote.clone(), e.stamp(), e.digest());
        let mut leftover = e.leftover();
        let name = local.file_name().unwrap_or_default().to_string_lossy();
        let total = local.metadata().map(|m| m.len()).unwrap_or_default();
        let (idx, cancel) = self.new_transfer(tr!("{name} (saved)", name = name), remote.clone(), Dir::Up, total, None);
        let tx = self.progress_tx.clone();
        cx.spawn(async move |this, cx| {
            let t = tx.clone();
            let path = local.clone();
            let (res, how, leftover) = on_tokio(async move {
                if let Some(part) = &leftover
                    && remove_remote_part(&sftp, part).await
                {
                    leftover = None;
                }
                let opts = XferOpts {
                    on_exists: OnExists::Overwrite,
                    expected: (!force).then_some(stamp),
                    expected_digest: base.filter(|_| !force),
                    in_place,
                    ..Default::default()
                };
                match upload_core_inner(&sftp, &path, remote.clone(), &cancel, &opts, None, |n| {
                    let _ = t.send(Progress::Bytes(idx, n));
                })
                .await
                {
                    Ok(Some(uploaded)) => (
                        remote_stamp(&sftp, &remote).await.map(|s| (s, uploaded)),
                        EditFail::Other,
                        leftover,
                    ),
                    Ok(None) => unreachable!("OnExists::Overwrite never skips"),
                    Err(fail) => {
                        if let Fail::Partial(_, p) = &fail
                            && !remove_remote_part(&sftp, &p.remote_part).await
                        {
                            leftover = Some(p.remote_part.clone());
                        }
                        let conflict = !force
                            && (matches!(fail, Fail::Changed(_))
                                || match sftp.symlink_metadata(remote.clone()).await {
                                    Ok(a) => (a.size, a.mtime) != stamp,
                                    Err(russh_sftp::client::error::Error::Status(s))
                                        if s.status_code == russh_sftp::protocol::StatusCode::NoSuchFile =>
                                    {
                                        true
                                    }
                                    Err(_) => false,
                                });
                        let how = if conflict {
                            EditFail::Conflict
                        } else if matches!(fail, Fail::NoRoom(_)) {
                            EditFail::NoRoom
                        } else if matches!(fail, Fail::Plain(_)) && mtime(&path).is_some_and(|t| t != modified) {
                            EditFail::SavedAgain
                        } else {
                            EditFail::Other
                        };
                        (Err(fail.message().to_owned()), how, leftover)
                    }
                }
            })
            .await;
            let _ = this.update(cx, |p, cx| {
                let failed_msg = if let Some(e) = p.editing.iter_mut().find(|e| e.local == local) {
                    e.busy = false;
                    e.set_leftover(leftover);
                    let result = res.and_then(|(s, uploaded)| {
                        e.record(s, Some(uploaded.digest), uploaded.modified.or(Some(modified)))
                    });
                    let mut err = result.as_ref().err().cloned();
                    // The save in between goes next, on its own.
                    let again = err.is_some() && how == EditFail::SavedAgain;
                    e.paused = err.is_some() && !again;
                    e.conflict = e.paused && how == EditFail::Conflict;
                    e.no_room = e.paused && how == EditFail::NoRoom;
                    if again {
                        err = None;
                        let _ = tx.send(Progress::Note(
                            idx,
                            tr!("Saved again meanwhile: the latest version is sent next").into(),
                        ));
                    }
                    let _ = tx.send(Progress::Finished(idx, if again { Ok(()) } else { result }));
                    err
                } else {
                    let result = res.map(|_| ());
                    let err = result.as_ref().err().cloned();
                    let _ = tx.send(Progress::Finished(idx, result));
                    err
                };
                if let Some(err) = failed_msg
                    && p.handle_stale()
                {
                    p.handle_error(err, cx);
                }
                cx.notify();
            });
        })
        .detach();
        cx.notify();
    }

    fn check_edits(&mut self, cx: &mut Context<Self>) {
        let ready: Vec<usize> = self
            .editing
            .iter()
            .enumerate()
            .filter_map(|(i, e)| (e.origin == Origin::Here && !e.busy && !e.paused && e.dirty()).then_some(i))
            .collect();
        if ready.is_empty() {
            return;
        }
        if !self.ensure_fresh_sftp(false, cx) {
            return;
        }
        for i in ready {
            self.upload_edit(i, false, cx);
        }
    }

    fn overwrite_edit(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(e) = self.editing.get(i).filter(|e| !e.busy) else {
            return;
        };
        let path = e.local.clone();
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Overwrite remote file “{}”?", e.remote),
            Some(tr!(
                "The remote file changed since you started editing. Overwriting will replace those changes."
            )),
            &[tr!("Overwrite remote"), tr!("Cancel")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |p, cx| {
                if let Some(i) = p.editing.iter().position(|e| e.local == path && !e.busy) {
                    p.upload_edit(i, true, cx);
                }
            });
        })
        .detach();
    }

    /// Offer to write an edit straight into its file, where the server lets
    /// no other be created next to it.
    fn write_edit_in_place(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(e) = self.editing.get(i).filter(|e| !e.busy) else {
            return;
        };
        let path = e.local.clone();
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Write straight into “{}”?", e.remote),
            Some(tr!(
                "The server doesn't let files be created in that folder, so the new version can't be swapped in one step. If the connection drops meanwhile, the file on the server is left incomplete; your copy stays on this Mac."
            )),
            &[tr!("Write in place"), tr!("Cancel")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |p, cx| {
                if let Some(i) = p.editing.iter().position(|e| e.local == path && !e.busy) {
                    let e = &mut p.editing[i];
                    // Kept for the next saves of this edit too.
                    e.in_place = true;
                    e.paused = false;
                    if p.ensure_fresh_sftp(true, cx) {
                        p.upload_edit(i, false, cx);
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn discard(&mut self, i: usize, window: &mut Window, cx: &mut Context<Self>) {
        let Some(e) = self.editing.get(i).filter(|e| !e.busy) else {
            return;
        };
        if !e.paused && !e.dirty() {
            self.editing.remove(i).discard();
            cx.notify();
            return;
        }
        let path = e.local.clone();
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Discard the local copy of “{}”?", e.remote),
            Some(tr!("Any changes that have not been uploaded will be lost.")),
            &[tr!("Discard"), tr!("Cancel")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |p, cx| {
                if let Some(i) = p.editing.iter().position(|e| e.local == path && !e.busy) {
                    let e = p.editing.remove(i);
                    if e.origin == Origin::Here
                        && let (Some(part), Some(sftp)) = (e.leftover(), p.sftp.clone())
                    {
                        runtime().spawn(async move { remove_remote_part(&sftp, &part).await });
                    }
                    e.discard();
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn open_entry(&mut self, entry: &Entry, cx: &mut Context<Self>) {
        // Symlinks are tried as folders; cd reports an error if they aren't.
        if entry.is_dir || entry.is_link {
            let path = join_remote(&self.cwd, &entry.name);
            self.cd(path, cx);
        }
    }

    fn copy_path(&mut self, entry: &Entry, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(join_remote(&self.cwd, &entry.name)));
        self.show_notice(tr!("Path copied"), cx);
    }

    /// A brief confirmation floating at the bottom of the panel.
    fn show_notice(&mut self, text: impl Into<SharedString>, cx: &mut Context<Self>) {
        let until = Instant::now() + NOTICE_TIME;
        self.notice = Some((until, text.into()));
        cx.notify();
        let task = cx.spawn(async move |this, cx| {
            cx.background_executor().timer(NOTICE_TIME).await;
            let _ = this.update(cx, |p, cx| {
                if p.notice.as_ref().is_some_and(|(u, _)| *u == until) {
                    p.notice = None;
                    cx.notify();
                }
            });
        });
        // One-shot: runs to completion on its own (it only holds a weak panel).
        task.detach();
    }

    /// List the entries that pass the hidden-files setting and the filter.
    fn update_rows(&mut self) {
        let rows = filter_rows(&self.entries, self.show_hidden, &self.query);
        self.rows = rows;
    }

    fn name_at(&self, row: usize) -> Option<String> {
        self.rows
            .get(row)
            .and_then(|&i| self.entries.get(i))
            .map(|e| e.name.clone())
    }

    fn row_of(&self, name: &str) -> Option<usize> {
        self.rows
            .iter()
            .position(|&i| self.entries.get(i).is_some_and(|e| e.name == name))
    }

    /// Where the arrow keys go on from, while it is listed.
    fn cursor_row(&self) -> Option<usize> {
        self.cursor.as_deref().and_then(|n| self.row_of(n))
    }

    /// Scroll the cursor row into view, else back to the top.
    fn reveal_cursor(&self) {
        match self.cursor_row() {
            Some(row) => self.scroll.scroll_to_item(row, ScrollStrategy::Center),
            None => self.scroll.scroll_to_item_strict(0, ScrollStrategy::Top),
        }
    }

    /// The picked rows that are listed, in list order: what actions act on.
    /// Rows the filter hides stay picked for when they show again.
    fn picked(&self) -> Vec<Entry> {
        self.rows
            .iter()
            .filter_map(|&i| self.entries.get(i))
            .filter(|e| self.selected.contains(&e.name))
            .cloned()
            .collect()
    }

    /// The menu of a row: for every picked row when it is one of several,
    /// else for it alone (picking it).
    fn menu_for(&mut self, entry: &Entry) -> Picked {
        if self.selected.contains(&entry.name) {
            let picked = self.picked();
            if picked.len() > 1 {
                return Picked::Many(picked);
            }
        }
        self.select_only(entry.name.clone());
        Picked::One(entry.clone())
    }

    fn select_only(&mut self, name: String) {
        self.selected.clear();
        self.selected.insert(name.clone());
        self.anchor = Some(name.clone());
        self.cursor = Some(name);
    }

    /// ⌘-click: add or take out one row.
    fn toggle_selected(&mut self, name: String) {
        if !self.selected.remove(&name) {
            self.selected.insert(name.clone());
        }
        self.anchor = Some(name.clone());
        self.cursor = Some(name);
    }

    /// ⇧-click and ⇧-arrows: the listed rows from the anchor to `name`; `add`
    /// (⌘⇧) keeps what was picked besides.
    fn select_range(&mut self, name: String, add: bool) {
        let to = self.row_of(&name);
        let anchor = self.anchor.as_deref().and_then(|a| self.row_of(a));
        // An anchor the filter hides starts over from this row.
        if anchor.is_none() {
            self.anchor = Some(name.clone());
        }
        if !add {
            self.selected.clear();
        }
        if let (Some(a), Some(b)) = (anchor.or(to), to) {
            for row in a.min(b)..=a.max(b) {
                if let Some(n) = self.name_at(row) {
                    self.selected.insert(n);
                }
            }
        }
        self.cursor = Some(name);
    }

    fn clear_selection(&mut self) -> bool {
        let had = !self.selected.is_empty();
        self.selected.clear();
        self.anchor = None;
        had
    }

    fn open_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.filter_open = true;
        self.filter.read(cx).focus(window);
        cx.notify();
    }

    /// Clear and close the filter, and give the keyboard back to the list.
    fn close_filter(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        self.filter_open = false;
        self.query.clear();
        self.filter.update(cx, |i, cx| {
            i.set_text("");
            cx.notify();
        });
        self.update_rows();
        self.reveal_cursor();
        window.focus(&self.focus);
        cx.notify();
    }

    /// Keys of the focused file list.
    fn on_list_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        let m = ev.keystroke.modifiers;
        let key = ev.keystroke.key.as_str();
        let bare = !m.platform && !m.control && !m.alt && !m.function;
        let slash = key == "/" || ev.keystroke.key_char.as_deref() == Some("/");
        match key {
            _ if slash && bare => self.open_filter(window, cx),
            "f" if m.platform && !m.shift && !m.control && !m.alt => self.open_filter(window, cx),
            "up" if m.platform && !m.shift => {
                if !self.cwd.is_empty() && self.cwd != "/" {
                    self.cd(parent_remote(&self.cwd), cx);
                }
            }
            "down" if m.platform && !m.shift => {
                if let [e] = self.picked().as_slice() {
                    self.open_entry(e, cx);
                }
            }
            "up" | "down" | "home" | "end" | "pageup" | "pagedown" if bare => {
                let n = self.rows.len();
                if n == 0 {
                    return;
                }
                let at = self.cursor_row();
                let next = match (key, at) {
                    ("home", _) => 0,
                    ("end", _) => n - 1,
                    ("down", None) | ("pagedown", None) => 0,
                    ("down", Some(r)) => (r + 1).min(n - 1),
                    ("pagedown", Some(r)) => (r + 10).min(n - 1),
                    ("pageup", Some(r)) => r.saturating_sub(10),
                    (_, None) => n - 1,
                    (_, Some(r)) => r.saturating_sub(1),
                };
                let Some(name) = self.name_at(next) else { return };
                if m.shift {
                    self.select_range(name, false);
                } else {
                    self.select_only(name);
                }
                self.reveal_cursor();
            }
            "a" if m.platform && !m.shift && !m.control && !m.alt => {
                let all: Vec<String> = self
                    .rows
                    .iter()
                    .filter_map(|&i| self.entries.get(i))
                    .map(|e| e.name.clone())
                    .collect();
                self.selected.extend(all);
            }
            "enter" if bare && !m.shift => match self.picked().as_slice() {
                [] => return,
                [e] if e.is_dir || e.is_link => {
                    let e = e.clone();
                    self.open_entry(&e, cx);
                }
                many => {
                    let many = many.to_vec();
                    for e in &many {
                        self.download(e, cx);
                    }
                }
            },
            "backspace" | "delete" if m.platform && !m.shift => {
                let picked = self.picked();
                match picked.len() {
                    0 => return,
                    1 => {
                        let e = picked.into_iter().next().expect("one row");
                        self.delete(e, window, cx);
                    }
                    _ => self.delete_many(picked, window, cx),
                }
            }
            "escape" if self.menu.is_some() => self.menu = None,
            "escape" if self.clear_selection() => {}
            "escape" if self.filter_open || !self.query.is_empty() => self.close_filter(window, cx),
            _ => return,
        }
        cx.stop_propagation();
        cx.notify();
    }

    /// Download each picked row (one transfer each, queued).
    fn download_many(&mut self, entries: Vec<Entry>, cx: &mut Context<Self>) {
        for e in &entries {
            self.download(e, cx);
        }
    }

    fn copy_paths(&mut self, entries: &[Entry], cx: &mut Context<Self>) {
        let paths: Vec<String> = entries.iter().map(|e| join_remote(&self.cwd, &e.name)).collect();
        cx.write_to_clipboard(ClipboardItem::new_string(paths.join("\n")));
        self.show_notice(tr!("{} paths copied", paths.len()), cx);
    }

    /// Delete the picked rows after one confirmation that names them, then
    /// say how each went.
    fn delete_many(&mut self, entries: Vec<Entry>, window: &mut Window, cx: &mut Context<Self>) {
        if entries.is_empty() || self.sftp.is_none() {
            return;
        }
        let n = entries.len();
        let folders = entries.iter().filter(|e| e.is_dir).count();
        let mut names: Vec<String> = entries.iter().take(5).map(|e| format!("• {}", e.name)).collect();
        if n > 5 {
            names.push(tr!("…and {} more", n - 5));
        }
        let warning = if folders > 0 {
            tr!("Folders are deleted with everything in them. This can't be undone.")
        } else {
            tr!("They will be deleted on the server and can't be undone.")
        };
        let detail = format!("{}\n\n{warning}", names.join("\n"));
        let confirm = tr!("Delete {} items", n);
        let answer = window.prompt(
            PromptLevel::Warning,
            &tr!("Delete {} items?", n),
            Some(detail.as_str()),
            &[confirm.as_str(), tr!("Cancel")],
            cx,
        );
        let cwd = self.cwd.clone();
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let Ok(Some(sftp)) = this.update(cx, |p, _| p.sftp.clone()) else {
                return;
            };
            let results = on_tokio(async move {
                let mut out = Vec::with_capacity(entries.len());
                for e in entries {
                    let remote = join_remote(&cwd, &e.name);
                    let r = if e.is_dir {
                        remove_dir_all(&sftp, &remote).await
                    } else {
                        sftp.remove_file(remote).await.map_err(|e| e.to_string())
                    };
                    out.push((e.name, r));
                }
                out
            })
            .await;
            let _ = this.update(cx, |p, cx| {
                for (name, r) in &results {
                    if r.is_ok() {
                        p.selected.remove(name);
                    }
                }
                p.error = delete_error(&results);
                if p.error.is_none() {
                    p.show_notice(tr!("Deleted {} items", results.len()), cx);
                }
                p.refresh(cx);
            });
        })
        .detach();
    }

    /// Host and route transfers run on: the tab's route and the host key the
    /// server proved itself with. A transfer resumes only on the same one.
    fn transfer_scope(&self) -> String {
        let route = self.source.as_ref().map(|s| s.scope.as_str()).unwrap_or_default();
        let key = self
            .handle
            .as_ref()
            .and_then(crate::ssh::host_key_of)
            .unwrap_or_default();
        format!("{route}#{key}")
    }

    /// Run a transfer when one of the panel's slots is free; its row says it
    /// is queued until then.
    fn run_queued<F, Fut>(&mut self, id: usize, cancel: Cancel, job: F)
    where
        F: FnOnce(bool) -> Fut + Send + 'static,
        Fut: std::future::Future<Output = Result<(), String>> + Send + 'static,
    {
        if let Some(t) = self.transfers.iter_mut().find(|t| t.id == id) {
            t.queued = true;
        }
        runtime().spawn(queued(self.slots.clone(), cancel, self.progress_tx.clone(), id, job));
    }

    /// Go on with a transfer that stopped part-way, from the bytes already
    /// copied once they check out. After a reconnect SFTP opens again first.
    fn resume_transfer(&mut self, id: usize, cx: &mut Context<Self>) {
        let now = self.current_handle();
        let Some(t) = self
            .transfers
            .iter_mut()
            .find(|t| t.id == id && t.status.is_some() && t.partial.is_some())
        else {
            return;
        };
        let Some(now) = now else {
            t.status = Some(Err(
                tr!("The SSH tab isn't connected. Reconnect it, then resume.").into()
            ));
            cx.notify();
            return;
        };
        t.status = None;
        t.queued = true;
        t.done = 0;
        t.resumed_from = t.partial.as_ref().map_or(0, |p| p.offset);
        t.note = None;
        t.cancel = Cancel::default();
        let same_handle = self.handle.as_ref().is_some_and(|h| Arc::ptr_eq(h, &now));
        if self.sftp.is_some() && same_handle {
            self.start_resume(id, cx);
        } else {
            // The tab reconnected: open SFTP on the new connection, then resume.
            self.pending_resume.push(id);
            if !self.loading || self.sftp.is_some() || !same_handle {
                self.sftp = None;
                self.connect(cx);
            }
        }
        cx.notify();
    }

    fn start_resume(&mut self, id: usize, cx: &mut Context<Self>) {
        let scope = self.transfer_scope();
        let Some(sftp) = self.sftp.clone() else { return };
        let Some(t) = self.transfers.iter_mut().find(|t| t.id == id && t.status.is_none()) else {
            return;
        };
        let Some(part) = t.partial.take() else { return };
        t.resumed_from = part.offset;
        if t.cancel.check().is_err() {
            t.partial = Some(part);
            t.queued = false;
            t.status = Some(Err(CANCELLED.into()));
            return;
        }
        if part.scope != scope {
            t.queued = false;
            t.status = Some(Err(tr!(
                "This transfer started on another connection or route. Discard it and start it again."
            )
            .into()));
            t.partial = Some(part);
            cx.notify();
            return;
        }
        let cancel = t.cancel.clone();
        let tx = self.progress_tx.clone();
        self.run_queued(id, cancel.clone(), move |go| async move {
            if !go {
                // Cancelled while it waited: what was copied goes too.
                remove_partial(Some(&sftp), &part).await;
                return Err(CANCELLED.into());
            }
            let bytes = |n| {
                let _ = tx.send(Progress::Bytes(id, n));
            };
            let r = if part.up {
                upload_core(
                    &sftp,
                    &part.local,
                    part.remote.clone(),
                    &cancel,
                    &part.opts,
                    Some(&part),
                    bytes,
                )
                .await
            } else {
                download_core(
                    &sftp,
                    part.remote.clone(),
                    &part.local,
                    &cancel,
                    &part.opts,
                    Some(&part),
                    bytes,
                )
                .await
            };
            match r {
                Ok(true) => Ok(()),
                Ok(false) => {
                    let _ = tx.send(Progress::Note(id, tr!("Already existed; not copied").into()));
                    Ok(())
                }
                Err(Fail::Partial(m, mut p)) => {
                    p.scope = part.scope.clone();
                    let _ = tx.send(Progress::Resumable(id, p));
                    Err(m)
                }
                // The part no longer checks out: it can't be resumed.
                Err(Fail::Changed(m)) => {
                    remove_partial(Some(&sftp), &part).await;
                    Err(m)
                }
                // Cancelled during startup or on a dead session: drop the partial copy.
                Err(Fail::Plain(m)) if m == CANCELLED => {
                    remove_partial(Some(&sftp), &part).await;
                    Err(m)
                }
                // It didn't get going (the connection dropped again): the part
                // is still there to try once more.
                Err(Fail::Plain(m) | Fail::NoRoom(m)) => {
                    if partial_exists(&sftp, &part).await {
                        let _ = tx.send(Progress::Resumable(id, part));
                    }
                    Err(m)
                }
            }
        });
        cx.notify();
    }

    /// Throw away what a stopped transfer left behind.
    fn discard_partial(&self, part: Partial) {
        if part.up {
            if let Some(sftp) = self.sftp.clone() {
                runtime().spawn(async move { remove_partial(Some(&sftp), &part).await });
            }
        } else {
            let _ = std::fs::remove_file(&part.local_part);
        }
    }

    fn discard_transfer(&mut self, id: usize, cx: &mut Context<Self>) {
        if let Some(t) = self.transfers.iter_mut().find(|t| t.id == id && t.status.is_some()) {
            if let Some(part) = t.partial.take() {
                self.discard_partial(*part);
            }
            cx.notify();
        }
    }

    /// Drop finished rows, and anything they left to resume.
    fn clear_transfers(&mut self, cx: &mut Context<Self>) {
        let (keep, gone): (Vec<_>, Vec<_>) = std::mem::take(&mut self.transfers)
            .into_iter()
            .partition(|t| t.status.is_none());
        self.transfers = keep;
        for part in gone.into_iter().filter_map(|t| t.partial) {
            self.discard_partial(*part);
        }
        cx.notify();
    }

    /// Active SFTP transfers or pending editor checkouts that closing the window would interrupt.
    pub(crate) fn busy_reasons(&self) -> Vec<String> {
        let mut out = Vec::new();
        let active_xfers = self.transfers.iter().filter(|t| t.status.is_none()).count();
        if active_xfers > 0 {
            out.push(tr!(
                "{n} active SFTP transfer(s) on “{host}”",
                n = active_xfers,
                host = self.label
            ));
        }
        let dirty_edits = self
            .editing
            .iter()
            .filter(|e| e.origin == Origin::Here && (e.busy || e.paused || e.dirty()))
            .count();
        if dirty_edits > 0 {
            out.push(tr!(
                "{n} unsaved SFTP file edit(s) on “{host}”",
                n = dirty_edits,
                host = self.label
            ));
        }
        out
    }

    fn render_menu(
        &self,
        picked: Picked,
        pos: Point<Pixels>,
        corner: Corner,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let weak = cx.entity().downgrade();
        let w = weak.clone();
        let on_close = Rc::new(move |_: &mut Window, cx: &mut App| {
            let _ = w.update(cx, |p, cx| {
                p.menu = None;
                cx.notify();
            });
        });
        let entry = match picked {
            Picked::One(e) => e,
            Picked::Many(entries) => {
                let n = entries.len();
                let many = |f: fn(&mut SftpPanel, Vec<Entry>, &mut Window, &mut Context<SftpPanel>)| {
                    let (w, v) = (weak.clone(), entries.clone());
                    move |window: &mut Window, cx: &mut App| {
                        let v = v.clone();
                        let _ = w.update(cx, |p, cx| f(p, v, window, cx));
                    }
                };
                let items = vec![
                    MenuEntry::label(tr!("{} items", n)),
                    MenuEntry::item(tr!("Download {} items", n), many(|p, v, _, cx| p.download_many(v, cx))),
                    MenuEntry::item(tr!("Copy paths"), many(|p, v, _, cx| p.copy_paths(&v, cx))),
                    MenuEntry::Separator,
                    MenuEntry::item(tr!("Delete {} items…", n), many(|p, v, w, cx| p.delete_many(v, w, cx))).danger(),
                ];
                return context_menu_at(window, pos, corner, items, on_close).into_any_element();
            }
        };
        let act = |f: fn(&mut SftpPanel, Entry, &mut Window, &mut Context<SftpPanel>)| {
            let (w, e) = (weak.clone(), entry.clone());
            move |window: &mut Window, cx: &mut App| {
                let e = e.clone();
                let _ = w.update(cx, |p, cx| f(p, e, window, cx));
            }
        };
        // Named at the top: from the selection footer it opens away from its row.
        let mut items = vec![MenuEntry::label(entry.name.clone())];
        if entry.is_dir {
            items.push(MenuEntry::item(tr!("Open"), act(|p, e, _, cx| p.open_entry(&e, cx))));
            items.push(MenuEntry::item(
                tr!("Download folder"),
                act(|p, e, _, cx| p.download(&e, cx)),
            ));
        } else {
            items.push(MenuEntry::item(tr!("Edit locally"), act(|p, e, _, cx| p.edit(&e, cx))));
            items.push(MenuEntry::item(tr!("Download"), act(|p, e, _, cx| p.download(&e, cx))));
        }
        items.extend([
            MenuEntry::Separator,
            MenuEntry::item(tr!("Rename…"), act(|p, e, w, cx| p.rename(e, w, cx))),
            MenuEntry::item(tr!("Permissions…"), act(|p, e, w, cx| p.chmod(e, w, cx))),
            MenuEntry::item(tr!("Copy path"), act(|p, e, _, cx| p.copy_path(&e, cx))),
            MenuEntry::Separator,
            MenuEntry::item(
                if entry.is_dir {
                    tr!("Delete folder…")
                } else {
                    tr!("Delete…")
                },
                act(|p, e, w, cx| p.delete(e, w, cx)),
            )
            .danger(),
        ]);
        context_menu_at(window, pos, corner, items, on_close).into_any_element()
    }

    /// "name · SFTP" and the close button, in every state so the panel can always be closed.
    fn render_title(&self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let title = if self.label.is_empty() {
            tr!("SFTP files").to_string()
        } else {
            format!("{} · SFTP", self.label)
        };
        div()
            .flex_none()
            .min_h(px(44.))
            .flex()
            .items_center()
            .gap(px(8.))
            .pl(px(14.))
            .pr(px(9.))
            .border_b_1()
            .border_color(hairline(t))
            .child(crate::ui::icon("folder", 15., accent_text(t)))
            .child(
                div()
                    .id("sftp-title")
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .text_size(px(13.))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(title)
                    .when(!self.address.is_empty(), |d| {
                        d.tooltip(crate::ui::tooltip(self.address.clone()))
                    }),
            )
            .child(
                crate::ui::icon_btn("sftp-close", "close", 26., false)
                    .tooltip(crate::ui::tooltip(tr!("Close files (⇧⌘F)")))
                    .on_click(cx.listener(|_, _, window, cx| {
                        // The panel only shows while open, so toggling closes it.
                        if let Some(Some(ws)) = window.root::<Workspace>() {
                            ws.update(cx, |ws, cx| ws.toggle_sftp(window, cx));
                        }
                    })),
            )
    }

    /// Parent folder, the editable path, home and the terminal's folder.
    fn render_path_row(&self, cx: &mut Context<Self>) -> Div {
        div()
            .flex_none()
            .flex()
            .items_center()
            .gap(px(4.))
            .px(px(10.))
            .pt(px(10.))
            .pb(px(6.))
            .child(
                crate::ui::icon_btn("parent", "arrow-left", 28., false)
                    .tooltip(crate::ui::tooltip(tr!("Parent folder")))
                    .on_click(cx.listener(|p, _, _, cx| {
                        let parent = parent_remote(&p.cwd);
                        p.cd(parent, cx)
                    })),
            )
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_family(mono_font())
                    .child(self.path_input.clone()),
            )
            .child(
                crate::ui::icon_btn("home", "home", 28., false)
                    .tooltip(crate::ui::tooltip(tr!("Home folder")))
                    .on_click(cx.listener(|p, _, _, cx| {
                        let h = p.home.clone();
                        p.cd(h, cx)
                    })),
            )
            .child(
                crate::ui::icon_btn("term-dir", "target", 28., false)
                    .tooltip(crate::ui::tooltip(tr!("Go to the terminal's folder")))
                    .on_click(cx.listener(|p, _, _, cx| match p.terminal_dir(cx) {
                        Some(d) => p.cd(d, cx),
                        None => {
                            p.error = Some(
                                tr!("The terminal's current folder is unknown (needs the title or OSC 7).").into(),
                            );
                            cx.notify();
                        }
                    })),
            )
    }

    /// Upload and New folder, then the view controls: hidden files and refresh.
    fn render_actions(&self, cx: &mut Context<Self>) -> Div {
        let hidden = self.show_hidden;
        let filtering = self.filter_open || !self.query.is_empty();
        div()
            .flex_none()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(6.))
            .px(px(10.))
            .pt(px(2.))
            .pb(px(10.))
            .border_b_1()
            .border_color(hairline(theme()))
            .child(
                crate::ui::btn_icon("upload", "upload", tr!("Upload"), ButtonKind::Secondary)
                    .tooltip(crate::ui::tooltip(tr!("Upload files or folders…")))
                    .on_click(cx.listener(|p, _, window, cx| p.pick_upload(window, cx))),
            )
            .child(
                crate::ui::btn_icon("new-folder", "folder-plus", tr!("New folder"), ButtonKind::Ghost)
                    .on_click(cx.listener(|p, _, window, cx| p.mkdir(window, cx))),
            )
            .child(
                div()
                    .ml_auto()
                    .flex()
                    .items_center()
                    .gap(px(2.))
                    .child(
                        crate::ui::toggle_btn("filter", "search", None, filtering)
                            .tooltip(crate::ui::tooltip(tr!("Filter this folder (/)")))
                            .on_click(cx.listener(|p, _, window, cx| {
                                if p.filter_open {
                                    p.close_filter(window, cx);
                                } else {
                                    p.open_filter(window, cx);
                                }
                            })),
                    )
                    .child(
                        crate::ui::toggle_btn("hidden", if hidden { "eye" } else { "eye-off" }, None, hidden)
                            .tooltip(crate::ui::tooltip(if hidden {
                                tr!("Hide hidden files")
                            } else {
                                tr!("Show hidden files")
                            }))
                            .on_click(cx.listener(|p, _, _, cx| {
                                p.show_hidden = !p.show_hidden;
                                p.update_rows();
                                p.reveal_cursor();
                                cx.notify();
                            })),
                    )
                    .child(
                        crate::ui::icon_btn("refresh", "refresh", 26., false)
                            .tooltip(crate::ui::tooltip(tr!("Refresh")))
                            .on_click(cx.listener(|p, _, _, cx| p.cd(p.cwd.clone(), cx))),
                    ),
            )
    }

    /// The filter field, how many rows it lets through and its close button.
    fn render_filter(&self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let listed = filter_rows(&self.entries, self.show_hidden, "").len();
        div()
            .flex_none()
            .flex()
            .items_center()
            .gap(px(6.))
            .px(px(10.))
            .py(px(6.))
            .border_b_1()
            .border_color(hairline(t))
            .child(div().flex_1().min_w_0().child(self.filter.clone()))
            .when(!self.query.is_empty(), |d| {
                d.child(
                    div()
                        .flex_none()
                        .text_size(px(11.))
                        .text_color(to_hsla(t.muted))
                        .child(tr!("{shown} of {all}", shown = self.rows.len(), all = listed)),
                )
            })
            .child(
                crate::ui::icon_btn("close-filter", "close", 22., false)
                    .tooltip(crate::ui::tooltip(tr!("Clear filter (Esc)")))
                    .on_click(cx.listener(|p, _, window, cx| p.close_filter(window, cx))),
            )
    }

    /// The folder's entries, or what stands in for them: progress, an error
    /// or an empty folder.
    fn render_list(&self, connected: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let mut list = div()
            .id("sftp-list")
            .flex()
            .flex_col()
            .flex_1()
            .min_h_0()
            .overflow_hidden()
            .py(px(6.))
            .gap(px(1.))
            // The current folder stays dimmed while another one loads (not on
            // a refresh, which runs after every upload and change).
            .when(self.loading && self.navigating && !self.entries.is_empty(), |d| {
                d.opacity(0.6)
            })
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_list_key))
            // A click on the empty part of the list drops the selection (rows
            // stop their clicks from getting here).
            .on_click(cx.listener(|p, _, window, cx| {
                window.focus(&p.focus);
                if p.clear_selection() {
                    cx.notify();
                }
            }));
        let shown = self.rows.len();
        if let Some(s) = &self.status {
            // With SFTP open, a status means the first folder couldn't be listed.
            if self.failed || connected {
                list = list.child(list_error(s.clone()).when(self.failed, |d| {
                    d.child(
                        crate::ui::btn_icon("retry", "refresh", tr!("Retry"), ButtonKind::Secondary)
                            .on_click(cx.listener(|p, _, _, cx| p.connect(cx))),
                    )
                }));
            } else {
                list = list.child(list_progress(s.clone()));
            }
        } else if self.loading && self.entries.is_empty() {
            list = list.child(list_progress(tr!("Loading…")));
        } else if connected && shown == 0 {
            list =
                list.child(
                    div()
                        .m(px(14.))
                        .p(px(20.))
                        .rounded(px(10.))
                        .border_1()
                        .border_color(hairline(t))
                        .flex()
                        .flex_col()
                        .items_center()
                        .gap(px(6.))
                        .child(crate::ui::icon("upload", 20., to_hsla(t.muted)))
                        .child(
                            div()
                                .text_size(px(12.5))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(to_hsla(t.muted))
                                .child(if self.entries.is_empty() {
                                    tr!("Empty folder")
                                } else if !self.query.is_empty() {
                                    tr!("Nothing matches the filter")
                                } else {
                                    tr!("Only hidden files")
                                }),
                        )
                        .child(div().text_size(px(11.5)).text_color(to_hsla(t.muted)).child(
                            if !self.query.is_empty() {
                                tr!("Press Esc to clear it")
                            } else {
                                tr!("Drag files or folders here to upload them")
                            },
                        )),
                );
        } else if shown > 0 {
            let panel = cx.entity();
            list = list.child(
                uniform_list(
                    SharedString::from(format!("sftp-rows-{}", self.cwd)),
                    shown,
                    move |range, _, cx| {
                        panel.update(cx, |p, cx| {
                            range
                                .filter_map(|row| {
                                    let i = *p.rows.get(row)?;
                                    Some(p.render_row(i, p.entries.get(i)?, cx))
                                })
                                .collect()
                        })
                    },
                )
                .track_scroll(self.scroll.clone())
                .size_full()
                .px(px(6.)),
            );
        }
        list
    }

    fn render_row(&self, i: usize, e: &Entry, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let accent = accent_text(t);
        let (entry, entry_menu, entry_ctx) = (e.clone(), e.clone(), e.clone());
        let is_selected = self.selected.contains(&e.name);
        let is_cursor = self.cursor.as_deref() == Some(e.name.as_str()) && self.selected.len() > 1;
        let (icon_name, icon_color) = if e.is_dir {
            ("folder", accent)
        } else if e.is_link {
            ("link", to_hsla(t.ansi[6]))
        } else {
            ("file", to_hsla(t.muted))
        };
        let trailing = if e.is_dir {
            crate::ui::icon("chevron-right", 12., to_hsla(t.muted)).into_any_element()
        } else {
            div()
                .flex_none()
                .text_size(px(11.))
                .text_color(to_hsla(t.muted))
                .child(human_size(e.size))
                .into_any_element()
        };
        div()
            .id(("entry", i))
            .group("row")
            .relative()
            .flex_none()
            .h(px(30.))
            .w_full()
            .px(px(9.))
            .rounded(px(6.))
            .cursor_pointer()
            .flex()
            .items_center()
            .gap(px(9.))
            .text_size(px(12.5))
            // Selected: an accent tint and a stripe, so it isn't told by color alone.
            .when(is_selected, |d| {
                d.bg(to_hsla(t.accent).opacity(0.14)).text_color(accent).child(
                    div()
                        .absolute()
                        .left_0()
                        .top(px(7.))
                        .bottom(px(7.))
                        .w(px(2.))
                        .rounded(px(1.))
                        .bg(to_hsla(t.accent)),
                )
            })
            .when(!is_selected, |d| d.hover(|d| d.bg(to_hsla(t.surface_hover))))
            // Where ⇧-arrows go on from, among several picked rows.
            .when(is_cursor, |d| {
                d.border_1().border_color(to_hsla(t.accent).opacity(0.45))
            })
            .child(crate::ui::icon(
                icon_name,
                15.,
                if is_selected { accent } else { icon_color },
            ))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .truncate()
                    .font_weight(if e.is_dir || is_selected {
                        FontWeight::MEDIUM
                    } else {
                        FontWeight::NORMAL
                    })
                    .child(e.name.clone()),
            )
            .child(trailing)
            .child(
                crate::ui::icon_btn(("more", i), "more", 22., false)
                    .invisible()
                    .group_hover("row", |s| s.visible())
                    .on_click(cx.listener(move |p, ev: &ClickEvent, _, cx| {
                        cx.stop_propagation();
                        p.menu = Some((p.menu_for(&entry_menu), ev.position(), Corner::TopLeft));
                        cx.notify();
                    })),
            )
            .on_mouse_down(
                MouseButton::Right,
                cx.listener(move |p, ev: &MouseDownEvent, window, cx| {
                    window.focus(&p.focus);
                    p.menu = Some((p.menu_for(&entry_ctx), ev.position, Corner::TopLeft));
                    cx.notify();
                }),
            )
            // Click picks one row, ⌘-click adds or takes out one, ⇧-click a
            // range; a double click opens (Finder style).
            .on_click(cx.listener(move |p, ev: &ClickEvent, window, cx| {
                // Not for the list, whose click clears the selection.
                cx.stop_propagation();
                window.focus(&p.focus);
                let m = ev.modifiers();
                if m.platform && !m.shift {
                    p.toggle_selected(entry.name.clone());
                } else if m.shift {
                    p.select_range(entry.name.clone(), m.platform);
                } else {
                    p.select_only(entry.name.clone());
                    if ev.click_count() >= 2 {
                        if entry.is_dir || entry.is_link {
                            p.open_entry(&entry, cx);
                        } else {
                            p.download(&entry, cx);
                        }
                    }
                }
                cx.notify();
            }))
    }

    /// The last operation that failed, pinned under the list until it is
    /// dismissed or the user reloads or changes folders.
    fn render_error(&self, message: String, cx: &mut Context<Self>) -> Div {
        // The bar keeps its block layout, so a long message wraps; the close
        // button sits in the right padding, where the text can't push it out.
        crate::ui::error_bar(message).relative().pl(px(12.)).pr(px(36.)).child(
            crate::ui::icon_btn("dismiss-error", "close", 18., false)
                .absolute()
                .top(px(8.))
                .right(px(10.))
                .tooltip(crate::ui::tooltip(tr!("Close")))
                .on_click(cx.listener(|p, _, _, cx| {
                    p.error = None;
                    cx.notify();
                })),
        )
    }

    /// Download, Copy path and ⋯ (every other action) for the picked rows,
    /// with how many there are when they are several.
    /// With nothing picked the row stays, dimmed and inert: were it to appear
    /// on the first click, the list would shrink under the pointer and a double
    /// click's second press would land on these buttons.
    fn render_selection(&self, picked: Vec<Entry>, cx: &mut Context<Self>) -> Div {
        let label = match picked.as_slice() {
            [e] if e.is_dir => tr!("Download folder").to_string(),
            [] | [_] => tr!("Download").to_string(),
            many => tr!("Download {} items", many.len()),
        };
        let download = crate::ui::btn_icon("sel-download", "download", label, ButtonKind::Secondary)
            .flex_1()
            .min_w_0();
        let copy = crate::ui::icon_btn("sel-copy", "clipboard", 29., false);
        let more = crate::ui::icon_btn("sel-more", "more", 29., false);
        let row = div()
            .flex_none()
            .flex()
            .items_center()
            .gap(px(6.))
            .px(px(10.))
            .py(px(9.))
            .border_t_1()
            .border_color(hairline(theme()));
        if picked.is_empty() {
            // A cover on top takes the pointer, so the dimmed buttons don't
            // light up on hover either.
            return row
                .relative()
                .children([download, copy, more].map(|b| b.opacity(0.55).cursor_default()))
                .child(div().absolute().inset_0().occlude());
        }
        let many = picked.len() > 1;
        let (download_rows, copy_rows) = (picked.clone(), picked.clone());
        let menu = if many {
            Picked::Many(picked)
        } else {
            Picked::One(picked.into_iter().next().expect("one row"))
        };
        // A second press (the end of a double click on a row) isn't meant for them.
        row.child(download.on_click(cx.listener(move |p, ev: &ClickEvent, _, cx| {
            if ev.click_count() > 1 {
                return;
            }
            p.download_many(download_rows.clone(), cx);
            p.clear_selection();
            cx.notify();
        })))
        .child(
            copy.tooltip(crate::ui::tooltip(if many {
                tr!("Copy paths")
            } else {
                tr!("Copy path")
            }))
            .on_click(cx.listener(move |p, ev: &ClickEvent, _, cx| {
                if ev.click_count() > 1 {
                    return;
                }
                match copy_rows.as_slice() {
                    [e] => p.copy_path(e, cx),
                    rows => p.copy_paths(rows, cx),
                }
            })),
        )
        .child(
            more.tooltip(crate::ui::tooltip(tr!("More actions")))
                .on_click(cx.listener(move |p, ev: &ClickEvent, _, cx| {
                    if ev.click_count() > 1 {
                        return;
                    }
                    // Opens upward, over the list.
                    p.menu = Some((menu.clone(), ev.position(), Corner::BottomRight));
                    cx.notify();
                })),
        )
    }

    /// Files open in a local editor; their saves are uploaded. A paused one,
    /// or one left from another route or a deleted connection, gets a second
    /// line with what can be done with it.
    fn render_editing(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let mut col = div()
            .flex_none()
            .flex()
            .flex_col()
            .gap(px(6.))
            .px(px(12.))
            .py(px(8.))
            .border_t_1()
            .border_color(hairline(t))
            .child(caption(tr!("EDITING LOCALLY")));
        let link = |id: (&'static str, usize), label: &str, color: Hsla| {
            div()
                .id(id)
                .flex_none()
                .cursor_pointer()
                .text_color(color)
                .hover(|d| d.underline())
                .child(label.to_string())
        };
        for (i, e) in self.editing.iter().enumerate() {
            let name = e
                .local
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_default();
            let local = e.local.clone();
            let reveal = local.clone();
            let here = e.origin == Origin::Here;
            let tag = match e.origin {
                Origin::OtherRoute => Some((tr!("Other route"), t.ansi[3])),
                Origin::Deleted => Some((tr!("Deleted connection"), t.ansi[3])),
                Origin::Here if e.paused && e.conflict && !e.busy => Some((tr!("Changed on the server"), t.ansi[1])),
                Origin::Here if e.paused && !e.busy => Some((tr!("Not sent"), t.ansi[3])),
                Origin::Here => None,
            };
            let host = if e.host().is_empty() {
                self.address.clone()
            } else {
                e.host().to_string()
            };
            let place = if host.is_empty() {
                e.remote.clone()
            } else {
                format!("{host}\n{}", e.remote)
            };
            let where_tip = match e.origin {
                Origin::Here => place,
                Origin::OtherRoute => format!(
                    "{place}\n{}",
                    tr!("Edited through another route. Its changes were never sent from here.")
                ),
                Origin::Deleted => format!(
                    "{place}\n{}",
                    tr!("Its connection was deleted before its changes were sent.")
                ),
            };
            // Only an active edit of this connection fits on one line.
            let two_lines = !here || e.paused;
            let head = div()
                .flex_none()
                .flex()
                .items_center()
                .gap(px(6.))
                .child(crate::ui::icon("edit", 12., to_hsla(t.muted)))
                .child(
                    div()
                        .id(("edit-open", i))
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .cursor_pointer()
                        .hover(|d| d.text_color(accent_text(theme())))
                        .tooltip(crate::ui::tooltip(where_tip))
                        .child(name)
                        .on_click(move |_, _, _| open_in_editor(&local)),
                )
                .when_some(tag, |d, (label, color)| {
                    d.child(
                        div()
                            .flex_none()
                            .px(px(6.))
                            .py(px(1.))
                            .rounded(px(4.))
                            .text_size(px(10.5))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(to_hsla(color))
                            .bg(to_hsla(color).opacity(0.12))
                            .child(label),
                    )
                });
            let discard_label = if e.paused || e.dirty() || !here {
                tr!("Discard")
            } else {
                tr!("Stop")
            };
            let discard = div()
                .id(("edit-stop", i))
                .flex_none()
                .px(px(7.))
                .py(px(2.))
                .rounded(px(5.))
                .cursor_pointer()
                .text_size(px(11.))
                .text_color(to_hsla(t.muted))
                .hover(|d| d.bg(to_hsla(t.surface_hover)).text_color(to_hsla(t.foreground)))
                .child(discard_label)
                .on_click(cx.listener(move |p, _, window, cx| p.discard(i, window, cx)));
            let reveal_link =
                link(("edit-show", i), tr!("Reveal"), accent_text(t)).on_click(move |_, _, cx| cx.reveal_path(&reveal));
            if !two_lines {
                col = col.child(
                    head.text_size(px(12.))
                        .child(reveal_link)
                        .when(!e.busy, |d| d.child(discard)),
                );
                continue;
            }
            let actions = div()
                .flex_none()
                .flex()
                .flex_wrap()
                .items_center()
                .gap_x(px(10.))
                .gap_y(px(2.))
                .pl(px(18.))
                .text_size(px(11.5))
                .child(reveal_link)
                .when(!e.busy, |d| {
                    d.child(
                        link(("edit-copy", i), tr!("Save a copy…"), accent_text(t))
                            .on_click(cx.listener(move |p, _, _, cx| p.save_edit_copy(i, cx))),
                    )
                })
                .when(!here && !e.busy, |d| {
                    d.child(
                        link(("edit-adopt", i), tr!("Use here"), accent_text(t))
                            .tooltip(crate::ui::tooltip(tr!(
                                "Send it with this connection. If the file on the server changed, you'll be asked first."
                            )))
                            .on_click(cx.listener(move |p, _, _, cx| p.adopt_edit(i, cx))),
                    )
                })
                .when(here && e.paused && e.conflict && !e.busy, |d| {
                    d.child(
                        link(("edit-overwrite", i), tr!("Overwrite remote"), to_hsla(t.ansi[3]))
                            .on_click(cx.listener(move |p, _, window, cx| p.overwrite_edit(i, window, cx))),
                    )
                })
                .when(here && e.paused && e.no_room && !e.busy, |d| {
                    d.child(
                        link(("edit-in-place", i), tr!("Write in place…"), to_hsla(t.ansi[3]))
                            .on_click(cx.listener(move |p, _, window, cx| p.write_edit_in_place(i, window, cx))),
                    )
                })
                .when(here && e.paused && !e.busy, |d| {
                    d.child(
                        link(("edit-retry", i), tr!("Retry"), accent_text(t)).on_click(cx.listener(
                            move |p, _, _, cx| {
                                let dirty = if let Some(e) = p.editing.get_mut(i) {
                                    e.paused = false;
                                    e.conflict = false;
                                    e.dirty()
                                } else {
                                    return;
                                };
                                if dirty && p.ensure_fresh_sftp(true, cx) {
                                    p.upload_edit(i, false, cx);
                                }
                                cx.notify();
                            },
                        )),
                    )
                })
                .when(!e.busy, |d| d.child(div().ml_auto().child(discard)));
            col = col.child(
                div()
                    .flex_none()
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .text_size(px(12.))
                    .child(head)
                    .child(actions),
            );
        }
        col.id("sftp-edits").max_h(px(170.)).overflow_y_scroll()
    }

    /// Recovery: copy an edit's local file to a place of the user's choosing.
    fn save_edit_copy(&mut self, i: usize, cx: &mut Context<Self>) {
        let Some(e) = self.editing.get(i) else { return };
        let from = e.local.clone();
        let name = from
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let dir = dirs::download_dir()
            .or_else(dirs::home_dir)
            .unwrap_or_else(std::env::temp_dir);
        let rx = cx.prompt_for_new_path(&dir, Some(&name));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(to))) = rx.await else { return };
            let res = cx
                .background_executor()
                .spawn(async move { save_copy(&from, &to) })
                .await;
            let _ = this.update(cx, |p, cx| match res {
                Ok(()) => p.show_notice(tr!("Copy saved"), cx),
                Err(e) => {
                    p.error = Some(tr!("Couldn't save the copy: {e}", e = e));
                    cx.notify();
                }
            });
        })
        .detach();
    }

    /// Take an edit from another route (or a deleted connection) into this
    /// one. It stays paused until Retry, which checks the server first.
    fn adopt_edit(&mut self, i: usize, cx: &mut Context<Self>) {
        let Some(src) = &self.source else { return };
        let (scope, profile) = (src.scope.clone(), src.profile_id.clone());
        let Some(remote) = self.editing.get(i).map(|e| e.remote.clone()) else {
            return;
        };
        if self
            .editing
            .iter()
            .any(|e| e.origin == Origin::Here && e.remote == remote)
        {
            self.error =
                Some(tr!("This file is already being edited here. Save a copy of the other one instead.").into());
            cx.notify();
            return;
        }
        let host = self.address.clone();
        let Some(e) = self.editing.get_mut(i) else { return };
        match e.adopt(&scope, profile.as_deref(), &host) {
            Ok(()) => self.show_notice(tr!("It will be sent with this connection when you retry"), cx),
            Err(err) => {
                self.error = Some(err);
                cx.notify();
            }
        }
    }

    /// Newest first: each with its progress, speed and time left, or how it
    /// ended; the header names the host they go to or come from.
    fn render_transfers(&self, cx: &mut Context<Self>) -> Stateful<Div> {
        let t = theme();
        let finished = self.transfers.iter().filter(|t| t.status.is_some()).count();
        let host = if self.address.is_empty() {
            self.label.clone()
        } else {
            self.address.clone()
        };
        let mut col = div()
            .id("transfers")
            .flex()
            .flex_col()
            .gap(px(10.))
            .p(px(12.))
            .max_h(px(200.))
            .overflow_y_scroll()
            .border_t_1()
            .border_color(hairline(t))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.))
                    .child(caption(tr!("TRANSFERS")))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .truncate()
                            .font_family(mono_font())
                            .text_size(px(11.))
                            .text_color(to_hsla(t.muted))
                            .when(!host.is_empty(), |d| d.child(format!("· {host}"))),
                    )
                    .when(finished > 0, |d| {
                        d.child(
                            div()
                                .id("clear-transfers")
                                .flex_none()
                                .px(px(6.))
                                .py(px(1.))
                                .rounded(px(4.))
                                .cursor_pointer()
                                .text_size(px(11.))
                                .text_color(accent_text(t))
                                .hover(|d| d.bg(to_hsla(t.surface_hover)))
                                .child(tr!("Clear"))
                                .on_click(cx.listener(|p, _, _, cx| p.clear_transfers(cx))),
                        )
                    }),
            );
        for tr in self.transfers.iter().rev() {
            let i = tr.id;
            let running = tr.status.is_none();
            let frac = if tr.total > 0 {
                (tr.done as f32 / tr.total as f32).min(1.0)
            } else if tr.status.is_some() {
                1.0
            } else {
                0.0
            };
            let (label, color) = match &tr.status {
                None if tr.queued => (tr!("Queued").to_string(), t.muted),
                None => (
                    progress_text(tr.done, tr.total, tr.resumed_from, tr.started.elapsed().as_secs_f32()),
                    t.accent,
                ),
                Some(Ok(())) => {
                    let done = if tr.dir == Dir::Down && tr.local.is_some() {
                        tr!("Show in Finder")
                    } else {
                        tr!("Done")
                    };
                    match &tr.note {
                        Some(note) => (format!("{done} · {note}"), t.ansi[3]),
                        None => (done.to_string(), t.ansi[2]),
                    }
                }
                Some(Err(e)) if e == CANCELLED => (tr!("Cancelled").to_string(), t.muted),
                Some(Err(e)) if tr.partial.is_some() => (
                    tr!(
                        "Stopped at {done} of {total}: {e}",
                        done = human_size(tr.partial.as_ref().map_or(0, |p| p.offset)),
                        total = human_size(tr.total),
                        e = e
                    ),
                    t.ansi[3],
                ),
                Some(Err(e)) => (tr!("Error: {e}", e = e), t.ansi[1]),
            };
            let resumable = !running && tr.partial.is_some();
            let reveal = tr
                .local
                .clone()
                .filter(|_| tr.dir == Dir::Down && matches!(tr.status, Some(Ok(()))));
            let is_link = reveal.is_some();
            let ink = if running { accent_text(t) } else { to_hsla(color) };
            // Where it goes or comes from: the host, then the path there.
            let location = if self.address.is_empty() {
                tr.remote.clone()
            } else {
                format!("{}\n{}", self.address, tr.remote)
            };
            col = col.child(
                div()
                    .id(("transfer", i))
                    .flex_none()
                    .flex()
                    .flex_col()
                    .gap(px(5.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.))
                            .child(crate::ui::icon(
                                if tr.dir == Dir::Up { "upload" } else { "download" },
                                14.,
                                ink,
                            ))
                            .child(
                                div()
                                    .id(("transfer-name", i))
                                    .flex_1()
                                    .min_w_0()
                                    .truncate()
                                    .text_size(px(12.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .tooltip(crate::ui::tooltip(location))
                                    .child(tr.name.clone()),
                            )
                            .when(running, |d| {
                                d.child(
                                    crate::ui::icon_btn(("cancel-transfer", i), "close", 20., false)
                                        .tooltip(crate::ui::tooltip(tr!("Cancel")))
                                        .on_click(cx.listener(move |p, _, _, cx| p.cancel_transfer(i, cx))),
                                )
                            }),
                    )
                    .child(crate::ui::progress_bar(frac, to_hsla(color)))
                    .child(
                        div()
                            .text_size(px(11.))
                            .when(running, |d| d.truncate().text_color(to_hsla(t.muted)))
                            .when(!running, |d| {
                                d.font_weight(FontWeight::MEDIUM)
                                    .text_color(if is_link { accent_text(t) } else { ink })
                            })
                            .when(is_link, |d| d.underline())
                            .child(label),
                    )
                    .when(!tr.retry.is_empty() && !running, |d| {
                        d.child(
                            crate::ui::btn(("retry-failed", i), tr!("Retry failed files"), ButtonKind::Secondary)
                                .on_click(cx.listener(move |p, _, w, cx| p.retry_failed(i, w, cx))),
                        )
                    })
                    // What it already copied is checked again before going on.
                    .when(resumable, |d| {
                        d.child(
                            div()
                                .flex()
                                .gap(px(6.))
                                .child(
                                    crate::ui::btn_icon(("resume", i), "refresh", tr!("Resume"), ButtonKind::Secondary)
                                        .tooltip(crate::ui::tooltip(tr!(
                                            "Goes on from what was already copied, once it checks out against the source"
                                        )))
                                        .on_click(cx.listener(move |p, _, _, cx| p.resume_transfer(i, cx))),
                                )
                                .child(
                                    crate::ui::btn(("discard-part", i), tr!("Discard"), ButtonKind::Ghost)
                                        .tooltip(crate::ui::tooltip(tr!("Delete the part already copied")))
                                        .on_click(cx.listener(move |p, _, _, cx| p.discard_transfer(i, cx))),
                                ),
                        )
                    })
                    .when_some(reveal, |d, path| {
                        d.cursor_pointer().on_click(move |_, _, cx| cx.reveal_path(&path))
                    }),
            );
        }
        col
    }
}

impl Drop for SftpPanel {
    /// Parts left to resume go with the panel, and the transfers under way
    /// stop: nobody would be left to show or resume them.
    fn drop(&mut self) {
        for t in self.transfers.iter().filter(|t| t.status.is_none()) {
            t.cancel.cancel();
        }
        for part in self.transfers.iter_mut().filter_map(|t| t.partial.take()) {
            if part.up {
                if let Some(sftp) = self.sftp.clone() {
                    runtime().spawn(async move { remove_partial(Some(&sftp), &part).await });
                }
            } else {
                let _ = std::fs::remove_file(&part.local_part);
            }
        }
    }
}

/// Small muted caption over a section of the panel.
fn caption(text: impl Into<SharedString>) -> Div {
    div()
        .flex_none()
        .text_size(px(11.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(to_hsla(theme().muted))
        .child(text.into())
}

/// Progress shown in place of the file list ("Opening SFTP…").
fn list_progress(text: impl Into<SharedString>) -> Div {
    div()
        .px(px(16.))
        .py(px(14.))
        .text_size(px(12.5))
        .text_color(to_hsla(theme().muted))
        .child(text.into())
}

/// Why nothing is listed, in place of the file list; the caller may add a
/// button under the message.
fn list_error(text: impl Into<SharedString>) -> Div {
    let t = theme();
    let red = to_hsla(t.ansi[1]);
    div()
        .mx(px(12.))
        .my(px(8.))
        .p(px(12.))
        .rounded(px(8.))
        .border_1()
        .border_color(red.opacity(0.3))
        .bg(red.opacity(0.08))
        .flex()
        .flex_col()
        .items_start()
        .gap(px(10.))
        .child(
            div()
                .flex()
                .items_start()
                .gap(px(8.))
                .child(crate::ui::icon("alert", 15., red))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .text_size(px(12.5))
                        .text_color(to_hsla(t.foreground))
                        .child(text.into()),
                ),
        )
}

impl Render for SftpPanel {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let connected = self.sftp.is_some();
        // A folder is listed, so there is somewhere to upload to.
        let listed = connected && !self.cwd.is_empty();

        let title = self.render_title(cx);
        let path_row = connected.then(|| self.render_path_row(cx));
        let actions = listed.then(|| self.render_actions(cx));
        let filter = (listed && (self.filter_open || !self.query.is_empty())).then(|| self.render_filter(cx));
        let list = self.render_list(connected, cx);
        let error = self.error.clone().map(|e| self.render_error(e, cx));
        // Always there once a folder is listed, so picking a row doesn't resize the list.
        let footer = listed.then(|| self.render_selection(self.picked(), cx));
        let editing = (!self.editing.is_empty()).then(|| self.render_editing(cx));
        let transfers = (!self.transfers.is_empty()).then(|| self.render_transfers(cx));
        let menu = self
            .menu
            .clone()
            .map(|(e, pos, corner)| self.render_menu(e, pos, corner, window, cx));
        let notice = self
            .notice
            .as_ref()
            .map(|(_, text)| crate::ui::notice_pill(text.clone()));

        div()
            .id("sftp-panel")
            .relative()
            .w(px(crate::settings::get().sftp_width))
            .flex_none()
            .h_full()
            .flex()
            .flex_col()
            .bg(crate::theme::chrome_bg(t))
            .border_l_1()
            .border_color(hairline(t))
            .on_drop(
                cx.listener(|p, paths: &ExternalPaths, window, cx| {
                    p.confirm_upload(paths.paths().to_vec(), window, cx)
                }),
            )
            .drag_over::<ExternalPaths>(|s, _, _, _| {
                let t = theme();
                s.bg(to_hsla(t.surface_hover)).border_color(to_hsla(t.accent))
            })
            .child(title)
            .children(path_row)
            .children(actions)
            .children(filter)
            .child(list)
            .children(error)
            .children(footer)
            .children(editing)
            .children(transfers)
            .children(menu)
            .children(notice)
    }
}

#[cfg(test)]
mod tests {
    use super::{dir_from_title, human_size, join_remote, mode_string, parent_remote};

    #[tokio::test]
    async fn new_uploads_keep_the_server_mode_and_growing_files_download() {
        use super::{OnExists, SftpSession, XferOpts, download_file, upload_file};
        use std::{fs, io::Write, os::fd::OwnedFd, os::unix::fs::PermissionsExt, os::unix::net::UnixStream};

        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-modes"));
        fs::create_dir(&root).unwrap();
        let (client, server) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let _child = tokio::process::Command::new("/usr/libexec/sftp-server")
            .args(["-u", "022"])
            .kill_on_drop(true)
            .current_dir(&root)
            .stdin(OwnedFd::from(server.try_clone().unwrap()))
            .stdout(OwnedFd::from(server))
            .spawn()
            .unwrap();
        let sftp = SftpSession::new(tokio::net::UnixStream::from_std(client).unwrap())
            .await
            .unwrap();
        let cancel = Default::default();
        let mut x = XferOpts {
            on_exists: OnExists::Overwrite,
            ..Default::default()
        };
        let local = root.join("page.html");
        fs::write(&local, b"hello").unwrap();
        fs::set_permissions(&local, fs::Permissions::from_mode(0o640)).unwrap();
        let mode = |name: &str| fs::metadata(root.join(name)).unwrap().permissions().mode() & 0o777;

        // A new file gets the server's default, or the local mode when asked.
        upload_file(&sftp, &local, "new.html".into(), &cancel, &x, |_| {})
            .await
            .unwrap();
        assert_eq!(mode("new.html"), 0o644);
        // Replacing keeps the mode of what was there.
        fs::set_permissions(root.join("new.html"), fs::Permissions::from_mode(0o604)).unwrap();
        upload_file(&sftp, &local, "new.html".into(), &cancel, &x, |_| {})
            .await
            .unwrap();
        assert_eq!(mode("new.html"), 0o604);
        x.preserve = true;
        upload_file(&sftp, &local, "kept.html".into(), &cancel, &x, |_| {})
            .await
            .unwrap();
        assert_eq!(mode("kept.html"), 0o640);
        x.preserve = false;

        // A log that grows meanwhile is copied; one cut short is an error.
        let log = root.join("log");
        let mut touched = false;
        fs::write(&log, vec![b'x'; 300_000]).unwrap();
        download_file(&sftp, "log".into(), &root.join("copy"), &cancel, &x, |_| {
            if !std::mem::replace(&mut touched, true) {
                let mut f = fs::OpenOptions::new().append(true).open(&log).unwrap();
                f.write_all(b"one more line").unwrap();
            }
        })
        .await
        .unwrap();
        assert!(fs::metadata(root.join("copy")).unwrap().len() >= 300_000);
        touched = false;
        fs::write(&log, vec![b'x'; 20_000_000]).unwrap();
        let cut = download_file(&sftp, "log".into(), &root.join("cut"), &cancel, &x, |_| {
            if !std::mem::replace(&mut touched, true) {
                fs::OpenOptions::new()
                    .write(true)
                    .open(&log)
                    .unwrap()
                    .set_len(10)
                    .unwrap();
            }
        })
        .await;
        assert!(cut.is_err() && !root.join("cut").exists());
        fs::remove_dir_all(root).unwrap();
    }

    /// Servers that never change a mode, and folders where nothing new can be
    /// created: the replaced file keeps its mode, and is only written in
    /// place when asked to.
    #[tokio::test]
    async fn replacing_files_on_strict_servers() {
        use super::{Fail, OnExists, SftpSession, XferOpts, upload_core, upload_file};
        use std::{fs, os::fd::OwnedFd, os::unix::fs::PermissionsExt, os::unix::net::UnixStream};

        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-strict"));
        fs::create_dir(&root).unwrap();
        let (client, server) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let _child = tokio::process::Command::new("/usr/libexec/sftp-server")
            .args(["-u", "022", "-P", "setstat,fsetstat"])
            .kill_on_drop(true)
            .current_dir(&root)
            .stdin(OwnedFd::from(server.try_clone().unwrap()))
            .stdout(OwnedFd::from(server))
            .spawn()
            .unwrap();
        let sftp = SftpSession::new(tokio::net::UnixStream::from_std(client).unwrap())
            .await
            .unwrap();
        let cancel = Default::default();
        let mut x = XferOpts {
            on_exists: OnExists::Overwrite,
            ..Default::default()
        };
        let local = root.join("page.html");
        fs::write(&local, b"new").unwrap();
        let mode = |name: &str, m: u32| fs::set_permissions(root.join(name), fs::Permissions::from_mode(m)).unwrap();
        for m in [0o644, 0o604, 0o600] {
            fs::write(root.join("served.html"), b"old").unwrap();
            mode("served.html", m);
            upload_file(&sftp, &local, "served.html".into(), &cancel, &x, |_| {})
                .await
                .unwrap();
            let now = fs::metadata(root.join("served.html")).unwrap();
            assert_eq!(now.permissions().mode() & 0o777, m);
            assert_eq!(fs::read(root.join("served.html")).unwrap(), b"new");
        }

        fs::create_dir(root.join("etc")).unwrap();
        fs::write(root.join("etc/app.conf"), b"a longer old one").unwrap();
        mode("etc", 0o555);
        let up = |x: XferOpts| {
            let (sftp, local, cancel) = (&sftp, &local, &cancel);
            async move { upload_core(sftp, local, "etc/app.conf".into(), cancel, &x, None, |_| {}).await }
        };
        assert!(matches!(up(x.clone()).await, Err(Fail::NoRoom(_))));
        assert_eq!(fs::read(root.join("etc/app.conf")).unwrap(), b"a longer old one");
        x.in_place = true;
        x.expected_digest = Some("not what is there".into());
        assert!(matches!(up(x.clone()).await, Err(Fail::Changed(_))));
        assert_eq!(fs::read(root.join("etc/app.conf")).unwrap(), b"a longer old one");
        x.expected_digest = None;
        assert!(up(x).await.unwrap());
        assert_eq!(fs::read(root.join("etc/app.conf")).unwrap(), b"new");
        mode("etc", 0o755);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn downloads_under_way_keep_their_names() {
        use super::Reserved;
        let p = std::env::temp_dir()
            .join(crate::profiles::new_id("same"))
            .with_extension("log");
        let a = Reserved::new(p.clone(), true);
        assert_eq!(a.0, p);
        let b = Reserved::new(p.clone(), true);
        assert!(b.0 != p && b.0.to_string_lossy().ends_with(" (1).log"), "{:?}", b.0);
        // Overwriting goes to the same file on purpose.
        assert_eq!(Reserved::new(p.clone(), false).0, p);
        assert_ne!(Reserved::new(p.clone(), true).0, p);
        drop(a);
        assert_eq!(Reserved::new(p.clone(), true).0, p);
    }

    /// The macOS OpenSSH subsystem speaks SFTP over stdio. No sshd, login,
    /// network listener, user configuration or Keychain access is needed.
    #[tokio::test]
    async fn openssh_directory_retry_and_overwrite() {
        use super::{OnExists, Progress, SftpSession, XferOpts, download_dir, upload_dir, upload_jobs};
        use std::{
            fs,
            os::fd::OwnedFd,
            os::unix::{fs::symlink, net::UnixStream},
        };
        use tokio::process::Command;

        let root = std::env::temp_dir().join(crate::profiles::new_id("openssh-test"));
        let src = root.join("tree");
        let dest = root.join("remote/tree");
        fs::create_dir_all(&src).unwrap();
        fs::create_dir_all(&dest).unwrap();
        fs::write(src.join("large"), vec![42u8; 500_000]).unwrap();
        fs::write(src.join("edit"), b"new").unwrap();
        fs::write(dest.join("edit"), b"original").unwrap();
        symlink(src.join("edit"), src.join("link")).unwrap();

        let (client, server) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let mut child = Command::new("/usr/libexec/sftp-server")
            .kill_on_drop(true)
            .current_dir(&root)
            .stdin(OwnedFd::from(server.try_clone().unwrap()))
            .stdout(OwnedFd::from(server))
            .spawn()
            .unwrap();
        let sftp = SftpSession::new(tokio::net::UnixStream::from_std(client).unwrap())
            .await
            .unwrap();
        let cancel = Default::default();
        let mut x = XferOpts {
            parallel: 2,
            ..Default::default()
        };
        let mut total = 0;
        let report = upload_dir(&sftp, &src, "remote", &cancel, &x, |n| total = n, |_| {})
            .await
            .unwrap();
        assert_eq!(total, 500_003);
        assert_eq!((report.copied, report.skipped, report.failed.len()), (1, 1, 1));
        assert_eq!(fs::read(dest.join("edit")).unwrap(), b"original");
        let (tx, rx) = flume::unbounded();
        assert!(report.finish(7, &tx).is_err());
        let Progress::Retry(7, jobs) = rx.try_recv().unwrap() else {
            panic!("missing retry")
        };
        assert_eq!(jobs, vec![(src.join("edit"), "remote/tree/edit".to_owned())]);
        x.on_exists = OnExists::Overwrite;
        let report = upload_jobs(&sftp, jobs, &cancel, &x, |_| {}).await.unwrap();
        assert_eq!((report.copied, report.failed.len()), (1, 0));
        assert_eq!(fs::read(dest.join("edit")).unwrap(), b"new");
        assert_eq!(fs::read_dir(&dest).unwrap().count(), 2);
        let back = root.join("back");
        symlink(&src, &back).unwrap();
        assert!(
            download_dir(&sftp, "remote/tree", &back, &cancel, &x, |_| {}, |_| {})
                .await
                .is_err()
        );
        fs::remove_file(&back).unwrap();
        download_dir(&sftp, "remote/tree", &back, &cancel, &x, |_| {}, |_| {})
            .await
            .unwrap();
        assert_eq!(fs::read(back.join("large")).unwrap(), vec![42u8; 500_000]);
        assert_eq!(fs::read(back.join("edit")).unwrap(), b"new");
        sftp.close().await.unwrap();
        drop(sftp);
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(5), child.wait())
                .await
                .unwrap()
                .unwrap()
                .success()
        );
        fs::remove_dir_all(&root).unwrap();
    }

    /// The macOS OpenSSH SFTP subsystem over a private socket, in `root`.
    pub(super) async fn local_sftp(root: &std::path::Path) -> (super::SftpSession, tokio::process::Child) {
        use std::{os::fd::OwnedFd, os::unix::net::UnixStream};
        let (client, server) = UnixStream::pair().unwrap();
        client.set_nonblocking(true).unwrap();
        let child = tokio::process::Command::new("/usr/libexec/sftp-server")
            .kill_on_drop(true)
            .current_dir(root)
            .stdin(OwnedFd::from(server.try_clone().unwrap()))
            .stdout(OwnedFd::from(server))
            .spawn()
            .unwrap();
        let sftp = super::SftpSession::new_with_config(
            tokio::net::UnixStream::from_std(client).unwrap(),
            super::transfer_config(),
        )
        .await
        .unwrap();
        (sftp, child)
    }

    /// More transfers than slots: at most `TRANSFER_SLOTS` run at once, each
    /// is reported started before it finishes, all arrive intact, and one
    /// cancelled while it waits never runs.
    #[tokio::test]
    async fn queued_transfers_run_a_few_at_a_time() {
        use super::{Cancel, OnExists, Progress, TRANSFER_SLOTS, XferOpts, queued, upload_file};
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-queue"));
        std::fs::create_dir_all(root.join("up")).unwrap();
        let (sftp, _child) = local_sftp(&root).await;
        let sftp = Arc::new(sftp);
        let slots = Arc::new(tokio::sync::Semaphore::new(TRANSFER_SLOTS));
        let (tx, rx) = flume::unbounded();
        let (running, peak) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        const N: usize = 24;
        let mut tasks = Vec::new();
        let mut cancels = Vec::new();
        for i in 0..N {
            let src = root.join(format!("f{i}.bin"));
            std::fs::write(&src, pattern(600_000 + i * 1000, i as u32)).unwrap();
            let cancel = Cancel::default();
            cancels.push(cancel.clone());
            let (sftp, running, peak) = (sftp.clone(), running.clone(), peak.clone());
            let dest = root.join(format!("up/f{i}.bin")).to_string_lossy().to_string();
            tasks.push(tokio::spawn(queued(
                slots.clone(),
                cancel.clone(),
                tx.clone(),
                i,
                move |go| async move {
                    if !go {
                        return Err(super::CANCELLED.into());
                    }
                    let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                    peak.fetch_max(now, Ordering::SeqCst);
                    let x = XferOpts {
                        on_exists: OnExists::Overwrite,
                        ..Default::default()
                    };
                    let r = upload_file(&sftp, &src, dest, &cancel, &x, |_| {}).await.map(|_| ());
                    running.fetch_sub(1, Ordering::SeqCst);
                    r
                },
            )));
        }
        // The last one is still waiting behind the others: cancel it there.
        cancels[N - 1].cancel();
        drop(tx);
        for t in tasks {
            t.await.unwrap();
        }
        let mut started = std::collections::HashSet::new();
        let mut finished = std::collections::HashMap::new();
        for msg in rx.drain() {
            match msg {
                Progress::Started(i) => {
                    assert!(!finished.contains_key(&i), "started after it finished");
                    started.insert(i);
                }
                Progress::Finished(i, r) => {
                    finished.insert(i, r);
                }
                _ => {}
            }
        }
        assert!(
            peak.load(Ordering::SeqCst) <= TRANSFER_SLOTS,
            "peak {}",
            peak.load(Ordering::SeqCst)
        );
        assert!(peak.load(Ordering::SeqCst) > 1, "they should overlap");
        assert_eq!(finished.len(), N);
        assert!(!started.contains(&(N - 1)));
        assert_eq!(finished[&(N - 1)], Err(super::CANCELLED.to_string()));
        assert!(!root.join(format!("up/f{}.bin", N - 1)).exists());
        for i in 0..N - 1 {
            assert_eq!(finished[&i], Ok(()), "transfer {i}");
            assert!(started.contains(&i));
            assert_eq!(
                std::fs::read(root.join(format!("up/f{i}.bin"))).unwrap(),
                std::fs::read(root.join(format!("f{i}.bin"))).unwrap()
            );
        }
        std::fs::remove_dir_all(&root).unwrap();
    }

    /// The filter keeps dotfiles out unless they are shown, and matches any
    /// part of the name regardless of case.
    #[test]
    fn filter_rows_follow_hidden_files_and_the_query() {
        use super::{Entry, filter_rows};
        let entry = |name: &str| Entry {
            name: name.into(),
            is_dir: false,
            is_link: false,
            size: 0,
            mode: None,
        };
        let entries: Vec<Entry> = [".bashrc", "Notes.md", "notes-old.txt", ".notes", "src"]
            .into_iter()
            .map(entry)
            .collect();
        assert_eq!(filter_rows(&entries, false, ""), vec![1, 2, 4]);
        assert_eq!(filter_rows(&entries, true, ""), vec![0, 1, 2, 3, 4]);
        assert_eq!(filter_rows(&entries, false, "notes"), vec![1, 2]);
        assert_eq!(filter_rows(&entries, true, "notes"), vec![1, 2, 3]);
        assert!(filter_rows(&entries, true, "zzz").is_empty());
    }

    fn pattern(n: usize, seed: u32) -> Vec<u8> {
        (0..n as u32)
            .map(|i| (i.wrapping_mul(2654435761).wrapping_add(seed) >> 13) as u8)
            .collect()
    }

    /// A download cut off by a dropped connection goes on from the bytes on
    /// disk once the server file, the partial copy and the destination check
    /// out, and ends with the same bytes as the source. Any of them changing
    /// refuses the resume and leaves what is there alone.
    #[tokio::test]
    async fn interrupted_download_resumes_from_a_verified_partial() {
        use super::{Fail, OnExists, XferOpts, download_core};
        use std::fs;
        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-resume-down"));
        fs::create_dir_all(root.join("dl")).unwrap();
        let data = pattern(20_000_000, 1);
        fs::write(root.join("big.bin"), &data).unwrap();
        let x = XferOpts {
            on_exists: OnExists::Ask,
            ..Default::default()
        };
        let dest = root.join("dl/big.bin");
        let cut = |sftp: super::SftpSession, mut child: tokio::process::Child| {
            let dest = dest.clone();
            let x = x.clone();
            async move {
                let mut got = 0u64;
                let r = download_core(&sftp, "big.bin".into(), &dest, &Default::default(), &x, None, |n| {
                    got += n;
                    if got > 5_000_000 {
                        let _ = child.start_kill();
                    }
                })
                .await;
                match r {
                    Err(Fail::Partial(_, p)) => *p,
                    other => panic!("not resumable: {other:?}"),
                }
            }
        };
        let (sftp, child) = local_sftp(&root).await;
        let part = cut(sftp, child).await;
        assert!(
            part.offset >= 5_000_000 && part.offset < data.len() as u64,
            "{}",
            part.offset
        );
        assert!(!dest.exists());
        assert_eq!(fs::read(&part.local_part).unwrap(), data[..part.offset as usize]);

        // A tampered partial copy is refused and kept as it is.
        let (sftp, _child) = local_sftp(&root).await;
        let mut bad = part.clone();
        bad.offset -= 1;
        let r = download_core(
            &sftp,
            "big.bin".into(),
            &dest,
            &Default::default(),
            &x,
            Some(&bad),
            |_| {},
        )
        .await;
        assert!(matches!(r, Err(Fail::Changed(_))), "{r:?}");
        assert!(part.local_part.exists() && !dest.exists());

        // A destination that appeared meanwhile is never replaced.
        fs::write(&dest, b"theirs").unwrap();
        let r = download_core(
            &sftp,
            "big.bin".into(),
            &dest,
            &Default::default(),
            &x,
            Some(&part),
            |_| {},
        )
        .await;
        assert!(matches!(r, Err(Fail::Changed(_))), "{r:?}");
        assert_eq!(fs::read(&dest).unwrap(), b"theirs");
        fs::remove_file(&dest).unwrap();

        // Same size and time on the server, other bytes: the sampled windows tell.
        let original_mtime = fs::metadata(root.join("big.bin")).unwrap().modified().unwrap();
        let mut other = data.clone();
        other[10] ^= 0xff;
        fs::write(root.join("big.bin"), &other).unwrap();
        fs::File::options()
            .write(true)
            .open(root.join("big.bin"))
            .unwrap()
            .set_modified(original_mtime)
            .unwrap();
        let r = download_core(
            &sftp,
            "big.bin".into(),
            &dest,
            &Default::default(),
            &x,
            Some(&part),
            |_| {},
        )
        .await;
        assert!(matches!(r, Err(Fail::Changed(_))), "{r:?}");
        fs::write(root.join("big.bin"), &data).unwrap();
        fs::File::options()
            .write(true)
            .open(root.join("big.bin"))
            .unwrap()
            .set_modified(original_mtime)
            .unwrap();

        // As it was: it goes on from the offset and ends with the source's bytes.
        let mut progress = 0u64;
        let r = download_core(
            &sftp,
            "big.bin".into(),
            &dest,
            &Default::default(),
            &x,
            Some(&part),
            |n| progress += n,
        )
        .await;
        assert!(matches!(r, Ok(true)), "{r:?}");
        assert_eq!(progress, data.len() as u64);
        assert_eq!(fs::read(&dest).unwrap(), data);
        assert!(!part.local_part.exists());
        fs::remove_dir_all(root).unwrap();
    }

    /// An upload cut off by a dropped connection keeps the temporary copy on
    /// the server up to the last bytes the server confirmed, and goes on from
    /// there after checking the local file (all bytes already sent), the
    /// destination and the copy. The existing destination is only replaced at
    /// the end, with exactly the source's bytes.
    #[tokio::test]
    async fn interrupted_upload_resumes_without_touching_the_destination() {
        use super::{Fail, OnExists, XferOpts, upload_core};
        use std::fs;
        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-resume-up"));
        fs::create_dir_all(root.join("srv")).unwrap();
        let data = pattern(30_000_000, 7);
        let local = root.join("upload.bin");
        fs::write(&local, &data).unwrap();
        fs::write(root.join("srv/upload.bin"), b"previous version").unwrap();
        let x = XferOpts {
            on_exists: OnExists::Overwrite,
            ..Default::default()
        };
        let (sftp, mut child) = local_sftp(&root).await;
        let mut sent = 0u64;
        let r = upload_core(
            &sftp,
            &local,
            "srv/upload.bin".into(),
            &Default::default(),
            &x,
            None,
            |n| {
                sent += n;
                if sent > 20_000_000 {
                    let _ = child.start_kill();
                }
            },
        )
        .await;
        let Err(Fail::Partial(_, part)) = r else {
            panic!("not resumable: {r:?}")
        };
        assert!(
            part.offset >= 8 * 1024 * 1024 && part.offset <= 20_000_000,
            "{}",
            part.offset
        );
        assert_eq!(fs::read(root.join("srv/upload.bin")).unwrap(), b"previous version");
        let remote_part = root.join(&part.remote_part);
        assert!(fs::metadata(&remote_part).unwrap().len() >= part.offset);
        // Asked over the dead session, the part isn't given up for lost.
        assert!(super::partial_exists(&sftp, &part).await);

        // The local file changed in the part already sent (same size and time): refused.
        let (sftp, _child) = local_sftp(&root).await;
        let mtime = fs::metadata(&local).unwrap().modified().unwrap();
        let mut edited = data.clone();
        edited[1234] ^= 1;
        fs::write(&local, &edited).unwrap();
        fs::File::options()
            .write(true)
            .open(&local)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        let r = upload_core(
            &sftp,
            &local,
            "srv/upload.bin".into(),
            &Default::default(),
            &x,
            Some(&part),
            |_| {},
        )
        .await;
        assert!(matches!(r, Err(Fail::Changed(_))), "{r:?}");
        fs::write(&local, &data).unwrap();
        fs::File::options()
            .write(true)
            .open(&local)
            .unwrap()
            .set_modified(mtime)
            .unwrap();

        // Resumed: the destination gets exactly the source, the copy is gone.
        let r = upload_core(
            &sftp,
            &local,
            "srv/upload.bin".into(),
            &Default::default(),
            &x,
            Some(&part),
            |_| {},
        )
        .await;
        assert!(matches!(r, Ok(true)), "{r:?}");
        assert_eq!(fs::read(root.join("srv/upload.bin")).unwrap(), data);
        assert!(!remote_part.exists());

        // Once replaced, the old partial no longer matches the destination.
        let r = upload_core(
            &sftp,
            &local,
            "srv/upload.bin".into(),
            &Default::default(),
            &x,
            Some(&part),
            |_| {},
        )
        .await;
        assert!(matches!(r, Err(Fail::Changed(_))), "{r:?}");
        fs::remove_dir_all(root).unwrap();
    }

    /// An edit's save checks the content before replacing: a same-size edit
    /// on the server within the same second is caught and the server's copy
    /// stays; without that change, the save goes through.
    #[tokio::test]
    async fn content_check_catches_same_size_edits_within_a_second() {
        use super::{Fail, OnExists, XferOpts, local_digest_hex, upload_core, upload_core_inner};
        use std::fs;
        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-content"));
        fs::create_dir_all(root.join("srv")).unwrap();
        fs::write(root.join("srv/conf"), b"port = 8080\n").unwrap();
        let base = local_digest_hex(&root.join("srv/conf")).await.unwrap();
        let (sftp, _child) = local_sftp(&root).await;
        let a = sftp.symlink_metadata("srv/conf".to_string()).await.unwrap();
        let local = root.join("mine");
        fs::write(&local, b"port = 9090\n").unwrap();
        let x = XferOpts {
            on_exists: OnExists::Overwrite,
            expected: Some((a.size, a.mtime)),
            expected_digest: Some(base.clone()),
            ..Default::default()
        };
        // Someone else saves the same number of bytes, keeping the time.
        let mtime = fs::metadata(root.join("srv/conf")).unwrap().modified().unwrap();
        fs::write(root.join("srv/conf"), b"port = 7070\n").unwrap();
        fs::File::options()
            .write(true)
            .open(root.join("srv/conf"))
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        let r = upload_core(&sftp, &local, "srv/conf".into(), &Default::default(), &x, None, |_| {}).await;
        assert!(matches!(r, Err(Fail::Changed(_))), "{r:?}");
        assert_eq!(fs::read(root.join("srv/conf")).unwrap(), b"port = 7070\n");
        assert_eq!(
            fs::read_dir(root.join("srv")).unwrap().count(),
            1,
            "no temporary copy left"
        );
        // Back to what the edit started from: saved.
        fs::write(root.join("srv/conf"), b"port = 8080\n").unwrap();
        fs::File::options()
            .write(true)
            .open(root.join("srv/conf"))
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        let r = upload_core_inner(&sftp, &local, "srv/conf".into(), &Default::default(), &x, None, |_| {}).await;
        let Ok(Some(uploaded)) = r else {
            panic!("expected uploaded result: {r:?}");
        };
        assert_eq!(uploaded.digest, local_digest_hex(&local).await.unwrap());
        assert_eq!(uploaded.modified, fs::metadata(&local).unwrap().modified().ok());
        assert_eq!(fs::read(root.join("srv/conf")).unwrap(), b"port = 9090\n");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn upload_scan_reports_missing_paths_and_skips_links() {
        use std::fs;
        use std::os::unix::fs::symlink;
        let root = std::env::temp_dir().join(crate::profiles::new_id("upload-test"));
        let cancel = Default::default();
        assert!(super::walk_local(&root, &cancel).is_err());
        fs::create_dir(&root).unwrap();
        fs::write(root.join("data"), b"abc").unwrap();
        symlink(&root, root.join("loop")).unwrap();
        symlink(root.join("missing"), root.join("dangling")).unwrap();
        let (dirs, files, skipped) = super::walk_local(&root, &cancel).unwrap();
        assert_eq!((dirs.len(), files.len(), skipped), (1, 1, 2));
        assert_eq!(files[0].1, "data");
        assert!(super::walk_local(&root.join("loop"), &cancel).is_err());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn remote_paths() {
        assert_eq!(join_remote("/home/u", "a.txt"), "/home/u/a.txt");
        assert_eq!(join_remote("/", "etc"), "/etc");
        assert_eq!(parent_remote("/home/u"), "/home");
        assert_eq!(parent_remote("/home"), "/");
        assert_eq!(parent_remote("/"), "/");
    }

    #[test]
    fn durations() {
        assert_eq!(super::human_duration(4.4), "4 s");
        assert_eq!(super::human_duration(125.0), "2 min 5 s");
        assert_eq!(super::human_duration(3840.0), "1 h 4 min");
    }

    #[test]
    fn sizes() {
        assert_eq!(human_size(512), "512 B");
        assert_eq!(human_size(1536), "1.5 KB");
    }

    #[test]
    fn transfer_progress() {
        use super::progress_text;
        assert_eq!(
            progress_text(512 * 1024, 1024 * 1024, 0, 2.0),
            "50% · 512.0 KB · 256.0 KB/s · 2 s left"
        );
        // A folder before its size is known: no percentage nor time left.
        assert_eq!(progress_text(1536, 0, 0, 0.5), "1.5 KB · 3.0 KB/s");
        // Done but not reported yet: no time left.
        assert_eq!(progress_text(2048, 2048, 0, 2.0), "100% · 2.0 KB · 1.0 KB/s");
        // Resumed transfer: displays total done and %, while rate/ETA exclude resumed_from.
        assert_eq!(
            progress_text(768 * 1024, 1024 * 1024, 512 * 1024, 2.0),
            "75% · 768.0 KB · 128.0 KB/s · 2 s left"
        );
        // Right after resuming before new bytes arrive: no inflated speed or ETA.
        assert_eq!(
            progress_text(512 * 1024, 1024 * 1024, 512 * 1024, 2.0),
            "50% · 512.0 KB · 0 B/s"
        );
    }

    #[test]
    fn modes() {
        assert_eq!(mode_string(0o755), "rwxr-xr-x");
        assert_eq!(mode_string(0o640), "rw-r-----");
    }

    #[test]
    fn title_dirs() {
        assert_eq!(
            dir_from_title("ana@web1: ~/src", "/home/ana").as_deref(),
            Some("/home/ana/src")
        );
        assert_eq!(dir_from_title("root@db:/var/log", "/root").as_deref(), Some("/var/log"));
        assert_eq!(dir_from_title("ana@web1: ~", "/home/ana").as_deref(), Some("/home/ana"));
        assert_eq!(dir_from_title("vim notas.txt", "/home/ana"), None);
    }

    #[test]
    fn existing_files() {
        use super::{OnExists, should_copy};
        // Nothing there: always copy.
        assert!(should_copy(OnExists::Skip, Some(5), None));
        assert!(should_copy(OnExists::Overwrite, Some(5), Some(Some(9))));
        assert!(!should_copy(OnExists::Skip, Some(5), Some(Some(1))));
        assert!(should_copy(OnExists::IfNewer, Some(9), Some(Some(5))));
        assert!(!should_copy(OnExists::IfNewer, Some(5), Some(Some(5))));
        // Unknown times: copy rather than lose a change.
        assert!(should_copy(OnExists::IfNewer, None, Some(Some(5))));
    }

    #[tokio::test]
    async fn resumed_download_preserves_same_second_local_edit() {
        use super::{Cancel, FileStamp, OnExists, Partial, XferOpts, download_core, local_digest};
        use std::{
            fs,
            time::{Duration, UNIX_EPOCH},
        };
        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-resume"));
        fs::create_dir_all(&root).unwrap();
        let dest = root.join("dest.bin");
        let remote = root.join("remote.bin");
        let temp = root.join("partial.bin");
        let set_dest = |data: &[u8], ms| {
            fs::write(&dest, data).unwrap();
            fs::File::options()
                .write(true)
                .open(&dest)
                .unwrap()
                .set_modified(UNIX_EPOCH + Duration::from_secs(1700000000) + Duration::from_millis(ms))
                .unwrap();
        };
        set_dest(b"old", 100);
        fs::write(&remote, b"published").unwrap();
        fs::write(&temp, b"pub").unwrap();
        let (sftp, _child) = local_sftp(&root).await;
        let x = XferOpts {
            on_exists: OnExists::Overwrite,
            ..Default::default()
        };
        let part = Partial {
            up: false,
            remote: "remote.bin".into(),
            local: dest.clone(),
            local_part: temp.clone(),
            remote_part: String::new(),
            offset: 3,
            digest: local_digest(&temp, None).await.unwrap().0,
            source: FileStamp::remote(&sftp.metadata("remote.bin").await.unwrap()),
            target: Some(FileStamp::local(&fs::metadata(&dest).unwrap())),
            opts: x.clone(),
            scope: String::new(),
        };
        set_dest(b"new", 800);
        let result = download_core(
            &sftp,
            "remote.bin".into(),
            &dest,
            &Cancel::default(),
            &x,
            Some(&part),
            |_| {},
        )
        .await;
        let final_data = fs::read_to_string(&dest).unwrap();
        fs::remove_dir_all(root).unwrap();
        assert_eq!(final_data, "new", "result {result:?}");
        assert!(matches!(result, Err(super::Fail::Changed(_))), "{result:?}");
    }
    #[test]
    fn automatic_listing_preserves_failed_deletions_until_manual_refresh() {
        use super::{Entry, Listing, delete_error};
        let mut selected = std::collections::HashSet::from(["removed".into(), "locked".into()]);
        let mut error = delete_error(&[
            ("removed".into(), Ok(())),
            ("locked".into(), Err("permission denied".into())),
        ]);
        let entries = [Entry {
            name: "locked".into(),
            is_dir: false,
            is_link: false,
            size: 12,
            mode: None,
        }];
        Listing::Automatic.reconcile(true, &entries, &mut selected, &mut error);
        assert_eq!(selected.len(), 1);
        assert!(selected.contains("locked"));
        let message = error.as_deref().unwrap();
        assert!(message.contains("locked: permission denied"));
        assert!(!message.contains("removed"));
        Listing::Manual.reconcile(true, &entries, &mut selected, &mut error);
        assert!(error.is_none());
        assert!(delete_error(&[("removed".into(), Ok(()))]).is_none());
    }
}
