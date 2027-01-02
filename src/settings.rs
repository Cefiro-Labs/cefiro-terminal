//! User settings (~/.config/cefiro-terminal/settings.toml), applied live.
//!
//! The file is the user's, and these rules keep it so:
//!
//! - A file that can't be used as it is (unreadable, not TOML, or with values
//!   of the wrong kind) is never written over before it is kept as
//!   `settings.toml.invalid`. The values that are understood are still used,
//!   and the Settings window says what happened ([`file_issue`]).
//! - The file is read at launch, and again before a save when someone else
//!   has changed it since (another copy of the app, an edit by hand): then
//!   only the settings changed here are written over what it says.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex, MutexGuard, RwLock};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum CursorKind {
    #[default]
    Block,
    Beam,
    Underline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum RightClick {
    /// Copies active selection or pastes when nothing is selected; ⇧/⌘ + right click opens the menu.
    #[default]
    #[serde(alias = "paste", alias = "copypaste")]
    CopyPaste,
    /// Plain right-click opens the context menu.
    Menu,
}

impl RightClick {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum FontWeightChoice {
    #[default]
    Regular,
    Medium,
}

impl FontWeightChoice {
    pub fn to_gpui(self) -> gpui::FontWeight {
        match self {
            FontWeightChoice::Regular => gpui::FontWeight::NORMAL,
            FontWeightChoice::Medium => gpui::FontWeight::MEDIUM,
        }
    }
}

/// True if Apple's system SF Mono font file exists on this Mac. Looked up
/// once: the file comes with macOS, on its read-only system volume, so it
/// can't appear or go away while the app runs.
pub fn has_sf_mono() -> bool {
    static FOUND: LazyLock<bool> = LazyLock::new(|| Path::new("/System/Library/Fonts/SFNSMono.ttf").exists());
    *FOUND
}

/// Map friendly display font names (like `"SF Mono"`) to their CoreText family name.
pub fn resolved_font_family(name: &str) -> String {
    if name.eq_ignore_ascii_case("SF Mono") {
        if has_sf_mono() {
            ".SF NS Mono".into()
        } else {
            "Menlo".into()
        }
    } else {
        name.to_string()
    }
}

fn default_true() -> bool {
    true
}

fn is_true(v: &bool) -> bool {
    *v
}

fn default_light_theme() -> String {
    "Paper".into()
}

fn is_default_light_theme(s: &String) -> bool {
    s == "Paper"
}

fn default_dark_theme() -> String {
    "Cefiro Terminal".into()
}

fn is_default_dark_theme(s: &String) -> bool {
    s == "Cefiro Terminal"
}

fn default_min_contrast() -> f32 {
    1.0
}

fn is_default_min_contrast(v: &f32) -> bool {
    (*v - 1.0).abs() < 0.01
}

fn default_notify_secs() -> u64 {
    10
}

fn is_default_notify_secs(v: &u64) -> bool {
    *v == 10
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub theme: String,
    /// Automatically switch between `dark_theme` and `light_theme` following macOS appearance.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub auto_theme: bool,
    #[serde(default = "default_light_theme", skip_serializing_if = "is_default_light_theme")]
    pub light_theme: String,
    #[serde(default = "default_dark_theme", skip_serializing_if = "is_default_dark_theme")]
    pub dark_theme: String,
    /// Minimum WCAG text contrast ratio (`1.0` = off, up to `21.0`).
    #[serde(default = "default_min_contrast", skip_serializing_if = "is_default_min_contrast")]
    pub minimum_contrast: f32,
    pub font_family: String,
    pub font_size: f32,
    pub line_height: f32,
    pub font_weight: FontWeightChoice,
    pub cursor: CursorKind,
    /// Window opacity, 0.5..=1.0 (below 1 the window background is blurred).
    pub opacity: f32,
    pub copy_on_select: bool,
    /// Hide the mouse pointer over the terminal while typing until the mouse moves.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub mouse_hide_while_typing: bool,
    /// Let programs in panes without focus write to the clipboard (OSC 52)
    /// without asking first. Read-only panes never can.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub clipboard_write_background: bool,
    #[serde(default, skip_serializing_if = "RightClick::is_default")]
    pub right_click: RightClick,
    pub restore_session: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub disable_history: bool,
    pub scrollback: usize,
    /// Default local shell path (empty = system login shell from $SHELL).
    pub default_shell: String,
    /// Automatically inject OSC 7 / OSC 133 hooks into local zsh, bash and fish shells.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub shell_integration: bool,
    /// Tell the shell of a machine behind a serial line the size of the pane
    /// (`serial_fit`): it types `stty` at an empty prompt.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub fit_serial: bool,
    /// Notify when a command in an unfocused pane finishes after at least this many seconds (`0` = off).
    #[serde(default = "default_notify_secs", skip_serializing_if = "is_default_notify_secs")]
    pub notify_command_secs: u64,
    /// Blend intensity when a gradient theme is active behind terminal text (0.05..=1.0).
    pub gradient_intensity: f32,
    /// Whether to apply each gradient theme's procedural texture effect.
    pub gradient_effect: bool,
    /// Gradient axis direction for gradient themes.
    pub gradient_direction: crate::gradients::Direction,
    /// Ask before closing a tab, window or the app while a connection or a
    /// program (other than the shell) is running in it.
    pub confirm_close: bool,
    /// Option sends Esc+key (Meta) instead of typing symbols like @ # |.
    pub option_as_meta: bool,
    /// Dim the panes without focus when a tab is split.
    pub dim_inactive_panes: bool,
    /// Width of the connections sidebar, in points.
    pub sidebar_width: f32,
    /// Width of the SFTP panel, in points.
    pub sftp_width: f32,
    /// Sidebar folders left collapsed.
    pub collapsed_folders: Vec<String>,
    /// CPUs of the gateway micro-VM.
    pub vm_cpus: usize,
    /// Memory of the gateway micro-VM, in MiB.
    pub vm_memory_mib: u64,
    /// Interface language code (`en`, `es`); empty means English.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub language: String,
    /// One-line rows in the sidebar tree; off shows the address under each name.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub sidebar_compact: bool,
    /// Status bar under the panes (focused pane's link, address, route…).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub show_status_bar: bool,
    /// Look for new versions on GitHub shortly after launch and every few
    /// hours (`updater`).
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub check_updates: bool,
    /// Download a new version in the background as soon as it is found, so
    /// installing it is just a restart.
    #[serde(default = "default_true", skip_serializing_if = "is_true")]
    pub download_updates: bool,
    /// Also offer prereleases (betas, release candidates).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub update_prereleases: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            theme: "Cefiro Terminal".into(),
            auto_theme: false,
            light_theme: default_light_theme(),
            dark_theme: default_dark_theme(),
            minimum_contrast: default_min_contrast(),
            font_family: if has_sf_mono() {
                "SF Mono".into()
            } else {
                "Menlo".into()
            },
            font_size: 13.5,
            line_height: 1.4,
            font_weight: FontWeightChoice::Regular,
            cursor: CursorKind::Block,
            opacity: 1.0,
            copy_on_select: false,
            mouse_hide_while_typing: false,
            clipboard_write_background: false,
            right_click: RightClick::CopyPaste,
            restore_session: true,
            disable_history: false,
            scrollback: 10_000,
            default_shell: String::new(),
            shell_integration: true,
            fit_serial: true,
            notify_command_secs: default_notify_secs(),
            gradient_intensity: 0.30,
            gradient_effect: true,
            gradient_direction: crate::gradients::Direction::Vertical,
            confirm_close: true,
            option_as_meta: false,
            dim_inactive_panes: true,
            sidebar_width: 248.0,
            sftp_width: 360.0,
            collapsed_folders: Vec::new(),
            vm_cpus: 2,
            vm_memory_mib: 512,
            language: String::new(),
            sidebar_compact: true,
            show_status_bar: true,
            check_updates: true,
            download_updates: true,
            update_prereleases: false,
        }
    }
}

/// Effective default local shell path: user preference if configured, otherwise `$SHELL`.
pub fn effective_default_shell() -> String {
    let custom = get().default_shell;
    let custom = custom.trim();
    if !custom.is_empty() {
        return crate::ssh_config::expand_tilde(custom).to_string_lossy().to_string();
    }
    system_shell()
}

/// System login shell from `$SHELL`, falling back to `/bin/zsh`.
pub fn system_shell() -> String {
    std::env::var("SHELL")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "/bin/zsh".into())
}

static GENERATION: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
static SYSTEM_DARK: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(true);

/// Bumped on every change, so views can re-apply cheaply.
pub fn generation() -> u64 {
    GENERATION.load(std::sync::atomic::Ordering::Relaxed)
}

/// Whether macOS is currently in dark appearance.
pub fn is_system_dark() -> bool {
    SYSTEM_DARK.load(std::sync::atomic::Ordering::Relaxed)
}

fn effective_theme_name(s: &Settings) -> &str {
    if s.auto_theme {
        if is_system_dark() {
            &s.dark_theme
        } else {
            &s.light_theme
        }
    } else {
        &s.theme
    }
}

/// Update the cached macOS appearance; returns `true` if the active theme changed.
pub fn set_system_dark(dark: bool) -> bool {
    let prev = SYSTEM_DARK.swap(dark, std::sync::atomic::Ordering::Relaxed);
    let s = get();
    if !s.auto_theme {
        return false;
    }
    let next = effective_theme_name(&s);
    if prev != dark || crate::theme::theme().name != next {
        crate::theme::set_theme(next);
        GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        true
    } else {
        false
    }
}

static SETTINGS: LazyLock<RwLock<Settings>> = LazyLock::new(|| RwLock::new(Settings::default()));

pub fn path() -> Option<PathBuf> {
    Some(crate::profiles::config_dir().join("settings.toml"))
}

/// Current settings (cheap clone).
pub fn get() -> Settings {
    SETTINGS.read().unwrap_or_else(|e| e.into_inner()).clone()
}

static SETTINGS_LOCK: LazyLock<Mutex<()>> = LazyLock::new(|| Mutex::new(()));

/// The file on disk was neither read nor copied: it is moved aside before
/// anything is written in its place ([`way_is_clear`]).
static UNREAD: AtomicBool = AtomicBool::new(false);
/// Moving that file aside failed, so the changes are not being saved.
static REFUSED: AtomicBool = AtomicBool::new(false);
static FILE_ISSUE: Mutex<Option<FileIssue>> = Mutex::new(None);

/// A `settings.toml` that could not be used as it was at launch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileIssue {
    /// The settings whose value was not understood: they use their defaults.
    /// Empty when nothing of the file could be used.
    pub ignored: Vec<String>,
    /// The file could be neither copied nor moved aside, so it is not written
    /// over: the changes made in this run are not saved.
    pub unsaved: bool,
}

/// What was wrong with `settings.toml` at launch, if anything, for the
/// Settings window to say.
pub fn file_issue() -> Option<FileIssue> {
    let mut issue = FILE_ISSUE.lock().unwrap_or_else(|e| e.into_inner()).clone()?;
    issue.unsaved = UNREAD.load(Ordering::Relaxed) && REFUSED.load(Ordering::Relaxed);
    Some(issue)
}

/// What a settings file gave.
#[derive(Debug, PartialEq)]
struct FileRead {
    /// Its settings, as far as they were understood. `None` when there is no
    /// file, or nothing of it could be used.
    settings: Option<Settings>,
    /// Why the file can't be used as it is, when it can't.
    problem: Option<String>,
    /// The settings left out because their value was not understood.
    ignored: Vec<String>,
}

fn read_file(file: &Path) -> FileRead {
    let read = |settings, problem| FileRead {
        settings,
        problem,
        ignored: Vec::new(),
    };
    let bytes = match std::fs::read(file) {
        Ok(bytes) => bytes,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return read(None, None),
        Err(e) => return read(None, Some(e.to_string())),
    };
    let Ok(text) = String::from_utf8(bytes) else {
        return read(None, Some("it is not UTF-8 text".into()));
    };
    let why = match toml::from_str(&text) {
        Ok(settings) => return read(Some(settings), None),
        Err(e) => e.to_string(),
    };
    match toml::from_str(&text).ok().and_then(salvage) {
        Some((settings, ignored)) if ignored.is_empty() => read(Some(settings), None),
        Some((settings, ignored)) => FileRead {
            settings: Some(settings),
            problem: Some(why),
            ignored,
        },
        None => read(None, Some(why)),
    }
}

/// The settings of a file in which some values are not of the kind expected
/// (an edit by hand, a value written by a newer version): each of those is
/// left at its default and named, so that it doesn't cost all the others.
fn salvage(mut table: toml::Table) -> Option<(Settings, Vec<String>)> {
    let mut ignored = Vec::new();
    table.retain(|key, value| {
        let alone: toml::Table = [(key.to_string(), value.clone())].into_iter().collect();
        let understood = alone.try_into::<Settings>().is_ok();
        if !understood {
            ignored.push(key.to_string());
        }
        understood
    });
    ignored.sort();
    Some((table.try_into().ok()?, ignored))
}

/// Where a settings file that could not be used as it was is kept.
fn invalid_path(file: &Path) -> PathBuf {
    let mut p = file.as_os_str().to_owned();
    p.push(".invalid");
    p.into()
}

/// Copy a file to `<file>.invalid`, as it is.
fn copy_aside(file: &Path) -> bool {
    std::fs::copy(file, invalid_path(file)).is_ok()
}

/// Keep a file that can't be used as it is (`why`) before the next change
/// writes it again, so that an edit by hand is not lost: a copy now or, if
/// that can't be made, the file itself moved aside before the first save.
fn keep_invalid(file: &Path, ignored: &[String], why: &str) {
    let keep = invalid_path(file);
    let kept = copy_aside(file);
    UNREAD.store(!kept, Ordering::Relaxed);
    if ignored.is_empty() {
        eprintln!("cefiro-terminal: could not read {} ({why})", file.display());
    } else {
        eprintln!(
            "cefiro-terminal: {}: values not understood, their defaults are used: {} ({why})",
            file.display(),
            ignored.join(", ")
        );
    }
    if kept {
        eprintln!("cefiro-terminal: kept at {}", keep.display());
    } else {
        eprintln!(
            "cefiro-terminal: it moves to {} before settings are saved",
            keep.display()
        );
    }
}

/// Move a file that could not be read to `<file>.invalid`. `true` when it is
/// no longer in the way of a save.
fn move_aside(file: &Path) -> bool {
    match std::fs::rename(file, invalid_path(file)) {
        Ok(()) => true,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(e) => {
            eprintln!(
                "cefiro-terminal: could not move {} aside ({e}); settings are not saved",
                file.display()
            );
            false
        }
    }
}

/// Whether the file may be written now. One that was neither read nor copied
/// is moved aside first, and while that fails nothing is written in its place.
fn way_is_clear() -> bool {
    if !UNREAD.load(Ordering::Relaxed) {
        return true;
    }
    let clear = path().is_some_and(|p| move_aside(&p));
    UNREAD.store(!clear, Ordering::Relaxed);
    REFUSED.store(!clear, Ordering::Relaxed);
    clear
}

/// What tells one version of a file from another: a save replaces the inode,
/// and an edit in place changes the size or the times. `None` with no file.
type FileStamp = Option<(u64, u64, u64, i64, i64, i64, i64)>;

fn stamp(file: &Path) -> FileStamp {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(file).ok()?;
    Some((
        m.dev(),
        m.ino(),
        m.len(),
        m.mtime(),
        m.mtime_nsec(),
        m.ctime(),
        m.ctime_nsec(),
    ))
}

/// The settings file as this process last read or wrote it.
#[derive(Clone)]
struct Seen {
    file: PathBuf,
    stamp: FileStamp,
    /// What it says.
    settings: Settings,
}

/// What this process knows of the file on disk, to notice a change made by
/// someone else.
struct Disk {
    seen: Option<Seen>,
    /// Saves handed to the writer and not on disk yet: until they are, the
    /// file is about to change by our own hand.
    pending: usize,
}

static DISK: Mutex<Disk> = Mutex::new(Disk { seen: None, pending: 0 });

fn disk() -> MutexGuard<'static, Disk> {
    DISK.lock().unwrap_or_else(|e| e.into_inner())
}

pub fn load() {
    let Some(file) = path() else {
        return apply(Settings::default());
    };
    // Stamped first: a change made while it is read is then seen as one.
    let stamp = stamp(&file);
    let read = read_file(&file);
    if let Some(why) = &read.problem {
        keep_invalid(&file, &read.ignored, why);
        *FILE_ISSUE.lock().unwrap_or_else(|e| e.into_inner()) = Some(FileIssue {
            ignored: read.ignored,
            unsaved: false,
        });
    }
    let settings = sanitize(read.settings.unwrap_or_default());
    disk().seen = Some(Seen {
        file,
        stamp,
        settings: settings.clone(),
    });
    apply(settings);
}

/// If someone else has changed the file since this process last read or wrote
/// it: what it said then and what it says now.
fn changed_outside() -> Option<(Settings, Settings)> {
    let mut disk = disk();
    if disk.pending > 0 {
        return None;
    }
    let seen = disk.seen.as_mut()?;
    let now = stamp(&seen.file);
    if now == seen.stamp {
        return None;
    }
    seen.stamp = now;
    let read = read_file(&seen.file);
    if let Some(why) = &read.problem {
        // Not understood, so nothing is taken from it: this save replaces
        // it, and it is kept as it was.
        keep_invalid(&seen.file, &read.ignored, why);
        return None;
    }
    let theirs = sanitize(read.settings?);
    UNREAD.store(false, Ordering::Relaxed);
    *FILE_ISSUE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    let before = std::mem::replace(&mut seen.settings, theirs.clone());
    Some((before, theirs))
}

/// What to save when the file changed on disk after this process last read or
/// wrote it (`before`): the settings changed here since then keep their value
/// (`ours`), and every other one takes what the file says now (`theirs`). So
/// two copies of the app, or the app and an edit by hand, don't undo each
/// other's changes.
fn merge(before: &Settings, ours: &Settings, theirs: &Settings) -> Settings {
    let (Ok(before), Ok(mine), Ok(theirs)) = (
        toml::Table::try_from(before),
        toml::Table::try_from(ours),
        toml::Table::try_from(theirs),
    ) else {
        return ours.clone();
    };
    // A setting at its default may not be in a table at all.
    let keys: std::collections::BTreeSet<&String> = before.keys().chain(mine.keys()).chain(theirs.keys()).collect();
    let mut merged = toml::Table::new();
    for key in keys {
        let value = if mine.get(key) != before.get(key) {
            mine.get(key)
        } else {
            theirs.get(key)
        };
        if let Some(value) = value {
            merged.insert(key.clone(), value.clone());
        }
    }
    merged.try_into().unwrap_or_else(|_| ours.clone())
}

fn sanitize(mut s: Settings) -> Settings {
    let def = Settings::default();
    s.font_size = if s.font_size.is_finite() {
        s.font_size.clamp(8.0, 32.0)
    } else {
        def.font_size
    };
    s.line_height = if s.line_height.is_finite() {
        s.line_height.clamp(1.0, 2.0)
    } else {
        def.line_height
    };
    s.opacity = if s.opacity.is_finite() {
        s.opacity.clamp(0.5, 1.0)
    } else {
        def.opacity
    };
    s.minimum_contrast = if s.minimum_contrast.is_finite() {
        s.minimum_contrast.clamp(1.0, 21.0)
    } else {
        def.minimum_contrast
    };
    s.notify_command_secs = s.notify_command_secs.min(3600);
    s.gradient_intensity = if s.gradient_intensity.is_finite() {
        s.gradient_intensity.clamp(0.05, 1.0)
    } else {
        def.gradient_intensity
    };
    s.scrollback = s.scrollback.clamp(100, 200_000);
    s.sidebar_width = if s.sidebar_width.is_finite() {
        s.sidebar_width.clamp(SIDEBAR_MIN_W, SIDEBAR_MAX_W)
    } else {
        def.sidebar_width
    };
    s.sftp_width = if s.sftp_width.is_finite() {
        s.sftp_width.clamp(SFTP_MIN_W, SFTP_MAX_W)
    } else {
        def.sftp_width
    };
    s.vm_cpus = s.vm_cpus.clamp(1, 8);
    s.vm_memory_mib = s.vm_memory_mib.clamp(256, 4096);
    s
}

pub const SIDEBAR_MIN_W: f32 = 180.0;
pub const SIDEBAR_MAX_W: f32 = 480.0;
pub const SFTP_MIN_W: f32 = 260.0;
pub const SFTP_MAX_W: f32 = 720.0;

/// Change settings in memory only (e.g. while dragging a panel edge); call
/// [`update`] with no change afterwards to persist.
pub fn set_transient(f: impl FnOnce(&mut Settings)) {
    let mut guard = SETTINGS.write().unwrap_or_else(|e| e.into_inner());
    let mut next = guard.clone();
    f(&mut next);
    *guard = sanitize(next);
}

fn apply(s: Settings) {
    let s = sanitize(s);
    crate::theme::set_theme(effective_theme_name(&s));
    crate::i18n::set(crate::i18n::Lang::from_code(&s.language));
    crate::vt::set_background_clipboard_writes(s.clipboard_write_background);
    *SETTINGS.write().unwrap_or_else(|e| e.into_inner()) = s;
    GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
}

/// Change settings, persist them atomically under a write lock, and return
/// the new value. It also takes in what someone else has changed in the file
/// meanwhile ([`merge`]).
pub fn update(f: impl FnOnce(&mut Settings)) -> Settings {
    let _file_lock = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let outside = changed_outside();
    let snapshot = {
        let mut guard = SETTINGS.write().unwrap_or_else(|e| e.into_inner());
        let mut next = guard.clone();
        f(&mut next);
        let mut next = sanitize(next);
        if let Some((before, theirs)) = &outside {
            next = sanitize(merge(before, &next, theirs));
        }
        crate::theme::set_theme(effective_theme_name(&next));
        crate::i18n::set(crate::i18n::Lang::from_code(&next.language));
        crate::vt::set_background_clipboard_writes(next.clipboard_write_background);
        *guard = next.clone();
        GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        next
    };
    if way_is_clear() {
        // Sent under the lock, so the writer sees the changes in order.
        let mut disk = disk();
        disk.pending += 1;
        let _ = PERSIST.send(Persist::Save(Box::new((snapshot.clone(), disk.seen.clone(), path()))));
    }
    snapshot
}

/// What the settings writer thread does next.
enum Persist {
    Save(Box<(Settings, Option<Seen>, Option<PathBuf>)>),
    /// Answer once everything sent before is on disk.
    Flush(flume::Sender<()>),
}

static SAVE_ERROR: Mutex<Option<String>> = Mutex::new(None);
pub fn save_error() -> Option<String> {
    SAVE_ERROR.lock().unwrap_or_else(|e| e.into_inner()).clone()
}

fn publish_settings(file: &Path, base: Option<&Seen>, ours: &Settings) -> Result<Settings, String> {
    for _ in 0..3 {
        let version = stamp(file);
        let mut next = ours.clone();
        if let Some(base) = base.filter(|b| b.file == file && b.stamp != version) {
            let read = read_file(file);
            if let Some(problem) = read.problem {
                return Err(problem);
            }
            if let Some(theirs) = read.settings {
                next = sanitize(merge(&base.settings, ours, &theirs));
            }
        }
        let text = toml::to_string_pretty(&next).map_err(|e| e.to_string())?;
        let path = if file.is_symlink() {
            file.canonicalize().map_err(|e| e.to_string())?
        } else {
            file.to_owned()
        };
        match crate::profiles::publish_if(&path, &text, true, || stamp(file) == version) {
            Ok(()) => return Ok(next),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => continue,
            Err(e) => return Err(e.to_string()),
        }
    }
    Err(tr!("Settings changed while saving. Try again.").into())
}

/// `settings.toml` is written on its own thread: a durable write
/// (`F_FULLFSYNC`) can take tens of milliseconds, too long for the interface
/// thread, which changes settings while dragging, collapsing folders… Only
/// the latest of several pending versions is written.
static PERSIST: LazyLock<flume::Sender<Persist>> = LazyLock::new(|| {
    let (tx, rx) = flume::unbounded::<Persist>();
    std::thread::Builder::new()
        .name("settings-writer".into())
        .spawn(move || {
            while let Ok(first) = rx.recv() {
                let mut latest = None;
                let mut saves = 0;
                let mut acks = Vec::new();
                for msg in std::iter::once(first).chain(rx.try_iter()) {
                    match msg {
                        Persist::Save(s) => {
                            latest = Some(s);
                            saves += 1;
                        }
                        Persist::Flush(ack) => acks.push(ack),
                    }
                }
                if let Some(payload) = latest {
                    let (ours, base, file) = *payload;
                    let result = file
                        .as_ref()
                        .ok_or_else(|| tr!("No settings folder.").to_owned())
                        .and_then(|p| publish_settings(p, base.as_ref(), &ours));
                    let _lock = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
                    let mut disk = disk();
                    disk.pending = disk.pending.saturating_sub(saves);
                    *SAVE_ERROR.lock().unwrap_or_else(|e| e.into_inner()) = result.as_ref().err().cloned();
                    match result {
                        Ok(settings) => {
                            let file = file.unwrap();
                            if disk.pending == 0 && settings != ours {
                                let current = get();
                                apply(merge(&ours, &current, &settings));
                            }
                            disk.seen = Some(Seen {
                                stamp: stamp(&file),
                                file,
                                settings,
                            });
                        }
                        Err(e) => {
                            eprintln!("cefiro-terminal: {e}");
                            GENERATION.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
                for ack in acks {
                    let _ = ack.send(());
                }
            }
        })
        .expect("settings writer thread");
    tx
});

/// Wait (up to two seconds) until the settings changed so far are on disk:
/// on quit, before the process ends.
pub fn flush() {
    let (tx, rx) = flume::bounded(1);
    if PERSIST.send(Persist::Flush(tx)).is_ok() {
        let _ = rx.recv_timeout(std::time::Duration::from_secs(2));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_file_uses_defaults() {
        let s: Settings = toml::from_str("font_size = 15.0\ncursor = \"beam\"").unwrap();
        assert_eq!(s.font_size, 15.0);
        assert_eq!(s.cursor, CursorKind::Beam);
        assert_eq!(s.font_family, Settings::default().font_family);
        assert!(s.restore_session);
        assert_eq!(s.right_click, RightClick::CopyPaste);

        // Legacy and current right_click values deserialize cleanly.
        assert_eq!(
            toml::from_str::<Settings>("right_click = \"paste\"")
                .unwrap()
                .right_click,
            RightClick::CopyPaste
        );
        assert_eq!(
            toml::from_str::<Settings>("right_click = \"copy_paste\"")
                .unwrap()
                .right_click,
            RightClick::CopyPaste
        );
        assert_eq!(
            toml::from_str::<Settings>("right_click = \"menu\"")
                .unwrap()
                .right_click,
            RightClick::Menu
        );
    }

    /// The sidebar density and the status bar are on unless turned off, and
    /// only a change from that default is written to the file.
    #[test]
    fn sidebar_compact_and_status_bar_default_on() {
        let def = Settings::default();
        assert!(def.sidebar_compact && def.show_status_bar);
        let old: Settings = toml::from_str("font_size = 14.0").unwrap();
        assert!(old.sidebar_compact && old.show_status_bar);

        let text = toml::to_string_pretty(&def).unwrap();
        assert!(
            !text.contains("sidebar_compact") && !text.contains("show_status_bar"),
            "{text}"
        );

        let off = Settings {
            sidebar_compact: false,
            show_status_bar: false,
            ..Settings::default()
        };
        let text = toml::to_string_pretty(&off).unwrap();
        assert!(text.contains("sidebar_compact = false") && text.contains("show_status_bar = false"));
        assert_eq!(toml::from_str::<Settings>(&text).unwrap(), off);
    }

    /// Updates are checked for and downloaded unless turned off, without
    /// prereleases; only changes from that are written to the file.
    #[test]
    fn update_preferences_default_and_round_trip() {
        let def = Settings::default();
        assert!(def.check_updates && def.download_updates && !def.update_prereleases);
        let old: Settings = toml::from_str("font_size = 14.0").unwrap();
        assert!(old.check_updates && old.download_updates && !old.update_prereleases);
        let text = toml::to_string_pretty(&def).unwrap();
        assert!(!text.contains("updates") && !text.contains("prereleases"), "{text}");

        let changed = Settings {
            check_updates: false,
            download_updates: false,
            update_prereleases: true,
            ..Settings::default()
        };
        let text = toml::to_string_pretty(&changed).unwrap();
        for line in [
            "check_updates = false",
            "download_updates = false",
            "update_prereleases = true",
        ] {
            assert!(text.contains(line), "{text}");
        }
        assert_eq!(toml::from_str::<Settings>(&text).unwrap(), changed);
    }

    /// A folder of its own for the settings file of a test.
    fn temp_file(name: &str) -> (crate::profiles::test_dir::Guard, PathBuf) {
        let dir = crate::profiles::test_dir::fresh(name);
        let file = dir.0.join("settings.toml");
        (dir, file)
    }

    /// A file that is fine reads as it always did, and nothing is kept aside.
    #[test]
    fn a_valid_file_reads_as_it_parses() {
        let (_dir, file) = temp_file("settings-valid");
        let none = FileRead {
            settings: None,
            problem: None,
            ignored: Vec::new(),
        };
        assert_eq!(read_file(&file), none, "no file");

        let text = "theme = \"Paper\"\nfont_size = 15\ncursor = \"beam\"\nright_click = \"paste\"\n\
                    collapsed_folders = [\"a\", \"b\"]\nfrom_a_newer_version = { x = 1 }\n";
        std::fs::write(&file, text).unwrap();
        let read = read_file(&file);
        assert_eq!(read.settings, Some(toml::from_str(text).unwrap()));
        assert_eq!((read.problem, read.ignored), (None, Vec::new()));

        let written = Settings {
            auto_theme: true,
            language: "es".into(),
            vm_cpus: 4,
            gradient_direction: crate::gradients::Direction::Diagonal,
            ..Settings::default()
        };
        std::fs::write(&file, toml::to_string_pretty(&written).unwrap()).unwrap();
        let read = read_file(&file);
        assert_eq!((read.settings, read.problem), (Some(written), None));
        assert!(!invalid_path(&file).exists());
    }

    /// A value of the wrong kind costs its own setting and no other.
    #[test]
    fn a_wrong_value_costs_only_its_setting() {
        let (_dir, file) = temp_file("settings-salvage");
        let text = "theme = \"Paper\"\nfont_size = \"big\"\ncursor = \"wedge\"\nscrollback = 5000\n";
        std::fs::write(&file, text).unwrap();
        let read = read_file(&file);
        assert!(read.problem.is_some());
        assert_eq!(read.ignored, ["cursor", "font_size"]);
        let expected = Settings {
            theme: "Paper".into(),
            scrollback: 5000,
            ..Settings::default()
        };
        assert_eq!(read.settings, Some(expected));
    }

    /// A file nothing can be taken from is kept as it was, byte for byte, and
    /// one that can't even be read is moved out of the way of a save.
    #[test]
    fn an_unusable_file_is_kept_as_it_was() {
        let (_dir, file) = temp_file("settings-unusable");
        let keep = invalid_path(&file);
        assert_eq!(keep.file_name().unwrap(), "settings.toml.invalid");
        for bytes in [
            &b"theme = \"\xff\xfe\"\n"[..],
            b"font_size = = 15\n",
            b"font_size = 15\nfont_size = 16\n",
        ] {
            std::fs::write(&file, bytes).unwrap();
            let read = read_file(&file);
            assert!(read.problem.is_some(), "{read:?}");
            assert_eq!((read.settings, read.ignored), (None, Vec::new()));
            assert!(copy_aside(&file));
            assert_eq!(std::fs::read(&keep).unwrap(), bytes);
            assert_eq!(std::fs::read(&file).unwrap(), bytes);
        }

        // A folder where the file goes can be neither read nor copied.
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_file(&keep).unwrap();
        std::fs::create_dir(&file).unwrap();
        let read = read_file(&file);
        assert!(read.problem.is_some() && read.settings.is_none(), "{read:?}");
        assert!(!copy_aside(&file));
        assert!(move_aside(&file));
        assert!(!file.exists() && keep.is_dir());
        // With nothing in the way there is nothing to move.
        assert!(move_aside(&file));
    }

    #[test]
    fn writer_merges_an_edit_after_enqueue() {
        let (_dir, file) = temp_file("queued");
        let before = Settings::default();
        std::fs::write(&file, toml::to_string(&before).unwrap()).unwrap();
        let base = Seen {
            file: file.clone(),
            stamp: stamp(&file),
            settings: before.clone(),
        };
        let mut ours = before.clone();
        ours.font_size = 19.;
        let mut theirs = before;
        theirs.sftp_width = 408.;
        std::fs::write(&file, toml::to_string(&theirs).unwrap()).unwrap();
        publish_settings(&file, Some(&base), &ours).unwrap();
        let now = read_file(&file).settings.unwrap();
        assert_eq!((now.font_size, now.sftp_width), (19., 408.));
        std::fs::write(&file, "[").unwrap();
        assert!(publish_settings(&file, Some(&base), &ours).is_err());
        assert_eq!(std::fs::read_to_string(file).unwrap(), "[");
    }
    #[test]
    fn merge_keeps_the_changes_of_both_sides() {
        let before = Settings {
            fit_serial: false,
            language: "es".into(),
            ..Settings::default()
        };
        let ours = Settings {
            font_size: 15.0,
            // Back at its default, so it leaves the saved table.
            fit_serial: true,
            sidebar_width: 300.0,
            ..before.clone()
        };
        let theirs = Settings {
            theme: "Paper".into(),
            scrollback: 5000,
            language: String::new(),
            check_updates: false,
            sidebar_width: 200.0,
            ..before.clone()
        };
        let both = Settings {
            font_size: 15.0,
            fit_serial: true,
            // Changed on both sides: the change made here is the later one.
            sidebar_width: 300.0,
            theme: "Paper".into(),
            scrollback: 5000,
            language: String::new(),
            check_updates: false,
            ..before.clone()
        };
        assert_eq!(merge(&before, &ours, &theirs), both);
        assert_eq!(merge(&before, &ours, &before), ours);
        assert_eq!(merge(&before, &before, &theirs), theirs);
    }

    /// Serialize tests that mutate the global `SETTINGS` state.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    /// At launch, a file with a value this version refuses keeps its other
    /// settings and stays as it was, with a copy, and the Settings window is
    /// told.
    #[test]
    fn load_keeps_what_it_understands_and_the_file_as_it_was() {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = get();
        let (_dir, file) = temp_file("settings-load");
        let text = "sftp_width = 400.0\ncursor = \"wedge\"\n";
        std::fs::write(&file, text).unwrap();
        load();
        assert_eq!((get().sftp_width, get().cursor), (400.0, CursorKind::Block));
        let issue = FileIssue {
            ignored: vec!["cursor".into()],
            unsaved: false,
        };
        assert_eq!(file_issue(), Some(issue));
        assert_eq!(std::fs::read_to_string(invalid_path(&file)).unwrap(), text);
        assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
        assert!(!UNREAD.load(Ordering::Relaxed));

        *FILE_ISSUE.lock().unwrap_or_else(|e| e.into_inner()) = None;
        disk().seen = None;
        apply(prev);
    }

    /// A file that was neither read nor copied is moved aside before the
    /// first save; while it can't be, nothing is saved over it and the
    /// Settings window says so.
    #[test]
    fn an_unread_file_is_never_written_over() {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let (_dir, file) = temp_file("settings-unread");
        let keep = invalid_path(&file);
        std::fs::write(&file, b"\xff").unwrap();
        // Its place aside is taken by a folder that a file can't replace.
        std::fs::create_dir_all(keep.join("taken")).unwrap();
        *FILE_ISSUE.lock().unwrap_or_else(|e| e.into_inner()) = Some(FileIssue {
            ignored: Vec::new(),
            unsaved: false,
        });
        UNREAD.store(true, Ordering::Relaxed);
        assert!(!way_is_clear());
        assert!(file_issue().unwrap().unsaved);
        assert_eq!(std::fs::read(&file).unwrap(), b"\xff");

        std::fs::remove_dir_all(&keep).unwrap();
        assert!(way_is_clear());
        assert!(!file_issue().unwrap().unsaved);
        assert_eq!(std::fs::read(&keep).unwrap(), b"\xff");
        assert!(!file.exists());
        *FILE_ISSUE.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// What another copy of the app saved meanwhile is not undone by the
    /// next change made here.
    #[test]
    fn a_change_made_outside_survives_the_next_save() {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let p = path().unwrap();
        let width = get().sftp_width;
        update(|s| s.font_size = 12.0);
        flush();
        let mut theirs: Settings = toml::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        theirs.sftp_width = 400.0;
        crate::profiles::atomic_write_private(&p, &toml::to_string_pretty(&theirs).unwrap()).unwrap();

        let ours = update(|s| s.font_size = 14.0);
        assert_eq!((ours.font_size, ours.sftp_width), (14.0, 400.0));
        flush();
        let saved: Settings = toml::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!((saved.font_size, saved.sftp_width), (14.0, 400.0));

        update(|s| s.sftp_width = width);
        flush();
    }

    /// E16: settings reach the disk from the writer thread, in order, and
    /// `flush` waits for them.
    #[test]
    fn settings_are_written_off_the_caller_in_order() {
        let _lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let p = path().unwrap();
        for size in [11.0, 12.0, 13.0] {
            update(|s| s.font_size = size);
        }
        flush();
        let saved: Settings = toml::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
        assert_eq!(saved.font_size, get().font_size);
        assert_eq!(saved.font_size, 13.0);
    }

    #[test]
    fn background_clipboard_writes_syncs_vt() {
        let _settings_lock = TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let _clip_lock = crate::vt::CLIPBOARD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let prev = get();
        apply(Settings {
            clipboard_write_background: true,
            ..prev.clone()
        });
        assert!(crate::vt::background_clipboard_writes());
        apply(Settings {
            clipboard_write_background: false,
            ..prev.clone()
        });
        assert!(!crate::vt::background_clipboard_writes());
        update(|s| s.clipboard_write_background = true);
        assert!(crate::vt::background_clipboard_writes());
        update(|s| s.clipboard_write_background = prev.clipboard_write_background);
        assert_eq!(
            crate::vt::background_clipboard_writes(),
            prev.clipboard_write_background
        );
    }
}
