//! User settings (~/.config/cefiro-terminal/settings.toml), applied live.

use std::path::PathBuf;
use std::sync::{LazyLock, RwLock};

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

/// True if Apple's system SF Mono font file exists on this Mac.
pub fn has_sf_mono() -> bool {
    std::path::Path::new("/System/Library/Fonts/SFNSMono.ttf").exists()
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

static SETTINGS_LOCK: LazyLock<std::sync::Mutex<()>> = LazyLock::new(|| std::sync::Mutex::new(()));
static READ_FAILED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub fn load() {
    let s: Settings = path()
        .and_then(|p| {
            let text = match std::fs::read_to_string(&p) {
                Ok(text) => text,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    READ_FAILED.store(false, std::sync::atomic::Ordering::Relaxed);
                    return None;
                }
                Err(e) => {
                    READ_FAILED.store(true, std::sync::atomic::Ordering::Relaxed);
                    eprintln!(
                        "cefiro-terminal: could not read {} ({e}); using defaults without overwriting.",
                        p.display()
                    );
                    return None;
                }
            };
            match toml::from_str(&text) {
                Ok(s) => {
                    READ_FAILED.store(false, std::sync::atomic::Ordering::Relaxed);
                    Some(s)
                }
                Err(e) => {
                    READ_FAILED.store(false, std::sync::atomic::Ordering::Relaxed);
                    // Defaults are used, and the next change rewrites the file:
                    // keep the unreadable one so hand edits are not lost.
                    let mut keep = p.clone().into_os_string();
                    keep.push(".invalid");
                    let _ = std::fs::copy(&p, &keep);
                    eprintln!(
                        "cefiro-terminal: could not read {} ({e}); using the defaults. Copy kept at {}",
                        p.display(),
                        std::path::Path::new(&keep).display()
                    );
                    None
                }
            }
        })
        .unwrap_or_default();
    apply(s);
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

/// Change settings, persist them atomically under a write lock, and return the new value.
pub fn update(f: impl FnOnce(&mut Settings)) -> Settings {
    let _file_lock = SETTINGS_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let snapshot = {
        let mut guard = SETTINGS.write().unwrap_or_else(|e| e.into_inner());
        let mut next = guard.clone();
        f(&mut next);
        let next = sanitize(next);
        crate::theme::set_theme(effective_theme_name(&next));
        crate::i18n::set(crate::i18n::Lang::from_code(&next.language));
        crate::vt::set_background_clipboard_writes(next.clipboard_write_background);
        *guard = next.clone();
        GENERATION.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        next
    };
    if !READ_FAILED.load(std::sync::atomic::Ordering::Relaxed) {
        // Sent under the lock, so the writer sees the changes in order.
        let _ = PERSIST.send(Persist::Save(Box::new(snapshot.clone())));
    }
    snapshot
}

/// What the settings writer thread does next.
enum Persist {
    Save(Box<Settings>),
    /// Answer once everything sent before is on disk.
    Flush(flume::Sender<()>),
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
                let mut acks = Vec::new();
                for msg in std::iter::once(first).chain(rx.try_iter()) {
                    match msg {
                        Persist::Save(s) => latest = Some(s),
                        Persist::Flush(ack) => acks.push(ack),
                    }
                }
                if let (Some(s), Some(p)) = (latest, path())
                    && let Ok(text) = toml::to_string_pretty(&s)
                    && crate::profiles::atomic_write_private(&p, &text).is_err()
                {
                    eprintln!("cefiro-terminal: could not save settings to {}", p.display());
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

    /// Serialize tests that mutate the global `SETTINGS` state.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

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
