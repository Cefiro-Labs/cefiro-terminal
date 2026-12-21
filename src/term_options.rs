//! Per-profile terminal options shared by local, SSH, Telnet and serial
//! tabs: theme, font, session log, Backspace key, highlighted words,
//! scrollback and bell.

use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// What the bell (BEL, `\a`) does.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Bell {
    #[default]
    Off,
    Sound,
    Visual,
}

impl Bell {
    pub const ALL: [Bell; 3] = [Bell::Off, Bell::Sound, Bell::Visual];
    pub fn label(self) -> &'static str {
        match self {
            Bell::Off => tr!("Nothing"),
            Bell::Sound => tr!("Sound"),
            Bell::Visual => tr!("Flash"),
        }
    }
}

/// Font sizes offered in the editor (0 = the app's setting).
pub const FONT_SIZES: [f32; 8] = [0.0, 11.0, 12.0, 13.0, 14.0, 16.0, 18.0, 22.0];
/// Scrollback sizes offered in the editor (0 = the app's setting).
pub const SCROLLBACKS: [usize; 5] = [0, 1_000, 10_000, 50_000, 100_000];

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TermOptions {
    /// Theme name; empty = the app's theme.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub theme: String,
    /// Font family; empty = the app's font.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub font_family: String,
    /// Font size in points; 0 = the app's size.
    #[serde(skip_serializing_if = "is_zero_f32")]
    pub font_size: f32,
    /// Lines kept above the screen; 0 = the app's setting.
    #[serde(skip_serializing_if = "is_zero_usize")]
    pub scrollback: usize,
    /// Opt this profile out of binary terminal snapshots.
    #[serde(default, skip_serializing_if = "is_false")]
    pub exclude_history: bool,
    /// Save everything shown to a text file.
    #[serde(skip_serializing_if = "is_false")]
    pub log: bool,
    /// Folder for the logs; empty = ~/Documents/Cefiro Terminal/Registros.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub log_dir: String,
    /// Backspace sends ^H (0x08) instead of DEL (0x7f).
    #[serde(skip_serializing_if = "is_false")]
    pub backspace_ctrl_h: bool,
    /// Words to colour wherever they appear.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub highlights: Vec<String>,
    #[serde(skip_serializing_if = "is_default_bell")]
    pub bell: Bell,
}

fn is_false(b: &bool) -> bool {
    !*b
}
fn is_zero_f32(v: &f32) -> bool {
    *v == 0.0
}
fn is_zero_usize(v: &usize) -> bool {
    *v == 0
}
fn is_default_bell(b: &Bell) -> bool {
    *b == Bell::Off
}

impl TermOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }

    /// The theme to draw with: the profile's, else the app's.
    pub fn theme(&self) -> &'static crate::theme::Theme {
        if self.theme.is_empty() {
            return crate::theme::theme();
        }
        crate::theme::THEMES
            .iter()
            .find(|t| t.name == self.theme)
            .unwrap_or_else(crate::theme::theme)
    }

    /// Font family and size, with the app's settings filling the gaps.
    pub fn font(&self, st: &crate::settings::Settings) -> (String, f32) {
        let family = if self.font_family.trim().is_empty() {
            &st.font_family
        } else {
            self.font_family.trim()
        };
        let size = if self.font_size > 0.0 {
            self.font_size
        } else {
            st.font_size
        };
        (crate::settings::resolved_font_family(family), size)
    }

    pub fn scrollback_or(&self, app: usize) -> usize {
        if self.scrollback > 0 { self.scrollback } else { app }
    }

    pub fn log_folder(&self) -> PathBuf {
        let d = self.log_dir.trim();
        if !d.is_empty() {
            return crate::ssh_config::expand_tilde(d);
        }
        dirs::document_dir()
            .unwrap_or_else(|| dirs::home_dir().unwrap_or_default())
            .join("Cefiro Terminal")
            .join("Registros")
    }

    /// One regex for all the highlighted words (literal text, any case).
    pub fn highlight_pattern(&self) -> Option<String> {
        let words: Vec<String> = self
            .highlights
            .iter()
            .map(|w| w.trim())
            .filter(|w| !w.is_empty())
            .map(|w| regex::escape(&w.to_lowercase()))
            .collect();
        (!words.is_empty()).then(|| words.join("|"))
    }
}

/// Words typed in the editor, one per comma.
pub fn parse_words(text: &str) -> Vec<String> {
    text.split(',')
        .map(|w| w.trim().to_string())
        .filter(|w| !w.is_empty())
        .collect()
}

/// Tells the text of terminal output from its escape sequences, for the
/// session log and the login scripts. Sequences can be cut between two chunks,
/// so it keeps its state. One that never ends goes no further than in the
/// terminal: any ESC starts another one, and CAN and SUB go back to the text.
#[derive(Default)]
pub struct AnsiStripper {
    state: Strip,
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Strip {
    #[default]
    Text,
    Esc,
    /// After an intermediate byte: until the final one (`ESC ( B`, `ESC # 8`).
    EscInter,
    Csi,
    /// Until BEL or ESC \.
    Osc,
    /// DCS and the like: until ESC \.
    Str,
}

impl AnsiStripper {
    /// Whether the next byte `b` is text, or a control character that acts
    /// on it (also inside a sequence: the terminal obeys those at once).
    pub fn is_text(&mut self, b: u8) -> bool {
        let (next, text) = match (self.state, b) {
            (_, 0x1b) => (Strip::Esc, false),
            (_, 0x18 | 0x1a) | (Strip::Osc, 0x07) => (Strip::Text, false),
            (Strip::Text, _) => (Strip::Text, true),
            (s @ (Strip::Osc | Strip::Str), _) => (s, false),
            (s, 0..=0x1f) => (s, true),
            (Strip::Esc, b'[') => (Strip::Csi, false),
            (Strip::Esc, b']') => (Strip::Osc, false),
            (Strip::Esc, b'P' | b'X' | b'^' | b'_') => (Strip::Str, false),
            (Strip::Esc | Strip::EscInter, 0x20..=0x2f) => (Strip::EscInter, false),
            (Strip::Esc | Strip::EscInter, 0x30..=0x7e) => (Strip::Text, false),
            (Strip::Csi, 0x40..=0x7e) => (Strip::Text, false),
            (s, _) => (s, false),
        };
        self.state = next;
        text
    }

    #[cfg(test)]
    pub fn feed(&mut self, input: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        self.extend(input, &mut out);
        out
    }

    /// Adds the text of `input` to `out`, a line under way that backspaces
    /// can still edit.
    fn extend(&mut self, input: &[u8], out: &mut Vec<u8>) {
        for &b in input {
            if !self.is_text(b) {
                continue;
            }
            match b {
                0x08 => {
                    if out.last() != Some(&b'\n') {
                        while out.pop().is_some_and(|b| b & 0xc0 == 0x80) {}
                    }
                }
                b'\n' | b'\t' => out.push(b),
                0..=0x1f | 0x7f => {}
                _ => out.push(b),
            }
        }
    }
}

/// A session log on disk.
pub struct SessionLog {
    file: std::fs::File,
    strip: AnsiStripper,
    line: Vec<u8>,
    pub path: PathBuf,
}

impl SessionLog {
    /// A new file named after the tab and the time, in `dir`.
    pub fn create(dir: &std::path::Path, title: &str) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let safe: String = title
            .chars()
            .map(|c| {
                if c.is_alphanumeric() || "-_.@".contains(c) {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let safe = if safe.is_empty() { "sesion".to_string() } else { safe };
        use std::os::unix::fs::OpenOptionsExt;
        let base = format!("{safe}-{}", stamp());
        let mut suffix = String::new();
        let (file, path) = loop {
            let path = dir.join(format!("{base}{suffix}.log"));
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => break (file, path),
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => suffix = crate::profiles::new_id("-"),
                Err(e) => return Err(e),
            }
        };
        Ok(Self {
            file,
            strip: AnsiStripper::default(),
            line: vec![],
            path,
        })
    }

    pub fn write(&mut self, bytes: &[u8]) -> std::io::Result<()> {
        self.strip.extend(bytes, &mut self.line);
        let mut end = self.line.iter().rposition(|b| *b == b'\n').map_or(0, |i| i + 1);
        // Keep only a bounded editable tail, split at a character boundary.
        if self.line.len() - end > 65536 {
            end = self.line.len() - 8192;
            while end < self.line.len() && self.line[end] & 0xc0 == 0x80 {
                end += 1;
            }
        }
        if end > 0 {
            self.file
                .write_all(String::from_utf8_lossy(&self.line[..end]).as_bytes())?;
            self.line.drain(..end);
        }
        Ok(())
    }
}
impl Drop for SessionLog {
    fn drop(&mut self) {
        let _ = self.file.write_all(String::from_utf8_lossy(&self.line).as_bytes());
    }
}

/// e.g. "2026-12-03_18-05-09" in local time.
fn stamp() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as libc::time_t;
    // SAFETY: localtime_r fills the struct we own.
    let tm = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        libc::localtime_r(&secs, &mut tm);
        tm
    };
    format!(
        "{:04}-{:02}-{:02}_{:02}-{:02}-{:02}",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    )
}

/// Play the system alert sound, at most a few times a second.
pub fn beep() {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let allowed = LAST
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |prev| {
            (now.saturating_sub(prev) >= 300).then_some(now)
        })
        .is_ok();
    if !allowed {
        return;
    }
    let _ = std::process::Command::new("/usr/bin/afplay")
        .arg("/System/Library/Sounds/Tink.aiff")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|mut c| std::thread::spawn(move || c.wait()));
}

/// Show a macOS desktop notification (OSC 9 / OSC 777), rate-limited and safe
/// against AppleScript injection (title and body are passed via argv).
pub fn desktop_notify(title: &str, body: &str) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static LAST: AtomicU64 = AtomicU64::new(0);
    let clean = |s: &str, max: usize| -> String {
        s.chars()
            .filter(|&c| !c.is_control() || c == ' ')
            .take(max)
            .collect::<String>()
            .trim()
            .to_string()
    };
    let t = clean(title, 120);
    let b = clean(body, 400);
    let (t, b) = match (t.is_empty(), b.is_empty()) {
        (true, true) => return,
        (true, false) => ("Cefiro Terminal".to_string(), b),
        (false, true) => ("Cefiro Terminal".to_string(), t),
        (false, false) => (t, b),
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let allowed = LAST
        .try_update(Ordering::Relaxed, Ordering::Relaxed, |prev| {
            (now.saturating_sub(prev) >= 500).then_some(now)
        })
        .is_ok();
    if !allowed {
        return;
    }
    let _ = std::process::Command::new("/usr/bin/osascript")
        .args([
            "-e",
            "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv)\nend run",
            "--",
            &t,
            &b,
        ])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|mut c| std::thread::spawn(move || c.wait()));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_colours_and_titles() {
        let mut s = AnsiStripper::default();
        let a = s.feed(b"\x1b[1;31mhola\x1b[0m \x1b]0;tit");
        let b = s.feed(b"ulo\x07mundo\r\n\x1b(Bfin\x1b[");
        let c = s.feed(b"K ab\x08c");
        assert_eq!(a, b"hola ");
        assert_eq!(b, b"mundo\nfin");
        assert_eq!(c, b" ac");
    }

    #[test]
    fn options_round_trip() {
        let o = TermOptions {
            font_size: 14.0,
            highlights: parse_words("error, Fallo ,,warn"),
            bell: Bell::Visual,
            ..Default::default()
        };
        assert_eq!(o.highlights, ["error", "Fallo", "warn"]);
        assert_eq!(o.highlight_pattern().as_deref(), Some("error|fallo|warn"));
        assert_eq!(TermOptions::default().highlight_pattern(), None);
        let text = toml::to_string(&o).unwrap();
        assert!(!text.contains("theme"), "{text}");
        assert_eq!(toml::from_str::<TermOptions>(&text).unwrap(), o);
        assert!(TermOptions::default().is_default());
        assert_eq!(o.scrollback_or(500), 500);
    }

    #[test]
    fn log_file_gets_plain_text() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-log-{}", std::process::id()));
        let mut log = SessionLog::create(&dir, "user@host:22").unwrap();
        log.write(b"\x1b[32m$ \x1b[0mls\r\n").unwrap();
        let path = log.path.clone();
        drop(log);
        assert!(path.file_name().unwrap().to_string_lossy().starts_with("user@host_22-"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "$ ls\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// What the log keeps is what the terminal shows, also after a sequence
    /// that never ends, however the output is cut.
    #[test]
    fn unfinished_sequences_recover_as_in_the_terminal() {
        let cases: [&[u8]; 18] = [
            b"one\r\n\x1b]0;half title\x1b[32mtwo\r\nthree",
            b"boot\r\n\x1bPnoise\x1b[0mlogin: ",
            b"\x1b]0;x\x18four",
            b"\x1b]0;x\x1afour",
            b"\x1bPq\x18five",
            b"\x1b_Gx\x1asix",
            b"\x1b[3\x1b[1mfour",
            b"\x1b[3\x18mfour",
            b"\x1b]0;x\x1b\x1b\\four",
            b"\x1b]0;t\x1b\\four",
            b"\x1b]0;t\x07four",
            b"\x1bPdcs\x07still dcs\x1b\\four",
            b"\x1b(\x1b[0mfour",
            b"\x1b(Bfour",
            b"\x1b F8bit",
            b"\x1b[1\r\nmfour",
            "\x1b]0;ñandú\x1b\\ñandú".as_bytes(),
            "\x1b^priv\x1b\\ñ\x1b[1mñ".as_bytes(),
        ];
        for input in cases {
            let mut term = crate::vt::Terminal::new(40, 6, crate::vt::tests::dummy_callbacks());
            term.vt_write(input);
            let shown = term.format_plain();
            let whole = AnsiStripper::default().feed(input);
            assert_eq!(
                String::from_utf8_lossy(&whole).trim_end(),
                shown,
                "{:?}",
                input.escape_ascii().to_string()
            );
            let mut by_byte = AnsiStripper::default();
            let pieces: Vec<u8> = input.iter().flat_map(|b| by_byte.feed(&[*b])).collect();
            assert_eq!(pieces, whole);
        }
        assert_eq!(AnsiStripper::default().feed(b"\x1b#8four"), b"four");
    }
}
