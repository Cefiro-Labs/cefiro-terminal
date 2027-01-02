//! Snippet library: reusable text kept in
//! `~/.config/cefiro-terminal/snippets.toml`. Each snippet has a name and its
//! text; writes go through [`edit`], which reloads the file, applies one
//! change and replaces it atomically, so two windows never lose each other's
//! edits. Inserting a snippet goes through the pane's Safe Paste preview
//! ([`crate::terminal_view::TerminalView::insert_text_with_preview`]) with
//! [`insertion_text`], which never adds a Return: trailing line breaks are
//! dropped and the user presses Return in the terminal.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// Longest name kept, in characters.
pub const MAX_NAME: usize = 120;
/// Largest text kept, in bytes: more than any command, far below a paste
/// that would stall a pane.
pub const MAX_TEXT: usize = 64 * 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Snippet {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub text: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct Library {
    #[serde(default, rename = "snippet", skip_serializing_if = "Vec::is_empty")]
    pub snippets: Vec<Snippet>,
}

/// Which field a validation error belongs to, so the sheet can focus it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
    Name(String),
    Text(String),
}

impl Invalid {
    pub fn message(&self) -> &str {
        match self {
            Invalid::Name(m) | Invalid::Text(m) => m,
        }
    }
}

impl Library {
    pub fn find(&self, id: &str) -> Option<&Snippet> {
        self.snippets.iter().find(|s| s.id == id)
    }

    /// Replace the snippet with the same id, or add it at the end.
    pub fn upsert(&mut self, snippet: Snippet) {
        match self.snippets.iter_mut().find(|s| s.id == snippet.id) {
            Some(s) => *s = snippet,
            None => self.snippets.push(snippet),
        }
    }

    /// Remove snippet `id`; false if it was not there.
    pub fn unchanged(&self, id: &str, original: Option<&Snippet>) -> bool {
        self.find(id) == original
    }

    pub fn remove(&mut self, id: &str) -> bool {
        let before = self.snippets.len();
        self.snippets.retain(|s| s.id != id);
        self.snippets.len() != before
    }

    /// Check a draft before saving it as snippet `id` (`None`: a new one).
    pub fn validate(&self, id: Option<&str>, name: &str, text: &str) -> Result<(), Invalid> {
        let name = name.trim();
        if name.is_empty() {
            return Err(Invalid::Name(tr!("Enter a name for the snippet.").into()));
        }
        if name.chars().count() > MAX_NAME {
            return Err(Invalid::Name(tr!("Use a name of up to {} characters.", MAX_NAME)));
        }
        if name.chars().any(char::is_control) {
            return Err(Invalid::Name(tr!("The name can't contain control characters.").into()));
        }
        let folded = crate::palette::fold(name);
        if !id.and_then(|id| self.find(id)).is_some_and(|s| s.name.trim() == name)
            && self
                .snippets
                .iter()
                .any(|s| Some(s.id.as_str()) != id && crate::palette::fold(s.name.trim()) == folded)
        {
            return Err(Invalid::Name(tr!("Another snippet already has that name.").into()));
        }
        if insertion_text(text).trim().is_empty() {
            return Err(Invalid::Text(tr!("Enter the text to insert.").into()));
        }
        if text.len() > MAX_TEXT {
            return Err(Invalid::Text(tr!("Use a text of up to {} KB.", MAX_TEXT / 1024)));
        }
        Ok(())
    }

    /// Snippets whose name or text contains every word of `query` (case and
    /// accents ignored), names first; all of them, in order, for an empty one.
    pub fn search(&self, query: &str) -> Vec<&Snippet> {
        let words: Vec<String> = crate::palette::fold(query)
            .split_whitespace()
            .map(str::to_owned)
            .collect();
        if words.is_empty() {
            return self.snippets.iter().collect();
        }
        let mut hits: Vec<(bool, &Snippet)> = self
            .snippets
            .iter()
            .filter_map(|s| {
                let name = crate::palette::fold(&s.name);
                let text = crate::palette::fold(&s.text);
                words
                    .iter()
                    .all(|w| name.contains(w.as_str()) || text.contains(w.as_str()))
                    .then(|| (!words.iter().all(|w| name.contains(w.as_str())), s))
            })
            .collect();
        hits.sort_by_key(|(text_only, _)| *text_only);
        hits.into_iter().map(|(_, s)| s).collect()
    }
}

/// What inserting `text` types: its line breaks normalized to `\n` and the
/// trailing ones dropped, so a snippet never runs a command by itself.
pub fn insertion_text(text: &str) -> String {
    text.replace("\r\n", "\n")
        .replace('\r', "\n")
        .trim_end_matches('\n')
        .to_string()
}

/// The first line of `text`, shortened, for lists.
pub fn summary(text: &str) -> String {
    let first = text.lines().map(str::trim).find(|l| !l.is_empty()).unwrap_or("");
    let mut out: String = first.chars().take(80).collect();
    if first.chars().count() > 80 || text.trim().lines().count() > 1 {
        out.push('…');
    }
    out
}

pub fn path() -> PathBuf {
    crate::profiles::path().with_file_name("snippets.toml")
}

/// The library in `path`; empty when the file does not exist yet. A file
/// that does not parse is an error, so it is never overwritten by mistake.
pub fn load_from(path: &Path) -> Result<Library, String> {
    match std::fs::read_to_string(path) {
        Ok(s) => toml::from_str(&s).map_err(|e| tr!("Couldn't read snippets.toml: {}", e)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Library::default()),
        Err(e) => Err(tr!("Couldn't read snippets.toml: {}", e)),
    }
}

pub fn load() -> Result<Library, String> {
    load_from(&path())
}

/// Reload the library from `path`, apply `f` and, if it changed anything,
/// replace the file atomically (private permissions). Writers are serialized.
pub fn edit_at<T>(path: &Path, f: impl FnOnce(&mut Library) -> Result<T, String>) -> Result<T, String> {
    static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _guard = WRITER.lock().unwrap_or_else(|e| e.into_inner());
    let before = load_from(path)?;
    let mut next = before.clone();
    let out = f(&mut next)?;
    if next != before {
        let body = toml::to_string_pretty(&next).map_err(|e| e.to_string())?;
        crate::profiles::atomic_write_private(path, &body)?;
    }
    Ok(out)
}

pub fn edit<T>(f: impl FnOnce(&mut Library) -> Result<T, String>) -> Result<T, String> {
    edit_at(&path(), f)
}

pub fn new_id() -> String {
    crate::profiles::new_id("snip")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A private directory removed with everything in it when dropped.
    struct TempDir(PathBuf);
    impl TempDir {
        fn new() -> Self {
            let dir = std::env::temp_dir().join(format!("cefiro-snippets-{}", crate::profiles::new_id("t")));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(dir)
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn snip(id: &str, name: &str, text: &str) -> Snippet {
        Snippet {
            id: id.into(),
            name: name.into(),
            text: text.into(),
        }
    }

    #[test]
    fn conflicts_include_deletion_and_normalized_names() {
        let original = snip("a", "Configuración", "one");
        let mut lib = Library {
            snippets: vec![original.clone()],
        };
        assert_eq!(lib.search("Configuracio\u{301}n").len(), 1);
        assert!(lib.validate(None, "Configuracio\u{301}n", "two").is_err());
        lib.upsert(snip("b", "Configuracio\u{301}n", "old"));
        assert!(lib.validate(Some("a"), "Configuración", "edit").is_ok());
        assert!(lib.unchanged("a", Some(&original)));
        lib.upsert(snip("a", "Configuración", "other"));
        assert!(!lib.unchanged("a", Some(&original)));
        lib.remove("a");
        assert!(!lib.unchanged("a", Some(&original)));
    }

    #[test]
    fn insertion_never_presses_return() {
        assert_eq!(insertion_text("ls -la\n"), "ls -la");
        assert_eq!(insertion_text("a\r\nb\r\n\r\n"), "a\nb");
        assert_eq!(insertion_text("a\rb"), "a\nb");
        assert_eq!(insertion_text("one\n  two  "), "one\n  two  ");
        assert_eq!(insertion_text("\n\n"), "");
    }

    #[test]
    fn validation_names_the_field() {
        let lib = Library {
            snippets: vec![snip("a", "Deploy", "make deploy")],
        };
        assert!(matches!(lib.validate(None, "  ", "x"), Err(Invalid::Name(_))));
        assert!(matches!(lib.validate(None, "deploy", "x"), Err(Invalid::Name(_))));
        // Accents and case are ignored when comparing names.
        let lib2 = Library {
            snippets: vec![snip("a", "Configuración", "x")],
        };
        assert!(matches!(
            lib2.validate(None, "configuracion", "y"),
            Err(Invalid::Name(_))
        ));
        // The snippet being edited may keep its own name.
        assert_eq!(lib.validate(Some("a"), "Deploy", "make deploy"), Ok(()));
        assert!(matches!(lib.validate(None, "New", "\n\n"), Err(Invalid::Text(_))));
        assert!(matches!(lib.validate(None, "New", "   \n"), Err(Invalid::Text(_))));
        let big = "x".repeat(MAX_TEXT + 1);
        assert!(matches!(lib.validate(None, "Big", &big), Err(Invalid::Text(_))));
        assert!(matches!(lib.validate(None, "a\u{7}b", "x"), Err(Invalid::Name(_))));
        assert_eq!(lib.validate(None, "Two lines", "a\nb"), Ok(()));
    }

    #[test]
    fn search_matches_name_then_text() {
        let lib = Library {
            snippets: vec![
                snip("1", "Restart nginx", "sudo systemctl restart nginx"),
                snip("2", "Logs", "journalctl -u nginx -f"),
                snip("3", "Disk", "df -h"),
            ],
        };
        let ids = |q: &str| lib.search(q).iter().map(|s| s.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(""), ["1", "2", "3"]);
        assert_eq!(ids("NGINX"), ["1", "2"]);
        assert_eq!(ids("nginx journal"), ["2"]);
        assert_eq!(ids("zzz"), Vec::<String>::new());
    }

    #[test]
    fn round_trips_multiline_text_through_the_file() {
        let dir = TempDir::new();
        let path = dir.path().join("cfg/snippets.toml");
        assert_eq!(load_from(&path).unwrap(), Library::default());
        let text = "for h in a b; do\n  ssh \"$h\" 'uptime'\ndone\n# «ñ» \\ \"\"\" end";
        edit_at(&path, |lib| {
            lib.upsert(snip("x", "Loop", text));
            Ok(())
        })
        .unwrap();
        let lib = load_from(&path).unwrap();
        assert_eq!(lib.snippets, vec![snip("x", "Loop", text)]);
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // Rename keeps its place; removal leaves an empty, still readable file.
        edit_at(&path, |lib| {
            lib.upsert(snip("x", "Loop 2", text));
            Ok(())
        })
        .unwrap();
        assert_eq!(load_from(&path).unwrap().snippets[0].name, "Loop 2");
        assert!(edit_at(&path, |lib| Ok(lib.remove("x"))).unwrap());
        assert!(!edit_at(&path, |lib| Ok(lib.remove("x"))).unwrap());
        assert_eq!(load_from(&path).unwrap(), Library::default());
    }

    #[test]
    fn a_broken_file_is_never_overwritten() {
        let dir = TempDir::new();
        let path = dir.path().join("snippets.toml");
        std::fs::write(&path, "[[snippet]\nname = ").unwrap();
        assert!(load_from(&path).is_err());
        assert!(
            edit_at(&path, |lib| {
                lib.upsert(snip("a", "A", "a"));
                Ok(())
            })
            .is_err()
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "[[snippet]\nname = ");
    }

    #[test]
    fn old_files_without_text_still_load() {
        let lib: Library = toml::from_str("[[snippet]]\nid = \"a\"\nname = \"A\"\n").unwrap();
        assert_eq!(lib.snippets, vec![snip("a", "A", "")]);
        let empty: Library = toml::from_str("").unwrap();
        assert!(empty.snippets.is_empty());
        assert_eq!(toml::to_string(&empty).unwrap(), "");
    }

    #[test]
    fn summary_shows_the_first_line() {
        assert_eq!(summary("\n  ls -la  \n"), "ls -la");
        assert_eq!(summary("a\nb"), "a…");
        assert_eq!(summary(&"x".repeat(100)).chars().count(), 81);
    }
}
