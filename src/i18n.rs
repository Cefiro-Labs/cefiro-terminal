//! Interface language. Every text the user sees is written in English in the
//! code and wrapped in [`tr!`]; other languages translate each English text in
//! `locales/<code>.toml` (`"English text" = "Translation"`). A text with no
//! translation shows in English, so a missing line never breaks anything.
//!
//! To add a language: add a variant to [`Lang`], its files under `locales/`
//! and `locales/vm/`, and a line to [`Lang::table`] and [`Lang::vm_table`].
//! The test `every_text_is_translated` lists the texts of `src/` that a
//! language file is missing, and the lines of a language file whose text is
//! in no source file.
//!
//! The gateway VM's own messages (`msg!` in `vm/`) are translated apart, in
//! `locales/vm/<code>.toml` ([`Lang::vm_table`], see `vm_text.rs`).
//!
//! Declared first in `main.rs` with `#[macro_use]`, so `tr!` works in every
//! module.
//!
//! Format texts work like `format!`, with the arguments evaluated in the
//! caller: `tr!("Delete “{}”?", name)` or `tr!("Port {port} is busy", port = p)`.
//! Placeholders take no format spec (`{:?}`, `{e:#}`): format those values
//! first, so a translation only has to keep the names and the order.

use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    English,
    Spanish,
}

impl Lang {
    pub const ALL: [Lang; 2] = [Lang::English, Lang::Spanish];

    /// The code saved in `settings.toml`.
    pub fn code(self) -> &'static str {
        match self {
            Lang::English => "en",
            Lang::Spanish => "es",
        }
    }

    /// The language's own name, the same in every language.
    pub fn name(self) -> &'static str {
        match self {
            Lang::English => "English",
            Lang::Spanish => "Español",
        }
    }

    /// English for an unknown or empty code.
    pub fn from_code(code: &str) -> Lang {
        Lang::ALL
            .into_iter()
            .find(|l| l.code() == code)
            .unwrap_or(Lang::English)
    }

    /// The translations, `None` for English.
    fn table(self) -> Option<&'static HashMap<String, &'static str>> {
        static ES: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
        match self {
            Lang::English => None,
            Lang::Spanish => Some(ES.get_or_init(|| parse(include_str!("../locales/es.toml")))),
        }
    }

    /// The translations of the gateway VM's messages, `None` for English.
    pub fn vm_table(self) -> Option<&'static HashMap<String, &'static str>> {
        static ES: OnceLock<HashMap<String, &'static str>> = OnceLock::new();
        match self {
            Lang::English => None,
            Lang::Spanish => Some(ES.get_or_init(|| parse(include_str!("../locales/vm/es.toml")))),
        }
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Switch the interface language (texts already on screen change when they
/// are drawn again).
pub fn set(lang: Lang) {
    let i = Lang::ALL.iter().position(|l| *l == lang).unwrap_or(0);
    CURRENT.store(i as u8, Ordering::Relaxed);
}

pub fn current() -> Lang {
    Lang::ALL
        .get(CURRENT.load(Ordering::Relaxed) as usize)
        .copied()
        .unwrap_or(Lang::English)
}

/// A language file: a TOML table of English text to translation. The values
/// live for the whole run, so lookups hand out `&'static str`.
fn parse(text: &str) -> HashMap<String, &'static str> {
    let table: toml::Table = match toml::from_str(text) {
        Ok(t) => t,
        Err(e) => {
            eprintln!("cefiro-terminal: language file: {e}");
            return HashMap::new();
        }
    };
    table
        .into_iter()
        .filter_map(|(k, v)| match v {
            toml::Value::String(s) => Some((k, &*Box::leak(s.into_boxed_str()))),
            _ => None,
        })
        .collect()
}

/// `english` in the current language.
pub fn tr(english: &'static str) -> &'static str {
    tr_in(current(), english)
}

pub fn tr_in(lang: Lang, english: &'static str) -> &'static str {
    lang.table().and_then(|t| t.get(english).copied()).unwrap_or(english)
}

/// Fill a translated template: `{}` takes the next unnamed argument, `{name}`
/// the argument called `name`; `{{` and `}}` are literal braces.
pub fn fill(template: &str, args: &[(&str, String)]) -> String {
    let mut out = String::with_capacity(template.len() + 16);
    let mut next = args.iter().filter(|(n, _)| n.is_empty());
    let mut chars = template.char_indices().peekable();
    while let Some((i, c)) = chars.next() {
        match c {
            '{' if chars.peek().map(|(_, c)| *c) == Some('{') => {
                chars.next();
                out.push('{');
            }
            '}' if chars.peek().map(|(_, c)| *c) == Some('}') => {
                chars.next();
                out.push('}');
            }
            '{' => {
                let rest = &template[i + 1..];
                let Some(end) = rest.find('}') else {
                    out.push_str(&template[i..]);
                    break;
                };
                let name = &rest[..end];
                let value = if name.is_empty() {
                    next.next().map(|(_, v)| v.as_str())
                } else {
                    args.iter().find(|(n, _)| *n == name).map(|(_, v)| v.as_str())
                };
                out.push_str(value.unwrap_or(""));
                for _ in 0..name.chars().count() + 1 {
                    chars.next();
                }
            }
            c => out.push(c),
        }
    }
    out
}

/// A text in the current language. With arguments, a `String` filled like
/// `format!` (see the module docs); without, a `&'static str`.
macro_rules! tr {
    ($text:literal $(,)?) => {
        $crate::i18n::tr($text)
    };
    ($text:literal, $($args:tt)+) => {
        $crate::i18n::fill($crate::i18n::tr($text), &tr_args!(@acc [] $($args)+))
    };
}

/// The arguments of [`tr!`]: `expr` or `name = expr`, each shown with `Display`.
macro_rules! tr_args {
    (@acc [$($out:tt)*]) => { [$($out)*] };
    (@acc [$($out:tt)*] $name:ident = $value:expr $(, $($rest:tt)*)?) => {
        tr_args!(@acc [$($out)* (stringify!($name), ($value).to_string()),] $($($rest)*)?)
    };
    (@acc [$($out:tt)*] $value:expr $(, $($rest:tt)*)?) => {
        tr_args!(@acc [$($out)* ("", ($value).to_string()),] $($($rest)*)?)
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fills_templates() {
        let args = [("", "a".to_string()), ("port", "22".to_string()), ("", "b".to_string())];
        assert_eq!(fill("{} on {port}, then {} {{x}}", &args), "a on 22, then b {x}");
        assert_eq!(fill("no args", &[]), "no args");
        assert_eq!(fill("«{missing}»", &[]), "«»");
        assert_eq!(fill("ñ {} é", &[("", "ü".into())]), "ñ ü é");
        let name = "web";
        assert_eq!(tr!("Gateway {} and {n}", name, n = 3), "Gateway web and 3");
    }

    #[test]
    fn finds_texts_in_source() {
        let src = "a(tr!(\"One\")); b(tr!(\n    \"Two {}\",\n    x\n)); tr!(not_a_text); tr!(\"say \\\"hi\\\"\")";
        assert_eq!(tr_literals(src), ["One", "Two {}", "say \"hi\""]);
        let vm = "Err(msg!(\"no {x}\")); emsg!(\"not this\"); log(&msg!(\n  \"VM ready\"))";
        assert_eq!(literals(vm, "msg!("), ["no {x}", "VM ready"]);
        let all = concat!(
            "const A: &str = \"plain\"; // not \"this\"\n",
            "/* nor \"this\" /* nor */ \"this\" */ let q = '\"'; let l: &'static str = r#\"raw \"text\"\"#;\n",
            "x(b'\\'', '\\u{41}', \"after {}\", br\"bytes\", for_r, tr!(\"a \\\n   text\"))",
        );
        assert_eq!(
            string_literals(all),
            ["plain", "raw \"text\"", "after {}", "bytes", "a text"]
        );
    }

    #[test]
    fn languages_round_trip() {
        for l in Lang::ALL {
            assert_eq!(Lang::from_code(l.code()), l);
        }
        assert_eq!(Lang::from_code("xx"), Lang::English);
        assert_eq!(tr_in(Lang::English, "Cancel"), "Cancel");
        assert_eq!(tr_in(Lang::Spanish, "Cancel"), "Cancelar");
        assert_eq!(
            tr_in(Lang::Spanish, "a text nobody translated"),
            "a text nobody translated"
        );
    }

    /// Every `tr!("…")` text in `src/` has its line in each language file,
    /// and every placeholder of a text is in its translation. Every line of
    /// a language file is a text of `src/`: one of `tr!`, or one written
    /// elsewhere (a constant, a table) and translated where it is shown.
    #[test]
    fn every_text_is_translated() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut texts = std::collections::BTreeSet::new();
        let mut written = std::collections::HashSet::new();
        let mut dirs = vec![dir];
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                    continue;
                }
                // This file's examples are not texts of the interface.
                if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("i18n.rs") {
                    let src = std::fs::read_to_string(&path).unwrap();
                    texts.extend(tr_literals(&src));
                    written.extend(string_literals(&src));
                }
            }
        }
        assert!(texts.len() > 100, "found only {} texts", texts.len());
        // Both ways of reading the sources agree, or the lines found unused
        // below would be a mistake of this test.
        let unseen: Vec<&String> = texts.iter().filter(|t| !written.contains(*t)).collect();
        assert!(unseen.is_empty(), "string_literals misses {unseen:#?}");
        for lang in Lang::ALL {
            let Some(table) = lang.table() else { continue };
            let missing: Vec<&String> = texts.iter().filter(|t| !table.contains_key(*t)).collect();
            assert!(
                missing.is_empty(),
                "{} lacks {} texts: {missing:#?}",
                lang.name(),
                missing.len()
            );
            let mut unused: Vec<&String> = table.keys().filter(|k| !written.contains(*k)).collect();
            unused.sort();
            assert!(
                unused.is_empty(),
                "{} has {} texts that no source file has: {unused:#?}",
                lang.name(),
                unused.len()
            );
            for (en, tr) in table.iter() {
                assert_eq!(
                    placeholders(en),
                    placeholders(tr),
                    "{}: placeholders of «{en}»",
                    lang.name()
                );
            }
        }
    }

    /// Every `msg!("…")` text of the gateway VM (`vm/agent`, `vm/vmm`, `vm/proto`) has
    /// its line in each language's `locales/vm/` file, and only those, with
    /// the same placeholders; each has words besides them, and plain
    /// placeholders, so `vm_text` can find it in a log line.
    #[test]
    fn every_vm_message_is_translated() {
        let vm = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vm");
        let mut texts = std::collections::BTreeSet::new();
        for dir in ["agent/src", "vmm/src", "proto/src"] {
            for entry in std::fs::read_dir(vm.join(dir)).unwrap() {
                let path = entry.unwrap().path();
                if path.extension().is_some_and(|e| e == "rs") {
                    let src = std::fs::read_to_string(&path).unwrap();
                    texts.extend(literals(&src, "msg!("));
                }
            }
        }
        assert!(texts.len() > 50, "found only {} messages", texts.len());
        for t in &texts {
            assert!(
                placeholders(t).iter().all(|p| !p.contains(':')),
                "«{t}»: format the value first, the placeholder must be plain"
            );
            let words: String = t.split('{').map(|p| p.split_once('}').map_or(p, |(_, w)| w)).collect();
            assert!(words.contains(char::is_alphabetic), "«{t}» has no words: use format!");
        }
        for lang in Lang::ALL {
            let Some(table) = lang.vm_table() else { continue };
            let missing: Vec<&String> = texts.iter().filter(|t| !table.contains_key(*t)).collect();
            assert!(
                missing.is_empty(),
                "{} lacks {} VM messages: {missing:#?}",
                lang.name(),
                missing.len()
            );
            let stale: Vec<&String> = table.keys().filter(|k| !texts.contains(*k)).collect();
            assert!(
                stale.is_empty(),
                "{} has VM messages nobody writes: {stale:#?}",
                lang.name()
            );
            for (en, tr) in table.iter() {
                assert_eq!(
                    placeholders(en),
                    placeholders(tr),
                    "{}: placeholders of «{en}»",
                    lang.name()
                );
            }
        }
    }

    /// The `{…}` of a template, sorted (named ones may move; unnamed keep
    /// their order, which the test cannot check).
    fn placeholders(t: &str) -> Vec<String> {
        let t = t.replace("{{", "").replace("}}", "");
        let mut v: Vec<String> = t
            .split('{')
            .skip(1)
            .filter_map(|p| p.split_once('}').map(|(n, _)| n.to_string()))
            .collect();
        v.sort();
        v
    }

    /// The texts of the `tr!("…")` calls in some source, unescaped.
    fn tr_literals(src: &str) -> Vec<String> {
        literals(src, "tr!(")
    }

    /// The texts that open the calls of a macro (`marker` is `"tr!("`, say)
    /// in some source, unescaped.
    fn literals(src: &str, marker: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut rest = src;
        while let Some(i) = rest.find(marker) {
            // A word that ends like the macro (`str!(`) is not a call of it.
            let call = !rest[..i].ends_with(|c: char| c.is_alphanumeric() || c == '_');
            // rustfmt may leave a long text on the line after `tr!(`.
            rest = rest[i + marker.len()..].trim_start();
            if !call {
                continue;
            }
            let Some(text) = rest.strip_prefix('"') else { continue };
            rest = text;
            out.push(unescaped(&mut rest.chars()));
        }
        out
    }

    /// The text of a string literal, unescaped: `chars` starts after its
    /// opening quote and is left after its closing one.
    fn unescaped(chars: &mut std::str::Chars) -> String {
        let mut s = String::new();
        while let Some(c) = chars.next() {
            match c {
                '"' => break,
                '\\' => match chars.next() {
                    Some('n') => s.push('\n'),
                    Some('t') => s.push('\t'),
                    Some('"') => s.push('"'),
                    Some('\\') => s.push('\\'),
                    Some('\'') => s.push('\''),
                    // A line continuation skips the newline and the indentation.
                    Some('\n') => {
                        let skipped: String = chars.clone().take_while(|c| c.is_whitespace()).collect();
                        for _ in 0..skipped.chars().count() {
                            chars.next();
                        }
                    }
                    Some(o) => {
                        s.push('\\');
                        s.push(o);
                    }
                    None => {}
                },
                c => s.push(c),
            }
        }
        s
    }

    /// Every string literal of some source, unescaped (raw ones as they
    /// are): the texts of `tr!` and the ones written in constants and tables.
    /// Comments, characters and lifetimes are stepped over, since a quote in
    /// one of them is not the start of a text.
    fn string_literals(src: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut chars = src.chars();
        // The two characters before this one.
        let mut before = [' '; 2];
        let word = |c: char| c.is_alphanumeric() || c == '_';
        while let Some(c) = chars.next() {
            let rest = chars.as_str();
            // `r"…"` and `r#"…"#`, also after a `b`, but not a word that ends in r.
            let raw = c == 'r' && (!word(before[1]) || (before[1] == 'b' && !word(before[0])));
            before = [before[1], c];
            match c {
                '/' if rest.starts_with('/') => {
                    chars = rest[rest.find('\n').unwrap_or(rest.len())..].chars();
                }
                '/' if rest.starts_with('*') => {
                    // Block comments nest.
                    let (mut depth, mut at) = (1, 1);
                    while depth > 0 && at < rest.len() {
                        match &rest.as_bytes()[at..] {
                            [b'/', b'*', ..] => (depth, at) = (depth + 1, at + 2),
                            [b'*', b'/', ..] => (depth, at) = (depth - 1, at + 2),
                            _ => at += 1,
                        }
                    }
                    chars = rest.get(at..).unwrap_or("").chars();
                }
                '"' => out.push(unescaped(&mut chars)),
                'r' if raw => {
                    let hashes = rest.len() - rest.trim_start_matches('#').len();
                    let Some(body) = rest[hashes..].strip_prefix('"') else {
                        continue;
                    };
                    let close = format!("\"{}", &rest[..hashes]);
                    let end = body.find(&close).unwrap_or(body.len());
                    out.push(body[..end].to_string());
                    chars = body.get(end + close.len()..).unwrap_or("").chars();
                }
                '\'' => {
                    let mut ahead = rest.chars();
                    match ahead.next() {
                        // An escaped character: up to its closing quote.
                        Some('\\') => {
                            ahead.next();
                            let tail = ahead.as_str();
                            if let Some(end) = tail.find('\'') {
                                chars = tail[end + 1..].chars();
                            }
                        }
                        Some(_) if ahead.as_str().starts_with('\'') => {
                            ahead.next();
                            chars = ahead;
                        }
                        // A lifetime or a label.
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        out
    }
}
