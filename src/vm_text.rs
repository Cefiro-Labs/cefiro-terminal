//! Messages of the gateway micro-VM in the interface language. The agent and
//! the daemon (`vm/`) write theirs in English, wrapped in `msg!`, both in
//! their logs and in their answers; the app translates them where it shows
//! them, with the texts of `locales/vm/<code>.toml`, so the VM's logs follow
//! a change of language without restarting it. A message may hold another
//! (`"can't launch {}: {e}"`): its values are translated too. What others
//! write (the kernel, gvproxy, the VPN clients), and any text no message
//! matches, shows as it is.
//!
//! The test `i18n::tests::every_vm_message_is_translated` lists the messages
//! a language file is missing.

use std::collections::HashMap;
use std::sync::OnceLock;

use crate::i18n::{self, Lang};

/// What starts a log line before its message: the program that wrote it.
const WRITERS: [&str; 3] = [
    "cefiro-terminal-vm-agent: ",
    "cefiro-terminal-vmm: ",
    "cefiro-terminal --vmd: ",
];

/// How deep messages nest inside one another.
const MAX_DEPTH: u8 = 4;

#[derive(Debug, PartialEq)]
enum Part {
    Text(String),
    /// A placeholder: `""` for `{}`, else its name.
    Hole(String),
}

struct Template {
    parts: Vec<Part>,
    translation: &'static str,
}

/// The messages of one language, ready to match.
struct Catalog {
    /// Texts without placeholders.
    exact: HashMap<&'static str, &'static str>,
    /// Texts with placeholders, the most specific (most text) first.
    templates: Vec<Template>,
}

impl Catalog {
    fn new(table: &'static HashMap<String, &'static str>) -> Catalog {
        let mut exact = HashMap::new();
        let mut templates = Vec::new();
        for (english, translation) in table {
            let parts = parse(english);
            if parts.iter().all(|p| matches!(p, Part::Text(_))) {
                exact.insert(english.as_str(), *translation);
            } else if usable(&parts) {
                templates.push(Template { parts, translation });
            }
        }
        templates.sort_by_key(|t| std::cmp::Reverse(text_len(&t.parts)));
        Catalog { exact, templates }
    }

    fn translate(&self, text: &str, depth: u8) -> String {
        if let Some(t) = self.exact.get(text) {
            return t.to_string();
        }
        if depth < MAX_DEPTH && text.len() <= 1024 {
            let mut values = Vec::new();
            for t in &self.templates {
                values.clear();
                if capture(&t.parts, text, &mut values) {
                    let args: Vec<(&str, String)> = values
                        .iter()
                        .map(|(name, value)| (*name, self.translate(value, depth + 1)))
                        .collect();
                    return i18n::fill(t.translation, &args);
                }
            }
        }
        text.to_string()
    }

    fn translate_line(&self, line: &str) -> String {
        let (lead, message) = split_lead(line);
        format!("{lead}{}", self.translate(message, 0))
    }
}

/// The catalog of `lang`, `None` for English (the messages' own language).
fn catalog(lang: Lang) -> Option<&'static Catalog> {
    static CATALOGS: [OnceLock<Option<Catalog>>; Lang::ALL.len()] = [const { OnceLock::new() }; Lang::ALL.len()];
    let i = Lang::ALL.iter().position(|l| *l == lang)?;
    CATALOGS[i].get_or_init(|| lang.vm_table().map(Catalog::new)).as_ref()
}

/// A message of the VM (an error it answered, say) in the interface
/// language.
pub fn translate(text: &str) -> String {
    match catalog(i18n::current()) {
        Some(c) => c.translate(text, 0),
        None => text.to_string(),
    }
}

/// A line of a VM log in the interface language. What starts it (the time
/// `[12:00:01] `, a gateway `[id] `, the program `cefiro-terminal-vm-agent: `) stays.
pub fn translate_line(line: &str) -> String {
    match catalog(i18n::current()) {
        Some(c) => c.translate_line(line),
        None => line.to_string(),
    }
}

/// Why a tunnel is down, from its state in the VM (`down (pid 12 exited)`),
/// in the interface language: what is in the brackets, or the whole state.
pub fn down_reason(state: &str) -> String {
    translate(state_detail(state))
}

/// What is in the brackets of a `down (…)` state, or the whole state.
fn state_detail(state: &str) -> &str {
    state
        .strip_prefix("down (")
        .and_then(|s| s.strip_suffix(')'))
        .unwrap_or(state)
}

/// `line` split into what starts it and its message.
fn split_lead(line: &str) -> (&str, &str) {
    let mut at = 0;
    loop {
        let rest = &line[at..];
        if let Some(r) = WRITERS.iter().find_map(|w| rest.strip_prefix(w)) {
            at = line.len() - r.len();
            continue;
        }
        // `[12:00:01] ` or `[gateway-id] `: one word in brackets.
        if let Some(r) = rest.strip_prefix('[')
            && let Some(end) = r.find("] ")
            && end > 0
            && end <= 64
            && !r[..end].contains(char::is_whitespace)
        {
            at += end + 3;
            continue;
        }
        return line.split_at(at);
    }
}

/// A message's text and placeholders; `{{` and `}}` are literal braces.
fn parse(template: &str) -> Vec<Part> {
    let mut parts = Vec::new();
    let mut text = String::new();
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                text.push('{');
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                text.push('}');
            }
            '{' => {
                let name: String = chars.by_ref().take_while(|c| *c != '}').collect();
                if !text.is_empty() {
                    parts.push(Part::Text(std::mem::take(&mut text)));
                }
                parts.push(Part::Hole(name));
            }
            c => text.push(c),
        }
    }
    if !text.is_empty() {
        parts.push(Part::Text(text));
    }
    parts
}

/// Whether a template can be told apart: some words, and never two
/// placeholders in a row (nothing would say where one ends).
fn usable(parts: &[Part]) -> bool {
    let words = parts
        .iter()
        .any(|p| matches!(p, Part::Text(t) if t.contains(char::is_alphabetic)));
    words && !parts.windows(2).any(|w| matches!(w, [Part::Hole(_), Part::Hole(_)]))
}

fn text_len(parts: &[Part]) -> usize {
    parts
        .iter()
        .map(|p| match p {
            Part::Text(t) => t.len(),
            Part::Hole(_) => 0,
        })
        .sum()
}

/// Whether `text` is the template `parts`, with the value of each
/// placeholder pushed to `values`. A placeholder takes the shortest value
/// that lets the rest match, so the last one keeps any `": "` of a nested
/// error.
fn capture<'t, 's>(parts: &'t [Part], text: &'s str, values: &mut Vec<(&'t str, &'s str)>) -> bool {
    capture_bounded(parts, text, values, &mut 2048)
}

fn capture_bounded<'t, 's>(
    parts: &'t [Part],
    text: &'s str,
    values: &mut Vec<(&'t str, &'s str)>,
    budget: &mut usize,
) -> bool {
    if *budget == 0 {
        return false;
    }
    *budget -= 1;
    match parts {
        [] => text.is_empty(),
        [Part::Text(t), rest @ ..] => text
            .strip_prefix(t.as_str())
            .is_some_and(|after| capture_bounded(rest, after, values, budget)),
        [Part::Hole(name)] => {
            values.push((name, text));
            true
        }
        [Part::Hole(name), rest @ ..] => {
            let Some(Part::Text(next)) = rest.first() else {
                return false;
            };
            let kept = values.len();
            for (i, _) in text.match_indices(next.as_str()) {
                values.push((name, &text[..i]));
                if capture_bounded(rest, &text[i..], values, budget) {
                    return true;
                }
                values.truncate(kept);
                if *budget == 0 {
                    return false;
                }
            }
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Catalog, MAX_DEPTH, Part, capture, parse, split_lead, state_detail};
    use crate::i18n::Lang;
    use std::collections::HashMap;

    fn catalog(lines: &[(&str, &'static str)]) -> Catalog {
        let table: HashMap<String, &'static str> = lines.iter().map(|(k, v)| (k.to_string(), *v)).collect();
        Catalog::new(Box::leak(Box::new(table)))
    }

    fn sample() -> Catalog {
        catalog(&[
            ("shutting down", "apagando"),
            ("the server", "el servidor"),
            ("VM ready in {} s (agent {})", "VM lista en {} s (agente {})"),
            (
                "{what} contains control characters",
                "{what} contiene caracteres de control",
            ),
            ("can't launch {}: {e}", "no se puede lanzar {}: {e}"),
            ("fork failed", "fork falló"),
            (
                "fatal error at start: {e}; shutting down",
                "error fatal al iniciar: {e}; apagando",
            ),
            ("{} has no addresses", "{} no tiene direcciones"),
            ("{name} has no addresses at all", "{name} no tiene ninguna dirección"),
        ])
    }

    #[test]
    fn parses_templates() {
        assert_eq!(
            parse("a {} b {name} {{c}}"),
            [
                Part::Text("a ".into()),
                Part::Hole("".into()),
                Part::Text(" b ".into()),
                Part::Hole("name".into()),
                Part::Text(" {c}".into()),
            ]
        );
    }

    #[test]
    fn captures_shortest_values() {
        let parts = parse("can't launch {}: {e}");
        let mut v = Vec::new();
        assert!(capture(&parts, "can't launch ip: x: y", &mut v));
        assert_eq!(v, [("", "ip"), ("e", "x: y")]);
        v.clear();
        assert!(!capture(&parts, "can launch ip: x", &mut v));
        assert!(v.is_empty());
    }

    #[test]
    fn translates_messages() {
        let c = sample();
        assert_eq!(c.translate("shutting down", 0), "apagando");
        assert_eq!(
            c.translate("VM ready in 0.5 s (agent 0.6.0)", 0),
            "VM lista en 0.5 s (agente 0.6.0)"
        );
        // Values that are messages too.
        assert_eq!(
            c.translate("the server contains control characters", 0),
            "el servidor contiene caracteres de control"
        );
        assert_eq!(
            c.translate("fatal error at start: fork failed; shutting down", 0),
            "error fatal al iniciar: fork falló; apagando"
        );
        // The most specific message wins.
        assert_eq!(
            c.translate("x has no addresses at all", 0),
            "x no tiene ninguna dirección"
        );
        assert_eq!(c.translate("x has no addresses", 0), "x no tiene direcciones");
        // Not a message: as it is.
        assert_eq!(c.translate("Peer Connection Initiated", 0), "Peer Connection Initiated");
        assert_eq!(c.translate("", 0), "");
    }

    #[test]
    fn nesting_is_bounded() {
        let c = catalog(&[("a {}", "b {}")]);
        let deep = "a ".repeat(10) + "z";
        let out = c.translate(&deep, 0);
        assert!(out.starts_with(&"b ".repeat(usize::from(MAX_DEPTH))), "{out}");
    }

    #[test]
    fn keeps_what_starts_a_line() {
        assert_eq!(split_lead("[13:52:02] VM ready"), ("[13:52:02] ", "VM ready"));
        assert_eq!(
            split_lead("cefiro-terminal-vm-agent: shutting down"),
            ("cefiro-terminal-vm-agent: ", "shutting down")
        );
        assert_eq!(
            split_lead("[gw.ab12] cefiro-terminal-vm-agent: x"),
            ("[gw.ab12] cefiro-terminal-vm-agent: ", "x")
        );
        assert_eq!(split_lead("[not a prefix] x"), ("", "[not a prefix] x"));
        assert_eq!(split_lead("[] x"), ("", "[] x"));
        assert_eq!(split_lead("plain"), ("", "plain"));
    }

    /// Lines the VM writes, with the real Spanish texts.
    #[test]
    fn translates_vm_logs() {
        let c = super::catalog(Lang::Spanish).unwrap();
        for (line, es) in [
            (
                "[09:14:17] VM ready in 0.5 s (agent 0.6.0)",
                "[09:14:17] VM lista en 0.5 s (agente 0.6.0)",
            ),
            (
                "[14:16:34] the Mac's network changed (no network): clock set and 0 tunnels renewed",
                "[14:16:34] la red del Mac ha cambiado (sin red): hora puesta y 0 túneles renovados",
            ),
            (
                "cefiro-terminal-vm-agent: network ready (192.168.127.2/24 via 192.168.127.1)",
                "cefiro-terminal-vm-agent: red lista (192.168.127.2/24 vía 192.168.127.1)",
            ),
            (
                "cefiro-terminal-vm-agent: tunnel up, DNS: none",
                "cefiro-terminal-vm-agent: túnel activo, DNS: ninguno",
            ),
            (
                "[probe2.x] the WireGuard configuration has no [Peer]",
                "[probe2.x] la configuración WireGuard no tiene ningún [Peer]",
            ),
            (
                "the user contains invalid control characters",
                "el usuario contiene caracteres de control no válidos",
            ),
            ("Enter your OTP code (answered)", "Enter your OTP code (respondido)"),
            // A VPN client's own line.
            ("Initialization Sequence Completed", "Initialization Sequence Completed"),
        ] {
            assert_eq!(c.translate_line(line), es);
        }
        assert_eq!(c.translate(state_detail("down (pid 12 exited)"), 0), "pid 12 terminó");
        assert_eq!(state_detail("down"), "down");
    }

    #[test]
    fn ambiguous_templates_are_left_out() {
        let c = catalog(&[("{}", "x {}"), ("{a}{b} words", "palabras"), ("{}: {}", "{} - {}")]);
        assert!(c.templates.is_empty());
        assert_eq!(c.translate("any: thing", 0), "any: thing");
    }
}
