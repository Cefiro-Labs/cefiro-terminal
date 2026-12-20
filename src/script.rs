//! Login scripts: wait for some output, then type a reply (Tabby's
//! "expect / send"). Works for every profile kind, since it watches the
//! screen output and writes like the keyboard does.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// Text to wait for; `/regex/` for a regular expression; empty = right away.
    pub expect: String,
    /// What to type (escapes: \n \r \t \e \\); Enter is added after it.
    pub send: String,
}

/// Feeds on output, yields what to type.
pub struct Runner {
    steps: Vec<(Matcher, Vec<u8>)>,
    next: usize,
    buf: String,
    ansi: Ansi,
    /// Bytes of a UTF-8 character still waiting for the rest.
    pending: Vec<u8>,
}

enum Matcher {
    Now,
    Text(String),
    Regex(regex::Regex),
}

#[derive(Default, Clone, Copy, PartialEq)]
enum Ansi {
    #[default]
    Text,
    Esc,
    EscSkip1,
    Csi,
    Osc,
    OscEsc,
    Str,
    StrEsc,
}

/// "\n", "\t", "\e" and friends.
pub fn unescape(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            let mut b = [0; 4];
            out.extend(c.encode_utf8(&mut b).as_bytes());
            continue;
        }
        match it.next() {
            Some('n') => out.push(b'\n'),
            Some('r') => out.push(b'\r'),
            Some('t') => out.push(b'\t'),
            Some('e') => out.push(0x1b),
            Some('\\') => out.push(b'\\'),
            Some(o) => {
                out.push(b'\\');
                let mut b = [0; 4];
                out.extend(o.encode_utf8(&mut b).as_bytes());
            }
            None => out.push(b'\\'),
        }
    }
    out
}

/// Length of an unfinished UTF-8 sequence at the end of `data` (0 if none).
fn incomplete_utf8_tail(data: &[u8]) -> usize {
    for back in 1..=data.len().min(3) {
        let b = data[data.len() - back];
        if b & 0b1100_0000 == 0b1000_0000 {
            continue; // continuation byte: keep looking for its lead
        }
        let need = match b {
            0xC0..=0xDF => 2,
            0xE0..=0xEF => 3,
            0xF0..=0xF7 => 4,
            _ => 1,
        };
        return if need > back { back } else { 0 };
    }
    0
}

impl Runner {
    pub fn new(steps: &[Step]) -> Result<Runner, String> {
        let mut v = Vec::new();
        for s in steps {
            let m = match s.expect.as_str() {
                "" => Matcher::Now,
                e if e.len() > 2 && e.starts_with('/') && e.ends_with('/') => Matcher::Regex(
                    regex::Regex::new(&e[1..e.len() - 1]).map_err(|err| format!("regex \"{e}\": {err}"))?,
                ),
                e => Matcher::Text(e.to_string()),
            };
            let mut send = unescape(&s.send);
            send.push(b'\r');
            v.push((m, send));
        }
        Ok(Runner {
            steps: v,
            next: 0,
            buf: String::new(),
            ansi: Ansi::Text,
            pending: Vec::new(),
        })
    }

    pub fn done(&self) -> bool {
        self.next >= self.steps.len()
    }

    /// Strip escape sequences so prompts match however they are colored.
    fn push_plain(&mut self, bytes: &[u8]) {
        // A multi-byte character can be split between two reads: hold its
        // first bytes back until the rest arrives.
        let mut data = std::mem::take(&mut self.pending);
        data.extend_from_slice(bytes);
        let keep = incomplete_utf8_tail(&data);
        self.pending = data.split_off(data.len() - keep);
        let text = String::from_utf8_lossy(&data);
        for c in text.chars() {
            self.ansi = match (self.ansi, c) {
                (Ansi::Text, '\x1b') => Ansi::Esc,
                (Ansi::Text, c) => {
                    if c == '\n' || c == '\r' || !c.is_control() {
                        self.buf.push(c);
                    }
                    Ansi::Text
                }
                (Ansi::Esc, '[') => Ansi::Csi,
                (Ansi::Esc, ']') => Ansi::Osc,
                (Ansi::Esc, 'P' | 'X' | '^' | '_') => Ansi::Str,
                (Ansi::Esc, '(' | ')' | '*' | '+' | '#' | '%') => Ansi::EscSkip1,
                (Ansi::Esc, _) => Ansi::Text,
                (Ansi::EscSkip1, _) => Ansi::Text,
                (Ansi::Csi, c) if ('@'..='~').contains(&c) => Ansi::Text,
                (Ansi::Csi, _) => Ansi::Csi,
                (Ansi::Osc, '\x07') => Ansi::Text,
                (Ansi::Osc, '\x1b') => Ansi::OscEsc,
                (Ansi::Osc, _) => Ansi::Osc,
                (Ansi::OscEsc, '\\') => Ansi::Text,
                (Ansi::OscEsc, '\x1b') => Ansi::OscEsc,
                (Ansi::OscEsc, _) => Ansi::Osc,
                (Ansi::Str, '\x1b') => Ansi::StrEsc,
                (Ansi::Str, _) => Ansi::Str,
                (Ansi::StrEsc, '\\') => Ansi::Text,
                (Ansi::StrEsc, '\x1b') => Ansi::StrEsc,
                (Ansi::StrEsc, _) => Ansi::Str,
            };
        }
    }

    /// New output; returns what to type now (possibly several steps).
    pub fn feed(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.push_plain(bytes);
        let mut out = Vec::new();
        while let Some((m, send)) = self.steps.get(self.next) {
            let end = match m {
                Matcher::Now => Some(0),
                Matcher::Text(t) => self.buf.find(t.as_str()).map(|i| i + t.len()),
                Matcher::Regex(r) => r.find(&self.buf).map(|m| m.end()),
            };
            let Some(end) = end else { break };
            out.push(send.clone());
            self.buf.drain(..end);
            self.next += 1;
        }
        // Keep the tail only.
        if self.buf.len() > 16 * 1024 {
            let cut = self.buf.len() - 8 * 1024;
            let cut = (cut..self.buf.len())
                .find(|i| self.buf.is_char_boundary(*i))
                .unwrap_or(0);
            self.buf.drain(..cut);
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(e: &str, s: &str) -> Step {
        Step {
            expect: e.into(),
            send: s.into(),
        }
    }

    #[test]
    fn steps_in_order() {
        let mut r = Runner::new(&[
            step("login:", "ana"),
            step("/[Pp]assword: ?$/", "s3cr3t"),
            step("$ ", "cd /srv\\tx"),
        ])
        .unwrap();
        assert!(r.feed(b"Bienvenido\r\nlog").is_empty());
        assert_eq!(r.feed(b"in: "), vec![b"ana\r".to_vec()]);
        // Colored prompt, split oddly.
        assert_eq!(r.feed(b"\x1b[1;31mPass"), Vec::<Vec<u8>>::new());
        assert_eq!(r.feed(b"word:\x1b[0m "), vec![b"s3cr3t\r".to_vec()]);
        assert_eq!(r.feed(b"\x1b]0;title\x07ana@x:~$ "), vec![b"cd /srv\tx\r".to_vec()]);
        assert!(r.done());
    }

    #[test]
    fn immediate_and_errors() {
        let mut r = Runner::new(&[step("", "uptime")]).unwrap();
        assert_eq!(r.feed(b""), vec![b"uptime\r".to_vec()]);
        assert!(Runner::new(&[step("/(/", "x")]).is_err());
        assert_eq!(unescape("a\\eb\\\\"), vec![b'a', 0x1b, b'b', b'\\']);
    }
}
