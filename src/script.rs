//! Login scripts: wait for some output, then type a reply (Tabby's
//! "expect / send"). Works for every profile kind, since it watches the
//! screen output and writes like the keyboard does.
//!
//! A script is for signing in, and its replies can be passwords: a step that
//! never matched must not answer the same text later, when something else
//! asks. So a run ends with its last step, [`AFTER_A_KEY`] after the user
//! starts typing, and with its connection: the session starts another, from
//! the first step, on the next one.

use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

/// How long a run still waits for its texts once the user has typed
/// something: time to wake a console with Return or to sign in by hand
/// before the steps that follow. Short in the tests.
pub const AFTER_A_KEY: Duration = Duration::from_millis(if cfg!(test) { 300 } else { 60_000 });

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// Text to wait for; `/regex/` for a regular expression; empty = right away.
    pub expect: String,
    /// What to type (escapes: \n \r \t \e \\); Enter is added after it.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub send: String,
    /// Opaque identifier. The value only exists in the Keychain and in a running script.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secret: Option<String>,
}

fn account(profile: &str, id: &str) -> String {
    format!("{profile}:reply:{id}")
}

pub fn stage(
    store: &crate::profiles::Store,
    p: &crate::profiles::Profile,
    typed: Vec<(String, String)>,
    changes: &mut crate::profiles::SecretChanges,
) -> Result<(), String> {
    let before = store.profiles.iter().find(|old| old.id == p.id);
    for id in before
        .into_iter()
        .flat_map(|p| &p.login_script)
        .filter_map(|s| s.secret.as_deref())
    {
        if !p.login_script.iter().any(|s| s.secret.as_deref() == Some(id)) {
            changes.insert(account(&p.id, id), None);
        }
    }
    if !p.login_script.iter().any(|s| s.secret.is_some()) {
        return Ok(());
    }
    let cfg = crate::ssh_config::SshConfig::load_default();
    let route = crate::route::route(&store.launch(p, &cfg));
    for step in &p.login_script {
        let Some(id) = &step.secret else {
            continue;
        };
        let key = account(&p.id, id);
        if let Some((_, value)) = typed.iter().find(|(k, value)| k == id && !value.is_empty()) {
            let data = serde_json::to_string(&(&route, &step.expect, value)).map_err(|e| e.to_string())?;
            changes.insert(key, Some(data));
        } else if !before.is_some_and(|old| {
            old.login_script.contains(step) && crate::route::route(&store.launch(old, &cfg)) == route
        }) || !store.credential_slots.contains_key(&key)
        {
            return Err(tr!("Enter the secret reply again for this destination and prompt.").into());
        }
    }
    Ok(())
}

/// Resolve all replies before starting. Never run a partial script after a denied prompt.
pub fn unlock(profile: &str, launch: &crate::profiles::Launch, steps: &[Step]) -> Result<Vec<Step>, String> {
    let cfg = crate::ssh_config::SshConfig::load_default();
    let route = crate::route::route(launch);
    let mut run = steps.to_vec();
    for step in &mut run {
        let Some(id) = step.secret.take() else {
            continue;
        };
        let key = account(profile, &id);
        let saved = crate::keychain::try_get_for(&key, |store| {
            store.credential_slots.contains_key(&key)
                && store.profiles.iter().any(|p| {
                    p.id == profile && p.login_script == steps && crate::route::route(&store.launch(p, &cfg)) == route
                })
        })?;
        let Some((_, _, reply)) = saved
            .and_then(|s| serde_json::from_str::<(String, String, String)>(&s).ok())
            .filter(|(r, p, _)| r == &route && p == &step.expect)
        else {
            return Err(tr!("Enter the secret reply again for this destination and prompt.").into());
        };
        step.send = reply;
    }
    Ok(run)
}

/// One run of a script: feeds on output, yields what to type.
pub struct Runner {
    steps: Vec<(Matcher, Vec<u8>)>,
    next: usize,
    buf: String,
    ansi: crate::term_options::AnsiStripper,
    /// Bytes of a UTF-8 character still waiting for the rest.
    pending: Vec<u8>,
    /// When the user typed for the first time during this run.
    typed: Option<Instant>,
}

enum Matcher {
    Now,
    Text(String),
    Regex(regex::Regex),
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
pub(crate) fn incomplete_utf8_tail(data: &[u8]) -> usize {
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
            ansi: Default::default(),
            pending: Vec::new(),
            typed: None,
        })
    }

    pub fn done(&self) -> bool {
        self.next >= self.steps.len()
    }

    /// The user typed something at `at`. Only the first time counts: the
    /// steps left have [`AFTER_A_KEY`] from then.
    pub fn typed(&mut self, at: Instant) {
        self.typed.get_or_insert(at);
    }

    /// Nothing more is to be typed: every step matched, or the user took the
    /// keyboard [`AFTER_A_KEY`] ago or more.
    pub fn over(&self, now: Instant) -> bool {
        self.done()
            || self
                .typed
                .is_some_and(|at| now.saturating_duration_since(at) >= AFTER_A_KEY)
    }

    /// Strip escape sequences so prompts match however they are colored.
    fn push_plain(&mut self, bytes: &[u8]) {
        // A multi-byte character can be split between two reads: hold its
        // first bytes back until the rest arrives.
        let mut data = std::mem::take(&mut self.pending);
        data.extend(bytes.iter().copied().filter(|b| self.ansi.is_text(*b)));
        let keep = incomplete_utf8_tail(&data);
        self.pending = data.split_off(data.len() - keep);
        let text = String::from_utf8_lossy(&data);
        self.buf
            .extend(text.chars().filter(|c| matches!(c, '\n' | '\r') || !c.is_control()));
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
            secret: None,
            expect: e.into(),
            send: s.into(),
        }
    }

    #[test]
    fn protected_reply_is_bound_to_profile_prompt_and_route() {
        use crate::profiles::{Profile, Store};
        let _dir = crate::profiles::test_dir::fresh("script");
        let mut p = Profile::new_ssh(None, "one.example");
        p.login_script.push(Step {
            expect: "Password:".into(),
            secret: Some("r1".into()),
            ..Default::default()
        });
        Store::edit_credentials(|store, changes| {
            stage(store, &p, vec![("r1".into(), "protected-marker".into())], changes)?;
            store.upsert(p.clone());
            Ok(())
        })
        .unwrap();
        let store = Store::load().unwrap();
        assert!(!toml::to_string(&store).unwrap().contains("protected-marker"));
        let launch = store.launch(&p, &Default::default());
        let reply = unlock(&p.id, &launch, &p.login_script).unwrap();
        assert_eq!(reply[0].send, "protected-marker");
        let mut changed = p.login_script.clone();
        changed[0].expect = "other".into();
        assert!(unlock(&p.id, &launch, &changed).is_err());
        assert!(unlock(&p.id, &crate::profiles::Launch::local(), &p.login_script).is_err());
        assert!(unlock("other", &launch, &p.login_script).is_err());
        let key = account(&p.id, "r1");
        crate::keychain::mock::fail(&key, crate::keychain::mock::Op::Get, -128);
        assert!(unlock(&p.id, &launch, &p.login_script).is_err());
        crate::keychain::mock::heal(&key);
        // An import replacing the script also retires its obsolete slot.
        Store::edit(|s| {
            s.profiles[0].login_script.clear();
            Ok(())
        })
        .unwrap();
        assert!(!Store::load().unwrap().credential_slots.contains_key(&key));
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

    /// A step that waits has no end of its own; the user's first key gives
    /// it one, and later keys don't move it.
    #[test]
    fn a_run_ends_some_time_after_the_first_key() {
        let mut r = Runner::new(&[step("login:", "ana"), step("assword:", "s3cr3t")]).unwrap();
        let start = Instant::now();
        let later = |d: Duration| start + d;
        assert!(!r.over(later(AFTER_A_KEY * 1000)));
        r.typed(later(Duration::from_secs(5)));
        r.typed(later(Duration::from_secs(5) + AFTER_A_KEY / 2));
        assert!(!r.over(start));
        assert!(!r.over(later(Duration::from_secs(5) + AFTER_A_KEY - Duration::from_millis(1))));
        assert!(r.over(later(Duration::from_secs(5) + AFTER_A_KEY)));
        // In time, it goes on as if nobody had typed.
        assert_eq!(r.feed(b"web login: "), vec![b"ana\r".to_vec()]);
        assert_eq!(r.feed(b"Password: "), vec![b"s3cr3t\r".to_vec()]);
        assert!(r.done() && r.over(start));
    }

    /// A title or a DCS that never ends does not hide the prompts after it.
    #[test]
    fn prompts_after_an_unfinished_sequence() {
        for cut in [
            &b"\x1b]0;half title\x1b[1m"[..],
            b"\x1bPnoise\x1b[0m",
            b"\x1b]0;x\x18",
            b"\x1b_x\x1a",
            b"\x1b[3\x1b[1m",
        ] {
            let mut r = Runner::new(&[step("contraseña:", "x")]).unwrap();
            assert!(r.feed(cut).is_empty());
            // Also one byte at a time, across the "ñ".
            let out: Vec<_> = "\r\nContraseña, contraseña: "
                .bytes()
                .flat_map(|b| r.feed(&[b]))
                .collect();
            assert_eq!(out, vec![b"x\r".to_vec()], "{:?}", cut.escape_ascii().to_string());
        }
    }
}
