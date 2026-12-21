//! The Software Update sheet (the header's Update button, Settings ›
//! Updates › View Update…): what [`crate::updater`] found, with
//! its release notes, the download's progress and the way to install it:
//! restart to update ([`crate::workspace::restart_to_update`]) or, when this
//! copy can't replace itself, get it from GitHub; once installed, if Cefiro Terminal
//! couldn't reopen itself, quit it. Redrawn as soon as the updater's state
//! changes (polled every 250 ms). The buttons that start a task (check,
//! download) are off while another one runs ([`updater::busy`]); closing the
//! sheet (Later, Esc, ×) never stops what runs, not even an install.
//!
//! Also what the header and Settings show of it ([`offer`], [`status`],
//! [`last_checked`]), the release date in the interface's language
//! ([`format_day`]), and the release notes' Markdown reduced to headings,
//! list items, quotes, code and plain text the way GitHub reads it
//! ([`parse_notes`]).

use std::path::Path;
use std::time::{Duration, SystemTime};

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::theme::{Theme, hairline, hairline_strong, mono_font, surface_elevated, theme, to_hsla};
use crate::ui::{self, ButtonKind};
use crate::updater::{self, Blocker, Phase, Release, State};
use crate::workspace::Workspace;

/// Where to go when a release has no page of its own.
const RELEASES_PAGE: &str = "https://github.com/Cefiro-Labs/cefiro-terminal/releases";
const POLL: Duration = Duration::from_millis(250);
/// Polls between two counts of the VM's tunnels while an update is ready (~2 s).
const TUNNELS_EVERY: u32 = 8;
/// Polls between two redraws for "Last checked …" (~30 s).
const CLOCK_EVERY: u32 = 120;

// ---------------------------------------------------------------------------
// What the header and Settings show
// ---------------------------------------------------------------------------

/// What the header's Update button offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferKind {
    /// Found (or being checked again): download it or look at it.
    Get,
    /// Downloading, at this percentage.
    Downloading(u32),
    /// The download is being checked (checksum, disk image, signature).
    Verifying,
    /// The last attempt failed ([`Offer::error`]): it can be retried or,
    /// when the update is installed but Cefiro Terminal couldn't reopen, Cefiro Terminal must be
    /// quit and opened by hand.
    Failed,
    /// Downloaded and verified: restart to update.
    Restart,
    /// Being installed; Cefiro Terminal reopens next.
    Installing,
}

/// An update on offer: its version and what can be done with it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    pub version: String,
    pub kind: OfferKind,
    /// Why it failed (translated), with [`OfferKind::Failed`].
    pub error: Option<String>,
}

/// The update on offer, if any: a release was found and it isn't up to date.
pub fn offer(st: &State) -> Option<Offer> {
    let release = st.release.as_ref()?;
    let kind = match st.phase {
        Phase::Idle | Phase::UpToDate => return None,
        // A manual check while `Ready` keeps that phase (and the restart);
        // `Checking` with a release comes from `Failed`, even when a staged
        // copy survived a failed install: nothing to restart from there.
        Phase::Available | Phase::Checking => OfferKind::Get,
        Phase::Downloading { done, total } => OfferKind::Downloading(percent(done, total)),
        Phase::Verifying => OfferKind::Verifying,
        Phase::Failed => OfferKind::Failed,
        Phase::Ready => OfferKind::Restart,
        Phase::Installing => OfferKind::Installing,
    };
    let error =
        (kind == OfferKind::Failed).then(|| st.error.clone().unwrap_or_else(|| tr!("The update failed.").into()));
    Some(Offer {
        version: release.version.clone(),
        kind,
        error,
    })
}

/// The color of a [`status`] line's dot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    /// Nothing known yet: a hollow dot.
    Off,
    Ok,
    /// Working, or a warning.
    Busy,
    /// An update on offer: the accent.
    Offer,
    Error,
}

/// The dot's color for `tone`: none (hollow), or the theme's green, yellow,
/// accent or red.
pub fn tone_color(tone: Tone, t: &Theme) -> Option<Hsla> {
    match tone {
        Tone::Off => None,
        Tone::Ok => Some(to_hsla(t.ansi[2])),
        Tone::Busy => Some(to_hsla(t.ansi[3])),
        Tone::Offer => Some(to_hsla(t.accent)),
        Tone::Error => Some(to_hsla(t.ansi[1])),
    }
}

/// One line about where updates stand (Settings › Updates).
pub fn status(st: &State) -> (Tone, String) {
    let version = st.release.as_ref().map(|r| r.version.as_str()).unwrap_or_default();
    match st.phase {
        Phase::Idle => (Tone::Off, tr!("Not checked yet").into()),
        Phase::Checking => (Tone::Busy, tr!("Checking for updates…").into()),
        Phase::UpToDate => match &st.no_build {
            Some(v) => (
                Tone::Busy,
                tr!("Cefiro Terminal {} is available but there is no build for this Mac", v),
            ),
            None => (Tone::Ok, tr!("Up to date").into()),
        },
        Phase::Available => (Tone::Offer, tr!("Cefiro Terminal {} is available", version)),
        Phase::Downloading { done, total } => (
            Tone::Offer,
            tr!(
                "Downloading Cefiro Terminal {version} · {pct}%",
                version = version,
                pct = percent(done, total)
            ),
        ),
        Phase::Verifying => (Tone::Offer, tr!("Verifying Cefiro Terminal {}…", version)),
        Phase::Ready => (Tone::Offer, tr!("Cefiro Terminal {} is ready to install", version)),
        Phase::Installing => (Tone::Busy, tr!("Installing Cefiro Terminal {}…", version)),
        Phase::Failed => (
            Tone::Error,
            st.error.clone().unwrap_or_else(|| tr!("The update failed.").into()),
        ),
    }
}

/// "Last checked 5 min ago", once a check worked.
pub fn last_checked(st: &State, now: SystemTime) -> Option<String> {
    let at = st.checked_at?;
    let secs = now.duration_since(at).map_or(0, |d| d.as_secs());
    Some(tr!("Last checked {when}", when = ago(secs)))
}

/// How long ago, roughly: "just now", "5 min ago", "3 h ago", "2 d ago".
fn ago(secs: u64) -> String {
    match secs {
        0..60 => tr!("just now").into(),
        60..3600 => tr!("{n} min ago", n = secs / 60),
        3600..86400 => tr!("{n} h ago", n = secs / 3600),
        _ => tr!("{n} d ago", n = secs / 86400),
    }
}

/// Whole percent of `done` out of `total` (0 when the total is unknown).
fn percent(done: u64, total: u64) -> u32 {
    if total == 0 {
        return 0;
    }
    (u128::from(done.min(total)) * 100 / u128::from(total)) as u32
}

/// Megabytes with one decimal: `61.3`.
fn mb(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / 1_048_576.0)
}

/// The day of an ISO 8601 time as GitHub gives it: `2026-12-01T10:00:00Z` →
/// `(2026, 12, 1)`.
fn published_day(iso: &str) -> Option<(u32, u32, u32)> {
    let day = iso.get(..10)?;
    let b = day.as_bytes();
    let digits = |r: std::ops::Range<usize>| b[r].iter().all(u8::is_ascii_digit);
    if !(digits(0..4) && b[4] == b'-' && digits(5..7) && b[7] == b'-' && digits(8..10)) {
        return None;
    }
    let (year, month, day) = (day[..4].parse().ok()?, day[5..7].parse().ok()?, day[8..].parse().ok()?);
    ((1..=12).contains(&month) && (1..=31).contains(&day)).then_some((year, month, day))
}

/// The months' abbreviations, in English (translated where shown).
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A [`published_day`] as written in the interface's language, which `tr`
/// translates to ([`crate::i18n::tr`]): `Dec 15, 2026`, `15 dic 2026`.
fn format_day((year, month, day): (u32, u32, u32), tr: impl Fn(&'static str) -> &'static str) -> String {
    let month = month
        .checked_sub(1)
        .and_then(|m| MONTHS.get(m as usize))
        .map_or("", |m| tr(m));
    crate::i18n::fill(
        tr("{month} {day}, {year}"),
        &[
            ("month", month.to_string()),
            ("day", day.to_string()),
            ("year", year.to_string()),
        ],
    )
}

/// The release's page, or the list of releases if it has none on GitHub.
fn release_page(r: &Release) -> &str {
    if r.html_url.starts_with("https://github.com/") {
        &r.html_url
    } else {
        RELEASES_PAGE
    }
}

/// Opens an `https://` page in the default browser (off the UI thread, so
/// LaunchServices never blocks drawing).
fn open_url(url: &str) {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return;
    }
    let url = url.to_string();
    std::thread::spawn(move || {
        let _ = std::process::Command::new("/usr/bin/open").arg(url).status();
    });
}

/// Shows a file selected in a Finder window.
fn show_in_finder(path: &Path) {
    if !path.is_absolute() {
        return;
    }
    let path = path.to_path_buf();
    std::thread::spawn(move || {
        let _ = std::process::Command::new("/usr/bin/open").arg("-R").arg(path).status();
    });
}

// ---------------------------------------------------------------------------
// Release notes
// ---------------------------------------------------------------------------

/// One line of the release notes, as the sheet draws it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Note {
    /// `#` to `######`, with its level.
    Heading(u8, String),
    /// A list item, nested `depth` levels, with `•` or its number (`2.`).
    Item {
        depth: usize,
        marker: String,
        text: String,
    },
    Text(String),
    /// A line of a `>` block quote.
    Quote(String),
    /// A line of a fenced code block, as written.
    Code(String),
    /// A blank line between blocks (never two in a row, first or last).
    Gap,
}

/// The release notes (GitHub Markdown) as lines to draw: headings, list
/// items, quotes, code and text, with the inline marks taken out
/// ([`inline_text`]). Lines stay lines (GitHub breaks them in release notes
/// too); rules become gaps and HTML comments go away, also over several
/// lines.
fn parse_notes(md: &str) -> Vec<Note> {
    fn gap(out: &mut Vec<Note>) {
        if out.last().is_some_and(|n| *n != Note::Gap) {
            out.push(Note::Gap);
        }
    }
    let mut out: Vec<Note> = Vec::new();
    // The open code block: its fence (```` ``` ```` or `~~~`) and whether it
    // is inside a quote (outside one, a line starting with `>` is code).
    let mut fence: Option<(&'static str, bool)> = None;
    // Indentation of each open list level.
    let mut levels: Vec<usize> = Vec::new();
    // Inside an HTML comment that goes on past its first line.
    let mut in_comment = false;
    for raw in md.lines() {
        if in_comment {
            in_comment = !raw.contains("-->");
            continue;
        }
        let line = raw.trim_end().replace('\t', "    ");
        let (quoted, body) = strip_quote(&line);
        let t = body.trim_start();
        if let Some((f, in_quote)) = fence {
            let code = if in_quote { body } else { line.as_str() };
            if code.trim_start().starts_with(f) {
                fence = None;
            } else {
                out.push(Note::Code(code.to_string()));
            }
            continue;
        }
        if let Some(f) = ["```", "~~~"].into_iter().find(|f| t.starts_with(f)) {
            fence = Some((f, quoted));
            continue;
        }
        if t.is_empty() || is_rule(t) {
            gap(&mut out);
            continue;
        }
        if let Some(rest) = t.strip_prefix("<!--") {
            in_comment = !rest.contains("-->");
            continue;
        }
        if let Some((level, text)) = heading(t) {
            levels.clear();
            out.push(Note::Heading(level, inline_text(text)));
        } else if let Some((marker, text)) = list_item(t) {
            let indent = body.len() - t.len();
            while levels.last().is_some_and(|l| *l > indent) {
                levels.pop();
            }
            if levels.last().is_none_or(|l| *l < indent) {
                levels.push(indent);
            }
            out.push(Note::Item {
                depth: levels.len() - 1,
                marker,
                text: inline_text(text),
            });
        } else if quoted {
            out.push(Note::Quote(inline_text(t)));
        } else {
            if body.len() == t.len() {
                levels.clear();
            }
            out.push(Note::Text(inline_text(t)));
        }
    }
    if out.last() == Some(&Note::Gap) {
        out.pop();
    }
    out
}

/// `> text` → `(true, "text")`, also nested (`> > text`).
fn strip_quote(line: &str) -> (bool, &str) {
    let mut rest = line;
    let mut quoted = false;
    while let Some(r) = rest.trim_start().strip_prefix('>') {
        quoted = true;
        rest = r.strip_prefix(' ').unwrap_or(r);
    }
    (quoted, rest)
}

/// `---`, `***` or `___` (three or more, spaces allowed).
fn is_rule(t: &str) -> bool {
    let marks: Vec<char> = t.chars().filter(|c| !c.is_whitespace()).collect();
    marks.len() >= 3 && matches!(marks[0], '-' | '*' | '_') && marks.iter().all(|c| *c == marks[0])
}

/// `## Title ##` → `(2, "Title")`.
fn heading(t: &str) -> Option<(u8, &str)> {
    let level = t.bytes().take_while(|b| *b == b'#').count();
    if !(1..=6).contains(&level) {
        return None;
    }
    let rest = &t[level..];
    if !rest.is_empty() && !rest.starts_with(' ') {
        return None;
    }
    let mut text = rest.trim();
    // A closing sequence needs a space before it (`C#` stays).
    let closed = text.trim_end_matches('#');
    if closed.len() < text.len() && (closed.is_empty() || closed.ends_with(' ')) {
        text = closed.trim_end();
    }
    Some((level as u8, text))
}

/// `- item`, `* item`, `+ item` → `("•", "item")`; `3. item` → `("3.", "item")`.
fn list_item(t: &str) -> Option<(String, &str)> {
    for bullet in ["- ", "* ", "+ "] {
        if let Some(rest) = t.strip_prefix(bullet) {
            return Some(("•".into(), rest.trim_start()));
        }
    }
    let digits = t.bytes().take_while(u8::is_ascii_digit).count();
    if (1..=9).contains(&digits) {
        let rest = &t[digits..];
        if let Some(rest) = rest.strip_prefix(". ").or_else(|| rest.strip_prefix(") ")) {
            return Some((format!("{}.", &t[..digits]), rest.trim_start()));
        }
    }
    None
}

/// Markdown inline syntax reduced to its text: `**strong**`, `_emphasis_`,
/// `` `code` `` and `\` escapes lose their marks, `[text](url)` and
/// `![alt](url)` keep the text, `<https://…>` the address, and
/// `<!-- comments -->` go. Like on GitHub, a run of `*` or `_` is a mark only
/// when one like it closes it later on the line ([`can_open`],
/// [`closing_run`]), and a backtick only with one to close it: in
/// `a * b`, `snake_case`, `*.ovpn`, `Cefiro-Terminal-*-arm64.dmg` or `` a ` b `` they
/// stay.
const MAX_INLINE_DEPTH: usize = 32;

fn inline_text(s: &str) -> String {
    inline_text_depth(s, 0)
}

fn inline_text_depth(s: &str, depth: usize) -> String {
    if depth >= MAX_INLINE_DEPTH {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut out = String::with_capacity(s.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        match c {
            '\\' if chars.get(i + 1).is_some_and(|n| n.is_ascii_punctuation()) => {
                out.push(chars[i + 1]);
                i += 2;
            }
            '`' => {
                let run = run_len(&chars, i);
                match find_run(&chars, i + run, '`', run) {
                    Some(end) => {
                        let code: String = chars[i + run..end].iter().collect();
                        // One space on both sides only pads the code.
                        let code = match code.strip_prefix(' ').and_then(|c| c.strip_suffix(' ')) {
                            Some(inner) if !inner.trim().is_empty() => inner.to_string(),
                            _ => code,
                        };
                        out.push_str(&code);
                        i = end + run;
                    }
                    None => {
                        out.extend(&chars[i..i + run]);
                        i += run;
                    }
                }
            }
            '!' if chars.get(i + 1) == Some(&'[') => match link(&chars, i + 1) {
                Some((text, next)) => {
                    out.push_str(&inline_text_depth(&text, depth + 1));
                    i = next;
                }
                None => {
                    out.push('!');
                    i += 1;
                }
            },
            '[' => match link(&chars, i) {
                Some((text, next)) => {
                    out.push_str(&inline_text_depth(&text, depth + 1));
                    i = next;
                }
                None => {
                    out.push('[');
                    i += 1;
                }
            },
            '<' if chars[i..].starts_with(&['<', '!', '-', '-']) => {
                let end = chars[i + 4..].windows(3).position(|w| w == ['-', '-', '>']);
                match end {
                    Some(p) => i += 4 + p + 3,
                    None => {
                        out.push('<');
                        i += 1;
                    }
                }
            }
            '<' => {
                let close = chars[i + 1..].iter().position(|c| *c == '>').map(|p| i + 1 + p);
                let inner: Option<String> = close.map(|end| chars[i + 1..end].iter().collect());
                match (close, inner) {
                    (Some(end), Some(url))
                        if (url.starts_with("https://") || url.starts_with("http://"))
                            && !url.contains(char::is_whitespace) =>
                    {
                        out.push_str(&url);
                        i = end + 1;
                    }
                    _ => {
                        out.push('<');
                        i += 1;
                    }
                }
            }
            '*' | '_' => {
                let run = run_len(&chars, i);
                let before = i.checked_sub(1).map(|j| chars[j]);
                let after = chars.get(i + run).copied();
                let close = can_open(c, before, after)
                    .then(|| closing_run(&chars, i + run, c, run))
                    .flatten();
                match close {
                    Some(end) => {
                        let inner: String = chars[i + run..end].iter().collect();
                        out.push_str(&inline_text_depth(&inner, depth + 1));
                        i = end + run;
                    }
                    None => {
                        out.extend(&chars[i..i + run]);
                        i += run;
                    }
                }
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// How many times `chars[i]` repeats from `i`.
fn run_len(chars: &[char], i: usize) -> usize {
    chars[i..].iter().take_while(|c| **c == chars[i]).count()
}

/// Where the next run of exactly `len` `c`s starts, from `from`.
fn find_run(chars: &[char], from: usize, c: char, len: usize) -> Option<usize> {
    let mut j = from;
    while j < chars.len() {
        if chars[j] == c {
            let run = run_len(chars, j);
            if run == len {
                return Some(j);
            }
            j += run;
        } else {
            j += 1;
        }
    }
    None
}

/// Whether `c` (`None`: the start or end of the line) counts as a space
/// next to a `*` or `_` run.
fn spacy(c: Option<char>) -> bool {
    c.is_none_or(char::is_whitespace)
}

/// Whether `c` counts as punctuation next to a `*` or `_` run (symbols too).
fn punct(c: Option<char>) -> bool {
    c.is_some_and(|c| !c.is_alphanumeric() && !c.is_whitespace())
}

/// CommonMark's left- and right-flanking for a `*` or `_` run between
/// `before` and `after`.
fn flanking(before: Option<char>, after: Option<char>) -> (bool, bool) {
    let left = !spacy(after) && (!punct(after) || spacy(before) || punct(before));
    let right = !spacy(before) && (!punct(before) || spacy(after) || punct(after));
    (left, right)
}

/// Whether a run of `c` (`*` or `_`) between `before` and `after` can open
/// a mark (`_` not inside a word).
fn can_open(c: char, before: Option<char>, after: Option<char>) -> bool {
    let (left, right) = flanking(before, after);
    left && (c == '*' || !right || punct(before))
}

/// Whether a run of `c` (`*` or `_`) between `before` and `after` can close
/// a mark (`_` not inside a word).
fn can_close(c: char, before: Option<char>, after: Option<char>) -> bool {
    let (left, right) = flanking(before, after);
    right && (c == '*' || !left || punct(after))
}

/// Where the run of exactly `len` `c`s that closes the one ending at `from`
/// starts, past escapes and code spans.
fn closing_run(chars: &[char], from: usize, c: char, len: usize) -> Option<usize> {
    let mut j = from;
    while j < chars.len() {
        match chars[j] {
            '\\' => j += 2,
            '`' => {
                let run = run_len(chars, j);
                j = find_run(chars, j + run, '`', run).map_or(j + run, |end| end + run);
            }
            x if x == c => {
                let run = run_len(chars, j);
                // `from` comes after the opening run, so `j` is never 0.
                if run == len && can_close(c, Some(chars[j - 1]), chars.get(j + run).copied()) {
                    return Some(j);
                }
                j += run;
            }
            _ => j += 1,
        }
    }
    None
}

/// `[text](url)` at `open` (the `[`): the text and where the link ends.
fn link(chars: &[char], open: usize) -> Option<(String, usize)> {
    let close = matching(chars, open, '[', ']')?;
    if chars.get(close + 1) != Some(&'(') {
        return None;
    }
    let end = matching(chars, close + 1, '(', ')')?;
    Some((chars[open + 1..close].iter().collect(), end + 1))
}

/// The bracket closing the one at `open`, counting nested pairs.
fn matching(chars: &[char], open: usize, l: char, r: char) -> Option<usize> {
    let mut depth = 0usize;
    let mut j = open;
    while j < chars.len() {
        match chars[j] {
            '\\' => j += 1,
            c if c == l => depth += 1,
            c if c == r => {
                depth -= 1;
                if depth == 0 {
                    return Some(j);
                }
            }
            _ => {}
        }
        j += 1;
    }
    None
}

fn notes_view(notes: &[Note], t: &Theme) -> Div {
    let muted = to_hsla(t.muted);
    notes.iter().fold(
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(2.))
            .text_size(px(12.5))
            .line_height(px(18.))
            .text_color(to_hsla(t.foreground)),
        |col, note| {
            col.child(match note {
                Note::Heading(level, text) => div()
                    .pt(px(if *level <= 3 { 6. } else { 3. }))
                    .text_size(px(if *level <= 2 { 14. } else { 13. }))
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(text.clone()),
                Note::Item { depth, marker, text } => div()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .gap(px(7.))
                    .pl(px(*depth as f32 * 14.))
                    .child(div().flex_none().text_color(muted).child(marker.clone()))
                    .child(div().flex_1().min_w_0().child(text.clone())),
                Note::Text(text) => div().w_full().min_w_0().child(text.clone()),
                Note::Quote(text) => div()
                    .w_full()
                    .min_w_0()
                    .pl(px(10.))
                    .border_l_2()
                    .border_color(hairline_strong(t))
                    .text_color(muted)
                    .child(text.clone()),
                Note::Code(text) => div()
                    .w_full()
                    .min_w_0()
                    .font_family(mono_font())
                    .text_size(px(11.5))
                    .text_color(muted)
                    .child(text.clone()),
                Note::Gap => div().h(px(6.)),
            })
        },
    )
}

// ---------------------------------------------------------------------------
// The sheet
// ---------------------------------------------------------------------------

pub struct UpdateDialog {
    /// The updater's generation and whether a restart was pending, as last
    /// drawn.
    seen: (u64, bool),
    /// The phase as of `seen`.
    phase: Phase,
    /// VPN tunnels up or coming up in the gateway VM, which restarting to
    /// update cuts (`None` until counted; counted while an update is ready).
    live_tunnels: Option<usize>,
    /// The release notes drawn, parsed once per version.
    notes: Option<(String, Vec<Note>)>,
    /// Holds the keyboard while the sheet is open, so Esc closes it and
    /// nothing typed reaches the terminal behind.
    focus: FocusHandle,
    _poll: Task<()>,
}

/// Opens the sheet over this window's workspace (see
/// [`Workspace::open_update_sheet`]).
pub fn open(window: &mut Window, cx: &mut App) {
    let Some(Some(ws)) = window.root::<Workspace>() else {
        return;
    };
    ws.update(cx, |ws, cx| ws.open_update_sheet(window, cx));
}

/// The sheet, for [`Workspace::open_modal`].
pub fn build(window: &mut Window, cx: &mut App) -> Entity<UpdateDialog> {
    cx.new(|cx| UpdateDialog::new(window, cx))
}

impl UpdateDialog {
    fn new(window: &mut Window, cx: &mut Context<Self>) -> Self {
        let poll = cx.spawn(async move |this, cx| {
            let mut tick = 0u32;
            loop {
                cx.background_executor().timer(POLL).await;
                tick = tick.wrapping_add(1);
                let Ok(count) = this.update(cx, |d: &mut UpdateDialog, cx| d.sync(tick, cx)) else {
                    break;
                };
                if count {
                    // Blocking: asks the VM daemon.
                    let n = cx
                        .background_executor()
                        .spawn(async { crate::vmd::live_tunnel_count() })
                        .await;
                    let alive = this.update(cx, |d, cx| {
                        if d.live_tunnels != Some(n) {
                            d.live_tunnels = Some(n);
                            cx.notify();
                        }
                    });
                    if alive.is_err() {
                        break;
                    }
                }
            }
        });
        let focus = cx.focus_handle();
        window.focus(&focus);
        UpdateDialog {
            seen: (updater::generation(), crate::workspace::restart_pending()),
            phase: updater::state().phase,
            live_tunnels: None,
            notes: None,
            focus,
            _poll: poll,
        }
    }

    /// Redraws when the update state (or whether a task runs) or the
    /// pending restart changed (and now and then, for "Last checked …").
    /// Not checked yet: asks for a check (queued behind a task that runs).
    /// Returns whether to count the VM's tunnels now.
    fn sync(&mut self, tick: u32, cx: &mut Context<Self>) -> bool {
        let seen = (updater::generation(), crate::workspace::restart_pending());
        if seen.0 != self.seen.0 {
            self.phase = updater::state().phase;
        }
        if seen != self.seen || tick.is_multiple_of(CLOCK_EVERY) {
            self.seen = seen;
            cx.notify();
        }
        if self.phase == Phase::Idle {
            updater::check(true);
        }
        self.phase == Phase::Ready && (self.live_tunnels.is_none() || tick.is_multiple_of(TUNNELS_EVERY))
    }

    /// The notes of `r`, parsed the first time they are drawn.
    fn notes_of(&mut self, r: &Release) -> &[Note] {
        if self.notes.as_ref().is_none_or(|(v, _)| *v != r.version) {
            self.notes = Some((r.version.clone(), parse_notes(&r.notes)));
        }
        self.notes.as_ref().map(|(_, n)| n.as_slice()).unwrap_or_default()
    }
}

impl Focusable for UpdateDialog {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

fn headline(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(15.))
        .font_weight(FontWeight::SEMIBOLD)
        .text_color(to_hsla(theme().foreground))
        .child(text.into())
}

fn muted(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(12.))
        .text_color(to_hsla(theme().muted))
        .child(text.into())
}

/// A button that looks off and does nothing while `off`.
fn inert(b: Stateful<Div>, off: bool) -> Stateful<Div> {
    b.when(off, |b| b.opacity(0.55).cursor_default())
}

/// Closes the sheet (Later, Done). Never off: closing doesn't stop what
/// runs, not even an install, whose outcome the header's button shows.
fn close_btn(id: &'static str, label: &'static str, kind: ButtonKind) -> Stateful<Div> {
    ui::btn(id, label, kind).on_click(|_, window, cx| ui::close_active_modal(window, cx))
}

/// A button that starts an update task (check, download): off while
/// another one runs ([`updater::busy`]), until it ends.
fn task_btn(id: &'static str, label: &'static str, kind: ButtonKind, busy: bool, run: fn()) -> Stateful<Div> {
    inert(ui::btn(id, label, kind), busy).on_click(move |_, _, _| {
        if !busy {
            run();
        }
    })
}

impl Render for UpdateDialog {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let st = updater::state();
        let current = updater::current_version();
        // Another update task runs: the buttons that would start one wait.
        let busy = updater::busy();
        // A check the user asked for, also while an update is on offer.
        let checking = st.checking || st.phase == Phase::Checking;

        let mut head = div()
            .flex_none()
            .px(px(18.))
            .pt(px(16.))
            .pb(px(14.))
            .flex()
            .flex_col()
            .gap(px(4.));
        let mut notes = None;
        let mut below = div().flex_none().px(px(18.)).pb(px(14.)).flex().flex_col().gap(px(8.));
        let mut has_below = false;
        let mut footer = ui::sheet_footer();

        match &st.release {
            None => match st.phase {
                Phase::UpToDate => {
                    head = match &st.no_build {
                        Some(v) => head
                            .child(headline(tr!(
                                "Cefiro Terminal {} is available but there is no build for this Mac",
                                v
                            )))
                            .child(muted(tr!("You have Cefiro Terminal {}.", current))),
                        None => head.child(headline(tr!("Cefiro Terminal {} is up to date", current))),
                    }
                    .children(last_checked(&st, SystemTime::now()).map(muted));
                    footer = footer
                        .child(task_btn("upd-check", tr!("Check Now"), ButtonKind::Ghost, busy, || {
                            updater::check(true)
                        }))
                        .when(st.no_build.is_some(), |f| {
                            f.child(
                                ui::btn("upd-github", tr!("View on GitHub"), ButtonKind::Ghost)
                                    .on_click(|_, _, _| open_url(RELEASES_PAGE)),
                            )
                        })
                        .child(div().flex_1())
                        .child(close_btn("upd-done", tr!("Done"), ButtonKind::Primary));
                }
                Phase::Failed => {
                    head = head
                        .child(headline(tr!("Couldn't check for updates")))
                        .child(muted(tr!("You have Cefiro Terminal {}.", current)));
                    footer = footer
                        .child(div().flex_1())
                        .child(close_btn("upd-done", tr!("Done"), ButtonKind::Secondary))
                        .child(task_btn("upd-retry", tr!("Retry"), ButtonKind::Primary, busy, || {
                            updater::check(true)
                        }));
                }
                // Idle (a check is on its way) or checking.
                _ => {
                    head = head.child(muted(tr!("Checking for updates…")).text_size(px(13.)));
                    footer =
                        footer
                            .child(div().flex_1())
                            .child(close_btn("upd-done", tr!("Done"), ButtonKind::Primary));
                }
            },
            Some(r) => {
                let restarting = crate::workspace::restart_pending();
                let installing = st.phase == Phase::Installing || restarting;
                // Installed, but Cefiro Terminal couldn't reopen itself: only quitting is left.
                let reopen = st.installed.is_some();
                // `NoBuild` only comes with no release.
                let blocker = st.blocker.clone().filter(|b| *b != Blocker::NoBuild);
                let page = release_page(r).to_string();

                let mut meta = Vec::new();
                if let Some(day) = published_day(&r.published_at) {
                    meta.push(tr!("Published {date}", date = format_day(day, crate::i18n::tr)));
                }
                meta.push(format!("{} MB", mb(r.asset.size)));
                if r.prerelease {
                    meta.push(tr!("Pre-release").into());
                }
                // Here rather than in the footer, which has no room left for it.
                if checking {
                    meta.push(tr!("Checking for updates…").into());
                }
                head = head
                    .child(headline(if reopen {
                        tr!("Cefiro Terminal {} is installed", r.version)
                    } else {
                        tr!(
                            "Cefiro Terminal {new} is available — you have {current}",
                            new = r.version,
                            current = current
                        )
                    }))
                    .child(muted(meta.join(" · ")));

                let parsed = self.notes_of(r);
                let body = if parsed.is_empty() {
                    muted(tr!("This release has no notes."))
                } else {
                    notes_view(parsed, t)
                };
                notes = Some(
                    div()
                        .id("update-notes")
                        .mx(px(18.))
                        .mb(px(14.))
                        // Shrinks in a small window, so the buttons below stay in view.
                        .max_h(px(280.))
                        .min_h(px(64.))
                        .overflow_y_scroll()
                        .p(px(12.))
                        .rounded(px(8.))
                        .border_1()
                        .border_color(hairline(t))
                        .bg(surface_elevated(t))
                        .child(body),
                );

                match st.phase {
                    Phase::Downloading { done, total } => {
                        let frac = if total > 0 { done as f32 / total as f32 } else { 0. };
                        below = below.child(ui::progress_bar(frac, to_hsla(t.accent))).child(muted(tr!(
                            "{pct}% · {done} of {total} MB",
                            pct = percent(done, total),
                            done = mb(done),
                            total = mb(total)
                        )));
                        has_below = true;
                    }
                    Phase::Verifying => {
                        below = below
                            .child(ui::progress_bar(1., to_hsla(t.accent)))
                            .child(muted(tr!("Verifying…")));
                        has_below = true;
                    }
                    Phase::Ready if blocker.is_none() => {
                        let mut note = tr!(
                            "Restarting closes open connections; your windows and tabs come back when Cefiro Terminal reopens."
                        )
                        .to_string();
                        match self.live_tunnels {
                            Some(1) => {
                                note.push(' ');
                                note.push_str(tr!("1 VPN tunnel of the gateway VM will be cut."));
                            }
                            Some(n) if n > 1 => {
                                note.push(' ');
                                note.push_str(&tr!("{n} VPN tunnels of the gateway VM will be cut.", n = n));
                            }
                            _ => {}
                        }
                        below = below.child(muted(note).text_size(px(11.5)));
                        has_below = true;
                    }
                    _ => {}
                }
                if let Some(b) = &blocker {
                    below = below.child(ui::info_box(
                        "alert",
                        to_hsla(t.ansi[3]),
                        tr!("Cefiro Terminal can't install this update by itself"),
                        b.message(),
                    ));
                    has_below = true;
                }

                // Left: the release on GitHub and, after a failure, the image to install by hand.
                if blocker.is_none() {
                    let page = page.clone();
                    footer = footer.child(
                        ui::btn("upd-github", tr!("View on GitHub"), ButtonKind::Ghost)
                            .on_click(move |_, _, _| open_url(&page)),
                    );
                }
                if st.phase == Phase::Failed
                    && !reopen
                    && let Some(dmg) = st.dmg.clone().filter(|p| p.is_file())
                {
                    footer = footer.child(
                        ui::btn("upd-dmg", tr!("Show DMG in Finder"), ButtonKind::Ghost)
                            .on_click(move |_, _, _| show_in_finder(&dmg)),
                    );
                }
                footer = footer.child(div().flex_1());

                // Right: what can be done now, the main action last.
                let get = |page: String| {
                    // Not even by hand while macOS is too old for it.
                    let label = match blocker {
                        Some(Blocker::NeedsMacOs { .. }) => tr!("View on GitHub"),
                        _ => tr!("Download from GitHub"),
                    };
                    ui::btn("upd-get", label, ButtonKind::Primary).on_click(move |_, _, _| open_url(&page))
                };
                let later = || close_btn("upd-later", tr!("Later"), ButtonKind::Secondary);
                footer = match st.phase {
                    // Closing the sheet leaves the download running.
                    Phase::Downloading { .. } => footer
                        .child(
                            ui::btn("upd-cancel", tr!("Cancel Download"), ButtonKind::Ghost)
                                .on_click(|_, _, _| updater::cancel()),
                        )
                        .child(later()),
                    Phase::Available => {
                        let footer = footer.child(later());
                        match blocker {
                            Some(_) => footer.child(get(page)),
                            None => footer.child(task_btn(
                                "upd-download",
                                tr!("Download"),
                                ButtonKind::Primary,
                                busy,
                                updater::download,
                            )),
                        }
                    }
                    Phase::Ready | Phase::Installing => {
                        let footer = footer
                            .when(st.phase == Phase::Installing, |f| f.child(muted(tr!("Installing…"))))
                            .child(later());
                        match blocker {
                            Some(_) if !installing => footer.child(get(page)),
                            _ => footer.child(
                                inert(
                                    ui::btn("upd-restart", tr!("Restart to Update"), ButtonKind::Primary),
                                    installing,
                                )
                                .on_click(move |_, window, cx| {
                                    if !installing {
                                        window.defer(cx, crate::workspace::restart_to_update);
                                    }
                                }),
                            ),
                        }
                    }
                    // The new version is in place: it runs once Cefiro Terminal is opened again.
                    Phase::Failed if reopen => footer.child(later()).child(
                        ui::btn("upd-quit", tr!("Quit Cefiro Terminal"), ButtonKind::Primary)
                            .on_click(|_, _, cx| cx.defer(crate::workspace::quit)),
                    ),
                    Phase::Failed => {
                        let footer = footer.child(later());
                        match blocker {
                            Some(_) => footer.child(get(page)),
                            // Reuses what was downloaded and staged when it still checks out.
                            None => footer.child(task_btn(
                                "upd-retry",
                                tr!("Retry"),
                                ButtonKind::Primary,
                                busy,
                                updater::download,
                            )),
                        }
                    }
                    Phase::Checking | Phase::Verifying | Phase::Idle | Phase::UpToDate => footer.child(later()),
                };
            }
        }

        ui::sheet_frame(560.)
            .id("update-dialog")
            .track_focus(&self.focus)
            .on_key_down(|ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key == "escape" {
                    ui::close_active_modal(window, cx);
                    cx.stop_propagation();
                }
            })
            .child(ui::sheet_title_bar(
                "download",
                tr!("Software Update"),
                ui::sheet_close_btn("upd-x").on_click(|_, window, cx| ui::close_active_modal(window, cx)),
            ))
            .child(head)
            .children(notes)
            .when(has_below, |d| d.child(below))
            .when_some(st.error.clone(), |d, e| d.child(ui::error_bar(e)))
            .child(footer)
    }
}

#[cfg(test)]
mod tests {
    // Not `super::*`: gpui's `test` attribute would shadow the built-in one.
    use super::{
        MONTHS, Note, OfferKind, RELEASES_PAGE, Tone, ago, format_day, inline_text, last_checked, mb, offer,
        parse_notes, percent, published_day, release_page, status,
    };
    use crate::i18n::{Lang, tr_in};
    use crate::updater::{Asset, Phase, Release, State};
    use std::time::{Duration, SystemTime};

    fn release(version: &str) -> Release {
        Release {
            version: version.into(),
            tag: format!("v{version}"),
            name: format!("Cefiro Terminal v{version}"),
            notes: String::new(),
            html_url: format!("https://github.com/Cefiro-Labs/cefiro-terminal/releases/tag/v{version}"),
            published_at: "2026-12-01T10:00:00Z".into(),
            prerelease: false,
            asset: Asset {
                name: format!("Cefiro-Terminal-{version}-arm64.dmg"),
                url: String::new(),
                size: 64_276_070,
                sha256: None,
                sha256_url: None,
            },
        }
    }

    fn state(phase: Phase, release: Option<Release>) -> State {
        State {
            phase,
            release,
            checked_at: None,
            error: None,
            no_build: None,
            staged: None,
            dmg: None,
            blocker: None,
            checking: false,
            installed: None,
        }
    }

    #[test]
    fn offers_an_update_while_there_is_one() {
        let kind = |phase, with: bool| offer(&state(phase, with.then(|| release("0.3.0")))).map(|o| o.kind);
        assert_eq!(kind(Phase::Available, true), Some(OfferKind::Get));
        assert_eq!(kind(Phase::Checking, true), Some(OfferKind::Get), "checking again");
        assert_eq!(kind(Phase::Verifying, true), Some(OfferKind::Verifying));
        assert_eq!(
            kind(Phase::Downloading { done: 21, total: 50 }, true),
            Some(OfferKind::Downloading(42))
        );
        assert_eq!(kind(Phase::Failed, true), Some(OfferKind::Failed));
        assert_eq!(kind(Phase::Ready, true), Some(OfferKind::Restart));
        assert_eq!(kind(Phase::Installing, true), Some(OfferKind::Installing));
        // A check while a verified copy waits keeps the restart on offer
        // (the phase stays `Ready`); after a failed install, even with the
        // staged copy kept, a check offers no restart the sheet can't do.
        let ready = State {
            staged: Some("/tmp/Cefiro-Terminal-0.3.0.app".into()),
            checking: true,
            ..state(Phase::Ready, Some(release("0.3.0")))
        };
        assert_eq!(offer(&ready).map(|o| o.kind), Some(OfferKind::Restart));
        let after_failure = State {
            staged: Some("/tmp/Cefiro-Terminal-0.3.0.app".into()),
            ..state(Phase::Checking, Some(release("0.3.0")))
        };
        assert_eq!(offer(&after_failure).map(|o| o.kind), Some(OfferKind::Get));
        // A failure says why (its tooltip); nothing else carries an error.
        let failed = State {
            error: Some("offline".into()),
            ..state(Phase::Failed, Some(release("0.3.0")))
        };
        assert_eq!(offer(&failed).unwrap().error.as_deref(), Some("offline"));
        assert_eq!(
            offer(&state(Phase::Failed, Some(release("0.3.0"))))
                .unwrap()
                .error
                .as_deref(),
            Some(tr!("The update failed."))
        );
        let ready = State {
            error: Some("check failed".into()),
            ..state(Phase::Ready, Some(release("0.3.0")))
        };
        assert_eq!(offer(&ready).unwrap().error, None);
        for phase in [Phase::Idle, Phase::UpToDate] {
            assert_eq!(kind(phase, true), None);
        }
        // A failed check, or one under way, with nothing found.
        for phase in [Phase::Failed, Phase::Checking, Phase::Available] {
            assert_eq!(kind(phase, false), None);
        }
        assert_eq!(
            offer(&state(Phase::Ready, Some(release("1.0.0")))).unwrap().version,
            "1.0.0"
        );
    }

    #[test]
    fn status_lines() {
        let up = state(Phase::UpToDate, None);
        assert_eq!(status(&up).0, Tone::Ok);
        let no_build = State {
            no_build: Some("0.4.0".into()),
            ..up
        };
        let (tone, text) = status(&no_build);
        assert_eq!(tone, Tone::Busy);
        assert!(text.contains("0.4.0"), "{text}");
        let (tone, text) = status(&state(Phase::Downloading { done: 1, total: 4 }, Some(release("0.3.0"))));
        assert_eq!(tone, Tone::Offer);
        assert!(text.contains("0.3.0") && text.contains("25"), "{text}");
        let failed = State {
            error: Some("offline".into()),
            ..state(Phase::Failed, None)
        };
        assert_eq!(status(&failed), (Tone::Error, "offline".into()));
        assert_eq!(status(&state(Phase::Idle, None)).0, Tone::Off);
    }

    #[test]
    fn times_sizes_and_dates() {
        assert_eq!(ago(0), tr!("just now"));
        assert_eq!(ago(59), tr!("just now"));
        assert_eq!(ago(60), tr!("{n} min ago", n = 1));
        assert_eq!(ago(3599), tr!("{n} min ago", n = 59));
        assert_eq!(ago(7200), tr!("{n} h ago", n = 2));
        assert_eq!(ago(3 * 86400 + 5), tr!("{n} d ago", n = 3));

        let t0 = SystemTime::UNIX_EPOCH + Duration::from_secs(1_000_000);
        let checked = State {
            checked_at: Some(t0),
            ..state(Phase::UpToDate, None)
        };
        assert_eq!(last_checked(&state(Phase::UpToDate, None), t0), None);
        assert_eq!(
            last_checked(&checked, t0 + Duration::from_secs(300)),
            Some(tr!("Last checked {when}", when = tr!("{n} min ago", n = 5)))
        );
        // A clock that went backwards: "just now".
        assert_eq!(
            last_checked(&checked, t0 - Duration::from_secs(300)),
            Some(tr!("Last checked {when}", when = tr!("just now")))
        );

        assert_eq!(percent(0, 0), 0);
        assert_eq!(percent(50, 200), 25);
        assert_eq!(percent(199, 200), 99);
        assert_eq!(percent(300, 200), 100);
        assert_eq!(percent(u64::MAX, u64::MAX), 100);
        assert_eq!(mb(64_276_070), "61.3");
        assert_eq!(mb(0), "0.0");

        assert_eq!(published_day("2026-12-01T10:00:00Z"), Some((2026, 12, 1)));
        assert_eq!(published_day("2026-12-15"), Some((2026, 12, 15)));
        for bad in [
            "",
            "2026-12",
            "26-12-01T10",
            "2026/12/01T",
            "2026-1é-01",
            "2026-13-01",
            "2026-00-10",
            "2026-12-00",
        ] {
            assert_eq!(published_day(bad), None, "{bad}");
        }

        let mut r = release("0.3.0");
        assert_eq!(release_page(&r), r.html_url);
        r.html_url = "javascript:alert(1)".into();
        assert_eq!(release_page(&r), RELEASES_PAGE);
    }

    #[test]
    fn dates_in_each_language() {
        let en = |s| tr_in(Lang::English, s);
        let es = |s| tr_in(Lang::Spanish, s);
        assert_eq!(format_day((2026, 12, 15), en), "Dec 15, 2026");
        assert_eq!(format_day((2026, 12, 15), es), "15 dic 2026");
        assert_eq!(format_day((2027, 1, 5), en), "Jan 5, 2027");
        assert_eq!(format_day((2027, 1, 5), es), "5 ene 2027");
        assert_eq!(format_day((2026, 9, 1), es), "1 sept 2026");
        // Every month has its Spanish abbreviation.
        for m in MONTHS {
            let t = es(m);
            assert!(t != m && t.chars().all(char::is_lowercase), "{m} → {t}");
        }
    }

    #[test]
    fn inline_marks_are_taken_out() {
        let cases = [
            ("**Cefiro Terminal** is *fast*", "Cefiro Terminal is fast"),
            ("__bold__ and _em_.", "bold and em."),
            ("run `cargo test` now", "run cargo test now"),
            ("``a ` b``", "a ` b"),
            ("see [the docs](https://x.y/a_(b)) here", "see the docs here"),
            ("[**v0.1.0**](https://github.com/x)", "v0.1.0"),
            ("![logo](a.png) Cefiro Terminal", "logo Cefiro Terminal"),
            (
                "<https://github.com/Cefiro-Labs/cefiro-terminal>",
                "https://github.com/Cefiro-Labs/cefiro-terminal",
            ),
            ("a < b > c", "a < b > c"),
            (
                "snake_case and cefiro_terminal_vmm",
                "snake_case and cefiro_terminal_vmm",
            ),
            ("2 * 3 = 6, 2*3", "2 * 3 = 6, 2*3"),
            ("\\*not em\\* and \\`tick\\`", "*not em* and `tick`"),
            ("[not a link] (x)", "[not a link] (x)"),
            ("unclosed `tick", "unclosed `tick"),
            // What GitHub leaves as it is: globs, a lone mark, `_` in a word.
            ("Import *.ovpn and *.conf files", "Import *.ovpn and *.conf files"),
            (
                "Cleans ~/.config/cefiro-terminal/* on reset",
                "Cleans ~/.config/cefiro-terminal/* on reset",
            ),
            ("Cefiro-Terminal-*-arm64.dmg", "Cefiro-Terminal-*-arm64.dmg"),
            ("releases vm-v* removed", "releases vm-v* removed"),
            ("_private stays", "_private stays"),
            ("foo__init__bar and a__b", "foo__init__bar and a__b"),
            ("**not closed and *not either", "**not closed and *not either"),
            // A closing mark inside code doesn't close.
            ("*a `*` b*", "a * b"),
            // What GitHub marks up: `__init__` on its own is strong.
            ("_private and __init__", "_private and init"),
            ("a*b*c and ***both***", "abc and both"),
            ("note <!-- hidden --> here", "note  here"),
            ("<!-- unclosed", "<!-- unclosed"),
            (
                "_Mostrando los últimos 40 commits._",
                "Mostrando los últimos 40 commits.",
            ),
            (
                "**Comparación completa:** https://github.com/a/b",
                "Comparación completa: https://github.com/a/b",
            ),
        ];
        for (md, text) in cases {
            assert_eq!(inline_text(md), text, "{md}");
        }
    }

    #[test]
    fn parses_release_notes() {
        let md = "## Cefiro Terminal v0.3.0\r\n\
                  \r\n\
                  **Cefiro Terminal** gets updates. See [v0.2.0](https://github.com/x).\r\n\
                  \r\n\
                  \r\n\
                  ### Novedades ###\n\
                  - **Actualizaciones** en la app\n  \
                  - anidada con `código`\n    \
                  * más anidada\n  \
                  + otra anidada\n\
                  - de vuelta\n\
                  1. primero\n\
                  10) décimo\n\
                  ---\n\
                  > **Firma ad-hoc:** si macOS la bloquea:\n\
                  > ```sh\n\
                  > codesign --verify '/Applications/Cefiro Terminal.app'\n\
                  > ```\n\
                  <!-- hidden -->\n\
                  ```\n\
                  abc123  Cefiro-Terminal-0.3.0-arm64.dmg\n\
                  ```\n\
                  #NoHeading and C# stays\n\
                  #### C#\n\
                  \n";
        let item = |depth, marker: &str, text: &str| Note::Item {
            depth,
            marker: marker.into(),
            text: text.into(),
        };
        assert_eq!(
            parse_notes(md),
            vec![
                Note::Heading(2, "Cefiro Terminal v0.3.0".into()),
                Note::Gap,
                Note::Text("Cefiro Terminal gets updates. See v0.2.0.".into()),
                Note::Gap,
                Note::Heading(3, "Novedades".into()),
                item(0, "•", "Actualizaciones en la app"),
                item(1, "•", "anidada con código"),
                item(2, "•", "más anidada"),
                item(1, "•", "otra anidada"),
                item(0, "•", "de vuelta"),
                item(0, "1.", "primero"),
                item(0, "10.", "décimo"),
                Note::Gap,
                Note::Quote("Firma ad-hoc: si macOS la bloquea:".into()),
                Note::Code("codesign --verify '/Applications/Cefiro Terminal.app'".into()),
                Note::Code("abc123  Cefiro-Terminal-0.3.0-arm64.dmg".into()),
                Note::Text("#NoHeading and C# stays".into()),
                Note::Heading(4, "C#".into()),
            ]
        );
        assert_eq!(parse_notes(""), vec![]);
        assert_eq!(parse_notes("\n\n---\n\n"), vec![]);
        // An unclosed fence keeps the rest as code.
        assert_eq!(
            parse_notes("```\n# not a heading"),
            vec![Note::Code("# not a heading".into())]
        );
        // Outside a quote, a code line keeps its `>`.
        assert_eq!(
            parse_notes("```sh\n> make\n```\nafter"),
            vec![Note::Code("> make".into()), Note::Text("after".into())]
        );
        // A comment over several lines goes whole, up to the line that ends it.
        assert_eq!(
            parse_notes("<!--\nTODO: hidden\n- not an item\n-->\nVisible\n<!-- one line -->\n<!-- a\nb -->\nEnd"),
            vec![Note::Text("Visible".into()), Note::Text("End".into())]
        );
        // In code, a comment is code.
        assert_eq!(
            parse_notes("```html\n<!--\n```\nafter"),
            vec![Note::Code("<!--".into()), Note::Text("after".into())]
        );
    }

    /// The notes of a real release come out with no Markdown marks left.
    #[test]
    fn parses_the_published_notes() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/releases/v0.1.0.md");
        let notes = parse_notes(&std::fs::read_to_string(path).unwrap());
        assert!(notes.len() > 10, "{notes:#?}");
        assert!(notes.contains(&Note::Heading(3, "What's in Rusty v0.1.0".into())));
        for n in &notes {
            let text = match n {
                Note::Heading(_, s) | Note::Text(s) | Note::Quote(s) | Note::Item { text: s, .. } => s,
                Note::Code(_) | Note::Gap => continue,
            };
            assert!(
                !text.contains("**") && !text.contains('`') && !text.contains("]("),
                "{text}"
            );
        }
    }
}
