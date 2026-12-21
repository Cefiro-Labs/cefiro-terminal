//! Translate GPUI keystrokes into terminal byte sequences via `libghostty-vt`'s
//! `GhosttyKeyEncoder` (xterm legacy, modifyOtherKeys, application cursor/keypad,
//! Option-as-Meta, and the Kitty Keyboard Protocol), and the arrow keys a ⌥-click
//! at the shell prompt types.

use gpui::{Keystroke, Modifiers};

use crate::vt::sys;
use crate::vt::{KeyEncoder, Terminal};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyAction {
    Press,
    Repeat,
    Release,
}

impl KeyAction {
    fn to_c(self) -> sys::GhosttyKeyAction {
        match self {
            Self::Press => sys::GHOSTTY_KEY_ACTION_PRESS,
            Self::Repeat => sys::GHOSTTY_KEY_ACTION_REPEAT,
            Self::Release => sys::GHOSTTY_KEY_ACTION_RELEASE,
        }
    }
}

/// Convert GPUI `Modifiers` to `GhosttyMods`.
pub fn gpui_mods(m: &Modifiers) -> sys::GhosttyMods {
    let mut out: sys::GhosttyMods = 0;
    if m.shift {
        out |= sys::GHOSTTY_MODS_SHIFT;
    }
    if m.control {
        out |= sys::GHOSTTY_MODS_CTRL;
    }
    if m.alt {
        out |= sys::GHOSTTY_MODS_ALT;
    }
    if m.platform {
        out |= sys::GHOSTTY_MODS_SUPER;
    }
    out
}

/// Map GPUI key names to W3C / `GhosttyKey` codes.
fn map_key(name: &str) -> sys::GhosttyKey {
    match name {
        "enter" => sys::GHOSTTY_KEY_ENTER,
        "tab" => sys::GHOSTTY_KEY_TAB,
        "escape" => sys::GHOSTTY_KEY_ESCAPE,
        "backspace" => sys::GHOSTTY_KEY_BACKSPACE,
        "space" => sys::GHOSTTY_KEY_SPACE,
        "up" => sys::GHOSTTY_KEY_ARROW_UP,
        "down" => sys::GHOSTTY_KEY_ARROW_DOWN,
        "left" => sys::GHOSTTY_KEY_ARROW_LEFT,
        "right" => sys::GHOSTTY_KEY_ARROW_RIGHT,
        "home" => sys::GHOSTTY_KEY_HOME,
        "end" => sys::GHOSTTY_KEY_END,
        "insert" => sys::GHOSTTY_KEY_INSERT,
        "delete" => sys::GHOSTTY_KEY_DELETE,
        "pageup" => sys::GHOSTTY_KEY_PAGE_UP,
        "pagedown" => sys::GHOSTTY_KEY_PAGE_DOWN,
        "f1" => sys::GHOSTTY_KEY_F1,
        "f2" => sys::GHOSTTY_KEY_F2,
        "f3" => sys::GHOSTTY_KEY_F3,
        "f4" => sys::GHOSTTY_KEY_F4,
        "f5" => sys::GHOSTTY_KEY_F5,
        "f6" => sys::GHOSTTY_KEY_F6,
        "f7" => sys::GHOSTTY_KEY_F7,
        "f8" => sys::GHOSTTY_KEY_F8,
        "f9" => sys::GHOSTTY_KEY_F9,
        "f10" => sys::GHOSTTY_KEY_F10,
        "f11" => sys::GHOSTTY_KEY_F11,
        "f12" => sys::GHOSTTY_KEY_F12,
        "f13" => sys::GHOSTTY_KEY_F13,
        "f14" => sys::GHOSTTY_KEY_F14,
        "f15" => sys::GHOSTTY_KEY_F15,
        "f16" => sys::GHOSTTY_KEY_F16,
        "f17" => sys::GHOSTTY_KEY_F17,
        "f18" => sys::GHOSTTY_KEY_F18,
        "f19" => sys::GHOSTTY_KEY_F19,
        "f20" => sys::GHOSTTY_KEY_F20,
        "a" | "A" => sys::GHOSTTY_KEY_A,
        "b" | "B" => sys::GHOSTTY_KEY_B,
        "c" | "C" => sys::GHOSTTY_KEY_C,
        "d" | "D" => sys::GHOSTTY_KEY_D,
        "e" | "E" => sys::GHOSTTY_KEY_E,
        "f" | "F" => sys::GHOSTTY_KEY_F,
        "g" | "G" => sys::GHOSTTY_KEY_G,
        "h" | "H" => sys::GHOSTTY_KEY_H,
        "i" | "I" => sys::GHOSTTY_KEY_I,
        "j" | "J" => sys::GHOSTTY_KEY_J,
        "k" | "K" => sys::GHOSTTY_KEY_K,
        "l" | "L" => sys::GHOSTTY_KEY_L,
        "m" | "M" => sys::GHOSTTY_KEY_M,
        "n" | "N" => sys::GHOSTTY_KEY_N,
        "o" | "O" => sys::GHOSTTY_KEY_O,
        "p" | "P" => sys::GHOSTTY_KEY_P,
        "q" | "Q" => sys::GHOSTTY_KEY_Q,
        "r" | "R" => sys::GHOSTTY_KEY_R,
        "s" | "S" => sys::GHOSTTY_KEY_S,
        "t" | "T" => sys::GHOSTTY_KEY_T,
        "u" | "U" => sys::GHOSTTY_KEY_U,
        "v" | "V" => sys::GHOSTTY_KEY_V,
        "w" | "W" => sys::GHOSTTY_KEY_W,
        "x" | "X" => sys::GHOSTTY_KEY_X,
        "y" | "Y" => sys::GHOSTTY_KEY_Y,
        "z" | "Z" => sys::GHOSTTY_KEY_Z,
        "0" => sys::GHOSTTY_KEY_DIGIT_0,
        "1" => sys::GHOSTTY_KEY_DIGIT_1,
        "2" => sys::GHOSTTY_KEY_DIGIT_2,
        "3" => sys::GHOSTTY_KEY_DIGIT_3,
        "4" => sys::GHOSTTY_KEY_DIGIT_4,
        "5" => sys::GHOSTTY_KEY_DIGIT_5,
        "6" => sys::GHOSTTY_KEY_DIGIT_6,
        "7" => sys::GHOSTTY_KEY_DIGIT_7,
        "8" => sys::GHOSTTY_KEY_DIGIT_8,
        "9" => sys::GHOSTTY_KEY_DIGIT_9,
        "`" => sys::GHOSTTY_KEY_BACKQUOTE,
        "-" => sys::GHOSTTY_KEY_MINUS,
        "=" => sys::GHOSTTY_KEY_EQUAL,
        "[" => sys::GHOSTTY_KEY_BRACKET_LEFT,
        "]" => sys::GHOSTTY_KEY_BRACKET_RIGHT,
        "\\" => sys::GHOSTTY_KEY_BACKSLASH,
        ";" => sys::GHOSTTY_KEY_SEMICOLON,
        "'" => sys::GHOSTTY_KEY_QUOTE,
        "," => sys::GHOSTTY_KEY_COMMA,
        "." => sys::GHOSTTY_KEY_PERIOD,
        "/" => sys::GHOSTTY_KEY_SLASH,
        _ => sys::GHOSTTY_KEY_UNIDENTIFIED,
    }
}

fn is_special_key(key: sys::GhosttyKey) -> bool {
    matches!(
        key,
        sys::GHOSTTY_KEY_ENTER
            | sys::GHOSTTY_KEY_TAB
            | sys::GHOSTTY_KEY_ESCAPE
            | sys::GHOSTTY_KEY_BACKSPACE
            | sys::GHOSTTY_KEY_ARROW_UP
            | sys::GHOSTTY_KEY_ARROW_DOWN
            | sys::GHOSTTY_KEY_ARROW_LEFT
            | sys::GHOSTTY_KEY_ARROW_RIGHT
            | sys::GHOSTTY_KEY_HOME
            | sys::GHOSTTY_KEY_END
            | sys::GHOSTTY_KEY_INSERT
            | sys::GHOSTTY_KEY_DELETE
            | sys::GHOSTTY_KEY_PAGE_UP
            | sys::GHOSTTY_KEY_PAGE_DOWN
            | sys::GHOSTTY_KEY_F1..=sys::GHOSTTY_KEY_F20
    )
}

/// Encode a GPUI keystroke using `libghostty-vt`'s key encoder synced with `term`.
///
/// Returns `None` when the event should fall through to macOS text input (IME,
/// dead keys, Option-composed symbols on international keyboards) or workspace
/// shortcuts (like `Ctrl+Tab`).
pub fn encode(
    encoder: &mut KeyEncoder,
    term: &Terminal,
    k: &Keystroke,
    action: KeyAction,
    option_as_meta: bool,
    backspace_ctrl_h: bool,
) -> Option<Vec<u8>> {
    let m = &k.modifiers;
    // Ctrl+Tab / Ctrl+Shift+Tab switch workspace tabs.
    if k.key == "tab" && m.control {
        return None;
    }
    if m.platform {
        return None;
    }

    let kitty_flags = term.kitty_keyboard_flags();
    const KITTY_REPORT_EVENTS: u8 = 1 << 1;
    const KITTY_REPORT_ALL: u8 = 1 << 3;

    if action == KeyAction::Release && (kitty_flags & KITTY_REPORT_EVENTS) == 0 {
        return None;
    }

    let key = map_key(&k.key);
    let special = is_special_key(key);
    let space_with_mod = key == sys::GHOSTTY_KEY_SPACE && (m.control || m.shift || (option_as_meta && m.alt));
    let is_dead_key = k.key_char.as_deref() == Some("")
        && !special
        && !m.control
        && !(option_as_meta && m.alt)
        && action != KeyAction::Release;

    // Decide whether this keystroke should be encoded directly or left to the
    // macOS text input system (so international layouts, dead keys and IME work).
    let handle_directly = !is_dead_key
        && (special
            || space_with_mod
            || m.control
            || (option_as_meta && m.alt && (k.key.chars().count() == 1 || key != sys::GHOSTTY_KEY_UNIDENTIFIED))
            || (kitty_flags & KITTY_REPORT_ALL) != 0
            || (action == KeyAction::Release && (kitty_flags & KITTY_REPORT_EVENTS) != 0));

    if !handle_directly {
        return None;
    }

    // Determine unshifted codepoint and UTF-8 text payload.
    let single_char = if k.key == "space" {
        Some(' ')
    } else if k.key.chars().count() == 1 {
        k.key.chars().next()
    } else {
        None
    };

    let unshifted_cp = single_char.map(|c| c.to_ascii_lowercase() as u32).unwrap_or(0);
    let mut utf8_owned = String::new();
    let utf8: &str = if let Some(kc) = k.key_char.as_deref()
        && !m.control
        && !(option_as_meta && m.alt)
    {
        for c in kc.chars() {
            if !c.is_control() && !('\u{F700}'..='\u{F8FF}').contains(&c) {
                utf8_owned.push(c);
            }
        }
        &utf8_owned
    } else if let Some(c) = single_char
        && !m.control
    {
        let c = if m.shift { c.to_ascii_uppercase() } else { c };
        utf8_owned.push(c);
        &utf8_owned
    } else {
        ""
    };

    let mods = gpui_mods(m);
    let consumed_mods = if !special && key != sys::GHOSTTY_KEY_SPACE && !utf8.is_empty() && m.shift && !m.control {
        sys::GHOSTTY_MODS_SHIFT
    } else {
        0
    };

    encoder.sync_from_terminal(term, option_as_meta, backspace_ctrl_h);
    let mut encoded = encoder.encode(action.to_c(), key, mods, consumed_mods, false, utf8, unshifted_cp);
    if backspace_ctrl_h
        && key == sys::GHOSTTY_KEY_BACKSPACE
        && let Some(bytes) = &mut encoded
        && matches!(bytes.as_slice(), [0x7f] | [0x1b, 0x7f])
    {
        *bytes.last_mut().unwrap() = 0x08;
    }

    // For Ctrl+symbol combinations on layouts where GPUI sends shifted symbol
    // names (e.g. `ctrl-@`, `ctrl-^`, `ctrl-_`, `ctrl-?`) that map to
    // `GHOSTTY_KEY_UNIDENTIFIED`, provide the classic C0 fallback when Kitty
    // keyboard protocol is off. Ctrl+Shift+letter gets the same control byte as
    // Ctrl+letter (as xterm and the previous engine did), instead of nothing.
    if encoded.is_none()
        && m.control
        && kitty_flags == 0
        && action != KeyAction::Release
        && let Some(c) = single_char
    {
        let code = match c.to_ascii_lowercase() {
            '@' | '2' => Some(0x00u8),
            '[' | '3' => Some(0x1bu8),
            '\\' | '4' => Some(0x1cu8),
            ']' | '5' => Some(0x1du8),
            '^' | '6' => Some(0x1eu8),
            '_' | '-' | '/' | '7' => Some(0x1fu8),
            '?' | '8' => Some(0x7fu8),
            l @ 'a'..='z' => Some(l as u8 - b'a' + 1),
            _ => None,
        };
        if let Some(code) = code {
            let mut v = Vec::with_capacity(2);
            if m.alt {
                v.push(0x1b);
            }
            v.push(code);
            return Some(v);
        }
    }

    encoded
}

/// [`encode`] for a pane that repeats what is typed in another. There, a
/// `None` leaves the key to macOS's text input, which writes it in the pane
/// with the keyboard and in those that follow it; but if that pane encoded
/// the key itself (Kitty's "report all keys"), no text comes, so here a key
/// that writes something gives its text.
pub fn encode_or_text(
    encoder: &mut KeyEncoder,
    term: &Terminal,
    k: &Keystroke,
    action: KeyAction,
    option_as_meta: bool,
    backspace_ctrl_h: bool,
) -> Option<Vec<u8>> {
    let m = &k.modifiers;
    encode(encoder, term, k, action, option_as_meta, backspace_ctrl_h).or_else(|| {
        if action == KeyAction::Release || m.control || m.platform || (option_as_meta && m.alt) {
            return None;
        }
        k.key_char
            .as_deref()
            .filter(|t| {
                !t.is_empty()
                    && !t
                        .chars()
                        .any(|c| c.is_control() || ('\u{F700}'..='\u{F8FF}').contains(&c))
            })
            .map(|t| t.as_bytes().to_vec())
    })
}

/// `count` presses (and releases, when the program asked for them) of a
/// plain key such as `"left"`, encoded for the terminal's current modes
/// (cursor-key mode, Kitty keyboard): what a ⌥-click at the prompt types.
pub fn encode_taps(
    encoder: &mut KeyEncoder,
    term: &Terminal,
    key: &str,
    count: usize,
    option_as_meta: bool,
    backspace_ctrl_h: bool,
) -> Vec<u8> {
    let Ok(k) = Keystroke::parse(key) else {
        return Vec::new();
    };
    let press = encode(encoder, term, &k, KeyAction::Press, option_as_meta, backspace_ctrl_h).unwrap_or_default();
    let release = encode(encoder, term, &k, KeyAction::Release, option_as_meta, backspace_ctrl_h).unwrap_or_default();
    let mut out = Vec::with_capacity((press.len() + release.len()) * count);
    for _ in 0..count {
        out.extend_from_slice(&press);
        out.extend_from_slice(&release);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vt::TerminalCallbacks;

    fn ks(s: &str) -> Keystroke {
        Keystroke::parse(s).unwrap()
    }

    fn make_term() -> Terminal {
        Terminal::new(
            80,
            24,
            TerminalCallbacks {
                write_pty: Box::new(|_| {}),
                on_bell: Box::new(|| {}),
                on_title: Box::new(|_| {}),
                on_pwd: Box::new(|_| {}),
                on_clipboard_write: Box::new(|_| {}),
                on_render_hold: Box::new(|_| {}),
                on_notify: Box::new(|_, _| {}),
                on_progress: Box::new(|_| {}),
                on_status: Box::new(|_| {}),
                on_semantic_prompt: Box::new(|_| {}),
            },
        )
    }

    #[test]
    fn taps_follow_the_terminal_modes() {
        let mut term = make_term();
        let mut enc = KeyEncoder::new();
        assert_eq!(
            encode_taps(&mut enc, &term, "left", 3, false, false),
            b"\x1b[D\x1b[D\x1b[D"
        );
        assert_eq!(encode_taps(&mut enc, &term, "right", 0, false, false), b"");
        term.vt_write(b"\x1b[?1h");
        assert_eq!(encode_taps(&mut enc, &term, "right", 2, true, false), b"\x1bOC\x1bOC");
        // Kitty keyboard with event types: each press is followed by its release.
        term.vt_write(b"\x1b[?1l\x1b[>3u");
        let both = encode_taps(&mut enc, &term, "left", 1, false, false);
        assert!(both.starts_with(b"\x1b[") && both.ends_with(b":3D"), "{both:?}");
    }

    /// Typing in a pane that encodes every key (Kitty) and following along in
    /// one that does not: the letters are not lost, nor doubled or made up.
    #[test]
    fn followers_get_the_text_of_a_key() {
        let (mut all, plain) = (make_term(), make_term());
        all.vt_write(b"\x1b[>11u");
        let mut enc = KeyEncoder::new();
        let typed = |key: &str, text: &str| Keystroke {
            key_char: Some(text.into()),
            ..ks(key)
        };
        for (k, text) in [
            (typed("a", "a"), "a"),
            (typed("shift-a", "A"), "A"),
            (typed("alt-g", "@"), "@"),
            (typed("space", " "), " "),
            (typed("ñ", "ñ"), "ñ"),
        ] {
            assert!(encode(&mut enc, &all, &k, KeyAction::Press, false, false).is_some());
            assert_eq!(encode(&mut enc, &plain, &k, KeyAction::Press, false, false), None);
            for action in [KeyAction::Press, KeyAction::Repeat] {
                assert_eq!(
                    encode_or_text(&mut enc, &plain, &k, action, false, false).as_deref(),
                    Some(text.as_bytes()),
                    "{k:?}"
                );
            }
            assert_eq!(
                encode_or_text(&mut enc, &plain, &k, KeyAction::Release, false, false),
                None
            );
        }
        // Special keys as always, and nothing for dead keys and shortcuts.
        let mut follow = |k| encode_or_text(&mut enc, &plain, &k, KeyAction::Press, false, false);
        assert_eq!(follow(typed("enter", "\n")), Some(b"\r".to_vec()));
        assert_eq!(follow(typed("ctrl-c", "c")), Some(b"\x03".to_vec()));
        for k in [typed("`", ""), typed("cmd-t", "t"), typed("ctrl-tab", "\t"), ks("f21")] {
            assert_eq!(follow(k.clone()), None, "{k:?}");
        }
    }

    #[test]
    fn option_as_meta_and_arrows() {
        let term = make_term();
        let mut enc = KeyEncoder::new();
        // Off: Option+b is left to macOS (it composes a symbol).
        assert_eq!(
            encode(&mut enc, &term, &ks("alt-b"), KeyAction::Press, false, false),
            None
        );
        // On: Esc + b, as readline expects for word-back.
        assert_eq!(
            encode(&mut enc, &term, &ks("alt-b"), KeyAction::Press, true, false),
            Some(b"\x1bb".to_vec())
        );
        // Realistic macOS key_char values: control chars / PUA stripped, dead keys left to IME.
        let mut term_k = make_term();
        term_k.vt_write(b"\x1b[>11u");
        let mut dead = ks("`");
        dead.key_char = Some(String::new());
        assert_eq!(encode(&mut enc, &term_k, &dead, KeyAction::Press, false, false), None);
        let mut enter = ks("shift-enter");
        enter.key_char = Some("\r".into());
        assert_eq!(
            encode(&mut enc, &term_k, &enter, KeyAction::Press, false, false),
            Some(b"\x1b[13;2u".to_vec())
        );
        let mut space = ks("shift-space");
        space.key_char = Some(" ".into());
        assert_eq!(
            encode(&mut enc, &term, &space, KeyAction::Press, false, false),
            Some(b" ".to_vec())
        );
        assert_eq!(
            encode(&mut enc, &term_k, &space, KeyAction::Press, false, false),
            Some(b"\x1b[32;2u".to_vec())
        );
        let mut arrow = ks("up");
        arrow.key_char = Some("\u{F700}".into());
        assert_eq!(
            encode(&mut enc, &term_k, &arrow, KeyAction::Press, false, false),
            Some(b"\x1b[1;1:1A".to_vec())
        );
        assert_eq!(
            encode(&mut enc, &term, &arrow, KeyAction::Press, false, false),
            Some(b"\x1b[A".to_vec())
        );
        assert_eq!(
            encode(&mut enc, &term, &ks("alt-shift-b"), KeyAction::Press, true, false),
            Some(b"\x1bB".to_vec())
        );
        // Arrows keep their xterm encoding either way.
        assert_eq!(
            encode(&mut enc, &term, &ks("alt-left"), KeyAction::Press, true, false),
            Some(b"\x1b[1;3D".to_vec())
        );
        // Backspace DEL vs ^H.
        assert_eq!(
            encode(&mut enc, &term, &ks("backspace"), KeyAction::Press, false, false),
            Some(vec![0x7f])
        );
        assert_eq!(
            encode(&mut enc, &term, &ks("backspace"), KeyAction::Press, false, true),
            Some(vec![0x08])
        );
        assert_eq!(
            encode(&mut enc, &term, &ks("alt-backspace"), KeyAction::Press, true, true),
            Some(vec![0x1b, 0x08])
        );
    }

    #[test]
    fn kitty_keyboard_protocol() {
        let mut term = make_term();
        let mut enc = KeyEncoder::new();
        // Enable Kitty disambiguate mode (CSI > 1 u).
        term.vt_write(b"\x1b[>1u");
        assert_eq!(term.kitty_keyboard_flags(), 1);
        assert_eq!(
            encode(&mut enc, &term, &ks("escape"), KeyAction::Press, false, false),
            Some(b"\x1b[27u".to_vec())
        );
        assert_eq!(
            encode(&mut enc, &term, &ks("ctrl-i"), KeyAction::Press, false, false),
            Some(b"\x1b[105;5u".to_vec())
        );
    }

    #[test]
    fn ctrl_shift_letter_sends_control_byte() {
        let term = make_term();
        let mut enc = KeyEncoder::new();
        for (key, byte) in [("ctrl-shift-a", 0x01u8), ("ctrl-shift-c", 0x03), ("ctrl-shift-z", 0x1a)] {
            assert_eq!(
                encode(&mut enc, &term, &ks(key), KeyAction::Press, false, false),
                Some(vec![byte]),
                "{key}"
            );
        }
        assert_eq!(
            encode(&mut enc, &term, &ks("ctrl-c"), KeyAction::Press, false, false),
            Some(vec![0x03])
        );
    }
}
