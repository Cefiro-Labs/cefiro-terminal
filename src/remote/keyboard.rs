//! Keys for remote desktops whatever the keyboard layout on either side.
//!
//! What is typed (accents, dead keys, ⌥ symbols such as `@`, input methods)
//! goes as text, which no layout changes ([`goes_as_key`] tells it apart).
//! Shortcuts and special keys go as keys: VNC names them (keysyms), but RDP
//! only has key positions (scancodes), which the server reads with its own
//! layout. [`rdp_stroke`] finds the position: with the Windows layout the
//! profile announces, where that layout has the character; without one, the
//! position of the key pressed on the Mac, like Microsoft's clients.
//!
//! SPICE and VNC paste with QEMU extended keys use key positions for text. [`text_strokes`] says
//! which keys write it on the guest's layout (AltGr and dead keys included),
//! by default the one closest to the Mac's ([`mac_layout`]).
//!
//! For function keys intercepted by macOS and PC keys absent from Mac
//! keyboards, the pane provides an on-screen key bar with latching modifiers
//! ([`Latched`]).

use std::sync::atomic::{AtomicU32, Ordering};

use super::{Input, Mod, scancode};

/// What the user holds down on a remote desktop, so it can be let go when
/// the pane loses the keyboard (macOS doesn't report what is released
/// elsewhere) or it switches to view only.
#[derive(Debug, Default)]
pub struct Held {
    keys: Vec<(String, Option<u16>)>,
    shift: bool,
    control: bool,
    /// Alt doesn't follow ⌥, which on its own writes symbols: see [`Self::set_alt`].
    alt: bool,
    /// As in [`Input::Mouse`].
    pub buttons: u8,
    /// Where the pointer was last sent.
    pub pointer: Option<(u16, u16)>,
}

impl Held {
    /// By the key itself when both are known: the character of the same key
    /// changes when ⇧ is released first.
    fn find(&self, key: &str, code: Option<u16>) -> Option<usize> {
        self.keys.iter().position(|(k, c)| match (*c, code) {
            (Some(a), Some(b)) => a == b,
            _ => k == key,
        })
    }

    pub fn press(&mut self, key: String, code: Option<u16>) -> Input {
        if self.find(&key, code).is_none() {
            self.keys.push((key.clone(), code));
        }
        Input::Key { key, code, down: true }
    }

    /// `None` when that key didn't go to the desktop as one.
    pub fn release(&mut self, key: &str, code: Option<u16>) -> Option<Input> {
        let (key, code) = self.keys.swap_remove(self.find(key, code)?);
        Some(Input::Key { key, code, down: false })
    }

    /// Shift and Ctrl follow the local keys.
    pub fn set_modifiers(&mut self, shift: bool, control: bool) -> Vec<Input> {
        let mut out = Vec::new();
        for (held, now, which) in [
            (&mut self.shift, shift, Mod::Shift),
            (&mut self.control, control, Mod::Control),
        ] {
            if *held != now {
                *held = now;
                out.push(Input::Modifier { which, down: now });
            }
        }
        out
    }

    /// Alt down or up, if it isn't already. It goes down with the first key
    /// pressed while ⌥ is held and stays down until ⌥ is let go, so that
    /// Alt+Tab, Tab, Tab walks the window switcher; text is typed without it.
    pub fn set_alt(&mut self, down: bool) -> Option<Input> {
        (std::mem::replace(&mut self.alt, down) != down).then_some(Input::Modifier { which: Mod::Alt, down })
    }

    /// A key pressed and let go with `mods` down around it. The ones the
    /// user already holds stay as they are.
    pub fn chord(&self, mods: &[Mod], key: &str, code: Option<u16>) -> Vec<Input> {
        let mods: Vec<Mod> = mods.iter().copied().filter(|m| !self.holds(*m)).collect();
        let key = |down| Input::Key {
            key: key.into(),
            code,
            down,
        };
        let modifier = |down| move |which: &Mod| Input::Modifier { which: *which, down };
        let mut out: Vec<Input> = mods.iter().map(modifier(true)).collect();
        out.extend([key(true), key(false)]);
        out.extend(mods.iter().rev().map(modifier(false)));
        out
    }

    pub fn holds(&self, m: Mod) -> bool {
        match m {
            Mod::Shift => self.shift,
            Mod::Control => self.control,
            Mod::Alt => self.alt,
            Mod::Win => false,
        }
    }

    /// Let go of the keys, not of the modifiers or buttons.
    pub fn release_keys(&mut self) -> Vec<Input> {
        std::mem::take(&mut self.keys)
            .into_iter()
            .map(|(key, code)| Input::Key { key, code, down: false })
            .collect()
    }

    /// Let go of everything.
    pub fn release_all(&mut self) -> Vec<Input> {
        let mut out = self.release_keys();
        out.extend(self.set_modifiers(false, false));
        out.extend(self.set_alt(false));
        if std::mem::take(&mut self.buttons) != 0
            && let Some((x, y)) = self.pointer
        {
            out.push(Input::Mouse { x, y, buttons: 0 });
        }
        out
    }
}

/// macOS reports forward Delete as Delete or Fn+Backspace (virtual key 117).
pub fn secure_attention(key: &str, code: Option<u16>, control: bool, alt: bool) -> bool {
    control && alt && (key == "delete" || code == Some(117))
}

/// The on-screen keys, by groups: gpui's name, and what they show (English;
/// the pane translates it).
pub const SCREEN_KEYS: [&[(&str, &str)]; 3] = [
    &[("escape", "Esc"), ("tab", "Tab")],
    &[
        ("f1", "F1"),
        ("f2", "F2"),
        ("f3", "F3"),
        ("f4", "F4"),
        ("f5", "F5"),
        ("f6", "F6"),
        ("f7", "F7"),
        ("f8", "F8"),
        ("f9", "F9"),
        ("f10", "F10"),
        ("f11", "F11"),
        ("f12", "F12"),
    ],
    &[
        ("printscreen", "PrtSc"),
        ("insert", "Ins"),
        ("delete", "Del"),
        ("home", "Home"),
        ("end", "End"),
        ("pageup", "PgUp"),
        ("pagedown", "PgDn"),
    ],
];

/// The on-screen modifiers waiting for the next key. Nothing goes to the
/// desktop until then, so none can be left held down there.
#[derive(Debug, Default)]
pub struct Latched(Vec<Mod>);

impl Latched {
    /// Click on a modifier. `true`: it was the only one waiting, and is to be
    /// pressed by itself (Win opens the Start menu).
    pub fn click(&mut self, m: Mod) -> bool {
        match self.0.iter().position(|x| *x == m) {
            Some(i) => {
                self.0.remove(i);
                self.0.is_empty()
            }
            None => {
                self.0.push(m);
                false
            }
        }
    }

    pub fn has(&self, m: Mod) -> bool {
        self.0.contains(&m)
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = Mod> + '_ {
        self.0.iter().copied()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn clear(&mut self) {
        self.0.clear();
    }

    /// The ones for the key being pressed; none are left waiting.
    pub fn take(&mut self) -> Vec<Mod> {
        std::mem::take(&mut self.0)
    }
}

/// Whether a key pressed over a desktop goes as a key, or as text through
/// the input handler (`false`): nothing typed is lost to a wrong layout, and
/// while an input method is composing every key is its own.
pub fn goes_as_key(key: &str, control: bool, alt: bool, composing: bool) -> bool {
    if composing {
        return false;
    }
    match key {
        "space" => control || alt,
        k if k.chars().count() > 1 => true,
        // ⌥ on its own writes symbols (@, #, €…); ⌃⌥ is Ctrl+Alt.
        _ => control,
    }
}

/// The key's name for VNC: an uppercase letter with ⇧ held, as RFC 6143
/// asks (7.5.4); otherwise servers let go of Shift to write a lowercase one,
/// and Ctrl+Shift+C turns into Ctrl+C.
pub fn key_with_shift(key: &str, shift: bool) -> String {
    let mut chars = key.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if shift && c.is_lowercase() => {
            let upper: String = c.to_uppercase().collect();
            // "ß" has no single uppercase.
            if upper.chars().count() == 1 { upper } else { key.into() }
        }
        _ => key.into(),
    }
}

// ---- the Mac's keyboard --------------------------------------------------------------

/// The key behind the keystroke being handled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NativeKey {
    /// Virtual keycode (Carbon `kVK_…`), always as on an ANSI keyboard: 0x32
    /// is the key left of 1, and 0x0A the one ISO keyboards have next to ⇧.
    pub code: u16,
    pub shift: bool,
    pub control: bool,
    /// Sent again because the key is held; gpui doesn't say so for keys
    /// without a character (arrows, Backspace, F5).
    pub repeat: bool,
}

/// Read from the current AppKit event; gpui only gives the character.
/// `None` when it isn't a key event.
pub fn native_key() -> Option<NativeKey> {
    #[cfg(target_os = "macos")]
    return mac::native_key();
    #[cfg(not(target_os = "macos"))]
    None
}

/// What the key of the current AppKit event writes with ⇧, for the on-screen
/// Shift: with ⇧ really held, gpui would name the key by it ("!", not "1").
pub fn shifted_char() -> Option<char> {
    #[cfg(target_os = "macos")]
    return mac::shifted_char();
    #[cfg(not(target_os = "macos"))]
    None
}

/// macOS swaps two codes on ISO keyboards.
fn ansi_code(code: u16, iso: bool) -> u16 {
    match code {
        0x0a if iso => 0x32,
        0x32 if iso => 0x0a,
        c => c,
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::{CStr, c_char, c_void};

    use super::NativeKey;

    type Id = *mut c_void;
    type Sel = *mut c_void;

    #[link(name = "AppKit", kind = "framework")]
    #[link(name = "objc")]
    unsafe extern "C" {
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
        /// Null until there is an application (tests have none).
        static NSApp: Id;
    }

    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn LMGetKbdType() -> u8;
        fn KBGetLayoutType(keyboard_type: i16) -> u32;
    }

    const KEYBOARD_ISO: u32 = u32::from_be_bytes(*b"ISO ");

    pub fn shifted_char() -> Option<char> {
        native_key()?;
        // SAFETY: as in `native_key`, which checked that there is a key
        // event; the string is read before the autorelease pool drains.
        unsafe {
            let id_fn: unsafe extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
            let chars_fn: unsafe extern "C" fn(Id, Sel, usize) -> Id =
                std::mem::transmute(objc_msgSend as *const c_void);
            let utf8_fn: unsafe extern "C" fn(Id, Sel) -> *const c_char =
                std::mem::transmute(objc_msgSend as *const c_void);
            let event = id_fn(NSApp, sel_registerName(c"currentEvent".as_ptr()));
            let text = chars_fn(
                event,
                sel_registerName(c"charactersByApplyingModifiers:".as_ptr()),
                1 << 17,
            );
            if text.is_null() {
                return None;
            }
            let utf8 = utf8_fn(text, sel_registerName(c"UTF8String".as_ptr()));
            if utf8.is_null() {
                return None;
            }
            let mut chars = CStr::from_ptr(utf8).to_str().ok()?.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) if !c.is_control() => Some(c),
                _ => None,
            }
        }
    }

    pub fn native_key() -> Option<NativeKey> {
        // SAFETY: plain property reads, on the main thread (key handlers);
        // `keyCode` raises for other events, so the type is checked first.
        unsafe {
            let id_fn: unsafe extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
            let word_fn: unsafe extern "C" fn(Id, Sel) -> usize = std::mem::transmute(objc_msgSend as *const c_void);
            let short_fn: unsafe extern "C" fn(Id, Sel) -> u16 = std::mem::transmute(objc_msgSend as *const c_void);
            if NSApp.is_null() {
                return None;
            }
            let event = id_fn(NSApp, sel_registerName(c"currentEvent".as_ptr()));
            // NSEventTypeKeyDown, NSEventTypeKeyUp.
            if event.is_null() || !matches!(word_fn(event, sel_registerName(c"type".as_ptr())), 10 | 11) {
                return None;
            }
            let bool_fn: unsafe extern "C" fn(Id, Sel) -> i8 = std::mem::transmute(objc_msgSend as *const c_void);
            let flags = word_fn(event, sel_registerName(c"modifierFlags".as_ptr()));
            let iso = KBGetLayoutType(i16::from(LMGetKbdType())) == KEYBOARD_ISO;
            Some(NativeKey {
                code: super::ansi_code(short_fn(event, sel_registerName(c"keyCode".as_ptr())), iso),
                shift: flags & (1 << 17) != 0,
                control: flags & (1 << 18) != 0,
                repeat: bool_fn(event, sel_registerName(c"isARepeat".as_ptr())) != 0,
            })
        }
    }
}

/// PC scancode of a Mac key by its position. Letters, digits and symbols
/// only: the others go by name, the same on every keyboard.
fn position(code: u16) -> Option<u16> {
    // Keycodes in the order of the PC keyboard's rows, from these scancodes.
    const ROWS: [(u16, &[u16]); 4] = [
        (
            0x02,
            &[0x12, 0x13, 0x14, 0x15, 0x17, 0x16, 0x1a, 0x1c, 0x19, 0x1d, 0x1b, 0x18],
        ),
        (
            0x10,
            &[0x0c, 0x0d, 0x0e, 0x0f, 0x11, 0x10, 0x20, 0x22, 0x1f, 0x23, 0x21, 0x1e],
        ),
        (
            0x1e,
            &[0x00, 0x01, 0x02, 0x03, 0x05, 0x04, 0x26, 0x28, 0x25, 0x29, 0x27, 0x32],
        ),
        (
            0x2b,
            &[0x2a, 0x06, 0x07, 0x08, 0x09, 0x0b, 0x2d, 0x2e, 0x2b, 0x2f, 0x2c],
        ),
    ];
    Some(match code {
        0x0a => 0x56,
        // JIS: ¥ and _.
        0x5d => 0x7d,
        0x5e => 0x73,
        c => ROWS
            .iter()
            .find_map(|(first, keys)| keys.iter().position(|k| *k == c).map(|i| first + i as u16))?,
    })
}

/// The number pad's operators, in the same place on every keyboard.
fn keypad(code: u16) -> Option<u16> {
    Some(match code {
        0x43 => 0x37,
        0x45 => 0x4e,
        0x4b => 0xe035,
        0x4e => 0x4a,
        _ => return None,
    })
}

// ---- Windows layouts -------------------------------------------------------------------

/// What each key writes, alone and with Shift: the 13 keys from the left of
/// 1 to Backspace, the 12 after Tab, the 12 after Caps Lock (with the one
/// next to Enter) and the 11 after Shift (with the extra ISO one).
struct WindowsLayout {
    plain: [&'static str; 4],
    shift: [&'static str; 4],
    /// Pairs: what AltGr writes and the character of its key without it (the
    /// one with Shift when it takes both).
    altgr: &'static str,
    /// Characters of the above that wait for the next key.
    dead: &'static str,
    /// Where Windows and Linux differ on the same keyboard: more pairs of
    /// each, and more characters that wait on Windows.
    linux_altgr: &'static str,
    windows_altgr: &'static str,
    windows_dead: &'static str,
}

/// To name only what a layout has.
const EMPTY: WindowsLayout = WindowsLayout {
    plain: [""; 4],
    shift: [""; 4],
    altgr: "",
    dead: "",
    linux_altgr: "",
    windows_altgr: "",
    windows_dead: "",
};

const US: WindowsLayout = WindowsLayout {
    plain: ["`1234567890-=", "qwertyuiop[]", "asdfghjkl;'\\", "\\zxcvbnm,./"],
    shift: ["~!@#$%^&*()_+", "QWERTYUIOP{}", "ASDFGHJKL:\"|", "|ZXCVBNM<>?"],
    ..EMPTY
};
const UK: WindowsLayout = WindowsLayout {
    plain: ["`1234567890-=", "qwertyuiop[]", "asdfghjkl;'#", "\\zxcvbnm,./"],
    shift: ["¬!\"£$%^&*()_+", "QWERTYUIOP{}", "ASDFGHJKL:@~", "|ZXCVBNM<>?"],
    altgr: "€4",
    windows_altgr: "áaéeíióoúuÁAÉEÍIÓOÚU",
    ..EMPTY
};
const SPANISH: WindowsLayout = WindowsLayout {
    plain: ["º1234567890'¡", "qwertyuiop`+", "asdfghjklñ´ç", "<zxcvbnm,.-"],
    shift: ["ª!\"·$%&/()=?¿", "QWERTYUIOP^*", "ASDFGHJKLÑ¨Ç", ">ZXCVBNM;:_"],
    altgr: "\\º|1@2#3~4€e¬6[`]+{´}ç",
    dead: "`^´¨",
    windows_dead: "~",
    ..EMPTY
};
const LATIN_AMERICAN: WindowsLayout = WindowsLayout {
    plain: ["|1234567890'¿", "qwertyuiop´+", "asdfghjklñ{}", "<zxcvbnm,.-"],
    shift: ["°!\"#$%&/()=?¡", "QWERTYUIOP¨*", "ASDFGHJKLÑ[]", ">ZXCVBNM;:_"],
    altgr: "\\'@q~+^{`}¬|",
    dead: "´¨^`",
    ..EMPTY
};
const FRENCH: WindowsLayout = WindowsLayout {
    plain: ["²&é\"'(-è_çà)=", "azertyuiop^$", "qsdfghjklmù*", "<wxcvbn,;:!"],
    shift: ["²1234567890°+", "AZERTYUIOP¨£", "QSDFGHJKLM%µ", ">WXCVBN?./§"],
    altgr: "~é#\"{'[(|-`è\\_^ç@à])}=€e¤$",
    dead: "^¨",
    windows_dead: "~`",
    ..EMPTY
};
const GERMAN: WindowsLayout = WindowsLayout {
    plain: ["^1234567890ß´", "qwertzuiopü+", "asdfghjklöä#", "<yxcvbnm,.-"],
    shift: ["°!\"§$%&/()=?`", "QWERTZUIOPÜ*", "ASDFGHJKLÖÄ'", ">YXCVBNM;:_"],
    altgr: "²2³3{7[8]9}0\\ß@q€e~+|<µm",
    dead: "^´`",
    ..EMPTY
};
const ITALIAN: WindowsLayout = WindowsLayout {
    plain: ["\\1234567890'ì", "qwertyuiopè+", "asdfghjklòàù", "<zxcvbnm,.-"],
    shift: ["|!\"£$%&/()=?^", "QWERTYUIOPé*", "ASDFGHJKLç°§", ">ZXCVBNM;:_"],
    altgr: "€e@ò#à[è]+{é}*",
    // Windows only has them by their number, with Alt.
    linux_altgr: "~ì`'",
    ..EMPTY
};
const PORTUGUESE: WindowsLayout = WindowsLayout {
    plain: ["\\1234567890'«", "qwertyuiop+´", "asdfghjklçº~", "<zxcvbnm,.-"],
    shift: ["|!\"#$%&/()=?»", "QWERTYUIOP*`", "ASDFGHJKLÇª^", ">ZXCVBNM;:_"],
    altgr: "@2£3§4€e{7[8]9}0¨+",
    dead: "´`~^¨",
    ..EMPTY
};

/// The layouts a profile can announce (`rdp_client::KEYBOARD_LAYOUTS`).
fn windows_layout(id: u32) -> Option<&'static WindowsLayout> {
    Some(match id {
        0x0409 => &US,
        0x0809 => &UK,
        // Catalan is the Spanish keyboard.
        0x040A | 0x0403 => &SPANISH,
        0x080A => &LATIN_AMERICAN,
        0x040C => &FRENCH,
        0x0407 => &GERMAN,
        0x0410 => &ITALIAN,
        0x0816 => &PORTUGUESE,
        _ => return None,
    })
}

impl WindowsLayout {
    /// The key that writes `c`, preferably without Shift, and whether it
    /// takes Shift.
    fn find(&self, c: char) -> Option<Stroke> {
        [(&self.plain, false), (&self.shift, true)]
            .into_iter()
            .find_map(|(rows, shift)| {
                rows.iter().enumerate().find_map(|(row, keys)| {
                    let i = keys.chars().position(|k| k == c)? as u16;
                    let code = match (row, i) {
                        (0, 0) => 0x29,
                        (0, i) => 0x02 + i - 1,
                        (1, i) => 0x10 + i,
                        (2, 11) => 0x2b,
                        (2, i) => 0x1e + i,
                        (_, 0) => 0x56,
                        (_, i) => 0x2c + i - 1,
                    };
                    Some(Stroke {
                        code,
                        shift: Some(shift),
                    })
                })
            })
    }
}

/// The accents of dead keys, with the letters they write and what goes under them.
const ACCENTS: [(char, &str, &str); 5] = [
    ('´', "áéíóúýÁÉÍÓÚÝ", "aeiouyAEIOUY"),
    ('`', "àèìòùÀÈÌÒÙ", "aeiouAEIOU"),
    ('^', "âêîôûÂÊÎÔÛ", "aeiouAEIOU"),
    ('¨', "äëïöüÿÄËÏÖÜ", "aeiouyAEIOU"),
    ('~', "ãõñÃÕÑ", "aonAON"),
];

/// A key to press to write something, and what to hold meanwhile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TextStroke {
    /// Symbol of this particular key (an accent and its base are separate).
    pub symbol: char,
    /// PC set-1 scancode.
    pub code: u16,
    pub shift: bool,
    pub altgr: bool,
    case_pair: bool,
}

impl TextStroke {
    /// Only invert Shift on a letter key with both cases. In particular,
    /// French é shares a key with 2, and AltGr combinations are separate.
    pub fn shift_for_caps(&self, caps: bool) -> bool {
        self.shift ^ (caps && self.case_pair)
    }
}

impl WindowsLayout {
    /// The key that writes `c`, dead or not.
    fn key(&self, c: char, windows: bool) -> Option<TextStroke> {
        let plain = |s: Stroke| TextStroke {
            symbol: c,
            code: s.code,
            shift: s.shift == Some(true),
            altgr: false,
            case_pair: c.is_ascii_alphabetic()
                || (!c.is_ascii() && {
                    let other = if c.is_lowercase() {
                        c.to_uppercase().next()
                    } else {
                        c.to_lowercase().next()
                    };
                    other
                        .filter(|&o| o != c)
                        .and_then(|o| self.find(o))
                        .is_some_and(|o| o.code == s.code)
                }),
        };
        self.find(c).map(plain).or_else(|| {
            let more = if windows { self.windows_altgr } else { self.linux_altgr };
            let pairs: Vec<char> = self.altgr.chars().chain(more.chars()).collect();
            let [_, on] = pairs.as_chunks::<2>().0.iter().find(|[to, _]| *to == c)?;
            Some(TextStroke {
                altgr: true,
                case_pair: false,
                ..plain(self.find(*on)?)
            })
        })
    }

    fn write(&self, c: char, windows: bool) -> Option<Vec<TextStroke>> {
        let dead = |c| self.dead.contains(c) || windows && self.windows_dead.contains(c);
        let space = TextStroke {
            symbol: ' ',
            code: 0x39,
            shift: false,
            altgr: false,
            case_pair: false,
        };
        if let Some(k) = self.key(c, windows) {
            // On its own, an accent takes a space after it. On Linux that
            // makes quotes of these two, which come out if pressed twice.
            return Some(match c {
                '´' | '¨' if dead(c) && !windows => vec![k, k],
                _ if dead(c) => vec![k, space],
                _ => vec![k],
            });
        }
        ACCENTS.iter().find_map(|(accent, letters, under)| {
            let i = letters.chars().position(|l| l == c)?;
            let base = under.chars().nth(i)?;
            let accent = self.key(*accent, windows).filter(|_| dead(*accent))?;
            Some(vec![accent, self.key(base, windows)?])
        })
    }
}

/// The keys that write `c` on a machine with the Windows layout `layout`
/// (US if unknown); none when that keyboard can't. `windows`: it runs Windows.
pub fn text_strokes(c: char, layout: u32, windows: bool) -> Vec<TextStroke> {
    let special = match c {
        '\n' | '\r' => Some(0x1c),
        '\t' => Some(0x0f),
        ' ' | '\u{a0}' => Some(0x39),
        _ => None,
    };
    if let Some(code) = special {
        return vec![TextStroke {
            symbol: c,
            code,
            shift: false,
            altgr: false,
            case_pair: false,
        }];
    }
    windows_layout(layout)
        .unwrap_or(&US)
        .write(c, windows)
        .unwrap_or_default()
}

static MAC_LAYOUT: AtomicU32 = AtomicU32::new(0);

/// The Windows layout closest to the one the Mac uses now; 0 if there is none.
pub fn mac_layout() -> u32 {
    MAC_LAYOUT.load(Ordering::Relaxed)
}

/// Keep [`mac_layout`] as the user changes it.
pub fn follow_mac_layout(cx: &mut gpui::App) {
    let read = |cx: &mut gpui::App| MAC_LAYOUT.store(layout_of_mac(cx.keyboard_layout().id()), Ordering::Relaxed);
    read(cx);
    cx.on_keyboard_layout_change(read).detach();
}

/// `id`: `com.apple.keylayout.Spanish-ISO`.
fn layout_of_mac(id: &str) -> u32 {
    let name = id.rsplit('.').next().unwrap_or(id);
    const NAMES: [(&str, u32); 22] = [
        ("Spanish", 0x040A),
        ("Catalan", 0x0403),
        ("LatinAmerican", 0x080A),
        ("British", 0x0809),
        ("Irish", 0x0809),
        ("French", 0x040C),
        ("ABC-AZERTY", 0x040C),
        ("Belgian", 0x040C),
        ("German", 0x0407),
        ("Austrian", 0x0407),
        ("ABC-QWERTZ", 0x0407),
        // With the letters where the German one has them.
        ("SwissGerman", 0x0407),
        ("SwissFrench", 0x0407),
        ("Croatian", 0x0407),
        ("Czech", 0x0407),
        ("Hungarian", 0x0407),
        ("Slovak", 0x0407),
        ("Slovenian", 0x0407),
        ("Italian", 0x0410),
        ("Portuguese", 0x0816),
        ("US", 0x0409),
        ("ABC", 0x0409),
    ];
    // "Czech-QWERTY".
    if name.ends_with("-QWERTY") {
        return 0x0409;
    }
    NAMES
        .iter()
        .find(|(n, _)| name.starts_with(n))
        .map_or(0, |(_, layout)| *layout)
}

/// How to press a key over RDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stroke {
    /// PC set-1 scancode, with the 0xE0 prefix as 0xE0xx.
    pub code: u16,
    /// Whether that key writes the character with Shift (`Some(true)`) or
    /// without; `None`: Shift stays as the user has it.
    pub shift: Option<bool>,
}

/// The key to press for a gpui key name, or the Mac key (`code`) behind it,
/// on a server with the Windows layout `layout` (0: unknown).
pub fn rdp_stroke(key: &str, code: Option<u16>, layout: u32) -> Option<Stroke> {
    let as_is = |code| Stroke { code, shift: None };
    if key.chars().count() > 1 {
        return scancode(key).map(as_is);
    }
    if let Some(pad) = code.and_then(keypad) {
        return Some(as_is(pad));
    }
    let c = key.chars().next()?;
    if let Some(stroke) = windows_layout(layout).and_then(|l| l.find(lowercase(c))) {
        // ⌃⇧letter keeps its Shift. So does a digit where the layout writes
        // it with Shift (French): Ctrl+1 there is Ctrl and that key, and
        // Shift added to it would make another shortcut.
        let keeps_shift = c.is_alphabetic() || (c.is_ascii_digit() && stroke.shift == Some(true));
        return Some(if keeps_shift { as_is(stroke.code) } else { stroke });
    }
    code.and_then(position)
        .or_else(|| scancode(key))
        .map(as_is)
        .or_else(|| US.find(c))
}

fn lowercase(c: char) -> char {
    let mut lower = c.to_lowercase();
    match (lower.next(), lower.next()) {
        (Some(l), None) => l,
        _ => c,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const US_ID: u32 = 0x0409;
    const ES_ID: u32 = 0x040A;
    const FR_ID: u32 = 0x040C;
    const DE_ID: u32 = 0x0407;

    /// The character `code` writes on a Windows layout.
    fn on_windows(layout: u32, stroke: Stroke) -> char {
        let l = windows_layout(layout).unwrap();
        let rows = if stroke.shift == Some(true) { &l.shift } else { &l.plain };
        let (row, i) = match stroke.code {
            0x29 => (0, 0),
            0x02..=0x0d => (0, stroke.code - 1),
            0x10..=0x1b => (1, stroke.code - 0x10),
            0x2b => (2, 11),
            0x1e..=0x28 => (2, stroke.code - 0x1e),
            0x56 => (3, 0),
            0x2c..=0x35 => (3, stroke.code - 0x2b),
            c => panic!("{c:#x}"),
        };
        rows[row].chars().nth(usize::from(i)).unwrap()
    }

    #[test]
    fn layouts_are_complete() {
        for (id, name) in crate::rdp_client::KEYBOARD_LAYOUTS {
            let Some(l) = windows_layout(id) else {
                assert_eq!(id, 0, "no layout for {name}");
                continue;
            };
            for rows in [&l.plain, &l.shift] {
                let sizes = rows.map(|r| r.chars().count());
                assert_eq!(sizes, [13, 12, 12, 11], "{name}");
            }
            for pairs in [l.altgr, l.linux_altgr, l.windows_altgr] {
                assert_eq!(pairs.chars().count() % 2, 0, "{name}");
                for [_, on] in pairs.chars().collect::<Vec<_>>().as_chunks::<2>().0 {
                    assert!(l.find(*on).is_some(), "{name}: no key {on}");
                }
            }
            let mut dead = l.dead.chars().chain(l.windows_dead.chars());
            assert!(dead.all(|c| l.key(c, true).is_some()), "{name}");
            // Every letter and digit is there, at the key that writes it.
            for c in ('a'..='z').chain('0'..='9') {
                let s = l.find(c).unwrap_or_else(|| panic!("{name}: no {c}"));
                assert_eq!(on_windows(id, s), c, "{name}");
            }
        }
    }

    #[test]
    fn caps_lock_only_reverses_letter_pairs() {
        let shifted = |c, layout| {
            text_strokes(c, layout, false)
                .iter()
                .map(|s| s.shift_for_caps(true))
                .collect::<Vec<_>>()
        };
        assert_eq!(shifted('ñ', ES_ID), [true]);
        assert_eq!(shifted('Ñ', ES_ID), [false]);
        assert_eq!(shifted('á', ES_ID), [false, true]);
        assert_eq!(shifted('Ü', ES_ID), [true, false]);
        assert_eq!(shifted('é', FR_ID), [false]);
        assert_eq!(shifted('2', FR_ID), [true]);
        assert_eq!(shifted('€', ES_ID), [false]);
        assert_eq!(shifted('|', ES_ID), [false]);
    }

    /// Text as keys: Shift, AltGr and accents, each on its layout.
    #[test]
    fn text_as_keys() {
        let on = |c, layout, windows| -> Vec<(u16, bool, bool)> {
            text_strokes(c, layout, windows)
                .iter()
                .map(|s| (s.code, s.shift, s.altgr))
                .collect()
        };
        let keys = |c, layout| on(c, layout, false);
        assert_eq!(keys('ñ', ES_ID), [(0x27, false, false)]);
        assert_eq!(keys('Ñ', ES_ID), [(0x27, true, false)]);
        assert_eq!(keys('@', ES_ID), [(0x03, false, true)]);
        assert_eq!(keys('á', ES_ID), [(0x28, false, false), (0x1e, false, false)]);
        assert_eq!(keys('Ü', ES_ID), [(0x28, true, false), (0x16, true, false)]);
        assert_eq!(keys('^', ES_ID), [(0x1a, true, false), (0x39, false, false)]);
        assert_eq!(keys('@', US_ID), [(0x03, true, false)]);
        assert_eq!(keys('^', US_ID), [(0x07, true, false)]);
        assert_eq!(keys('ñ', US_ID), []);
        // Written straight there, not with its dead key.
        assert_eq!(keys('à', FR_ID), [(0x0b, false, false)]);
        assert_eq!(keys('ê', FR_ID), [(0x1a, false, false), (0x12, false, false)]);
        assert_eq!(keys('{', 0x0410), [(0x1a, true, true)]);
        assert_eq!(keys('\n', ES_ID), [(0x1c, false, false)]);
        assert_eq!(keys('´', ES_ID), [(0x28, false, false); 2]);
        assert_eq!(on('´', ES_ID, true), [(0x28, false, false), (0x39, false, false)]);
        // Windows waits for the next key after some that Linux writes at once.
        assert_eq!(keys('~', ES_ID), [(0x05, false, true)]);
        assert_eq!(on('~', ES_ID, true), [(0x05, false, true), (0x39, false, false)]);
        assert_eq!(on('õ', ES_ID, true), [(0x05, false, true), (0x18, false, false)]);
        assert_eq!(on('`', FR_ID, true), [(0x08, false, true), (0x39, false, false)]);
        // And has accents on the British keyboard.
        assert_eq!(on('É', 0x0809, true), [(0x12, true, true)]);
        assert_eq!(keys('É', 0x0809), []);
        // What a command line needs, on every layout.
        for (id, name) in crate::rdp_client::KEYBOARD_LAYOUTS {
            for (c, windows) in (' '..='~').flat_map(|c| [(c, false), (c, true)]) {
                let missing = windows && id == 0x0410 && "~`".contains(c);
                assert_eq!(text_strokes(c, id, windows).is_empty(), missing, "{name}: {c}");
            }
        }
    }

    #[test]
    fn layouts_of_the_mac() {
        for (id, layout) in [
            ("com.apple.keylayout.Spanish-ISO", ES_ID),
            ("com.apple.keylayout.US", US_ID),
            ("com.apple.keylayout.USInternational-PC", US_ID),
            ("com.apple.keylayout.ABC", US_ID),
            ("com.apple.keylayout.ABC-AZERTY", FR_ID),
            ("com.apple.keylayout.German-DIN-2137", DE_ID),
            ("com.apple.keylayout.Belgian", FR_ID),
            ("com.apple.keylayout.SwissFrench", DE_ID),
            ("com.apple.keylayout.Czech", DE_ID),
            ("com.apple.keylayout.Czech-QWERTY", US_ID),
            ("com.apple.keylayout.Greek", 0),
        ] {
            assert_eq!(layout_of_mac(id), layout, "{id}");
        }
    }

    /// Shortcuts by the physical key: Mac layout, what gpui calls the key,
    /// its keycode, and the scancode with the server's own layout (0).
    #[test]
    fn physical_shortcuts() {
        for (mac, key, code, scan) in [
            ("Spanish", "c", 0x08, 0x2e),
            ("Spanish", "z", 0x06, 0x2c),
            ("Spanish", "ñ", 0x29, 0x27),
            ("Spanish", "º", 0x32, 0x29),
            ("Spanish", "<", 0x0a, 0x56),
            ("Spanish", "+", 0x1e, 0x1b),
            // ⌃⇧7: gpui gives the character.
            ("Spanish", "/", 0x1a, 0x08),
            // A and Q, Z and W, M: elsewhere on AZERTY.
            ("AZERTY", "a", 0x0c, 0x10),
            ("AZERTY", "q", 0x00, 0x1e),
            ("AZERTY", "z", 0x0d, 0x11),
            ("AZERTY", "w", 0x06, 0x2c),
            ("AZERTY", "m", 0x29, 0x27),
            ("AZERTY", "&", 0x12, 0x02),
            ("AZERTY", "é", 0x13, 0x03),
            ("QWERTZ", "z", 0x10, 0x15),
            ("QWERTZ", "y", 0x06, 0x2c),
            ("QWERTZ", "ü", 0x21, 0x1a),
            ("QWERTZ", "ß", 0x1b, 0x0c),
        ] {
            let got = rdp_stroke(key, Some(code), 0);
            assert_eq!(
                got,
                Some(Stroke {
                    code: scan,
                    shift: None
                }),
                "{mac} {key}"
            );
        }
    }

    /// With the server's layout known, its key for the character, whatever
    /// the Mac's: ⌃Z undoes from any keyboard on any server.
    #[test]
    fn shortcuts_with_the_server_layout() {
        // (key, its code on that Mac's keyboard), server, scancode, Shift.
        for (mac, key, code, server, scan, shift) in [
            ("Spanish", "z", 0x06, DE_ID, 0x15, None),
            ("Spanish", "a", 0x00, FR_ID, 0x10, None),
            ("Spanish", "ñ", 0x29, ES_ID, 0x27, None),
            ("Spanish", "/", 0x1a, US_ID, 0x35, Some(false)),
            ("Spanish", "+", 0x1e, US_ID, 0x0d, Some(true)),
            ("AZERTY", "a", 0x0c, US_ID, 0x1e, None),
            ("AZERTY", "a", 0x0c, FR_ID, 0x10, None),
            ("AZERTY", "&", 0x12, FR_ID, 0x02, Some(false)),
            ("AZERTY", "1", 0x12, ES_ID, 0x02, Some(false)),
            ("QWERTZ", "z", 0x10, DE_ID, 0x15, None),
            ("QWERTZ", "z", 0x10, ES_ID, 0x2c, None),
            ("QWERTZ", "y", 0x06, US_ID, 0x15, None),
            ("US", "Z", 0x06, FR_ID, 0x11, None),
            ("US", "/", 0x2c, ES_ID, 0x08, Some(true)),
            // Written with AltGr there: the same key as on the Mac.
            ("US", "[", 0x21, ES_ID, 0x1a, None),
            // French writes digits with Shift: ⌃1 is still Ctrl and that key,
            // with the Shift the user has (none here, ⇧ on an AZERTY Mac).
            ("US", "1", 0x12, FR_ID, 0x02, None),
            ("US", "0", 0x1d, FR_ID, 0x0b, None),
            ("AZERTY", "1", 0x12, FR_ID, 0x02, None),
        ] {
            let got = rdp_stroke(key, Some(code), server).unwrap();
            assert_eq!(got, Stroke { code: scan, shift }, "{mac} {key} on {server:#x}");
        }
    }

    #[test]
    fn keys_the_same_everywhere() {
        for layout in [0, ES_ID, FR_ID] {
            for (key, code, scan) in [
                ("enter", 0x24, 0x1c),
                ("left", 0x7b, 0xe04b),
                ("f5", 0x60, 0x3f),
                ("space", 0x31, 0x39),
                // The number pad's.
                ("+", 0x45, 0x4e),
                ("/", 0x4b, 0xe035),
            ] {
                assert_eq!(rdp_stroke(key, Some(code), layout).unwrap().code, scan, "{key}");
            }
        }
        // Without a keycode (⌘V sent as Ctrl+V), the US keyboard's.
        assert_eq!(rdp_stroke("v", None, 0).unwrap().code, 0x2f);
        assert_eq!(rdp_stroke("+", None, 0).unwrap().code, 0x0d);
        assert_eq!(rdp_stroke("\u{1f600}", None, 0), None);
        assert_eq!(rdp_stroke("f35", Some(0), 0), None);
    }

    /// Typed text never depends on a layout: symbols with ⌥ (the Mac's
    /// AltGr), accents and what an input method composes go as text.
    #[test]
    fn text_and_keys() {
        // key, ⌃, ⌥, composing → as a key.
        for (what, key, control, alt, composing, as_key) in [
            ("a letter", "a", false, false, false, false),
            ("ñ", "ñ", false, false, false, false),
            ("⌥2: @ on a Spanish Mac", "2", false, true, false, false),
            ("⌥L: @ on a German one", "l", false, true, false, false),
            ("a dead key (´)", "´", false, false, false, false),
            ("the letter after it", "a", false, false, true, false),
            ("a space", "space", false, false, false, false),
            ("⌃C", "c", true, false, false, true),
            ("⌃⌥E, Ctrl+Alt+E", "e", true, true, false, true),
            ("⌃space", "space", true, false, false, true),
            ("⌥⇥, Alt+Tab", "tab", false, true, false, true),
            ("Enter", "enter", false, false, false, true),
            ("Enter to accept a composition", "enter", false, false, true, false),
            ("arrows among its candidates", "down", false, false, true, false),
        ] {
            assert_eq!(goes_as_key(key, control, alt, composing), as_key, "{what}");
        }
    }

    #[test]
    fn letters_with_shift() {
        assert_eq!(key_with_shift("c", true), "C");
        assert_eq!(key_with_shift("ñ", true), "Ñ");
        assert_eq!(key_with_shift("c", false), "c");
        assert_eq!(key_with_shift("ß", true), "ß");
        assert_eq!(key_with_shift("tab", true), "tab");
        assert_eq!(super::super::keysym("C"), Some(0x43));
    }

    /// Keys are let go by the key itself: ⌃⇧7 is "/" when pressed on a
    /// Spanish keyboard and "7" when ⇧ goes up first.
    #[test]
    fn held_keys() {
        let key = |key: &str, code, down| Input::Key {
            key: key.into(),
            code,
            down,
        };
        let mut h = Held::default();
        assert_eq!(h.set_modifiers(true, true).len(), 2);
        assert_eq!(h.press("/".into(), Some(0x1a)), key("/", Some(0x1a), true));
        // Repeated while held: pressed again, let go once.
        h.press("/".into(), Some(0x1a));
        assert_eq!(
            h.set_modifiers(false, true),
            [Input::Modifier {
                which: Mod::Shift,
                down: false
            }]
        );
        assert_eq!(h.release("/", Some(0x2c)), None);
        assert_eq!(h.release("7", Some(0x1a)), Some(key("/", Some(0x1a), false)));
        assert_eq!(h.release("7", Some(0x1a)), None);
        // Without keycodes, by name.
        h.press("left".into(), None);
        assert_eq!(h.release("left", Some(0x7b)), Some(key("left", None, false)));
    }

    /// The pane loses the keyboard with things held: all of it goes up, once,
    /// and holding ⌃ on the way back is noticed at the next key.
    #[test]
    fn focus_loss_lets_go_of_everything() {
        let mut h = Held {
            pointer: Some((7, 9)),
            ..Default::default()
        };
        h.set_modifiers(false, true);
        h.press("c".into(), Some(0x08));
        h.press("left".into(), Some(0x7b));
        h.buttons = 1;
        let up = h.release_all();
        assert_eq!(up.len(), 4);
        assert!(up.iter().all(Input::passes_view_only), "{up:?}");
        assert!(up.contains(&Input::Modifier {
            which: Mod::Control,
            down: false
        }));
        assert!(up.contains(&Input::Mouse { x: 7, y: 9, buttons: 0 }));
        assert!(h.release_all().is_empty());
        assert_eq!(
            h.set_modifiers(false, true),
            [Input::Modifier {
                which: Mod::Control,
                down: true
            }]
        );
    }

    /// On-screen Ctrl and Alt, then F2: down in order, up in reverse, and the
    /// Ctrl the user holds is neither pressed nor let go.
    #[test]
    fn physical_and_latched_delete_need_confirmation() {
        assert!(secure_attention("delete", None, true, true));
        assert!(secure_attention("backspace", Some(117), true, true));
        assert!(!secure_attention("backspace", Some(51), true, true));
        assert!(!secure_attention("delete", None, false, true));
        let mut held = Held::default();
        held.set_modifiers(false, true);
        held.set_alt(true);
        assert!(secure_attention(
            "delete",
            None,
            held.holds(Mod::Control),
            held.holds(Mod::Alt)
        ));
        assert_eq!(held.release_all().len(), 2);
        assert!(held.release("delete", Some(117)).is_none());
    }
    #[test]
    fn on_screen_chords() {
        let modifier = |which, down| Input::Modifier { which, down };
        let f2 = |down| Input::Key {
            key: "f2".into(),
            code: None,
            down,
        };
        let mut latched = Latched::default();
        assert!(!latched.click(Mod::Control) && !latched.click(Mod::Alt));
        assert!(latched.has(Mod::Alt) && !latched.has(Mod::Win));
        let mods = latched.take();
        assert!(latched.is_empty());
        let mut h = Held::default();
        assert_eq!(
            h.chord(&mods, "f2", None),
            [
                modifier(Mod::Control, true),
                modifier(Mod::Alt, true),
                f2(true),
                f2(false),
                modifier(Mod::Alt, false),
                modifier(Mod::Control, false),
            ]
        );
        h.set_modifiers(false, true);
        assert_eq!(
            h.chord(&mods, "f2", None),
            [modifier(Mod::Alt, true), f2(true), f2(false), modifier(Mod::Alt, false)]
        );
    }

    /// Clicked twice, a modifier goes by itself, unless it was only taken out
    /// of a combination.
    #[test]
    fn on_screen_modifier_by_itself() {
        let mut latched = Latched::default();
        assert!(!latched.click(Mod::Win));
        assert!(latched.click(Mod::Win));
        assert!(latched.is_empty());
        latched.click(Mod::Control);
        latched.click(Mod::Win);
        assert!(!latched.click(Mod::Win));
        assert!(latched.has(Mod::Control));
    }

    /// ⌥ held over ⇥ twice: Alt goes down once, stays down between the keys
    /// and comes up with ⌥, or with everything else when the pane loses the
    /// keyboard.
    #[test]
    fn alt_stays_down_between_keys() {
        let alt = |down| Input::Modifier { which: Mod::Alt, down };
        let tab = |down| Input::Key {
            key: "tab".into(),
            code: Some(0x30),
            down,
        };
        let mut h = Held::default();
        assert!(!h.holds(Mod::Alt));
        let mut sent = Vec::new();
        for _ in 0..2 {
            sent.extend(h.set_alt(true));
            sent.push(h.press("tab".into(), Some(0x30)));
            sent.extend(h.release("tab", Some(0x30)));
        }
        sent.extend(h.set_alt(false));
        assert_eq!(
            sent,
            [alt(true), tab(true), tab(false), tab(true), tab(false), alt(false)]
        );
        assert_eq!(h.set_alt(false), None);
        // An on-screen chord leaves the Alt that is already down as it is.
        h.set_alt(true);
        assert!(h.holds(Mod::Alt));
        assert_eq!(h.chord(&[Mod::Alt], "tab", Some(0x30)), [tab(true), tab(false)]);
        assert_eq!(h.release_all(), [alt(false)]);
        assert!(!h.holds(Mod::Alt) && h.release_all().is_empty());
    }

    /// ⌘C sent as Ctrl+C: Ctrl goes down and up around the key, unless the
    /// user holds the real one, which stays down.
    #[test]
    fn command_as_control() {
        let ctrl = |down| Input::Modifier {
            which: Mod::Control,
            down,
        };
        let c = |down| Input::Key {
            key: "c".into(),
            code: Some(0x08),
            down,
        };
        let mut h = Held::default();
        assert_eq!(
            h.chord(&[Mod::Control], "c", Some(0x08)),
            [ctrl(true), c(true), c(false), ctrl(false)]
        );
        h.set_modifiers(false, true);
        assert_eq!(h.chord(&[Mod::Control], "c", Some(0x08)), [c(true), c(false)]);
    }

    /// ⌘ pressed with a key down: macOS won't say when that one is let go.
    #[test]
    fn command_lets_go_of_the_keys() {
        let mut h = Held::default();
        h.set_modifiers(true, false);
        h.press("left".into(), Some(0x7b));
        h.buttons = 1;
        let up = Input::Key {
            key: "left".into(),
            code: Some(0x7b),
            down: false,
        };
        assert_eq!(h.release_keys(), [up]);
        assert!(h.release_keys().is_empty());
        assert_eq!(h.release("left", Some(0x7b)), None);
        // ⇧ and the button are still followed.
        assert_eq!((h.set_modifiers(true, false).len(), h.buttons), (0, 1));
    }

    /// The two codes macOS swaps on ISO keyboards.
    #[test]
    fn iso_keyboards() {
        assert_eq!(position(ansi_code(0x0a, true)), Some(0x29));
        assert_eq!(position(ansi_code(0x32, true)), Some(0x56));
        assert_eq!(position(ansi_code(0x32, false)), Some(0x29));
        assert_eq!(position(ansi_code(0x00, true)), Some(0x1e));
        // No key event is being handled in a test.
        assert_eq!(native_key(), None);
    }
}
