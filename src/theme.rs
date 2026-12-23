//! Colors and built-in themes (default: Obsidian — minimalist enterprise dark).

use gpui::{Hsla, Rgba};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Rgb {
    pub r: u8,
    pub g: u8,
    pub b: u8,
}

pub struct Theme {
    pub name: &'static str,
    pub foreground: Rgb,
    pub background: Rgb,
    pub cursor: Rgb,
    pub selection: Rgb,
    pub ansi: [Rgb; 16],
    /// UI chrome (tab bar, sidebar).
    pub surface: Rgb,
    pub surface_hover: Rgb,
    /// Part of each palette, though nothing draws it now: every border is a
    /// [`hairline`] derived from the foreground.
    #[allow(dead_code)]
    pub border: Rgb,
    pub muted: Rgb,
    pub accent: Rgb,
    /// Optional procedural gradient preset id (`src/gradients.rs`); `None` for solid themes.
    pub gradient: Option<&'static str>,
}

const fn hex(v: u32) -> Rgb {
    Rgb {
        r: (v >> 16) as u8,
        g: (v >> 8) as u8,
        b: v as u8,
    }
}

#[allow(clippy::too_many_arguments)]
const fn dark_grad_theme(
    name: &'static str,
    gradient_id: &'static str,
    background: u32,
    surface: u32,
    surface_hover: u32,
    border: u32,
    foreground: u32,
    muted: u32,
    accent: u32,
    selection: u32,
) -> Theme {
    Theme {
        name,
        foreground: hex(foreground),
        background: hex(background),
        cursor: hex(accent),
        selection: hex(selection),
        ansi: [
            hex(border),
            hex(0xef7b7f),
            hex(0x82cf94),
            hex(0xebbf76),
            hex(0x78aaf2),
            hex(0xc999eb),
            hex(0x6fd0d4),
            hex(foreground),
            hex(muted),
            hex(0xff9498),
            hex(0x9ce0ab),
            hex(0xf7d292),
            hex(0x96c0ff),
            hex(0xdcb4fa),
            hex(0x8de2e6),
            hex(0xffffff),
        ],
        surface: hex(surface),
        surface_hover: hex(surface_hover),
        border: hex(border),
        muted: hex(muted),
        accent: hex(accent),
        gradient: Some(gradient_id),
    }
}

#[allow(clippy::too_many_arguments)]
const fn light_grad_theme(
    name: &'static str,
    gradient_id: &'static str,
    background: u32,
    surface: u32,
    surface_hover: u32,
    border: u32,
    foreground: u32,
    muted: u32,
    accent: u32,
    selection: u32,
) -> Theme {
    Theme {
        name,
        foreground: hex(foreground),
        background: hex(background),
        cursor: hex(accent),
        selection: hex(selection),
        ansi: [
            hex(foreground),
            hex(0xc02e2a),
            hex(0x21703e),
            hex(0x94600c),
            hex(0x225a9e),
            hex(0x7d3f9c),
            hex(0x187078),
            hex(muted),
            hex(muted),
            hex(0xd9423d),
            hex(0x2e8c50),
            hex(0xb37614),
            hex(0x3273c4),
            hex(0x9754b8),
            hex(0x238b94),
            hex(0x141414),
        ],
        surface: hex(surface),
        surface_hover: hex(surface_hover),
        border: hex(border),
        muted: hex(muted),
        accent: hex(accent),
        gradient: Some(gradient_id),
    }
}

pub const THEMES: &[Theme] = &[
    Theme {
        name: "Cefiro Terminal",
        foreground: hex(0xeceae4),
        background: hex(0x111214),
        cursor: hex(0xdf6f42),
        selection: hex(0x3a261e),
        ansi: [
            hex(0x2c2e33),
            hex(0xe56b6f),
            hex(0x7bc28c),
            hex(0xe2b36b),
            hex(0x6e9fe3),
            hex(0xbe8ee0),
            hex(0x64c2c4),
            hex(0xd6d3cb),
            hex(0x666a73),
            hex(0xf28488),
            hex(0x94d6a3),
            hex(0xf0c989),
            hex(0x8cb8f5),
            hex(0xd4abf0),
            hex(0x82d6d8),
            hex(0xf7f5f0),
        ],
        surface: hex(0x18191c),
        surface_hover: hex(0x25272c),
        border: hex(0x282a30),
        muted: hex(0x92959e),
        accent: hex(0xdf6f42),
        gradient: None,
    },
    Theme {
        name: "Paper",
        foreground: hex(0x1a1917),
        background: hex(0xfaf9f6),
        cursor: hex(0xc45127),
        selection: hex(0xf2dfd5),
        ansi: [
            hex(0x262421),
            hex(0xb83227),
            hex(0x266e40),
            hex(0x94620a),
            hex(0x24599c),
            hex(0x7c3e9c),
            hex(0x1b7178),
            hex(0x6e6a63),
            hex(0x5c5852),
            hex(0xd14338),
            hex(0x338751),
            hex(0xb07814),
            hex(0x3471bf),
            hex(0x9654b8),
            hex(0x268a91),
            hex(0x8f8a80),
        ],
        surface: hex(0xf1efe9),
        surface_hover: hex(0xe6e3db),
        border: hex(0xdcd8ce),
        muted: hex(0x66625a),
        accent: hex(0xc45127),
        gradient: None,
    },
    Theme {
        name: "Ghost",
        foreground: hex(0xe6eaf2),
        background: hex(0x15171c),
        cursor: hex(0x7aa2f7),
        selection: hex(0x293347),
        ansi: [
            hex(0x282c36),
            hex(0xf7768e),
            hex(0x9ece6a),
            hex(0xe0af68),
            hex(0x7aa2f7),
            hex(0xbb9af7),
            hex(0x7dcfff),
            hex(0xc0caf5),
            hex(0x565f89),
            hex(0xff899d),
            hex(0xafd67a),
            hex(0xe9c080),
            hex(0x8db0ff),
            hex(0xc7a9ff),
            hex(0xa4daff),
            hex(0xf0f4ff),
        ],
        surface: hex(0x1c1f26),
        surface_hover: hex(0x282d38),
        border: hex(0x2a2f3a),
        muted: hex(0x8b93a8),
        accent: hex(0x7aa2f7),
        gradient: None,
    },
    Theme {
        name: "Obsidian",
        foreground: hex(0xedf0f5),
        background: hex(0x0f1115),
        cursor: hex(0x5b9bff),
        selection: hex(0x26344d),
        ansi: [
            hex(0x2b303b),
            hex(0xf2777a),
            hex(0x6fd08c),
            hex(0xebb96c),
            hex(0x6ba6ff),
            hex(0xc394f5),
            hex(0x63cfd4),
            hex(0xd6dce6),
            hex(0x636c7e),
            hex(0xff8e91),
            hex(0x88dfa2),
            hex(0xf5cd89),
            hex(0x8bbaff),
            hex(0xd5b0ff),
            hex(0x84dfe3),
            hex(0xf8fafc),
        ],
        surface: hex(0x151820),
        surface_hover: hex(0x222733),
        border: hex(0x232834),
        muted: hex(0x919bad),
        accent: hex(0x4f8ff7),
        gradient: None,
    },
    Theme {
        name: "Alabaster",
        foreground: hex(0x161614),
        background: hex(0xffffff),
        cursor: hex(0xc45127),
        selection: hex(0xebe7df),
        ansi: [
            hex(0x1f2328),
            hex(0xcf222e),
            hex(0x1a7f37),
            hex(0x9a6700),
            hex(0x0969da),
            hex(0x8250df),
            hex(0x1b7c83),
            hex(0x6e7781),
            hex(0x57606a),
            hex(0xa40e26),
            hex(0x2da44e),
            hex(0xbf8700),
            hex(0x218bff),
            hex(0xa475f9),
            hex(0x3192aa),
            hex(0x8c959f),
        ],
        surface: hex(0xf3f2ef),
        surface_hover: hex(0xe7e6e1),
        border: hex(0xdcdbd5),
        muted: hex(0x61605b),
        accent: hex(0xc45127),
        gradient: None,
    },
    Theme {
        name: "Catppuccin Mocha",
        foreground: hex(0xdbe2fa),
        background: hex(0x1e1e2e),
        cursor: hex(0xf5e0dc),
        selection: hex(0x45475a),
        ansi: [
            hex(0x45475a),
            hex(0xf38ba8),
            hex(0xa6e3a1),
            hex(0xf9e2af),
            hex(0x89b4fa),
            hex(0xf5c2e7),
            hex(0x94e2d5),
            hex(0xbac2de),
            hex(0x6c7086),
            hex(0xf38ba8),
            hex(0xa6e3a1),
            hex(0xf9e2af),
            hex(0x89b4fa),
            hex(0xf5c2e7),
            hex(0x94e2d5),
            hex(0xa6adc8),
        ],
        surface: hex(0x181825),
        surface_hover: hex(0x313244),
        border: hex(0x28293a),
        muted: hex(0x9399b2),
        accent: hex(0xcba6f7),
        gradient: None,
    },
    Theme {
        name: "Catppuccin Latte",
        foreground: hex(0x3c3f58),
        background: hex(0xeff1f5),
        cursor: hex(0xdc8a78),
        selection: hex(0xccd0da),
        ansi: [
            hex(0x5c5f77),
            hex(0xd20f39),
            hex(0x40a02b),
            hex(0xdf8e1d),
            hex(0x1e66f5),
            hex(0xea76cb),
            hex(0x179299),
            hex(0x7c7f93),
            hex(0x6c6f85),
            hex(0xd20f39),
            hex(0x40a02b),
            hex(0xdf8e1d),
            hex(0x1e66f5),
            hex(0xea76cb),
            hex(0x179299),
            hex(0x9ca0b0),
        ],
        surface: hex(0xe6e9ef),
        surface_hover: hex(0xd4d8e2),
        border: hex(0xd0d4de),
        muted: hex(0x62667c),
        accent: hex(0x8839ef),
        gradient: None,
    },
    Theme {
        name: "Dracula",
        foreground: hex(0xf8f8f2),
        background: hex(0x282a36),
        cursor: hex(0xf8f8f2),
        selection: hex(0x44475a),
        ansi: [
            hex(0x21222c),
            hex(0xff5555),
            hex(0x50fa7b),
            hex(0xf1fa8c),
            hex(0xbd93f9),
            hex(0xff79c6),
            hex(0x8be9fd),
            hex(0xf8f8f2),
            hex(0x6272a4),
            hex(0xff6e6e),
            hex(0x69ff94),
            hex(0xffffa5),
            hex(0xd6acff),
            hex(0xff92df),
            hex(0xa4ffff),
            hex(0xffffff),
        ],
        surface: hex(0x21222c),
        surface_hover: hex(0x44475a),
        border: hex(0x191a21),
        muted: hex(0x8a91b5),
        accent: hex(0xbd93f9),
        gradient: None,
    },
    Theme {
        name: "Nord",
        foreground: hex(0xd8dee9),
        background: hex(0x2e3440),
        cursor: hex(0xd8dee9),
        selection: hex(0x434c5e),
        ansi: [
            hex(0x3b4252),
            hex(0xbf616a),
            hex(0xa3be8c),
            hex(0xebcb8b),
            hex(0x81a1c1),
            hex(0xb48ead),
            hex(0x88c0d0),
            hex(0xe5e9f0),
            hex(0x4c566a),
            hex(0xbf616a),
            hex(0xa3be8c),
            hex(0xebcb8b),
            hex(0x81a1c1),
            hex(0xb48ead),
            hex(0x8fbcbb),
            hex(0xeceff4),
        ],
        surface: hex(0x272c36),
        surface_hover: hex(0x3b4252),
        border: hex(0x22262e),
        muted: hex(0x929eb3),
        accent: hex(0x88c0d0),
        gradient: None,
    },
    Theme {
        name: "Gruvbox Dark",
        foreground: hex(0xebdbb2),
        background: hex(0x282828),
        cursor: hex(0xebdbb2),
        selection: hex(0x504945),
        ansi: [
            hex(0x282828),
            hex(0xcc241d),
            hex(0x98971a),
            hex(0xd79921),
            hex(0x458588),
            hex(0xb16286),
            hex(0x689d6a),
            hex(0xa89984),
            hex(0x928374),
            hex(0xfb4934),
            hex(0xb8bb26),
            hex(0xfabd2f),
            hex(0x83a598),
            hex(0xd3869b),
            hex(0x8ec07c),
            hex(0xebdbb2),
        ],
        surface: hex(0x1d2021),
        surface_hover: hex(0x3c3836),
        border: hex(0x141617),
        muted: hex(0x9d8e7b),
        accent: hex(0xfe8019),
        gradient: None,
    },
    Theme {
        name: "Solarized Dark",
        foreground: hex(0x839496),
        background: hex(0x002b36),
        cursor: hex(0x93a1a1),
        selection: hex(0x073642),
        ansi: [
            hex(0x073642),
            hex(0xdc322f),
            hex(0x859900),
            hex(0xb58900),
            hex(0x268bd2),
            hex(0xd33682),
            hex(0x2aa198),
            hex(0xeee8d5),
            hex(0x002b36),
            hex(0xcb4b16),
            hex(0x586e75),
            hex(0x657b83),
            hex(0x839496),
            hex(0x6c71c4),
            hex(0x93a1a1),
            hex(0xfdf6e3),
        ],
        surface: hex(0x00212b),
        surface_hover: hex(0x073642),
        border: hex(0x001a21),
        muted: hex(0x7f9294),
        accent: hex(0x268bd2),
        gradient: None,
    },
    Theme {
        name: "Solarized Light",
        foreground: hex(0x657b83),
        background: hex(0xfdf6e3),
        cursor: hex(0x586e75),
        selection: hex(0xeee8d5),
        ansi: [
            hex(0x073642),
            hex(0xdc322f),
            hex(0x859900),
            hex(0xb58900),
            hex(0x268bd2),
            hex(0xd33682),
            hex(0x2aa198),
            hex(0xeee8d5),
            hex(0x002b36),
            hex(0xcb4b16),
            hex(0x586e75),
            hex(0x657b83),
            hex(0x839496),
            hex(0x6c71c4),
            hex(0x93a1a1),
            hex(0xfdf6e3),
        ],
        surface: hex(0xeee8d5),
        surface_hover: hex(0xe4ddc8),
        border: hex(0xd9d2bf),
        muted: hex(0x536a71),
        accent: hex(0x268bd2),
        gradient: None,
    },
    Theme {
        name: "One Dark",
        foreground: hex(0xabb2bf),
        background: hex(0x282c34),
        cursor: hex(0x528bff),
        selection: hex(0x3e4451),
        ansi: [
            hex(0x282c34),
            hex(0xe06c75),
            hex(0x98c379),
            hex(0xe5c07b),
            hex(0x61afef),
            hex(0xc678dd),
            hex(0x56b6c2),
            hex(0xabb2bf),
            hex(0x5c6370),
            hex(0xe06c75),
            hex(0x98c379),
            hex(0xe5c07b),
            hex(0x61afef),
            hex(0xc678dd),
            hex(0x56b6c2),
            hex(0xffffff),
        ],
        surface: hex(0x21252b),
        surface_hover: hex(0x2c313a),
        border: hex(0x181a1f),
        muted: hex(0x8f95a0),
        accent: hex(0x61afef),
        gradient: None,
    },
    Theme {
        name: "Tokyo Night",
        foreground: hex(0xc0caf5),
        background: hex(0x1a1b26),
        cursor: hex(0xc0caf5),
        selection: hex(0x33467c),
        ansi: [
            hex(0x15161e),
            hex(0xf7768e),
            hex(0x9ece6a),
            hex(0xe0af68),
            hex(0x7aa2f7),
            hex(0xbb9af7),
            hex(0x7dcfff),
            hex(0xa9b1d6),
            hex(0x414868),
            hex(0xf7768e),
            hex(0x9ece6a),
            hex(0xe0af68),
            hex(0x7aa2f7),
            hex(0xbb9af7),
            hex(0x7dcfff),
            hex(0xc0caf5),
        ],
        surface: hex(0x16161e),
        surface_hover: hex(0x292e42),
        border: hex(0x101014),
        muted: hex(0x7b83ab),
        accent: hex(0x7aa2f7),
        gradient: None,
    },
    // ---- 20 Harmonized Procedural Gradient Themes ----
    dark_grad_theme(
        "Indigo hour",
        "indigo-hour",
        0x191c38,
        0x202446,
        0x30335c,
        0x333761,
        0xf2eef7,
        0xa39fc2,
        0xe3a79c,
        0x3f3b6b,
    ),
    dark_grad_theme(
        "Cedar smoke",
        "cedar-smoke",
        0x191613,
        0x221e1a,
        0x332c26,
        0x38312a,
        0xf2ede7,
        0xa59a8e,
        0xcabfae,
        0x453b32,
    ),
    dark_grad_theme(
        "Moon haze",
        "moon-haze",
        0x1d222e,
        0x262c3a,
        0x353c4d,
        0x383f50,
        0xf0f1f4,
        0x9fa4b0,
        0xdfd6c5,
        0x3c4354,
    ),
    dark_grad_theme(
        "Kyoto dusk",
        "kyoto-dusk",
        0x0b1530,
        0x121f42,
        0x1d315e,
        0x223663,
        0xf3efe9,
        0x8ea0bc,
        0xe76c27,
        0x274073,
    ),
    dark_grad_theme(
        "Harbor dawn",
        "harbor-dawn",
        0x0f1a30,
        0x16243e,
        0x243652,
        0x283a56,
        0xf2eef0,
        0x919db3,
        0xd9ab9e,
        0x2e4260,
    ),
    dark_grad_theme(
        "Moss light",
        "moss-light",
        0x0e1610,
        0x152118,
        0x233426,
        0x27392b,
        0xedf1e7,
        0x8fa390,
        0xa7b79b,
        0x2c4230,
    ),
    light_grad_theme(
        "Yuzu grove",
        "yuzu-grove",
        0xf4f0d8,
        0xe9e3c4,
        0xdbd3ad,
        0xcfc69c,
        0x232917,
        0x5e6747,
        0x6d7f3d,
        0xe0d8a8,
    ),
    dark_grad_theme(
        "Aurora field",
        "aurora-field",
        0x0a140e,
        0x102017,
        0x1b3324,
        0x1f3a2a,
        0xedf5ef,
        0x89aa93,
        0x92c89b,
        0x22422d,
    ),
    dark_grad_theme(
        "Sage horizon",
        "sage-horizon",
        0x0e192e,
        0x152540,
        0x22395d,
        0x263e63,
        0xeef3f7,
        0x8ca2bc,
        0x9dbb87,
        0x2a466e,
    ),
    dark_grad_theme(
        "Kelp forest",
        "kelp-forest",
        0x091410,
        0x10221c,
        0x1b362d,
        0x203e34,
        0xeff2ea,
        0x87a193,
        0xc9c27f,
        0x224237,
    ),
    dark_grad_theme(
        "Low tide", "low-tide", 0x0b1c26, 0x122836, 0x1d3b4d, 0x224256, 0xebf3f4, 0x82a3ae, 0x87b1ad, 0x21485c,
    ),
    light_grad_theme(
        "Fuji morning",
        "fuji-morning",
        0xf5ece4,
        0xebe0d7,
        0xded0c6,
        0xd1c2b8,
        0x1e2436,
        0x5d6375,
        0x4b5f90,
        0xe3d1c8,
    ),
    light_grad_theme(
        "Snow country",
        "snow-country",
        0xe2e5ea,
        0xd6dae1,
        0xc7ccd5,
        0xbac0ca,
        0x1b1f27,
        0x585e6c,
        0x434b5c,
        0xcdd2dc,
    ),
    dark_grad_theme(
        "Lantern dusk",
        "lantern-dusk",
        0x1d253a,
        0x262f49,
        0x36405e,
        0x3b4564,
        0xf3f0ec,
        0xa2a5b8,
        0xd9bf9c,
        0x404968,
    ),
    dark_grad_theme(
        "Tottori dunes",
        "tottori-dunes",
        0x15233c,
        0x1e3050,
        0x2c436b,
        0x314870,
        0xf3f0ea,
        0x94a4bd,
        0xd4a46d,
        0x324d78,
    ),
    dark_grad_theme(
        "Autumn ridge",
        "autumn-ridge",
        0x1c110b,
        0x291810,
        0x3d2519,
        0x442a1c,
        0xf5efe8,
        0xb09482,
        0xe09c63,
        0x52311f,
    ),
    light_grad_theme(
        "Persimmon haze",
        "persimmon-haze",
        0xe8e4e1,
        0xddd6d0,
        0xd0c6be,
        0xc4b8af,
        0x241c19,
        0x675a53,
        0xc94d29,
        0xe6c8ba,
    ),
    dark_grad_theme(
        "Plum ember",
        "plum-ember",
        0x1f0c11,
        0x2d131a,
        0x421d26,
        0x4a212b,
        0xf5eef0,
        0xb3949b,
        0xd6896d,
        0x57242e,
    ),
    dark_grad_theme(
        "Shrine gate",
        "shrine-gate",
        0x11121d,
        0x1c1926,
        0x2e2230,
        0x342636,
        0xf4eeed,
        0xa8979d,
        0xcb6a63,
        0x47252e,
    ),
    dark_grad_theme(
        "Red horizon",
        "red-horizon",
        0x0e0d0e,
        0x1a1516,
        0x2d1f21,
        0x342325,
        0xf5efef,
        0xab9799,
        0xdf5c63,
        0x4a2022,
    ),
];

/// Procedural gradient preset attached to the active theme (if any).
pub fn active_gradient() -> Option<&'static crate::gradients::GradientPreset> {
    theme().gradient.and_then(crate::gradients::by_id)
}

static CURRENT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// The active theme.
pub fn theme() -> &'static Theme {
    &THEMES[CURRENT.load(std::sync::atomic::Ordering::Relaxed).min(THEMES.len() - 1)]
}

pub fn set_theme(name: &str) {
    let i = THEMES.iter().position(|t| t.name == name).unwrap_or(0);
    CURRENT.store(i, std::sync::atomic::Ordering::Relaxed);
}

pub fn to_hsla(c: Rgb) -> Hsla {
    Rgba {
        r: c.r as f32 / 255.0,
        g: c.g as f32 / 255.0,
        b: c.b as f32 / 255.0,
        a: 1.0,
    }
    .into()
}

/// True when the theme has a light background (e.g. Catppuccin Latte, Solarized Light).
pub fn is_light(t: &Theme) -> bool {
    let lum = 0.2126 * (t.background.r as f32) + 0.7152 * (t.background.g as f32) + 0.0722 * (t.background.b as f32);
    lum > 140.0
}

fn srgb_lut() -> &'static [f32; 256] {
    static LUT: std::sync::OnceLock<[f32; 256]> = std::sync::OnceLock::new();
    LUT.get_or_init(|| {
        let mut t = [0.0f32; 256];
        for (i, slot) in t.iter_mut().enumerate() {
            let v = i as f32 / 255.0;
            *slot = if v <= 0.04045 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            };
        }
        t
    })
}

#[inline]
fn relative_luminance(c: Rgb) -> f32 {
    let lut = srgb_lut();
    0.2126 * lut[c.r as usize] + 0.7152 * lut[c.g as usize] + 0.0722 * lut[c.b as usize]
}

/// WCAG 2.1 contrast ratio between two RGB colors (`1.0..=21.0`).
#[inline]
pub fn contrast_ratio(a: Rgb, b: Rgb) -> f32 {
    let (la, lb) = (relative_luminance(a), relative_luminance(b));
    (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
}

/// Shift `fg` minimally toward white or black until its WCAG contrast against
/// `bg` reaches `min_contrast`. Skips identical `fg == bg` cells and values `<= 1.0`.
pub fn ensure_min_contrast(fg: Rgb, bg: Rgb, min_contrast: f32) -> Rgb {
    if min_contrast <= 1.01 || fg == bg || contrast_ratio(fg, bg) >= min_contrast {
        return fg;
    }
    const WHITE: Rgb = Rgb { r: 255, g: 255, b: 255 };
    const BLACK: Rgb = Rgb { r: 0, g: 0, b: 0 };
    let c_white = contrast_ratio(WHITE, bg);
    let c_black = contrast_ratio(BLACK, bg);
    let prefer_light = relative_luminance(fg) >= relative_luminance(bg);
    let target = if prefer_light {
        if c_white >= min_contrast {
            WHITE
        } else if c_black >= min_contrast {
            BLACK
        } else if c_white >= c_black {
            WHITE
        } else {
            BLACK
        }
    } else if c_black >= min_contrast {
        BLACK
    } else if c_white >= min_contrast {
        WHITE
    } else if c_black >= c_white {
        BLACK
    } else {
        WHITE
    };

    if contrast_ratio(target, bg) < min_contrast {
        return target;
    }

    let mix = |t: f32| -> Rgb {
        let ch = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round().clamp(0.0, 255.0) as u8;
        Rgb {
            r: ch(fg.r, target.r),
            g: ch(fg.g, target.g),
            b: ch(fg.b, target.b),
        }
    };
    let (mut lo, mut hi) = (0.0f32, 1.0f32);
    let mut best = target;
    for _ in 0..8 {
        let mid = 0.5 * (lo + hi);
        let cand = mix(mid);
        if contrast_ratio(cand, bg) >= min_contrast {
            best = cand;
            hi = mid;
        } else {
            lo = mid;
        }
    }
    best
}

/// Crisp, subtle 1px hairline border tuned for both dark and light surfaces.
pub fn hairline(t: &Theme) -> Hsla {
    if is_light(t) {
        Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.09,
        }
        .into()
    } else {
        Rgba {
            r: 1.0,
            g: 1.0,
            b: 1.0,
            a: 0.08,
        }
        .into()
    }
}

/// Slightly stronger 1px border for elevated cards, sheets, and active tabs.
pub fn hairline_strong(t: &Theme) -> Hsla {
    if is_light(t) {
        Rgba {
            r: 0.0,
            g: 0.0,
            b: 0.0,
            a: 0.14,
        }
        .into()
    } else {
        Rgba {
            r: 1.0,
            g: 1.0,
            b: 1.0,
            a: 0.14,
        }
        .into()
    }
}

fn shift_rgb(c: Rgb, delta: i16) -> Rgb {
    let ch = |v: u8| (v as i16 + delta).clamp(0, 255) as u8;
    Rgb {
        r: ch(c.r),
        g: ch(c.g),
        b: ch(c.b),
    }
}

/// Slightly elevated surface for cards, active tabs, and sheets.
pub fn surface_elevated(t: &Theme) -> Hsla {
    if is_light(t) {
        to_hsla(t.background)
    } else {
        to_hsla(shift_rgb(t.surface, 10))
    }
}

/// Hover of whatever rests on [`surface_elevated`]: `surface_hover` is almost
/// the same color as it in the dark themes.
pub fn surface_elevated_hover(t: &Theme) -> Hsla {
    if is_light(t) {
        to_hsla(t.surface_hover)
    } else {
        to_hsla(shift_rgb(t.surface, 24))
    }
}

/// Recessed surface for text inputs inside chrome panels and dialogs.
pub fn surface_input(t: &Theme) -> Hsla {
    if is_light(t) {
        to_hsla(t.background)
    } else {
        to_hsla(shift_rgb(t.background, 4))
    }
}

/// Harmonious chrome surface color respecting window opacity/vibrancy.
pub fn chrome_bg(t: &Theme) -> Hsla {
    let op = crate::settings::get().opacity;
    if op < 1.0 {
        to_hsla(t.surface).opacity(op.max(0.78))
    } else {
        to_hsla(t.surface)
    }
}

/// Dark text drawn on light accents (primary buttons, highlighted menu items).
const ON_ACCENT_DARK: Rgb = Rgb { r: 18, g: 20, b: 28 };
const ON_ACCENT_LIGHT: Rgb = Rgb { r: 255, g: 255, b: 255 };

/// Text color on top of a solid `fill`: the dark text or white, whichever has
/// the higher WCAG contrast ratio against it.
pub fn on_color_rgb(fill: Rgb) -> Rgb {
    if contrast_ratio(ON_ACCENT_DARK, fill) >= contrast_ratio(ON_ACCENT_LIGHT, fill) {
        ON_ACCENT_DARK
    } else {
        ON_ACCENT_LIGHT
    }
}

/// Text color on top of `t.accent` (see [`on_color_rgb`]).
pub fn on_accent_rgb(t: &Theme) -> Rgb {
    on_color_rgb(t.accent)
}

/// High-contrast foreground color on top of `t.accent` (see [`on_accent_rgb`]).
pub fn on_accent(t: &Theme) -> Hsla {
    to_hsla(on_accent_rgb(t))
}

/// The accent for small text and icons drawn on chrome (`t.surface`): lifted
/// just enough to reach WCAG AA (4.5:1) in themes whose accent is too dim or
/// too pale for text.
pub fn accent_text(t: &Theme) -> Hsla {
    to_hsla(ensure_min_contrast(t.accent, t.surface, 4.5))
}

/// `c` (a state's color: red, amber, green) as small text drawn straight on the
/// chrome, lifted to WCAG AA when the theme's own is too dim or too pale.
/// Dots, fills and borders keep the raw color.
pub fn chrome_text(c: Rgb, t: &Theme) -> Hsla {
    to_hsla(ensure_min_contrast(c, t.surface, 4.5))
}

/// Like [`chrome_text`], for text on a card, a raised button or a faint tint
/// of its own color: the margin over 4.5 is what those surfaces take away.
pub fn tone_text(c: Rgb, t: &Theme) -> Hsla {
    to_hsla(ensure_min_contrast(c, t.surface, 5.5))
}

/// Profile color names -> theme colors.
pub fn color_by_name(name: &str) -> Rgb {
    let a = &theme().ansi;
    match name {
        "red" => a[1],
        "green" => a[2],
        "yellow" => a[3],
        "blue" => a[4],
        "magenta" => a[5],
        "cyan" => a[6],
        "white" => a[7],
        _ => theme().muted,
    }
}

/// Default UI monospace family for technical metadata (hosts, paths, shortcuts).
pub fn mono_font() -> &'static str {
    if crate::settings::has_sf_mono() {
        ".SF NS Mono"
    } else {
        "Menlo"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    fn contrast(a: Rgb, b: Rgb) -> f32 {
        let lum = |c: Rgb| {
            let f = |v: u8| {
                let v = v as f32 / 255.0;
                if v <= 0.03928 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            };
            0.2126 * f(c.r) + 0.7152 * f(c.g) + 0.0722 * f(c.b)
        };
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// Secondary text (subtitles, headings, hints) must stay readable: WCAG AA.
    #[test]
    fn muted_text_is_readable() {
        for t in THEMES {
            for (what, bg) in [("background", t.background), ("surface", t.surface)] {
                let c = contrast(t.muted, bg);
                assert!(c >= 4.5, "{}: muted on {what} is {c:.2}", t.name);
            }
        }
    }

    /// Text on the accent (primary buttons…) takes whichever of the dark
    /// text or white reads better on it.
    #[test]
    fn on_accent_picks_the_higher_contrast() {
        for t in THEMES {
            let chosen = on_accent_rgb(t);
            let other = if chosen == ON_ACCENT_DARK {
                ON_ACCENT_LIGHT
            } else {
                ON_ACCENT_DARK
            };
            assert!(
                contrast_ratio(chosen, t.accent) >= contrast_ratio(other, t.accent),
                "{}: on_accent {:?} reads worse than {:?}",
                t.name,
                chosen,
                other
            );
        }
        // Cefiro Terminal's orange takes dark text (white was only 3.2:1).
        let terminal = THEMES.iter().find(|t| t.name == "Cefiro Terminal").unwrap();
        assert_eq!(on_accent_rgb(terminal), ON_ACCENT_DARK);
    }

    #[test]
    fn accent_text_reaches_aa_on_chrome() {
        for t in THEMES {
            let c = ensure_min_contrast(t.accent, t.surface, 4.5);
            assert!(
                contrast_ratio(c, t.surface) >= 4.5,
                "{}: {:.2}",
                t.name,
                contrast_ratio(c, t.surface)
            );
        }
    }

    /// State colors as text keep AA on the chrome, on cards and on the tints
    /// they are drawn over (up to 12 % of themselves).
    #[test]
    fn state_text_reaches_aa_where_it_is_drawn() {
        let mix = |a: Rgb, b: Rgb, k: f32| {
            let ch = |a: u8, b: u8| (a as f32 * k + b as f32 * (1. - k)).round() as u8;
            Rgb {
                r: ch(a.r, b.r),
                g: ch(a.g, b.g),
                b: ch(a.b, b.b),
            }
        };
        for t in THEMES {
            let elevated = if is_light(t) {
                t.background
            } else {
                shift_rgb(t.surface, 10)
            };
            for c in [t.ansi[1], t.ansi[2], t.ansi[3]] {
                assert!(contrast_ratio(ensure_min_contrast(c, t.surface, 4.5), t.surface) >= 4.5);
                let tone = ensure_min_contrast(c, t.surface, 5.5);
                for bg in [elevated, mix(c, t.surface, 0.12)] {
                    let ratio = contrast_ratio(tone, bg);
                    assert!(ratio >= 4.45, "{}: {c:?} on {bg:?} is {ratio:.2}", t.name);
                }
            }
        }
    }

    /// Pointing at a card's button or row shows in every theme.
    #[test]
    fn hover_shows_on_elevated_surfaces() {
        for t in THEMES {
            let (rest, hover) = if is_light(t) {
                (t.background, t.surface_hover)
            } else {
                (shift_rgb(t.surface, 10), shift_rgb(t.surface, 24))
            };
            let ratio = contrast_ratio(rest, hover);
            assert!(ratio >= 1.15, "{}: {ratio:.2}", t.name);
        }
    }

    #[test]
    fn all_themes_unique_and_every_gradient_has_theme() {
        let names: HashSet<&str> = THEMES.iter().map(|t| t.name).collect();
        assert_eq!(names.len(), THEMES.len());
        for g in crate::gradients::GRADIENTS {
            assert!(
                THEMES.iter().any(|t| t.gradient == Some(g.id)),
                "missing theme for gradient {}",
                g.id
            );
        }
    }

    #[test]
    fn minimum_contrast_matches_libghostty_and_enforces_wcag() {
        let dark_bg = Rgb { r: 17, g: 18, b: 20 };
        let dim_blue = Rgb { r: 40, g: 55, b: 100 };
        // Cross-check our LUT contrast against libghostty-vt's C implementation.
        let lib_cr = crate::vt::color_contrast(dim_blue, dark_bg) as f32;
        assert!((contrast_ratio(dim_blue, dark_bg) - lib_cr).abs() < 0.05);

        // Disabled (1.0) and identical fg == bg stay untouched.
        assert_eq!(ensure_min_contrast(dim_blue, dark_bg, 1.0), dim_blue);
        assert_eq!(ensure_min_contrast(dark_bg, dark_bg, 7.0), dark_bg);

        // Enforcing 4.5 (WCAG AA) lifts dim blue on dark bg cleanly.
        let lifted = ensure_min_contrast(dim_blue, dark_bg, 4.5);
        assert!(
            contrast_ratio(lifted, dark_bg) >= 4.5,
            "got {}",
            contrast_ratio(lifted, dark_bg)
        );
        // Preserves blue dominance (hue).
        assert!(lifted.b >= lifted.g && lifted.g >= lifted.r);

        // Enforcing 7.0 on light bg darkens light gray.
        let light_bg = Rgb { r: 250, g: 249, b: 246 };
        let pale_gray = Rgb { r: 200, g: 200, b: 200 };
        let darkened = ensure_min_contrast(pale_gray, light_bg, 7.0);
        assert!(contrast_ratio(darkened, light_bg) >= 7.0);
    }
}
