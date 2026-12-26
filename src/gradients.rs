//! Curated 5-stop Oklab gradients with 20 GPU-vector & Retina-native procedural
//! texture effects (hatching, flow lines, film grain, digits, ring halftone,
//! engraving, triangle dots, LED matrix, hex dots, fluted glass, wave lines,
//! contour bands, ASCII, braille, mezzotint, diamond dots, Bayer dither,
//! pixel dither, CRT scanlines, and 45° halftone).
//!
//! All 20 base gradients are rendered directly on the GPU using GPUI's native
//! Metal `ColorSpace::Oklab` linear-gradient shader (infinite mathematical
//! resolution — zero upscaling, zero banding). Eighteen effects are drawn as
//! pure GPU vectors (`Path` triangles with hardware MSAA, Metal SDF rounded
//! quads/rings, and CoreText vector typography); the two fine stochastic grain
//! effects (`FilmGrain` and `Mezzotint`) use 1:1 physical device-pixel seamless
//! tiles matched to the display's exact `scale_factor` so nothing ever blurs or
//! pixelates on 4K/5K/6K Retina displays.

use std::collections::HashMap;
use std::f32::consts::{FRAC_1_SQRT_2, TAU};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::{Duration, Instant};

use crate::theme::Rgb;
use gpui::{
    App, BorderStyle, Bounds, ColorSpace, ContentMask, Corners, Edges, FontWeight, Hsla, Path, Pixels, Point,
    RenderImage, Rgba, TextRun, Window, fill, font, linear_color_stop, linear_gradient, point, px, quad, size,
    transparent_black,
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    #[default]
    Vertical,
    Diagonal,
    Horizontal,
}

impl Direction {
    pub const ALL: [(Direction, &'static str); 3] = [
        (Direction::Vertical, "Vertical"),
        (Direction::Diagonal, "Diagonal"),
        (Direction::Horizontal, "Horizontal"),
    ];
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Effect {
    Hatching,
    FlowLines,
    FilmGrain,
    Digits,
    RingHalftone,
    Engraving,
    TriangleDots,
    LedMatrix,
    HexDots,
    FlutedGlass,
    WaveLines,
    ContourBands,
    Ascii,
    Braille,
    Mezzotint,
    DiamondDots,
    BayerDither,
    PixelDither,
    CrtScanlines,
    Halftone,
}

#[derive(PartialEq)]
pub struct GradientPreset {
    pub id: &'static str,
    pub index: u8,
    pub name: &'static str,
    pub effect: Effect,
    /// In English; show it through `i18n::tr`.
    pub effect_label: &'static str,
    /// Five color stops at 0%, 25%, 50%, 75%, 100%.
    pub stops: [Rgb; 5],
}

const fn hex(v: u32) -> Rgb {
    Rgb {
        r: (v >> 16) as u8,
        g: (v >> 8) as u8,
        b: v as u8,
    }
}

pub const GRADIENTS: &[GradientPreset] = &[
    GradientPreset {
        id: "indigo-hour",
        index: 1,
        name: "Indigo hour",
        effect: Effect::Hatching,
        effect_label: "Shading",
        stops: [
            hex(0x23284E),
            hex(0x403C6E),
            hex(0x826897),
            hex(0xDCA39E),
            hex(0xF4C99E),
        ],
    },
    GradientPreset {
        id: "cedar-smoke",
        index: 2,
        name: "Cedar smoke",
        effect: Effect::FlowLines,
        effect_label: "Flow lines",
        stops: [
            hex(0x1E1A17),
            hex(0x3A312A),
            hex(0x685C50),
            hex(0xA09486),
            hex(0xCEC6B9),
        ],
    },
    GradientPreset {
        id: "moon-haze",
        index: 3,
        name: "Moon haze",
        effect: Effect::FilmGrain,
        effect_label: "Film grain",
        stops: [
            hex(0x3A404E),
            hex(0xA19E99),
            hex(0xE1D8C7),
            hex(0x747883),
            hex(0x222836),
        ],
    },
    GradientPreset {
        id: "kyoto-dusk",
        index: 4,
        name: "Kyoto dusk",
        effect: Effect::Digits,
        effect_label: "Digits",
        stops: [
            hex(0x0B1634),
            hex(0x1E3C6E),
            hex(0x8294A8),
            hex(0xEBAF7F),
            hex(0xE76C27),
        ],
    },
    GradientPreset {
        id: "harbor-dawn",
        index: 5,
        name: "Harbor dawn",
        effect: Effect::RingHalftone,
        effect_label: "Ring halftone",
        stops: [
            hex(0x0F1A30),
            hex(0x253952),
            hex(0x61687C),
            hex(0xB18886),
            hex(0xD9AB9E),
        ],
    },
    GradientPreset {
        id: "moss-light",
        index: 6,
        name: "Moss light",
        effect: Effect::Engraving,
        effect_label: "Engraving",
        stops: [
            hex(0xDFE3D4),
            hex(0xA7B79B),
            hex(0x5E765E),
            hex(0x223225),
            hex(0x080D09),
        ],
    },
    GradientPreset {
        id: "yuzu-grove",
        index: 7,
        name: "Yuzu grove",
        effect: Effect::TriangleDots,
        effect_label: "Triangle dots",
        stops: [
            hex(0xF3EFD2),
            hex(0xE8DEA1),
            hex(0xCEC76F),
            hex(0x99A455),
            hex(0x5C6E3C),
        ],
    },
    GradientPreset {
        id: "aurora-field",
        index: 8,
        name: "Aurora field",
        effect: Effect::LedMatrix,
        effect_label: "LED matrix",
        stops: [
            hex(0x89AEDB),
            hex(0x9AC79E),
            hex(0x487F48),
            hex(0x0F271A),
            hex(0x060807),
        ],
    },
    GradientPreset {
        id: "sage-horizon",
        index: 9,
        name: "Sage horizon",
        effect: Effect::HexDots,
        effect_label: "Hexagon dots",
        stops: [
            hex(0x0E1A32),
            hex(0x2B4872),
            hex(0x7CA0C4),
            hex(0x9DBB87),
            hex(0x6F9558),
        ],
    },
    GradientPreset {
        id: "kelp-forest",
        index: 10,
        name: "Kelp forest",
        effect: Effect::FlutedGlass,
        effect_label: "Fluted glass",
        stops: [
            hex(0x08130F),
            hex(0x15342F),
            hex(0x52664D),
            hex(0xA5A46E),
            hex(0xE3D8A3),
        ],
    },
    GradientPreset {
        id: "low-tide",
        index: 11,
        name: "Low tide",
        effect: Effect::WaveLines,
        effect_label: "Waves",
        stops: [
            hex(0xC9D5C7),
            hex(0x87B1AD),
            hex(0x3D767D),
            hex(0x173D4A),
            hex(0x091A24),
        ],
    },
    GradientPreset {
        id: "fuji-morning",
        index: 12,
        name: "Fuji morning",
        effect: Effect::ContourBands,
        effect_label: "Contour lines",
        stops: [
            hex(0xF4EAE1),
            hex(0xECC8B8),
            hex(0xC0B6BE),
            hex(0x7A89A8),
            hex(0x3E4F7A),
        ],
    },
    GradientPreset {
        id: "snow-country",
        index: 13,
        name: "Snow country",
        effect: Effect::Ascii,
        effect_label: "ASCII",
        stops: [
            hex(0xD6D9DE),
            hex(0xC6CDD5),
            hex(0x9BA2AC),
            hex(0x595F6B),
            hex(0x252932),
        ],
    },
    GradientPreset {
        id: "lantern-dusk",
        index: 14,
        name: "Lantern dusk",
        effect: Effect::Braille,
        effect_label: "Braille",
        stops: [
            hex(0x28334F),
            hex(0x65637A),
            hex(0xC1AC99),
            hex(0xBEA6A4),
            hex(0x8F939E),
        ],
    },
    GradientPreset {
        id: "tottori-dunes",
        index: 15,
        name: "Tottori dunes",
        effect: Effect::Mezzotint,
        effect_label: "Mezzotint",
        stops: [
            hex(0x1A2B49),
            hex(0x486285),
            hex(0xB2B4AF),
            hex(0xCDA371),
            hex(0xA8733F),
        ],
    },
    GradientPreset {
        id: "autumn-ridge",
        index: 16,
        name: "Autumn ridge",
        effect: Effect::DiamondDots,
        effect_label: "Diamonds",
        stops: [
            hex(0x24150E),
            hex(0x5D2E1C),
            hex(0xA45630),
            hex(0xD38D5C),
            hex(0xEAC18C),
        ],
    },
    GradientPreset {
        id: "persimmon-haze",
        index: 17,
        name: "Persimmon haze",
        effect: Effect::BayerDither,
        effect_label: "Bayer dither",
        stops: [
            hex(0xC3CCD3),
            hex(0xD3BFB8),
            hex(0xE0A690),
            hex(0xE28157),
            hex(0xD55530),
        ],
    },
    GradientPreset {
        id: "plum-ember",
        index: 18,
        name: "Plum ember",
        effect: Effect::PixelDither,
        effect_label: "Pixel dither",
        stops: [
            hex(0x290E15),
            hex(0x8F302A),
            hex(0xBC866C),
            hex(0x8CBBC3),
            hex(0xD9D3DD),
        ],
    },
    GradientPreset {
        id: "shrine-gate",
        index: 19,
        name: "Shrine gate",
        effect: Effect::CrtScanlines,
        effect_label: "CRT lines",
        stops: [
            hex(0x10121E),
            hex(0x2D1827),
            hex(0x7C2D31),
            hex(0xC57B72),
            hex(0xE2D3CE),
        ],
    },
    GradientPreset {
        id: "red-horizon",
        index: 20,
        name: "Red horizon",
        effect: Effect::Halftone,
        effect_label: "Halftone",
        stops: [
            hex(0x0B0B0B),
            hex(0x7A2721),
            hex(0xD7585F),
            hex(0xEEB0BD),
            hex(0xC2C7CD),
        ],
    },
];

pub fn by_id(id: &str) -> Option<&'static GradientPreset> {
    if id.is_empty() {
        return None;
    }
    GRADIENTS.iter().find(|g| g.id == id)
}

// ---- Perceptual Oklab color math ----------------------------------------------

#[derive(Clone, Copy)]
struct Lab {
    l: f32,
    a: f32,
    b: f32,
}

#[inline]
fn srgb_to_linear(u: u8) -> f32 {
    let x = (u as f32) / 255.0;
    if x <= 0.04045 {
        x / 12.92
    } else {
        ((x + 0.055) / 1.055).powf(2.4)
    }
}

#[inline]
fn linear_to_srgb_f32(x: f32) -> f32 {
    let x = x.clamp(0.0, 1.0);
    if x <= 0.0031308 {
        12.92 * x
    } else {
        1.055 * x.powf(1.0 / 2.4) - 0.055
    }
}

#[inline]
fn rgb_to_oklab(c: Rgb) -> Lab {
    let r = srgb_to_linear(c.r);
    let g = srgb_to_linear(c.g);
    let b = srgb_to_linear(c.b);
    let l = (0.41222147 * r + 0.53633255 * g + 0.05144599 * b).cbrt();
    let m = (0.2119035 * r + 0.6806995 * g + 0.10739696 * b).cbrt();
    let s = (0.08830246 * r + 0.28171884 * g + 0.6299787 * b).cbrt();
    Lab {
        l: 0.21045426 * l + 0.7936178 * m - 0.004072047 * s,
        a: 1.9779985 * l - 2.4285922 * m + 0.4505937 * s,
        b: 0.025904037 * l + 0.78277177 * m - 0.80867577 * s,
    }
}

#[inline]
fn oklab_to_srgb_f32(c: Lab) -> (f32, f32, f32) {
    let l_ = c.l + 0.39633778 * c.a + 0.21580376 * c.b;
    let m_ = c.l - 0.105561346 * c.a - 0.06385417 * c.b;
    let s_ = c.l - 0.08948418 * c.a - 1.2914855 * c.b;
    let l = l_ * l_ * l_;
    let m = m_ * m_ * m_;
    let s = s_ * s_ * s_;
    (
        linear_to_srgb_f32(4.0767417 * l - 3.3077116 * m + 0.23096994 * s),
        linear_to_srgb_f32(-1.268438 * l + 2.6097574 * m - 0.34131938 * s),
        linear_to_srgb_f32(-0.0041960863 * l - 0.7034186 * m + 1.7076147 * s),
    )
}

#[inline]
fn lab_to_hsla(c: Lab, alpha: f32) -> Hsla {
    let (r, g, b) = oklab_to_srgb_f32(c);
    Hsla::from(Rgba { r, g, b, a: alpha })
}

#[inline]
fn lerp_lab(a: Lab, b: Lab, t: f32) -> Lab {
    Lab {
        l: a.l + (b.l - a.l) * t,
        a: a.a + (b.a - a.a) * t,
        b: a.b + (b.b - a.b) * t,
    }
}

#[inline]
fn sample_labs(stops: &[Lab; 5], t: f32) -> Lab {
    let u = t.clamp(0.0, 1.0) * 4.0;
    let i = (u.floor() as usize).min(3);
    lerp_lab(stops[i], stops[i + 1], u - i as f32)
}

#[inline]
fn shift_lightness(c: Lab, delta_l: f32) -> Lab {
    Lab {
        l: (c.l + delta_l).clamp(0.0, 1.0),
        a: c.a,
        b: c.b,
    }
}

#[inline]
fn hash2(x: i32, y: i32) -> f32 {
    let mut h = (x.wrapping_mul(374_761_393)).wrapping_add(y.wrapping_mul(668_265_263)) as u32;
    h = (h ^ (h >> 13)).wrapping_mul(1_274_126_177);
    h ^= h >> 16;
    (h & 0x00FF_FFFF) as f32 / 16_777_215.0
}

const BAYER8: [[u8; 8]; 8] = [
    [0, 32, 8, 40, 2, 34, 10, 42],
    [48, 16, 56, 24, 50, 18, 58, 26],
    [12, 44, 4, 36, 14, 46, 6, 38],
    [60, 28, 52, 20, 62, 30, 54, 22],
    [3, 35, 11, 43, 1, 33, 9, 41],
    [51, 19, 59, 27, 49, 17, 57, 25],
    [15, 47, 7, 39, 13, 45, 5, 37],
    [63, 31, 55, 23, 61, 29, 53, 21],
];

// ---- Public vector paint entry point ------------------------------------------

/// Configuration for painting a procedural gradient into a GPUI `canvas`.
#[derive(Clone, Copy, PartialEq)]
pub struct GradientPaint {
    pub preset: &'static GradientPreset,
    pub dir: Direction,
    pub with_effect: bool,
    pub base_bg: Rgb,
    /// `0.0..=1.0` blend strength of the gradient over `base_bg`.
    pub intensity: f32,
    /// Pattern scale (`1.0` full canvas, `~0.55` settings thumbnails).
    pub scale: f32,
}

/// Paints a 5-stop Oklab gradient and its procedural vector texture directly
/// into `window` at infinite GPU resolution (or 1:1 physical Retina pixels for
/// fine photographic/mezzotint grain).
pub fn paint_gradient(bounds: Bounds<Pixels>, cfg: GradientPaint, window: &mut Window, cx: &mut App) {
    let w = f32::from(bounds.size.width);
    let h = f32::from(bounds.size.height);
    if w < 1.0 || h < 1.0 {
        return;
    }

    // Clip to currently visible scroll/window region for instant culling in galleries.
    let vis = bounds.intersect(&window.content_mask().bounds);
    let vw = f32::from(vis.size.width);
    let vh = f32::from(vis.size.height);
    if vw < 0.5 || vh < 0.5 {
        return;
    }

    let intensity = cfg.intensity.clamp(0.0, 1.0);
    let base_lab = rgb_to_oklab(cfg.base_bg);
    let labs = cfg.preset.stops.map(|s| lerp_lab(base_lab, rgb_to_oklab(s), intensity));
    let stop_hsla = labs.map(|l| lab_to_hsla(l, 1.0));

    let ctx = PaintCtx {
        ox: f32::from(bounds.origin.x),
        oy: f32::from(bounds.origin.y),
        w,
        h,
        vx0: f32::from(vis.origin.x),
        vy0: f32::from(vis.origin.y),
        vx1: f32::from(vis.origin.x) + vw,
        vy1: f32::from(vis.origin.y) + vh,
        dir: cfg.dir,
        scale: cfg.scale.clamp(0.35, 2.0),
        intensity,
        labs,
        stop_hsla,
    };

    window.with_content_mask(Some(ContentMask { bounds }), |window| {
        paint_base_gradient(&ctx, window);
        if cfg.with_effect {
            paint_effect(&ctx, cfg.preset.effect, window, cx);
        }
    });
}

struct PaintCtx {
    ox: f32,
    oy: f32,
    w: f32,
    h: f32,
    vx0: f32,
    vy0: f32,
    vx1: f32,
    vy1: f32,
    dir: Direction,
    scale: f32,
    intensity: f32,
    labs: [Lab; 5],
    stop_hsla: [Hsla; 5],
}

impl PaintCtx {
    #[inline]
    fn t_at(&self, x: f32, y: f32) -> f32 {
        match self.dir {
            Direction::Vertical => ((y - self.oy) / self.h).clamp(0.0, 1.0),
            Direction::Horizontal => ((x - self.ox) / self.w).clamp(0.0, 1.0),
            Direction::Diagonal => (0.5 * ((x - self.ox) / self.w + (y - self.oy) / self.h)).clamp(0.0, 1.0),
        }
    }

    #[inline]
    fn lab_at(&self, x: f32, y: f32) -> Lab {
        sample_labs(&self.labs, self.t_at(x, y))
    }

    #[inline]
    fn effect_alpha(&self, base: f32) -> f32 {
        (base * (0.35 + 0.65 * self.intensity)).clamp(0.0, 0.95)
    }

    #[inline]
    fn vw(&self) -> f32 {
        self.vx1 - self.vx0
    }

    #[inline]
    fn vh(&self) -> f32 {
        self.vy1 - self.vy0
    }
}

// ---- Base 5-stop GPU Oklab linear gradient ------------------------------------

fn paint_base_gradient(ctx: &PaintCtx, window: &mut Window) {
    match ctx.dir {
        Direction::Vertical => {
            for i in 0..4 {
                let y0 = ctx.oy + ctx.h * (i as f32 * 0.25);
                let y1 = ctx.oy + ctx.h * ((i + 1) as f32 * 0.25);
                if y1 < ctx.vy0 || y0 > ctx.vy1 {
                    continue;
                }
                // 0.5 px overlap on interior joins prevents subpixel seams on Retina.
                let overlap = if i < 3 { 0.5 } else { 0.0 };
                let seg = Bounds::new(point(px(ctx.ox), px(y0)), size(px(ctx.w), px((y1 - y0) + overlap)));
                let bg = linear_gradient(
                    180.0,
                    linear_color_stop(ctx.stop_hsla[i], 0.0),
                    linear_color_stop(ctx.stop_hsla[i + 1], 1.0),
                )
                .color_space(ColorSpace::Oklab);
                window.paint_quad(fill(seg, bg));
            }
        }
        Direction::Horizontal => {
            for i in 0..4 {
                let x0 = ctx.ox + ctx.w * (i as f32 * 0.25);
                let x1 = ctx.ox + ctx.w * ((i + 1) as f32 * 0.25);
                if x1 < ctx.vx0 || x0 > ctx.vx1 {
                    continue;
                }
                let overlap = if i < 3 { 0.5 } else { 0.0 };
                let seg = Bounds::new(point(px(x0), px(ctx.oy)), size(px((x1 - x0) + overlap), px(ctx.h)));
                let bg = linear_gradient(
                    90.0,
                    linear_color_stop(ctx.stop_hsla[i], 0.0),
                    linear_color_stop(ctx.stop_hsla[i + 1], 1.0),
                )
                .color_space(ColorSpace::Oklab);
                window.paint_quad(fill(seg, bg));
            }
        }
        Direction::Diagonal => {
            let vis_rect = (ctx.vx0, ctx.vy0, ctx.vx1, ctx.vy1);
            let grad_rect = (ctx.ox, ctx.oy, ctx.w, ctx.h);
            for i in 0..4 {
                let t0 = i as f32 * 0.25;
                let t1 = (i + 1) as f32 * 0.25;
                // Tiny overlap on interior diagonal seams eliminates MSAA hairline gaps.
                let t1_clip = if i < 3 { (t1 + 0.002).min(1.0) } else { 1.0 };
                let poly = clip_rect_diagonal_band(vis_rect, grad_rect, t0, t1_clip);
                if poly.len() < 3 {
                    continue;
                }
                let (mut min_x, mut min_y) = (f32::INFINITY, f32::INFINITY);
                let (mut max_x, mut max_y) = (f32::NEG_INFINITY, f32::NEG_INFINITY);
                for &(x, y) in &poly {
                    min_x = min_x.min(x);
                    min_y = min_y.min(y);
                    max_x = max_x.max(x);
                    max_y = max_y.max(y);
                }
                let bw = max_x - min_x;
                let bh = max_y - min_y;
                if bw < 0.25 || bh < 0.25 {
                    continue;
                }
                let (angle, p0, p1) = diagonal_linear_gradient_params((min_x, min_y, bw, bh), grad_rect, t0, t1);
                let mut path = Path::new(point(px(poly[0].0), px(poly[0].1)));
                let p_anchor = point(px(poly[0].0), px(poly[0].1));
                for k in 1..(poly.len() - 1) {
                    let a = point(px(poly[k].0), px(poly[k].1));
                    let b = point(px(poly[k + 1].0), px(poly[k + 1].1));
                    path.push_triangle((p_anchor, a, b), SOLID_ST);
                }
                let bg = linear_gradient(
                    angle,
                    linear_color_stop(ctx.stop_hsla[i], p0),
                    linear_color_stop(ctx.stop_hsla[i + 1], p1),
                )
                .color_space(ColorSpace::Oklab);
                window.paint_path(path, bg);
            }
        }
    }
}

/// Clips the axis-aligned rectangle `(x0, y0, x1, y1)` against the diagonal band
/// `t0 <= 0.5 * ((x - ox)/w + (y - oy)/h) <= t1`.
fn clip_rect_diagonal_band(
    rect: (f32, f32, f32, f32),
    grad: (f32, f32, f32, f32),
    t0: f32,
    t1: f32,
) -> Vec<(f32, f32)> {
    let (rx0, ry0, rx1, ry1) = rect;
    let (ox, oy, w, h) = grad;
    let eval = |p: (f32, f32)| -> f32 { 0.5 * ((p.0 - ox) / w + (p.1 - oy) / h) };

    let clip_half = |pts: &[(f32, f32)], thresh: f32, keep_ge: bool| -> Vec<(f32, f32)> {
        if pts.is_empty() {
            return Vec::new();
        }
        let mut out = Vec::with_capacity(pts.len() + 2);
        let n = pts.len();
        for i in 0..n {
            let a = pts[i];
            let b = pts[(i + 1) % n];
            let da = eval(a) - thresh;
            let db = eval(b) - thresh;
            let in_a = if keep_ge { da >= -1e-6 } else { da <= 1e-6 };
            let in_b = if keep_ge { db >= -1e-6 } else { db <= 1e-6 };
            if in_a {
                out.push(a);
            }
            if in_a != in_b {
                let denom = da - db;
                if denom.abs() > 1e-9 {
                    let frac = (da / denom).clamp(0.0, 1.0);
                    out.push((a.0 + (b.0 - a.0) * frac, a.1 + (b.1 - a.1) * frac));
                }
            }
        }
        out
    };

    let quad = [(rx0, ry0), (rx1, ry0), (rx1, ry1), (rx0, ry1)];
    let after_lo = clip_half(&quad, t0, true);
    clip_half(&after_lo, t1, false)
}

/// Computes exact `(angle_deg, p0, p1)` for GPUI's Metal `fill_color` linear
/// gradient shader inside `poly_bounds = (bx, by, bw, bh)` so that the shader
/// evaluates `0.0` along isoline `t0` and `1.0` along isoline `t1` of the full
/// diagonal gradient `grad = (ox, oy, w, h)`.
fn diagonal_linear_gradient_params(
    poly_bounds: (f32, f32, f32, f32),
    grad: (f32, f32, f32, f32),
    t0: f32,
    t1: f32,
) -> (f32, f32, f32) {
    let (bx, by, bw, bh) = poly_bounds;
    let (ox, oy, w, h) = grad;

    // Match GPUI Metal shader: aspect-scaled direction vector proportional to (1/w, 1/h).
    let r = ((w / h) * (bw / bh)).atan();
    let angle = 90.0 + r.to_degrees();

    let (sin_r, cos_r) = r.sin_cos();
    let (dx, dy) = if bw > bh {
        (cos_r, sin_r * (bh / bw))
    } else {
        (cos_r * (bw / bh), sin_r)
    };
    let dlen = dx.hypot(dy).max(1e-9);
    let half_w = bw * 0.5;
    let half_h = bh * 0.5;
    let cx = bx + half_w;
    let cy = by + half_h;

    let shader_t = |x: f32, y: f32| -> f32 {
        let proj = ((x - cx) * dx + (y - cy) * dy) / dlen;
        if dx.abs() > dy.abs() {
            (proj + half_w) / bw
        } else {
            (proj + half_h) / bh
        }
    };

    // Sample one point on isoline t0 and one point on isoline t1.
    let p0 = shader_t(ox + 2.0 * t0 * w, oy);
    let p1 = shader_t(ox + 2.0 * t1 * w, oy);
    (angle, p0, p1)
}

// ---- Geometry helpers for batched GPU Paths -----------------------------------

const SOLID_ST: (Point<f32>, Point<f32>, Point<f32>) = (
    Point { x: 0.0, y: 1.0 },
    Point { x: 0.0, y: 1.0 },
    Point { x: 0.0, y: 1.0 },
);

/// Lightweight direct-triangle path builder (avoids Lyon tessellation overhead
/// and u16 index caps while keeping hardware MSAA on Metal).
struct TriBatch {
    path: Option<Path<Pixels>>,
}

impl TriBatch {
    fn new() -> Self {
        Self { path: None }
    }

    #[inline]
    fn push_tri(&mut self, a: (f32, f32), b: (f32, f32), c: (f32, f32)) {
        let pa = point(px(a.0), px(a.1));
        let pb = point(px(b.0), px(b.1));
        let pc = point(px(c.0), px(c.1));
        let p = self.path.get_or_insert_with(|| Path::new(pa));
        p.push_triangle((pa, pb, pc), SOLID_ST);
    }

    #[inline]
    fn push_quad(&mut self, a: (f32, f32), b: (f32, f32), c: (f32, f32), d: (f32, f32)) {
        self.push_tri(a, b, c);
        self.push_tri(a, c, d);
    }

    #[inline]
    fn push_segment(&mut self, a: (f32, f32), b: (f32, f32), half_w: f32) {
        let dx = b.0 - a.0;
        let dy = b.1 - a.1;
        let len = dx.hypot(dy);
        if len < 1e-4 {
            return;
        }
        let nx = -dy / len * half_w;
        let ny = dx / len * half_w;
        self.push_quad(
            (a.0 + nx, a.1 + ny),
            (b.0 + nx, b.1 + ny),
            (b.0 - nx, b.1 - ny),
            (a.0 - nx, a.1 - ny),
        );
    }

    fn push_polyline(&mut self, pts: &[(f32, f32)], half_w: f32) {
        if pts.len() < 2 {
            return;
        }
        let n = pts.len();
        let mut prev_hi = (0.0f32, 0.0f32);
        let mut prev_lo = (0.0f32, 0.0f32);
        for i in 0..n {
            let (dx, dy) = if i == 0 {
                (pts[1].0 - pts[0].0, pts[1].1 - pts[0].1)
            } else if i + 1 == n {
                (pts[n - 1].0 - pts[n - 2].0, pts[n - 1].1 - pts[n - 2].1)
            } else {
                (pts[i + 1].0 - pts[i - 1].0, pts[i + 1].1 - pts[i - 1].1)
            };
            let len = dx.hypot(dy).max(1e-4);
            let nx = -dy / len * half_w;
            let ny = dx / len * half_w;
            let hi = (pts[i].0 + nx, pts[i].1 + ny);
            let lo = (pts[i].0 - nx, pts[i].1 - ny);
            if i > 0 {
                self.push_quad(prev_hi, hi, lo, prev_lo);
            }
            prev_hi = hi;
            prev_lo = lo;
        }
    }

    fn paint(self, color: Hsla, window: &mut Window) {
        if let Some(path) = self.path {
            window.paint_path(path, color);
        }
    }
}

/// Adaptive cell pitch so even ultra-wide 5K/6K windows stay well under ~10k
/// primitives and keep 120 fps smoothness while staying razor-sharp.
#[inline]
fn adaptive_pitch(base_pitch: f32, scale: f32, vw: f32, vh: f32, max_cells: f32) -> f32 {
    let desired = (base_pitch * scale).max(4.5);
    let area = (vw * vh).max(1.0);
    let min_for_budget = (area / max_cells).sqrt();
    desired.max(min_for_budget)
}

/// Paint an effect's many quads as one layer. Each quad painted on its own
/// also gets its own place in GPUI's bounds tree, on every frame, even when
/// the scene is reused: ten thousand dots took longer than a 120 Hz frame.
/// Only for quads: they keep their order within a layer, but a path or a
/// glyph would always end up above them.
fn in_one_layer(ctx: &PaintCtx, window: &mut Window, paint: impl FnOnce(&mut Window)) {
    let bounds = Bounds::new(point(px(ctx.vx0), px(ctx.vy0)), size(px(ctx.vw()), px(ctx.vh())));
    window.paint_layer(bounds, paint);
}

// ---- 20 Procedural Effects ----------------------------------------------------

fn paint_effect(ctx: &PaintCtx, effect: Effect, window: &mut Window, cx: &mut App) {
    match effect {
        Effect::Hatching => paint_hatching(ctx, window),
        Effect::FlowLines => paint_flow_lines(ctx, window),
        Effect::FilmGrain => paint_grain_tile(ctx, GrainKind::Film, window, cx),
        Effect::Digits => paint_digits(ctx, window, cx),
        Effect::RingHalftone => in_one_layer(ctx, window, |window| paint_ring_halftone(ctx, window)),
        Effect::Engraving => paint_engraving(ctx, window),
        Effect::TriangleDots => paint_triangle_dots(ctx, window),
        Effect::LedMatrix => paint_led_matrix(ctx, window),
        Effect::HexDots => in_one_layer(ctx, window, |window| paint_hex_dots(ctx, window)),
        Effect::FlutedGlass => in_one_layer(ctx, window, |window| paint_fluted_glass(ctx, window)),
        Effect::WaveLines => paint_wave_lines(ctx, window),
        Effect::ContourBands => paint_contour_bands(ctx, window),
        Effect::Ascii => paint_ascii(ctx, window, cx),
        Effect::Braille => paint_braille(ctx, window, cx),
        Effect::Mezzotint => paint_grain_tile(ctx, GrainKind::Mezzotint, window, cx),
        Effect::DiamondDots => paint_diamond_dots(ctx, window),
        Effect::BayerDither => paint_bayer_dither(ctx, window),
        Effect::PixelDither => paint_pixel_dither(ctx, window),
        Effect::CrtScanlines => paint_crt_scanlines(ctx, window),
        Effect::Halftone => in_one_layer(ctx, window, |window| paint_halftone(ctx, window)),
    }
}

/// 01 Indigo hour — 11 px crisp 45° architectural diagonal hatching.
fn paint_hatching(ctx: &PaintCtx, window: &mut Window) {
    let pitch = (11.0 * ctx.scale).max(5.5);
    let half_w = (0.62 * ctx.scale).max(0.45);
    let step = pitch / FRAC_1_SQRT_2;

    let mut dark = TriBatch::new();
    let mut light = TriBatch::new();
    let s_min = (ctx.vx0 + ctx.vy0) - step;
    let s_max = (ctx.vx1 + ctx.vy1) + step;
    let mut s = (s_min / step).floor() * step;
    while s <= s_max {
        // Line x + y = s clipped to [vy0, vy1].
        let a = (s - ctx.vy0, ctx.vy0);
        let b = (s - ctx.vy1, ctx.vy1);
        dark.push_segment(a, b, half_w);
        let off = half_w * 2.1;
        light.push_segment((a.0 + off, a.1), (b.0 + off, b.1), half_w * 0.65);
        s += step;
    }
    dark.paint(
        Hsla::from(Rgba {
            r: 0.04,
            g: 0.04,
            b: 0.12,
            a: ctx.effect_alpha(0.22),
        }),
        window,
    );
    light.paint(
        Hsla::from(Rgba {
            r: 1.0,
            g: 0.96,
            b: 0.92,
            a: ctx.effect_alpha(0.08),
        }),
        window,
    );
}

/// 02 Cedar smoke — 12 px organic undulating horizontal flow lines.
fn paint_flow_lines(ctx: &PaintCtx, window: &mut Window) {
    let pitch = (12.0 * ctx.scale).max(5.5);
    let half_w = (0.65 * ctx.scale).max(0.45);
    let amp = 4.2 * ctx.scale;
    let x_step = (14.0 * ctx.scale).max(6.0);
    let k1 = 0.011 / ctx.scale;
    let k2 = 0.023 / ctx.scale;

    let mut dark = TriBatch::new();
    let mut light = TriBatch::new();
    let mut pts = Vec::new();
    let mut pts_hi = Vec::new();

    let first_row = ((ctx.vy0 - ctx.oy - amp * 2.0) / pitch).floor() as i32;
    let last_row = ((ctx.vy1 - ctx.oy + amp * 2.0) / pitch).ceil() as i32;
    let ridge_dy = (1.15 * ctx.scale).max(0.8);

    for r in first_row..=last_row {
        let base_y = ctx.oy + r as f32 * pitch;
        let phase = r as f32 * 0.42;
        pts.clear();
        pts_hi.clear();
        let mut x = ctx.vx0 - x_step;
        let x_end = ctx.vx1 + x_step;
        while x <= x_end {
            let rx = x - ctx.ox;
            let dy = amp * ((rx * k1 + phase).sin() + 0.45 * (rx * k2 - phase * 0.65).cos());
            pts.push((x, base_y + dy));
            pts_hi.push((x, base_y + dy + ridge_dy));
            x += x_step;
        }
        dark.push_polyline(&pts, half_w);
        light.push_polyline(&pts_hi, half_w * 0.65);
    }

    dark.paint(
        Hsla::from(Rgba {
            r: 0.05,
            g: 0.04,
            b: 0.03,
            a: ctx.effect_alpha(0.24),
        }),
        window,
    );
    light.paint(
        Hsla::from(Rgba {
            r: 1.0,
            g: 0.96,
            b: 0.90,
            a: ctx.effect_alpha(0.11),
        }),
        window,
    );
}

/// 04 Kyoto dusk — 16 px vector CoreText digits (`0–9`).
fn paint_digits(ctx: &PaintCtx, window: &mut Window, cx: &mut App) {
    let cell = adaptive_pitch(16.0, ctx.scale, ctx.vw(), ctx.vh(), 9_500.).max(9.0);
    let font_size = px((cell * 0.68).max(7.0));
    let mut glyph_font = font(crate::theme::mono_font());
    glyph_font.weight = FontWeight::MEDIUM;

    let c0 = ((ctx.vx0 - ctx.ox) / cell).floor().max(0.0) as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / cell).ceil() as i32;
    let r0 = ((ctx.vy0 - ctx.oy) / cell).floor().max(0.0) as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / cell).ceil() as i32;
    if c1 <= c0 || r1 <= r0 {
        return;
    }

    let alpha_dark = ctx.effect_alpha(0.26);
    let alpha_light = ctx.effect_alpha(0.24);
    let mut row_text = String::with_capacity((c1 - c0) as usize);
    let mut runs: Vec<TextRun> = Vec::with_capacity(8);

    for r in r0..r1 {
        let y = ctx.oy + r as f32 * cell;
        let cy = y + cell * 0.5;
        row_text.clear();
        runs.clear();
        let mut run_start = 0usize;
        let mut run_is_light = false;

        for c in c0..c1 {
            let cx_pos = ctx.ox + (c as f32 + 0.5) * cell;
            let l = ctx.lab_at(cx_pos, cy).l;
            let h = hash2(c * 7 + 3, r * 11 + 5);
            let digit = (((1.0 - l) * 8.0 + h * 3.0) as i32).rem_euclid(10) as u8;
            let is_light = l < 0.55;
            if row_text.is_empty() {
                run_is_light = is_light;
            } else if is_light != run_is_light {
                let color = if run_is_light {
                    Hsla::from(Rgba {
                        r: 1.0,
                        g: 0.97,
                        b: 0.92,
                        a: alpha_light,
                    })
                } else {
                    Hsla::from(Rgba {
                        r: 0.06,
                        g: 0.08,
                        b: 0.14,
                        a: alpha_dark,
                    })
                };
                runs.push(TextRun {
                    len: row_text.len() - run_start,
                    font: glyph_font.clone(),
                    color,
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                });
                run_start = row_text.len();
                run_is_light = is_light;
            }
            row_text.push((b'0' + digit) as char);
        }

        if row_text.len() > run_start {
            let color = if run_is_light {
                Hsla::from(Rgba {
                    r: 1.0,
                    g: 0.97,
                    b: 0.92,
                    a: alpha_light,
                })
            } else {
                Hsla::from(Rgba {
                    r: 0.06,
                    g: 0.08,
                    b: 0.14,
                    a: alpha_dark,
                })
            };
            runs.push(TextRun {
                len: row_text.len() - run_start,
                font: glyph_font.clone(),
                color,
                background_color: None,
                underline: None,
                strikethrough: None,
            });
        }

        let x0 = ctx.ox + c0 as f32 * cell;
        let line = window
            .text_system()
            .shape_line(row_text.clone().into(), font_size, &runs, Some(px(cell)));
        let _ = line.paint(point(px(x0), px(y)), px(cell), window, cx);
    }
}

/// 05 Harbor dawn — 13 px hollow Metal SDF rings.
fn paint_ring_halftone(ctx: &PaintCtx, window: &mut Window) {
    let pitch = adaptive_pitch(13.0, ctx.scale, ctx.vw(), ctx.vh(), 9_500.0);
    let stroke = (1.3 * ctx.scale).max(0.85);
    let c0 = ((ctx.vx0 - ctx.ox) / pitch).floor() as i32 - 1;
    let c1 = ((ctx.vx1 - ctx.ox) / pitch).ceil() as i32 + 1;
    let r0 = ((ctx.vy0 - ctx.oy) / pitch).floor() as i32 - 1;
    let r1 = ((ctx.vy1 - ctx.oy) / pitch).ceil() as i32 + 1;

    let alpha_hi = ctx.effect_alpha(0.32);
    let alpha_lo = ctx.effect_alpha(0.24);
    for r in r0..=r1 {
        let cy = ctx.oy + (r as f32 + 0.5) * pitch;
        let x_off = if r.rem_euclid(2) != 0 { pitch * 0.5 } else { 0.0 };
        for c in c0..=c1 {
            let cx_pos = ctx.ox + (c as f32 + 0.5) * pitch + x_off;
            if cx_pos + pitch < ctx.vx0 || cx_pos - pitch > ctx.vx1 {
                continue;
            }
            let lab = ctx.lab_at(cx_pos, cy);
            let diam = pitch * (0.34 + 0.50 * lab.l.clamp(0.1, 0.95));
            let rad = diam * 0.5;
            let ring_color = if lab.l < 0.55 {
                lab_to_hsla(shift_lightness(lab, 0.24), alpha_hi)
            } else {
                lab_to_hsla(shift_lightness(lab, -0.22), alpha_lo)
            };
            window.paint_quad(quad(
                Bounds::new(point(px(cx_pos - rad), px(cy - rad)), size(px(diam), px(diam))),
                Corners::all(px(rad)),
                transparent_black(),
                Edges::all(px(stroke)),
                ring_color,
                BorderStyle::Solid,
            ));
        }
    }
}

/// 06 Moss light — 3-layer copperplate engraving at 9 px spacing.
fn paint_engraving(ctx: &PaintCtx, window: &mut Window) {
    let pitch = (9.0 * ctx.scale).max(4.8);
    let half_w = (0.52 * ctx.scale).max(0.38);

    // Layer 1: primary 34° diagonal lines across full canvas.
    let mut layer1 = TriBatch::new();
    let slope1 = 0.67f32; // dy / dx
    let dy_step1 = pitch * (1.0 + slope1 * slope1).sqrt();
    let k_min = (ctx.vy0 - slope1 * ctx.vx1) - dy_step1;
    let k_max = (ctx.vy1 - slope1 * ctx.vx0) + dy_step1;
    let mut k = (k_min / dy_step1).floor() * dy_step1;
    while k <= k_max {
        layer1.push_segment((ctx.vx0, slope1 * ctx.vx0 + k), (ctx.vx1, slope1 * ctx.vx1 + k), half_w);
        k += dy_step1;
    }

    // Layer 2: counter-diagonal (-34°) lines weighted into mid & darker tones.
    let mut layer2 = TriBatch::new();
    let slope2 = -0.67f32;
    let k2_min = (ctx.vy0 - slope2 * ctx.vx0) - dy_step1;
    let k2_max = (ctx.vy1 - slope2 * ctx.vx1) + dy_step1;
    let mut k2 = (k2_min / dy_step1).floor() * dy_step1;
    let seg_step = (28.0 * ctx.scale).max(12.0);
    while k2 <= k2_max {
        let mut x = ctx.vx0;
        while x < ctx.vx1 {
            let nx = (x + seg_step).min(ctx.vx1);
            let mx = (x + nx) * 0.5;
            let my = slope2 * mx + k2;
            if my >= ctx.vy0 - pitch && my <= ctx.vy1 + pitch && ctx.lab_at(mx, my).l < 0.68 {
                layer2.push_segment((x, slope2 * x + k2), (nx, slope2 * nx + k2), half_w * 0.9);
            }
            x = nx;
        }
        k2 += dy_step1;
    }

    // Layer 3: fine shallow lines in deepest shadows.
    let mut layer3 = TriBatch::new();
    let slope3 = 0.14f32;
    let dy_step3 = pitch * 0.92;
    let k3_min = (ctx.vy0 - slope3 * ctx.vx1) - dy_step3;
    let k3_max = (ctx.vy1 - slope3 * ctx.vx0) + dy_step3;
    let mut k3 = (k3_min / dy_step3).floor() * dy_step3;
    while k3 <= k3_max {
        let mut x = ctx.vx0;
        while x < ctx.vx1 {
            let nx = (x + seg_step).min(ctx.vx1);
            let mx = (x + nx) * 0.5;
            let my = slope3 * mx + k3;
            if my >= ctx.vy0 - pitch && my <= ctx.vy1 + pitch && ctx.lab_at(mx, my).l < 0.42 {
                layer3.push_segment((x, slope3 * x + k3), (nx, slope3 * nx + k3), half_w * 0.8);
            }
            x = nx;
        }
        k3 += dy_step3;
    }

    let ink = Rgba {
        r: 0.04,
        g: 0.08,
        b: 0.05,
        a: ctx.effect_alpha(0.24),
    };
    layer1.paint(Hsla::from(ink), window);
    layer2.paint(
        Hsla::from(Rgba {
            a: ctx.effect_alpha(0.22),
            ..ink
        }),
        window,
    );
    layer3.paint(
        Hsla::from(Rgba {
            a: ctx.effect_alpha(0.20),
            ..ink
        }),
        window,
    );
}

/// 07 Yuzu grove — 18 px downward-pointing equilateral vector triangles.
fn paint_triangle_dots(ctx: &PaintCtx, window: &mut Window) {
    let cell = adaptive_pitch(18.0, ctx.scale, ctx.vw(), ctx.vh(), 8_000.0);
    let row_h = cell * 0.866;
    let r0 = ((ctx.vy0 - ctx.oy) / row_h).floor() as i32 - 1;
    let r1 = ((ctx.vy1 - ctx.oy) / row_h).ceil() as i32 + 1;
    let c0 = ((ctx.vx0 - ctx.ox) / cell).floor() as i32 - 1;
    let c1 = ((ctx.vx1 - ctx.ox) / cell).ceil() as i32 + 1;

    let mut tris = TriBatch::new();
    for r in r0..=r1 {
        let cy = ctx.oy + (r as f32 + 0.5) * row_h;
        let x_off = if r.rem_euclid(2) != 0 { cell * 0.5 } else { 0.0 };
        for c in c0..=c1 {
            let cx_pos = ctx.ox + (c as f32 + 0.5) * cell + x_off;
            if cx_pos + cell < ctx.vx0 || cx_pos - cell > ctx.vx1 {
                continue;
            }
            let l = ctx.lab_at(cx_pos, cy).l;
            let rad = cell * (0.18 + 0.24 * l.clamp(0.15, 0.95));
            let half_base = rad * 0.96;
            let top_y = cy - rad * 0.56;
            let bot_y = cy + rad * 0.78;
            tris.push_tri(
                (cx_pos - half_base, top_y),
                (cx_pos + half_base, top_y),
                (cx_pos, bot_y),
            );
        }
    }
    tris.paint(
        Hsla::from(Rgba {
            r: 0.14,
            g: 0.20,
            b: 0.07,
            a: ctx.effect_alpha(0.26),
        }),
        window,
    );
}

/// 08 Aurora field — 13 px LED matrix with crisp grid housing and glowing dots.
fn paint_led_matrix(ctx: &PaintCtx, window: &mut Window) {
    let pitch = adaptive_pitch(13.0, ctx.scale, ctx.vw(), ctx.vh(), 9_500.0);
    let c0 = ((ctx.vx0 - ctx.ox) / pitch).floor() as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / pitch).ceil() as i32;
    let r0 = ((ctx.vy0 - ctx.oy) / pitch).floor() as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / pitch).ceil() as i32;

    // Dark LED bezel matrix lines (1 batched Path).
    let mut grid = TriBatch::new();
    let bezel_hw = (0.75 * ctx.scale).max(0.5);
    for c in c0..=c1 {
        let x = ctx.ox + c as f32 * pitch;
        grid.push_segment((x, ctx.vy0), (x, ctx.vy1), bezel_hw);
    }
    for r in r0..=r1 {
        let y = ctx.oy + r as f32 * pitch;
        grid.push_segment((ctx.vx0, y), (ctx.vx1, y), bezel_hw);
    }
    grid.paint(
        Hsla::from(Rgba {
            r: 0.02,
            g: 0.04,
            b: 0.03,
            a: ctx.effect_alpha(0.30),
        }),
        window,
    );

    // Luminous SDF circular LED emitters inside each cell.
    let dot_alpha = ctx.effect_alpha(0.38);
    in_one_layer(ctx, window, |window| {
        for r in r0..r1 {
            let cy = ctx.oy + (r as f32 + 0.5) * pitch;
            for c in c0..c1 {
                let cx_pos = ctx.ox + (c as f32 + 0.5) * pitch;
                let lab = ctx.lab_at(cx_pos, cy);
                let diam = pitch * (0.28 + 0.36 * lab.l.clamp(0.08, 0.95));
                let rad = diam * 0.5;
                let glow = lab_to_hsla(shift_lightness(lab, 0.24), dot_alpha * (0.45 + 0.55 * lab.l));
                window.paint_quad(
                    fill(
                        Bounds::new(point(px(cx_pos - rad), px(cy - rad)), size(px(diam), px(diam))),
                        glow,
                    )
                    .corner_radii(Corners::all(px(rad))),
                );
            }
        }
    });
}

/// 09 Sage horizon — 13 px staggered hexagonal honeycomb SDF dots.
fn paint_hex_dots(ctx: &PaintCtx, window: &mut Window) {
    let pitch = adaptive_pitch(13.0, ctx.scale, ctx.vw(), ctx.vh(), 9_500.0);
    let row_h = pitch * 0.866;
    let r0 = ((ctx.vy0 - ctx.oy) / row_h).floor() as i32 - 1;
    let r1 = ((ctx.vy1 - ctx.oy) / row_h).ceil() as i32 + 1;
    let c0 = ((ctx.vx0 - ctx.ox) / pitch).floor() as i32 - 1;
    let c1 = ((ctx.vx1 - ctx.ox) / pitch).ceil() as i32 + 1;

    let alpha = ctx.effect_alpha(0.32);
    for r in r0..=r1 {
        let cy = ctx.oy + (r as f32 + 0.5) * row_h;
        let x_off = if r.rem_euclid(2) != 0 { pitch * 0.5 } else { 0.0 };
        for c in c0..=c1 {
            let cx_pos = ctx.ox + (c as f32 + 0.5) * pitch + x_off;
            if cx_pos + pitch < ctx.vx0 || cx_pos - pitch > ctx.vx1 {
                continue;
            }
            let lab = ctx.lab_at(cx_pos, cy);
            let diam = pitch * (0.44 + 0.30 * lab.l.clamp(0.1, 0.95));
            let rad = diam * 0.5;
            let dot_color = lab_to_hsla(shift_lightness(lab, 0.16), alpha);
            window.paint_quad(
                fill(
                    Bounds::new(point(px(cx_pos - rad), px(cy - rad)), size(px(diam), px(diam))),
                    dot_color,
                )
                .corner_radii(Corners::all(px(rad))),
            );
        }
    }
}

/// 10 Kelp forest — 14 px architectural vertical fluted glass ribs.
/// Rendered with pure GPU linear-gradient ribs (~100 quads across a full screen).
fn paint_fluted_glass(ctx: &PaintCtx, window: &mut Window) {
    let rib = (14.0 * ctx.scale).max(6.0);
    let c0 = ((ctx.vx0 - ctx.ox) / rib).floor() as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / rib).ceil() as i32;

    let hi = Hsla::from(Rgba {
        r: 1.0,
        g: 0.99,
        b: 0.94,
        a: ctx.effect_alpha(0.17),
    });
    let clear = transparent_black();
    let shadow = Hsla::from(Rgba {
        r: 0.01,
        g: 0.04,
        b: 0.03,
        a: ctx.effect_alpha(0.28),
    });
    let ridge_line = Hsla::from(Rgba {
        r: 0.01,
        g: 0.03,
        b: 0.02,
        a: ctx.effect_alpha(0.22),
    });

    let left_bg = linear_gradient(90.0, linear_color_stop(shadow, 0.0), linear_color_stop(hi, 1.0));
    let right_bg = linear_gradient(90.0, linear_color_stop(hi, 0.0), linear_color_stop(clear, 0.65));

    let split = rib * 0.32;
    let rest = rib - split;
    let groove_w = (1.0 * ctx.scale).max(0.75);

    for c in c0..c1 {
        let x = ctx.ox + c as f32 * rib;
        window.paint_quad(fill(
            Bounds::new(point(px(x), px(ctx.vy0)), size(px(split + 0.5), px(ctx.vh()))),
            left_bg,
        ));
        window.paint_quad(fill(
            Bounds::new(point(px(x + split), px(ctx.vy0)), size(px(rest), px(ctx.vh()))),
            right_bg,
        ));
        window.paint_quad(fill(
            Bounds::new(point(px(x), px(ctx.vy0)), size(px(groove_w), px(ctx.vh()))),
            ridge_line,
        ));
    }
}

/// 11 Low tide — 14 px smooth sinusoidal vector wave ribbons.
fn paint_wave_lines(ctx: &PaintCtx, window: &mut Window) {
    let pitch = (14.0 * ctx.scale).max(6.0);
    let half_w = (0.72 * ctx.scale).max(0.45);
    let amp = 3.8 * ctx.scale;
    let x_step = (10.0 * ctx.scale).max(5.0);
    let freq = TAU / (74.0 * ctx.scale);

    let mut trough = TriBatch::new();
    let mut crest = TriBatch::new();
    let mut pts = Vec::new();
    let mut pts_hi = Vec::new();

    let r0 = ((ctx.vy0 - ctx.oy - amp * 2.0) / pitch).floor() as i32;
    let r1 = ((ctx.vy1 - ctx.oy + amp * 2.0) / pitch).ceil() as i32;
    let dy_hi = (1.25 * ctx.scale).max(0.8);

    for r in r0..=r1 {
        let base_y = ctx.oy + r as f32 * pitch;
        let phase = r as f32 * 0.55;
        pts.clear();
        pts_hi.clear();
        let mut x = ctx.vx0 - x_step;
        let x_end = ctx.vx1 + x_step;
        while x <= x_end {
            let rx = x - ctx.ox;
            let wy = amp * (rx * freq + phase).sin();
            pts.push((x, base_y + wy));
            pts_hi.push((x, base_y + wy - dy_hi));
            x += x_step;
        }
        trough.push_polyline(&pts, half_w);
        crest.push_polyline(&pts_hi, half_w * 0.65);
    }

    trough.paint(
        Hsla::from(Rgba {
            r: 0.02,
            g: 0.09,
            b: 0.13,
            a: ctx.effect_alpha(0.24),
        }),
        window,
    );
    crest.paint(
        Hsla::from(Rgba {
            r: 0.88,
            g: 0.96,
            b: 0.95,
            a: ctx.effect_alpha(0.16),
        }),
        window,
    );
}

/// 12 Fuji morning — 5.5% lightness topographic vector contour bands + ridge strokes.
fn paint_contour_bands(ctx: &PaintCtx, window: &mut Window) {
    let levels = 14usize;
    let x_step = (16.0 * ctx.scale).max(7.0);
    let amp = (11.0 * ctx.scale).min(ctx.h * 0.07);
    let k1 = TAU / (ctx.w.max(120.0) * 0.72);
    let k2 = TAU / (ctx.w.max(120.0) * 0.34);

    let mut ridge = TriBatch::new();
    let mut hi_ridge = TriBatch::new();
    let mut step_band = TriBatch::new();
    let half_w = (0.65 * ctx.scale).max(0.45);
    let band_h = (ctx.h / levels as f32) * 0.42;

    let mut pts = Vec::new();
    let mut pts_hi = Vec::new();

    for i in 1..levels {
        let frac = i as f32 / levels as f32;
        let base_y = ctx.oy + frac * ctx.h;
        if base_y + amp * 2.0 + band_h < ctx.vy0 || base_y - amp * 2.0 > ctx.vy1 {
            continue;
        }
        let phase = i as f32 * 0.95;
        pts.clear();
        pts_hi.clear();
        let mut x = ctx.vx0 - x_step;
        let x_end = ctx.vx1 + x_step;
        while x <= x_end {
            let rx = x - ctx.ox;
            let wy = amp * (0.65 * (rx * k1 + phase).sin() + 0.35 * (rx * k2 - phase * 0.7).cos());
            pts.push((x, base_y + wy));
            pts_hi.push((x, base_y + wy - half_w * 2.2));
            x += x_step;
        }
        // Subtle tonal terrace step right below every contour line.
        for k in 0..(pts.len().saturating_sub(1)) {
            let a = pts[k];
            let b = pts[k + 1];
            step_band.push_quad(a, b, (b.0, b.1 + band_h), (a.0, a.1 + band_h));
        }
        ridge.push_polyline(&pts, half_w);
        hi_ridge.push_polyline(&pts_hi, half_w * 0.65);
    }

    step_band.paint(
        Hsla::from(Rgba {
            r: 0.10,
            g: 0.14,
            b: 0.25,
            a: ctx.effect_alpha(0.065),
        }),
        window,
    );
    ridge.paint(
        Hsla::from(Rgba {
            r: 0.14,
            g: 0.18,
            b: 0.30,
            a: ctx.effect_alpha(0.22),
        }),
        window,
    );
    hi_ridge.paint(
        Hsla::from(Rgba {
            r: 1.0,
            g: 0.98,
            b: 0.96,
            a: ctx.effect_alpha(0.14),
        }),
        window,
    );
}

/// 13 Snow country — `.:-=+*#%@` CoreText vector ASCII ramp.
fn paint_ascii(ctx: &PaintCtx, window: &mut Window, cx: &mut App) {
    const RAMP: &[u8] = b" .:-=+*#%@";
    let cell_w = adaptive_pitch(10.0, ctx.scale, ctx.vw(), ctx.vh(), 9_500.).max(6.0);
    let cell_h = cell_w * 1.35;
    let font_size = px((cell_h * 0.78).max(7.0));
    let mut glyph_font = font(crate::theme::mono_font());
    glyph_font.weight = FontWeight::MEDIUM;

    let c0 = ((ctx.vx0 - ctx.ox) / cell_w).floor().max(0.0) as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / cell_w).ceil() as i32;
    let r0 = ((ctx.vy0 - ctx.oy) / cell_h).floor().max(0.0) as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / cell_h).ceil() as i32;
    if c1 <= c0 || r1 <= r0 {
        return;
    }

    let ink_dark = Hsla::from(Rgba {
        r: 0.10,
        g: 0.12,
        b: 0.18,
        a: ctx.effect_alpha(0.26),
    });
    let ink_light = Hsla::from(Rgba {
        r: 0.94,
        g: 0.96,
        b: 0.99,
        a: ctx.effect_alpha(0.24),
    });
    let mut row_text = String::with_capacity((c1 - c0) as usize);
    let mut runs: Vec<TextRun> = Vec::with_capacity(6);

    for r in r0..r1 {
        let y = ctx.oy + r as f32 * cell_h;
        let cy = y + cell_h * 0.5;
        row_text.clear();
        runs.clear();
        let mut run_start = 0usize;
        let mut run_light = false;

        for c in c0..c1 {
            let cx_pos = ctx.ox + (c as f32 + 0.5) * cell_w;
            let l = ctx.lab_at(cx_pos, cy).l;
            let jitter = (hash2(c, r) - 0.5) * 0.10;
            let idx = (((1.0 - l) + jitter).clamp(0.0, 0.999) * RAMP.len() as f32) as usize;
            let ch = RAMP[idx.min(RAMP.len() - 1)] as char;
            let is_light = l < 0.45;
            if row_text.is_empty() {
                run_light = is_light;
            } else if is_light != run_light {
                runs.push(TextRun {
                    len: row_text.len() - run_start,
                    font: glyph_font.clone(),
                    color: if run_light { ink_light } else { ink_dark },
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                });
                run_start = row_text.len();
                run_light = is_light;
            }
            row_text.push(ch);
        }
        if row_text.len() > run_start {
            runs.push(TextRun {
                len: row_text.len() - run_start,
                font: glyph_font.clone(),
                color: if run_light { ink_light } else { ink_dark },
                background_color: None,
                underline: None,
                strikethrough: None,
            });
        }

        let x0 = ctx.ox + c0 as f32 * cell_w;
        let line = window
            .text_system()
            .shape_line(row_text.clone().into(), font_size, &runs, Some(px(cell_w)));
        let _ = line.paint(point(px(x0), px(y)), px(cell_h), window, cx);
    }
}

/// 14 Lantern dusk — 7 px Unicode Braille (`U+2800..U+28FF`) CoreText vector dots.
fn paint_braille(ctx: &PaintCtx, window: &mut Window, cx: &mut App) {
    // Ordered density ramp of authentic 2×4 Braille dot patterns.
    const DOTS: [char; 9] = ['⠀', '⠁', '⠃', '⠇', '⠏', '⠟', '⠿', '⡿', '⣿'];
    let cell_w = adaptive_pitch(7.5, ctx.scale, ctx.vw(), ctx.vh(), 9_500.).max(5.5);
    let cell_h = cell_w * (11.5 / 7.5);
    let font_size = px((cell_h * 0.88).max(7.0));
    let glyph_font = font("Apple Braille");

    let c0 = ((ctx.vx0 - ctx.ox) / cell_w).floor().max(0.0) as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / cell_w).ceil() as i32;
    let r0 = ((ctx.vy0 - ctx.oy) / cell_h).floor().max(0.0) as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / cell_h).ceil() as i32;
    if c1 <= c0 || r1 <= r0 {
        return;
    }

    let glow = Hsla::from(Rgba {
        r: 1.0,
        g: 0.95,
        b: 0.88,
        a: ctx.effect_alpha(0.28),
    });
    let ink = Hsla::from(Rgba {
        r: 0.12,
        g: 0.14,
        b: 0.24,
        a: ctx.effect_alpha(0.24),
    });
    let mut row_text = String::with_capacity(((c1 - c0) as usize) * 3);
    let mut runs: Vec<TextRun> = Vec::with_capacity(6);

    for r in r0..r1 {
        let y = ctx.oy + r as f32 * cell_h;
        let cy = y + cell_h * 0.5;
        row_text.clear();
        runs.clear();
        let mut run_start = 0usize;
        let mut run_light = false;

        for c in c0..c1 {
            let cx_pos = ctx.ox + (c as f32 + 0.5) * cell_w;
            let l = ctx.lab_at(cx_pos, cy).l;
            let jitter = (hash2(c * 5, r * 7) - 0.5) * 0.22;
            let idx = ((l + jitter).clamp(0.0, 0.999) * DOTS.len() as f32) as usize;
            let ch = DOTS[idx.min(DOTS.len() - 1)];
            let is_light = l < 0.62;
            if row_text.is_empty() {
                run_light = is_light;
            } else if is_light != run_light {
                runs.push(TextRun {
                    len: row_text.len() - run_start,
                    font: glyph_font.clone(),
                    color: if run_light { glow } else { ink },
                    background_color: None,
                    underline: None,
                    strikethrough: None,
                });
                run_start = row_text.len();
                run_light = is_light;
            }
            row_text.push(ch);
        }
        if row_text.len() > run_start {
            runs.push(TextRun {
                len: row_text.len() - run_start,
                font: glyph_font.clone(),
                color: if run_light { glow } else { ink },
                background_color: None,
                underline: None,
                strikethrough: None,
            });
        }

        let x0 = ctx.ox + c0 as f32 * cell_w;
        let line = window
            .text_system()
            .shape_line(row_text.clone().into(), font_size, &runs, Some(px(cell_w)));
        let _ = line.paint(point(px(x0), px(y)), px(cell_h), window, cx);
    }
}

/// 16 Autumn ridge — 13 px crisp rotated vector diamonds (`◇`).
fn paint_diamond_dots(ctx: &PaintCtx, window: &mut Window) {
    let pitch = adaptive_pitch(13.0, ctx.scale, ctx.vw(), ctx.vh(), 9_500.0);
    let c0 = ((ctx.vx0 - ctx.ox) / pitch).floor() as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / pitch).ceil() as i32;
    let r0 = ((ctx.vy0 - ctx.oy) / pitch).floor() as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / pitch).ceil() as i32;

    let mut batch = TriBatch::new();
    for r in r0..=r1 {
        let cy = ctx.oy + (r as f32 + 0.5) * pitch;
        for c in c0..=c1 {
            let cx_pos = ctx.ox + (c as f32 + 0.5) * pitch;
            let l = ctx.lab_at(cx_pos, cy).l;
            let half = pitch * (0.14 + 0.34 * l.clamp(0.05, 0.98));
            batch.push_quad(
                (cx_pos, cy - half),
                (cx_pos + half, cy),
                (cx_pos, cy + half),
                (cx_pos - half, cy),
            );
        }
    }
    batch.paint(
        Hsla::from(Rgba {
            r: 1.0,
            g: 0.90,
            b: 0.72,
            a: ctx.effect_alpha(0.28),
        }),
        window,
    );
}

/// 17 Persimmon haze — 8×8 Bayer ordered dither vector squares (`5 px`).
fn paint_bayer_dither(ctx: &PaintCtx, window: &mut Window) {
    let cell = adaptive_pitch(5.0, ctx.scale, ctx.vw(), ctx.vh(), 18_000.0);
    let c0 = ((ctx.vx0 - ctx.ox) / cell).floor() as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / cell).ceil() as i32;
    let r0 = ((ctx.vy0 - ctx.oy) / cell).floor() as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / cell).ceil() as i32;

    let alpha = ctx.effect_alpha(0.52);
    // Batch the 5 stop colors into 5 GPU vector paths — at most 5 draw calls total!
    let mut batches: [TriBatch; 5] = [
        TriBatch::new(),
        TriBatch::new(),
        TriBatch::new(),
        TriBatch::new(),
        TriBatch::new(),
    ];

    for r in r0..r1 {
        let y = ctx.oy + r as f32 * cell;
        let cy = y + cell * 0.5;
        let brow = (r.rem_euclid(8)) as usize;
        for c in c0..c1 {
            let x = ctx.ox + c as f32 * cell;
            let u = ctx.t_at(x + cell * 0.5, cy) * 4.0;
            let seg = (u.floor() as usize).min(3);
            let frac = u - seg as f32;
            let thresh = (BAYER8[brow][(c.rem_euclid(8)) as usize] as f32 + 0.5) / 64.0;
            // Paint only the contrasting discrete stop so the dither stays crisp and lightweight.
            let target = if frac < 0.5 {
                if frac > thresh { Some(seg + 1) } else { None }
            } else if frac <= thresh {
                Some(seg)
            } else {
                None
            };
            if let Some(stop_idx) = target {
                batches[stop_idx].push_quad((x, y), (x + cell, y), (x + cell, y + cell), (x, y + cell));
            }
        }
    }

    for (i, batch) in batches.into_iter().enumerate() {
        batch.paint(ctx.stop_hsla[i].opacity(alpha), window);
    }
}

/// 18 Plum ember — 10 px ordered pixel-dither mosaic tiles with crisp mortar grid.
fn paint_pixel_dither(ctx: &PaintCtx, window: &mut Window) {
    let cell = adaptive_pitch(10.0, ctx.scale, ctx.vw(), ctx.vh(), 14_000.0);
    let c0 = ((ctx.vx0 - ctx.ox) / cell).floor() as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / cell).ceil() as i32;
    let r0 = ((ctx.vy0 - ctx.oy) / cell).floor() as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / cell).ceil() as i32;

    let mut batches: [TriBatch; 5] = [
        TriBatch::new(),
        TriBatch::new(),
        TriBatch::new(),
        TriBatch::new(),
        TriBatch::new(),
    ];
    let pad = (0.7 * ctx.scale).max(0.5);

    for r in r0..r1 {
        let y = ctx.oy + r as f32 * cell;
        let cy = y + cell * 0.5;
        let brow = (r.rem_euclid(8)) as usize;
        for c in c0..c1 {
            let x = ctx.ox + c as f32 * cell;
            let u = ctx.t_at(x + cell * 0.5, cy) * 4.0;
            let seg = (u.floor() as usize).min(3);
            let frac = u - seg as f32;
            let thresh = (BAYER8[brow][(c.rem_euclid(8)) as usize] as f32 + 0.5) / 64.0;
            let stop_idx = if frac > thresh { seg + 1 } else { seg };
            let x0 = x + pad;
            let y0 = y + pad;
            let x1 = x + cell - pad;
            let y1 = y + cell - pad;
            if x1 > x0 && y1 > y0 {
                batches[stop_idx].push_quad((x0, y0), (x1, y0), (x1, y1), (x0, y1));
            }
        }
    }

    let tile_alpha = ctx.effect_alpha(0.46);
    for (i, batch) in batches.into_iter().enumerate() {
        batch.paint(ctx.stop_hsla[i].opacity(tile_alpha), window);
    }

    // Crisp 1 px mortar grid lines in a single Path.
    let mut grid = TriBatch::new();
    let line_hw = (0.55 * ctx.scale).max(0.4);
    for c in c0..=c1 {
        let x = ctx.ox + c as f32 * cell;
        grid.push_segment((x, ctx.vy0), (x, ctx.vy1), line_hw);
    }
    for r in r0..=r1 {
        let y = ctx.oy + r as f32 * cell;
        grid.push_segment((ctx.vx0, y), (ctx.vx1, y), line_hw);
    }
    grid.paint(
        Hsla::from(Rgba {
            r: 0.04,
            g: 0.01,
            b: 0.03,
            a: ctx.effect_alpha(0.24),
        }),
        window,
    );
}

/// 19 Shrine gate — 18 px RGB CRT phosphor triads + horizontal scanlines.
fn paint_crt_scanlines(ctx: &PaintCtx, window: &mut Window) {
    let triad = (18.0 * ctx.scale).max(9.0);
    let sub = triad / 3.0;
    let c0 = ((ctx.vx0 - ctx.ox) / triad).floor() as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / triad).ceil() as i32;

    let a_rgb = ctx.effect_alpha(0.11);
    let r_col = Hsla::from(Rgba {
        r: 1.0,
        g: 0.16,
        b: 0.12,
        a: a_rgb,
    });
    let g_col = Hsla::from(Rgba {
        r: 0.22,
        g: 1.0,
        b: 0.30,
        a: a_rgb * 0.85,
    });
    let b_col = Hsla::from(Rgba {
        r: 0.26,
        g: 0.45,
        b: 1.0,
        a: a_rgb * 0.95,
    });

    // Full-height vertical R/G/B phosphor strips (~250 GPU quads across a full screen).
    let mut mask = TriBatch::new();
    let sep_hw = (0.55 * ctx.scale).max(0.4);
    // Horizontal dark CRT scanlines every 6 px.
    let scan_pitch = (6.0 * ctx.scale).max(3.5);
    let scan_h = (1.5 * ctx.scale).max(1.0);
    let r0 = ((ctx.vy0 - ctx.oy) / scan_pitch).floor() as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / scan_pitch).ceil() as i32;
    let scan_col = Hsla::from(Rgba {
        r: 0.02,
        g: 0.01,
        b: 0.04,
        a: ctx.effect_alpha(0.32),
    });
    in_one_layer(ctx, window, |window| {
        for c in c0..c1 {
            let x = ctx.ox + c as f32 * triad;
            window.paint_quad(fill(
                Bounds::new(point(px(x), px(ctx.vy0)), size(px(sub), px(ctx.vh()))),
                r_col,
            ));
            window.paint_quad(fill(
                Bounds::new(point(px(x + sub), px(ctx.vy0)), size(px(sub), px(ctx.vh()))),
                g_col,
            ));
            window.paint_quad(fill(
                Bounds::new(point(px(x + sub * 2.0), px(ctx.vy0)), size(px(sub), px(ctx.vh()))),
                b_col,
            ));
            mask.push_segment((x, ctx.vy0), (x, ctx.vy1), sep_hw);
        }
        for r in r0..=r1 {
            let y = ctx.oy + r as f32 * scan_pitch;
            window.paint_quad(fill(
                Bounds::new(point(px(ctx.vx0), px(y)), size(px(ctx.vw()), px(scan_h))),
                scan_col,
            ));
        }
    });

    mask.paint(
        Hsla::from(Rgba {
            r: 0.02,
            g: 0.01,
            b: 0.04,
            a: ctx.effect_alpha(0.26),
        }),
        window,
    );
}

/// 20 Red horizon — 14 px · 45° rotated halftone screen (Metal SDF circles).
fn paint_halftone(ctx: &PaintCtx, window: &mut Window) {
    let pitch = adaptive_pitch(14.0, ctx.scale, ctx.vw(), ctx.vh(), 9_000.0);
    let cx0 = ctx.ox;
    let cy0 = ctx.oy;

    // Project visible rect corners into 45°-rotated grid coordinates (u, v).
    let corners = [
        (ctx.vx0 - cx0, ctx.vy0 - cy0),
        (ctx.vx1 - cx0, ctx.vy0 - cy0),
        (ctx.vx1 - cx0, ctx.vy1 - cy0),
        (ctx.vx0 - cx0, ctx.vy1 - cy0),
    ];
    let (mut u_min, mut u_max) = (f32::INFINITY, f32::NEG_INFINITY);
    let (mut v_min, mut v_max) = (f32::INFINITY, f32::NEG_INFINITY);
    for (dx, dy) in corners {
        let u = (dx + dy) * FRAC_1_SQRT_2;
        let v = (dy - dx) * FRAC_1_SQRT_2;
        u_min = u_min.min(u);
        u_max = u_max.max(u);
        v_min = v_min.min(v);
        v_max = v_max.max(v);
    }

    let iu0 = (u_min / pitch).floor() as i32 - 1;
    let iu1 = (u_max / pitch).ceil() as i32 + 1;
    let iv0 = (v_min / pitch).floor() as i32 - 1;
    let iv1 = (v_max / pitch).ceil() as i32 + 1;

    let dot_ink = Hsla::from(Rgba {
        r: 0.06,
        g: 0.01,
        b: 0.02,
        a: ctx.effect_alpha(0.32),
    });
    for iv in iv0..=iv1 {
        let v = (iv as f32 + 0.5) * pitch;
        for iu in iu0..=iu1 {
            let u = (iu as f32 + 0.5) * pitch;
            let x = cx0 + (u - v) * FRAC_1_SQRT_2;
            let y = cy0 + (u + v) * FRAC_1_SQRT_2;
            if x + pitch < ctx.vx0 || x - pitch > ctx.vx1 || y + pitch < ctx.vy0 || y - pitch > ctx.vy1 {
                continue;
            }
            let l = ctx.lab_at(x, y).l;
            let diam = pitch * (0.14 + 0.58 * (1.0 - l).clamp(0.05, 0.95));
            let rad = diam * 0.5;
            window.paint_quad(
                fill(
                    Bounds::new(point(px(x - rad), px(y - rad)), size(px(diam), px(diam))),
                    dot_ink,
                )
                .corner_radii(Corners::all(px(rad))),
            );
        }
    }
}

// ---- 1:1 physical-DPI seamless tiles for FilmGrain (03) & Mezzotint (15) ------

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum GrainKind {
    Film,
    Mezzotint,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct GrainTileKey {
    kind: GrainKind,
    /// Display scale factor quantized to 0.25 increments (e.g. 2.0 Retina -> 8).
    dpi_quarter: u8,
    /// Texture scale bucket (`scale * 20`).
    scale_q: u8,
    /// Effect alpha bucket (`0..=20`).
    alpha_q: u8,
}

/// The grain tiles made so far. It keeps the `capacity` most recently used
/// ones and, beyond that, every one that may still be on screen: the ones
/// handed out in the frame being painted, which draws them, and the ones used
/// in the last moments, which another window has just drawn. Otherwise two
/// windows that need more tiles than fit would make each other's again and
/// again.
struct TileCache<K, V> {
    capacity: usize,
    /// How long a tile stays after its last use, whatever the capacity.
    keep: Duration,
    tiles: HashMap<K, Tile<V>>,
    /// Counts the uses.
    tick: u64,
    /// The first tick of the current frame.
    frame_start: u64,
    /// Whether the current frame has used the cache, so its end is arranged.
    in_frame: bool,
}

struct Tile<V> {
    value: V,
    /// Its last use, as a tick and as a time.
    tick: u64,
    used: Instant,
}

impl<K: Copy + Eq + std::hash::Hash, V: Clone> TileCache<K, V> {
    fn new(capacity: usize, keep: Duration) -> Self {
        TileCache {
            capacity,
            keep,
            tiles: HashMap::new(),
            tick: 0,
            frame_start: 0,
            in_frame: false,
        }
    }

    /// `true` at the first use in a frame: the caller then has
    /// [`Self::end_frame`] run once that frame is painted.
    fn begin_frame(&mut self) -> bool {
        !std::mem::replace(&mut self.in_frame, true)
    }

    /// The frame is painted: its tiles are no longer held for it.
    fn end_frame(&mut self) {
        self.in_frame = false;
        self.frame_start = self.tick + 1;
    }

    /// The tile of `key`, made with `make` if it isn't here, and the tiles
    /// that leave to make room: the least recently used ones beyond
    /// `capacity`, never one handed out in the current frame or less than
    /// `keep` ago.
    fn get_or_insert_with(&mut self, key: K, now: Instant, make: impl FnOnce() -> Option<V>) -> Option<(V, Vec<V>)> {
        self.tick += 1;
        let tick = self.tick;
        if let Some(tile) = self.tiles.get_mut(&key) {
            (tile.tick, tile.used) = (tick, now);
            return Some((tile.value.clone(), Vec::new()));
        }
        let value = make()?;
        let tile = Tile {
            value: value.clone(),
            tick,
            used: now,
        };
        self.tiles.insert(key, tile);
        let mut retired = Vec::new();
        while self.tiles.len() > self.capacity {
            let oldest = self
                .tiles
                .iter()
                .filter(|(_, tile)| tile.tick < self.frame_start && now.duration_since(tile.used) >= self.keep)
                .min_by_key(|(_, tile)| tile.tick)
                .map(|(key, _)| *key);
            let Some(tile) = oldest.and_then(|key| self.tiles.remove(&key)) else {
                break;
            };
            retired.push(tile.value);
        }
        Some((value, retired))
    }
}

static GRAIN_TILES: LazyLock<Mutex<TileCache<GrainTileKey, Arc<RenderImage>>>> =
    LazyLock::new(|| Mutex::new(TileCache::new(16, Duration::from_secs(2))));

fn paint_grain_tile(ctx: &PaintCtx, kind: GrainKind, window: &mut Window, cx: &mut App) {
    let scale_factor = window.scale_factor().clamp(1.0, 3.0);
    let dpi_quarter = (scale_factor * 4.0).round().clamp(4.0, 12.0) as u8;
    let exact_dpi = dpi_quarter as f32 / 4.0;
    let logical_tile = match kind {
        GrainKind::Film => 256.0f32,
        GrainKind::Mezzotint => 192.0f32, // exact multiple of 4 px
    };
    let alpha = match kind {
        GrainKind::Film => ctx.effect_alpha(0.11),
        GrainKind::Mezzotint => ctx.effect_alpha(0.24),
    };
    let key = GrainTileKey {
        kind,
        dpi_quarter,
        scale_q: (ctx.scale * 20.0).round().clamp(6.0, 40.0) as u8,
        alpha_q: (alpha * 100.0).round().clamp(1.0, 95.0) as u8,
    };

    let Some(img) = grain_tile_image(key, logical_tile, exact_dpi, ctx.scale, alpha, cx) else {
        return;
    };

    let c0 = ((ctx.vx0 - ctx.ox) / logical_tile).floor() as i32;
    let c1 = ((ctx.vx1 - ctx.ox) / logical_tile).ceil() as i32;
    let r0 = ((ctx.vy0 - ctx.oy) / logical_tile).floor() as i32;
    let r1 = ((ctx.vy1 - ctx.oy) / logical_tile).ceil() as i32;

    for r in r0..r1 {
        let ty = ctx.oy + r as f32 * logical_tile;
        for c in c0..c1 {
            let tx = ctx.ox + c as f32 * logical_tile;
            let tile_bounds = Bounds::new(point(px(tx), px(ty)), size(px(logical_tile), px(logical_tile)));
            let _ = window.paint_image(tile_bounds, Corners::default(), img.clone(), 0, false);
        }
    }
}

/// The tile of `key`, from the cache or made now.
fn grain_tile_image(
    key: GrainTileKey,
    logical_tile: f32,
    dpi: f32,
    tex_scale: f32,
    alpha: f32,
    cx: &mut App,
) -> Option<Arc<RenderImage>> {
    let mut cache = GRAIN_TILES.lock().unwrap_or_else(|e| e.into_inner());
    if cache.begin_frame() {
        // Deferred work runs when the window has painted and presented.
        cx.defer(|_| GRAIN_TILES.lock().unwrap_or_else(|e| e.into_inner()).end_frame());
    }
    let (img, retired) = cache.get_or_insert_with(key, Instant::now(), || {
        render_grain_tile(key, logical_tile, dpi, tex_scale, alpha)
    })?;
    drop(cache);
    if !retired.is_empty() {
        cx.defer(move |cx| {
            for img in retired {
                cx.drop_image(img, None);
            }
            // gpui frees an atlas texture with its last tile, and a window
            // with nothing new to paint presents the scene it kept, which
            // can still name that texture: have them all paint again first.
            cx.refresh_windows();
        });
    }
    Some(img)
}

fn render_grain_tile(
    key: GrainTileKey,
    logical_tile: f32,
    dpi: f32,
    tex_scale: f32,
    alpha: f32,
) -> Option<Arc<RenderImage>> {
    let dim = (logical_tile * dpi).round().clamp(128.0, 768.0) as u32;
    let mut bgra = vec![0u8; (dim as usize) * (dim as usize) * 4];

    match key.kind {
        GrainKind::Film => {
            // 1:1 physical Retina device-pixel photographic silver-halide grain.
            for y in 0..dim {
                let row = (y as usize) * (dim as usize) * 4;
                for x in 0..dim {
                    // Triangular distribution centered at 0 for organic film grain.
                    let n = (hash2(x as i32, y as i32) + hash2(x as i32 + 137, y as i32 + 293)) - 1.0;
                    let idx = row + (x as usize) * 4;
                    let tone = if n >= 0.0 { 255u8 } else { 0u8 };
                    let a = (n.abs() * alpha * 255.0).round().clamp(0.0, 255.0) as u8;
                    bgra[idx] = tone;
                    bgra[idx + 1] = tone;
                    bgra[idx + 2] = tone;
                    bgra[idx + 3] = a;
                }
            }
        }
        GrainKind::Mezzotint => {
            // Seamless 4 px stipple burrs rasterized at native physical DPI (never upscaled).
            let cell_px = ((4.0 * tex_scale * dpi).round()).max(3.0);
            let cells = (dim as f32 / cell_px).round().max(8.0) as i32;
            let exact_cell = dim as f32 / cells as f32;
            for y in 0..dim {
                let row = (y as usize) * (dim as usize) * 4;
                let fy = y as f32 + 0.5;
                let gy = (fy / exact_cell).floor() as i32;
                let ly = (fy / exact_cell) - gy as f32;
                for x in 0..dim {
                    let fx = x as f32 + 0.5;
                    let gx = (fx / exact_cell).floor() as i32;
                    let lx = (fx / exact_cell) - gx as f32;

                    let h0 = hash2(gx.rem_euclid(cells), gy.rem_euclid(cells));
                    let h1 = hash2(gx.rem_euclid(cells) + 59, gy.rem_euclid(cells) + 97);
                    let jx = 0.25 + 0.50 * h0;
                    let jy = 0.25 + 0.50 * h1;
                    // Slightly elongated elliptical copperplate burr.
                    let dx = (lx - jx) * 1.15;
                    let dy = (ly - jy) * 0.90;
                    let dist = dx.hypot(dy);
                    let rad = 0.16 + 0.22 * hash2(gx + 19, gy + 41);
                    let aa = (1.0 / exact_cell).max(0.08);
                    let cov = ((rad - dist) / aa + 0.5).clamp(0.0, 1.0);
                    let idx = row + (x as usize) * 4;
                    let bright = h0 > 0.62;
                    let tone = if bright { 255u8 } else { 14u8 };
                    let strength = if bright { alpha * 0.65 } else { alpha };
                    let a = (cov * strength * 255.0).round().clamp(0.0, 255.0) as u8;
                    bgra[idx] = tone;
                    bgra[idx + 1] = tone;
                    bgra[idx + 2] = tone;
                    bgra[idx + 3] = a;
                }
            }
        }
    }

    let buf = image::RgbaImage::from_raw(dim, dim, bgra)?;
    Some(Arc::new(RenderImage::new(vec![image::Frame::new(buf)])))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oklab_to_rgb_u8(c: Lab) -> Rgb {
        let (r, g, b) = oklab_to_srgb_f32(c);
        Rgb {
            r: (r * 255.0).round() as u8,
            g: (g * 255.0).round() as u8,
            b: (b * 255.0).round() as u8,
        }
    }

    #[test]
    fn catalog_has_twenty_unique_presets() {
        assert_eq!(GRADIENTS.len(), 20);
        let mut ids = std::collections::HashSet::new();
        let mut effects = std::collections::HashSet::new();
        for (i, g) in GRADIENTS.iter().enumerate() {
            assert_eq!(g.index as usize, i + 1);
            assert!(ids.insert(g.id), "duplicate id {}", g.id);
            assert!(effects.insert(g.effect), "duplicate effect {:?}", g.effect);
            assert!(by_id(g.id).is_some());
        }
        assert!(by_id("").is_none());
        assert!(by_id("unknown").is_none());
    }

    #[test]
    fn oklab_samples_exact_stops() {
        let g = by_id("indigo-hour").unwrap();
        let labs = g.stops.map(rgb_to_oklab);
        let s0 = oklab_to_rgb_u8(sample_labs(&labs, 0.0));
        let s2 = oklab_to_rgb_u8(sample_labs(&labs, 0.5));
        let s4 = oklab_to_rgb_u8(sample_labs(&labs, 1.0));
        assert!((s0.r as i16 - g.stops[0].r as i16).abs() <= 1);
        assert!((s2.g as i16 - g.stops[2].g as i16).abs() <= 1);
        assert!((s4.b as i16 - g.stops[4].b as i16).abs() <= 1);
    }

    #[test]
    fn oklab_blend_matches_intensity_endpoints() {
        let base = hex(0x111216);
        let stop = hex(0xE76C27);
        let base_lab = rgb_to_oklab(base);
        let stop_lab = rgb_to_oklab(stop);
        let at_zero = oklab_to_rgb_u8(lerp_lab(base_lab, stop_lab, 0.0));
        let at_one = oklab_to_rgb_u8(lerp_lab(base_lab, stop_lab, 1.0));
        assert!((at_zero.r as i16 - base.r as i16).abs() <= 1);
        assert!((at_one.r as i16 - stop.r as i16).abs() <= 1);
    }

    #[test]
    fn diagonal_metal_gradient_math_is_exact() {
        // Faithful replica of GPUI's `shaders.metal::fill_color` case 1 (LinearGradient).
        fn eval_metal_shader(angle: f32, p0: f32, p1: f32, bounds: (f32, f32, f32, f32), pos: (f32, f32)) -> f32 {
            let (bx, by, bw, bh) = bounds;
            let radians = (angle.rem_euclid(360.0) - 90.0).to_radians();
            let mut dx = radians.cos();
            let mut dy = radians.sin();
            if bw > bh {
                dy *= bh / bw;
            } else {
                dx *= bw / bh;
            }
            let half_w = bw * 0.5;
            let half_h = bh * 0.5;
            let cx = bx + half_w;
            let cy = by + half_h;
            let proj = ((pos.0 - cx) * dx + (pos.1 - cy) * dy) / dx.hypot(dy);
            let t = if dx.abs() > dy.abs() {
                (proj + half_w) / bw
            } else {
                (proj + half_h) / bh
            };
            ((t - p0) / (p1 - p0)).clamp(0.0, 1.0)
        }

        // Test wide desktop, tall portrait, square, and scrolled thumbnail sub-rect.
        let cases = [
            ((10.0, 20.0, 1600.0, 900.0), (10.0, 20.0, 1610.0, 920.0)),
            ((0.0, 0.0, 400.0, 1200.0), (0.0, 0.0, 400.0, 1200.0)),
            ((50.0, 80.0, 600.0, 600.0), (50.0, 80.0, 650.0, 680.0)),
            ((100.0, 200.0, 154.0, 82.0), (100.0, 230.0, 254.0, 282.0)),
        ];

        for (grad, vis) in cases {
            let (ox, oy, w, h) = grad;
            for i in 0..4 {
                let t0 = i as f32 * 0.25;
                let t1 = (i + 1) as f32 * 0.25;
                let poly = clip_rect_diagonal_band(vis, grad, t0, t1);
                if poly.len() < 3 {
                    continue;
                }
                let min_x = poly.iter().map(|p| p.0).fold(f32::INFINITY, f32::min);
                let min_y = poly.iter().map(|p| p.1).fold(f32::INFINITY, f32::min);
                let max_x = poly.iter().map(|p| p.0).fold(f32::NEG_INFINITY, f32::max);
                let max_y = poly.iter().map(|p| p.1).fold(f32::NEG_INFINITY, f32::max);
                let pb = (min_x, min_y, max_x - min_x, max_y - min_y);
                let (angle, p0, p1) = diagonal_linear_gradient_params(pb, grad, t0, t1);

                // Every vertex (and centroid) of the clipped strip must match exact diagonal t!
                let centroid = (
                    poly.iter().map(|p| p.0).sum::<f32>() / poly.len() as f32,
                    poly.iter().map(|p| p.1).sum::<f32>() / poly.len() as f32,
                );
                for pt in poly.iter().copied().chain(std::iter::once(centroid)) {
                    let true_t = 0.5 * ((pt.0 - ox) / w + (pt.1 - oy) / h);
                    let expected = ((true_t - t0) / (t1 - t0)).clamp(0.0, 1.0);
                    let got = eval_metal_shader(angle, p0, p1, pb, pt);
                    assert!(
                        (got - expected).abs() < 1e-4,
                        "mismatch at {pt:?}: expected {expected}, got {got}"
                    );
                }
            }
        }
    }

    /// Ask a cache of numbered tiles for `key`, `secs` after `start`: the
    /// tile and the ones that left.
    fn tile(cache: &mut TileCache<u32, u32>, start: Instant, secs: u64, key: u32) -> (u32, Vec<u32>) {
        let now = start + Duration::from_secs(secs);
        cache.get_or_insert_with(key, now, || Some(key * 10)).unwrap()
    }

    #[test]
    fn tile_cache_drops_the_least_recently_used() {
        let start = Instant::now();
        let mut cache = TileCache::new(3, Duration::ZERO);
        for key in [1, 2, 3] {
            assert_eq!(tile(&mut cache, start, 0, key), (key * 10, vec![]));
            cache.end_frame();
        }
        // A tile that is here is not made again, and counts as used.
        let made = std::cell::Cell::new(false);
        let hit = cache.get_or_insert_with(1, start, || {
            made.set(true);
            Some(0)
        });
        assert_eq!(hit, Some((10, vec![])));
        assert!(!made.get());
        cache.end_frame();

        // One more than fits: only the one used longest ago leaves.
        assert_eq!(tile(&mut cache, start, 0, 4), (40, vec![20]));
        cache.end_frame();
        assert_eq!(tile(&mut cache, start, 0, 5), (50, vec![30]));
        assert_eq!(cache.tiles.len(), 3);
        // A tile that could not be made leaves the cache as it was.
        assert_eq!(cache.get_or_insert_with(6, start, || None), None);
        assert_eq!(cache.tiles.len(), 3);
    }

    #[test]
    fn tile_cache_keeps_what_the_frame_used() {
        let start = Instant::now();
        let mut cache = TileCache::new(2, Duration::ZERO);
        assert!(cache.begin_frame());
        assert!(!cache.begin_frame(), "the end of a frame is arranged once");
        // Three tiles in one frame, where two fit: all three stay.
        for key in [1, 2, 3] {
            assert_eq!(tile(&mut cache, start, 0, key), (key * 10, vec![]));
        }
        assert_eq!(cache.tiles.len(), 3);
        cache.end_frame();
        assert!(cache.begin_frame());

        // The next frame uses an old one again and adds another: the two
        // it did not touch leave, oldest first, and the ones it drew stay.
        assert_eq!(tile(&mut cache, start, 0, 2), (20, vec![]));
        assert_eq!(tile(&mut cache, start, 0, 4), (40, vec![10, 30]));
        assert_eq!(tile(&mut cache, start, 0, 5), (50, vec![]));
        let mut left: Vec<u32> = cache.tiles.keys().copied().collect();
        left.sort_unstable();
        assert_eq!(left, [2, 4, 5]);
    }

    /// Two windows that show more tiles than fit, each painting in its own
    /// frame, keep them all: neither makes the other's leave.
    #[test]
    fn tile_cache_keeps_what_was_just_used() {
        let start = Instant::now();
        let mut cache = TileCache::new(2, Duration::from_secs(2));
        for round in 0..3 {
            for window in [[1, 2], [3, 4]] {
                for key in window {
                    assert_eq!(tile(&mut cache, start, round, key), (key * 10, vec![]));
                }
                cache.end_frame();
            }
        }
        assert_eq!(cache.tiles.len(), 4);
        // Once one window stops using its tiles, they leave when room is needed.
        assert_eq!(tile(&mut cache, start, 5, 3), (30, vec![]));
        assert_eq!(tile(&mut cache, start, 5, 4), (40, vec![]));
        cache.end_frame();
        assert_eq!(tile(&mut cache, start, 5, 5), (50, vec![10, 20]));
    }
}
