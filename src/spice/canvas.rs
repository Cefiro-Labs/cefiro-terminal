//! What a SPICE server draws: its surfaces (the screen is one of them) and
//! the drawing orders of QXL on them. It holds the pixels and the images
//! the server asked to keep; the network is in `display.rs`.
//!
//! An order names an area, what to paint there and how to mix it with what
//! was there (a [`Rop`]), within a clip and, in some, a mask. Everything is
//! cut to its surface first, so no order writes outside.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::{Result, anyhow, bail};

use super::link::Fields;
use super::picture::{self, Picture, check_size, from_555};
use crate::remote::Final;

/// What the server is told the image cache holds, in pixels.
pub const CACHE_PIXELS: i64 = 20 * 1024 * 1024;
/// The images kept, whatever the server says: one that ignores the limit
/// above is not a server to go on with.
const MAX_CACHED: usize = 4 * CACHE_PIXELS as usize;
const MAX_SURFACE_PIXELS: usize = 256 * 1024 * 1024;
const MAX_SURFACES: usize = 4096;
/// Pixels, and pieces of the clip looked at, in one order: far more than any
/// drawing takes, and about a second.
const MAX_WORK: usize = 1 << 28;
const MAX_STREAMS: usize = 64;

/// The messages of the display channel this module takes.
pub mod msg {
    pub const COPY_BITS: u16 = 104;
    pub const INVAL_LIST: u16 = 105;
    pub const INVAL_ALL_PIXMAPS: u16 = 106;
    pub const INVAL_PALETTE: u16 = 107;
    pub const INVAL_ALL_PALETTES: u16 = 108;
    pub const STREAM_CREATE: u16 = 122;
    pub const STREAM_DATA: u16 = 123;
    pub const STREAM_CLIP: u16 = 124;
    pub const STREAM_DESTROY: u16 = 125;
    pub const STREAM_DESTROY_ALL: u16 = 126;
    pub const DRAW_FILL: u16 = 302;
    pub const DRAW_OPAQUE: u16 = 303;
    pub const DRAW_COPY: u16 = 304;
    pub const DRAW_BLEND: u16 = 305;
    pub const DRAW_BLACKNESS: u16 = 306;
    pub const DRAW_WHITENESS: u16 = 307;
    pub const DRAW_INVERS: u16 = 308;
    pub const DRAW_ROP3: u16 = 309;
    pub const DRAW_STROKE: u16 = 310;
    pub const DRAW_TEXT: u16 = 311;
    pub const DRAW_TRANSPARENT: u16 = 312;
    pub const DRAW_ALPHA_BLEND: u16 = 313;
    pub const SURFACE_CREATE: u16 = 314;
    pub const SURFACE_DESTROY: u16 = 315;
    pub const STREAM_DATA_SIZED: u16 = 316;
}

/// A coordinate of a drawing. The limit, far beyond any screen, leaves room to
/// add and subtract them.
fn coord(f: &mut Fields) -> Result<i32> {
    let v = f.i32()?;
    if v.unsigned_abs() > 1 << 26 {
        bail!("SPICE: coordinate {v}");
    }
    Ok(v)
}

/// Right and bottom are left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub fn of_size(w: usize, h: usize) -> Rect {
        Rect {
            left: 0,
            top: 0,
            right: w as i32,
            bottom: h as i32,
        }
    }

    fn read(f: &mut Fields) -> Result<Rect> {
        let (top, left, bottom, right) = (coord(f)?, coord(f)?, coord(f)?, coord(f)?);
        Ok(Rect {
            left,
            top,
            right,
            bottom,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.left >= self.right || self.top >= self.bottom
    }

    pub fn and(&self, o: &Rect) -> Rect {
        Rect {
            left: self.left.max(o.left),
            top: self.top.max(o.top),
            right: self.right.min(o.right),
            bottom: self.bottom.min(o.bottom),
        }
    }

    /// The smallest one with both inside.
    pub fn around(&self, o: &Rect) -> Rect {
        if self.is_empty() {
            return *o;
        }
        if o.is_empty() {
            return *self;
        }
        Rect {
            left: self.left.min(o.left),
            top: self.top.min(o.top),
            right: self.right.max(o.right),
            bottom: self.bottom.max(o.bottom),
        }
    }

    pub fn width(&self) -> i32 {
        self.right - self.left
    }
    pub fn height(&self) -> i32 {
        self.bottom - self.top
    }
    fn pixels(&self) -> i64 {
        i64::from(self.width()) * i64::from(self.height())
    }
}

/// Where painting is allowed: everywhere, or in these rectangles.
#[derive(Debug, Clone, Default)]
struct Clip(Option<Vec<Rect>>);

impl Clip {
    fn read(f: &mut Fields) -> Result<Clip> {
        Ok(Clip(match f.u8()? {
            0 => None,
            _ => {
                let n = f.u32()?;
                Some((0..n).map(|_| Rect::read(f)).collect::<Result<_>>()?)
            }
        }))
    }

    /// What it leaves of `area`. Its rectangles may overlap, as Linux's do,
    /// but not so much that painting them all never ends.
    fn parts(&self, area: &Rect) -> Result<Vec<Rect>> {
        let Some(rects) = &self.0 else { return Ok(vec![*area]) };
        let parts: Vec<Rect> = rects.iter().map(|r| r.and(area)).filter(|r| !r.is_empty()).collect();
        // Linux gives up to 256.
        if parts.iter().map(Rect::pixels).sum::<i64>() > (256 * area.pixels()).min(MAX_WORK as i64) {
            bail!("SPICE: too many rectangles over each other");
        }
        Ok(parts)
    }
}

/// How what is painted mixes with what was there.
#[derive(Debug, Clone, Copy)]
struct Rop {
    bits: u16,
    /// Which bit turns the painted thing around: the image's or the brush's.
    invert: u16,
}

impl Rop {
    const INVERT_IMAGE: u16 = 1;
    const INVERT_BRUSH: u16 = 2;
    const INVERT_DEST: u16 = 4;
    const PUT: u16 = 8;
    const OR: u16 = 16;
    const AND: u16 = 32;
    const XOR: u16 = 64;
    const BLACKNESS: u16 = 128;
    const WHITENESS: u16 = 256;
    const INVERS: u16 = 512;
    const INVERT_RESULT: u16 = 1024;

    fn image(bits: u16) -> Rop {
        Rop {
            bits,
            invert: Self::INVERT_IMAGE,
        }
    }
    fn brush(bits: u16) -> Rop {
        Rop {
            bits,
            invert: Self::INVERT_BRUSH,
        }
    }

    /// Just the painted thing, as it is.
    fn is_put(self) -> bool {
        self.bits & Self::PUT != 0 && self.bits & (self.invert | Self::INVERT_RESULT) == 0
    }

    fn mix(self, src: u32, dest: u32) -> u32 {
        let has = |bit| self.bits & bit != 0;
        let s = if has(self.invert) { !src } else { src };
        let d = if has(Self::INVERT_DEST) { !dest } else { dest };
        let r = if has(Self::PUT) {
            s
        } else if has(Self::OR) {
            s | d
        } else if has(Self::AND) {
            s & d
        } else if has(Self::XOR) {
            s ^ d
        } else if has(Self::BLACKNESS) {
            0
        } else if has(Self::WHITENESS) {
            !0
        } else if has(Self::INVERS) {
            !dest
        } else {
            return dest;
        };
        if has(Self::INVERT_RESULT) { !r } else { r }
    }
}

/// Windows' ternary raster operations: bit `code` says the result for each
/// combination of brush, image and destination.
fn rop3(code: u8, brush: u32, image: u32, dest: u32) -> u32 {
    (0..8).filter(|i| code >> i & 1 != 0).fold(0, |r, i| {
        let side = |v: u32, bit| if i & bit != 0 { v } else { !v };
        r | side(brush, 4) & side(image, 2) & side(dest, 1)
    })
}

/// What to paint with, besides an image.
enum Brush {
    None,
    Solid(u32),
    /// Repeated from this point.
    Pattern(Arc<Picture>, i32, i32),
}

impl Brush {
    fn at(&self, x: i32, y: i32) -> u32 {
        match self {
            Brush::None => 0,
            Brush::Solid(c) => *c,
            Brush::Pattern(p, ox, oy) => {
                let wrap = |v: i32, o: i32, n: usize| v.wrapping_sub(o).rem_euclid(n.max(1) as i32);
                p.at(wrap(x, *ox, p.w), wrap(y, *oy, p.h)).unwrap_or(0)
            }
        }
    }
}

/// A 1-bit image that says which pixels of the area are painted.
struct Mask {
    bits: Option<Arc<Picture>>,
    x: i32,
    y: i32,
    invert: bool,
}

impl Mask {
    /// `dx`, `dy`: from the corner of the area.
    fn allows(&self, dx: i32, dy: i32) -> bool {
        match &self.bits {
            None => true,
            Some(p) => p
                .at(self.x.wrapping_add(dx), self.y.wrapping_add(dy))
                .is_some_and(|v| (v & 0xff_ffff != 0) != self.invert),
        }
    }
}

/// An image to paint and the part of it that goes in the area.
struct Source {
    pic: Arc<Picture>,
    part: Rect,
}

impl Source {
    /// The pixel for `dx`, `dy` of `area`, stretched if they differ in size.
    fn at(&self, area: &Rect, dx: i32, dy: i32) -> Option<u32> {
        let scale = |d: i32, from: i32, to: i32| {
            if from == to || to == 0 {
                d
            } else {
                (i64::from(d) * i64::from(from) / i64::from(to)) as i32
            }
        };
        self.pic.at(
            self.part.left + scale(dx, self.part.width(), area.width()),
            self.part.top + scale(dy, self.part.height(), area.height()),
        )
    }

    fn fits(&self, area: &Rect) -> bool {
        self.part.width() == area.width() && self.part.height() == area.height()
    }
}

struct Surface {
    w: usize,
    h: usize,
    /// Always of 8 bits per color.
    px: Vec<u32>,
    /// The server's has 5: so come the colors to paint it with.
    rgb555: bool,
}

impl Surface {
    /// `f` says each pixel from its place and what is there; `None` leaves it.
    fn paint(&mut self, parts: &[Rect], mut f: impl FnMut(i32, i32, u32) -> Option<u32>) {
        for r in parts {
            for y in r.top..r.bottom {
                let row = &mut self.px[y as usize * self.w..][..self.w];
                for x in r.left..r.right {
                    let d = &mut row[x as usize];
                    if let Some(v) = f(x, y, *d) {
                        *d = v;
                    }
                }
            }
        }
    }
}

/// What keeping an image takes, in pixels: the small ones are mostly the
/// place they are kept in.
fn weight(p: &Picture) -> usize {
    p.px.len() + 32
}

/// What the orders that paint have in common.
struct Base {
    surface: u32,
    area: Rect,
    /// Of the area, what is inside the clip and the surface.
    parts: Vec<Rect>,
}

/// A part of the screen that is sent as video.
struct Stream {
    surface: u32,
    w: u32,
    h: u32,
    area: Rect,
    clip: Clip,
    top_down: bool,
}

#[derive(Default)]
pub struct Canvas {
    surfaces: HashMap<u32, Surface>,
    /// The surface that is the screen.
    primary: Option<u32>,
    images: HashMap<u64, Arc<Picture>>,
    cached: usize,
    palettes: HashMap<u64, Arc<Vec<u32>>>,
    streams: HashMap<u32, Stream>,
    /// Of the screen, what changed since it was last asked.
    damage: Rect,
    /// The order being carried out paints a surface with 5 bits per color.
    rgb555: bool,
}

impl Canvas {
    /// The size of the screen, once there is one.
    pub fn size(&self) -> Option<(usize, usize)> {
        self.surfaces.get(&self.primary?).map(|s| (s.w, s.h))
    }

    /// What changed on the screen since the last call.
    pub fn take_damage(&mut self) -> Rect {
        std::mem::take(&mut self.damage)
    }

    /// Row `y` of the screen between `left` and `right`.
    pub fn row(&self, y: usize, left: usize, right: usize) -> &[u32] {
        self.primary
            .and_then(|p| self.surfaces.get(&p))
            .and_then(|s| s.px.get(y * s.w + left..y * s.w + right))
            .unwrap_or_default()
    }

    /// Carry out a message. `Ok(false)` for one that isn't known.
    pub fn handle(&mut self, kind: u16, body: &[u8]) -> Result<bool> {
        let f = &mut Fields::new(body);
        match kind {
            msg::SURFACE_CREATE => self.create(f)?,
            msg::SURFACE_DESTROY => {
                let id = f.u32()?;
                self.surfaces.remove(&id);
                if self.primary == Some(id) {
                    self.primary = None;
                    self.damage = Rect::default();
                }
            }
            msg::INVAL_LIST => {
                for _ in 0..f.u16()? {
                    let (_kind, id) = (f.u8()?, f.u64()?);
                    self.forget(id);
                }
            }
            msg::INVAL_ALL_PIXMAPS => {
                self.images.clear();
                self.cached = 0;
            }
            msg::INVAL_PALETTE => {
                self.palettes.remove(&f.u64()?);
            }
            msg::INVAL_ALL_PALETTES => self.palettes.clear(),
            msg::STREAM_CREATE => self.stream(f)?,
            msg::STREAM_CLIP => {
                let (id, clip) = (f.u32()?, Clip::read(f)?);
                if let Some(s) = self.streams.get_mut(&id) {
                    s.clip = clip;
                }
            }
            msg::STREAM_DATA | msg::STREAM_DATA_SIZED => self.frame(f, kind == msg::STREAM_DATA_SIZED)?,
            msg::STREAM_DESTROY => {
                self.streams.remove(&f.u32()?);
            }
            msg::STREAM_DESTROY_ALL => self.streams.clear(),
            msg::COPY_BITS | msg::DRAW_FILL..=msg::DRAW_ALPHA_BLEND => self.draw(kind, f)?,
            _ => return Ok(false),
        }
        Ok(true)
    }

    fn create(&mut self, f: &mut Fields) -> Result<()> {
        const RGB555: u32 = 16;
        let (id, w, h, format, flags) = (f.u32()?, f.u32()?, f.u32()?, f.u32()?, f.u32()?);
        let (w, h) = check_size(w, h)?;
        self.surfaces.remove(&id);
        let used: usize = self.surfaces.values().map(|s| s.px.len()).sum();
        if w * h == 0 || used + w * h > MAX_SURFACE_PIXELS || self.surfaces.len() >= MAX_SURFACES {
            bail!("SPICE: too many surfaces");
        }
        self.surfaces.insert(
            id,
            Surface {
                w,
                h,
                px: vec![0; w * h],
                rgb555: format == RGB555,
            },
        );
        if flags & 1 != 0 {
            self.primary = Some(id);
            self.damage = Rect::of_size(w, h);
        }
        Ok(())
    }

    fn forget(&mut self, id: u64) {
        if let Some(p) = self.images.remove(&id) {
            self.cached -= weight(&p);
        }
    }

    // ---- what the orders are made of ----------------------------------------------

    fn base(&mut self, f: &mut Fields) -> Result<Base> {
        let (surface, area, clip) = (f.u32()?, Rect::read(f)?, Clip::read(f)?);
        let s = self
            .surfaces
            .get(&surface)
            .ok_or_else(|| anyhow!("SPICE: drawing on a surface that doesn't exist"))?;
        self.rgb555 = s.rgb555;
        let inside = area.and(&Rect::of_size(s.w, s.h));
        let parts = if inside.is_empty() {
            Vec::new()
        } else {
            clip.parts(&inside)?
        };
        Ok(Base { surface, area, parts })
    }

    /// A color of a brush or a palette, as the pixels are kept here.
    fn color(&self, c: u32) -> u32 {
        if self.rgb555 { from_555(c as u16) } else { c }
    }

    /// The palette of an image, for the surface being painted.
    fn palette(&mut self, f: &mut Fields, flags: u8) -> Result<Option<Arc<Vec<u32>>>> {
        let palette = self.kept_palette(f, flags)?;
        Ok(match palette {
            Some(p) if self.rgb555 => Some(Arc::new(p.iter().map(|c| self.color(*c)).collect())),
            p => p,
        })
    }

    /// One kept from before, or the one at the pointer, which may have to be
    /// kept: as it came, for any surface.
    fn kept_palette(&mut self, f: &mut Fields, flags: u8) -> Result<Option<Arc<Vec<u32>>>> {
        const KEEP: u8 = 1;
        const KEPT: u8 = 2;
        if flags & KEPT != 0 {
            let id = f.u64()?;
            return match self.palettes.get(&id) {
                Some(p) => Ok(Some(p.clone())),
                None => bail!("SPICE: palette not in the cache"),
            };
        }
        let at = f.u32()?;
        let Some(at) = f.follow(at)? else { return Ok(None) };
        let (id, colors) = picture::read_palette(at)?;
        let colors = Arc::new(colors);
        if flags & KEEP != 0 {
            if self.palettes.len() > 4096 {
                self.palettes.clear();
            }
            self.palettes.insert(id, colors.clone());
        }
        Ok(Some(colors))
    }

    /// The image at `offset` of the message, and the part `part` of it.
    fn image(&mut self, f: &Fields, offset: u32, part: Rect) -> Result<Option<Source>> {
        mod kind {
            pub const BITMAP: u8 = 0;
            pub const QUIC: u8 = 1;
            pub const LZ_PALETTE: u8 = 100;
            pub const LZ: u8 = 101;
            pub const FROM_CACHE: u8 = 103;
            pub const SURFACE: u8 = 104;
            pub const JPEG: u8 = 105;
            pub const FROM_CACHE_LOSSLESS: u8 = 106;
            pub const JPEG_ALPHA: u8 = 108;
        }
        let Some(mut f) = f.follow(offset)? else {
            return Ok(None);
        };
        let (id, kind, flags, w, h) = (f.u64()?, f.u8()?, f.u8()?, f.u32()?, f.u32()?);
        const KEEP: u8 = 1;
        const HIGH_BITS_SET: u8 = 2;
        const KEEP_INSTEAD: u8 = 4;
        let mut pic = match kind {
            kind::BITMAP => {
                let (format, flags, x, y, stride) = (f.u8()?, f.u8()?, f.u32()?, f.u32()?, f.u32()?);
                let palette = self.palette(&mut f, flags)?;
                picture::bitmap(
                    format,
                    x,
                    y,
                    stride,
                    flags & 4 != 0,
                    palette.as_ref().map(|p| p.as_slice()),
                    f.rest(),
                )?
            }
            kind::QUIC => {
                let n = f.u32()? as usize;
                super::quic::decode(f.take(n)?)?
            }
            kind::LZ => {
                let n = f.u32()? as usize;
                picture::lz(f.take(n)?, None)?
            }
            kind::LZ_PALETTE => {
                let (flags, n) = (f.u8()?, f.u32()? as usize);
                let palette = self.palette(&mut f, flags)?;
                picture::lz(f.take(n)?, palette.as_ref().map(|p| p.as_slice()))?
            }
            kind::JPEG => {
                let n = f.u32()? as usize;
                picture::jpeg(f.take(n)?, w, h)?
            }
            kind::JPEG_ALPHA => {
                let (_flags, jpeg, n) = (f.u8()?, f.u32()? as usize, f.u32()? as usize);
                picture::jpeg_with_alpha(f.take(n)?, jpeg, w, h)?
            }
            kind::FROM_CACHE | kind::FROM_CACHE_LOSSLESS => match self.images.get(&id) {
                Some(p) => return Ok(Some(Source { pic: p.clone(), part })),
                None => bail!("SPICE: image not in the cache"),
            },
            kind::SURFACE => {
                let from = f.u32()?;
                let s = self
                    .surfaces
                    .get(&from)
                    .ok_or_else(|| anyhow!("SPICE: image from a surface that doesn't exist"))?;
                // Only what is asked for, so that it costs what it shows.
                let r = part.and(&Rect::of_size(s.w, s.h));
                let mut pic = Picture::default();
                if !r.is_empty() {
                    (pic.w, pic.h) = (r.width() as usize, r.height() as usize);
                    pic.px.reserve(pic.w * pic.h);
                    for y in r.top..r.bottom {
                        pic.px
                            .extend_from_slice(&s.px[y as usize * s.w + r.left as usize..][..pic.w]);
                    }
                }
                let part = Rect {
                    left: part.left - r.left,
                    top: part.top - r.top,
                    right: part.right - r.left,
                    bottom: part.bottom - r.top,
                };
                return Ok(Some(Source {
                    pic: Arc::new(pic),
                    part,
                }));
            }
            _ => {
                return Err(Final(
                    tr!("The SPICE server compresses the picture in a way Cefiro Terminal can't read.").into(),
                )
                .into());
            }
        };
        // For a surface whose opacity is used later: this part is opaque.
        if flags & HIGH_BITS_SET != 0 && !pic.alpha {
            pic.px.iter_mut().for_each(|p| *p |= 0xff00_0000);
        }
        let pic = Arc::new(pic);
        // The second takes the place of one that lost quality.
        if flags & (KEEP | KEEP_INSTEAD) != 0 {
            self.forget(id);
            self.cached += weight(&pic);
            if self.cached > MAX_CACHED {
                bail!("SPICE: too many images to keep");
            }
            self.images.insert(id, pic.clone());
        }
        Ok(Some(Source { pic, part }))
    }

    fn brush(&mut self, f: &mut Fields) -> Result<Brush> {
        Ok(match f.u8()? {
            1 => Brush::Solid(self.color(f.u32()?)),
            2 => {
                let (at, x, y) = (f.u32()?, f.i32()?, f.i32()?);
                match self.image(f, at, Rect::default())? {
                    Some(s) => Brush::Pattern(s.pic, x, y),
                    None => Brush::None,
                }
            }
            _ => Brush::None,
        })
    }

    fn mask(&mut self, f: &mut Fields) -> Result<Mask> {
        let (flags, x, y, at) = (f.u8()?, f.i32()?, f.i32()?, f.u32()?);
        Ok(Mask {
            bits: self.image(f, at, Rect::default())?.map(|s| s.pic),
            x,
            y,
            invert: flags & 1 != 0,
        })
    }

    // ---- painting ------------------------------------------------------------------

    /// Paint on the parts of `base`, and note what changed on the screen.
    fn paint(&mut self, base: &Base, f: impl FnMut(i32, i32, u32) -> Option<u32>) {
        if let Some(s) = self.surfaces.get_mut(&base.surface) {
            s.paint(&base.parts, f);
        }
        self.touched(base);
    }

    fn touched(&mut self, base: &Base) {
        if self.primary == Some(base.surface) {
            self.damage = base.parts.iter().fold(self.damage, |d, r| d.around(r));
        }
    }

    /// Paint an image as it is, or mixed by `rop`.
    fn put(&mut self, base: &Base, src: &Source, rop: Rop, mask: &Mask) {
        let area = base.area;
        if rop.is_put() && mask.bits.is_none() && src.fits(&area) {
            // By far the most common: whole rows.
            if let Some(s) = self.surfaces.get_mut(&base.surface) {
                let (dx, dy) = (src.part.left - area.left, src.part.top - area.top);
                for r in &base.parts {
                    let have = Rect {
                        left: -dx,
                        top: -dy,
                        right: src.pic.w as i32 - dx,
                        bottom: src.pic.h as i32 - dy,
                    };
                    let r = r.and(&have);
                    if r.is_empty() {
                        continue;
                    }
                    let n = r.width() as usize;
                    for y in r.top..r.bottom {
                        let from = (y + dy) as usize * src.pic.w + (r.left + dx) as usize;
                        let to = y as usize * s.w + r.left as usize;
                        s.px[to..to + n].copy_from_slice(&src.pic.px[from..from + n]);
                    }
                }
            }
            self.touched(base);
            return;
        }
        self.paint(base, |x, y, d| {
            let (dx, dy) = (x - area.left, y - area.top);
            let s = src.at(&area, dx, dy)?;
            mask.allows(dx, dy).then(|| rop.mix(s, d))
        });
    }

    fn draw(&mut self, kind: u16, f: &mut Fields) -> Result<()> {
        let base = self.base(f)?;
        let area = base.area;
        match kind {
            msg::COPY_BITS => {
                let (x, y) = (coord(f)?, coord(f)?);
                let part = Rect {
                    left: x,
                    top: y,
                    right: x + area.width(),
                    bottom: y + area.height(),
                };
                let Some(s) = self.surfaces.get(&base.surface) else {
                    return Ok(());
                };
                // Both may overlap: from a copy.
                let from = part.and(&Rect::of_size(s.w, s.h));
                if from.is_empty() {
                    return Ok(());
                }
                let mut pic = Picture {
                    w: from.width() as usize,
                    h: from.height() as usize,
                    ..Picture::default()
                };
                for y in from.top..from.bottom {
                    let at = y as usize * s.w + from.left as usize;
                    pic.px.extend_from_slice(&s.px[at..at + pic.w]);
                }
                let part = Rect {
                    left: part.left - from.left,
                    top: part.top - from.top,
                    right: part.right - from.left,
                    bottom: part.bottom - from.top,
                };
                let src = Source {
                    pic: Arc::new(pic),
                    part,
                };
                self.put(&base, &src, Rop::image(Rop::PUT), &NO_MASK);
            }
            msg::DRAW_COPY | msg::DRAW_BLEND => {
                let (at, part, rop, _scale) = (f.u32()?, Rect::read(f)?, f.u16()?, f.u8()?);
                let mask = self.mask(f)?;
                if let Some(src) = self.image(f, at, part)? {
                    self.put(&base, &src, Rop::image(rop), &mask);
                }
            }
            msg::DRAW_FILL => {
                let brush = self.brush(f)?;
                let (rop, mask) = (Rop::brush(f.u16()?), self.mask(f)?);
                self.paint(&base, |x, y, d| {
                    mask.allows(x - area.left, y - area.top)
                        .then(|| rop.mix(brush.at(x, y), d))
                });
            }
            msg::DRAW_OPAQUE => {
                let (at, part) = (f.u32()?, Rect::read(f)?);
                let brush = self.brush(f)?;
                let (mut bits, _scale) = (f.u16()?, f.u8()?);
                // The brush is painted over the image, which is what is there.
                bits &= !Rop::INVERT_DEST;
                if bits & Rop::INVERT_IMAGE != 0 {
                    bits |= Rop::INVERT_DEST;
                }
                let (rop, mask) = (Rop::brush(bits), self.mask(f)?);
                if let Some(src) = self.image(f, at, part)? {
                    self.paint(&base, |x, y, _| {
                        let (dx, dy) = (x - area.left, y - area.top);
                        let s = src.at(&area, dx, dy)?;
                        mask.allows(dx, dy).then(|| rop.mix(brush.at(x, y), s))
                    });
                }
            }
            msg::DRAW_ROP3 => {
                let (at, part) = (f.u32()?, Rect::read(f)?);
                let brush = self.brush(f)?;
                let (code, _scale) = (f.u8()?, f.u8()?);
                let mask = self.mask(f)?;
                let src = self.image(f, at, part)?;
                self.paint(&base, |x, y, d| {
                    let (dx, dy) = (x - area.left, y - area.top);
                    let s = match &src {
                        Some(src) => src.at(&area, dx, dy)?,
                        None => 0,
                    };
                    mask.allows(dx, dy).then(|| rop3(code, brush.at(x, y), s, d))
                });
            }
            msg::DRAW_BLACKNESS | msg::DRAW_WHITENESS | msg::DRAW_INVERS => {
                let mask = self.mask(f)?;
                self.paint(&base, |x, y, d| {
                    mask.allows(x - area.left, y - area.top).then_some(match kind {
                        msg::DRAW_BLACKNESS => 0,
                        msg::DRAW_WHITENESS => !0,
                        _ => !d,
                    })
                });
            }
            msg::DRAW_TRANSPARENT => {
                let (at, part, _own, color) = (f.u32()?, Rect::read(f)?, f.u32()?, f.u32()?);
                if let Some(src) = self.image(f, at, part)? {
                    self.paint(&base, |x, y, _| {
                        src.at(&area, x - area.left, y - area.top)
                            .filter(|s| (s ^ color) & 0xff_ffff != 0)
                    });
                }
            }
            msg::DRAW_ALPHA_BLEND => {
                const DEST_HAS_ALPHA: u8 = 1;
                const SURFACE_HAS_ALPHA: u8 = 2;
                let (flags, alpha, at, part) = (f.u8()?, u32::from(f.u8()?), f.u32()?, Rect::read(f)?);
                if let Some(src) = self.image(f, at, part)? {
                    let has_alpha = src.pic.alpha || flags & SURFACE_HAS_ALPHA != 0;
                    self.paint(&base, |x, y, d| {
                        let s = src.at(&area, x - area.left, y - area.top)?;
                        let own = if has_alpha { s >> 24 } else { 255 };
                        // Colors come multiplied by their opacity already.
                        let cover = own * alpha / 255;
                        let opacity = match flags & DEST_HAS_ALPHA {
                            0 => 0,
                            _ => cover + (d >> 24) * (255 - cover) / 255,
                        };
                        Some(blend(s, d, alpha, cover) | opacity << 24)
                    });
                }
            }
            msg::DRAW_TEXT => self.text(&base, f)?,
            msg::DRAW_STROKE => self.stroke(&base, f)?,
            _ => {}
        }
        Ok(())
    }

    fn text(&mut self, base: &Base, f: &mut Fields) -> Result<()> {
        const A1: u8 = 1;
        const A4: u8 = 2;
        const A8: u8 = 4;
        const TOP_DOWN: u8 = 8;
        let (at, back_area) = (f.u32()?, Rect::read(f)?);
        let (ink, back) = (self.brush(f)?, self.brush(f)?);
        let (ink_rop, back_rop) = (Rop::brush(f.u16()?), Rop::brush(f.u16()?));
        let within = |r: Rect| Base {
            surface: base.surface,
            area: base.area,
            parts: base.parts.iter().map(|p| p.and(&r)).filter(|p| !p.is_empty()).collect(),
        };
        if !back_area.is_empty() {
            self.paint(&within(back_area), |x, y, d| Some(back_rop.mix(back.at(x, y), d)));
        }
        let Some(mut s) = f.follow(at)? else { return Ok(()) };
        let (n, flags) = (s.u16()?, s.u8()?);
        let bits = match flags {
            f if f & A1 != 0 => 1,
            f if f & A4 != 0 => 4,
            f if f & A8 != 0 => 8,
            _ => return Ok(()),
        };
        // The glyphs, one after the other.
        let mut left_to_do = MAX_WORK;
        for _ in 0..n {
            let (x, y, ox, oy) = (coord(&mut s)?, coord(&mut s)?, coord(&mut s)?, coord(&mut s)?);
            let (w, h) = (usize::from(s.u16()?), usize::from(s.u16()?));
            let stride = (w * bits).div_ceil(8);
            let data = s.take(stride * h)?;
            let (left, top) = (x + ox, y + oy);
            let glyph = within(Rect {
                left,
                top,
                right: left + w as i32,
                bottom: top + h as i32,
            });
            let work = base.parts.len() + glyph.parts.iter().map(|p| p.pixels() as usize).sum::<usize>();
            left_to_do = left_to_do
                .checked_sub(work)
                .ok_or_else(|| anyhow!("SPICE: text with too much to paint"))?;
            self.paint(&glyph, |x, y, d| {
                let (col, row) = ((x - left) as usize, (y - top) as usize);
                let row = if flags & TOP_DOWN != 0 { row } else { h - 1 - row };
                let byte = u32::from(data[row * stride + col * bits / 8]);
                let cover = match bits {
                    1 => (byte >> (7 - col % 8) & 1) * 255,
                    4 => (byte >> (4 * (1 - col % 2)) & 15) * 17,
                    _ => byte,
                };
                match cover {
                    0 => None,
                    255 => Some(ink_rop.mix(ink.at(x, y), d)),
                    c => Some(blend(ink.at(x, y), d, c, c)),
                }
            });
        }
        Ok(())
    }

    /// Lines one pixel wide, without the pixel they end in. Curves go straight between their points, and
    /// dashes are drawn whole: only old Windows drivers send them.
    fn stroke(&mut self, base: &Base, f: &mut Fields) -> Result<()> {
        const BEGIN: u8 = 1;
        const CLOSE: u8 = 8;
        const DASHES: u8 = 8;
        let path = f.u32()?;
        if f.u8()? & DASHES != 0 {
            f.take(5)?;
        }
        let brush = self.brush(f)?;
        let rop = Rop::brush(f.u16()?);
        let Some(mut p) = f.follow(path)? else { return Ok(()) };
        let mut lines: Vec<[(i32, i32); 2]> = Vec::new();
        let (mut first, mut last) = ((0, 0), None);
        for _ in 0..p.u32()? {
            let (flags, n) = (p.u8()?, p.u32()?);
            if flags & BEGIN != 0 {
                last = None;
            }
            for _ in 0..n {
                // In sixteenths of a pixel.
                let to = (p.i32()? >> 4, p.i32()? >> 4);
                match last {
                    Some(from) => lines.push([from, to]),
                    None => first = to,
                }
                last = Some(to);
            }
            if let Some(from) = last.filter(|_| flags & CLOSE != 0) {
                lines.push([from, first]);
            }
        }
        let mut left = MAX_WORK;
        for [(mut x, mut y), (x1, y1)] in lines {
            // Too far for a line that is walked point by point.
            let far = |a: i32| a.unsigned_abs() > 1 << 16;
            if [x, y, x1, y1].into_iter().any(far) {
                continue;
            }
            let (dx, dy) = ((x1 - x).abs(), -(y1 - y).abs());
            let mut err = dx + dy;
            while (x, y) != (x1, y1) {
                left = left
                    .checked_sub(base.parts.len() + 1)
                    .ok_or_else(|| anyhow!("SPICE: drawing with too many lines"))?;
                let dot = Rect {
                    left: x,
                    top: y,
                    right: x + 1,
                    bottom: y + 1,
                };
                if let Some(r) = base.parts.iter().map(|p| p.and(&dot)).find(|r| !r.is_empty()) {
                    let dot = Base {
                        surface: base.surface,
                        area: base.area,
                        parts: vec![r],
                    };
                    self.paint(&dot, |x, y, d| Some(rop.mix(brush.at(x, y), d)));
                }
                let twice = 2 * err;
                if twice >= dy {
                    err += dy;
                    x += (x1 - x).signum();
                }
                if twice <= dx {
                    err += dx;
                    y += (y1 - y).signum();
                }
            }
        }
        Ok(())
    }

    // ---- video ----------------------------------------------------------------------

    fn stream(&mut self, f: &mut Fields) -> Result<()> {
        let (surface, id, flags, codec, _time) = (f.u32()?, f.u32()?, f.u8()?, f.u8()?, f.u64()?);
        let (w, h, _src_w, _src_h) = (f.u32()?, f.u32()?, f.u32()?, f.u32()?);
        let (area, clip) = (Rect::read(f)?, Clip::read(f)?);
        check_size(w, h)?;
        const MJPEG: u8 = 1;
        if codec != MJPEG || self.streams.len() >= MAX_STREAMS {
            bail!("SPICE: video of kind {codec}");
        }
        let stream = Stream {
            surface,
            w,
            h,
            area,
            clip,
            top_down: flags & 1 != 0,
        };
        self.streams.insert(id, stream);
        Ok(())
    }

    fn frame(&mut self, f: &mut Fields, sized: bool) -> Result<()> {
        let (id, _time) = (f.u32()?, f.u32()?);
        let Some(s) = self.streams.get(&id) else { return Ok(()) };
        let (mut w, mut h, mut area) = (s.w, s.h, s.area);
        if sized {
            (w, h, area) = (f.u32()?, f.u32()?, Rect::read(f)?);
        }
        let n = f.u32()? as usize;
        let Some(on) = self.surfaces.get(&s.surface) else {
            return Ok(());
        };
        let inside = area.and(&Rect::of_size(on.w, on.h));
        if inside.is_empty() {
            return Ok(());
        }
        let base = Base {
            surface: s.surface,
            area,
            parts: s.clip.parts(&inside)?,
        };
        let top_down = s.top_down;
        // A frame that can't be read is one less: another follows.
        let Ok(mut pic) = picture::jpeg(f.take(n)?, w, h) else {
            return Ok(());
        };
        if !top_down {
            pic.flip();
        }
        let src = Source {
            part: Rect::of_size(pic.w, pic.h),
            pic: Arc::new(pic),
        };
        self.put(&base, &src, Rop::image(Rop::PUT), &NO_MASK);
        Ok(())
    }
}

const NO_MASK: Mask = Mask {
    bits: None,
    x: 0,
    y: 0,
    invert: false,
};

/// `src` times `of` plus `dest` times what `cover` leaves, both of 255.
fn blend(src: u32, dest: u32, of: u32, cover: u32) -> u32 {
    let c = |shift: u32| {
        let (s, d) = (src >> shift & 255, dest >> shift & 255);
        ((s * of + d * (255 - cover) + 127) / 255).min(255) << shift
    };
    c(16) | c(8) | c(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A message being written.
    #[derive(Clone, Default)]
    struct M(Vec<u8>);

    impl M {
        fn u8(mut self, v: u8) -> M {
            self.0.push(v);
            self
        }
        fn u16(mut self, v: u16) -> M {
            self.0.extend(v.to_le_bytes());
            self
        }
        fn u32s(mut self, v: &[u32]) -> M {
            self.0.extend(v.iter().flat_map(|v| v.to_le_bytes()));
            self
        }
        fn rect(self, [left, top, right, bottom]: [i32; 4]) -> M {
            self.u32s(&[top, left, bottom, right].map(|v| v as u32))
        }
        /// Surface 0, an area and no clip.
        fn on(area: [i32; 4]) -> M {
            M::default().u32s(&[0]).rect(area).u8(0)
        }
        fn no_mask(self) -> M {
            self.u8(0).u32s(&[0, 0, 0])
        }
        fn solid(self, color: u32) -> M {
            self.u8(1).u32s(&[color])
        }
        /// `tail` at the end, where the pointer written by `f` goes.
        fn pointing(f: impl Fn(u32) -> M, tail: M) -> M {
            let at = f(0).0.len() as u32;
            let mut m = f(at);
            m.0.extend(tail.0);
            m
        }
    }

    /// An image of `w` pixels per row, as raw 32-bit pixels.
    fn image(id: u32, flags: u8, w: usize, px: &[u32]) -> M {
        let (w, h) = (w as u32, (px.len() / w) as u32);
        // Its rows from the top down, and no palette.
        M::default()
            .u32s(&[id, 0])
            .u8(0)
            .u8(flags)
            .u32s(&[w, h])
            .u8(8)
            .u8(4)
            .u32s(&[w, h, w * 4, 0])
            .u32s(px)
    }

    fn cached(id: u32) -> M {
        M::default().u32s(&[id, 0]).u8(103).u8(0).u32s(&[2, 1])
    }

    fn copy(area: [i32; 4], part: [i32; 4], rop: u16, image: M) -> M {
        M::pointing(|at| M::on(area).u32s(&[at]).rect(part).u16(rop).u8(0).no_mask(), image)
    }

    /// A screen of `w`×`h`, black, with its first damage taken.
    fn screen(w: u32, h: u32) -> Canvas {
        let mut c = Canvas::default();
        assert_eq!(c.size(), None);
        c.go(msg::SURFACE_CREATE, M::default().u32s(&[0, w, h, 32, 1]));
        assert_eq!(c.take_damage(), Rect::of_size(w as usize, h as usize));
        c
    }

    impl Canvas {
        fn go(&mut self, kind: u16, m: M) {
            assert!(self.handle(kind, &m.0).unwrap(), "{kind} isn't known");
        }
        fn fails(&mut self, kind: u16, m: M) {
            assert!(self.handle(kind, &m.0).is_err());
        }
        fn px(&self) -> Vec<u32> {
            let (w, h) = self.size().unwrap();
            (0..h).flat_map(|y| self.row(y, 0, w).to_vec()).collect()
        }
        fn fill(&mut self, area: [i32; 4], color: u32) {
            self.go(msg::DRAW_FILL, M::on(area).solid(color).u16(Rop::PUT).no_mask());
        }
    }

    #[test]
    fn fills_within_the_clip_and_the_screen() {
        let mut c = screen(4, 2);
        c.fill([2, 1, 9, 9], 7);
        assert_eq!(c.px(), [0, 0, 0, 0, 0, 0, 7, 7]);
        let damage = c.take_damage();
        assert_eq!((damage.left, damage.top, damage.right, damage.bottom), (2, 1, 4, 2));
        assert!(c.take_damage().is_empty());
        // Two rectangles, one of them partly outside the area.
        let clipped = M::default()
            .u32s(&[0])
            .rect([0, 0, 4, 1])
            .u8(1)
            .u32s(&[2])
            .rect([0, 0, 1, 1])
            .rect([3, 0, 4, 2]);
        c.go(msg::DRAW_FILL, clipped.solid(5).u16(Rop::PUT).no_mask());
        assert_eq!(c.px(), [5, 0, 0, 5, 0, 0, 7, 7]);
        c.go(msg::DRAW_FILL, M::on([3, 1, 4, 2]).solid(2).u16(Rop::XOR).no_mask());
        c.go(msg::DRAW_INVERS, M::on([0, 1, 1, 2]).no_mask());
        c.go(msg::DRAW_WHITENESS, M::on([1, 1, 2, 2]).no_mask());
        c.go(msg::DRAW_BLACKNESS, M::on([0, 0, 1, 1]).no_mask());
        assert_eq!(c.px(), [0, 0, 0, 5, !0, !0, 7, 5]);
    }

    #[test]
    fn copies_images_and_keeps_those_it_is_told_to() {
        let mut c = screen(4, 1);
        c.go(
            msg::DRAW_COPY,
            copy([0, 0, 2, 1], [1, 0, 3, 1], Rop::PUT, image(5, 1, 3, &[1, 2, 3])),
        );
        assert_eq!(c.px(), [2, 3, 0, 0]);
        // Out of the cache, and stretched.
        c.go(msg::DRAW_COPY, copy([2, 0, 3, 1], [0, 0, 1, 1], Rop::PUT, cached(5)));
        assert_eq!(c.px(), [2, 3, 1, 0]);
        c.go(msg::DRAW_COPY, copy([0, 0, 4, 1], [0, 0, 2, 1], Rop::PUT, cached(5)));
        assert_eq!(c.px(), [1, 1, 2, 2]);
        c.go(
            msg::DRAW_COPY,
            copy([0, 0, 1, 1], [0, 0, 1, 1], Rop::PUT | Rop::INVERT_IMAGE, cached(5)),
        );
        assert_eq!(c.px()[0], !1);
        c.go(msg::INVAL_LIST, M::default().u16(1).u8(1).u32s(&[5, 0]));
        assert_eq!(c.cached, 0);
        c.fails(msg::DRAW_COPY, copy([0, 0, 1, 1], [0, 0, 1, 1], Rop::PUT, cached(5)));
        // What was painted off the screen comes from its surface.
        c.go(msg::SURFACE_CREATE, M::default().u32s(&[8, 2, 1, 32, 0]));
        assert_eq!(c.size(), Some((4, 1)));
        c.go(
            msg::DRAW_FILL,
            M::default()
                .u32s(&[8])
                .rect([1, 0, 2, 1])
                .u8(0)
                .solid(9)
                .u16(Rop::PUT)
                .no_mask(),
        );
        let surface = M::default().u32s(&[1, 0]).u8(104).u8(0).u32s(&[2, 1, 8]);
        c.go(
            msg::DRAW_COPY,
            copy([2, 0, 4, 1], [0, 0, 2, 1], Rop::PUT, surface.clone()),
        );
        assert_eq!(c.px()[2..], [0, 9]);
        c.go(msg::SURFACE_DESTROY, M::default().u32s(&[8]));
        c.fails(msg::DRAW_COPY, copy([2, 0, 4, 1], [0, 0, 2, 1], Rop::PUT, surface));
    }

    /// Scrolling, both ways: source and destination overlap.
    #[test]
    fn moves_parts_of_the_screen() {
        let mut c = screen(1, 4);
        for y in 0..4 {
            c.fill([0, y, 1, y + 1], y as u32 + 1);
        }
        c.go(msg::COPY_BITS, M::on([0, 0, 1, 3]).u32s(&[0, 1]));
        assert_eq!(c.px(), [2, 3, 4, 4]);
        c.go(msg::COPY_BITS, M::on([0, 1, 1, 4]).u32s(&[0, 0]));
        assert_eq!(c.px(), [2, 2, 3, 4]);
        // From outside the screen there is nothing to bring.
        c.go(msg::COPY_BITS, M::on([0, 0, 1, 4]).u32s(&[0, 2]));
        assert_eq!(c.px(), [3, 4, 3, 4]);
    }

    #[test]
    fn mixes_colors_images_and_masks() {
        // The usual codes: the image, the brush, both, what was there.
        for (code, want) in [(0xcc, 0b1100), (0xf0, 0b1010), (0x5a, 0b1010 ^ 0b0110), (0xaa, 0b0110)] {
            assert_eq!(rop3(code, 0b1010, 0b1100, 0b0110) & 15, want, "{code:x}");
        }
        assert_eq!(blend(0x80_00ff, 0x40_4040, 255, 255), 0x80_00ff);
        assert_eq!(blend(0x10_0000, 0x40_4040, 255, 0), 0x50_4040);

        let mut c = screen(3, 1);
        let white = [0xff_ffff; 3];
        c.go(
            msg::DRAW_COPY,
            copy([0, 0, 3, 1], [0, 0, 3, 1], Rop::PUT, image(1, 0, 3, &white)),
        );
        let transparent = |at| M::on([0, 0, 3, 1]).u32s(&[at]).rect([0, 0, 3, 1]).u32s(&[0, 7]);
        c.go(
            msg::DRAW_TRANSPARENT,
            M::pointing(transparent, image(1, 0, 3, &[7, 8, 7])),
        );
        assert_eq!(c.px(), [0xff_ffff, 8, 0xff_ffff]);
        // Half of black over it.
        let half = |at| M::on([0, 0, 1, 1]).u8(0).u8(128).u32s(&[at]).rect([0, 0, 1, 1]);
        c.go(msg::DRAW_ALPHA_BLEND, M::pointing(half, image(1, 0, 1, &[0])));
        assert_eq!(c.px()[0], 0x7f_7f7f);
        // A mask of one bit per pixel: the middle one.
        let masked = |at| M::on([0, 0, 3, 1]).solid(3).u16(Rop::PUT).u8(0).u32s(&[0, 0, at]);
        let mut bits = M::default().u32s(&[2, 0]).u8(0).u8(0).u32s(&[3, 1]);
        bits = bits.u8(2).u8(4).u32s(&[3, 1, 1, 0]).u8(0b0100_0000);
        c.go(msg::DRAW_FILL, M::pointing(masked, bits));
        assert_eq!(c.px(), [0x7f_7f7f, 3, 0xff_ffff]);
    }

    /// The brush over the image, turned around or not.
    #[test]
    fn mixes_a_brush_with_an_image() {
        let mut c = screen(1, 1);
        for (rop, want) in [
            (Rop::AND, 0b0110 & 0b0011),
            (Rop::AND | Rop::INVERT_IMAGE, 0b0110 & !0b0011),
            (Rop::AND | Rop::INVERT_BRUSH, !0b0110 & 0b0011),
        ] {
            let opaque = |at| {
                let m = M::on([0, 0, 1, 1]).u32s(&[at]).rect([0, 0, 1, 1]);
                m.solid(0b0110).u16(rop).u8(0).no_mask()
            };
            c.go(msg::DRAW_OPAQUE, M::pointing(opaque, image(1, 0, 1, &[0b0011])));
            assert_eq!(c.px(), [want], "{rop}");
        }
    }

    /// What was put together in a surface of its own keeps its opacity.
    #[test]
    fn blends_surfaces_with_opacity() {
        let mut c = screen(2, 1);
        c.fill([0, 0, 2, 1], 0x10_1010);
        c.go(msg::SURFACE_CREATE, M::default().u32s(&[8, 2, 1, 96, 0]));
        let there = |at| {
            let m = M::default().u32s(&[8]).rect([0, 0, 1, 1]).u8(0).u32s(&[at]);
            m.rect([0, 0, 1, 1]).u16(Rop::PUT).u8(0).no_mask()
        };
        // The second flag: its pixels are opaque.
        c.go(msg::DRAW_COPY, M::pointing(there, image(1, 2, 1, &[0x40_5060])));
        let surface = M::default().u32s(&[1, 0]).u8(104).u8(0).u32s(&[2, 1, 8]);
        let blend = |flags| {
            move |at| {
                let m = M::on([0, 0, 2, 1]).u8(flags).u8(255);
                m.u32s(&[at]).rect([0, 0, 2, 1])
            }
        };
        c.go(msg::DRAW_ALPHA_BLEND, M::pointing(blend(2), surface.clone()));
        assert_eq!(c.px(), [0x40_5060, 0x10_1010]);
        c.go(msg::DRAW_ALPHA_BLEND, M::pointing(blend(0), surface));
        assert_eq!(c.px(), [0x40_5060, 0]);
        // Something on a clear surface is as opaque there as it was.
        let on = |flags: u8| {
            move |at| {
                let m = M::default().u32s(&[8]).rect([1, 0, 2, 1]).u8(0).u8(flags).u8(255);
                m.u32s(&[at]).rect([0, 0, 1, 1])
            }
        };
        for (flags, want) in [(0, 0x40_2010), (1, 0xff40_2010)] {
            c.go(
                msg::DRAW_ALPHA_BLEND,
                M::pointing(on(flags), image(2, 2, 1, &[0x40_2010])),
            );
            assert_eq!(c.surfaces[&8].px[1], want);
        }
    }

    /// Colors come as the surface has them.
    #[test]
    fn surfaces_with_16_bits() {
        let mut c = Canvas::default();
        c.go(msg::SURFACE_CREATE, M::default().u32s(&[0, 2, 1, 16, 1]));
        c.fill([0, 0, 2, 1], 0x7fff);
        assert_eq!(c.px(), [0xff_ffff; 2]);
        // An index per pixel, and its palette after them.
        let paletted = |at: u32| {
            let head = M::default().u32s(&[1, 0]).u8(0).u8(0).u32s(&[2, 1]);
            let m = head.u8(5).u8(4).u32s(&[2, 1, 2, at]);
            m.u8(0).u8(1).u32s(&[7, 0]).u16(2).u32s(&[0x7c00, 0x001f])
        };
        let image = copy([0, 0, 2, 1], [0, 0, 2, 1], Rop::PUT, M::default()).0.len() as u32;
        let palette = image + paletted(0).0.len() as u32 - 18;
        c.go(
            msg::DRAW_COPY,
            copy([0, 0, 2, 1], [0, 0, 2, 1], Rop::PUT, paletted(palette)),
        );
        assert_eq!(c.px(), [0xff_0000, 0x00_00ff]);
    }

    #[test]
    fn writes_text_and_lines() {
        let mut c = screen(3, 2);
        // A glyph of 2×2 with 8 bits of cover, from the bottom up, at (1, 0).
        let text = |at| {
            let m = M::on([0, 0, 3, 2]).u32s(&[at]).rect([0, 0, 0, 0]);
            m.solid(0xff_ffff).solid(0).u16(Rop::PUT).u16(Rop::PUT)
        };
        let glyph = |m: M, x: u32| m.u32s(&[x, 2, 0, -2i32 as u32]).u16(2).u16(2).u32s(&[0x00ff_ff00]);
        c.go(msg::DRAW_TEXT, M::pointing(text, glyph(M::default().u16(1).u8(4), 1)));
        assert_eq!(c.px(), [0, 0xff_ffff, 0, 0, 0, 0xff_ffff]);
        // Another after it, one pixel to the left.
        let two = glyph(glyph(M::default().u16(2).u8(4), 1), 0);
        c.go(msg::DRAW_TEXT, M::pointing(text, two));
        assert_eq!(c.px(), [0xff_ffff, 0xff_ffff, 0, 0, 0xff_ffff, 0xff_ffff]);

        let line = |at| M::on([0, 0, 3, 2]).u32s(&[at]).u8(0).solid(4).u16(Rop::PUT).u16(0);
        let path = M::default().u32s(&[1]).u8(1).u32s(&[2, 0, 0, 2 << 4, 0]);
        // It leaves out where it ends.
        c.go(msg::DRAW_STROKE, M::pointing(line, path));
        assert_eq!(c.px()[..3], [4, 4, 0]);
    }

    #[test]
    fn plays_video() {
        let mut jpeg = Vec::new();
        let red = image::RgbImage::from_pixel(8, 8, image::Rgb([255, 0, 0]));
        image::codecs::jpeg::JpegEncoder::new(&mut jpeg)
            .encode_image(&red)
            .unwrap();
        let mut c = screen(16, 8);
        // Twice as wide on the screen as it comes.
        let create = |codec| {
            let m = M::default().u32s(&[0, 1]).u8(1).u8(codec).u32s(&[0, 0, 8, 8, 8, 8]);
            m.rect([0, 0, 16, 8]).u8(0)
        };
        let frame = |data: &[u8]| {
            let mut m = M::default().u32s(&[1, 0, data.len() as u32]);
            m.0.extend(data);
            m
        };
        c.fails(msg::STREAM_CREATE, create(2));
        c.go(msg::STREAM_CREATE, create(1));
        c.go(msg::STREAM_DATA, frame(&jpeg));
        assert!(c.px().iter().all(|p| p >> 16 > 0xf0 && p & 0xffff < 0x1010));
        assert_eq!(c.take_damage(), Rect::of_size(16, 8));
        // A broken frame is skipped, and so is one of a video that ended.
        c.go(msg::STREAM_DATA, frame(&jpeg[..40]));
        c.go(msg::STREAM_DESTROY, M::default().u32s(&[1]));
        c.go(msg::STREAM_DATA, frame(&jpeg));
        assert!(c.take_damage().is_empty());
    }

    /// Whatever the server sends, nothing is read or written out of place.
    #[test]
    fn broken_messages_are_errors() {
        let mut c = screen(4, 4);
        c.fails(msg::SURFACE_CREATE, M::default().u32s(&[1, 60_000, 60_000, 32, 0]));
        c.fails(
            msg::DRAW_FILL,
            M::default().u32s(&[3]).rect([0, 0, 1, 1]).u8(0).solid(1),
        );
        c.fails(msg::DRAW_FILL, M::on([i32::MIN, 0, i32::MAX, 1]).solid(1));
        // The whole screen, over and over; and a line that never ends.
        let clipped = |n: u32| {
            let m = M::default().u32s(&[0]).rect([0, 0, 4, 4]).u8(1).u32s(&[n]);
            let m = (0..n).fold(m, |m, _| m.rect([0, 0, 4, 4]));
            m.solid(1).u16(Rop::PUT).no_mask()
        };
        c.go(msg::DRAW_FILL, clipped(256));
        c.fails(msg::DRAW_FILL, clipped(257));
        // Surfaces and images of no size, without end.
        c.fails(msg::SURFACE_CREATE, M::default().u32s(&[9, 0, 0, 32, 0]));
        let line = |at| M::on([0, 0, 1, 1]).u32s(&[at]).u8(0).solid(4).u16(Rop::PUT).u16(0);
        let points = (0..5000).flat_map(|i| [i % 2 * (60_000 << 4), 0]).collect::<Vec<u32>>();
        let path = M::default().u32s(&[1]).u8(1).u32s(&[5000]).u32s(&points);
        c.fails(msg::DRAW_STROKE, M::pointing(line, path));
        c.fails(msg::DRAW_COPY, copy([0, 0, 1, 1], [0, 0, 1, 1], Rop::PUT, M::default()));
        let good = [
            (
                msg::DRAW_COPY,
                copy([0, 0, 2, 1], [0, 0, 2, 1], Rop::PUT, image(1, 1, 2, &[1, 2])),
            ),
            (msg::DRAW_FILL, M::on([0, 0, 2, 2]).solid(1).u16(Rop::PUT).no_mask()),
            (msg::COPY_BITS, M::on([0, 0, 2, 2]).u32s(&[1, 1])),
        ];
        let mut seed = 0x2545_f491_4f6c_dd1du64;
        for (kind, m) in &good {
            for n in 0..m.0.len() {
                assert!(c.handle(*kind, &m.0[..n]).is_err(), "{kind} cut at {n}");
            }
            // The orders read alike: each one is tried as all of them.
            for kind in msg::COPY_BITS..=msg::STREAM_DATA_SIZED {
                for _ in 0..300 {
                    let mut m = m.0.clone();
                    for _ in 0..3 {
                        seed ^= seed << 13;
                        seed ^= seed >> 7;
                        seed ^= seed << 17;
                        let at = (seed >> 8) as usize % m.len();
                        m[at] = seed as u8;
                    }
                    // Not a surface as big as memory, that fast.
                    if kind != msg::SURFACE_CREATE && kind != msg::SURFACE_DESTROY {
                        let _ = c.handle(kind, &m);
                    }
                }
            }
        }
        assert_eq!(c.size(), Some((4, 4)));
    }
}
