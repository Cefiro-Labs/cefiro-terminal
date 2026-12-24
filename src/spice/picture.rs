//! The images of a SPICE display, decoded to pixels: raw bitmaps with or
//! without palette, SPICE's own LZ and JPEG, with or without opacity. With
//! QUIC (`quic.rs`), those are all a server sends for the compression it is
//! asked for (see `display.rs`); GLZ and LZ4 are not read.
//!
//! What a server says of an image is checked before memory is set aside for
//! it, and data that ends early is an error.

use anyhow::{Result, anyhow, bail};

use super::link::Fields;

/// Pixels from the top down, each `0xAARRGGBB`: in memory BGRA, as the screen.
#[derive(Debug, Default, Clone, PartialEq)]
pub struct Picture {
    pub w: usize,
    pub h: usize,
    pub px: Vec<u32>,
    /// The top byte of each pixel is its opacity, not padding.
    pub alpha: bool,
}

impl Picture {
    pub fn at(&self, x: i32, y: i32) -> Option<u32> {
        let (x, y) = (usize::try_from(x).ok()?, usize::try_from(y).ok()?);
        (x < self.w && y < self.h).then(|| self.px[y * self.w + x])
    }

    pub(super) fn flip(&mut self) {
        for y in 0..self.h / 2 {
            let (a, b) = self.px.split_at_mut((self.h - 1 - y) * self.w);
            a[y * self.w..][..self.w].swap_with_slice(&mut b[..self.w]);
        }
    }
}

pub fn check_size(w: u32, h: u32) -> Result<(usize, usize)> {
    if !crate::remote::screen_fits(w, h) {
        return Err(crate::remote::too_large(w, h));
    }
    Ok((w as usize, h as usize))
}

/// Colors of 5 bits, each in its byte, spread so that white stays white.
pub(super) fn spread_555(v: u32) -> u32 {
    v << 3 | v >> 2 & 0x07_0707
}

pub(super) fn from_555(v: u16) -> u32 {
    let v = u32::from(v);
    spread_555((v & 31 << 10) << 6 | (v & 31 << 5) << 3 | v & 31)
}

/// How a raw bitmap keeps its pixels.
mod format {
    pub const BIT1_LE: u8 = 1;
    pub const BIT1_BE: u8 = 2;
    pub const BIT4_LE: u8 = 3;
    pub const BIT4_BE: u8 = 4;
    pub const BIT8: u8 = 5;
    pub const RGB555: u8 = 6;
    pub const RGB24: u8 = 7;
    pub const RGB32: u8 = 8;
    pub const RGBA: u8 = 9;
    pub const ALPHA8: u8 = 10;
}

/// `count` pixels of `bits` bits each, packed in `row`, as indexes. The
/// first one is in the high bits, or (`low_first`) in the low ones.
fn indexes(row: &[u8], bits: usize, low_first: bool, count: usize) -> impl Iterator<Item = usize> {
    let per_byte = 8 / bits;
    (0..count).map(move |i| {
        let slot = i % per_byte;
        let slot = if low_first { slot } else { per_byte - 1 - slot };
        usize::from(row[i / per_byte] >> (slot * bits)) & ((1 << bits) - 1)
    })
}

/// The colors of a palette in a message: its id and entries.
pub fn read_palette(mut f: Fields) -> Result<(u64, Vec<u32>)> {
    let id = f.u64()?;
    let n = f.u16()?;
    Ok((id, (0..n).map(|_| f.u32()).collect::<Result<_>>()?))
}

/// The color of index `i`; without a palette, black and white (masks).
fn color(palette: Option<&[u32]>, i: usize) -> u32 {
    match palette {
        Some(p) => p.get(i).copied().unwrap_or(0) & 0xff_ffff,
        None if i == 0 => 0,
        None => 0xff_ffff,
    }
}

/// A raw bitmap: `h` rows of `stride` bytes.
pub fn bitmap(
    kind: u8,
    w: u32,
    h: u32,
    stride: u32,
    top_down: bool,
    palette: Option<&[u32]>,
    data: &[u8],
) -> Result<Picture> {
    let (w, h) = check_size(w, h)?;
    let stride = stride as usize;
    let bits = match kind {
        format::BIT1_LE | format::BIT1_BE => 1,
        format::BIT4_LE | format::BIT4_BE => 4,
        format::BIT8 | format::ALPHA8 => 8,
        format::RGB555 => 16,
        format::RGB24 => 24,
        format::RGB32 | format::RGBA => 32,
        k => bail!("SPICE: bitmap format {k}"),
    };
    let row_bytes = (w * bits).div_ceil(8);
    if stride < row_bytes || stride.checked_mul(h).is_none_or(|n| n > data.len()) {
        bail!("SPICE: short bitmap");
    }
    let mut px = Vec::with_capacity(w * h);
    for row in data.chunks_exact(stride.max(1)).take(h) {
        let row = &row[..row_bytes];
        match kind {
            format::RGB32 | format::RGBA => {
                px.extend(row.as_chunks::<4>().0.iter().map(|p| u32::from_le_bytes(*p)));
            }
            format::RGB24 => px.extend(
                row.as_chunks::<3>()
                    .0
                    .iter()
                    .map(|p| u32::from_le_bytes([p[0], p[1], p[2], 0])),
            ),
            format::RGB555 => px.extend(row.as_chunks::<2>().0.iter().map(|p| from_555(u16::from_le_bytes(*p)))),
            format::ALPHA8 => px.extend(row.iter().map(|&a| u32::from(a) << 24)),
            _ => px.extend(
                indexes(row, bits, matches!(kind, format::BIT1_LE | format::BIT4_LE), w).map(|i| color(palette, i)),
            ),
        }
    }
    px.resize(w * h, 0);
    let mut p = Picture {
        w,
        h,
        px,
        alpha: matches!(kind, format::RGBA | format::ALPHA8),
    };
    if !top_down {
        p.flip();
    }
    Ok(p)
}

// ---- LZ ----------------------------------------------------------------------------

/// Undo SPICE's LZ, a FastLZ that counts in pixels: `n` units, each read
/// from the data by `literal`, with matches of at least `min` units. Returns
/// the bytes read.
fn unlz<T: Copy>(
    data: &[u8],
    out: &mut Vec<T>,
    n: usize,
    min: usize,
    mut literal: impl FnMut(&mut std::slice::Iter<u8>) -> Option<T>,
) -> Result<usize> {
    let short = || anyhow!("SPICE: short LZ image");
    let mut it = data.iter();
    let end = out.len() + n;
    let start = out.len();
    while out.len() < end {
        let ctrl = usize::from(*it.next().ok_or_else(short)?);
        if ctrl < 32 {
            for _ in 0..=ctrl {
                out.push(literal(&mut it).ok_or_else(short)?);
            }
            continue;
        }
        let mut byte = || it.next().map(|&b| usize::from(b)).ok_or_else(short);
        let mut len = (ctrl >> 5) - 1;
        let mut back = (ctrl & 31) << 8;
        if len == 6 {
            loop {
                let more = byte()?;
                len += more;
                // Also bounds a length that never ends.
                if more != 255 || len > n {
                    break;
                }
            }
        }
        let low = byte()?;
        back += low;
        if low == 255 && back == (31 << 8) + 255 {
            back = (byte()? << 8) + byte()? + 8191;
        }
        let len = (len + min).min(end - out.len());
        let from = out.len().checked_sub(back + 1).filter(|&f| f >= start);
        let from = from.ok_or_else(|| anyhow!("SPICE: LZ image that points before its start"))?;
        // It may copy what it is writing.
        for i in from..from + len {
            out.push(out[i]);
        }
    }
    if out.len() > end {
        bail!("SPICE: LZ image longer than announced");
    }
    Ok(data.len() - it.len())
}

/// An LZ image, with its own header.
pub fn lz(data: &[u8], palette: Option<&[u32]>) -> Result<Picture> {
    let word = |i: usize| -> Result<u32> {
        let b = data
            .get(i * 4..i * 4 + 4)
            .ok_or_else(|| anyhow!("SPICE: short LZ image"))?;
        Ok(u32::from_be_bytes(b.try_into()?))
    };
    if data.get(..4) != Some(b"  ZL") {
        bail!("SPICE: not an LZ image");
    }
    let (kind, stride, top_down) = (word(2)?, word(5)? as usize, word(6)? != 0);
    let (w, h) = check_size(word(3)?, word(4)?)?;
    let body = data.get(28..).unwrap_or_default();
    /// The kinds of LZ image.
    const PLT1_LE: u32 = 1;
    const PLT1_BE: u32 = 2;
    const PLT4_LE: u32 = 3;
    const PLT4_BE: u32 = 4;
    const PLT8: u32 = 5;
    const RGB16: u32 = 6;
    const RGB24: u32 = 7;
    const RGB32: u32 = 8;
    const RGBA: u32 = 9;
    /// The opacity of pixels of 32 bits, and one that is stored alone.
    const XXXA: u32 = 10;
    const A8: u32 = 11;
    // Units (pixels, or bytes of indexes) in a row, padding included.
    let bytes = match kind {
        PLT1_LE..=PLT8 | A8 => 1,
        RGB16 => 2,
        RGB24 => 3,
        RGB32 | RGBA | XXXA => 4,
        k => bail!("SPICE: LZ image of kind {k}"),
    };
    let row = stride / bytes;
    let bits = match kind {
        PLT1_LE | PLT1_BE => 1,
        PLT4_LE | PLT4_BE => 4,
        _ => 8,
    };
    let needed = if bytes == 1 { (w * bits).div_ceil(8) } else { w };
    // A row is padded to a few bytes, not to another image.
    if row < needed || row > needed + 64 {
        bail!("SPICE: LZ image with rows of {stride} bytes for {w} pixels");
    }
    let n = row * h;
    let mut px = Vec::with_capacity(w * h);
    if bytes == 1 || kind == XXXA {
        let mut units = Vec::with_capacity(n);
        unlz(body, &mut units, n, 3, |it| it.next().copied())?;
        for r in units.chunks_exact(row.max(1)) {
            if matches!(kind, A8 | XXXA) {
                px.extend(r[..w].iter().map(|&a| u32::from(a) << 24));
            } else {
                let low_first = matches!(kind, PLT1_LE | PLT4_LE);
                px.extend(indexes(r, bits, low_first, w).map(|i| color(palette, i)));
            }
        }
    } else {
        let mut all: Vec<u32> = Vec::with_capacity(n);
        let used = if kind == RGB16 {
            unlz(body, &mut all, n, 2, |it| {
                Some(from_555(u16::from_be_bytes([*it.next()?, *it.next()?])))
            })?
        } else {
            unlz(body, &mut all, n, 1, |it| {
                Some(u32::from_le_bytes([*it.next()?, *it.next()?, *it.next()?, 0]))
            })?
        };
        if kind == RGBA {
            // The opacity comes apart, after the colors.
            let mut alpha: Vec<u8> = Vec::with_capacity(n);
            unlz(&body[used..], &mut alpha, n, 3, |it| it.next().copied())?;
            for (p, a) in all.iter_mut().zip(alpha) {
                *p |= u32::from(a) << 24;
            }
        }
        if row == w {
            px = all;
        } else {
            for r in all.chunks_exact(row.max(1)) {
                px.extend_from_slice(&r[..w]);
            }
        }
    }
    px.resize(w * h, 0);
    let mut p = Picture {
        w,
        h,
        px,
        alpha: matches!(kind, RGBA | XXXA | A8),
    };
    if !top_down {
        p.flip();
    }
    Ok(p)
}

/// A JPEG of `w`×`h`, as in images and video.
pub fn jpeg(data: &[u8], w: u32, h: u32) -> Result<Picture> {
    check_size(w, h)?;
    let mut reader = image::ImageReader::with_format(std::io::Cursor::new(data), image::ImageFormat::Jpeg);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(w);
    limits.max_image_height = Some(h);
    reader.limits(limits);
    let img = reader.decode().map_err(|e| anyhow!("SPICE: JPEG: {e}"))?.to_rgb8();
    let (w, h) = (img.width() as usize, img.height() as usize);
    let px = img.as_raw().as_chunks::<3>().0.iter();
    Ok(Picture {
        w,
        h,
        px: px.map(|p| u32::from_be_bytes([0, p[0], p[1], p[2]])).collect(),
        alpha: false,
    })
}

/// A JPEG and, after its `n` bytes, its opacity as an LZ image.
pub fn jpeg_with_alpha(data: &[u8], n: usize, w: u32, h: u32) -> Result<Picture> {
    let (colors, opacity) = data
        .split_at_checked(n)
        .ok_or_else(|| anyhow!("SPICE: short JPEG image"))?;
    let (mut p, opacity) = (jpeg(colors, w, h)?, lz(opacity, None)?);
    if !opacity.alpha || (p.w, p.h) != (opacity.w, opacity.h) {
        bail!("SPICE: JPEG image with the opacity of another");
    }
    for (p, a) in p.px.iter_mut().zip(&opacity.px) {
        *p |= a & 0xff00_0000;
    }
    p.alpha = true;
    Ok(p)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_bitmaps() {
        // Two rows from the bottom up, with padding.
        let p = bitmap(format::RGB24, 1, 2, 4, false, None, &[1, 2, 3, 0, 4, 5, 6, 0]).unwrap();
        assert_eq!(p.px, [0x060504, 0x030201]);
        let p = bitmap(format::RGB555, 2, 1, 4, true, None, &[0xff, 0x7f, 0x00, 0x7c]).unwrap();
        assert_eq!(p.px, [0xffffff, 0xff0000]);
        let pal = [0x111111, 0x222222, 0x333333];
        let p = bitmap(format::BIT4_BE, 3, 1, 2, true, Some(&pal), &[0x01, 0x20]).unwrap();
        assert_eq!(p.px, pal);
        let p = bitmap(format::BIT4_LE, 3, 1, 2, true, Some(&pal), &[0x10, 0x02]).unwrap();
        assert_eq!(p.px, pal);
        // A mask: no palette.
        let p = bitmap(format::BIT1_BE, 9, 1, 2, true, None, &[0x80, 0x80]).unwrap();
        assert_eq!(
            (p.at(0, 0), p.at(1, 0), p.at(8, 0)),
            (Some(0xffffff), Some(0), Some(0xffffff))
        );
        assert_eq!(p.at(9, 0), None);
        assert!(bitmap(format::RGB32, 2, 2, 8, true, None, &[0; 15]).is_err());
        assert!(bitmap(format::RGB32, 2, 2, 4, true, None, &[0; 64]).is_err());
        assert!(bitmap(format::RGB32, u32::MAX, u32::MAX, u32::MAX, true, None, &[0; 64]).is_err());
        assert!(bitmap(format::RGB32, 0, 0, 0, true, None, &[]).unwrap().px.is_empty());
    }

    fn header(kind: u32, w: u32, h: u32, stride: u32) -> Vec<u8> {
        let mut v = b"  ZL".to_vec();
        for n in [0x10001, kind, w, h, stride, 1] {
            v.extend_from_slice(&u32::to_be_bytes(n));
        }
        v
    }

    #[test]
    fn lz_images() {
        // A literal pixel and a run of 7 more; then their opacity: two
        // literals and a match of 6 at distance 2.
        let mut v = header(9, 4, 2, 16);
        v.extend([0, 0x10, 0x20, 0x30, 7 << 5, 0, 0]);
        v.extend([1, 0xff, 0x80, 4 << 5, 1]);
        let p = lz(&v, None).unwrap();
        assert!(p.alpha);
        let (a, b) = (0xff302010, 0x80302010);
        assert_eq!(p.px, [a, b, a, b, a, b, a, b]);

        // Indexes, in rows padded to 4 bytes.
        let mut v = header(5, 2, 2, 4);
        v.extend([7, 1, 0, 0, 0, 0, 1, 0, 0]);
        assert_eq!(lz(&v, Some(&[5, 6])).unwrap().px, [6, 5, 5, 6]);

        // It ends early, points before the start or has absurd sizes.
        let mut v = header(8, 4, 2, 16);
        v.extend([0, 1, 2, 3]);
        assert!(lz(&v, None).is_err());
        v.extend([2 << 5, 9]);
        assert!(lz(&v, None).is_err());
        assert!(lz(&header(8, 1, 60_000, 4), None).is_err());
        assert!(lz(&header(8, 1, 2, u32::MAX), None).is_err());
        assert!(lz(b"  ZL", None).is_err());
        assert!(lz(b"QUIC", None).is_err());
    }

    #[test]
    fn jpeg_images_with_opacity() {
        let mut v = Vec::new();
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut v, 100)
            .encode(&[200; 4 * 2 * 3], 4, 2, image::ExtendedColorType::Rgb8)
            .unwrap();
        let n = v.len();
        // Its opacity: two literals and a match of the other 6.
        v.extend(header(10, 4, 2, 16));
        v.extend([1, 0xff, 0x80, 4 << 5, 1]);
        let p = jpeg_with_alpha(&v, n, 4, 2).unwrap();
        assert!(p.alpha);
        let (a, b) = (0xffc8c8c8, 0x80c8c8c8);
        assert_eq!(p.px, [a, b, a, b, a, b, a, b]);
        assert!(jpeg_with_alpha(&v, v.len() + 1, 4, 2).is_err());
        assert!(jpeg_with_alpha(&v, n, 3, 2).is_err());
    }

    /// A match longer than the image, and one with a length that never ends.
    #[test]
    fn lz_lengths_stay_within_the_image() {
        let mut v = header(8, 4, 1, 16);
        v.extend([0, 1, 2, 3, 7 << 5]);
        v.extend([255; 64]);
        assert!(lz(&v, None).is_err());
        let mut v = header(8, 4, 1, 16);
        v.extend([0, 1, 2, 3, 7 << 5, 200, 0]);
        assert_eq!(lz(&v, None).unwrap().px, [0x030201; 4]);
    }
}
