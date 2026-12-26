//! QUIC, the lossless compression of SPICE for photographs and for whatever
//! its LZ can't take (nothing to do with the network protocol): each pixel is
//! guessed from the ones to its left and above, and the difference is written
//! with a Golomb-Rice code that adapts to the previous ones, after the SFALIC
//! algorithm; flat areas are written as lengths.
//!
//! Written from a description of the format and tested with images of SPICE's
//! own encoder (`quic/`), without its code, whose license is another.
//!
//! What a server says of an image is checked before memory is set aside for
//! it, and damaged data is an error: it never reads or writes out of place.

use std::sync::LazyLock;

use anyhow::{Result, anyhow, bail};

use super::picture::{Picture, check_size, spread_555};

/// The bits of the data: words of 32, from the highest bit of each.
struct Bits<'a> {
    words: std::slice::Iter<'a, [u8; 4]>,
    /// The next ones, from the highest; zeros after them.
    next: u64,
    have: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Self {
        Bits {
            words: data.as_chunks::<4>().0.iter(),
            next: 0,
            have: 0,
        }
    }

    /// The next 32 bits, with zeros once the data ends.
    fn peek(&mut self) -> u32 {
        if self.have < 32
            && let Some(w) = self.words.next()
        {
            self.next |= u64::from(u32::from_le_bytes(*w)) << (32 - self.have);
            self.have += 32;
        }
        (self.next >> 32) as u32
    }

    /// Leave behind `n` bits (up to 32) already seen; `None` if they weren't there.
    fn skip(&mut self, n: u32) -> Option<()> {
        self.have = self.have.checked_sub(n)?;
        self.next <<= n;
        Some(())
    }

    /// The number in the next `n` bits, up to 32.
    fn number(&mut self, n: u32) -> Option<u32> {
        let v = (u64::from(self.peek()) << n >> 32) as u32;
        self.skip(n)?;
        Some(v)
    }
}

/// The codes for channels of 8 or 5 bits, one per parameter.
struct Codes {
    bits: usize,
    /// The highest value of a channel, and of a symbol.
    top: u32,
    /// Zeros at the front that announce a symbol written whole…
    zeros: [u32; 8],
    /// …the first one written like that, and in how many bits.
    whole: [u32; 8],
    whole_bits: [u32; 8],
    /// The bits each symbol takes with each parameter.
    cost: [[u8; 8]; 256],
}

/// No code is longer.
const LONGEST: u32 = 26;

impl Codes {
    fn new(bits: u32) -> Self {
        let top = (1 << bits) - 1;
        let mut c = Codes {
            bits: bits as usize,
            top,
            zeros: [0; 8],
            whole: [0; 8],
            whole_bits: [0; 8],
            cost: [[0; 8]; 256],
        };
        for k in 0..bits {
            let zeros = (LONGEST - bits).min((1 << (bits - k)) - 1);
            let whole = zeros << k;
            let whole_bits = (top - whole + 1).next_power_of_two().ilog2();
            let i = k as usize;
            (c.zeros[i], c.whole[i], c.whole_bits[i]) = (zeros, whole, whole_bits);
            for v in 0..=top {
                let cost = if v < whole {
                    (v >> k) + 1 + k
                } else {
                    zeros + whole_bits
                };
                c.cost[v as usize][i] = cost as u8;
            }
        }
        c
    }

    /// The next symbol, written with parameter `k`.
    fn symbol(&self, bits: &mut Bits, k: usize) -> Option<u32> {
        let next = bits.peek();
        let zeros = next.leading_zeros();
        let after = |skip: u32, n: u32| (u64::from(next << skip) << n >> 32) as u32;
        if zeros < self.zeros[k] {
            let k = k as u32;
            bits.skip(zeros + 1 + k)?;
            return Some(zeros << k | after(zeros + 1, k));
        }
        let (skip, n) = (self.zeros[k], self.whole_bits[k]);
        bits.skip(skip + n)?;
        Some(self.whole[k] + after(skip, n)).filter(|v| *v <= self.top)
    }

    /// What a symbol adds to the guess, not yet cut to the channel's bits:
    /// 0, -1, 1, -2, 2…
    fn difference(&self, symbol: u32) -> u32 {
        if symbol & 1 == 0 {
            symbol / 2
        } else {
            self.top - symbol / 2
        }
    }
}

static CODES_8: LazyLock<Codes> = LazyLock::new(|| Codes::new(8));
static CODES_5: LazyLock<Codes> = LazyLock::new(|| Codes::new(5));

/// What has been learned after symbols of about the same size.
#[derive(Clone, Copy)]
struct Learned {
    /// The bits the symbols seen would have taken with each parameter.
    costs: [u32; 8],
    /// The parameter in use.
    best: usize,
}

struct Channel {
    /// Where it is in a pixel.
    shift: u32,
    /// By the size of the symbol before: 0, 1-2, 3-6, 7-14…
    learned: [Learned; 8],
    /// The last symbol read in each column. A flat stretch leaves the ones
    /// of the rows above.
    symbols: Vec<u8>,
}

impl Channel {
    fn learn(&mut self, codes: &Codes, size: usize, symbol: u32, limit: u32) {
        let l = &mut self.learned[size];
        let mut least = u32::MAX;
        for (k, more) in codes.cost[symbol as usize][..codes.bits].iter().enumerate() {
            l.costs[k] += u32::from(*more);
            // The highest parameter of those that cost the same.
            if l.costs[k] <= least {
                (least, l.best) = (l.costs[k], k);
            }
        }
        if least > limit {
            l.costs = l.costs.map(|c| c / 2);
        }
    }
}

/// Every so many pixels, up to `LAST_PHASE` times, it learns less often.
const PHASE: usize = 2048;
const LAST_PHASE: usize = 6;
/// The cost, per phase, from which what was learned is halved.
const LIMITS: [u32; LAST_PHASE + 1] = [110, 550, 900, 800, 550, 400, 350];

/// How many pixels go by without learning, before cutting it to the most
/// there can be in the phase.
#[rustfmt::skip]
const PAUSES: [u8; 256] = [
     2, 23, 19, 21,  7, 18, 40, 14, 12, 32, 47, 44, 36,  6, 18, 11,
     4, 19, 42, 29, 16, 63, 57, 51, 16,  3,  5, 14, 15, 30, 20,  9,
    36, 45,  3, 57, 61,  0,  8,  5, 41, 14, 43, 27, 43, 59, 31, 35,
    39, 60, 42, 38, 13, 54, 62,  1, 26,  3, 11, 61, 52, 34,  7, 48,
     4, 59, 22, 12, 22,  8, 50,  4, 10,  6, 44,  8, 11, 46, 31, 51,
    53, 17,  1, 43, 46, 60, 36, 54, 10, 27, 39, 44, 22, 41, 23,  2,
    44,  0, 40, 53, 40, 48, 16, 43, 32, 28, 33, 12, 20,  2, 56, 62,
    55, 58, 18, 20, 13, 55, 38, 29, 57, 19, 49, 33, 47, 63, 59,  0,
    35, 61, 19, 25, 46, 38, 60,  4, 35,  1, 26, 40, 28, 10,  5, 14,
    25, 18, 48, 49, 20, 59, 62, 34, 46,  7, 33, 52, 34, 58,  9, 29,
     8, 55, 62, 60, 37, 36, 37, 50,  6,  3, 10, 28, 48, 24, 26, 61,
    57, 30, 11, 54,  2,  6, 50, 47,  7, 17, 35, 53, 32, 12, 23, 17,
     5, 21, 49, 55, 51, 45, 52, 27, 39, 25, 39, 63, 22, 24, 42, 52,
    56, 38, 41, 41, 56, 32, 13, 24, 26, 51, 27, 56, 58, 37, 24, 42,
    15, 28, 17, 30, 31, 15, 16, 23, 25, 54, 33, 34,  1, 29, 31, 50,
    53, 21, 49, 15, 47,  9,  0, 58, 37, 45, 30, 13,  9, 45, 63, 21,
];

/// The bits that end the length of a flat stretch, by how long the last
/// ones were.
const STRETCH_BITS: [u32; 32] = [
    0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 9, 10, 11, 12, 13, 14, 15,
];

/// Channels read together: the three colors, or the opacity.
struct Plane<const N: usize> {
    codes: &'static Codes,
    channels: [Channel; N],
    /// The bits of a pixel that are its.
    mask: u32,
    /// Pixels to go without learning, and where it is in [`PAUSES`].
    pause: u8,
    pauses: u8,
    /// Which of [`STRETCH_BITS`] is next.
    stretch: usize,
}

impl<const N: usize> Plane<N> {
    fn new(codes: &'static Codes, shifts: [u32; N], width: usize) -> Self {
        let fresh = Learned {
            costs: [0; 8],
            best: codes.bits - 1,
        };
        Plane {
            codes,
            channels: shifts.map(|shift| Channel {
                shift,
                learned: [fresh; 8],
                symbols: vec![0; width],
            }),
            mask: shifts.iter().fold(0, |m, s| m | codes.top << s),
            pause: 0,
            pauses: 0,
            stretch: 0,
        }
    }

    /// The length of a flat stretch, of at most `most` pixels.
    fn stretch(&mut self, bits: &mut Bits, most: usize) -> Option<usize> {
        let mut n = 0;
        while bits.number(1)? == 1 {
            n += 1 << STRETCH_BITS[self.stretch];
            if n > most {
                return None;
            }
            self.stretch = (self.stretch + 1).min(STRETCH_BITS.len() - 1);
        }
        n += bits.number(STRETCH_BITS[self.stretch])? as usize;
        self.stretch = self.stretch.saturating_sub(1);
        (n <= most).then_some(n)
    }

    /// Add this plane to `row`, the number `y` of the image, which has
    /// zeros in its place. `above` is the row before, empty for the first.
    fn row(&mut self, bits: &mut Bits, above: &[u32], row: &mut [u32], y: usize) -> Option<()> {
        let (codes, mask) = (self.codes, self.mask);
        let same = |a: u32, b: u32| (a ^ b) & mask == 0;
        let mut x = 0;
        // A stretch of no pixels has just been read: this one comes written.
        let mut written = false;
        while x < row.len() {
            let done = y * row.len() + x;
            let phase = (done / PHASE).min(LAST_PHASE);
            if !written && x >= 3 && !above.is_empty() && same(above[x - 1], above[x]) && same(row[x - 1], row[x - 2]) {
                let mut most = row.len() - x;
                if phase < LAST_PHASE {
                    most = most.min((phase + 1) * PHASE - done);
                }
                let n = self.stretch(bits, most)?;
                let flat = row[x - 1] & mask;
                row[x..x + n].iter_mut().for_each(|p| *p |= flat);
                written = n == 0;
                x += n;
                continue;
            }
            written = false;
            let mut read = [(0, 0); N];
            for (c, read) in self.channels.iter_mut().zip(&mut read) {
                // In the first column, the one of the row above.
                let before = u32::from(c.symbols[x.saturating_sub(1)]);
                let size = ((before + 1).ilog2() as usize).min(codes.bits - 1);
                let symbol = codes.symbol(bits, c.learned[size].best)?;
                c.symbols[x] = symbol as u8;
                let value = |p: u32| p >> c.shift & codes.top;
                let guess = match (x, above.is_empty()) {
                    (0, true) => 0,
                    (_, true) => value(row[x - 1]),
                    (0, false) => value(above[0]),
                    (_, false) => (value(row[x - 1]) + value(above[x])) / 2,
                };
                row[x] |= ((guess + codes.difference(symbol)) & codes.top) << c.shift;
                *read = (size, symbol);
            }
            if self.pause > 0 {
                self.pause -= 1;
            } else {
                for (c, (size, symbol)) in self.channels.iter_mut().zip(read) {
                    c.learn(codes, size, symbol, LIMITS[phase]);
                }
                self.pause = PAUSES[usize::from(self.pauses)] & ((1 << phase) - 1);
                self.pauses = self.pauses.wrapping_add(1);
            }
            x += 1;
        }
        Some(())
    }
}

/// The three colors in a pixel, in the order they are written.
const COLORS: [u32; 3] = [16, 8, 0];
const OPACITY: [u32; 1] = [24];

/// Reads one row of every plane, with the row above, its place and its number.
type ReadRow<'a> = &'a mut dyn FnMut(&mut Bits, &[u32], &mut [u32], usize) -> Option<()>;

/// A QUIC image, with its own header.
pub fn decode(data: &[u8]) -> Result<Picture> {
    let word = |i: usize| data.as_chunks::<4>().0.get(i).map(|w| u32::from_le_bytes(*w));
    let (Some(b"QUIC"), Some(0), Some(kind), Some(w), Some(h)) = (data.get(..4), word(1), word(2), word(3), word(4))
    else {
        bail!("SPICE: not a QUIC image");
    };
    let (w, h) = check_size(w, h)?;
    const GRAY: u32 = 1;
    const RGB555: u32 = 2;
    const RGB24: u32 = 3;
    const RGB32: u32 = 4;
    const RGBA: u32 = 5;
    let channels = match kind {
        GRAY => 1,
        RGB555 | RGB24 | RGB32 => 3,
        RGBA => 4,
        k => bail!("SPICE: QUIC image of kind {k}"),
    };
    let body = &data[20..];
    // The first row and the first three columns are never part of a stretch,
    // so each of their values takes a bit at least.
    let least = channels * (w + h.saturating_sub(1) * w.min(3));
    let damaged = || anyhow!("SPICE: damaged QUIC image");
    if w == 0 || h == 0 || body.len() * 8 < least {
        return Err(damaged());
    }

    let mut px = vec![0u32; w * h];
    let mut bits = Bits::new(body);
    let mut rows = |row: ReadRow| {
        for y in 0..h {
            let (above, rest) = px.split_at_mut(y * w);
            let above = &above[y.saturating_sub(1) * w..];
            row(&mut bits, above, &mut rest[..w], y).ok_or_else(damaged)?;
        }
        Ok::<_, anyhow::Error>(())
    };
    match kind {
        GRAY => {
            let mut gray = Plane::new(&CODES_8, [0], w);
            rows(&mut |b, above, row, y| gray.row(b, above, row, y))?;
            px.iter_mut().for_each(|p| *p *= 0x01_0101);
        }
        RGB555 => {
            let mut colors = Plane::new(&CODES_5, COLORS, w);
            rows(&mut |b, above, row, y| colors.row(b, above, row, y))?;
            px.iter_mut().for_each(|p| *p = spread_555(*p));
        }
        RGBA => {
            let mut colors = Plane::new(&CODES_8, COLORS, w);
            let mut opacity = Plane::new(&CODES_8, OPACITY, w);
            rows(&mut |b, above, row, y| {
                colors.row(b, above, row, y)?;
                opacity.row(b, above, row, y)
            })?;
        }
        _ => {
            let mut colors = Plane::new(&CODES_8, COLORS, w);
            rows(&mut |b, above, row, y| colors.row(b, above, row, y))?;
        }
    }
    Ok(Picture {
        w,
        h,
        px,
        alpha: kind == RGBA,
    })
}

#[cfg(test)]
mod tests {
    use sha2::Digest as _;

    use super::*;

    /// Images written by SPICE's own encoder: name, size, whether they have
    /// opacity and the SHA-256 of their pixels, which are what its decoder
    /// gives back.
    macro_rules! samples {
        ($($name:literal $w:literal $h:literal $alpha:literal $sha:literal)*) => {
            [$(($name, include_bytes!(concat!("quic/", $name)) as &[u8], $w, $h, $alpha, $sha)),*]
        };
    }

    type Sample = (&'static str, &'static [u8], usize, usize, bool, &'static str);
    const SAMPLES: [Sample; 12] = samples! {
        "gray-column-1x24" 1 24 false
            "8a9c935c59f4b61cd6baaf7cb0413e1e0671418073528aefde032fd5078bba45"
        "gray-text-40x21" 40 21 false
            "53dd583cfdca50cd77ba267af9855da41cb751b9af22ce27dab6741a7d775ed7"
        "gray-outliers-31x16" 31 16 false
            "3d67c7fe2c309489e37403eff7a05143c53803a0c297c182c05f7f3f5a11727e"
        "rgb16-gradient-33x20" 33 20 false
            "33bdd369fcddc431a7f819e8e79ab8a7d9ea1fb38ea9d6846721188ee1c273ed"
        "rgb16-noise-9x7" 9 7 false
            "5a97e9035799dc9d97ad5953c4a84c593db134bd14ee050f14bafb2cdf41306a"
        "rgb16-steps-4500x3" 4500 3 false
            "d63e3bb32898df04f9709b39c3fbd892eab299301bd0362a411ca7fc26912163"
        "rgb24-noise-15x9" 15 9 false
            "fe07791168a74fc420a8f57d326045686b22698b6c6aed3f409e5bb3387eb291"
        "rgb24-text-64x32" 64 32 false
            "0b56400e8e6720d6af1813a813dc5164cc61409428a65232cdd4d9eac047c158"
        "rgb32-flat-50x50" 50 50 false
            "29022a0879f746ca0c6a2ae3d1bd741ec68f998904b43a4dd30001722b37c471"
        "rgb32-steps-2100x3" 2100 3 false
            "da9827dacf176f39157c15f239bcfd02f466dd718c49deba7fb9107dcc850604"
        "rgba-extremes-2x5" 2 5 true
            "f821251751f1b0cbd444de8e923d0ba0a4e94363cbabf6d33110e6acda6179f4"
        "rgba-planes-37x29" 37 29 true
            "c1ed5e9baf949c25799f4fb2e82d48ecbd1ccbe6401c3882afbc81bb74af4238"
    };

    #[test]
    fn images_of_the_reference_encoder() {
        for (name, data, w, h, alpha, sha) in SAMPLES {
            let p = decode(data).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert_eq!((p.w, p.h, p.alpha), (w, h, alpha), "{name}");
            let mut hash = sha2::Sha256::new();
            for c in &p.px {
                hash.update(if alpha { *c } else { c | 0xff00_0000 }.to_le_bytes());
            }
            let got: String = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
            assert_eq!(got, sha, "{name}");
        }
    }

    #[test]
    fn data_that_ends_early() {
        for (name, data, ..) in SAMPLES {
            // The last word is padding, so this takes at least one in use.
            for cut in [0, 4, 19, data.len() / 2, data.len() - 9] {
                assert!(decode(&data[..cut]).is_err(), "{name} up to {cut}");
            }
        }
    }

    /// Damaged data gives an error or other pixels, never a crash.
    #[test]
    fn damaged_data() {
        let mut seed = 1u32;
        let mut random = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 17;
            seed ^= seed << 5;
            seed as usize % n
        };
        for (_, data, ..) in SAMPLES {
            for _ in 0..200 {
                let mut bad = data.to_vec();
                for _ in 0..=random(3) {
                    let at = 20 + random(bad.len() - 20);
                    bad[at] ^= 1 << random(8);
                }
                let _ = decode(&bad);
            }
        }
        let header = |kind: u32, w: u32, h: u32| -> Vec<u8> {
            let mut v = b"QUIC".to_vec();
            [0, kind, w, h].iter().for_each(|n| v.extend(n.to_le_bytes()));
            v
        };
        // Ones only: a stretch that never ends.
        let mut ones = header(1, 100, 50);
        ones.extend([0xff; 400]);
        assert!(decode(&ones).is_err());
        for (kind, w, h) in [
            (0, 4, 4),
            (6, 4, 4),
            (4, 0, 4),
            (4, 4, 0),
            (4, u32::MAX, 2),
            (4, 60_000, 60_000),
        ] {
            let mut v = header(kind, w, h);
            v.extend([0; 64]);
            assert!(decode(&v).is_err(), "{kind} {w}×{h}");
        }
        // More pixels than the data can have.
        let mut v = header(4, 4000, 4000);
        v.extend([0; 64]);
        assert!(decode(&v).is_err());
    }
}
