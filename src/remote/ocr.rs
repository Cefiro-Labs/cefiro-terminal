//! Text recognition on a crop of a remote desktop, with macOS Vision and
//! offline. Vision reads a line of small text badly when it touches the edge
//! of the image, and finds little or nothing in an image much wider than
//! tall or wider than some 2000 pixels. So wide crops are cut into pieces
//! where there is no text, each gets a margin, and the rows are put together
//! again (measured in `docs/reviews/backlog/E12.md`).

use image::{Rgba, RgbaImage, imageops};

/// Around each piece, in the colour of its background.
const MARGIN: u32 = 24;
/// A crop this narrow or this short is small text: it is read at twice its size.
const SMALL: (u32, u32) = (400, 120);

/// Extract text from an RGBA8 image crop using macOS Vision (`VNRecognizeTextRequest`).
///
/// Language correction is off, so IP addresses, paths, UUIDs and CLI output
/// aren't autocorrected into prose. The error is Vision's, in the system's
/// language.
pub fn recognize_text_rgba(width: u32, height: u32, rgba: &[u8]) -> Result<String, String> {
    let image = RgbaImage::from_raw(width, height, rgba.to_vec())
        .filter(|i| i.width() > 0 && i.height() > 0)
        .ok_or_else(unavailable)?;
    let pieces = cut(&image);
    let zoom = if width < SMALL.0 || height < SMALL.1 { 2 } else { 1 };
    let mut found = Vec::new();
    for &(left, right) in &pieces {
        let piece = framed(&image, left, right, zoom);
        for t in vision::recognize(&piece)? {
            // Back to the pixels of the crop.
            let back = |v: f64| (v - f64::from(MARGIN)) / f64::from(zoom);
            found.push(Found {
                left: back(t.left) + f64::from(left),
                right: back(t.right) + f64::from(left),
                top: back(t.top),
                bottom: back(t.bottom),
                text: t.text,
            });
        }
    }
    Ok(rows(found))
}

/// For what only fails if macOS can't do it at all.
fn unavailable() -> String {
    tr!("Apple Vision isn't available").into()
}

/// A piece of text and where it is, in pixels.
#[derive(Debug, Clone, PartialEq)]
struct Found {
    text: String,
    left: f64,
    right: f64,
    top: f64,
    bottom: f64,
}

/// The columns (from, to) of each piece of an image too wide to read at once.
/// Each cut is in the middle of the widest gap near the end of the piece.
fn cut(image: &RgbaImage) -> Vec<(u32, u32)> {
    let (w, h) = image.dimensions();
    let piece = h.saturating_mul(12).clamp(600, 1600);
    // How much a column changes from top to bottom: nothing between letters.
    let ink = |x: u32| {
        let first = image.get_pixel(x, 0).0;
        (0..h)
            .flat_map(|y| {
                let p = image.get_pixel(x, y).0;
                [0, 1, 2].map(|c| p[c].abs_diff(first[c]))
            })
            .max()
            .unwrap_or(0)
    };
    let mut pieces = Vec::new();
    let mut start = 0;
    while w - start > piece + piece / 4 {
        let from = start + piece * 3 / 4;
        let inks: Vec<u8> = (from..start + piece).map(ink).collect();
        // Not zero: noise from compression, or a line across.
        let blank = inks.iter().min().map_or(0, |i| i.saturating_add(8));
        let mut widest = 0..0;
        let mut run = 0..0;
        for (i, ink) in inks.iter().enumerate() {
            run = if *ink > blank { i + 1..i + 1 } else { run.start..i + 1 };
            if run.len() > widest.len() {
                widest = run.clone();
            }
        }
        let end = from + ((widest.start + widest.end) / 2) as u32;
        pieces.push((start, end));
        start = end;
    }
    pieces.push((start, w));
    pieces
}

/// The columns `left..right` enlarged, with a margin of the background colour.
fn framed(image: &RgbaImage, left: u32, right: u32, zoom: u32) -> RgbaImage {
    let (w, h) = (right - left, image.height());
    let piece = imageops::crop_imm(image, left, 0, w, h).to_image();
    let background = background(&piece);
    let piece = if zoom > 1 {
        imageops::resize(&piece, w * zoom, h * zoom, imageops::FilterType::CatmullRom)
    } else {
        piece
    };
    let (w, h) = piece.dimensions();
    let mut out = RgbaImage::from_pixel(w + 2 * MARGIN, h + 2 * MARGIN, background);
    imageops::replace(&mut out, &piece, i64::from(MARGIN), i64::from(MARGIN));
    out
}

/// The most common colour along the edge.
fn background(image: &RgbaImage) -> Rgba<u8> {
    let (w, h) = image.dimensions();
    let mut seen = std::collections::HashMap::<Rgba<u8>, u32>::new();
    let across = (0..w).flat_map(|x| [(x, 0), (x, h - 1)]);
    let down = (0..h).flat_map(|y| [(0, y), (w - 1, y)]);
    for (x, y) in across.chain(down) {
        *seen.entry(*image.get_pixel(x, y)).or_default() += 1;
    }
    let most = seen.into_iter().max_by_key(|(colour, n)| (*n, colour.0));
    most.map_or(Rgba([0, 0, 0, 255]), |(colour, _)| colour)
}

/// Text put together by rows, with the gaps between its parts as spaces:
/// Vision gives a line of a console or a table in several parts.
fn rows(mut found: Vec<Found>) -> String {
    let middle = |t: &Found| (t.top + t.bottom) / 2.0;
    let height = |t: &Found| t.bottom - t.top;
    found.sort_by(|a, b| middle(a).total_cmp(&middle(b)));
    let mut rows: Vec<Vec<Found>> = Vec::new();
    for t in found {
        match rows.last_mut() {
            Some(row) if middle(&t) - middle(&row[0]) < height(&t).min(height(&row[0])) / 2.0 => row.push(t),
            _ => rows.push(vec![t]),
        }
    }
    let mut lines = Vec::new();
    for mut row in rows {
        row.sort_by(|a, b| a.left.total_cmp(&b.left));
        let width: f64 = row.iter().map(|t| t.right - t.left).sum();
        let chars: usize = row.iter().map(|t| t.text.chars().count()).sum();
        let char_width = (width / chars.max(1) as f64).max(1.0);
        let mut line = String::new();
        let mut end: Option<f64> = None;
        for t in row {
            if let Some(end) = end {
                let gap = ((t.left - end) / char_width).round().clamp(0.0, 40.0);
                line.push_str(&" ".repeat(gap as usize));
            }
            line.push_str(&t.text);
            end = Some(t.right);
        }
        lines.push(line);
    }
    lines.join("\n")
}

/// `VNRecognizeTextRequest` through the Objective-C runtime.
mod vision {
    use std::ffi::{CStr, c_char, c_void};

    use image::RgbaImage;

    use super::Found;

    type Id = *mut c_void;

    #[link(name = "Vision", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "Foundation", kind = "framework")]
    unsafe extern "C" {}
    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGColorSpaceCreateDeviceRGB() -> Id;
        fn CGColorSpaceRelease(space: Id);
        fn CGDataProviderCreateWithData(info: Id, data: *const c_void, size: usize, release: *const c_void) -> Id;
        fn CGDataProviderRelease(provider: Id);
        fn CGImageCreate(
            width: usize,
            height: usize,
            bits_per_component: usize,
            bits_per_pixel: usize,
            bytes_per_row: usize,
            space: Id,
            bitmap_info: u32,
            provider: Id,
            decode: *const f64,
            interpolate: bool,
            intent: i32,
        ) -> Id;
        fn CGImageRelease(image: Id);
    }
    #[link(name = "objc")]
    unsafe extern "C" {
        fn objc_getClass(name: *const c_char) -> Id;
        fn sel_registerName(name: *const c_char) -> Id;
        fn objc_autoreleasePoolPush() -> *mut c_void;
        fn objc_autoreleasePoolPop(pool: *mut c_void);
        fn objc_msgSend();
    }

    /// `kCGImageAlphaNoneSkipLast`: RGB and a byte to ignore.
    const RGBX: u32 = 5;

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct CGPoint {
        x: f64,
        y: f64,
    }

    /// `[obj name:args…] -> R`, with the types the method has.
    macro_rules! msg {
        ($obj:expr, $sel:literal $(, $arg:expr => $ty:ty)*; $ret:ty) => {{
            let send: unsafe extern "C" fn(Id, Id $(, $ty)*) -> $ret =
                std::mem::transmute(objc_msgSend as *const c_void);
            send($obj, sel_registerName($sel.as_ptr()) $(, $arg)*)
        }};
    }

    /// The text in the image, with where it is in its pixels.
    pub fn recognize(image: &RgbaImage) -> Result<Vec<Found>, String> {
        // SAFETY: the image only borrows its pixels, which outlive it; what is
        // created here is released here, and the pool frees the rest.
        unsafe {
            let pool = objc_autoreleasePoolPush();
            let (w, h) = (image.width() as usize, image.height() as usize);
            let pixels: &[u8] = image.as_raw();
            let space = CGColorSpaceCreateDeviceRGB();
            let provider = CGDataProviderCreateWithData(
                std::ptr::null_mut(),
                pixels.as_ptr().cast(),
                pixels.len(),
                std::ptr::null(),
            );
            let picture = CGImageCreate(w, h, 8, 32, w * 4, space, RGBX, provider, std::ptr::null(), false, 0);
            let result = if picture.is_null() {
                Err(super::unavailable())
            } else {
                recognize_picture(picture, w as f64, h as f64)
            };
            CGImageRelease(picture);
            CGDataProviderRelease(provider);
            CGColorSpaceRelease(space);
            objc_autoreleasePoolPop(pool);
            result
        }
    }

    unsafe fn recognize_picture(picture: Id, w: f64, h: f64) -> Result<Vec<Found>, String> {
        unsafe {
            let class = |name: &CStr| objc_getClass(name.as_ptr());
            let (request, handler) = (class(c"VNRecognizeTextRequest"), class(c"VNImageRequestHandler"));
            if request.is_null() || handler.is_null() {
                return Err(super::unavailable());
            }
            let request = msg!(msg!(request, c"alloc"; Id), c"init"; Id);
            // VNRequestTextRecognitionLevelAccurate
            msg!(request, c"setRecognitionLevel:", 0 => isize; ());
            msg!(request, c"setUsesLanguageCorrection:", 0 => u8; ());
            let options = msg!(class(c"NSDictionary"), c"dictionary"; Id);
            let handler = msg!(handler, c"alloc"; Id);
            let handler = msg!(handler, c"initWithCGImage:options:", picture => Id, options => Id; Id);
            let requests = msg!(class(c"NSArray"), c"arrayWithObject:", request => Id; Id);
            let mut error: Id = std::ptr::null_mut();
            let done = msg!(handler, c"performRequests:error:", requests => Id, &mut error => *mut Id; u8) != 0;
            let result = if done {
                Ok(results(request, w, h))
            } else {
                let why = string(msg!(error, c"localizedDescription"; Id));
                Err(why.unwrap_or_else(super::unavailable))
            };
            msg!(handler, c"release"; ());
            msg!(request, c"release"; ());
            result
        }
    }

    /// The best reading of each `VNRecognizedTextObservation`.
    unsafe fn results(request: Id, w: f64, h: f64) -> Vec<Found> {
        unsafe {
            let results = msg!(request, c"results"; Id);
            let count = msg!(results, c"count"; usize);
            let mut found = Vec::new();
            for i in 0..count {
                let one = msg!(results, c"objectAtIndex:", i => usize; Id);
                let best = msg!(msg!(one, c"topCandidates:", 1 => usize; Id), c"firstObject"; Id);
                let Some(text) = string(msg!(best, c"string"; Id)).filter(|t| !t.is_empty()) else {
                    continue;
                };
                // From 0 to 1, from the bottom left.
                let top_left = msg!(one, c"topLeft"; CGPoint);
                let bottom_right = msg!(one, c"bottomRight"; CGPoint);
                found.push(Found {
                    text,
                    left: top_left.x * w,
                    right: bottom_right.x * w,
                    top: (1.0 - top_left.y) * h,
                    bottom: (1.0 - bottom_right.y) * h,
                });
            }
            found
        }
    }

    unsafe fn string(ns: Id) -> Option<String> {
        unsafe {
            let utf8 = msg!(ns, c"UTF8String"; *const c_char);
            (!utf8.is_null()).then(|| CStr::from_ptr(utf8).to_string_lossy().into_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::Screen;

    /// Crisp 5x7 glyphs for digits and the dot, one bit per pixel.
    fn glyph(c: char) -> [u8; 7] {
        match c {
            '0' => [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E],
            '1' => [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E],
            '2' => [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F],
            '4' => [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02],
            '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x0C, 0x0C],
            _ => [0; 7],
        }
    }

    /// A white screen with these lines, `scale` pixels per dot and `pad` around.
    fn written(lines: &[&str], scale: u32, pad: u32) -> Screen {
        let (step, row) = (7 * scale, 11 * scale);
        let columns = lines.iter().map(|l| l.len()).max().unwrap_or(0) as u32;
        let mut s = Screen::default();
        s.resize(
            pad * 2 + columns * step,
            pad * 2 + (lines.len() as u32 - 1) * row + 7 * scale,
        );
        s.bgra.fill(255);
        let ink = [0, 0, 0, 255].repeat((scale * scale) as usize);
        for (l, line) in (0..).zip(lines) {
            for (i, c) in (0..).zip(line.chars()) {
                for (y, bits) in (0..).zip(glyph(c)) {
                    for x in (0..5).filter(|x| bits & (0x10 >> x) != 0) {
                        s.blit(
                            pad + i * step + x * scale,
                            pad + l * row + y * scale,
                            scale,
                            scale,
                            &ink,
                        );
                    }
                }
            }
        }
        s
    }

    fn read(s: &Screen, margin: u32) -> String {
        let (w, h) = (s.width - 2 * margin, s.height - 2 * margin);
        let (w, h, rgba) = s.crop_rgba(margin, margin, w, h).expect("crop");
        recognize_text_rgba(w, h, &rgba).expect("Vision OCR")
    }

    #[test]
    fn vision_ocr_reads_screen_crop() {
        let recognized = read(&written(&["10.0.1.42"], 6, 32), 8);
        let compact: String = recognized.chars().filter(|c| !c.is_whitespace()).collect();
        assert!(
            compact.contains("10.0.1.42"),
            "expected Vision OCR to recognize 10.0.1.42, got: {recognized:?}"
        );
    }

    /// A line of small text as wide as a large desktop, cut close.
    #[test]
    fn reads_a_wide_strip() {
        let words = ["10.0.1.42", "10.0.2.41", "10.0.4.12", "10.0.1.20", "10.0.2.14"].repeat(4);
        let s = written(&[&words.join("   ")], 2, 2);
        assert!(s.width > 2800 && s.height < 20, "{}x{}", s.width, s.height);
        let recognized = read(&s, 0);
        assert_eq!(recognized.lines().count(), 1, "{recognized:?}");
        // In order; Vision drops a space now and then in a font this crude.
        let mut rest = recognized.replace(' ', "");
        let mut found = 0;
        for word in &words {
            if let Some(at) = rest.find(word).filter(|at| *at < 2 * word.len()) {
                rest.drain(..at + word.len());
                found += 1;
            }
        }
        assert!(found >= 18, "{found} of {}: {recognized:?}", words.len());
    }

    /// Too small for Vision, or with nothing on it: no text, not an error.
    #[test]
    fn nothing_to_read() {
        for (w, h) in [(1, 1), (3, 40), (20_000, 2), (700, 300)] {
            let blank = vec![255; w * h * 4];
            assert_eq!(
                recognize_text_rgba(w as u32, h as u32, &blank),
                Ok(String::new()),
                "{w}x{h}"
            );
        }
        assert!(recognize_text_rgba(0, 0, &[]).is_err());
        assert!(recognize_text_rgba(10, 10, &[0; 8]).is_err());
    }

    #[test]
    fn wide_images_are_cut_between_letters() {
        let blank = |w, h| RgbaImage::from_pixel(w, h, Rgba([30, 30, 30, 255]));
        // (width, height) -> pieces
        for (w, h, pieces) in [
            (750, 20, 1),
            (751, 20, 2),
            (2000, 1080, 1),
            (2001, 1080, 2),
            (1500, 100, 1),
        ] {
            assert_eq!(cut(&blank(w, h)).len(), pieces, "{w}x{h}");
        }
        // Letters of 6 columns with 2 between them, and a word space at 500.
        let mut image = blank(1000, 20);
        for x in (0..1000).filter(|x| x % 8 < 6 && !(496..512).contains(x)) {
            image.put_pixel(x, 10, Rgba([200, 200, 200, 255]));
        }
        assert_eq!(cut(&image), [(0, 503), (503, 1000)]);
        // A line all along: still cut between letters.
        for x in 0..1000 {
            image.put_pixel(x, 18, Rgba([230, 230, 230, 255]));
        }
        assert_eq!(cut(&image).len(), 2);
    }

    #[test]
    fn a_piece_gets_a_margin_like_its_background() {
        let mut image = RgbaImage::from_pixel(100, 10, Rgba([1, 2, 3, 255]));
        image.put_pixel(50, 0, Rgba([255, 255, 255, 255]));
        let piece = framed(&image, 40, 60, 2);
        assert_eq!(piece.dimensions(), (40 + 2 * MARGIN, 20 + 2 * MARGIN));
        assert_eq!(piece.get_pixel(0, 0), &Rgba([1, 2, 3, 255]));
        let (x, y) = (MARGIN + 20, MARGIN);
        assert!(piece.get_pixel(x, y).0[0] > 100, "the text stays in its place");
    }

    #[test]
    fn parts_of_a_row_are_joined() {
        let t = |text: &str, left: f64, top: f64| Found {
            text: text.into(),
            left,
            right: left + 7.0 * text.chars().count() as f64,
            top,
            bottom: top + 12.0,
        };
        let found = vec![
            t("second", 0.0, 21.0),
            t("of the", 112.0, 1.0),
            t("start", 0.0, 0.0),
            t("line", 49.0, 19.5),
            t("row", 161.0, 0.5),
        ];
        assert_eq!(rows(found), "start           of the row\nsecond line");
        assert_eq!(rows(Vec::new()), "");
    }
}
