use super::*;
use crate::{PixelFormat, Rect, VncError, VncEvent};
use std::sync::Mutex;

#[tokio::test]
async fn tight_fill_copy_and_palette_modes_preserve_pixels() {
    let rect = Rect {
        x: 0,
        y: 0,
        width: 2,
        height: 1,
    };
    for (bytes, expected) in [
        (vec![0x80, 1, 2, 3], vec![1, 2, 3, 255, 1, 2, 3, 255]),
        (vec![0, 1, 2, 3, 4, 5, 6], vec![1, 2, 3, 255, 4, 5, 6, 255]),
        (
            vec![0x40, 1, 1, 1, 2, 3, 4, 5, 6, 0x40],
            vec![1, 2, 3, 255, 4, 5, 6, 255],
        ),
        (
            vec![0x40, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 2],
            vec![1, 2, 3, 255, 7, 8, 9, 255],
        ),
    ] {
        let output = Mutex::new(Vec::new());
        TightDecoder::new()
            .decode(
                &PixelFormat::rgba(),
                &rect,
                &mut bytes.as_slice(),
                &|event| {
                    output.lock().unwrap().push(event);
                    async { Ok(()) }
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(&output.into_inner().unwrap()[0], VncEvent::RawImage(_, pixels) if pixels == &expected)
        );
    }
}

#[tokio::test]
async fn tight_rejects_invalid_palette_indexes_and_unsupported_formats() {
    let rect = Rect {
        x: 0,
        y: 0,
        width: 2,
        height: 1,
    };
    for bytes in [
        vec![0x40, 1, 0], // a single color must use Fill
        vec![0x40, 1, 2, 1, 2, 3, 4, 5, 6, 7, 8, 9, 3, 0],
    ] {
        let result = TightDecoder::new()
            .decode(
                &PixelFormat::rgba(),
                &rect,
                &mut bytes.as_slice(),
                &|_| async { Ok(()) },
            )
            .await;
        assert!(matches!(result, Err(VncError::InvalidImageData)));
    }
    let mut format = PixelFormat::rgba();
    format.true_color_flag = 0;
    format.red_shift = 255; // ignored for indexed color, must never be shifted
    let result = TightDecoder::new()
        .decode(&format, &rect, &mut &[][..], &|_| async { Ok(()) })
        .await;
    assert!(matches!(result, Err(VncError::WrongPixelFormat)));
}

#[tokio::test]
async fn cursor_preserves_alpha_mask_and_accepts_empty_shapes() {
    for (width, bytes, expected) in [
        (1, vec![1, 2, 3, 0, 0x80], vec![1, 2, 3, 255]),
        (1, vec![1, 2, 3, 255, 0], vec![1, 2, 3, 0]),
        (0, vec![], vec![]),
    ] {
        let output = Mutex::new(Vec::new());
        CursorDecoder::new()
            .decode(
                &PixelFormat::rgba(),
                &Rect {
                    x: 0,
                    y: 0,
                    width,
                    height: 1,
                },
                &mut bytes.as_slice(),
                &|event| {
                    output.lock().unwrap().push(event);
                    async { Ok(()) }
                },
            )
            .await
            .unwrap();
        assert!(
            matches!(&output.into_inner().unwrap()[0], VncEvent::SetCursor(_, pixels) if pixels == &expected)
        );
    }
}

#[tokio::test]
async fn tight_rejects_component_widths_its_filters_cannot_decode() {
    let mut format = PixelFormat::rgba();
    format.red_max = 65535;
    format.red_shift = 0;
    format.green_max = 127;
    format.green_shift = 16;
    format.blue_max = 1;
    format.blue_shift = 23;
    assert!(format.validate().is_ok());
    let result = TightDecoder::new()
        .decode(
            &format,
            &Rect {
                x: 0,
                y: 0,
                width: 1,
                height: 1,
            },
            &mut &[0x40, 2, 255, 255, 255][..],
            &|_| async { Ok(()) },
        )
        .await;
    assert!(matches!(result, Err(VncError::WrongPixelFormat)));
}

/// The pixels of `rect` put together from the events, checking that they come
/// top to bottom and that none is larger than a band.
async fn painted<D, Fut>(rect: Rect, decode: D) -> Vec<u8>
where
    D: FnOnce(std::sync::Arc<Mutex<(u16, Vec<u8>)>>) -> Fut,
    Fut: std::future::Future<Output = Result<(), VncError>>,
{
    let state = std::sync::Arc::new(Mutex::new((rect.y, Vec::new())));
    decode(state.clone()).await.unwrap();
    let mut state = state.lock().unwrap();
    assert_eq!(state.0, rect.y + rect.height);
    std::mem::take(&mut state.1)
}

fn paint(state: &Mutex<(u16, Vec<u8>)>, rect: Rect, event: VncEvent) {
    let VncEvent::RawImage(band, pixels) = event else {
        panic!("{event:?}")
    };
    let mut state = state.lock().unwrap();
    assert_eq!((band.x, band.y, band.width), (rect.x, state.0, rect.width));
    assert!(pixels.len() <= 4 * 1024 * 1024, "{}", pixels.len());
    assert_eq!(pixels.len(), band.width as usize * band.height as usize * 4);
    state.0 += band.height;
    state.1.extend(pixels);
}

/// A rectangle of several bands decodes to the same pixels as a small one,
/// with every filter (the gradient one looks at the row above).
#[tokio::test]
async fn rectangles_go_out_in_bands() {
    let rect = Rect {
        x: 3,
        y: 5,
        width: 1025,
        height: 2050,
    };
    let (width, height) = (rect.width as usize, rect.height as usize);
    let noise = |n: usize| (n.wrapping_mul(2_654_435_761) >> 13) as u8;
    let tight = |header: &[u8], rows: &[u8]| {
        let mut zlib = flate2::Compress::new(flate2::Compression::fast(), true);
        let mut data = Vec::with_capacity(rows.len() + rows.len() / 100 + 1024);
        zlib.compress_vec(rows, &mut data, flate2::FlushCompress::Sync)
            .unwrap();
        assert_eq!(zlib.total_in() as usize, rows.len());
        let mut bytes = header.to_vec();
        let n = data.len();
        assert!(n < 1 << 22);
        bytes.extend([n as u8 | 0x80, (n >> 7) as u8 | 0x80, (n >> 14) as u8]);
        bytes.extend(data);
        bytes
    };
    let run = |bytes: Vec<u8>| {
        painted(rect, |state| async move {
            TightDecoder::new()
                .decode(&PixelFormat::rgba(), &rect, &mut bytes.as_slice(), &|event| {
                    paint(&state, rect, event);
                    async { Ok(()) }
                })
                .await
        })
    };

    // Repeating rows, so that it compresses under Tight's 4 MiB.
    let rgb: Vec<u8> = (0..width * height * 3).map(|i| noise(i % (width * 3 * 7))).collect();
    let expected: Vec<u8> = rgb
        .chunks_exact(3)
        .flat_map(|c| [c[0], c[1], c[2], 255])
        .collect();
    assert!(run(tight(&[0], &rgb)).await == expected, "copy");

    let mut gradient = vec![0u8; rgb.len()];
    let at = |x: isize, y: isize, c: usize| {
        if x < 0 || y < 0 {
            0
        } else {
            rgb[(y as usize * width + x as usize) * 3 + c] as i32
        }
    };
    for y in 0..height as isize {
        for x in 0..width as isize {
            for c in 0..3 {
                let guess = (at(x, y - 1, c) + at(x - 1, y, c) - at(x - 1, y - 1, c)).clamp(0, 255);
                gradient[(y as usize * width + x as usize) * 3 + c] = (at(x, y, c) - guess) as u8;
            }
        }
    }
    // This filter leaves the padding byte at 0.
    let expected: Vec<u8> = rgb
        .chunks_exact(3)
        .flat_map(|c| [c[0], c[1], c[2], 0])
        .collect();
    assert!(run(tight(&[0x40, 2], &gradient)).await == expected, "gradient");

    let indexes: Vec<u8> = (0..width * height).map(|i| noise(i) % 3).collect();
    let palette = [1, 2, 3, 4, 5, 6, 7, 8, 9];
    let of = |i: u8| {
        let i = i as usize * 3;
        [palette[i], palette[i + 1], palette[i + 2], 255]
    };
    let mut header = vec![0x40, 1, 2];
    header.extend(palette);
    let expected: Vec<u8> = indexes.iter().flat_map(|&i| of(i)).collect();
    assert!(run(tight(&header, &indexes)).await == expected, "palette");

    let bits: Vec<u8> = indexes.iter().map(|i| i & 1).collect();
    let packed: Vec<u8> = bits
        .chunks_exact(width)
        .flat_map(|row| {
            row.chunks(8)
                .map(|b| b.iter().enumerate().fold(0, |v, (i, bit)| v | bit << (7 - i)))
        })
        .collect();
    let mut header = vec![0x40, 1, 1];
    header.extend(&palette[..6]);
    let expected: Vec<u8> = bits.iter().flat_map(|&i| of(i)).collect();
    assert!(run(tight(&header, &packed)).await == expected, "two colors");

    let raw: Vec<u8> = (0..width * height * 4).map(noise).collect();
    let pixels = painted(rect, |state| {
        let raw = &raw;
        async move {
            RawDecoder::new()
                .decode(&PixelFormat::rgba(), &rect, &mut raw.as_slice(), &|event| {
                    paint(&state, rect, event);
                    async { Ok(()) }
                })
                .await
        }
    })
    .await;
    assert!(pixels == raw, "raw");
}

/// Four bytes can fill the largest desktop, but never as one 256 MiB image.
#[tokio::test]
async fn filling_the_largest_desktop_takes_little_memory() {
    let rect = Rect {
        x: 0,
        y: 0,
        width: 8192,
        height: 8192,
    };
    let rows = Mutex::new(0);
    TightDecoder::new()
        .decode(&PixelFormat::rgba(), &rect, &mut &[0x80, 1, 2, 3][..], &|event| {
            let VncEvent::RawImage(band, pixels) = event else {
                panic!("{event:?}")
            };
            assert!(pixels.len() <= 4 * 1024 * 1024);
            *rows.lock().unwrap() += band.height;
            async { Ok(()) }
        })
        .await
        .unwrap();
    assert_eq!(*rows.lock().unwrap(), 8192);
}

#[tokio::test]
async fn cursors_and_compressed_data_have_their_own_limits() {
    let rect = |width, height| Rect {
        x: 0,
        y: 0,
        width,
        height,
    };
    let result = CursorDecoder::new()
        .decode(&PixelFormat::rgba(), &rect(4096, 4096), &mut &[][..], &|_| async {
            Ok(())
        })
        .await;
    assert!(matches!(result, Err(VncError::InvalidImageData)));
    use crate::limits::{compressed, MAX_COMPRESSED};
    // An incompressible 6K desktop fits; more than its pixels can take doesn't.
    assert!(compressed(6016 * 3384 * 3, &rect(6016, 3384), 4).is_ok());
    assert!(compressed(1024 * 1024, &rect(64, 64), 4).is_err());
    assert!(compressed(MAX_COMPRESSED + 1, &rect(8192, 8192), 4).is_err());
}
