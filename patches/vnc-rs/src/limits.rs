use crate::{Rect, VncError};
use tokio::io::{AsyncRead, AsyncReadExt};

/// The largest desktop, as the app's own `remote::screen_fits`: 8K and more,
/// with one 32-bit copy of it within 256 MiB.
pub(crate) const MAX_PIXELS: usize = 64 * 1024 * 1024;
pub(crate) const MAX_DIMENSION: u16 = 16_384;
/// The largest pointer image: real ones take up to 256 × 256.
pub(crate) const MAX_CURSOR_PIXELS: usize = 1024 * 1024;
/// Compressed data of one rectangle, whatever its size (see [`compressed`]).
pub(crate) const MAX_COMPRESSED: usize = 128 * 1024 * 1024;
/// Pixels decoded and handed over at a time: a rectangle of the whole desktop
/// goes out in bands, so a few bytes from the server never turn into several
/// copies of the largest desktop waiting to be painted.
const MAX_BAND_PIXELS: usize = 1024 * 1024;
pub(crate) const MAX_TEXT: usize = 1024 * 1024;
/// Largest Extended Clipboard message kept (compressed, before inflating).
pub(crate) const MAX_EXTENDED: usize = 2 * 1024 * 1024;
/// Cut text up to this size is skipped when over its limit; beyond it the
/// session ends instead of reading on.
pub(crate) const MAX_SKIPPED_TEXT: usize = 64 * 1024 * 1024;
pub(crate) const MAX_NAME: usize = 4096;

fn fits(width: u16, height: u16) -> bool {
    width <= MAX_DIMENSION
        && height <= MAX_DIMENSION
        && usize::from(width) * usize::from(height) <= MAX_PIXELS
}

/// The size of a rectangle with pixels.
pub(crate) fn dimensions(width: u16, height: u16) -> Result<(), VncError> {
    if width == 0 || height == 0 || !fits(width, height) {
        return Err(VncError::InvalidImageData);
    }
    Ok(())
}

/// The size of the whole desktop: one over the limit says so.
pub(crate) fn desktop(width: u16, height: u16) -> Result<(), VncError> {
    if !fits(width, height) {
        return Err(VncError::DesktopTooLarge(width, height));
    }
    dimensions(width, height)
}

/// The size of a pointer image.
pub(crate) fn cursor(width: u16, height: u16) -> Result<(), VncError> {
    if usize::from(width) * usize::from(height) > MAX_CURSOR_PIXELS {
        return Err(VncError::InvalidImageData);
    }
    dimensions(width, height)
}

/// Checks the length of a rectangle's compressed data: at most what its
/// pixels take raw plus a quarter or more (control bytes, zlib's own), and
/// never over [`MAX_COMPRESSED`].
pub(crate) fn compressed(length: usize, rect: &Rect, bytes_per_pixel: usize) -> Result<(), VncError> {
    let pixels = usize::from(rect.width) * usize::from(rect.height);
    let limit = pixels * (bytes_per_pixel + 1) + 64 * 1024;
    if length > limit.min(MAX_COMPRESSED) {
        return Err(VncError::InvalidImageData);
    }
    Ok(())
}

/// A rectangle cut into bands of whole rows, top to bottom, of at most
/// [`MAX_BAND_PIXELS`]. Only for rectangles that passed [`dimensions`].
pub(crate) fn bands(rect: Rect) -> impl Iterator<Item = Rect> {
    let rows = (MAX_BAND_PIXELS / usize::from(rect.width).max(1)).clamp(1, usize::from(u16::MAX));
    (0..rect.height).step_by(rows).map(move |top| Rect {
        // Within the desktop, so it can't wrap.
        y: rect.y + top,
        height: (rect.height - top).min(rows as u16),
        ..rect
    })
}

pub(crate) fn rectangle(rect: &Rect, screen: (u16, u16)) -> Result<(), VncError> {
    dimensions(rect.width, rect.height)?;
    if u32::from(rect.x) + u32::from(rect.width) > u32::from(screen.0)
        || u32::from(rect.y) + u32::from(rect.height) > u32::from(screen.1)
    {
        return Err(VncError::InvalidImageData);
    }
    Ok(())
}

pub(crate) async fn string<S: AsyncRead + Unpin>(
    reader: &mut S,
    limit: usize,
) -> Result<String, VncError> {
    let length = reader.read_u32().await? as usize;
    if length > limit {
        return Err(VncError::General("VNC string exceeds size limit".into()));
    }
    let mut bytes = vec![0; length];
    reader.read_exact(&mut bytes).await?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Read and discard `length` bytes, a buffer at a time.
pub(crate) async fn skip<S: AsyncRead + Unpin>(reader: &mut S, mut length: usize) -> Result<(), VncError> {
    let mut buffer = [0u8; 16 * 1024];
    while length > 0 {
        let n = length.min(buffer.len());
        reader.read_exact(&mut buffer[..n]).await?;
        length -= n;
    }
    Ok(())
}
