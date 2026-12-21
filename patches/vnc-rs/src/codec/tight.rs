use crate::{PixelFormat, Rect, VncError, VncEvent};
use std::future::Future;
use std::io::Read;
use tokio::io::{AsyncRead, AsyncReadExt};
use tracing::error;

use super::{initialized_vec, zlib::ZlibReader};

#[derive(Default)]
pub struct Decoder {
    zlibs: [Option<flate2::Decompress>; 4],
    ctrl: u8,
    filter: u8,
    alpha_shift: u32,
}

impl Decoder {
    pub fn new() -> Self {
        let mut new = Self::default();
        for i in 0..4 {
            let decompressor = flate2::Decompress::new(true);
            new.zlibs[i] = Some(decompressor);
        }
        new
    }

    pub async fn decode<S, F, Fut>(
        &mut self,
        format: &PixelFormat,
        rect: &Rect,
        input: &mut S,
        output_func: &F,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
    {
        crate::limits::dimensions(rect.width, rect.height)?;
        format.validate()?;
        if format.bits_per_pixel != 32
            || format.true_color_flag == 0
            || [format.red_max, format.green_max, format.blue_max] != [255; 3]
        {
            return Err(VncError::WrongPixelFormat);
        }
        let pixel_mask = ((format.red_max as u32) << format.red_shift)
            | ((format.green_max as u32) << format.green_shift)
            | ((format.blue_max as u32) << format.blue_shift);

        self.alpha_shift = match pixel_mask {
            0xff_ff_ff_00 => 0,
            0xff_ff_00_ff => 8,
            0xff_00_ff_ff => 16,
            0x00_ff_ff_ff => 24,
            _ => return Err(VncError::WrongPixelFormat),
        };

        let ctrl = input.read_u8().await?;
        for i in 0..4 {
            if (ctrl >> i) & 1 == 1 {
                self.zlibs[i] = Some(flate2::Decompress::new(true));
            }
        }

        // Figure out filter
        self.ctrl = ctrl >> 4;

        match self.ctrl {
            8 => {
                // fill Rect
                self.fill_rect(format, rect, input, output_func).await
            }
            9 => {
                // jpeg Rect
                self.jpeg_rect(format, rect, input, output_func).await
            }
            10 => {
                // png Rect
                error!("PNG received in standard Tight rect");
                Err(VncError::InvalidImageData)
            }
            x if x & 0x8 == 0 => {
                // basic Rect
                self.basic_rect(format, rect, input, output_func).await
            }
            _ => {
                error!("Illegal tight compression received ({})", self.ctrl);
                Err(VncError::InvalidImageData)
            }
        }
    }

    async fn read_data<S>(&mut self, input: &mut S) -> Result<Vec<u8>, VncError>
    where
        S: AsyncRead + Unpin,
    {
        let len = {
            let mut len;
            let mut byte = input.read_u8().await? as usize;
            len = byte & 0x7f;
            if byte & 0x80 == 0x80 {
                byte = input.read_u8().await? as usize;
                len |= (byte & 0x7f) << 7;

                if byte & 0x80 == 0x80 {
                    byte = input.read_u8().await? as usize;
                    len |= byte << 14;
                }
            }
            len
        };
        let mut data = initialized_vec(len);
        input.read_exact(&mut data).await?;
        Ok(data)
    }

    async fn fill_rect<S, F, Fut>(
        &mut self,
        format: &PixelFormat,
        rect: &Rect,
        input: &mut S,
        output_func: &F,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
    {
        let mut color = [0; 3];
        input.read_exact(&mut color).await?;
        let bpp = format.bits_per_pixel as usize / 8;
        let true_color = to_true_color(format, self.alpha_shift, &color);

        for band in crate::limits::bands(*rect) {
            let pixels = band.width as usize * band.height as usize;
            let mut image = Vec::with_capacity(pixels * bpp);
            for _ in 0..pixels {
                image.extend_from_slice(&true_color);
            }
            output_func(VncEvent::RawImage(band, image)).await?;
        }
        Ok(())
    }

    async fn jpeg_rect<S, F, Fut>(
        &mut self,
        _format: &PixelFormat,
        rect: &Rect,
        input: &mut S,
        output_func: &F,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
    {
        let data = self.read_data(input).await?;
        output_func(VncEvent::JpegImage(*rect, data)).await?;
        Ok(())
    }

    async fn basic_rect<S, F, Fut>(
        &mut self,
        format: &PixelFormat,
        rect: &Rect,
        input: &mut S,
        output_func: &F,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
    {
        self.filter = {
            if self.ctrl & 0x4 == 4 {
                input.read_u8().await?
            } else {
                0
            }
        };

        let stream_id = self.ctrl & 0x3;
        match self.filter {
            0 => {
                // copy filter
                self.copy_filter(stream_id, format, rect, input, output_func)
                    .await
            }
            1 => {
                // palette
                self.palette_filter(stream_id, format, rect, input, output_func)
                    .await
            }
            2 => {
                // gradient
                self.gradient_filter(stream_id, format, rect, input, output_func)
                    .await
            }
            _ => {
                error!("Illegal tight filter received (filter: {})", self.filter);
                Err(VncError::InvalidImageData)
            }
        }
    }

    async fn copy_filter<S, F, Fut>(
        &mut self,
        stream: u8,
        format: &PixelFormat,
        rect: &Rect,
        input: &mut S,
        output_func: &F,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
    {
        let alpha_shift = self.alpha_shift;
        let row_size = rect.width as usize * 3;
        self.decode_rows(stream, rect, row_size, input, output_func, |data, image| {
            for color in data.chunks_exact(3) {
                image.extend_from_slice(&to_true_color(format, alpha_shift, color));
            }
            Ok(())
        })
        .await
    }

    async fn palette_filter<S, F, Fut>(
        &mut self,
        stream: u8,
        format: &PixelFormat,
        rect: &Rect,
        input: &mut S,
        output_func: &F,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
    {
        let num_colors = input.read_u8().await? as usize + 1;
        if num_colors < 2 {
            return Err(VncError::InvalidImageData);
        }
        let mut colors = initialized_vec(num_colors * 3);
        input.read_exact(&mut colors).await?;
        let palette: Vec<[u8; 4]> = colors
            .chunks_exact(3)
            .map(|color| to_true_color(format, self.alpha_shift, color))
            .collect();

        let width = rect.width as usize;
        if num_colors == 2 {
            // One bit per pixel, each row padded to a whole byte.
            let row_size = width.div_ceil(8);
            self.decode_rows(stream, rect, row_size, input, output_func, |data, image| {
                for row in data.chunks_exact(row_size) {
                    for x in 0..width {
                        let index = (row[x / 8] >> (7 - x % 8)) & 0x01;
                        image.extend_from_slice(&palette[index as usize]);
                    }
                }
                Ok(())
            })
            .await
        } else {
            self.decode_rows(stream, rect, width, input, output_func, |data, image| {
                for index in data {
                    let color = palette
                        .get(*index as usize)
                        .ok_or(VncError::InvalidImageData)?;
                    image.extend_from_slice(color);
                }
                Ok(())
            })
            .await
        }
    }

    async fn gradient_filter<S, F, Fut>(
        &mut self,
        stream: u8,
        format: &PixelFormat,
        rect: &Rect,
        input: &mut S,
        output_func: &F,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
    {
        let row_size = rect.width as usize * 3;
        let row_len = row_size + 3;
        // Kept from one band to the next.
        let mut prev_row = vec![0_u16; row_len];
        let mut this_row = vec![0_u16; row_len];
        let max = [format.red_max, format.green_max, format.blue_max];
        let shift = [format.red_shift, format.green_shift, format.blue_shift];
        self.decode_rows(stream, rect, row_size, input, output_func, |data, image| {
            for row in data.chunks_exact(row_size) {
                for (x, rgb) in (3..row_len).step_by(3).zip(row.chunks_exact(3)) {
                    let mut color = 0;
                    for index in 0..3 {
                        let d = prev_row[index + x] as i32 + this_row[index + x - 3] as i32
                            - prev_row[index + x - 3] as i32;
                        let converted = d.clamp(0, max[index] as i32) as u16;
                        this_row[index + x] = (converted + rgb[index] as u16) & max[index];
                        color |= (this_row[x + index] as u32 & max[index] as u32) << shift[index];
                    }
                    image.extend_from_slice(&color.to_le_bytes());
                }
                std::mem::swap(&mut prev_row, &mut this_row);
            }
            Ok(())
        })
        .await
    }

    /// Read the filtered rows of `rect` (`row_size` bytes each), and turn them
    /// into pixels with `convert`, a band at a time: a small message can stand
    /// for the whole desktop, which is never held at once.
    async fn decode_rows<S, F, Fut, C>(
        &mut self,
        stream: u8,
        rect: &Rect,
        row_size: usize,
        input: &mut S,
        output_func: &F,
        mut convert: C,
    ) -> Result<(), VncError>
    where
        S: AsyncRead + Unpin,
        F: Fn(VncEvent) -> Fut,
        Fut: Future<Output = Result<(), VncError>>,
        C: FnMut(&[u8], &mut Vec<u8>) -> Result<(), VncError>,
    {
        let pixels = |band: &Rect| band.width as usize * band.height as usize * 4;
        let uncompressed_size = rect.height as usize * row_size;
        if uncompressed_size < 12 {
            // Too short to be worth compressing.
            let mut data = initialized_vec(uncompressed_size);
            input.read_exact(&mut data).await?;
            let mut image = Vec::with_capacity(pixels(rect));
            convert(&data, &mut image)?;
            return output_func(VncEvent::RawImage(*rect, image)).await;
        }
        let compressed = self.read_data(input).await?;
        let mut reader = ZlibReader::new(
            self.zlibs[stream as usize]
                .take()
                .ok_or(VncError::InvalidImageData)?,
            &compressed,
        );
        let mut data = Vec::new();
        for band in crate::limits::bands(*rect) {
            data.resize(band.height as usize * row_size, 0);
            reader.read_exact(&mut data)?;
            let mut image = Vec::with_capacity(pixels(&band));
            convert(&data, &mut image)?;
            output_func(VncEvent::RawImage(band, image)).await?;
        }
        self.zlibs[stream as usize] = Some(reader.into_inner()?);
        Ok(())
    }
}

fn to_true_color(format: &PixelFormat, alpha_shift: u32, color: &[u8]) -> [u8; 4] {
    let alpha = 255;
    // always rgb
    (((color[0] as u32 & format.red_max as u32) << format.red_shift)
        | ((color[1] as u32 & format.green_max as u32) << format.green_shift)
        | ((color[2] as u32 & format.blue_max as u32) << format.blue_shift)
        | ((alpha as u32) << alpha_shift))
        .to_le_bytes()
}
