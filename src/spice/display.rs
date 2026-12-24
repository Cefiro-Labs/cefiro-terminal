//! The display channel: asks for the picture in a way `picture.rs` reads,
//! passes what arrives to the [`Canvas`] and copies what changed to the
//! screen the pane shows.

use std::sync::Arc;
use std::sync::atomic::{AtomicI32, Ordering};
use std::time::Duration;

use anyhow::Result;
use tokio::time::Instant;

use super::canvas::{CACHE_PIXELS, Canvas, Rect};
use super::link::{Fields, Incoming, Outgoing};
use crate::remote::Remote;

/// Capabilities announced: video of changing size, and which part of the
/// surface is the monitor.
pub const CAPS: u32 = 1 | 1 << 1;
/// Of the server: the compression can be chosen. Without it nothing says
/// that the picture comes as `picture.rs` reads it.
pub const CAN_CHOOSE: u32 = 1 << 6;
/// LZ for drawings and text, QUIC for photographs and for what LZ can't
/// take: rows with more than the picture, as Linux sends any change that
/// isn't the whole width. With LZ alone those come uncompressed.
const AUTO_LZ: u8 = 3;

mod msg {
    pub const C_INIT: u16 = 101;
    pub const C_COMPRESSION: u16 = 103;
    pub const MONITORS: u16 = 317;
}

/// While pictures keep coming, the pane sees them at least this often.
const FRAME: Duration = Duration::from_millis(33);

/// The corner of the screen shown, for the pointer: where the monitor is in
/// a surface bigger than it.
#[derive(Default)]
pub struct Origin(AtomicI32, AtomicI32);

impl Origin {
    pub fn get(&self) -> (i32, i32) {
        (self.0.load(Ordering::Relaxed), self.1.load(Ordering::Relaxed))
    }
}

struct Shown {
    canvas: Canvas,
    /// The guest's first monitor.
    monitor: Option<Rect>,
    /// The part of the screen in the pane.
    part: Rect,
    origin: Arc<Origin>,
    remote: Arc<Remote>,
}

impl Shown {
    fn flush(&mut self) {
        let Some((w, h)) = self.canvas.size() else { return };
        let whole = Rect::of_size(w, h);
        // Until the guest says where its new monitor is, all of it.
        let part = self
            .monitor
            .filter(|m| !m.is_empty() && m.and(&whole) == *m)
            .unwrap_or(whole);
        let mut damage = self.canvas.take_damage();
        let first = !self.remote.is_active();
        if part.is_empty() || (damage.is_empty() && part == self.part && !first) {
            return;
        }
        let (pw, ph) = (part.width() as usize, part.height() as usize);
        {
            let mut screen = self.remote.screen.lock().unwrap_or_else(|e| e.into_inner());
            if (screen.width as usize, screen.height as usize) != (pw, ph) {
                screen.resize(pw as u32, ph as u32);
            }
            if part != self.part || first {
                damage = part;
            }
            let r = damage.and(&part);
            if !r.is_empty() {
                let bytes = r.width() as usize * 4;
                for y in r.top..r.bottom {
                    let at = ((y - part.top) as usize * pw + (r.left - part.left) as usize) * 4;
                    let row = self.canvas.row(y as usize, r.left as usize, r.right as usize);
                    let to = screen.bgra[at..at + bytes].as_chunks_mut::<4>().0;
                    for (to, from) in to.iter_mut().zip(row) {
                        *to = (from | 0xff00_0000).to_le_bytes();
                    }
                }
            }
        }
        self.part = part;
        self.origin.0.store(part.left, Ordering::Relaxed);
        self.origin.1.store(part.top, Ordering::Relaxed);
        if first {
            self.remote.set_active(true);
        } else {
            self.remote.changed();
        }
    }

    fn monitors(&mut self, body: &[u8]) -> Result<()> {
        let mut f = Fields::new(body);
        let (n, _max) = (f.u16()?, f.u16()?);
        self.monitor = None;
        if n > 0 {
            let (_id, _surface) = (f.u32()?, f.u32()?);
            let (w, h, x, y) = (f.u32()?, f.u32()?, f.u32()?, f.u32()?);
            if [w, h, x, y].iter().all(|v| *v <= 1 << 16) {
                self.monitor = Some(Rect {
                    left: x as i32,
                    top: y as i32,
                    right: (x + w) as i32,
                    bottom: (y + h) as i32,
                });
            }
        }
        Ok(())
    }
}

/// Show the screen until the channel fails. It draws while it waits for
/// nothing: it takes a thread of its own, not one of the runtime's.
pub async fn run(mut channel: Incoming, out: Outgoing, remote: Arc<Remote>, origin: Arc<Origin>) -> Result<()> {
    // Before anything is drawn: the first picture already comes like this.
    out.send(msg::C_COMPRESSION, &[AUTO_LZ]);
    let mut init = vec![1u8];
    init.extend_from_slice(&CACHE_PIXELS.to_le_bytes());
    // No dictionary shared between images (GLZ).
    init.extend_from_slice(&[1, 0, 0, 0, 0]);
    out.send(msg::C_INIT, &init);

    let mut shown = Shown {
        canvas: Canvas::default(),
        monitor: None,
        part: Rect::default(),
        origin,
        remote,
    };
    let mut flushed = Instant::now();
    let mut pending = false;
    loop {
        let (kind, body) = {
            let next = channel.next();
            tokio::pin!(next);
            // What is drawn doesn't wait for a big image still on its way.
            tokio::select! {
                biased;
                m = &mut next => m?,
                _ = tokio::time::sleep_until(flushed + FRAME), if pending => {
                    shown.flush();
                    flushed = Instant::now();
                    next.await?
                }
            }
        };
        if kind == msg::MONITORS {
            shown.monitors(&body)?;
        } else {
            shown.canvas.handle(kind, &body)?;
        }
        // Several at once when they come together.
        pending = channel.has_more() && flushed.elapsed() <= FRAME;
        if !pending {
            shown.flush();
            flushed = Instant::now();
        }
    }
}
