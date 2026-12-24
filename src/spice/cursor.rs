//! The cursor channel: the shape of the guest's pointer, which SPICE leaves
//! out of the picture. The pane draws it where the mouse is. A pointer that
//! was hidden is seen again when it moves.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use anyhow::{Result, bail};

use super::link::{Fields, Incoming};
use crate::remote::{Remote, RemoteCursor};

mod msg {
    pub const INIT: u16 = 101;
    pub const RESET: u16 = 102;
    pub const SET: u16 = 103;
    pub const MOVE: u16 = 104;
    pub const HIDE: u16 = 105;
    pub const INVAL_ONE: u16 = 107;
    pub const INVAL_ALL: u16 = 108;
}

const MAX_SIDE: usize = 512;
const MAX_KEPT: usize = 1024;
const MAX_KEPT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Default)]
struct Cursors {
    kept: HashMap<u64, Arc<RemoteCursor>>,
}

impl Cursors {
    /// A shape in a message; `None` if it has none.
    fn read(&mut self, f: &mut Fields) -> Result<Option<Arc<RemoteCursor>>> {
        const NONE: u16 = 1;
        const KEEP: u16 = 2;
        const KEPT: u16 = 4;
        let flags = f.u16()?;
        if flags & NONE != 0 {
            return Ok(None);
        }
        let (id, kind) = (f.u64()?, f.u8()?);
        let (w, h) = (usize::from(f.u16()?), usize::from(f.u16()?));
        let (hot_x, hot_y) = (u32::from(f.u16()?), u32::from(f.u16()?));
        if flags & KEPT != 0 {
            return Ok(self.kept.get(&id).cloned());
        }
        if w > MAX_SIDE || h > MAX_SIDE {
            bail!("SPICE: pointer of {w}×{h}");
        }
        let shape = Arc::new(RemoteCursor {
            width: w as u32,
            height: h as u32,
            hot_x,
            hot_y,
            bgra: pixels(kind, w, h, f.rest())?,
            generation: 0,
        });
        if flags & KEEP != 0 {
            let bytes: usize = self.kept.values().map(|c| c.bgra.len()).sum();
            if self.kept.len() >= MAX_KEPT || bytes + shape.bgra.len() > MAX_KEPT_BYTES {
                self.kept.clear();
            }
            self.kept.insert(id, shape.clone());
        }
        Ok(Some(shape))
    }
}

/// The pixels of a pointer, in BGRA.
fn pixels(kind: u8, w: usize, h: usize, data: &[u8]) -> Result<Vec<u8>> {
    const ALPHA: u8 = 0;
    const MONO: u8 = 1;
    const COLOR4: u8 = 2;
    const COLOR8: u8 = 3;
    const COLOR16: u8 = 4;
    const COLOR24: u8 = 5;
    const COLOR32: u8 = 6;
    let mut f = Fields::new(data);
    let mask_row = w.div_ceil(8);
    let bit = |mask: &[u8], x: usize, y: usize| mask[y * mask_row + x / 8] >> (7 - x % 8) & 1 != 0;
    let mut out = Vec::with_capacity(w * h * 4);
    if kind == ALPHA {
        out.extend_from_slice(f.take(w * h * 4)?);
        // From Linux the colors come multiplied by their opacity, which
        // would darken the edges; a color above it says they don't.
        if out.as_chunks::<4>().0.iter().all(|p| p[..3].iter().all(|c| *c <= p[3])) {
            for p in out.as_chunks_mut::<4>().0 {
                let a = u32::from(p[3]);
                for c in &mut p[..3] {
                    *c = (u32::from(*c) * 255).checked_div(a).unwrap_or(0) as u8;
                }
            }
        }
        return Ok(out);
    }
    if kind == MONO {
        let (and, xor) = (f.take(mask_row * h)?, f.take(mask_row * h)?);
        for y in 0..h {
            for x in 0..w {
                out.extend_from_slice(&match (bit(and, x, y), bit(xor, x, y)) {
                    (false, false) => [0, 0, 0, 255],
                    (false, true) => [255, 255, 255, 255],
                    (true, false) => [0; 4],
                    // It turns around what is below: a gray shows on anything.
                    (true, true) => [128, 128, 128, 255],
                });
            }
        }
        return Ok(out);
    }
    let bits = match kind {
        COLOR4 => 4,
        COLOR8 => 8,
        COLOR16 => 16,
        COLOR24 => 24,
        COLOR32 => 32,
        k => bail!("SPICE: pointer of kind {k}"),
    };
    let row = (w * bits).div_ceil(8);
    let colors = f.take(row * h)?;
    let palette = match kind {
        COLOR4 => f.take(16 * 4)?,
        COLOR8 => f.take(256 * 4)?,
        _ => &[],
    };
    let mask = f.take(mask_row * h)?;
    for y in 0..h {
        let row = &colors[y * row..][..row];
        for x in 0..w {
            let c = match kind {
                COLOR4 | COLOR8 => {
                    let i = if kind == COLOR8 {
                        usize::from(row[x])
                    } else {
                        usize::from(row[x / 2] >> (4 * (1 - x % 2)) & 15)
                    };
                    [palette[i * 4], palette[i * 4 + 1], palette[i * 4 + 2]]
                }
                COLOR16 => {
                    let v = u16::from_le_bytes([row[x * 2], row[x * 2 + 1]]);
                    [v, v >> 5, v >> 10].map(|c| ((c & 31) << 3) as u8)
                }
                _ => {
                    let at = x * bits / 8;
                    [row[at], row[at + 1], row[at + 2]]
                }
            };
            let hidden = bit(mask, x, y);
            out.extend_from_slice(&if hidden && c == [0; 3] {
                [0; 4]
            } else {
                [c[0], c[1], c[2], 255]
            });
        }
    }
    Ok(out)
}

/// The pointer as the guest has it.
struct Pointer {
    remote: Arc<Remote>,
    kept: Cursors,
    /// The last shape, also while it is hidden.
    shape: Option<Arc<RemoteCursor>>,
    hidden: bool,
}

impl Pointer {
    fn new(remote: Arc<Remote>) -> Self {
        let p = Pointer {
            remote,
            kept: Cursors::default(),
            shape: None,
            hidden: false,
        };
        p.show();
        p
    }

    fn show(&self) {
        // Without a shape the guest paints its own, if any: the Mac's stays.
        // A program that hides it (a video, a game) wants none at all.
        let default = self.shape.is_none() && !self.hidden;
        let shape = self
            .shape
            .as_ref()
            .filter(|s| !self.hidden && s.width > 0 && s.height > 0)
            .map(|s| RemoteCursor {
                generation: self.remote.cursor_gen.fetch_add(1, Ordering::Relaxed) + 1,
                ..(**s).clone()
            });
        self.remote.set_pointer(shape, default);
    }

    fn handle(&mut self, kind: u16, body: &[u8]) -> Result<()> {
        let mut f = Fields::new(body);
        match kind {
            msg::INIT | msg::SET => {
                // Its place, and in the first one its trail.
                f.take(if kind == msg::INIT { 4 + 2 + 2 } else { 4 })?;
                self.hidden = f.u8()? == 0;
                self.shape = self.kept.read(&mut f)?;
                self.show();
            }
            msg::HIDE => {
                self.hidden = true;
                self.show();
            }
            // There is no "show": a hidden one is seen again when it moves.
            // The other moves are the Mac's own, or follow them.
            msg::MOVE if self.hidden => {
                self.hidden = false;
                self.show();
            }
            msg::RESET => {
                self.kept.kept.clear();
                (self.shape, self.hidden) = (None, false);
                self.show();
            }
            msg::INVAL_ONE => {
                self.kept.kept.remove(&f.u64()?);
            }
            msg::INVAL_ALL => self.kept.kept.clear(),
            _ => {}
        }
        Ok(())
    }
}

/// Follow the pointer's shape until the channel fails.
pub async fn run(mut channel: Incoming, remote: Arc<Remote>) -> Result<()> {
    let mut pointer = Pointer::new(remote);
    loop {
        let (kind, body) = channel.next().await?;
        pointer.handle(kind, &body)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pointer_shapes() {
        // Straight: a color above its opacity. Multiplied: undone.
        let straight = [200, 200, 200, 128, 0, 0, 0, 0];
        assert_eq!(pixels(0, 2, 1, &straight).unwrap(), straight);
        assert_eq!(pixels(0, 1, 1, &[64, 0, 128, 128]).unwrap(), [127, 0, 255, 128]);
        // One pixel of each kind: black, white, nothing, turned around.
        let mono = pixels(1, 4, 1, &[0b0011_0000, 0b0101_0000]).unwrap();
        assert_eq!(
            mono.as_chunks::<4>().0,
            [[0, 0, 0, 255], [255, 255, 255, 255], [0; 4], [128, 128, 128, 255]]
        );
        let color = pixels(6, 2, 1, &[1, 2, 3, 0, 0, 0, 0, 0, 0b0100_0000]).unwrap();
        assert_eq!(color, [1, 2, 3, 255, 0, 0, 0, 0]);
        assert!(pixels(6, 2, 1, &[0; 8]).is_err());
        assert!(pixels(9, 1, 1, &[0; 8]).is_err());
    }

    /// Windows hides it while one types, and moves it to show it again.
    #[test]
    fn a_hidden_pointer_comes_back_when_it_moves() {
        let (wake, _woken) = flume::unbounded();
        let (remote, _input) = Remote::new(wake);
        let mut p = Pointer::new(remote.clone());
        let seen = || remote.cursor.lock().unwrap().as_ref().map(|c| c.bgra[0]);
        // One pixel of color `c`, at a place.
        let set = |visible: u8, c: u8| {
            let mut m = vec![0, 0, 0, 0, visible, 0, 0];
            m.extend([0; 8]);
            m.extend([0, 1, 0, 1, 0, 0, 0, 0, 0, c, 0, 0, 255]);
            m
        };
        p.handle(msg::SET, &set(1, 5)).unwrap();
        assert_eq!(seen(), Some(5));
        p.handle(msg::HIDE, &[]).unwrap();
        assert_eq!(seen(), None);
        p.handle(msg::MOVE, &[0; 4]).unwrap();
        assert_eq!(seen(), Some(5));
        // Moving one that is seen changes nothing.
        let generation = remote.cursor_gen.load(Ordering::Relaxed);
        p.handle(msg::MOVE, &[1; 4]).unwrap();
        assert_eq!(remote.cursor_gen.load(Ordering::Relaxed), generation);
        p.handle(msg::SET, &set(0, 6)).unwrap();
        assert_eq!(seen(), None);
        p.handle(msg::MOVE, &[0; 4]).unwrap();
        assert_eq!(seen(), Some(6));
        p.handle(msg::HIDE, &[]).unwrap();
        p.handle(msg::RESET, &[]).unwrap();
        p.handle(msg::MOVE, &[0; 4]).unwrap();
        assert_eq!(seen(), None);
    }
}
