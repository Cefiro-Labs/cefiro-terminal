//! Where a remote desktop's picture is in its pane and which of its pixels
//! is under the mouse ([`Placement`]). At actual size it pans with the
//! pointer, so the same point of the window is a different pixel after each
//! move: the drag that picks text to copy ([`TextDrag`]) is kept in the
//! picture's pixels.

use gpui::{Bounds, Pixels, Point, point, px, size};

/// The picture in its pane, as last painted.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Placement {
    pane: Bounds<Pixels>,
    image: (f32, f32),
    scale: f32,
}

impl Placement {
    /// `actual_size`: one remote pixel per point, instead of fitted. `None`
    /// without a picture or a pane to put it in.
    pub fn new(pane: Bounds<Pixels>, image: (u32, u32), actual_size: bool) -> Option<Self> {
        let (pw, ph) = (f32::from(pane.size.width), f32::from(pane.size.height));
        let (w, h) = (image.0 as f32, image.1 as f32);
        if w <= 0.0 || h <= 0.0 || pw <= 0.0 || ph <= 0.0 {
            return None;
        }
        let scale = if actual_size { 1.0 } else { (pw / w).min(ph / h) };
        Some(Self {
            pane,
            image: (w, h),
            scale,
        })
    }

    /// Points per remote pixel.
    pub fn scale(&self) -> f32 {
        self.scale
    }

    /// The whole picture, with the mouse there; what doesn't fit is outside
    /// the pane.
    pub fn rect(&self, mouse: Point<Pixels>) -> Bounds<Pixels> {
        let (pw, ph) = (f32::from(self.pane.size.width), f32::from(self.pane.size.height));
        let (w, h) = (self.image.0 * self.scale, self.image.1 * self.scale);
        let x = pan_offset(pw, w, f32::from(mouse.x - self.pane.origin.x) / pw);
        let y = pan_offset(ph, h, f32::from(mouse.y - self.pane.origin.y) / ph);
        let origin = point(self.pane.origin.x + px(x), self.pane.origin.y + px(y));
        Bounds::new(origin, size(px(w), px(h)))
    }

    /// The part of the pane with picture on it, wherever the mouse is.
    pub fn visible(&self) -> Bounds<Pixels> {
        self.rect(self.pane.origin).intersect(&self.pane)
    }

    /// The point of the picture under the mouse, in its pixels; at its edge
    /// when the mouse is outside.
    pub fn pixel(&self, mouse: Point<Pixels>) -> (f32, f32) {
        let rect = self.rect(mouse);
        (
            (f32::from(mouse.x - rect.origin.x) / self.scale).clamp(0.0, self.image.0),
            (f32::from(mouse.y - rect.origin.y) / self.scale).clamp(0.0, self.image.1),
        )
    }
}

/// Where a picture of length `content` starts inside `view`: centred when it
/// fits, else panned so `pointer` (0..1 across the view) shows that part.
fn pan_offset(view: f32, content: f32, pointer: f32) -> f32 {
    if content <= view {
        (view - content) / 2.0
    } else {
        -(content - view) * pointer.clamp(0.0, 1.0)
    }
}

/// How far the mouse has to go for a press to be a drag, in points.
const DRAG_DISTANCE: f32 = 4.0;
/// No text is thinner than this, in remote pixels.
const MIN_TEXT: u32 = 3;

/// A press that copies the text it is dragged over. Until the mouse moves
/// it may still be a click.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct TextDrag {
    pressed: Point<Pixels>,
    from: (f32, f32),
    to: (f32, f32),
    dragged: bool,
}

impl TextDrag {
    pub fn new(mouse: Point<Pixels>, picture: &Placement) -> Self {
        let at = picture.pixel(mouse);
        Self {
            pressed: mouse,
            from: at,
            to: at,
            dragged: false,
        }
    }

    pub fn move_to(&mut self, mouse: Point<Pixels>, picture: &Placement) {
        self.to = picture.pixel(mouse);
        let (dx, dy) = (f32::from(mouse.x - self.pressed.x), f32::from(mouse.y - self.pressed.y));
        self.dragged |= dx.hypot(dy) >= DRAG_DISTANCE;
    }

    /// It is a drag, no longer a click (also if the mouse comes back).
    pub fn dragged(&self) -> bool {
        self.dragged
    }

    /// What is selected, on the window.
    pub fn rect(&self, picture: Bounds<Pixels>, scale: f32) -> Bounds<Pixels> {
        let at = |(x, y): (f32, f32)| point(picture.origin.x + px(x * scale), picture.origin.y + px(y * scale));
        let (a, b) = (at(self.from), at(self.to));
        Bounds::from_corners(point(a.x.min(b.x), a.y.min(b.y)), point(a.x.max(b.x), a.y.max(b.y)))
    }

    /// The remote pixels selected: x, y, width, height. `None` when no text
    /// fits there.
    pub fn crop(&self) -> Option<(u32, u32, u32, u32)> {
        let (x, w) = span(self.from.0, self.to.0);
        let (y, h) = span(self.from.1, self.to.1);
        (w >= MIN_TEXT && h >= MIN_TEXT).then_some((x, y, w, h))
    }
}

/// The whole pixels between two edges: the first and how many.
fn span(a: f32, b: f32) -> (u32, u32) {
    let start = a.min(b).floor() as u32;
    (start, a.max(b).ceil() as u32 - start)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(x: f32, y: f32) -> Point<Pixels> {
        point(px(x), px(y))
    }

    /// A pane of 1000×500 points at (200, 100).
    fn placed(image: (u32, u32), actual_size: bool) -> Placement {
        let pane = Bounds::new(at(200.0, 100.0), size(px(1000.0), px(500.0)));
        Placement::new(pane, image, actual_size).expect("placed")
    }

    #[test]
    fn remote_desktop_panning() {
        // Fits: centred. Doesn't fit: the pointer's side is shown.
        assert_eq!(pan_offset(100.0, 60.0, 0.9), 20.0);
        assert_eq!(pan_offset(100.0, 300.0, 0.0), 0.0);
        assert_eq!(pan_offset(100.0, 300.0, 1.0), -200.0);
        assert_eq!(pan_offset(100.0, 300.0, 0.5), -100.0);
    }

    #[test]
    fn pixel_under_the_mouse() {
        // Fitted to the pane: half size, centred between two bands.
        let p = placed((1000, 1000), false);
        assert_eq!(p.scale(), 0.5);
        let visible = Bounds::new(at(450.0, 100.0), size(px(500.0), px(500.0)));
        assert_eq!((p.visible(), p.rect(at(0.0, 0.0))), (visible, visible));
        // (mouse, pixel): inside, on the left band, past the bottom right.
        for (mouse, pixel) in [
            (at(700.0, 350.0), (500.0, 500.0)),
            (at(210.0, 200.0), (0.0, 200.0)),
            (at(1300.0, 700.0), (1000.0, 1000.0)),
        ] {
            assert_eq!(p.pixel(mouse), pixel, "{mouse:?}");
        }

        // Actual size, wider than the pane: each side of the pane shows that
        // side of the picture, and in between it goes in proportion.
        let p = placed((4000, 300), true);
        assert_eq!(p.visible(), Bounds::new(at(200.0, 200.0), size(px(1000.0), px(300.0))));
        for (mouse, pixel) in [
            (at(200.0, 200.0), (0.0, 0.0)),
            (at(450.0, 350.0), (1000.0, 150.0)),
            (at(700.0, 350.0), (2000.0, 150.0)),
            (at(1200.0, 500.0), (4000.0, 300.0)),
        ] {
            assert_eq!(p.pixel(mouse), pixel, "{mouse:?}");
            // The picture is drawn with that pixel under the mouse.
            let r = p.rect(mouse);
            assert_eq!(
                at(f32::from(r.origin.x) + pixel.0, f32::from(r.origin.y) + pixel.1),
                mouse
            );
        }
        assert_eq!(Placement::new(p.pane, (0, 10), true), None);
        assert_eq!(Placement::new(Bounds::default(), (10, 10), true), None);
    }

    /// At actual size the picture pans during the drag: what is copied is
    /// what was under the mouse at the press and at the release.
    #[test]
    fn drag_at_actual_size() {
        let p = placed((4000, 2000), true);
        let mut d = TextDrag::new(at(300.0, 200.0), &p);
        d.move_to(at(600.0, 220.0), &p);
        // 100 of 1000 points are 400 of 4000 pixels; 400 points, 1600.
        assert_eq!(d.crop(), Some((400, 400, 1200, 80)));
        // Drawn from the first pixel, now panned, to the mouse.
        let on_window = d.rect(p.rect(at(600.0, 220.0)), p.scale());
        assert_eq!(on_window.bottom_right(), at(600.0, 220.0));
        assert_eq!(on_window.size, size(px(1200.0), px(80.0)));
        // Backwards, and past the edge of the pane.
        d.move_to(at(0.0, 0.0), &p);
        assert_eq!(d.crop(), Some((0, 0, 400, 400)));
        d.move_to(at(5000.0, 5000.0), &p);
        assert_eq!(d.crop(), Some((400, 400, 3600, 1600)));
    }

    #[test]
    fn click_or_drag() {
        let p = placed((1000, 500), false);
        let mut d = TextDrag::new(at(300.0, 200.0), &p);
        assert!(!d.dragged());
        d.move_to(at(302.0, 202.0), &p);
        assert!(!d.dragged(), "the hand shakes a little on a click");
        d.move_to(at(304.0, 200.0), &p);
        assert!(d.dragged());
        // Coming back doesn't make it a click, but there is nothing to read.
        d.move_to(at(301.0, 260.0), &p);
        assert!(d.dragged());
        assert_eq!(d.crop(), None);
    }
}
