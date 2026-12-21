//! Multi-line text field (snippet bodies) in the monospace font, with the
//! same macOS text input as [`crate::text_input::TextInput`] (dead keys,
//! accents popup, IME), selection with the keyboard and the mouse,
//! clipboard, undo and scrolling. Lines never wrap: the view scrolls to keep
//! the caret in sight. Return inserts a line break, ⌘Return submits, Escape
//! cancels and Tab moves the focus, all reported as
//! [`crate::text_input::InputEvent`]s.

use std::ops::Range;

use gpui::*;

use crate::text_input::InputEvent;
use crate::theme::{theme, to_hsla};

const FONT_SIZE: f32 = 12.5;
const LINE_H: f32 = 18.;
const PAD: f32 = 8.;

impl EventEmitter<InputEvent> for TextArea {}

pub struct TextArea {
    focus: FocusHandle,
    text: String,
    /// Cursor as a char index into `text`.
    cursor: usize,
    /// The other end of the selection (char index).
    anchor: Option<usize>,
    undo: Vec<(String, usize)>,
    redo: Vec<(String, usize)>,
    typing: bool,
    dragging: bool,
    marked: Option<String>,
    placeholder: SharedString,
    /// Visible lines.
    rows: usize,
    scroll_y: Pixels,
    scroll_x: Pixels,
    /// Scroll to the caret on the next paint (off after a wheel scroll).
    follow_caret: bool,
    /// Horizontal position kept while moving up and down.
    goal_x: Option<Pixels>,
    /// Last painted lines, for hit-testing and the IME.
    layout: Option<Painted>,
}

struct Painted {
    /// Each line's shape and first char index.
    lines: Vec<(ShapedLine, usize)>,
    /// Where line 0 starts, scroll included.
    origin: Point<Pixels>,
}

fn byte_at(s: &str, char_idx: usize) -> usize {
    s.char_indices().nth(char_idx).map_or(s.len(), |(b, _)| b)
}

fn utf16_to_char(s: &str, u16_idx: usize) -> usize {
    let mut acc = 0;
    for (i, c) in s.chars().enumerate() {
        if acc >= u16_idx {
            return i;
        }
        acc += c.len_utf16();
    }
    s.chars().count()
}

fn char_to_utf16(s: &str, char_idx: usize) -> usize {
    s.chars().take(char_idx).map(char::len_utf16).sum()
}

/// Char index where each line of `text` starts (one more than its `\n`s).
fn line_starts(text: &str) -> Vec<usize> {
    let mut v = vec![0];
    for (i, c) in text.chars().enumerate() {
        if c == '\n' {
            v.push(i + 1);
        }
    }
    v
}

/// Line and column (chars) of char index `idx`.
fn line_col(starts: &[usize], idx: usize) -> (usize, usize) {
    let line = starts.partition_point(|&s| s <= idx).saturating_sub(1);
    (line, idx - starts[line])
}

/// Chars in line `line` (without its `\n`).
fn line_len(starts: &[usize], total: usize, line: usize) -> usize {
    let end = starts.get(line + 1).map_or(total, |next| next - 1);
    end - starts[line]
}

impl TextArea {
    pub fn new(placeholder: impl Into<SharedString>, rows: usize, cx: &mut Context<Self>) -> Self {
        Self {
            focus: cx.focus_handle().tab_stop(true),
            text: String::new(),
            cursor: 0,
            anchor: None,
            undo: Vec::new(),
            redo: Vec::new(),
            typing: false,
            dragging: false,
            marked: None,
            placeholder: placeholder.into(),
            rows: rows.max(2),
            scroll_y: px(0.),
            scroll_x: px(0.),
            follow_caret: true,
            goal_x: None,
            layout: None,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    /// Replace the text (line breaks normalized to `\n`), caret at the start.
    pub fn set_text(&mut self, text: impl Into<String>) {
        self.text = text.into().replace("\r\n", "\n").replace('\r', "\n");
        self.cursor = 0;
        self.anchor = None;
        self.undo.clear();
        self.redo.clear();
        self.typing = false;
        self.marked = None;
        self.scroll_x = px(0.);
        self.scroll_y = px(0.);
        self.follow_caret = true;
    }

    pub fn focus(&self, window: &mut Window) {
        window.focus(&self.focus);
    }

    fn len(&self) -> usize {
        self.text.chars().count()
    }

    fn selection(&self) -> Option<Range<usize>> {
        let a = self.anchor?;
        (a != self.cursor).then(|| a.min(self.cursor)..a.max(self.cursor))
    }

    fn move_to(&mut self, pos: usize, extend: bool) {
        if !extend {
            self.anchor = None;
        } else if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        self.cursor = pos.min(self.len());
        self.typing = false;
        self.follow_caret = true;
    }

    fn edit(&mut self, typing: bool, f: impl FnOnce(&mut Self)) -> bool {
        const MAX_UNDO: usize = 200;
        let before = (self.text.clone(), self.cursor);
        f(self);
        self.follow_caret = true;
        self.goal_x = None;
        if self.text == before.0 {
            return false;
        }
        if !(typing && self.typing) {
            self.undo.push(before);
            if self.undo.len() > MAX_UNDO {
                self.undo.remove(0);
            }
        }
        self.redo.clear();
        self.typing = typing;
        true
    }

    fn undo(&mut self) -> bool {
        let Some((text, cursor)) = self.undo.pop() else {
            return false;
        };
        self.redo.push((std::mem::replace(&mut self.text, text), self.cursor));
        self.cursor = cursor;
        self.anchor = None;
        self.typing = false;
        true
    }

    fn redo(&mut self) -> bool {
        let Some((text, cursor)) = self.redo.pop() else {
            return false;
        };
        self.undo.push((std::mem::replace(&mut self.text, text), self.cursor));
        self.cursor = cursor;
        self.anchor = None;
        self.typing = false;
        true
    }

    fn changed(&mut self, cx: &mut Context<Self>) {
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    fn delete_selection(&mut self) -> bool {
        let sel = self.selection();
        self.anchor = None;
        match sel {
            Some(r) => {
                self.remove_chars(r);
                true
            }
            None => false,
        }
    }

    fn insert(&mut self, s: &str) {
        self.delete_selection();
        let s = s.replace("\r\n", "\n").replace('\r', "\n");
        let b = byte_at(&self.text, self.cursor);
        self.text.insert_str(b, &s);
        self.cursor += s.chars().count();
    }

    fn remove_chars(&mut self, range: Range<usize>) {
        let (a, b) = (byte_at(&self.text, range.start), byte_at(&self.text, range.end));
        self.text.replace_range(a..b, "");
        self.cursor = range.start;
    }

    fn word_left(&self) -> usize {
        let chars: Vec<char> = self.text.chars().collect();
        let mut i = self.cursor;
        while i > 0 && !chars[i - 1].is_alphanumeric() {
            i -= 1;
        }
        while i > 0 && chars[i - 1].is_alphanumeric() {
            i -= 1;
        }
        i
    }

    fn word_right(&self) -> usize {
        let chars: Vec<char> = self.text.chars().collect();
        let mut i = self.cursor;
        while i < chars.len() && !chars[i].is_alphanumeric() {
            i += 1;
        }
        while i < chars.len() && chars[i].is_alphanumeric() {
            i += 1;
        }
        i
    }

    fn word_at(&self, idx: usize) -> Range<usize> {
        let chars: Vec<char> = self.text.chars().collect();
        let idx = idx.min(chars.len());
        let (mut a, mut b) = (idx, idx);
        while a > 0 && chars[a - 1].is_alphanumeric() {
            a -= 1;
        }
        while b < chars.len() && chars[b].is_alphanumeric() {
            b += 1;
        }
        a..b
    }

    fn line_start(&self) -> usize {
        let starts = line_starts(&self.text);
        starts[line_col(&starts, self.cursor).0]
    }

    fn line_end(&self) -> usize {
        let starts = line_starts(&self.text);
        let line = line_col(&starts, self.cursor).0;
        starts[line] + line_len(&starts, self.len(), line)
    }

    /// The x of char index `idx` in its painted line, if painted.
    fn x_of(&self, idx: usize) -> Option<Pixels> {
        let starts = line_starts(&self.text);
        let (line, col) = line_col(&starts, idx);
        let (shaped, _) = self.layout.as_ref()?.lines.get(line)?;
        let text_line: String = self.text.chars().skip(starts[line]).take(col).collect();
        Some(shaped.x_for_index(text_line.len()))
    }

    /// The char index nearest `x` in line `line`.
    fn index_at(&self, line: usize, x: Pixels) -> usize {
        let starts = line_starts(&self.text);
        let line = line.min(starts.len() - 1);
        let len = line_len(&starts, self.len(), line);
        let Some((shaped, _)) = self.layout.as_ref().and_then(|l| l.lines.get(line)) else {
            return starts[line] + len;
        };
        let byte = shaped.closest_index_for_x(x);
        let text_line: String = self.text.chars().skip(starts[line]).take(len).collect();
        starts[line] + text_line.char_indices().take_while(|(b, _)| *b < byte).count()
    }

    /// Move one line up (`-1`) or down (`1`), keeping the column's x.
    fn vertical(&mut self, delta: isize, extend: bool) {
        let starts = line_starts(&self.text);
        let (line, _) = line_col(&starts, self.cursor);
        let goal = self.goal_x.or_else(|| self.x_of(self.cursor)).unwrap_or(px(0.));
        let target = line as isize + delta;
        let to = if target < 0 {
            0
        } else if target as usize >= starts.len() {
            self.len()
        } else {
            self.index_at(target as usize, goal)
        };
        self.move_to(to, extend);
        self.goal_x = Some(goal);
    }

    fn position_at(&self, p: Point<Pixels>) -> Option<usize> {
        let painted = self.layout.as_ref()?;
        let rel_y = f32::from(p.y - painted.origin.y);
        let line = (rel_y / LINE_H).floor().max(0.) as usize;
        Some(self.index_at(line, p.x - painted.origin.x))
    }

    fn on_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.marked.is_some() {
            return;
        }
        let k = &ev.keystroke;
        let m = k.modifiers;
        let cmd = m.platform;
        let keep_goal = matches!(k.key.as_str(), "up" | "down" | "pageup" | "pagedown");
        match k.key.as_str() {
            "enter" if cmd => cx.emit(InputEvent::Submit),
            "enter" => {
                if self.edit(false, |this| this.insert("\n")) {
                    self.changed(cx);
                }
            }
            "escape" => cx.emit(InputEvent::Cancel),
            "tab" if m.shift => window.focus_prev(),
            "tab" => window.focus_next(),
            "backspace" => {
                let changed = self.edit(false, |this| {
                    if !this.delete_selection() && this.cursor > 0 {
                        let from = if cmd {
                            let start = this.line_start();
                            if start == this.cursor { this.cursor - 1 } else { start }
                        } else if m.alt {
                            this.word_left()
                        } else {
                            this.cursor - 1
                        };
                        this.remove_chars(from..this.cursor);
                    }
                });
                if changed {
                    self.changed(cx);
                }
            }
            "delete" => {
                let changed = self.edit(false, |this| {
                    if !this.delete_selection() && this.cursor < this.len() {
                        let to = if m.alt { this.word_right() } else { this.cursor + 1 };
                        let c = this.cursor;
                        this.remove_chars(c..to);
                    }
                });
                if changed {
                    self.changed(cx);
                }
            }
            "left" => {
                let to = match self.selection() {
                    Some(sel) if !m.shift && !cmd && !m.alt => sel.start,
                    _ if cmd => self.line_start(),
                    _ if m.alt => self.word_left(),
                    _ => self.cursor.saturating_sub(1),
                };
                self.move_to(to, m.shift);
            }
            "right" => {
                let to = match self.selection() {
                    Some(sel) if !m.shift && !cmd && !m.alt => sel.end,
                    _ if cmd => self.line_end(),
                    _ if m.alt => self.word_right(),
                    _ => self.cursor + 1,
                };
                self.move_to(to, m.shift);
            }
            "up" if cmd => self.move_to(0, m.shift),
            "down" if cmd => self.move_to(self.len(), m.shift),
            "up" => self.vertical(-1, m.shift),
            "down" => self.vertical(1, m.shift),
            "pageup" => self.vertical(-(self.rows as isize), m.shift),
            "pagedown" => self.vertical(self.rows as isize, m.shift),
            "home" => self.move_to(self.line_start(), m.shift),
            "end" => self.move_to(self.line_end(), m.shift),
            "a" if cmd => {
                self.cursor = self.len();
                self.anchor = (self.cursor > 0).then_some(0);
            }
            "z" if cmd => {
                let changed = if m.shift { self.redo() } else { self.undo() };
                if changed {
                    self.follow_caret = true;
                    self.changed(cx);
                }
            }
            "c" | "x" if cmd => {
                if let Some(sel) = self.selection() {
                    let picked: String = self.text.chars().skip(sel.start).take(sel.len()).collect();
                    cx.write_to_clipboard(ClipboardItem::new_string(picked));
                    if k.key == "x"
                        && self.edit(false, |this| {
                            this.delete_selection();
                        })
                    {
                        self.changed(cx);
                    }
                }
            }
            "v" if cmd => {
                if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text())
                    && !t.is_empty()
                    && self.edit(false, |this| this.insert(&t))
                {
                    self.changed(cx);
                }
            }
            _ => return,
        }
        if !keep_goal {
            self.goal_x = None;
        }
        cx.stop_propagation();
        cx.notify();
    }

    fn on_mouse_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus);
        self.marked = None;
        self.goal_x = None;
        let at = self.position_at(ev.position);
        match (ev.click_count, at) {
            (n, Some(at)) if n >= 3 => {
                let starts = line_starts(&self.text);
                let line = line_col(&starts, at).0;
                let start = starts[line];
                self.move_to(start, false);
                self.move_to(start + line_len(&starts, self.len(), line), true);
            }
            (2, Some(at)) => {
                let word = self.word_at(at);
                self.move_to(word.start, false);
                self.move_to(word.end, true);
            }
            (_, Some(at)) => {
                self.move_to(at, ev.modifiers.shift);
                self.dragging = true;
            }
            _ => {}
        }
        cx.stop_propagation();
        cx.notify();
    }

    fn on_mouse_move(&mut self, ev: &MouseMoveEvent, _window: &mut Window, cx: &mut Context<Self>) {
        if !self.dragging {
            return;
        }
        if ev.pressed_button != Some(MouseButton::Left) {
            self.dragging = false;
            return;
        }
        if let Some(at) = self.position_at(ev.position)
            && at != self.cursor
        {
            self.move_to(at, true);
            cx.notify();
        }
    }

    fn on_scroll(&mut self, ev: &ScrollWheelEvent, _window: &mut Window, cx: &mut Context<Self>) {
        let d = ev.delta.pixel_delta(px(LINE_H));
        self.scroll_y -= d.y;
        self.scroll_x -= d.x;
        self.follow_caret = false;
        cx.stop_propagation();
        cx.notify();
    }
}

impl Focusable for TextArea {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl EntityInputHandler for TextArea {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted: &mut Option<Range<usize>>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let a = utf16_to_char(&self.text, range.start);
        let b = utf16_to_char(&self.text, range.end).max(a);
        *adjusted = Some(char_to_utf16(&self.text, a)..char_to_utf16(&self.text, b));
        Some(self.text.chars().skip(a).take(b - a).collect())
    }

    fn selected_text_range(
        &mut self,
        _ignore: bool,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<UTF16Selection> {
        let (range, reversed) = match self.selection() {
            Some(sel) => (
                char_to_utf16(&self.text, sel.start)..char_to_utf16(&self.text, sel.end),
                self.cursor == sel.start,
            ),
            None => {
                let c = char_to_utf16(&self.text, self.cursor);
                (c..c, false)
            }
        };
        Some(UTF16Selection { range, reversed })
    }

    fn marked_text_range(&self, _w: &mut Window, _cx: &mut Context<Self>) -> Option<Range<usize>> {
        let m = self.marked.as_ref()?;
        let c = char_to_utf16(&self.text, self.cursor);
        Some(c..c + m.encode_utf16().count())
    }

    fn unmark_text(&mut self, _w: &mut Window, cx: &mut Context<Self>) {
        self.marked = None;
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let had_marked = self.marked.take().is_some();
        self.edit(true, |this| {
            if let Some(r) = range.filter(|r| !had_marked && r.start < r.end) {
                let a = utf16_to_char(&this.text, r.start).min(this.len());
                let b = utf16_to_char(&this.text, r.end).min(this.len());
                this.anchor = None;
                this.remove_chars(a..b);
            }
            this.insert(text);
        });
        self.changed(cx);
    }

    fn replace_and_mark_text_in_range(
        &mut self,
        _range: Option<Range<usize>>,
        new_text: &str,
        _sel: Option<Range<usize>>,
        _w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.edit(false, |this| {
            this.delete_selection();
        });
        self.marked = (!new_text.is_empty()).then(|| new_text.to_string());
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        _range: Range<usize>,
        _element_bounds: Bounds<Pixels>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let painted = self.layout.as_ref()?;
        let starts = line_starts(&self.text);
        let (line, _) = line_col(&starts, self.cursor);
        let x = self.x_of(self.cursor)?;
        Some(Bounds::new(
            point(painted.origin.x + x, painted.origin.y + px(line as f32 * LINE_H)),
            size(px(2.), px(LINE_H)),
        ))
    }

    fn character_index_for_point(
        &mut self,
        _p: Point<Pixels>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<usize> {
        None
    }
}

impl Render for TextArea {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let focused = self.focus.is_focused(window);
        let entity = cx.entity();
        let focus = self.focus.clone();
        let text = self.text.clone();
        let cursor = self.cursor;
        let selection = self.selection();
        let marked = self.marked.clone();
        let placeholder = self.placeholder.clone();
        let (scroll_x, scroll_y, follow) = (self.scroll_x, self.scroll_y, self.follow_caret);
        let height = px(self.rows as f32 * LINE_H + 2. * PAD);

        div()
            .id("text-area")
            .key_context("TextArea")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(|this, _, _, _| this.dragging = false))
            .on_scroll_wheel(cx.listener(Self::on_scroll))
            .h(height)
            .w_full()
            .p(px(PAD))
            .rounded(px(8.))
            .bg(crate::theme::surface_input(t))
            .border_1()
            .border_color(if focused {
                to_hsla(t.accent)
            } else {
                crate::theme::hairline_strong(t)
            })
            .cursor(CursorStyle::IBeam)
            .overflow_hidden()
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, cx| {
                        window.handle_input(&focus, ElementInputHandler::new(bounds, entity.clone()), cx);
                        let mut font = window.text_style().font();
                        font.family = crate::theme::mono_font().into();
                        let font_size = px(FONT_SIZE);
                        let line_h = px(LINE_H);
                        let run = |len: usize, color: Hsla, underline: bool| TextRun {
                            len,
                            font: font.clone(),
                            color,
                            background_color: None,
                            underline: underline.then(|| UnderlineStyle {
                                thickness: px(1.),
                                color: Some(color),
                                wavy: false,
                            }),
                            strikethrough: None,
                        };
                        let fg = to_hsla(theme().foreground);
                        if text.is_empty() && marked.is_none() {
                            let line = window.text_system().shape_line(
                                placeholder.clone(),
                                font_size,
                                &[run(placeholder.len(), to_hsla(theme().muted), false)],
                                None,
                            );
                            let _ = line.paint(bounds.origin, line_h, window, cx);
                            if focused {
                                window.paint_quad(fill(
                                    Bounds::new(bounds.origin, size(px(1.5), line_h)),
                                    to_hsla(theme().accent),
                                ));
                            }
                            let empty = window.text_system().shape_line("".into(), font_size, &[], None);
                            entity.update(cx, |this, _| {
                                this.scroll_x = px(0.);
                                this.scroll_y = px(0.);
                                this.layout = Some(Painted {
                                    lines: vec![(empty, 0)],
                                    origin: bounds.origin,
                                });
                            });
                            return;
                        }
                        let starts = line_starts(&text);
                        let total = text.chars().count();
                        let (caret_line, caret_col) = line_col(&starts, cursor);
                        let mut lines = Vec::with_capacity(starts.len());
                        let mut caret_x = px(0.);
                        let mut widest = px(0.);
                        for (i, &start) in starts.iter().enumerate() {
                            let len = line_len(&starts, total, i);
                            let content: String = text.chars().skip(start).take(len).collect();
                            // Composition text is drawn inline at the caret, underlined.
                            let (shown, runs, caret_byte) = if i == caret_line {
                                let split = byte_at(&content, caret_col);
                                let (before, after) = content.split_at(split);
                                let m = marked.clone().unwrap_or_default();
                                let mut runs = vec![run(before.len(), fg, false)];
                                if !m.is_empty() {
                                    runs.push(run(m.len(), fg, true));
                                }
                                runs.push(run(after.len(), fg, false));
                                runs.retain(|r| r.len > 0);
                                (format!("{before}{m}{after}"), runs, Some(before.len() + m.len()))
                            } else {
                                let len = content.len();
                                (content, vec![run(len, fg, false)], None)
                            };
                            let runs = if shown.is_empty() { vec![] } else { runs };
                            let shaped = window.text_system().shape_line(shown.into(), font_size, &runs, None);
                            if let Some(b) = caret_byte {
                                caret_x = shaped.x_for_index(b);
                            }
                            widest = widest.max(shaped.width);
                            lines.push((shaped, start));
                        }
                        // Keep the caret in view unless the wheel moved away from it.
                        let (w, h) = (bounds.size.width - px(2.), bounds.size.height);
                        let content_h = px(lines.len() as f32 * LINE_H);
                        let max_y = (content_h - h).max(px(0.));
                        let max_x = (widest - w).max(px(0.));
                        let (mut sx, mut sy) = (scroll_x.clamp(px(0.), max_x), scroll_y.clamp(px(0.), max_y));
                        if follow {
                            let top = px(caret_line as f32 * LINE_H);
                            if top < sy {
                                sy = top;
                            }
                            if top + line_h > sy + h {
                                sy = top + line_h - h;
                            }
                            if caret_x < sx {
                                sx = caret_x;
                            }
                            if caret_x - sx > w {
                                sx = caret_x - w;
                            }
                            sx = sx.clamp(px(0.), max_x);
                            sy = sy.clamp(px(0.), max_y);
                        }
                        let origin = point(bounds.left() - sx, bounds.top() - sy);
                        window.with_content_mask(Some(ContentMask { bounds }), |window| {
                            for (i, (shaped, start)) in lines.iter().enumerate() {
                                let y = origin.y + px(i as f32 * LINE_H);
                                if y + line_h < bounds.top() || y > bounds.bottom() {
                                    continue;
                                }
                                if let Some(sel) = selection.as_ref().filter(|_| marked.is_none()) {
                                    let len = line_len(&starts, total, i);
                                    let (a, b) = (sel.start.max(*start), sel.end.min(start + len));
                                    let content: String = text.chars().skip(*start).take(len).collect();
                                    let x0 = shaped.x_for_index(byte_at(&content, a.saturating_sub(*start)));
                                    let mut x1 = shaped.x_for_index(byte_at(&content, b.saturating_sub(*start)));
                                    // A selected line break shows as a little room after the line.
                                    if sel.end > start + len && sel.start <= start + len {
                                        x1 += px(6.);
                                    }
                                    if a <= b && x1 > x0 {
                                        window.paint_quad(fill(
                                            Bounds::new(point(origin.x + x0, y), size(x1 - x0, line_h)),
                                            to_hsla(theme().selection),
                                        ));
                                    }
                                }
                                let _ = shaped.paint(point(origin.x, y), line_h, window, cx);
                            }
                            if focused && selection.is_none() {
                                window.paint_quad(fill(
                                    Bounds::new(
                                        point(origin.x + caret_x, origin.y + px(caret_line as f32 * LINE_H)),
                                        size(px(1.5), line_h),
                                    ),
                                    to_hsla(theme().accent),
                                ));
                            }
                        });
                        entity.update(cx, |this, _| {
                            this.scroll_x = sx;
                            this.scroll_y = sy;
                            this.layout = Some(Painted { lines, origin });
                        });
                    },
                )
                .size_full(),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{line_col, line_len, line_starts};

    #[test]
    fn lines_and_columns() {
        let text = "ab\n\nñandú\n";
        let starts = line_starts(text);
        assert_eq!(starts, vec![0, 3, 4, 10]);
        let total = text.chars().count();
        assert_eq!(line_col(&starts, 0), (0, 0));
        assert_eq!(line_col(&starts, 2), (0, 2));
        assert_eq!(line_col(&starts, 3), (1, 0));
        assert_eq!(line_col(&starts, 6), (2, 2));
        assert_eq!(line_col(&starts, 10), (3, 0));
        assert_eq!(line_len(&starts, total, 0), 2);
        assert_eq!(line_len(&starts, total, 1), 0);
        assert_eq!(line_len(&starts, total, 2), 5);
        assert_eq!(line_len(&starts, total, 3), 0);
        assert_eq!(line_starts(""), vec![0]);
    }
}
