//! Single-line text field with full macOS text input (dead keys, accents
//! popup, IME), clipboard, selection (keyboard and mouse), undo, password
//! masking, an optional leading icon and room for controls drawn over its end.
//!
//! A masked field holds macOS Secure Keyboard Input (see `secure_input`)
//! while it has the focus in the active window, shown or not: it lets go
//! when the focus moves to another field, the window deactivates, or the
//! field goes away with its dialog.

use std::ops::Range;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::theme::{theme, to_hsla};

pub enum InputEvent {
    Changed,
    Submit,
    Cancel,
    Up,
    Down,
}

impl EventEmitter<InputEvent> for TextInput {}

pub struct TextInput {
    focus: FocusHandle,
    text: String,
    /// Cursor as a char index into `text`.
    cursor: usize,
    /// The other end of the selection (char index); `None` or equal to the
    /// cursor means nothing is selected.
    anchor: Option<usize>,
    /// Text and cursor before each change, for ⌘Z / ⇧⌘Z.
    undo: Vec<(String, usize)>,
    redo: Vec<(String, usize)>,
    /// The last change was typing: more typing joins the same undo step.
    typing: bool,
    dragging: bool,
    marked: Option<String>,
    placeholder: SharedString,
    masked: bool,
    revealable: bool,
    revealed: bool,
    /// Muted icon before the text (e.g. "search").
    icon: Option<&'static str>,
    /// Points kept free after the text, for controls drawn over the field.
    trailing_room: f32,
    scroll_x: Pixels,
    /// Last painted layout, for mouse hit-testing.
    layout: Option<(ShapedLine, Point<Pixels>)>,
    /// Owner token of this field's Secure Keyboard Input claim.
    secure_id: u64,
    /// The claim is held now.
    secure_on: bool,
    /// Focus and window activation watchers of a masked field (bound on first render).
    secure_subs: Vec<Subscription>,
    /// Window those watchers belong to: a tab can move to another one.
    secure_window: Option<WindowId>,
}

impl Drop for TextInput {
    fn drop(&mut self) {
        if self.secure_on {
            crate::secure_input::release(self.secure_id);
        }
    }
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

impl TextInput {
    pub fn new(placeholder: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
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
            masked: false,
            revealable: false,
            revealed: false,
            icon: None,
            trailing_room: 0.,
            scroll_x: px(0.),
            layout: None,
            secure_id: cx.entity_id().as_u64(),
            secure_on: false,
            secure_subs: Vec::new(),
            secure_window: None,
        }
    }

    /// Hold Secure Keyboard Input only while focused in the active window.
    fn sync_secure(&mut self, focused_and_active: bool) {
        let want = self.masked && focused_and_active;
        if want != self.secure_on {
            crate::secure_input::set_active(self.secure_id, want);
            self.secure_on = want;
        }
    }

    /// Watch focus and window activation once the field is in a window.
    fn bind_secure(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let id = window.window_handle().window_id();
        if !self.masked || self.secure_window == Some(id) {
            return;
        }
        self.secure_window = Some(id);
        let focus = self.focus.clone();
        self.secure_subs = vec![
            cx.on_focus(&focus, window, |this, window, _| {
                this.sync_secure(window.is_window_active());
            }),
            cx.on_blur(&focus, window, |this, _, _| this.sync_secure(false)),
            cx.observe_window_activation(window, |this, window, _| {
                let on = window.is_window_active() && this.focus.is_focused(window);
                this.sync_secure(on);
            }),
        ];
    }

    pub fn with_text(mut self, text: impl Into<String>) -> Self {
        self.set_text(text);
        self
    }

    /// Shows bullets instead of the text (passwords).
    pub fn masked(mut self) -> Self {
        self.masked = true;
        self
    }

    /// Adds a subtle eye button on masked fields to toggle visibility.
    pub fn revealable(mut self) -> Self {
        self.revealable = true;
        self
    }

    /// Shows a muted icon (by its `src/icons.rs` name) before the text.
    pub fn with_icon(mut self, name: &'static str) -> Self {
        self.icon = Some(name);
        self
    }

    /// Keeps `room` points free at the end of the field for something the
    /// owner draws over it (a shortcut hint, a clear button): the text and
    /// placeholder are cut before it.
    pub fn with_trailing_room(mut self, room: f32) -> Self {
        self.trailing_room = room;
        self
    }

    fn is_masked(&self) -> bool {
        self.masked && !self.revealed
    }

    pub fn select_all(&mut self) {
        self.cursor = self.len();
        self.anchor = (self.cursor > 0).then_some(0);
        self.typing = false;
    }

    /// Selected chars, if any.
    fn selection(&self) -> Option<Range<usize>> {
        let a = self.anchor?;
        (a != self.cursor).then(|| a.min(self.cursor)..a.max(self.cursor))
    }

    /// Move the cursor; with `extend` the selection grows from where it was.
    fn move_to(&mut self, pos: usize, extend: bool) {
        if !extend {
            self.anchor = None;
        } else if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        self.cursor = pos.min(self.len());
        self.typing = false;
    }

    /// Run a change and record an undo step if the text really changed.
    fn edit(&mut self, typing: bool, f: impl FnOnce(&mut Self)) -> bool {
        const MAX_UNDO: usize = 200;
        let before = (self.text.clone(), self.cursor);
        f(self);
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

    /// The word around a char index (double click).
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

    fn char_at_x(&self, x: Pixels) -> Option<usize> {
        let (line, origin) = self.layout.as_ref()?;
        Some(self.display_byte_to_char(line.closest_index_for_x(x - origin.x)))
    }

    pub fn set_placeholder(&mut self, p: impl Into<SharedString>) {
        self.placeholder = p.into();
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn set_text(&mut self, text: impl Into<String>) {
        self.text = text.into().replace(['\n', '\r'], " ");
        self.cursor = self.text.chars().count();
        self.anchor = None;
        self.undo.clear();
        self.redo.clear();
        self.typing = false;
    }

    pub fn focus(&self, window: &mut Window) {
        window.focus(&self.focus);
    }

    fn len(&self) -> usize {
        self.text.chars().count()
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
        let s = s.replace(['\n', '\r'], " ");
        let b = byte_at(&self.text, self.cursor);
        self.text.insert_str(b, &s);
        self.cursor += s.chars().count();
    }

    fn remove_chars(&mut self, range: Range<usize>) {
        let (a, b) = (byte_at(&self.text, range.start), byte_at(&self.text, range.end));
        self.text.replace_range(a..b, "");
        self.cursor = range.start;
    }

    /// Start of the word before the cursor (Option+Backspace / Option+Left).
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

    fn on_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.marked.is_some() {
            return;
        }
        let k = &ev.keystroke;
        let m = k.modifiers;
        let cmd = m.platform;
        match k.key.as_str() {
            "enter" if !cmd => cx.emit(InputEvent::Submit),
            "escape" => cx.emit(InputEvent::Cancel),
            "up" => cx.emit(InputEvent::Up),
            "down" => cx.emit(InputEvent::Down),
            "tab" if m.shift => window.focus_prev(),
            "tab" => window.focus_next(),
            "backspace" => {
                self.marked = None;
                let changed = self.edit(false, |this| {
                    if !this.delete_selection() && this.cursor > 0 {
                        let from = if cmd {
                            0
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
                self.marked = None;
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
                self.marked = None;
                let to = match self.selection() {
                    // Without Shift, a selection collapses to its start.
                    Some(sel) if !m.shift && !cmd && !m.alt => sel.start,
                    _ if cmd => 0,
                    _ if m.alt => self.word_left(),
                    _ => self.cursor.saturating_sub(1),
                };
                self.move_to(to, m.shift);
            }
            "right" => {
                self.marked = None;
                let to = match self.selection() {
                    Some(sel) if !m.shift && !cmd && !m.alt => sel.end,
                    _ if cmd => self.len(),
                    _ if m.alt => self.word_right(),
                    _ => self.cursor + 1,
                };
                self.move_to(to, m.shift);
            }
            "home" => {
                self.marked = None;
                self.move_to(0, m.shift);
            }
            "end" => {
                self.marked = None;
                self.move_to(self.len(), m.shift);
            }
            "a" if cmd => self.select_all(),
            "z" if cmd => {
                self.marked = None;
                let changed = if m.shift { self.redo() } else { self.undo() };
                if changed {
                    self.changed(cx);
                }
            }
            "c" | "x" if cmd => {
                if let Some(sel) = self.selection().filter(|_| !self.is_masked()) {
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
                if let Some(t) = cx.read_from_clipboard().and_then(|c| c.text()) {
                    let clean = t.trim_matches(['\r', '\n']);
                    if !clean.is_empty() {
                        self.marked = None;
                        self.edit(false, |this| this.insert(clean));
                        self.changed(cx);
                    }
                }
            }
            // Printable text arrives through the input handler; other
            // shortcuts (cmd-w, cmd-t...) belong to the workspace.
            _ => return,
        }
        cx.stop_propagation();
        cx.notify();
    }

    fn on_mouse_down(&mut self, ev: &MouseDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        window.focus(&self.focus);
        self.marked = None;
        let at = self.char_at_x(ev.position.x);
        match (ev.click_count, at) {
            (n, _) if n >= 3 => self.select_all(),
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
        if let Some(at) = self.char_at_x(ev.position.x)
            && at != self.cursor
        {
            self.move_to(at, true);
            cx.notify();
        }
    }

    fn on_mouse_up(&mut self, _ev: &MouseUpEvent, _window: &mut Window, _cx: &mut Context<Self>) {
        self.dragging = false;
    }

    fn display_text(&self) -> String {
        if self.is_masked() {
            "•".repeat(self.len())
        } else {
            self.text.clone()
        }
    }

    fn display_byte_to_char(&self, byte: usize) -> usize {
        let d = self.display_text();
        d.char_indices().take_while(|(b, _)| *b < byte).count()
    }
}

impl Focusable for TextInput {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl EntityInputHandler for TextInput {
    fn text_for_range(
        &mut self,
        range: Range<usize>,
        adjusted: &mut Option<Range<usize>>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<String> {
        let display = self.display_text();
        let a = utf16_to_char(&display, range.start);
        let b = utf16_to_char(&display, range.end).max(a);
        *adjusted = Some(char_to_utf16(&display, a)..char_to_utf16(&display, b));
        Some(display.chars().skip(a).take(b - a).collect())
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
        // A non-empty range outside of composition means "replace these
        // characters" (e.g. the press-and-hold accent popup).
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
        if self.edit(false, |this| {
            this.delete_selection();
        }) {
            self.changed(cx);
        }
        self.marked = (!new_text.is_empty()).then(|| new_text.to_string());
        cx.notify();
    }

    fn bounds_for_range(
        &mut self,
        _range: Range<usize>,
        element_bounds: Bounds<Pixels>,
        _w: &mut Window,
        _cx: &mut Context<Self>,
    ) -> Option<Bounds<Pixels>> {
        let (line, origin) = self.layout.as_ref()?;
        let x = line.x_for_index(byte_at(&self.display_text(), self.cursor));
        Some(Bounds::new(
            point(origin.x + x, element_bounds.top()),
            size(px(2.), element_bounds.size.height),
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

impl Render for TextInput {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let focused = self.focus.is_focused(window);
        self.bind_secure(window, cx);
        self.sync_secure(focused && window.is_window_active());
        if !focused {
            // A dead key left halfway doesn't wait for the focus to come back.
            self.marked = None;
        }
        let entity = cx.entity();
        let focus = self.focus.clone();
        let display = self.display_text();
        let cursor_byte = byte_at(&display, self.cursor);
        let marked = self.marked.clone();
        let is_masked = self.is_masked();
        let empty = self.text.is_empty() && marked.is_none();
        let placeholder = self.placeholder.clone();
        // Selection as byte offsets into the displayed text.
        let selection = self
            .selection()
            .map(|sel| byte_at(&display, sel.start)..byte_at(&display, sel.end));
        let scroll_x = self.scroll_x;

        let show_eye = self.masked && self.revealable;
        let eye_icon = if self.revealed { "eye-off" } else { "eye" };
        let eye_tip = if self.revealed {
            tr!("Hide password")
        } else {
            tr!("Show password")
        };

        // The text's own area: short of the room kept for controls drawn
        // over the end of the field, and cut there.
        let room = self.trailing_room;
        let text_area = div()
            .flex_1()
            .min_w_0()
            .h_full()
            .overflow_hidden()
            .when(room > 0., |d| d.mr(px(room)));

        div()
            .id("text-input")
            .key_context("TextInput")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .on_mouse_down(MouseButton::Left, cx.listener(Self::on_mouse_down))
            .on_mouse_move(cx.listener(Self::on_mouse_move))
            .on_mouse_up(MouseButton::Left, cx.listener(Self::on_mouse_up))
            .h(px(32.))
            .w_full()
            .flex()
            .items_center()
            .pl(px(10.))
            .pr(px(if show_eye { 4. } else { 10. }))
            .gap(px(4.))
            .rounded(px(8.))
            .bg(crate::theme::surface_input(t))
            .border_1()
            .border_color(if focused {
                to_hsla(t.accent)
            } else {
                crate::theme::hairline_strong(t)
            })
            .text_size(px(13.))
            .cursor(CursorStyle::IBeam)
            .overflow_hidden()
            .when_some(self.icon, |d, name| {
                d.child(crate::ui::icon(name, 13., to_hsla(t.muted)).mr(px(2.)))
            })
            .child(
                text_area.child(
                    canvas(
                        |_, _, _| (),
                        move |bounds, _, window, cx| {
                            window.handle_input(&focus, ElementInputHandler::new(bounds, entity.clone()), cx);
                            let style = window.text_style();
                            let font_size = px(13.);
                            let line_h = px(18.);
                            let run = |len: usize, color: Hsla, underline: bool| TextRun {
                                len,
                                font: style.font(),
                                color,
                                background_color: None,
                                underline: underline.then(|| UnderlineStyle {
                                    thickness: px(1.),
                                    color: Some(color),
                                    wavy: false,
                                }),
                                strikethrough: None,
                            };
                            let y = bounds.top() + (bounds.size.height - line_h) / 2.;
                            if empty {
                                let line = window.text_system().shape_line(
                                    placeholder.clone(),
                                    font_size,
                                    &[run(placeholder.len(), to_hsla(theme().muted), false)],
                                    None,
                                );
                                let _ = line.paint(point(bounds.left(), y), line_h, window, cx);
                                if focused {
                                    window.paint_quad(fill(
                                        Bounds::new(point(bounds.left(), y), size(px(1.5), line_h)),
                                        to_hsla(theme().accent),
                                    ));
                                }
                                entity.update(cx, |this, _| {
                                    this.scroll_x = px(0.);
                                    this.layout = Some((line, point(bounds.left(), y)));
                                });
                                return;
                            }
                            // Composition text is shown inline at the cursor, underlined.
                            let (before, after) = display.split_at(cursor_byte);
                            let m = match marked.as_deref() {
                                Some(raw) if is_masked => "•".repeat(raw.chars().count()),
                                Some(raw) => raw.to_string(),
                                None => String::new(),
                            };
                            let full = format!("{before}{m}{after}");
                            let fg = to_hsla(theme().foreground);
                            let mut runs = vec![run(before.len(), fg, false)];
                            if !m.is_empty() {
                                runs.push(run(m.len(), fg, true));
                            }
                            if !after.is_empty() {
                                runs.push(run(after.len(), fg, false));
                            }
                            runs.retain(|r| r.len > 0);
                            let line = window.text_system().shape_line(full.into(), font_size, &runs, None);
                            let caret = line.x_for_index(before.len() + m.len());

                            // Keep the caret visible by scrolling horizontally and clamp to bounds.
                            let width = bounds.size.width - px(2.);
                            let max_scroll = (line.width - width).max(px(0.));
                            let mut sx = scroll_x.clamp(px(0.), max_scroll);
                            if caret - sx > width {
                                sx = caret - width;
                            }
                            if caret < sx {
                                sx = caret;
                            }
                            sx = sx.clamp(px(0.), max_scroll);
                            let origin = point(bounds.left() - sx, y);
                            // No selection exists while composing, so its offsets
                            // are not shifted by the inline composition text.
                            if let Some(sel) = selection.as_ref().filter(|_| m.is_empty()) {
                                let (x0, x1) = (line.x_for_index(sel.start), line.x_for_index(sel.end));
                                window.paint_quad(fill(
                                    Bounds::new(point(origin.x + x0, y), size(x1 - x0, line_h)),
                                    to_hsla(theme().selection),
                                ));
                            }
                            let _ = line.paint(origin, line_h, window, cx);
                            if focused && selection.is_none() {
                                window.paint_quad(fill(
                                    Bounds::new(point(origin.x + caret, y), size(px(1.5), line_h)),
                                    to_hsla(theme().accent),
                                ));
                            }
                            entity.update(cx, |this, _| {
                                this.scroll_x = sx;
                                this.layout = Some((line, origin));
                            });
                        },
                    )
                    .size_full(),
                ),
            )
            .when(show_eye, |d| {
                d.child(
                    div()
                        .id("toggle-reveal")
                        .flex_none()
                        .size(px(22.))
                        .flex()
                        .items_center()
                        .justify_center()
                        .rounded(px(4.))
                        .cursor_pointer()
                        .hover(|d| d.bg(to_hsla(t.surface_hover)))
                        .tooltip(crate::ui::tooltip(eye_tip))
                        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
                        .on_click(cx.listener(|this, _, _, cx| {
                            this.revealed = !this.revealed;
                            cx.notify();
                        }))
                        .child(crate::ui::icon(eye_icon, 13.5, to_hsla(t.muted))),
                )
            })
    }
}

/// Have macOS forget the compositions (a dead key, an input method's text)
/// that our views no longer show as theirs. Its text input keeps them per
/// window, so one left half way in a pane would end up in the next key typed
/// anywhere else in it.
pub fn discard_abandoned_compositions(cx: &App) {
    // Not now: AppKit asks the views what they are composing, and they need
    // the app this is called from.
    #[cfg(target_os = "macos")]
    cx.spawn(async move |_| mac_input::discard_abandoned()).detach();
}

#[cfg(target_os = "macos")]
mod mac_input {
    use std::ffi::{CStr, c_char, c_void};

    type Id = *mut c_void;
    type Sel = *mut c_void;

    #[link(name = "AppKit", kind = "framework")]
    #[link(name = "objc")]
    unsafe extern "C" {
        fn sel_registerName(name: *const c_char) -> Sel;
        fn objc_msgSend();
        /// Null until there is an application (tests have none).
        static NSApp: Id;
    }

    fn sel(name: &CStr) -> Sel {
        // SAFETY: a NUL-terminated selector name.
        unsafe { sel_registerName(name.as_ptr()) }
    }

    /// `discardMarkedText` for the first responder of each window, unless it
    /// is composing something.
    pub fn discard_abandoned() {
        // SAFETY: on the main thread (gpui's foreground executor); plain
        // property reads and a method without arguments, sent only to
        // objects that respond to them, none kept.
        unsafe {
            let id_fn: unsafe extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
            let at_fn: unsafe extern "C" fn(Id, Sel, usize) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
            let count_fn: unsafe extern "C" fn(Id, Sel) -> usize = std::mem::transmute(objc_msgSend as *const c_void);
            let bool_fn: unsafe extern "C" fn(Id, Sel) -> bool = std::mem::transmute(objc_msgSend as *const c_void);
            let has_fn: unsafe extern "C" fn(Id, Sel, Sel) -> bool = std::mem::transmute(objc_msgSend as *const c_void);
            let void_fn: unsafe extern "C" fn(Id, Sel) = std::mem::transmute(objc_msgSend as *const c_void);
            if NSApp.is_null() {
                return;
            }
            let windows = id_fn(NSApp, sel(c"windows"));
            for i in 0..count_fn(windows, sel(c"count")) {
                let view = id_fn(at_fn(windows, sel(c"objectAtIndex:"), i), sel(c"firstResponder"));
                let responds = |name| has_fn(view, sel(c"respondsToSelector:"), sel(name));
                if view.is_null()
                    || !responds(c"hasMarkedText")
                    || !responds(c"inputContext")
                    || bool_fn(view, sel(c"hasMarkedText"))
                {
                    continue;
                }
                let context = id_fn(view, sel(c"inputContext"));
                if !context.is_null() {
                    void_fn(context, sel(c"discardMarkedText"));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{byte_at, char_to_utf16, utf16_to_char};

    #[test]
    fn index_conversions() {
        let s = "añ😀b";
        assert_eq!(byte_at(s, 2), 3);
        assert_eq!(byte_at(s, 4), s.len());
        assert_eq!(char_to_utf16(s, 3), 4); // emoji is 2 utf16 units
        assert_eq!(utf16_to_char(s, 4), 3);
        assert_eq!(utf16_to_char(s, 99), 4);
    }
}
