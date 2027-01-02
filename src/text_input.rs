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
    buffer: crate::edit_buffer::Buffer,
    dragging: bool,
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

use crate::edit_buffer::{byte_at, char_to_utf16, utf16_to_char};
impl TextInput {
    pub fn new(placeholder: impl Into<SharedString>, cx: &mut Context<Self>) -> Self {
        Self {
            focus: cx.focus_handle().tab_stop(true),
            buffer: Default::default(),
            dragging: false,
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
        self.buffer.cursor = self.buffer.len();
        self.buffer.anchor = (self.buffer.cursor > 0).then_some(0);
        self.buffer.typing = false;
    }

    fn move_to(&mut self, pos: usize, extend: bool) {
        self.buffer.move_to(pos, extend);
    }
    fn edit(&mut self, typing: bool, f: impl FnOnce(&mut Self)) -> bool {
        let before = self.buffer.snapshot();
        f(self);

        self.buffer.record(before, typing)
    }
    fn char_at_x(&self, x: Pixels) -> Option<usize> {
        let (line, origin) = self.layout.as_ref()?;
        Some(self.display_byte_to_char(line.closest_index_for_x(x - origin.x)))
    }

    pub fn set_placeholder(&mut self, p: impl Into<SharedString>) {
        self.placeholder = p.into();
    }

    pub fn text(&self) -> &str {
        &self.buffer.text
    }

    pub fn protect(&mut self, masked: bool) {
        self.masked = masked;
        self.revealed = false;
        if !masked {
            self.set_text("");
        }
    }
    pub fn set_text(&mut self, text: impl Into<String>) {
        self.buffer = Default::default();
        self.buffer.text = text.into().replace(['\n', '\r'], " ");
        self.buffer.cursor = self.buffer.text.chars().count();
    }

    pub fn focus(&self, window: &mut Window) {
        window.focus(&self.focus);
    }

    fn changed(&mut self, cx: &mut Context<Self>) {
        cx.emit(InputEvent::Changed);
        cx.notify();
    }

    fn insert(&mut self, s: &str) {
        self.buffer.delete_selection();
        let s = s.replace(['\n', '\r'], " ");
        let b = byte_at(&self.buffer.text, self.buffer.cursor);
        self.buffer.text.insert_str(b, &s);
        self.buffer.cursor += s.chars().count();
    }

    fn on_key(&mut self, ev: &KeyDownEvent, window: &mut Window, cx: &mut Context<Self>) {
        if self.buffer.marked.is_some() {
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
                self.buffer.marked = None;
                let changed = self.edit(false, |this| {
                    if !this.buffer.delete_selection() && this.buffer.cursor > 0 {
                        let from = if cmd {
                            0
                        } else if m.alt {
                            this.buffer.word_left()
                        } else {
                            this.buffer.cursor - 1
                        };
                        this.buffer.remove_chars(from..this.buffer.cursor);
                    }
                });
                if changed {
                    self.changed(cx);
                }
            }
            "delete" => {
                self.buffer.marked = None;
                let changed = self.edit(false, |this| {
                    if !this.buffer.delete_selection() && this.buffer.cursor < this.buffer.len() {
                        let to = if m.alt {
                            this.buffer.word_right()
                        } else {
                            this.buffer.cursor + 1
                        };
                        let c = this.buffer.cursor;
                        this.buffer.remove_chars(c..to);
                    }
                });
                if changed {
                    self.changed(cx);
                }
            }
            "left" => {
                self.buffer.marked = None;
                let to = match self.buffer.selection() {
                    // Without Shift, a selection collapses to its start.
                    Some(sel) if !m.shift && !cmd && !m.alt => sel.start,
                    _ if cmd => 0,
                    _ if m.alt => self.buffer.word_left(),
                    _ => self.buffer.cursor.saturating_sub(1),
                };
                self.move_to(to, m.shift);
            }
            "right" => {
                self.buffer.marked = None;
                let to = match self.buffer.selection() {
                    Some(sel) if !m.shift && !cmd && !m.alt => sel.end,
                    _ if cmd => self.buffer.len(),
                    _ if m.alt => self.buffer.word_right(),
                    _ => self.buffer.cursor + 1,
                };
                self.move_to(to, m.shift);
            }
            "home" => {
                self.buffer.marked = None;
                self.move_to(0, m.shift);
            }
            "end" => {
                self.buffer.marked = None;
                self.move_to(self.buffer.len(), m.shift);
            }
            "a" if cmd => self.select_all(),
            "z" if cmd => {
                self.buffer.marked = None;
                let changed = if m.shift {
                    self.buffer.redo()
                } else {
                    self.buffer.undo()
                };
                if changed {
                    self.changed(cx);
                }
            }
            "c" | "x" if cmd => {
                if let Some(sel) = self.buffer.selection().filter(|_| !self.is_masked()) {
                    let picked: String = self.buffer.text.chars().skip(sel.start).take(sel.len()).collect();
                    cx.write_to_clipboard(ClipboardItem::new_string(picked));
                    if k.key == "x"
                        && self.edit(false, |this| {
                            this.buffer.delete_selection();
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
                        self.buffer.marked = None;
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
        self.buffer.marked = None;
        let at = self.char_at_x(ev.position.x);
        match (ev.click_count, at) {
            (n, _) if n >= 3 => self.select_all(),
            (2, Some(at)) => {
                let word = self.buffer.word_at(at);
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
            && at != self.buffer.cursor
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
            "•".repeat(self.buffer.len())
        } else {
            self.buffer.text.clone()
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
        self.buffer.selected_utf16()
    }
    fn marked_text_range(&self, _w: &mut Window, _cx: &mut Context<Self>) -> Option<Range<usize>> {
        self.buffer.marked_utf16()
    }
    fn unmark_text(&mut self, _w: &mut Window, cx: &mut Context<Self>) {
        self.buffer.marked = None;
        cx.notify();
    }

    fn replace_text_in_range(
        &mut self,
        range: Option<Range<usize>>,
        text: &str,
        _w: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let had_marked = self.buffer.marked.take().is_some();
        self.edit(true, |this| {
            this.buffer.select_replacement(range, had_marked);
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
            this.buffer.delete_selection();
        }) {
            self.changed(cx);
        }
        self.buffer.marked = (!new_text.is_empty()).then(|| new_text.to_string());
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
        let x = line.x_for_index(byte_at(&self.display_text(), self.buffer.cursor));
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
            self.buffer.marked = None;
        }
        let entity = cx.entity();
        let focus = self.focus.clone();
        let display = self.display_text();
        let cursor_byte = byte_at(&display, self.buffer.cursor);
        let marked = self.buffer.marked.clone();
        let is_masked = self.is_masked();
        let empty = self.buffer.text.is_empty() && marked.is_none();
        let placeholder = self.placeholder.clone();
        // Selection as byte offsets into the displayed text.
        let selection = self
            .buffer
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
                d.child(crate::ui::icon(name, 14., to_hsla(t.muted)).mr(px(4.)))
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
                        .child(crate::ui::icon(eye_icon, 14., to_hsla(t.muted))),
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
