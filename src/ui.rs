//! Shared minimalist macOS-native UI primitives, and the scale every screen follows:
//!
//! - **Text**: 11 (counts, tags, keycaps, mono metadata), 12 (secondary lines, chips, toolbars,
//!   labels), 13 (rows, buttons, fields) and 15 (titles of sheets, panes and cards); 17 only on the
//!   welcome screen. Weights: normal, medium, and semibold for titles and the primary button.
//!   Sentence case, and the monospace font only for technical data (addresses, paths, keys, figures).
//! - **Heights**: 26 in toolbars, 28 for buttons and chips, 32 for fields and whatever shares their
//!   row ([`field_btn`]).
//! - **Corners**: 4 (tags, keycaps, check boxes), 6 (buttons, chips, rows), 8 (fields, cards), 12
//!   (sheets).
//! - **Icons**: 12 (chevrons, marks), 14 (rows, buttons) and 16 (titles, rail).
//! - **Margins**: a sheet's title, body and footer start 16 in ([`SHEET_X`]).
//! - **Color**: the accent marks the active session, the chosen option, the keyboard focus and the
//!   primary button. Any other hue is a state, or a color the user picked. Icons are neutral.

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::theme::{
    Rgb, Theme, accent_text, contrast_ratio, hairline, hairline_strong, mono_font, on_accent, surface_elevated,
    surface_elevated_hover, theme, to_hsla, tone_text,
};
use crate::workspace::Workspace;

/// Side margin of everything in a sheet: title, body, error and footer.
pub const SHEET_X: f32 = 16.;

/// Text on one line that ends in "…" when it doesn't fit.
pub trait OneLine: ParentElement + Styled {
    /// Add `text` to this box, on one line and no wider than what the box gets.
    /// gpui's `truncate` and `text_ellipsis` can't be used for it: they draw
    /// what fitted the first time the text was measured, before its real width
    /// was known, so they cut it short or never add the "…".
    fn one_line(self, text: impl Into<SharedString>) -> Self {
        // A flex row, not a plain block: when taffy measures a block again it
        // overwrites the width it had given the text, and keeps the wrong one.
        self.flex().min_w_0().overflow_hidden().child(Line(text.into()))
    }
}

impl<E: ParentElement + Styled> OneLine for E {}

/// The text of [`OneLine::one_line`], cut when it is painted: only then its
/// width is final, and its color the one of a box under the pointer.
struct Line(SharedString);

impl Line {
    fn shape(&self, text: SharedString, window: &Window) -> ShapedLine {
        let style = window.text_style();
        let size = style.font_size.to_pixels(window.rem_size());
        let run = style.to_run(text.len());
        window.text_system().shape_line(text, size, &[run], None)
    }
}

impl IntoElement for Line {
    type Element = Self;

    fn into_element(self) -> Self {
        self
    }
}

impl Element for Line {
    type RequestLayoutState = ();
    type PrepaintState = ();

    fn id(&self) -> Option<ElementId> {
        None
    }

    fn source_location(&self) -> Option<&'static std::panic::Location<'static>> {
        None
    }

    fn request_layout(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        window: &mut Window,
        _: &mut App,
    ) -> (LayoutId, ()) {
        if self.0.contains('\n') {
            self.0 = self.0.replace('\n', " ").into();
        }
        let width = self.shape(self.0.clone(), window).width.ceil();
        let height = window.line_height();
        let style = Style {
            flex_grow: 1.,
            min_size: size(px(0.).into(), Length::Auto),
            ..Style::default()
        };
        let id = window.request_measured_layout(style, move |known, available, _, _| {
            let width = known.width.unwrap_or(match available.width {
                AvailableSpace::Definite(room) => width.min(room.max(px(0.))),
                _ => width,
            });
            size(width, height)
        });
        (id, ())
    }

    fn prepaint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        _: Bounds<Pixels>,
        _: &mut (),
        _: &mut Window,
        _: &mut App,
    ) {
    }

    fn paint(
        &mut self,
        _: Option<&GlobalElementId>,
        _: Option<&InspectorElementId>,
        bounds: Bounds<Pixels>,
        _: &mut (),
        _: &mut (),
        window: &mut Window,
        cx: &mut App,
    ) {
        let room = bounds.size.width;
        let mut line = self.shape(self.0.clone(), window);
        // Layout rounds widths to whole pixels of the screen.
        if line.width > room + px(1.) {
            let dots = self.shape("…".into(), window).width;
            let end = line.index_for_x((room - dots).max(px(0.))).unwrap_or(self.0.len());
            line = self.shape(format!("{}…", self.0[..end].trim_end()).into(), window);
        }
        let free = (room - line.width).max(px(0.));
        let x = match window.text_style().text_align {
            TextAlign::Left => px(0.),
            TextAlign::Center => free / 2.,
            TextAlign::Right => free,
        };
        let _ = line.paint(bounds.origin + point(x, px(0.)), window.line_height(), window, cx);
    }
}

/// Monochrome vector icon from `src/icons.rs`.
pub fn icon(name: &'static str, size_px: f32, color: Hsla) -> Svg {
    svg()
        .path(SharedString::from(format!("icons/{name}.svg")))
        .size(px(size_px))
        .flex_none()
        .text_color(color)
}

/// Cefiro Terminal app icon, drawn as vectors at the size it is shown: a coral gradient tile with the
/// glyph of `assets/icon.svg` on top. An `img()` of the SVG would be rasterized once at its 1024 px
/// intrinsic size and shrunk by the GPU, which aliases the edges at 22-40 px.
pub fn cefiro_terminal_icon(size_px: f32) -> Div {
    div()
        .size(px(size_px))
        .flex_none()
        .rounded(px(size_px * 0.225))
        .bg(linear_gradient(
            165.,
            linear_color_stop(rgb(0xFFB075), 0.),
            linear_color_stop(rgb(0xFA5546), 1.),
        ))
        .child(
            svg()
                .path("icons/cefiro-terminal-glyph.svg")
                .size(px(size_px))
                .text_color(rgb(0x301924)),
        )
}

/// Crisp monospace keycap badge (e.g. `⌘T`, `⌘P`).
pub fn kbd(label: impl Into<SharedString>) -> Div {
    let t = theme();
    div()
        .flex_none()
        .px(px(4.))
        .py(px(1.))
        .rounded(px(4.))
        .bg(surface_elevated(t))
        .border_1()
        .border_color(hairline_strong(t))
        .font_family(mono_font())
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(to_hsla(t.muted))
        .child(label.into())
}

/// Square ghost icon button: its icon brightens with the hover.
pub fn icon_btn(id: impl Into<ElementId>, icon_name: &'static str, size_px: f32, active: bool) -> Stateful<Div> {
    let t = theme();
    let id = id.into();
    let group = SharedString::from(format!("icon-btn-{id}"));
    let fg = to_hsla(t.foreground);
    div()
        .id(id)
        .group(group.clone())
        .flex_none()
        .size(px(size_px))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(6.))
        .cursor_pointer()
        .when(active, |d| d.bg(to_hsla(t.surface_hover)))
        .hover(|d| d.bg(to_hsla(t.surface_hover)))
        .child(
            icon(
                icon_name,
                if size_px >= 24. { 14. } else { 12. },
                if active { fg } else { to_hsla(t.muted) },
            )
            .group_hover(group, move |s| s.text_color(fg)),
        )
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ButtonKind {
    Primary,
    Secondary,
    Ghost,
    Danger,
}

/// Push button in the active theme.
pub fn btn(id: impl Into<ElementId>, label: impl Into<SharedString>, kind: ButtonKind) -> Stateful<Div> {
    btn_with(theme(), id, label, kind)
}

/// Push button drawn with `t`, so buttons inside a pane can follow the
/// pane's own (per-profile) theme instead of the global one.
pub fn btn_with(
    t: &Theme,
    id: impl Into<ElementId>,
    label: impl Into<SharedString>,
    kind: ButtonKind,
) -> Stateful<Div> {
    btn_base(t, id.into(), kind).child(div().one_line(label.into()))
}

/// Push button with a leading 14 px icon tinted like its label (Primary:
/// on-accent; Secondary: foreground; Ghost: muted, foreground on hover;
/// Danger: red).
pub fn btn_icon(
    id: impl Into<ElementId>,
    icon_name: &'static str,
    label: impl Into<SharedString>,
    kind: ButtonKind,
) -> Stateful<Div> {
    let t = theme();
    let id = id.into();
    let group = SharedString::from(format!("btn-icon-{id}"));
    let tint = match kind {
        ButtonKind::Primary => on_accent(t),
        ButtonKind::Secondary => to_hsla(t.foreground),
        ButtonKind::Ghost => to_hsla(t.muted),
        ButtonKind::Danger => tone_text(t.ansi[1], t),
    };
    let fg = to_hsla(t.foreground);
    btn_base(t, id, kind)
        .group(group.clone())
        .gap(px(6.))
        .child(icon(icon_name, 14., tint).when(kind == ButtonKind::Ghost, |i| {
            i.group_hover(group, move |s| s.text_color(fg))
        }))
        .child(div().one_line(label.into()))
}

/// A button beside a text field, as tall and as round as the field.
pub fn field_btn(id: impl Into<ElementId>, label: impl Into<SharedString>, kind: ButtonKind) -> Stateful<Div> {
    btn(id, label, kind).h(px(32.)).rounded(px(8.))
}

/// `control` as it looks while it can't be used: dimmed, with no hover and
/// deaf to clicks (the wheel still scrolls what is under it). Use it as
/// `.when(busy, ui::disabled)`, after its children. The cover hides the
/// control's own tooltip and those of what is around it: see [`with_tip`].
pub fn disabled(control: Stateful<Div>) -> Stateful<Div> {
    control
        .relative()
        .opacity(0.5)
        .cursor_default()
        .child(div().absolute().inset_0().cursor_default().block_mouse_except_scroll())
}

/// `control` with a tooltip, [`disabled`] while it is `off`: then the tooltip,
/// which can say why, goes over the cover.
pub fn with_tip(control: Stateful<Div>, off: bool, tip: impl Into<SharedString>) -> Stateful<Div> {
    let tip = tooltip(tip);
    if off {
        disabled(control).child(div().id("tip").absolute().inset_0().tooltip(tip))
    } else {
        control.tooltip(tip)
    }
}

/// Everything of a push button but its content.
fn btn_base(t: &Theme, id: ElementId, kind: ButtonKind) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .px(px(12.))
        .h(px(28.))
        .flex()
        .items_center()
        .justify_center()
        .whitespace_nowrap()
        .rounded(px(6.))
        .text_size(px(13.))
        .cursor_pointer()
        .when(kind == ButtonKind::Primary, |d| {
            d.bg(to_hsla(t.accent))
                .text_color(on_accent(t))
                .font_weight(FontWeight::SEMIBOLD)
                .hover(|d| d.bg(to_hsla(t.accent).opacity(0.9)))
        })
        .when(kind == ButtonKind::Secondary, |d| {
            d.bg(surface_elevated(t))
                .border_1()
                .border_color(hairline_strong(t))
                .text_color(to_hsla(t.foreground))
                .font_weight(FontWeight::MEDIUM)
                .hover(|d| d.bg(surface_elevated_hover(t)))
        })
        .when(kind == ButtonKind::Ghost, |d| {
            d.text_color(to_hsla(t.muted))
                .font_weight(FontWeight::MEDIUM)
                .hover(|d| d.bg(to_hsla(t.surface_hover)).text_color(to_hsla(t.foreground)))
        })
        .when(kind == ButtonKind::Danger, |d| {
            d.border_1()
                .border_color(to_hsla(t.ansi[1]).opacity(0.35))
                .text_color(tone_text(t.ansi[1], t))
                .font_weight(FontWeight::MEDIUM)
                .hover(|d| d.bg(to_hsla(t.ansi[1]).opacity(0.12)))
        })
}

/// Toolbar toggle (status bar, header, panel tools): 26 high, square when it
/// has no label. Idle it is muted, with the hover background; `on` its icon
/// takes the accent, on a faint accent background.
pub fn toggle_btn(
    id: impl Into<ElementId>,
    icon_name: &'static str,
    label: Option<SharedString>,
    on: bool,
) -> Stateful<Div> {
    let t = theme();
    let id = id.into();
    let group = SharedString::from(format!("toggle-btn-{id}"));
    let fg = to_hsla(t.foreground);
    let accent = accent_text(t);
    let square = label.is_none();
    div()
        .id(id)
        .group(group.clone())
        .flex_none()
        .h(px(26.))
        .when(square, |d| d.w(px(26.)).justify_center())
        .when(!square, |d| d.px(px(8.)))
        .flex()
        .items_center()
        .gap(px(6.))
        .rounded(px(6.))
        .whitespace_nowrap()
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .when(on, |d| d.bg(to_hsla(t.accent).opacity(0.14)).text_color(fg))
        .when(!on, |d| {
            d.text_color(to_hsla(t.muted))
                .hover(|d| d.bg(to_hsla(t.surface_hover)).text_color(fg))
        })
        .child(
            icon(icon_name, 14., if on { accent } else { to_hsla(t.muted) })
                .when(!on, |i| i.group_hover(group, move |s| s.text_color(fg))),
        )
        .when_some(label, |d, l| d.child(l))
}

/// Short vertical separator between toolbar controls.
pub fn vsep() -> Div {
    div().flex_none().w(px(1.)).h(px(14.)).mx(px(3.)).bg(hairline(theme()))
}

/// Round status dot of `size` points: filled with `color`, or a hollow muted
/// ring when `None` (off / not connected).
pub fn status_dot(color: Option<Hsla>, size: f32) -> Div {
    let d = div().flex_none().size(px(size)).rounded_full();
    match color {
        Some(c) => d.bg(c),
        None => d.border_1().border_color(to_hsla(theme().muted).opacity(0.8)),
    }
}

/// Thin determinate progress bar (4 high, full width): `frac` of it in `color`.
pub fn progress_bar(frac: f32, color: Hsla) -> Div {
    let frac = if frac.is_finite() { frac.clamp(0., 1.) } else { 0. };
    div()
        .flex_none()
        .w_full()
        .h(px(4.))
        .rounded_full()
        .overflow_hidden()
        .bg(hairline_strong(theme()))
        .child(div().h_full().w(relative(frac)).rounded_full().bg(color))
}

/// What floats over a pane or a sheet for a moment, or while a mode is on: 28
/// high, never wider than its parent. Put its text in a [`OneLine::one_line`].
pub fn floating_pill(t: &Theme) -> Div {
    div()
        .max_w(relative(0.94))
        .px(px(12.))
        .h(px(28.))
        .flex()
        .items_center()
        .gap(px(6.))
        .rounded_full()
        .bg(surface_elevated(t))
        .border_1()
        .border_color(hairline_strong(t))
        .shadow_md()
        .font_family(".SystemUIFont")
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(to_hsla(t.foreground))
}

/// Brief confirmation pill ("Copied", "Path copied"…) floating at the bottom
/// center of its (relatively positioned) parent.
pub fn notice_pill(text: impl Into<SharedString>) -> Div {
    let t = theme();
    div()
        .absolute()
        .bottom(px(12.))
        .left_0()
        .right_0()
        .flex()
        .justify_center()
        .child(
            floating_pill(t)
                .child(icon("check", 12., to_hsla(t.ansi[2])))
                .child(div().one_line(text.into())),
        )
}

/// Small tag beside a name: neutral, or in the color of a state (`tone`).
/// Drawn with `t`, for panes with a theme of their own.
pub fn badge(t: &Theme, label: impl Into<SharedString>, tone: Option<Rgb>) -> Div {
    div()
        .flex_none()
        .px(px(6.))
        .py(px(1.))
        .rounded(px(4.))
        .border_1()
        .whitespace_nowrap()
        .text_size(px(11.))
        .font_weight(FontWeight::MEDIUM)
        .map(|d| match tone {
            Some(c) => d
                .border_color(gpui::transparent_black())
                .bg(to_hsla(c).opacity(0.12))
                .text_color(tone_text(c, t)),
            None => d.border_color(hairline_strong(t)).text_color(to_hsla(t.muted)),
        })
        .child(label.into())
}

/// The box of a check box: ticked, ticked because something else needs it
/// (`needed`), or empty.
pub fn check_box(on: bool, needed: bool) -> Div {
    let t = theme();
    let accent = to_hsla(t.accent);
    div()
        .flex_none()
        .size(px(16.))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(4.))
        .border_1()
        .map(|d| {
            if needed {
                d.border_color(accent.opacity(0.6))
                    .child(icon("check", 12., accent_text(t)))
            } else if on {
                d.border_color(accent)
                    .bg(accent)
                    .child(icon("check", 12., on_accent(t)))
            } else {
                d.border_color(hairline_strong(t))
            }
        })
}

/// A check box and its label, clickable as one.
pub fn checkbox(id: impl Into<ElementId>, on: bool, label: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id)
        .flex()
        .items_center()
        .gap(px(8.))
        .cursor_pointer()
        .text_size(px(13.))
        .child(check_box(on, false))
        .child(label.into())
}

/// Muted explanation under a control.
pub fn note(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(12.))
        .text_color(to_hsla(crate::theme::card_muted(theme())))
        .child(text.into())
}

/// A [`note`] on one line.
pub fn note_line(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(12.))
        .text_color(to_hsla(crate::theme::card_muted(theme())))
        .one_line(text)
}

/// A control under its label.
pub fn field(label: impl Into<SharedString>, control: impl IntoElement) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(6.))
        .child(
            div()
                .text_size(px(12.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(theme().muted))
                .child(label.into()),
        )
        .child(control)
}

/// A [`field`] with a short explanation right under its control.
pub fn field_hint(label: impl Into<SharedString>, control: impl IntoElement, hint: impl Into<SharedString>) -> Div {
    field(label, control).child(note(hint))
}

/// A [`checkbox`] with its explanation under the label, not under the box.
pub fn check_hint(check: impl IntoElement, hint: impl Into<SharedString>) -> Div {
    div()
        .flex()
        .flex_col()
        .gap(px(4.))
        .child(check)
        .child(note(hint).pl(px(24.)))
}

/// A stop of a [`route`]: a gateway, a jump host or the target.
pub struct Stop {
    pub icon: &'static str,
    pub name: SharedString,
    /// Color of its state, when it is the problem or it is still connecting.
    pub tone: Option<Rgb>,
}

/// The way a connection takes, always drawn like this: `This Mac → Office
/// VPN → kiosk-02`, each stop with its icon. It wraps between stops, and its
/// text is 13 unless the caller sets another size.
pub fn route(t: &Theme, stops: impl IntoIterator<Item = Stop>) -> Div {
    let step = |s: Stop| {
        let color = s.tone.map_or(to_hsla(t.foreground), |c| tone_text(c, t));
        div()
            .max_w_full()
            .min_w_0()
            .flex()
            .items_center()
            .gap(px(6.))
            .text_color(color)
            .child(icon(s.icon, 14., color))
            .child(div().one_line(s.name))
    };
    let mac = Stop {
        icon: "home",
        name: tr!("This Mac").into(),
        tone: None,
    };
    stops.into_iter().fold(
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .text_size(px(13.))
            .child(step(mac)),
        // The arrow wraps with the stop it leads to.
        |d, stop| {
            d.child(
                div()
                    .max_w_full()
                    .min_w_0()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(div().flex_none().text_color(to_hsla(t.muted)).child("→"))
                    .child(step(stop)),
            )
        },
    )
}

/// Width of the left navigation rail of Settings and the editors.
pub const NAV_W: f32 = 192.;

/// Left navigation rail of a sheet (Settings, profile and gateway editors):
/// a scrollable column for [`nav_item`]s.
pub fn nav_rail(id: impl Into<ElementId>) -> Stateful<Div> {
    let t = theme();
    div()
        .id(id)
        .w(px(NAV_W))
        .flex_none()
        .h_full()
        .flex()
        .flex_col()
        .px(px(8.))
        .py(px(12.))
        .gap(px(4.))
        .overflow_y_scroll()
        .bg(to_hsla(t.background).opacity(0.35))
        .border_r_1()
        .border_color(hairline(t))
}

/// One page of a [`nav_rail`]: icon (`None`: only the label) and ellipsized
/// label, the selected one with an accent marker; `count` shows a number at
/// the end. The caller attaches `.on_click`.
pub fn nav_item(
    id: impl Into<ElementId>,
    icon_name: impl Into<Option<&'static str>>,
    label: impl Into<SharedString>,
    on: bool,
    count: Option<usize>,
) -> Stateful<Div> {
    let t = theme();
    let ink = to_hsla(if on { t.foreground } else { t.muted });
    div()
        .id(id)
        .relative()
        .w_full()
        .px(px(8.))
        .h(px(32.))
        .flex()
        .items_center()
        .gap(px(8.))
        .rounded(px(6.))
        .cursor_pointer()
        .text_size(px(13.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(ink)
        .when(on, |d| {
            d.bg(to_hsla(t.surface_hover)).child(
                div()
                    .absolute()
                    .left_0()
                    .top(px(6.))
                    .bottom(px(6.))
                    .w(px(2.))
                    .rounded_full()
                    .bg(to_hsla(t.accent)),
            )
        })
        .when(!on, |d| {
            d.hover(|d| {
                d.bg(to_hsla(t.surface_hover).opacity(0.65))
                    .text_color(to_hsla(t.foreground))
            })
        })
        .when_some(icon_name.into(), |d, name| d.child(icon(name, 16., ink)))
        .child(div().flex_1().one_line(label.into()))
        .when_some(count, |d, n| {
            d.child(div().flex_none().text_size(px(11.)).child(n.to_string()))
        })
}

/// Title bar of a sheet: a 16 px icon, the (ellipsized) title and a trailing
/// control, usually [`sheet_close_btn`].
pub fn sheet_title_bar(icon_name: &'static str, title: impl Into<SharedString>, trailing: impl IntoElement) -> Div {
    let t = theme();
    div()
        .flex_none()
        .h(px(44.))
        .pl(px(SHEET_X))
        // The close button's own margin puts its × on the line of the body.
        .pr(px(10.))
        .flex()
        .items_center()
        .gap(px(8.))
        .border_b_1()
        .border_color(hairline(t))
        .child(icon(icon_name, 16., to_hsla(t.muted)))
        .child(
            div()
                .flex_1()
                .one_line(title.into())
                .text_size(px(15.))
                .font_weight(FontWeight::SEMIBOLD)
                .text_color(to_hsla(t.foreground)),
        )
        .child(trailing)
}

/// Close button for a [`sheet_title_bar`] (26 px, "Close" tooltip). The
/// caller attaches `.on_click`.
pub fn sheet_close_btn(id: impl Into<ElementId>) -> Stateful<Div> {
    icon_btn(id, "close", 26., false).tooltip(tooltip(tr!("Close")))
}

/// Explanatory card: an icon in `icon_color`, a bold title and a muted
/// detail line (omitted when empty).
pub fn info_box(
    icon_name: &'static str,
    icon_color: Hsla,
    title: impl Into<SharedString>,
    detail: impl Into<SharedString>,
) -> Div {
    let t = theme();
    let detail = detail.into();
    div()
        .w_full()
        .min_w_0()
        .flex()
        .items_start()
        .gap(px(10.))
        .p(px(12.))
        .rounded(px(8.))
        .bg(surface_elevated(t))
        .border_1()
        .border_color(hairline(t))
        .child(div().pt(px(1.)).child(icon(icon_name, 16., icon_color)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(3.))
                .child(
                    div()
                        .text_size(px(13.))
                        .font_weight(FontWeight::SEMIBOLD)
                        .text_color(to_hsla(t.foreground))
                        .child(title.into()),
                )
                .when(!detail.is_empty(), |d| {
                    d.child(
                        div()
                            .text_size(px(12.))
                            .text_color(to_hsla(crate::theme::card_muted(t)))
                            .child(detail),
                    )
                }),
        )
}

/// Crisp selectable pill/chip.
pub fn chip(id: impl Into<ElementId>, label: impl Into<SharedString>, on: bool) -> Stateful<Div> {
    let t = theme();
    div()
        .id(id)
        .flex_none()
        .px(px(10.))
        .h(px(28.))
        .flex()
        .items_center()
        .justify_center()
        .whitespace_nowrap()
        .rounded(px(6.))
        .text_size(px(12.))
        // The same weight on and off: choosing one doesn't move the others.
        .font_weight(FontWeight::MEDIUM)
        .cursor_pointer()
        .border_1()
        .when(on, |d| {
            d.border_color(to_hsla(t.accent).opacity(0.75))
                .bg(to_hsla(t.accent).opacity(0.12))
                .text_color(to_hsla(t.foreground))
        })
        .when(!on, |d| {
            d.border_color(hairline(t))
                .bg(surface_elevated(t))
                .text_color(to_hsla(t.muted))
                .hover(|d| d.bg(surface_elevated_hover(t)).text_color(to_hsla(t.foreground)))
        })
        .child(label.into())
}

/// macOS-style switch control.
pub fn switch_row(id: &'static str, on: bool, title: &'static str, subtitle: Option<&'static str>) -> Stateful<Div> {
    let t = theme();
    // White, as in macOS, unless the accent is too pale to see it.
    let knob = if on && contrast_ratio(Rgb { r: 255, g: 255, b: 255 }, t.accent) < 2.2 {
        on_accent(t)
    } else {
        white()
    };
    div()
        .id(id)
        .w_full()
        .min_w_0()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(16.))
        .cursor_pointer()
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .gap(px(2.))
                .child(
                    div()
                        .w_full()
                        .text_size(px(13.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(to_hsla(t.foreground))
                        .child(title),
                )
                .when_some(subtitle, |d, sub| {
                    d.child(
                        div()
                            .w_full()
                            .text_size(px(12.))
                            .text_color(to_hsla(t.muted))
                            .child(sub),
                    )
                }),
        )
        .child(
            div()
                .flex_none()
                .w(px(34.))
                .h(px(20.))
                .rounded_full()
                .flex()
                .items_center()
                // 2 around the knob in both states: the border takes one of them.
                .when(on, |d| d.p(px(2.)).justify_end().bg(to_hsla(t.accent)))
                .when(!on, |d| {
                    d.p(px(1.))
                        .bg(to_hsla(t.surface_hover))
                        .border_1()
                        .border_color(hairline_strong(t))
                })
                .child(div().size(px(16.)).rounded_full().bg(knob).shadow_sm()),
        )
}

/// Grouped macOS Settings card container.
pub fn card() -> Div {
    let t = theme();
    div()
        .w_full()
        .min_w_0()
        .overflow_hidden()
        .flex()
        .flex_col()
        .rounded(px(8.))
        .bg(surface_elevated(t))
        .border_1()
        .border_color(hairline(t))
}

/// Horizontal hairline divider inside a card or sheet.
pub fn divider() -> Div {
    div().w_full().h(px(1.)).flex_none().bg(hairline(theme()))
}

/// Padding of a row of a [`card`].
pub fn card_row() -> Div {
    div().w_full().min_w_0().px(px(16.)).py(px(12.))
}

/// Name of a group of rows, cards or fields.
pub fn heading_text(title: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(to_hsla(theme().muted))
        .child(title.into())
}

/// A [`heading_text`] right above its card.
pub fn section_heading(title: impl Into<SharedString>) -> Div {
    heading_text(title).pb(px(8.))
}

/// Elevated macOS modal sheet container.
pub fn sheet_frame(width: f32) -> Div {
    let t = theme();
    div()
        .w(px(width))
        .max_w(relative(0.92))
        .max_h(relative(0.88))
        .flex()
        .flex_col()
        .overflow_hidden()
        .rounded(px(12.))
        .bg(to_hsla(t.surface))
        .border_1()
        .border_color(hairline_strong(t))
        .shadow_lg()
        .text_color(to_hsla(t.foreground))
        .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
}

/// Error message of a dialog: a bar pinned above the footer, outside the
/// scrolling body, so it shows wherever the body is scrolled.
pub fn error_bar(message: impl Into<SharedString>) -> Div {
    let t = theme();
    let red = to_hsla(t.ansi[1]);
    div()
        .flex_none()
        .px(px(SHEET_X))
        .py(px(8.))
        .border_t_1()
        .border_color(red.opacity(0.3))
        .bg(red.opacity(0.08))
        .text_size(px(12.))
        .text_color(tone_text(t.ansi[1], t))
        .child(message.into())
}

/// Footer of a dialog: its buttons in a row over a hairline, never scrolled away.
pub fn sheet_footer() -> Div {
    div()
        .flex_none()
        .flex()
        .items_center()
        .gap(px(8.))
        .px(px(SHEET_X))
        .py(px(12.))
        .border_t_1()
        .border_color(hairline(theme()))
}

/// Close the modal open over this window's workspace.
pub fn close_active_modal(window: &mut Window, cx: &mut App) {
    if let Some(Some(ws)) = window.root::<Workspace>() {
        ws.update(cx, |ws, cx| ws.close_modal(window, cx));
    }
}

/// Small native-looking tooltip with one line of text.
pub struct TooltipView(SharedString);

impl Render for TooltipView {
    fn render(&mut self, _window: &mut Window, _cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        div()
            .max_w(px(360.))
            .px(px(8.))
            .py(px(4.))
            .rounded(px(6.))
            .bg(surface_elevated(t))
            .border_1()
            .border_color(hairline_strong(t))
            .shadow_md()
            .font_family(".SystemUIFont")
            .text_size(px(12.))
            .text_color(to_hsla(t.foreground))
            .child(self.0.clone())
    }
}

/// Builder for `.tooltip(...)` showing `text`.
pub fn tooltip(text: impl Into<SharedString>) -> impl Fn(&mut Window, &mut App) -> AnyView + 'static {
    let text = text.into();
    move |_, cx| cx.new(|_| TooltipView(text.clone())).into()
}
