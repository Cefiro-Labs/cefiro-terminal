//! Settings sheet (⌘,): a title bar, the left navigation rail, grouped cards
//! and instant apply (no Save button). Appearance and Typography share a
//! terminal preview, kept in view above the scrolling page (in a short window,
//! at the top of the page), drawn the way the terminal draws: the theme being
//! chosen (with its gradient), the font, size, line height, weight, cursor
//! and minimum contrast. The Updates page shows where updates stand (see
//! [`crate::updater`]), checks on demand and holds their preferences. A
//! `settings.toml` that could not be used as it was at launch is said in a
//! bar above the footer ([`file_notice`]).

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::settings::{self, CursorKind, FontWeightChoice, RightClick, Settings};
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{
    Rgb, THEMES, Theme, ensure_min_contrast, hairline, hairline_strong, is_light, surface_elevated, theme, to_hsla,
    tone_text,
};
use crate::ui::{self, ButtonKind, OneLine};

/// Window height (points) from which the preview stays pinned above the page;
/// below it the sheet is too short and the preview scrolls with the page.
const PINNED_PREVIEW_MIN_H: f32 = 560.;

/// Width of the sheet: the page beside the rail is 510 wide without its
/// margins, so the three columns of the theme gallery are 162 exactly.
const SHEET_W: f32 = 744.;
/// Tall enough for the VPN gateways page without scrolling (see
/// [`crate::vm_monitor`]).
const SHEET_H: f32 = 632.;
/// Margin around a page and the preview.
const PAGE_X: f32 = 20.;
/// Gap between the cards of the theme gallery.
const THEME_GAP: f32 = 12.;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Appearance,
    Typography,
    Behavior,
    Updates,
    Gateways,
}

impl Tab {
    /// Every page, in the rail's order (the command palette lists them).
    pub const ALL: [Tab; 5] = [
        Tab::Appearance,
        Tab::Typography,
        Tab::Behavior,
        Tab::Updates,
        Tab::Gateways,
    ];

    /// The page's name and icon, as its rail shows them.
    pub fn label_and_icon(self) -> (&'static str, &'static str) {
        match self {
            Tab::Appearance => (tr!("Appearance"), "palette"),
            Tab::Typography => (tr!("Typography"), "type"),
            Tab::Behavior => (tr!("Behavior"), "sliders"),
            Tab::Updates => (tr!("Updates"), "download"),
            Tab::Gateways => (tr!("VPN gateways"), "gateway"),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ThemeFilter {
    All,
    Solid,
    Gradient,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ThemeSlot {
    Dark,
    Light,
}

/// Installed monospace fonts (cached once, with Apple's SF Mono surfaced first).
pub fn monospace_fonts(window: &Window) -> Vec<String> {
    static CACHED: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            let ts = window.text_system();
            let fallback = ts.resolve_font(&font("Cefiro-Terminal-no-such-font"));
            let mut v: Vec<String> = ts
                .all_font_names()
                .into_iter()
                .filter(|n| !n.starts_with('.'))
                .filter(|n| {
                    !["Wingdings", "Webdings", "Dingbats", "Symbol"]
                        .iter()
                        .any(|s| n.contains(s))
                })
                .filter(|n| {
                    let id = ts.resolve_font(&font(n.clone()));
                    if id == fallback {
                        return false;
                    }
                    let w = |c| ts.advance(id, px(13.), c).map(|s| s.width).ok();
                    matches!((w('i'), w('m'), w('W')), (Some(a), Some(b), Some(c)) if a == b && b == c && a > px(0.))
                })
                .collect();
            v.sort_by_key(|n| n.to_lowercase());
            v.dedup();
            // Surface Apple's native SF Mono first when present on macOS.
            if settings::has_sf_mono() && !v.iter().any(|n| n.eq_ignore_ascii_case("SF Mono")) {
                v.insert(0, "SF Mono".into());
            }
            v
        })
        .clone()
}

/// What the VPN gateways page is doing with the VM.
#[derive(Clone, Copy, PartialEq, Eq)]
enum VmTask {
    Stopping,
    Restarting,
}

#[derive(Clone, PartialEq)]
enum VmState {
    Loading,
    Off,
    Running {
        status: serde_json::Value,
        /// `(gateway_id, display_name, state)`
        tunnels: Vec<(String, String, String)>,
    },
}

pub struct SettingsDialog {
    tab: Tab,
    theme_filter: ThemeFilter,
    theme_slot: ThemeSlot,
    font: Entity<TextInput>,
    fonts: Vec<String>,
    shells: Vec<String>,
    font_error: Option<String>,
    /// Gateway VM status; starts as `Loading` to avoid flashing "Apagada".
    vm: VmState,
    /// Shutting down or restarting the VM: its buttons wait.
    vm_task: Option<VmTask>,
    vm_error: Option<String>,
    /// The VM's load over the last minute, for the Monitoring charts.
    vm_monitor: crate::vm_monitor::VmMonitor,
    /// Saved connections with a theme of their own (read when the sheet opens).
    profile_themes: usize,
    /// The updater's state last drawn ([`crate::updater::generation`]), and
    /// whether an update was on offer then (the rail's dot).
    updates_seen: u64,
    update_offered: bool,
    focus: FocusHandle,
    _sub: Subscription,
    /// The VM's state while its page is shown, and the update state.
    _vm_poll: Task<()>,
}

fn change(f: impl FnOnce(&mut Settings), cx: &mut App) {
    settings::update(f);
    cx.refresh_windows();
}

/// What to say about a `settings.toml` that could not be used as it was at
/// launch, if there was one: what was left out, and what became of the file.
fn file_notice() -> Option<String> {
    if let Some(e) = settings::save_error() {
        return Some(tr!("Settings could not be saved: {}", e));
    }
    let issue = settings::file_issue()?;
    let what = if issue.ignored.is_empty() {
        tr!("settings.toml could not be read, so the defaults are in use.").to_string()
    } else {
        tr!(
            "Some values in settings.toml were not understood and use their defaults: {names}.",
            names = issue.ignored.join(", ")
        )
    };
    let file = if issue.unsaved {
        tr!("The file could not be moved aside, so changes are not saved over it.")
    } else {
        tr!("The file as it was is kept as settings.toml.invalid before any change is saved.")
    };
    Some(format!("{what} {file}"))
}

fn confirm_clear_history(window: &mut Window, cx: &mut App) {
    let answer = window.prompt(
        PromptLevel::Warning,
        tr!("Clear the saved terminal history?"),
        Some(tr!("Open terminals and text logs are unaffected.")),
        &[tr!("Clear history"), tr!("Cancel")],
        cx,
    );
    window
        .spawn(cx, async move |cx| {
            if answer.await != Ok(0) {
                return;
            }
            let result = cx
                .background_executor()
                .spawn(async { crate::state::clear_history() })
                .await;
            let _ = cx.update(|window, cx| {
                let msg = result.err().unwrap_or_else(|| tr!("Saved history cleared").into());
                let _answer = window.prompt(PromptLevel::Info, &msg, None, &[tr!("OK")], cx);
            });
        })
        .detach();
}

/// The page of a tab: its groups in a column.
fn page() -> Div {
    div().w_full().min_w_0().p(px(PAGE_X)).flex().flex_col().gap(px(20.))
}

/// A heading and what goes under it.
fn group(title: impl Into<SharedString>, body: impl IntoElement) -> Div {
    div().w_full().min_w_0().child(ui::section_heading(title)).child(body)
}

/// Name and explanation of a setting.
fn setting_label(title: &'static str, subtitle: Option<&'static str>) -> Div {
    div()
        .min_w_0()
        .flex()
        .flex_col()
        .gap(px(2.))
        .child(
            div()
                .w_full()
                .text_size(px(13.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(theme().foreground))
                .child(title),
        )
        .when_some(subtitle, |d, sub| d.child(ui::note(sub).w_full()))
}

fn setting_row(title: &'static str, subtitle: Option<&'static str>, control: impl IntoElement) -> Div {
    ui::card_row()
        .flex()
        .items_center()
        .justify_between()
        .gap(px(16.))
        .child(setting_label(title, subtitle).flex_1())
        .child(div().flex_none().child(control))
}

fn setting_row_stacked(title: &'static str, subtitle: Option<&'static str>, control: impl IntoElement) -> Div {
    ui::card_row()
        .flex()
        .flex_col()
        .gap(px(8.))
        .child(setting_label(title, subtitle).w_full())
        .child(div().w_full().min_w_0().child(control))
}

/// A setting that is on or off; `flip` changes it.
fn setting_switch(
    id: &'static str,
    on: bool,
    title: &'static str,
    subtitle: &'static str,
    flip: impl Fn(&mut Settings) + 'static,
) -> Div {
    ui::card_row().child(ui::switch_row(id, on, title, Some(subtitle)).on_click(move |_, _, cx| change(&flip, cx)))
}

/// A value between its − and + buttons. As wide as the longest value there
/// is, so the steppers of a card line up.
fn stepper(
    id: &'static str,
    value: String,
    minus: impl Fn(&mut App) + 'static,
    plus: impl Fn(&mut App) + 'static,
) -> Div {
    let t = theme();
    let step_btn = |bid: SharedString, icon_name: &'static str| {
        div()
            .id(bid)
            .size(px(26.))
            .flex()
            .items_center()
            .justify_center()
            .cursor_pointer()
            .hover(|d| d.bg(to_hsla(t.surface_hover)))
            .child(ui::icon(icon_name, 14., to_hsla(t.foreground)))
    };
    // The hover of the buttons is rounded like the box: it isn't clipped to it.
    div()
        .flex()
        .items_center()
        .rounded(px(6.))
        .bg(to_hsla(t.surface))
        .border_1()
        .border_color(hairline_strong(t))
        .child(
            step_btn(format!("{id}-minus").into(), "minus")
                .rounded_l(px(5.))
                .on_click(move |_, _, cx| minus(cx)),
        )
        .child(div().w(px(1.)).h(px(16.)).bg(hairline(t)))
        .child(
            div()
                .min_w(px(76.))
                .px(px(8.))
                .flex()
                .justify_center()
                .text_size(px(13.))
                .font_weight(FontWeight::MEDIUM)
                .text_color(to_hsla(t.foreground))
                .child(value),
        )
        .child(div().w(px(1.)).h(px(16.)).bg(hairline(t)))
        .child(
            step_btn(format!("{id}-plus").into(), "plus")
                .rounded_r(px(5.))
                .on_click(move |_, _, cx| plus(cx)),
        )
}

/// Goes over a card with a gradient in it, as its next sibling: gpui clips to
/// the square, not to the rounded corners, so this ring of the sheet's own
/// color covers what sticks out of them.
fn corner_cover() -> Div {
    div()
        .absolute()
        .inset(px(-4.))
        .rounded(px(12.))
        .border_4()
        .border_color(to_hsla(theme().surface))
}

/// The theme the Appearance page is choosing: with automatic light/dark,
/// the one of the macOS mode being edited; otherwise the app's.
fn edited_theme(st: &Settings, slot: ThemeSlot) -> &'static Theme {
    let name = match (st.auto_theme, slot) {
        (false, _) => return theme(),
        (true, ThemeSlot::Dark) => &st.dark_theme,
        (true, ThemeSlot::Light) => &st.light_theme,
    };
    THEMES.iter().find(|th| th.name == *name).unwrap_or_else(theme)
}

/// A few lines of terminal output drawn like the terminal draws them with
/// `th` and the settings `st`: the theme's gradient behind, the font, size,
/// line height and weight, the cursor shape, and every text color raised to
/// the minimum contrast.
fn terminal_preview(th: &'static Theme, st: &Settings) -> Div {
    let size = st.font_size;
    let ink = |c: Rgb| to_hsla(ensure_min_contrast(c, th.background, st.minimum_contrast));
    let span = |text: &'static str, c: Rgb| div().flex_none().text_color(ink(c)).child(text);
    // Roughly one cell of a monospaced font between the words.
    let line = || {
        div()
            .flex()
            .items_center()
            .gap(px((size * 0.6).round()))
            .whitespace_nowrap()
    };
    let cursor = match st.cursor {
        CursorKind::Block => div().w(px((size * 0.6).round())).h(px(size)).bg(to_hsla(th.cursor)),
        CursorKind::Beam => div().w(px(2.)).h(px(size)).bg(to_hsla(th.cursor)),
        CursorKind::Underline => div()
            .w(px((size * 0.6).round()))
            .h(px(size))
            .flex()
            .items_end()
            .child(div().w_full().h(px(2.)).bg(to_hsla(th.cursor))),
    };
    let gradient = th.gradient.and_then(crate::gradients::by_id).map(|preset| {
        let paint = crate::gradients::GradientPaint {
            preset,
            dir: st.gradient_direction,
            with_effect: st.gradient_effect,
            base_bg: th.background,
            intensity: st.gradient_intensity,
            scale: 0.55,
        };
        div().absolute().inset_0().child(
            canvas(
                |_, _, _| {},
                move |bounds, _, window, cx| crate::gradients::paint_gradient(bounds, paint, window, cx),
            )
            .size_full(),
        )
    });
    let cover = gradient.is_some().then(corner_cover);
    let sample = div()
        .relative()
        .w_full()
        .max_h(px(160.))
        .overflow_hidden()
        .rounded(px(8.))
        .border_1()
        .border_color(hairline_strong(theme()))
        .bg(to_hsla(th.background))
        .children(gradient)
        .child(
            div()
                .relative()
                .px(px(16.))
                .py(px(12.))
                .flex()
                .flex_col()
                .font_family(SharedString::from(settings::resolved_font_family(&st.font_family)))
                .font_weight(st.font_weight.to_gpui())
                .text_size(px(size))
                .line_height(px((size * st.line_height).round()))
                .child(
                    line()
                        .child(span("deploy@web-01", th.ansi[2]))
                        .child(span("~/srv/app", th.ansi[4]))
                        .child(span("(main)", th.ansi[5]))
                        .child(span("$ git status -sb", th.foreground)),
                )
                .child(
                    line()
                        .child(span("M", th.ansi[3]))
                        .child(span("src/main.rs", th.foreground))
                        .child(span("A", th.ansi[2]))
                        .child(span("docs/notes.md", th.foreground))
                        .child(span("??", th.ansi[1]))
                        .child(span("tmp/", th.ansi[8])),
                )
                .child(
                    line()
                        .child(span("error:", th.ansi[1]))
                        .child(span("connection refused", th.foreground))
                        .child(span("# retry in 5 s", th.ansi[8])),
                )
                .child(
                    line()
                        .child(span("0O 1lI {} [] () → ñ áéíóú", th.foreground))
                        .child(span("selected", th.foreground).bg(to_hsla(th.selection)))
                        .child(cursor),
                )
                .child(
                    div().pt(px(6.)).flex().gap(px(4.)).children(
                        th.ansi
                            .iter()
                            .map(|c| div().w(px(14.)).h(px(6.)).rounded(px(2.)).bg(to_hsla(*c))),
                    ),
                ),
        );
    div().relative().w_full().child(sample).children(cover)
}

/// A theme of the gallery: a picture of it, its name and, with a gradient,
/// the name of its effect. The chosen one has a ring and a check. The theme
/// picker of the connection editor shows them too.
pub(crate) fn theme_card(
    ix: usize,
    th: &'static Theme,
    gradient: Option<&'static crate::gradients::GradientPreset>,
    on: bool,
    st: &Settings,
    choose: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Div {
    let t = theme();
    let caption = div()
        .px(px(12.))
        .py(px(8.))
        .flex()
        .flex_col()
        .gap(px(2.))
        .border_t_1()
        .border_color(hairline(t))
        .child(
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(
                    div()
                        .flex_1()
                        .one_line(th.name)
                        .text_size(px(12.))
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(to_hsla(if on { t.foreground } else { t.muted })),
                )
                .child(div().size(px(6.)).flex_none().rounded_full().bg(to_hsla(th.accent))),
        )
        .when_some(gradient, |d, g| {
            d.child(
                div()
                    .one_line(crate::i18n::tr(g.effect_label))
                    .text_size(px(11.))
                    .text_color(to_hsla(t.muted)),
            )
        });
    let card = div()
        .id(("theme", ix))
        .w_full()
        .flex()
        .flex_col()
        .overflow_hidden()
        .rounded(px(8.))
        .cursor_pointer()
        .border_1()
        .border_color(hairline_strong(t))
        .bg(surface_elevated(t))
        .when(!on, |d| d.hover(|d| d.border_color(to_hsla(t.foreground).opacity(0.3))))
        .child(match gradient {
            Some(g) => gradient_picture(g, th, st),
            None => solid_picture(th),
        })
        .child(caption)
        .on_click(choose);
    let accent = to_hsla(t.accent);
    div()
        .relative()
        .w_full()
        .min_w_0()
        .child(card)
        .when(gradient.is_some(), |d| d.child(corner_cover()))
        .when(on, |d| {
            // Over the border and one point around it, so choosing a theme moves nothing.
            d.child(
                div()
                    .absolute()
                    .inset(px(-1.))
                    .rounded(px(9.))
                    .border_2()
                    .border_color(accent),
            )
            .child(
                div()
                    .absolute()
                    .top(px(8.))
                    .right(px(8.))
                    .size(px(16.))
                    .flex()
                    .items_center()
                    .justify_center()
                    .rounded_full()
                    .bg(accent)
                    .child(ui::icon("check", 12., crate::theme::on_accent(t))),
            )
        })
}

fn gradient_picture(preset: &'static crate::gradients::GradientPreset, th: &'static Theme, st: &Settings) -> Div {
    let paint = crate::gradients::GradientPaint {
        preset,
        dir: st.gradient_direction,
        with_effect: st.gradient_effect,
        base_bg: th.background,
        intensity: 1.0,
        scale: 0.55,
    };
    div()
        .w_full()
        .h(px(76.))
        .overflow_hidden()
        .rounded_t(px(7.))
        .bg(to_hsla(th.background))
        .child(
            canvas(
                |_, _, _| {},
                move |bounds, _, window, cx| crate::gradients::paint_gradient(bounds, paint, window, cx),
            )
            .size_full(),
        )
}

/// A tiny terminal in the colors of `th`.
fn solid_picture(th: &'static Theme) -> Div {
    let dot = |c: Rgb| div().size(px(6.)).rounded_full().bg(to_hsla(c));
    let word = |w: f32, c: Rgb| div().w(px(w)).h(px(4.)).rounded_full().bg(to_hsla(c));
    let row = || div().flex().gap(px(4.));
    div()
        .w_full()
        .h(px(56.))
        .p(px(12.))
        .flex()
        .flex_col()
        .justify_between()
        .rounded_t(px(7.))
        .bg(to_hsla(th.background))
        .child(
            row()
                .child(dot(th.ansi[1]))
                .child(dot(th.ansi[3]))
                .child(dot(th.ansi[2])),
        )
        .child(
            div()
                .flex()
                .flex_col()
                .gap(px(4.))
                .child(row().child(word(26., th.ansi[2])).child(word(46., th.foreground)))
                .child(
                    row()
                        .child(word(18., th.ansi[4]))
                        .child(word(34., th.ansi[5]))
                        .child(word(22., th.muted)),
                ),
        )
}

/// Connects a gateway again after Restart VM: quietly, or in its own tab
/// (Gateways › Connect) when its VPN asks something (OTP, push) or it fails,
/// so it can be answered there or the reason shows. Also once Settings closes.
fn reconnect_gateway(id: String, cx: &mut AsyncApp) {
    cx.spawn(async move |cx| {
        let quiet = cx
            .background_executor()
            .spawn({
                let id = id.clone();
                async move {
                    let gw = crate::profiles::Store::load()
                        .ok()
                        .and_then(|s| s.gateways.into_iter().find(|g| g.id == id))?;
                    Some(crate::vmd::reconnect_quietly(&gw).is_ok())
                }
            })
            .await;
        // `None`: deleted meanwhile, nothing to connect.
        if quiet == Some(false) {
            let _ = cx.update(|cx| cx.dispatch_action(&crate::workspace::ConnectGateway { id }));
        }
    })
    .detach();
}

fn query_vm_state() -> VmState {
    let Some(st) = crate::vmd::status() else {
        return VmState::Off;
    };
    let names: std::collections::HashMap<String, String> = crate::profiles::Store::load()
        .map(|s| s.gateways.into_iter().map(|g| (g.id, g.name)).collect())
        .unwrap_or_default();
    let tunnels = crate::vmd::active_tunnels()
        .into_iter()
        .map(|(id, state)| {
            let name = names.get(&id).cloned().unwrap_or_else(|| id.clone());
            (id, name, state)
        })
        .collect();
    VmState::Running { status: st, tunnels }
}

impl SettingsDialog {
    /// Shows `tab`, as its item in the rail does.
    pub fn show_tab(&mut self, tab: Tab, cx: &mut Context<Self>) {
        self.tab = tab;
        if tab == Tab::Gateways {
            self.refresh_vm(cx);
        }
        cx.notify();
    }

    fn refresh_vm(&mut self, cx: &mut Context<Self>) {
        cx.spawn(async move |this, cx| {
            let vm = cx.background_executor().spawn(async { query_vm_state() }).await;
            let _ = this.update(cx, |d, cx| {
                if d.vm != vm {
                    d.vm = vm;
                    cx.notify();
                }
            });
        })
        .detach();
    }

    pub fn new_on(tab: Tab, window: &mut Window, cx: &mut Context<Self>) -> Self {
        let st = settings::get();
        let font = cx.new(|cx| TextInput::new("SF Mono", cx).with_text(st.font_family.clone()));
        let sub = cx.subscribe_in(
            &font,
            window,
            |d: &mut SettingsDialog, input, ev: &InputEvent, window, cx| match ev {
                InputEvent::Changed | InputEvent::Submit => {
                    let typed = input.read(cx).text().trim().to_string();
                    match d.fonts.iter().find(|f| f.eq_ignore_ascii_case(&typed)).cloned() {
                        Some(name) => {
                            d.font_error = None;
                            change(|s| s.font_family = name, cx);
                        }
                        // Still typing a name that some font contains: the
                        // chips below narrow down to it, no error yet.
                        None if typed.is_empty()
                            || (matches!(ev, InputEvent::Changed)
                                && d.fonts.iter().any(|f| f.to_lowercase().contains(&typed.to_lowercase()))) =>
                        {
                            d.font_error = None
                        }
                        None => {
                            d.font_error = Some(tr!("“{typed}” is not an installed monospaced font.", typed = typed));
                        }
                    }
                    cx.notify();
                }
                InputEvent::Cancel => ui::close_active_modal(window, cx),
                _ => {}
            },
        );
        let fonts = monospace_fonts(window);
        let shells = crate::profiles::available_shells();
        let focus = cx.focus_handle();
        window.focus(&focus);
        let vm_poll = cx.spawn(async move |this, cx| {
            let mut tick = 0u32;
            loop {
                let Ok((on_gateways, vm_busy)) =
                    this.read_with(cx, |d, _| (d.tab == Tab::Gateways, d.vm_task.is_some()))
                else {
                    break;
                };
                // The VM every 2 s while its page is shown (skip while a VM task is running).
                if on_gateways && !vm_busy && tick.is_multiple_of(4) {
                    let vm = cx.background_executor().spawn(async { query_vm_state() }).await;
                    if this
                        .update(cx, |d, cx| {
                            if d.vm != vm {
                                d.vm = vm;
                                cx.notify();
                            }
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                // The VM's load every second, for the Monitoring charts.
                if on_gateways && !vm_busy && tick.is_multiple_of(2) {
                    let Ok(running) = this.read_with(cx, |d, _| matches!(d.vm, VmState::Running { .. })) else {
                        break;
                    };
                    let sample = if running {
                        Some(cx.background_executor().spawn(async { crate::vmd::stats() }).await)
                    } else {
                        None
                    };
                    let updated = this.update(cx, |d, cx| match sample {
                        Some(s) => {
                            d.vm_monitor.record(s);
                            cx.notify();
                        }
                        // Stopped: the next start is another history.
                        None if !d.vm_monitor.is_empty() => {
                            d.vm_monitor.clear();
                            cx.notify();
                        }
                        None => {}
                    });
                    if updated.is_err() {
                        break;
                    }
                }
                // Updates as soon as they change.
                if this.update(cx, |d, cx| d.sync_updates(tick, cx)).is_err() {
                    break;
                }
                tick = tick.wrapping_add(1);
                cx.background_executor()
                    .timer(std::time::Duration::from_millis(500))
                    .await;
            }
        });
        cx.spawn(async move |this, cx| {
            let n = cx
                .background_executor()
                .spawn(async {
                    crate::profiles::Store::load()
                        .map(|s| s.profiles.iter().filter(|p| !p.terminal.theme.is_empty()).count())
                        .unwrap_or(0)
                })
                .await;
            let _ = this.update(cx, |d, cx| {
                d.profile_themes = n;
                cx.notify();
            });
        })
        .detach();
        Self {
            tab,
            theme_filter: ThemeFilter::All,
            theme_slot: if settings::is_system_dark() {
                ThemeSlot::Dark
            } else {
                ThemeSlot::Light
            },
            font,
            fonts,
            shells,
            font_error: None,
            vm: VmState::Loading,
            vm_task: None,
            vm_error: None,
            vm_monitor: Default::default(),
            profile_themes: 0,
            updates_seen: crate::updater::generation(),
            update_offered: crate::update_dialog::offer(&crate::updater::state()).is_some(),
            focus,
            _sub: sub,
            _vm_poll: vm_poll,
        }
    }

    /// Redraws when the update state changed and it shows: on the Updates
    /// page, or in the rail's dot. On that page also every 30 s, for
    /// "Last checked …".
    fn sync_updates(&mut self, tick: u32, cx: &mut Context<Self>) {
        let generation = crate::updater::generation();
        let on_page = self.tab == Tab::Updates;
        if generation != self.updates_seen {
            self.updates_seen = generation;
            let offered = crate::update_dialog::offer(&crate::updater::state()).is_some();
            if on_page || offered != self.update_offered {
                self.update_offered = offered;
                cx.notify();
            }
        } else if on_page && tick.is_multiple_of(60) {
            cx.notify();
        }
    }

    fn render_appearance(&self, st: &Settings, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let active_grad = edited_theme(st, self.theme_slot)
            .gradient
            .and_then(crate::gradients::by_id);

        let total = THEMES.len();
        let grad_count = THEMES.iter().filter(|th| th.gradient.is_some()).count();
        let solid_count = total - grad_count;
        let auto_theme = st.auto_theme;
        let slot = self.theme_slot;
        let selected_name: &str = if auto_theme {
            match slot {
                ThemeSlot::Dark => &st.dark_theme,
                ThemeSlot::Light => &st.light_theme,
            }
        } else {
            t.name
        };

        let auto_mode_card =
            group(
                tr!("Appearance mode"),
                ui::card()
                    .child(setting_switch(
                        "auto-theme",
                        st.auto_theme,
                        tr!("Match macOS appearance"),
                        tr!("Automatically switches between a dark and a light theme with macOS"),
                        |s| s.auto_theme = !s.auto_theme,
                    ))
                    .when(st.auto_theme, |card| {
                        let dark_label = tr!("Dark: {}", st.dark_theme);
                        let light_label = tr!("Light: {}", st.light_theme);
                        let slot_chips =
                            div()
                                .w_full()
                                .flex()
                                .flex_wrap()
                                .gap(px(6.))
                                .child(ui::chip("slot-dark", dark_label, slot == ThemeSlot::Dark).on_click(
                                    cx.listener(|dlg, _, _, cx| {
                                        dlg.theme_slot = ThemeSlot::Dark;
                                        cx.notify();
                                    }),
                                ))
                                .child(ui::chip("slot-light", light_label, slot == ThemeSlot::Light).on_click(
                                    cx.listener(|dlg, _, _, cx| {
                                        dlg.theme_slot = ThemeSlot::Light;
                                        cx.notify();
                                    }),
                                ));
                        card.child(ui::divider()).child(setting_row_stacked(
                            tr!("Theme to edit"),
                            Some(tr!("Choose a theme below for the selected macOS mode")),
                            slot_chips,
                        ))
                    }),
            );

        let filter_bar = [
            (ThemeFilter::All, tr!("All ({total})", total = total)),
            (
                ThemeFilter::Gradient,
                tr!("Gradient ({grad_count})", grad_count = grad_count),
            ),
            (
                ThemeFilter::Solid,
                tr!("Solid colors ({solid_count})", solid_count = solid_count),
            ),
        ]
        .into_iter()
        .fold(div().w_full().flex().flex_wrap().gap(px(6.)), |d, (mode, label)| {
            let on = self.theme_filter == mode;
            d.child(
                ui::chip(SharedString::from(format!("tf-{label}")), label, on).on_click(cx.listener(
                    move |dlg, _, _, cx| {
                        dlg.theme_filter = mode;
                        cx.notify();
                    },
                )),
            )
        });

        let grad_controls = active_grad.map(|g| {
            let intensities = [0.15f32, 0.30, 0.45, 0.70, 1.0].into_iter().fold(
                div().w_full().flex().flex_wrap().gap(px(6.)),
                |d, v| {
                    let pct = (v * 100.0).round() as u8;
                    let on = (st.gradient_intensity - v).abs() < 0.03;
                    d.child(
                        ui::chip(SharedString::from(format!("gi-{pct}")), crate::units::percent(pct), on)
                            .on_click(move |_, _, cx| change(|s| s.gradient_intensity = v, cx)),
                    )
                },
            );

            let dirs =
                crate::gradients::Direction::ALL
                    .into_iter()
                    .fold(div().flex().gap(px(6.)), |d, (dir, label)| {
                        d.child(
                            ui::chip(
                                SharedString::from(format!("gdir-{label}")),
                                crate::i18n::tr(label),
                                st.gradient_direction == dir,
                            )
                            .on_click(move |_, _, cx| change(|s| s.gradient_direction = dir, cx)),
                        )
                    });

            let active_meta = format!("{} · {}", g.name, crate::i18n::tr(g.effect_label));
            let last = g.stops.len() - 1;
            let stops = g.stops.into_iter().enumerate().map(|(i, c)| {
                div()
                    .flex_1()
                    .h_full()
                    .when(i == 0, |d| d.rounded_l(px(4.)))
                    .when(i == last, |d| d.rounded_r(px(4.)))
                    .bg(to_hsla(c))
            });

            group(
                tr!("Gradient settings"),
                ui::card()
                    .child(
                        ui::card_row()
                            .flex()
                            .items_center()
                            .gap(px(12.))
                            .child(ui::note_line(active_meta).flex_1())
                            .child(div().flex_none().flex().h(px(8.)).w(px(68.)).children(stops)),
                    )
                    .child(ui::divider())
                    .child(setting_row_stacked(
                        tr!("Intensity in the terminal"),
                        Some(tr!(
                            "Blends the gradient over the theme background to keep contrast while typing"
                        )),
                        intensities,
                    ))
                    .child(ui::divider())
                    .child(setting_row(tr!("Direction"), None, dirs))
                    .child(ui::divider())
                    .child(setting_switch(
                        "grad-effect",
                        st.gradient_effect,
                        tr!("Procedural texture effect"),
                        tr!("Each theme's native vector pattern (fluted glass, CRT, dither, lines…)"),
                        |s| s.gradient_effect = !s.gradient_effect,
                    )),
            )
        });

        let grid = || div().w_full().min_w_0().grid().grid_cols(3).gap(px(THEME_GAP));
        let (mut grad_grid, mut solid_dark_grid, mut solid_light_grid) = (grid(), grid(), grid());
        for (i, th) in THEMES.iter().enumerate() {
            let gradient = th.gradient.and_then(crate::gradients::by_id);
            let shown = match self.theme_filter {
                ThemeFilter::All => true,
                ThemeFilter::Gradient => gradient.is_some(),
                ThemeFilter::Solid => gradient.is_none(),
            };
            if !shown {
                continue;
            }
            let name = th.name;
            let card = theme_card(i, th, gradient, name == selected_name, st, move |_, _, cx| {
                change(
                    |s| {
                        let kept = match (auto_theme, slot) {
                            (false, _) => &mut s.theme,
                            (true, ThemeSlot::Dark) => &mut s.dark_theme,
                            (true, ThemeSlot::Light) => &mut s.light_theme,
                        };
                        *kept = name.to_string();
                    },
                    cx,
                )
            });
            if gradient.is_some() {
                grad_grid = grad_grid.child(card);
            } else if is_light(th) {
                solid_light_grid = solid_light_grid.child(card);
            } else {
                solid_dark_grid = solid_dark_grid.child(card);
            }
        }
        let mut galleries = Vec::new();
        if self.theme_filter != ThemeFilter::Solid {
            galleries.push(group(
                tr!("Gradient themes · {}", crate::gradients::GRADIENTS.len()),
                grad_grid,
            ));
        }
        if self.theme_filter != ThemeFilter::Gradient {
            galleries.push(group(tr!("Solid colors · dark"), solid_dark_grid));
            galleries.push(group(tr!("Solid colors · light"), solid_light_grid));
        }
        let mut galleries = galleries.into_iter();

        let opacity = [1.0f32, 0.95, 0.9, 0.85, 0.8, 0.7].into_iter().fold(
            div().w_full().flex().flex_wrap().gap(px(6.)),
            |d, o| {
                let pct = (o * 100.0).round() as u8;
                d.child(
                    ui::chip(
                        SharedString::from(format!("op-{pct}")),
                        crate::units::percent(pct),
                        (st.opacity - o).abs() < 0.01,
                    )
                    .on_click(move |_, _, cx| change(|s| s.opacity = o, cx)),
                )
            },
        );

        let min_contrast = [
            (1.0f32, tr!("Off")),
            (3.0, "3:1"),
            (4.5, "4.5:1 (AA)"),
            (7.0, "7:1 (AAA)"),
        ]
        .into_iter()
        .fold(div().w_full().flex().flex_wrap().gap(px(6.)), |d, (v, label)| {
            d.child(
                ui::chip(
                    SharedString::from(format!("mc-{label}")),
                    label,
                    (st.minimum_contrast - v).abs() < 0.05,
                )
                .on_click(move |_, _, cx| change(|s| s.minimum_contrast = v, cx)),
            )
        });

        let hint = tr!("Each connection can use its own theme, font and size in its Terminal page.");
        let profile_overrides = match self.profile_themes {
            0 => hint.to_string(),
            1 => format!("{hint} {}", tr!("1 connection uses its own theme.")),
            n => format!("{hint} {}", tr!("{n} connections use their own theme.", n = n)),
        };

        page()
            .child(auto_mode_card)
            .children(grad_controls)
            // The filter goes right above the list it filters.
            .child(
                div()
                    .w_full()
                    .min_w_0()
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .child(filter_bar)
                    .children(galleries.next()),
            )
            .children(galleries)
            .child(group(
                tr!("Terminal output"),
                ui::card()
                    .child(setting_row_stacked(
                        tr!("Minimum text contrast"),
                        Some(tr!("Raises low-contrast ANSI colors to meet WCAG readability")),
                        min_contrast,
                    ))
                    .child(ui::divider())
                    .child(
                        ui::card_row()
                            .flex()
                            .items_start()
                            .gap(px(8.))
                            // On the middle of the first line of the text.
                            .child(div().pt(px(3.)).child(ui::icon("palette", 14., to_hsla(t.muted))))
                            .child(ui::note(profile_overrides).flex_1().min_w_0()),
                    ),
            ))
            .child(group(
                tr!("Window"),
                ui::card()
                    .child(setting_row_stacked(
                        tr!("Opacity"),
                        Some(tr!("Below 100% turns on the native macOS blur")),
                        opacity,
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "dim-panes",
                        st.dim_inactive_panes,
                        tr!("Dim unfocused panes"),
                        tr!("With a split tab, highlights the pane you are typing in"),
                        |s| s.dim_inactive_panes = !s.dim_inactive_panes,
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "status-bar",
                        st.show_status_bar,
                        tr!("Show status bar"),
                        tr!("Connection, route and read-only lock of the focused pane, at the bottom of the window"),
                        |s| s.show_status_bar = !s.show_status_bar,
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "sidebar-compact",
                        st.sidebar_compact,
                        tr!("Use compact rows in the sidebar"),
                        tr!("Hides the address under each connection; search results still show it"),
                        |s| s.sidebar_compact = !s.sidebar_compact,
                    )),
            ))
    }

    fn render_typography(&self, st: &Settings, cx: &mut Context<Self>) -> Div {
        let t = theme();
        // While a name is being typed the chips narrow down to the fonts that
        // contain it; a full name (or nothing) shows them all.
        let typed = self.font.read(cx).text().trim().to_lowercase();
        let filter = Some(typed).filter(|q| {
            let (mut exact, mut partial) = (false, false);
            for f in self.fonts.iter().map(|f| f.to_lowercase()) {
                exact |= f == *q;
                partial |= f.contains(q.as_str());
            }
            // Nothing matches: keep every font at hand instead of an empty row.
            !q.is_empty() && !exact && partial
        });
        let font_chips = self
            .fonts
            .iter()
            .enumerate()
            .filter(|(_, f)| filter.as_ref().is_none_or(|q| f.to_lowercase().contains(q)))
            .fold(div().flex().flex_wrap().gap(px(6.)), |d, (i, f)| {
                let f = f.clone();
                let input = self.font.clone();
                let on = st.font_family.eq_ignore_ascii_case(&f);
                let display_fam = settings::resolved_font_family(&f);
                d.child(
                    ui::chip(("font", i), f.clone(), on)
                        .font_family(SharedString::from(display_fam))
                        .on_click(cx.listener(move |d, _, _, cx| {
                            input.update(cx, |i, cx| {
                                i.set_text(f.clone());
                                cx.notify();
                            });
                            d.font_error = None;
                            let name = f.clone();
                            change(|s| s.font_family = name, cx);
                        })),
                )
            });

        let weight = [
            (FontWeightChoice::Regular, tr!("Regular")),
            (FontWeightChoice::Medium, tr!("Medium (sharper)")),
        ]
        .into_iter()
        .fold(div().w_full().flex().flex_wrap().gap(px(6.)), |d, (w, l)| {
            d.child(ui::chip(l, l, st.font_weight == w).on_click(move |_, _, cx| change(|s| s.font_weight = w, cx)))
        });

        let cursor = [
            (CursorKind::Block, tr!("Block")),
            (CursorKind::Beam, tr!("Bar")),
            (CursorKind::Underline, tr!("Underline")),
        ]
        .into_iter()
        .fold(div().flex().gap(px(6.)), |d, (k, l)| {
            d.child(ui::chip(l, l, st.cursor == k).on_click(move |_, _, cx| change(|s| s.cursor = k, cx)))
        });

        page()
            .child(group(
                tr!("Font"),
                ui::card()
                    .p(px(16.))
                    .gap(px(12.))
                    .child(self.font.clone())
                    .when_some(self.font_error.clone(), |d, e| {
                        d.child(ui::note(e).text_color(tone_text(t.ansi[1], t)))
                    })
                    .child(font_chips),
            ))
            .child(group(
                tr!("Metrics and cursor"),
                ui::card()
                    .child(setting_row(
                        tr!("Font size"),
                        None,
                        stepper(
                            "size",
                            format!("{:.1} pt", st.font_size),
                            |cx| change(|s| s.font_size = ((s.font_size - 0.5) * 2.0).round() / 2.0, cx),
                            |cx| change(|s| s.font_size = ((s.font_size + 0.5) * 2.0).round() / 2.0, cx),
                        ),
                    ))
                    .child(ui::divider())
                    .child(setting_row(
                        tr!("Line spacing"),
                        None,
                        stepper(
                            "lh",
                            format!("{:.2}", st.line_height),
                            |cx| change(|s| s.line_height = ((s.line_height - 0.05) * 100.0).round() / 100.0, cx),
                            |cx| change(|s| s.line_height = ((s.line_height + 0.05) * 100.0).round() / 100.0, cx),
                        ),
                    ))
                    .child(ui::divider())
                    .child(setting_row_stacked(
                        tr!("Stroke weight"),
                        Some(tr!("“Medium” is recommended for the best contrast on dark screens")),
                        weight,
                    ))
                    .child(ui::divider())
                    .child(setting_row(tr!("Cursor"), None, cursor)),
            ))
    }

    fn render_behavior(&self, st: &Settings) -> Div {
        let right_click = [
            (RightClick::CopyPaste, tr!("Copy / Paste")),
            (RightClick::Menu, tr!("Context menu")),
        ]
        .into_iter()
        .fold(div().flex().gap(px(6.)), |d, (k, l)| {
            d.child(ui::chip(l, l, st.right_click == k).on_click(move |_, _, cx| change(|s| s.right_click = k, cx)))
        });

        let scrollback = [1_000usize, 5_000, 10_000, 50_000, 100_000].into_iter().fold(
            div().w_full().flex().flex_wrap().gap(px(6.)),
            |d, n| {
                let label = if n >= 1000 {
                    format!("{}k", n / 1000)
                } else {
                    n.to_string()
                };
                d.child(
                    ui::chip(SharedString::from(format!("sb-{n}")), label, st.scrollback == n)
                        .on_click(move |_, _, cx| change(|s| s.scrollback = n, cx)),
                )
            },
        );

        let current = crate::i18n::Lang::from_code(&st.language);
        // No wrapping: inside the row's fixed-width slot a wrapping row sizes
        // to its first chip and the other languages end up out of sight.
        let languages = crate::i18n::Lang::ALL
            .into_iter()
            .fold(div().flex().gap(px(6.)), |d, lang| {
                d.child(
                    ui::chip(("lang", lang as usize), lang.name(), current == lang).on_click(move |_, _, cx| {
                        // English is the default, so it leaves no line in settings.toml.
                        let code = if lang == crate::i18n::Lang::English {
                            ""
                        } else {
                            lang.code()
                        };
                        change(|s| s.language = code.to_string(), cx);
                    }),
                )
            });

        let sys_shell = settings::system_shell();
        let sys_label = tr!("System ({})", crate::profiles::shell_short_name(&sys_shell));
        let mut shell_chips = div().flex().flex_wrap().gap(px(6.)).child(
            ui::chip("sh-sys", sys_label, st.default_shell.trim().is_empty())
                .on_click(|_, _, cx| change(|s| s.default_shell.clear(), cx)),
        );
        for (i, path) in self.shells.iter().enumerate() {
            let label = crate::profiles::shell_chip_label(path, &self.shells);
            let on = st.default_shell.trim() == path;
            let p = path.clone();
            shell_chips = shell_chips.child(ui::chip(("sh", i), label, on).on_click(move |_, _, cx| {
                let p = p.clone();
                change(|s| s.default_shell = p, cx);
            }));
        }

        let notify_secs = [
            (0u64, tr!("Off")),
            (5, "5 s"),
            (10, "10 s"),
            (30, "30 s"),
            (60, "1 min"),
        ]
        .into_iter()
        .fold(div().w_full().flex().flex_wrap().gap(px(6.)), |d, (secs, label)| {
            d.child(
                ui::chip(
                    SharedString::from(format!("nfy-{secs}")),
                    label,
                    st.notify_command_secs == secs,
                )
                .on_click(move |_, _, cx| change(|s| s.notify_command_secs = secs, cx)),
            )
        });

        page()
            .child(group(
                tr!("Language"),
                ui::card().child(setting_row(tr!("Interface language"), None, languages)),
            ))
            .child(group(
                tr!("Local terminal"),
                ui::card()
                    .child(setting_row_stacked(
                        tr!("Default shell"),
                        Some(tr!("Used when opening new local tabs (⌘T, + or Local terminal)")),
                        shell_chips,
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "shell-integration",
                        st.shell_integration,
                        tr!("Automatic shell integration"),
                        tr!("Adds OSC 7 folder tracking and OSC 133 prompt marks to zsh, bash and fish"),
                        |s| s.shell_integration = !s.shell_integration,
                    ))
                    .child(ui::divider())
                    .child(setting_row_stacked(
                        tr!("Notify after long commands"),
                        Some(tr!(
                            "Sends a macOS notification when a command in an unfocused tab finishes"
                        )),
                        notify_secs,
                    )),
            ))
            .child(group(
                tr!("Mouse and clipboard"),
                ui::card()
                    .child(setting_switch(
                        "copy-sel",
                        st.copy_on_select,
                        tr!("Copy on select"),
                        tr!("Copies any text selected in the terminal automatically"),
                        |s| s.copy_on_select = !s.copy_on_select,
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "hide-mouse",
                        st.mouse_hide_while_typing,
                        tr!("Hide pointer while typing"),
                        tr!("Hides the mouse cursor over the terminal until you move it"),
                        |s| s.mouse_hide_while_typing = !s.mouse_hide_while_typing,
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "clip-background",
                        st.clipboard_write_background,
                        tr!("Let background panes copy"),
                        tr!("Programs in panes without focus copy without asking (OSC 52); read-only panes never can"),
                        |s| s.clipboard_write_background = !s.clipboard_write_background,
                    ))
                    .child(ui::divider())
                    .child(setting_row(
                        tr!("Right click"),
                        Some(tr!(
                            "“Copy / Paste” copies selection or pastes; ⇧ or ⌘ + right click opens the menu"
                        )),
                        right_click,
                    )),
            ))
            .child(group(
                tr!("Session and scrollback"),
                ui::card()
                    .child(setting_switch(
                        "restore",
                        st.restore_session,
                        tr!("Restore previous session"),
                        tr!("Reopens windows, tabs, splits and folders on launch"),
                        |s| s.restore_session = !s.restore_session,
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "save-history",
                        !st.disable_history,
                        tr!("Save terminal history"),
                        tr!("Keep screen contents and scrollback across restarts"),
                        |s| s.disable_history = !s.disable_history,
                    ))
                    .child(ui::divider())
                    .child(setting_row(
                        tr!("Saved history"),
                        None,
                        ui::btn("clear-history", tr!("Clear saved history…"), ButtonKind::Secondary)
                            .on_click(|_, window, cx| confirm_clear_history(window, cx)),
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "confirm-close",
                        st.confirm_close,
                        tr!("Confirm before closing"),
                        tr!(
                            "Asks before closing a tab, window or Cefiro Terminal with connections or programs running"
                        ),
                        |s| s.confirm_close = !s.confirm_close,
                    ))
                    .child(ui::divider())
                    .child(setting_switch(
                        "fit-serial",
                        st.fit_serial,
                        tr!("Fit serial consoles to the pane"),
                        tr!(
                            "Types stty at an empty shell prompt when the size changes, in VM consoles and serial ports"
                        ),
                        |s| s.fit_serial = !s.fit_serial,
                    ))
                    .child(ui::divider())
                    .child(setting_row_stacked(
                        tr!("Scrollback lines"),
                        Some(tr!("Scrollback memory per pane")),
                        scrollback,
                    )),
            ))
            .child(group(
                tr!("Keyboard"),
                ui::card().child(setting_switch(
                    "option-meta",
                    st.option_as_meta,
                    tr!("Option as Meta key"),
                    tr!("⌥B, ⌥F, ⌥. in bash, zsh, emacs or tmux. Turn it off to type @ # | with Option"),
                    |s| s.option_as_meta = !s.option_as_meta,
                )),
            ))
    }
}

impl SettingsDialog {
    fn render_updates(&self, st: &Settings) -> Div {
        use crate::updater::Phase;
        let t = theme();
        let up = crate::updater::state();
        let (tone, status) = crate::update_dialog::status(&up);
        // A check the user asked for while an update is on offer: the
        // status line keeps the offer, this line says it checks.
        let checking = up.checking || up.phase == Phase::Checking;
        let last = if checking && up.phase != Phase::Checking {
            Some(tr!("Checking for updates…").to_string())
        } else {
            crate::update_dialog::last_checked(&up, std::time::SystemTime::now())
        };
        // When failed, the status line already is the error.
        let error = up.error.clone().filter(|_| up.phase != Phase::Failed);
        let can_check = can_check(&up, crate::workspace::restart_pending());
        let offered = crate::update_dialog::offer(&up).is_some();

        let version_card = ui::card()
            .child(
                ui::card_row()
                    .flex()
                    .items_center()
                    .gap(px(12.))
                    .child(ui::cefiro_terminal_icon(40.))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(to_hsla(t.foreground))
                                    .child(format!("Cefiro Terminal {}", crate::updater::current_version())),
                            )
                            .child(
                                div()
                                    .w_full()
                                    .min_w_0()
                                    .flex()
                                    .items_start()
                                    .gap(px(8.))
                                    // On the first line, also when an error takes several.
                                    .child(
                                        div()
                                            .h(px(19.))
                                            .flex()
                                            .items_center()
                                            .child(ui::status_dot(crate::update_dialog::tone_color(tone, t), 8.)),
                                    )
                                    .child(ui::note(status).flex_1().min_w_0()),
                            )
                            .children(last.map(ui::note))
                            .children(error.map(|e| ui::note(e).text_color(tone_text(t.ansi[1], t)))),
                    ),
            )
            .child(ui::divider())
            .child(
                ui::card_row()
                    .flex()
                    .flex_wrap()
                    .gap(px(8.))
                    .child(
                        ui::btn(
                            "upd-check",
                            if checking { tr!("Checking…") } else { tr!("Check now") },
                            ButtonKind::Secondary,
                        )
                        // What the check finds shows on this page.
                        .on_click(|_, _, _| check_now())
                        .when(!can_check, ui::disabled),
                    )
                    .when(offered, |d| {
                        d.child(
                            ui::btn("upd-view", tr!("View update…"), ButtonKind::Secondary).on_click(
                                |_, window, cx| {
                                    window.defer(cx, crate::update_dialog::open);
                                },
                            ),
                        )
                    }),
            );

        let checks = st.check_updates;
        let prefs_card = ui::card()
            .child(setting_switch(
                "upd-auto-check",
                st.check_updates,
                tr!("Check for updates automatically"),
                tr!("Shortly after launch and every 6 hours"),
                |s| s.check_updates = !s.check_updates,
            ))
            .child(ui::divider())
            .child(
                ui::card_row().child(
                    ui::switch_row(
                        "upd-auto-download",
                        st.download_updates,
                        tr!("Download updates automatically"),
                        Some(tr!("In the background, so installing one is just a restart")),
                    )
                    .on_click(move |_, _, cx| {
                        if checks {
                            change(|s| s.download_updates = !s.download_updates, cx);
                        }
                    })
                    // Nothing is found to download without checking.
                    .when(!checks, ui::disabled),
                ),
            )
            .child(ui::divider())
            .child(
                ui::card_row().child(
                    ui::switch_row(
                        "upd-prereleases",
                        st.update_prereleases,
                        tr!("Include pre-releases"),
                        Some(tr!("Betas and release candidates, before the final version")),
                    )
                    .on_click(|_, _, cx| {
                        change(|s| s.update_prereleases = !s.update_prereleases, cx);
                        // What is on offer may change: withdraw it, look again.
                        crate::updater::prereleases_changed();
                    }),
                ),
            );

        page()
            .child(group(tr!("Software update"), version_card))
            .child(group(tr!("Automatic updates"), prefs_card))
    }
}

impl SettingsDialog {
    /// Back to the default settings, after asking: it can't be undone.
    fn reset(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let answer = window.prompt(
            PromptLevel::Warning,
            tr!("Reset all settings to their defaults?"),
            Some(tr!(
                "Theme, font, behavior and gateway VM resources go back to their initial values. Connections and gateways are not touched."
            )),
            &[tr!("Reset"), tr!("Cancel")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |d, cx| {
                d.font_error = None;
                let def = Settings::default();
                // The language, the layout of the window (panel widths,
                // collapsed folders) and the update preferences are not
                // look-and-feel values: keep them.
                change(
                    |s| {
                        *s = Settings {
                            language: std::mem::take(&mut s.language),
                            collapsed_folders: std::mem::take(&mut s.collapsed_folders),
                            sidebar_width: s.sidebar_width,
                            sftp_width: s.sftp_width,
                            check_updates: s.check_updates,
                            download_updates: s.download_updates,
                            update_prereleases: s.update_prereleases,
                            ..Settings::default()
                        }
                    },
                    cx,
                );
                d.font.update(cx, |i, cx| {
                    i.set_text(def.font_family);
                    cx.notify();
                });
                cx.notify();
            });
        })
        .detach();
    }

    /// Shuts the VM down or restarts it, after asking: both cut the VPN
    /// gateways and every connection that uses them (a restart then connects
    /// the gateways again).
    fn vm_action(&mut self, task: VmTask, active_count: usize, window: &mut Window, cx: &mut Context<Self>) {
        if self.vm_task.is_some() {
            return;
        }
        let restart = task == VmTask::Restarting;
        let detail = match (restart, active_count) {
            (true, 0) => tr!("No VPN gateway is connected, so no connection is lost.").to_string(),
            (true, 1) => tr!(
                "The connected VPN gateway loses its connection, and so does every connection that uses it. Cefiro Terminal then tries to connect it again."
            )
            .to_string(),
            (true, n) => tr!(
                "The {active_count} connected VPN gateways lose their connection, and so does every connection that uses them. Cefiro Terminal then tries to connect them again.",
                active_count = n
            ),
            (false, 0) => {
                tr!("No VPN gateway is connected. The gateway VM starts again by itself when a connection needs a VPN.")
                    .to_string()
            }
            (false, 1) => {
                tr!("The connected VPN gateway is disconnected, and so is every connection that uses it.").to_string()
            }
            (false, n) => tr!(
                "The {active_count} connected VPN gateways are disconnected, and so is every connection that uses them.",
                active_count = n
            ),
        };
        let (title, confirm) = if restart {
            (tr!("Restart the gateway VM?"), tr!("Restart VM"))
        } else {
            (tr!("Shut down the gateway VM?"), tr!("Shut down VM"))
        };
        let answer = window.prompt(
            PromptLevel::Warning,
            title,
            Some(&detail),
            &[confirm, tr!("Cancel")],
            cx,
        );
        cx.spawn(async move |this, cx| {
            if answer.await != Ok(0) {
                return;
            }
            let _ = this.update(cx, |d, cx| {
                d.vm_task = Some(task);
                d.vm_error = None;
                cx.notify();
            });
            let res = cx
                .background_executor()
                .spawn(async move {
                    let r = if restart {
                        crate::vmd::restart()
                    } else {
                        let r = crate::vmd::stop();
                        if r.is_ok() {
                            crate::vmd::wait_stopped(std::time::Duration::from_secs(5));
                        }
                        r.map(|()| Vec::new())
                    };
                    (r, query_vm_state())
                })
                .await;
            let (result, next) = res;
            let reconnect = result.clone().unwrap_or_default();
            let _ = this.update(cx, |d, cx| {
                d.vm_task = None;
                d.vm = next;
                d.vm_error = result.err();
                cx.notify();
            });
            for id in reconnect {
                reconnect_gateway(id, cx);
            }
        })
        .detach();
    }

    fn render_gateways(&self, st: &Settings, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let (status, dot, running, active_tunnels, resources_changed) = match &self.vm {
            VmState::Loading => (
                tr!("Checking the gateway VM…").to_string(),
                ui::status_dot(Some(to_hsla(t.ansi[3])), 8.),
                false,
                Vec::new(),
                false,
            ),
            VmState::Off => (
                tr!("Starts by itself when you connect through a VPN gateway.").to_string(),
                ui::status_dot(None, 8.),
                false,
                Vec::new(),
                false,
            ),
            VmState::Running { status: v, tunnels } => {
                let n = tunnels.len();
                let up = crate::units::uptime(v["uptime_s"].as_u64().unwrap_or(0));
                let cur_cpus = v["cpus"].as_u64().unwrap_or(st.vm_cpus as u64) as usize;
                let cur_mem = v["memory_mib"].as_u64().unwrap_or(st.vm_memory_mib);
                let text = if n == 1 {
                    tr!(
                        "Running for {up} · 1 tunnel · {cur_cpus} CPU · {cur_mem} MB",
                        up = up,
                        cur_cpus = cur_cpus,
                        cur_mem = cur_mem
                    )
                } else {
                    tr!(
                        "Running for {up} · {n} tunnels · {cur_cpus} CPU · {cur_mem} MB",
                        up = up,
                        n = n,
                        cur_cpus = cur_cpus,
                        cur_mem = cur_mem
                    )
                };
                let dot = ui::status_dot(
                    Some(to_hsla(if self.vm_task.is_some() { t.ansi[3] } else { t.ansi[2] })),
                    8.,
                );
                let changed = cur_cpus != st.vm_cpus || cur_mem != st.vm_memory_mib;
                (text, dot, true, tunnels.clone(), changed)
            }
        };
        let active_count = active_tunnels.len();
        let task = self.vm_task;
        let max_cpus = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(8)
            .clamp(1, 8);
        let cpus = stepper(
            "vm-cpus",
            st.vm_cpus.to_string(),
            |cx| change(|s| s.vm_cpus = s.vm_cpus.saturating_sub(1).max(1), cx),
            move |cx| change(|s| s.vm_cpus = (s.vm_cpus + 1).min(max_cpus), cx),
        );
        let memory = stepper(
            "vm-mem",
            format!("{} MB", st.vm_memory_mib),
            |cx| change(|s| s.vm_memory_mib = s.vm_memory_mib.saturating_sub(256).max(256), cx),
            |cx| change(|s| s.vm_memory_mib = (s.vm_memory_mib + 256).min(4096), cx),
        );
        let actions = ui::card_row()
            .flex()
            .flex_wrap()
            .gap(px(8.))
            // Also while restarting, when the VM is off for a moment.
            .when(running || task.is_some(), |d| {
                d.child(
                    ui::btn(
                        "vm-restart",
                        if task == Some(VmTask::Restarting) {
                            tr!("Restarting…")
                        } else {
                            tr!("Restart VM…")
                        },
                        ButtonKind::Secondary,
                    )
                    .on_click(
                        cx.listener(move |d, _, window, cx| d.vm_action(VmTask::Restarting, active_count, window, cx)),
                    )
                    .when(task.is_some(), ui::disabled),
                )
                .child(
                    ui::btn(
                        "vm-stop",
                        if task == Some(VmTask::Stopping) {
                            tr!("Shutting down…")
                        } else {
                            tr!("Shut down VM…")
                        },
                        ButtonKind::Danger,
                    )
                    .on_click(
                        cx.listener(move |d, _, window, cx| d.vm_action(VmTask::Stopping, active_count, window, cx)),
                    )
                    .when(task.is_some(), ui::disabled),
                )
            })
            .child(
                ui::btn("vm-logs", tr!("Logs"), ButtonKind::Secondary).on_click(|_, window, cx| {
                    window.defer(cx, |window, cx| crate::logs_dialog::open(None, window, cx));
                }),
            );

        // The dots of the VM and of its tunnels share a column, and so do their names.
        let mut vm_card = ui::card().child(
            ui::card_row()
                .flex()
                .items_start()
                .gap(px(8.))
                .child(div().h(px(21.)).flex().items_center().child(dot))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .gap(px(2.))
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(to_hsla(t.foreground))
                                .child(match self.vm_task {
                                    Some(VmTask::Stopping) => tr!("Shutting down…"),
                                    Some(VmTask::Restarting) => tr!("Restarting…"),
                                    None => tr!("Status"),
                                }),
                        )
                        .child(ui::note(status))
                        .children(
                            self.vm_error
                                .clone()
                                .map(|e| ui::note(e).text_color(tone_text(t.ansi[1], t))),
                        ),
                ),
        );

        if !active_tunnels.is_empty() {
            vm_card = vm_card.child(ui::divider());
            let mut list = ui::card_row().flex().flex_col().gap(px(8.));
            for (idx, (gid, name, state)) in active_tunnels.into_iter().enumerate() {
                let st_state = crate::vmd::human_state(&state);
                let st_label = crate::i18n::tr(st_state);
                let dot_color = match st_state {
                    "connected" => t.ansi[2],
                    "connecting" => t.ansi[3],
                    _ => t.ansi[1],
                };
                list = list.child(
                    div()
                        .w_full()
                        .min_w_0()
                        .flex()
                        .items_center()
                        .gap(px(8.))
                        .child(ui::status_dot(Some(to_hsla(dot_color)), 8.))
                        .child(
                            div()
                                .flex_1()
                                .one_line(format!("{name} · {st_label}"))
                                .text_size(px(13.))
                                .text_color(to_hsla(t.foreground)),
                        )
                        .child(
                            ui::btn(
                                SharedString::from(format!("vm-disc-{idx}")),
                                tr!("Disconnect"),
                                ButtonKind::Secondary,
                            )
                            .h(px(26.))
                            .px(px(8.))
                            .text_size(px(12.))
                            .on_click(cx.listener(move |d, _, _, cx| {
                                if d.vm_task.is_some() {
                                    return;
                                }
                                let id = gid.clone();
                                cx.spawn(async move |this, cx| {
                                    let next = cx
                                        .background_executor()
                                        .spawn(async move {
                                            if let Some(g) = crate::profiles::Store::load()
                                                .ok()
                                                .and_then(|s| s.gateways.into_iter().find(|g| g.id == id))
                                            {
                                                crate::vmd::disconnect(&g);
                                            }
                                            query_vm_state()
                                        })
                                        .await;
                                    let _ = this.update(cx, |d, cx| {
                                        d.vm = next;
                                        cx.notify();
                                    });
                                })
                                .detach();
                                d.vm_error = None;
                            }))
                            .when(self.vm_task.is_some(), ui::disabled),
                        ),
                );
            }
            vm_card = vm_card.child(list);
        }

        vm_card = vm_card.child(ui::divider()).child(actions);

        page()
            .child(group(tr!("Gateway VM"), vm_card))
            .child(group(
                tr!("Resources"),
                ui::card()
                    .child(setting_row(tr!("Processors"), None, cpus))
                    .child(ui::divider())
                    .child(setting_row(tr!("Memory"), None, memory))
                    .when(resources_changed, |d| {
                        d.child(ui::divider()).child(
                            ui::card_row()
                                .text_size(px(12.))
                                .text_color(tone_text(t.ansi[3], t))
                                .child(tr!(
                                    "The resources differ from the running VM. Restart it to apply the new values."
                                )),
                        )
                    }),
            ))
            .children(crate::vm_monitor::section(&self.vm_monitor, running))
    }
}

impl Focusable for SettingsDialog {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for SettingsDialog {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        let st = settings::get();

        let body = match self.tab {
            Tab::Appearance => self.render_appearance(&st, cx),
            Tab::Typography => self.render_typography(&st, cx),
            Tab::Behavior => self.render_behavior(&st),
            Tab::Updates => self.render_updates(&st),
            Tab::Gateways => self.render_gateways(&st, cx),
        };
        // The sample stays in view above the page while themes and fonts are
        // tried; in a short window it scrolls with the page instead, so it
        // doesn't leave the page without room.
        let pinned = window.viewport_size().height >= px(PINNED_PREVIEW_MIN_H);
        let preview = match self.tab {
            Tab::Appearance => Some(edited_theme(&st, self.theme_slot)),
            Tab::Typography => Some(theme()),
            Tab::Behavior | Tab::Updates | Tab::Gateways => None,
        }
        .map(|th| {
            div()
                .flex_none()
                .px(px(PAGE_X))
                .py(px(16.))
                .border_b_1()
                .border_color(hairline(t))
                .child(ui::section_heading(format!("{} · {}", tr!("Preview"), th.name)))
                .child(terminal_preview(th, &st))
        });
        let (band, inline) = if pinned { (preview, None) } else { (None, preview) };

        let nav_item = |id: &'static str, tab: Tab, icon_name: &'static str, label: &'static str| {
            ui::nav_item(id, icon_name, label, self.tab == tab, None)
                // One is on offer: the accent dot of its status line.
                .when(tab == Tab::Updates && self.update_offered, |d| {
                    d.child(ui::status_dot(Some(to_hsla(t.accent)), 8.))
                })
                .on_click(cx.listener(move |d, _, _, cx| d.show_tab(tab, cx)))
        };

        ui::sheet_frame(SHEET_W)
            .id("settings-dialog")
            .h(px(SHEET_H))
            .track_focus(&self.focus)
            .on_key_down(|ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key == "escape" {
                    ui::close_active_modal(window, cx);
                    cx.stop_propagation();
                }
            })
            .child(ui::sheet_title_bar(
                "settings",
                tr!("Settings"),
                ui::sheet_close_btn("settings-close").on_click(|_, window, cx| ui::close_active_modal(window, cx)),
            ))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .flex()
                    .flex_row()
                    // Left navigation rail
                    .child(
                        ui::nav_rail("settings-nav")
                            .child(nav_item("nav-app", Tab::Appearance, "palette", tr!("Appearance")))
                            .child(nav_item("nav-typ", Tab::Typography, "type", tr!("Typography")))
                            .child(nav_item("nav-beh", Tab::Behavior, "sliders", tr!("Behavior")))
                            .child(nav_item("nav-upd", Tab::Updates, "download", tr!("Updates")))
                            .child(nav_item("nav-gw", Tab::Gateways, "gateway", tr!("VPN gateways")))
                            .child(div().flex_1())
                            .child(
                                div()
                                    .px(px(8.))
                                    .flex()
                                    .items_center()
                                    .gap(px(8.))
                                    .child(ui::cefiro_terminal_icon(16.))
                                    .child(
                                        div()
                                            .font_family(crate::theme::mono_font())
                                            .text_size(px(11.))
                                            .text_color(to_hsla(t.muted))
                                            .child(env!("CARGO_PKG_VERSION")),
                                    ),
                            ),
                    )
                    // Right content pane: the preview band, then the page.
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .min_h_0()
                            .flex()
                            .flex_col()
                            .children(band)
                            .child(
                                div()
                                    // Keyed by page, so a change of page starts at the top.
                                    .id(("settings-body", self.tab as usize))
                                    .flex_1()
                                    .w_full()
                                    .min_w_0()
                                    .min_h_0()
                                    .overflow_y_scroll()
                                    // A column, so the page takes the pane's width
                                    // (as a block child it shrank to its content).
                                    .flex()
                                    .flex_col()
                                    .children(inline)
                                    .child(body),
                            ),
                    ),
            )
            .when_some(file_notice(), |d, notice| d.child(ui::error_bar(notice)))
            .child(
                ui::sheet_footer()
                    .child(
                        ui::btn("reset", tr!("Reset to defaults…"), ButtonKind::Ghost)
                            .on_click(cx.listener(|d, _, window, cx| d.reset(window, cx))),
                    )
                    .child(div().flex_1())
                    .child(
                        ui::btn("close", tr!("Done"), ButtonKind::Secondary)
                            .on_click(|_, window, cx| ui::close_active_modal(window, cx)),
                    ),
            )
    }
}

/// Whether Check now starts a check: not while one the user asked for runs,
/// nor while an update downloads, is verified or installs (the page shows
/// it), nor once a restart to update is under way. Another task (the
/// cleanup at launch, an automatic check) doesn't stop it: the check waits
/// its turn.
fn can_check(up: &crate::updater::State, restarting: bool) -> bool {
    use crate::updater::Phase;
    !(restarting
        || up.checking
        || up.installed.is_some()
        || matches!(
            up.phase,
            Phase::Checking | Phase::Downloading { .. } | Phase::Verifying | Phase::Installing
        ))
}

/// Settings › Updates › Check now, which Cefiro Terminal › Check for Updates… also
/// presses ([`crate::workspace::Workspace::open_updates_page`]): a check the
/// user asked for, when one can start ([`can_check`]).
pub fn check_now() {
    if can_check(&crate::updater::state(), crate::workspace::restart_pending()) {
        crate::updater::check(true);
    }
}

#[cfg(test)]
mod tests {
    use super::{ThemeSlot, can_check, edited_theme};
    use crate::settings::Settings;
    use crate::theme::theme;

    #[test]
    fn the_preview_follows_the_theme_being_edited() {
        let mut st = Settings {
            auto_theme: false,
            dark_theme: "Nord".into(),
            light_theme: "Alabaster".into(),
            ..Settings::default()
        };
        // Without automatic switching, the app's theme whatever the slot.
        assert_eq!(edited_theme(&st, ThemeSlot::Light).name, theme().name);
        st.auto_theme = true;
        assert_eq!(edited_theme(&st, ThemeSlot::Dark).name, "Nord");
        assert_eq!(edited_theme(&st, ThemeSlot::Light).name, "Alabaster");
        // A name that is no longer a theme falls back to the app's.
        st.dark_theme = "Gone".into();
        assert_eq!(edited_theme(&st, ThemeSlot::Dark).name, theme().name);
    }

    /// Check now is off only while a check would be pointless: one the user
    /// asked for runs, or an update downloads, is verified or installs. An
    /// automatic check or the cleanup at launch doesn't turn it off.
    #[test]
    fn check_now_waits_only_for_a_check_or_an_update_in_progress() {
        use crate::updater::{Phase, State};
        let with = |phase: Phase| State {
            phase,
            checking: false,
            installed: None,
            ..crate::updater::state()
        };
        for phase in [
            Phase::Idle,
            Phase::UpToDate,
            Phase::Available,
            Phase::Ready,
            Phase::Failed,
        ] {
            assert!(can_check(&with(phase), false), "{phase:?}");
        }
        for phase in [
            Phase::Checking,
            Phase::Downloading { done: 1, total: 2 },
            Phase::Verifying,
            Phase::Installing,
        ] {
            assert!(!can_check(&with(phase), false), "{phase:?}");
        }
        // A check the user asked for while an update is on offer.
        let checking = State {
            checking: true,
            ..with(Phase::Available)
        };
        assert!(!can_check(&checking, false));
        let installed = State {
            installed: Some("/Applications/Cefiro Terminal.app".into()),
            ..with(Phase::Failed)
        };
        assert!(!can_check(&installed, false));
        assert!(!can_check(&with(Phase::Ready), true), "restarting to update");
    }
}
