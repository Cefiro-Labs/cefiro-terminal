//! Logs of the gateway micro-VM shown inside the app: what the VPN client of
//! each tunnel in the VM logged (one source per tunnel, with its live state),
//! the daemon that runs the VM, the VM's console and its network helper.
//! Refreshed every two seconds while open. The VM's own messages show in the
//! interface language (`vm_text`), so they follow a change of language; the
//! VPN clients' and gvproxy's lines show as they wrote them. Of a log, only
//! the lines in sight are built on each frame, however long it is.

use std::collections::{HashMap, HashSet};
use std::rc::Rc;
use std::time::Duration;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::theme::{Theme, theme, to_hsla};
use crate::ui::ButtonKind;
use crate::vmd::TunnelState;
use crate::workspace::Workspace;

/// Lines kept from each log file.
const MAX_LINES: usize = 2000;

#[derive(Clone, PartialEq)]
enum Source {
    /// The VPN client of a gateway: (id, name).
    Tunnel(String, String),
    Daemon,
    Console,
    Network,
}

impl Source {
    fn label(&self) -> SharedString {
        match self {
            Source::Tunnel(_, name) => name.clone().into(),
            Source::Daemon => tr!("VM").into(),
            Source::Console => tr!("Console").into(),
            Source::Network => tr!("Network").into(),
        }
    }

    /// Read in the background: the VM answers over a socket.
    fn read(&self) -> Option<Vec<String>> {
        let translated = |lines: Vec<String>| lines.iter().map(|l| crate::vm_text::translate_line(l)).collect();
        match self {
            Source::Tunnel(id, _) => crate::vmd::tunnel_log(id),
            Source::Daemon => crate::vmd::log_tail("vmd.log", MAX_LINES).map(translated),
            Source::Console => crate::vmd::log_tail("console.log", MAX_LINES).map(translated),
            // gvproxy's own lines.
            Source::Network => crate::vmd::log_tail("gvproxy.log", MAX_LINES),
        }
    }

    /// Shown when there is nothing to read.
    fn empty(&self) -> &'static str {
        match self {
            Source::Tunnel(..) => tr!("This VPN isn't running in the VM, so it has no log now."),
            _ => tr!("Nothing logged yet"),
        }
    }
}

/// The tunnels in the VM now, `(gateway id, name)` sorted by name; a gateway
/// that is gone from the profiles shows its id. Blocking: the VM answers over
/// a socket, so call it off the UI thread.
fn vm_tunnels() -> Vec<(String, String)> {
    let tunnels = crate::vmd::active_tunnels();
    if tunnels.is_empty() {
        return Vec::new();
    }
    let names: HashMap<String, String> = crate::profiles::Store::load()
        .map(|s| s.gateways.into_iter().map(|g| (g.id, g.name)).collect())
        .unwrap_or_default();
    let mut seen = HashSet::new();
    let mut out: Vec<(String, String)> = tunnels
        .into_iter()
        .filter(|(id, _)| seen.insert(id.clone()))
        .map(|(id, _)| {
            let name = names
                .get(&id)
                .filter(|n| !n.trim().is_empty())
                .cloned()
                .unwrap_or_else(|| id.clone());
            (id, name)
        })
        .collect();
    out.sort_by_key(|(_, name)| name.to_lowercase());
    out
}

/// Dot and tooltip of a tunnel's source, as the sidebar shows its gateway.
fn tunnel_dot(state: &TunnelState, t: &Theme) -> (Option<Hsla>, String) {
    match state {
        TunnelState::Up => (Some(to_hsla(t.ansi[2])), tr!("connected").into()),
        TunnelState::Connecting => (Some(to_hsla(t.ansi[3])), tr!("connecting").into()),
        TunnelState::Down(reason) if !reason.is_empty() => {
            (Some(to_hsla(t.ansi[1])), format!("{}: {reason}", tr!("down")))
        }
        TunnelState::Down(_) => (Some(to_hsla(t.ansi[1])), tr!("down").into()),
        TunnelState::Off => (None, tr!("disconnected").into()),
    }
}

/// Whether the log `read` now is the one `shown` (`None`: nothing was read
/// yet; `Some(None)`: there was no log).
fn same_log(shown: Option<&Option<Rc<[SharedString]>>>, read: Option<&[String]>) -> bool {
    match (shown, read) {
        (Some(None), None) => true,
        (Some(Some(shown)), Some(read)) => {
            shown.len() == read.len() && shown.iter().zip(read).all(|(a, b)| a.as_ref() == b.as_str())
        }
        _ => false,
    }
}

/// The line of `lines` with most characters, the widest one in a fixed-width
/// font: the list takes its width from it, so that the end of the longest
/// line can be scrolled to.
fn widest_line(lines: &[String]) -> usize {
    let lengths = lines.iter().map(|l| l.chars().count()).enumerate();
    lengths.max_by_key(|&(_, n)| n).map_or(0, |(i, _)| i)
}

pub struct LogsDialog {
    /// The gateway the logs were opened for, if any: the title names it.
    gateway: Option<String>,
    sources: Vec<Source>,
    current: usize,
    /// `None` until the first read, then `Some(None)` when there is no log.
    lines: Option<Option<Rc<[SharedString]>>>,
    /// Which of `lines` is the widest ([`widest_line`]).
    widest: usize,
    scroll: UniformListScrollHandle,
    /// Follow new lines while the view is at the bottom.
    follow: bool,
    /// The log was just copied: the button says so for a moment.
    copied: bool,
    /// Tunnel states last drawn ([`crate::vmd::generation`]), so the dots of
    /// the sources follow them.
    generation: u64,
    /// Holds the keyboard while the logs are open, so Esc closes them and
    /// nothing typed reaches the terminal behind.
    focus: FocusHandle,
    _poll: Task<()>,
}

/// Open the logs over this window's workspace, on the log of gateway
/// `(id, name)` when one is given. The other tunnels in the VM are listed too.
pub fn open(gateway: Option<(String, String)>, window: &mut Window, cx: &mut App) {
    let Some(Some(ws)) = window.root::<Workspace>() else {
        return;
    };
    let dialog = cx.new(|cx| {
        let gateway_name = gateway.as_ref().map(|(_, name)| name.clone());
        let mut sources: Vec<Source> = gateway.map(|(id, name)| Source::Tunnel(id, name)).into_iter().collect();
        sources.extend([Source::Daemon, Source::Console, Source::Network]);
        let poll = cx.spawn(async move |this, cx| {
            loop {
                let Ok(source) = this.update(cx, |d: &mut LogsDialog, _| d.sources[d.current].clone()) else {
                    break;
                };
                let read = source.clone();
                let lines = cx.background_executor().spawn(async move { read.read() }).await;
                let shown = this.update(cx, |d: &mut LogsDialog, cx| {
                    // Another source may have been picked meanwhile.
                    if d.sources[d.current] == source {
                        d.show(lines, cx);
                    }
                    d.sync_states(cx);
                });
                if shown.is_err() {
                    break;
                }
                cx.background_executor().timer(Duration::from_secs(2)).await;
            }
        });
        cx.spawn(async move |this, cx| {
            let found = cx.background_executor().spawn(async { vm_tunnels() }).await;
            let _ = this.update(cx, |d: &mut LogsDialog, cx| d.add_tunnels(found, cx));
        })
        .detach();
        let focus = cx.focus_handle();
        window.focus(&focus);
        LogsDialog {
            gateway: gateway_name,
            sources,
            current: 0,
            lines: None,
            widest: 0,
            scroll: UniformListScrollHandle::new(),
            follow: true,
            copied: false,
            generation: crate::vmd::generation(),
            focus,
            _poll: poll,
        }
    });
    ws.update(cx, |ws, cx| ws.open_modal(dialog.into(), cx));
}

impl LogsDialog {
    fn show(&mut self, lines: Option<Vec<String>>, cx: &mut Context<Self>) {
        // Still at the bottom (or never scrolled): keep following.
        let scroll = self.scroll.0.borrow().base_handle.clone();
        let offset = scroll.offset().y;
        let max = scroll.max_offset().height;
        self.follow = self.lines.is_none() || -offset >= max - px(4.);
        if !same_log(self.lines.as_ref(), lines.as_deref()) {
            self.widest = lines.as_deref().map_or(0, widest_line);
            self.lines = Some(lines.map(|l| l.into_iter().map(SharedString::from).collect()));
            if self.follow {
                scroll.scroll_to_bottom();
            }
            cx.notify();
        }
    }

    /// Redraw when a tunnel changed state.
    fn sync_states(&mut self, cx: &mut Context<Self>) {
        let generation = crate::vmd::generation();
        if generation != self.generation {
            self.generation = generation;
            cx.notify();
        }
    }

    /// One source per tunnel `found` in the VM, after those already listed;
    /// the selected source stays selected.
    fn add_tunnels(&mut self, found: Vec<(String, String)>, cx: &mut Context<Self>) {
        let new: Vec<Source> = found
            .into_iter()
            .filter(|(id, _)| {
                !self
                    .sources
                    .iter()
                    .any(|s| matches!(s, Source::Tunnel(known, _) if known == id))
            })
            .map(|(id, name)| Source::Tunnel(id, name))
            .collect();
        if new.is_empty() {
            return;
        }
        let at = self
            .sources
            .iter()
            .take_while(|s| matches!(s, Source::Tunnel(..)))
            .count();
        if self.current >= at {
            self.current += new.len();
        }
        self.sources.splice(at..at, new);
        cx.notify();
    }

    fn select(&mut self, i: usize, cx: &mut Context<Self>) {
        if i == self.current {
            return;
        }
        self.current = i;
        self.lines = None;
        self.copied = false;
        let source = self.sources[i].clone();
        cx.spawn(async move |this, cx| {
            let read = source.clone();
            let lines = cx.background_executor().spawn(async move { read.read() }).await;
            let _ = this.update(cx, |d, cx| {
                if d.sources[d.current] == source {
                    d.show(lines, cx);
                }
            });
        })
        .detach();
        cx.notify();
    }

    /// Copy the whole log shown.
    fn copy(&mut self, cx: &mut Context<Self>) {
        let Some(Some(lines)) = &self.lines else { return };
        let text = lines.iter().map(|l| l.as_ref()).collect::<Vec<&str>>().join("\n");
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.copied = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(1500)).await;
            let _ = this.update(cx, |d, cx| {
                d.copied = false;
                cx.notify();
            });
        })
        .detach();
    }
}

impl Focusable for LogsDialog {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

impl Render for LogsDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        // Tunnels first, each with the state of its VPN; then the VM's own logs.
        let tunnels = self
            .sources
            .iter()
            .take_while(|s| matches!(s, Source::Tunnel(..)))
            .count();
        let mut chips = div()
            .flex_none()
            .px(px(crate::ui::SHEET_X))
            .py(px(12.))
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(6.));
        for (i, s) in self.sources.iter().enumerate() {
            if i == tunnels && tunnels > 0 {
                chips = chips.child(crate::ui::vsep());
            }
            let mut chip = crate::ui::chip(("log-src", i), s.label(), i == self.current);
            if let Source::Tunnel(id, _) = s {
                let (dot, tip) = tunnel_dot(&crate::vmd::state(id), t);
                chip = chip
                    .gap(px(6.))
                    .child(crate::ui::status_dot(dot, 8.))
                    .tooltip(crate::ui::tooltip(tip));
            }
            chips = chips.child(chip.on_click(cx.listener(move |d, _, _, cx| d.select(i, cx))));
        }

        let note = |text: &'static str| div().text_color(to_hsla(t.muted)).child(text).into_any_element();
        let body = match &self.lines {
            None => note(tr!("Loading…")),
            Some(None) => note(self.sources[self.current].empty()),
            Some(Some(lines)) if lines.is_empty() => note(tr!("Nothing logged yet")),
            Some(Some(lines)) => {
                let lines = lines.clone();
                uniform_list("log-list", lines.len(), move |range, _, _| {
                    range
                        .filter_map(|i| Some(div().whitespace_nowrap().child(lines.get(i)?.clone())))
                        .collect()
                })
                .track_scroll(self.scroll.clone())
                // Long lines are not wrapped: the list scrolls sideways too.
                .with_width_from_item(Some(self.widest))
                .with_horizontal_sizing_behavior(ListHorizontalSizingBehavior::Unconstrained)
                .size_full()
                .into_any_element()
            }
        };
        let has_text = matches!(&self.lines, Some(Some(lines)) if !lines.is_empty());

        let copied = self.copied;
        crate::ui::sheet_frame(760.)
            .id("logs-dialog")
            .track_focus(&self.focus)
            .on_key_down(|ev: &KeyDownEvent, window, cx| {
                if ev.keystroke.key == "escape" {
                    crate::ui::close_active_modal(window, cx);
                    cx.stop_propagation();
                }
            })
            .child(crate::ui::sheet_title_bar(
                "shield",
                match &self.gateway {
                    Some(name) => SharedString::from(tr!("Logs · {}", name)),
                    None => tr!("Logs").into(),
                },
                crate::ui::sheet_close_btn("log-x").on_click(|_, window, cx| crate::ui::close_active_modal(window, cx)),
            ))
            .child(chips)
            .child(
                div()
                    .overflow_hidden()
                    .mx(px(crate::ui::SHEET_X))
                    .mb(px(12.))
                    // Shrinks in a small window, so the buttons below stay in view.
                    .h(px(420.))
                    .min_h(px(120.))
                    .p(px(12.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(crate::theme::hairline(t))
                    .bg(to_hsla(t.background))
                    .font_family(crate::theme::mono_font())
                    .text_size(px(12.))
                    .line_height(px(17.))
                    .child(body),
            )
            .child(
                crate::ui::sheet_footer()
                    .when(has_text, |d| {
                        let (icon, label) = if copied {
                            ("check", tr!("Copied"))
                        } else {
                            ("clipboard", tr!("Copy"))
                        };
                        d.child(
                            crate::ui::btn_icon("log-copy", icon, label, ButtonKind::Ghost)
                                .on_click(cx.listener(|d, _, _, cx| d.copy(cx))),
                        )
                    })
                    .child(div().flex_1())
                    .child(
                        crate::ui::btn("log-close", tr!("Close"), ButtonKind::Secondary)
                            .on_click(|_, window, cx| crate::ui::close_active_modal(window, cx)),
                    ),
            )
    }
}

#[cfg(test)]
mod tests {
    use super::{same_log, widest_line};
    use gpui::SharedString;
    use std::rc::Rc;

    fn log(lines: &[&str]) -> Vec<String> {
        lines.iter().map(|l| l.to_string()).collect()
    }

    fn shown(lines: &[&str]) -> Option<Rc<[SharedString]>> {
        Some(lines.iter().map(|l| SharedString::from(l.to_string())).collect())
    }

    #[test]
    fn the_list_is_as_wide_as_the_longest_line() {
        assert_eq!(widest_line(&log(&["a", "abcd", "ab"])), 1);
        // Characters, not bytes: three accented letters are shorter than four plain ones.
        assert_eq!(widest_line(&log(&["ááá", "abcd"])), 1);
        assert_eq!(widest_line(&log(&["", ""])), 1);
        assert_eq!(widest_line(&[]), 0);
    }

    #[test]
    fn a_log_is_shown_again_only_when_it_changed() {
        let lines = log(&["one", "two"]);
        let read = Some(lines.as_slice());
        // Nothing read yet, even if there is no log.
        assert!(!same_log(None, read));
        assert!(!same_log(None, None));
        assert!(same_log(Some(&shown(&["one", "two"])), read));
        assert!(!same_log(Some(&shown(&["one"])), read));
        assert!(!same_log(Some(&shown(&["one", "tow"])), read));
        // A log that went away, or came.
        assert!(!same_log(Some(&shown(&["one", "two"])), None));
        assert!(!same_log(Some(&None), read));
        assert!(same_log(Some(&None), None));
    }
}
