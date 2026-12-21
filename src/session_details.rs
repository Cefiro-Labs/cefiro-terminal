//! The Session details sheet (status bar, the header's "⋯", View › Session
//! Details…): what a pane is connected to — its name, kind and address, the
//! route from this Mac through its gateways, link state, input mode, working
//! directory, grid, resize acknowledgements and a redacted report. It follows the
//! pane live and closes itself when the pane goes away.

use std::time::Duration;

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::profiles::{KindTag, Store};
use crate::terminal_view::{PaneStatus, TerminalView};
use crate::theme::{mono_font, theme, to_hsla};
use crate::ui::{self, ButtonKind};
use crate::workspace::{GatewayBadge, Workspace, chrome_text, gateway_badge, link_look};

/// How long "Copied" stays on the copy button.
const COPIED_FOR: Duration = Duration::from_millis(1500);

pub struct SessionDetails {
    term: WeakEntity<TerminalView>,
    /// Name of the profile the pane was opened from, if it still exists.
    profile: Option<String>,
    focus: FocusHandle,
    /// Set while the copy button says "Copied"; dropping it cancels the reset.
    copied: Option<Task<()>>,
    _observe: Option<Subscription>,
    _refresh: Task<()>,
    copied_kind: &'static str,
}

impl SessionDetails {
    pub fn new(
        term: WeakEntity<TerminalView>,
        profile: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let focus = cx.focus_handle();
        window.focus(&focus);
        let observe = term.upgrade().map(|t| cx.observe(&t, |_, _, cx| cx.notify()));
        SessionDetails {
            term,
            profile,
            focus,
            copied: None,
            _observe: observe,
            _refresh: cx.spawn(async move |this, cx| {
                loop {
                    cx.background_executor().timer(Duration::from_secs(1)).await;
                    if this.update(cx, |_, cx| cx.notify()).is_err() {
                        break;
                    }
                }
            }),
            copied_kind: "",
        }
    }

    fn copy(&mut self, kind: &'static str, address: String, cx: &mut Context<Self>) {
        self.copied_kind = kind;
        cx.write_to_clipboard(ClipboardItem::new_string(address));
        self.copied = Some(cx.spawn(async move |this, cx| {
            cx.background_executor().timer(COPIED_FOR).await;
            let _ = this.update(cx, |d, cx| {
                d.copied = None;
                cx.notify();
            });
        }));
        cx.notify();
    }

    /// Ask the workspace to open the pane's profile in the editor (it takes
    /// this sheet's place).
    fn edit_profile(&self, cx: &mut Context<Self>) {
        if let Some(term) = self.term.upgrade() {
            term.update(cx, |v, cx| v.request_edit_profile(cx));
        }
    }
}

/// Open the editor of gateway `id` over this window's workspace.
fn edit_gateway(id: &str, window: &mut Window, cx: &mut App) {
    let Some(g) = Store::load()
        .ok()
        .and_then(|s| s.gateways.into_iter().find(|g| g.id == id))
    else {
        return;
    };
    if let Some(Some(ws)) = window.root::<Workspace>() {
        ws.update(cx, |ws, cx| ws.gateway_dialog(Some(g), None, window, cx));
    }
}

/// One step of the route: an icon and a name, red when it is the problem.
fn route_step(icon: &'static str, name: String, color: Hsla) -> Div {
    div()
        .flex_none()
        .max_w_full()
        .flex()
        .items_center()
        .gap(px(5.))
        .text_color(color)
        .child(ui::icon(icon, 13., color))
        .child(div().min_w_0().truncate().child(name))
}

/// "This Mac → hop → … → target", then what the gateways say (or that it
/// goes out directly).
fn route_card(st: &PaneStatus, badge: Option<&GatewayBadge>) -> Div {
    let t = theme();
    let fg = to_hsla(t.foreground);
    let arrow = || div().flex_none().text_color(to_hsla(t.muted)).child("→");
    let mut steps = div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap(px(6.))
        .text_size(px(12.5))
        .child(route_step("home", tr!("This Mac").to_string(), fg));
    for hop in badge.map(|b| b.hops.as_slice()).unwrap_or_default() {
        let color = if hop.alert {
            chrome_text(t.ansi[1], t)
        } else if hop.connecting {
            chrome_text(t.ansi[3], t)
        } else {
            fg
        };
        let icon = if hop.vpn { "shield" } else { "gateway" };
        steps = steps.child(arrow()).child(route_step(icon, hop.name.clone(), color));
    }
    for hop in &st.own_hops {
        steps = steps.child(arrow()).child(route_step("gateway", hop.clone(), fg));
    }
    steps = steps
        .child(arrow())
        .child(route_step(st.kind.icon(), st.title.to_string(), fg));
    let note = match badge {
        Some(b) => b.tooltip.clone(),
        None if !st.own_hops.is_empty() => tr!("Through the connection's own jump host or proxy").to_string(),
        None => tr!("Direct connection").to_string(),
    };
    let note_color = match badge {
        Some(b) if b.alert => chrome_text(t.ansi[1], t),
        Some(b) if b.connecting => chrome_text(t.ansi[3], t),
        _ => to_hsla(t.muted),
    };
    ui::card()
        .p(px(12.))
        .gap(px(8.))
        .child(steps)
        .child(div().text_size(px(12.)).text_color(note_color).child(note))
}

/// A row of the facts card: a muted label and its value.
fn fact(label: &'static str, value: impl IntoElement) -> Div {
    let t = theme();
    div()
        .min_h(px(34.))
        .px(px(12.))
        .py(px(6.))
        .flex()
        .items_center()
        .gap(px(12.))
        .child(
            div()
                .flex_none()
                .w(px(96.))
                .text_size(px(12.))
                .text_color(to_hsla(t.muted))
                .child(label),
        )
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(12.5))
                .text_color(to_hsla(t.foreground))
                .child(value),
        )
}

impl Render for SessionDetails {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let Some(term) = self.term.upgrade() else {
            // The pane is gone: so is what this sheet describes.
            window.defer(cx, ui::close_active_modal);
            return div().into_any_element();
        };
        let st = term.read(cx).status();
        let t = theme();
        let badge = st.gateway.as_ref().map(|g| gateway_badge(g, t));
        let kind_address = if st.address.is_empty() {
            st.kind.label().to_string()
        } else {
            format!("{} · {}", st.kind.label(), st.address)
        };
        let can_copy = st.kind != KindTag::Local && !st.address.is_empty();
        let (dot, link) = link_look(st.link, t);
        let input = (!st.is_dashboard).then(|| {
            let mode = match st.view_only {
                Some(true) => tr!("View only"),
                Some(false) => tr!("Remote control"),
                None if st.read_only => tr!("Read-only"),
                None => tr!("Writable"),
            };
            if st.secure_input {
                format!("{mode} · {}", tr!("Secure input"))
            } else {
                mode.to_string()
            }
        });
        // The gateway to open from the footer: the one the target is reached from.
        let gateway_id = st
            .gateway
            .as_ref()
            .filter(|g| !matches!(g.kind, crate::gateway::GatewayKind::Missing))
            .map(|g| g.id.clone());

        let mut rows: Vec<(&'static str, AnyElement)> = vec![(
            tr!("Connection"),
            div()
                .flex()
                .items_center()
                .gap(px(7.))
                .child(ui::status_dot(dot.map(to_hsla), 7.))
                .child(link)
                .into_any_element(),
        )];
        if let Some(input) = input {
            rows.push((tr!("Input"), div().child(input).into_any_element()));
        }
        // Not in the report: it can name the gateway.
        if let Some(how) = st.encryption.clone() {
            rows.push((tr!("Encryption"), div().child(how).into_any_element()));
        }
        if let Some(cwd) = st.cwd.clone() {
            let cwd = div().truncate().font_family(mono_font()).text_size(px(12.)).child(cwd);
            rows.push((tr!("Directory"), cwd.into_any_element()));
        }
        if let Some(name) = self.profile.clone() {
            rows.push((tr!("Profile"), div().truncate().child(name).into_any_element()));
        }
        // The report is built from an allow-list. Keep names, paths, output,
        // addresses, errors and commands out of it, including gateway labels.
        let session = term.read(cx).session();
        let size = session.size();
        let mut report = format!(
            "Cefiro Terminal {} · {} · {}",
            env!("CARGO_PKG_VERSION"),
            st.kind.label(),
            link
        );
        let mut fact_line = |key: &'static str, value: String| {
            report.push_str(&format!("\n{key} · {value}"));
            rows.push((key, div().child(value).into_any_element()));
        };
        let text = !st.is_dashboard && !st.is_remote_desktop;
        if text {
            fact_line(tr!("Columns × rows"), format!("{} × {}", size.cols, size.rows));
        }
        let guest = text && matches!(st.kind, KindTag::Serial | KindTag::TrueNas | KindTag::Proxmox);
        if guest {
            use crate::session::ShellSize;
            let response = match session.link.shell() {
                ShellSize::Pending => Some(tr!("Waiting for TrueNAS…").to_string()),
                ShellSize::Confirmed(g) => Some(tr!("TrueNAS accepted {} × {}.", g.cols, g.rows)),
                ShellSize::Unavailable => Some(tr!("Resize unconfirmed").to_string()),
                ShellSize::Unknown => None,
            };
            if let Some(state) = response {
                fact_line(tr!("Web shell"), state);
            }
            if let Some(previous) = session.link.last_confirmed()
                && session.link.shell() != ShellSize::Confirmed(previous)
            {
                fact_line(tr!("Last accepted"), format!("{} × {}", previous.cols, previous.rows));
            }
        }
        if let Some(ts) = *session.link.refreshed.lock().unwrap_or_else(|e| e.into_inner()) {
            fact_line(tr!("Last inventory"), tr!("{} s ago", ts.elapsed().as_secs()));
        }
        let mut route = vec![];
        if let Some(b) = &badge {
            for hop in &b.hops {
                let kind = if hop.vpn { "VPN" } else { tr!("Gateway") };
                let status = if hop.alert {
                    tr!("No connection")
                } else if hop.connecting {
                    tr!("Connecting…")
                } else {
                    tr!("Ready")
                };
                route.push(format!("{kind} ({status})"));
            }
        }
        route.extend(st.own_hops.iter().map(|_| tr!("Proxy").to_string()));
        if !route.is_empty() {
            fact_line(tr!("Route status"), route.join(" → "));
        }
        let history = session
            .link
            .history
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|(ts, state)| {
                let label = match *state {
                    crate::session::LINK_UP => tr!("Connected"),
                    crate::session::LINK_DOWN => tr!("No connection"),
                    _ => tr!("Connecting…"),
                };
                format!("{} · {label}", tr!("{} s ago", ts.elapsed().as_secs()))
            })
            .collect::<Vec<_>>();
        if !history.is_empty() {
            fact_line(tr!("Recent events"), history.join("\n"));
        }
        if let Some(lines) = session.serial_lines.as_ref() {
            let st = lines.snapshot();
            fact_line(tr!("Modem lines"), crate::serial::lines_summary(&st));
            let configured = match session.launch.as_ref() {
                Some(crate::profiles::Launch::Serial { device, .. }) => device.as_str(),
                _ => "",
            };
            rows.extend(crate::serial::private_facts(&st, configured));
        }
        if guest {
            rows.push((
                tr!("Guest terminal"),
                div().child(tr!("Check the guest with stty size.")).into_any_element(),
            ));
        }
        let cmd_label = if self.copied.is_some() && self.copied_kind == "guest" {
            tr!("Copied")
        } else {
            tr!("Copy guest resize command")
        };
        let report_label = if self.copied.is_some() && self.copied_kind == "report" {
            tr!("Copied")
        } else {
            tr!("Copy redacted diagnostics")
        };
        let facts = rows
            .into_iter()
            .enumerate()
            .fold(ui::card(), |card, (i, (label, value))| {
                card.when(i > 0, |c| c.child(ui::divider())).child(fact(label, value))
            });

        // Always as wide as "Copy address" ("Copied" is drawn over it), so
        // the wrapped name and address beside it don't reflow on a copy.
        let copy = can_copy.then(|| {
            let address = st.address.clone();
            let copied = self.copied.is_some() && self.copied_kind == "address";
            // The click is the wrapper's, so "Copied" copies again too.
            div()
                .id("sd-copy-wrap")
                .flex_none()
                .relative()
                .on_click(cx.listener(move |d, _, _, cx| d.copy("address", address.clone(), cx)))
                .child(
                    ui::btn_icon("sd-copy", "clipboard", tr!("Copy address"), ButtonKind::Ghost)
                        .when(copied, |b| b.invisible()),
                )
                .when(copied, |d| {
                    d.child(
                        ui::btn_icon("sd-copied", "check", tr!("Copied"), ButtonKind::Ghost)
                            .absolute()
                            .inset_0(),
                    )
                })
        });

        ui::sheet_frame(490.)
            .id("session-details")
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|_, ev: &KeyDownEvent, window, cx| {
                if matches!(ev.keystroke.key.as_str(), "escape" | "enter") {
                    cx.stop_propagation();
                    ui::close_active_modal(window, cx);
                }
            }))
            .child(ui::sheet_title_bar(
                st.kind.icon(),
                tr!("Session details"),
                ui::sheet_close_btn("sd-close").on_click(|_, window, cx| ui::close_active_modal(window, cx)),
            ))
            .child(
                div()
                    .id("sd-body")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .p(px(16.))
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(10.))
                            // The whole name and address, wrapped if long:
                            // showing them is what this sheet is for.
                            .child(
                                div()
                                    .flex_1()
                                    .min_w_0()
                                    .flex()
                                    .flex_col()
                                    .gap(px(2.))
                                    .child(
                                        div()
                                            .text_size(px(15.))
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .child(st.title.clone()),
                                    )
                                    .child(
                                        div()
                                            .font_family(mono_font())
                                            .text_size(px(12.))
                                            .text_color(to_hsla(t.muted))
                                            .child(kind_address),
                                    ),
                            )
                            .children(copy),
                    )
                    // Not shrinking, so a short sheet scrolls instead of clipping them.
                    .when(st.kind.uses_gateway(), |d| {
                        d.child(route_card(&st, badge.as_ref()).flex_none())
                    })
                    .child(facts.flex_none())
                    .when(guest, |d| {
                        d.child(
                            div()
                                .flex_none()
                                .flex()
                                .flex_wrap()
                                .gap(px(8.))
                                .items_center()
                                .child(
                                    ui::btn("guest-size", cmd_label, ButtonKind::Secondary).on_click(cx.listener(
                                        |d, _, _, cx| {
                                            // The pane can resize between the last refresh and this click.
                                            if let Some(term) = d.term.upgrade() {
                                                let cmd = term.read(cx).session().size().guest_resize_command();
                                                d.copy("guest", cmd, cx);
                                            }
                                        },
                                    )),
                                )
                                .child(div().font_family(mono_font()).child(size.guest_resize_command())),
                        )
                    })
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .flex_col()
                            .gap(px(6.))
                            .items_start()
                            .child(
                                ui::btn("copy-diagnostic", report_label, ButtonKind::Secondary)
                                    .on_click(cx.listener(move |d, _, _, cx| d.copy("report", report.clone(), cx))),
                            )
                            .child(
                                div()
                                    .text_size(px(12.))
                                    .child(tr!("Only copied to the clipboard. Nothing is sent.")),
                            ),
                    ),
            )
            .child(
                ui::sheet_footer()
                    .when(self.profile.is_some(), |d| {
                        d.child(
                            ui::btn("sd-edit", tr!("Edit connection…"), ButtonKind::Secondary)
                                .on_click(cx.listener(|d, _, _, cx| d.edit_profile(cx))),
                        )
                    })
                    .when_some(gateway_id, |d, id| {
                        d.child(
                            ui::btn("sd-gateway", tr!("Edit gateway…"), ButtonKind::Secondary)
                                .on_click(move |_, window, cx| edit_gateway(&id, window, cx)),
                        )
                    })
                    .child(div().flex_1())
                    .child(
                        ui::btn("sd-done", tr!("Done"), ButtonKind::Primary)
                            .on_click(|_, window, cx| ui::close_active_modal(window, cx)),
                    ),
            )
            .into_any_element()
    }
}
