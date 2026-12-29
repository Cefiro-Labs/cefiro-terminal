//! The Session details sheet (status bar, the header's "⋯", View › Session
//! Details…): what a pane is connected to — its name, kind and address, the
//! route from this Mac through its gateways, link state, input mode, working
//! directory, grid, resize acknowledgements and a redacted report. It follows the
//! pane live and closes itself when the pane goes away.

use std::time::{Duration, Instant};

use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::profiles::{KindTag, Store};
use crate::terminal_view::{PaneStatus, TerminalView};
use crate::theme::{mono_font, theme, to_hsla, tone_text};
use crate::ui::{self, ButtonKind, OneLine};
use crate::workspace::{GatewayBadge, Workspace, gateway_badge, link_look};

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

/// "2 min 15 s ago": to the second, as how long a link lasted and how far apart
/// its retries were is what these times are read for.
fn exact_ago(at: Instant) -> String {
    tr!("{time} ago", time = crate::units::duration(at.elapsed().as_secs()))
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

/// The route from this Mac to the target, then what the gateways say (or that
/// it goes out directly).
fn route_card(st: &PaneStatus, badge: Option<&GatewayBadge>) -> Div {
    let t = theme();
    let tone = |alert: bool, connecting: bool| match (alert, connecting) {
        (true, _) => Some(t.ansi[1]),
        (_, true) => Some(t.ansi[3]),
        _ => None,
    };
    let gateways = badge.map(|b| b.hops.as_slice()).unwrap_or_default();
    let stops = (gateways.iter())
        .map(|hop| ui::Stop {
            icon: if hop.vpn { "shield" } else { "gateway" },
            name: hop.name.clone().into(),
            tone: tone(hop.alert, hop.connecting),
        })
        .chain(st.own_hops.iter().map(|hop| ui::Stop {
            icon: "gateway",
            name: hop.clone().into(),
            tone: None,
        }))
        .chain([ui::Stop {
            icon: st.kind.icon(),
            name: st.title.clone(),
            tone: None,
        }]);
    let text = match badge {
        Some(b) => b.tooltip.clone(),
        None if !st.own_hops.is_empty() => tr!("Through the connection's own jump host or proxy").to_string(),
        None => tr!("Direct connection").to_string(),
    };
    let problem = badge.and_then(|b| tone(b.alert, b.connecting));
    ui::card().child(
        ui::card_row()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(ui::route(t, stops))
            .child(ui::note(text).when_some(problem, |d, c| d.text_color(tone_text(c, t)))),
    )
}

/// A row of the facts card: a muted label and its value, on the same first
/// line when the value has several.
fn fact(label: &'static str, value: impl IntoElement) -> Div {
    let t = theme();
    div()
        .min_h(px(36.))
        .px(px(16.))
        .py(px(8.))
        .flex()
        .items_start()
        .gap(px(12.))
        .line_height(px(20.))
        .child(ui::note(label).flex_none().w(px(120.)))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .text_size(px(13.))
                .text_color(to_hsla(t.foreground))
                .child(value),
        )
}

/// A button that copies something. Always as wide as `label` ("Copied" is
/// drawn over it), so what is beside it doesn't move on a copy. The click is
/// the wrapper's, so "Copied" copies again too.
fn copy_btn(id: &'static str, label: &'static str, kind: ButtonKind, copied: bool) -> Stateful<Div> {
    div()
        .id(id)
        .flex_none()
        .relative()
        .child(
            ui::btn_icon(SharedString::from(format!("{id}-copy")), "clipboard", label, kind)
                .when(copied, |b| b.invisible()),
        )
        .when(copied, |d| {
            d.child(
                ui::btn_icon(SharedString::from(format!("{id}-copied")), "check", tr!("Copied"), kind)
                    .absolute()
                    .inset_0(),
            )
        })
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
                .gap(px(8.))
                .child(ui::status_dot(dot.map(to_hsla), 8.))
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
            let cwd = div().one_line(cwd).font_family(mono_font()).text_size(px(12.));
            rows.push((tr!("Directory"), cwd.into_any_element()));
        }
        if let Some(name) = self.profile.clone() {
            rows.push((tr!("Profile"), div().one_line(name).into_any_element()));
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
        let guest = text
            && matches!(
                st.kind,
                KindTag::Serial | KindTag::TrueNas | KindTag::Proxmox | KindTag::Unraid
            );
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
            fact_line(tr!("Last inventory"), exact_ago(ts));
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
                format!("{label} · {}", exact_ago(*ts))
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
        let facts = rows
            .into_iter()
            .enumerate()
            .fold(ui::card(), |card, (i, (label, value))| {
                card.when(i > 0, |c| c.child(ui::divider())).child(fact(label, value))
            });

        let copied = |kind: &str| self.copied.is_some() && self.copied_kind == kind;
        let copy = can_copy.then(|| {
            let address = st.address.clone();
            copy_btn("sd-address", tr!("Copy address"), ButtonKind::Ghost, copied("address"))
                .on_click(cx.listener(move |d, _, _, cx| d.copy("address", address.clone(), cx)))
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
                    .p(px(ui::SHEET_X))
                    .flex()
                    .flex_col()
                    .gap(px(12.))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(12.))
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
                                    copy_btn(
                                        "sd-guest",
                                        tr!("Copy guest resize command"),
                                        ButtonKind::Secondary,
                                        copied("guest"),
                                    )
                                    .on_click(cx.listener(|d, _, _, cx| {
                                        // The pane can resize between the last refresh and this click.
                                        if let Some(term) = d.term.upgrade() {
                                            let cmd = term.read(cx).session().size().guest_resize_command();
                                            d.copy("guest", cmd, cx);
                                        }
                                    })),
                                )
                                .child(ui::note(size.guest_resize_command()).font_family(mono_font())),
                        )
                    })
                    .child(
                        div()
                            .flex_none()
                            .flex()
                            .flex_col()
                            .gap(px(8.))
                            .items_start()
                            .child(
                                copy_btn(
                                    "sd-report",
                                    tr!("Copy redacted diagnostics"),
                                    ButtonKind::Secondary,
                                    copied("report"),
                                )
                                .on_click(cx.listener(move |d, _, _, cx| d.copy("report", report.clone(), cx))),
                            )
                            .child(ui::note(tr!("Only copied to the clipboard. Nothing is sent."))),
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
                        ui::btn("sd-done", tr!("Done"), ButtonKind::Secondary)
                            .on_click(|_, window, cx| ui::close_active_modal(window, cx)),
                    ),
            )
            .into_any_element()
    }
}
