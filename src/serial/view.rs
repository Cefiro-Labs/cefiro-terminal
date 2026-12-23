//! What a serial pane shows of its port outside the terminal grid: the
//! modem lines in the status bar (CTS, DSR, DCD and RI lit while the device
//! asserts them; DTR and RTS as buttons, RTS locked under RTS/CTS flow
//! control) and the port facts of the Session details sheet.

use std::sync::Arc;

use gpui::prelude::FluentBuilder;
use gpui::*;

use super::modem::{LineState, Output, SerialLines};
use crate::theme::{chrome_text, hairline, mono_font, theme, to_hsla};
use crate::ui::OneLine;

/// The status-bar segment of a serial pane, while its port is open.
pub fn status_segment(lines: &Arc<SerialLines>) -> Option<AnyElement> {
    let st = lines.snapshot();
    if !st.open {
        return None;
    }
    let t = theme();
    let lit = to_hsla(t.ansi[2]);
    let ok = chrome_text(t.ansi[2], t);
    let muted = to_hsla(t.muted);
    let Some(l) = st.lines else {
        return Some(
            div()
                .id("sb-serial")
                .flex_none()
                .px(px(6.))
                .text_color(muted)
                .tooltip(crate::ui::tooltip(tr!(
                    "This driver doesn't report CTS, DSR, DCD or RI, nor change DTR and RTS."
                )))
                .child(tr!("No modem lines"))
                .into_any_element(),
        );
    };
    let input = |id: &'static str, name: &'static str, on: bool, tip: &'static str| {
        div()
            .id(id)
            .flex_none()
            .flex()
            .items_center()
            .gap(px(4.))
            .px(px(2.))
            .tooltip(crate::ui::tooltip(tip))
            .child(crate::ui::status_dot(on.then_some(lit), 6.))
            .child(div().text_color(if on { ok } else { muted }).child(name))
    };
    let output = |id: &'static str, out: Output, on: bool, locked: bool| {
        let lines = lines.clone();
        let tip = match (out, locked) {
            (Output::Rts, true) => tr!("Hardware flow control drives RTS."),
            (Output::Dtr, _) => tr!("Data Terminal Ready: click to raise or lower it."),
            (Output::Rts, false) => tr!("Request To Send: click to raise or lower it."),
        };
        div()
            .id(id)
            .flex_none()
            .h(px(20.))
            .px(px(6.))
            .rounded(px(6.))
            .border_1()
            .border_color(if on { lit.opacity(0.55) } else { hairline(t) })
            .flex()
            .items_center()
            .gap(px(4.))
            .text_color(if on { ok } else { muted })
            .tooltip(crate::ui::tooltip(tip))
            .child(crate::ui::status_dot(on.then_some(lit), 6.))
            .child(out.name())
            // Not `ui::disabled`, which would hide the tooltip that says why.
            .when(locked, |d| d.opacity(0.5))
            .when(!locked, |d| {
                d.cursor_pointer()
                    .hover(|d| d.bg(to_hsla(t.surface_hover)))
                    .on_click(move |_, _, _| lines.toggle(out))
            })
    };
    let refused = st.refused.as_ref().map(|(_, why)| {
        div()
            .id("sb-serial-refused")
            .flex_shrink()
            .min_w_0()
            .max_w(px(220.))
            .one_line(why.clone())
            .text_color(chrome_text(t.ansi[1], t))
            .tooltip(crate::ui::tooltip(why.clone()))
    });
    Some(
        div()
            .flex_none()
            .flex()
            .items_center()
            .gap(px(4.))
            .font_family(mono_font())
            .text_size(px(11.))
            .children(refused)
            .child(output("sb-dtr", Output::Dtr, l.dtr, false))
            .child(output("sb-rts", Output::Rts, l.rts, st.hw_flow))
            .child(crate::ui::vsep())
            .child(input("sb-cts", "CTS", l.cts, tr!("Clear To Send, from the device.")))
            .child(input("sb-dsr", "DSR", l.dsr, tr!("Data Set Ready, from the device.")))
            .child(input(
                "sb-dcd",
                "DCD",
                l.dcd,
                tr!("Data Carrier Detect, from the device."),
            ))
            .child(input("sb-ri", "RI", l.ri, tr!("Ring Indicator, from the device.")))
            .into_any_element(),
    )
}

/// The modem lines in one line of text, for Session details and its report
/// ("DTR+ RTS+ CTS- DSR- DCD- RI-": `+` asserted).
pub fn lines_summary(st: &LineState) -> String {
    match (st.open, st.lines) {
        (false, _) => tr!("Port closed").to_string(),
        (true, None) => tr!("Not reported by this driver").to_string(),
        (true, Some(l)) => l.summary(),
    }
}

/// Facts about the open port for Session details that stay out of the
/// redacted report: the path actually opened, when it is not `configured`,
/// and the USB adapter (names, IDs, serial number, location).
pub fn private_facts(st: &LineState, configured: &str) -> Vec<(&'static str, AnyElement)> {
    let mut rows = Vec::new();
    if st.open && !st.path.is_empty() && st.path != configured {
        rows.push((
            tr!("Opened as"),
            div()
                .font_family(mono_font())
                .text_size(px(12.))
                .child(st.path.clone())
                .into_any_element(),
        ));
    }
    if let Some(d) = st.device.as_ref().filter(|d| d.usb.is_some()) {
        rows.push((tr!("Adapter"), div().child(d.description()).into_any_element()));
    }
    rows
}
