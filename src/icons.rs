//! Embedded SVG assets for GPUI: the full-color app icon and monochrome
//! 16x16 interface icons tinted by `text_color`.

use std::borrow::Cow;

use gpui::{AssetSource, Result, SharedString};

pub struct Assets;

macro_rules! svg_icon {
    ($body:expr) => {
        concat!(
            r#"<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 16 16" fill="none" stroke="black" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">"#,
            $body,
            "</svg>"
        )
        .as_bytes()
    };
}

#[rustfmt::skip] // Keep the SVG table at one entry per line.
fn icon_bytes(path: &str) -> Option<&'static [u8]> {
    Some(match path {
        "icons/sidebar.svg" => svg_icon!(r#"<rect x="2" y="2.5" width="12" height="11" rx="2"/><line x1="6" y1="2.5" x2="6" y2="13.5"/>"#),
        "icons/gateway.svg" => svg_icon!(r#"<circle cx="8" cy="8" r="5.5"/><line x1="2.5" y1="8" x2="13.5" y2="8"/><path d="M8 2.5c1.5 1.6 2.3 3.4 2.3 5.5S9.5 11.9 8 13.5C6.5 11.9 5.7 10.1 5.7 8S6.5 4.1 8 2.5z"/>"#),
        "icons/plus.svg" => svg_icon!(r#"<line x1="8" y1="3.5" x2="8" y2="12.5"/><line x1="3.5" y1="8" x2="12.5" y2="8"/>"#),
        "icons/minus.svg" => svg_icon!(r#"<line x1="3.5" y1="8" x2="12.5" y2="8"/>"#),
        "icons/close.svg" => svg_icon!(r#"<line x1="4.2" y1="4.2" x2="11.8" y2="11.8"/><line x1="11.8" y1="4.2" x2="4.2" y2="11.8"/>"#),
        "icons/settings.svg" => svg_icon!(r#"<circle cx="8" cy="8" r="2.2"/><path d="M12.9 9.7a1.1 1.1 0 0 0 .2 1.2l.05.05a1.3 1.3 0 1 1-1.85 1.85l-.05-.05a1.1 1.1 0 0 0-1.2-.2 1.1 1.1 0 0 0-.65 1v.15a1.3 1.3 0 0 1-2.6 0v-.08a1.1 1.1 0 0 0-.72-1 1.1 1.1 0 0 0-1.2.2l-.05.05a1.3 1.3 0 1 1-1.85-1.85l.05-.05a1.1 1.1 0 0 0 .2-1.2 1.1 1.1 0 0 0-1-.65H2.1a1.3 1.3 0 0 1 0-2.6h.08a1.1 1.1 0 0 0 1-.72 1.1 1.1 0 0 0-.2-1.2l-.05-.05a1.3 1.3 0 1 1 1.85-1.85l.05.05a1.1 1.1 0 0 0 1.2.2h.05a1.1 1.1 0 0 0 .65-1V2.1a1.3 1.3 0 0 1 2.6 0v.08a1.1 1.1 0 0 0 .65 1 1.1 1.1 0 0 0 1.2-.2l.05-.05a1.3 1.3 0 1 1 1.85 1.85l-.05.05a1.1 1.1 0 0 0-.2 1.2v.05a1.1 1.1 0 0 0 1 .65h.15a1.3 1.3 0 0 1 0 2.6h-.08a1.1 1.1 0 0 0-1 .65z"/>"#),
        "icons/search.svg" => svg_icon!(r#"<circle cx="7" cy="7" r="4.5"/><line x1="10.4" y1="10.4" x2="13.5" y2="13.5"/>"#),
        "icons/refresh.svg" => svg_icon!(r#"<path d="M13 8a5 5 0 1 1-1.35-3.4"/><polyline points="13 2.5 13 5.5 10 5.5"/>"#),
        "icons/chevron-right.svg" => svg_icon!(r#"<polyline points="6 4 10 8 6 12"/>"#),
        "icons/chevron-down.svg" => svg_icon!(r#"<polyline points="4 6 8 10 12 6"/>"#),
        "icons/arrow-left.svg" => svg_icon!(r#"<line x1="12.5" y1="8" x2="3.5" y2="8"/><polyline points="7.5 4 3.5 8 7.5 12"/>"#),
        "icons/arrow-up.svg" => svg_icon!(r#"<line x1="8" y1="12.5" x2="8" y2="3.5"/><polyline points="4.5 7 8 3.5 11.5 7"/>"#),
        "icons/arrow-down.svg" => svg_icon!(r#"<line x1="8" y1="3.5" x2="8" y2="12.5"/><polyline points="4.5 9 8 12.5 11.5 9"/>"#),
        "icons/home.svg" => svg_icon!(r#"<path d="M2.5 7.5L8 2.8l5.5 4.7"/><path d="M4 6.5V13a.8.8 0 0 0 .8.8h6.4a.8.8 0 0 0 .8-.8V6.5"/>"#),
        "icons/target.svg" => svg_icon!(r#"<circle cx="8" cy="8" r="4.5"/><circle cx="8" cy="8" r="1.2"/><line x1="8" y1="2" x2="8" y2="3.5"/><line x1="8" y1="12.5" x2="8" y2="14"/><line x1="2" y1="8" x2="3.5" y2="8"/><line x1="12.5" y1="8" x2="14" y2="8"/>"#),
        "icons/more.svg" => svg_icon!(r#"<circle cx="3.5" cy="8" r="1" fill="black"/><circle cx="8" cy="8" r="1" fill="black"/><circle cx="12.5" cy="8" r="1" fill="black"/>"#),
        "icons/key.svg" => svg_icon!(r#"<circle cx="5.5" cy="10.5" r="3"/><path d="M7.6 8.4L13.5 2.5M11.5 4.5l1.5 1.5M10 6l1.2 1.2"/>"#),
        "icons/check.svg" => svg_icon!(r#"<polyline points="3.5 8.5 6.5 11.5 12.5 4.8"/>"#),
        "icons/edit.svg" => svg_icon!(r#"<path d="M11.2 2.8a1.6 1.6 0 0 1 2.2 2.2L6.2 12.2l-3 .8.8-3 7.2-7.2z"/>"#),
        "icons/trash.svg" => svg_icon!(r#"<polyline points="2.5 4.5 13.5 4.5"/><path d="M5.5 4.5V3.3a.8.8 0 0 1 .8-.8h3.4a.8.8 0 0 1 .8.8v1.2"/><path d="M4 4.5l.7 8.4a1 1 0 0 0 1 .9h4.6a1 1 0 0 0 1-.9L12 4.5"/>"#),
        "icons/upload.svg" => svg_icon!(r#"<path d="M3 10.5v2a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1v-2"/><polyline points="5 6 8 3 11 6"/><line x1="8" y1="3" x2="8" y2="10"/>"#),
        "icons/folder.svg" => svg_icon!(r#"<path d="M2.2 4.2a1 1 0 0 1 1-1h3l1.4 1.6h5.2a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H3.2a1 1 0 0 1-1-1V4.2z"/>"#),
        "icons/folder-plus.svg" => svg_icon!(r#"<path d="M2.2 4.2a1 1 0 0 1 1-1h3l1.4 1.6h5.2a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H3.2a1 1 0 0 1-1-1V4.2z"/><line x1="8" y1="7" x2="8" y2="10.8"/><line x1="6.1" y1="8.9" x2="9.9" y2="8.9"/>"#),
        "icons/file.svg" => svg_icon!(r#"<path d="M4 2.5h5l3.5 3.5V13a.8.8 0 0 1-.8.8H4a.8.8 0 0 1-.8-.8V3.3a.8.8 0 0 1 .8-.8z"/><polyline points="9 2.5 9 6 12.5 6"/>"#),
        "icons/link.svg" => svg_icon!(r#"<path d="M6.8 9.2a2.8 2.8 0 0 0 4 0l1.8-1.8a2.8 2.8 0 0 0-4-4L7.6 4.4"/><path d="M9.2 6.8a2.8 2.8 0 0 0-4 0L3.4 8.6a2.8 2.8 0 0 0 4 4l1-1"/>"#),
        "icons/eye.svg" => svg_icon!(r#"<path d="M1.8 8s2.3-4.2 6.2-4.2S14.2 8 14.2 8s-2.3 4.2-6.2 4.2S1.8 8 1.8 8z"/><circle cx="8" cy="8" r="1.8"/>"#),
        "icons/eye-off.svg" => svg_icon!(r#"<path d="M6.6 3.9A6.4 6.4 0 0 1 8 3.8c3.9 0 6.2 4.2 6.2 4.2a11 11 0 0 1-1.9 2.4"/><path d="M9.4 12.1A6.4 6.4 0 0 1 8 12.2c-3.9 0-6.2-4.2-6.2-4.2a11 11 0 0 1 2.2-2.7"/><line x1="2.2" y1="2.2" x2="13.8" y2="13.8"/>"#),
        "icons/terminal.svg" => svg_icon!(r#"<polyline points="3.5 5 6.8 8 3.5 11"/><line x1="8.2" y1="11" x2="12.5" y2="11"/>"#),
        "icons/server.svg" => svg_icon!(r#"<rect x="2.2" y="2.5" width="11.6" height="4.5" rx="1.2"/><rect x="2.2" y="9" width="11.6" height="4.5" rx="1.2"/><circle cx="4.8" cy="4.75" r=".6" fill="black"/><circle cx="4.8" cy="11.25" r=".6" fill="black"/>"#),
        "icons/monitor.svg" => svg_icon!(r#"<rect x="2" y="2.5" width="12" height="8.5" rx="1.4"/><line x1="5.5" y1="13.5" x2="10.5" y2="13.5"/><line x1="8" y1="11" x2="8" y2="13.5"/>"#),
        "icons/remote-desktop.svg" => svg_icon!(r#"<rect x="2" y="2.5" width="12" height="8.5" rx="1.4"/><line x1="5.5" y1="13.5" x2="10.5" y2="13.5"/><line x1="8" y1="11" x2="8" y2="13.5"/><rect x="4.6" y="4.6" width="3" height="2" rx=".4"/><rect x="8.4" y="4.6" width="3" height="2" rx=".4"/><rect x="4.6" y="7.2" width="3" height="1.6" rx=".4"/><rect x="8.4" y="7.2" width="3" height="1.6" rx=".4"/>"#),
        "icons/folder-up.svg" => svg_icon!(r#"<path d="M2.2 4.2a1 1 0 0 1 1-1h3l1.4 1.6h5.2a1 1 0 0 1 1 1v6a1 1 0 0 1-1 1H3.2a1 1 0 0 1-1-1V4.2z"/><polyline points="6.3 8.6 8 6.9 9.7 8.6"/><line x1="8" y1="6.9" x2="8" y2="10.8"/>"#),
        "icons/cpu.svg" => svg_icon!(r#"<rect x="4.2" y="4.2" width="7.6" height="7.6" rx="1.2"/><line x1="6.5" y1="2" x2="6.5" y2="4.2"/><line x1="9.5" y1="2" x2="9.5" y2="4.2"/><line x1="6.5" y1="11.8" x2="6.5" y2="14"/><line x1="9.5" y1="11.8" x2="9.5" y2="14"/><line x1="2" y1="6.5" x2="4.2" y2="6.5"/><line x1="2" y1="9.5" x2="4.2" y2="9.5"/><line x1="11.8" y1="6.5" x2="14" y2="6.5"/><line x1="11.8" y1="9.5" x2="14" y2="9.5"/>"#),
        "icons/radio.svg" => svg_icon!(r#"<circle cx="8" cy="8" r="1.4"/><path d="M5.2 10.8a4 4 0 0 1 0-5.6"/><path d="M10.8 5.2a4 4 0 0 1 0 5.6"/><path d="M3.1 12.9a7 7 0 0 1 0-9.8"/><path d="M12.9 3.1a7 7 0 0 1 0 9.8"/>"#),
        "icons/palette.svg" => svg_icon!(r#"<path d="M8 2.2a5.8 5.8 0 1 0 0 11.6h.8a1.4 1.4 0 0 0 1.4-1.4c0-.4-.15-.7-.35-.95-.2-.25-.3-.55-.3-.9a1.4 1.4 0 0 1 1.4-1.4h1.15a2.7 2.7 0 0 0 2.7-2.7C14.8 4.1 11.8 2.2 8 2.2z"/><circle cx="5.2" cy="7.2" r=".7" fill="black"/><circle cx="7.4" cy="5" r=".7" fill="black"/><circle cx="10.4" cy="5.5" r=".7" fill="black"/>"#),
        "icons/type.svg" => svg_icon!(r#"<polyline points="3.2 5 3.2 3.2 12.8 3.2 12.8 5"/><line x1="8" y1="3.2" x2="8" y2="13"/><line x1="5.8" y1="13" x2="10.2" y2="13"/>"#),
        "icons/sliders.svg" => svg_icon!(r#"<line x1="2.5" y1="4.5" x2="13.5" y2="4.5"/><circle cx="5.5" cy="4.5" r="1.4" fill="black"/><line x1="2.5" y1="8" x2="13.5" y2="8"/><circle cx="10.5" cy="8" r="1.4" fill="black"/><line x1="2.5" y1="11.5" x2="13.5" y2="11.5"/><circle cx="6.5" cy="11.5" r="1.4" fill="black"/>"#),
        "icons/layers.svg" => svg_icon!(r#"<polygon points="8 2.2 13.8 5.4 8 8.6 2.2 5.4 8 2.2"/><polyline points="2.2 8.4 8 11.6 13.8 8.4"/><polyline points="2.2 11.2 8 14.2 13.8 11.2"/>"#),
        "icons/lock.svg" => svg_icon!(r#"<rect x="3.2" y="7.2" width="9.6" height="6.3" rx="1.4"/><path d="M5.2 7.2V5.3a2.8 2.8 0 0 1 5.6 0v1.9"/>"#),
        "icons/maximize.svg" => svg_icon!(r#"<polyline points="9.5 2.8 13.2 2.8 13.2 6.5"/><polyline points="6.5 13.2 2.8 13.2 2.8 9.5"/><line x1="13.2" y1="2.8" x2="9" y2="7"/><line x1="2.8" y1="13.2" x2="7" y2="9"/>"#),
        "icons/unraid.svg" => svg_icon!(r#"<path d="M2 5.5v5M5 3v10M8 6.5v3M11 3v10M14 5.5v5"/>"#),
        "icons/truenas.svg" => svg_icon!(r#"<ellipse cx="8" cy="3.9" rx="5.2" ry="1.8"/><path d="M2.8 3.9v8.2c0 1 2.3 1.8 5.2 1.8s5.2-.8 5.2-1.8V3.9"/><path d="M2.8 8c0 1 2.3 1.8 5.2 1.8s5.2-.8 5.2-1.8"/>"#),
        "icons/proxmox.svg" => svg_icon!(r#"<polyline points="2.8 4.2 6.4 8 2.8 11.8"/><polyline points="13.2 4.2 9.6 8 13.2 11.8"/><polyline points="4.8 2.8 8 6 11.2 2.8"/><polyline points="4.8 13.2 8 10 11.2 13.2"/>"#),
        "icons/clipboard.svg" => svg_icon!(r#"<rect x="3.2" y="3.5" width="9.6" height="10.3" rx="1.4"/><path d="M6 3.5V2.8a1 1 0 0 1 1-1h2a1 1 0 0 1 1 1v.7"/><line x1="5.6" y1="7.5" x2="10.4" y2="7.5"/><line x1="5.6" y1="10.3" x2="9.2" y2="10.3"/>"#),
        "icons/scan-text.svg" => svg_icon!(r#"<path d="M2.5 5.2V3.5a1 1 0 0 1 1-1h1.7"/><path d="M10.8 2.5h1.7a1 1 0 0 1 1 1v1.7"/><path d="M13.5 10.8v1.7a1 1 0 0 1-1 1h-1.7"/><path d="M5.2 13.5H3.5a1 1 0 0 1-1-1v-1.7"/><line x1="5.2" y1="6.4" x2="10.8" y2="6.4"/><line x1="5.2" y1="9.6" x2="9.2" y2="9.6"/>"#),
        "icons/split.svg" => svg_icon!(r#"<rect x="1.5" y="2" width="13" height="12" rx="2"/><path d="M8 2v12"/>"#),
        "icons/shield.svg" => svg_icon!(r#"<path d="M8 1.5 14 4v3q0 5-6 7.5Q2 12 2 7V4z"/><path d="m5.5 7.5 1.8 1.8 3.2-3.2"/>"#),
        "icons/log-out.svg" => svg_icon!(r#"<path d="M6.5 13.5H4a1 1 0 0 1-1-1v-9a1 1 0 0 1 1-1h2.5"/><polyline points="10 5 13 8 10 11"/><line x1="13" y1="8" x2="6.5" y2="8"/>"#),
        "icons/disc.svg" => svg_icon!(r#"<circle cx="8" cy="8" r="5.5"/><circle cx="8" cy="8" r="1.5"/>"#),
        "icons/unlock.svg" => svg_icon!(r#"<rect x="3.2" y="7.2" width="9.6" height="6.3" rx="1.4"/><path d="M5.2 7.2V5.3a2.8 2.8 0 0 1 5.4-1"/>"#),
        "icons/download.svg" => svg_icon!(r#"<path d="M3 10.5v2a1 1 0 0 0 1 1h8a1 1 0 0 0 1-1v-2"/><polyline points="5 7 8 10 11 7"/><line x1="8" y1="3" x2="8" y2="10"/>"#),
        "icons/alert.svg" => svg_icon!(r#"<path d="M7.1 2.9a1 1 0 0 1 1.8 0l5.2 9.3a1 1 0 0 1-.9 1.5H2.8a1 1 0 0 1-.9-1.5z"/><line x1="8" y1="6.3" x2="8" y2="9.2"/><circle cx="8" cy="11.5" r=".8" fill="black" stroke="none"/>"#),
        "icons/play.svg" => svg_icon!(r#"<polygon points="5 3.5 12.5 8 5 12.5 5 3.5"/>"#),
        "icons/power.svg" => svg_icon!(r#"<line x1="8" y1="2.2" x2="8" y2="7.6"/><path d="M11.3 4.3a5.2 5.2 0 1 1-6.6 0"/>"#),
        "icons/zap.svg" => svg_icon!(r#"<polygon points="8.8 2 3.5 9 8 9 7.2 14 12.5 7 8 7 8.8 2"/>"#),
        "icons/keyboard.svg" => svg_icon!(r#"<rect x="1.8" y="4" width="12.4" height="8" rx="1.4"/><circle cx="4.6" cy="6.7" r=".75" fill="black" stroke="none"/><circle cx="6.9" cy="6.7" r=".75" fill="black" stroke="none"/><circle cx="9.1" cy="6.7" r=".75" fill="black" stroke="none"/><circle cx="11.4" cy="6.7" r=".75" fill="black" stroke="none"/><line x1="5.2" y1="9.6" x2="10.8" y2="9.6"/>"#),
        "icons/split-down.svg" => svg_icon!(r#"<rect x="1.5" y="2" width="13" height="12" rx="2"/><line x1="1.5" y1="8" x2="14.5" y2="8"/>"#),
        "icons/equalize.svg" => svg_icon!(r#"<rect x="1.5" y="2" width="13" height="12" rx="2"/><line x1="6" y1="2" x2="6" y2="14"/><line x1="10" y1="2" x2="10" y2="14"/>"#),
        "icons/arrow-right.svg" => svg_icon!(r#"<line x1="3.5" y1="8" x2="12.5" y2="8"/><polyline points="8.5 4 12.5 8 8.5 12"/>"#),
        "icons/cefiro-terminal-glyph.svg" => include_bytes!("../assets/icon-glyph.svg"),
        _ => return None,
    })
}

impl AssetSource for Assets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        Ok(icon_bytes(path).map(Cow::Borrowed))
    }

    fn list(&self, _path: &str) -> Result<Vec<SharedString>> {
        Ok(Vec::new())
    }
}
