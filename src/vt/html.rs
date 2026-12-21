//! Rich copy: turns the HTML that `libghostty-vt`'s formatter writes for a
//! selection into a self-contained fragment other apps paste with its colors.
//!
//! The formatter emits a `<style>` block of `--vt-palette-N` variables, a
//! container `<div>` and one inline `<div>` per styled run, with the cell
//! text already escaped. Mail, Notes or Pages ignore CSS variables and
//! filters, so this replaces palette variables with their colors, swaps
//! colors for inverse text, blends dim text towards the background like the
//! terminal draws it, sets the theme's foreground, background and font on a
//! `<pre>`, and drops `<a>` links whose scheme the caller does not allow.

use crate::theme::Rgb;

/// How the copied block should look when there is no cell style.
pub struct FragmentStyle<'a> {
    pub foreground: Rgb,
    pub background: Rgb,
    pub font_family: &'a str,
    pub font_size_px: f32,
}

/// Dim text is drawn this far towards the background (as `TerminalView` does).
const FAINT_TOWARDS_BG: f32 = 0.35;

fn hex(c: Rgb) -> String {
    format!("#{:02x}{:02x}{:02x}", c.r, c.g, c.b)
}

fn blend(a: Rgb, b: Rgb, t: f32) -> Rgb {
    let m = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Rgb {
        r: m(a.r, b.r),
        g: m(a.g, b.g),
        b: m(a.b, b.b),
    }
}

/// `#rrggbb`, `#rgb` or `rgb(r, g, b)`.
fn parse_color(v: &str) -> Option<Rgb> {
    let v = v.trim();
    if let Some(h) = v.strip_prefix('#') {
        let n = |s: &str| u8::from_str_radix(s, 16).ok();
        return match h.len() {
            6 => Some(Rgb {
                r: n(&h[0..2])?,
                g: n(&h[2..4])?,
                b: n(&h[4..6])?,
            }),
            3 => {
                let d = |i: usize| n(&h[i..i + 1]).map(|x| x * 17);
                Some(Rgb {
                    r: d(0)?,
                    g: d(1)?,
                    b: d(2)?,
                })
            }
            _ => None,
        };
    }
    let inner = v.strip_prefix("rgb(")?.strip_suffix(')')?;
    let mut parts = inner.split(',').map(|p| p.trim().parse::<u8>().ok());
    let c = Rgb {
        r: parts.next()??,
        g: parts.next()??,
        b: parts.next()??,
    };
    parts.next().is_none().then_some(c)
}

fn unescape_attr(v: &str) -> String {
    v.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
}

fn escape_attr(v: &str) -> String {
    v.replace('&', "&amp;")
        .replace('"', "&quot;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

/// Value of `name="…"` in a start tag.
fn attr<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let key = format!("{name}=\"");
    let start = tag.find(&key)? + key.len();
    let len = tag[start..].find('"')?;
    Some(&tag[start..start + len])
}

/// `--vt-palette-N: #hex` entries of the formatter's `<style>` block.
fn palette(style: &str) -> Vec<Option<Rgb>> {
    let mut out = vec![None; 256];
    for decl in style.split([';', '{', '}']) {
        if let Some((name, value)) = decl.split_once(':')
            && let Some(n) = name.trim().strip_prefix("--vt-palette-")
            && let Ok(i) = n.parse::<usize>()
            && i < 256
        {
            out[i] = parse_color(value);
        }
    }
    out
}

fn resolve_vars(value: &str, pal: &[Option<Rgb>]) -> Option<String> {
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find("var(--vt-palette-") {
        out.push_str(&rest[..at]);
        let after = &rest[at + "var(--vt-palette-".len()..];
        let end = after.find(')')?;
        let i: usize = after[..end].trim().parse().ok()?;
        out.push_str(&hex((*pal.get(i)?)?));
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    Some(out)
}

/// Inline style of one run, with the effects other apps do not understand
/// turned into plain colors.
fn run_style(style: &str, pal: &[Option<Rgb>], base: &FragmentStyle) -> String {
    let mut color: Option<Rgb> = None;
    let mut background: Option<Rgb> = None;
    let (mut inverse, mut faint) = (false, false);
    let mut rest: Vec<String> = Vec::new();
    for decl in style.split(';') {
        let Some((prop, value)) = decl.split_once(':') else {
            continue;
        };
        let (prop, value) = (prop.trim(), value.trim());
        let Some(value) = resolve_vars(value, pal) else {
            continue;
        };
        match prop {
            "display" => {}
            "color" => color = parse_color(&value),
            "background-color" | "background" => background = parse_color(&value),
            "filter" if value.contains("invert") => inverse = true,
            "opacity" => faint = true,
            _ => rest.push(format!("{prop}: {value}")),
        }
    }
    // Same order as the terminal: dim first, then swap for inverse.
    if faint {
        color = Some(blend(
            color.unwrap_or(base.foreground),
            base.background,
            FAINT_TOWARDS_BG,
        ));
    }
    if inverse {
        let fg = color.unwrap_or(base.foreground);
        let bg = background.unwrap_or(base.background);
        color = Some(bg);
        background = Some(fg);
    }
    let mut decls = Vec::new();
    if let Some(c) = color {
        decls.push(format!("color: {}", hex(c)));
    }
    if let Some(c) = background {
        decls.push(format!("background-color: {}", hex(c)));
    }
    decls.extend(rest);
    escape_attr(&decls.join("; "))
}

fn container_style(base: &FragmentStyle) -> String {
    let family: String = base
        .font_family
        .chars()
        .filter(|c| !matches!(c, '\'' | '"' | '<' | '>' | '&' | ';' | '\\') && !c.is_control())
        .collect();
    let family = if family.trim().is_empty() {
        "monospace".to_string()
    } else {
        format!("'{}', monospace", family.trim())
    };
    let size = if base.font_size_px.is_finite() && base.font_size_px > 0.0 {
        format!("font-size: {}px; ", (base.font_size_px * 10.0).round() / 10.0)
    } else {
        String::new()
    };
    format!(
        "font-family: {family}; {size}color: {}; background-color: {}; white-space: pre; padding: 8px",
        hex(base.foreground),
        hex(base.background)
    )
}

enum Open {
    Pre,
    Span,
    Link(bool),
    Other,
}

/// Self-contained HTML for the formatter's output `raw`. Links pass through
/// only if `allow_link` accepts their (unescaped) destination; their text
/// stays either way.
pub fn fragment(raw: &str, base: &FragmentStyle, allow_link: &dyn Fn(&str) -> bool) -> String {
    let mut pal = vec![None; 256];
    let mut body = String::with_capacity(raw.len());
    let mut rest = raw;
    // The palette block goes: its colors are written into each run.
    while let Some(at) = rest.find("<style>") {
        body.push_str(&rest[..at]);
        let Some(end) = rest[at..].find("</style>") else {
            rest = "";
            break;
        };
        for (i, c) in palette(&rest[at + "<style>".len()..at + end]).into_iter().enumerate() {
            if c.is_some() {
                pal[i] = c;
            }
        }
        rest = &rest[at + end + "</style>".len()..];
    }
    body.push_str(rest);

    let mut out = String::with_capacity(body.len() + 256);
    out.push_str("<meta charset=\"utf-8\">");
    let mut stack: Vec<Open> = Vec::new();
    let mut wrote_pre = false;
    let mut rest = body.as_str();
    while let Some(lt) = rest.find('<') {
        out.push_str(&rest[..lt]);
        let Some(gt) = rest[lt..].find('>') else {
            // Not a tag: the formatter escapes text, so keep it inert.
            out.push_str(&rest[lt..].replace('<', "&lt;"));
            rest = "";
            break;
        };
        let tag = &rest[lt..lt + gt + 1];
        rest = &rest[lt + gt + 1..];
        let name = tag[1..tag.len() - 1]
            .split(|c: char| c.is_whitespace() || c == '/')
            .find(|s| !s.is_empty())
            .unwrap_or("")
            .to_ascii_lowercase();
        let closing = tag.starts_with("</");
        match (name.as_str(), closing) {
            ("div", false) => {
                let style = attr(tag, "style").map(unescape_attr).unwrap_or_default();
                if style.replace(' ', "").contains("display:inline") || wrote_pre {
                    out.push_str(&format!("<span style=\"{}\">", run_style(&style, &pal, base)));
                    stack.push(Open::Span);
                } else {
                    out.push_str(&format!("<pre style=\"{}\">", escape_attr(&container_style(base))));
                    stack.push(Open::Pre);
                    wrote_pre = true;
                }
            }
            ("div", true) => match stack.pop() {
                Some(Open::Pre) => out.push_str("</pre>"),
                Some(Open::Span) => out.push_str("</span>"),
                Some(Open::Link(true)) => out.push_str("</a>"),
                _ => {}
            },
            ("a", false) => {
                let href = attr(tag, "href").map(unescape_attr).unwrap_or_default();
                let ok = !href.is_empty() && allow_link(&href);
                if ok {
                    out.push_str(&format!("<a href=\"{}\">", escape_attr(&href)));
                }
                stack.push(Open::Link(ok));
            }
            ("a", true) => {
                if let Some(Open::Link(true)) = stack.pop() {
                    out.push_str("</a>");
                }
            }
            ("br", _) => out.push_str("<br>"),
            _ => {
                // Nothing else is expected from the formatter; drop it.
                if !closing {
                    stack.push(Open::Other);
                } else {
                    stack.pop();
                }
            }
        }
    }
    out.push_str(rest);
    // Close whatever the input left open.
    while let Some(open) = stack.pop() {
        match open {
            Open::Pre => out.push_str("</pre>"),
            Open::Span => out.push_str("</span>"),
            Open::Link(true) => out.push_str("</a>"),
            _ => {}
        }
    }
    if !wrote_pre {
        // Plain text without a container: give it one.
        let inner = out.trim_start_matches("<meta charset=\"utf-8\">").to_string();
        out = format!(
            "<meta charset=\"utf-8\"><pre style=\"{}\">{inner}</pre>",
            escape_attr(&container_style(base))
        );
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base() -> FragmentStyle<'static> {
        FragmentStyle {
            foreground: Rgb {
                r: 0xee,
                g: 0xee,
                b: 0xee,
            },
            background: Rgb {
                r: 0x10,
                g: 0x10,
                b: 0x10,
            },
            font_family: "JetBrains Mono",
            font_size_px: 13.0,
        }
    }

    #[test]
    fn palette_vars_become_colors_and_tags_become_spans() {
        let raw = "<style>:root{--vt-palette-1: #cc6666;--vt-palette-4: #81a2be;}</style>\
            <div style=\"font-family: monospace; white-space: pre;\">\
            <div style=\"display: inline;color: var(--vt-palette-1);font-weight: bold;\">red&lt;b&gt;</div> plain\n\
            <div style=\"display: inline;background-color: var(--vt-palette-4);\">x</div></div>";
        let html = fragment(raw, &base(), &|_| true);
        assert!(!html.contains("var("), "{html}");
        assert!(!html.contains("<style>") && !html.contains("<div"), "{html}");
        assert!(html.contains("<span style=\"color: #cc6666; font-weight: bold\">red&lt;b&gt;</span> plain\n"));
        assert!(html.contains("<span style=\"background-color: #81a2be\">x</span></pre>"));
        assert!(html.starts_with("<meta charset=\"utf-8\"><pre style=\"font-family: 'JetBrains Mono', monospace; font-size: 13px; color: #eeeeee; background-color: #101010;"));
    }

    #[test]
    fn inverse_and_dim_turn_into_plain_colors() {
        let raw = "<div style=\"font-family: monospace; white-space: pre;\">\
            <div style=\"display: inline;filter: invert(100%);\">inv</div>\
            <div style=\"display: inline;color: rgb(200, 0, 0);opacity: 0.5;\">dim</div></div>";
        let html = fragment(raw, &base(), &|_| true);
        assert!(
            html.contains("<span style=\"color: #101010; background-color: #eeeeee\">inv</span>"),
            "{html}"
        );
        // 200 → 16 by 35 %, like the terminal draws faint text.
        assert!(html.contains("<span style=\"color: #880606\">dim</span>"), "{html}");
        assert!(!html.contains("filter") && !html.contains("opacity"));
    }

    #[test]
    fn links_with_disallowed_schemes_lose_the_link_but_keep_the_text() {
        let raw = "<div style=\"white-space: pre;\"><a href=\"javascript:alert(1)\">click</a> \
            <a href=\"https://example.com/?a=1&amp;b=&quot;2&quot;\">ok</a></div>";
        let html = fragment(raw, &base(), &|u| u.starts_with("https://"));
        assert!(!html.contains("javascript"), "{html}");
        assert!(
            html.contains(">click <a href=\"https://example.com/?a=1&amp;b=&quot;2&quot;\">ok</a></pre>"),
            "{html}"
        );
    }

    #[test]
    fn font_names_cannot_break_out_of_the_style() {
        let style = FragmentStyle {
            font_family: "Evil'; color: red\"><script>",
            ..base()
        };
        let html = fragment("plain", &style, &|_| true);
        assert!(!html.contains("<script>") && !html.contains("; color: red"), "{html}");
        assert!(html.ends_with(">plain</pre>"), "{html}");
    }

    #[test]
    fn parses_css_colors() {
        assert_eq!(parse_color("#0a0B0c"), Some(Rgb { r: 10, g: 11, b: 12 }));
        assert_eq!(parse_color("#fff"), Some(Rgb { r: 255, g: 255, b: 255 }));
        assert_eq!(parse_color("rgb(1, 2, 3)"), Some(Rgb { r: 1, g: 2, b: 3 }));
        assert_eq!(parse_color("rgb(1, 2)"), None);
        assert_eq!(parse_color("red"), None);
    }
}
