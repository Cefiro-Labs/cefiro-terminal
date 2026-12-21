//! Clipboard text in both RFB forms.
//!
//! * Classic `ClientCutText`/`ServerCutText` carry ISO 8859-1 (Latin-1) text
//!   with LF line endings (RFC 6143 §7.5.6 and §7.6.4).
//! * The Extended Clipboard pseudo-encoding (`0xC0A1E5CE`, used by TigerVNC,
//!   RealVNC and others) reuses those messages with a negative length: a
//!   flags word and, for a "provide", a zlib stream with UTF-8 text that ends
//!   in NUL and uses CRLF line endings.
//!
//! Only the text format is supported; other formats are never announced, so
//! a compliant server does not send them.

use std::io::{Read, Write};

use crate::VncError;

/// The Extended Clipboard pseudo-encoding, as the signed wire value.
pub(crate) const PSEUDO_ENCODING: i32 = 0xC0A1_E5CE_u32 as i32;

pub(crate) const FORMAT_TEXT: u32 = 1;
const FORMATS: u32 = 0xFFFF;
pub(crate) const CAPS: u32 = 1 << 24;
pub(crate) const REQUEST: u32 = 1 << 25;
pub(crate) const PEEK: u32 = 1 << 26;
pub(crate) const NOTIFY: u32 = 1 << 27;
pub(crate) const PROVIDE: u32 = 1 << 28;

/// One Extended Clipboard message, as far as text is concerned.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Message {
    /// The sender's actions, advertised formats and, when it takes text,
    /// the largest text it accepts without asking for it first (0: none).
    Caps {
        actions: u32,
        formats: u32,
        text_max: u32,
    },
    Request(u32),
    Peek,
    Notify(u32),
    /// `None` when the text was absent, malformed or over the size limit.
    Provide(Option<String>),
    Unknown,
}

/// Classic cut text is Latin-1. Servers that send UTF-8 there are common
/// enough to recognise: bytes that are valid UTF-8 and contain a multi-byte
/// sequence are read as UTF-8 (Latin-1 text practically never forms one).
pub(crate) fn decode_classic(bytes: &[u8]) -> String {
    if !bytes.is_ascii() {
        if let Ok(text) = std::str::from_utf8(bytes) {
            return text.to_owned();
        }
    }
    bytes.iter().map(|&b| char::from(b)).collect()
}

/// Latin-1 bytes for classic cut text. Characters outside Latin-1 become
/// `?`; callers that want a better fallback replace them first.
pub(crate) fn encode_classic(text: &str) -> Vec<u8> {
    text.chars()
        .map(|c| u8::try_from(u32::from(c)).unwrap_or(b'?'))
        .collect()
}

fn word(bytes: &[u8], at: usize) -> Option<u32> {
    let b = bytes.get(at..at + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

/// Read one extended message (the bytes after the negative length).
pub(crate) fn parse(payload: &[u8], max_text: usize) -> Message {
    let Some(flags) = word(payload, 0) else {
        return Message::Unknown;
    };
    let formats = flags & FORMATS;
    if flags & CAPS != 0 {
        // One size per format bit, lowest bit first; text is bit 0.
        let text_max = if formats & FORMAT_TEXT != 0 {
            word(payload, 4).unwrap_or(0)
        } else {
            0
        };
        return Message::Caps {
            actions: flags & !FORMATS,
            formats,
            text_max,
        };
    }
    if flags & REQUEST != 0 {
        Message::Request(formats)
    } else if flags & PEEK != 0 {
        Message::Peek
    } else if flags & NOTIFY != 0 {
        Message::Notify(formats)
    } else if flags & PROVIDE != 0 {
        Message::Provide(if formats & FORMAT_TEXT != 0 {
            provided_text(&payload[4..], max_text)
        } else {
            None
        })
    } else {
        Message::Unknown
    }
}

/// The text of a "provide" zlib stream. Text is the lowest format, so it
/// comes first and nothing after it needs inflating.
fn provided_text(stream: &[u8], max_text: usize) -> Option<String> {
    let mut z = flate2::read::ZlibDecoder::new(stream);
    let mut size = [0u8; 4];
    z.read_exact(&mut size).ok()?;
    let size = u32::from_be_bytes(size) as usize;
    // One more byte for the terminating NUL.
    if size > max_text.saturating_add(1) {
        return None;
    }
    let mut text = Vec::with_capacity(size);
    z.take(size as u64).read_to_end(&mut text).ok()?;
    if text.len() != size {
        return None;
    }
    while text.last() == Some(&0) {
        text.pop();
    }
    let text = String::from_utf8_lossy(&text);
    Some(text.replace("\r\n", "\n"))
}

pub(crate) fn caps(text_max: u32) -> Vec<u8> {
    let mut out = (CAPS | REQUEST | PEEK | NOTIFY | PROVIDE | FORMAT_TEXT)
        .to_be_bytes()
        .to_vec();
    out.extend_from_slice(&text_max.to_be_bytes());
    out
}

pub(crate) fn request_text() -> Vec<u8> {
    (REQUEST | FORMAT_TEXT).to_be_bytes().to_vec()
}

pub(crate) fn notify(has_text: bool) -> Vec<u8> {
    (NOTIFY | if has_text { FORMAT_TEXT } else { 0 })
        .to_be_bytes()
        .to_vec()
}

/// Byte length of `text` once encoded for an Extended Clipboard `PROVIDE`
/// message (CRLF line endings plus the terminating NUL byte).
pub(crate) fn encoded_text_len(text: &str) -> usize {
    let bytes = text.as_bytes();
    let lone_lfs = bytes
        .iter()
        .enumerate()
        .filter(|&(i, &b)| b == b'\n' && (i == 0 || bytes[i - 1] != b'\r'))
        .count();
    bytes.len() + lone_lfs + 1
}

/// A "provide" with the text, or with no format when there is none.
pub(crate) fn provide(text: Option<&str>) -> Result<Vec<u8>, VncError> {
    let flags = PROVIDE | if text.is_some() { FORMAT_TEXT } else { 0 };
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    if let Some(text) = text {
        let mut data = text.replace("\r\n", "\n").replace('\n', "\r\n").into_bytes();
        data.push(0);
        let size = u32::try_from(data.len()).map_err(|_| VncError::InvalidImageData)?;
        z.write_all(&size.to_be_bytes())?;
        z.write_all(&data)?;
    }
    let mut out = flags.to_be_bytes().to_vec();
    out.extend(z.finish()?);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classic_text_is_latin1_with_utf8_recognised() {
        assert_eq!(decode_classic(b"a\xf1o caf\xe9"), "año café");
        assert_eq!(decode_classic("año".as_bytes()), "año");
        assert_eq!(encode_classic("año café €"), b"a\xf1o caf\xe9 ?");
    }

    #[test]
    fn provide_round_trip_uses_crlf_and_nul() {
        let msg = provide(Some("año\ncafé")).unwrap();
        assert_eq!(word(&msg, 0), Some(PROVIDE | FORMAT_TEXT));
        let mut raw = Vec::new();
        flate2::read::ZlibDecoder::new(&msg[4..])
            .read_to_end(&mut raw)
            .unwrap();
        assert_eq!(&raw[4..], "año\r\ncafé\0".as_bytes());
        assert_eq!(parse(&msg, 64), Message::Provide(Some("año\ncafé".into())));
        // Over the limit: dropped, not truncated.
        assert_eq!(parse(&msg, 3), Message::Provide(None));
        assert_eq!(parse(&provide(None).unwrap(), 64), Message::Provide(None));
    }

    #[test]
    fn caps_and_actions() {
        let c = caps(1024);
        assert_eq!(
            parse(&c, 64),
            Message::Caps {
                actions: CAPS | REQUEST | PEEK | NOTIFY | PROVIDE,
                formats: FORMAT_TEXT,
                text_max: 1024
            }
        );
        // Caps without FORMAT_TEXT keeps formats = 0 and text_max = 0.
        let no_text = (CAPS | REQUEST | NOTIFY | PROVIDE).to_be_bytes();
        assert_eq!(
            parse(&no_text, 64),
            Message::Caps {
                actions: CAPS | REQUEST | NOTIFY | PROVIDE,
                formats: 0,
                text_max: 0,
            }
        );
        assert_eq!(parse(&request_text(), 64), Message::Request(FORMAT_TEXT));
        assert_eq!(parse(&notify(true), 64), Message::Notify(FORMAT_TEXT));
        assert_eq!(parse(&notify(false), 64), Message::Notify(0));
        assert_eq!(parse(&[0, 0], 64), Message::Unknown);
    }

    #[test]
    fn encoded_text_len_matches_provide_payload() {
        for sample in ["", "abc", "\n", "\r\n", "\r\r\n", "a\nb\r\nc\n", "año\ncafé\n"] {
            let msg = provide(Some(sample)).unwrap();
            let mut raw = Vec::new();
            flate2::read::ZlibDecoder::new(&msg[4..])
                .read_to_end(&mut raw)
                .unwrap();
            let wire_len = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
            assert_eq!(encoded_text_len(sample), wire_len, "for {sample:?}");
            assert_eq!(encoded_text_len(sample), raw.len() - 4, "for {sample:?}");
        }
    }
}
