//! The guest's SPICE agent (`spice-vdagent`), when it is installed there:
//! the clipboard both ways and the size of the desktop.
//!
//! Neither side sends its clipboard on its own: it says it has something new
//! (a grab) and the text goes when the other asks. The agent's messages
//! travel in pieces inside those of the main channel, and each piece takes a
//! token of the ones the server hands out.

use std::collections::VecDeque;

use anyhow::Result;

use super::link::{Fields, Outgoing};

/// Longest clipboard text, either way.
pub const MAX_TEXT: usize = 1024 * 1024;
/// Size of a piece.
const PIECE: usize = 2048;
/// Pieces waiting for tokens: several of the longest texts. An agent that
/// goes on asking without taking them gets no more.
const MAX_QUEUED: usize = 16 * 1024 * 1024 / PIECE;
const PROTOCOL: u32 = 1;

/// Messages of the main channel that carry the agent's.
const MAIN_START: u16 = 106;
const MAIN_DATA: u16 = 107;

mod msg {
    pub const MONITORS: u32 = 2;
    pub const CLIPBOARD: u32 = 4;
    pub const CAPS: u32 = 6;
    pub const GRAB: u32 = 7;
    pub const REQUEST: u32 = 8;
    pub const RELEASE: u32 = 9;
}

mod cap {
    pub const MONITORS: u32 = 1 << 1;
    pub const REPLY: u32 = 1 << 2;
    pub const CLIPBOARD: u32 = 1 << 5;
    pub const SELECTION: u32 = 1 << 6;
    pub const CRLF: u32 = 1 << 9;
}

const TEXT: u32 = 1;

/// What the agent did that matters outside.
#[derive(Debug, PartialEq)]
pub enum Event {
    /// Something with text was copied there: [`Agent::ask_text`] brings it.
    Copied,
    /// Something was copied there without text.
    CopiedOther,
    /// The text asked for.
    Text(String),
    /// It wants the Mac's text: [`Agent::give_text`] sends it.
    WantsText,
}

pub struct Agent {
    out: Outgoing,
    /// What it can do, once it has said so.
    caps: Option<u32>,
    /// It is the one of Windows: known from then on, also without it.
    pub windows: bool,
    connected: bool,
    tokens: u32,
    queue: VecDeque<Vec<u8>>,
    /// The message arriving, and what is left of one too long to keep.
    incoming: Vec<u8>,
    skip: usize,
}

impl Agent {
    pub fn new(out: Outgoing) -> Self {
        Self {
            out,
            caps: None,
            windows: false,
            connected: false,
            tokens: 0,
            queue: VecDeque::new(),
            incoming: Vec::new(),
            skip: 0,
        }
    }

    pub fn connect(&mut self, tokens: u32) {
        self.disconnect();
        self.connected = true;
        self.tokens = tokens;
        // As many pieces as it likes.
        self.out.send(MAIN_START, &u32::MAX.to_le_bytes());
        let caps = cap::MONITORS | cap::REPLY | cap::CLIPBOARD | cap::SELECTION;
        self.send(msg::CAPS, &[1u32.to_le_bytes(), caps.to_le_bytes()].concat());
    }

    pub fn disconnect(&mut self) {
        self.connected = false;
        self.caps = None;
        self.tokens = 0;
        self.queue.clear();
        self.incoming.clear();
        self.skip = 0;
    }

    fn can(&self, what: u32) -> bool {
        self.caps.is_some_and(|c| c & what == what)
    }

    pub fn has_clipboard(&self) -> bool {
        self.can(cap::CLIPBOARD)
    }

    pub fn add_tokens(&mut self, n: u32) {
        self.tokens = self.tokens.saturating_add(n);
        self.drain();
    }

    fn drain(&mut self) {
        while self.tokens > 0
            && let Some(piece) = self.queue.pop_front()
        {
            self.tokens -= 1;
            self.out.send(MAIN_DATA, &piece);
        }
    }

    fn send(&mut self, kind: u32, body: &[u8]) {
        if !self.connected || self.queue.len() > MAX_QUEUED {
            return;
        }
        let mut m = Vec::with_capacity(20 + body.len());
        for n in [PROTOCOL, kind, 0, 0, body.len() as u32] {
            m.extend_from_slice(&n.to_le_bytes());
        }
        m.extend_from_slice(body);
        self.queue.extend(m.chunks(PIECE).map(<[u8]>::to_vec));
        self.drain();
    }

    /// A clipboard message: agents that know several say which one.
    fn send_clipboard(&mut self, kind: u32, body: &[&[u8]]) {
        if !self.has_clipboard() {
            return;
        }
        let which: &[u8] = if self.can(cap::SELECTION) { &[0; 4] } else { &[] };
        let mut m = which.to_vec();
        m.extend(body.concat());
        self.send(kind, &m);
    }

    /// Say that the Mac has new text for its clipboard.
    pub fn offer_text(&mut self) {
        self.send_clipboard(msg::GRAB, &[&TEXT.to_le_bytes()]);
    }

    /// Take back what [`Agent::offer_text`] said: the Mac has nothing for the
    /// guest's clipboard any more, and it stops offering the text it had.
    pub fn withdraw_text(&mut self) {
        self.send_clipboard(msg::RELEASE, &[]);
    }

    pub fn ask_text(&mut self) {
        self.send_clipboard(msg::REQUEST, &[&TEXT.to_le_bytes()]);
    }

    /// Answer to [`Event::WantsText`]; `None`: nothing for it.
    pub fn give_text(&mut self, text: Option<&str>) {
        if self.queue.len() > MAX_QUEUED {
            return;
        }
        let text = text.filter(|t| t.len() <= MAX_TEXT);
        let kind = if text.is_some() { TEXT } else { 0 };
        let text = text.unwrap_or_default().replace("\r\n", "\n");
        let text = if self.can(cap::CRLF) {
            text.replace('\n', "\r\n")
        } else {
            text
        };
        self.send_clipboard(msg::CLIPBOARD, &[&kind.to_le_bytes(), text.as_bytes()]);
    }

    /// Ask for a desktop of `w`×`h`. `false` if the agent can't.
    pub fn resize(&mut self, w: u32, h: u32) -> bool {
        if !self.can(cap::MONITORS) {
            return false;
        }
        // One monitor, no flags; its height, width, depth and place.
        let fields = [1, 0, h, w, 32, 0, 0u32];
        self.send(msg::MONITORS, &fields.map(u32::to_le_bytes).concat());
        true
    }

    /// Take a piece of the agent's messages.
    pub fn receive(&mut self, mut piece: &[u8]) -> Result<Vec<Event>> {
        let mut events = Vec::new();
        loop {
            let n = self.skip.min(piece.len());
            self.skip -= n;
            piece = &piece[n..];
            if piece.is_empty() {
                break;
            }
            let wanted = if self.incoming.len() < 20 {
                20
            } else {
                20 + Fields::new(&self.incoming[16..]).u32()? as usize
            };
            // Twice, for texts with other line endings.
            if wanted > 2 * MAX_TEXT + 64 {
                self.skip = wanted - self.incoming.len();
                self.incoming.clear();
                continue;
            }
            let n = (wanted - self.incoming.len()).min(piece.len());
            self.incoming.extend_from_slice(&piece[..n]);
            piece = &piece[n..];
            if self.incoming.len() >= 20 {
                let mut f = Fields::new(&self.incoming);
                let (_, kind, _, size) = (f.u32()?, f.u32()?, f.u64()?, f.u32()? as usize);
                if self.incoming.len() == 20 + size {
                    let m = std::mem::take(&mut self.incoming);
                    events.extend(self.message(kind, &m[20..])?);
                }
            }
        }
        Ok(events)
    }

    fn message(&mut self, kind: u32, body: &[u8]) -> Result<Option<Event>> {
        let mut f = Fields::new(body);
        if kind == msg::CAPS {
            let _asks = f.u32()?;
            self.caps = Some(f.u32()?);
            self.windows = self.can(cap::CRLF);
            return Ok(None);
        }
        if !matches!(kind, msg::GRAB | msg::REQUEST | msg::CLIPBOARD | msg::RELEASE) {
            return Ok(None);
        }
        // Only the clipboard: the text selected in X is another one.
        if self.can(cap::SELECTION) && f.take(4)?[0] != 0 {
            return Ok(None);
        }
        Ok(match kind {
            msg::GRAB => {
                let kinds = f.rest().as_chunks::<4>().0;
                Some(if kinds.contains(&TEXT.to_le_bytes()) {
                    Event::Copied
                } else {
                    Event::CopiedOther
                })
            }
            msg::REQUEST => Some(if f.u32()? == TEXT {
                Event::WantsText
            } else {
                self.give_text(None);
                return Ok(None);
            }),
            msg::CLIPBOARD if f.u32()? == TEXT => {
                let text = String::from_utf8_lossy(f.rest());
                let text = text.trim_end_matches('\0').replace("\r\n", "\n");
                (!text.is_empty() && text.len() <= MAX_TEXT).then_some(Event::Text(text))
            }
            _ => None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn message(kind: u32, body: &[u8]) -> Vec<u8> {
        let mut m: Vec<u8> = [1, kind, 0, 0, body.len() as u32].map(u32::to_le_bytes).concat();
        m.extend_from_slice(body);
        m
    }

    fn agent(caps: u32) -> (Agent, flume::Receiver<Vec<u8>>) {
        let (out, rx) = Outgoing::for_tests();
        let mut a = Agent::new(out);
        a.connect(3);
        let body = [0u32.to_le_bytes(), caps.to_le_bytes()].concat();
        assert_eq!(a.receive(&message(msg::CAPS, &body)).unwrap(), []);
        assert_eq!(rx.drain().count(), 2);
        (a, rx)
    }

    #[test]
    fn clipboard_both_ways() {
        let (mut a, rx) = agent(cap::CLIPBOARD | cap::SELECTION | cap::CRLF);
        a.offer_text();
        let sent = rx.recv().unwrap();
        assert_eq!(sent[6..], message(msg::GRAB, &[0, 0, 0, 0, 1, 0, 0, 0]));

        // In pieces cut anywhere, two messages together.
        let mut m = message(msg::REQUEST, &[0, 0, 0, 0, 1, 0, 0, 0]);
        m.extend(message(msg::GRAB, &[0, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0]));
        let mut events = Vec::new();
        for piece in m.chunks(7) {
            events.extend(a.receive(piece).unwrap());
        }
        assert_eq!(events, [Event::WantsText, Event::Copied]);
        a.give_text(Some("a\nñ"));
        let sent = rx.recv().unwrap();
        assert_eq!(
            sent[6..],
            message(msg::CLIPBOARD, "\0\0\0\0\x01\0\0\0a\r\nñ".as_bytes())
        );

        let m = message(msg::CLIPBOARD, "\0\0\0\0\x01\0\0\0hola\r\n¿qué?".as_bytes());
        assert_eq!(a.receive(&m).unwrap(), [Event::Text("hola\n¿qué?".into())]);
        // The selection of X, not the clipboard.
        let m = message(msg::GRAB, &[1, 0, 0, 0, 1, 0, 0, 0]);
        assert_eq!(a.receive(&m).unwrap(), []);

        a.add_tokens(1);
        a.withdraw_text();
        assert_eq!(rx.try_recv().unwrap()[6..], message(msg::RELEASE, &[0, 0, 0, 0]));
    }

    /// Only as many pieces as tokens; the rest wait for more.
    #[test]
    fn pieces_wait_for_tokens() {
        let (mut a, rx) = agent(cap::CLIPBOARD);
        a.give_text(Some(&"x".repeat(5 * PIECE)));
        assert_eq!(rx.drain().count(), 2);
        a.add_tokens(1);
        assert_eq!(rx.drain().count(), 1);
        a.add_tokens(100);
        assert_eq!(rx.drain().count(), 3);
        assert_eq!(a.tokens, 97);
    }

    /// Too long to keep: skipped whole, and what follows still counts.
    #[test]
    fn long_messages_are_skipped() {
        let (mut a, _rx) = agent(cap::CLIPBOARD);
        let huge = message(msg::CLIPBOARD, &vec![b'x'; 3 * MAX_TEXT]);
        let mut events = Vec::new();
        for piece in huge.chunks(PIECE) {
            events.extend(a.receive(piece).unwrap());
        }
        assert_eq!(events, []);
        assert!(a.incoming.len() < 20);
        let m = message(msg::GRAB, &[1, 0, 0, 0]);
        assert_eq!(a.receive(&m).unwrap(), [Event::Copied]);
        assert!(a.receive(&message(msg::CAPS, &[1])).is_err());
    }

    #[test]
    fn an_agent_without_a_clipboard_gets_none_of_it() {
        let (mut a, rx) = agent(cap::MONITORS);
        a.offer_text();
        a.give_text(Some("x"));
        assert!(rx.is_empty());
        assert!(a.resize(800, 600));
        assert_eq!(rx.drain().count(), 1);
    }
}
