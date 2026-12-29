//! Paced paste for VNC and SPICE. Plan the entire text before pressing
//! anything so an unsupported character can't silently change a command.

use std::collections::VecDeque;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::Instant;

use super::keyboard::{TextStroke, text_strokes};
use super::{Input, Remote};
use crate::session::SessionEvent;

#[derive(Default)]
pub struct Typing {
    left: VecDeque<(char, Vec<TextStroke>)>,
    pub next: Option<Instant>,
}

impl Typing {
    /// A fixed layout and OS for this paste, or None for ordinary VNC keysyms.
    pub fn start(&mut self, text: &str, physical: Option<(u32, bool)>, remote: &Remote) -> bool {
        let text = text.replace("\r\n", "\n").replace('\r', "\n");
        let mut left = VecDeque::new();
        for c in text.chars().take(10_000) {
            let strokes = if let Some((layout, windows)) = physical {
                let keys = text_strokes(c, layout, windows);
                // Manual typing approximates a non-breaking space with Space.
                // That substitution could split an argument when pasting.
                if keys.is_empty() || c == '\u{a0}' {
                    let _ = remote.wake.send(SessionEvent::PasteUnrepresentable);
                    return false;
                }
                keys
            } else {
                Vec::new()
            };
            left.push_back((c, strokes));
        }
        if left.is_empty() {
            return false;
        }
        self.left = left;
        self.next = Some(Instant::now() + Duration::from_millis(15));
        remote.typing_paste.store(true, Ordering::Release);
        remote.wake_view();
        true
    }

    pub fn stop(&mut self, remote: &Remote) {
        self.left.clear();
        if self.next.take().is_some() {
            remote.typing_paste.store(false, Ordering::Release);
            remote.wake_view();
        }
    }

    /// Only while the timer is armed.
    pub fn current(&self) -> (char, &[TextStroke]) {
        let (c, strokes) = self.left.front().unwrap();
        (*c, strokes)
    }

    pub fn advance(&mut self, remote: &Remote) {
        let (c, _) = self.left.pop_front().unwrap();
        if self.left.is_empty() {
            self.stop(remote);
        } else {
            let gap = if c == '\n' { 25 } else { 10 };
            self.next = Some(Instant::now() + Duration::from_millis(gap));
        }
    }
}

/// Resolves at `at`; only for a branch that is off without one.
pub async fn until(at: Option<Instant>) {
    if let Some(at) = at {
        tokio::time::sleep_until(at).await;
    }
}

/// The next thing the user does, first what waited for the text being typed;
/// `None` once the pane is gone.
pub async fn next_input(waiting: &mut VecDeque<Input>, typing: bool, input: &flume::Receiver<Input>) -> Option<Input> {
    if !typing && let Some(i) = waiting.pop_front() {
        return Some(i);
    }
    input.recv_async().await.ok()
}

/// Whether `i` has to wait for the text being typed: a Return would cut it
/// short, and Control turn its letters into shortcuts. What is let go only
/// waits for its own press.
pub fn goes_after_text(i: &Input, waiting: &VecDeque<Input>) -> bool {
    match i {
        Input::Key { key, down: true, .. } => key != "escape",
        Input::Modifier { down: true, .. } | Input::Text(_) | Input::TypeText(_) => true,
        Input::Key { key, down: false, .. } => waiting
            .iter()
            .any(|w| matches!(w, Input::Key { key: k, down: true, .. } if k == key)),
        Input::Modifier { which, down: false } => waiting
            .iter()
            .any(|w| matches!(w, Input::Modifier { which: m, down: true } if m == which)),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::Mod;
    use crate::ssh::runtime;

    #[test]
    fn vm_paste_rejects_the_whole_text_if_a_character_is_missing() {
        let (tx, rx) = flume::unbounded();
        let (remote, _input) = Remote::new(tx);
        let mut typing = Typing::default();
        for text in ["ok\nrm 😀", "one\u{a0}two", "ñ"] {
            assert!(!typing.start(text, Some((0x0409, false)), &remote));
            assert!(matches!(rx.try_recv(), Ok(SessionEvent::PasteUnrepresentable)));
            assert!(typing.left.is_empty() && typing.next.is_none());
            assert!(!remote.typing_paste.load(Ordering::Acquire));
        }
        assert!(typing.start("ñá|\r\n", Some((0x040a, false)), &remote));
        assert_eq!(typing.left.len(), 4);
        assert_eq!(typing.left[1].1.len(), 2);
        assert!(typing.left[2].1[0].altgr);
        typing.stop(&remote);
        assert!(typing.start("😀", None, &remote));
        assert_eq!(typing.current(), ('😀', &[][..]));
    }

    #[test]
    fn keys_wait_for_the_text_being_typed() {
        let key = |key: &str, down| Input::Key {
            key: key.into(),
            code: None,
            down,
        };
        let mut waiting = VecDeque::new();
        // Held since before, and let go now; Esc stops the text.
        assert!(!goes_after_text(&key("v", false), &waiting));
        assert!(!goes_after_text(&key("escape", true), &waiting));
        assert!(!goes_after_text(&Input::CancelType, &waiting));
        for i in [key("enter", true), key("enter", false), Input::Text("a".into())] {
            assert!(goes_after_text(&i, &waiting));
            waiting.push_back(i);
        }
        let control = |down| Input::Modifier {
            which: Mod::Control,
            down,
        };
        assert!(!goes_after_text(&control(false), &waiting));
        assert!(goes_after_text(&control(true), &waiting));

        runtime().block_on(async {
            let (tx, rx) = flume::unbounded();
            tx.send(Input::CancelType).unwrap();
            // While it types, only what is new; then, in their order.
            let next = next_input(&mut waiting, true, &rx).await;
            assert!(matches!(next, Some(Input::CancelType)));
            let next = next_input(&mut waiting, false, &rx).await;
            assert!(matches!(next, Some(Input::Key { down: true, .. })));
            waiting.clear();
            drop(tx);
            assert!(next_input(&mut waiting, false, &rx).await.is_none());
        });
    }
}
