//! Character-indexed selection, composition and undo shared by both text controls.
//! Only the macOS input boundary uses UTF-16 offsets.
use std::ops::Range;
type Snapshot = (String, usize, Option<usize>);
#[derive(Default)]
pub struct Buffer {
    pub text: String,
    pub cursor: usize,
    pub anchor: Option<usize>,
    pub typing: bool,
    pub marked: Option<String>,
    undo: Vec<Snapshot>,
    redo: Vec<Snapshot>,
}
pub fn byte_at(s: &str, char_idx: usize) -> usize {
    s.char_indices().nth(char_idx).map_or(s.len(), |(b, _)| b)
}

pub fn utf16_to_char(s: &str, u16_idx: usize) -> usize {
    let mut acc = 0;
    for (i, c) in s.chars().enumerate() {
        if acc >= u16_idx {
            return i;
        }
        acc += c.len_utf16();
    }
    s.chars().count()
}

pub fn char_to_utf16(s: &str, char_idx: usize) -> usize {
    s.chars().take(char_idx).map(char::len_utf16).sum()
}

impl Buffer {
    /// Selected chars, if any.
    pub fn selection(&self) -> Option<Range<usize>> {
        let a = self.anchor?;
        (a != self.cursor).then(|| a.min(self.cursor)..a.max(self.cursor))
    }

    /// Move the cursor; with `extend` the selection grows from where it was.
    pub fn move_to(&mut self, pos: usize, extend: bool) {
        if !extend {
            self.anchor = None;
        } else if self.anchor.is_none() {
            self.anchor = Some(self.cursor);
        }
        self.cursor = pos.min(self.len());
        self.typing = false;
    }

    pub fn snapshot(&self) -> Snapshot {
        (self.text.clone(), self.cursor, self.anchor)
    }
    pub fn record(&mut self, before: Snapshot, typing: bool) -> bool {
        if self.text == before.0 {
            return false;
        }
        if !typing || !self.typing || before.2.is_some() {
            self.undo.push(before);
            if self.undo.len() > 200 {
                self.undo.remove(0);
            }
        }
        self.redo.clear();
        self.typing = typing;
        true
    }
    fn restore(&mut self, s: Snapshot) -> Snapshot {
        self.marked = None;
        self.typing = false;
        let old = (std::mem::replace(&mut self.text, s.0), self.cursor, self.anchor);
        (self.cursor, self.anchor) = (s.1, s.2);
        old
    }
    pub fn undo(&mut self) -> bool {
        let Some(s) = self.undo.pop() else {
            return false;
        };
        let previous = self.restore(s);
        self.redo.push(previous);
        true
    }
    pub fn redo(&mut self) -> bool {
        let Some(s) = self.redo.pop() else {
            return false;
        };
        let previous = self.restore(s);
        self.undo.push(previous);
        true
    }
    pub fn select_replacement(&mut self, range: Option<Range<usize>>, composing: bool) {
        if let Some(r) = range.filter(|r| !composing && r.start < r.end) {
            let a = utf16_to_char(&self.text, r.start);
            let b = utf16_to_char(&self.text, r.end);
            self.anchor = None;
            self.remove_chars(a..b);
        }
    }
    /// The word around a char index (double click).
    pub fn word_at(&self, idx: usize) -> Range<usize> {
        let chars: Vec<char> = self.text.chars().collect();
        let idx = idx.min(chars.len());
        let (mut a, mut b) = (idx, idx);
        while a > 0 && chars[a - 1].is_alphanumeric() {
            a -= 1;
        }
        while b < chars.len() && chars[b].is_alphanumeric() {
            b += 1;
        }
        a..b
    }

    pub fn len(&self) -> usize {
        self.text.chars().count()
    }

    pub fn delete_selection(&mut self) -> bool {
        let sel = self.selection();
        self.anchor = None;
        match sel {
            Some(r) => {
                self.remove_chars(r);
                true
            }
            None => false,
        }
    }

    pub fn remove_chars(&mut self, range: Range<usize>) {
        let (a, b) = (byte_at(&self.text, range.start), byte_at(&self.text, range.end));
        self.text.replace_range(a..b, "");
        self.cursor = range.start;
    }

    /// Start of the word before the cursor (Option+Backspace / Option+Left).
    pub fn word_left(&self) -> usize {
        let chars: Vec<char> = self.text.chars().collect();
        let mut i = self.cursor;
        while i > 0 && !chars[i - 1].is_alphanumeric() {
            i -= 1;
        }
        while i > 0 && chars[i - 1].is_alphanumeric() {
            i -= 1;
        }
        i
    }

    pub fn word_right(&self) -> usize {
        let chars: Vec<char> = self.text.chars().collect();
        let mut i = self.cursor;
        while i < chars.len() && !chars[i].is_alphanumeric() {
            i += 1;
        }
        while i < chars.len() && chars[i].is_alphanumeric() {
            i += 1;
        }
        i
    }

    pub fn selected_utf16(&self) -> Option<gpui::UTF16Selection> {
        let (range, reversed) = match self.selection() {
            Some(sel) => (
                char_to_utf16(&self.text, sel.start)..char_to_utf16(&self.text, sel.end),
                self.cursor == sel.start,
            ),
            None => {
                let c = char_to_utf16(&self.text, self.cursor);
                (c..c, false)
            }
        };
        Some(gpui::UTF16Selection { range, reversed })
    }

    pub fn marked_utf16(&self) -> Option<Range<usize>> {
        let m = self.marked.as_ref()?;
        let c = char_to_utf16(&self.text, self.cursor);
        Some(c..c + m.encode_utf16().count())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn undo_restores_selection_and_cancels_composition() {
        let mut b = Buffer {
            text: "a😀é".into(),
            cursor: 2,
            anchor: Some(1),
            ..Default::default()
        };
        assert_eq!(b.selected_utf16().unwrap().range, 1..3);
        let before = b.snapshot();
        b.delete_selection();
        assert!(b.record(before, false));
        assert_eq!(b.text, "aé");
        b.marked = Some("候".into());
        assert!(b.undo());
        assert_eq!(b.selection(), Some(1..2));
        assert!(b.marked.is_none());
        assert_eq!(utf16_to_char(&b.text, 5), 4);
        assert!(b.redo());
        assert_eq!(b.text, "aé");
    }
}
