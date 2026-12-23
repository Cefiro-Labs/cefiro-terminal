//! OSC 7501 program records, tab badges and notification routing.
use gpui::{App, EntityId};
use std::collections::VecDeque;
use std::ffi::{CString, c_char};
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Idle,
    Working,
    Done,
    Blocked(i32),
    Error,
    Clear,
}

#[derive(Debug)]
pub struct Report {
    pub state: State,
    pub progress: Option<u8>,
    pub id: String,
    pub app: String,
    pub title: String,
    pub message: String,
}

#[derive(Default)]
pub struct Records {
    entries: VecDeque<Report>,
    last_notification: Option<std::time::Instant>,
}

pub struct Badge {
    pub priority: u8,
    pub mark: String,
    pub color: usize,
    pub detail: String,
}

fn clean(s: &str) -> String {
    s.chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(*c, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
        })
        .take(160)
        .collect()
}

impl Records {
    pub fn update(&mut self, r: Report) -> bool {
        if r.state == State::Clear {
            self.entries.retain(|p| {
                !r.id.is_empty() && p.id != r.id && !p.id.strip_prefix(&r.id).is_some_and(|s| s.starts_with('/'))
            });
            return false;
        }
        let old = self
            .entries
            .iter()
            .position(|p| p.id == r.id)
            .and_then(|i| self.entries.remove(i));
        let notify =
            matches!(r.state, State::Blocked(_) | State::Error | State::Done) && old.is_none_or(|p| p.state != r.state);
        if self.entries.len() == 128 {
            self.entries.pop_front();
        }
        self.entries.push_back(r);
        notify
    }

    pub fn finish(&mut self, focused: bool) -> bool {
        let n = self.entries.len();
        self.entries
            .retain(|r| !focused && matches!(r.state, State::Done | State::Error));
        self.entries.len() != n
    }

    pub fn seen(&mut self) -> bool {
        let n = self.entries.len();
        self.entries.retain(|r| !matches!(r.state, State::Done | State::Error));
        self.entries.len() != n
    }

    pub fn badge(&self) -> Option<Badge> {
        let r = self.entries.iter().max_by_key(|r| match r.state {
            State::Blocked(_) => 4,
            State::Error => 3,
            State::Working => 2,
            State::Done => 1,
            _ => 0,
        })?;
        self.describe(r)
    }

    fn describe(&self, r: &Report) -> Option<Badge> {
        let (priority, color, mark, label) = match r.state {
            State::Blocked(kind) => (
                4,
                3,
                "?",
                match kind {
                    1 => tr!("Permission required"),
                    2 => tr!("Question"),
                    3 => tr!("Authentication required"),
                    _ => tr!("Waiting for input"),
                },
            ),
            State::Error => (3, 1, "!", tr!("Program failed")),
            State::Working => (2, 6, "…", tr!("Working")),
            State::Done => (1, 2, "✓", tr!("Done")),
            _ => return None,
        };
        let mut app = &r.app;
        let mut id = r.id.as_str();
        while app.is_empty() && !id.is_empty() {
            id = id.rsplit_once('/').map_or("", |(parent, _)| parent);
            if let Some(parent) = self.entries.iter().find(|p| p.id == id) {
                app = &parent.app;
            }
        }
        let detail = [label, app.as_str(), &r.title, &r.message]
            .into_iter()
            .filter(|s| !s.is_empty())
            .map(clean)
            .collect::<Vec<_>>()
            .join(" · ");
        let mark = match (r.state, r.progress) {
            (State::Working, Some(n)) => crate::units::percent(n),
            _ => mark.to_owned(),
        };
        Some(Badge {
            priority,
            mark,
            color,
            detail,
        })
    }
}

static CLICKS: OnceLock<flume::Sender<u64>> = OnceLock::new();
unsafe extern "C" {
    fn cefiro_notifications_install(callback: extern "C" fn(u64)) -> bool;
    fn cefiro_notify(pane: u64, title: *const c_char, body: *const c_char);
}

extern "C" fn clicked(pane: u64) {
    if let Some(tx) = CLICKS.get() {
        let _ = tx.try_send(pane);
    }
}

pub fn install(cx: &mut App) {
    // UNUserNotificationCenter requires a real .app bundle.
    if !unsafe { cefiro_notifications_install(clicked) } {
        return;
    }
    let (tx, rx) = flume::bounded(16);
    if CLICKS.set(tx).is_err() {
        return;
    }
    cx.spawn(async move |cx| {
        while let Ok(pane) = rx.recv_async().await {
            if cx
                .update(|cx| {
                    for handle in cx
                        .windows()
                        .into_iter()
                        .filter_map(|w| w.downcast::<crate::workspace::Workspace>())
                    {
                        if handle
                            .update(cx, |ws, window, cx| ws.reveal_program(pane, window, cx))
                            .unwrap_or(false)
                        {
                            break;
                        }
                    }
                })
                .is_err()
            {
                break;
            }
        }
    })
    .detach();
}

impl Records {
    pub fn notify(&mut self, id: EntityId, origin: &str) {
        // A burst from one pane must never suppress another pane's request.
        if self.last_notification.is_some_and(|t| t.elapsed().as_millis() < 500) {
            return;
        }
        let Some(b) = self.entries.back().and_then(|r| self.describe(r)) else {
            return;
        };
        self.last_notification = Some(std::time::Instant::now());
        let title = format!("Cefiro Terminal · {}", clean(origin));
        if CLICKS.get().is_none() {
            crate::term_options::desktop_notify(&title, &b.detail);
            return;
        }
        if let (Ok(title), Ok(body)) = (CString::new(title), CString::new(b.detail)) {
            // SAFETY: the delegate copies both strings before returning.
            unsafe { cefiro_notify(id.as_u64(), title.as_ptr(), body.as_ptr()) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn report(id: &str, state: State) -> Report {
        Report {
            id: id.into(),
            state,
            progress: None,
            app: String::new(),
            title: String::new(),
            message: String::new(),
        }
    }
    #[test]
    fn nested_records_and_attention() {
        let mut r = Records::default();
        let mut root = report("", State::Working);
        root.app = "deploy".into();
        r.update(root);
        assert!(r.update(report("a/child", State::Blocked(2))));
        assert!(!r.update(report("a/child", State::Blocked(2))));
        r.update(report("ab", State::Done));
        assert!(r.badge().unwrap().detail.contains("deploy"));
        r.update(report("a", State::Clear));
        assert_eq!(r.entries.len(), 2);
        r.finish(false);
        assert_eq!(r.badge().unwrap().mark, "✓");
        assert!(r.seen());
        assert_eq!(clean("run\u{202e}\n!"), "run!");
        for i in 0..300 {
            r.update(report(&i.to_string(), State::Working));
        }
        assert_eq!(r.entries.len(), 128);
        r.update(report("", State::Clear));
        assert!(r.badge().is_none());
    }
}
