//! macOS Secure Keyboard Input (`EnableSecureEventInput` / `DisableSecureEventInput`).
//!
//! Automatically enabled while the focused terminal pane of an active window is
//! at a password prompt (local PTY `ICANON && !ECHO`, Cefiro Terminal SSH/VNC/RDP/VPN
//! secret prompt, or `libghostty-vt`'s `password_input` cursor flag), or while a
//! masked text field of a dialog (`text_input.rs`) has the focus in the active
//! window; always released on blur, window deactivation, prompt completion, or
//! when the pane or field goes away. Each holder is an owner: the system call is
//! made once when the first claims it and once when the last lets go.

use std::collections::HashSet;
use std::sync::{LazyLock, Mutex};

#[cfg(target_os = "macos")]
#[link(name = "Carbon", kind = "framework")]
unsafe extern "C" {
    fn EnableSecureEventInput() -> i32;
    fn DisableSecureEventInput() -> i32;
}

#[derive(Default)]
struct State {
    owners: HashSet<u64>,
    enabled: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Transition {
    None,
    Enable,
    Disable,
}

impl State {
    fn update(&mut self, owner: u64, active: bool) -> Transition {
        if active {
            self.owners.insert(owner);
        } else {
            self.owners.remove(&owner);
        }
        let want = !self.owners.is_empty();
        if want == self.enabled {
            Transition::None
        } else if want {
            Transition::Enable
        } else {
            Transition::Disable
        }
    }
}

static STATE: LazyLock<Mutex<State>> = LazyLock::new(|| Mutex::new(State::default()));

/// Register or clear whether `owner` currently holds focus on a password prompt.
/// Guarantees 1:1 balanced Carbon `EnableSecureEventInput` / `DisableSecureEventInput` calls.
pub fn set_active(owner: u64, active: bool) {
    let mut guard = STATE.lock().unwrap_or_else(|e| e.into_inner());
    match guard.update(owner, active) {
        Transition::None => {}
        Transition::Enable => {
            #[cfg(target_os = "macos")]
            {
                if unsafe { EnableSecureEventInput() } == 0 {
                    guard.enabled = true;
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                guard.enabled = true;
            }
        }
        Transition::Disable => {
            #[cfg(target_os = "macos")]
            {
                if unsafe { DisableSecureEventInput() } == 0 {
                    guard.enabled = false;
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                guard.enabled = false;
            }
        }
    }
}

/// Release any secure input claim held by `owner` (called on pane drop).
pub fn release(owner: u64) {
    set_active(owner, false);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balanced_transitions_across_multiple_owners() {
        let mut s = State::default();
        assert_eq!(s.update(1, false), Transition::None);
        assert_eq!(s.update(1, true), Transition::Enable);
        s.enabled = true;
        // Repeated true or second owner does not double-enable.
        assert_eq!(s.update(1, true), Transition::None);
        assert_eq!(s.update(2, true), Transition::None);
        // Releasing one owner keeps it enabled while the other holds it.
        assert_eq!(s.update(1, false), Transition::None);
        // Releasing the last owner disables it exactly once.
        assert_eq!(s.update(2, false), Transition::Disable);
        s.enabled = false;
        assert_eq!(s.update(2, false), Transition::None);
    }

    /// Moving the focus between two password fields, in whichever order
    /// gpui reports blur and focus, then deactivating the window.
    #[test]
    fn field_changes_and_deactivation_stay_balanced() {
        for blur_first in [true, false] {
            let mut s = State::default();
            let mut calls = 0;
            let mut apply = |s: &mut State, owner, on| match s.update(owner, on) {
                Transition::Enable => {
                    s.enabled = true;
                    calls += 1;
                }
                Transition::Disable => {
                    s.enabled = false;
                    calls += 1;
                }
                Transition::None => {}
            };
            apply(&mut s, 10, true);
            if blur_first {
                apply(&mut s, 10, false);
                apply(&mut s, 11, true);
            } else {
                apply(&mut s, 11, true);
                apply(&mut s, 10, false);
            }
            assert!(s.enabled);
            // Window deactivated; then the dialog closes (drop releases again).
            apply(&mut s, 11, false);
            apply(&mut s, 11, false);
            assert!(!s.enabled);
            assert_eq!(calls, if blur_first { 4 } else { 2 }, "every enable has its disable");
        }
    }
}
