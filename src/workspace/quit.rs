//! Quitting: the question when something would be interrupted, and the full
//! save of the session, whichever way it is asked for. ⌘Q, the menu and the
//! Software update sheet call [`quit`]; the Dock, logging out, restarting and
//! shutting down go straight to macOS's `terminate:`, which gpui lets through
//! without asking: [`hook_terminate`] adds the missing
//! `applicationShouldTerminate:` to its delegate. macOS then waits for the
//! answer, so a logout goes on by itself once it is given.
//!
//! While an update is being installed ([`restart_to_update`]) none of them
//! quits: ⌘Q does nothing, an answer to the question counts as no and macOS is
//! told no. The restart ends the app by itself, or says why it couldn't.
use super::*;
use std::ffi::{CStr, c_char, c_void};

/// What `applicationShouldTerminate:` answers (`NSApplicationTerminateReply`).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(usize)]
enum Reply {
    Cancel = 0,
    Now = 1,
    /// macOS waits for `replyToApplicationShouldTerminate:`.
    Later = 2,
}

/// How far quitting has got.
#[derive(Default)]
struct Flow {
    /// The question is on screen, or the session is being saved.
    asking: bool,
    /// macOS waits for the answer.
    macos_waits: bool,
    /// Agreed, and the session is saved (or the user gave up on saving it):
    /// nothing asks or saves again.
    decided: bool,
}

impl Flow {
    /// Whether to start asking: not twice, and not while an update is being
    /// installed.
    fn begin(&mut self, installing: bool) -> bool {
        !self.decided && !installing && !std::mem::replace(&mut self.asking, true)
    }

    /// macOS wants the app to end; `to_lose`: that needs the question. With
    /// one already on screen, its answer counts for macOS too. While an
    /// update is being installed only its own restart, which is `decided`,
    /// ends the app.
    fn terminate(&mut self, to_lose: bool, installing: bool) -> Reply {
        if self.decided {
            return Reply::Now;
        }
        if installing {
            return Reply::Cancel;
        }
        if !(self.asking || to_lose) {
            return Reply::Now;
        }
        if std::mem::replace(&mut self.macos_waits, true) {
            return Reply::Cancel;
        }
        Reply::Later
    }

    /// The question is answered. True if macOS waits for it.
    fn finish(&mut self, quit: bool) -> bool {
        self.asking = false;
        self.decided = quit;
        std::mem::take(&mut self.macos_waits)
    }
}

thread_local! {
    static FLOW: RefCell<Flow> = RefCell::default();
    /// The app, for the calls that come from macOS (always on the main thread).
    static APP: RefCell<Option<AsyncApp>> = const { RefCell::new(None) };
}

fn flow<R>(f: impl FnOnce(&mut Flow) -> R) -> R {
    FLOW.with(|x| f(&mut x.borrow_mut()))
}

/// What to ask about before quitting: nothing if confirmation is off.
fn to_lose(cx: &App) -> Vec<String> {
    if crate::settings::get().confirm_close {
        busy_everywhere(cx)
    } else {
        Vec::new()
    }
}

/// Quit, asking first if connections or programs are still running, and
/// saving the session. Outside any window or workspace update: it reads them
/// all.
pub fn quit(cx: &mut App) {
    let reasons = to_lose(cx);
    if flow(|f| f.begin(installing_update())) {
        start(reasons, cx);
    }
}

/// Whether quitting is agreed to: the app ends at any moment.
pub(super) fn decided() -> bool {
    flow(|f| f.decided)
}

fn start(reasons: Vec<String>, cx: &mut App) {
    cx.spawn(async move |cx| {
        // An update that started installing with the question on screen
        // makes its answer a no.
        let quit = ask(reasons, cx).await && !installing_update();
        if flow(|f| f.finish(quit)) {
            reply_to_macos(quit);
        } else if quit {
            let _ = cx.update(|cx| cx.quit());
        }
    })
    .detach();
}

/// Quit with the session already saved, asking nothing.
pub(super) fn quit_saved(cx: &mut App) {
    flow(|f| f.decided = true);
    cx.quit();
}

/// The app is about to end. With no question asked nobody saved the session:
/// do it now, with the panes' history.
pub fn save_before_exit(cx: &mut App) {
    if !decided()
        && let Err(e) = save_session_inner(cx, true)
    {
        eprintln!("Cefiro Terminal: {e}");
    }
    crate::state::flush();
}

/// The user's answer; on yes, the session is saved. A window that goes away
/// with the question still open answers no.
async fn ask(reasons: Vec<String>, cx: &mut AsyncApp) -> bool {
    if !reasons.is_empty() {
        let detail = close_detail(&reasons);
        let title = tr!("Quit Cefiro Terminal?");
        let Some(answer) = prompt(title, Some(&detail), &[tr!("Quit"), tr!("Cancel")], cx) else {
            return false;
        };
        if answer.await != Some(0) {
            return false;
        }
    }
    let Ok(Err(e)) = cx.update(|cx| save_session_inner(cx, true)) else {
        return true;
    };
    eprintln!("Cefiro Terminal: {e}");
    let title = tr!("Couldn't save the session: {}", e);
    match prompt(&title, None, &[tr!("Cancel"), tr!("Quit without saving")], cx) {
        Some(answer) => answer.await == Some(1),
        None => true,
    }
}

/// Ask on the active window; if there is none (all minimized, or the app
/// hidden), on one brought back for it.
fn prompt(
    title: &str,
    detail: Option<&str>,
    answers: &[&str],
    cx: &mut AsyncApp,
) -> Option<impl Future<Output = Option<usize>> + use<>> {
    cx.update(|cx| {
        let handle = cx.active_window().or_else(|| cx.windows().into_iter().next())?;
        cx.activate(true);
        handle
            .update(cx, |_, window, cx| {
                window.activate_window();
                window.prompt(PromptLevel::Warning, title, detail, answers, cx)
            })
            .ok()
    })
    .ok()
    .flatten()
    .map(|answer| async move { answer.await.ok() })
}

// ---- macOS's own way to quit ---------------------------------------------------

type Id = *mut c_void;
type Sel = *mut c_void;
type Imp = unsafe extern "C" fn();

#[link(name = "objc", kind = "dylib")]
unsafe extern "C" {
    fn objc_getClass(name: *const c_char) -> Id;
    fn sel_registerName(name: *const c_char) -> Sel;
    fn class_addMethod(class: Id, sel: Sel, imp: Imp, types: *const c_char) -> i8;
    fn objc_msgSend();
}

/// gpui's application delegate, registered before `main`.
const DELEGATE: &CStr = c"GPUIApplicationDelegate";
const SHOULD_TERMINATE: &CStr = c"applicationShouldTerminate:";

/// Make macOS ask us before ending the app. Before the app runs: AppKit looks
/// at its delegate once. Without it (another gpui), quitting from the Dock
/// asks nothing, and the session is still saved.
pub fn hook_terminate() -> bool {
    // SAFETY: the class outlives the app, and the function has the signature
    // `NSUInteger (id, SEL, id)` that the type encoding says.
    unsafe {
        let class = objc_getClass(DELEGATE.as_ptr());
        !class.is_null()
            && class_addMethod(
                class,
                sel_registerName(SHOULD_TERMINATE.as_ptr()),
                std::mem::transmute::<extern "C" fn(Id, Sel, Id) -> usize, Imp>(should_terminate),
                c"Q@:@".as_ptr(),
            ) != 0
    }
}

/// From here on [`should_terminate`] can look at the windows.
pub fn watch_terminate(cx: &App) {
    APP.with(|app| *app.borrow_mut() = Some(cx.to_async()));
}

extern "C" fn should_terminate(_this: Id, _sel: Sel, _app: Id) -> usize {
    // A panic can't cross into AppKit.
    std::panic::catch_unwind(terminate_asked).unwrap_or(Reply::Cancel) as usize
}

fn terminate_asked() -> Reply {
    let Some(app) = APP.with(|app| app.borrow().clone()) else {
        return Reply::Now;
    };
    let reasons = app.update(|cx| to_lose(cx)).unwrap_or_default();
    let installing = installing_update();
    let reply = flow(|f| f.terminate(!reasons.is_empty(), installing));
    if reply == Reply::Later && flow(|f| f.begin(installing)) {
        let _ = app.update(|cx| start(reasons, cx));
    }
    reply
}

fn reply_to_macos(quit: bool) {
    // SAFETY: on the main thread, with the signatures of `sharedApplication`
    // and `replyToApplicationShouldTerminate:` (a BOOL).
    unsafe {
        let get: unsafe extern "C" fn(Id, Sel) -> Id = std::mem::transmute(objc_msgSend as *const c_void);
        let reply: unsafe extern "C" fn(Id, Sel, i8) = std::mem::transmute(objc_msgSend as *const c_void);
        let app = get(
            objc_getClass(c"NSApplication".as_ptr()),
            sel_registerName(c"sharedApplication".as_ptr()),
        );
        reply(
            app,
            sel_registerName(c"replyToApplicationShouldTerminate:".as_ptr()),
            i8::from(quit),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::{DELEGATE, Flow, Id, Reply, SHOULD_TERMINATE, Sel, hook_terminate, objc_getClass, sel_registerName};

    /// Nothing to lose: a logout never waits. Otherwise macOS waits for one
    /// question, whoever asked it first, and once agreed nothing asks again
    /// (gpui's own quit goes through `terminate:` too).
    #[test]
    fn macos_waits_only_for_a_question() {
        let mut f = Flow::default();
        assert_eq!(f.terminate(false, false), Reply::Now);

        assert_eq!(f.terminate(true, false), Reply::Later);
        assert!(f.begin(false));
        assert_eq!(f.terminate(true, false), Reply::Cancel, "one wait at a time");
        assert!(f.finish(false), "macOS is told no");
        assert_eq!(f.terminate(false, false), Reply::Now, "and can ask again");

        // ⌘Q, then a logout with its question still open.
        assert!(f.begin(false));
        assert!(!f.begin(false), "⌘Q twice asks once");
        assert_eq!(f.terminate(true, false), Reply::Later);
        assert!(f.finish(true));
        assert_eq!(f.terminate(true, false), Reply::Now);
        assert!(!f.begin(false));

        let mut f = Flow::default();
        assert!(f.begin(false));
        assert!(!f.finish(true), "⌘Q alone: the app quits by itself");
        assert_eq!(f.terminate(true, false), Reply::Now);
    }

    /// While an update is being installed nothing quits but its own restart,
    /// and what was refused can be asked again afterwards.
    #[test]
    fn nothing_quits_while_an_update_installs() {
        let mut f = Flow::default();
        assert!(!f.begin(true), "⌘Q does nothing");
        assert_eq!(
            f.terminate(false, true),
            Reply::Cancel,
            "nor the Dock, with nothing to lose"
        );
        assert_eq!(f.terminate(true, true), Reply::Cancel);
        assert!(!f.finish(false), "macOS waits for nothing");

        // The install failed: quitting works as before.
        assert_eq!(f.terminate(true, false), Reply::Later);
        assert!(f.begin(false));
        assert!(f.finish(false));

        // The restart of the update itself goes through.
        f.decided = true;
        assert_eq!(f.terminate(true, true), Reply::Now);
    }

    /// gpui's delegate still has the name the hook looks for, and no
    /// `applicationShouldTerminate:` of its own.
    #[test]
    fn the_delegate_takes_the_hook() {
        unsafe extern "C" {
            fn class_getMethodImplementation(class: Id, sel: Sel) -> *const std::ffi::c_void;
        }
        assert!(hook_terminate());
        assert!(!hook_terminate(), "already there");
        // SAFETY: the method was just added with this signature, which uses
        // none of its arguments.
        let reply = unsafe {
            let imp = class_getMethodImplementation(
                objc_getClass(DELEGATE.as_ptr()),
                sel_registerName(SHOULD_TERMINATE.as_ptr()),
            );
            assert_eq!(
                imp,
                super::should_terminate as extern "C" fn(Id, Sel, Id) -> usize as *const _
            );
            super::should_terminate(std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
        };
        assert_eq!(reply, Reply::Now as usize, "no app: nothing to lose");
    }
}
