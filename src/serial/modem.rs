//! Modem control lines of a serial tab: the inputs (CTS, DSR, DCD, RI) that
//! the backend samples with `TIOCMGET` while the port is open, the outputs
//! (DTR, RTS) that the user changes with `TIOCMBIS`/`TIOCMBIC` where the
//! driver allows it, and [`SerialLines`], the state shared with the UI.
//!
//! macOS has no `TIOCMIWAIT`, so the reader samples the lines a few times a
//! second, together with the poll it already does to notice a closed tab.
//! With RTS/CTS flow control the driver drives RTS, so it can't be changed.

use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use super::usb::SerialDevice;
use crate::session::SessionEvent;

// <sys/ttycom.h> on macOS (the libc crate doesn't export them for Apple).
const TIOCMGET: libc::c_ulong = 0x4004_746a;
const TIOCMBIS: libc::c_ulong = 0x8004_746c;
const TIOCMBIC: libc::c_ulong = 0x8004_746b;
pub(super) const TIOCMSET: libc::c_ulong = 0x8004_746d;
pub(super) const TIOCM_DTR: libc::c_int = 0x002;
pub(super) const TIOCM_RTS: libc::c_int = 0x004;
const TIOCM_CTS: libc::c_int = 0x020;
const TIOCM_CAR: libc::c_int = 0x040;
const TIOCM_RI: libc::c_int = 0x080;
const TIOCM_DSR: libc::c_int = 0x100;

/// How often the open port's lines are sampled.
pub const SAMPLE_EVERY: Duration = Duration::from_millis(250);
/// How long a refused change stays in the status bar.
pub const REFUSED_FOR: Duration = Duration::from_secs(4);

/// The six lines, `true` = asserted.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lines {
    pub dtr: bool,
    pub rts: bool,
    pub cts: bool,
    pub dsr: bool,
    pub dcd: bool,
    pub ri: bool,
}

impl Lines {
    pub fn from_bits(b: libc::c_int) -> Self {
        Lines {
            dtr: b & TIOCM_DTR != 0,
            rts: b & TIOCM_RTS != 0,
            cts: b & TIOCM_CTS != 0,
            dsr: b & TIOCM_DSR != 0,
            dcd: b & TIOCM_CAR != 0,
            ri: b & TIOCM_RI != 0,
        }
    }

    /// "DTR+ RTS+ CTS- DSR- DCD- RI-", for diagnostics.
    pub fn summary(&self) -> String {
        let s = |n: &str, on: bool| format!("{n}{}", if on { '+' } else { '-' });
        [
            s("DTR", self.dtr),
            s("RTS", self.rts),
            s("CTS", self.cts),
            s("DSR", self.dsr),
            s("DCD", self.dcd),
            s("RI", self.ri),
        ]
        .join(" ")
    }
}

/// An output line the user can change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Output {
    Dtr,
    Rts,
}

impl Output {
    fn bit(self) -> libc::c_int {
        match self {
            Output::Dtr => TIOCM_DTR,
            Output::Rts => TIOCM_RTS,
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Output::Dtr => "DTR",
            Output::Rts => "RTS",
        }
    }
}

/// Access to the lines of an open port (a trait so tests can stand in for
/// a driver: pseudo-terminals have no modem lines).
pub trait Modem {
    fn get(&self) -> std::io::Result<libc::c_int>;
    fn set(&self, bit: libc::c_int, on: bool) -> std::io::Result<()>;
}

/// The lines of a real descriptor.
pub struct Fd(pub libc::c_int);

impl Modem for Fd {
    fn get(&self) -> std::io::Result<libc::c_int> {
        let mut bits: libc::c_int = 0;
        // SAFETY: TIOCMGET writes one int into `bits`.
        if unsafe { libc::ioctl(self.0, TIOCMGET, &mut bits) } == 0 {
            Ok(bits)
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
    fn set(&self, bit: libc::c_int, on: bool) -> std::io::Result<()> {
        let req = if on { TIOCMBIS } else { TIOCMBIC };
        // SAFETY: TIOCMBIS/TIOCMBIC read one int.
        if unsafe { libc::ioctl(self.0, req, &bit) } == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }
}

/// What the UI shows about a serial tab's port.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct LineState {
    /// The port is open.
    pub open: bool,
    /// The path that was opened (it may differ from the profile's when the
    /// adapter moved to another port).
    pub path: String,
    /// IOKit's description of the open port.
    pub device: Option<SerialDevice>,
    /// `None` while closed or when the driver doesn't report the lines.
    pub lines: Option<Lines>,
    /// RTS/CTS flow control: the driver drives RTS.
    pub hw_flow: bool,
    /// A change the driver refused, and when.
    pub refused: Option<(Instant, String)>,
}

/// Modem-line state of one serial tab, shared between its backend threads
/// and the UI. Every change bumps [`SerialLines::generation`] and wakes the
/// pane so the status bar redraws.
pub struct SerialLines {
    state: Mutex<LineState>,
    generation: AtomicU64,
    /// Odd while `apply()` is in progress; bumped on entry and exit so
    /// `sample()` never overwrites a freshly applied output with a stale read.
    apply_seq: AtomicU64,
    /// What DTR and RTS should be when the port (re)opens: the profile's
    /// setting until the user changes them in this tab.
    wanted: Mutex<(bool, bool)>,
    commands: flume::Sender<Output>,
    waker: Mutex<Option<flume::Sender<SessionEvent>>>,
}

impl SerialLines {
    pub fn new(dtr: bool, rts: bool, hw_flow: bool) -> (Self, flume::Receiver<Output>) {
        // A few clicks at most are queued: the writer applies them at once.
        let (tx, rx) = flume::bounded(8);
        let lines = SerialLines {
            state: Mutex::new(LineState {
                hw_flow,
                ..Default::default()
            }),
            generation: AtomicU64::new(0),
            apply_seq: AtomicU64::new(0),
            wanted: Mutex::new((dtr, rts)),
            commands: tx,
            waker: Mutex::new(None),
        };
        (lines, rx)
    }

    pub(super) fn set_waker(&self, waker: flume::Sender<SessionEvent>) {
        *self.waker.lock().unwrap_or_else(|e| e.into_inner()) = Some(waker);
    }

    pub fn snapshot(&self) -> LineState {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Changes whenever [`SerialLines::snapshot`] does.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    pub(super) fn wanted(&self) -> (bool, bool) {
        *self.wanted.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ask the backend to raise or lower an output (ignored while the port
    /// is closed, or for RTS under hardware flow control).
    pub fn toggle(&self, out: Output) {
        let st = self.snapshot();
        if st.open && st.lines.is_some() && !(out == Output::Rts && st.hw_flow) {
            let _ = self.commands.try_send(out);
        }
    }

    fn update(&self, f: impl FnOnce(&mut LineState) -> bool) {
        let changed = f(&mut self.state.lock().unwrap_or_else(|e| e.into_inner()));
        if changed {
            self.generation.fetch_add(1, Ordering::AcqRel);
            if let Some(w) = self.waker.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
                let _ = w.send(SessionEvent::Wakeup);
            }
        }
    }

    /// The port opened at `path`.
    pub(super) fn opened(&self, path: &str, device: Option<SerialDevice>, modem: &dyn Modem) {
        let lines = modem.get().ok().map(Lines::from_bits);
        self.update(|s| {
            let next = LineState {
                open: true,
                path: path.to_string(),
                device,
                lines,
                hw_flow: s.hw_flow,
                refused: None,
            };
            let changed = *s != next;
            *s = next;
            changed
        });
    }

    pub(super) fn closed(&self) {
        self.update(|s| {
            let changed = s.open || s.lines.is_some() || s.refused.is_some();
            s.open = false;
            s.lines = None;
            s.refused = None;
            changed
        });
    }

    /// Read the lines again; drop a refusal notice that has been shown long
    /// enough.
    pub(super) fn sample(&self, modem: &dyn Modem) {
        let seq = self.apply_seq.load(Ordering::Acquire);
        let lines = (seq & 1 == 0).then(|| modem.get().ok().map(Lines::from_bits));
        self.update(|s| {
            let expired = s.refused.as_ref().is_some_and(|(at, _)| at.elapsed() >= REFUSED_FOR);
            if expired {
                s.refused = None;
            }
            let fresh = seq & 1 == 0 && self.apply_seq.load(Ordering::Acquire) == seq;
            let changed = fresh && s.open && lines.is_some_and(|l| s.lines != l);
            if changed && let Some(l) = lines {
                s.lines = l;
            }
            changed || expired
        });
    }

    /// Apply a change the user asked for, on the backend's descriptor.
    pub(super) fn apply(&self, out: Output, modem: &dyn Modem) {
        struct ApplyGuard<'a>(&'a AtomicU64);
        impl Drop for ApplyGuard<'_> {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Release);
            }
        }
        self.apply_seq.fetch_add(1, Ordering::AcqRel);
        let _applying = ApplyGuard(&self.apply_seq);

        let st = self.snapshot();
        let Some(lines) = st.lines.filter(|_| st.open) else {
            return;
        };
        let (on, refusal) = match out {
            Output::Rts if st.hw_flow => (lines.rts, Some(tr!("Hardware flow control drives RTS.").to_string())),
            Output::Dtr => (!lines.dtr, None),
            Output::Rts => (!lines.rts, None),
        };
        let refusal = refusal.or_else(|| {
            modem
                .set(out.bit(), on)
                .err()
                .map(|e| tr!("The driver didn't change {line}: {e}", line = out.name(), e = e))
        });
        let now = modem.get().ok().map(Lines::from_bits);
        // Some drivers accept the ioctl but leave the line as it was.
        let refusal = refusal.or_else(|| {
            let applied = now.map(|l| match out {
                Output::Dtr => l.dtr,
                Output::Rts => l.rts,
            });
            (applied != Some(on)).then(|| tr!("The driver kept {line} as it was.", line = out.name()))
        });
        if refusal.is_none() {
            let mut w = self.wanted.lock().unwrap_or_else(|e| e.into_inner());
            match out {
                Output::Dtr => w.0 = on,
                Output::Rts => w.1 = on,
            }
        }
        self.update(|s| {
            if !s.open {
                return false;
            }
            s.lines = now.or(s.lines);
            s.refused = refusal.map(|r| (Instant::now(), r));
            true
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A driver: lines in `bits`; `fixed` lines ignore changes; `refuse`
    /// fails every change; `none` reports no lines at all (a pty).
    #[derive(Default)]
    struct FakeModem {
        bits: Cell<libc::c_int>,
        fixed: libc::c_int,
        refuse: bool,
        none: bool,
    }

    impl Modem for FakeModem {
        fn get(&self) -> std::io::Result<libc::c_int> {
            if self.none {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTTY));
            }
            Ok(self.bits.get())
        }
        fn set(&self, bit: libc::c_int, on: bool) -> std::io::Result<()> {
            if self.refuse || self.none {
                return Err(std::io::Error::from_raw_os_error(libc::ENOTTY));
            }
            if bit & self.fixed == 0 {
                let b = self.bits.get();
                self.bits.set(if on { b | bit } else { b & !bit });
            }
            Ok(())
        }
    }

    fn lines(hw: bool) -> (SerialLines, flume::Receiver<Output>, flume::Receiver<SessionEvent>) {
        let (l, rx) = SerialLines::new(true, true, hw);
        let (wtx, wrx) = flume::unbounded();
        l.set_waker(wtx);
        (l, rx, wrx)
    }

    #[test]
    fn samples_wake_the_pane_only_on_change() {
        let (l, _, wake) = lines(false);
        let m = FakeModem::default();
        m.bits.set(TIOCM_DTR | TIOCM_RTS);
        l.opened("/dev/cu.x", None, &m);
        let g = l.generation();
        assert_eq!(wake.drain().count(), 1);
        l.sample(&m);
        assert_eq!((l.generation(), wake.drain().count()), (g, 0));
        m.bits.set(TIOCM_DTR | TIOCM_RTS | TIOCM_CTS | TIOCM_CAR);
        l.sample(&m);
        let s = l.snapshot().lines.unwrap();
        assert!(s.cts && s.dcd && !s.dsr && !s.ri);
        assert_eq!(wake.drain().count(), 1);
        assert!(l.generation() > g);
        assert_eq!(s.summary(), "DTR+ RTS+ CTS+ DSR- DCD+ RI-");
        l.closed();
        assert_eq!(l.snapshot().lines, None);
        assert!(!l.snapshot().open);
    }

    #[test]
    fn toggles_apply_and_are_kept_for_the_next_open() {
        let (l, cmds, _) = lines(false);
        let m = FakeModem::default();
        m.bits.set(TIOCM_DTR | TIOCM_RTS);
        // Nothing is sent while the port is closed.
        l.toggle(Output::Dtr);
        assert!(cmds.try_recv().is_err());
        l.opened("/dev/cu.x", None, &m);
        l.toggle(Output::Dtr);
        let out = cmds.try_recv().unwrap();
        l.apply(out, &m);
        let s = l.snapshot();
        assert!(!s.lines.unwrap().dtr && s.lines.unwrap().rts && s.refused.is_none());
        assert_eq!(l.wanted(), (false, true));
        l.apply(Output::Rts, &m);
        assert_eq!(l.wanted(), (false, false));
    }

    #[test]
    fn hardware_flow_control_keeps_rts() {
        let (l, cmds, _) = lines(true);
        let m = FakeModem::default();
        m.bits.set(TIOCM_DTR | TIOCM_RTS);
        l.opened("/dev/cu.x", None, &m);
        l.toggle(Output::Rts);
        assert!(cmds.try_recv().is_err(), "the UI can't ask");
        // Even if asked, the backend leaves it and says why.
        l.apply(Output::Rts, &m);
        let s = l.snapshot();
        assert!(s.lines.unwrap().rts);
        assert!(s.refused.unwrap().1.contains("RTS"));
        assert_eq!(m.bits.get() & TIOCM_RTS, TIOCM_RTS);
        // DTR is still the user's.
        l.apply(Output::Dtr, &m);
        assert!(!l.snapshot().lines.unwrap().dtr);
    }

    #[test]
    fn refusals_are_reported_and_expire() {
        let (l, _, wake) = lines(false);
        let m = FakeModem {
            refuse: true,
            ..Default::default()
        };
        m.bits.set(TIOCM_DTR);
        l.opened("/dev/cu.x", None, &m);
        l.apply(Output::Dtr, &m);
        let s = l.snapshot();
        assert!(s.lines.unwrap().dtr, "unchanged");
        assert!(s.refused.as_ref().unwrap().1.contains("DTR"), "{:?}", s.refused);
        assert_eq!(l.wanted(), (true, true), "a refused change isn't remembered");
        // A driver that takes the ioctl but ignores it.
        let stubborn = FakeModem {
            fixed: TIOCM_DTR,
            ..Default::default()
        };
        stubborn.bits.set(TIOCM_DTR);
        l.opened("/dev/cu.x", None, &stubborn);
        l.apply(Output::Dtr, &stubborn);
        assert!(l.snapshot().refused.unwrap().1.contains("kept DTR"));
        // The notice goes away on a later sample.
        l.update(|s| {
            s.refused = s.refused.take().map(|(_, r)| (Instant::now() - REFUSED_FOR, r));
            true
        });
        wake.drain().count();
        l.sample(&stubborn);
        assert!(l.snapshot().refused.is_none());
        assert_eq!(wake.drain().count(), 1);
    }

    #[test]
    fn ports_without_lines() {
        let (l, cmds, _) = lines(false);
        let m = FakeModem {
            none: true,
            ..Default::default()
        };
        l.opened("/dev/ttys001", None, &m);
        let s = l.snapshot();
        assert!(s.open && s.lines.is_none());
        l.toggle(Output::Dtr);
        assert!(cmds.try_recv().is_err());
        l.apply(Output::Dtr, &m);
        assert!(l.snapshot().refused.is_none(), "nothing to apply");
    }

    #[test]
    fn apply_after_close_does_not_repopulate_lines() {
        struct CloseDuringApply<'a> {
            lines: &'a SerialLines,
            inner: FakeModem,
        }
        impl Modem for CloseDuringApply<'_> {
            fn get(&self) -> std::io::Result<libc::c_int> {
                self.lines.closed();
                self.inner.get()
            }
            fn set(&self, bit: libc::c_int, on: bool) -> std::io::Result<()> {
                self.inner.set(bit, on)
            }
        }
        let (l, _, _) = lines(false);
        let init = FakeModem::default();
        init.bits.set(TIOCM_DTR | TIOCM_RTS);
        l.opened("/dev/cu.x", None, &init);
        let m = CloseDuringApply {
            lines: &l,
            inner: FakeModem::default(),
        };
        m.inner.bits.set(TIOCM_DTR | TIOCM_RTS);
        l.apply(Output::Dtr, &m);
        let s = l.snapshot();
        assert!(!s.open && s.lines.is_none() && s.refused.is_none());
    }

    #[test]
    fn stale_sample_does_not_overwrite_concurrent_apply() {
        struct ApplyDuringSample<'a> {
            lines: &'a SerialLines,
            inner: &'a FakeModem,
        }
        impl Modem for ApplyDuringSample<'_> {
            fn get(&self) -> std::io::Result<libc::c_int> {
                let stale = self.inner.get()?;
                // A concurrent apply() finishes before sample() commits its reading.
                self.lines.apply(Output::Dtr, self.inner);
                Ok(stale)
            }
            fn set(&self, bit: libc::c_int, on: bool) -> std::io::Result<()> {
                self.inner.set(bit, on)
            }
        }
        let (l, _, _) = lines(false);
        let inner = FakeModem::default();
        inner.bits.set(TIOCM_DTR | TIOCM_RTS);
        l.opened("/dev/cu.x", None, &inner);
        let race = ApplyDuringSample {
            lines: &l,
            inner: &inner,
        };
        l.sample(&race);
        let s = l.snapshot();
        assert!(!s.lines.unwrap().dtr, "stale sample must not overwrite apply()");
    }
}
