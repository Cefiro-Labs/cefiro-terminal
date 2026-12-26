//! SPICE displays, as QEMU gives its virtual machines and TrueNAS uses by
//! default: the screen, the pointer, keyboard and mouse, and with the SPICE
//! agent in the guest the clipboard and the size of its desktop.
//!
//! A session is several connections to the same place, one per channel
//! (`spice/link.rs`): main (the mouse mode and the agent, `agent.rs`),
//! display (`display.rs`, with `canvas.rs`, `picture.rs` and `quic.rs`), cursor
//! (`cursor.rs`) and inputs. [`connect`] gets how to open one, so it works the
//! same on the display's port, through a gateway or over a web display;
//! [`show`] is the session on them.
//!
//! SPICE sends keys by their position, also for text: `remote/keyboard.rs`
//! finds the ones that write it with the guest's layout. Sound, USB and
//! folder sharing are not implemented.

mod agent;
mod canvas;
mod cursor;
mod display;
mod link;
mod picture;
mod quic;

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Result, anyhow};
use tokio::time::Instant;

use crate::remote::keyboard::{TextStroke, mac_layout, rdp_stroke, text_strokes};
use crate::remote::{Input, Mod, Remote, mod_scancode};
use crate::ssh::Tty;
use crate::vnc_client::{VncOptions, resize_target, set_clipboard};
use crate::web::BoxStream;
use agent::Agent;
pub use link::{Ended, Unfit, WrongPassword};
use link::{Fields, Incoming, Kind, LINK_TIMEOUT, Outgoing, link};

/// Messages of the main and inputs channels.
mod msg {
    pub const MAIN_INIT: u16 = 103;
    pub const MAIN_CHANNELS: u16 = 104;
    pub const MAIN_MOUSE_MODE: u16 = 105;
    pub const MAIN_AGENT_ON: u16 = 107;
    pub const MAIN_AGENT_OFF: u16 = 108;
    pub const MAIN_AGENT_DATA: u16 = 109;
    pub const MAIN_AGENT_TOKENS: u16 = 110;
    pub const MAIN_AGENT_ON_TOKENS: u16 = 115;
    pub const C_MAIN_ATTACH: u16 = 104;
    pub const C_MAIN_MOUSE_MODE: u16 = 105;

    pub const INPUTS_INIT: u16 = 101;
    pub const INPUTS_LOCKS: u16 = 102;
    pub const INPUTS_MOTION_ACK: u16 = 111;
    pub const C_KEY_DOWN: u16 = 101;
    pub const C_KEY_UP: u16 = 102;
    pub const C_LOCKS: u16 = 103;
    pub const C_MOTION: u16 = 111;
    pub const C_POSITION: u16 = 112;
    pub const C_PRESS: u16 = 113;
    pub const C_RELEASE: u16 = 114;
}

/// The agent says how many tokens it brings when it connects.
const MAIN_CAPS: u32 = 1 << 2;
/// Pieces the agent takes before giving out more, if it doesn't say.
const AGENT_TOKENS: u32 = 10;
/// Longest text typed at once.
const MAX_TYPED: usize = 10_000;
/// Between saying that there is something new to paste and pressing the
/// keys that paste it: they go apart, and the keys are faster.
const OFFER_FIRST: Duration = Duration::from_millis(150);

/// The keys and locks of the guest's keyboard.
struct Keyboard {
    out: Outgoing,
    shift: bool,
    control: bool,
    alt: bool,
    win: bool,
    /// The locks that are on, as the server says.
    locks: u16,
}

impl Keyboard {
    const ALTGR: u16 = 0xe038;
    const SHIFT: u16 = 0x2a;
    const CAPS_LOCK: u16 = 4;

    /// `code`: PC set-1 scancode, with the 0xE0 prefix as 0xE0xx.
    fn key(&self, code: u16, down: bool) {
        let low = u32::from(code & 0xff) | if down { 0 } else { 0x80 };
        let wire = if code > 0xff { 0xe0 | low << 8 } else { low };
        let kind = if down { msg::C_KEY_DOWN } else { msg::C_KEY_UP };
        self.out.send(kind, &wire.to_le_bytes());
    }

    fn tap(&self, code: u16) {
        self.key(code, true);
        self.key(code, false);
    }

    fn modifier(&mut self, which: Mod, down: bool) {
        let held = match which {
            Mod::Shift => &mut self.shift,
            Mod::Control => &mut self.control,
            Mod::Alt => &mut self.alt,
            Mod::Win => &mut self.win,
        };
        *held = down;
        self.key(mod_scancode(which), down);
    }

    /// With Shift as `shift` says while `press` runs, and then as it was.
    fn with_shift(&self, shift: bool, press: impl FnOnce(&Self)) {
        if self.shift != shift {
            self.key(Self::SHIFT, shift);
        }
        press(self);
        if self.shift != shift {
            self.key(Self::SHIFT, self.shift);
        }
    }

    fn write(&self, strokes: &[TextStroke]) {
        for s in strokes {
            self.with_shift(s.shift, |k| {
                if s.altgr {
                    k.key(Self::ALTGR, true);
                }
                k.tap(s.code);
                if s.altgr {
                    k.key(Self::ALTGR, false);
                }
            });
        }
    }

    /// Let go of what would change the text about to be typed.
    fn release_modifiers(&mut self) {
        for (held, which) in [
            (self.shift, Mod::Shift),
            (self.control, Mod::Control),
            (self.alt, Mod::Alt),
            (self.win, Mod::Win),
        ] {
            if held {
                self.modifier(which, false);
            }
        }
    }

    /// The guest's Caps Lock would turn the case of what is typed around:
    /// the Mac's is already in the text.
    fn unlock_caps(&mut self) {
        if self.locks & Self::CAPS_LOCK != 0 {
            self.locks &= !Self::CAPS_LOCK;
            self.out.send(msg::C_LOCKS, &self.locks.to_le_bytes());
        }
    }
}

/// The guest's mouse.
struct Mouse {
    out: Outgoing,
    /// It takes positions (a USB tablet, as TrueNAS adds, or the agent);
    /// otherwise only movements.
    absolute: bool,
    buttons: u16,
    at: Option<(i32, i32)>,
    /// Moves the server hasn't confirmed, and the last one held back.
    pending: u32,
    waiting: Option<(i32, i32)>,
}

impl Mouse {
    const LEFT: u8 = 1;
    const MIDDLE: u8 = 2;
    const RIGHT: u8 = 3;
    const UP: u8 = 4;
    const DOWN: u8 = 5;
    /// Moves the server confirms at a time, and how many may be on their way.
    const CONFIRMED: u32 = 4;
    const ON_THE_WAY: u32 = 4 * Self::CONFIRMED;

    fn new(out: Outgoing) -> Self {
        Self {
            out,
            absolute: false,
            buttons: 0,
            at: None,
            pending: 0,
            waiting: None,
        }
    }

    fn go(&mut self, to: (i32, i32)) {
        if self.at == Some(to) && self.waiting.is_none() {
            return;
        }
        // A slow link gets the last place, not the whole way there.
        if self.pending >= Self::ON_THE_WAY {
            self.waiting = Some(to);
            return;
        }
        self.pending += 1;
        self.waiting = None;
        let buttons = self.buttons.to_le_bytes();
        if self.absolute {
            let m = [&to.0.to_le_bytes()[..], &to.1.to_le_bytes(), &buttons, &[0]].concat();
            self.out.send(msg::C_POSITION, &m);
        } else {
            let (x, y) = self.at.unwrap_or(to);
            let m = [&(to.0 - x).to_le_bytes()[..], &(to.1 - y).to_le_bytes(), &buttons].concat();
            self.out.send(msg::C_MOTION, &m);
        }
        self.at = Some(to);
    }

    fn confirmed(&mut self) {
        self.pending = self.pending.saturating_sub(Self::CONFIRMED);
        if let Some(to) = self.waiting.take() {
            self.go(to);
        }
    }

    /// Where a button changes matters: that place goes whatever is pending.
    fn arrive(&mut self, to: (i32, i32)) {
        self.pending = self.pending.min(Self::ON_THE_WAY - 1);
        self.go(to);
    }

    fn button(&mut self, button: u8, down: bool) {
        // The state is a bit per button, in their order.
        let bit = 1 << (button - 1);
        self.buttons = if down { self.buttons | bit } else { self.buttons & !bit };
        let kind = if down { msg::C_PRESS } else { msg::C_RELEASE };
        let [a, b] = self.buttons.to_le_bytes();
        self.out.send(kind, &[button, a, b]);
    }

    /// `buttons` as in [`Input::Mouse`].
    fn set(&mut self, to: (i32, i32), buttons: u8) {
        let changed = [(1, Self::LEFT), (2, Self::MIDDLE), (4, Self::RIGHT)]
            .into_iter()
            .map(|(bit, b)| (b, buttons & bit != 0))
            .filter(|(b, down)| (self.buttons >> (b - 1) & 1 != 0) != *down)
            .collect::<Vec<_>>();
        if changed.is_empty() {
            self.go(to);
            return;
        }
        self.arrive(to);
        for (b, down) in changed {
            self.button(b, down);
        }
    }

    fn wheel(&mut self, to: (i32, i32), notches: i32) {
        self.arrive(to);
        let button = if notches > 0 { Self::UP } else { Self::DOWN };
        for _ in 0..notches.unsigned_abs().min(20) {
            self.button(button, true);
            self.button(button, false);
        }
    }
}

/// Text on its way to the guest, a character at a time so that its keyboard
/// keeps up.
#[derive(Default)]
struct Typing {
    left: VecDeque<char>,
    next: Option<Instant>,
}

impl Typing {
    fn start(&mut self, text: &str, remote: &Remote) {
        self.left.extend(text.chars().take(MAX_TYPED));
        if !self.left.is_empty() && self.next.is_none() {
            self.next = Some(Instant::now() + Duration::from_millis(15));
            remote.typing_paste.store(true, Ordering::Release);
            remote.wake_view();
        }
    }

    fn stop(&mut self, remote: &Remote) {
        self.left.clear();
        if self.next.take().is_some() || remote.typing_paste.load(Ordering::Acquire) {
            remote.typing_paste.store(false, Ordering::Release);
            remote.wake_view();
        }
    }

    fn step(&mut self, keyboard: &Keyboard, layout: u32, windows: bool, remote: &Remote) {
        let Some(c) = self.left.pop_front() else {
            return self.stop(remote);
        };
        keyboard.write(&text_strokes(c, layout, windows));
        let gap = if c == '\n' { 25 } else { 10 };
        self.next = Some(Instant::now() + Duration::from_millis(gap));
        if self.left.is_empty() {
            self.stop(remote);
        }
    }
}

/// The clipboards, as far as this session knows.
#[derive(Default)]
struct Clipboards {
    /// The Mac's text the guest was told about, unless it copied something
    /// since: what it gets if it asks.
    ours: Option<String>,
    /// The guest's text was asked for.
    asked: bool,
}

impl Clipboards {
    /// The Mac's clipboard has `text` now. Whether the guest was told
    /// something, which has to get there before what the user does next.
    fn copied_on_mac(&mut self, text: String, agent: &mut Agent) -> bool {
        if text.len() > agent::MAX_TEXT {
            // It can't be sent, and the text offered before is no longer
            // what the Mac has: left offered, the guest would paste that one.
            let offered = self.ours.take().is_some();
            if offered {
                agent.withdraw_text();
            }
            offered
        } else if self.ours.as_deref() != Some(text.as_str()) {
            self.ours = Some(text);
            agent.offer_text();
            true
        } else {
            false
        }
    }
}

/// What the channels bring to the session's loop.
enum FromServer {
    Main(u16, Vec<u8>),
    Inputs(u16, Vec<u8>),
}

/// Pass the messages of a channel on.
async fn forward(
    mut channel: Incoming,
    tx: flume::Sender<FromServer>,
    wrap: fn(u16, Vec<u8>) -> FromServer,
) -> Result<()> {
    loop {
        let (kind, body) = channel.next().await?;
        if tx.send_async(wrap(kind, body)).await.is_err() {
            return Ok(());
        }
    }
}

async fn linked<F, Fut>(open: &F, session: u32, kind: Kind, caps: u32, password: &str) -> Result<(Incoming, Outgoing)>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<BoxStream>>,
{
    // Opening has its own limits, and may ask something on the way.
    let stream = open().await?;
    tokio::time::timeout(LINK_TIMEOUT, link(stream, session, kind, caps, password))
        .await
        .map_err(|_| anyhow!("{}", tr!("The SPICE server didn't answer.")))?
        .map_err(|e| match is_end(&e) {
            true => anyhow!("{}", tr!("The SPICE server closed the connection.")),
            false => e,
        })
}

/// The session's id and what the agent and the mouse were like at the start.
struct Start {
    session: u32,
    /// The modes the mouse can be in, and the one it is in: only a change is
    /// announced, and one may be left from the last viewer.
    mouse_modes: u32,
    mouse_mode: u32,
    agent: Option<u32>,
}

/// The Windows layout of a US keyboard.
const US: u32 = 0x0409;
/// The mouse mode that takes positions.
const ABSOLUTE: u16 = 2;

async fn start(main: &mut Incoming, out: &Outgoing) -> Result<Start> {
    let start = loop {
        let (kind, body) = main.next().await?;
        if kind == msg::MAIN_INIT {
            let mut f = Fields::new(&body);
            let (session, _displays, mouse_modes, mouse_mode) = (f.u32()?, f.u32()?, f.u32()?, f.u32()?);
            let (agent, tokens) = (f.u32()?, f.u32()?);
            break Start {
                session,
                mouse_modes,
                mouse_mode,
                agent: (agent != 0).then_some(tokens),
            };
        }
    };
    out.send(msg::C_MAIN_ATTACH, &[]);
    while main.next().await?.0 != msg::MAIN_CHANNELS {}
    Ok(start)
}

/// Positions, if the server takes them, rather than movements.
fn ask_mouse_mode(main: &Outgoing, supported: u32) {
    if supported & u32::from(ABSOLUTE) != 0 {
        main.send(msg::C_MAIN_MOUSE_MODE, &ABSOLUTE.to_le_bytes());
    }
}

/// A display whose channels are open, before anything of it is shown.
pub struct Opened {
    main: Incoming,
    main_out: Outgoing,
    started: Start,
    display: (Incoming, Outgoing),
    cursor: (Incoming, Outgoing),
    inputs: (Incoming, Outgoing),
}

/// Open the display that `open` connects to, once per channel: first the main
/// one alone, which is where a wrong password shows ([`WrongPassword`]).
pub async fn connect<F, Fut>(open: F, password: &str) -> Result<Opened>
where
    F: Fn() -> Fut,
    Fut: Future<Output = Result<BoxStream>>,
{
    let (mut main, main_out) = linked(&open, 0, Kind::Main, MAIN_CAPS, password).await?;
    let started = tokio::time::timeout(LINK_TIMEOUT, start(&mut main, &main_out))
        .await
        .map_err(|_| anyhow!("{}", tr!("The SPICE server didn't answer.")))??;
    let id = started.session;
    let (display, cursor, inputs) = tokio::try_join!(
        linked(&open, id, Kind::Display, display::CAPS, password),
        linked(&open, id, Kind::Cursor, 0, password),
        linked(&open, id, Kind::Inputs, 0, password),
    )?;
    if display.0.caps & display::CAN_CHOOSE == 0 {
        return Err(Unfit(tr!("This SPICE server is too old for Cefiro Terminal.").into()).into());
    }
    Ok(Opened {
        main,
        main_out,
        started,
        display,
        cursor,
        inputs,
    })
}

/// Show a display until it closes.
pub async fn show(
    opened: Opened,
    o: &VncOptions,
    tty: &Tty,
    remote: &Arc<Remote>,
    input: &flume::Receiver<Input>,
) -> Result<()> {
    let Opened {
        main,
        main_out,
        started,
        display,
        cursor,
        inputs,
    } = opened;
    tty.info(tr!("Connected."));

    let origin = Arc::new(display::Origin::default());
    let (tx, from_server) = flume::bounded(64);
    // They end with this function: dropping the set stops them.
    let mut channels = tokio::task::JoinSet::new();
    channels.spawn(forward(main, tx.clone(), FromServer::Main));
    channels.spawn(forward(inputs.0, tx, FromServer::Inputs));
    channels.spawn(cursor::run(cursor.0, remote.clone()));
    let draw = display::run(display.0, display.1, remote.clone(), origin.clone());
    let (stop_drawing, stopped) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::runtime::Handle::current();
    channels.spawn_blocking(move || {
        handle.block_on(async {
            tokio::select! {
                biased;
                _ = stopped => Ok(()),
                r = draw => r,
            }
        })
    });
    let _cursor_out = cursor.1;

    let mut keyboard = Keyboard {
        out: inputs.1.clone(),
        shift: false,
        control: false,
        alt: false,
        win: false,
        locks: 0,
    };
    let mut mouse = Mouse::new(inputs.1);
    mouse.absolute = started.mouse_mode == u32::from(ABSOLUTE);
    let mut typing = Typing::default();
    let mut clip = Clipboards::default();
    let mut agent = Agent::new(main_out.clone());
    if !mouse.absolute {
        ask_mouse_mode(&main_out, started.mouse_modes);
    }
    if let Some(tokens) = started.agent {
        agent.connect(tokens);
    }
    // The likeliest for a Mac whose layout Windows doesn't have: US.
    let layout = || {
        let l = [o.keyboard_layout, mac_layout(), US];
        l.into_iter().find(|l| *l != 0).unwrap_or(US)
    };
    let view_only = || remote.view_only.load(Ordering::Acquire);
    let (to_guest, to_mac) = (o.clipboard.to_remote(), o.clipboard.to_local());
    // Input waits here for a clipboard offer to arrive first,
    let mut hold: Option<Instant> = None;
    // and this for the text being typed to end.
    let mut waiting: VecDeque<Input> = VecDeque::new();
    let mut resize_tick = tokio::time::interval(Duration::from_millis(250));
    resize_tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let follow = o.follow_resize && !o.actual_size;
    let (mut candidate, mut requested) = (None, None);

    let result = loop {
        tokio::select! {
            Some(ended) = channels.join_next() => {
                let why = match ended {
                    Ok(Ok(())) => Ended::default().into(),
                    Ok(Err(e)) if is_end(&e) => Ended::default().into(),
                    Ok(Err(e)) => e,
                    Err(e) => anyhow!("SPICE: {e}"),
                };
                break Err(why);
            }
            Ok(m) = from_server.recv_async() => {
                let taken = match m {
                    FromServer::Main(kind, body) => {
                        // An agent that starts hasn't heard of the size.
                        if matches!(kind, msg::MAIN_AGENT_ON | msg::MAIN_AGENT_ON_TOKENS) {
                            requested = None;
                        }
                        on_main(kind, &body, &main_out, &mut mouse, &mut agent, &mut clip, remote, (to_guest, to_mac))
                    }
                    FromServer::Inputs(kind, body) => on_inputs(kind, &body, &mut keyboard, &mut mouse),
                };
                if !view_only() {
                    keyboard.unlock_caps();
                }
                if let Err(e) = taken {
                    break Err(e);
                }
            }
            _ = resize_tick.tick(), if follow => {
                let size = resize_target(remote.pane(), view_only());
                // Once the pane stays put.
                if size != candidate {
                    candidate = size;
                } else if let Some((w, h)) = size.filter(|_| size != requested) {
                    // Guests round the width; many only take multiples of 8.
                    if agent.resize(u32::from(w) & !7, h.into()) {
                        requested = size;
                    }
                }
            }
            _ = until(typing.next), if typing.next.is_some() => {
                if view_only() {
                    typing.stop(remote);
                } else {
                    typing.step(&keyboard, layout(), agent.windows, remote);
                }
            }
            _ = until(hold), if hold.is_some() => hold = None,
            i = next_input(&mut waiting, typing.next.is_some(), input), if hold.is_none() => {
                let Some(i) = i else { break Ok(()) };
                if view_only() && !i.passes_view_only() {
                    continue;
                }
                // On since before the pane stopped watching only.
                if !view_only() {
                    keyboard.unlock_caps();
                }
                remote.note_input(&i);
                if typing.next.is_some() && goes_after_text(&i, &waiting) {
                    waiting.push_back(i);
                    continue;
                }
                let place = |x: u16, y: u16| {
                    let (left, top) = origin.get();
                    (left + i32::from(x), top + i32::from(y))
                };
                match i {
                    Input::Mouse { x, y, buttons } => mouse.set(place(x, y), buttons),
                    // There is no sideways wheel in SPICE.
                    Input::Wheel { x, y, dy, .. } => mouse.wheel(place(x, y), dy),
                    Input::Key { key, down: true, .. } if key == "escape" && typing.next.is_some() => {
                        waiting.clear();
                        typing.stop(remote);
                    }
                    Input::Key { key, code, down } => {
                        if let Some(s) = rdp_stroke(&key, code, layout()) {
                            match s.shift.filter(|_| down) {
                                Some(shift) => keyboard.with_shift(shift, |k| k.key(s.code, true)),
                                None => keyboard.key(s.code, down),
                            }
                        }
                    }
                    Input::Modifier { which, down } => keyboard.modifier(which, down),
                    Input::Text(t) => {
                        let t = t.replace("\r\n", "\n").replace('\r', "\n");
                        // What is typed goes at once.
                        if t.chars().count() <= 4 {
                            for c in t.chars() {
                                keyboard.write(&text_strokes(c, layout(), agent.windows));
                            }
                        } else {
                            keyboard.release_modifiers();
                            typing.start(&t, remote);
                        }
                    }
                    Input::TypeText(t) => {
                        keyboard.release_modifiers();
                        typing.start(&t.replace("\r\n", "\n").replace('\r', "\n"), remote);
                    }
                    Input::CancelType => {
                        waiting.clear();
                        typing.stop(remote);
                    }
                    Input::CtrlAltDel => {
                        let keys = [mod_scancode(Mod::Control), mod_scancode(Mod::Alt), 0xe053];
                        keys.iter().for_each(|k| keyboard.key(*k, true));
                        keys.iter().rev().for_each(|k| keyboard.key(*k, false));
                    }
                    Input::Clipboard(t) => {
                        if to_guest && agent.has_clipboard() && clip.copied_on_mac(t, &mut agent) {
                            hold = Some(Instant::now() + OFFER_FIRST);
                        }
                    }
                    Input::Close => break Ok(()),
                }
            }
        }
    };
    remote.typing_paste.store(false, Ordering::Release);
    // What is still drawing would show the pane as connected again.
    drop(stop_drawing);
    channels.shutdown().await;
    result
}

/// The next thing the user does, first what waited for the text being typed;
/// `None` once the pane is gone.
async fn next_input(waiting: &mut VecDeque<Input>, typing: bool, input: &flume::Receiver<Input>) -> Option<Input> {
    if !typing && let Some(i) = waiting.pop_front() {
        return Some(i);
    }
    input.recv_async().await.ok()
}

/// Whether `i` has to wait for the text being typed: a Return would cut it
/// short, and Control turn its letters into shortcuts. What is let go only
/// waits for its own press.
fn goes_after_text(i: &Input, waiting: &VecDeque<Input>) -> bool {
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

/// Resolves at `at`; only for a branch that is off without one.
async fn until(at: Option<Instant>) {
    if let Some(at) = at {
        tokio::time::sleep_until(at).await;
    }
}

/// The server hung up, rather than something going wrong.
fn is_end(e: &anyhow::Error) -> bool {
    e.downcast_ref::<std::io::Error>()
        .is_some_and(|e| e.kind() == std::io::ErrorKind::UnexpectedEof)
}

#[allow(clippy::too_many_arguments)]
fn on_main(
    kind: u16,
    body: &[u8],
    out: &Outgoing,
    mouse: &mut Mouse,
    agent: &mut Agent,
    clip: &mut Clipboards,
    remote: &Remote,
    (to_guest, to_mac): (bool, bool),
) -> Result<()> {
    let mut f = Fields::new(body);
    match kind {
        msg::MAIN_MOUSE_MODE => {
            let (supported, now) = (f.u16()?, f.u16()?);
            mouse.absolute = now == ABSOLUTE;
            mouse.at = None;
            if !mouse.absolute {
                ask_mouse_mode(out, supported.into());
            }
        }
        msg::MAIN_AGENT_ON => {
            *clip = Clipboards::default();
            agent.connect(AGENT_TOKENS);
        }
        msg::MAIN_AGENT_ON_TOKENS => {
            *clip = Clipboards::default();
            agent.connect(f.u32()?);
        }
        msg::MAIN_AGENT_OFF => agent.disconnect(),
        msg::MAIN_AGENT_TOKENS => agent.add_tokens(f.u32()?),
        msg::MAIN_AGENT_DATA => {
            for event in agent.receive(body)? {
                match event {
                    agent::Event::Copied => {
                        remote.note_remote_copy();
                        clip.ours = None;
                        // Only while the user is working there.
                        clip.asked = to_mac && remote.clipboard_open();
                        if clip.asked {
                            agent.ask_text();
                        }
                    }
                    agent::Event::CopiedOther => {
                        remote.note_remote_copy();
                        clip.ours = None;
                    }
                    agent::Event::Text(t) => {
                        if std::mem::take(&mut clip.asked) && remote.clipboard_open() {
                            set_clipboard(&t);
                        }
                    }
                    agent::Event::WantsText => {
                        let open = to_guest && remote.clipboard_open();
                        agent.give_text(clip.ours.as_deref().filter(|_| open));
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn on_inputs(kind: u16, body: &[u8], keyboard: &mut Keyboard, mouse: &mut Mouse) -> Result<()> {
    match kind {
        msg::INPUTS_INIT | msg::INPUTS_LOCKS => keyboard.locks = Fields::new(body).u16()?,
        msg::INPUTS_MOTION_ACK => mouse.confirmed(),
        _ => {}
    }
    Ok(())
}

/// The least a server does, to test what is around the display: it takes any
/// password, or none, and shows a screen of 4×3.
#[cfg(test)]
pub(crate) mod testing {
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::*;

    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, refuse: bool, linked: impl Fn(u8)) -> Result<()> {
        let mut head = [0; 16];
        s.read_exact(&mut head).await?;
        let mut hello = vec![0; u32::from_le_bytes(head[12..].try_into()?) as usize];
        s.read_exact(&mut hello).await?;
        let channel = hello[4];
        let words = |w: &[u32]| w.iter().flat_map(|w| w.to_le_bytes()).collect::<Vec<u8>>();
        // One word of common capabilities (0b1011) and one of the channel's.
        let reply = [
            words(&[0]),
            link::testing::server_key(),
            words(&[1, 1, 178, 0b1011, !0]),
        ]
        .concat();
        s.write_all(&[&b"REDQ"[..], &words(&[2, 2, reply.len() as u32]), &reply].concat())
            .await?;
        s.read_exact(&mut [0; 4 + 128]).await?;
        s.write_all(&words(&[if refuse { 7 } else { 0 }])).await?;
        if refuse {
            return Ok(());
        }
        linked(channel);
        let message =
            |kind: u16, body: Vec<u8>| [&kind.to_le_bytes()[..], &words(&[body.len() as u32]), &body].concat();
        if channel == Kind::Main as u8 {
            s.write_all(&message(msg::MAIN_INIT, words(&[9, 1, 3, 2, 0, 0, 0, 0])))
                .await?;
            s.write_all(&message(msg::MAIN_CHANNELS, words(&[0]))).await?;
        }
        if channel == Kind::Display as u8 {
            s.write_all(&message(canvas::msg::SURFACE_CREATE, words(&[0, 4, 3, 32, 1])))
                .await?;
        }
        // Until the client leaves.
        while s.read(&mut head).await? > 0 {}
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::runtime;

    const SPANISH: u32 = 0x040A;

    /// The messages in a queue: their type and body.
    fn sent(rx: &flume::Receiver<Vec<u8>>) -> Vec<(u16, Vec<u8>)> {
        rx.drain()
            .map(|m| (u16::from_le_bytes([m[0], m[1]]), m[6..].to_vec()))
            .collect()
    }

    /// The scancodes in a queue, as they go: the second byte after 0xE0.
    fn keys(rx: &flume::Receiver<Vec<u8>>) -> Vec<Vec<u8>> {
        let trim = |b: Vec<u8>| b.into_iter().take_while(|b| *b != 0).collect();
        sent(rx).into_iter().map(|(_, b)| trim(b)).collect()
    }

    /// A text too long to send takes back the one offered before it, which
    /// the guest would otherwise go on pasting.
    #[test]
    fn a_text_too_long_withdraws_the_one_offered_before() {
        let (out, rx) = Outgoing::for_tests();
        let mut agent = Agent::new(out);
        agent.connect(100);
        // The agent's capabilities: the clipboard, on demand.
        let caps = [1u32, 6, 0, 0, 8, 0, 1 << 5].map(u32::to_le_bytes).concat();
        assert!(agent.receive(&caps).unwrap().is_empty());
        assert!(agent.has_clipboard());
        assert_eq!(rx.drain().count(), 2);
        // The agent's messages sent, by their type: 7 offers, 9 takes back.
        let told = || -> Vec<u32> {
            let kind = |b: Vec<u8>| u32::from_le_bytes([b[4], b[5], b[6], b[7]]);
            sent(&rx).into_iter().map(|(_, b)| kind(b)).collect()
        };
        let mut clip = Clipboards::default();
        let long = "x".repeat(agent::MAX_TEXT + 1);

        // Nothing was offered: nothing to take back.
        assert!(!clip.copied_on_mac(long.clone(), &mut agent));
        assert!(clip.copied_on_mac("a password".into(), &mut agent));
        assert!(!clip.copied_on_mac("a password".into(), &mut agent));
        assert_eq!(told(), [7]);
        assert!(clip.copied_on_mac(long.clone(), &mut agent));
        assert_eq!(told(), [9]);
        assert_eq!(clip.ours, None);
        assert!(!clip.copied_on_mac(long, &mut agent));
        // The same text again is new: the guest no longer has it.
        assert!(clip.copied_on_mac("a password".into(), &mut agent));
        assert_eq!(told(), [7]);
    }

    #[test]
    fn keys_and_text() {
        let (out, rx) = Outgoing::for_tests();
        let mut k = Keyboard {
            out,
            shift: false,
            control: false,
            alt: false,
            win: false,
            locks: 0,
        };
        k.tap(0xe048);
        assert_eq!(keys(&rx), [[0xe0, 0x48], [0xe0, 0xc8]]);
        // An @ on the Spanish keyboard: AltGr and 2.
        k.write(&text_strokes('@', SPANISH, false));
        assert_eq!(keys(&rx), [&[0xe0, 0x38][..], &[3], &[0x83], &[0xe0, 0xb8]]);
        // Shift is let go for what goes without it, and pressed again.
        k.modifier(Mod::Shift, true);
        k.write(&text_strokes('a', SPANISH, false));
        assert_eq!(keys(&rx), [[0x2a], [0xaa], [0x1e], [0x9e], [0x2a]]);
        k.write(&text_strokes('A', SPANISH, false));
        assert_eq!(keys(&rx), [[0x1e], [0x9e]]);
        k.release_modifiers();
        k.release_modifiers();
        assert_eq!(keys(&rx), [[0xaa]]);
        // Win modifier uses the extended 0xE0 0x5B scancode and releases cleanly.
        k.modifier(Mod::Win, true);
        k.release_modifiers();
        assert_eq!(keys(&rx), [[0xe0, 0x5b], [0xe0, 0xdb]]);
        // Only Caps Lock changes what is typed.
        let mut m = Mouse::new(k.out.clone());
        on_inputs(msg::INPUTS_LOCKS, &[0b011, 0], &mut k, &mut m).unwrap();
        k.unlock_caps();
        assert_eq!(sent(&rx), []);
        on_inputs(msg::INPUTS_LOCKS, &[0b101, 0], &mut k, &mut m).unwrap();
        k.unlock_caps();
        k.unlock_caps();
        assert_eq!(sent(&rx), [(msg::C_LOCKS, vec![1, 0])]);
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

    #[test]
    fn the_pointer_waits_for_a_slow_server() {
        let (out, rx) = Outgoing::for_tests();
        let mut m = Mouse::new(out);
        // Movements until the server takes positions.
        m.set((5, 5), 0);
        m.set((7, 4), 0);
        let moved = |x: i32, y: i32, buttons: u8| {
            let xy = [x.to_le_bytes(), y.to_le_bytes()].concat();
            (msg::C_MOTION, [&xy[..], &[buttons, 0]].concat())
        };
        assert_eq!(sent(&rx), [moved(0, 0, 0), moved(2, -1, 0)]);
        m.absolute = true;
        let placed = |x: i32, y: i32, buttons: u8| {
            let xy = [x.to_le_bytes(), y.to_le_bytes()].concat();
            (msg::C_POSITION, [&xy[..], &[buttons, 0, 0]].concat())
        };
        // Drag, with the right button too, and let go: the place goes first.
        m.set((9, 9), 1);
        m.set((10, 9), 1 | 4);
        m.set((10, 9), 0);
        let button = |kind, b, state| (kind, vec![b, state, 0]);
        assert_eq!(
            sent(&rx),
            [
                placed(9, 9, 0),
                button(msg::C_PRESS, 1, 0b001),
                placed(10, 9, 0b001),
                button(msg::C_PRESS, 3, 0b101),
                button(msg::C_RELEASE, 1, 0b100),
                button(msg::C_RELEASE, 3, 0),
            ]
        );
        m.wheel((10, 9), -2);
        assert_eq!(sent(&rx).len(), 4);

        // Without an answer only so many moves go, then the last one.
        for x in 0..100 {
            m.set((x, 0), 0);
        }
        let n = sent(&rx).len();
        assert!(n < Mouse::ON_THE_WAY as usize);
        m.confirmed();
        assert_eq!(sent(&rx), [placed(99, 0, 0)]);
        // A click isn't held back.
        for x in 0..100 {
            m.set((x, 1), 0);
        }
        rx.drain();
        m.set((50, 50), 1);
        assert_eq!(sent(&rx), [placed(50, 50, 0), button(msg::C_PRESS, 1, 1)]);
    }

    /// A server that hangs up on a display being shown says why it isn't
    /// opened again by itself; before that it is any other failure.
    #[test]
    fn a_display_that_the_server_closes() {
        runtime().block_on(async {
            let servers = std::sync::Mutex::new(tokio::task::JoinSet::new());
            let open = || async {
                let (s, c) = tokio::io::duplex(4096);
                servers.lock().unwrap().spawn(testing::serve(s, false, |_| ()));
                Ok(Box::new(c) as BoxStream)
            };
            let opened = connect(open, "x").await.unwrap();
            let (wake, _woken) = flume::unbounded();
            let (remote, input) = Remote::new(wake);
            let (screen, _seen) = flume::unbounded();
            let (_type, keys) = flume::unbounded();
            let tty = Tty::new(screen, keys);
            let hang_up = async {
                while !remote.is_active() {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
                servers.lock().unwrap().abort_all();
            };
            let options = VncOptions::default();
            let (r, ()) = tokio::join!(show(opened, &options, &tty, &remote, &input), hang_up);
            assert!(r.unwrap_err().is::<Ended>());
            // Nothing is left drawing on it.
            assert_eq!(Arc::strong_count(&remote), 1);

            let gone = || async { Ok(Box::new(tokio::io::duplex(4096).0) as BoxStream) };
            let e = connect(gone, "x").await.err().unwrap();
            assert!(!e.is::<Ended>(), "{e:#}");
        });
    }

    /// Needs docs/reviews/backlog/spice-test-server, whose README says how to
    /// run it: `CEFIRO_TERMINAL_SPICE="<spice port> <web port> <shell port>"`.
    #[test]
    #[ignore]
    fn against_qemu_spice() {
        let spec = std::env::var("CEFIRO_TERMINAL_SPICE").expect("CEFIRO_TERMINAL_SPICE=\"15900 15901 15910\"");
        let ports: Vec<u16> = spec.split_whitespace().map(|p| p.parse().unwrap()).collect();
        let [direct, web, shell] = ports[..] else {
            panic!("three ports: {spec}")
        };
        let sh = Guest::at(shell);
        sh.until_in(90, "cat /tmp/ready && echo started", |out| out.contains("started"));

        // The password, checked before anything is shown.
        let bad = Shown::at(direct, false, "otra");
        let e = runtime().block_on(bad.end()).unwrap_err();
        assert!(e.is::<WrongPassword>(), "{e:#}");

        for (port, over_web) in [(direct, false), (web, true)] {
            sh.run("xrandr -s 1024x768; pkill xterm; sleep 1; (xterm -geometry 60x12+40+40 -fa 'DejaVu Sans Mono' -fs 12 >/dev/null 2>&1 &)");
            let s = Shown::at(port, over_web, "clave1");
            s.until("the desktop", |s| s.pixel(1000, 700) == Some(0x33_66_99));
            s.until("the terminal", |s| s.pixel(300, 150) == Some(0xff_ff_ff));
            assert!(s.text().contains("Connected."), "{}", s.text());

            // Text is written with the keys of the guest's layout.
            // At a person's pace: the agent, which moves the pointer, only
            // hears of the last thing that happened if it is behind.
            let click = |x: u16, y: u16, times: usize| {
                s.input(Input::Mouse { x, y, buttons: 0 });
                sh.until("xdotool getmouselocation", |out| out.contains(&format!("x:{x} y:{y}")));
                for buttons in [1, 0].repeat(times) {
                    s.input(Input::Mouse { x, y, buttons });
                    std::thread::sleep(Duration::from_millis(60));
                }
            };
            click(300, 150, 1);
            s.input(Input::TypeText("echo 'Ñandú @ {€} ¿á?' > /tmp/typed\n".into()));
            sh.until("cat /tmp/typed", |out| out.contains("Ñandú @ {€} ¿á?"));
            // Keys: a shortcut and one that isn't a character.
            for down in [true, false] {
                s.input(Input::Key {
                    key: "x".into(),
                    code: None,
                    down,
                });
            }
            s.input(Input::Modifier {
                which: Mod::Control,
                down: true,
            });
            for down in [true, false] {
                s.input(Input::Key {
                    key: "u".into(),
                    code: None,
                    down,
                });
            }
            s.input(Input::Modifier {
                which: Mod::Control,
                down: false,
            });
            s.input(Input::Text("clear; echo palabra; rm /tmp/typed".into()));
            // Pressed while it is still being typed.
            for down in [true, false] {
                s.input(Input::Key {
                    key: "enter".into(),
                    code: None,
                    down,
                });
            }
            sh.until("ls /tmp", |out| !out.contains("typed"));

            // The pointer goes where it should: a double click takes a word.
            std::thread::sleep(Duration::from_millis(500));
            click(60, 52, 2);
            sh.until("timeout 3 xclip -o -selection primary", |out| out.contains("palabra"));

            // The clipboard, both ways.
            let theirs = format!("del invitado ñ 😀 {port}");
            sh.run(&format!(
                "printf '{theirs}' | xclip -selection clipboard >/dev/null 2>&1"
            ));
            until("the guest's text", || {
                crate::vnc_client::TEST_CLIPBOARD.lock().unwrap().contains(&theirs)
            });
            s.input(Input::Clipboard("del Mac “ñ”\nlínea".into()));
            sh.until("timeout 3 xclip -o -selection clipboard", |out| {
                out.contains("del Mac “ñ”\nlínea")
            });

            // The desktop is offered the size of the pane: the driver has it
            // as the best mode, which a desktop environment changes to.
            *s.remote.viewport.lock().unwrap() = (1280., 800., 1.);
            sh.until("cat /sys/class/drm/card0-Virtual-1/modes | head -1", |out| {
                out.contains("1280x800")
            });
            sh.run("xrandr --output Virtual-1 --auto");
            s.until("the new size", |s| {
                let screen = s.remote.screen.lock().unwrap();
                (screen.width, screen.height) == (1280, 800)
            });
            s.until("the bigger desktop", |s| s.pixel(1270, 790) == Some(0x33_66_99));
            s.input(Input::Close);
            runtime().block_on(s.end()).unwrap();
        }
    }

    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let start = std::time::Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(20), "no {what}");
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    /// A session on the test server.
    struct Shown {
        remote: Arc<Remote>,
        ended: tokio::task::JoinHandle<Result<()>>,
        screen: flume::Receiver<Vec<u8>>,
        _wake: flume::Receiver<crate::session::SessionEvent>,
        _keys: flume::Sender<Vec<u8>>,
    }

    impl Drop for Shown {
        /// What it looked like when the test stopped, to see why.
        fn drop(&mut self) {
            let Ok(dir) = std::env::var("CEFIRO_TERMINAL_SPICE_PPM") else {
                return;
            };
            let s = self.remote.screen.lock().unwrap();
            let mut out = format!("P6 {} {} 255\n", s.width, s.height).into_bytes();
            out.extend(s.bgra.as_chunks::<4>().0.iter().flat_map(|[b, g, r, _]| [*r, *g, *b]));
            std::fs::write(format!("{dir}/spice.ppm"), out).unwrap();
        }
    }

    impl Shown {
        fn at(port: u16, web: bool, password: &'static str) -> Shown {
            let (wake, _wake) = flume::unbounded();
            let (remote, input) = Remote::new(wake);
            let (to_screen, screen) = flume::unbounded();
            let (_keys, keys) = flume::unbounded();
            let shown = remote.clone();
            let ended = runtime().spawn(async move {
                let tty = Tty::new(to_screen, keys);
                let options = VncOptions {
                    follow_resize: true,
                    keyboard_layout: SPANISH,
                    ..Default::default()
                };
                let open = || async move {
                    let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port)).await?;
                    if !web {
                        return Ok(Box::new(tcp) as BoxStream);
                    }
                    let ws = crate::web::WsConn::connect(tcp, "/", "127.0.0.1", &[], Some("binary")).await?;
                    Ok(Box::new(crate::web::ws_into_byte_stream(ws)) as BoxStream)
                };
                show(connect(open, password).await?, &options, &tty, &shown, &input).await
            });
            Shown {
                remote,
                ended,
                screen,
                _wake,
                _keys,
            }
        }

        async fn end(mut self) -> Result<()> {
            (&mut self.ended).await.unwrap()
        }

        fn input(&self, i: Input) {
            self.remote.input.send(i).unwrap();
        }

        fn pixel(&self, x: u32, y: u32) -> Option<u32> {
            let s = self.remote.screen.lock().unwrap();
            let at = (y * s.width + x) as usize * 4;
            let p = s.bgra.get(at..at + 4).filter(|_| x < s.width)?;
            Some(u32::from_le_bytes(p.try_into().unwrap()) & 0xff_ffff)
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.screen.drain().flatten().collect::<Vec<_>>()).into_owned()
        }

        fn until(&self, what: &str, done: impl Fn(&Shown) -> bool) {
            until(what, || {
                assert!(!self.ended.is_finished(), "ended before {what}: {}", self.text());
                done(self)
            });
        }
    }

    /// The guest's root shell.
    struct Guest(std::cell::RefCell<std::net::TcpStream>, std::cell::Cell<u32>);

    impl Guest {
        fn at(port: u16) -> Guest {
            let s = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
            s.set_read_timeout(Some(Duration::from_secs(90))).unwrap();
            Guest(s.into(), 0.into())
        }

        fn run(&self, cmd: &str) -> String {
            use std::io::{Read, Write};
            let n = self.1.get() + 1;
            self.1.set(n);
            let mut s = self.0.borrow_mut();
            // Quoted apart, so that its echo isn't taken for the end.
            write!(s, "stty -echo 2>/dev/null; echo '<'{n}'<'; {cmd}\necho '>'{n}'>'\n").unwrap();
            let (begin, end) = (format!("<{n}<"), format!(">{n}>"));
            let (mut out, mut buf) = (Vec::new(), [0; 4096]);
            loop {
                let got = s.read(&mut buf).unwrap();
                out.extend_from_slice(&buf[..got]);
                let text = String::from_utf8_lossy(&out).replace('\r', "");
                if let Some((_, t)) = text.split_once(&begin)
                    && let Some((t, _)) = t.split_once(&end)
                {
                    return t.trim().to_owned();
                }
            }
        }

        fn until(&self, cmd: &str, done: impl Fn(&str) -> bool) {
            self.until_in(20, cmd, done);
        }

        fn until_in(&self, seconds: u64, cmd: &str, done: impl Fn(&str) -> bool) {
            let start = std::time::Instant::now();
            loop {
                let out = self.run(cmd);
                if done(&out) {
                    return;
                }
                assert!(start.elapsed() < Duration::from_secs(seconds), "`{cmd}`: {out:?}");
                std::thread::sleep(Duration::from_millis(500));
            }
        }
    }
}
