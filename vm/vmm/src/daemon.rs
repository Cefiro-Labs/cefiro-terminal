//! The VM daemon: keeps the gateway VM running in the background, apart from
//! the app, so closing Cefiro Terminal does not cut the tunnels.
//!
//! Cefiro Terminal starts it on demand (`cefiro-terminal --vmd`, see `crate::spawn`) and talks to
//! it through `control.sock` in the daemon directory (mode 0700; peers must be
//! the same user). Each connection carries the agent's protocol unchanged,
//! except these requests, answered by the daemon itself:
//!
//! - `{"op":"vmd_status"}`: version, image, CPUs, memory, uptime.
//! - `{"op":"vmd_stop"}`: powers the VM off and exits.
//! - `{"op":"vmd_idle","id":GW,"idle_s":N}`: brings gateway `GW` down once it
//!   has had no `connect` stream open for `N` seconds (0: never).
//!
//! A request the agent doesn't answer in time, or one over 1 MiB, gets an
//! error from the daemon. A gateway is forgotten (its idle limit, what goes
//! through it) only once it is out of the VM.
//!
//! With no connection and no gateway whose tunnel is up or coming up for
//! [`DaemonConfig::idle_exit`], it powers off and exits on its own: a gateway
//! that stays down that long ([`DownSince`]) doesn't keep the VM running,
//! and nothing takes it down meanwhile, so the app still shows why it failed
//! and a connection through it keeps its kill switch. Only one daemon runs
//! per user (a lock, `vmd.lock`, which holds its pid: [`lock_holder`]).
//! When the Mac wakes up or changes networks ([`Watch`]) it sets the VM's
//! clock and asks the agent to renew every tunnel (`gw_kick`), unless the
//! network only gained addresses and every tunnel is up ([`only_added`]).

pub use crate::bridge::same_user;
use crate::bridge::{self, Dial};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct DaemonConfig {
    /// Directory for sockets and logs.
    pub base: PathBuf,
    pub cpus: usize,
    pub memory_mib: u64,
    pub idle_exit: Duration,
}

/// Creates `dir` (if missing) and ensures it is a real directory owned by the
/// current user with mode `0700`.
pub fn ensure_private_dir(dir: &Path) -> Result<(), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let meta = std::fs::symlink_metadata(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    if !meta.file_type().is_dir() {
        return Err(msg!("{}: isn't a safe directory", dir.display()));
    }
    let me = unsafe { libc::geteuid() };
    if meta.uid() != me {
        return Err(msg!("{}: the directory belongs to another user", dir.display()));
    }
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    Ok(())
}

/// `~/Library/Application Support/Cefiro Terminal/vm`.
pub fn default_base() -> PathBuf {
    let home = std::env::var_os("HOME").map(PathBuf::from);
    match home {
        Some(h) => h.join("Library/Application Support/Cefiro Terminal/vm"),
        None => {
            let uid = unsafe { libc::geteuid() };
            PathBuf::from(format!("/tmp/cefiro-terminal-{uid}/vm"))
        }
    }
}

pub fn control_path(base: &Path) -> PathBuf {
    base.join("control.sock")
}

fn now_secs() -> u64 {
    std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs())
}

/// Last time a client connected, in seconds since the epoch.
static LAST_USE: AtomicU64 = AtomicU64::new(0);
static STOP: AtomicBool = AtomicBool::new(false);

/// How a gateway is being used, for its idle disconnect.
#[derive(Debug, Clone, PartialEq)]
struct Use {
    /// Tells this entry from the one of an earlier connection of the same
    /// gateway, whose streams may still be closing.
    generation: u64,
    /// Seconds without streams before it goes down; 0 = never.
    idle_s: u64,
    /// `connect` streams open through it now.
    active: u32,
    /// Last time a stream opened or closed (or the limit was set).
    last: u64,
}

impl Use {
    fn new() -> Use {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        Use {
            generation: NEXT.fetch_add(1, Ordering::Relaxed),
            idle_s: 0,
            active: 0,
            last: 0,
        }
    }
}

/// Only serialize transitions of the same tunnel. A stream reserves its
/// usage before dialing, so idle expiry cannot slip between dial and registration.
fn transition(id: &str) -> Arc<Mutex<()>> {
    static LOCKS: Mutex<BTreeMap<String, std::sync::Weak<Mutex<()>>>> = Mutex::new(BTreeMap::new());
    let mut locks = LOCKS.lock().unwrap_or_else(|e| e.into_inner());
    locks.retain(|_, l| l.strong_count() > 0);
    if let Some(lock) = locks.get(id).and_then(|l| l.upgrade()) {
        return lock;
    }
    let lock = Arc::new(Mutex::new(()));
    locks.insert(id.to_owned(), Arc::downgrade(&lock));
    lock
}

/// Returns the transition mutexes for `ids` in canonical sorted, deduplicated
/// order so acquiring multiple locks can never deadlock.
fn transitions<'a>(ids: impl IntoIterator<Item = &'a str>) -> Vec<Arc<Mutex<()>>> {
    let unique: BTreeSet<&str> = ids.into_iter().collect();
    unique.into_iter().map(transition).collect()
}

static USES: Mutex<BTreeMap<String, Use>> = Mutex::new(BTreeMap::new());

fn uses() -> std::sync::MutexGuard<'static, BTreeMap<String, Use>> {
    USES.lock().unwrap_or_else(|e| e.into_inner())
}

/// The gateway each one goes out through (`gw_up` with `parent`), so a
/// stream through a VPN inside another one keeps both alive.
static PARENTS: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

fn parents() -> std::sync::MutexGuard<'static, BTreeMap<String, String>> {
    PARENTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// `gw` and the gateways it goes out through, innermost first.
fn lineage(gw: &str) -> Vec<String> {
    let p = parents();
    let mut out = vec![gw.to_string()];
    while let Some(next) = p.get(out.last().map_or("", String::as_str)) {
        if out.contains(next) || out.len() > 16 {
            break;
        }
        out.push(next.clone());
    }
    out
}

/// Forgets `gw` and every gateway that goes out through it (the agent takes
/// them down with it).
fn forget(gw: &str) {
    let mut gone = vec![gw.to_string()];
    {
        let mut p = parents();
        loop {
            let more: Vec<String> = p
                .iter()
                .filter(|(child, parent)| gone.contains(parent) && !gone.contains(child))
                .map(|(child, _)| child.clone())
                .collect();
            if more.is_empty() {
                break;
            }
            gone.extend(more);
        }
        for g in &gone {
            p.remove(g);
        }
    }
    let mut u = uses();
    for g in &gone {
        u.remove(g);
    }
}

/// The gateways of a `gw_list` answer whose tunnel is down.
fn down_gateways(list: &serde_json::Value) -> BTreeSet<String> {
    list["gateways"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|g| g["state"].as_str().is_some_and(|s| s.starts_with("down")))
        .filter_map(|g| g["id"].as_str().map(String::from))
        .collect()
}

/// Since when each gateway's tunnel has been down, as the idle check saw it.
/// It tells a tunnel that dropped a moment ago, which may come back by
/// itself or with the app's next attempt, from one nobody is bringing back.
/// In time the Mac was awake ([`Instant`] stops while it sleeps): a tunnel
/// that reads down on waking gets its time to reconnect.
#[derive(Default)]
struct DownSince(BTreeMap<String, Instant>);

impl DownSince {
    /// Takes the `gw_list` answer of `now` and returns how many gateways keep
    /// the VM running: those whose tunnel is up or coming up, and those down
    /// for less than `grace`. `None` if the answer has no list.
    fn holding(&mut self, list: &serde_json::Value, now: Instant, grace: Duration) -> Option<usize> {
        let listed = list["gateways"].as_array()?.len();
        let down = down_gateways(list);
        self.0.retain(|id, _| down.contains(id));
        for id in down {
            self.0.entry(id).or_insert(now);
        }
        let given_up = self
            .0
            .values()
            .filter(|since| now.duration_since(**since) >= grace)
            .count();
        Some(listed.saturating_sub(given_up))
    }
}

/// Whether every gateway of a `gw_list` answer has its tunnel up.
fn all_up(list: &serde_json::Value) -> bool {
    list["gateways"]
        .as_array()
        .is_some_and(|gateways| gateways.iter().all(|g| g["state"] == "up"))
}

/// Whether the VM still has gateway `id`; `None` if its agent doesn't say.
fn listed(dial: &Dial, id: &str) -> Option<bool> {
    let list = bridge::request_timeout(dial, &serde_json::json!({ "op": "gw_list" }), Duration::from_secs(5)).ok()?;
    Some(list["gateways"].as_array()?.iter().any(|g| g["id"] == id))
}

/// The answer for a client whose request the agent didn't take or answer.
fn no_answer(e: &std::io::Error) -> String {
    serde_json::json!({ "ok": false, "uncertain": true, "error": msg!("the VM doesn't answer: {e}") }).to_string()
}

/// Sends the request `line` to the agent and waits up to `wait` for its
/// answer. `Err` is the answer for the client when the agent gave none.
fn ask_agent(dial: &Dial, line: &str, wait: Duration) -> Result<String, String> {
    use std::io::{ErrorKind, Write};
    let mut agent = dial().map_err(|e| no_answer(&e))?;
    writeln!(agent, "{line}").map_err(|e| no_answer(&e))?;
    let _ = agent.set_read_timeout(Some(wait));
    bridge::read_line_unbuffered(&mut agent).map_err(|e| match e.kind() {
        // What a read that ran out of time gives.
        ErrorKind::WouldBlock | ErrorKind::TimedOut => {
            let secs = wait.as_secs();
            serde_json::json!({ "ok": false, "uncertain": true, "error": msg!("the VM didn't answer in {secs} s") })
                .to_string()
        }
        _ => no_answer(&e),
    })
}

/// Whether the agent's answer `reply` says the request was done.
fn answered_ok(reply: &str) -> bool {
    serde_json::from_str::<serde_json::Value>(reply).is_ok_and(|v| v["ok"] == true)
}

/// Registers in [`PARENTS`] the gateway a new one goes out through, before
/// the agent creates it: idle expiry then leaves the parent alone without
/// anybody holding its transition for as long as the child takes to come up.
/// Dropped without [`Nested::keep`], it puts back what there was, unless a
/// `gw_down` changed it meanwhile.
struct Nested {
    id: String,
    now: Option<String>,
    before: Option<String>,
    kept: bool,
}

impl Nested {
    fn register(id: &str, parent: Option<&str>) -> Nested {
        let now = parent.map(String::from);
        let mut p = parents();
        let before = match &now {
            Some(parent) => p.insert(id.to_string(), parent.clone()),
            None => p.remove(id),
        };
        Nested {
            id: id.to_string(),
            now,
            before,
            kept: false,
        }
    }

    fn keep(mut self) {
        self.kept = true;
    }
}

impl Drop for Nested {
    fn drop(&mut self) {
        if self.kept {
            return;
        }
        let mut p = parents();
        if p.get(&self.id) != self.now.as_ref() {
            return;
        }
        match self.before.take() {
            Some(before) => p.insert(self.id.clone(), before),
            None => p.remove(&self.id),
        };
    }
}

/// Gateways idle for longer than their limit at `now`. One with another
/// gateway up inside it (`parents`: child → parent) waits for that one, which
/// has its own limit and would go down with it.
fn idle_expired(uses: &BTreeMap<String, Use>, parents: &BTreeMap<String, String>, now: u64) -> Vec<String> {
    uses.iter()
        .filter(|(_, u)| u.idle_s > 0 && u.active == 0 && now.saturating_sub(u.last) >= u.idle_s)
        .filter(|(id, _)| !parents.values().any(|parent| parent == *id))
        .map(|(id, _)| id.clone())
        .collect()
}

/// Counts a `connect` stream through `gw`, and through the gateways it goes
/// out through, while it lives. Each one with the [`Use::generation`] it was
/// counted in: once the gateway has reconnected, it no longer counts there.
struct Stream(Vec<(String, u64)>);

impl Stream {
    fn open(gw: &str) -> Stream {
        let ids = lineage(gw);
        let gates = transitions(ids.iter().map(String::as_str));
        let _guards: Vec<_> = gates
            .iter()
            .map(|g| g.lock().unwrap_or_else(|e| e.into_inner()))
            .collect();
        let now = now_secs();
        LAST_USE.store(now, Ordering::Relaxed);
        let mut u = uses();
        let counted = ids.into_iter().map(|id| {
            let e = u.entry(id.clone()).or_insert_with(Use::new);
            e.active += 1;
            e.last = now;
            (id, e.generation)
        });
        Stream(counted.collect())
    }
}

impl Drop for Stream {
    fn drop(&mut self) {
        let now = now_secs();
        LAST_USE.store(now, Ordering::Relaxed);
        let mut u = uses();
        for (id, generation) in &self.0 {
            if let Some(e) = u.get_mut(id).filter(|e| e.generation == *generation) {
                e.active = e.active.saturating_sub(1);
                e.last = now;
            }
        }
    }
}

/// Serves the control socket: daemon requests here, everything else is piped
/// to the agent.
const MAX_DAEMON_CONNS: usize = 256;

static ACTIVE_DAEMON_CONNS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

struct DaemonConnGuard;
impl DaemonConnGuard {
    fn acquire() -> Option<Self> {
        let prev = ACTIVE_DAEMON_CONNS.fetch_add(1, Ordering::Relaxed);
        if prev >= MAX_DAEMON_CONNS {
            ACTIVE_DAEMON_CONNS.fetch_sub(1, Ordering::Relaxed);
            None
        } else {
            Some(Self)
        }
    }
}
impl Drop for DaemonConnGuard {
    fn drop(&mut self) {
        ACTIVE_DAEMON_CONNS.fetch_sub(1, Ordering::Relaxed);
    }
}

pub fn serve(
    listener: std::os::unix::net::UnixListener,
    dial: Dial,
    status: Arc<dyn Fn() -> serde_json::Value + Send + Sync>,
) {
    use std::io::Write;
    for conn in listener.incoming() {
        let client = match conn {
            Ok(c) => c,
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
        };
        // Both answers are for the app, which would otherwise wait for a VM
        // that seems not to be there.
        let refuse = |mut client: std::os::unix::net::UnixStream, error: String| {
            let _ = client.set_write_timeout(Some(Duration::from_secs(1)));
            let _ = writeln!(
                client,
                "{}",
                serde_json::json!({"ok": false, "refused": true, "error": error})
            );
        };
        if !bridge::authorized_peer(&client) {
            refuse(
                client,
                msg!("the running gateway VM belongs to another copy of Cefiro Terminal: restart the VM"),
            );
            continue;
        }
        let Some(guard) = DaemonConnGuard::acquire() else {
            refuse(client, msg!("too many connections to the gateway VM"));
            continue;
        };
        let (dial, status) = (dial.clone(), status.clone());
        let _ = std::thread::Builder::new().spawn(move || {
            let _guard = guard;
            let mut client = client;
            let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
            let line = match bridge::read_line_unbuffered(&mut client) {
                Ok(line) => line,
                Err(e) => {
                    // Told once the rest of the line is read: the app is still writing it.
                    if bridge::too_long(&e) {
                        bridge::skip_line(&mut client);
                        let _ = writeln!(
                            client,
                            "{}",
                            serde_json::json!({ "ok": false, "error": msg!("request too long") })
                        );
                    }
                    return;
                }
            };
            let _ = client.set_read_timeout(None);
            let req = serde_json::from_str::<serde_json::Value>(&line).unwrap_or_default();
            let op = req["op"].as_str().map(String::from);
            // Status polling (and Settings' Monitoring charts) must not keep an idle VM alive.
            if !matches!(
                op.as_deref(),
                Some("vmd_status" | "gw_list" | "gw_log" | "ping" | "stats")
            ) {
                LAST_USE.store(now_secs(), Ordering::Relaxed);
            }
            let _stream =
                (op.as_deref() == Some("connect")).then(|| Stream::open(req["gw"].as_str().unwrap_or_default()));
            match op.as_deref() {
                Some("vmd_status") => {
                    let mut v = status();
                    v["ok"] = true.into();
                    let _ = writeln!(client, "{v}");
                }
                Some("vmd_stop") => {
                    let _ = writeln!(client, r#"{{"ok":true}}"#);
                    STOP.store(true, Ordering::Relaxed);
                }
                Some("vmd_idle") => {
                    let id = req["id"].as_str().unwrap_or_default().to_string();
                    let idle_s = req["idle_s"].as_u64().unwrap_or(0);
                    {
                        let gate = transition(&id);
                        let _guard = gate.lock().unwrap_or_else(|e| e.into_inner());
                        let mut u = uses();
                        let e = u.entry(id).or_insert_with(Use::new);
                        e.idle_s = idle_s;
                        e.last = now_secs();
                    }
                    let _ = writeln!(client, r#"{{"ok":true}}"#);
                }
                Some("gw_down") => {
                    // Serialize with `gw_up(..., parent)` and idle expiry on `id`.
                    let gates = transitions(req["id"].as_str());
                    let _guards: Vec<_> = gates
                        .iter()
                        .map(|g| g.lock().unwrap_or_else(|e| e.into_inner()))
                        .collect();
                    let reply = ask_agent(&dial, &line, Duration::from_secs(30));
                    // Forgotten once it is out of the VM: the agent took it down, or doesn't
                    // have it. After an error or no answer it may still be there, with its
                    // idle limit and whatever goes out through it.
                    if let Some(id) = req["id"].as_str()
                        && (reply.as_deref().is_ok_and(answered_ok) || listed(&dial, id) == Some(false))
                    {
                        forget(id);
                    }
                    let _ = writeln!(client, "{}", reply.unwrap_or_else(|e| e));
                }
                Some("gw_up") => {
                    // Lock `id` and `parent` (if any) in canonical order so `expire_idle_gateways`
                    // and `gw_down` cannot race with `PARENTS` registration. Only `id` stays
                    // locked while the agent creates it: streams through the parent go on.
                    // Whoever reads the answer finds the registration already settled.
                    let id = req["id"].as_str().unwrap_or_default();
                    let parent = req["parent"].as_str().filter(|p| *p != id);
                    let gates: Vec<_> = std::iter::once(id)
                        .chain(parent)
                        .collect::<BTreeSet<&str>>()
                        .into_iter()
                        .map(|g| (g == id, transition(g)))
                        .collect();
                    let mut guards: Vec<_> = gates
                        .iter()
                        .map(|(own, g)| (*own, g.lock().unwrap_or_else(|e| e.into_inner())))
                        .collect();
                    // A missing reply only proves creation if this generation
                    // was absent before the request. Never reparent a live tunnel.
                    let nested = Nested::register(id, parent);
                    guards.retain(|(own, _)| *own);
                    let absent = parent.is_some() && listed(&dial, id) == Some(false);
                    let reply = ask_agent(&dial, &line, crate::vpn::proto::GATEWAY_CREATE_TIMEOUT);
                    if reply.as_deref().is_ok_and(answered_ok)
                        || (absent && reply.is_err() && listed(&dial, id) == Some(true))
                    {
                        uses().remove(id);
                        nested.keep();
                    } else {
                        drop(nested);
                    }
                    let _ = writeln!(client, "{}", reply.unwrap_or_else(|e| e));
                }
                _ => match dial() {
                    Ok(mut agent) => match writeln!(agent, "{line}") {
                        Ok(()) => bridge::pipe(agent, client),
                        Err(e) => {
                            let _ = writeln!(client, "{}", no_answer(&e));
                        }
                    },
                    Err(e) => {
                        let _ = writeln!(client, "{}", no_answer(&e));
                    }
                },
            }
        });
    }
}

fn lock_path(base: &Path) -> PathBuf {
    base.join("vmd.lock")
}

/// Takes the per-user daemon lock; `None` if another daemon holds it. The
/// daemon that gets it writes its pid there, so the app can find it (and
/// its process group) before `control.sock` exists, while the VM boots.
fn lock(base: &Path) -> Result<Option<DaemonLock>, String> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path(base))
        .map_err(|e| format!("vmd.lock: {e}"))?;
    let r = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&f), libc::LOCK_EX | libc::LOCK_NB) };
    if r != 0 {
        return Ok(None);
    }
    // Only now: truncating before the lock would erase the holder's pid.
    let _ = f.set_len(0).and_then(|()| writeln!(f, "{}", std::process::id()));
    Ok(Some(DaemonLock(f)))
}

/// The daemon lock, until it is dropped. Unlocking is explicit: a process
/// that another thread is starting right then (gvproxy, `codesign`) holds a
/// copy of the descriptor for a moment, and with it the lock.
struct DaemonLock(std::fs::File);

impl Drop for DaemonLock {
    fn drop(&mut self) {
        unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.0), libc::LOCK_UN) };
    }
}

/// Who holds the daemon lock of `base` ([`lock_holder`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockHolder {
    /// No daemon: none started, or it has exited.
    Free,
    /// A daemon runs (or is booting), with the pid it wrote, if it did
    /// already (a daemon of an older Cefiro Terminal doesn't).
    Daemon(Option<i32>),
}

/// Whether a daemon holds the lock of `base`, without waiting. The probe
/// holds a shared lock for an instant: a daemon starting at that very moment
/// exits as if another one ran.
pub fn lock_holder(base: &Path) -> LockHolder {
    use std::io::Read as _;
    let Ok(mut f) = std::fs::File::open(lock_path(base)) else {
        return LockHolder::Free;
    };
    let fd = std::os::fd::AsRawFd::as_raw_fd(&f);
    if unsafe { libc::flock(fd, libc::LOCK_SH | libc::LOCK_NB) } == 0 {
        unsafe { libc::flock(fd, libc::LOCK_UN) };
        return LockHolder::Free;
    }
    let mut text = String::new();
    let _ = f.read_to_string(&mut text);
    LockHolder::Daemon(text.trim().parse::<i32>().ok().filter(|p| *p > 1))
}

fn log(msg: &str) {
    // Local time, like the rest of the Mac's logs.
    let t = now_secs() as libc::time_t;
    let mut tm: libc::tm = unsafe { std::mem::zeroed() };
    unsafe { libc::localtime_r(&t, &mut tm) };
    eprintln!("[{:02}:{:02}:{:02}] {msg}", tm.tm_hour, tm.tm_min, tm.tm_sec);
}

/// Size `console.log` is shortened at, and what is kept: what the app shows
/// of a log.
const CONSOLE_MAX: u64 = 4 * 1024 * 1024;
const CONSOLE_KEEP: u64 = 256 * 1024;

/// Leaves the last `keep` bytes of a log that has grown past `max`. Whoever
/// writes it must have it open for appending.
fn cap_log(path: &Path, max: u64, keep: u64) -> std::io::Result<()> {
    use std::io::{Read as _, Seek as _, SeekFrom, Write as _};
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .read(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let len = f.metadata()?.len();
    if len <= max {
        return Ok(());
    }
    f.seek(SeekFrom::Start(len - keep.min(len)))?;
    let mut tail = Vec::new();
    (&f).take(keep).read_to_end(&mut tail)?;
    // From the start of a line, if there is one.
    let start = tail.iter().position(|b| *b == b'\n').map_or(0, |i| i + 1);
    f.set_len(0)?;
    f.write_all(&tail[start..])
}

/// The addresses the VM's traffic leaves the Mac with, on real interfaces
/// (Wi-Fi, Ethernet, mobile), to notice a network change.
pub fn network_signature() -> String {
    let mut addrs: Vec<(String, IpAddr)> = vec![];
    let mut ifap: *mut libc::ifaddrs = std::ptr::null_mut();
    if unsafe { libc::getifaddrs(&mut ifap) } != 0 {
        return String::new();
    }
    let mut cur = ifap;
    while !cur.is_null() {
        let ifa = unsafe { &*cur };
        cur = ifa.ifa_next;
        if ifa.ifa_addr.is_null() || ifa.ifa_flags & libc::IFF_UP as libc::c_uint == 0 {
            continue;
        }
        let name = unsafe { std::ffi::CStr::from_ptr(ifa.ifa_name) }.to_string_lossy();
        let family = unsafe { (*ifa.ifa_addr).sa_family } as i32;
        if family == libc::AF_INET {
            let sin = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            addrs.push((name.into_owned(), ip.into()));
        } else if family == libc::AF_INET6 {
            let sin6 = unsafe { &*(ifa.ifa_addr as *const libc::sockaddr_in6) };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            addrs.push((name.into_owned(), ip.into()));
        }
    }
    unsafe { libc::freeifaddrs(ifap) };
    signature_of(&addrs)
}

/// [`network_signature`] of these interface addresses. Interfaces that come
/// and go on their own (AirDrop, VPN tunnels, bridges) are left out, and so
/// are the addresses that change without the network changing, which would
/// renew every tunnel for nothing: the self-assigned ones (169.254/16) and
/// IPv6, whose privacy addresses rotate and which the VM (IPv4) doesn't use.
/// The exception is an IPv6-only network with NAT64: there macOS gives the
/// interface the same 192.0.0.x everywhere, so its IPv6 prefix tells one
/// network from another.
fn signature_of(addrs: &[(String, IpAddr)]) -> String {
    const SKIP: [&str; 12] = [
        "lo", "awdl", "llw", "utun", "bridge", "anpi", "ap", "gif", "stf", "vmenet", "veth", "docker",
    ];
    // RFC 7335: the addresses of 464XLAT (192.0.0.0/29).
    let translated = |ip: &IpAddr| matches!(ip, IpAddr::V4(v4) if u32::from(*v4) >> 3 == 0xc000_0000 >> 3);
    let mut out = BTreeSet::new();
    for (name, ip) in addrs.iter().filter(|(n, _)| !SKIP.iter().any(|p| n.starts_with(p))) {
        match ip {
            IpAddr::V4(v4) if !v4.is_link_local() => {
                out.insert(format!("{name}={v4}"));
            }
            IpAddr::V6(v6)
                if !v6.is_loopback()
                    && !v6.is_unicast_link_local()
                    && addrs.iter().any(|(n, ip)| n == name && translated(ip)) =>
            {
                let prefix = Ipv6Addr::from_bits(v6.to_bits() & !u128::from(u64::MAX));
                out.insert(format!("{name}={prefix}/64"));
            }
            _ => {}
        }
    }
    out.into_iter().collect::<Vec<_>>().join(" ")
}

/// The address the Mac's traffic to the Internet leaves from, or `None`
/// without a route there. Connecting a UDP socket sends nothing: the kernel
/// only picks the route and, with it, the local address.
fn internet_source() -> Option<IpAddr> {
    let socket = std::net::UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // TEST-NET-1 (RFC 5737): routed like any public address.
    socket.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    let ip = socket.local_addr().ok()?.ip();
    (!ip.is_unspecified() && !ip.is_loopback()).then_some(ip)
}

/// Whether the network went from `old` to `new` ([`signature_of`]) only by
/// gaining addresses, with the traffic to the Internet leaving from the same
/// one before and after (`source`, [`internet_source`]). Every address a
/// tunnel was using is then still there, and so is its way out: joining a
/// Wi-Fi with the cable plugged in. Losing an address, another way out or
/// not knowing it are changes for every tunnel.
fn only_added(old: &str, new: &str, source: (Option<IpAddr>, Option<IpAddr>)) -> bool {
    old.split(' ').all(|addr| new.split(' ').any(|a| a == addr)) && source.0.is_some() && source.0 == source.1
}

/// What [`Watch::check`] noticed.
#[derive(Debug, PartialEq)]
pub(crate) struct Change {
    /// What happened, for the log.
    pub(crate) why: String,
    /// The network only gained addresses ([`only_added`]).
    pub(crate) only_added: bool,
}

/// Notices the Mac waking up (the wall clock jumps ahead of the monotonic
/// one, which stops while asleep) and network changes.
pub(crate) struct Watch {
    wall: std::time::SystemTime,
    mono: Instant,
    net: String,
    source: Option<IpAddr>,
}

impl Watch {
    pub(crate) fn new() -> Watch {
        Watch {
            wall: std::time::SystemTime::now(),
            mono: Instant::now(),
            net: network_signature(),
            source: internet_source(),
        }
    }

    /// What changed since the last call, if anything.
    pub(crate) fn check(&mut self) -> Option<Change> {
        let (wall, mono) = (std::time::SystemTime::now(), Instant::now());
        let slept = wall
            .duration_since(self.wall)
            .unwrap_or_default()
            .saturating_sub(mono.duration_since(self.mono));
        let (net, source) = (network_signature(), internet_source());
        let change = if slept > Duration::from_secs(10) {
            Some(Change {
                why: msg!("the Mac slept {} s", slept.as_secs()),
                only_added: false,
            })
        } else if net != self.net {
            let now = if net.is_empty() {
                msg!("no network")
            } else {
                net.clone()
            };
            Some(Change {
                why: msg!("the Mac's network changed ({now})"),
                only_added: only_added(&self.net, &net, (self.source, source)),
            })
        } else {
            None
        };
        (self.wall, self.mono, self.net, self.source) = (wall, mono, net, source);
        change
    }
}

#[cfg(target_os = "macos")]
fn expire_idle_gateways(dial: &Dial) {
    let now = now_secs();
    let mut children = parents().clone();
    // A gateway inside another one whose own tunnel dropped keeps nothing up.
    let mut down = BTreeSet::new();
    if idle_expired(&uses(), &BTreeMap::new(), now)
        .iter()
        .any(|id| children.values().any(|parent| parent == id))
        && let Ok(list) = bridge::request_timeout(dial, &serde_json::json!({ "op": "gw_list" }), Duration::from_secs(5))
    {
        down = down_gateways(&list);
        children.retain(|child, _| !down.contains(child));
    }
    let expired = idle_expired(&uses(), &children, now);
    for id in expired {
        let gate = transition(&id);
        let _guard = gate.lock().unwrap_or_else(|e| e.into_inner());
        // Re-check under the lock right before calling `gw_down` so a stream
        // that just opened is never torn down.
        let still_idle = uses()
            .get(&id)
            .is_some_and(|u| u.idle_s > 0 && u.active == 0 && now_secs().saturating_sub(u.last) >= u.idle_s)
            && !parents()
                .iter()
                .any(|(child, parent)| *parent == id && !down.contains(child));
        if !still_idle {
            continue;
        }
        let taken_down = bridge::request_timeout(
            dial,
            &serde_json::json!({ "op": "gw_down", "id": id }),
            Duration::from_secs(10),
        )
        .is_ok();
        // One the agent no longer has is forgotten too, instead of asking every minute.
        if taken_down || listed(dial, &id) == Some(false) {
            let idle = uses().get(&id).filter(|e| e.active == 0).map(|e| e.idle_s / 60);
            if let Some(mins) = idle {
                forget(&id);
                if taken_down {
                    log(&msg!("{id}: {mins} min without connections, disconnected"));
                }
            }
        }
    }
}

/// Runs the daemon until it is stopped or idle. Never call it from the app's
/// own process: it blocks and owns the VM.
#[cfg(target_os = "macos")]
pub fn run(cfg: DaemonConfig) -> Result<(), String> {
    crate::sign::ensure_entitled("cefiro-terminal-vmd")?;
    ensure_private_dir(&cfg.base)?;
    let Some(_lock) = lock(&cfg.base)? else {
        log(&msg!("another gateway VM is already running"));
        return Ok(());
    };
    log(&msg!(
        "starting the gateway VM ({} CPU, {} MB)",
        cfg.cpus,
        cfg.memory_mib
    ));
    let (kernel, rootfs) = crate::image::ensure_image(&|m| log(m))?;
    let gvproxy = crate::image::ensure_gvproxy(&cfg.base, &|m| log(m))?;
    let opts = crate::vm::Options {
        kernel,
        rootfs,
        dir: cfg.base.clone(),
        gvproxy,
        cpus: cfg.cpus,
        memory_mib: cfg.memory_mib,
        console: Some(cfg.base.join("console.log")),
    };
    let started = Instant::now();
    let mut machine = crate::vm::Vm::start(&opts)?;
    let dial = machine.dialer();
    let ping = serde_json::json!({ "op": "ping" });
    let agent_version = (0..300)
        .find_map(|_| {
            bridge::request_timeout(&dial, &ping, Duration::from_secs(2))
                .ok()
                .or_else(|| {
                    std::thread::sleep(Duration::from_millis(100));
                    None
                })
        })
        .map(|r| r["version"].as_str().unwrap_or("?").to_string());
    let Some(agent_version) = agent_version else {
        machine.stop();
        return Err(msg!("the VM's agent doesn't answer (see console.log)"));
    };
    let secs = format!("{:.1}", started.elapsed().as_secs_f32());
    log(&msg!("VM ready in {secs} s (agent {agent_version})"));
    let set_time = |dial: &Dial| {
        let ms = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_millis() as u64);
        let _ = bridge::request_timeout(
            dial,
            &serde_json::json!({ "op": "set_time", "unix_ms": ms }),
            Duration::from_secs(5),
        );
    };
    set_time(&dial);

    let control = control_path(&cfg.base);
    let _ = std::fs::remove_file(&control);
    let listener =
        std::os::unix::net::UnixListener::bind(&control).map_err(|e| format!("{}: {e}", control.display()))?;
    std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o600))
        .map_err(|e| format!("{}: {e}", control.display()))?;
    let boot = now_secs();
    let info = {
        let cfg = cfg.clone();
        let agent_version = agent_version.clone();
        Arc::new(move || {
            serde_json::json!({
                "pid": std::process::id(),
                "image": "bundled",
                "agent": agent_version,
                "cpus": cfg.cpus,
                "memory_mib": cfg.memory_mib,
                "uptime_s": now_secs().saturating_sub(boot),
                "base": cfg.base.display().to_string(),
            })
        })
    };
    {
        let dial = dial.clone();
        std::thread::spawn(move || serve(listener, dial, info));
    }
    LAST_USE.store(now_secs(), Ordering::Relaxed);

    extern "C" fn on_signal(_: libc::c_int) {
        STOP.store(true, Ordering::Relaxed);
    }
    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGHUP, libc::SIG_IGN);
    }

    let mut last_tick = Instant::now();
    let mut watch = Watch::new();
    let mut down_since = DownSince::default();
    while !STOP.load(Ordering::Relaxed) && machine.is_running() {
        std::thread::sleep(Duration::from_secs(2));
        if let Some(console) = &opts.console {
            let _ = cap_log(console, CONSOLE_MAX, CONSOLE_KEEP);
        }
        if !machine.gvproxy_alive() {
            log(&msg!("gvproxy ended unexpectedly; stopping the VM"));
            break;
        }
        if let Some(Change { why, only_added }) = watch.check() {
            // Right time first (TLS, TOTP), disconnect gateways that expired during
            // sleep before kicking the remaining live ones.
            set_time(&dial);
            expire_idle_gateways(&dial);
            // A network that was only added can help a tunnel that isn't up. One that is up
            // lost nothing, and renewing it would cut it for a moment, or for good if its
            // VPN asks for a code again.
            let list = serde_json::json!({ "op": "gw_list" });
            if only_added && bridge::request_timeout(&dial, &list, Duration::from_secs(5)).is_ok_and(|l| all_up(&l)) {
                log(&msg!("{why}: clock set, every tunnel is up and stays as it is"));
            } else {
                let kicked =
                    bridge::request_timeout(&dial, &serde_json::json!({ "op": "gw_kick" }), Duration::from_secs(10))
                        .map(|r| r["kicked"].as_array().map_or(0, Vec::len))
                        .unwrap_or(0);
                log(&msg!("{why}: clock set and {kicked} tunnels renewed"));
            }
        }
        // After the Mac sleeps the guest clock is behind: TLS and TOTP need it right.
        if last_tick.elapsed() > Duration::from_secs(60) {
            set_time(&dial);
            last_tick = Instant::now();
            expire_idle_gateways(&dial);
            let any_active = uses().values().any(|u| u.active > 0);
            if any_active {
                LAST_USE.store(now_secs(), Ordering::Relaxed);
            }
            // Only treat the VM as empty when `gw_list` genuinely succeeded, with no gateway
            // or only ones whose tunnel stayed down all that time.
            let list =
                bridge::request_timeout(&dial, &serde_json::json!({ "op": "gw_list" }), Duration::from_secs(5)).ok();
            let holding = list
                .as_ref()
                .and_then(|l| down_since.holding(l, Instant::now(), cfg.idle_exit));
            let idle = now_secs().saturating_sub(LAST_USE.load(Ordering::Relaxed));
            if holding == Some(0) && !any_active && idle > cfg.idle_exit.as_secs() {
                if list.is_some_and(|l| down_gateways(&l).is_empty()) {
                    log(&msg!("no gateways or connections for {idle} s: shutting down"));
                } else {
                    log(&msg!(
                        "no connections for {idle} s and every gateway down: shutting down"
                    ));
                }
                break;
            }
        }
    }
    // Remove the control socket first so new clients see the daemon is stopping
    // rather than connecting to a shutting-down VM.
    let _ = std::fs::remove_file(&control);
    if machine.is_running() {
        log(&msg!("shutting down the VM"));
        let _ = bridge::request_timeout(&dial, &serde_json::json!({ "op": "poweroff" }), Duration::from_secs(2));
        for _ in 0..30 {
            if !machine.is_running() {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    } else {
        log(&msg!("the VM has stopped"));
    }
    machine.stop();
    for f in ["control.sock", "gvproxy.sock", "net.sock"] {
        let _ = std::fs::remove_file(cfg.base.join(f));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

    #[test]
    fn watch_sees_nothing_without_changes() {
        let mut w = Watch::new();
        assert!(!network_signature().contains("lo="));
        assert_eq!(w.check(), None);
        w.net = "en0=10.9.9.9".into();
        assert!(w.check().unwrap().why.contains("Mac's network"));
        w.wall -= Duration::from_secs(3600);
        let woke = w.check().unwrap();
        assert!(woke.why.contains("slept") && !woke.only_added);
    }

    #[test]
    fn a_network_that_is_only_added_is_told_apart() {
        let ip = |s: &str| Some(s.parse::<IpAddr>().unwrap());
        let (cable, wifi) = (ip("10.0.0.5"), ip("192.168.1.20"));
        // Joining a Wi-Fi with the cable plugged in: nothing a tunnel used is gone.
        assert!(only_added(
            "en7=10.0.0.5",
            "en0=192.168.1.20 en7=10.0.0.5",
            (cable, cable)
        ));
        // The Wi-Fi comes first on this Mac: the way out moved.
        assert!(!only_added(
            "en7=10.0.0.5",
            "en0=192.168.1.20 en7=10.0.0.5",
            (cable, wifi)
        ));
        // Leaving a network, or another address on the same one.
        assert!(!only_added(
            "en0=192.168.1.20 en7=10.0.0.5",
            "en7=10.0.0.5",
            (cable, cable)
        ));
        assert!(!only_added("en7=10.0.0.5", "en7=10.0.0.9", (cable, ip("10.0.0.9"))));
        assert!(
            !only_added("en0=192.168.1.20", "en0=192.168.1.2", (wifi, wifi)),
            "no prefixes"
        );
        // From no network, or with no way to know where the traffic leaves from.
        assert!(!only_added("", "en0=192.168.1.20", (None, wifi)));
        assert!(!only_added(
            "en7=10.0.0.5",
            "en0=192.168.1.20 en7=10.0.0.5",
            (None, None)
        ));

        let list = |states: &[&str]| {
            let gateways: Vec<_> = states.iter().map(|s| serde_json::json!({ "state": s })).collect();
            serde_json::json!({ "ok": true, "gateways": gateways })
        };
        assert!(all_up(&list(&["up", "up"])) && all_up(&list(&[])));
        assert!(!all_up(&list(&["up", "connecting (no handshake)"])));
        assert!(!all_up(&list(&["down (pid 7 exited)"])));
        assert!(!all_up(&serde_json::json!({ "ok": true })), "no list, nothing known");
    }

    #[test]
    fn a_gateway_that_stays_down_does_not_keep_the_vm() {
        let list = |states: &[(&str, &str)]| {
            let gateways: Vec<_> = states
                .iter()
                .map(|(id, state)| serde_json::json!({ "id": id, "state": state }))
                .collect();
            serde_json::json!({ "ok": true, "gateways": gateways })
        };
        let grace = Duration::from_secs(600);
        let start = Instant::now();
        let at = |secs: u64| start + Duration::from_secs(secs);
        let mut seen = DownSince::default();
        // It never came up (a refused password): it stays for the next attempt,
        // and to show why, but not for good.
        let failed = list(&[("a", "down (pid 7 exited)")]);
        assert_eq!(seen.holding(&failed, at(0), grace), Some(1));
        assert_eq!(seen.holding(&failed, at(540), grace), Some(1));
        assert_eq!(seen.holding(&failed, at(600), grace), Some(0));
        // Tried again: while it comes up it counts, and if it fails its time starts over.
        assert_eq!(seen.holding(&list(&[("a", "starting")]), at(660), grace), Some(1));
        assert_eq!(seen.holding(&failed, at(720), grace), Some(1));
        assert_eq!(seen.holding(&failed, at(1320), grace), Some(0));
        // It was up and dropped: it has that long to come back, as WireGuard does by itself.
        let mut seen = DownSince::default();
        let dropped = list(&[("a", "down (last handshake 200 s ago)"), ("b", "up")]);
        assert_eq!(seen.holding(&list(&[("a", "up"), ("b", "up")]), at(0), grace), Some(2));
        assert_eq!(seen.holding(&dropped, at(60), grace), Some(2));
        assert_eq!(
            seen.holding(&list(&[("a", "up"), ("b", "up")]), at(120), grace),
            Some(2)
        );
        assert_eq!(seen.holding(&dropped, at(180), grace), Some(2));
        // Down for good, it leaves the VM to the one that is up.
        assert_eq!(seen.holding(&dropped, at(780), grace), Some(1));
        assert_eq!(seen.holding(&list(&[("a", "down (no wg0)")]), at(840), grace), Some(0));
        assert_eq!(seen.holding(&list(&[]), at(900), grace), Some(0));
        // An answer without the list says nothing.
        assert_eq!(seen.holding(&serde_json::json!({ "ok": true }), at(900), grace), None);
    }

    /// An agent that has the gateways `kept` and `silent`: it refuses to take
    /// any down, and closes without an answer when asked about the second.
    fn stubborn_agent() -> Dial {
        use std::sync::atomic::{AtomicBool, Ordering};
        let late = Arc::new(AtomicBool::new(false));
        Arc::new(move || {
            let late = late.clone();
            let (ours, theirs) = UnixStream::pair()?;
            std::thread::spawn(move || {
                let mut s = theirs;
                let Ok(line) = bridge::read_line_unbuffered(&mut s) else {
                    return;
                };
                let req: serde_json::Value = serde_json::from_str(&line).unwrap();
                let answer = match (req["op"].as_str(), req["id"].as_str()) {
                    (Some("gw_list"), _) => {
                        let mut gateways = vec![
                            serde_json::json!({ "id": "kept", "state": "up" }),
                            serde_json::json!({ "id": "silent", "state": "up" }),
                        ];
                        if late.load(Ordering::SeqCst) {
                            gateways.push(serde_json::json!({ "id": "late", "state": "up" }));
                        }
                        serde_json::json!({ "ok": true, "gateways": gateways })
                    }
                    (Some("gw_up"), Some("late")) => {
                        late.store(true, Ordering::SeqCst);
                        return;
                    }
                    (Some("gw_down" | "gw_up"), Some("silent")) => return,
                    (Some("gw_down"), Some(id)) => {
                        serde_json::json!({ "ok": false, "error": format!("can't take {id} down") })
                    }
                    _ => serde_json::json!({ "ok": true }),
                };
                let _ = writeln!(s, "{answer}");
            });
            Ok(ours)
        })
    }

    #[test]
    fn a_gateway_is_forgotten_only_once_it_is_out_of_the_vm() {
        let _test = DAEMON_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-vmd-down-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = control_path(&dir);
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        std::thread::spawn(move || serve(l, stubborn_agent(), Arc::new(|| serde_json::json!({}))));
        let ask = |line: &str| {
            let mut s = UnixStream::connect(&path).unwrap();
            writeln!(s, "{line}").unwrap();
            let mut r = String::new();
            BufReader::new(s).read_line(&mut r).unwrap();
            serde_json::from_str::<serde_json::Value>(&r).unwrap()
        };
        for id in ["kept", "silent", "gone"] {
            assert_eq!(
                ask(&format!(r#"{{"op":"vmd_idle","id":"{id}","idle_s":900}}"#))["ok"],
                true
            );
            parents().insert(format!("in-{id}"), id.to_string());
        }
        let known = |id: &str| uses().contains_key(id) && parents().contains_key(&format!("in-{id}"));
        // The agent refuses: the gateway is still there, with its idle limit.
        let refused = ask(r#"{"op":"gw_down","id":"kept"}"#);
        assert_eq!(refused["error"], "can't take kept down");
        assert!(known("kept"));
        // It never answers: the client is told, and nothing is forgotten.
        let unanswered = ask(r#"{"op":"gw_down","id":"silent"}"#);
        assert_eq!(unanswered["ok"], false);
        assert!(
            unanswered["error"].as_str().unwrap().contains("doesn't answer"),
            "{unanswered}"
        );
        assert!(known("silent"));
        // An error for one the VM doesn't have: nothing is left to know.
        assert_eq!(ask(r#"{"op":"gw_down","id":"gone"}"#)["ok"], false);
        assert!(!uses().contains_key("gone") && !parents().contains_key("in-gone"));
        // The same for a `gw_up` with no answer, and for a request that is too long.
        let unanswered = ask(r#"{"op":"gw_up","id":"silent","parent":"kept"}"#);
        assert!(
            unanswered["error"].as_str().unwrap().contains("doesn't answer"),
            "{unanswered}"
        );
        assert!(!parents().contains_key("silent"), "do not reparent a live gateway");
        let lost = ask(r#"{"op":"gw_up","id":"late","parent":"kept"}"#);
        assert_eq!(lost["ok"], false);
        assert_eq!(lost["uncertain"], true);
        assert_eq!(parents().get("late").map(String::as_str), Some("kept"));
        forget("late");
        let long = ask(&format!(
            r#"{{"op":"gw_up","id":"big","pad":"{}"}}"#,
            "x".repeat(1 << 20)
        ));
        assert_eq!(long["ok"], false);
        assert_eq!(long["error"], "request too long");
        for id in ["kept", "silent"] {
            forget(id);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_long_log_keeps_its_last_lines() {
        let path = std::env::temp_dir().join(format!("cefiro-terminal-cap-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let mut vm = std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .unwrap();
        for i in 0..100 {
            writeln!(vm, "line {i:03}").unwrap();
        }
        cap_log(&path, 900, 50).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 900, "not over the limit");
        cap_log(&path, 899, 50).unwrap();
        writeln!(vm, "after").unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, "line 095\nline 096\nline 097\nline 098\nline 099\nafter\n");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn only_a_real_network_change_is_seen() {
        let sig = |addrs: &[(&str, &str)]| {
            let addrs: Vec<_> = addrs
                .iter()
                .map(|(n, ip)| (n.to_string(), ip.parse().unwrap()))
                .collect();
            signature_of(&addrs)
        };
        let home = [("lo0", "127.0.0.1"), ("en0", "192.168.1.20"), ("utun3", "10.8.0.2")];
        assert_eq!(sig(&home), "en0=192.168.1.20");
        // New privacy addresses, router advertisements and an adapter without
        // DHCP are not another network.
        let mut noisy = home.to_vec();
        noisy.extend([
            ("en0", "fe80::1"),
            ("en0", "2001:db8:1:1:aaaa::1"),
            ("en0", "fd12::1"),
            ("en7", "169.254.10.3"),
        ]);
        assert_eq!(sig(&noisy), sig(&home));
        assert_ne!(sig(&[("en0", "192.168.7.20")]), sig(&home));
        assert_ne!(sig(&[("en7", "192.168.1.20")]), sig(&home));
        assert_eq!(sig(&[("en0", "fe80::1")]), "", "no network");
        // IPv6 only, with NAT64: the IPv4 address is the same everywhere.
        let a = [("en0", "192.0.0.2"), ("en0", "2001:db8:1:1:aaaa::1")];
        let rotated = [
            ("en0", "192.0.0.2"),
            ("en0", "2001:db8:1:1:bbbb::2"),
            ("en0", "2001:db8:1:1:cccc::3"),
        ];
        let other = [("en0", "192.0.0.2"), ("en0", "2001:db8:2:1:aaaa::1")];
        assert_eq!(sig(&a), sig(&rotated));
        assert_ne!(sig(&a), sig(&other));
    }

    #[test]
    fn idle_gateways_go_down_only_when_unused() {
        let mut m = BTreeMap::new();
        let u = |idle_s, active, last| Use {
            idle_s,
            active,
            last,
            ..Use::new()
        };
        m.insert("never".to_string(), u(0, 0, 0));
        m.insert("busy".to_string(), u(60, 1, 0));
        m.insert("old".to_string(), u(60, 0, 100));
        m.insert("fresh".to_string(), u(60, 0, 150));
        let mut inside = BTreeMap::new();
        assert_eq!(idle_expired(&m, &inside, 170), vec!["old".to_string()]);
        // While another gateway is up inside it, it isn't idle: taking it
        // down would cut one that may never disconnect by itself.
        inside.insert("never".to_string(), "old".to_string());
        assert!(idle_expired(&m, &inside, 170).is_empty());
    }

    // These tests use the same process-wide daemon counters.
    static DAEMON_TEST: Mutex<()> = Mutex::new(());

    #[test]
    fn idle_transition_serializes_only_the_affected_gateway() {
        let _test = DAEMON_TEST.lock().unwrap_or_else(|e| e.into_inner());
        const GW: &str = "idle-race";
        let gate = transition(GW);
        let closing = gate.lock().unwrap();
        assert!(transition(GW).try_lock().is_err());
        assert!(transition("other-gateway").try_lock().is_ok());
        let (ready, waiting) = std::sync::mpsc::channel();
        let opener = std::thread::spawn(move || {
            ready.send(()).unwrap();
            Stream::open(GW)
        });
        waiting.recv().unwrap();
        assert!(!uses().contains_key(GW));
        drop(closing);
        let stream = opener.join().unwrap();
        {
            let mut u = uses();
            let entry = u.get_mut(GW).unwrap();
            entry.idle_s = 1;
            entry.last = 0;
            assert_eq!(entry.active, 1);
            assert!(!idle_expired(&u, &BTreeMap::new(), now_secs()).iter().any(|id| id == GW));
        }
        drop(stream);
        let state = uses().remove(GW).unwrap();
        assert_eq!(state.active, 0);
        assert!(state.last > 0);
    }

    #[test]
    fn a_stream_of_an_earlier_connection_leaves_the_new_one_alone() {
        let _test = DAEMON_TEST.lock().unwrap_or_else(|e| e.into_inner());
        const GW: &str = "reconnected";
        let old = Stream::open(GW);
        // Disconnected and connected again while its bridge is still closing.
        forget(GW);
        let new = Stream::open(GW);
        uses().get_mut(GW).unwrap().last = 0;
        drop(old);
        let now = uses()[GW].clone();
        assert_eq!((now.active, now.last), (1, 0), "the stream in use still counts");
        drop(new);
        assert_eq!(uses().remove(GW).unwrap().active, 0);
    }

    #[test]
    fn a_stream_keeps_the_gateways_it_goes_through() {
        let _test = DAEMON_TEST.lock().unwrap_or_else(|e| e.into_inner());
        parents().insert("inner.1".into(), "outer.1".into());
        parents().insert("deep.1".into(), "inner.1".into());
        assert_eq!(lineage("deep.1"), ["deep.1", "inner.1", "outer.1"]);
        {
            let mut u = uses();
            for id in ["outer.1", "inner.1"] {
                u.insert(
                    id.into(),
                    Use {
                        idle_s: 1,
                        ..Use::new()
                    },
                );
            }
        }
        let stream = Stream::open("deep.1");
        let expired = |inside: &BTreeMap<String, String>| idle_expired(&uses(), inside, now_secs() + 10);
        assert!(expired(&BTreeMap::new()).is_empty(), "every hop is in use");
        drop(stream);
        assert_eq!(expired(&BTreeMap::new()), ["inner.1", "outer.1"]);
        assert!(expired(&parents().clone()).is_empty(), "deep.1 is still up");
        forget("deep.1");
        assert_eq!(expired(&parents().clone()), ["inner.1"], "from the inside out");
        // Taking the outer one down forgets those inside it too.
        forget("outer.1");
        assert!(parents().is_empty());
        assert!(!uses().contains_key("inner.1") && !uses().contains_key("outer.1"));
        // A loop in what the agent reported never hangs.
        parents().insert("a".into(), "b".into());
        parents().insert("b".into(), "a".into());
        assert_eq!(lineage("a"), ["a", "b"]);
        forget("a");
        assert!(parents().is_empty());
    }

    #[test]
    fn daemon_requests_and_lock() {
        let _test = DAEMON_TEST.lock().unwrap_or_else(|e| e.into_inner());
        LAST_USE.store(0, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-vmd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let _ = std::fs::remove_file(lock_path(&dir));
        assert_eq!(lock_holder(&dir), LockHolder::Free, "no lock file yet");
        let a = lock(&dir).unwrap();
        assert!(a.is_some());
        let me = std::process::id() as i32;
        assert_eq!(lock_holder(&dir), LockHolder::Daemon(Some(me)), "found by its pid");
        assert!(lock(&dir).unwrap().is_none(), "second daemon must not start");
        assert_eq!(
            lock_holder(&dir),
            LockHolder::Daemon(Some(me)),
            "the loser keeps the pid"
        );
        drop(a);
        assert_eq!(lock_holder(&dir), LockHolder::Free);
        // A stale pid from an earlier daemon is overwritten, not appended.
        std::fs::write(lock_path(&dir), "123456789\n").unwrap();
        let b = lock(&dir).unwrap();
        assert!(b.is_some());
        assert_eq!(std::fs::read_to_string(lock_path(&dir)).unwrap(), format!("{me}\n"));
        drop(b);

        let path = control_path(&dir);
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let dial: Dial = Arc::new(|| {
            let (ours, theirs) = UnixStream::pair()?;
            std::thread::spawn(move || {
                let mut s = theirs;
                let line = bridge::read_line_unbuffered(&mut s).unwrap();
                writeln!(s, r#"{{"ok":true,"echo":{line}}}"#).unwrap();
            });
            Ok(ours)
        });
        std::thread::spawn(move || serve(l, dial, Arc::new(|| serde_json::json!({"cpus": 2}))));
        let ask = |line: &str| {
            let mut s = UnixStream::connect(&path).unwrap();
            writeln!(s, "{line}").unwrap();
            let mut r = String::new();
            BufReader::new(s).read_line(&mut r).unwrap();
            serde_json::from_str::<serde_json::Value>(&r).unwrap()
        };
        assert_eq!(ask(r#"{"op":"vmd_status"}"#)["cpus"], 2);
        assert_eq!(ask(r#"{"op":"gw_list"}"#)["echo"]["op"], "gw_list");
        assert_eq!(LAST_USE.load(Ordering::Relaxed), 0, "polling must not count as use");
        assert_eq!(ask(r#"{"op":"connect","gw":"a"}"#)["echo"]["op"], "connect");
        assert!(LAST_USE.load(Ordering::Relaxed) > 0);
        assert_eq!(ask(r#"{"op":"vmd_idle","id":"a","idle_s":600}"#)["ok"], true);
        for _ in 0..100 {
            if uses()["a"].active == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        let a = uses()["a"].clone();
        assert_eq!((a.idle_s, a.active), (600, 0), "the stream was counted and released");

        // `transitions` deduplicates (no self-deadlock when id == parent) and sorts canonically.
        let pair = transitions(["z-gw", "a-gw", "z-gw"]);
        assert_eq!(pair.len(), 2);
        assert!(Arc::ptr_eq(&pair[0], &transition("a-gw")));
        assert!(Arc::ptr_eq(&pair[1], &transition("z-gw")));

        // `gw_up` with a parent waits on `transition(parent)` before updating `PARENTS` and dialing.
        let parent_gate = transition("outer-race");
        let parent_guard = parent_gate.lock().unwrap();
        let path_up = path.clone();
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let up_thread = std::thread::spawn(move || {
            let mut s = UnixStream::connect(&path_up).unwrap();
            writeln!(s, r#"{{"op":"gw_up","id":"inner-race","parent":"outer-race"}}"#).unwrap();
            started_tx.send(()).unwrap();
            let mut r = String::new();
            BufReader::new(s).read_line(&mut r).unwrap();
            serde_json::from_str::<serde_json::Value>(&r).unwrap()
        });
        started_rx.recv().unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(
            !parents().contains_key("inner-race"),
            "gw_up must wait for transition(parent)"
        );
        drop(parent_guard);
        assert_eq!(up_thread.join().unwrap()["ok"], true);
        assert_eq!(parents().get("inner-race").map(String::as_str), Some("outer-race"));

        // `gw_up` without a parent clears any stale parent entry.
        assert_eq!(ask(r#"{"op":"gw_up","id":"inner-race"}"#)["ok"], true);
        assert!(!parents().contains_key("inner-race"));

        // `gw_down` serializes on `transition(id)` and forgets `id` and its children.
        assert_eq!(
            ask(r#"{"op":"gw_up","id":"inner-race","parent":"outer-race"}"#)["ok"],
            true
        );
        assert_eq!(ask(r#"{"op":"gw_down","id":"outer-race"}"#)["ok"], true);
        assert!(!parents().contains_key("inner-race"));

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// While the agent creates a gateway inside another one, streams through
    /// the outer one still open; if it fails, nothing is left registered.
    #[test]
    fn a_nested_gateway_does_not_block_its_parent() {
        let _test = DAEMON_TEST.lock().unwrap_or_else(|e| e.into_inner());
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-vmd-nest-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = control_path(&dir);
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        let (asked_tx, asked_rx) = std::sync::mpsc::channel::<()>();
        let (go_tx, go_rx) = std::sync::mpsc::channel::<()>();
        let (asked_tx, go_rx) = (Mutex::new(asked_tx), Arc::new(Mutex::new(go_rx)));
        let dial: Dial = Arc::new(move || {
            let (ours, theirs) = UnixStream::pair()?;
            let (asked, go) = (asked_tx.lock().unwrap().clone(), go_rx.clone());
            std::thread::spawn(move || {
                let mut s = theirs;
                let line = bridge::read_line_unbuffered(&mut s).unwrap();
                if serde_json::from_str::<serde_json::Value>(&line).unwrap()["op"] == "gw_list" {
                    writeln!(s, r#"{{"ok":true,"gateways":[]}}"#).unwrap();
                    return;
                }
                asked.send(()).unwrap();
                go.lock().unwrap().recv().unwrap();
                writeln!(s, r#"{{"ok":false,"error":"no"}}"#).unwrap();
            });
            Ok(ours)
        });
        std::thread::spawn(move || serve(l, dial, Arc::new(|| serde_json::json!({}))));
        let up = std::thread::spawn(move || {
            let mut s = UnixStream::connect(&path).unwrap();
            writeln!(s, r#"{{"op":"gw_up","id":"nest-in","parent":"nest-out"}}"#).unwrap();
            let mut r = String::new();
            BufReader::new(s).read_line(&mut r).unwrap();
            r
        });
        asked_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        assert_eq!(parents().get("nest-in").map(String::as_str), Some("nest-out"));
        let (open_tx, open_rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            drop(Stream::open("nest-out"));
            open_tx.send(())
        });
        let opened = open_rx.recv_timeout(Duration::from_secs(10));
        go_tx.send(()).unwrap();
        assert!(up.join().unwrap().contains("\"ok\":false"));
        opened.expect("a stream through the parent must not wait for its child");
        assert!(!parents().contains_key("nest-in"), "it never came up");
        forget("nest-out");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn gateways_that_dropped() {
        let list = serde_json::json!({"ok": true, "gateways": [
            {"id": "a", "state": "up"},
            {"id": "b", "state": "down (no wg0)"},
            {"id": "c", "state": "connecting"},
        ]});
        assert_eq!(down_gateways(&list), BTreeSet::from(["b".to_string()]));
        assert!(down_gateways(&serde_json::json!({"ok": true})).is_empty());
    }
}
