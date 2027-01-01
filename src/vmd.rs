//! Gateways that run inside the gateway micro-VM (WireGuard, OpenVPN,
//! openconnect, openfortivpn, IPsec).
//!
//! The VM is owned by a separate background process, `cefiro-terminal --vmd` (the
//! daemon of `vm/vmm`), so closing Cefiro Terminal does not cut the tunnels. This module
//! is the app's side:
//!
//! - [`connect`]: what `gateway::connect` calls for a VM gateway. Starts the
//!   daemon if needed, brings the gateway up with its configuration from the
//!   Keychain, waits for the tunnel (asking in the tab for the OTP codes or
//!   push approvals the VPN wants) and returns a stream opened inside it.
//!   A VPN that hangs from another VPN in the sidebar goes out through it:
//!   the outer ones come up first ([`vm_chain`]), each inside the one above
//!   it (`gw_up` with `parent`).
//! - [`console_session`]: the tab of "Connect" in the Gateways menu.
//! - [`states`]: tunnel states for the sidebar, polled in the background
//!   while the daemon runs (never starts it).
//! - [`restart`] and [`reconnect_quietly`]: Settings' Restart VM (also to
//!   apply new resources), which connects again the gateways that were up.
//! - [`stats`]: the VM's load, for Settings' Monitoring charts
//!   ([`crate::vm_monitor`]).
//! - [`tunnel_log`]: a tunnel's log with its traffic, WireGuard handshake
//!   and round-trip time ([`Latency`]).
//!
//! The VM's agent says what it can do in its `ping` answer ([`AgentCaps`]):
//! a VM started by an older version (protocol 1) gets requests as it knows
//! them, and what it cannot do (a VPN inside another, routing rules) fails
//! with a clear error instead of being ignored. A list the VM doesn't answer
//! says nothing about its tunnels ([`vm_gateways`]): a gateway is gone only
//! when a list that arrived doesn't have it.
//! - [`run_daemon`]: entry point of `cefiro-terminal --vmd`.
//! - [`stop_for_update`]: stops the daemon for good once an update has
//!   swapped in the new app (the new app must not keep talking to the old
//!   daemon), also one still booting (found through `vmd.lock`). From then on
//!   no daemon starts until Cefiro Terminal reopens, unless the install fails
//!   ([`release_update_hold`]).
//!
//! Configurations and passwords never touch `profiles.toml`: they are in the
//! Keychain under `gateway:<id>` (WireGuard/OpenVPN configuration, or the
//! IPsec CA and certificate) and `gateway:<id>:password`.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

use cefiro_terminal_vmm::{daemon, vpn};
use serde_json::{Value, json};

use crate::gateway::{Gateway, GatewayKind};
use crate::proxy::Stream;
use crate::ssh::{Tty, sanitize_server_text};

/// How long the VM start may take.
const START_TIMEOUT: Duration = Duration::from_secs(120);
/// How long a tunnel gets to come up.
const TUNNEL_TIMEOUT: Duration = Duration::from_secs(60);

pub fn base() -> PathBuf {
    daemon::default_base()
}

fn control() -> PathBuf {
    #[cfg(test)]
    if let Some(fake) = tests::FAKE_VM.with_borrow(Clone::clone) {
        return fake;
    }
    daemon::control_path(&base())
}

/// Keychain accounts of a VM gateway.
pub fn config_account(id: &str) -> String {
    format!("gateway:{id}")
}

pub fn password_account(id: &str) -> String {
    format!("gateway:{id}:password")
}

/// Keychain account of a gateway's other secrets ([`vpn::VpnSecrets`]: OTP
/// token seed, client certificate, pre-shared key…).
pub fn secrets_account(id: &str) -> String {
    format!("gateway:{id}:secrets")
}

/// `Err` if the Keychain is locked or access was denied: not the same as
/// having no secrets.
pub fn load_secrets(id: &str) -> Result<vpn::VpnSecrets, String> {
    Ok(crate::keychain::try_get(&secrets_account(id))?
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

/// Keeps in the Keychain the next counter of gateway `id`'s HOTP token,
/// unless the token was changed or is already further on.
fn save_hotp_counter(id: &str, token: &str, counter: u64) -> Result<(), String> {
    crate::keychain::try_update(&secrets_account(id), |json| {
        let mut secrets: vpn::VpnSecrets = serde_json::from_str(&json).ok()?;
        if !vpn::same_hotp_token(&secrets.token, token) {
            return None;
        }
        secrets.token = vpn::hotp_advanced(&secrets.token, counter)?;
        serde_json::to_string(&secrets).ok()
    })
}

/// For the gateway editor, which is about to save the HOTP token it `loaded`
/// without changes: the one in the Keychain (`current`, its JSON), which a
/// connection may have advanced since.
pub fn current_hotp_token(loaded: &str, current: Option<String>) -> String {
    current
        .and_then(|json| serde_json::from_str::<vpn::VpnSecrets>(&json).ok())
        .map(|s| s.token)
        .filter(|t| vpn::same_hotp_token(t, loaded))
        .unwrap_or_else(|| loaded.to_string())
}

/// Entry point of `cefiro-terminal --vmd`: runs the daemon and exits.
pub fn run_daemon() -> ! {
    let s = crate::settings::get();
    let cfg = daemon::DaemonConfig {
        base: base(),
        cpus: s.vm_cpus.clamp(1, 8),
        memory_mib: s.vm_memory_mib.clamp(256, 4096),
        idle_exit: Duration::from_secs(600),
    };
    match daemon::run(cfg) {
        Ok(()) => std::process::exit(0),
        Err(e) => {
            eprintln!("cefiro-terminal --vmd: {e}");
            std::process::exit(1)
        }
    }
}

const FAST_TIMEOUT: Duration = Duration::from_secs(5);
const CMD_TIMEOUT: Duration = Duration::from_secs(30);

/// One request on a fresh control connection with an explicit timeout;
/// `{"ok":false}` is an error, in the interface language.
pub fn request_timeout(req: &Value, timeout: Duration) -> Result<Value, String> {
    request_raw(req, timeout).map_err(|e| crate::vm_text::translate(&e))
}

/// [`request_timeout`] with the VM's error as it wrote it, in English.
fn request_raw(req: &Value, timeout: Duration) -> Result<Value, String> {
    checked_reply(exchange(req, timeout)?)
}

/// A refusal is a valid reply. Only transport failures leave completion unknown.
fn exchange(req: &Value, timeout: Duration) -> Result<Value, String> {
    let mut s = UnixStream::connect(control()).map_err(|e| tr!("the gateway VM isn't running ({e})", e = e))?;
    s.set_read_timeout(Some(timeout)).ok();
    s.set_write_timeout(Some(timeout)).ok();
    writeln!(s, "{req}").map_err(|e| e.to_string())?;
    let mut line = String::new();
    let read = BufReader::new(s)
        .take(1 << 20)
        .read_line(&mut line)
        .map_err(|e| match e.kind() {
            // What a read that ran out of time gives.
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => {
                tr!("the gateway VM didn't answer in {} s", timeout.as_secs())
            }
            _ => e.to_string(),
        })?;
    if read == 0 {
        return Err(tr!("the gateway VM closed the connection without answering").into());
    }
    serde_json::from_str(&line).map_err(|_| tr!("invalid answer from the VM").to_string())
}

fn checked_reply(v: Value) -> Result<Value, String> {
    if v["ok"] == true {
        Ok(v)
    } else {
        Err(v["error"].as_str().unwrap_or(tr!("unknown error")).to_string())
    }
}

/// One request on a fresh control connection; `{"ok":false}` is an error.
pub fn request(req: &Value) -> Result<Value, String> {
    request_timeout(req, CMD_TIMEOUT)
}

/// What the running VM's agent can do, from its `ping` answer. Agents of
/// protocol 1 answer with their version only.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AgentCaps {
    pub protocol: u32,
    pub features: Vec<String>,
}

impl AgentCaps {
    fn from_ping(v: &Value) -> AgentCaps {
        AgentCaps {
            protocol: v["protocol"]
                .as_u64()
                .map_or(1, |p| u32::try_from(p).unwrap_or(u32::MAX)),
            features: v["features"]
                .as_array()
                .map(|a| a.iter().filter_map(|f| f.as_str().map(String::from)).collect())
                .unwrap_or_default(),
        }
    }

    pub fn has(&self, feature: &str) -> bool {
        self.features.iter().any(|f| f == feature)
    }

    /// `Err` when the agent lacks `feature`, which gateway `name` needs.
    fn require(&self, feature: &str, name: &str) -> Result<(), String> {
        if self.has(feature) {
            Ok(())
        } else {
            Err(tr!(
                "the gateway VM is from an older version of Cefiro Terminal and can't run the VPN “{}” as it is set up: restart the VM in Settings › VPN gateways",
                name
            ))
        }
    }
}

/// Asks the running VM what its agent can do.
fn agent_caps() -> Result<AgentCaps, String> {
    request_timeout(&json!({ "op": "ping" }), FAST_TIMEOUT).map(|v| AgentCaps::from_ping(&v))
}

/// A setting the VM code rejected, in the interface language.
fn vpn_error(e: vpn::VpnError) -> String {
    crate::vm_text::translate(&e.message)
}

fn running() -> bool {
    request_timeout(&json!({ "op": "ping" }), Duration::from_secs(2)).is_ok()
}

/// Why the daemon that runs doesn't serve this app, if it said so: it belongs
/// to another copy of Cefiro Terminal, and waiting for it won't help.
fn refused() -> Option<String> {
    let mut s = UnixStream::connect(control()).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(2))).ok()?;
    let _ = writeln!(s, r#"{{"op":"ping"}}"#);
    let mut line = String::new();
    BufReader::new(s).take(1 << 16).read_line(&mut line).ok()?;
    let v: Value = serde_json::from_str(&line).ok()?;
    (v["refused"] == true).then(|| crate::vm_text::translate(v["error"].as_str().unwrap_or_default()))
}

fn log_path() -> PathBuf {
    base().join("vmd.log")
}

fn log_size() -> u64 {
    std::fs::metadata(log_path()).map_or(0, |m| m.len())
}

fn last_log_line_since(offset: u64) -> Option<String> {
    let mut f = std::fs::File::open(log_path()).ok()?;
    let len = f.metadata().ok()?.len();
    if len <= offset {
        return None;
    }
    let start = offset.max(len.saturating_sub(64 * 1024));
    f.seek(SeekFrom::Start(start)).ok()?;
    let mut text = String::new();
    f.read_to_string(&mut text).ok()?;
    text.lines()
        .rev()
        .find(|l| !l.trim().is_empty())
        .map(|l| crate::vm_text::translate_line(&sanitize_server_text(l)))
}

/// Set while an update replaces the app ([`stop_for_update`]): no daemon may
/// start until Cefiro Terminal reopens as the new version.
static UPDATING: AtomicBool = AtomicBool::new(false);
/// Held while spawning a daemon, and while [`UPDATING`] is set, so no spawn
/// slips in between.
static SPAWN: Mutex<()> = Mutex::new(());
/// The daemon this app spawned last (0: none), until it is reaped. It may
/// not hold `vmd.lock` yet.
static SPAWNED: AtomicI32 = AtomicI32::new(0);

fn updating() -> bool {
    UPDATING.load(Ordering::Acquire)
}

fn updating_error() -> String {
    tr!("Cefiro Terminal is installing an update. The gateway VM starts again when Cefiro Terminal reopens.").into()
}

/// Lets the VM start again after an update that didn't install.
pub fn release_update_hold() {
    let _spawn = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
    UPDATING.store(false, Ordering::Release);
}

/// A daemon this app spawned: reaped on a thread of its own once the start
/// ends, however it ends, so it never lingers as a zombie.
struct Spawned(Option<std::process::Child>);

impl Spawned {
    /// It has exited (and is reaped): its exit status.
    fn exited(&mut self) -> Option<std::process::ExitStatus> {
        let status = self.0.as_mut()?.try_wait().ok().flatten()?;
        if let Some(c) = self.0.take() {
            forget_spawned(c.id());
        }
        Some(status)
    }
}

impl Drop for Spawned {
    fn drop(&mut self) {
        if let Some(mut c) = self.0.take() {
            let _ = std::thread::Builder::new().name("vmd-reaper".into()).spawn(move || {
                let _ = c.wait();
                forget_spawned(c.id());
            });
        }
    }
}

fn forget_spawned(pid: u32) {
    if let Ok(pid) = i32::try_from(pid) {
        let _ = SPAWNED.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire);
    }
}

/// The daemon this app spawned, while it runs.
fn spawned_daemon() -> Option<libc::pid_t> {
    let pid = SPAWNED.load(Ordering::Acquire);
    if pid > 1 && alive(pid) {
        return Some(pid);
    }
    let _ = SPAWNED.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Acquire);
    None
}

/// Whether process `pid` still runs. A child of this app that has exited is
/// reaped here and counts as gone (`kill(pid, 0)` succeeds on a zombie); a
/// process of another user (`EPERM`) counts as running.
fn alive(pid: libc::pid_t) -> bool {
    if pid <= 1 {
        return false;
    }
    match unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) } {
        r if r == pid => return false,
        0 => return true,
        _ => {}
    }
    let found = unsafe { libc::kill(pid, 0) } == 0;
    found || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

/// Sends `sig` to the process group `pid` leads (the daemon calls `setsid`,
/// and gvproxy is in its group), or to `pid` alone if it leads none.
fn signal_group(pid: libc::pid_t, sig: libc::c_int) {
    if pid <= 1 {
        return;
    }
    unsafe {
        if libc::getpgid(pid) == pid {
            libc::killpg(pid, sig);
        } else {
            libc::kill(pid, sig);
        }
    }
}

/// Whether somebody is starting the daemon, and the signal that it stopped
/// doing so.
type StartGate = (Mutex<bool>, Condvar);

/// Single-flight guard so multiple tabs starting concurrently spawn at most one
/// `cefiro-terminal --vmd` daemon.
fn start_gate() -> &'static StartGate {
    static GATE: StartGate = (Mutex::new(false), Condvar::new());
    &GATE
}

/// The one that starts the daemon, until it is dropped.
struct StartLeader(&'static StartGate);
impl Drop for StartLeader {
    fn drop(&mut self) {
        let (lock, cv) = self.0;
        *lock.lock().unwrap_or_else(|e| e.into_inner()) = false;
        cv.notify_all();
    }
}

/// Takes the lead of the VM's start, or waits for whoever has it: `Ok(None)`
/// once the VM runs, `Ok(Some(_))` when this caller is the one to start it.
/// If the one starting it gives up (its tab closed, the start failed), one of
/// those waiting takes over and the others wait for that one. `stop` says
/// why to stop waiting, if so.
fn lead_start(
    gate: &'static StartGate,
    running: &dyn Fn() -> bool,
    progress: &dyn Fn(&str),
    stop: &dyn Fn() -> Option<String>,
) -> Result<Option<StartLeader>, String> {
    let (lock, cv) = gate;
    let wait_start = Instant::now();
    let mut starting = lock.lock().unwrap_or_else(|e| e.into_inner());
    if *starting {
        progress(tr!("Waiting for the gateway VM to start…"));
    }
    while *starting {
        if let Some(why) = stop() {
            return Err(why);
        }
        if running() {
            return Ok(None);
        }
        if wait_start.elapsed() > START_TIMEOUT {
            return Err(tr!("the gateway VM doesn't start (see {})", log_path().display()));
        }
        let (guard, _) = cv
            .wait_timeout(starting, Duration::from_millis(250))
            .unwrap_or_else(|e| e.into_inner());
        starting = guard;
    }
    *starting = true;
    Ok(Some(StartLeader(gate)))
}

/// Starts the daemon unless it is already running, and waits for it. Never
/// while an update is being installed ([`stop_for_update`]).
fn ensure_running_cancelable(progress: &dyn Fn(&str), cancelled: &dyn Fn() -> bool) -> Result<(), String> {
    if updating() {
        return Err(updating_error());
    }
    if running() {
        return Ok(());
    }
    let stop = || {
        if cancelled() {
            Some(tr!("VM start cancelled").to_string())
        } else {
            updating().then(updating_error)
        }
    };
    let Some(_leader) = lead_start(start_gate(), &running, progress, &stop)? else {
        return Ok(());
    };
    if running() {
        return Ok(());
    }
    if let Some(why) = refused() {
        return Err(why);
    }
    progress(tr!("Starting the gateway VM…"));
    daemon::ensure_private_dir(&base())?;
    let initial_log_offset = log_size();
    let spawn_daemon = || -> Result<Spawned, String> {
        use std::os::unix::fs::OpenOptionsExt;
        let log = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(log_path())
            .map_err(|e| format!("{}: {e}", log_path().display()))?;
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("--vmd")
            .stdin(std::process::Stdio::null())
            .stdout(log.try_clone().map_err(|e| e.to_string())?)
            .stderr(log);
        // Its own session: it must outlive Cefiro Terminal and ignore its terminal.
        unsafe {
            std::os::unix::process::CommandExt::pre_exec(&mut cmd, || {
                libc::setsid();
                Ok(())
            });
        }
        // Checked and spawned at once: `stop_for_update` can't miss it.
        let _spawn = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        if updating() {
            return Err(updating_error());
        }
        let c = cmd.spawn().map_err(|e| tr!("can't start the VM: {e}", e = e))?;
        SPAWNED.store(i32::try_from(c.id()).unwrap_or(0), Ordering::Release);
        Ok(Spawned(Some(c)))
    };
    let mut child = spawn_daemon()?;
    let mut respawns = 0u8;
    let start = Instant::now();
    let mut shown = String::new();
    loop {
        if running() {
            refresh_states();
            return Ok(());
        }
        if cancelled() {
            return Err(tr!("VM start cancelled").into());
        }
        if updating() {
            return Err(updating_error());
        }
        if let Some(status) = child.exited() {
            if running() {
                refresh_states();
                return Ok(());
            }
            if !status.success() {
                let why = last_log_line_since(initial_log_offset).unwrap_or_else(|| status.to_string());
                return Err(tr!("the gateway VM doesn't start: {why}", why = why));
            }
            // Exit status 0 means another daemon held `vmd.lock` when this one started.
            // If that lock is now free, re-spawn instead of sleeping for START_TIMEOUT.
            if daemon::lock_holder(&base()) == daemon::LockHolder::Free && respawns < 3 {
                respawns += 1;
                child = spawn_daemon()?;
            }
        }
        if start.elapsed() > START_TIMEOUT {
            return Err(tr!("the gateway VM doesn't start (see {})", log_path().display()));
        }
        if let Some(line) = last_log_line_since(initial_log_offset)
            && line != shown
        {
            progress(&format!("VM: {line}"));
            shown = line;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// What an IPsec gateway keeps in the Keychain besides its password: the
/// CA that signs the server certificate and the client certificate (PKCS#12,
/// base64), both optional.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct IpsecFiles {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub ca: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub p12: String,
}

impl IpsecFiles {
    /// `Err` if the Keychain is locked or access was denied.
    pub fn load(id: &str) -> Result<IpsecFiles, String> {
        Ok(crate::keychain::try_get(&config_account(id))?
            .and_then(|s| serde_json::from_str(&s).ok())
            .unwrap_or_default())
    }
}

/// The `vpn` object of the `gw_up` request for a gateway, from its Keychain
/// entries, as the VM's agent takes it.
fn vpn_request(gw: &Gateway, caps: &AgentCaps) -> Result<Value, String> {
    // The tests' VM doesn't need a WireGuard configuration.
    #[cfg(test)]
    if tests::FAKE_VM.with_borrow(Option::is_some) && matches!(gw.kind, GatewayKind::Wireguard {}) {
        return Ok(vpn::wireguard_request(&gw.id));
    }
    let password = || crate::keychain::try_get(&password_account(&gw.id)).map(|o| o.unwrap_or_default());
    let config = || match crate::keychain::try_get(&config_account(&gw.id))? {
        Some(c) => Ok(c),
        None => Err(tr!(
            "the gateway “{}” has no configuration: import it in the gateway",
            gw.name
        )),
    };
    let secrets = || load_secrets(&gw.id);
    match &gw.kind {
        GatewayKind::Wireguard {} => Ok(vpn::wireguard_request(&config()?)),
        GatewayKind::Openvpn { user, options } => {
            vpn::openvpn_request_with(&config()?, user, &password()?, options, &secrets()?).map_err(vpn_error)
        }
        GatewayKind::Openconnect {
            protocol,
            server,
            user,
            authgroup,
            saml,
            options,
        } => {
            let mut req =
                vpn::openconnect_request(protocol, server, user, &password()?, authgroup).map_err(vpn_error)?;
            vpn::openconnect_options(&mut req, options, &secrets()?).map_err(vpn_error)?;
            if *saml {
                vpn::openconnect_saml(req).map_err(vpn_error)
            } else {
                Ok(req)
            }
        }
        GatewayKind::Fortivpn {
            server,
            user,
            trusted_cert,
            saml,
            options,
        } => {
            let mut req = if *saml {
                vpn::openfortivpn_request(server, "", "", trusted_cert)
            } else {
                vpn::openfortivpn_request(server, user, &password()?, trusted_cert)
            }
            .map_err(vpn_error)?;
            vpn::openfortivpn_options(&mut req, options, &secrets()?).map_err(vpn_error)?;
            Ok(req)
        }
        GatewayKind::Ipsec {
            server,
            remote_id,
            user,
            cert,
            options,
        } => {
            use base64::Engine;
            let files = IpsecFiles::load(&gw.id)?;
            let password = password()?;
            let secrets = secrets()?;
            let p12 = base64::engine::general_purpose::STANDARD
                .decode(files.p12.as_bytes())
                .unwrap_or_default();
            let auth = if options.ikev1 {
                vpn::IpsecAuth::Xauth {
                    psk: &secrets.psk,
                    user,
                    password: &password,
                }
            } else if options.psk {
                vpn::IpsecAuth::Psk { secret: &secrets.psk }
            } else if *cert && options.cert_eap {
                vpn::IpsecAuth::CertificateEap {
                    id: &options.local_id,
                    p12: &p12,
                    p12_password: &secrets.key_password,
                    user,
                    password: &password,
                }
            } else if *cert {
                // Earlier versions kept the certificate's password as the gateway's.
                let p12_password = if secrets.key_password.is_empty() {
                    &password
                } else {
                    &secrets.key_password
                };
                vpn::IpsecAuth::Certificate {
                    id: user,
                    p12: &p12,
                    password: p12_password,
                }
            } else {
                vpn::IpsecAuth::Eap {
                    user,
                    password: &password,
                }
            };
            // The VM writes the swanctl.conf from typed settings; an older one
            // takes it made here, by the same code.
            if caps.has(vpn::proto::FEATURE_IPSEC_SPEC) {
                vpn::ipsec_request_typed(server, remote_id, &auth, Some(&files.ca), options)
            } else {
                vpn::ipsec_request_with(server, remote_id, &auth, Some(&files.ca), options)
            }
            .map_err(vpn_error)
        }
        _ => Err(tr!("not a VM gateway").into()),
    }
}

/// Name of the gateway inside the VM: its id plus a fingerprint of its
/// configuration, of the gateway it goes through (`parent`, its name in the
/// VM) and of its routing, so an edited gateway, or one whose outer VPN
/// changed, is recreated. Without either it is the fingerprint of the
/// configuration alone, as in earlier versions.
fn vm_id(gw: &Gateway, req: &Value, parent: Option<&str>) -> String {
    let req = &vpn::without_hotp_counter(req);
    let fingerprint = if parent.is_none() && gw.routing.is_default() {
        vpn::fingerprint(req)
    } else {
        vpn::fingerprint(&json!({ "vpn": req, "parent": parent, "routing": gw.routing }))
    };
    format!("{}.{fingerprint}", gw.id)
}

/// The `gw_up` request that creates gateway `id` in the VM.
fn up_request(id: &str, vpn: Value, parent: Option<&str>, routing: &vpn::proto::routing::Routing) -> Value {
    let mut req = json!({ "op": "gw_up", "id": id, "vpn": vpn });
    if let Some(parent) = parent {
        req["parent"] = parent.into();
    }
    if !routing.is_default() {
        req["routing"] = serde_json::to_value(routing).unwrap_or_default();
    }
    req
}

/// The VM gateways a connection through `gw` brings up, outermost first and
/// ending with `gw`: a VPN that hangs from another goes out through it. Only
/// VPNs of the VM can hold one (a VPN never goes out through a proxy or an
/// SSH jump host, which run on the Mac), without repeating any and at most
/// [`vpn::proto::MAX_NESTING`] deep.
fn vm_chain(gw: &Gateway) -> Result<Vec<&Gateway>, String> {
    let hops = gw.hops();
    let mut seen = std::collections::HashSet::new();
    for g in &hops {
        if let Some(why) = g.problem() {
            return Err(why);
        }
        if !g.kind.in_vm() {
            return Err(tr!(
                "the VPN “{}” is inside the gateway “{}”: a VPN can only go inside other VPNs of the gateway VM",
                gw.name,
                g.name
            ));
        }
        if !seen.insert(g.id.as_str()) {
            return Err(tr!("the gateway “{}” goes through itself", g.name));
        }
    }
    if hops.len() > vpn::proto::MAX_NESTING {
        return Err(tr!(
            "the VPN “{}” is inside too many VPNs: at most {} can go inside one another",
            gw.name,
            vpn::proto::MAX_NESTING
        ));
    }
    Ok(hops)
}

/// `gw` with the gateways above it in the sidebar (`via`), when it comes
/// without them (the Gateways menu, Restart VM). Blocking: reads
/// `profiles.toml`.
fn with_route(gw: Gateway) -> Gateway {
    if gw.via.is_some() || gw.group.is_none() {
        return gw;
    }
    let via = crate::profiles::Store::load()
        .ok()
        .and_then(|s| s.gateway_chain(Some(&gw.id)))
        .filter(|g| g.id == gw.id)
        .and_then(|g| g.via);
    Gateway { via, ..gw }
}

/// Whether a VM gateway id (`<gw_id>.<fingerprint>`) belongs to gateway `gw_id`.
fn vm_id_matches(vm_gid: &str, gw_id: &str) -> bool {
    vm_gid.rsplit_once('.').is_some_and(|(base, _)| base == gw_id)
}

/// The gateways in the VM, as its `gw_list` gives them. `Err` when the VM
/// didn't tell, which says nothing about the tunnels: a gateway is gone only
/// when a list that arrived doesn't have it.
fn vm_gateways() -> Result<Vec<Value>, String> {
    request_timeout(&json!({ "op": "gw_list" }), FAST_TIMEOUT)?["gateways"]
        .as_array()
        .cloned()
        .ok_or_else(|| tr!("invalid answer from the VM").to_string())
}

/// [`vm_gateways`], asked once more if the first time fails: for what is
/// decided from one answer.
fn vm_gateways_twice() -> Result<Vec<Value>, String> {
    vm_gateways().or_else(|_| vm_gateways())
}

/// After a lost reply check the exact generation once, never replay creation.
/// A known refusal must not be hidden by a stale entry in the list.
fn created(
    id: &str,
    reply: Result<Value, String>,
    list: impl FnOnce() -> Result<Vec<Value>, String>,
) -> Result<(), String> {
    let uncertain = reply.is_err() || reply.as_ref().is_ok_and(|v| v["uncertain"] == true);
    match reply.and_then(checked_reply) {
        Ok(_) => Ok(()),
        Err(_)
            if uncertain
                && list().is_ok_and(|gs| {
                    gs.iter()
                        .any(|g| g["id"] == id && g["state"].as_str().is_some_and(|s| !s.starts_with("down")))
                }) =>
        {
            Ok(())
        }
        Err(e) => Err(crate::vm_text::translate(&e)),
    }
}

/// How many lists in a row may fail while a tunnel comes up before the
/// connection gives up on the VM.
const LIST_TRIES: u8 = 3;

/// What the VPN client asks the user while connecting, and the lines it
/// logged just before (they usually explain it: "Enter your OTP code").
pub struct Question {
    /// The name of the gateway that asks (with VPNs inside one another, it
    /// may not be the one the tab connects).
    pub gateway: String,
    pub prompt: String,
    pub context: Vec<String>,
    /// Whether the answer should not be echoed (passwords).
    pub secret: bool,
}

impl Question {
    fn new(gateway: &str, prompt: &str, log: &[String]) -> Question {
        let prompt = sanitize_server_text(prompt);
        // The last few log lines that are not the agent noting old answers.
        let context: Vec<String> = log
            .iter()
            .rev()
            .filter(|l| !l.ends_with("(answered)") && !l.trim().is_empty())
            .take(2)
            .map(|l| crate::vm_text::translate_line(&sanitize_server_text(l)))
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        const SECRET: [&str; 13] = [
            "password",
            "passcode",
            "passphrase",
            "contraseña",
            "pin",
            "otp",
            "token",
            "code",
            "challenge",
            "response",
            "secret",
            "mfa",
            "2fa",
        ];
        let secret_in = |text: &str| SECRET.iter().any(|w| text.contains(w));
        let lower = prompt.to_lowercase();
        // The log only decides when the question itself does not say: "Please
        // enter your username and password" comes before "Username:" too.
        let asks_who = ["username", "user name", "login", "usuario", "email", "e-mail"]
            .iter()
            .any(|w| lower.contains(w));
        let secret = secret_in(&lower) || (!asks_who && secret_in(&context.join(" ").to_lowercase()));
        Question {
            gateway: gateway.to_string(),
            prompt,
            context,
            secret,
        }
    }
}

/// What gateway `id` logged in the VM, as it wrote it (show it through
/// `vm_text::translate_line`).
fn gateway_log(id: &str) -> Vec<String> {
    request_timeout(&json!({ "op": "gw_log", "id": id }), FAST_TIMEOUT)
        .ok()
        .and_then(|r| r["lines"].as_array().cloned())
        .unwrap_or_default()
        .into_iter()
        .filter_map(|v| v.as_str().map(sanitize_server_text))
        .collect()
}

/// Single-flight coordination per `gw.id` so concurrent tabs opening the same
/// VPN never duplicate `gw_up`, show duplicate OTP prompts, or tear down a live
/// tunnel when one tab cancels.
enum FlightState {
    Running {
        waiters: usize,
        owned: bool,
    },
    /// The leader's tab closed while other waiters remained; waiters re-elect.
    Handoff {
        owned: bool,
    },
    Done(Result<String, String>),
}

struct InFlight {
    state: Mutex<FlightState>,
    cv: Condvar,
}

struct FlightCleanup<'a> {
    gw_id: &'a str,
    flight: &'a Arc<InFlight>,
    finished: bool,
}

impl Drop for FlightCleanup<'_> {
    fn drop(&mut self) {
        if self.finished {
            return;
        }
        {
            let mut map = in_flight_map().lock().unwrap_or_else(|e| e.into_inner());
            if map.get(self.gw_id).is_some_and(|cur| Arc::ptr_eq(cur, self.flight)) {
                map.remove(self.gw_id);
            }
        }
        let mut st = self.flight.state.lock().unwrap_or_else(|e| e.into_inner());
        if matches!(*st, FlightState::Running { .. }) {
            *st = FlightState::Done(Err(tr!("internal error while connecting").into()));
            self.flight.cv.notify_all();
        }
    }
}

/// Atomically decides whether to hand off leadership to another waiter or tear down.
fn try_handoff(flight: &InFlight, owned: bool) -> bool {
    let mut st = flight.state.lock().unwrap_or_else(|e| e.into_inner());
    match *st {
        FlightState::Running { waiters, .. } if waiters > 1 => {
            *st = FlightState::Handoff { owned };
            flight.cv.notify_all();
            true
        }
        _ => false,
    }
}

fn in_flight_map() -> &'static Mutex<HashMap<String, Arc<InFlight>>> {
    static MAP: OnceLock<Mutex<HashMap<String, Arc<InFlight>>>> = OnceLock::new();
    MAP.get_or_init(Default::default)
}

/// Brings `gw` up in the VM (replacing an outdated copy) inside the VM
/// gateway `parent` (its name in the VM; `None`: straight out of the VM)
/// and waits until its tunnel is up, answering the client's questions (OTP,
/// push…) with `ask` (`None` cancels). Returns its name in the VM.
fn gateway_up_cancelable(
    gw: &Gateway,
    parent: Option<&str>,
    caps: &AgentCaps,
    progress: &dyn Fn(&str),
    ask: &dyn Fn(&Question) -> Option<String>,
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    let mut inherited_owned = false;
    'outer: loop {
        // Check if another tab is already bringing up this gateway.
        let (flight, is_leader) = {
            let mut map = in_flight_map().lock().unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&gw.id).cloned() {
                let mut st = existing.state.lock().unwrap_or_else(|e| e.into_inner());
                if let FlightState::Running { waiters, .. } = &mut *st {
                    *waiters += 1;
                    drop(st);
                    (existing, false)
                } else {
                    drop(st);
                    let fresh = Arc::new(InFlight {
                        state: Mutex::new(FlightState::Running {
                            waiters: 1,
                            owned: inherited_owned,
                        }),
                        cv: Condvar::new(),
                    });
                    map.insert(gw.id.clone(), fresh.clone());
                    (fresh, true)
                }
            } else {
                let fresh = Arc::new(InFlight {
                    state: Mutex::new(FlightState::Running {
                        waiters: 1,
                        owned: inherited_owned,
                    }),
                    cv: Condvar::new(),
                });
                map.insert(gw.id.clone(), fresh.clone());
                (fresh, true)
            }
        };

        if !is_leader {
            progress(&tr!("Waiting for the VPN “{}” to connect…", gw.name));
            let mut st = flight.state.lock().unwrap_or_else(|e| e.into_inner());
            loop {
                match &*st {
                    FlightState::Done(res) => return res.clone(),
                    FlightState::Handoff { owned } => {
                        inherited_owned = *owned;
                        drop(st);
                        continue 'outer;
                    }
                    FlightState::Running { .. } => {
                        if cancelled() {
                            if let FlightState::Running { waiters, .. } = &mut *st {
                                *waiters = waiters.saturating_sub(1);
                            }
                            return Err(tr!("connection to the VPN “{}” cancelled", gw.name));
                        }
                        let (guard, _) = flight
                            .cv
                            .wait_timeout(st, Duration::from_millis(250))
                            .unwrap_or_else(|e| e.into_inner());
                        st = guard;
                    }
                }
            }
        }

        let mut cleanup = FlightCleanup {
            gw_id: &gw.id,
            flight: &flight,
            finished: false,
        };
        let (result, handoff) = gateway_up_leader(gw, parent, caps, progress, ask, cancelled, &flight, inherited_owned);
        cleanup.finished = true;
        {
            let mut map = in_flight_map().lock().unwrap_or_else(|e| e.into_inner());
            if map.get(&gw.id).is_some_and(|cur| Arc::ptr_eq(cur, &flight)) {
                map.remove(&gw.id);
            }
        }
        {
            let mut st = flight.state.lock().unwrap_or_else(|e| e.into_inner());
            if !handoff {
                *st = FlightState::Done(result.clone());
            }
            flight.cv.notify_all();
        }
        refresh_states();
        return result;
    }
}

#[allow(clippy::too_many_arguments)]
fn gateway_up_leader(
    gw: &Gateway,
    parent: Option<&str>,
    caps: &AgentCaps,
    progress: &dyn Fn(&str),
    ask: &dyn Fn(&Question) -> Option<String>,
    cancelled: &dyn Fn() -> bool,
    flight: &InFlight,
    inherited_owned: bool,
) -> (Result<String, String>, bool) {
    if !gw.routing.is_default()
        && let Err(e) = caps.require(vpn::proto::FEATURE_ROUTING, &gw.name)
    {
        return (Err(e), false);
    }
    let mut req = match vpn_request(gw, caps) {
        Ok(r) => r,
        Err(e) => return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), false),
    };
    let id = vm_id(gw, &req, parent);
    // An HOTP code is valid once: the counter the VM got to is kept for the
    // next connection, whether this one works or not. An older VM doesn't
    // tell it. The token as it is now, or `None` without HOTP:
    let hotp = std::cell::RefCell::new(vpn::hotp_token(&mut req).and_then(|t| t.as_str().map(String::from)));
    let keep_hotp = |copy: &Value| {
        let mut token = hotp.borrow_mut();
        if let (Some(t), Some(counter)) = (token.as_deref(), copy["hotp_counter"].as_u64())
            && let Some(next) = vpn::hotp_advanced(t, counter)
        {
            if let Err(e) = save_hotp_counter(&gw.id, t, counter) {
                progress(&tr!("Couldn't save the counter of the VPN's OTP token: {}", e));
            }
            *token = Some(next);
        }
    };
    let take_down = || {
        if hotp.borrow().is_some() {
            vm_gateways_twice()
                .unwrap_or_default()
                .iter()
                .filter(|g| g["id"] == id.as_str())
                .for_each(&keep_hotp);
        }
        let _ = request(&json!({ "op": "gw_down", "id": id }));
    };
    // Without the list nothing says whether it is up already.
    let listed = match vm_gateways_twice() {
        Ok(listed) => listed,
        Err(e) => return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), false),
    };
    let mut present = false;
    for g in listed {
        let gid = g["id"].as_str().unwrap_or_default();
        let down = g["state"].as_str().is_some_and(|s| s.starts_with("down"));
        if gid == id {
            keep_hotp(&g);
        }
        if gid == id && !down {
            present = true;
        } else if vm_id_matches(gid, &gw.id) {
            let _ = request(&json!({ "op": "gw_down", "id": gid }));
        }
    }
    let we_started = !present || inherited_owned;
    if let FlightState::Running { owned, .. } = &mut *flight.state.lock().unwrap_or_else(|e| e.into_inner()) {
        *owned = we_started;
    }
    if !present {
        let mut up_req = req;
        if let (Some(token), Some(now)) = (vpn::hotp_token(&mut up_req), hotp.borrow().as_deref()) {
            *token = now.into();
        }
        // FortiGate SAML: log in in the browser first; openfortivpn only
        // takes the resulting cookie. The VM id stays the one without it.
        if let GatewayKind::Fortivpn {
            server,
            trusted_cert,
            saml: true,
            options,
            ..
        } = &gw.kind
        {
            use base64::Engine;
            if parent.is_some() {
                let e = tr!("A FortiGate VPN with SAML can't go inside another VPN: the login is made from this Mac.");
                return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), false);
            }
            let secrets = match load_secrets(&gw.id) {
                Ok(s) => s,
                Err(e) => return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), false),
            };
            let client_pem = if options.cert {
                let c = base64::engine::general_purpose::STANDARD
                    .decode(secrets.cert.trim())
                    .ok();
                let k = base64::engine::general_purpose::STANDARD
                    .decode(secrets.key.trim())
                    .ok();
                c.zip(k)
            } else {
                None
            };
            let pem_refs = client_pem.as_ref().map(|(c, k)| (c.as_slice(), k.as_slice()));
            match crate::saml::fortinet_cookie(server, trusted_cert, &options.realm, pem_refs, progress, cancelled) {
                Ok(cookie) => up_req["cookie"] = Value::String(cookie),
                Err(e) => {
                    if cancelled() && try_handoff(flight, we_started) {
                        return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), true);
                    }
                    return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), false);
                }
            }
        }
        progress(&tr!("Connecting the VPN “{}”…", gw.name));
        // Creation is sent once. A lost reply can still leave this exact
        // generation running. Continue through the normal owner/idle path.
        let timeout = vpn::proto::GATEWAY_CREATE_TIMEOUT + FAST_TIMEOUT * 3;
        let reply = exchange(&up_request(&id, up_req, parent, &gw.routing), timeout);
        if let Err(e) = created(&id, reply, vm_gateways_twice) {
            return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), false);
        }
    }
    let mut start = Instant::now();
    let mut last = String::new();
    let mut last_prompt_id: Option<u64> = None;
    let mut last_answered_legacy: Option<(String, usize, Instant)> = None;
    let mut last_saml_url: Option<String> = None;
    let mut unlisted = 0u8;
    loop {
        if cancelled() {
            if try_handoff(flight, we_started) {
                return (Err(tr!("connection to the VPN “{}” cancelled", gw.name)), true);
            }
            if we_started {
                take_down();
            }
            return (Err(tr!("connection to the VPN “{}” cancelled", gw.name)), false);
        }
        let listed = match vm_gateways() {
            Ok(listed) => listed,
            // One list that fails or is late doesn't mean the tunnel is gone.
            Err(_) if unlisted + 1 < LIST_TRIES => {
                unlisted += 1;
                std::thread::sleep(Duration::from_millis(500));
                continue;
            }
            Err(e) => {
                // Nobody waits for it any longer: it must not come up and stay.
                if we_started {
                    let _ = request_timeout(&json!({ "op": "gw_down", "id": id }), FAST_TIMEOUT);
                }
                return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), false);
            }
        };
        unlisted = 0;
        let g = listed.into_iter().find(|g| g["id"] == id.as_str());
        if let Some(g) = &g {
            keep_hotp(g);
        }
        let state = g
            .as_ref()
            .and_then(|g| g["state"].as_str().map(str::to_string))
            .unwrap_or_else(|| format!("down ({})", tr!("the tunnel is no longer in the VM")));
        if state == "up" {
            // The daemon brings it down after this long without streams.
            let idle_s = u64::from(gw.idle_minutes) * 60;
            let policy = json!({"op":"vmd_idle","id":id,"idle_s":idle_s});
            if request_timeout(&policy, FAST_TIMEOUT).is_err()
                && let Err(e) = request_timeout(&policy, FAST_TIMEOUT)
            {
                progress(&tr!("Couldn't set VPN idle timeout: {}", e));
            }
            return (Ok(id), false);
        }
        // AnyConnect SAML: openconnect gave a login URL for the browser.
        if let Some(url) = g.as_ref().and_then(|g| g["saml_url"].as_str())
            && last_saml_url.as_deref() != Some(url)
        {
            last_saml_url = Some(url.to_string());
            if let Err(e) = crate::saml::anyconnect_login(&id, url, progress, cancelled) {
                if cancelled() && try_handoff(flight, we_started) {
                    return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), true);
                }
                if we_started {
                    take_down();
                }
                return (Err(tr!("VPN “{}”: {e}", gw.name, e = e)), false);
            }
            start = Instant::now(); // the user's time does not count
            continue;
        }
        if let Some(prompt) = g.as_ref().and_then(|g| g["prompt"].as_str()) {
            let pid = g.as_ref().and_then(|g| g["prompt_id"].as_u64());
            let already_answered = if let Some(pid) = pid {
                last_prompt_id == Some(pid)
            } else if let Some((ref prev, prev_len, when)) = last_answered_legacy {
                prev == prompt && when.elapsed() < Duration::from_secs(3) && gateway_log(&id).len() <= prev_len
            } else {
                false
            };
            if !already_answered {
                let log = gateway_log(&id);
                let q = Question::new(&gw.name, prompt, &log);
                match ask(&q) {
                    Some(answer) => {
                        if let Err(e) = request(&json!({ "op": "gw_input", "id": id, "text": answer })) {
                            return (Err(e), false);
                        }
                        last_prompt_id = pid;
                        last_answered_legacy = Some((prompt.to_string(), log.len() + 1, Instant::now()));
                        start = Instant::now(); // the user's time does not count
                        continue;
                    }
                    None => {
                        // Other tabs still wait for this VPN: hand the question
                        // over to one of them instead of failing them all with
                        // the tunnel left waiting for an answer.
                        if try_handoff(flight, we_started) {
                            return (Err(tr!("connection to the VPN “{}” cancelled", gw.name)), true);
                        }
                        if we_started {
                            take_down();
                        }
                        return (Err(tr!("connection to the VPN “{}” cancelled", gw.name)), false);
                    }
                }
            }
        }
        if state.starts_with("down") || start.elapsed() > TUNNEL_TIMEOUT {
            let log = gateway_log(&id);
            let tail: Vec<String> = log
                .iter()
                .rev()
                .take(4)
                .map(|l| crate::vm_text::translate_line(l))
                .collect();
            let why = if state.starts_with("down") {
                crate::vm_text::down_reason(&sanitize_server_text(&state))
            } else {
                // Clean up a stuck tunnel so retries work and the VM can still idle-exit.
                take_down();
                tr!("no answer from the VPN server").into()
            };
            return (
                Err(tr!(
                    "the VPN “{}” doesn't connect: {why}{}{}",
                    gw.name,
                    why = why,
                    if tail.is_empty() { "" } else { "\r\n  " },
                    tail.into_iter().rev().collect::<Vec<_>>().join("\r\n  ")
                )),
                false,
            );
        }
        if state != last {
            progress(&tr!("VPN “{}”: {}", gw.name, crate::i18n::tr(human_state(&state))));
            last = state;
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}

/// Disconnects a gateway's VPN (it reconnects on the next connection).
pub fn disconnect(gw: &Gateway) {
    forget_vm_copy(&gw.id);
}

fn forget_vm_copy(id: &str) {
    for g in vm_gateways_twice().unwrap_or_default() {
        if let Some(gid) = g["id"].as_str().filter(|g| vm_id_matches(g, id)) {
            let _ = request(&json!({ "op": "gw_down", "id": gid }));
        }
    }
    refresh_states();
}

/// Starts the VM if needed and brings `gw` up, showing the progress and
/// asking for OTP codes or push approvals in `tty`. Blocking: not from an
/// async task.
fn bring_up(gw: &Gateway, tty: &Tty) -> Result<String, String> {
    let progress = |m: &str| tty.info(&sanitize_server_text(m));
    let cancelled = || tty.is_closed();
    let ask = |q: &Question| {
        for line in &q.context {
            tty.info(&tr!("VPN “{}”: {line}", q.gateway, line = line));
        }
        let prompt = format!("{} ", q.prompt.trim_end());
        crate::ssh::runtime()
            .handle()
            .block_on(tty.read_line(&prompt, !q.secret))
            .ok()
    };
    let chain = vm_chain(gw)?;
    ensure_running_cancelable(&progress, &cancelled)?;
    chain_up(&chain, &progress, &ask, &cancelled)
}

/// Brings up the gateways of `chain` (as [`vm_chain`] gives it), each inside
/// the one before it, and returns the name in the VM of the last one. A
/// failure stops there: nothing behind a VPN that is down ever goes out
/// another way.
fn chain_up(
    chain: &[&Gateway],
    progress: &dyn Fn(&str),
    ask: &dyn Fn(&Question) -> Option<String>,
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    let caps = agent_caps()?;
    if let [.., last] = chain
        && chain.len() > 1
    {
        caps.require(vpn::proto::FEATURE_NESTED, &last.name)?;
    }
    let mut parent: Option<String> = None;
    for g in chain {
        parent = Some(gateway_up_cancelable(
            g,
            parent.as_deref(),
            &caps,
            progress,
            ask,
            cancelled,
        )?);
    }
    parent.ok_or_else(|| tr!("not a VM gateway").to_string())
}

/// A tab that connects the VM gateway `gw` with nothing behind it (Gateways
/// menu): shows the progress, asks for OTP codes, and closes itself once the
/// VPN is up.
pub fn console_session(gw: Gateway) -> crate::session::Session {
    use crate::session::{
        DownInfo, DownWait, GridSize, LINK_CONNECTING, LINK_DOWN, LINK_UP, Resizer, Session, set_down, set_link,
    };
    struct NoResize;
    impl Resizer for NoResize {
        fn resize(&self, _: GridSize, _: u16, _: u16) {}
    }
    let (screen_tx, screen_rx) = flume::bounded::<Vec<u8>>(256);
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let mut session = Session::from_streams(
        GridSize { cols: 80, rows: 24 },
        Box::new(crate::ssh::ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(crate::ssh::ChanWriter(keys_tx)),
        Box::new(NoResize),
    );
    session.transient = true;
    let link = session.link.clone();
    let down = session.down.clone();
    let tty = Tty::new(screen_tx, keys_rx.clone());
    session.secret_prompt = tty.secret_prompt.clone();
    std::thread::spawn(move || {
        let gw = with_route(gw);
        loop {
            set_link(&link, LINK_CONNECTING);
            set_down(&down, None);
            match bring_up(&gw, &tty) {
                Ok(_) => {
                    set_link(&link, LINK_UP);
                    tty.print(&format!(
                        "\x1b[32m{}\x1b[0m \x1b[2m{}\x1b[0m\n",
                        tr!("VPN “{}” connected.", gw.name),
                        tr!("This tab closes by itself."),
                    ));
                    std::thread::sleep(Duration::from_secs(2));
                    break;
                }
                Err(e) => {
                    if tty.is_closed() {
                        break;
                    }
                    set_link(&link, LINK_DOWN);
                    set_down(&down, Some(DownInfo::new(&e, false, DownWait::Choice)));
                    tty.error(&e);
                    tty.info(crate::i18n::tr(crate::session::RECONNECT_HINT));
                    if !crate::session::wait_reconnect_choice(&keys_rx) {
                        break;
                    }
                }
            }
        }
        // Dropping the screen closes the tab.
    });
    session
}

/// A stream to `host:port` from inside the VM gateway `gw`.
pub async fn connect(gw: &Gateway, host: &str, port: u16, tty: &Tty) -> Result<Box<dyn Stream>, String> {
    let (gw, host, tty2) = (gw.clone(), host.to_string(), tty.clone());
    let std_stream = tokio::task::spawn_blocking(move || -> Result<UnixStream, String> {
        // Only WireGuard signs in with nothing but keys: another VPN that doesn't
        // come up may have refused the password, which must not be sent in a loop.
        let id = bring_up(&gw, &tty2).inspect_err(|_| {
            if !gw
                .hops()
                .iter()
                .all(|g| matches!(g.kind, GatewayKind::Wireguard { .. }))
            {
                tty2.hold_retries();
            }
        })?;
        open_stream(&id, &host, port).map_err(|e| tr!("gateway “{}”: {e}", gw.name, e = e))
    })
    .await
    .map_err(|e| e.to_string())??;
    std_stream.set_nonblocking(true).map_err(|e| e.to_string())?;
    let s = tokio::net::UnixStream::from_std(std_stream).map_err(|e| e.to_string())?;
    Ok(Box::new(s))
}

/// A blocking stream to `host:port` from inside the VM gateway with VM id
/// `vm_id` (as `gateway_up` returns it). Blocking: not from an async task.
pub fn open_stream(vm_id: &str, host: &str, port: u16) -> Result<UnixStream, String> {
    let mut s = UnixStream::connect(control()).map_err(|e| e.to_string())?;
    s.set_read_timeout(Some(CMD_TIMEOUT)).ok();
    s.set_write_timeout(Some(Duration::from_secs(10))).ok();
    writeln!(
        s,
        "{}",
        json!({ "op": "connect", "gw": vm_id, "host": host, "port": port })
    )
    .map_err(|e| e.to_string())?;
    let line = cefiro_terminal_vmm::bridge::read_line_unbuffered(&mut s)
        .map_err(|e| crate::vm_text::translate(&e.to_string()))?;
    let v: Value = serde_json::from_str(&line).map_err(|_| tr!("invalid answer from the VM").to_string())?;
    if v["ok"] != true {
        return Err(v["error"]
            .as_str()
            .map_or_else(|| tr!("unknown error").to_string(), crate::vm_text::translate));
    }
    s.set_read_timeout(None).ok();
    s.set_write_timeout(None).ok();
    Ok(s)
}

/// Short label of an agent state, in English: `connected`, `connecting` or
/// `down` (show it through `i18n::tr`).
pub fn human_state(state: &str) -> &'static str {
    if state == "up" {
        "connected"
    } else if state.starts_with("starting") || state.starts_with("connecting") {
        "connecting"
    } else {
        "down"
    }
}

/// What the sidebar shows for a VM gateway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TunnelState {
    /// The VM is off, or the gateway is not up in it.
    Off,
    Connecting,
    Up,
    /// Why, in the interface language.
    Down(String),
}

static STATES: Mutex<Option<HashMap<String, TunnelState>>> = Mutex::new(None);
static GENERATION: AtomicU64 = AtomicU64::new(0);
static POLLER: std::sync::Once = std::sync::Once::new();

fn poll_wake() -> &'static (Mutex<bool>, Condvar) {
    static WAKE: OnceLock<(Mutex<bool>, Condvar)> = OnceLock::new();
    WAKE.get_or_init(|| (Mutex::new(false), Condvar::new()))
}

/// Immediately wakes the background tunnel state poller so UI reflects a
/// disconnect, connect, or VM stop without waiting 3 seconds.
pub fn refresh_states() {
    let (lock, cv) = poll_wake();
    *lock.lock().unwrap_or_else(|e| e.into_inner()) = true;
    cv.notify_all();
}

/// The state of every tunnel in the VM, empty when the VM is off; `None`
/// when it is there and didn't tell.
fn poll_once() -> Option<HashMap<String, TunnelState>> {
    if !control().exists() {
        return Some(HashMap::new());
    }
    let states = vm_gateways().ok()?.into_iter().filter_map(|g| {
        let id = g["id"].as_str()?.rsplit_once('.')?.0.to_string();
        let state = g["state"].as_str().unwrap_or_default();
        let st = match human_state(state) {
            "connected" => TunnelState::Up,
            "connecting" => TunnelState::Connecting,
            _ => TunnelState::Down(crate::vm_text::down_reason(&sanitize_server_text(state))),
        };
        Some((id, st))
    });
    Some(states.collect())
}

/// What the sidebar goes on to show after a poll: what the VM told, what it
/// showed before (`None`) after one poll without an answer (`*failed`), and
/// nothing after two in a row, when the VM is taken for gone.
fn polled_states(
    polled: Option<HashMap<String, TunnelState>>,
    failed: &mut bool,
) -> Option<HashMap<String, TunnelState>> {
    let known = polled.is_some();
    let next = polled.or_else(|| failed.then(HashMap::new));
    *failed = !known;
    next
}

/// Tunnel state of each VM gateway (by gateway id), refreshed every few
/// seconds in the background. [`generation`] changes when it does.
pub fn state(id: &str) -> TunnelState {
    POLLER.call_once(|| {
        std::thread::spawn(|| {
            let (lock, cv) = poll_wake();
            let mut failed = false;
            loop {
                if let Some(next) = polled_states(poll_once(), &mut failed) {
                    let mut cur = STATES.lock().unwrap_or_else(|e| e.into_inner());
                    if cur.as_ref() != Some(&next) {
                        *cur = Some(next);
                        GENERATION.fetch_add(1, Ordering::Relaxed);
                    }
                }
                let mut woken = lock.lock().unwrap_or_else(|e| e.into_inner());
                if !*woken {
                    let (guard, _) = cv
                        .wait_timeout(woken, Duration::from_secs(3))
                        .unwrap_or_else(|e| e.into_inner());
                    woken = guard;
                }
                *woken = false;
            }
        });
    });
    STATES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .and_then(|m| m.get(id).cloned())
        .unwrap_or(TunnelState::Off)
}

pub fn generation() -> u64 {
    GENERATION.load(Ordering::Relaxed)
}

/// Daemon status for the settings sheet, or `None` if it is not running.
pub fn status() -> Option<Value> {
    request_timeout(&json!({ "op": "vmd_status" }), FAST_TIMEOUT).ok()
}

/// One sample of the VM's load (the agent's `stats`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VmStats {
    /// CPU time of every core since boot, in clock ticks.
    pub cpu_total: u64,
    /// The part of `cpu_total` spent idle or waiting for I/O.
    pub cpu_idle: u64,
    pub mem_total_kib: u64,
    /// Memory that can be used without swapping.
    pub mem_available_kib: u64,
}

/// Why [`stats`] has no sample.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatsError {
    /// The daemon isn't running, or didn't answer in time.
    Unavailable,
    /// The VM's agent predates `stats` (an older image).
    Unsupported,
}

/// The VM's load for Settings' Monitoring charts. Never starts the daemon,
/// and doesn't keep an idle VM alive.
pub fn stats() -> Result<VmStats, StatsError> {
    if !control().exists() {
        return Err(StatsError::Unavailable);
    }
    match request_raw(&json!({ "op": "stats" }), Duration::from_secs(2)) {
        Ok(v) => parse_stats(&v).ok_or(StatsError::Unavailable),
        // How the agent refuses a request it doesn't know (serde's message).
        Err(e) if e.contains("unknown variant") => Err(StatsError::Unsupported),
        Err(_) => Err(StatsError::Unavailable),
    }
}

fn parse_stats(v: &Value) -> Option<VmStats> {
    Some(VmStats {
        cpu_total: v["cpu_total"].as_u64()?,
        cpu_idle: v["cpu_idle"].as_u64()?,
        mem_total_kib: v["mem_total_kib"].as_u64()?,
        mem_available_kib: v["mem_available_kib"].as_u64()?,
    })
}

/// Active tunnels inside the VM (`(gw_id, state)`), for the settings sheet.
pub fn active_tunnels() -> Vec<(String, String)> {
    if !control().exists() {
        return Vec::new();
    }
    vm_gateways_twice()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|g| {
            let full = g["id"].as_str()?;
            let id = full.rsplit_once('.')?.0.to_string();
            let state = sanitize_server_text(g["state"].as_str().unwrap_or_default());
            Some((id, state))
        })
        .collect()
}

/// Stops the VM (and every tunnel).
pub fn stop() -> Result<(), String> {
    let res = request_timeout(&json!({ "op": "vmd_stop" }), FAST_TIMEOUT).map(drop);
    refresh_states();
    res
}

/// Restarts the VM, with the resources in Settings: stops it, waits until its
/// daemon is gone (as [`stop_for_update`] does) and starts it again. Returns
/// the gateways whose tunnels were up or coming up, to connect them again
/// ([`reconnect_quietly`]); the connections through them drop meanwhile.
pub fn restart() -> Result<Vec<String>, String> {
    if updating() {
        return Err(updating_error());
    }
    let live = live_gateways(&active_tunnels());
    let stopped = stop_daemon(&base(), Duration::from_secs(10), &ask_to_stop, &spawned_daemon);
    refresh_states();
    stopped?;
    let started = ensure_running_cancelable(&|_| {}, &|| false);
    refresh_states();
    started.map(|()| live)
}

/// The gateways of `tunnels` (`(gw_id, state)`) that are up or coming up,
/// once each.
fn live_gateways(tunnels: &[(String, String)]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for (id, state) in tunnels {
        if human_state(state) != "down" && !ids.contains(id) {
            ids.push(id.clone());
        }
    }
    ids
}

/// Connects `gw` again after [`restart`], with nobody to ask: `Err` when it
/// fails or its VPN asks something (an OTP code, a push approval), and then
/// it is left down for its tab ([`console_session`]) to connect it. A SAML
/// login still opens the browser. Blocking: not from an async task.
pub fn reconnect_quietly(gw: &Gateway) -> Result<(), String> {
    let gw = with_route(gw.clone());
    chain_up(&vm_chain(&gw)?, &|_| {}, &|_| None, &|| false).map(drop)
}

/// Tunnels in the VM that are up or coming up, i.e. what stopping the VM
/// would cut (for the text that asks first). Blocking: asks the daemon.
pub fn live_tunnel_count() -> usize {
    active_tunnels()
        .iter()
        .filter(|(_, state)| human_state(state) != "down")
        .count()
}

/// Stops the VM daemon right after an update swapped Cefiro Terminal's bundle (the
/// daemon goes on running the old binary it already mapped), so the new app
/// doesn't keep talking to the old daemon (old binary, image and gvproxy).
///
/// First it forbids starting a daemon until Cefiro Terminal reopens (a start in
/// progress gives up; [`release_update_hold`] lifts it if the install fails).
/// Then, unlike [`wait_stopped`], it waits until no daemon holds `vmd.lock`
/// (held until its process exits), which also finds a daemon still booting,
/// before `control.sock` exists. It asks the daemon to stop as soon as it
/// answers; halfway through `timeout` it sends SIGTERM to the daemon's
/// process group (gvproxy included; a booting daemon has no handler yet),
/// and SIGKILL at the end. `Ok` when no daemon runs.
pub fn stop_for_update(timeout: Duration) -> Result<(), String> {
    {
        let _spawn = SPAWN.lock().unwrap_or_else(|e| e.into_inner());
        UPDATING.store(true, Ordering::Release);
    }
    let res = stop_daemon(&base(), timeout, &ask_to_stop, &spawned_daemon);
    refresh_states();
    res
}

/// Asks the daemon on its control socket to stop: `None` when nothing
/// answers there (yet), else the pid it gave.
fn ask_to_stop() -> Option<Option<libc::pid_t>> {
    let pid = status()?["pid"]
        .as_i64()
        .and_then(|p| libc::pid_t::try_from(p).ok())
        .filter(|p| *p > 1);
    let _ = stop();
    Some(pid)
}

/// [`stop_for_update`]'s wait, for the daemon of `base`: `ask` asks it to
/// stop (see [`ask_to_stop`]) and `spawned` is a daemon this app started
/// that may not hold the lock yet.
fn stop_daemon(
    base: &Path,
    timeout: Duration,
    ask: &dyn Fn() -> Option<Option<libc::pid_t>>,
    spawned: &dyn Fn() -> Option<libc::pid_t>,
) -> Result<(), String> {
    use daemon::LockHolder;
    let start = Instant::now();
    let mut asked = false;
    let mut answered_pid = None;
    let mut signal = 0;
    loop {
        let holder = daemon::lock_holder(base);
        let child = spawned();
        if holder == LockHolder::Free && child.is_none() {
            return Ok(());
        }
        if !asked
            && holder != LockHolder::Free
            && let Some(pid) = ask()
        {
            asked = true;
            answered_pid = pid;
        }
        let holder_pid = match holder {
            LockHolder::Daemon(pid) => pid.or(answered_pid),
            LockHolder::Free => None,
        };
        let waited = start.elapsed();
        let next = if signal == 0 && waited >= timeout / 2 {
            libc::SIGTERM
        } else if signal == libc::SIGTERM && waited >= timeout {
            libc::SIGKILL
        } else if waited >= timeout + Duration::from_secs(2) {
            return Err(tr!("the gateway VM didn't stop").into());
        } else {
            0
        };
        if next != 0 {
            signal = next;
            for pid in [holder_pid, child].into_iter().flatten() {
                signal_group(pid, signal);
            }
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Waits briefly until the VM control socket is gone (after [`stop`]).
pub fn wait_stopped(timeout: Duration) {
    let start = Instant::now();
    while start.elapsed() < timeout {
        if !control().exists() && !running() {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    refresh_states();
}

/// Where the VM's logs are, for "show logs".
/// The last lines of one of the VM's log files (`vmd.log`, `console.log`,
/// `gvproxy.log`), or `None` when it does not exist yet.
pub fn log_tail(file: &str, max_lines: usize) -> Option<Vec<String>> {
    let mut f = std::fs::File::open(base().join(file)).ok()?;
    let len = f.metadata().ok()?.len();
    f.seek(SeekFrom::Start(len.saturating_sub(256 * 1024))).ok()?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes).ok()?;
    let text = String::from_utf8_lossy(&bytes);
    let lines: Vec<String> = text.lines().map(sanitize_server_text).collect();
    // The first line may start halfway through.
    let skip = usize::from(len > 256 * 1024);
    let lines = &lines[skip.min(lines.len())..];
    Some(lines[lines.len().saturating_sub(max_lines)..].to_vec())
}

/// What the VPN client of gateway `gw_id` has logged in the VM (the VM's
/// own lines in the interface language), or `None` when the VM is off or the
/// tunnel is not there.
pub fn tunnel_log(gw_id: &str) -> Option<Vec<String>> {
    if !control().exists() {
        return None;
    }
    let gateway = vm_gateways_twice()
        .ok()?
        .into_iter()
        .find(|g| g["id"].as_str().is_some_and(|id| vm_id_matches(id, gw_id)))?;
    let id = gateway["id"].as_str()?;
    let mut lines: Vec<_> = gateway_log(id)
        .iter()
        .map(|l| crate::vm_text::translate_line(l))
        .collect();
    if let (Some(rx), Some(tx)) = (gateway["rx_bytes"].as_u64(), gateway["tx_bytes"].as_u64()) {
        let mib = |n: u64| format!("{:.2}", n as f64 / 1048576.);
        lines.push(tr!("Gateway traffic · received {} MB · sent {} MB", mib(rx), mib(tx)));
    }
    if let Some(age) = gateway["handshake_age_secs"].as_u64() {
        lines.push(tr!("WireGuard · oldest peer handshake {} s ago", age));
    }
    lines.push(Latency::of(&gateway).line());
    Some(lines)
}

/// A sample older than this means the last attempts got no answer (the VM
/// measures every 10 s and waits 3 s for each).
const LATENCY_STALE_SECS: u64 = 35;

/// A tunnel's round-trip time, as the VM measured it last (`latency` in
/// `gw_list`): a DNS query to a server on the other side of the tunnel.
#[derive(Debug, Clone, PartialEq)]
pub enum Latency {
    /// Nothing to show: the VM is from an older version, the tunnel has no
    /// DNS server to ask or no answer came yet. With why, in English.
    Unavailable(Option<String>),
    /// The last answer is older than [`LATENCY_STALE_SECS`].
    Stale {
        target: String,
        rtt_us: u64,
        age_secs: u64,
        error: Option<String>,
    },
    Current {
        target: String,
        rtt_us: u64,
        age_secs: u64,
    },
}

impl Latency {
    /// From a gateway of `gw_list`.
    pub fn of(gateway: &Value) -> Latency {
        let l = &gateway["latency"];
        let text = |key: &str| l[key].as_str().map(sanitize_server_text);
        let target = text("target")
            .map(|t| {
                t.strip_prefix("dns ")
                    .map_or(t.clone(), |ip| tr!("the DNS server {}", ip))
            })
            .unwrap_or_default();
        match (l["rtt_us"].as_u64(), l["age_secs"].as_u64()) {
            (Some(rtt_us), Some(age_secs)) if age_secs > LATENCY_STALE_SECS => Latency::Stale {
                target,
                rtt_us,
                age_secs,
                error: text("error"),
            },
            (Some(rtt_us), Some(age_secs)) => Latency::Current {
                target,
                rtt_us,
                age_secs,
            },
            _ => Latency::Unavailable(text("error")),
        }
    }

    /// What the logs show, in the interface language.
    pub fn line(&self) -> String {
        let ms = |us: &u64| format!("{:.1}", *us as f64 / 1000.);
        match self {
            Latency::Current {
                target,
                rtt_us,
                age_secs,
            } => tr!("Round trip · {} ms to {} · {} s ago", ms(rtt_us), target, age_secs),
            Latency::Stale {
                target,
                rtt_us,
                age_secs,
                error,
            } => {
                let line = tr!(
                    "Round trip · out of date: {} ms to {} {} s ago",
                    ms(rtt_us),
                    target,
                    age_secs
                );
                match error {
                    Some(e) => format!("{line} ({})", crate::vm_text::translate(e)),
                    None => line,
                }
            }
            Latency::Unavailable(Some(why)) => {
                tr!("Round trip · not measured: {}", crate::vm_text::translate(why))
            }
            Latency::Unavailable(None) => tr!("Round trip · not measured").into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creation_reconciles_only_unknown_results_for_the_same_generation() {
        let up = || Ok(vec![json!({"id":"one","state":"up"})]);
        assert!(created("one", Err("lost".into()), up).is_ok());
        assert!(created("two", Err("lost".into()), up).is_err());
        assert!(created("one", Ok(json!({"ok":false,"uncertain":true})), up).is_ok());
        assert!(created("one", Ok(json!({"ok":false,"error":"refused"})), || panic!()).is_err());
        assert!(created("one", Ok(json!({"ok":true})), || panic!()).is_ok());
        assert!(
            created("one", Err("lost".into()), || Ok(vec![
                json!({"id":"one","state":"down"})
            ]))
            .is_err()
        );
    }

    #[test]
    fn a_question_hides_only_secrets() {
        let log = ["Please enter your username and password.".to_string()];
        assert!(!Question::new("VPN", "Username:", &log).secret);
        assert!(Question::new("VPN", "Password:", &log).secret);
        assert!(Question::new("VPN", "Password:", &[]).secret);
        // It says nothing by itself: the log does.
        assert!(Question::new("VPN", "Response:", &[]).secret);
        assert!(Question::new("VPN", ">", &["Enter your OTP code".to_string()]).secret);
        assert!(!Question::new("VPN", ">", &["Choose a group".to_string()]).secret);
    }

    #[test]
    fn gateways_to_reconnect() {
        let t = |id: &str, state: &str| (id.to_string(), state.to_string());
        let tunnels = [
            t("a", "up"),
            t("b", "down (exit 1)"),
            t("c", "connecting"),
            t("a", "starting"),
            t("d", "down"),
        ];
        assert_eq!(live_gateways(&tunnels), ["a", "c"]);
        assert!(live_gateways(&[]).is_empty());
    }

    #[test]
    fn stats_answer() {
        let v = json!({ "ok": true, "cpu_total": 468, "cpu_idle": 405, "mem_total_kib": 503452, "mem_available_kib": 452100 });
        assert_eq!(
            parse_stats(&v),
            Some(VmStats {
                cpu_total: 468,
                cpu_idle: 405,
                mem_total_kib: 503452,
                mem_available_kib: 452100,
            })
        );
        assert_eq!(parse_stats(&json!({ "ok": true, "cpu_total": 1 })), None);
    }

    /// A folder under `$TMPDIR` removed at the end of the test.
    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> TempDir {
            let p = std::env::temp_dir().join(format!("cefiro-terminal-vmd-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            TempDir(p)
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A stand-in for a booting daemon: holds `vmd.lock` of `dir` (like
    /// the daemon, without writing its pid) in a process group of its own.
    fn hold_lock(dir: &Path) -> std::process::Child {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("/usr/bin/lockf")
            .arg("-k")
            .arg(dir.join("vmd.lock"))
            .args(["/bin/sleep", "60"])
            .process_group(0)
            .stdin(std::process::Stdio::null())
            .spawn()
            .expect("lockf is needed for this test");
        let start = Instant::now();
        while daemon::lock_holder(dir) == daemon::LockHolder::Free {
            assert!(start.elapsed() < Duration::from_secs(5), "lockf didn't take the lock");
            std::thread::sleep(Duration::from_millis(20));
        }
        child
    }

    #[test]
    fn zombies_are_not_alive() {
        let mut child = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let pid = child.id() as libc::pid_t;
        // Exited but not reaped: a zombie, which kill(pid, 0) still finds.
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(unsafe { libc::kill(pid, 0) }, 0, "a zombie");
        assert!(!alive(pid));
        assert_eq!(unsafe { libc::kill(pid, 0) }, -1, "reaped");
        assert!(child.wait().is_err(), "already reaped");
        assert!(alive(std::process::id() as libc::pid_t));
        assert!(!alive(1) && !alive(0) && !alive(-5), "never init or groups");
    }

    #[test]
    fn nothing_to_stop_without_a_daemon() {
        let dir = TempDir::new("none");
        let asked = AtomicBool::new(false);
        let ask = || {
            asked.store(true, Ordering::Relaxed);
            None
        };
        let start = Instant::now();
        assert_eq!(stop_daemon(&dir.0, Duration::from_secs(5), &ask, &|| None), Ok(()));
        assert!(start.elapsed() < Duration::from_secs(1));
        assert!(!asked.load(Ordering::Relaxed), "no daemon, nothing to ask");
    }

    #[test]
    fn stops_a_daemon_that_is_still_booting() {
        // Holds the lock, no control socket, its pid known only as the
        // daemon this app spawned: found anyway, and its group is ended.
        let dir = TempDir::new("booting");
        let mut child = hold_lock(&dir.0);
        let pid = child.id() as libc::pid_t;
        let timeout = Duration::from_millis(1200);
        let start = Instant::now();
        let spawned = || alive(pid).then_some(pid);
        assert_eq!(stop_daemon(&dir.0, timeout, &|| None, &spawned), Ok(()));
        assert!(start.elapsed() >= timeout / 2, "waited for it instead of giving up");
        assert_eq!(daemon::lock_holder(&dir.0), daemon::LockHolder::Free);
        let _ = child.wait();
    }

    #[test]
    fn ends_the_group_of_a_daemon_that_answered_but_hangs() {
        let dir = TempDir::new("hung");
        let mut child = hold_lock(&dir.0);
        let pid = child.id() as libc::pid_t;
        let asked = std::sync::atomic::AtomicUsize::new(0);
        let ask = || {
            asked.fetch_add(1, Ordering::Relaxed);
            Some(Some(pid))
        };
        assert_eq!(stop_daemon(&dir.0, Duration::from_millis(800), &ask, &|| None), Ok(()));
        assert_eq!(asked.load(Ordering::Relaxed), 1, "asked once");
        let _ = child.wait();
        // `sleep`, in its group, went too: nothing holds the lock.
        assert_eq!(daemon::lock_holder(&dir.0), daemon::LockHolder::Free);
    }

    #[test]
    fn no_daemon_starts_while_updating() {
        // Only the flag: the real `stop_for_update` would look for the
        // user's daemon.
        {
            let _spawn = SPAWN.lock().unwrap();
            UPDATING.store(true, Ordering::Release);
        }
        let err = ensure_running_cancelable(&|_| {}, &|| false).unwrap_err();
        assert_eq!(err, updating_error());
        release_update_hold();
        assert!(!updating());
    }

    #[test]
    fn those_waiting_for_the_vm_wait_for_whoever_takes_over() {
        static GATE: StartGate = (Mutex::new(false), Condvar::new());
        static RUNNING: AtomicBool = AtomicBool::new(false);
        let lead = || lead_start(&GATE, &|| RUNNING.load(Ordering::Relaxed), &|_| {}, &|| None);
        let first = lead().unwrap().expect("nobody was starting it");
        let (tx, rx) = std::sync::mpsc::channel();
        for _ in 0..3 {
            let tx = tx.clone();
            std::thread::spawn(move || tx.send(lead()));
        }
        let wait = Duration::from_millis(600);
        assert!(rx.recv_timeout(wait).is_err(), "all three wait for the start");
        // The one starting it gives up: one takes over, and the other two wait for it.
        drop(first);
        let second = rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let second = second.unwrap().expect("one of those waiting starts it");
        assert!(rx.recv_timeout(wait).is_err(), "nobody fails because it is starting");
        RUNNING.store(true, Ordering::Relaxed);
        drop(second);
        for _ in 0..2 {
            assert!(rx.recv_timeout(Duration::from_secs(10)).unwrap().is_ok());
        }
        // Whoever waits may stop for a reason of its own.
        let held = lead_start(&GATE, &|| false, &|_| {}, &|| None).unwrap();
        let stopped = lead_start(&GATE, &|| false, &|_| {}, &|| Some("closed".into()));
        assert_eq!(stopped.err().as_deref(), Some("closed"));
        drop(held);
    }

    #[test]
    fn one_poll_without_an_answer_keeps_the_states() {
        let up: HashMap<String, TunnelState> = [("gwa".to_string(), TunnelState::Up)].into();
        let mut failed = false;
        assert_eq!(polled_states(Some(up.clone()), &mut failed), Some(up.clone()));
        assert_eq!(polled_states(None, &mut failed), None, "shown as it was");
        assert_eq!(polled_states(None, &mut failed), Some(HashMap::new()), "the VM is gone");
        assert_eq!(polled_states(Some(up.clone()), &mut failed), Some(up));
        assert_eq!(polled_states(None, &mut failed), None);
    }

    fn vpn_gw(id: &str, via: Option<Gateway>) -> Gateway {
        Gateway {
            id: id.into(),
            name: id.to_uppercase(),
            kind: GatewayKind::Wireguard {},
            via: via.map(Box::new),
            ..Gateway::new_socks5()
        }
    }

    #[test]
    fn what_the_agent_can_do() {
        // An agent of protocol 1 answers with its version only.
        let old = AgentCaps::from_ping(&json!({ "ok": true, "version": "0.3.0" }));
        assert_eq!(old.protocol, 1);
        assert!(!old.has(vpn::proto::FEATURE_NESTED));
        assert!(old.require(vpn::proto::FEATURE_ROUTING, "Office").is_err());
        let new = AgentCaps::from_ping(&json!({
            "ok": true,
            "version": "0.5.0",
            "protocol": vpn::proto::PROTOCOL,
            "features": vpn::proto::features(),
        }));
        assert_eq!(new.protocol, vpn::proto::PROTOCOL);
        for f in vpn::proto::features() {
            assert!(new.has(f) && new.require(f, "Office").is_ok());
        }
    }

    #[test]
    fn the_vm_id_only_changes_with_what_changes_the_tunnel() {
        let vpn = json!({ "type": "wireguard", "config": "[Interface]" });
        let plain = vpn_gw("gwa", None);
        // Without parent or routing: the id of earlier versions.
        assert_eq!(
            vm_id(&plain, &vpn, None),
            format!("gwa.{}", cefiro_terminal_vmm::vpn::fingerprint(&vpn))
        );
        let inside = vm_id(&plain, &vpn, Some("gwp.0011223344"));
        assert_ne!(inside, vm_id(&plain, &vpn, None));
        assert_ne!(inside, vm_id(&plain, &vpn, Some("gwp.5566778899")));
        let routed = Gateway {
            routing: vpn::proto::routing::Routing::parse("10.0.0.0/8", true, "", "").unwrap(),
            ..plain.clone()
        };
        assert_ne!(vm_id(&routed, &vpn, None), vm_id(&plain, &vpn, None));
        assert!(vm_id_matches(&vm_id(&routed, &vpn, Some("gwp.1")), "gwa"));

        let up = up_request("gwa.1", vpn.clone(), None, &plain.routing);
        assert!(
            up.get("parent").is_none() && up.get("routing").is_none(),
            "as protocol 1 takes it"
        );
        let up = up_request("gwa.1", vpn, Some("gwp.1"), &routed.routing);
        assert_eq!(up["parent"], "gwp.1");
        assert_eq!(up["routing"]["routes"][0], "10.0.0.0/8");
        assert_eq!(up["routing"]["direct"], true);
    }

    #[test]
    fn vpns_go_only_inside_vpns() {
        let outer = vpn_gw("gwo", None);
        let inner = vpn_gw("gwi", Some(outer.clone()));
        let ids = |c: Vec<&Gateway>| c.iter().map(|g| g.id.clone()).collect::<Vec<_>>();
        assert_eq!(ids(vm_chain(&outer).unwrap()), ["gwo"]);
        assert_eq!(ids(vm_chain(&inner).unwrap()), ["gwo", "gwi"]);
        // Never through something that runs on the Mac, nor a deleted one.
        let proxy = Gateway {
            id: "gwproxy".into(),
            name: "Proxy".into(),
            ..Gateway::new_socks5()
        };
        let mut over_proxy = vpn_gw("gwi", Some(proxy));
        if let Some(p) = over_proxy.via.as_deref_mut()
            && let GatewayKind::Proxy { proxy } = &mut p.kind
        {
            proxy.value = "127.0.0.1:1080".into();
        }
        assert!(vm_chain(&over_proxy).unwrap_err().contains("Proxy"));
        assert!(vm_chain(&vpn_gw("gwi", Some(Gateway::missing("gwgone")))).is_err());
        // No gateway twice, and a limit.
        assert!(vm_chain(&vpn_gw("gwo", Some(vpn_gw("gwo", None)))).is_err());
        let mut deep = vpn_gw("gw0", None);
        for i in 1..vpn::proto::MAX_NESTING {
            deep = vpn_gw(&format!("gw{i}"), Some(deep));
        }
        assert_eq!(vm_chain(&deep).unwrap().len(), vpn::proto::MAX_NESTING);
        assert!(vm_chain(&vpn_gw("gwtoo", Some(deep))).is_err());
    }

    #[test]
    fn round_trip_samples() {
        let gw = |latency: Value| json!({ "id": "gwa.1", "state": "up", "latency": latency });
        // An older VM sends no latency at all.
        assert_eq!(Latency::of(&json!({ "id": "gwa.1" })), Latency::Unavailable(None));
        assert_eq!(
            Latency::of(&gw(json!({ "error": "no DNS server in the tunnel to measure" }))),
            Latency::Unavailable(Some("no DNS server in the tunnel to measure".into()))
        );
        let current = Latency::of(&gw(
            json!({ "target": "dns 10.0.0.53", "rtt_us": 12345, "age_secs": 4 }),
        ));
        assert_eq!(
            current,
            Latency::Current {
                target: "the DNS server 10.0.0.53".into(),
                rtt_us: 12345,
                age_secs: 4
            }
        );
        assert!(current.line().contains("12.3 ms") && current.line().contains("10.0.0.53"));
        let stale = Latency::of(&gw(json!({
            "target": "dns 10.0.0.53", "rtt_us": 9000, "age_secs": 120, "error": "timed out"
        })));
        assert!(matches!(stale, Latency::Stale { age_secs: 120, .. }));
        assert!(stale.line().contains("out of date") && stale.line().contains("timed out"));
    }

    thread_local! {
        /// The control socket of the test's [`FakeVm`]: whatever this thread
        /// asks the VM goes there, never to the user's.
        pub(super) static FAKE_VM: std::cell::RefCell<Option<PathBuf>> = const { std::cell::RefCell::new(None) };
    }

    /// A VM that keeps what it is asked. Its gateways take the state given
    /// for them (by gateway id; `up` when there is none).
    struct FakeVm {
        _dir: TempDir,
        asked: Arc<Mutex<Vec<Value>>>,
        /// How many of the next `gw_list` get no answer.
        unanswered_lists: Arc<AtomicU64>,
    }

    impl FakeVm {
        fn start(name: &str, ping: Value, states: &'static [(&'static str, &'static str)]) -> FakeVm {
            let dir = TempDir::new(name);
            let path = dir.0.join("c.sock");
            let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            let asked = Arc::new(Mutex::new(Vec::<Value>::new()));
            let log = asked.clone();
            let unanswered_lists = Arc::new(AtomicU64::new(0));
            let unanswered = unanswered_lists.clone();
            std::thread::spawn(move || {
                let mut up: Vec<Value> = Vec::new();
                for conn in listener.incoming() {
                    let Ok(mut conn) = conn else { return };
                    let mut line = String::new();
                    let _ = BufReader::new(&conn).read_line(&mut line);
                    let Ok(req) = serde_json::from_str::<Value>(&line) else {
                        continue;
                    };
                    let mut answer = json!({ "ok": true });
                    match req["op"].as_str().unwrap_or_default() {
                        "ping" => answer = ping.clone(),
                        "gw_list" if unanswered.load(Ordering::Relaxed) > 0 => {
                            unanswered.fetch_sub(1, Ordering::Relaxed);
                            continue;
                        }
                        "gw_list" => answer["gateways"] = up.clone().into(),
                        "gw_up" => {
                            let state = states
                                .iter()
                                .find(|(id, _)| vm_id_matches(req["id"].as_str().unwrap(), id))
                                .map_or("up", |(_, state)| state);
                            let mut gw = json!({ "id": req["id"], "state": state });
                            // Its client uses one code of the token.
                            if req["vpn"]["options"]["token_mode"] == "hotp" {
                                let token = req["vpn"]["options"]["token_secret"].as_str().unwrap();
                                let next = token.rsplit_once(',').map_or(0, |(_, n)| n.parse().unwrap()) + 1;
                                gw["hotp_counter"] = next.into();
                            }
                            up.push(gw);
                        }
                        "gw_down" => up.retain(|g| g["id"] != req["id"]),
                        _ => {}
                    }
                    log.lock().unwrap().push(req);
                    let _ = writeln!(conn, "{answer}");
                }
            });
            FAKE_VM.set(Some(path));
            FakeVm {
                _dir: dir,
                asked,
                unanswered_lists,
            }
        }

        /// The gateways brought up and down, as `up gwi in gwo` or `down gwi`.
        fn changes(&self) -> Vec<String> {
            let id = |v: &Value| {
                v.as_str()
                    .and_then(|s| s.rsplit_once('.'))
                    .map(|(id, _)| id.to_string())
            };
            self.asked
                .lock()
                .unwrap()
                .iter()
                .filter_map(|r| match (r["op"].as_str()?, id(&r["id"]), id(&r["parent"])) {
                    ("gw_up", Some(gw), Some(parent)) => Some(format!("up {gw} in {parent}")),
                    ("gw_up", Some(gw), None) => Some(format!("up {gw}")),
                    ("gw_down", Some(gw), _) => Some(format!("down {gw}")),
                    _ => None,
                })
                .collect()
        }
    }

    impl Drop for FakeVm {
        fn drop(&mut self) {
            FAKE_VM.set(None);
        }
    }

    fn new_agent() -> Value {
        json!({ "ok": true, "protocol": vpn::proto::PROTOCOL, "features": vpn::proto::features() })
    }

    /// Connects `inner` inside `outer`, cancelling when `cancel` says so.
    fn connect_inside(vm: &FakeVm, inner: &str, outer: &str, cancel: &str) -> Result<String, String> {
        let gw = vpn_gw(inner, Some(vpn_gw(outer, None)));
        chain_up(&vm_chain(&gw)?, &|_| {}, &|_| None, &|| {
            vm.changes().iter().any(|c| c == cancel)
        })
    }

    #[test]
    fn a_vpn_inside_another_connects_through_it() {
        let vm = FakeVm::start("nest-ok", new_agent(), &[]);
        let id = connect_inside(&vm, "gwi1", "gwo1", "never").unwrap();
        assert!(vm_id_matches(&id, "gwi1"));
        assert_eq!(vm.changes(), ["up gwo1", "up gwi1 in gwo1"]);
        // Again with both up: nothing to do.
        connect_inside(&vm, "gwi1", "gwo1", "never").unwrap();
        assert_eq!(vm.changes().len(), 2);
    }

    #[test]
    fn cancelling_a_vpn_inside_another_never_sends_it_directly() {
        // While the inner one connects: it goes, and the outer one stays.
        let vm = FakeVm::start("nest-inner", new_agent(), &[("gwi2", "connecting")]);
        let e = connect_inside(&vm, "gwi2", "gwo2", "up gwi2 in gwo2").unwrap_err();
        assert!(e.contains("GWI2") && e.contains("cancelled"), "{e}");
        assert_eq!(vm.changes(), ["up gwo2", "up gwi2 in gwo2", "down gwi2"]);
        drop(vm);
        // While the outer one connects: the inner one is never asked for.
        let vm = FakeVm::start("nest-outer", new_agent(), &[("gwo3", "connecting")]);
        let e = connect_inside(&vm, "gwi3", "gwo3", "up gwo3").unwrap_err();
        assert!(e.contains("GWO3") && e.contains("cancelled"), "{e}");
        assert_eq!(vm.changes(), ["up gwo3", "down gwo3"]);
    }

    #[test]
    fn a_list_that_fails_is_not_a_tunnel_that_is_gone() {
        let vm = FakeVm::start("lists", new_agent(), &[]);
        // Connects `id`; once it is asked for, the next `lists` lists get no answer.
        let connect = |id: &str, lists: u64| {
            let (gw, armed) = (vpn_gw(id, None), std::cell::Cell::new(false));
            chain_up(&[&gw], &|_| {}, &|_| None, &|| {
                if !armed.get() && vm.changes().contains(&format!("up {id}")) {
                    armed.set(true);
                    vm.unanswered_lists.store(lists, Ordering::Relaxed);
                }
                false
            })
        };
        // The first list of all, and then two in a row while the tunnel comes up.
        vm.unanswered_lists.store(1, Ordering::Relaxed);
        let id = connect("gwl1", 2).unwrap();
        assert!(vm_id_matches(&id, "gwl1"));
        assert_eq!(vm.changes(), ["up gwl1"], "it was there all along");
        // A VM that stops answering is what fails, and the tunnel doesn't stay behind.
        let e = connect("gwl2", 100).unwrap_err();
        assert!(e.contains("GWL2") && e.contains("without answering"), "{e}");
        assert!(!e.contains("no longer in the VM"), "{e}");
        assert_eq!(vm.changes(), ["up gwl1", "up gwl2", "down gwl2"]);
    }

    #[test]
    fn a_vpn_inside_one_that_fails_stays_down() {
        let vm = FakeVm::start("nest-down", new_agent(), &[("gwo4", "down (exit code 1)")]);
        let e = connect_inside(&vm, "gwi4", "gwo4", "never").unwrap_err();
        assert!(e.contains("GWO4"), "{e}");
        assert_eq!(vm.changes(), ["up gwo4"]);
        drop(vm);
        // A VM from before nesting would ignore `parent`: nothing is asked.
        let vm = FakeVm::start("nest-old", json!({ "ok": true, "version": "0.3.0" }), &[]);
        let e = connect_inside(&vm, "gwi5", "gwo5", "never").unwrap_err();
        assert!(e.contains("restart the VM"), "{e}");
        assert!(vm.changes().is_empty());
    }

    #[test]
    fn an_hotp_token_goes_on_from_its_last_code() {
        let hotp = |id: &str| Gateway {
            kind: GatewayKind::Openconnect {
                protocol: "anyconnect".into(),
                server: "vpn.example".into(),
                user: "ana".into(),
                authgroup: String::new(),
                saml: false,
                options: vpn::OpenconnectOptions {
                    token: "hotp".into(),
                    ..Default::default()
                },
            },
            ..vpn_gw(id, None)
        };
        let set = |id: &str, token: &str| {
            let secrets = vpn::VpnSecrets {
                token: token.into(),
                psk: "kept".into(),
                ..Default::default()
            };
            crate::keychain::try_set(&secrets_account(id), &serde_json::to_string(&secrets).unwrap()).unwrap();
        };
        let up = |gw: &Gateway, cancel: &dyn Fn() -> bool| chain_up(&[gw], &|_| {}, &|_| None, cancel);
        let sent = |vm: &FakeVm| {
            let asked = vm.asked.lock().unwrap();
            let up = asked.iter().rfind(|r| r["op"] == "gw_up").unwrap();
            up["vpn"]["options"]["token_secret"].as_str().unwrap().to_string()
        };
        let vm = FakeVm::start(
            "hotp",
            new_agent(),
            &[("gwhotp2", "down (exit code 2)"), ("gwhotp3", "connecting")],
        );
        let gw = hotp("gwhotp1");
        set(&gw.id, "0xaabb");
        let id = up(&gw, &|| false).unwrap();
        assert_eq!(sent(&vm), "0xaabb");
        let saved = load_secrets(&gw.id).unwrap();
        assert_eq!((saved.token.as_str(), saved.psk.as_str()), ("0xaabb,1", "kept"));
        // Still the same gateway: it is not recreated.
        assert_eq!(up(&gw, &|| false).unwrap(), id);
        assert_eq!(vm.changes(), ["up gwhotp1"]);
        disconnect(&gw);
        assert_eq!(up(&gw, &|| false).unwrap(), id);
        assert_eq!(sent(&vm), "0xaabb,1", "the first code isn't used twice");
        assert_eq!(load_secrets(&gw.id).unwrap().token, "0xaabb,2");
        // Another seed meanwhile keeps its own counter.
        set(&gw.id, "0xccdd");
        save_hotp_counter(&gw.id, "0xaabb,2", 3).unwrap();
        assert_eq!(load_secrets(&gw.id).unwrap().token, "0xccdd");

        // A connection that fails, or is cancelled, used its code too. The
        // seed stays as it was typed.
        let gw = hotp("gwhotp2");
        set(&gw.id, "JBSWY3DP,5");
        up(&gw, &|| false).unwrap_err();
        assert_eq!(sent(&vm), "0x48656c6c6f,5");
        assert_eq!(load_secrets(&gw.id).unwrap().token, "JBSWY3DP,6");
        let gw = hotp("gwhotp3");
        set(&gw.id, "0xaabb,5");
        up(&gw, &|| vm.changes().contains(&"up gwhotp3".to_string())).unwrap_err();
        assert_eq!(load_secrets(&gw.id).unwrap().token, "0xaabb,6");

        // An editor opened before that doesn't take the counter back.
        let current = |id: &str| crate::keychain::try_get(&secrets_account(id)).unwrap();
        assert_eq!(current_hotp_token("0xaabb,5", current("gwhotp3")), "0xaabb,6");
        assert_eq!(current_hotp_token("0xccdd", current("gwhotp3")), "0xccdd");
        assert_eq!(current_hotp_token("0xaabb,5", None), "0xaabb,5");
    }

    #[test]
    fn vm_id_matching_does_not_collide_prefixes() {
        assert!(vm_id_matches("corp.0123456789", "corp"));
        assert!(!vm_id_matches("corp.eu.0123456789", "corp"));
        assert!(vm_id_matches("corp.eu.0123456789", "corp.eu"));
        assert!(!vm_id_matches("corp", "corp"));
    }
}
