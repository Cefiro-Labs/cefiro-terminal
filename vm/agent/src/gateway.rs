//! Gateways: one network namespace per VPN.
//!
//! Gateway `i` is the namespace `rgw<i>` (bind-mounted by `ip netns` under
//! `/run/netns`). A veth pair links it to the VM: `rgw<i>` (198.18.0.0 + 4i + 1)
//! in the root namespace and `eth0` (+2) inside. The root namespace NATs that
//! traffic out of the uplink, so the VPN client reaches its server, while
//! everything the user asked for is created by this agent inside the namespace
//! with the socket mark [`MARK`]. A kill-switch rule rejects marked packets
//! leaving through `eth0`: user traffic can only go out through the tunnel,
//! and when the VPN drops it fails instead of leaking through the uplink.

use crate::nsrun::{DNS_FILE, UP_MARKER};
use crate::proto::{GatewayInfo, Vpn};
use crate::util::{self, run};
use crate::{clients, dns, wg};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

/// Socket mark of the traffic made on behalf of the user.
pub const MARK: u32 = 0x1;
const MAX_GATEWAYS: u32 = 32768; // 198.18.0.0/15 in /30 blocks
const LOG_LINES: usize = 300;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_PARTIAL: usize = 64 * 1024;

static UPLINK: OnceLock<String> = OnceLock::new();
static UPLINK_DNS: OnceLock<Vec<IpAddr>> = OnceLock::new();
static GATEWAYS: OnceLock<Mutex<GatewaysState>> = OnceLock::new();

#[derive(Default)]
struct GatewaysState {
    map: HashMap<String, Gateway>,
    /// Indices currently owned by an in-flight `up()` call.
    reserved: HashSet<u32>,
    next_gen: u64,
}

pub fn set_uplink(name: &str) {
    let _ = UPLINK.set(name.to_string());
}

pub fn set_uplink_dns(dns_str: &str) {
    let addrs: Vec<IpAddr> = dns_str.split_whitespace().filter_map(|s| s.parse().ok()).collect();
    let _ = UPLINK_DNS.set(addrs);
}

fn uplink() -> &'static str {
    UPLINK.get().map_or("eth0", String::as_str)
}

fn uplink_dns() -> &'static [IpAddr] {
    UPLINK_DNS.get().map_or(&[], Vec::as_slice)
}

fn gateways() -> std::sync::MutexGuard<'static, GatewaysState> {
    GATEWAYS
        .get_or_init(Default::default)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

type Log = Arc<Mutex<VecDeque<String>>>;

#[derive(Default, Clone)]
struct PromptState {
    text: Option<String>,
    id: u64,
}

enum OutputMsg {
    Chunk(usize, Vec<u8>),
    Answered,
}

struct ClientHandle {
    pid: u32,
    /// `pidfd` prevents signaling a recycled PID if the child exits concurrently.
    pidfd: Option<OwnedFd>,
}

impl ClientHandle {
    fn open(pid: u32) -> Self {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
        let pidfd = if fd >= 0 {
            Some(unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) })
        } else {
            None
        };
        Self { pid, pidfd }
    }

    fn signal(&self, sig: libc::c_int) -> bool {
        if let Some(fd) = &self.pidfd {
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    sig,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                ) == 0
            }
        } else {
            unsafe { libc::kill(self.pid as i32, sig) == 0 }
        }
    }
}

struct Gateway {
    seq: u64,
    index: u32,
    vpn: &'static str,
    /// DNS servers & search domains known when the gateway came up (WireGuard, `none`).
    dns: Vec<IpAddr>,
    search: Vec<String>,
    /// WireGuard peers whose Endpoint was specified by hostname (for `kick`).
    wg_endpoints: Vec<(String, String)>,
    /// The VPN client (`cefiro-terminal-vm-agent nsrun`).
    client: Option<Arc<ClientHandle>>,
    running: Arc<Mutex<bool>>,
    up: bool,
    log: Log,
    /// The client's stdin, to answer its prompts.
    stdin: Arc<Mutex<Option<ChildStdin>>>,
    /// Pending interactive prompt (password, OTP, push…) and its monotonic id.
    prompt: Arc<Mutex<PromptState>>,
    /// Channel to notify the output reader when a prompt was answered.
    output_tx: Arc<Mutex<Option<mpsc::Sender<OutputMsg>>>>,
}

fn read_client_dns(pid: u32) -> dns::DnsConfig {
    if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/root{DNS_FILE}")) {
        let cfg = dns::parse_resolv_conf(&s);
        if !cfg.servers.is_empty() || !cfg.search.is_empty() {
            return cfg;
        }
    }
    if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/root/etc/resolv.conf")) {
        let mut cfg = dns::parse_resolv_conf(&s);
        let up = uplink_dns();
        if !up.is_empty() {
            cfg.servers.retain(|ip| !up.contains(ip));
        }
        return cfg;
    }
    dns::DnsConfig::default()
}

/// The single sign-on URL openconnect handed to `cefiro-terminal-vm-agent` as its browser.
fn client_saml_url(pid: u32) -> Option<String> {
    let url = std::fs::read_to_string(format!("/proc/{pid}/root{}", clients::SAML_URL_FILE)).ok()?;
    let url = url.trim();
    (url.starts_with("https://") && !url.contains(char::is_whitespace)).then(|| url.to_string())
}

fn client_marker_exists(pid: u32) -> bool {
    std::path::Path::new(&format!("/proc/{pid}/root{UP_MARKER}")).exists()
        || std::path::Path::new(&format!("/proc/{pid}/root/etc/cefiro-terminal-vpn-up")).exists()
}

impl Gateway {
    fn dns_config(&self) -> dns::DnsConfig {
        match &self.client {
            Some(c) => read_client_dns(c.pid),
            None => dns::DnsConfig {
                servers: self.dns.clone(),
                search: self.search.clone(),
            },
        }
    }
}

/// WireGuard has no connection: the tunnel counts as up while the last
/// handshake with every peer is recent (they renew every 2 minutes).
fn wireguard_state(index: u32) -> (String, Option<u64>) {
    let Ok(out) = run_in(index, &["wg", "show", "wg0", "latest-handshakes"], None) else {
        return (format!("down ({})", msg!("no wg0")), None);
    };
    let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
    handshake_state(&out, now)
}

fn handshake_state(latest_handshakes: &str, now: u64) -> (String, Option<u64>) {
    let oldest = latest_handshakes
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        .min();
    let Some(t) = oldest.filter(|t| *t != 0) else {
        return (format!("connecting ({})", msg!("no handshake")), None);
    };
    let age = now.saturating_sub(t);
    let state = if age > 180 {
        format!("down ({})", msg!("last handshake {} s ago", age))
    } else {
        "up".into()
    };
    (state, Some(age))
}

/// Address `host` (1 = root side, 2 = gateway side) of gateway `index`'s /30.
pub fn link_addr(index: u32, host: u32) -> Ipv4Addr {
    Ipv4Addr::from(u32::from(Ipv4Addr::new(198, 18, 0, 0)) + 4 * index + host)
}

fn ns_name(index: u32) -> String {
    format!("rgw{index}")
}

fn ns_path(index: u32) -> String {
    format!("/run/netns/rgw{index}")
}

fn state_dir_path(index: u32, seq: u64) -> String {
    format!("/var/lib/cefiro-terminal/gw{index}-{seq}")
}

fn push_log(log: &Log, line: impl Into<String>) {
    let line = line.into();
    let mut l = log.lock().unwrap();
    if l.len() == LOG_LINES {
        l.pop_front();
    }
    l.push_back(line);
}

/// Root namespace rules: NAT the gateways out of the uplink, keep them away
/// from each other, from the VM's own services, and from host loopback via
/// gvproxy (`192.168.127.0/24`, allowing only DNS port 53 to configured uplink DNS).
pub fn setup_root() -> Result<(), String> {
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").map_err(|e| format!("ip_forward: {e}"))?;
    let up = uplink();
    let mut dns_rules = String::new();
    for ip in uplink_dns() {
        if let IpAddr::V4(v4) = ip {
            dns_rules += &format!(
                "    iifname \"rgw*\" ip saddr 198.18.0.0/15 oifname \"{up}\" ip daddr {v4} udp dport 53 accept\n\
                 iifname \"rgw*\" ip saddr 198.18.0.0/15 oifname \"{up}\" ip daddr {v4} tcp dport 53 accept\n"
            );
        }
    }
    let rules = format!(
        "table ip cefiro_terminal {{
  chain postrouting {{ type nat hook postrouting priority srcnat; policy accept;
    ip saddr 198.18.0.0/15 oifname \"{up}\" masquerade
  }}
  chain forward {{ type filter hook forward priority filter; policy drop;
    ct state established,related accept
{dns_rules}    iifname \"rgw*\" ip daddr 192.168.127.0/24 drop
    iifname \"rgw*\" ip saddr 198.18.0.0/15 oifname \"{up}\" accept
  }}
  chain input {{ type filter hook input priority filter; policy accept;
    iifname \"rgw*\" ct state established,related accept
    iifname \"rgw*\" drop
  }}
}}
table ip6 cefiro_terminal6 {{
  chain forward {{ type filter hook forward priority filter; policy drop;
  }}
  chain input {{ type filter hook input priority filter; policy accept;
    iifname \"rgw*\" drop
  }}
}}
"
    );
    util::run_input(&["nft", "-f", "-"], Some(&rules)).map(drop)
}

/// Runs `argv` with the network namespace of gateway `index`.
fn run_in(index: u32, argv: &[&str], stdin: Option<&str>) -> Result<String, String> {
    // Open the netns fd in the parent before fork so `pre_exec` only calls
    // async-signal-safe `setns(2)` without any heap allocations.
    let path = ns_path(index);
    let ns_file = std::fs::File::open(&path).map_err(|e| format!("{path}: {e}"))?;
    let ns_fd = ns_file.as_raw_fd();
    let mut cmd = Command::new(argv[0]);
    cmd.args(&argv[1..]).stdout(Stdio::piped()).stderr(Stdio::piped());
    cmd.stdin(if stdin.is_some() { Stdio::piped() } else { Stdio::null() });
    unsafe {
        cmd.pre_exec(move || {
            if libc::setns(ns_fd, libc::CLONE_NEWNET) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().map_err(|e| format!("{}: {e}", argv[0]))?;
    drop(ns_file);
    let write_err = if let Some(input) = stdin {
        let mut pipe = child.stdin.take().unwrap();
        pipe.write_all(input.as_bytes()).err()
    } else {
        None
    };
    let out = child.wait_with_output().map_err(|e| e.to_string())?;
    if let Some(e) = write_err {
        return Err(format!("{}: {e}", argv[0]));
    }
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        Err(msg!(
            "`{}` failed: {}",
            argv.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}

/// Creates the namespace and its veth link, with a default route through the
/// root namespace (used by the VPN client to reach its server).
fn create_ns(index: u32) -> Result<(), String> {
    let (ns, outer) = (ns_name(index), ns_name(index));
    let (a1, a2) = (link_addr(index, 1), link_addr(index, 2));
    run(&["ip", "netns", "add", &ns])?;
    run(&[
        "ip", "link", "add", &outer, "type", "veth", "peer", "name", "eth0", "netns", &ns,
    ])?;
    // Disable IPv6 and enforce strict reverse-path filtering on the uplink veth
    // to prevent link-local fe80:: traffic and source-IP spoofing across gateways.
    let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{outer}/disable_ipv6"), "1");
    let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{outer}/rp_filter"), "1");
    run(&["ip", "addr", "add", &format!("{a1}/30"), "dev", &outer])?;
    run(&["ip", "link", "set", &outer, "up"])?;
    let _ = run_in(
        index,
        &["sh", "-c", "echo 1 > /proc/sys/net/ipv6/conf/eth0/disable_ipv6"],
        None,
    );
    run(&["ip", "-n", &ns, "link", "set", "lo", "up"])?;
    run(&["ip", "-n", &ns, "addr", "add", &format!("{a2}/30"), "dev", "eth0"])?;
    run(&["ip", "-n", &ns, "link", "set", "eth0", "up"])?;
    run(&["ip", "-n", &ns, "route", "add", "default", "via", &a1.to_string()])?;
    Ok(())
}

fn kill_switch(index: u32) -> Result<(), String> {
    let rules = format!(
        "table inet cefiro_terminal {{
  chain output {{ type filter hook output priority filter; policy accept;
    meta mark & {MARK:#x} == {MARK:#x} oifname \"eth0\" counter reject with icmpx type admin-prohibited
  }}
}}
"
    );
    run_in(index, &["nft", "-f", "-"], Some(&rules)).map(drop)
}

fn delete_ns(index: u32) {
    let ns = ns_name(index);
    let _ = run(&["ip", "netns", "del", &ns]);
    let _ = run(&["ip", "link", "del", &ns]);
}

fn remove_client_dir(index: u32, seq: u64) {
    let _ = std::fs::remove_dir_all(state_dir_path(index, seq));
}

struct WgSetup {
    dns: Vec<IpAddr>,
    search: Vec<String>,
    hostname_endpoints: Vec<(String, String)>,
}

struct UpOutcome {
    dns: Vec<IpAddr>,
    search: Vec<String>,
    wg_endpoints: Vec<(String, String)>,
    client: Option<Arc<ClientHandle>>,
}

fn wireguard_up(index: u32, config: &str, log: &Log) -> Result<WgSetup, String> {
    let cfg = wg::parse(config, wg::resolve_endpoint)?;
    let ns = ns_name(index);
    let a1 = link_addr(index, 1).to_string();
    let ip = |args: &[&str]| -> Result<String, String> {
        let mut argv = vec!["ip", "-n", &ns];
        argv.extend_from_slice(args);
        run(&argv)
    };
    ip(&["link", "add", "wg0", "type", "wireguard"])?;
    run_in(index, &["wg", "setconf", "wg0", "/dev/stdin"], Some(&cfg.setconf))?;
    let mut v6 = false;
    for a in &cfg.addresses {
        v6 |= a.contains(':');
        ip(&["addr", "add", a, "dev", "wg0"])?;
    }
    ip(&["link", "set", "wg0", "mtu", &cfg.mtu.unwrap_or(1420).to_string(), "up"])?;
    for ep in &cfg.endpoints {
        match ep {
            IpAddr::V4(v4) => ip(&["route", "replace", &format!("{v4}/32"), "via", &a1, "dev", "eth0"])?,
            IpAddr::V6(_) => return Err(msg!("IPv6 endpoint {ep}: the VM has no IPv6 uplink yet")),
        };
    }
    for net in &cfg.allowed {
        let is_v6 = net.contains(':');
        if is_v6 && !v6 {
            continue; // no IPv6 address on the tunnel: nothing would use the route
        }
        let dest = match net.as_str() {
            "0.0.0.0/0" | "::/0" => "default",
            other => other,
        };
        let fam = if is_v6 { "-6" } else { "-4" };
        ip(&[fam, "route", "replace", dest, "dev", "wg0"])?;
    }
    let endpoints: Vec<String> = cfg.endpoints.iter().map(IpAddr::to_string).collect();
    push_log(
        log,
        msg!(
            "WireGuard up: {} via {}",
            cfg.addresses.join(", "),
            endpoints.join(", ")
        ),
    );
    Ok(WgSetup {
        dns: cfg.dns,
        search: cfg.search,
        hostname_endpoints: cfg.hostname_endpoints,
    })
}

/// What a client shares with its gateway: log, running flag, stdin, prompt, output channel.
type ClientIo<'a> = (
    &'a Log,
    &'a Arc<Mutex<bool>>,
    &'a Arc<Mutex<Option<ChildStdin>>>,
    &'a Arc<Mutex<PromptState>>,
    &'a Arc<Mutex<Option<mpsc::Sender<OutputMsg>>>>,
);

/// How long a line may stay unfinished before it counts as a prompt.
const PROMPT_IDLE: Duration = Duration::from_millis(400);

/// What a VPN client's output reader keeps between chunks.
#[derive(Default)]
struct Output {
    partial: [Vec<u8>; 2],
}

impl Output {
    /// Adds a chunk of stream `i`; returns the complete lines.
    fn feed(&mut self, i: usize, chunk: &[u8]) -> Vec<String> {
        let buf = &mut self.partial[i];
        buf.extend_from_slice(chunk);
        if buf.len() > MAX_PARTIAL {
            let excess = buf.len() - MAX_PARTIAL;
            buf.drain(..excess);
        }
        let mut lines = vec![];
        while let Some(pos) = buf.iter().position(|&b| b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line);
            let text = text.trim_end_matches(['\r', '\n']);
            // openconnect redraws some lines with \r: keep the last version
            lines.push(text.rsplit('\r').next().unwrap_or("").to_string());
        }
        lines
    }

    fn clear_partial(&mut self) {
        self.partial[0].clear();
        self.partial[1].clear();
    }

    /// The unfinished line the client is waiting on, if any. Prompts end in
    /// `:` or `?` ("Password:", "Response:"); anything else is a log line
    /// that is still being written.
    fn pending(&self) -> Option<String> {
        self.partial
            .iter()
            .rev()
            .map(|b| String::from_utf8_lossy(b).trim().to_string())
            .find(|t| t.ends_with([':', '?']))
    }
}

/// Starts `argv` inside the gateway through `cefiro-terminal-vm-agent nsrun`, collecting
/// its output in the gateway's log and noticing when it waits for input.
/// `first_input` is written to its stdin right away (a password).
fn spawn_client(
    index: u32,
    seq: u64,
    id: &str,
    argv: &[String],
    first_input: Option<&str>,
    gw: ClientIo,
) -> Result<Arc<ClientHandle>, String> {
    let (log, running, stdin_slot, prompt, output_tx_slot) = gw;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut child = Command::new(exe)
        .arg("nsrun")
        .arg("--dir")
        .arg(state_dir_path(index, seq))
        .arg(ns_path(index))
        .arg("--")
        .args(argv)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| msg!("can't launch {}: {e}", argv[0]))?;
    let handle = Arc::new(ClientHandle::open(child.id()));
    *running.lock().unwrap() = true;
    let mut stdin = child.stdin.take();
    if let (Some(input), Some(pipe)) = (first_input, stdin.as_mut()) {
        let _ = writeln!(pipe, "{input}");
    }
    *stdin_slot.lock().unwrap() = stdin;

    let (tx, rx) = mpsc::channel::<OutputMsg>();
    *output_tx_slot.lock().unwrap() = Some(tx.clone());
    let streams: [Option<Box<dyn Read + Send>>; 2] = [
        child.stdout.take().map(|o| Box::new(o) as Box<dyn Read + Send>),
        child.stderr.take().map(|e| Box::new(e) as Box<dyn Read + Send>),
    ];
    for (i, out) in streams.into_iter().enumerate() {
        let Some(mut out) = out else { continue };
        let tx = tx.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n @ 1..) = out.read(&mut buf) {
                if tx.send(OutputMsg::Chunk(i, buf[..n].to_vec())).is_err() {
                    break;
                }
            }
        });
    }
    drop(tx);
    let (log2, prompt2, id2) = (log.clone(), prompt.clone(), id.to_string());
    std::thread::spawn(move || {
        let mut out = Output::default();
        loop {
            match rx.recv_timeout(PROMPT_IDLE) {
                Ok(OutputMsg::Chunk(i, chunk)) => {
                    prompt2.lock().unwrap().text = None;
                    for line in out.feed(i, &chunk) {
                        println!("[{id2}] {line}");
                        push_log(&log2, line);
                    }
                }
                Ok(OutputMsg::Answered) => {
                    out.clear_partial();
                    prompt2.lock().unwrap().text = None;
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    let pending = out.pending();
                    let mut p = prompt2.lock().unwrap();
                    if pending.is_some() && p.text != pending {
                        p.id = p.id.wrapping_add(1);
                        println!(
                            "[{id2}] {}",
                            msg!("(waiting for an answer) {}", pending.as_deref().unwrap_or(""))
                        );
                        p.text = pending;
                    } else if pending.is_none() {
                        p.text = None;
                    }
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
        prompt2.lock().unwrap().text = None;
    });

    let (log, running, stdin_slot, output_tx_slot, id) = (
        log.clone(),
        running.clone(),
        stdin_slot.clone(),
        output_tx_slot.clone(),
        id.to_string(),
    );
    std::thread::spawn(move || {
        let status = child.wait();
        *running.lock().unwrap() = false;
        *stdin_slot.lock().unwrap() = None;
        *output_tx_slot.lock().unwrap() = None;
        // Remove the unique state directory (keyed by index+seq) so credentials
        // do not linger on tmpfs after the client exits on its own.
        remove_client_dir(index, seq);
        let msg = msg!(
            "the VPN client exited: {}",
            status.map_or_else(|e| e.to_string(), |s| s.to_string())
        );
        println!("[{id}] {msg}");
        push_log(&log, msg);
    });
    Ok(handle)
}

/// A fresh private directory for gateway `index`/`seq`'s client files.
fn client_dir(index: u32, seq: u64) -> Result<String, String> {
    let dir = state_dir_path(index, seq);
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{dir}: {e}"))?;
    std::fs::set_permissions(&dir, std::os::unix::fs::PermissionsExt::from_mode(0o700)).map_err(|e| e.to_string())?;
    Ok(dir)
}

/// OpenVPN directives that execute commands, load plugins, read arbitrary
/// files, drop privileges before `--up`, or override Cefiro Terminal's hooks.
const FORBIDDEN_OVPN_DIRECTIVES: &[&str] = &[
    "script-security",
    "up",
    "down",
    "down-pre",
    "up-delay",
    "up-restart",
    "route-up",
    "route-pre-down",
    "ipchange",
    "client-connect",
    "client-disconnect",
    "learn-address",
    "auth-user-pass-verify",
    "tls-verify",
    "tls-crypt-v2-verify",
    "client-crresponse",
    "dns-updown",
    "iproute",
    "plugin",
    "pkcs11-providers",
    "engine",
    "config",
    "management",
    "askpass",
    "cd",
    "chroot",
    "writepid",
    "log",
    "log-append",
    "status",
    "ifconfig-pool-persist",
    "replay-persist",
    "tmp-dir",
    "daemon",
    "inetd",
    "setenv",
    "setenv-safe",
    "user",
    "group",
    "tls-export-cert",
    "capath",
    "client-config-dir",
    "genkey",
    "dev-node",
    "http-proxy-user-pass",
];

/// Inline PEM/key blocks whose body is not parsed as directives.
const OVPN_OPAQUE_TAGS: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "dh",
    "secret",
    "crl-verify",
    "pkcs12",
];

/// Tokenizes one OpenVPN configuration line matching OpenVPN's quoting/escaping rules.
fn tokenize_ovpn_line(line: &str) -> Result<Vec<String>, String> {
    let mut tokens = Vec::new();
    let mut cur = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if let Some(q) = quote {
            if c == '\\' && q == '"' {
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            } else if c == q {
                quote = None;
            } else {
                cur.push(c);
            }
            continue;
        }
        match c {
            '#' | ';' if !in_token => break,
            '"' | '\'' => {
                quote = Some(c);
                in_token = true;
            }
            '\\' => {
                in_token = true;
                if let Some(next) = chars.next() {
                    cur.push(next);
                }
            }
            c if c.is_whitespace() => {
                if in_token {
                    tokens.push(std::mem::take(&mut cur));
                    in_token = false;
                }
            }
            _ => {
                in_token = true;
                cur.push(c);
            }
        }
    }
    if quote.is_some() {
        return Err(msg!("unclosed quote in OpenVPN config"));
    }
    if in_token {
        tokens.push(cur);
    }
    Ok(tokens)
}

fn validate_openvpn_conf(config: &str) -> Result<(), String> {
    let mut in_tag: Option<String> = None;
    for raw in config.lines() {
        let trimmed = raw.trim();
        if let Some(tag) = &in_tag {
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_tag = None;
            }
            continue;
        }
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let lower = inner.to_ascii_lowercase();
            if OVPN_OPAQUE_TAGS.contains(&lower.as_str()) {
                in_tag = Some(lower);
                continue;
            }
            // `<connection>` and `</connection>` contain directives that MUST be checked.
            if lower == "connection" || lower == "/connection" {
                continue;
            }
        }
        let tokens = tokenize_ovpn_line(raw)?;
        let Some(first) = tokens.first() else { continue };
        let directive = first.trim_start_matches('-').to_ascii_lowercase();
        // The private key's password, in the file the host sends next to the config.
        if directive == "askpass" && tokens.len() == 2 && tokens[1] == "key-pass.txt" {
            continue;
        }
        if directive == "providers" {
            if tokens.len() == 3
                && tokens[1].eq_ignore_ascii_case("legacy")
                && tokens[2].eq_ignore_ascii_case("default")
            {
                continue;
            }
            return Err(msg!("OpenVPN directive not allowed for security: {directive}"));
        }
        if directive.starts_with("management") || FORBIDDEN_OVPN_DIRECTIVES.contains(&directive.as_str()) {
            return Err(msg!("OpenVPN directive not allowed for security: {directive}"));
        }
        if directive == "auth-user-pass" {
            if tokens.len() > 2 || tokens.get(1).is_some_and(|arg| arg != "auth.txt") {
                let arg = tokens.get(1).map_or("", String::as_str);
                return Err(msg!("auth-user-pass with an outside path isn't allowed: {arg}"));
            }
            continue;
        }
        if OVPN_OPAQUE_TAGS.contains(&directive.as_str()) && tokens.get(1).is_some_and(|arg| arg != "[inline]") {
            return Err(msg!("{directive} with an outside path isn't allowed"));
        }
    }
    if let Some(tag) = in_tag {
        return Err(msg!("unclosed inline tag in OpenVPN: {tag}"));
    }
    Ok(())
}

fn openvpn_argv(
    index: u32,
    seq: u64,
    config: &str,
    files: &std::collections::BTreeMap<String, String>,
) -> Result<Vec<String>, String> {
    validate_openvpn_conf(config)?;
    let dir = client_dir(index, seq)?;
    clients::write_private(&dir, "client.conf", config.as_bytes())?;
    for (name, body) in files {
        if name == "client.conf" || name.contains('/') {
            return Err(msg!("invalid file name: {name}"));
        }
        clients::write_private(&dir, name, body.as_bytes())?;
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    Ok([
        "openvpn",
        "--cd",
        &dir,
        "--config",
        "client.conf",
        "--script-security",
        "2",
        "--up",
    ]
    .iter()
    .map(|s| s.to_string())
    .chain([
        format!("{} ovpn-up", exe.display()),
        "--down".into(),
        format!("{} ovpn-down", exe.display()),
        "--up-restart".into(),
    ])
    .collect())
}

pub fn up(id: &str, vpn: Vpn) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err(msg!("invalid gateway id"));
    }
    if matches!(vpn, Vpn::Command { .. } | Vpn::None) && !crate::server::allow_exec() {
        return Err(msg!("unsupported VPN mode"));
    }
    let log: Log = Default::default();
    let running = Arc::new(Mutex::new(false));
    let stdin: Arc<Mutex<Option<ChildStdin>>> = Default::default();
    let prompt: Arc<Mutex<PromptState>> = Default::default();
    let output_tx: Arc<Mutex<Option<mpsc::Sender<OutputMsg>>>> = Default::default();
    let client = (&log, &running, &stdin, &prompt, &output_tx);
    let (index, seq) = {
        let mut st = gateways();
        if st.map.contains_key(id) {
            return Err(msg!("the gateway {id} is already up"));
        }
        let index = (0..MAX_GATEWAYS)
            .find(|i| !st.reserved.contains(i) && st.map.values().all(|g| g.index != *i))
            .ok_or_else(|| msg!("no addresses left for more gateways"))?;
        st.next_gen = st.next_gen.wrapping_add(1);
        let seq = st.next_gen;
        st.reserved.insert(index);
        let placeholder = Gateway {
            seq,
            index,
            vpn: vpn.kind(),
            dns: vec![],
            search: vec![],
            wg_endpoints: vec![],
            client: None,
            running: running.clone(),
            up: false,
            log: log.clone(),
            stdin: stdin.clone(),
            prompt: prompt.clone(),
            output_tx: output_tx.clone(),
        };
        st.map.insert(id.to_string(), placeholder);
        (index, seq)
    };
    push_log(
        &log,
        msg!("creating the gateway {id} ({}) in {}", vpn.kind(), ns_name(index)),
    );
    let result = (|| -> Result<UpOutcome, String> {
        delete_ns(index); // leftovers of a crashed agent
        create_ns(index)?;
        if !matches!(vpn, Vpn::None) {
            kill_switch(index)?;
        }
        let client_only = |c: Arc<ClientHandle>| UpOutcome {
            dns: vec![],
            search: vec![],
            wg_endpoints: vec![],
            client: Some(c),
        };
        match &vpn {
            Vpn::Wireguard { config } => {
                let wg = wireguard_up(index, config, &log)?;
                Ok(UpOutcome {
                    dns: wg.dns,
                    search: wg.search,
                    wg_endpoints: wg.hostname_endpoints,
                    client: None,
                })
            }
            Vpn::Openvpn { config, files } => {
                let argv = openvpn_argv(index, seq, config, files)?;
                Ok(client_only(spawn_client(index, seq, id, &argv, None, client)?))
            }
            Vpn::Openconnect {
                protocol,
                server,
                user,
                password,
                authgroup,
                usergroup,
                servercert,
                cookie,
                saml,
                options,
            } => {
                let dir = client_dir(index, seq)?;
                let opts = clients::Openconnect {
                    protocol,
                    server,
                    user,
                    password,
                    authgroup,
                    usergroup,
                    servercert,
                    cookie,
                    saml: *saml,
                    options,
                    dir: &dir,
                };
                let (argv, first) = clients::openconnect_argv(&opts)?;
                Ok(client_only(spawn_client(
                    index,
                    seq,
                    id,
                    &argv,
                    first.as_deref(),
                    client,
                )?))
            }
            Vpn::Openfortivpn {
                server,
                user,
                password,
                trusted_cert,
                cookie,
                options,
            } => {
                let (argv, first) = clients::openfortivpn_argv(
                    &client_dir(index, seq)?,
                    server,
                    user,
                    password,
                    trusted_cert,
                    cookie,
                    options,
                )?;
                Ok(client_only(spawn_client(
                    index,
                    seq,
                    id,
                    &argv,
                    first.as_deref(),
                    client,
                )?))
            }
            Vpn::Ipsec { config, files } => {
                let argv = clients::ipsec_argv(&client_dir(index, seq)?, config, files)?;
                Ok(client_only(spawn_client(index, seq, id, &argv, None, client)?))
            }
            Vpn::Command { argv } if argv.is_empty() => Err(msg!("the VPN command is empty")),
            Vpn::Command { argv } => Ok(client_only(spawn_client(index, seq, id, argv, None, client)?)),
            Vpn::None => {
                let resolv = std::fs::read_to_string("/etc/resolv.conf").unwrap_or_default();
                let cfg = dns::parse_resolv_conf(&resolv);
                Ok(UpOutcome {
                    dns: cfg.servers,
                    search: cfg.search,
                    wg_endpoints: vec![],
                    client: None,
                })
            }
        }
    })();
    let mut st = gateways();
    match result {
        Ok(out) => {
            if let Some(g) = st.map.get_mut(id)
                && g.seq == seq
            {
                g.dns = out.dns;
                g.search = out.search;
                g.wg_endpoints = out.wg_endpoints;
                g.client = out.client;
                g.up = true;
                st.reserved.remove(&index);
                Ok(())
            } else {
                // `down()` removed this gateway while `up()` was still running.
                drop(st);
                if let Some(c) = out.client {
                    stop_client(&c, &running);
                }
                delete_ns(index);
                remove_client_dir(index, seq);
                gateways().reserved.remove(&index);
                Err(msg!("the gateway {id} was cancelled while starting"))
            }
        }
        Err(e) => {
            if st.map.get(id).is_some_and(|g| g.seq == seq) {
                st.map.remove(id);
            }
            drop(st);
            delete_ns(index);
            remove_client_dir(index, seq);
            gateways().reserved.remove(&index);
            println!("[{id}] {e}");
            Err(e)
        }
    }
}

pub fn down(id: &str) -> Result<(), String> {
    let gw = gateways()
        .map
        .remove(id)
        .ok_or_else(|| msg!("the gateway {id} doesn't exist"))?;
    if !gw.up {
        // `up()` still owns `index` in `reserved` and will clean it up when it finishes.
        println!("[{id}] {}", msg!("gateway cancelled while starting"));
        return Ok(());
    }
    if let Some(c) = &gw.client {
        stop_client(c, &gw.running);
    }
    delete_ns(gw.index);
    remove_client_dir(gw.index, gw.seq);
    println!("[{id}] {}", msg!("gateway removed"));
    Ok(())
}

/// Stops every active gateway cleanly (called before `poweroff`).
pub fn down_all() {
    let ids: Vec<String> = gateways().map.keys().cloned().collect();
    for id in ids {
        let _ = down(&id);
    }
}

fn stop_client(client: &ClientHandle, running: &Arc<Mutex<bool>>) {
    let _ = client.signal(libc::SIGTERM);
    for _ in 0..50 {
        if !*running.lock().unwrap() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    let _ = client.signal(libc::SIGKILL);
}

// The root end of the veth receives what the gateway sends. These
// are wire counters (including encapsulation), not payload sizes.
fn gateway_traffic(net_dev: &str, index: u32) -> Option<(u64, u64)> {
    let name = ns_name(index);
    let fields = net_dev
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(device, _)| device.trim() == name)?
        .1;
    let mut values = fields.split_ascii_whitespace();
    let tx = values.next()?.parse().ok()?;
    let rx = values.nth(7)?.parse().ok()?;
    Some((rx, tx))
}

pub fn list() -> Vec<GatewayInfo> {
    // Snapshot metadata under lock, then run state/DNS checks outside the lock
    // so spawning `wg` never stalls concurrent `gw_up`/`connect`/`gw_input`.
    struct Snap {
        id: String,
        index: u32,
        vpn: &'static str,
        up: bool,
        client_pid: Option<u32>,
        running: bool,
        static_dns: Vec<IpAddr>,
        prompt: PromptState,
    }
    let snaps: Vec<Snap> = gateways()
        .map
        .iter()
        .map(|(id, g)| Snap {
            id: id.clone(),
            index: g.index,
            vpn: g.vpn,
            up: g.up,
            client_pid: g.client.as_ref().map(|c| c.pid),
            running: *g.running.lock().unwrap(),
            static_dns: g.dns.clone(),
            prompt: g.prompt.lock().unwrap().clone(),
        })
        .collect();
    let counters = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let mut v: Vec<GatewayInfo> = snaps
        .into_iter()
        .map(|s| {
            let (state, handshake_age_secs) = match s.client_pid {
                _ if !s.up => ("starting".into(), None),
                Some(pid) if !s.running => (format!("down ({})", msg!("pid {pid} exited")), None),
                Some(pid) if s.vpn != "command" && !client_marker_exists(pid) => ("starting".into(), None),
                None if s.vpn == "wireguard" => wireguard_state(s.index),
                _ => ("up".into(), None),
            };
            let dns = match s.client_pid {
                Some(pid) => read_client_dns(pid).servers,
                None => s.static_dns,
            };
            let prompt_id = s.prompt.text.as_ref().map(|_| s.prompt.id);
            // A login waiting in the browser: only while the client runs and
            // the tunnel is not up yet.
            let saml_url = match s.client_pid {
                Some(pid) if state == "starting" => client_saml_url(pid),
                _ => None,
            };
            let traffic = gateway_traffic(&counters, s.index);
            GatewayInfo {
                handshake_age_secs,
                rx_bytes: traffic.map(|t| t.0),
                tx_bytes: traffic.map(|t| t.1),
                id: s.id,
                index: s.index,
                vpn: s.vpn,
                state,
                dns: dns.iter().map(IpAddr::to_string).collect(),
                prompt: s.prompt.text,
                prompt_id,
                saml_url,
            }
        })
        .collect();
    v.sort_by_key(|g| g.index);
    v
}

pub fn log(id: &str) -> Result<Vec<String>, String> {
    let st = gateways();
    let gw = st.map.get(id).ok_or_else(|| msg!("the gateway {id} doesn't exist"))?;
    Ok(gw.log.lock().unwrap().iter().cloned().collect())
}

/// After the Mac sleeps or changes networks, NAT mappings and TCP sessions
/// of the tunnels may be dead without the clients knowing yet:
/// - WireGuard re-resolves hostname endpoints and moves to a fresh UDP port;
/// - openconnect reconnects (SIGUSR2), OpenVPN restarts (SIGUSR1) and IPsec
///   triggers an initiate/rekey (SIGUSR1);
/// - openfortivpn exits when its tunnel dies and is started again on demand.
///
/// Returns the gateways it touched.
pub fn kick() -> Vec<String> {
    struct KickTarget {
        id: String,
        index: u32,
        vpn: &'static str,
        client: Option<Arc<ClientHandle>>,
        wg_eps: Vec<(String, String)>,
    }
    let gws: Vec<KickTarget> = gateways()
        .map
        .iter()
        .filter(|(_, g)| g.up)
        .map(|(id, g)| KickTarget {
            id: id.clone(),
            index: g.index,
            vpn: g.vpn,
            client: g.client.clone(),
            wg_eps: g.wg_endpoints.clone(),
        })
        .collect();
    let mut done = vec![];
    for t in gws {
        let KickTarget {
            id,
            index,
            vpn,
            client,
            wg_eps,
        } = t;
        let ok = match (vpn, client) {
            ("wireguard", _) => {
                let ns = ns_name(index);
                let a1 = link_addr(index, 1).to_string();
                for (pk, hostport) in &wg_eps {
                    if let Ok(addr) = wg::resolve_endpoint(hostport)
                        && let IpAddr::V4(v4) = addr.ip()
                    {
                        let _ = run(&[
                            "ip",
                            "-n",
                            &ns,
                            "route",
                            "replace",
                            &format!("{v4}/32"),
                            "via",
                            &a1,
                            "dev",
                            "eth0",
                        ]);
                        let _ = run_in(
                            index,
                            &["wg", "set", "wg0", "peer", pk, "endpoint", &addr.to_string()],
                            None,
                        );
                    }
                }
                run_in(index, &["wg", "set", "wg0", "listen-port", "0"], None).is_ok()
            }
            ("openconnect", Some(c)) => c.signal(libc::SIGUSR2),
            ("openvpn", Some(c)) => c.signal(libc::SIGUSR1),
            ("ipsec", Some(c)) => c.signal(libc::SIGUSR1),
            _ => false,
        };
        if ok {
            let note = msg!("the Mac's network changed or it woke from sleep: tunnel renewed");
            println!("[{id}] {note}");
            if let Some(g) = gateways().map.get(&id) {
                push_log(&g.log, note);
            }
            done.push(id);
        }
    }
    done
}

/// Answers the pending prompt of gateway `id`'s VPN client.
pub fn input(id: &str, text: &str) -> Result<(), String> {
    let (stdin, prompt, output_tx, log) = {
        let st = gateways();
        let gw = st.map.get(id).ok_or_else(|| msg!("the gateway {id} doesn't exist"))?;
        (
            gw.stdin.clone(),
            gw.prompt.clone(),
            gw.output_tx.clone(),
            gw.log.clone(),
        )
    };
    if text.contains(['\n', '\r', '\0']) {
        return Err(msg!("the answer can't have line breaks"));
    }
    let mut stdin = stdin.lock().unwrap();
    let pipe = stdin
        .as_mut()
        .ok_or_else(|| msg!("the VPN client isn't waiting for anything"))?;
    writeln!(pipe, "{text}").map_err(|e| msg!("couldn't answer the VPN client: {e}"))?;
    let asked = prompt.lock().unwrap().text.take();
    if let Some(tx) = output_tx.lock().unwrap().as_ref() {
        let _ = tx.send(OutputMsg::Answered);
    }
    push_log(&log, msg!("{} (answered)", asked.unwrap_or_default()));
    Ok(())
}

/// Opens a TCP connection to `host:port` from inside gateway `id`.
pub fn connect(id: &str, host: &str, port: u16) -> Result<TcpStream, String> {
    let (index, dns_cfg, log) = {
        let st = gateways();
        let gw = st.map.get(id).ok_or_else(|| msg!("the gateway {id} doesn't exist"))?;
        if !gw.up {
            return Err(msg!("the gateway {id} is still being created"));
        }
        (gw.index, gw.dns_config(), gw.log.clone())
    };
    let host = host.to_string();
    let path = ns_path(index);
    // setns only affects the calling thread: do the work on a fresh one.
    let result = std::thread::spawn(move || -> Result<TcpStream, String> {
        util::enter_netns(&path)?;
        let addrs = dns::resolve_with_search(&host, &dns_cfg.servers, &dns_cfg.search, MARK)?;
        let mut last = String::new();
        let until = std::time::Instant::now() + CONNECT_TIMEOUT;
        let mut addrs = addrs;
        if let Some(i) = addrs.iter().position(|ip| ip.is_ipv6() != addrs[0].is_ipv6()) {
            addrs.swap(1, i);
        }
        let count = addrs.len();
        for (i, ip) in addrs.into_iter().enumerate() {
            let addr = SocketAddr::new(ip, port);
            let Some(left) = until.checked_duration_since(std::time::Instant::now()) else {
                break;
            };
            match connect_marked(addr, left / (count - i) as u32) {
                Ok(s) => return Ok(s),
                Err(e) => last = format!("{addr}: {e}"),
            }
        }
        Err(msg!("can't connect to {host}:{port}: {last}"))
    })
    .join()
    .map_err(|_| msg!("internal error while connecting"))?;
    if let Err(e) = &result {
        push_log(&log, e.clone());
    }
    result
}

fn connect_marked(addr: SocketAddr, timeout: Duration) -> std::io::Result<TcpStream> {
    use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_mark(MARK)?;
    sock.connect_timeout(&addr.into(), timeout)?;
    sock.set_tcp_nodelay(true)?;
    let ka = TcpKeepalive::new()
        .with_time(Duration::from_secs(30))
        .with_interval(Duration::from_secs(10))
        .with_retries(3);
    let _ = sock.set_tcp_keepalive(&ka);
    Ok(sock.into())
}

#[cfg(test)]
mod tests {
    #[test]
    fn veth_counters_are_from_the_gateway_perspective() {
        let dev = " rgw11: 4 0 0 0 0 0 0 0 3\n rgw1: 12 1 0 0 0 0 0 0 90 2";
        assert_eq!(super::gateway_traffic(dev, 1), Some((90, 12)));
        assert_eq!(super::gateway_traffic(dev, 2), None);
    }

    use super::*;

    #[test]
    fn handshake_states() {
        assert_eq!(
            handshake_state("pk1\t0\n", 1000),
            ("connecting (no handshake)".into(), None)
        );
        assert_eq!(handshake_state("pk1\t990\npk2\t950\n", 1000), ("up".into(), Some(50)));
        assert!(handshake_state("pk1\t500\n", 1000).0.starts_with("down"));
        assert_eq!(handshake_state("", 1000), ("connecting (no handshake)".into(), None));
    }

    #[test]
    fn prompts_and_lines() {
        let mut out = Output::default();
        assert_eq!(out.feed(1, b"POST https://vpn/\nPass"), ["POST https://vpn/"]);
        assert_eq!(out.pending(), None, "half a log line is not a prompt");
        assert!(out.feed(1, b"word: ").is_empty());
        assert_eq!(out.pending().as_deref(), Some("Password:"));
        out.clear_partial();
        assert_eq!(out.pending(), None, "answered prompt must not re-fire");
        assert_eq!(out.feed(0, b"50%\r100%\r\n"), ["100%"]);
    }

    #[test]
    fn validates_openvpn_directives() {
        assert!(validate_openvpn_conf("client\nremote vpn.example 1194\nauth-user-pass auth.txt\n").is_ok());
        assert!(validate_openvpn_conf("remote vpn 1194\n<ca>\nscript-security 3\n</ca>\n").is_ok());
        assert!(validate_openvpn_conf("remote vpn 1194\nscript-security 3\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\naskpass key-pass.txt\n").is_ok());
        assert!(validate_openvpn_conf("remote vpn 1194\naskpass /etc/shadow\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\naskpass\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\n--up /bin/sh\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\nPLUGIN /tmp/evil.so\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\n<pkcs12>\nTUlJ\n</pkcs12>\n").is_ok());
        assert!(validate_openvpn_conf("remote vpn 1194\npkcs12 /var/lib/cefiro-terminal/gw1/x.p12\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\nauth-user-pass /etc/shadow\n").is_err());
        assert!(validate_openvpn_conf("<connection>\ntls-verify /bin/sh\n</connection>\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\n\"up\" /bin/sh\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\n\\script-security 3\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\ndns-updown /bin/sh\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\nca /etc/passwd\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\nhttp-proxy-user-pass /etc/passwd\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\n<ca>\nunclosed\n").is_err());
        assert!(validate_openvpn_conf("remote vpn 1194\nproviders legacy default\n").is_ok());
        assert!(validate_openvpn_conf("remote vpn 1194\nproviders /tmp/evil.so\n").is_err());
    }

    #[test]
    fn link_addresses() {
        assert_eq!(link_addr(0, 1), Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(link_addr(0, 2), Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(link_addr(64, 1), Ipv4Addr::new(198, 18, 1, 1));
        assert_eq!(link_addr(MAX_GATEWAYS - 1, 2), Ipv4Addr::new(198, 19, 255, 254));
    }
}
