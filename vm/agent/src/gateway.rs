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
//!
//! A gateway may go out through another one (`gw_up` with `parent`): the
//! outer end of its veth then lives in the parent's namespace instead of the
//! root one, the parent forwards and NATs it into its own tunnel and never
//! out of its `eth0` (no fallback to the uplink), and its VPN client
//! resolves names with the parent's DNS. Taking a parent down takes its
//! children down first.
//!
//! Split tunnelling and resolver rules (`routing`) are applied here too, when
//! the agent resolves and connects on the user's behalf: destinations in the
//! gateway's networks get [`MARK`] (tunnel only), others are refused or, with
//! `direct`, get [`DIRECT_MARK`], which policy routing sends out of `eth0`
//! and a rule keeps out of the tunnel. A prober measures the round trip
//! through each tunnel (a DNS query to a server on the other side).

use crate::nsrun::{DNS_FILE, UP_MARKER};
use crate::proto::shared::routing::{Net, Routing};
use crate::proto::shared::{MAX_NESTING, ovpn};
use crate::proto::{GatewayInfo, Latency, Vpn};
use crate::util::{self, run};
use crate::{clients, dns, wg};
use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

/// Socket mark of the traffic made on behalf of the user.
pub const MARK: u32 = 0x1;
/// Socket mark of the user's traffic that leaves outside the tunnel
/// (`routing.direct`), with its own routing table.
pub const DIRECT_MARK: u32 = 0x2;
const DIRECT_TABLE: &str = "52";
/// Routing table of the way out to the DNS servers a VPN client starts with.
const RESOLVER_TABLE: &str = "53";
/// How often each tunnel's round trip is measured, and how long one may take.
const LATENCY_EVERY: Duration = Duration::from_secs(10);
const LATENCY_TIMEOUT: Duration = Duration::from_secs(3);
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
    /// Indices in use by an in-flight `up()` call (the new gateway itself
    /// and, when nested, its parent's index so `down(parent)` cannot recycle
    /// it while the child is mid-setup) or by a `down()` that has not deleted
    /// the namespace yet.
    reserved: HashMap<u32, usize>,
    next_gen: u64,
}

impl GatewaysState {
    fn next_index(&self) -> Option<u32> {
        (0..MAX_GATEWAYS).find(|i| !self.reserved.contains_key(i) && self.map.values().all(|g| g.index != *i))
    }

    fn reserve(&mut self, index: u32) {
        *self.reserved.entry(index).or_insert(0) += 1;
    }

    /// Takes gateway `id` out, keeping its index (and its parent's, whose
    /// namespace its teardown touches) reserved until the guard is dropped:
    /// a gateway created meanwhile must not get the `rgw<i>` about to go.
    fn remove(&mut self, id: &str) -> Option<(Gateway, ReserveGuard)> {
        let gw = self.map.remove(id)?;
        let guard = ReserveGuard::new(self, std::iter::once(gw.index).chain(gw.parent_index));
        Some((gw, guard))
    }

    fn release(&mut self, index: u32) {
        if let Some(count) = self.reserved.get_mut(&index) {
            *count -= 1;
            if *count == 0 {
                self.reserved.remove(&index);
            }
        }
    }
}

/// Keeps gateway indices reserved in [`GatewaysState::reserved`] until
/// explicitly released under the lock or dropped after cleanup.
struct ReserveGuard {
    indices: Vec<u32>,
}

impl ReserveGuard {
    fn new(st: &mut GatewaysState, indices: impl IntoIterator<Item = u32>) -> Self {
        let mut kept = Vec::new();
        for idx in indices {
            st.reserve(idx);
            kept.push(idx);
        }
        Self { indices: kept }
    }

    fn release_locked(&mut self, st: &mut GatewaysState) {
        for idx in self.indices.drain(..) {
            st.release(idx);
        }
    }
}

impl Drop for ReserveGuard {
    fn drop(&mut self) {
        if self.indices.is_empty() {
            return;
        }
        let mut st = gateways();
        self.release_locked(&mut st);
    }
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

/// The last round trip measured through a tunnel.
#[derive(Default)]
struct Probe {
    target: Option<IpAddr>,
    last: Option<(Duration, Instant)>,
    error: Option<String>,
}

struct Gateway {
    seq: u64,
    index: u32,
    vpn: &'static str,
    /// The gateway it goes out through, its index, and how deep it is (0
    /// for one that goes out through the VM's uplink).
    parent: Option<String>,
    parent_index: Option<u32>,
    depth: usize,
    routing: Arc<Routing>,
    /// DNS servers its client was given by the parent (not the tunnel's).
    inherited_dns: Vec<IpAddr>,
    /// Who resolves what goes direct: the parent's DNS, or the uplink's.
    outside_dns: Vec<IpAddr>,
    latency: Arc<Mutex<Probe>>,
    /// The HOTP counter its client left when it exited ([`clients::hotp_counter`]).
    hotp_counter: Arc<Mutex<Option<u64>>>,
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

/// The DNS a VPN client got from its tunnel: what it wrote to its
/// [`DNS_FILE`], or its resolv.conf without the servers it started with
/// (the uplink's, or those `inherited` from the gateway it goes through).
fn read_client_dns(pid: u32, inherited: &[IpAddr]) -> dns::DnsConfig {
    if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/root{DNS_FILE}")) {
        let cfg = dns::parse_resolv_conf(&s);
        if !cfg.servers.is_empty() || !cfg.search.is_empty() {
            return cfg;
        }
    }
    if let Ok(s) = std::fs::read_to_string(format!("/proc/{pid}/root/etc/resolv.conf")) {
        let mut cfg = dns::parse_resolv_conf(&s);
        let up = uplink_dns();
        cfg.servers.retain(|ip| !up.contains(ip) && !inherited.contains(ip));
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
    /// The tunnel's DNS, with the search domains of its resolver rules.
    fn dns_config(&self) -> dns::DnsConfig {
        let mut cfg = match &self.client {
            Some(c) => read_client_dns(c.pid, &self.inherited_dns),
            None => dns::DnsConfig {
                servers: self.dns.clone(),
                search: self.search.clone(),
            },
        };
        for d in &self.routing.search {
            if !cfg.search.iter().any(|s| s.eq_ignore_ascii_case(d)) {
                cfg.search.push(d.clone());
            }
        }
        cfg
    }
}

/// The server the prober measures: the tunnel's first DNS server, else the
/// first one a resolver rule names.
fn latency_target(servers: &[IpAddr], routing: &Routing) -> Option<IpAddr> {
    servers.first().copied().or_else(|| {
        routing
            .dns
            .iter()
            .flat_map(|r| r.servers.iter())
            .find_map(|s| s.parse().ok())
    })
}

/// Which servers resolve `name` in a gateway, and with which socket mark:
/// the servers of the most specific resolver rule that covers it (the
/// tunnel's when it names none), through the tunnel. With `direct`, all
/// unmatched names use outside DNS, including when there are no rules.
fn dns_route(name: &str, routing: &Routing, tunnel: &[IpAddr], outside: &[IpAddr]) -> (Vec<IpAddr>, u32) {
    if let Some(rule) = routing.rule_for(name) {
        let own: Vec<IpAddr> = rule.servers.iter().filter_map(|s| s.parse().ok()).collect();
        return (if own.is_empty() { tunnel.to_vec() } else { own }, MARK);
    }
    if routing.direct {
        return (outside.to_vec(), DIRECT_MARK);
    }
    (tunnel.to_vec(), MARK)
}

/// DNS servers for resolving `name` through a parent gateway's tunnel: the
/// servers of the matching resolver rule (if it names any), else the parent
/// tunnel's DNS servers; always with [`MARK`] (never direct).
fn parent_dns_route(name: &str, routing: &Routing, tunnel: &[IpAddr]) -> (Vec<IpAddr>, u32) {
    if let Some(rule) = routing.rule_for(name) {
        let own: Vec<IpAddr> = rule.servers.iter().filter_map(|s| s.parse().ok()).collect();
        if !own.is_empty() {
            return (own, MARK);
        }
    }
    (tunnel.to_vec(), MARK)
}

/// The socket mark for a connection to `ip`: [`MARK`] if it is loopback
/// (e.g. openconnect's local SAML callback listener) or belongs to the
/// tunnel, [`DIRECT_MARK`] if it may go direct, `None` if it may not leave.
fn connect_mark(ip: IpAddr, routing: &Routing) -> Option<u32> {
    // `::ffff:10.1.2.3` is 10.1.2.3 on the wire, and `::ffff:127.0.0.1` loopback.
    let ip = ip.to_canonical();
    if ip.is_loopback() || routing.in_tunnel(ip) {
        Some(MARK)
    } else if routing.direct {
        Some(DIRECT_MARK)
    } else {
        None
    }
}

/// How old a peer's last handshake may be for its tunnel to count as up:
/// WireGuard renews it every 2 minutes while there is traffic or a keepalive.
const HANDSHAKE_MAX_AGE: u64 = 180;

/// The state of a WireGuard gateway, and the age of its oldest handshake
/// ([`handshake_state`]).
fn wireguard_state(index: u32) -> (String, Option<u64>) {
    let Ok(out) = run_in(index, &["wg", "show", "wg0", "latest-handshakes"], None) else {
        return (format!("down ({})", msg!("no wg0")), None);
    };
    let now = std::time::UNIX_EPOCH.elapsed().map_or(0, |d| d.as_secs());
    handshake_state(&out, now)
}

/// WireGuard has no connection: the state comes from the time of each
/// peer's last handshake, as `wg show wg0 latest-handshakes` lists them (0
/// for a peer that never had one).
///
/// The tunnel is up while the handshake with one peer is recent: a peer
/// that is off, or that only connects inwards, doesn't take the others with
/// it, and what is routed to it fails by itself. It is `connecting` until
/// the first handshake with any peer, and `down` once the last one with
/// every peer is old.
///
/// The age is that of the oldest handshake, once every peer has had one
/// (`handshake_age_secs`): it tells a stale peer in a tunnel that is up.
fn handshake_state(latest_handshakes: &str, now: u64) -> (String, Option<u64>) {
    let times: Vec<u64> = latest_handshakes
        .lines()
        .filter_map(|l| l.split_whitespace().nth(1)?.parse().ok())
        .collect();
    let Some(newest) = times.iter().copied().filter(|t| *t != 0).max() else {
        return (format!("connecting ({})", msg!("no handshake")), None);
    };
    let age = now.saturating_sub(newest);
    let state = if age > HANDSHAKE_MAX_AGE {
        format!("down ({})", msg!("last handshake {} s ago", age))
    } else {
        "up".into()
    };
    let oldest = times.iter().copied().min().filter(|t| *t != 0);
    (state, oldest.map(|t| now.saturating_sub(t)))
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

/// Opens the namespace of gateway `index`. Under the gateways' lock, with
/// that gateway in the map and up, the descriptor is its namespace whatever
/// happens next. The name is not: once the gateway is removed, `rgw<index>`
/// is the namespace of the next one that takes its index, so what runs after
/// the lock is released enters by descriptor and never by name.
fn open_ns(index: u32) -> Result<File, String> {
    util::open_netns(&ns_path(index))
}

/// Runs `argv` with the network namespace of gateway `index`, found by name:
/// for a gateway that is in the map, or whose index is reserved.
fn run_in(index: u32, argv: &[&str], stdin: Option<&str>) -> Result<String, String> {
    run_in_ns(&open_ns(index)?, argv, stdin)
}

/// Runs `argv` with the network namespace `ns`.
fn run_in_ns(ns: &File, argv: &[&str], stdin: Option<&str>) -> Result<String, String> {
    // The descriptor is open before the fork, so `pre_exec` only calls
    // async-signal-safe `setns(2)` without any heap allocations.
    let ns_fd = ns.as_raw_fd();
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
/// root namespace, or through the `parent` gateway's (used by the VPN client
/// to reach its server).
fn create_ns(index: u32, parent: Option<u32>) -> Result<(), String> {
    let (ns, outer) = (ns_name(index), ns_name(index));
    let (a1, a2) = (link_addr(index, 1), link_addr(index, 2));
    run(&["ip", "netns", "add", &ns])?;
    run(&[
        "ip", "link", "add", &outer, "type", "veth", "peer", "name", "eth0", "netns", &ns,
    ])?;
    // Disable IPv6 and enforce strict reverse-path filtering on the uplink veth
    // to prevent link-local fe80:: traffic and source-IP spoofing across gateways.
    let sysctls = format!(
        "echo 1 > /proc/sys/net/ipv6/conf/{outer}/disable_ipv6; echo 1 > /proc/sys/net/ipv4/conf/{outer}/rp_filter"
    );
    match parent {
        None => {
            let _ = std::fs::write(format!("/proc/sys/net/ipv6/conf/{outer}/disable_ipv6"), "1");
            let _ = std::fs::write(format!("/proc/sys/net/ipv4/conf/{outer}/rp_filter"), "1");
            run(&["ip", "addr", "add", &format!("{a1}/30"), "dev", &outer])?;
            run(&["ip", "link", "set", &outer, "up"])?;
        }
        Some(p) => {
            // The outer end lives in the parent gateway: its tunnel is this one's uplink.
            let pns = ns_name(p);
            run(&["ip", "link", "set", &outer, "netns", &pns])?;
            let _ = run_in(p, &["sh", "-c", &sysctls], None);
            run(&["ip", "-n", &pns, "addr", "add", &format!("{a1}/30"), "dev", &outer])?;
            run(&["ip", "-n", &pns, "link", "set", &outer, "up"])?;
        }
    }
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

/// The kill switch: the user's traffic of the tunnel never leaves through
/// `eth0`, and what goes direct never enters the tunnel.
fn kill_switch(index: u32) -> Result<(), String> {
    let rules = format!(
        "table inet cefiro_terminal {{
  chain output {{ type filter hook output priority filter; policy accept;
    meta mark & {MARK:#x} == {MARK:#x} oifname \"eth0\" counter reject with icmpx type admin-prohibited
    meta mark & {DIRECT_MARK:#x} == {DIRECT_MARK:#x} oifname != \"eth0\" oifname != \"lo\" counter reject with icmpx type admin-prohibited
  }}
}}
"
    );
    run_in(index, &["nft", "-f", "-"], Some(&rules)).map(drop)
}

/// Sends what goes direct (`DIRECT_MARK`) out of `eth0`, whatever routes
/// the VPN installs in the main table.
fn direct_route(index: u32) -> Result<(), String> {
    let ns = ns_name(index);
    let a1 = link_addr(index, 1).to_string();
    let mark = format!("{DIRECT_MARK:#x}/{DIRECT_MARK:#x}");
    run(&[
        "ip",
        "-n",
        &ns,
        "rule",
        "add",
        "fwmark",
        &mark,
        "lookup",
        DIRECT_TABLE,
        "priority",
        "100",
    ])?;
    run(&[
        "ip",
        "-n",
        &ns,
        "route",
        "replace",
        "default",
        "via",
        &a1,
        "dev",
        "eth0",
        "table",
        DIRECT_TABLE,
    ])
    .map(drop)
}

/// The rules that keep the DNS servers a VPN client starts with (`servers`)
/// reachable outside its tunnel, once the tunnel has taken the default route:
/// a client that reconnects by itself resolves its server's name again while
/// the old tunnel is dead. Only the namespace's own traffic without [`MARK`],
/// i.e. the client's: the user's still goes by the main table, into the
/// tunnel or the kill switch, even to those same addresses.
fn resolver_rules(ns: &str, a1: &str, servers: &[IpAddr]) -> Vec<Vec<String>> {
    let servers: Vec<_> = servers.iter().filter(|ip| ip.is_ipv4()).collect();
    if servers.is_empty() {
        return vec![];
    }
    let argv = |s: String| s.split(' ').map(String::from).collect();
    let route = format!("ip -n {ns} route replace default via {a1} dev eth0 table {RESOLVER_TABLE}");
    let rules = servers.into_iter().map(|ip| {
        format!("ip -n {ns} rule add iif lo fwmark 0x0/{MARK:#x} to {ip}/32 lookup {RESOLVER_TABLE} priority 90")
    });
    std::iter::once(route).chain(rules).map(argv).collect()
}

/// Applies [`resolver_rules`] in gateway `index`.
fn resolver_route(index: u32, servers: &[IpAddr]) -> Result<(), String> {
    for argv in resolver_rules(&ns_name(index), &link_addr(index, 1).to_string(), servers) {
        run(&argv.iter().map(String::as_str).collect::<Vec<_>>())?;
    }
    Ok(())
}

/// Normalizes an IPv4 prefix to an inclusive `[start, end]` interval with host
/// bits masked.
fn ipv4_interval(ip: Ipv4Addr, len: u8) -> (u32, u32) {
    if len == 0 {
        (0, u32::MAX)
    } else {
        let mask = u32::MAX << (32 - len);
        let start = u32::from(ip) & mask;
        (start, start | !mask)
    }
}

/// Merges overlapping or adjacent inclusive IPv4 intervals into minimal
/// aligned `(network, prefix_len)` CIDRs. Returns `None` if the merged
/// intervals cover all of `0.0.0.0/0`.
fn normalize_ipv4_cidrs(mut intervals: Vec<(u32, u32)>) -> Option<Vec<(Ipv4Addr, u8)>> {
    intervals.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::new();
    for (start, end) in intervals {
        if let Some(last) = merged.last_mut()
            && start.saturating_sub(1) <= last.1
        {
            last.1 = last.1.max(end);
        } else {
            merged.push((start, end));
        }
    }
    if merged.as_slice() == [(0, u32::MAX)] {
        return None;
    }
    let mut cidrs = Vec::new();
    for (mut start, end) in merged {
        loop {
            let max_align = start.trailing_zeros();
            let remaining = (end - start) as u64 + 1;
            let max_size = 63 - remaining.leading_zeros();
            let host_bits = max_align.min(max_size);
            cidrs.push((Ipv4Addr::from(start), (32 - host_bits) as u8));
            let next = start as u64 + (1u64 << host_bits);
            if next > end as u64 {
                break;
            }
            start = next as u32;
        }
    }
    Some(cidrs)
}

/// Builds the nftables script for a gateway that others go out through.
fn nest_rules_nft(routes: &Routing, dns: &[IpAddr]) -> String {
    let (allowed_set, only) = if routes.routes.is_empty() {
        (String::new(), String::new())
    } else {
        let mut intervals: Vec<(u32, u32)> = routes
            .nets()
            .into_iter()
            .filter_map(|n| match n.addr {
                IpAddr::V4(v4) => Some(ipv4_interval(v4, n.len)),
                IpAddr::V6(_) => None,
            })
            .collect();
        for ip in dns.iter().copied().chain(
            routes
                .dns
                .iter()
                .flat_map(|r| r.servers.iter())
                .filter_map(|s| s.parse::<IpAddr>().ok()),
        ) {
            if let IpAddr::V4(v4) = ip {
                intervals.push(ipv4_interval(v4, 32));
            }
        }
        match normalize_ipv4_cidrs(intervals) {
            None => (String::new(), String::new()),
            Some(cidrs) if cidrs.is_empty() => (String::new(), "    iifname \"rgw*\" drop\n".to_string()),
            Some(cidrs) => {
                let elems: Vec<String> = cidrs
                    .into_iter()
                    .map(|(ip, len)| {
                        if len == 32 {
                            ip.to_string()
                        } else {
                            format!("{ip}/{len}")
                        }
                    })
                    .collect();
                (
                    format!(
                        "  set allowed {{\n    type ipv4_addr\n    flags interval\n    auto-merge\n    elements = {{ {} }}\n  }}\n",
                        elems.join(", ")
                    ),
                    "    iifname \"rgw*\" ip daddr != @allowed drop\n".to_string(),
                )
            }
        }
    };
    format!(
        "table ip cefiro_terminal_nest
delete table ip cefiro_terminal_nest
table ip cefiro_terminal_nest {{
{allowed_set}  chain forward {{ type filter hook forward priority filter; policy drop;
    iifname \"rgw*\" oifname \"eth0\" drop
    oifname \"rgw*\" iifname \"eth0\" drop
    iifname \"rgw*\" oifname \"rgw*\" drop
{only}    ct state established,related accept
    iifname \"rgw*\" oifname != \"rgw*\" ip saddr 198.18.0.0/15 accept
  }}
  chain postrouting {{ type nat hook postrouting priority srcnat; policy accept;
    ip saddr 198.18.0.0/15 oifname != \"eth0\" oifname != \"rgw*\" masquerade
  }}
  chain input {{ type filter hook input priority filter; policy accept;
    iifname \"rgw*\" ct state established,related accept
    iifname \"rgw*\" drop
  }}
}}
"
    )
}

/// Rules of a gateway that others go out through: it forwards and NATs
/// them into its tunnel, never out of its own `eth0` or between sibling
/// children, and, if it has networks of its own (`routes`), only to those
/// (and to `dns` and its resolver rules' servers). The gateway itself is not
/// reachable from them.
fn nest_rules(index: u32, routes: &Routing, dns: &[IpAddr]) -> Result<(), String> {
    let rules = nest_rules_nft(routes, dns);
    run_in(index, &["sh", "-c", "echo 1 > /proc/sys/net/ipv4/ip_forward"], None)?;
    run_in(index, &["nft", "-f", "-"], Some(&rules)).map(drop)
}

fn delete_ns(index: u32, parent: Option<u32>) {
    let ns = ns_name(index);
    let _ = run(&["ip", "netns", "del", &ns]);
    match parent {
        Some(p) => {
            let _ = run(&["ip", "-n", &ns_name(p), "link", "del", &ns]);
        }
        None => {
            let _ = run(&["ip", "link", "del", &ns]);
        }
    }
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

/// The routes through `wg0` of a WireGuard tunnel's `AllowedIPs`: the
/// family and the destination of each `ip route replace`, without the host
/// bits a configuration may carry (`AllowedIPs = 10.8.0.1/24`), which the
/// kernel refuses in a route. The IPv6 ones only when the tunnel has an IPv6
/// address (`v6`): nothing would use them without.
fn wireguard_routes(allowed: &[Net], v6: bool) -> Vec<(&'static str, String)> {
    allowed
        .iter()
        .filter(|net| v6 || net.addr.is_ipv4())
        .map(|net| {
            let net = net.masked();
            let family = if net.addr.is_ipv4() { "-4" } else { "-6" };
            let dest = if net.len == 0 {
                "default".to_string()
            } else {
                net.to_string()
            };
            (family, dest)
        })
        .collect()
}

fn wireguard_up(
    index: u32,
    config: &str,
    log: &Log,
    resolve: &dyn Fn(&str) -> Result<SocketAddr, String>,
) -> Result<WgSetup, String> {
    let cfg = wg::parse(config, resolve)?;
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
    for (family, dest) in wireguard_routes(&cfg.allowed, v6) {
        ip(&[family, "route", "replace", &dest, "dev", "wg0"])?;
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

/// What a client shares with its gateway: log, running flag, stdin, prompt,
/// output channel, the DNS servers of the gateway it goes through, and the
/// HOTP counter it leaves.
type ClientIo<'a> = (
    &'a Log,
    &'a Arc<Mutex<bool>>,
    &'a Arc<Mutex<Option<ChildStdin>>>,
    &'a Arc<Mutex<PromptState>>,
    &'a Arc<Mutex<Option<mpsc::Sender<OutputMsg>>>>,
    Option<&'a [IpAddr]>,
    &'a Arc<Mutex<Option<u64>>>,
);

/// How long a line may stay unfinished before it counts as a prompt.
const PROMPT_IDLE: Duration = Duration::from_millis(400);

/// What a VPN client's output reader keeps between chunks.
#[derive(Default)]
struct Output {
    partial: [Vec<u8>; 2],
    /// A line was left unfinished since the last time-out of [`Output::next`].
    unsettled: bool,
}

impl Output {
    /// The next message. Times out, once, only if a line stays unfinished for
    /// [`PROMPT_IDLE`]: an idle client never wakes the VM.
    fn next(&mut self, rx: &mpsc::Receiver<OutputMsg>) -> Result<OutputMsg, mpsc::RecvTimeoutError> {
        if std::mem::take(&mut self.unsettled) {
            rx.recv_timeout(PROMPT_IDLE)
        } else {
            rx.recv().map_err(|_| mpsc::RecvTimeoutError::Disconnected)
        }
    }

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
        self.unsettled = self.partial.iter().any(|p| !p.is_empty());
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
    let (log, running, stdin_slot, prompt, output_tx_slot, inherited_dns, hotp_counter) = gw;
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut cmd = Command::new(exe);
    cmd.arg("nsrun").arg("--dir").arg(state_dir_path(index, seq));
    if let Some(servers) = inherited_dns {
        let list: Vec<String> = servers.iter().map(IpAddr::to_string).collect();
        cmd.arg("--dns").arg(list.join(" "));
    }
    let mut child = cmd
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
        // Its lines go to the gateway's log only: the console is for the VM.
        loop {
            match out.next(&rx) {
                Ok(OutputMsg::Chunk(i, chunk)) => {
                    prompt2.lock().unwrap().text = None;
                    for line in out.feed(i, &chunk) {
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

    let (log, running, stdin_slot, output_tx_slot, hotp_counter, id) = (
        log.clone(),
        running.clone(),
        stdin_slot.clone(),
        output_tx_slot.clone(),
        hotp_counter.clone(),
        id.to_string(),
    );
    std::thread::spawn(move || {
        let status = child.wait();
        *hotp_counter.lock().unwrap() = clients::hotp_counter(&state_dir_path(index, seq));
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

/// The agent's check of an OpenVPN profile: the rules the import on the
/// Mac follows too ([`ovpn::check_guest`]).
fn validate_openvpn_conf(config: &str) -> Result<(), String> {
    ovpn::check_guest(config).map_err(|v| v.message())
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
    Ok(openvpn_command(&dir, &exe.display().to_string()))
}

/// OpenVPN's command line, with the agent (`exe`) as its hooks.
fn openvpn_command(dir: &str, exe: &str) -> Vec<String> {
    let mut argv: Vec<String> = [
        "openvpn",
        "--cd",
        dir,
        "--config",
        "client.conf",
        "--script-security",
        "2",
    ]
    .map(String::from)
    .into();
    for (option, hook) in [
        ("--up", "ovpn-up"),
        ("--route-up", "ovpn-route-up"),
        ("--down", "ovpn-down"),
    ] {
        argv.extend([option.to_string(), format!("{exe} {hook}")]);
    }
    argv.push("--up-restart".into());
    argv
}

/// Resolves a VPN server's `host:port` inside the gateway it goes out
/// through (`parent`, its namespace), honoring `routing`'s conditional DNS
/// rules and always through its tunnel ([`MARK`]).
fn resolve_through(
    parent: &File,
    dns: &dns::DnsConfig,
    routing: &Arc<Routing>,
    hostport: &str,
) -> Result<SocketAddr, String> {
    let bad = || msg!("invalid endpoint: {hostport}");
    let (host, port) = hostport.rsplit_once(':').ok_or_else(bad)?;
    let port: u16 = port.parse().map_err(|_| bad())?;
    let host = host.trim_start_matches('[').trim_end_matches(']').to_string();
    let (ns, servers, search, routing) = (
        parent.try_clone().map_err(|e| e.to_string())?,
        dns.servers.clone(),
        dns.search.clone(),
        routing.clone(),
    );
    let ips = std::thread::spawn(move || -> Result<Vec<IpAddr>, String> {
        util::enter_netns(&ns)?;
        drop(ns);
        let route = |name: &str| parent_dns_route(name, &routing, &servers);
        dns::resolve_routed(&host, &search, &route)
    })
    .join()
    .map_err(|_| msg!("internal error while connecting"))??;
    let ip = ips
        .iter()
        .find(|i| i.is_ipv4())
        .or(ips.first())
        .copied()
        .ok_or_else(|| msg!("the endpoint {hostport} has no addresses"))?;
    Ok(SocketAddr::new(ip, port))
}

/// The name of the server `vpn` connects to, which its own client resolves
/// inside the gateway; `None` if it is an address or the client is not asked.
fn server_name(vpn: &Vpn) -> Option<String> {
    let hostport = match vpn {
        Vpn::Openconnect { server, .. } => {
            let s = server.trim();
            let s = s.split_once("://").map_or(s, |(_, rest)| rest);
            s.split('/').next().unwrap_or_default().to_string()
        }
        Vpn::Openfortivpn { server, .. } => server.trim().to_string(),
        Vpn::Openvpn { config, .. } => ovpn_remote(config)?,
        Vpn::Ipsec { spec: Some(spec), .. } => spec.server.trim().to_string(),
        _ => return None,
    };
    let (host, _) = clients::split_host_port(&hostport, "");
    (!host.is_empty() && host.parse::<IpAddr>().is_err()).then(|| host.to_string())
}

/// The first `remote` of an OpenVPN configuration.
fn ovpn_remote(config: &str) -> Option<String> {
    let mut in_tag: Option<String> = None;
    for line in ovpn::without_bom(config).lines() {
        if let Some(tag) = &in_tag {
            if ovpn::closes_tag(line, tag).ok()? {
                in_tag = None;
            }
            continue;
        }
        let words = ovpn::tokenize(line).ok()?;
        in_tag = ovpn::opens_tag(&words).ok()?;
        if ovpn::directive(&words).as_deref() == Some("remote") {
            return words.get(1).cloned();
        }
    }
    None
}

/// The DNS servers a VPN client inside gateway `parent` starts with: those
/// that `parent`'s resolver rules name for its server, else its tunnel's.
fn client_dns(vpn: &Vpn, routing: &Routing, tunnel: &[IpAddr]) -> Vec<IpAddr> {
    match server_name(vpn) {
        Some(name) => parent_dns_route(&name, routing, tunnel).0,
        None => tunnel.to_vec(),
    }
}

/// What `up_with` knows of the gateway a new one goes out through.
struct ParentInfo {
    id: String,
    index: u32,
    depth: usize,
    dns: dns::DnsConfig,
    routing: Arc<Routing>,
}

/// Creates gateway `id` with its VPN, going out through gateway `parent`
/// (or the VM's uplink), with split tunnelling and resolver rules `routing`.
pub fn up_with(id: &str, vpn: Vpn, parent: Option<&str>, routing: Routing) -> Result<(), String> {
    if id.is_empty() || id.len() > 64 {
        return Err(msg!("invalid gateway id"));
    }
    if matches!(vpn, Vpn::Command { .. } | Vpn::None) && !crate::server::allow_exec() {
        return Err(msg!("unsupported VPN mode"));
    }
    routing.check().map_err(String::from)?;
    let routing = Arc::new(routing);
    let log: Log = Default::default();
    let running = Arc::new(Mutex::new(false));
    let stdin: Arc<Mutex<Option<ChildStdin>>> = Default::default();
    let prompt: Arc<Mutex<PromptState>> = Default::default();
    let output_tx: Arc<Mutex<Option<mpsc::Sender<OutputMsg>>>> = Default::default();
    let hotp_counter: Arc<Mutex<Option<u64>>> = Default::default();
    let (index, seq, parent, client_servers, mut guard) = {
        let mut st = gateways();
        if st.map.contains_key(id) {
            return Err(msg!("the gateway {id} is already up"));
        }
        let parent = match parent {
            None => None,
            Some(p) if p == id => return Err(msg!("a gateway can't go through itself")),
            Some(p) => {
                let pg = st
                    .map
                    .get(p)
                    .ok_or_else(|| msg!("the gateway {p} that this one goes through isn't in the VM"))?;
                if !pg.up {
                    return Err(msg!(
                        "the gateway {p} that this one goes through is still being created"
                    ));
                }
                if pg.depth + 1 >= MAX_NESTING {
                    return Err(msg!("too many VPNs inside one another"));
                }
                Some(ParentInfo {
                    id: p.to_string(),
                    index: pg.index,
                    depth: pg.depth + 1,
                    dns: pg.dns_config(),
                    routing: pg.routing.clone(),
                })
            }
        };
        let index = st
            .next_index()
            .ok_or_else(|| msg!("no addresses left for more gateways"))?;
        st.next_gen = st.next_gen.wrapping_add(1);
        let seq = st.next_gen;
        let guard = ReserveGuard::new(&mut st, std::iter::once(index).chain(parent.as_ref().map(|p| p.index)));
        let outside_dns = match &parent {
            Some(p) => p.dns.servers.clone(),
            None => uplink_dns().to_vec(),
        };
        let client_servers = parent.as_ref().map(|p| client_dns(&vpn, &p.routing, &p.dns.servers));
        // None of them are the new tunnel's own when read back.
        let mut inherited_dns = parent.as_ref().map(|p| p.dns.servers.clone()).unwrap_or_default();
        for ip in client_servers.iter().flatten() {
            if !inherited_dns.contains(ip) {
                inherited_dns.push(*ip);
            }
        }
        let placeholder = Gateway {
            seq,
            index,
            vpn: vpn.kind(),
            parent: parent.as_ref().map(|p| p.id.clone()),
            parent_index: parent.as_ref().map(|p| p.index),
            depth: parent.as_ref().map_or(0, |p| p.depth),
            routing: routing.clone(),
            outside_dns,
            inherited_dns,
            latency: Default::default(),
            hotp_counter: hotp_counter.clone(),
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
        (index, seq, parent, client_servers, guard)
    };
    let parent_index = parent.as_ref().map(|p| p.index);
    let inherited = client_servers.as_deref();
    let client = (&log, &running, &stdin, &prompt, &output_tx, inherited, &hotp_counter);
    match &parent {
        Some(p) => push_log(
            &log,
            msg!(
                "creating the gateway {id} ({}) in {} through {}",
                vpn.kind(),
                ns_name(index),
                p.id
            ),
        ),
        None => push_log(
            &log,
            msg!("creating the gateway {id} ({}) in {}", vpn.kind(), ns_name(index)),
        ),
    }
    let result = (|| -> Result<UpOutcome, String> {
        delete_ns(index, parent_index); // leftovers of a crashed agent
        if let Some(p) = &parent {
            nest_rules(p.index, &p.routing, &p.dns.servers)?;
        }
        create_ns(index, parent_index)?;
        if !matches!(vpn, Vpn::None) {
            kill_switch(index)?;
            resolver_route(index, inherited.unwrap_or(uplink_dns()))?;
        }
        if routing.direct {
            direct_route(index)?;
        }
        let client_only = |c: Arc<ClientHandle>| UpOutcome {
            dns: vec![],
            search: vec![],
            wg_endpoints: vec![],
            client: Some(c),
        };
        match &vpn {
            Vpn::Wireguard { config } => {
                let wg = match &parent {
                    // By name: the parent's index stays reserved while this runs.
                    Some(p) => wireguard_up(index, config, &log, &|hp| {
                        resolve_through(&open_ns(p.index)?, &p.dns, &p.routing, hp)
                    })?,
                    None => wireguard_up(index, config, &log, &wg::resolve_endpoint)?,
                };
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
            Vpn::Ipsec { config, files, spec } => {
                let dir = client_dir(index, seq)?;
                let argv = match spec {
                    Some(_) if !config.is_empty() || !files.is_empty() => {
                        return Err(msg!("IPsec settings come typed or as a swanctl.conf, not both"));
                    }
                    Some(spec) => clients::ipsec_argv_spec(&dir, spec)?,
                    None => clients::ipsec_argv(&dir, config, files)?,
                };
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
            let parent_ok = parent
                .as_ref()
                .is_none_or(|p| st.map.get(&p.id).is_some_and(|pg| pg.index == p.index && pg.up));
            if parent_ok
                && let Some(g) = st.map.get_mut(id)
                && g.seq == seq
            {
                g.dns = out.dns;
                g.search = out.search;
                g.wg_endpoints = out.wg_endpoints;
                g.client = out.client;
                g.up = true;
                guard.release_locked(&mut st);
                drop(st);
                start_prober();
                Ok(())
            } else {
                // `down()` removed this gateway (or its parent) while `up()` was still running.
                if st.map.get(id).is_some_and(|g| g.seq == seq) {
                    st.map.remove(id);
                }
                drop(st);
                if let Some(c) = out.client {
                    stop_client(&c, &running);
                }
                delete_ns(index, parent_index);
                remove_client_dir(index, seq);
                drop(guard);
                Err(msg!("the gateway {id} was cancelled while starting"))
            }
        }
        Err(e) => {
            if st.map.get(id).is_some_and(|g| g.seq == seq) {
                st.map.remove(id);
            }
            drop(st);
            delete_ns(index, parent_index);
            remove_client_dir(index, seq);
            drop(guard);
            println!("[{id}] {e}");
            Err(e)
        }
    }
}

/// Takes gateway `id` down, and first every gateway that goes out through it.
pub fn down(id: &str) -> Result<(), String> {
    let (gw, _index) = loop {
        let mut st = gateways();
        let children: Vec<String> = st
            .map
            .iter()
            .filter(|(_, g)| g.parent.as_deref() == Some(id))
            .map(|(child, _)| child.clone())
            .collect();
        if children.is_empty() {
            break st.remove(id).ok_or_else(|| msg!("the gateway {id} doesn't exist"))?;
        }
        drop(st);
        for child in children {
            let _ = down(&child);
        }
    };
    if !gw.up {
        // `up()` keeps `index` reserved too and will clean it up when it finishes.
        println!("[{id}] {}", msg!("gateway cancelled while starting"));
        return Ok(());
    }
    if let Some(c) = &gw.client {
        stop_client(c, &gw.running);
    }
    delete_ns(gw.index, gw.parent_index);
    remove_client_dir(gw.index, gw.seq);
    println!("[{id}] {}", msg!("gateway removed"));
    Ok(())
}

/// Stops every active gateway cleanly (called before `poweroff`).
pub fn down_all() {
    // The innermost first: a gateway others go through stays until they are gone.
    let mut ids: Vec<(usize, String)> = gateways().map.iter().map(|(id, g)| (g.depth, id.clone())).collect();
    ids.sort_by_key(|(depth, _)| std::cmp::Reverse(*depth));
    for (_, id) in ids {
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

/// Counters of `eth0` inside a gateway's namespace (for one that goes out
/// through another gateway, whose outer end is not in the root namespace).
fn inner_traffic(index: u32) -> Option<(u64, u64)> {
    let ns = open_ns(index).ok()?;
    let dev = std::thread::spawn(move || -> Option<String> {
        util::enter_netns(&ns).ok()?;
        std::fs::read_to_string("/proc/thread-self/net/dev").ok()
    })
    .join()
    .ok()??;
    let fields = dev
        .lines()
        .filter_map(|line| line.split_once(':'))
        .find(|(device, _)| device.trim() == "eth0")?
        .1;
    let mut values = fields.split_ascii_whitespace();
    let rx = values.next()?.parse().ok()?;
    let tx = values.nth(7)?.parse().ok()?;
    Some((rx, tx))
}

/// The state of a gateway whose parent is in `parent_state`: down too when
/// the parent is down, whatever its own client thinks.
fn under_parent(own: String, parent_state: Option<&str>) -> String {
    match parent_state {
        None => format!("down ({})", msg!("the gateway it goes through is gone")),
        Some(p) if p.starts_with("down") => format!("down ({})", msg!("the gateway it goes through is down")),
        Some(_) => own,
    }
}

/// What the host shows of a tunnel's round trip.
fn latency_info(p: &Probe) -> Latency {
    Latency {
        target: p.target.map(|ip| format!("dns {ip}")),
        rtt_us: p.last.map(|(rtt, _)| rtt.as_micros() as u64),
        age_secs: p.last.map(|(_, at)| at.elapsed().as_secs()),
        error: p.error.clone(),
    }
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
        inherited_dns: Vec<IpAddr>,
        prompt: PromptState,
        parent: Option<String>,
        depth: usize,
        latency: Latency,
        seq: u64,
        hotp_counter: Option<u64>,
    }
    let mut snaps: Vec<Snap> = gateways()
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
            inherited_dns: g.inherited_dns.clone(),
            prompt: g.prompt.lock().unwrap().clone(),
            parent: g.parent.clone(),
            depth: g.depth,
            latency: latency_info(&g.latency.lock().unwrap()),
            seq: g.seq,
            hotp_counter: *g.hotp_counter.lock().unwrap(),
        })
        .collect();
    // Parents first, so a child sees its parent's final state.
    snaps.sort_by_key(|s| s.depth);
    let counters = std::fs::read_to_string("/proc/net/dev").unwrap_or_default();
    let mut states: HashMap<String, String> = HashMap::new();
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
            let state = match &s.parent {
                Some(p) => under_parent(state, states.get(p).map(String::as_str)),
                None => state,
            };
            states.insert(s.id.clone(), state.clone());
            let dns = match s.client_pid {
                Some(pid) => read_client_dns(pid, &s.inherited_dns).servers,
                None => s.static_dns,
            };
            let prompt_id = s.prompt.text.as_ref().map(|_| s.prompt.id);
            // A login waiting in the browser: only while the client runs and
            // the tunnel is not up yet.
            let saml_url = match s.client_pid {
                Some(pid) if state == "starting" => client_saml_url(pid),
                _ => None,
            };
            let traffic = if s.parent.is_some() {
                inner_traffic(s.index)
            } else {
                gateway_traffic(&counters, s.index)
            };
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
                parent: s.parent,
                latency: Some(s.latency),
                hotp_counter: s
                    .hotp_counter
                    .or_else(|| clients::hotp_counter(&state_dir_path(s.index, s.seq))),
            }
        })
        .collect();
    v.sort_by_key(|g| g.index);
    v
}

/// Snapshot of a gateway for one latency probe (no `/proc` reads under the lock).
struct ProbeTarget {
    /// Its namespace ([`open_ns`]).
    ns: File,
    client_pid: Option<u32>,
    static_dns: Vec<IpAddr>,
    inherited_dns: Vec<IpAddr>,
    routing: Arc<Routing>,
    probe: Arc<Mutex<Probe>>,
}

/// Starts, once, the thread that measures the round trip through every
/// tunnel that is up, each one on its own thread so a dead one does not
/// delay the others.
fn start_prober() {
    static STARTED: OnceLock<()> = OnceLock::new();
    STARTED.get_or_init(|| {
        let _ = std::thread::Builder::new().name("latency".into()).spawn(|| {
            loop {
                let targets: Vec<ProbeTarget> = gateways()
                    .map
                    .values()
                    .filter(|g| g.up && g.vpn != "none")
                    .filter_map(|g| {
                        Some(ProbeTarget {
                            ns: open_ns(g.index).ok()?,
                            client_pid: g.client.as_ref().map(|c| c.pid),
                            static_dns: g.dns.clone(),
                            inherited_dns: g.inherited_dns.clone(),
                            routing: g.routing.clone(),
                            probe: g.latency.clone(),
                        })
                    })
                    .collect();
                for target in targets {
                    std::thread::spawn(move || measure(target));
                }
                std::thread::sleep(LATENCY_EVERY);
            }
        });
    });
}

/// One measurement of a gateway's tunnel, running on its own disposable thread.
fn measure(t: ProbeTarget) {
    let servers = match t.client_pid {
        Some(pid) => read_client_dns(pid, &t.inherited_dns).servers,
        None => t.static_dns,
    };
    let Some(server) = latency_target(&servers, &t.routing) else {
        let mut p = t.probe.lock().unwrap();
        p.target = None;
        p.error = Some(msg!("no DNS server in the tunnel to measure"));
        return;
    };
    let rtt = util::enter_netns(&t.ns).and_then(|()| dns::round_trip(server, MARK, LATENCY_TIMEOUT));
    let mut p = t.probe.lock().unwrap();
    if p.target != Some(server) {
        // Another server: an older sample would name the wrong one.
        p.last = None;
    }
    p.target = Some(server);
    match rtt {
        Ok(d) => {
            p.last = Some((d, Instant::now()));
            p.error = None;
        }
        Err(e) => p.error = Some(e),
    }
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
        /// Its namespace ([`open_ns`]).
        ns: File,
        depth: usize,
        vpn: &'static str,
        client: Option<Arc<ClientHandle>>,
        wg_eps: Vec<(String, String)>,
        /// Where its endpoints are resolved.
        through: Through,
    }
    /// Who resolves the endpoints of a WireGuard gateway.
    enum Through {
        /// The VM's resolver, through the uplink.
        Uplink,
        /// The gateway it goes through: its namespace, DNS and routing rules.
        Gateway(File, dns::DnsConfig, Arc<Routing>),
        /// Nobody: the gateway it goes through is gone, and the uplink is not its way out.
        Gone,
    }
    let mut gws: Vec<KickTarget> = {
        let st = gateways();
        st.map
            .iter()
            .filter(|(_, g)| g.up)
            .filter_map(|(id, g)| {
                let through = match g.parent.as_ref().map(|p| st.map.get(p).filter(|p| p.up)) {
                    None => Through::Uplink,
                    Some(Some(p)) => match open_ns(p.index) {
                        Ok(ns) => Through::Gateway(ns, p.dns_config(), p.routing.clone()),
                        Err(_) => Through::Gone,
                    },
                    Some(None) => Through::Gone,
                };
                Some(KickTarget {
                    id: id.clone(),
                    index: g.index,
                    ns: open_ns(g.index).ok()?,
                    depth: g.depth,
                    vpn: g.vpn,
                    client: g.client.clone(),
                    wg_eps: g.wg_endpoints.clone(),
                    through,
                })
            })
            .collect()
    };
    // Renew parent tunnels before nested children that depend on them.
    gws.sort_by_key(|t| (t.depth, t.index));
    let mut done = vec![];
    for t in gws {
        let KickTarget {
            id,
            index,
            ns,
            depth: _,
            vpn,
            client,
            wg_eps,
            through,
        } = t;
        let ok = match (vpn, client) {
            ("wireguard", _) => {
                let a1 = link_addr(index, 1).to_string();
                for (pk, hostport) in &wg_eps {
                    let resolved = match &through {
                        Through::Uplink => wg::resolve_endpoint(hostport),
                        Through::Gateway(parent, dns, routing) => resolve_through(parent, dns, routing, hostport),
                        Through::Gone => continue,
                    };
                    if let Ok(addr) = resolved
                        && let IpAddr::V4(v4) = addr.ip()
                    {
                        let dest = format!("{v4}/32");
                        let _ = run_in_ns(&ns, &["ip", "route", "replace", &dest, "via", &a1, "dev", "eth0"], None);
                        let _ = run_in_ns(
                            &ns,
                            &["wg", "set", "wg0", "peer", pk, "endpoint", &addr.to_string()],
                            None,
                        );
                    }
                }
                run_in_ns(&ns, &["wg", "set", "wg0", "listen-port", "0"], None).is_ok()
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
    let (ns, dns_cfg, log, routing, outside) = {
        let st = gateways();
        let gw = st.map.get(id).ok_or_else(|| msg!("the gateway {id} doesn't exist"))?;
        if !gw.up {
            return Err(msg!("the gateway {id} is still being created"));
        }
        (
            open_ns(gw.index)?,
            gw.dns_config(),
            gw.log.clone(),
            gw.routing.clone(),
            gw.outside_dns.clone(),
        )
    };
    let host = host.to_string();
    // setns only affects the calling thread: do the work on a fresh one.
    let result = std::thread::spawn(move || -> Result<TcpStream, String> {
        util::enter_netns(&ns)?;
        drop(ns);
        let route = |name: &str| dns_route(name, &routing, &dns_cfg.servers, &outside);
        let addrs = dns::resolve_routed(&host, &dns_cfg.search, &route)?;
        let mut last = String::new();
        let until = std::time::Instant::now() + CONNECT_TIMEOUT;
        // Only what may leave: the tunnel's networks, or anything with `direct`.
        // An IPv4-mapped address is dialed as the IPv4 one it is, so the mark
        // it gets is the one of where it really goes.
        let mut addrs: Vec<(IpAddr, u32)> = addrs
            .into_iter()
            .map(|ip| ip.to_canonical())
            .filter_map(|ip| match connect_mark(ip, &routing) {
                Some(mark) => Some((ip, mark)),
                None => {
                    last = msg!("{ip} is outside the networks of this gateway");
                    None
                }
            })
            .collect();
        if let Some(i) = addrs.iter().position(|(ip, _)| ip.is_ipv6() != addrs[0].0.is_ipv6()) {
            addrs.swap(1, i);
        }
        let count = addrs.len();
        for (i, (ip, mark)) in addrs.into_iter().enumerate() {
            let addr = SocketAddr::new(ip, port);
            let Some(left) = until.checked_duration_since(std::time::Instant::now()) else {
                break;
            };
            match connect_marked(addr, left / (count - i) as u32, mark) {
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

fn connect_marked(addr: SocketAddr, timeout: Duration, mark: u32) -> std::io::Result<TcpStream> {
    use socket2::{Domain, Protocol, Socket, TcpKeepalive, Type};
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    sock.set_mark(mark)?;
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
        let state = |handshakes: &str| handshake_state(handshakes, 1000);
        let connecting = ("connecting (no handshake)".to_string(), None);
        assert_eq!(state("pk1\t0\n"), connecting);
        assert_eq!(state("pk1\t0\npk2\t0\n"), connecting);
        assert_eq!(state(""), connecting);
        assert_eq!(state("pk1\t990\npk2\t950\n"), ("up".into(), Some(50)));
        assert_eq!(state("pk1\t820\n"), ("up".into(), Some(180)));
        assert_eq!(
            state("pk1\t819\n"),
            ("down (last handshake 181 s ago)".into(), Some(181))
        );
        // A clock that is behind the handshake.
        assert_eq!(state("pk1\t1005\n"), ("up".into(), Some(0)));
    }

    /// One peer that answers is enough; the others may be off, only connect
    /// inwards, or have gone quiet.
    #[test]
    fn a_tunnel_is_up_with_one_recent_handshake() {
        let state = |handshakes: &str| handshake_state(handshakes, 1000);
        assert_eq!(state("pk1\t990\npk2\t0\n"), ("up".into(), None));
        assert_eq!(state("pk1\t0\npk2\t990\npk3\t0\n"), ("up".into(), None));
        // The age is the oldest one's: it tells the peer that went quiet.
        assert_eq!(state("pk1\t990\npk2\t100\n"), ("up".into(), Some(900)));
        // Down when every peer that ever answered has gone quiet, since the last one did.
        assert_eq!(
            state("pk1\t500\npk2\t100\n"),
            ("down (last handshake 500 s ago)".into(), Some(900))
        );
        assert_eq!(
            state("pk1\t0\npk2\t500\n"),
            ("down (last handshake 500 s ago)".into(), None)
        );
    }

    #[test]
    fn wireguard_routes_have_no_host_bits() {
        let nets: Vec<Net> = ["10.8.0.1/24", "192.168.50.7", "0.0.0.0/0", "fd00::1/64", "::/0"]
            .iter()
            .map(|n| Net::parse(n).unwrap())
            .collect();
        let routes = |v6| -> Vec<String> {
            wireguard_routes(&nets, v6)
                .iter()
                .map(|(family, dest)| format!("{family} {dest}"))
                .collect()
        };
        assert_eq!(routes(false), ["-4 10.8.0.0/24", "-4 192.168.50.7/32", "-4 default"]);
        assert_eq!(
            routes(true),
            [
                "-4 10.8.0.0/24",
                "-4 192.168.50.7/32",
                "-4 default",
                "-6 fd00::/64",
                "-6 default"
            ]
        );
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

    /// The agent refuses what the shared rules refuse, like the import.
    #[test]
    fn follows_the_shared_openvpn_cases() {
        for (profile, _, guest) in ovpn::CASES {
            let ok = validate_openvpn_conf(profile).is_ok();
            assert_eq!(ok, *guest == ovpn::Guest::Accepted, "{profile:?}");
        }
    }

    #[test]
    fn unmatched_names_go_direct_without_explicit_dns_rules() {
        let routes = Routing::parse("10.0.0.0/8", true, "", "").unwrap();
        let outside: Vec<IpAddr> = vec!["192.168.127.1".parse().unwrap()];
        let tunnel = vec!["10.0.0.53".parse().unwrap()];
        for servers in [&[][..], tunnel.as_slice()] {
            assert_eq!(
                dns_route("example.org", &routes, servers, &outside),
                (outside.clone(), DIRECT_MARK)
            );
        }
        // A nested tunnel resolving its own server must still use its parent.
        assert_eq!(
            parent_dns_route("example.org", &routes, &tunnel),
            (tunnel.clone(), MARK)
        );
    }

    #[test]
    fn split_tunnel_and_resolver_rules() {
        let r = Routing::parse(
            "10.20.0.0/16",
            true,
            "corp.test = 10.20.0.53\nlab.corp.test",
            "corp.test",
        )
        .unwrap();
        let tunnel: Vec<IpAddr> = vec!["10.20.0.1".parse().unwrap()];
        let outside: Vec<IpAddr> = vec!["192.168.127.1".parse().unwrap()];
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        // A domain's own servers, through the tunnel.
        assert_eq!(
            dns_route("db.corp.test", &r, &tunnel, &outside),
            (vec![ip("10.20.0.53")], MARK)
        );
        // A rule without servers: the tunnel's.
        assert_eq!(
            dns_route("x.lab.corp.test", &r, &tunnel, &outside),
            (tunnel.clone(), MARK)
        );
        // Other names go direct, to the Mac's DNS.
        assert_eq!(
            dns_route("example.com", &r, &tunnel, &outside),
            (outside.clone(), DIRECT_MARK)
        );
        assert_eq!(connect_mark(ip("10.20.3.4"), &r), Some(MARK));
        assert_eq!(connect_mark(ip("93.184.216.34"), &r), Some(DIRECT_MARK));
        // Without `direct`, what is outside the networks never leaves — except loopback
        // (e.g. Cisco AnyConnect's local SAML callback listener on 127.0.0.1:29786).
        let closed = Routing {
            direct: false,
            ..r.clone()
        };
        assert_eq!(connect_mark(ip("93.184.216.34"), &closed), None);
        assert_eq!(connect_mark(ip("127.0.0.1"), &closed), Some(MARK));
        assert_eq!(connect_mark(ip("::1"), &closed), Some(MARK));
        assert_eq!(connect_mark(ip("127.0.0.1"), &r), Some(MARK));
        // An IPv4-mapped address goes where its IPv4 address goes.
        assert_eq!(connect_mark(ip("::ffff:10.20.3.4"), &r), Some(MARK));
        assert_eq!(connect_mark(ip("::ffff:93.184.216.34"), &r), Some(DIRECT_MARK));
        assert_eq!(connect_mark(ip("::ffff:10.20.3.4"), &closed), Some(MARK));
        assert_eq!(connect_mark(ip("::ffff:93.184.216.34"), &closed), None);
        assert_eq!(connect_mark(ip("::ffff:127.0.0.1"), &closed), Some(MARK));
        assert_eq!(
            dns_route("example.com", &closed, &tunnel, &outside),
            (tunnel.clone(), MARK)
        );
        // Nested resolution through a parent honors conditional DNS rules and always uses `MARK`.
        assert_eq!(
            parent_dns_route("db.corp.test", &r, &tunnel),
            (vec![ip("10.20.0.53")], MARK)
        );
        assert_eq!(parent_dns_route("example.com", &r, &tunnel), (tunnel.clone(), MARK));
        // Default routing keeps everything in the tunnel.
        let all = Routing::default();
        assert_eq!(connect_mark(ip("93.184.216.34"), &all), Some(MARK));
        assert_eq!(dns_route("example.com", &all, &tunnel, &outside), (tunnel, MARK));
    }

    /// A client inside another VPN resolves its server with what the outer
    /// one's rules say for that name.
    #[test]
    fn nested_client_dns() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let tunnel = [ip("10.0.0.53")];
        let r = Routing::parse("", false, "corp.test = 172.16.0.53", "").unwrap();
        let ovpn = |config: &str| Vpn::Openvpn {
            config: config.into(),
            files: Default::default(),
        };
        let forti = |server: &str| -> Vpn {
            serde_json::from_value(serde_json::json!({"type": "openfortivpn", "server": server})).unwrap()
        };
        let any = |server: &str| -> Vpn {
            serde_json::from_value(
                serde_json::json!({"type": "openconnect", "protocol": "anyconnect", "server": server}),
            )
            .unwrap()
        };
        for vpn in [
            ovpn("client\n<ca>\nremote other.test\n</ca>\nremote vpn.corp.test 1194\n"),
            forti("vpn.corp.test:10443"),
            any("https://vpn.corp.test:443/group"),
            any("vpn.corp.test"),
        ] {
            assert_eq!(client_dns(&vpn, &r, &tunnel), [ip("172.16.0.53")], "{vpn:?}");
        }
        for vpn in [
            forti("vpn.example.org"),
            forti("172.16.0.9:443"),
            any("[fd00::1]:443"),
            ovpn("client\n"),
        ] {
            assert_eq!(client_dns(&vpn, &r, &tunnel), tunnel, "{vpn:?}");
        }
    }

    #[test]
    fn nest_rules_isolate_siblings_and_normalize_allowed_set() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();

        // Overlapping route + DNS IP, unmasked host bits, and conditional DNS server IPs.
        let r = Routing::parse(
            "10.66.0.5/24, 10.66.0.0/24",
            false,
            "corp.test = 172.16.0.53, fd00::53",
            "",
        )
        .unwrap();
        let nft = nest_rules_nft(&r, &[ip("10.66.0.1"), ip("10.66.0.1")]);
        assert!(nft.contains("iifname \"rgw*\" oifname \"rgw*\" drop"), "{nft}");
        assert!(
            nft.contains("iifname \"rgw*\" oifname != \"rgw*\" ip saddr 198.18.0.0/15 accept"),
            "{nft}"
        );
        assert!(nft.contains("flags interval"), "{nft}");
        assert!(nft.contains("auto-merge"), "{nft}");
        assert!(nft.contains("elements = { 10.66.0.0/24, 172.16.0.53 }"), "{nft}");
        assert!(nft.contains("iifname \"rgw*\" ip daddr != @allowed drop"), "{nft}");
        assert!(!nft.contains("10.66.0.5"), "host bits must be masked: {nft}");
        assert!(!nft.contains("10.66.0.1"), "overlapping DNS IP must merge: {nft}");

        // `0.0.0.0/0` allows all IPv4, omitting the allowed set entirely.
        let full = Routing::parse("0.0.0.0/0, 10.0.0.0/8", false, "", "").unwrap();
        let nft_full = nest_rules_nft(&full, &[ip("10.0.0.1")]);
        assert!(
            nft_full.contains("iifname \"rgw*\" oifname \"rgw*\" drop"),
            "{nft_full}"
        );
        assert!(!nft_full.contains("@allowed"), "{nft_full}");
        assert!(!nft_full.contains("set allowed"), "{nft_full}");

        // IPv6-only routes with no IPv4 DNS drop IPv4 forwarding from children.
        let v6_only = Routing::parse("fd00::/8", false, "", "").unwrap();
        let nft_v6 = nest_rules_nft(&v6_only, &[]);
        assert!(nft_v6.contains("    iifname \"rgw*\" drop\n"), "{nft_v6}");
        assert!(!nft_v6.contains("set allowed"), "{nft_v6}");
    }

    fn some_gateway(index: u32, parent_index: Option<u32>) -> Gateway {
        Gateway {
            seq: 1,
            index,
            vpn: "none",
            parent: None,
            parent_index,
            depth: 0,
            routing: Default::default(),
            inherited_dns: vec![],
            outside_dns: vec![],
            latency: Default::default(),
            hotp_counter: Default::default(),
            dns: vec![],
            search: vec![],
            wg_endpoints: vec![],
            client: None,
            running: Default::default(),
            up: true,
            log: Default::default(),
            stdin: Default::default(),
            prompt: Default::default(),
            output_tx: Default::default(),
        }
    }

    /// One created while another goes down must not get its namespace.
    #[test]
    fn an_index_is_free_only_after_the_teardown() {
        let mut st = GatewaysState::default();
        st.map.insert("a".into(), some_gateway(0, None));
        st.map.insert("b".into(), some_gateway(1, Some(0)));
        let (_, mut b) = st.remove("b").unwrap();
        let (_, mut a) = st.remove("a").unwrap();
        assert!(st.map.is_empty());
        assert_eq!(st.next_index(), Some(2), "both namespaces are still there");
        a.release_locked(&mut st);
        assert_eq!(st.next_index(), Some(2), "b's link is still in a's");
        b.release_locked(&mut st);
        assert_eq!(st.next_index(), Some(0));
        assert!(st.remove("a").is_none());
    }

    #[test]
    fn an_idle_client_does_not_wake_the_reader() {
        let (tx, rx) = mpsc::channel();
        let mut out = Output::default();
        let later = |tx: &mpsc::Sender<OutputMsg>, bytes: &'static [u8]| {
            let tx = tx.clone();
            std::thread::spawn(move || {
                std::thread::sleep(PROMPT_IDLE + Duration::from_millis(200));
                let _ = tx.send(OutputMsg::Chunk(0, bytes.to_vec()));
            });
        };
        let read = |out: &mut Output| match out.next(&rx) {
            Ok(OutputMsg::Chunk(i, c)) => Some(out.feed(i, &c)),
            Ok(OutputMsg::Answered) => panic!("nobody answered"),
            Err(e) => {
                assert_eq!(e, mpsc::RecvTimeoutError::Timeout);
                None
            }
        };
        later(&tx, b"done\nPassword: ");
        assert_eq!(
            read(&mut out),
            Some(vec!["done".to_string()]),
            "nothing unfinished: waits"
        );
        assert_eq!(read(&mut out), None, "a prompt is noticed");
        assert_eq!(out.pending().as_deref(), Some("Password:"));
        later(&tx, b"\n");
        assert_eq!(read(&mut out), Some(vec!["Password: ".to_string()]), "noticed once");
    }

    #[test]
    fn a_client_resolves_its_server_outside_a_dead_tunnel() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let rules: Vec<String> = resolver_rules("rgw3", "198.18.0.13", &[ip("192.168.127.1"), ip("fd00::53")])
            .iter()
            .map(|argv| argv.join(" "))
            .collect();
        assert_eq!(
            rules,
            [
                "ip -n rgw3 route replace default via 198.18.0.13 dev eth0 table 53",
                // Never the user's traffic (MARK) nor that of gateways inside it (not `iif lo`).
                "ip -n rgw3 rule add iif lo fwmark 0x0/0x1 to 192.168.127.1/32 lookup 53 priority 90",
            ]
        );
        assert!(resolver_rules("rgw3", "198.18.0.13", &[ip("fd00::53")]).is_empty());
    }

    #[test]
    fn openvpn_is_up_after_its_routes() {
        assert_eq!(
            openvpn_command("/d", "agent").join(" "),
            "openvpn --cd /d --config client.conf --script-security 2 --up agent ovpn-up \
             --route-up agent ovpn-route-up --down agent ovpn-down --up-restart"
        );
    }

    #[test]
    fn reserved_parent_index_is_refcounted_until_released() {
        let mut st = GatewaysState::default();
        let mut g1 = ReserveGuard::new(&mut st, [1, 0]);
        let mut g2 = ReserveGuard::new(&mut st, [2, 0]);
        assert_eq!(st.reserved.get(&0), Some(&2));
        assert_eq!(st.next_index(), Some(3));
        g1.release_locked(&mut st);
        assert_eq!(
            st.reserved.get(&0),
            Some(&1),
            "parent stays pinned while second child is in flight"
        );
        assert_eq!(st.next_index(), Some(1));
        g2.release_locked(&mut st);
        assert!(!st.reserved.contains_key(&0));
        assert_eq!(st.next_index(), Some(0));
    }

    #[test]
    fn a_child_follows_its_parent_down() {
        assert_eq!(under_parent("up".into(), Some("up")), "up");
        assert_eq!(
            under_parent("connecting (x)".into(), Some("starting")),
            "connecting (x)"
        );
        assert_eq!(
            under_parent("up".into(), Some("down (pid 3 exited)")),
            "down (the gateway it goes through is down)"
        );
        assert_eq!(
            under_parent("up".into(), None),
            "down (the gateway it goes through is gone)"
        );
    }

    #[test]
    fn latency_samples() {
        let empty = latency_info(&Probe::default());
        assert_eq!(empty, Latency::default());
        let p = Probe {
            target: Some("10.0.0.53".parse().unwrap()),
            last: Some((Duration::from_micros(23_400), Instant::now())),
            error: None,
        };
        let l = latency_info(&p);
        assert_eq!(l.target.as_deref(), Some("dns 10.0.0.53"));
        assert_eq!((l.rtt_us, l.age_secs), (Some(23_400), Some(0)));
    }

    #[test]
    fn link_addresses() {
        assert_eq!(link_addr(0, 1), Ipv4Addr::new(198, 18, 0, 1));
        assert_eq!(link_addr(0, 2), Ipv4Addr::new(198, 18, 0, 2));
        assert_eq!(link_addr(64, 1), Ipv4Addr::new(198, 18, 1, 1));
        assert_eq!(link_addr(MAX_GATEWAYS - 1, 2), Ipv4Addr::new(198, 19, 255, 254));
    }
}
