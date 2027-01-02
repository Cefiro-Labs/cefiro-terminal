//! «Test connection» in the profile editor: check a draft connection,
//! with the route it inherits, without saving it.
//!
//! The editor builds the launch the profile would have (`Store::launch` on
//! the form, with its folders and gateways) and [`probe`] walks it:
//!
//! 1. **Route**: the gateways it goes out through, or its own proxy or
//!    ProxyJump (a gateway that no longer exists fails here).
//! 2. **Connection**: a stream to the host and port through that route.
//! 3. **Protocol**: what the server says before anyone signs in: the SSH
//!    version line, the VNC (RFB) version, the RDP security negotiation.
//!    Telnet has nothing to check before the login.
//!
//! It never signs in, never runs the login script or startup command,
//! never starts or stops a machine, and sends nothing a server could act
//! on. A serial device is only looked up, not opened (opening it can reset
//! a board through DTR). A local profile checks that its shell and folder
//! exist. Gateways that need a password or a host key answer can't ask
//! here, so they fail with what they wanted; unknown SSH host keys are not
//! written to `known_hosts`.
//!
//! The editor keeps one [`Run`]: dropping it cancels the probe, and a
//! report for a draft that changed meanwhile is thrown away.

use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::gateway::Gateway;
use crate::profiles::Launch;
use crate::proxy::{ProxyKind, Stream};

/// How long the route and connection get (a VPN may need to come up).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(45);
/// How long the server gets to say what it is.
const ANSWER_TIMEOUT: Duration = Duration::from_secs(10);

/// One checked step.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Check {
    pub ok: bool,
    /// What was checked, e.g. «Connected to 10.0.0.5:22».
    pub what: String,
    /// The answer or the error.
    pub detail: Option<String>,
}

/// What a test found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub checks: Vec<Check>,
    /// What a test can't cover (signing in, scripts…).
    pub untested: Vec<String>,
}

impl Report {
    pub fn passed(&self) -> bool {
        !self.checks.is_empty() && self.checks.iter().all(|c| c.ok)
    }

    fn push(&mut self, ok: bool, what: String, detail: Option<String>) -> bool {
        self.checks.push(Check { ok, what, detail });
        ok
    }
}

/// A test the editor started: its draft, and what it found once done.
pub struct Run {
    pub id: u64,
    /// The form when the test started: a report for another draft is stale.
    pub draft: crate::draft::Baseline,
    pub report: Option<Report>,
    task: Option<tokio::task::JoinHandle<()>>,
}

impl Run {
    pub fn new(id: u64, draft: crate::draft::Baseline, task: tokio::task::JoinHandle<()>) -> Self {
        Run {
            id,
            draft,
            report: None,
            task: Some(task),
        }
    }

    pub fn running(&self) -> bool {
        self.report.is_none()
    }

    pub fn finish(&mut self, report: Report) {
        self.task = None;
        self.report = Some(report);
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if let Some(t) = self.task.take() {
            t.abort();
        }
    }
}

/// Start [`probe`] on the shared runtime; the report arrives on the channel.
pub fn start(launch: Launch) -> (tokio::task::JoinHandle<()>, flume::Receiver<Report>) {
    let (tx, rx) = flume::bounded(1);
    let task = crate::ssh::runtime().spawn(async move {
        let _ = tx.send(probe(launch).await);
    });
    (task, rx)
}

fn addr(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

fn ms(t: Instant) -> u128 {
    t.elapsed().as_millis()
}

/// Strip what the terminal-style progress of a gateway adds (colors).
fn plain(s: &str) -> String {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\x1b' {
            for n in chars.by_ref() {
                if n.is_ascii_alphabetic() {
                    break;
                }
            }
        } else if c != '\r' {
            out.push(c);
        }
    }
    out.trim().to_string()
}

/// A terminal for gateways that can't ask anything: what they print is
/// kept, and a question is answered with «Cancelled».
fn silent_tty() -> (crate::ssh::Tty, flume::Receiver<Vec<u8>>) {
    let (screen, printed) = flume::unbounded();
    let (_keys_tx, keys) = flume::bounded(1);
    (crate::ssh::Tty::new(screen, keys), printed)
}

fn last_lines(printed: &flume::Receiver<Vec<u8>>) -> Option<String> {
    let text: String = printed
        .drain()
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .collect();
    let lines: Vec<String> = text.lines().map(plain).filter(|l| !l.is_empty()).collect();
    (!lines.is_empty()).then(|| lines[lines.len().saturating_sub(3)..].join(" · "))
}

/// Where the stream to `host:port` goes from, as the backends route it.
enum Route<'a> {
    Direct,
    Gateway(&'a Gateway),
    Proxy(&'a crate::proxy::Proxy),
}

impl Route<'_> {
    fn label(&self) -> String {
        match self {
            Route::Direct => tr!("Direct from this Mac").into(),
            Route::Gateway(g) => tr!("This Mac → {route}", route = g.route_label()),
            Route::Proxy(p) if p.kind == ProxyKind::Command => tr!("Through its ProxyCommand").into(),
            Route::Proxy(p) => {
                let shown = p.without_password().value;
                let at = shown.rsplit_once('@').map_or(shown.as_str(), |(_, a)| a);
                tr!("Through its proxy {kind} {addr}", kind = p.kind.label(), addr = at)
            }
        }
    }
}

/// Step 1 and 2: the route, then a stream to `host:port` through it.
async fn open(report: &mut Report, route: Route<'_>, host: &str, port: u16, user: &str) -> Option<Box<dyn Stream>> {
    let problem = match &route {
        Route::Gateway(g) => g.hops().iter().find_map(|h| h.problem()),
        _ => None,
    };
    if !report.push(problem.is_none(), tr!("Route: {route}", route = route.label()), problem) {
        return None;
    }
    let started = Instant::now();
    let (tty, printed) = silent_tty();
    let opened: Result<Box<dyn Stream>, String> = tokio::time::timeout(CONNECT_TIMEOUT, async {
        match &route {
            Route::Direct => tokio::net::TcpStream::connect((host, port))
                .await
                .map(|s| Box::new(s) as Box<dyn Stream>)
                .map_err(|e| e.to_string()),
            Route::Gateway(g) => {
                crate::gateway::connect_with_policy(g, host, port, user, crate::ssh::HostKeyPolicy::Strict, &tty).await
            }
            Route::Proxy(p) => crate::proxy::connect_logged(p, host, port, user, |_| {})
                .await
                .map_err(|e| e.why),
        }
    })
    .await
    .unwrap_or_else(|_| Err(tr!("no answer in {s} s", s = CONNECT_TIMEOUT.as_secs())));
    match opened {
        Ok(s) => {
            report.push(
                true,
                tr!("Connected to {addr}", addr = addr(host, port)),
                Some(tr!("{ms} ms", ms = ms(started))),
            );
            Some(s)
        }
        Err(e) => {
            let detail = match last_lines(&printed) {
                Some(said) => format!("{e} ({said})"),
                None => e,
            };
            report.push(
                false,
                tr!("Couldn't connect to {addr}", addr = addr(host, port)),
                Some(detail),
            );
            None
        }
    }
}

/// The SSH version line (RFC 4253 lets other lines come first).
async fn ssh_banner(s: &mut Box<dyn Stream>) -> Result<String, String> {
    let mut line = Vec::new();
    let mut read = 0;
    loop {
        let b = s.read_u8().await.map_err(|e| e.to_string())?;
        read += 1;
        if b == b'\n' {
            let text = String::from_utf8_lossy(&line).trim_end().to_string();
            if text.starts_with("SSH-") {
                return Ok(crate::ssh::sanitize_server_text(&text).chars().take(255).collect());
            }
            line.clear();
        } else {
            line.push(b);
        }
        if read > 8 * 1024 {
            return Err(tr!("no SSH version line: this doesn't look like an SSH server").into());
        }
    }
}

/// The RFB version a VNC server opens with (`RFB 003.008`).
async fn rfb_version(s: &mut Box<dyn Stream>) -> Result<String, String> {
    let mut v = [0u8; 12];
    s.read_exact(&mut v).await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&v).trim_end().to_string();
    if !text.starts_with("RFB ") {
        return Err(tr!("this doesn't look like a VNC server").into());
    }
    Ok(text)
}

/// An X.224 connection request asking for TLS, NLA or NLA with early
/// authorization, as any RDP client starts. No credentials are sent.
const RDP_REQUEST: [u8; 19] = [
    3, 0, 0, 19, // TPKT
    14, 0xE0, 0, 0, 0, 0, 0, // X.224 Connection Request
    1, 0, 8, 0, 0x0B, 0, 0, 0, // RDP_NEG_REQ: SSL | HYBRID | HYBRID_EX
];

/// The security the RDP server picks for that request.
async fn rdp_security(s: &mut Box<dyn Stream>) -> Result<String, String> {
    s.write_all(&RDP_REQUEST).await.map_err(|e| e.to_string())?;
    let mut tpkt = [0u8; 4];
    s.read_exact(&mut tpkt).await.map_err(|e| e.to_string())?;
    let len = u16::from_be_bytes([tpkt[2], tpkt[3]]) as usize;
    if tpkt[0] != 3 || !(11..=512).contains(&len) {
        return Err(tr!("this doesn't look like an RDP server").into());
    }
    let mut rest = vec![0u8; len - 4];
    s.read_exact(&mut rest).await.map_err(|e| e.to_string())?;
    if rest.get(1).map(|b| b & 0xF0) != Some(0xD0) {
        return Err(tr!("this doesn't look like an RDP server").into());
    }
    let neg = rest.get(7..).unwrap_or_default();
    let value = |b: &[u8]| b.get(4..8).map(|v| u32::from_le_bytes([v[0], v[1], v[2], v[3]]));
    match (neg.first(), value(neg)) {
        (Some(2), Some(0)) => Ok(tr!("RDP security without TLS").into()),
        (Some(2), Some(1)) => Ok("TLS".into()),
        (Some(2), Some(2)) => Ok(tr!("NLA (CredSSP)").into()),
        (Some(2), Some(8)) => Ok(tr!("NLA with early authorization").into()),
        (Some(2), Some(p)) => Ok(tr!("protocol {p}", p = p)),
        (Some(3), Some(code)) => Err(tr!(
            "the server refused the security request (code {code})",
            code = code
        )),
        _ => Ok(tr!("RDP security without TLS").into()),
    }
}

/// Step 3 with a time limit.
async fn answer(
    report: &mut Report,
    what: String,
    fut: impl std::future::Future<Output = Result<String, String>>,
) -> bool {
    let res = tokio::time::timeout(ANSWER_TIMEOUT, fut)
        .await
        .unwrap_or_else(|_| Err(tr!("no answer in {s} s", s = ANSWER_TIMEOUT.as_secs())));
    match res {
        Ok(said) => report.push(true, what, Some(said)),
        Err(e) => report.push(false, what, Some(e)),
    }
}

/// The first server a connection through `jump` reaches, and how it is
/// written: each jump host goes through its own from `~/.ssh/config`, as
/// `ssh.rs` connects.
fn first_hop(jump: Option<&str>, cfg: &crate::ssh_config::SshConfig) -> Option<(String, crate::ssh::SshTarget)> {
    let mut jump = jump.map(str::to_string);
    let mut hop = None;
    for _ in 0..=8 {
        let Some(first) = jump
            .as_deref()
            .and_then(|j| j.split(',').map(str::trim).find(|h| !h.is_empty()))
        else {
            break;
        };
        let target = crate::ssh::SshTarget::resolve(first, cfg);
        let name = first.to_string();
        jump = target.proxy_jump.clone();
        hop = Some((name, target));
    }
    hop
}

/// `user@host` for the SSH tunnel to a VNC server's host (same rules as `vnc_client`).
fn vnc_ssh_tunnel_login(target: &crate::vnc_client::VncTarget) -> String {
    let host = target.host.trim();
    let host = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    match target.options.ssh_user.trim() {
        "" => host,
        user => format!("{user}@{host}"),
    }
}

/// Run the checks for `launch` (see the module docs).
pub async fn probe(launch: Launch) -> Report {
    let mut r = Report::default();
    match &launch {
        Launch::Ssh(t) => {
            let jump_target = if t.proxy_jump.is_some() {
                let cfg = tokio::task::spawn_blocking(crate::ssh_config::SshConfig::load_default)
                    .await
                    .unwrap_or_default();
                first_hop(t.proxy_jump.as_deref(), &cfg).map(|(first, j)| {
                    r.untested.push(tr!(
                        "The jump host “{first}” needs a sign-in: only it was reached, not {addr} behind it.",
                        first = first,
                        addr = addr(&t.host, t.port)
                    ));
                    j
                })
            } else {
                None
            };
            let (route, host, port, user) = if let Some(j) = &jump_target {
                let route = match &t.gateway {
                    Some(g) => Route::Gateway(g),
                    None if j.proxy.kind != ProxyKind::None => Route::Proxy(&j.proxy),
                    None => Route::Direct,
                };
                (route, j.host.as_str(), j.port, j.user.as_str())
            } else {
                let route = match &t.gateway {
                    Some(g) => Route::Gateway(g),
                    None if t.proxy.kind != ProxyKind::None => Route::Proxy(&t.proxy),
                    None => Route::Direct,
                };
                (route, t.host.as_str(), t.port, t.user.as_str())
            };
            if let Some(mut s) = open(&mut r, route, host, port, user).await {
                answer(&mut r, tr!("SSH server").into(), ssh_banner(&mut s)).await;
            }
            r.untested
                .push(tr!("The host key and signing in weren't checked, and nothing ran on the server.").into());
        }
        Launch::Telnet {
            host, port, gateway, ..
        } => {
            let route = gateway.as_ref().map_or(Route::Direct, Route::Gateway);
            open(&mut r, route, host, *port, "").await;
            r.untested
                .push(tr!("Telnet has nothing to check before the login: it wasn't tried.").into());
        }
        Launch::Vnc(t) if t.options.ssh_tunnel => {
            let login = vnc_ssh_tunnel_login(t);
            let cfg = tokio::task::spawn_blocking(crate::ssh_config::SshConfig::load_default)
                .await
                .unwrap_or_default();
            let tunnel = crate::ssh::SshTarget::resolve(&login, &cfg);
            let jump = first_hop(tunnel.proxy_jump.as_deref(), &cfg);
            if let Some((first, _)) = &jump {
                r.untested.push(tr!(
                    "The jump host “{first}” needs a sign-in: only it was reached, not {addr} behind it.",
                    first = first,
                    addr = addr(&tunnel.host, tunnel.port)
                ));
            }
            let jumps = jump.is_some();
            let jt = jump.map_or(tunnel, |(_, j)| j);
            let route = match &t.gateway {
                Some(g) => Route::Gateway(g),
                None if jt.proxy.kind != ProxyKind::None => Route::Proxy(&jt.proxy),
                None => Route::Direct,
            };
            if let Some(mut s) = open(&mut r, route, &jt.host, jt.port, &jt.user).await {
                answer(&mut r, tr!("SSH server").into(), ssh_banner(&mut s)).await;
            }
            if !jumps {
                r.untested.push(tr!(
                    "The SSH tunnel host “{host}” needs a sign-in: only it was reached, not VNC on port {port} behind it.",
                    host = addr(&jt.host, jt.port),
                    port = t.port
                ));
            }
            r.untested.push(tr!("The password wasn't checked.").into());
        }
        Launch::Vnc(t) => {
            let route = t.gateway.as_ref().map_or(Route::Direct, Route::Gateway);
            if let Some(mut s) = open(&mut r, route, &t.host, t.port, &t.user).await {
                answer(&mut r, tr!("VNC server").into(), rfb_version(&mut s)).await;
            }
            r.untested.push(tr!("The password wasn't checked.").into());
        }
        Launch::Rdp(t) => {
            let route = t.gateway.as_ref().map_or(Route::Direct, Route::Gateway);
            if let Some(mut s) = open(&mut r, route, &t.host, t.port, &t.user).await {
                answer(&mut r, tr!("RDP security").into(), rdp_security(&mut s)).await;
            }
            r.untested.push(tr!("The user and password weren't checked.").into());
        }
        Launch::Serial { device, .. } => serial(&mut r, device),
        Launch::Local(o) => local(&mut r, o),
        Launch::Proxmox(_) | Launch::TrueNas(_) | Launch::Unraid(_) => {
            r.push(
                false,
                tr!("Use “Test connection” in General for this server.").into(),
                None,
            );
        }
    }
    r
}

/// Look the device up, without opening it.
fn serial(r: &mut Report, device: &str) {
    use std::os::unix::fs::FileTypeExt;
    let what = tr!("Device {device}", device = device);
    match std::fs::metadata(device) {
        Err(e) => {
            r.push(false, what, Some(e.to_string()));
        }
        Ok(m) if !m.file_type().is_char_device() => {
            r.push(false, what, Some(tr!("it isn't a serial device").into()));
        }
        Ok(_) => {
            let c = std::ffi::CString::new(device).unwrap_or_default();
            // SAFETY: `c` is a valid NUL-terminated path; access() only checks permissions.
            let allowed = unsafe { libc::access(c.as_ptr(), libc::R_OK | libc::W_OK) } == 0;
            if allowed {
                r.push(true, what, Some(tr!("present, and this user can open it").into()));
            } else {
                r.push(false, what, Some(tr!("present, but this user can't open it").into()));
            }
        }
    }
    r.untested
        .push(tr!("The device wasn't opened: nothing was sent to it and its lines weren't touched.").into());
}

fn local(r: &mut Report, o: &crate::profiles::LocalOpts) {
    let shell = o
        .shell
        .clone()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(crate::settings::effective_default_shell);
    let c = std::ffi::CString::new(shell.as_str()).unwrap_or_default();
    // SAFETY: `c` is a valid NUL-terminated path; access() only checks permissions.
    let runs = std::path::Path::new(&shell).is_file() && unsafe { libc::access(c.as_ptr(), libc::X_OK) } == 0;
    r.push(
        runs,
        tr!("Shell {shell}", shell = shell),
        (!runs).then(|| tr!("not found or not executable").into()),
    );
    if let Some(cwd) = &o.cwd {
        let ok = cwd.is_dir();
        r.push(
            ok,
            tr!("Folder {dir}", dir = cwd.display()),
            (!ok).then(|| tr!("not found").into()),
        );
    }
    r.untested
        .push(tr!("The shell and the startup command weren't started.").into());
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::SshTarget;

    async fn serve_once(reply: &'static [u8]) -> (u16, tokio::task::JoinHandle<Vec<u8>>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let task = tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            s.write_all(reply).await.unwrap();
            let mut got = vec![0u8; 64];
            let n = tokio::time::timeout(Duration::from_millis(300), s.read(&mut got))
                .await
                .ok()
                .and_then(Result::ok)
                .unwrap_or(0);
            got.truncate(n);
            got
        });
        (port, task)
    }

    fn ssh(port: u16) -> Launch {
        Launch::Ssh(SshTarget {
            host: "127.0.0.1".into(),
            port,
            user: "u".into(),
            ..Default::default()
        })
    }

    #[test]
    fn ssh_banner_is_read_and_nothing_is_sent() {
        crate::ssh::runtime().block_on(async {
            let (port, got) = serve_once(b"hello\r\nSSH-2.0-OpenSSH_9.6 test\r\n").await;
            let r = probe(ssh(port)).await;
            assert!(r.passed(), "{r:?}");
            assert_eq!(r.checks[2].detail.as_deref(), Some("SSH-2.0-OpenSSH_9.6 test"));
            assert!(got.await.unwrap().is_empty(), "the client sent nothing");
            assert!(!r.untested.is_empty());
        });
    }

    #[test]
    fn refused_port_fails_at_the_connection_step() {
        crate::ssh::runtime().block_on(async {
            // Taken but not listening, so that no other test gets it.
            let taken = tokio::net::TcpSocket::new_v4().unwrap();
            taken.bind(([127, 0, 0, 1], 0).into()).unwrap();
            let port = taken.local_addr().unwrap().port();
            let r = probe(ssh(port)).await;
            assert!(!r.passed());
            assert!(r.checks[0].ok, "the route is fine");
            assert!(!r.checks[1].ok, "{r:?}");
            assert_eq!(r.checks.len(), 2);
        });
    }

    #[test]
    fn vnc_and_rdp_answers() {
        crate::ssh::runtime().block_on(async {
            let (port, _) = serve_once(b"RFB 003.008\n").await;
            let r = probe(Launch::Vnc(crate::vnc_client::VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port,
                ..Default::default()
            }))
            .await;
            assert!(r.passed(), "{r:?}");
            assert_eq!(r.checks[2].detail.as_deref(), Some("RFB 003.008"));

            // X.224 Connection Confirm choosing NLA (HYBRID).
            static CC: [u8; 19] = [3, 0, 0, 19, 14, 0xD0, 0, 0, 0x12, 0x34, 0, 2, 0, 8, 0, 2, 0, 0, 0];
            let (port, got) = serve_once(&CC).await;
            let r = probe(Launch::Rdp(crate::rdp_client::RdpTarget {
                host: "127.0.0.1".into(),
                port,
                ..Default::default()
            }))
            .await;
            assert!(r.passed(), "{r:?}");
            assert_eq!(r.checks[2].detail.as_deref(), Some("NLA (CredSSP)"));
            assert_eq!(got.await.unwrap(), RDP_REQUEST, "only the negotiation request");

            // Something that isn't a VNC server.
            let (port, _) = serve_once(b"SSH-2.0-x\r\n\r\n").await;
            let r = probe(Launch::Vnc(crate::vnc_client::VncTarget {
                tunnel_route: None,
                host: "127.0.0.1".into(),
                port,
                ..Default::default()
            }))
            .await;
            assert!(!r.passed());
            assert!(!r.checks[2].ok);
        });
    }

    #[test]
    fn the_inherited_gateway_is_the_route() {
        crate::ssh::runtime().block_on(async {
            let (port, _) = serve_once(b"SSH-2.0-behind-gw\r\n").await;
            let (sport, seen) = crate::gateway::testing::socks5_server("never-resolved.invalid");
            let mut gw = Gateway::new_socks5();
            gw.name = "Lab".into();
            if let crate::gateway::GatewayKind::Proxy { proxy } = &mut gw.kind {
                proxy.value = format!("127.0.0.1:{sport}");
            }
            let mut l = ssh(port);
            l.set_gateway(Some(gw.clone()));
            let r = probe(l).await;
            assert!(r.passed(), "{r:?}");
            assert!(r.checks[0].what.contains("Lab"), "{r:?}");
            assert_eq!(seen.lock().unwrap().as_slice(), [format!("127.0.0.1:{port}")]);

            // A gateway that no longer exists stops at the route.
            let mut l = ssh(port);
            l.set_gateway(Some(Gateway::missing("gw-gone")));
            let r = probe(l).await;
            assert_eq!(r.checks.len(), 1);
            assert!(!r.checks[0].ok);
        });
    }

    #[test]
    fn serial_devices_are_never_opened() {
        let mut r = Report::default();
        serial(&mut r, "/dev/null");
        assert!(r.passed(), "{r:?}");
        let mut r = Report::default();
        serial(&mut r, "/dev/cu.cefiro-does-not-exist");
        assert!(!r.passed());
        let mut r = Report::default();
        serial(&mut r, "/etc/hosts");
        assert!(!r.passed(), "a regular file is no device");
    }

    #[test]
    fn local_shell_and_folder() {
        let mut r = Report::default();
        local(
            &mut r,
            &crate::profiles::LocalOpts {
                shell: Some("/bin/sh".into()),
                cwd: Some("/tmp".into()),
                ..Default::default()
            },
        );
        assert!(r.passed(), "{r:?}");
        let mut r = Report::default();
        local(
            &mut r,
            &crate::profiles::LocalOpts {
                shell: Some("/bin/cefiro-no-such-shell".into()),
                cwd: Some("/cefiro-no-such-dir".into()),
                ..Default::default()
            },
        );
        assert_eq!(r.checks.iter().filter(|c| !c.ok).count(), 2);
    }

    #[test]
    fn colors_are_stripped_from_gateway_output() {
        assert_eq!(plain("\x1b[2mGoing through…\x1b[0m\r"), "Going through…");
    }

    #[test]
    fn ssh_gateway_with_proxy_jump_reaches_the_jump_host_through_the_gateway() {
        crate::ssh::runtime().block_on(async {
            let (jump_port, _) = serve_once(b"SSH-2.0-jump-behind-gw\r\n").await;
            let (sport, seen) = crate::gateway::testing::socks5_server("never-resolved.invalid");
            let mut gw = Gateway::new_socks5();
            gw.name = "Lab".into();
            if let crate::gateway::GatewayKind::Proxy { proxy } = &mut gw.kind {
                proxy.value = format!("127.0.0.1:{sport}");
            }
            let r = probe(Launch::Ssh(SshTarget {
                host: "final.internal".into(),
                port: 2222,
                user: "u".into(),
                proxy_jump: Some(format!("127.0.0.1:{jump_port}")),
                gateway: Some(gw),
                ..Default::default()
            }))
            .await;
            assert!(r.passed(), "{r:?}");
            assert!(r.checks[0].what.contains("Lab"), "{r:?}");
            assert_eq!(r.checks[2].detail.as_deref(), Some("SSH-2.0-jump-behind-gw"));
            assert_eq!(seen.lock().unwrap().as_slice(), [format!("127.0.0.1:{jump_port}")]);
            assert!(
                r.untested.iter().any(|u| u.contains("final.internal:2222")),
                "{:?}",
                r.untested
            );
        });
    }

    #[test]
    fn jump_hosts_go_through_their_own() {
        let cfg = crate::ssh_config::SshConfig::parse(
            "Host outer\n HostName 10.0.0.1\n Port 2022\nHost inner\n HostName 10.0.0.2\n ProxyJump outer\n\
             Host loop\n ProxyJump loop\n",
        );
        let hop = |j: &str| super::first_hop(Some(j), &cfg).map(|(name, t)| (name, t.host, t.port));
        assert_eq!(hop("inner"), Some(("outer".into(), "10.0.0.1".into(), 2022)));
        assert_eq!(hop("inner, web"), Some(("outer".into(), "10.0.0.1".into(), 2022)));
        assert_eq!(hop("web,inner"), Some(("web".into(), "web".into(), 22)));
        assert_eq!(hop(" , "), None);
        assert!(hop("loop").is_some(), "it ends");
        assert!(super::first_hop(None, &cfg).is_none());
    }

    #[test]
    fn vnc_with_ssh_tunnel_checks_the_ssh_host_and_not_vnc() {
        crate::ssh::runtime().block_on(async {
            let (ssh_port, _) = serve_once(b"SSH-2.0-OpenSSH_9.6 vnc-tunnel\r\n").await;
            let seen: std::sync::Arc<std::sync::Mutex<Vec<String>>> = Default::default();
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let sport = listener.local_addr().unwrap().port();
            let log = seen.clone();
            tokio::spawn(async move {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let Ok((h, p, reply)) = crate::forward::socks_handshake(&mut s).await else {
                    return;
                };
                log.lock().unwrap().push(format!("{h}:{p}"));
                let Ok(t) = tokio::net::TcpStream::connect(("127.0.0.1", ssh_port)).await else {
                    let _ = s.write_all(&reply(false)).await;
                    return;
                };
                if s.write_all(&reply(true)).await.is_ok() {
                    crate::forward::pipe(s, t).await;
                }
            });
            let mut gw = Gateway::new_socks5();
            gw.name = "Lab".into();
            if let crate::gateway::GatewayKind::Proxy { proxy } = &mut gw.kind {
                proxy.value = format!("127.0.0.1:{sport}");
            }
            let r = probe(Launch::Vnc(crate::vnc_client::VncTarget {
                tunnel_route: None,
                host: "vnc-box.invalid".into(),
                port: 5901,
                options: crate::vnc_client::VncOptions {
                    ssh_tunnel: true,
                    ssh_user: "ops".into(),
                    ..Default::default()
                },
                gateway: Some(gw),
                ..Default::default()
            }))
            .await;
            assert!(r.passed(), "{r:?}");
            assert!(r.checks[0].what.contains("Lab"), "{r:?}");
            assert_eq!(r.checks[2].detail.as_deref(), Some("SSH-2.0-OpenSSH_9.6 vnc-tunnel"));
            assert_eq!(seen.lock().unwrap().as_slice(), ["vnc-box.invalid:22"]);
            assert!(r.untested.iter().any(|u| u.contains("5901")), "{:?}", r.untested);
        });
    }
}
