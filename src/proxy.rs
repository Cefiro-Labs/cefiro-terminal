//! Reaching the SSH server through a proxy: SOCKS5, HTTP CONNECT or a
//! ProxyCommand (`nc -X connect -x proxy:3128 %h %p`, `cloudflared ...`).
//!
//! A SOCKS5 or HTTP proxy is `[user@]host:port`; its password is kept in the
//! macOS Keychain under `<owner>:proxy` (the profile or gateway id, see
//! [`keychain_account`]) and read when connecting. Older versions wrote it
//! in the address as `user:password@host:port`: that form still connects,
//! and is moved to the Keychain at startup (`profiles::migrate_proxy_secrets`).
//!
//! Reading that password may wait for the user (the Keychain asks), so it is
//! a step of its own ([`sign_in`]) taken before the one that has a time limit
//! ([`connect_as`]). What a ProxyCommand prints is shown through a callback
//! that lives as long as the command: it must not keep a tab open.

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ProxyKind {
    #[default]
    None,
    Socks5,
    Http,
    Command,
}

impl ProxyKind {
    pub const ALL: [ProxyKind; 4] = [ProxyKind::None, ProxyKind::Socks5, ProxyKind::Http, ProxyKind::Command];

    pub fn label(self) -> &'static str {
        match self {
            ProxyKind::None => tr!("Direct"),
            ProxyKind::Socks5 => "SOCKS5",
            ProxyKind::Http => "HTTP",
            ProxyKind::Command => tr!("Command"),
        }
    }

    /// SOCKS5 or HTTP: an address that can name a user and take a password.
    pub fn has_address(self) -> bool {
        matches!(self, ProxyKind::Socks5 | ProxyKind::Http)
    }
}

/// `value` is `[user@]host:port` for SOCKS5/HTTP, or a shell command
/// (with %h, %p, %r) for Command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Proxy {
    #[serde(default)]
    pub kind: ProxyKind,
    #[serde(default)]
    pub value: String,
    /// Keychain account of the password for the user in `value`
    /// (`<owner>:proxy`). Never the password itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keychain_id: Option<String>,
}

/// Keychain account of the proxy password of a profile or gateway.
pub fn keychain_account(owner: &str) -> String {
    format!("{owner}:proxy")
}

/// `[user[:password]@]host:port` -> (`[user@]host:port`, password). The
/// address is what follows the last `@`, and the user what comes before the
/// first `:`, so a password may hold both.
pub fn split_password(value: &str) -> (String, Option<String>) {
    match value.rsplit_once('@') {
        Some((cred, addr)) => match cred.split_once(':') {
            Some((user, pass)) => (format!("{user}@{addr}"), Some(pass.to_string())),
            None => (value.to_string(), None),
        },
        None => (value.to_string(), None),
    }
}

impl Proxy {
    /// A password written in the address by older versions (`user:pass@…`).
    pub fn inline_password(&self) -> Option<String> {
        if !self.kind.has_address() {
            return None;
        }
        split_password(&self.value).1
    }

    /// Direct connections have no proxy fields. Earlier editors could leave a
    /// hidden address (including a password) behind when switching to Direct.
    pub fn needs_scrub(&self) -> bool {
        (self.kind == ProxyKind::None && (!self.value.is_empty() || self.keychain_id.is_some()))
            || self.inline_password().is_some()
    }

    /// The same proxy without a password in its address.
    pub fn without_password(&self) -> Proxy {
        if self.kind == ProxyKind::None {
            return Self::default();
        }
        let mut p = self.clone();
        if p.kind.has_address() {
            p.value = split_password(&p.value).0;
        }
        p
    }

    /// Compare routes without treating a password change as a new proxy.
    pub fn same_target(&self, other: &Self) -> bool {
        self.kind == other.kind && self.without_password().value == other.without_password().value
    }

    /// Bind an editor draft before it can be tested, duplicated or saved.
    /// Only a new password may follow a change of user, endpoint or route.
    pub fn bind_password(&mut self, owner: &str, typed: bool, saved: Option<&Self>, same_route: bool) {
        let keep = same_route && saved.is_some_and(|p| p.keychain_id.is_some() && self.same_target(p));
        self.keychain_id = (self.user().is_some() && (typed || keep)).then(|| keychain_account(owner));
    }

    /// The user named in a SOCKS5/HTTP address.
    pub fn user(&self) -> Option<String> {
        if !self.kind.has_address() {
            return None;
        }
        let (addr, _) = split_password(&self.value);
        addr.rsplit_once('@')
            .map(|(u, _)| u.to_string())
            .filter(|u| !u.is_empty())
    }
}

/// Whether `s` is an IPv6 address, with the network interface a link-local
/// one needs if it has it (`fe80::1%en0`).
pub fn is_ipv6(s: &str) -> bool {
    let (addr, zone) = s.split_once('%').map_or((s, None), |(a, z)| (a, Some(z)));
    addr.parse::<std::net::Ipv6Addr>().is_ok()
        && zone.is_none_or(|z| {
            !z.is_empty()
                && z.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
}

/// Check a SOCKS5/HTTP address as typed in an editor: `[user@]host:port`,
/// with IPv6 addresses in brackets (`[2001:db8::1]:1080`).
pub fn validate_address(value: &str) -> Result<(), String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(tr!("The proxy address is missing.").into());
    }
    let (addr, user) = match value.rsplit_once('@') {
        Some((cred, addr)) => (addr, Some(cred.split_once(':').map_or(cred, |(u, _)| u))),
        None => (value, None),
    };
    if let Some(user) = user
        && (user.is_empty() || user.len() > 255 || user.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(tr!("Invalid proxy user: “{user}”", user = user));
    }
    let (host, port) = if let Some(rest) = addr.strip_prefix('[') {
        let Some((v6, tail)) = rest.split_once(']') else {
            return Err(tr!("Close the IPv6 address with “]”: [2001:db8::1]:1080").into());
        };
        if !is_ipv6(v6) {
            return Err(tr!("Invalid IPv6 address: “{v6}”", v6 = v6));
        }
        let Some(port) = tail.strip_prefix(':') else {
            return Err(tr!("The proxy port is missing (host:port).").into());
        };
        (v6, port)
    } else {
        let Some((host, port)) = addr.rsplit_once(':') else {
            return Err(tr!("The proxy port is missing (host:port).").into());
        };
        if host.contains(':') {
            return Err(tr!("Put an IPv6 address in brackets: [2001:db8::1]:1080").into());
        }
        if host.is_empty()
            || host.starts_with(['-', '.'])
            || !host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(tr!("Invalid proxy host: “{host}”", host = host));
        }
        (host, port)
    };
    let _ = host;
    match port.parse::<u16>() {
        Ok(p) if p > 0 => Ok(()),
        _ => Err(tr!("invalid proxy port: “{p}”", p = port)),
    }
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Host, port and credentials (user, password) of a proxy address.
type ProxyAddr = (String, u16, Option<(String, String)>);

/// "[user:pass@]host:port" -> (host, port, credentials).
fn split_addr(v: &str) -> Result<ProxyAddr, String> {
    let v = v.trim();
    let (cred, addr) = match v.rsplit_once('@') {
        Some((c, a)) => (Some(c), a),
        None => (None, v),
    };
    let (h, p) = addr
        .rsplit_once(':')
        .ok_or(tr!("the proxy port is missing (host:port)"))?;
    let port = p.parse().map_err(|_| tr!("invalid proxy port: “{p}”", p = p))?;
    let cred = cred.map(|c| match c.split_once(':') {
        Some((u, p)) => (u.to_string(), p.to_string()),
        None => (c.to_string(), String::new()),
    });
    Ok((h.trim_matches(['[', ']']).to_string(), port, cred))
}

fn base64(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (b[0] as u32) << 16 | (b[1] as u32) << 8 | b[2] as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Validate a hostname or username before interpolating into ProxyCommand or HTTP CONNECT.
fn validate_host(host: &str) -> Result<(), String> {
    if host.is_empty()
        || host.starts_with('-')
        || !host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
    {
        return Err(tr!("invalid host for a proxy: “{host}”", host = host));
    }
    Ok(())
}

fn validate_user(user: &str) -> Result<(), String> {
    if user.is_empty()
        || user.starts_with('-')
        || !user
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'@' | b'+' | b'-'))
    {
        return Err(tr!("invalid user for a proxy: “{user}”", user = user));
    }
    Ok(())
}

/// Expand %h %p %r %% in a ProxyCommand.
pub fn expand_command(cmd: &str, host: &str, port: u16, user: &str) -> String {
    let mut out = String::new();
    let mut it = cmd.chars();
    while let Some(c) = it.next() {
        if c == '%' {
            match it.next() {
                Some('h') => out.push_str(host),
                Some('p') => out.push_str(&port.to_string()),
                Some('r') => out.push_str(user),
                Some('%') => out.push('%'),
                Some(o) => {
                    out.push('%');
                    out.push(o);
                }
                None => out.push('%'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Why there is no stream through a proxy.
#[derive(Debug)]
pub struct Failure {
    pub why: String,
    /// Trying again alone would only repeat it: the proxy refused the user or
    /// the destination, or something in its settings is wrong.
    pub lasting: bool,
}

impl Failure {
    fn lasting(why: impl Into<String>) -> Self {
        Failure {
            why: why.into(),
            lasting: true,
        }
    }
}

impl From<String> for Failure {
    fn from(why: String) -> Self {
        Failure { why, lasting: false }
    }
}

impl From<&str> for Failure {
    fn from(why: &str) -> Self {
        why.to_string().into()
    }
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.why)
    }
}

/// Open a stream to host:port through the proxy.
#[cfg(test)]
pub async fn connect(proxy: &Proxy, host: &str, port: u16, user: &str) -> Result<Box<dyn Stream>, Failure> {
    connect_logged(proxy, host, port, user, |_| {}).await
}

/// Like `connect`; `on_stderr` gets what a ProxyCommand writes to stderr, a
/// line at a time, which is usually the only clue when it fails. It is kept
/// for as long as the command runs, which is as long as the stream: it must
/// not hold what should end before the connection does (a tab's screen).
pub async fn connect_logged(
    proxy: &Proxy,
    host: &str,
    port: u16,
    user: &str,
    on_stderr: impl Fn(String) + Send + 'static,
) -> Result<Box<dyn Stream>, Failure> {
    let who = sign_in(proxy).await?;
    connect_as(proxy, host, port, user, who, false, on_stderr).await
}

/// What a SOCKS5 or HTTP proxy is told about who connects. Read with
/// [`sign_in`] before the clock of a time limit starts: the Keychain may ask
/// the user, and wait for the answer as long as it takes.
pub struct SignIn(Option<(String, String)>);

/// The user and password for `proxy`, if it takes them. Not to be called
/// within a time limit for connecting (see [`SignIn`]).
pub async fn sign_in(proxy: &Proxy) -> Result<SignIn, Failure> {
    match proxy.kind {
        ProxyKind::Socks5 | ProxyKind::Http => credentials(proxy, crate::keychain::try_get_async)
            .await
            .map(SignIn)
            .map_err(Failure::lasting),
        ProxyKind::None | ProxyKind::Command => Ok(SignIn(None)),
    }
}

/// A TCP connection of ours. `watched` is for what has no keepalives of its
/// own (a remote desktop, Telnet): a link that dies in silence is noticed,
/// as on a direct connection of theirs.
async fn dial(host: &str, port: u16, watched: bool) -> std::io::Result<TcpStream> {
    let s = TcpStream::connect((host, port)).await?;
    if watched {
        crate::remote::tune_socket(&s);
    } else {
        let _ = s.set_nodelay(true);
    }
    Ok(s)
}

/// Like `connect_logged`, with the proxy's credentials already read (see
/// [`sign_in`]), so that a time limit on this only counts the network.
/// `watched`: see [`dial`].
pub async fn connect_as(
    proxy: &Proxy,
    host: &str,
    port: u16,
    user: &str,
    who: SignIn,
    watched: bool,
    on_stderr: impl Fn(String) + Send + 'static,
) -> Result<Box<dyn Stream>, Failure> {
    let io = |e: std::io::Error| e.to_string();
    match proxy.kind {
        ProxyKind::None => Ok(Box::new(dial(host, port, watched).await.map_err(io)?)),
        ProxyKind::Command => {
            validate_host(host).map_err(Failure::lasting)?;
            if proxy.value.contains("%r") {
                validate_user(user).map_err(Failure::lasting)?;
            }
            // `exec`, like OpenSSH, so no idle shell is left wrapping the command.
            let cmd = format!("exec {}", expand_command(&proxy.value, host, port, user));
            let mut child = tokio::process::Command::new("/bin/sh")
                .arg("-c")
                .arg(&cmd)
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .stderr(std::process::Stdio::piped())
                .process_group(0)
                .kill_on_drop(true)
                .spawn()
                .map_err(|e| format!("ProxyCommand: {e}"))?;
            if let Some(stderr) = child.stderr.take() {
                tokio::spawn(async move {
                    use tokio::io::AsyncBufReadExt;
                    let mut lines = tokio::io::BufReader::new(stderr).lines();
                    let mut shown = 0;
                    // Keep draining after the cap so the command never blocks on a full pipe.
                    while let Ok(Some(line)) = lines.next_line().await {
                        if shown < 20 {
                            shown += 1;
                            on_stderr(line);
                        }
                    }
                });
            }
            let stdin = child.stdin.take().ok_or(tr!("ProxyCommand without stdin"))?;
            let stdout = child.stdout.take().ok_or(tr!("ProxyCommand without stdout"))?;
            // The child lives as long as the stream.
            Ok(Box::new(ChildStream {
                io: tokio::io::join(stdout, stdin),
                _child: child,
            }))
        }
        ProxyKind::Socks5 | ProxyKind::Http => {
            validate_host(host).map_err(Failure::lasting)?;
            let (ph, pp, _) = split_addr(&proxy.value).map_err(Failure::lasting)?;
            let s = dial(&ph, pp, watched).await.map_err(|e| format!("proxy: {e}"))?;
            request(proxy, Box::new(s), host, port, who.0).await
        }
    }
}

/// Where a SOCKS5 or HTTP proxy listens, to reach it through another gateway.
pub fn proxy_addr(proxy: &Proxy) -> Result<(String, u16), String> {
    split_addr(&proxy.value).map(|(h, p, _)| (h, p))
}

/// Ask a SOCKS5 or HTTP CONNECT proxy, already reached over `s`, for a
/// stream to `host:port`, with its credentials already read (see [`sign_in`]).
pub async fn connect_over(
    proxy: &Proxy,
    s: Box<dyn Stream>,
    host: &str,
    port: u16,
    who: SignIn,
) -> Result<Box<dyn Stream>, Failure> {
    request(proxy, s, host, port, who.0).await
}

/// The SOCKS5 or HTTP CONNECT exchange over `s`, with these credentials.
async fn request(
    proxy: &Proxy,
    mut s: Box<dyn Stream>,
    host: &str,
    port: u16,
    cred: Option<(String, String)>,
) -> Result<Box<dyn Stream>, Failure> {
    let io = |e: std::io::Error| e.to_string();
    validate_host(host).map_err(Failure::lasting)?;
    match proxy.kind {
        ProxyKind::Socks5 => {
            socks5_connect(&mut s, host, port, cred).await?;
            Ok(s)
        }
        ProxyKind::Http => {
            let target = if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            };
            let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
            if let Some((u, p)) = cred {
                req.push_str(&format!(
                    "Proxy-Authorization: Basic {}\r\n",
                    base64(format!("{u}:{p}").as_bytes())
                ));
            }
            req.push_str("\r\n");
            s.write_all(req.as_bytes()).await.map_err(io)?;
            // Read the response head byte by byte so no SSH bytes are eaten.
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                head.push(s.read_u8().await.map_err(io)?);
                if head.len() > 16 * 1024 {
                    return Err(tr!("proxy answer too long").into());
                }
            }
            let status = String::from_utf8_lossy(&head);
            let line = status.lines().next().unwrap_or("");
            let code = line.split_whitespace().nth(1);
            if code != Some("200") {
                let safe: String = crate::ssh::sanitize_server_text(line)
                    .replace(['\r', '\n'], " ")
                    .chars()
                    .take(256)
                    .collect();
                return Err(Failure {
                    why: tr!("the HTTP proxy answered: {line}", line = safe),
                    // 4xx is about what was asked (a wrong password, a destination not allowed).
                    lasting: code.is_some_and(|c| c.starts_with('4') && c != "408" && c != "429"),
                });
            }
            Ok(s)
        }
        ProxyKind::None | ProxyKind::Command => Err(Failure::lasting(tr!(
            "only a SOCKS5 or HTTP proxy can go inside another gateway"
        ))),
    }
}

/// The user and password to give the proxy: the address's, with the
/// password from the Keychain account `keychain_id` unless an older
/// version wrote it in the address. A locked Keychain or a denied prompt
/// stops the connection with that reason, instead of a rejected login.
async fn credentials<F, Fut>(proxy: &Proxy, read: F) -> Result<Option<(String, String)>, String>
where
    F: FnOnce(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<String>, String>>,
{
    let (_, _, cred) = split_addr(&proxy.value)?;
    match (cred, &proxy.keychain_id) {
        (Some((user, _)), Some(account)) if split_password(&proxy.value).1.is_none() => {
            let saved = read(account.clone())
                .await
                .map_err(|e| tr!("couldn't read the proxy password: {e}", e = e))?;
            Ok(Some((user, saved.unwrap_or_default())))
        }
        (cred, _) => Ok(cred),
    }
}

async fn socks5_connect(
    s: &mut Box<dyn Stream>,
    host: &str,
    port: u16,
    cred: Option<(String, String)>,
) -> Result<(), Failure> {
    let io = |e: std::io::Error| e.to_string();
    let methods: &[u8] = if cred.is_some() { &[0, 2] } else { &[0] };
    s.write_all(&[5, methods.len() as u8]).await.map_err(io)?;
    s.write_all(methods).await.map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(io)?;
    if r[0] != 5 {
        return Err(tr!("SOCKS5: unexpected version ({})", r[0]).into());
    }
    match (r[1], &cred) {
        (0, _) => {}
        (2, Some((u, p))) => {
            if u.len() > 255 || p.len() > 255 {
                return Err(Failure::lasting(tr!("SOCKS5: user or password too long (>255 bytes)")));
            }
            let mut m = vec![1, u.len() as u8];
            m.extend(u.as_bytes());
            m.push(p.len() as u8);
            m.extend(p.as_bytes());
            s.write_all(&m).await.map_err(io)?;
            s.read_exact(&mut r).await.map_err(io)?;
            if r[1] != 0 {
                return Err(Failure::lasting(tr!("SOCKS5: wrong user or password")));
            }
        }
        _ => {
            return Err(Failure::lasting(tr!(
                "SOCKS5: the proxy asks for an unsupported authentication method"
            )));
        }
    }
    let mut req = vec![5, 1, 0];
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => {
            req.push(1);
            req.extend(a.octets());
        }
        Ok(std::net::IpAddr::V6(a)) => {
            req.push(4);
            req.extend(a.octets());
        }
        Err(_) => {
            if host.len() > 255 {
                return Err(Failure::lasting(tr!("SOCKS5: host name too long (>255 bytes)")));
            }
            req.push(3);
            req.push(host.len() as u8);
            req.extend(host.as_bytes());
        }
    }
    req.extend(port.to_be_bytes());
    s.write_all(&req).await.map_err(io)?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr).await.map_err(io)?;
    if hdr[0] != 5 {
        return Err(tr!("SOCKS5: invalid answer (version {})", hdr[0]).into());
    }
    if hdr[1] != 0 {
        return Err(Failure {
            why: tr!("SOCKS5: connection refused (code {})", hdr[1]),
            // Not allowed by the proxy's rules.
            lasting: hdr[1] == 2,
        });
    }
    let skip = match hdr[3] {
        1 => 4,
        4 => 16,
        3 => s.read_u8().await.map_err(io)? as usize,
        other => return Err(tr!("SOCKS5: unknown address type ({other})", other = other).into()),
    } + 2;
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await.map_err(io)?;
    Ok(())
}

/// Whether TCP keepalives are on for a socket.
#[cfg(test)]
pub(crate) fn keepalive_on(tcp: &impl std::os::fd::AsRawFd) -> bool {
    let (mut on, mut len): (libc::c_int, _) = (0, size_of::<libc::c_int>() as libc::socklen_t);
    // SAFETY: reads an int option of an open socket into an int of that size.
    let r = unsafe {
        libc::getsockopt(
            tcp.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_KEEPALIVE,
            (&raw mut on).cast(),
            &raw mut len,
        )
    };
    r == 0 && on != 0
}

/// stdin/stdout of a ProxyCommand as one stream; owns the child process group.
struct ChildStream {
    io: tokio::io::Join<tokio::process::ChildStdout, tokio::process::ChildStdin>,
    _child: tokio::process::Child,
}

impl Drop for ChildStream {
    fn drop(&mut self) {
        if self._child.try_wait().ok().flatten().is_none()
            && let Some(pid) = self._child.id().and_then(|p| i32::try_from(p).ok()).filter(|&p| p > 0)
        {
            // SAFETY: `process_group(0)` made `pid` the leader of its own process group.
            unsafe { libc::killpg(pid, libc::SIGKILL) };
        }
    }
}

impl AsyncRead for ChildStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for ChildStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(base64(b"ana:secreto"), "YW5hOnNlY3JldG8=");
        assert_eq!(base64(b"ab"), "YWI=");
        assert_eq!(
            expand_command("nc %h %p # %r 100%%", "web", 22, "ana"),
            "nc web 22 # ana 100%"
        );
        let (h, p, c) = split_addr("ana:x@proxy.lan:1080").unwrap();
        assert_eq!(
            (h.as_str(), p, c),
            ("proxy.lan", 1080, Some(("ana".into(), "x".into())))
        );
        assert!(split_addr("proxy").is_err());
        assert!(validate_host("example.com").is_ok());
        assert!(validate_host("host;id").is_err());
        assert!(validate_host("host\r\nX-Injected: 1").is_err());
        assert!(validate_host("-oProxyCommand=id").is_err());
        assert!(validate_user("ana").is_ok());
        assert!(validate_user("ana$(id)").is_err());
    }

    /// A refusal is told from a proxy that may answer better later.
    #[test]
    fn refusals_are_lasting() {
        async fn answer(kind: ProxyKind, reply: &'static [u8]) -> Failure {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let value = format!("127.0.0.1:{}", l.local_addr().unwrap().port());
            tokio::spawn(async move {
                let (mut s, _) = l.accept().await.unwrap();
                s.write_all(reply).await.unwrap();
                let _ = tokio::io::copy(&mut s, &mut tokio::io::sink()).await;
            });
            let p = Proxy {
                kind,
                value,
                ..Default::default()
            };
            connect(&p, "web", 22, "ana").await.err().unwrap()
        }
        crate::ssh::runtime().block_on(async {
            for (kind, reply, lasting) in [
                (ProxyKind::Http, &b"HTTP/1.1 407 Who are you\r\n\r\n"[..], true),
                (ProxyKind::Http, b"HTTP/1.1 403 Forbidden\r\n\r\n", true),
                (ProxyKind::Http, b"HTTP/1.1 503 Not now\r\n\r\n", false),
                (ProxyKind::Socks5, b"\x05\xff", true),
                (ProxyKind::Socks5, b"\x05\x00\x05\x02\x00\x01", true),
                (ProxyKind::Socks5, b"\x05\x00\x05\x05\x00\x01", false),
            ] {
                let f = answer(kind, reply).await;
                assert_eq!(f.lasting, lasting, "{f}");
            }
            let p = Proxy {
                kind: ProxyKind::Socks5,
                value: "127.0.0.1:1".into(),
                ..Default::default()
            };
            assert!(!connect(&p, "web", 22, "ana").await.err().unwrap().lasting);
            assert!(connect(&p, "bad;host", 22, "ana").await.err().unwrap().lasting);
        });
    }

    /// SOCKS5 client against our own SOCKS server, HTTP CONNECT against a fake proxy,
    /// and a ProxyCommand that just runs `nc`.
    #[test]
    fn through_proxies() {
        crate::ssh::runtime().block_on(async {
            // Echo target.
            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tport = target.local_addr().unwrap().port();
            tokio::spawn(async move {
                loop {
                    let (mut s, _) = target.accept().await.unwrap();
                    tokio::spawn(async move {
                        let (mut r, mut w) = s.split();
                        let _ = tokio::io::copy(&mut r, &mut w).await;
                    });
                }
            });
            async fn roundtrip(mut s: Box<dyn Stream>) {
                s.write_all(b"ping").await.unwrap();
                let mut b = [0u8; 4];
                s.read_exact(&mut b).await.unwrap();
                assert_eq!(&b, b"ping");
            }

            // SOCKS5 proxy = our forward::socks_handshake + plain TCP.
            let socks = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let sport = socks.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut s, _) = socks.accept().await.unwrap();
                let (h, p, reply) = crate::forward::socks_handshake(&mut s).await.unwrap();
                let t = TcpStream::connect((h.as_str(), p)).await.unwrap();
                s.write_all(&reply(true)).await.unwrap();
                crate::forward::pipe(s, t).await;
            });
            let p = Proxy {
                kind: ProxyKind::Socks5,
                value: format!("127.0.0.1:{sport}"),
                ..Default::default()
            };
            roundtrip(connect(&p, "127.0.0.1", tport, "u").await.unwrap()).await;

            // HTTP CONNECT proxy.
            let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hport = http.local_addr().unwrap().port();
            tokio::spawn(async move {
                let (mut s, _) = http.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(s.read_u8().await.unwrap());
                }
                let req = String::from_utf8(head).unwrap();
                assert!(req.contains("Proxy-Authorization: Basic YW5hOng="), "{req}");
                let t = TcpStream::connect(("127.0.0.1", tport)).await.unwrap();
                s.write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await
                    .unwrap();
                crate::forward::pipe(s, t).await;
            });
            let p = Proxy {
                kind: ProxyKind::Http,
                value: format!("ana:x@127.0.0.1:{hport}"),
                ..Default::default()
            };
            roundtrip(connect(&p, "127.0.0.1", tport, "u").await.unwrap()).await;

            // ProxyCommand.
            let p = Proxy {
                kind: ProxyKind::Command,
                value: "nc %h %p".into(),
                ..Default::default()
            };
            roundtrip(connect(&p, "127.0.0.1", tport, "u").await.unwrap()).await;
        });
    }

    #[test]
    fn passwords_split_out_of_the_address() {
        assert_eq!(
            split_password("ana:se:cr@t@proxy.lan:1080"),
            ("ana@proxy.lan:1080".to_string(), Some("se:cr@t".to_string()))
        );
        assert_eq!(split_password("ana@proxy:1"), ("ana@proxy:1".to_string(), None));
        assert_eq!(split_password("proxy:1"), ("proxy:1".to_string(), None));
        assert_eq!(split_password("ana:@proxy:1").1.as_deref(), Some(""));
        let p = Proxy {
            kind: ProxyKind::Socks5,
            value: "ana:synthetic-pw@[::1]:1080".into(),
            keychain_id: None,
        };
        assert_eq!(p.inline_password().as_deref(), Some("synthetic-pw"));
        assert_eq!(p.without_password().value, "ana@[::1]:1080");
        assert_eq!(p.user().as_deref(), Some("ana"));
        // A command is never parsed for credentials.
        let c = Proxy {
            kind: ProxyKind::Command,
            value: "ssh -W %h:%p ana:x@bastion".into(),
            keychain_id: None,
        };
        assert_eq!(c.inline_password(), None);
        assert_eq!(c.without_password(), c);
    }

    #[test]
    fn editor_addresses_are_validated() {
        for ok in [
            "proxy.lan:1080",
            "ana@proxy.lan:3128",
            "ana:pw@10.0.0.1:1",
            "[2001:db8::1]:1080",
            "ana@[::1]:65535",
        ] {
            assert_eq!(validate_address(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "proxy.lan",
            "proxy.lan:0",
            "proxy.lan:65536",
            "proxy.lan:port",
            "2001:db8::1:1080",
            "[2001:db8::1:1080",
            "[not-v6]:1080",
            "[::1]",
            "@proxy:1080",
            "an a@proxy:1080",
            "-oProxy:1080",
            "host;id:1080",
        ] {
            assert!(validate_address(bad).is_err(), "{bad}");
        }
    }

    /// The password comes from the Keychain account named by the proxy,
    /// unless the address still carries one; a Keychain error stops it.
    #[test]
    fn credentials_come_from_the_keychain() {
        crate::ssh::runtime().block_on(async {
            let mut p = Proxy {
                kind: ProxyKind::Socks5,
                value: "ana@proxy:1080".into(),
                keychain_id: Some("p-x:proxy".into()),
            };
            let saved = |_: String| async { Ok(Some("synthetic-kc".to_string())) };
            assert_eq!(
                credentials(&p, saved).await.unwrap(),
                Some(("ana".into(), "synthetic-kc".into()))
            );
            let missing = |_: String| async { Ok(None) };
            assert_eq!(
                credentials(&p, missing).await.unwrap(),
                Some(("ana".into(), String::new()))
            );
            let locked = |_: String| async { Err("locked".to_string()) };
            assert!(credentials(&p, locked).await.unwrap_err().contains("locked"));
            p.value = "ana:inline@proxy:1080".into();
            assert_eq!(
                credentials(&p, locked).await.unwrap(),
                Some(("ana".into(), "inline".into()))
            );
            p.value = "proxy:1080".into();
            assert_eq!(credentials(&p, locked).await.unwrap(), None);
        });
    }

    /// End to end over HTTP CONNECT: the Basic credentials carry the
    /// password kept in the (test) Keychain, not anything in the address.
    #[test]
    fn http_proxy_logs_in_with_the_saved_password() {
        let account = keychain_account(&crate::profiles::new_id("p-proxytest"));
        crate::keychain::mock::put(&account, "synthetic-saved");
        crate::ssh::runtime().block_on(async {
            let target = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let tport = target.local_addr().unwrap().port();
            let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hport = http.local_addr().unwrap().port();
            let seen = tokio::spawn(async move {
                let (mut s, _) = http.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(s.read_u8().await.unwrap());
                }
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                String::from_utf8(head).unwrap()
            });
            let p = Proxy {
                kind: ProxyKind::Http,
                value: format!("ana@127.0.0.1:{hport}"),
                keychain_id: Some(account.clone()),
            };
            let _s = connect(&p, "127.0.0.1", tport, "u").await.unwrap();
            let req = seen.await.unwrap();
            assert!(
                req.contains(&format!(
                    "Proxy-Authorization: Basic {}",
                    base64(b"ana:synthetic-saved")
                )),
                "{req}"
            );
        });
        crate::keychain::remove_slot(&account);
    }

    /// The Keychain may wait for the user: the password is read first, and
    /// connecting, which is what a time limit is for, doesn't go back to it.
    #[test]
    fn the_password_is_read_before_connecting_not_while() {
        use crate::keychain::mock;
        let account = keychain_account(&crate::profiles::new_id("p-signin"));
        mock::put(&account, "synthetic-saved");
        crate::ssh::runtime().block_on(async {
            let http = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let hport = http.local_addr().unwrap().port();
            let seen = tokio::spawn(async move {
                let (mut s, _) = http.accept().await.unwrap();
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    head.push(s.read_u8().await.unwrap());
                }
                s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
                String::from_utf8(head).unwrap()
            });
            let p = Proxy {
                kind: ProxyKind::Http,
                value: format!("ana@127.0.0.1:{hport}"),
                keychain_id: Some(account.clone()),
            };
            let who = sign_in(&p).await.unwrap();
            mock::fail(&account, mock::Op::Get, -128);
            let limit = std::time::Duration::from_secs(5);
            let _s = tokio::time::timeout(limit, connect_as(&p, "web", 22, "u", who, false, |_| {}))
                .await
                .unwrap()
                .unwrap();
            let auth = format!("Proxy-Authorization: Basic {}", base64(b"ana:synthetic-saved"));
            assert!(seen.await.unwrap().contains(&auth));
            // A Keychain that says no stops it there, and for good.
            let refused = sign_in(&p).await.err().unwrap();
            assert!(refused.lasting, "{refused}");
            mock::heal(&account);
            // A command has no password to read.
            let cmd = Proxy {
                kind: ProxyKind::Command,
                value: "nc %h %p".into(),
                keychain_id: Some(account.clone()),
            };
            assert!(sign_in(&cmd).await.unwrap().0.is_none());
        });
        crate::keychain::remove_slot(&account);
    }

    /// What has no keepalives of its own gets a socket that notices a link
    /// that died in silence, to a proxy too; SSH's is left as it comes.
    #[test]
    fn a_watched_socket_notices_a_dead_link() {
        crate::ssh::runtime().block_on(async {
            let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = l.local_addr().unwrap().port();
            let plain = dial("127.0.0.1", port, false).await.unwrap();
            let watched = dial("127.0.0.1", port, true).await.unwrap();
            assert!(plain.nodelay().unwrap() && !keepalive_on(&plain));
            assert!(watched.nodelay().unwrap() && keepalive_on(&watched));
        });
    }

    #[test]
    fn editor_drafts_bind_a_saved_password_only_to_the_original_proxy_and_route() {
        let saved = Proxy {
            kind: ProxyKind::Http,
            value: "ana@proxy.lan:3128".into(),
            keychain_id: Some(keychain_account("owner")),
        };
        for (kind, address, same_route, keep) in [
            (ProxyKind::Http, "ana@proxy.lan:3128", true, true),
            (ProxyKind::Http, "ana@proxy.lan:3128", false, false),
            (ProxyKind::Http, "ana@other.lan:3128", true, false),
            (ProxyKind::Http, "bob@proxy.lan:3128", true, false),
            (ProxyKind::Http, "ana@proxy.lan:8080", true, false),
            (ProxyKind::Socks5, "ana@proxy.lan:3128", true, false),
        ] {
            let mut draft = Proxy {
                kind,
                value: address.into(),
                keychain_id: None,
            };
            draft.bind_password("owner", false, Some(&saved), same_route);
            assert_eq!(draft.keychain_id.is_some(), keep, "{kind:?} {address}");
            if !keep {
                crate::ssh::runtime().block_on(async {
                    let (_, password) = credentials(&draft, |_| async {
                        panic!("a changed proxy must not read the previous Keychain item")
                    })
                    .await
                    .unwrap()
                    .unwrap();
                    assert!(password.is_empty());
                });
            }
            draft.bind_password("owner", true, Some(&saved), same_route);
            assert_eq!(draft.keychain_id, saved.keychain_id);
            draft.bind_password("owner", false, None, same_route);
            assert!(draft.keychain_id.is_none());
        }
    }
}
