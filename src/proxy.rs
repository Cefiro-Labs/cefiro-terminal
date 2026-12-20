//! Reaching the SSH server through a proxy: SOCKS5, HTTP CONNECT or a
//! ProxyCommand (`nc -X connect -x proxy:3128 %h %p`, `cloudflared ...`).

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
}

/// `value` is `[user:pass@]host:port` for SOCKS5/HTTP, or a shell command
/// (with %h, %p, %r) for Command.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Proxy {
    #[serde(default)]
    pub kind: ProxyKind,
    #[serde(default)]
    pub value: String,
}

pub trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Host, port and credentials (user, password) of a proxy address.
type ProxyAddr = (String, u16, Option<(String, String)>);

/// "[user:pass@]host:port" -> (host, port, credentials).
fn split_addr(v: &str) -> Result<ProxyAddr, String> {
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

/// Open a stream to host:port through the proxy.
#[cfg(test)]
pub async fn connect(proxy: &Proxy, host: &str, port: u16, user: &str) -> Result<Box<dyn Stream>, String> {
    connect_logged(proxy, host, port, user, |_| {}).await
}

/// Like `connect`; `on_stderr` gets what a ProxyCommand writes to stderr, a
/// line at a time, which is usually the only clue when it fails.
pub async fn connect_logged(
    proxy: &Proxy,
    host: &str,
    port: u16,
    user: &str,
    on_stderr: impl Fn(String) + Send + 'static,
) -> Result<Box<dyn Stream>, String> {
    let io = |e: std::io::Error| e.to_string();
    match proxy.kind {
        ProxyKind::None => Ok(Box::new(TcpStream::connect((host, port)).await.map_err(io)?)),
        ProxyKind::Command => {
            validate_host(host)?;
            if proxy.value.contains("%r") {
                validate_user(user)?;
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
            validate_host(host)?;
            let (ph, pp, _) = split_addr(&proxy.value)?;
            let s = TcpStream::connect((ph.as_str(), pp))
                .await
                .map_err(|e| format!("proxy: {e}"))?;
            connect_over(proxy, Box::new(s), host, port).await
        }
    }
}

/// Where a SOCKS5 or HTTP proxy listens, to reach it through another gateway.
pub fn proxy_addr(proxy: &Proxy) -> Result<(String, u16), String> {
    split_addr(&proxy.value).map(|(h, p, _)| (h, p))
}

/// Ask a SOCKS5 or HTTP CONNECT proxy, already reached over `s`, for a
/// stream to `host:port`.
pub async fn connect_over(
    proxy: &Proxy,
    mut s: Box<dyn Stream>,
    host: &str,
    port: u16,
) -> Result<Box<dyn Stream>, String> {
    let io = |e: std::io::Error| e.to_string();
    validate_host(host)?;
    let (_, _, cred) = split_addr(&proxy.value)?;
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
            if line.split_whitespace().nth(1) != Some("200") {
                let safe: String = crate::ssh::sanitize_server_text(line)
                    .replace(['\r', '\n'], " ")
                    .chars()
                    .take(256)
                    .collect();
                return Err(tr!("the HTTP proxy answered: {line}", line = safe));
            }
            Ok(s)
        }
        ProxyKind::None | ProxyKind::Command => {
            Err(tr!("only a SOCKS5 or HTTP proxy can go inside another gateway").into())
        }
    }
}

async fn socks5_connect(
    s: &mut Box<dyn Stream>,
    host: &str,
    port: u16,
    cred: Option<(String, String)>,
) -> Result<(), String> {
    let io = |e: std::io::Error| e.to_string();
    let methods: &[u8] = if cred.is_some() { &[0, 2] } else { &[0] };
    s.write_all(&[5, methods.len() as u8]).await.map_err(io)?;
    s.write_all(methods).await.map_err(io)?;
    let mut r = [0u8; 2];
    s.read_exact(&mut r).await.map_err(io)?;
    if r[0] != 5 {
        return Err(tr!("SOCKS5: unexpected version ({})", r[0]));
    }
    match (r[1], &cred) {
        (0, _) => {}
        (2, Some((u, p))) => {
            if u.len() > 255 || p.len() > 255 {
                return Err(tr!("SOCKS5: user or password too long (>255 bytes)").into());
            }
            let mut m = vec![1, u.len() as u8];
            m.extend(u.as_bytes());
            m.push(p.len() as u8);
            m.extend(p.as_bytes());
            s.write_all(&m).await.map_err(io)?;
            s.read_exact(&mut r).await.map_err(io)?;
            if r[1] != 0 {
                return Err(tr!("SOCKS5: wrong user or password").into());
            }
        }
        _ => return Err(tr!("SOCKS5: the proxy asks for an unsupported authentication method").into()),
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
                return Err(tr!("SOCKS5: host name too long (>255 bytes)").into());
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
        return Err(tr!("SOCKS5: invalid answer (version {})", hdr[0]));
    }
    if hdr[1] != 0 {
        return Err(tr!("SOCKS5: connection refused (code {})", hdr[1]));
    }
    let skip = match hdr[3] {
        1 => 4,
        4 => 16,
        3 => s.read_u8().await.map_err(io)? as usize,
        other => return Err(tr!("SOCKS5: unknown address type ({other})", other = other)),
    } + 2;
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest).await.map_err(io)?;
    Ok(())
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
            };
            roundtrip(connect(&p, "127.0.0.1", tport, "u").await.unwrap()).await;

            // ProxyCommand.
            let p = Proxy {
                kind: ProxyKind::Command,
                value: "nc %h %p".into(),
            };
            roundtrip(connect(&p, "127.0.0.1", tport, "u").await.unwrap()).await;
        });
    }
}
