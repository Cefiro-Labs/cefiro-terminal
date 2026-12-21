//! Single sign-on (SAML) in the Mac's own browser for VPN gateways.
//!
//! The identity provider's login runs in the user's browser (passkeys,
//! YubiKeys and the browser's saved sessions work there), and its last step
//! is a redirect to a fixed port on `127.0.0.1` that the VPN server chooses:
//!
//! - FortiGate: `http://127.0.0.1:8020/?id=<session id>`. Cefiro Terminal takes the id
//!   and exchanges it with the FortiGate for an `SVPNCOOKIE`
//!   (`/remote/saml/auth_id?id=…`), which openfortivpn uses in the VM.
//! - Cisco AnyConnect "external browser":
//!   `http://localhost:29786/api/sso/<token>`. openconnect, running in the
//!   VM, waits for it on that port inside its gateway; Cefiro Terminal relays the
//!   browser's request there and the answer back.
//!
//! [`Waiter`] listens on the Mac for that one redirect: only on loopback, for
//! a limited time, and it answers anything that is not the expected request
//! with a 404 and keeps waiting. The session id or token is checked by the
//! VPN server itself when it is exchanged.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::time::{Duration, Instant};

/// Port of the FortiGate SAML redirect (`saml-redirect-port`, FortiClient's).
pub const FORTINET_PORT: u16 = 8020;
/// Port of Cisco's external-browser SAML redirect.
pub const ANYCONNECT_PORT: u16 = 29786;
/// How long the user has to finish logging in.
pub const LOGIN_TIMEOUT: Duration = Duration::from_secs(180);

const MAX_HEAD: usize = 16 * 1024;

/// Where the browser starts a FortiGate SAML login (`server` is `host` or
/// `host:port`, as for openfortivpn), optionally with a `realm`.
pub fn fortinet_login_url_with_realm(server: &str, realm: &str) -> Result<String, String> {
    let s = server.trim();
    if s.is_empty()
        || s.bytes()
            .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'?' | b'#' | b'@' | b'\\'))
    {
        return Err(msg!("invalid VPN server"));
    }
    let authority = if s.contains(':') && !s.starts_with('[') && s.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{s}]")
    } else {
        s.to_string()
    };
    let r = realm.trim();
    if !r.is_empty() {
        if !r
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(msg!("invalid FortiGate realm"));
        }
        Ok(format!("https://{authority}/remote/saml/start?redirect=1&realm={r}"))
    } else {
        Ok(format!("https://{authority}/remote/saml/start?redirect=1"))
    }
}

/// Where the browser starts a FortiGate SAML login (`server` is `host` or
/// `host:port`, as for openfortivpn).
pub fn fortinet_login_url(server: &str) -> String {
    fortinet_login_url_with_realm(server, "").unwrap_or_default()
}

/// The session id of a FortiGate redirect (`GET /?id=… HTTP/1.1`): letters,
/// digits and `-`, as openfortivpn accepts.
pub fn fortinet_session_id(request_line: &str) -> Option<String> {
    let rest = request_line.strip_prefix("GET /?id=")?;
    let id: String = rest.chars().take_while(|c| !matches!(c, ' ' | '&')).collect();
    (!id.is_empty() && id.len() < 1024 && id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')).then_some(id)
}

/// Whether a request is the final redirect of Cisco's external browser login.
pub fn is_anyconnect_redirect(request_line: &str) -> bool {
    request_line.starts_with("GET /api/sso/")
        && (request_line.ends_with(" HTTP/1.1") || request_line.ends_with(" HTTP/1.0"))
}

/// The `SVPNCOOKIE` a FortiGate sets in the headers of `response` (its
/// value, without the name), if any and not empty.
pub fn svpncookie(response: &str) -> Option<String> {
    let head = response.split("\r\n\r\n").next().unwrap_or(response);
    head.lines().find_map(|l| {
        let (name, value) = l.split_once(':')?;
        if !name.trim().eq_ignore_ascii_case("set-cookie") {
            return None;
        }
        let first = value.trim().split(';').next()?;
        let (k, v) = first.split_once('=')?;
        (k.trim() == "SVPNCOOKIE" && !v.trim().is_empty() && !v.contains(['\r', '\n'])).then(|| v.trim().to_string())
    })
}

/// The HTTP status code of a response.
pub fn status_code(response: &str) -> Option<u16> {
    response.split_whitespace().nth(1)?.parse().ok()
}

/// A browser redirect received by [`Waiter::wait`]: its request line and
/// all the bytes read (head and whatever followed), and the connection to
/// answer on.
#[derive(Debug)]
pub struct Redirect {
    pub stream: TcpStream,
    pub request_line: String,
    pub bytes: Vec<u8>,
}

/// Waits for the browser's final redirect on `127.0.0.1:port`.
pub struct Waiter {
    listener: TcpListener,
    port: u16,
    pages: [String; 2],
}

/// What the browser shows for a request that is not a valid sign-in one.
pub fn forbidden_page() -> String {
    msg!("This isn't a valid request for the Cefiro Terminal sign-in.")
}

/// What the browser shows for a request that is not the sign-in's answer.
pub fn not_found_page() -> String {
    msg!("This isn't the sign-in answer Cefiro Terminal is waiting for.")
}

impl Waiter {
    /// Listens on `127.0.0.1:port`. Bind before opening the browser, so
    /// the redirect cannot arrive first.
    pub fn bind(port: u16) -> Result<Waiter, String> {
        let listener = TcpListener::bind(("127.0.0.1", port)).map_err(|e| {
            if e.kind() == io::ErrorKind::AddrInUse {
                msg!("the Mac's port {port} is in use (is FortiClient or Cisco Secure Client open?): close it and try again")
            } else {
                msg!("can't listen on 127.0.0.1:{port}: {e}")
            }
        })?;
        listener.set_nonblocking(true).map_err(|e| e.to_string())?;
        Ok(Waiter {
            listener,
            port,
            pages: [forbidden_page(), not_found_page()],
        })
    }

    /// Replaces the texts of the pages the browser gets for requests that
    /// are not the redirect ([`forbidden_page`], [`not_found_page`]), say
    /// with their translation.
    pub fn with_pages(mut self, forbidden: String, not_found: String) -> Waiter {
        self.pages = [forbidden, not_found];
        self
    }

    pub fn port(&self) -> u16 {
        self.port
    }

    /// The first request whose line `wanted` accepts, within `timeout`.
    /// Other requests (a favicon, a stray tab) get a 404. `cancelled` is
    /// polled frequently, and idle browser preconnect sockets never stall the loop.
    pub fn wait(
        &self,
        timeout: Duration,
        wanted: &dyn Fn(&str) -> bool,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Redirect, String> {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::mpsc;

        const MAX_READERS: usize = 16;
        let start = Instant::now();
        let active = Arc::new(AtomicUsize::new(0));
        let (tx, rx) = mpsc::channel::<(TcpStream, Vec<u8>, String)>();
        let port = self.port;
        let bound_port = self.listener.local_addr().map_or(port, |a| a.port());
        loop {
            if cancelled() {
                return Err(msg!("sign-in cancelled"));
            }
            if start.elapsed() > timeout {
                let minutes = timeout.as_secs() / 60;
                return Err(msg!("the sign-in in the browser didn't finish in {minutes} minutes"));
            }
            while let Ok((mut stream, bytes, request_line)) = rx.try_recv() {
                if !is_valid_saml_request(&bytes, bound_port) {
                    let _ = reply(&mut stream, "403 Forbidden", &self.pages[0]);
                    continue;
                }
                if wanted(&request_line) {
                    return Ok(Redirect {
                        stream,
                        request_line,
                        bytes,
                    });
                }
                let _ = reply(&mut stream, "404 Not Found", &self.pages[1]);
            }
            match self.listener.accept() {
                Ok((mut s, peer)) if peer.ip().is_loopback() => {
                    if active.load(Ordering::Relaxed) >= MAX_READERS {
                        continue;
                    }
                    active.fetch_add(1, Ordering::Relaxed);
                    let active = active.clone();
                    let tx = tx.clone();
                    std::thread::spawn(move || {
                        if let Ok(bytes) = read_head(&mut s) {
                            let request_line = String::from_utf8_lossy(&bytes)
                                .lines()
                                .next()
                                .unwrap_or_default()
                                .to_string();
                            let _ = tx.send((s, bytes, request_line));
                        }
                        active.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                }
                Err(e) => return Err(format!("127.0.0.1:{}: {e}", self.port)),
            }
        }
    }
}

fn is_valid_saml_request(bytes: &[u8], port: u16) -> bool {
    let head = String::from_utf8_lossy(bytes);
    let mut host_ok = false;
    let mut host_count = 0usize;
    let mut sec_fetch_ok = true;
    for line in head.lines().skip(1) {
        if line.is_empty() {
            break;
        }
        let Some((k, v)) = line.split_once(':') else { continue };
        let name = k.trim();
        let val = v.trim();
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            let low = val.to_ascii_lowercase();
            host_ok = low == "127.0.0.1"
                || low == format!("127.0.0.1:{port}")
                || low == "localhost"
                || low == format!("localhost:{port}")
                || low == "[::1]"
                || low == format!("[::1]:{port}");
        } else if name.eq_ignore_ascii_case("sec-fetch-mode") {
            sec_fetch_ok = val.eq_ignore_ascii_case("navigate");
        }
    }
    host_count == 1 && host_ok && sec_fetch_ok
}

/// Reads a request head (up to the blank line) from a fresh connection within
/// a fixed total deadline so idle preconnects cannot stall the listener.
fn read_head(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    stream.set_nonblocking(false)?;
    let deadline = Instant::now() + Duration::from_secs(3);
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 2048];
    while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        let rem = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "request head timed out"))?;
        stream.set_read_timeout(Some(rem.max(Duration::from_millis(50))))?;
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if buf.len() > MAX_HEAD {
            return Err(io::Error::other("cabecera demasiado larga"));
        }
    }
    Ok(buf)
}

/// Answers the browser with a short page and closes the connection.
pub fn reply(stream: &mut TcpStream, status: &str, message: &str) -> io::Result<()> {
    let body = format!(
        "<!doctype html><meta charset=\"utf-8\"><title>Cefiro Terminal</title>\
         <body style=\"font:15px -apple-system,sans-serif;margin:3em\"><p>{}</p></body>",
        html_escape(message)
    );
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\
         Cache-Control: no-store\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    stream.flush()?;
    let _ = stream.shutdown(Shutdown::Write);
    Ok(())
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

/// Sends the browser's request to `upstream` (the VPN client's listener,
/// reached inside its gateway) and its answer back to the browser.
pub fn relay(mut redirect: Redirect, mut upstream: impl Read + Write) -> io::Result<()> {
    upstream.write_all(&redirect.bytes)?;
    upstream.flush()?;
    let mut buf = [0u8; 8192];
    let start = Instant::now();
    loop {
        let n = match upstream.read(&mut buf) {
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if n == 0 || start.elapsed() > Duration::from_secs(30) {
            break;
        }
        redirect.stream.write_all(&buf[..n])?;
    }
    redirect.stream.flush()?;
    let _ = redirect.stream.shutdown(Shutdown::Both);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fortinet_redirect_and_cookie() {
        assert_eq!(
            fortinet_login_url(" fw.example.com:10443 "),
            "https://fw.example.com:10443/remote/saml/start?redirect=1"
        );
        assert_eq!(
            fortinet_session_id("GET /?id=AbC-123 HTTP/1.1").as_deref(),
            Some("AbC-123")
        );
        assert_eq!(fortinet_session_id("GET /?id=AbC&x=1 HTTP/1.1").as_deref(), Some("AbC"));
        assert!(fortinet_session_id("GET /?id= HTTP/1.1").is_none());
        assert!(fortinet_session_id("GET /?id=a%0d HTTP/1.1").is_none());
        assert!(fortinet_session_id("GET /favicon.ico HTTP/1.1").is_none());
        assert!(fortinet_session_id("POST /?id=abc HTTP/1.1").is_none());

        let resp =
            "HTTP/1.1 200 OK\r\nSet-Cookie: other=1\r\nset-cookie: SVPNCOOKIE=Zm9v%3D; path=/; secure\r\n\r\nbody";
        assert_eq!(svpncookie(resp).as_deref(), Some("Zm9v%3D"));
        assert_eq!(status_code(resp), Some(200));
        assert!(svpncookie("HTTP/1.1 200 OK\r\nSet-Cookie: SVPNCOOKIE=; path=/\r\n\r\n").is_none());
        assert!(svpncookie("HTTP/1.1 302 Found\r\n\r\nSet-Cookie: SVPNCOOKIE=x").is_none());
    }

    #[test]
    fn anyconnect_redirect() {
        assert!(is_anyconnect_redirect("GET /api/sso/ZXhhbXBsZQ?return=x HTTP/1.1"));
        assert!(!is_anyconnect_redirect("GET /favicon.ico HTTP/1.1"));
        assert!(!is_anyconnect_redirect("POST /api/sso/x HTTP/1.1"));
    }

    /// The waiter ignores other requests, hands over the redirect, and the
    /// relay carries it to the VPN client's listener and its answer back.
    #[test]
    fn waits_for_the_redirect_and_relays_it() {
        let w = Waiter::bind(0).unwrap();
        let port = w.listener.local_addr().unwrap().port();
        // The VPN client's listener, as openconnect's in the gateway.
        let client = TcpListener::bind("127.0.0.1:0").unwrap();
        let client_port = client.local_addr().unwrap().port();
        let seen = std::thread::spawn(move || {
            let (mut s, _) = client.accept().unwrap();
            let head = read_head(&mut s).unwrap();
            s.write_all(b"HTTP/1.1 302 Found\r\nLocation: https://vpn/ok\r\n\r\n")
                .unwrap();
            String::from_utf8(head).unwrap()
        });
        let browser = std::thread::spawn(move || {
            let get = |path: &str| {
                let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                write!(s, "GET {path} HTTP/1.1\r\nHost: localhost\r\n\r\n").unwrap();
                let mut out = String::new();
                s.read_to_string(&mut out).unwrap();
                out
            };
            (get("/favicon.ico"), get("/api/sso/dG9rZW4"))
        });
        let r = w
            .wait(Duration::from_secs(10), &is_anyconnect_redirect, &|| false)
            .unwrap();
        assert_eq!(r.request_line, "GET /api/sso/dG9rZW4 HTTP/1.1");
        relay(r, TcpStream::connect(("127.0.0.1", client_port)).unwrap()).unwrap();
        let (favicon, sso) = browser.join().unwrap();
        assert!(favicon.starts_with("HTTP/1.1 404"));
        assert!(sso.starts_with("HTTP/1.1 302 Found"), "{sso}");
        assert!(seen.join().unwrap().starts_with("GET /api/sso/dG9rZW4 HTTP/1.1\r\n"));
    }

    #[test]
    fn wait_gives_up() {
        let w = Waiter::bind(0).unwrap();
        assert!(w.wait(Duration::from_millis(300), &|_| true, &|| false).is_err());
        assert!(
            w.wait(Duration::from_secs(5), &|_| true, &|| true)
                .unwrap_err()
                .contains("cancelled")
        );
    }

    #[test]
    fn rejects_bad_host_and_sec_fetch_and_handles_preconnect() {
        let w = Waiter::bind(0).unwrap();
        let port = w.listener.local_addr().unwrap().port();
        // Idle preconnect socket held open for the duration of the test.
        let _idle = TcpStream::connect(("127.0.0.1", port)).unwrap();
        let browser = std::thread::spawn(move || {
            let send = |raw: &str| {
                let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
                s.write_all(raw.as_bytes()).unwrap();
                let mut out = String::new();
                s.read_to_string(&mut out).unwrap();
                out
            };
            let rebind = send("GET /api/sso/evil HTTP/1.1\r\nHost: evil.example\r\n\r\n");
            let csrf = send(&format!(
                "GET /api/sso/csrf HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Mode: no-cors\r\n\r\n"
            ));
            let mut good = TcpStream::connect(("127.0.0.1", port)).unwrap();
            write!(
                good,
                "GET /api/sso/good HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nSec-Fetch-Mode: navigate\r\n\r\n"
            )
            .unwrap();
            (rebind, csrf)
        });
        let r = w
            .wait(Duration::from_secs(2), &is_anyconnect_redirect, &|| false)
            .unwrap();
        assert_eq!(r.request_line, "GET /api/sso/good HTTP/1.1");
        let (rebind, csrf) = browser.join().unwrap();
        assert!(rebind.starts_with("HTTP/1.1 403"), "{rebind}");
        assert!(csrf.starts_with("HTTP/1.1 403"), "{csrf}");
        assert_eq!(
            fortinet_login_url_with_realm("2001:db8::1", "corp").unwrap(),
            "https://[2001:db8::1]/remote/saml/start?redirect=1&realm=corp"
        );
        assert!(fortinet_login_url_with_realm("vpn.example/evil", "").is_err());
    }
}
