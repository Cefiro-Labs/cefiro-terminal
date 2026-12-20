//! The local X server (XQuartz on macOS) for X11 forwarding.

use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq)]
pub enum Socket {
    Unix(PathBuf),
    Tcp(String, u16),
}

#[derive(Debug, Clone, PartialEq)]
pub struct Display {
    pub socket: Socket,
    pub screen: u32,
    /// The real MIT-MAGIC-COOKIE-1 from `xauth` (hex), if there is one.
    /// It never leaves this machine.
    pub cookie: Option<String>,
    /// Random cookie (hex) given to the remote side instead. Connections
    /// coming back must present it, and it is swapped for the real one here.
    pub fake_cookie: String,
}

pub const AUTH_PROTOCOL: &str = "MIT-MAGIC-COOKIE-1";

/// Fixed part of the X11 connection setup request.
pub const SETUP_HEADER: usize = 12;
/// Upper bound for the authorization part; real ones are a few dozen bytes.
const MAX_SETUP_BODY: usize = 4096;

fn pad4(n: usize) -> usize {
    (n + 3) & !3
}

fn setup_lengths(header: &[u8; SETUP_HEADER]) -> Option<(usize, usize)> {
    let read = |i: usize| -> Option<usize> {
        let b = [header[i], header[i + 1]];
        match header[0] {
            b'B' => Some(u16::from_be_bytes(b) as usize),
            b'l' => Some(u16::from_le_bytes(b) as usize),
            _ => None,
        }
    };
    Some((read(6)?, read(8)?))
}

/// Bytes that follow the setup header (authorization name and data, padded).
pub fn setup_body_len(header: &[u8; SETUP_HEADER]) -> Option<usize> {
    let (name, data) = setup_lengths(header)?;
    let total = pad4(name) + pad4(data);
    (total <= MAX_SETUP_BODY).then_some(total)
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

impl Display {
    /// Check that a forwarded client presented the fake cookie and return the
    /// setup request to pass to the local X server, carrying the real cookie.
    pub fn rewrite_setup(&self, header: &[u8; SETUP_HEADER], body: &[u8]) -> Result<Vec<u8>, String> {
        let (name_len, data_len) = setup_lengths(header).ok_or(tr!("malformed X11 request"))?;
        if body.len() != pad4(name_len) + pad4(data_len) {
            return Err(tr!("malformed X11 request").into());
        }
        let name = &body[..name_len];
        let data = &body[pad4(name_len)..pad4(name_len) + data_len];
        let fake = unhex(&self.fake_cookie).ok_or(tr!("invalid X11 cookie"))?;
        if name != AUTH_PROTOCOL.as_bytes() || data != fake.as_slice() {
            return Err(tr!("the remote X11 client didn't present the expected cookie").into());
        }
        // Without a real cookie, send empty auth rather than leaking the fake cookie.
        let (real_name, real_data) = match self.cookie.as_deref().and_then(unhex) {
            Some(r) => (&body[..pad4(name_len)], r),
            None => (&[][..], Vec::new()),
        };
        let n_len = if real_name.is_empty() { 0u16 } else { name_len as u16 };
        let d_len = u16::try_from(real_data.len()).map_err(|_| tr!("X11 cookie too long"))?;
        let mut out = header.to_vec();
        let (nb, db) = if header[0] == b'B' {
            (n_len.to_be_bytes(), d_len.to_be_bytes())
        } else {
            (n_len.to_le_bytes(), d_len.to_le_bytes())
        };
        out[6..8].copy_from_slice(&nb);
        out[8..10].copy_from_slice(&db);
        if !real_name.is_empty() {
            out.extend_from_slice(real_name);
            out.extend_from_slice(&real_data);
            out.resize(SETUP_HEADER + real_name.len() + pad4(real_data.len()), 0);
        }
        Ok(out)
    }
}

/// Parse a DISPLAY value: "/private/tmp/…/org.xquartz:0", ":0", "host:10.0".
pub fn parse_display(d: &str) -> Option<(Socket, u32)> {
    let (head, tail) = d.rsplit_once(':')?;
    let (num, screen) = match tail.split_once('.') {
        Some((n, s)) => (n.parse::<u16>().ok()?, s.parse().ok()?),
        None => (tail.parse::<u16>().ok()?, 0),
    };
    let socket = if d.starts_with('/') {
        // XQuartz launchd socket: strip any optional `.screen` suffix.
        Socket::Unix(PathBuf::from(format!("{head}:{num}")))
    } else if head.is_empty() || head == "unix" {
        Socket::Unix(PathBuf::from(format!("/tmp/.X11-unix/X{num}")))
    } else {
        let host = if let Some(inner) = head.strip_prefix('[') {
            inner.strip_suffix(']')?
        } else {
            head
        };
        Socket::Tcp(host.to_string(), 6000u16.checked_add(num)?)
    };
    Some((socket, screen))
}

fn random_cookie() -> Result<String, String> {
    let mut b = [0u8; 16];
    getrandom_fill(&mut b).map_err(|e| tr!("couldn't generate an X11 cookie: {e}", e = e))?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

fn getrandom_fill(b: &mut [u8]) -> std::io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(b)
}

/// The local display, with its cookie from `xauth` when available.
pub fn local_display() -> Result<Display, String> {
    let d = std::env::var("DISPLAY")
        .ok()
        .filter(|d| !d.is_empty())
        .ok_or(tr!("no DISPLAY: install XQuartz and open it to use X11"))?;
    if d.starts_with('-') {
        return Err(tr!("invalid DISPLAY: {d}", d = d));
    }
    let (socket, screen) = parse_display(&d).ok_or_else(|| tr!("invalid DISPLAY: {d}", d = d))?;
    let cookie = ["/opt/X11/bin/xauth", "xauth"].iter().find_map(|bin| {
        let mut child = std::process::Command::new(bin)
            .args(["list", &d])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .ok()?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        loop {
            match child.try_wait().ok()? {
                Some(status) => {
                    if !status.success() {
                        return None;
                    }
                    break;
                }
                None if std::time::Instant::now() >= deadline => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                None => std::thread::sleep(std::time::Duration::from_millis(25)),
            }
        }
        let mut stdout = child.stdout.take()?;
        let mut text = String::new();
        std::io::Read::read_to_string(&mut stdout, &mut text).ok()?;
        text.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            let (_, proto, hex) = (f.next()?, f.next()?, f.next()?);
            (proto == AUTH_PROTOCOL).then(|| hex.to_string())
        })
    });
    Ok(Display {
        socket,
        screen,
        cookie,
        fake_cookie: random_cookie()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn displays() {
        assert_eq!(
            parse_display("/private/tmp/com.apple.launchd.x/org.xquartz:0"),
            Some((Socket::Unix("/private/tmp/com.apple.launchd.x/org.xquartz:0".into()), 0))
        );
        assert_eq!(parse_display(":1"), Some((Socket::Unix("/tmp/.X11-unix/X1".into()), 0)));
        assert_eq!(
            parse_display("10.0.0.2:10.1"),
            Some((Socket::Tcp("10.0.0.2".into(), 6010), 1))
        );
        assert_eq!(parse_display("nada"), None);
        assert_eq!(parse_display("host:60000"), None);
        assert_eq!(random_cookie().unwrap().len(), 32);
    }

    #[test]
    fn cookie_is_swapped_in_the_setup_request() {
        let d = Display {
            socket: Socket::Unix("/tmp/x".into()),
            screen: 0,
            cookie: Some("00112233445566778899aabbccddeeff".into()),
            fake_cookie: "ffeeddccbbaa99887766554433221100".into(),
        };
        let fake = unhex(&d.fake_cookie).unwrap();
        for order in *b"lB" {
            let u16b = |n: u16| {
                if order == b'B' {
                    n.to_be_bytes()
                } else {
                    n.to_le_bytes()
                }
            };
            let mut header = [0u8; SETUP_HEADER];
            header[0] = order;
            header[2..4].copy_from_slice(&u16b(11));
            header[6..8].copy_from_slice(&u16b(18));
            header[8..10].copy_from_slice(&u16b(16));
            assert_eq!(setup_body_len(&header), Some(36));
            let mut body = AUTH_PROTOCOL.as_bytes().to_vec();
            body.resize(20, 0);
            body.extend_from_slice(&fake);
            let out = d.rewrite_setup(&header, &body).unwrap();
            assert_eq!(out.len(), SETUP_HEADER + 36);
            assert_eq!(&out[..SETUP_HEADER], &header);
            assert_eq!(&out[SETUP_HEADER + 20..], unhex(d.cookie.as_deref().unwrap()).unwrap());
            // Anything but the fake cookie is refused, including the real one.
            let mut wrong = body.clone();
            wrong[20..].copy_from_slice(&unhex(d.cookie.as_deref().unwrap()).unwrap());
            assert!(d.rewrite_setup(&header, &wrong).is_err());
        }
    }
}
