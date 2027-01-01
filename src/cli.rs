//! Opening connections from outside the app: the command line
//! (`cefiro-terminal --profile <name|id>`, `cefiro-terminal user@host[:port]`
//! or a link) and `ssh://`, `vnc://` and `rdp://` links that macOS hands
//! over (registered in `scripts/bundle.sh`). Everything is parsed strictly
//! ([`parse_args`], [`parse_link`]): links can't carry passwords, paths,
//! queries or settings that run a program, and IPv6 addresses go in
//! brackets. Nothing connects without the confirmation the workspace shows
//! (`Workspace::confirm_request`). A second launch with a request hands it
//! to the app already running over a private Unix socket ([`forward`],
//! [`listen`]) and exits.

use std::ffi::OsString;
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::profiles::{Launch, Profile, Store};
use crate::ssh_config::SshConfig;

/// Longest link or argument accepted.
const MAX_LEN: usize = 2048;
/// Longest request line read from the socket.
const MAX_WIRE: u64 = 16 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Scheme {
    Ssh,
    Vnc,
    Rdp,
}

impl Scheme {
    fn default_port(self) -> u16 {
        match self {
            Scheme::Ssh => 22,
            Scheme::Vnc => 5900,
            Scheme::Rdp => 3389,
        }
    }
}

/// A destination given on the command line or in a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub scheme: Scheme,
    pub user: Option<String>,
    /// RDP only (`DOMAIN\user`).
    pub domain: Option<String>,
    /// A name or an address; IPv6 without brackets (a zone after `%`).
    pub host: String,
    pub port: Option<u16>,
}

impl Target {
    fn host_part(&self) -> String {
        if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        }
    }

    /// `[user@]host[:port]` as `ssh` reads it (also what [`parse_ssh_spec`] takes).
    pub fn spec(&self) -> String {
        let mut s = String::new();
        if let Some(d) = &self.domain {
            s.push_str(d);
            s.push('\\');
        }
        if let Some(u) = &self.user {
            s.push_str(u);
            s.push('@');
        }
        s.push_str(&self.host_part());
        if let Some(p) = self.port {
            s.push_str(&format!(":{p}"));
        }
        s
    }
}

/// What to open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Request {
    /// A saved connection, by id or name.
    Profile(String),
    Target(Target),
}

/// Where a request came from, which the confirmation says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    CommandLine,
    Link,
}

/// What reaches the app: a request to confirm, or a link it can't use.
pub enum Incoming {
    Request(Request, Source),
    Invalid(String),
}

impl Incoming {
    /// Carry only the diagnostic on failure. Even a rejected link can contain credentials.
    pub fn from_link(url: &str) -> Self {
        match parse_link(url) {
            Ok(t) => Self::Request(Request::Target(t), Source::Link),
            Err(error) => Self::Invalid(error),
        }
    }
}

/// What the command line asks for.
#[derive(Debug, PartialEq, Eq)]
pub enum Args {
    /// Just start.
    None,
    Help,
    /// The request, and the argument it came from (sent as is to a running app).
    Request(Request, Wire),
}

/// A request as the socket carries it: re-parsed by the app that gets it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Wire {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

pub fn usage() -> String {
    tr!(
        "Usage: cefiro-terminal [--profile <name or id> | <destination>]\n\nDestinations: user@host[:port], [IPv6]:port, ssh://user@host[:port], vnc://host[:port] or rdp://host[:port].\nCefiro Terminal asks before connecting. With the app already open, the request goes to it."
    )
    .into()
}

fn has_control(s: &str) -> bool {
    s.chars().any(char::is_control)
}

/// `s` whole, with a mark in place of what would not show as it is: control
/// characters, invisible ones and those that turn the text around.
pub fn printable(s: &str) -> String {
    let hidden = |c: char| {
        c.is_control()
            || matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{e0000}'..='\u{e007f}')
    };
    s.chars().map(|c| if hidden(c) { '�' } else { c }).collect()
}

/// `s` shortened and without control characters, to quote it in a message.
pub fn quote(s: &str) -> String {
    let clean = printable(s);
    if clean.chars().count() > 120 {
        format!("{}…", clean.chars().take(120).collect::<String>())
    } else {
        clean
    }
}

/// Read the arguments after the program's name. macOS's own launch
/// arguments (`-psn_…`, `-NSSomething value`) are skipped.
pub fn parse_args<I: IntoIterator<Item = OsString>>(args: I) -> Result<Args, String> {
    let mut it = args.into_iter();
    let mut profile: Option<String> = None;
    let mut target: Option<String> = None;
    let mut only_positional = false;
    let next_str = |a: OsString| {
        a.into_string()
            .map_err(|_| tr!("Arguments must be valid UTF-8.").to_string())
    };
    while let Some(arg) = it.next() {
        let arg = next_str(arg)?;
        if !only_positional && arg.starts_with('-') {
            if arg == "--" {
                only_positional = true;
            } else if arg == "--help" || arg == "-h" {
                return Ok(Args::Help);
            } else if arg == "--profile" || arg.starts_with("--profile=") {
                let value = match arg.strip_prefix("--profile=") {
                    Some(v) => v.to_string(),
                    None => it
                        .next()
                        .map(next_str)
                        .transpose()?
                        .ok_or_else(|| tr!("--profile needs the name or id of a saved connection.").to_string())?,
                };
                let value = value.trim().to_string();
                if value.is_empty() || value.starts_with('-') {
                    return Err(tr!("--profile needs the name or id of a saved connection.").into());
                }
                if profile.replace(value).is_some() {
                    return Err(tr!("Give --profile only once.").into());
                }
            } else if arg.starts_with("-psn_") {
                // Process serial number some macOS versions add.
            } else if arg.starts_with("-NS") || arg.starts_with("-Apple") {
                // A user default for this launch (`-NSDocumentRevisionsDebugMode YES`).
                it.next();
            } else {
                return Err(tr!("Unknown option “{}”.", quote(&arg)));
            }
        } else if target.replace(arg).is_some() {
            return Err(tr!("Give only one destination.").into());
        }
    }
    match (profile, target) {
        (Some(_), Some(_)) => Err(tr!("Use either --profile or a destination, not both.").into()),
        (Some(p), None) => {
            if has_control(&p) || p.len() > MAX_LEN {
                return Err(tr!("That connection name is not valid.").into());
            }
            Ok(Args::Request(
                Request::Profile(p.clone()),
                Wire {
                    profile: Some(p),
                    target: None,
                },
            ))
        }
        (None, Some(t)) => {
            let parsed = parse_target_arg(&t)?;
            Ok(Args::Request(
                Request::Target(parsed),
                Wire {
                    profile: None,
                    target: Some(t),
                },
            ))
        }
        (None, None) => Ok(Args::None),
    }
}

/// A destination on the command line: a link, or `[user@]host[:port]` for SSH.
pub fn parse_target_arg(s: &str) -> Result<Target, String> {
    if s.contains("://") {
        parse_link(s)
    } else {
        parse_ssh_spec(s)
    }
}

impl Wire {
    /// The request it carries, checked again as if typed here.
    pub fn request(&self) -> Result<Request, String> {
        match (&self.profile, &self.target) {
            (Some(p), None) if !p.trim().is_empty() && !has_control(p) && p.len() <= MAX_LEN => {
                Ok(Request::Profile(p.trim().to_string()))
            }
            (None, Some(t)) => parse_target_arg(t).map(Request::Target),
            _ => Err(tr!("The request is not valid.").into()),
        }
    }
}

fn hex(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// `%XX` escapes decoded; a broken escape or invalid UTF-8 is an error.
fn percent_decode(s: &str) -> Result<String, String> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let (Some(h), Some(l)) = (
                bytes.get(i + 1).copied().and_then(hex),
                bytes.get(i + 2).copied().and_then(hex),
            ) else {
                return Err(tr!("The link has a broken “%” escape.").into());
            };
            out.push(h * 16 + l);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).map_err(|_| tr!("The link is not valid UTF-8.").into())
}

fn password_error() -> String {
    tr!("Links and destinations can't carry a password. Remove it: Cefiro Terminal asks for it when connecting.").into()
}

fn command_error() -> String {
    tr!("Links that run a command or a program are not accepted.").into()
}

/// A host name or address (IPv6 already without brackets).
fn check_host(host: &str) -> Result<(), String> {
    if host.is_empty() {
        return Err(tr!("The destination has no host.").into());
    }
    if host.contains(':') {
        let (addr, zone) = match host.split_once('%') {
            Some((a, z)) => (a, Some(z)),
            None => (host, None),
        };
        let zone_ok = zone.is_none_or(|z| {
            !z.is_empty() && z.len() <= 32 && z.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '.')
        });
        if addr.parse::<std::net::Ipv6Addr>().is_err() || !zone_ok {
            return Err(tr!("The IPv6 address is invalid.").to_string());
        }
        return Ok(());
    }
    let ok = host.len() <= 253
        && !host.starts_with(['-', '.'])
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if !ok {
        return Err(tr!("The host name is invalid.").to_string());
    }
    Ok(())
}

fn check_user(user: &str, scheme: Scheme) -> Result<(), String> {
    if user.is_empty() {
        return Err(tr!("The user name is empty.").into());
    }
    if user.contains(':') {
        return Err(password_error());
    }
    // Windows accounts may have spaces; Unix ones never do.
    let space_ok = scheme == Scheme::Rdp;
    let bad = user.chars().count() > 128
        || user.starts_with('-')
        // Control characters, and those that hide or reorder the rest.
        || printable(user) != user
        || user
            .chars()
            .any(|c| matches!(c, '@' | ';' | '/' | '\\') || (c.is_whitespace() && !space_ok));
    if bad {
        return Err(tr!("The user name is invalid.").to_string());
    }
    Ok(())
}

fn parse_port(p: &str) -> Result<u16, String> {
    match p.parse::<u16>() {
        Ok(n) if n > 0 && p.chars().all(|c| c.is_ascii_digit()) => Ok(n),
        _ => Err(tr!("The port must be a number from 1 to 65535.").to_string()),
    }
}

/// `host`, `host:port`, `[v6]` or `[v6]:port`. `bare_v6`: an IPv6 address
/// without brackets (and so without a port) is taken as it is.
fn parse_host_port(s: &str, bare_v6: bool) -> Result<(String, Option<u16>), String> {
    if let Some(inner) = s.strip_prefix('[') {
        let Some((addr, tail)) = inner.split_once(']') else {
            return Err(tr!("An IPv6 address opened with “[” must close with “]”.").into());
        };
        // In a URL the zone's `%` is written `%25`.
        let addr = addr.replacen("%25", "%", 1);
        if !addr.contains(':') {
            return Err(tr!("The IPv6 address is invalid.").to_string());
        }
        check_host(&addr)?;
        let port = match tail {
            "" => None,
            t => Some(parse_port(
                t.strip_prefix(':')
                    .ok_or_else(|| tr!("Unexpected text after the address.").to_string())?,
            )?),
        };
        return Ok((addr, port));
    }
    if s.matches(':').count() > 1 {
        if bare_v6 {
            check_host(s)?;
            return Ok((s.to_string(), None));
        }
        return Err(tr!("Write IPv6 addresses in brackets, like ssh://[2001:db8::1]:22.").into());
    }
    let (host, port) = match s.split_once(':') {
        Some((h, p)) => (h, Some(parse_port(p)?)),
        None => (s, None),
    };
    check_host(host)?;
    Ok((host.to_string(), port))
}

/// `[user@]host[:port]` for SSH, as `ssh` and quick connect take it.
pub fn parse_ssh_spec(spec: &str) -> Result<Target, String> {
    if spec.len() > MAX_LEN || has_control(spec) || spec.chars().any(char::is_whitespace) {
        return Err(tr!("“{}” is not a valid destination.", quote(spec)));
    }
    if spec.starts_with('-') {
        return Err(tr!("Unknown option “{}”.", quote(spec)));
    }
    let (user, rest) = match spec.rsplit_once('@') {
        Some((u, r)) => (Some(u), r),
        None => (None, spec),
    };
    if let Some(u) = user {
        check_user(u, Scheme::Ssh)?;
    }
    let (host, port) = parse_host_port(rest, true)?;
    Ok(Target {
        scheme: Scheme::Ssh,
        user: user.map(str::to_string),
        domain: None,
        host,
        port,
    })
}

/// An `ssh://`, `vnc://` or `rdp://` link. RDP also takes Microsoft's form
/// (`rdp://full%20address=s:host:3389&username=s:user`), with only the
/// address, user and domain settings.
pub fn parse_link(url: &str) -> Result<Target, String> {
    if url.len() > MAX_LEN {
        return Err(tr!("The link is too long.").into());
    }
    if has_control(url) || url.chars().any(char::is_whitespace) {
        return Err(tr!("The link contains spaces or control characters.").into());
    }
    let Some((scheme, rest)) = url.split_once("://") else {
        return Err(tr!("The link is invalid.").to_string());
    };
    let scheme = match scheme.to_ascii_lowercase().as_str() {
        "ssh" => Scheme::Ssh,
        "vnc" => Scheme::Vnc,
        "rdp" => Scheme::Rdp,
        _ => return Err(tr!("Only ssh://, vnc:// and rdp:// links are supported.").into()),
    };
    if scheme == Scheme::Rdp && rest.contains('=') {
        return parse_ms_rdp(rest);
    }
    if let Some(i) = rest.find(['?', '#']) {
        let extra = &rest[i..];
        if scheme == Scheme::Ssh || extra.to_ascii_lowercase().contains("command") {
            return Err(command_error());
        }
        return Err(tr!("The link contains unsupported settings.").to_string());
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" {
        return Err(command_error());
    }
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((u, h)) => (Some(u), h),
        None => (None, authority),
    };
    let mut user = None;
    let mut domain = None;
    if let Some(info) = userinfo {
        // `user:password@` or ssh's `user;fingerprint=…@`, before decoding.
        if info.contains(':') {
            return Err(password_error());
        }
        if info.contains(';') {
            return Err(tr!("Links with connection parameters (“;”) are not supported.").into());
        }
        let decoded = percent_decode(info)?;
        let (d, u) = match decoded.split_once('\\') {
            Some((d, u)) if scheme == Scheme::Rdp => (Some(d.to_string()), u.to_string()),
            _ => (None, decoded),
        };
        if let Some(d) = &d {
            check_domain(d)?;
        }
        check_user(&u, scheme)?;
        user = Some(u);
        domain = d;
    }
    let (host, port) = parse_host_port(&percent_decode(hostport)?, false)?;
    Ok(Target {
        scheme,
        user,
        domain,
        host,
        port,
    })
}

fn check_domain(d: &str) -> Result<(), String> {
    let ok = !d.is_empty()
        && d.len() <= 255
        && d.chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'));
    if ok {
        Ok(())
    } else {
        Err(tr!("The domain is invalid.").to_string())
    }
}

/// Microsoft's `rdp://` form: `key=type:value` pairs joined with `&`.
fn parse_ms_rdp(rest: &str) -> Result<Target, String> {
    let rest = rest.trim_end_matches('/');
    let mut address = None;
    let mut user = None;
    let mut domain = None;
    for pair in rest.split('&').filter(|p| !p.is_empty()) {
        let pair = percent_decode(pair)?;
        let (key, value) = pair
            .split_once('=')
            .ok_or_else(|| tr!("An RDP setting is invalid.").to_string())?;
        let key = key.trim().to_ascii_lowercase();
        let value = value
            .strip_prefix("s:")
            .or_else(|| value.strip_prefix("S:"))
            .unwrap_or(value)
            .to_string();
        match key.as_str() {
            "full address" => address = Some(value),
            "username" => user = Some(value),
            "domain" => domain = Some(value),
            k if k.contains("password") => return Err(password_error()),
            k if k.starts_with("alternate shell")
                || k.starts_with("shell working directory")
                || k.starts_with("remoteapplication") =>
            {
                return Err(command_error());
            }
            _ => return Err(tr!("The link contains an unsupported RDP setting.").to_string()),
        }
    }
    let address = address.ok_or_else(|| tr!("The RDP link has no “full address”.").to_string())?;
    let (host, port) = parse_host_port(&address, false)?;
    let (domain, user) = match user {
        Some(u) => match u.split_once('\\') {
            Some((d, u)) => (Some(d.to_string()), Some(u.to_string())),
            None => (domain, Some(u)),
        },
        None => (domain, None),
    };
    if let Some(d) = &domain {
        check_domain(d)?;
    }
    if let Some(u) = &user {
        // A UPN (`user@domain`) is a valid Windows account name here.
        match u.split_once('@') {
            Some((name, upn)) => {
                check_user(name, Scheme::Rdp)?;
                check_domain(upn)?;
            }
            None => check_user(u, Scheme::Rdp)?,
        }
    }
    Ok(Target {
        scheme: Scheme::Rdp,
        user,
        domain,
        host,
        port,
    })
}

// ---- what to open -----------------------------------------------------------------

/// A request resolved against the saved connections and `~/.ssh/config`.
/// Boxed: both are large and live only while the confirmation is open.
pub enum Resolved {
    Profile(Box<Profile>),
    Launch { launch: Box<Launch>, title: String },
}

/// The saved connection `key` names: its id, else its exact name, else its
/// name ignoring case and accents, as long as only one has it.
pub fn find_profile<'a>(store: &'a Store, key: &str) -> Result<&'a Profile, String> {
    if let Some(p) = store.profiles.iter().find(|p| p.id == key) {
        return Ok(p);
    }
    let exact: Vec<&Profile> = store.profiles.iter().filter(|p| p.name == key).collect();
    let pick = |v: Vec<&'a Profile>| match v.len() {
        1 => Some(Ok(v[0])),
        0 => None,
        n => Some(Err(tr!(
            "{n} saved connections are called “{name}”. Use the id of the one to open.",
            n = n,
            name = quote(key)
        ))),
    };
    if let Some(r) = pick(exact) {
        return r;
    }
    let folded = crate::palette::fold(key.trim());
    let loose: Vec<&Profile> = store
        .profiles
        .iter()
        .filter(|p| crate::palette::fold(p.name.trim()) == folded)
        .collect();
    pick(loose).unwrap_or_else(|| Err(tr!("There is no saved connection called “{}”.", quote(key))))
}

/// What `target` opens: SSH with `~/.ssh/config` applied as for `ssh`; VNC
/// and RDP with default options, except that the Mac's clipboard is never
/// sent to a server reached from a link or the command line.
pub fn target_launch(target: &Target, ssh: &SshConfig) -> Launch {
    use crate::rdp_client::ClipboardMode;
    match target.scheme {
        Scheme::Ssh => Launch::Ssh(crate::ssh::SshTarget::resolve(&target.spec(), ssh)),
        Scheme::Vnc => Launch::Vnc(crate::vnc_client::VncTarget {
            tunnel_route: None,
            host: target.host.clone(),
            port: target.port.unwrap_or(Scheme::Vnc.default_port()),
            user: target.user.clone().unwrap_or_default(),
            keychain_id: None,
            name: None,
            options: crate::vnc_client::VncOptions {
                clipboard: ClipboardMode::ToLocal,
                ..Default::default()
            },
            gateway: None,
        }),
        Scheme::Rdp => Launch::Rdp(crate::rdp_client::RdpTarget {
            host: target.host.clone(),
            port: target.port.unwrap_or(Scheme::Rdp.default_port()),
            user: target.user.clone().unwrap_or_default(),
            domain: target.domain.clone().unwrap_or_default(),
            keychain_id: None,
            name: None,
            options: crate::rdp_client::RdpOptions {
                clipboard: ClipboardMode::ToLocal,
                ..Default::default()
            },
            gateway: None,
        }),
    }
}

pub fn resolve(req: &Request, store: &Store, ssh: &SshConfig) -> Result<Resolved, String> {
    match req {
        Request::Profile(key) => find_profile(store, key).map(|p| Resolved::Profile(Box::new(p.clone()))),
        Request::Target(t) => {
            let launch = target_launch(t, ssh);
            let title = match &launch {
                Launch::Ssh(s) => s.label(),
                other => other.address(),
            };
            Ok(Resolved::Launch {
                launch: Box::new(launch),
                title,
            })
        }
    }
}

// ---- one app at a time ----------------------------------------------------------------

/// The per-user temporary folder macOS keeps private, whatever `$TMPDIR`
/// says (a shell and an app opened from the Finder may differ).
fn user_temp_dir() -> PathBuf {
    let mut buf = vec![0u8; 1024];
    let n = unsafe { libc::confstr(libc::_CS_DARWIN_USER_TEMP_DIR, buf.as_mut_ptr().cast(), buf.len()) };
    if n > 1 && n <= buf.len() {
        buf.truncate(n - 1);
        if let Ok(s) = String::from_utf8(buf) {
            return PathBuf::from(s);
        }
    }
    std::env::temp_dir()
}

/// The socket a running app listens on: in the per-user temporary folder,
/// named after the user.
pub fn socket_path() -> PathBuf {
    user_temp_dir().join(format!("cefiro-terminal-{}.sock", unsafe { libc::getuid() }))
}

/// How handing a request to a running app went.
#[derive(Debug, PartialEq, Eq)]
pub enum Forwarded {
    /// The app took it and asks there.
    Sent,
    /// The app answered why it can't (no such connection…).
    Refused(String),
    /// No app is listening.
    NotRunning,
}

/// Hand `wire` to the app listening on `path`.
pub fn forward_to(path: &Path, wire: &Wire) -> Forwarded {
    let Ok(mut stream) = UnixStream::connect(path) else {
        return Forwarded::NotRunning;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let Ok(mut line) = serde_json::to_string(wire) else {
        return Forwarded::Refused(tr!("The request is not valid.").into());
    };
    line.push('\n');
    if stream.write_all(line.as_bytes()).is_err() {
        return Forwarded::NotRunning;
    }
    let mut reply = String::new();
    if BufReader::new(stream.take(MAX_WIRE)).read_line(&mut reply).is_err() || reply.is_empty() {
        return Forwarded::Refused(tr!("The running Cefiro Terminal did not answer.").into());
    }
    match reply.trim_end().strip_prefix("error ") {
        Some(e) => Forwarded::Refused(e.to_string()),
        None if reply.trim_end() == "ok" => Forwarded::Sent,
        None => Forwarded::Refused(tr!("The running Cefiro Terminal did not answer.").into()),
    }
}

pub fn forward(wire: &Wire) -> Forwarded {
    forward_to(&socket_path(), wire)
}

/// Whether the peer of `stream` runs as this user.
fn same_user(stream: &UnixStream) -> bool {
    use std::os::fd::AsRawFd;
    let (mut uid, mut gid) = (0, 0);
    let rc = unsafe { libc::getpeereid(stream.as_raw_fd(), &mut uid, &mut gid) };
    rc == 0 && uid == unsafe { libc::getuid() }
}

/// Read one request from `stream`, check it like a command line typed here
/// (`check`: e.g. that the connection exists) and pass it on with `send`.
fn serve(
    stream: UnixStream,
    check: &dyn Fn(&Request) -> Result<(), String>,
    send: &dyn Fn(Request) -> bool,
) -> std::io::Result<()> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
    let mut writer = stream.try_clone()?;
    let answer = |w: &mut UnixStream, msg: String| w.write_all(format!("{msg}\n").as_bytes());
    if !same_user(&stream) {
        return answer(&mut writer, format!("error {}", tr!("The request is not valid.")));
    }
    let mut line = String::new();
    BufReader::new(stream.take(MAX_WIRE)).read_line(&mut line)?;
    let req = serde_json::from_str::<Wire>(line.trim())
        .map_err(|_| tr!("The request is not valid.").to_string())
        .and_then(|w| w.request())
        .and_then(|r| check(&r).map(|()| r));
    match req {
        Ok(r) => {
            if send(r) {
                answer(&mut writer, "ok".into())
            } else {
                answer(
                    &mut writer,
                    format!("error {}", tr!("The running Cefiro Terminal did not answer.")),
                )
            }
        }
        Err(e) => answer(&mut writer, format!("error {}", e.replace('\n', " "))),
    }
}

/// Listen on `path` for later launches, unless another app already does.
/// Requests that pass `check` go to `tx`. False if it could not listen.
pub fn listen_at(
    path: &Path,
    check: impl Fn(&Request) -> Result<(), String> + Send + 'static,
    tx: flume::Sender<Incoming>,
) -> bool {
    if UnixStream::connect(path).is_ok() {
        return false;
    }
    // Left by an app that quit without cleaning up.
    let _ = std::fs::remove_file(path);
    let Ok(listener) = UnixListener::bind(path) else {
        return false;
    };
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600));
    let spawned = std::thread::Builder::new().name("cefiro-cli".into()).spawn(move || {
        for stream in listener.incoming().flatten() {
            let send = |r: Request| tx.send(Incoming::Request(r, Source::CommandLine)).is_ok();
            let _ = serve(stream, &check, &send);
        }
    });
    spawned.is_ok()
}

/// Listen on [`socket_path`], checking profiles against `profiles.toml`. While
/// another app has it (the one this one replaces, still quitting after an
/// update), it keeps trying, so that later launches find this one.
pub fn listen(tx: flume::Sender<Incoming>) {
    let _ = std::thread::Builder::new()
        .name("cefiro-cli-wait".into())
        .spawn(move || take_over(&socket_path(), known, tx, Duration::from_secs(2)));
}

/// The request can be resolved now: a profile it names exists.
fn known(r: &Request) -> Result<(), String> {
    match r {
        Request::Profile(key) => find_profile(&Store::load()?, key).map(|_| ()),
        Request::Target(_) => Ok(()),
    }
}

/// Try [`listen_at`] every `every` until it works or nobody waits for requests.
fn take_over(path: &Path, check: fn(&Request) -> Result<(), String>, tx: flume::Sender<Incoming>, every: Duration) {
    while !listen_at(path, check, tx.clone()) && !tx.is_disconnected() {
        std::thread::sleep(every);
    }
}

/// Run from a shell inside the installed app: start it again through
/// Launch Services (`open`), detached from the shell, and hand it `wire`
/// once it listens. Not as arguments: `open` drops them when the app is
/// already starting for an earlier request. `None` if not in an app bundle,
/// already launched that way (its parent is launchd), or `open` failed.
pub fn relaunch_detached(wire: &Wire) -> Option<Forwarded> {
    let exe = std::env::current_exe().ok()?;
    let bundle = exe.ancestors().find(|p| p.extension().is_some_and(|e| e == "app"))?;
    if unsafe { libc::getppid() } == 1 {
        return None;
    }
    std::process::Command::new("/usr/bin/open")
        .arg("-a")
        .arg(bundle)
        .status()
        .is_ok_and(|s| s.success())
        .then(|| forward_when_up(&socket_path(), wire, START_WAIT))
}

/// How long a launch gets to start listening.
const START_WAIT: Duration = Duration::from_secs(20);

/// [`forward_to`], waiting up to `wait` for an app to listen on `path`.
fn forward_when_up(path: &Path, wire: &Wire, wait: Duration) -> Forwarded {
    let start = std::time::Instant::now();
    loop {
        match forward_to(path, wire) {
            Forwarded::NotRunning if start.elapsed() < wait => std::thread::sleep(Duration::from_millis(50)),
            done => return done,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t(scheme: Scheme, user: Option<&str>, host: &str, port: Option<u16>) -> Target {
        Target {
            scheme,
            user: user.map(Into::into),
            domain: None,
            host: host.into(),
            port,
        }
    }

    fn args(v: &[&str]) -> Result<Args, String> {
        parse_args(v.iter().map(OsString::from))
    }

    #[test]
    fn command_line_arguments() {
        assert_eq!(args(&[]), Ok(Args::None));
        assert_eq!(args(&["--help"]), Ok(Args::Help));
        let Ok(Args::Request(Request::Profile(p), wire)) = args(&["--profile", "Web prod"]) else {
            panic!()
        };
        assert_eq!(p, "Web prod");
        assert_eq!(wire.profile.as_deref(), Some("Web prod"));
        assert!(matches!(args(&["--profile=p-12"]), Ok(Args::Request(Request::Profile(p), _)) if p == "p-12"));
        let Ok(Args::Request(Request::Target(target), wire)) = args(&["alice@db.example:2222"]) else {
            panic!()
        };
        assert_eq!(target, t(Scheme::Ssh, Some("alice"), "db.example", Some(2222)));
        assert_eq!(wire.target.as_deref(), Some("alice@db.example:2222"));
        // What macOS adds to a launch is skipped.
        assert_eq!(
            args(&["-psn_0_12345", "-NSDocumentRevisionsDebugMode", "YES"]),
            Ok(Args::None)
        );
        // And mistakes say what is wrong.
        assert!(args(&["--profile"]).is_err());
        assert!(args(&["--profile", "--help"]).is_err());
        assert!(args(&["--profile", "a", "--profile", "b"]).is_err());
        assert!(args(&["--profile", "a", "host"]).is_err());
        assert!(args(&["a", "b"]).is_err());
        assert!(args(&["--frobnicate"]).is_err());
        assert!(args(&["user:secret@host"]).is_err());
        // After `--` a leading dash is a destination (and not a valid one).
        assert!(args(&["--", "-oProxyCommand=x"]).is_err());
    }

    #[test]
    fn ssh_destinations() {
        assert_eq!(parse_ssh_spec("host"), Ok(t(Scheme::Ssh, None, "host", None)));
        assert_eq!(
            parse_ssh_spec("[::1]:2222"),
            Ok(t(Scheme::Ssh, None, "::1", Some(2222)))
        );
        assert_eq!(
            parse_ssh_spec("root@[fe80::1%en0]"),
            Ok(t(Scheme::Ssh, Some("root"), "fe80::1%en0", None))
        );
        // A bare IPv6 address has no port.
        assert_eq!(
            parse_ssh_spec("2001:db8::1"),
            Ok(t(Scheme::Ssh, None, "2001:db8::1", None))
        );
        for bad in [
            "",
            "@host",
            "user@",
            "host:0",
            "host:65536",
            "host:ssh",
            "host:",
            "[::1",
            "[::1]x",
            "[nothex]:22",
            "-oProxyCommand=sh",
            "bad host",
            "a;b@host",
            "host/path",
            "user:pw@host",
            "us\u{1b}er@host",
        ] {
            assert!(parse_ssh_spec(bad).is_err(), "{bad:?} should be rejected");
        }
    }

    /// Invisible characters, and those that turn the text around, could make
    /// the confirmation name another user or host.
    #[test]
    fn users_with_hidden_characters_are_rejected() {
        for hidden in ["%E2%80%AE", "%E2%80%8B", "%E2%81%A6", "%D8%9C", "%C2%AD", "%EF%BB%BF"] {
            for link in [
                format!("ssh://ro{hidden}ot@db.example"),
                format!("vnc://ro{hidden}ot@db.example"),
                format!("rdp://ro{hidden}ot@db.example"),
                format!("rdp://full%20address=s:db.example&username=s:ro{hidden}ot"),
            ] {
                assert!(parse_link(&link).is_err(), "{link}");
            }
        }
        assert!(parse_ssh_spec("ro\u{202e}ot@db.example").is_err());
        let user = |link: &str| parse_link(link).unwrap().user;
        assert_eq!(user("ssh://jos%C3%A9@db.example").as_deref(), Some("josé"));
    }

    #[test]
    fn rejected_links_never_echo_credentials_in_the_alert() {
        for url in [
            "ssh://ana:synthetic-secret@host",
            "vnc://host?password=synthetic-secret",
            "rdp://full%20address=s:win&password%2051=b:synthetic-secret",
            "rdp://ana:synthetic-secret@host?x=y",
            "ssh://ana%3Asynthetic-secret%40host",
            "ssh://host:synthetic-secret",
        ] {
            let Incoming::Invalid(message) = Incoming::from_link(url) else {
                panic!("unexpectedly accepted {url}");
            };
            assert!(
                !message.is_empty() && !message.contains("synthetic-secret"),
                "{message}"
            );
        }
    }

    #[test]
    fn ssh_links() {
        assert_eq!(parse_link("ssh://host"), Ok(t(Scheme::Ssh, None, "host", None)));
        assert_eq!(
            parse_link("SSH://bob@host:22/"),
            Ok(t(Scheme::Ssh, Some("bob"), "host", Some(22)))
        );
        assert_eq!(
            parse_link("ssh://bob@[2001:db8::1]:2200"),
            Ok(t(Scheme::Ssh, Some("bob"), "2001:db8::1", Some(2200)))
        );
        assert_eq!(
            parse_link("ssh://[fe80::1%25en0]"),
            Ok(t(Scheme::Ssh, None, "fe80::1%en0", None))
        );
        // Escaped non-ASCII user names are decoded.
        assert_eq!(
            parse_link("ssh://j%C3%BAlia@h"),
            Ok(t(Scheme::Ssh, Some("júlia"), "h", None))
        );
        let password = parse_link("ssh://bob:hunter2@host").unwrap_err();
        assert_eq!(password, password_error());
        assert!(!password.contains("hunter2"));
        assert_eq!(parse_link("ssh://bob:@host"), Err(password_error()));
        assert_eq!(parse_link("ssh://host/uname%20-a"), Err(command_error()));
        assert_eq!(parse_link("ssh://host?command=id"), Err(command_error()));
        assert_eq!(parse_link("ssh://host#x"), Err(command_error()));
        for bad in [
            "ssh://",
            "ssh://2001:db8::1",
            "ssh://bob;fingerprint=ssh-rsa-xx@host",
            "ssh://ho st",
            "ssh://host:99999",
            "ssh://host%",
            "ssh://host%zz",
            "ssh://a@b@host",
            "ssh://-oProxyCommand=x",
            "ssh://%2DoProxyCommand=x",
            "telnet://host",
            "file:///etc/passwd",
            "host",
        ] {
            assert!(parse_link(bad).is_err(), "{bad:?} should be rejected");
        }
        assert!(parse_link(&format!("ssh://{}", "a".repeat(3000))).is_err());
    }

    #[test]
    fn vnc_and_rdp_links() {
        assert_eq!(
            parse_link("vnc://mac.local"),
            Ok(t(Scheme::Vnc, None, "mac.local", None))
        );
        assert_eq!(
            parse_link("vnc://ana@[::1]:5901"),
            Ok(t(Scheme::Vnc, Some("ana"), "::1", Some(5901)))
        );
        assert_eq!(parse_link("vnc://:secret@host"), Err(password_error()));
        assert!(parse_link("vnc://host?quality=low").is_err());
        assert_eq!(
            parse_link("rdp://win:3390"),
            Ok(t(Scheme::Rdp, None, "win", Some(3390)))
        );
        let domain_user = parse_link("rdp://CORP%5Cjohn%20smith@win").unwrap();
        assert_eq!(domain_user.domain.as_deref(), Some("CORP"));
        assert_eq!(domain_user.user.as_deref(), Some("john smith"));
        // Microsoft's form, with only the settings Cefiro Terminal applies.
        let ms = parse_link("rdp://full%20address=s:win.corp:3389&username=s:CORP%5Cjohn").unwrap();
        assert_eq!((ms.host.as_str(), ms.port), ("win.corp", Some(3389)));
        assert_eq!((ms.domain.as_deref(), ms.user.as_deref()), (Some("CORP"), Some("john")));
        let upn = parse_link("rdp://full%20address=s:[::1]&username=s:john@corp.example").unwrap();
        assert_eq!(
            (upn.host.as_str(), upn.user.as_deref()),
            ("::1", Some("john@corp.example"))
        );
        assert_eq!(
            parse_link("rdp://full%20address=s:win&alternate%20shell=s:cmd.exe"),
            Err(command_error())
        );
        assert_eq!(
            parse_link("rdp://full%20address=s:win&remoteapplicationprogram=s:calc"),
            Err(command_error())
        );
        assert_eq!(
            parse_link("rdp://full%20address=s:win&password%2051=b:00"),
            Err(password_error())
        );
        assert!(parse_link("rdp://full%20address=s:win&drivestoredirect=s:*").is_err());
        assert!(parse_link("rdp://username=s:john").is_err());
        assert!(parse_link("rdp://full%20address=s:2001:db8::1").is_err());
        // Untagged values must not strip up to `:`, which would truncate host:port or hide passwords.
        let untagged = parse_link("rdp://full%20address=win.corp:3389").unwrap();
        assert_eq!((untagged.host.as_str(), untagged.port), ("win.corp", Some(3389)));
        let upper = parse_link("rdp://full%20address=S:win.corp:3389&username=S:alice").unwrap();
        assert_eq!(
            (upper.host.as_str(), upper.port, upper.user.as_deref()),
            ("win.corp", Some(3389), Some("alice"))
        );
        assert_eq!(
            parse_link("rdp://full%20address=s:win.corp&username=alice:secret"),
            Err(password_error())
        );
        assert_eq!(
            parse_link("rdp://full%20address=s:win.corp&username=s:alice:secret"),
            Err(password_error())
        );
    }

    #[test]
    fn targets_round_trip_through_their_spec() {
        for s in ["host", "u@host:2", "u@[::1]:22", "[fe80::1%en0]"] {
            let target = parse_ssh_spec(s).unwrap();
            assert_eq!(parse_ssh_spec(&target.spec()), Ok(target.clone()), "{s}");
        }
    }

    #[test]
    fn link_sessions_never_send_the_mac_clipboard() {
        let ssh = SshConfig::default();
        let Launch::Rdp(r) = target_launch(&parse_link("rdp://u@win").unwrap(), &ssh) else {
            panic!()
        };
        assert_eq!((r.host.as_str(), r.port, r.user.as_str()), ("win", 3389, "u"));
        assert!(!r.options.clipboard.to_remote());
        assert!(r.options.shared_folder.is_empty() && !r.options.microphone);
        let Launch::Vnc(v) = target_launch(&parse_link("vnc://mac").unwrap(), &ssh) else {
            panic!()
        };
        assert_eq!(v.port, 5900);
        assert!(!v.options.clipboard.to_remote());
        let Launch::Ssh(s) = target_launch(&parse_ssh_spec("bob@[::1]:2200").unwrap(), &ssh) else {
            panic!()
        };
        assert_eq!((s.user.as_str(), s.host.as_str(), s.port), ("bob", "::1", 2200));
        assert!(s.shell.is_none() && s.forwards.is_empty());
    }

    #[test]
    fn profiles_by_id_or_unique_name() {
        let mut store = Store::default();
        let mut a = Profile::new_ssh(None, "a.example");
        a.id = "p-a".into();
        a.name = "Web".into();
        let mut b = Profile::new_ssh(None, "b.example");
        b.id = "p-b".into();
        b.name = "Configuración".into();
        let mut c = Profile::new_ssh(None, "c.example");
        c.id = "p-c".into();
        c.name = "Web".into();
        store.profiles = vec![a, b, c];
        assert_eq!(find_profile(&store, "p-c").unwrap().id, "p-c");
        assert_eq!(find_profile(&store, "configuracion").unwrap().id, "p-b");
        assert!(find_profile(&store, "Web").unwrap_err().contains('2'));
        assert!(find_profile(&store, "nope").is_err());
    }

    #[test]
    fn wire_requests_are_checked_again() {
        let ok = Wire {
            profile: None,
            target: Some("ssh://h".into()),
        };
        assert_eq!(ok.request(), Ok(Request::Target(t(Scheme::Ssh, None, "h", None))));
        for bad in [
            Wire::default(),
            Wire {
                profile: Some("a".into()),
                target: Some("h".into()),
            },
            Wire {
                profile: Some("\u{7}".into()),
                target: None,
            },
            Wire {
                profile: None,
                target: Some("ssh://u:p@h".into()),
            },
        ] {
            assert!(bad.request().is_err(), "{bad:?}");
        }
    }

    #[test]
    fn the_socket_lives_in_the_private_temporary_folder() {
        let path = socket_path();
        let dir = path.parent().unwrap();
        assert!(dir.is_dir(), "{dir:?}");
        assert!(path.as_os_str().len() < 104, "too long for a Unix socket: {path:?}");
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(dir).unwrap().uid(), unsafe { libc::getuid() });
    }

    /// Reopened while the app it replaces still quits: it takes the socket
    /// as soon as the other lets go of it.
    #[test]
    fn a_reopened_app_ends_up_listening() {
        let dir = std::env::temp_dir().join(format!("cefiro-cli-{}", crate::profiles::new_id("t")));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let old = UnixListener::bind(&path).unwrap();
        let (tx, rx) = flume::unbounded();
        let (p, every) = (path.clone(), Duration::from_millis(20));
        let waiting = std::thread::spawn(move || take_over(&p, |_| Ok(()), tx, every));
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waiting.is_finished(), "took a socket in use");
        drop(old);
        waiting.join().unwrap();
        let wire = Wire {
            profile: Some("x".into()),
            target: None,
        };
        assert_eq!(forward_to(&path, &wire), Forwarded::Sent);
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(Incoming::Request(Request::Profile(_), _))
        ));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A second launch hands its request to the first over the socket, which
    /// checks it again; a stale socket file is replaced, a live one is kept.
    #[test]
    fn forwards_requests_to_the_running_app() {
        let dir = std::env::temp_dir().join(format!("cefiro-cli-{}", crate::profiles::new_id("t")));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("s.sock");
        let wire = |p: Option<&str>, t: Option<&str>| Wire {
            profile: p.map(Into::into),
            target: t.map(Into::into),
        };
        assert_eq!(forward_to(&path, &wire(Some("x"), None)), Forwarded::NotRunning);
        // A stale file from a crashed app.
        std::fs::write(&path, b"").unwrap();
        let (tx, rx) = flume::unbounded();
        let check = |r: &Request| match r {
            Request::Profile(p) if p == "missing" => Err("no such connection".to_string()),
            _ => Ok(()),
        };
        assert!(listen_at(&path, check, tx));
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        // A second listener leaves the live one alone.
        let (tx2, _rx2) = flume::unbounded();
        assert!(!listen_at(&path, |_| Ok(()), tx2));

        assert_eq!(forward_to(&path, &wire(None, Some("u@[::1]:2222"))), Forwarded::Sent);
        let Ok(Incoming::Request(Request::Target(target), Source::CommandLine)) =
            rx.recv_timeout(Duration::from_secs(5))
        else {
            panic!("no request")
        };
        assert_eq!(target, t(Scheme::Ssh, Some("u"), "::1", Some(2222)));
        assert_eq!(
            forward_to(&path, &wire(Some("missing"), None)),
            Forwarded::Refused("no such connection".into())
        );
        // A request the sender didn't check is still refused here.
        assert!(matches!(
            forward_to(&path, &wire(None, Some("ssh://u:pw@h"))),
            Forwarded::Refused(_)
        ));
        // Garbage gets an answer, not a hang.
        let mut raw = UnixStream::connect(&path).unwrap();
        raw.write_all(b"not json\n").unwrap();
        let mut reply = String::new();
        BufReader::new(raw).read_line(&mut reply).unwrap();
        assert!(reply.starts_with("error "), "{reply}");
        assert!(rx.try_recv().is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
