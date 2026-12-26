//! VPN clients besides WireGuard and OpenVPN, and the hooks they call.
//!
//! - openconnect (AnyConnect, GlobalProtect, Ivanti/Pulse, Fortinet, F5,
//!   Array) calls `cefiro-terminal-vm-agent vpnc-script` instead of vpnc-scripts: it sets
//!   the tunnel's address, routes and DNS inside the gateway.
//! - openfortivpn sets its routes and DNS itself (in the gateway's private
//!   `/etc` and `/run`) and drives pppd.
//! - strongSwan runs under `cefiro-terminal-vm-agent ipsec-run DIR`: an XFRM interface
//!   `ipsec0`, a charon of its own and `swanctl --load-all`. Its updown hook,
//!   `cefiro-terminal-vm-agent ipsec-updown`, routes the remote traffic selectors through
//!   `ipsec0`.
//!
//! Every hook marks the tunnel as up with `/etc/cefiro-terminal-vpn-up`, like the
//! OpenVPN one.

use crate::nsrun::{DNS_FILE, UP_MARKER};
use crate::util::run;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicI32, Ordering};

/// Protocols of openconnect a gateway may use.
pub const OPENCONNECT_PROTOCOLS: &[&str] = &["anyconnect", "gp", "pulse", "nc", "fortinet", "f5", "array"];

/// The charon plugins a gateway loads.
pub const CHARON_PLUGINS: &str = "random nonce openssl aes sha1 sha2 hmac gmp curve25519 pem pkcs1 pkcs8 pkcs12 x509 \
revocation constraints pubkey kernel-netlink socket-default vici updown resolve attr eap-identity eap-mschapv2 \
eap-md5 eap-gtc eap-tls eap-ttls eap-peap eap-dynamic xauth-generic counters";

/// XFRM interface id shared by the `ipsec0` link and the SAs.
pub const IPSEC_IF_ID: u32 = crate::proto::shared::ipsec::IF_ID;

const IPSEC_SAS_DIR: &str = "/run/cefiro-terminal-ipsec-sas";

fn agent() -> Result<String, String> {
    Ok(std::env::current_exe()
        .map_err(|e| e.to_string())?
        .display()
        .to_string())
}

fn no_ctrl(what: &str, v: &str) -> Result<(), String> {
    if v.contains(['\n', '\r', '\0']) {
        Err(msg!("{what} contains invalid control characters"))
    } else {
        Ok(())
    }
}

/// Writes `body` to `dir/name` atomically with mode 0600 (no world-readable
/// window), creating parent directories with mode 0700.
pub fn write_private(dir: &str, name: &str, body: &[u8]) -> Result<(), String> {
    if name.is_empty()
        || name.starts_with('/')
        || name.contains('\0')
        || name.split('/').any(|c| c.is_empty() || c.starts_with('.'))
    {
        return Err(msg!("invalid file name: {name}"));
    }
    let path = Path::new(dir).join(name);
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    }
    let _ = std::fs::remove_file(&path);
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    file.write_all(body).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(())
}

/// What a gateway asks of openconnect (see `proto::Vpn::Openconnect`).
pub struct Openconnect<'a> {
    pub protocol: &'a str,
    pub server: &'a str,
    pub user: &'a str,
    pub password: &'a str,
    pub authgroup: &'a str,
    pub usergroup: &'a str,
    pub servercert: &'a str,
    pub cookie: &'a str,
    pub saml: bool,
    pub options: &'a crate::proto::OpenconnectOptions,
    /// Where the token seed and the client certificate are written.
    pub dir: &'a str,
}

static NO_OPENCONNECT_OPTIONS: crate::proto::OpenconnectOptions = crate::proto::OpenconnectOptions {
    os: String::new(),
    useragent: String::new(),
    version_string: String::new(),
    local_hostname: String::new(),
    no_dtls: false,
    mtu: 0,
    disable_ipv6: false,
    allow_insecure_crypto: false,
    token_mode: String::new(),
    token_secret: String::new(),
    cert: String::new(),
    cert_password: String::new(),
};

impl Default for Openconnect<'_> {
    fn default() -> Self {
        Openconnect {
            protocol: "",
            server: "",
            user: "",
            password: "",
            authgroup: "",
            usergroup: "",
            servercert: "",
            cookie: "",
            saml: false,
            options: &NO_OPENCONNECT_OPTIONS,
            dir: "",
        }
    }
}

/// Operating systems openconnect may report (`--os`).
const OPENCONNECT_OS: &[&str] = &["win", "mac-intel", "linux", "linux-64", "android", "apple-ios"];

/// Decodes a base64 file sent by the host.
fn b64_file(what: &str, v: &str) -> Result<Vec<u8>, String> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(v.trim())
        .map_err(|e| msg!("{what}: invalid base64: {e}"))
}

/// The openconnect options beyond the login, writing the files they need in `dir`.
fn openconnect_extra(o: &crate::proto::OpenconnectOptions, dir: &str) -> Result<Vec<String>, String> {
    for (what, val) in [
        (msg!("the operating system"), &o.os),
        (msg!("the User-Agent"), &o.useragent),
        (msg!("the version"), &o.version_string),
        (msg!("the computer name"), &o.local_hostname),
        (msg!("the token"), &o.token_secret),
        (msg!("the certificate password"), &o.cert_password),
    ] {
        no_ctrl(&what, val)?;
    }
    let mut argv = Vec::new();
    if !o.os.is_empty() {
        if !OPENCONNECT_OS.contains(&o.os.as_str()) {
            return Err(msg!("invalid operating system: {}", o.os));
        }
        argv.push(format!("--os={}", o.os));
    }
    if !o.useragent.is_empty() {
        argv.push(format!("--useragent={}", o.useragent));
    }
    if !o.version_string.is_empty() {
        argv.push(format!("--version-string={}", o.version_string));
    }
    if !o.local_hostname.is_empty() {
        argv.push(format!("--local-hostname={}", o.local_hostname));
    }
    if o.no_dtls {
        argv.push("--no-dtls".into());
    }
    if o.mtu > 0 {
        argv.push(format!("--mtu={}", o.mtu.clamp(576, 9000)));
    }
    if o.disable_ipv6 {
        argv.push("--disable-ipv6".into());
    }
    if o.allow_insecure_crypto {
        argv.push("--allow-insecure-crypto".into());
    }
    let needs_dir = !o.token_mode.is_empty() || !o.cert.is_empty();
    if needs_dir && dir.is_empty() {
        return Err(msg!("the client folder is missing"));
    }
    if !o.token_mode.is_empty() {
        if !matches!(o.token_mode.as_str(), "totp" | "hotp") {
            return Err(msg!("invalid token type: {}", o.token_mode));
        }
        if o.token_secret.trim().is_empty() {
            return Err(msg!("the token seed is missing"));
        }
        // In a file, so the seed never shows in the process list; openconnect
        // also keeps the HOTP counter there (`hotp_counter`).
        let file = if o.token_mode == "hotp" {
            HOTP_FILE
        } else {
            "token-secret"
        };
        write_private(dir, file, o.token_secret.trim().as_bytes())?;
        argv.push(format!("--token-mode={}", o.token_mode));
        argv.push(format!("--token-secret=@{dir}/{file}"));
    }
    if !o.cert.is_empty() {
        write_private(dir, "client-cert", &b64_file(&msg!("the certificate"), &o.cert)?)?;
        argv.push(format!("--certificate={dir}/client-cert"));
        if !o.cert_password.is_empty() {
            // Keep the certificate passphrase out of `/proc/<pid>/cmdline`.
            let conf = format!("key-password={}\n", o.cert_password);
            write_private(dir, "openconnect.conf", conf.as_bytes())?;
            argv.push(format!("--config={dir}/openconnect.conf"));
        }
    }
    Ok(argv)
}

/// The HOTP token's file: openconnect rewrites it as `seed,counter` with each
/// code it uses.
const HOTP_FILE: &str = "hotp-secret";

/// The next HOTP counter of the client whose folder is `dir`; `None` without
/// such a token, or while no code was used.
pub fn hotp_counter(dir: &str) -> Option<u64> {
    let token = std::fs::read_to_string(Path::new(dir).join(HOTP_FILE)).ok()?;
    token.rsplit_once(',')?.1.trim().parse().ok()
}

/// Where `cefiro-terminal-vm-agent https://…` (openconnect's `--external-browser`) leaves
/// the single sign-on URL, in the gateway's private `/run`.
pub const SAML_URL_FILE: &str = "/run/cefiro-terminal-saml-url";

/// `cefiro-terminal-vm-agent URL`, run by openconnect as its external browser: there is no
/// browser in the VM, so the URL is left for the host, which opens it on the
/// Mac (see `gateway::list`).
pub fn saml_browser(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") || url.contains(['\n', '\r', '\0']) || url.len() > 8192 {
        return Err(msg!("invalid login URL"));
    }
    write_private("/run", "cefiro-terminal-saml-url", url.as_bytes())?;
    println!("cefiro-terminal-vm-agent: {}", msg!("SAML login in the Mac's browser"));
    Ok(())
}

/// The openconnect command line and what to write first on its stdin.
pub fn openconnect_argv(o: &Openconnect) -> Result<(Vec<String>, Option<String>), String> {
    if !OPENCONNECT_PROTOCOLS.contains(&o.protocol) {
        return Err(msg!("unknown openconnect protocol: {}", o.protocol));
    }
    for (what, val) in [
        (msg!("the server"), o.server),
        (msg!("the user"), o.user),
        (msg!("the password"), o.password),
        (msg!("the group"), o.authgroup),
        (msg!("the usergroup"), o.usergroup),
        ("servercert".to_string(), o.servercert),
        (msg!("the cookie"), o.cookie),
    ] {
        no_ctrl(&what, val)?;
    }
    let server = o.server.trim();
    if server.is_empty() || server.starts_with('-') {
        return Err(msg!("the VPN server is missing"));
    }
    let agent = agent()?;
    let mut argv = vec![
        "openconnect".to_string(),
        format!("--protocol={}", o.protocol),
        "--interface=tun0".into(),
        // Notice a dead tunnel in half a minute, not when the server says
        "--force-dpd=30".into(),
        format!("--script={agent} vpnc-script"),
    ];
    let mut stdin = None;
    if !o.cookie.is_empty() {
        argv.push("--cookie-on-stdin".into());
        stdin = Some(o.cookie.to_string());
    } else if o.saml {
        // openconnect listens on [::1]:29786 and runs this "browser"
        // with the login URL; the user's password goes to the IdP, not here.
        argv.push(format!("--external-browser={agent}"));
        if !o.user.is_empty() {
            argv.push(format!("--user={}", o.user));
        }
        if !o.authgroup.is_empty() {
            argv.push(format!("--authgroup={}", o.authgroup));
        }
        if !o.usergroup.is_empty() {
            argv.push(format!("--usergroup={}", o.usergroup));
        }
    } else {
        if !o.user.is_empty() {
            argv.push(format!("--user={}", o.user));
        }
        if !o.authgroup.is_empty() {
            argv.push(format!("--authgroup={}", o.authgroup));
        }
        if !o.usergroup.is_empty() {
            argv.push(format!("--usergroup={}", o.usergroup));
        }
        // Only send password blindly on stdin if user is known; otherwise
        // openconnect prompts for Username first and would consume the password as user.
        if !o.password.is_empty() && !o.user.is_empty() {
            argv.push("--passwd-on-stdin".into());
            stdin = Some(o.password.to_string());
        }
    }
    if !o.servercert.is_empty() {
        argv.push(format!("--servercert={}", o.servercert));
    }
    argv.extend(openconnect_extra(o.options, o.dir)?);
    argv.push("--".into());
    argv.push(server.to_string());
    Ok((argv, stdin))
}

/// Splits `host`, `host:port`, `[ipv6]` or `[ipv6]:port` safely.
pub fn split_host_port<'a>(server: &'a str, default_port: &'a str) -> (&'a str, &'a str) {
    if let Some(rest) = server.strip_prefix('[')
        && let Some((h, tail)) = rest.split_once(']')
    {
        if let Some(p) = tail.strip_prefix(':')
            && p.parse::<u16>().is_ok()
        {
            return (h, p);
        }
        return (h, default_port);
    }
    if server.parse::<IpAddr>().is_ok() {
        return (server, default_port);
    }
    match server.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') && p.parse::<u16>().is_ok() => (h, p),
        _ => (server, default_port),
    }
}

/// Writes openfortivpn's configuration in `dir` and returns its command line
/// and what to write first on its stdin (the SAML session cookie).
pub fn openfortivpn_argv(
    dir: &str,
    server: &str,
    user: &str,
    password: &str,
    trusted_cert: &[String],
    cookie: &str,
    options: &crate::proto::FortiOptions,
) -> Result<(Vec<String>, Option<String>), String> {
    let server = server.trim();
    let (host, port) = split_host_port(server, "443");
    if host.is_empty() || host.starts_with('-') {
        return Err(msg!("the VPN server is missing"));
    }
    for (what, val) in [
        (msg!("the server"), host),
        (msg!("the user"), user),
        (msg!("the password"), password),
    ] {
        no_ctrl(&what, val)?;
    }
    for c in trusted_cert {
        no_ctrl("trusted_cert", c)?;
    }
    no_ctrl(&msg!("the cookie"), cookie)?;
    let mut conf = format!("host = {host}\nport = {port}\nset-dns = 1\nset-routes = 1\npppd-use-peerdns = 0\n");
    // With a session cookie (SAML) there is no user nor password to send.
    if cookie.is_empty() && !user.is_empty() {
        conf += &format!("username = {user}\n");
    }
    if cookie.is_empty() && !password.is_empty() {
        conf += &format!("password = {password}\n");
    }
    for c in trusted_cert {
        let hex: String = c.trim().chars().filter(|&ch| ch != ':').collect();
        if !hex.is_empty() {
            conf += &format!("trusted-cert = {hex}\n");
        }
    }
    let o = options;
    no_ctrl(&msg!("the realm"), &o.realm)?;
    if !o.realm.is_empty() {
        if !o
            .realm
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(msg!("invalid realm: {}", o.realm));
        }
        conf += &format!("realm = {}\n", o.realm);
    }
    if !o.user_cert.is_empty() || !o.user_key.is_empty() {
        if o.user_cert.is_empty() || o.user_key.is_empty() {
            return Err(msg!("the client certificate needs its private key too"));
        }
        write_private(dir, "user-cert.pem", &b64_file(&msg!("the certificate"), &o.user_cert)?)?;
        write_private(dir, "user-key.pem", &b64_file(&msg!("the private key"), &o.user_key)?)?;
        conf += &format!("user-cert = {dir}/user-cert.pem\nuser-key = {dir}/user-key.pem\n");
    }
    if !o.min_tls.is_empty() {
        if !matches!(o.min_tls.as_str(), "1.0" | "1.1" | "1.2" | "1.3") {
            return Err(msg!("invalid TLS version: {}", o.min_tls));
        }
        conf += &format!("min-tls = {}\n", o.min_tls);
    }
    for (key, on) in [
        ("seclevel-1", o.seclevel_1),
        ("insecure-ssl", o.insecure_ssl),
        ("no-ftm-push", o.no_ftm_push),
    ] {
        if on {
            conf += &format!("{key} = 1\n");
        }
    }
    write_private(dir, "openfortivpn.conf", conf.as_bytes())?;
    let mut argv = vec![
        "openfortivpn".to_string(),
        "-c".into(),
        format!("{dir}/openfortivpn.conf"),
    ];
    if cookie.is_empty() {
        return Ok((argv, None));
    }
    argv.push("--cookie-on-stdin".into());
    Ok((argv, Some(format!("{cookie}\n"))))
}

/// `cefiro-terminal-vm-agent ppp-up`: `/etc/ppp/ip-up` hook for openfortivpn's pppd.
pub fn ppp_up() -> Result<(), String> {
    let mut servers = Vec::new();
    for var in ["DNS1", "DNS2"] {
        if let Ok(val) = std::env::var(var)
            && val.trim().parse::<IpAddr>().is_ok()
        {
            servers.push(val.trim().to_string());
        }
    }
    if !servers.is_empty() {
        let body: String = servers.iter().map(|s| format!("nameserver {s}\n")).collect();
        let _ = std::fs::write(DNS_FILE, body);
    }
    // pppd runs this hook as soon as IPCP is up, before openfortivpn adds
    // the tunnel's routes: marking it up now would send the first connection
    // into the kill switch. pppd does not wait for the hook, so wait here.
    let dev = std::env::var("IFNAME").unwrap_or_else(|_| "ppp0".into());
    let start = std::time::Instant::now();
    while start.elapsed() < std::time::Duration::from_secs(15) {
        if run(&["ip", "route", "show", "dev", &dev]).is_ok_and(|r| has_tunnel_routes(&r)) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    marker(true);
    println!("cefiro-terminal-vm-agent: {}", msg!("FortiGate tunnel up"));
    Ok(())
}

/// Whether `ip route show dev X` lists a route besides the kernel's one to
/// the PPP peer, i.e. openfortivpn has set the tunnel's routes.
fn has_tunnel_routes(routes: &str) -> bool {
    routes
        .lines()
        .any(|l| !l.trim().is_empty() && !l.contains("proto kernel"))
}

/// `cefiro-terminal-vm-agent ppp-down`: `/etc/ppp/ip-down` hook for openfortivpn's pppd.
pub fn ppp_down() -> Result<(), String> {
    marker(false);
    let _ = std::fs::remove_file(DNS_FILE);
    println!("cefiro-terminal-vm-agent: {}", msg!("FortiGate tunnel closed"));
    Ok(())
}

/// A token of a `swanctl.conf`.
///
/// The text is read as strongSwan's documented syntax says, and refused
/// where that syntax says nothing, so that this check never reads less
/// than charon will:
///
/// - `key = value` ends with its line: what the next line starts is a new
///   statement, an `include` among them.
/// - Only double quotes make a string, which may span lines; `\"` and `\\`
///   are the escapes it may have. A single quote is a plain character to
///   strongSwan and a backslash outside a string is undocumented: both are
///   refused, and so are other escapes and control characters.
/// - `#` starts a comment anywhere outside a string.
#[derive(Debug, PartialEq, Eq)]
enum SwanTok {
    /// A bare word: a name, or part of a value.
    Word(String),
    /// A double-quoted string: part of a value.
    Quoted(String),
    LBrace,
    RBrace,
    Eq,
    /// The end of a line, which ends a value.
    Newline,
}

fn tokenize_swanctl(config: &str) -> Result<Vec<SwanTok>, String> {
    let mut toks = Vec::new();
    let mut chars = config.chars().peekable();
    while let Some(&c) = chars.peek() {
        match c {
            '\n' => {
                chars.next();
                if toks.last() != Some(&SwanTok::Newline) {
                    toks.push(SwanTok::Newline);
                }
            }
            ' ' | '\t' | '\r' => {
                chars.next();
            }
            // Up to the end of the line, which still ends a value.
            '#' => while chars.next_if(|&ch| ch != '\n').is_some() {},
            '{' => {
                chars.next();
                toks.push(SwanTok::LBrace);
            }
            '}' => {
                chars.next();
                toks.push(SwanTok::RBrace);
            }
            '=' => {
                chars.next();
                toks.push(SwanTok::Eq);
            }
            '"' => {
                chars.next();
                let mut val = String::new();
                loop {
                    match chars.next() {
                        None => return Err("unclosed quote".into()),
                        Some('"') => break,
                        Some('\\') => match chars.next() {
                            Some(esc @ ('"' | '\\')) => val.push(esc),
                            _ => return Err("unexpected escape in quote".into()),
                        },
                        Some(ch) => val.push(ch),
                    }
                }
                toks.push(SwanTok::Quoted(val));
            }
            '\'' => return Err("unexpected single quote".into()),
            '\\' => return Err("unexpected backslash".into()),
            c if c.is_control() => return Err("unexpected control character".into()),
            _ => {
                let mut word = String::new();
                let in_word =
                    |ch: &char| !matches!(ch, ' ' | '{' | '}' | '=' | '#' | '"' | '\'' | '\\') && !ch.is_control();
                while let Some(ch) = chars.next_if(in_word) {
                    word.push(ch);
                }
                toks.push(SwanTok::Word(word));
            }
        }
    }
    Ok(toks)
}

fn validate_swan_block(
    toks: &[SwanTok],
    pos: &mut usize,
    section: &str,
    depth: usize,
    allowed_updown: &str,
) -> Result<(), String> {
    if depth > 6 {
        return Err(msg!("invalid swanctl.conf: {why}", why = "nesting too deep"));
    }
    loop {
        // Between statements the end of a line means nothing.
        while toks.get(*pos) == Some(&SwanTok::Newline) {
            *pos += 1;
        }
        let key = match toks.get(*pos) {
            None => break,
            Some(SwanTok::RBrace) if depth > 0 => {
                *pos += 1;
                return Ok(());
            }
            Some(SwanTok::Word(w)) => {
                *pos += 1;
                w.as_str()
            }
            Some(_) => return Err(msg!("invalid swanctl.conf: {why}", why = "unexpected token")),
        };
        let lower = key.to_ascii_lowercase();
        if lower == "include" {
            return Err(msg!("`include` directive not allowed in swanctl.conf"));
        }
        // What a name can't have: with them a section takes the settings of others.
        if key.contains(['.', ',', ':']) {
            return Err(msg!(
                "invalid swanctl.conf: {why}",
                why = format!("unexpected name {key}")
            ));
        }
        match toks.get(*pos) {
            Some(SwanTok::LBrace) => {
                let allowed_section = match (section, lower.as_str()) {
                    ("root", "connections" | "secrets") => lower.as_str(),
                    ("connections", _) => "conn",
                    ("conn", "local" | "local-1" | "local-2" | "remote") => "auth",
                    ("conn", "children") => "children",
                    ("children", _) => "child",
                    ("secrets", _) => "secret",
                    _ => {
                        return Err(msg!(
                            "invalid swanctl.conf: {why}",
                            why = format!("unexpected section {key}")
                        ));
                    }
                };
                *pos += 1;
                validate_swan_block(toks, pos, allowed_section, depth + 1, allowed_updown)?;
            }
            Some(SwanTok::Eq) => {
                *pos += 1;
                // The value is what is left of the line, or of the section when it closes on it.
                let mut parts = Vec::new();
                loop {
                    match toks.get(*pos) {
                        None | Some(SwanTok::Newline | SwanTok::RBrace) => break,
                        Some(SwanTok::Word(w)) if w.eq_ignore_ascii_case("include") => {
                            return Err(msg!("`include` directive not allowed in swanctl.conf"));
                        }
                        Some(SwanTok::Word(w) | SwanTok::Quoted(w)) => {
                            parts.push(w.as_str());
                            *pos += 1;
                        }
                        // Plain characters of the value to strongSwan, the start of
                        // something else here: the two would read the rest differently.
                        Some(SwanTok::Eq | SwanTok::LBrace) => {
                            return Err(msg!("invalid swanctl.conf: {why}", why = "unexpected value token"));
                        }
                    }
                }
                if parts.is_empty() {
                    return Err(msg!(
                        "invalid swanctl.conf: {why}",
                        why = format!("missing value for {key}")
                    ));
                }
                let val = parts.join(" ");
                let allowed_key = match section {
                    "conn" => matches!(
                        lower.as_str(),
                        "version"
                            | "remote_addrs"
                            | "vips"
                            | "if_id_in"
                            | "if_id_out"
                            | "dpd_delay"
                            | "proposals"
                            | "aggressive"
                            | "mobike"
                    ),
                    "auth" => matches!(lower.as_str(), "auth" | "id" | "eap_id" | "xauth_id"),
                    "child" => matches!(
                        lower.as_str(),
                        "remote_ts"
                            | "esp_proposals"
                            | "if_id_in"
                            | "if_id_out"
                            | "set_mark_out"
                            | "updown"
                            | "start_action"
                            | "dpd_action"
                    ),
                    "secret" => matches!(lower.as_str(), "file" | "id" | "secret"),
                    _ => false,
                };
                if !allowed_key {
                    return Err(msg!(
                        "invalid swanctl.conf: {why}",
                        why = format!("unexpected key {key}")
                    ));
                }
                if lower == "updown" {
                    if val != allowed_updown && val != "/usr/sbin/cefiro-terminal-vm-agent ipsec-updown" {
                        return Err(msg!("`updown` directive not allowed in swanctl.conf"));
                    }
                    continue;
                }
                if matches!(lower.as_str(), "file" | "certs" | "cacerts" | "pubkeys")
                    && (val.contains('/') || val.contains("..") || val.starts_with('.'))
                {
                    return Err(msg!(
                        "invalid swanctl.conf: {why}",
                        why = format!("invalid path in {key}")
                    ));
                }
            }
            _ => return Err(msg!("invalid swanctl.conf: {why}", why = "expected `{` or `=`")),
        }
    }
    if depth != 0 {
        return Err(msg!("invalid swanctl.conf: {why}", why = "unclosed block"));
    }
    Ok(())
}

/// Checks a swanctl.conf before it is written for the gateway's charon:
/// only the sections and keys of a client connection ([`validate_swan_block`]),
/// read no more loosely than strongSwan reads them ([`SwanTok`]).
fn validate_swanctl_conf(config: &str, allowed_updown: &str) -> Result<(), String> {
    let toks = tokenize_swanctl(config).map_err(|why| msg!("invalid swanctl.conf: {why}", why = why))?;
    let mut pos = 0;
    validate_swan_block(&toks, &mut pos, "root", 0, allowed_updown)
}

/// Writes strongSwan's files in `dir` and returns the `ipsec-run` command.
/// [`ipsec_argv`] for typed settings (protocol 2): the swanctl.conf is
/// written here from them, and checked like one the host sent.
pub fn ipsec_argv_spec(dir: &str, spec: &crate::proto::shared::ipsec::Spec) -> Result<Vec<String>, String> {
    let exe = agent()?;
    let made = crate::proto::shared::ipsec::swanctl(spec, &format!("{exe} ipsec-updown")).map_err(String::from)?;
    ipsec_argv(dir, &made.config, &made.files)
}

pub fn ipsec_argv(dir: &str, config: &str, files: &BTreeMap<String, String>) -> Result<Vec<String>, String> {
    use base64::Engine;
    let exe = agent()?;
    validate_swanctl_conf(config, &format!("{exe} ipsec-updown"))?;
    let swanctl = format!("{dir}/swanctl");
    write_private(&swanctl, "swanctl.conf", config.as_bytes())?;
    for (name, b64) in files {
        if name == "swanctl.conf" || name.ends_with("/swanctl.conf") {
            return Err(msg!("reserved file not allowed: {name}"));
        }
        let body = base64::engine::general_purpose::STANDARD
            .decode(b64.trim())
            .map_err(|e| msg!("{what}: invalid base64: {e}", what = name))?;
        write_private(&swanctl, name, &body)?;
    }
    // Without a CA of its own, trust the system ones (like a browser would).
    let has_ca = std::fs::read_dir(format!("{swanctl}/x509ca")).is_ok_and(|mut d| d.next().is_some());
    if !has_ca {
        std::fs::create_dir_all(format!("{swanctl}/x509ca")).map_err(|e| e.to_string())?;
        if let Ok(entries) = std::fs::read_dir("/usr/share/ca-certificates/mozilla") {
            for e in entries.flatten() {
                let _ = std::os::unix::fs::symlink(e.path(), Path::new(&swanctl).join("x509ca").join(e.file_name()));
            }
        }
    }
    let conf = "# Generated by cefiro-terminal-vm-agent: system plugins, then this gateway's settings.
include /etc/strongswan.d/*.conf

charon {
  # Only what a client needs: no kernel-libipsec (it makes its own TUN
  # device), no HA, DHCP or multicast forecast plugins.
  load = PLUGINS
  install_routes = no
  install_virtual_ip = yes
  install_virtual_ip_on = ipsec0
  plugins {
    resolve {
      file = /run/cefiro-terminal-dns
    }
    vici {
      socket = unix:///run/charon.vici
    }
  }
}

swanctl {
  load = random openssl pem pkcs1 pkcs8 pkcs12 x509 revocation constraints pubkey
}
";
    let conf = conf.replace("PLUGINS", CHARON_PLUGINS);
    write_private(dir, "strongswan.conf", conf.as_bytes())?;
    Ok(vec![exe, "ipsec-run".into(), dir.to_string()])
}

/// The address of the root namespace on the gateway's veth: the next hop
/// to the VPN server, whatever the default route is now.
fn uplink_gateway() -> Result<Ipv4Addr, String> {
    let out = run(&["ip", "-4", "-o", "addr", "show", "dev", "eth0"])?;
    let addr = out
        .split_whitespace()
        .skip_while(|w| *w != "inet")
        .nth(1)
        .and_then(|a| a.split('/').next()?.parse::<Ipv4Addr>().ok())
        .ok_or_else(|| msg!("eth0 has no address"))?;
    Ok(Ipv4Addr::from(u32::from(addr) - 1))
}

/// Keeps the VPN server reachable through the uplink once the default route
/// points at the tunnel.
fn route_to_server(server: &str) -> Result<(), String> {
    match server.parse::<Ipv4Addr>() {
        Ok(ip) => {
            let via = uplink_gateway()?.to_string();
            run(&[
                "ip",
                "route",
                "replace",
                &format!("{ip}/32"),
                "via",
                &via,
                "dev",
                "eth0",
            ])
            .map(drop)
        }
        Err(_) => Ok(()), // IPv6 server: the VM has no IPv6 uplink, nothing to protect
    }
}

fn resolv_conf(servers: &[&str], domain: Option<&str>) -> String {
    let mut s = String::new();
    if let Some(d) = domain {
        let clean: Vec<&str> = d
            .split_whitespace()
            .map(|tok| tok.trim_matches('.'))
            .filter(|tok| {
                !tok.is_empty()
                    && tok
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
            })
            .collect();
        if !clean.is_empty() {
            s += &format!("search {}\n", clean.join(" "));
        }
    }
    for ns in servers {
        if ns.parse::<IpAddr>().is_ok() {
            s += &format!("nameserver {ns}\n");
        }
    }
    s
}

fn marker(up: bool) {
    if up {
        let _ = std::fs::write(UP_MARKER, "");
    } else {
        let _ = std::fs::remove_file(UP_MARKER);
    }
}

/// Split routes of vpnc-script's environment: `PREFIX_N_ADDR`/`_MASKLEN`.
fn split_routes(env: &BTreeMap<String, String>, prefix: &str) -> Vec<String> {
    let n: usize = env.get(prefix).and_then(|n| n.parse().ok()).unwrap_or(0);
    (0..n)
        .filter_map(|i| {
            let addr = env.get(&format!("{prefix}_{i}_ADDR"))?;
            let len = env.get(&format!("{prefix}_{i}_MASKLEN"))?;
            Some(format!("{addr}/{len}"))
        })
        .collect()
}

/// What vpnc-script must do, as `ip` commands and a resolv.conf (pure, for tests).
fn vpnc_plan(env: &BTreeMap<String, String>) -> (Vec<Vec<String>>, Option<String>) {
    let get = |k: &str| env.get(k).map(String::as_str).unwrap_or("");
    let dev = get("TUNDEV");
    let mut cmds: Vec<Vec<String>> = vec![];
    let mut ip = |args: &[&str]| {
        cmds.push(
            std::iter::once("ip")
                .chain(args.iter().copied())
                .map(String::from)
                .collect(),
        )
    };
    let v4 = get("INTERNAL_IP4_ADDRESS");
    // INTERNAL_IP6_NETMASK carries the address with its prefix when set.
    let v6 = match (get("INTERNAL_IP6_NETMASK"), get("INTERNAL_IP6_ADDRESS")) {
        (m, _) if m.contains('/') => m.to_string(),
        (_, a) if !a.is_empty() => format!("{a}/128"),
        _ => String::new(),
    };
    let min_mtu: u32 = if v6.is_empty() { 576 } else { 1280 };
    let mtu_val: u32 = env
        .get("INTERNAL_IP4_MTU")
        .and_then(|s| s.trim().parse::<u32>().ok())
        .filter(|&m| (min_mtu..=9000).contains(&m))
        .unwrap_or(1300);
    let mtu = mtu_val.to_string();
    ip(&["link", "set", "dev", dev, "up", "mtu", &mtu]);
    if !v4.is_empty() {
        ip(&["addr", "replace", &format!("{v4}/32"), "dev", dev]);
    }
    if !v6.is_empty() {
        ip(&["-6", "addr", "replace", &v6, "dev", dev]);
    }
    let dns4: Vec<&str> = get("INTERNAL_IP4_DNS").split_whitespace().collect();
    let dns6: Vec<&str> = get("INTERNAL_IP6_DNS").split_whitespace().collect();
    let inc4 = split_routes(env, "CISCO_SPLIT_INC");
    if inc4.is_empty() {
        if !v4.is_empty() {
            ip(&["route", "replace", "default", "dev", dev]);
        }
    } else {
        for net in &inc4 {
            ip(&["route", "replace", net, "dev", dev]);
        }
        // Ensure pushed DNS servers are reachable via the tunnel in split-tunnel mode.
        for ns in &dns4 {
            if ns.parse::<Ipv4Addr>().is_ok() {
                ip(&["route", "replace", &format!("{ns}/32"), "dev", dev]);
            }
        }
    }
    if !v6.is_empty() {
        let inc6 = split_routes(env, "CISCO_IPV6_SPLIT_INC");
        if inc6.is_empty() {
            ip(&["-6", "route", "replace", "default", "dev", dev]);
        } else {
            for net in &inc6 {
                ip(&["-6", "route", "replace", net, "dev", dev]);
            }
            for ns in &dns6 {
                if ns.parse::<std::net::Ipv6Addr>().is_ok() {
                    ip(&["-6", "route", "replace", &format!("{ns}/128"), "dev", dev]);
                }
            }
        }
    }
    let dns: Vec<&str> = dns4.into_iter().chain(dns6).collect();
    let resolv = (!dns.is_empty()).then(|| resolv_conf(&dns, env.get("CISCO_DEF_DOMAIN").map(String::as_str)));
    (cmds, resolv)
}

/// `cefiro-terminal-vm-agent vpnc-script`: openconnect's `--script`.
pub fn vpnc_script() -> Result<(), String> {
    let env: BTreeMap<String, String> = std::env::vars().collect();
    let reason = env.get("reason").map(String::as_str).unwrap_or("");
    match reason {
        "connect" => {
            if let Some(gw) = env.get("VPNGATEWAY") {
                route_to_server(gw)?;
            }
            let (cmds, resolv) = vpnc_plan(&env);
            for c in &cmds {
                let argv: Vec<&str> = c.iter().map(String::as_str).collect();
                run(&argv)?;
            }
            if let Some(r) = resolv {
                std::fs::write(DNS_FILE, r).map_err(|e| format!("{DNS_FILE}: {e}"))?;
            }
            if !split_routes(&env, "CISCO_SPLIT_EXC").is_empty() {
                println!(
                    "cefiro-terminal-vm-agent: {}",
                    msg!("the tunnel's exclusions (split-exclude) are ignored: the kill switch blocks them")
                );
            }
            marker(true);
            let tunnel = msg!(
                "tunnel up: {} on {}",
                env.get("INTERNAL_IP4_ADDRESS").map_or("-", String::as_str),
                env.get("TUNDEV").map_or("-", String::as_str)
            );
            println!("cefiro-terminal-vm-agent: {tunnel}");
        }
        "reconnect" => {
            if let Some(gw) = env.get("VPNGATEWAY") {
                let _ = route_to_server(gw);
            }
            if env.contains_key("INTERNAL_IP4_ADDRESS") || env.contains_key("INTERNAL_IP6_ADDRESS") {
                let (cmds, resolv) = vpnc_plan(&env);
                for c in &cmds {
                    let argv: Vec<&str> = c.iter().map(String::as_str).collect();
                    let _ = run(&argv);
                }
                if let Some(r) = resolv {
                    let _ = std::fs::write(DNS_FILE, r);
                }
            }
            marker(true);
        }
        "attempt-reconnect" | "disconnect" => {
            marker(false);
            if reason == "disconnect" {
                let _ = std::fs::remove_file(DNS_FILE);
            }
        }
        _ => {} // pre-init and future reasons
    }
    Ok(())
}

static CHARON_PID: AtomicI32 = AtomicI32::new(0);
static LOG_PID: AtomicI32 = AtomicI32::new(0);
static IPSEC_REKEY: AtomicBool = AtomicBool::new(false);

extern "C" fn ipsec_on_term(sig: libc::c_int) {
    let pid = CHARON_PID.load(Ordering::Relaxed);
    if pid > 0 {
        unsafe { libc::kill(pid, sig) };
    }
    let lpid = LOG_PID.load(Ordering::Relaxed);
    if lpid > 0 {
        unsafe { libc::kill(lpid, libc::SIGTERM) };
    }
}

extern "C" fn ipsec_on_rekey(_sig: libc::c_int) {
    IPSEC_REKEY.store(true, Ordering::Relaxed);
}

/// `cefiro-terminal-vm-agent ipsec-run DIR`: PID 1 of an IPsec gateway (inside `nsrun`).
pub fn ipsec_run(args: &[String]) -> Result<(), String> {
    let [dir] = args else {
        return Err("usage: cefiro-terminal-vm-agent ipsec-run DIR".into());
    };
    let id = IPSEC_IF_ID.to_string();
    run(&[
        "ip", "link", "add", "ipsec0", "type", "xfrm", "dev", "eth0", "if_id", &id,
    ])?;
    run(&["ip", "link", "set", "ipsec0", "mtu", "1360", "up"])?;
    let charon = ["/usr/lib/ipsec/charon", "/usr/libexec/ipsec/charon"]
        .into_iter()
        .find(|p| Path::new(p).exists())
        .ok_or_else(|| msg!("charon isn't in the image"))?;
    let mut daemon = std::process::Command::new(charon)
        .env("STRONGSWAN_CONF", format!("{dir}/strongswan.conf"))
        .spawn()
        .map_err(|e| format!("{charon}: {e}"))?;
    let charon_pid = daemon.id() as libc::pid_t;
    CHARON_PID.store(charon_pid, Ordering::Relaxed);
    // PID 1 ignores SIGTERM/SIGINT unless explicit handlers are installed.
    // Use `sigaction` with `sa_flags = 0` (no `SA_RESTART`) so `waitpid` returns
    // `EINTR` on `SIGUSR1` under musl and glibc alike.
    unsafe {
        for (sig, handler) in [
            (libc::SIGTERM, ipsec_on_term as extern "C" fn(libc::c_int)),
            (libc::SIGINT, ipsec_on_term as extern "C" fn(libc::c_int)),
            (libc::SIGUSR1, ipsec_on_rekey as extern "C" fn(libc::c_int)),
        ] {
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler as *const () as libc::sighandler_t;
            sa.sa_flags = 0;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    }
    let start = std::time::Instant::now();
    while !Path::new("/run/charon.vici").exists() {
        if start.elapsed() > std::time::Duration::from_secs(15) || daemon.try_wait().ok().flatten().is_some() {
            let _ = daemon.kill();
            let _ = daemon.wait();
            return Err(msg!("charon didn't start"));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    // charon's own log goes to the gateway log through vici
    if let Ok(log_child) = std::process::Command::new("swanctl")
        .args(["--log", "--uri", "unix:///run/charon.vici"])
        .env("STRONGSWAN_CONF", format!("{dir}/strongswan.conf"))
        .spawn()
    {
        LOG_PID.store(log_child.id() as i32, Ordering::Relaxed);
    }
    let load = std::process::Command::new("swanctl")
        .args(["--load-all", "--uri", "unix:///run/charon.vici", "--file"])
        .arg(format!("{dir}/swanctl/swanctl.conf"))
        .env("SWANCTL_DIR", format!("{dir}/swanctl"))
        .env("STRONGSWAN_CONF", format!("{dir}/strongswan.conf"))
        .status()
        .map_err(|e| format!("swanctl: {e}"))?;
    if !load.success() {
        let _ = daemon.kill();
        let _ = daemon.wait();
        return Err(msg!("swanctl couldn't load the configuration"));
    }
    // Reap all children (we are PID 1 of the gateway's PID namespace) until charon exits.
    loop {
        if IPSEC_REKEY.swap(false, Ordering::Relaxed) {
            let _ = std::process::Command::new("swanctl")
                .args([
                    "--initiate",
                    "--child",
                    "cefiro-terminal",
                    "--uri",
                    "unix:///run/charon.vici",
                ])
                .env("STRONGSWAN_CONF", format!("{dir}/strongswan.conf"))
                .spawn();
        }
        let mut status: libc::c_int = 0;
        let r = unsafe { libc::waitpid(-1, &mut status, 0) };
        if r == charon_pid {
            let lpid = LOG_PID.swap(0, Ordering::Relaxed);
            if lpid > 0 {
                unsafe { libc::kill(lpid, libc::SIGTERM) };
            }
            if libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0 {
                return Ok(());
            }
            return Err(msg!("charon exited ({status})"));
        }
        if r < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            if err.raw_os_error() == Some(libc::ECHILD) {
                return Err(msg!("charon exited"));
            }
        }
    }
}

/// `cefiro-terminal-vm-agent ipsec-updown`: strongSwan's updown hook for one CHILD_SA.
/// Tracks active SAs under `/run/cefiro-terminal-ipsec-sas` so make-before-break
/// reauthentication and multi-TS SAs never drop live routes or the up marker.
pub fn ipsec_updown() -> Result<(), String> {
    let get = |k: &str| std::env::var(k).unwrap_or_default();
    let verb = get("PLUTO_VERB");
    let peer_client = get("PLUTO_PEER_CLIENT");
    let dest = match peer_client.as_str() {
        "0.0.0.0/0" | "::/0" => "default",
        other => other,
    };
    let fam = if peer_client.contains(':') { "-6" } else { "-4" };
    let src = get("PLUTO_MY_SOURCEIP");
    let unique = get("PLUTO_UNIQUEID");
    let sa_key = if unique.is_empty() {
        dest.replace(['/', ':'], "_")
    } else {
        format!("{}_{}", unique.replace(['/', ':'], "_"), dest.replace(['/', ':'], "_"))
    };
    let route_sig = format!("{fam} {dest}");
    let _ = std::fs::create_dir_all(IPSEC_SAS_DIR);
    let sa_file = Path::new(IPSEC_SAS_DIR).join(&sa_key);

    match verb.as_str() {
        v if v.starts_with("up-client") || v.starts_with("up-host") => {
            route_to_server(&get("PLUTO_PEER"))?;
            let mut argv = vec!["ip", fam, "route", "replace", dest, "dev", "ipsec0"];
            if !src.is_empty() && src.contains(':') == peer_client.contains(':') {
                argv.extend(["src", src.as_str()]);
            }
            run(&argv)?;
            let _ = std::fs::write(&sa_file, &route_sig);
            marker(true);
            println!(
                "cefiro-terminal-vm-agent: {}",
                msg!("IPsec tunnel up: {peer_client} through ipsec0 ({src})")
            );
        }
        v if v.starts_with("down-client") || v.starts_with("down-host") => {
            let _ = std::fs::remove_file(&sa_file);
            let mut still_has_route = false;
            let mut any_active = false;
            if let Ok(entries) = std::fs::read_dir(IPSEC_SAS_DIR) {
                for entry in entries.flatten() {
                    if let Ok(sig) = std::fs::read_to_string(entry.path()) {
                        any_active = true;
                        if sig.trim() == route_sig {
                            still_has_route = true;
                        }
                    }
                }
            }
            if !still_has_route {
                let _ = run(&["ip", fam, "route", "del", dest, "dev", "ipsec0"]);
            }
            if !any_active {
                marker(false);
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    #[test]
    fn openconnect_command_lines() {
        let none = crate::proto::OpenconnectOptions::default();
        let oc = |protocol, server, user, password, servercert, cookie| Openconnect {
            protocol,
            server,
            user,
            password,
            servercert,
            cookie,
            options: &none,
            ..Default::default()
        };
        let (argv, stdin) = openconnect_argv(&oc("gp", "vpn.example", "ana", "s3cr", "", "")).unwrap();
        assert!(argv.contains(&"--protocol=gp".to_string()));
        assert!(argv.contains(&"--user=ana".to_string()));
        assert!(argv.contains(&"--passwd-on-stdin".to_string()));
        assert_eq!(argv.last().unwrap(), "vpn.example");
        assert_eq!(stdin.as_deref(), Some("s3cr"));
        // Without user, password must not be piped blindly (openconnect asks Username first).
        let (argv_nouser, stdin_nouser) = openconnect_argv(&oc("gp", "vpn.example", "", "s3cr", "", "")).unwrap();
        assert!(!argv_nouser.contains(&"--passwd-on-stdin".to_string()));
        assert!(stdin_nouser.is_none());
        let (argv, stdin) = openconnect_argv(&oc("anyconnect", "vpn", "ana", "pw", "pin-sha256:x", "COOKIE")).unwrap();
        assert!(argv.contains(&"--cookie-on-stdin".to_string()));
        assert!(!argv.iter().any(|a| a.starts_with("--user")));
        assert!(argv.contains(&"--servercert=pin-sha256:x".to_string()));
        assert_eq!(stdin.as_deref(), Some("COOKIE"));
        // SAML in the Mac's browser: openconnect runs the agent as its browser
        // and gets no password.
        let saml = Openconnect {
            saml: true,
            ..oc("anyconnect", "vpn", "ana", "pw", "", "")
        };
        let (argv, stdin) = openconnect_argv(&saml).unwrap();
        assert!(argv.iter().any(|a| a.starts_with("--external-browser=")));
        assert!(!argv.contains(&"--passwd-on-stdin".to_string()) && stdin.is_none());
        assert!(openconnect_argv(&oc("ssh", "vpn", "", "", "", "")).is_err());
        assert!(openconnect_argv(&oc("gp", "--script=x", "", "", "", "")).is_err());
        assert!(openconnect_argv(&oc("gp", "vpn", "ana", "pw\nnext", "", "")).is_err());

        // Options: flags before `--`, secrets in private files.
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-oc-{}", std::process::id()));
        let dir = dir.to_str().unwrap();
        let opts = crate::proto::OpenconnectOptions {
            os: "win".into(),
            useragent: "PAN GlobalProtect".into(),
            no_dtls: true,
            mtu: 1300,
            token_mode: "totp".into(),
            token_secret: "JBSWY3DPEHPK3PXP".into(),
            cert: "UDEy".into(),
            cert_password: "k".into(),
            ..Default::default()
        };
        let o = Openconnect {
            options: &opts,
            dir,
            ..oc("gp", "vpn", "ana", "pw", "", "")
        };
        let (argv, _) = openconnect_argv(&o).unwrap();
        let sep = argv.iter().position(|a| a == "--").unwrap();
        for flag in [
            "--os=win".to_string(),
            "--useragent=PAN GlobalProtect".into(),
            "--no-dtls".into(),
            "--mtu=1300".into(),
            "--token-mode=totp".into(),
            format!("--token-secret=@{dir}/token-secret"),
            format!("--certificate={dir}/client-cert"),
            format!("--config={dir}/openconnect.conf"),
        ] {
            let i = argv
                .iter()
                .position(|a| *a == flag)
                .unwrap_or_else(|| panic!("{flag}: {argv:?}"));
            assert!(i < sep);
        }
        assert!(!argv.iter().any(|a| a.contains("JBSWY3DPEHPK3PXP")));
        assert!(!argv.iter().any(|a| a.contains("--key-password")));
        assert_eq!(std::fs::read(format!("{dir}/client-cert")).unwrap(), b"P12");
        assert_eq!(
            std::fs::read_to_string(format!("{dir}/openconnect.conf")).unwrap(),
            "key-password=k\n"
        );
        assert_eq!(
            std::fs::read_to_string(format!("{dir}/token-secret")).unwrap(),
            "JBSWY3DPEHPK3PXP"
        );
        // The counter, once openconnect has rewritten a HOTP token's file.
        assert_eq!(hotp_counter(dir), None, "not for TOTP");
        let hotp = crate::proto::OpenconnectOptions {
            token_mode: "hotp".into(),
            token_secret: "base32:JBSWY3DPEHPK3PXP".into(),
            ..Default::default()
        };
        let (argv, _) = openconnect_argv(&Openconnect {
            options: &hotp,
            dir,
            ..oc("anyconnect", "vpn", "ana", "pw", "", "")
        })
        .unwrap();
        let file = argv
            .iter()
            .find_map(|a| a.strip_prefix("--token-secret=@"))
            .expect("the token's file");
        assert_eq!(hotp_counter(dir), None, "no code used yet");
        std::fs::write(file, "base32:JBSWY3DPEHPK3PXP,12").unwrap();
        assert_eq!(hotp_counter(dir), Some(12));
        let bad = crate::proto::OpenconnectOptions {
            os: "beos".into(),
            ..Default::default()
        };
        assert!(
            openconnect_argv(&Openconnect {
                options: &bad,
                dir,
                ..oc("gp", "vpn", "", "", "", "")
            })
            .is_err()
        );
        let bad = crate::proto::OpenconnectOptions {
            token_mode: "totp".into(),
            token_secret: "x".into(),
            ..Default::default()
        };
        assert!(openconnect_argv(&oc("gp", "vpn", "", "", "", "")).is_ok());
        assert!(
            openconnect_argv(&Openconnect {
                options: &bad,
                dir: "",
                ..oc("gp", "vpn", "", "", "", "")
            })
            .is_err(),
            "files need a directory"
        );
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn validates_swanctl_conf_strictly() {
        let allowed = "/usr/sbin/cefiro-terminal-vm-agent ipsec-updown";
        let ok = "connections {\n  cefiro-terminal {\n    version = 2\n    remote_addrs = vpn.example\n    children {\n      cefiro-terminal {\n        remote_ts = 0.0.0.0/0\n        updown = /usr/sbin/cefiro-terminal-vm-agent ipsec-updown\n      }\n    }\n  }\n}\nsecrets {\n  pkcs12-cefiro-terminal {\n    file = client.p12\n    secret = \"0sMHhzZWNyZXQ=\"\n  }\n}\n";
        assert!(validate_swanctl_conf(ok, allowed).is_ok());
        assert!(validate_swanctl_conf("connections { c { children { x { updown = /bin/sh } } } }", allowed).is_err());
        assert!(validate_swanctl_conf("secrets { s { secret = \"a#b\" updown = /bin/sh } }", allowed).is_err());
        assert!(validate_swanctl_conf("connections { c { up\\\ndown = /bin/sh } }", allowed).is_err());
        assert!(validate_swanctl_conf("include /etc/shadow\n", allowed).is_err());
        assert!(validate_swanctl_conf("secrets { s { file = ../shadow } }", allowed).is_err());
        assert!(
            validate_swanctl_conf(
                "connections { c { updown = /usr/sbin/cefiro-terminal-vm-agent ipsec-updown } }",
                allowed
            )
            .is_err()
        );
    }

    /// The check reads no less than strongSwan does: nothing it takes for
    /// part of a value is a statement to charon.
    #[test]
    fn swanctl_conf_is_read_like_strongswan_reads_it() {
        let allowed = "/usr/sbin/cefiro-terminal-vm-agent ipsec-updown";
        let conn = |body: &str| validate_swanctl_conf(&format!("connections {{\n  c {{\n{body}\n  }}\n}}\n"), allowed);
        let child = |body: &str| conn(&format!("children {{\n  x {{\n{body}\n  }}\n}}"));
        let secret = |body: &str| validate_swanctl_conf(&format!("secrets {{\n  s {{\n{body}\n  }}\n}}\n"), allowed);
        assert!(conn("version = 2 # IKEv2\nremote_addrs = vpn.example, 2001:db8::1").is_ok());
        assert!(conn("local { auth = eap }").is_ok(), "a section may close on the line");
        // A value ends with its line, and what follows is a statement.
        let refused = conn("version = 2\ninclude /etc/shadow").unwrap_err();
        assert!(refused.contains("include"), "{refused}");
        assert!(conn("version = 2\r\n\tinclude /etc/shadow").is_err());
        assert!(conn("version = 2 # x\ninclude /etc/shadow").is_err());
        assert!(conn("version = 2\n3").is_err());
        assert!(conn("version =\n2").is_err());
        assert!(conn("version\n= 2").is_err());
        assert!(conn("version = 2 include /etc/shadow").is_err(), "nor inside a value");
        assert!(conn("version = include").is_err());
        // Single quotes don't make a string, and a backslash doesn't join lines.
        assert!(conn("remote_addrs = 'a\ninclude /etc/shadow\nversion = b'").is_err());
        assert!(child("esp_proposals = 'a\nupdown = /bin/sh #'").is_err());
        assert!(conn("remote_addrs = a\\\ninclude /etc/shadow").is_err());
        assert!(conn("remote_addrs = a\\ b").is_err());
        // What would start something else in the middle of a value.
        assert!(conn("version = 2 mobike = no").is_err());
        assert!(conn("proposals = a children {\n}").is_err());
        assert!(conn("remote_addrs = a=b").is_err());
        // A string holds anything, over several lines too, with its two escapes.
        assert!(secret("secret = \"it's #1 {a} = b \\\\ \\\"c\\\"\nupdown = /bin/sh\"").is_ok());
        assert!(secret("id = \"a\" b \"c d\"").is_ok());
        // An escape strongSwan would turn into a line break.
        assert!(secret("secret = \"a\\nb\"").is_err());
        assert!(secret("secret = \"a\\\nb\"").is_err());
        assert!(secret("secret = \"a").is_err());
        assert!(secret("file = \"../shadow\"").is_err());
        // Names: bare, and without what refers to other sections.
        assert!(validate_swanctl_conf("connections {\n  c : connections.d {\n  }\n}\n", allowed).is_err());
        assert!(validate_swanctl_conf("connections {\n  c:connections.d {\n  }\n}\n", allowed).is_err());
        assert!(validate_swanctl_conf("connections {\n  a.b {\n  }\n}\n", allowed).is_err());
        assert!(validate_swanctl_conf("\"connections\" {\n}\n", allowed).is_err());
        assert!(conn("\"version\" = 2").is_err());
        // Control characters.
        assert!(conn("version = 2\u{c}include /etc/shadow").is_err());
        assert!(conn("version = 2\0").is_err());
    }

    /// What the typed settings turn into passes the check, whatever was typed in them.
    #[test]
    fn swanctl_conf_from_typed_settings_passes_the_check() {
        use crate::proto::shared::ipsec::{Auth, Spec, UPDOWN, swanctl};
        let odd = "it's \"a\" #b {c} = d\\e";
        let p12 = "Q0VSVA==".to_string();
        let auths = [
            Auth::Eap {
                user: odd.into(),
                password: odd.into(),
            },
            Auth::Certificate {
                id: odd.into(),
                p12: p12.clone(),
                password: odd.into(),
            },
            Auth::Psk { secret: "0xabc".into() },
            Auth::CertificateEap {
                id: odd.into(),
                p12,
                p12_password: odd.into(),
                user: odd.into(),
                password: odd.into(),
            },
            Auth::Xauth {
                psk: odd.into(),
                user: odd.into(),
                password: odd.into(),
            },
        ];
        for auth in auths {
            let spec = Spec {
                server: "vpn.example".into(),
                remote_id: odd.into(),
                local_id: odd.into(),
                auth,
                ike: vec!["aes256-sha256-modp2048".into(), "default".into()],
                esp: vec!["aes256gcm16".into()],
                dpd: 10,
                no_mobike: true,
                routes: vec!["10.0.0.0/8".into(), "fd00::/8".into()],
                ca: vec![],
            };
            let made = swanctl(&spec, UPDOWN).unwrap();
            assert_eq!(validate_swanctl_conf(&made.config, UPDOWN), Ok(()), "{}", made.config);
        }
    }

    #[test]
    fn vpnc_full_tunnel() {
        let (cmds, resolv) = vpnc_plan(&env(&[
            ("TUNDEV", "tun0"),
            ("INTERNAL_IP4_ADDRESS", "10.77.0.5"),
            ("INTERNAL_IP4_MTU", "1400"),
            ("INTERNAL_IP4_DNS", "10.77.0.1 10.77.0.2"),
            ("CISCO_DEF_DOMAIN", "corp.example\nnameserver 6.6.6.6"),
        ]));
        let flat: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(flat[0], "ip link set dev tun0 up mtu 1400");
        assert!(flat.contains(&"ip addr replace 10.77.0.5/32 dev tun0".into()));
        assert!(flat.contains(&"ip route replace default dev tun0".into()));
        let r = resolv.unwrap();
        assert!(!r.contains("\nnameserver 6.6.6.6"));
        assert!(r.contains("nameserver 10.77.0.1\nnameserver 10.77.0.2\n"));
    }

    #[test]
    fn vpnc_split_tunnel() {
        let (cmds, resolv) = vpnc_plan(&env(&[
            ("TUNDEV", "tun0"),
            ("INTERNAL_IP4_ADDRESS", "10.77.0.5"),
            ("INTERNAL_IP4_MTU", ""),
            ("INTERNAL_IP4_DNS", "10.77.0.53"),
            ("CISCO_SPLIT_INC", "2"),
            ("CISCO_SPLIT_INC_0_ADDR", "10.0.0.0"),
            ("CISCO_SPLIT_INC_0_MASKLEN", "8"),
            ("CISCO_SPLIT_INC_1_ADDR", "192.168.5.0"),
            ("CISCO_SPLIT_INC_1_MASKLEN", "24"),
            ("INTERNAL_IP6_NETMASK", "fd00::5/64"),
        ]));
        let flat: Vec<String> = cmds.iter().map(|c| c.join(" ")).collect();
        assert_eq!(flat[0], "ip link set dev tun0 up mtu 1300");
        assert!(flat.contains(&"ip route replace 10.0.0.0/8 dev tun0".into()));
        assert!(flat.contains(&"ip route replace 192.168.5.0/24 dev tun0".into()));
        assert!(flat.contains(&"ip route replace 10.77.0.53/32 dev tun0".into()));
        assert!(!flat.iter().any(|c| c == "ip route replace default dev tun0"));
        assert!(flat.contains(&"ip -6 addr replace fd00::5/64 dev tun0".into()));
        assert_eq!(resolv.as_deref(), Some("nameserver 10.77.0.53\n"));
    }

    #[test]
    fn private_files() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-clients-{}", std::process::id()));
        let dir = dir.to_str().unwrap();
        let none = crate::proto::FortiOptions::default();
        write_private(dir, "x509ca/ca.pem", b"x").unwrap();
        assert!(write_private(dir, "../etc/passwd", b"x").is_err());
        assert!(write_private(dir, "/etc/passwd", b"x").is_err());
        assert!(write_private(dir, "a//b", b"x").is_err());
        let (argv, stdin) =
            openfortivpn_argv(dir, "fw.example:10443", "ana", "pw", &["ab:12".into()], "", &none).unwrap();
        assert!(stdin.is_none());
        assert_eq!(argv[0], "openfortivpn");
        let conf = std::fs::read_to_string(format!("{dir}/openfortivpn.conf")).unwrap();
        assert!(conf.contains("host = fw.example\nport = 10443\n"));
        assert!(conf.contains("trusted-cert = ab12\n"));
        assert_eq!(split_host_port("[2001:db8::1]:8443", "443"), ("2001:db8::1", "8443"));
        assert_eq!(split_host_port("2001:db8::1", "443"), ("2001:db8::1", "443"));
        assert!(openfortivpn_argv(dir, "fw", "ana\nhost = evil", "", &[], "", &none).is_err());
        // SAML: the session cookie on stdin, and no user nor password in the file.
        let (argv, stdin) = openfortivpn_argv(dir, "fw", "ana", "pw", &[], "SVPNCOOKIE=abc", &none).unwrap();
        assert!(argv.contains(&"--cookie-on-stdin".to_string()));
        assert_eq!(stdin.as_deref(), Some("SVPNCOOKIE=abc\n"));
        let conf = std::fs::read_to_string(format!("{dir}/openfortivpn.conf")).unwrap();
        assert!(!conf.contains("username") && !conf.contains("password"));
        assert!(openfortivpn_argv(dir, "fw", "", "", &[], "a\nb", &none).is_err());
        let opts = crate::proto::FortiOptions {
            realm: "staff".into(),
            user_cert: "Q0VSVA==".into(),
            user_key: "S0VZ".into(),
            min_tls: "1.2".into(),
            seclevel_1: true,
            no_ftm_push: true,
            ..Default::default()
        };
        openfortivpn_argv(dir, "fw", "ana", "pw", &[], "", &opts).unwrap();
        let conf = std::fs::read_to_string(format!("{dir}/openfortivpn.conf")).unwrap();
        for l in [
            "realm = staff\n".to_string(),
            format!("user-cert = {dir}/user-cert.pem\n"),
            format!("user-key = {dir}/user-key.pem\n"),
            "min-tls = 1.2\n".into(),
            "seclevel-1 = 1\n".into(),
            "no-ftm-push = 1\n".into(),
        ] {
            assert!(conf.contains(&l), "{l}: {conf}");
        }
        assert!(!conf.contains("insecure-ssl"));
        assert_eq!(std::fs::read_to_string(format!("{dir}/user-key.pem")).unwrap(), "KEY");
        let bad = crate::proto::FortiOptions {
            realm: "a\nhost = evil".into(),
            ..Default::default()
        };
        assert!(openfortivpn_argv(dir, "fw", "", "", &[], "", &bad).is_err());
        let bad = crate::proto::FortiOptions {
            user_cert: "Q0VSVA==".into(),
            ..Default::default()
        };
        assert!(openfortivpn_argv(dir, "fw", "", "", &[], "", &bad).is_err());
        assert!(
            validate_swanctl_conf("include /etc/shadow", "/usr/sbin/cefiro-terminal-vm-agent ipsec-updown").is_err()
        );
        assert!(validate_swanctl_conf("updown = /bin/sh", "/usr/sbin/cefiro-terminal-vm-agent ipsec-updown").is_err());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn fortigate_routes_wait_for_openfortivpn() {
        assert!(!has_tunnel_routes(""));
        assert!(!has_tunnel_routes(
            "169.254.2.1 proto kernel scope link src 10.212.134.200 \n"
        ));
        assert!(has_tunnel_routes(
            "10.0.0.0/8 scope link \n169.254.2.1 proto kernel scope link src 10.212.134.200 \n"
        ));
        assert!(has_tunnel_routes("default scope link \n"));
    }
}
