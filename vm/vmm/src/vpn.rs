//! VPN configurations as the user imports them, turned into the agent's
//! `gw_up` requests.
//!
//! - WireGuard: a wg-quick `.conf`, passed as is.
//! - OpenVPN: a `.ovpn`. Files it names (`ca`, `cert`, `key`, `tls-auth`…)
//!   are inlined when importing, so the configuration is self-contained and
//!   can live in the Keychain. `auth-user-pass` is answered with the user and
//!   password Cefiro Terminal keeps, through a file only the gateway sees.
//!   What is allowed is decided by the rules the agent checks too
//!   ([`proto::ovpn`]).
//! - openconnect (Cisco AnyConnect, GlobalProtect, Ivanti/Pulse, Fortinet…)
//!   and openfortivpn: server, user and password; the client asks for OTP
//!   codes while connecting.
//! - IPsec (IKEv2, IKEv1 with XAuth): typed settings ([`proto::ipsec::Spec`])
//!   that the agent turns into a swanctl.conf for the gateway's own charon;
//!   agents of protocol 1 get that file made here, by the same code.
//!
//! Errors are [`VpnError`]s: an English `msg!` text (the app translates it
//! with `vm_text`) and the [`VpnField`] it is about, so the gateway editor
//! opens that section and focuses the field.

pub use cefiro_terminal_vm_proto as proto;
pub use proto::{Field as VpnField, Invalid as VpnError, PeerField};

use proto::ovpn;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

const MAX_INLINE_FILE_BYTES: u64 = 1 << 20;

fn config_error(message: String) -> VpnError {
    VpnError::new(VpnField::Config, message)
}

fn one_line(field: VpnField, v: &str) -> Result<(), VpnError> {
    proto::one_line(field, v)
}

/// Reads an external file referenced by a `.ovpn`, confined strictly within `dir`
/// (rejecting absolute paths, `..`, symlink escapes, oversized files and `</` tags).
fn read_confined_ovpn_file(dir: &Path, file: &str) -> Result<String, VpnError> {
    let bytes = read_confined_ovpn_bytes(dir, file)?;
    let body = String::from_utf8(bytes).map_err(|_| config_error(msg!("{file} isn't a text file")))?;
    if body.contains("</") {
        return Err(config_error(msg!("the file {file} has an invalid closing tag `</`")));
    }
    Ok(body)
}

/// The bytes of a file a `.ovpn` names, confined like [`read_confined_ovpn_file`].
fn read_confined_ovpn_bytes(dir: &Path, file: &str) -> Result<Vec<u8>, VpnError> {
    let rel = Path::new(file);
    if file.is_empty()
        || rel.is_absolute()
        || file.starts_with('~')
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
    {
        return Err(config_error(msg!(
            "path not allowed in the OpenVPN configuration: {file}"
        )));
    }
    let io = |e: std::io::Error, what: &str| config_error(format!("{what}: {e}"));
    let base = std::fs::canonicalize(dir).map_err(|e| io(e, &dir.display().to_string()))?;
    let target = std::fs::canonicalize(dir.join(rel)).map_err(|e| io(e, file))?;
    if !target.starts_with(&base) {
        return Err(config_error(msg!(
            "the file {file} points outside the folder of the .ovpn and won't be read"
        )));
    }
    let meta = std::fs::metadata(&target).map_err(|e| io(e, file))?;
    if meta.len() > MAX_INLINE_FILE_BYTES {
        return Err(config_error(msg!("the file {file} is over the 1 MiB limit")));
    }
    std::fs::read(&target).map_err(|e| io(e, file))
}

/// The error for a file a pasted configuration names.
fn outside_file(file: &str) -> VpnError {
    config_error(msg!(
        "the configuration refers to the outside file “{file}”: import the .ovpn from its folder instead of pasting it"
    ))
}

/// Inlines the files a `.ovpn` refers to (relative to `dir`, when importing
/// from disk). Pass `dir = None` when pasting from the clipboard so external
/// host files are never read. Also returns the user and password of an
/// `auth-user-pass FILE`, if it names one.
pub fn inline_ovpn(text: &str, dir: Option<&Path>) -> Result<(String, Option<(String, String)>), VpnError> {
    let mut out = String::with_capacity(text.len());
    let mut creds = None;
    let mut in_tag: Option<String> = None;
    for line in ovpn::without_bom(text).lines() {
        if let Some(tag) = &in_tag {
            out.push_str(line);
            out.push('\n');
            if ovpn::closes_tag(line, tag).map_err(refused)? {
                in_tag = None;
            }
            continue;
        }
        let words = ovpn::tokenize(line).map_err(refused)?;
        if let Some(tag) = ovpn::opens_tag(&words).map_err(refused)? {
            in_tag = Some(tag);
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let Some(directive) = ovpn::directive(&words) else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        if ovpn::INLINE.contains(&directive.as_str())
            && let Some(file) = words.get(1)
            && file != "[inline]"
        {
            let Some(base) = dir else {
                return Err(outside_file(file));
            };
            let body = read_confined_ovpn_file(base, file)?;
            out.push_str(&format!("<{directive}>\n{}\n</{directive}>\n", body.trim_end()));
            if (directive == "tls-auth" || directive == "secret")
                && let Some(dirn) = words.get(2)
            {
                out.push_str(&format!("key-direction {dirn}\n"));
            }
            continue;
        }
        // A PKCS#12 bundle (pfSense and others export it as a file) is binary:
        // OpenVPN takes it inline in base64.
        if directive == "pkcs12"
            && let Some(file) = words.get(1)
            && file != "[inline]"
        {
            let Some(base) = dir else {
                return Err(outside_file(file));
            };
            use base64::Engine;
            let body = base64::engine::general_purpose::STANDARD.encode(read_confined_ovpn_bytes(base, file)?);
            out.push_str("<pkcs12>\n");
            for chunk in body.as_bytes().chunks(64) {
                out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
                out.push('\n');
            }
            out.push_str("</pkcs12>\n");
            continue;
        }
        if directive == "auth-user-pass"
            && let Some(file) = words.get(1)
        {
            if let Some(base) = dir
                && let Ok(body) = read_confined_ovpn_file(base, file)
            {
                let mut l = body.lines();
                if let (Some(u), Some(p)) = (l.next(), l.next()) {
                    creds = Some((u.to_string(), p.to_string()));
                }
            }
            out.push_str("auth-user-pass\n");
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    Ok((out, creds))
}

/// Whether the server asks for a user and password.
pub fn ovpn_needs_password(config: &str) -> bool {
    let mut in_tag: Option<String> = None;
    for line in ovpn::without_bom(config).lines() {
        if let Some(tag) = &in_tag {
            if ovpn::closes_tag(line, tag).unwrap_or(false) {
                in_tag = None;
            }
            continue;
        }
        let words = ovpn::tokenize(line).unwrap_or_default();
        if let Ok(Some(tag)) = ovpn::opens_tag(&words) {
            in_tag = Some(tag);
            continue;
        }
        if ovpn::directive(&words).as_deref() == Some("auth-user-pass") {
            return true;
        }
    }
    false
}

/// The servers a configuration connects to (host, port and protocol of each
/// `remote`), sorted: a password saved for some isn't for others.
pub fn ovpn_servers(config: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_tag: Option<String> = None;
    for line in ovpn::without_bom(config).lines() {
        if let Some(tag) = &in_tag {
            if ovpn::closes_tag(line, tag).unwrap_or(false) {
                in_tag = None;
            }
            continue;
        }
        let words = ovpn::tokenize(line).unwrap_or_default();
        if let Ok(Some(tag)) = ovpn::opens_tag(&words) {
            in_tag = Some(tag);
            continue;
        }
        if ovpn::directive(&words).as_deref() == Some("remote") {
            out.push(words[1..].join(" ").to_lowercase());
        }
    }
    out.sort();
    out.dedup();
    out
}

fn refused(v: ovpn::Violation) -> VpnError {
    config_error(v.message())
}

/// Sanitizes an OpenVPN config with the rules the agent checks
/// ([`ovpn::check_guest`]): refuses directives that run commands or read
/// files, removes hooks and logging that Cefiro Terminal does itself
/// ([`ovpn::STRIPPED`]), and optionally rewrites `auth-user-pass` to
/// `auth-user-pass auth.txt`. Whatever it returns, the agent accepts.
pub fn sanitize_ovpn(config: &str, with_auth_file: bool) -> Result<String, VpnError> {
    let mut out = String::with_capacity(config.len());
    let mut in_tag: Option<String> = None;
    for line in ovpn::without_bom(config).lines() {
        if let Some(tag) = &in_tag {
            out.push_str(line);
            out.push('\n');
            if ovpn::closes_tag(line, tag).map_err(refused)? {
                in_tag = None;
            }
            continue;
        }
        let words = ovpn::tokenize(line).map_err(refused)?;
        if let Some(tag) = ovpn::opens_tag(&words).map_err(refused)? {
            in_tag = Some(tag);
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let long = line.len() > ovpn::MAX_LINE;
        let Some(directive) = ovpn::directive(&words) else {
            // OpenVPN would stop at a comment that long.
            if !long {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        };
        if long {
            return Err(refused(ovpn::Violation::LongLine));
        }
        if ovpn::is_connection_tag(&words) {
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if ovpn::is_forbidden(&directive, &words) {
            return Err(config_error(ovpn::Violation::Forbidden(directive).message()));
        }
        if ovpn::names_outside_file(&directive, &words) {
            return Err(config_error(msg!(
                "the directive `{directive}` with an outside file isn't allowed: import the .ovpn again from its folder"
            )));
        }
        if ovpn::STRIPPED.contains(&directive.as_str()) {
            continue;
        }
        if directive == "auth-user-pass" {
            if with_auth_file {
                out.push_str(&format!("auth-user-pass {}\n", ovpn::AUTH_FILE));
            } else {
                out.push_str("auth-user-pass\n");
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if let Some(tag) = in_tag {
        return Err(config_error(ovpn::Violation::UnclosedTag(tag).message()));
    }
    Ok(out)
}

/// The `vpn` object of a `gw_up` request for an OpenVPN configuration.
pub fn openvpn_request(config: &str, user: &str, password: &str) -> Result<Value, VpnError> {
    one_line(VpnField::User, user)?;
    one_line(VpnField::Password, password)?;
    if !ovpn_needs_password(config) {
        let clean = sanitize_ovpn(config, false)?;
        return Ok(json!({ "type": "openvpn", "config": clean }));
    }
    if user.is_empty() {
        return Err(VpnError::new(
            VpnField::User,
            msg!("the OpenVPN server asks for a user and password: type them in the gateway"),
        ));
    }
    let clean = sanitize_ovpn(config, true)?;
    Ok(json!({
        "type": "openvpn",
        "config": clean,
        "files": { "auth.txt": format!("{user}\n{password}\n") },
    }))
}

/// openconnect protocols, as openconnect names them, with their labels.
pub const OPENCONNECT_PROTOCOLS: &[(&str, &str)] = &[
    ("anyconnect", "Cisco AnyConnect"),
    ("gp", "GlobalProtect"),
    ("pulse", "Ivanti / Pulse"),
    ("nc", "Juniper"),
    ("fortinet", "Fortinet"),
    ("f5", "F5"),
    ("array", "Array"),
];

/// The `vpn` object of a `gw_up` request for openconnect.
pub fn openconnect_request(
    protocol: &str,
    server: &str,
    user: &str,
    password: &str,
    authgroup: &str,
) -> Result<Value, VpnError> {
    if !OPENCONNECT_PROTOCOLS.iter().any(|(p, _)| *p == protocol) {
        return Err(VpnError::new(VpnField::Protocol, msg!("unknown protocol: {protocol}")));
    }
    if server.trim().is_empty() {
        return Err(VpnError::new(VpnField::Server, msg!("the VPN server is missing")));
    }
    for (field, v) in [
        (VpnField::Server, server),
        (VpnField::User, user),
        (VpnField::Password, password),
        (VpnField::Group, authgroup),
    ] {
        one_line(field, v)?;
    }
    Ok(json!({
        "type": "openconnect",
        "protocol": protocol,
        "server": server.trim(),
        "user": user.trim(),
        "password": password,
        "authgroup": authgroup.trim(),
    }))
}

/// Turns an openconnect request into a single sign-on one (Cisco SAML in
/// the Mac's browser, see [`crate::saml`]): no password goes to the VM.
pub fn openconnect_saml(mut req: Value) -> Result<Value, VpnError> {
    if req["protocol"] != "anyconnect" {
        return Err(VpnError::new(
            VpnField::Protocol,
            msg!("single sign-on in the browser is only available for Cisco AnyConnect"),
        ));
    }
    if let Some(o) = req.as_object_mut() {
        o.remove("password");
        o.insert("saml".into(), Value::Bool(true));
    }
    Ok(req)
}

/// The `vpn` object of a `gw_up` request for openfortivpn. `trusted_cert`
/// holds SHA-256 digests of server certificates, separated by commas or spaces.
pub fn openfortivpn_request(server: &str, user: &str, password: &str, trusted_cert: &str) -> Result<Value, VpnError> {
    if server.trim().is_empty() {
        return Err(VpnError::new(VpnField::Server, msg!("the VPN server is missing")));
    }
    for (field, v) in [
        (VpnField::Server, server),
        (VpnField::User, user),
        (VpnField::Password, password),
    ] {
        one_line(field, v)?;
    }
    let mut certs: Vec<String> = Vec::new();
    for raw in trusted_cert
        .split([',', ' ', '\n', '\r', '\t'])
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        if !raw.chars().all(|ch| ch.is_ascii_hexdigit() || ch == ':') {
            return Err(VpnError::new(
                VpnField::ServerCert,
                msg!("invalid certificate fingerprint: {raw}"),
            ));
        }
        let hex: String = raw.chars().filter(|&ch| ch != ':').collect();
        if hex.len() != 64 {
            let n = hex.len();
            return Err(VpnError::new(
                VpnField::ServerCert,
                msg!("the SHA-256 fingerprint must have 64 hex digits (it has {n}): {raw}"),
            ));
        }
        certs.push(hex.to_ascii_lowercase());
    }
    Ok(json!({
        "type": "openfortivpn",
        "server": server.trim(),
        "user": user.trim(),
        "password": password,
        "trusted_cert": certs,
    }))
}

/// How an IPsec gateway proves who it is.
pub enum IpsecAuth<'a> {
    /// EAP (MSCHAPv2 and the other methods charon negotiates) with a user and password.
    Eap { user: &'a str, password: &'a str },
    /// A client certificate and key in a PKCS#12 file; `id` is the identity
    /// in the certificate (its subject or an e-mail/DNS name in it).
    Certificate {
        id: &'a str,
        p12: &'a [u8],
        password: &'a str,
    },
    /// IKEv2 with a pre-shared key on both sides (macOS "Shared secret").
    Psk { secret: &'a str },
    /// IKEv2 with a client certificate and then EAP (two authentication
    /// rounds), for servers that ask for both.
    CertificateEap {
        id: &'a str,
        p12: &'a [u8],
        p12_password: &'a str,
        user: &'a str,
        password: &'a str,
    },
    /// IKEv1 with a group pre-shared key plus XAuth user and password: what
    /// macOS calls "Cisco IPSec" (ASA, Meraki, many firewalls). The group
    /// name is [`IpsecOptions::local_id`].
    Xauth {
        psk: &'a str,
        user: &'a str,
        password: &'a str,
    },
}

/// Settings of an IPsec gateway beyond server and credentials, as the
/// strongSwan app and the macOS VPN settings offer them. The default
/// produces the swanctl.conf of earlier versions, byte for byte.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct IpsecOptions {
    /// IKEv1 with XAuth (Cisco IPSec) instead of IKEv2.
    #[serde(skip_serializing_if = "is_false")]
    pub ikev1: bool,
    /// IKEv2 with a pre-shared key instead of EAP or a certificate.
    #[serde(skip_serializing_if = "is_false")]
    pub psk: bool,
    /// IKEv2 with a certificate and then user and password (EAP).
    #[serde(skip_serializing_if = "is_false")]
    pub cert_eap: bool,
    /// Our identity (EAP, PSK) or the group name (IKEv1).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub local_id: String,
    /// IKE proposals (`aes256-sha256-modp2048,…`); empty: strongSwan's.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub ike: String,
    /// ESP proposals; empty: strongSwan's.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub esp: String,
    /// Dead peer detection interval in seconds (0: 30 s).
    #[serde(skip_serializing_if = "is_zero")]
    pub dpd: u32,
    /// Turn MOBIKE off (some servers break when the client's address changes).
    #[serde(skip_serializing_if = "is_false")]
    pub no_mobike: bool,
    /// Networks sent through the tunnel (`10.0.0.0/8, 192.168.1.0/24`);
    /// empty: everything.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub routes: String,
}

impl IpsecOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// The typed settings of an IPsec gateway, as the agent takes them (`vpn.spec`).
/// `remote_id` defaults to the server name (any, with a pre-shared key);
/// `ca_pem` replaces the system CAs.
pub fn ipsec_spec(
    server: &str,
    remote_id: &str,
    auth: &IpsecAuth,
    ca_pem: Option<&str>,
    opts: &IpsecOptions,
) -> Result<proto::ipsec::Spec, VpnError> {
    use base64::Engine;
    use proto::ipsec::Auth;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let s = |v: &str| v.to_string();
    let ca = match ca_pem.filter(|c| !c.trim().is_empty()) {
        Some(pem) => {
            let certs = proto::ipsec::split_pem_certs(pem);
            if certs.is_empty() {
                return Err(VpnError::new(VpnField::Ca, msg!("the CA isn't a PEM certificate")));
            }
            certs
        }
        None => Vec::new(),
    };
    let auth = match auth {
        IpsecAuth::Eap { user, password } => Auth::Eap {
            user: s(user),
            password: s(password),
        },
        IpsecAuth::Certificate { id, p12, password } => Auth::Certificate {
            id: s(id),
            p12: b64(p12),
            password: s(password),
        },
        IpsecAuth::Psk { secret } => Auth::Psk { secret: s(secret) },
        IpsecAuth::CertificateEap {
            id,
            p12,
            p12_password,
            user,
            password,
        } => Auth::CertificateEap {
            id: s(id),
            p12: b64(p12),
            p12_password: s(p12_password),
            user: s(user),
            password: s(password),
        },
        IpsecAuth::Xauth { psk, user, password } => Auth::Xauth {
            psk: s(psk),
            user: s(user),
            password: s(password),
        },
    };
    let spec = proto::ipsec::Spec {
        server: server.trim().to_string(),
        remote_id: remote_id.trim().to_string(),
        local_id: opts.local_id.trim().to_string(),
        auth,
        ike: proto::ipsec::parse_proposals(&opts.ike),
        esp: proto::ipsec::parse_proposals(&opts.esp),
        dpd: opts.dpd,
        no_mobike: opts.no_mobike,
        routes: proto::ipsec::parse_networks(&opts.routes),
        ca,
    };
    // The same checks the agent makes.
    proto::ipsec::swanctl(&spec, proto::ipsec::UPDOWN)?;
    Ok(spec)
}

/// The `vpn` object of a `gw_up` request for IKEv2 with default settings,
/// as agents of protocol 1 take it.
pub fn ipsec_request(server: &str, remote_id: &str, auth: &IpsecAuth, ca_pem: Option<&str>) -> Result<Value, VpnError> {
    ipsec_request_with(server, remote_id, auth, ca_pem, &IpsecOptions::default())
}

/// The `vpn` object of a `gw_up` request for IPsec as agents of protocol 1
/// take it: a swanctl.conf, made here, plus its files.
pub fn ipsec_request_with(
    server: &str,
    remote_id: &str,
    auth: &IpsecAuth,
    ca_pem: Option<&str>,
    opts: &IpsecOptions,
) -> Result<Value, VpnError> {
    let spec = ipsec_spec(server, remote_id, auth, ca_pem, opts)?;
    let made = proto::ipsec::swanctl(&spec, proto::ipsec::UPDOWN)?;
    Ok(json!({ "type": "ipsec", "config": made.config, "files": made.files }))
}

/// The `vpn` object of a `gw_up` request for IPsec with typed settings
/// (protocol 2): the agent writes the swanctl.conf itself.
pub fn ipsec_request_typed(
    server: &str,
    remote_id: &str,
    auth: &IpsecAuth,
    ca_pem: Option<&str>,
    opts: &IpsecOptions,
) -> Result<Value, VpnError> {
    let spec = ipsec_spec(server, remote_id, auth, ca_pem, opts)?;
    Ok(json!({ "type": "ipsec", "spec": spec }))
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// Secrets of a gateway beyond its password, kept together in the Keychain
/// (never in `profiles.toml`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnSecrets {
    /// Seed of the software token (base32, or hex with `0x`) that generates
    /// the OTP codes, like RSA/TOTP soft tokens in the official clients. An
    /// HOTP one is followed by its next counter, `seed,7` (see
    /// [`hotp_advanced`]).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    /// Client certificate, base64: PKCS#12 or PEM for openconnect, PEM for
    /// FortiGate.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cert: String,
    /// FortiGate: the client certificate's PEM private key, base64.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key: String,
    /// Password of the client certificate (openconnect) or of the private
    /// key of an OpenVPN profile.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub key_password: String,
    /// IPsec pre-shared key (IKEv2 PSK, or the IKEv1 group secret).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub psk: String,
    /// Who the client certificate belongs to, for the editor (the subject of
    /// a certificate taken from the macOS Keychain, or the file's name).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub cert_label: String,
}

impl VpnSecrets {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }
}

/// Inserts `key: value` in a request object.
fn put(req: &mut Value, key: &str, value: impl Into<Value>) {
    if let Some(o) = req.as_object_mut() {
        o.insert(key.into(), value.into());
    }
}

/// Minimum TLS versions offered in the editors.
pub const TLS_VERSIONS: &[&str] = &["1.0", "1.1", "1.2", "1.3"];

fn check_tls(v: &str) -> Result<(), VpnError> {
    if v.is_empty() || TLS_VERSIONS.contains(&v) {
        Ok(())
    } else {
        Err(VpnError::new(VpnField::Tls, msg!("invalid TLS version: {v}")))
    }
}

/// OpenVPN settings that override the imported profile, as OpenVPN Connect
/// and Tunnelblick offer them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenvpnOptions {
    /// `udp` or `tcp`; empty: the profile's.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub proto: String,
    /// `host` or `host:port` replacing the profile's servers.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub server: String,
    /// Seconds to wait for each server (0: OpenVPN's).
    #[serde(skip_serializing_if = "is_zero")]
    pub timeout: u32,
    /// Minimum TLS version; empty: the profile's.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub tls_min: String,
    /// Old ciphers (BF-CBC, CBC data channels) and OpenSSL security level 0,
    /// for old servers ("Security level: insecure" in OpenVPN Connect).
    #[serde(skip_serializing_if = "is_false")]
    pub legacy: bool,
    /// Accept compression pushed by the server.
    #[serde(skip_serializing_if = "is_false")]
    pub compression: bool,
    /// Tunnel MTU (0: the profile's).
    #[serde(skip_serializing_if = "is_zero")]
    pub mtu: u32,
    /// Ignore the IPv6 addresses and routes the server pushes.
    #[serde(skip_serializing_if = "is_false")]
    pub no_ipv6: bool,
    /// Use the PKCS#12 in [`VpnSecrets::cert`] (an electronic certificate
    /// from the Keychain or a file) instead of the profile's own.
    #[serde(skip_serializing_if = "is_false")]
    pub cert: bool,
}

impl OpenvpnOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Splits `host`, `host:port`, `[v6]` or `[v6]:port`.
fn host_port(v: &str) -> (&str, Option<&str>) {
    if let Some(rest) = v.strip_prefix('[')
        && let Some((h, tail)) = rest.split_once(']')
    {
        return (h, tail.strip_prefix(':'));
    }
    match v.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, Some(p)),
        _ => (v, None),
    }
}

/// Applies `opts` to a sanitized OpenVPN configuration.
pub fn apply_openvpn_options(config: &str, opts: &OpenvpnOptions) -> Result<String, VpnError> {
    if opts.is_default() {
        return Ok(config.to_string());
    }
    let proto = match opts.proto.as_str() {
        "" => None,
        "udp" => Some("udp"),
        "tcp" => Some("tcp-client"),
        p => return Err(VpnError::new(VpnField::Protocol, msg!("invalid OpenVPN protocol: {p}"))),
    };
    check_tls(&opts.tls_min)?;
    let server = opts.server.trim();
    one_line(VpnField::Server, server)?;
    let mut out = String::with_capacity(config.len() + 256);
    let mut in_tag: Option<String> = None;
    let mut first_port: Option<String> = None;
    for line in ovpn::without_bom(config).lines() {
        if let Some(tag) = &in_tag {
            out.push_str(line);
            out.push('\n');
            if ovpn::closes_tag(line, tag).map_err(refused)? {
                in_tag = None;
            }
            continue;
        }
        let words = ovpn::tokenize(line).map_err(refused)?;
        if ovpn::is_connection_tag(&words) {
            if !server.is_empty() {
                return Err(VpnError::new(
                    VpnField::Server,
                    msg!("the profile has <connection> blocks: change the server in the .ovpn itself"),
                ));
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if let Some(tag) = ovpn::opens_tag(&words).map_err(refused)? {
            in_tag = Some(tag);
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let directive = ovpn::directive(&words).unwrap_or_default();
        match directive.as_str() {
            "remote" => {
                if first_port.is_none() {
                    first_port = Some(words.get(2).cloned().unwrap_or_else(|| "1194".into()));
                }
                if !server.is_empty() {
                    continue;
                }
                if proto.is_some() && words.len() > 3 {
                    // The protocol of each remote would win over `proto`.
                    out.push_str(&format!("remote {} {}\n", words[1], words[2]));
                    continue;
                }
            }
            "proto" if proto.is_some() => continue,
            "remote-random" if !server.is_empty() => continue,
            _ => {}
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("# Cefiro Terminal: gateway editor options\n");
    if !server.is_empty() {
        let (host, port) = host_port(server);
        let port = port.map(str::to_string).or(first_port).unwrap_or_else(|| "1194".into());
        if host.is_empty() || host.starts_with('-') || host.contains(char::is_whitespace) {
            return Err(VpnError::new(VpnField::Server, msg!("invalid server: {server}")));
        }
        if port.parse::<u16>().map_or(true, |p| p == 0) {
            return Err(VpnError::new(VpnField::Server, msg!("invalid port: {port}")));
        }
        out.push_str(&format!("remote {host} {port}\n"));
    }
    if let Some(p) = proto {
        out.push_str(&format!("proto {p}\n"));
    }
    if opts.timeout > 0 {
        out.push_str(&format!("server-poll-timeout {}\n", opts.timeout.clamp(1, 600)));
    }
    if !opts.tls_min.is_empty() {
        out.push_str(&format!("tls-version-min {}\n", opts.tls_min));
    }
    if opts.legacy {
        out.push_str(
            "providers legacy default\n\
             data-ciphers AES-256-GCM:AES-128-GCM:CHACHA20-POLY1305:AES-256-CBC:AES-192-CBC:AES-128-CBC:BF-CBC\n\
             tls-cipher DEFAULT:@SECLEVEL=0\n",
        );
    }
    if opts.compression {
        out.push_str("allow-compression yes\n");
    }
    if opts.mtu > 0 {
        out.push_str(&format!("tun-mtu {}\n", opts.mtu.clamp(576, 9000)));
    }
    if opts.no_ipv6 {
        out.push_str("pull-filter ignore \"ifconfig-ipv6\"\npull-filter ignore \"route-ipv6\"\n");
    }
    Ok(out)
}

/// Replaces the client certificate and key of an OpenVPN configuration with
/// an inline PKCS#12 (base64).
pub fn replace_ovpn_client_cert(config: &str, p12_b64: &str) -> Result<String, VpnError> {
    use base64::Engine;
    let p12 = base64::engine::general_purpose::STANDARD
        .decode(p12_b64.trim())
        .map_err(|_| VpnError::new(VpnField::ClientCert, msg!("the client certificate isn't valid")))?;
    if p12.is_empty() {
        return Err(VpnError::new(
            VpnField::ClientCert,
            msg!("the client certificate is missing"),
        ));
    }
    let mut out = String::with_capacity(config.len() + p12_b64.len() + 32);
    let mut in_tag: Option<(String, bool)> = None;
    for line in ovpn::without_bom(config).lines() {
        if let Some((tag, skip)) = &in_tag {
            if !skip {
                out.push_str(line);
                out.push('\n');
            }
            if ovpn::closes_tag(line, tag).map_err(refused)? {
                in_tag = None;
            }
            continue;
        }
        let words = ovpn::tokenize(line).map_err(refused)?;
        if let Some(tag) = ovpn::opens_tag(&words).map_err(refused)? {
            let skip = matches!(tag.as_str(), "cert" | "key" | "pkcs12");
            in_tag = Some((tag, skip));
            if !skip {
                out.push_str(line);
                out.push('\n');
            }
            continue;
        }
        let directive = ovpn::directive(&words).unwrap_or_default();
        if matches!(directive.as_str(), "cert" | "key" | "pkcs12" | "askpass") {
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out.push_str("<pkcs12>\n");
    let b64 = base64::engine::general_purpose::STANDARD.encode(&p12);
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str("</pkcs12>\n");
    Ok(out)
}

/// [`openvpn_request`] with the editor's options: the client certificate
/// that replaces the profile's, and the password of the private key (through
/// a file only the gateway sees, like the user's).
pub fn openvpn_request_with(
    config: &str,
    user: &str,
    password: &str,
    opts: &OpenvpnOptions,
    secrets: &VpnSecrets,
) -> Result<Value, VpnError> {
    let source = if opts.cert {
        replace_ovpn_client_cert(config, &secrets.cert)?
    } else {
        config.to_string()
    };
    let mut req = openvpn_request(&source, user, password)?;
    let mut cfg = apply_openvpn_options(req["config"].as_str().unwrap_or_default(), opts)?;
    let key_password = secrets.key_password.as_str();
    if !key_password.is_empty() {
        one_line(VpnField::CertPassword, key_password)?;
        cfg.push_str(&format!("askpass {}\n", ovpn::ASKPASS_FILE));
        let files = req
            .as_object_mut()
            .map(|o| o.entry("files").or_insert_with(|| json!({})));
        if let Some(Value::Object(f)) = files {
            f.insert("key-pass.txt".into(), format!("{key_password}\n").into());
        }
    }
    put(&mut req, "config", cfg);
    Ok(req)
}

/// Operating systems openconnect can report (`--os`), with their labels.
pub const OPENCONNECT_OS: &[(&str, &str)] = &[
    ("win", "Windows"),
    ("mac-intel", "macOS"),
    ("linux-64", "Linux"),
    ("android", "Android"),
    ("apple-ios", "iOS"),
];

/// openconnect settings beyond server and credentials, as Cisco Secure
/// Client, GlobalProtect and Ivanti Secure Access offer them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct OpenconnectOptions {
    /// `--usergroup` (GlobalProtect: `portal` or `gateway`; AnyConnect: the
    /// group URL path).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub usergroup: String,
    /// Trusted server certificate (`pin-sha256:…` or a SHA-1/SHA-256 hash)
    /// for servers the system CAs do not trust.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub servercert: String,
    /// Operating system reported to the server (see [`OPENCONNECT_OS`]).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub os: String,
    /// HTTP User-Agent, for servers that only accept their official client.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub useragent: String,
    /// Client version reported (`--version-string`).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version_string: String,
    /// Host name reported to the server.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub local_hostname: String,
    /// Only TLS: no DTLS/ESP over UDP (for networks that block it).
    #[serde(skip_serializing_if = "is_false")]
    pub no_dtls: bool,
    /// Tunnel MTU (0: negotiated).
    #[serde(skip_serializing_if = "is_zero")]
    pub mtu: u32,
    /// No IPv6 inside the tunnel.
    #[serde(skip_serializing_if = "is_false")]
    pub no_ipv6: bool,
    /// Old ciphers and TLS versions, for old servers.
    #[serde(skip_serializing_if = "is_false")]
    pub insecure_crypto: bool,
    /// Software token: `totp` or `hotp`; its seed is in [`VpnSecrets::token`].
    #[serde(skip_serializing_if = "String::is_empty")]
    pub token: String,
    /// Client certificate in [`VpnSecrets::cert`].
    #[serde(skip_serializing_if = "is_false")]
    pub cert: bool,
}

impl OpenconnectOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Adds `opts` (and the secrets they use) to an openconnect request. With
/// default options the request does not change, so existing gateways keep
/// their fingerprint.
pub fn openconnect_options(req: &mut Value, opts: &OpenconnectOptions, secrets: &VpnSecrets) -> Result<(), VpnError> {
    for (field, key, v) in [
        (VpnField::UserGroup, "usergroup", &opts.usergroup),
        (VpnField::ServerCert, "servercert", &opts.servercert),
    ] {
        let v = v.trim();
        one_line(field, v)?;
        if v.contains(char::is_whitespace) {
            return Err(VpnError::new(field, msg!("{} can't have spaces", field.what())));
        }
        if !v.is_empty() {
            put(req, key, v);
        }
    }
    let mut o = serde_json::Map::new();
    if !opts.os.is_empty() {
        if !OPENCONNECT_OS.iter().any(|(os, _)| *os == opts.os) {
            return Err(VpnError::new(
                VpnField::Os,
                msg!("invalid operating system: {}", opts.os),
            ));
        }
        o.insert("os".into(), opts.os.clone().into());
    }
    for (field, key, v) in [
        (VpnField::UserAgent, "useragent", &opts.useragent),
        (VpnField::VersionString, "version_string", &opts.version_string),
        (VpnField::LocalHostname, "local_hostname", &opts.local_hostname),
    ] {
        let v = v.trim();
        one_line(field, v)?;
        if !v.is_empty() {
            o.insert(key.into(), v.into());
        }
    }
    if opts.no_dtls {
        o.insert("no_dtls".into(), true.into());
    }
    if opts.mtu > 0 {
        o.insert("mtu".into(), opts.mtu.clamp(576, 9000).into());
    }
    if opts.no_ipv6 {
        o.insert("disable_ipv6".into(), true.into());
    }
    if opts.insecure_crypto {
        o.insert("allow_insecure_crypto".into(), true.into());
    }
    match opts.token.as_str() {
        "" => {}
        "totp" | "hotp" => {
            let seed = secrets.token.trim();
            if seed.is_empty() {
                return Err(VpnError::new(VpnField::Token, msg!("the OTP token seed is missing")));
            }
            one_line(VpnField::Token, seed)?;
            o.insert("token_mode".into(), opts.token.clone().into());
            o.insert("token_secret".into(), openconnect_seed(seed).into());
        }
        t => return Err(VpnError::new(VpnField::Token, msg!("invalid token type: {t}"))),
    }
    if opts.cert {
        if secrets.cert.is_empty() {
            return Err(VpnError::new(
                VpnField::ClientCert,
                msg!("the client certificate is missing"),
            ));
        }
        one_line(VpnField::CertPassword, &secrets.key_password)?;
        o.insert("cert".into(), secrets.cert.clone().into());
        if !secrets.key_password.is_empty() {
            o.insert("cert_password".into(), secrets.key_password.clone().into());
        }
    }
    if !o.is_empty() {
        put(req, "options", Value::Object(o));
    }
    Ok(())
}

/// The token's `seed[,counter]` as openconnect understands it: it takes a bare
/// base32 seed, the one VPN portals and authenticator apps give, for literal
/// text and generates wrong codes. Any other form (`0x…`, `base32:…`) is left
/// as it is.
fn openconnect_seed(token: &str) -> String {
    let (seed, counter) = match token.split_once(',') {
        Some((seed, n)) => (seed, format!(",{}", n.trim())),
        None => (token, String::new()),
    };
    match base32(seed) {
        Some(bytes) => {
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            format!("0x{hex}{counter}")
        }
        None => token.into(),
    }
}

/// Decodes base32 (RFC 4648) written as authenticators show it: in either
/// case, with spaces or hyphens between groups and with or without padding.
fn base32(text: &str) -> Option<Vec<u8>> {
    let text: String = text.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let text = text.trim_end_matches('=');
    // The other lengths leave a lone character or more than a byte's worth of padding.
    if text.is_empty() || matches!(text.len() % 8, 1 | 3 | 6) {
        return None;
    }
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.bytes() {
        let value = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5 | u32::from(value)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

/// An HOTP token as openconnect writes it, `seed[,counter]`, in its parts.
fn hotp_parts(token: &str) -> (&str, u64) {
    let token = token.trim();
    token
        .rsplit_once(',')
        .and_then(|(seed, n)| Some((seed.trim_end(), n.trim().parse().ok()?)))
        .unwrap_or((token, 0))
}

/// How far ahead the VM may move a counter at once. Each connection uses one
/// or two codes; past this the server would not accept the token any more.
const MAX_HOTP_ADVANCE: u64 = 100;

/// The HOTP `token` with the next counter the VM gave, to use it from there
/// the next time (each code is valid once). `None` when it already was there:
/// it never goes back.
pub fn hotp_advanced(token: &str, counter: u64) -> Option<String> {
    let (seed, now) = hotp_parts(token);
    (counter > now && counter - now <= MAX_HOTP_ADVANCE).then(|| format!("{seed},{counter}"))
}

/// Whether two HOTP tokens are the same one, whatever their counters and
/// whether their seed is as it was typed or as openconnect gets it.
pub fn same_hotp_token(a: &str, b: &str) -> bool {
    openconnect_seed(hotp_parts(a).0) == openconnect_seed(hotp_parts(b).0)
}

/// The HOTP token of an openconnect request.
pub fn hotp_token(req: &mut Value) -> Option<&mut Value> {
    let options = req.get_mut("options").filter(|o| o["token_mode"] == "hotp")?;
    options.get_mut("token_secret")
}

/// `req` without the counter of its HOTP token, for its [`fingerprint`]: a
/// used code does not make it another gateway.
pub fn without_hotp_counter(req: &Value) -> Value {
    let mut req = req.clone();
    if let Some(token) = hotp_token(&mut req) {
        *token = hotp_parts(token.as_str().unwrap_or_default()).0.into();
    }
    req
}

/// FortiGate settings beyond server and credentials, as FortiClient offers
/// them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct FortivpnOptions {
    /// Authentication realm (the `/realm` in the FortiClient URL).
    #[serde(skip_serializing_if = "String::is_empty")]
    pub realm: String,
    /// Client certificate and key in [`VpnSecrets`].
    #[serde(skip_serializing_if = "is_false")]
    pub cert: bool,
    /// Minimum TLS version; empty: openfortivpn's.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub min_tls: String,
    /// OpenSSL security level 1, for FortiGates with old keys or ciphers.
    #[serde(skip_serializing_if = "is_false")]
    pub seclevel1: bool,
    /// Accept old protocols and ciphers (FortiOS < 5.6).
    #[serde(skip_serializing_if = "is_false")]
    pub insecure_ssl: bool,
    /// Type the FortiToken code instead of waiting for the push.
    #[serde(skip_serializing_if = "is_false")]
    pub no_ftm_push: bool,
}

impl FortivpnOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Adds `opts` to an openfortivpn request (unchanged with default options).
pub fn openfortivpn_options(req: &mut Value, opts: &FortivpnOptions, secrets: &VpnSecrets) -> Result<(), VpnError> {
    let mut o = serde_json::Map::new();
    let realm = opts.realm.trim();
    if !realm.is_empty() {
        if !realm
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(VpnError::new(VpnField::Realm, msg!("invalid realm: {realm}")));
        }
        o.insert("realm".into(), realm.into());
    }
    if opts.cert {
        if secrets.cert.is_empty() || secrets.key.is_empty() {
            return Err(VpnError::new(
                VpnField::ClientCert,
                msg!("the client certificate or its private key is missing"),
            ));
        }
        o.insert("user_cert".into(), secrets.cert.clone().into());
        o.insert("user_key".into(), secrets.key.clone().into());
    }
    check_tls(&opts.min_tls)?;
    if !opts.min_tls.is_empty() {
        o.insert("min_tls".into(), opts.min_tls.clone().into());
    }
    for (key, on) in [
        ("seclevel_1", opts.seclevel1),
        ("insecure_ssl", opts.insecure_ssl),
        ("no_ftm_push", opts.no_ftm_push),
    ] {
        if on {
            o.insert(key.into(), true.into());
        }
    }
    if !o.is_empty() {
        put(req, "options", Value::Object(o));
    }
    Ok(())
}

/// A WireGuard peer as the official app shows it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgPeer {
    pub public_key: String,
    pub preshared_key: String,
    pub endpoint: String,
    pub allowed_ips: String,
    pub keepalive: String,
    /// Other `Key = value` lines, kept as they were.
    pub extra: Vec<String>,
}

/// A wg-quick configuration split into the fields of the official app's
/// editor. Comments are not kept.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WgDoc {
    pub private_key: String,
    pub address: String,
    pub dns: String,
    pub mtu: String,
    pub listen_port: String,
    /// Other `[Interface]` lines, kept as they were.
    pub extra: Vec<String>,
    pub peers: Vec<WgPeer>,
}

impl WgDoc {
    pub fn parse(text: &str) -> WgDoc {
        let mut doc = WgDoc::default();
        let mut section = String::new();
        let join = |field: &mut String, v: &str| {
            if field.is_empty() {
                *field = v.to_string();
            } else {
                field.push_str(", ");
                field.push_str(v);
            }
        };
        for raw in text.lines() {
            let line = raw.split('#').next().unwrap_or("").trim();
            if line.is_empty() {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].trim().to_ascii_lowercase();
                if section == "peer" {
                    doc.peers.push(WgPeer::default());
                }
                continue;
            }
            let Some((k, v)) = line.split_once('=') else { continue };
            let (key, v) = (k.trim().to_ascii_lowercase(), v.trim());
            match section.as_str() {
                "interface" => match key.as_str() {
                    "privatekey" => doc.private_key = v.to_string(),
                    "address" => join(&mut doc.address, v),
                    "dns" => join(&mut doc.dns, v),
                    "mtu" => doc.mtu = v.to_string(),
                    "listenport" => doc.listen_port = v.to_string(),
                    _ => doc.extra.push(format!("{} = {v}", k.trim())),
                },
                "peer" => {
                    let Some(p) = doc.peers.last_mut() else { continue };
                    match key.as_str() {
                        "publickey" => p.public_key = v.to_string(),
                        "presharedkey" => p.preshared_key = v.to_string(),
                        "endpoint" => p.endpoint = v.to_string(),
                        "allowedips" => join(&mut p.allowed_ips, v),
                        "persistentkeepalive" => p.keepalive = v.to_string(),
                        _ => p.extra.push(format!("{} = {v}", k.trim())),
                    }
                }
                _ => {}
            }
        }
        doc
    }

    /// The wg-quick text.
    pub fn to_config(&self) -> String {
        let mut out = String::from("[Interface]\n");
        let kv = |out: &mut String, k: &str, v: &str| {
            let v = v.trim();
            if !v.is_empty() {
                out.push_str(&format!("{k} = {v}\n"));
            }
        };
        kv(&mut out, "PrivateKey", &self.private_key);
        kv(&mut out, "Address", &self.address);
        kv(&mut out, "DNS", &self.dns);
        kv(&mut out, "MTU", &self.mtu);
        kv(&mut out, "ListenPort", &self.listen_port);
        for l in &self.extra {
            out.push_str(l);
            out.push('\n');
        }
        for p in &self.peers {
            out.push_str("\n[Peer]\n");
            kv(&mut out, "PublicKey", &p.public_key);
            kv(&mut out, "PresharedKey", &p.preshared_key);
            kv(&mut out, "Endpoint", &p.endpoint);
            kv(&mut out, "AllowedIPs", &p.allowed_ips);
            kv(&mut out, "PersistentKeepalive", &p.keepalive);
            for l in &p.extra {
                out.push_str(l);
                out.push('\n');
            }
        }
        out
    }

    /// What is wrong with its `[Interface]`, if anything.
    pub fn check_interface(&self) -> Result<(), VpnError> {
        let fields = [
            (VpnField::PrivateKey, &self.private_key),
            (VpnField::Address, &self.address),
            (VpnField::Dns, &self.dns),
            (VpnField::Mtu, &self.mtu),
            (VpnField::ListenPort, &self.listen_port),
        ];
        for (field, v) in fields {
            one_line(field, v)?;
            if v.contains(['[', ']', '=']) && field != VpnField::PrivateKey {
                return Err(VpnError::new(
                    field,
                    msg!("{} can't have “[”, “]” or “=”", field.what()),
                ));
            }
        }
        if !wg_key_ok(&self.private_key) {
            return Err(VpnError::new(
                VpnField::PrivateKey,
                msg!("the private key isn't valid (32 bytes in base64)"),
            ));
        }
        if self.address.trim().is_empty() {
            return Err(VpnError::new(
                VpnField::Address,
                msg!("the interface address (Address) is missing"),
            ));
        }
        if !self.mtu.trim().is_empty()
            && self
                .mtu
                .trim()
                .parse::<u32>()
                .map_or(true, |m| !(576..=9000).contains(&m))
        {
            return Err(VpnError::new(
                VpnField::Mtu,
                msg!("the MTU must be between 576 and 9000"),
            ));
        }
        if !self.listen_port.trim().is_empty() && self.listen_port.trim().parse::<u16>().is_err() {
            return Err(VpnError::new(
                VpnField::ListenPort,
                msg!("the listening port isn't valid"),
            ));
        }
        Ok(())
    }

    /// What is wrong with it, if anything.
    pub fn check(&self) -> Result<(), VpnError> {
        self.check_interface()?;
        if self.peers.is_empty() {
            return Err(VpnError::new(VpnField::Peers, msg!("add at least one peer")));
        }
        for (i, p) in self.peers.iter().enumerate() {
            let n = i + 1;
            let field = |f: PeerField| VpnField::Peer(i, f);
            for (f, v) in [
                (PeerField::PublicKey, &p.public_key),
                (PeerField::PresharedKey, &p.preshared_key),
                (PeerField::Endpoint, &p.endpoint),
                (PeerField::AllowedIps, &p.allowed_ips),
                (PeerField::Keepalive, &p.keepalive),
            ] {
                if v.contains(['\n', '\r', '\0']) {
                    return Err(VpnError::new(
                        field(f),
                        msg!("peer {n} can't have line breaks or null characters"),
                    ));
                }
                if v.contains(['[', ']']) && !v.contains("]:") {
                    return Err(VpnError::new(
                        field(f),
                        msg!("peer {n} has “[” or “]” outside an IPv6 endpoint"),
                    ));
                }
            }
            if !wg_key_ok(&p.public_key) {
                return Err(VpnError::new(
                    field(PeerField::PublicKey),
                    msg!("the public key of peer {n} isn't valid"),
                ));
            }
            if !p.preshared_key.trim().is_empty() && !wg_key_ok(&p.preshared_key) {
                return Err(VpnError::new(
                    field(PeerField::PresharedKey),
                    msg!("the preshared key of peer {n} isn't valid"),
                ));
            }
            if p.allowed_ips.trim().is_empty() {
                return Err(VpnError::new(
                    field(PeerField::AllowedIps),
                    msg!("the allowed IPs (AllowedIPs) of peer {n} are missing"),
                ));
            }
            if !p.keepalive.trim().is_empty() && p.keepalive.trim().parse::<u16>().is_err() {
                return Err(VpnError::new(
                    field(PeerField::Keepalive),
                    msg!("the keepalive of peer {n} must be a number of seconds"),
                ));
            }
        }
        Ok(())
    }
}

/// Whether `k` is a WireGuard key: 32 bytes in base64.
pub fn wg_key_ok(k: &str) -> bool {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD
        .decode(k.trim())
        .is_ok_and(|b| b.len() == 32)
}

/// The public key of a WireGuard private key (`wg pubkey`).
pub fn wg_public_key(private: &str) -> Option<String> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let bytes: [u8; 32] = b64.decode(private.trim()).ok()?.try_into().ok()?;
    let public = curve25519_dalek::MontgomeryPoint::mul_base_clamped(bytes);
    Some(b64.encode(public.to_bytes()))
}

/// A new WireGuard private key (`wg genkey`).
pub fn wg_generate_key() -> Result<String, VpnError> {
    use base64::Engine;
    use std::io::Read;
    let mut k = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut k))
        .map_err(|e| VpnError::new(VpnField::PrivateKey, msg!("couldn't generate the key: {e}")))?;
    // Clamped like `wg genkey`, so it reads the same in every tool.
    k[0] &= 248;
    k[31] = (k[31] & 127) | 64;
    Ok(base64::engine::general_purpose::STANDARD.encode(k))
}

/// Ensures every `[Peer]` in a WireGuard config has a `PersistentKeepalive`
/// (default 25 s) so handshakes start immediately and stay alive across NAT,
/// and strips `FwMark` which could conflict with the VM's kill-switch mark.
fn normalize_wireguard(config: &str) -> String {
    let mut out = String::with_capacity(config.len() + 32);
    let mut section = String::new();
    let mut peer_has_keepalive = false;
    for raw in config.lines() {
        let code = raw.split('#').next().unwrap_or("").trim();
        if code.starts_with('[') && code.ends_with(']') {
            if section == "peer" && !peer_has_keepalive {
                out.push_str("PersistentKeepalive = 25\n");
            }
            section = code.trim_matches(|c| c == '[' || c == ']').trim().to_ascii_lowercase();
            peer_has_keepalive = false;
            out.push_str(raw);
            out.push('\n');
            continue;
        }
        if let Some((k, v)) = code.split_once('=') {
            let key = k.trim().to_ascii_lowercase();
            if section == "interface" && key == "fwmark" {
                continue;
            }
            if section == "peer" && key == "persistentkeepalive" {
                if v.trim().parse::<u16>().is_ok_and(|n| n > 0) {
                    peer_has_keepalive = true;
                } else {
                    continue;
                }
            }
        }
        out.push_str(raw);
        out.push('\n');
    }
    if section == "peer" && !peer_has_keepalive {
        out.push_str("PersistentKeepalive = 25\n");
    }
    out
}

/// The configuration to take to another device (WireGuard's apps import a
/// `.conf` or its QR code): what the editor shows, checked as when it is
/// saved. It holds the private key and the preshared keys, so the editor
/// warns before it reveals it.
pub fn wireguard_export(doc: &WgDoc) -> Result<String, VpnError> {
    doc.check()?;
    Ok(doc.to_config())
}

pub fn wireguard_request(config: &str) -> Value {
    json!({ "type": "wireguard", "config": normalize_wireguard(config) })
}

/// A short fingerprint of a `gw_up` request, so the VM's copy of a gateway is
/// replaced when its configuration changes.
pub fn fingerprint(vpn: &Value) -> String {
    let h = Sha256::digest(vpn.to_string().as_bytes());
    h.iter().take(5).map(|b| format!("{b:02x}")).collect()
}

/// One line describing a configuration, for the editor (an English `msg!`
/// text: show it through `vm_text::translate`).
pub fn summary(config: &str) -> String {
    let get = |key: &str| {
        config.lines().find_map(|l| {
            let l = l.trim();
            let (k, v) = l
                .split_once('=')
                .map(|(k, v)| (k.trim(), v.trim()))
                .or_else(|| l.split_once(' '))?;
            k.eq_ignore_ascii_case(key).then(|| v.trim().to_string())
        })
    };
    if config.contains("[Interface]") {
        let peers = config.matches("[Peer]").count();
        let addr = get("Address").unwrap_or_else(|| msg!("no address"));
        let ep = get("Endpoint").unwrap_or_else(|| msg!("no endpoint"));
        msg!("WireGuard · {addr} · peers: {peers} · {ep}")
    } else {
        let remote = get("remote").unwrap_or_else(|| msg!("no server (remote)"));
        if ovpn_needs_password(config) {
            msg!("OpenVPN · {remote} · user and password")
        } else {
            msg!("OpenVPN · {remote}")
        }
    }
}

/// Checks that `text` looks like the kind of configuration expected.
pub fn validate(text: &str, wireguard: bool) -> Result<(), VpnError> {
    if wireguard {
        if !text.contains("[Interface]") || !text.contains("[Peer]") {
            return Err(config_error(msg!(
                "it doesn't look like a WireGuard configuration ([Interface] or [Peer] is missing)"
            )));
        }
    } else if !text.lines().any(|l| l.trim_start().starts_with("remote ")) {
        return Err(config_error(msg!(
            "it doesn't look like an OpenVPN configuration (the remote line is missing)"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inlines_ovpn_files() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-ovpn-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("ca.crt"),
            "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        std::fs::write(dir.join("ta.key"), "KEY\n").unwrap();
        std::fs::write(dir.join("pass.txt"), "ana\nsecreto\n").unwrap();
        std::fs::write(dir.join("evil.crt"), "AAA\n</ca>\nplugin /tmp/x.so\n").unwrap();
        let ovpn = "client\nremote vpn.example.com 1194\nca \"ca.crt\"\ntls-auth ta.key 1\nauth-user-pass pass.txt\n<cert>\nX\n</cert>\n";
        let (out, creds) = inline_ovpn(ovpn, Some(&dir)).unwrap();
        assert_eq!(
            out,
            "client\nremote vpn.example.com 1194\n<ca>\n-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n</ca>\n\
             <tls-auth>\nKEY\n</tls-auth>\nkey-direction 1\nauth-user-pass\n<cert>\nX\n</cert>\n"
        );
        assert_eq!(creds, Some(("ana".into(), "secreto".into())));
        assert!(
            inline_ovpn("ca nope.crt\n", Some(&dir))
                .unwrap_err()
                .message
                .contains("nope.crt")
        );
        // Reject path traversal, absolute paths, clipboard external files, and tag escape.
        assert!(inline_ovpn("ca /etc/passwd\n", Some(&dir)).is_err());
        assert!(inline_ovpn("ca ../secret.key\n", Some(&dir)).is_err());
        assert!(inline_ovpn("ca ca.crt\n", None).is_err());
        assert!(inline_ovpn("ca evil.crt\n", Some(&dir)).is_err());
        // A binary PKCS#12 bundle goes inline in base64, and then passes the sanitizer.
        std::fs::write(dir.join("client.p12"), [0u8, 1, 2, 0xff]).unwrap();
        let (out, _) = inline_ovpn("remote a 1\npkcs12 client.p12\n", Some(&dir)).unwrap();
        assert_eq!(out, "remote a 1\n<pkcs12>\nAAEC/w==\n</pkcs12>\n");
        assert!(sanitize_ovpn(&out, false).is_ok());
        assert!(sanitize_ovpn("pkcs12 client.p12\n", false).is_err());
        // Static keys (`secret`) are inlined like `tls-auth`, preserving optional direction.
        std::fs::write(dir.join("static.key"), "STATIC\n").unwrap();
        let (out, _) = inline_ovpn("remote a 1\nsecret static.key 1\n", Some(&dir)).unwrap();
        assert_eq!(out, "remote a 1\n<secret>\nSTATIC\n</secret>\nkey-direction 1\n");
        assert!(sanitize_ovpn(&out, false).is_ok());
        assert!(sanitize_ovpn("remote a 1\nsecret static.key\n", false).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn openvpn_password_and_sanitization() {
        let r = openvpn_request(
            "remote a 1\nuser nobody\nscript-security 2\nup /etc/openvpn/up\nsetenv FORWARD_COMPATIBLE 1\n\
             setenv-safe UV_X y\nstatus st.log\nauth-user-pass\n",
            "ana",
            "x",
        )
        .unwrap();
        assert_eq!(r["config"], "remote a 1\nauth-user-pass auth.txt\n");
        assert_eq!(r["files"]["auth.txt"], "ana\nx\n");
        assert!(openvpn_request("remote a 1\nauth-user-pass\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nplugin /tmp/evil.so\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\n--tls-verify /bin/sh\n", "", "").is_err());
        let stripped = openvpn_request("remote a 1\n\"up\" /bin/sh\n", "", "").unwrap();
        assert_eq!(stripped["config"], "remote a 1\n");
        assert!(openvpn_request("remote a 1\n\"plugin\" /tmp/evil.so\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\n\\dns-updown /bin/sh\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\ndns-updown /bin/sh\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nca /etc/passwd\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nhttp-proxy-user-pass /etc/passwd\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nhttp-proxy host 8080 auth.txt basic\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nhttp-proxy host 8080 stdin\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nhttp-proxy host 8080 auto\n", "", "").is_ok());
        assert!(openvpn_request("remote a 1\nhttp-proxy host 8080 auto-nct\n", "", "").is_ok());
        assert!(openvpn_request("remote a 1\nsocks-proxy host 1080\n", "", "").is_ok());
        assert!(openvpn_request("remote a 1\nsocks-proxy host 1080 auth.txt\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\n<ca>\nunclosed\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nproviders legacy default\n", "", "").is_ok());
        assert!(openvpn_request("remote a 1\nproviders /tmp/evil.so\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nauth-user-pass\n", "ana\npw", "x").is_err());
        let r = openvpn_request("remote a 1\n", "", "").unwrap();
        assert!(r.get("files").is_none());
    }

    /// The import and the agent follow the same rules: whatever the import
    /// keeps or produces, the agent accepts.
    #[test]
    fn import_and_vm_agree_on_openvpn() {
        use proto::ovpn::{CASES, Import, check_guest};
        for (profile, import, _) in CASES {
            let r = sanitize_ovpn(profile, false);
            match import {
                Import::Kept => assert_eq!(r.as_deref(), Ok(*profile), "{profile:?}"),
                Import::Stripped => assert!(r.as_ref().is_ok_and(|c| c != profile), "{profile:?}: {r:?}"),
                Import::Refused => assert!(r.is_err(), "{profile:?}"),
            }
            if let Ok(clean) = &r {
                assert!(check_guest(clean).is_ok(), "{profile:?} → {clean:?}");
                for with_auth in [true, false] {
                    let req = openvpn_request_with(
                        &format!("{clean}auth-user-pass\n"),
                        "ana",
                        "pw",
                        &OpenvpnOptions {
                            legacy: true,
                            mtu: 1400,
                            ..Default::default()
                        },
                        &VpnSecrets {
                            key_password: if with_auth { "k".into() } else { String::new() },
                            ..Default::default()
                        },
                    )
                    .unwrap();
                    let sent = req["config"].as_str().unwrap();
                    assert!(check_guest(sent).is_ok(), "{sent:?}");
                }
            }
        }
    }

    #[test]
    fn errors_name_their_field() {
        let e = openconnect_request("gp", " ", "", "", "").unwrap_err();
        assert_eq!(
            (e.field, e.message.as_str()),
            (VpnField::Server, "the VPN server is missing")
        );
        assert_eq!(
            openconnect_request("gp", "vpn", "a\nb", "", "").unwrap_err().field,
            VpnField::User
        );
        assert_eq!(
            openconnect_request("gp", "vpn", "", "", "g\0").unwrap_err().field,
            VpnField::Group
        );
        assert_eq!(
            openfortivpn_request("fw", "", "", "zz").unwrap_err().field,
            VpnField::ServerCert
        );
        let mut req = openconnect_request("gp", "vpn", "", "", "").unwrap();
        let oc = |o: OpenconnectOptions| openconnect_options(&mut req.clone(), &o, &VpnSecrets::default());
        assert_eq!(
            oc(OpenconnectOptions {
                servercert: "a b".into(),
                ..Default::default()
            })
            .unwrap_err()
            .field,
            VpnField::ServerCert
        );
        assert_eq!(
            oc(OpenconnectOptions {
                token: "totp".into(),
                ..Default::default()
            })
            .unwrap_err()
            .field,
            VpnField::Token
        );
        assert_eq!(
            openfortivpn_options(
                &mut req,
                &FortivpnOptions {
                    realm: "a b".into(),
                    ..Default::default()
                },
                &VpnSecrets::default()
            )
            .unwrap_err()
            .field,
            VpnField::Realm
        );
        let e = ipsec_request_with(
            "vpn",
            "",
            &IpsecAuth::Eap {
                user: "a",
                password: "",
            },
            None,
            &IpsecOptions {
                esp: "a;b".into(),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert_eq!(e.field, VpnField::EspProposals);
        assert_eq!(validate("x", true).unwrap_err().field, VpnField::Config);
        let doc = WgDoc::parse(
            "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\n\
             [Peer]\nPublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\nAllowedIPs = 0.0.0.0/0\n\
             [Peer]\nPublicKey = nope\nAllowedIPs = 10.0.0.0/8\n",
        );
        let e = doc.check().unwrap_err();
        assert_eq!(e.field, VpnField::Peer(1, PeerField::PublicKey));
        assert_eq!(e.message, "the public key of peer 2 isn't valid");
        let mut no_addr = doc.clone();
        no_addr.address.clear();
        assert_eq!(no_addr.check().unwrap_err().field, VpnField::Address);
    }

    #[test]
    fn typed_ipsec_makes_the_same_file() {
        let auth = IpsecAuth::Certificate {
            id: "ana@corp",
            p12: b"P12",
            password: "x",
        };
        let opts = IpsecOptions {
            ike: "aes256-sha256-modp2048".into(),
            routes: "10.0.0.0/8".into(),
            ..Default::default()
        };
        let typed = ipsec_request_typed(
            "vpn",
            "",
            &auth,
            Some("-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n"),
            &opts,
        )
        .unwrap();
        assert!(typed.get("config").is_none());
        let spec: proto::ipsec::Spec = serde_json::from_value(typed["spec"].clone()).unwrap();
        let made = proto::ipsec::swanctl(&spec, proto::ipsec::UPDOWN).unwrap();
        let legacy = ipsec_request_with(
            "vpn",
            "",
            &auth,
            Some("-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n"),
            &opts,
        )
        .unwrap();
        assert_eq!(legacy["config"], made.config.as_str());
        assert_eq!(legacy["files"], serde_json::to_value(&made.files).unwrap());
    }

    #[test]
    fn openconnect_and_forti_requests() {
        let r = openconnect_request("gp", " vpn.example ", "ana", "pw", "").unwrap();
        assert_eq!(r["server"], "vpn.example");
        assert_eq!(r["protocol"], "gp");
        let sso = openconnect_saml(openconnect_request("anyconnect", "vpn", "ana", "pw", "").unwrap()).unwrap();
        assert_eq!(sso["saml"], true);
        assert!(sso.get("password").is_none());
        assert!(openconnect_saml(openconnect_request("gp", "vpn", "", "", "").unwrap()).is_err());
        assert!(openconnect_request("ssh", "vpn", "", "", "").is_err());
        assert!(openconnect_request("gp", "", "", "", "").is_err());
        assert!(openconnect_request("gp", "vpn", "ana\n--script=x", "", "").is_err());
        let h1 = "ab".repeat(32);
        let h2_colon = vec!["EF"; 32].join(":");
        let r = openfortivpn_request("fw:10443", "ana", "pw", &format!("{h1}, {h2_colon}")).unwrap();
        assert_eq!(r["trusted_cert"], json!([h1, "ef".repeat(32)]));
        assert!(openfortivpn_request("fw", "", "", "zz").is_err());
        assert!(openfortivpn_request("fw", "", "", "ab12cd").is_err());
    }

    #[test]
    fn ipsec_swanctl() {
        let r = ipsec_request(
            "vpn.example",
            "",
            &IpsecAuth::Eap {
                user: "bob",
                password: "a\"b\\c",
            },
            None,
        )
        .unwrap();
        let c = r["config"].as_str().unwrap();
        assert!(c.contains("remote_addrs = \"vpn.example\""));
        assert!(c.contains("id = \"vpn.example\""), "remote id defaults to the server");
        assert!(c.contains("eap_id = \"bob\""));
        assert!(c.contains("secret = \"a\\\"b\\\\c\""), "{c}");
        assert!(c.contains("if_id_out = 82"));
        assert_eq!(c.matches('{').count(), c.matches('}').count());
        assert_eq!(r["files"], json!({}));
        // Passwords starting with 0x or 0s must be base64-encoded so swanctl treats them literally.
        let r0x = ipsec_request(
            "vpn.example",
            "",
            &IpsecAuth::Eap {
                user: "bob",
                password: "0xdeadbeef",
            },
            None,
        )
        .unwrap();
        assert!(
            r0x["config"]
                .as_str()
                .unwrap()
                .contains("secret = \"0sMHhkZWFkYmVlZg==\"\n")
        );
        let bundle = "-----BEGIN CERTIFICATE-----\nA\n-----END CERTIFICATE-----\n-----BEGIN CERTIFICATE-----\nB\n-----END CERTIFICATE-----\n";
        let r = ipsec_request(
            "1.2.3.4",
            "vpn.corp",
            &IpsecAuth::Certificate {
                id: "ana@corp",
                p12: b"P12",
                password: "x",
            },
            Some(bundle),
        )
        .unwrap();
        let c = r["config"].as_str().unwrap();
        assert!(c.contains("auth = pubkey\n      id = \"ana@corp\""));
        assert!(c.contains("file = client.p12"));
        assert_eq!(r["files"]["pkcs12/client.p12"], "UDEy");
        assert!(r["files"]["x509ca/ca-0.pem"].is_string());
        assert!(r["files"]["x509ca/ca-1.pem"].is_string());
        assert!(ipsec_request("vpn", "", &IpsecAuth::Eap { user: "", password: "" }, None).is_err());
        assert!(
            ipsec_request(
                "vpn",
                "",
                &IpsecAuth::Eap {
                    user: "a",
                    password: ""
                },
                Some("nope")
            )
            .is_err()
        );
    }

    #[test]
    fn openvpn_options() {
        let base = "client\nremote a.example 1194 udp\nremote b.example 443 tcp\nproto udp\n<ca>\nproto x\n</ca>\n";
        assert_eq!(apply_openvpn_options(base, &OpenvpnOptions::default()).unwrap(), base);
        let o = OpenvpnOptions {
            proto: "tcp".into(),
            timeout: 15,
            tls_min: "1.2".into(),
            legacy: true,
            compression: true,
            mtu: 1400,
            no_ipv6: true,
            ..Default::default()
        };
        let c = apply_openvpn_options(base, &o).unwrap();
        assert!(c.contains("remote a.example 1194\nremote b.example 443\n"), "{c}");
        assert!(c.contains("<ca>\nproto x\n</ca>\n"), "tags stay untouched: {c}");
        assert!(!c.contains("proto udp"));
        for l in [
            "proto tcp-client\n",
            "server-poll-timeout 15\n",
            "tls-version-min 1.2\n",
            "BF-CBC",
            "allow-compression yes\n",
            "tun-mtu 1400\n",
            "pull-filter ignore \"route-ipv6\"\n",
        ] {
            assert!(c.contains(l), "{l}: {c}");
        }
        let o = OpenvpnOptions {
            server: "vpn.new".into(),
            ..Default::default()
        };
        let c = apply_openvpn_options(base, &o).unwrap();
        assert!(!c.contains("a.example") && c.ends_with("remote vpn.new 1194\n"), "{c}");
        let o = OpenvpnOptions {
            server: "[2001:db8::1]:8443".into(),
            ..Default::default()
        };
        assert!(
            apply_openvpn_options(base, &o)
                .unwrap()
                .contains("remote 2001:db8::1 8443\n")
        );
        assert!(apply_openvpn_options("<connection>\nremote a 1\n</connection>\n", &o).is_err());
        assert!(
            apply_openvpn_options(
                base,
                &OpenvpnOptions {
                    proto: "sctp".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            apply_openvpn_options(
                base,
                &OpenvpnOptions {
                    server: "a:0".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        let kp = |k: &str| VpnSecrets {
            key_password: k.into(),
            ..Default::default()
        };
        // The key password goes in a file, never in the configuration.
        let r = openvpn_request_with("remote a 1\n", "", "", &OpenvpnOptions::default(), &kp("clave")).unwrap();
        assert_eq!(r["config"], "remote a 1\naskpass key-pass.txt\n");
        assert_eq!(r["files"]["key-pass.txt"], "clave\n");
        let r = openvpn_request_with(
            "remote a 1\nauth-user-pass\n",
            "ana",
            "x",
            &OpenvpnOptions::default(),
            &kp("k"),
        )
        .unwrap();
        assert_eq!(r["files"]["auth.txt"], "ana\nx\n");
        assert_eq!(r["files"]["key-pass.txt"], "k\n");
        assert!(openvpn_request_with("remote a 1\n", "", "", &OpenvpnOptions::default(), &kp("a\nb")).is_err());
        // A certificate from the Keychain replaces the profile's own.
        let profile = "remote a 1\ncert client.crt\n<key>\nK\n</key>\n<ca>\nC\n</ca>\n<pkcs12>\nOLD\n</pkcs12>\n";
        let opts = OpenvpnOptions {
            cert: true,
            ..Default::default()
        };
        let s = VpnSecrets {
            cert: "UDEy".into(),
            key_password: "p".into(),
            ..Default::default()
        };
        let r = openvpn_request_with(profile, "", "", &opts, &s).unwrap();
        assert_eq!(
            r["config"],
            "remote a 1\n<ca>\nC\n</ca>\n<pkcs12>\nUDEy\n</pkcs12>\n# Cefiro Terminal: gateway editor options\naskpass key-pass.txt\n"
        );
        assert!(openvpn_request_with(profile, "", "", &opts, &VpnSecrets::default()).is_err());
    }

    #[test]
    fn openconnect_and_forti_options() {
        let base = openconnect_request("gp", "vpn", "ana", "pw", "").unwrap();
        let mut r = base.clone();
        openconnect_options(&mut r, &OpenconnectOptions::default(), &VpnSecrets::default()).unwrap();
        assert_eq!(r, base, "default options change nothing (same fingerprint)");
        let o = OpenconnectOptions {
            usergroup: "gateway".into(),
            servercert: "pin-sha256:abc=".into(),
            os: "win".into(),
            useragent: "PAN GlobalProtect".into(),
            no_dtls: true,
            mtu: 1300,
            token: "totp".into(),
            cert: true,
            ..Default::default()
        };
        let s = VpnSecrets {
            token: "JBSWY3DPEHPK3PXP".into(),
            cert: "UDEy".into(),
            key_password: "k".into(),
            ..Default::default()
        };
        openconnect_options(&mut r, &o, &s).unwrap();
        assert_eq!(r["usergroup"], "gateway");
        assert_eq!(r["servercert"], "pin-sha256:abc=");
        assert_eq!(r["options"]["os"], "win");
        assert_eq!(r["options"]["no_dtls"], true);
        assert_eq!(r["options"]["mtu"], 1300);
        assert_eq!(r["options"]["token_mode"], "totp");
        assert_eq!(r["options"]["token_secret"], "0x48656c6c6f21deadbeef");
        assert_eq!(r["options"]["cert"], "UDEy");
        assert_eq!(r["options"]["cert_password"], "k");
        let mut r = base.clone();
        assert!(
            openconnect_options(
                &mut r,
                &OpenconnectOptions {
                    os: "beos".into(),
                    ..Default::default()
                },
                &s
            )
            .is_err()
        );
        assert!(
            openconnect_options(
                &mut r,
                &OpenconnectOptions {
                    token: "totp".into(),
                    ..Default::default()
                },
                &VpnSecrets::default()
            )
            .is_err()
        );
        assert!(
            openconnect_options(
                &mut r,
                &OpenconnectOptions {
                    usergroup: "a b".into(),
                    ..Default::default()
                },
                &s
            )
            .is_err()
        );

        let base = openfortivpn_request("fw", "ana", "pw", "").unwrap();
        let mut r = base.clone();
        openfortivpn_options(&mut r, &FortivpnOptions::default(), &VpnSecrets::default()).unwrap();
        assert_eq!(r, base);
        let o = FortivpnOptions {
            realm: "staff".into(),
            cert: true,
            min_tls: "1.2".into(),
            seclevel1: true,
            no_ftm_push: true,
            ..Default::default()
        };
        let s = VpnSecrets {
            cert: "Qw==".into(),
            key: "Sw==".into(),
            ..Default::default()
        };
        openfortivpn_options(&mut r, &o, &s).unwrap();
        assert_eq!(r["options"]["realm"], "staff");
        assert_eq!(r["options"]["user_cert"], "Qw==");
        assert_eq!(r["options"]["user_key"], "Sw==");
        assert_eq!(r["options"]["seclevel_1"], true);
        assert!(r["options"].get("insecure_ssl").is_none());
        let mut r = base.clone();
        assert!(
            openfortivpn_options(
                &mut r,
                &FortivpnOptions {
                    realm: "a b".into(),
                    ..Default::default()
                },
                &s
            )
            .is_err()
        );
        assert!(
            openfortivpn_options(
                &mut r,
                &FortivpnOptions {
                    cert: true,
                    ..Default::default()
                },
                &VpnSecrets::default()
            )
            .is_err()
        );
    }

    #[test]
    fn ipsec_options_psk_and_ikev1() {
        let eap = IpsecAuth::Eap {
            user: "bob",
            password: "pw",
        };
        assert_eq!(
            ipsec_request("vpn", "", &eap, None).unwrap(),
            ipsec_request_with("vpn", "", &eap, None, &IpsecOptions::default()).unwrap()
        );
        let o = IpsecOptions {
            local_id: "bob@corp".into(),
            ike: "aes256-sha256-modp2048, aes128-sha256-ecp256".into(),
            esp: "aes256gcm16".into(),
            dpd: 10,
            no_mobike: true,
            routes: "10.0.0.0/8, 192.168.1.0/24".into(),
            ..Default::default()
        };
        let r = ipsec_request_with("vpn", "", &eap, None, &o).unwrap();
        let c = r["config"].as_str().unwrap();
        for l in [
            "dpd_delay = 10s\n",
            "proposals = aes256-sha256-modp2048,aes128-sha256-ecp256\n",
            "mobike = no\n",
            "eap_id = \"bob\"\n      id = \"bob@corp\"\n",
            "remote_ts = 10.0.0.0/8,192.168.1.0/24\n        esp_proposals = aes256gcm16\n",
        ] {
            assert!(c.contains(l), "{l}: {c}");
        }
        assert_eq!(c.matches('{').count(), c.matches('}').count());
        assert!(
            ipsec_request_with(
                "vpn",
                "",
                &eap,
                None,
                &IpsecOptions {
                    routes: "10.0.0.0/40".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );
        assert!(
            ipsec_request_with(
                "vpn",
                "",
                &eap,
                None,
                &IpsecOptions {
                    ike: "aes;rm".into(),
                    ..Default::default()
                }
            )
            .is_err()
        );

        let r = ipsec_request_with(
            "vpn",
            "",
            &IpsecAuth::Psk { secret: "0xsecret" },
            None,
            &IpsecOptions::default(),
        )
        .unwrap();
        let c = r["config"].as_str().unwrap();
        assert!(c.contains("local {\n      auth = psk\n    }\n"), "{c}");
        assert!(c.contains("remote {\n      auth = psk\n      id = \"%any\"\n"), "{c}");
        assert!(
            c.contains("ike-cefiro-terminal {\n    secret = \"0sMHhzZWNyZXQ=\"\n"),
            "{c}"
        );
        assert!(
            ipsec_request_with(
                "vpn",
                "",
                &IpsecAuth::Psk { secret: "" },
                None,
                &IpsecOptions::default()
            )
            .is_err()
        );

        let xauth = IpsecAuth::Xauth {
            psk: "grupo",
            user: "ana",
            password: "pw",
        };
        let o = IpsecOptions {
            ikev1: true,
            local_id: "ventas".into(),
            ..Default::default()
        };
        let r = ipsec_request_with("asa.corp", "", &xauth, None, &o).unwrap();
        let c = r["config"].as_str().unwrap();
        for l in [
            "version = 1\n",
            "aggressive = yes\n",
            "modp1024",
            "local-1 {\n      auth = psk\n      id = \"ventas\"\n    }\n",
            "local-2 {\n      auth = xauth\n      xauth_id = \"ana\"\n",
            "xauth-cefiro-terminal {\n    id = \"ana\"\n    secret = \"pw\"\n",
            "esp_proposals = aes256-sha1",
        ] {
            assert!(c.contains(l), "{l}: {c}");
        }
        assert_eq!(c.matches('{').count(), c.matches('}').count());
    }

    #[test]
    fn wireguard_document() {
        let text = "[Interface]\n# comment\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\nAddress = 10.0.0.2/32\n\
                    Address = fd00::2/128\nDNS = 10.0.0.1\nTable = off\n\n[Peer]\n\
                    PublicKey = HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=\nEndpoint = vpn.x:51820\n\
                    AllowedIPs = 0.0.0.0/0\nPersistentKeepalive = 25\n";
        let doc = WgDoc::parse(text);
        assert_eq!(doc.address, "10.0.0.2/32, fd00::2/128");
        assert_eq!(doc.extra, ["Table = off"]);
        assert_eq!(doc.peers.len(), 1);
        assert_eq!(doc.peers[0].endpoint, "vpn.x:51820");
        assert!(doc.check().is_ok(), "{:?}", doc.check());
        assert_eq!(WgDoc::parse(&doc.to_config()), doc);
        assert!(validate(&doc.to_config(), true).is_ok());
        assert_eq!(
            wg_public_key(&doc.private_key).as_deref(),
            Some("HIgo9xNzJMWLKASShiTqIybxZ0U3wGLiUeJ1PKf8ykw=")
        );
        let k = wg_generate_key().unwrap();
        assert!(wg_key_ok(&k) && wg_public_key(&k).is_some());
        let mut bad = doc.clone();
        bad.peers[0].public_key = "nope".into();
        assert!(bad.check().is_err());
        let mut bad = doc.clone();
        bad.peers.clear();
        assert!(bad.check().is_err());
        let mut bad = doc.clone();
        bad.dns = "1.1.1.1\n[Peer]".into();
        assert!(bad.check().is_err());
        let mut bad = doc;
        bad.mtu = "10".into();
        assert!(bad.check().is_err());
    }

    /// The e2e test in QEMU connects with a copy of this configuration.
    #[test]
    fn e2e_test_uses_the_generated_swanctl() {
        let test = std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../image/test-e2e.py")).unwrap();
        let copy = test
            .split_once("SWANCTL_CLIENT = \"\"\"")
            .and_then(|(_, rest)| rest.split_once("\"\"\""))
            .unwrap()
            .0;
        let auth = IpsecAuth::Eap {
            user: "bob",
            password: "clave-ipsec",
        };
        let r = ipsec_request("203.0.113.2", "vpn.test", &auth, None).unwrap();
        assert_eq!(copy, r["config"].as_str().unwrap());
    }

    #[test]
    fn a_base32_seed_is_not_literal_text_for_openconnect() {
        for typed in [
            "JBSWY3DPEHPK3PXP",
            "jbsw y3dp ehpk 3pxp",
            "JBSW-Y3DP-EHPK-3PXP",
            "JBSWY3DPEHPK3PXP====",
        ] {
            assert_eq!(openconnect_seed(typed), "0x48656c6c6f21deadbeef");
        }
        assert_eq!(openconnect_seed("JBSWY3DPEHPK3PXP, 7"), "0x48656c6c6f21deadbeef,7");
        // RFC 4648, 10: every length of the last group.
        for (text, bytes) in [
            ("MY======", "f"),
            ("MZXQ====", "fo"),
            ("MZXW6===", "foo"),
            ("MZXW6YQ=", "foob"),
            ("MZXW6YTB", "fooba"),
        ] {
            assert_eq!(base32(text).as_deref(), Some(bytes.as_bytes()));
        }
        for other in ["0xAABB,3", "base32:JBSWY3DP,3", "sha256:0xaabb", "ABC189", "ABC", ""] {
            assert_eq!(openconnect_seed(other), other);
        }
        assert!(same_hotp_token("JBSWY3DPEHPK3PXP,7", "0x48656c6c6f21deadbeef"));
    }

    #[test]
    fn an_hotp_counter_only_goes_forward() {
        assert_eq!(hotp_advanced("0xaabb", 1).as_deref(), Some("0xaabb,1"));
        assert_eq!(hotp_advanced(" 0xaabb,7 ", 9).as_deref(), Some("0xaabb,9"));
        assert_eq!(hotp_advanced("0xaabb,7", 7), None);
        assert_eq!(hotp_advanced("0xaabb,7", 3), None);
        assert_eq!(
            hotp_advanced("0xaabb,7", u64::MAX),
            None,
            "not a counter it could be at"
        );
        assert!(same_hotp_token("0xaabb,7", "0xaabb"));
        assert!(!same_hotp_token("0xaabb,7", "0xaacc,7"));

        let request = |mode: &str, token: &str| {
            let mut req = openconnect_request("anyconnect", "vpn.example", "ana", "x", "").unwrap();
            let opts = OpenconnectOptions {
                token: mode.into(),
                ..Default::default()
            };
            let secrets = VpnSecrets {
                token: token.into(),
                ..Default::default()
            };
            openconnect_options(&mut req, &opts, &secrets).unwrap();
            req
        };
        // The gateway is the same one after using a code, and as it was
        // before the counter was kept.
        let first = request("hotp", "0xaabb");
        assert_eq!(without_hotp_counter(&first), first);
        assert_eq!(without_hotp_counter(&request("hotp", "0xaabb,12")), first);
        assert_ne!(without_hotp_counter(&request("hotp", "0xaacc,12")), first);
        let totp = request("totp", "0xaabb,12");
        assert_eq!(without_hotp_counter(&totp), totp);
    }

    #[test]
    fn summaries_and_fingerprints() {
        let wg = "[Interface]\nPrivateKey = k\nAddress = 10.8.0.2/24\n[Peer]\nEndpoint = vpn.x:51820\n";
        assert_eq!(summary(wg), "WireGuard · 10.8.0.2/24 · peers: 1 · vpn.x:51820");
        assert_eq!(
            summary("remote vpn.y 443 tcp\nauth-user-pass\n"),
            "OpenVPN · vpn.y 443 tcp · user and password"
        );
        assert!(validate(wg, true).is_ok());
        assert!(validate(wg, false).is_err());
        assert!(validate("remote a 1", false).is_ok());
        let a = fingerprint(&wireguard_request(wg));
        assert_eq!(a.len(), 10);
        assert_ne!(a, fingerprint(&wireguard_request("otra")));
    }
}
