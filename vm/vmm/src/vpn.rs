//! VPN configurations as the user imports them, turned into the agent's
//! `gw_up` requests.
//!
//! - WireGuard: a wg-quick `.conf`, passed as is.
//! - OpenVPN: a `.ovpn`. Files it names (`ca`, `cert`, `key`, `tls-auth`…)
//!   are inlined when importing, so the configuration is self-contained and
//!   can live in the Keychain. `auth-user-pass` is answered with the user and
//!   password Cefiro Terminal keeps, through a file only the gateway sees.
//! - openconnect (Cisco AnyConnect, GlobalProtect, Ivanti/Pulse, Fortinet…)
//!   and openfortivpn: server, user and password; the client asks for OTP
//!   codes while connecting.
//! - IPsec (IKEv2): server, identities and EAP password or a PKCS#12
//!   certificate, turned into a swanctl.conf for the gateway's own charon.

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::Path;

/// Directives whose argument is a file that can be written inline.
const INLINE: &[&str] = &[
    "ca",
    "cert",
    "key",
    "tls-auth",
    "tls-crypt",
    "tls-crypt-v2",
    "extra-certs",
    "dh",
    "crl-verify",
];

/// Inline PEM/key blocks whose contents are not OpenVPN directives.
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

/// Directives dropped from imported configurations: hooks, logging and
/// process management that Cefiro Terminal does itself (`--up`, `--down`, its own log),
/// or that only make sense on the machine the profile was exported for.
/// Common in real profiles (`setenv FORWARD_COMPATIBLE 1` in OpenVPN Access
/// Server ones, `script-security 2` + `up update-resolv-conf` on Linux), so
/// they are removed rather than refused.
const STRIPPED_OVPN_DIRECTIVES: &[&str] = &[
    "script-security",
    "up",
    "down",
    "down-pre",
    "up-delay",
    "up-restart",
    "route-up",
    "route-pre-down",
    "ipchange",
    "user",
    "group",
    "setenv",
    "setenv-safe",
    "log",
    "log-append",
    "status",
    "writepid",
    "daemon",
    "cd",
    "tmp-dir",
];

/// Directives that load code, run commands, read other files of the VM or
/// open a control channel: a profile with them is refused.
const FORBIDDEN_OVPN_DIRECTIVES: &[&str] = &[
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
    "chroot",
    "ifconfig-pool-persist",
    "replay-persist",
    "inetd",
    "tls-export-cert",
    "capath",
    "client-config-dir",
    "genkey",
    "dev-node",
    "http-proxy-user-pass",
];

const OVPN_FILE_DIRECTIVES: &[&str] = &[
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

const MAX_INLINE_FILE_BYTES: u64 = 1 << 20;

/// Tokenizes one OpenVPN configuration line, handling single/double quotes,
/// backslash escapes and `#`/`;` comments.
fn tokenize_ovpn_line(line: &str) -> Vec<String> {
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
    if in_token {
        tokens.push(cur);
    }
    tokens
}

/// Reads an external file referenced by a `.ovpn`, confined strictly within `dir`
/// (rejecting absolute paths, `..`, symlink escapes, oversized files and `</` tags).
fn read_confined_ovpn_file(dir: &Path, file: &str) -> Result<String, String> {
    let bytes = read_confined_ovpn_bytes(dir, file)?;
    let body = String::from_utf8(bytes).map_err(|_| format!("{file}: no es un archivo de texto"))?;
    if body.contains("</") {
        return Err(format!(
            "el archivo {file} contiene una etiqueta de cierre `</` no válida"
        ));
    }
    Ok(body)
}

/// The bytes of a file a `.ovpn` names, confined like [`read_confined_ovpn_file`].
fn read_confined_ovpn_bytes(dir: &Path, file: &str) -> Result<Vec<u8>, String> {
    let rel = Path::new(file);
    if file.is_empty()
        || rel.is_absolute()
        || file.starts_with('~')
        || rel
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir | std::path::Component::RootDir))
    {
        return Err(format!("ruta no permitida en la configuración OpenVPN: {file}"));
    }
    let base = std::fs::canonicalize(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let target = std::fs::canonicalize(dir.join(rel)).map_err(|e| format!("{file}: {e}"))?;
    if !target.starts_with(&base) {
        return Err(format!(
            "el archivo {file} apunta fuera de la carpeta del .ovpn y no se leerá"
        ));
    }
    let meta = std::fs::metadata(&target).map_err(|e| format!("{file}: {e}"))?;
    if meta.len() > MAX_INLINE_FILE_BYTES {
        return Err(format!("el archivo {file} supera el límite de 1 MiB"));
    }
    std::fs::read(&target).map_err(|e| format!("{file}: {e}"))
}

/// Inlines the files a `.ovpn` refers to (relative to `dir`, when importing
/// from disk). Pass `dir = None` when pasting from the clipboard so external
/// host files are never read. Also returns the user and password of an
/// `auth-user-pass FILE`, if it names one.
pub fn inline_ovpn(text: &str, dir: Option<&Path>) -> Result<(String, Option<(String, String)>), String> {
    let mut out = String::with_capacity(text.len());
    let mut creds = None;
    let mut in_tag: Option<String> = None;
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some(tag) = &in_tag {
            out.push_str(line);
            out.push('\n');
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_tag = None;
            }
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let lower = inner.to_ascii_lowercase();
            if OVPN_OPAQUE_TAGS.contains(&lower.as_str()) {
                in_tag = Some(lower);
                out.push_str(line);
                out.push('\n');
                continue;
            }
        }
        let words = tokenize_ovpn_line(line);
        let Some(first) = words.first() else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let directive = first.trim_start_matches('-').to_ascii_lowercase();
        if INLINE.contains(&directive.as_str())
            && let Some(file) = words.get(1)
            && file != "[inline]"
        {
            let Some(base) = dir else {
                return Err(format!(
                    "la configuración referencia el archivo externo «{file}»; impórtala desde su carpeta con «Importar…»"
                ));
            };
            let body = read_confined_ovpn_file(base, file)?;
            out.push_str(&format!("<{directive}>\n{}\n</{directive}>\n", body.trim_end()));
            if directive == "tls-auth"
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
                return Err(format!(
                    "la configuración referencia el archivo externo «{file}»; impórtala desde su carpeta con «Importar…»"
                ));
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
    for line in config.lines() {
        let trimmed = line.trim();
        if let Some(tag) = &in_tag {
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_tag = None;
            }
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let lower = inner.to_ascii_lowercase();
            if OVPN_OPAQUE_TAGS.contains(&lower.as_str()) {
                in_tag = Some(lower);
                continue;
            }
        }
        let words = tokenize_ovpn_line(line);
        if words
            .first()
            .is_some_and(|w| w.trim_start_matches('-').eq_ignore_ascii_case("auth-user-pass"))
        {
            return true;
        }
    }
    false
}

/// Sanitizes an OpenVPN config: rejects dangerous execution/file directives,
/// strips hooks/privilege lines that Cefiro Terminal manages itself, and optionally
/// rewrites `auth-user-pass` to `auth-user-pass auth.txt`.
pub fn sanitize_ovpn(config: &str, with_auth_file: bool) -> Result<String, String> {
    let mut out = String::with_capacity(config.len());
    let mut in_tag: Option<String> = None;
    for line in config.lines() {
        let trimmed = line.trim();
        if let Some(tag) = &in_tag {
            out.push_str(line);
            out.push('\n');
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_tag = None;
            }
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let lower = inner.to_ascii_lowercase();
            if OVPN_OPAQUE_TAGS.contains(&lower.as_str()) {
                in_tag = Some(lower);
                out.push_str(line);
                out.push('\n');
                continue;
            }
            if lower == "connection" || lower == "/connection" {
                out.push_str(line);
                out.push('\n');
                continue;
            }
        }
        let words = tokenize_ovpn_line(line);
        let Some(first) = words.first() else {
            out.push_str(line);
            out.push('\n');
            continue;
        };
        let directive = first.trim_start_matches('-').to_ascii_lowercase();
        if directive == "providers" {
            let valid =
                words.len() == 3 && words[1].eq_ignore_ascii_case("legacy") && words[2].eq_ignore_ascii_case("default");
            if !valid {
                return Err(
                    "la configuración OpenVPN contiene una directiva no permitida por seguridad: providers".into(),
                );
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        if directive.starts_with("management") || FORBIDDEN_OVPN_DIRECTIVES.contains(&directive.as_str()) {
            return Err(format!(
                "la configuración OpenVPN contiene una directiva no permitida por seguridad: {directive}"
            ));
        }
        if OVPN_FILE_DIRECTIVES.contains(&directive.as_str()) && words.get(1).is_some_and(|a| a != "[inline]") {
            return Err(format!(
                "la directiva `{directive}` con un archivo externo no está permitida: vuelve a importar el .ovpn desde su carpeta"
            ));
        }
        if STRIPPED_OVPN_DIRECTIVES.contains(&directive.as_str()) {
            continue;
        }
        if directive == "auth-user-pass" {
            if with_auth_file {
                out.push_str("auth-user-pass auth.txt\n");
            } else {
                out.push_str("auth-user-pass\n");
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if let Some(tag) = in_tag {
        return Err(format!(
            "etiqueta en línea sin cerrar en la configuración OpenVPN: <{tag}>"
        ));
    }
    Ok(out)
}

/// The `vpn` object of a `gw_up` request for an OpenVPN configuration.
pub fn openvpn_request(config: &str, user: &str, password: &str) -> Result<Value, String> {
    one_line("el usuario", user)?;
    one_line("la contraseña", password)?;
    if !ovpn_needs_password(config) {
        let clean = sanitize_ovpn(config, false)?;
        return Ok(json!({ "type": "openvpn", "config": clean }));
    }
    if user.is_empty() {
        return Err("el servidor OpenVPN pide usuario y contraseña: escríbelos en el gateway".into());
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

fn one_line(what: &str, v: &str) -> Result<(), String> {
    if v.contains(['\n', '\r', '\0']) {
        Err(format!("{what} no puede tener saltos de línea ni caracteres nulos"))
    } else {
        Ok(())
    }
}

/// The `vpn` object of a `gw_up` request for openconnect.
pub fn openconnect_request(
    protocol: &str,
    server: &str,
    user: &str,
    password: &str,
    authgroup: &str,
) -> Result<Value, String> {
    if !OPENCONNECT_PROTOCOLS.iter().any(|(p, _)| *p == protocol) {
        return Err(format!("protocolo desconocido: {protocol}"));
    }
    if server.trim().is_empty() {
        return Err("falta el servidor de la VPN".into());
    }
    for (what, v) in [
        ("el servidor", server),
        ("el usuario", user),
        ("la contraseña", password),
        ("el grupo", authgroup),
    ] {
        one_line(what, v)?;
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
pub fn openconnect_saml(mut req: Value) -> Result<Value, String> {
    if req["protocol"] != "anyconnect" {
        return Err("el inicio de sesión SAML en el navegador solo está disponible para Cisco AnyConnect".into());
    }
    if let Some(o) = req.as_object_mut() {
        o.remove("password");
        o.insert("saml".into(), Value::Bool(true));
    }
    Ok(req)
}

/// The `vpn` object of a `gw_up` request for openfortivpn. `trusted_cert`
/// holds SHA-256 digests of server certificates, separated by commas or spaces.
pub fn openfortivpn_request(server: &str, user: &str, password: &str, trusted_cert: &str) -> Result<Value, String> {
    if server.trim().is_empty() {
        return Err("falta el servidor de la VPN".into());
    }
    for (what, v) in [
        ("el servidor", server),
        ("el usuario", user),
        ("la contraseña", password),
    ] {
        one_line(what, v)?;
    }
    let mut certs: Vec<String> = Vec::new();
    for raw in trusted_cert
        .split([',', ' ', '\n', '\r', '\t'])
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        if !raw.chars().all(|ch| ch.is_ascii_hexdigit() || ch == ':') {
            return Err(format!("huella de certificado no válida: {raw}"));
        }
        let hex: String = raw.chars().filter(|&ch| ch != ':').collect();
        if hex.len() != 64 {
            return Err(format!(
                "la huella SHA-256 debe tener 64 dígitos hexadecimales (tiene {}): {raw}",
                hex.len()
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

/// A swanctl.conf string value, quoted.
fn swan_str(what: &str, v: &str) -> Result<String, String> {
    one_line(what, v)?;
    Ok(format!("\"{}\"", v.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// A swanctl.conf secret: quoted, or base64 when swanctl would read it as
/// hex or base64 (`0x…`, `0s…`).
fn swan_secret(what: &str, v: &str) -> Result<String, String> {
    use base64::Engine;
    one_line(what, v)?;
    let low = v.to_ascii_lowercase();
    if low.starts_with("0x") || low.starts_with("0s") {
        Ok(format!(
            "\"0s{}\"",
            base64::engine::general_purpose::STANDARD.encode(v.as_bytes())
        ))
    } else {
        swan_str(what, v)
    }
}

/// A proposal list as typed (`aes256-sha256-modp2048, aes128…`), checked.
fn swan_proposals(what: &str, v: &str) -> Result<String, String> {
    let list: Vec<&str> = v.split([',', ' ']).map(str::trim).filter(|p| !p.is_empty()).collect();
    if list
        .iter()
        .any(|p| !p.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'))
    {
        return Err(format!("{what}: solo letras, números y guiones, separados por comas"));
    }
    Ok(list.join(","))
}

/// Networks for `remote_ts` (`10.0.0.0/8, 192.168.1.0/24`), checked.
fn swan_routes(v: &str) -> Result<String, String> {
    let mut out = Vec::new();
    for net in v.split([',', ' ', ';']).map(str::trim).filter(|n| !n.is_empty()) {
        let (addr, len) = net.split_once('/').unwrap_or((net, ""));
        let ip: std::net::IpAddr = addr.parse().map_err(|_| format!("red no válida en las rutas: {net}"))?;
        let max = if ip.is_ipv4() { 32 } else { 128 };
        if !len.is_empty() && len.parse::<u8>().map_or(true, |l| l > max) {
            return Err(format!("prefijo no válido en las rutas: {net}"));
        }
        out.push(net.to_string());
    }
    Ok(out.join(","))
}

/// Splits a PEM bundle into individual `-----BEGIN CERTIFICATE-----…-----END CERTIFICATE-----`
/// blocks so strongSwan loads every root and intermediate CA in `x509ca/`.
fn split_pem_certs(pem: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut inside = false;
    for line in pem.lines() {
        if line.contains("-----BEGIN CERTIFICATE-----") {
            inside = true;
            cur.clear();
        }
        if inside {
            cur.push_str(line);
            cur.push('\n');
        }
        if inside && line.contains("-----END CERTIFICATE-----") {
            inside = false;
            out.push(std::mem::take(&mut cur));
        }
    }
    out
}

/// XFRM interface id of the gateway's `ipsec0` (the agent's IPSEC_IF_ID).
const IPSEC_IF_ID: u32 = 0x52;

/// IKEv1 proposals tried when none are given: what Cisco ASA and most
/// firewalls offer to their "Cisco IPSec" clients, then strongSwan's.
const IKEV1_IKE: &str = "aes256-sha1-modp1024,aes128-sha1-modp1024,3des-sha1-modp1024,aes256-sha256-modp2048,default";
const IKEV1_ESP: &str = "aes256-sha1,aes128-sha1,3des-sha1,default";

/// The `vpn` object of a `gw_up` request for IKEv2 with default settings.
pub fn ipsec_request(server: &str, remote_id: &str, auth: &IpsecAuth, ca_pem: Option<&str>) -> Result<Value, String> {
    ipsec_request_with(server, remote_id, auth, ca_pem, &IpsecOptions::default())
}

/// The `vpn` object of a `gw_up` request for IPsec: a swanctl.conf that
/// routes the tunnel through the gateway's `ipsec0`, plus its files.
/// `remote_id` defaults to the server name (any, with a pre-shared key);
/// `ca_pem` replaces the system CAs.
pub fn ipsec_request_with(
    server: &str,
    remote_id: &str,
    auth: &IpsecAuth,
    ca_pem: Option<&str>,
    opts: &IpsecOptions,
) -> Result<Value, String> {
    use base64::Engine;
    let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
    let server = server.trim();
    if server.is_empty() {
        return Err("falta el servidor de la VPN".into());
    }
    let ikev1 = matches!(auth, IpsecAuth::Xauth { .. });
    let psk = matches!(auth, IpsecAuth::Psk { .. } | IpsecAuth::Xauth { .. });
    let remote_id = match remote_id.trim() {
        "" if psk => "%any",
        "" => server,
        id => id,
    };
    let local_id = opts.local_id.trim();
    let id_line = |indent: &str| -> Result<String, String> {
        Ok(if local_id.is_empty() {
            String::new()
        } else {
            format!("{indent}id = {}\n", swan_str("la identidad local", local_id)?)
        })
    };
    let mut files = serde_json::Map::new();
    let (locals, secrets) = match auth {
        IpsecAuth::Eap { user, password } => {
            if user.trim().is_empty() {
                return Err("falta el usuario".into());
            }
            let user = swan_str("el usuario", user.trim())?;
            let secret = swan_secret("la contraseña", password)?;
            (
                format!(
                    "    local {{\n      auth = eap\n      eap_id = {user}\n{}    }}\n",
                    id_line("      ")?
                ),
                format!("  eap-cefiro-terminal {{\n    id = {user}\n    secret = {secret}\n  }}\n"),
            )
        }
        IpsecAuth::Certificate { id, p12, password } => {
            if p12.is_empty() {
                return Err("falta el certificado (.p12)".into());
            }
            files.insert("pkcs12/client.p12".into(), b64(p12).into());
            let id_line = if id.trim().is_empty() {
                String::new()
            } else {
                format!("      id = {}\n", swan_str("la identidad", id.trim())?)
            };
            (
                format!("    local {{\n      auth = pubkey\n{id_line}    }}\n"),
                format!(
                    "  pkcs12-cefiro-terminal {{\n    file = client.p12\n    secret = {}\n  }}\n",
                    swan_secret("la contraseña del certificado", password)?
                ),
            )
        }
        IpsecAuth::CertificateEap {
            id,
            p12,
            p12_password,
            user,
            password,
        } => {
            if p12.is_empty() {
                return Err("falta el certificado (.p12)".into());
            }
            if user.trim().is_empty() {
                return Err("falta el usuario".into());
            }
            files.insert("pkcs12/client.p12".into(), b64(p12).into());
            let id_line = if id.trim().is_empty() {
                String::new()
            } else {
                format!("      id = {}\n", swan_str("la identidad", id.trim())?)
            };
            let user = swan_str("el usuario", user.trim())?;
            (
                format!(
                    "    local-1 {{\n      auth = pubkey\n{id_line}    }}\n    local-2 {{\n      auth = eap\n      eap_id = {user}\n    }}\n"
                ),
                format!(
                    "  pkcs12-cefiro-terminal {{\n    file = client.p12\n    secret = {}\n  }}\n  eap-cefiro-terminal {{\n    id = {user}\n    secret = {}\n  }}\n",
                    swan_secret("la contraseña del certificado", p12_password)?,
                    swan_secret("la contraseña", password)?
                ),
            )
        }
        IpsecAuth::Psk { secret } => {
            if secret.is_empty() {
                return Err("falta la clave compartida".into());
            }
            (
                format!("    local {{\n      auth = psk\n{}    }}\n", id_line("      ")?),
                format!(
                    "  ike-cefiro-terminal {{\n    secret = {}\n  }}\n",
                    swan_secret("la clave compartida", secret)?
                ),
            )
        }
        IpsecAuth::Xauth { psk, user, password } => {
            if psk.is_empty() {
                return Err("falta la clave compartida del grupo".into());
            }
            if user.trim().is_empty() {
                return Err("falta el usuario".into());
            }
            let user = swan_str("el usuario", user.trim())?;
            (
                format!(
                    "    local-1 {{\n      auth = psk\n{}    }}\n    local-2 {{\n      auth = xauth\n      xauth_id = {user}\n    }}\n",
                    id_line("      ")?
                ),
                format!(
                    "  ike-cefiro-terminal {{\n    secret = {}\n  }}\n  xauth-cefiro-terminal {{\n    id = {user}\n    secret = {}\n  }}\n",
                    swan_secret("la clave compartida", psk)?,
                    swan_secret("la contraseña", password)?
                ),
            )
        }
    };
    if let Some(ca) = ca_pem.filter(|c| !c.trim().is_empty()) {
        let certs = split_pem_certs(ca);
        if certs.is_empty() {
            return Err("la CA no es un certificado PEM".into());
        }
        if certs.len() == 1 {
            files.insert("x509ca/ca.pem".into(), b64(certs[0].as_bytes()).into());
        } else {
            for (i, cert) in certs.iter().enumerate() {
                files.insert(format!("x509ca/ca-{i}.pem"), b64(cert.as_bytes()).into());
            }
        }
    }
    // Optional lines: none of them with the default options.
    let mut conn_extra = String::new();
    let ike = match swan_proposals("las propuestas IKE", &opts.ike)? {
        p if p.is_empty() && ikev1 => IKEV1_IKE.to_string(),
        p => p,
    };
    if !ike.is_empty() {
        conn_extra += &format!("    proposals = {ike}\n");
    }
    if ikev1 {
        conn_extra += "    aggressive = yes\n";
    }
    if opts.no_mobike && !ikev1 {
        conn_extra += "    mobike = no\n";
    }
    let mut child_extra = String::new();
    let esp = match swan_proposals("las propuestas ESP", &opts.esp)? {
        p if p.is_empty() && ikev1 => IKEV1_ESP.to_string(),
        p => p,
    };
    if !esp.is_empty() {
        child_extra += &format!("        esp_proposals = {esp}\n");
    }
    let routes = match swan_routes(&opts.routes)? {
        r if r.is_empty() => "0.0.0.0/0".to_string(),
        r => r,
    };
    let dpd = if opts.dpd == 0 { 30 } else { opts.dpd.clamp(5, 3600) };
    let remote_auth = if psk { "psk" } else { "pubkey" };
    let config = format!(
        "connections {{
  cefiro-terminal {{
    version = {version}
    remote_addrs = {server}
    vips = 0.0.0.0
    if_id_in = {IPSEC_IF_ID}
    if_id_out = {IPSEC_IF_ID}
    dpd_delay = {dpd}s
{conn_extra}{locals}    remote {{
      auth = {remote_auth}
      id = {remote_id}
    }}
    children {{
      cefiro-terminal {{
        remote_ts = {routes}
{child_extra}        if_id_in = {IPSEC_IF_ID}
        if_id_out = {IPSEC_IF_ID}
        set_mark_out = 0/0x1
        updown = /usr/sbin/cefiro-terminal-vm-agent ipsec-updown
        start_action = start
        dpd_action = restart
      }}
    }}
  }}
}}
secrets {{
{secrets}}}
",
        version = if ikev1 { 1 } else { 2 },
        server = swan_str("el servidor", server)?,
        remote_id = swan_str("la identidad del servidor", remote_id)?,
    );
    Ok(json!({ "type": "ipsec", "config": config, "files": files }))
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
    /// the OTP codes, like RSA/TOTP soft tokens in the official clients.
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

fn check_tls(v: &str) -> Result<(), String> {
    if v.is_empty() || TLS_VERSIONS.contains(&v) {
        Ok(())
    } else {
        Err(format!("versión de TLS no válida: {v}"))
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
pub fn apply_openvpn_options(config: &str, opts: &OpenvpnOptions) -> Result<String, String> {
    if opts.is_default() {
        return Ok(config.to_string());
    }
    let proto = match opts.proto.as_str() {
        "" => None,
        "udp" => Some("udp"),
        "tcp" => Some("tcp-client"),
        p => return Err(format!("protocolo OpenVPN no válido: {p}")),
    };
    check_tls(&opts.tls_min)?;
    let server = opts.server.trim();
    one_line("el servidor", server)?;
    let mut out = String::with_capacity(config.len() + 256);
    let mut in_tag: Option<String> = None;
    let mut first_port: Option<String> = None;
    for line in config.lines() {
        let trimmed = line.trim();
        if let Some(tag) = &in_tag {
            out.push_str(line);
            out.push('\n');
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_tag = None;
            }
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let lower = inner.to_ascii_lowercase();
            if lower == "connection" && !server.is_empty() {
                return Err("el perfil tiene bloques <connection>: cambia el servidor en el propio .ovpn".into());
            }
            if OVPN_OPAQUE_TAGS.contains(&lower.as_str()) {
                in_tag = Some(lower);
            }
            out.push_str(line);
            out.push('\n');
            continue;
        }
        let words = tokenize_ovpn_line(line);
        let directive = words
            .first()
            .map(|w| w.trim_start_matches('-').to_ascii_lowercase())
            .unwrap_or_default();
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
    out.push_str("# Cefiro Terminal: opciones del editor de gateways\n");
    if !server.is_empty() {
        let (host, port) = host_port(server);
        let port = port.map(str::to_string).or(first_port).unwrap_or_else(|| "1194".into());
        if host.is_empty() || host.starts_with('-') || host.contains(char::is_whitespace) {
            return Err(format!("servidor no válido: {server}"));
        }
        if port.parse::<u16>().map_or(true, |p| p == 0) {
            return Err(format!("puerto no válido: {port}"));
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
pub fn replace_ovpn_client_cert(config: &str, p12_b64: &str) -> Result<String, String> {
    use base64::Engine;
    let p12 = base64::engine::general_purpose::STANDARD
        .decode(p12_b64.trim())
        .map_err(|_| "el certificado de cliente no es válido".to_string())?;
    if p12.is_empty() {
        return Err("falta el certificado de cliente".into());
    }
    let mut out = String::with_capacity(config.len() + p12_b64.len() + 32);
    let mut in_tag: Option<(String, bool)> = None;
    for line in config.lines() {
        let trimmed = line.trim();
        if let Some((tag, skip)) = &in_tag {
            if !skip {
                out.push_str(line);
                out.push('\n');
            }
            if trimmed.eq_ignore_ascii_case(&format!("</{tag}>")) {
                in_tag = None;
            }
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('<').and_then(|s| s.strip_suffix('>')) {
            let lower = inner.to_ascii_lowercase();
            if OVPN_OPAQUE_TAGS.contains(&lower.as_str()) {
                let skip = matches!(lower.as_str(), "cert" | "key" | "pkcs12");
                in_tag = Some((lower, skip));
                if !skip {
                    out.push_str(line);
                    out.push('\n');
                }
                continue;
            }
        }
        let words = tokenize_ovpn_line(line);
        let directive = words
            .first()
            .map(|w| w.trim_start_matches('-').to_ascii_lowercase())
            .unwrap_or_default();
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
) -> Result<Value, String> {
    let source = if opts.cert {
        replace_ovpn_client_cert(config, &secrets.cert)?
    } else {
        config.to_string()
    };
    let mut req = openvpn_request(&source, user, password)?;
    let mut cfg = apply_openvpn_options(req["config"].as_str().unwrap_or_default(), opts)?;
    let key_password = secrets.key_password.as_str();
    if !key_password.is_empty() {
        one_line("la contraseña de la clave", key_password)?;
        cfg.push_str("askpass key-pass.txt\n");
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
pub fn openconnect_options(req: &mut Value, opts: &OpenconnectOptions, secrets: &VpnSecrets) -> Result<(), String> {
    for (what, key, v) in [
        ("el grupo de usuario", "usergroup", &opts.usergroup),
        ("el certificado del servidor", "servercert", &opts.servercert),
    ] {
        let v = v.trim();
        one_line(what, v)?;
        if v.contains(char::is_whitespace) {
            return Err(format!("{what} no puede tener espacios"));
        }
        if !v.is_empty() {
            put(req, key, v);
        }
    }
    let mut o = serde_json::Map::new();
    if !opts.os.is_empty() {
        if !OPENCONNECT_OS.iter().any(|(os, _)| *os == opts.os) {
            return Err(format!("sistema operativo no válido: {}", opts.os));
        }
        o.insert("os".into(), opts.os.clone().into());
    }
    for (what, key, v) in [
        ("el User-Agent", "useragent", &opts.useragent),
        ("la versión", "version_string", &opts.version_string),
        ("el nombre del equipo", "local_hostname", &opts.local_hostname),
    ] {
        let v = v.trim();
        one_line(what, v)?;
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
                return Err("falta la semilla del token OTP".into());
            }
            one_line("la semilla del token", seed)?;
            o.insert("token_mode".into(), opts.token.clone().into());
            o.insert("token_secret".into(), seed.into());
        }
        t => return Err(format!("tipo de token no válido: {t}")),
    }
    if opts.cert {
        if secrets.cert.is_empty() {
            return Err("falta el certificado de cliente".into());
        }
        one_line("la contraseña del certificado", &secrets.key_password)?;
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
pub fn openfortivpn_options(req: &mut Value, opts: &FortivpnOptions, secrets: &VpnSecrets) -> Result<(), String> {
    let mut o = serde_json::Map::new();
    let realm = opts.realm.trim();
    if !realm.is_empty() {
        if !realm
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(format!("realm no válido: {realm}"));
        }
        o.insert("realm".into(), realm.into());
    }
    if opts.cert {
        if secrets.cert.is_empty() || secrets.key.is_empty() {
            return Err("falta el certificado de cliente o su clave privada".into());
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

    /// What is wrong with it, if anything.
    pub fn check_interface(&self) -> Result<(), String> {
        let fields = [
            ("la clave privada", &self.private_key),
            ("las direcciones", &self.address),
            ("el DNS", &self.dns),
            ("el MTU", &self.mtu),
            ("el puerto", &self.listen_port),
        ];
        for (what, v) in fields {
            one_line(what, v)?;
            if v.contains(['[', ']', '=']) && what != "la clave privada" {
                return Err(format!("{what} no puede tener «[», «]» ni «=»"));
            }
        }
        if !wg_key_ok(&self.private_key) {
            return Err("la clave privada no es válida (32 bytes en base64)".into());
        }
        if self.address.trim().is_empty() {
            return Err("falta la dirección de la interfaz (Address)".into());
        }
        if !self.mtu.trim().is_empty()
            && self
                .mtu
                .trim()
                .parse::<u32>()
                .map_or(true, |m| !(576..=9000).contains(&m))
        {
            return Err("el MTU debe estar entre 576 y 9000".into());
        }
        if !self.listen_port.trim().is_empty() && self.listen_port.trim().parse::<u16>().is_err() {
            return Err("el puerto de escucha no es válido".into());
        }
        Ok(())
    }
    pub fn check(&self) -> Result<(), String> {
        self.check_interface()?;
        if self.peers.is_empty() {
            return Err("añade al menos un par (peer)".into());
        }
        for (i, p) in self.peers.iter().enumerate() {
            let n = i + 1;
            for v in [
                &p.public_key,
                &p.preshared_key,
                &p.endpoint,
                &p.allowed_ips,
                &p.keepalive,
            ] {
                one_line("el par", v)?;
                if v.contains(['[', ']']) && !v.contains("]:") {
                    return Err(format!("el par {n} tiene «[» o «]» fuera de un endpoint IPv6"));
                }
            }
            if !wg_key_ok(&p.public_key) {
                return Err(format!("la clave pública del par {n} no es válida"));
            }
            if !p.preshared_key.trim().is_empty() && !wg_key_ok(&p.preshared_key) {
                return Err(format!("la clave precompartida del par {n} no es válida"));
            }
            if p.allowed_ips.trim().is_empty() {
                return Err(format!("faltan las IP permitidas (AllowedIPs) del par {n}"));
            }
            if !p.keepalive.trim().is_empty() && p.keepalive.trim().parse::<u16>().is_err() {
                return Err(format!("el keepalive del par {n} debe ser un número de segundos"));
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
pub fn wg_generate_key() -> Result<String, String> {
    use base64::Engine;
    use std::io::Read;
    let mut k = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut k))
        .map_err(|e| format!("no se pudo generar la clave: {e}"))?;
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

pub fn wireguard_request(config: &str) -> Value {
    json!({ "type": "wireguard", "config": normalize_wireguard(config) })
}

/// A short fingerprint of a `gw_up` request, so the VM's copy of a gateway is
/// replaced when its configuration changes.
pub fn fingerprint(vpn: &Value) -> String {
    let h = Sha256::digest(vpn.to_string().as_bytes());
    h.iter().take(5).map(|b| format!("{b:02x}")).collect()
}

/// One line describing a configuration, for the editor.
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
        let addr = get("Address").unwrap_or_else(|| "sin dirección".into());
        let ep = get("Endpoint").unwrap_or_else(|| "sin endpoint".into());
        format!(
            "WireGuard · {addr} · {peers} peer{} · {ep}",
            if peers == 1 { "" } else { "s" }
        )
    } else {
        let remote = get("remote").unwrap_or_else(|| "sin servidor (remote)".into());
        let auth = if ovpn_needs_password(config) {
            " · usuario y contraseña"
        } else {
            ""
        };
        format!("OpenVPN · {remote}{auth}")
    }
}

/// Checks that `text` looks like the kind of configuration expected.
pub fn validate(text: &str, wireguard: bool) -> Result<(), String> {
    if wireguard {
        if !text.contains("[Interface]") || !text.contains("[Peer]") {
            return Err("no parece una configuración WireGuard (faltan [Interface] o [Peer])".into());
        }
    } else if !text.lines().any(|l| l.trim_start().starts_with("remote ")) {
        return Err("no parece una configuración OpenVPN (falta la línea remote)".into());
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
        assert!(openvpn_request("remote a 1\n<ca>\nunclosed\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nproviders legacy default\n", "", "").is_ok());
        assert!(openvpn_request("remote a 1\nproviders /tmp/evil.so\n", "", "").is_err());
        assert!(openvpn_request("remote a 1\nauth-user-pass\n", "ana\npw", "x").is_err());
        let r = openvpn_request("remote a 1\n", "", "").unwrap();
        assert!(r.get("files").is_none());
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
            "remote a 1\n<ca>\nC\n</ca>\n<pkcs12>\nUDEy\n</pkcs12>\n# Cefiro Terminal: opciones del editor de gateways\naskpass key-pass.txt\n"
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
        assert_eq!(r["options"]["token_secret"], "JBSWY3DPEHPK3PXP");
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
    fn summaries_and_fingerprints() {
        let wg = "[Interface]\nPrivateKey = k\nAddress = 10.8.0.2/24\n[Peer]\nEndpoint = vpn.x:51820\n";
        assert_eq!(summary(wg), "WireGuard · 10.8.0.2/24 · 1 peer · vpn.x:51820");
        assert_eq!(
            summary("remote vpn.y 443 tcp\nauth-user-pass\n"),
            "OpenVPN · vpn.y 443 tcp · usuario y contraseña"
        );
        assert!(validate(wg, true).is_ok());
        assert!(validate(wg, false).is_err());
        assert!(validate("remote a 1", false).is_ok());
        let a = fingerprint(&wireguard_request(wg));
        assert_eq!(a.len(), 10);
        assert_ne!(a, fingerprint(&wireguard_request("otra")));
    }
}
