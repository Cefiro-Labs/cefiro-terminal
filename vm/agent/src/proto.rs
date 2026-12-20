//! Control protocol between the host (`cefiro-terminal-vmm`) and the agent.
//!
//! One JSON object per line in each direction. Every request gets exactly one
//! reply line, `{"ok":true,…}` or `{"ok":false,"error":"…"}`. After a
//! successful `connect` reply the connection stops being line based and
//! becomes a raw byte pipe to the requested host, so the host opens one
//! control connection per proxied TCP connection.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// Parsed once per request line: the size of `GwUp` does not matter.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Request {
    Ping,
    /// Set the guest clock (no RTC in the VM); milliseconds since the epoch.
    SetTime {
        unix_ms: u64,
    },
    GwUp {
        id: String,
        vpn: Vpn,
    },
    GwDown {
        id: String,
    },
    GwList,
    GwLog {
        id: String,
    },
    /// The Mac woke up or changed networks: make every tunnel check itself
    /// now instead of waiting for its timeouts.
    GwKick,
    /// The guest's load (CPU time and memory), for the host's charts.
    Stats,
    /// Answer the pending prompt of a gateway's VPN client (OTP, push…).
    GwInput {
        id: String,
        text: String,
    },
    /// Open a TCP connection from inside gateway `gw`; on success the control
    /// connection turns into a raw pipe.
    Connect {
        gw: String,
        host: String,
        port: u16,
    },
    /// Diagnostics: run a command in the root namespace and return its output.
    Exec {
        argv: Vec<String>,
    },
    Poweroff,
}

/// How a gateway reaches its private network.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Vpn {
    /// A wg-quick style configuration (`[Interface]` + `[Peer]`).
    Wireguard { config: String },
    /// An OpenVPN client configuration; `files` are written next to it
    /// (certificates, `auth-user-pass` files…), keyed by file name.
    Openvpn {
        config: String,
        #[serde(default)]
        files: BTreeMap<String, String>,
    },
    /// openconnect: Cisco AnyConnect, GlobalProtect, Ivanti/Pulse,
    /// Fortinet, F5 and Array (`protocol` as openconnect names them).
    Openconnect {
        protocol: String,
        server: String,
        #[serde(default)]
        user: String,
        #[serde(default)]
        password: String,
        #[serde(default)]
        authgroup: String,
        /// `--usergroup` (e.g. `portal` or `gateway` for GlobalProtect).
        #[serde(default)]
        usergroup: String,
        /// Pinned server certificate (`pin-sha256:…`) for servers whose
        /// certificate the system CAs do not trust.
        #[serde(default)]
        servercert: String,
        /// A session cookie obtained elsewhere (SAML login); skips the login.
        #[serde(default)]
        cookie: String,
        /// Single sign-on in the Mac's browser (Cisco "external browser"
        /// SAML): openconnect waits on 127.0.0.1:29786 inside the gateway,
        /// the login URL shows up in `gw_list` as `saml_url`, and the host
        /// relays the browser's final redirect into the gateway.
        #[serde(default)]
        saml: bool,
        /// Client settings beyond the login (OS reported, DTLS, software
        /// token, client certificate…).
        #[serde(default)]
        options: OpenconnectOptions,
    },
    /// openfortivpn (FortiGate SSL VPN over PPP).
    Openfortivpn {
        /// `host` or `host:port`.
        server: String,
        #[serde(default)]
        user: String,
        #[serde(default)]
        password: String,
        /// SHA-256 digests of server certificates to trust.
        #[serde(default)]
        trusted_cert: Vec<String>,
        /// `SVPNCOOKIE` of a session the host opened (SAML login in the
        /// Mac's browser); replaces user and password.
        #[serde(default)]
        cookie: String,
        #[serde(default)]
        options: FortiOptions,
    },
    /// strongSwan (IKEv2/IPsec): a swanctl.conf and the files it refers to,
    /// keyed by their path under the swanctl directory (`x509ca/ca.pem`…),
    /// base64 encoded.
    Ipsec {
        config: String,
        #[serde(default)]
        files: BTreeMap<String, String>,
    },
    /// Any other client, run inside the gateway's namespaces.
    Command { argv: Vec<String> },
    /// No tunnel and no kill switch: traffic leaves through the VM uplink.
    /// Only meant for tests.
    None,
}

/// openconnect settings beyond server and credentials.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct OpenconnectOptions {
    /// `--os`: the operating system reported to the server.
    pub os: String,
    pub useragent: String,
    pub version_string: String,
    pub local_hostname: String,
    pub no_dtls: bool,
    pub mtu: u32,
    pub disable_ipv6: bool,
    pub allow_insecure_crypto: bool,
    /// `totp` or `hotp`: openconnect generates the OTP codes from `token_secret`.
    pub token_mode: String,
    pub token_secret: String,
    /// Client certificate (PKCS#12 or PEM), base64.
    pub cert: String,
    pub cert_password: String,
}

/// openfortivpn settings beyond server and credentials.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default)]
pub struct FortiOptions {
    pub realm: String,
    /// Client certificate and its private key (PEM), base64.
    pub user_cert: String,
    pub user_key: String,
    pub min_tls: String,
    pub seclevel_1: bool,
    pub insecure_ssl: bool,
    pub no_ftm_push: bool,
}

impl Vpn {
    pub fn kind(&self) -> &'static str {
        match self {
            Vpn::Wireguard { .. } => "wireguard",
            Vpn::Openvpn { .. } => "openvpn",
            Vpn::Openconnect { .. } => "openconnect",
            Vpn::Openfortivpn { .. } => "openfortivpn",
            Vpn::Ipsec { .. } => "ipsec",
            Vpn::Command { .. } => "command",
            Vpn::None => "none",
        }
    }
}

#[derive(Debug, Serialize)]
pub struct GatewayInfo {
    pub id: String,
    pub index: u32,
    pub vpn: &'static str,
    /// `up`, `starting` or `down` (the VPN client exited).
    pub state: String,
    pub dns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rx_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tx_bytes: Option<u64>,
    /// Age of the oldest peer's last WireGuard handshake.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handshake_age_secs: Option<u64>,
    /// What the VPN client is waiting for the user to type, if anything.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt: Option<String>,
    /// Monotonic id of the active prompt, so the host never asks the same
    /// question twice while the VPN server validates the answer.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prompt_id: Option<u64>,
    /// Single sign-on URL the VPN client wants opened in a browser.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saml_url: Option<String>,
}

pub fn ok(extra: serde_json::Value) -> String {
    let mut v = serde_json::json!({ "ok": true });
    if let (Some(obj), serde_json::Value::Object(more)) = (v.as_object_mut(), extra) {
        obj.extend(more);
    }
    v.to_string()
}

pub fn err(msg: impl std::fmt::Display) -> String {
    serde_json::json!({ "ok": false, "error": msg.to_string() }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_requests() {
        let r: Request = serde_json::from_str(r#"{"op":"connect","gw":"a","host":"x.y","port":22}"#).unwrap();
        assert!(matches!(r, Request::Connect { port: 22, .. }));
        let r: Request =
            serde_json::from_str(r#"{"op":"gw_up","id":"a","vpn":{"type":"wireguard","config":"[Interface]"}}"#)
                .unwrap();
        assert!(matches!(
            r,
            Request::GwUp {
                vpn: Vpn::Wireguard { .. },
                ..
            }
        ));
        let r: Request =
            serde_json::from_str(r#"{"op":"gw_up","id":"b","vpn":{"type":"openvpn","config":"c"}}"#).unwrap();
        assert!(matches!(
            r,
            Request::GwUp {
                vpn: Vpn::Openvpn { .. },
                ..
            }
        ));
        let r: Request = serde_json::from_str(
            r#"{"op":"gw_up","id":"c","vpn":{"type":"openconnect","protocol":"gp","server":"vpn.example"}}"#,
        )
        .unwrap();
        assert!(matches!(
            r,
            Request::GwUp {
                vpn: Vpn::Openconnect { .. },
                ..
            }
        ));
        let r: Request = serde_json::from_str(
            r#"{"op":"gw_up","id":"d","vpn":{"type":"openconnect","protocol":"gp","server":"v","options":{"os":"win","no_dtls":true}}}"#,
        )
        .unwrap();
        let Request::GwUp {
            vpn: Vpn::Openconnect { options, .. },
            ..
        } = r
        else {
            panic!("openconnect")
        };
        assert!(options.no_dtls && options.os == "win" && options.mtu == 0);
        let r: Request = serde_json::from_str(r#"{"op":"gw_input","id":"c","text":"123456"}"#).unwrap();
        assert!(matches!(r, Request::GwInput { .. }));
        assert!(serde_json::from_str::<Request>(r#"{"op":"nope"}"#).is_err());
    }

    #[test]
    fn replies() {
        assert_eq!(ok(serde_json::json!({})), r#"{"ok":true}"#);
        assert_eq!(ok(serde_json::json!({"n":1})), r#"{"n":1,"ok":true}"#);
        assert_eq!(err("x"), r#"{"error":"x","ok":false}"#);
    }
}
