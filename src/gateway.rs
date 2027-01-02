//! Gateways: where a profile's connections leave from.
//!
//! A gateway is a named exit point shared by many profiles: a proxy (SOCKS5,
//! HTTP CONNECT or a command), an SSH server used as a jump host, or a VPN
//! (WireGuard, OpenVPN, openconnect for Cisco/GlobalProtect/Ivanti/Fortinet,
//! openfortivpn, IPsec IKEv2) that runs isolated inside the gateway micro-VM
//! (`vmd`), so it never changes the Mac's routes or DNS. Profiles
//! and folders pick one (folders pass it down to what they contain), and every
//! network backend (SSH, Telnet, VNC, RDP) asks [`connect`] for its stream
//! instead of opening a TCP connection from the Mac.
//!
//! Hosts reached through a gateway live on another network, where addresses
//! can repeat (two clients with the same 10.0.0.5), so each gateway keeps its
//! own SSH `known_hosts` and its own RDP fingerprints.
//!
//! A profile that names a gateway never falls back to a direct connection: a
//! gateway that no longer exists refuses to connect.
//!
//! Gateways nest as they hang from one another in the sidebar: a proxy or an
//! SSH jump host goes out through the gateway above it, and a VPN of the VM
//! through the VPN of the VM above it (only those: the VPNs run in the VM,
//! the rest on the Mac). VM VPNs may also split the traffic and the names
//! they resolve ([`Gateway::routing`]).

use cefiro_terminal_vmm::vpn::proto::routing::Routing;
use cefiro_terminal_vmm::vpn::{FortivpnOptions, IpsecOptions, OpenconnectOptions, OpenvpnOptions};
use serde::{Deserialize, Serialize};

use crate::proxy::{Proxy, ProxyKind, Stream};
use crate::ssh::Tty;

/// Value of a profile's or folder's `gateway` that forces a direct connection,
/// overriding the one inherited from its folder.
pub const DIRECT: &str = "direct";

fn is_zero(n: &u32) -> bool {
    *n == 0
}

/// How long a proxy gets to open the stream.
const PROXY_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Gateway {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Sidebar folder it sits in (`None`: the root), like a profile's `group`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    /// VM gateways: minutes without connections before the VPN is brought
    /// down (0: it stays up until the VM stops).
    #[serde(default, skip_serializing_if = "is_zero")]
    pub idle_minutes: u32,
    #[serde(flatten)]
    pub kind: GatewayKind,
    /// VM gateways: which networks go through the tunnel, which domains its
    /// DNS servers resolve, and search domains (see `vm/proto`'s `routing`).
    /// Empty: everything goes through the tunnel.
    #[serde(default, skip_serializing_if = "Routing::is_default")]
    pub routing: Routing,
    /// The gateway this one is reached through, when it hangs from another
    /// in the sidebar. Filled in when a connection resolves its gateways
    /// (see `Store::gateway_chain`); never set in `profiles.toml`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub via: Option<Box<Gateway>>,
    /// Resolution at launch, so a later SSH alias edit cannot silently reroute a tab.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_route: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum GatewayKind {
    /// A SOCKS5 or HTTP CONNECT proxy, or a command that relays stdin/stdout
    /// (`%h`, `%p` and `%r` are replaced), like an SSH ProxyCommand.
    Proxy {
        #[serde(default)]
        proxy: Proxy,
    },
    /// An SSH server used as a jump host (`ssh -J`): an alias of
    /// `~/.ssh/config`, `user@host[:port]`, or a chain `a,b`.
    Ssh {
        #[serde(default)]
        jump: String,
    },
    /// WireGuard inside the gateway micro-VM; its configuration is in the
    /// Keychain (see `vmd`).
    Wireguard {},
    /// OpenVPN inside the gateway micro-VM; the `.ovpn` and the password are
    /// in the Keychain.
    Openvpn {
        #[serde(default, skip_serializing_if = "String::is_empty")]
        user: String,
        /// Overrides of the imported profile (protocol, server, TLS…).
        #[serde(default, skip_serializing_if = "OpenvpnOptions::is_default")]
        options: OpenvpnOptions,
    },
    /// openconnect inside the micro-VM: Cisco AnyConnect, GlobalProtect,
    /// Ivanti/Pulse, Juniper, Fortinet, F5 or Array (`protocol` as openconnect
    /// names it). The password is in the Keychain; OTP codes are asked for in
    /// the tab that connects.
    Openconnect {
        #[serde(default)]
        protocol: String,
        #[serde(default)]
        server: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        user: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        authgroup: String,
        /// Single sign-on (SAML) in the Mac's browser; Cisco AnyConnect only.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        saml: bool,
        /// Everything else the official clients offer (OS reported, DTLS,
        /// software token, client certificate…).
        #[serde(default, skip_serializing_if = "OpenconnectOptions::is_default")]
        options: OpenconnectOptions,
    },
    /// openfortivpn (FortiGate SSL VPN) inside the micro-VM.
    Fortivpn {
        #[serde(default)]
        server: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        user: String,
        /// SHA-256 digests of server certificates to trust.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        trusted_cert: String,
        /// Single sign-on (SAML) in the Mac's browser instead of a password.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        saml: bool,
        /// Realm, client certificate, TLS settings…
        #[serde(default, skip_serializing_if = "FortivpnOptions::is_default")]
        options: FortivpnOptions,
    },
    /// IPsec (strongSwan) inside the micro-VM: IKEv2, or IKEv1 with XAuth
    /// (Cisco IPSec). With `cert`, `user` is the identity of a PKCS#12
    /// certificate kept in the Keychain; otherwise it is the EAP or XAuth user.
    Ipsec {
        #[serde(default)]
        server: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        remote_id: String,
        #[serde(default, skip_serializing_if = "String::is_empty")]
        user: String,
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        cert: bool,
        /// IKE version, pre-shared key, proposals, routes…
        #[serde(default, skip_serializing_if = "IpsecOptions::is_default")]
        options: IpsecOptions,
    },
    /// Named by a profile but no longer defined. Connecting fails instead of
    /// silently going direct.
    Missing,
}

impl GatewayKind {
    /// Its icon wherever a gateway is drawn (the sidebar, the pickers, a
    /// route): a shield for a VPN, a globe for a proxy or a jump server.
    pub fn icon(&self) -> &'static str {
        if self.in_vm() { "shield" } else { "gateway" }
    }

    /// Whether it runs inside the gateway micro-VM.
    pub fn in_vm(&self) -> bool {
        matches!(
            self,
            GatewayKind::Wireguard {}
                | GatewayKind::Openvpn { .. }
                | GatewayKind::Openconnect { .. }
                | GatewayKind::Fortivpn { .. }
                | GatewayKind::Ipsec { .. }
        )
    }

    /// Whether a password saved for the VPN `other` may go to this one: the
    /// same server, protocol and user. The server inside an OpenVPN or
    /// WireGuard configuration isn't here: whoever changes it checks that.
    pub fn same_vpn_server(&self, other: &GatewayKind) -> bool {
        use GatewayKind::{Fortivpn, Ipsec, Openconnect, Openvpn, Wireguard};
        match (self, other) {
            (Wireguard {}, Wireguard {}) => true,
            (Openvpn { user: u1, options: o1 }, Openvpn { user: u2, options: o2 }) => {
                u1 == u2 && o1.server == o2.server && o1.proto == o2.proto
            }
            (
                Openconnect {
                    protocol: p1,
                    server: s1,
                    user: u1,
                    ..
                },
                Openconnect {
                    protocol: p2,
                    server: s2,
                    user: u2,
                    ..
                },
            ) => (p1, s1, u1) == (p2, s2, u2),
            (
                Fortivpn {
                    server: s1, user: u1, ..
                },
                Fortivpn {
                    server: s2, user: u2, ..
                },
            )
            | (
                Ipsec {
                    server: s1, user: u1, ..
                },
                Ipsec {
                    server: s2, user: u2, ..
                },
            ) => (s1, u1) == (s2, u2),
            _ => false,
        }
    }

    /// Whether this VPN also recognizes its server the same way as `other`:
    /// a pinned certificate, an identity, a shared key or weaker TLS brought
    /// by someone else's file could send a saved password to an impostor.
    pub fn same_vpn_trust(&self, other: &GatewayKind) -> bool {
        use GatewayKind::{Fortivpn, Ipsec, Openconnect, Openvpn};
        match (self, other) {
            (Openvpn { options: a, .. }, Openvpn { options: b, .. }) => a.legacy == b.legacy && a.tls_min == b.tls_min,
            (Openconnect { options: a, .. }, Openconnect { options: b, .. }) => {
                a.servercert == b.servercert && a.insecure_crypto == b.insecure_crypto
            }
            (
                Fortivpn {
                    trusted_cert: t1,
                    options: a,
                    ..
                },
                Fortivpn {
                    trusted_cert: t2,
                    options: b,
                    ..
                },
            ) => t1 == t2 && a.min_tls == b.min_tls && a.seclevel1 == b.seclevel1 && a.insecure_ssl == b.insecure_ssl,
            (
                Ipsec {
                    remote_id: r1,
                    cert: c1,
                    options: a,
                    ..
                },
                Ipsec {
                    remote_id: r2,
                    cert: c2,
                    options: b,
                    ..
                },
            ) => {
                (r1, c1) == (r2, c2)
                    && (a.ikev1, a.psk, a.cert_eap) == (b.ikev1, b.psk, b.cert_eap)
                    && (&a.ike, &a.esp) == (&b.ike, &b.esp)
            }
            _ => true,
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            GatewayKind::Proxy { proxy } => match proxy.kind {
                ProxyKind::Socks5 => "SOCKS5",
                ProxyKind::Http => "HTTP",
                ProxyKind::Command => tr!("Command"),
                ProxyKind::None => "Proxy",
            },
            GatewayKind::Ssh { .. } => "SSH",
            GatewayKind::Wireguard {} => "WireGuard",
            GatewayKind::Openvpn { .. } => "OpenVPN",
            GatewayKind::Openconnect { protocol, .. } => cefiro_terminal_vmm::vpn::OPENCONNECT_PROTOCOLS
                .iter()
                .find(|(p, _)| p == protocol)
                .map_or("openconnect", |(_, l)| l),
            GatewayKind::Fortivpn { .. } => "FortiGate",
            GatewayKind::Ipsec { options, .. } if options.ikev1 => "IPsec IKEv1",
            GatewayKind::Ipsec { .. } => "IPsec",
            GatewayKind::Missing => tr!("Missing"),
        }
    }
}

impl Gateway {
    /// Pin aliases on every SSH hop when building or refreshing a launch.
    pub fn pin_jumps(&mut self, ssh: &crate::ssh_config::SshConfig) {
        let mut hop = Some(self);
        while let Some(h) = hop {
            h.jump_route = match &h.kind {
                GatewayKind::Ssh { jump } => Some(crate::route::jumps(jump, ssh)),
                _ => None,
            };
            hop = h.via.as_deref_mut();
        }
    }

    /// A new SOCKS5 gateway, ready for the editor.
    pub fn new_socks5() -> Self {
        Gateway {
            id: crate::profiles::new_id("gw"),
            name: String::new(),
            color: None,
            group: None,
            via: None,
            jump_route: None,
            idle_minutes: 0,
            kind: GatewayKind::Proxy {
                proxy: Proxy {
                    kind: ProxyKind::Socks5,
                    value: String::new(),
                    ..Default::default()
                },
            },
            routing: Routing::default(),
        }
    }

    /// Stand-in for an id that names no gateway.
    pub fn missing(id: &str) -> Self {
        Gateway {
            id: id.to_string(),
            name: id.to_string(),
            color: None,
            group: None,
            via: None,
            jump_route: None,
            idle_minutes: 0,
            kind: GatewayKind::Missing,
            routing: Routing::default(),
        }
    }

    /// Where it leads, for the sidebar and the editor.
    pub fn subtitle(&self) -> String {
        match &self.kind {
            GatewayKind::Proxy { proxy } if proxy.kind == ProxyKind::Command => proxy.value.clone(),
            // Never show a password typed as user:pass@host:port.
            GatewayKind::Proxy { proxy } => {
                let addr = proxy.value.rsplit_once('@').map_or(proxy.value.as_str(), |(_, a)| a);
                format!("{} {addr}", self.kind.label())
            }
            GatewayKind::Ssh { jump } => format!("SSH {jump}"),
            GatewayKind::Wireguard {} | GatewayKind::Openvpn { .. } => tr!("{} in the VM", self.kind.label()),
            GatewayKind::Openconnect { server, .. }
            | GatewayKind::Fortivpn { server, .. }
            | GatewayKind::Ipsec { server, .. } => tr!("{} {server} in the VM", self.kind.label(), server = server),
            GatewayKind::Missing => tr!("deleted gateway").into(),
        }
    }

    /// Why it cannot be used as it is, if anything is missing.
    pub fn problem(&self) -> Option<String> {
        match &self.kind {
            GatewayKind::Proxy { proxy } if proxy.kind == ProxyKind::None => {
                Some(tr!("The gateway “{}” has no proxy set up.", self.name))
            }
            GatewayKind::Proxy { proxy } if proxy.value.trim().is_empty() => {
                Some(tr!("The gateway “{}” has no address.", self.name))
            }
            GatewayKind::Ssh { jump } if jump.trim().is_empty() => {
                Some(tr!("The gateway “{}” has no SSH server.", self.name))
            }
            GatewayKind::Openconnect { server, .. }
            | GatewayKind::Fortivpn { server, .. }
            | GatewayKind::Ipsec { server, .. }
                if server.trim().is_empty() =>
            {
                Some(tr!("The gateway “{}” has no VPN server.", self.name))
            }
            GatewayKind::Missing => Some(tr!(
                "The gateway “{}” no longer exists: move the connection elsewhere in the sidebar.",
                self.id
            )),
            _ => None,
        }
    }

    /// The id as a collision-free file name: sanitized lowercase ASCII prefix
    /// plus an 8-hex-digit SHA-256 suffix so distinct ids (`corp.a` vs `corp_a`,
    /// or `gwA` vs `gwa` on case-insensitive APFS) never share `known_hosts`.
    fn file_id(&self) -> String {
        use sha2::{Digest, Sha256};
        let safe: String = self
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c.to_ascii_lowercase()
                } else {
                    '_'
                }
            })
            .collect();
        let prefix = if safe.is_empty() { "_" } else { safe.as_str() };
        let digest = Sha256::digest(self.id.as_bytes());
        let suffix: String = digest.iter().take(4).map(|b| format!("{b:02x}")).collect();
        format!("{prefix}-{suffix}")
    }

    /// The file name earlier versions used (letters, digits, `-` and `_`;
    /// distinct ids could share it). Only read, to migrate trusted keys.
    fn legacy_file_id(&self) -> String {
        let id: String = self
            .id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if id.is_empty() { "_".into() } else { id }
    }

    fn known_hosts_dir() -> std::path::PathBuf {
        dirs::home_dir()
            .unwrap_or_default()
            .join(".config/cefiro-terminal/known_hosts.d")
    }

    /// SSH `known_hosts` for the hosts reached through this gateway. The
    /// first time, it starts as a copy of the file earlier versions kept
    /// under the old name, so no trusted key is lost (a copy, not a move:
    /// two gateways may have shared that file).
    pub fn known_hosts_path(&self) -> std::path::PathBuf {
        self.known_hosts_path_in(&Self::known_hosts_dir())
    }

    fn known_hosts_path_in(&self, dir: &std::path::Path) -> std::path::PathBuf {
        let path = dir.join(self.file_id());
        if !path.exists() {
            let legacy = dir.join(self.legacy_file_id());
            if legacy.is_file() && std::fs::copy(&legacy, &path).is_ok() {
                use std::os::unix::fs::PermissionsExt;
                let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
            }
        }
        path
    }

    /// Every gateway a connection crosses, outermost first (the one nearest
    /// the Mac, reached directly), ending with this one, which the target is
    /// reached from. Walks the `via` chain filled by `Store::gateway_chain`.
    pub fn hops(&self) -> Vec<&Gateway> {
        let mut hops = vec![self];
        let mut cur = self;
        while let Some(next) = cur.via.as_deref() {
            // A chain longer than any tree could build is a cycle: stop.
            if hops.len() > 64 {
                break;
            }
            hops.push(next);
            cur = next;
        }
        hops.reverse();
        hops
    }

    /// The route as text, e.g. `Office VPN → Bastion` (see [`Gateway::hops`]).
    pub fn route_label(&self) -> String {
        self.hops()
            .iter()
            .map(|g| {
                if g.name.trim().is_empty() {
                    g.id.as_str()
                } else {
                    g.name.as_str()
                }
            })
            .collect::<Vec<_>>()
            .join(" → ")
    }

    /// Prefix of this gateway's entries in `rdp_known_hosts`.
    pub fn rdp_key_prefix(&self) -> String {
        format!("gw/{}/", self.file_id())
    }

    /// The prefix earlier versions used in `rdp_known_hosts` (see
    /// [`Gateway::legacy_file_id`]); read only, to migrate trusted keys.
    pub fn legacy_rdp_key_prefix(&self) -> String {
        format!("gw/{}/", self.legacy_file_id())
    }
}

/// Open a stream to `host:port` through the gateway. The host name travels
/// to the gateway as it is, so it is resolved there, never by the Mac's DNS.
/// `user` fills `%r` in a proxy command; `tty` shows progress and asks for
/// SSH passwords or host keys.
///
/// For what has no keepalives of its own (a remote desktop, Telnet): the
/// socket to a proxy gateway notices a link that died in silence, as their
/// direct connections do.
pub async fn connect(gw: &Gateway, host: &str, port: u16, user: &str, tty: &Tty) -> Result<Box<dyn Stream>, String> {
    open(gw, host, port, user, crate::ssh::HostKeyPolicy::Ask, true, tty).await
}

/// Like [`connect`], propagating `host_key` to SSH jump gateways, for SSH:
/// its connection has keepalives of its own, set in the profile, so the
/// socket to a proxy gateway is left as it comes.
pub async fn connect_with_policy(
    gw: &Gateway,
    host: &str,
    port: u16,
    user: &str,
    host_key: crate::ssh::HostKeyPolicy,
    tty: &Tty,
) -> Result<Box<dyn Stream>, String> {
    open(gw, host, port, user, host_key, false, tty).await
}

/// `watched`: see `proxy::connect_as`.
async fn open(
    gw: &Gateway,
    host: &str,
    port: u16,
    user: &str,
    host_key: crate::ssh::HostKeyPolicy,
    watched: bool,
    tty: &Tty,
) -> Result<Box<dyn Stream>, String> {
    // Something wrong in the gateway's settings, or that it refuses, stays
    // so: the session must not go on trying alone.
    let lasting = |why: String| {
        tty.hold_retries();
        why
    };
    let proxy_failed = |e: crate::proxy::Failure| {
        if e.lasting {
            tty.hold_retries();
        }
        tr!("gateway “{}”: {e}", gw.name, e = e)
    };
    if let Some(why) = gw.problem() {
        return Err(lasting(why));
    }
    match (&gw.kind, gw.via.as_deref()) {
        (GatewayKind::Proxy { proxy }, Some(outer)) => {
            if proxy.kind == ProxyKind::Command {
                return Err(lasting(tr!(
                    "the gateway “{}” is a command and can't go through the gateway “{}”",
                    gw.name,
                    outer.name
                )));
            }
            let (ph, pp) =
                crate::proxy::proxy_addr(proxy).map_err(|e| lasting(tr!("gateway “{}”: {e}", gw.name, e = e)))?;
            // The Keychain may ask the user for the proxy's password: before
            // connecting, so that neither gateway waits for the answer, and
            // outside the time limit.
            let who = crate::proxy::sign_in(proxy).await.map_err(proxy_failed)?;
            let s = Box::pin(open(outer, &ph, pp, user, host_key, watched, tty)).await?;
            tokio::time::timeout(PROXY_TIMEOUT, crate::proxy::connect_over(proxy, s, host, port, who))
                .await
                .map_err(|_| tr!("the gateway “{}” didn't answer in time", gw.name))?
                .map_err(proxy_failed)
        }
        (GatewayKind::Proxy { proxy }, None) => {
            // Outside the time limit: the Keychain may wait for the user.
            let who = crate::proxy::sign_in(proxy).await.map_err(proxy_failed)?;
            // A command runs as long as the connection: it must not keep the tab open.
            let tty2 = tty.weak();
            let stream = crate::proxy::connect_as(proxy, host, port, user, who, watched, move |line| {
                tty2.error(&format!("Gateway: {}", crate::ssh::sanitize_server_text(&line)))
            });
            tokio::time::timeout(PROXY_TIMEOUT, stream)
                .await
                .map_err(|_| tr!("the gateway “{}” didn't answer in time", gw.name))?
                .map_err(proxy_failed)
        }
        (GatewayKind::Ssh { jump }, outer) => {
            crate::ssh::open_tunnel(jump, gw.jump_route.as_deref(), host, port, host_key, outer, tty)
                .await
                .map_err(|e| tr!("gateway “{}”: {e}", gw.name, e = format!("{:#}", e)))
        }
        (GatewayKind::Missing, _) => Err(lasting(gw.problem().unwrap_or_default())),
        // The VPNs of the micro-VM, alone or inside other VPNs of the VM,
        // which `vmd` brings up first. Never through what runs on the Mac.
        (_, outer) => {
            if let Some(mac) = outer.and_then(|o| o.hops().into_iter().find(|g| !g.kind.in_vm())) {
                return Err(lasting(tr!(
                    "the VPN “{}” is inside the gateway “{}”: a VPN can only go inside other VPNs of the gateway VM",
                    gw.name,
                    mac.name
                )));
            }
            crate::vmd::connect(gw, host, port, tty).await
        }
    }
}

/// A stream that is also `Sync`, for libraries that want one (IronRDP, vnc-rs).
/// Only ever used through `&mut`, so the lock is never contended.
pub struct SyncStream(std::sync::Mutex<Box<dyn Stream>>);

impl SyncStream {
    pub fn new(s: Box<dyn Stream>) -> Self {
        SyncStream(std::sync::Mutex::new(s))
    }

    fn inner(self: std::pin::Pin<&mut Self>) -> std::pin::Pin<&mut Box<dyn Stream>> {
        let s = self.get_mut().0.get_mut().unwrap_or_else(|e| e.into_inner());
        std::pin::Pin::new(s)
    }
}

impl tokio::io::AsyncRead for SyncStream {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner().poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for SyncStream {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner().poll_write(cx, buf)
    }
    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner().poll_flush(cx)
    }
    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner().poll_shutdown(cx)
    }
}

/// A blocking socket joined to a gateway stream, for backends that run on
/// plain threads (Telnet), paired with any relay error so drops are never
/// mistaken for a clean EOF.
pub struct BlockingSocket {
    pub stream: std::os::unix::net::UnixStream,
    err: std::sync::Arc<std::sync::Mutex<Option<String>>>,
}

impl BlockingSocket {
    pub fn try_clone(&self) -> std::io::Result<Self> {
        Ok(Self {
            stream: self.stream.try_clone()?,
            err: self.err.clone(),
        })
    }

    pub fn shutdown(&self, how: std::net::Shutdown) -> std::io::Result<()> {
        self.stream.shutdown(how)
    }

    pub fn relay_error(&self) -> Option<String> {
        self.err.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }
}

impl std::io::Read for BlockingSocket {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.stream.read(buf)
    }
}

impl std::io::Write for BlockingSocket {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.stream.write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.stream.flush()
    }
}

/// A blocking socket joined to a gateway stream, for backends that run on
/// plain threads (Telnet). Bytes are relayed on the async runtime until either
/// side closes.
pub fn blocking_socket(stream: Box<dyn Stream>) -> std::io::Result<BlockingSocket> {
    let (ours, theirs) = std::os::unix::net::UnixStream::pair()?;
    ours.set_nonblocking(true)?;
    let err = std::sync::Arc::new(std::sync::Mutex::new(None));
    let err2 = err.clone();
    crate::ssh::runtime().spawn(async move {
        let Ok(mut ours) = tokio::net::UnixStream::from_std(ours) else {
            return;
        };
        let mut stream = stream;
        if let Err(e) = tokio::io::copy_bidirectional(&mut ours, &mut stream).await {
            *err2.lock().unwrap_or_else(|e| e.into_inner()) = Some(e.to_string());
        }
    });
    Ok(BlockingSocket { stream: theirs, err })
}

/// Test helpers: a SOCKS5 server on localhost that remembers what it was asked for.
#[cfg(test)]
pub(crate) mod testing {
    use std::sync::{Arc, Mutex};

    /// Start a SOCKS5 proxy on 127.0.0.1. Requests for `alias` go to
    /// 127.0.0.1, so tests can prove a name was resolved by the proxy. Returns
    /// the port and the `host:port` of every request.
    pub fn socks5_server(alias: &'static str) -> (u16, Arc<Mutex<Vec<String>>>) {
        let seen: Arc<Mutex<Vec<String>>> = Arc::default();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let log = seen.clone();
        crate::ssh::runtime().spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            loop {
                let Ok((mut s, _)) = listener.accept().await else {
                    return;
                };
                let log = log.clone();
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    let Ok((h, p, reply)) = crate::forward::socks_handshake(&mut s).await else {
                        return;
                    };
                    log.lock().unwrap().push(format!("{h}:{p}"));
                    let real = if h == alias { "127.0.0.1".to_string() } else { h };
                    match tokio::net::TcpStream::connect((real.as_str(), p)).await {
                        Ok(t) => {
                            if s.write_all(&reply(true)).await.is_ok() {
                                crate::forward::pipe(s, t).await;
                            }
                        }
                        Err(_) => {
                            let _ = s.write_all(&reply(false)).await;
                        }
                    }
                });
            }
        });
        (port, seen)
    }

    pub fn socks5_gateway(port: u16) -> super::Gateway {
        super::Gateway {
            id: "gwtest".into(),
            name: "Prueba".into(),
            color: None,
            group: None,
            via: None,
            jump_route: None,
            idle_minutes: 0,
            kind: super::GatewayKind::Proxy {
                proxy: crate::proxy::Proxy {
                    kind: crate::proxy::ProxyKind::Socks5,
                    value: format!("127.0.0.1:{port}"),
                    ..Default::default()
                },
            },
            routing: Default::default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn hops_go_from_the_mac_outwards() {
        let named = |id: &str, name: &str, via: Option<Gateway>| Gateway {
            id: id.into(),
            name: name.into(),
            via: via.map(Box::new),
            ..testing::socks5_gateway(1)
        };
        let alone = named("gw1", "VPN", None);
        assert_eq!(alone.hops().len(), 1);
        assert_eq!(alone.route_label(), "VPN");

        // The profile goes out through "Bastión", reached through "VPN".
        let inner = named("gw2", "Bastión", Some(named("gw1", "VPN", None)));
        let ids: Vec<&str> = inner.hops().iter().map(|g| g.id.as_str()).collect();
        assert_eq!(ids, ["gw1", "gw2"]);
        assert_eq!(inner.route_label(), "VPN → Bastión");

        let three = named("gw3", "", Some(inner));
        assert_eq!(three.route_label(), "VPN → Bastión → gw3");
        assert_eq!(Gateway::missing("gw9").route_label(), "gw9");
    }

    #[test]
    fn toml_roundtrip_and_paths() {
        let gws = vec![
            Gateway {
                id: "gw1".into(),
                name: "Cliente A".into(),
                color: Some("green".into()),
                group: None,
                via: None,
                jump_route: None,
                idle_minutes: 0,
                routing: Default::default(),
                kind: GatewayKind::Proxy {
                    proxy: Proxy {
                        kind: ProxyKind::Socks5,
                        value: "ana:x@127.0.0.1:1080".into(),
                        ..Default::default()
                    },
                },
            },
            Gateway {
                id: "gw2".into(),
                name: "Bastión".into(),
                color: None,
                group: None,
                via: None,
                jump_route: None,
                idle_minutes: 0,
                routing: Default::default(),
                kind: GatewayKind::Ssh {
                    jump: "ana@bastion:2222".into(),
                },
            },
            Gateway {
                id: "gw3".into(),
                name: "Cliente GP".into(),
                color: None,
                group: None,
                via: None,
                jump_route: None,
                idle_minutes: 30,
                routing: Default::default(),
                kind: GatewayKind::Openconnect {
                    protocol: "gp".into(),
                    server: "vpn.cliente.com".into(),
                    user: "ana".into(),
                    authgroup: String::new(),
                    saml: false,
                    options: OpenconnectOptions {
                        os: "win".into(),
                        no_dtls: true,
                        ..Default::default()
                    },
                },
            },
            Gateway {
                id: "gw4".into(),
                name: "IKEv2".into(),
                color: None,
                group: None,
                via: None,
                jump_route: None,
                idle_minutes: 0,
                routing: Default::default(),
                kind: GatewayKind::Ipsec {
                    server: "1.2.3.4".into(),
                    remote_id: String::new(),
                    user: "ana".into(),
                    cert: false,
                    options: IpsecOptions::default(),
                },
            },
            Gateway {
                id: "gw5".into(),
                name: "Forti".into(),
                color: None,
                group: None,
                via: None,
                jump_route: None,
                idle_minutes: 0,
                routing: Default::default(),
                kind: GatewayKind::Fortivpn {
                    server: "fw:10443".into(),
                    user: "ana".into(),
                    trusted_cert: String::new(),
                    saml: true,
                    options: FortivpnOptions::default(),
                },
            },
        ];
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct W {
            gateways: Vec<Gateway>,
        }
        let text = toml::to_string_pretty(&W { gateways: gws.clone() }).unwrap();
        let back: W = toml::from_str(&text).unwrap();
        assert_eq!(back.gateways, gws, "{text}");
        assert_eq!(gws[0].subtitle(), "SOCKS5 127.0.0.1:1080");
        assert!(
            text.contains("type = \"openconnect\"") && !text.contains("authgroup"),
            "{text}"
        );
        assert!(!text.contains("cert = false"), "{text}");
        // Options only when something is set, and only what is set.
        assert_eq!(text.matches("[gateways.options]").count(), 1, "{text}");
        assert!(text.contains("os = \"win\"") && !text.contains("mtu"), "{text}");
        // Gateways saved by earlier versions still load.
        let old: W =
            toml::from_str("[[gateways]]\nid = \"g\"\nname = \"n\"\ntype = \"openvpn\"\nuser = \"ana\"\n").unwrap();
        assert!(matches!(&old.gateways[0].kind, GatewayKind::Openvpn { options, .. } if options.is_default()));
        assert!(
            text.contains("idle_minutes = 30") && text.matches("idle_minutes").count() == 1,
            "{text}"
        );
        assert_eq!(gws[2].subtitle(), "GlobalProtect vpn.cliente.com in the VM");
        assert!(gws[2].kind.in_vm() && gws[3].kind.in_vm() && gws[4].kind.in_vm());
        assert!(gws[0].problem().is_none());
        assert!(Gateway::missing("x").problem().is_some());

        let odd = Gateway {
            id: "../a b".into(),
            ..gws[1].clone()
        };
        let kh_name = odd
            .known_hosts_path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(kh_name.starts_with("___a_b-"), "{kh_name}");
        assert_eq!(odd.rdp_key_prefix(), format!("gw/{kh_name}/"));
        // Distinct ids that normalize similarly or differ only in case must not collide.
        let a = Gateway {
            id: "corp.a".into(),
            ..gws[1].clone()
        };
        let b = Gateway {
            id: "corp_a".into(),
            ..gws[1].clone()
        };
        let c = Gateway {
            id: "Corp_A".into(),
            ..gws[1].clone()
        };
        assert_ne!(a.known_hosts_path(), b.known_hosts_path());
        assert_ne!(b.known_hosts_path(), c.known_hosts_path());
    }

    /// Keys trusted under the file name of earlier versions carry over.
    #[test]
    fn known_hosts_migrate_from_legacy_name() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-kh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let gw = Gateway {
            id: "corp.a".into(),
            ..Gateway::new_socks5()
        };
        std::fs::write(dir.join("corp_a"), "host ssh-ed25519 AAAA\n").unwrap();
        let path = gw.known_hosts_path_in(&dir);
        assert_ne!(path, dir.join("corp_a"));
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "host ssh-ed25519 AAAA\n");
        // The old file stays for any other gateway that shared it, and an
        // existing new file is never overwritten.
        assert!(dir.join("corp_a").exists());
        std::fs::write(&path, "nuevo\n").unwrap();
        assert_eq!(
            std::fs::read_to_string(gw.known_hosts_path_in(&dir)).unwrap(),
            "nuevo\n"
        );
        assert_eq!(gw.legacy_rdp_key_prefix(), "gw/corp_a/");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_gateway_refuses() {
        let (tx, _rx) = flume::unbounded();
        let (_ktx, krx) = flume::unbounded();
        let tty = Tty::new(tx, krx);
        let r = crate::ssh::runtime().block_on(connect(&Gateway::missing("gone"), "h", 22, "u", &tty));
        assert!(r.is_err());
    }

    /// Through a SOCKS5 gateway the host name reaches the proxy unresolved,
    /// and the blocking bridge carries bytes both ways.
    #[test]
    fn socks5_gateway_resolves_remotely() {
        let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let eport = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in echo.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut r = s.try_clone().unwrap();
                    let mut w = s;
                    let _ = std::io::copy(&mut r, &mut w);
                });
            }
        });
        let (sport, seen) = testing::socks5_server("solo-en-el-gateway.invalid");
        let gw = testing::socks5_gateway(sport);
        let (tx, _rx) = flume::unbounded();
        let (_ktx, krx) = flume::unbounded();
        let tty = Tty::new(tx, krx);
        let mut s = crate::ssh::runtime()
            .block_on(connect(&gw, "solo-en-el-gateway.invalid", eport, "u", &tty))
            .unwrap();
        crate::ssh::runtime().block_on(async {
            s.write_all(b"ping").await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
        });
        assert_eq!(
            seen.lock().unwrap().as_slice(),
            [format!("solo-en-el-gateway.invalid:{eport}")]
        );

        let s = crate::ssh::runtime()
            .block_on(connect(&gw, "127.0.0.1", eport, "u", &tty))
            .unwrap();
        let mut sock = blocking_socket(s).unwrap();
        use std::io::{Read, Write};
        sock.write_all(b"pong").unwrap();
        let mut b = [0u8; 4];
        sock.read_exact(&mut b).unwrap();
        assert_eq!(&b, b"pong");
    }

    /// A gateway that hangs from another is reached through it: the inner
    /// proxy's own name is resolved by the outer one, and the target's by the
    /// inner one.
    #[test]
    fn nested_gateways_chain() {
        let echo = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let eport = echo.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for s in echo.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut r = s.try_clone().unwrap();
                    let mut w = s;
                    let _ = std::io::copy(&mut r, &mut w);
                });
            }
        });
        let (outer_port, outer_seen) = testing::socks5_server("proxy-interno.invalid");
        let (inner_port, inner_seen) = testing::socks5_server("destino.invalid");
        let outer = testing::socks5_gateway(outer_port);
        let mut inner = Gateway {
            id: "gwinner".into(),
            name: "Interno".into(),
            via: Some(Box::new(outer.clone())),
            ..testing::socks5_gateway(0)
        };
        if let GatewayKind::Proxy { proxy } = &mut inner.kind {
            proxy.value = format!("proxy-interno.invalid:{inner_port}");
        }
        let (tx, _rx) = flume::unbounded();
        let (_ktx, krx) = flume::unbounded();
        let tty = Tty::new(tx, krx);
        let mut s = crate::ssh::runtime()
            .block_on(connect(&inner, "destino.invalid", eport, "u", &tty))
            .unwrap();
        crate::ssh::runtime().block_on(async {
            s.write_all(b"ping").await.unwrap();
            let mut b = [0u8; 4];
            s.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"ping");
        });
        assert_eq!(
            outer_seen.lock().unwrap().as_slice(),
            [format!("proxy-interno.invalid:{inner_port}")]
        );
        assert_eq!(
            inner_seen.lock().unwrap().as_slice(),
            [format!("destino.invalid:{eport}")]
        );

        // A VPN only goes out through VPNs of the VM: through a proxy it
        // refuses instead of connecting some other way (and before the VM
        // is ever started).
        let vpn = Gateway {
            kind: GatewayKind::Wireguard {},
            via: Some(Box::new(outer)),
            ..testing::socks5_gateway(0)
        };
        let r = crate::ssh::runtime().block_on(connect(&vpn, "destino.invalid", eport, "u", &tty));
        assert!(r.err().is_some_and(|e| e.contains("Prueba")));
    }

    #[test]
    fn routing_is_saved_only_when_set() {
        let mut gw = Gateway {
            id: "gwvpn".into(),
            name: "VPN".into(),
            kind: GatewayKind::Wireguard {},
            ..testing::socks5_gateway(0)
        };
        let plain = toml::to_string(&gw).unwrap();
        assert!(!plain.contains("routing"), "{plain}");
        gw.routing = Routing::parse("10.0.0.0/8", true, "corp.example = 10.0.0.53", "corp.example").unwrap();
        let text = toml::to_string(&gw).unwrap();
        assert!(text.contains("routing"), "{text}");
        assert_eq!(toml::from_str::<Gateway>(&text).unwrap(), gw);
        assert_eq!(toml::from_str::<Gateway>(&plain).unwrap().routing, Routing::default());
    }
}
