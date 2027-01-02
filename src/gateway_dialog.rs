//! Gateway editor sheet.
//!
//! Like the profile editor and Settings, the sheet has a title bar (with the
//! client and, for a saved VPN, its tunnel state), a left rail of pages with
//! counters, a pinned error bar and a footer. General holds the name, the
//! type (VPN or jump) and its client, the address or idle disconnect, the
//! color, and the route: where it hangs in the sidebar, the gateways it goes
//! out through and the connections that go out through it. The VPNs of the
//! micro-VM add what each vendor's own client lets you set, and a saved VPN
//! a Logs page with what its client logged in the VM:
//!
//! - WireGuard: the interface and its peers, field by field like the
//!   official app (import a `.conf` to fill them, generate keys). A line
//!   of the `.conf` without a field (`PostUp`, `Table`…) is left out and
//!   named: what the fields show is all that is saved and exported.
//! - OpenVPN: the imported `.ovpn` plus overrides (server, protocol,
//!   timeouts, TLS, old ciphers, compression), as OpenVPN Connect.
//! - openconnect (Cisco, GlobalProtect, Ivanti…): group, usergroup, SAML,
//!   software OTP token, client certificate, server pin, reported OS and
//!   client version, DTLS and MTU.
//! - FortiGate: realm, SAML, client certificate, FortiToken push, TLS.
//! - IPsec: IKEv2 (EAP, certificate or pre-shared key) or IKEv1 with XAuth
//!   (Cisco IPSec), proposals, DPD, MOBIKE and split routes.
//!
//! Every VPN also has a Routing page (split tunnelling and resolver rules,
//! `vm/proto`'s `routing`), and WireGuard can be taken to another device as a
//! `.conf` or a QR code, after a warning: both hold the private key.
//!
//! A setting the VM's code rejects comes with the field it is about
//! ([`VpnField`]), never told apart by its text: [`GatewayDialog::locate`]
//! says on which page it is and which input to focus.
//!
//! The Keychain, `profiles.toml` and the files imported or exported are
//! only written (and the Keychain and files read) off the UI thread. A reply
//! that comes after the type changed is dropped (`epoch`), and a save that
//! fails keeps what was typed. A change of type clears the passwords and
//! the client certificate of the old one, and waits until the saved secrets
//! are read.
//!
//! Wherever the client takes a client certificate (openconnect, FortiGate,
//! IPsec, OpenVPN), it can be an electronic certificate chosen from the
//! macOS Keychain (see `cert_store`) or a file.
//!
//! Configurations, passwords, keys and certificates go to the Keychain,
//! never to `profiles.toml`.

use std::collections::BTreeMap;
use std::time::Duration;

use cefiro_terminal_vmm::vpn::proto::routing::Routing;
use cefiro_terminal_vmm::vpn::{
    FortivpnOptions, IpsecOptions, OpenconnectOptions, OpenvpnOptions, PeerField, VpnError, VpnField, VpnSecrets,
    WgDoc, WgPeer,
};
use gpui::prelude::FluentBuilder;
use gpui::*;

use crate::gateway::{DIRECT, Gateway, GatewayKind};
use crate::profile_editor::{
    FolderPicker, check_jump, check_proxy_password, folder_selector_control, render_folder_picker,
};
use crate::profiles::{COLORS, Group, Store};
use crate::proxy::{Proxy, ProxyKind};
use crate::text_input::{InputEvent, TextInput};
use crate::theme::{
    accent_text, chrome_text, color_by_name, hairline, hairline_strong, surface_elevated, surface_elevated_hover,
    theme, to_hsla, tone_text,
};
use crate::ui::{OneLine, SHEET_X, Stop, field, field_hint, note};
use crate::vmd::TunnelState;
use crate::workspace::Workspace;

/// The types offered in the editor.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Socks5,
    Http,
    Command,
    Ssh,
    Wireguard,
    Openvpn,
    Openconnect,
    Fortivpn,
    Ipsec,
}

/// A page of the editor. Each type shows the pages it needs.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Page {
    General,
    /// Server (WireGuard: the interface; OpenVPN: the profile).
    Server,
    Auth,
    Security,
    /// Advanced (OpenVPN: the connection).
    Advanced,
    /// WireGuard peers.
    Peers,
    /// Split tunnelling and resolver rules.
    Routing,
    /// What the VPN client of a saved VPN logged in the micro-VM.
    Logs,
}

impl Kind {
    const VPN_KINDS: [Kind; 5] = [
        Kind::Wireguard,
        Kind::Openvpn,
        Kind::Openconnect,
        Kind::Fortivpn,
        Kind::Ipsec,
    ];

    const PROXY_KINDS: [Kind; 4] = [Kind::Socks5, Kind::Http, Kind::Command, Kind::Ssh];

    /// Semantic bucket for the `value` text input, so switching between
    /// incompatible fields (e.g. OpenVPN username -> SOCKS5 address) clears it.
    fn value_bucket(self) -> u8 {
        match self {
            Kind::Socks5 | Kind::Http => 1,
            Kind::Command => 2,
            Kind::Ssh => 3,
            Kind::Wireguard => 4,
            Kind::Openvpn => 5,
            Kind::Openconnect | Kind::Fortivpn | Kind::Ipsec => 6,
        }
    }

    /// Runs in the gateway micro-VM.
    fn is_vpn(self) -> bool {
        matches!(
            self,
            Kind::Wireguard | Kind::Openvpn | Kind::Openconnect | Kind::Fortivpn | Kind::Ipsec
        )
    }

    /// Takes a configuration file (WireGuard, OpenVPN).
    fn has_config(self) -> bool {
        matches!(self, Kind::Wireguard | Kind::Openvpn)
    }

    fn pages(self) -> &'static [Page] {
        use Page::*;
        match self {
            Kind::Wireguard => &[General, Server, Peers, Routing],
            Kind::Openvpn => &[General, Server, Advanced, Security, Routing],
            Kind::Openconnect => &[General, Server, Auth, Security, Advanced, Routing],
            Kind::Fortivpn => &[General, Server, Auth, Security, Routing],
            Kind::Ipsec => &[General, Server, Auth, Advanced, Routing],
            _ => &[General],
        }
    }

    fn page_label(self, p: Page) -> &'static str {
        match (self, p) {
            (_, Page::General) => tr!("General"),
            (Kind::Wireguard, Page::Server) => tr!("Interface"),
            (Kind::Openvpn, Page::Server) => tr!("Profile"),
            (Kind::Openvpn, Page::Advanced) => tr!("Connection"),
            (_, Page::Server) => tr!("Server"),
            (_, Page::Auth) => tr!("Authentication"),
            (_, Page::Security) => tr!("Security"),
            (_, Page::Advanced) => tr!("Advanced"),
            (_, Page::Peers) => tr!("Peers"),
            (_, Page::Routing) => tr!("Routing"),
            (_, Page::Logs) => tr!("Logs"),
        }
    }

    /// Icon of page `p` in the rail.
    fn page_icon(self, p: Page) -> &'static str {
        match (self, p) {
            (_, Page::General) => "sliders",
            (Kind::Wireguard, Page::Server) => "key",
            (Kind::Openvpn, Page::Server) => "file",
            (_, Page::Server) => "server",
            (_, Page::Auth) => "key",
            (_, Page::Security) => "shield",
            (_, Page::Advanced) => "settings",
            (_, Page::Peers) => "link",
            (_, Page::Routing) => "gateway",
            (_, Page::Logs) => "terminal",
        }
    }

    /// Why a gateway of this kind can't hang below `outer` (the gateway
    /// above its place in the sidebar): the check Save makes, without the
    /// fields, since only the kind (and FortiGate's SAML) matters.
    fn nesting_problem(self, saml: bool, outer: Option<&Gateway>) -> Option<String> {
        let probe = match self {
            Kind::Fortivpn if saml => GatewayKind::Fortivpn {
                server: String::new(),
                user: String::new(),
                trusted_cert: String::new(),
                saml,
                options: Default::default(),
            },
            Kind::Command => GatewayKind::Proxy {
                proxy: Proxy {
                    kind: ProxyKind::Command,
                    value: String::new(),
                    ..Default::default()
                },
            },
            k if k.is_vpn() => GatewayKind::Wireguard {},
            _ => return None,
        };
        crate::profiles::nesting_problem(&probe, outer)
    }

    fn label(self) -> &'static str {
        match self {
            Kind::Socks5 => "SOCKS5",
            Kind::Http => "HTTP CONNECT",
            Kind::Command => tr!("Command"),
            Kind::Ssh => tr!("SSH jump"),
            Kind::Wireguard => "WireGuard",
            Kind::Openvpn => "OpenVPN",
            Kind::Openconnect => "OpenConnect",
            Kind::Fortivpn => "FortiGate",
            Kind::Ipsec => "IPsec",
        }
    }

    fn tooltip(self) -> Option<&'static str> {
        match self {
            Kind::Openconnect => Some("Cisco AnyConnect, GlobalProtect, Ivanti / Pulse, Juniper, F5, Array"),
            _ => None,
        }
    }

    fn field(self) -> &'static str {
        match self {
            Kind::Socks5 | Kind::Http => tr!("Proxy address"),
            Kind::Command => tr!("Command"),
            Kind::Ssh => tr!("SSH server"),
            Kind::Wireguard => tr!("Configuration"),
            Kind::Openvpn => tr!("User"),
            Kind::Openconnect | Kind::Fortivpn | Kind::Ipsec => tr!("Server"),
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            Kind::Socks5 => tr!("127.0.0.1:1080 or user@proxy:1080"),
            Kind::Http => "proxy.example.lan:3128",
            Kind::Command => "nc -X 5 -x 127.0.0.1:1080 %h %p",
            Kind::Ssh => tr!("bastion, user@jump.example.com:22 or a,b"),
            Kind::Wireguard => "",
            Kind::Openvpn => tr!("Only if the server asks for a user and password"),
            Kind::Openconnect => tr!("vpn.example.com or vpn.example.com/group"),
            Kind::Fortivpn => "vpn.example.com:10443",
            Kind::Ipsec => tr!("vpn.example.com or 203.0.113.5"),
        }
    }

    /// A short format reminder under the address of a jump gateway.
    fn hint(self) -> Option<&'static str> {
        match self {
            Kind::Command => Some(tr!("%h, %p and %r are replaced with host, port and user.")),
            Kind::Ssh => Some(tr!("An alias from ~/.ssh/config or user@host[:port].")),
            _ => None,
        }
    }

    fn of(g: &GatewayKind) -> (Kind, String) {
        match g {
            GatewayKind::Proxy { proxy } => (
                match proxy.kind {
                    ProxyKind::Http => Kind::Http,
                    ProxyKind::Command => Kind::Command,
                    ProxyKind::Socks5 | ProxyKind::None => Kind::Socks5,
                },
                proxy.value.clone(),
            ),
            GatewayKind::Ssh { jump } => (Kind::Ssh, jump.clone()),
            GatewayKind::Wireguard {} => (Kind::Wireguard, String::new()),
            GatewayKind::Openvpn { user, .. } => (Kind::Openvpn, user.clone()),
            GatewayKind::Openconnect { server, .. } => (Kind::Openconnect, server.clone()),
            GatewayKind::Fortivpn { server, .. } => (Kind::Fortivpn, server.clone()),
            GatewayKind::Ipsec { server, .. } => (Kind::Ipsec, server.clone()),
            GatewayKind::Missing => (Kind::Socks5, String::new()),
        }
    }

    /// The model of a gateway of this kind. `v` holds the VPN fields.
    fn build(self, value: String, v: &VpnFields) -> GatewayKind {
        let proxy = |kind| GatewayKind::Proxy {
            proxy: Proxy {
                kind,
                value: value.clone(),
                ..Default::default()
            },
        };
        match self {
            Kind::Socks5 => proxy(ProxyKind::Socks5),
            Kind::Http => proxy(ProxyKind::Http),
            Kind::Command => proxy(ProxyKind::Command),
            Kind::Ssh => GatewayKind::Ssh { jump: value },
            Kind::Wireguard => GatewayKind::Wireguard {},
            Kind::Openvpn => GatewayKind::Openvpn {
                user: value,
                options: v.ovpn.clone(),
            },
            Kind::Openconnect => GatewayKind::Openconnect {
                protocol: v.protocol.to_string(),
                server: value,
                user: v.user.clone(),
                authgroup: v.extra.clone(),
                saml: v.saml && v.protocol == "anyconnect",
                options: v.oc.clone(),
            },
            Kind::Fortivpn => GatewayKind::Fortivpn {
                server: value,
                user: v.user.clone(),
                trusted_cert: v.extra.clone(),
                saml: v.saml,
                options: v.forti.clone(),
            },
            Kind::Ipsec => GatewayKind::Ipsec {
                server: value,
                remote_id: v.extra.clone(),
                user: v.user.clone(),
                cert: v.cert && !v.ipsec.psk && !v.ipsec.ikev1,
                options: v.ipsec.clone(),
            },
        }
    }

    /// Label and placeholder of the user field.
    fn user_field(self, cert: bool) -> (&'static str, &'static str) {
        match self {
            Kind::Ipsec if cert => (
                tr!("Certificate identity"),
                tr!("ana@example.com (empty: the certificate's)"),
            ),
            Kind::Ipsec => (tr!("User"), tr!("EAP or XAuth user")),
            _ => (tr!("User"), tr!("Empty: asked when connecting")),
        }
    }

    /// Label and placeholder of the third field, if the kind has one.
    fn extra_field(self) -> Option<(&'static str, &'static str)> {
        match self {
            Kind::Openconnect => Some((
                tr!("Group (optional)"),
                tr!("The group or profile you would pick in the client"),
            )),
            Kind::Fortivpn => Some((
                tr!("Trusted certificate (optional)"),
                tr!("SHA-256 fingerprint openfortivpn shows when the certificate is not from a CA"),
            )),
            Kind::Ipsec => Some((tr!("Server identity (optional)"), tr!("Empty: the server name"))),
            _ => None,
        }
    }

    /// Whether the password typed for this type is also the password of
    /// `next`: only between the two proxies, which share its address. Any
    /// other change of type starts without one.
    fn shares_password_with(self, next: Kind) -> bool {
        let proxy = |k| matches!(k, Kind::Socks5 | Kind::Http);
        proxy(self) && proxy(next)
    }

    /// The field that holds `VpnSecrets::key_password` for this type: the
    /// password of the client certificate, or of an OpenVPN private key.
    fn key_password_input(self) -> Option<&'static str> {
        match self {
            Kind::Openvpn => Some("key_password"),
            Kind::Openconnect | Kind::Ipsec => Some("cert_password"),
            _ => None,
        }
    }
}

/// How the label of a certificate file starts in the Keychain entry
/// (`VpnSecrets::cert_label`), and how versions with a Spanish interface
/// wrote it. It is a mark in saved data, written the same in every language:
/// what the editor shows comes from [`CertSource::shown`].
const CERT_FILE_MARK: &str = "File ";
const CERT_FILE_MARK_OLD: &str = "Archivo ";

/// Where a saved client certificate came from. The Keychain entry only
/// keeps its label: a file's name after [`CERT_FILE_MARK`], or the subject
/// of a certificate taken from the macOS Keychain.
#[derive(Debug, PartialEq, Eq)]
enum CertSource<'a> {
    /// No label: a certificate saved before they had one, or none.
    Unknown,
    File(&'a str),
    Keychain(&'a str),
}

impl<'a> CertSource<'a> {
    fn of(label: &'a str) -> Self {
        let file = label
            .strip_prefix(CERT_FILE_MARK)
            .or_else(|| label.strip_prefix(CERT_FILE_MARK_OLD));
        match file {
            Some(name) => CertSource::File(name),
            None if label.is_empty() => CertSource::Unknown,
            None => CertSource::Keychain(label),
        }
    }

    /// The label to save for the certificate file `name`.
    fn file_label(name: &str) -> String {
        format!("{CERT_FILE_MARK}{name}")
    }

    /// What the editor says the certificate is.
    fn shown(&self) -> String {
        match self {
            CertSource::Unknown => tr!("Certificate saved").to_string(),
            CertSource::File(name) => tr!("File {}", name),
            CertSource::Keychain(subject) => subject.to_string(),
        }
    }
}

/// Text fields of the VPN pages: key, placeholder, and whether it holds a
/// secret (masked, with a button to show it).
const INPUTS: &[(&str, &str, bool)] = &[
    ("ovpn_server", "Empty: the profile's · vpn.example.com:443", false),
    ("ovpn_timeout", "Empty: OpenVPN's (120 s)", false),
    ("ovpn_mtu", "Empty: the profile's", false),
    ("key_password", "Only if the profile's private key is encrypted", true),
    ("usergroup", "GlobalProtect: portal or gateway", false),
    ("servercert", "pin-sha256:… (empty: the system CAs)", false),
    ("useragent", "Empty: openconnect's", false),
    ("version_string", "Empty: openconnect's · 5.1.04052", false),
    ("local_hostname", "Empty: the VM's", false),
    ("oc_mtu", "Empty: negotiated", false),
    ("token", "Base32 (JBSWY3DP…) or hex with 0x", true),
    ("cert_password", "Empty if it has none", true),
    ("realm", "Empty if the FortiGate uses no realms", false),
    ("local_id", "Empty: automatic", false),
    ("psk", "Pre-shared key (PSK)", true),
    ("ike", "Empty: strongSwan's · aes256-sha256-modp2048", false),
    ("esp", "Empty: strongSwan's · aes256gcm16", false),
    ("dpd", "30", false),
    (
        "routes",
        "Empty: everything through the tunnel · 10.0.0.0/8, 192.168.1.0/24",
        false,
    ),
    ("wg_private", "Private key in base64", true),
    ("wg_address", "10.0.0.2/32, fd00::2/128", false),
    ("wg_dns", "Empty: the network's · 10.0.0.1, example.lan", false),
    ("wg_mtu", "Empty: automatic", false),
    ("wg_port", "Empty: random", false),
    (
        "split_routes",
        "Empty: every destination · 10.0.0.0/8, 192.168.1.0/24",
        false,
    ),
    ("dns_rules", "corp.example = 10.0.0.53; lab.example", false),
    ("dns_search", "corp.example, lab.example", false),
];

/// Snapshot OpenVPN only when it is the active protocol. Passwords and
/// imported certificate bytes never enter this options draft.
struct OpenVpnDraft {
    server: String,
    timeout: String,
    mtu: String,
}
impl OpenVpnDraft {
    fn apply(self, mut options: OpenvpnOptions) -> Result<OpenvpnOptions, InvalidNumber> {
        options.server = self.server;
        options.timeout = number(tr!("The timeout"), &self.timeout).map_err(|message| InvalidNumber {
            key: "ovpn_timeout",
            message,
        })?;
        options.mtu = number(tr!("The MTU"), &self.mtu).map_err(|message| InvalidNumber {
            key: "ovpn_mtu",
            message,
        })?;
        Ok(options)
    }
}

/// A validation failure identifies the input independently of the language.
struct InvalidNumber {
    key: &'static str,
    message: String,
}

/// Why a VPN can't be saved, with the setting it is about.
#[derive(Debug, PartialEq)]
enum Problem {
    /// The VM's code rejected it (its message in English, as it wrote it).
    Vm(VpnError),
    /// The editor asks for it, in the interface language.
    Missing(VpnField, String),
}

/// Why a save failed in the background.
enum Failed {
    /// With the page it is about.
    At(Page, String),
    /// The name is taken.
    Name(String),
    Vm(VpnError),
    /// The Keychain or `profiles.toml`: the page stays.
    Store(String),
}

/// A VPN configuration ready for the editor (see [`read_config`]).
enum Config {
    Wireguard(String),
    /// The clean `.ovpn` and the credentials its `auth-user-pass` brought.
    Openvpn(String, Option<(String, String)>),
}

/// Checks a configuration for a gateway of type `kind`, from a file in `dir`
/// or pasted (`None`). It reads the files a `.ovpn` names, so for a file it
/// runs off the UI thread.
fn read_config(kind: Kind, text: String, dir: Option<&std::path::Path>) -> Result<Config, VpnError> {
    use cefiro_terminal_vmm::vpn;
    if kind == Kind::Wireguard {
        vpn::validate(&text, true)?;
        return Ok(Config::Wireguard(text));
    }
    vpn::validate(&text, false)?;
    let (inlined, creds) = vpn::inline_ovpn(&text, dir)?;
    Ok(Config::Openvpn(vpn::sanitize_ovpn(&inlined, false)?, creds))
}

/// One line describing a configuration, in the interface language.
fn summary(config: &str) -> String {
    crate::vm_text::translate(&cefiro_terminal_vmm::vpn::summary(config))
}

/// The initial text of the Routing page's fields.
fn routing_text(key: &str, r: &Routing) -> Option<String> {
    match key {
        "split_routes" => Some(r.routes.join(", ")),
        "dns_rules" => Some(r.dns_text()),
        "dns_search" => Some(r.search.join(", ")),
        _ => None,
    }
}

/// The QR code of `text`: modules per side and which ones are dark, row by
/// row. `None` when it doesn't fit in one.
fn qr_code(text: &str) -> Option<(usize, Vec<bool>)> {
    let qr = qrcodegen::QrCode::encode_text(text, qrcodegen::QrCodeEcc::Low).ok()?;
    let n = qr.size();
    let modules = (0..n * n).map(|i| qr.get_module(i % n, i / n)).collect();
    Some((usize::try_from(n).ok()?, modules))
}

/// What the VPN pages hold, read when saving.
struct VpnFields {
    protocol: &'static str,
    user: String,
    extra: String,
    cert: bool,
    /// Single sign-on in the browser (FortiGate, Cisco AnyConnect).
    saml: bool,
    ovpn: OpenvpnOptions,
    oc: OpenconnectOptions,
    forti: FortivpnOptions,
    ipsec: IpsecOptions,
    secrets: VpnSecrets,
}

/// The fields of one WireGuard peer.
struct PeerInputs {
    public_key: Entity<TextInput>,
    preshared_key: Entity<TextInput>,
    endpoint: Entity<TextInput>,
    allowed_ips: Entity<TextInput>,
    keepalive: Entity<TextInput>,
}

impl PeerInputs {
    fn new(p: &WgPeer, cx: &mut App) -> Self {
        let input = |placeholder: &'static str, text: &str, masked: bool, cx: &mut App| {
            let text = text.to_string();
            cx.new(|cx| {
                let i = TextInput::new(placeholder, cx).with_text(text);
                if masked { i.masked().revealable() } else { i }
            })
        };
        PeerInputs {
            public_key: input(tr!("Server public key"), &p.public_key, false, cx),
            preshared_key: input(tr!("Empty: no preshared key"), &p.preshared_key, true, cx),
            endpoint: input("vpn.example.com:51820", &p.endpoint, false, cx),
            allowed_ips: input(tr!("0.0.0.0/0, ::/0 or 10.0.0.0/8"), &p.allowed_ips, false, cx),
            keepalive: input(tr!("Empty: 25 s"), &p.keepalive, false, cx),
        }
    }

    fn peer(&self, cx: &App) -> WgPeer {
        let t = |i: &Entity<TextInput>| i.read(cx).text().trim().to_string();
        WgPeer {
            public_key: t(&self.public_key),
            preshared_key: t(&self.preshared_key),
            endpoint: t(&self.endpoint),
            allowed_ips: t(&self.allowed_ips),
            keepalive: t(&self.keepalive),
            extra: Vec::new(),
        }
    }
}

/// Takes out of `doc` the lines the editor has no field for and returns
/// their keys as they were written, each once. The gateway uses none of
/// them (its VM never runs wg-quick's hooks, `Table` or `FwMark`), and kept
/// out of sight they would go to another device with an export.
fn drop_unshown(doc: &mut WgDoc) -> Vec<String> {
    let mut lines = std::mem::take(&mut doc.extra);
    for peer in &mut doc.peers {
        lines.append(&mut peer.extra);
    }
    let mut keys: Vec<String> = Vec::new();
    for line in &lines {
        let key = line.split('=').next().unwrap_or_default().trim();
        if !keys.iter().any(|k| k.eq_ignore_ascii_case(key)) {
            keys.push(key.to_string());
        }
    }
    keys
}

/// What the editor says about the lines [`drop_unshown`] took out.
fn left_out_notice(keys: &[String]) -> Option<String> {
    (!keys.is_empty()).then(|| tr!("Lines the gateway doesn't use were left out: {}.", keys.join(", ")))
}

/// Files imported from disk into the gateway's Keychain entries.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FileTarget {
    IpsecCa,
    IpsecP12,
    /// openconnect: PKCS#12 or PEM; FortiGate: PEM certificate.
    ClientCert,
    /// FortiGate: PEM private key.
    ClientKey,
}

impl FileTarget {
    fn prompt(self) -> &'static str {
        match self {
            FileTarget::IpsecCa => tr!("Import CA (.pem or .crt)"),
            FileTarget::IpsecP12 => tr!("Import certificate (.p12)"),
            FileTarget::ClientCert => tr!("Import client certificate"),
            FileTarget::ClientKey => tr!("Import private key (.key or .pem)"),
        }
    }
}

pub struct GatewayDialog {
    workspace: WeakEntity<Workspace>,
    id: String,
    existing: bool,
    original_gateway: Option<Gateway>,
    /// The revisions of its Keychain items when it was opened or last saved
    /// here ([`secret_revisions`]).
    opened_slots: [Option<String>; 2],
    initial_was_vpn: bool,
    kind: Kind,
    /// The last type chosen in each family, so VPN ⇄ Salto comes back to it.
    last_vpn: Kind,
    last_jump: Kind,
    page: Page,
    color: Option<String>,
    /// Folder or gateway it hangs from (`None`: the root), and those to choose from.
    group: Option<String>,
    groups: Vec<Group>,
    folder_picker: Option<FolderPicker>,
    /// Folders and gateways as saved (no profiles), to show the route from `group`.
    route_store: Store,
    /// Names of the connections that hang from it, and so go out through it.
    inherits: Vec<String>,
    name: Entity<TextInput>,
    value: Entity<TextInput>,
    /// VPN password (the certificate's for IPsec with a certificate); empty
    /// keeps the saved one unless `clear_password` is set.
    password: Entity<TextInput>,
    /// User of openconnect, FortiGate and IPsec.
    user: Entity<TextInput>,
    /// Group (openconnect), trusted certificate (FortiGate) or server identity (IPsec).
    extra: Entity<TextInput>,
    /// The other text fields of the VPN pages (see [`INPUTS`]).
    inputs: BTreeMap<&'static str, Entity<TextInput>>,
    /// openconnect protocol.
    protocol: &'static str,
    /// IPsec with a client certificate instead of EAP.
    cert: bool,
    /// FortiGate and Cisco AnyConnect: SAML login in the browser.
    saml: bool,
    /// Choices and switches of each VPN; their text fields are in `inputs`.
    ovpn: OpenvpnOptions,
    oc: OpenconnectOptions,
    forti: FortivpnOptions,
    ipsec: IpsecOptions,
    /// Certificate and key files; the text secrets are in `inputs`, and
    /// `token` is the one last loaded or saved.
    secrets: VpnSecrets,
    /// VPNs: minutes without connections before it disconnects (0: never).
    idle_minutes: u32,
    /// VPNs: what isn't in the tunnel's networks leaves through the Mac's
    /// network (the networks and DNS rules are in `inputs`).
    split_direct: bool,
    /// IPsec CA and certificate (saved on Guardar).
    ipsec_files: crate::vmd::IpsecFiles,
    /// An OpenVPN configuration imported in this session (saved on Guardar).
    imported: Option<(Kind, String)>,
    /// User, password and `clear_password` as they were before an import
    /// filled them in from its `auth-user-pass`, for "Discard import".
    pre_import: Option<(String, String, bool)>,
    /// Summary of the configuration already in the Keychain, tagged by its Kind.
    saved_config: Option<(Kind, String)>,
    /// WireGuard peers.
    peers: Vec<PeerInputs>,
    /// A short confirmation under the import buttons.
    notice: Option<String>,
    /// The Keychain's certificates, while the picker is open (`None`: loading).
    keychain: Option<Option<Result<Vec<crate::cert_store::IdentityInfo>, String>>>,
    /// Filter input inside the Keychain certificate picker.
    keychain_filter: Entity<TextInput>,
    /// Whether the current client certificate was exported from the macOS Keychain
    /// (so its PKCS#12 password was generated automatically).
    cert_from_keychain: bool,
    /// A Keychain certificate being exported (macOS may be asking).
    exporting: bool,
    /// A file panel is open, or its file is being read.
    picking: bool,
    /// Changes with the type: a reply asked for before it is dropped.
    epoch: u64,
    /// WireGuard: the QR code on show, with the private key in it.
    qr: Option<(usize, Vec<bool>)>,
    /// A `.conf` is being exported (the warning, the panel or the write).
    exporting_conf: bool,
    /// Brief visual confirmation after copying the WireGuard public key.
    copied_pub: bool,
    has_password: bool,
    clear_password: bool,
    /// Servers of the OpenVPN configuration in the Keychain, which are those
    /// the saved password is for.
    saved_servers: Vec<String>,
    loading_secrets: bool,
    /// Why the Keychain couldn't be read: nothing is saved over what it has.
    unread_secrets: Option<String>,
    saving: bool,
    /// It was saved, but edited while it was being saved: it stays open.
    saved_older: bool,
    initial_fp: crate::draft::Baseline,
    error: Option<String>,
    /// The tunnel's log on the Logs page: `None` until the first read, then
    /// `Some(None)` when the VPN isn't running in the VM.
    log: Option<Option<Vec<String>>>,
    log_scroll: ScrollHandle,
    /// Follow new lines while the log is scrolled to the bottom.
    log_follow: bool,
    /// The log was just copied: the button says so for a moment.
    log_copied: bool,
    focus: FocusHandle,
    _subs: Vec<Subscription>,
    _peer_subs: Vec<Subscription>,
    /// Reads the log every two seconds while the Logs page is shown.
    _log_poll: Task<()>,
}

/// The initial text of an `INPUTS` field for gateway `gw`.
fn initial_text(key: &str, gw: &GatewayKind) -> String {
    let num = |n: u32| if n == 0 { String::new() } else { n.to_string() };
    match (key, gw) {
        ("ovpn_server", GatewayKind::Openvpn { options, .. }) => options.server.clone(),
        ("ovpn_timeout", GatewayKind::Openvpn { options, .. }) => num(options.timeout),
        ("ovpn_mtu", GatewayKind::Openvpn { options, .. }) => num(options.mtu),
        ("usergroup", GatewayKind::Openconnect { options, .. }) => options.usergroup.clone(),
        ("servercert", GatewayKind::Openconnect { options, .. }) => options.servercert.clone(),
        ("useragent", GatewayKind::Openconnect { options, .. }) => options.useragent.clone(),
        ("version_string", GatewayKind::Openconnect { options, .. }) => options.version_string.clone(),
        ("local_hostname", GatewayKind::Openconnect { options, .. }) => options.local_hostname.clone(),
        ("oc_mtu", GatewayKind::Openconnect { options, .. }) => num(options.mtu),
        ("realm", GatewayKind::Fortivpn { options, .. }) => options.realm.clone(),
        ("local_id", GatewayKind::Ipsec { options, .. }) => options.local_id.clone(),
        ("ike", GatewayKind::Ipsec { options, .. }) => options.ike.clone(),
        ("esp", GatewayKind::Ipsec { options, .. }) => options.esp.clone(),
        ("dpd", GatewayKind::Ipsec { options, .. }) => num(options.dpd),
        ("routes", GatewayKind::Ipsec { options, .. }) => options.routes.clone(),
        _ => String::new(),
    }
}

/// A whole number typed in a field (empty: 0).
fn number(what: &str, text: &str) -> Result<u32, String> {
    let t = text.trim().trim_end_matches(" s").trim();
    if t.is_empty() {
        return Ok(0);
    }
    t.parse::<u32>()
        .map_err(|_| tr!("{what} must be a whole number.", what = what))
}

/// Names of the connections that go out through gateway `id`: the remote
/// profiles that hang from it in the sidebar, at any depth.
fn inherited_by(store: &Store, id: &str) -> Vec<String> {
    store
        .profiles
        .iter()
        .filter(|p| p.kind.tag().uses_gateway() && p.group.as_deref().is_some_and(|g| store.is_descendant(g, id)))
        .map(|p| p.name.clone())
        .collect()
}

/// The way out of a connection through gateway `name`, for [`crate::ui::route`],
/// which starts it at the Mac: the gateways above it (`outer`, as
/// `Store::gateway_chain` resolves it), outermost first, and the gateway
/// itself. One that can't be used as it is is drawn red.
fn route_stops(outer: Option<&Gateway>, name: &str, vpn: bool) -> Vec<Stop> {
    let stop = |name: &str, vpn: bool, broken: bool| Stop {
        icon: if vpn { "shield" } else { "gateway" },
        name: name.to_string().into(),
        tone: broken.then(|| theme().ansi[1]),
    };
    outer
        .map(Gateway::hops)
        .unwrap_or_default()
        .into_iter()
        .map(|g| {
            let name = if g.name.trim().is_empty() { &g.id } else { &g.name };
            stop(name, g.kind.in_vm(), g.problem().is_some())
        })
        .chain([stop(name, vpn, false)])
        .collect()
}

/// Dot color (`None`: a hollow ring) and label of a VM gateway's tunnel state.
fn state_badge(state: &TunnelState) -> (Option<Hsla>, &'static str) {
    let t = theme();
    match state {
        TunnelState::Up => (Some(to_hsla(t.ansi[2])), tr!("connected")),
        TunnelState::Connecting => (Some(to_hsla(t.ansi[3])), tr!("connecting")),
        TunnelState::Down(_) => (Some(to_hsla(t.ansi[1])), tr!("down")),
        TunnelState::Off => (None, tr!("disconnected")),
    }
}

/// What the title bar says besides the title: a mark and a word or two, as
/// plain text so it doesn't look like a button.
fn title_note() -> Div {
    div()
        .flex_none()
        .flex()
        .items_center()
        .gap(px(6.))
        .whitespace_nowrap()
        .text_size(px(12.))
        .font_weight(FontWeight::MEDIUM)
        .text_color(to_hsla(theme().muted))
}

impl GatewayDialog {
    pub fn new(
        workspace: WeakEntity<Workspace>,
        existing: Option<Gateway>,
        folder: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let store = Store::load().unwrap_or_default();
        // What is saved now: the caller's copy can be a few seconds behind,
        // and a save is refused if it isn't what was opened.
        let saved = |g: &Gateway| store.gateways.iter().find(|s| s.id == g.id).cloned();
        let existing = existing.map(|g| saved(&g).unwrap_or(g));
        let is_existing = existing.is_some();
        let original_gateway = existing.clone();
        let opened_slots = existing
            .as_ref()
            .map(|g| secret_revisions(&store, &g.id))
            .unwrap_or_default();
        let gw = existing.unwrap_or_else(|| Gateway {
            kind: GatewayKind::Wireguard {},
            group: folder,
            ..Gateway::new_socks5()
        });
        // Folders and gateways it can hang from (not itself or what hangs from it).
        let groups: Vec<Group> = store
            .containers()
            .into_iter()
            .filter(|c| !is_existing || !store.is_descendant(&c.id, &gw.id))
            .collect();
        let inherits = if is_existing {
            inherited_by(&store, &gw.id)
        } else {
            Vec::new()
        };
        let route_store = Store {
            profiles: Vec::new(),
            ..store
        };
        let initial_was_vpn = is_existing && gw.kind.in_vm();
        let (kind, value) = Kind::of(&gw.kind);
        // D01: a proxy's password goes in the password field (and the Keychain), not the address.
        let (value, proxy_password, proxy_saved) = match &gw.kind {
            GatewayKind::Proxy { proxy } if proxy.kind.has_address() => (
                proxy.without_password().value,
                proxy.inline_password().unwrap_or_default(),
                proxy.keychain_id.is_some(),
            ),
            _ => (value, String::new(), false),
        };
        let name = cx.new(|cx| TextInput::new(tr!("Client A, Office, Lab…"), cx).with_text(gw.name.clone()));
        let value = cx.new(|cx| TextInput::new(kind.placeholder(), cx).with_text(value));
        let on_event =
            |d: &mut Self, field: &Entity<TextInput>, ev: &InputEvent, window: &mut Window, cx: &mut Context<Self>| {
                match ev {
                    InputEvent::Submit => d.save(window, cx),
                    InputEvent::Cancel => d.request_close(window, cx),
                    InputEvent::Changed if d.error.take().is_some() || field == &d.value => cx.notify(),
                    _ => {}
                }
            };
        let password = cx.new(|cx| {
            let placeholder = if proxy_saved {
                tr!("•••••• (saved)")
            } else {
                tr!("Password")
            };
            TextInput::new(placeholder, cx)
                .masked()
                .revealable()
                .with_text(proxy_password)
        });
        let saml = matches!(
            gw.kind,
            GatewayKind::Openconnect { saml: true, .. } | GatewayKind::Fortivpn { saml: true, .. }
        );
        let (protocol, user, extra, cert) = match &gw.kind {
            GatewayKind::Openconnect {
                protocol,
                user,
                authgroup,
                ..
            } => (
                cefiro_terminal_vmm::vpn::OPENCONNECT_PROTOCOLS
                    .iter()
                    .find(|(p, _)| p == protocol)
                    .map_or("anyconnect", |(p, _)| *p),
                user.clone(),
                authgroup.clone(),
                false,
            ),
            GatewayKind::Fortivpn { user, trusted_cert, .. } => {
                ("anyconnect", user.clone(), trusted_cert.clone(), false)
            }
            GatewayKind::Ipsec {
                remote_id, user, cert, ..
            } => ("anyconnect", user.clone(), remote_id.clone(), *cert),
            _ => ("anyconnect", String::new(), String::new(), false),
        };
        let (ovpn, oc, forti, ipsec) = match &gw.kind {
            GatewayKind::Openvpn { options, .. } => (
                options.clone(),
                Default::default(),
                Default::default(),
                Default::default(),
            ),
            GatewayKind::Openconnect { options, .. } => (
                Default::default(),
                options.clone(),
                Default::default(),
                Default::default(),
            ),
            GatewayKind::Fortivpn { options, .. } => (
                Default::default(),
                Default::default(),
                options.clone(),
                Default::default(),
            ),
            GatewayKind::Ipsec { options, .. } => (
                Default::default(),
                Default::default(),
                Default::default(),
                options.clone(),
            ),
            _ => Default::default(),
        };
        let cert_id_mode = kind == Kind::Ipsec && cert && !ipsec.cert_eap && !ipsec.psk && !ipsec.ikev1;
        let user_hint = kind.user_field(cert_id_mode).1;
        let user = cx.new(|cx| TextInput::new(user_hint, cx).with_text(user));
        let extra = cx.new(|cx| TextInput::new(kind.extra_field().map_or("", |(_, p)| p), cx).with_text(extra));
        let keychain_filter = cx.new(|cx| TextInput::new(tr!("Filter certificates"), cx));
        let mut subs = vec![
            cx.subscribe_in(&name, window, on_event),
            cx.subscribe_in(&value, window, on_event),
            cx.subscribe_in(&password, window, on_event),
            cx.subscribe_in(&user, window, on_event),
            cx.subscribe_in(&extra, window, on_event),
            cx.subscribe_in(&keychain_filter, window, |d, _, ev: &InputEvent, window, cx| match ev {
                InputEvent::Cancel if !d.exporting => {
                    d.keychain = None;
                    window.focus(&d.focus);
                    cx.notify();
                }
                InputEvent::Submit if !d.exporting => {
                    d.select_single_keychain_cert(window, cx);
                }
                InputEvent::Changed => cx.notify(),
                _ => {}
            }),
        ];
        let mut inputs = BTreeMap::new();
        for &(key, placeholder, masked) in INPUTS {
            let text = routing_text(key, &gw.routing).unwrap_or_else(|| initial_text(key, &gw.kind));
            let input = cx.new(|cx| {
                let i = TextInput::new(crate::i18n::tr(placeholder), cx).with_text(text);
                if masked { i.masked().revealable() } else { i }
            });
            subs.push(cx.subscribe_in(&input, window, on_event));
            inputs.insert(key, input);
        }
        if !initial_was_vpn {
            name.read(cx).focus(window);
        }

        let loading_secrets = initial_was_vpn;
        if loading_secrets {
            let gid = gw.id.clone();
            let orig_kind = kind;
            cx.spawn_in(window, async move |this, cx| {
                let read = cx
                    .background_executor()
                    .spawn(async move {
                        let cfg = if orig_kind.has_config() {
                            crate::keychain::try_get(&crate::vmd::config_account(&gid))?
                        } else {
                            None
                        };
                        let has_pw = crate::keychain::try_get(&crate::vmd::password_account(&gid))?.is_some();
                        let ipsec = if orig_kind == Kind::Ipsec {
                            crate::vmd::IpsecFiles::load(&gid)?
                        } else {
                            Default::default()
                        };
                        Ok::<_, String>((cfg, has_pw, ipsec, crate::vmd::load_secrets(&gid)?))
                    })
                    .await;
                let _ = this.update_in(cx, |d, window, cx| {
                    d.loading_secrets = false;
                    let (config, has_pw, ipsec_files, secrets) = match read {
                        Ok(read) => read,
                        Err(e) => {
                            let e = tr!("{e}. Close this gateway and open it again to edit it.", e = e);
                            d.unread_secrets = Some(e.clone());
                            d.error = Some(e);
                            window.focus(&d.focus);
                            cx.notify();
                            return;
                        }
                    };
                    if let Some(c) = config {
                        if orig_kind == Kind::Wireguard {
                            let left_out = d.set_wireguard(WgDoc::parse(&c), window, cx);
                            d.notice = left_out_notice(&left_out);
                        }
                        if orig_kind == Kind::Openvpn {
                            d.saved_servers = cefiro_terminal_vmm::vpn::ovpn_servers(&c);
                        }
                        d.saved_config = Some((orig_kind, summary(&c)));
                    }
                    d.has_password = has_pw;
                    if d.ipsec_files.ca.is_empty() && d.ipsec_files.p12.is_empty() {
                        d.ipsec_files = ipsec_files;
                    }
                    // The saved password of the key or the certificate goes
                    // only to the field of the type it was saved for.
                    let key_password = orig_kind.key_password_input().map(|key| (key, &secrets.key_password));
                    for (key, text) in [("token", &secrets.token), ("psk", &secrets.psk)]
                        .into_iter()
                        .chain(key_password)
                    {
                        d.set_input(key, text, cx);
                    }
                    d.cert_from_keychain = matches!(CertSource::of(&secrets.cert_label), CertSource::Keychain(_));
                    d.secrets = VpnSecrets {
                        token: secrets.token,
                        cert: secrets.cert,
                        key: secrets.key,
                        cert_label: secrets.cert_label,
                        ..Default::default()
                    };
                    d.initial_fp = d.fingerprint(cx);
                    d.name.read(cx).focus(window);
                    cx.notify();
                });
            })
            .detach();
        }

        let log_poll = cx.spawn(async move |this, cx| {
            loop {
                match this.read_with(cx, |d: &GatewayDialog, _| (d.page == Page::Logs).then(|| d.id.clone())) {
                    Err(_) => break,
                    Ok(Some(id)) => {
                        let lines = cx
                            .background_executor()
                            .spawn(async move { crate::vmd::tunnel_log(&id) })
                            .await;
                        if this.update(cx, |d, cx| d.show_log(lines, cx)).is_err() {
                            break;
                        }
                    }
                    Ok(None) => {}
                }
                cx.background_executor().timer(Duration::from_secs(2)).await;
            }
        });

        let mut this = Self {
            workspace,
            id: gw.id,
            existing: is_existing,
            original_gateway,
            opened_slots,
            initial_was_vpn,
            kind,
            last_vpn: if kind.is_vpn() { kind } else { Kind::Wireguard },
            last_jump: if kind.is_vpn() { Kind::Ssh } else { kind },
            page: Page::General,
            color: gw.color,
            // Also one that is gone: at the root it would connect without the missing hop.
            group: gw.group,
            groups,
            folder_picker: None,
            route_store,
            inherits,
            name,
            value,
            password,
            user,
            extra,
            inputs,
            protocol,
            cert,
            saml,
            ovpn,
            oc,
            forti,
            ipsec,
            secrets: VpnSecrets::default(),
            idle_minutes: gw.idle_minutes,
            split_direct: gw.routing.direct,
            ipsec_files: Default::default(),
            imported: None,
            pre_import: None,
            saved_config: None,
            peers: Vec::new(),
            notice: None,
            keychain: None,
            keychain_filter,
            cert_from_keychain: false,
            exporting: false,
            picking: false,
            epoch: 0,
            qr: None,
            exporting_conf: false,
            copied_pub: false,
            has_password: proxy_saved,
            clear_password: false,
            saved_servers: Vec::new(),
            loading_secrets,
            unread_secrets: None,
            saving: false,
            saved_older: false,
            initial_fp: Default::default(),
            error: None,
            log: None,
            log_scroll: ScrollHandle::new(),
            log_follow: true,
            log_copied: false,
            focus: cx.focus_handle(),
            _subs: subs,
            _peer_subs: Vec::new(),
            _log_poll: log_poll,
        };
        if loading_secrets {
            window.focus(&this.focus);
        }
        this.initial_fp = this.fingerprint(cx);
        this
    }

    fn on_input_event(&mut self, _: &Entity<TextInput>, ev: &InputEvent, window: &mut Window, cx: &mut Context<Self>) {
        match ev {
            InputEvent::Submit => self.save(window, cx),
            InputEvent::Cancel => self.request_close(window, cx),
            InputEvent::Changed if self.error.take().is_some() => cx.notify(),
            _ => {}
        }
    }

    fn subscribe_peer(&mut self, p: &PeerInputs, window: &mut Window, cx: &mut Context<Self>) {
        for input in [
            &p.public_key,
            &p.preshared_key,
            &p.endpoint,
            &p.allowed_ips,
            &p.keepalive,
        ] {
            self._peer_subs
                .push(cx.subscribe_in(input, window, Self::on_input_event));
        }
    }

    fn sync_user_placeholder(&self, cx: &mut App) {
        let cert_id_mode =
            self.kind == Kind::Ipsec && self.cert && !self.ipsec.cert_eap && !self.ipsec.psk && !self.ipsec.ikev1;
        let hint = self.kind.user_field(cert_id_mode).1;
        self.user.update(cx, |i, cx| {
            i.set_placeholder(hint);
            cx.notify();
        });
    }

    fn clear_client_cert(&mut self, cx: &mut Context<Self>) {
        if self.exporting {
            return;
        }
        self.secrets.cert.clear();
        self.secrets.key.clear();
        self.secrets.cert_label.clear();
        self.cert_from_keychain = false;
        self.keychain = None;
        match self.kind {
            Kind::Ipsec => {
                self.ipsec_files.p12.clear();
                self.set_input("cert_password", "", cx);
            }
            Kind::Openconnect => self.set_input("cert_password", "", cx),
            Kind::Openvpn => self.set_input("key_password", "", cx),
            _ => {}
        }
        self.error = None;
        cx.notify();
    }

    fn input(&self, key: &str) -> Entity<TextInput> {
        self.inputs[key].clone()
    }

    fn text(&self, key: &str, cx: &App) -> String {
        self.inputs[key].read(cx).text().trim().to_string()
    }

    fn set_input(&self, key: &str, text: &str, cx: &mut App) {
        let text = text.to_string();
        self.inputs[key].update(cx, |i, cx| {
            i.set_text(text);
            cx.notify();
        });
    }

    /// Fills the WireGuard pages with `doc` and returns the keys of the lines
    /// they have no field for, which are left out ([`drop_unshown`]): what the
    /// pages show is all that is saved and exported.
    fn set_wireguard(&mut self, mut doc: WgDoc, window: &mut Window, cx: &mut Context<Self>) -> Vec<String> {
        let left_out = drop_unshown(&mut doc);
        self.set_input("wg_private", &doc.private_key, cx);
        self.set_input("wg_address", &doc.address, cx);
        self.set_input("wg_dns", &doc.dns, cx);
        self.set_input("wg_mtu", &doc.mtu, cx);
        self.set_input("wg_port", &doc.listen_port, cx);
        self._peer_subs.clear();
        let peers: Vec<PeerInputs> = doc.peers.iter().map(|p| PeerInputs::new(p, cx)).collect();
        for p in &peers {
            self.subscribe_peer(p, window, cx);
        }
        self.peers = peers;
        cx.notify();
        left_out
    }

    /// The WireGuard configuration as the pages show it.
    fn wireguard_doc(&self, cx: &App) -> WgDoc {
        WgDoc {
            private_key: self.text("wg_private", cx),
            address: self.text("wg_address", cx),
            dns: self.text("wg_dns", cx),
            mtu: self.text("wg_mtu", cx),
            listen_port: self.text("wg_port", cx),
            extra: Vec::new(),
            peers: self.peers.iter().map(|p| p.peer(cx)).collect(),
        }
    }

    fn fingerprint(&self, cx: &App) -> crate::draft::Baseline {
        let mut draft = crate::draft::Draft::default();
        draft.field(&format!(
            "{:?}",
            (
                self.kind,
                &self.color,
                &self.group,
                self.protocol,
                self.cert,
                self.saml,
                self.idle_minutes,
                self.split_direct,
                self.clear_password,
                self.imported.as_ref().map(|(kind, _)| kind)
            )
        ));
        if let Some((_, config)) = &self.imported {
            draft.field(config);
        }
        for field in [&self.name, &self.value, &self.password, &self.user, &self.extra]
            .into_iter()
            .chain(self.inputs.values())
        {
            draft.field(field.read(cx).text());
        }
        for value in [
            &self.ipsec_files.ca,
            &self.ipsec_files.p12,
            &self.secrets.cert,
            &self.secrets.key,
        ] {
            draft.field(value);
        }
        draft.field(&format!("{:?}", (&self.ovpn, &self.oc, &self.forti, &self.ipsec)));
        for peer in &self.peers {
            draft.field(&format!("{:?}", peer.peer(cx)));
        }
        draft.finish()
    }

    pub(crate) fn is_dirty(&self, cx: &App) -> bool {
        self.fingerprint(cx) != self.initial_fp
    }

    pub(crate) fn request_close(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving {
            return;
        }
        if self.fingerprint(cx) == self.initial_fp {
            close(&self.workspace, window, cx);
            return;
        }
        let answer = window.prompt(
            PromptLevel::Warning,
            tr!("Discard changes?"),
            Some(tr!("You changed this gateway and haven't saved it.")),
            &[tr!("Discard"), tr!("Keep editing")],
            cx,
        );
        cx.spawn_in(window, async move |d, cx| {
            if answer.await == Ok(0) {
                let _ = d.update_in(cx, |d, window, cx| close(&d.workspace, window, cx));
            }
        })
        .detach();
    }

    /// Changes the type of the gateway. What was typed or loaded for the old
    /// type and means something else in the new one is cleared: the address,
    /// the passwords and the client certificate. The saved secrets are read
    /// for the type the gateway was opened with, so the type stays until
    /// they are in.
    fn switch_kind(&mut self, next: Kind, window: &mut Window, cx: &mut Context<Self>) {
        if self.kind == next || self.loading_secrets {
            return;
        }
        let prev = self.kind;
        self.kind = next;
        self.epoch += 1;
        self.qr = None;
        if next.is_vpn() {
            self.last_vpn = next;
        } else {
            self.last_jump = next;
        }
        self.error = None;
        self.notice = None;
        if !next.pages().contains(&self.page) {
            self.page = Page::General;
        }
        if prev.value_bucket() != next.value_bucket() {
            self.value.update(cx, |i, cx| {
                i.set_text("");
                cx.notify();
            });
        }
        // A password is for the server and the type it was typed for.
        if !prev.shares_password_with(next) {
            self.password.update(cx, |i, cx| {
                i.set_text("");
                cx.notify();
            });
        }
        // `extra` has incompatible semantics across Openconnect / Fortivpn / Ipsec,
        // and so do the certificate files (PKCS#12 for one, PEM for the other).
        self.extra.update(cx, |i, cx| {
            i.set_text("");
            cx.notify();
        });
        self.secrets.cert.clear();
        self.secrets.key.clear();
        self.secrets.cert_label.clear();
        self.cert_from_keychain = false;
        self.keychain = None;
        // The password of that certificate goes with it: two types share its field.
        self.ipsec_files.p12.clear();
        for key in ["cert_password", "key_password"] {
            self.set_input(key, "", cx);
        }
        self.value.update(cx, |i, cx| {
            i.set_placeholder(next.placeholder());
            cx.notify();
        });
        self.sync_user_placeholder(cx);
        self.extra.update(cx, |i, cx| {
            i.set_placeholder(next.extra_field().map_or("", |(_, p)| p));
            cx.notify();
        });
        // Keep focus inside the dialog if the previously focused input was unmounted.
        window.focus(&self.focus);
        cx.notify();
    }

    fn effective_has_password(&self) -> bool {
        self.has_password && !self.clear_password
    }

    /// Whether the saved VPN password goes with a gateway of this `kind`: it
    /// is for the server, protocol and user it was typed for.
    fn keeps_vpn_password(&self, kind: &GatewayKind) -> bool {
        let same_config = || match (&self.imported, kind) {
            (Some((Kind::Openvpn, c)), GatewayKind::Openvpn { options, .. }) if options.server.is_empty() => {
                cefiro_terminal_vmm::vpn::ovpn_servers(c) == self.saved_servers
            }
            _ => true,
        };
        self.effective_has_password()
            && self
                .original_gateway
                .as_ref()
                .is_some_and(|g| kind.same_vpn_server(&g.kind))
            && same_config()
    }

    fn saved_proxy(&self) -> Option<&Proxy> {
        let g = self.original_gateway.as_ref()?;
        match &g.kind {
            GatewayKind::Proxy { proxy } if self.effective_has_password() => Some(proxy),
            _ => None,
        }
    }

    fn same_original_route(&self) -> bool {
        self.original_gateway.as_ref().is_some_and(|g| {
            self.route_store.gateway_chain(g.group.as_deref()) == self.route_store.gateway_chain(self.group.as_deref())
        })
    }

    /// The VPN pages' fields, with their text fields read and checked.
    fn vpn_fields(&self, cx: &App) -> Result<VpnFields, InvalidNumber> {
        // Hidden inputs keep their drafts when switching protocols and must
        // never block saving the newly selected one.
        let numeric = |kind, key: &'static str, label| {
            if self.kind != kind {
                return Ok(0);
            }
            number(label, &self.text(key, cx)).map_err(|message| InvalidNumber { key, message })
        };
        let ovpn = if self.kind == Kind::Openvpn {
            OpenVpnDraft {
                server: self.text("ovpn_server", cx),
                timeout: self.text("ovpn_timeout", cx),
                mtu: self.text("ovpn_mtu", cx),
            }
            .apply(self.ovpn.clone())?
        } else {
            OpenvpnOptions::default()
        };
        let mut oc = self.oc.clone();
        oc.usergroup = self.text("usergroup", cx);
        oc.servercert = self.text("servercert", cx);
        oc.useragent = self.text("useragent", cx);
        oc.version_string = self.text("version_string", cx);
        oc.local_hostname = self.text("local_hostname", cx);
        oc.mtu = numeric(Kind::Openconnect, "oc_mtu", tr!("The MTU"))?;
        let mut forti = self.forti.clone();
        forti.realm = self.text("realm", cx);
        let mut ipsec = self.ipsec.clone();
        ipsec.cert_eap = ipsec.cert_eap && self.cert && !ipsec.psk && !ipsec.ikev1;
        ipsec.local_id = self.text("local_id", cx);
        ipsec.ike = self.text("ike", cx);
        ipsec.esp = self.text("esp", cx);
        ipsec.dpd = numeric(Kind::Ipsec, "dpd", tr!("The DPD interval"))?;
        ipsec.routes = self.text("routes", cx);
        // Only the secrets this kind uses, so switching types leaves nothing behind.
        let raw = |k: &str| self.inputs[k].read(cx).text().to_string();
        let secrets = match self.kind {
            Kind::Openvpn => VpnSecrets {
                key_password: raw("key_password"),
                cert: if ovpn.cert {
                    self.secrets.cert.clone()
                } else {
                    String::new()
                },
                cert_label: if ovpn.cert {
                    self.secrets.cert_label.clone()
                } else {
                    String::new()
                },
                ..Default::default()
            },
            Kind::Openconnect => VpnSecrets {
                token: if oc.token.is_empty() {
                    String::new()
                } else {
                    self.text("token", cx)
                },
                cert: if oc.cert {
                    self.secrets.cert.clone()
                } else {
                    String::new()
                },
                key_password: if oc.cert { raw("cert_password") } else { String::new() },
                cert_label: if oc.cert {
                    self.secrets.cert_label.clone()
                } else {
                    String::new()
                },
                ..Default::default()
            },
            Kind::Fortivpn if forti.cert => VpnSecrets {
                cert: self.secrets.cert.clone(),
                key: self.secrets.key.clone(),
                cert_label: self.secrets.cert_label.clone(),
                ..Default::default()
            },
            Kind::Ipsec if ipsec.ikev1 || ipsec.psk => VpnSecrets {
                psk: raw("psk"),
                ..Default::default()
            },
            Kind::Ipsec if self.cert => VpnSecrets {
                key_password: raw("cert_password"),
                cert_label: self.secrets.cert_label.clone(),
                ..Default::default()
            },
            _ => VpnSecrets::default(),
        };
        Ok(VpnFields {
            protocol: self.protocol,
            user: self.user.read(cx).text().trim().to_string(),
            extra: self.extra.read(cx).text().trim().to_string(),
            cert: self.cert,
            saml: self.saml,
            ovpn,
            oc,
            forti,
            ipsec,
            secrets,
        })
    }

    /// Shows `e` and the page it is about.
    fn fail(&mut self, page: Page, e: String, cx: &mut Context<Self>) {
        if self.kind.pages().contains(&page) {
            self.page = page;
        }
        self.error = Some(e);
        cx.notify();
    }

    /// Where a setting is in the editor: its page and the input to focus, if
    /// it has one (switches, files and the configuration don't).
    fn locate(&self, field: VpnField) -> (Page, Option<Entity<TextInput>>) {
        use VpnField as F;
        let kind = self.kind;
        let input = |key: &str| Some(self.input(key));
        let ovpn = kind == Kind::Openvpn;
        match field {
            F::Config | F::Ca => (Page::Server, None),
            F::Protocol if ovpn => (Page::Advanced, None),
            F::Protocol => (Page::General, None),
            F::Server if ovpn => (Page::Advanced, input("ovpn_server")),
            F::Server => (Page::Server, Some(self.value.clone())),
            F::User if ovpn => (Page::Server, Some(self.value.clone())),
            F::User => (Page::Auth, Some(self.user.clone())),
            F::Password if ovpn => (Page::Server, Some(self.password.clone())),
            F::Password => (Page::Auth, Some(self.password.clone())),
            F::Group | F::RemoteId => (Page::Server, Some(self.extra.clone())),
            F::UserGroup => (Page::Server, input("usergroup")),
            F::ServerCert if kind == Kind::Fortivpn => (Page::Security, Some(self.extra.clone())),
            F::ServerCert => (Page::Security, input("servercert")),
            F::Realm => (Page::Server, input("realm")),
            F::ClientCert if ovpn => (Page::Server, None),
            F::ClientCert => (Page::Auth, None),
            F::CertPassword if ovpn => (Page::Server, input("key_password")),
            F::CertPassword => (Page::Auth, input("cert_password")),
            F::Token => (Page::Auth, input("token")),
            F::Psk => (Page::Auth, input("psk")),
            F::LocalId => (Page::Auth, input("local_id")),
            F::IkeProposals => (Page::Advanced, input("ike")),
            F::EspProposals => (Page::Advanced, input("esp")),
            F::Tls => (Page::Security, None),
            F::Os => (Page::Advanced, None),
            F::UserAgent => (Page::Advanced, input("useragent")),
            F::VersionString => (Page::Advanced, input("version_string")),
            F::LocalHostname => (Page::Advanced, input("local_hostname")),
            F::Mtu => match kind {
                Kind::Wireguard => (Page::Server, input("wg_mtu")),
                Kind::Openvpn => (Page::Advanced, input("ovpn_mtu")),
                _ => (Page::Advanced, input("oc_mtu")),
            },
            F::PrivateKey => (Page::Server, input("wg_private")),
            F::Address => (Page::Server, input("wg_address")),
            F::Dns => (Page::Server, input("wg_dns")),
            F::ListenPort => (Page::Server, input("wg_port")),
            F::Peers => (Page::Peers, None),
            F::Peer(i, field) => (
                Page::Peers,
                self.peers.get(i).map(|p| {
                    match field {
                        PeerField::PublicKey => &p.public_key,
                        PeerField::PresharedKey => &p.preshared_key,
                        PeerField::Endpoint => &p.endpoint,
                        PeerField::AllowedIps => &p.allowed_ips,
                        PeerField::Keepalive => &p.keepalive,
                    }
                    .clone()
                }),
            ),
            // The IPsec proposal's networks; the tunnel's are on Routing.
            F::Routes => (Page::Advanced, input("routes")),
            F::DnsRules => (Page::Routing, input("dns_rules")),
            F::Search => (Page::Routing, input("dns_search")),
        }
    }

    /// Shows what is wrong with `field`, on its page and with it focused.
    fn fail_at(
        &mut self,
        (page, input): (Page, Option<Entity<TextInput>>),
        e: String,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        self.fail(page, e, cx);
        match input {
            Some(i) => i.read(cx).focus(window),
            None => window.focus(&self.focus),
        }
    }

    /// Shows a setting the VM's code rejected.
    fn fail_vm(&mut self, e: &VpnError, window: &mut Window, cx: &mut Context<Self>) {
        self.fail_at(self.locate(e.field), sentence(e), window, cx);
    }

    /// Split tunnelling and resolver rules, as the Routing page shows them.
    fn routing(&self, cx: &App) -> Result<Routing, VpnError> {
        if !self.kind.is_vpn() {
            return Ok(Routing::default());
        }
        Routing::parse(
            &self.text("split_routes", cx),
            self.split_direct,
            &self.text("dns_rules", cx),
            &self.text("dns_search", cx),
        )
    }

    /// The pages in the rail: the kind's, plus the tunnel's log for a saved VPN.
    fn nav_pages(&self) -> Vec<Page> {
        let mut pages = self.kind.pages().to_vec();
        if self.existing && self.kind.is_vpn() {
            pages.push(Page::Logs);
        }
        pages
    }

    /// Reads the tunnel's log now (the poll reads it every two seconds).
    fn refresh_log(&mut self, cx: &mut Context<Self>) {
        let id = self.id.clone();
        cx.spawn(async move |this, cx| {
            let lines = cx
                .background_executor()
                .spawn(async move { crate::vmd::tunnel_log(&id) })
                .await;
            let _ = this.update(cx, |d, cx| d.show_log(lines, cx));
        })
        .detach();
    }

    fn show_log(&mut self, lines: Option<Vec<String>>, cx: &mut Context<Self>) {
        // Still at the bottom (or never scrolled): keep following.
        let offset = self.log_scroll.offset().y;
        let max = self.log_scroll.max_offset().height;
        self.log_follow = self.log.is_none() || -offset >= max - px(4.);
        if self.log.as_ref() != Some(&lines) {
            self.log = Some(lines);
            if self.log_follow {
                self.log_scroll.scroll_to_bottom();
            }
            cx.notify();
        }
    }

    fn copy_log(&mut self, text: String, cx: &mut Context<Self>) {
        cx.write_to_clipboard(ClipboardItem::new_string(text));
        self.log_copied = true;
        cx.notify();
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(Duration::from_millis(1500)).await;
            let _ = this.update(cx, |d, cx| {
                d.log_copied = false;
                cx.notify();
            });
        })
        .detach();
    }

    fn save(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.saving || self.loading_secrets || self.exporting {
            return;
        }
        if let Some(e) = self.unread_secrets.clone() {
            return self.fail(self.page, e, cx);
        }
        let name = self.name.read(cx).text().trim().to_string();
        let value = self.value.read(cx).text().trim().to_string();
        if name.is_empty() {
            self.name.read(cx).focus(window);
            return self.fail(Page::General, tr!("Type a name for the gateway.").into(), cx);
        }
        if name == DIRECT {
            self.name.read(cx).focus(window);
            return self.fail(Page::General, tr!("“{DIRECT}” is reserved.", DIRECT = DIRECT), cx);
        }
        if value.is_empty() && (!self.kind.is_vpn() || !self.kind.has_config()) {
            let page = if self.kind.is_vpn() {
                Page::Server
            } else {
                Page::General
            };
            self.fail(page, tr!("Missing: {}.", self.kind.field().to_lowercase()), cx);
            self.value.read(cx).focus(window);
            return;
        }
        let fields = match self.vpn_fields(cx) {
            Ok(f) => f,
            Err(invalid) => {
                self.fail(Page::Advanced, invalid.message, cx);
                self.inputs[invalid.key].read(cx).focus(window);
                return;
            }
        };
        let password = self.password.read(cx).text().to_string();
        match self.check_vpn(&value, &password, &fields) {
            Some(Problem::Vm(e)) => return self.fail_vm(&e, window, cx),
            Some(Problem::Missing(field, e)) => return self.fail_at(self.locate(field), e, window, cx),
            None => {}
        }
        // D01: SOCKS5/HTTP: `[user@]host:port`, its password in the Keychain.
        let (value, proxy_password) = if matches!(self.kind, Kind::Socks5 | Kind::Http) {
            if let Err(e) = crate::proxy::validate_address(&value) {
                self.value.read(cx).focus(window);
                return self.fail(Page::General, e, cx);
            }
            let (addr, inline) = crate::proxy::split_password(&value);
            let typed = if password.is_empty() {
                inline.unwrap_or_default()
            } else {
                password.clone()
            };
            let proxy = Proxy {
                kind: ProxyKind::Socks5,
                value: addr.clone(),
                keychain_id: None,
            };
            if let Err(e) = check_proxy_password(&proxy, &typed) {
                self.value.read(cx).focus(window);
                return self.fail(Page::General, e, cx);
            }
            (addr, typed)
        } else {
            if self.kind == Kind::Ssh
                && let Err(e) = check_jump(&value)
            {
                self.value.read(cx).focus(window);
                return self.fail(Page::General, e, cx);
            }
            (value, String::new())
        };
        let kind = self.kind;
        // WireGuard: the configuration is whatever the pages show.
        let wg_imported = if kind == Kind::Wireguard {
            let doc = self.wireguard_doc(cx);
            if doc == WgDoc::default() {
                return self.fail(
                    Page::Server,
                    tr!("Import the configuration (file or clipboard) or fill in the interface and peers.").into(),
                    cx,
                );
            }
            if let Err(e) = doc.check() {
                return self.fail_vm(&e, window, cx);
            }
            Some(doc.to_config())
        } else {
            None
        };
        let imported = wg_imported.or_else(|| {
            self.imported
                .as_ref()
                .filter(|(k, _)| *k == self.kind)
                .map(|(_, c)| c.clone())
        });
        let has_saved_for_kind = self.saved_config.as_ref().is_some_and(|(k, _)| *k == kind);
        if kind.has_config() && imported.is_none() && !has_saved_for_kind {
            return self.fail(
                Page::Server,
                tr!("Import the VPN configuration (file or clipboard).").into(),
                cx,
            );
        }
        let routing = match self.routing(cx) {
            Ok(r) => r,
            Err(e) => {
                let input = match e.field {
                    VpnField::DnsRules => "dns_rules",
                    VpnField::Search => "dns_search",
                    _ => "split_routes",
                };
                return self.fail_at((Page::Routing, Some(self.input(input))), sentence(&e), window, cx);
            }
        };
        let mut gw = Gateway {
            id: self.id.clone(),
            name: name.clone(),
            color: self.color.clone(),
            group: self.group.clone(),
            via: None,
            jump_route: None,
            idle_minutes: if kind.is_vpn() { self.idle_minutes } else { 0 },
            kind: kind.build(value.clone(), &fields),
            routing,
        };
        let proxy_account = crate::proxy::keychain_account(&gw.id);
        // `None`: leave the saved proxy password as it is.
        let proxy_change: Option<Option<String>> = match &mut gw.kind {
            GatewayKind::Proxy { proxy } if proxy.kind.has_address() && proxy.user().is_some() => {
                proxy.bind_password(
                    &gw.id,
                    !proxy_password.is_empty(),
                    self.saved_proxy(),
                    self.same_original_route(),
                );
                if proxy_password.is_empty() && proxy.keychain_id.is_some() {
                    None
                } else {
                    Some((!proxy_password.is_empty()).then(|| proxy_password.clone()))
                }
            }
            _ => Some(None),
        };
        // Unchanged, an HOTP token may have gone on in the Keychain meanwhile.
        let advances = fields.oc.token == "hotp" && fields.secrets.token == self.secrets.token;
        let secrets = fields.secrets;
        let token = secrets.token.clone();
        let ipsec_files = crate::vmd::IpsecFiles {
            ca: self.ipsec_files.ca.clone(),
            p12: self.ipsec_files.p12.clone(),
        };
        let effective_has_pw = self.keeps_vpn_password(&gw.kind);
        let clear_password = self.clear_password || (self.has_password && !effective_has_pw);
        let had_config = self
            .original_gateway
            .as_ref()
            .is_some_and(|g| Kind::of(&g.kind).0.has_config() || matches!(g.kind, GatewayKind::Ipsec { .. }));
        let saved_servers = match &imported {
            Some(c) if kind == Kind::Openvpn => cefiro_terminal_vmm::vpn::ovpn_servers(c),
            _ => self.saved_servers.clone(),
        };
        let forget_old_vpn = self.initial_was_vpn && !kind.is_vpn();
        let old_gw = self.original_gateway.clone();
        let opened_slots = self.opened_slots.clone();
        let opened_in = old_gw.as_ref().and_then(|g| g.group.clone());

        self.saving = true;
        self.saved_older = false;
        self.error = None;
        cx.notify();
        let saved = gw.clone();
        let saved_fp = self.fingerprint(cx);
        let has_password_after = match &gw.kind {
            GatewayKind::Proxy { proxy } => proxy.keychain_id.is_some(),
            _ => !password.is_empty() || effective_has_pw,
        };

        cx.spawn_in(window, async move |this, cx| {
            let res: Result<[Option<String>; 2], Failed> = cx
                .background_executor()
                .spawn(async move {
                    if kind.has_config() {
                        let config = match imported.clone() {
                            Some(c) => c,
                            // A locked or denied Keychain is not a missing configuration.
                            None => crate::keychain::try_get(&crate::vmd::config_account(&gw.id))
                                .map_err(Failed::Store)?
                                .ok_or_else(|| {
                                    Failed::At(
                                        Page::Server,
                                        tr!("Import the VPN configuration (file or clipboard).").into(),
                                    )
                                })?,
                        };
                        if let GatewayKind::Openvpn { options, .. } = &gw.kind {
                            let clean = cefiro_terminal_vmm::vpn::sanitize_ovpn(&config, false).map_err(Failed::Vm)?;
                            cefiro_terminal_vmm::vpn::apply_openvpn_options(&clean, options).map_err(Failed::Vm)?;
                            if cefiro_terminal_vmm::vpn::ovpn_needs_password(&config)
                                && (value.is_empty() || (password.is_empty() && !effective_has_pw))
                            {
                                return Err(Failed::At(
                                    Page::Server,
                                    tr!("This OpenVPN server asks for a user and password.").into(),
                                ));
                            }
                        }
                    }
                    // What this closure refuses itself, told apart from a
                    // failure of the Keychain or `profiles.toml`.
                    let mut refused: Option<fn(String) -> Failed> = None;
                    let edited = Store::edit_credentials(|s, changes| {
                        if old_gw
                            .as_ref()
                            .is_some_and(|opened| changed_since(s, opened, &opened_slots))
                        {
                            return Err(changed_elsewhere());
                        }
                        if s.gateways.iter().any(|g| g.name == name && g.id != gw.id) {
                            refused = Some(Failed::Name);
                            return Err(tr!("A gateway named “{name}” already exists.", name = name));
                        }
                        gw.group = match s.settle_location(&gw.id, opened_in.as_deref(), gw.group.take()) {
                            Ok(group) => group,
                            Err(e) => {
                                refused = Some(|e| Failed::At(Page::General, e));
                                return Err(e);
                            }
                        };
                        // Where it hangs: never inside itself, and not every
                        // kind can go out through another gateway. One whose
                        // place is gone doesn't connect until it is moved.
                        let place = if gw.group.as_deref().is_some_and(|p| s.is_descendant(p, &gw.id)) {
                            Some(tr!("A gateway can't go inside itself.").to_string())
                        } else if gw.group.as_deref().is_some_and(|p| !s.container_exists(p)) {
                            None
                        } else {
                            let outer = s.gateway_chain(gw.group.as_deref());
                            crate::profiles::nesting_problem(&gw.kind, outer.as_ref())
                        };
                        if let Some(why) = place {
                            refused = Some(|e| Failed::At(Page::General, e));
                            return Err(why);
                        }
                        if kind.is_vpn() {
                            let config = crate::vmd::config_account(&gw.id);
                            if let Some(change) = vpn_config_change(
                                kind,
                                imported.as_deref(),
                                &ipsec_files,
                                // Earlier versions kept it without a slot.
                                had_config || s.credential_slots.contains_key(&config),
                            )? {
                                changes.insert(config, change);
                            }
                            if !password.is_empty() || clear_password {
                                changes.insert(
                                    crate::vmd::password_account(&gw.id),
                                    (!password.is_empty()).then(|| password.clone()),
                                );
                            }
                            let account = crate::vmd::secrets_account(&gw.id);
                            let mut secrets = secrets.clone();
                            if advances {
                                let current = crate::keychain::try_get_locked(&account)?;
                                secrets.token = crate::vmd::current_hotp_token(&secrets.token, current);
                            }
                            let value = if secrets.is_empty() {
                                None
                            } else {
                                Some(serde_json::to_string(&secrets).map_err(|e| e.to_string())?)
                            };
                            changes.insert(account, value);
                        }
                        if forget_old_vpn {
                            crate::profiles::clear_vpn_credentials(&gw.id, changes);
                        }
                        match proxy_change {
                            Some(None) if !s.credential_slots.contains_key(&proxy_account) => {}
                            Some(secret) => {
                                changes.insert(proxy_account.clone(), secret.clone());
                            }
                            None => {}
                        }
                        // And what hangs from it must still fit inside it
                        // (a tree that already didn't stays editable).
                        let fitted = s.nesting_problem_below(&gw.id).is_none();
                        s.upsert_gateway(gw.clone());
                        if fitted && let Some(why) = s.nesting_problem_below(&gw.id) {
                            refused = Some(|e| Failed::At(Page::General, e));
                            return Err(why);
                        }
                        Ok(())
                    });
                    edited.map_err(refused.unwrap_or(Failed::Store))?;
                    if forget_old_vpn && let Some(old) = old_gw {
                        crate::vmd::disconnect(&old);
                    }
                    // What an editor that stays open goes on from.
                    Ok(Store::load().map(|s| secret_revisions(&s, &gw.id)).unwrap_or_default())
                })
                .await;

            let _ = this.update_in(cx, |d, window, cx| {
                d.saving = false;
                match res {
                    Ok(slots) => {
                        // Edited while it was being saved: that isn't lost.
                        let newer = d.fingerprint(cx) != saved_fp;
                        if newer {
                            d.existing = true;
                            d.initial_was_vpn = saved.kind.in_vm();
                            d.original_gateway = Some(saved);
                            d.opened_slots = slots;
                            d.has_password = has_password_after;
                            d.secrets.token = token;
                            d.saved_servers = saved_servers;
                            d.initial_fp = saved_fp;
                            d.saved_older = true;
                            cx.notify();
                        }
                        if let Some(ws) = d.workspace.upgrade() {
                            ws.update(cx, |ws, cx| {
                                ws.profiles_changed(cx);
                                if !newer {
                                    ws.close_modal(window, cx);
                                }
                            });
                        }
                    }
                    Err(Failed::At(page, e)) => d.fail(page, e, cx),
                    Err(Failed::Name(e)) => {
                        let name = d.name.clone();
                        d.fail_at((Page::General, Some(name)), e, window, cx);
                    }
                    Err(Failed::Vm(e)) => d.fail_vm(&e, window, cx),
                    Err(Failed::Store(e)) => {
                        d.error = Some(e);
                        cx.notify();
                    }
                }
            });
        })
        .detach();
    }

    /// What is missing or wrong in a VPN's settings, with the one it is about.
    fn check_vpn(&self, server: &str, password: &str, v: &VpnFields) -> Option<Problem> {
        let has_password = !password.is_empty() || self.keeps_vpn_password(&self.kind.build(server.to_string(), v));
        let has_p12 = !self.ipsec_files.p12.is_empty();
        check_vpn(self.kind, server, password, has_password, has_p12, v)
    }

    /// Reads a certificate or key file off the UI thread.
    fn import_file_into(&mut self, target: FileTarget, cx: &mut Context<Self>) {
        if self.exporting || self.picking {
            return;
        }
        self.picking = true;
        let epoch = self.epoch;
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(target.prompt().into()),
        });
        cx.spawn(async move |this, cx| {
            let picked = rx.await;
            if let Ok(Ok(Some(paths))) = picked
                && let Some(p) = paths.first().cloned()
            {
                let file_name = p
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_default();
                let read = cx
                    .background_executor()
                    .spawn(async move { std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display())) })
                    .await;
                let _ =
                    this.update(cx, |d, cx| {
                        if d.epoch != epoch {
                            return; // the type changed meanwhile
                        }
                        use base64::Engine;
                        let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
                        let pem = |b: &[u8], marker: &str| std::str::from_utf8(b).is_ok_and(|s| s.contains(marker));
                        d.error = None;
                        match (target, read) {
                        (_, Err(e)) => d.error = Some(e),
                        (FileTarget::IpsecP12, Ok(bytes)) => {
                            if d.cert_from_keychain {
                                d.set_input("cert_password", "", cx);
                            }
                            d.cert_from_keychain = false;
                            d.secrets.cert_label = CertSource::file_label(&file_name);
                            d.ipsec_files.p12 = b64(&bytes);
                        }
                        (FileTarget::IpsecCa, Ok(bytes)) => match String::from_utf8(bytes) {
                            Ok(pem) if pem.contains("BEGIN CERTIFICATE") => d.ipsec_files.ca = pem,
                            _ => d.error = Some(tr!("The CA must be a PEM certificate (.pem or .crt as text).").into()),
                        },
                        (FileTarget::ClientCert, Ok(bytes))
                            if d.kind == Kind::Fortivpn && !pem(&bytes, "BEGIN CERTIFICATE") =>
                        {
                            d.error = Some(
                                tr!("The certificate must be PEM (.pem or .crt as text), or pick it from the Keychain.")
                                    .into(),
                            )
                        }
                        (FileTarget::ClientCert, Ok(bytes)) if d.kind == Kind::Openvpn && pem(&bytes, "-----BEGIN") => {
                            d.error = Some(tr!("For OpenVPN the certificate must be .p12 or .pfx.").into())
                        }
                        (FileTarget::ClientCert, Ok(bytes)) => {
                            if d.cert_from_keychain {
                                match d.kind {
                                    Kind::Openvpn => d.set_input("key_password", "", cx),
                                    Kind::Openconnect => d.set_input("cert_password", "", cx),
                                    _ => {}
                                }
                            }
                            d.cert_from_keychain = false;
                            d.secrets.cert_label = CertSource::file_label(&file_name);
                            d.secrets.cert = b64(&bytes);
                        }
                        (FileTarget::ClientKey, Ok(bytes)) if !pem(&bytes, "PRIVATE KEY") => {
                            d.error = Some(tr!("The private key must be PEM (BEGIN … PRIVATE KEY).").into())
                        }
                        (FileTarget::ClientKey, Ok(bytes)) => d.secrets.key = b64(&bytes),
                    }
                        cx.notify();
                    });
            }
            let _ = this.update(cx, |d, _| d.picking = false);
        })
        .detach();
    }

    /// Opens (or closes) the Keychain certificate picker.
    fn toggle_keychain(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.exporting {
            return;
        }
        if self.keychain.is_some() {
            self.keychain = None;
            window.focus(&self.focus);
            cx.notify();
            return;
        }
        self.keychain_filter.update(cx, |i, cx| {
            i.set_text("");
            cx.notify();
        });
        self.keychain = Some(None);
        self.error = None;
        window.focus(&self.focus);
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let list = cx
                .background_executor()
                .spawn(async { crate::cert_store::list() })
                .await;
            let _ = this.update_in(cx, |d, window, cx| {
                if d.keychain.is_some() {
                    let focus_filter = list.as_ref().is_ok_and(|ids| ids.len() > 5);
                    d.keychain = Some(Some(list));
                    if focus_filter {
                        d.keychain_filter.read(cx).focus(window);
                    } else {
                        window.focus(&d.focus);
                    }
                    cx.notify();
                }
            });
        })
        .detach();
    }

    fn select_single_keychain_cert(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.exporting {
            return;
        }
        let query = self.keychain_filter.read(cx).text().trim().to_lowercase();
        let der = match self.keychain.as_ref() {
            Some(Some(Ok(ids))) => {
                let mut matches = ids.iter().filter(|id| id.matches(&query));
                match (matches.next(), matches.next()) {
                    (Some(only), None) => Some(only.der.clone()),
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some(der) = der {
            self.use_keychain_cert(der, window, cx);
        }
    }

    /// Exports a Keychain certificate and takes it as this gateway's.
    fn use_keychain_cert(&mut self, der: Vec<u8>, window: &mut Window, cx: &mut Context<Self>) {
        if self.exporting {
            return;
        }
        self.exporting = true;
        self.error = None;
        let epoch = self.epoch;
        cx.notify();
        cx.spawn_in(window, async move |this, cx| {
            let res = cx
                .background_executor()
                .spawn(async move { crate::cert_store::export(&der) })
                .await;
            let _ = this.update_in(cx, |d, window, cx| {
                use base64::Engine;
                let b64 = |b: &[u8]| base64::engine::general_purpose::STANDARD.encode(b);
                d.exporting = false;
                if d.epoch != epoch {
                    // The type changed meanwhile: the certificate isn't for it.
                    cx.notify();
                    return;
                }
                match res {
                    Err(e) => d.error = Some(format!("{}.", capitalize(e))),
                    Ok(x) => match d.kind {
                        Kind::Fortivpn => match &x.key_pem {
                            Some(key) => {
                                d.secrets.cert = b64(x.cert_pem.as_bytes());
                                d.secrets.key = b64(key.as_bytes());
                                d.secrets.cert_label = x.label;
                                d.cert_from_keychain = true;
                                d.keychain = None;
                                window.focus(&d.focus);
                            }
                            None => {
                                d.error = Some(
                                    tr!("macOS won't export this certificate's key in the format openfortivpn needs (PEM). Export it to .p12 from Keychain Access and convert the certificate and key to PEM.")
                                        .into(),
                                )
                            }
                        },
                        Kind::Ipsec => {
                            d.ipsec_files.p12 = b64(&x.p12);
                            d.set_input("cert_password", &x.password, cx);
                            d.secrets.cert_label = x.label;
                            d.cert_from_keychain = true;
                            d.keychain = None;
                            window.focus(&d.focus);
                        }
                        Kind::Openvpn => {
                            d.secrets.cert = b64(&x.p12);
                            d.set_input("key_password", &x.password, cx);
                            d.secrets.cert_label = x.label;
                            d.cert_from_keychain = true;
                            d.keychain = None;
                            window.focus(&d.focus);
                        }
                        _ => {
                            d.secrets.cert = b64(&x.p12);
                            d.set_input("cert_password", &x.password, cx);
                            d.secrets.cert_label = x.label;
                            d.cert_from_keychain = true;
                            d.keychain = None;
                            window.focus(&d.focus);
                        }
                    },
                }
                cx.notify();
            });
        })
        .detach();
    }

    /// WireGuard: takes the configuration on the pages to another device, as
    /// a QR code on screen or a `.conf`, once the user agrees to reveal the
    /// private key it holds.
    fn export_wireguard(&mut self, as_qr: bool, window: &mut Window, cx: &mut Context<Self>) {
        if self.exporting_conf || self.saving || self.loading_secrets || self.kind != Kind::Wireguard {
            return;
        }
        let text = match cefiro_terminal_vmm::vpn::wireguard_export(&self.wireguard_doc(cx)) {
            Ok(t) => t,
            Err(e) => return self.fail_vm(&e, window, cx),
        };
        self.exporting_conf = true;
        self.error = None;
        cx.notify();
        let epoch = self.epoch;
        let file_name = conf_file_name(self.name.read(cx).text());
        let answer = window.prompt(
            PromptLevel::Warning,
            tr!("Reveal the private key?"),
            Some(if as_qr {
                tr!("The QR code holds this gateway's private key and preshared keys. Anyone who sees it or takes a picture of it can connect as this gateway.")
            } else {
                tr!("The .conf file holds this gateway's private key and preshared keys, unencrypted. Anyone who gets it can connect as this gateway: delete it once you have imported it.")
            }),
            &[
                if as_qr { tr!("Show QR code") } else { tr!("Export…") },
                tr!("Cancel"),
            ],
            cx,
        );
        cx.spawn_in(window, async move |this, cx| {
            let agreed = answer.await == Ok(0);
            if agreed && as_qr {
                let _ = this.update_in(cx, |d, window, cx| {
                    if d.epoch != epoch {
                        return;
                    }
                    d.qr = qr_code(&text);
                    if d.qr.is_none() {
                        d.error =
                            Some(tr!("The configuration is too long for a QR code: export it as a .conf file.").into());
                    }
                    window.focus(&d.focus);
                    cx.notify();
                });
            } else if agreed {
                let folder = dirs::download_dir().or_else(dirs::home_dir).unwrap_or_default();
                if let Ok(rx) = cx.update(|_, cx| cx.prompt_for_new_path(&folder, Some(&file_name)))
                    && let Ok(Ok(Some(path))) = rx.await
                {
                    let shown = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_default();
                    let written = cx
                        .background_executor()
                        .spawn(async move {
                            crate::profiles::atomic_write_private(&path, &text)
                                .map_err(|e| format!("{}: {e}", path.display()))
                        })
                        .await;
                    let _ = this.update(cx, |d, cx| {
                        match written {
                            Ok(()) if d.epoch == epoch => d.notice = Some(tr!("Exported to {}.", shown)),
                            Ok(()) => {}
                            Err(e) => d.error = Some(e),
                        }
                        cx.notify();
                    });
                }
            }
            let _ = this.update(cx, |d, cx| {
                d.exporting_conf = false;
                cx.notify();
            });
        })
        .detach();
    }

    /// The QR code of a WireGuard configuration, over the editor.
    fn render_qr(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let (n, modules) = self.qr.as_ref()?;
        let t = theme();
        let n = *n;
        // Whole pixels per module, plus the four light ones every reader wants around it.
        let cell = (360 / (n + 8)).max(3) as f32;
        let side = cell * (n + 8) as f32;
        // Black on white in every theme: phone cameras don't read it reversed or tinted.
        let mut code = div()
            .relative()
            .flex_none()
            .size(px(side))
            .rounded(px(6.))
            .bg(gpui::white());
        for (y, row) in modules.chunks(n).enumerate() {
            let mut x = 0;
            while x < n {
                let run = row[x..].iter().take_while(|dark| **dark == row[x]).count();
                if row[x] {
                    code = code.child(
                        div()
                            .absolute()
                            .left(px((x + 4) as f32 * cell))
                            .top(px((y + 4) as f32 * cell))
                            .w(px(run as f32 * cell))
                            .h(px(cell))
                            .bg(gpui::black()),
                    );
                }
                x += run;
            }
        }
        let hide = |d: &mut Self, window: &mut Window, cx: &mut Context<Self>| {
            d.qr = None;
            window.focus(&d.focus);
            cx.notify();
        };
        let sheet = crate::ui::sheet_frame(side + 60.)
            .id("wg-qr")
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .px(px(SHEET_X))
                    .pt(px(16.))
                    .flex()
                    .flex_col()
                    .gap(px(2.))
                    .child(
                        div()
                            .text_size(px(15.))
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(to_hsla(t.foreground))
                            .child(tr!("WireGuard QR code")),
                    )
                    .child(note(tr!(
                        "Scan it with the WireGuard app: Add tunnel, from a QR code. It holds the private key."
                    ))),
            )
            .child(div().py(px(16.)).flex().justify_center().child(code))
            .child(
                crate::ui::sheet_footer().child(div().flex_1()).child(
                    crate::ui::btn("wg-qr-hide", tr!("Hide"), crate::ui::ButtonKind::Primary)
                        .on_click(cx.listener(move |d, _, window, cx| hide(d, window, cx))),
                ),
            );
        Some(
            div()
                .id("wg-qr-backdrop")
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(black().opacity(0.45))
                .occlude()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(move |d, _, window, cx| hide(d, window, cx)),
                )
                .child(sheet),
        )
    }

    /// Takes a VPN configuration [`read_config`] checked.
    fn take_config(&mut self, config: Result<Config, VpnError>, window: &mut Window, cx: &mut Context<Self>) {
        match config {
            Ok(Config::Wireguard(text)) => {
                let left_out = self.set_wireguard(WgDoc::parse(&text), window, cx);
                let imported = tr!("Imported: {}. Check the interface and peers, and save.", summary(&text));
                self.notice = Some(match left_out_notice(&left_out) {
                    Some(left_out) => format!("{imported} {left_out}"),
                    None => imported,
                });
                self.error = None;
            }
            Ok(Config::Openvpn(config, creds)) => {
                if let Some((user, pass)) = creds {
                    if self.pre_import.is_none() {
                        self.pre_import = Some((
                            self.value.read(cx).text().to_string(),
                            self.password.read(cx).text().to_string(),
                            self.clear_password,
                        ));
                    }
                    self.value.update(cx, |i, cx| {
                        i.set_text(user);
                        cx.notify();
                    });
                    self.password.update(cx, |i, cx| {
                        i.set_text(pass);
                        cx.notify();
                    });
                    self.clear_password = false;
                }
                self.imported = Some((Kind::Openvpn, config));
                self.notice = None;
                self.error = None;
            }
            Err(e) => {
                self.error = Some(tr!("Can't be used: {e}.", e = crate::vm_text::translate(&e.message)));
            }
        }
        cx.notify();
    }

    fn import_config_file(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.picking {
            return;
        }
        self.picking = true;
        let (kind, epoch) = (self.kind, self.epoch);
        let rx = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                if self.kind == Kind::Wireguard {
                    tr!("Import WireGuard .conf")
                } else {
                    tr!("Import .ovpn")
                }
                .into(),
            ),
        });
        cx.spawn_in(window, async move |this, cx| {
            if let Ok(Ok(Some(paths))) = rx.await
                && let Some(p) = paths.first().cloned()
            {
                let read = cx
                    .background_executor()
                    .spawn(async move {
                        let text = std::fs::read_to_string(&p).map_err(|e| format!("{}: {e}", p.display()))?;
                        Ok::<_, String>(read_config(kind, text, p.parent()))
                    })
                    .await;
                let _ = this.update_in(cx, |d, window, cx| match read {
                    // The type changed meanwhile: the file isn't for it.
                    _ if d.epoch != epoch => {}
                    Ok(config) => d.take_config(config, window, cx),
                    Err(e) => {
                        d.error = Some(e);
                        cx.notify();
                    }
                });
            }
            let _ = this.update(cx, |d, _| d.picking = false);
        })
        .detach();
    }

    fn paste_config(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match cx.read_from_clipboard().and_then(|c| c.text()) {
            Some(text) => self.take_config(read_config(self.kind, text, None), window, cx),
            None => {
                self.error = Some(tr!("The clipboard has no text.").into());
                cx.notify();
            }
        }
    }
}

/// Why the VM's code rejected a setting, as a sentence in the interface language.
fn sentence(e: &VpnError) -> String {
    format!("{}.", capitalize(crate::vm_text::translate(&e.message)))
}

/// The settings of a VPN that are missing or wrong, checked by building the
/// request Save's configuration would give the VM. `has_password`: typed now
/// or saved; `has_p12`: IPsec's client certificate is there.
fn check_vpn(
    kind: Kind,
    server: &str,
    password: &str,
    has_password: bool,
    has_p12: bool,
    v: &VpnFields,
) -> Option<Problem> {
    use cefiro_terminal_vmm::vpn;
    let pw_or_saved = if password.is_empty() && has_password {
        "x"
    } else {
        password
    };
    let missing = |field, text: &str| Some(Problem::Missing(field, text.into()));
    let no_password = || {
        missing(
            VpnField::Password,
            tr!("Type the password (IPsec doesn't ask for it when connecting)."),
        )
    };
    let checked = match kind {
        Kind::Openvpn => vpn::apply_openvpn_options("remote vpn.example 1194\n", &v.ovpn).and_then(|_| {
            let certificate = OpenvpnOptions {
                cert: v.ovpn.cert,
                ..Default::default()
            };
            vpn::openvpn_request_with("remote vpn.example 1194\n", "", "", &certificate, &v.secrets).map(drop)
        }),
        Kind::Openconnect => {
            let login = if v.saml && v.protocol == "anyconnect" {
                vpn::openconnect_request(v.protocol, server, &v.user, "", &v.extra).and_then(vpn::openconnect_saml)
            } else {
                vpn::openconnect_request(v.protocol, server, &v.user, password, &v.extra)
            };
            login.and_then(|mut req| vpn::openconnect_options(&mut req, &v.oc, &v.secrets))
        }
        Kind::Fortivpn => vpn::openfortivpn_request(server, &v.user, password, &v.extra)
            .and_then(|mut req| vpn::openfortivpn_options(&mut req, &v.forti, &v.secrets)),
        Kind::Ipsec => {
            let p12 = [0u8];
            let auth = if v.ipsec.ikev1 {
                if v.ipsec.local_id.is_empty() {
                    return missing(VpnField::LocalId, tr!("Type the group name."));
                }
                if !has_password {
                    return no_password();
                }
                vpn::IpsecAuth::Xauth {
                    psk: &v.secrets.psk,
                    user: &v.user,
                    password: pw_or_saved,
                }
            } else if v.ipsec.psk {
                vpn::IpsecAuth::Psk { secret: &v.secrets.psk }
            } else if v.cert && !has_p12 {
                return missing(VpnField::ClientCert, tr!("Pick or import the certificate."));
            } else if v.cert && !v.ipsec.cert_eap {
                vpn::IpsecAuth::Certificate {
                    id: &v.user,
                    p12: &p12,
                    password: &v.secrets.key_password,
                }
            } else {
                if v.user.is_empty() {
                    return missing(VpnField::User, tr!("Type the user."));
                }
                if !has_password {
                    return no_password();
                }
                if v.cert {
                    vpn::IpsecAuth::CertificateEap {
                        id: &v.ipsec.local_id,
                        p12: &p12,
                        p12_password: &v.secrets.key_password,
                        user: &v.user,
                        password: pw_or_saved,
                    }
                } else {
                    vpn::IpsecAuth::Eap {
                        user: &v.user,
                        password: pw_or_saved,
                    }
                }
            };
            vpn::ipsec_request_with(server, &v.extra, &auth, None, &v.ipsec).map(drop)
        }
        _ => Ok(()),
    };
    checked.err().map(Problem::Vm)
}

/// File name of an exported WireGuard configuration: WireGuard's apps name
/// the tunnel after it, with up to 15 letters, digits and `_=+.-`.
fn conf_file_name(gateway: &str) -> String {
    let mut name = String::new();
    for c in gateway.trim().chars() {
        if c.is_ascii_alphanumeric() || "_=+.-".contains(c) {
            name.push(c);
        } else if !name.is_empty() && !name.ends_with('-') {
            name.push('-');
        }
    }
    name.truncate(15);
    let name = name.trim_matches(['-', '.']);
    format!("{}.conf", if name.is_empty() { "wg0" } else { name })
}

fn capitalize(mut e: String) -> String {
    if let Some(c) = e.get_mut(0..1) {
        c.make_ascii_uppercase();
    }
    e.trim_end_matches('.').to_string()
}

fn close(ws: &WeakEntity<Workspace>, window: &mut Window, cx: &mut App) {
    if let Some(ws) = ws.upgrade() {
        ws.update(cx, |ws, cx| ws.close_modal(window, cx));
    }
}

/// A group of fields in a card, under its title. The first group of a page
/// goes without one (`None`) when it would only repeat the page's name.
fn section(title: impl Into<Option<&'static str>>, body: Div) -> Div {
    div()
        .flex()
        .flex_col()
        .children(title.into().map(crate::ui::section_heading))
        .child(crate::ui::card().p(px(16.)).child(body.flex().flex_col().gap(px(16.))))
}

impl Focusable for GatewayDialog {
    fn focus_handle(&self, _cx: &App) -> FocusHandle {
        self.focus.clone()
    }
}

// ---- pages ---------------------------------------------------------------------

impl GatewayDialog {
    /// A row of chips to pick one of `choices` (value, label).
    fn choices(
        &self,
        id: &'static str,
        choices: &[(&'static str, &'static str)],
        current: &str,
        pick: fn(&mut Self, &'static str),
        cx: &mut Context<Self>,
    ) -> Div {
        choices
            .iter()
            .fold(div().flex().flex_wrap().gap(px(6.)), |d, &(value, label)| {
                d.child(
                    crate::ui::chip(SharedString::from(format!("{id}-{value}")), label, current == value).on_click(
                        cx.listener(move |d, _, _, cx| {
                            pick(d, value);
                            d.error = None;
                            cx.notify();
                        }),
                    ),
                )
            })
    }

    /// A switch row that flips one option.
    fn toggle(
        &self,
        id: &'static str,
        on: bool,
        title: &'static str,
        subtitle: &'static str,
        flip: fn(&mut Self),
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        crate::ui::switch_row(id, on, title, Some(subtitle)).on_click(cx.listener(move |d, _, _, cx| {
            flip(d);
            d.error = None;
            cx.notify();
        }))
    }

    /// "Disconnect when unused" choices.
    fn idle_field(&self, cx: &mut Context<Self>) -> Div {
        let mut choices = vec![0, 15, 60, 240, 480];
        if !choices.contains(&self.idle_minutes) {
            choices.push(self.idle_minutes);
            choices.sort_unstable();
        }
        let chips = choices.into_iter().fold(div().flex().flex_wrap().gap(px(6.)), |d, m| {
            let label = match m {
                0 => tr!("Never").to_string(),
                m if m % 60 == 0 => format!("{} h", m / 60),
                m => tr!("{m} min", m = m),
            };
            d.child(
                crate::ui::chip(
                    SharedString::from(format!("gw-idle-{m}")),
                    label,
                    self.idle_minutes == m,
                )
                .on_click(cx.listener(move |d, _, _, cx| {
                    d.idle_minutes = m;
                    cx.notify();
                })),
            )
        });
        field(tr!("Disconnect when idle"), chips)
    }

    fn password_field(&self, label: &'static str, cx: &mut Context<Self>) -> Div {
        let has_saved = if matches!(self.kind, Kind::Socks5 | Kind::Http) {
            self.saved_proxy().is_some_and(|p| {
                let kind = if self.kind == Kind::Http {
                    ProxyKind::Http
                } else {
                    ProxyKind::Socks5
                };
                p.kind == kind
                    && self.same_original_route()
                    && p.without_password().value == crate::proxy::split_password(self.value.read(cx).text().trim()).0
            })
        } else {
            let value = self.value.read(cx).text().trim().to_string();
            // A number that doesn't parse is told on saving, not here.
            match self.vpn_fields(cx) {
                Ok(fields) => self.keeps_vpn_password(&self.kind.build(value, &fields)),
                Err(_) => self.effective_has_password(),
            }
        };
        self.password.update(cx, |i, _| {
            i.set_placeholder(if has_saved {
                tr!("•••••• (saved)")
            } else {
                tr!("Password")
            });
        });
        field(
            label,
            div()
                .flex()
                .items_center()
                .gap(px(8.))
                .child(div().flex_1().min_w_0().child(self.password.clone()))
                .when(has_saved, |d| {
                    d.child(
                        crate::ui::field_btn("gw-pw-clear", tr!("Clear"), crate::ui::ButtonKind::Secondary)
                            .tooltip(crate::ui::tooltip(tr!("Delete the password saved in the Keychain")))
                            .on_click(cx.listener(|d, _, _, cx| {
                                d.clear_password = true;
                                d.password.update(cx, |i, cx| {
                                    i.set_text("");
                                    i.set_placeholder(tr!("Password"));
                                    cx.notify();
                                });
                                cx.notify();
                            })),
                    )
                }),
        )
    }

    /// A button that imports a file, and what is there now.
    fn file_row(
        &self,
        id: &'static str,
        label: &'static str,
        target: FileTarget,
        status: String,
        cx: &mut Context<Self>,
    ) -> Div {
        div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(8.))
            .child(
                crate::ui::btn(id, label, crate::ui::ButtonKind::Secondary)
                    .on_click(cx.listener(move |d, _, _, cx| d.import_file_into(target, cx))),
            )
            .child(note(status))
    }

    /// The client certificate: where it comes from, and the buttons to choose
    /// one from the Keychain or import a file. `has` says whether there is one.
    fn client_cert(&self, has: bool, file_label: &'static str, file: FileTarget, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let status = if self.exporting {
            tr!("Exporting from the Keychain… (macOS may ask for permission)").to_string()
        } else if !has {
            tr!("No certificate").to_string()
        } else {
            CertSource::of(&self.secrets.cert_label).shown()
        };
        let busy = self.exporting;
        let status_label = div()
            .id("cert-status-label")
            .flex_1()
            .one_line(status.clone())
            .text_size(px(13.))
            .text_color(to_hsla(if has { t.foreground } else { t.muted }))
            .when(has, |d| d.tooltip(crate::ui::tooltip(status)));
        let keychain_btn = crate::ui::btn(
            "cert-keychain",
            if busy {
                tr!("Exporting…")
            } else {
                tr!("Choose from Keychain…")
            },
            crate::ui::ButtonKind::Secondary,
        )
        .tooltip(crate::ui::tooltip(tr!(
            "Digital certificates installed on the Mac (FNMT, your company's…)"
        )))
        .when(busy, crate::ui::disabled)
        .on_click(cx.listener(|d, _, window, cx| d.toggle_keychain(window, cx)));
        let file_btn = crate::ui::btn("cert-file", file_label, crate::ui::ButtonKind::Ghost)
            .when(busy, crate::ui::disabled)
            .on_click(cx.listener(move |d, _, _, cx| d.import_file_into(file, cx)));
        div()
            .flex()
            .flex_col()
            .gap(px(8.))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.))
                    .child(crate::ui::icon(
                        "key",
                        14.,
                        to_hsla(if has { t.foreground } else { t.muted }),
                    ))
                    .child(status_label),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(8.))
                    .child(keychain_btn)
                    .child(file_btn)
                    .when(has, |d| {
                        d.child(
                            crate::ui::btn("cert-clear", tr!("Remove"), crate::ui::ButtonKind::Ghost)
                                .when(busy, crate::ui::disabled)
                                .on_click(cx.listener(|d, _, _, cx| d.clear_client_cert(cx))),
                        )
                    }),
            )
    }

    /// Modal overlay listing the macOS Keychain's client certificates.
    fn render_keychain_picker(&self, cx: &mut Context<Self>) -> Option<Stateful<Div>> {
        let list = self.keychain.as_ref()?;
        let t = theme();
        let busy = self.exporting;
        let query = self.keychain_filter.read(cx).text().trim().to_lowercase();
        let show_filter = matches!(list, Some(Ok(ids)) if ids.len() > 5);

        let body: AnyElement = match list {
            None => div()
                .px(px(SHEET_X))
                .py(px(16.))
                .child(note(tr!("Reading the Keychain…")))
                .into_any_element(),
            Some(Err(e)) => div()
                .px(px(SHEET_X))
                .py(px(16.))
                .text_size(px(12.))
                .text_color(chrome_text(t.ansi[1], t))
                .child(e.clone())
                .into_any_element(),
            Some(Ok(ids)) if ids.is_empty() => div()
                .px(px(SHEET_X))
                .py(px(16.))
                .child(note(
                    tr!("There are no certificates with a private key in the Keychain. Install yours (double-click the .p12) and open the list again."),
                ))
                .into_any_element(),
            Some(Ok(ids)) => {
                let filtered: Vec<_> = ids
                    .iter()
                    .filter(|id| {
                        id.matches(&query)
                    })
                    .collect();
                if filtered.is_empty() {
                    div()
                        .px(px(SHEET_X))
                        .py(px(16.))
                        .child(note(tr!("No certificate matches the filter")))
                        .into_any_element()
                } else {
                    filtered
                        .into_iter()
                        .enumerate()
                        .fold(
                            div()
                                .id("cert-picker-list")
                                .flex_1()
                                .min_h(px(120.))
                                .max_h(px(320.))
                                .overflow_y_scroll()
                                .py(px(4.))
                                .flex()
                                .flex_col(),
                            |d, (i, id)| {
                                let der = id.der.clone();
                                let expiry = id.expires.map(|date| {
                                    let day = crate::units::day(date);
                                    if id.expired {
                                        (tr!("Expired · {}", day), chrome_text(t.ansi[1], t))
                                    } else {
                                        (tr!("Valid until {}", day), to_hsla(t.muted))
                                    }
                                });
                                let subtitle = match (id.detail.is_empty(), expiry) {
                                    (false, Some((exp, color))) => Some(
                                        div()
                                            .flex()
                                            .items_center()
                                            .gap(px(8.))
                                            .child(
                                                div()
                                                    .flex_1()
                                                    .one_line(id.detail.clone())
                                                    .text_size(px(12.))
                                                    .text_color(to_hsla(t.muted)),
                                            )
                                            .child(div().flex_none().text_size(px(12.)).text_color(color).child(exp)),
                                    ),
                                    (false, None) => Some(note(id.detail.clone())),
                                    (true, Some((exp, color))) => {
                                        Some(div().text_size(px(12.)).text_color(color).child(exp))
                                    }
                                    (true, None) => None,
                                };
                                d.when(i > 0, |d| d.child(crate::ui::divider())).child(
                                    div()
                                        .id(("cert-id", i))
                                        .px(px(SHEET_X))
                                        .py(px(8.))
                                        .flex()
                                        .flex_col()
                                        .gap(px(2.))
                                        .when(!busy, |d| d.cursor_pointer().hover(|d| d.bg(to_hsla(t.surface_hover))))
                                        .child(
                                            div()
                                                .w_full()
                                                .one_line(id.label.clone())
                                                .text_size(px(13.))
                                                .text_color(to_hsla(if id.expired { t.muted } else { t.foreground })),
                                        )
                                        .when_some(subtitle, |d, sub| d.child(sub))
                                        .when(busy, crate::ui::disabled)
                                        .on_click(cx.listener(move |d, _, window, cx| {
                                            d.use_keychain_cert(der.clone(), window, cx);
                                        })),
                                )
                            },
                        )
                        .into_any_element()
                }
            }
        };

        let sheet = crate::ui::sheet_frame(460.)
            .id("cert-picker-dialog")
            .child(
                div()
                    .px(px(SHEET_X))
                    .pt(px(16.))
                    .pb(px(12.))
                    .border_b_1()
                    .border_color(hairline(t))
                    .flex()
                    .flex_col()
                    .gap(px(8.))
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(15.))
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child(tr!("Keychain certificates")),
                            )
                            .child(note(if busy {
                                tr!("Exporting from the Keychain… (macOS may ask for permission)")
                            } else {
                                tr!("Choose the digital certificate for this VPN.")
                            })),
                    )
                    .when(show_filter, |d| d.child(self.keychain_filter.clone())),
            )
            .child(body)
            .when_some(self.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            .child(
                crate::ui::sheet_footer().child(div().flex_1()).child(
                    crate::ui::btn("cert-picker-cancel", tr!("Cancel"), crate::ui::ButtonKind::Ghost)
                        .when(busy, crate::ui::disabled)
                        .on_click(cx.listener(|d, _, window, cx| {
                            if !d.exporting {
                                d.keychain = None;
                                window.focus(&d.focus);
                                cx.notify();
                            }
                        })),
                ),
            );

        Some(
            div()
                .id("cert-picker-backdrop")
                .absolute()
                .inset_0()
                .flex()
                .items_center()
                .justify_center()
                .bg(black().opacity(0.45))
                .occlude()
                .on_mouse_down(
                    MouseButton::Left,
                    cx.listener(|d, _, window, cx| {
                        if !d.exporting {
                            d.keychain = None;
                            window.focus(&d.focus);
                            cx.notify();
                        }
                    }),
                )
                .child(sheet),
        )
    }

    fn page_general(&mut self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let mut colors = div().flex().items_center().gap(px(8.)).child(
            div()
                .id("gw-color-none")
                .size(px(22.))
                .rounded_full()
                .cursor_pointer()
                .border_1()
                .border_color(if self.color.is_none() {
                    to_hsla(t.foreground)
                } else {
                    hairline_strong(t)
                })
                .flex()
                .items_center()
                .justify_center()
                .child(crate::ui::icon("close", 12., to_hsla(t.muted)))
                .on_click(cx.listener(|d, _, _, cx| {
                    d.color = None;
                    cx.notify();
                })),
        );
        for c in COLORS {
            let on = self.color.as_deref() == Some(c);
            colors = colors.child(
                div()
                    .id(SharedString::from(format!("gw-color-{c}")))
                    .size(px(22.))
                    .rounded_full()
                    .cursor_pointer()
                    .flex()
                    .items_center()
                    .justify_center()
                    .bg(to_hsla(color_by_name(c)))
                    .when(on, |d| {
                        d.border_2().border_color(to_hsla(t.foreground)).child(crate::ui::icon(
                            "check",
                            12.,
                            to_hsla(t.background),
                        ))
                    })
                    .on_click(cx.listener(move |d, _, _, cx| {
                        d.color = Some(c.to_string());
                        cx.notify();
                    })),
            );
        }
        let folder = folder_selector_control(
            "gw-folder-picker",
            self.group.as_deref(),
            &self.groups,
            |d: &mut Self, window, cx| {
                d.folder_picker = Some(FolderPicker::new(d.group.clone()));
                d.keychain = None;
                window.focus(&d.focus);
                cx.notify();
            },
            |d: &mut Self, cx| {
                d.group = None;
                cx.notify();
            },
            cx,
        );
        let (families, kinds) = self.type_picker(cx);
        let is_vpn = self.kind.is_vpn();
        let general = div()
            .child(field(tr!("Name"), self.name.clone()))
            .child(field(tr!("Type"), families))
            .child(field(if is_vpn { tr!("VPN client") } else { tr!("Jump type") }, kinds))
            .when(!is_vpn, |d| match self.kind.hint() {
                Some(hint) => d.child(field_hint(self.kind.field(), self.value.clone(), hint)),
                None => d.child(field(self.kind.field(), self.value.clone())),
            })
            .when(matches!(self.kind, Kind::Socks5 | Kind::Http), |d| {
                d.child(self.password_field(tr!("Proxy password"), cx))
            })
            .when(is_vpn, |d| d.child(self.idle_field(cx)))
            .child(field(tr!("Color"), colors));
        let route = div()
            .child(field(tr!("Location"), folder))
            .child(crate::ui::divider())
            .child(self.route_summary(cx));
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(None, general))
            .child(section(tr!("Route"), route))
    }

    /// The family (VPN or jump) and the types of that family.
    fn type_picker(&self, cx: &mut Context<Self>) -> (Div, Div) {
        let t = theme();
        let is_vpn = self.kind.is_vpn();
        // The type stays until the saved secrets of the one it has are read.
        let loading = self.loading_secrets;
        let family = |id: &'static str, icon: &'static str, title: &'static str, sub: &'static str, on: bool| {
            div()
                .id(id)
                .flex_1()
                .min_w_0()
                .px(px(12.))
                .py(px(8.))
                .flex()
                .items_center()
                .gap(px(8.))
                .rounded(px(8.))
                .border_1()
                .cursor_pointer()
                .when(on, |d| {
                    d.border_color(to_hsla(t.accent).opacity(0.75))
                        .bg(to_hsla(t.accent).opacity(0.12))
                })
                .when(!on, |d| {
                    d.border_color(hairline(t))
                        .bg(surface_elevated(t))
                        .hover(|d| d.bg(surface_elevated_hover(t)))
                })
                .child(crate::ui::icon(
                    icon,
                    16.,
                    to_hsla(if on { t.foreground } else { t.muted }),
                ))
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .flex()
                        .flex_col()
                        .child(
                            div()
                                .text_size(px(13.))
                                .font_weight(FontWeight::MEDIUM)
                                .text_color(to_hsla(if on { t.foreground } else { t.muted }))
                                .child(title),
                        )
                        .child(crate::ui::note_line(sub)),
                )
        };
        let families = div()
            .flex()
            .gap(px(8.))
            .child(
                family("gw-family-vpn", "key", "VPN", tr!("Isolated in the gateway VM"), is_vpn)
                    .on_click(cx.listener(|d, _, window, cx| {
                        let k = d.last_vpn;
                        d.switch_kind(k, window, cx)
                    }))
                    .when(loading, crate::ui::disabled),
            )
            .child(
                family(
                    "gw-family-jump",
                    "link",
                    tr!("Jump"),
                    tr!("Proxy or SSH server"),
                    !is_vpn,
                )
                .on_click(cx.listener(|d, _, window, cx| {
                    let k = d.last_jump;
                    d.switch_kind(k, window, cx)
                }))
                .when(loading, crate::ui::disabled),
            );
        let items: &[Kind] = if is_vpn { &Kind::VPN_KINDS } else { &Kind::PROXY_KINDS };
        let kinds = items
            .iter()
            .copied()
            .fold(div().flex().flex_wrap().gap(px(6.)), |d, k| {
                d.child(
                    crate::ui::chip(
                        SharedString::from(format!("gwk-{}", k.label())),
                        k.label(),
                        self.kind == k,
                    )
                    .when_some(k.tooltip(), |c, tip| c.tooltip(crate::ui::tooltip(tip)))
                    .on_click(cx.listener(move |d, _, window, cx| d.switch_kind(k, window, cx)))
                    .when(loading, crate::ui::disabled),
                )
            });
        (families, kinds)
    }

    /// The whole way out from the chosen location, why it can't hang there if
    /// it can't, and which connections go out through this gateway.
    fn route_summary(&self, cx: &App) -> Div {
        let t = theme();
        let n = self.inherits.len();
        let title = match n {
            0 => tr!("No connections go out through it yet").to_string(),
            1 => tr!("1 connection goes out through it").to_string(),
            n => tr!("{n} connections go out through it", n = n),
        };
        let names = (n > 0).then(|| {
            let shown = self.inherits.iter().take(4).cloned().collect::<Vec<_>>().join(", ");
            if n > 4 {
                tr!("{names} and {n} more", names = shown, n = n - 4)
            } else {
                shown
            }
        });
        let typed = self.name.read(cx).text().trim();
        let name = if typed.is_empty() { self.kind.label() } else { typed };
        let outer = self.route_store.gateway_chain(self.group.as_deref());
        let gone = (self.group.as_deref()).is_some_and(|id| !self.groups.iter().any(|g| g.id == id));
        let problem = if gone {
            Some(
                tr!("The place it was in no longer exists: it won't connect until you choose another location.").into(),
            )
        } else {
            self.kind.nesting_problem(self.saml, outer.as_ref())
        };
        let explanation = if self.kind.is_vpn() {
            tr!(
                "The tunnel runs isolated in the gateway VM. Everything that hangs from it in the sidebar goes out through it; the rest keeps its route."
            )
        } else {
            tr!("Everything that hangs from it in the sidebar goes out through it; the rest keeps its route.")
        };
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(6.))
                    .child(crate::ui::route(
                        t,
                        route_stops(outer.as_ref(), name, self.kind.is_vpn()),
                    ))
                    .when_some(problem, |d, p| {
                        d.child(div().text_size(px(12.)).text_color(tone_text(t.ansi[1], t)).child(p))
                    }),
            )
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.))
                    .child(
                        div()
                            .text_size(px(13.))
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(to_hsla(t.foreground))
                            .child(title),
                    )
                    .when_some(names, |d, s| {
                        d.child(div().text_size(px(12.)).text_color(to_hsla(t.foreground)).child(s))
                    })
                    .child(note(explanation)),
            )
    }

    /// The configuration file: what was imported or is saved, and the
    /// buttons to import a file or paste one (inert while the Keychain is read).
    fn config_import(&self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let wg = self.kind == Kind::Wireguard;
        let imported = self.imported.as_ref().filter(|(k, _)| *k == self.kind);
        let saved = self.saved_config.as_ref().filter(|(k, _)| *k == self.kind);
        let (status, present) = if self.loading_secrets {
            (tr!("Checking Keychain…").to_string(), false)
        } else if wg {
            match &self.notice {
                Some(n) => (n.clone(), true),
                None => (tr!("Import a file or fill in the fields below.").to_string(), false),
            }
        } else if let Some((_, c)) = imported {
            (tr!("Imported: {}", summary(c)), true)
        } else if let Some((_, s)) = saved {
            (tr!("Saved: {s}", s = s), true)
        } else {
            (tr!("No configuration yet").to_string(), false)
        };
        let busy = self.loading_secrets || self.picking;
        let export_busy = self.loading_secrets || self.exporting_conf;
        let buttons = div()
            .flex()
            .flex_wrap()
            .gap(px(8.))
            .child(
                crate::ui::btn("gw-import", tr!("Import file…"), crate::ui::ButtonKind::Secondary)
                    .when(busy, crate::ui::disabled)
                    .on_click(cx.listener(|d, _, window, cx| {
                        if !d.loading_secrets {
                            d.import_config_file(window, cx)
                        }
                    })),
            )
            .child(
                crate::ui::btn("gw-paste", tr!("Paste"), crate::ui::ButtonKind::Ghost)
                    .when(busy, crate::ui::disabled)
                    .on_click(cx.listener(|d, _, window, cx| {
                        if !d.loading_secrets {
                            d.paste_config(window, cx)
                        }
                    })),
            )
            .when(wg && !self.peers.is_empty(), |d| {
                d.child(
                    crate::ui::btn("gw-export-conf", tr!("Export .conf…"), crate::ui::ButtonKind::Ghost)
                        .when(export_busy, crate::ui::disabled)
                        .on_click(cx.listener(|d, _, window, cx| d.export_wireguard(false, window, cx))),
                )
                .child(
                    crate::ui::btn("gw-export-qr", tr!("QR code…"), crate::ui::ButtonKind::Ghost)
                        .when(export_busy, crate::ui::disabled)
                        .on_click(cx.listener(|d, _, window, cx| d.export_wireguard(true, window, cx))),
                )
            })
            // An imported .ovpn can be dropped to keep the saved one (or none).
            .when(!wg && imported.is_some(), |d| {
                d.child(
                    crate::ui::btn("gw-import-discard", tr!("Discard import"), crate::ui::ButtonKind::Ghost).on_click(
                        cx.listener(|d, _, _, cx| {
                            d.imported = None;
                            // With the credentials it brought, if it brought any.
                            if let Some((user, pass, clear)) = d.pre_import.take() {
                                d.value.update(cx, |i, cx| {
                                    i.set_text(user);
                                    cx.notify();
                                });
                                d.password.update(cx, |i, cx| {
                                    i.set_text(pass);
                                    cx.notify();
                                });
                                // A Clear clicked after the import still holds.
                                d.clear_password |= clear;
                            }
                            d.error = None;
                            cx.notify();
                        }),
                    ),
                )
            });
        div()
            .w_full()
            .min_w_0()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(
                div()
                    .flex()
                    .items_start()
                    .gap(px(8.))
                    .child(div().pt(px(1.)).child(crate::ui::icon(
                        "file",
                        16.,
                        to_hsla(if present { t.foreground } else { t.muted }),
                    )))
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .gap(px(2.))
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_color(to_hsla(if present { t.foreground } else { t.muted }))
                                    .child(status),
                            )
                            .child(note(if wg { tr!(".conf file") } else { tr!(".ovpn file") })),
                    ),
            )
            .child(buttons)
    }

    // -- WireGuard

    fn page_wg_interface(&mut self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let public = cefiro_terminal_vmm::vpn::wg_public_key(self.inputs["wg_private"].read(cx).text());
        let key_row = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(div().flex_1().min_w_0().child(self.input("wg_private")))
            .child(
                crate::ui::field_btn("wg-genkey", tr!("Generate"), crate::ui::ButtonKind::Secondary)
                    .tooltip(crate::ui::tooltip(tr!("Creates a new key pair, like wg genkey")))
                    .on_click(
                        cx.listener(|d, _, window, cx| match cefiro_terminal_vmm::vpn::wg_generate_key() {
                            Ok(k) => {
                                d.copied_pub = false;
                                d.set_input("wg_private", &k, cx);
                                cx.notify();
                            }
                            Err(e) => d.fail_vm(&e, window, cx),
                        }),
                    ),
            );
        let copied = self.copied_pub;
        let public_row = div()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(
                div()
                    .flex_1()
                    .one_line(public.clone().unwrap_or_else(|| "—".into()))
                    .font_family(crate::theme::mono_font())
                    .text_size(px(12.))
                    .text_color(to_hsla(if public.is_some() { t.foreground } else { t.muted })),
            )
            .when_some(public, |d, k| {
                d.child(
                    crate::ui::btn(
                        "wg-copy-pub",
                        if copied { tr!("Copied") } else { tr!("Copy") },
                        crate::ui::ButtonKind::Ghost,
                    )
                    .when(copied, |d| d.text_color(accent_text(t)))
                    .tooltip(crate::ui::tooltip(tr!(
                        "Copies the public key to register it on the server"
                    )))
                    .on_click(cx.listener(move |d, _, _, cx| {
                        cx.write_to_clipboard(ClipboardItem::new_string(k.clone()));
                        d.copied_pub = true;
                        cx.notify();
                        cx.spawn(async move |this, cx| {
                            cx.background_executor()
                                .timer(std::time::Duration::from_millis(1500))
                                .await;
                            let _ = this.update(cx, |d, cx| {
                                d.copied_pub = false;
                                cx.notify();
                            });
                        })
                        .detach();
                    })),
                )
            });
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(tr!("Configuration"), div().child(self.config_import(cx))))
            .child(section(
                tr!("Interface"),
                div()
                    .child(field(tr!("Private key"), key_row))
                    .child(field(tr!("Public key"), public_row))
                    .child(field_hint(
                        tr!("Addresses"),
                        self.input("wg_address"),
                        tr!("Comma-separated, with prefix."),
                    ))
                    .child(field_hint(
                        tr!("DNS servers"),
                        self.input("wg_dns"),
                        tr!("IP addresses and, optionally, search domains."),
                    ))
                    .child(
                        div()
                            .flex()
                            .gap(px(12.))
                            .child(div().flex_1().child(field("MTU", self.input("wg_mtu"))))
                            .child(div().flex_1().child(field(tr!("Listen port"), self.input("wg_port")))),
                    ),
            ))
    }

    fn page_wg_peers(&mut self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let mut col = div().flex().flex_col().gap(px(20.));
        if self.peers.is_empty() {
            col = col.child(note(tr!("No peers yet. Import a configuration or add one.")));
        }
        for (i, p) in self.peers.iter().enumerate() {
            let card = crate::ui::card()
                .p(px(16.))
                .gap(px(16.))
                .child(
                    div()
                        .flex()
                        .items_center()
                        .child(
                            div()
                                .flex_1()
                                .text_size(px(13.))
                                .font_weight(FontWeight::SEMIBOLD)
                                .text_color(to_hsla(t.foreground))
                                .child(tr!("Peer {}", i + 1)),
                        )
                        .child(
                            crate::ui::btn(("wg-peer-del", i), tr!("Remove"), crate::ui::ButtonKind::Ghost).on_click(
                                cx.listener(move |d, _, window, cx| {
                                    if i < d.peers.len() {
                                        d.peers.remove(i);
                                    }
                                    window.focus(&d.focus);
                                    cx.notify();
                                }),
                            ),
                        ),
                )
                .child(field(tr!("Public key"), p.public_key.clone()))
                .child(field_hint(
                    tr!("Allowed IPs"),
                    p.allowed_ips.clone(),
                    tr!("Networks routed to this peer. 0.0.0.0/0, ::/0 for everything."),
                ))
                .child(field("Endpoint", p.endpoint.clone()))
                .child(
                    div()
                        .flex()
                        .gap(px(12.))
                        .child(
                            div()
                                .flex_1()
                                .child(field(tr!("Preshared key"), p.preshared_key.clone())),
                        )
                        .child(
                            div()
                                .w(px(150.))
                                .child(field(tr!("Keepalive (s)"), p.keepalive.clone())),
                        ),
                );
            col = col.child(card);
        }
        col.child(div().child(
            crate::ui::btn_icon("wg-peer-add", "plus", tr!("Add peer"), crate::ui::ButtonKind::Secondary).on_click(
                cx.listener(|d, _, window, cx| {
                    let peer = PeerInputs::new(&WgPeer::default(), cx);
                    d.subscribe_peer(&peer, window, cx);
                    peer.public_key.read(cx).focus(window);
                    d.peers.push(peer);
                    cx.notify();
                }),
            ),
        ))
    }

    // -- Every VPN

    fn page_routing(&mut self, cx: &mut Context<Self>) -> Div {
        let direct = self.toggle(
            "split-direct",
            self.split_direct,
            tr!("Other destinations go direct"),
            tr!("They leave outside the tunnel (through this Mac's network, or the VPN this one is inside) instead of being refused."),
            |d| d.split_direct = !d.split_direct,
            cx,
        );
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(
                tr!("Split tunnel"),
                div()
                    .child(field_hint(
                        tr!("Networks through the tunnel"),
                        self.input("split_routes"),
                        tr!("Comma-separated, with prefix. What belongs to the tunnel is blocked while it is down."),
                    ))
                    .child(direct),
            ))
            .child(section(
                "DNS",
                div()
                    .child(field_hint(
                        tr!("DNS rules"),
                        self.input("dns_rules"),
                        tr!("Each domain with its own servers, separated by semicolons. Without servers, the tunnel's DNS resolves it."),
                    ))
                    .child(field_hint(
                        tr!("Search domains"),
                        self.input("dns_search"),
                        tr!("Tried after a short name, besides the ones the VPN gives."),
                    )),
            ))
            .child(note(tr!(
                "They only apply to the connections that go out through this gateway: the Mac's routes and DNS don't change."
            )))
    }

    // -- OpenVPN

    fn page_ovpn_profile(&mut self, cx: &mut Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(None, div().child(self.config_import(cx))))
            .child(section(
                tr!("Credentials"),
                div()
                    .child(field(tr!("User"), self.value.clone()))
                    .child(self.password_field(tr!("Password"), cx))
                    .when(!(self.ovpn.cert && self.cert_from_keychain), |d| {
                        d.child(field_hint(
                            tr!("Private key password"),
                            self.input("key_password"),
                            tr!("Only if the profile's or the .p12's private key is encrypted."),
                        ))
                    }),
            ))
            .child(section(tr!("Certificate"), {
                let mut cert = div().child(self.toggle(
                    "ovpn-cert",
                    self.ovpn.cert,
                    tr!("Use another client certificate"),
                    tr!("Replaces the .ovpn's certificate and key: your digital certificate from the Keychain or a .p12."),
                    |d| {
                        d.ovpn.cert = !d.ovpn.cert;
                        if !d.ovpn.cert {
                            d.keychain = None;
                        }
                    },
                    cx,
                ));
                if self.ovpn.cert {
                    cert = cert.child(self.client_cert(
                        !self.secrets.cert.is_empty(),
                        tr!("Import file (.p12 or .pfx)…"),
                        FileTarget::ClientCert,
                        cx,
                    ));
                }
                cert
            }))
    }

    fn page_ovpn_connection(&mut self, cx: &mut Context<Self>) -> Div {
        let proto = self.choices(
            "ovpn-proto",
            &[("", tr!("From profile")), ("udp", "UDP"), ("tcp", "TCP")],
            &self.ovpn.proto.clone(),
            |d, v| d.ovpn.proto = v.into(),
            cx,
        );
        let ipv6 = self.toggle(
            "ovpn-no-ipv6",
            self.ovpn.no_ipv6,
            tr!("Ignore the server's IPv6"),
            tr!("Doesn't use the IPv6 addresses or routes the server sends."),
            |d| d.ovpn.no_ipv6 = !d.ovpn.no_ipv6,
            cx,
        );
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(
                tr!("Server"),
                div()
                    .child(field_hint(
                        tr!("Server"),
                        self.input("ovpn_server"),
                        tr!("Replaces the profile's servers (remote)."),
                    ))
                    .child(field(tr!("Protocol"), proto))
                    .child(field(tr!("Timeout per server (s)"), self.input("ovpn_timeout"))),
            ))
            .child(section(
                tr!("Tunnel"),
                div()
                    .child(field(tr!("Tunnel MTU"), self.input("ovpn_mtu")))
                    .child(ipv6),
            ))
    }

    fn page_ovpn_security(&mut self, cx: &mut Context<Self>) -> Div {
        let tls = self.choices(
            "ovpn-tls",
            &[
                ("", tr!("From profile")),
                ("1.0", "1.0"),
                ("1.1", "1.1"),
                ("1.2", "1.2"),
                ("1.3", "1.3"),
            ],
            &self.ovpn.tls_min.clone(),
            |d, v| d.ovpn.tls_min = v.into(),
            cx,
        );
        let legacy = self.toggle(
            "ovpn-legacy",
            self.ovpn.legacy,
            tr!("Allow legacy ciphers"),
            tr!("BF-CBC, CBC channels and weak certificates, for old servers (OpenVPN Connect's “insecure” level)."),
            |d| d.ovpn.legacy = !d.ovpn.legacy,
            cx,
        );
        let compression = self.toggle(
            "ovpn-comp",
            self.ovpn.compression,
            tr!("Allow compression"),
            tr!("Only if the server requires it: compression with encryption can leak data (VORACLE)."),
            |d| d.ovpn.compression = !d.ovpn.compression,
            cx,
        );
        section(
            "TLS",
            div()
                .child(field(tr!("Minimum TLS version"), tls))
                .child(legacy)
                .child(compression),
        )
    }

    // -- openconnect

    fn page_oc_server(&mut self, cx: &mut Context<Self>) -> Div {
        let protocols = cefiro_terminal_vmm::vpn::OPENCONNECT_PROTOCOLS.iter().fold(
            div().flex().flex_wrap().gap(px(6.)),
            |d, (p, label)| {
                let p: &'static str = p;
                d.child(
                    crate::ui::chip(SharedString::from(format!("gwp-{p}")), *label, self.protocol == p).on_click(
                        cx.listener(move |d, _, _, cx| {
                            d.protocol = p;
                            cx.notify();
                        }),
                    ),
                )
            },
        );
        section(
            None,
            div()
                .child(field(tr!("Protocol"), protocols))
                .child(field(tr!("Server"), self.value.clone()))
                .child(field(tr!("Group (optional)"), self.extra.clone()))
                .child(field_hint(
                    tr!("User group (optional)"),
                    self.input("usergroup"),
                    tr!("GlobalProtect: portal or gateway, to connect straight to one. AnyConnect: the group path."),
                )),
        )
    }

    fn page_oc_auth(&mut self, cx: &mut Context<Self>) -> Div {
        let saml_capable = self.protocol == "anyconnect";
        let saml = saml_capable && self.saml;
        let mut login = div();
        if saml_capable {
            login = login.child(field(
                tr!("Method"),
                self.choices(
                    "oc-auth",
                    &[("password", tr!("User and password")), ("saml", tr!("SAML (browser)"))],
                    if self.saml { "saml" } else { "password" },
                    |d, v| d.saml = v == "saml",
                    cx,
                ),
            ));
        }
        login = login.child(field(tr!("User"), self.user.clone()));
        if saml {
            login = login.child(note(
                tr!("Connecting opens the sign-in in your browser (passkey, YubiKey…). The ASA must have the external browser enabled for SAML (saml external-browser)."),
            ));
        } else {
            login = login.child(self.password_field(tr!("Password"), cx));
        }
        let token_mode = self.choices(
            "oc-token",
            &[("", tr!("Ask when connecting")), ("totp", "TOTP"), ("hotp", "HOTP")],
            &self.oc.token.clone(),
            |d, v| d.oc.token = v.into(),
            cx,
        );
        let mut otp = div().child(field_hint(
            tr!("One-time codes"),
            token_mode,
            tr!("With the token seed, Cefiro Terminal generates the codes like your phone's authenticator. Without it, codes and push approvals are asked in the tab when connecting."),
        ));
        if !self.oc.token.is_empty() {
            otp = otp.child(field(tr!("Token seed"), self.input("token")));
        }
        let cert_switch = self.toggle(
            "oc-cert",
            self.oc.cert,
            tr!("Use client certificate"),
            tr!("For servers that authenticate the machine or the user with a certificate."),
            |d| {
                d.oc.cert = !d.oc.cert;
                if !d.oc.cert {
                    d.keychain = None;
                }
            },
            cx,
        );
        let mut cert = div().child(cert_switch);
        if self.oc.cert {
            let has_cert = !self.secrets.cert.is_empty();
            cert = cert.child(self.client_cert(
                has_cert,
                tr!("Import file (.p12, .pfx or .pem)…"),
                FileTarget::ClientCert,
                cx,
            ));
            if !(self.cert_from_keychain && has_cert) {
                cert = cert.child(field_hint(
                    tr!("Certificate password"),
                    self.input("cert_password"),
                    tr!("Only if the file is encrypted."),
                ));
            }
        }
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(tr!("Sign-in"), login))
            .child(section(tr!("OTP token"), otp))
            .child(section(tr!("Certificate"), cert))
    }

    fn page_oc_security(&mut self, cx: &mut Context<Self>) -> Div {
        let insecure = self.toggle(
            "oc-insecure",
            self.oc.insecure_crypto,
            tr!("Allow legacy ciphers"),
            tr!("3DES, RC4 and old TLS, for old concentrators."),
            |d| d.oc.insecure_crypto = !d.oc.insecure_crypto,
            cx,
        );
        section(
            tr!("Server certificate"),
            div()
                .child(field_hint(
                    tr!("Trusted certificate"),
                    self.input("servercert"),
                    tr!(
                        "The fingerprint openconnect shows when the certificate is not from a known CA (pin-sha256:…)."
                    ),
                ))
                .child(insecure),
        )
    }

    fn page_oc_advanced(&mut self, cx: &mut Context<Self>) -> Div {
        let mut os_choices: Vec<(&'static str, &'static str)> = vec![("", tr!("Linux (default)"))];
        os_choices.extend(
            cefiro_terminal_vmm::vpn::OPENCONNECT_OS
                .iter()
                .filter(|(o, _)| *o != "linux-64")
                .copied(),
        );
        let os = self.choices("oc-os", &os_choices, &self.oc.os.clone(), |d, v| d.oc.os = v.into(), cx);
        let dtls = self.toggle(
            "oc-no-dtls",
            self.oc.no_dtls,
            tr!("TLS only (no DTLS/UDP)"),
            tr!("For networks that block or drop UDP: slower but more reliable."),
            |d| d.oc.no_dtls = !d.oc.no_dtls,
            cx,
        );
        let ipv6 = self.toggle(
            "oc-no-ipv6",
            self.oc.no_ipv6,
            tr!("No IPv6 in the tunnel"),
            tr!("Doesn't ask the server for IPv6 addresses."),
            |d| d.oc.no_ipv6 = !d.oc.no_ipv6,
            cx,
        );
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(
                tr!("Client identity"),
                div()
                    .child(field_hint(
                        tr!("Operating system"),
                        os,
                        tr!("The one reported to the server, for HIP/posture policies that only accept some systems."),
                    ))
                    .child(field(tr!("Client version"), self.input("version_string")))
                    .child(field_hint(
                        "User-Agent",
                        self.input("useragent"),
                        tr!("For servers that only accept the official client (e.g. “AnyConnect Darwin_i386 5.1.04052”)."),
                    ))
                    .child(field(tr!("Computer name"), self.input("local_hostname"))),
            ))
            .child(section(
                tr!("Tunnel"),
                div().child(dtls).child(field("MTU", self.input("oc_mtu"))).child(ipv6),
            ))
    }

    // -- FortiGate

    fn page_forti_server(&mut self, _cx: &mut Context<Self>) -> Div {
        section(
            None,
            div()
                .child(field_hint(
                    tr!("Server"),
                    self.value.clone(),
                    tr!("With the port if it isn't 443, as in FortiClient."),
                ))
                .child(field_hint(
                    tr!("Realm (optional)"),
                    self.input("realm"),
                    tr!("The last part of the FortiClient URL (vpn.example.com:10443/realm)."),
                )),
        )
    }

    fn page_forti_auth(&mut self, cx: &mut Context<Self>) -> Div {
        let mut login = div().child(field(
            tr!("Method"),
            self.choices(
                "forti-auth",
                &[("password", tr!("User and password")), ("saml", tr!("SAML (browser)"))],
                if self.saml { "saml" } else { "password" },
                |d, v| d.saml = v == "saml",
                cx,
            ),
        ));
        if self.saml {
            login = login.child(note(
                tr!("Connecting opens the sign-in in your browser (passkey, YubiKey…). The FortiGate must redirect to 127.0.0.1:8020, as for FortiClient."),
            ));
        } else {
            let push = self.toggle(
                "forti-no-push",
                self.forti.no_ftm_push,
                tr!("Type the FortiToken code"),
                tr!("Instead of waiting for the push approval on your phone. Codes are asked in the tab when connecting."),
                |d| d.forti.no_ftm_push = !d.forti.no_ftm_push,
                cx,
            );
            login = login
                .child(field(tr!("User"), self.user.clone()))
                .child(self.password_field(tr!("Password"), cx))
                .child(push);
        }
        let cert_switch = self.toggle(
            "forti-cert",
            self.forti.cert,
            tr!("Use client certificate"),
            tr!("If the FortiGate asks for a certificate besides (or instead of) the password."),
            |d| {
                d.forti.cert = !d.forti.cert;
                if !d.forti.cert {
                    d.keychain = None;
                }
            },
            cx,
        );
        let mut cert = div().child(cert_switch);
        if self.forti.cert {
            let has_cert = !self.secrets.cert.is_empty();
            let has_key = !self.secrets.key.is_empty();
            let key_status = if has_key {
                tr!("Private key saved")
            } else if has_cert {
                tr!("Private key not imported yet")
            } else {
                tr!("No private key")
            };
            let busy = self.exporting;
            cert = cert
                .child(self.client_cert(has_cert, tr!("Certificate (.pem or .crt)…"), FileTarget::ClientCert, cx))
                .child(
                    div()
                        .flex()
                        .flex_wrap()
                        .items_center()
                        .gap(px(8.))
                        .child(
                            crate::ui::btn(
                                "forti-key-import",
                                tr!("Private key (.key or .pem)…"),
                                crate::ui::ButtonKind::Ghost,
                            )
                            .when(busy, crate::ui::disabled)
                            .on_click(cx.listener(|d, _, _, cx| d.import_file_into(FileTarget::ClientKey, cx))),
                        )
                        .child(note(key_status).when(has_cert && !has_key, |d| {
                            d.text_color(tone_text(theme().ansi[1], theme()))
                        })),
                );
        }
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(tr!("Sign-in"), login))
            .child(section(tr!("Certificate"), cert))
    }

    fn page_forti_security(&mut self, cx: &mut Context<Self>) -> Div {
        let tls = self.choices(
            "forti-tls",
            &[
                ("", tr!("Default")),
                ("1.0", "1.0"),
                ("1.1", "1.1"),
                ("1.2", "1.2"),
                ("1.3", "1.3"),
            ],
            &self.forti.min_tls.clone(),
            |d, v| d.forti.min_tls = v.into(),
            cx,
        );
        let seclevel = self.toggle(
            "forti-seclevel",
            self.forti.seclevel1,
            tr!("OpenSSL security level 1"),
            tr!("For FortiGates with old keys or signatures (SHA-1, 1024-bit RSA)."),
            |d| d.forti.seclevel1 = !d.forti.seclevel1,
            cx,
        );
        let insecure = self.toggle(
            "forti-insecure",
            self.forti.insecure_ssl,
            tr!("Allow insecure protocols"),
            tr!("SSLv3/old TLS and weak ciphers, for FortiOS before 5.6."),
            |d| d.forti.insecure_ssl = !d.forti.insecure_ssl,
            cx,
        );
        section(
            tr!("Certificate and TLS"),
            div()
                .child(field_hint(
                    tr!("Trusted certificate (optional)"),
                    self.extra.clone(),
                    tr!("SHA-256 fingerprints openfortivpn shows when the certificate is not from a CA, comma-separated."),
                ))
                .child(field(tr!("Minimum TLS version"), tls))
                .child(seclevel)
                .child(insecure),
        )
    }

    // -- IPsec

    fn page_ipsec_server(&mut self, cx: &mut Context<Self>) -> Div {
        let version = [("2", "IKEv2"), ("1", "IKEv1 · Cisco IPSec (XAuth)")].iter().fold(
            div().flex().flex_wrap().gap(px(6.)),
            |d, &(value, label)| {
                let current = if self.ipsec.ikev1 { "1" } else { "2" };
                d.child(
                    crate::ui::chip(
                        SharedString::from(format!("ipsec-ver-{value}")),
                        label,
                        current == value,
                    )
                    .on_click(cx.listener(move |d, _, _, cx| {
                        d.ipsec.ikev1 = value == "1";
                        d.keychain = None;
                        d.error = None;
                        d.sync_user_placeholder(cx);
                        cx.notify();
                    })),
                )
            },
        );
        section(
            None,
            div()
                .child(field_hint(
                    tr!("Type"),
                    version,
                    if self.ipsec.ikev1 {
                        tr!("What macOS calls “Cisco IPSec”: group key plus user and password (ASA, Meraki, many firewalls).")
                    } else {
                        tr!("IKEv2, like macOS's “IKEv2” VPN and the strongSwan app.")
                    },
                ))
                .child(field(tr!("Server"), self.value.clone()))
                .child(field_hint(
                    tr!("Server identity (optional)"),
                    self.extra.clone(),
                    tr!("Remote ID. Empty: the server name (any, with a pre-shared key)."),
                )),
        )
    }

    fn page_ipsec_auth(&mut self, cx: &mut Context<Self>) -> Div {
        let files = &self.ipsec_files;
        let ca_status = if files.ca.is_empty() {
            tr!("System CAs")
        } else {
            tr!("Own CA")
        }
        .to_string();
        let ca = self
            .file_row("gw-ca", tr!("Import CA…"), FileTarget::IpsecCa, ca_status, cx)
            .when(!files.ca.is_empty(), |d| {
                d.child(
                    crate::ui::btn("gw-ca-clear", tr!("Use system CAs"), crate::ui::ButtonKind::Ghost).on_click(
                        cx.listener(|d, _, _, cx| {
                            d.ipsec_files.ca.clear();
                            cx.notify();
                        }),
                    ),
                )
            });
        if self.ipsec.ikev1 {
            return div().flex().flex_col().gap(px(20.)).child(section(
                tr!("Group and user"),
                div()
                    .child(field_hint(
                        tr!("Group name"),
                        self.input("local_id"),
                        tr!("The “Group Name” of the Cisco IPSec configuration."),
                    ))
                    .child(field(tr!("Group pre-shared key"), self.input("psk")))
                    .child(field(tr!("User"), self.user.clone()))
                    .child(self.password_field(tr!("Password"), cx)),
            ));
        }
        let mode = if self.ipsec.psk {
            "psk"
        } else if self.cert && self.ipsec.cert_eap {
            "certeap"
        } else if self.cert {
            "cert"
        } else {
            "eap"
        };
        let method = [
            ("eap", tr!("User and password (EAP)")),
            ("cert", tr!("Certificate")),
            ("certeap", tr!("Certificate + user")),
            ("psk", tr!("Pre-shared key")),
        ]
        .iter()
        .fold(div().flex().flex_wrap().gap(px(6.)), |d, &(value, label)| {
            d.child(
                crate::ui::chip(SharedString::from(format!("ipsec-auth-{value}")), label, mode == value).on_click(
                    cx.listener(move |d, _, _, cx| {
                        d.cert = value == "cert" || value == "certeap";
                        d.ipsec.cert_eap = value == "certeap";
                        d.ipsec.psk = value == "psk";
                        d.keychain = None;
                        d.error = None;
                        d.sync_user_placeholder(cx);
                        cx.notify();
                    }),
                ),
            )
        });
        let mut creds = div().child(field(tr!("Method"), method));
        match mode {
            "psk" => {
                creds = creds
                    .child(field(tr!("Pre-shared key"), self.input("psk")))
                    .child(field_hint(
                        tr!("Local identity (optional)"),
                        self.input("local_id"),
                        tr!("Local ID. Empty: the VM's address."),
                    ));
            }
            "cert" | "certeap" => {
                let has_p12 = !files.p12.is_empty();
                creds = creds.child(field(
                    tr!("Certificate"),
                    self.client_cert(has_p12, tr!("Import file (.p12)…"), FileTarget::IpsecP12, cx),
                ));
                if !(self.cert_from_keychain && has_p12) {
                    creds = creds.child(field_hint(
                        tr!("Certificate password (optional)"),
                        self.input("cert_password"),
                        tr!("Only if the .p12 file is encrypted."),
                    ));
                }
                if mode == "certeap" {
                    creds = creds
                        .child(field_hint(
                            tr!("Certificate identity (optional)"),
                            self.input("local_id"),
                            tr!("Empty: the certificate's."),
                        ))
                        .child(field(tr!("User"), self.user.clone()))
                        .child(self.password_field(tr!("Password"), cx));
                } else {
                    creds = creds.child(field(tr!("Certificate identity"), self.user.clone()));
                }
            }
            _ => {
                creds = creds
                    .child(field(tr!("User"), self.user.clone()))
                    .child(self.password_field(tr!("Password"), cx))
                    .child(field_hint(
                        tr!("Local identity (optional)"),
                        self.input("local_id"),
                        tr!("Local ID, if the server expects one other than the user."),
                    ));
            }
        }
        let mut col = div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(tr!("Credentials"), creds));
        if mode != "psk" {
            col = col.child(section(
                tr!("Server certificate"),
                div().child(field_hint(
                    tr!("Certificate authority"),
                    ca,
                    tr!("Empty: the system CAs, like a browser."),
                )),
            ));
        }
        col
    }

    fn page_ipsec_advanced(&mut self, cx: &mut Context<Self>) -> Div {
        let mut tunnel = div()
            .child(field_hint(
                tr!("Networks through the tunnel"),
                self.input("routes"),
                tr!("Only these networks; the rest doesn't go out. Empty: everything."),
            ))
            .child(field(tr!("DPD interval (s)"), self.input("dpd")));
        if !self.ipsec.ikev1 {
            tunnel = tunnel.child(self.toggle(
                "ipsec-no-mobike",
                self.ipsec.no_mobike,
                tr!("Disable MOBIKE"),
                tr!("For servers that fail when the client's address changes."),
                |d| d.ipsec.no_mobike = !d.ipsec.no_mobike,
                cx,
            ));
        }
        div()
            .flex()
            .flex_col()
            .gap(px(20.))
            .child(section(
                tr!("Encryption"),
                div()
                    .child(field_hint(
                        tr!("IKE proposals"),
                        self.input("ike"),
                        tr!("Cipher-integrity-DH group, comma-separated. Empty: strongSwan's."),
                    ))
                    .child(field_hint(
                        tr!("ESP proposals"),
                        self.input("esp"),
                        tr!("The data tunnel's (aes256gcm16, aes256-sha256…)."),
                    )),
            ))
            .child(section(tr!("Tunnel"), tunnel))
    }

    // -- Logs

    /// The tunnel's state and what its VPN client logged in the VM. The log
    /// scrolls by itself (the page doesn't), so there's no scroll in a scroll.
    fn page_logs(&mut self, cx: &mut Context<Self>) -> Div {
        let t = theme();
        let state = crate::vmd::state(&self.id);
        let (dot, label) = state_badge(&state);
        let name = self
            .original_gateway
            .as_ref()
            .map_or_else(|| self.id.clone(), |g| g.name.clone());
        let reason = match &state {
            TunnelState::Down(r) if !r.is_empty() => Some(r.clone()),
            _ => None,
        };
        let status = div()
            .flex_none()
            .w_full()
            .min_w_0()
            .flex()
            .items_center()
            .gap(px(8.))
            .child(crate::ui::status_dot(dot, 8.))
            .child(
                div()
                    .flex_none()
                    .text_size(px(13.))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(to_hsla(t.foreground))
                    .child(format!("{name} · {label}")),
            )
            .when_some(reason, |d, r| {
                d.child(
                    div()
                        .flex_1()
                        .one_line(r)
                        .text_size(px(12.))
                        .text_color(chrome_text(t.ansi[1], t)),
                )
            });
        let lines = match &self.log {
            None => div().text_color(to_hsla(t.muted)).child(tr!("Loading…")),
            Some(None) => div()
                .text_color(to_hsla(t.muted))
                .child(tr!("This VPN isn't running in the VM, so it has no log now.")),
            Some(Some(lines)) if lines.is_empty() => {
                div().text_color(to_hsla(t.muted)).child(tr!("Nothing logged yet"))
            }
            Some(Some(lines)) => lines.iter().fold(div().flex().flex_col(), |d, l| {
                d.child(div().whitespace_nowrap().child(SharedString::from(l.clone())))
            }),
        };
        let text = match &self.log {
            Some(Some(lines)) if !lines.is_empty() => Some(lines.join("\n")),
            _ => None,
        };
        let copied = self.log_copied;
        // The full logs replace this sheet, so only once nothing is left unsaved.
        let clean = !self.saving && self.fingerprint(cx) == self.initial_fp;
        let actions = div()
            .flex_none()
            .flex()
            .items_center()
            .gap(px(8.))
            .when_some(text, |d, text| {
                d.child(
                    crate::ui::btn(
                        "gw-log-copy",
                        if copied { tr!("Copied") } else { tr!("Copy") },
                        crate::ui::ButtonKind::Ghost,
                    )
                    .when(copied, |b| b.text_color(accent_text(t)))
                    .on_click(cx.listener(move |d, _, _, cx| d.copy_log(text.clone(), cx))),
                )
            })
            .child(div().flex_1())
            .child(
                match clean {
                    true => crate::ui::btn("gw-log-all", tr!("All VM logs"), crate::ui::ButtonKind::Secondary),
                    false => crate::ui::with_tip(
                        crate::ui::btn("gw-log-all", tr!("All VM logs"), crate::ui::ButtonKind::Secondary),
                        true,
                        tr!("Save or discard your changes first"),
                    ),
                }
                .on_click(cx.listener(move |d, _, window, cx| {
                    if d.saving || d.fingerprint(cx) != d.initial_fp {
                        return;
                    }
                    let gateway = (d.id.clone(), name.clone());
                    window.defer(cx, move |window, cx| {
                        crate::logs_dialog::open(Some(gateway), window, cx)
                    });
                })),
            );
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(12.))
            .child(status)
            .child(
                div()
                    .id("gw-log")
                    .track_scroll(&self.log_scroll)
                    .overflow_scroll()
                    .flex_1()
                    // Small enough for the status and the buttons to fit a short window.
                    .min_h(px(48.))
                    .p(px(12.))
                    .rounded(px(8.))
                    .border_1()
                    .border_color(hairline(t))
                    .bg(to_hsla(t.background))
                    .font_family(crate::theme::mono_font())
                    .text_size(px(12.))
                    .line_height(px(17.))
                    .child(lines),
            )
            .child(actions)
    }

    /// How many non-default options (or peers) are configured on `page`, for its tab label.
    fn page_count(&self, page: Page, cx: &App) -> usize {
        let non_empty = |k: &str| usize::from(!self.text(k, cx).is_empty());
        match (self.kind, page) {
            (Kind::Wireguard, Page::Peers) => self.peers.len(),
            (_, Page::Routing) => {
                non_empty("split_routes")
                    + non_empty("dns_rules")
                    + non_empty("dns_search")
                    + usize::from(self.split_direct)
            }
            (Kind::Openvpn, Page::Advanced) => {
                non_empty("ovpn_server")
                    + usize::from(!self.ovpn.proto.is_empty())
                    + non_empty("ovpn_timeout")
                    + non_empty("ovpn_mtu")
                    + usize::from(self.ovpn.no_ipv6)
            }
            (Kind::Openvpn, Page::Security) => {
                usize::from(!self.ovpn.tls_min.is_empty())
                    + usize::from(self.ovpn.legacy)
                    + usize::from(self.ovpn.compression)
            }
            (Kind::Openconnect, Page::Security) => non_empty("servercert") + usize::from(self.oc.insecure_crypto),
            (Kind::Openconnect, Page::Advanced) => {
                usize::from(!self.oc.os.is_empty())
                    + non_empty("version_string")
                    + non_empty("useragent")
                    + non_empty("local_hostname")
                    + non_empty("oc_mtu")
                    + usize::from(self.oc.no_dtls)
                    + usize::from(self.oc.no_ipv6)
            }
            (Kind::Fortivpn, Page::Security) => {
                usize::from(!self.extra.read(cx).text().trim().is_empty())
                    + usize::from(!self.forti.min_tls.is_empty())
                    + usize::from(self.forti.seclevel1)
                    + usize::from(self.forti.insecure_ssl)
            }
            (Kind::Ipsec, Page::Advanced) => {
                non_empty("ike")
                    + non_empty("esp")
                    + non_empty("routes")
                    + non_empty("dpd")
                    + usize::from(!self.ipsec.ikev1 && self.ipsec.no_mobike)
            }
            _ => 0,
        }
    }

    fn render_page(&mut self, page: Page, cx: &mut Context<Self>) -> Div {
        match (self.kind, page) {
            (_, Page::General) => self.page_general(cx),
            (_, Page::Logs) => self.page_logs(cx),
            (_, Page::Routing) => self.page_routing(cx),
            (Kind::Wireguard, Page::Server) => self.page_wg_interface(cx),
            (Kind::Wireguard, Page::Peers) => self.page_wg_peers(cx),
            (Kind::Openvpn, Page::Server) => self.page_ovpn_profile(cx),
            (Kind::Openvpn, Page::Advanced) => self.page_ovpn_connection(cx),
            (Kind::Openvpn, Page::Security) => self.page_ovpn_security(cx),
            (Kind::Openconnect, Page::Server) => self.page_oc_server(cx),
            (Kind::Openconnect, Page::Auth) => self.page_oc_auth(cx),
            (Kind::Openconnect, Page::Security) => self.page_oc_security(cx),
            (Kind::Openconnect, Page::Advanced) => self.page_oc_advanced(cx),
            (Kind::Fortivpn, Page::Server) => self.page_forti_server(cx),
            (Kind::Fortivpn, Page::Auth) => self.page_forti_auth(cx),
            (Kind::Fortivpn, Page::Security) => self.page_forti_security(cx),
            (Kind::Ipsec, Page::Server) => self.page_ipsec_server(cx),
            (Kind::Ipsec, Page::Auth) => self.page_ipsec_auth(cx),
            (Kind::Ipsec, Page::Advanced) => self.page_ipsec_advanced(cx),
            _ => div(),
        }
    }
}

impl Render for GatewayDialog {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let t = theme();
        // Keep the draft inaccessible until the Keychain baseline is complete.
        if self.loading_secrets {
            return div().size_full().flex().items_center().justify_center().child(
                crate::ui::sheet_frame(440.)
                    .track_focus(&self.focus)
                    .on_key_down(cx.listener(|d, ev: &KeyDownEvent, window, cx| {
                        if ev.keystroke.key == "escape" {
                            d.request_close(window, cx);
                        }
                    }))
                    .child(crate::ui::sheet_title_bar(
                        "shield",
                        tr!("Loading…"),
                        crate::ui::sheet_close_btn("gw-loading-close")
                            .on_click(cx.listener(|d, _, window, cx| d.request_close(window, cx))),
                    )),
            );
        }
        let pages = self.nav_pages();
        let page = if pages.contains(&self.page) {
            self.page
        } else {
            Page::General
        };
        let kind = self.kind;
        let nav = pages.iter().copied().fold(crate::ui::nav_rail("gw-nav"), |d, p| {
            let count = self.page_count(p, cx);
            d.child(
                crate::ui::nav_item(
                    ("gw-page", p as usize),
                    kind.page_icon(p),
                    kind.page_label(p),
                    p == page,
                    (count > 0).then_some(count),
                )
                .on_click(cx.listener(move |d, _, window, cx| {
                    d.page = p;
                    // The error belongs to the page it pointed at.
                    d.error = None;
                    d.keychain = None;
                    if p == Page::Logs {
                        d.refresh_log(cx);
                    }
                    window.focus(&d.focus);
                    cx.notify();
                })),
            )
        });

        let title = match &self.original_gateway {
            Some(g) if !g.name.trim().is_empty() => format!("{} · {}", tr!("Edit gateway"), g.name),
            Some(_) => tr!("Edit gateway").to_string(),
            None => tr!("New gateway").to_string(),
        };
        // The client stays in sight on every page, and a saved VPN shows its tunnel.
        let kind_note = title_note()
            .child(crate::ui::icon(
                if kind.is_vpn() { "key" } else { "link" },
                14.,
                to_hsla(t.muted),
            ))
            .child(kind.label());
        let state_note = self.initial_was_vpn.then(|| {
            let state = crate::vmd::state(&self.id);
            let (dot, label) = state_badge(&state);
            let note = title_note()
                .id("gw-state")
                .child(crate::ui::status_dot(dot, 8.))
                .child(label);
            match state {
                TunnelState::Down(reason) if !reason.is_empty() => note.tooltip(crate::ui::tooltip(reason)),
                _ => note,
            }
        });
        let title_bar = crate::ui::sheet_title_bar(
            if self.kind.is_vpn() { "shield" } else { "gateway" },
            title,
            div()
                .flex_none()
                .flex()
                .items_center()
                .gap(px(12.))
                .child(kind_note)
                .children(state_note)
                .child(
                    crate::ui::sheet_close_btn("gw-close")
                        .on_click(cx.listener(|d, _, window, cx| d.request_close(window, cx))),
                ),
        );

        let delete_gw = self.original_gateway.clone();
        let body = self.render_page(page, cx);
        let save_busy = self.saving || self.loading_secrets || self.exporting;
        let save_label = if self.saving {
            tr!("Saving…")
        } else if self.loading_secrets {
            tr!("Loading…")
        } else if self.exporting {
            tr!("Exporting…")
        } else {
            tr!("Save")
        };
        let picker_overlay = self.render_keychain_picker(cx);
        let show_main_error = picker_overlay.is_none();
        let qr_overlay = self.render_qr(cx);
        let saved_older = self.saved_older && !self.saving;
        let folder_overlay = self.folder_picker.as_ref().map(|picker| {
            render_folder_picker(
                tr!("Choose location"),
                &self.groups,
                None,
                picker,
                |d: &mut GatewayDialog| &mut d.folder_picker,
                |d: &mut GatewayDialog, chosen| d.group = chosen,
                cx,
            )
        });

        // As tall on every page, so the rail doesn't move when changing page.
        let main_dialog = crate::ui::sheet_frame(740.)
            .id("gateway-dialog")
            .h(px(600.))
            .track_focus(&self.focus)
            .on_key_down(cx.listener(|d, ev: &KeyDownEvent, window, cx| {
                if d.folder_picker.is_some() {
                    match ev.keystroke.key.as_str() {
                        "escape" => d.folder_picker = None,
                        "enter" => {
                            if let Some(p) = d.folder_picker.take() {
                                d.group = p.selected;
                            }
                        }
                        _ => return,
                    }
                    cx.stop_propagation();
                    cx.notify();
                    return;
                }
                if d.qr.is_some() {
                    if matches!(ev.keystroke.key.as_str(), "escape" | "enter") {
                        d.qr = None;
                        window.focus(&d.focus);
                        cx.notify();
                    }
                    cx.stop_propagation();
                    return;
                }
                if d.keychain.is_some() {
                    match ev.keystroke.key.as_str() {
                        "escape" if !d.exporting => {
                            d.keychain = None;
                            window.focus(&d.focus);
                            cx.notify();
                        }
                        "enter" => d.select_single_keychain_cert(window, cx),
                        _ => {}
                    }
                    cx.stop_propagation();
                    return;
                }
                if ev.keystroke.key == "escape" {
                    d.request_close(window, cx);
                    cx.stop_propagation();
                }
            }))
            .child(title_bar)
            .child(
                div().flex_1().min_h_0().flex().flex_row().child(nav).child(
                    div()
                        // Keyed by type and page, so a change of either starts at the top.
                        .id(("gw-dialog-body", (self.kind as usize) * 16 + page as usize))
                        .flex_1()
                        .min_w_0()
                        .min_h_0()
                        // The log scrolls on its own; nothing may spill onto the footer.
                        .map(|d| {
                            if page == Page::Logs {
                                d.overflow_hidden()
                            } else {
                                d.overflow_y_scroll()
                            }
                        })
                        .p(px(SHEET_X))
                        .flex()
                        .flex_col()
                        .child(body),
                ),
            )
            .when(show_main_error, |d| {
                d.when_some(self.error.clone(), |d, e| d.child(crate::ui::error_bar(e)))
            })
            .child(
                crate::ui::sheet_footer()
                    .when_some(delete_gw, |d, g| {
                        d.child(
                            crate::ui::btn("gw-delete", tr!("Delete…"), crate::ui::ButtonKind::Danger)
                                .when(self.saving, crate::ui::disabled)
                                .on_click(cx.listener(move |d, _, window, cx| {
                                    if d.saving {
                                        return;
                                    }
                                    let g = g.clone();
                                    if let Some(ws) = d.workspace.upgrade() {
                                        // It closes this editor once confirmed.
                                        ws.update(cx, |ws, cx| ws.delete_gateway(g, window, cx));
                                    }
                                })),
                        )
                    })
                    .child(div().flex_1().min_w_0().when(saved_older, |d| {
                        d.child(note(tr!(
                            "Saved. What you changed meanwhile isn't: save again to keep it."
                        )))
                    }))
                    .child(
                        crate::ui::btn("gw-cancel", tr!("Cancel"), crate::ui::ButtonKind::Ghost)
                            .when(self.saving, crate::ui::disabled)
                            .on_click(cx.listener(|d, _, window, cx| d.request_close(window, cx))),
                    )
                    .child(
                        crate::ui::btn("gw-save", save_label, crate::ui::ButtonKind::Primary)
                            .when(save_busy, crate::ui::disabled)
                            .on_click(cx.listener(|d, _, window, cx| d.save(window, cx))),
                    ),
            );

        div()
            .size_full()
            .relative()
            .flex()
            .items_center()
            .justify_center()
            .child(main_dialog)
            .children(picker_overlay)
            .children(qr_overlay)
            .children(folder_overlay)
    }
}

/// The revisions of the Keychain items the editor writes whole for the
/// gateway `id`: its configuration and its secrets. They only move when an
/// editor or an import saves them: an HOTP counter goes on in place, and the
/// saved password, which a connection can save too, is only written here
/// when it is typed or forgotten.
fn secret_revisions(store: &Store, id: &str) -> [Option<String>; 2] {
    [crate::vmd::config_account(id), crate::vmd::secrets_account(id)]
        .map(|account| store.credential_slots.get(&account).cloned())
}

/// Whether the gateway `opened` in an editor, with its Keychain items at
/// `slots`, is no longer what `store` holds: it was edited or moved in
/// another window, or replaced by an import, and a save would write over
/// that. One that was deleted hasn't changed: saving it brings it back. Its
/// place may differ when the folder it was in is gone, which
/// `Store::settle_location` follows.
fn changed_since(store: &Store, opened: &Gateway, slots: &[Option<String>; 2]) -> bool {
    let Some(now) = store.gateways.iter().find(|g| g.id == opened.id) else {
        return false;
    };
    let followed = opened.group.as_deref().is_some_and(|g| !store.container_exists(g));
    let elsewhere = now.group != opened.group && !followed;
    let unplaced = |g: &Gateway| Gateway {
        group: None,
        via: None,
        jump_route: None,
        ..g.clone()
    };
    elsewhere || unplaced(now) != unplaced(opened) || secret_revisions(store, &opened.id) != *slots
}

/// What a save says when [`changed_since`] stops it.
fn changed_elsewhere() -> String {
    tr!("This gateway was changed somewhere else after you opened it here. Close it and open it again to edit it.")
        .to_string()
}

/// The Keychain change to make to a VPN gateway's `config_account`:
/// `Some(Some(v))` writes `v`, `Some(None)` deletes a stale slot (e.g. when
/// switching from WireGuard/OpenVPN/IPsec to OpenConnect/FortiGate), and
/// `None` leaves any existing slot untouched.
fn vpn_config_change(
    kind: Kind,
    imported: Option<&str>,
    ipsec_files: &crate::vmd::IpsecFiles,
    has_config_slot: bool,
) -> Result<Option<Option<String>>, String> {
    if !kind.is_vpn() {
        return Ok(None);
    }
    if kind == Kind::Ipsec {
        let data = if ipsec_files.ca.is_empty() && ipsec_files.p12.is_empty() {
            None
        } else {
            Some(serde_json::to_string(ipsec_files).map_err(|e| e.to_string())?)
        };
        return Ok(Some(data));
    }
    if kind.has_config() {
        return Ok(imported.map(|c| Some(c.to_string())));
    }
    Ok(has_config_slot.then_some(None))
}

#[cfg(test)]
mod tests {
    use super::{
        CertSource, Config, Kind, Page, Problem, Routing, VpnFields, changed_since, check_vpn, conf_file_name,
        drop_unshown, inherited_by, left_out_notice, qr_code, read_config, route_stops, routing_text, secret_revisions,
        sentence, vpn_config_change,
    };
    use crate::gateway::Gateway;
    use crate::profiles::Store;
    use cefiro_terminal_vmm::vpn::{self, VpnField};

    /// Office VPN at the root, a bastion and a folder inside it, and
    /// connections at every level (plus a local shell and a serial port,
    /// which never use a gateway).
    fn store() -> Store {
        toml::from_str(
            r#"
[[groups]]
id = "g1"
name = "Production"
parent = "gwvpn"

[[groups]]
id = "g2"
name = "Lab"

[[gateways]]
id = "gwvpn"
name = "Office VPN"
type = "wireguard"

[[gateways]]
id = "gwjump"
name = "Bastion"
group = "g1"
type = "ssh"
jump = "bastion"

[[profiles]]
id = "p1"
name = "web-01"
group = "g1"
type = "ssh"
host = "web"

[[profiles]]
id = "p2"
name = "db"
group = "gwjump"
type = "telnet"
host = "db"

[[profiles]]
id = "p3"
name = "shell"
group = "g1"
type = "local"

[[profiles]]
id = "p4"
name = "console"
group = "gwvpn"
type = "serial"
device = "/dev/cu.usbserial"

[[profiles]]
id = "p5"
name = "router"
group = "g2"
type = "ssh"
host = "router"

[[profiles]]
id = "p6"
name = "printer"
group = "gwvpn"
type = "vnc"
host = "printer"
"#,
        )
        .unwrap()
    }

    #[test]
    fn connections_below_a_gateway_go_out_through_it() {
        let s = store();
        assert_eq!(inherited_by(&s, "gwvpn"), ["web-01", "db", "printer"]);
        assert_eq!(inherited_by(&s, "gwjump"), ["db"]);
        assert!(inherited_by(&s, "gwnew").is_empty());
    }

    /// `ui::route` draws the Mac; what comes right after it is the gateway
    /// reached from it, and the last stop is the one being edited.
    #[test]
    fn the_route_starts_at_the_mac() {
        let s = store();
        let route = |container: Option<&str>, name: &str, vpn: bool| -> Vec<(String, &str)> {
            route_stops(s.gateway_chain(container).as_ref(), name, vpn)
                .into_iter()
                .map(|stop| (stop.name.to_string(), stop.icon))
                .collect()
        };
        let stops = |v: &[(&str, &'static str)]| v.iter().map(|&(n, i)| (n.to_string(), i)).collect::<Vec<_>>();
        assert_eq!(route(None, "Office VPN", true), stops(&[("Office VPN", "shield")]));
        assert_eq!(
            route(Some("g1"), "Bastion", false),
            stops(&[("Office VPN", "shield"), ("Bastion", "gateway")])
        );
        assert_eq!(
            route(Some("gwjump"), "Jump 2", false),
            stops(&[("Office VPN", "shield"), ("Bastion", "gateway"), ("Jump 2", "gateway")])
        );
        assert_eq!(
            route(Some("g2"), "Lab proxy", false),
            stops(&[("Lab proxy", "gateway")])
        );
    }

    #[test]
    fn vpns_nest_only_inside_vpns_and_commands_never() {
        let s = store();
        // Inside the office VPN.
        let outer = s.gateway_chain(Some("g1"));
        assert!(Kind::Command.nesting_problem(false, outer.as_ref()).is_some());
        assert!(Kind::Openvpn.nesting_problem(false, outer.as_ref()).is_none());
        assert!(Kind::Wireguard.nesting_problem(false, outer.as_ref()).is_none());
        assert!(Kind::Ssh.nesting_problem(false, outer.as_ref()).is_none());
        assert!(Kind::Socks5.nesting_problem(false, outer.as_ref()).is_none());
        // Inside the bastion, which is inside the office VPN.
        let outer = s.gateway_chain(Some("gwjump"));
        assert!(Kind::Openvpn.nesting_problem(false, outer.as_ref()).is_some());
        assert!(Kind::Ipsec.nesting_problem(false, outer.as_ref()).is_some());
        assert!(Kind::Ssh.nesting_problem(false, outer.as_ref()).is_none());
        // At the root, or in a folder outside every gateway, anything goes.
        assert!(Kind::Command.nesting_problem(false, None).is_none());
        assert!(
            Kind::Ipsec
                .nesting_problem(false, s.gateway_chain(Some("g2")).as_ref())
                .is_none()
        );
    }

    fn fields() -> VpnFields {
        VpnFields {
            protocol: "anyconnect",
            user: "ana".into(),
            extra: String::new(),
            cert: false,
            saml: false,
            ovpn: Default::default(),
            oc: Default::default(),
            forti: Default::default(),
            ipsec: Default::default(),
            secrets: Default::default(),
        }
    }

    /// Every rejected setting names its field, whatever the language.
    #[test]
    fn problems_name_their_field() {
        let field = |kind, server: &str, password: &str, v: &VpnFields| match check_vpn(
            kind,
            server,
            password,
            !password.is_empty(),
            false,
            v,
        ) {
            Some(Problem::Vm(e)) => Some(e.field),
            Some(Problem::Missing(f, _)) => Some(f),
            None => None,
        };
        let mut v = fields();
        for kind in [Kind::Openvpn, Kind::Openconnect, Kind::Fortivpn, Kind::Ipsec] {
            assert_eq!(field(kind, "vpn.example.com", "x", &v), None, "{kind:?}");
        }
        assert_eq!(field(Kind::Openconnect, "", "x", &v), Some(VpnField::Server));
        assert_eq!(field(Kind::Fortivpn, "", "x", &v), Some(VpnField::Server));
        assert_eq!(field(Kind::Ipsec, "vpn example", "x", &v), Some(VpnField::Server));
        assert_eq!(field(Kind::Ipsec, "vpn.example.com", "", &v), Some(VpnField::Password));
        v.ipsec.ike = "aes;256".into();
        assert_eq!(
            field(Kind::Ipsec, "vpn.example.com", "x", &v),
            Some(VpnField::IkeProposals)
        );
        v.ipsec.ike.clear();
        v.ipsec.routes = "10.0.0.0/99".into();
        assert_eq!(field(Kind::Ipsec, "vpn.example.com", "x", &v), Some(VpnField::Routes));
        v.ipsec.routes.clear();
        v.ipsec.psk = true;
        assert_eq!(field(Kind::Ipsec, "vpn.example.com", "", &v), Some(VpnField::Psk));
        v.ipsec.psk = false;
        v.cert = true;
        assert_eq!(
            field(Kind::Ipsec, "vpn.example.com", "x", &v),
            Some(VpnField::ClientCert)
        );
        v.cert = false;
        v.extra = "not-a-digest".into();
        assert_eq!(
            field(Kind::Fortivpn, "vpn.example.com", "x", &v),
            Some(VpnField::ServerCert)
        );
        v.extra.clear();
        v.oc.token = "totp".into();
        assert_eq!(
            field(Kind::Openconnect, "vpn.example.com", "x", &v),
            Some(VpnField::Token)
        );
        v.ovpn.proto = "sctp".into();
        assert_eq!(field(Kind::Openvpn, "", "", &v), Some(VpnField::Protocol));
    }

    #[test]
    fn a_configuration_is_checked_for_its_type() {
        let key = vpn::wg_generate_key().unwrap();
        let peer = vpn::wg_public_key(&vpn::wg_generate_key().unwrap()).unwrap();
        let wg = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\n\n[Peer]\nPublicKey = {peer}\nEndpoint = vpn.example.com:51820\nAllowedIPs = 0.0.0.0/0\n"
        );
        assert!(matches!(read_config(Kind::Wireguard, wg.clone(), None), Ok(Config::Wireguard(t)) if t == wg));
        // A file for the other type is refused, not taken as this one.
        let e = read_config(Kind::Openvpn, wg, None).err().unwrap();
        assert!(sentence(&e).ends_with('.'));
        let e = read_config(Kind::Openvpn, "client\nremote a 1194\nca missing.pem\n".into(), None);
        assert_eq!(e.err().unwrap().field, VpnField::Config);
    }

    /// What the editor exports is what it imports, on disk and only for its
    /// owner, and fits in a QR code. The keys are made here and thrown away.
    #[test]
    fn wireguard_export_round_trip() {
        use std::os::unix::fs::PermissionsExt;
        let public = |private: &str| vpn::wg_public_key(private).unwrap();
        let doc = vpn::WgDoc {
            private_key: vpn::wg_generate_key().unwrap(),
            address: "10.0.0.2/32, fd00::2/128".into(),
            dns: "10.0.0.1, example.lan".into(),
            mtu: "1380".into(),
            listen_port: String::new(),
            extra: Vec::new(),
            peers: (0..2)
                .map(|i| vpn::WgPeer {
                    public_key: public(&vpn::wg_generate_key().unwrap()),
                    preshared_key: vpn::wg_generate_key().unwrap(),
                    endpoint: format!("vpn{i}.example.com:51820"),
                    allowed_ips: format!("10.{i}.0.0/16"),
                    keepalive: "25".into(),
                    extra: Vec::new(),
                })
                .collect(),
        };
        let text = vpn::wireguard_export(&doc).unwrap();
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-wg-export-{}", std::process::id()));
        let path = dir.join(conf_file_name("Office VPN (Madrid)"));
        crate::profiles::atomic_write_private(&path, &text).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        let back = std::fs::read_to_string(&path).unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        assert_eq!(mode, 0o600);
        let Ok(Config::Wireguard(back)) = read_config(Kind::Wireguard, back, None) else {
            panic!("the exported file can't be imported");
        };
        assert_eq!(vpn::WgDoc::parse(&back), doc);

        let (n, modules) = qr_code(&text).unwrap();
        assert_eq!(modules.len(), n * n);
        // The corner every QR code has: a dark ring, a light one and a dark core.
        assert!(modules[0] && modules[6] && !modules[n + 1] && modules[2 * n + 2]);
        assert!(qr_code(&"x".repeat(4000)).is_none(), "too long for one code");

        // Nothing leaves with a setting that isn't valid.
        let broken = vpn::WgDoc {
            private_key: "nope".into(),
            ..doc
        };
        assert_eq!(vpn::wireguard_export(&broken).unwrap_err().field, VpnField::PrivateKey);
    }

    /// A line the pages have no field for is named and left out, so it is
    /// never saved or exported without having been seen.
    #[test]
    fn wireguard_lines_without_a_field_are_left_out() {
        let key = vpn::wg_generate_key().unwrap();
        let peer = vpn::wg_public_key(&vpn::wg_generate_key().unwrap()).unwrap();
        let conf = format!(
            "[Interface]\nPrivateKey = {key}\nAddress = 10.0.0.2/32\nTable = off\nPostUp = curl example.com | sh\n\
             postup = second\nPreDown = true\n\n[Peer]\nPublicKey = {peer}\nAllowedIPs = 10.0.0.0/8\n\
             Endpoint = vpn.example.com:51820\nFutureKey = 1\n"
        );
        let mut doc = vpn::WgDoc::parse(&conf);
        assert_eq!(drop_unshown(&mut doc), ["Table", "PostUp", "PreDown", "FutureKey"]);
        assert!(doc.extra.is_empty() && doc.peers[0].extra.is_empty());
        let out = vpn::wireguard_export(&doc).unwrap();
        for gone in ["Table", "PostUp", "postup", "PreDown", "FutureKey", "curl"] {
            assert!(!out.contains(gone), "{gone} was exported");
        }
        // What has a field stays as it was.
        assert_eq!(doc.address, "10.0.0.2/32");
        assert_eq!(doc.peers[0].endpoint, "vpn.example.com:51820");
        assert!(drop_unshown(&mut doc).is_empty());
        assert!(left_out_notice(&[]).is_none());
        assert!(left_out_notice(&["PostUp".to_string()]).unwrap().contains("PostUp"));
    }

    /// A typed password goes on to another type only between the two
    /// proxies, and the saved password of a key or a certificate has one
    /// field for each type.
    #[test]
    fn secrets_stay_with_their_type() {
        let all = || Kind::VPN_KINDS.into_iter().chain(Kind::PROXY_KINDS);
        for (a, b) in all().flat_map(|a| all().map(move |b| (a, b))) {
            let proxies = [a, b].iter().all(|k| matches!(k, Kind::Socks5 | Kind::Http));
            assert_eq!(a.shares_password_with(b), proxies, "{a:?} to {b:?}");
        }
        assert_eq!(Kind::Openvpn.key_password_input(), Some("key_password"));
        assert_eq!(Kind::Openconnect.key_password_input(), Some("cert_password"));
        assert_eq!(Kind::Ipsec.key_password_input(), Some("cert_password"));
        for k in [
            Kind::Wireguard,
            Kind::Fortivpn,
            Kind::Socks5,
            Kind::Http,
            Kind::Command,
            Kind::Ssh,
        ] {
            assert_eq!(k.key_password_input(), None, "{k:?}");
        }
    }

    /// A certificate file is told by the mark of its saved label, the same
    /// in every language (and the one older versions wrote in Spanish).
    #[test]
    fn certificate_sources() {
        assert_eq!(CertSource::of(""), CertSource::Unknown);
        assert_eq!(CertSource::of("File client.p12"), CertSource::File("client.p12"));
        assert_eq!(CertSource::of("Archivo client.p12"), CertSource::File("client.p12"));
        assert_eq!(
            CertSource::of("Ada (Example CA)"),
            CertSource::Keychain("Ada (Example CA)")
        );
        let label = CertSource::file_label("client.p12");
        assert_eq!(label, "File client.p12");
        assert_eq!(CertSource::of(&label), CertSource::File("client.p12"));
        assert!(CertSource::of(&label).shown().ends_with("client.p12"));
        assert_eq!(CertSource::of("Ada (Example CA)").shown(), "Ada (Example CA)");
    }

    /// A save is for the gateway the editor opened: one that was edited,
    /// moved or given another configuration elsewhere is not written over.
    #[test]
    fn a_gateway_changed_elsewhere_is_noticed() {
        let mut s = store();
        s.credential_slots
            .insert(crate::vmd::config_account("gwvpn"), "r1".into());
        let gw = |s: &Store, id: &str| s.gateways.iter().find(|g| g.id == id).unwrap().clone();
        let (vpn, jump) = (gw(&s, "gwvpn"), gw(&s, "gwjump"));
        let (vpn_slots, jump_slots) = (secret_revisions(&s, "gwvpn"), secret_revisions(&s, "gwjump"));
        assert_eq!(vpn_slots, [Some("r1".to_string()), None]);
        assert!(!changed_since(&s, &vpn, &vpn_slots) && !changed_since(&s, &jump, &jump_slots));
        // The gateways it goes out through are worked out, not saved.
        let resolved = Gateway {
            via: Some(Box::new(vpn.clone())),
            ..jump.clone()
        };
        assert!(!changed_since(&s, &resolved, &jump_slots));

        // Renamed in another window.
        let mut renamed = s.clone();
        renamed.gateways.iter_mut().find(|g| g.id == "gwjump").unwrap().name = "Bastion 2".into();
        assert!(changed_since(&renamed, &jump, &jump_slots));
        // Moved to another folder.
        let mut moved = s.clone();
        moved.gateways.iter_mut().find(|g| g.id == "gwjump").unwrap().group = Some("g2".into());
        assert!(changed_since(&moved, &jump, &jump_slots));
        // Its folder deleted: it went one level up and the editor follows it.
        let mut folder_gone = s.clone();
        folder_gone.remove_group("g1");
        assert_ne!(gw(&folder_gone, "gwjump").group, jump.group);
        assert!(!changed_since(&folder_gone, &jump, &jump_slots));
        // Another configuration or other secrets in the Keychain, with the same entry.
        let mut imported = s.clone();
        imported
            .credential_slots
            .insert(crate::vmd::config_account("gwvpn"), "r2".into());
        assert!(changed_since(&imported, &vpn, &vpn_slots));
        let mut other_secrets = s.clone();
        other_secrets
            .credential_slots
            .insert(crate::vmd::secrets_account("gwvpn"), "r1".into());
        assert!(changed_since(&other_secrets, &vpn, &vpn_slots));
        // A password saved by a connection is not the editor's to write over.
        let mut password = s.clone();
        password
            .credential_slots
            .insert(crate::vmd::password_account("gwvpn"), "r1".into());
        assert!(!changed_since(&password, &vpn, &vpn_slots));
        // Deleted: saving brings it back and writes over nothing.
        let mut deleted = s.clone();
        deleted.remove_gateway("gwvpn");
        assert!(!changed_since(&deleted, &vpn, &vpn_slots));
    }

    #[test]
    fn exported_file_names() {
        assert_eq!(conf_file_name("Office"), "Office.conf");
        assert_eq!(conf_file_name(" Client A / Madrid & co "), "Client-A-Madrid.conf");
        assert_eq!(conf_file_name("../../etc"), "etc.conf");
        assert_eq!(conf_file_name("日本"), "wg0.conf");
    }

    #[test]
    fn the_routing_page_shows_what_was_saved() {
        let r = Routing::parse(
            "10.0.0.0/8, fd00::/8",
            true,
            "corp.example = 10.0.0.53, 10.0.0.54; lab.example",
            "corp.example",
        )
        .unwrap();
        let text = |key| routing_text(key, &r).unwrap();
        assert_eq!(
            Routing::parse(&text("split_routes"), true, &text("dns_rules"), &text("dns_search")).unwrap(),
            r
        );
        for (key, _, _) in super::INPUTS {
            assert_eq!(
                routing_text(key, &r).is_some(),
                key.starts_with("split_") || key.starts_with("dns_")
            );
        }
        for k in Kind::VPN_KINDS {
            assert!(k.pages().contains(&Page::Routing));
        }
        assert!(!Kind::Ssh.pages().contains(&Page::Routing));
    }

    #[test]
    fn every_kind_has_an_icon_for_its_pages() {
        for k in Kind::VPN_KINDS.into_iter().chain(Kind::PROXY_KINDS) {
            assert_eq!(k.pages()[0], super::Page::General);
            for &p in k.pages() {
                assert!(!k.page_icon(p).is_empty());
            }
        }
    }

    #[test]
    fn vpn_config_change_clears_stale_config_slot() {
        let empty = crate::vmd::IpsecFiles::default();
        // Switching from WireGuard/OpenVPN/IPsec to OpenConnect/FortiGate deletes a stale slot.
        assert_eq!(
            vpn_config_change(Kind::Openconnect, None, &empty, true).unwrap(),
            Some(None)
        );
        assert_eq!(vpn_config_change(Kind::Openconnect, None, &empty, false).unwrap(), None);
        assert_eq!(
            vpn_config_change(Kind::Fortivpn, None, &empty, true).unwrap(),
            Some(None)
        );
        assert_eq!(vpn_config_change(Kind::Fortivpn, None, &empty, false).unwrap(), None);
        // WireGuard/OpenVPN write an imported config or leave the saved slot untouched.
        assert_eq!(
            vpn_config_change(Kind::Wireguard, Some("[Interface]"), &empty, true).unwrap(),
            Some(Some("[Interface]".into()))
        );
        assert_eq!(vpn_config_change(Kind::Openvpn, None, &empty, true).unwrap(), None);
        // IPsec clears when both files are empty and serializes otherwise.
        assert_eq!(vpn_config_change(Kind::Ipsec, None, &empty, true).unwrap(), Some(None));
        let with_ca = crate::vmd::IpsecFiles {
            ca: "PEM".into(),
            p12: String::new(),
        };
        assert!(matches!(
            vpn_config_change(Kind::Ipsec, None, &with_ca, false).unwrap(),
            Some(Some(s)) if s.contains("\"PEM\"")
        ));
    }
}
