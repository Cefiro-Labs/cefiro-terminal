//! What Cefiro Terminal (through `cefiro-terminal-vmm`) and the agent of its
//! gateway micro-VM agree on, built into both so they cannot drift apart:
//!
//! - [`PROTOCOL`] and [`features`]: the version of the control protocol the
//!   agent speaks, which it reports in its `ping` answer.
//! - [`ipsec`]: the typed IPsec settings of `gw_up` and the swanctl.conf the
//!   agent generates from them.
//! - [`ovpn`]: the rules an OpenVPN profile must follow, checked when it is
//!   imported on the Mac and again in the VM.
//! - [`routing`]: split tunnelling and resolver rules of a gateway.
//! - [`Field`] and [`Invalid`]: which setting an error is about, so the gateway
//!   editor can open its section and focus it.

/// Time allowed to create a gateway, before polling tunnel readiness.
pub const GATEWAY_CREATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// A message for the user, in English. Cefiro Terminal shows it in the language of its
/// interface: each text in `msg!` has its translations in Cefiro Terminal's
/// `locales/vm/`, and the app finds them in the logs and answers it shows
/// (`src/vm_text.rs`), so a log follows a change of language. Like `format!`,
/// but placeholders are plain `{}` or `{name}` (format a value first, never
/// with `{:?}` or `{:.1}`), and the text needs words besides them: join
/// pieces such as `"{}: {}"` with `format!`.
macro_rules! msg {
    ($($arg:tt)+) => {
        format!($($arg)+)
    };
}

pub mod ipsec;
pub mod ovpn;
pub mod routing;

/// Version of the control protocol. Agents before it answer `ping` with
/// their `version` only, which counts as protocol 1.
///
/// - 1: the original requests.
/// - 2: `ping` reports `protocol` and `features`; `gw_up` takes `parent`,
///   `routing` and typed IPsec settings (`vpn.spec`); `gw_list` reports
///   `parent` and `latency`.
pub const PROTOCOL: u32 = 2;

/// A VPN inside another gateway of the VM (`gw_up` with `parent`).
pub const FEATURE_NESTED: &str = "nested";
/// Split tunnelling and resolver rules (`gw_up` with `routing`).
pub const FEATURE_ROUTING: &str = "routing";
/// Typed IPsec settings (`vpn.spec`), turned into swanctl.conf in the VM.
pub const FEATURE_IPSEC_SPEC: &str = "ipsec_spec";
/// Round-trip time of each tunnel in `gw_list` (`latency`).
pub const FEATURE_LATENCY: &str = "latency";

/// What this version of the protocol offers, as `ping` lists it.
pub fn features() -> Vec<&'static str> {
    vec![FEATURE_NESTED, FEATURE_ROUTING, FEATURE_IPSEC_SPEC, FEATURE_LATENCY]
}

/// How deep VPNs may go inside one another (a VPN inside a VPN is depth 2).
pub const MAX_NESTING: usize = 4;

/// A setting of a VPN gateway, so an error can name the field it is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Field {
    /// The imported configuration (`.conf`, `.ovpn`) as a whole.
    Config,
    /// openconnect's protocol, OpenVPN's transport.
    Protocol,
    Server,
    User,
    Password,
    /// openconnect's login group (`--authgroup`).
    Group,
    /// openconnect's `--usergroup`.
    UserGroup,
    /// openconnect's trusted server certificate, FortiGate's trusted digests.
    ServerCert,
    /// FortiGate's realm.
    Realm,
    /// A client certificate (and its key).
    ClientCert,
    /// The password of the client certificate or of a private key.
    CertPassword,
    /// The OTP software token (mode or seed).
    Token,
    /// The IPsec pre-shared key (IKEv2, or the IKEv1 group's).
    Psk,
    /// The IPsec local identity, or the IKEv1 group name.
    LocalId,
    /// The identity of the IPsec server.
    RemoteId,
    /// The CA that signs the server certificate.
    Ca,
    IkeProposals,
    EspProposals,
    /// Minimum TLS version.
    Tls,
    /// The operating system openconnect reports.
    Os,
    UserAgent,
    VersionString,
    LocalHostname,
    Mtu,
    /// WireGuard `[Interface]`.
    PrivateKey,
    Address,
    Dns,
    ListenPort,
    /// WireGuard: no `[Peer]` at all.
    Peers,
    /// A field of WireGuard peer `n` (from 0).
    Peer(usize, PeerField),
    /// Split tunnelling: the networks sent through the tunnel.
    Routes,
    /// Resolver rules: domains and their servers.
    DnsRules,
    /// Search domains added to the VPN's.
    Search,
}

/// A field of a WireGuard `[Peer]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PeerField {
    PublicKey,
    PresharedKey,
    Endpoint,
    AllowedIps,
    Keepalive,
}

impl Field {
    /// The field, as a message names it (`the user`).
    pub fn what(self) -> String {
        match self {
            Field::Config => msg!("the configuration"),
            Field::Protocol => msg!("the protocol"),
            Field::Server => msg!("the server"),
            Field::User => msg!("the user"),
            Field::Password => msg!("the password"),
            Field::Group => msg!("the group"),
            Field::UserGroup => msg!("the user group"),
            Field::ServerCert => msg!("the server certificate"),
            Field::Realm => msg!("the realm"),
            Field::ClientCert => msg!("the client certificate"),
            Field::CertPassword => msg!("the certificate password"),
            Field::Token => msg!("the token seed"),
            Field::Psk => msg!("the pre-shared key"),
            Field::LocalId => msg!("the local identity"),
            Field::RemoteId => msg!("the server identity"),
            Field::Ca => msg!("the CA"),
            Field::IkeProposals => msg!("the IKE proposals"),
            Field::EspProposals => msg!("the ESP proposals"),
            Field::Tls => msg!("the TLS version"),
            Field::Os => msg!("the operating system"),
            Field::UserAgent => msg!("the User-Agent"),
            Field::VersionString => msg!("the version"),
            Field::LocalHostname => msg!("the host name"),
            Field::Mtu => msg!("the MTU"),
            Field::PrivateKey => msg!("the private key"),
            Field::Address => msg!("the addresses"),
            Field::Dns => msg!("the DNS"),
            Field::ListenPort => msg!("the port"),
            Field::Peers => msg!("the peers"),
            Field::Peer(..) => msg!("the peer"),
            Field::Routes => msg!("the routes"),
            Field::DnsRules => msg!("the DNS rules"),
            Field::Search => msg!("the search domains"),
        }
    }
}

/// A setting that is wrong: which one, and why (a `msg!` text).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Invalid {
    pub field: Field,
    pub message: String,
}

impl Invalid {
    pub fn new(field: Field, message: String) -> Invalid {
        Invalid { field, message }
    }
}

impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Invalid {}

impl From<Invalid> for String {
    fn from(e: Invalid) -> String {
        e.message
    }
}

/// Refuses line breaks and NUL characters in a value that goes on one line
/// of a configuration file.
pub fn one_line(field: Field, v: &str) -> Result<(), Invalid> {
    if v.contains(['\n', '\r', '\0']) {
        Err(Invalid::new(
            field,
            msg!("{} can't have line breaks or null characters", field.what()),
        ))
    } else {
        Ok(())
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_line_values() {
        assert!(one_line(Field::User, "ana").is_ok());
        let e = one_line(Field::User, "ana\n--script=x").unwrap_err();
        assert_eq!(e.field, Field::User);
        assert_eq!(e.message, "the user can't have line breaks or null characters");
        assert_eq!(String::from(e.clone()), e.to_string());
    }

    #[test]
    fn features_are_unique() {
        let f = features();
        let mut sorted = f.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), f.len());
    }
}
