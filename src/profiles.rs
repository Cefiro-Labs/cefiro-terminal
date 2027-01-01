//! Connection profiles, folders and gateways, stored in ~/.config/cefiro-terminal/profiles.toml.
//! Nine kinds: local shell, SSH, Telnet, serial port, VNC, RDP, Proxmox VE,
//! TrueNAS and Unraid.
//!
//! Folders and gateways are both containers: profiles, folders and gateways
//! hang from either. A connection goes out through the nearest gateway above
//! it, which in turn goes out through the next gateway above that one (see
//! [`Store::gateway_chain`]).

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::gateway::Gateway;
use crate::ssh::{AuthMethod, SshTarget};
use crate::ssh_config::{SshConfig, expand_tilde};

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Store {
    /// Opaque Keychain revisions only. No secret material belongs here.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub credential_slots: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub groups: Vec<Group>,
    #[serde(default)]
    pub profiles: Vec<Profile>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub gateways: Vec<Gateway>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Group {
    pub id: String,
    pub name: String,
    /// Parent folder id (None = root folder). Backwards-compatible with flat groups.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent: Option<String>,
    /// Gateway chosen by earlier versions for what it contains; moved into
    /// the tree on load (see [`Store::migrate_gateway_choices`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    /// Its icon when it stands for a gateway (see [`Store::containers`]).
    #[serde(skip)]
    pub icon: Option<&'static str>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Profile {
    pub id: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    /// Wait for text / type a reply, after connecting.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub login_script: Vec<crate::script::Step>,
    /// Theme, font, log... for text tabs (local, SSH, Telnet, serial).
    #[serde(default, skip_serializing_if = "crate::term_options::TermOptions::is_default")]
    pub terminal: crate::term_options::TermOptions,
    /// Gateway chosen by earlier versions; moved into the tree on load (see
    /// [`Store::migrate_gateway_choices`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(flatten)]
    pub kind: ProfileKind,
}

fn is_empty(s: &str) -> bool {
    s.is_empty()
}
fn is_false(b: &bool) -> bool {
    !*b
}

fn default_ssh_port() -> u16 {
    22
}
fn default_telnet_port() -> u16 {
    23
}
fn default_baud() -> u32 {
    115_200
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ProfileKind {
    Local {
        /// Empty = the user's login shell.
        #[serde(default, skip_serializing_if = "is_empty")]
        shell: String,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        args: Vec<String>,
        #[serde(default, skip_serializing_if = "is_empty")]
        cwd: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        env: BTreeMap<String, String>,
        #[serde(default, skip_serializing_if = "LocalOptions::is_default")]
        options: LocalOptions,
    },
    Ssh {
        host: String,
        #[serde(default = "default_ssh_port")]
        port: u16,
        /// The port was typed in the profile, so it wins over `~/.ssh/config`
        /// even when it is 22 (an unset port is also stored as 22).
        #[serde(default, skip_serializing_if = "is_false")]
        port_explicit: bool,
        #[serde(default, skip_serializing_if = "is_empty")]
        user: String,
        #[serde(default)]
        auth: AuthMethod,
        #[serde(default, skip_serializing_if = "is_empty")]
        identity_file: String,
        #[serde(default, skip_serializing_if = "is_empty")]
        proxy_jump: String,
        /// Remember the password in the macOS Keychain.
        #[serde(default)]
        save_password: bool,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        forwards: Vec<crate::forward::Forward>,
        #[serde(default)]
        agent_forward: bool,
        #[serde(default)]
        x11: bool,
        #[serde(default)]
        proxy: crate::proxy::Proxy,
        /// Optional remote shell (e.g. `zsh`, `bash`, `sh`, `fish`; empty = remote default).
        #[serde(default, skip_serializing_if = "is_empty")]
        shell: String,
        #[serde(default)]
        options: crate::ssh::SshOptions,
    },
    Telnet {
        host: String,
        #[serde(default = "default_telnet_port")]
        port: u16,
        #[serde(default)]
        options: crate::telnet::TelnetOptions,
    },
    Serial {
        device: String,
        #[serde(default = "default_baud")]
        baud: u32,
        #[serde(default)]
        options: crate::serial::SerialOptions,
    },
    Vnc {
        host: String,
        #[serde(default = "default_vnc_port")]
        port: u16,
        /// macOS user for Apple Remote Desktop (Screen Sharing); empty = VNC password.
        #[serde(default, skip_serializing_if = "is_empty")]
        user: String,
        #[serde(default)]
        save_password: bool,
        #[serde(default)]
        options: crate::vnc_client::VncOptions,
    },
    Rdp {
        host: String,
        #[serde(default = "default_rdp_port")]
        port: u16,
        #[serde(default, skip_serializing_if = "is_empty")]
        user: String,
        #[serde(default, skip_serializing_if = "is_empty")]
        domain: String,
        #[serde(default)]
        save_password: bool,
        #[serde(default)]
        options: crate::rdp_client::RdpOptions,
    },
    Proxmox {
        #[serde(default)]
        mode: crate::proxmox::ProxmoxMode,
        #[serde(default, skip_serializing_if = "is_empty")]
        host: String,
        #[serde(default = "default_proxmox_port")]
        port: u16,
        /// Additional cluster node IPs/hosts learned for automatic failover.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        fallback_hosts: Vec<String>,
        /// Optional saved Proxmox Server/Cluster profile id to inherit host, auth, Keychain and gateway from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_id: Option<String>,
        /// Cluster node name (e.g. `pve`).
        #[serde(default, skip_serializing_if = "is_empty")]
        node: String,
        #[serde(default)]
        resource: crate::proxmox::ResourceKind,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        vmid: Option<u32>,
        #[serde(default)]
        console: crate::proxmox::ConsoleKind,
        /// Automatically start a stopped VM/LXC when connecting directly.
        #[serde(default, skip_serializing_if = "is_false")]
        auto_start: bool,
        #[serde(default)]
        auth: crate::proxmox::ProxmoxAuth,
        /// User (`root@pam`) or API token id (`root@pam!cefiro-terminal`).
        #[serde(default, skip_serializing_if = "is_empty")]
        user: String,
        #[serde(default)]
        save_password: bool,
        #[serde(default)]
        vnc_options: crate::vnc_client::VncOptions,
    },
    Unraid {
        #[serde(default)]
        mode: crate::nas::NasMode,
        #[serde(default, skip_serializing_if = "is_empty")]
        host: String,
        #[serde(default = "default_nas_port")]
        port: u16,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_id: Option<String>,
        #[serde(default)]
        resource: crate::nas::ResourceKind,
        #[serde(default, skip_serializing_if = "is_empty")]
        machine: String,
        #[serde(default)]
        console: crate::nas::ConsoleKind,
        #[serde(default, skip_serializing_if = "is_false")]
        auto_start: bool,
        /// SSH access to the console is separate from the GraphQL API key.
        #[serde(default, skip_serializing_if = "is_empty")]
        user: String,
        #[serde(default = "default_ssh_port", skip_serializing_if = "crate::nas::standard_ssh")]
        ssh_port: u16,
        #[serde(default, skip_serializing_if = "is_false")]
        save_password: bool,
        #[serde(default)]
        vnc_options: crate::vnc_client::VncOptions,
    },
    TrueNas {
        #[serde(default)]
        mode: crate::nas::NasMode,
        #[serde(default, skip_serializing_if = "is_empty")]
        host: String,
        #[serde(default = "default_nas_port")]
        port: u16,
        /// Optional saved TrueNAS Server profile id to inherit host, credentials, Keychain and gateway from.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        server_id: Option<String>,
        #[serde(default)]
        resource: crate::nas::ResourceKind,
        /// Name of the VM, container or app (empty for the system shell).
        #[serde(default, skip_serializing_if = "is_empty")]
        machine: String,
        /// App container (Compose service); empty = the app's first one.
        #[serde(default, skip_serializing_if = "is_empty")]
        service: String,
        #[serde(default)]
        console: crate::nas::ConsoleKind,
        /// Automatically start a stopped VM, container or app when connecting directly.
        #[serde(default, skip_serializing_if = "is_false")]
        auto_start: bool,
        #[serde(default)]
        auth: crate::nas::TrueNasAuth,
        /// TrueNAS user (`truenas_admin`, `root`…); also the owner of an API key.
        #[serde(default, skip_serializing_if = "is_empty")]
        user: String,
        #[serde(default)]
        save_password: bool,
        #[serde(default)]
        vnc_options: crate::vnc_client::VncOptions,
    },
}

fn default_vnc_port() -> u16 {
    5900
}
fn default_rdp_port() -> u16 {
    3389
}
fn default_proxmox_port() -> u16 {
    crate::proxmox::DEFAULT_PORT
}
fn default_nas_port() -> u16 {
    crate::nas::DEFAULT_PORT
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KindTag {
    Local,
    Ssh,
    Telnet,
    Serial,
    Vnc,
    Rdp,
    Proxmox,
    TrueNas,
    Unraid,
}

impl KindTag {
    pub const ALL: [KindTag; 9] = [
        KindTag::Local,
        KindTag::Ssh,
        KindTag::Telnet,
        KindTag::Serial,
        KindTag::Vnc,
        KindTag::Rdp,
        KindTag::Proxmox,
        KindTag::TrueNas,
        KindTag::Unraid,
    ];

    pub fn label(self) -> &'static str {
        match self {
            KindTag::Local => "Local",
            KindTag::Ssh => "SSH",
            KindTag::Telnet => "Telnet",
            KindTag::Serial => tr!("Serial"),
            KindTag::Vnc => "VNC",
            KindTag::Rdp => "RDP",
            KindTag::Proxmox => "Proxmox",
            KindTag::TrueNas => "TrueNAS",
            KindTag::Unraid => "Unraid",
        }
    }

    /// Whether it connects over the network, and so can use a gateway.
    pub fn uses_gateway(self) -> bool {
        matches!(
            self,
            KindTag::Ssh
                | KindTag::Telnet
                | KindTag::Vnc
                | KindTag::Rdp
                | KindTag::Proxmox
                | KindTag::TrueNas
                | KindTag::Unraid
        )
    }

    /// Icon name (see `src/icons.rs`).
    pub fn icon(self) -> &'static str {
        match self {
            KindTag::Local => "terminal",
            KindTag::Ssh => "server",
            KindTag::Telnet => "radio",
            KindTag::Serial => "cpu",
            KindTag::Vnc => "monitor",
            KindTag::Rdp => "remote-desktop",
            KindTag::Proxmox => "proxmox",
            KindTag::TrueNas => "truenas",
            KindTag::Unraid => "unraid",
        }
    }
}

/// A password belongs to one service and account. The enclosing gateway
/// chain is checked separately against the catalogue that owns the profile.
#[derive(PartialEq, Eq)]
pub(crate) enum AuthTarget<'a> {
    Ssh {
        host: &'a str,
        port: u16,
        inherit_port: bool,
        user: &'a str,
        jump: &'a str,
        proxy: (crate::proxy::ProxyKind, String),
    },
    Rdp(&'a str, u16, &'a str, &'a str),
    Vnc(&'a str, u16, &'a str),
    Proxmox(&'a str, u16, &'a str, crate::proxmox::ProxmoxAuth, Option<&'a str>),
    Unraid(&'a str, u16, Option<&'a str>),
    TrueNas(&'a str, u16, &'a str, crate::nas::TrueNasAuth, Option<&'a str>),
}

impl ProfileKind {
    pub(crate) fn auth_target(&self) -> Option<AuthTarget<'_>> {
        Some(match self {
            Self::Ssh {
                host,
                port,
                port_explicit,
                user,
                proxy_jump,
                proxy,
                ..
            } => AuthTarget::Ssh {
                host,
                port: *port,
                inherit_port: *port == 22 && !port_explicit,
                user,
                jump: proxy_jump,
                proxy: (proxy.kind, proxy.without_password().value),
            },
            Self::Rdp {
                host,
                port,
                user,
                domain,
                ..
            } => AuthTarget::Rdp(host, *port, user, domain),
            Self::Vnc { host, port, user, .. } => AuthTarget::Vnc(host, *port, user),
            Self::Proxmox {
                host,
                port,
                user,
                auth,
                server_id,
                ..
            } => AuthTarget::Proxmox(host, *port, user, *auth, server_id.as_deref()),
            Self::Unraid {
                host, port, server_id, ..
            } => AuthTarget::Unraid(host, *port, server_id.as_deref()),
            Self::TrueNas {
                host,
                port,
                user,
                auth,
                server_id,
                ..
            } => AuthTarget::TrueNas(host, *port, user, *auth, server_id.as_deref()),
            Self::Local { .. } | Self::Serial { .. } | Self::Telnet { .. } => return None,
        })
    }

    /// Whether `new` guards the password sent to the same [`AuthTarget`]
    /// less than this one does: in the clear, to a server it doesn't
    /// recognize as well, or to more machines.
    pub(crate) fn weakens_trust(&self, new: &Self) -> bool {
        use crate::ssh::HostKeyPolicy;
        use crate::vnc_client::VncEncryption;
        let host_key = |p: HostKeyPolicy| match p {
            HostKeyPolicy::AcceptNew => 0,
            HostKeyPolicy::Ask => 1,
            HostKeyPolicy::Strict => 2,
        };
        let encryption = |e: VncEncryption| match e {
            VncEncryption::Off => 0,
            VncEncryption::IfOffered => 1,
            VncEncryption::Required => 2,
        };
        match (self, new) {
            (Self::Ssh { options: a, .. }, Self::Ssh { options: b, .. }) => {
                host_key(b.host_key) < host_key(a.host_key) || (b.legacy_algorithms && !a.legacy_algorithms)
            }
            (Self::Vnc { options: a, .. }, Self::Vnc { options: b, .. }) => {
                encryption(b.encryption) < encryption(a.encryption) || (a.ssh_tunnel && !b.ssh_tunnel)
            }
            (Self::Rdp { options: a, .. }, Self::Rdp { options: b, .. }) => a.require_nla && !b.require_nla,
            (
                Self::Proxmox {
                    host,
                    fallback_hosts: a,
                    ..
                },
                Self::Proxmox { fallback_hosts: b, .. },
            ) => b.iter().map(|h| h.trim()).any(|h| {
                !h.is_empty()
                    && !std::iter::once(host)
                        .chain(a)
                        .any(|known| known.trim().eq_ignore_ascii_case(h))
            }),
            _ => false,
        }
    }

    pub fn keeps_password(&self) -> bool {
        matches!(
            self,
            Self::Ssh {
                save_password: true,
                ..
            } | Self::Vnc {
                save_password: true,
                ..
            } | Self::Rdp {
                save_password: true,
                ..
            } | Self::Proxmox {
                save_password: true,
                ..
            } | Self::Unraid {
                save_password: true,
                ..
            } | Self::TrueNas {
                save_password: true,
                ..
            }
        )
    }

    pub fn tag(&self) -> KindTag {
        match self {
            ProfileKind::Local { .. } => KindTag::Local,
            ProfileKind::Ssh { .. } => KindTag::Ssh,
            ProfileKind::Telnet { .. } => KindTag::Telnet,
            ProfileKind::Serial { .. } => KindTag::Serial,
            ProfileKind::Vnc { .. } => KindTag::Vnc,
            ProfileKind::Rdp { .. } => KindTag::Rdp,
            ProfileKind::Proxmox { .. } => KindTag::Proxmox,
            ProfileKind::TrueNas { .. } => KindTag::TrueNas,
            ProfileKind::Unraid { .. } => KindTag::Unraid,
        }
    }
}

/// Named colors for profiles (mapped to the theme's ANSI palette).
pub const COLORS: [&str; 7] = ["red", "green", "yellow", "blue", "magenta", "cyan", "white"];

/// What a local tab does when its shell ends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OnExit {
    /// Close the tab.
    #[default]
    Close,
    /// Close it only when the shell ended without an error.
    CloseIfClean,
    /// Keep it open to read what was printed.
    Keep,
}

impl OnExit {
    pub const ALL: [OnExit; 3] = [OnExit::Close, OnExit::CloseIfClean, OnExit::Keep];
    pub fn label(self) -> &'static str {
        match self {
            OnExit::Close => tr!("Close"),
            OnExit::CloseIfClean => tr!("Close if there was no error"),
            OnExit::Keep => tr!("Keep open"),
        }
    }
    /// Whether a shell that ended with `code` (None = unknown) closes its tab.
    pub fn closes(self, code: Option<u32>) -> bool {
        match self {
            OnExit::Close => true,
            OnExit::CloseIfClean => code.unwrap_or(0) == 0,
            OnExit::Keep => false,
        }
    }
}

/// Extra options of a local profile.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalOptions {
    /// Typed into the shell once it starts.
    #[serde(skip_serializing_if = "String::is_empty")]
    pub startup_command: String,
    /// Start the shell without `-l` (no login profile).
    #[serde(skip_serializing_if = "is_false")]
    pub no_login: bool,
    pub on_exit: OnExit,
    /// Start in the folder of the focused local tab.
    #[serde(skip_serializing_if = "is_false")]
    pub inherit_cwd: bool,
}

impl LocalOptions {
    pub fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Options for a local shell.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LocalOpts {
    pub shell: Option<String>,
    pub args: Vec<String>,
    pub cwd: Option<PathBuf>,
    pub env: Vec<(String, String)>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub startup_command: String,
    #[serde(skip_serializing_if = "is_false")]
    pub no_login: bool,
    pub on_exit: OnExit,
    #[serde(skip_serializing_if = "is_false")]
    pub inherit_cwd: bool,
}

/// How to start a terminal.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum Launch {
    Local(LocalOpts),
    Ssh(SshTarget),
    Telnet {
        host: String,
        port: u16,
        #[serde(default)]
        options: crate::telnet::TelnetOptions,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gateway: Option<Gateway>,
    },
    Serial {
        device: String,
        baud: u32,
        #[serde(default)]
        options: crate::serial::SerialOptions,
    },
    Vnc(crate::vnc_client::VncTarget),
    Rdp(crate::rdp_client::RdpTarget),
    Proxmox(crate::proxmox::ProxmoxTarget),
    #[serde(rename = "truenas")]
    TrueNas(crate::nas::NasTarget),
    Unraid(crate::nas::NasTarget),
}

impl Launch {
    pub fn local() -> Self {
        Launch::Local(LocalOpts::default())
    }

    pub fn tag(&self) -> KindTag {
        match self {
            Launch::Local(_) => KindTag::Local,
            Launch::Ssh(_) => KindTag::Ssh,
            Launch::Telnet { .. } => KindTag::Telnet,
            Launch::Serial { .. } => KindTag::Serial,
            Launch::Vnc(_) => KindTag::Vnc,
            Launch::Rdp(_) => KindTag::Rdp,
            Launch::Proxmox(_) => KindTag::Proxmox,
            Launch::TrueNas(_) => KindTag::TrueNas,
            Launch::Unraid(_) => KindTag::Unraid,
        }
    }

    /// The gateway it connects through, if any.
    pub fn gateway(&self) -> Option<&Gateway> {
        match self {
            Launch::Ssh(t) => t.gateway.as_ref(),
            Launch::Telnet { gateway, .. } => gateway.as_ref(),
            Launch::Vnc(t) => t.gateway.as_ref(),
            Launch::Rdp(t) => t.gateway.as_ref(),
            Launch::Proxmox(t) => t.gateway.as_ref(),
            Launch::TrueNas(t) | Launch::Unraid(t) => t.gateway.as_ref(),
            Launch::Local(_) | Launch::Serial { .. } => None,
        }
    }

    /// Route it through `gw` (`None` = direct). Local and serial ignore it.
    pub fn set_gateway(&mut self, gw: Option<Gateway>) {
        match self {
            Launch::Ssh(t) => t.gateway = gw,
            Launch::Telnet { gateway, .. } => *gateway = gw,
            Launch::Vnc(t) => t.gateway = gw,
            Launch::Rdp(t) => t.gateway = gw,
            Launch::Proxmox(t) => t.gateway = gw,
            Launch::TrueNas(t) | Launch::Unraid(t) => t.gateway = gw,
            Launch::Local(_) | Launch::Serial { .. } => {}
        }
    }

    pub fn default_title(&self) -> String {
        match self {
            Launch::Local(o) => o
                .shell
                .as_deref()
                .map(shell_short_name)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| shell_short_name(&crate::settings::effective_default_shell())),
            Launch::Ssh(t) => t.label(),
            Launch::Telnet { host, port, .. } => format!("telnet {host}:{port}"),
            Launch::Serial { device, .. } => device.trim_start_matches("/dev/").to_string(),
            Launch::Vnc(t) => t.label(),
            Launch::Rdp(t) => t.label(),
            Launch::Proxmox(t) => t.label(),
            Launch::TrueNas(t) => t.label(crate::nas::Nas::TrueNas),
            Launch::Unraid(t) => t.label(crate::nas::Nas::Unraid),
        }
    }
}

/// `host`, or `host:port` when the port is not the protocol's usual one
/// (IPv6 addresses go in brackets then).
fn host_port(host: &str, port: u16, usual: u16) -> String {
    if port == usual {
        host.to_string()
    } else if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// `user@` in front of `rest`, unless there is no user.
fn with_user(user: &str, rest: String) -> String {
    if user.trim().is_empty() {
        rest
    } else {
        format!("{user}@{rest}")
    }
}

impl Launch {
    /// Where it connects, for the status bar, tooltips and dialogs: SSH
    /// `user@host[:port]`, Telnet `host[:port]`, serial `device · baud`,
    /// VNC/RDP `[user@]host[:port]`, Proxmox `host[:port]` plus ` · node/VMID`
    /// for a machine, TrueNAS `host[:port]` plus ` · vm/name` (`ct/`, `app/`)
    /// for a machine, local the shell. Usual ports are left out.
    pub fn address(&self) -> String {
        match self {
            Launch::Local(o) => o
                .shell
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(crate::settings::effective_default_shell),
            Launch::Ssh(t) => with_user(&t.user, host_port(&t.host, t.port, 22)),
            Launch::Telnet { host, port, .. } => host_port(host, *port, 23),
            Launch::Serial { device, baud, .. } => format!("{device} · {baud}"),
            Launch::Vnc(t) => with_user(&t.user, host_port(&t.host, t.port, 5900)),
            Launch::Rdp(t) => with_user(&t.user, host_port(&t.host, t.port, 3389)),
            Launch::Proxmox(t) => {
                let server = host_port(&t.host, t.port, crate::proxmox::DEFAULT_PORT);
                let machine = if t.mode == crate::proxmox::ProxmoxMode::Server || t.node.is_empty() {
                    None
                } else {
                    match (t.resource, t.vmid) {
                        (crate::proxmox::ResourceKind::Node, _) => Some(t.node.clone()),
                        (_, Some(id)) => Some(format!("{}/{id}", t.node)),
                        (_, None) => Some(t.node.clone()),
                    }
                };
                match machine {
                    Some(m) if t.host.is_empty() => m,
                    Some(m) => format!("{server} · {m}"),
                    None => server,
                }
            }
            Launch::TrueNas(t) | Launch::Unraid(t) => {
                let server = host_port(&t.host, t.port, crate::nas::DEFAULT_PORT);
                match t.machine_path() {
                    Some(m) if t.host.is_empty() => m,
                    Some(m) => format!("{server} · {m}"),
                    None => server,
                }
            }
        }
    }
}

impl Profile {
    /// A blank SSH profile in `group`, ready for the editor.
    pub fn new_ssh(group: Option<String>, host: impl Into<String>) -> Self {
        let host = host.into();
        Profile {
            id: new_id("p"),
            name: host.clone(),
            group,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind: ProfileKind::Ssh {
                host,
                port: 22,
                port_explicit: false,
                user: String::new(),
                auth: crate::ssh::AuthMethod::Auto,
                identity_file: String::new(),
                proxy_jump: String::new(),
                save_password: false,
                forwards: Vec::new(),
                agent_forward: false,
                x11: false,
                proxy: Default::default(),
                shell: String::new(),
                options: Default::default(),
            },
        }
    }

    /// Login script, terminal options and its own id for its tabs.
    pub fn setup(&self) -> crate::session::TabSetup {
        crate::session::TabSetup {
            script: self.login_script.clone(),
            terminal: self.terminal.clone(),
            profile_id: Some(self.id.clone()),
        }
    }

    /// A blank local-shell profile in `group`.
    pub fn new_local(group: Option<String>) -> Self {
        Profile {
            id: new_id("p"),
            name: String::new(),
            group,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind: ProfileKind::Local {
                shell: String::new(),
                args: Vec::new(),
                cwd: String::new(),
                env: Default::default(),
                options: Default::default(),
            },
        }
    }

    /// A local profile that just opens the default shell (no args, no
    /// directory): with one of these, the generic "Terminal local" entry is
    /// redundant.
    pub fn is_plain_default_shell(&self, default_shell: &str) -> bool {
        let ProfileKind::Local {
            shell,
            args,
            cwd,
            options,
            ..
        } = &self.kind
        else {
            return false;
        };
        if !cwd.trim().is_empty() || !args.is_empty() || !options.is_default() || !self.terminal.is_default() {
            return false;
        }
        let s = shell.trim();
        s.is_empty() || crate::ssh_config::expand_tilde(s).to_string_lossy() == default_shell
    }

    pub fn subtitle(&self) -> String {
        match &self.kind {
            ProfileKind::Local { shell, cwd, .. } => {
                let sh = if shell.is_empty() {
                    tr!("default shell").to_string()
                } else {
                    shell.clone()
                };
                if cwd.is_empty() { sh } else { format!("{sh} · {cwd}") }
            }
            ProfileKind::Ssh { host, port, user, .. } => {
                let u = if user.is_empty() {
                    String::new()
                } else {
                    format!("{user}@")
                };
                let p = if *port == 22 { String::new() } else { format!(":{port}") };
                format!("{u}{host}{p}")
            }
            ProfileKind::Telnet { host, port, .. } => format!("telnet {host}:{port}"),
            ProfileKind::Serial { device, baud, options } => format!("{device} · {baud} · {}", options.frame()),
            ProfileKind::Vnc { host, port, user, .. } => {
                let u = if user.is_empty() {
                    String::new()
                } else {
                    format!("{user}@")
                };
                format!(
                    "vnc {u}{host}{}",
                    if *port == 5900 {
                        String::new()
                    } else {
                        format!(":{port}")
                    }
                )
            }
            ProfileKind::Rdp { host, port, user, .. } => {
                let u = if user.is_empty() {
                    String::new()
                } else {
                    format!("{user}@")
                };
                format!(
                    "rdp {u}{host}{}",
                    if *port == 3389 {
                        String::new()
                    } else {
                        format!(":{port}")
                    }
                )
            }
            ProfileKind::Proxmox {
                mode,
                host,
                port,
                fallback_hosts,
                node,
                resource,
                vmid,
                console,
                ..
            } => {
                let p = if *port == crate::proxmox::DEFAULT_PORT {
                    String::new()
                } else {
                    format!(":{port}")
                };
                if *mode == crate::proxmox::ProxmoxMode::Server {
                    let kind_lbl = if fallback_hosts.is_empty() {
                        tr!("server")
                    } else {
                        tr!("cluster")
                    };
                    return format!("pve {host}{p} · {kind_lbl}");
                }
                let con = match console {
                    crate::proxmox::ConsoleKind::Auto => "auto",
                    crate::proxmox::ConsoleKind::Novnc => "noVNC",
                    crate::proxmox::ConsoleKind::Terminal => "xterm",
                };
                match (resource, vmid) {
                    (crate::proxmox::ResourceKind::Node, _) if !node.is_empty() => {
                        if host.is_empty() {
                            format!("pve {node} · {con}")
                        } else {
                            format!("pve {host}{p}/{node} · {con}")
                        }
                    }
                    (crate::proxmox::ResourceKind::Qemu, Some(id)) if !node.is_empty() => {
                        format!("pve {node}/vm/{id} · {con}")
                    }
                    (crate::proxmox::ResourceKind::Lxc, Some(id)) if !node.is_empty() => {
                        format!("pve {node}/lxc/{id} · {con}")
                    }
                    _ => format!("pve {host}{p} · {con}"),
                }
            }
            ProfileKind::Unraid {
                mode,
                host,
                port,
                resource,
                machine,
                console,
                ..
            } => {
                let address = host_port(host, *port, crate::nas::DEFAULT_PORT);
                if *mode == crate::nas::NasMode::Server {
                    return format!("unraid {address}");
                }
                match crate::nas::machine_path(*resource, machine, "") {
                    Some(path) if *resource == crate::nas::ResourceKind::Vm => {
                        format!("unraid {path} · {}", console.short())
                    }
                    Some(path) => format!("unraid {path}"),
                    None if host.is_empty() => format!("unraid · {}", tr!("shell")),
                    None => format!("unraid {address} · {}", tr!("shell")),
                }
            }
            ProfileKind::TrueNas {
                mode,
                host,
                port,
                resource,
                machine,
                service,
                console,
                ..
            } => {
                let p = if *port == crate::nas::DEFAULT_PORT {
                    String::new()
                } else {
                    format!(":{port}")
                };
                if *mode == crate::nas::NasMode::Server {
                    return format!("truenas {host}{p}");
                }
                let path = crate::nas::machine_path(*resource, machine, service);
                match (resource, path) {
                    (crate::nas::ResourceKind::Vm, Some(path)) => {
                        format!("truenas {path} · {}", console.short())
                    }
                    (_, Some(path)) => format!("truenas {path}"),
                    (_, None) if host.is_empty() => format!("truenas · {}", tr!("shell")),
                    (_, None) => format!("truenas {host}{p} · {}", tr!("shell")),
                }
            }
        }
    }

    pub fn launch(&self, ssh: &SshConfig) -> Launch {
        match &self.kind {
            ProfileKind::Local {
                shell,
                args,
                cwd,
                env,
                options,
            } => Launch::Local(LocalOpts {
                shell: (!shell.trim().is_empty()).then(|| expand_tilde(shell.trim()).to_string_lossy().to_string()),
                args: args.clone(),
                cwd: (!cwd.trim().is_empty()).then(|| expand_tilde(cwd.trim())),
                env: env.iter().map(|(k, v)| (k.clone(), v.clone())).collect(),
                startup_command: options.startup_command.clone(),
                no_login: options.no_login,
                on_exit: options.on_exit,
                inherit_cwd: options.inherit_cwd,
            }),
            ProfileKind::Ssh {
                host,
                port,
                port_explicit,
                user,
                auth,
                identity_file,
                proxy_jump,
                save_password,
                forwards,
                agent_forward,
                x11,
                proxy,
                shell,
                options,
            } => {
                let mut t = SshTarget::resolve(host, ssh);
                let identities_only = t.options.identities_only;
                t.options = options.clone();
                t.options.identities_only |= identities_only;
                t.alias = Some(self.name.clone());
                if !user.is_empty() {
                    t.user = user.clone();
                }
                if *port != 22 || *port_explicit || t.port == 0 {
                    t.port = *port;
                }
                if !identity_file.is_empty() {
                    t.identity_files.insert(0, expand_tilde(identity_file));
                }
                if !proxy_jump.is_empty() {
                    t.proxy_jump = Some(proxy_jump.clone());
                    t.pin_jump(ssh);
                }
                t.auth = *auth;
                t.keychain_id = save_password.then(|| self.id.clone());
                // Profile forwards come on top of ~/.ssh/config ones.
                t.forwards.extend(forwards.iter().cloned());
                t.agent_forward |= *agent_forward;
                t.x11 |= *x11;
                if proxy.kind != crate::proxy::ProxyKind::None {
                    t.proxy = proxy.clone();
                }
                let sh = shell.trim();
                if !sh.is_empty() {
                    t.shell = Some(sh.to_string());
                }
                Launch::Ssh(t)
            }
            ProfileKind::Telnet { host, port, options } => Launch::Telnet {
                host: host.clone(),
                port: *port,
                options: options.clone(),
                gateway: None,
            },
            ProfileKind::Serial { device, baud, options } => Launch::Serial {
                device: device.clone(),
                baud: *baud,
                options: options.clone(),
            },
            ProfileKind::Vnc {
                host,
                port,
                user,
                save_password,
                options,
            } => {
                let mut t = crate::vnc_client::VncTarget {
                    tunnel_route: None,
                    host: host.clone(),
                    port: *port,
                    user: user.clone(),
                    keychain_id: save_password.then(|| self.id.clone()),
                    name: Some(self.name.clone()),
                    options: options.clone(),
                    gateway: None,
                };
                if options.ssh_tunnel {
                    t.tunnel_route = Some(crate::route::jumps(&crate::vnc_client::ssh_tunnel_login(&t), ssh));
                }
                Launch::Vnc(t)
            }
            ProfileKind::Rdp {
                host,
                port,
                user,
                domain,
                save_password,
                options,
            } => Launch::Rdp(crate::rdp_client::RdpTarget {
                host: host.clone(),
                port: *port,
                user: user.clone(),
                domain: domain.clone(),
                keychain_id: save_password.then(|| self.id.clone()),
                name: Some(self.name.clone()),
                options: options.clone(),
                gateway: None,
            }),
            ProfileKind::Proxmox {
                mode,
                host,
                port,
                fallback_hosts,
                server_id,
                node,
                resource,
                vmid,
                console,
                auto_start,
                auth,
                user,
                save_password,
                vnc_options,
            } => Launch::Proxmox(crate::proxmox::ProxmoxTarget {
                mode: *mode,
                host: host.clone(),
                port: *port,
                fallback_hosts: fallback_hosts.clone(),
                server_id: if *mode == crate::proxmox::ProxmoxMode::Server {
                    Some(self.id.clone())
                } else {
                    server_id.clone()
                },
                node: node.clone(),
                resource: *resource,
                vmid: *vmid,
                console: *console,
                auto_start: *auto_start,
                auth: *auth,
                user: user.clone(),
                keychain_id: save_password.then(|| self.id.clone()),
                name: Some(self.name.clone()),
                vnc_options: vnc_options.clone(),
                gateway: None,
            }),
            ProfileKind::TrueNas {
                mode,
                host,
                port,
                server_id,
                resource,
                machine,
                service,
                console,
                auto_start,
                auth,
                user,
                save_password,
                vnc_options,
            } => Launch::TrueNas(crate::nas::NasTarget {
                mode: *mode,
                host: host.clone(),
                port: *port,
                server_id: if *mode == crate::nas::NasMode::Server {
                    Some(self.id.clone())
                } else {
                    server_id.clone()
                },
                resource: *resource,
                machine: machine.clone(),
                service: service.clone(),
                console: *console,
                auto_start: *auto_start,
                auth: *auth,
                user: user.clone(),
                keychain_id: save_password.then(|| self.id.clone()),
                name: Some(self.name.clone()),
                vnc_options: vnc_options.clone(),
                ..Default::default()
            }),
            ProfileKind::Unraid {
                mode,
                host,
                port,
                server_id,
                resource,
                machine,
                console,
                auto_start,
                user,
                ssh_port,
                save_password,
                vnc_options,
            } => Launch::Unraid(crate::nas::NasTarget {
                mode: *mode,
                host: host.clone(),
                port: *port,
                server_id: if *mode == crate::nas::NasMode::Server {
                    Some(self.id.clone())
                } else {
                    server_id.clone()
                },
                resource: *resource,
                machine: machine.clone(),
                console: *console,
                auto_start: *auto_start,
                user: user.clone(),
                ssh_port: *ssh_port,
                keychain_id: save_password.then(|| self.id.clone()),
                name: Some(self.name.clone()),
                vnc_options: vnc_options.clone(),
                ..Default::default()
            }),
        }
    }
}

/// How a profile opens, with its gateway, reading the profiles and
/// `~/.ssh/config` from disk.
pub fn launch_of(p: &Profile) -> Result<(Profile, Launch), String> {
    let store = Store::load()?;
    let current = store
        .profiles
        .iter()
        .find(|x| x.id == p.id)
        .ok_or_else(|| tr!("The connection no longer exists.").to_string())?;
    let launch = store.launch(current, &SshConfig::load_default());
    Ok((current.clone(), launch))
}

/// Gateway ids start with `gw` (folders with `g` and a hex digit), so an id
/// that names nothing can still be told apart: a deleted gateway must not
/// let what hung from it go direct.
pub fn is_gateway_id(id: &str) -> bool {
    id.starts_with("gw")
}

/// Why a gateway of this kind cannot go out through `outer` (with the
/// gateways above it in `via`), if it cannot: a command runs on the Mac, and
/// a VPN starts in the micro-VM, so it only goes inside other VPNs of the VM,
/// up to `MAX_NESTING` deep. The SAML login of FortiGate is made from the Mac,
/// before the VPN exists, so its server would not be reached through `outer`.
pub fn nesting_problem(kind: &crate::gateway::GatewayKind, outer: Option<&Gateway>) -> Option<String> {
    let outer = outer?;
    match kind {
        crate::gateway::GatewayKind::Proxy { proxy } if proxy.kind == crate::proxy::ProxyKind::Command => {
            Some(tr!("A command gateway can't go inside the gateway “{}”.", outer.name))
        }
        k if k.in_vm() => {
            let hops = outer.hops();
            let max = cefiro_terminal_vmm::vpn::proto::MAX_NESTING;
            if let Some(g) = hops.iter().find(|g| !g.kind.in_vm()) {
                Some(tr!(
                    "A VPN can only go inside another VPN of the gateway VM, not inside “{}”.",
                    g.name
                ))
            } else if hops.len() >= max {
                Some(tr!("At most {} VPNs can go inside one another.", max))
            } else if matches!(k, crate::gateway::GatewayKind::Fortivpn { saml: true, .. }) {
                Some(
                    tr!("A FortiGate VPN with SAML can't go inside another VPN: the login is made from this Mac.")
                        .to_string(),
                )
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(crate) static WRITER: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn new_id(prefix: &str) -> String {
    use std::sync::atomic::{AtomicU32, Ordering};
    static N: AtomicU32 = AtomicU32::new(0);
    let t = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    if prefix.ends_with('-') {
        format!("{prefix}{:x}-{:x}", t.as_millis(), N.fetch_add(1, Ordering::Relaxed))
    } else {
        format!("{prefix}-{:x}-{:x}", t.as_millis(), N.fetch_add(1, Ordering::Relaxed))
    }
}

/// Atomically write a config file with private (`0o600`) permissions and `sync_all()`.
pub(crate) fn atomic_write_private(path: &std::path::Path, content: &str) -> Result<(), String> {
    // A config kept as a symlink (dotfiles repo) must stay one: write to
    // what it points at instead of replacing the link with a regular file.
    let resolved = if path.is_symlink() {
        Some(std::fs::canonicalize(path).map_err(|e| e.to_string())?)
    } else {
        None
    };
    publish_private(resolved.as_deref().unwrap_or(path), content, true).map_err(|e| e.to_string())
}

/// Publish a private file atomically. Only replace an existing entry when the
/// caller has permission for this exact path, including any extension.
pub(crate) fn publish_private(path: &std::path::Path, content: &str, replace: bool) -> std::io::Result<()> {
    publish_if(path, content, replace, || true)
}

/// Check the source version after the slow sync, immediately before publication.
pub(crate) fn publish_if(
    path: &std::path::Path,
    content: &str,
    replace: bool,
    current: impl FnOnce() -> bool,
) -> std::io::Result<()> {
    use std::io::Write;
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    if let Some(dir) = path.parent() {
        std::fs::DirBuilder::new().recursive(true).mode(0o700).create(dir)?;
    }
    let tmp = path.with_extension(format!("tmp-{}", new_id("w")));
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let result = (|| {
        f.write_all(content.as_bytes())?;
        f.sync_all()?;
        drop(f);
        if !current() {
            return Err(std::io::ErrorKind::WouldBlock.into());
        }
        if replace {
            std::fs::rename(&tmp, path)
        } else {
            rename_exclusive(&tmp, path)
        }
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Atomically refuse an existing destination, including a dangling symlink.
pub(crate) fn rename_exclusive(from: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let src = CString::new(from.as_os_str().as_bytes())?;
    let dst = CString::new(to.as_os_str().as_bytes())?;
    // SAFETY: both owned C strings live through the synchronous call.
    if unsafe { libc::renamex_np(src.as_ptr(), dst.as_ptr(), libc::RENAME_EXCL) } == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

pub fn path() -> PathBuf {
    config_dir().join("profiles.toml")
}

/// `~/.config/cefiro-terminal`. Tests never see the user's: they get a
/// folder of their own (see [`test_dir`]) or a disposable one per process.
pub fn config_dir() -> PathBuf {
    #[cfg(test)]
    {
        if let Some(dir) = test_dir::current() {
            return dir;
        }
        if std::env::var_os("CEFIRO_TEST_CATALOG").is_none() {
            return std::env::temp_dir().join(format!("cefiro-terminal-tests-{}/config", std::process::id()));
        }
    }
    dirs::home_dir().unwrap_or_default().join(".config/cefiro-terminal")
}

/// A configuration folder for the current test thread only.
#[cfg(test)]
pub(crate) mod test_dir {
    use std::cell::RefCell;
    use std::path::PathBuf;

    thread_local! {
        static DIR: RefCell<Option<PathBuf>> = const { RefCell::new(None) };
    }

    pub fn current() -> Option<PathBuf> {
        DIR.with(|d| d.borrow().clone())
    }

    /// Point this thread at `dir` (threads a test spawns call it too).
    pub fn set(dir: Option<PathBuf>) {
        DIR.with(|d| *d.borrow_mut() = dir);
    }

    /// A new empty folder, used by this thread until the guard drops.
    pub struct Guard(pub PathBuf);

    pub fn fresh(name: &str) -> Guard {
        let dir = std::env::temp_dir().join(super::new_id(&format!("cefiro-{name}")));
        std::fs::create_dir_all(&dir).unwrap();
        set(Some(dir.clone()));
        Guard(dir)
    }

    impl Drop for Guard {
        fn drop(&mut self) {
            set(None);
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
}

/// Serializes every change to the catalogue and to the Keychain slots it names.
pub(crate) fn writer_lock() -> std::sync::MutexGuard<'static, ()> {
    WRITER.lock().unwrap_or_else(|e| e.into_inner())
}

/// What identifies one version of a file on disk: an atomic save replaces
/// the inode, and an edit in place changes the size or the times.
#[derive(Clone, PartialEq, Eq, Debug)]
struct FileStamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
}

impl FileStamp {
    fn of(m: &std::fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        FileStamp {
            dev: m.dev(),
            ino: m.ino(),
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
        }
    }
}

/// The last catalogue parsed, by path and file version. `Store::load` is
/// called for every pane restored and every Keychain lookup; parsing a large
/// `profiles.toml` each time stalls the interface (see
/// `docs/reviews/backlog/E18.md`). Any save, here or by another program,
/// changes the stamp, so a stale catalogue (or credential mapping) is never
/// returned.
static CATALOGUE: std::sync::Mutex<Option<(PathBuf, FileStamp, std::sync::Arc<Store>)>> = std::sync::Mutex::new(None);

/// Parse the catalogue at `path`: `Ok(None)` when there is none.
fn read_catalogue(path: &std::path::Path) -> Result<Option<std::sync::Arc<Store>>, String> {
    use std::io::Read;
    let cached = |stamp: &FileStamp| {
        CATALOGUE
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .filter(|(p, s, _)| p == path && s == stamp)
            .map(|(_, _, store)| store.clone())
    };
    match std::fs::metadata(path) {
        Ok(m) => {
            if let Some(store) = cached(&FileStamp::of(&m)) {
                return Ok(Some(store));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("profiles.toml: {e}")),
    }
    // Stamp the file actually read, not the path: it may be replaced meanwhile.
    let mut f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("profiles.toml: {e}")),
    };
    let stamp = FileStamp::of(&f.metadata().map_err(|e| format!("profiles.toml: {e}"))?);
    let mut text = String::new();
    f.read_to_string(&mut text).map_err(|e| format!("profiles.toml: {e}"))?;
    let mut store: Store = toml::from_str(&text).map_err(|e| format!("profiles.toml: {e}"))?;
    store.migrate_gateway_choices();
    let store = std::sync::Arc::new(store);
    *CATALOGUE.lock().unwrap_or_else(|e| e.into_inner()) = Some((path.to_path_buf(), stamp, store.clone()));
    Ok(Some(store))
}

fn forget_catalogue() {
    *CATALOGUE.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// The Keychain revisions named by the catalogue at `path` (none if it doesn't exist).
pub(crate) fn credential_slots_at(path: &std::path::Path) -> Result<BTreeMap<String, String>, String> {
    Ok(read_catalogue(path)?
        .map(|s| s.credential_slots.clone())
        .unwrap_or_default())
}

/// The profile or gateway a Keychain account belongs to: `gateway:<id>…`
/// for a VPN, `<id>:…` (a proxy password) or the bare id.
pub(crate) fn credential_owner(account: &str) -> &str {
    match account.strip_prefix("gateway:") {
        Some(rest) => rest.split(':').next().unwrap_or(rest),
        None => account.split(':').next().unwrap_or(account),
    }
}

/// A secret typed in a server dashboard (Proxmox, TrueNAS, Unraid) with “Save in
/// the macOS Keychain”, once it signed in: store it under `keychain_id`, and
/// mark the saved profile `profile_id` as keeping it, so the next launch
/// reads it and the profile editor doesn't drop it. `Ok(true)` when the
/// profiles changed.
pub fn keep_server_secret(keychain_id: &str, launch: Launch, secret: &str) -> Result<bool, String> {
    Store::edit_credentials(|store, changes| {
        if !crate::route::owns(store, keychain_id, &launch, &SshConfig::load_default(), false) {
            return Err(tr!("Connections changed on disk. Reload and try again.").into());
        }
        let changed = store.enable_save_password(keychain_id);
        changes.insert(keychain_id.to_owned(), Some(secret.to_owned()));
        Ok(changed)
    })
}

/// Move the proxy passwords that older versions wrote in `profiles.toml`
/// (`user:password@host:port`, SSH profiles and proxy gateways) to the
/// Keychain. Every secret is staged before the catalogue is rewritten: if
/// the Keychain is locked, its prompt is cancelled or a write fails, the
/// file is left as it was, the old addresses keep connecting, and the move
/// is tried again on the next launch. Returns how many moved.
pub fn migrate_proxy_secrets() -> Result<usize, String> {
    // Most catalogues have nothing to move: don't take the writer lock then.
    if !Store::load()?.has_inline_proxy_secrets() {
        return Ok(0);
    }
    Store::edit_credentials(|s, changes| Ok(s.move_proxy_secrets(changes)))
}

/// [`migrate_proxy_secrets`] on its own thread, at startup; then the saved
/// session loses any proxy password an older version wrote there.
pub fn start_secret_migration() {
    std::thread::spawn(|| {
        match migrate_proxy_secrets() {
            Ok(0) => {}
            Ok(n) => eprintln!("cefiro-terminal: moved {n} proxy password(s) to the Keychain"),
            Err(e) => eprintln!("cefiro-terminal: proxy passwords stay in profiles.toml for now: {e}"),
        }
        crate::state::scrub_saved_file();
    });
}

pub(crate) type SecretChanges = std::collections::BTreeMap<String, Option<String>>;
pub(crate) fn clear_vpn_credentials(id: &str, changes: &mut SecretChanges) {
    use crate::vmd::{config_account, password_account, secrets_account};
    for account in [config_account(id), password_account(id), secrets_account(id)] {
        changes.insert(account, None);
    }
}

impl Store {
    pub fn edit<T>(f: impl FnOnce(&mut Store) -> Result<T, String>) -> Result<T, String> {
        Self::edit_credentials(|store, _| f(store))
    }

    /// Serialize writers. Stage new credentials, switch references atomically,
    /// then retire the previous slots. Aborted edits leave the old slots live.
    pub fn edit_credentials<T>(
        f: impl FnOnce(&mut Store, &mut SecretChanges) -> Result<T, String>,
    ) -> Result<T, String> {
        let _guard = writer_lock();
        let before = Self::load()?;
        let mut next = before.clone();
        let mut changes = SecretChanges::new();
        let result = f(&mut next, &mut changes)?;
        if next == before && changes.is_empty() {
            return Ok(result);
        }
        Self::commit_edits(
            &before,
            next,
            changes,
            crate::keychain::write_slot,
            crate::keychain::remove_slot,
            |next| {
                if Self::load()? != before {
                    return Err(tr!("Connections changed on disk. Reload and try again.").into());
                }
                next.save()
            },
        )?;
        Ok(result)
    }

    /// Keep the commit boundary injectable so error paths never touch a developer's Keychain.
    fn commit_edits(
        before: &Self,
        mut next: Self,
        changes: SecretChanges,
        mut stage: impl FnMut(&str, &str) -> Result<(), String>,
        mut remove: impl FnMut(&str),
        save: impl FnOnce(&Self) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut staged = Vec::new();
        let mut retired = Vec::new();
        let commit = (|| {
            // Secrets of a profile or gateway that is gone go with it, even
            // when the edit that removed it didn't list them.
            for (account, revision) in &before.credential_slots {
                let owner = credential_owner(account);
                let retired_reply = account.split_once(":reply:").is_some_and(|(_, id)| {
                    !next
                        .profiles
                        .iter()
                        .any(|p| p.id == owner && p.login_script.iter().any(|step| step.secret.as_deref() == Some(id)))
                });
                if !changes.contains_key(account) && (retired_reply || !next.has_owner(owner)) {
                    retired.push(crate::keychain::slot(account, Some(revision)));
                    next.credential_slots.remove(account);
                }
            }
            for (id, new) in changes {
                retired.push(crate::keychain::slot(&id, before.credential_slots.get(&id)));
                let revision = new_id("k");
                let target = crate::keychain::slot(&id, Some(&revision));
                if let Some(value) = new {
                    stage(&target, &value)?;
                    staged.push(target);
                    next.credential_slots.insert(id, revision);
                } else if next.keeps_account(&id) {
                    next.credential_slots.insert(id, revision);
                } else {
                    next.credential_slots.remove(&id);
                }
            }
            save(&next)
        })();
        for account in if commit.is_ok() { retired } else { staged } {
            remove(&account);
        }
        commit
    }

    pub fn delete_detail(id: &str) -> String {
        let linked=Self::load().ok().map_or(0,|s|s.profiles.iter().filter(|p|
            matches!(&p.kind,ProfileKind::Proxmox{server_id:Some(s),..}|ProfileKind::TrueNas{server_id:Some(s),..}|ProfileKind::Unraid{server_id:Some(s),..} if s==id)
        ).count());
        if linked == 0 {
            tr!("This can't be undone.").into()
        } else if linked == 1 {
            tr!("1 linked machine will keep its connection settings. You may need to enter credentials again.").into()
        } else {
            tr!(
                "{} linked machines will keep their connection settings. You may need to enter credentials again.",
                linked
            )
        }
    }

    /// Save a copy of `p` as `name`, with its own copy of its saved secrets.
    /// It reads the Keychain, which may ask: call it off the interface thread.
    pub fn duplicate_profile(p: &Profile, name: String) -> Result<(), String> {
        Self::edit_credentials(|s, changes| {
            if !s.profiles.contains(p) {
                return Err(tr!("Connections changed on disk. Reload and try again.").into());
            }
            let (copy, secrets) = Self::copy_with_secrets(p, name, crate::keychain::try_get_locked)?;
            changes.extend(secrets);
            s.upsert(copy);
            Ok(())
        })
    }

    /// The copy and the secrets it needs under its own accounts: the proxy
    /// password and the credentials of its own Proxmox, TrueNAS or Unraid server. A
    /// denied read stops the copy.
    fn copy_with_secrets(
        p: &Profile,
        name: String,
        read: impl Fn(&str) -> Result<Option<String>, String>,
    ) -> Result<(Profile, SecretChanges), String> {
        let mut copy = p.clone();
        copy.id = new_id("p");
        copy.name = name;
        let mut secrets = SecretChanges::new();
        let own_server = match &p.kind {
            ProfileKind::Proxmox { server_id, .. }
            | ProfileKind::TrueNas { server_id, .. }
            | ProfileKind::Unraid { server_id, .. } => server_id.is_none(),
            _ => false,
        };
        if own_server
            && p.kind.keeps_password()
            && let Some(secret) = read(&p.id)?
        {
            secrets.insert(copy.id.clone(), Some(secret));
        }
        if let ProfileKind::Ssh { proxy, .. } = &mut copy.kind
            && let Some(account) = proxy.keychain_id.take()
            && let Some(password) = read(&account)?
        {
            let own = crate::proxy::keychain_account(&copy.id);
            secrets.insert(own.clone(), Some(password));
            proxy.keychain_id = Some(own);
        }
        Ok((copy, secrets))
    }

    pub fn delete_profile(id: &str) -> Result<(), String> {
        let res = Self::edit_credentials(|s, changes| {
            s.remove_profile(id);
            changes.insert(id.to_owned(), None);
            Ok(())
        });
        if res.is_ok() {
            crate::sftp_panel::delete_profile_checkouts(id);
        }
        res
    }

    /// Load profiles.toml; on first run (NotFound only), import hosts from the old config.toml.
    pub fn load() -> Result<Store, String> {
        match read_catalogue(&path())? {
            Some(store) => Ok((*store).clone()),
            None => {
                let store = Store::import_legacy();
                if !store.profiles.is_empty() {
                    let _ = store.save();
                }
                Ok(store)
            }
        }
    }

    pub fn save(&self) -> Result<(), String> {
        let p = path();
        let text = toml::to_string_pretty(self).map_err(|e| e.to_string())?;
        let res = atomic_write_private(&p, &text);
        forget_catalogue();
        res
    }

    /// Whether a proxy still has an inline password or stale fields in Direct mode.
    pub fn has_inline_proxy_secrets(&self) -> bool {
        self.profiles
            .iter()
            .any(|p| matches!(&p.kind, ProfileKind::Ssh { proxy, .. } if proxy.needs_scrub()))
            || self
                .gateways
                .iter()
                .any(|g| matches!(&g.kind, crate::gateway::GatewayKind::Proxy { proxy } if proxy.needs_scrub()))
    }

    /// Take the passwords out of proxy addresses into `changes`, pointing
    /// each proxy at its Keychain account. An empty password just goes.
    pub(crate) fn move_proxy_secrets(&mut self, changes: &mut SecretChanges) -> usize {
        fn take(owner: &str, proxy: &mut crate::proxy::Proxy, changes: &mut SecretChanges) -> bool {
            if proxy.kind == crate::proxy::ProxyKind::None && proxy.needs_scrub() {
                if proxy.keychain_id.is_some() {
                    changes.insert(crate::proxy::keychain_account(owner), None);
                }
                *proxy = Default::default();
                return true;
            }
            let Some(password) = proxy.inline_password() else {
                return false;
            };
            *proxy = proxy.without_password();
            if !password.is_empty() {
                let account = crate::proxy::keychain_account(owner);
                changes.insert(account.clone(), Some(password));
                proxy.keychain_id = Some(account);
            }
            true
        }
        let mut moved = 0;
        for p in &mut self.profiles {
            if let ProfileKind::Ssh { proxy, .. } = &mut p.kind {
                moved += usize::from(take(&p.id, proxy, changes));
            }
        }
        for g in &mut self.gateways {
            if let crate::gateway::GatewayKind::Proxy { proxy } = &mut g.kind {
                moved += usize::from(take(&g.id, proxy, changes));
            }
        }
        moved
    }

    /// Whether the profile or gateway `owner` still exists.
    fn has_owner(&self, owner: &str) -> bool {
        self.profiles.iter().any(|p| p.id == owner) || self.gateways.iter().any(|g| g.id == owner)
    }

    /// Whether a removed secret's account is still in use, so it gets an
    /// empty revision (and never falls back to a legacy item) instead of
    /// being dropped from the catalogue.
    fn keeps_account(&self, id: &str) -> bool {
        self.profiles.iter().any(|p| {
            p.id == id
                || matches!(&p.kind, ProfileKind::Ssh { proxy, .. } if proxy.keychain_id.as_deref() == Some(id))
        }) || self.gateways.iter().any(|g| {
            (g.kind.in_vm()
                && (id == crate::vmd::password_account(&g.id)
                    || id == crate::vmd::config_account(&g.id)
                    || id == crate::vmd::secrets_account(&g.id)))
                || matches!(&g.kind, crate::gateway::GatewayKind::Proxy { proxy } if proxy.keychain_id.as_deref() == Some(id))
        })
    }

    fn import_legacy() -> Store {
        let mut store = Store::default();
        let Ok(cfg) = crate::config::load() else { return store };
        for h in cfg.hosts {
            let group = h.group.as_ref().map(|g| store.group_id_for(g));
            store.profiles.push(Profile {
                id: new_id("p"),
                name: h.name,
                group,
                color: None,
                login_script: Vec::new(),
                terminal: Default::default(),
                gateway: None,
                kind: ProfileKind::Ssh {
                    host: h.host,
                    port: h.port.unwrap_or(22),
                    port_explicit: false,
                    user: h.user.unwrap_or_default(),
                    auth: AuthMethod::Auto,
                    identity_file: h.identity_file.unwrap_or_default(),
                    proxy_jump: h.proxy_jump.unwrap_or_default(),
                    save_password: false,
                    forwards: Vec::new(),
                    agent_forward: false,
                    x11: false,
                    proxy: Default::default(),
                    shell: String::new(),
                    options: Default::default(),
                },
            });
        }
        store
    }

    /// Saved Proxmox Server/Cluster profiles (for Machine profile linking).
    pub fn proxmox_servers(&self) -> Vec<Profile> {
        self.profiles
            .iter()
            .filter(|p| {
                matches!(
                    p.kind,
                    ProfileKind::Proxmox {
                        mode: crate::proxmox::ProxmoxMode::Server,
                        ..
                    }
                )
            })
            .cloned()
            .collect()
    }

    /// Update learned cluster failover hosts on a saved Proxmox Server profile,
    /// keeping existing manual entries ahead of newly discovered ones. They
    /// get its password, so nothing changes if the profile no longer points at
    /// the `host`, `port` and `gateway` they were learned from.
    pub fn update_proxmox_fallbacks(
        &mut self,
        profile_id: &str,
        (from_host, from_port, from_gateway): (&str, u16, Option<&Gateway>),
        fallbacks: Vec<String>,
    ) -> bool {
        let Some(group) = self.profiles.iter().find(|p| p.id == profile_id).map(|p| &p.group) else {
            return false;
        };
        let route = self.gateway_chain(group.as_deref());
        if !crate::transfer::same_gateway_chain(route.as_ref(), from_gateway, &Default::default()) {
            return false;
        }
        if let Some(p) = self.profiles.iter_mut().find(|p| p.id == profile_id)
            && let ProfileKind::Proxmox {
                host,
                port,
                fallback_hosts,
                ..
            } = &mut p.kind
            && *port == from_port
            && host.trim().eq_ignore_ascii_case(from_host.trim())
        {
            let mut merged: Vec<String> = Vec::new();
            for h in fallback_hosts.iter().chain(fallbacks.iter()) {
                let h = h.trim();
                if !h.is_empty()
                    && !h.eq_ignore_ascii_case(host.trim())
                    && !merged.iter().any(|x| x.eq_ignore_ascii_case(h))
                {
                    merged.push(h.to_string());
                }
            }
            if *fallback_hosts != merged {
                *fallback_hosts = merged;
                return true;
            }
        }
        false
    }

    /// Before deleting a Proxmox Server profile, detach any Machine profiles
    /// referencing it by copying its host/port/auth/user inline so they keep working.
    pub fn detach_proxmox_machines(&mut self, server_id: &str) {
        let srv_info = self.profiles.iter().find(|p| p.id == server_id).and_then(|p| {
            if let ProfileKind::Proxmox {
                host,
                port,
                fallback_hosts,
                auth,
                user,
                ..
            } = &p.kind
            {
                Some((host.clone(), *port, fallback_hosts.clone(), *auth, user.clone()))
            } else {
                None
            }
        });
        let Some((shost, sport, sfallbacks, sauth, suser)) = srv_info else {
            return;
        };
        for p in &mut self.profiles {
            if let ProfileKind::Proxmox {
                server_id: sid,
                host,
                port,
                fallback_hosts,
                auth,
                user,
                ..
            } = &mut p.kind
                && sid.as_deref() == Some(server_id)
            {
                *sid = None;
                if host.is_empty() {
                    *host = shost.clone();
                    *port = sport;
                    *fallback_hosts = sfallbacks.clone();
                    *auth = sauth;
                    *user = suser.clone();
                }
            }
        }
    }

    /// Saved NAS servers. The editor offers only those of the selected kind.
    pub fn nas_servers(&self) -> Vec<Profile> {
        self.profiles
            .iter()
            .filter(|p| {
                matches!(
                    p.kind,
                    ProfileKind::Unraid {
                        mode: crate::nas::NasMode::Server,
                        ..
                    } | ProfileKind::TrueNas {
                        mode: crate::nas::NasMode::Server,
                        ..
                    }
                )
            })
            .cloned()
            .collect()
    }

    /// Mark a Proxmox, TrueNAS or Unraid profile as keeping its secret in the
    /// Keychain; whether it changed.
    pub fn enable_save_password(&mut self, id: &str) -> bool {
        let Some(p) = self.profiles.iter_mut().find(|p| p.id == id) else {
            return false;
        };
        match &mut p.kind {
            ProfileKind::Proxmox { save_password, .. }
            | ProfileKind::TrueNas { save_password, .. }
            | ProfileKind::Unraid { save_password, .. }
                if !*save_password =>
            {
                *save_password = true;
                true
            }
            _ => false,
        }
    }

    /// Before deleting a TrueNAS Server profile, detach the Machine profiles
    /// linked to it by copying its host/port/auth/user inline so they keep working.
    pub fn detach_truenas_machines(&mut self, server_id: &str) {
        let srv_info = self
            .profiles
            .iter()
            .find(|p| p.id == server_id)
            .and_then(|p| match &p.kind {
                ProfileKind::TrueNas {
                    host, port, auth, user, ..
                } => Some((host.clone(), *port, *auth, user.clone())),
                _ => None,
            });
        let Some((shost, sport, sauth, suser)) = srv_info else {
            return;
        };
        for p in &mut self.profiles {
            if let ProfileKind::TrueNas {
                server_id: sid,
                host,
                port,
                auth,
                user,
                ..
            } = &mut p.kind
                && sid.as_deref() == Some(server_id)
            {
                *sid = None;
                if host.is_empty() {
                    *host = shost.clone();
                    *port = sport;
                    *auth = sauth;
                    *user = suser.clone();
                }
            }
        }
    }

    /// A restored or still-open Unraid tab must not pick up a key from
    /// another server if the profile or its route changed in the meantime.
    pub(crate) fn unraid_key_owner(&self, id: &str, target: &crate::nas::NasTarget) -> Option<&Profile> {
        let p = self.profiles.iter().find(|p| p.id == id)?;
        let ProfileKind::Unraid {
            host,
            port,
            server_id: None,
            mode,
            ..
        } = &p.kind
        else {
            return None;
        };
        let route = self.gateway_chain(p.group.as_deref());
        (host.trim().eq_ignore_ascii_case(target.host.trim())
            && *port == target.port
            && (target.server_id.is_none() || *mode == crate::nas::NasMode::Server)
            && crate::transfer::same_gateway_chain(route.as_ref(), target.gateway.as_ref(), &Default::default()))
        .then_some(p)
    }

    /// How a profile opens, resolving gateways and linked server profiles.
    pub fn launch(&self, p: &Profile, ssh: &SshConfig) -> Launch {
        let mut l = p.launch(ssh);
        let mut inherited_group: Option<&str> = None;
        if let Launch::Proxmox(t) = &mut l
            && t.mode == crate::proxmox::ProxmoxMode::Machine
            && let Some(sid) = t.server_id.clone()
            && let Some(srv) = self.profiles.iter().find(|x| x.id == sid)
            && let ProfileKind::Proxmox {
                host,
                port,
                fallback_hosts,
                auth,
                user,
                save_password,
                ..
            } = &srv.kind
        {
            t.host = host.clone();
            t.port = *port;
            t.fallback_hosts = fallback_hosts.clone();
            t.auth = *auth;
            t.user = user.clone();
            t.keychain_id = save_password.then(|| srv.id.clone());
            inherited_group = srv.group.as_deref();
        }
        if let Launch::TrueNas(t) = &mut l
            && t.mode == crate::nas::NasMode::Machine
            && let Some(sid) = t.server_id.clone()
            && let Some(srv) = self.profiles.iter().find(|x| x.id == sid)
            && let ProfileKind::TrueNas {
                host,
                port,
                auth,
                user,
                save_password,
                ..
            } = &srv.kind
        {
            t.host = host.clone();
            t.port = *port;
            t.auth = *auth;
            t.user = user.clone();
            t.keychain_id = save_password.then(|| srv.id.clone());
            inherited_group = srv.group.as_deref();
        }
        if let Launch::Unraid(t) = &mut l
            && t.mode == crate::nas::NasMode::Machine
            && let Some(sid) = &t.server_id
        {
            // A missing or mismatched link must not use a stale inline host or key.
            t.host.clear();
            t.keychain_id = None;
            if let Some(srv) = self.profiles.iter().find(|x| &x.id == sid)
                && let ProfileKind::Unraid {
                    mode: crate::nas::NasMode::Server,
                    host,
                    port,
                    user,
                    ssh_port,
                    save_password,
                    ..
                } = &srv.kind
            {
                t.host = host.clone();
                t.port = *port;
                t.user = user.clone();
                t.ssh_port = *ssh_port;
                t.keychain_id = save_password.then(|| srv.id.clone());
                inherited_group = srv.group.as_deref();
            }
        }
        if p.kind.tag().uses_gateway() {
            let gw = self
                .gateway_chain(p.group.as_deref())
                .or_else(|| inherited_group.and_then(|g| self.gateway_chain(Some(g))));
            let mut gw = gw;
            if let Some(g) = &mut gw {
                g.pin_jumps(ssh);
            }
            l.set_gateway(gw);
        }
        l
    }

    /// True if `id` names a folder or a gateway, the two things others hang from.
    pub fn container_exists(&self, id: &str) -> bool {
        self.groups.iter().any(|g| g.id == id) || self.gateways.iter().any(|g| g.id == id)
    }

    /// What the container `id` hangs from, if that exists (else the root).
    pub fn container_parent(&self, id: &str) -> Option<String> {
        let up = match self.gateways.iter().find(|g| g.id == id) {
            Some(g) => g.group.clone(),
            None => self.groups.iter().find(|g| g.id == id)?.parent.clone(),
        };
        up.filter(|p| self.container_exists(p))
    }

    /// Where an editor may save the profile, gateway or folder `id`, opened
    /// when it was in `opened_in` and with `chosen` as its location. A folder
    /// deleted meanwhile in another window left what it held one level up, so
    /// an item that hadn't been moved follows it there. Any other location
    /// that is gone is refused, as it could stand for a gateway; an item that
    /// already hung from something missing may stay that way.
    pub fn settle_location(
        &self,
        id: &str,
        opened_in: Option<&str>,
        chosen: Option<String>,
    ) -> Result<Option<String>, String> {
        let Some(gone) = chosen.as_deref().filter(|c| !self.container_exists(c)) else {
            return Ok(chosen);
        };
        let now = (self.profiles.iter().find(|p| p.id == id).map(|p| &p.group))
            .or_else(|| self.gateways.iter().find(|g| g.id == id).map(|g| &g.group))
            .or_else(|| self.groups.iter().find(|g| g.id == id).map(|g| &g.parent));
        match now {
            Some(now) if now.as_deref() == Some(gone) => Ok(chosen),
            Some(now) if opened_in == Some(gone) && !is_gateway_id(gone) => Ok(now.clone()),
            _ => Err(tr!("The destination folder or gateway no longer exists.").into()),
        }
    }

    /// Folders and gateways as one list of containers, for the tree pickers
    /// (a gateway shows as a container whose `parent` is its `group`).
    pub fn containers(&self) -> Vec<Group> {
        let mut v = self.groups.clone();
        v.extend(self.gateways.iter().map(|g| Group {
            id: g.id.clone(),
            name: g.name.clone(),
            parent: g.group.clone(),
            gateway: None,
            icon: Some(g.kind.icon()),
        }));
        v
    }

    /// The gateway something in `container` goes out through: the nearest
    /// gateway above it, with `via` set to the next one above that, and so
    /// on. A container id that names nothing gives a `Missing` one, which
    /// refuses to connect instead of going direct: also a folder's, since
    /// nobody knows any more which gateway that folder was behind.
    pub fn gateway_chain(&self, container: Option<&str>) -> Option<Gateway> {
        let mut chain: Vec<Gateway> = Vec::new();
        let mut cur = container.map(str::to_string);
        let mut hops = 0usize;
        while let Some(id) = cur {
            hops += 1;
            if hops > self.groups.len() + self.gateways.len() + 1 {
                return Some(Gateway::missing(&id));
            }
            if let Some(g) = self.gateways.iter().find(|g| g.id == id) {
                chain.push(Gateway { via: None, ..g.clone() });
                cur = g.group.clone();
            } else if let Some(f) = self.groups.iter().find(|g| g.id == id) {
                cur = f.parent.clone();
            } else {
                chain.push(Gateway::missing(&id));
                break;
            }
        }
        let mut via: Option<Box<Gateway>> = None;
        for mut g in chain.into_iter().rev() {
            g.via = via.take();
            via = Some(Box::new(g));
        }
        via.map(|b| *b)
    }

    /// Why some gateway below the folder or gateway `id`, at any depth, can't
    /// go out through what is above it (see [`nesting_problem`]).
    pub fn nesting_problem_below(&self, id: &str) -> Option<String> {
        self.gateways
            .iter()
            .filter(|g| g.id != id && g.group.as_deref().is_some_and(|p| self.is_descendant(p, id)))
            .find_map(|g| nesting_problem(&g.kind, self.gateway_chain(g.group.as_deref()).as_ref()))
    }

    /// Earlier versions chose a gateway in the profile or folder editor; now
    /// what hangs from a gateway goes through it. Each choice becomes a place
    /// in the tree: a folder (outermost first) or profile that chose gateway X
    /// moves under X, and X takes the place of the first one that moves if it
    /// was still at the root. "Direct" choices are dropped.
    pub fn migrate_gateway_choices(&mut self) {
        self.migrate_gateway_choices_of(|_| true);
    }

    /// [`Self::migrate_gateway_choices`] for the items `ours` accepts only:
    /// their choices become places, and a gateway takes a new place only if
    /// it is one of them. An import folds in the choices of its file this
    /// way: a gateway that isn't in the file stays where the user has it,
    /// whatever the file chose, and what chose it goes under it there.
    pub(crate) fn migrate_gateway_choices_of(&mut self, ours: impl Fn(&str) -> bool) {
        let mut placed: std::collections::HashSet<String> = std::collections::HashSet::new();
        // Outermost folders first, so inner ones that chose the same gateway are already under it.
        let mut order: Vec<(usize, String)> = self
            .groups
            .iter()
            .filter(|g| g.gateway.is_some() && ours(&g.id))
            .map(|g| {
                let mut depth = 0;
                let mut cur = g.parent.clone();
                while let Some(p) = cur {
                    depth += 1;
                    if depth > self.groups.len() {
                        break;
                    }
                    cur = self.groups.iter().find(|x| x.id == p).and_then(|x| x.parent.clone());
                }
                (depth, g.id.clone())
            })
            .collect();
        order.sort();
        for (_, fid) in order {
            let Some(choice) = self
                .groups
                .iter_mut()
                .find(|g| g.id == fid)
                .and_then(|g| g.gateway.take())
            else {
                continue;
            };
            let parent = self.groups.iter().find(|g| g.id == fid).and_then(|g| g.parent.clone());
            self.place_under_gateway(&choice, parent, &mut placed, ours(&choice), |s, gw| {
                if let Some(f) = s.groups.iter_mut().find(|g| g.id == fid) {
                    f.parent = Some(gw.to_string());
                }
            });
        }
        for i in 0..self.profiles.len() {
            if !ours(&self.profiles[i].id) {
                continue;
            }
            let Some(choice) = self.profiles[i].gateway.take() else {
                continue;
            };
            let parent = self.profiles[i].group.clone();
            self.place_under_gateway(&choice, parent, &mut placed, ours(&choice), |s, gw| {
                s.profiles[i].group = Some(gw.to_string());
            });
        }
    }

    /// Part of [`Self::migrate_gateway_choices`]: put something that was in
    /// `parent` under gateway `choice`, unless it already goes through it.
    /// The gateway itself only moves when it is `movable`.
    fn place_under_gateway(
        &mut self,
        choice: &str,
        parent: Option<String>,
        placed: &mut std::collections::HashSet<String>,
        movable: bool,
        apply: impl FnOnce(&mut Self, &str),
    ) {
        if choice == crate::gateway::DIRECT || self.gateway_chain(parent.as_deref()).is_some_and(|g| g.id == choice) {
            return;
        }
        let exists = self.gateways.iter().any(|g| g.id == choice);
        if exists && movable && placed.insert(choice.to_string()) {
            let at_root = self.gateways.iter().any(|g| g.id == choice && g.group.is_none());
            if at_root
                && parent.as_deref().is_none_or(|p| !self.is_descendant(p, choice))
                && let Some(g) = self.gateways.iter_mut().find(|g| g.id == choice)
            {
                g.group = parent;
            }
        }
        apply(self, choice);
    }

    pub fn upsert_gateway(&mut self, g: Gateway) {
        match self.gateways.iter_mut().find(|x| x.id == g.id) {
            Some(x) => *x = g,
            None => self.gateways.push(g),
        }
    }

    /// Delete a gateway; what hung from it moves up to its parent, and
    /// choices of earlier versions that named it are dropped.
    pub fn remove_gateway(&mut self, id: &str) {
        let parent = self.gateways.iter().find(|g| g.id == id).and_then(|g| g.group.clone());
        self.gateways.retain(|g| g.id != id);
        for account in [
            crate::vmd::config_account(id),
            crate::vmd::password_account(id),
            crate::vmd::secrets_account(id),
        ] {
            self.credential_slots.remove(&account);
        }
        for p in &mut self.profiles {
            if p.gateway.as_deref() == Some(id) {
                p.gateway = None;
            }
            if p.group.as_deref() == Some(id) {
                p.group = parent.clone();
            }
        }
        for g in &mut self.groups {
            if g.gateway.as_deref() == Some(id) {
                g.gateway = None;
            }
            if g.parent.as_deref() == Some(id) {
                g.parent = parent.clone();
            }
        }
        for g in &mut self.gateways {
            if g.group.as_deref() == Some(id) {
                g.group = parent.clone();
            }
        }
    }

    /// Id of the root folder with this name, creating it if needed.
    pub fn group_id_for(&mut self, name: &str) -> String {
        if let Some(g) = self.groups.iter().find(|g| g.parent.is_none() && g.name == name) {
            return g.id.clone();
        }
        self.create_folder(name, None)
    }

    /// Create a new folder (root or subfolder).
    pub fn create_folder(&mut self, name: &str, parent: Option<String>) -> String {
        let valid_parent = parent.filter(|pid| self.container_exists(pid));
        let id = new_id("g");
        self.groups.push(Group {
            id: id.clone(),
            name: name.to_string(),
            parent: valid_parent,
            gateway: None,
            icon: None,
        });
        id
    }

    /// True if `candidate` equals `ancestor` or sits somewhere inside
    /// `ancestor` (folders and gateways alike).
    pub fn is_descendant(&self, candidate: &str, ancestor: &str) -> bool {
        let mut cur = Some(candidate.to_string());
        let mut hops = 0usize;
        while let Some(id) = cur {
            if id == ancestor {
                return true;
            }
            hops += 1;
            if hops > self.groups.len() + self.gateways.len() {
                break;
            }
            cur = self.container_parent(&id);
        }
        false
    }

    /// Full path label for a folder or gateway, e.g. "Producción / VPN / Web".
    pub fn folder_path(&self, id: &str) -> String {
        let mut parts = Vec::new();
        let mut cur = Some(id.to_string());
        let mut hops = 0usize;
        while let Some(cid) = cur {
            let name = match self.groups.iter().find(|g| g.id == cid) {
                Some(g) => g.name.clone(),
                None => match self.gateways.iter().find(|g| g.id == cid) {
                    Some(g) => g.name.clone(),
                    None => break,
                },
            };
            parts.push(name);
            hops += 1;
            if hops > self.groups.len() + self.gateways.len() {
                break;
            }
            cur = self.container_parent(&cid);
        }
        parts.reverse();
        parts.join(" / ")
    }

    /// Depth-first list of all folders as `(folder, depth)`. Orphaned folders attach to root.
    #[cfg(test)]
    pub fn ordered_folders(&self) -> Vec<(Group, usize)> {
        let ids: std::collections::HashSet<&str> = self.groups.iter().map(|g| g.id.as_str()).collect();
        let mut visited = std::collections::HashSet::new();
        let mut out = Vec::with_capacity(self.groups.len());

        fn walk(
            groups: &[Group],
            ids: &std::collections::HashSet<&str>,
            parent: Option<&str>,
            depth: usize,
            visited: &mut std::collections::HashSet<String>,
            out: &mut Vec<(Group, usize)>,
        ) {
            for g in groups {
                let eff_parent = g.parent.as_deref().filter(|p| ids.contains(p));
                if eff_parent == parent && visited.insert(g.id.clone()) {
                    out.push((g.clone(), depth));
                    walk(groups, ids, Some(g.id.as_str()), depth + 1, visited, out);
                }
            }
        }

        walk(&self.groups, &ids, None, 0, &mut visited, &mut out);
        // Any cycle-trapped folders still show up at root instead of vanishing.
        for g in &self.groups {
            if visited.insert(g.id.clone()) {
                out.push((g.clone(), 0));
            }
        }
        out
    }

    /// Move a profile into the folder or gateway `target` (or the root when `None`).
    pub fn move_profile(&mut self, profile_id: &str, target: Option<String>) -> Result<bool, String> {
        if let Some(t) = &target
            && !self.container_exists(t)
        {
            return Err(tr!("The destination folder or gateway no longer exists.").into());
        }
        let valid_target = target;
        let through_gateway = self.gateway_chain(valid_target.as_deref()).is_some();
        let Some(p) = self.profiles.iter_mut().find(|p| p.id == profile_id) else {
            return Ok(false);
        };
        if p.group == valid_target {
            return Ok(false);
        }
        if through_gateway && !p.kind.tag().uses_gateway() {
            return Err(tr!(
                "“{}” can't go inside a gateway: it isn't a remote connection.",
                p.name
            ));
        }
        p.group = valid_target;
        Ok(true)
    }

    /// Move a gateway into the folder or gateway `target` (or the root when `None`).
    pub fn move_gateway(&mut self, gateway_id: &str, target: Option<String>) -> Result<bool, String> {
        if let Some(t) = &target
            && !self.container_exists(t)
        {
            return Err(tr!("The destination folder or gateway no longer exists.").into());
        }
        let valid_target = target;
        if let Some(t) = &valid_target
            && self.is_descendant(t, gateway_id)
        {
            return Err(tr!("You can't move a gateway into itself.").into());
        }
        let outer = self.gateway_chain(valid_target.as_deref());
        let Some(g_kind) = self
            .gateways
            .iter()
            .find(|g| g.id == gateway_id)
            .map(|g| g.kind.clone())
        else {
            return Ok(false);
        };
        if let Some(why) = nesting_problem(&g_kind, outer.as_ref()) {
            return Err(why);
        }
        if outer.is_some() {
            // What hangs from it goes out through it and the target's chain.
            let mut moved = self.clone();
            if let Some(g) = moved.gateways.iter_mut().find(|g| g.id == gateway_id) {
                g.group = valid_target.clone();
            }
            if let Some(why) = moved.nesting_problem_below(gateway_id) {
                return Err(why);
            }
        }
        let Some(g) = self.gateways.iter_mut().find(|g| g.id == gateway_id) else {
            return Ok(false);
        };
        if g.group == valid_target {
            return Ok(false);
        }
        g.group = valid_target;
        Ok(true)
    }

    /// Move a folder under the folder or gateway `target_parent` (or the
    /// root when `None`), guarding against cycles.
    pub fn move_folder(&mut self, folder_id: &str, target_parent: Option<String>) -> Result<bool, String> {
        if let Some(pid) = &target_parent
            && !self.container_exists(pid)
        {
            return Err(tr!("The destination folder or gateway no longer exists.").into());
        }
        let valid_parent = target_parent;
        if let Some(ref pid) = valid_parent
            && self.is_descendant(pid, folder_id)
        {
            return Err(tr!("You can't move a folder into itself.").into());
        }
        let Some(name) = self.groups.iter().find(|g| g.id == folder_id).map(|g| g.name.clone()) else {
            return Ok(false);
        };
        if self
            .groups
            .iter()
            .any(|g| g.id != folder_id && g.parent == valid_parent && g.name == name)
        {
            return Err(tr!("There is already a folder “{name}” there.", name = name));
        }
        if valid_parent.is_some() && self.gateway_chain(valid_parent.as_deref()).is_some() {
            if let Some(p) = self.profiles.iter().find(|p| {
                !p.kind.tag().uses_gateway() && p.group.as_deref().is_some_and(|g| self.is_descendant(g, folder_id))
            }) {
                return Err(tr!(
                    "“{}” can't go inside a gateway: it isn't a remote connection.",
                    p.name
                ));
            }
            let mut moved = self.clone();
            if let Some(g) = moved.groups.iter_mut().find(|g| g.id == folder_id) {
                g.parent = valid_parent.clone();
            }
            if let Some(why) = moved.nesting_problem_below(folder_id) {
                return Err(why);
            }
        }
        if let Some(g) = self.groups.iter_mut().find(|g| g.id == folder_id) {
            if g.parent == valid_parent {
                return Ok(false);
            }
            g.parent = valid_parent;
            return Ok(true);
        }
        Ok(false)
    }

    pub fn upsert(&mut self, p: Profile) {
        match self.profiles.iter_mut().find(|x| x.id == p.id) {
            Some(x) => *x = p,
            None => self.profiles.push(p),
        }
    }

    pub fn remove_profile(&mut self, id: &str) {
        let parent = self.profiles.iter().find(|x| x.id == id).and_then(|x| x.group.clone());
        if self.gateway_chain(parent.as_deref()).is_some() {
            for i in 0..self.profiles.len() {
                let p = &self.profiles[i];
                if matches!(&p.kind,ProfileKind::Proxmox{server_id:Some(s),..}|ProfileKind::TrueNas{server_id:Some(s),..}|ProfileKind::Unraid{server_id:Some(s),..} if s==id)
                    && self.gateway_chain(p.group.as_deref()).is_none()
                {
                    self.profiles[i].group = parent.clone();
                }
            }
        }
        self.detach_proxmox_machines(id);
        self.detach_truenas_machines(id);
        if let Some(server) = self
            .profiles
            .iter()
            .find(|p| p.id == id && p.kind.tag() == KindTag::Unraid)
            .cloned()
        {
            for machine in &mut self.profiles {
                if matches!(&machine.kind,ProfileKind::Unraid{server_id:Some(s),..} if s==id) {
                    crate::transfer::unlink(machine, &server);
                }
            }
        }
        self.profiles.retain(|p| p.id != id);
    }

    /// Delete a folder; its direct profiles, gateways and subfolders move up to its parent folder.
    pub fn remove_group(&mut self, id: &str) {
        let parent = self.groups.iter().find(|g| g.id == id).and_then(|g| g.parent.clone());
        self.groups.retain(|g| g.id != id);
        for g in &mut self.groups {
            if g.parent.as_deref() == Some(id) {
                g.parent = parent.clone();
            }
        }
        for p in &mut self.profiles {
            if p.group.as_deref() == Some(id) {
                p.group = parent.clone();
            }
        }
        for g in &mut self.gateways {
            if g.group.as_deref() == Some(id) {
                g.group = parent.clone();
            }
        }
    }
}

/// Serial devices present right now (macOS call-out devices).
pub fn serial_devices() -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir("/dev")
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().to_string())
        .filter(|n| n.starts_with("cu.") && !n.contains("Bluetooth-Incoming") && n != "cu.debug-console")
        .map(|n| format!("/dev/{n}"))
        .collect();
    v.sort();
    v
}

/// Shells installed on this Mac (priority order: `$SHELL`, common macOS/Homebrew shells, `/etc/shells`).
pub fn available_shells() -> Vec<String> {
    let mut out = Vec::new();
    let mut push = |p: &str| {
        let p = p.trim();
        if !p.is_empty() && std::path::Path::new(p).is_file() && !out.iter().any(|x: &String| x == p) {
            out.push(p.to_string());
        }
    };
    if let Ok(sh) = std::env::var("SHELL") {
        push(&sh);
    }
    for common in [
        "/bin/zsh",
        "/bin/bash",
        "/bin/sh",
        "/opt/homebrew/bin/zsh",
        "/opt/homebrew/bin/bash",
        "/opt/homebrew/bin/fish",
        "/opt/homebrew/bin/nu",
        "/opt/homebrew/bin/pwsh",
        "/usr/local/bin/zsh",
        "/usr/local/bin/bash",
        "/usr/local/bin/fish",
        "/usr/local/bin/nu",
        "/usr/local/bin/pwsh",
    ] {
        push(common);
    }
    if let Ok(text) = std::fs::read_to_string("/etc/shells") {
        for line in text.lines() {
            let line = line.trim();
            if !line.is_empty() && !line.starts_with('#') {
                push(line);
            }
        }
    }
    out
}

/// Short display name for a shell path (e.g. `"/bin/zsh"` -> `"zsh"`).
pub fn shell_short_name(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return "shell".into();
    }
    trimmed
        .rsplit('/')
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or(trimmed)
        .to_string()
}

/// Compact chip label for a shell path, disambiguating duplicate basenames (e.g. Homebrew vs `/bin`).
pub fn shell_chip_label(path: &str, all: &[String]) -> String {
    let name = shell_short_name(path);
    let dup = all.iter().filter(|p| shell_short_name(p) == name).count() > 1;
    if !dup || path.starts_with("/bin/") || path.starts_with("/usr/bin/") {
        return name;
    }
    if path.starts_with("/opt/homebrew/") {
        format!("{name} (Homebrew)")
    } else if path.starts_with("/usr/local/") {
        format!("{name} (local)")
    } else {
        path.to_string()
    }
}

/// True if the binary is a standard interactive shell accepting `-l` for login mode.
pub fn is_login_shell_bin(path: &str) -> bool {
    matches!(
        shell_short_name(path).as_str(),
        "zsh" | "bash" | "sh" | "fish" | "dash" | "ksh" | "csh" | "tcsh" | "nu"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn launch_addresses() {
        let ssh = |user: &str, host: &str, port| {
            Launch::Ssh(SshTarget {
                user: user.into(),
                host: host.into(),
                port,
                ..Default::default()
            })
        };
        assert_eq!(ssh("ana", "web.lan", 22).address(), "ana@web.lan");
        assert_eq!(ssh("ana", "web.lan", 2222).address(), "ana@web.lan:2222");
        assert_eq!(ssh("", "10.0.0.1", 22).address(), "10.0.0.1");
        assert_eq!(ssh("root", "fe80::1", 2200).address(), "root@[fe80::1]:2200");

        let telnet = |port| Launch::Telnet {
            host: "router".into(),
            port,
            options: Default::default(),
            gateway: None,
        };
        assert_eq!(telnet(23).address(), "router");
        assert_eq!(telnet(2323).address(), "router:2323");

        let serial = Launch::Serial {
            device: "/dev/cu.usbserial".into(),
            baud: 115_200,
            options: Default::default(),
        };
        assert_eq!(serial.address(), "/dev/cu.usbserial · 115200");

        let vnc = |user: &str, port| {
            Launch::Vnc(crate::vnc_client::VncTarget {
                tunnel_route: None,
                host: "mac.lan".into(),
                port,
                user: user.into(),
                keychain_id: None,
                name: None,
                options: Default::default(),
                gateway: None,
            })
        };
        assert_eq!(vnc("", 5900).address(), "mac.lan");
        assert_eq!(vnc("ana", 5901).address(), "ana@mac.lan:5901");

        let rdp = |user: &str, port| {
            Launch::Rdp(crate::rdp_client::RdpTarget {
                host: "win.lan".into(),
                port,
                user: user.into(),
                domain: String::new(),
                keychain_id: None,
                name: None,
                options: Default::default(),
                gateway: None,
            })
        };
        assert_eq!(rdp("admin", 3389).address(), "admin@win.lan");
        assert_eq!(rdp("", 3390).address(), "win.lan:3390");

        use crate::proxmox::{ProxmoxMode, ProxmoxTarget, ResourceKind};
        let pve = |mode, port, node: &str, resource, vmid| {
            Launch::Proxmox(ProxmoxTarget {
                mode,
                host: "pve.lan".into(),
                port,
                node: node.into(),
                resource,
                vmid,
                ..Default::default()
            })
        };
        assert_eq!(
            pve(ProxmoxMode::Server, 8006, "", ResourceKind::Qemu, None).address(),
            "pve.lan"
        );
        assert_eq!(
            pve(ProxmoxMode::Server, 8443, "pve1", ResourceKind::Qemu, Some(101)).address(),
            "pve.lan:8443"
        );
        assert_eq!(
            pve(ProxmoxMode::Machine, 8006, "pve1", ResourceKind::Qemu, Some(101)).address(),
            "pve.lan · pve1/101"
        );
        assert_eq!(
            pve(ProxmoxMode::Machine, 8006, "pve1", ResourceKind::Node, None).address(),
            "pve.lan · pve1"
        );

        let local = |shell: Option<&str>| {
            Launch::Local(LocalOpts {
                shell: shell.map(str::to_string),
                ..Default::default()
            })
        };
        assert_eq!(
            local(Some("/opt/homebrew/bin/fish")).address(),
            "/opt/homebrew/bin/fish"
        );
        assert_eq!(local(None).address(), crate::settings::effective_default_shell());
        assert_eq!(local(Some("  ")).address(), crate::settings::effective_default_shell());
    }

    #[test]
    fn roundtrip_all_kinds() {
        let mut s = Store::default();
        let g = s.group_id_for("Producción");
        s.profiles = vec![
            Profile {
                id: "a".into(),
                name: "zsh login".into(),
                group: None,
                color: Some("blue".into()),
                login_script: Vec::new(),
                terminal: Default::default(),
                gateway: None,
                kind: ProfileKind::Local {
                    shell: "/bin/zsh".into(),
                    args: vec!["-l".into()],
                    cwd: "~/src".into(),
                    env: BTreeMap::from([("FOO".into(), "1".into())]),
                    options: LocalOptions {
                        startup_command: "htop".into(),
                        on_exit: OnExit::Keep,
                        ..Default::default()
                    },
                },
            },
            Profile {
                id: "b".into(),
                name: "Web ñ".into(),
                group: Some(g.clone()),
                color: None,
                login_script: vec![crate::script::Step {
                    secret: None,
                    expect: "/\\$ $/".into(),
                    send: "sudo -i".into(),
                }],
                terminal: crate::term_options::TermOptions {
                    theme: "Nord".into(),
                    font_size: 15.0,
                    log: true,
                    highlights: vec!["error".into()],
                    ..Default::default()
                },
                gateway: Some("gw1".into()),
                kind: ProfileKind::Ssh {
                    host: "web1".into(),
                    port: 2222,
                    port_explicit: false,
                    user: "deploy".into(),
                    auth: AuthMethod::Password,
                    identity_file: String::new(),
                    proxy_jump: "bastion".into(),
                    save_password: true,
                    forwards: vec![crate::forward::Forward {
                        kind: crate::forward::ForwardKind::Dynamic,
                        spec: "1080".into(),
                    }],
                    agent_forward: true,
                    x11: true,
                    proxy: crate::proxy::Proxy {
                        kind: crate::proxy::ProxyKind::Http,
                        value: "p:3128".into(),
                        ..Default::default()
                    },
                    shell: "zsh".into(),
                    options: crate::ssh::SshOptions {
                        keepalive_secs: 60,
                        auto_reconnect: true,
                        env: [("EDITOR".to_string(), "vim".to_string())].into(),
                        ..Default::default()
                    },
                },
            },
            Profile {
                id: "c".into(),
                name: "Router".into(),
                group: Some(g),
                color: None,
                login_script: Vec::new(),
                terminal: Default::default(),
                gateway: None,
                kind: ProfileKind::Telnet {
                    host: "192.168.1.1".into(),
                    port: 23,
                    options: crate::telnet::TelnetOptions {
                        enter: crate::telnet::Enter::CrLf,
                        raw: true,
                        ..Default::default()
                    },
                },
            },
            Profile {
                id: "d".into(),
                name: "Arduino".into(),
                group: None,
                color: None,
                login_script: Vec::new(),
                terminal: Default::default(),
                gateway: None,
                kind: ProfileKind::Serial {
                    device: "/dev/cu.usbmodem1".into(),
                    baud: 9600,
                    options: crate::serial::SerialOptions {
                        parity: crate::serial::Parity::Even,
                        data_bits: 7,
                        ..Default::default()
                    },
                },
            },
        ];
        let text = toml::to_string_pretty(&s).unwrap();
        let back: Store = toml::from_str(&text).unwrap();
        assert_eq!(back, s, "{text}");
    }

    fn telnet(id: &str, group: Option<String>, gateway: Option<&str>) -> Profile {
        Profile {
            id: id.into(),
            name: id.into(),
            group,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: gateway.map(str::to_string),
            kind: ProfileKind::Telnet {
                host: "10.0.0.5".into(),
                port: 23,
                options: Default::default(),
            },
        }
    }

    fn gw(id: &str, group: Option<&str>) -> crate::gateway::Gateway {
        crate::gateway::Gateway {
            id: id.into(),
            name: format!("GW {id}"),
            group: group.map(str::to_string),
            ..crate::gateway::Gateway::new_socks5()
        }
    }

    /// A connection goes out through the nearest gateway above it, which
    /// goes out through the next one above, folders in between or not.
    #[test]
    fn gateway_chain_follows_the_tree() {
        let mut s = Store::default();
        let top = s.create_folder("Cliente A", None);
        s.upsert_gateway(gw("gwjump", Some(&top)));
        let inner = s.create_folder("Detrás del salto", Some("gwjump".into()));
        s.upsert_gateway(gw("gwproxy", Some(&inner)));
        let ssh = SshConfig::default();
        let chain = |s: &Store, p: &Profile| -> Vec<String> {
            let mut v = Vec::new();
            let mut g = s.launch(p, &ssh).gateway().cloned();
            while let Some(x) = g {
                v.push(x.id.clone());
                g = x.via.map(|b| *b);
            }
            v
        };
        assert!(chain(&s, &telnet("p0", Some(top.clone()), None)).is_empty());
        assert_eq!(chain(&s, &telnet("p1", Some(inner.clone()), None)), ["gwjump"]);
        assert_eq!(
            chain(&s, &telnet("p2", Some("gwproxy".into()), None)),
            ["gwproxy", "gwjump"]
        );
        assert_eq!(
            s.folder_path("gwproxy"),
            "Cliente A / GW gwjump / Detrás del salto / GW gwproxy"
        );
        // A gateway that is gone refuses to connect instead of going direct.
        let gone = s.launch(&telnet("p3", Some("gwzz".into()), None), &ssh);
        assert_eq!(gone.gateway().unwrap().kind, crate::gateway::GatewayKind::Missing);
        // Local shells never use one, and cannot be moved under one.
        let mut local = Profile::new_local(Some(inner.clone()));
        assert!(s.launch(&local, &ssh).gateway().is_none());
        local.group = None;
        s.profiles.push(local.clone());
        assert!(s.move_profile(&local.id, Some("gwjump".into())).is_err());
        assert!(s.move_profile(&local.id, Some(top.clone())).unwrap());
        // No cycles, and a VPN only goes inside VPNs of the VM.
        assert!(s.move_gateway("gwjump", Some("gwproxy".into())).is_err());
        s.upsert_gateway(crate::gateway::Gateway {
            kind: crate::gateway::GatewayKind::Wireguard {},
            ..gw("gwvpn", None)
        });
        assert!(s.move_gateway("gwvpn", Some(inner.clone())).is_err());
        assert!(s.move_gateway("gwvpn", Some(top.clone())).unwrap());
        s.upsert_gateway(crate::gateway::Gateway {
            kind: crate::gateway::GatewayKind::Wireguard {},
            ..gw("gwvpn2", None)
        });
        assert!(s.move_gateway("gwvpn2", Some("gwvpn".into())).unwrap());
        assert_eq!(
            s.gateway_chain(Some("gwvpn2")).unwrap().route_label(),
            "GW gwvpn → GW gwvpn2"
        );
        // Moving the outer one under a proxy would put the inner one there too.
        s.upsert_gateway(gw("gwhost", None));
        assert!(s.move_gateway("gwvpn", Some("gwhost".into())).is_err());
        // Nor can a jump host go between them.
        assert!(s.move_gateway("gwhost", Some("gwvpn".into())).unwrap());
        assert!(s.move_gateway("gwvpn2", Some("gwhost".into())).is_err());
    }

    /// Gateway and profile choices of earlier versions become places in the tree.
    #[test]
    fn migrates_gateway_choices() {
        let mut s = Store::default();
        s.upsert_gateway(gw("gwa", None));
        s.upsert_gateway(gw("gwb", None));
        let top = s.create_folder("Cliente A", None);
        let sub = s.create_folder("Routers", Some(top.clone()));
        let other = s.create_folder("Otros", None);
        s.groups.iter_mut().find(|g| g.id == top).unwrap().gateway = Some("gwa".into());
        s.groups.iter_mut().find(|g| g.id == sub).unwrap().gateway = Some("gwa".into());
        s.groups.iter_mut().find(|g| g.id == other).unwrap().gateway = Some(crate::gateway::DIRECT.into());
        s.profiles.push(telnet("p1", Some(sub.clone()), None));
        s.profiles.push(telnet("p2", Some(sub.clone()), Some("gwb")));
        s.profiles.push(telnet("p3", None, Some("gwa")));
        s.migrate_gateway_choices();
        let ssh = SshConfig::default();
        let via = |s: &Store, id: &str| {
            let p = s.profiles.iter().find(|p| p.id == id).unwrap();
            s.launch(p, &ssh).gateway().map(|g| g.id.clone())
        };
        // The gateway takes the folder's place, and the folder moves under it.
        assert_eq!(s.gateways[0].group, None);
        assert_eq!(
            s.groups.iter().find(|g| g.id == top).unwrap().parent.as_deref(),
            Some("gwa")
        );
        // The subfolder already went through it, so it stays where it was.
        assert_eq!(
            s.groups.iter().find(|g| g.id == sub).unwrap().parent.as_deref(),
            Some(top.as_str())
        );
        assert_eq!(via(&s, "p1").as_deref(), Some("gwa"));
        // A profile's own choice: gwb takes its place, and it moves under gwb.
        assert_eq!(s.gateways[1].group.as_deref(), Some(sub.as_str()));
        assert_eq!(via(&s, "p2").as_deref(), Some("gwb"));
        assert_eq!(via(&s, "p3").as_deref(), Some("gwa"));
        assert!(s.groups.iter().all(|g| g.gateway.is_none()) && s.profiles.iter().all(|p| p.gateway.is_none()));
        // Running it again changes nothing.
        let once = s.clone();
        s.migrate_gateway_choices();
        assert_eq!(s, once);
    }

    /// For some items only (an import's): their choices become places, a
    /// gateway that isn't one of them never moves, and nobody else's choice
    /// is touched.
    #[test]
    fn migrating_the_choices_of_some_items_leaves_the_rest_alone() {
        let mut s = Store::default();
        s.upsert_gateway(gw("gwmine", None));
        s.upsert_gateway(gw("gwtheirs", None));
        let mine = s.create_folder("Mine", None);
        let theirs = s.create_folder("Theirs", None);
        let inner = s.create_folder("Inner", Some(theirs.clone()));
        s.groups.iter_mut().find(|g| g.id == mine).unwrap().gateway = Some("gwtheirs".into());
        s.groups.iter_mut().find(|g| g.id == inner).unwrap().gateway = Some("gwmine".into());
        s.profiles.push(telnet("p1", Some(theirs.clone()), Some("gwtheirs")));
        s.profiles.push(telnet("p2", Some(mine.clone()), Some("gwmine")));
        let before = s.clone();
        let ours = [theirs.as_str(), inner.as_str(), "gwtheirs", "p1"];
        s.migrate_gateway_choices_of(|id| ours.contains(&id));
        let folder = |s: &Store, id: &str| s.groups.iter().find(|g| g.id == id).unwrap().clone();
        // What isn't theirs is as it was, pending choice included.
        assert_eq!(s.gateways[0], before.gateways[0]);
        assert_eq!(folder(&s, &mine), folder(&before, &mine));
        assert_eq!(s.profiles[1], before.profiles[1]);
        // Their folder goes under my gateway, where I have it.
        assert_eq!(folder(&s, &inner).parent.as_deref(), Some("gwmine"));
        // Their own gateway takes the place of what chose it.
        assert_eq!(s.gateways[1].group.as_deref(), Some(theirs.as_str()));
        assert_eq!(s.profiles[0].group.as_deref(), Some("gwtheirs"));
        assert_eq!(s.profiles[0].gateway, None);
    }

    /// Deleting a gateway or a folder hands what hung from it to its parent.
    #[test]
    fn removing_containers_moves_children_up() {
        let mut s = Store::default();
        let top = s.create_folder("Cliente A", None);
        s.upsert_gateway(gw("gwa", Some(&top)));
        let f = s.create_folder("Web", Some("gwa".into()));
        s.upsert_gateway(gw("gwb", Some("gwa")));
        s.profiles.push(telnet("p1", Some("gwa".into()), None));
        s.remove_gateway("gwa");
        assert_eq!(
            s.groups.iter().find(|g| g.id == f).unwrap().parent.as_deref(),
            Some(top.as_str())
        );
        assert_eq!(s.gateways[0].group.as_deref(), Some(top.as_str()));
        assert_eq!(s.profiles[0].group.as_deref(), Some(top.as_str()));
        s.remove_group(&top);
        assert_eq!(s.gateways[0].group, None);
        // Saved and loaded back intact.
        let text = toml::to_string_pretty(&s).unwrap();
        let back: Store = toml::from_str(&text).unwrap();
        assert_eq!(back, s, "{text}");
    }

    /// Open tabs are saved with their gateway (session.toml) and come back with it.
    #[test]
    fn launch_with_gateway_roundtrip() {
        #[derive(Serialize, Deserialize, PartialEq, Debug)]
        struct W {
            panes: Vec<Launch>,
        }
        let gw = crate::gateway::Gateway {
            id: "gwa".into(),
            name: "Cliente A".into(),
            ..crate::gateway::Gateway::new_socks5()
        };
        let mut ssh = Launch::Ssh(SshTarget {
            host: "10.0.0.5".into(),
            port: 22,
            user: "ana".into(),
            ..Default::default()
        });
        ssh.set_gateway(Some(gw.clone()));
        let mut telnet = telnet("t", None, None).launch(&SshConfig::default());
        telnet.set_gateway(Some(gw.clone()));
        let w = W {
            panes: vec![ssh, telnet, Launch::local()],
        };
        let text = toml::to_string_pretty(&w).unwrap();
        let back: W = toml::from_str(&text).unwrap();
        assert_eq!(back, w, "{text}");
        assert_eq!(back.panes[0].gateway(), Some(&gw));
    }

    #[test]
    fn old_files_have_no_gateways() {
        let s: Store = toml::from_str(
            r#"
[[groups]]
id = "g"
name = "Lab"

[[profiles]]
id = "x"
name = "min"
group = "g"
type = "telnet"
host = "h"
"#,
        )
        .unwrap();
        assert!(s.gateways.is_empty());
        assert_eq!(s.groups[0].gateway, None);
        assert_eq!(s.profiles[0].gateway, None);
        let text = toml::to_string_pretty(&s).unwrap();
        assert!(!text.contains("gateway"), "{text}");
    }

    #[test]
    fn defaults_when_missing() {
        let s: Store = toml::from_str(
            r#"
[[profiles]]
id = "x"
name = "min"
type = "ssh"
host = "h"
"#,
        )
        .unwrap();
        match &s.profiles[0].kind {
            ProfileKind::Ssh { port, auth, .. } => assert_eq!((*port, *auth), (22, AuthMethod::Auto)),
            k => panic!("{k:?}"),
        }
    }

    #[test]
    fn remove_group_ungroups_profiles() {
        let mut s = Store::default();
        let g = s.group_id_for("Lab");
        s.profiles.push(Profile {
            id: "p".into(),
            name: "x".into(),
            group: Some(g.clone()),
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind: ProfileKind::Telnet {
                host: "h".into(),
                port: 23,
                options: Default::default(),
            },
        });
        s.remove_group(&g);
        assert!(s.groups.is_empty());
        assert_eq!(s.profiles[0].group, None);
    }

    #[test]
    fn ssh_profile_to_target() {
        let p = Profile {
            id: "pid".into(),
            name: "Web".into(),
            group: None,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind: ProfileKind::Ssh {
                host: "10.0.0.5".into(),
                port: 2200,
                port_explicit: false,
                user: "ana".into(),
                auth: AuthMethod::Key,
                identity_file: "/k".into(),
                proxy_jump: String::new(),
                save_password: true,
                forwards: Vec::new(),
                agent_forward: false,
                x11: false,
                proxy: Default::default(),
                shell: "zsh".into(),
                options: Default::default(),
            },
        };
        let Launch::Ssh(t) = p.launch(&SshConfig::default()) else {
            panic!()
        };
        assert_eq!((t.host.as_str(), t.port, t.user.as_str()), ("10.0.0.5", 2200, "ana"));
        assert_eq!(t.identity_files[0], PathBuf::from("/k"));
        assert_eq!(t.keychain_id.as_deref(), Some("pid"));
        assert_eq!(t.shell.as_deref(), Some("zsh"));
        assert_eq!(t.label(), "Web");
    }

    #[test]
    fn nested_folders_tree_and_cycle_guard() {
        let mut s = Store::default();
        let prod = s.create_folder("Producción", None);
        let eu = s.create_folder("Europa", Some(prod.clone()));
        let web = s.create_folder("Web", Some(eu.clone()));
        assert_eq!(s.folder_path(&web), "Producción / Europa / Web");

        let ordered: Vec<(String, usize)> = s.ordered_folders().into_iter().map(|(g, d)| (g.name, d)).collect();
        assert_eq!(
            ordered,
            vec![("Producción".into(), 0), ("Europa".into(), 1), ("Web".into(), 2)]
        );
        // Moving a folder into its own descendant must be rejected.
        assert!(s.move_folder(&prod, Some(web.clone())).is_err());

        // Deleting an intermediate folder promotes both its subfolders and profiles to its parent.
        s.profiles.push(Profile {
            id: "p1".into(),
            name: "eu-1".into(),
            group: Some(eu.clone()),
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind: ProfileKind::Telnet {
                host: "h".into(),
                port: 23,
                options: Default::default(),
            },
        });
        s.remove_group(&eu);
        assert_eq!(s.folder_path(&web), "Producción / Web");
        assert_eq!(s.profiles[0].group.as_deref(), Some(prod.as_str()));
    }

    #[test]
    fn shell_helpers_and_detection() {
        assert_eq!(shell_short_name("/bin/zsh"), "zsh");
        assert_eq!(shell_short_name("/opt/homebrew/bin/fish"), "fish");
        assert!(is_login_shell_bin("/bin/sh"));
        assert!(is_login_shell_bin("/opt/homebrew/bin/fish"));
        assert!(!is_login_shell_bin("/usr/bin/python3"));

        let list = vec!["/bin/zsh".into(), "/opt/homebrew/bin/zsh".into(), "/bin/sh".into()];
        assert_eq!(shell_chip_label("/bin/zsh", &list), "zsh");
        assert_eq!(shell_chip_label("/opt/homebrew/bin/zsh", &list), "zsh (Homebrew)");
        assert_eq!(shell_chip_label("/bin/sh", &list), "sh");

        let detected = available_shells();
        assert!(detected.iter().any(|s| s == "/bin/sh"));
    }

    #[test]
    fn proxmox_profile_roundtrip_and_launch() {
        let mut s = Store::default();
        s.profiles.push(Profile {
            id: "pve-srv".into(),
            name: "Homelab Cluster".into(),
            group: None,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind: ProfileKind::Proxmox {
                mode: crate::proxmox::ProxmoxMode::Server,
                host: "pve1.lab.local".into(),
                port: 8006,
                fallback_hosts: vec!["10.0.0.12".into()],
                server_id: None,
                node: String::new(),
                resource: crate::proxmox::ResourceKind::Qemu,
                vmid: None,
                console: crate::proxmox::ConsoleKind::Auto,
                auto_start: false,
                auth: crate::proxmox::ProxmoxAuth::ApiToken,
                user: "root@pam!cefiro-terminal".into(),
                save_password: true,
                vnc_options: Default::default(),
            },
        });
        s.profiles.push(Profile {
            id: "pve1".into(),
            name: "Ubuntu VM".into(),
            group: None,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind: ProfileKind::Proxmox {
                mode: crate::proxmox::ProxmoxMode::Machine,
                host: String::new(),
                port: 8006,
                fallback_hosts: Vec::new(),
                server_id: Some("pve-srv".into()),
                node: "pve1".into(),
                resource: crate::proxmox::ResourceKind::Qemu,
                vmid: Some(100),
                console: crate::proxmox::ConsoleKind::Auto,
                auto_start: true,
                auth: crate::proxmox::ProxmoxAuth::ApiToken,
                user: String::new(),
                save_password: false,
                vnc_options: Default::default(),
            },
        });
        let raw = toml::to_string_pretty(&s).unwrap();
        let back: Store = toml::from_str(&raw).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.proxmox_servers().len(), 1);
        assert_eq!(back.profiles[0].subtitle(), "pve pve1.lab.local · cluster");
        assert_eq!(back.profiles[1].subtitle(), "pve pve1/vm/100 · auto");
        assert!(back.profiles[1].kind.tag().uses_gateway());
        // Linked machine inherits host, fallbacks, user & keychain_id from server profile.
        let Launch::Proxmox(t) = back.launch(&back.profiles[1], &SshConfig::default()) else {
            panic!("expected Launch::Proxmox");
        };
        assert_eq!(t.host, "pve1.lab.local");
        assert_eq!(t.fallback_hosts, vec!["10.0.0.12"]);
        assert_eq!(t.port, 8006);
        assert_eq!(t.node, "pve1");
        assert_eq!(t.vmid, Some(100));
        assert!(t.auto_start);
        assert_eq!(t.keychain_id.as_deref(), Some("pve-srv"));
        assert_eq!(t.label(), "Ubuntu VM");

        // Detaching a deleted server copies connection fields inline.
        let mut detached = back.clone();
        detached.remove_profile("pve-srv");
        let Launch::Proxmox(t2) = detached.launch(&detached.profiles[0], &SshConfig::default()) else {
            panic!("expected Launch::Proxmox");
        };
        assert_eq!(t2.host, "pve1.lab.local");
        assert_eq!(t2.user, "root@pam!cefiro-terminal");
        assert_eq!(t2.server_id, None);

        // Legacy Proxmox TOML (without `mode`, `server_id`, `auto_start`, `fallback_hosts`) still loads cleanly.
        let legacy_toml = r#"
[[profiles]]
id = "old1"
name = "Legacy VM"
type = "proxmox"
host = "192.168.1.50"
port = 8006
node = "pve"
resource = "qemu"
vmid = 101
console = "novnc"
auth = "api_token"
user = "root@pam!tok"
save_password = true
"#;
        let parsed: Store = toml::from_str(legacy_toml).unwrap();
        let Launch::Proxmox(lt) = parsed.launch(&parsed.profiles[0], &SshConfig::default()) else {
            panic!("expected legacy Launch::Proxmox");
        };
        assert_eq!(lt.mode, crate::proxmox::ProxmoxMode::Machine);
        assert_eq!(lt.console, crate::proxmox::ConsoleKind::Novnc);
        assert_eq!(lt.vmid, Some(101));
        assert!(!lt.auto_start);
    }

    #[test]
    fn truenas_profile_roundtrip_and_launch() {
        use crate::nas::{ConsoleKind, NasMode, ResourceKind, TrueNasAuth};
        let tn =
            |mode, host: &str, server_id: Option<&str>, resource, machine: &str, service: &str| ProfileKind::TrueNas {
                mode,
                host: host.into(),
                port: crate::nas::DEFAULT_PORT,
                server_id: server_id.map(String::from),
                resource,
                machine: machine.into(),
                service: service.into(),
                console: ConsoleKind::Auto,
                auto_start: false,
                auth: TrueNasAuth::ApiKey,
                user: if server_id.is_some() {
                    String::new()
                } else {
                    "truenas_admin".into()
                },
                save_password: server_id.is_none(),
                vnc_options: Default::default(),
            };
        let profile = |id: &str, name: &str, kind| Profile {
            id: id.into(),
            name: name.into(),
            group: None,
            color: None,
            login_script: Vec::new(),
            terminal: Default::default(),
            gateway: None,
            kind,
        };
        let mut s = Store::default();
        s.profiles.push(profile(
            "tn-srv",
            "NAS",
            tn(NasMode::Server, "nas.lan", None, ResourceKind::Vm, "", ""),
        ));
        s.profiles.push(profile(
            "tn-vm",
            "Ubuntu",
            tn(NasMode::Machine, "", Some("tn-srv"), ResourceKind::Vm, "ubuntu", ""),
        ));
        s.profiles.push(profile(
            "tn-app",
            "Immich",
            tn(
                NasMode::Machine,
                "",
                Some("tn-srv"),
                ResourceKind::App,
                "immich",
                "server",
            ),
        ));
        let raw = toml::to_string_pretty(&s).unwrap();
        assert!(raw.contains("type = \"truenas\""), "{raw}");
        let back: Store = toml::from_str(&raw).unwrap();
        assert_eq!(back, s);
        assert_eq!(back.nas_servers().len(), 1);
        assert_eq!(back.profiles[0].subtitle(), "truenas nas.lan");
        assert_eq!(back.profiles[1].subtitle(), "truenas vm/ubuntu · auto");
        assert_eq!(back.profiles[2].subtitle(), "truenas app/immich/server");
        assert!(back.profiles[1].kind.tag().uses_gateway());

        // A linked machine takes host, user and Keychain entry from its server.
        let Launch::TrueNas(t) = back.launch(&back.profiles[1], &SshConfig::default()) else {
            panic!("expected Launch::TrueNas");
        };
        assert_eq!((t.host.as_str(), t.port), ("nas.lan", 443));
        assert_eq!(t.user, "truenas_admin");
        assert_eq!(t.keychain_id.as_deref(), Some("tn-srv"));
        assert_eq!((t.resource, t.machine.as_str()), (ResourceKind::Vm, "ubuntu"));
        assert_eq!(t.label(crate::nas::Nas::TrueNas), "Ubuntu");

        // A secret the dashboard saved in the Keychain is kept from then on,
        // by the server and the machines linked to it.
        let mut off = back.clone();
        if let ProfileKind::TrueNas { save_password, .. } = &mut off.profiles[0].kind {
            *save_password = false;
        }
        let keychain = |st: &Store| match st.launch(&st.profiles[1], &SshConfig::default()) {
            Launch::TrueNas(t) => t.keychain_id,
            _ => panic!("expected Launch::TrueNas"),
        };
        assert_eq!(keychain(&off), None);
        assert!(off.enable_save_password("tn-srv"));
        assert!(!off.enable_save_password("tn-srv"));
        assert!(!off.enable_save_password("missing"));
        assert_eq!(keychain(&off).as_deref(), Some("tn-srv"));

        // Deleting the server copies its connection into the machines.
        let mut detached = back.clone();
        detached.remove_profile("tn-srv");
        let Launch::TrueNas(t2) = detached.launch(&detached.profiles[1], &SshConfig::default()) else {
            panic!("expected Launch::TrueNas");
        };
        assert_eq!((t2.host.as_str(), t2.user.as_str()), ("nas.lan", "truenas_admin"));
        assert_eq!((t2.server_id.as_deref(), t2.service.as_str()), (None, "server"));

        // A minimal hand-written profile loads with the defaults.
        let minimal = r#"
[[profiles]]
id = "m1"
name = "Shell"
type = "truenas"
host = "10.0.0.5"
resource = "host"
"#;
        let parsed: Store = toml::from_str(minimal).unwrap();
        let Launch::TrueNas(m) = parsed.launch(&parsed.profiles[0], &SshConfig::default()) else {
            panic!("expected Launch::TrueNas");
        };
        assert_eq!(
            (m.mode, m.port, m.resource),
            (NasMode::Machine, 443, ResourceKind::Host)
        );
        assert_eq!(parsed.profiles[0].subtitle(), "truenas 10.0.0.5 · shell");
    }

    #[test]
    fn credentials_retire_only_after_commit() {
        for stop in 0..=3 {
            let before = Store::default();
            let mut staged = vec![];
            let mut removed = vec![];
            let changes = ["alpha", "beta"]
                .map(|id| (id.to_owned(), Some("spaces  ".to_string())))
                .into_iter()
                .collect();
            let result = Store::commit_edits(
                &before,
                before.clone(),
                changes,
                |slot, secret| {
                    assert_eq!(secret, "spaces  ");
                    if staged.len() == stop {
                        return Err("cancel".to_owned());
                    }
                    staged.push(slot.to_owned());
                    Ok(())
                },
                |slot| removed.push(slot.to_owned()),
                |s| {
                    let data = toml::to_string(s).unwrap();
                    assert!(!data.contains("spaces"));
                    assert_eq!(s.credential_slots.len(), 2);
                    if stop == 2 {
                        return Err("disk".into());
                    }
                    Ok(())
                },
            );
            assert_eq!(result.is_ok(), stop == 3);
            if result.is_err() {
                assert_eq!(removed, staged);
            } else {
                assert_eq!(removed, ["alpha", "beta"]);
            }
        }
    }

    #[test]
    fn a_sidebar_copy_owns_its_proxy_password() {
        let mut p = Profile::new_ssh(None, "");
        let account = crate::proxy::keychain_account(&p.id);
        let ProfileKind::Ssh { proxy, .. } = &mut p.kind else {
            unreachable!()
        };
        proxy.keychain_id = Some(account.clone());
        let proxy_account = |p: &Profile| match &p.kind {
            ProfileKind::Ssh { proxy, .. } => proxy.keychain_id.clone(),
            _ => None,
        };

        let read = |id: &str| {
            assert_eq!(id, account);
            Ok(Some("synthetic".to_owned()))
        };
        let (copy, secrets) = Store::copy_with_secrets(&p, "copy".into(), read).unwrap();
        let own = crate::proxy::keychain_account(&copy.id);
        assert_ne!(own, account);
        assert_eq!(proxy_account(&copy).as_deref(), Some(own.as_str()));
        assert_eq!(secrets, SecretChanges::from([(own, Some("synthetic".into()))]));

        // Nothing saved: the copy asks instead of pointing at the original's.
        let (copy, secrets) = Store::copy_with_secrets(&p, "copy".into(), |_| Ok(None)).unwrap();
        assert_eq!(proxy_account(&copy), None);
        assert!(secrets.is_empty());
        // A denied read makes no copy.
        assert!(Store::copy_with_secrets(&p, "copy".into(), |_| Err("denied".into())).is_err());
    }

    #[test]
    fn unresolved_containers_never_fall_back_to_direct() {
        let mut store = Store::default();
        let p = telnet("t", Some("folder".into()), None);
        for parent in [None, Some("folder")] {
            if let Some(id) = parent {
                store.groups.push(Group {
                    id: id.into(),
                    name: "loop".into(),
                    parent: Some(id.into()),
                    gateway: None,
                    icon: None,
                });
            }
            let l = store.launch(&p, &Default::default());
            assert!(matches!(
                l.gateway().map(|g| &g.kind),
                Some(crate::gateway::GatewayKind::Missing)
            ));
        }
    }

    /// Saving something whose folder was deleted in another window leaves it
    /// where the deletion put it; a gateway that is gone is never dropped.
    #[test]
    fn a_location_deleted_meanwhile_never_breaks_nor_reroutes_what_is_saved() {
        let mut s = Store::default();
        s.upsert_gateway(gw("gw-vpn", None));
        let folder = s.create_folder("Servers", Some("gw-vpn".into()));
        let inner = s.create_folder("Inner", Some(folder.clone()));
        s.profiles.push(telnet("p", Some(folder.clone()), None));
        s.upsert_gateway(gw("gw-in", Some(&folder)));
        s.remove_group(&folder);
        let settle = |s: &Store, id: &str, from: &str| s.settle_location(id, Some(from), Some(from.to_string()));
        for id in ["p", "gw-in", inner.as_str()] {
            assert_eq!(settle(&s, id, &folder), Ok(Some("gw-vpn".into())), "{id}");
        }
        // Chosen now, or for something new: nobody knows what it stood for.
        assert!(s.settle_location("p", Some("gw-vpn"), Some(folder.clone())).is_err());
        assert!(s.settle_location("p-new", Some(&folder), Some(folder.clone())).is_err());
        // Locations that exist, and the root, are taken as they are.
        assert_eq!(s.settle_location("p", None, Some(inner.clone())), Ok(Some(inner)));
        assert_eq!(s.settle_location("p", Some(&folder), None), Ok(None));

        // A gateway deleted meanwhile: refused, not turned into a direct connection.
        s.remove_gateway("gw-vpn");
        assert!(settle(&s, "p", "gw-vpn").is_err());
        // One that was already missing (as an import can leave it) stays missing.
        s.profiles[0].group = Some("gw-gone".into());
        assert_eq!(settle(&s, "p", "gw-gone"), Ok(Some("gw-gone".into())));
        assert_eq!(
            s.gateway_chain(Some("gw-gone")).unwrap().kind,
            crate::gateway::GatewayKind::Missing
        );
    }

    /// The nodes a dashboard learned only go to the profile if it still
    /// points at the server, and through the route, they were learned from.
    #[test]
    fn cluster_nodes_are_only_learned_for_the_same_server() {
        let mut s: Store = toml::from_str(
            r#"
            [[gateways]]
            id = "gw-a"
            name = "A"
            type = "ssh"
            jump = "bastion"
            [[profiles]]
            id = "pve"
            name = "Cluster"
            type = "proxmox"
            mode = "server"
            host = "pve1.lan"
            fallback_hosts = ["10.0.0.2"]
            "#,
        )
        .unwrap();
        let nodes = |s: &Store| match &s.profiles[0].kind {
            ProfileKind::Proxmox { fallback_hosts, .. } => fallback_hosts.clone(),
            _ => unreachable!(),
        };
        let learned = || vec!["pve1.lan".to_string(), "10.0.0.3".into()];
        let gateway = s.gateway_chain(Some("gw-a"));
        for from in [
            ("old.lan", 8006, None),
            ("pve1.lan", 8007, None),
            ("pve1.lan", 8006, gateway.as_ref()),
        ] {
            assert!(!s.update_proxmox_fallbacks("pve", from, learned()));
        }
        assert_eq!(nodes(&s), ["10.0.0.2"]);
        assert!(s.update_proxmox_fallbacks("pve", ("PVE1.lan", 8006, None), learned()));
        assert_eq!(nodes(&s), ["10.0.0.2", "10.0.0.3"]);
        // Moved behind a gateway while its dashboard was open.
        s.profiles[0].group = Some("gw-a".into());
        assert!(!s.update_proxmox_fallbacks("pve", ("pve1.lan", 8006, None), vec!["10.0.0.4".into()]));
        assert!(s.update_proxmox_fallbacks("pve", ("pve1.lan", 8006, gateway.as_ref()), vec!["10.0.0.4".into()]));
    }

    fn ssh_with_proxy(id: &str, value: &str) -> Profile {
        let mut p = Profile::new_ssh(None, "10.9.9.9");
        p.id = id.into();
        if let ProfileKind::Ssh { proxy, .. } = &mut p.kind {
            *proxy = crate::proxy::Proxy {
                kind: crate::proxy::ProxyKind::Socks5,
                value: value.into(),
                keychain_id: None,
            };
        }
        p
    }

    fn proxy_gateway(id: &str, value: &str) -> crate::gateway::Gateway {
        let mut g = crate::gateway::Gateway::new_socks5();
        g.id = id.into();
        g.name = id.into();
        if let crate::gateway::GatewayKind::Proxy { proxy } = &mut g.kind {
            proxy.value = value.into();
        }
        g
    }

    fn proxy_of(store: &Store, id: &str) -> crate::proxy::Proxy {
        if let Some(p) = store.profiles.iter().find(|p| p.id == id)
            && let ProfileKind::Ssh { proxy, .. } = &p.kind
        {
            return proxy.clone();
        }
        match &store.gateways.iter().find(|g| g.id == id).unwrap().kind {
            crate::gateway::GatewayKind::Proxy { proxy } => proxy.clone(),
            _ => panic!("no proxy"),
        }
    }

    /// D01: legacy `user:password@host:port` addresses move to the
    /// Keychain; afterwards the catalogue has no trace of the password and
    /// every proxy resolves it from its own account.
    #[test]
    fn proxy_passwords_migrate_to_the_keychain() {
        let _dir = test_dir::fresh("migrate");
        let pid = new_id("pmig");
        let gid = new_id("gwmig");
        let mut s = Store::default();
        s.profiles.push(ssh_with_proxy(&pid, "ana:synthetic-p@proxy.lan:1080"));
        s.gateways.push(proxy_gateway(&gid, "bob:synthetic-g@[::1]:1080"));
        s.profiles.push(ssh_with_proxy(&new_id("pnopw"), "proxy.lan:1080"));
        s.save().unwrap();
        assert!(Store::load().unwrap().has_inline_proxy_secrets());

        assert_eq!(migrate_proxy_secrets().unwrap(), 2);
        let text = std::fs::read_to_string(path()).unwrap();
        assert!(!text.contains("synthetic"), "{text}");
        let after = Store::load().unwrap();
        assert!(!after.has_inline_proxy_secrets());
        for (owner, secret, addr) in [
            (&pid, "synthetic-p", "ana@proxy.lan:1080"),
            (&gid, "synthetic-g", "bob@[::1]:1080"),
        ] {
            let proxy = proxy_of(&after, owner);
            assert_eq!(proxy.value, addr);
            let account = proxy.keychain_id.clone().unwrap();
            assert_eq!(account, crate::proxy::keychain_account(owner));
            assert_eq!(crate::keychain::try_get(&account).unwrap().as_deref(), Some(secret));
        }
        // Nothing left to move: no lock taken, no rewrite.
        assert_eq!(migrate_proxy_secrets().unwrap(), 0);
        assert_eq!(std::fs::read_to_string(path()).unwrap(), text);
    }

    /// D01: a locked Keychain (or a cancelled prompt, or a failed write)
    /// leaves `profiles.toml` as it was, still usable, and no staged item.
    #[test]
    fn a_failed_migration_keeps_the_old_catalogue() {
        let _dir = test_dir::fresh("migrate-fail");
        let pid = new_id("pmigfail");
        let gid = new_id("gwmigfail");
        let mut s = Store::default();
        s.profiles.push(ssh_with_proxy(&pid, "ana:synthetic-1@proxy.lan:1080"));
        s.gateways.push(proxy_gateway(&gid, "bob:synthetic-2@proxy.lan:1080"));
        s.save().unwrap();
        let before = std::fs::read_to_string(path()).unwrap();
        for code in [-25308, -128, -34018] {
            crate::keychain::mock::fail(&gid, crate::keychain::mock::Op::Set, code);
            assert!(migrate_proxy_secrets().is_err());
            crate::keychain::mock::heal(&gid);
            assert_eq!(std::fs::read_to_string(path()).unwrap(), before);
            assert!(crate::keychain::mock::items(&pid).is_empty(), "staged item rolled back");
            assert_eq!(
                proxy_of(&Store::load().unwrap(), &pid).inline_password().as_deref(),
                Some("synthetic-1"),
                "the old address still connects"
            );
        }
        assert_eq!(migrate_proxy_secrets().unwrap(), 2, "the next launch moves them");
    }

    /// A profile or gateway that goes takes its proxy password with it,
    /// even through edits that don't list it (deleting a gateway from the
    /// sidebar). Unknown kinds of accounts of a live owner are kept.
    #[test]
    fn deleting_an_owner_retires_its_secrets() {
        let _dir = test_dir::fresh("retire");
        let pid = new_id("pret");
        let gid = new_id("gwret");
        let mut s = Store::default();
        s.profiles.push(ssh_with_proxy(&pid, "ana:synthetic-a@proxy.lan:1080"));
        s.gateways.push(proxy_gateway(&gid, "bob:synthetic-b@proxy.lan:1080"));
        s.save().unwrap();
        migrate_proxy_secrets().unwrap();
        Store::edit_credentials(|_, changes| {
            changes.insert(format!("{pid}:future-kind"), Some("synthetic-c".into()));
            Ok(())
        })
        .unwrap();
        assert_eq!(crate::keychain::mock::items(&pid).len(), 2);

        Store::edit(|s| {
            s.remove_gateway(&gid);
            Ok(())
        })
        .unwrap();
        assert!(crate::keychain::mock::items(&gid).is_empty());
        assert_eq!(crate::keychain::mock::items(&pid).len(), 2, "the profile's stay");

        Store::delete_profile(&pid).unwrap();
        assert!(crate::keychain::mock::items(&pid).is_empty());
        assert!(Store::load().unwrap().credential_slots.is_empty());
    }

    /// E06: a backend saving a password after signing in (`keychain::set`)
    /// while the editor commits new secrets for the same account: the saved
    /// catalogue always resolves to a live item, and no item is orphaned.
    #[test]
    fn competing_writes_keep_the_catalogue_resolvable() {
        let dir = test_dir::fresh("compete");
        let pid = new_id("pcomp");
        let mut s = Store::default();
        s.profiles.push(ssh_with_proxy(&pid, "proxy.lan:1080"));
        s.save().unwrap();
        std::thread::scope(|scope| {
            let d = dir.0.clone();
            let id = pid.clone();
            scope.spawn(move || {
                test_dir::set(Some(d));
                for i in 0..200 {
                    crate::keychain::set(&id, &format!("synthetic-backend-{i}"));
                }
                test_dir::set(None);
            });
            let d = dir.0.clone();
            let id = pid.clone();
            scope.spawn(move || {
                test_dir::set(Some(d));
                for i in 0..60 {
                    Store::edit_credentials(|_, changes| {
                        changes.insert(id.clone(), Some(format!("synthetic-editor-{i}")));
                        Ok(())
                    })
                    .unwrap();
                }
                test_dir::set(None);
            });
        });
        let store = Store::load().unwrap();
        let rev = store.credential_slots.get(&pid).unwrap();
        let live = crate::keychain::slot(&pid, Some(rev));
        let items = crate::keychain::mock::items(&pid);
        assert_eq!(
            items.keys().collect::<Vec<_>>(),
            [&live],
            "exactly the published item survives"
        );
        assert!(crate::keychain::try_get(&pid).unwrap().is_some());
    }

    /// E06: denied access, missing entries and an interrupted commit.
    #[test]
    fn denied_missing_and_interrupted_commits() {
        let _dir = test_dir::fresh("interrupt");
        let pid = new_id("pint");
        let mut s = Store::default();
        s.profiles.push(ssh_with_proxy(&pid, "proxy.lan:1080"));
        s.save().unwrap();
        Store::edit_credentials(|_, c| {
            c.insert(pid.clone(), Some("synthetic-old".into()));
            Ok(())
        })
        .unwrap();
        // Denied write: nothing published, the old secret still resolves.
        crate::keychain::mock::fail(&pid, crate::keychain::mock::Op::Set, -128);
        let res = Store::edit_credentials(|_, c| {
            c.insert(pid.clone(), Some("synthetic-new".into()));
            Ok(())
        });
        crate::keychain::mock::heal(&pid);
        assert!(res.unwrap_err().contains("cancelled"));
        assert_eq!(
            crate::keychain::try_get(&pid).unwrap().as_deref(),
            Some("synthetic-old")
        );
        // Interrupted: the catalogue can't be written after staging.
        let before = Store::load().unwrap();
        let res = Store::commit_edits(
            &before,
            before.clone(),
            [(pid.clone(), Some("synthetic-new".to_string()))].into(),
            crate::keychain::write_slot,
            crate::keychain::remove_slot,
            |_| Err("disk full".into()),
        );
        assert!(res.is_err());
        assert_eq!(crate::keychain::mock::items(&pid).len(), 1);
        assert_eq!(
            crate::keychain::try_get(&pid).unwrap().as_deref(),
            Some("synthetic-old")
        );
        // Denied read: an error, not "no password".
        crate::keychain::mock::fail(&pid, crate::keychain::mock::Op::Get, -25308);
        assert!(crate::keychain::try_get(&pid).is_err());
        crate::keychain::mock::heal(&pid);
        // Missing entry (deleted in Keychain Access): no password, no error.
        for k in crate::keychain::mock::items(&pid).keys() {
            crate::keychain::remove_slot(k);
        }
        assert_eq!(crate::keychain::try_get(&pid), Ok(None));
    }

    /// E18: the cached catalogue follows every change of the file, made
    /// here or by another program, and so do the credential mappings.
    #[test]
    fn the_catalogue_cache_never_serves_a_stale_file() {
        let _dir = test_dir::fresh("cache");
        let mut s = Store::default();
        s.profiles.push(Profile::new_local(None));
        s.save().unwrap();
        assert_eq!(Store::load().unwrap().profiles.len(), 1);
        // Another program rewrites it in place, same length.
        let text = std::fs::read_to_string(path()).unwrap();
        let other = text.replacen("Local terminal", "Local termin4l", 1);
        assert_eq!(text.len(), other.len());
        std::fs::write(path(), &other).unwrap();
        assert_eq!(Store::load().unwrap(), toml::from_str::<Store>(&other).unwrap());
        // A commit is visible to the next Keychain lookup at once.
        let id = Store::load().unwrap().profiles[0].id.clone();
        for i in 0..5 {
            let secret = format!("synthetic-{i}");
            Store::edit_credentials(|_, c| {
                c.insert(id.clone(), Some(secret.clone()));
                Ok(())
            })
            .unwrap();
            assert_eq!(crate::keychain::try_get(&id).unwrap(), Some(secret));
        }
        std::fs::remove_file(path()).unwrap();
        assert!(credential_slots_at(&path()).unwrap().is_empty());
    }

    #[test]
    fn credential_owners() {
        assert_eq!(credential_owner("p-1"), "p-1");
        assert_eq!(credential_owner("p-1:proxy"), "p-1");
        assert_eq!(credential_owner("gateway:gw-2"), "gw-2");
        assert_eq!(credential_owner("gateway:gw-2:password"), "gw-2");
    }

    /// E18 probe (release, ignored): what loading the catalogue costs per
    /// pane restored, with and without the cache. Run with
    /// `cargo test --release catalogue_load_probe -- --ignored --nocapture`.
    #[test]
    #[ignore]
    fn catalogue_load_probe() {
        let _dir = test_dir::fresh("probe");
        for n in [100usize, 1000, 5000] {
            let mut s = Store::default();
            for i in 0..n {
                let mut p = Profile::new_ssh(Some(format!("g{}", i % 20)), format!("host-{i}.example.lan"));
                p.id = format!("p-probe-{i}");
                p.name = format!("Server {i}");
                s.credential_slots.insert(p.id.clone(), format!("k-{i}"));
                s.profiles.push(p);
            }
            for g in 0..20 {
                s.groups.push(Group {
                    id: format!("g{g}"),
                    name: format!("Folder {g}"),
                    parent: None,
                    gateway: None,
                    icon: None,
                });
            }
            s.save().unwrap();
            let bytes = std::fs::metadata(path()).unwrap().len();
            // 50 panes restored: two loads each, as `restore_pane` does.
            let loads = 100;
            let mut cold = Vec::new();
            let mut warm = Vec::new();
            let mut slots = Vec::new();
            for _ in 0..5 {
                let t = std::time::Instant::now();
                for _ in 0..loads {
                    forget_catalogue();
                    std::hint::black_box(Store::load().unwrap());
                }
                cold.push(t.elapsed().as_secs_f64() * 1000.0);
                Store::load().unwrap();
                let t = std::time::Instant::now();
                for _ in 0..loads {
                    std::hint::black_box(Store::load().unwrap());
                }
                warm.push(t.elapsed().as_secs_f64() * 1000.0);
                let t = std::time::Instant::now();
                for i in 0..loads {
                    std::hint::black_box(
                        credential_slots_at(&path())
                            .unwrap()
                            .get(&format!("p-probe-{i}"))
                            .cloned(),
                    );
                }
                slots.push(t.elapsed().as_secs_f64() * 1000.0);
            }
            let fmt = |v: &[f64]| v.iter().map(|x| format!("{x:.1}")).collect::<Vec<_>>().join(" / ");
            println!(
                "E18 {n} profiles ({bytes} bytes), {loads} loads in ms: uncached {} · cached {} · Keychain slot lookups {}",
                fmt(&cold),
                fmt(&warm),
                fmt(&slots)
            );
        }
    }
    #[test]
    fn stale_direct_proxy_is_discarded_instead_of_migrated_as_a_password() {
        let mut p = Profile::new_ssh(None, "db");
        let ProfileKind::Ssh { proxy, .. } = &mut p.kind else {
            unreachable!()
        };
        proxy.value = "ana:synthetic-direct-secret@host:8080".into();
        let mut store = Store {
            profiles: vec![p],
            ..Default::default()
        };
        assert!(store.has_inline_proxy_secrets());
        let mut changes = SecretChanges::new();
        assert_eq!(store.move_proxy_secrets(&mut changes), 1);
        assert!(changes.is_empty());
        assert!(!store.has_inline_proxy_secrets());
        assert!(!toml::to_string(&store).unwrap().contains("synthetic-direct-secret"));
    }
}
