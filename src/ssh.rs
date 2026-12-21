//! SSH sessions with russh: agent / key / password / keyboard-interactive auth,
//! known_hosts checking, ProxyJump. Prompts (passwords, host-key confirmation)
//! are shown inside the terminal itself.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use anyhow::{Context as _, Result, anyhow, bail};
use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::{HashAlg, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect};

use crate::profiles::Launch;
use crate::session::{GridSize, Resizer, Session};
use crate::ssh_config::{SshConfig, expand_tilde};

pub fn runtime() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(4)
            .enable_all()
            .thread_name("cefiro-terminal-ssh")
            .build()
            .expect("tokio runtime")
    })
}

/// Which authentication methods to try.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AuthMethod {
    /// Agent, then keys, then keyboard-interactive, then password.
    #[default]
    Auto,
    Agent,
    Key,
    Password,
}

impl AuthMethod {
    pub const ALL: [AuthMethod; 4] = [
        AuthMethod::Auto,
        AuthMethod::Agent,
        AuthMethod::Key,
        AuthMethod::Password,
    ];

    pub fn label(self) -> &'static str {
        match self {
            AuthMethod::Auto => tr!("Auto"),
            AuthMethod::Agent => "ssh-agent",
            AuthMethod::Key => tr!("Key"),
            AuthMethod::Password => tr!("Password"),
        }
    }
}

/// What to do with a host key that is not in known_hosts yet.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum HostKeyPolicy {
    /// Show the fingerprint and ask (like OpenSSH).
    #[default]
    Ask,
    /// Save new keys without asking; a changed key is still refused.
    AcceptNew,
    /// Only hosts already in known_hosts.
    Strict,
}

impl HostKeyPolicy {
    pub const ALL: [HostKeyPolicy; 3] = [HostKeyPolicy::Ask, HostKeyPolicy::AcceptNew, HostKeyPolicy::Strict];
    pub fn label(self) -> &'static str {
        match self {
            HostKeyPolicy::Ask => tr!("Ask"),
            HostKeyPolicy::AcceptNew => tr!("Accept new ones"),
            HostKeyPolicy::Strict => tr!("Known ones only"),
        }
    }
}

/// Connection settings of an SSH profile.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SshOptions {
    /// Seconds between keepalives; 0 = off.
    pub keepalive_secs: u32,
    /// Give up connecting after this many seconds.
    pub connect_timeout_secs: u32,
    /// Reconnect on its own when an established session drops.
    pub auto_reconnect: bool,
    /// zlib compression, for slow links.
    pub compression: bool,
    /// Offer only the chosen key files, not every key in the agent.
    pub identities_only: bool,
    pub host_key: HostKeyPolicy,
    /// Also allow SHA-1 key exchange and MACs and CBC ciphers (old devices).
    pub legacy_algorithms: bool,
    /// Variables sent to the server (it must accept them with AcceptEnv).
    pub env: BTreeMap<String, String>,
    /// TERM given to the server; empty = xterm-256color.
    pub term: String,
    /// The SFTP panel of this connection.
    pub sftp: crate::sftp_panel::SftpOptions,
}

impl Default for SshOptions {
    fn default() -> Self {
        Self {
            keepalive_secs: 30,
            connect_timeout_secs: 15,
            auto_reconnect: false,
            compression: false,
            identities_only: false,
            host_key: HostKeyPolicy::Ask,
            legacy_algorithms: false,
            env: BTreeMap::new(),
            term: String::new(),
            sftp: Default::default(),
        }
    }
}

impl SshOptions {
    pub fn term_name(&self) -> &str {
        let t = self.term.trim();
        if t.is_empty() { "xterm-256color" } else { t }
    }
}

pub const KEEPALIVES: [u32; 6] = [0, 15, 30, 60, 120, 300];
pub const CONNECT_TIMEOUTS: [u32; 5] = [5, 10, 15, 30, 60];
pub const TERM_NAMES: [&str; 5] = ["xterm-256color", "xterm", "vt100", "vt220", "linux"];

/// Optional OpenSSH settings. Keep the environment reference until we dial.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct IdentityOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<PathBuf>,
}

/// Where to connect. `alias` is the ~/.ssh/config Host name (or profile name).
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct SshTarget {
    pub alias: Option<String>,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub identity_files: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<Box<IdentityOptions>>,
    pub proxy_jump: Option<String>,
    #[serde(default)]
    pub auth: AuthMethod,
    /// Profile id under which the password is kept in the Keychain.
    #[serde(default)]
    pub keychain_id: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<crate::forward::Forward>,
    #[serde(default)]
    pub agent_forward: bool,
    #[serde(default)]
    pub x11: bool,
    #[serde(default)]
    pub proxy: crate::proxy::Proxy,
    /// Optional remote shell or command to run instead of the server's default login shell.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell: Option<String>,
    #[serde(default)]
    pub options: SshOptions,
    /// Where the connection leaves from (see `gateway.rs`); `None` = from the Mac.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway: Option<crate::gateway::Gateway>,
}

impl SshTarget {
    /// Resolve "alias", "user@host" or "user@host:port" against ~/.ssh/config.
    pub fn resolve(spec: &str, cfg: &SshConfig) -> Self {
        let (user, rest) = match spec.split_once('@') {
            Some((u, r)) => (Some(u.to_string()), r),
            None => (None, spec),
        };
        let (name, port) = split_host_port(rest);
        let r = cfg.resolve(name);
        let is_alias = cfg.has_alias(name);
        SshTarget {
            alias: is_alias.then(|| name.to_string()),
            host: r.hostname.unwrap_or_else(|| name.to_string()),
            port: port.or(r.port).unwrap_or(22),
            user: user
                .or(r.user)
                .or_else(|| std::env::var("USER").ok())
                .unwrap_or_else(|| "root".into()),
            identity_files: r.identity_files,
            identity: (r.identity_agent.is_some() || !r.certificate_files.is_empty()).then(|| {
                Box::new(IdentityOptions {
                    agent: r.identity_agent,
                    certificates: r.certificate_files,
                })
            }),
            proxy_jump: r.proxy_jump,
            auth: AuthMethod::Auto,
            keychain_id: None,
            forwards: r.forwards,
            agent_forward: r.forward_agent.unwrap_or(false),
            x11: r.forward_x11.unwrap_or(false),
            proxy: match r.proxy_command {
                Some(c) => crate::proxy::Proxy {
                    kind: crate::proxy::ProxyKind::Command,
                    value: c,
                    ..Default::default()
                },
                None => Default::default(),
            },
            shell: None,
            options: SshOptions {
                identities_only: r.identities_only.unwrap_or(false),
                ..Default::default()
            },
            gateway: None,
        }
    }

    fn agent_socket(&self) -> Option<PathBuf> {
        let spec = self
            .identity
            .as_ref()
            .and_then(|i| i.agent.as_deref())
            .unwrap_or("SSH_AUTH_SOCK");
        if spec.eq_ignore_ascii_case("none") {
            return None;
        }
        let path = if spec == "SSH_AUTH_SOCK" {
            PathBuf::from(std::env::var_os(spec)?)
        } else if let Some(name) = spec.strip_prefix('$').filter(|n| !n.starts_with('{')) {
            PathBuf::from(std::env::var_os(name)?)
        } else {
            expand_tilde(&self.expand_agent(spec)?)
        };
        path.is_absolute().then_some(path)
    }

    /// The `${VAR}` and `%` tokens OpenSSH takes in `IdentityAgent`; `None`
    /// if a variable isn't set or a token isn't one it knows.
    fn expand_agent(&self, spec: &str) -> Option<String> {
        let mut out = String::new();
        let mut rest = spec;
        while let Some(i) = rest.find(['$', '%']) {
            out.push_str(&rest[..i]);
            if let Some(tail) = rest[i..].strip_prefix("${") {
                let (name, after) = tail.split_once('}')?;
                out.push_str(&std::env::var(name).ok()?);
                rest = after;
                continue;
            }
            let mut chars = rest[i..].chars();
            if chars.next() == Some('$') {
                out.push('$');
                rest = chars.as_str();
                continue;
            }
            match chars.next()? {
                '%' => out.push('%'),
                'd' => out.push_str(dirs::home_dir()?.to_str()?),
                'h' => out.push_str(&self.host),
                'i' => out.push_str(&unsafe { libc::getuid() }.to_string()),
                'n' => out.push_str(self.alias.as_deref().unwrap_or(&self.host)),
                'p' => out.push_str(&self.port.to_string()),
                'r' => out.push_str(&self.user),
                'u' => out.push_str(&std::env::var("USER").ok()?),
                _ => return None,
            }
            rest = chars.as_str();
        }
        out.push_str(rest);
        Some(out)
    }

    pub fn label(&self) -> String {
        self.alias
            .clone()
            .unwrap_or_else(|| format!("{}@{}", self.user, self.host))
    }

    /// The hops the connection itself adds before the target, after its
    /// gateway's: its ProxyJump hosts or, with no gateway (which replaces
    /// it), its proxy. A proxy's credentials are left out.
    pub fn own_hops(&self) -> Vec<String> {
        let jumps: Vec<String> = self
            .proxy_jump
            .iter()
            .flat_map(|j| j.split(','))
            .map(str::trim)
            .filter(|h| !h.is_empty())
            .map(str::to_string)
            .collect();
        if !jumps.is_empty() || self.gateway.is_some() {
            return jumps;
        }
        use crate::proxy::ProxyKind;
        match self.proxy.kind {
            ProxyKind::None => Vec::new(),
            ProxyKind::Command => vec!["ProxyCommand".into()],
            kind => {
                let addr = self.proxy.value.rsplit('@').next().unwrap_or_default().trim();
                vec![if addr.is_empty() {
                    kind.label().to_string()
                } else {
                    format!("{} {addr}", kind.label())
                }]
            }
        }
    }
}

/// Split "host", "host:port", "[v6]", "[v6]:port" or a bare IPv6 address.
/// A bare IPv6 address has several colons and never carries a port.
fn split_host_port(rest: &str) -> (&str, Option<u16>) {
    if let Some(inner) = rest.strip_prefix('[')
        && let Some((host, tail)) = inner.split_once(']')
    {
        let port = tail.strip_prefix(':').and_then(|p| p.parse().ok());
        return (host, port);
    }
    if rest.matches(':').count() > 1 {
        return (rest, None);
    }
    match rest.rsplit_once(':') {
        Some((h, p)) if p.parse::<u16>().is_ok() => (h, p.parse().ok()),
        _ => (rest, None),
    }
}

// ---- in-terminal I/O for prompts --------------------------------------------

#[derive(Clone)]
pub(crate) enum Screen {
    Strong(flume::Sender<Vec<u8>>),
    /// Held by the russh handler, so a kept-alive connection doesn't keep
    /// the tab open after the shell exits.
    Weak(flume::WeakSender<Vec<u8>>),
}

#[derive(Clone)]
pub(crate) struct Tty {
    screen: Screen,
    pub(crate) keys: flume::Receiver<Vec<u8>>,
    pub(crate) secret_prompt: Arc<std::sync::atomic::AtomicBool>,
}

impl Tty {
    pub(crate) fn new(screen: flume::Sender<Vec<u8>>, keys: flume::Receiver<Vec<u8>>) -> Tty {
        Tty {
            screen: Screen::Strong(screen),
            keys,
            secret_prompt: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        }
    }

    /// Send raw bytes to the screen; false once the tab is gone.
    pub(crate) fn send(&self, bytes: Vec<u8>) -> bool {
        match &self.screen {
            Screen::Strong(tx) => tx.send(bytes).is_ok(),
            Screen::Weak(w) => w.upgrade().is_some_and(|tx| tx.send(bytes).is_ok()),
        }
    }

    /// Wait while the terminal is behind on output, so a fast producer (say,
    /// `cat` of a huge file) is slowed by SSH flow control instead of piling
    /// up in memory.
    pub(crate) async fn wait_room(&self) {
        const MAX_QUEUED_CHUNKS: usize = 256;
        loop {
            let tx = match &self.screen {
                Screen::Strong(tx) => tx.clone(),
                Screen::Weak(w) => match w.upgrade() {
                    Some(tx) => tx,
                    None => return,
                },
            };
            if tx.is_disconnected() || tx.len() < MAX_QUEUED_CHUNKS {
                return;
            }
            drop(tx);
            tokio::time::sleep(std::time::Duration::from_millis(4)).await;
        }
    }

    fn weak(&self) -> Tty {
        let screen = match &self.screen {
            Screen::Strong(tx) => Screen::Weak(tx.downgrade()),
            Screen::Weak(w) => Screen::Weak(w.clone()),
        };
        Tty {
            screen,
            keys: self.keys.clone(),
            secret_prompt: self.secret_prompt.clone(),
        }
    }

    pub(crate) fn print(&self, s: &str) {
        self.send(s.replace('\n', "\r\n").into_bytes());
    }

    pub(crate) fn info(&self, s: &str) {
        self.print(&format!("\x1b[2m{s}\x1b[0m\n"));
    }

    pub(crate) fn error(&self, s: &str) {
        self.print(&format!("\x1b[31m{s}\x1b[0m\n"));
    }

    /// True once the owning tab has been closed.
    pub(crate) fn is_closed(&self) -> bool {
        self.keys.is_disconnected()
    }

    /// Read a line typed by the user. Ctrl-C / Ctrl-D cancel.
    pub(crate) async fn read_line(&self, prompt: &str, echo: bool) -> Result<String> {
        struct SecretGuard(Option<Arc<std::sync::atomic::AtomicBool>>);
        impl Drop for SecretGuard {
            fn drop(&mut self) {
                if let Some(f) = &self.0 {
                    f.store(false, std::sync::atomic::Ordering::Relaxed);
                }
            }
        }
        let guard = if !echo {
            self.secret_prompt.store(true, std::sync::atomic::Ordering::Relaxed);
            SecretGuard(Some(self.secret_prompt.clone()))
        } else {
            SecretGuard(None)
        };
        self.print(prompt);
        let mut line = String::new();
        loop {
            let bytes = self
                .keys
                .recv_async()
                .await
                .map_err(|_| anyhow!("{}", tr!("Cancelled")))?;
            // Unwrap DEC 2004 bracketed paste (`\x1b[200~...\x1b[201~`) so pasted
            // passwords and 2FA codes aren't discarded by the escape filter below.
            let bytes = if let Some(inner) = bytes
                .strip_prefix(b"\x1b[200~")
                .and_then(|s| s.strip_suffix(b"\x1b[201~"))
            {
                inner.to_vec()
            } else {
                bytes
            };
            // Escape sequences (arrows...) are ignored as a whole.
            if bytes.first() == Some(&0x1b) {
                continue;
            }
            for c in String::from_utf8_lossy(&bytes).chars() {
                match c {
                    '\r' | '\n' => {
                        drop(guard);
                        self.print("\n");
                        return Ok(line);
                    }
                    '\x03' | '\x04' => {
                        drop(guard);
                        self.print("^C\n");
                        bail!("{}", tr!("Cancelled"));
                    }
                    '\x7f' | '\x08' => {
                        if line.pop().is_some() && echo {
                            self.print("\x08 \x08");
                        }
                    }
                    c if c.is_control() => {}
                    c => {
                        line.push(c);
                        if echo {
                            self.print(&c.to_string());
                        }
                    }
                }
            }
        }
    }
}

// ---- russh client handler ----------------------------------------------------

pub struct Client {
    host: String,
    port: u16,
    tty: Tty,
    /// Forwards, agent and X11: only on the final host, not on jump hosts.
    extras: Option<Arc<Extras>>,
    /// Lets the connect timeout stand still while the user answers a prompt.
    user_wait: Arc<UserWait>,
    host_key: HostKeyPolicy,
    /// The gateway's own known_hosts; `None` = `~/.ssh/known_hosts`.
    known_hosts: Option<PathBuf>,
}

/// Tracks whether the handshake is blocked on the user (host-key question),
/// so that time is not charged against the connect timeout.
#[derive(Default)]
pub(crate) struct UserWait {
    active: std::sync::atomic::AtomicBool,
    touched: std::sync::atomic::AtomicBool,
}

pub(crate) struct UserWaitGuard(Arc<UserWait>);

impl UserWaitGuard {
    pub(crate) fn new(w: &Arc<UserWait>) -> Self {
        use std::sync::atomic::Ordering::SeqCst;
        w.active.store(true, SeqCst);
        w.touched.store(true, SeqCst);
        Self(w.clone())
    }
}

impl Drop for UserWaitGuard {
    fn drop(&mut self) {
        use std::sync::atomic::Ordering::SeqCst;
        self.0.active.store(false, SeqCst);
        self.0.touched.store(true, SeqCst);
    }
}

/// `tokio::time::timeout`, except the clock restarts whenever the user was
/// being asked something during the window. `None` means it timed out.
pub(crate) async fn timeout_excluding_prompts<F: std::future::Future>(
    limit: std::time::Duration,
    wait: &UserWait,
    fut: F,
) -> Option<F::Output> {
    use std::sync::atomic::Ordering::SeqCst;
    tokio::pin!(fut);
    loop {
        match tokio::time::timeout(limit, &mut fut).await {
            Ok(v) => return Some(v),
            Err(_) => {
                let touched = wait.touched.swap(false, SeqCst);
                if !touched && !wait.active.load(SeqCst) {
                    return None;
                }
            }
        }
    }
}

pub struct Extras {
    pub forwards: Arc<crate::forward::Forwards>,
    pub agent: std::sync::atomic::AtomicBool,
    agent_socket: Option<PathBuf>,
    pub x11: std::sync::Mutex<Option<crate::x11::Display>>,
    /// SHA-256 fingerprint of the key the server presented.
    host_key: std::sync::Mutex<Option<String>>,
}

/// Strip control/escape characters from untrusted server banners and prompts.
pub(crate) fn sanitize_server_text(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() || matches!(c, '\n' | '\r' | '\t'))
        .collect()
}

fn user_known_hosts_file() -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".ssh/known_hosts"))
}

enum CertError {
    /// Hard refusal (revoked key/CA or unreadable known_hosts): never fall back.
    Fatal(String),
    /// Certificate did not apply or verify: fall back to checking the plain host key.
    Other(String),
}

impl Client {
    /// Primary `known_hosts` file and, when using a gateway, `~/.ssh/known_hosts`
    /// so `@revoked` and `@cert-authority` lines in the user's file still apply.
    fn trust_files(&self) -> Result<(PathBuf, Option<PathBuf>), String> {
        let user_kh = user_known_hosts_file();
        match &self.known_hosts {
            Some(gw) => Ok((gw.clone(), user_kh.filter(|u| u != gw))),
            None => user_kh
                .map(|u| (u, None))
                .ok_or_else(|| tr!("couldn't find the HOME folder").to_string()),
        }
    }

    /// A certificate signed by a trusted CA, valid now, for this host.
    fn check_certificate(&self, cert: &russh::keys::Certificate) -> Result<(), CertError> {
        let (primary, extra) = self.trust_files().map_err(CertError::Fatal)?;
        let mut paths = vec![primary.as_path()];
        if let Some(e) = extra.as_deref() {
            paths.push(e);
        }
        let host_key = russh::keys::PublicKey::from(cert.public_key().clone());
        let ca_key = russh::keys::PublicKey::from(cert.signature_key().clone());
        if crate::known_hosts::is_revoked(&paths, &self.host, self.port, &host_key)
            .map_err(CertError::Fatal)?
            .is_some()
            || crate::known_hosts::is_revoked(&paths, &self.host, self.port, &ca_key)
                .map_err(CertError::Fatal)?
                .is_some()
        {
            return Err(CertError::Fatal(tr!("key or CA revoked in known_hosts").into()));
        }
        if !cert.critical_options().is_empty() {
            return Err(CertError::Other(
                tr!("the certificate has unsupported critical options").into(),
            ));
        }
        let cas = crate::known_hosts::cert_authorities(&paths, &self.host, self.port).map_err(CertError::Fatal)?;
        if cas.is_empty() {
            return Err(CertError::Other(
                tr!("no @cert-authority in known_hosts covers this host").into(),
            ));
        }
        if cert.cert_type() != russh::keys::ssh_key::certificate::CertType::Host {
            return Err(CertError::Other(tr!("not a host certificate").into()));
        }
        let fps: Vec<_> = cas.iter().map(|k| k.fingerprint(HashAlg::Sha256)).collect();
        cert.validate(fps.iter())
            .map_err(|e| CertError::Other(tr!("invalid certificate: {e}", e = e)))?;
        let principals = cert.valid_principals();
        // Patterns too (`*.example.com`), as OpenSSH takes them.
        if !principals.is_empty()
            && !principals
                .iter()
                .any(|p| crate::known_hosts::glob_match_ci(p, &self.host))
        {
            return Err(CertError::Other(tr!("the certificate isn't for “{}”", self.host)));
        }
        Ok(())
    }
}

impl client::Handler for Client {
    type Error = anyhow::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        if let Some(e) = &self.extras {
            let fp = match key {
                PublicKeyOrCertificate::PublicKey { key, .. } => key.fingerprint(HashAlg::Sha256),
                PublicKeyOrCertificate::Certificate(cert) => {
                    russh::keys::PublicKey::from(cert.public_key().clone()).fingerprint(HashAlg::Sha256)
                }
            };
            *e.host_key.lock().unwrap_or_else(|e| e.into_inner()) = Some(fp.to_string());
        }
        let plain;
        let key = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key,
            PublicKeyOrCertificate::Certificate(cert) => match self.check_certificate(cert) {
                Ok(()) => {
                    self.tty.info(&tr!(
                        "Valid host certificate (signed by {}).",
                        cert.signature_key().fingerprint(HashAlg::Sha256)
                    ));
                    return Ok(true);
                }
                Err(CertError::Fatal(why)) => {
                    self.tty.error(&tr!("Host certificate refused: {why}.", why = why));
                    return Ok(false);
                }
                Err(CertError::Other(why)) => {
                    // Like OpenSSH: fall back to the plain host key.
                    self.tty.info(&tr!("Host certificate not accepted: {why}.", why = why));
                    plain = russh::keys::PublicKey::from(cert.public_key().clone());
                    &plain
                }
            },
        };
        let (primary, extra) = self.trust_files().map_err(|e| anyhow!("{e}"))?;
        match crate::known_hosts::check_host_key(&primary, extra.as_deref(), &self.host, self.port, key) {
            Ok(crate::known_hosts::Verify::Matched) => Ok(true),
            Ok(crate::known_hosts::Verify::Revoked { line }) => {
                self.tty.error(&tr!(
                    "WARNING! THE HOST KEY IS REVOKED (known_hosts line {line}).\nConnection refused.",
                    line = line
                ));
                Ok(false)
            }
            Ok(crate::known_hosts::Verify::Changed { line }) => {
                self.tty.error(&tr!(
                    "WARNING! THE HOST KEY HAS CHANGED (known_hosts line {line}).\nSomeone could be intercepting the connection. Connection refused.",
                    line = line
                ));
                Ok(false)
            }
            Ok(crate::known_hosts::Verify::Unknown) if self.host_key == HostKeyPolicy::Strict => {
                self.tty.error(&tr!(
                    "'{}' isn't in known_hosts and the connection only accepts known keys. Connection refused.",
                    self.host
                ));
                Ok(false)
            }
            Ok(crate::known_hosts::Verify::Unknown) if self.host_key == HostKeyPolicy::AcceptNew => {
                let fp = key.fingerprint(HashAlg::Sha256);
                match crate::known_hosts::learn_host_key(&primary, &self.host, self.port, key) {
                    Ok(()) => {
                        self.tty.info(&tr!(
                            "'{}' added to known_hosts ({} {fp}).",
                            self.host,
                            key.algorithm().as_str(),
                            fp = fp
                        ));
                        Ok(true)
                    }
                    Err(crate::known_hosts::LearnError::Changed { line }) => {
                        self.tty.error(&tr!(
                            "WARNING! THE HOST KEY HAS CHANGED (known_hosts line {line}).\nSomeone could be intercepting the connection. Connection refused.",
                            line = line
                        ));
                        Ok(false)
                    }
                    Err(crate::known_hosts::LearnError::Revoked { line }) => {
                        self.tty.error(&tr!(
                            "WARNING! THE HOST KEY IS REVOKED (known_hosts line {line}).\nConnection refused.",
                            line = line
                        ));
                        Ok(false)
                    }
                    Err(crate::known_hosts::LearnError::Io(e)) => {
                        self.tty.error(&tr!("Couldn't save to known_hosts: {e}", e = e));
                        Ok(true)
                    }
                }
            }
            Ok(crate::known_hosts::Verify::Unknown) => {
                let fp = key.fingerprint(HashAlg::Sha256);
                self.tty.print(&tr!(
                    "The authenticity of '{}' can't be established.\n{} key fingerprint is {}.\n",
                    self.host,
                    key.algorithm().as_str(),
                    fp
                ));
                let _waiting = UserWaitGuard::new(&self.user_wait);
                loop {
                    let a = self
                        .tty
                        .read_line(tr!("Are you sure you want to continue connecting (yes/no)? "), true)
                        .await?;
                    match a.trim().to_ascii_lowercase().as_str() {
                        "yes" | "y" | "si" | "sí" => {
                            match crate::known_hosts::learn_host_key(&primary, &self.host, self.port, key) {
                                Ok(()) => {
                                    self.tty.info(&tr!("'{}' added to known_hosts.", self.host));
                                    return Ok(true);
                                }
                                Err(crate::known_hosts::LearnError::Changed { line }) => {
                                    self.tty.error(&tr!(
                                        "WARNING! THE HOST KEY HAS CHANGED (known_hosts line {line}).\nSomeone could be intercepting the connection. Connection refused.",
                                        line = line
                                    ));
                                    return Ok(false);
                                }
                                Err(crate::known_hosts::LearnError::Revoked { line }) => {
                                    self.tty.error(&tr!(
                                        "WARNING! THE HOST KEY IS REVOKED (known_hosts line {line}).\nConnection refused.",
                                        line = line
                                    ));
                                    return Ok(false);
                                }
                                Err(crate::known_hosts::LearnError::Io(e)) => {
                                    self.tty.error(&tr!("Couldn't save to known_hosts: {e}", e = e));
                                    return Ok(true);
                                }
                            }
                        }
                        "no" | "n" => return Ok(false),
                        _ => {}
                    }
                }
            }
            Err(e) => {
                self.tty.error(&tr!("Error reading known_hosts: {e}", e = e));
                Ok(false)
            }
        }
    }

    async fn auth_banner(&mut self, banner: &str, _s: &mut client::Session) -> Result<(), Self::Error> {
        self.tty.print(&sanitize_server_text(banner));
        Ok(())
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _s: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let Some((fw_id, host, port)) = self
            .extras
            .as_ref()
            .and_then(|e| e.forwards.remote_entry(connected_address, connected_port))
        else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        let extras = self.extras.clone();
        let task = tokio::spawn(async move {
            if let Ok(t) = tokio::net::TcpStream::connect((host.as_str(), port)).await {
                crate::forward::pipe(t, channel.into_stream()).await;
            }
        });
        if let Some(e) = extras {
            e.forwards.track_pipe(Some(fw_id), task.abort_handle());
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _s: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let sock = self
            .extras
            .as_ref()
            .filter(|e| e.agent.load(std::sync::atomic::Ordering::Acquire))
            .and_then(|e| e.agent_socket.clone());
        let Some(sock) = sock else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        tokio::spawn(async move {
            if let Ok(agent) = tokio::net::UnixStream::connect(sock).await {
                crate::forward::pipe(agent, channel.into_stream()).await;
            }
        });
        Ok(())
    }

    async fn server_channel_open_x11(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _s: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let Some(display) = self
            .extras
            .as_ref()
            .and_then(|e| e.x11.lock().unwrap_or_else(|e| e.into_inner()).clone())
        else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        reply.accept().await;
        let tty = self.tty.clone();
        tokio::spawn(async move {
            if let Err(e) = x11_bridge(&display, channel).await {
                if e.kind() == std::io::ErrorKind::PermissionDenied {
                    tty.error(&tr!("X11: connection refused ({e}).", e = e));
                } else {
                    tty.error(&tr!(
                        "X11: couldn't open the local X server ({e}). Is XQuartz running?",
                        e = e
                    ));
                }
            }
        });
        Ok(())
    }
}

async fn x11_bridge(display: &crate::x11::Display, channel: russh::Channel<client::Msg>) -> std::io::Result<()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // The remote side only knows a throwaway cookie: check it and swap in the
    // real one before anything reaches the local X server.
    let mut remote = channel.into_stream();
    let bad = |e: String| std::io::Error::new(std::io::ErrorKind::PermissionDenied, e);
    let setup = tokio::time::timeout(Duration::from_secs(10), async {
        let mut header = [0u8; crate::x11::SETUP_HEADER];
        remote.read_exact(&mut header).await?;
        let body_len = crate::x11::setup_body_len(&header).ok_or_else(|| bad(tr!("malformed X11 request").into()))?;
        let mut body = vec![0u8; body_len];
        remote.read_exact(&mut body).await?;
        display.rewrite_setup(&header, &body).map_err(bad)
    })
    .await
    .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "X11 setup timed out"))??;
    match &display.socket {
        crate::x11::Socket::Unix(p) => {
            let mut s = tokio::time::timeout(Duration::from_secs(10), tokio::net::UnixStream::connect(p))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "X11 connect timed out"))??;
            tokio::time::timeout(Duration::from_secs(10), s.write_all(&setup))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "X11 write timed out"))??;
            crate::forward::pipe(s, remote).await;
        }
        crate::x11::Socket::Tcp(h, port) => {
            let mut s = tokio::time::timeout(
                Duration::from_secs(10),
                tokio::net::TcpStream::connect((h.as_str(), *port)),
            )
            .await
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "X11 connect timed out"))??;
            tokio::time::timeout(Duration::from_secs(10), s.write_all(&setup))
                .await
                .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "X11 write timed out"))??;
            crate::forward::pipe(s, remote).await;
        }
    }
    Ok(())
}

pub type SshHandle = Arc<Handle<Client>>;

/// The tab's current connection, shared with SFTP; empty while disconnected.
pub type HandleSlot = Arc<std::sync::Mutex<Option<SshHandle>>>;

/// Client settings; host certificates are requested only when known_hosts
/// trusts a CA for this host.
fn client_config(target: &SshTarget) -> Arc<client::Config> {
    let mut preferred = russh::Preferred::default();
    let user_kh = user_known_hosts_file();
    let gw_kh = target.gateway.as_ref().map(|g| g.known_hosts_path());
    let mut ca_paths = Vec::new();
    if let Some(p) = gw_kh.as_deref() {
        ca_paths.push(p);
    }
    if let Some(p) = user_kh.as_deref() {
        ca_paths.push(p);
    }
    if !ca_paths.is_empty()
        && crate::known_hosts::cert_authorities(&ca_paths, &target.host, target.port).is_ok_and(|cas| !cas.is_empty())
    {
        preferred.host_key_certificates = std::borrow::Cow::Owned(vec![
            russh::keys::Algorithm::Ed25519,
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::EcdsaCurve::NistP256,
            },
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::EcdsaCurve::NistP384,
            },
            russh::keys::Algorithm::Ecdsa {
                curve: russh::keys::EcdsaCurve::NistP521,
            },
            russh::keys::Algorithm::Rsa {
                hash: Some(HashAlg::Sha512),
            },
            russh::keys::Algorithm::Rsa {
                hash: Some(HashAlg::Sha256),
            },
        ]);
    }
    // The file this host's key is checked against.
    if let Some(p) = gw_kh.as_deref().or(user_kh.as_deref()) {
        preferred.key = std::borrow::Cow::Owned(crate::known_hosts::recorded_first(
            p,
            &target.host,
            target.port,
            &preferred.key,
        ));
    }
    let o = &target.options;
    if o.compression {
        preferred.compression = std::borrow::Cow::Borrowed(&[
            russh::compression::ZLIB_LEGACY,
            russh::compression::ZLIB,
            russh::compression::NONE,
        ]);
    }
    if o.legacy_algorithms {
        let mut kex = preferred.kex.to_vec();
        kex.extend([
            russh::kex::ECDH_SHA2_NISTP256,
            russh::kex::ECDH_SHA2_NISTP384,
            russh::kex::ECDH_SHA2_NISTP521,
            russh::kex::DH_G14_SHA1,
            russh::kex::DH_GEX_SHA1,
            russh::kex::DH_G1_SHA1,
        ]);
        preferred.kex = std::borrow::Cow::Owned(kex);
        let mut cipher = preferred.cipher.to_vec();
        cipher.extend([
            russh::cipher::AES_128_GCM,
            russh::cipher::AES_256_CBC,
            russh::cipher::AES_192_CBC,
            russh::cipher::AES_128_CBC,
        ]);
        preferred.cipher = std::borrow::Cow::Owned(cipher);
        let mut mac = preferred.mac.to_vec();
        mac.extend([russh::mac::HMAC_SHA1_ETM, russh::mac::HMAC_SHA1]);
        preferred.mac = std::borrow::Cow::Owned(mac);
    }
    Arc::new(client::Config {
        inactivity_timeout: None,
        keepalive_interval: (o.keepalive_secs > 0).then(|| std::time::Duration::from_secs(u64::from(o.keepalive_secs))),
        keepalive_max: 4,
        preferred,
        ..Default::default()
    })
}

/// Whether a server prompt asks for a one-time code and not the password.
/// Whole words only, and not those of who signs in where: FreeBSD asks
/// "Password for alice@shopping:", which has "pin" inside.
fn asks_second_factor(prompt: &str, user: &str, host: &str) -> bool {
    const WORDS: [&str; 16] = [
        "passcode",
        "passcodes",
        "otp",
        "totp",
        "hotp",
        "oath",
        "token",
        "tokencode",
        "securid",
        "duo",
        "code",
        "codes",
        "pin",
        "pincode",
        "authenticator",
        "2fa",
    ];
    let short_host = host.split('.').next().unwrap_or(host);
    prompt
        .to_lowercase()
        .split_whitespace()
        .filter(|w| {
            let w = w.trim_matches(|c: char| !c.is_alphanumeric());
            !w.contains('@') && ![user, host, short_host].iter().any(|n| w == n.to_lowercase())
        })
        .flat_map(|w| w.split(|c: char| !c.is_alphanumeric()))
        .any(|w| WORDS.contains(&w))
}

type ConnectFut<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Result<(Handle<Client>, Vec<Handle<Client>>)>> + Send + 'a>>;

/// Connect (through ProxyJump if configured) and authenticate.
/// Returns the target handle alongside any jump-host handles that must stay alive.
fn connect_and_auth<'a>(
    target: &'a SshTarget,
    tty: &'a Tty,
    depth: usize,
    extras: Option<Arc<Extras>>,
) -> ConnectFut<'a> {
    Box::pin(async move {
        if depth > 8 {
            bail!("{}", tr!("too many ProxyJump hops"));
        }
        let user_wait = Arc::new(UserWait::default());
        let handler = Client {
            host: target.host.clone(),
            port: target.port,
            tty: tty.weak(),
            extras,
            user_wait: user_wait.clone(),
            host_key: target.options.host_key,
            known_hosts: target.gateway.as_ref().map(|g| g.known_hosts_path()),
        };
        let timeout = std::time::Duration::from_secs(u64::from(target.options.connect_timeout_secs.max(1)));
        let late = || anyhow!("{}", tr!("timed out connecting to {}:{}", target.host, target.port));
        let mut jumps = Vec::new();
        let mut handle = if let Some(jump) = &target.proxy_jump {
            // "a,b,c" means a -> b -> c -> target: connect to the last hop
            // through the ones before it, which replace its own ProxyJump.
            let hops: Vec<&str> = jump.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
            let Some((last, earlier)) = hops.split_last() else {
                bail!("{}", tr!("empty ProxyJump"));
            };
            let cfg = tokio::task::spawn_blocking(SshConfig::load_default)
                .await
                .unwrap_or_default();
            let mut jt = SshTarget::resolve(last, &cfg);
            if !earlier.is_empty() {
                jt.proxy_jump = Some(earlier.join(","));
            }
            // Behind a gateway, the first hop goes through it too.
            jt.gateway = target.gateway.clone();
            // Jump hosts connect the same way as the target, keeping their own IdentitiesOnly.
            jt.options = SshOptions {
                identities_only: jt.options.identities_only,
                env: BTreeMap::new(),
                ..target.options.clone()
            };
            tty.info(&tr!("Jumping through {}…", jt.label()));
            let (jh, mut inner_jumps) = connect_and_auth(&jt, tty, depth + 1, None).await?;
            let ch = tokio::time::timeout(
                timeout,
                jh.channel_open_direct_tcpip(target.host.clone(), target.port as u32, "127.0.0.1", 0),
            )
            .await
            .map_err(|_| late())?
            .context(tr!("opening the ProxyJump tunnel"))?;
            let stream = ch.into_stream();
            jumps.push(jh);
            jumps.append(&mut inner_jumps);
            timeout_excluding_prompts(
                timeout,
                &user_wait,
                client::connect_stream(client_config(target), stream, handler),
            )
            .await
            .ok_or_else(late)??
        } else if let Some(gw) = &target.gateway {
            if target.proxy.kind != crate::proxy::ProxyKind::None {
                tty.info(tr!("The gateway replaces the connection's proxy."));
            }
            tty.info(&tr!("Going through the gateway “{}”…", gw.name));
            let stream = crate::gateway::connect_with_policy(
                gw,
                &target.host,
                target.port,
                &target.user,
                target.options.host_key,
                tty,
            )
            .await
            .map_err(|e| anyhow!("{e}"))?;
            timeout_excluding_prompts(
                timeout,
                &user_wait,
                client::connect_stream(client_config(target), stream, handler),
            )
            .await
            .ok_or_else(late)??
        } else if target.proxy.kind == crate::proxy::ProxyKind::None {
            timeout_excluding_prompts(
                timeout,
                &user_wait,
                client::connect(client_config(target), (target.host.as_str(), target.port), handler),
            )
            .await
            .ok_or_else(late)??
        } else {
            tty.info(&tr!("Using proxy {}…", target.proxy.kind.label()));
            let stream = tokio::time::timeout(
                timeout,
                crate::proxy::connect_logged(&target.proxy, &target.host, target.port, &target.user, {
                    let tty = tty.clone();
                    move |line| tty.error(&format!("ProxyCommand: {}", sanitize_server_text(&line)))
                }),
            )
            .await
            .map_err(|_| late())?
            .map_err(|e| anyhow!("{e}"))?;
            timeout_excluding_prompts(
                timeout,
                &user_wait,
                client::connect_stream(client_config(target), stream, handler),
            )
            .await
            .ok_or_else(late)??
        };
        authenticate(&mut handle, target, tty).await?;
        Ok((handle, jumps))
    })
}

/// A stream to `host:port` opened by an SSH server, as `ssh -J` does: the
/// way SSH gateways reach hosts for every protocol. `jump` is an alias,
/// `user@host[:port]` or a chain `a,b`; the jump connections stay open as
/// long as the stream.
pub(crate) async fn open_tunnel(
    jump: &str,
    host: &str,
    port: u16,
    host_key: HostKeyPolicy,
    via: Option<&crate::gateway::Gateway>,
    tty: &Tty,
) -> Result<Box<dyn crate::proxy::Stream>> {
    let hops: Vec<&str> = jump.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
    let Some((last, earlier)) = hops.split_last() else {
        bail!("{}", tr!("the gateway's SSH server is missing"));
    };
    let cfg = tokio::task::spawn_blocking(SshConfig::load_default)
        .await
        .unwrap_or_default();
    let mut jt = SshTarget::resolve(last, &cfg);
    if !earlier.is_empty() {
        jt.proxy_jump = Some(earlier.join(","));
    }
    jt.options.host_key = host_key;
    // A jump gateway that hangs from another gateway is reached through it.
    jt.gateway = via.cloned();
    tty.info(&tr!("Jumping through {}…", jt.label()));
    let (jh, hops) = connect_and_auth(&jt, tty, 1, None).await?;
    let ch = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        jh.channel_open_direct_tcpip(host.to_string(), u32::from(port), "127.0.0.1", 0),
    )
    .await
    .map_err(|_| {
        anyhow!(
            "{}",
            tr!(
                "timed out opening the tunnel to {host}:{port}",
                host = host,
                port = port
            )
        )
    })?
    .with_context(|| tr!("opening the tunnel to {host}:{port}", host = host, port = port))?;
    Ok(Box::new(Tunnel {
        stream: ch.into_stream(),
        _jumps: (jh, hops),
    }))
}

/// A direct-tcpip channel plus the SSH connections it rides on.
struct Tunnel {
    stream: russh::ChannelStream<client::Msg>,
    _jumps: (Handle<Client>, Vec<Handle<Client>>),
}

impl tokio::io::AsyncRead for Tunnel {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for Tunnel {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.stream).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

// CertificateFile can name a certificate whose private key is in the
// agent as a plain identity. Ask it to sign with that exact key blob.
struct AgentKey<'a> {
    agent: &'a mut russh::keys::agent::client::AgentClient<tokio::net::UnixStream>,
    identity: &'a russh::keys::agent::AgentIdentity,
}

impl russh::Signer for AgentKey<'_> {
    type Error = russh::AgentAuthError;
    async fn auth_sign(
        &mut self,
        _: &russh::keys::agent::AgentIdentity,
        hash: Option<HashAlg>,
        bytes: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        self.agent.auth_sign(self.identity, hash, bytes).await
    }
}

fn user_certificates(explicit: &[PathBuf], files: &[PathBuf]) -> Vec<russh::keys::Certificate> {
    let paths = if explicit.is_empty() {
        files
            .iter()
            .map(|path| {
                let base = if path.extension().is_some_and(|ext| ext == "pub") {
                    path.with_extension("")
                } else {
                    path.clone()
                };
                let mut cert = base.into_os_string();
                cert.push("-cert.pub");
                PathBuf::from(cert)
            })
            .collect()
    } else {
        explicit.to_vec()
    };
    paths
        .into_iter()
        .filter(|p| p != std::path::Path::new("none"))
        .filter_map(|path| russh::keys::Certificate::read_file(&path).ok())
        .filter(|cert| cert.cert_type() == russh::keys::ssh_key::certificate::CertType::User)
        .collect()
}

async fn load_key(path: &std::path::Path, pass: Option<String>) -> Result<russh::keys::PrivateKey, russh::keys::Error> {
    let path = path.to_owned();
    tokio::task::spawn_blocking(move || russh::keys::load_secret_key(path, pass.as_deref()))
        .await
        .map_err(std::io::Error::other)?
}

async fn authenticate(handle: &mut Handle<Client>, target: &SshTarget, tty: &Tty) -> Result<()> {
    let user = target.user.clone();
    let rsa_hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();

    let m = target.auth;
    let use_agent = matches!(m, AuthMethod::Auto | AuthMethod::Agent);
    let use_keys = matches!(m, AuthMethod::Auto | AuthMethod::Key);
    let use_password = matches!(m, AuthMethod::Auto | AuthMethod::Password);
    // A saved password is tried once, silently, before asking. The Keychain
    // can block (it may show a dialog), so it is read off the async threads.
    let mut saved = crate::keychain::get_async(target.keychain_id.clone().filter(|_| use_password)).await;
    let remember = |pass: &str| {
        if let Some(id) = &target.keychain_id {
            crate::keychain::set(id, pass);
        }
    };

    // Servers count every rejected key against MaxAuthTries (6 by default),
    // so the keys configured for this host go first and the rest of the agent
    // is capped, leaving room for the key files and the password.
    const MAX_AGENT_TRIES: usize = 5;
    let identities_only = target.options.identities_only;
    let mut files = target.identity_files.clone();
    if files.is_empty() {
        for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
            files.push(expand_tilde(&format!("~/.ssh/{name}")));
        }
    }
    let (configured, certs) = if use_keys || use_agent {
        let paths = files.clone();
        let explicit = target
            .identity
            .as_ref()
            .map(|i| i.certificates.clone())
            .unwrap_or_default();
        tokio::task::spawn_blocking(move || {
            let configured = paths
                .iter()
                .filter_map(|p| public_half(p).map(|key| (p.clone(), key)))
                .collect::<Vec<_>>();
            (configured, user_certificates(&explicit, &paths))
        })
        .await?
    } else {
        Default::default()
    };
    let is_configured = |k: &russh::keys::PublicKey| configured.iter().any(|(_, c)| c.key_data() == k.key_data());
    let mut partial = false;
    // Keys the server already turned down through the agent.
    let mut rejected: Vec<russh::keys::PublicKey> = Vec::new();

    let mut allowed_methods = match handle.authenticate_none(&user).await {
        Ok(AuthResult::Success) => return Ok(()),
        Ok(AuthResult::Failure { remaining_methods, .. }) => Some(remaining_methods),
        Err(_) => None,
    };

    // 1. ssh-agent. Prioritize configured certificates, then their
    // matching plain keys. A refused certificate does not reject the key.
    use russh::keys::agent::AgentIdentity;
    if use_agent
        && let Some(socket) = target.agent_socket()
        && let Ok(mut agent) = russh::keys::agent::client::AgentClient::connect_uds(socket).await
        && let Ok(ids) = agent.request_identities().await
    {
        let mut offers = Vec::new();
        for cert in &certs {
            if let Some(id) = ids.iter().find(|id| id.public_key().key_data() == cert.public_key()) {
                offers.push((id, Some(cert), true));
            }
        }
        for id in &ids {
            let configured = is_configured(&id.public_key());
            if identities_only && !configured {
                continue;
            }
            let cert = match id {
                AgentIdentity::Certificate { certificate, .. } => {
                    if certificate.cert_type() != russh::keys::ssh_key::certificate::CertType::User
                        || certs.contains(certificate)
                    {
                        continue;
                    }
                    Some(certificate)
                }
                AgentIdentity::PublicKey { .. } => None,
            };
            offers.push((id, cert, configured));
        }
        offers.sort_by_key(|(_, cert, configured)| (!configured, cert.is_none()));
        let limit = if m == AuthMethod::Agent {
            offers.len()
        } else {
            MAX_AGENT_TRIES
        };
        for (id, cert, _) in offers.into_iter().take(limit) {
            let key = id.public_key().into_owned();
            let result = if let Some(cert) = cert {
                handle
                    .authenticate_certificate_with(
                        &user,
                        cert.clone(),
                        rsa_hash,
                        &mut AgentKey {
                            agent: &mut agent,
                            identity: id,
                        },
                    )
                    .await
            } else {
                handle
                    .authenticate_publickey_with(&user, key.clone(), rsa_hash, &mut agent)
                    .await
            };
            if let Ok(result) = result {
                match result {
                    AuthResult::Success => return Ok(()),
                    AuthResult::Failure {
                        remaining_methods,
                        partial_success,
                    } => {
                        allowed_methods = Some(remaining_methods);
                        if partial_success {
                            partial = true;
                            break;
                        }
                        if cert.is_none() {
                            rejected.push(key);
                        }
                    }
                }
            }
        }
    }

    // 2. Key files (configured ones, else the usual defaults)
    'files: for path in files
        .iter()
        .filter(|p| use_keys && !partial && !p.extension().is_some_and(|e| e == "pub") && p.as_os_str() != "none")
    {
        // Same key the agent already offered: no point asking for its passphrase.
        if certs.is_empty()
            && let Some((_, public)) = configured.iter().find(|(p, _)| p == path)
            && rejected.iter().any(|r| r.key_data() == public.key_data())
        {
            continue;
        }
        let key = match load_key(path, None).await {
            Ok(k) => k,
            Err(russh::keys::Error::KeyIsEncrypted) => {
                let mut key = None;
                for _ in 0..3 {
                    let pass = tty
                        .read_line(&tr!("Passphrase for {}: ", path.display()), false)
                        .await?;
                    match load_key(path, Some(pass)).await {
                        Ok(k) => {
                            key = Some(k);
                            break;
                        }
                        Err(_) => tty.error(tr!("Wrong passphrase.")),
                    }
                }
                match key {
                    Some(k) => k,
                    None => continue,
                }
            }
            Err(_) => continue,
        };
        let key = Arc::new(key);
        for cert in certs.iter().filter(|c| c.public_key() == key.public_key().key_data()) {
            match handle
                .authenticate_openssh_cert(&user, key.clone(), cert.clone())
                .await?
            {
                AuthResult::Success => return Ok(()),
                AuthResult::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    allowed_methods = Some(remaining_methods);
                    if partial_success {
                        break 'files;
                    }
                }
            }
        }
        if rejected.iter().any(|r| r.key_data() == key.public_key().key_data()) {
            continue;
        }
        let key = PrivateKeyWithHashAlg::new(key, rsa_hash);
        match handle.authenticate_publickey(&user, key).await {
            Ok(AuthResult::Success) => return Ok(()),
            Ok(AuthResult::Failure {
                remaining_methods,
                partial_success,
            }) => {
                allowed_methods = Some(remaining_methods);
                if partial_success {
                    break;
                }
            }
            Err(_) => {}
        }
    }

    if !use_password {
        bail!(
            "{}",
            tr!(
                "authentication failed for {user}@{} (method: {})",
                user = user,
                target.host,
                m.label()
            )
        );
    }

    // 3. Keyboard-interactive (covers most password + 2FA setups)
    let kbd_allowed = allowed_methods
        .as_ref()
        .is_none_or(|ms| ms.contains(&russh::MethodKind::KeyboardInteractive));
    if kbd_allowed && let Ok(mut resp) = handle.authenticate_keyboard_interactive_start(&user, None).await {
        let mut info_count = 0;
        let mut prompt_rounds = 0;
        // The answer to a lone hidden prompt is the password: keep it to save it.
        let mut typed: Option<String> = None;
        let mut used_saved = false;
        // Whether the server has already shown what it thought of the saved
        // password: a later failure (say, a wrong 2FA code) says nothing about it.
        let mut saved_judged = false;
        let mut password_prompt = String::new();
        loop {
            match resp {
                KeyboardInteractiveAuthResponse::Success => {
                    if let Some(p) = &typed {
                        remember(p);
                    }
                    return Ok(());
                }
                KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                } => {
                    allowed_methods = Some(remaining_methods);
                    if partial_success {
                        if let Some(p) = &typed {
                            remember(p);
                        }
                    } else if used_saved && !saved_judged {
                        // The saved password is stale.
                        if let Some(id) = &target.keychain_id {
                            crate::keychain::forget(id);
                        }
                        tty.error(tr!("The saved password is no longer valid."));
                    }
                    break;
                }
                KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                } => {
                    info_count += 1;
                    if info_count > 16 {
                        break;
                    }
                    if !name.is_empty() {
                        tty.print(&format!("{}\n", sanitize_server_text(&name)));
                    }
                    if !instructions.is_empty() {
                        tty.print(&format!("{}\n", sanitize_server_text(&instructions)));
                    }
                    if prompts.is_empty() {
                        resp = handle.authenticate_keyboard_interactive_respond(Vec::new()).await?;
                        continue;
                    }
                    prompt_rounds += 1;
                    if prompt_rounds > 6 {
                        break;
                    }
                    let low = prompts[0].prompt.to_ascii_lowercase();
                    let is_second_factor = asks_second_factor(&prompts[0].prompt, &user, &target.host);
                    let looks_like_password = prompts.len() == 1
                        && !prompts[0].echo
                        && !is_second_factor
                        && (prompts[0].prompt.is_empty() || low.contains("password") || low.contains("passphrase"));
                    let mut retyping = false;
                    if used_saved && !saved_judged {
                        saved_judged = true;
                        if looks_like_password && prompts[0].prompt == password_prompt {
                            // Asked for the password again: the saved one was wrong.
                            if let Some(id) = &target.keychain_id {
                                crate::keychain::forget(id);
                            }
                            tty.error(tr!("The saved password is no longer valid."));
                            retyping = true;
                        }
                    }
                    let mut answers = Vec::new();
                    if looks_like_password
                        && prompt_rounds == 1
                        && let Some(p) = saved.take()
                    {
                        used_saved = true;
                        password_prompt = prompts[0].prompt.clone();
                        answers.push(p);
                    }
                    if answers.is_empty() {
                        for p in prompts {
                            let label = if p.prompt.is_empty() {
                                format!("{user}@{} password: ", target.host)
                            } else {
                                sanitize_server_text(&p.prompt)
                            };
                            answers.push(tty.read_line(&label, p.echo).await?);
                        }
                        if (prompt_rounds == 1 || retyping) && looks_like_password {
                            typed = Some(answers[0].clone());
                        }
                    }
                    resp = handle.authenticate_keyboard_interactive_respond(answers).await?;
                }
            }
        }
    }

    // 4. Plain password (only if server lists Password as an allowed method).
    let password_allowed = allowed_methods
        .as_ref()
        .is_none_or(|ms| ms.contains(&russh::MethodKind::Password));
    if !password_allowed {
        bail!(
            "{}",
            tr!("authentication failed for {user}@{}", user = user, target.host)
        );
    }
    if let Some(pass) = saved.take() {
        match handle.authenticate_password(&user, pass.clone()).await? {
            AuthResult::Success => return Ok(()),
            AuthResult::Failure {
                partial_success: true, ..
            } => {
                remember(&pass);
                bail!(
                    "{}",
                    tr!("authentication failed for {user}@{}", user = user, target.host)
                );
            }
            AuthResult::Failure { .. } => {
                if let Some(id) = &target.keychain_id {
                    crate::keychain::forget(id);
                }
                tty.error(tr!("The saved password is no longer valid."));
            }
        }
    }
    for _ in 0..3 {
        let pass = tty
            .read_line(&format!("{user}@{}'s password: ", target.host), false)
            .await?;
        match handle.authenticate_password(&user, pass.clone()).await? {
            AuthResult::Success => {
                remember(&pass);
                return Ok(());
            }
            AuthResult::Failure {
                partial_success: true, ..
            } => {
                remember(&pass);
                break;
            }
            AuthResult::Failure { .. } => {
                tty.error(tr!("Permission denied, please try again."));
            }
        }
    }
    bail!(
        "{}",
        tr!("authentication failed for {user}@{}", user = user, target.host)
    )
}

/// Public key of an identity file, from itself if `*.pub` or from its `.pub` sibling.
fn public_half(private: &std::path::Path) -> Option<russh::keys::PublicKey> {
    if private.extension().is_some_and(|e| e == "pub") {
        return russh::keys::load_public_key(private).ok();
    }
    let mut name = private.as_os_str().to_owned();
    name.push(".pub");
    russh::keys::load_public_key(PathBuf::from(name)).ok()
}

// ---- glue between the async SSH channel and the blocking Session I/O ----------

pub(crate) struct ChanReader {
    pub(crate) rx: flume::Receiver<Vec<u8>>,
    pub(crate) pending: Vec<u8>,
}

thread_local! {
    /// Set on a session's reader thread while it runs a Zmodem transfer.
    static POLL_READS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// While alive, [`ChanReader`] reads on this thread give up every 100 ms
/// (`Interrupted`), so a Zmodem transfer notices ⌃C even when no data comes.
/// Otherwise they block until data or the end, without waking an idle tab.
pub(crate) struct PollReads(bool);

impl PollReads {
    pub(crate) fn start() -> Self {
        Self(POLL_READS.replace(true))
    }
}

impl Drop for PollReads {
    fn drop(&mut self) {
        POLL_READS.set(self.0);
    }
}

impl Read for ChanReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pending.is_empty() {
            let next = if POLL_READS.get() {
                self.rx.recv_timeout(std::time::Duration::from_millis(100))
            } else {
                self.rx.recv().map_err(|_| flume::RecvTimeoutError::Disconnected)
            };
            match next {
                Ok(v) => self.pending = v,
                Err(flume::RecvTimeoutError::Timeout) => {
                    return Err(std::io::Error::new(std::io::ErrorKind::Interrupted, "poll"));
                }
                Err(flume::RecvTimeoutError::Disconnected) => return Ok(0),
            }
        }
        let n = buf.len().min(self.pending.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

pub(crate) struct ChanWriter(pub(crate) flume::Sender<Vec<u8>>);

impl Write for ChanWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0
            .send(buf.to_vec())
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::BrokenPipe, "closed"))?;
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct ChanResizer(flume::Sender<(GridSize, u16, u16)>);

impl Resizer for ChanResizer {
    fn resize(&self, size: GridSize, w: u16, h: u16) {
        let _ = self.0.send((size, w, h));
    }
}

/// Start an SSH session. Returns immediately; connection progress, prompts and
/// errors appear inside the terminal.
#[cfg(test)]
pub fn connect_session(target: SshTarget) -> Session {
    connect_session_with_snapshot(target, None)
}

/// Opens the connection, restoring a saved screen and scrollback first,
/// before anything the connection prints.
pub fn connect_session_with_snapshot(target: SshTarget, snapshot: Option<&[u8]>) -> Session {
    let forwards = crate::forward::Forwards::new(&target.forwards);
    start_session(target, snapshot, Group::new(forwards))
}

/// A new tab with its own shell, PTY, size and history on the live
/// connection of `source` ("Duplicate over this connection"): no new sign-in,
/// and the forwards, agent and X11 forwarding are those of that connection.
/// When the connection is down there is nothing to share, and the error says
/// that a new connection (Duplicate) is needed.
pub fn duplicate_session(source: &Session) -> Result<Session, String> {
    let Some(Launch::Ssh(target)) = &source.launch else {
        return Err(tr!("Only SSH tabs can share their connection.").into());
    };
    let group =
        group_of(&source.ssh_handle).ok_or_else(|| tr!("This tab has no SSH connection to share.").to_string())?;
    if group.live().is_none() {
        return Err(tr!(
            "This tab isn't connected. Reconnect it first, or use Duplicate to open a new connection with its own sign-in."
        )
        .into());
    }
    Ok(start_session(target.clone(), None, group))
}

fn start_session(target: SshTarget, snapshot: Option<&[u8]>, group: Arc<Group>) -> Session {
    let (screen_tx, screen_rx) = flume::unbounded::<Vec<u8>>();
    let (keys_tx, keys_rx) = flume::unbounded::<Vec<u8>>();
    let backlog = keys_tx.downgrade();
    let (resize_tx, resize_rx) = flume::unbounded();
    let initial = GridSize { cols: 80, rows: 24 };
    let mut session = Session::from_streams_with_snapshot(
        initial,
        Box::new(ChanReader {
            rx: screen_rx,
            pending: Vec::new(),
        }),
        Box::new(ChanWriter(keys_tx)),
        Box::new(ChanResizer(resize_tx)),
        snapshot,
    );
    session.launch = Some(Launch::Ssh(target.clone()));
    session.watch_backlog(backlog);
    session.forwards = Some(group.forwards.clone());
    let handle_slot = session.ssh_handle.clone();
    register_group(&handle_slot, &group);
    let link = session.link.clone();
    let down = session.down.clone();
    let tty = Tty::new(screen_tx, keys_rx);
    session.secret_prompt = tty.secret_prompt.clone();

    runtime().spawn(async move {
        use crate::session::{DownInfo, DownWait, LINK_CONNECTING, LINK_DOWN, set_down, set_down_wait, set_link};
        let mut size = (initial, 0, 0);
        loop {
            set_link(&link, LINK_CONNECTING);
            set_down(&down, None);
            let result = run_shell(&target, &group, &tty, &resize_rx, &mut size, &handle_slot, &link).await;
            *handle_slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
            let was_up = link.load(std::sync::atomic::Ordering::Relaxed) == crate::session::LINK_UP;
            let why = match result {
                Ok(End::Exited) | Ok(End::TabClosed) => break,
                Ok(End::Lost) => tr!("The connection was lost.").to_string(),
                Err(e) => format!("{e:#}"),
            };
            set_link(&link, LINK_DOWN);
            let auto = was_up && target.options.auto_reconnect;
            let wait = if auto { DownWait::AutoRetry } else { DownWait::Choice };
            let why = sanitize_server_text(&why).replace('\r', " ");
            set_down(&down, Some(DownInfo::new(&why, was_up, wait)));
            tty.error(&format!("\n{why}"));
            if auto {
                tty.info(crate::i18n::tr(crate::session::AUTO_RECONNECT_HINT));
                if crate::session::auto_reconnect_countdown(&tty.keys).await {
                    tty.print("\n");
                    continue;
                }
                set_down_wait(&down, DownWait::Choice);
            }
            tty.info(crate::i18n::tr(crate::session::RECONNECT_HINT));
            if crate::session::wait_reconnect_choice_async(&tty.keys).await {
                tty.print("\n");
                continue;
            }
            break;
        }
        // Dropping `tty` closes the screen stream -> the tab closes.
    });
    session
}

// ---- connections shared by several tabs ---------------------------------------

/// One authenticated connection and what it carries besides shells: the jump
/// hosts under it, the agent and X11 settings of its handler and the
/// server's key. Each shell on it counts; the last one to end tears it down
/// (forwards stopped, then disconnected once SFTP lets go too).
struct Conn {
    /// Taken when the connection is torn down.
    handle: std::sync::Mutex<Option<SshHandle>>,
    jumps: std::sync::Mutex<Vec<Handle<Client>>>,
    extras: Arc<Extras>,
    /// Shells using it; 0 once it is being torn down (nobody may join then).
    shells: std::sync::Mutex<usize>,
}

impl Conn {
    /// One more shell on it, while it is up and not closing.
    fn join(&self) -> Option<SshHandle> {
        let mut n = self.shells.lock().unwrap_or_else(|e| e.into_inner());
        let h = self
            .handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
            .filter(|h| !h.is_closed())?;
        if *n == 0 {
            return None;
        }
        *n += 1;
        Some(h)
    }

    /// A shell is done with it: the last one stops the forwards and the
    /// agent/X11 forwarding, and disconnects it (and the jump hosts under it)
    /// unless an SFTP panel still uses it.
    async fn leave(&self, group: &Group) {
        {
            let mut n = self.shells.lock().unwrap_or_else(|e| e.into_inner());
            *n = n.saturating_sub(1);
            if *n > 0 {
                return;
            }
        }
        // A newer connection of the group restarted the forwards: they are its own now.
        {
            let live = group.live.lock().unwrap_or_else(|e| e.into_inner());
            if std::ptr::eq(live.as_ptr(), self as *const Conn) {
                group.forwards.stop_all();
            }
        }
        self.extras.agent.store(false, std::sync::atomic::Ordering::Release);
        *self.extras.x11.lock().unwrap_or_else(|e| e.into_inner()) = None;
        let handle = self.handle.lock().unwrap_or_else(|e| e.into_inner()).take();
        let jumps = std::mem::take(&mut *self.jumps.lock().unwrap_or_else(|e| e.into_inner()));
        let Some(handle) = handle else { return };
        // The forward tasks just aborted still hold the connection until they are
        // dropped: give them a moment before counting who else uses it.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        // Only disconnect if no SFTP panel still holds the connection.
        if Arc::strong_count(&handle) <= 1 {
            let _ = handle.disconnect(Disconnect::ByApplication, "", "es").await;
            for jh in jumps {
                let _ = jh.disconnect(Disconnect::ByApplication, "", "es").await;
            }
        } else if !jumps.is_empty() {
            // Still in use (SFTP): the jump hosts carry it, so they stay up
            // until the last user lets go.
            let in_use = Arc::downgrade(&handle);
            drop(handle);
            tokio::spawn(async move {
                while in_use.strong_count() > 0 {
                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                }
                for jh in jumps {
                    let _ = jh.disconnect(Disconnect::ByApplication, "", "es").await;
                }
            });
        }
    }
}

/// The tabs that can share a connection: the one opened from the profile and
/// its "Duplicate over this connection" copies. The forwards belong to the
/// group, so they keep running while any of its tabs is connected. Whichever
/// tab (re)connects first signs in; the others join that connection.
struct Group {
    forwards: Arc<crate::forward::Forwards>,
    live: std::sync::Mutex<std::sync::Weak<Conn>>,
    /// Held while a tab of the group signs in, so a second tab reconnecting
    /// at the same time waits and joins instead of signing in again.
    connecting: tokio::sync::Mutex<()>,
}

impl Group {
    fn new(forwards: Arc<crate::forward::Forwards>) -> Arc<Group> {
        Arc::new(Group {
            forwards,
            live: std::sync::Mutex::new(std::sync::Weak::new()),
            connecting: tokio::sync::Mutex::new(()),
        })
    }

    /// The group's connection, while it is up and accepting shells.
    fn live(&self) -> Option<Arc<Conn>> {
        let conn = self.live.lock().unwrap_or_else(|e| e.into_inner()).upgrade()?;
        let up = conn
            .handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|h| !h.is_closed());
        let open = *conn.shells.lock().unwrap_or_else(|e| e.into_inner()) > 0;
        (up && open).then_some(conn)
    }
}

type GroupIndex = Vec<(
    std::sync::Weak<std::sync::Mutex<Option<SshHandle>>>,
    std::sync::Weak<Group>,
)>;

/// Which group each tab's connection slot belongs to.
fn groups() -> &'static std::sync::Mutex<GroupIndex> {
    static GROUPS: OnceLock<std::sync::Mutex<GroupIndex>> = OnceLock::new();
    GROUPS.get_or_init(Default::default)
}

fn register_group(slot: &HandleSlot, group: &Arc<Group>) {
    let mut all = groups().lock().unwrap_or_else(|e| e.into_inner());
    all.retain(|(s, g)| s.strong_count() > 0 && g.strong_count() > 0);
    all.push((Arc::downgrade(slot), Arc::downgrade(group)));
}

fn group_of(slot: &HandleSlot) -> Option<Arc<Group>> {
    let all = groups().lock().unwrap_or_else(|e| e.into_inner());
    all.iter()
        .find(|(s, _)| std::ptr::eq(s.as_ptr(), Arc::as_ptr(slot)))
        .and_then(|(_, g)| g.upgrade())
}

/// The SHA-256 fingerprint of the server key of the connection `handle`
/// belongs to (to recheck the host before resuming a transfer).
pub fn host_key_of(handle: &SshHandle) -> Option<String> {
    let all = groups().lock().unwrap_or_else(|e| e.into_inner());
    all.iter().filter_map(|(_, g)| g.upgrade()).find_map(|g| {
        let conn = g.live.lock().unwrap_or_else(|e| e.into_inner()).upgrade()?;
        let same = conn
            .handle
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|h| Arc::ptr_eq(h, handle));
        if !same {
            return None;
        }
        conn.extras.host_key.lock().unwrap_or_else(|e| e.into_inner()).clone()
    })
}

/// The group's live connection to join, or a new one signed in from this
/// tab. `true` when it is new.
async fn connection(target: &SshTarget, group: &Group, tty: &Tty) -> Result<(Arc<Conn>, SshHandle, bool)> {
    if let Some(conn) = group.live()
        && let Some(h) = conn.join()
    {
        tty.info(&tr!(
            "New shell on the existing connection to {}@{}:{} (no new sign-in).",
            target.user,
            target.host,
            target.port
        ));
        return Ok((conn, h, false));
    }
    // Another tab of the group may be signing in: wait for it, then join.
    let _turn = match group.connecting.try_lock() {
        Ok(turn) => turn,
        Err(_) => {
            tty.info(tr!("Another tab of this connection is signing in; waiting for it…"));
            let closed = async {
                while !tty.is_closed() {
                    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
                }
            };
            tokio::select! {
                turn = group.connecting.lock() => turn,
                _ = closed => bail!("{}", tr!("Cancelled")),
            }
        }
    };
    if let Some(conn) = group.live()
        && let Some(h) = conn.join()
    {
        tty.info(&tr!(
            "New shell on the existing connection to {}@{}:{} (no new sign-in).",
            target.user,
            target.host,
            target.port
        ));
        return Ok((conn, h, false));
    }
    tty.info(&tr!("Connecting to {}@{}:{}…", target.user, target.host, target.port));
    let x11 = if target.x11 {
        // Runs `xauth`: keep it off the async threads.
        let found = tokio::task::spawn_blocking(crate::x11::local_display)
            .await
            .unwrap_or_else(|e| Err(e.to_string()));
        match found {
            Ok(d) => Some(d),
            Err(e) => {
                tty.error(&format!("X11: {e}"));
                None
            }
        }
    } else {
        None
    };
    let extras = Arc::new(Extras {
        forwards: group.forwards.clone(),
        agent: std::sync::atomic::AtomicBool::new(target.agent_forward),
        agent_socket: target.agent_socket(),
        x11: std::sync::Mutex::new(x11),
        host_key: std::sync::Mutex::new(None),
    });
    let (handle, jumps) = match connect_and_auth(target, tty, 0, Some(extras.clone())).await {
        Ok(c) => c,
        Err(e) => {
            extras.agent.store(false, std::sync::atomic::Ordering::Release);
            *extras.x11.lock().unwrap_or_else(|e| e.into_inner()) = None;
            return Err(e);
        }
    };
    let handle = Arc::new(handle);
    let conn = Arc::new(Conn {
        handle: std::sync::Mutex::new(Some(handle.clone())),
        jumps: std::sync::Mutex::new(jumps),
        extras,
        shells: std::sync::Mutex::new(1),
    });
    {
        let mut live = group.live.lock().unwrap_or_else(|e| e.into_inner());
        *live = Arc::downgrade(&conn);
        group.forwards.start_all(&handle);
    }
    for f in group.forwards.specs() {
        tty.info(&tr!("Forwarding: {}", f.describe()));
    }
    Ok((conn, handle, true))
}

/// How a shell session ended.
#[derive(Debug, PartialEq)]
enum End {
    /// The remote shell exited (e.g. `exit`).
    Exited,
    /// The connection dropped.
    Lost,
    /// The user closed the tab.
    TabClosed,
}

async fn run_shell(
    target: &SshTarget,
    group: &Group,
    tty: &Tty,
    resize_rx: &flume::Receiver<(GridSize, u16, u16)>,
    size: &mut (GridSize, u16, u16),
    handle_slot: &HandleSlot,
    link: &crate::session::Link,
) -> Result<End> {
    let (conn, handle, _fresh) = connection(target, group, tty).await?;
    let res = shell_on(target, &conn, &handle, tty, resize_rx, size, handle_slot, link).await;
    *handle_slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
    drop(handle);
    conn.leave(group).await;
    res
}

/// A shell channel with its own PTY on `handle`, until it ends.
#[allow(clippy::too_many_arguments)]
async fn shell_on(
    target: &SshTarget,
    conn: &Conn,
    handle: &SshHandle,
    tty: &Tty,
    resize_rx: &flume::Receiver<(GridSize, u16, u16)>,
    size: &mut (GridSize, u16, u16),
    handle_slot: &HandleSlot,
    link: &crate::session::Link,
) -> Result<End> {
    *handle_slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(handle.clone());

    // Use the latest known size for the PTY request.
    while let Ok(s) = resize_rx.try_recv() {
        *size = s;
    }
    let mut channel = handle.channel_open_session().await?;
    // Only now: a shared connection may be up and take no more shells.
    crate::session::set_link(link, crate::session::LINK_UP);
    channel
        .request_pty(
            false,
            target.options.term_name(),
            size.0.cols as u32,
            size.0.rows as u32,
            u32::from(size.0.cols) * u32::from(size.1),
            u32::from(size.0.rows) * u32::from(size.2),
            &[],
        )
        .await?;
    if target.agent_forward && conn.extras.agent_socket.is_some() {
        let _ = channel.agent_forward(false).await;
    }
    let x11 = conn.extras.x11.lock().unwrap_or_else(|e| e.into_inner()).clone();
    if let Some(d) = &x11 {
        let _ = channel
            .request_x11(false, false, crate::x11::AUTH_PROTOCOL, d.fake_cookie.clone(), d.screen)
            .await;
    }
    let _ = channel.set_env(false, "COLORTERM", "truecolor").await;
    let lang = std::env::var("LANG")
        .ok()
        .filter(|l| !l.is_empty())
        .unwrap_or_else(crate::session::default_lang);
    let _ = channel.set_env(false, "LANG", lang).await;
    for (k, v) in &target.options.env {
        let _ = channel.set_env(false, k.as_str(), v.as_str()).await;
    }
    match target.shell.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(sh) => {
            let cmd = if !sh.contains(char::is_whitespace) && crate::profiles::is_login_shell_bin(sh) {
                format!("exec {sh} -l")
            } else {
                sh.to_string()
            };
            channel.exec(false, cmd).await?;
        }
        None => {
            channel.request_shell(false).await?;
        }
    }

    let mut exited = false;
    let end = loop {
        tokio::select! {
            msg = channel.wait() => match msg {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    if !tty.send(data.to_vec()) { break End::TabClosed; }
                    tty.wait_room().await;
                }
                Some(ChannelMsg::ExitStatus { .. }) | Some(ChannelMsg::ExitSignal { .. }) => exited = true,
                Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => {
                    break if exited || handle_alive(handle) { End::Exited } else { End::Lost };
                }
                _ => {}
            },
            keys = tty.keys.recv_async() => match keys {
                Ok(bytes) => {
                    if channel.data(&bytes[..]).await.is_err() { break End::Lost; }
                }
                Err(_) => break End::TabClosed,
            },
            r = resize_rx.recv_async() => {
                if let Ok((s, w, h)) = r { *size=(s,w,h);
                    let _ = channel
                        .window_change(
                            s.cols as u32,
                            s.rows as u32,
                            (s.cols as u32) * (w as u32),
                            (s.rows as u32) * (h as u32),
                        )
                        .await;
                }
            }
        }
    };
    let _ = channel.close().await;
    Ok(end)
}

/// A channel ending while the connection is still up means the shell closed it.
fn handle_alive(handle: &SshHandle) -> bool {
    !handle.is_closed()
}

#[cfg(test)]
mod options_tests {
    use super::{SshOptions, SshTarget, asks_second_factor, client_config};

    #[test]
    fn identity_settings_survive_session_restore_without_expanding_variables() {
        let config = crate::ssh_config::SshConfig::parse(
            "Host active\n IdentityAgent ${HOME}\n CertificateFile ~/test-cert.pub\nHost off\n IdentityAgent none\n",
        );
        let off = SshTarget::resolve("off", &config);
        assert!(off.agent_socket().is_none());
        let target = SshTarget::resolve("active", &config);
        let text = toml::to_string(&target).unwrap();
        assert!(text.contains("${HOME}"));
        let restored: SshTarget = toml::from_str(&text).unwrap();
        assert_eq!(restored, target);
        assert_eq!(restored.agent_socket(), dirs::home_dir());
        let home = std::env::var("HOME").unwrap();
        let agent = |spec: &str| {
            let t = SshTarget {
                alias: Some("web".into()),
                host: "10.0.0.1".into(),
                port: 2222,
                user: "ana".into(),
                identity: Some(Box::new(super::IdentityOptions {
                    agent: Some(spec.into()),
                    certificates: vec![],
                })),
                ..Default::default()
            };
            t.agent_socket().map(|p| p.display().to_string())
        };
        assert_eq!(
            agent("${HOME}/a/%n-%r@%h:%p%%"),
            Some(format!("{home}/a/web-ana@10.0.0.1:2222%"))
        );
        assert_eq!(agent("$HOME"), Some(home.clone()));
        assert_eq!(agent("~/a"), Some(format!("{home}/a")));
        assert_eq!(agent("/run/${CEFIRO_NOT_SET}/a"), None);
        assert_eq!(agent("/run/%z/a"), None);
        let plain = SshTarget::resolve("plain", &config);
        assert!(!toml::to_string(&plain).unwrap().contains("[identity]"));
    }

    #[test]
    fn second_factor_prompts_are_told_from_passwords() {
        let code = |p: &str| asks_second_factor(p, "alice", "shopping.example.com");
        for p in [
            "Password:",
            "Password for alice@shopping:",
            "(alice@shopping.example.com) Password for shopping:",
            "Enter passphrase",
            "",
        ] {
            assert!(!code(p), "{p}");
        }
        for p in [
            "Passcode or option (1-3): ",
            "Verification code: ",
            "Password + OTP:",
            "One-time password (OATH) for `alice': ",
            "Enter PIN: ",
            "Duo password:",
        ] {
            assert!(code(p), "{p}");
        }
        // Who signs in may be called like one of those words.
        assert!(!asks_second_factor("Password for pin:", "pin", "duo.example.com"));
        assert!(!asks_second_factor(
            "duo.example.com password:",
            "pin",
            "duo.example.com"
        ));
    }

    #[test]
    fn profile_options_reach_the_client() {
        let mut t = SshTarget {
            host: "example.invalid".into(),
            port: 22,
            ..Default::default()
        };
        let c = client_config(&t);
        assert_eq!(c.keepalive_interval, Some(std::time::Duration::from_secs(30)));
        assert_eq!(c.preferred.compression[0], russh::compression::NONE);
        assert!(!c.preferred.cipher.contains(&russh::cipher::AES_128_CBC));

        t.options = SshOptions {
            keepalive_secs: 0,
            compression: true,
            legacy_algorithms: true,
            ..Default::default()
        };
        let c = client_config(&t);
        assert_eq!(c.keepalive_interval, None);
        assert_eq!(c.preferred.compression[0], russh::compression::ZLIB_LEGACY);
        assert!(c.preferred.cipher.contains(&russh::cipher::AES_128_CBC));
        assert!(c.preferred.kex.contains(&russh::kex::DH_G14_SHA1));
        assert!(c.preferred.mac.contains(&russh::mac::HMAC_SHA1));
        assert_eq!(SshOptions::default().term_name(), "xterm-256color");
    }

    #[test]
    fn own_hops_are_the_jumps_or_the_proxy_without_credentials() {
        use crate::proxy::{Proxy, ProxyKind};
        let mut t = SshTarget::default();
        assert!(t.own_hops().is_empty());
        t.proxy = Proxy {
            kind: ProxyKind::Socks5,
            value: "me:secret@10.0.0.1:1080".into(),
            ..Default::default()
        };
        assert_eq!(t.own_hops(), ["SOCKS5 10.0.0.1:1080"]);
        // A gateway replaces the proxy.
        t.gateway = Some(crate::gateway::Gateway::new_socks5());
        assert!(t.own_hops().is_empty());
        // A ProxyJump goes after the gateway, and wins over the proxy.
        t.proxy_jump = Some("a, b".into());
        assert_eq!(t.own_hops(), ["a", "b"]);
    }
}
