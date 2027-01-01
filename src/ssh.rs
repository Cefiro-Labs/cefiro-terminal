//! SSH sessions with russh: agent / key / password / keyboard-interactive auth,
//! known_hosts checking, ProxyJump. Prompts (passwords, host-key confirmation)
//! are shown inside the terminal itself. Unraid consoles share the same
//! host checks, authentication, SSH channels and terminal relay.
//!
//! A tab outlives its profile and its connection outlives the tab's shell:
//! the saved password is used, saved and forgotten only while the profile
//! still opens the same destination (`SshTarget::opened_by`), and what lasts
//! as long as a connection holds the tab's screen weakly (`Tty::weak`).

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

/// Optional OpenSSH settings. Keep the variables and `%` tokens until we dial.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct IdentityOptions {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub certificates: Vec<PathBuf>,
    /// The agent to forward when it isn't the one used to sign in.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forward_agent: Option<String>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jump_route: Option<String>,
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
        let mut t = Self::resolve_one(spec, cfg);
        t.pin_jump(cfg);
        t
    }
    pub fn pin_jump(&mut self, cfg: &SshConfig) {
        self.jump_route = self.proxy_jump.as_deref().map(|j| crate::route::jumps(j, cfg));
    }
    pub(crate) fn resolve_one(spec: &str, cfg: &SshConfig) -> Self {
        // The last `@`: a user name may have one (`ana@corp.example@host`).
        let (user, rest) = match spec.rsplit_once('@') {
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
            identity_files: with_name(r.identity_files, name),
            identity: (r.identity_agent.is_some()
                || !r.certificate_files.is_empty()
                || r.forward_agent_socket.is_some())
            .then(|| {
                Box::new(IdentityOptions {
                    agent: r.identity_agent.map(|a| fill_name(&a, name)),
                    certificates: with_name(r.certificate_files, name),
                    forward_agent: r.forward_agent_socket.map(|a| fill_name(&a, name)),
                })
            }),
            proxy_jump: r.proxy_jump,
            jump_route: None,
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

    /// The agent used to sign in.
    fn agent_socket(&self) -> Option<PathBuf> {
        match self.identity.as_ref().and_then(|i| i.agent.as_deref()) {
            None | Some("SSH_AUTH_SOCK") => std::env::var_os("SSH_AUTH_SOCK")
                .map(PathBuf::from)
                .filter(|p| p.is_absolute()),
            Some(spec) if spec.eq_ignore_ascii_case("none") => None,
            Some(spec) => self.socket(spec),
        }
    }

    /// The agent the server may use: the one `ForwardAgent` names or, if it
    /// just says yes, the one used to sign in.
    fn forwarded_agent(&self) -> Option<PathBuf> {
        match self.identity.as_ref().and_then(|i| i.forward_agent.as_deref()) {
            Some(spec) => self.socket(spec),
            None => self.agent_socket(),
        }
    }

    /// The socket an `IdentityAgent` or `ForwardAgent` value names: a path or
    /// a `$VARIABLE`. `None` if the variable isn't set or a token is wrong.
    fn socket(&self, spec: &str) -> Option<PathBuf> {
        let path = if let Some(name) = spec.strip_prefix('$').filter(|n| !n.starts_with('{')) {
            PathBuf::from(std::env::var_os(name)?)
        } else {
            expand_tilde(&self.expand(spec)?)
        };
        path.is_absolute().then_some(path)
    }

    /// Key or certificate files with their variables and tokens expanded. One
    /// that exists as written, or that can't be expanded, stays as it is.
    fn expand_files(&self, files: &[PathBuf]) -> Vec<PathBuf> {
        files
            .iter()
            .map(|p| match p.to_str() {
                Some(s) if s.contains(['$', '%']) && !p.exists() => self.expand(s).map_or(p.clone(), PathBuf::from),
                _ => p.clone(),
            })
            .collect()
    }

    /// The `${VAR}` and `%` tokens OpenSSH takes in `IdentityFile`,
    /// `CertificateFile`, `IdentityAgent` and `ForwardAgent`; `None` if a
    /// variable isn't set or a token isn't one it knows.
    fn expand(&self, spec: &str) -> Option<String> {
        let name = || self.alias.as_deref().unwrap_or(&self.host);
        let jump = || self.proxy_jump.as_deref().unwrap_or_default();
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
                'C' => {
                    use sha1::Digest as _;
                    let all = format!("{}{}{}{}{}", local_host()?, self.host, self.port, self.user, jump());
                    out.extend(sha1::Sha1::digest(all).iter().map(|b| format!("{b:02x}")));
                }
                'd' => out.push_str(dirs::home_dir()?.to_str()?),
                'h' => out.push_str(&self.host),
                'i' => out.push_str(&unsafe { libc::getuid() }.to_string()),
                'j' => out.push_str(jump()),
                'k' | 'n' => out.push_str(name()),
                'L' => out.push_str(local_host()?.split('.').next()?),
                'l' => out.push_str(&local_host()?),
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

    /// Whether the saved profile `id`, as the catalogue has it now, still
    /// opens this and keeps its password: the same server, port and user, by
    /// the same route. A tab outlives changes to its profile, and the
    /// profile's saved password is only for where the profile points.
    fn opened_by(&self, id: &str, store: &crate::profiles::Store, cfg: &SshConfig) -> bool {
        let Some(profile) = store.profiles.iter().find(|p| p.id == id) else {
            return false;
        };
        let Launch::Ssh(now) = store.launch(profile, cfg) else {
            return false;
        };
        now.keychain_id.as_deref() == Some(id)
            && crate::route::route(&Launch::Ssh(now)) == crate::route::route(&Launch::Ssh(self.clone()))
    }

    /// The Keychain account of the saved password, with the check that ties
    /// it to this destination (see `keychain::try_get_for`). It reads
    /// `~/.ssh/config`: not for the async threads.
    fn saved_password(&self) -> Option<(String, impl Fn(&crate::profiles::Store) -> bool + use<>)> {
        let id = self.keychain_id.clone()?;
        let (target, cfg) = (self.clone(), SshConfig::load_default());
        let still = {
            let id = id.clone();
            move |store: &crate::profiles::Store| target.opened_by(&id, store, &cfg)
        };
        Some((id, still))
    }
}

/// The name of this Mac, as `gethostname` gives it.
fn local_host() -> Option<String> {
    let mut buf = [0u8; 256];
    // SAFETY: the buffer is writable for its whole length; one byte is kept for the final NUL.
    let r = unsafe { libc::gethostname(buf.as_mut_ptr().cast(), buf.len() - 1) };
    let end = buf.iter().position(|b| *b == 0)?;
    (r == 0).then(|| String::from_utf8_lossy(&buf[..end]).into_owned())
}

/// Fill in the tokens for the name the host was asked by (`%n`, `%k`): a
/// profile has its own name by the time the others are expanded.
fn fill_name(spec: &str, name: &str) -> String {
    let mut out = String::with_capacity(spec.len());
    let mut chars = spec.chars();
    while let Some(c) = chars.next() {
        match (c, if c == '%' { chars.next() } else { None }) {
            ('%', Some('n' | 'k')) => out.push_str(&name.replace('%', "%%")),
            (c, token) => {
                out.push(c);
                out.extend(token);
            }
        }
    }
    out
}

fn with_name(files: Vec<PathBuf>, name: &str) -> Vec<PathBuf> {
    files
        .into_iter()
        .map(|p| match p.to_str() {
            Some(s) => fill_name(s, name).into(),
            None => p,
        })
        .collect()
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
    /// See [`Tty::hold_retries`].
    held: Arc<std::sync::atomic::AtomicBool>,
    /// An attempt to connect has been made already.
    attempted: Arc<std::sync::atomic::AtomicBool>,
    /// The keys in the queue were typed before this attempt started: see
    /// [`Tty::allow_retries`].
    stale_keys: Arc<std::sync::atomic::AtomicBool>,
    /// See [`Tty::sharing_tunnels`].
    tunnels: Option<Tunnels>,
}

/// The SSH gateways that several connections share, while one signs in.
type Tunnels = Arc<tokio::sync::Mutex<SharedJumps>>;

#[derive(Default)]
struct SharedJumps {
    open: Vec<Arc<JumpHost>>,
    /// The last one that couldn't be signed in to, and why: the user may have
    /// said no, and the others would only ask again.
    failed: Option<(JumpTo, String)>,
}

impl Tty {
    pub(crate) fn new(screen: flume::Sender<Vec<u8>>, keys: flume::Receiver<Vec<u8>>) -> Tty {
        Tty {
            screen: Screen::Strong(screen),
            keys,
            secret_prompt: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            held: Default::default(),
            attempted: Default::default(),
            stale_keys: Default::default(),
            tunnels: None,
        }
    }

    /// The same, for something that makes several connections: the ones that
    /// go through the same SSH gateway sign in to it once. It is left when
    /// this and the connections are dropped.
    pub(crate) fn sharing_tunnels(&self) -> Tty {
        Tty {
            tunnels: Some(Default::default()),
            ..self.clone()
        }
    }

    /// Whether an SSH gateway of [`Tty::sharing_tunnels`] is gone: what went
    /// through it ends as if the other side had closed it.
    pub(crate) async fn lost_a_tunnel(&self) -> bool {
        let Some(tunnels) = &self.tunnels else { return false };
        // The gateway's own connection ends right after those inside it.
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        tunnels.lock().await.open.iter().any(|j| j.handle.is_closed())
    }

    /// If this attempt to connect fails, don't try again without the user: it
    /// asked something, or was turned down in a way that would only repeat
    /// (and repeating a refused sign-in can lock the account).
    pub(crate) fn hold_retries(&self) {
        self.held.store(true, std::sync::atomic::Ordering::Release);
    }

    /// A new attempt starts. On any but the first, what the user typed since
    /// the link went down was meant for the shell that is gone: the first
    /// question of the attempt (a password, whether to trust a host key)
    /// doesn't take it as its answer.
    pub(crate) fn allow_retries(&self) {
        use std::sync::atomic::Ordering::{AcqRel, Release};
        self.retry_alone();
        if self.attempted.swap(true, AcqRel) {
            self.stale_keys.store(true, Release);
        }
    }

    /// Trying again without the user is fine after all.
    fn retry_alone(&self) {
        self.held.store(false, std::sync::atomic::Ordering::Release);
    }

    pub(crate) fn retries_held(&self) -> bool {
        self.held.load(std::sync::atomic::Ordering::Acquire)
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

    /// The same terminal, without keeping its tab open: for what lives as
    /// long as a connection (its handler, whoever prints what a ProxyCommand
    /// says), which other tabs and the SFTP panel may keep up after this
    /// tab's shell has ended.
    pub(crate) fn weak(&self) -> Tty {
        let screen = match &self.screen {
            Screen::Strong(tx) => Screen::Weak(tx.downgrade()),
            Screen::Weak(w) => Screen::Weak(w.clone()),
        };
        Tty {
            screen,
            keys: self.keys.clone(),
            secret_prompt: self.secret_prompt.clone(),
            held: self.held.clone(),
            attempted: self.attempted.clone(),
            stale_keys: self.stale_keys.clone(),
            // The gateways' own connections keep one of these.
            tunnels: None,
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
        self.hold_retries();
        // See `allow_retries`. Later questions of the attempt keep what is
        // typed ahead of them (a code, right after the password).
        if self.stale_keys.swap(false, std::sync::atomic::Ordering::AcqRel) {
            while self.keys.try_recv().is_ok() {}
        }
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

/// `fut`, given up when the tab closes.
async fn until_closed<T>(tty: &Tty, fut: impl Future<Output = Result<T>>) -> Result<T> {
    // One that was never open ("Test connection") has nothing to wait for.
    if tty.is_closed() {
        return fut.await;
    }
    let closed = async {
        while !tty.is_closed() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    };
    tokio::select! {
        r = fut => r,
        _ = closed => bail!("{}", tr!("Cancelled")),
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
    /// Set when the server says it is hanging up (e.g. too many wrong
    /// passwords), to tell that from a network that drops.
    hung_up: Arc<std::sync::atomic::AtomicBool>,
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

    async fn disconnected(&mut self, reason: client::DisconnectReason<Self::Error>) -> Result<(), Self::Error> {
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => {
                self.hung_up.store(true, std::sync::atomic::Ordering::Release);
                Ok(())
            }
            client::DisconnectReason::Error(e) => {
                // The tabs only say that the connection was lost.
                if matches!(e.downcast_ref::<russh::Error>(), Some(russh::Error::WindowOverrun)) {
                    self.tty.error(tr!(
                        "The server sent more than SSH flow control allows, so the connection was closed."
                    ));
                }
                Err(e)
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
            // A stream closes its channel when it is dropped, also if there is
            // nobody to connect to.
            let remote = channel.into_stream();
            if let Ok(t) = tokio::net::TcpStream::connect((host.as_str(), port)).await {
                let _ = t.set_nodelay(true);
                crate::forward::pipe(t, remote).await;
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
            let remote = channel.into_stream();
            if let Ok(agent) = tokio::net::UnixStream::connect(sock).await {
                crate::forward::pipe(agent, remote).await;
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
            let _ = s.set_nodelay(true);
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
        // Each key is a packet: don't hold it until the last one is acknowledged.
        nodelay: true,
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
            tty.hold_retries();
            bail!("{}", tr!("too many ProxyJump hops"));
        }
        let user_wait = Arc::new(UserWait::default());
        let hung_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handler = Client {
            host: target.host.clone(),
            port: target.port,
            tty: tty.weak(),
            extras,
            user_wait: user_wait.clone(),
            host_key: target.options.host_key,
            known_hosts: target.gateway.as_ref().map(|g| g.known_hosts_path()),
            hung_up: hung_up.clone(),
        };
        let timeout = std::time::Duration::from_secs(u64::from(target.options.connect_timeout_secs.max(1)));
        let late = || anyhow!("{}", tr!("timed out connecting to {}:{}", target.host, target.port));
        let mut jumps = Vec::new();
        let mut handle = if let Some(jump) = &target.proxy_jump {
            // "a,b,c" means a -> b -> c -> target: connect to the last hop
            // through the ones before it, which replace its own ProxyJump.
            let hops: Vec<&str> = jump.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
            let Some((last, earlier)) = hops.split_last() else {
                tty.hold_retries();
                bail!("{}", tr!("empty ProxyJump"));
            };
            let cfg = tokio::task::spawn_blocking(SshConfig::load_default)
                .await
                .unwrap_or_default();
            if target
                .jump_route
                .as_ref()
                .is_some_and(|p| *p != crate::route::jumps(jump, &cfg))
            {
                tty.hold_retries();
                bail!("{}", tr!("The SSH jump route changed. Reopen the connection."));
            }
            let mut jt = SshTarget::resolve(last, &cfg);
            if !earlier.is_empty() {
                jt.proxy_jump = Some(earlier.join(","));
                jt.pin_jump(&cfg);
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
            let failed = |e: crate::proxy::Failure| {
                if e.lasting {
                    tty.hold_retries();
                }
                anyhow!("{e}")
            };
            // The Keychain may ask the user for the proxy's password, and
            // wait for the answer: not within the time limit for connecting.
            let who = crate::proxy::sign_in(&target.proxy).await.map_err(failed)?;
            let stream = tokio::time::timeout(
                timeout,
                crate::proxy::connect_as(&target.proxy, &target.host, target.port, &target.user, who, false, {
                    // The command runs as long as the connection.
                    let tty = tty.weak();
                    move |line| tty.error(&format!("ProxyCommand: {}", sanitize_server_text(&line)))
                }),
            )
            .await
            .map_err(|_| late())?
            .map_err(failed)?;
            timeout_excluding_prompts(
                timeout,
                &user_wait,
                client::connect_stream(client_config(target), stream, handler),
            )
            .await
            .ok_or_else(late)??
        };
        authenticate(&mut handle, target, tty, &hung_up, AUTH_STEP).await?;
        Ok((handle, jumps))
    })
}

/// Whether trying again alone would only end the same way: the server's key
/// was refused, or there is no algorithm in common.
fn refused_for_good(e: &anyhow::Error) -> bool {
    matches!(
        e.downcast_ref::<russh::Error>(),
        Some(russh::Error::UnknownKey | russh::Error::NoCommonAlgo { .. })
    )
}

/// A stream to `host:port` opened by an SSH server, as `ssh -J` does: the
/// way SSH gateways reach hosts for every protocol. `jump` is an alias,
/// `user@host[:port]` or a chain `a,b`; the jump connections stay open as
/// long as the stream.
pub(crate) async fn open_tunnel(
    jump: &str,
    expected: Option<&str>,
    host: &str,
    port: u16,
    host_key: HostKeyPolicy,
    via: Option<&crate::gateway::Gateway>,
    tty: &Tty,
) -> Result<Box<dyn crate::proxy::Stream>> {
    until_closed(tty, tunnel(jump, expected, host, port, host_key, via, tty)).await
}

async fn tunnel(
    jump: &str,
    expected: Option<&str>,
    host: &str,
    port: u16,
    host_key: HostKeyPolicy,
    via: Option<&crate::gateway::Gateway>,
    tty: &Tty,
) -> Result<Box<dyn crate::proxy::Stream>> {
    let to = JumpTo {
        expected: expected.map(str::to_owned),
        jump: jump.to_string(),
        host_key,
        via: via.cloned(),
    };
    let jump = match &tty.tunnels {
        None => {
            let (handle, _hops) = to.sign_in(tty).await?;
            Arc::new(JumpHost { to, handle, _hops })
        }
        Some(tunnels) => {
            // The others wait for the one that signs in.
            let mut shared = tunnels.lock().await;
            shared.open.retain(|j| !j.handle.is_closed());
            if let Some(j) = shared.open.iter().find(|j| j.to == to) {
                j.clone()
            } else if let Some((_, why)) = shared.failed.as_ref().filter(|(at, _)| *at == to) {
                bail!("{why}");
            } else {
                // Without them: a gateway behind this one would wait for the
                // lock held here.
                let alone = Tty {
                    tunnels: None,
                    ..tty.clone()
                };
                match to.sign_in(&alone).await {
                    Ok((handle, _hops)) => {
                        let j = Arc::new(JumpHost { to, handle, _hops });
                        shared.open.push(j.clone());
                        j
                    }
                    Err(e) => {
                        shared.failed = Some((to, format!("{e:#}")));
                        return Err(e);
                    }
                }
            }
        }
    };
    let ch = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        jump.handle
            .channel_open_direct_tcpip(host.to_string(), u32::from(port), "127.0.0.1", 0),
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
        _jump: jump,
    }))
}

/// Which SSH gateway, and how to get to it.
#[derive(PartialEq)]
struct JumpTo {
    expected: Option<String>,
    jump: String,
    host_key: HostKeyPolicy,
    via: Option<crate::gateway::Gateway>,
}

impl JumpTo {
    async fn sign_in(&self, tty: &Tty) -> Result<(Handle<Client>, Vec<Handle<Client>>)> {
        let hops: Vec<&str> = self.jump.split(',').map(str::trim).filter(|h| !h.is_empty()).collect();
        let Some((last, earlier)) = hops.split_last() else {
            tty.hold_retries();
            bail!("{}", tr!("the gateway's SSH server is missing"));
        };
        let cfg = tokio::task::spawn_blocking(SshConfig::load_default)
            .await
            .unwrap_or_default();
        if self
            .expected
            .as_ref()
            .is_some_and(|p| *p != crate::route::jumps(&self.jump, &cfg))
        {
            tty.hold_retries();
            bail!("{}", tr!("The SSH jump route changed. Reopen the connection."));
        }
        let mut jt = SshTarget::resolve(last, &cfg);
        if !earlier.is_empty() {
            jt.proxy_jump = Some(earlier.join(","));
            jt.pin_jump(&cfg);
        }
        jt.options.host_key = self.host_key;
        // A jump gateway that hangs from another gateway is reached through it.
        jt.gateway = self.via.clone();
        tty.info(&tr!("Jumping through {}…", jt.label()));
        connect_and_auth(&jt, tty, 1, None).await.inspect_err(|e| {
            if refused_for_good(e) {
                tty.hold_retries();
            }
        })
    }
}

/// An SSH gateway signed in to, with the connections it rides on.
struct JumpHost {
    to: JumpTo,
    handle: Handle<Client>,
    _hops: Vec<Handle<Client>>,
}

/// A direct-tcpip channel plus the gateway it goes through.
struct Tunnel {
    stream: russh::ChannelStream<client::Msg>,
    _jump: Arc<JumpHost>,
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
    /// The agent may ask the user (a touch, a fingerprint) before it signs.
    user_wait: &'a Arc<UserWait>,
}

impl russh::Signer for AgentKey<'_> {
    type Error = russh::AgentAuthError;
    async fn auth_sign(
        &mut self,
        _: &russh::keys::agent::AgentIdentity,
        hash: Option<HashAlg>,
        bytes: Vec<u8>,
    ) -> Result<Vec<u8>, Self::Error> {
        let _waiting = UserWaitGuard::new(self.user_wait);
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

/// How long the server may take to answer each step of signing in: enough to
/// approve it on a phone. The time the user takes to type is not counted.
const AUTH_STEP: Duration = Duration::from_secs(120);

/// `fut`, a step of signing in that the server has to answer.
async fn within<F: Future>(limit: Duration, fut: F) -> Result<F::Output> {
    tokio::time::timeout(limit, fut).await.map_err(|_| unanswered())
}

fn unanswered() -> anyhow::Error {
    anyhow!("{}", tr!("the server stopped answering while signing in"))
}

/// What came of offering the server something to sign in with.
#[derive(Clone, Copy, PartialEq)]
enum Factor {
    /// Signed in.
    Done,
    /// Accepted, and the server wants something else too.
    Partial,
    Refused,
}

/// Who answered the questions of a keyboard-interactive exchange.
#[derive(Clone, Copy, PartialEq)]
enum Answered {
    /// It asked nothing.
    Nothing,
    /// Only the saved password.
    Saved,
    /// The user typed something.
    Typed,
}

/// Sign in, with as many factors as the server asks for: after each one it
/// accepts, whatever it still wants, even if it isn't the method chosen in
/// the profile. `limit` is for each answer of the server.
async fn authenticate(
    handle: &mut Handle<Client>,
    target: &SshTarget,
    tty: &Tty,
    hung_up: &std::sync::atomic::AtomicBool,
    limit: Duration,
) -> Result<()> {
    let rsa_hash = within(limit, handle.best_supported_rsa_hash())
        .await?
        .ok()
        .flatten()
        .flatten();
    let mut login = Login {
        handle,
        target,
        tty,
        hung_up,
        limit,
        rsa_hash,
        allowed: None,
        keys: None,
        offered: Vec::new(),
        offered_certs: Vec::new(),
        tried: Vec::new(),
        saved: None,
        saved_read: false,
        attempted: None,
        password_accepted: false,
    };
    let none = within(limit, login.handle.authenticate_none(&target.user)).await?;
    let mut last = login.judge(none.ok())?;
    // More than any server asks for: one that never has enough stops here.
    for _ in 0..8 {
        if last == Factor::Done {
            return Ok(());
        }
        last = login.factor(last == Factor::Partial).await?;
        if last == Factor::Refused {
            break;
        }
    }
    if last == Factor::Done {
        Ok(())
    } else {
        Err(login.failed())
    }
}

/// The key files of a connection.
struct Keys {
    files: Vec<PathBuf>,
    /// Those whose public half can be read.
    public: Vec<(PathBuf, russh::keys::PublicKey)>,
    certs: Vec<russh::keys::Certificate>,
}

/// A sign-in under way.
struct Login<'a> {
    handle: &'a mut Handle<Client>,
    target: &'a SshTarget,
    tty: &'a Tty,
    hung_up: &'a std::sync::atomic::AtomicBool,
    limit: Duration,
    rsa_hash: Option<HashAlg>,
    /// What the server says it still takes; `None` = it hasn't said.
    allowed: Option<russh::MethodSet>,
    keys: Option<Arc<Keys>>,
    /// Plain keys and certificates the server has answered to.
    offered: Vec<russh::keys::PublicKey>,
    offered_certs: Vec<russh::keys::Certificate>,
    /// Key files already read: their passphrase isn't asked for again.
    tried: Vec<PathBuf>,
    /// The saved password, until it is used: it is tried once, silently,
    /// before asking.
    saved: Option<String>,
    saved_read: bool,
    attempted: Option<String>,
    /// A password was one of the factors accepted: what is typed later is
    /// another thing, not to be saved in its place.
    password_accepted: bool,
}

impl Login<'_> {
    /// Offer one factor, by the methods chosen in the profile that the server
    /// takes. Once it has accepted one (`further`), also by those it asks for.
    async fn factor(&mut self, further: bool) -> Result<Factor> {
        use russh::MethodKind;
        let m = self.target.auth;
        let asked = |l: &Self, k: MethodKind| further && l.allowed.as_ref().is_some_and(|ms| ms.contains(&k));

        let extra = m == AuthMethod::Password && asked(self, MethodKind::PublicKey);
        // Once for both: some servers stop listing a method after a refusal.
        let keys = self.allows(MethodKind::PublicKey);
        if keys && (matches!(m, AuthMethod::Auto | AuthMethod::Agent) || extra) {
            match self.agent().await? {
                Factor::Refused => {}
                f => return Ok(f),
            }
        }
        if keys && (matches!(m, AuthMethod::Auto | AuthMethod::Key) || extra) {
            match self.key_files().await? {
                Factor::Refused => {}
                f => return Ok(f),
            }
        }
        // Keyboard-interactive covers most password + 2FA setups.
        let password = matches!(m, AuthMethod::Auto | AuthMethod::Password);
        if (password || asked(self, MethodKind::KeyboardInteractive)) && self.allows(MethodKind::KeyboardInteractive) {
            match self.keyboard().await? {
                Factor::Refused => {}
                f => return Ok(f),
            }
        }
        if (password || asked(self, MethodKind::Password)) && self.allows(MethodKind::Password) {
            return self.password().await;
        }
        Ok(Factor::Refused)
    }

    /// Whether to try `method`: the server lists it, or has said nothing.
    fn allows(&self, method: russh::MethodKind) -> bool {
        !self.handle.is_closed()
            && self
                .allowed
                .as_ref()
                .is_none_or(|ms| ms.is_empty() || ms.contains(&method))
    }

    /// The connection dropped, without the server saying it was hanging up.
    fn lost(&self) -> bool {
        self.handle.is_closed() && !self.hung_up.load(std::sync::atomic::Ordering::Acquire)
    }

    /// Read the server's answer. `None` is an offer that couldn't be made
    /// (e.g. the agent didn't sign), which counts as refused. A connection
    /// that drops is an error: it says nothing about what was offered.
    fn judge(&mut self, answer: Option<AuthResult>) -> Result<Factor> {
        match answer {
            Some(AuthResult::Success) => Ok(Factor::Done),
            _ if self.lost() => bail!("{}", tr!("The connection was lost.")),
            Some(AuthResult::Failure {
                remaining_methods,
                partial_success,
            }) => {
                self.allowed = Some(remaining_methods);
                Ok(if partial_success {
                    Factor::Partial
                } else {
                    Factor::Refused
                })
            }
            None => Ok(Factor::Refused),
        }
    }

    fn failed(&self) -> anyhow::Error {
        if self.lost() {
            return anyhow!("{}", tr!("The connection was lost."));
        }
        self.tty.hold_retries();
        let (user, host, m) = (&self.target.user, &self.target.host, self.target.auth);
        if matches!(m, AuthMethod::Auto | AuthMethod::Password) {
            anyhow!("{}", tr!("authentication failed for {user}@{}", user = user, host))
        } else {
            anyhow!(
                "{}",
                tr!(
                    "authentication failed for {user}@{} (method: {})",
                    user = user,
                    host,
                    m.label()
                )
            )
        }
    }

    async fn keys(&mut self) -> Result<Arc<Keys>> {
        if let Some(k) = &self.keys {
            return Ok(k.clone());
        }
        let mut files = self.target.expand_files(&self.target.identity_files);
        if files.is_empty() {
            for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
                files.push(expand_tilde(&format!("~/.ssh/{name}")));
            }
        }
        let explicit = self
            .target
            .identity
            .as_ref()
            .map(|i| self.target.expand_files(&i.certificates))
            .unwrap_or_default();
        let keys = tokio::task::spawn_blocking(move || Keys {
            public: files
                .iter()
                .filter_map(|p| public_half(p).map(|key| (p.clone(), key)))
                .collect(),
            certs: user_certificates(&explicit, &files),
            files,
        })
        .await?;
        Ok(self.keys.insert(Arc::new(keys)).clone())
    }

    /// The keys of ssh-agent. Prioritize configured certificates, then their
    /// matching plain keys. A refused certificate does not reject the key.
    async fn agent(&mut self) -> Result<Factor> {
        use russh::keys::agent::AgentIdentity;
        use russh::keys::agent::client::AgentClient;
        // Servers count every rejected key against MaxAuthTries (6 by default),
        // so the keys configured for this host go first and the rest of the agent
        // is capped, leaving room for the key files and the password.
        const MAX_AGENT_TRIES: usize = 5;
        let Some(socket) = self.target.agent_socket() else {
            return Ok(Factor::Refused);
        };
        let open = async {
            let mut agent = AgentClient::connect_uds(socket).await.ok()?;
            let ids = agent.request_identities().await.ok()?;
            Some((agent, ids))
        };
        // An agent that doesn't answer leaves the other ways to sign in.
        let Ok(Some((mut agent, ids))) = within(self.limit, open).await else {
            return Ok(Factor::Refused);
        };
        let keys = self.keys().await?;
        let mut offers = Vec::new();
        for cert in &keys.certs {
            if let Some(id) = ids.iter().find(|id| id.public_key().key_data() == cert.public_key()) {
                offers.push((id, Some(cert), true));
            }
        }
        for id in &ids {
            let key = id.public_key();
            let configured = keys.public.iter().any(|(_, c)| c.key_data() == key.key_data());
            if self.target.options.identities_only && !configured {
                continue;
            }
            let cert = match id {
                AgentIdentity::Certificate { certificate, .. } => {
                    if certificate.cert_type() != russh::keys::ssh_key::certificate::CertType::User
                        || keys.certs.contains(certificate)
                    {
                        continue;
                    }
                    Some(certificate)
                }
                AgentIdentity::PublicKey { .. } => None,
            };
            offers.push((id, cert, configured));
        }
        // What an earlier factor used up.
        offers.retain(|(id, cert, _)| match cert {
            Some(cert) => !self.offered_certs.contains(cert),
            None => !self.was_offered(&id.public_key()),
        });
        offers.sort_by_key(|(_, cert, configured)| (!configured, cert.is_none()));
        if self.target.auth != AuthMethod::Agent {
            offers.truncate(MAX_AGENT_TRIES);
        }
        for (identity, cert, _) in offers {
            if self.handle.is_closed() {
                break;
            }
            let key = identity.public_key().into_owned();
            let user_wait = Arc::new(UserWait::default());
            let mut signer = AgentKey {
                agent: &mut agent,
                identity,
                user_wait: &user_wait,
            };
            let (user, hash) = (&self.target.user, self.rsa_hash);
            let answer = timeout_excluding_prompts(self.limit, &user_wait, async {
                match cert {
                    Some(cert) => {
                        self.handle
                            .authenticate_certificate_with(user, cert.clone(), hash, &mut signer)
                            .await
                    }
                    None => {
                        self.handle
                            .authenticate_publickey_with(user, key.clone(), hash, &mut signer)
                            .await
                    }
                }
            })
            .await
            .ok_or_else(unanswered)?;
            if answer.is_ok() {
                match cert {
                    Some(cert) => self.offered_certs.push(cert.clone()),
                    None => self.offered.push(key),
                }
            }
            match self.judge(answer.ok())? {
                Factor::Refused => {}
                f => return Ok(f),
            }
        }
        Ok(Factor::Refused)
    }

    /// Whether the server has already answered to this plain key.
    fn was_offered(&self, key: &russh::keys::PublicKey) -> bool {
        self.offered.iter().any(|k| k.key_data() == key.key_data())
    }

    /// Key files (configured ones, else the usual defaults).
    async fn key_files(&mut self) -> Result<Factor> {
        let keys = self.keys().await?;
        for path in keys
            .files
            .iter()
            .filter(|p| !p.extension().is_some_and(|e| e == "pub") && p.as_os_str() != "none")
        {
            if self.handle.is_closed() {
                break;
            }
            if self.tried.contains(path) {
                continue;
            }
            // Same key the agent already offered: no point asking for its passphrase.
            if keys.certs.is_empty()
                && let Some((_, public)) = keys.public.iter().find(|(p, _)| p == path)
                && self.was_offered(public)
            {
                continue;
            }
            self.tried.push(path.clone());
            let Some(key) = self.unlock(path).await? else {
                continue;
            };
            let key = Arc::new(key);
            let user = &self.target.user;
            for cert in &keys.certs {
                if cert.public_key() != key.public_key().key_data() || self.offered_certs.contains(cert) {
                    continue;
                }
                let offer = self.handle.authenticate_openssh_cert(user, key.clone(), cert.clone());
                let answer = within(self.limit, offer).await?;
                self.offered_certs.push(cert.clone());
                match self.judge(answer.ok())? {
                    Factor::Refused => {}
                    f => return Ok(f),
                }
            }
            if self.was_offered(key.public_key()) || self.handle.is_closed() {
                continue;
            }
            self.offered.push(key.public_key().clone());
            let offer = self
                .handle
                .authenticate_publickey(user, PrivateKeyWithHashAlg::new(key, self.rsa_hash));
            let answer = within(self.limit, offer).await?;
            match self.judge(answer.ok())? {
                Factor::Refused => {}
                f => return Ok(f),
            }
        }
        Ok(Factor::Refused)
    }

    /// The private key in `path`, asking for its passphrase if it has one.
    async fn unlock(&self, path: &std::path::Path) -> Result<Option<russh::keys::PrivateKey>> {
        match load_key(path, None).await {
            Ok(k) => return Ok(Some(k)),
            Err(russh::keys::Error::KeyIsEncrypted) => {}
            Err(_) => return Ok(None),
        }
        for _ in 0..3 {
            let pass = self
                .tty
                .read_line(&tr!("Passphrase for {}: ", path.display()), false)
                .await?;
            match load_key(path, Some(pass)).await {
                Ok(k) => return Ok(Some(k)),
                Err(_) => self.tty.error(tr!("Wrong passphrase.")),
            }
        }
        Ok(None)
    }

    /// Read the saved password, the first time one is needed. The Keychain can
    /// block (it may show a dialog), so it is read off the async threads. A
    /// profile that is gone, or that now points somewhere else, has none for
    /// this connection.
    async fn read_saved(&mut self) {
        if !std::mem::replace(&mut self.saved_read, true) {
            let target = self.target.clone();
            let read = move || {
                let (id, still) = target.saved_password()?;
                crate::keychain::try_get_for(&id, still).ok().flatten()
            };
            self.saved = tokio::task::spawn_blocking(read).await.ok().flatten();
            self.attempted = self.saved.clone();
        }
    }

    /// Save the password the server has just accepted, while the profile
    /// still keeps it for this server and user.
    fn remember(&self, pass: &str) {
        if self.password_accepted {
            return;
        }
        if let Some((id, still)) = self.target.saved_password()
            && let Err(e) = crate::keychain::replace_for(&id, None, Some(pass), still)
        {
            eprintln!("cefiro-terminal: {e}");
        }
    }

    /// The server didn't take the saved password.
    fn forget_saved(&self) {
        if let Some((id, still)) = self.target.saved_password()
            && let Some(attempted) = self.attempted.as_deref()
        {
            let _ = crate::keychain::replace_for(&id, Some(attempted), None, still);
        }
        self.tty.error(tr!("The saved password is no longer valid."));
    }

    /// Keyboard-interactive, with as many tries as a password gets: when the
    /// server refuses what the user typed (a typo in the password or in the
    /// code) and still offers the method, it is asked again, instead of the
    /// whole sign-in starting over. Nothing is ever sent twice: each try is
    /// typed by the user, and the server's own limit ends them by hanging up.
    async fn keyboard(&mut self) -> Result<Factor> {
        let mut typed = 0;
        loop {
            let (factor, answered) = self.keyboard_once().await?;
            if factor != Factor::Refused {
                return Ok(factor);
            }
            match answered {
                // Nothing to change in a new try.
                Answered::Nothing => return Ok(factor),
                // Refused and forgotten: the user types it now.
                Answered::Saved => {}
                Answered::Typed => {
                    typed += 1;
                    self.tty.error(tr!("Permission denied, please try again."));
                    if typed >= 3 {
                        return Ok(factor);
                    }
                }
            }
            if !self.allows(russh::MethodKind::KeyboardInteractive) {
                return Ok(factor);
            }
        }
    }

    /// One keyboard-interactive exchange, and who answered its questions.
    async fn keyboard_once(&mut self) -> Result<(Factor, Answered)> {
        self.read_saved().await;
        let (user, host) = (&self.target.user, &self.target.host);
        let held = self.tty.retries_held();
        let mut resp = within(
            self.limit,
            self.handle.authenticate_keyboard_interactive_start(user, None),
        )
        .await?;
        let mut info_count = 0;
        let mut prompt_rounds = 0;
        // The answer to a lone hidden prompt is the password: keep it to save it.
        let mut typed: Option<String> = None;
        let mut used_saved = false;
        let mut answered = Answered::Nothing;
        // Whether the server has already shown what it thought of the saved
        // password: a later failure (say, a wrong 2FA code) says nothing about it.
        let mut saved_judged = false;
        // The prompt the password was sent for, saved or typed.
        let mut password_prompt: Option<String> = None;
        loop {
            let answer = match resp {
                Ok(KeyboardInteractiveAuthResponse::InfoRequest {
                    name,
                    instructions,
                    prompts,
                }) => {
                    info_count += 1;
                    if info_count > 16 {
                        return Ok((Factor::Refused, Answered::Nothing));
                    }
                    if !name.is_empty() {
                        self.tty.print(&format!("{}\n", sanitize_server_text(&name)));
                    }
                    if !instructions.is_empty() {
                        self.tty.print(&format!("{}\n", sanitize_server_text(&instructions)));
                    }
                    let mut answers = Vec::new();
                    if !prompts.is_empty() {
                        prompt_rounds += 1;
                        if prompt_rounds > 6 {
                            return Ok((Factor::Refused, Answered::Nothing));
                        }
                        let first = prompts[0].prompt.clone();
                        let low = first.to_ascii_lowercase();
                        let is_second_factor = asks_second_factor(&first, user, host);
                        let looks_like_password = prompts.len() == 1
                            && !prompts[0].echo
                            && !is_second_factor
                            && (first.is_empty() || low.contains("password") || low.contains("passphrase"));
                        // Asked for the password again: the one sent before was wrong.
                        let asked_again = looks_like_password && password_prompt.as_deref() == Some(first.as_str());
                        if used_saved && !saved_judged {
                            saved_judged = true;
                            if asked_again {
                                self.forget_saved();
                            }
                        }
                        if looks_like_password
                            && prompt_rounds == 1
                            && let Some(p) = self.saved.take()
                        {
                            used_saved = true;
                            answered = Answered::Saved;
                            password_prompt = Some(first.clone());
                            answers.push(p);
                            self.tty.hold_retries();
                        }
                        if answers.is_empty() {
                            for p in prompts {
                                let label = if p.prompt.is_empty() {
                                    format!("{user}@{host} password: ")
                                } else {
                                    sanitize_server_text(&p.prompt)
                                };
                                answers.push(self.tty.read_line(&label, p.echo).await?);
                            }
                            answered = Answered::Typed;
                            // The password to save is the last one typed: the
                            // one the server took, not one it asked for again.
                            if (prompt_rounds == 1 || asked_again) && looks_like_password {
                                typed = Some(answers[0].clone());
                                password_prompt = Some(first);
                            }
                        }
                    }
                    resp = within(
                        self.limit,
                        self.handle.authenticate_keyboard_interactive_respond(answers),
                    )
                    .await?;
                    continue;
                }
                Ok(KeyboardInteractiveAuthResponse::Success) => Some(AuthResult::Success),
                Ok(KeyboardInteractiveAuthResponse::Failure {
                    remaining_methods,
                    partial_success,
                }) => Some(AuthResult::Failure {
                    remaining_methods,
                    partial_success,
                }),
                Err(_) => None,
            };
            let f = self.judge(answer)?;
            if f == Factor::Refused {
                if used_saved && !saved_judged {
                    self.forget_saved();
                }
            } else {
                if let Some(p) = &typed {
                    self.remember(p);
                }
                self.password_accepted |= typed.is_some() || used_saved;
                self.release(held || prompt_rounds > usize::from(used_saved));
            }
            return Ok((f, answered));
        }
    }

    /// What was sent was accepted: trying again alone is fine, unless this
    /// attempt has already asked the user something.
    fn release(&self, held: bool) {
        if !held {
            self.tty.retry_alone();
        }
    }

    async fn send_password(&mut self, pass: &str) -> Result<Factor> {
        let held = self.tty.retries_held();
        self.tty.hold_retries();
        let answer = within(self.limit, self.handle.authenticate_password(&self.target.user, pass)).await?;
        let f = self.judge(answer.ok())?;
        if f != Factor::Refused {
            self.release(held);
        }
        Ok(f)
    }

    async fn password(&mut self) -> Result<Factor> {
        self.read_saved().await;
        if let Some(pass) = self.saved.take() {
            match self.send_password(&pass).await? {
                Factor::Refused => self.forget_saved(),
                f => {
                    self.password_accepted = true;
                    return Ok(f);
                }
            }
        }
        for _ in 0..3 {
            if self.handle.is_closed() {
                break;
            }
            let prompt = format!("{}@{}'s password: ", self.target.user, self.target.host);
            let pass = self.tty.read_line(&prompt, false).await?;
            match self.send_password(&pass).await? {
                Factor::Refused => self.tty.error(tr!("Permission denied, please try again.")),
                f => {
                    self.remember(&pass);
                    self.password_accepted = true;
                    return Ok(f);
                }
            }
        }
        Ok(Factor::Refused)
    }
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

    /// Whether this thread's reads give up, for readers of other modules.
    pub(crate) fn active() -> bool {
        POLL_READS.get()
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
    session.watch_screen(screen_tx.downgrade());
    session.forwards = Some(group.forwards.clone());
    let handle_slot = session.ssh_handle.clone();
    register_group(&handle_slot, &group);
    let link = session.link.clone();
    let down = session.down.clone();
    let tty = Tty::new(screen_tx, keys_rx);
    session.secret_prompt = tty.secret_prompt.clone();

    runtime().spawn(async move {
        use crate::session::{
            AutoRetry, DownInfo, DownWait, LINK_CONNECTING, LINK_DOWN, auto_reconnect_hint, set_down, set_down_wait,
            set_link,
        };
        let mut size = (initial, 0, 0);
        let mut retry = AutoRetry::new(target.options.auto_reconnect);
        loop {
            set_link(&link, LINK_CONNECTING);
            set_down(&down, None);
            tty.allow_retries();
            let result = run_shell(&target, &group, &tty, &resize_rx, &mut size, &handle_slot, &link).await;
            *handle_slot.lock().unwrap_or_else(|e| e.into_inner()) = None;
            let up_for = link.up_for();
            let was_up = up_for.is_some();
            let why = match result {
                Ok(End::Exited) | Ok(End::TabClosed) => break,
                Ok(End::Lost) => tr!("The connection was lost.").to_string(),
                // Said here: the tab would otherwise close as after `exit`.
                Ok(End::Dropped) => {
                    tr!("This shell was closed: the server sent more output than could be kept waiting.").to_string()
                }
                Err(e) => format!("{e:#}"),
            };
            if tty.is_closed() {
                break;
            }
            set_link(&link, LINK_DOWN);
            let why = sanitize_server_text(&why).replace('\r', " ");
            let info = DownInfo::new(&why, was_up || retry.is_retrying(), DownWait::Choice);
            let again = retry.after(up_for, was_up || !tty.retries_held());
            set_down(
                &down,
                Some(match again {
                    Some(wait) => info.retry_in(wait),
                    None => info,
                }),
            );
            tty.error(&format!("\n{why}"));
            if let Some(wait) = again {
                tty.info(&auto_reconnect_hint(wait));
                if crate::session::auto_reconnect_wait(&tty.keys, wait, !was_up).await {
                    tty.print("\n");
                    continue;
                }
                retry.stop();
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
            for h in std::iter::once(&*handle).chain(&jumps) {
                say_goodbye(h).await;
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
                for jh in &jumps {
                    say_goodbye(jh).await;
                }
            });
        }
    }
}

/// How long closing may wait for a connection that is stuck (say, a network
/// that is gone): dropping its handle ends it anyway.
const GOODBYE: Duration = Duration::from_secs(2);

async fn say_goodbye(handle: &Handle<Client>) {
    let bye = handle.disconnect(Disconnect::ByApplication, "", "es");
    let _ = tokio::time::timeout(GOODBYE, bye).await;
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
    let agent_socket = target.forwarded_agent().filter(|_| target.agent_forward);
    if let Some(named) = target.identity.as_ref().and_then(|i| i.forward_agent.as_deref())
        && target.agent_forward
        && agent_socket.is_none()
    {
        tty.error(&tr!(
            "Not forwarding the agent: “{agent}” isn't set or isn't a path.",
            agent = named
        ));
    }
    let extras = Arc::new(Extras {
        forwards: group.forwards.clone(),
        agent: std::sync::atomic::AtomicBool::new(target.agent_forward),
        agent_socket,
        x11: std::sync::Mutex::new(x11),
        host_key: std::sync::Mutex::new(None),
    });
    let (handle, jumps) = match until_closed(tty, connect_and_auth(target, tty, 0, Some(extras.clone()))).await {
        Ok(c) => c,
        Err(e) => {
            if refused_for_good(&e) {
                tty.hold_retries();
            }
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
    /// The connection is up, but gave this shell's channel up: more of its
    /// output was waiting to be read than it keeps (see `patches/README.md`).
    Dropped,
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
    let limit = Duration::from_secs(u64::from(target.options.connect_timeout_secs.max(1)));
    let channel = until_closed(tty, async {
        tokio::time::timeout(limit, handle.channel_open_session())
            .await
            .map_err(|_| anyhow!("{}", tr!("timed out connecting to {}:{}", target.host, target.port)))?
            .map_err(anyhow::Error::from)
    })
    .await?;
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

    relay_pty(channel, handle, tty, resize_rx, size, |s| s, PtyMode::Shell).await
}

/// A single SSH connection to the API host, without a profile password,
/// agent forwarding, local proxy commands or implicit changes of destination.
pub(crate) async fn console_connection(
    host: &str,
    port: u16,
    user: &str,
    gateway: Option<&crate::gateway::Gateway>,
    tty: &Tty,
) -> Result<SshHandle> {
    let target = SshTarget {
        host: host.to_owned(),
        port,
        user: user.to_owned(),
        gateway: gateway.cloned(),
        ..Default::default()
    };
    tty.info(&tr!("Connecting to {}@{}:{}…", target.user, target.host, target.port));
    let (handle, _) = connect_and_auth(&target, tty, 0, None).await.inspect_err(|e| {
        if refused_for_good(e) {
            tty.hold_retries();
        }
    })?;
    Ok(Arc::new(handle))
}

/// Relay a NAS console, including changes to the pane's size. An exec that
/// fails (e.g. no serial device) leaves its diagnostic in the pane.
pub(crate) async fn console_pty(
    handle: &SshHandle,
    tty: &Tty,
    resize_rx: &flume::Receiver<GridSize>,
    size: &mut GridSize,
    link: &crate::session::Link,
    command: Option<String>,
    read_only: bool,
) -> Result<()> {
    while let Ok(s) = resize_rx.try_recv() {
        *size = s;
    }
    let channel = tokio::time::timeout(Duration::from_secs(20), handle.channel_open_session())
        .await
        .map_err(|_| anyhow!("{}", tr!("Timed out opening the SSH console.")))??;
    channel
        .request_pty(false, "xterm-256color", size.cols.into(), size.rows.into(), 0, 0, &[])
        .await?;
    let check_exit = command.is_some();
    if let Some(cmd) = command {
        channel.exec(true, cmd).await?;
    } else {
        channel.request_shell(true).await?;
    }
    let mode = PtyMode::Console {
        link,
        read_only,
        check_exit,
    };
    match relay_pty(channel, handle, tty, resize_rx, size, |s| (s, 0, 0), mode).await? {
        End::Lost => bail!("{}", tr!("The SSH connection was lost.")),
        End::Dropped => bail!(
            "{}",
            tr!("This shell was closed: the server sent more output than could be kept waiting.")
        ),
        _ => Ok(()),
    }
}

enum PtyMode<'a> {
    Shell,
    Console {
        link: &'a crate::session::Link,
        read_only: bool,
        check_exit: bool,
    },
}

async fn relay_pty<S: Copy>(
    channel: russh::Channel<client::Msg>,
    handle: &SshHandle,
    tty: &Tty,
    resize_rx: &flume::Receiver<S>,
    size: &mut S,
    dimensions: impl Fn(S) -> (GridSize, u16, u16),
    mode: PtyMode<'_>,
) -> Result<End> {
    let read_only = matches!(mode, PtyMode::Console { read_only: true, .. });
    let console = matches!(mode, PtyMode::Console { .. });
    let check_exit = matches!(mode, PtyMode::Console { check_exit: true, .. });
    let (mut output, input) = channel.split();
    // Apart from reading: a long paste waits for the server to take it, and the
    // server may be waiting for its own output to be read first.
    let typing = async {
        while let Ok(bytes) = tty.keys.recv_async().await {
            if read_only {
                continue;
            }
            let sent = input.data_bytes(bytes);
            tokio::pin!(sent);
            loop {
                match tokio::time::timeout(Duration::from_millis(100), &mut sent).await {
                    Ok(Ok(())) => break,
                    Ok(Err(_)) => return End::Lost,
                    Err(_) if tty.is_closed() => return End::TabClosed,
                    Err(_) => {}
                }
            }
        }
        End::TabClosed
    };
    tokio::pin!(typing);

    let mut exited = false;
    let mut exit_code: Option<u32> = None;
    let end = loop {
        // A terminal that is behind only delays reading.
        let next = async {
            tty.wait_room().await;
            output.wait().await
        };
        tokio::select! {
            msg = next => match msg {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    if !tty.send(data.to_vec()) { break End::TabClosed; }
                }
                Some(ChannelMsg::Success) => {
                    if let PtyMode::Console { link, .. } = mode {
                        crate::session::set_link(link, crate::session::LINK_UP);
                    }
                }
                Some(ChannelMsg::Failure) if console => {
                    return Err(crate::web::Refused(tr!("The SSH server refused the console.").into()).into());
                }
                // Wait for EOF/Close after ExitStatus so buffered diagnostics
                // from virsh or docker are written to the terminal first.
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    exited = true;
                    exit_code = Some(exit_status);
                }
                // OpenSSH can send EOF before the command's exit status.
                Some(ChannelMsg::Eof) if console && !exited => {}
                Some(ChannelMsg::ExitSignal { .. }) => exited = true,
                Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) => {
                    break if exited || handle_alive(handle) { End::Exited } else { End::Lost };
                }
                // Gone without the server closing it.
                None if exited => break End::Exited,
                None if handle_alive(handle) => break End::Dropped,
                None => break End::Lost,
                _ => {}
            },
            end = &mut typing => break end,
            Ok(new) = resize_rx.recv_async() => {
                *size = new;
                let (s,w,h) = dimensions(new);
                let _ = input
                    .window_change(
                        s.cols as u32,
                        s.rows as u32,
                        (s.cols as u32) * (w as u32),
                        (s.rows as u32) * (h as u32),
                    )
                    .await;
            }
        }
    };
    let _ = tokio::time::timeout(GOODBYE, input.close()).await;
    if check_exit
        && end == End::Exited
        && let Some(code) = exit_code.filter(|&c| c != 0)
    {
        return Err(crate::web::Refused(tr!("The console exited with status {}.", code)).into());
    }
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
                    ..Default::default()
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
    fn the_user_ends_at_the_last_at() {
        let cfg = crate::ssh_config::SshConfig::parse("Host web\n User other\n");
        let t = SshTarget::resolve("ana@corp.example@web:2222", &cfg);
        assert_eq!(
            (t.user.as_str(), t.host.as_str(), t.port),
            ("ana@corp.example", "web", 2222)
        );
    }

    /// As `ssh -G` (10.6) expands the same tokens.
    #[test]
    fn key_files_take_the_tokens_of_openssh() {
        let cfg = crate::ssh_config::SshConfig::parse(
            "Host 100%\n HostName 10.0.0.1\n Port 2222\n User ana\n ProxyJump gw\n IdentityFile ~/k/%n-%r@%h:%p-%j%%\n \
             IdentityFile %d/${CEFIRO_NOT_SET}/k\n IdentityFile /k/%C\n CertificateFile /c/%k-%L\n",
        );
        let mut t = SshTarget::resolve("100%", &cfg);
        // A profile has its own name; `%n` is the one in ~/.ssh/config.
        t.alias = Some("Production".into());
        let home = dirs::home_dir().unwrap();
        let files = t.expand_files(&t.identity_files);
        assert_eq!(files[0], home.join("k/100%-ana@10.0.0.1:2222-gw%"));
        // One that can't be expanded stays, so that no other key is offered instead.
        assert_eq!(files[1], t.identity_files[1]);
        let hash = files[2].file_name().unwrap().to_str().unwrap();
        assert!(
            hash.len() == 40 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "{hash}"
        );
        let mac = super::local_host().unwrap();
        let certs = t.expand_files(&t.identity.as_ref().unwrap().certificates);
        assert_eq!(
            certs,
            [std::path::PathBuf::from(format!(
                "/c/100%-{}",
                mac.split('.').next().unwrap()
            ))]
        );
        // A file really called like that is used as it is.
        let odd = std::env::temp_dir().join(crate::profiles::new_id("key-%h"));
        std::fs::write(&odd, b"").unwrap();
        let odd = [odd];
        assert_eq!(t.expand_files(&odd), odd);
        std::fs::remove_file(&odd[0]).unwrap();
    }

    #[test]
    fn forward_agent_uses_the_agent_it_names() {
        let cfg = crate::ssh_config::SshConfig::parse(
            "Host path\n IdentityAgent /run/mine\n ForwardAgent /run/%n.sock\nHost var\n ForwardAgent $HOME\n\
             Host unset\n IdentityAgent /run/mine\n ForwardAgent $CEFIRO_NOT_SET\n\
             Host yes\n IdentityAgent /run/mine\n ForwardAgent yes\n",
        );
        let agent = |h: &str| {
            let t = SshTarget::resolve(h, &cfg);
            assert!(t.agent_forward, "{h}");
            let restored: SshTarget = toml::from_str(&toml::to_string(&t).unwrap()).unwrap();
            assert_eq!(restored, t);
            t.forwarded_agent()
        };
        assert_eq!(agent("path"), Some("/run/path.sock".into()));
        assert_eq!(agent("var"), dirs::home_dir());
        assert_eq!(agent("unset"), None, "never another agent instead");
        assert_eq!(agent("yes"), Some("/run/mine".into()));
    }

    /// A server that goes silent while signing in, and closing the tab then.
    #[test]
    fn a_silent_server_does_not_hang_the_sign_in() {
        use std::time::{Duration, Instant};
        if !crate::ssh_tests::isolated_home("silent") {
            return;
        }
        let port = crate::ssh_tests::silent_server();
        let target = SshTarget {
            host: "127.0.0.1".into(),
            port,
            user: "silent".into(),
            options: SshOptions {
                host_key: super::HostKeyPolicy::AcceptNew,
                ..Default::default()
            },
            ..Default::default()
        };
        let (screen, _shown) = flume::unbounded();
        let (keys_tx, keys) = flume::unbounded();
        let tty = super::Tty::new(screen, keys);
        super::runtime().block_on(async {
            let hung_up = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
            let handler = super::Client {
                host: target.host.clone(),
                port,
                tty: tty.weak(),
                extras: None,
                user_wait: Default::default(),
                host_key: target.options.host_key,
                known_hosts: None,
                hung_up: hung_up.clone(),
            };
            let mut handle = super::client::connect(client_config(&target), ("127.0.0.1", port), handler)
                .await
                .unwrap();
            let e = super::authenticate(&mut handle, &target, &tty, &hung_up, Duration::from_millis(300))
                .await
                .unwrap_err();
            assert!(e.to_string().contains("stopped answering"), "{e}");
            assert!(!tty.retries_held(), "it may be back later");

            let start = Instant::now();
            let closing = async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                drop(keys_tx);
            };
            let (r, ()) = tokio::join!(
                super::until_closed(&tty, super::connect_and_auth(&target, &tty, 0, None)),
                closing
            );
            assert!(r.is_err());
            assert!(start.elapsed() < Duration::from_secs(5));
        });
    }

    /// Keys typed while a connection was down or coming back were for the
    /// shell, not for what the new attempt asks first.
    #[test]
    fn the_first_question_of_a_new_attempt_starts_from_an_empty_queue() {
        let (screen, _shown) = flume::unbounded();
        let (keys_tx, keys) = flume::unbounded();
        let tty = super::Tty::new(screen, keys);
        super::runtime().block_on(async {
            // The first attempt: what is typed ahead of a prompt is its answer.
            tty.allow_retries();
            keys_tx.send(b"ahead\r".to_vec()).unwrap();
            assert_eq!(tty.read_line("? ", true).await.unwrap(), "ahead");

            tty.allow_retries();
            keys_tx.send(b"ls -la\r".to_vec()).unwrap();
            keys_tx.send(b"yes\r".to_vec()).unwrap();
            let typing = async {
                tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                keys_tx.send(b"no\r".to_vec()).unwrap();
            };
            let (answer, ()) = tokio::join!(tty.read_line("(yes/no)? ", true), typing);
            assert_eq!(answer.unwrap(), "no");
            // The questions after it keep what is typed ahead: a code, say.
            keys_tx.send(b"123456\r".to_vec()).unwrap();
            assert_eq!(tty.read_line("Code: ", false).await.unwrap(), "123456");
            // Signing in on the way doesn't make the queue stale again.
            tty.retry_alone();
            keys_tx.send(b"more\r".to_vec()).unwrap();
            assert_eq!(tty.read_line("? ", true).await.unwrap(), "more");
        });
    }

    /// A tab's saved password is the one of its profile only while the
    /// profile still opens the same thing.
    #[test]
    fn a_saved_password_follows_the_profile_only_to_the_same_destination() {
        use crate::profiles::{Launch, Profile, ProfileKind, Store};
        let cfg = crate::ssh_config::SshConfig::default();
        let mut profile = Profile::new_ssh(None, "10.0.0.5");
        profile.id = "pid".into();
        // Host, port, user, ProxyJump and whether the password is saved.
        type Change = fn(&mut String, &mut u16, &mut String, &mut String, &mut bool);
        let edit = |p: &mut Profile, change: Change| {
            if let ProfileKind::Ssh {
                host,
                port,
                user,
                proxy_jump,
                save_password,
                ..
            } = &mut p.kind
            {
                change(host, port, user, proxy_jump, save_password);
            }
        };
        edit(&mut profile, |_, port, user, _, save| {
            (*port, *save) = (2200, true);
            *user = "ana".into();
        });
        let mut store = Store::default();
        store.upsert(profile.clone());
        let Launch::Ssh(tab) = store.launch(&profile, &cfg) else {
            panic!()
        };
        assert_eq!(tab.keychain_id.as_deref(), Some("pid"));
        assert!(tab.opened_by("pid", &store, &cfg));
        // What a tab doesn't sign in with may change.
        let mut renamed = profile.clone();
        renamed.name = "Web".into();
        renamed.color = Some("red".into());
        store.upsert(renamed);
        assert!(tab.opened_by("pid", &store, &cfg));

        let changes: [(&str, Change); 5] = [
            ("host", |host, _, _, _, _| *host = "10.0.0.6".into()),
            ("port", |_, port, _, _, _| *port = 22),
            ("user", |_, _, user, _, _| *user = "root".into()),
            ("route", |_, _, _, jump, _| *jump = "bastion".into()),
            ("not kept", |_, _, _, _, save| *save = false),
        ];
        for (what, change) in changes {
            let mut other = profile.clone();
            edit(&mut other, change);
            store.upsert(other);
            assert!(!tab.opened_by("pid", &store, &cfg), "{what}");
        }
        // Through a gateway it is another network, even at the same address.
        let gw = crate::gateway::Gateway {
            id: "gwa".into(),
            ..crate::gateway::Gateway::new_socks5()
        };
        let mut behind = profile.clone();
        behind.group = Some(gw.id.clone());
        store.upsert_gateway(gw);
        store.upsert(behind);
        assert!(!tab.opened_by("pid", &store, &cfg));
        store.upsert(profile);
        assert!(tab.opened_by("pid", &store, &cfg));
        store.profiles.clear();
        assert!(!tab.opened_by("pid", &store, &cfg), "deleted");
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
        assert!(c.nodelay);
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
