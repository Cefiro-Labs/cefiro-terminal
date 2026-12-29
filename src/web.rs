//! HTTPS and WebSocket plumbing shared by the web-API integrations (Proxmox
//! VE, TrueNAS and Unraid): TCP through a Cefiro Terminal gateway, TLS whose self-signed
//! certificates are pinned Trust-On-First-Use per service and gateway in
//! `~/.config/cefiro-terminal/<service>_known_hosts`, a minimal HTTP/1.1 Keep-Alive
//! client and an RFC 6455 WebSocket client.
//!
//! The certificate is checked right after the TLS handshake, before any HTTP
//! request (and so before any credential) is sent. [`open_checked`] gives that
//! stream boxed, so the dashboards can be exercised against local fake servers
//! in tests (which dial them in the clear and never read a `known_hosts` file).
//!
//! Also here: [`AccessError`], what a dashboard request ends in when the
//! account asks for a one-time code, and [`Tunnel`], a listener on the Mac's
//! loopback that relays a browser or viewer to a display through the route;
//! and what the consoles of both share: [`Refused`] (they don't connect again
//! by themselves), [`Attempt`] (who is behind each try: one nobody asked for
//! never starts a machine) and [`Silence`] (a link that died without a word).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use base64::Engine;
use rustls::DigitallySignedStruct;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use sha1::Digest as _;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ssh::{Tty, runtime};

/// A web service Cefiro Terminal talks to: its name in messages and where its pinned
/// certificates live.
#[derive(Debug)]
pub struct Service {
    /// Product name shown in prompts and errors ("Proxmox", "TrueNAS").
    pub name: &'static str,
    /// File under `~/.config/cefiro-terminal/` with the pinned certificates.
    pub known_hosts: &'static str,
    /// TLS server name sent when the host is not a valid DNS name or IP.
    pub fallback_sni: &'static str,
}

/// Error of the non-interactive helpers (dashboards, editors), so the UI can
/// ask cleanly about an untrusted self-signed certificate.
#[derive(Debug, Clone)]
pub enum ListError {
    Rejected(String),
    UntrustedCert {
        host: String,
        key_id: String,
        fingerprint: String,
        changed: bool,
    },
    Other(String),
}

impl From<anyhow::Error> for ListError {
    fn from(e: anyhow::Error) -> Self {
        ListError::Other(format!("{e:#}"))
    }
}

/// A console that didn't open because something said no (the sign-in, the
/// certificate, the user): connecting again by itself would get the same.
pub(crate) use crate::remote::Final as Refused;

/// Ask for a line in the terminal; ⌃C there is a no ([`Refused`]).
pub async fn ask(tty: &Tty, prompt: &str, echo: bool) -> Result<String> {
    tty.read_line(prompt, echo)
        .await
        .map_err(|e| Refused(format!("{e:#}")).into())
}

/// Who is behind an attempt to open a console.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Attempt {
    /// The user: the first one of a tab, or one asked for with R or Return.
    Asked,
    /// "Reconnect by itself", when its countdown ran out.
    Alone,
}

/// What a console does about a machine it finds stopped or paused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Wake {
    /// Start or resume it without asking: the profile says so.
    Alone,
    /// Ask first.
    Ask,
    /// Leave it as it is.
    Never,
}

impl Attempt {
    /// What to do about a machine that is not running, with the profile's
    /// "Start automatically" on or off. A power action is a change on the
    /// server: a retry nobody asked for never sends one, or a machine shut
    /// down from inside would be turned back on every time.
    pub(crate) fn wake(self, auto_start: bool) -> Wake {
        match (auto_start, self) {
            (false, _) => Wake::Ask,
            (true, Attempt::Asked) => Wake::Alone,
            (true, Attempt::Alone) => Wake::Never,
        }
    }
}

/// Wait out the countdown of "Reconnect by itself"
/// ([`crate::session::auto_reconnect_asked`]): who is behind the attempt that
/// follows, or `None` if the user cancelled it.
pub(crate) async fn retry_countdown(keys: &flume::Receiver<Vec<u8>>, wait: Duration, trying: bool) -> Option<Attempt> {
    let asked = crate::session::auto_reconnect_asked(keys, wait, trying).await?;
    Some(if asked { Attempt::Asked } else { Attempt::Alone })
}

/// What a dashboard request ends in besides its answer: a [`ListError`], or
/// the account asking for a one-time code (2FA) the dashboard can ask for.
#[derive(Debug, Clone)]
pub enum AccessError {
    List(ListError),
    /// The account wants a one-time code; `rejected` when one was sent and refused.
    NeedsCode {
        rejected: bool,
    },
}

impl From<ListError> for AccessError {
    fn from(e: ListError) -> Self {
        AccessError::List(e)
    }
}

impl From<anyhow::Error> for AccessError {
    fn from(e: anyhow::Error) -> Self {
        AccessError::List(e.into())
    }
}

impl AccessError {
    /// As a [`ListError`], for callers that can't ask for a code (`message`
    /// says what to do instead).
    pub fn into_list(self, message: &str) -> ListError {
        match self {
            AccessError::List(e) => e,
            AccessError::NeedsCode { .. } => ListError::Other(message.to_string()),
        }
    }
}

/// A byte stream to a web service: TLS in the app, plain TCP to the local
/// fake servers of the tests.
pub trait WebStream: AsyncRead + AsyncWrite + Unpin + Send + Sync {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send + Sync> WebStream for T {}
pub type BoxStream = Box<dyn WebStream>;

// ---- TLS TOFU (<service>_known_hosts) ---------------------------------------

fn known_hosts_path(service: &Service) -> Option<PathBuf> {
    dirs::home_dir().map(|h| h.join(".config/cefiro-terminal").join(service.known_hosts))
}

/// `host:port`, prefixed with the gateway it is reached through (the same
/// name seen through two gateways may be two different machines).
pub fn known_hosts_key(gateway: Option<&crate::gateway::Gateway>, host: &str, port: u16) -> String {
    let clean: String = host
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .chars()
        .filter(|c| !c.is_whitespace() && !c.is_control())
        .collect();
    let prefix = gateway.map(|g| g.rdp_key_prefix()).unwrap_or_default();
    format!("{prefix}{clean}:{port}")
}

fn cert_fingerprint(der: &[u8]) -> String {
    let d = sha2::Sha256::digest(der);
    d.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

static KH_LOCK: Mutex<()> = Mutex::new(());

pub(crate) fn lookup_known(text: &str, id: &str) -> Option<String> {
    text.lines()
        .find_map(|l| l.split_once(' ').filter(|(h, _)| *h == id).map(|(_, f)| f.to_string()))
}

/// The file of pinned certificates; empty only while it doesn't exist. One
/// that can't be read may hold the certificate of this very server: then
/// nothing is trusted and the file is never written over.
fn read_pins(path: &Path) -> Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(Refused(tr!(
            "Couldn't read the trusted certificates in {path} ({e}); not connecting. Fix the file or its permissions, then try again.",
            path = path.display(),
            e = e
        ))
        .into()),
    }
}

/// The fingerprint pinned for `id` in the file at `path`.
fn pinned(path: &Path, id: &str) -> Result<Option<String>> {
    let _guard = KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    Ok(lookup_known(&read_pins(path)?, id))
}

pub(crate) fn remember_key(service: &Service, path: &Path, id: &str, fp: &str, overwrite: bool) -> Result<()> {
    if let Some(dir) = path.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let existing = read_pins(path)?;
    let mut lines: Vec<String> = Vec::new();
    let mut replaced = false;
    for line in existing.lines() {
        if let Some((h, saved)) = line.split_once(' ')
            && h == id
        {
            if saved == fp {
                return Ok(());
            }
            if !overwrite {
                bail!(
                    "{}",
                    tr!(
                        "the certificate of {product} server {id} changed while connecting",
                        product = service.name,
                        id = id
                    )
                );
            }
            lines.push(format!("{id} {fp}"));
            replaced = true;
            continue;
        }
        if !line.trim().is_empty() {
            lines.push(line.to_string());
        }
    }
    if !replaced {
        lines.push(format!("{id} {fp}"));
    }
    let mut out = lines.join("\n");
    out.push('\n');
    crate::profiles::atomic_write_private(path, &out).map_err(|e| anyhow!("{e}"))
}

/// Trust and save a server's SHA-256 certificate fingerprint, after the user
/// confirmed it in a dashboard or an editor.
pub fn trust_host_fingerprint(
    service: &Service,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    fingerprint: &str,
) -> Result<()> {
    let path = known_hosts_path(service).ok_or_else(|| anyhow!("cannot determine home directory"))?;
    let id = known_hosts_key(gateway, host, port);
    let _guard = KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    remember_key(service, &path, &id, fingerprint, true)
}

/// What the TLS handshake saw of the server certificate.
#[derive(Debug)]
pub struct CertObservation {
    /// Chains to a CA the Mac trusts (then no pinning is needed).
    pub ca_trusted: bool,
    pub fingerprint: String,
}

#[derive(Debug)]
struct TofuVerifier {
    webpki: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    algs: rustls::crypto::WebPkiSupportedAlgorithms,
    observed: Arc<Mutex<Option<CertObservation>>>,
}

impl ServerCertVerifier for TofuVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> std::result::Result<ServerCertVerified, rustls::Error> {
        let ca_trusted = self.webpki.as_ref().is_some_and(|v| {
            v.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)
                .is_ok()
        });
        let fp = cert_fingerprint(end_entity.as_ref());
        *self.observed.lock().unwrap_or_else(|e| e.into_inner()) = Some(CertObservation {
            ca_trusted,
            fingerprint: fp,
        });
        // Real verification happens immediately after the TLS handshake, BEFORE
        // sending any HTTP request or credentials.
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.algs)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.algs)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algs.supported_schemes()
    }
}

/// Only the root store and signature policy can be shared. Refresh the
/// native roots periodically so Keychain changes apply to running windows.
/// Run the expensive enumeration off the runtime and serialize cold starts.
async fn native_verifier() -> Option<Arc<rustls::client::WebPkiServerVerifier>> {
    type Cached = (std::time::Instant, Arc<rustls::client::WebPkiServerVerifier>);
    static CACHE: tokio::sync::Mutex<Option<Cached>> = tokio::sync::Mutex::const_new(None);
    let mut slot = CACHE.lock().await;
    if let Some((at, verifier)) = slot.as_ref()
        && at.elapsed() < Duration::from_secs(300)
    {
        return Some(verifier.clone());
    }
    let verifier = tokio::task::spawn_blocking(|| {
        let mut roots = rustls::RootCertStore::empty();
        for cert in rustls_native_certs::load_native_certs().certs {
            let _ = roots.add(cert);
        }
        rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(roots),
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .build()
        .ok()
    })
    .await
    .ok()
    .flatten()?;
    *slot = Some((std::time::Instant::now(), verifier.clone()));
    Some(verifier)
}

async fn build_tls_connector() -> (tokio_rustls::TlsConnector, Arc<Mutex<Option<CertObservation>>>) {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let webpki = native_verifier().await;
    // Each dial gets its own observation and TLS session store.
    let observed: Arc<Mutex<Option<CertObservation>>> = Arc::default();
    let verifier = Arc::new(TofuVerifier {
        webpki,
        algs: provider.signature_verification_algorithms,
        observed: observed.clone(),
    });
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("rustls versions")
        .dangerous()
        .with_custom_certificate_verifier(verifier)
        .with_no_client_auth();
    (tokio_rustls::TlsConnector::from(Arc::new(cfg)), observed)
}

/// Check the certificate against the pinned one, asking in the terminal
/// whether to trust a new one (a changed one is refused).
pub async fn verify_tofu_interactive(
    service: &Service,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    obs: &CertObservation,
    tty: &Tty,
) -> Result<()> {
    if obs.ca_trusted {
        return Ok(());
    }
    if obs.fingerprint.is_empty() {
        bail!("{}", tr!("the server didn't present a public key"));
    }
    let path = known_hosts_path(service).ok_or_else(|| anyhow!("cannot determine home directory"))?;
    let id = known_hosts_key(gateway, host, port);
    match pinned(&path, &id)? {
        Some(saved) if saved == obs.fingerprint => Ok(()),
        Some(saved) => {
            tty.error(&format!(
                "\r\n{}\r\n{}\r\n  {}: {}\r\n  {}: {}\r\n",
                tr!(
                    "WARNING: THE {product} SERVER CERTIFICATE HAS CHANGED!",
                    product = service.name.to_uppercase()
                ),
                tr!("Server {id} presented a different TLS certificate.", id = id),
                tr!("Expected SHA-256"),
                saved,
                tr!("Received SHA-256"),
                obs.fingerprint,
            ));
            Err(Refused(tr!("{product} TLS certificate mismatch", product = service.name)).into())
        }
        None => {
            tty.info(&format!(
                "{}\r\n  SHA-256: {}",
                tr!(
                    "The authenticity of {product} server {id} can't be established (self-signed certificate).",
                    product = service.name,
                    id = id
                ),
                obs.fingerprint
            ));
            loop {
                let a = ask(
                    tty,
                    tr!("Are you sure you want to continue connecting (yes/no)? "),
                    true,
                )
                .await?;
                match a.trim().to_ascii_lowercase().as_str() {
                    "yes" | "y" | "si" | "sí" => break,
                    "no" | "n" => return Err(Refused(tr!("connection cancelled").into()).into()),
                    _ => {}
                }
            }
            let _guard = KH_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            remember_key(service, &path, &id, &obs.fingerprint, false)
        }
    }
}

/// Check the certificate against the pinned one without asking: an unknown
/// or changed certificate comes back as [`ListError::UntrustedCert`].
pub fn verify_tofu_non_interactive(
    service: &Service,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    obs: &CertObservation,
) -> std::result::Result<(), ListError> {
    if obs.ca_trusted {
        return Ok(());
    }
    if obs.fingerprint.is_empty() {
        return Err(ListError::Other(tr!("the server didn't present a public key").into()));
    }
    let path = known_hosts_path(service).ok_or_else(|| ListError::Other("cannot determine home directory".into()))?;
    let id = known_hosts_key(gateway, host, port);
    match pinned(&path, &id)? {
        Some(saved) if saved == obs.fingerprint => Ok(()),
        Some(_) => Err(ListError::UntrustedCert {
            host: host.to_string(),
            key_id: id,
            fingerprint: obs.fingerprint.clone(),
            changed: true,
        }),
        None => Err(ListError::UntrustedCert {
            host: host.to_string(),
            key_id: id,
            fingerprint: obs.fingerprint.clone(),
            changed: false,
        }),
    }
}

/// A TCP stream to `host:port`, through `gateway` when there is one.
pub async fn connect_tcp(
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    user: &str,
    tty: Option<&Tty>,
) -> Result<crate::gateway::SyncStream> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    match gateway {
        Some(gw) => {
            let owned_tty;
            let tty_ref = match tty {
                Some(t) => {
                    t.info(&tr!("Going through the gateway “{}”…", gw.name));
                    t
                }
                None => {
                    let (stx, _srx) = flume::unbounded();
                    let (_ktx, krx) = flume::unbounded();
                    owned_tty = Tty::new(stx, krx);
                    &owned_tty
                }
            };
            let s = crate::gateway::connect(gw, clean, port, user, tty_ref)
                .await
                .map_err(|e| anyhow!("{e}"))?;
            Ok(crate::gateway::SyncStream::new(s))
        }
        None => {
            let tcp = tokio::time::timeout(Duration::from_secs(15), tokio::net::TcpStream::connect((clean, port)))
                .await
                .map_err(|_| anyhow!("{}", tr!("timed out")))??;
            // It may be a display's own port, where nothing else notices.
            crate::remote::tune_socket(&tcp);
            Ok(crate::gateway::SyncStream::new(Box::new(tcp)))
        }
    }
}

pub type TlsStream = tokio_rustls::client::TlsStream<crate::gateway::SyncStream>;

/// A TLS stream to `host:port` and what was seen of its certificate (not yet
/// checked: see [`verify_tofu_interactive`] and [`verify_tofu_non_interactive`]).
pub async fn connect_tls(
    service: &Service,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    user: &str,
    tty: Option<&Tty>,
) -> Result<(TlsStream, CertObservation)> {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    let tcp = connect_tcp(gateway, clean, port, user, tty).await?;
    let (connector, observed) = build_tls_connector().await;
    let (server_name, used_fallback) = match ServerName::try_from(clean.to_string()) {
        Ok(name) => (name, false),
        Err(_) => (
            ServerName::try_from(service.fallback_sni.to_string()).map_err(|e| anyhow!("invalid host: {e}"))?,
            true,
        ),
    };
    let stream = tokio::time::timeout(Duration::from_secs(15), connector.connect(server_name, tcp))
        .await
        .map_err(|_| anyhow!("{}", tr!("TLS handshake timed out")))?
        .map_err(|e| anyhow!("TLS: {e}"))?;
    let mut obs = observed
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .ok_or_else(|| anyhow!("{}", tr!("the server didn't present a public key")))?;
    if used_fallback {
        // Never bypass TOFU via a WebPKI cert matching the synthetic fallback SNI.
        obs.ca_trusted = false;
    }
    Ok((stream, obs))
}

/// [`connect_tls`], boxed: the certificate is still to be checked.
pub async fn connect_unchecked(
    service: &Service,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    user: &str,
    tty: Option<&Tty>,
) -> Result<(BoxStream, CertObservation)> {
    #[cfg(test)]
    if let Some(s) = fake::dial(host, port).await {
        let trusted = CertObservation {
            ca_trusted: true,
            fingerprint: String::new(),
        };
        return Ok((s?, trusted));
    }
    let (stream, obs) = connect_tls(service, gateway, host, port, user, tty).await?;
    Ok((Box::new(stream), obs))
}

/// A stream whose certificate passed [`verify_tofu_interactive`].
pub async fn open_verified(
    service: &Service,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    user: &str,
    tty: &Tty,
) -> Result<BoxStream> {
    let (stream, obs) = connect_unchecked(service, gateway, host, port, user, Some(tty)).await?;
    verify_tofu_interactive(service, gateway, host, port, &obs, tty).await?;
    Ok(stream)
}

/// A stream to `host:port` whose certificate passed the pinning check: asked
/// in `tty` when there is one ([`verify_tofu_interactive`]), else reported as
/// [`ListError::UntrustedCert`] ([`verify_tofu_non_interactive`]).
pub async fn open_checked(
    service: &Service,
    gateway: Option<&crate::gateway::Gateway>,
    host: &str,
    port: u16,
    user: &str,
    tty: Option<&Tty>,
) -> std::result::Result<BoxStream, ListError> {
    let (stream, obs) = connect_unchecked(service, gateway, host, port, user, tty).await?;
    match tty {
        Some(t) => verify_tofu_interactive(service, gateway, host, port, &obs, t)
            .await
            .map_err(|e| match e.downcast::<Refused>() {
                Ok(Refused(why)) => ListError::Rejected(why),
                Err(e) => e.into(),
            })?,
        None => verify_tofu_non_interactive(service, gateway, host, port, &obs)?,
    }
    Ok(stream)
}

/// Local fake servers for tests: `host:port` registered here is dialed in
/// the clear on 127.0.0.1, with no certificate and no `known_hosts` file.
#[cfg(test)]
pub(crate) mod fake {
    use super::BoxStream;
    use std::collections::HashSet;
    use std::sync::Mutex;
    use std::time::Duration;

    static PLAIN: Mutex<Option<HashSet<(String, u16)>>> = Mutex::new(None);

    /// Dial `host:port` in the clear from now on (the server listens on 127.0.0.1:`port`).
    pub fn register(host: &str, port: u16) {
        PLAIN
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get_or_insert_with(HashSet::new)
            .insert((host.to_string(), port));
    }

    /// `None` for an unregistered server. A registered one that is down is an
    /// error: a test never goes on to dial the real name.
    pub(super) async fn dial(host: &str, port: u16) -> Option<std::io::Result<BoxStream>> {
        let known = PLAIN
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
            .is_some_and(|s| s.contains(&(host.to_string(), port)));
        if !known {
            return None;
        }
        Some(tokio::net::TcpStream::connect(("127.0.0.1", port)).await.map(|tcp| {
            let _ = tcp.set_nodelay(true);
            Box::new(tcp) as BoxStream
        }))
    }

    /// A measurement: requests, connections, time to the first usable
    /// result and to the complete one.
    pub type Measured = (usize, usize, Duration, Duration);

    /// The cases a measurement runs, `(items, delay in ms, repetitions)`;
    /// `CEFIRO_TERMINAL_CASE=items,delay` keeps only one, to run them at the same time.
    pub fn cases(all: &[(usize, u64, usize)]) -> Vec<(usize, u64, usize)> {
        let only = std::env::var("CEFIRO_TERMINAL_CASE").ok();
        all.iter()
            .copied()
            .filter(|(n, d, _)| only.as_ref().is_none_or(|c| *c == format!("{n},{d}")))
            .collect()
    }

    /// Print a table row: median (fastest–slowest) of the repetitions.
    pub fn report(product: &str, items: usize, delay: u64, scenario: &str, rows: &[Measured]) {
        let ms = |of: fn(&Measured) -> Duration| {
            let mut v: Vec<f64> = rows.iter().map(|r| of(r).as_secs_f64() * 1000.).collect();
            v.sort_by(f64::total_cmp);
            format!("{:.0} ({:.0}–{:.0})", v[v.len() / 2], v[0], v[v.len() - 1])
        };
        let (requests, connections, ..) = rows[rows.len() - 1];
        println!(
            "| {product} | {items} | {delay} ms | {scenario} | {requests} | {connections} | {} | {} |",
            ms(|r| r.2),
            ms(|r| r.3)
        );
    }
}

// ---- Display tunnels ----------------------------------------------------------

/// A listener on the Mac's loopback that relays every connection to
/// `host:port` through the route (a gateway, or directly), so a browser or a
/// SPICE viewer on the Mac reaches what only that route reaches. It stops
/// when dropped, on [`Tunnel::close`], or after `idle` without connections,
/// and stopping cuts the connections it relays.
pub struct Tunnel {
    pub local_port: u16,
    stop: tokio::sync::watch::Sender<bool>,
    state: Arc<TunnelState>,
}

struct TunnelActivity {
    active: usize,
    /// When the last connection ended (or the tunnel opened); `None` while any
    /// connection is active.
    quiet_since: Option<std::time::Instant>,
}

struct TunnelState {
    activity: Mutex<TunnelActivity>,
    served: std::sync::atomic::AtomicUsize,
    closed: std::sync::atomic::AtomicBool,
}

impl TunnelState {
    fn new() -> Self {
        Self {
            activity: Mutex::new(TunnelActivity {
                active: 0,
                quiet_since: Some(std::time::Instant::now()),
            }),
            served: std::sync::atomic::AtomicUsize::new(0),
            closed: std::sync::atomic::AtomicBool::new(false),
        }
    }
}

impl Tunnel {
    /// Listen on 127.0.0.1 (a free port) and relay to `host:port`.
    pub async fn open(
        gateway: Option<crate::gateway::Gateway>,
        host: String,
        port: u16,
        user: String,
        idle: Duration,
    ) -> Result<Tunnel> {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0)).await?;
        let local_port = listener.local_addr()?.port();
        let (stop, mut stopped) = tokio::sync::watch::channel(false);
        let state = Arc::new(TunnelState::new());
        let st = state.clone();
        runtime().spawn(async move {
            use std::sync::atomic::Ordering::SeqCst;
            let mut tick = tokio::time::interval(Duration::from_millis(250).min(idle).max(Duration::from_millis(10)));
            loop {
                tokio::select! {
                    _ = stopped.changed() => break,
                    _ = tick.tick() => {
                        let act = st.activity.lock().unwrap_or_else(|e| e.into_inner());
                        if act.active == 0 && act.quiet_since.is_some_and(|q| q.elapsed() >= idle) {
                            break;
                        }
                    }
                    conn = listener.accept() => {
                        let Ok((mut local, _)) = conn else {
                            tokio::select! {
                                _ = stopped.changed() => break,
                                _ = tokio::time::sleep(Duration::from_millis(50)) => continue,
                            }
                        };
                        let _ = local.set_nodelay(true);
                        {
                            let mut act = st.activity.lock().unwrap_or_else(|e| e.into_inner());
                            act.active += 1;
                            act.quiet_since = None;
                        }
                        st.served.fetch_add(1, SeqCst);
                        let (gw, host, user, st2, mut stop2) =
                            (gateway.clone(), host.clone(), user.clone(), st.clone(), stopped.clone());
                        runtime().spawn(async move {
                            let relay = async {
                                if let Ok(mut remote) = connect_tcp(gw.as_ref(), &host, port, &user, None).await {
                                    let _ = tokio::io::copy_bidirectional(&mut local, &mut remote).await;
                                }
                            };
                            tokio::select! {
                                _ = relay => {}
                                _ = stop2.changed() => {}
                            }
                            let mut act = st2.activity.lock().unwrap_or_else(|e| e.into_inner());
                            act.active -= 1;
                            if act.active == 0 {
                                act.quiet_since = Some(std::time::Instant::now());
                            }
                        });
                    }
                }
            }
            st.closed.store(true, SeqCst);
            // Cut whatever is still relayed.
            drop(stopped);
        });
        Ok(Tunnel {
            local_port,
            stop,
            state,
        })
    }

    /// Still listening.
    pub fn is_open(&self) -> bool {
        !self.state.closed.load(std::sync::atomic::Ordering::SeqCst) && !*self.stop.borrow()
    }

    /// Connections relayed so far.
    #[cfg(test)]
    pub fn served(&self) -> usize {
        self.state.served.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Stop listening and cut every relayed connection.
    pub fn close(&self) {
        let _ = self.stop.send(true);
    }
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.close();
    }
}

// ---- Minimal HTTP/1.1 & RFC 6455 WebSocket ----------------------------------

const WS_GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const MAX_HTTP_BODY: usize = 8 * 1024 * 1024;
const MAX_WS_FRAME: usize = 16 * 1024 * 1024;

pub(crate) fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}

fn fill_random(buf: &mut [u8]) {
    #[cfg(target_os = "macos")]
    unsafe {
        libc::arc4random_buf(buf.as_mut_ptr().cast(), buf.len());
    }
    #[cfg(not(target_os = "macos"))]
    {
        use std::io::Read;
        if let Ok(mut f) = std::fs::File::open("/dev/urandom") {
            let _ = f.read_exact(buf);
        }
    }
}

/// The `Host:` header for `host:port` (IPv6 in brackets).
pub fn host_header(host: &str, port: u16) -> String {
    let clean = host.trim().trim_start_matches('[').trim_end_matches(']');
    if clean.contains(':') {
        format!("[{clean}]:{port}")
    } else {
        format!("{clean}:{port}")
    }
}

/// Longest text of a server shown in an error.
const MAX_ERROR_TEXT: usize = 300;

/// `text` of a server as an error shows it: one line, without control
/// characters (it may end up in a terminal), and not too long.
pub fn short_text(text: &str) -> String {
    let mut out = String::new();
    for word in text.split(|c: char| c.is_whitespace() || c.is_control()) {
        if word.is_empty() {
            continue;
        }
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(word);
        if let Some((end, _)) = out.char_indices().nth(MAX_ERROR_TEXT) {
            out.truncate(end);
            out.push('…');
            break;
        }
    }
    out
}

/// What the body of an HTTP error says, in short: the messages of a JSON one,
/// the title of a page (a proxy's), else its first line.
pub fn error_body(body: &[u8]) -> String {
    if let Ok(serde_json::Value::Object(o)) = serde_json::from_slice(body) {
        let text = |v: &serde_json::Value| v.as_str().map(str::trim).unwrap_or_default().to_string();
        let mut said = vec![o.get("message").map(text).unwrap_or_default()];
        for (field, why) in o.get("errors").and_then(|e| e.as_object()).into_iter().flatten() {
            said.push(format!("{field}: {}", text(why)));
        }
        said.retain(|s| !s.is_empty());
        return short_text(&said.join("; "));
    }
    let head = String::from_utf8_lossy(&body[..body.len().min(16 * 1024)]);
    let head = head.trim_start();
    if head.starts_with('<') {
        // Only ASCII changes, so the positions are those of `head`.
        let lower = head.to_ascii_lowercase();
        let title = lower.find("<title").and_then(|at| {
            let from = at + lower[at..].find('>')? + 1;
            Some(&head[from..from + lower[from..].find("</title")?])
        });
        return short_text(title.unwrap_or_default());
    }
    short_text(head.lines().next().unwrap_or_default())
}

pub struct HttpResponse {
    pub status: u16,
    pub reason: String,
    pub body: Vec<u8>,
    pub keep_alive: bool,
}

async fn read_http_head_buf<S: AsyncRead + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
) -> Result<(u16, String, HashMap<String, String>, bool)> {
    let mut chunk = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            bail!("HTTP response headers too large");
        }
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!("connection closed while reading HTTP response");
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    buf.drain(..head_end + 4);
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| anyhow!("empty HTTP response"))?;
    let mut parts = status_line.splitn(3, ' ');
    let persistent_by_default = parts.next() == Some("HTTP/1.1");
    let status: u16 = parts
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| anyhow!("invalid HTTP status line: {}", short_text(status_line)))?;
    let reason = short_text(parts.next().unwrap_or(""));
    let mut headers = HashMap::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim();
            if key == "connection" {
                headers
                    .entry(key)
                    .and_modify(|prev: &mut String| {
                        prev.push_str(", ");
                        prev.push_str(val);
                    })
                    .or_insert_with(|| val.to_string());
            } else {
                headers.insert(key, val.to_string());
            }
        }
    }
    Ok((status, reason, headers, persistent_by_default))
}

async fn read_http_head<S: AsyncRead + Unpin>(
    stream: &mut S,
) -> Result<(u16, String, HashMap<String, String>, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let (status, reason, headers, _) = read_http_head_buf(stream, &mut buf).await?;
    Ok((status, reason, headers, buf))
}

fn validate_http_token(what: &str, value: &str) -> Result<()> {
    if value.is_empty() || value.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        bail!("invalid HTTP {what}");
    }
    Ok(())
}

fn validate_http_header_value(what: &str, value: &str) -> Result<()> {
    if value.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        bail!("invalid HTTP {what}");
    }
    Ok(())
}

async fn read_chunked_buf<S: AsyncRead + Unpin>(stream: &mut S, buf: &mut Vec<u8>) -> Result<Vec<u8>> {
    const MAX_CHUNK_LINE: usize = 4 * 1024;
    const MAX_TRAILERS: usize = 16 * 1024;
    let mut out = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        let mut scan_from = 0usize;
        let line_end = loop {
            if let Some(rel) = buf[scan_from..].windows(2).position(|w| w == b"\r\n") {
                break scan_from + rel;
            }
            if buf.len() > MAX_CHUNK_LINE {
                bail!("HTTP chunk size line too large");
            }
            scan_from = buf.len().saturating_sub(1);
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("unexpected EOF in chunked HTTP response");
            }
            buf.extend_from_slice(&tmp[..n]);
        };
        let size_str = std::str::from_utf8(&buf[..line_end])
            .context("invalid HTTP chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim_matches(|c| c == ' ' || c == '\t')
            .to_string();
        if size_str.is_empty() || !size_str.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("invalid HTTP chunk size");
        }
        buf.drain(..line_end + 2);
        let size = usize::from_str_radix(&size_str, 16).context("invalid HTTP chunk size")?;
        if size == 0 {
            // Consume optional trailer headers up to the terminating CRLF.
            let mut tr_scan = 0usize;
            loop {
                if buf.starts_with(b"\r\n") {
                    buf.drain(..2);
                    break;
                }
                if let Some(rel) = buf[tr_scan..].windows(4).position(|w| w == b"\r\n\r\n") {
                    buf.drain(..tr_scan + rel + 4);
                    break;
                }
                if buf.len() > MAX_TRAILERS {
                    bail!("HTTP trailers too large");
                }
                tr_scan = buf.len().saturating_sub(3);
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    bail!("unexpected EOF in HTTP chunked trailers");
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            break;
        }
        if out.len().saturating_add(size) > MAX_HTTP_BODY {
            bail!("HTTP response too large");
        }
        while buf.len() < size + 2 {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                bail!("unexpected EOF in chunked HTTP response");
            }
            buf.extend_from_slice(&tmp[..n]);
        }
        if &buf[size..size + 2] != b"\r\n" {
            bail!("missing CRLF after HTTP chunk");
        }
        out.extend_from_slice(&buf[..size]);
        buf.drain(..size + 2);
    }
    Ok(out)
}

/// One HTTP/1.1 request on `stream`, reading the whole response (`buf` keeps
/// bytes read past it for the next request on the same connection).
#[allow(clippy::too_many_arguments)]
pub async fn http_request_keepalive<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    buf: &mut Vec<u8>,
    method: &str,
    path: &str,
    host: &str,
    headers: &[(&str, &str)],
    body: &str,
    want_keep_alive: bool,
) -> Result<HttpResponse> {
    validate_http_token("method", method)?;
    validate_http_token("path", path)?;
    validate_http_header_value("Host header", host)?;
    for (k, v) in headers {
        validate_http_token("header name", k)?;
        validate_http_header_value("header value", v)?;
    }
    tokio::time::timeout(Duration::from_secs(60), async {
        let conn_hdr = if want_keep_alive { "keep-alive" } else { "close" };
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: {conn_hdr}\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() || method == "POST" {
            if !headers.iter().any(|(key, _)| key.eq_ignore_ascii_case("content-type")) {
                req.push_str("Content-Type: application/x-www-form-urlencoded\r\n");
            }
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(body);
        stream.write_all(req.as_bytes()).await?;
        stream.flush().await?;

        let (status, reason, resp_headers, persistent_by_default) = loop {
            let head = read_http_head_buf(stream, buf).await?;
            if head.0 == 101 || !(100..200).contains(&head.0) {
                break head;
            }
        };
        // An HTTP/1.0 response can have a length and still close the
        // connection. Only reuse it if the server agreed to keep it open.
        let has_option = |option: &str| {
            resp_headers
                .get("connection")
                .is_some_and(|v| v.split(',').any(|token| token.trim().eq_ignore_ascii_case(option)))
        };
        let server_close = has_option("close") || (!persistent_by_default && !has_option("keep-alive"));
        let is_chunked = resp_headers
            .get("transfer-encoding")
            .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
        let (body, can_reuse) = if method == "HEAD" || matches!(status, 101 | 204 | 304) {
            (Vec::new(), !server_close && status != 101)
        } else if is_chunked {
            (read_chunked_buf(stream, buf).await?, !server_close)
        } else if let Some(len) = resp_headers.get("content-length").and_then(|v| v.parse::<usize>().ok()) {
            if len > MAX_HTTP_BODY {
                bail!("HTTP response too large");
            }
            if buf.len() < len {
                let need = len - buf.len();
                let old = buf.len();
                buf.resize(old + need, 0);
                stream.read_exact(&mut buf[old..]).await?;
            }
            let body: Vec<u8> = buf.drain(..len).collect();
            (body, !server_close)
        } else {
            let mut body = std::mem::take(buf);
            let mut tmp = [0u8; 4096];
            loop {
                let n = stream.read(&mut tmp).await?;
                if n == 0 {
                    break;
                }
                if body.len().saturating_add(n) > MAX_HTTP_BODY {
                    bail!("HTTP response too large");
                }
                body.extend_from_slice(&tmp[..n]);
            }
            (body, false)
        };
        Ok(HttpResponse {
            status,
            reason,
            body,
            keep_alive: want_keep_alive && can_reuse,
        })
    })
    .await?
}

pub(crate) fn ws_accept_value(key: &str) -> String {
    let mut h = sha1::Sha1::new();
    h.update(key.as_bytes());
    h.update(WS_GUID.as_bytes());
    base64::engine::general_purpose::STANDARD.encode(h.finalize())
}

/// The server answered a WebSocket upgrade with something other than `101`
/// (e.g. `404` when an API endpoint does not exist in that version).
#[derive(Debug)]
pub struct UpgradeRefused {
    pub status: u16,
    pub reason: String,
}

impl std::fmt::Display for UpgradeRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "WebSocket upgrade failed: HTTP {} {}", self.status, self.reason)
    }
}

impl std::error::Error for UpgradeRefused {}

/// The server ended the stream between messages, without a close frame. Over
/// TLS it did say goodbye (a cut connection is an I/O error). pveproxy always
/// ends its consoles like this; whoever reads decides what it means.
#[derive(Debug)]
pub struct ClosedWithoutFrame;

impl std::fmt::Display for ClosedWithoutFrame {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("WebSocket closed unexpectedly without a close frame")
    }
}

impl std::error::Error for ClosedWithoutFrame {}

/// A client WebSocket over `stream`.
pub struct WsConn<S> {
    pub(crate) stream: S,
    pub(crate) buf: Vec<u8>,
    /// Opcode and data of a fragmented message still arriving.
    frag: Option<(u8, Vec<u8>)>,
    /// Encoded frames not yet (completely) written: bytes leave it only once
    /// written, so a cancelled read or write never leaves half a frame on
    /// the stream.
    out: Vec<u8>,
    /// Outcome of a received Close frame, kept until `out` finishes flushing.
    pending_close: Option<std::result::Result<(), String>>,
    /// Pings and what came back.
    pub silence: Silence,
}

pub enum WsMsg {
    Binary(Vec<u8>),
    Text(Vec<u8>),
}

/// What [`WsConn::next`] waited for.
pub enum WsNext {
    Msg(WsMsg),
    /// The server closed.
    Closed,
    /// All that was queued has been written.
    Written,
}

/// How a console's link is found dead when the network goes without a word:
/// each keepalive also sends a ping, and any traffic is an answer. Only a
/// server that has answered a ping counts as silent, so one that doesn't
/// know them never loses a healthy idle console.
pub struct Silence {
    /// How often to ping.
    pub every: Duration,
    /// Off for a server that can't take pings.
    pub pings: bool,
    answers: bool,
    unanswered: u32,
}

/// Pings without any answer before the link counts as down.
const MAX_UNANSWERED: u32 = 3;

impl Default for Silence {
    fn default() -> Self {
        Silence {
            every: Duration::from_secs(30),
            pings: true,
            answers: false,
            unanswered: 0,
        }
    }
}

impl Silence {
    /// Something arrived.
    pub fn heard(&mut self) {
        self.unanswered = 0;
    }

    /// An answer to a ping arrived.
    pub fn answered(&mut self) {
        self.answers = true;
        self.heard();
    }

    /// Nothing arrived since the last few pings, answered before or not.
    pub fn quiet(&self) -> bool {
        self.unanswered >= MAX_UNANSWERED
    }

    /// A ping is due: `true` if the previous ones say the link is down.
    pub fn ping(&mut self) -> bool {
        if self.answers && self.quiet() {
            return true;
        }
        self.unanswered = self.unanswered.saturating_add(1);
        false
    }
}

/// Most of a paste sent in one message (pveproxy drops a console that gets
/// one over 128 KiB).
pub const MAX_TYPED: usize = 32 * 1024;

/// Take the next piece of `typed` to send: at most [`MAX_TYPED`] bytes, never
/// cutting a UTF-8 character.
pub fn next_typed(typed: &mut Vec<u8>) -> Vec<u8> {
    if typed.len() <= MAX_TYPED {
        return std::mem::take(typed);
    }
    let cut = (MAX_TYPED - 3..=MAX_TYPED)
        .rev()
        .find(|i| typed[*i] & 0xc0 != 0x80)
        .unwrap_or(MAX_TYPED);
    let rest = typed.split_off(cut);
    std::mem::replace(typed, rest)
}

impl<S: AsyncRead + AsyncWrite + Unpin> WsConn<S> {
    pub async fn connect(
        mut stream: S,
        path: &str,
        host: &str,
        headers: &[(&str, &str)],
        subprotocol: Option<&str>,
    ) -> Result<Self> {
        validate_http_token("path", path)?;
        validate_http_header_value("Host header", host)?;
        if let Some(proto) = subprotocol {
            validate_http_header_value("Sec-WebSocket-Protocol", proto)?;
        }
        for (k, v) in headers {
            validate_http_token("header name", k)?;
            validate_http_header_value("header value", v)?;
        }
        let mut key_bytes = [0u8; 16];
        fill_random(&mut key_bytes);
        let key = base64::engine::general_purpose::STANDARD.encode(key_bytes);

        let mut req = format!(
            "GET {path} HTTP/1.1\r\n\
             Host: {host}\r\n\
             Upgrade: websocket\r\n\
             Connection: Upgrade\r\n\
             Sec-WebSocket-Key: {key}\r\n\
             Sec-WebSocket-Version: 13\r\n"
        );
        if let Some(proto) = subprotocol {
            req.push_str(&format!("Sec-WebSocket-Protocol: {proto}\r\n"));
        }
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str("\r\n");
        let (status, reason, resp_headers, leftover) = tokio::time::timeout(Duration::from_secs(20), async {
            stream.write_all(req.as_bytes()).await?;
            stream.flush().await?;
            read_http_head(&mut stream).await
        })
        .await
        .map_err(|_| anyhow!("{}", tr!("timed out")))??;
        if status != 101 {
            return Err(UpgradeRefused { status, reason }.into());
        }
        let expected = ws_accept_value(&key);
        let got = resp_headers
            .get("sec-websocket-accept")
            .map(String::as_str)
            .unwrap_or("");
        if got != expected {
            bail!("WebSocket handshake rejected (invalid Sec-WebSocket-Accept)");
        }
        Ok(Self {
            stream,
            buf: leftover,
            frag: None,
            out: Vec::new(),
            pending_close: None,
            silence: Silence::default(),
        })
    }

    /// Queue a (masked, client) frame behind those still waiting.
    fn queue_frame(&mut self, opcode: u8, payload: &[u8]) {
        let frame = &mut self.out;
        frame.reserve(payload.len() + 14);
        frame.push(0x80 | (opcode & 0x0f));
        let len = payload.len();
        if len < 126 {
            frame.push(0x80 | (len as u8));
        } else if len <= 0xffff {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&(len as u16).to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(len as u64).to_be_bytes());
        }
        let mut mask = [0u8; 4];
        fill_random(&mut mask);
        frame.extend_from_slice(&mask);
        frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i & 3]));
    }

    /// Write the queued frames. Cancel-safe: what was written has left the
    /// queue, and the rest goes out first next time.
    async fn flush_out(&mut self) -> Result<()> {
        while !self.out.is_empty() {
            let n = self.stream.write(&self.out).await?;
            if n == 0 {
                bail!("WebSocket connection closed while writing");
            }
            self.out.drain(..n);
        }
        self.stream.flush().await?;
        Ok(())
    }

    async fn write_frame(&mut self, opcode: u8, payload: &[u8]) -> Result<()> {
        self.queue_frame(opcode, payload);
        self.flush_out().await
    }

    pub async fn write_binary(&mut self, payload: &[u8]) -> Result<()> {
        self.write_frame(0x02, payload).await
    }

    pub async fn write_text(&mut self, payload: &str) -> Result<()> {
        self.write_frame(0x01, payload.as_bytes()).await
    }

    /// Queue a message: [`WsConn::next`] writes it while it reads.
    pub fn queue_binary(&mut self, payload: &[u8]) {
        self.queue_frame(0x02, payload);
    }

    pub fn queue_text(&mut self, payload: &str) {
        self.queue_frame(0x01, payload.as_bytes());
    }

    /// Queue a ping. `false`: the earlier ones say the link is down.
    pub fn queue_ping(&mut self) -> bool {
        if !self.silence.pings {
            return true;
        }
        if self.silence.ping() {
            return false;
        }
        self.queue_frame(0x09, b"cefiro");
        true
    }

    /// All that was queued has been written.
    pub fn idle(&self) -> bool {
        self.out.is_empty()
    }

    /// Say goodbye, without waiting long for a server that no longer reads.
    pub async fn write_close(&mut self) {
        self.queue_frame(0x08, &[]);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.flush_out()).await;
    }

    /// The next data message (`None` once the server closes); pings are
    /// answered on the way.
    ///
    /// Cancel-safe (for `tokio::select!`): a frame leaves the buffer only once
    /// it is complete, a fragmented message is kept in the connection, and
    /// replies (pong, close) are queued and written as they can be.
    pub async fn read_msg(&mut self) -> Result<Option<WsMsg>> {
        loop {
            match self.next().await? {
                WsNext::Msg(m) => return Ok(Some(m)),
                WsNext::Closed => return Ok(None),
                WsNext::Written => {}
            }
        }
    }

    /// Write what is queued and wait for more bytes at the same time: a server
    /// that reads nothing until its output is taken can't block both ends.
    /// `None` once everything queued has been written. Cancel-safe.
    async fn exchange(&mut self, into: &mut [u8]) -> Result<Option<usize>> {
        use std::pin::Pin;
        use std::task::Poll;
        let (stream, out) = (&mut self.stream, &mut self.out);
        let had = !out.is_empty();
        std::future::poll_fn(|cx| {
            while !out.is_empty() {
                match Pin::new(&mut *stream).poll_write(cx, out) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(anyhow!("WebSocket connection closed while writing")));
                    }
                    Poll::Ready(Ok(n)) => drop(out.drain(..n)),
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Pending => break,
                }
            }
            if out.is_empty() {
                match Pin::new(&mut *stream).poll_flush(cx) {
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                    Poll::Ready(Ok(())) if had => return Poll::Ready(Ok(None)),
                    _ => {}
                }
            }
            let mut read = tokio::io::ReadBuf::new(into);
            match Pin::new(&mut *stream).poll_read(cx, &mut read) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(Some(read.filled().len()))),
                Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    }

    /// Like [`WsConn::read_msg`], also returning once what was queued has been
    /// written, so more can be queued without piling it up.
    pub async fn next(&mut self) -> Result<WsNext> {
        if let Some(outcome) = self.pending_close.clone() {
            let _ = self.flush_out().await;
            self.pending_close = None;
            return outcome.map(|()| WsNext::Closed).map_err(|e| anyhow!("{e}"));
        }
        loop {
            while let Some((fin, opcode, payload, used)) = parse_frame(&self.buf)? {
                self.buf.drain(..used);
                match opcode {
                    // Control frames (may be interleaved in fragmented messages).
                    0x08 => {
                        let outcome = match payload.len() {
                            0 => Ok(()),
                            1 => Err("invalid WebSocket close frame".into()),
                            _ => {
                                let code = u16::from_be_bytes([payload[0], payload[1]]);
                                if code == 1000 {
                                    Ok(())
                                } else {
                                    Err(format!("WebSocket closed abnormally (code {code})"))
                                }
                            }
                        };
                        self.pending_close = Some(outcome.clone());
                        self.write_close().await;
                        self.pending_close = None;
                        return outcome.map(|()| WsNext::Closed).map_err(|e| anyhow!("{e}"));
                    }
                    0x09 => {
                        // Ping -> Pong with identical payload, sent before
                        // waiting for more.
                        self.queue_frame(0x0a, &payload);
                    }
                    0x0a => self.silence.answered(),
                    0x01 | 0x02 => {
                        if self.frag.is_some() {
                            bail!("unexpected WebSocket data frame inside fragmented message");
                        }
                        if fin {
                            return Ok(WsNext::Msg(if opcode == 0x01 {
                                WsMsg::Text(payload)
                            } else {
                                WsMsg::Binary(payload)
                            }));
                        }
                        self.frag = Some((opcode, payload));
                    }
                    0x00 => {
                        let Some((op, mut assembled)) = self.frag.take() else {
                            bail!("unexpected WebSocket continuation frame");
                        };
                        if assembled.len().saturating_add(payload.len()) > MAX_WS_FRAME {
                            bail!("fragmented WebSocket message too large");
                        }
                        assembled.extend_from_slice(&payload);
                        if fin {
                            return Ok(WsNext::Msg(if op == 0x01 {
                                WsMsg::Text(assembled)
                            } else {
                                WsMsg::Binary(assembled)
                            }));
                        }
                        self.frag = Some((op, assembled));
                    }
                    _ => bail!("unsupported WebSocket opcode {opcode}"),
                }
            }
            let mut tmp = [0u8; 8192];
            let Some(r) = self.exchange(&mut tmp).await? else {
                return Ok(WsNext::Written);
            };
            if r == 0 {
                if self.buf.is_empty() && self.frag.is_none() {
                    return Err(ClosedWithoutFrame.into());
                }
                bail!("WebSocket closed in the middle of a message");
            }
            self.silence.heard();
            self.buf.extend_from_slice(&tmp[..r]);
        }
    }
}

/// `(fin, opcode, unmasked payload, bytes used)` of a WebSocket frame.
type Frame = (bool, u8, Vec<u8>, usize);

/// One complete frame at the start of `buf`, or `None` while it hasn't all
/// arrived.
fn parse_frame(buf: &[u8]) -> Result<Option<Frame>> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let fin = (buf[0] & 0x80) != 0;
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    let mut len = (buf[1] & 0x7f) as u64;
    let mut pos = 2;
    if len == 126 {
        if buf.len() < 4 {
            return Ok(None);
        }
        len = u16::from_be_bytes([buf[2], buf[3]]) as u64;
        pos = 4;
    } else if len == 127 {
        if buf.len() < 10 {
            return Ok(None);
        }
        len = u64::from_be_bytes(buf[2..10].try_into().unwrap());
        pos = 10;
    }
    if (opcode & 0x08) != 0 {
        if !fin {
            bail!("fragmented WebSocket control frame");
        }
        if len > 125 {
            bail!("WebSocket control frame too large ({len} bytes)");
        }
    }
    if len > MAX_WS_FRAME as u64 {
        bail!("WebSocket frame too large ({len} bytes)");
    }
    let len = len as usize;
    let mask = if masked {
        if buf.len() < pos + 4 {
            return Ok(None);
        }
        let m = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        pos += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < pos + len {
        return Ok(None);
    }
    let mut payload = buf[pos..pos + len].to_vec();
    if let Some(m) = mask {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= m[i & 3];
        }
    }
    Ok(Some((fin, opcode, payload, pos + len)))
}

/// Adapt a binary WebSocket into an `AsyncRead + AsyncWrite` byte stream for a
/// display (VNC or SPICE).
/// Splits `pump_end` and drains large server frames incrementally so frames over
/// 128 KiB cannot deadlock full-duplex writes from `vnc-rs`.
/// What the display's client writes is queued and goes out while the server's
/// bytes are taken ([`WsConn::next`]), one piece at a time, so a server that
/// reads nothing until its output is taken can't block both ends.
/// Pings go with it (see [`Silence`]): the proxy in front of a display may
/// close a connection that says nothing for a minute, as a still screen does.
pub fn ws_into_byte_stream<S>(mut ws: WsConn<S>) -> WsBytes
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (client_end, pump_end) = tokio::io::duplex(128 * 1024);
    let (mut pump_r, mut pump_w) = tokio::io::split(pump_end);
    let broke = Arc::new(std::sync::OnceLock::new());
    let bytes = WsBytes {
        stream: client_end,
        broke: broke.clone(),
    };
    runtime().spawn(async move {
        let mut out_buf = [0u8; 32 * 1024];
        let mut to_client: Vec<u8> = Vec::new();
        let mut sent = 0usize;
        let mut keepalive = tokio::time::interval(ws.silence.every);
        keepalive.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        keepalive.tick().await;
        loop {
            // With a message still to hand over, no other is taken: only
            // what is queued goes out.
            let (taking, writing) = (to_client.is_empty(), !ws.idle());
            tokio::select! {
                _ = keepalive.tick() => {
                    if !ws.queue_ping() {
                        let _ = broke.set(tr!("The connection stopped answering.").to_string());
                        break;
                    }
                }
                io = async {
                    if taking {
                        ws.next().await
                    } else {
                        ws.flush_out().await.map(|()| WsNext::Written)
                    }
                }, if taking || writing => {
                    match io {
                        Ok(WsNext::Msg(WsMsg::Binary(data) | WsMsg::Text(data))) => {
                            if !data.is_empty() {
                                to_client = data;
                                sent = 0;
                            }
                        }
                        Ok(WsNext::Written) => {}
                        Ok(WsNext::Closed) => break,
                        Err(e) => {
                            let _ = broke.set(format!("{e:#}"));
                            break;
                        }
                    }
                }
                res = pump_w.write(&to_client[sent..]), if !taking => {
                    match res {
                        Ok(0) | Err(_) => break,
                        Ok(n) => {
                            sent += n;
                            if sent >= to_client.len() {
                                to_client.clear();
                                sent = 0;
                            }
                        }
                    }
                }
                // The next piece, once the one before has left.
                n = pump_r.read(&mut out_buf), if !writing => {
                    match n {
                        Ok(0) | Err(_) => {
                            ws.write_close().await;
                            break;
                        }
                        Ok(n) => ws.queue_binary(&out_buf[..n]),
                    }
                }
            }
        }
    });
    bytes
}

/// What [`ws_into_byte_stream`] gives. It ends where the server closed the
/// WebSocket; one that broke is an error to who reads it, not an end.
pub struct WsBytes {
    stream: tokio::io::DuplexStream,
    /// Why it broke: set before the stream ends.
    broke: Arc<std::sync::OnceLock<String>>,
}

impl AsyncRead for WsBytes {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let before = buf.filled().len();
        std::task::ready!(std::pin::Pin::new(&mut self.stream).poll_read(cx, buf))?;
        if buf.filled().len() == before
            && buf.remaining() > 0
            && let Some(why) = self.broke.get()
        {
            let e = std::io::Error::new(std::io::ErrorKind::ConnectionAborted, why.clone());
            return std::task::Poll::Ready(Err(e));
        }
        std::task::Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for WsBytes {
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

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn concurrent_dials_share_only_native_trust_roots() {
        runtime().block_on(async {
            let (a, b) = tokio::join!(native_verifier(), native_verifier());
            if let Some(a) = a {
                assert!(Arc::ptr_eq(&a, &b.unwrap()));
            }
            let ((_, left), (_, right)) = tokio::join!(build_tls_connector(), build_tls_connector());
            assert!(!Arc::ptr_eq(&left, &right));
        });
    }

    const TEST: Service = Service {
        name: "Test",
        known_hosts: "test_known_hosts",
        fallback_sni: "test.local",
    };

    #[test]
    fn ws_read_survives_cancellation_mid_frame() {
        runtime().block_on(async {
            let (client, mut server) = tokio::io::duplex(1024);
            let mut ws = WsConn {
                stream: client,
                buf: Vec::new(),
                frag: None,
                out: Vec::new(),
                pending_close: None,
                silence: Silence::default(),
            };
            let short = Duration::from_millis(20);
            // A text frame arriving in pieces, each read given up before it ends.
            let frame = [0x81u8, 5, b'h', b'e', b'l', b'l', b'o'];
            server.write_all(&frame[..1]).await.unwrap();
            assert!(tokio::time::timeout(short, ws.read_msg()).await.is_err());
            server.write_all(&frame[1..4]).await.unwrap();
            assert!(tokio::time::timeout(short, ws.read_msg()).await.is_err());
            server.write_all(&frame[4..]).await.unwrap();
            let Some(WsMsg::Text(t)) = ws.read_msg().await.unwrap() else {
                panic!("expected text");
            };
            assert_eq!(t, b"hello");
            // A fragmented message, given up between its fragments.
            server.write_all(&[0x02, 2, b'a', b'b']).await.unwrap();
            assert!(tokio::time::timeout(short, ws.read_msg()).await.is_err());
            server.write_all(&[0x80, 1, b'c']).await.unwrap();
            let Some(WsMsg::Binary(b)) = ws.read_msg().await.unwrap() else {
                panic!("expected binary");
            };
            assert_eq!(b, b"abc");
            // Clean close frame returns Ok(None).
            server.write_all(&[0x88, 0x00]).await.unwrap();
            assert!(ws.read_msg().await.unwrap().is_none());
            // Abnormal EOF without a close frame returns Err.
            let (client2, server2) = tokio::io::duplex(64);
            let mut ws2 = WsConn {
                stream: client2,
                buf: Vec::new(),
                frag: None,
                out: Vec::new(),
                pending_close: None,
                silence: Silence::default(),
            };
            drop(server2);
            assert!(ws2.read_msg().await.err().unwrap().is::<ClosedWithoutFrame>());
            // Halfway through a message it is a cut, not an end.
            let (client3, mut server3) = tokio::io::duplex(64);
            ws2.stream = client3;
            server3.write_all(&[0x02, 1, b'a']).await.unwrap();
            drop(server3);
            assert!(!ws2.read_msg().await.err().unwrap().is::<ClosedWithoutFrame>());
        });
    }

    #[test]
    fn ws_pong_survives_cancellation_mid_write() {
        runtime().block_on(async {
            // A tiny pipe: the pong can't all go out while nobody reads.
            let (client, mut server) = tokio::io::duplex(8);
            let mut ws = WsConn {
                stream: client,
                buf: Vec::new(),
                frag: None,
                out: Vec::new(),
                pending_close: None,
                silence: Silence::default(),
            };
            let ping: Vec<u8> = [0x89u8, 20].into_iter().chain(0..20u8).collect();
            let pinger = tokio::spawn(async move {
                server.write_all(&ping).await.unwrap();
                server
            });
            // The ping is read and its pong started, then the read is given up.
            assert!(
                tokio::time::timeout(Duration::from_millis(50), ws.read_msg())
                    .await
                    .is_err()
            );
            let mut server = pinger.await.unwrap();
            // What is written next follows the whole pong.
            let writer = tokio::spawn(async move {
                ws.write_text("hi").await.unwrap();
                ws
            });
            let pong_len = 2 + 4 + 20;
            let text_len = 2 + 4 + 2;
            let mut got = Vec::new();
            while got.len() < pong_len + text_len {
                let mut tmp = [0u8; 64];
                let n = server.read(&mut tmp).await.unwrap();
                assert!(n > 0, "closed after {} bytes", got.len());
                got.extend_from_slice(&tmp[..n]);
            }
            writer.await.unwrap();
            let (fin, op, payload, used) = parse_frame(&got).unwrap().unwrap();
            assert!(fin && op == 0x0a);
            assert_eq!(payload, (0..20u8).collect::<Vec<_>>());
            let (_, op, payload, rest) = parse_frame(&got[used..]).unwrap().unwrap();
            assert_eq!((op, payload.as_slice()), (0x01, &b"hi"[..]));
            assert_eq!(used + rest, got.len());
        });
    }

    #[test]
    fn url_encoding() {
        assert_eq!(url_encode("PVEVNC:a+b/c=d"), "PVEVNC%3Aa%2Bb%2Fc%3Dd");
        assert_eq!(host_header("fe80::1", 443), "[fe80::1]:443");
        assert_eq!(host_header("nas.lan", 443), "nas.lan:443");
    }

    #[test]
    fn http_keepalive_reuses_single_stream() {
        runtime().block_on(async {
            let (mut client, mut server) = tokio::io::duplex(8192);
            let srv = tokio::spawn(async move {
                let mut tmp = [0u8; 1024];
                let _ = server.read(&mut tmp).await.unwrap();
                let r1 = b"HTTP/1.1 200 OK\r\nContent-Length: 13\r\nConnection: keep-alive\r\n\r\n{\"data\":\"ok\"}";
                server.write_all(r1).await.unwrap();
                let _ = server.read(&mut tmp).await.unwrap();
                let r2 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\nE\r\n{\"data\":\"two\"}\r\n0\r\n\r\n";
                server.write_all(r2).await.unwrap();
            });
            let mut buf = Vec::new();
            let resp1 = http_request_keepalive(&mut client, &mut buf, "GET", "/1", "h:8006", &[], "", true)
                .await
                .unwrap();
            assert!(resp1.keep_alive);
            assert_eq!(resp1.body, b"{\"data\":\"ok\"}");

            let resp2 = http_request_keepalive(&mut client, &mut buf, "GET", "/2", "h:8006", &[], "", true)
                .await
                .unwrap();
            assert!(resp2.keep_alive);
            assert_eq!(resp2.body, b"{\"data\":\"two\"}");
            srv.await.unwrap();
        });
    }

    #[test]
    fn http_multiple_connection_headers_preserve_close() {
        runtime().block_on(async {
            let (mut client, mut server) = tokio::io::duplex(4096);
            let srv = tokio::spawn(async move {
                let mut tmp = [0u8; 1024];
                let _ = server.read(&mut tmp).await.unwrap();
                let r =
                    b"HTTP/1.1 200 OK\r\nConnection: close\r\nConnection: keep-alive\r\nContent-Length: 2\r\n\r\nok";
                server.write_all(r).await.unwrap();
            });
            let mut buf = Vec::new();
            let resp = http_request_keepalive(&mut client, &mut buf, "GET", "/", "h:443", &[], "", true)
                .await
                .unwrap();
            assert!(!resp.keep_alive);
            assert_eq!(resp.body, b"ok");
            srv.await.unwrap();
        });
    }

    #[test]
    fn tofu_known_hosts_pinning_and_mismatch() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-webkh-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("test_known_hosts");
        remember_key(&TEST, &path, "pve.local:8006", "aa:bb", false).unwrap();
        // Same key succeeds.
        remember_key(&TEST, &path, "pve.local:8006", "aa:bb", false).unwrap();
        // Different key fails without overwrite.
        assert!(remember_key(&TEST, &path, "pve.local:8006", "cc:dd", false).is_err());
        // Overwrite succeeds when user explicitly re-trusts.
        remember_key(&TEST, &path, "pve.local:8006", "cc:dd", true).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(lookup_known(&text, "pve.local:8006").as_deref(), Some("cc:dd"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_unreadable_pin_file_is_neither_trusted_nor_rewritten() {
        let dir = std::env::temp_dir().join(format!("cefiro-terminal-webpins-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // None yet: nothing is pinned.
        assert_eq!(pinned(&dir.join("missing"), "pve.local:8006").unwrap(), None);
        // Not text, so it can't be read whoever runs the test.
        let path = dir.join("test_known_hosts");
        let damaged = b"pve.local:8006 aa:bb\n\xff\xfe\n";
        std::fs::write(&path, damaged).unwrap();
        let e = pinned(&path, "pve.local:8006").unwrap_err();
        assert!(e.is::<Refused>() && e.to_string().contains("test_known_hosts"), "{e}");
        for overwrite in [false, true] {
            assert!(remember_key(&TEST, &path, "other:8006", "cc:dd", overwrite).is_err());
        }
        assert_eq!(std::fs::read(&path).unwrap(), damaged);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn error_bodies_are_told_in_a_short_line() {
        let json = br#"{"data":null,"message":"Parameter verification failed.\n","errors":{"vmid":"not\u001b[31m a\nnumber"}}"#;
        assert_eq!(
            error_body(json),
            "Parameter verification failed.; vmid: not [31m a number"
        );
        let page = b"<!DOCTYPE html>\n<html><head><TITLE>502 Bad\n Gateway</TITLE></head><body>lots</body></html>";
        assert_eq!(error_body(page), "502 Bad Gateway");
        assert_eq!(error_body(b"<html><body>no title</body></html>"), "");
        assert_eq!(error_body(b"no quorum\r\nat line 1\r\n"), "no quorum");
        let long = error_body("ñ ".repeat(5000).as_bytes());
        assert_eq!(long.chars().count(), MAX_ERROR_TEXT + 1);
        assert!(long.ends_with('…'));
    }

    #[test]
    fn pastes_are_cut_in_pieces_without_breaking_characters() {
        let text = "a€".repeat(20_000);
        let mut typed = text.clone().into_bytes();
        let mut pieces = Vec::new();
        while !typed.is_empty() {
            pieces.push(next_typed(&mut typed));
        }
        assert!(pieces.len() == 3 && pieces.iter().all(|p| p.len() <= MAX_TYPED));
        let back: Vec<String> = pieces.into_iter().map(|p| String::from_utf8(p).unwrap()).collect();
        assert_eq!(back.concat(), text);
        // Not text: cut all the same.
        let mut bytes = vec![0x80u8; MAX_TYPED + 1];
        assert_eq!(next_typed(&mut bytes).len(), MAX_TYPED);
        assert_eq!(bytes.len(), 1);
    }

    fn ws_over<S>(stream: S) -> WsConn<S> {
        WsConn {
            stream,
            buf: Vec::new(),
            frag: None,
            out: Vec::new(),
            pending_close: None,
            silence: Silence::default(),
        }
    }

    /// Both ends send more than the pipe holds, and the server reads nothing
    /// until its output is taken.
    #[test]
    fn ws_reads_while_it_writes() {
        runtime().block_on(async {
            let (client, mut server) = tokio::io::duplex(1024);
            let mut ws = ws_over(client);
            let big = vec![7u8; 60_000];
            ws.queue_binary(&big);
            let theirs = big.clone();
            let srv = tokio::spawn(async move {
                let mut frame = vec![0x82u8, 126];
                frame.extend_from_slice(&(theirs.len() as u16).to_be_bytes());
                frame.extend_from_slice(&theirs);
                server.write_all(&frame).await.unwrap();
                let mut got = ws_over(server);
                let Some(WsMsg::Binary(b)) = got.read_msg().await.unwrap() else {
                    panic!("expected the paste");
                };
                b
            });
            let both = async {
                let (mut read, mut written) = (None, false);
                while read.is_none() || !written {
                    match ws.next().await.unwrap() {
                        WsNext::Msg(WsMsg::Binary(b)) => read = Some(b),
                        WsNext::Written => written = true,
                        _ => panic!("unexpected"),
                    }
                }
                read.unwrap()
            };
            let read = tokio::time::timeout(Duration::from_secs(5), both)
                .await
                .expect("both ends waited for each other");
            assert!(read == big && ws.idle());
            assert_eq!(srv.await.unwrap(), big);
        });
    }

    #[test]
    fn silence_is_a_drop_only_for_a_server_that_answered_before() {
        let mut s = Silence::default();
        assert!((0..20).all(|_| !s.ping()) && s.quiet());
        s.answered();
        assert!((0..MAX_UNANSWERED).all(|_| !s.ping()));
        assert!(s.ping());
        // Any traffic is a sign of life.
        s.heard();
        assert!(!s.ping());
    }

    #[test]
    fn upgrade_refusal_is_typed() {
        runtime().block_on(async {
            let (client, mut server) = tokio::io::duplex(8192);
            let srv = tokio::spawn(async move {
                let mut tmp = [0u8; 1024];
                let _ = server.read(&mut tmp).await.unwrap();
                server
                    .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                    .await
                    .unwrap();
            });
            let Err(e) = WsConn::connect(client, "/api/current", "nas:443", &[], None).await else {
                panic!("expected a refusal");
            };
            assert_eq!(e.downcast_ref::<UpgradeRefused>().map(|r| r.status), Some(404));
            srv.await.unwrap();
        });
    }

    /// Minimal RFC 6455 test server helper (accepts one WebSocket client).
    pub(crate) async fn accept_ws(
        mut stream: tokio::net::TcpStream,
    ) -> (String, HashMap<String, String>, WsConn<tokio::net::TcpStream>) {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let head_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
            }
            let n = stream.read(&mut tmp).await.unwrap();
            assert!(n > 0);
            buf.extend_from_slice(&tmp[..n]);
        };
        let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
        let leftover = buf[head_end + 4..].to_vec();
        let mut lines = head.split("\r\n");
        let req_line = lines.next().unwrap().to_string();
        let mut headers = HashMap::new();
        for l in lines {
            if let Some((k, v)) = l.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }
        let key = headers.get("sec-websocket-key").unwrap();
        let accept = ws_accept_value(key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        (
            req_line,
            headers,
            WsConn {
                stream,
                buf: leftover,
                frag: None,
                out: Vec::new(),
                pending_close: None,
                silence: Silence::default(),
            },
        )
    }

    /// Like [`accept_ws`], only for a request to one of `paths` (without its
    /// query); any other is answered `404` and closed (`None`).
    pub(crate) async fn accept_ws_at(
        mut stream: tokio::net::TcpStream,
        paths: &[&str],
    ) -> Option<(String, HashMap<String, String>, WsConn<tokio::net::TcpStream>)> {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if stream.read(&mut byte).await.ok()? == 0 {
                return None;
            }
            head.push(byte[0]);
        }
        let text = String::from_utf8_lossy(&head).into_owned();
        let path = text
            .split(' ')
            .nth(1)
            .unwrap_or("")
            .split('?')
            .next()
            .unwrap_or("")
            .to_string();
        if !paths.contains(&path.as_str()) {
            let _ = stream
                .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            return None;
        }
        let mut lines = text.split("\r\n");
        let req_line = lines.next().unwrap_or("").to_string();
        let headers: HashMap<String, String> = lines
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        let accept = ws_accept_value(headers.get("sec-websocket-key")?);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: binary\r\n\r\n"
        );
        stream.write_all(resp.as_bytes()).await.ok()?;
        Some((
            req_line,
            headers,
            WsConn {
                stream,
                buf: Vec::new(),
                frag: None,
                out: Vec::new(),
                pending_close: None,
                silence: Silence::default(),
            },
        ))
    }

    /// Send an unmasked server WebSocket frame (RFC 6455) with `opcode`.
    pub(crate) async fn server_send_ws(stream: &mut tokio::net::TcpStream, opcode: u8, payload: &[u8]) {
        let mut frame = Vec::with_capacity(payload.len() + 10);
        frame.push(0x80 | opcode);
        if payload.len() < 126 {
            frame.push(payload.len() as u8);
        } else if payload.len() <= 0xffff {
            frame.push(126);
            frame.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        } else {
            frame.push(127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(payload);
        stream.write_all(&frame).await.unwrap();
        stream.flush().await.unwrap();
    }

    /// Send an unmasked server WebSocket binary frame (RFC 6455).
    pub(crate) async fn server_send_ws_bin(stream: &mut tokio::net::TcpStream, payload: &[u8]) {
        server_send_ws(stream, 0x02, payload).await
    }

    /// The server's end of a display's WebSocket, as the bytes it carries.
    pub(crate) fn server_byte_stream(mut ws: WsConn<tokio::net::TcpStream>) -> tokio::io::DuplexStream {
        let (theirs, mut ours) = tokio::io::duplex(64 * 1024);
        tokio::spawn(async move {
            let mut buf = vec![0; 16 * 1024];
            loop {
                tokio::select! {
                    m = ws.read_msg() => match m {
                        Ok(Some(WsMsg::Binary(b))) => ours.write_all(&b).await.unwrap_or_default(),
                        Ok(Some(_)) => {}
                        _ => return,
                    },
                    n = ours.read(&mut buf) => match n {
                        Ok(n) if n > 0 => server_send_ws_bin(&mut ws.stream, &buf[..n]).await,
                        _ => return,
                    },
                }
            }
        });
        theirs
    }

    #[test]
    fn http_rejects_crlf_and_bad_chunks_and_ws_controls() {
        runtime().block_on(async {
            let (mut client, _server) = tokio::io::duplex(256);
            let mut buf = Vec::new();
            assert!(
                http_request_keepalive(&mut client, &mut buf, "GET", "/ok\r\nX: 1", "h", &[], "", false)
                    .await
                    .is_err()
            );
            assert!(
                http_request_keepalive(&mut client, &mut buf, "GET", "/", "h", &[("X", "a\nb")], "", false)
                    .await
                    .is_err()
            );
            let (mut c1, mut s1) = tokio::io::duplex(256);
            s1.write_all(b"+3\r\nabc\r\n0\r\n\r\n").await.unwrap();
            drop(s1);
            assert!(read_chunked_buf(&mut c1, &mut Vec::new()).await.is_err());

            let (mut c2, mut s2) = tokio::io::duplex(256);
            s2.write_all(b"3\r\nabcXX0\r\n\r\n").await.unwrap();
            drop(s2);
            assert!(read_chunked_buf(&mut c2, &mut Vec::new()).await.is_err());

            let (mut c3, mut s3) = tokio::io::duplex(256);
            s3.write_all(b"3\r\nabc\r\n").await.unwrap();
            drop(s3);
            assert!(read_chunked_buf(&mut c3, &mut Vec::new()).await.is_err());

            let (c4, mut s4) = tokio::io::duplex(256);
            let mut ws = WsConn {
                stream: c4,
                buf: Vec::new(),
                frag: None,
                out: Vec::new(),
                pending_close: None,
                silence: Silence::default(),
            };
            s4.write_all(&[0x88, 0x02, 0x03, 0xf3]).await.unwrap(); // 1011
            assert!(ws.read_msg().await.is_err());
            assert!(parse_frame(&[0x09, 0x00]).is_err()); // fragmented ping
            assert!(parse_frame(&[0x89, 126, 0, 126]).is_err()); // >125-byte ping
        });
    }

    /// A still screen says nothing: the pings keep the proxy in front of it
    /// from closing it.
    #[test]
    fn ws_byte_stream_pings_a_silent_server() {
        runtime().block_on(async {
            let (c, mut s) = tokio::io::duplex(4096);
            let stream = ws_into_byte_stream(WsConn {
                stream: c,
                buf: Vec::new(),
                frag: None,
                out: Vec::new(),
                pending_close: None,
                silence: Silence {
                    every: Duration::from_millis(20),
                    ..Silence::default()
                },
            });
            let mut buf = Vec::new();
            let ping = tokio::time::timeout(Duration::from_secs(5), async {
                loop {
                    if let Ok(Some((_, opcode, _, _))) = parse_frame(&buf) {
                        return opcode;
                    }
                    assert!(s.read_buf(&mut buf).await.unwrap() > 0);
                }
            })
            .await
            .expect("no ping");
            assert_eq!(ping, 0x09);
            drop(stream);
        });
    }

    /// A server that closes is an end; a connection that breaks, an error.
    #[test]
    fn ws_byte_stream_tells_an_end_from_a_failure() {
        runtime().block_on(async {
            let read = |last: &'static [u8]| async move {
                let (c, mut s) = tokio::io::duplex(4096);
                let mut stream = ws_into_byte_stream(WsConn {
                    stream: c,
                    buf: Vec::new(),
                    frag: None,
                    out: Vec::new(),
                    pending_close: None,
                    silence: Silence::default(),
                });
                // "hi", and then how it ends.
                s.write_all(&[0x82, 2, b'h', b'i']).await.unwrap();
                s.write_all(last).await.unwrap();
                drop(s);
                let mut got = Vec::new();
                let r = stream.read_to_end(&mut got).await;
                assert_eq!(got, b"hi");
                r.map_err(|e| e.kind())
            };
            // 1000, 1011 and nothing.
            assert_eq!(read(&[0x88, 2, 0x03, 0xe8]).await, Ok(2));
            let broken = Err(std::io::ErrorKind::ConnectionAborted);
            assert_eq!(read(&[0x88, 2, 0x03, 0xf3]).await, broken);
            assert_eq!(read(&[]).await, broken);
        });
    }

    #[test]
    fn ws_byte_stream_handles_large_full_duplex_frame() {
        runtime().block_on(async {
            let (c, mut s) = tokio::io::duplex(256 * 1024);
            let ws = WsConn {
                stream: c,
                buf: Vec::new(),
                frag: None,
                out: Vec::new(),
                pending_close: None,
                silence: Silence::default(),
            };
            let mut stream = ws_into_byte_stream(ws);
            let big = vec![0x42u8; 200 * 1024];
            let srv = tokio::spawn(async move {
                let mut hdr = vec![0x82u8, 127];
                hdr.extend_from_slice(&(big.len() as u64).to_be_bytes());
                s.write_all(&hdr).await.unwrap();
                s.write_all(&big).await.unwrap();
                s.flush().await.unwrap();
                let mut got = vec![0u8; 200 * 1024];
                let mut filled = 0;
                let mut buf = Vec::new();
                let mut tmp = [0u8; 32 * 1024];
                while filled < got.len() {
                    let frame = loop {
                        if let Ok(Some((_, 0x02, p, used))) = parse_frame(&buf) {
                            buf.drain(..used);
                            break p;
                        }
                        let n = s.read(&mut tmp).await.unwrap();
                        assert!(n > 0);
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let end = (filled + frame.len()).min(got.len());
                    got[filled..end].copy_from_slice(&frame[..end - filled]);
                    filled = end;
                }
                got
            });
            tokio::time::sleep(Duration::from_millis(30)).await;
            let write_task = tokio::spawn(async move {
                stream.write_all(&vec![0x55u8; 200 * 1024]).await.unwrap();
                let mut rx = vec![0u8; 200 * 1024];
                stream.read_exact(&mut rx).await.unwrap();
                rx
            });
            let (server_got, client_got) = tokio::time::timeout(Duration::from_secs(5), async {
                (srv.await.unwrap(), write_task.await.unwrap())
            })
            .await
            .expect("full-duplex >128 KiB must not deadlock");
            assert!(server_got.iter().all(|&b| b == 0x55));
            assert!(client_got.iter().all(|&b| b == 0x42));
        });
    }

    /// Both ends send more than the pipe holds, and the server reads nothing
    /// until its output is taken.
    #[test]
    fn ws_byte_stream_reads_while_it_writes() {
        const SIZE: usize = 300 * 1024;
        runtime().block_on(async {
            let (c, mut s) = tokio::io::duplex(1024);
            let stream = ws_into_byte_stream(ws_over(c));
            let srv = tokio::spawn(async move {
                let mut frame = vec![0x82u8, 127];
                frame.extend_from_slice(&(SIZE as u64).to_be_bytes());
                frame.resize(frame.len() + SIZE, 0x42);
                s.write_all(&frame).await.unwrap();
                let (mut got, mut buf) = (0, Vec::new());
                while got < SIZE {
                    assert!(s.read_buf(&mut buf).await.unwrap() > 0);
                    while let Some((_, opcode, payload, used)) = parse_frame(&buf).unwrap() {
                        buf.drain(..used);
                        assert!(opcode == 0x02 && payload.iter().all(|&b| b == 0x55));
                        got += payload.len();
                    }
                }
                got
            });
            let (mut from_server, mut to_server) = tokio::io::split(stream);
            let typed = tokio::spawn(async move {
                to_server.write_all(&vec![0x55u8; SIZE]).await.unwrap();
                to_server
            });
            let both = async {
                let mut shown = vec![0u8; SIZE];
                from_server.read_exact(&mut shown).await.unwrap();
                (shown, srv.await.unwrap(), typed.await.unwrap())
            };
            let (shown, got, _open) = tokio::time::timeout(Duration::from_secs(10), both)
                .await
                .expect("both ends waited for each other");
            assert!(shown.iter().all(|&b| b == 0x42));
            assert_eq!(got, SIZE);
        });
    }

    #[test]
    fn a_retry_nobody_asked_for_never_starts_a_machine() {
        // "Start automatically" off: it asks, whoever is behind the attempt.
        assert_eq!(Attempt::Asked.wake(false), Wake::Ask);
        assert_eq!(Attempt::Alone.wake(false), Wake::Ask);
        // On: only for the user.
        assert_eq!(Attempt::Asked.wake(true), Wake::Alone);
        assert_eq!(Attempt::Alone.wake(true), Wake::Never);

        runtime().block_on(async {
            let wait = Duration::from_millis(150);
            let (keys, typed) = flume::unbounded::<Vec<u8>>();
            // The countdown runs out: nobody asked.
            assert_eq!(retry_countdown(&typed, wait, false).await, Some(Attempt::Alone));
            // R or Return before it does: the user asked.
            for key in [&b"r"[..], b"\r"] {
                let (keys, key) = (keys.clone(), key.to_vec());
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                    keys.send(key).unwrap();
                });
                assert_eq!(retry_countdown(&typed, wait, false).await, Some(Attempt::Asked));
            }
            // Esc cancels it.
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                keys.send(vec![0x1b]).unwrap();
            });
            assert_eq!(retry_countdown(&typed, wait, false).await, None);
        });
    }

    #[test]
    fn tunnels_relay_through_the_gateway_and_close() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        runtime().block_on(async {
            // An echo server only the gateway knows by name.
            let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_port = echo.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = echo.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        while let Ok(n) = s.read(&mut buf).await {
                            if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            let (gw_port, seen) = crate::gateway::testing::socks5_server("display.private");
            let gw = crate::gateway::testing::socks5_gateway(gw_port);
            let tunnel = Tunnel::open(
                Some(gw),
                "display.private".into(),
                echo_port,
                "root".into(),
                Duration::from_secs(30),
            )
            .await
            .unwrap();
            let mut c = tokio::net::TcpStream::connect(("127.0.0.1", tunnel.local_port))
                .await
                .unwrap();
            c.write_all(b"ping").await.unwrap();
            let mut got = [0u8; 4];
            c.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"ping");
            assert_eq!(
                seen.lock().unwrap().as_slice(),
                [format!("display.private:{echo_port}")]
            );
            assert_eq!(tunnel.served(), 1);
            // Closing cuts what it relays and stops listening.
            tunnel.close();
            let mut rest = Vec::new();
            let cut = tokio::time::timeout(Duration::from_secs(2), c.read_to_end(&mut rest)).await;
            assert!(matches!(cut, Ok(Ok(0)) | Ok(Err(_))));
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(!tunnel.is_open());
            assert!(
                tokio::net::TcpStream::connect(("127.0.0.1", tunnel.local_port))
                    .await
                    .is_err()
            );

            // Unused, it closes by itself; in use, it waits for the connection to end.
            let idle = Tunnel::open(
                None,
                "127.0.0.1".into(),
                echo_port,
                String::new(),
                Duration::from_millis(150),
            )
            .await
            .unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert!(!idle.is_open());
            let busy = Tunnel::open(
                None,
                "127.0.0.1".into(),
                echo_port,
                String::new(),
                Duration::from_millis(150),
            )
            .await
            .unwrap();
            let mut c = tokio::net::TcpStream::connect(("127.0.0.1", busy.local_port))
                .await
                .unwrap();
            tokio::time::sleep(Duration::from_millis(400)).await;
            assert!(busy.is_open());
            c.write_all(b"x").await.unwrap();
            let mut one = [0u8; 1];
            c.read_exact(&mut one).await.unwrap();
            drop(c);
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(!busy.is_open());
        });
    }

    #[test]
    fn tunnel_waits_full_idle_after_long_connection() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        runtime().block_on(async {
            let echo = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let echo_port = echo.local_addr().unwrap().port();
            tokio::spawn(async move {
                while let Ok((mut s, _)) = echo.accept().await {
                    tokio::spawn(async move {
                        let mut buf = [0u8; 64];
                        while let Ok(n) = s.read(&mut buf).await {
                            if n == 0 || s.write_all(&buf[..n]).await.is_err() {
                                break;
                            }
                        }
                    });
                }
            });
            let idle = Duration::from_millis(350);
            let tunnel = Tunnel::open(None, "127.0.0.1".into(), echo_port, String::new(), idle)
                .await
                .unwrap();
            // Hold a connection longer than the idle timeout.
            let mut c1 = tokio::net::TcpStream::connect(("127.0.0.1", tunnel.local_port))
                .await
                .unwrap();
            c1.write_all(b"a").await.unwrap();
            let mut b = [0u8; 1];
            c1.read_exact(&mut b).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert!(tunnel.is_open());
            drop(c1);

            // Right after the long connection ends, the tunnel must stay open for the
            // full idle period (and accept a follow-up connection).
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert!(tunnel.is_open());
            let mut c2 = tokio::net::TcpStream::connect(("127.0.0.1", tunnel.local_port))
                .await
                .unwrap();
            c2.write_all(b"b").await.unwrap();
            c2.read_exact(&mut b).await.unwrap();
            assert_eq!(&b, b"b");
            drop(c2);

            // Once idle elapses with no active connections, it closes.
            tokio::time::sleep(Duration::from_millis(700)).await;
            assert!(!tunnel.is_open());
        });
    }
}
