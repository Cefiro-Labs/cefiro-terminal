//! VeNCrypt (RFB security type 19) for VNC sessions: the subtypes with a
//! server certificate (X509None, X509Vnc, X509Plain) put the whole session
//! inside TLS before any password goes out. VNC servers rarely have a
//! certificate an authority signed, so, like RDP, the server's key is pinned
//! on first use (`vnc_known_hosts`, see `rdp_client::check_pinned_key`) and
//! a changed one is refused. Anonymous TLS (TLSNone, TLSVnc, TLSPlain) can't
//! tell who the server is, and rustls doesn't do it: such a server is
//! connected to again in the clear, unless the profile requires encryption
//! or the server's certificate is already known (someone in between could
//! be hiding the encryption it had).
//!
//! vnc-rs only knows the classic security types, so this module does the RFB
//! version and security handshake itself and hands vnc-rs a [`Resume`]
//! stream: it replays what vnc-rs expects to read next, as if the server had
//! offered only the step that is left, and drops what vnc-rs writes in
//! answer to the replayed part.

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use anyhow::{Result, anyhow, bail};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};

use super::VncEncryption;
use crate::proxy::Stream;
use crate::rdp_client::{KeyStore, check_pinned_key, known_hosts_key, pinned_in, tls_version, upgrade_tls};
use crate::ssh::{Tty, UserWait, UserWaitGuard};

const VENCRYPT: u8 = 19;
const X509_NONE: u32 = 260;
const X509_VNC: u32 = 261;
const X509_PLAIN: u32 = 262;
/// Classic security types vnc-rs can finish: None, VNC password, Apple.
const CLASSIC: [u8; 3] = [1, 2, 30];
/// The longest reason text read from a server.
const MAX_REASON: u32 = 4096;
const RFB38: &[u8; 12] = b"RFB 003.008\n";
const RFB37: &[u8; 12] = b"RFB 003.007\n";

/// Servers whose VeNCrypt only offers TLS without a certificate: connected
/// to in the clear from then on, without probing again, while the app runs.
static CLASSIC_ONLY: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// What this client and the server agreed on.
pub(super) struct Negotiated {
    /// The stream for vnc-rs, just where it expects it.
    pub stream: Box<dyn Stream>,
    /// Inside TLS: the TLS version and the VeNCrypt subtype.
    pub tls: Option<String>,
    /// Signed in already (X509None, X509Plain): vnc-rs needs no password.
    pub authenticated: bool,
}

pub(super) enum Outcome {
    Ready(Negotiated),
    /// The server only offered TLS without a certificate: connect again,
    /// and the next attempt goes in the clear.
    Again,
}

/// The server, for the TLS name and the pinned key.
pub(super) struct Peer<'a> {
    pub mode: VncEncryption,
    pub host: &'a str,
    pub port: u16,
    pub gateway: Option<&'a crate::gateway::Gateway>,
    /// Not empty: sign in with this user and a password (X509Plain).
    pub user: &'a str,
    /// The previous attempt ended in [`Outcome::Again`].
    pub in_clear: bool,
}

/// The server turned the credentials down (X509Plain): a saved password may
/// be wrong.
#[derive(Debug)]
pub(super) struct Rejected(pub String);

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.0.is_empty() {
            f.write_str(tr!("the server rejected the sign-in"))
        } else {
            write!(f, "{}", tr!("the server rejected the sign-in: {}", self.0))
        }
    }
}

impl std::error::Error for Rejected {}

/// Agree on the security of the session with the server at the other end
/// of `s`, which has not read anything yet. `password` is only awaited for
/// X509Plain, once the server's key has been checked.
pub(super) async fn negotiate<F>(
    mut s: Box<dyn Stream>,
    peer: &Peer<'_>,
    password: F,
    tty: &Tty,
    wait: &Arc<UserWait>,
) -> Result<Outcome>
where
    F: Future<Output = Result<String>>,
{
    let mut version = [0u8; 12];
    s.read_exact(&mut version).await?;
    let id = known_hosts_key(peer.gateway, &peer.host.trim().to_ascii_lowercase(), peer.port);
    // Why the session can't go on in the clear, if it can't.
    let in_clear: Result<(), String> = match peer.mode {
        VncEncryption::Off => Ok(()),
        VncEncryption::Required => Err(no_encryption().to_string()),
        VncEncryption::IfOffered => match pinned_in(KeyStore::Vnc, &id)? {
            Some(path) => Err(tr!(
                "WARNING! THE VNC SERVER NO LONGER OFFERS THE ENCRYPTION IT HAD.\nSomeone could be intercepting the connection. If the change is legitimate,\ndelete the line for {id} in {}.",
                id = id,
                path.display()
            )),
            None => Ok(()),
        },
    };
    let classic = |s: Box<dyn Stream>, replay: Vec<u8>, skip: usize| {
        Ok(Outcome::Ready(Negotiated {
            stream: Box::new(Resume::new(s, replay, skip)),
            tls: None,
            authenticated: false,
        }))
    };
    // RFB 3.3, Apple's 003.889 and other versions vnc-rs reads as 3.3: the
    // server picks the security type, and there is no VeNCrypt.
    if peer.mode == VncEncryption::Off || (&version != RFB38 && &version != RFB37) {
        in_clear.map_err(anyhow::Error::msg)?;
        return classic(s, version.to_vec(), 0);
    }
    s.write_all(&version).await?;
    s.flush().await?;
    let count = s.read_u8().await?;
    if count == 0 {
        let reason = read_reason(&mut s).await.unwrap_or_default();
        bail!("VNC: {reason}");
    }
    let mut types = vec![0u8; count as usize];
    s.read_exact(&mut types).await?;
    let in_clear_before =
        in_clear.is_ok() && (peer.in_clear || CLASSIC_ONLY.lock().unwrap_or_else(|e| e.into_inner()).contains(&id));
    if !types.contains(&VENCRYPT) || in_clear_before {
        in_clear.map_err(anyhow::Error::msg)?;
        // vnc-rs reads the version and the list again, and its answer to
        // the version was already sent.
        let mut replay = version.to_vec();
        replay.push(count);
        replay.extend_from_slice(&types);
        return classic(s, replay, version.len());
    }

    s.write_u8(VENCRYPT).await?;
    s.flush().await?;
    let (major, minor) = (s.read_u8().await?, s.read_u8().await?);
    if (major, minor) < (0, 2) {
        bail!(
            "{}",
            tr!("the server's VeNCrypt {}.{} is too old (0.2 is needed)", major, minor)
        );
    }
    s.write_all(&[0, 2]).await?;
    s.flush().await?;
    if s.read_u8().await? != 0 {
        bail!("{}", tr!("the server refused VeNCrypt 0.2"));
    }
    let n = s.read_u8().await?;
    let mut offered = Vec::with_capacity(n as usize);
    for _ in 0..n {
        offered.push(s.read_u32().await?);
    }
    // With a user, the password goes inside TLS (X509Plain); without one,
    // the VNC password (X509Vnc). A server that wants none, either way.
    let wanted: &[u32] = if peer.user.is_empty() {
        &[X509_VNC, X509_NONE]
    } else {
        &[X509_PLAIN, X509_NONE]
    };
    let Some(&choice) = wanted.iter().find(|w| offered.contains(w)) else {
        let names = offered.iter().map(|&t| subtype_name(t)).collect::<Vec<_>>().join(", ");
        // TigerVNC also lists its classic types (None, VncAuth) here.
        let x509 = offered.iter().any(|t| matches!(t, 260..=262 | 264));
        let anonymous = !x509 && offered.iter().any(|t| matches!(t, 257..=259 | 263));
        let why = if anonymous {
            tr!(
                "the server only encrypts without a certificate ({}), which can't prove who the server is",
                names
            )
        } else {
            tr!(
                "the server's encryption ({}) doesn't fit this connection (a user signs in with X509Plain, a VNC password with X509Vnc)",
                names
            )
        };
        if peer.mode == VncEncryption::IfOffered {
            in_clear.map_err(anyhow::Error::msg)?;
        }
        if peer.mode == VncEncryption::Required || !types.iter().any(|t| CLASSIC.contains(t)) {
            bail!("{why}");
        }
        // Any other reason depends on the profile: with a user it may fit.
        if anonymous {
            CLASSIC_ONLY.lock().unwrap_or_else(|e| e.into_inner()).push(id);
        }
        tty.info(&tr!("Not encrypted: {}. Connecting again without TLS…", why));
        return Ok(Outcome::Again);
    };
    s.write_u32(choice).await?;
    s.flush().await?;
    if s.read_u8().await? != 1 {
        bail!("{}", tr!("the server refused {}", subtype_name(choice)));
    }
    let (mut tls, key) = upgrade_tls(s, peer.host).await?;
    {
        // Before any password: the key the server showed must be the known one.
        let _asking = UserWaitGuard::new(wait);
        check_pinned_key(KeyStore::Vnc, tty, peer.gateway, peer.host, peer.port, &key).await?;
    }
    let how = format!("{} · {}", tls_version(tls.get_ref().1), subtype_name(choice));
    if choice == X509_VNC {
        // vnc-rs does the VNC password challenge inside TLS.
        let mut replay = version.to_vec();
        replay.extend_from_slice(&[1, 2]);
        return Ok(Outcome::Ready(Negotiated {
            stream: Box::new(Resume::new(tls, replay, version.len() + 1)),
            tls: Some(how),
            authenticated: false,
        }));
    }
    if choice == X509_PLAIN {
        let pass = password.await?;
        let (u, p) = (peer.user.as_bytes(), pass.as_bytes());
        let mut msg = Vec::with_capacity(8 + u.len() + p.len());
        msg.extend_from_slice(&(u.len() as u32).to_be_bytes());
        msg.extend_from_slice(&(p.len() as u32).to_be_bytes());
        msg.extend_from_slice(u);
        msg.extend_from_slice(p);
        tls.write_all(&msg).await?;
        tls.flush().await?;
    }
    if tls.read_u32().await? != 0 {
        // Only 3.8 says why.
        let reason = if &version == RFB38 {
            read_reason(&mut tls).await.unwrap_or_default()
        } else {
            String::new()
        };
        let rejected = Rejected(reason);
        if choice == X509_PLAIN {
            return Err(rejected.into());
        }
        return Err(anyhow!("{rejected}"));
    }
    // vnc-rs then sees a server that wants no authentication.
    let mut replay = RFB38.to_vec();
    replay.extend_from_slice(&[1, 1, 0, 0, 0, 0]);
    Ok(Outcome::Ready(Negotiated {
        stream: Box::new(Resume::new(tls, replay, RFB38.len() + 1)),
        tls: Some(how),
        authenticated: true,
    }))
}

fn no_encryption() -> &'static str {
    tr!("The server doesn't offer encryption (VeNCrypt), and the connection requires it.")
}

/// A reason text from the server (u32 length, then the text).
async fn read_reason<S: AsyncRead + Unpin>(s: &mut S) -> Result<String> {
    let len = s.read_u32().await?;
    if len > MAX_REASON {
        return Err(anyhow!("reason too long"));
    }
    let mut buf = vec![0u8; len as usize];
    s.read_exact(&mut buf).await?;
    Ok(crate::ssh::sanitize_server_text(&String::from_utf8_lossy(&buf)))
}

fn subtype_name(t: u32) -> String {
    match t {
        1 => "None".into(),
        2 => "VncAuth".into(),
        256 => "Plain".into(),
        257 => "TLSNone".into(),
        258 => "TLSVnc".into(),
        259 => "TLSPlain".into(),
        260 => "X509None".into(),
        261 => "X509Vnc".into(),
        262 => "X509Plain".into(),
        263 => "TLSSASL".into(),
        264 => "X509SASL".into(),
        t => t.to_string(),
    }
}

/// A stream that first gives back `replay` and swallows the first `skip`
/// bytes written: the part of the handshake already done here.
pub(super) struct Resume<S> {
    inner: S,
    replay: Vec<u8>,
    at: usize,
    skip: usize,
}

impl<S> Resume<S> {
    pub(super) fn new(inner: S, replay: Vec<u8>, skip: usize) -> Self {
        Self {
            inner,
            replay,
            at: 0,
            skip,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Resume<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.at < this.replay.len() {
            let n = (this.replay.len() - this.at).min(buf.remaining());
            buf.put_slice(&this.replay[this.at..this.at + n]);
            this.at += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Resume<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        if this.skip > 0 && !buf.is_empty() {
            let n = this.skip.min(buf.len());
            this.skip -= n;
            return Poll::Ready(Ok(n));
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    use super::super::{VncEncryption, VncOptions, VncTarget, connect_session};
    use crate::remote::Encryption;
    use crate::session::Session;
    use crate::ssh::runtime;

    // Disposable self-signed certificates for these tests only (P-256).
    const CERT_A: &str = "-----BEGIN CERTIFICATE-----
MIIBPzCB56ADAgECAgkA1J0tIVoxTckwCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwK
dm5jLXRlc3QtYTAgFw0yNjEyMjAyMjE0MTBaGA8yMTI2MTEyNjIyMTQxMFowFTET
MBEGA1UEAwwKdm5jLXRlc3QtYTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABJnh
PXb0KE37RV2/FF30BCryf+v5kaje1aURarjN2M/u+70u0ZFPVX8HoBqPSWvAY6FE
//mMwdTlc/2wp13srAqjHjAcMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAK
BggqhkjOPQQDAgNHADBEAiBdCnMp8/yN9GWaWdhKIF7sV97+p70JM6JPlF2fcmOE
wgIgPWeC7511Yga9l9DPxPNy5+Fs+v7ISPeDv7yXRGKW+TY=
-----END CERTIFICATE-----
";
    const KEY_A: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgsapa7ZxiwqnTpw4l
RO4KmuhUOpyv0BsfLNohVgP2pD2hRANCAASZ4T129ChN+0VdvxRd9AQq8n/r+ZGo
3tWlEWq4zdjP7vu9LtGRT1V/B6Aaj0lrwGOhRP/5jMHU5XP9sKdd7KwK
-----END PRIVATE KEY-----
";
    const CERT_B: &str = "-----BEGIN CERTIFICATE-----
MIIBQTCB56ADAgECAgkA8wTSlV27Tt0wCgYIKoZIzj0EAwIwFTETMBEGA1UEAwwK
dm5jLXRlc3QtYjAgFw0yNjEyMjAyMjE0MTBaGA8yMTI2MTEyNjIyMTQxMFowFTET
MBEGA1UEAwwKdm5jLXRlc3QtYjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAbX
1rUdBOc1aSzaDSJIvnKIW/ZxyFqb27d0TAVTxB2s/XbkIUYu0qSJ4eGcZzC9fVOf
jKO8LRmUAt5sDXPmJvajHjAcMBoGA1UdEQQTMBGCCWxvY2FsaG9zdIcEfwAAATAK
BggqhkjOPQQDAgNJADBGAiEA7k8Nv8TbQPV4yvpvpt23aIhIZeTexbh23Xv1ScLX
/XwCIQCTTaMeK7L5b3imloJkvDnN3TdxAX0hWGdOybFTOFkJDg==
-----END CERTIFICATE-----
";
    const KEY_B: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgrI1pvOOYUf5xeZ+S
RBozA2EFbOZC0Gp0mP0ImbHZra+hRANCAAQG19a1HQTnNWks2g0iSL5yiFv2ccha
m9u3dEwFU8QdrP125CFGLtKkieHhnGcwvX1Tn4yjvC0ZlALebA1z5ib2
-----END PRIVATE KEY-----
";

    /// How the hand-written server below answers one connection.
    #[derive(Clone)]
    struct Plan {
        /// The outer security types it offers.
        types: Vec<u8>,
        /// VeNCrypt subtypes, when 19 is among `types`.
        subtypes: Vec<u32>,
        /// Certificate B instead of A.
        other_cert: bool,
        /// The only password X509Plain accepts.
        password: &'static str,
        /// Reject the SecurityResult after X509None.
        reject_x509_none: bool,
    }

    impl Plan {
        fn vencrypt(subtypes: &[u32]) -> Plan {
            Plan {
                types: vec![19, 2],
                subtypes: subtypes.to_vec(),
                other_cert: false,
                password: "good",
                reject_x509_none: false,
            }
        }
    }

    /// What the server saw of one connection.
    #[derive(Debug, Default, Clone)]
    struct Seen {
        /// The outer type the client picked.
        outer: Option<u8>,
        /// The VeNCrypt subtype it picked.
        subtype: Option<u32>,
        /// The answer to the VNC password challenge.
        vnc_response: Option<Vec<u8>>,
        /// User and password of X509Plain.
        plain: Option<(String, String)>,
        /// The desktop started: the client sent its encodings.
        desktop: bool,
    }

    fn acceptor(other: bool) -> tokio_rustls::TlsAcceptor {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let (cert, key) = if other { (CERT_B, KEY_B) } else { (CERT_A, KEY_A) };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(key.as_bytes()).unwrap(),
            )
            .unwrap();
        tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
    }

    /// An RFB 3.8 server with VeNCrypt on localhost: connection `i` follows
    /// `plans[i]` and reports what it saw (also when the client gives up).
    fn serve(plans: Vec<Plan>) -> (u16, flume::Receiver<Seen>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, rx) = flume::unbounded();
        runtime().spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            for plan in plans {
                let Ok((peer, _)) = listener.accept().await else { return };
                let tx = tx.clone();
                tokio::spawn(async move {
                    let mut seen = Seen::default();
                    let _ = one(peer, &plan, &mut seen).await;
                    let _ = tx.send(seen);
                });
            }
        });
        (port, rx)
    }

    async fn one(mut peer: tokio::net::TcpStream, plan: &Plan, seen: &mut Seen) -> std::io::Result<()> {
        peer.write_all(b"RFB 003.008\n").await?;
        let mut version = [0; 12];
        peer.read_exact(&mut version).await?;
        peer.write_u8(plan.types.len() as u8).await?;
        peer.write_all(&plan.types).await?;
        let outer = peer.read_u8().await?;
        seen.outer = Some(outer);
        match outer {
            2 => {
                vnc_auth(&mut peer, seen).await?;
                desktop(&mut peer, seen).await
            }
            19 => {
                peer.write_all(&[0, 2]).await?;
                let mut v = [0; 2];
                peer.read_exact(&mut v).await?;
                assert_eq!(v, [0, 2]);
                peer.write_u8(0).await?;
                peer.write_u8(plan.subtypes.len() as u8).await?;
                for t in &plan.subtypes {
                    peer.write_u32(*t).await?;
                }
                let sub = peer.read_u32().await?;
                seen.subtype = Some(sub);
                assert!(plan.subtypes.contains(&sub), "{sub}");
                peer.write_u8(1).await?;
                let mut tls = acceptor(plan.other_cert).accept(peer).await?;
                match sub {
                    261 => vnc_auth(&mut tls, seen).await?,
                    260 => {
                        if plan.reject_x509_none {
                            let why = b"not allowed";
                            tls.write_u32(1).await?;
                            tls.write_u32(why.len() as u32).await?;
                            tls.write_all(why).await?;
                            return Ok(());
                        }
                        tls.write_u32(0).await?;
                    }
                    262 => {
                        let (ul, pl) = (tls.read_u32().await?, tls.read_u32().await?);
                        let mut u = vec![0; ul as usize];
                        let mut p = vec![0; pl as usize];
                        tls.read_exact(&mut u).await?;
                        tls.read_exact(&mut p).await?;
                        let (u, p) = (String::from_utf8(u).unwrap(), String::from_utf8(p).unwrap());
                        let ok = p == plan.password;
                        seen.plain = Some((u, p));
                        if !ok {
                            let why = b"bad password";
                            tls.write_u32(1).await?;
                            tls.write_u32(why.len() as u32).await?;
                            tls.write_all(why).await?;
                            return Ok(());
                        }
                        tls.write_u32(0).await?;
                    }
                    _ => unreachable!(),
                }
                desktop(&mut tls, seen).await
            }
            _ => Ok(()),
        }
    }

    /// The VNC password challenge; any answer is accepted.
    async fn vnc_auth<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, seen: &mut Seen) -> std::io::Result<()> {
        s.write_all(&[7; 16]).await?;
        let mut answer = vec![0; 16];
        s.read_exact(&mut answer).await?;
        seen.vnc_response = Some(answer);
        s.write_u32(0).await
    }

    /// ServerInit, and the client's first messages up to its encodings.
    async fn desktop<S: AsyncRead + AsyncWrite + Unpin>(s: &mut S, seen: &mut Seen) -> std::io::Result<()> {
        s.read_u8().await?; // shared flag
        s.write_u16(64).await?;
        s.write_u16(48).await?;
        s.write_all(&Vec::from(vnc::PixelFormat::bgra())).await?;
        s.write_u32(0).await?;
        s.flush().await?;
        loop {
            match s.read_u8().await? {
                0 => {
                    s.read_exact(&mut [0; 19]).await?;
                }
                2 => {
                    s.read_u8().await?;
                    let n = s.read_u16().await?;
                    s.read_exact(&mut vec![0; 4 * n as usize]).await?;
                    seen.desktop = true;
                    return Ok(());
                }
                3 => {
                    s.read_exact(&mut [0; 9]).await?;
                }
                _ => return Ok(()),
            }
        }
    }

    fn target(port: u16, user: &str, encryption: VncEncryption) -> VncTarget {
        VncTarget {
            tunnel_route: None,
            host: "127.0.0.1".into(),
            port,
            user: user.into(),
            options: VncOptions {
                encryption,
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// Waits until the pane shows `text`, and returns the screen at that moment.
    fn wait_for(s: &Session, text: &str) -> String {
        let start = Instant::now();
        loop {
            let screen = s.screen_text();
            if screen.contains(text) {
                return screen;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "no «{text}»:\n{screen}");
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    fn next(rx: &flume::Receiver<Seen>) -> Seen {
        rx.recv_timeout(Duration::from_secs(10))
            .expect("the server saw nothing")
    }

    fn encryption(s: &Session) -> Encryption {
        let r = s.remote.clone().unwrap();
        let start = Instant::now();
        loop {
            let e = r.encryption.lock().unwrap().clone();
            if e != Encryption::Unknown {
                return e;
            }
            assert!(start.elapsed() < Duration::from_secs(10), "{}", s.screen_text());
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    fn known_line(port: u16) -> Option<String> {
        let text = std::fs::read_to_string(crate::rdp_client::KeyStore::Vnc.path_for_tests()).unwrap_or_default();
        let id = format!("127.0.0.1:{port} ");
        text.lines().find(|l| l.starts_with(&id)).map(str::to_string)
    }

    /// X509Vnc: the certificate is shown and pinned before the VNC password
    /// is asked for, the password challenge travels inside TLS, and a server
    /// that later shows another certificate is refused before any password.
    #[test]
    fn x509vnc_pins_the_certificate_and_refuses_a_changed_one() {
        let changed = Plan {
            other_cert: true,
            ..Plan::vencrypt(&[261])
        };
        let (port, rx) = serve(vec![Plan::vencrypt(&[258, 261, 260]), changed]);
        let s = connect_session(target(port, "", VncEncryption::IfOffered));
        let screen = wait_for(&s, "(yes/no)?");
        assert!(screen.contains("is unknown"), "{screen}");
        assert!(!screen.contains("VNC password"), "{screen}");
        assert_eq!(known_line(port), None);
        s.write(b"yes\r".to_vec());
        wait_for(&s, "VNC password");
        s.write(b"secret\r".to_vec());
        let seen = next(&rx);
        assert_eq!((seen.outer, seen.subtype), (Some(19), Some(261)));
        assert_eq!(seen.vnc_response.as_ref().map(Vec::len), Some(16));
        assert!(seen.desktop, "{seen:?}");
        assert_eq!(encryption(&s), Encryption::EndToEnd("TLS 1.3 · X509Vnc".into()));
        wait_for(&s, "Encrypted: TLS 1.3 · X509Vnc.");
        assert!(!s.screen_text().contains("Warning"), "{}", s.screen_text());
        let pinned = known_line(port).expect("pinned");

        // Same address, another certificate: refused, and no password asked.
        let s2 = connect_session(target(port, "", VncEncryption::IfOffered));
        let screen = wait_for(&s2, "CERTIFICATE HAS CHANGED");
        assert!(!screen.contains("VNC password"), "{screen}");
        let seen = next(&rx);
        assert_eq!(seen.subtype, Some(261));
        assert_eq!(seen.vnc_response, None);
        assert_eq!(known_line(port), Some(pinned));
        drop(s);
    }

    /// Once the certificate is known, a connection where the encryption has
    /// disappeared (or only anonymous TLS is left) is refused too, although
    /// the profile doesn't require it. Turning it off is still a choice.
    #[test]
    fn a_known_server_is_not_downgraded() {
        let classic = Plan {
            types: vec![2],
            ..Plan::vencrypt(&[])
        };
        let anon_only = Plan {
            types: vec![19],
            ..Plan::vencrypt(&[258])
        };
        let (port, rx) = serve(vec![
            Plan::vencrypt(&[260]),
            classic.clone(),
            Plan::vencrypt(&[258, 2]),
            anon_only,
            classic,
        ]);
        let s = connect_session(target(port, "", VncEncryption::IfOffered));
        wait_for(&s, "(yes/no)?");
        s.write(b"yes\r".to_vec());
        assert!(next(&rx).desktop);
        for _ in 0..3 {
            let s = connect_session(target(port, "", VncEncryption::IfOffered));
            let screen = wait_for(&s, "NO LONGER OFFERS THE ENCRYPTION");
            assert!(!screen.contains("VNC password"), "{screen}");
            assert!(!screen.contains("without a certificate"), "{screen}");
            assert_eq!(next(&rx).vnc_response, None);
        }
        let s = connect_session(target(port, "", VncEncryption::Off));
        wait_for(&s, "VNC password");
        s.write(b"secret\r".to_vec());
        assert!(next(&rx).desktop);
    }

    /// X509Plain sends the user and password only inside TLS, after the
    /// certificate check, and says why the server turned them down;
    /// X509None needs no password at all.
    #[test]
    fn x509plain_and_x509none_sign_in_inside_tls() {
        let (port, rx) = serve(vec![Plan::vencrypt(&[262, 260]), Plan::vencrypt(&[262, 260])]);
        let s = connect_session(target(port, "ana", VncEncryption::Required));
        let screen = wait_for(&s, "(yes/no)?");
        assert!(!screen.contains("Password for"), "{screen}");
        s.write(b"yes\r".to_vec());
        wait_for(&s, "Password for ana on 127.0.0.1");
        s.write(b"good\r".to_vec());
        let seen = next(&rx);
        assert_eq!(seen.subtype, Some(262));
        assert_eq!(seen.plain, Some(("ana".into(), "good".into())));
        assert!(seen.desktop, "{seen:?}");
        assert_eq!(encryption(&s), Encryption::EndToEnd("TLS 1.3 · X509Plain".into()));

        // Known certificate now: straight to the password, which is wrong.
        let s2 = connect_session(target(port, "ana", VncEncryption::Required));
        let screen = wait_for(&s2, "Password for ana");
        assert!(!screen.contains("(yes/no)?"), "{screen}");
        s2.write(b"wrong\r".to_vec());
        wait_for(&s2, "the server rejected the sign-in: bad password");
        let seen = next(&rx);
        assert_eq!(seen.plain, Some(("ana".into(), "wrong".into())));
        assert!(!seen.desktop);

        let (port, rx) = serve(vec![Plan::vencrypt(&[260])]);
        let s3 = connect_session(target(port, "", VncEncryption::Required));
        wait_for(&s3, "(yes/no)?");
        s3.write(b"yes\r".to_vec());
        let seen = next(&rx);
        assert_eq!(seen.subtype, Some(260));
        assert!(seen.desktop, "{seen:?}");
        assert!(!s3.screen_text().contains("password"), "{}", s3.screen_text());
        assert_eq!(encryption(&s3), Encryption::EndToEnd("TLS 1.3 · X509None".into()));
    }

    /// Rejecting X509None sends no password, so a saved Keychain password must
    /// not be wiped; rejecting X509Plain did send it and forgets it.
    #[test]
    fn x509none_rejection_preserves_saved_password() {
        let reject_none = Plan {
            reject_x509_none: true,
            ..Plan::vencrypt(&[260])
        };
        let (port, rx) = serve(vec![reject_none]);
        let id = format!("vencrypt-test-x509none-{port}");
        crate::keychain::set(&id, "saved-secret");
        let mut t = target(port, "", VncEncryption::Required);
        t.keychain_id = Some(id.clone());
        crate::route::fixture(&id, crate::profiles::Launch::Vnc(t.clone()));
        let s = connect_session(t);
        wait_for(&s, "(yes/no)?");
        s.write(b"yes\r".to_vec());
        wait_for(&s, "the server rejected the sign-in: not allowed");
        assert_eq!(next(&rx).subtype, Some(260));
        assert_eq!(crate::keychain::get(&id).as_deref(), Some("saved-secret"));

        // Contrast with X509Plain: credentials were sent and rejected -> forgotten.
        let (port2, rx2) = serve(vec![Plan::vencrypt(&[262])]);
        let id2 = format!("vencrypt-test-x509plain-{port2}");
        crate::keychain::set(&id2, "wrong-secret");
        let mut t2 = target(port2, "ana", VncEncryption::Required);
        t2.keychain_id = Some(id2.clone());
        crate::route::fixture(&id2, crate::profiles::Launch::Vnc(t2.clone()));
        let s2 = connect_session(t2);
        wait_for(&s2, "(yes/no)?");
        s2.write(b"yes\r".to_vec());
        wait_for(&s2, "the server rejected the sign-in: bad password");
        assert_eq!(next(&rx2).plain, Some(("ana".into(), "wrong-secret".into())));
        assert_eq!(crate::keychain::get(&id2), None);
    }

    /// When the profile requires encryption, a server without VeNCrypt or
    /// with only anonymous TLS is refused before any password is asked.
    #[test]
    fn required_encryption_fails_clearly() {
        let classic = Plan {
            types: vec![2],
            ..Plan::vencrypt(&[])
        };
        let (port, rx) = serve(vec![classic, Plan::vencrypt(&[258, 2])]);
        let s = connect_session(target(port, "", VncEncryption::Required));
        let screen = wait_for(&s, "the connection requires");
        assert!(screen.contains("doesn't offer encryption (VeNCrypt)"), "{screen}");
        assert!(!screen.contains("VNC password"), "{screen}");
        assert_eq!(next(&rx).outer, None);

        let s2 = connect_session(target(port, "", VncEncryption::Required));
        let screen = wait_for(&s2, "without a certificate (TLSVnc, VncAuth)");
        assert!(!screen.contains("VNC password"), "{screen}");
        assert!(!screen.contains("Connecting again"), "{screen}");
        assert_eq!(next(&rx).subtype, None);
    }

    /// TigerVNC's default (anonymous TLS and the VNC password): when
    /// encryption is only wanted if offered, it connects again in the clear,
    /// says so, and from then on goes straight to the classic sign-in.
    #[test]
    fn anonymous_tls_falls_back_to_the_classic_sign_in() {
        let (port, rx) = serve(vec![Plan::vencrypt(&[258, 2]); 3]);
        let s = connect_session(target(port, "", VncEncryption::IfOffered));
        wait_for(&s, "Connecting again without TLS");
        wait_for(&s, "VNC password");
        s.write(b"secret\r".to_vec());
        let first = next(&rx);
        assert_eq!((first.outer, first.subtype), (Some(19), None));
        let second = next(&rx);
        assert_eq!(second.outer, Some(2));
        assert!(second.desktop, "{second:?}");
        assert_eq!(encryption(&s), Encryption::None);

        let s2 = connect_session(target(port, "", VncEncryption::IfOffered));
        wait_for(&s2, "VNC password");
        assert!(!s2.screen_text().contains("Connecting again"), "{}", s2.screen_text());
        s2.write(b"secret\r".to_vec());
        assert_eq!(next(&rx).outer, Some(2));
        drop(s);
    }

    /// The server encrypts, but not for this profile: in the clear this time,
    /// and encrypted as soon as the profile has the user it takes.
    #[test]
    fn encryption_that_didnt_fit_the_profile_is_tried_again() {
        let (port, rx) = serve(vec![Plan::vencrypt(&[262]); 3]);
        let s = connect_session(target(port, "", VncEncryption::IfOffered));
        wait_for(&s, "VNC password");
        s.write(b"secret\r".to_vec());
        assert_eq!(next(&rx).outer, Some(19));
        assert_eq!(next(&rx).outer, Some(2));
        drop(s);

        let s = connect_session(target(port, "ana", VncEncryption::IfOffered));
        wait_for(&s, "(yes/no)?");
        s.write(b"yes\r".to_vec());
        wait_for(&s, "Password for ana");
        s.write(b"good\r".to_vec());
        let seen = next(&rx);
        assert_eq!((seen.outer, seen.subtype), (Some(19), Some(262)));
        assert!(seen.desktop, "{seen:?}");
    }

    /// With encryption off, VeNCrypt is never chosen.
    #[test]
    fn encryption_off_keeps_the_classic_sign_in() {
        let (port, rx) = serve(vec![Plan::vencrypt(&[261])]);
        let s = connect_session(target(port, "", VncEncryption::Off));
        wait_for(&s, "VNC password");
        s.write(b"secret\r".to_vec());
        let seen = next(&rx);
        assert_eq!((seen.outer, seen.subtype), (Some(2), None));
        assert!(seen.desktop);
    }

    /// The stream vnc-rs gets: the replayed bytes first, the first writes
    /// dropped, then straight through.
    #[test]
    fn resume_replays_and_skips() {
        runtime().block_on(async {
            let (a, mut b) = tokio::io::duplex(64);
            let mut r = super::Resume::new(a, b"RFB 003.008\n\x01\x02".to_vec(), 13);
            b.write_all(b"after").await.unwrap();
            let mut got = [0u8; 19];
            r.read_exact(&mut got).await.unwrap();
            assert_eq!(&got, b"RFB 003.008\n\x01\x02after");
            r.write_all(b"RFB 003.008\n").await.unwrap();
            r.write_all(&[2]).await.unwrap();
            r.write_all(b"reply").await.unwrap();
            let mut out = [0u8; 5];
            b.read_exact(&mut out).await.unwrap();
            assert_eq!(&out, b"reply");
        });
    }
}
