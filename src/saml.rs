//! SAML login of VPN gateways in the Mac's browser (see `cefiro_terminal_vmm::saml`).
//!
//! - FortiGate: the browser ends on `127.0.0.1:8020/?id=…`; that session id
//!   is exchanged here with the FortiGate for its `SVPNCOOKIE`, which
//!   openfortivpn then uses inside the VM.
//! - Cisco AnyConnect (external browser): openconnect, inside the VM, gives
//!   the login URL; the browser ends on `localhost:29786/api/sso/…`, and that
//!   request is relayed to openconnect's own listener inside its gateway.
//!
//! Blocking: runs on the thread that brings the gateway up.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use cefiro_terminal_vmm::saml::{self, Waiter};

/// Text of the VM's code (its messages are in English) in the interface language.
fn vm_text(e: String) -> String {
    crate::vm_text::translate(&e)
}

/// Listens for the browser's answer on `port`, with the pages it shows to
/// anything else in the interface language.
fn listen(port: u16) -> Result<Waiter, String> {
    let waiter = Waiter::bind(port).map_err(vm_text)?;
    Ok(waiter.with_pages(vm_text(saml::forbidden_page()), vm_text(saml::not_found_page())))
}

/// Opens an `https://` URL in the user's default browser.
fn open_browser(url: &str) -> Result<(), String> {
    if !url.starts_with("https://") || url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(tr!("the VPN server gave an invalid sign-in address").into());
    }
    let status = std::process::Command::new("/usr/bin/open")
        .arg(url)
        .status()
        .map_err(|e| tr!("can't open the browser: {e}", e = e))?;
    if status.success() {
        Ok(())
    } else {
        Err(tr!("can't open the browser ({status})", status = status))
    }
}

/// Logs in to a FortiGate in the browser and returns `SVPNCOOKIE=…`.
pub fn fortinet_cookie(
    server: &str,
    trusted_cert: &str,
    realm: &str,
    client_pem: Option<(&[u8], &[u8])>,
    progress: &dyn Fn(&str),
    cancelled: &dyn Fn() -> bool,
) -> Result<String, String> {
    let waiter = listen(saml::FORTINET_PORT)?;
    let url = saml::fortinet_login_url_with_realm(server, realm).map_err(vm_text)?;
    progress(&tr!("Sign in in the browser ({url})…", url = url));
    open_browser(&url)?;
    let mut redirect = waiter
        .wait(
            saml::LOGIN_TIMEOUT,
            &|line| saml::fortinet_session_id(line).is_some(),
            cancelled,
        )
        .map_err(vm_text)?;
    let id = saml::fortinet_session_id(&redirect.request_line).unwrap_or_default();
    progress(tr!("Signed in in the browser; validating it with the FortiGate…"));
    let result = fortinet_exchange(server, trusted_cert, &id, client_pem);
    let page = match &result {
        Ok(_) => tr!("Signed in. You can go back to Cefiro Terminal: the VPN is connecting.").to_string(),
        Err(e) => tr!("Couldn't sign in to the VPN: {e}", e = e),
    };
    let _ = saml::reply(&mut redirect.stream, "200 OK", &page);
    result
}

/// Logs in to a Cisco AnyConnect gateway in the browser: opens `url` (given
/// by openconnect in gateway `vm_id`) and relays the final redirect to it.
pub fn anyconnect_login(
    vm_id: &str,
    url: &str,
    progress: &dyn Fn(&str),
    cancelled: &dyn Fn() -> bool,
) -> Result<(), String> {
    let waiter = listen(saml::ANYCONNECT_PORT)?;
    progress(tr!("Sign in in the browser…"));
    open_browser(url)?;
    let redirect = waiter
        .wait(saml::LOGIN_TIMEOUT, &saml::is_anyconnect_redirect, cancelled)
        .map_err(vm_text)?;
    progress(tr!("Signed in in the browser; handing it to the VPN…"));
    let upstream = openconnect_listener(|host| crate::vmd::open_stream(vm_id, host, saml::ANYCONNECT_PORT))?;
    upstream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    upstream.set_write_timeout(Some(Duration::from_secs(10))).ok();
    saml::relay(redirect, upstream).map_err(|e| tr!("couldn't hand the sign-in to the VPN: {e}", e = e))
}

/// Opens openconnect's own listener inside its gateway. Which loopback
/// address it is on depends on its version: 9.12 listens only on `::1`.
fn openconnect_listener<T>(open: impl Fn(&str) -> Result<T, String>) -> Result<T, String> {
    open("::1").or_else(|_| open("127.0.0.1"))
}

/// `GET /remote/saml/auth_id?id=…` on the FortiGate, over TLS checked like
/// openfortivpn does: a certificate pinned in the gateway (`trusted_cert`,
/// SHA-256 digests) or one the Mac's CAs trust.
fn fortinet_exchange(
    server: &str,
    trusted_cert: &str,
    id: &str,
    client_pem: Option<(&[u8], &[u8])>,
) -> Result<String, String> {
    use std::net::ToSocketAddrs;
    let server = server.trim();
    let (host, port) = split_host_port(server);
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let pins: Vec<String> = trusted_cert
        .split([',', ' ', '\n', '\r', '\t'])
        .map(|c| c.trim().replace(':', "").to_ascii_lowercase())
        .filter(|c| !c.is_empty())
        .collect();
    let mut roots = rustls::RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    let webpki = rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider.clone())
        .build()
        .ok();
    let verifier = Arc::new(Verifier {
        pins,
        webpki,
        provider: provider.clone(),
    });
    let builder = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .dangerous()
        .with_custom_certificate_verifier(verifier);
    let config = if let Some((cert_bytes, key_bytes)) = client_pem {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert_bytes)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("{server}: {e}"))?;
        let key = PrivateKeyDer::from_pem_slice(key_bytes).map_err(|e| format!("{server}: {e}"))?;
        builder
            .with_client_auth_cert(certs, key)
            .map_err(|e| format!("{server}: {e}"))?
    } else {
        builder.with_no_client_auth()
    };
    let name = rustls::pki_types::ServerName::try_from(host.to_string())
        .map_err(|_| tr!("invalid server name: {host}", host = host))?;
    let conn = rustls::ClientConnection::new(Arc::new(config), name).map_err(|e| e.to_string())?;
    let addrs: Vec<_> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("{server}: {e}"))?
        .collect();
    let mut tcp = None;
    let mut last_err = None;
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(15)) {
            Ok(s) => {
                tcp = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
    }
    let tcp = tcp.ok_or_else(|| {
        format!(
            "{server}: {}",
            last_err.map_or_else(|| tr!("it has no addresses").into(), |e| e.to_string())
        )
    })?;
    tcp.set_read_timeout(Some(Duration::from_secs(20))).ok();
    tcp.set_write_timeout(Some(Duration::from_secs(20))).ok();
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    let authority = if host.contains(':') {
        format!("[{host}]")
    } else {
        host.to_string()
    };
    let host_header = if port == 443 {
        authority
    } else {
        format!("{authority}:{port}")
    };
    write!(
        tls,
        "GET /remote/saml/auth_id?id={id} HTTP/1.1\r\nHost: {host_header}\r\nUser-Agent: Mozilla/5.0 SV1\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    )
    .map_err(|e| format!("{server}: {e}"))?;
    let mut response = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match tls.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                response.extend_from_slice(&buf[..n]);
                // The cookie is in the headers: no need to wait for the body.
                if response.windows(4).any(|w| w == b"\r\n\r\n") || response.len() > 256 * 1024 {
                    break;
                }
            }
            // Servers that close without TLS close_notify.
            Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !response.is_empty() => break,
            Err(e) => return Err(format!("{server}: {e}")),
        }
    }
    let text = String::from_utf8_lossy(&response);
    match saml::svpncookie(&text) {
        Some(cookie) => Ok(format!("SVPNCOOKIE={cookie}")),
        None => Err(tr!(
            "the FortiGate didn't accept the sign-in (HTTP {})",
            saml::status_code(&text).map_or("?".into(), |c| c.to_string())
        )),
    }
}

/// `host`, `host:port` or `[v6]:port` (port 443 by default, as openfortivpn).
fn split_host_port(server: &str) -> (&str, u16) {
    if let Some(rest) = server.strip_prefix('[')
        && let Some((h, tail)) = rest.split_once(']')
    {
        return (h, tail.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(443));
    }
    match server.rsplit_once(':') {
        Some((h, p)) if !h.contains(':') => (h, p.parse().unwrap_or(443)),
        _ => (server, 443),
    }
}

/// Accepts a server certificate pinned by its SHA-256, or one that chains
/// to the Mac's trusted CAs for this host name.
#[derive(Debug)]
struct Verifier {
    pins: Vec<String>,
    webpki: Option<Arc<rustls::client::WebPkiServerVerifier>>,
    provider: Arc<rustls::crypto::CryptoProvider>,
}

impl rustls::client::danger::ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        intermediates: &[rustls::pki_types::CertificateDer<'_>],
        server_name: &rustls::pki_types::ServerName<'_>,
        ocsp: &[u8],
        now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest;
        let digest: String = sha2::Sha256::digest(end_entity.as_ref())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if self.pins.contains(&digest) {
            return Ok(rustls::client::danger::ServerCertVerified::assertion());
        }
        match &self.webpki {
            Some(v) => v
                .verify_server_cert(end_entity, intermediates, server_name, ocsp, now)
                .map_err(|e| rustls::Error::General(tr!("{e} (SHA-256 fingerprint {digest})", e = e, digest = digest))),
            None => Err(rustls::Error::General(tr!(
                "unrecognized certificate (SHA-256 {digest})",
                digest = digest
            ))),
        }
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(message, cert, dss, &self.provider.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.provider.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_and_port() {
        assert_eq!(split_host_port("fw.example.com"), ("fw.example.com", 443));
        assert_eq!(split_host_port("fw.example.com:10443"), ("fw.example.com", 10443));
        assert_eq!(split_host_port("[2001:db8::1]:8443"), ("2001:db8::1", 8443));
        assert_eq!(split_host_port("2001:db8::1"), ("2001:db8::1", 443));
    }

    #[test]
    fn openconnect_is_found_on_either_loopback() {
        for bound in ["::1", "127.0.0.1"] {
            let listener = std::net::TcpListener::bind((bound, 0)).unwrap();
            let port = listener.local_addr().unwrap().port();
            let found =
                openconnect_listener(|host| TcpStream::connect((host, port)).map_err(|e| e.to_string())).unwrap();
            assert_eq!(found.peer_addr().unwrap(), listener.local_addr().unwrap());
        }
    }

    #[test]
    fn only_https_urls_open() {
        assert!(open_browser("file:///etc/passwd").is_err());
        assert!(open_browser("https://a b").is_err());
    }
}
