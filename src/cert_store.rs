//! Client certificates in the macOS Keychain (electronic certificates such
//! as FNMT ones, or any identity a company installs), for the VPN gateways.
//!
//! The VPNs run inside the gateway micro-VM, which cannot reach the
//! Keychain, so a chosen identity is exported once (macOS asks for
//! permission) and kept in Cefiro Terminal's own Keychain entry for the gateway:
//!
//! - as PKCS#12 with a random password, for openconnect, IPsec and OpenVPN;
//! - as PEM certificate and private key, for openfortivpn, which only reads
//!   PEM.
//!
//! Identities whose key cannot leave its token (smart cards such as the
//! DNIe, or keys created as not exportable) cannot be exported, and say so.

use core_foundation::base::TCFType;
use core_foundation::data::CFData;
use core_foundation::string::CFString;
use security_framework::certificate::SecCertificate;
use security_framework::identity::SecIdentity;
use security_framework::item::{ItemClass, ItemSearchOptions, Limit, Reference, SearchResult};

/// An identity (certificate with its private key) in the Keychain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IdentityInfo {
    /// The certificate's subject, as Keychain Access shows it.
    pub label: String,
    /// E-mail addresses in the certificate, if any.
    pub detail: String,
    /// Expiration date (year, month, day), if parsed from the certificate.
    pub expires: Option<(u32, u32, u32)>,
    /// Whether the certificate's `notAfter` date is in the past.
    pub expired: bool,
    /// The certificate, DER: how the identity is found again to export it.
    pub der: Vec<u8>,
}

impl IdentityInfo {
    /// Whether what its row shows contains `query`, in lower case.
    pub fn matches(&self, query: &str) -> bool {
        self.label.to_lowercase().contains(query)
            || self.detail.to_lowercase().contains(query)
            || (self.expires).is_some_and(|d| crate::units::day(d).to_lowercase().contains(query))
    }
}

/// A Keychain identity, exported.
pub struct Exported {
    pub label: String,
    pub p12: Vec<u8>,
    /// The PKCS#12's password (random).
    pub password: String,
    /// The certificate, PEM.
    pub cert_pem: String,
    /// The private key, PEM, when macOS lets it out in the clear.
    pub key_pem: Option<String>,
}

fn identities() -> Result<Vec<SecIdentity>, String> {
    let found = ItemSearchOptions::new()
        .class(ItemClass::identity())
        .load_refs(true)
        .limit(Limit::All)
        .search();
    let found = match found {
        Ok(f) => f,
        // errSecItemNotFound: no identity at all.
        Err(e) if e.code() == -25300 => return Ok(Vec::new()),
        Err(e) => return Err(tr!("couldn't read the Keychain: {e}", e = e)),
    };
    Ok(found
        .into_iter()
        .filter_map(|r| match r {
            SearchResult::Ref(Reference::Identity(id)) => Some(id),
            _ => None,
        })
        .collect())
}

/// Reads one ASN.1 DER TLV `(tag, body, rest)`.
pub(crate) fn der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first_len, mut rest) = rest.split_first()?;
    let len = if first_len < 0x80 {
        first_len as usize
    } else {
        let count = (first_len & 0x7f) as usize;
        if count == 0 || count > 4 || rest.len() < count {
            return None;
        }
        let mut n = 0usize;
        for &b in &rest[..count] {
            n = (n << 8) | b as usize;
        }
        rest = &rest[count..];
        n
    };
    if rest.len() < len {
        return None;
    }
    let (body, tail) = rest.split_at(len);
    Some((tag, body, tail))
}

/// Parses an ASN.1 `UTCTime` (`0x17`) or `GeneralizedTime` (`0x18`) into `(year, month, day)`.
fn parse_x509_date(tag: u8, body: &[u8]) -> Option<(i32, u8, u8)> {
    if !body.is_ascii() {
        return None;
    }
    let s = std::str::from_utf8(body).ok()?;
    let (year, rest) = match tag {
        0x17 if s.len() >= 6 => {
            let yy: i32 = s.get(..2)?.parse().ok()?;
            // RFC 5280 §4.1.2.5.1: 50..=99 -> 1950..=1999, 00..=49 -> 2000..=2049.
            let y = if yy >= 50 { 1900 + yy } else { 2000 + yy };
            (y, s.get(2..)?)
        }
        0x18 if s.len() >= 8 => (s.get(..4)?.parse().ok()?, s.get(4..)?),
        _ => return None,
    };
    let month: u8 = rest.get(0..2)?.parse().ok()?;
    let day: u8 = rest.get(2..4)?.parse().ok()?;
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    Some((year, month, day))
}

/// Extracts `notAfter` `(year, month, day)` from a DER-encoded X.509 certificate.
fn cert_not_after(der: &[u8]) -> Option<(i32, u8, u8)> {
    let (tag, cert_body, _) = der_tlv(der)?;
    if tag != 0x30 {
        return None;
    }
    let (tbs_tag, mut tbs, _) = der_tlv(cert_body)?;
    if tbs_tag != 0x30 {
        return None;
    }
    // Optional [0] EXPLICIT version.
    if tbs.first() == Some(&0xa0) {
        let (_, _, rest) = der_tlv(tbs)?;
        tbs = rest;
    }
    // Skip serialNumber, signature, issuer.
    for _ in 0..3 {
        let (_, _, rest) = der_tlv(tbs)?;
        tbs = rest;
    }
    // Validity SEQUENCE { notBefore, notAfter }.
    let (val_tag, val_body, _) = der_tlv(tbs)?;
    if val_tag != 0x30 {
        return None;
    }
    let (_, _, after_not_before) = der_tlv(val_body)?;
    let (na_tag, na_body, _) = der_tlv(after_not_before)?;
    parse_x509_date(na_tag, na_body)
}

/// Today's UTC date `(year, month, day)`.
fn today_utc() -> (i32, u8, u8) {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs()) as i64;
    // Civil date from Unix days (Howard Hinnant's algorithm).
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);
    (year as i32, m as u8, d as u8)
}

/// The identities of the Keychain (login, System and smart cards), sorted with
/// valid certificates first and then by name, without repeats.
pub fn list() -> Result<Vec<IdentityInfo>, String> {
    let today = today_utc();
    let mut out: Vec<IdentityInfo> = Vec::new();
    for id in identities()? {
        let Ok(cert) = id.certificate() else { continue };
        let der = cert.to_der();
        if out.iter().any(|i| i.der == der) {
            continue;
        }
        let not_after = cert_not_after(&der);
        let expires = not_after.map(|(y, m, d)| (y as u32, u32::from(m), u32::from(d)));
        let expired = not_after.is_some_and(|date| date < today);
        out.push(IdentityInfo {
            label: cert.subject_summary(),
            detail: cert.email_addresses().unwrap_or_default().join(", "),
            expires,
            expired,
            der,
        });
    }
    out.sort_by(|a, b| {
        a.expired
            .cmp(&b.expired)
            .then_with(|| a.label.to_lowercase().cmp(&b.label.to_lowercase()))
            .then_with(|| b.expires.cmp(&a.expires))
    });
    Ok(out)
}

fn pem(tag: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut out = format!("-----BEGIN {tag}-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        out.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        out.push('\n');
    }
    out.push_str(&format!("-----END {tag}-----\n"));
    out
}

fn random_password() -> Result<String, String> {
    use std::io::Read;
    let mut b = [0u8; 18];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .map_err(|e| e.to_string())?;
    use base64::Engine;
    Ok(base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

/// `SecItemExport` of an identity as PKCS#12 protected by `password`.
fn export_p12(id: &SecIdentity, password: &str) -> Result<Vec<u8>, String> {
    use security_framework_sys::import_export::{SecItemExport, SecItemImportExportKeyParameters, kSecFormatPKCS12};
    let pass = CFString::new(password);
    let title = CFString::new("Cefiro Terminal");
    let prompt = CFString::new(tr!(
        "Cefiro Terminal wants to export the certificate to use it in a VPN"
    ));
    let params = SecItemImportExportKeyParameters {
        version: 0,
        flags: 0,
        passphrase: pass.as_CFTypeRef(),
        alertTitle: title.as_concrete_TypeRef(),
        alertPrompt: prompt.as_concrete_TypeRef(),
        accessRef: std::ptr::null_mut(),
        keyUsage: std::ptr::null(),
        keyAttributes: std::ptr::null(),
    };
    let mut out = std::ptr::null();
    let status = unsafe { SecItemExport(id.as_CFTypeRef(), kSecFormatPKCS12, 0, &params, &mut out) };
    if status != 0 || out.is_null() {
        return Err(match status {
            // errSecDataNotAvailable / errSecPassphraseRequired / errSecAuthFailed / errSecUserCanceled
            -25316 | -25260 | -25293 | -128 => {
                tr!("macOS won't export this certificate: its key isn't exportable (a card like the DNIe, or installed as non-exportable) or you didn't give permission")
                    .into()
            }
            s => tr!("couldn't export the certificate from the Keychain (error {s})", s = s),
        });
    }
    let data = unsafe { CFData::wrap_under_create_rule(out) };
    Ok(data.bytes().to_vec())
}

/// The private key in PEM (PKCS#1 for RSA, SEC1 for P-256/P-384), if macOS
/// lets it out.
fn key_pem(id: &SecIdentity) -> Option<String> {
    let key = id.private_key().ok()?;
    let raw = key.external_representation()?.bytes().to_vec();
    if raw.first() == Some(&0x30) {
        return Some(pem("RSA PRIVATE KEY", &raw));
    }
    // EC: 04 || X || Y || D (P-256, P-384, P-521).
    if raw.first() != Some(&0x04) {
        return None;
    }
    let (oid, n): (&[u8], usize) = match raw.len() {
        97 => (&[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], 32),
        145 => (&[0x2b, 0x81, 0x04, 0x00, 0x22], 48),
        199 => (&[0x2b, 0x81, 0x04, 0x00, 0x23], 66),
        _ => return None,
    };
    let (public, d) = raw.split_at(1 + 2 * n);
    Some(pem("EC PRIVATE KEY", &sec1(d, oid, public)))
}

/// DER of a SEC1 `ECPrivateKey`.
fn sec1(d: &[u8], oid: &[u8], public: &[u8]) -> Vec<u8> {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match body.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(body);
        out
    }
    let mut bits = vec![0u8];
    bits.extend_from_slice(public);
    let mut body = tlv(0x02, &[1]);
    body.extend(tlv(0x04, d));
    body.extend(tlv(0xa0, &tlv(0x06, oid)));
    body.extend(tlv(0xa1, &tlv(0x03, &bits)));
    tlv(0x30, &body)
}

/// Exports the identity whose certificate is `der`. macOS may ask the user
/// to allow it.
pub fn export(der: &[u8]) -> Result<Exported, String> {
    let id = identities()?
        .into_iter()
        .find(|i| i.certificate().is_ok_and(|c| c.to_der() == der))
        .ok_or_else(|| tr!("the certificate is no longer in the Keychain").to_string())?;
    let cert: SecCertificate = id.certificate().map_err(|e| e.to_string())?;
    let password = random_password()?;
    let p12 = export_p12(&id, &password)?;
    Ok(Exported {
        label: cert.subject_summary(),
        p12,
        password,
        cert_pem: pem("CERTIFICATE", &cert.to_der()),
        key_pem: key_pem(&id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sec1_and_pem() {
        let d = [7u8; 32];
        let mut public = vec![4u8];
        public.extend([1u8; 64]);
        let der = sec1(&d, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07], &public);
        assert_eq!(&der[..4], &[0x30, 0x77, 0x02, 0x01]);
        assert_eq!(der.len(), 0x79);
        let p = pem("EC PRIVATE KEY", &der);
        assert!(p.starts_with("-----BEGIN EC PRIVATE KEY-----\n") && p.ends_with("-----END EC PRIVATE KEY-----\n"));
        assert!(p.lines().all(|l| l.len() <= 64));
    }

    /// Reads the Keychain without exporting anything (no dialog).
    #[test]
    fn lists_identities() {
        let ids = list().unwrap();
        assert!(ids.windows(2).all(|w| w[0].der != w[1].der));
    }

    #[test]
    fn parses_x509_not_after() {
        assert_eq!(parse_x509_date(0x17, b"291231235959Z"), Some((2029, 12, 31)));
        assert_eq!(parse_x509_date(0x17, b"990105000000Z"), Some((1999, 1, 5)));
        assert_eq!(parse_x509_date(0x18, b"20520315120000Z"), Some((2052, 3, 15)));
        assert_eq!(parse_x509_date(0x17, b"bad"), None);
        assert_eq!(parse_x509_date(0x17, "\u{00e9}\u{00e9}\u{00e9}".as_bytes()), None);
        assert_eq!(parse_x509_date(0x18, "é20280615Z".as_bytes()), None);

        // Minimal synthetic X.509 DER containing a Validity SEQUENCE.
        let mut tbs = Vec::new();
        tbs.extend_from_slice(&[0xa0, 0x03, 0x02, 0x01, 0x02]); // v3
        tbs.extend_from_slice(&[0x02, 0x01, 0x01]); // serial
        tbs.extend_from_slice(&[0x30, 0x00]); // signature alg
        tbs.extend_from_slice(&[0x30, 0x00]); // issuer
        let nb = b"240101000000Z";
        let na = b"280615235959Z";
        let mut val = vec![0x17, nb.len() as u8];
        val.extend_from_slice(nb);
        val.push(0x17);
        val.push(na.len() as u8);
        val.extend_from_slice(na);
        tbs.push(0x30);
        tbs.push(val.len() as u8);
        tbs.extend_from_slice(&val);
        let mut cert_body = vec![0x30, tbs.len() as u8];
        cert_body.extend_from_slice(&tbs);
        let mut cert = vec![0x30, cert_body.len() as u8];
        cert.extend_from_slice(&cert_body);
        assert_eq!(cert_not_after(&cert), Some((2028, 6, 15)));
    }

    #[test]
    fn truncated_der_never_returns_a_partial_body() {
        for invalid in [
            &[][..],
            &[4],
            &[4, 0x80],
            &[4, 0x85],
            &[4, 0x82, 1],
            &[4, 0x84, 255, 255, 255, 255],
            &[4, 2, 1],
        ] {
            assert!(der_tlv(invalid).is_none());
        }
        assert_eq!(der_tlv(&[4, 1, 7, 9]), Some((4, &[7][..], &[9][..])));
    }
}
