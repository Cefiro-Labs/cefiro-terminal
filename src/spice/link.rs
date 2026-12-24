//! One SPICE channel: its link (magic, capabilities and the password,
//! encrypted with the server's key) and its messages, with their
//! acknowledgements and pings answered here.
//!
//! A channel that has linked is read by a single task ([`Incoming::next`])
//! and written by another one that drains a queue ([`Outgoing`]), so neither
//! a slow network nor a big picture holds back the rest.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader, ReadHalf};

use crate::web::BoxStream;

const MAGIC: [u8; 4] = *b"REDQ";
/// The server's public key: a DER `SubjectPublicKeyInfo` of 1024 bits.
const PUBLIC_KEY: usize = 162;
/// Of a well-behaved server, a whole 8K desktop without compression.
const MAX_MESSAGE: usize = 280 * 1024 * 1024;

/// Capabilities every channel announces: choosing the sign-in, the password
/// one and short message headers.
const COMMON_CAPS: u32 = 1 | 1 << 1 | 1 << 3;
const AUTH_PASSWORD: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Main = 1,
    Display = 2,
    Inputs = 3,
    Cursor = 4,
}

/// Messages every channel has, from the server and to it.
mod common {
    pub const SET_ACK: u16 = 3;
    pub const PING: u16 = 4;
    pub const DISCONNECTING: u16 = 6;
    pub const NOTIFY: u16 = 7;
    /// The first message of each channel's own.
    pub const OWN: u16 = 101;

    pub const C_ACK_SYNC: u16 = 1;
    pub const C_ACK: u16 = 2;
    pub const C_PONG: u16 = 3;
}

/// The server turned the password down.
#[derive(Debug)]
pub struct WrongPassword;

impl std::fmt::Display for WrongPassword {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(tr!("The SPICE server rejected the password."))
    }
}

impl std::error::Error for WrongPassword {}

/// This server and Cefiro Terminal can't talk: trying again won't change it,
/// but another console of the machine may work.
#[derive(Debug)]
pub struct Unfit(pub String);

impl std::fmt::Display for Unfit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Unfit {}

/// The server closed a display that was being shown, which isn't tried again
/// by itself: it shows it to one viewer at a time, and getting it back would
/// take it from the one that has it now.
#[derive(Debug, Default)]
pub struct Ended {
    /// It may also have been a gateway on the way, that can't be told apart.
    pub gateway: bool,
}

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.gateway {
            tr!(
                "The SPICE display closed: the machine stopped, someone opened its display somewhere else, or the gateway lost the connection."
            )
        } else {
            tr!("The SPICE server closed the display: the machine stopped, or someone opened its display somewhere else.")
        })
    }
}

impl std::error::Error for Ended {}

/// Reads the fields of a message, little endian. Running out of bytes is an
/// error, never a panic: what comes from the server isn't trusted.
#[derive(Clone, Copy)]
pub struct Fields<'a> {
    all: &'a [u8],
    at: usize,
}

impl<'a> Fields<'a> {
    pub fn new(all: &'a [u8]) -> Self {
        Self { all, at: 0 }
    }

    pub fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).filter(|&e| e <= self.all.len());
        let end = end.ok_or_else(|| anyhow!("SPICE: short message"))?;
        let bytes = &self.all[self.at..end];
        self.at = end;
        Ok(bytes)
    }

    pub fn rest(&self) -> &'a [u8] {
        &self.all[self.at..]
    }

    /// The part of the message at `offset`, where a pointer says it is; `None`
    /// for a null one.
    pub fn follow(&self, offset: u32) -> Result<Option<Fields<'a>>> {
        let at = offset as usize;
        if at > self.all.len() {
            bail!("SPICE: pointer out of its message");
        }
        Ok((at != 0).then_some(Fields { all: self.all, at }))
    }

    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into()?))
    }
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into()?))
    }
    pub fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into()?))
    }
    pub fn i32(&mut self) -> Result<i32> {
        Ok(i32::from_le_bytes(self.take(4)?.try_into()?))
    }
}

/// `password` as the server wants it: with its closing zero, encrypted with
/// the key it sent (RSA-OAEP with SHA-1, what SPICE has).
fn encrypt_password(der: &[u8], password: &str) -> Result<Vec<u8>> {
    use core_foundation::base::TCFType;
    use core_foundation::data::CFData;
    use core_foundation::dictionary::CFDictionary;
    use core_foundation::string::CFString;
    use security_framework::key::{Algorithm, SecKey};
    use security_framework_sys::item::{kSecAttrKeyClass, kSecAttrKeyClassPublic, kSecAttrKeyType, kSecAttrKeyTypeRSA};

    let failed = || anyhow!("{}", tr!("The SPICE server sent a key that can't be used."));
    // The Security framework takes the RSA key alone, which is what is left
    // after the header that says it is one.
    const HEADER: usize = 22;
    let key = der
        .get(HEADER..)
        .filter(|k| k.first() == Some(&0x30))
        .ok_or_else(failed)?;
    // SAFETY: the constants are CFStrings of the system, valid for as long as
    // the process; the key is owned by us once it isn't null, and so is the
    // error, not asked for here.
    let key = unsafe {
        let text = |s| CFString::wrap_under_get_rule(s);
        let options = CFDictionary::from_CFType_pairs(&[
            (text(kSecAttrKeyType), text(kSecAttrKeyTypeRSA)),
            (text(kSecAttrKeyClass), text(kSecAttrKeyClassPublic)),
        ]);
        let key = security_framework_sys::key::SecKeyCreateWithData(
            CFData::from_buffer(key).as_concrete_TypeRef(),
            options.as_concrete_TypeRef(),
            std::ptr::null_mut(),
        );
        if key.is_null() {
            return Err(failed());
        }
        SecKey::wrap_under_create_rule(key)
    };
    let mut secret = zeroize::Zeroizing::new(password.as_bytes().to_vec());
    secret.push(0);
    key.encrypt_data(Algorithm::RSAEncryptionOAEPSHA1, &secret)
        .map_err(|_| Unfit(tr!("The password is too long for SPICE (60 characters at most).").into()).into())
}

/// Why the server didn't take the link.
fn refusal(code: u32) -> anyhow::Error {
    let why = match code {
        5 => tr!("The SPICE server only takes encrypted connections (TLS)."),
        7 => return WrongPassword.into(),
        9 => tr!("The SPICE server doesn't have what was asked of it."),
        _ => {
            return Unfit(tr!(
                "The SPICE server refused the connection (error {code}).",
                code = code
            ))
            .into();
        }
    };
    Unfit(why.into()).into()
}

/// Open channel `kind` of session `session` (0 to start one) on `stream`,
/// announcing the channel's capabilities `caps`.
pub async fn link(
    mut stream: BoxStream,
    session: u32,
    kind: Kind,
    caps: u32,
    password: &str,
) -> Result<(Incoming, Outgoing)> {
    let mut hello = Vec::with_capacity(42);
    hello.extend_from_slice(&session.to_le_bytes());
    hello.extend_from_slice(&[kind as u8, 0]);
    // One word of each kind of capabilities, right after these fields.
    for n in [1u32, 1, 18, COMMON_CAPS, caps] {
        hello.extend_from_slice(&n.to_le_bytes());
    }
    let mut out = Vec::with_capacity(16 + hello.len());
    out.extend_from_slice(&MAGIC);
    for n in [2u32, 2, hello.len() as u32] {
        out.extend_from_slice(&n.to_le_bytes());
    }
    out.extend_from_slice(&hello);
    stream.write_all(&out).await?;
    stream.flush().await?;

    let mut head = [0u8; 16];
    stream.read_exact(&mut head).await?;
    if head[..4] != MAGIC {
        return Err(Unfit(tr!("What answers there isn't a SPICE server.").into()).into());
    }
    let size = u32::from_le_bytes(head[12..].try_into()?) as usize;
    if !(4..=4096).contains(&size) {
        bail!("SPICE: link reply of {size} bytes");
    }
    let mut reply = vec![0u8; size];
    stream.read_exact(&mut reply).await?;
    let mut f = Fields::new(&reply);
    match f.u32()? {
        0 => {}
        code => return Err(refusal(code)),
    }
    let key = f.take(PUBLIC_KEY)?;
    let (common_words, own_words, caps_at) = (f.u32()?, f.u32()?, f.u32()?);
    let mut words = f.follow(caps_at)?.unwrap_or(f);
    let mut first = |n: u32| -> Result<u32> {
        let all = words.take(n as usize * 4)?;
        if n == 0 { Ok(0) } else { Fields::new(all).u32() }
    };
    let (common, caps) = (first(common_words)?, first(own_words)?);
    if common & COMMON_CAPS != COMMON_CAPS {
        return Err(Unfit(tr!("This SPICE server is too old for Cefiro Terminal.").into()).into());
    }
    let mut auth = AUTH_PASSWORD.to_le_bytes().to_vec();
    auth.extend(encrypt_password(key, password)?);
    stream.write_all(&auth).await?;
    stream.flush().await?;
    let mut result = [0u8; 4];
    stream.read_exact(&mut result).await?;
    match u32::from_le_bytes(result) {
        0 => {}
        code => return Err(refusal(code)),
    }

    let (reader, mut writer) = tokio::io::split(stream);
    let (tx, rx) = flume::unbounded::<Vec<u8>>();
    let queued = Arc::<Queued>::default();
    let out = Outgoing {
        tx,
        queued: queued.clone(),
    };
    // Ends by itself when both halves are dropped.
    crate::ssh::runtime().spawn(async move {
        while let Ok(mut bytes) = rx.recv_async().await {
            let mut size = Queued::size(&bytes);
            while let Ok(more) = rx.try_recv() {
                size += Queued::size(&more);
                bytes.extend(more);
            }
            if writer.write_all(&bytes).await.is_err() || writer.flush().await.is_err() {
                return;
            }
            queued.bytes.fetch_sub(size, Ordering::Relaxed);
        }
        let _ = writer.shutdown().await;
    });
    let incoming = Incoming {
        reader: BufReader::with_capacity(64 * 1024, reader),
        out: out.clone(),
        ack: None,
        caps,
    };
    Ok((incoming, out))
}

/// What waits to be written, at most: a server that asks for more without
/// reading any of it (a ping has an answer) isn't one.
const MAX_QUEUED: usize = 32 * 1024 * 1024;

#[derive(Default)]
struct Queued {
    bytes: AtomicUsize,
    full: AtomicBool,
}

impl Queued {
    /// With what a message takes in the queue besides its bytes.
    fn size(m: &[u8]) -> usize {
        m.len() + 64
    }
}

/// Queues messages for the server.
#[derive(Clone)]
pub struct Outgoing {
    tx: flume::Sender<Vec<u8>>,
    queued: Arc<Queued>,
}

impl Outgoing {
    /// A channel that went down shows on the side that reads it, and so does
    /// a queue that is full.
    pub fn send(&self, kind: u16, body: &[u8]) {
        let mut m = Vec::with_capacity(6 + body.len());
        m.extend_from_slice(&kind.to_le_bytes());
        m.extend_from_slice(&(body.len() as u32).to_le_bytes());
        m.extend_from_slice(body);
        let size = Queued::size(&m);
        if self.queued.bytes.fetch_add(size, Ordering::Relaxed) + size > MAX_QUEUED {
            self.queued.full.store(true, Ordering::Relaxed);
            return;
        }
        let _ = self.tx.send(m);
    }

    /// Queues that go to no server, to look at what is sent.
    #[cfg(test)]
    pub fn for_tests() -> (Outgoing, flume::Receiver<Vec<u8>>) {
        let (tx, rx) = flume::unbounded();
        let queued = Arc::default();
        (Outgoing { tx, queued }, rx)
    }
}

pub struct Incoming {
    reader: BufReader<ReadHalf<BoxStream>>,
    out: Outgoing,
    /// Messages between acknowledgements, and those left until the next one.
    ack: Option<(u32, u32)>,
    /// What the server's side of this channel can do.
    pub caps: u32,
}

impl Incoming {
    /// Whether more has already arrived.
    pub fn has_more(&self) -> bool {
        !self.reader.buffer().is_empty()
    }

    /// The next message of the channel's own: its type and body.
    pub async fn next(&mut self) -> Result<(u16, Vec<u8>)> {
        loop {
            if self.out.queued.full.load(Ordering::Relaxed) {
                bail!("SPICE: the server doesn't read what it asks for");
            }
            let kind = self.reader.read_u16_le().await?;
            let size = self.reader.read_u32_le().await? as usize;
            if size > MAX_MESSAGE {
                bail!("SPICE: message of {size} bytes");
            }
            // The memory grows with what arrives, not with what is announced.
            let mut body = Vec::with_capacity(size.min(256 * 1024));
            (&mut self.reader).take(size as u64).read_to_end(&mut body).await?;
            if body.len() < size {
                return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
            }
            if let Some((every, left)) = &mut self.ack {
                *left -= 1;
                if *left == 0 {
                    *left = *every;
                    self.out.send(common::C_ACK, &[]);
                }
            }
            let mut f = Fields::new(&body);
            match kind {
                common::SET_ACK => {
                    let (generation, every) = (f.u32()?, f.u32()?);
                    self.ack = (every > 0).then_some((every, every));
                    self.out.send(common::C_ACK_SYNC, &generation.to_le_bytes());
                }
                // Its id and time come back as they are; the rest is ballast.
                common::PING => self.out.send(common::C_PONG, f.take(12)?),
                common::DISCONNECTING => return Err(Ended::default().into()),
                common::NOTIFY => {}
                k if k >= common::OWN => return Ok((k, body)),
                _ => {}
            }
        }
    }
}

/// How long linking a channel may take, once its stream is open.
pub const LINK_TIMEOUT: Duration = Duration::from_secs(20);

#[cfg(test)]
pub mod testing {
    /// The key of a real server (spice-server 0.15.1).
    pub fn server_key() -> Vec<u8> {
        use base64::Engine;
        const SERVER_KEY: &str = "MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQDfq9mTfHqluAtJs+bs34dgm1R9/GJT7BK+iIFFvfDzzdRB5wE43KTxMuDhi9oeCNr6BQ8IFbOIVtzwRLJsk1AaVaqQaxzmKnde5daqRf+DPh8eIM8UUwF1SK39p5h59RXiAc1TKTIEBTGlSK39sFc+l9oYAeLx9YXZ48RZ8YQXQQIDAQAB";
        base64::engine::general_purpose::STANDARD.decode(SERVER_KEY).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fields_never_run_past_the_message() {
        let mut f = Fields::new(&[1, 0, 2, 0, 0, 0, 9]);
        assert_eq!((f.u16().unwrap(), f.u32().unwrap()), (1, 2));
        assert!(f.u16().is_err());
        assert_eq!(f.rest(), [9]);
        assert!(f.follow(0).unwrap().is_none());
        assert_eq!(f.follow(6).unwrap().unwrap().u8().unwrap(), 9);
        assert!(f.follow(8).is_err());
        assert!(f.take(usize::MAX).is_err());
    }

    /// One that pings and never reads the answers.
    #[test]
    fn a_server_that_reads_nothing_is_left() {
        let (tx, rx) = flume::unbounded();
        let out = Outgoing {
            tx,
            queued: Arc::default(),
        };
        crate::ssh::runtime().block_on(async {
            let (mut server, client) = tokio::io::duplex(64 * 1024);
            let (reader, _writer) = tokio::io::split(Box::new(client) as BoxStream);
            let mut incoming = Incoming {
                reader: BufReader::new(reader),
                out,
                ack: None,
                caps: 0,
            };
            let ping = [&common::PING.to_le_bytes()[..], &12u32.to_le_bytes(), &[0; 12]].concat();
            let pings = ping.repeat(1000);
            let flood = async { while server.write_all(&pings).await.is_ok() {} };
            tokio::select! {
                r = incoming.next() => assert!(r.is_err()),
                _ = flood => unreachable!(),
            }
        });
        assert!(rx.len() * 18 < MAX_QUEUED);
    }

    #[test]
    fn the_password_is_encrypted_with_the_servers_key() {
        let der = testing::server_key();
        assert_eq!(der.len(), PUBLIC_KEY);
        let (a, b) = (
            encrypt_password(&der, "clave1").unwrap(),
            encrypt_password(&der, "clave1").unwrap(),
        );
        assert_eq!(a.len(), 128);
        assert_ne!(a, b, "OAEP is random");
        assert!(encrypt_password(&der, &"x".repeat(100)).unwrap_err().is::<Unfit>());
        assert!(encrypt_password(&[0; PUBLIC_KEY], "x").is_err());
    }
}
