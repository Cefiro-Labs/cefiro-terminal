//! The SFTP session of the panel: russh-sftp's, plus what it leaves out.
//!
//! - It knows when its channel ended ([`SftpSession::is_closed`],
//!   [`SftpSession::ended`]), also when the SSH connection goes on.
//! - It gives up when nothing moves for [`STALL`], not when one answer takes
//!   that long: over a slow link the last read of a full queue is answered
//!   minutes later, and that is fine while bytes keep arriving.
//! - Names keep their bytes. SFTP names are bytes, not text: here they are
//!   `String`s where each byte that isn't UTF-8 becomes a private character
//!   ([`encode_name`]), turned back into the byte in every request.
//!   [`shown`] is for people and [`local_name`] for files on the Mac.
use std::borrow::Cow;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU8, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use russh_sftp::client::error::Error;
use russh_sftp::client::fs::File;
use russh_sftp::client::{Config, SftpSession as Client};
use russh_sftp::protocol::{FileAttributes, OpenFlags, SftpString};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

/// How long a request may wait while nothing at all arrives or is sent. A
/// disk that has to spin up or a busy NAS answers late, not never; the
/// connection's own keepalives tell when it is gone.
const STALL: Duration = Duration::from_secs(60);

type Result<T> = std::result::Result<T, Error>;

pub struct SftpSession {
    client: Client,
    link: Arc<Link>,
}

impl SftpSession {
    #[cfg(test)]
    pub async fn new<S>(stream: S) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::new_with_config(stream, Config::default()).await
    }

    pub async fn new_with_config<S>(stream: S, cfg: Config) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        Self::with_stall(stream, cfg, STALL).await
    }

    pub(super) async fn with_stall<S>(stream: S, cfg: Config, stall: Duration) -> Result<Self>
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let link = Arc::new(Link::default());
        let watched = Watched {
            stream,
            link: link.clone(),
            stall,
            requests: Frames::default(),
            replies: Frames::default(),
            blocked: false,
            moved: Instant::now(),
            timer: None,
        };
        // Requests time out together, when the channel stalls: see `Watched`.
        let cfg = Config {
            request_timeout_secs: u64::MAX,
            ..cfg
        };
        let client = Client::new_with_config(watched, cfg).await?;
        Ok(Self { client, link })
    }

    /// The channel ended: every request from now on fails.
    pub fn is_closed(&self) -> bool {
        self.link.state.load(Ordering::SeqCst) != OPEN
    }

    /// Why nothing more will come from this session, once it is closed.
    pub fn lost(&self) -> Option<String> {
        match self.link.state.load(Ordering::SeqCst) {
            OPEN => None,
            STALLED => Some(tr!("The server stopped answering.").into()),
            _ => Some(tr!("The SFTP connection was cut off.").into()),
        }
    }

    /// Resolves when the channel ends. It doesn't keep the session alive.
    pub fn ended(&self) -> impl Future<Output = ()> + Send + 'static {
        let link = self.link.clone();
        async move {
            let mut done = std::pin::pin!(link.done.notified());
            done.as_mut().enable();
            if link.state.load(Ordering::SeqCst) == OPEN {
                done.await;
            }
        }
    }

    #[cfg(test)]
    pub async fn close(&self) -> Result<()> {
        self.client.close().await
    }

    pub async fn canonicalize(&self, path: impl AsRef<str>) -> Result<String> {
        self.client.canonicalize(wire(path)).await.map(|p| encode_name(&p))
    }

    /// Name and attributes of everything in a folder but "." and "..".
    pub async fn read_dir(&self, path: impl AsRef<str>) -> Result<Vec<(String, FileAttributes)>> {
        let dir = self.client.read_dir(wire(path)).await?;
        Ok(dir.map(|e| (encode_name(&e.file_name()), e.metadata())).collect())
    }

    pub async fn metadata(&self, path: impl AsRef<str>) -> Result<FileAttributes> {
        self.client.metadata(wire(path)).await
    }

    pub async fn symlink_metadata(&self, path: impl AsRef<str>) -> Result<FileAttributes> {
        self.client.symlink_metadata(wire(path)).await
    }

    pub async fn set_metadata(&self, path: impl AsRef<str>, attrs: FileAttributes) -> Result<()> {
        self.client.set_metadata(wire(path), attrs).await
    }

    pub async fn open(&self, path: impl AsRef<str>) -> Result<File> {
        self.client.open(wire(path)).await
    }

    pub async fn open_with_flags(&self, path: impl AsRef<str>, flags: OpenFlags) -> Result<File> {
        self.client.open_with_flags(wire(path), flags).await
    }

    pub async fn open_with_flags_and_attributes(
        &self,
        path: impl AsRef<str>,
        flags: OpenFlags,
        attrs: FileAttributes,
    ) -> Result<File> {
        self.client
            .open_with_flags_and_attributes(wire(path), flags, attrs)
            .await
    }

    pub async fn create_dir(&self, path: impl AsRef<str>) -> Result<()> {
        self.client.create_dir(wire(path)).await
    }

    pub async fn remove_dir(&self, path: impl AsRef<str>) -> Result<()> {
        self.client.remove_dir(wire(path)).await
    }

    pub async fn remove_file(&self, path: impl AsRef<str>) -> Result<()> {
        self.client.remove_file(wire(path)).await
    }

    pub async fn rename(&self, from: impl AsRef<str>, to: impl AsRef<str>) -> Result<()> {
        self.client.rename(wire(from), wire(to)).await
    }

    /// `Ok(false)` when the server doesn't have the extension.
    pub async fn posix_rename(&self, from: impl AsRef<str>, to: impl AsRef<str>) -> Result<bool> {
        self.client.posix_rename(wire(from), wire(to)).await
    }
}

// ---- names -----------------------------------------------------------------------

/// The byte `b` (0x80 to 0xFF) that isn't part of any UTF-8 character is
/// `ESCAPE + b`: U+EF80 to U+EFFF, which no script uses.
const ESCAPE: u32 = 0xEF00;

fn escaped_byte(c: char) -> Option<u8> {
    ('\u{EF80}'..='\u{EFFF}')
        .contains(&c)
        .then(|| (u32::from(c) - ESCAPE) as u8)
}

fn escape(b: u8) -> char {
    char::from_u32(ESCAPE + u32::from(b)).unwrap_or(char::REPLACEMENT_CHARACTER)
}

/// A name or path of the server as a `String` that [`wire`] turns back into
/// the very same bytes. Characters that would pass for an escape are escaped too.
pub fn encode_name(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len());
    for chunk in bytes.utf8_chunks() {
        for c in chunk.valid().chars() {
            if escaped_byte(c).is_some() {
                s.extend(c.encode_utf8(&mut [0; 4]).bytes().map(escape));
            } else {
                s.push(c);
            }
        }
        s.extend(chunk.invalid().iter().copied().map(escape));
    }
    s
}

/// The bytes of a name for a request.
fn wire(name: impl AsRef<str>) -> SftpString {
    let name = name.as_ref();
    let mut bytes = Vec::with_capacity(name.len());
    for c in name.chars() {
        match escaped_byte(c) {
            Some(b) => bytes.push(b),
            None => bytes.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes()),
        }
    }
    SftpString::from(bytes)
}

/// A name or path to read on screen: what isn't text shows as "�".
pub fn shown(name: &str) -> Cow<'_, str> {
    if name.chars().any(|c| escaped_byte(c).is_some()) {
        let lossy = |c| escaped_byte(c).map_or(c, |_| char::REPLACEMENT_CHARACTER);
        Cow::Owned(name.chars().map(lossy).collect())
    } else {
        Cow::Borrowed(name)
    }
}

/// The name on the Mac of a file of the server: APFS only takes UTF-8, so
/// other bytes are written as "%E9".
pub fn local_name(name: &str) -> Cow<'_, str> {
    if !name.chars().any(|c| escaped_byte(c).is_some()) {
        return Cow::Borrowed(name);
    }
    let mut s = String::with_capacity(name.len());
    for c in name.chars() {
        match escaped_byte(c) {
            Some(b) => s.push_str(&format!("%{b:02X}")),
            None => s.push(c),
        }
    }
    Cow::Owned(s)
}

// ---- the channel -----------------------------------------------------------------

const OPEN: u8 = 0;
const ENDED: u8 = 1;
const STALLED: u8 = 2;

#[derive(Default)]
struct Link {
    state: AtomicU8,
    done: tokio::sync::Notify,
}

impl Link {
    /// The first reason stays.
    fn end(&self, how: u8) {
        if self
            .state
            .compare_exchange(OPEN, how, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.done.notify_waiters();
        }
    }
}

/// Counts SFTP packets (a big-endian length, then as many bytes) in a stream.
#[derive(Default)]
struct Frames {
    head: [u8; 4],
    have: usize,
    left: usize,
    begun: u64,
    done: u64,
}

impl Frames {
    fn feed(&mut self, mut bytes: &[u8]) {
        while !bytes.is_empty() {
            if self.left > 0 {
                let n = self.left.min(bytes.len());
                self.left -= n;
                bytes = &bytes[n..];
            } else {
                if self.have == 0 {
                    self.begun += 1;
                }
                self.head[self.have] = bytes[0];
                self.have += 1;
                bytes = &bytes[1..];
                if self.have < 4 {
                    continue;
                }
                self.have = 0;
                self.left = u32::from_be_bytes(self.head) as usize;
            }
            if self.left == 0 {
                self.done += 1;
            }
        }
    }
}

/// The channel, watched: it says when it ends, and ends it when a request
/// waits and nothing has moved either way for `stall`. Every SFTP request has
/// one reply, so the packets counted tell whether any is missing.
struct Watched<S> {
    stream: S,
    link: Arc<Link>,
    stall: Duration,
    requests: Frames,
    replies: Frames,
    /// The other side takes no more bytes for now.
    blocked: bool,
    /// When the last bytes went or came.
    moved: Instant,
    timer: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<S> Watched<S> {
    fn waiting(&self) -> bool {
        self.blocked || self.requests.begun > self.replies.done
    }
}

impl<S> Drop for Watched<S> {
    fn drop(&mut self) {
        self.link.end(ENDED);
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for Watched<S> {
    fn poll_read(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        let (before, room) = (buf.filled().len(), buf.remaining());
        match Pin::new(&mut me.stream).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let new = &buf.filled()[before..];
                if new.is_empty() && room > 0 {
                    me.link.end(ENDED);
                } else {
                    me.replies.feed(new);
                    me.moved = Instant::now();
                }
                return Poll::Ready(Ok(()));
            }
            Poll::Ready(Err(e)) => {
                me.link.end(ENDED);
                return Poll::Ready(Err(e));
            }
            Poll::Pending => {}
        }
        // While nothing is waiting it only wakes up once per `stall`, to look again.
        loop {
            let stall = me.stall;
            let timer = me.timer.get_or_insert_with(|| Box::pin(tokio::time::sleep(stall)));
            if timer.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            let now = Instant::now();
            let waiting = me.waiting();
            if waiting && now.duration_since(me.moved) >= stall {
                me.link.end(STALLED);
                return Poll::Ready(Err(std::io::ErrorKind::TimedOut.into()));
            }
            let from = if waiting { me.moved } else { now };
            if let Some(timer) = &mut me.timer {
                timer.as_mut().reset(from + stall);
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for Watched<S> {
    fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<std::io::Result<usize>> {
        let me = self.get_mut();
        let r = Pin::new(&mut me.stream).poll_write(cx, buf);
        match &r {
            Poll::Ready(Ok(n)) => {
                me.requests.feed(&buf[..*n]);
                me.blocked = false;
                me.moved = Instant::now();
            }
            Poll::Ready(Err(_)) => me.link.end(ENDED),
            Poll::Pending => {
                if !me.waiting() {
                    me.moved = Instant::now();
                }
                me.blocked = true;
            }
        }
        r
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let me = self.get_mut();
        me.link.end(ENDED);
        Pin::new(&mut me.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sftp_panel::{Cancel, OnExists, XferOpts, download_file, transfer_config};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn names_keep_their_bytes() {
        // Latin-1, a cut character, a character that looks like an escape.
        for bytes in [
            &b"plain.txt"[..],
            "ma\u{f1}ana/\u{1F600}".as_bytes(),
            b"caf\xe9.txt",
            b"\xe2\x82",
            b"\xff\xfe/\x80",
            "\u{EFE9}\u{EF7F}\u{F000}".as_bytes(),
        ] {
            let name = encode_name(bytes);
            assert_eq!(wire(&name).as_bytes(), bytes, "{name:?}");
        }
        let name = encode_name(b"caf\xe9.txt");
        assert_ne!(name, encode_name("caf\u{EFE9}.txt".as_bytes()));
        assert_eq!(shown(&name), "caf\u{fffd}.txt");
        assert_eq!(local_name(&name), "caf%E9.txt");
        assert_eq!(local_name("100%.txt"), "100%.txt");
    }

    /// `sftp-server` behind a link of `rate` bytes per second towards us.
    /// Returns the session and a switch that freezes the link.
    async fn slow_sftp(
        root: &std::path::Path,
        rate: usize,
        stall: Duration,
    ) -> (SftpSession, tokio::process::Child, Arc<tokio::sync::Semaphore>) {
        use std::process::Stdio;
        let mut child = tokio::process::Command::new("/usr/libexec/sftp-server")
            .kill_on_drop(true)
            .current_dir(root)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let (mut stdin, mut stdout) = (child.stdin.take().unwrap(), child.stdout.take().unwrap());
        let (ours, theirs) = tokio::io::duplex(64 * 1024);
        let (mut rd, mut wr) = tokio::io::split(theirs);
        tokio::spawn(async move { tokio::io::copy(&mut rd, &mut stdin).await });
        let open = Arc::new(tokio::sync::Semaphore::new(1));
        let gate = open.clone();
        tokio::spawn(async move {
            let mut buf = vec![0; 16 * 1024];
            let (start, mut sent) = (Instant::now(), 0);
            while let Ok(n @ 1..) = stdout.read(&mut buf).await {
                drop(gate.acquire().await);
                sent += n;
                tokio::time::sleep_until(start + Duration::from_secs_f64(sent as f64 / rate as f64)).await;
                if wr.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
        });
        let sftp = SftpSession::with_stall(ours, transfer_config(), stall).await.unwrap();
        (sftp, child, open)
    }

    /// With 4 MiB asked for at once, each answer over a slow link takes far
    /// longer than the time allowed without news. It arrives all the same;
    /// a link that stops moving is given up.
    #[tokio::test]
    async fn slow_links_finish_and_dead_ones_do_not_hang() {
        let root = std::env::temp_dir().join(crate::profiles::new_id("sftp-slow"));
        std::fs::create_dir(&root).unwrap();
        let data: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(root.join("big"), &data).unwrap();
        let x = XferOpts {
            on_exists: OnExists::Overwrite,
            ..Default::default()
        };
        let stall = Duration::from_millis(400);
        let (sftp, _child, open) = slow_sftp(&root, 4_000_000, stall).await;
        let copy = root.join("copy");
        download_file(&sftp, "big".into(), &copy, &Cancel::default(), &x, |_| {})
            .await
            .unwrap();
        assert!(std::fs::read(&copy).unwrap() == data);
        // Idle for longer than that is fine too.
        tokio::time::sleep(stall * 2).await;
        assert!(!sftp.is_closed());

        let _frozen = open.acquire().await.unwrap();
        // Cancelling doesn't wait for the link.
        let cancel = Cancel::default();
        let stop = cancel.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(50)).await;
            stop.cancel();
        });
        let started = Instant::now();
        let r = download_file(&sftp, "big".into(), &copy, &cancel, &x, |_| {}).await;
        assert!(r.is_err() && started.elapsed() < stall / 2, "{r:?}");
        let started = Instant::now();
        let r = download_file(&sftp, "big".into(), &copy, &Cancel::default(), &x, |_| {}).await;
        assert!(r.is_err() && started.elapsed() < stall * 4, "{r:?}");
        assert!(sftp.is_closed());
        assert_eq!(sftp.lost().as_deref(), Some("The server stopped answering."));
        std::fs::remove_dir_all(root).unwrap();
    }

    /// Only the SFTP server goes: the session knows, at once.
    #[tokio::test]
    async fn a_killed_server_closes_the_session() {
        let root = std::env::temp_dir();
        let (sftp, mut child) = crate::sftp_panel::tests::local_sftp(&root).await;
        assert!(sftp.metadata(".").await.is_ok() && !sftp.is_closed());
        let ended = sftp.ended();
        child.start_kill().unwrap();
        tokio::time::timeout(Duration::from_secs(5), ended).await.unwrap();
        assert!(sftp.is_closed() && sftp.lost().is_some());
        assert!(sftp.metadata(".").await.is_err());
        // Asked again once it is over.
        sftp.ended().await;
    }
}
