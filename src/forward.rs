//! SSH port forwarding: local (-L), remote (-R) and dynamic SOCKS (-D).
//! Forwards belong to a tab and are (re)started on every (re)connection; each
//! one knows whether it came with the connection or was added in the tab.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use crate::ssh::SshHandle;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum ForwardKind {
    #[default]
    Local,
    Remote,
    Dynamic,
}

impl ForwardKind {
    pub fn label(self) -> &'static str {
        match self {
            ForwardKind::Local => "Local",
            ForwardKind::Remote => tr!("Remote"),
            ForwardKind::Dynamic => "SOCKS",
        }
    }

    /// What an empty field shows: one forward of this kind.
    pub fn example(self) -> &'static str {
        match self {
            ForwardKind::Local => "8080:localhost:80",
            ForwardKind::Remote => "9000:localhost:3000",
            ForwardKind::Dynamic => "1080",
        }
    }
}

/// A forward as the user writes it, OpenSSH style:
/// local/remote `[bind:]port:host:hostport`, dynamic `[bind:]port`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct Forward {
    pub kind: ForwardKind,
    pub spec: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub bind_addr: String,
    pub bind_port: u16,
    /// Destination (not used for dynamic forwards).
    pub host: String,
    pub port: u16,
}

/// Split on ':' but keep "[v6::addr]" together.
fn fields(spec: &str) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_br = false;
    for c in spec.chars() {
        match c {
            '[' => {
                if in_br {
                    return Err(tr!("format: [address:]port:destination:port").into());
                }
                in_br = true;
            }
            ']' => {
                if !in_br {
                    return Err(tr!("format: [address:]port:destination:port").into());
                }
                in_br = false;
            }
            ':' if !in_br => {
                out.push(std::mem::take(&mut cur));
                continue;
            }
            _ => {}
        }
        if c != '[' && c != ']' {
            cur.push(c);
        }
    }
    if in_br {
        return Err(tr!("format: [address:]port:destination:port").into());
    }
    out.push(cur);
    Ok(out)
}

fn fmt_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

impl Forward {
    pub fn parse(&self) -> Result<Parsed, String> {
        let f = fields(self.spec.trim())?;
        let port = |s: &str, allow_zero: bool| {
            let p = s.trim().parse::<u16>().map_err(|_| tr!("invalid port: “{s}”", s = s))?;
            if p == 0 && !allow_zero {
                return Err(tr!("invalid port: “{s}”", s = s));
            }
            Ok(p)
        };
        let norm_bind = |b: &str, remote: bool| -> String {
            let b = b.trim();
            if b.is_empty() || b == "*" {
                if remote { String::new() } else { "0.0.0.0".to_string() }
            } else {
                b.to_string()
            }
        };
        let check_host = |h: &str| -> Result<String, String> {
            let h = h.trim();
            if h.is_empty() {
                return Err(tr!("format: [address:]port:destination:port").into());
            }
            Ok(h.to_string())
        };
        let default_bind = "127.0.0.1".to_string();
        let is_remote = self.kind == ForwardKind::Remote;
        match (self.kind, f.as_slice()) {
            (ForwardKind::Dynamic, [p]) => Ok(Parsed {
                bind_addr: default_bind,
                bind_port: port(p, false)?,
                host: String::new(),
                port: 0,
            }),
            (ForwardKind::Dynamic, [b, p]) => Ok(Parsed {
                bind_addr: norm_bind(b, false),
                bind_port: port(p, false)?,
                host: String::new(),
                port: 0,
            }),
            (ForwardKind::Local | ForwardKind::Remote, [p, h, hp]) => Ok(Parsed {
                bind_addr: default_bind,
                bind_port: port(p, is_remote)?,
                host: check_host(h)?,
                port: port(hp, false)?,
            }),
            (ForwardKind::Local | ForwardKind::Remote, [b, p, h, hp]) => Ok(Parsed {
                bind_addr: norm_bind(b, is_remote),
                bind_port: port(p, is_remote)?,
                host: check_host(h)?,
                port: port(hp, false)?,
            }),
            (ForwardKind::Dynamic, _) => Err(tr!("format: [address:]port").into()),
            _ => Err(tr!("format: [address:]port:destination:port").into()),
        }
    }

    /// "localhost:8080 → db:5432" style description.
    pub fn describe(&self) -> String {
        match (self.kind, self.parse()) {
            (ForwardKind::Dynamic, Ok(p)) => tr!("SOCKS on {}:{}", p.bind_addr, p.bind_port),
            (ForwardKind::Local, Ok(p)) => format!(
                "{} → {}",
                fmt_host_port(&p.bind_addr, p.bind_port),
                fmt_host_port(&p.host, p.port)
            ),
            (ForwardKind::Remote, Ok(p)) => tr!(
                "remote {}:{} → {}:{}",
                if p.bind_addr.contains(':') {
                    format!("[{}]", p.bind_addr)
                } else {
                    p.bind_addr
                },
                p.bind_port,
                if p.host.contains(':') {
                    format!("[{}]", p.host)
                } else {
                    p.host
                },
                p.port
            ),
            (_, Err(e)) => format!("{} (error: {e})", self.spec),
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Status {
    /// Waiting for the connection.
    Pending,
    Active,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub id: u64,
    pub forward: Forward,
    pub status: Status,
    /// Came with the connection (its profile or `~/.ssh/config`), so every
    /// tab of it has it; `false` when it was added while connected, for the
    /// tabs that share that connection and until the last of them closes.
    pub saved: bool,
}

type RemoteTarget = (u64, String, u16);
type RemoteMap = HashMap<(String, u32), RemoteTarget>;

/// The forwards of one SSH tab.
#[derive(Default)]
pub struct Forwards {
    entries: Mutex<Vec<Entry>>,
    tasks: Mutex<HashMap<u64, tokio::task::AbortHandle>>,
    /// Active forwarded connection pipe tasks, aborted on `stop_all`/`remove`.
    pipe_tasks: Mutex<Vec<(Option<u64>, tokio::task::AbortHandle)>>,
    /// Remote forwards: (address, port) the server listens on -> (owner id, local target).
    remote: Mutex<RemoteMap>,
    /// Remote forwards to cancel, by id.
    remote_ids: Mutex<HashMap<u64, (String, u32)>>,
    next: AtomicU64,
}

impl Forwards {
    pub fn new(list: &[Forward]) -> Arc<Self> {
        let f = Arc::new(Forwards::default());
        for fw in list {
            f.push(fw.clone(), true);
        }
        f
    }

    fn push(&self, forward: Forward, saved: bool) -> u64 {
        let id = self.next.fetch_add(1, Ordering::Relaxed);
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).push(Entry {
            id,
            forward,
            status: Status::Pending,
            saved,
        });
        id
    }

    pub fn list(&self) -> Vec<Entry> {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Number of currently active port forwards.
    pub fn active_count(&self) -> usize {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .filter(|e| matches!(e.status, Status::Active))
            .count()
    }

    pub fn specs(&self) -> Vec<Forward> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .map(|e| e.forward.clone())
            .collect()
    }

    fn set_status(&self, id: u64, s: Status) {
        if let Some(e) = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter_mut()
            .find(|e| e.id == id)
        {
            e.status = s;
        }
    }

    pub fn remote_entry(&self, address: &str, port: u32) -> Option<(u64, String, u16)> {
        let map = self.remote.lock().unwrap_or_else(|e| e.into_inner());
        map.get(&(address.to_string(), port))
            .or_else(|| {
                ["", "0.0.0.0", "::", "*"]
                    .iter()
                    .find_map(|w| map.get(&((*w).to_string(), port)))
            })
            .cloned()
    }

    pub fn track_pipe(&self, id: Option<u64>, task: tokio::task::AbortHandle) {
        let mut pipes = self.pipe_tasks.lock().unwrap_or_else(|e| e.into_inner());
        pipes.retain(|(_, h)| !h.is_finished());
        pipes.push((id, task));
    }

    /// Stop all active forward listeners, active pipes, and remote forward state.
    pub fn stop_all(&self) {
        for (_, t) in self.tasks.lock().unwrap_or_else(|e| e.into_inner()).drain() {
            t.abort();
        }
        for (_, t) in self.pipe_tasks.lock().unwrap_or_else(|e| e.into_inner()).drain(..) {
            t.abort();
        }
        self.remote.lock().unwrap_or_else(|e| e.into_inner()).clear();
        self.remote_ids.lock().unwrap_or_else(|e| e.into_inner()).clear();
        // Nothing is listening any more: don't keep showing them as active.
        for e in self.entries.lock().unwrap_or_else(|e| e.into_inner()).iter_mut() {
            if !matches!(e.status, Status::Failed(_)) {
                e.status = Status::Pending;
            }
        }
    }

    /// Start every forward on a fresh connection (stops the old listeners).
    pub fn start_all(self: &Arc<Self>, handle: &SshHandle) {
        self.stop_all();
        for e in self.list() {
            self.start(e.id, e.forward, handle.clone());
        }
    }

    /// Add a forward to this tab while connected (or for its next connection).
    pub fn add(self: &Arc<Self>, forward: Forward, handle: Option<SshHandle>) -> Result<(), String> {
        forward.parse()?;
        let id = self.push(forward.clone(), false);
        if let Some(h) = handle {
            self.start(id, forward, h);
        }
        Ok(())
    }

    pub fn remove(self: &Arc<Self>, id: u64, handle: Option<SshHandle>) {
        let is_remote = {
            let mut entries = self.entries.lock().unwrap_or_else(|e| e.into_inner());
            let at = entries.iter().position(|e| e.id == id);
            at.is_some_and(|i| entries.remove(i).forward.kind == ForwardKind::Remote)
        };
        // A remote forward the server hasn't answered yet: its own task sees
        // that it is gone and cancels it there; aborted, it would stay open.
        let pending = is_remote
            && !self
                .remote_ids
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .contains_key(&id);
        if pending {
            self.remote
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .retain(|_, (owner, _, _)| *owner != id);
        }
        if let Some(t) = self.tasks.lock().unwrap_or_else(|e| e.into_inner()).remove(&id)
            && !pending
        {
            t.abort();
        }
        {
            let mut pipes = self.pipe_tasks.lock().unwrap_or_else(|e| e.into_inner());
            pipes.retain(|(owner, h)| {
                if *owner == Some(id) {
                    h.abort();
                    false
                } else {
                    !h.is_finished()
                }
            });
        }
        if let Some((addr, port)) = self.remote_ids.lock().unwrap_or_else(|e| e.into_inner()).remove(&id) {
            {
                let mut remote = self.remote.lock().unwrap_or_else(|e| e.into_inner());
                if remote.get(&(addr.clone(), port)).is_some_and(|(o, _, _)| *o == id) {
                    remote.remove(&(addr.clone(), port));
                }
            }
            if let Some(h) = handle {
                crate::ssh::runtime().spawn(async move {
                    let _ = h.cancel_tcpip_forward(addr, port).await;
                });
            }
        }
    }

    fn start(self: &Arc<Self>, id: u64, forward: Forward, handle: SshHandle) {
        let p = match forward.parse() {
            Ok(p) => p,
            Err(e) => return self.set_status(id, Status::Failed(e)),
        };
        let me = self.clone();
        let mut tasks = self.tasks.lock().unwrap_or_else(|e| e.into_inner());
        let task = crate::ssh::runtime().spawn(async move {
            let r = match forward.kind {
                ForwardKind::Local => me.run_local(id, p, handle).await,
                ForwardKind::Dynamic => me.run_socks(id, p, handle).await,
                ForwardKind::Remote => me.run_remote(id, p, handle).await,
            };
            if let Err(e) = r {
                me.set_status(id, Status::Failed(e));
            }
        });
        tasks.insert(id, task.abort_handle());
    }

    async fn run_local(&self, id: u64, p: Parsed, handle: SshHandle) -> Result<(), String> {
        let listener = TcpListener::bind((p.bind_addr.as_str(), p.bind_port))
            .await
            .map_err(|e| e.to_string())?;
        self.set_status(id, Status::Active);
        let mut conns = tokio::task::JoinSet::new();
        loop {
            while conns.try_join_next().is_some() {}
            let (sock, peer) = accept(&listener).await;
            let (h, host, port) = (handle.clone(), p.host.clone(), p.port);
            conns.spawn(async move {
                if let Ok(ch) = h
                    .channel_open_direct_tcpip(host, port as u32, peer.ip().to_string(), peer.port() as u32)
                    .await
                {
                    pipe(sock, ch.into_stream()).await;
                }
            });
        }
    }

    async fn run_socks(&self, id: u64, p: Parsed, handle: SshHandle) -> Result<(), String> {
        let listener = TcpListener::bind((p.bind_addr.as_str(), p.bind_port))
            .await
            .map_err(|e| e.to_string())?;
        self.set_status(id, Status::Active);
        let mut conns = tokio::task::JoinSet::new();
        loop {
            while conns.try_join_next().is_some() {}
            let (mut sock, peer) = accept(&listener).await;
            let h = handle.clone();
            conns.spawn(async move {
                let Ok((host, port, reply)) = socks_handshake(&mut sock).await else {
                    return;
                };
                match h
                    .channel_open_direct_tcpip(host, port as u32, peer.ip().to_string(), peer.port() as u32)
                    .await
                {
                    Ok(ch) => {
                        if sock.write_all(&reply(true)).await.is_ok() {
                            pipe(sock, ch.into_stream()).await;
                        }
                    }
                    Err(_) => {
                        let _ = sock.write_all(&reply(false)).await;
                    }
                }
            });
        }
    }

    async fn run_remote(&self, id: u64, p: Parsed, handle: SshHandle) -> Result<(), String> {
        let pre_key = (p.bind_addr.clone(), p.bind_port as u32);
        if p.bind_port != 0 {
            let mut remote = self.remote.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((owner, _, _)) = remote.get(&pre_key)
                && *owner != id
            {
                return Err(tr!(
                    "the server doesn't allow it ({e})",
                    e = "remote forward already active"
                ));
            }
            remote.insert(pre_key.clone(), (id, p.host.clone(), p.port));
        }
        let bound = match handle.tcpip_forward(p.bind_addr.clone(), p.bind_port as u32).await {
            Ok(b) => b,
            Err(e) => {
                if p.bind_port != 0 {
                    let mut remote = self.remote.lock().unwrap_or_else(|e| e.into_inner());
                    if remote.get(&pre_key).is_some_and(|(o, _, _)| *o == id) {
                        remote.remove(&pre_key);
                    }
                }
                return Err(tr!("the server doesn't allow it ({e})", e = e));
            }
        };
        let port = if p.bind_port == 0 { bound } else { p.bind_port as u32 };
        let still_present = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .iter()
            .any(|e| e.id == id);
        if !still_present {
            {
                let mut remote = self.remote.lock().unwrap_or_else(|e| e.into_inner());
                if remote.get(&pre_key).is_some_and(|(o, _, _)| *o == id) {
                    remote.remove(&pre_key);
                }
            }
            let _ = handle.cancel_tcpip_forward(p.bind_addr, port).await;
            return Ok(());
        }
        if port != p.bind_port as u32 && p.bind_port != 0 {
            let mut remote = self.remote.lock().unwrap_or_else(|e| e.into_inner());
            if remote.get(&pre_key).is_some_and(|(o, _, _)| *o == id) {
                remote.remove(&pre_key);
            }
        }
        self.remote
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert((p.bind_addr.clone(), port), (id, p.host, p.port));
        self.remote_ids
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(id, (p.bind_addr, port));
        self.set_status(id, Status::Active);
        Ok(())
    }
}

impl Drop for Forwards {
    fn drop(&mut self) {
        self.stop_all();
    }
}

/// The next connection to `listener`. A failed `accept` (no free descriptors,
/// a client that left at once) passes: ending the forward for it would also
/// cut the connections it carries.
async fn accept(listener: &TcpListener) -> (TcpStream, std::net::SocketAddr) {
    use std::time::Duration;
    let mut wait = Duration::from_millis(50);
    loop {
        match listener.accept().await {
            Ok((sock, peer)) => {
                let _ = sock.set_nodelay(true);
                return (sock, peer);
            }
            Err(_) => {
                tokio::time::sleep(wait).await;
                wait = (wait * 2).min(Duration::from_secs(1));
            }
        }
    }
}

/// Copy both ways until either side closes.
pub async fn pipe<A, B>(mut a: A, mut b: B)
where
    A: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    B: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
}

type Reply = Box<dyn Fn(bool) -> Vec<u8> + Send>;

/// SOCKS4/4a/5 server side (CONNECT only, no auth). Returns the target and a
/// builder for the success/failure reply.
pub async fn socks_handshake(s: &mut TcpStream) -> Result<(String, u16, Reply), String> {
    tokio::time::timeout(std::time::Duration::from_secs(10), socks_handshake_inner(s))
        .await
        .map_err(|_| tr!("timed out in the SOCKS handshake").to_string())?
}

async fn socks_handshake_inner(s: &mut TcpStream) -> Result<(String, u16, Reply), String> {
    let e = |e: std::io::Error| e.to_string();
    let ver = s.read_u8().await.map_err(e)?;
    match ver {
        5 => {
            let n = s.read_u8().await.map_err(e)? as usize;
            let mut methods = vec![0u8; n];
            s.read_exact(&mut methods).await.map_err(e)?;
            if !methods.contains(&0) {
                let _ = s.write_all(&[5, 0xff]).await;
                return Err(tr!("SOCKS5 without a supported method").into());
            }
            s.write_all(&[5, 0]).await.map_err(e)?;
            let mut hdr = [0u8; 4];
            s.read_exact(&mut hdr).await.map_err(e)?;
            if hdr[0] != 5 {
                return Err(tr!("SOCKS5: invalid version in request").into());
            }
            if hdr[1] != 1 {
                let _ = s.write_all(&[5, 7, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                return Err(tr!("CONNECT only").into());
            }
            let host = match hdr[3] {
                1 => {
                    let mut a = [0u8; 4];
                    s.read_exact(&mut a).await.map_err(e)?;
                    std::net::Ipv4Addr::from(a).to_string()
                }
                3 => {
                    let n = s.read_u8().await.map_err(e)? as usize;
                    let mut d = vec![0u8; n];
                    s.read_exact(&mut d).await.map_err(e)?;
                    String::from_utf8_lossy(&d).to_string()
                }
                4 => {
                    let mut a = [0u8; 16];
                    s.read_exact(&mut a).await.map_err(e)?;
                    std::net::Ipv6Addr::from(a).to_string()
                }
                _ => return Err(tr!("unknown address type").into()),
            };
            let port = s.read_u16().await.map_err(e)?;
            Ok((
                host,
                port,
                Box::new(|ok| vec![5, if ok { 0 } else { 5 }, 0, 1, 0, 0, 0, 0, 0, 0]),
            ))
        }
        4 => {
            let cmd = s.read_u8().await.map_err(e)?;
            let port = s.read_u16().await.map_err(e)?;
            let mut ip = [0u8; 4];
            s.read_exact(&mut ip).await.map_err(e)?;
            // User id, NUL terminated (bounded to prevent DoS).
            let mut uid_len = 0usize;
            while s.read_u8().await.map_err(e)? != 0 {
                uid_len += 1;
                if uid_len > 255 {
                    return Err(tr!("SOCKS4: user id too long").into());
                }
            }
            let host = if ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] != 0 {
                // SOCKS4a: the domain follows (bounded to 255 bytes).
                let mut d = Vec::new();
                loop {
                    let b = s.read_u8().await.map_err(e)?;
                    if b == 0 {
                        break;
                    }
                    if d.len() >= 255 {
                        return Err(tr!("SOCKS4a: domain too long").into());
                    }
                    d.push(b);
                }
                String::from_utf8_lossy(&d).to_string()
            } else {
                std::net::Ipv4Addr::from(ip).to_string()
            };
            if cmd != 1 {
                return Err(tr!("CONNECT only").into());
            }
            Ok((
                host,
                port,
                Box::new(|ok| vec![0, if ok { 90 } else { 91 }, 0, 0, 0, 0, 0, 0]),
            ))
        }
        _ => Err(tr!("not SOCKS").into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fw(kind: ForwardKind, spec: &str) -> Forward {
        Forward {
            kind,
            spec: spec.into(),
        }
    }

    #[test]
    fn parsing() {
        let p = fw(ForwardKind::Local, "8080:db.interna:5432").parse().unwrap();
        assert_eq!(
            (p.bind_addr.as_str(), p.bind_port, p.host.as_str(), p.port),
            ("127.0.0.1", 8080, "db.interna", 5432)
        );
        let p = fw(ForwardKind::Remote, "0.0.0.0:9000:localhost:3000").parse().unwrap();
        assert_eq!((p.bind_addr.as_str(), p.bind_port, p.port), ("0.0.0.0", 9000, 3000));
        let p = fw(ForwardKind::Local, "[::1]:8080:[fe80::1]:80").parse().unwrap();
        assert_eq!((p.bind_addr.as_str(), p.host.as_str()), ("::1", "fe80::1"));
        assert_eq!(fw(ForwardKind::Dynamic, "1080").parse().unwrap().bind_port, 1080);
        assert!(fw(ForwardKind::Local, "8080").parse().is_err());
        assert!(fw(ForwardKind::Dynamic, "x").parse().is_err());
    }

    #[test]
    fn forwards_know_where_they_came_from() {
        let f = Forwards::new(&[fw(ForwardKind::Local, "8080:db:5432")]);
        f.add(fw(ForwardKind::Dynamic, "1080"), None).unwrap();
        assert!(f.add(fw(ForwardKind::Local, "8080"), None).is_err());
        let list = f.list();
        assert_eq!(list.iter().map(|e| e.saved).collect::<Vec<_>>(), [true, false]);
        assert!(list.iter().all(|e| e.status == Status::Pending));
    }

    #[test]
    fn socks5_and_4a() {
        crate::ssh::runtime().block_on(async {
            let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = l.local_addr().unwrap();
            let srv = tokio::spawn(async move {
                let mut out = Vec::new();
                for _ in 0..2 {
                    let (mut s, _) = l.accept().await.unwrap();
                    let (h, p, reply) = socks_handshake(&mut s).await.unwrap();
                    s.write_all(&reply(true)).await.unwrap();
                    out.push((h, p));
                }
                out
            });
            // SOCKS5 with a domain name.
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&[5, 1, 0]).await.unwrap();
            let mut r = [0u8; 2];
            c.read_exact(&mut r).await.unwrap();
            assert_eq!(r, [5, 0]);
            c.write_all(&[5, 1, 0, 3, 7]).await.unwrap();
            c.write_all(b"ejemplo").await.unwrap();
            c.write_all(&443u16.to_be_bytes()).await.unwrap();
            let mut r = [0u8; 10];
            c.read_exact(&mut r).await.unwrap();
            assert_eq!(r[1], 0);
            // SOCKS4a.
            let mut c = TcpStream::connect(addr).await.unwrap();
            c.write_all(&[4, 1, 0, 80, 0, 0, 0, 1, b'u', 0]).await.unwrap();
            c.write_all(b"web\0").await.unwrap();
            let mut r = [0u8; 8];
            c.read_exact(&mut r).await.unwrap();
            assert_eq!(r[1], 90);
            assert_eq!(
                srv.await.unwrap(),
                vec![("ejemplo".to_string(), 443), ("web".to_string(), 80)]
            );
        });
    }
}
