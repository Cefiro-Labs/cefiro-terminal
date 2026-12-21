//! Minimal DNS stub resolver for gateways.
//!
//! The libc resolver reads the VM-wide `/etc/resolv.conf`, which points at the
//! uplink. A gateway must instead ask the DNS servers its VPN provides, through
//! the tunnel, so names are resolved here with plain UDP queries sent from the
//! gateway's namespace (with the kill-switch mark, like any user traffic).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

const TYPE_A: u16 = 1;
const TYPE_AAAA: u16 = 28;

/// Builds a recursive query for `name` (`qtype` A or AAAA).
pub fn build_query(id: u16, name: &str, qtype: u16) -> Result<Vec<u8>, String> {
    let mut q = Vec::with_capacity(32 + name.len());
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]); // RD, 1 question
    for label in name.trim_end_matches('.').split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(msg!("invalid name: {name}"));
        }
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.push(0);
    q.extend_from_slice(&qtype.to_be_bytes());
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    Ok(q)
}

fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xC0 == 0xC0 {
            return Some(pos + 2);
        }
        pos += 1 + len;
    }
}

fn u16_at(msg: &[u8], pos: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*msg.get(pos)?, *msg.get(pos + 1)?]))
}

/// Whether `msg` is a reply to query `id`, not a stray packet.
fn is_reply_to(id: u16, msg: &[u8]) -> bool {
    msg.len() >= 12 && u16_at(msg, 0) == Some(id) && msg[2] & 0x80 != 0
}

/// Parses a reply to query `id`: the addresses it carries, or the DNS error.
pub fn parse_reply(id: u16, msg: &[u8]) -> Result<Vec<IpAddr>, String> {
    if !is_reply_to(id, msg) {
        return Err(msg!("invalid DNS answer"));
    }
    match msg[3] & 0x0F {
        0 => {}
        3 => return Err(msg!("the name doesn't exist (NXDOMAIN)")),
        rcode => return Err(msg!("DNS error (rcode {rcode})")),
    }
    let bad = || msg!("truncated DNS answer");
    let qd = u16_at(msg, 4).ok_or_else(bad)?;
    let an = u16_at(msg, 6).ok_or_else(bad)?;
    let mut pos = 12;
    for _ in 0..qd {
        pos = skip_name(msg, pos).ok_or_else(bad)? + 4;
    }
    let mut out = Vec::new();
    for _ in 0..an {
        pos = skip_name(msg, pos).ok_or_else(bad)?;
        let rtype = u16_at(msg, pos).ok_or_else(bad)?;
        let rdlen = u16_at(msg, pos + 8).ok_or_else(bad)? as usize;
        let data = msg.get(pos + 10..pos + 10 + rdlen).ok_or_else(bad)?;
        match (rtype, rdlen) {
            (TYPE_A, 4) => out.push(IpAddr::V4(Ipv4Addr::new(data[0], data[1], data[2], data[3]))),
            (TYPE_AAAA, 16) => {
                let b: [u8; 16] = data.try_into().unwrap();
                out.push(IpAddr::V6(Ipv6Addr::from(b)));
            }
            _ => {} // CNAMEs and others: the addresses follow
        }
        pos += 10 + rdlen;
    }
    Ok(out)
}

/// DNS settings parsed from a resolv.conf file.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DnsConfig {
    pub servers: Vec<IpAddr>,
    pub search: Vec<String>,
}

/// Parses `nameserver`, `search` and `domain` lines of a resolv.conf.
pub fn parse_resolv_conf(resolv_conf: &str) -> DnsConfig {
    let mut cfg = DnsConfig::default();
    for raw in resolv_conf.lines() {
        let line = raw.split(['#', ';']).next().unwrap_or("").trim();
        let mut words = line.split_whitespace();
        match words.next() {
            Some("nameserver") => {
                if let Some(ip) = words.next().and_then(|w| w.split('%').next()?.parse::<IpAddr>().ok())
                    && !cfg.servers.contains(&ip)
                {
                    cfg.servers.push(ip);
                }
            }
            Some("search") => {
                for dom in words {
                    let dom = dom.trim_matches('.');
                    if !dom.is_empty() && !cfg.search.iter().any(|d| d.eq_ignore_ascii_case(dom)) {
                        cfg.search.push(dom.to_string());
                    }
                }
            }
            Some("domain") => {
                if let Some(dom) = words.next() {
                    let dom = dom.trim_matches('.');
                    if !dom.is_empty() && !cfg.search.iter().any(|d| d.eq_ignore_ascii_case(dom)) {
                        cfg.search.push(dom.to_string());
                    }
                }
            }
            _ => {}
        }
    }
    cfg
}

/// Candidate FQDNs to query for `host` given `search` domains.
fn candidates(host: &str, search: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let trimmed = host.trim_end_matches('.');
    // Trailing dot means an explicit FQDN: do not append search suffixes.
    if host.ends_with('.') || search.is_empty() {
        out.push(trimmed.to_string());
        return out;
    }
    if !trimmed.contains('.') {
        // Short corporate hostname (e.g. `db01`): try search domains first.
        for dom in search {
            out.push(format!("{trimmed}.{dom}"));
        }
        out.push(trimmed.to_string());
    } else {
        out.push(trimmed.to_string());
        for dom in search {
            out.push(format!("{trimmed}.{dom}"));
        }
    }
    out
}

/// Resolves `host` asking `servers` in order; `mark` is applied to the query
/// sockets. Must be called from a thread already inside the gateway namespace.
#[cfg(test)]
pub fn resolve(host: &str, servers: &[IpAddr], mark: u32) -> Result<Vec<IpAddr>, String> {
    resolve_with_search(host, servers, &[], mark)
}

/// Like [`resolve`], also trying `search` domains for short hostnames.
#[cfg(test)]
pub fn resolve_with_search(
    host: &str,
    servers: &[IpAddr],
    search: &[String],
    mark: u32,
) -> Result<Vec<IpAddr>, String> {
    resolve_routed(host, search, &|_| (servers.to_vec(), mark))
}

/// Resolves `host`, also trying `search` domains for short hostnames, with
/// the servers and socket mark `route` gives for each name it tries (the
/// resolver rules of a gateway: a domain's own servers, the tunnel's, or the
/// Mac's for what goes direct).
pub fn resolve_routed(
    host: &str,
    search: &[String],
    route: &dyn Fn(&str) -> (Vec<IpAddr>, u32),
) -> Result<Vec<IpAddr>, String> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Ok(vec![ip]);
    }
    let names = candidates(host, search);
    let mut last = String::new();
    for name in &names {
        let (servers, mark) = route(name);
        if servers.is_empty() {
            last = msg!("the VPN gave no DNS servers");
            continue;
        }
        for &server in &servers {
            let mut server_dead = false;
            let mut found = Vec::new();
            for qtype in [TYPE_A, TYPE_AAAA] {
                if server_dead {
                    break;
                }
                match query(name, server, qtype, mark) {
                    Ok(Some(addrs)) if !addrs.is_empty() => found.extend(addrs),
                    Ok(Some(_)) => last = msg!("{name} has no addresses"),
                    Ok(None) => {
                        server_dead = true;
                        last = msg!("the DNS server {server} doesn't answer");
                    }
                    Err(e) => {
                        last = e;
                        // On NXDOMAIN from this server, skip AAAA on the same server
                        // but still try the remaining DNS servers (split-DNS).
                        if last.contains("NXDOMAIN") {
                            break;
                        }
                    }
                }
            }
            if !found.is_empty() {
                return Ok(found);
            }
        }
    }
    Err(msg!("can't resolve {host}: {last}"))
}

/// Round trip of one DNS query (`. NS`, which every resolver has cached) to
/// `server`, with socket mark `mark`: any answer counts, even an error.
pub fn round_trip(server: IpAddr, mark: u32, timeout: Duration) -> Result<Duration, String> {
    use socket2::{Domain, Socket, Type};
    let addr = SocketAddr::new(server, 53);
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, None).map_err(|e| e.to_string())?;
    sock.set_mark(mark).map_err(|e| e.to_string())?;
    sock.connect(&addr.into()).map_err(|e| format!("DNS {server}: {e}"))?;
    let sock: std::net::UdpSocket = sock.into();
    let id = random_txid();
    let mut q = Vec::with_capacity(17);
    q.extend_from_slice(&id.to_be_bytes());
    q.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 0]); // RD, 1 question, root name
    q.extend_from_slice(&2u16.to_be_bytes()); // NS
    q.extend_from_slice(&1u16.to_be_bytes()); // IN
    let start = std::time::Instant::now();
    sock.send(&q).map_err(|e| format!("DNS {server}: {e}"))?;
    let mut buf = [0u8; 1500];
    loop {
        let Some(left) = timeout.checked_sub(start.elapsed()).filter(|d| !d.is_zero()) else {
            return Err(msg!("the DNS server {server} doesn't answer"));
        };
        sock.set_read_timeout(Some(left)).ok();
        match sock.recv(&mut buf) {
            Ok(n) if is_reply_to(id, &buf[..n]) => return Ok(start.elapsed()),
            Ok(_) => continue,
            Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {
                return Err(msg!("the DNS server {server} doesn't answer"));
            }
            Err(e) => return Err(format!("DNS {server}: {e}")),
        }
    }
}

fn random_txid() -> u16 {
    let mut b = [0u8; 2];
    if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && std::io::Read::read_exact(&mut f, &mut b).is_ok()
    {
        return u16::from_be_bytes(b);
    }
    let nanos = std::time::UNIX_EPOCH.elapsed().map_or(7, |d| d.subsec_nanos());
    let pid = std::process::id();
    ((nanos ^ (nanos >> 16) ^ pid) & 0xffff) as u16
}

fn query_tcp(server: IpAddr, q: &[u8], id: u16, mark: u32) -> Result<Vec<IpAddr>, String> {
    use socket2::{Domain, Protocol, Socket, Type};
    use std::io::{Read, Write};
    let addr = SocketAddr::new(server, 53);
    let sock = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP)).map_err(|e| e.to_string())?;
    sock.set_mark(mark).map_err(|e| e.to_string())?;
    sock.connect_timeout(&addr.into(), Duration::from_secs(3))
        .map_err(|e| format!("DNS TCP {server}: {e}"))?;
    let mut stream: std::net::TcpStream = sock.into();
    stream.set_read_timeout(Some(Duration::from_secs(3))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(3))).ok();
    let len = u16::try_from(q.len()).map_err(|_| msg!("invalid DNS query"))?;
    stream
        .write_all(&len.to_be_bytes())
        .and_then(|()| stream.write_all(q))
        .map_err(|e| format!("DNS TCP {server}: {e}"))?;
    let mut hdr = [0u8; 2];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("DNS TCP {server}: {e}"))?;
    let rlen = u16::from_be_bytes(hdr) as usize;
    let mut buf = vec![0u8; rlen];
    stream
        .read_exact(&mut buf)
        .map_err(|e| format!("DNS TCP {server}: {e}"))?;
    parse_reply(id, &buf)
}

/// Asks `server` for `host`: the addresses, `None` when it never answers, or
/// the error.
fn query(host: &str, server: IpAddr, qtype: u16, mark: u32) -> Result<Option<Vec<IpAddr>>, String> {
    use socket2::{Domain, Socket, Type};
    let addr = SocketAddr::new(server, 53);
    let sock = Socket::new(Domain::for_address(addr), Type::DGRAM, None).map_err(|e| e.to_string())?;
    sock.set_mark(mark).map_err(|e| e.to_string())?;
    sock.connect(&addr.into()).map_err(|e| format!("DNS {server}: {e}"))?;
    let sock: std::net::UdpSocket = sock.into();
    let id = random_txid();
    let q = build_query(id, host, qtype)?;
    let mut buf = [0u8; 1500];
    for timeout in [1, 2] {
        sock.set_read_timeout(Some(Duration::from_secs(timeout))).ok();
        sock.send(&q).map_err(|e| format!("DNS {server}: {e}"))?;
        loop {
            match sock.recv(&mut buf) {
                Ok(n) if !is_reply_to(id, &buf[..n]) => continue,
                Ok(_) if buf[2] & 0x02 != 0 => return query_tcp(server, &q, id, mark).map(Some),
                Ok(n) => return parse_reply(id, &buf[..n]).map(Some),
                Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => break,
                Err(e) => return Err(format!("DNS {server}: {e}")),
            }
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_layout() {
        let q = build_query(0x1234, "ab.c", TYPE_A).unwrap();
        assert_eq!(
            q,
            [
                0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 2, b'a', b'b', 1, b'c', 0, 0, 1, 0, 1
            ]
        );
        assert!(build_query(1, "a..b", TYPE_A).is_err());
    }

    #[test]
    fn parses_answers_with_cname_and_compression() {
        let mut m = build_query(7, "www.x.org", TYPE_A).unwrap();
        m[2] = 0x81;
        m[3] = 0x80;
        m[7] = 2; // two answers
        // CNAME www.x.org -> x.org (compressed pointers)
        m.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 16]);
        // A x.org -> 10.1.2.3
        m.extend_from_slice(&[0xC0, 16, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 10, 1, 2, 3]);
        assert_eq!(
            parse_reply(7, &m).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))]
        );
        assert!(parse_reply(8, &m).is_err());
        m[3] = 0x83;
        assert!(parse_reply(7, &m).unwrap_err().contains("NXDOMAIN"));
    }

    #[test]
    fn reads_resolv_conf() {
        let s = "# x\nnameserver 10.0.0.1\nsearch corp sub.corp\ndomain alt.corp\nnameserver fe80::1%eth0\n nameserver  9.9.9.9   # by strongSwan\n";
        let cfg = parse_resolv_conf(s);
        assert_eq!(
            cfg.servers,
            vec![
                "10.0.0.1".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap(),
                "9.9.9.9".parse().unwrap()
            ]
        );
        assert_eq!(cfg.search, vec!["corp", "sub.corp", "alt.corp"]);
        assert_eq!(
            candidates("db01", &["corp.local".into()]),
            vec!["db01.corp.local", "db01"]
        );
        assert_eq!(candidates("db01.corp.", &["x".into()]), vec!["db01.corp"]);
    }

    /// Answers with a real UDP server on localhost.
    #[test]
    fn resolves_against_local_server() {
        let srv = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let port = srv.local_addr().unwrap().port();
        std::thread::spawn(move || {
            let mut buf = [0u8; 512];
            let (n, from) = srv.recv_from(&mut buf).unwrap();
            let mut r = buf[..n].to_vec();
            r[2] |= 0x80;
            r[7] = 1;
            r.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 9]);
            srv.send_to(&r, from).unwrap();
        });
        // `query` always uses port 53; exercise the same code path manually.
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.connect(("127.0.0.1", port)).unwrap();
        sock.send(&build_query(99, "host.example", TYPE_A).unwrap()).unwrap();
        let mut buf = [0u8; 512];
        let n = sock.recv(&mut buf).unwrap();
        assert_eq!(
            parse_reply(99, &buf[..n]).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9))]
        );
        assert_eq!(
            resolve("192.0.2.1", &[], 1).unwrap(),
            vec![IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1))]
        );
        assert!(resolve("host.example", &[], 1).unwrap_err().contains("DNS"));
    }
}
