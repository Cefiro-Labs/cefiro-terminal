//! WireGuard configurations in wg-quick format.
//!
//! The agent brings WireGuard up itself instead of running `wg-quick`, which
//! would touch the VM-wide resolv.conf and routing. The wg-quick-only keys
//! (`Address`, `DNS`, `MTU`…) are taken out of the `[Interface]` section and
//! the rest is fed to `wg setconf` unchanged.

use crate::proto::shared::routing::Net;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};

#[derive(Debug, Default, PartialEq)]
pub struct WgConfig {
    /// What `wg setconf` accepts, with endpoints rewritten to IP addresses.
    pub setconf: String,
    /// Interface addresses with prefix (`10.0.0.2/32`).
    pub addresses: Vec<String>,
    pub dns: Vec<IpAddr>,
    /// Non-IP search domains from `DNS = ...` lines.
    pub search: Vec<String>,
    pub mtu: Option<u32>,
    /// `AllowedIPs` of every peer, as the networks routed through the tunnel:
    /// without host bits (`10.8.0.1/24` is `10.8.0.0/24`, as `wg` itself
    /// reads it), which the kernel refuses in a route.
    pub allowed: Vec<Net>,
    /// Resolved peer endpoints: reached through the uplink.
    pub endpoints: Vec<IpAddr>,
    /// `(public_key, host:port)` for peers whose Endpoint was a hostname, so
    /// `gw_kick` can re-resolve them after a network change.
    pub hostname_endpoints: Vec<(String, String)>,
}

/// Keys only wg-quick understands (plus `fwmark`, which would break the
/// gateway kill switch if set to the user-traffic mark).
const QUICK_ONLY: &[&str] = &[
    "address",
    "dns",
    "mtu",
    "table",
    "fwmark",
    "preup",
    "postup",
    "predown",
    "postdown",
    "saveconfig",
];

/// Default keepalive injected for peers without `PersistentKeepalive`, so
/// WireGuard initiates a handshake right away and keeps NAT mappings alive.
const DEFAULT_KEEPALIVE: u16 = 25;

/// Parses `text`; endpoints given by name are resolved with `resolve`.
pub fn parse(text: &str, resolve: impl Fn(&str) -> Result<SocketAddr, String>) -> Result<WgConfig, String> {
    let mut cfg = WgConfig::default();
    let mut section = String::new();
    let mut peers = 0;
    let mut has_key = false;
    let mut peer_has_keepalive = false;
    let mut peer_pubkey = String::new();
    let mut peer_host_ep: Option<String> = None;

    let flush_peer = |cfg: &mut WgConfig,
                      section: &str,
                      peer_has_keepalive: &mut bool,
                      peer_pubkey: &mut String,
                      peer_host_ep: &mut Option<String>| {
        if section == "peer" {
            if !*peer_has_keepalive {
                cfg.setconf
                    .push_str(&format!("PersistentKeepalive = {DEFAULT_KEEPALIVE}\n"));
            }
            if let Some(ep) = peer_host_ep.take()
                && !peer_pubkey.is_empty()
            {
                cfg.hostname_endpoints.push((peer_pubkey.clone(), ep));
            }
            peer_pubkey.clear();
            *peer_has_keepalive = false;
        }
    };

    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            flush_peer(
                &mut cfg,
                &section,
                &mut peer_has_keepalive,
                &mut peer_pubkey,
                &mut peer_host_ep,
            );
            section = line.trim_matches(|c| c == '[' || c == ']').trim().to_ascii_lowercase();
            if section == "peer" {
                peers += 1;
            } else if section != "interface" {
                return Err(msg!("unknown section in the WireGuard configuration: {line}"));
            }
            cfg.setconf.push_str(line);
            cfg.setconf.push('\n');
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(msg!("invalid line in the WireGuard configuration: {line}"));
        };
        let (key, value) = (key.trim().to_ascii_lowercase(), value.trim());
        let list = || value.split(',').map(str::trim).filter(|s| !s.is_empty());
        match (section.as_str(), key.as_str()) {
            ("interface", "address") => cfg.addresses.extend(list().map(with_prefix)),
            ("interface", "dns") => {
                for item in list() {
                    if let Ok(ip) = item.parse::<IpAddr>() {
                        cfg.dns.push(ip);
                    } else {
                        let dom = item.trim_matches('.');
                        if !dom.is_empty() && !dom.contains(char::is_whitespace) {
                            cfg.search.push(dom.to_string());
                        }
                    }
                }
            }
            ("interface", "mtu") => cfg.mtu = Some(value.parse().map_err(|_| msg!("invalid MTU: {value}"))?),
            ("interface", k) if QUICK_ONLY.contains(&k) => {}
            ("interface", "privatekey") => {
                has_key = true;
                cfg.setconf.push_str(&format!("PrivateKey = {value}\n"));
            }
            ("peer", "publickey") => {
                peer_pubkey = value.to_string();
                cfg.setconf.push_str(&format!("PublicKey = {value}\n"));
            }
            ("peer", "allowedips") => {
                for item in list() {
                    let net = Net::parse(item).ok_or_else(|| msg!("invalid network in AllowedIPs: {item}"))?;
                    cfg.allowed.push(net.masked());
                }
                cfg.setconf.push_str(&format!("AllowedIPs = {value}\n"));
            }
            ("peer", "endpoint") => {
                let addr = match value.parse::<SocketAddr>() {
                    Ok(a) => a,
                    Err(_) => {
                        peer_host_ep = Some(value.to_string());
                        resolve(value)?
                    }
                };
                cfg.endpoints.push(addr.ip());
                cfg.setconf.push_str(&format!("Endpoint = {addr}\n"));
            }
            ("peer", "persistentkeepalive") => {
                let secs: u16 = value
                    .parse()
                    .map_err(|_| msg!("invalid PersistentKeepalive: {value}"))?;
                if secs > 0 {
                    peer_has_keepalive = true;
                    cfg.setconf.push_str(&format!("PersistentKeepalive = {secs}\n"));
                }
            }
            ("", _) => return Err(msg!("the [Interface] section is missing")),
            (_, _) => cfg.setconf.push_str(&format!("{line}\n")),
        }
    }
    flush_peer(
        &mut cfg,
        &section,
        &mut peer_has_keepalive,
        &mut peer_pubkey,
        &mut peer_host_ep,
    );
    if !has_key {
        return Err(msg!("PrivateKey is missing in [Interface]"));
    }
    if peers == 0 {
        return Err(msg!("the WireGuard configuration has no [Peer]"));
    }
    if cfg.addresses.is_empty() {
        return Err(msg!("Address is missing in [Interface]"));
    }
    Ok(cfg)
}

fn with_prefix(addr: &str) -> String {
    if addr.contains('/') {
        addr.to_string()
    } else if addr.contains(':') {
        format!("{addr}/128")
    } else {
        format!("{addr}/32")
    }
}

/// Resolves `host:port` with the VM's own resolver (through the uplink).
pub fn resolve_endpoint(hostport: &str) -> Result<SocketAddr, String> {
    hostport
        .to_socket_addrs()
        .map_err(|e| msg!("can't resolve the endpoint {hostport}: {e}"))?
        .min_by_key(|a| a.is_ipv6()) // prefer IPv4: the uplink may lack IPv6
        .ok_or_else(|| msg!("the endpoint {hostport} has no addresses"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "\
[Interface]
PrivateKey = cHJpdmF0ZQ==   # comment
Address = 10.8.0.2/24, fd00::2
DNS = 10.8.0.1, corp.example
MTU = 1380
PostUp = iptables -A FORWARD
ListenPort = 51820

[Peer]
PublicKey = cHVibGlj
AllowedIPs = 10.8.0.0/24, 192.168.50.0/24
Endpoint = vpn.example.com:51820
PersistentKeepalive = 25
";

    fn nets(cfg: &WgConfig) -> Vec<String> {
        cfg.allowed.iter().map(Net::to_string).collect()
    }

    #[test]
    fn splits_wg_quick_keys() {
        let cfg = parse(CONF, |h| {
            assert_eq!(h, "vpn.example.com:51820");
            Ok("203.0.113.5:51820".parse().unwrap())
        })
        .unwrap();
        assert_eq!(cfg.addresses, ["10.8.0.2/24", "fd00::2/128"]);
        assert_eq!(cfg.dns, ["10.8.0.1".parse::<IpAddr>().unwrap()]);
        assert_eq!(cfg.search, ["corp.example"]);
        assert_eq!(cfg.mtu, Some(1380));
        assert_eq!(nets(&cfg), ["10.8.0.0/24", "192.168.50.0/24"]);
        assert_eq!(cfg.endpoints, ["203.0.113.5".parse::<IpAddr>().unwrap()]);
        assert_eq!(
            cfg.hostname_endpoints,
            vec![("cHVibGlj".to_string(), "vpn.example.com:51820".to_string())]
        );
        assert_eq!(
            cfg.setconf,
            "[Interface]\nPrivateKey = cHJpdmF0ZQ==\nListenPort = 51820\n[Peer]\nPublicKey = cHVibGlj\n\
             AllowedIPs = 10.8.0.0/24, 192.168.50.0/24\nEndpoint = 203.0.113.5:51820\nPersistentKeepalive = 25\n"
        );
    }

    #[test]
    fn injects_keepalive_and_strips_fwmark() {
        let conf = "[Interface]\nPrivateKey = a\nAddress = 10.0.0.2\nFwMark = 0x1\n[Peer]\nPublicKey = b\nEndpoint = 1.2.3.4:51820\n";
        let cfg = parse(conf, |_| unreachable!()).unwrap();
        assert!(!cfg.setconf.contains("FwMark"));
        assert!(cfg.setconf.contains("PersistentKeepalive = 25\n"));
    }

    /// `wg-quick` takes `AllowedIPs = 10.8.0.1/24`, and routes 10.8.0.0/24.
    #[test]
    fn allowed_ips_lose_their_host_bits() {
        let conf = "[Interface]\nPrivateKey = a\nAddress = 10.8.0.2/24\n[Peer]\nPublicKey = b\n\
                    AllowedIPs = 10.8.0.1/24, 192.168.50.7, fd00::1/64\n[Peer]\nPublicKey = c\nAllowedIPs = 172.16.5.4/0\n";
        let cfg = parse(conf, |_| unreachable!()).unwrap();
        assert_eq!(nets(&cfg), ["10.8.0.0/24", "192.168.50.7/32", "fd00::/64", "0.0.0.0/0"]);
        // `wg` gets what the file says: it clears them itself.
        let written = "AllowedIPs = 10.8.0.1/24, 192.168.50.7, fd00::1/64\n";
        assert!(cfg.setconf.contains(written), "{}", cfg.setconf);
        for bad in ["10.8.0.0/33", "10.8.0/24", "vpn.example/24", "10.8.0.0/"] {
            let conf = format!("[Interface]\nPrivateKey = a\nAddress = 10.8.0.2\n[Peer]\nAllowedIPs = {bad}\n");
            assert!(parse(&conf, |_| unreachable!()).unwrap_err().contains(bad), "{bad}");
        }
    }

    #[test]
    fn rejects_incomplete_configs() {
        let no_peer = "[Interface]\nPrivateKey = a\nAddress = 10.0.0.2\n";
        assert!(parse(no_peer, |_| unreachable!()).unwrap_err().contains("[Peer]"));
        let no_addr = "[Interface]\nPrivateKey = a\n[Peer]\nPublicKey = b\n";
        assert!(parse(no_addr, |_| unreachable!()).unwrap_err().contains("Address"));
        assert!(parse("PrivateKey = a", |_| unreachable!()).is_err());
        let ep = "[Interface]\nPrivateKey = a\nAddress = 10.0.0.2\n[Peer]\nEndpoint = nope:1\n";
        assert!(parse(ep, |_| Err("no DNS".into())).unwrap_err().contains("no DNS"));
    }
}
