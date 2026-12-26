//! Split tunnelling and resolver rules of one gateway, as `gw_up` carries
//! them (`routing`). They only decide what the agent does inside that
//! gateway's network namespace: the Mac's own routes and DNS settings are
//! never touched, and two gateways may claim the same networks or domains
//! (each one reaches its own).
//!
//! - [`Routing::routes`]: the networks assigned to the tunnel. Empty: every
//!   destination. A destination outside them is refused, or with
//!   [`Routing::direct`] leaves through the Mac's network instead.
//! - [`Routing::dns`]: names under a domain are resolved by its servers
//!   (through the tunnel), or by the tunnel's DNS servers when it names none.
//!   With `direct`, other names are resolved by the Mac's DNS.
//! - [`Routing::search`]: search domains added to the ones the VPN gives.
//!
//! Traffic assigned to the tunnel never leaves any other way: if the tunnel
//! is down, it fails.

use crate::{Field, Invalid, is_false};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// One resolver rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DnsRule {
    /// `corp.example`: that name and every name below it.
    pub domain: String,
    /// The servers that resolve them; empty: the tunnel's.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub servers: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Routing {
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<String>,
    #[serde(skip_serializing_if = "is_false")]
    pub direct: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dns: Vec<DnsRule>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub search: Vec<String>,
}

/// A network: an address and its prefix length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    pub addr: IpAddr,
    pub len: u8,
}

impl Net {
    pub fn parse(text: &str) -> Option<Net> {
        let (addr, len) = match text.split_once('/') {
            Some((a, l)) => (a, Some(l)),
            None => (text, None),
        };
        let addr: IpAddr = addr.trim().parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let len = match len {
            Some(l) => l.trim().parse::<u8>().ok().filter(|l| *l <= max)?,
            None => max,
        };
        Some(Net { addr, len })
    }

    /// Whether `ip` is in the network. An IPv4-mapped address
    /// (`::ffff:10.1.2.3`) is the IPv4 one, which is what a connection to it
    /// sends, and so is an IPv4-mapped network (`::ffff:10.0.0.0/104`).
    pub fn contains(&self, ip: IpAddr) -> bool {
        let (net, ip) = (self.canonical().masked(), ip.to_canonical());
        net.addr.is_ipv4() == ip.is_ipv4() && Net { addr: ip, len: net.len }.masked().addr == net.addr
    }

    /// The network without its host bits: `10.8.0.1/24` is `10.8.0.0/24`.
    /// A route needs it this way: the kernel refuses an IPv4 one with them.
    pub fn masked(&self) -> Net {
        let addr = match self.addr {
            IpAddr::V4(a) => {
                let host_bits = 32u32.saturating_sub(self.len.into());
                IpAddr::V4((u32::from(a) & u32::MAX.checked_shl(host_bits).unwrap_or(0)).into())
            }
            IpAddr::V6(a) => {
                let host_bits = 128u32.saturating_sub(self.len.into());
                IpAddr::V6((u128::from(a) & u128::MAX.checked_shl(host_bits).unwrap_or(0)).into())
            }
        };
        Net { addr, len: self.len }
    }

    /// An IPv4-mapped network as the IPv4 one it stands for.
    fn canonical(&self) -> Net {
        match self.addr {
            IpAddr::V6(a) if self.len >= 96 => match a.to_ipv4_mapped() {
                Some(v4) => Net {
                    addr: IpAddr::V4(v4),
                    len: self.len - 96,
                },
                None => *self,
            },
            _ => *self,
        }
    }
}

/// `10.8.0.0/24`, with the prefix length always.
impl std::fmt::Display for Net {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

/// Whether `name` is a valid domain (`corp.example`, letters, digits and
/// hyphens in labels of up to 63 characters).
fn domain_ok(name: &str) -> bool {
    let name = name.trim_end_matches('.');
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
        })
}

/// `name` in lower case without its final dot.
fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

impl Routing {
    pub fn is_default(&self) -> bool {
        *self == Routing::default()
    }

    /// The settings as the gateway editor takes them: networks separated by
    /// commas, spaces or lines; rules separated by `;` or lines
    /// (`corp.example = 10.0.0.53, 10.0.0.54`, or `corp.example` for the
    /// tunnel's DNS); search domains separated by commas or spaces.
    pub fn parse(routes: &str, direct: bool, dns: &str, search: &str) -> Result<Routing, Invalid> {
        let routes = crate::ipsec::parse_networks(routes);
        let mut rules = Vec::new();
        for line in dns
            .lines()
            .map(str::trim)
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
            .flat_map(|l| l.split(';'))
            .map(str::trim)
            .filter(|l| !l.is_empty())
        {
            let (domain, servers) = match line.split_once('=') {
                Some((d, s)) => (d.trim(), s),
                None => (line, ""),
            };
            rules.push(DnsRule {
                domain: normalize(domain),
                servers: servers
                    .split([',', ' ', '\t'])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(String::from)
                    .collect(),
            });
        }
        let search = search
            .split([',', ' ', ';', '\n'])
            .map(normalize)
            .filter(|s| !s.is_empty())
            .collect();
        let r = Routing {
            routes,
            direct,
            dns: rules,
            search,
        };
        r.check()?;
        Ok(r)
    }

    /// The text of [`Routing::parse`]'s rules.
    pub fn dns_text(&self) -> String {
        self.dns
            .iter()
            .map(|r| {
                if r.servers.is_empty() {
                    r.domain.clone()
                } else {
                    format!("{} = {}", r.domain, r.servers.join(", "))
                }
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// What is wrong with the settings, if anything (the agent checks them
    /// again before using them).
    pub fn check(&self) -> Result<(), Invalid> {
        for net in &self.routes {
            if Net::parse(net).is_none() {
                return Err(Invalid::new(
                    Field::Routes,
                    msg!("invalid network in the routes: {net}"),
                ));
            }
        }
        if self.direct && self.routes.is_empty() {
            return Err(Invalid::new(
                Field::Routes,
                msg!("list the networks that go through the tunnel before letting the rest go direct"),
            ));
        }
        if self.routes.len() > 256 || self.dns.len() > 64 || self.search.len() > 16 {
            return Err(Invalid::new(Field::Routes, msg!("too many routing rules")));
        }
        for rule in &self.dns {
            if !domain_ok(&rule.domain) {
                let domain = &rule.domain;
                return Err(Invalid::new(
                    Field::DnsRules,
                    msg!("invalid domain in the DNS rules: {domain}"),
                ));
            }
            for s in &rule.servers {
                if s.parse::<IpAddr>().is_err() {
                    return Err(Invalid::new(
                        Field::DnsRules,
                        msg!("invalid DNS server in the DNS rules: {s}"),
                    ));
                }
            }
        }
        for s in &self.search {
            if !domain_ok(s) {
                return Err(Invalid::new(Field::Search, msg!("invalid search domain: {s}")));
            }
        }
        Ok(())
    }

    /// The networks assigned to the tunnel (all, when empty).
    pub fn nets(&self) -> Vec<Net> {
        self.routes.iter().filter_map(|n| Net::parse(n)).collect()
    }

    /// Whether `ip` is assigned to the tunnel.
    pub fn in_tunnel(&self, ip: IpAddr) -> bool {
        self.routes.is_empty() || self.nets().iter().any(|n| n.contains(ip))
    }

    /// The most specific rule for `name`, if one covers it.
    pub fn rule_for(&self, name: &str) -> Option<&DnsRule> {
        let name = normalize(name);
        self.dns
            .iter()
            .filter_map(|r| {
                let dom = normalize(&r.domain);
                (!dom.is_empty() && (name == dom || name.ends_with(&format!(".{dom}")))).then_some((dom.len(), r))
            })
            .max_by_key(|(len, _)| *len)
            .map(|(_, r)| r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn networks() {
        let n = Net::parse("10.20.0.0/16").unwrap();
        assert!(n.contains("10.20.3.4".parse().unwrap()));
        assert!(!n.contains("10.21.0.1".parse().unwrap()));
        assert!(!n.contains("::1".parse().unwrap()));
        assert!(Net::parse("0.0.0.0/0").unwrap().contains("8.8.8.8".parse().unwrap()));
        assert!(Net::parse("fd00::/8").unwrap().contains("fd12::1".parse().unwrap()));
        assert_eq!(Net::parse("10.0.0.1").unwrap().len, 32);
        assert!(Net::parse("10.0.0.0/33").is_none());
        assert!(Net::parse("10.0.0.0/").is_none());
        assert!(Net::parse("corp").is_none());
        // Host bits don't change what a network holds.
        let with_host_bits = Net::parse("10.20.9.9/16").unwrap();
        assert!(with_host_bits.contains("10.20.3.4".parse().unwrap()));
    }

    /// A connection to `::ffff:10.20.3.4` goes to 10.20.3.4: it is in the
    /// networks that address is in, and in no other.
    #[test]
    fn ipv4_mapped_addresses_are_ipv4() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let n = Net::parse("10.20.0.0/16").unwrap();
        assert!(n.contains(ip("::ffff:10.20.3.4")));
        assert!(!n.contains(ip("::ffff:10.21.0.1")));
        let mapped = Net::parse("::ffff:10.20.0.0/112").unwrap();
        assert!(mapped.contains(ip("10.20.3.4")) && mapped.contains(ip("::ffff:10.20.3.4")));
        assert!(!mapped.contains(ip("10.21.0.1")) && !mapped.contains(ip("fd00::1")));
        // All of IPv6 is not IPv4.
        let all6 = Net::parse("::/0").unwrap();
        assert!(all6.contains(ip("2001:db8::1")));
        assert!(!all6.contains(ip("::ffff:8.8.8.8")) && !all6.contains(ip("8.8.8.8")));
        let r = Routing::parse("10.0.0.0/8", true, "", "").unwrap();
        assert!(r.in_tunnel(ip("::ffff:10.1.2.3")));
        assert!(!r.in_tunnel(ip("::ffff:8.8.8.8")));
    }

    #[test]
    fn networks_without_host_bits() {
        let masked = |s: &str| Net::parse(s).unwrap().masked().to_string();
        assert_eq!(masked("10.8.0.1/24"), "10.8.0.0/24");
        assert_eq!(masked("10.8.0.0/24"), "10.8.0.0/24");
        assert_eq!(masked("192.168.50.7"), "192.168.50.7/32");
        assert_eq!(masked("203.0.113.9/0"), "0.0.0.0/0");
        assert_eq!(masked("10.255.255.255/31"), "10.255.255.254/31");
        assert_eq!(masked("fd00::1/64"), "fd00::/64");
        assert_eq!(masked("fd00::1"), "fd00::1/128");
        assert_eq!(masked("2001:db8::1/0"), "::/0");
    }

    #[test]
    fn parses_what_the_editor_shows() {
        let r = Routing::parse(
            "10.0.0.0/8, 192.168.1.0/24\nfd00::/8",
            true,
            "Corp.Example. = 10.0.0.53, 10.0.0.54\nlab.corp.example\n# comment",
            "corp.example lab.example",
        )
        .unwrap();
        assert_eq!(r.routes, ["10.0.0.0/8", "192.168.1.0/24", "fd00::/8"]);
        assert_eq!(r.dns[0].domain, "corp.example");
        assert_eq!(r.dns[0].servers, ["10.0.0.53", "10.0.0.54"]);
        assert!(r.dns[1].servers.is_empty());
        assert_eq!(r.search, ["corp.example", "lab.example"]);
        assert_eq!(r.dns_text(), "corp.example = 10.0.0.53, 10.0.0.54; lab.corp.example");
        let one_line = Routing::parse("", false, "corp.example = 10.0.0.53; lab.example", "").unwrap();
        assert_eq!(one_line.dns.len(), 2);
        assert_eq!(
            Routing::parse("", false, &r.dns_text(), "").unwrap().dns,
            r.dns,
            "the text round-trips"
        );
        assert!(r.in_tunnel("10.1.2.3".parse().unwrap()));
        assert!(!r.in_tunnel("8.8.8.8".parse().unwrap()));
        assert!(Routing::default().in_tunnel("8.8.8.8".parse().unwrap()));
        // The most specific rule wins; other names have none.
        assert_eq!(r.rule_for("db.lab.corp.example").unwrap().domain, "lab.corp.example");
        assert_eq!(r.rule_for("www.corp.example.").unwrap().domain, "corp.example");
        assert_eq!(r.rule_for("corp.example").unwrap().domain, "corp.example");
        assert!(r.rule_for("notcorp.example").is_none());
        assert!(Routing::parse("", false, "", "").unwrap().is_default());
    }

    #[test]
    fn errors_name_their_field() {
        let field = |r: Result<Routing, Invalid>| r.unwrap_err().field;
        assert_eq!(field(Routing::parse("10.0.0.0/40", false, "", "")), Field::Routes);
        assert_eq!(field(Routing::parse("", true, "", "")), Field::Routes);
        assert_eq!(field(Routing::parse("", false, "bad_domain-.x", "")), Field::DnsRules);
        assert_eq!(
            field(Routing::parse("", false, "corp = 10.0.0.300", "")),
            Field::DnsRules
        );
        assert_eq!(field(Routing::parse("", false, "", "a..b")), Field::Search);
    }

    #[test]
    fn comments_cover_the_whole_line_and_rule_for_normalizes_domains() {
        let r = Routing::parse(
            "",
            false,
            "# comment; ignored.example = 10.0.0.1\n  # another; also.ignored\ncorp.example = 10.0.0.53; lab.example",
            "",
        )
        .unwrap();
        assert_eq!(r.dns.len(), 2);
        assert!(r.rule_for("ignored.example").is_none());
        assert!(r.rule_for("also.ignored").is_none());
        assert_eq!(r.rule_for("db.corp.example").unwrap().domain, "corp.example");
        assert_eq!(r.rule_for("lab.example").unwrap().domain, "lab.example");

        // Rules deserialized directly via serde may carry uppercase letters or trailing dots.
        let loaded: Routing = serde_json::from_str(
            r#"{"dns":[{"domain":"Corp.Example.","servers":["10.0.0.53"]},{"domain":"Lab.Corp.Example.","servers":["10.0.0.54"]}]}"#,
        )
        .unwrap();
        assert_eq!(loaded.rule_for("corp.example").unwrap().servers, ["10.0.0.53"]);
        assert_eq!(loaded.rule_for("www.CORP.example.").unwrap().servers, ["10.0.0.53"]);
        assert_eq!(loaded.rule_for("db.lab.corp.example").unwrap().servers, ["10.0.0.54"]);
        assert!(loaded.rule_for("other.example").is_none());
    }
}
