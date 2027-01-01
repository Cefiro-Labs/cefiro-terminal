//! Destination identity shared by layouts, editor checkouts and credentials.
//! Fingerprints contain no display names or proxy passwords. Account identity
//! omits the guest of a linked server, but includes the way to reach it.
use crate::{
    gateway::GatewayKind,
    profiles::{Launch, Store},
    ssh::SshTarget,
    ssh_config::SshConfig,
};
use serde_json::json;
use sha2::{Digest, Sha256};

pub fn fingerprint(value: &impl serde::Serialize) -> String {
    let bytes = serde_json::to_vec(value).expect("serializable route");
    format!(
        "v2:{}",
        Sha256::digest(bytes)
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    )
}

fn proxy(p: &crate::proxy::Proxy) -> crate::proxy::Proxy {
    crate::proxy::Proxy {
        keychain_id: None,
        ..p.without_password()
    }
}

pub fn jumps(spec: &str, cfg: &SshConfig) -> String {
    let mut next = spec.to_owned();
    let mut chain = Vec::new();
    for _ in 0..=8 {
        let parts: Vec<_> = next.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
        let Some((last, earlier)) = parts.split_last() else {
            break;
        };
        let t = SshTarget::resolve_one(last, cfg);
        chain.push((t.host, t.port, t.user, proxy(&t.proxy)));
        next = if earlier.is_empty() {
            t.proxy_jump.unwrap_or_default()
        } else {
            earlier.join(",")
        };
    }
    fingerprint(&(spec, chain))
}

fn account(l: &Launch) -> String {
    let hops = l.gateway().map(|g| {
        g.hops()
            .into_iter()
            .map(|h| {
                let kind = match &h.kind {
                    GatewayKind::Proxy { proxy: p } => json!(proxy(p)),
                    kind => json!(kind),
                };
                (&h.id, kind, &h.routing, &h.jump_route)
            })
            .collect::<Vec<_>>()
    });
    let endpoint = match l {
        Launch::Local(o) => json!(o),
        Launch::Serial { device, baud, options } => json!([device, baud, options.usb]),
        Launch::Telnet { host, port, .. } => json!([host, port]),
        Launch::Ssh(t) => json!([t.host, t.port, t.user, t.proxy_jump, t.jump_route, proxy(&t.proxy)]),
        Launch::Rdp(t) => json!([t.host, t.port, t.user, t.domain]),
        Launch::Vnc(t) => json!([
            t.host,
            t.port,
            t.user,
            t.options.ssh_tunnel,
            t.options.ssh_user,
            t.tunnel_route
        ]),
        Launch::Proxmox(t) => json!([t.host, t.port, t.user, t.auth, t.fallback_hosts]),
        Launch::TrueNas(t) | Launch::Unraid(t) => json!([t.host, t.port, t.user, t.auth, t.ssh_port]),
    };
    fingerprint(&(format!("{:?}", l.tag()), endpoint, hops))
}

pub fn route(l: &Launch) -> String {
    let resource = match l {
        Launch::Proxmox(t) => json!([t.mode, t.server_id, t.node, t.resource, t.vmid, t.console]),
        Launch::TrueNas(t) | Launch::Unraid(t) => json!([
            t.mode,
            t.server_id,
            t.resource,
            t.resource_id,
            t.machine,
            t.service,
            t.console
        ]),
        _ => serde_json::Value::Null,
    };
    fingerprint(&(account(l), resource))
}

pub fn owns(store: &Store, id: &str, l: &Launch, cfg: &SshConfig, requires_saved: bool) -> bool {
    let Some(p) = store.profiles.iter().find(|p| p.id == id) else {
        return false;
    };
    if requires_saved && !p.kind.keeps_password() {
        return false;
    }
    let current = store.launch(p, cfg);
    let server = |l: &Launch| match l {
        Launch::Proxmox(t) => t.server_id.clone(),
        Launch::TrueNas(t) | Launch::Unraid(t) => t.server_id.clone(),
        _ => None,
    };
    if server(l).is_some_and(|s| s != id || server(&current).as_deref() != Some(id)) {
        return false;
    }
    !current
        .gateway()
        .is_some_and(|g| g.hops().iter().any(|h| h.problem().is_some()))
        && account(l) == account(&current)
}

pub async fn saved(id: Option<String>, l: Launch) -> Option<String> {
    let id = id?;
    tokio::task::spawn_blocking(move || {
        let cfg = SshConfig::load_default();
        crate::keychain::try_get_for(&id, |s| owns(s, &id, &l, &cfg, true))
            .ok()
            .flatten()
    })
    .await
    .ok()
    .flatten()
}

pub fn remember(id: &str, l: Launch, secret: &str, previous: Option<&str>) {
    let cfg = SshConfig::load_default();
    if let Err(e) = crate::keychain::replace_for(id, previous, Some(secret), |s| owns(s, id, &l, &cfg, true)) {
        eprintln!("cefiro-terminal: {e}");
    }
}
pub fn refused(id: &str, l: Launch, secret: &str) {
    let cfg = SshConfig::load_default();
    let _ = crate::keychain::replace_for(id, Some(secret), None, |s| owns(s, id, &l, &cfg, true));
}

#[cfg(test)]
pub fn fixture(id: &str, l: Launch) {
    use crate::profiles::{Profile, ProfileKind};
    let mut p = Profile::new_ssh(None, "test");
    p.id = id.into();
    p.kind = match l {
        Launch::Proxmox(t) => ProfileKind::Proxmox {
            mode: t.mode,
            host: t.host,
            port: t.port,
            fallback_hosts: t.fallback_hosts,
            server_id: t.server_id,
            node: t.node,
            resource: t.resource,
            vmid: t.vmid,
            console: t.console,
            auto_start: t.auto_start,
            auth: t.auth,
            user: t.user,
            save_password: true,
            vnc_options: t.vnc_options,
        },
        Launch::TrueNas(t) => ProfileKind::TrueNas {
            mode: t.mode,
            host: t.host,
            port: t.port,
            server_id: t.server_id,
            resource: t.resource,
            machine: t.machine,
            service: t.service,
            console: t.console,
            auto_start: t.auto_start,
            auth: t.auth,
            user: t.user,
            save_password: true,
            vnc_options: t.vnc_options,
        },
        Launch::Vnc(t) => ProfileKind::Vnc {
            host: t.host,
            port: t.port,
            user: t.user,
            save_password: true,
            options: t.options,
        },
        _ => unreachable!(),
    };
    Store::edit(|s| {
        s.upsert(p);
        Ok(())
    })
    .unwrap();
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn old_desktops_cannot_change_replaced_credentials() {
        let _dir = crate::profiles::test_dir::fresh("route");
        let id = "desktop";
        let target = |host: &str| {
            Launch::Vnc(crate::vnc_client::VncTarget {
                host: host.into(),
                port: 5900,
                keychain_id: Some(id.into()),
                ..Default::default()
            })
        };
        let a = target("a");
        fixture(id, a.clone());
        crate::keychain::set(id, "first");
        crate::keychain::set(id, "newer");
        refused(id, a.clone(), "first");
        assert_eq!(crate::keychain::get(id).as_deref(), Some("newer"));
        fixture(id, target("b"));
        assert!(!owns(&Store::load().unwrap(), id, &a, &Default::default(), true));
        refused(id, a.clone(), "newer");
        remember(id, a.clone(), "wrong", Some("newer"));
        assert_eq!(crate::keychain::get(id).as_deref(), Some("newer"));
        Store::delete_profile(id).unwrap();
        assert!(!owns(&Store::load().unwrap(), id, &a, &Default::default(), true));
    }
    #[test]
    fn proxy_password_and_display_name_do_not_change_routes() {
        let mut t = SshTarget {
            host: "host".into(),
            ..Default::default()
        };
        t.proxy.kind = crate::proxy::ProxyKind::Http;
        t.proxy.value = "user:one@proxy:80".into();
        let before = route(&Launch::Ssh(t.clone()));
        t.alias = Some("renamed".into());
        t.proxy.value = "user:two@proxy:80".into();
        assert_eq!(before, route(&Launch::Ssh(t)));
    }
}
