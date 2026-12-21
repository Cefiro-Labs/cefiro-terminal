//! `cefiro-terminal-vm-agent`: the only program of the gateway micro-VM besides the VPN clients.
//!
//! Run by the kernel as PID 1 (`init=/sbin/cefiro-terminal-vm-agent`), it prepares the
//! filesystem and the uplink, then serves the control protocol (`proto`) on
//! vsock port 1024. Each gateway is a network namespace whose only way out is
//! its VPN tunnel (`gateway`). Sub-commands:
//!
//! - `serve --listen tcp:ADDR|vsock:PORT`: only the control server (tests).
//! - `nsrun NETNS -- ARGV…`: runs a VPN client inside a gateway (`nsrun`).
//! - `ovpn-up`: OpenVPN `--up` hook that writes the pushed DNS servers.
//! - `ovpn-route-up`: OpenVPN `--route-up` hook that marks the tunnel up.
//! - `vpnc-script`, `ipsec-run DIR`, `ipsec-updown`: openconnect's script and
//!   strongSwan's runner and updown hook (`clients`).

/// A message for the user, in English. Cefiro Terminal shows it in the language of its
/// interface: each text in `msg!` has its translations in Cefiro Terminal's
/// `locales/vm/`, and the app finds them in the logs and answers it shows
/// (`src/vm_text.rs`), so a log follows a change of language. Like `format!`,
/// but placeholders are plain `{}` or `{name}` (format a value first, never
/// with `{:?}` or `{:.1}`), and the text needs words besides them: join
/// pieces such as `"{}: {}"` with `format!`.
macro_rules! msg {
    ($($arg:tt)+) => {
        format!($($arg)+)
    };
}

#[cfg(target_os = "linux")]
mod clients;
#[cfg(target_os = "linux")]
mod dns;
#[cfg(target_os = "linux")]
mod gateway;
#[cfg(target_os = "linux")]
mod init;
#[cfg(target_os = "linux")]
mod nsrun;
#[cfg(target_os = "linux")]
mod proto;
#[cfg(target_os = "linux")]
mod server;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod stats;
#[cfg(target_os = "linux")]
mod util;
#[cfg(target_os = "linux")]
mod wg;

use std::process::ExitCode;

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    eprintln!("cefiro-terminal-vm-agent only runs inside the VM (Linux)");
    ExitCode::FAILURE
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // Subcommands first: `ipsec-run` is PID 1 of its gateway's PID namespace.
    let result = match args.first().map(String::as_str) {
        Some("serve") => serve(&args[1..]),
        Some("nsrun") => nsrun::run(&args[1..]),
        Some("ovpn-up") => nsrun::ovpn_up(),
        Some("ovpn-route-up") => nsrun::ovpn_route_up(),
        Some("ovpn-down") => nsrun::ovpn_down(),
        Some("ppp-up") => clients::ppp_up(),
        Some("ppp-down") => clients::ppp_down(),
        Some("vpnc-script") => clients::vpnc_script(),
        Some("ipsec-run") => clients::ipsec_run(&args[1..]),
        Some("ipsec-updown") => clients::ipsec_updown(),
        // openconnect's `--external-browser`: run with the login URL.
        Some(url) if url.starts_with("https://") && args.len() == 1 => clients::saml_browser(url),
        Some("--version") => {
            println!("cefiro-terminal-vm-agent {}", env!("CARGO_PKG_VERSION"));
            Ok(())
        }
        _ if std::process::id() == 1 => init::run_as_init(),
        _ => Err("usage: cefiro-terminal-vm-agent serve --listen tcp:ADDR|vsock:PORT | nsrun NETNS -- COMMAND…".into()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("cefiro-terminal-vm-agent: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(target_os = "linux")]
fn serve(args: &[String]) -> Result<(), String> {
    let mut listen = None;
    let mut uplink = "eth0".to_string();
    let mut allow_exec = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--listen" => listen = it.next().cloned(),
            "--uplink" => uplink = it.next().cloned().ok_or("--uplink needs a value")?,
            "--allow-exec" => allow_exec = true,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let listen = listen.ok_or("--listen is missing")?;
    gateway::set_uplink(&uplink);
    server::set_allow_exec(allow_exec);
    server::serve(&listen)
}
