//! Host side of the Cefiro Terminal gateway micro-VM (macOS, Apple silicon).
//!
//! - [`image`]: kernel, root filesystem and gvproxy on the Mac.
//! - [`daemon`]: keeps the VM running in the background for the app.
//! - [`vpn`]: WireGuard and OpenVPN configurations → `gw_up` requests.
//! - [`saml`]: single sign-on in the Mac's browser (FortiGate, Cisco).
//! - [`bridge`]: the agent's control protocol over any stream (vsock here,
//!   pipes in tests), the control socket and SOCKS5 servers; `identity`
//!   (macOS) tells Cefiro Terminal's own code from other programs on it.
//! - `vm` and `sign` (macOS only): Virtualization.framework and the
//!   entitlement it needs.
//!
//! Cefiro Terminal runs the daemon as `cefiro-terminal --vmd`; the `cefiro-terminal-vmm` binary of this
//! crate is a stand-alone launcher for testing.

// Off macOS only the protocol pieces and their tests are built.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]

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

pub mod bridge;
pub mod daemon;
#[cfg(target_os = "macos")]
pub mod identity;
pub mod image;
pub mod saml;
#[cfg(target_os = "macos")]
pub mod sign;
#[cfg(target_os = "macos")]
pub mod vm;
pub mod vpn;
