<h1 align="center">
  <img src="assets/icon.svg" alt="Cefiro Terminal icon" width="96" height="96">
  <br>Cefiro Terminal
</h1>

<p align="center">
  The native macOS terminal for managing all your machines from a single window.
</p>

<p align="center">
  <a href="https://github.com/Cefiro-Labs/cefiro-terminal/actions/workflows/macos.yml"><img src="https://img.shields.io/github/actions/workflow/status/Cefiro-Labs/cefiro-terminal/macos.yml?branch=main&style=flat&logo=githubactions&logoColor=white&label=CI" alt="CI"></a>
  <a href="https://github.com/Cefiro-Labs/cefiro-terminal/releases/latest"><img src="https://img.shields.io/github/v/release/Cefiro-Labs/cefiro-terminal?style=flat&logo=github&color=2563EB" alt="Latest release"></a>
  <a href="https://github.com/Cefiro-Labs/cefiro-terminal/releases"><img src="https://img.shields.io/github/downloads/Cefiro-Labs/cefiro-terminal/total?style=flat&logo=github&color=4F46E5" alt="Downloads"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/Cefiro-Labs/cefiro-terminal?style=flat&color=0F766E" alt="License"></a>
  <img src="https://img.shields.io/badge/Rust-2024-DEA584?style=flat&logo=rust&logoColor=white" alt="Rust 2024">
  <img src="https://img.shields.io/badge/macOS-13%2B%20Apple%20Silicon-18181B?style=flat&logo=apple&logoColor=white" alt="macOS 13+ Apple Silicon">
  <a href="https://www.bestpractices.dev/projects/18410"><img src="https://www.bestpractices.dev/projects/18410/badge" alt="OpenSSF Best Practices"></a>
</p>

<p align="center">
  <a href="https://terminal.cefiro.io">Website</a>
  ·
  <a href="#about">About</a>
  ·
  <a href="#download">Download</a>
  ·
  <a href="docs/manual.md">Manual</a>
  ·
  <a href="#building">Building</a>
</p>

<p align="center">
  <img src="docs/images/cefiro-terminal.png" alt="Cefiro Terminal with an SSH session on web-01 through a bastion, and the connections sidebar" width="900">
</p>

## About

Cefiro Terminal is a native macOS terminal written in Rust. It brings the local shell, SSH,
remote desktop and your Proxmox and TrueNAS servers together as tabs in one window, with
every connection saved in your sidebar.

Each connection can go out through a **gateway**: a proxy, an SSH jump host, or a **VPN that
runs isolated in a Linux micro-VM**. You can keep several clients' VPNs open at once, even
when their subnets overlap, without touching the Mac's network.

## Features

|  |  |
|---|---|
| **Terminal** | Tabs, splits and windows, 34 themes (20 with animated backgrounds), search, links, Kitty images and zsh, bash and fish integration. |
| **SSH and SFTP** | Keys, agent, certificates, ProxyJump, port forwarding and X11, with an SFTP panel over the same connection. |
| **Remote desktop** | RDP and VNC in another tab, with clipboard and, over RDP, sound and shared drives. |
| **Proxmox VE and TrueNAS** | A dashboard of your virtual machines and containers (and TrueNAS apps), with their consoles and power actions. |
| **Gateways and VPNs** | WireGuard, OpenVPN, AnyConnect, GlobalProtect, Fortinet, IPsec and more, each isolated in the micro-VM. |
| **And also** | Telnet, serial port, Zmodem, startup scripts, passwords in the Keychain and automatic updates. |

## Download

Download the `.dmg` from the [latest release](https://github.com/Cefiro-Labs/cefiro-terminal/releases/latest)
and drag **Cefiro Terminal.app** to Applications. Requires macOS 13 or later on Apple silicon.
The app checks GitHub for updates.

> [!NOTE]
> If you tried Rusty, install Cefiro Terminal separately. Your Rusty profiles and passwords stay where they were. See the [v0.4.0 migration notes](docs/releases/v0.4.0.md).

## Manual

The [manual](docs/manual.md) covers every feature in detail: shortcuts, profiles
and folders, gateways and VPNs, each protocol, SFTP and settings.

## Building

```bash
cargo run --release   # run
cargo test            # tests
scripts/bundle.sh     # build dist/Cefiro Terminal.app
```

The code's architecture and conventions are in [AGENTS.md](AGENTS.md); the gateways'
micro-VM is described in [vm/README.md](vm/README.md).

## Contributing & Security

Issues and pull requests are welcome: see [CONTRIBUTING.md](CONTRIBUTING.md) for testing and submission requirements, and [CHANGELOG.md](CHANGELOG.md) for release notes. To report a security vulnerability privately, follow [SECURITY.md](SECURITY.md).

## License

Cefiro Terminal is distributed under the [Apache License 2.0](LICENSE). The micro-VM includes
software under other licenses (the GPL-2.0 Linux kernel and Ubuntu packages); its source code
is published with each release. More details in the [manual](docs/manual.md#license).
