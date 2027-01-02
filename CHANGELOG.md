# Changelog

All notable changes to **Cefiro Terminal** are documented here. Detailed release notes for every version live in [`docs/releases/`](docs/releases/) and on [GitHub Releases](https://github.com/Cefiro-Labs/cefiro-terminal/releases). Security-relevant fixes are explicitly called out in each release entry.

## [v0.5.5] — 2027-01-02

- Stronger SFTP edit recovery and cancellable bulk deletion, conflict-safe snippets and settings, accent-insensitive sidebar search, and improved text contrast across themes.
- **Safety / security fixes:** bind saved credentials, copied profiles, SFTP recovery and saved layouts to the full resolved route; support macOS Keychain storage for secret login-script replies and exclude scripts from exports by default; confirm physical `Ctrl+Alt+Del` shortcuts; and stop oversized remote clipboard paste offers before sending the paste shortcut. See [the full release notes](docs/releases/v0.5.5.md).

## [v0.5.4] — 2026-12-30

- Manage Unraid VMs and Docker containers from a dashboard. Open VM consoles, container shells, logs and the host shell over SSH.
- Typed paste on compatible VNC consoles now uses the selected VM keyboard layout. Caps Lock follows the Mac on RDP, SPICE and VNC servers that report its state.
- Tab titles stay the same size on hover. Point to the tab icon for connection details. See [the full release notes](docs/releases/v0.5.4.md).

## [v0.5.3] — 2026-12-26

- Safer `Ctrl+Alt+Del` confirmation and an on-screen key bar for VNC, RDP, SPICE, and Proxmox VE / TrueNAS consoles.
- Fixes from a second full codebase review: machines that turned back on after being shut down, SFTP menus acting on another folder, serial fitting typing into full-screen programs, and WireGuard gateways with several peers.
- **Safety / security fixes:** an imported OpenVPN profile could hide directives that run programs inside the gateway VM, and a tab left open could use the saved SSH password after its connection was changed to another server. See [`docs/releases/v0.5.3.md`](docs/releases/v0.5.3.md).

## [v0.5.2] — 2026-12-24

- TrueNAS VM displays open directly inside a terminal pane; cleaner interface across dialogs and panels. See [`docs/releases/v0.5.2.md`](docs/releases/v0.5.2.md).

## [v0.5.1] — 2026-12-22

- Full-pane serial consoles, automatic reconnection improvements, and fixes from a full codebase review (including SSH large-paste hangs and stability/safety issues). See [`docs/releases/v0.5.1.md`](docs/releases/v0.5.1.md).

## [v0.5.0] — 2026-12-21

- Command palette, resumable SFTP transfers, encrypted VNC, chained VPN gateways, and encrypted profile export/import across Macs.
- **Safety / security fixes:** fixed two SFTP bugs that could delete files unintentionally. See [`docs/releases/v0.5.0.md`](docs/releases/v0.5.0.md).

## [v0.4.1] — 2026-12-17

- Dock icon window restoration and crisp vector app icons. See [`docs/releases/v0.4.1.md`](docs/releases/v0.4.1.md).

## [v0.4.0] — 2026-12-17

- Renamed from Rusty to **Cefiro Terminal** with dedicated config (`~/.config/cefiro-terminal/`) and macOS Keychain service (`Cefiro Terminal`). See [`docs/releases/v0.4.0.md`](docs/releases/v0.4.0.md).

## [v0.3.3] — 2026-12-17

- Fixed **Check for Updates…** menu flow and refreshed app icon. See [`docs/releases/v0.3.3.md`](docs/releases/v0.3.3.md).

## [v0.3.2] — 2026-12-17

- Real-time gateway micro-VM CPU/memory monitoring, VM restart without losing VPN connections, and localized VM logs. See [`docs/releases/v0.3.2.md`](docs/releases/v0.3.2.md).

## [v0.3.1] — 2026-12-17

- Added TrueNAS SCALE dashboard integration (VMs, containers, apps, consoles, and system shell). See [`docs/releases/v0.3.1.md`](docs/releases/v0.3.1.md).

## [v0.3.0] — 2026-12-16

- Redesigned top bar and automatic updates over HTTPS with SHA-256, code signature, and version verification. See [`docs/releases/v0.3.0.md`](docs/releases/v0.3.0.md).

## [v0.2.0] — 2026-12-09

- Open-sourced under the [Apache License 2.0](LICENSE) with bundled third-party license notices and GPL source packages for the micro-VM. See [`docs/releases/v0.2.0.md`](docs/releases/v0.2.0.md).

## [v0.1.0] — 2026-12-08

- Initial public release: native macOS Rust terminal (`gpui` + `libghostty-vt`), SSH/SFTP, remote desktop, Proxmox VE, and isolated VPN gateways. See [`docs/releases/v0.1.0.md`](docs/releases/v0.1.0.md).
