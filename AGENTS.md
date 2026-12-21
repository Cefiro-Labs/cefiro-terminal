# AGENTS.md

Guide for AI agents (Claude Code, Codex, etc.) working in this repository.

## What it is

Cefiro Terminal is a native terminal for **macOS only**, written in Rust: tabs, splits and
windows with Local, SSH (with SFTP, forwards, ProxyJump, X11, agent), Telnet,
Serial, RDP, VNC, Proxmox VE and TrueNAS profiles. The UI uses `gpui` (Metal), terminal
emulation uses `libghostty-vt` and SSH uses `russh`/`russh-sftp`. The manual (`docs/manual.md`) describes all
user-facing features; read it before changing visible behavior. The README is only the
cover page (what it is, download, links and the `docs/images/cefiro-terminal.png` screenshot): short, with no feature detail.

## Commands

```bash
cargo run --release          # run in development
cargo build --release        # build
cargo test                   # all tests (includes SSH/SFTP, Telnet, Serial and VNC e2e on localhost)
cargo test <name>            # a single test
cargo fmt                    # format (rustfmt.toml: max_width = 120)
cargo clippy --release       # lint
scripts/build-icon.sh        # regenerates assets/CefiroTerminal.icns from assets/icon.svg
scripts/bundle.sh            # creates the ad-hoc signed dist/Cefiro Terminal.app
```

Optional tests (`#[ignore]`), against real servers:

```bash
CEFIRO_TERMINAL_SSHD_PORT=2222 CEFIRO_TERMINAL_SSHD_KEY=~/.ssh/clave CEFIRO_TERMINAL_SSHD_CA=ca.pub cargo test real_openssh -- --ignored
scripts/ssh-lab.sh up /tmp/ssh-lab   # disposable OpenSSH servers in Docker; source /tmp/ssh-lab/env, then `down`
CEFIRO_TERMINAL_RZSZ_BIN=~/.cargo/bin cargo test with_rzsz -- --ignored
CEFIRO_TERMINAL_RDP_SERVER="ruta/al/servidor cert.pem key.pem" cargo test against_ironrdp_server -- --ignored
CEFIRO_TERMINAL_XRDP_PORT=3389 cargo test against_xrdp -- --ignored   # docs/reviews/backlog/xrdp-test-server
CEFIRO_TERMINAL_TIGERVNC="15901 container" cargo test against_tigervnc -- --ignored   # docs/reviews/backlog/vnc-test-server
```

It only builds and runs on macOS (Metal, Keychain, `security-framework`, paths such as
`/System/Library/Fonts`). On Linux the app can be neither built nor tested.

## Architecture

A single binary crate (`src/main.rs` declares all modules). Edition 2024.

### General flow

1. `main.rs` loads settings, registers shortcuts and menus, and opens the windows (restoring the
   saved session).
2. `workspace.rs` is the content of a window: top bar (tabs and tools of the active
   pane with their menus), tree of split panes (with a title row per pane),
   status bar of the focused pane, sidebar, SFTP panel and modals. It also
   saves/restores the session.
3. Each pane is a `TerminalView` (or a remote desktop view) that draws a
   `Session`.
4. `session.rs` defines `Session`: a `vt::Terminal` (`libghostty-vt`) instance fed by a byte
   stream from some backend. Reader/writer threads talk to the UI through `flume`
   channels (`SessionEvent` towards the UI, `BackendMsg` towards the backend). The connection
   state is a `Link` (`AtomicU8`: `LINK_CONNECTING`, `LINK_UP`, `LINK_DOWN`) and, while
   it is down, a `DownInfo` (`Session::down_info()`) with the reason and what the
   backend is waiting for.
5. Each backend exposes `connect_session(...) -> Session`: `ssh.rs`, `telnet.rs`,
   `serial.rs`, `rdp_client.rs`, `vnc_client.rs` (and `connect_session_with_snapshot` in
   `proxmox.rs` and `truenas.rs`); the local shell (PTY with `portable-pty`) is in `session.rs`.
6. Async code (SSH, RDP, Proxmox, TrueNAS) runs on a global tokio runtime: `ssh::runtime()`. The rest
   uses `std::thread` threads.

### Modules

| Module | What it does |
|---|---|
| `main.rs` | Startup (command-line request, links from macOS), app menus (`app_menus`, which the command palette walks), system fonts |
| `cli.rs` | `--profile`/destination arguments and `ssh://`, `vnc://`, `rdp://` links, parsed strictly (no passwords, paths, queries or settings that run a program; bracketed IPv6); the socket a running app takes later launches' requests on; what a request opens (`resolve`) |
| `palette.rs` | Command palette (⇧⌘P): fuzzy search over tabs, panes, menu actions (`menu_actions` over `app_menus`, disabled as the menu bar shows them), Settings pages, gateways and snippets; gives the focus back on Escape |
| `workspace.rs` | Window: top bar and its menus (split, session «⋯», path, «Update» button, with text only if it does not squeeze the active tab), tabs, splits with title rows, status bar of the focused pane, welcome, modals (the update sheet and Settings › Updates, which Cefiro Terminal › Check for Updates… opens, wait for an editor to close: `open_update_sheet`, `open_updates_page`), save/restore session, restart to update (`restart_to_update`); open-session marks for the sidebar (`OpenSessions`); the command palette and snippet sheet entry points; the confirmation of link and command-line requests (`serve_requests`, `confirm_request`); only what had the keyboard gives it up when it closes (`leaves_no_focus`), and an open sheet keeps it (`focus_term`) |
| `workspace/quit.rs` | Quitting: the question and the full save, for ⌘Q (`quit`) and for the Dock, logout and shutdown, through an `applicationShouldTerminate:` added to gpui's delegate (`hook_terminate`). Quit with it, never with `cx.quit()` alone |
| `snippets.rs` / `snippets_dialog.rs` | Snippet library in `snippets.toml` (atomic writes that reload first) and its sheet; Insert goes through the pane's Safe Paste preview (`TerminalView::insert_text_with_preview`) and never adds a Return |
| `session_details.rs` | «Session details» sheet (⌘I) of a pane: destination, route from this Mac through its gateways, state, entry, folder and profile; copy address |
| `terminal_view.rs` | Draws a `Session`; keyboard, mouse (⌥-click at the prompt), scroll, search, links and where they really go, copy as text and HTML, programs' clipboard writes (OSC 52); incident band when the connection drops, remote desktop bar and its view-only mode; `PaneStatus` for the status bar |
| `vt/` | Safe Rust wrapper over `libghostty-vt` (C ABI 1.0, statically linked via `build.rs`): terminal, `RenderState`, incremental search (`Search::refresh`), selection, prompt clicks (OSC 133), clipboard-write policy (`ClipboardGate`), keyboard/mouse encoders and Kitty Graphics; `vt/html.rs` turns a selection into HTML for rich copy. Grid references are only valid under the lock they were taken with: to keep one, use a `TrackedRef`, tied to `Terminal::generation` |
| `session.rs` | `Session`, local PTY, events, reconnection (`Link` and `DownInfo`: why it dropped and what it waits for), Zmodem/scripts/log integration |
| `shell_integration.rs` | Automatic local shell integration (`zsh`, `bash`, `fish`) with OSC 7 and OSC 133 |
| `secure_input.rs` | Balanced macOS secure input (`EnableSecureEventInput`/`DisableSecureEventInput`), for terminals and focused masked fields |
| `keys.rs` | gpui keystrokes → terminal bytes (xterm, Option as Meta) |
| `ssh.rs` | russh client: authentication, known_hosts, certificates, ProxyJump, tokio runtime |
| `ssh_config.rs` | Minimal reader of `~/.ssh/config` (Host, wildcards, Include) |
| `ssh_keys.rs` / `ssh_keys_dialog.rs` | Generates Ed25519 keys and installs a public key in a server's `authorized_keys` over its open connection (like `ssh-copy-id`), and their sheet |
| `forward.rs` / `forwards_dialog.rs` | -L/-R/-D forwards (each one knows whether it comes from the connection or was added in the tab) and their live dialog |
| `proxy.rs` | SOCKS5, HTTP CONNECT and ProxyCommand; the password comes from the Keychain (`<owner>:proxy`, `Proxy::keychain_id`) when connecting |
| `conn_test.rs` | «Test connection» of the profile editor: route, connection and protocol greeting of the draft, without signing in, running scripts or opening devices |
| `gateway.rs` / `gateway_dialog.rs` | Gateways (proxy, SSH jump host or VPN in the micro-VM) that profiles and folders go out through; `connect()` gives the stream to each backend; `hops()`/`route_label()` give the route («VPN → Bastion»); known_hosts per gateway; editor with pages, route and, for a saved VPN, its logs |
| `vmd.rs` | VPN gateways: starts the `cefiro-terminal --vmd` daemon (`vm/vmm` crate), brings up the tunnel with the configuration from the Keychain and opens streams inside; states for the sidebar; restart the VM (`restart`) and its load (`stats`) |
| `vm_monitor.rs` | Monitoring section of Settings › VPN gateways: CPU and memory of the VM over the last minute (`VmMonitor`) and its two charts, only while the VM is running |
| `saml.rs` | SAML sign-in of VPN gateways in the Mac's browser (FortiGate, Cisco AnyConnect) |
| `logs_dialog.rs` | Logs of the gateway VM: one per tunnel with its state, and those of the daemon, the console and the network, in the interface language |
| `vm_text.rs` | Translates the VM messages (`msg!` of the agent and the daemon, in English) when displaying them: log lines, errors and the reason a tunnel dropped |
| `x11.rs` | X11 forwarding to XQuartz |
| `sftp_panel.rs` | Side SFTP panel that reuses the tab's SSH connection: header with close, path, actions, filter, selection bar and transfers pinned at the bottom with their host; queue, resuming after an interruption and local edits (`edits.rs`) with their conflict checks; `sftp_panel/session.rs`: the SFTP channel (when it ended or stalled) and names that aren't UTF-8; `sftp_panel/names.rs`: where a remote folder's files go on the Mac (clashing names) and the quarantine mark |
| `telnet.rs` | Telnet client (ECHO, SGA, NAWS, TERMINAL-TYPE) |
| `serial.rs` | Serial port (raw termios, custom rates), hex view, BREAK; `serial/usb.rs` (IOKit names and USB identity across replugs), `serial/modem.rs` (live CTS/DSR/DCD/RI, DTR/RTS changes), `serial/view.rs` (status-bar lines, Session details facts) |
| `serial_fit.rs` | Tells the shell behind a serial line (VM consoles of TrueNAS and Proxmox, serial ports) the size of the pane: which prompts are safe to type `stty` at, and once per host, size and connection (`Session::fit_serial_guest`, `TerminalView::schedule_fit`) |
| `rdp_client.rs` | RDP with IronRDP (TLS + NLA, sound, clipboard, drives), reconnection cookie and RDS redirection (`Continuity`); certificate fingerprints of RDP and VNC (`KeyStore`); `rdp_client/clipboard.rs`: the clipboard, what may cross and the limits on channel messages; `rdp_client/uplink.rs`: what waits to go to the server, in order, while the session goes on |
| `vnc_client.rs` | VNC with vnc-rs (VNC or ARD password), its clipboard, SSH tunnel and how much of the route is encrypted; `vnc_client/vencrypt.rs`: VeNCrypt (TLS with TOFU) in front of vnc-rs |
| `proxmox.rs` / `proxmox_view.rs` | Proxmox VE: API, noVNC and `termproxy` consoles, TOFU per gateway; tickets reused in memory (`TICKETS`, `sign_out`) with 2FA, and changes sent only once; server/cluster Dashboard with pinned filters, consoles detected after the list is shown (`discover`) and one visible action per machine (the rest in «⋯», power actions with confirmation); SPICE through the gateway to the Mac's viewer |
| `proxmox_view/guest_sheet.rs` | Sheet of a Proxmox guest: snapshots (take, roll back, delete) and CD/DVD (insert, eject), according to its permissions and following the server's task |
| `dashboard.rs` | State of a dashboard's refreshes, shared by Proxmox and TrueNAS: which answer is current, and when to ask for the secret, the one-time code or show an error; the rows of their virtualized lists (`Rows`) |
| `truenas.rs` / `truenas_view.rs` | TrueNAS: WebSocket API (JSON-RPC on `/api/current` or the old `/websocket`), VMs (`vm.*`), containers (`virt.instance.*` in 25.04/25.10, `container.*` from 27) and apps (`app.*`); serial console, shells and system shell through `/websocket/shell` with a single-use token, VNC to the VM's port or through its web display, container logs (`run_logs`); server Dashboard like Proxmox's, live by subscription (`watch`) or refreshed by hand (SPICE in the browser) |
| `web.rs` | Transport shared by Proxmox and TrueNAS: TLS with TOFU per gateway (`Service` names the product and its fingerprints file; `open_checked`), local ports towards the gateway for browsers and viewers (`Tunnel`), HTTP/1.1 keep-alive and WebSocket client (`WsConn::read_msg` is cancel-safe for `select!`; `UpgradeRefused` when no `101` is received) |
| `remote.rs` | Pieces shared by RDP/VNC: framebuffer, input (and what view-only mode lets through), when the remote may use the Mac's clipboard (`clipboard_open`), failures not worth retrying by itself (`Final`), socket options (`tune_socket`), key tables; `remote/keyboard.rs`: Mac keys to RDP positions by keyboard layout, what goes as text or as a key, and what is held; `remote/picture.rs`: where the picture is in the pane, the pixel under the mouse and the drag that copies text; `remote/ocr.rs`: that text, with Vision |
| `zmodem.rs` | `sz`/`rz` on the session's reader thread |
| `script.rs` | «Wait → type» startup scripts |
| `term_options.rs` | Per-profile terminal options (theme, font, log, bell…) |
| `profiles.rs` | Profiles, folders and gateways in `~/.config/cefiro-terminal/profiles.toml`; folders and gateways are containers in the tree, and a connection goes out through the chain of gateways above it (`gateway_chain`) |
| `profile_editor.rs` | Modal profile editor (the largest file): section rail depending on the protocol, protocol selector, inherited route, validation that jumps to the field; also the folder dialog |
| `sidebar.rs` | Sidebar of profiles and hosts from `~/.ssh/config`: compact or detailed rows (`sidebar_compact`), open/active session marks of its window (`OpenSessions`), quick connect in the search and a footer with a create button and Settings |
| `settings.rs` / `settings_dialog.rs` | Global settings (`settings.toml`) and their ⌘, sheet (with a terminal preview in Appearance and Typography, the Updates page with its Check Now (`check_now`, which Cefiro Terminal › Check for Updates… also triggers) and, in VPN gateways, restart or shut down the VM and its monitoring) |
| `state.rs` | Open windows/tabs in `~/.config/cefiro-terminal/session.toml`: the layout on a writer thread (`save_layout`, `flush`), full saves with snapshots on the caller's (`save_generation`); a damaged file is kept as `session.toml.invalid` and what decodes is restored; `restore-once` marker to restore them after updating |
| `updater.rs` | Updates from GitHub releases: check (`/usr/bin/curl` without its configuration), download to `$TMPDIR/cefiro-terminal-update` (resumes and is cut when quitting; never in a development build), verify (SHA-256 from the API and/or the `.sha256`, `codesign` with a requirement anchored to the Team ID of the installed app, virtualization entitlement, minimum macOS), prepare the copy and, on install (`install_blocking`), check it again, replace the bundle with `renamex_np(RENAME_SWAP)` and only then stop the VM (`vmd::stop_for_update`; if it does not stop, the change is undone); reopen with `relaunch`. One task at a time, with the latest request queued (`busy()`); `prereleases_changed()` when that setting changes; global state (`state()`/`generation()`) for the UI |
| `update_dialog.rs` | «Software Update» sheet: new version, date in the interface language, release notes (simplified Markdown as GitHub reads it), progress, Download / Cancel / Restart to Update (disabled while another task runs), Quit Cefiro Terminal if it could not be reopened, blocks (install by hand from GitHub); closing it stops nothing. Also what the top bar's «Update» button (`offer`) and Settings (`status`, `last_checked`) show |
| `config.rs` | Old `config.toml`, imported once into `profiles.toml` |
| `keychain.rs` | Passwords in the Keychain (service «Cefiro Terminal», account = profile id, with the revision that `Store::credential_slots` names); in memory in the tests |
| `transfer.rs` / `transfer_dialog.rs` | Encrypted export and import of profiles, folders, gateways and ticked secrets (`.cefiro`: Argon2id + AES-256-GCM), with a preview of conflicts and missing dependencies, and its sheets |
| `cert_store.rs` | Client certificates from the macOS Keychain (FNMT…) exported for the VM's VPNs |
| `theme.rs` / `gradients.rs` | Color themes and animated gradient backgrounds; interface tokens (`chrome_bg`, `surface_elevated`, `hairline`, `accent_text`, `on_accent`…) |
| `text_area.rs` | Multi-line text field (snippet text) with the same macOS text input as `text_input.rs` |
| `ui.rs`, `menu.rs`, `text_input.rs`, `icons.rs` | UI primitives (buttons, sheets with `sheet_title_bar`/`nav_rail`/`error_bar`/`sheet_footer`, `status_dot`…), context menus (icons, marks, labels; `context_menu_at` anchors them to a button), text field (with optional icon and room for overlaid controls), SVG icons |
| `i18n.rs` | Interface language: `tr!` macro, translations from `locales/*.toml` (and the VM's in `locales/vm/`) |
| `ssh_tests.rs` | E2E test with a russh SSH/SFTP server on localhost (`#[cfg(test)]`) |
| `ci_tests.rs` | Checks the workflows: actions pinned to a commit, no `${{ }}` inside `run:`, narrow permissions (`#[cfg(test)]`) |
| `perf_probes.rs` | Release-mode probes (`#[ignore]`) of idle wakeups, queues, frames and memory, and the tests that keep their fixes (`#[cfg(test)]`) |
| `sftp_panel/lab_tests.rs` | Optional tests and benchmark against the servers of `scripts/ssh-lab.sh` (`#[cfg(test)]`) |

### User files

Everything under `~/.config/cefiro-terminal/`: `settings.toml`, `profiles.toml` (profiles, folders and
gateways), `session.toml` (and `session.toml.invalid`, a damaged one kept), `snippets.toml`, `snapshots/` (binary `libghostty-vt` snapshots),
`rdp_known_hosts`, `vnc_known_hosts`, `proxmox_known_hosts`, `truenas_known_hosts`, `known_hosts.d/<gateway>`,
`restore-once` (and the old `config.toml`). SSH uses `~/.ssh/config` and `~/.ssh/known_hosts`.
The gateway VM and the shell integration scripts are stored in
`~/Library/Application Support/Cefiro Terminal/`; downloaded updates, in
`$TMPDIR/cefiro-terminal-update/`.

## Conventions

- **Language**: the app is in **English** by default and another language is chosen in
  Settings › Behavior (for now, Spanish). Every text the user sees (menus, dialogs, messages
  in the terminal) is written in English inside `tr!("…")` (`i18n.rs`); with arguments,
  `tr!("Delete “{}”?", name)` or `tr!("Port {port}", port = p)`, without format
  specifiers. Its translation goes in `locales/es.toml` (`"English" = "Español"`); the test
  `every_text_is_translated` fails if one is missing. A text in a `const` is written in
  English and translated where it is displayed with `crate::i18n::tr(TEXT)`. Never compare
  translated text (use English keys or enums). When adding a language: a variant in `Lang`, its
  file in `locales/` and in `locales/vm/`, and its line in `Lang::table` and in `Lang::vm_table`.
  The README, the manual, the release notes (`docs/releases/`) and the other docs are in English; code
  comments and documentation (`//!`, `///`) are in **English**.
- Every module starts with a `//!` comment explaining its purpose; keep it up to date.
- **Configuration compatibility**: new fields in serialized structs
  (`Profile`, `Settings`, per-type options) carry `#[serde(default)]` and, when applicable,
  `skip_serializing_if` (`Option::is_none`, `Vec::is_empty`, `is_default`), so that existing
  TOML files keep loading and do not fill up with default values.
- New profile options: model in the backend module (e.g. `SshOptions`,
  `TelnetOptions`) or in `term_options.rs` if they are common, UI in `profile_editor.rs`, and
  document them in the manual (`docs/manual.md`).
- A new backend follows the `connect_session(...) -> Session` pattern, reports its state with
  `session::set_link` and uses `RECONNECT_HINT`/`wait_reconnect_choice` to reconnect. If it has a shell
  behind it, it calls `Session::watch_screen` with the channel of its output, so that a drop
  undoes the modes its program left on (`vt::PROGRAM_RESET`). It also
  says why the link drops: right after `set_link(LINK_DOWN)` and before printing the error,
  `session::set_down(&down, Some(DownInfo::new(reason, was_up, wait)))` on
  `session.down`, where `DownWait` is `Choice` (R/Enter or Esc), `AutoRetry` (countdown of
  `auto_reconnect_hint`, with the growing waits of `session::AutoRetry`; `Tty::hold_retries` stops it after a refusal or a question to the user) or `Device` (serial waiting for the device); `set_down_wait` switches it
  to `Choice` if the wait is cancelled, and `set_down(&down, None)` clears it on each
  `LINK_CONNECTING`. It does not set it on a clean close. The pane's incident band and
  its buttons depend on this.
- Unit tests in a `mod tests` at the end of each module; e2e tests spin up
  real servers on localhost instead of using mocks.
- Format with `cargo fmt` before committing.

## Interface (dialogs and editors)

Before delivering a UI change, open it in the app (`cargo run --release`) and go through every
tab and every mode; compiling and passing the tests is not enough. Check:

- **Visible errors**: the error message goes in `ui::error_bar`, pinned above the dialog
  footer and outside the scrolling body, and on validation it jumps to the section of the failing
  field and focuses that field.
- **Consistent states in any order**: importing files in a different order, switching
  mode or reopening a saved item must leave labels, placeholders and notices correct.
  What is filled in automatically (e.g. the password of an exported `.p12`) must not be breakable
  by editing it by hand.
- **Keyboard and focus**: every new field subscribes to `InputEvent` (Enter saves, Escape
  closes, typing clears the error), and adding a row focuses its first field.
- **Lists and pickers**: in a modal overlay, no scroll inside another scroll; a filter
  if there are many items; Escape/click outside to close; useful data (e.g. expiry).
  Every action has its opposite (Use → Remove), and controls are disabled while
  a task is running (export, load, save).
- **Consistency with `ProfileEditor`**: a `ui::sheet_frame` sheet with `ui::sheet_title_bar` (icon,
  title and `ui::sheet_close_btn`; in an editor, the × goes through the same unsaved-changes
  warning as Cancel and Esc), sections in a rail on the left
  (`ui::nav_rail`/`ui::nav_item`) with counters and only those that apply, and a
  `ui::sheet_footer` footer; so are Settings and the gateway editor. Each section inside
  `section(...)`, the same button styles for the same hierarchy, scroll returns to the top
  when changing section (body key per section) and the header fits on one row.
- **Theme colors**: no hard-coded colors. Use the tokens from `theme.rs` (`chrome_bg`,
  `surface_elevated`, `surface_input`, `hairline`, `accent_text`, `on_accent`) and
  `t.ansi[2]`/`[3]`/`[1]` for ok/warning/error, and check it on light themes, gradient themes and
  with opacity < 1.
- **Confirmation**: actions with no visible effect (copy…) show a brief notice
  (`ui::notice_pill` or the button label, e.g. «Copied!»).

## Gateway VM (`vm/`)

Linux micro-VM that isolates the gateway VPNs. `vm/` is a separate Cargo workspace;
the app depends by path on `vm/vmm` (library: daemon, image, vsock bridge), but not on
`vm/agent`, which only builds for Linux. Details in `vm/README.md`.

```bash
cd vm && cargo test                    # tests of the agent and of cefiro-terminal-vmm (Linux or macOS)
vm/image/build-all.sh                  # kernel + rootfs (Linux only)
vm/image/test-e2e.py                   # e2e in QEMU
```

- `vm/agent` only builds for Linux (it runs inside the VM); `vm/vmm` runs the VM only on
  macOS, but its bridge, the daemon, the image download and the import of `.conf`/`.ovpn`
  are also tested on Linux.
- The VM image (`Image` + `rootfs.erofs`) and `gvproxy` are built and packaged
  directly inside `Cefiro Terminal.app` in `.github/workflows/release.yml` (there are no separate
  `vm-v*` releases). In local development (`cargo run`), set `CEFIRO_TERMINAL_VM_IMAGE_DIR` pointing
  to a folder with `Image` and `rootfs.erofs`.
- Licenses: the app is Apache-2.0 (`LICENSE`). `scripts/bundle.sh` puts the third-party notices
  in `Cefiro Terminal.app/Contents/Resources/licenses/` (crates: `scripts/third-party-licenses.py`;
  `gvproxy` Go modules: `scripts/go-licenses.py`, which fails if any lacks a license) and the release publishes the source code of the
  GPL part of the VM (`Cefiro-Terminal-<version>-vm-sources.tar`); see «Licenses» in `vm/README.md`. A
  new package in the rootfs or a dependency with another license must stay covered.
- User-facing messages from the agent and the daemon are written in English inside `msg!("…")`
  (it is `format!`, but with `{}` or `{name}` without specifiers and with words besides the
  placeholders; joins such as `"{}: {}"` go with `format!`) and their translation goes in
  `locales/vm/es.toml`. The app translates them when displaying them (`vm_text.rs`), so the logs
  follow the language without restarting the VM or regenerating the image; the test
  `every_vm_message_is_translated` fails if one is missing or extra. Those in `vpn.rs` and `saml.rs`
  (gateway editor, SAML sign-in) are still in Spanish.
