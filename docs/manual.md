# Cefiro Terminal Manual

Everything [Cefiro Terminal](../README.md) does, feature by feature: a native macOS terminal
written in Rust (gpui + libghostty-vt + russh), with Local, SSH, Telnet, Serial, RDP,
VNC, Proxmox VE and TrueNAS profiles, folders, gateways and SFTP.

**Contents:** [Install](#install) · [Updates](#updates) · [Shortcuts](#shortcuts) ·
[Tabs, panes and windows](#tabs-panes-and-windows) · [Settings](#settings-) ·
[Profiles and folders](#profiles-and-folders) · [Gateways](#gateways) · [SSH](#ssh) ·
[Remote desktop](#remote-desktop-rdp-and-vnc) · [Proxmox VE](#proxmox-ve-server--cluster-machine-novnc-and-termproxy) ·
[TrueNAS](#truenas-server-machine-vnc-and-text-consoles) · [SFTP](#sftp) · [Tests](#tests) ·
[License](#license)

## Install

Download `Cefiro-Terminal-<version>-arm64.dmg` from the [latest release](https://github.com/Cefiro-Labs/cefiro-terminal/releases/latest)
and drag Cefiro Terminal to Applications. It needs macOS 13 or later on a Mac with Apple silicon.

Version 0.4.0 installs separately from Rusty. It uses the identifier `io.cefiro.terminal`,
the Keychain service `Cefiro Terminal` and the folder `~/.config/cefiro-terminal/`.
It does not import or delete Rusty's connections. Add your profiles again in the new app.
In your own scripts, change `TERM_PROGRAM=Rusty` to `TERM_PROGRAM=cefiro-terminal` and the
`RUSTY_` prefix of the development variables to `CEFIRO_TERMINAL_`.

To build it yourself: `scripts/bundle.sh` creates an ad-hoc signed `dist/Cefiro Terminal.app`, and
`cargo run --release` runs it in development.

## Updates

Cefiro Terminal updates itself from the [GitHub releases](https://github.com/Cefiro-Labs/cefiro-terminal/releases):

- **Checking**: it looks for a new version a few seconds after launch and every 6 hours (if
  that fails, you are offline or GitHub is rate-limiting, it retries after 30 minutes), or
  when you ask with **Settings › Updates › Check Now**, which shows the result
  on that same page, or with **Cefiro Terminal › Check for Updates…**, which opens that page and
  presses **Check Now** (if an editor is open, such as a profile, folder or gateway, Settings
  opens when you close it). Only versions with an image for the
  Mac's architecture are offered (`Cefiro-Terminal-<version>-arm64.dmg` on Apple silicon); pre-releases (betas,
  RCs) only if enabled. If you turn them off while a pre-release is on offer, it is withdrawn (its
  download stops) and the check runs again.
- **The download** goes to `$TMPDIR/cefiro-terminal-update/`, a private temporary folder of the user. It starts
  by itself in the background only with **Check for updates automatically** and **Download updates automatically**
  on and on a copy signed with a Developer ID; otherwise, with **Download** in the sheet. It can be cancelled, resumes where it left off
  if the connection drops, and stops when you quit Cefiro Terminal. A development build
  (`cargo run`) announces new versions but never downloads them.
- **It is verified before installing**: size and SHA-256 of the `.dmg` against the digest GitHub
  publishes and/or the release's `.sha256` file (at least one; if both are present, they must
  match). The `Cefiro Terminal.app` inside the image must pass `codesign --verify --deep
  --strict`, be Cefiro Terminal (identifier, version and executable) and have the
  virtualization entitlement that the gateway VM needs. If the installed one is signed with a Developer
  ID, the new one must also meet a signing requirement anchored to Apple's CA with the same
  Team ID (an ad-hoc signature can claim any Team ID, so it does not count). An ad-hoc signed
  copy (the one from `scripts/bundle.sh`, or a release built without the Apple secrets)
  has nothing to verify who made the update: it trusts only the GitHub release
  (both digests come from it).
- With a new version, the top bar shows the **Update** button (with the percentage
  while downloading, **Verifying…** while it is checked, **Restart to Update**
  when it is ready and **Installing…** while installing; after a failure, an alert icon with the
  reason on hover). If it does not fit without narrowing the active tab, it shows only the
  icon. It opens the **Software Update** sheet: new and current version, date, size,
  release notes, progress and the buttons **View on GitHub**, **Later**, **Download**,
  **Cancel Download** or **Restart to Update**. Closing the sheet (Later, Esc or
  ×) stops nothing, neither the download nor the installation; buttons that start a task
  wait, disabled, for the one in progress to finish.
- **Restart to Update** asks first, as when quitting, if there are programs or connections
  open or active VPN tunnels (unless **Confirm before closing** is off).
  It checks that the app to be replaced is still the running version and that the new one
  is newer, and verifies the copy next to the app again. Then it swaps `Cefiro Terminal.app` for
  the new one in one step (`renamex_np` with `RENAME_SWAP`, without overwriting anything of the running
  app) and only then stops the gateway VM (its tunnels are cut; the new version
  starts its own when connecting): if macOS does not let the app be replaced, the tunnels stay up, and if the
  VM does not stop, the previous app is put back. Finally it saves the session and reopens
  Cefiro Terminal with its windows and tabs, even if **Restore previous session** is off. If something fails, the installed app does not
  change and the sheet reopens to say why, with **Retry** and **Show DMG
  in Finder** to install it by hand. If the new version is already installed but Cefiro Terminal
  cannot reopen, the sheet says so and offers **Quit Cefiro Terminal**: when you open it again
  its windows and tabs are restored.
- **When it cannot install itself**: if Cefiro Terminal runs from the DMG itself or from a
  folder without write permission (in Applications, when an administrator
  account is needed), if macOS has moved it to a temporary location (*App Translocation*, when
  opening it with quarantine without moving it to Applications) or in a development build
  (`cargo run`). The sheet explains it and offers **Download from GitHub** to install by hand. If
  macOS prevents replacing the app, it says where to allow it (System Settings › Privacy &
  Security › App Management).
- **Settings › Updates**: status and last check, **Check Now**, **View Update…**
  and the switches **Check for updates automatically**, **Download updates automatically**
  (only with automatic checking on) and **Include pre-releases**
  (`check_updates`, `download_updates` and `update_prereleases` in
  `settings.toml`).
- **Privacy**: only GitHub is contacted (the releases API and its downloads), over HTTPS
  with `/usr/bin/curl` (without reading its configuration or other CAs) and a generic User-Agent
  (`Cefiro Terminal/<version>`), with no user data.

## Shortcuts

| Shortcut | Action |
|---|---|
| ⌘T | New local tab (in the current one's folder) |
| ⌘N | New window |
| ⌘W | Close pane / tab (asks if something is running) |
| ⌘D / ⇧⌘D | Split right / down |
| ⇧⌘↵ | Maximize / restore the active split pane |
| ⌥⌘= | Equalize split pane sizes (also double-click the divider) |
| ⌘[ / ⌘] | Previous / next pane |
| ⇧⌘[ / ⇧⌘], ⌃Tab | Previous / next tab |
| ⌘1…⌘9 | Go to tab N (⌘9 = last) |
| ⌘P | Search host / connect to `user@host[:port]` |
| ⌘B | Show / hide sidebar |
| ⌘I | Session details of the active pane (in a remote desktop that sends ⌘ as Ctrl, it reaches the remote as Ctrl+I) |
| ⇧⌘F | SFTP pane of the active SSH tab |
| ⌥⌘F | Find in all terminal panes in this window |
| ⌥⌘L | Save a layout or preview one offline |
| ⌘F | Search the terminal (↑/Return = older, ↓ = newer, Esc closes) |
| ⌘↑ / ⌘↓ | Jump to previous / next prompt (OSC 133) |
| ⇧⌘O | Select the output of the last command (or right-click an output) |
| ⌘+ / ⌘- / ⌘0 | Increase / decrease / reset the pane's font size |
| ⇧⌘L | Turn the pane's read-only mode on / off; in a remote desktop, toggle Remote control / View only |
| ⌘, | Settings |
| ⌘M / ⌘H / ⌥⌘H | Minimize / hide Cefiro Terminal / hide other apps |
| ⌘C / ⌘V / ⌘A / ⌘K | Copy / paste / select all / clear |
| ⇧⌘B | Send BREAK over the serial port |
| ⌘ + click | Open link (URLs and OSC 8 links) |
| ⇧ + mouse | Select even when the app captures the mouse (vim, htop) |
| ⌥ + drag | Block selection |
| ↑ ↓ ← → Return | In the sidebar: move, collapse/expand folders, connect |
| ↑ ↓ Return Esc | In a context menu: choose an option |

## Tabs, panes and windows

- Drag a tab to reorder it; double-click to rename it; **×** to close it.
  Double-click the empty area of the top bar to maximize or restore the window.
- Right-click a tab: rename, color, duplicate, move to another window or to a
  new one, close the others / those to the right.
- With many tabs, the others narrow first and then the bar scrolls; the
  active one does not narrow (up to 200 pt, or whatever fits if the window is very narrow) and always
  stays in view, also when the window narrows. An amber dot on the icon means the
  connection is being established, and a red **!** that it dropped or its gateway is failing (in
  any pane of the tab, also in the background). The tab tooltip shows
  the destination, the gateway route and the number of panes.
- **Top bar**: the traffic-light area is as wide as the sidebar and holds the
  button that shows or hides it (⌘B). On the right: **SFTP** (only on SSH tabs, ⇧⌘F), the
  **split** button (layout, broadcast, navigation and close pane) and **⋯** with the active pane's actions: **Session
  Details…**, read-only mode (or **View only** / **Remote control** in a remote desktop),
  **Edit connection…** (if the pane's profile is still saved), **Port
  forwarding…** (SSH), **Safe paste…** and **Settings…**. The Settings gear only appears
  here when the sidebar is hidden.
- **Status bar** below the panes (**View › Status Bar** or Settings › Appearance
  show or hide it in all windows). It follows the focused pane: the state (Local,
  Connected, Connecting…, No connection or Ended; a click opens the session details), the
  type and address, the gateway route (red if one fails or no longer exists, amber while
  its VPN connects; a click opens a menu to edit the gateway, connect, reconnect or disconnect
  the VPN and see its logs), the current folder and the read-only lock (a click
  toggles it).
- Drag the divider between panes to resize them, or double-click it (or **⌥⌘=**)
  to equalize the splits. **⇧⌘↵** temporarily maximizes the active pane. Unfocused panes
  are dimmed slightly (turn it off in Settings → Appearance).
- Open the **split** menu to **Swap sides** or **Rotate split** between a row
  and a column. Both act on the nearest divider containing the focused pane.
  **Move pane to new tab** keeps the session and its history running.
- Choose **Broadcast input** in the **split** menu to type in several panes of one
  tab. The amber bar shows how many panes participate. Click **Stop broadcasting**
  there when finished. You need at least two connected, writable local, SSH,
  Telnet or serial panes. Other session types, read-only panes, detected password
  prompts and active Zmodem transfers are excluded. The group is fixed when you
  start. Changing its membership, reconnecting or maximizing a pane stops sharing.
  Mouse clicks stay local to each pane.
  - **Always stop before entering secrets.** Programs on remote hosts can ask
    for a password without telling the terminal.
  - Every broadcast paste previews the destinations, even for one line. Return
    confirms and Esc cancels. If a recipient changes during preview, paste again.
- In a split tab, each pane has a title row with its icon, name, folder
  (local shell) or address, a dot if it is connecting or dropped, a lock if it is read-only
  and **×** to close it; the focused pane has a colored stripe. Clicking the row
  focuses the pane and double-clicking it maximizes it.
- **Session details** (**⌘I** —except in a remote desktop with "⌘ as Ctrl", where it
  reaches the remote as Ctrl+I—, View › Session Details…, **⋯** or a click on the status in the
  status bar): name, type and address (with **Copy address**), the route "This
  Mac → gateways → destination", the connection state, the input (typing, read-only or
  view only), the directory and the profile, with buttons to edit the connection or the gateway.
  The sheet also shows columns and rows, up to 12 recent connection changes, tunnel status
  and the age of the last successful dashboard refresh. **Copy redacted diagnostics** puts
  the app version, connection type, states, timings and dimensions on the clipboard.
  It omits names, addresses, paths, input, credentials and terminal contents. Nothing is sent.
- **Edit › Find in All Panes…** (⌥⌘F) searches the terminal grids and scrollback in the
  current window. Choose a result to focus its pane and step through matches with Return
  or the arrows. **Group by command output** uses OSC 133 boundaries when available.
  Panes with more than 256 matches keep one row with the total. Searches have no on-disk index.
- **File › Saved Layouts…** (⌥⌘L) saves the window's tabs, split directions and proportions
  in `~/.config/cefiro-terminal/layouts.json`. Saved connections are referenced by ID with
  a destination and route fingerprint. Local shells without a profile use the default shell.
  The preview is offline. Select panes, then choose **Connect selected** to open them in
  a new window. Missing profiles, unsaved remote connections and changed destinations or
  routes stay unavailable. To accept a new route, open the connection separately and save
  a new layout. Delete an old layout from the same sheet.
- With no tabs, the window shows the welcome screen: **New local terminal** (⌘T), **Search or
  connect…** (⌘P), **New connection…** and **Settings…** (⌘,); below, more discreet, up to 4
  saved connections, the local terminals (or the detected shells), **New folder…** and
  the current theme.
- **Read-only mode** (**⇧⌘L**, the **⋯** menu, the context menu or the status bar
  lock): blocks keyboard, paste and clicks to the PTY while you can still select, copy,
  search and scroll. If you try to paste, a short notice explains it ("Read-only:
  paste blocked"). With the status bar hidden, the pane shows a "Read-only" pill.
- **Safe paste**: before pasting several lines, commands with a newline without *bracketed
  paste* or text with dangerous escape sequences (`\e[201~`), Cefiro Terminal shows a preview
  with the destination (the pane and its address, with the gateway route, or "This Mac" and the shell) and
  the number of lines, to confirm (**Return**) or cancel (**Esc**). **⋯ › Safe paste…**
  always pastes through that preview.
- **Progress and notifications**: OSC 9;4 progress bars appear in the pane and its
  tab, and OSC 9 / 777 notifications are shown as native macOS notifications.
  Programs that send OSC 7501 can show work in progress (… or a percentage),
  completion (✓), failure (!) or a request for input (?) on the tab. A request
  for input takes priority over other states. An unfocused pane can notify you
  when a task finishes, fails or needs attention. In the installed app, click
  the notification to return to the originating pane while it is still open.
  macOS may ask for notification permission the first time.
- Idle scrollback is compressed automatically in the background with LZ4.
- The sidebar and the SFTP pane are resized by dragging their edge.
- Right-click in the terminal: if text is selected it copies it (and clears the selection); otherwise,
  it pastes. **⇧ + right-click** or **⌘ + right-click** always opens the context menu (copy,
  paste, search, split, SFTP, edit connection, clear, close); the
  menu can also be made the default action in Settings → Behavior.
- **Automatic shell integration** (`zsh`, `bash` and `fish`, on by default in
  Settings → Behavior): injects OSC 7 folder tracking and OSC 133 prompt marks
  without modifying `~/.zshrc` or `~/.bashrc`. It lets you jump between prompts (**⌘↑** / **⌘↓**),
  select a command's output (**⇧⌘O** or right-click) and get a native macOS
  notification when long commands finish in unfocused tabs.
- **Automatic secure input**: when typing passwords in a local PTY (`sudo`, `ssh`,
  `passwd`…) or in Cefiro Terminal's prompts (SSH, VNC, RDP, VPN), macOS
  *Secure Keyboard Input* (`EnableSecureEventInput`) turns on automatically and is released on exit or focus loss.
  While it is on, the pane shows a "Secure input" pill.
- **Settings › Behavior › Restore previous session** reopens windows, tabs, splits and
  working directories. **Save terminal history** separately controls screen contents
  and scrollback saved to `~/.config/cefiro-terminal/snapshots/`. You can also exclude
  an individual profile in its terminal settings. A restart for an update respects
  both history controls even though it always restores the window layout. A terminal whose
  history takes more than 16 MiB comes back without it.
  **Clear saved history…** deletes the snapshots after confirmation. Open terminals,
  named layouts and text logs remain. Turn saving off to prevent new snapshots at quit.
- If an SSH, Telnet, serial, RDP, VNC, Proxmox or TrueNAS connection drops (or never gets to connect), the
  pane does not close: a band at the bottom explains the reason and the gateway route, and says if the
  cause is that its VPN is down or that the gateway no longer exists. **Reconnect** and **Close**
  also work in read-only mode; with the keyboard, **R** or **Return** reconnects and **Esc**
  closes the pane (other keys are ignored). During automatic reconnection the band
  offers **Cancel**, and on a serial port waiting for the device to come back, **Stop
  waiting**. While it is down nothing is pasted ("Disconnected: paste blocked") and the context
  menu offers **Reconnect**.
- Before closing a pane, tab or window, or quitting, Cefiro Terminal asks if a program is
  running in a local shell or a connection is open. It can be turned off in Settings → Behavior.

## Settings (⌘,)

34 themes: 14 fixed-color (Cefiro Terminal, Obsidian, Catppuccin Mocha/Latte, Dracula, Nord,
Gruvbox, Solarized, One Dark, Tokyo Night…) and 20 with an animated gradient background, with an
automatic **Light/Dark following macOS** mode (choosing a different theme for each mode).
Also: **minimum WCAG contrast** (3:1, AA 4.5:1, AAA 7:1), font, size, line spacing,
cursor, opacity with blur, copy on select, **hide pointer while typing**,
right-click, reopening the session with scrollback, scrollback, automatic shell integration,
notices after long commands, confirm before closing and **Option as Meta key** (⌥B,
⌥F… send Esc + key, useful in bash, zsh and emacs). They apply instantly and are saved in
`~/.config/cefiro-terminal/settings.toml`.

Appearance and Typography share a terminal preview, always visible above the
page: the theme you choose (with its gradient; in automatic mode, the one for the Light or Dark mode
you are editing), the font, the size, the line spacing, the weight, the cursor and the
minimum contrast. The minimum contrast is in **Appearance › Terminal output**, next to a
reminder that each connection can use its own theme, font and size in its
Terminal section (and how many have their own theme). In **Appearance › Window** you also find **Show status
bar** and **Use compact rows in the sidebar** (only each
connection's name; search still shows the address).

**Updates**: the **Updates** page; see
[Updates](#updates).

**Language**: the interface is in English by default; in Settings › Behavior › Language you can switch
to Spanish (the menu bar menus update within a couple of seconds). The gateway VM's messages
(its logs, errors and tunnel states) also follow the chosen language, without
restarting it; what other programs write (the VPN clients and `gvproxy`, in the network
log) appears as is, in English.

## Profiles and folders

The sidebar shows your profiles in folders (which can be nested) and, separately, the
`Host` entries of `~/.ssh/config`.

- At the top, the search box (⌘P) filters by name, address or folder. Results always show
  the address and, after them, **SSH · what you typed** connects directly (Return uses it
  if there are no matches; you can also reach it with ↓ or a click).
- The list has two sections: **On this Mac** (local terminals; a click opens a tab) and
  **Connections** (folders, gateways and profiles). Drag connections, folders and gateways
  to move them. What is collapsed is remembered.
- At the bottom, **New connection** creates a profile in the selected folder or gateway (or in the one that
  contains the selected connection). Its arrow opens a menu with **New connection…**, **New
  folder…** and **New gateway…** (in that same place) and **New local terminal…**. The
  gear opens Settings.
- A dot marks profiles with an open session in the window: green if connected,
  amber while connecting and red, with the word "down", if it dropped. A colored stripe
  marks the focused pane's one. Right-click › **Go to open session** shows it.
- Rows are compact (one line; the address shows on hover). Turn it off in
  Settings › Appearance to see the address under the name.
- Right-click a profile: connect, edit, duplicate, delete. On a folder:
  new connection, gateway or subfolder, rename, delete (its contents move to the parent
  folder).
  On a host from `~/.ssh/config`: **Save as connection…**.
- A click selects, a double-click (or Return) opens a tab. ⌘P searches across all of them.
- In the connection editor, the protocol is chosen next to the name, in **General**. On the
  left only the sections that protocol uses appear, each with a counter of the
  settings that are not at their defaults. Under **Location** you see how the connection leaves:
  directly from this Mac, through its own ProxyJump or proxy (SSH, in **Network**), or through the
  gateway route it inherits from its folder (or from the linked Proxmox or TrueNAS server).
- If something fails when saving, the editor jumps to its section and field. The port goes from 1 to
  65535. **Save and connect** (**Save and open** in Local) saves and opens the connection.
- The editor warns you if you close with unsaved changes (Cancel, ×, Esc or ⌘W).

| Type | Fields |
|---|---|
| Local | shell, arguments, initial folder, environment variables; startup in its section |
| SSH | host (or `~/.ssh/config` alias), port, user, authentication, key, ProxyJump, save password |
| Telnet | host, port |
| Serial | device (`/dev/cu.*`, detected automatically), baud rate; port and text in their sections |
| VNC / RDP | host, port, user, domain (RDP), save password; display and control in their sections |
| Proxmox VE | host, port (`8006`), API token or user+password (2FA), node, resource (QEMU/LXC/Node), VMID, console (`noVNC` or `Terminal`) and the **Detect compatible VMs…** button |
| TrueNAS | mode (Server or Machine), linked server, host, port (`443`), API key or user+password (2FA), target (VM, container, app or system shell) with its name (and an app's container), VM console (`Auto`, `VNC` or `Serial`), auto-start and the **Choose from the server…** button |

They are saved in `~/.config/cefiro-terminal/profiles.toml`; hosts from the old `config.toml` are
imported the first time.

### Gateways

A gateway is the place a profile's connections go out through instead of leaving from the
Mac: a **SOCKS5** or **HTTP CONNECT** proxy (`[user:password@]host:port`), a
**command** that connects its input and output to the destination (`%h %p %r`, like
`ProxyCommand`) or an **SSH jump host** (an alias from `~/.ssh/config`, `user@host[:port]` or a
`a,b` chain, like `ssh -J`). It works for SSH (also for ProxyJump's first hop and
for SFTP), Telnet, VNC, RDP, Proxmox VE and TrueNAS.

- A gateway is just another folder in the tree: **everything under it goes out through it**, with
  nothing to pick in the connection editor. Right-click a gateway › **New connection
  here…**, **New gateway here…** or **New folder here…**, or drag things onto it.
  Folders inside a gateway also go out through it.
- **New gateway…** in the **New connection** button's menu (at the bottom of the sidebar), or
  right-click › **New gateway…**. Like the profile editor, the editor has its pages on the
  left. In **General** you choose the type, **VPN** or **Jump** (proxy, command or SSH
  jump host), and its client. Its **Route** section shows where it hangs, the full chain it
  goes out through (This Mac → outer gateways → this gateway), how many connections go out through it (with their
  names) and, if it cannot hang there, why.
- **Nested gateways**: a gateway inside another goes out through it. For example, an SSH jump host
  inside a VPN, or a proxy that can only be reached from a jump machine. A command-type
  gateway cannot go inside another (it runs on the Mac), and neither can a VPN, for
  now: the VPN starts in the micro-VM and does not yet know how to go out through another gateway.
- Inside a gateway there are only remote connections: the local terminal and the serial port
  do not appear when creating a connection there, and cannot be dragged in.
- The status bar shows the active pane's gateway route (e.g. `Office VPN →
  Bastion`), and so does the tab tooltip. If a gateway has disappeared or its VPN
  drops, the tab shows a red **!**.
- The server name is resolved at the gateway, never with the Mac's DNS.
- A connection whose gateway was deleted by hand in `profiles.toml` does not connect directly:
  it errors until you move it. Deleting a gateway from the sidebar moves what it
  contained up one level, and that stops going out through it.
- Earlier versions chose the gateway in the profile or the folder. When opening
  `profiles.toml`, each choice is converted into its place in the tree: the folder or
  profile now hangs from that gateway, and the gateway takes the place of the first one that moves.
- The keys of servers reached through a gateway are stored separately, because the same
  address can be a different machine on each gateway's network: SSH in
  `~/.config/cefiro-terminal/known_hosts.d/<id>`, and RDP, Proxmox and TrueNAS in `rdp_known_hosts`,
  `proxmox_known_hosts` and `truenas_known_hosts` with the prefix `gw/<id>/`. The first connection through a gateway asks for the fingerprint again even if the
  server was already in `~/.ssh/known_hosts`. CAs (`@cert-authority`) and revoked
  keys in `~/.ssh/known_hosts` still apply.
- If the SSH profile also has its own proxy or `ProxyCommand`, the gateway wins.
- VNC does not encrypt: from the gateway to the server the traffic is in the clear.

#### VPN gateways

A gateway can also be a **VPN** (WireGuard, OpenVPN, Cisco AnyConnect,
GlobalProtect, Ivanti/Pulse, Fortinet, F5, Array or IPsec IKEv2/IKEv1) that Cefiro Terminal connects inside
its own small Linux virtual machine (Virtualization.framework, Apple silicon Macs
only). This way you can have several customers' VPNs at once, even if they use the same
subnets, and none touches the Mac's network: no routes, no DNS, no new interfaces.

Like the profile editor, each VPN's editor has its pages on the left, and its title
bar shows the client and the tunnel state. **General** has the name, the type and the
client, idle disconnect, the color and the location with its route; the rest are the
pages of each type, with what the official client allows:

- *WireGuard* (like the official app): **Interface** with private key (**Generate** creates a new
  pair and the public key is shown to copy), addresses, DNS, MTU and port;
  **Peers** with public key, allowed IPs, endpoint, pre-shared key and keepalive,
  to add or remove. **Import file…** (a `.conf`) or **Paste** fills in the fields;
  what you see is what gets saved.
- *OpenVPN* (like OpenVPN Connect): **Profile** with the imported or pasted `.ovpn` (the
  files it mentions, `ca`, `cert`, `key`, `tls-auth`…, are incorporated; **Discard
  import** keeps the one already saved, and the previous user and password if the
  `.ovpn` brought its own), user, password and the
  private key's password if it is encrypted. **Connection** overrides
  the profile's server and protocol (UDP/TCP), the timeout, the MTU or ignores the server's
  IPv6. **Security**: minimum TLS, legacy ciphers (BF-CBC) and compression.
- *Cisco · GlobalProtect · Ivanti…* (openconnect): **Server** with the protocol (Cisco
  AnyConnect, GlobalProtect, Ivanti/Pulse, Juniper, Fortinet, F5 or Array), the group and the
  user group (*portal* or *gateway* in GlobalProtect). **Authentication**: user and
  password or SAML, **OTP token** (with the TOTP/HOTP seed, Cefiro Terminal generates the codes
  like your phone's authenticator) and **client certificate** (`.p12`, `.pfx` or `.pem`).
  **Security**: the server certificate's fingerprint (`pin-sha256:…`) and legacy ciphers.
  **Advanced**: operating system and version reported to the server (for HIP
  policies), User-Agent, computer name, TLS only (no DTLS), MTU and no IPv6.
- *FortiGate* (openfortivpn, like FortiClient): **Server** (`vpn.company.com:10443`) and
  *realm*. **Authentication**: user and password or SAML, typing the
  FortiToken code instead of waiting for the push, and client certificate (PEM and its key).
  **Security**: the certificate's SHA-256 fingerprint if it is not from a recognized CA
  (openfortivpn shows it in the log when it rejects it), minimum TLS, OpenSSL security
  level 1 and legacy protocols for old FortiOS.
- **SAML (browser)**: in *FortiGate* and *Cisco AnyConnect*, choose *SAML (browser)*
  if the VPN signs in with the company's identity provider (Entra ID, Okta…).
  When connecting, Cefiro Terminal opens the sign-in page in your browser and, when it finishes,
  picks up the session and connects the VPN inside the VM; you have 3 minutes. The FortiGate must
  redirect to `127.0.0.1:8020` (its default `saml-redirect-port`) and the Cisco ASA or FTD
  must have `saml external-browser` in the group. Ports 8020 and
  29786 on the Mac must be free while you sign in.
- *IPsec* (strongSwan): **IKEv2** like macOS's IKEv2 VPN (EAP user and password,
  `.p12` certificate or pre-shared key) or **IKEv1 · Cisco IPSec** (group name, group
  key, XAuth user and password, for ASA, Meraki and many firewalls). Server and local
  identity, own CA or the system's and, in **Advanced**, IKE and
  ESP proposals, DPD interval, MOBIKE and the networks that go through the tunnel (empty: everything).
- **Logs** (on an already saved VPN): the tunnel state, with the reason if it dropped, and
  what its client logs in the VM, refreshed every two seconds, with **Copy** and
  **All VM logs…** (available when there are no unsaved changes).
- **Electronic certificate**: in *Cisco · GlobalProtect · Ivanti…* (all its
  protocols), *FortiGate*, *IPsec* and *OpenVPN*, **Choose from Keychain…** lists the
  certificates with a private key installed on the Mac (FNMT, the company's…) and uses the
  one you choose; a file can also be imported (`.p12`, `.pfx` or `.pem`). macOS asks
  permission to export it once: Cefiro Terminal stores it in its Keychain entry, because the
  VPN runs in the VM and cannot see the Keychain. It combines with user and password when the
  server asks for both (in IPsec, the *Certificate + user* method). When the
  certificate is renewed, choose it again. Certificates on a card (DNIe) or installed as non-
  exportable cannot be used yet: their key cannot leave the card.
- **OTP and push**: if the VPN asks for a one-time code, a second factor or to confirm
  a *push*, the question appears in the tab that is connecting: type the code (or
  `push`, depending on what the server asks) and Return. Ctrl-C cancels the connection.
- The configuration, passwords, token seeds, keys and certificates
  are stored in the **Keychain** (`gateway:<id>`), never in `profiles.toml`.
- The VPN connects by itself the first time you open a profile that goes out through it; the tab
  shows the progress. The sidebar shows it with a dot (green *connected*, amber
  *connecting*, red *down*). If the tunnel drops, the status bar route turns red and
  the tab shows a **!**. Right-click in the sidebar, or click the route in the
  status bar: **Connect VPN** / **Reconnect VPN**, **Disconnect VPN** and
  **Logs…**.
- The **Gateways** menu lists the VPNs with their state so you can connect them (in a tab that
  asks for the OTP if needed and closes by itself when connected) or disconnect them.
- **Disconnect when idle**: on the gateway, the time (15 min, 1 h, 4 h, 8 h or never)
  after which the VPN disconnects if no connection remains open through it. It reconnects
  by itself when you open a profile that uses it.
- When the Mac wakes up or changes network (another wifi, cable, hotspot), the VM sets its clock
  and renews the tunnels: WireGuard changes port and openconnect and OpenVPN reconnect
  without waiting for them to expire. A dead tunnel is detected in about 30 seconds.
- **Kill switch**: connections of a VPN gateway can only leave through its tunnel. If the
  tunnel drops, they fail instead of leaving through your normal network. Names are resolved with the DNS
  the VPN provides.
- The VM starts in under a second, uses about 60 MB of memory with several VPNs and keeps
  running when you quit Cefiro Terminal as long as VPNs are connected; without them it shuts itself down after
  ten minutes. **Settings › VPN gateways** shows its state, lets you restart it (so it
  picks up new processors and memory; gateways that were connected reconnect
  by themselves and, if one asks for a code or an approval, its tab opens to
  answer) or shut it down, view the logs (one for each
  tunnel in the VM, with its state, plus those of the VM, the console and the network) and change
  processors and memory. While it is running, **Monitoring** draws, in two
  real-time charts (the last minute, one sample per second), CPU and
  memory use inside the VM. A specific VPN's logs can also be opened from its context
  menu or on the Logs page of its editor.
  Current VM images include received and sent MiB in the tunnel log. These
  totals include tunnel overhead and reset when the gateway is recreated.
  WireGuard also shows the age of the oldest peer handshake once all peers
  have connected. Older images omit these readings.
- The release app includes the Linux kernel, root filesystem and `gvproxy`. Starting the
  gateway VM requires no GitHub token or Podman installation. For a development build,
  set `CEFIRO_TERMINAL_VM_IMAGE_DIR` to a directory containing `Image` and `rootfs.erofs`.
  Set `CEFIRO_TERMINAL_GVPROXY` to the local executable for offline development.
- When running with `cargo run`, the first time Cefiro Terminal copies itself to
  `~/Library/Application Support/Cefiro Terminal/bin/cefiro-terminal-vmd` and signs it with the
  virtualization entitlement; `scripts/bundle.sh` signs the app with that entitlement directly.
- Logs, sockets and images: `~/Library/Application Support/Cefiro Terminal/vm/`.

### Local

- **Startup**: a command typed when it opens (`htop`, `tmux attach`…), login
  shell or not (`-l`), open in the current tab's folder and what to do when the
  shell ends: close, close only if there was no error or leave it open to read the
  last message (Return or Esc closes it).

### Terminal section (Local, SSH, Telnet and serial)

- The profile's own **theme** (for example, a reddish one for production), **font** and
  **font size**.
- **Highlighted words** across all output (`error, warning…`, case-insensitive).
- **Bell**: nothing, sound or flash.
- Its own **scrollback** (lines kept above the screen).
- Delete sends **^H** instead of DEL, for old equipment.
- **Log**: saves what you see to a plain-text file without colors, one per tab,
  in `~/Documents/Cefiro Terminal/Registros` or the folder you choose.

### SSH

"Auto" authentication: ssh-agent → keys (asks for the passphrase) → keyboard-interactive →
password. It can also be fixed to a single method. With "Save the password in the macOS
Keychain" the password is stored in the macOS Keychain (service "Cefiro Terminal") after the first
successful login, and is deleted automatically if it stops working. Host fingerprints are verified
against `~/.ssh/known_hosts`.

- **Agent selection** follows `IdentityAgent` in `~/.ssh/config` for both login
  and agent forwarding. Set an absolute socket path (quote paths with spaces),
  a path starting with `~/`, or an environment variable such as `$MY_AGENT`.
  The default is `SSH_AUTH_SOCK`. Use `none` to disable the agent for a host.
  Apps opened from Finder only see variables in their own environment.
- **OpenSSH user certificates** can come from the agent or from one or more
  `CertificateFile` entries. Without an explicit entry, Cefiro looks for a
  sibling such as `~/.ssh/id_ed25519-cert.pub` alongside the identity. It pairs
  the certificate with the matching private key on disk or in the selected
  agent. With `IdentitiesOnly yes`, an `IdentityFile` can point to the public
  key of an identity held by the agent.
- **Host certificates**: if `known_hosts` has a `@cert-authority` line that covers the
  host, Cefiro Terminal requests the certificate and accepts it without asking when that CA signed it, it is
  valid and it is for that name. Otherwise, it falls back to the normal key (and asks as usual).
- **Port forwarding** in the profile or live (right-click in the terminal or **⋯** →
  "Port forwarding…"):
  - Local `8080:db.internal:5432` (like `ssh -L`)
  - Remote `9000:localhost:3000` (like `ssh -R`)
  - SOCKS `1080` (like `ssh -D`; SOCKS4/4a/5)

  They restart on reconnect. `LocalForward`, `RemoteForward` and
  `DynamicForward` from `~/.ssh/config` are also read. In the live dialog each forward shows whether it is
  **Saved** (it comes from the profile or `~/.ssh/config` and every one of its tabs starts it) or
  **This tab only** (added live; it disappears when the tab closes), its state (active,
  starting, on connect) and, if it fails, the error right below.
- **Forward the agent** (`ForwardAgent`) and **X11** (`ForwardX11`; needs XQuartz).
- **Proxy**: SOCKS5 or HTTP CONNECT (`[user:password@]host:port`) or a command
  (`ProxyCommand`, with `%h %p %r`), also from `~/.ssh/config`.
- **Network**: keepalive (or none), connection timeout and zlib compression.
- **Security**: what to do with a new host key (ask, accept or reject it),
  try only the chosen key (`IdentitiesOnly`) and allow legacy algorithms (SHA-1,
  CBC) for old equipment.
- **Session**: reconnect by itself if it drops, `TERM` and remote environment variables (the
  server must accept them with `AcceptEnv`). To open a program instead of the shell,
  type it in "Shell".

### Telnet

What Return sends (CR NUL, CR+LF, LF or CR), local echo (no, always or only if the server does not
do it), the terminal type announced, raw mode (TCP without negotiating anything, for
terminal-server consoles) and reconnect by itself if it drops.

### Serial

- **Port**: data bits (5–8), parity (none, even, odd), stop bits (1 or 2),
  flow control (RTS/CTS or XON/XOFF), DTR and RTS on open (turn them off if the board
  resets on connect) and reopen the port by itself when USB is reconnected.
- **Text**: what Return sends (CR, LF or CR+LF), newline on receiving LF, local echo,
  pauses between characters and between lines when pasting, hexadecimal view and a timestamp on each line.
- **BREAK**: ⇧⌘B or Edit › Send BREAK (serial).

### Fitting a serial console to the pane

Open **Session details** (⌘I) to see the current **Columns × rows**. In a TrueNAS
web shell, the sheet also reports the server's acknowledgement. **Resize unconfirmed**
means the request failed, timed out or could not be sent. A VM's serial TTY may still
have a different size even if the TrueNAS host accepted the change.

At an idle Unix shell prompt inside the guest, run `stty size`. It prints rows first,
then columns. If they differ, use **Copy guest resize command** in Session details.
Review the command, paste it at the guest prompt and press Return. For example, a pane
of 112 columns and 35 rows uses `stty rows 35 cols 112`. Redraw with Ctrl+L and run
`stty size` again. Repeat after changing the pane size if the guest cannot track it.
Cefiro never types this into a login prompt, editor or bootloader automatically.

### Login script

On any profile: "wait → type" pairs. Cefiro Terminal watches the output (without colors) and when the
text appears (or `/regex/` if it is between slashes; empty = as soon as it starts) it types the
reply and presses Return. It accepts `\n \t \e`. Useful for menus, `sudo -i`, `cd`, etc.
Each read is matched before old data is discarded. When the unmatched text exceeds
16 KiB, about 8 KiB are retained for matches spanning the next read.
It is saved as plain text in `profiles.toml`: for passwords, the Keychain is better.

### Remote desktop: RDP and VNC

**RDP** (Windows; IronRDP) and **VNC** (vnc-rs) profiles. The pane first shows the
connection console (password, server fingerprint) and, once connected, becomes the
remote desktop, fitted to the pane. When the mouse is over the remote image (except in
view-only mode), the local macOS pointer is hidden so you only see the remote desktop's.
Tabs, splits and session restore work the same as with a terminal.

- **RDP**: TLS + NLA (CredSSP/NTLM). If the server has no NLA (like xrdp), Cefiro Terminal
  connects again over TLS only, and sends your password after checking the server's key. The
  first time it shows the SHA-256 fingerprint of that key and remembers it in
  `~/.config/cefiro-terminal/rdp_known_hosts`. In the profile's sections (each with
  **Reset this section**):
  - **Display**: resolution fitted to the window (and following it when resized) or fixed
    (1280×720 … 3840×2160, or custom), optimize for Retina, Windows scaling
    (automatic or 100–300 %) and color quality (32, 24, 16 or 15 bits).
    At 32 bits Cefiro offers the MS-RDPEGFX graphics pipeline without AVC/H.264.
    Classic bitmap updates remain available. Pointer shape changes are drawn
    locally and can update independently of the desktop image.
  - **Devices**: two-way text clipboard, one-way to the remote, one-way from the remote
    or off; sound on this Mac or no sound; the Mac's microphone; a folder
    of the Mac as a drive in Windows; printing to the Mac's default printer.
  - **Experience**: connection speed (sets the checkboxes), desktop background,
    font smoothing, composition, drag with contents, animations, visual
    styles, pointer shadow and compression.
  - **Keyboard**: Windows keyboard layout, swap mouse buttons,
    reconnect only if it drops (Esc cancels it; signing out of Windows or another client taking
    the session is not a drop), and **Require NLA** (off by default; on, a server without
    NLA is refused instead of tried over TLS only).
- **VNC**: VNC password, or macOS user and password for another Mac's "Screen Sharing"
  (ARD authentication). Tight (JPEG), ZRLE, CopyRect and Raw encodings.
  - **Display** lets you fit the image to the window, use actual size (the image
    scrolls with the pointer) or choose **Resize desktop**. Choose millions or
    thousands of colors (16 bits, faster) and optionally draw the pointer locally.
  - **Resize desktop** asks a single-monitor server supporting ExtendedDesktopSize
    to change resolution once the pane size settles. This can affect everyone
    sharing the desktop and is off by default. In view-only mode, on a server
    with several displays or if the request fails, Cefiro fits the image locally.
    The same option applies to VNC consoles in Proxmox and TrueNAS profiles.
  - **Control**: view only (how it starts; ⇧⌘L changes it live), clipboard (in
    both directions, only to the remote, only to the Mac or none; what you copy on the Mac
    is transferred on click), send ⌘ as Ctrl for PC or Linux, share the session with other
    viewers and reconnect by itself.
- Keyboard: text (with accents, ñ and dead keys) is sent as text; special keys and
  ⌃+key as keys. ⌘V pastes the clipboard on the remote; **⇧⌘V** always types the
  clipboard character by character (cancel with **Esc**); **⌥ + drag** or **⇧⌘C**
  copies text from the screen using **native OCR (Apple Vision)**; the other ⌘ shortcuts
  remain Cefiro Terminal's. A bar over the image (not covering it) offers **Copy text**
  (OCR, ⇧⌘C), **Paste** (⇧⌘V; while it types it becomes **Stop pasting** and a notice says
  which desktop it is typing into), **Ctrl+Alt+Del** and, if the pane was opened from a profile,
  a button to edit the connection (as long as the profile is still saved).
- **Remote control / View only**: **⇧⌘L**, the **⋯** menu or the status bar lock
  switch live between controlling the desktop and only watching it, without saving it in the
  profile (the VNC profile's "View only" option only sets how it starts). In view only, nothing from the keyboard, mouse or clipboard
  reaches the remote; Paste and Ctrl+Alt+Del are hidden and
  OCR keeps working. With the status bar hidden, the toggle is in the desktop's
  bar.
- The password can be saved in the Keychain.

### Proxmox VE (`Server / Cluster`, `Machine`, `noVNC` and `termproxy`)

**Proxmox** profiles with a direct connection to the Proxmox VE HTTPS API (port `8006`),
compatible with gateways (VPN, SSH jump host, proxy), in **two modes**:

- **Server / Cluster mode**:
  - Automatically detects whether the target is a **single server** or a **multi-node cluster**
    (showing the cluster name, quorum and per-node state, and saving the other nodes as an
    automatic fallback in case of an outage).
  - Opens an **interactive Dashboard tab**. The header summarizes the server or cluster
    (nodes online, quorum and address) and offers **Node shell** (`⌥+click` opens it in a split
    pane). The filters stay fixed above the list: **All / Running /
    Stopped** with counters, cluster nodes, **Incompatible** and search by name,
    VMID, node or video.
  - Each machine takes a row with name, type · VMID, CPU and memory use, node and state,
    and shows a single action: **Connect · noVNC/Terminal** if it is running (`⌥+click` opens it
    in a split pane) or **Start** / **Resume** if not. The **⋯** button or a right-click
    opens the rest: **Start & connect** (waits for the boot and opens the console
    by itself), **Open in a split**, the other console mode for hybrid VMs, **Save
    as profile** (linked profile) and **Reboot…** / **Shut down…**, which ask for confirmation
    showing the machine, its VMID and its node. While an action is in progress, the row shows it
    (Starting…, Shutting down…, Rebooting…).
  - The dashboard reuses successful console detection results for up to a minute
    on the same host and node. Opening a console and running manual detection
    check the configuration again.
- **Specific machine mode**:
  - You can link it to an already saved **Server / Cluster** profile (inheriting host, port,
    Keychain token, fallback nodes and gateway without duplicating credentials) or enter
    direct details.
  - **Detect compatible VMs…** button: queries the server/cluster and inspects each
    machine to show only the compatible configurations along with their detected
    video format (templates or VMs with `vga: none` without `serial0` are filtered out, with an optional
    selector to inspect the reason).
  - **HA migration and auto-start**: if a VM migrated to another cluster node, Cefiro Terminal
    finds the current node automatically; if it is stopped, it asks whether to start it (or
    starts it by itself with the option *"Start automatically if stopped when connecting"*).
- **Automatic video and console detection (`Auto`)**:
  - Inspects `vga`, `serial0` and `cmode` of each machine and automatically chooses **noVNC**
    (graphical, including `std`/`virtio`/`vmware`/`qxl`) or **native Terminal (`termproxy`)**
    (for `vga: serial0`, `vga: none + serial0`, LXC containers and the node shell). On
    hybrid VMs (`vga` + `serial0`) it offers both modes (in the Dashboard, the other one is in the
    **⋯** menu).
  - In **noVNC**, it solves the classic copy-and-paste problem with **paced typed
    paste** (**⌘V** / **⇧⌘V**, which works in BIOS, GRUB, Linux TTYs and login
    screens with no agents installed, cancelable with **Esc**), RFB clipboard when there is an agent,
    and **text copy by native macOS Vision OCR** (**⌥ + drag** or **⇧⌘C**).
- **Authentication and TLS (TOFU)**: **API Token** (`PVEAPIToken=user@realm!tokenid=secret`,
  recommended) or **User and password** with interactive **2FA / TOTP**, storing secrets in
  the macOS Keychain and pinning self-signed certificates per gateway in
  `~/.config/cefiro-terminal/proxmox_known_hosts` before sending credentials. If the Dashboard asks for the
  secret, **Save in the macOS Keychain** saves it as soon as you sign in, and the
  server profile (and linked machines) use it from then on.

### TrueNAS (`Server`, `Machine`, VNC and text consoles)

**TrueNAS** profiles that talk to the TrueNAS API over WebSocket on HTTPS
(port `443`): JSON-RPC at `/api/current` (25.04 and later) or the older protocol at
`/websocket` (24.10 and CORE), chosen automatically. They support gateways (VPN, SSH jump host, proxy) and have
**two modes**. Cefiro remembers the older API path for up to five minutes per
server and gateway. Each connection still checks the TLS certificate.

- **Server mode**: opens a **Dashboard tab**. The header shows the server's
  name, its version, uptime, cores and memory, and offers **System shell**
  (`⌥+click` opens it in a split pane). Above the list the filters stay fixed: **All /
  Running / Stopped**, the type ones (**VMs**, **Containers**, **Apps**, if there is more than
  one) and search by name, type or image.
  - Each VM, container or app takes a row with name, detected console (`VNC · Serial`,
    `Serial`, `Shell`…), vCPU, memory and state, and a single action: **Connect ·
    VNC/Serial/Shell** if it is running (`⌥+click` in a split pane) or **Start** /
    **Resume** if not. **⋯** or a right-click opens the rest: **Open in a split**, the
    other console of a VM with VNC, a **Shell in** each container of an app with several,
    **Open display in the browser** for VMs with SPICE (TrueNAS's web client),
    **Start & connect**, **Save as profile** (linked to the server) and
    **Restart…** / **Stop…**, with confirmation. An app is "restarted" by redeploying it.
- **Machine mode**: connects directly to a **VM**, a **container**, an **app** or the
  **system shell**. It can inherit host, Keychain credentials and gateway from an already saved
  **Server** profile, or carry its own. **Choose from the server…** lists what the
  server runs and fills in the type and name. If the machine is stopped, it asks whether to
  start it (or starts it by itself with *"Start automatically if stopped when connecting"*).
- **Consoles**:
  - **VM**: in `Auto`, the **VNC** screen if the VM has one (TrueNAS 25.10 and later;
    before that there was only SPICE) and otherwise the **serial console** (`virsh console`, exit with `Ctrl+]`).
    VNC opens in Cefiro Terminal's viewer (clipboard, view only, OCR, typed paste)
    directly on the port TrueNAS provides, at the address the display listens on if it is a
    single one, or else the server's; if the display listens only on `127.0.0.1` (what
    TrueNAS sets by default), Cefiro Terminal explains it and in `Auto` opens the serial console. If the
    user cannot see the VNC password, Cefiro Terminal asks for it.
  - **Containers** (Incus in 25.04/25.10, LXC from 27), **apps** (Docker; a specific
    container with *Container (service)*, or the first one running) and the **system shell**:
    a native terminal over TrueNAS's web shell (`/websocket/shell`), with a single-use
    token and the window size synchronized.
- **Authentication and TLS (TOFU)**: **API key** (with its user; Cefiro Terminal only sends it
  over HTTPS, because TrueNAS revokes keys used unencrypted) or **user and password** with the
  **one-time code (2FA)** asked for on connect. The Dashboard needs an API key or a
  user without 2FA. Secrets go to the Keychain and self-signed certificates are pinned per
  gateway in `~/.config/cefiro-terminal/truenas_known_hosts` before sending credentials. If the
  Dashboard asks for the secret, **Save in the macOS Keychain** saves it as soon as you sign
  in, and the server profile (and linked machines) use it from then on. On
  TrueNAS 24.10 a session with an API key cannot open shells (use a password).

### Zmodem

Run `sz file` on the server and confirm the download to Downloads. With `rz`,
choose files to send. Cefiro uses streaming when supported by the peer.
Progress appears in the terminal. Press ⌃C to cancel.

## SFTP

⇧⌘F or the "SFTP" button in the top bar opens and closes it; the **×** in its header
("name · SFTP") also closes it. The pane follows the active tab and reuses its
already authenticated SSH connection (also after reconnecting); if the tab is still connecting,
it waits. Transfers can keep several requests in flight to reduce waiting on
high-latency links. Large folders render only the rows in view.

- It opens in the terminal's folder if known. Next to the path, which you can type:
  **←** parent folder, **⌂** home folder and **⌖** the terminal's folder.
- **Upload** opens a picker that accepts files and folders at once; you can also
  drag them from Finder. **New folder** creates one. On the right, the **eye** shows or
  hides hidden files and **↻** refreshes.
- A click selects (a click on the empty space in the list clears the selection); a double-click enters the
  folder or downloads the file to Downloads. At the bottom, a bar acts on the selection and
  is dimmed if nothing is selected: **Download** (or **Download folder**; downloading clears the
  selection), copy the path (it shows "Path copied") and **⋯**, the same menu as a right-
  click: edit locally, download (folders too), rename/move, permissions, copy
  path and delete (folders included).
- **Edit locally** opens a private copy and uploads saves in sequence. Unconfirmed edits
  survive closing a tab under `~/Library/Application Support/Cefiro Terminal/edits/`.
  Reopen SFTP on the same connection and route to find them. Recovered edits are paused.
  **Reveal** shows the local copy, **Retry** checks the server file's size and modification
  time, and **Discard** asks before deleting the local copy. If the server file changed,
  compare the copies before uploading. A server with coarse timestamps may miss same-size changes.
- Transfers use temporary files. An upload that cannot safely replace an existing remote
  file reports a rename error. Try a new name. Folder uploads skip symlinks and special
  files, report traversal errors and offer **Retry failed files** for failed copies.
  Moving an SSH tab to another window keeps its SFTP transfers and edits.
- Transfers stay pinned at the bottom, with the host in their header (hovering a
  name shows the host and the remote path): percentage, speed, time remaining and **×**
  to cancel. **Show in Finder** shows a finished download; **Clear** removes the
  finished ones.
- If an operation fails, the error stays in a bar below the list until you close it or the
  list is reloaded.
- In the SSH profile's **Files** section: remote folder on open, folder for
  downloads, show hidden files, what to do if the file already exists (ask, overwrite,
  skip or only if newer), keep date and permissions, and how many files to copy
  at once inside a folder.

For Cefiro Terminal to know the remote shell's folder, the title must be "user@host: path"
(normal on Debian/Ubuntu) or the shell must send OSC 7. In bash, for example:

```bash
PROMPT_COMMAND='printf "\033]7;file://%s%s\007" "$HOSTNAME" "$PWD"'
```

## Logging and reconnection

Each logged session creates a private file, including tabs with the same title opened in
the same second. Plain-text logs strip formatting and carriage returns. Backspace removes
one UTF-8 character from the editable tail of the current line. Completed lines are
written immediately. Very long lines flush in chunks, and closing the session flushes
the remaining tail. A write failure stops the log and shows an error.

SSH and Telnet reconnect with the latest pane dimensions. A connection change cancels
a pending paste preview. If bracketed paste mode changes, review the new preview.
Typed remote desktop paste accepts up to 10,000 characters at once and stops on Escape,
view-only mode or disconnect.

## Tests

```bash
cargo test
```

It includes an end-to-end test with an SSH/SFTP server on localhost, Telnet against
a local server and Serial against a pseudo-terminal. SSH, Telnet and VNC are also tested
through a SOCKS5 gateway on localhost (RDP's is in its optional test). Folder uploads,
failed-file retries and downloads also run against the OpenSSH SFTP subsystem included
with macOS, over a private socket. This needs no login or SSH server configuration.
See the [macOS smoke checklist](reviews/cefiro-terminal-0.4.1-follow-up.md#native-smoke-checklist)
for additional checks.

Optional tests against a running OpenSSH server

```bash
CEFIRO_TERMINAL_SSHD_PORT=2222 CEFIRO_TERMINAL_SSHD_KEY=~/.ssh/clave_de_prueba CEFIRO_TERMINAL_SSHD_CA=ca.pub cargo test real_openssh -- --ignored
```

(`CEFIRO_TERMINAL_SSHD_CA` is the CA that signed the server's `HostCertificate`.) And against real
`rz`/`sz` (`cargo install rzsz`):

```bash
CEFIRO_TERMINAL_RZSZ_BIN=~/.cargo/bin cargo test with_rzsz -- --ignored
```

VNC is always tested against `rustvncserver`. RDP, against the IronRDP server built
separately (with NLA and a self-signed certificate):

```bash
CEFIRO_TERMINAL_RDP_SERVER="path/to/server cert.pem key.pem" cargo test against_ironrdp_server -- --ignored
```

## License

Cefiro Terminal is distributed under the [Apache License 2.0](../LICENSE).

`Cefiro Terminal.app` includes the third-party license notices in `Contents/Resources/licenses/`:
the crates linked into the binary (`THIRD_PARTY_LICENSES.txt`, generated by
`scripts/third-party-licenses.py`), the Go modules of `gvproxy`
(`gvproxy/THIRD_PARTY_LICENSES.txt`, generated by `scripts/go-licenses.py` from the
binary itself) and the gateways' micro-VM components. The latter
carries the Linux kernel (GPL-2.0) and Ubuntu packages with their own licenses (OpenVPN,
strongSwan, iproute2, BusyBox, glibc…); their complete source code is published with each
release as `Cefiro-Terminal-<version>-vm-sources.tar`, and the image is built from
[`vm/image/`](../vm/image/).
