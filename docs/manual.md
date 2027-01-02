# Cefiro Terminal Manual

Everything [Cefiro Terminal](../README.md) does, feature by feature: a native macOS terminal
written in Rust (gpui + libghostty-vt + russh), with Local, SSH, Telnet, Serial, RDP,
VNC, Proxmox VE, TrueNAS and Unraid profiles, folders, gateways and SFTP.

**Contents:** [Install](#install) · [Updates](#updates) · [Shortcuts](#shortcuts) ·
[Tabs, panes and windows](#tabs-panes-and-windows) · [Settings](#settings-) ·
[Profiles and folders](#profiles-and-folders) · [Gateways](#gateways) · [SSH](#ssh) ·
[Remote desktop](#remote-desktop-rdp-and-vnc) · [Proxmox VE](#proxmox-ve-server--cluster-machine-novnc-and-termproxy) ·
[TrueNAS](#truenas-server-machine-spice-vnc-and-text-consoles) ·
[Unraid](#unraid) · [SFTP](#sftp) · [Tests](#tests) ·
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
  when you ask with **Settings › Updates › Check now**, which shows the result
  on that same page, or with **Cefiro Terminal › Check for Updates…**, which opens that page and
  presses **Check now** (if an editor is open, such as a profile, folder or gateway, Settings
  opens when you close it). Only versions with an image for the
  Mac's architecture are offered (`Cefiro-Terminal-<version>-arm64.dmg` on Apple silicon); pre-releases (betas,
  RCs) only if enabled. If you turn them off while a pre-release is on offer, it is withdrawn (its
  download stops) and the check runs again.
- **The download** goes to `$TMPDIR/cefiro-terminal-update/`, a private temporary folder of the user. It starts
  by itself in the background only with **Check for updates automatically** and **Download updates automatically**
  on and on a copy that can install it, ad-hoc signed ones included; otherwise, with **Download** in the sheet. It can be cancelled, resumes where it left off
  if the connection drops, and stops when you quit Cefiro Terminal. A development build
  (`cargo run`) announces new versions but never downloads them. Every copy of Cefiro Terminal
  you run shares that folder, so only one at a time downloads or installs: a second one leaves
  the update on offer, its sheet says that another copy is at it, and **Download** there uses
  what the first one downloaded once it has finished.
- **It is verified before installing**: size and SHA-256 of the `.dmg` against the digest GitHub
  publishes and/or the release's `.sha256` file (at least one; if both are present, they must
  match). The `Cefiro Terminal.app` inside the image must pass `codesign --verify --deep
  --strict`, be Cefiro Terminal (identifier, version and executable) and have the
  virtualization entitlement that the gateway VM needs. If the installed one is signed with a Developer
  ID, the new one must also meet a signing requirement anchored to Apple's CA with the same
  Team ID (an ad-hoc signature can claim any Team ID, so it does not count). An ad-hoc signed
  copy (the one from `scripts/bundle.sh`, or a release built without the Apple secrets)
  has nothing to verify who made the update: it trusts only the GitHub release
  (both digests come from it). A version that needs a newer macOS than the one on this Mac is not
  installed: the sheet says which one it needs. That is known once it has been downloaded, and
  `~/.config/cefiro-terminal/update-blocked` remembers it, so that version is not downloaded again
  until macOS is updated; a newer version is tried as usual. A system tool that never finishes
  (a disk image that does not mount, for instance) is stopped after a few minutes and counts as
  a failure.
- With a new version, the top bar shows the **Update** button (with the percentage
  while downloading, **Verifying…** while it is checked, **Restart to update**
  when it is ready and **Installing…** while installing; after a failure, an alert icon with the
  reason on hover). If it does not fit without narrowing the active tab, it shows only the
  icon. It opens the **Software update** sheet: new and current version, date, size,
  release notes, progress and the buttons **View on GitHub**, **Later**, **Download**,
  **Cancel download** or **Restart to update**. Closing the sheet (Later, Esc or
  ×) stops nothing, neither the download nor the installation; buttons that start a task
  wait, disabled, for the one in progress to finish.
- **Restart to update** asks first, as when quitting, if there are programs or connections
  open or active VPN tunnels (unless **Confirm before closing** is off).
  It checks that the app to be replaced is still the running version and that the new one
  is newer, and verifies the copy next to the app again. Then it swaps `Cefiro Terminal.app` for
  the new one in one step (`renamex_np` with `RENAME_SWAP`, without overwriting anything of the running
  app) and only then stops the gateway VM (its tunnels are cut; the new version
  starts its own when connecting): if macOS does not let the app be replaced, the tunnels stay up, and if the
  VM does not stop, the previous app is put back. Finally it saves the session and reopens
  Cefiro Terminal with its windows and tabs, even if **Restore previous session** is off. During those
  seconds nothing else quits Cefiro Terminal (⌘Q, the Dock, logging out or shutting down, which macOS
  then cancels): the app is never left half replaced. If the last session save fails after installation,
  **Retry save** retries just the save, **Reopen earlier session** accepts losing changes made
  during installation, and **Cancel** leaves the current windows open with a restart pending.
  If installation fails, the installed app does not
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
- **Settings › Updates**: status and last check, **Check now**, **View update…**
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
| ⌘N | New window (with none open, the saved session comes back) |
| ⌘W | Close pane / tab (asks if something is running) |
| ⌘D / ⇧⌘D | Split right / down |
| ⇧⌘↵ | Maximize / restore the active split pane |
| ⌥⌘= | Equalize split pane sizes (also double-click the divider) |
| ⌘[ / ⌘] | Previous / next pane |
| ⇧⌘[ / ⇧⌘], ⌃Tab | Previous / next tab |
| ⌘1…⌘9 | Go to tab N (⌘9 = last) |
| ⌘P | Search host / connect to `user@host[:port]` |
| ⇧⌘P | Command palette: tabs, panes, menu actions, settings pages, gateways and snippets |
| ⌘B | Show / hide sidebar |
| ⌘I | Session details of the active pane (in a remote desktop that sends ⌘ as Ctrl, it reaches the remote as Ctrl+I) |
| ⇧⌘F | SFTP pane of the active SSH tab |
| / | Filter the folder (with the keyboard in the SFTP list) |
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
| ⌘ + click | Open link (URLs, also when they wrap onto several rows, and OSC 8 links) |
| ⇧ + mouse | Select even when the app captures the mouse (vim, htop) |
| ⌥ + drag | Block selection |
| ⌥ + click | At the shell prompt: move the cursor to the clicked character (needs shell integration) |
| Double / triple click | Select a word / a line (with shell integration, just the prompt or just the command) |
| ↑ ↓ ← → Return | In the sidebar: move, collapse/expand folders, connect |
| ↑ ↓ Return Esc | In a context menu: choose an option |

## Tabs, panes and windows

- Drag a tab to reorder it; double-click to rename it; **×** to close it.
  Double-click the empty area of the top bar to maximize or restore the window.
- Right-click a tab: rename, color, duplicate, move to another window or to a
  new one, close the others / those to the right.
- **Duplicate** opens the same connection again from its settings: a new
  connection with its own sign-in, forwards and SFTP. On an SSH tab,
  **Duplicate over this connection** instead opens a second shell on the
  connection that tab already authenticated, so there is no new password or
  one-time code. The copy has its own PTY, size and history. Both tabs share
  the connection's port forwards, agent and X11 forwarding, which keep running
  while either tab is open, and each can open its own SFTP pane. Close either
  tab and the other carries on. A fresh connection, with **Duplicate**, is needed
  when the tab is not connected, to sign in as another user or with other
  settings, or to keep working if that connection drops. After a drop,
  reconnecting one tab signs in again and the other tabs of that connection join
  the new one when you reconnect them. Restored sessions and splits always open
  their own connection.
- With many tabs, the others narrow first and then the bar scrolls; the
  active one does not narrow (up to 200 pt, or whatever fits if the window is very narrow) and always
  stays in view, also when the window narrows. An amber dot on the icon means the
  connection is being established, and a red **!** that it dropped or its gateway is failing (in
  any pane of the tab, also in the background). Tab titles stay the same size under the pointer.
  Hover over the tab icon for the full title, destination, gateway route and number of panes.
- **Top bar**: the traffic-light area is as wide as the sidebar and holds the
  button that shows or hides it (⌘B). On the right: **SFTP** (only on SSH tabs, ⇧⌘F), the
  **split** button (layout, broadcast, navigation and close pane) and **⋯** with the active pane's actions: **Session
  details**, read-only mode (or **View only** / **Remote control** in a remote desktop),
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
    confirms and Esc cancels. If a recipient changes during preview, nothing is
    sent: the preview lists the destinations as they are now and asks again.
- In a split tab, each pane has a title row with its icon, name, folder
  (local shell) or address, a dot if it is connecting or dropped, a lock if it is read-only
  and **×** to close it; the focused pane has a colored stripe. Clicking the row
  focuses the pane and double-clicking it maximizes it.
- **Session details** (**⌘I** —except in a remote desktop with "⌘ as Ctrl", where it
  reaches the remote as Ctrl+I—, View › Session Details, **⋯** or a click on the status in the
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
- **Command palette** (**⇧⌘P**, View › Command Palette…): type to search, with
  fuzzy matching that ignores case and accents, across the window's tabs, the panes
  of split tabs, every action of the menu bar (with its shortcut), the Settings
  pages, the gateways (to edit them) and the snippets (to insert one into the
  focused pane). **↑/↓** (or **⌃N/⌃P**, **Page Up/Down**) move, **Return** or a click
  chooses and **Esc** closes it and gives the focus back where it was. Actions the
  menu bar would show disabled for the focused pane are listed as **Unavailable**
  and don't run. If a tab or pane closed while the palette was open, choosing it
  says so instead of acting on another one. **⌘P** is still quick connect.
- **Snippets** (**Edit › Snippets…** or the palette): reusable text saved in
  `~/.config/cefiro-terminal/snippets.toml`. The sheet lists them with a search
  field (name and text, ignoring case and accents); **New snippet** starts one,
  **Save** (Return in the name, ⌘Return in the text) keeps it, **Delete…** asks
  first and closing with unsaved changes asks before discarding them. Names are
  unique. If another window changed or deleted the snippet, **Reload** discards your draft
  and **Save as copy** keeps it for a new name. Insertion stops if the preview has changed.
  **Insert** types the saved snippet into the pane that was focused when
  the sheet opened, always through the Safe paste preview, which names the pane
  and every other pane of an active broadcast. It never presses Return:
  line breaks at the end of a snippet are left out, so you check the command and
  press Return yourself. Multi-line snippets keep their inner line breaks; without
  *bracketed paste* the preview warns that those lines could run. Read-only and
  disconnected panes refuse it, as with ⌘V, and remote desktops and dashboards
  can't receive snippets.
- **Find** (⌘F) searches a long scrollback in small steps, so the pane keeps responding: the
  count ends in **…** while it can still grow. Typing something else drops the search in progress.
- **Copy** (⌘C, right-click, or on selection) puts the text on the clipboard twice: as plain text
  and as HTML with the pane's font, colors, bold, underline and links. Apps with rich text
  (Mail, Notes, Pages…) paste the second; editors and terminals, the first. Lines wrapped by
  the pane's width are joined in both.
- **Links**: ⌘ shows the real destination of the link under the pointer, and the context menu
  shows it above **Open link** and **Copy link**. Invisible and control characters are made
  visible, long addresses are cut in the middle, and there is a warning (⚠) when the text of a
  program's link (OSC 8) names a different site from the one it opens. Only `http`, `https` and
  `mailto` links can be opened or copied; for any other the menu says it is blocked.
- **Programs that copy** (OSC 52: tmux, vim, neovim…) can write to the clipboard only from the
  focused pane. From any other pane Cefiro Terminal shows what the program wants to copy, with
  **Copy** and **Ignore**, and a read-only pane never lets it. **Settings › Behavior › Let
  background panes copy** skips the question. Programs can never read the clipboard.
- **File › Saved Layouts…** (⌥⌘L) saves the window's tabs, split directions and proportions
  in `~/.config/cefiro-terminal/layouts.json`. Saved connections are referenced by ID with
  a destination and route fingerprint. Local shells without a profile use the default shell.
  The preview is offline. Select panes, then choose **Connect selected** to open them in
  a new window. Missing profiles, unsaved remote connections, VPN consoles and changed destinations or
  routes stay unavailable. To accept a new route, open the connection separately and save
  a new layout. Layouts saved before route verification was extended also need to be saved
  again. The check includes cluster fallback hosts, USB adapter identity, SSH jump aliases
  and the gateway chain. Delete an old layout from the same sheet.
- With no tabs, the window shows the welcome screen: **New local terminal** (⌘T), **Search or
  connect…** (⌘P), **New connection…** and **Settings…** (⌘,); below, more discreet, up to 4
  saved connections, the local terminals (or the detected shells), **New folder…** and
  the current theme.
- **⌘K** clears the history and the screen. At a password prompt, or while shell integration
  says a command is running, it types nothing: the line with the cursor moves to the top, and
  a full-screen program keeps its screen.
- Dragging a selection above or below the pane scrolls it, faster the farther you go.
- **Read-only mode** (**⇧⌘L**, the **⋯** menu, the context menu or the status bar
  lock): blocks keyboard, paste and clicks to the PTY while you can still select, copy,
  search and scroll. If you try to paste, a short notice explains it ("Read-only:
  paste blocked"). With the status bar hidden, the pane shows a "Read-only" pill.
- **Safe paste**: before pasting several lines, commands with a newline without *bracketed
  paste*, text with dangerous escape sequences (`\e[201~`) or with characters that are invisible
  or reorder it (zero-width, right-to-left controls… shown as `\u{202E}`; the ones inside emoji
  do not count), Cefiro Terminal shows a preview
  with the destination (the pane and its address, with the gateway route, or "This Mac" and the shell) and
  the number of lines, to confirm (**Return**) or cancel (**Esc**). **⋯ › Safe paste…**
  and inserting a snippet always go through that preview.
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
  notification when long commands finish in unfocused tabs. Prompts that change on every
  command (`PROMPT_COMMAND`) and continuation lines (`PS2`) are marked too. A triple click
  selects just the prompt or just the command, and **⌥ + click** moves the cursor within the
  line you are editing; it does nothing on the prompt, on earlier lines of a multi-line command,
  while a program is running or while broadcasting input. In fish, ⌥-clicking the grey
  suggestion accepts it, like the → key.
- **Automatic secure input**: when typing passwords in a local PTY (`sudo`, `ssh`,
  `passwd`…) or in Cefiro Terminal's prompts (SSH, VNC, RDP, VPN), macOS
  *Secure Keyboard Input* (`EnableSecureEventInput`) turns on automatically and is released on exit or focus loss.
  While it is on, the pane shows a "Secure input" pill. The password fields of the editors
  and dialogs turn it on too while they have the focus in the active window.
- **Settings › Behavior › Restore previous session** reopens windows, tabs, splits and
  working directories. **Save terminal history** separately controls screen contents
  and scrollback saved to `~/.config/cefiro-terminal/snapshots/`. You can also exclude
  an individual profile in its terminal settings. A restart for an update respects
  both history controls even though it always restores the window layout. A terminal whose
  history takes more than 16 MiB comes back without it.
  **Clear saved history…** deletes what was saved after confirmation. Open terminals,
  named layouts and text logs remain. Turn saving off to prevent new snapshots at quit.
- Windows come back where they were, on the same display; if that display is not
  connected, centered on the main one. Closing the last window keeps its session: with no
  window open, the Dock icon, ⌘N, ⌘, or a link bring the saved windows back first.
- A saved session that can't be read in full is kept as
  `~/.config/cefiro-terminal/session.toml.invalid`, together with the terminal history it
  names, and the windows, tabs and panes that can be read are restored. Delete that file
  when you no longer need it.
- If an SSH, Telnet, serial, RDP, VNC, Proxmox, TrueNAS or Unraid connection drops (or never gets to connect), the
  pane does not close: a band at the bottom explains the reason and the gateway route, and says if the
  cause is that its VPN is down or that the gateway no longer exists. **Reconnect** and **Close**
  also work in read-only mode; with the keyboard, **R** or **Return** reconnects and **Esc**
  closes the pane (other keys are ignored). During automatic reconnection the band
  offers **Cancel**, and on a serial port waiting for the device to come back, **Stop
  waiting**. While it is down nothing is pasted ("No connection: paste blocked") and the context
  menu offers **Reconnect**.
- Before closing a pane, tab or window, or quitting, Cefiro Terminal asks if a program is
  running in a local shell or a connection is open. It can be turned off in Settings → Behavior.
  Quitting from the Dock, logging out, restarting or shutting down the Mac asks the same
  question (**Cancel** stops the logout), and does not ask when there is nothing to lose. The session
  and the terminal history are saved either way.

## Command line and links

Cefiro Terminal can open a connection from a shell or from a link, always
after asking: the confirmation names the destination, its type and address,
the route (a gateway, ProxyJump hosts or `Direct from this Mac`), a
`~/.ssh/config` Host it uses and who asked (the command line or a link).
**Connect** opens it in a new tab of the active window; **Cancel** does nothing.
Several requests are asked one after another.

```bash
APP="/Applications/Cefiro Terminal.app/Contents/MacOS/cefiro-terminal"
"$APP" --profile "Web prod"     # a saved connection, by name or id
"$APP" alice@db.example:2222    # SSH, as quick connect takes it
"$APP" "[2001:db8::1]:22"       # IPv6 in brackets (a bare address takes no port)
"$APP" ssh://alice@[fe80::1%25en0] vnc://mac.local rdp://win.example:3390
"$APP" --help
```

- `--profile` looks for the id first, then the exact name, then the name
  ignoring case and accents. If several connections share the name, use the id.
- With Cefiro Terminal already open, the request goes to it over a private
  socket in your temporary folder and the command ends ("Sent to the Cefiro
  Terminal already open"); an unknown profile is reported in the shell. Run from
  a shell with the app closed, it starts the app detached from that shell.
- Mistakes end with a message and exit code 2: unknown options, more than one
  destination, `--profile` together with a destination, an invalid port (1 to
  65535), a host that isn't a name or an address, or an unbracketed IPv6 address
  with a port.

**Links.** The app registers `ssh://`, `vnc://` and `rdp://`. macOS sends them to
the app chosen as their default (Terminal may already be it for `ssh://` and
Screen Sharing for `vnc://`); `open -b io.cefiro.terminal "ssh://host"` always uses
Cefiro Terminal, and a tool such as `duti` can make it the default. A link opens
on a cold launch too, once the windows are restored.

- Accepted: `ssh://[user@]host[:port]`, `vnc://[user@]host[:port]`,
  `rdp://[DOMAIN%5Cuser@]host[:port]` and Microsoft's form
  `rdp://full%20address=s:host:3389&username=s:user` with only `full address`,
  `username` and `domain`. IPv6 goes in brackets, with a zone written `%25`.
- Rejected, saying why: a password (`user:password@`), a path, query or fragment
  (they could ask to run a command), SSH connection parameters (`;…`), RDP
  settings that start a program (`alternate shell`, `remoteapplication…`) or any
  other RDP setting, other schemes, spaces, control characters and broken `%`
  escapes. Passwords are asked for when connecting, as for a new connection.
- A link or command-line destination connects directly with default settings
  (SSH also applies `~/.ssh/config`). VNC and RDP sessions opened this way never
  send the Mac's clipboard to the server; save a connection to choose otherwise.

## Settings (⌘,)

When another window or editor changes the settings file during a save, Cefiro merges
independent changes. A failed write is reported in Settings.

34 themes: 14 fixed-color (Cefiro Terminal, Obsidian, Catppuccin Mocha/Latte, Dracula, Nord,
Gruvbox, Solarized, One Dark, Tokyo Night…) and 20 with an animated gradient background, with an
automatic **Light/Dark following macOS** mode (choosing a different theme for each mode).
Also: **minimum WCAG contrast** (3:1, AA 4.5:1, AAA 7:1), font, size, line spacing,
cursor, opacity with blur, copy on select, **hide pointer while typing**, clipboard
writes from background panes, right-click, reopening the session with scrollback, scrollback, automatic shell integration, fitting serial consoles to the pane,
notices after long commands, confirm before closing and **Option as Meta key** (⌥B,
⌥F… send Esc + key, useful in bash, zsh and emacs). They apply instantly and are saved in
`~/.config/cefiro-terminal/settings.toml`.

If that file has values the app doesn't understand (an edit by hand, a value from a newer
version), only those go back to their defaults: the rest are used, and a bar at the bottom of
Settings names the ones left out. A file that can't be read at all leaves every setting at its
default. Either way the file as it was is kept as `settings.toml.invalid` before any change is
saved over it. A change made to the file while the app is open (by hand, or by another copy of
the app) is taken in the next time this one saves a setting, and only the settings changed in
it are written over the file.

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
  if there are no matches, and also when you typed an address, `user@host[:port]`, unless a result
  has exactly that name or SSH address: results that only resemble it are not opened in its place;
  you can also reach it with ↓ or a click). Use ↑ and ↓ to select a connection, edit a
  matching gateway or connect over SSH. Return does nothing on a blank search or after
  the selected destination disappears. Names match with or without accents.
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
- Icons are grey: their shape says the type of connection, and tells a VPN (a shield) from a proxy or
  jump host (a globe). A connection or gateway takes a color only if you choose one in its editor,
  and the tabs and panes of a connection use it too, as it is now, also when a session or a saved
  layout comes back.
- Rows are compact (one line; the address shows on hover). Turn it off in
  Settings › Appearance to see the address under the name.
- Right-click a profile: connect, edit, duplicate, delete. On a folder:
  new connection, gateway or subfolder, rename, delete (its contents move to the parent
  folder).
  On a host from `~/.ssh/config`: **Save as connection…**.
- A click selects, a double-click (or Return) opens a tab. ⌘P searches across all of them.
- In the connection editor, the protocol is chosen next to the name, in **General**. On the
  left only the sections that protocol uses appear, each with a counter of the
  settings that are not at their defaults. Under **Location** you see how the connection leaves, drawn
  step by step from this Mac to its destination: directly, through its own ProxyJump or proxy (SSH, in
  **Network**), or through the gateways it inherits from its folder (or from the linked Proxmox,
  TrueNAS or Unraid server). A gateway that no longer exists is shown in red.
- If something fails when saving, the editor jumps to its section and field. The port goes from 1 to
  65535, IPv6 addresses may be in brackets, and ProxyJump hops, proxy addresses, baud rates and
  environment variable names are checked too. **Save and connect** (**Save and open** in Local)
  saves and opens the connection. If saving fails (for example, the Keychain is locked),
  nothing changes and the editor keeps what you typed.
- An older tab cannot reuse the saved password after the account or destination changes.
  If an SSH jump alias changes, reopen the connection to use the new route.
- **Test connection** tries what is in the editor, without saving it: first the route (the
  inherited gateways, the first ProxyJump hop or the proxy), then the connection, then the
  server's greeting (SSH, VNC and RDP). The report says which step failed, what was checked and
  what wasn't. It never signs in, runs startup scripts or writes to a device: for SSH through a
  ProxyJump it stops at the first hop (counting the ProxyJump that hop has in `~/.ssh/config`), Telnet only connects, a serial port is looked up without
  opening it, and Local checks the shell and the folder. A gateway or proxy on the way does sign
  in, but with an unknown host key it stops instead of asking. **Stop test** cancels it, and editing
  any field discards the result. In Proxmox VE, TrueNAS and Unraid the test does sign in: it checks the route,
  the server's certificate and the sign-in to its API, once per click, and the button waits for the
  answer. A server profile shows it in **General**; a machine, whose test is that of its linked server
  (or of its own host), shows it above the buttons, with **Trust certificate** if the server's
  certificate isn't trusted yet. Changing the user, the password or the key discards that answer too.
- A Proxmox VE, TrueNAS or Unraid server that machines are linked to keeps its type and its **Server** mode
  until those machines have another server or a direct connection. And a save never writes over what
  it didn't open: if the connection was changed somewhere else meanwhile (another window, an import,
  its dashboard), or the server a machine is linked to was deleted, the editor says so and saves
  nothing. Close it and open it again to edit what is there now.
- The editor warns you if you close with unsaved changes (Cancel, ×, Esc or ⌘W).

| Type | Fields |
|---|---|
| Local | shell, arguments, initial folder, environment variables; startup in its section |
| SSH | host (or `~/.ssh/config` alias), port, user, authentication, key, ProxyJump, save password |
| Telnet | host, port |
| Serial | device (`/dev/cu.*`, detected automatically), baud rate; port and text in their sections |
| VNC / RDP | host, port, user, domain (RDP), save password; display and control in their sections |
| Proxmox VE | host, port (`8006`), API token or user+password (2FA), node, resource (QEMU/LXC/Node), VMID, console (`noVNC` or `Terminal`) and the **Detect compatible VMs…** button |
| TrueNAS | mode (Server or Machine), linked server, host, port (`443`), API key or user+password (2FA), target (VM, container, app or system shell) with its name (and an app's container), VM console (`Auto`, `SPICE`, `VNC` or `Serial`), auto-start and the **Choose from the server…** button |
| Unraid | mode (Server or Machine), linked server, host, HTTPS port (`443`), API key, SSH user and port (`root`, `22`), VM, Docker container or system shell, VM console (`Auto`, `VNC`, `SPICE` or `Serial`), auto-start and **Choose from the server…** |

They are saved in `~/.config/cefiro-terminal/profiles.toml`; hosts from the old `config.toml` are
imported the first time.

#### Export and import connections

**Export connections…** and **Import connections…** are in the menu of the **New connection**
button and in the right-click menu of the empty area of the sidebar; a folder's or gateway's
right-click menu has **Export…** for what is inside it.

- **Export**: tick what goes in the file. Folders and gateways above it and the servers its linked
  machines use go with it (marked *needed*). Saved passwords, VPN configurations and keys go only
  if you tick them one by one under **Saved secrets**. Login scripts are excluded by default.
  **Include login scripts with plain-text replies** includes only scripts without Keychain
  replies. Changing the export selection resets this choice. The list shows what each item may have
  saved (a VPN's password and keys are always listed); a ticked secret that isn't in the Keychain
  is counted when the export ends. If `profiles.toml` can't be read, the sheet says why instead of
  showing an empty list. Everything is encrypted with a password of
  at least 8 characters that can't be recovered. If you omit the extension, Cefiro adds
  `.cefiro`. To replace an existing export, select its full name in the save dialog.
- **Import**: choose the `.cefiro` file and type its password. Before anything changes, the preview
  lists what is new, what is already here and what is missing: a gateway, a linked server, a VPN
  configuration or a proxy password. It also names what would run on your Mac when connecting (a
  proxy command, a local profile's own command), what would run on the server (an SSH profile's
  shell command), what a login script would type by itself, and what a connection would open or
  send: a shared folder, the microphone, the printer, your SSH agent, X11, forwards other computers
  can reach, new host keys accepted without asking, a session log or SFTP downloads in a folder of
  its choice, or SFTP transfers that replace files without asking. Names from the file are shown
  shortened and without invisible characters. For what is already here, choose **Keep mine**, **Replace
  them** or **Import copies**. A connection whose gateway is missing doesn't connect directly: it
  waits until you move it. Replacing a server, its port, account or gateway route clears the
  previous saved password unless you import a replacement. This also applies to connections
  already on this Mac that use a replaced gateway. Importing a new WireGuard or OpenVPN
  configuration counts as a route change because the file can specify different servers. The
  password is also cleared if the file protects it less for the same server: VNC encryption or its
  SSH tunnel lowered, RDP without required NLA, a looser SSH host key policy or old algorithms, or
  more Proxmox failover nodes.
- An imported Proxmox, TrueNAS or Unraid machine linked to a server already on this Mac is unlinked if it
  goes out through a gateway the server doesn't use: it keeps the address and asks for the password.
- What isn't in the file stays as it is: an imported item can go inside a folder or gateway you
  already have, but no file moves or changes a folder, gateway or connection it doesn't hold.
- Folders and gateways can be up to 64 levels deep in a file, and a file whose folders end up
  inside themselves is refused.
- The import is all or nothing: if the Keychain refuses a secret or the file can't be written, your
  connections stay as they were.
- Not included: settings, open sessions, `~/.ssh` (keys, `config`, `known_hosts`) and accepted host
  fingerprints. Connections can hold commands that run on this Mac (a proxy command, a local
  profile), so import only files you trust.

The file is one line of JSON with the parameters (Argon2id, 64 MiB and 3 passes; AES-256-GCM)
followed by the encrypted content in base64.

### Gateways

A gateway is the place a profile's connections go out through instead of leaving from the
Mac: a **SOCKS5** or **HTTP CONNECT** proxy (`[user@]host:port`, with its password in a
separate field that is kept in the Keychain), a
**command** that connects its input and output to the destination (`%h %p %r`, like
`ProxyCommand`) or an **SSH jump host** (an alias from `~/.ssh/config`, `user@host[:port]` or a
`a,b` chain, like `ssh -J`). It works for SSH (also for ProxyJump's first hop and
for SFTP), Telnet, VNC, RDP, Proxmox VE, TrueNAS and Unraid.

- A gateway is just another folder in the tree: **everything under it goes out through it**, with
  nothing to pick in the connection editor. Right-click a gateway › **New connection
  here…**, **New gateway here…** or **New folder here…**, or drag things onto it.
  Folders inside a gateway also go out through it.
- **New gateway…** in the **New connection** button's menu (at the bottom of the sidebar), or
  right-click › **New gateway…**. Like the profile editor, the editor has its pages on the
  left. In **General** you choose the type, **VPN** or **Jump** (proxy, command or SSH
  jump host), and its client. Its **Route** section shows where it hangs, the full chain it
  goes out through (This Mac → outer gateways → this gateway, with any that is missing or not finished
  in red), how many connections go out through it (with their
  names) and, if it cannot hang there, why. If the place it was in no longer exists, its location
  shows as missing and it doesn't connect until you choose another. Changing the type clears the
  passwords and the client certificate of the old one. A gateway that was edited, moved or given
  another configuration somewhere else while its editor was open is not written over: the editor
  says so, and you open it again.
- **Nested gateways**: a gateway inside another goes out through it. For example, an SSH jump host
  inside a VPN, or a proxy that can only be reached from a jump machine. A command-type
  gateway cannot go inside another (it runs on the Mac). A VPN can go inside another VPN, up to
  four deep, but not inside a proxy or an SSH jump host: VPNs run in the micro-VM and those on the
  Mac. A FortiGate VPN with SAML can't go inside another VPN either, because its sign-in is made
  from the Mac. See [VPN gateways](#vpn-gateways).
- Inside a gateway there are only remote connections: the local terminal and the serial port
  do not appear when creating a connection there, and cannot be dragged in.
- The status bar shows the active pane's gateway route (e.g. `Office VPN →
  Bastion`), and so does the tooltip on the tab icon. If a gateway has disappeared or its VPN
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
  `~/.config/cefiro-terminal/known_hosts.d/<id>`, and RDP, Proxmox, TrueNAS and Unraid in
  `rdp_known_hosts`, `proxmox_known_hosts`, `truenas_known_hosts` and `unraid_known_hosts` with the prefix `gw/<id>/`. The first connection through a gateway asks for the fingerprint again even if the
  server was already in `~/.ssh/known_hosts`. CAs (`@cert-authority`) and revoked
  keys in `~/.ssh/known_hosts` still apply.
- If the SSH profile also has its own proxy or `ProxyCommand`, the gateway wins.
- Classic VNC does not encrypt: from the gateway to the server the traffic is in the clear, and the
  pane says so (**Partly encrypted**). A server with VeNCrypt certificates or the profile's
  **SSH tunnel** encrypts it all the way (see [Remote desktop](#remote-desktop-rdp-and-vnc)).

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
  to add or remove. With several peers the tunnel is connected while any of them answers, and
  allowed IPs can be written as `wg-quick` takes them (`10.8.0.1/24` is the network `10.8.0.0/24`).
  **Import file…** (a `.conf`) or **Paste** fills in the fields;
  what you see is what gets saved. Lines without a field (`PostUp` and the other `wg-quick`
  commands, `Table`, `FwMark`…) are left out and named under the import buttons: the gateway
  never used them, and they are not saved or exported. **Export .conf…** and **QR code…** take what the fields
  show to another device (the WireGuard app reads both). They hold the private key, so Cefiro
  Terminal warns you first; the file is only readable by you, and is best deleted once imported.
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
  like your phone's authenticator; an HOTP seed is kept with its next counter, `seed,7`,
  which goes up with every code used) and **client certificate** (`.p12`, `.pfx` or `.pem`).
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
- **Routing** (every VPN): what goes through the tunnel. The Mac's own routes and DNS settings
  never change; these rules only apply to the connections that go out through the gateway.
  - **Networks through the tunnel** (`10.0.0.0/8, 192.168.1.0/24`; empty: every destination).
    Other destinations are refused or, with **Other destinations go direct**, leave through the
    Mac's network (or, for a VPN inside another, through the outer one). What belongs to the tunnel
    never goes direct: it fails while the tunnel is down.
  - **DNS rules**: each domain with its own servers, separated by semicolons
    (`corp.example = 10.0.0.53; lab.example`). Without servers, the tunnel's DNS resolves it. The
    most specific domain wins. If other destinations go direct, the outside network resolves
    names without a matching rule, including when the rule list is empty.
  - **Search domains** tried after a short name, besides those the VPN gives.
  - Two VPNs can claim the same networks and domains: each connection uses its own gateway's.
- **Logs** (on an already saved VPN): the tunnel state, with the reason if it dropped, and
  what its client logs in the VM, refreshed every two seconds, with **Copy** and
  **All VM logs** (available when there are no unsaved changes).
- **Electronic certificate**: in *Cisco · GlobalProtect · Ivanti…* (all its
  protocols), *FortiGate*, *IPsec* and *OpenVPN*, **Choose from Keychain…** lists the
  certificates with a private key installed on the Mac (FNMT, the company's…) and uses the
  one you choose; a file can also be imported (`.p12`, `.pfx` or `.pem`). macOS asks
  permission to export it once: Cefiro Terminal stores it in its Keychain entry, because the
  VPN runs in the VM and cannot see the Keychain. It combines with user and password when the
  server asks for both (in IPsec, the *Certificate + user* method). When the
  certificate is renewed, choose it again. Certificates on a card (DNIe, YubiKey) or installed as
  non-exportable cannot be used: their key cannot leave the card.
- **A VPN inside another** (drag it onto the other in the sidebar, or choose it in **Location**):
  connecting the inner one connects the outer one first, and it goes out only through it. If the
  outer VPN drops or is disconnected, the inner one goes down with it and is never sent directly;
  the next connection brings both back. Disconnecting the inner one leaves the outer one up, and
  an outer VPN doesn't disconnect when idle while one inside it is connected. The two servers
  need different addresses. The inner VPN's server name is resolved with the outer VPN's DNS rules.
- **OTP and push**: if the VPN asks for a one-time code, a second factor or to confirm
  a *push*, the question appears in the tab that is connecting: type the code (or
  `push`, depending on what the server asks) and Return. Ctrl-C cancels the connection.
- The configuration, passwords, token seeds, keys and certificates
  are stored in the **Keychain** (`gateway:<id>`), never in `profiles.toml`. If you change a VPN's
  server or how it is trusted (its CA or fingerprint), type the password again: the saved one is
  not sent to another server. If the Keychain can't be read, the editor says so and doesn't save.
- The VPN connects by itself the first time you open a profile that goes out through it; the tab
  shows the progress. The sidebar shows it with a dot (green *connected*, amber
  *connecting*, red *down*). If the tunnel drops, the status bar route turns red and
  the tab shows a **!**. Right-click in the sidebar, or click the route in the
  status bar: **Connect VPN** / **Reconnect VPN**, **Disconnect VPN** and
  **Logs**.
- The **Gateways** menu lists the VPNs with their state so you can connect them (in a tab that
  asks for the OTP if needed and closes by itself when connected) or disconnect them.
- **Disconnect when idle**: on the gateway, the time (15 min, 1 h, 4 h, 8 h or never)
  after which the VPN disconnects if no connection remains open through it. It reconnects
  by itself when you open a profile that uses it.
- When the Mac wakes up or changes network (another wifi, cable, hotspot), the VM sets its clock
  and renews the tunnels: WireGuard changes port and openconnect and OpenVPN reconnect
  without waiting for them to expire. A dead tunnel is detected in about 30 seconds. A network
  that is only added (joining a wifi with the cable plugged in) leaves the tunnels as they are
  while all of them are connected and the Mac still reaches the Internet the same way.
- **Kill switch**: connections of a VPN gateway can only leave through its tunnel. If the
  tunnel drops, they fail instead of leaving through your normal network. Names are resolved with the DNS
  the VPN provides.
- The VM starts in under a second, uses about 60 MB of memory with several VPNs and keeps
  running when you quit Cefiro Terminal as long as VPNs are connected; without them it shuts itself down after
  ten minutes. A VPN that failed to connect, or dropped, and stays down for those ten minutes with
  no connection open doesn't keep it running. **Settings › VPN gateways** shows its state, lets you restart it (so it
  picks up new processors and memory; gateways that were connected reconnect
  by themselves and, if one asks for a code or an approval, Settings closes and its tab
  opens to answer, or waits for an open editor to close) or shut it down, view the logs (one for each
  tunnel in the VM, with its state, plus those of the VM, the console and the network) and change
  processors and memory. While it is running, **Monitoring** draws, in two
  real-time charts (the last minute, one sample per second), CPU and
  memory use inside the VM. A specific VPN's logs can also be opened from its context
  menu or on the Logs page of its editor.
  Current VM images include received and sent MB in the tunnel log. These
  totals include tunnel overhead and reset when the gateway is recreated.
  WireGuard also shows the age of the oldest peer handshake once all peers
  have connected. Older images omit these readings.
  The log also shows the tunnel's **round trip**: every ten seconds the VM sends a DNS query
  through the tunnel to the VPN's first DNS server, and the line names that server and says
  how long ago it answered. *Out of date* means it answered before but no longer does; *not
  measured* means there is nothing to show, because the VPN gives no DNS server, it hasn't
  answered yet or the VM is from an older version.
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
  **font size**. The theme is chosen from the same pictures as in Settings, with a filter by name;
  the × goes back to the app's.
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
successful login, and is deleted automatically if it stops working. The saved password is the
connection's as it is now: a tab that is still open after its connection was deleted, or changed
to another server, port, user or route, asks for the password and neither uses nor changes the
saved one. A password or a code typed wrong at a keyboard-interactive prompt is asked for again,
up to three times, without signing in from the start; the password saved is the one the server
took. If the server asks for
something more after accepting the key or the password (a one-time code, for example), the login
goes on with that, also with a single method chosen. If the server stops answering during the login,
it is given up after two minutes, not counting the time you take to type. Host fingerprints are
verified against `~/.ssh/known_hosts`; as in OpenSSH, a line without a port also counts for the
host's other ports, but only to accept or revoke a key, never to say that it has changed. A host
whose name the file would read as something else (with `*`, `?`, `!`, a comma or brackets, or
starting with `|`, `@` or `#`) is never written there, since the line would cover other hosts: its
key is asked about on each connection.

- **Agent selection** follows `IdentityAgent` in `~/.ssh/config` for both login
  and agent forwarding. Set an absolute socket path (quote paths with spaces),
  a path starting with `~/`, or an environment variable such as `$MY_AGENT`.
  The default is `SSH_AUTH_SOCK`. Use `none` to disable the agent for a host.
  `ForwardAgent` can also name a socket or a variable, to forward another agent;
  if the variable isn't set, no agent is forwarded.
  Apps opened from Finder only see variables in their own environment.
- **Paths in `~/.ssh/config`**: `IdentityFile`, `CertificateFile`, `IdentityAgent` and
  `ForwardAgent` take `${VARIABLE}` and OpenSSH's tokens (`%d`, `%h`, `%n`, `%p`, `%r`, `%u`,
  `%C`…). Of `ProxyJump` and `ProxyCommand`, the first one that applies to the host wins.
- **OpenSSH user certificates** can come from the agent or from one or more
  `CertificateFile` entries. Without an explicit entry, Cefiro looks for a
  sibling such as `~/.ssh/id_ed25519-cert.pub` alongside the identity. It pairs
  the certificate with the matching private key on disk or in the selected
  agent. With `IdentitiesOnly yes`, an `IdentityFile` can point to the public
  key of an identity held by the agent.
- **Host certificates**: if `known_hosts` has a `@cert-authority` line that covers the
  host, Cefiro Terminal requests the certificate and accepts it without asking when that CA signed it, it is
  valid and it is for that name. Otherwise, it falls back to the normal key (and asks as usual).
- **Keys**: **⋯** → "Install public key…" adds a public key to `~/.ssh/authorized_keys` of the
  account you are signed in to (like `ssh-copy-id`). It shows the account, server, route, exact line
  and fingerprint before you press **Install**. Pick a key from `~/.ssh`, another `.pub`
  file, or **New key** to make an Ed25519 pair: choose where to save it, a comment and a
  passphrase. It never replaces an existing file. Only the public key is sent; the private one stays on
  the Mac. A key that is already authorized is not added again, and the keys already there are
  kept. Closing the sheet stops it if it has not written yet. To sign in with a new key,
  choose it in the connection or add it to the agent.
- **Port forwarding** in the profile or live (right-click in the terminal or **⋯** →
  "Port forwarding…"):
  - Local `8080:db.internal:5432` (like `ssh -L`)
  - Remote `9000:localhost:3000` (like `ssh -R`)
  - SOCKS `1080` (like `ssh -D`; SOCKS4/4a/5)

  They restart on reconnect. `LocalForward`, `RemoteForward` and
  `DynamicForward` from `~/.ssh/config` are also read. In the live dialog each forward shows whether it is
  **Saved** (it comes from the profile or `~/.ssh/config` and every one of its tabs starts it) or
  **Not saved** (added live: the tabs that share the connection have it too, and it disappears
  when the last of them closes), its state (active,
  starting, on connect or failed) and, if it fails, the error right below.
  A forwarded connection whose program stops reading waits by itself: the terminal, SFTP and the
  other forwards go on.
- **Forward the agent** (`ForwardAgent`) and **X11** (`ForwardX11`; needs XQuartz).
- **Proxy**: SOCKS5 or HTTP CONNECT (`[user@]host:port`) or a command
  (`ProxyCommand`, with `%h %p %r`), also from `~/.ssh/config`. The proxy password has its own
  field and is kept in the Keychain (`<profile>:proxy`), never in `profiles.toml` or
  `session.toml`. Passwords that earlier versions wrote in the address move there when the app
  starts; if the Keychain is locked or refuses, they keep working as they were and the move is
  tried again next time. If you change the proxy type, address, user or gateway route,
  enter the password again before testing, duplicating or saving the connection.
- **Network**: keepalive (or none), connection timeout and zlib compression.
- **Security**: what to do with a new host key (ask, accept or reject it),
  try only the chosen key (`IdentitiesOnly`) and allow legacy algorithms (SHA-1,
  CBC) for old equipment.
- **Session**: reconnect by itself if it drops (see
  [Logging and reconnection](#logging-and-reconnection)), `TERM` and remote environment variables (the
  server must accept them with `AcceptEnv`). To open a program instead of the shell,
  type it in "Shell".

### Telnet

What Return sends (CR NUL, CR+LF, LF or CR), local echo (no, always or only if the server does not
do it), the terminal type announced, raw mode (TCP without negotiating anything, for
terminal-server consoles) and reconnect by itself if it drops (see
[Logging and reconnection](#logging-and-reconnection)). A link that dies in silence is noticed in
about a minute, directly or through a proxy gateway, instead of leaving the tab as it was.

### Serial

- **Device**: the ports present when the editor opens, named after the USB product
  (hover one for its path, vendor, `vendor:product` IDs, serial number and USB location);
  the refresh button looks again. Picking a port also remembers its adapter: its IDs plus its serial
  number or, if it has none, the USB port it is plugged into.
- **Baud rate**: any rate. Rates outside the classic termios list (such as 250000 or
  921600) are set with `IOSSIOSPEED`, or with the exact rate through termios when the
  driver doesn't support it. If neither works, the error says so.
- **Port**: data bits (5–8), parity (none, even, odd), stop bits (1 or 2),
  flow control (RTS/CTS or XON/XOFF), DTR and RTS on open (turn them off if the board
  resets on connect) and reopen the port by itself when USB is reconnected.
- **Text**: what Return sends (CR, LF or CR+LF), newline on receiving LF, local echo,
  pauses between characters and between lines when pasting, hexadecimal view and a timestamp on each line.
- **BREAK**: ⇧⌘B or Edit › Send BREAK (serial).
- **Modem lines**: while the port is open, the status bar shows **DTR** and **RTS**,
  which you can click to raise or lower, and **CTS**, **DSR**, **DCD** and **RI**, lit
  while the device asserts them. The lines are read four times a second. With RTS/CTS
  flow control the driver drives RTS, so it can't be clicked. If the driver refuses a
  change, or accepts it and leaves the line as it was, the status bar says so for a few
  seconds. A change lasts for the tab, including when the port reopens after a replug.
  The profile's DTR and RTS options set how the port starts. Ports whose driver
  reports no lines (Bluetooth, pseudo-terminals, some adapters) show **No modem
  lines**. **Session details** (⌘I) lists the lines, the adapter and the path opened.
- **Unplugging and plugging back**: when the adapter comes back under another name
  (boards named after the USB port they are in), the tab opens it there and says so.
  With *Reopen the port when the USB is plugged back in*, the tab waits for the same
  adapter and, if it has several ports, for the same one of them: a different one at the same path is reported and not opened. If the port is there but can't be
  opened yet, it keeps trying for half a minute. Esc stops
  waiting, and R then opens whatever is at the path. Whatever was still being sent
  when the device went away is not sent to it afterwards.

### Fitting a serial console to the pane

A serial line carries no window size, so the machine at the other end keeps drawing for 80×24.
Cefiro Terminal tells it: when the serial console of a TrueNAS or Proxmox VM, or a serial port, connects or
its pane changes size, it types `stty rows … cols …` in the guest's shell and takes the line off
the screen.

- It does so only after half a second of quiet at an **empty prompt that it recognises**:
  `user@host:~$`, `[user@host ~]#`, `user@host ~ %`, `host:~#`, `user@host[~]#` and the like. It types nothing
  at a login or password prompt, in an editor, a bootloader, a database client, after something
  you have typed, while something pasted is still being sent, in read-only panes or while a login
  script runs.
- The prompt has to be the whole line and end in `$`, `#` or `%`. One that ends in anything else
  (`>`, `❯`), or that shows a folder with a blank in its name, is not fitted, whatever is on its line.
- A program that is already open, such as nano, keeps its size. The new one arrives when you leave it.
  It is told apart by the alternate screen, by the mouse, or by anything drawn below the line of the
  cursor (the status line of tmux, the help of nano). What a program left below a prompt counts
  too, until the screen is cleared. GNU screen without a status line, or tmux with its status line
  off, shows none of them: there the line is typed in the shell inside it.
- Each size is typed once per host. A new connection or a login prompt starts over. It can appear in the
  history of shells that don't leave out lines starting with a space.
- If `stty` fails in the guest, the line and its error stay on the screen.
- Turn it off in Settings › Behavior › **Fit serial consoles to the pane**.

With any other prompt (just `#`, for example), do it by hand:

Open **Session details** (⌘I) to see the current **Columns × rows**. In a TrueNAS
web shell, the sheet also reports the server's acknowledgement. **Resize unconfirmed**
means the request failed, timed out or could not be sent. A VM's serial TTY may still
have a different size even if the TrueNAS host accepted the change.

At an idle Unix shell prompt inside the guest, run `stty size`. It prints rows first,
then columns. If they differ, use **Copy guest resize command** in Session details.
Review the command, paste it at the guest prompt and press Return. For example, a pane
of 112 columns and 35 rows uses `stty rows 35 cols 112`. Redraw with Ctrl+L and run
`stty size` again. Repeat after changing the pane size if the guest cannot track it.

### Login script

On any profile: "wait → type" pairs. Cefiro Terminal watches the output (without colors) and when the
text appears (or `/regex/` if it is between slashes; empty = as soon as it starts) it types the
reply and presses Return. It accepts `\n \t \e`. Useful for menus, `sudo -i`, `cd`, etc.
Each read is matched before old data is discarded. When the unmatched text exceeds
16 KiB, about 8 KiB are retained for matches spanning the next read.
Replies are plain text in `profiles.toml` unless you tick **Secret** beside the reply.
Review the prompt, tick **Secret** to mask an existing reply and save to move it to the
macOS Keychain. Cancel leaves the original unchanged. Unticking clears the field so a
protected reply never appears in plain text. Re-enter it when changing the prompt or
destination, or saving a copy. Missing or denied Keychain access stops the entire script.
If you type in the pane while the Keychain is opening, the delayed script is skipped.
Session files store a script fingerprint. Restoring a tab only runs an unchanged script
from its original profile and destination. Earlier backups may still contain plain text.

The script runs once on each connection, from its first pair: again after a reconnection, and
never on the text that Cefiro Terminal prints while the connection is down. A pair whose text
hasn't appeared stops waiting when the connection drops, and a minute after you first type
something in the session, so that a reply is not typed later at something else that asks for
the same text. What you type while it is still connecting (a password, the answer about a
host key) doesn't start that minute.

### Remote desktop: RDP and VNC

When ⌘V shares clipboard text, oversized offers stop before the paste shortcut reaches the
desktop. The limit is 4 MiB for RDP and 1 MiB for VNC and SPICE. Typed paste has a separate limit.

**RDP** (Windows; IronRDP) and **VNC** (vnc-rs) profiles. The pane first shows the
connection console (password, server fingerprint) and, once connected, becomes the
remote desktop, fitted to the pane. When the mouse is over the remote image (except in
view-only mode), the local macOS pointer is hidden so you only see the remote desktop's.
Tabs, splits and session restore work the same as with a terminal.

- **RDP**: TLS + NLA (CredSSP/NTLM). If the server has no NLA (like xrdp), Cefiro Terminal
  connects again over TLS only, and signs in with your password after checking the server's key.
  Servers with an RSA key shorter than 2048 bits are refused. The
  first time it shows the SHA-256 fingerprint of that key and remembers it in
  `~/.config/cefiro-terminal/rdp_known_hosts`. In the profile's sections (each with
  **Reset this section**):
  - **Display**: resolution fitted to the window (and following it when resized) or fixed
    (1280×720 … 3840×2160, or custom), optimize for Retina, Windows scaling
    (automatic or 100–300 %) and color quality (32, 24, 16 or 15 bits).
    At 32 bits Cefiro offers the MS-RDPEGFX graphics pipeline without AVC/H.264.
    The RDP server built into KDE Plasma up to 6.6 only sends H.264 and closes the connection: use xrdp or VNC there.
    Classic bitmap updates remain available. Pointer shape changes are drawn
    locally and can update independently of the desktop image.
  - **Devices**: two-way text clipboard (up to 4 MiB), one-way to the remote, one-way from the remote
    or off; sound on this Mac or no sound; the Mac's microphone; a folder
    of the Mac as a drive in Windows; printing to the Mac's default printer.
  - **Experience**: connection speed (sets the checkboxes), desktop background,
    font smoothing, composition, drag with contents, animations, visual
    styles, pointer shadow and compression.
  - **Keyboard**: Windows keyboard layout for the session, swap mouse buttons,
    reconnect only if it drops (Esc cancels it; signing out of Windows or another client taking
    the session is not a drop; see **Reconnect by itself** below), and **Require NLA** (off by default; on, a server without
    NLA is refused instead of tried over TLS only).
  - When the connection drops, Cefiro Terminal reconnects with the cookie the server
    handed out, so Windows resumes the same session. The cookie is only returned to the same
    server with the same key, lives in memory and is forgotten when the session ends. If the
    server doesn't take it, it signs in again as usual.
  - If a farm (RDS) redirects the connection to another server, Cefiro Terminal follows it through
    the same gateway, with its session and routing token, and checks that server's key like
    any other's. It gives up after 4 redirections in a row.
- **VNC**: VNC password, or macOS user and password for another Mac's "Screen Sharing"
  (ARD authentication). Tight (JPEG), ZRLE, CopyRect and Raw encodings.
  - **Security** chooses the encryption (VeNCrypt: TLS with the server's certificate).
    **When the server offers it** (the default) uses it when it can and says so when it can't,
    **Required** refuses to connect without it, and **Off** is classic VNC. The first time it shows the
    certificate's SHA-256 fingerprint and remembers it in `~/.config/cefiro-terminal/vnc_known_hosts`; if it
    changes, or the server stops offering that encryption, the connection is refused. TLS without a certificate, TigerVNC's default,
    can't prove who the server is: Cefiro Terminal doesn't count it as encryption or use it.
    With a user in the profile it signs in with that user and password (X509Plain).
  - **SSH tunnel to the server's host** signs in with SSH to the same machine, like an SSH profile
    does (`~/.ssh/config`, agent, keys and known hosts), and goes on from there to its VNC port
    on `localhost`. It suits servers that only listen locally or have no encryption.
  - **Display** lets you fit the image to the window, use actual size (the image
    scrolls with the pointer) or choose **Resize desktop**. Choose millions or
    thousands of colors (16 bits, faster) and optionally draw the pointer locally.
  - **Resize desktop** asks a single-monitor server supporting ExtendedDesktopSize
    to change resolution once the pane size settles. This can affect everyone
    sharing the desktop and is off by default. In view-only mode, on a server
    with several displays or if the request fails, Cefiro fits the image locally.
    The same option applies to the desktops of Proxmox, TrueNAS and Unraid profiles.
  - The clipboard carries any text with servers that have the extended clipboard (TigerVNC,
    UltraVNC, noVNC…). Classic VNC only has Latin-1: `año` and `café` arrive as they are, typographic quotes,
    dashes, `…`, `•`, `€` and `™` become `"`, `-`, `...`, `*`, `EUR` and `(TM)`, and anything else
    becomes `?`. If the server sends that copy back, the Mac's clipboard keeps the original. Texts over 1 MiB are not transferred in either direction.
  - **Control**: view only (how it starts; ⇧⌘L changes it live), clipboard (in
    both directions, only to the remote, only to the Mac or none; what you copy on the Mac
    is transferred on click, unless something was copied on the remote after it), send ⌘ as Ctrl for PC or Linux, share the session with other
    viewers and reconnect by itself.
  - **Control › Keyboard of the VM** sets the layout for typed paste when the VNC server
    accepts QEMU extended keys. This works in TrueNAS, Unraid and Proxmox VM consoles
    and in direct VNC connections to QEMU. If `https://` comes out as `httpsñ--`, choose
    **Spanish** for a VM using the Spanish keyboard, save and reconnect. If you open the
    VM from a dashboard, set the layout in the server profile.
  - Cefiro detects support for extended keys. VNC doesn't report the active keyboard
    inside the VM. **Like this Mac's** uses the closest layout to the Mac's when the
    paste starts, or US if none matches. On other VNC desktops this default keeps
    sending characters. Without extended keys the server always translates the characters.
- **Caps Lock** follows the Mac when you connect, return to a desktop or change the lock
  while controlling it. RDP and SPICE support this directly. VNC requires a server that
  reports QEMU LED State, as many VM consoles do. Cefiro leaves the lock alone in
  view-only mode and on VNC servers that do not report its state. RDP sends all locks
  together, with Num Lock on for the numeric keypad and Scroll Lock and Kana Lock off.
- **Reconnect by itself** (RDP and VNC): a desktop that was up and drops is tried again after 3 seconds,
  and then less and less often, up to once a minute, until it comes back or you press **Esc**. The band
  says how long until the next try. It stops, and waits for **R** or **Return**, if the server refuses
  the credentials or its key isn't the known one, or if something would have to be asked. A password you typed is
  kept in memory only while it reconnects.
- A server that is still connected but reads nothing of what is sent to it for 30 seconds counts as a dropped
  connection. Closing the pane ends its connection at once, also then.
- Desktops of up to 64 megapixels and 16384 pixels per side are shown (5K, 6K and 8K included). A larger one is refused
  with its size: lower its resolution on the server.
- If `rdp_known_hosts` or `vnc_known_hosts` exists but can't be read, Cefiro Terminal refuses the connection and leaves
  the file as it is: without it, it can't tell a known server from an impostor.
- If a key you have just accepted can't be saved there (a folder that can't be written, a full disk), the connection
  goes on and says so: the key is trusted for that connection only, and you are asked again next time.
- Keyboard: text (with accents, ñ, dead keys, ⌥ symbols and input methods) is sent as text, whatever the
  layout on each side; special keys and ⌃+key as keys. RDP sends the position of the key you press, as
  Microsoft's clients do. If Windows uses another layout and a shortcut does something else (⌃Z redoes, ⌃A
  closes), choose the Windows layout in the profile's **Keyboard** section: each shortcut then goes to the key that
  has that character there. ⌥ with a special key is Alt with that key, and Alt stays down for as long as you hold ⌥:
  ⌥⇥, ⇥, ⇥ walks through the remote's window switcher. Keys still held are let go when the pane loses the keyboard.
  **⌘V** uses the remote clipboard on RDP when sharing to the remote is enabled. On VNC
  it types the text unless **Send ⌘ as Ctrl** is on, in which case it sends Ctrl+V.
  **⇧⌘V** always types the clipboard character by character (cancel with **Esc**).
  **⌥ + drag** or **⇧⌘C**
  copies text from the screen using **native OCR (Apple Vision)**, from one line across the whole desktop
  to a full window (the first time, macOS needs some seconds to prepare it); ⌥ + click, without dragging, is an Alt + click on the remote; the other ⌘ shortcuts
  remain Cefiro Terminal's. A bar over the image (not covering it) offers **Copy text**
  (OCR, ⇧⌘C), **Paste** (⇧⌘V; while it types it becomes **Stop pasting** and a notice says
  which desktop it is typing into), **Ctrl+Alt+Del** (including physical Control+Option+forward Delete, asks for confirmation first, since some systems
  restart immediately), **Keys** and, if the pane was opened from a profile, a button to edit the
  connection (as long as the profile is still saved).
- **Function and special keys**: macOS maps the top row to system controls (brightness, volume, Mission
  Control), so function keys require **fn** (for example `fn+F10`) unless *Use F1, F2, etc. keys as
  standard function keys* is enabled in macOS Keyboard settings. For function keys and PC keys absent
  from a Mac keyboard (**Esc**, **Tab**, **F1–F12**, **PrtSc**, **Ins**, **Del**, **Home**, **End**,
  **PgUp**, **PgDn**), open **Keys** in the desktop toolbar. **Ctrl**, **Shift**, **Alt** and **Win**
  stay active for the next key pressed—either on screen or on your physical keyboard (such as **Win**
  then **R**, or **Ctrl**, **Alt**, then **F2**); click an active modifier a second time to send it on
  its own (for example **Win** to open the Start menu).
- **Remote control / View only**: **⇧⌘L**, the **⋯** menu or the status bar lock
  switch live between controlling the desktop and only watching it, without saving it in the
  profile (the VNC profile's "View only" option only sets how it starts). In view only, nothing from the keyboard, mouse or clipboard
  reaches the remote; Paste, Ctrl+Alt+Del and Keys are hidden and
  OCR keeps working. With the status bar hidden, the toggle is in the desktop's
  bar.
- An RDP or VNC desktop can only read or replace the Mac's clipboard while you are working on it: with a click,
  key or scroll there in the last minute, or in the last 10 seconds if you have gone to another pane or app
  (moving the pointer over it doesn't count). Never in view only. If you copy something on the Mac while a copy
  from an RDP desktop is still on its way, yours stays.
- The shield in the bar over the image says how much of the route is encrypted: green, all the way to
  the server; yellow, **Partly encrypted** (only up to the gateway) or **Not encrypted**.
  Its tooltip and **Session details** (⌘I) give the protocol.
- The password can be saved in the Keychain. One typed when connecting by RDP is saved once the server
  accepts it. A server without NLA has to confirm the sign-in: Windows does; xrdp doesn't, so save the
  password in the profile.

### Proxmox VE (`Server / Cluster`, `Machine`, `noVNC` and `termproxy`)

**Proxmox** profiles with a direct connection to the Proxmox VE HTTPS API (port `8006`),
compatible with gateways (VPN, SSH jump host, proxy), in **two modes**:

- **Server / Cluster mode**:
  - Automatically detects whether the target is a **single server** or a **multi-node cluster**
    (showing the cluster name, quorum and per-node state, and saving the other nodes as an
    automatic fallback in case of an outage). The profile editor lists them under **Failover
    nodes**, where each can be forgotten; they get the same credentials, so they are dropped when
    the profile's host, port or gateway changes.
  - Opens an **interactive Dashboard tab**. The header summarizes the server or cluster
    (nodes online, quorum and address) and offers **Node shell** (`⌥+click` opens it in a split
    pane). The filters stay fixed above the list: **All / Running /
    Stopped** with counters, cluster nodes, **Incompatible** and search by name,
    VMID, node or video. Machines whose state Proxmox can't tell (their node is off or doesn't
    answer) go apart, under **Unknown**, with nothing to start or connect to.
  - Each machine takes a row with name, type · VMID, CPU and memory use, node and state,
    and shows a single action: **Connect · noVNC/Terminal** if it is running (`⌥+click` opens it
    in a split pane) or **Start** / **Resume** if not. The **⋯** button or a right-click
    opens the rest: **Start and connect** (waits for the boot and opens the console
    by itself), **Open in a split**, the other console mode for hybrid VMs, **Save
    as connection** (linked to the server) and **Restart…** / **Shut down…**, which ask for confirmation
    showing the machine, its VMID and its node. While an action is in progress, the row shows it
    (Starting…, Shutting down…, Restarting…). If one fails, the error stays in sight while the
    list is read again.
  - The list shows as soon as the server answers; the consoles of a large inventory are
    detected afterwards, running machines first, and the header counts those left. The
    dashboard reuses successful detections for up to five minutes while the machine keeps its
    name and state. Opening a console and running manual detection check the configuration
    again, and so does `⌥+click` on **Refresh**, whose tooltip says how many requests the last
    refresh made and how long it took.
  - With a user and password, the dashboard signs in once and keeps its Proxmox ticket in
    memory, renewing it before it expires, for that account, server and route only (never on
    disk). With **2FA** it asks for the one-time code (or a recovery code) once; it asks again
    when the ticket can no longer be renewed. If you are typing somewhere else when it asks (another
    pane, a sheet, another tab), the form waits: its field takes the keyboard when you click the
    dashboard or come back to it. The door button in the header **signs
    out**: it forgets the ticket and asks for the password again. The dashboard then stays signed
    out until you type it, even if it is saved in the Keychain: **Refresh** waits meanwhile. If the session
    expires just before a power action, a snapshot or a media change, Cefiro Terminal says that
    nothing was done instead of sending it twice. If the connection is lost after sending it, it says
    that the result couldn't be checked. An account whose only second factor is a
    security key (WebAuthn) needs an API token here.
  - **⋯ › Snapshots…** (VMs and containers) lists the machine's snapshots and takes, rolls back
    or deletes one; **⋯ › CD/DVD…** (VMs) shows its drives, **ejects** an image or **inserts** an
    ISO from the storages of its node. Only what the account may do is offered
    (`VM.Snapshot`, `VM.Snapshot.Rollback`, `VM.Config.CDROM`), each change asks for confirmation with the
    machine, its VMID, its node and what will change, and the sheet follows the Proxmox task until it ends
    or fails. A container has no drives, so its sheet only has snapshots. Closing the sheet doesn't stop the task: the dashboard says how it ended.
  - **⋯ › Open in Remote Viewer (SPICE)** (running VMs with a `qxl` display) opens the SPICE console
    in the viewer installed on the Mac for `.vv` files, such as virt-viewer. It goes out through the
    profile's gateway: Cefiro Terminal opens a port on this Mac only (`127.0.0.1`) for
    Proxmox's SPICE proxy (`3128`) and closes it with the viewer. noVNC remains
    the console inside Cefiro Terminal.
- **Specific machine mode**:
  - You can link it to an already saved **Server / Cluster** profile (inheriting host, port,
    Keychain token, fallback nodes and gateway without duplicating credentials) or enter
    direct details.
  - **Detect compatible VMs…** button: queries the server/cluster and inspects each
    machine to show only the compatible configurations along with their detected
    video format (templates or VMs with `vga: none` without `serial0` are filtered out, with an optional
    selector to inspect the reason).
  - **HA migration and auto-start**: if a VM migrated to another cluster node, Cefiro Terminal
    finds the current node automatically; if it is stopped or paused, it asks whether to start or
    resume it (or does it by itself with the option *"Start automatically if stopped when
    connecting"*). If it doesn't start, the console shows the error of the Proxmox task.
  - **Reconnect only if the connection drops** tries again with a growing wait, up to a minute, until
    the console is back. It stops if the sign-in, the certificate or the start of the machine is
    refused, or with **Esc**. A try it makes by itself never starts or resumes the machine, not even with
    *"Start automatically if stopped when connecting"*: a machine you shut down stays off, the pane
    says it is stopped and waits, and **R** or **Return** starts it as the profile says. It works the
    same in TrueNAS machines.
  - Through an SSH jump host, the API and the console share one connection to it: one sign-in, also with a code.
  - A text console whose network goes silent counts as dropped after about two minutes (with
    Proxmox VE 6.2 or later).
- **Automatic video and console detection (`Auto`)**:
  - Inspects `vga`, `serial0` and `cmode` of each machine and automatically chooses **noVNC**
    (graphical, including `std`/`virtio`/`vmware`/`qxl`) or **native Terminal (`termproxy`)**
    (for `vga: serial0`, `vga: none + serial0`, LXC containers and the node shell). On
    hybrid VMs (`vga` + `serial0`) it offers both modes (in the Dashboard, the other one is in the
    **⋯** menu).
  - **Serial ports beyond `serial0`**: the text console attaches to a port configured as a
    socket (`serialN: socket`, from `serial0` to `serial3`). With `vga: serialN` it uses that
    port, or `serial0` if `serialN` is not a socket. In every other case it uses the first
    socket in order, so a VM with `vga: none` and only `serial2: socket` opens `serial2`.
    Auto offers the text console as the second mode of a graphical VM only when `serial0`
    is a socket. For a graphical VM whose only socket is `serial1`–`serial3`, choose
    **Terminal** in the profile and that port is used. Choosing the port needs
    `VM.Audit` to read the machine's configuration. Without it, Auto tries noVNC first and,
    if Proxmox refuses it, asks for a text console without naming a port.
  - In **noVNC**, it solves the classic copy-and-paste problem with **paced typed
    paste** (**⌘V** / **⇧⌘V**, which works in BIOS, GRUB, Linux TTYs and login
    screens with no agents installed, cancelable with **Esc**), RFB clipboard when there is an agent,
    and **text copy by native macOS Vision OCR** (**⌥ + drag** or **⇧⌘C**).
- **Authentication and TLS (TOFU)**: **API token** (`PVEAPIToken=user@realm!tokenid=secret`,
  recommended) or **User and password** with interactive **2FA / TOTP**, storing secrets in
  the macOS Keychain and pinning self-signed certificates per gateway in
  `~/.config/cefiro-terminal/proxmox_known_hosts` before sending credentials. If the Dashboard asks for the
  secret, **Save in the macOS Keychain** saves it as soon as you sign in, and the
  server profile (and linked machines) use it from then on. If Proxmox refuses a saved one when
  opening a console, it is asked for again there; the saved one is replaced only by one that works.

### TrueNAS (`Server`, `Machine`, SPICE, VNC and text consoles)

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
  - Each VM, container or app takes a row with name, detected consoles (`SPICE · Serial`,
    `VNC · Serial`, `Shell`…), vCPU, memory and state, and a single action: **Connect ·
    SPICE/VNC/Serial/Shell** if it is running (`⌥+click` in a split pane) or **Start** /
    **Resume** if not. **⋯** or a right-click opens the rest: **Open in a split**, the
    other consoles of a VM (**Open with Serial**, and **SPICE** if it also has VNC), a **Shell in** each
    container of an app with several, the **Logs** of each container of an app, **Start and connect**,
    **Save as connection** (linked to the server) and **Restart…** / **Shut down…**, with
    confirmation. An app has **Stop…** instead, and is "restarted" by redeploying it. While an action
    is in progress the row shows it (Starting…, Shutting down…, Restarting…) and its buttons wait, until
    the list shows what came of it.
  - The list is **live**: the header says **Live** while TrueNAS tells the dashboard what
    changes, and only that is read again. If the connection drops it says **Reconnecting…**,
    tries again with a growing wait (**Refresh** tries now) and then reads everything, so nothing that
    changed meanwhile is missed. On servers without events, or with an account that may not receive
    them, it says **Not live** and why, and **Refresh** reads the list as before.
    After **Sign in again**, Refresh waits for you to submit the new credentials.
    The same applies to the Unraid dashboard.
- **Machine mode**: connects directly to a **VM**, a **container**, an **app** or the
  **system shell**. It can inherit host, Keychain credentials and gateway from an already saved
  **Server** profile, or carry its own. **Choose from the server…** lists what the
  server runs and fills in the type and name. If the machine is stopped or paused, it asks whether to
  start or resume it (or does it by itself with *"Start automatically if stopped when connecting"*).
- **Consoles**:
  - **VM**: in `Auto`, its **VNC** display if it has one (TrueNAS 25.10 and later), else its **SPICE**
    display (what TrueNAS gives a VM by default), and otherwise the **serial console** (`virsh console`, exit with
    `Ctrl+]`). A display that can't be reached is explained, and in `Auto` the next console opens
    instead.
  - Both displays open in a pane, with view only, text recognition (**⇧⌘C**, or **⌥** and drag) and
    **⌘V**, which types the Mac's text key by key: it works at a boot menu or a sign-in screen too. TrueNAS's
    password for the display is used by itself; Cefiro Terminal asks for it only if the user may not see it, or if
    a SPICE display refuses it. A password changed in TrueNAS while the VM runs applies when the VM starts again.
  - **SPICE** goes through TrueNAS's **web display** when the VM has it on (it is by default): encrypted, at the API's
    address and through the profile's gateway. With the web display off it goes straight to the display's port, unencrypted:
    the pane warns of it, also through a gateway, where the traffic travels in the clear from the gateway to the server.
    With the SPICE agent in the VM (`spice-vdagent` on Linux, the SPICE guest tools on Windows) the
    clipboard goes both ways and **Resize desktop** changes its resolution, as far as its desktop
    environment follows. Texts over 1 MiB are not transferred; when you copy one on the Mac, the VM is told
    that the text it was offered before is gone, so it can't paste that one. Sound, USB devices and shared
    folders aren't supported.
  - A SPICE display shows to **one viewer at a time**: opening it takes it from whoever had it. When that happens to
    a pane, or the VM stops, the pane says so and waits for you instead of reconnecting by itself.
  - Through an SSH jump host, the API and the display share one connection to it: one sign-in, also with a code.
  - Set **Control › Keyboard of the VM** to the layout used inside the guest for SPICE
    typing and paste, and for VNC paste with QEMU extended keys. By default it follows
    the Mac's layout (US if unknown). Windows types a few characters differently from
    Linux, including `~` on a Spanish keyboard. VNC uses the Linux mapping. SPICE
    can identify Windows through its guest tools.
  - **VNC** goes to the port TrueNAS provides, at the server's address; if nothing answers there and the
    display listens on a single address of its own, that one is tried next. If it only listens on `127.0.0.1`, it
    can't be reached: change that address in TrueNAS, or give the VM a SPICE display.
  - **Containers** (Incus in 25.04/25.10, LXC from 27), **apps** (Docker; a specific
    container with *Container (service)*, or the first one running) and the **system shell**:
    a native terminal over TrueNAS's web shell (`/websocket/shell`), with a single-use
    token and the window size synchronized.
  - **Logs of an app's container** (from the dashboard): the last 500 lines and those that
    follow, read-only, until the pane is closed; the terminal's scrollback limit bounds what is kept. They
    belong to that exact container: if the app is redeployed, the pane says the container is gone
    instead of following another one.
- **Authentication and TLS (TOFU)**: **API key** (with its user; Cefiro Terminal only sends it
  over HTTPS, because TrueNAS revokes keys used unencrypted) or **user and password** with the
  **one-time code (2FA)** asked for on connect. The Dashboard needs an API key or a
  user without 2FA. Secrets go to the Keychain and self-signed certificates are pinned per
  gateway in `~/.config/cefiro-terminal/truenas_known_hosts` before sending credentials. If the
  Dashboard asks for the secret, **Save in the macOS Keychain** saves it as soon as you sign
  in, and the server profile (and linked machines) use it from then on. If TrueNAS refuses a saved
  one when opening a console, it is asked for again there; the saved one is replaced only by one that
  works. On TrueNAS 24.10 a session with an API key cannot open shells (use a password).

### Unraid

Choose **New connection → Unraid → Server**. Enter the host and HTTPS port
(`443` by default) of the Unraid web interface. Cefiro uses the
[Unraid GraphQL API](https://docs.unraid.net/API/how-to-use-the-api/) at `/graphql`.

- Create an **API key** in Unraid under **Settings → Management Access → API Keys**.
  Allow read access to **VMS** and/or **DOCKER** for the lists you want, and update
  access to control their power. Read access to **VARS** adds the server name and version.
  **Test connection** checks the API. Opening a console requires a separate SSH sign-in.
- You can leave the key blank and enter it when connecting. **Save in the macOS Keychain**
  lets linked machines use the same key. Verify the SHA-256 fingerprint of a self-signed
  certificate before accepting it. Cefiro remembers it in
  `~/.config/cefiro-terminal/unraid_known_hosts`, separately for each gateway.
- The **dashboard** reads the VM and Docker lists independently every 30 seconds and on
  **Refresh**. Filter by state, type, name or image. Click **Connect** for a running
  machine or **Start** or **Resume** to bring one up. Hold ⌥ when connecting to open
  a split. The **⋯** menu also offers **Start and connect**, **Save as connection**,
  **Restart…** and **Shut down…** or **Stop…**, depending on the machine and its state.
  Restarting and stopping ask for confirmation. Unraid can force a VM off if it takes
  too long to shut down. Older API versions may lack some Docker actions.
  If a reply is lost, check the state with **Refresh**. Cefiro never repeats the order.
- In **Machine** mode, link to a saved Unraid server to inherit its address, API key,
  SSH settings and gateway, or enter your own. Select **Choose from the server…**
  or enter the exact VM or container name. Opening a saved machine asks before starting
  or resuming it unless you enabled automatic start. Automatic reconnection never starts it.
- **Consoles** use SSH to the Unraid host through the same gateway. Enable SSH in Unraid
  and use an account with access to the relevant commands (default `root`, port `22`).
  Cefiro checks its SSH host key separately. **System shell** opens the host terminal.
  A Docker shell uses `/bin/sh` inside the container. **Logs** shows the last 500 lines
  and follows new output, read-only, for the selected container, also when it is stopped.
  A saved machine checks the Unraid certificate before it sends or asks for the API key.
- For a VM, **Auto** checks its virtual displays with `virsh domdisplay --all`.
  It opens **VNC** first if present, otherwise **SPICE**. Both appear in a pane with
  keyboard and mouse control. Cefiro asks for the display password if needed, up to three times.
  The viewer uses SSH tunnels to the Unraid host's loopback address. The display must
  listen there on a TCP port and SSH must allow TCP forwarding; if the server refuses it,
  the pane says so and doesn't reconnect by itself.
  For SPICE and VNC paste with QEMU extended keys, set **Control › Keyboard of the VM**
  to the guest's keyboard layout.
  Clipboard sharing and desktop resizing need the SPICE agent in the guest.
  Without a display, **Auto** tries `virsh console`. You can also choose **VNC**,
  **SPICE** or **Serial console** explicitly. Serial needs a serial device and a guest
  configured to use it. Press **Ctrl+]** to leave it.

### Zmodem

Run `sz file` on the server and confirm the download to Downloads: Return accepts it, as a
key of its own and once the question has been on screen for half a second, so that one typed or
pasted for something else doesn't; Esc or ⌃C refuses. With `rz`,
choose files to send. Cefiro uses streaming when supported by the peer.
Progress appears in the terminal. Press ⌃C to cancel, also while you choose the
files to send: what the open panel answers afterwards is ignored.

## SFTP

⇧⌘F or the "SFTP" button in the top bar opens and closes it; the **×** in its header
("name · SFTP") also closes it. The pane follows the active tab and reuses its
already authenticated SSH connection (also after reconnecting); if the tab is still connecting,
it waits. If the server closes only SFTP, the pane opens it again over the same connection.
A slow link never times out while data keeps moving; after a minute with a request pending and
nothing moving at all, SFTP is given up and opened again. Transfers can keep several requests in flight to reduce waiting on
high-latency links. Large folders render only the rows in view. Names that are not valid UTF-8
show **�** in place of the odd bytes and work like any other; on the Mac those bytes are saved
as `%E9`.

- It opens in the terminal's folder if known. Next to the path, which you can type:
  **←** parent folder, **⌂** home folder and **⌖** the terminal's folder.
- **Upload** opens a picker that accepts files and folders at once; you can also
  drag them from Finder. **New folder** creates one. On the right, the **eye** shows or
  hides hidden files and **↻** refreshes.
- **Filter** with `/` (or ⌘F, or the magnifying glass) while the list has the keyboard: it keeps
  the names that contain what you type and shows how many ("12 of 340"). Hidden files stay
  hidden unless the eye shows them. Return goes back to the list with the filter on; Esc
  clears it and gives the keyboard back to the list, with the same file still selected.
  Opening another folder clears it too.
- A click selects (a click on the empty space in the list clears the selection); a double-click enters the
  folder or downloads the file to Downloads. ⌘-click adds or removes one row and ⇧-click selects
  a range. At the bottom, a bar acts on the selection and
  is dimmed if nothing is selected: **Download** (or **Download folder**; downloading clears the
  selection), copy the path (it shows "Path copied") and **⋯**, the same menu as a right-
  click: edit locally, download (folders too), rename/move, permissions, copy
  path and delete (folders included). With several rows selected, the bar and the menu act on
  all of them and say how many: download, copy paths and delete. Rows the filter hides are
  left out. Deleting asks once, naming each item by its whole path, and then lists the ones that
  failed and why; a folder holding more than 50,000 items is not deleted from here. The menu and
  its questions act on the rows of the folder they were opened in, also when another folder is
  listed by the time you answer; listing another folder closes the menu.
- With the keyboard in the list: ↑ ↓ (⇧ extends the selection), Home, End and Page Up/Down;
  ⌘A selects every listed row, Return opens a folder or downloads, ⌘↑ goes to the parent
  folder, ⌘⌫ deletes (it asks) and Esc clears the selection, then the filter.
  During deletion the panel shows the selected item count and current path. **Stop after
  current item** lets the in-flight request finish. A partially deleted folder counts
  as remaining. A dropped connection never restarts deletion.
- **Edit locally** opens a private copy with the app the Mac has for it and uploads saves in
  sequence. A file that Terminal would run when opened (`.command`, `.tool`, `.terminal`) opens in
  the text editor instead. Unconfirmed edits
  survive closing a tab under `~/Library/Application Support/Cefiro Terminal/edits/`.
  Reopen SFTP on the same connection and route to find them. Recovered edits are paused.
  Automatic cleanup checks the content of the local copy, even if its date stayed the same.
  A changed gateway, jump host or SSH host key, or an older unverified route, requires **Use here**.
  **Show in Finder** shows the local copy, **Save a copy…** saves it as a file wherever you choose,
  **Retry** checks the server file and sends it, and **Discard** asks before deleting the
  local copy. Before replacing the server file, Cefiro compares its size, modification time and
  content with what you started from, so it also notices a change of the same size within the same
  second. If it changed, the edit is marked **Changed on the server** and nothing is
  replaced until you choose **Overwrite remote…** and confirm it, which replaces the changes made
  on the server. **Cancel** leaves the edit paused, so you can compare the local copy (**Show in
  Finder**) with the server file before deciding. The content is read again for
  files of up to 16 MiB; larger ones are compared by size and time only. A save that reached the
  server while its answer was lost is not taken for a change: the server file is then the same as
  your copy, and the edit counts as sent.
- Saving again while a version is being sent doesn't stop it: the latest one is sent next. A symbolic
  link to a file can be edited too: the file it points to is replaced and the link stays.
- If the server doesn't let files be created in the folder, or can't replace a file with another
  one, the new version can't be swapped in one step. The edit then offers **Write in place…**, which writes over the file itself once you
  confirm it: if the connection drops halfway, the file on the server is left incomplete, and your
  copy stays on the Mac.
- Unsent edits are kept when the connection's route changes or the connection is deleted.
  They appear marked **Other route** or **Deleted connection** (hover the name to see the host and
  path) and are never sent by themselves: **Save a copy…** recovers the file, **Use here** takes it
  into the current connection (still paused; Retry makes the same checks) and **Discard**
  deletes it.
- Up to four transfers run at once and the rest wait as **Queued**. A row has a bar while it runs or
  can be resumed, and a green check once it is done. If the connection drops, those
  that had not started wait for it to come back, as long as the host key, account and route are the
  same; one cut off before copying anything offers **Retry**. If a file transfer is
  cut off, its row says how far it got and offers **Resume** and **Discard**. Resuming (after
  reconnecting the tab, if needed) requires the same host key and route, and checks that the source and
  the destination have not changed and that the part already copied matches the source: all
  of it against the copy on the Mac, and samples of it on the server. If anything
  differs, it says what and you start again. The destination is only replaced by a complete
  copy. Folders are not resumed; use **Retry failed files**. The partial copy is
  deleted when you cancel, discard or clear the transfer, close the tab or quit the app; quitting
  also removes the temporary file of a download that was still running. If the
  connection is down at that moment, or the app quits before the server answers, a hidden
  `.cefiro-terminal-part-…` file may stay on the server; for an edit, the next save removes it.
  After a crash or a forced quit, a hidden `.cefiro-download-…` file may stay next to where a
  download was going; it can be deleted.
- Transfers use temporary files. An upload that cannot safely replace an existing remote
  file says so. Try a new name. Folder uploads and downloads skip symlinks and special
  files, and a special file by itself (a FIFO, a device) is not downloaded. A folder holding more
  than 1,000,000 items is not downloaded. A file or subfolder that fails doesn't stop the rest
  (also a subfolder that can't be created on the server): the row lists what failed and
  **Retry failed files** tries only that again, into the same folder.
- Names that differ only in case or in how accents are written are different files on most
  servers, but the same one on a Mac. When a folder has both, the first keeps its name, the others
  are saved with a number ("readme (1)") and the row lists them.
- Downloads and files edited locally carry the mark macOS puts on anything downloaded, so it checks
  a program before opening it for the first time. Documents open as usual.
  Moving an SSH tab to another window keeps its SFTP transfers and edits.
- Transfers stay pinned at the bottom, with the host in their header (hovering a
  name shows the host and the remote path): percentage, speed, time remaining and **×**
  to cancel. **Show in Finder** shows a finished download; **Clear** removes the
  finished ones. Old finished rows go by themselves, except those that can still be resumed or
  retried.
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
the same second. Plain-text logs strip formatting. Text is written as it is shown, also a
line that has not ended yet, so the file can be followed with `tail -f` and is complete if
the app stops. A backspace takes one UTF-8 character back out of the current line, and a
carriage return without a line feed starts that line again: a progress bar that redraws
itself leaves only its last state. The file loses that text too (it gets shorter), as far
back as the last 64 KiB of a very long line. A write failure stops the log and shows an error.

When a connection drops, the pane leaves whatever the program running there had turned on
(full-screen view, mouse, keyboard modes), so the next shell starts clean; the history stays.

With *Reconnect by itself*, an SSH, Telnet, RDP, VNC, Proxmox, TrueNAS or Unraid session that was connected and drops is tried again
until it is back, waiting 3 seconds at first and up to a minute between tries. **R** or **Return**
tries at once and **Esc** stops it. It also stops, and leaves it to you, if the login or the host
key is refused, a setting is wrong or that try had to ask you something, so a password is never
asked for or sent over and over. A connection that never got to connect is not tried again by itself.
What you type while a connection is down or coming back is not taken as the answer to the first
thing the new attempt asks (a password, whether to trust a host key).

SSH and Telnet reconnect with the latest pane dimensions. A connection change cancels
a pending paste preview. If bracketed paste mode changes, review the new preview.
Typed remote desktop paste accepts up to 10,000 characters at once and stops on Escape,
view-only mode or disconnect. On VNC and SPICE, keys pressed during the paste wait
until it finishes. When using physical keys (SPICE or VNC with QEMU extended keys),
Cefiro checks the whole paste first. If the selected keyboard can't type a character,
a notice appears and nothing is typed.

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

(`CEFIRO_TERMINAL_SSHD_CA` is the CA that signed the server's `HostCertificate`.) `scripts/ssh-lab.sh`
starts a disposable server and a jump host in Docker, with their own keys, and gives the tests their
variables. The ones that need it (`real_openssh_lab_…`) also run then:

```bash
scripts/ssh-lab.sh up /tmp/ssh-lab
(set -a; . /tmp/ssh-lab/env; set +a; cargo test real_openssh -- --ignored)
scripts/ssh-lab.sh down /tmp/ssh-lab
```

And against real `rz`/`sz` (`cargo install rzsz`):

```bash
CEFIRO_TERMINAL_RZSZ_BIN=~/.cargo/bin cargo test with_rzsz -- --ignored
```

VNC is always tested against `rustvncserver`. RDP, against the IronRDP server built
separately (with NLA and a self-signed certificate):

```bash
CEFIRO_TERMINAL_RDP_SERVER="path/to/server cert.pem key.pem" cargo test against_ironrdp_server -- --ignored
```

That server is in [`reviews/backlog/rdp-test-server`](reviews/backlog/rdp-test-server/README.md), and a disposable TigerVNC with
certificates for `against_tigervnc` in [`reviews/backlog/vnc-test-server`](reviews/backlog/vnc-test-server/README.md).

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
