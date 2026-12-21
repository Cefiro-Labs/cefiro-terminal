# Cefiro Terminal · Full code review, 21 December 2026

Against `1da1997`, about 130,000 lines including tests.
Baseline: 570 application tests pass (32 opt-in ones left out), the VM workspace passes, format and Clippy clean.

**How to read it.** `✔` = the code was read a second time to check the finding, or its reproduction was run again.
No mark = traced once by one reviewer. `?` = depends on something that could not be checked here (stated).
For the review, the app itself was not run, and neither real servers nor hardware were used.

## Outcome

Everything below is fixed, with tests, except for what this list says. The findings are kept as they were
written; their line numbers are those of `1da1997`.

- **G1 is not fixed in code.** A challenge between two signature checks can be bypassed too (2 of 800 tries). The
  boundary is the user account; `vm/README.md` and `vm/vmm/src/identity.rs` now say so. A real fix needs XPC.
- **Ad-hoc copies download updates by themselves:** accepted behaviour. The manual was corrected, not the code.
- **A profile in a plain folder that no longer exists** still refuses to connect, on purpose: the route it had is unknown.
- **The `?` findings** were fixed where the code allowed the failure, but nobody has seen most of them happen: the VNC
  servers that echo the clipboard (R3), `/cluster/resources` lagging (P3), a slow link (F5), an RDP link that dies in silence.
- **The fixes of the VM's agent** (G2, G5, G7 and the three low ones, but not the daemon's) need a new VM image, so they
  arrive with the next release.

Found while fixing, and fixed too: openconnect took a base32 OTP seed, the form the editor asks for, as literal text,
so every code was wrong. Checked with openconnect 9.12: `280469` instead of `960129` for `JBSWY3DPEHPK3PXP`, counter 4.

`russh` stays at 0.65.1, now a patched copy (`patches/README.md`): from 0.65.2 on it needs a `pkcs1` that IronRDP
doesn't accept.

`cargo audit`, not run for the review, gave three advisories with a fix within reach: `serde_json` is now 1.0.157, in
the app and the VM, and `p521` 0.14.1. The third, `rsa` (RUSTSEC-2023-0071, timing), waits for IronRDP, which pins
0.10.0-rc.18. The rest are unmaintained crates and `heapless`, both pulled in by other crates.

**Checked:** 686 application tests, the VM workspace, Clippy (debug and release) and format. Also the opt-in tests against
real OpenSSH, xrdp, TigerVNC, `sz`/`rz` and an exFAT volume, and the VM's QEMU suite, before the OTP seed fix, which
doesn't change the agent. In the running app, on a dark and a light theme: Settings, the connection editor, the folder,
gateway, import and export sheets, an SFTP download and reconnecting after a drop.

**Not tried:** a real Proxmox, TrueNAS, Windows RDP or VPN server, SAML, a second display, USB serial replugging, input
methods, and quitting from the Dock or logging out.

## High

- **S1 ✔ A large paste over SSH hangs the tab for good.** `src/ssh.rs` (`shell_on`, `channel.data(..).await` inside
  `select!`). While the write waits for window, output is not read; russh blocks on its 100-message channel and never
  gets to the `WINDOW_ADJUST`. Reproduced with a model of the loop on russh 0.65.1: 8 MB with a 2 MiB window and 200 KB
  with a 24 KiB window hang; 1 MB and 20 KB finish. Fix: write from a separate task, so reading, resizing and closing go on.
- **S2 ✔ One stalled forward freezes the whole SSH connection.** `src/forward.rs` (`pipe`). A local client that stops
  reading fills the same queue: shell, SFTP and other forwards stop, and keepalives don't notice (`is_closed` stays
  false). Reproduced the same way. Fix: always drain each channel into a capped buffer and close only that one at the
  cap, or patch russh to grant window on consumption.
- **W1 ✔ A pane that closes by itself takes the keyboard from an open editor.** `src/workspace.rs:2909`
  (`after_tab_removed` → `focus_active`, unconditional). Example: typing a password in a sheet when a VPN tab closes
  2 s after connecting; the rest goes to a shell. Fix: move the focus only if the closed pane had it and `modal` is none.

## Medium

### SSH and network

- **S3 ✔ "Reconnect by itself" tries once.** `src/ssh.rs:1860`, `src/telnet.rs:447`. `auto = was_up && …`, and a failed
  retry was never up. Fix: remember it was established; back off until Esc, except on authentication or host key errors.
- **S4 ✔ An `accept` error ends a forward and its live connections.** `src/forward.rs:402,424`. With macOS's soft limit
  of 256 descriptors, EMFILE is reachable. Fix: wait and continue; raise `RLIMIT_NOFILE` at startup.
- **S5 ✔ Some multi-step logins can't succeed.** `src/ssh.rs:1521,1671`. `password,keyboard-interactive`, and
  `publickey,keyboard-interactive` with Key or Agent selected. Partial success ends in an error. Fix: loop over the remaining methods.
- **S6 ✔ `ssh_config` read differently from OpenSSH.** `src/ssh_config.rs:94,360`. Trailing `# comments` become part of
  the value, ProxyJump/ProxyCommand precedence is not "first wins", `%d`/`%r` are not expanded in `IdentityFile`, and
  `ForwardAgent <socket>` reads as no.
- **S7 ✔ Nagle is on for SSH, RDP and VNC.** `src/ssh.rs:1017`, `src/proxy.rs:296,341`, `src/rdp_client.rs:1167`. Telnet
  and `web.rs` do turn it off. It can add up to a round trip to keys and mouse moves. Fix: `nodelay: true` and `set_nodelay(true)`.

### Windows and session

- **W2 ✔ An unreadable `session.toml` is overwritten at launch.** `src/state.rs:328`. Read and parse errors look like "no
  session". Fix: tell them apart, keep a `.invalid` copy and skip the snapshot cleanup.
- **W3 ✔ With no window open, a link, ⌘, or ⌘N replaces the saved session with an empty tab.**
  `src/workspace.rs:461`, `src/main.rs:410`. Fix: `open_initial_windows` first.
- **W4 ✔ Dock › Quit, logout or shutdown loses the history and doesn't ask.** `src/main.rs:419`. Only
  `applicationWillTerminate` exists, and saves of the layout alone store no snapshots. Fix: full save in `on_app_quit`,
  carry earlier snapshot ids over, add `applicationShouldTerminate`.
- **W5 ✔ ⌘Q with every window minimized quits without asking.** `src/main.rs:414`. Relies on AppKit having no main window then.
- **W6 ✔ Windows on a second display come back on the main one, maybe off-screen.** `src/workspace.rs:362`. `display_id`
  is never saved or set, and every `MacDisplay::bounds()` starts at (0,0). Not tried with two displays.
- **W7 ✔ Restart VM doesn't reopen the tab of a VPN that asks for a code.** `src/workspace.rs:5390`. The handler does
  nothing while a modal is open, and Settings is one.

### Terminal

- **T1 ✔ Reconnecting keeps the modes of the program that died.** Reconnect loops in `src/ssh.rs`, telnet, serial, Proxmox
  and TrueNAS. Alternate screen, mouse tracking and Kitty keyboard stay on in the new shell. The reset exists in
  `restore_snapshot` (`src/vt/mod.rs:1704`). Fix: make it a method and call it when a link goes down.
- **T2 ✔ Zmodem upload picker.** `src/session.rs:1395`. ⌃C is ignored for up to 10 minutes while it is open, cancelling
  can open it again, and an answer given after the wait ended is used by the next `rz` without asking.
- **T3 ✔ An unterminated OSC/DCS silences the session log and login scripts.** `src/term_options.rs:210`,
  `src/script.rs:153`. Fix: one shared stripper where ESC, CAN and SUB recover as in the terminal.
- **T4 ✔ ⌘-click on a wrapped URL opens it truncated.** `src/terminal_view.rs:2400`. Only one row is searched. Fix: join
  the soft-wrapped rows.
- **T5 ✔ A half-finished dead key blocks Enter and ⌃C after coming back to the pane.** `src/terminal_view.rs:1670,2793`.
  `marked` is cleared on blur only for remote desktops.
- **T6 ✔ Output in a hidden tab redraws the whole window.** `src/terminal_view.rs:931`. Unconditional `cx.notify()`, and
  the tab bar reads every tab's view. Fix: skip it for hidden panes when there is only a `Wakeup`.
- **T7 ✔ Search highlighting costs cells × matches.** `src/terminal_view.rs:4078,4535`. Standalone copy: 9 ms at 228×56
  with 2,576 matches, 67 ms at 457×112 with 5,152. Fix: mark a per-column array once per row.
- **T8 Serial consoles stayed at 80×24 inside the guest** (reported by the user with nano 8.1 in a TrueNAS VM; the
  screenshot measures exactly 80×24 in a larger pane). A serial line carries no window size: `core.resize_shell` only
  resizes the host's side. **Implemented** in `src/serial_fit.rs`: `stty` is typed at an empty, recognised prompt when
  the size changes. Tested with real shells on a fixed-size PTY; not yet tried in the user's VM.

### SFTP

- **F1 ✔ One failed file aborts a folder download,** with no retry, and names that differ only in case can't be
  downloaded; with Overwrite one replaces the other. `src/sftp_panel.rs:1695`.
- **F2 ✔ The panel stays broken if only the SFTP channel dies.** `src/sftp_panel.rs:2114,2127`. Fix: treat a closed session as stale.
- **F3 ✔ A dropped connection fails the queue with no way to retry.** `src/sftp_panel.rs:2477`. Jobs keep the session
  they were queued with. Fix: resolve it on start; leave unstarted jobs retryable.
- **F4 ✔ Trimming finished rows deletes resumable partial copies.** `src/sftp_panel.rs:2416`. Fix: skip rows with `partial` or `retry`.
- **F5 ? Downloads time out on slow links.** `src/sftp_panel.rs:478`. 60 s per request with about 4 MiB in flight: under
  about 0.56 Mbit/s for one file, 2.2 for four. Calculated, not measured.
- **F6 Large selections load the UI thread.** `src/sftp_panel.rs:1850,2416,4664`. No virtualized transfer list, queued
  jobs polled every 150 ms, disk calls per file.
- **F7 Every finished upload lists the folder again** and earlier listings aren't aborted; `Listing::reconcile` is
  O(selected × entries): 336 ms with 20,000 all selected. `src/sftp_panel.rs:162,1951,2395`.

### Remote desktops, Proxmox and TrueNAS

- **R1 ✔ VNC refuses desktops over 3840×2160 pixels in area.** `patches/vnc-rs/src/limits.rs:4`. 5K, 6K and 3840×2400
  fail. The app's own limit is 8K. Fix: use the same one, with its own error.
- **R2 ✔ A large paste over a slow uplink ends the RDP session.** `src/rdp_client.rs:1536`. 10 s for the whole frame. Fix:
  write in chunks with a deadline per chunk.
- **R3 ? A VNC server that echoes the clipboard replaces the Mac's with a poorer copy.** `src/vnc_client.rs:721,1036`. The
  echo is recognised but still written. Unknown which servers do it.
- **P1 ✔ A dashboard moved to another window stops updating when the first one closes.** `src/truenas_view.rs:449`,
  `src/proxmox_view.rs:482,670`. `spawn_in`/`update_in` are tied to the old window. `sftp_panel.rs:2744` looks alike and is unchecked.
- **P2 ✔ A Proxmox machine profile hides why the start failed:** 45 s, then a generic timeout. `src/proxmox.rs:1655`. The
  dashboard does follow the task.
- **P3 ? A Proxmox guest can still say Running after a shutdown.** `src/proxmox_view.rs:691`. `/cluster/resources` lags.

### Profiles and credentials

- **C1 ✔ Changing the host of a Proxmox server keeps the old cluster's nodes.** `src/profile_editor.rs:1936`. If the new
  host is down, its password is offered to the old nodes. Fix: clear them when host or port changes, and show them.
- **C2 ✔ Import with Replace keeps the password when protection weakens** (VNC encryption or tunnel off, RDP without NLA,
  extra Proxmox nodes). `src/transfer.rs:1137`, `src/profiles.rs:334`. Needs a file with the same profile id.
- **C3 ✔ "Save as profile" in the dashboards writes on the UI thread** and can wait for a Keychain prompt.
  `src/proxmox_view.rs:911`, `src/truenas_view.rs:952`.

### Gateway VM

- **G1 The signature check of the control socket can be bypassed** with fork and exec by a process of the same user:
  `LOCAL_PEERTOKEN` names what the last pid runs now. `vm/vmm/src/daemon.rs:322`, `vm/vmm/src/identity.rs:165`. The
  mechanism was reproduced, not an attack on the daemon. E07 should be reopened, or the claim dropped from the README.
- **G2 ✔ Disconnecting VPN A can delete the namespace of a VPN B just started.** `vm/agent/src/gateway.rs:1387`. The index
  is free before the teardown ends. It fails closed. Fix: reserve it until `delete_ns` returns.
- **G3 ✔ An old stream lowers the counter of the reconnected tunnel,** and "disconnect when idle" may cut one in use.
  `vm/vmm/src/daemon.rs:260`. Fix: a generation in `Use` and `Stream`.
- **G4 ✔ The Mac's IPv6 address rotation restarts OpenVPN, openconnect and IPsec.** `vm/vmm/src/daemon.rs:566`. The VM's
  uplink is IPv4 only. Fix: leave IPv6 and 169.254/16 out of the signature.
- **G5 ? Full-tunnel OpenVPN with `persist-tun` and a host name can't resolve its server again.** `vm/agent/src/gateway.rs:476`.
  From knowledge of OpenVPN; the QEMU suite has no OpenVPN case.
- **G6 ? AnyConnect SAML may never reach openconnect.** `src/saml.rs:97`. It is relayed to `127.0.0.1`, and openconnect may listen on `::1`.
- **G7 HOTP works once.** `vm/agent/src/clients.rs:186`. The advanced counter is deleted with the client's folder.

## Low

**Terminal.**
Cancelled Zmodem downloads print the data in flight (`src/session.rs:1430`).
Each `sz` leaves `�OO` before the prompt (`src/zmodem.rs`).
Repeated ZFILE headers leave empty files and dodge the 10,000 cap (`src/zmodem.rs`).
✔ Broadcast loses letters with Kitty "report all keys" and a plain peer (`src/terminal_view.rs:2708`).
⌘K types `^L` into password prompts (`src/terminal_view.rs:2627`).
The paste preview doesn't show bidirectional or zero-width characters (`src/terminal_view.rs:4005`).
Slow horizontal scrolling never reaches a remote desktop (`src/terminal_view.rs:3724`).
The OSC 52 card reprocesses up to 4 MiB per frame (`src/terminal_view.rs:1244`).
Dragging a selection past the edge doesn't scroll (`src/terminal_view.rs:3577`).
Focus reports are sent twice (`src/terminal_view.rs:1665`).
`TextInput` doesn't report a change when a composition replaces the selection (`src/text_input.rs:594`).

**Window.**
Link confirmations accept direction-changing characters in the user (`src/cli.rs`, `check_user`).
`session.toml` is flushed to disk on the UI thread at every tab switch, about 5 ms (`src/workspace.rs:2193`).

**SSH and serial.**
`@cert-authority`/`@revoked` lines without a port are ignored on other ports (`src/known_hosts.rs:45`).
A server that goes silent during authentication hangs the tab (`src/ssh.rs:1163`).
✔ `user@domain@host` splits at the first `@` (`src/ssh.rs:184`).
? Serial auto-reopen gives up on a passing open error (`src/serial.rs:534`).

**SFTP and updater.**
Non-UTF-8 names can't be used (`src/sftp_panel.rs:2329`).
Edits can't be saved without `posix-rename` if the server refuses to replace (`src/sftp_panel.rs:1326`).
? Downloads and edit copies aren't quarantined (`src/sftp_panel.rs:1805`).
✔ Ad-hoc copies download updates by themselves, and the manual says otherwise (`src/updater.rs:1937`).
The new version's `LSMinimumSystemVersion` isn't checked (`src/updater.rs:1001`).

**Remote desktops.**
? An idle RDP link that dies silently isn't noticed (`src/rdp_client.rs`, `run`).
? A key can stay held if ⌘ is pressed before releasing it (`src/terminal_view.rs`, `remote_modifiers`).
Fast RDP scrolling is cut to about two notches (`src/rdp_client.rs`, `operations`).
The limit of 4 RDP redirections resets on each connection (`src/rdp_client.rs`, `c.hops = 0`).
✔ An unreadable fingerprint file counts as empty and may be replaced (`src/rdp_client.rs:599,652,727`, `src/web.rs:140,322,387`).

**Proxmox and TrueNAS.**
TrueNAS shells stay connected when the network dies silently (`src/truenas.rs:2502`).
? Pastes over 128 KiB drop Proxmox text consoles (`src/proxmox.rs:1892`).
? Guests in an unknown state show as Stopped with Start (`src/proxmox_view.rs:946`).
✔ Any 401 deletes the saved Proxmox password (`src/proxmox.rs:1237`).
A failed or timed-out power action leaves the old state (`src/proxmox_view.rs:700`, `src/truenas_view.rs:833`).
? Every row is built on every frame (`src/proxmox_view.rs:1914`, `src/truenas_view.rs:1837`).
Waiting for one TrueNAS machine reads the whole list each second (`src/truenas.rs:1844`).
Error bodies are shown whole (`src/proxmox.rs:773`).

**Profiles and editors.**
Saving a profile whose folder was deleted elsewhere breaks it and drops its password (`src/profile_editor.rs:2232`).
✔ The gateway editor moves an orphan gateway to the root, so it connects without the missing hop (`src/gateway_dialog.rs:996`).
An imported machine can use a local server's credentials through the file's gateway (`src/profiles.rs:1806`).
Import warnings miss microphone, X11, open -L/-D and log folder (`src/transfer.rs:1190`).
"Trust certificate" may pin another port or gateway than the one tested (`src/profile_editor.rs:5289,6118`).
Deeply nested folders in an import freeze the app: 4.2 s with 2,000 (`src/transfer.rs:996`).
A proxy password without a user is dropped silently (`src/gateway_dialog.rs:1687`).
Delete… in the gateway editor loses unsaved edits even if cancelled (`src/gateway_dialog.rs:4629`).
The export sheet recomputes everything per frame (`src/transfer_dialog.rs:465`).

**Gateway VM.**
OpenVPN is marked up before its routes exist (`vm/agent/src/nsrun.rs:421`).
Each VPN client wakes the guest 2.5 times a second (`vm/agent/src/gateway.rs:899`).
`console.log` grows without limit (`vm/agent/src/gateway.rs:903`).

## Checked, nothing found

- FFI layouts and lifetimes of `libghostty-vt` (603 values compared with the 1.0.2 headers).
- Known hosts on port 22, host certificates, jump hosts never getting the profile's password, X11 and agent forwarding.
- Path traversal in SFTP and in the RDP shared folder; remote framebuffer bounds and decoder limits.
- HTTP and WebSocket parsing, tickets and tokens out of logs, power actions sent once.
- Export encryption, atomic catalogue writes, Keychain staging and rollback.
- Update download, swap and rollback; `.ovpn`/`.conf` import running programs; VPN kill switch.

Not fully read: parts of `settings_dialog.rs`, `icons.rs`, `vm/vmm/src/vpn.rs`, some files of the `vnc-rs` patch
(`trle`, `des`, `config`, `event`) and `test-e2e.py`. Dependencies weren't checked
for advisories then (see Outcome).
