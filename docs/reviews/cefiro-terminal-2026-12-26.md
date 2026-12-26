# Cefiro Terminal · Full code review, 26 December 2026

Against `39426ab` (0.5.3), about 148,000 lines including tests. It follows the
[review of 21 December](cefiro-terminal-2026-12-21.md), made against `1da1997`: what that one found and fixed is
not repeated here, except where a fix turned out incomplete (listed under [Earlier fixes](#earlier-fixes-found-incomplete)).

## Outcome

Everything below is fixed, with tests where the logic can be tested, except for what this list says. The findings are
kept as they were written; their line numbers are those of `39426ab`.

After the fixes: 831 application tests pass (34 opt-in ones left out), the VM workspace passes on the Mac and on Linux
(the agent's real modules, in a container), format and Clippy are clean. The app itself was opened only to see that it
starts; what the fixes change on screen was not tried by hand, and no real server was used.

**Fixed in part.**

- **M3**: no fit while a row under the cursor's line has text, which stops it in tmux with its status line, nano and
  vi. GNU screen without a status line and tmux with its status off are still fitted. The guard in the guest
  (`[ -z "$TMUX$STY" ]`) fails in tcsh and makes the typed line too long to tidy up, so it was left out.
- **M13** is fixed from what gpui 0.2.2 does by reading; the crash was never reproduced.
- **bash `bind -x`**: bash 4 and later. Nothing in bash 3.2, the one macOS ships, tells the key from a command.
- **Zmodem**: only Return as a key of its own accepts, and not in the first half second; one typed blind later still does.
- **Sidebar search**: a typed `user@host` wins. A bare host name can't be told from words to search, and still opens
  the first match, as the manual says.
- **A password saved for another destination**: SSH only. RDP, VNC, Proxmox and TrueNAS still go by the profile's id.
- **Partial downloads** are removed on quit, not after a crash. **Folders over 50,000 entries** can be downloaded (up to
  a million); deleting stays at 50,000 until it has progress and a way to cancel. **Edit locally** opens as text only
  what Terminal would run; other types still open behind macOS's quarantine question.
- **The russh patch**: `patches/README.md` says what happens, and the tab now says why it ended. The window accounting
  is as it was, and neither path has a test.
- **A ring of folders** in the file is refused at once. A hand-written file can still build one through chained old
  `gateway` choices, at the old cost, and is refused afterwards.
- **A save over changes made elsewhere** is now refused ("changed somewhere else after you opened it here"). There is
  no merge and no way to save anyway, and a change the app makes by itself meanwhile (a password saved from a prompt,
  failover nodes learnt) refuses the save too.
- **`settings.toml` changed outside** is merged at the next save. There is no live reload.
- **The network signature**: a network that is only added leaves working tunnels alone. Leaving a Wi-Fi while on
  cable still renews them.
- **The TrueNAS web display** of the other kind is skipped by its page's name; not run against a TrueNAS before 25.10.
- **Notices of the VM agent's crates and musl**: the image build writes them now, but that build was not run here.

**Not fixed.**

- **A guest that restarts without `login:`** stays at 80×24: a serial line gives no reliable sign of a restart.
  Resizing the pane or reconnecting fits it.

**Not a bug.**

- **A TrueNAS display reconnecting into a final error**: `Refused` is `remote::Final` under another name, so the check
  already covered it.
- **IPsec `routes` in "the same VPN"**: they only say which traffic goes through; the password is for the same server.

**Decided while fixing.**

- A login script runs once per connection: it ends when the link drops and a minute after the user's first key, and
  starts again from its first step on the next connection.
- A stopped machine is started by the first connection of a tab and by R or Return, never by a retry nobody asked for.
- A gateway that has been down for the whole idle time no longer keeps the VM running. Nothing brings it down: its
  state, its reason and its log stay in the sidebar.
- The session log writes the line under way at once and takes it back when the program redraws it, so the file can get
  shorter. GNU `tail -f` says "file truncated" then; macOS's follows quietly.
- WireGuard lines without a field in the editor (`PostUp`, `Table`…) are left out on import and named there.
- A server profile with linked machines keeps its type, with a message that says why.
- The fish script stands back on fish 4.6 and later, which sends the marks by itself, and puts `XDG_DATA_DIRS` back.
- Quitting, a logout included, is refused during the seconds an update is being swapped in.
- A dynamic RDP channel message is limited to 280 MiB in the app's guard: IronRDP has no limit to set.

**Not run.** The fixes of the VM's agent (M11, M12, the sandbox's `/proc/sys`, the namespaces, DNS, `swanctl.conf`)
were tried in a privileged container, not in QEMU with the real image: `vm-image.yml` does that. They need a new VM
image, so they arrive with the next release. `test-e2e.py` has new cases that were never run in QEMU. fish 4.1 to 4.5
was not tried (3.3, 3.6, 4.0, 4.6 and 4.8 were). Nothing was tried against a real Proxmox, TrueNAS, RDP, VNC or SPICE
server, a serial guest or a second display.

**Found while fixing, and fixed too.**
The fish script stopped with an error at every start on fish 3.3, and sent every mark twice on fish 4.
OpenVPN also takes a backslash at the end of a word together with the line break; such a line is refused now.
A backspace after a stray UTF-8 byte could take a line break out of the session log.
A nested gateway whose parent was gone resolved its server through the uplink.
Every quit left a full set of snapshots behind once the kept session file was unreadable.
The gateway editor put a saved key or certificate password in the fields of both VPN types that have one.

**Seen while fixing, left alone.**
⌃⌥⌦ on the keyboard sends Ctrl+Alt+Del to a remote desktop without the confirmation the toolbar asks for.
RDP and VNC keep offering the earlier text when the new one is too long, as SPICE did.
The replies of a login script, often passwords, are in `profiles.toml` and travel in every export.
TrueNAS "Sign in again" followed by Refresh signs in with the saved key.
The app waits 30 s for `gw_up` and the daemon gives the agent 60 s: a gateway that comes up in between is tracked by nobody.
A shell in vi command mode at an empty prompt would take the serial fit's line as editing commands.
A double click on a tab keeps its index between the two clicks.
New folder in the SFTP panel is made in the folder listed when its sheet is answered.
Deleting over SFTP has no progress and no way to cancel.
An old `gateway` choice of a folder that names a gateway inside that same folder makes a ring on load.
Neither notices file covers Rust's `std` or the `libunwind` of the musl target.
`conn_test.rs` still reads the proxy's password inside its time limit.

## The review

What follows is the review as it was written, before anything was fixed.

**How to read it.**
`▶` = reproduced or measured by running something (said what).
`✔` = the code was read a second time to check the finding.
No mark = traced once by one reviewer.
`?` = depends on something that could not be checked here (stated).
The app itself was not run, and neither real servers nor hardware were used. Line numbers are those of `39426ab`.

Fifteen reviewers read one area each, in full where the [last section](#not-read-not-tried) doesn't say otherwise.
Every High and Medium finding was then checked again against the code.

## Summary

- **2 High**, both in code that decides by itself what is safe: the OpenVPN profile check and the serial console fitting.
- **13 Medium**: three in the gateway VM, three around Proxmox and TrueNAS, three in the terminal and its shells, two in
  SSH and SFTP, one in the import of connections and one in the drawing of themes.
- **About 100 Low** and improvements, by area below.
- The two rules of `AGENTS.md` on quitting and on keyboard focus hold in `workspace.rs` on every path. The focus rule is
  broken from outside it, by the dashboards (M7).
- SPICE, new since the last review and never reviewed, has nothing above Low: its decoders bound what they read.
- All 2,247 interface texts and 268 VM messages have their translation, with matching placeholders.

Suggested order: H1 and H2 first; then M6, M7 and M9 (they act on a server or on the user's catalogue by themselves);
then M1, M2, M10–M12.

## High

- **H1 ▶ A backslash and a space hide any OpenVPN directive from the import and from the VM's check.**
  `vm/proto/src/ovpn.rs:173` (`tokenize`), used by `check_guest` (`:295`) and `sanitize_ovpn` (`vm/vmm/src/vpn.rs:229`).
  Outside a word, `tokenize` takes `\` + space as the start of a word, so `\ plugin /x.so` is the directive `" plugin"`,
  which is in no list and is copied through. OpenVPN skips an escaped space there and reads `plugin /x.so`.
  The agent starts OpenVPN with `--script-security 2` (`vm/agent/src/gateway.rs:1049`), so `\ tls-verify "…"`,
  `\ ipchange …`, `\ plugin …`, `\ management …`, `\ config …` or `\ log …` in an imported `.ovpn` run a program, load
  code or write files as root in the guest, in that gateway's namespaces.
  Reproduced: OpenVPN 2.7.10 in a container, given `\ plugin /nonexistent.so`, answers `PLUGIN_INIT: could not load
  plugin shared object /nonexistent.so`; `\ bogus-zzz 1` is reported as the option `bogus-zzz`. The image's OpenVPN 2.6
  (Ubuntu noble) has the same `parse_line` (read, not run).
  Fix: outside a word, skip an escaped space as OpenVPN does, or refuse the line. Add the lines to `CASES`, and a table of
  raw lines with the words OpenVPN makes of them.
  See also the NUL byte and `/proc/sys` under [Gateway VM](#gateway-vm-1): the second one is how a program started
  this way would leave the gateway's sandbox for the rest of the guest.
- **H2 ▶ Fitting a serial console presses Return on a command the user is still typing, when the guest's prompt ends in `>`.**
  `src/serial_fit.rs:37-43` (`PROMPTS`), `:76` (`Fitted::next`), from `src/session.rs:1232`.
  The path of patterns 2–4 is `[~/][^$#%]*`, which also takes a prompt ending it doesn't know and whatever follows.
  An empty `ana@suse:~> ` matches nothing, so that host is never fitted; the first line typed that ends in `# `, `$ ` or
  `% ` does match. Typing `rm -rf build # ` and pausing half a second gets ` stty rows R cols C;printf …` and Return
  appended: the shell runs `rm -rf build`. Once per host and size on each connection, and again after each resize.
  It is openSUSE's default prompt for users (`user@host:~> `), fish's (`user@host ~> `) and any `user@host:~/dir ❯ `.
  Reproduced with the four patterns: `ana@suse:~> rm -rf build # ` → `suse`, `ana@host ~> make clean # ` → `host`,
  the empty prompts → nothing. Pattern 4 alone also takes `https://example.com/file 45% `.
  Fix: only path characters in the path (no space, no `>`), plus the optional ` (branch)` and one space; add these
  prompts with typed text to `nothing_is_typed_anywhere_else`.

## Medium

### Terminal and shells

- **M1 ✔ A login-script step that never matched stays armed for the whole session.** `src/session.rs:757`,
  `:1267` (`set_login_script`), `src/script.rs:118` (`Runner::feed`). The runner ends only when every step has
  matched: no time limit, nothing at the first key, nothing when the link drops. A serial or Telnet profile with
  `login:` → user and `assword:` → password, opened on a console already signed in, types the user at the next
  "Last login:" and the saved password, with Return, at the next `assword:`, into whatever asked (another host's `ssh`,
  or the shell, where it stays on screen, in the history and in the session log). While it waits, the serial console is
  not fitted (`session.rs:1242`). It is set once per tab (`workspace.rs:1992`), so after a reconnect a finished script
  doesn't run and a half-run one goes on from the middle. Fix: drop it after a quiet time or at the first key, and start
  it again on each `LINK_UP`; say so in the manual.
- **M2 ▶ The fish integration never loads.** `src/shell_integration.rs:471-485` (`configure_command`) against `:408`.
  The script is at `<root>/fish/vendor_conf.d/`, and `<root>/fish` goes in `XDG_DATA_DIRS`; fish adds `/fish` to each
  entry, so it looks in `<root>/fish/fish/vendor_conf.d`. No marks and no current folder for fish, which the manual
  promises, and every program started in the tab inherits the changed `XDG_DATA_DIRS`. Reproduced with fish 4.8.1 in a
  container: `XDG_DATA_DIRS=/r/fish` doesn't load `/r/fish/vendor_conf.d/x.fish`, `XDG_DATA_DIRS=/r` does.
  The test builds the same wrong entry and passes without fish installed (`:1036-1058`). Fix: put `<root>` in the
  variable, and make the test use `configure_command` and need fish.
- **M3 ✔ Serial fitting can't see full-screen programs on an ordinary serial console.** `src/vt/mod.rs:1873`
  (`cursor_line`: only the alternate screen and mouse tracking stop it). Serial gettys give `vt100`, `vt220` or `linux`,
  which have no alternate screen; the test sets `xterm-256color` (`src/serial_fit.rs:220`). So `stty` is typed into a
  tmux or screen pane (its size then disagrees with what tmux draws), and into nano or vi when the cursor's line reads
  like a prompt. Fix: let the guest decide (`[ -z "$TMUX$STY" ] && stty …`), and say in the manual what is detected.

### SSH and SFTP

- **M4 ✔ A tab that connected through a ProxyCommand doesn't close after `exit` while its connection is in use.**
  `src/ssh.rs:1333-1336`, `src/proxy.rs:354-367` (`connect_logged`), same in `src/gateway.rs:525`. The closure that
  prints the command's stderr holds a strong `tty`, in a task that lives as long as the connection. With the SFTP panel
  open, or a "Duplicate over this connection" tab, the first tab stays as a dead pane: for good with SFTP, whose panel
  is in that tab. `Screen::Weak` exists for this and the test covers only a direct connection. Fix: `tty.weak()`.
- **M5 ✔ An actions menu opened on one folder acts on the folder listed when its item is clicked.**
  `src/sftp_panel.rs:3412` (`delete`), `:4096`, `:3351`, `:3381`, `:3451`, `:3086`, `:3816`. The menu keeps names and
  each action joins them to `self.cwd` at the click; the menu is closed by Esc and by itself, not by a new listing.
  Over a slow link, a right click on the old, dimmed rows and then Delete… asks about the name alone and deletes
  `new_folder/name`, a folder with all it has. Fix: keep the folder in `Picked` or close the menu when `cwd` changes,
  and show the whole path in the question.

### Proxmox, TrueNAS and their editor

- **M6 ✔ "Reconnect by itself" with "Start automatically" turns a machine back on after it is shut down.**
  `src/proxmox.rs:1699` (`run_machine`, loop at `:560-625`), `src/truenas.rs:2400` (loop at `:782`). Each automatic
  retry runs `run_machine` from the top, which starts a stopped machine without asking. Shut the VM down from inside
  the guest: the graphical console ends with an error, the retry starts it again, every time. Only SPICE is spared
  (`spice::Ended`). Against the rule "changes on a server are never retried by themselves" and the manual's "the pane
  says so and waits for you". Fix: on an automatic attempt, a stopped machine is `Refused`. Not run: it assumes the
  console's stream ends in an error when QEMU exits.
- **M7 ✔ The dashboards take the keyboard by themselves when they need a sign-in.** `src/proxmox_view.rs:307`
  (`focus_input`, from `:622`, `:626`, `:809`), `src/truenas_view.rs:234` (`focus_secret`, from `:606`). A deferred
  `window.focus` when an answer arrives, wherever the keyboard is: a restored tab whose account wants a code, a ticket
  that expired, a TrueNAS reconnect that is refused. In a split or behind a sheet, what is being typed goes to that
  field; Proxmox's "One-time code" is not masked, and Return sends it. In a background tab the focus is lost
  (`workspace.rs:1654`) and may end in the active terminal. This is the focus rule of `AGENTS.md`, kept in
  `workspace.rs` and not asked here. Fix: take the focus only if the dashboard's pane has it and no sheet is open.
- **M8 ✔ "Test connection" in a Proxmox or TrueNAS machine profile shows nothing.** `src/profile_editor.rs:2425-2434`
  (`test_connection`). The result goes to `proxmox_test`/`truenas_test`, drawn only in server mode (`:4947`, `:6604`).
  The sign-in happens, but a success, an untrusted certificate (so no way to trust it there) and "Testing…" are not
  shown; each click signs in again. The tooltip says "without … signing in" (`:7314`).

### Profiles

- **M9 ✔ An old `gateway` choice in an import file moves a gateway of this Mac that is not in the file.**
  `src/transfer.rs:953` (`resolve`, which also accepts ids "of here"), `:1003`, `:1045`, `:1071`, `:1498`;
  `src/profiles.rs:2084-2093` (`place_under_gateway`). `merge` runs `migrate_gateway_choices()` on the whole merged
  store, and that sets `group` on any gateway at the root. A file with a new proxy gateway, a folder X under it and a
  folder or profile with `gateway = "<id of a gateway here>"` leaves the local gateway under X, with any policy: every
  local connection behind it then goes out through the file's gateway first. The preview lists only the file's items.
  It needs the gateway's id, which is in every export the user has shared (as C2 did). Fix: the migration never changes
  the `group` of a gateway that isn't imported; add a test.

### Gateway VM

- **M10 ✔ A VPN that fails to connect keeps the VM running for good.** `vm/vmm/src/daemon.rs:864-873` with
  `src/vmd.rs:1162-1187`. With the tunnel `down…` the app returns the error without `gw_down` (only the 60 s timeout
  calls `take_down()`); the agent keeps the gateway listed; the daemon powers off only with no gateway listed. A wrong
  password, then giving up: the VM, with its memory, and gvproxy stay until a manual stop or a restart of the Mac.
  Fix: don't count gateways that are `down` in the idle check (`down_gateways` exists), or bring them down.
- **M11 ✔ A WireGuard gateway with several peers never comes up if one can't be reached.**
  `vm/agent/src/gateway.rs:361` (`handshake_state`): the state is the oldest handshake of all peers. One peer that is
  off, or that only connects inwards, gives `connecting`, and after 60 s "no answer from the VPN server"; later, one
  stale peer turns a working gateway `down`. Fix: up with one recent handshake.
- **M12 ▶ WireGuard `AllowedIPs` with host bits makes the gateway fail.** `vm/agent/src/gateway.rs:796-807`
  (`wireguard_up`). The text of the file goes to `ip -4 route replace <net> dev wg0`. `AllowedIPs = 10.8.0.1/24` works
  with `wg-quick`, which reads the routes back from `wg`; here the kernel refuses it. Reproduced in a container:
  `ip -4 route replace 10.8.0.1/24 dev d0` → `Error: Invalid prefix for given prefix length.` Fix: mask each prefix.

### Interface

- **M13 ? Emptying the grain cache frees pictures the frame has just painted.** `src/gradients.rs:2109-2118`
  (`grain_tile_image`). At 16 entries it drains all of them and drops them, the one painted in this frame too. gpui
  frees an atlas texture with its last tile and unwraps it when drawing the kept scene again, within a second of any
  input. Trying the five intensities on the two grain themes makes 20 keys per display scale. Read in gpui 0.2.2, not
  reproduced; not checked how the atlas packs the tiles. Fix: keep what this frame used, or drop the limit.

## Low

**Terminal.**
The link under ⌘ is looked up at the old link's first cell after the screen moves (`src/terminal_view.rs:4879`).
✔ With two remote desktops, one pane's draw shows the pointer the other hid (`src/terminal_view.rs:6083`).
✔ ⋯ › Safe paste… with a paste card open stops the broadcast group (`src/terminal_view.rs:1842`).
✔ A second mouse button loses the release of the first in programs that track the mouse (`src/terminal_view.rs:3983,4210`).
"⌘ as Ctrl" releases Ctrl on the remote while the real one is held (`src/terminal_view.rs:2383`).
Find shows a red "No results" for one frame at each change (`src/terminal_view.rs:2840`).
✔ The paste preview names DEL as `^_` and C1 controls as others (`src/terminal_view.rs:4559`).
▶ bash: a `bind -x` key at the prompt counts as a command, and the real one gets no mark (`src/shell_integration.rs:264`; run with bash 3.2 and 5).
A Return typed or pasted for something else accepts a Zmodem download (`src/session.rs:1182`).
? A second `sz` in the same read as the end of the first is printed as text (`src/session.rs:839`).
The session log drops a bare CR, so progress bars become one line, and keeps 64 KiB unwritten (`src/term_options.rs:204`).

**Serial.**
The fit is queued behind a paste still being paced out (`src/session.rs:1249`, `src/serial.rs:860`).
A guest that restarts without `login:` stays at 80×24 (`src/serial_fit.rs:76`).
✔ When `stty` fails, the tidy-up erases the error and leaves the command (`src/serial_fit.rs:94`).
▶ TrueNAS's own prompt, `root@truenas[~]# `, is not recognised (`src/serial_fit.rs:35`).

**Window and session.**
✔ Settings… and VM Settings… from the menu bar replace an open editor when every window is minimized (`src/main.rs:415-431`).
✔ The tab menu and a tab drag act on another tab if one closes by itself meanwhile (`src/workspace.rs:3800,4505`).
An unreadable `session.toml.invalid` stops the clean-up of snapshots for good (`src/state.rs:383`).
? A saved layout takes a VPN console for a local terminal (`src/workspace/tools.rs:86`).
✔ Quitting is not held while an update installs (`src/workspace/quit.rs:81`; found by two reviewers).
Restoring reads `profiles.toml` twice per pane on the UI thread (`src/workspace.rs:1749`).
Return in the sidebar's search opens a fuzzy match, not the address typed (`src/sidebar.rs:797`).

**SSH and Telnet.**
Keyboard-interactive saves the first password typed, not the one that worked (`src/ssh.rs:2090`).
Keyboard-interactive gets one try per connection; a typo means signing in again from the start (`src/ssh.rs:1644`).
The wait for a Keychain question counts in the proxy's connect time limit (`src/ssh.rs:1331`).
Keys typed during a reconnect answer the next prompt (`src/ssh.rs:558,2755`).
A host named as a pattern (`*.corp`) is written to `known_hosts` as one (`src/known_hosts.rs:337`).
Telnet never notices a link that dies in silence (`src/telnet.rs:537`).
? Telnet's reader waits for the writer during a large paste (`src/telnet.rs:579`).
The russh patch ends the whole connection, or closes a tab in silence, with a server that ignores the window (`patches/russh/src/client/mod.rs:1615,1640`; the README says otherwise).
The forwards sheet says "This tab only", and they are the connection's (`src/forwards_dialog.rs:138`).

**SFTP.**
A dropped link while checking a partial upload counts as "the part is gone" (`src/sftp_panel.rs:1085`).
Partial downloads are never swept: a `.cefiro-download-…` stays hidden after quitting (`src/sftp_panel.rs:879,5306`).
? Downloading one FIFO or device is not refused (`src/sftp_panel.rs:3090`).
One subfolder that can't be made ends a folder upload (`src/sftp_panel.rs:1691`).
A save that did arrive can come back as "Changed on the server" (`src/sftp_panel.rs:3612`).
Folders over 50,000 entries can't be deleted or downloaded (`src/sftp_panel.rs:1733,1993`).
▶ Each downloaded file is flushed with `F_FULLFSYNC`: 4 ms each, 80 s for 20,000 small files (`src/sftp_panel.rs:571`).
? "Edit locally" opens by the remote name, whatever its type (`src/sftp_panel.rs:2066`).

**Remote desktops.**
A VNC server that stops reading blocks the session for good, also after closing the pane (`src/vnc_client.rs:974`).
`ChannelGuard` doesn't limit what a server makes IronRDP put together on dynamic channels (`src/rdp_client/clipboard.rs:92`).
✔ With the French layout, ⌃ and a digit arrive with Shift (`src/remote/keyboard.rs:686`).
✔ ⌥ held over several special keys is released after each: Alt+Tab can't walk the switcher (`src/terminal_view.rs:2468`).
A dead link is noticed only on direct connections, not through a proxy gateway (`src/remote.rs:81`, `src/proxy.rs:334`).
✔ A server key that can't be saved counts as saved (`src/rdp_client.rs:819`).
✔ SPICE: after a copy over 1 MiB the guest still pastes the earlier text (`src/spice.rs:621`).
SPICE: a channel's writer can outlive its pane with a peer that stops reading (`src/spice/link.rs:282`).
SPICE: the 280 MiB message limit also holds for the three channels without pictures (`src/spice/link.rs:22`).
? SPICE drops `SPICE_MSG_LIST`; not reachable with one display channel (`src/spice/link.rs:405`).
vnc-rs: the TRLE decoder reads a length TRLE doesn't have; never asked for today (`patches/vnc-rs/src/codec/trle.rs:80`).

**Proxmox and TrueNAS.**
✔ TrueNAS: a start that times out is not a refusal, so the retry starts again (`src/truenas.rs:2442`).
✔ A TrueNAS display reconnects for ever into an error that is final (`src/truenas.rs:782`).
✔ The display's own address is tried before the profile's, with no way back if another machine answers (`src/truenas.rs:2086`; two reviewers).
No warning for an unencrypted display behind a gateway (`src/truenas.rs:2141`).
? The web display is not tied to the display being opened (`src/truenas.rs:2212`).
✔ Names cut at byte 12 panic on other alphabets (`src/truenas.rs:2757,2798`).
`forget_ticket` drops the ticket another request has just got (`src/proxmox.rs:1540`).
A typed secret is saved on the UI thread (`src/proxmox_view.rs:421`, `src/truenas_view.rs:354`).
✔ Proxmox "Sign out" is undone by Refresh without asking, and the manual says otherwise (`src/proxmox_view.rs:456`).
? A TrueNAS row shows the old state and live buttons just after an action (`src/truenas_view.rs:713`).
A TrueNAS console deletes the saved secret at any refusal, unlike Proxmox since the last fix (`src/truenas.rs:1434`).
Proxmox consoles ask a jump host to sign in once per connection (`src/proxmox.rs:1839`).
Events dropped at the limit are never reconciled (`src/truenas.rs:892`).
The logs sheet builds every line on every frame (`src/logs_dialog.rs:303`).
? The byte stream over WebSocket writes without reading (`src/web.rs:1603`).

**Profiles, editors and import.**
Changing the type of a server profile leaves its machines with no host (`src/profile_editor.rs:1702,2380`).
Saving a machine whose server was deleted elsewhere wipes what the delete had copied in (`src/profile_editor.rs:2092`).
✔ A VPN password survives a change of type in the gateway editor (`src/gateway_dialog.rs:1260`).
A WireGuard export carries lines the editor never shows, `PostUp` among them (`src/gateway_dialog.rs:1148`).
The API test result stays after the user or the secret is edited (`src/profile_editor.rs:5250`).
A save writes over changes made in another window (`src/profile_editor.rs:2380`, `src/gateway_dialog.rs:1796`).
▶ A ring of folders in an import costs cubic time before it is refused: 4.5 s with 2,000 (`src/transfer.rs:916,1071`).
A password saved after signing in goes under the profile's id, even if it was deleted or points elsewhere (`src/keychain.rs:232`, `src/ssh.rs:2001`).
Names from the file go unsanitized into the import's warnings (`src/transfer.rs:1255`).
The Export sheet shows an unreadable catalogue as empty (`src/transfer_dialog.rs:117`).
? IPsec `routes` don't count for "the same VPN" on Replace (`src/gateway.rs:240`).
The import's warnings miss the SSH `shell`, login scripts and the SFTP folder with Overwrite (`src/transfer.rs:415`).
A VPN password not yet versioned can't be exported, and nothing says so (`src/transfer.rs:627`).

**Settings and interface.**
✔ A `settings.toml` that isn't UTF-8 makes every change of the run vanish in silence (`src/settings.rs:334,450`).
One value serde refuses resets every setting, and the next change writes over the file (`src/settings.rs:343`).
`settings.toml` is never read again; a second copy of the app undoes the other's changes (`src/settings.rs:436`).
✔ `units::size` writes `1024 KB` and `1024 MB` (`src/units.rs:12`).
Text outside `tr!`: `Keepalive (s)` (`src/gateway_dialog.rs:3473`), the gradient directions (`src/settings_dialog.rs:896`).
✔ Translated text compared: `src/profile_editor.rs:4688`, `src/zmodem.rs:28`, and a certificate's source guessed from `"File "`/`"Archivo "` (`src/gateway_dialog.rs:960`).
`has_sf_mono()` is a `stat` at each call, 44 places in drawing code (`src/settings.rs:52`).
▶ Four entries of `locales/es.toml` are used nowhere; the test can't see them (`src/i18n.rs:222`).

**Updater and release.**
A version that needs a newer macOS is staged again at each launch (`src/updater.rs:1750,2112`).
Two running copies share one `.part` and one update folder (`src/updater.rs:597`).
No time limit on `hdiutil`, `ditto`, `codesign` and `plutil` (`src/updater.rs:756`).
Nine MIT crates without a license file ship with no copyright line (`scripts/third-party-licenses.py:39`).
? The VM agent's own crates and musl have no notices (`scripts/bundle.sh:43`, `vm/image/build-rootfs.sh:102`).
✔ `ssh-lab.sh` writes an `env` that breaks with a space in the path (`scripts/ssh-lab.sh:60`).

### Gateway VM

**On the Mac.**
A NUL byte ends the line for OpenVPN and not for the checks: `daemon\0` passes (`vm/proto/src/ovpn.rs:146`).
One failed `gw_list` reads as "the tunnel is gone" (`src/vmd.rs:720`).
Three tabs waiting for the VM can fail with "already starting" (`src/vmd.rs:404`).
`gw_down` forgets the gateway before the agent confirms (`vm/vmm/src/daemon.rs:394`).
A request over 1 MiB, or a late agent, closes the connection with no answer (`vm/vmm/src/daemon.rs:356`).
The network signature covers every interface, so joining a Wi-Fi restarts tunnels on Ethernet (`vm/vmm/src/daemon.rs:627`).

**In the guest.**
A connection can enter another gateway's namespace when its index is reused (`vm/agent/src/gateway.rs:1857`).
IPv4-mapped IPv6 addresses skip the split-tunnel rules and leave direct (`vm/agent/src/gateway.rs:341`, `vm/proto/src/routing.rs:67`).
? The `swanctl.conf` check lets `include` through after a value; only with a raw `config` request (`vm/agent/src/clients.rs:626`).
? A VPN client taken over can leave its sandbox through `/proc/sys` (`core_pattern`) (`vm/agent/src/nsrun.rs:86`).
A DNS server can hold a connection for ever, and its slot of 256 (`vm/agent/src/dns.rs:303`).
Control requests share those 256 slots with the streams (`vm/agent/src/server.rs:11`).
Some checks of `test-e2e.py` can't fail (`:411`, `:460`, `:676`), and no case has two peers or a prefix other than `0.0.0.0/0`.

## Earlier fixes found incomplete

| 21 December | What is left | Here |
| --- | --- | --- |
| T1, modes of a program that died | `?47h` and `?1047h` leave the cursor at home (▶ run on libghostty-vt 1.0.2) | `src/vt/mod.rs:65` |
| C3, writes on the UI thread | `keep_pending_secret` | Low, Proxmox and TrueNAS |
| Deeply nested folders in an import | A ring passes the depth check | Low, Profiles |
| Profile whose folder was deleted elsewhere | The linked server is not checked again | Low, Profiles |
| `LSMinimumSystemVersion` | The block is only in memory | Low, Updater |
| An idle RDP link that dies | Only direct connections | Low, Remote desktops |
| G2, namespace index | `connect`, `kick`, `measure` open it by name | Low, Gateway VM |
| F1, one failed file | The same on the upload side | Low, SFTP |

The fixes of W1, W3, W5 and W7 (focus, reopening, minimized windows, VM restart) hold, but have no test:
`workspace.rs` has no gpui test at all.

## Checked, nothing found

- **Rules of `AGENTS.md`.** `cx.quit()` only in `workspace/quit.rs`. Focus in `workspace.rs` on every close and move.
  No `Return` added to inserted text. Power actions sent once in the dashboards and the API (`Pve::change`,
  `power_action`), with no replay after a 401, a failover or a reconnect. No fallback to a direct connection in SSH,
  Telnet, RDP, VNC, SPICE, the web APIs or the VM. Known hosts and fingerprints per gateway, unreadable stores refused.
- **Reconnect rules** (`set_down`, `DownWait`, `hold_retries`) in SSH, Telnet, serial, RDP, VNC, Proxmox and TrueNAS.
- **SPICE.** Link, ACKs and pings; surfaces, clips, glyphs and caches of the canvas; bitmap, LZ, JPEG and QUIC decoders
  (memory safety; compared with spice-common from memory, not from its source); cursors; the agent's framing and limits.
- **vnc-rs patch.** Rectangles checked before each decoder, bands, cut text limits, Extended Clipboard, ARD sign-in.
- **RDP and VNC.** Framebuffer bounds, key pinning and downgrade paths of VeNCrypt and NLA, RDS redirection, the uplink,
  held keys, the key bar and the Ctrl+Alt+Del confirmation.
- **`web.rs`.** HTTP and WebSocket parsing and limits, cancel-safety, the fingerprint store.
- **Profiles and export.** File format, KDF limits, authentication before use, id collisions, `commit_edits` on every
  failure, atomic writes, serialized fields (`Group.icon`, the only new one, is skipped).
- **Editors.** Round trip of every type, C1, "Trust certificate", stale async results, `.ovpn` file inlining.
- **Terminal.** T3–T7 and the Low fixes of the last review; search, `TrackedRef`, callbacks and lock order in `vt/`;
  Zmodem limits and names; text fields' index conversions.
- **Window.** W2–W7, the quit flow, `cli.rs` (links, arguments, the socket).
- **SSH.** Host keys in the three policies, S1 and S5 fixes, the russh patch's credit accounting, forwards, proxies,
  `ssh_config`, X11, key installation.
- **SFTP and serial.** No target replaced except by a whole copy, resume checks, path traversal, name clashes, leases;
  termios, replugging, USB identity, modem lines.
- **Updater.** Versions, curl use, checksums, staging, `verify_bundle`, the swap and its rollback, the restart.
  Workflows: actions pinned, no injection in `run:`, secrets only on tags.
- **Gateway VM.** G2–G7 as fixed, kill switch, nest rules, argument injection, DNS parser, PID 1, the daemon's lock and
  generations, SAML, IPsec quoting, WireGuard hooks never run in the VM.
- **Texts.** 2,247 `tr!` texts and 268 `msg!` texts, all translated, placeholders equal.

## Not read, not tried

- Not read: `src/sftp_panel.rs` tests (from `:5514`) and `lab_tests.rs`; `src/ssh_keys_dialog.rs` from `:330`;
  `src/ssh_tests.rs` beyond its list of tests; the russh copy outside the patched code (it was not compared with
  upstream 0.65.1); `src/vt/sys.rs` beyond a skim (its layouts were compared last time); `vt/mod.rs` tests;
  about 200 lines of `render_truenas_picker`; `des.rs` and the tests of vnc-rs; the tests of `vm/vmm/src/vpn.rs`,
  `ipsec.rs` and `clients.rs`. Pure layout was skimmed everywhere.
- The diffs since `1da1997` were read hunk by hunk only in part (`web.rs`, half of the two dashboards, both editors);
  elsewhere the current code was read.
- Not run: the app, the test suite, `cargo audit`, any real SSH, RDP, VNC, SPICE, Proxmox, TrueNAS or VPN server, a
  serial guest, a second display, an update.
- What was run: OpenVPN 2.7.10, fish 4.8.1 and `ip route` in throwaway containers; the serial patterns; standalone
  copies of `tokenize`, `units::size`, the migration loop and the terminal reset; the bash integration script; an
  `fsync` timing; a script over the translations.
- Findings marked `?` rest on what a server, a crate or macOS does: strongSwan's lexer, core dumps in the guest's
  kernel, gpui's atlas, TrueNAS answers for a VM with two displays, LaunchServices with quarantined files.
