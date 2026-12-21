# Cefiro Terminal · Work after wave 4

Written on 20 December 2026 against `00daaa9`. **On 21 December every item of the
deferred fixes, waves 5 and 6 and the engineering follow-up was closed**, on top of
`8796dc5`, as was [X01](#external-dependency). Two of them end in a decision instead of
code: W6.4 and E13. What is left is the [verification](#verification) that needs real
servers, hardware or a signed build.

Last run: format and strict Clippy clean, 514 application tests passed and 32 opt-in tests
left out. Of those, the ones against OpenSSH, TigerVNC, xrdp and IronRDP passed separately.
The VM workspace passed 45 tests, and its image, the QEMU suite.

| Section | What it covers |
| --- | --- |
| [Deferred fixes](#deferred-fixes) | Move proxy passwords to the Keychain and correct VNC clipboard encoding. |
| [Verification](#verification) | Exercise the installed app, real servers, hardware and a freshly built gateway VM. |
| [Wave 5](#wave-5) | Eight improvements for daily terminal, SSH and SFTP use. |
| [Wave 6](#wave-6) | Infrastructure, remote desktops, gateways, serial devices and migration. |
| [Engineering follow-up](#engineering-follow-up) | Remaining implementation gaps, questions to investigate and performance measurements. |
| [External dependency](#external-dependency) | The repository homepage, which waited for the product website. |

Use the checkboxes to track completion. Record the revision and the test or
observed result alongside each completed item. For a check that fails, record
the environment and open a separate fix. Keep credentials and session contents
out of the evidence.

The [0.4.1 review](cefiro-terminal-0.4.1.md) describes the earlier revision.
Its [implementation follow-up](cefiro-terminal-0.4.1-follow-up.md) covers
R01–R13, I01–I13 and P01. The [manual](../manual.md) describes the current
behavior, including saved layouts, cross-pane search, redacted diagnostics,
history controls, recoverable SFTP edits, SSH certificates and broadcast input.

## Deferred fixes

Both items were explicitly deferred during waves 2 and 3.

- [x] **D01 · High · Proxy credentials.** Move SOCKS5 and HTTP CONNECT passwords
  for SSH profiles and gateways into the macOS Keychain. Read legacy
  `[user:password@]host:port` entries. Stage the new secret before rewriting
  the catalogue. Keep the previous configuration usable if the Keychain is
  locked, the user cancels or the write fails. Check saved profiles, restored
  sessions, duplicates, edits and deletion with a synthetic password. After
  migration, neither `profiles.toml` nor `session.toml` should contain it.
  Start in [proxy parsing](../../src/proxy.rs), [profiles](../../src/profiles.rs),
  [credential storage](../../src/keychain.rs) and [session storage](../../src/state.rs).

  **Done.** Passwords live in the Keychain as `<owner>:proxy`. Old addresses move at startup,
  with every secret stored before `profiles.toml` is rewritten; a locked Keychain, a cancelled
  prompt or a failed write leaves the file as it was. Covered with a synthetic password and an
  in-memory Keychain (`src/proxy.rs`, `src/profiles.rs`, `src/state.rs`).
- [x] **D02 · VNC clipboard interoperability.** Correct the Latin-1 bytes sent
  and received by classic RFB `ClientCutText` and `ServerCutText`. Check the
  [VNC adapter](../../src/vnc_client.rs) and the pinned `vnc-rs` implementation.
  Test both directions against a peer that inspects the bytes for `año` and
  `café`, document the fallback for unsupported characters and retain size,
  direction and view-only restrictions. Test negotiated Unicode separately.

  **Done.** Latin-1 on classic servers and any text where the server has the Extended Clipboard,
  through a patched `vnc-rs`. Tried with TigerVNC. Notes: [D02](backlog/D02.md).

## Wave 5

### High priority

- [x] **W5.1 · Command palette.** Use ⇧⌘P for fuzzy search across open tabs,
  panes, menu actions, settings pages, gateways and snippets. Keep ⌘P for
  quick connect. Verify keyboard navigation, disabled actions and focus
  restoration on Escape in both languages. Recheck that a selected pane still
  exists before acting. Start in [menus](../../src/main.rs) and the
  [workspace](../../src/workspace.rs).

  **Done.** ⇧⌘P, over the same menus as the menu bar. Seen in both languages.
- [x] **W5.2 · Snippet library.** Create, edit, search and delete reusable text.
  Insert through Safe Paste with a destination preview and no automatic Return.
  Exercise multiline text, cancellation, read-only panes and a broadcast group
  that changes while the preview is open. Reuse the
  [terminal input path](../../src/terminal_view.rs).

  **Done.** Edit › Snippets…, in `snippets.toml`. Insertion goes through Safe Paste and never
  sends Return.
- [x] **W5.3 · Duplicate over the current SSH connection.** The existing
  Duplicate action starts a new session from the launch settings. Offer a
  separate shell channel on the authenticated [SSH connection](../../src/ssh.rs)
  with its own PTY, dimensions and history. Verify one authentication with
  MFA, independent resizing and closing either tab while SFTP and forwards
  remain usable. Explain when a fresh connection is necessary.

  **Done.** **Duplicate over this connection** in the tab's menu. Checked against OpenSSH with
  one sign-in. Notes: [W5.3](backlog/W5.3.md).
- [x] **W5.4 · SFTP file management.** Build on the existing
  [virtualized list](../../src/sftp_panel.rs), temporary files and
  [edit recovery](../../src/sftp_panel/edits.rs).
  - [x] Filter the current directory with `/`. Escape clears the filter and
    restores focus. Respect hidden-file settings and preserve the selected path.
  - [x] Support ⌘-click, ⇧-click and keyboard range selection. Show the exact
    selection count, confirm destructive operations and report per-file results.
  - [x] Resume interrupted uploads and downloads from a verified partial file.
    Recheck the host, route, source and destination after reconnecting. Preserve
    the existing target on failure and compare completed bytes with the source.
    Retrying failed files already works at file granularity.

  **Done.** Filter, multiple selection and resumable transfers, checked against OpenSSH 9.6.
  Notes: [W5.4](backlog/W5.4.md).

### Medium priority

- [x] **W5.5 · SSH keys.** Generate an Ed25519 key pair with passphrase support
  and explicit destination selection. Add an `ssh-copy-id` action that shows
  the host, account and public key before installation. Verify duplicate
  detection, cancellation and preservation of existing keys. Keep private key
  material on the Mac.

  **Done.** **⋯ → Install public key…** makes an Ed25519 key or takes an existing one. Notes:
  [W5.5](backlog/W5.5.md).
- [x] **W5.6 · Test connection.** In the [profile editor](../../src/profile_editor.rs),
  test the draft settings and inherited route without saving. Identify the
  failed step, allow cancellation and discard stale results after edits. Use
  protocol-specific checks and state what was tested. Avoid startup scripts,
  power actions and unintended writes to devices.

  **Done.** Checks route, connection and greeting of SSH, VNC and RDP drafts without saving,
  signing in or running scripts.
- [x] **W5.7 · CLI and URL handlers.** Support `cefiro-terminal --profile …`,
  direct SSH targets and confirmed `ssh://`, `vnc://` and `rdp://` links.
  Integrate [startup](../../src/main.rs) and [bundle registration](../../scripts/bundle.sh).
  Test a cold launch and an already running app, IPv6, malformed URLs and
  cancellation. Reject embedded secrets and links that request command execution.

  **Done.** `--profile`, `[user@]host[:port]` and `ssh://`, `vnc://`, `rdp://` links, always
  with a confirmation. Tried from the command line with the app closed and running. Links
  delivered by macOS to the installed app are left for V13.

### Lower priority

- [x] **W5.8 · Copy with formatting.** Offer HTML alongside plain text using
  the [VT formatter](../../src/vt/mod.rs). Verify colors, Unicode, wrapped
  lines, escaped markup and paste into both rich-text and plain-text editors.

  **Done.** Plain text and HTML together. Seen on the clipboard; pasting into a rich-text editor
  is left for V02.

## Wave 6

### Gateways and the micro-VM

- [x] **W6.1 · Split tunneling and conditional DNS.** Configure routes and
  resolver rules per gateway. Test overlapping subnets and DNS suffixes in two
  tunnels. Traffic assigned to a failed tunnel must stay blocked. Check that
  the Mac's routing and DNS settings remain unchanged.

  **Done.** Routes, resolver rules and search domains per gateway. Overlapping subnets, DNS
  suffixes and a failed tunnel are covered by the QEMU suite (55 checks).
- [x] **W6.2 · A VPN inside another gateway.** Existing chains support an SSH
  jump or proxy inside a VPN. Add a VPN as the inner hop. Define compatible
  parent types, detect cycles and test parent failure, reconnect, cancellation
  and shutdown without a direct fallback. Coordinate the
  [gateway tree](../../src/gateway.rs) and [guest networking](../../vm/agent/src/gateway.rs).

  **Done.** Up to four VPNs deep, with no direct fallback. Limit: the inner VPN can't connect if
  its server has the same address as the outer one's.
- [x] **W6.3 · Tunnel latency.** Add round-trip time to the existing RX/TX
  counters and WireGuard handshake age. Identify the measured endpoint and
  distinguish unavailable, stale and current samples. Keep older guests usable.

  **Done.** Round trip to the tunnel's DNS server, told apart as current, out of date or not
  measured.
- [x] **W6.4 · Non-exportable credentials.** Assess a signing bridge over
  vsock for PKCS#11 devices, DNIe, YubiKey PIV and macOS Secure Enclave.
  Document supported client and provider combinations. Test consent, denial,
  token removal and isolation between gateways with the private key on the host.

  **Done.** Assessment only, as asked: feasible, starting with OpenVPN and macOS token
  identities. No product code. Notes: [W6.4](backlog/W6.4.md).
- [x] **W6.5 · WireGuard export.** Export a configuration as a `.conf` file
  or QR code from the [gateway editor](../../src/gateway_dialog.rs). Warn
  before revealing secrets and verify a round trip with disposable keys.

  **Done.** `.conf` file or QR code, after a warning. A disposable configuration came back
  identical from the file and from the QR code read with macOS's detector.

### Remote desktops and server dashboards

- [x] **W6.6 · Encrypted VNC.** Evaluate VeNCrypt/TLS and a one-click SSH
  tunnel. Show which part of the route is encrypted. Verify peer identity,
  rejection of a changed certificate and behavior when encryption is required
  but unavailable.

  **Done.** VeNCrypt with a remembered certificate, SSH tunnel and a shield with the encrypted
  part of the route. Tried with TigerVNC over TLS and with one that only listens on the server's
  localhost. Notes: [W6.6](backlog/W6.6.md).
- [x] **W6.7 · RDP session continuity.** Evaluate `AutoReconnectCookie` and
  RDS redirection in the [RDP client](../../src/rdp_client.rs). Test expiry,
  redirected destinations and authorization through the configured route.
  Keep server identity checks and manual reconnect available.

  **Done.** Reconnection cookie and RDS redirection, tested against an IronRDP server that sends
  both. Windows and a real RDS farm are left for V05. Notes: [W6.7](backlog/W6.7.md).
- [x] **W6.8 · Proxmox dashboard authentication.** Add 2FA to inventory and
  dashboard actions. Interactive consoles already support TOTP. Reuse and
  renew API tickets in memory within the same account, host and route.
  Invalidate on sign-out or credential changes. Exercise expiration during
  a refresh without replaying a power action.

  **Done.** One-time codes in the dashboard and tickets kept in memory per account, host and
  route. Changes are never sent twice. Limit: accounts that only have WebAuthn need an API
  token.
- [x] **W6.9 · Proxmox snapshots and ISOs.** Show available operations for
  each guest and its permissions. Confirm the guest, node and target before
  creating, restoring or deleting a snapshot, or mounting or ejecting an ISO.
  Track the [server task](../../src/proxmox.rs) through completion or failure.

  **Done.** One sheet with snapshots and CD/DVD media that follows each server task. Tested with
  fake servers; a real cluster is left for V09.
- [x] **W6.10 · TrueNAS live updates.** Evaluate `core.subscribe` for the
  [dashboard](../../src/truenas_view.rs). Reconcile missed events after
  reconnecting and retain refresh for older or restricted servers.

  **Done.** `core.subscribe` adopted, with refresh as the fallback. Notes:
  [W6.10](backlog/W6.10.md).
- [x] **W6.11 · TrueNAS container logs.** Add a bounded live viewer using
  `app.container_log_follow` where available. Verify container identity in
  multi-container apps, cancellation on close and permission failures.

  **Done.** Live log viewer per container, bounded, and cancelled on close.
- [x] **W6.12 · Gateway access to private displays.** Route loopback-only
  SPICE and VNC endpoints through the configured gateway where supported.
  Test NAT, browser handoff and tunnel teardown. Keep the existing serial
  fallback when a display cannot be reached.

  **Done.** VNC through TrueNAS's web display and SPICE through a loopback tunnel. Notes:
  [W6.12](backlog/W6.12.md).

### Devices and portability

- [x] **W6.13 · Serial device controls.** Use IOKit for descriptive USB names.
  Display CTS, DSR, DCD and RI live. Allow DTR and RTS changes where the
  [serial driver](../../src/serial.rs) permits them. Respect hardware flow
  control and verify unplug, replug and device identity.

  **Done.** IOKit names, adapter identity and live modem lines. Without an adapter to try it;
  see V08. Notes: [W6.13](backlog/W6.13.md).
- [x] **W6.14 · Prompt-aware selection and cursor movement.** Respect OSC 133
  boundaries when selecting a line. Move the cursor with ⌥-click only at an
  editable shell prompt. Test multiline commands, wide characters, shells
  without integration and full-screen terminal programs.

  **Done.** Triple click selects the prompt or the command; ⌥-click moves the cursor on the line
  being edited. Fish was not run live.
- [x] **W6.15 · Encrypted migration between Macs.** Export and import profiles,
  folders, gateways and explicitly selected credentials. Preview conflicts
  and missing dependencies. Test a wrong password, interrupted import,
  Keychain denial and rollback without losing the existing catalogue.

  **Done.** `.cefiro` files with Argon2id and AES-256-GCM. The preview also names what would run
  on this Mac. A full export and import was done in the app. Notes: [W6.15](backlog/W6.15.md).

## Engineering follow-up

These are recommendations from the audit. Items that call for measurement
or investigation need evidence before choosing an implementation.

### Input, credentials and trust

- [x] **E01 · Clipboard writes from terminal programs.** The
  [VT wrapper](../../src/vt/mod.rs) limits clipboard writes to 4 MiB.
  Define a policy for OSC 52 and 5522 in the
  [view](../../src/terminal_view.rs). Evaluate allowing only the focused,
  writable pane by default. Test background tabs, read-only sessions, changes
  of focus before delivery and an explicit user override.

  **Done.** Only the focused, writable pane writes; the others ask, and read-only ones refuse.
  Notes: [E01](backlog/E01.md).
- [x] **E02 · Link inspection.** Show the actual OSC 8 destination in the
  context menu as well as on hover. Check a misleading label, a long URI,
  control characters and a disallowed scheme before opening or copying.

  **Done.** Destination in the menu and on hover. The hover label was empty in every build since
  `00daaa9`; it now shows the address and the warning. Notes: [E02](backlog/E02.md).
- [x] **E03 · Secure Keyboard Input in dialogs.** Extend the terminal's
  [secure input handling](../../src/secure_input.rs) to focused
  [masked fields](../../src/text_input.rs). Verify balanced activation and
  release on field changes, window deactivation, cancellation and close.

  **Done.** Masked fields hold Secure Keyboard Input while they have the focus in the active
  window.
- [x] **E04 · RDP clipboard limits.** Check memory use during channel
  reassembly before the application sees the payload. Evaluate requiring
  recent user input for clipboard access by inactive panes. Test late
  responses after a focus or mode change, preserving the existing response
  ordering, size limits and direction controls.

  **Done.** A 256 MiB hostile answer took memory from 14 to 272 MiB; now to 15 MiB. Notes:
  [E04](backlog/E04.md).
- [x] **E05 · VT handle lifetime.** Review how grid references, selections
  and search results retain their originating terminal. Tie handles to that
  lifetime or resolve coordinates again where necessary. Test reflow, history
  eviction, snapshot restore and accidental reuse with a different terminal.

  **Done.** Tracked references tied to the terminal that made them. Notes:
  [E05](backlog/E05.md).
- [x] **E06 · Credential consistency.** Check the interval between resolving
  a Keychain account and setting or deleting a secret while a profile is
  being saved. Test competing writes, denied access, missing entries and
  interrupted commits. Ensure the saved catalogue still resolves its secrets.

  **Done.** Resolving an account and writing or deleting its secret happen under the catalogue's
  lock.
- [x] **E07 · VM control channel.** Evaluate signed client identity or
  per-session authorization in the [host bridge](../../vm/vmm/src/bridge.rs)
  alongside the existing user and executable checks. Exercise development,
  signed and upgraded clients and reject unrelated processes.

  **Done.** The daemon checks the code signature of its clients as well as the user. Not tried
  with signed and upgraded builds; left for V14.
- [x] **E08 · VPN configuration boundaries.** Replace the validated IPsec
  configuration string with typed [protocol fields](../../vm/agent/src/proto.rs)
  and generate the swanctl configuration in the guest. Keep OpenVPN import
  and guest validation aligned through shared rules or test cases. Specify
  behavior with an older guest before changing the wire format.

  **Done.** Typed IPsec fields, the guest writes `swanctl.conf`, and both sides share their
  rules in `vm/proto`. The daemon asks older guests for their version.
- [x] **E09 · CI dependencies.** Pin third-party actions to reviewed commit
  hashes in the [macOS](../../.github/workflows/macos.yml),
  [VM image](../../.github/workflows/vm-image.yml) and
  [release](../../.github/workflows/release.yml) workflows. Preserve the
  current permission scopes and test the build and packaging paths.

  **Done.** All third-party actions pinned. The workflows have not run with them yet. Notes:
  [E09](backlog/E09.md).

### Behavior and recovery

- [x] **E10 · SFTP edit conflicts.** Size and modification time can miss a
  same-size remote edit within one second. Evaluate a content check before
  replacement. Preserve unsent edits when a profile disappears or its route
  changes. Offer recovery to a local file and require an explicit choice
  before overwriting a changed remote file.

  **Done.** Content compared by SHA-256 before replacing, up to 16 MiB. Notes:
  [E10](backlog/E10.md).
- [x] **E11 · Remote keyboard layouts.** Check [key mapping](../../src/remote.rs)
  with Spanish, AZERTY and QWERTZ keyboards. Cover physical shortcuts with
  Control, AltGr, dead keys, IME composition and key release on focus loss.

  **Done.** Shortcuts by key position or by the layout chosen in the profile. Windows, AZERTY
  and QWERTZ keyboards are left for V05. Notes: [E11](backlog/E11.md).
- [x] **E12 · Text recognition on remote desktops.** Distinguish ⌥-click
  from a drag, map the crop after scrolling at actual size, and test wide
  strips and Vision errors. Measure the PNG conversion cost before switching
  to a direct image buffer.

  **Done.** Tried in the app. Wide selections went from unreadable to 1–5 % wrong characters.
  Notes: [E12](backlog/E12.md).
- [x] **E13 · RDP graphics codecs.** Use the results of V05 to decide
  whether AVC/H.264 support is needed beyond the existing non-AVC graphics
  path. Record server compatibility, CPU use and the fallback behavior.

  **Done.** Decision: add H.264 with VideoToolbox as an item of its own, after V05. Notes:
  [E13](backlog/E13.md).
- [x] **E14 · Shell prompt markers.** Check dynamic Bash prompts that
  replace PS1 in `PROMPT_COMMAND` and the missing OSC 133 prompt-end marker
  in Fish. Preserve exit status and user hooks in
  [shell integration](../../src/shell_integration.rs). Verify command
  boundaries with multiline prompts before implementing W6.14.

  **Done.** Bash and Zsh checked with real shells; Fish only by its script. Notes:
  [E14](backlog/E14.md).
- [x] **E15 · Editor validation and translation.** Reject empty environment
  names and zero baud rates. Check ProxyJump, bracketed IPv6, SOCKS and HTTP
  addresses, OTP and WireGuard fields. Replace Spanish error string matching
  in the [gateway editor](../../src/gateway_dialog.rs) with typed field and
  section identifiers. Localize remaining VPN and SAML errors. Check focus,
  error placement and messages in English and Spanish.

  **Done.** Editors find the wrong field by its identifier and every VPN and SAML message has
  its translation. The one-time code is checked in the gateway editor.
- [x] **E16 · Save and delete responsiveness.** Move remaining blocking
  Keychain calls and durable file writes off the GPUI thread. Retain unsaved
  changes on failure and ignore stale completions after closing or changing
  the edited item. Exercise delayed replies and duplicate clicks.

  **Done.** Saving, duplicating, deleting and importing run off the interface thread, keep the
  edits when they fail and ignore late replies. The gateway editor's part has no automated test.
- [x] **E17 · Documentation gaps.** Update the manual for Proxmox serial
  ports beyond `serial0` and the SFTP **Overwrite remote** warning. Clarify
  the test-only commands and modes in the [VM guide](../../vm/README.md#control-protocol)
  and how production builds restrict them.

  **Done.** Manual and VM guide updated. Notes: [E17](backlog/E17.md).

### Performance measurements

Use the [existing probes](cefiro-terminal-0.4.1-follow-up.md#performance-probes)
as a starting point. Record the machine, build, workload and repeated timings.

- [x] **E18 · Search and restore.** Measure UI stalls when searching large
  histories and restoring many profiles. Evaluate cancellable, incremental
  VT search and a catalogue index invalidated on revision changes. Check
  that old results and credential mappings cannot survive a change.

  **Done.** Loading the catalogue is about 35 times faster with the cache, and searching goes a
  few milliseconds per frame. About 300 ms of stall is left with 259,000 matches. Notes:
  [E18](backlog/E18.md).
- [x] **E19 · Idle power and queues.** Profile wakeups with hidden panes,
  minimized windows, an idle VM and App Nap. Test sustained input with a
  slow consumer. Review remaining unbounded queues alongside the existing
  256-event batches. Bound memory while preserving ordering and shutdown.

  **Done.** Idle tabs no longer poll and every session queue has a limit. App Nap and energy
  were not measured. Notes: [E19](backlog/E19.md).
- [x] **E20 · Drawing and latency.** Measure input-to-display latency,
  CPU and GPU use, peak memory and retained Metal allocations with two 4K
  desktops, scrolling, gradients and multiple displays. Include closing and
  moving panes. Compare frame coalescing and gradient caching only where
  profiling shows a bottleneck. Account for the 256 MiB per-framebuffer cap.

  **Done.** Gradients drawn in one layer; memory and drawing measured. GPU time, input latency
  and several displays were not. Notes: [E20](backlog/E20.md).
- [x] **E21 · Network workloads.** Benchmark SFTP and Zmodem over a
  high-latency link. Compare cold and warm Proxmox and TrueNAS dashboards
  with large inventories. Count API requests, including Proxmox serial
  configuration probes, and measure time to first usable result.

  **Done.** First list of 200 Proxmox guests: 1.5 s → 24 ms on a LAN. SFTP uploads reach about
  60 % of OpenSSH's speed at 100 ms of latency. Notes: [E21](backlog/E21.md).

## Verification

These checks cover behavior already implemented. Use a disposable macOS
account, test credentials and recoverable test data. Follow the
[native smoke checklist](cefiro-terminal-0.4.1-follow-up.md#native-smoke-checklist)
for the detailed steps. Record the OS, server, build and observed result.

**Previous coverage.** Earlier runs reported 304 passing application tests
and all seven opt-in tests passing separately. The latter covered two CPU
probes, three isolated OpenSSH tests, rzsz and an IronRDP server using NLA
and classic bitmaps. The VM workspace passed 27 tests on macOS and the Linux
agent passed 25 in a container. Release compilation, formatting and strict
Clippy also passed. Those runs did not boot the new guest image.

Previous UI checks included two-pane broadcast, paste preview, swapping,
rotating and detaching panes, setting and clearing an OSC 7501 progress
badge, all three VNC scaling modes and selection in an 800-file SFTP list.
The cases below extend that coverage.

### Native app

- [ ] **V01 · Editors and settings.** Run `cargo run --release --locked`
  in English and Spanish with light, dark and gradient themes, including
  reduced opacity. Check the RDP legacy TLS option, certificate import order
  and replacement, picker keyboard controls, inactive gateway fields, the
  gradient editor, VPN settings, OSC 8 hover and SFTP **Overwrite remote**.
  Cancel a delayed Keychain request. Verify focus, unsaved edits and all
  close paths after reopening each editor.

  **Partly checked.** All the editors and Settings were gone through in an isolated copy of the
  app, in English and Spanish, with dark, light and gradient themes and 0.85 opacity. Left:
  certificates from the real Keychain and a delayed Keychain prompt.
- [ ] **V02 · Windows, input and rendering.** Switch between password
  prompts and normal shells across two windows. Check Secure Keyboard Input,
  active IME composition during resize, Kitty images and selections across
  display scales, minimize and Dock reopen. Change broadcast membership,
  reconnect or toggle bracketed paste during preview. Verify credentials,
  transfer data and stale input never reach unintended panes.

  **Partly checked.** Broadcast, paste preview and split panes were seen. Left: input methods,
  several displays, Dock reopening and pasting with format into other apps.
- [ ] **V03 · Layouts, search and privacy.** Preview a layout after changing
  a profile's route, deselect all panes and restore a subset. Check proportions.
  Search Unicode text with and without OSC 133, more than 256 matches per
  pane, reflow and a closed result. Disable history globally and per profile.
  Inspect session data and snapshots after cleanup, quit and an update
  restart with restoration disabled.

  **Open.** Covered by automated tests, not in the app.
- [ ] **V04 · Native notifications.** In a signed bundle, test OSC 7501
  notification clicks with the originating pane moved, hidden or closed.
  Verify that the correct pane receives focus when available. Deny permission
  and check that progress indicators still update and clear.

  **Open.** Needs a signed bundle.

### Remote sessions and hardware

- [ ] **V05 · Windows RDP.** Demonstrate real 32-bit MS-RDPEGFX frames on
  Windows and separately exercise classic fallback. Check Retina scaling,
  pointer shape and hotspot, reconnect, NLA and the opt-in legacy TLS path.
  Test macOS microphone permission granted and denied, clipboard directions
  and view-only mode.
  Cancel typed paste with Escape and by enabling view only.

  **Partly checked.** Needs Windows. xrdp was tried, including the change to TLS when there is
  no NLA.
- [ ] **V06 · VNC.** Exercise direct, Proxmox and TrueNAS connections.
  Check server-side resize on a single display, multiple displays, rejection
  and view-only mode. Verify pointer coordinates, scrolling, IME input,
  OCR, clipboard and cancellation of typed paste in each applicable mode.

  **Partly checked.** Direct VNC was tried with two servers: resize, view only, text recognition
  and clipboard. Left: Proxmox and TrueNAS consoles and several displays.
- [ ] **V07 · SSH and SFTP.** Use two simultaneous agent keys with
  `IdentitiesOnly`, a jump host and certificate renewal. Queue more than
  20 transfers and move the tab between windows. Disconnect mid-edit,
  reopen and compare the recovered bytes. Test a conflicting remote change,
  refused replacement and retries with exFAT and SMB destinations.

  **Partly checked.** Everything but moving a tab with queued transfers to another window and
  SMB destinations, against OpenSSH 9.6. Notes: [V07](backlog/V07.md).
- [ ] **V08 · Physical serial devices.** Test custom baud rates, CTS,
  DTR/RTS, software flow control with XOFF and unplugging during a paced
  write. Check cancellation, reconnect and identity after replugging.

  **Open.** Needs a USB serial adapter. Notes: [W6.13](backlog/W6.13.md).
- [ ] **V09 · Proxmox VE.** Exercise live migration between nodes,
  HTTP 595/596, partial inventory, ticket expiry, interactive 2FA and
  API-token fallback where supported. Verify the selected node, serial
  socket and console after a refresh. Check that actions target the intended
  guest once.

  **Partly checked.** Needs a real cluster. The dashboard, its sign-in and its menus were seen
  against a demo server.
- [ ] **V10 · TrueNAS.** Use both current and legacy APIs. Check inventory,
  apps, containers and VM consoles under restricted permissions. Compare
  the host shell and a VM serial console. After resizing a split, toggling
  the sidebar, maximizing, reconnecting and restoring, compare ⌘I with
  `stty size` inside the guest, which reports rows first. Check wrapping
  and cursor position using the [serial console procedure](../manual.md#fitting-a-serial-console-to-the-pane).

  **Partly checked.** Needs a real server. The dashboard and the application logs were seen
  against a demo server.

### Gateway VM and distribution

- [ ] **V11 · Fresh VM image.** Follow the [Linux build guide](../../vm/README.md#building-the-image-linux)
  to build the kernel, root filesystem and test variant. Boot in QEMU and
  run [the end-to-end suite](../../vm/image/test-e2e.py) for tunnels,
  isolation and the kill switch. On Apple silicon, run `--check-bundled-vm`
  on the signed app, then boot the packaged VM offline. The flag checks
  resources only.

  **Partly checked.** Kernel, root filesystem and test variant built, and the QEMU suite passed
  with 55 checks. Left: booting the packaged VM on Apple silicon.
- [ ] **V12 · Live VPNs.** Exercise SAML sign-in with a client certificate,
  cancellation, an idle timeout as a stream opens, a missing policy reply,
  dual-stack DNS with unreachable IPv4, and IPsec across sleep and wake.
  Confirm isolation on failure, telemetry after reconnect and compatibility
  with an older guest.

  **Open.** Needs real VPNs.
- [ ] **V13 · Release artifacts.** Install a release candidate on Apple
  silicon with macOS 13 and the current macOS version. Check Finder and Dock
  launches, app and DMG signatures, notarization and stapling, virtualization
  and microphone permissions, the DMG checksum, bundled third-party notices
  and the [VM source archive](../../vm/README.md#licenses).

  **Partly checked.** Needs the signed release. An ad-hoc bundle was built and its link types
  and licenses checked.
- [ ] **V14 · Updates and recovery.** In a disposable installation, exercise
  an interrupted download, offline restart, invalid package, failed VM
  shutdown, rollback and a successful upgrade. Verify that the app can
  reopen, restores eligible sessions once and respects history exclusions.

  **Open.** Needs a disposable installation.

## External dependency

- [x] **X01 · Repository homepage.** The branding plan leaves activation of
  `terminal.cefiro.io` dependent on the separate `cefiro-web` project.
  Check the live content and current repository homepage before changing
  the link. No application release is needed for this step.

  **Done.** On 21 December 2026 the repository's homepage was set to
  `https://terminal.cefiro.io`. The site only has its front page for now (`/download`,
  `/docs` and `/changelog` return 404), and nothing in this repository links to those paths.
