# Cefiro Terminal 0.4.1 review follow-up

The IDs refer to the [original engineering review](cefiro-terminal-0.4.1.md).
The original diagnostic patch targets the pre-fix code. Use the regression tests
in the source tree on this revision.

## Changes and checks

| Findings | What changed | Reproducible check |
| --- | --- | --- |
| R01, R02, I01, I08 | Transfers use temporary siblings. A failed transfer preserves existing files. Folder retries include only failed files. Editor checkouts belong to the SSH pane and retain pending local copies on disk. | `cargo test --locked sftp_panel` includes the macOS OpenSSH SFTP subsystem over a private socket. Also run `cargo test --locked audit_tests` for refused operations and early EOF. |
| R03, R06, R12, R13 | Paced serial writes stop on close. SSH and Telnet retain dimensions. Restored grids and backend dimensions agree. TrueNAS reports accepted, pending and unconfirmed sizes. | `cargo test --locked audit_tests` and `cargo test --locked ssh_end_to_end`. Compare with the guest procedure below. |
| R04, I07, P01 | SSH configuration includes retain parent scope. Resolution indexes literal hosts and keeps wildcard precedence. The sidebar reloads off the UI thread. Agent selection respects configured identity files. | `cargo test --locked ssh_config` and the alias probe below. Test the live agent separately with two test keys. |
| R05, I02–I05 | Saving through a link preserves existing directory permissions. Catalogue changes are serialized and rechecked. New Keychain entries are staged before publication. Linked profiles have a common deletion policy. A missing route blocks the connection. | `cargo test --locked profiles`, `cargo test --locked concurrent_profile_edits` and `cargo test --locked offline_layout`. The credential failure tests use isolated storage. |
| R07, R08, I12 | A lost inventory request reports failure. Partial lists identify unavailable services. Both dashboards ignore late replies, distinguish failed sign-in from transport errors and preserve password whitespace. HTTP handles bodyless and interim replies. | `cargo test --locked dashboard`, `cargo test --locked truenas` and `cargo test --locked http`. |
| R09–R11 | Each session has a private log. Plain-text backspace handles split UTF-8 input. Login scripts match before trimming long reads. | `cargo test --locked audit_tests` and `cargo test --locked script`. |
| I06 | Session publication precedes snapshot cleanup. Failed saves drop staged files and retain the previous generation. Restart checks session and marker writes. | `cargo test --locked failed_session_save`, `cargo test --locked restore_once` and `cargo test --locked updater`. |
| I09–I11 | Paced RDP paste checks cancellation and view-only mode. Paste previews track connection changes. Editors compare draft baselines including same-size replacements and defer editing while secrets load. | `cargo test --locked draft`, `cargo test --locked remote` and the interactive checks below. |
| I13 | Connect and idle shutdown share a lock per gateway. Idle policy failures are retried and logged. The Linux agent considers both IP families within a common dial deadline. | Run `cargo test --locked` in `vm`. Exercise actual network namespaces on Linux. |

## Local verification

The integrated macOS application suite passed 304 tests. Seven opt-in tests were skipped
by the default run. Both performance probes ran separately. The VM workspace
passed 27 tests on macOS and the Linux agent passed a cross-target check for
`aarch64-unknown-linux-musl`. Release compilation, strict Clippy, formatting
and ShellCheck on the changed scripts passed.

An isolated GPUI run exercised the editors and settings in English and Spanish,
with 88% opacity on light and gradient themes. It also checked a saved layout,
a Unicode search across three panes and a missing search destination. The
release executable reopened three local shells from the test session.
The SFTP test used the macOS OpenSSH subsystem. The guest command test ran
`stty` on local pseudo-terminals and checked both dimensions after each change.

The resource check rejected an empty bundle and accepted a temporary bundle
with copies of the installed VM resources. Building and booting the new Linux image
remain release checks. The following checklist includes further
manual checks for real devices, remote hosts, the Keychain and release builds.

## Native smoke checklist

Use a disposable home and test profiles. Run `cargo run --release --locked`.
Repeat with the English and Spanish interfaces, a light theme and a gradient
theme at reduced opacity.

- On a **TrueNAS VM serial console**, open Session details with ⌘I. Compare
  the local columns × rows, the last acknowledged size and `stty size` inside
  the guest. The latter prints rows first. Drag a split, toggle the sidebar,
  maximize the pane, reconnect and restore. Test the host shell alongside it.
  The WebSocket regression covers 80 × 24, 112 × 35, 65 × 18 and 132 × 43,
  including cursor reports at the lower right. A host acknowledgement cannot
  establish what the guest received. See [Fitting a serial console](../manual.md#fitting-a-serial-console-to-the-pane).
- Check **⌥⌘F** across tabs and splits with accented text, with and without
  OSC 133. Close a matching pane before selecting its result. Check selection
  after reflow and a search with more than 256 matches.
- Save splits with **⌥⌘L**. Preview with all panes deselected. Move a test
  profile to a different gateway. Its old entry must remain unavailable.
  Connect one pane and check the remaining proportions.
- Turn history off globally, then exclude just one profile. Exercise a regular
  quit and an update restart with session restoration off. Inspect the saved
  manifest and snapshot directory. Cancel a cleanup, then confirm one.
- Start more than 20 small SFTP transfers. Move the tab to another window.
  Disconnect while saving an edit and recover the same bytes after reopening.
  Change the remote version and check the warning before retrying. SFTP size
  and modification time cannot detect every same-size edit within one second.
- Cancel a slow Keychain prompt. Change gateway modes with a malformed numeric
  input on an inactive page. Verify Escape, Cancel and the title-bar close button
  with unsaved edits. Replace a certificate with a different one of equal size.
- Switch focus between a password prompt and a normal shell. Check Secure
  Keyboard Input on both windows. Resize a split with an IME composition active.
  Move it between displays with different scale factors, test Kitty images,
  minimize the window and reopen from the Dock.
- Preview a paste, reconnect, then press Return. Verify no stale input arrives.
  Repeat after toggling bracketed paste. Cancel typed paste on both VNC and RDP
  with Escape and by switching to view only.
- Test VPN idle expiry as a stream opens, a missing policy reply, and a DNS
  name with an unreachable IPv4 address and a reachable IPv6 address inside
  the tunnel. Verify the signed package with `--check-bundled-vm` and boot the
  gateway with no network. The bundle check reads local resources only.

## Performance probes

Run each ignored probe explicitly in release mode.

```sh
cargo test --locked --release profile_alias_resolution -- --ignored --nocapture
cargo test --locked --release sustained_output_and_desktop_copies -- --ignored --nocapture
```

On the development Mac, resolving 1,000 exact aliases took a median of 0.597 ms
across three runs. The reference measurement in the review was 1,360.11 ms.
The probe excludes parsing, disk, network and drawing.

In one run the second probe fed 8 MiB through a terminal while copying two
4K framebuffers. It observed four wakeups, 15.7 ms to observe EOF, a median of
3.03 ms per pair of CPU copies and a 95th percentile of 3.47 ms. The test
process reached about 91.5 MiB of resident memory as reported by
`/usr/bin/time -l`. These numbers exclude decoding, the network, GPUI and
Metal. Measure interactive paste and presentation latency separately on the
target displays.
