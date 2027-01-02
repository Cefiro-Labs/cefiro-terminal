# Cefiro Terminal review · 1 January 2027
## Implementation follow-up on 0.5.4

The review below records the original checkout and its evidence. After the review, local
`main` advanced to `e6cf526`. The accompanying probe patch is historical and targets
`39426ab`. Regression tests for the changes now live with the application and VM code.

| Findings | Changes in the working tree |
| --- | --- |
| 1–2 | SFTP verifies local content before cleanup and includes the destination, gateway chain and host key in recovery decisions. Adopting a copy on another route drops references to temporary files on the old server. Bulk deletion can stop between requests. |
| 3–4 | [Destination identity](../../src/route.rs) distinguishes the account from the resource. Layouts check resolved routes. A delayed sign-in failure cannot remove a different saved password. Recreate layouts whose older fingerprints cannot establish the route. |
| 5 | Sessions store script fingerprints. Plain-text scripts require export consent. Protected replies use the Keychain and stay out of exports. Existing ordinary replies stay in the profile until explicitly converted. |
| 6, 9 | Physical and latched remote restart chords share confirmation. An oversized clipboard offer stops the paste shortcut and withdraws a previous RDP offer. |
| 7–8, 13–14 | Snippet conflicts keep the draft. Search preserves a visible target across refreshes and supports accent-insensitive matching. The palette, search and selected rows have updated contrast and spacing. |
| 10–12 | VPN creation uses a shared deadline and checks uncertain outcomes without resubmitting. A failed final save pauses relaunch. NAS refresh waits for the requested sign-in. |

Shared [text editing](../../src/edit_buffer.rs), [console setup](../../src/console.rs),
DER parsing and typed OpenVPN inputs replace duplicated code. Settings and layouts use
serialized publication. Larger separations of window management, editor validation and
SFTP transfer planning remain incremental work.

### Validation of the changes

The macOS checks covered formatting, release Clippy, release compilation, the application
suite with localhost servers, the VM workspace and the vendored VNC library. After the
full application run, the workflow pin check passed on retry with its missing version
comment restored. Two additional tests covered copying credentials and uncertain VPN
creation. The daemon test covered a lost reply and an already running gateway.

Disposable windows covered Paper, Dracula, Yuzu grove and translucent Indigo hour.
Keyboard checks covered empty search, accent-insensitive results, selection, Escape,
the command palette, a missing host and a masked reply. Outstanding checks include
live route changes and transfers in the UI, physical remote-key delivery, real Keychain
prompts, installer relaunch, external servers and the Linux VM image.

## Original review on 0.5.3

**Start with SFTP retention and the identity of a connection.** The most concrete loss is a local edit that disappears when a tab closes. The widest design problem is that a saved layout, a recovered edit and a Keychain lookup each have their own answer to “is this still the same destination?” Fix those rules before reorganizing the large views.

## Scope and evidence

The checked-out version is **0.5.3, 39426ab**. Source links and line numbers below refer to it. The local tracking ref **origin/main, e6cf526 (0.5.4)** was 74 commits ahead. I inspected an archive of that ref for relevant changes, including the 26 December review and its known limitations. I did not update this branch. All executions below used 39426ab or a copy of it with the attached probes. Status on e6cf526 is based on reading source.

The inventory and searches covered 125 Rust files in the application and VM, 147,878 lines including tests. I checked module responsibilities, repeated code, unused symbols, localization, the manual, CI and release paths, then traced selected flows in detail. This is a risk-based review. It does not claim a line-by-line inspection of every module, third-party fork or native binding. The 97 Rust files under patches are outside the count.

- **Reproduced** means a local test exercised the named logic. **Traced** means the path is present in source. Neither implies a live production incident. Each item lists a way to verify a fix.
- **P1** covers possible data loss, use of the wrong destination or an unintended disruptive action. **P2** covers recoverable inconsistencies, misleading feedback and usability. Cleanup can ship independently.
- The [nine probes](cefiro-terminal-2027-01-01-probes.patch) characterize current behavior. A passing probe can demonstrate a defect. Reverse its expectation as part of fixing the defect. They are separate from the application and its CI suite.

## First account for fixes already on e6cf526

Avoid independently rebuilding these fixes on 39426ab. Bring the intended release branch up to date through the normal integration process first.

| Local problem | Evidence on 39426ab | Existing change to use |
| --- | --- | --- |
| An unattended console reconnect can wake a stopped or suspended guest when auto-start is on. | [Proxmox retry loop](../../src/proxmox.rs#L610) and [start decision](../../src/proxmox.rs#L1699), [TrueNAS](../../src/truenas.rs#L2400) | dd5d999 distinguishes explicit connects from retries. Preserve the “one power request” test. |
| A second editor can save over changes to a profile. | [Profile save](../../src/profile_editor.rs#L2356) | 3f0776f compares with the opened record. Apply the same rule to snippets below. |
| A malformed settings file can be replaced with defaults even if copying the original failed. | [Settings load](../../src/settings.rs#L348) | 11d1b84 salvages fields and protects unreadable input. Check simultaneous writes separately. |
| An SFTP menu can act in the directory displayed later. | [Operations](../../src/sftp_panel.rs#L3349) | 34e7c28 pins the listed paths. The local-copy loss and route problems below remain. |
| SSH authentication uses the current secret of a profile even after its destination changes. | [SSH password access](../../src/ssh.rs#L1997) | c8f70d3 adds conditional access. Other backends and some route changes still need coverage. |
| Quit can interrupt replacement of the app bundle. | [Quit flow](../../src/workspace/quit.rs#L81) | ac95b01 protects installation. The last session save still needs a decision on failure. |

The later tree also shares NAS logic and adds Unraid. Use its NAS modules as the starting point for any dashboard refactoring. Its GraphQL power path currently opens a fresh stream and skips read retries for mutations. Keep this explicit if the request builder changes.

## P1 · Correctness and recovery

### 1. SFTP can discard the only copy of an unsent change

**Reproduced, both trees affected by inspection.** [Editing::dirty](../../src/sftp_panel/edits.rs#L186) only compares modification times. The [watcher](../../src/sftp_panel.rs#L3694) skips a clean edit. [Drop](../../src/sftp_panel/edits.rs#L366) deletes a clean, idle, unpaused checkout. [Profile deletion](../../src/sftp_panel/edits.rs#L333) also decides from the timestamp alone.

The probe registered the digest of `base`, wrote `edit` to the same file, restored the original timestamp and dropped the checkout. The bytes differed, the editor reported clean, and the file disappeared. This requires a writer that preserves the timestamp or an equivalent timestamp collision. No server was involved.

**Fix first.** Keep timestamps as a cheap signal. Before automatic disposal, prove equality to the last acknowledged digest. If the file cannot be read, the digest is absent, or verification races a save, retain the copy for recovery. Do the file work outside the UI thread, retain the checkout lease and handle profile deletion through the same decision. Preserve explicit confirmed discard. Test same-size replacements, restored timestamps, missing digest, read failure and ordinary cleanup.

### 2. A changed SFTP gateway can still look like the original route

**Reproduced at the identity function.** [edit_scope](../../src/sftp_panel/edits.rs#L21) records hop IDs, without their endpoints. Changing a SOCKS gateway address in place gave the same scope. [Recovery](../../src/sftp_panel/edits.rs#L241) classifies equal scopes as `Here` before considering the other states. The [manual](../manual.md#L1200) describes a separate “Other route” and “Use here” decision.

Recovered edits start paused. Retry still compares the remote file and [queued transfers](../../src/sftp_panel.rs#L4144) have a separate host-key check. The defect is the missing route-change decision for recovered edits. It matters when two networks use the same host, account and path.

**Fix.** Save a versioned identity of the effective route, including resolved hops and the verified server identity where available. Treat legacy or uncertain matches as recoverable and paused. Changing a gateway endpoint under the same ID should require “Use here”. A password rotation on the same route should preserve the match. Verify both with two isolated local fixtures.

### 3. Saved layouts accept changes that affect the real destination

**Reproduced at the fingerprint function.** [route](../../src/workspace/tools.rs#L53) combines a display [address](../../src/profiles.rs#L651), the protocol tag, gateway data and some SSH fields. [resolve](../../src/workspace/tools.rs#L118) uses that value to decide availability. Three changes left it identical.

- A Proxmox fallback host was added. The [connector](../../src/proxmox.rs#L1187) can actually select that host when the primary is unreachable.
- A serial adapter's USB serial number changed, keeping the path and baud rate. [Device selection](../../src/serial.rs#L504) uses the USB identity.
- An SSH jump alias kept its spelling while its resolved host changed. [The SSH client](../../src/ssh.rs#L1265) resolves it again at connection time.

The [layout contract](../manual.md#L244) promises to make changed destinations or routes unavailable. These checks are independent of certificate and host-key verification.

**Fix.** Build an explicit route value from resolved data. Keep view labels out of persistent comparisons. Separate manually permitted cluster hosts from discoveries if automatic discovery must remain seamless. Resolve a jump once per connection plan and use the same plan at execution, or recheck before connecting. For older layouts, show the current destination and require review when equality cannot be proved. Test each change above, a display-name-only edit, a missing gateway and a rotated password.

### 4. A stale tab can read, replace or forget a different destination's saved credential

**Traced.** The [Keychain slot](../../src/keychain.rs#L198) belongs to a logical account. A tab can outlive an edit to that account's profile. [RDP](../../src/rdp_client.rs#L1269), [VNC](../../src/vnc_client.rs#L486), [Proxmox](../../src/proxmox.rs#L1229) and [TrueNAS](../../src/truenas.rs#L1403) look up the current slot using the retained ID. Refusals can also [forget the current item](../../src/rdp_client.rs#L1429). A [dashboard save](../../src/profiles.rs#L1368) checks existence without comparing the original endpoint.

For example, keep a tab for A open, repoint its profile to B, save B's credential, then reconnect the old tab. The pending login still targets A. Keychain revision locking alone cannot tell A from B. No real credentials were tested.

**Fix.** Extend the conditional read, write and forget operations already in e6cf526 for SSH to the other consumers. Check protocol, owning profile or linked server, account, endpoint, effective route and applicable revision. Even SSH on that ref compares the gateway ID and jump string, so include the changes in findings 2–3. Use the existing in-memory Keychain to test old tabs, deleted profiles, same-ID replacements, linked machines and a delayed rejection after a newer password was saved.

### 5. Script replies appear in two additional places

**Reproduced.** The [editor](../../src/profile_editor.rs#L2977) and [manual](../manual.md#L850) already say script replies are plain text. The [session writer](../../src/workspace.rs#L1854) also copies steps into [session.toml](../../src/state.rs#L75). The [exporter](../../src/transfer.rs#L752) clones the profile including its script. A synthetic marker was present in the session file and in a decrypted export whose credential collection was empty. The exported file itself was encrypted. Neither test read a real Keychain item.

A user who writes a password in an ordinary script step can share it despite clearing every box under “Saved secrets”. Disabling terminal history only suppresses snapshots.

**Fix.** Immediately disclose script inclusion in the export summary and allow exclusion. Support an explicit secret reply backed by a Keychain reference. Keep ordinary text steps compatible, avoid guessing which historical commands are passwords, and offer migration with a preview. Test export without secrets, import without a referenced secret, session restore and a cancelled Keychain prompt. Never display secret replies in previews.

### 6. The physical remote restart shortcut misses the confirmation

**Traced, hardware behavior unverified.** [The toolbar](../../src/terminal_view.rs#L6203) and [latched keys](../../src/terminal_view.rs#L2543) use a confirmation that checks the connection epoch. With ordinary physical Control and Option held, [remote_key](../../src/terminal_view.rs#L2449) can synchronize Control and emit Alt plus forward Delete directly. [Key classification](../../src/remote/keyboard.rs#L199) passes Delete as a key.

**Fix.** Recognize the effective chord before dispatching individual events. Reuse the confirmation, release already forwarded modifiers correctly and clear the pending chord on focus loss or reconnect. Test physical forward Delete, Fn+Backspace as reported by macOS, latched keys, cancellation, repeat and view-only mode using an event recorder. Avoid exercising a reboot on a live machine.

### 7. A stale snippet draft can silently overwrite or recreate an entry

**Reproduced at the storage layer, traced in the dialog.** [Save](../../src/snippets_dialog.rs#L242) reloads the file and validates the name, then [upserts by ID](../../src/snippets.rs#L57). The writer lock serializes changes. It cannot detect that two windows started from the same old text. In the probe, A saved its edit and B replaced it with a draft based on the earlier version. A save after removal also recreated the ID. [Delete](../../src/snippets_dialog.rs#L329) already compares against the record shown.

**Fix.** Capture the original snippet when editing starts. Compare it inside the locked edit, including the missing-record case. Keep a conflicting draft open with “Reload” and “Save as copy”. Test conflicting edits, deletion, independent changes to different IDs and edits made while saving. The [palette](../../src/palette.rs#L374) reloads text on activation while the [sheet](../../src/snippets_dialog.rs#L400) uses cached text. If the selected revision changed, refresh the preview before insertion. Keep Safe Paste and never add Return.

### 8. Quick connect can act on an unseen selection

**Traced, with matching behavior reproduced.** [Focus search](../../src/sidebar.rs#L741) clears the query and selects index zero. Empty text [matches everything](../../src/sidebar.rs#L363). [Return](../../src/sidebar.rs#L797) opens the first item even though the [unfiltered view](../../src/sidebar.rs#L2017) is a tree, potentially with that item inside a collapsed group. A reload also [replaces the list](../../src/sidebar.rs#L727) without keeping the selected ID. An out-of-range index falls through to quick SSH. No connection was initiated during this review.

Gateway hits are [rendered separately](../../src/sidebar.rs#L2087). The [arrow-key range](../../src/sidebar.rs#L405) only includes profile hits and quick SSH. With only a matching gateway, Return can choose SSH when the user intended to inspect the gateway. The explicit-address fix on e6cf526 still leaves these paths.

**Fix.** Empty or whitespace-only Return should do nothing in the field. Build one ordered result list with stable targets for profile, alias, gateway and explicit SSH. Render, navigate and submit that same list. Keep the selected target across reloads or require a new selection if it disappeared. Display the action next to ↩, such as “Edit gateway” or “Connect over SSH”. Test a collapsed first profile, a gateway-only match and a catalogue change between arrow and Return.

## P2 · Reliability and feedback

### 9. An oversized clipboard offer can leave old text available

**Traced.** The [RDP offer](../../src/rdp_client/clipboard.rs#L329) returns above 4 MiB without clearing the previous local value, which a later allowed [data request](../../src/rdp_client/clipboard.rs#L410) can still read. The [view](../../src/terminal_view.rs#L2416) sends Ctrl+V independently of offer acceptance. [VNC](../../src/vnc_client.rs#L959) skips text above 1 MiB, potentially leaving the prior remote content intact. What gets pasted depends on the remote application.

**Fix.** Invalidate pending local offers and indicate rejection to the view before forwarding the paste shortcut. Avoid clearing unrelated remote clipboard contents. Test small A, oversized B and valid C with an in-process clipboard, including direction changes, view-only mode and reconnect. On e6cf526, SPICE already has a test for withdrawing a stale offer. Keep the separate typed-paste limit.

### 10. VPN startup has two incompatible deadlines

**Traced.** The [app](../../src/vmd.rs#L138) allows 30 seconds for a command. An error on [gw_up](../../src/vmd.rs#L1070) returns before status polling and idle configuration. The [daemon](../../vm/vmm/src/daemon.rs#L444) allows 60 seconds for the [agent](../../vm/agent/src/server.rs#L154). A response at 35 seconds can leave a created tunnel after the user saw failure. The later tunnel-readiness timer has not started yet.

**Fix.** Specify the command deadline in the shared protocol, give the caller enough time to receive a result, and reconcile uncertain completion by ID. Establish who owns cancellation when another caller is waiting. Do not retry creation automatically. Test a late success, lost response, an existing tunnel and two simultaneous users with shortened test deadlines. Verify the idle policy and the state displayed in the sidebar.

### 11. Update relaunch ignores a failed final session save

**Traced.** [Before installation](../../src/workspace.rs#L764) the app stops on a failed save. [After installation](../../src/workspace.rs#L792) the return value is ignored. A successful relaunch request calls [quit_saved](../../src/workspace/quit.rs#L101), which skips the normal final save. The first snapshot may recover most of the session. Changes made during installation can still be lost, and the deferred warning may disappear with the window.

**Fix.** Transition to an explicit “Installed, restart pending” state on final-save failure. Offer retry and an explicit choice to reopen with the earlier state. Do not repeat installation or remain stuck in Installing. Inject a failure only in the second save and verify that the current window remains open and the earlier manifest is readable.

### 12. Refresh can undo the user's request to sign in again

**Traced.** [Sign in again](../../src/dashboard.rs#L426) clears the temporary credential and requests input. [Refresh](../../src/truenas_view.rs#L1286) remains available while the form is waiting. [Starting a new connection](../../src/truenas_view.rs#L401) falls back to the saved key when the temporary value is empty. The later shared NAS view retains this pattern.

**Fix.** Distinguish “try the saved key” from “waiting for a new key”. While waiting, direct Refresh to the form or disable it. Verify with a stored key and a counter for authentication attempts. No request should happen between choosing “Sign in again” and submitting or explicitly abandoning the form.

### 13. Search and duplicate-name rules disagree about accents

**Reproduced.** [The palette](../../src/palette.rs#L23) folds a hand-written set of accented characters. A snippet called “Configuración” failed to match the visually identical spelling with a combining acute accent, which also passed [duplicate validation](../../src/snippets.rs#L81). The [sidebar](../../src/sidebar.rs#L363) lowercases without folding accents. The query “produccion” missed “Producción”. Its gap sum telescopes to the final matched UTF-8 byte offset, so it cannot distinguish a compact from a scattered match ending in the same position.

**Fix.** Share canonical normalization and accent-insensitive matching for human labels. Preserve original display text and exact semantics for addresses, user names, commands and paths. Keep existing duplicates editable. Test composed and decomposed Spanish, multibyte prefixes, word boundaries and a contiguous hit versus a scattered one. Preserve explicit-address priority from e6cf526.

### 14. Small text loses contrast on selected rows and some cards

**Measured from 34 built-in palettes using the project's own contrast function.** The selected [command palette row](../../src/palette.rs#L437) puts 11–12 point muted detail, category and availability text over the hover surface. **20 of 34** pairs fall below the project's 4.5 target. Dracula reaches 2.962, Tokyo Night 3.630 and Catppuccin Latte 3.967. The [sidebar already compensates](../../src/sidebar.rs#L1900).

Four [raised cards](../../src/ui.rs#L858) fall just below target for muted [detail](../../src/ui.rs#L757). They are Dracula 4.483, Nord 4.482, One Dark 4.469 and Tokyo Night 4.371. The Yuzu grove [primary label](../../src/ui.rs#L312) reaches 4.418. The [existing tests](../../src/theme.rs#L1102) check base surfaces and the better of two primary inks. They do not enforce the minimum on all these actual pairs.

**Fix.** Give the palette and card helpers the background they render on and derive secondary ink with the existing contrast helper. Check the actual color pairs in tests. Choose a slightly darker primary ink or adjust the Yuzu grove fill. These are opaque token calculations. Check vibrancy, composited gradients, focus rings and thin type on screen before claiming visual compliance.

## Interface direction

Keep the native proportions, compact tree and emphasis on the terminal. The [reference image](../images/cefiro-terminal.png) predates the reviewed version, so it is only a design reference. The following are design recommendations. Findings 8, 12, 13 and 14 above provide the behavioral evidence.

1. **Make the target easy to verify.** Keep one persistent location for account, host, route and access mode in the status bar. In compact search, show enough of the folder path or gateway to tell two identical names apart. Use one focus marker. Keep protocol distinction in the icon shape and reserve additional saturated colors for incidents or deliberate user labels. A disconnected production pane must remain identifiable without color.
2. **Make the next action predictable.** Keep ⌘P for opening destinations and ⇧⌘P for commands. Give both the same movement, focus restoration and visible Return action. A disabled action should explain its prerequisite. Keep advanced connection settings accessible through the existing rail, with a short summary of non-default values. A basic SSH connection should be testable from the first section.
3. **Show outcomes at the decision point.** Keep “Save”, “Save and connect” and “Test connection” distinct. Use one primary action at a time. Reuse the pinned [error bar](../../src/ui.rs#L917), focus the first invalid field, keep the draft, and show a short success notice for copy and export. Preserve the affected machine and route when reporting an error.
4. **Give bulk SFTP work a lifecycle.** [Recursive deletion](../../src/sftp_panel.rs#L1993) and [multi-delete](../../src/sftp_panel.rs#L4107) deserve a count, current path, progress and “Stop after current item”. Report completed, remaining and failed entries separately. Freeze the original targets and never replay a deletion after a reconnect.

**Visual acceptance pass.** Use disposable profiles in English and Spanish, a narrow window, long similar names, two identical hosts through different gateways, a split pane and a visible failure. Check keyboard-only interaction, Escape and focus after background closure. Exercise Paper, Dracula, Yuzu grove and a translucent gradient. Capture the selected palette row, a validation error, a route change and a pending transfer. These checks are outstanding.

## Architecture and repeated code

The five largest interaction modules below contain 33,273 lines together, including tests. Size helps locate changes that cross responsibilities. Use behavioral boundaries to decide what to extract.

| Module on 39426ab | Lines | First change and invariant |
| --- | ---: | --- |
| [Profile editor](../../src/profile_editor.rs#L1888) | 8,177 | Capture typed draft values once. Use pure functions for validation and connection plans, with errors mapped to a section and field. Test, Save and Save and connect should agree on the endpoint. Keep picker rendering separate. |
| [Terminal view](../../src/terminal_view.rs#L2322) | 7,153 | Pull remote keyboard and paste decisions into a state machine that produces events. Keep GPUI focus and actual event delivery in the view. Preserve view-only, composition, epoch checks and scoped VT locks. |
| [SFTP panel](../../src/sftp_panel.rs#L1139) | 6,865 | Separate transfer planning, copy and resume, checkout retention and presentation. Move file checks off the UI thread. A retry should retain the original destination and exactly the failed work. |
| [Workspace](../../src/workspace.rs#L1514) | 6,055 | Separate tab and split operations from window presentation and session persistence. Resolve delayed actions by pane ID. Keep focus transitions centralized in the workspace and preserve the quit path. |
| [Gateway dialog](../../src/gateway_dialog.rs#L1125) | 5,023 | Replace string-indexed field access incrementally with typed per-protocol drafts. Start with one VPN family. Keep secret values separate from normalized labels. Test changing kinds, removing a certificate and reopening a saved profile. |

### Specific extractions

An exact-line scan ignored blank lines, indentation and full-line comments. Counts below describe identical runs, not a percentage of the project. Test code was excluded from these examples by checking the call sites.

- **Text editing.** [TextArea](../../src/text_area.rs#L537) and [TextInput](../../src/text_input.rs#L532) share 66 consecutive lines around selection and composition, plus 31 around editing and word movement. Extract an editing buffer with selection, undo, UTF-16 conversions and word navigation. Keep masking, newlines and layout in the controls. Add cases for emoji, decomposed accents, IME cancellation, undo after selection and password masking. The single-line setter also leaves `marked` untouched while the multiline setter clears it.
- **Session lifecycle.** [Proxmox](../../src/proxmox.rs#L540) and [TrueNAS](../../src/truenas.rs#L712) share 50 lines of setup on the local tree. On e6cf526, 40 lines still match between nas.rs and proxmox.rs. Extract common channel setup, remote options, link reporting and reconnect outcomes. Keep authentication, console selection and power policy explicit in each adapter. State transitions should distinguish user request, automatic retry, final refusal and device wait.
- **Certificate parsing.** [cert_store](../../src/cert_store.rs#L80) and [rdp_client](../../src/rdp_client.rs#L1021) duplicate a small DER reader. Share only the bounded reader and its malformed-input tests. Keep expiration display and RDP identity decisions independent.
- **Writing files.** [Layouts](../../src/workspace/tools.rs#L365) perform read, serialization and [durable publication](../../src/profiles.rs#L1186) on a UI callback. Move the entire read-modify-write operation to a serialized worker. Preserve “changed elsewhere” checks and keep the draft on failure. Avoid making a second writer that races the first.
- **Settings concurrency.** On e6cf526, settings.rs skips checking external changes while saves are pending (lines 554–558). Publication at lines 733–747 does not compare the input version again. An external edit between enqueue and publication can still be lost. Test with a barrier between these operations. Merge against the latest known file at publication and surface failed saves to the user. This race was traced only.

### Remove or narrow unused code

| Candidate | Recommendation |
| --- | --- |
| [Theme.border](../../src/theme.rs#L22) | The stored field has no reader. Remove its initializers. Keep the dark gradient constructor's color input for ANSI slot zero and give it an accurate name. The light constructor only needs it for the unused field. |
| [LINK_NONE](../../src/session.rs#L262) | Only the definition remains. Use it where zero denotes the local state or remove the unused name. Keep the state representation stable. |
| [VT version](../../src/vt/mod.rs#L44) and [absolute row scrolling](../../src/vt/mod.rs#L238) | No application call or constructor found. Remove unused wrapper surface after checking planned diagnostics. Keep the ABI declarations intact. |
| [RenderCursor](../../src/vt/mod.rs#L2114) | The copied password flag has no reader. [The view](../../src/terminal_view.rs#L4907) immediately issues a second cursor read. Decode once, deriving both optional visible cursor and the independent password-input flag. A hidden cursor must still activate secure input. |
| [screen_text](../../src/session.rs#L924), [screen_grid_ref](../../src/vt/mod.rs#L1395), [collect_viewport_spans](../../src/vt/mod.rs#L2942), ScrollViewport::Top | Tests use these. Narrow test-only helpers with conditional compilation where practical. Do not remove the tests or the FFI support they exercise. |
| [Spanish catalogue](../../locales/es.toml#L21) | Four stale literal candidates on 39426ab at lines 21, 23, 607 and 919. All four are already absent on e6cf526. Extend [the checker](../../src/i18n.rs#L223) to report unused keys after accounting for translated constants and dynamic dispatch. |

### Keep what already works

Preserve the staged Keychain publication around catalogue edits, independent render and backend activity, real localhost protocol tests, shared UI scale and translated error helpers. Keep patched dependencies isolated. Their [maintenance notes](../../patches/README.md) explain the behavioral differences. The root suite exercises their integration but does not automatically run every dependency's own tests. Add a focused CI job for changed patches, especially clipboard encoding, stalled channels and reader teardown. For VM changes keep the [Linux image job](../../.github/workflows/vm-image.yml) as the check of the actual agent, with QEMU and isolated gateways.

## Delivery sequence

1. Integrate the existing release fixes on the chosen base. Protect unsent SFTP data and stale snippet drafts in separate changes, each with a regression test.
2. Define the common resolved destination and route data, then adapt SFTP, layouts and credential access separately. Preserve backward loading and keep missing gateways closed. Document script export choices and add secret-backed replies with a reversible migration.
3. Fix keyboard target selection, remote confirmation, stale clipboard events, VPN completion and update recovery. Add tests for cancellation and delayed completion before moving lifecycle code.
4. Apply contrast and search changes across the shared helpers. Verify the visible flows above. Remove confirmed dead code and extract one repeated responsibility per change. Avoid coupling broad file moves to a change in persisted formats.

## Verification record

On macOS arm64 with Rust 1.100.1, the release build, format check and strict release Clippy passed. The unmodified application suite passed **728 tests** with **34 ignored**. The VM workspace passed **55 tests** on macOS, with the Linux-only parts excluded. The isolated probes ran in three groups of six, two and one. The patch passes `git apply --check` against 39426ab.

To reproduce only the probes, run the following from the repository root. This creates a disposable source copy and leaves the working tree unchanged.

```sh
set -eu
scratch=$(mktemp -d)
git archive 39426ab | tar -xf - -C "$scratch"
cp docs/reviews/cefiro-terminal-2027-01-01-probes.patch "$scratch/probes.patch"
(
    cd "$scratch"
    git apply --check probes.patch
    git apply probes.patch
    cargo test --locked audit_probe_
    cargo test --locked followup_probe_
    cargo test --locked visual_probe_ -- --nocapture
)
```

The app started with a disposable home and synthetic profiles. The window capture tool returned “could not create image from window”. I stopped the isolated instance. No interactive checks of layouts, sheets, keyboard focus, light themes or transparency were completed. The visual assessment uses the repository image, render paths and calculated palette values. No live infrastructure, user credentials, physical serial hardware, signed installation, Linux image build or QEMU run was used. No benchmarks were run.
