# Cefiro Terminal 0.4.1 engineering review

Reviewed on 20 December 2026 against `84be265ea78444c68e48603c8a8a0d00ffe58eed` on macOS, Apple silicon. All source links refer to that revision. This review includes a [diagnostic patch](cefiro-terminal-0.4.1-tests.patch) for an isolated checkout. For the fixes and current regression tests, see the [implementation follow-up](cefiro-terminal-0.4.1-follow-up.md).

[TrueNAS console diagnosis](#truenas-vm-serial-console--width-height-and-overwritten-lines) · [Other reproduced failures](#other-reproduced-failures) · [Performance](#p01--measured--ssh-alias-lookup-blocks-sidebar-reload) · [Inspection findings](#risks-found-by-inspection) · [Product priorities](#product-priorities) · [Verification](#verification-and-reproduction)

## Release decision

I would address the two SFTP overwrite paths and serial cancellation before the next release. A failed transfer can cost the user the original file, and closing a serial session does not promptly stop a paced transmission. In the same release, protect unsent edits, make saves recoverable and fix SSH configuration scope. These problems can pass unnoticed in an otherwise successful interactive session.

The existing code has useful building blocks for the repairs. Zmodem already creates unique local files, Proxmox and TrueNAS remember the terminal size across attempts, and the updater tests use a local server with deliberately unsuccessful operations. Apply those patterns to SFTP, SSH, persistence and the dashboards.

**How to read the evidence.** R01–R13 were reproduced with the patch. P01 is a timed experiment. I01–I13 are findings from source inspection with proposed verification steps. Some depend on timing, permissions or a specific server. High priority means possible data loss, unintended input, an incorrect destination or a disruptive side effect. Medium means incorrect operation with a practical recovery path. Numbers are identifiers, independent of severity.

## TrueNAS VM serial console · Width, height and overwritten lines

The supplied screenshot identifies a VM console reached from the TrueNAS dashboard. It shows overlapping text near the top and unused space in both directions. The amount of output alone does not establish a grid size. An interactive program formatting lines for a narrower screen can overwrite text when it redraws command history. A program with a shorter scroll region can leave unused rows below it. The exact guest size and terminal modes were unavailable.

There are three distinct sizes to check.

1. **Cefiro's grid.** [The renderer](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/terminal_view.rs#L3180) computes columns and rows from the inner pane and font metrics. [Session](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/session.rs#L920) passes them to libghostty and the backend. The physical USB [NoResize](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/serial.rs#L271) backend does not handle this dashboard session.
2. **The TrueNAS web shell.** [Cefiro's TrueNAS backend](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/truenas.rs#L1893) sends the shell ID, columns, then rows at startup and on resize. That order matches the [TrueNAS API](https://api.truenas.com/v25.10/api_methods_core.resize_shell.html). In the new loopback test, 80 × 24 → 112 × 35 → 65 × 18 → 132 × 43 all reached the API in that order. Through the second WebSocket, the emulator returned the correct character dimensions and bottom-right cursor position for every size. These are test sizes, independent of the screenshot.
3. **The Linux guest's serial TTY.** In [the upstream TrueNAS VM implementation](https://github.com/truenas/middleware/blob/master/src/middlewared/middlewared/apps/webshell_app.py#L70-L78), the web shell starts `virsh console`. The [resize operation](https://github.com/truenas/middleware/blob/master/src/middlewared/middlewared/apps/webshell_app.py#L201-L218) changes the host-side pseudo-terminal. An accepted API call cannot by itself establish the guest's TTY dimensions. This is the leading explanation for a mismatch that persists after a large resize. The deployed TrueNAS version and guest were not inspected.

**Immediate check.** At an idle shell prompt inside the VM, run `stty size`, change the window size significantly and repeat. It prints **rows first, then columns**. If the numbers stay fixed or are zero, use the [xterm resize utility](https://invisible-island.net/xterm/manpage/resize.html) when available. Run `resize >/dev/null` and check `stty size` again. Redraw the prompt with Ctrl+L. Repeat after subsequent window changes. If the numbers already track the pane, compare the affected application with a plain shell and check persistent LINES/COLUMNS overrides or scroll margins before forcing dimensions. See [xterm's sizing FAQ](https://invisible-island.net/xterm/xterm.faq.html).

**Fallback without resize.** The optional [Bash helper](cefiro-fit-serial.bash) uses the terminal's character-size query and [stty](https://gnu.org/software/coreutils/manual/coreutils.pdf#page=198) to update the current TTY once. Run `bash cefiro-fit-serial.bash` inside the guest after making the file available there, or paste the entire parenthesized block at an idle Bash prompt. Wait for it to finish before typing. It does not install a hook. It needs Bash, a controlling terminal and a working terminal response path. The helper passed eight local PTY checks covering three size changes, an initially unknown 0 × 0 grid, a zero-size reply, malformed input, Ctrl+C and timeout, with the original terminal modes preserved. It was not run on the user's VM.

**Product change.** Expose the local character grid and the last acknowledged web-shell size separately in Session Details. Offer a user-initiated “Copy guest resize command” for Linux consoles, using the current rows and columns. A click should copy the command and show confirmation. Automatically submitting shell text on resize would be unsafe at a login prompt, editor or bootloader. Test with the TrueNAS host shell and a VM console side by side, dragging the divider, toggling the sidebar, zooming a pane, reconnecting and restoring a saved layout.

### R12 · Medium · A rejected TrueNAS resize disappears

[Response handling](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/truenas.rs#L1939) · [RPC answer parser](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/truenas.rs#L835) · `audit_tests_resize_rejection_is_visible`

The local API acknowledged the initial size and explicitly rejected the next resize. The client consumed the error without reporting it, and returned success when the test shell closed. A lost control connection also disables later requests while the separate text channel can remain usable. This is a confirmed observation gap. It does not establish that the user's server rejected a request.

Track outstanding resize IDs, process matching RPC errors and distinguish requested, acknowledged and unavailable sizes. Collapse intermediate resize requests while keeping the latest one. Surface a non-blocking warning, retry only the latest size when control returns and keep the text channel open. Include legacy API replies and a missing shell ID in tests.

### R13 · Medium · Restoring a snapshot can leave the grid smaller than the pane

[Snapshot restoration](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/vt/mod.rs#L1151) · [Initial session state](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/session.rs#L454) · [Resize guard](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/session.rs#L920) · `audit_tests_restored_grid_matches_initial_layout`

A 48 × 12 snapshot restored into a session initialized at 80 × 24 retained a 48 × 12 emulator after an 80 × 24 layout request. `Session::size()` reported 80 × 24. The early return compares against the constructor's cached size, while the decoder has restored a different grid. This affects the shared session code when the requested size matches the initial cached size. It does not explain every resize of an already open console.

Invalidate the cache on restore or force a first layout synchronization, including the backend and cell metrics. Check the real emulator, the reported size and the outgoing resize after restoring smaller and larger snapshots. Verify that scrollback survives.

## Other reproduced failures

### R01 · High · A failed download can delete an existing local file

[Download implementation](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L343) · [Destination selection](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L1186) · `failed_open_preserves_local_file`

With overwrite selected, the test put the bytes `original` in the destination. The local SFTP peer returned `NoSuchFile` on open. The function returned an error and the local path disappeared. Its cleanup removes the destination for **any** error, including errors before local creation. After a successful open, creating the destination truncates the previous contents before the first cancellation check. The download UI normally chooses another name under Ask. Exposure arises when the destination is reused, including when If Newer permits replacement.

Create an exclusive temporary file in the destination directory, finish writing, flush and apply the requested metadata there. Recheck cancellation and the conflict policy before committing with a same-volume rename. Delete only the temporary file owned by the transfer on failure. Cover failed open, local disk full, cancellation during a read, a competing destination and successful replacement. In every unsuccessful case, compare the original contents and metadata.

### R02 · High · A denied upload rename triggers deletion of the remote original

[Upload staging and fallback](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L438) · [Replacement](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L487) · `failed_rename_preserves_remote_file`

The peer reported an existing destination, accepted the staged write and denied ordinary rename with `PermissionDenied`. It recorded a request to remove `original`, a second rename attempt, then a request to remove the staged copy. The peer recorded requests in memory. Actual remote loss depends on the server allowing removal and then failing the second rename. Separately, failure to create a staging file silently selects a direct write, which can truncate a regular file before a later failure.

Distinguish lack of extension support from permission and transport errors. Prefer atomic replacement, return a recoverable conflict on uncertain outcomes and never unlink the only good copy after an arbitrary rename failure. Offer Save As when replacement is unavailable. Handle symlinks and special files explicitly. Test a server with no overwrite support, permission denial, loss of the reply after a successful rename, cancellation and staging failure. Verify the resulting contents as well as the requests.

**Interim precaution for R01–R02.** Use a fresh destination name in both directions. Keep a separate local copy of an edited remote file until the upload has been verified.

### R03 · High · Closing a serial session leaves paced output running

[Character pacing](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/serial.rs#L461) · [Writer loop](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/serial.rs#L535) · [Session teardown](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/session.rs#L933) · `closing_serial_stops_paced_input`

A local pseudo-terminal received the first byte of a 15-byte write with a 50 ms delay per character. After the test dropped the session, six more bytes arrived during the next 350 ms. The writer checks for closure between queued messages, while the pacing loop owns the entire current message. A write error also returns before the normal `closed.store` path. On a device console this can finish a command after the user believes transmission has stopped.

Signal cancellation independently of queued text. Check it before every paced write and interrupt character and line delays. Always notify the reader on writer exit and distinguish a failed device from deliberate closure. Test closing during a long line delay and unplugging mid-write. Allow for a byte already accepted by the OS.

### R04 · High · An SSH Include can affect the wrong host

[Include expansion](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh_config.rs#L126) · [Option resolution](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh_config.rs#L202) · `include_respects_parent`

A file containing only `Port 2201` was included under `Host first`. The next block explicitly set `Host second` to port 2202. Cefiro resolved **both** to 2201. The local OpenSSH client, using `ssh -G -F` on the same fixtures without opening a connection, returned 2201 and 2202. Each parsed file creates a fresh global block. Restoring the enclosing block afterward does not constrain the already inserted options, and the first value wins.

Carry the enclosing match condition through expansion or evaluate includes for each requested host. Preserve order and the accumulation of multi-value options. Compare nested includes, wildcard and negated hosts, inactive blocks, users and jump choices against local OpenSSH fixtures. Only the port case was measured.

### R05 · High · Saving a symlinked config changes its target directory's permissions

[Private file writer](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profiles.rs#L990) · `config_link_leaves_existing_parent_permissions_alone`

The test linked a config file to an existing temporary directory with mode `0750`. Saving correctly updated the target file but changed the directory to `0700`. This can remove group access to unrelated files in a shared dotfiles directory. The helper resolves the link and changes the parent mode unconditionally.

Set directory permissions when creating an app-owned directory. Leave existing external parents alone. Create temporary files with private permissions from the start, propagate errors and handle dangling links deliberately. Test symlink preservation, parent mode and final file mode separately.

### R06 · Medium · SSH reconnect resets terminal dimensions

[Reconnect loop](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh.rs#L1383) · [PTY request](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh.rs#L1473) · [Resize deduplication](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/session.rs#L920) · extended `ssh_tests::ssh_end_to_end`

The local SSH server observed 132 × 43 before the connection dropped and 80 × 24 after reconnection in the same pane. A fresh attempt starts with defaults and reads only pending resize messages. Previously consumed sizes are gone. The UI can suppress a duplicate resize because the pane itself has not changed. Full-screen tools can wrap or redraw incorrectly until the user resizes the window.

Retain the latest grid and cell dimensions outside the connection attempt. Use [Proxmox](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/proxmox.rs#L483) and [TrueNAS](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/truenas.rs#L623) as precedents. Test reconnects with and without a resize while offline. Inspect [Telnet NAWS](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/telnet.rs#L481) with the same fixture pattern, as it also initializes per attempt. The measured result was SSH only.

### R07 · Medium · TrueNAS transport loss looks like an empty inventory

[Resource enumeration](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/truenas.rs#L1429) · [Discovery](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/truenas.rs#L1960) · [Dashboard](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/truenas_view.rs#L390) · `audit_tests_disconnected_inventory_is_an_error`

The local WebSocket peer accepted the first inventory request and closed. The resource function returned `Ok([])`. The code tolerates absent optional services but also swallows transport errors. Only the first retained error is checked for an unauthenticated RPC response. The dashboard can accept an empty or incomplete inventory as a successful refresh.

Return transport and session failures immediately. Keep per-service warnings for optional APIs and retain the last successful inventory, marked stale with its time. Test an actually empty server, one unsupported method, one denied service, a disconnect after partial results and an expired session after an earlier optional error.

### R08 · Medium · An HTTP 204 response can wait indefinitely for EOF

[Shared HTTP reader](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/web.rs#L590) · [Proxmox calls](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/proxmox.rs#L603) · `http_no_content_finishes_without_eof`

An in-memory stream sent a complete `204 No Content` response without a length and kept the connection open. The reader exceeded a one-second test deadline. It chooses between chunked, explicit length and EOF without considering a bodyless response. This demonstrates a transport defect. Its frequency against deployed Proxmox versions was not measured.

Handle bodyless methods and statuses before body decoding, consume interim responses where applicable and set an overall request deadline after connection setup. Discard a desynchronized connection. For power actions with an unknown outcome, query state before considering a retry. Test two consecutive responses on one connection and a peer that stops mid-body.

### R09 · Medium · Two tabs can share a log

[File naming and writing](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/term_options.rs#L211) · [Documented per-tab logs](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/docs/manual.md#L451) · `separate_session_logs`

Creating three logs titled `web` in quick succession reused the same path. The file name has second precision and the writer opens in append mode. Concurrent tabs or restored sessions can interleave unrelated output. Different titles can also normalize to the same file name.

Use exclusive creation and retry with a suffix on collision. Preserve the readable title and date. Also surface write failures once, since `write_all` errors are currently discarded. Test concurrent creation, normalized titles and an unavailable log directory.

### R10 · Medium · Backspace corrupts UTF-8 logs

[ANSI stripping](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/term_options.rs#L164) · `backspace_keeps_utf8_valid`

The sequence `café`, backspace, `e` produced invalid UTF-8. Removing one byte leaves part of the accented character. A previous chunk already written to disk cannot be corrected by popping the current chunk.

Specify plain-text logging behavior for backspace and carriage return. Buffer a bounded editable line, retain incomplete UTF-8 across chunks and erase at a character or grapheme boundary. Exercise every split of the fixture, combining accents, emoji and an unterminated final line.

### R11 · Medium · Login scripts miss prompts in large reads

[Script matcher](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/script.rs#L141) · [64 KiB session reader](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/session.rs#L471) · `prompt_survives_large_read`

A single read with `ready>` followed by 20,000 letters produced no response. The runner trims buffers exceeding 16 KiB to the last 8 KiB before checking the next step. As a result, a prompt can be visible on screen while the script waits for it forever.

Search the newly received text before discarding matched or obsolete input. Bound the retained overlap, define the maximum regex window and preserve split UTF-8 and ANSI sequences. Test the same stream in one read, byte by byte and across the buffer boundaries. Each step should fire exactly once.

## P01 · Measured · SSH alias lookup blocks sidebar reload

[Sidebar reload](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sidebar.rs#L590) · [Target resolution](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh.rs#L176) · [Host enumeration](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh_config.rs#L189) · `profile_alias_resolution`

For each concrete alias, `SshTarget::resolve` builds the complete list of aliases again to test membership. The builder deduplicates with a linear `Vec::contains`. With distinct aliases this part alone grows cubically across the reload. Resolution also scans every block and [allocates character vectors for glob matching](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh_config.rs#L44). The sidebar calls this synchronously.

For 1,000 distinct aliases the median fell from **1,360 ms to 158 ms** in a temporary experiment, about **8.6× faster**. Both builds used release optimization and three samples per size on this Mac. The benchmark includes enumeration and target resolution. It excludes config parsing, network, filesystem access and UI drawing. It does not predict total launch time.

| Concrete aliases | 0.4.1 median | Direct membership check median |
| ---: | ---: | ---: |
| 100 | 6.90 ms | 4.23 ms |
| 250 | 31.62 ms | 10.00 ms |
| 500 | 193.30 ms | 39.74 ms |
| 1,000 | 1,360.11 ms | 157.82 ms |

To repeat the experiment, run the benchmark in the appendix. In that disposable copy, replace `cfg.hosts().iter().any(|h| h == name)` in `SshTarget::resolve` with `cfg.has_alias(name)`, add the method below to `impl SshConfig` and rerun. The six existing `ssh_config::` tests passed under this change. The supplied patch leaves the baseline resolver intact.

```rust
pub fn has_alias(&self, name: &str) -> bool {
    !name.contains(['*', '?', '!']) && self.blocks.iter().any(|b| b.patterns.iter().any(|p| p == name))
}
```

For production, compute an ordered alias list and a membership set once per parsed config. Keep original option precedence, negation and repeated IdentityFile behavior. Resolve off the UI thread, discard outdated results and share the parsed config across windows. Recheck large mixed configurations with wildcards and nested includes. Even 158 ms of synchronous work can be noticeable.

## Risks found by inspection

The following cases have traceable code paths. The suggested tests would establish their frequency or end-to-end effects.

### I01 · High · Unsent SFTP edits belong to the panel's lifetime

[Watcher and cleanup](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L795) · [Edit upload](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L1577) · [Moving tabs](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L2594)

The watcher polls once per second and advances `modified` before an upload succeeds. Failure leaves no new timestamp to retry. Two quick saves can have uploads in flight together. Dropping the panel removes the edit directories. Moving a tab calls [forget_terminal](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L2395), which removes its SFTP panel even though the terminal survives. An unobserved, failed or pending save can lose its local recovery copy.

Own edits and transfers at session level. Track observed and acknowledged revisions separately. Allow one upload per remote path, queue the newest revision and retain dirty files until confirmed or explicitly discarded. Check for remote changes before replacement. Test moving a tab immediately after saving, disconnecting during upload, editing twice and reopening after an interrupted transfer.

### I02 · High · A failed save can still change credentials

[Gateway save](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/gateway_dialog.rs#L1360) · [Profile save](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profile_editor.rs#L2100) · [Profile removal](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profiles.rs#L1676)

The gateway editor may write VPN configuration, passwords, certificates and other secrets before checking for duplicate names. A rejected rename on an existing gateway can leave its old record pointing to new credentials. Profile editing also writes the API secret before the file commit. The profile removal helper forgets a secret before its caller knows that saving succeeded.

Validate the complete change first. Stage new credentials under a distinct revision, commit the record, then retire unused entries. Keep the previous revision usable if a write fails. A recovery pass can reconcile interrupted operations without serializing secrets in TOML. Test duplicate names, Keychain cancellation, failure of each write and a restart at every commit boundary, using an isolated credential store.

### I03 · High · Deleting a server depends on how the action was invoked

[Sidebar deletion](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L2237) · [Editor deletion](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profile_editor.rs#L2180) · [Detachment helpers](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profiles.rs#L1146) · [Linked target resolution](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profiles.rs#L1263)

The sidebar directly filters the profile vector and silently ignores a failed save. The editor uses `remove_profile`, which first detaches linked Proxmox and TrueNAS machines. Linked entries can have empty inline host and user fields because the parent supplies them. The sidebar path can leave a dangling reference that cannot reconstruct a connection.

Use one deletion operation for both entry points. Show the number of affected children, preserve endpoint and route where possible, and indicate when credentials must be re-entered. Test each entry point for both products. Save, reload and inspect the resulting launch target and gateway before attempting a connection.

### I04 · High · Concurrent catalogue writes can discard unrelated changes

[Whole-store save](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profiles.rs#L1075) · [Background fallback update](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/proxmox_view.rs#L374) · [Tree move](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sidebar.rs#L746) · [Gateway worker](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/gateway_dialog.rs#L1377)

Several callers independently load, edit and replace the whole file. For example, a dashboard can read the old catalogue, a user can move a profile, and the dashboard can then save its updated fallback hosts over the move. An atomic rename protects the file's integrity but does not merge these changes.

Serialize the read–modify–commit sequence for in-process writers. Detect external changes before replacement and retry only operations that can be reapplied unambiguously. Add a deterministic test using a barrier between read and commit. Both the move and the updated fallback list must survive, or a conflict must reach the user.

### I05 · High · Inherited routing can disappear when the catalogue cannot be loaded

[Open profile](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L1852) · [Fallback to empty store](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profiles.rs#L955) · [Gateway traversal](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profiles.rs#L1348)

A retained profile can still be opened while the current catalogue is unreadable. `launch_of` substitutes a default store. A missing direct gateway ID becomes a blocking placeholder, but an ordinary folder ID that used to sit under a gateway has no surviving path to its parent. Resolution can then yield a direct launch. This needs a retained profile plus a failed lookup. No live traffic was routed in this review.

Return a typed launch error when inherited routing cannot be reconstructed. Resolve a fresh profile by ID and distinguish a legitimate root from a missing folder or a cycle. Keep the route actually used by an open session separate from [later saved edits](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L1941). Test a nested folder, a broken file, a deleted gateway and a moved profile with an in-memory connector that records the selected route.

### I06 · High · Snapshot cleanup can invalidate the last saved session

[Workspace save](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L675) · [Snapshot creation](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L1564) · [Manifest save](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/state.rs#L195) · [Update restart](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L639) · [Restore marker](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/state.rs#L91)

`state::save` drops serialization and file-write failures. The caller still prunes snapshots using the new set. If replacement of the manifest fails after new snapshots were created, the old manifest can reference deleted files. Update installation also [marks the next launch](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/updater.rs#L2097) without surfacing marker failures, and startup takes the marker before confirming a usable session.

Return a result for each persistence step. Commit snapshots and manifest in order, keep the previous generation on failure and prune only after a successful commit. Make incomplete recovery visible before relaunch and provide a retry. Test a read-only manifest, insufficient space, one failed pane snapshot, a missing marker and an update with normal restoration disabled.

### I07 · Medium · Agent-only SSH authentication can select no identities

[Authentication](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh.rs#L1060) · [Profile alias](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profiles.rs#L806)

The configured public identities are collected only when key-file authentication is enabled. In Agent mode the collection is empty, so applying IdentitiesOnly removes every agent identity. The later config lookup also uses a field that a saved profile replaces with its display name. A renamed profile can therefore look up different directives from its SSH alias.

Compute allowed public identities independently of which method signs. Carry resolved authentication options and the original config name separately from the display label. Test Auto, Agent and Key with IdentitiesOnly, a renamed profile and an agent offering one matching and one unrelated identity.

### I08 · Medium · Recursive upload can silently omit part of a directory

[Local enumeration](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L521) · [Job construction](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L616)

Flattening directory-read results and skipping metadata failures removes unreadable entries from the work list. A completion count built from this reduced list can imply everything was copied. Symlinks are also skipped without an explicit count.

Collect traversal errors and intentional exclusions separately. Show copied, skipped and failed counts with affected paths, support retrying only failed files and make the symlink policy visible. Test inaccessible subdirectories, files removed during enumeration, empty folders and symlinks.

### I09 · Medium · Typed paste and cancellation differ between RDP and VNC

[Manual](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/docs/manual.md#L540) · [UI submission](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/terminal_view.rs#L1295) · [RDP input](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/rdp_client.rs#L866) · [RDP operations](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/rdp_client.rs#L1256) · [VNC queue](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/vnc_client.rs#L514)

The UI offers stoppable typed paste and caps text at 10,000 characters. RDP expands the text into a full vector of key events and maps CancelType to an empty operation list. VNC has a paced queue, progress state and cancellation. The UI checks view-only at submission. RDP lacks a corresponding dequeue-time check for input already pending when the mode changes.

Share the paced text queue and cancellation rules. Allow necessary key releases during a mode change, drop pending typing and expose truncation before sending. Test long input, Escape, view-only toggles and disconnection against both backends. Verify actual events reaching the peer.

### I10 · Medium · A paste confirmation can outlive its destination state

[Preview](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/terminal_view.rs#L1990) · [Confirmation](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/terminal_view.rs#L2034) · [Read-only toggle](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/terminal_view.rs#L891)

Preview captures the bracketed-paste mode. Confirmation commits the saved text and mode without repeating the link check. Switching to read-only clears the pending preview, but a reconnect or a changed foreground program can leave stale context.

Associate a preview with a connection generation and re-evaluate mode at confirmation. Dismiss on disconnect and require a fresh preview if the destination changes. Test preview → disconnect → reconnect → Return, plus a bracketed-mode change while the preview is visible.

### I11 · Medium · Async editor startup can absorb or overwrite user edits

[Keychain load](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/gateway_dialog.rs#L748) · [Change detection](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/gateway_dialog.rs#L992) · [Save gating](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/gateway_dialog.rs#L3791)

The VPN editor loads data in the background. On completion it populates secret fields and recomputes the original fingerprint from the current form, including edits made while waiting. A changed name can become part of the baseline. Some certificate and key comparisons use byte lengths, which cannot identify equal-length replacements.

Build the baseline from the loaded model, merge only untouched fields and ignore obsolete loads when the mode changes. Track secret replacements explicitly. Simulate a delayed Keychain response, type a new name, change modes and close via Escape, Cancel and the title-bar button. Exercise equal-length certificate replacements.

### I12 · Medium · Dashboard credential errors can be hard to correct

[Proxmox submit](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/proxmox_view.rs#L276) · [Retry](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/proxmox_view.rs#L328) · [Error branch](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/proxmox_view.rs#L407) · [Profile input](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/profile_editor.rs#L2078) · [TrueNAS login](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/truenas.rs#L1097)

Proxmox caches a typed secret before discovery. The general error branch retains it and Retry reuses it. Several API input paths call `trim()` even for passwords, changing valid leading or trailing whitespace.

Distinguish rejected credentials from connection failures. Reopen the credential field on rejection, permit an explicit sign-in change and preserve password characters exactly. Keep token normalization specific to the token format. Test a wrong first attempt, a transient timeout, a corrected password containing spaces and reopening a saved profile.

### I13 · Medium · VPN idle shutdown and address selection have edge cases

[Daemon connection registration](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/vmm/src/daemon.rs#L185) · [Idle expiry](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/vmm/src/daemon.rs#L351) · [Idle configuration](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/vmd.rs#L767) · [DNS](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/agent/src/dns.rs#L180) · [Connect](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/agent/src/gateway.rs#L1139)

The daemon checks for zero active streams and releases the usage lock before issuing `gw_down`. A new connection can start in between. The request to set idle policy can also fail silently. Separately, DNS returns the first nonempty family, usually A. When IPv4 answers exist but cannot connect, the connection loop can exhaust that list without trying a working IPv6 address.

Serialize connect and expiry transitions per gateway, record failed policy updates and retry them. Keep network waits outside global locks. Try both address families with a shared deadline inside the existing tunnel. Test an incoming stream at the expiry deadline, dropped policy replies and a dual-stack fixture with only IPv6 reachable in the Linux VM.

## Product priorities

These proposals build on existing features and include a first acceptance criterion for each one.

| Order | User benefit | First deliverable and acceptance check |
| --- | --- | --- |
| 1 | Recover unfinished remote work | A transfer and edit list that survives panel changes. Keep every active job reachable, even beyond the [20 rendered entries](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/sftp_panel.rs#L2226). Offer Retry, Reveal Local Copy and Discard. Reopen after a failed upload and recover the exact pending bytes. |
| 2 | Diagnose a connection from its pane | Add a local event timeline to [Session Details](../../src/session_details.rs) for route, tunnel state, connection stage, terminal dimensions and last successful refresh. Let the user copy a redacted report. Exclude credentials, terminal contents and commands. Confirm no automatic transmission. |
| 3 | Reopen a working layout without starting everything | Save named sets of tabs and splits by stable profile ID. Preview missing profiles and routes, open disconnected, and connect selected panes explicitly. Use [the existing layout model](../../src/state.rs). Restoring a layout must never silently connect a moved profile through a new route. |
| 4 | Control what is retained | Separate reopening windows from saving screen history. The [startup switch](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L469) controls loading while [quit paths](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/workspace.rs#L535) still request snapshots. Add a per-profile history exclusion and a history cleanup action. Test ordinary quit and update restart independently. |
| 5 | Find output across tabs | Extend current [terminal search](../../src/vt/mod.rs) and [shell integration](../../src/shell_integration.rs) to open panes. Group results by pane and optionally by OSC 133 command boundary. Jump to the original output without persisting an extra command index. Test split panes, Unicode and closing a pane during search. |

## Engineering improvements

- **Separate state changes from GPUI rendering.** Start with transfer ownership and catalogue transactions. Then extract editor drafts and typed validation errors from [ProfileEditor](../../src/profile_editor.rs) and the [gateway dialog](../../src/gateway_dialog.rs). The former has 6,971 lines and the latter 4,046. A typed error can select a page and focus a field without [searching for a word in an error string](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/gateway_dialog.rs#L1287). Share dashboard request sequencing, credential retry and stale-state behavior across products while preserving their protocol differences.
- **Measure sustained output and large desktops.** [Sessions](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/session.rs#L378) use unbounded UI and backend channels. [The view](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/terminal_view.rs#L486) drains available events into a batch. Coalesce redundant wakeups and progress updates, preserve ordered data and cap work per frame. Profile memory and frame times during a large paste, high-volume output and multiple desktops. [Framebuffer dimensions](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/remote.rs#L19) permit a 16,384 × 16,384 BGRA allocation of 1 GiB before other copies. Add a total byte budget and clip [CopyRect](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/remote.rs#L68) before allocating temporary storage. These figures describe allocation capacity. Peak memory remains to be measured.
- **Test native boundaries.** Keep coverage for [VT reflow and output synchronization](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/vt/mod.rs#L2751), [secure input ownership](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/secure_input.rs#L49) and the local PTY. Add a macOS smoke checklist for focus changes during a password prompt, split resize with an IME active, display scale changes, Kitty graphics, stale selection after reflow and a Dock reopen. Run editor flows in English and Spanish on light and gradient themes with opacity reduced.
- **Protect the test environment.** [The SSH end-to-end test](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh_tests.rs#L193) changes process-wide HOME and SSH_AUTH_SOCK and leaves them changed. Other concurrently running tests may observe the temporary home, even after it has been deleted. Run that fixture in a child process with its own environment or inject test paths and an agent provider. Serial execution is a workaround for the diagnostic patch.
- **Make language tests cover the actual display path.** [Translation tests](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/i18n.rs#L223) check marked messages. [SSH cancellation](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/src/ssh.rs#L380) still uses a literal Spanish error. Route user-visible failures through typed errors and localization at the display boundary. The remaining occurrences of the old product name under `src/` were historical fixtures in updater and release-note tests. Keep those compatibility checks.
- **Correct the installation guidance.** [The manual](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/docs/manual.md#L427) describes a first-run VM download, a token and Podman. Release bundles [include the image and gvproxy](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/scripts/bundle.sh#L35). [Image selection](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/vmm/src/image.rs#L93) accepts a local override or the bundle. Separate release instructions from development prerequisites. Update the [VM overview](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/README.md#L1) to distinguish the [host library built by the app](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/Cargo.toml#L33) from the separately built Linux guest and image.
- **Gate releases on the app suite.** The checked-in [release workflow](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/.github/workflows/release.yml#L43) runs Cargo tests in the VM workspace and builds the app. The [VM workflow](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/.github/workflows/vm-image.yml#L6) covers changes under the VM tree. Add a macOS job for app pull requests and require its checks before packaging. Use the committed lockfile in [the bundle build](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/scripts/bundle.sh#L17), keep Linux/QEMU coverage and validate the bundled resources in an offline launch. Use optional real-server jobs only with isolated fixtures.

### Suggested delivery order

1. **Protect existing work.** Land the SFTP preservation and serial cancellation tests with their fixes, then move ownership of pending edits out of the panel. Require failure-path tests for both transfer directions.
2. **Make connection and recovery state trustworthy.** Fix Include scope and parent-directory permissions, unify catalogue mutations and make session commits observable. Fix snapshot geometry and SSH reconnect sizing. Add visibility into rejected TrueNAS resize calls and test a real guest.
3. **Keep the UI responsive and explain incomplete results.** Optimize alias resolution, surface stale dashboards, repair RDP cancellation and align logs and login scripts with the manual. Add the macOS CI job as early as possible so each change is checked.
4. **Build the new features incrementally.** Start with recoverable edits and diagnostics. Validate them with real user workflows before adding layout presets or multi-pane search.

## Verification and reproduction

### Scope and limits

The inventory covers 76 first-party Rust files under `src/`, `vm/agent/src/` and `vm/vmm/src/`, totalling 82,293 physical lines including tests and FFI declarations. The root build script, manifests, local dependency patches, packaging, VM image scripts, workflows, locales and manual were also considered. Review depth was highest for data integrity, terminal I/O, reconnects, profiles, gateway lifecycles, remote desktops and server dashboards. This was a repository-wide inspection with targeted execution. It does not certify every line, external dependency, native library or server version.

The app was built and tested on Apple silicon with Rust 1.100.1. No user server was contacted and no user credentials or configuration were needed for the diagnostic fixtures. The screenshot informed the TrueNAS investigation. Interactive GPUI workflows, a physical serial device, the user's actual VM, the Linux guest under QEMU, signing, notarization and an installed production update were outside the executed checks.

| Check | Result |
| --- | --- |
| Root `cargo test --locked` | 247 passed, 0 failed, 5 ignored. Repeated after the isolated diagnostics with the same counts. |
| VM workspace `cargo test --locked` | 25 passed on macOS, comprising 2 agent, 22 VMM library and 1 VMM binary tests. Linux-only behavior requires its own run. |
| Root `cargo build --locked --release` and `cargo clippy --locked --release --all-targets` | Passed. |
| `cargo fmt --all -- --check` | Passed in both workspaces and in the copy with probes. |
| VM Clippy and Linux target | One host-only unused dependency warning for `libc` in the agent. The dependency is used on Linux. Agent check and Clippy passed for `aarch64-unknown-linux-musl` with all targets. |
| Scripts | Python parsing passed for three scripts. ShellCheck flagged [kernel source selection](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/image/build-kernel.sh#L22) and word splitting for [extra packages](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/image/build-rootfs.sh#L34) and [source packages](https://github.com/Cefiro-Labs/cefiro-terminal/blob/84be265ea78444c68e48603c8a8a0d00ffe58eed/vm/image/build-rootfs.sh#L84). Prefer explicit arrays and checked file selection. No image build was run. The optional helper passed Bash syntax and ShellCheck. |
| Diagnostic patch | Applied cleanly to a fresh archive of the reviewed commit. 13 failures reproduced, 2 controls passed and 1 benchmark ran separately. These failures belong to the added assertions. |

The five ignored app tests require three real OpenSSH scenarios, external rz/sz binaries and an IronRDP server. The passing suite includes local SSH/SFTP, Telnet, serial PTY, VNC, WebSocket, updater and VT tests. The added SFTP peer records operations and emulates specific server replies. It does not implement a production filesystem.

### Run the diagnostics in isolation

Run from the root of the repository on macOS. This creates a separate temporary directory, applies only the test patch there and keeps the normal checkout unchanged. The diagnostic command intentionally returns a failure status on 0.4.1. Run the benchmark independently.

```bash
review_root=$(pwd)
review_dir=$(mktemp -d)
git archive 84be265ea78444c68e48603c8a8a0d00ffe58eed | tar -xf - -C "$review_dir"
cd "$review_dir" || exit 1
git apply "$review_root/docs/reviews/cefiro-terminal-0.4.1-tests.patch"
cargo test --locked -- audit_tests ssh_tests::ssh_end_to_end --test-threads=1
```

For just the TrueNAS size path and the separate alias benchmark, run these from that directory.

```bash
cargo test --locked truenas::tests::audit_tests_console_size_roundtrip -- --nocapture
cargo test --locked --release profile_alias_resolution -- --ignored --nocapture
```

The two passing controls check the initial terminal search selection and the TrueNAS grid round trip. Timing-sensitive checks use local peers with deadlines. Retrofit each failing assertion with the corresponding fix and keep it in the module's normal test suite. For R12 a structured warning outside the terminal is also a valid fix. Adapt the probe to observe that signal if implemented.
