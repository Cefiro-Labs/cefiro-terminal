# AGENTS.md

Guide for AI agents (Claude Code, Codex, etc.) working in this repository.

Cefiro Terminal is a native terminal for **macOS only**, written in Rust: tabs, splits and
windows with Local, SSH, Telnet, Serial, RDP, VNC, Proxmox VE and TrueNAS profiles. It doesn't
build on Linux (Metal, Keychain, `security-framework`); only `vm/` does.

`docs/manual.md` describes every user-facing feature: read the section you are about to change,
and update it when visible behavior changes. The README is only the cover page: short, with no
feature detail.

## Commands

```bash
cargo test <name>            # the tests of what you changed
cargo run --release          # run it, with the user's real settings, session and Keychain
scripts/build-icon.sh        # regenerates assets/CefiroTerminal.icns from assets/icon.svg
scripts/bundle.sh            # creates the ad-hoc signed dist/Cefiro Terminal.app
```

What CI runs; all of it has to pass:

```bash
cargo fmt --check
cargo clippy --locked --release --all-targets -- -D warnings
cargo test --locked          # includes SSH/SFTP, Telnet, Serial and VNC e2e on localhost
cd vm && cargo test --locked # if you touched vm/; it also runs on macOS
```

Optional tests (`#[ignore]`), against real servers:

```bash
CEFIRO_TERMINAL_SSHD_PORT=2222 CEFIRO_TERMINAL_SSHD_KEY=~/.ssh/key CEFIRO_TERMINAL_SSHD_CA=ca.pub cargo test real_openssh -- --ignored
scripts/ssh-lab.sh up /tmp/ssh-lab   # disposable OpenSSH servers in Docker; source /tmp/ssh-lab/env, then `down`
CEFIRO_TERMINAL_RZSZ_BIN=~/.cargo/bin cargo test with_rzsz -- --ignored
CEFIRO_TERMINAL_RDP_SERVER="path/to/server cert.pem key.pem" cargo test against_ironrdp_server -- --ignored
CEFIRO_TERMINAL_XRDP_PORT=3389 cargo test against_xrdp -- --ignored   # docs/reviews/backlog/xrdp-test-server
CEFIRO_TERMINAL_TIGERVNC="15901 container" cargo test against_tigervnc -- --ignored   # docs/reviews/backlog/vnc-test-server
CEFIRO_TERMINAL_SPICE="15900 15901 15910" cargo test against_qemu_spice -- --ignored   # docs/reviews/backlog/spice-test-server
```

## How much to check

- Run the tests for what you changed, once. Run what CI runs once at the end.
- Don't benchmark, compare old and new, or re-run passing tests unless you are asked to.
- For performance work, measure first, fix the biggest bottleneck, keep a change only if it is
  clearly faster with all tests passing, and report before/after numbers.
- Do what was asked. When requirements change midway, keep untouched parts and existing pass
  criteria intact unless explicitly changed. If you notice other work worth doing, list it at the
  end and leave it alone.
- For a bug that's hard to reproduce, or a risky change, check as much as you need to. Risky here
  means: the format of the user's files, the Keychain, sign-in and host-key or certificate checks,
  the updater, and the protocol between the app and the VM.
- Think for yourself about what other agents and reviewers say. Read the code or reproduce a
  finding before fixing it, and don't stop because of an objection that doesn't hold. Keep key
  rules in this file rather than relying on another agent to relay them.
- Before starting a non-trivial task, state in a sentence or two what you plan to do. Give a short
  update when starting a major part of the work, changing plan, or running something slow (release
  builds, e2e suites, VM image builds). At the end, call out what is still weak or what you could
  not check (for example, live servers or the Linux VM).

## Finding your way

Every module starts with a `//!` comment that says what it does and the rules it keeps. Read it
before changing the module, and keep it up to date. For an index:

```bash
grep -rm1 '^//!' src --include='*.rs'
```

A pane is a `TerminalView` that draws a `Session` (`session.rs`): a `libghostty-vt` terminal fed
by a backend (`ssh.rs`, `telnet.rs`, `rdp_client.rs`…) over `flume` channels. Async code runs on one
global tokio runtime, `ssh::runtime()`; the rest uses `std::thread`.

The user's files are in `~/.config/cefiro-terminal/`, `~/Library/Application Support/Cefiro Terminal/`
and the Keychain (service «Cefiro Terminal»). SSH also uses `~/.ssh/config` and `~/.ssh/known_hosts`.

## Rules that are easy to break

- **Quitting**: call `workspace::quit`, not `cx.quit()`, which skips the question and the full save
  of the session.
- **Keyboard focus**: in `workspace.rs`, give a pane the keyboard with `focus_term`, and take it on
  closing only if `leaves_no_focus`. A tab that closes by itself must not send what the user is
  typing in a sheet (a password, say) to a shell.
- **Grid references** (`vt/`) are only valid under the lock they were taken with. To keep one, use a
  `TrackedRef`.
- **Secrets** go in the Keychain, never in the TOML files, not even inside a proxy address.
- **Text inserted for the user** (snippets) goes through `TerminalView::insert_text_with_preview`
  and never adds a Return: the user is the one who runs it.
- **Changes on a server** (a power action, a snapshot, an ISO) are sent once and never retried by
  themselves.
- **Gateways**: a profile with a gateway never falls back to a direct connection, and known hosts
  and fingerprints are kept per gateway, because two networks can use the same address.

## Conventions

- **Language**: the interface is in English, with translations. Write every text the user sees in
  English inside `tr!("…")`; with arguments, `tr!("Delete “{}”?", name)` or
  `tr!("Port {port}", port = p)`, without format specifiers. Its translation goes in
  `locales/es.toml` (`"English" = "Español"`). A text in a `const` is written in English and
  translated where it is displayed, with `crate::i18n::tr(TEXT)`. Never compare translated text: use
  English keys or enums. `i18n.rs` says how to add a language. The docs, the release notes
  (`docs/releases/`) and the code comments are in English too.
- **Configuration compatibility**: new fields in serialized structs (`Profile`, `Settings`,
  per-type options) carry `#[serde(default)]` and, when applicable, `skip_serializing_if`
  (`Option::is_none`, `Vec::is_empty`, `is_default`), so that existing TOML files keep loading and
  don't fill up with default values.
- **New profile options**: the model in the backend module (e.g. `SshOptions`), or in
  `term_options.rs` if they are common; the UI in `profile_editor.rs`; and the manual.
- **Tests**: unit tests in a `mod tests` at the end of each module. E2e tests start real servers on
  localhost instead of using mocks.

### Backends

A new backend exposes `connect_session(...) -> Session`, reports its state with
`session::set_link` and reconnects with `RECONNECT_HINT`/`wait_reconnect_choice`. If it has a shell
behind it, it calls `Session::watch_screen` with the channel of its output, so that a drop undoes
the modes its program left on.

It also says why the link drops, because the pane's incident band and its buttons depend on it:

- Right after `set_link(LINK_DOWN)` and before printing the error, call
  `session::set_down(&down, Some(DownInfo::new(reason, was_up, wait)))` on `session.down`.
- `DownWait` is `Choice` (R/Enter or Esc), `AutoRetry` (the countdown of `auto_reconnect_hint`, with
  the growing waits of `session::AutoRetry`) or `Device` (a serial port waiting for its device).
- `Tty::hold_retries` stops `AutoRetry` after a refusal or a question to the user: repeating a refused
  sign-in can lock the account. `set_down_wait` switches to `Choice` if the wait is cancelled.
- `set_down(&down, None)` clears it on each `LINK_CONNECTING`. A clean close doesn't set it.

## Interface changes

Passing tests don't show whether a dialog looks and behaves right. For any change to what the user
sees, read and follow `.claude/skills/ui-change/SKILL.md`: how to open the app with throwaway data and
take screenshots of it, and what to check. When working from a screenshot, mockup or spec, compare it
directly against what you built and call out anything that doesn't match up. For larger UI changes,
get a rough version working end to end, then have a fresh subagent critique the screenshots (2 rounds
max unless asked for more) and fix what stands out.

## Gateway VM (`vm/`)

Linux micro-VM that isolates the gateway VPNs, in a separate Cargo workspace; `vm/README.md` has the
details. The app depends by path on `vm/vmm` (daemon, image, vsock bridge). `vm/agent` runs inside the
VM: on macOS it builds as a stub, so its Linux-only modules are only compiled and tested on Linux.

- The image is built on Linux (`vm/image/build-all.sh`) and tested in QEMU (`vm/image/test-e2e.py`).
  `release.yml` builds it and puts it in the app with `gvproxy`; there are no separate `vm-v*`
  releases. With `cargo run`, set `CEFIRO_TERMINAL_VM_IMAGE_DIR` to a folder with `Image` and
  `rootfs.erofs`.
- Messages for the user from the agent and the daemon are written in English inside `msg!("…")`: like
  `format!`, but only with `{}` or `{name}`, and with words besides the placeholders (joins such as
  `"{}: {}"` go with `format!`). Their translation goes in `locales/vm/es.toml`; the app applies it when
  it shows them.
- Licenses: the app is Apache-2.0 and ships the notices of everything it includes, plus the source
  of the GPL part of the VM. A new package in the rootfs, or a dependency with another license, must
  stay covered: see «Licenses» in `vm/README.md`.
