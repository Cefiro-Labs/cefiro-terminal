# Patched dependencies

`gpui` 0.2.2 (the newest release on crates.io) depends on two crates whose last releases
trigger cargo's "will be rejected by a future version of Rust" (future-incompat) warning.
Neither has a fixed release, so `[patch.crates-io]` in the root `Cargo.toml` swaps them
for these copies of the published sources with the minimum fix applied. `vnc-rs` is
patched too, for its clipboard encoding and its size limits (see [vnc-rs](#vnc-rs)), and `russh`, so
that a stalled channel does not freeze its connection (see [russh](#russh)).

| Crate | Pulled in by | Lint | Fix |
|---|---|---|---|
| `block` 0.1.6 | `cocoa`, `cocoa-foundation`, `metal`, `core-video`, `core-graphics2`, `gpui` | `uninhabited_static` ([rust#74840](https://github.com/rust-lang/rust/issues/74840)): `extern static _NSConcreteStackBlock: Class` where `Class` was an empty `enum` | `Class` is now an opaque `#[repr(C)]` zero-sized struct; `extern` blocks spell out `"C"` (same ABI, silences the `missing_abi` lint, since path dependencies are not lint-capped) |
| `proc-macro-error2` 2.0.1 | `stacksafe-macro` → `stacksafe` → `gpui` | E0365 ([rust#127909](https://github.com/rust-lang/rust/issues/127909)): `pub use proc_macro` re-exports a private `extern crate` | `pub extern crate proc_macro;` |

Upstream tests and dev-dependencies were removed; nothing else changed.

## vnc-rs

`vnc-rs` 0.6.1 is patched for a protocol fix that the adapter (`src/vnc_client.rs`) cannot
make on its own: the crate wrote clipboard text as UTF-8 and read it with
`String::from_utf8_lossy`, while classic RFB `ClientCutText`/`ServerCutText` carry
ISO 8859-1 (RFC 6143 §7.5.6, §7.6.4), so `año` reached the server as `aÃ±o` and came back
as `a\u{FFFD}o`. The copy (`patches/vnc-rs`, published sources without upstream's
integration test and dev-dependencies) changes:

- `src/clipboard.rs` (new): Latin-1 encoding and decoding of classic cut text (bytes
  that are valid UTF-8 with a multi-byte sequence are read as UTF-8, for servers that
  send it there), and the Extended Clipboard pseudo-encoding (`0xC0A1E5CE`): caps,
  notify, request, peek and provide for UTF-8 text, zlib-compressed, CRLF and NUL on
  the wire, with the size limit applied before inflating more than the text.
- `src/client/messages.rs`: cut text is read and written as bytes; a negative length is an
  Extended Clipboard message when the client asked for it; text over the limit (1 MiB,
  2 MiB compressed for extended messages) is skipped instead of ending the session, and
  only lengths over 64 MiB still end it.
- `src/client/connection.rs`: the decoder answers the server's caps, notify, request and
  peek; `X11Event::CopyText` goes as UTF-8 once the server sent its caps (announced with
  notify, or provided when small enough), else as Latin-1; `VncClient::unicode_clipboard`
  says which. `VncEncoding::ExtendedClipboardPseudo` (in `src/config.rs`) asks for it.
- `src/limits.rs`: a desktop may have 64 Mpx and 16384 pixels per side, the same as
  `remote::screen_fits` in the app (5K, 6K and 8K displays fit). A larger one is
  `VncError::DesktopTooLarge` when connecting and `VncEvent::DesktopTooLarge` on a resize, with its
  size. Cursors (1 Mpx) and compressed data (by the size of its rectangle, up to 128 MiB) have
  limits of their own.
- `src/codec/raw.rs`, `src/codec/tight.rs`: rectangles are decoded and handed over in bands of up to 1 Mpx
  (4 MiB), so a full-screen update of a large desktop doesn't need a buffer of its size.

The crate's own unit tests (63, including those of `clipboard.rs`) pass with
`cargo test --offline --lib` run inside `patches/vnc-rs` (with a copy of the root
`Cargo.lock`, removed afterwards). Remove the patch once a release reads and writes
Latin-1, has the Extended Clipboard and takes desktops of that size.

## russh

`russh` 0.65.1 (Apache-2.0) runs a connection in one loop that hands what arrives to each
channel through a queue of 100 messages, and waits when a queue is full. It also grants the
server more window as soon as data arrives, not when it is read. So a single channel nobody
reads (a forwarded download whose program stops, a stuck SFTP transfer) fills its queue and
stops the whole connection: shell, SFTP, other forwards and keepalives. That can't be fixed
from outside: a reader that always takes the data would have to keep an endless download in
memory, or cut it at a limit, and with the window granted on arrival any slow reader of
something large reaches the limit. The copy (`patches/russh`, published sources without
tests, examples, benches and dev-dependencies) makes flow control do its work instead, as
in OpenSSH:

- `src/channels/mod.rs`, `src/channels/channel_ref.rs`, `src/channels/io/rx.rs`: a client channel
  counts what its reader takes (`ReadCredit`) and wakes the loop each quarter of a window. A
  reader that is dropped counts as having taken everything.
- `src/client/mod.rs`, `src/client/encrypted.rs`, `src/session.rs`: the window is granted
  for what has been read (`grant_read_window`), and the loop never waits for a queue
  (`deliver`): a server that respects the window can't fill it, and one that doesn't only
  loses that channel. The default `channel_buffer_size` is larger, since it no longer bounds memory.
- `src/server/`: only the new argument of `Channel::new`; servers work as before.

What it costs: up to a window (2 MiB) waits in memory for each channel that isn't read.
The test is `a_stalled_forward_does_not_freeze_the_connection` in `src/ssh_tests.rs`.
Remove the patch once a release grants window on consumption and never waits for a channel;
0.65.4 does not. When updating russh, apply the same changes to the new version.

Remove a patch (and its folder) once `gpui` stops depending on the crate or a fixed
release appears: `cargo report future-incompatibilities` after a clean build should then
stay empty.
