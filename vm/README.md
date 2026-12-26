# Gateway VM

Linux micro-VM that Cefiro Terminal boots with Virtualization.framework to connect
several customer VPNs at once without touching the Mac's network. Each gateway lives in
its own *network namespace* inside the VM; the only way out for the user's traffic
is its VPN tunnel (kill switch), and the Mac never sees VPN routes, DNS or
interfaces.

The application builds the `vmm` host library as a path dependency. This directory also
has its own Cargo workspace. Build the Linux `agent` and image separately on Linux.
Releases bundle the image and `gvproxy` inside the macOS app. For local development,
set `CEFIRO_TERMINAL_VM_IMAGE_DIR` to the folder containing `Image` and `rootfs.erofs`
and `CEFIRO_TERMINAL_GVPROXY` to the local executable.

The release workflow runs the packaged executable with `--check-bundled-vm` to
check that the kernel, root filesystem and executable `gvproxy` are readable
from the bundle. This check ignores development overrides and exits before
loading user settings or starting the VM. The QEMU job boots the Linux image.

```
vm/
├── agent/   cefiro-terminal-vm-agent: PID 1 of the VM (Linux, static musl binary)
├── proto/   cefiro-terminal-vm-proto: what both sides share (protocol version, IPsec, OpenVPN rules, routing)
├── vmm/     cefiro-terminal-vmm: launches the VM on macOS and exposes the agent (vsock → Unix/SOCKS5)
└── image/   kernel, rootfs, QEMU and e2e test
```

## How it works

```
 Mac                                   VM (Linux arm64, ~1 s to boot)
 ───                                   ──────────────────────────────
 Cefiro Terminal ──SOCKS5──► cefiro-terminal-vmm ──vsock──► cefiro-terminal-vm-agent
                       │                  │  connect{gw, host, port}
                       │                  ▼
                       │               netns rgw0 ── wg0 ══ tunnel ══► customer A network
                       │               netns rgw1 ── tun0 ═ tunnel ══► customer B network
                       │                  │ (only the VPN's encrypted traffic gets out)
                       ▼                  ▼
                   gvproxy ◄── eth0 (NAT 198.18.0.0/15) ── virtio-net
                 (the user's regular sockets: the Mac does not change its routes)
```

- **Gateway `i`** = namespace `rgw<i>` joined to the VM by a veth pair
  (198.18.0.0 + 4i, /30). The VM does NAT towards `eth0`; gateways cannot see
  each other or the VM's services.
- **Kill switch**: the agent creates the user's connections inside the
  namespace with mark `0x1`; an nftables rule rejects any marked packet
  that tries to leave through `eth0`. If the tunnel drops, the connection fails instead of
  going out over the regular network.
- **DNS**: the agent resolves names with the VPN's servers
  (`DNS =` in WireGuard, `dhcp-option DNS` in OpenVPN, those the server provides
  in openconnect, openfortivpn and IPsec), through the tunnel. The VPN client itself finds its
  server with the DNS outside the tunnel, which each namespace reaches through `eth0` with a rule
  for what is sent without a mark: a client that keeps its routes while it reconnects (OpenVPN's
  `persist-tun`) would otherwise ask through the dead tunnel. The user's connections carry a mark
  and never use that rule.
- **Routing** (`routing` in `gw_up`): `routes` are the networks assigned to the tunnel. A
  connection to any other address is refused or, with `direct`, gets mark `0x2`, which a policy
  route sends out through `eth0` (inside another VPN, that is the outer tunnel). The kill switch
  keeps the marks apart: `0x1` never leaves through `eth0` and `0x2` never enters the tunnel, so
  what is assigned to a failed tunnel stays blocked. `dns` picks the servers by domain (the most specific rule), always through the tunnel;
  with `direct`, the other names go to the DNS outside it. All of it happens in the gateway's
  namespace, so two gateways can claim the same networks and names.
- **A VPN inside another** (`parent` in `gw_up`): the outer end of its veth is in the parent's
  namespace instead of the VM's. The parent forwards it only into its own tunnel, never to its
  `eth0`, and never lets it reach the parent itself; its client resolves the VPN server with the
  parent's DNS. When the parent goes down, `gw_list` shows the inner one as down too; `gw_down`
  on the parent removes what is inside it first. At most 4 deep, and only other gateways of the
  VM can be parents: a proxy or an SSH jump host runs on the Mac. A VPN never carries what goes
  to its own server's address, so an inner VPN whose server has the same one doesn't connect.
- **Latency**: every 10 s the agent sends a DNS query for the root through each tunnel to its first
  DNS server and keeps the round trip (`latency` in `gw_list`).
- **WireGuard** is configured by the agent itself (wg-quick-style config): `AllowedIPs` may have
  host bits, and with several peers the tunnel is up while one of them has a recent handshake. The
  other clients run with `cefiro-terminal-vm-agent nsrun`, in their own network,
  mount and PID namespaces, with private `/etc` and `/run`, four capabilities and a `/proc/sys`
  they can only write under `net` (the settings of their own network namespace):
  - **OpenVPN**, with the hooks `cefiro-terminal-vm-agent ovpn-up` (DNS), `ovpn-route-up` (the
    tunnel is up only with its routes in place) and `ovpn-down`.
  - **openconnect** (AnyConnect, GlobalProtect, Ivanti/Pulse, Fortinet, F5,
    Array), with `cefiro-terminal-vm-agent vpnc-script` in place of vpnc-scripts.
  - **openfortivpn** with pppd.
  - **strongSwan** (IKEv2): `cefiro-terminal-vm-agent ipsec-run` creates the XFRM interface
    `ipsec0`, starts its own charon and loads the `swanctl.conf`; its `ipsec-updown`
    hook routes the remote selectors through `ipsec0`.
- **Client prompts**: if a client leaves a partial line ending
  in `:` or `?` and waits (password, OTP code, «push»), `gw_list` shows it
  as `prompt` and `gw_input` sends it the answer.
- **HOTP tokens**: openconnect advances the counter with each code. `gw_list` gives it as
  `hotp_counter`, also after the client has exited, and the app keeps it in the Keychain after the
  seed (`seed,7`), because nothing in the VM lasts and a used code is never valid again.
- **Logs**: the clients' output is only in each gateway's log (`gw_log`, in memory). The VM's
  console goes to `console.log`, which the daemon cuts to its last 256 KiB when it passes 4 MiB.
- The root is a read-only EROFS image; nothing persists between boots.

## Who can talk to the daemon

`control.sock` is in a directory only its user can enter (0700). Besides that, the daemon checks
each connection before reading from it (`vmm/src/bridge.rs`, `vmm/src/identity.rs`):

- the peer has the same user id, from the kernel;
- on macOS, its code signature: the audit token of the socket gives a running process, whose
  signature must be valid and meet the daemon's own designated requirement. For a release this is
  the Developer ID team and the bundle identifier, so an updated app keeps access to a daemon that
  is already running and a program signed by anyone else has none. An ad hoc build has no team and
  its requirement is its exact code hash;
- a development daemon is a re-signed copy of `cargo run`'s binary, with another hash, so it also
  accepts the executable whose SHA-256 it stamped when it was copied (never in a signed release).

A per-session token was considered and rejected: a process of the same user could read it wherever
the app keeps it, so it would add nothing to the signature.

The boundary is the user, not the signature. The signature check keeps other programs (a script,
`nc`) from using the socket by accident or without effort, but it is not a barrier against
malicious code already running as the same user: the audit token of a Unix socket
(`LOCAL_PEERTOKEN`) is that of the last process that used that end, not of the one that sent each
message. A program can connect, start the real app with the socket inherited and be taken for it.
Repeating the check around a random challenge does not fix it, since the program keeps its own copy
of the socket and can answer between the two. It would take a channel that names the sender of
every message (XPC). The app does not check the daemon either: the same program could put its own
`control.sock` in that directory.

## Control protocol

Line-delimited JSON on vsock port 1024 (TCP with QEMU). Each request gets
a response `{"ok":true,…}` or `{"ok":false,"error":"…"}`:

| Request | What it does |
|---|---|
| `{"op":"ping"}` | Agent `version`, `protocol` and `features` (see below) |
| `{"op":"set_time","unix_ms":…}` | Sets the VM's time (it has no clock of its own) |
| `{"op":"gw_up","id":"a","vpn":{"type":"wireguard","config":"…"}}` | Creates a gateway. Types: `wireguard`, `openvpn` (`config`, `files`), `openconnect` (`protocol`, `server`, `user`, `password`, `authgroup`, `usergroup`, `servercert`, `cookie`), `openfortivpn` (`server`, `user`, `password`, `trusted_cert`), `ipsec` (typed `spec`, or swanctl `config` and `files` in base64), `command` (`argv`, tests only), `none` (no VPN, tests only). Optional `parent` (the gateway it goes out through) and `routing` (`routes`, `direct`, `dns`, `search`) |
| `{"op":"gw_input","id":"a","text":"123456"}` | Answers the VPN client's pending prompt |
| `{"op":"gw_down","id":"a"}` | Removes it |
| `{"op":"gw_kick"}` | After the Mac sleeps or changes network: WireGuard changes its source port, openconnect and OpenVPN reconnect |
| `{"op":"gw_list"}` | Gateway state. Optional `rx_bytes` and `tx_bytes` count traffic at the gateway end of the veth pair, including encapsulation. WireGuard reports `handshake_age_secs` for the oldest peer once all peers have a handshake. `parent` names the gateway it goes out through. `latency` has the round trip: `target` (`dns 10.0.0.53`), `rtt_us` and `age_secs` of the last answer and `error` if the last attempt had none. `hotp_counter` is the next counter of openconnect's HOTP token, once it has used a code. |
| `{"op":"gw_log","id":"a"}` | Gateway log |
| `{"op":"stats"}` | VM load for the Settings charts: accumulated CPU time (`cpu_total`, `cpu_idle`, in *ticks*) and memory (`mem_total_kib`, `mem_available_kib`) |
| `{"op":"connect","gw":"a","host":"srv","port":22}` | Opens a TCP connection from the gateway; after the `ok` the connection becomes a byte pipe |
| `{"op":"exec","argv":[…]}` | Diagnostics, tests only (see below) |
| `{"op":"poweroff"}` | Shuts down the VM |

### Test-only commands and modes

Three parts of the protocol exist only for the QEMU tests and are refused
unless exec is enabled:

- `{"op":"exec","argv":[…]}` runs a command in the VM's root namespace and
  returns its output. Without exec it answers `exec is disabled`.
- `gw_up` with `"vpn":{"type":"none"}` creates a gateway with no tunnel and no
  kill switch: its traffic leaves through the VM's uplink.
- `gw_up` with `"vpn":{"type":"command","argv":[…]}` runs any program as the
  gateway's VPN client.

Without exec, `gw_up` answers `unsupported VPN mode` for `none` and `command`,
before creating anything.

Exec is enabled in two ways, both outside the Mac app:

- `cefiro-terminal.allow_exec=1` on the kernel command line, which
  `image/run-qemu.sh` passes together with
  `cefiro-terminal.listen=tcp:0.0.0.0:1024`. QEMU forwards that port to
  `127.0.0.1:$PORT` on the test machine.
- `cefiro-terminal-vm-agent serve --listen tcp:ADDR|vsock:PORT --allow-exec`,
  the control server on its own without the PID 1 duties.

The app's VM (`vm/vmm/src/vm.rs`) boots with a fixed command line,
`console=hvc0 root=/dev/vda rootfstype=erofs ro init=/sbin/cefiro-terminal-vm-agent panic=-1 quiet`,
so exec stays off and the agent listens only on vsock port 1024. The guest
cannot change that command line. The app never sends `exec`, `none` or
`command`, since `vm/vmm/src/vpn.rs` only builds `wireguard`, `openvpn`,
`openconnect`, `openfortivpn` and `ipsec` gateways. The daemon forwards other
requests unchanged, so the agent enforces the refusal.

The test image `rootfs-test.erofs` (`EXTRA_PACKAGES="ocserv dnsmasq-base"`) adds the
`ocserv` VPN server and a DNS server for the end-to-end test. Releases bundle only
`rootfs.erofs`, without them.

### Versions

`ping` reports the protocol version and its features. An agent without `protocol` is version 1.
The app asks before it brings a gateway up and adapts to the VM that is running, since one started
by an earlier version can still be there:

| Feature | In `gw_up` / `gw_list` | With an older VM |
|---|---|---|
| `nested` | `parent` | Refused, asking to restart the VM: the agent would ignore the field and connect the inner VPN directly |
| `routing` | `routing` | Refused, for the same reason |
| `ipsec_spec` | `vpn.spec` | The app sends the `swanctl.conf` and files instead, made by the same code |
| `latency` | `latency` in `gw_list` | Shown as not measured |
| (none) | `hotp_counter` in `gw_list` | The counter is not kept: each connection starts from the one in the Keychain |

A newer VM still takes everything version 1 sends, and an earlier app ignores the new fields of
its answers. Unknown fields are ignored on both sides, so a new field that changes where traffic
goes always needs its own feature.

The IPsec `spec` (`proto/src/ipsec.rs`) has the server, identities, one of five authentication
methods, proposals, DPD, MOBIKE, networks and CA certificates. The agent writes the
`swanctl.conf` from it and then runs the same check it applies to one received as text. The rules
for `.ovpn` profiles (`proto/src/ovpn.rs`) are also one list for both sides: the import on the Mac
removes or refuses what the agent refuses, and both run the same table of cases in their tests.

## Building the image (Linux)

The `.github/workflows/vm-image.yml` workflow does it on every change to `vm/`
(artifact `cefiro-terminal-vm-image`). By hand, on Ubuntu 24.04:

```bash
sudo apt-get install gcc-aarch64-linux-gnu make flex bison bc libssl-dev \
    erofs-utils busybox-static qemu-system-arm linux-source-6.8.0
rustup target add aarch64-unknown-linux-musl
vm/image/build-all.sh          # → vm/out/Image, vm/out/rootfs.erofs
AGENT=vm/target/aarch64-unknown-linux-musl/release/cefiro-terminal-vm-agent NAME=rootfs-test.erofs \
    EXTRA_PACKAGES="ocserv dnsmasq-base" vm/image/build-rootfs.sh   # variant with the test's VPN and DNS servers
vm/image/test-e2e.py           # boots the VM in QEMU and tests the tunnels, the kill switch and the isolation
vm/image/run-qemu.sh           # VM console; the agent stays on 127.0.0.1:10240
```

The kernel is Ubuntu's 6.8 (`linux-source`) with a minimal configuration
(`image/kernel.config`, everything built in, no modules or initramfs). The rootfs
packages are downloaded from `ports.ubuntu.com` (arm64) and only unpacked.

## Licenses

The kernel and the rootfs carry GPL/LGPL software, so each release must ship with its
source code. `build-kernel.sh` leaves the kernel license (`licenses/linux/`) and
its version (`kernel-source.txt`) in `out/`; `build-rootfs.sh`, the `copyright` of each package
(`licenses/rootfs/`, also inside the image) and their source packages
(`rootfs-sources.txt`). With `SOURCES_DIR` set, both also download that source code
(kernel tarball and Ubuntu source packages); the release workflow publishes it as
`Cefiro-Terminal-<version>-vm-sources.tar` and `scripts/bundle.sh` copies the notices to
`Cefiro Terminal.app/Contents/Resources/licenses/vm/`.

The agent is ours, but what is linked into it is not: `build-rootfs.sh` also writes
`licenses/rootfs/cefiro-terminal-vm-agent`, with the notices of its crates
(`scripts/third-party-licenses.py` over `vm/Cargo.lock`) and of musl, the C library its Rust
target links statically (`image/musl-COPYRIGHT`: replace it when the toolchain changes its musl).
A new crate in the agent needs nothing else; one under a license other than MIT or Apache-2.0
that ships no license file does.

## Testing on the Mac (Apple silicon)

```bash
cd vm
# copy Image and rootfs.erofs (CI artifact) into out/
image/fetch-gvproxy.sh         # or use podman's gvproxy
cargo run --release -p cefiro-terminal-vmm -- run --up casa=wireguard:/ruta/wg0.conf --socks casa=127.0.0.1:1080
```

The first time, `cefiro-terminal-vmm` copies itself to `~/Library/Application Support/Cefiro Terminal/bin`
and signs itself with the `com.apple.security.virtualization` entitlement. With the VM
running, a SOCKS5 gateway at `127.0.0.1:1080` in Cefiro Terminal is enough for a profile
to go out through that VPN. Another terminal can talk to the agent:

```bash
cargo run -p cefiro-terminal-vmm -- ctl '{"op":"gw_list"}'
```

Sockets and logs end up in `/tmp/cefiro-terminal-vm-<uid>/` (`control.sock`,
`gvproxy.log`).
