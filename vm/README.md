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
  in openconnect, openfortivpn and IPsec), through the tunnel.
- **WireGuard** is configured by the agent itself (wg-quick-style config). The
  other clients run with `cefiro-terminal-vm-agent nsrun`, in their own network,
  mount and PID namespaces, with private `/etc` and `/run`:
  - **OpenVPN**, with the `cefiro-terminal-vm-agent ovpn-up` hook.
  - **openconnect** (AnyConnect, GlobalProtect, Ivanti/Pulse, Fortinet, F5,
    Array), with `cefiro-terminal-vm-agent vpnc-script` in place of vpnc-scripts.
  - **openfortivpn** with pppd.
  - **strongSwan** (IKEv2): `cefiro-terminal-vm-agent ipsec-run` creates the XFRM interface
    `ipsec0`, starts its own charon and loads the `swanctl.conf`; its `ipsec-updown`
    hook routes the remote selectors through `ipsec0`.
- **Client prompts**: if a client leaves a partial line ending
  in `:` or `?` and waits (password, OTP code, «push»), `gw_list` shows it
  as `prompt` and `gw_input` sends it the answer.
- The root is a read-only EROFS image; nothing persists between boots.

## Control protocol

Line-delimited JSON on vsock port 1024 (TCP with QEMU). Each request gets
a response `{"ok":true,…}` or `{"ok":false,"error":"…"}`:

| Request | What it does |
|---|---|
| `{"op":"ping"}` | Agent version |
| `{"op":"set_time","unix_ms":…}` | Sets the VM's time (it has no clock of its own) |
| `{"op":"gw_up","id":"a","vpn":{"type":"wireguard","config":"…"}}` | Creates a gateway. Types: `wireguard`, `openvpn` (`config`, `files`), `openconnect` (`protocol`, `server`, `user`, `password`, `authgroup`, `usergroup`, `servercert`, `cookie`), `openfortivpn` (`server`, `user`, `password`, `trusted_cert`), `ipsec` (swanctl `config`, `files` in base64), `command` (`argv`), `none` (no VPN, tests only) |
| `{"op":"gw_input","id":"a","text":"123456"}` | Answers the VPN client's pending prompt |
| `{"op":"gw_down","id":"a"}` | Removes it |
| `{"op":"gw_kick"}` | After the Mac sleeps or changes network: WireGuard changes its source port, openconnect and OpenVPN reconnect |
| `{"op":"gw_list"}` | Gateway state. Optional `rx_bytes` and `tx_bytes` count traffic at the gateway end of the veth pair, including encapsulation. WireGuard reports `handshake_age_secs` for the oldest peer once all peers have a handshake. |
| `{"op":"gw_log","id":"a"}` | Gateway log |
| `{"op":"stats"}` | VM load for the Settings charts: accumulated CPU time (`cpu_total`, `cpu_idle`, in *ticks*) and memory (`mem_total_kib`, `mem_available_kib`) |
| `{"op":"connect","gw":"a","host":"srv","port":22}` | Opens a TCP connection from the gateway; after the `ok` the connection becomes a byte pipe |
| `{"op":"exec","argv":[…]}` | Diagnostics |
| `{"op":"poweroff"}` | Shuts down the VM |

## Building the image (Linux)

The `.github/workflows/vm-image.yml` workflow does it on every change to `vm/`
(artifact `cefiro-terminal-vm-image`). By hand, on Ubuntu 24.04:

```bash
sudo apt-get install gcc-aarch64-linux-gnu make flex bison bc libssl-dev \
    erofs-utils busybox-static qemu-system-arm linux-source-6.8.0
rustup target add aarch64-unknown-linux-musl
vm/image/build-all.sh          # → vm/out/Image, vm/out/rootfs.erofs
AGENT=vm/target/aarch64-unknown-linux-musl/release/cefiro-terminal-vm-agent NAME=rootfs-test.erofs \
    EXTRA_PACKAGES=ocserv vm/image/build-rootfs.sh   # variant with ocserv for the test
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
