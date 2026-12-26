#!/bin/sh
# Build dist/Cefiro Terminal.app (release).
# Usage: scripts/bundle.sh
# Optional env vars:
#   SIGN_IDENTITY     codesign identity (default: "-" for ad-hoc)
#   APP_VERSION       override version written to Info.plist (default: Cargo.toml)
#   SKIP_BUILD=1      reuse existing target/release/cefiro-terminal
#   VM_IMAGE_DIR      directory containing Image, rootfs.erofs (and optionally gvproxy)
#                     defaults to vm/out if present
#   GVPROXY_BIN       gvproxy to bundle (default: $VM_IMAGE_DIR/gvproxy); its license
#                     notices are generated from it (scripts/go-licenses.py)
#   REQUIRE_VM_IMAGE=1 fail if Image or rootfs.erofs are not found in VM_IMAGE_DIR
set -eu
cd "$(dirname "$0")/.."

if [ "${SKIP_BUILD:-0}" != "1" ]; then
  cargo build --release --locked
fi

VERSION="${APP_VERSION:-$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)}"
SIGN_IDENTITY="${SIGN_IDENTITY:--}"
APP="dist/Cefiro Terminal.app"

rm -rf "$APP"
mkdir -p "$APP/Contents/MacOS" "$APP/Contents/Resources"
cp target/release/cefiro-terminal "$APP/Contents/MacOS/cefiro-terminal"
cp assets/CefiroTerminal.icns "$APP/Contents/Resources/CefiroTerminal.icns"

# Licenses: Cefiro Terminal's own and the notices of the crates linked into the binary.
LICENSES="$APP/Contents/Resources/licenses"
mkdir -p "$LICENSES"
cp LICENSE "$LICENSES/LICENSE"
python3 scripts/third-party-licenses.py > "$LICENSES/THIRD_PARTY_LICENSES.txt"

VM_DIR="${VM_IMAGE_DIR:-vm/out}"
BUNDLED_VM=0
BUNDLED_GVPROXY=0
if [ -f "$VM_DIR/Image" ] && [ -f "$VM_DIR/rootfs.erofs" ]; then
  mkdir -p "$APP/Contents/Resources/vm"
  cp "$VM_DIR/Image" "$APP/Contents/Resources/vm/Image"
  cp "$VM_DIR/rootfs.erofs" "$APP/Contents/Resources/vm/rootfs.erofs"
  BUNDLED_VM=1
  # The VM's license notices and the exact versions of its sources (written by
  # vm/image/build-kernel.sh and build-rootfs.sh).
  if [ -d "$VM_DIR/licenses/linux" ] && [ -d "$VM_DIR/licenses/rootfs" ]; then
    mkdir -p "$LICENSES/vm"
    cp -R "$VM_DIR/licenses/linux" "$VM_DIR/licenses/rootfs" "$LICENSES/vm/"
    for f in kernel-source.txt rootfs-sources.txt rootfs-packages.txt; do
      if [ -f "$VM_DIR/$f" ]; then cp "$VM_DIR/$f" "$LICENSES/vm/"; fi
    done
  elif [ "${REQUIRE_VM_IMAGE:-0}" = "1" ]; then
    echo "Error: the VM licenses are missing from $VM_DIR/licenses (REQUIRE_VM_IMAGE=1)" >&2
    exit 1
  fi
  # The agent in the rootfs is ours, but the crates and the C library linked
  # into it are not: build-rootfs.sh writes their notices with the packages'.
  if [ ! -f "$LICENSES/vm/rootfs/cefiro-terminal-vm-agent" ] && [ "${REQUIRE_VM_IMAGE:-0}" = "1" ]; then
    echo "Error: the notices of the VM agent are missing from $VM_DIR/licenses/rootfs (REQUIRE_VM_IMAGE=1)" >&2
    exit 1
  fi
elif [ "${REQUIRE_VM_IMAGE:-0}" = "1" ]; then
  echo "Error: falta Image o rootfs.erofs en $VM_DIR (REQUIRE_VM_IMAGE=1)" >&2
  exit 1
fi

GVPROXY_SRC="${GVPROXY_BIN:-$VM_DIR/gvproxy}"
if [ -f "$GVPROXY_SRC" ]; then
  cp "$GVPROXY_SRC" "$APP/Contents/MacOS/gvproxy"
  chmod +x "$APP/Contents/MacOS/gvproxy"
  BUNDLED_GVPROXY=1
  # gvproxy is a Go program: the notices of the Go modules and the Go runtime it
  # links, read from the binary itself (fails if one has no license file).
  # A release must cover all of it; a local build may use a gvproxy without a
  # released version (Homebrew's podman), whose own module is then left out.
  GO_LICENSES_FLAGS=--allow-unversioned-main
  if [ "${REQUIRE_VM_IMAGE:-0}" = "1" ]; then GO_LICENSES_FLAGS=; fi
  mkdir -p "$LICENSES/gvproxy"
  # shellcheck disable=SC2086
  python3 scripts/go-licenses.py $GO_LICENSES_FLAGS "$APP/Contents/MacOS/gvproxy" > "$LICENSES/gvproxy/notices.part"
  mv "$LICENSES/gvproxy/notices.part" "$LICENSES/gvproxy/THIRD_PARTY_LICENSES.txt"
fi

cat > "$LICENSES/README.txt" <<README
Cefiro Terminal $VERSION is licensed under the Apache License 2.0 (LICENSE).

THIRD_PARTY_LICENSES.txt lists the open source crates linked into the cefiro-terminal
binary, with their licenses.
README
if [ "$BUNDLED_GVPROXY" = "1" ]; then
  cat >> "$LICENSES/README.txt" <<README

Contents/MacOS/gvproxy is gvproxy from gvisor-tap-vsock
(https://github.com/containers/gvisor-tap-vsock), Apache License 2.0.
gvproxy/THIRD_PARTY_LICENSES.txt lists the Go modules and the Go standard
library it links, with their licenses and where to get their source.
README
fi
if [ "$BUNDLED_VM" = "1" ]; then
  cat >> "$LICENSES/README.txt" <<README

Resources/vm holds the gateway micro-VM: a Linux kernel (GPL-2.0, see
vm/linux and vm/kernel-source.txt) and a root filesystem made of Ubuntu
packages (see vm/rootfs-packages.txt), each under its own license
(vm/rootfs/<package>), among them GPL and LGPL software such as OpenVPN,
strongSwan, iproute2, nftables, wireguard-tools, BusyBox and glibc.

Their complete corresponding source code (the kernel tarball and configuration
and the Ubuntu source packages listed in vm/rootfs-sources.txt) is published
next to this release as Cefiro-Terminal-$VERSION-vm-sources.tar at
https://github.com/Cefiro-Labs/cefiro-terminal/releases/tag/v$VERSION
and the scripts that build the image are in vm/image of the same repository.
README
fi
if [ -f "$LICENSES/vm/rootfs/cefiro-terminal-vm-agent" ]; then
  cat >> "$LICENSES/README.txt" <<README

The init of that filesystem is Cefiro Terminal's own agent, under the same
Apache License 2.0. vm/rootfs/cefiro-terminal-vm-agent lists the crates and
the C library (musl) linked into it, with their licenses.
README
fi
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleName</key><string>Cefiro Terminal</string>
  <key>CFBundleDisplayName</key><string>Cefiro Terminal</string>
  <key>CFBundleIdentifier</key><string>io.cefiro.terminal</string>
  <key>CFBundleExecutable</key><string>cefiro-terminal</string>
  <key>CFBundleIconFile</key><string>CefiroTerminal</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>CFBundleVersion</key><string>$VERSION</string>
  <key>LSMinimumSystemVersion</key><string>13.0</string>
  <key>LSApplicationCategoryType</key><string>public.app-category.developer-tools</string>
  <key>NSHighResolutionCapable</key><true/>
  <key>NSSupportsAutomaticGraphicsSwitching</key><true/>
  <key>NSMicrophoneUsageDescription</key><string>Cefiro Terminal uses the microphone only when you enable microphone redirection in an RDP connection.</string>
  <!-- ssh://, vnc:// and rdp:// links: Cefiro Terminal asks before connecting (src/cli.rs). -->
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key><string>io.cefiro.terminal.remote</string>
      <key>CFBundleTypeRole</key><string>Viewer</string>
      <key>CFBundleURLSchemes</key>
      <array>
        <string>ssh</string>
        <string>vnc</string>
        <string>rdp</string>
      </array>
    </dict>
  </array>
</dict>
</plist>
PLIST

# The gateway micro-VM (cefiro-terminal --vmd) needs the virtualization entitlement.
ENT=$(mktemp)
trap 'rm -f "$ENT"' EXIT
cat > "$ENT" <<ENTITLEMENTS
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>com.apple.security.virtualization</key><true/>
  <key>com.apple.security.device.audio-input</key><true/>
</dict>
</plist>
ENTITLEMENTS

xattr -cr "$APP" 2>/dev/null || true

if [ "$SIGN_IDENTITY" = "-" ]; then
  if [ "$BUNDLED_GVPROXY" = "1" ]; then
    codesign --force --sign - "$APP/Contents/MacOS/gvproxy"
  fi
  codesign --force --sign - --entitlements "$ENT" "$APP/Contents/MacOS/cefiro-terminal"
  codesign --force --sign - --entitlements "$ENT" "$APP"
else
  if [ "$BUNDLED_GVPROXY" = "1" ]; then
    codesign --force --sign "$SIGN_IDENTITY" --options runtime --timestamp "$APP/Contents/MacOS/gvproxy"
  fi
  codesign --force --sign "$SIGN_IDENTITY" --options runtime --timestamp --entitlements "$ENT" "$APP/Contents/MacOS/cefiro-terminal"
  codesign --force --sign "$SIGN_IDENTITY" --options runtime --timestamp --entitlements "$ENT" "$APP"
fi

codesign --verify --deep --strict "$APP"
codesign -d --entitlements - --xml "$APP" 2>/dev/null | grep -q com.apple.security.virtualization || {
  echo "Error: $APP was not signed with com.apple.security.virtualization" >&2
  exit 1
}
codesign -d --entitlements - --xml "$APP" 2>/dev/null | grep -q com.apple.security.device.audio-input || {
  echo "Error: $APP was not signed with com.apple.security.device.audio-input" >&2
  exit 1
}
echo "Listo: $APP (v$VERSION, firma: $SIGN_IDENTITY, vm incluida: $BUNDLED_VM, gvproxy: $BUNDLED_GVPROXY)"
