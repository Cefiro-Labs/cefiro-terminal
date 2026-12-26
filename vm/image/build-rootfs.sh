#!/usr/bin/env bash
# Builds the root filesystem of the gateway micro-VM: a read-only EROFS image
# with cefiro-terminal-vm-agent as /sbin/cefiro-terminal-vm-agent (the kernel runs it as init) and the
# arm64 tools it drives: iproute2, nftables, the VPN clients (wireguard-tools,
# openvpn, openconnect, openfortivpn, strongSwan) and a static busybox.
#
# Packages come from Ubuntu's arm64 archive (ports.ubuntu.com) and are only
# unpacked, never configured, so no arm64 code runs on the build host. Needs
# apt, dpkg-deb, the Ubuntu archive keyring and erofs-utils (mkfs.erofs), and
# python3 and cargo for the agent's license notices: any Ubuntu host with
# Rust or GitHub's ubuntu runners.
#
#   AGENT    cefiro-terminal-vm-agent built for aarch64-unknown-linux-musl (required)
#   OUT      output directory (default: vm/out)
#   SUITE    Ubuntu release (default: noble)
#   MIRROR   default http://ports.ubuntu.com/ubuntu-ports
#   EXTRA_PACKAGES  more packages (the e2e test adds its VPN servers)
#   NAME     output file name (default: rootfs.erofs)
#   SOURCES_DIR  if set, the Ubuntu source packages of everything in the image
#            are downloaded there (corresponding source for the GPL/LGPL parts,
#            published with each release)
#
# Next to the image it writes <name>-packages.txt (the .deb files unpacked),
# <name>-sources.txt (their source packages, `name=version`) and
# licenses/<name>/ (each package's copyright file, also kept in the image
# under /usr/share/doc/<package>/copyright; the agent counts as one more, with
# the notices of the crates and the C library linked into it).
set -euo pipefail

here=$(cd "$(dirname "$0")" && pwd)
out=${OUT:-$here/../out}
suite=${SUITE:-noble}
mirror=${MIRROR:-http://ports.ubuntu.com/ubuntu-ports}
keyring=/usr/share/keyrings/ubuntu-archive-keyring.gpg
packages=(iproute2 nftables wireguard-tools openvpn openconnect openfortivpn ppp
    strongswan-charon strongswan-swanctl libstrongswan-standard-plugins libcharon-extra-plugins libcharon-extauth-plugins ca-certificates busybox-static)
read -r -a extra_packages <<< "${EXTRA_PACKAGES:-}"
packages+=("${extra_packages[@]}")
name=${NAME:-rootfs.erofs}

[ -n "${AGENT:-}" ] && [ -f "$AGENT" ] || { echo "Define AGENT con la ruta de cefiro-terminal-vm-agent (aarch64 musl)" >&2; exit 1; }
[ -f "$keyring" ] || { echo "Falta $keyring (paquete ubuntu-keyring)" >&2; exit 1; }
command -v mkfs.erofs >/dev/null || { echo "Falta mkfs.erofs (paquete erofs-utils)" >&2; exit 1; }
command -v python3 >/dev/null && command -v cargo >/dev/null || { echo "python3 and cargo are needed (the agent's license notices)" >&2; exit 1; }
agent=$(realpath "$AGENT")
mkdir -p "$out"
out=$(cd "$out" && pwd)

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
apt_root=$work/apt
rootfs=$work/rootfs
mkdir -p "$apt_root"/etc/apt/{apt.conf.d,preferences.d,sources.list.d} "$apt_root"/var/lib/apt/lists/partial \
    "$apt_root"/var/cache/apt/archives/partial "$apt_root"/var/lib/dpkg "$rootfs"
touch "$apt_root"/var/lib/dpkg/status
for pocket in "$suite" "$suite-updates" "$suite-security"; do
    echo "deb [arch=arm64 signed-by=$keyring] $mirror $pocket main universe"
    [ -z "${SOURCES_DIR:-}" ] || echo "deb-src [signed-by=$keyring] $mirror $pocket main universe"
done > "$apt_root/etc/apt/sources.list"

apt_opts=(-o "Dir=$apt_root" -o "Dir::State::status=$apt_root/var/lib/dpkg/status"
    -o APT::Architecture=arm64 -o APT::Architectures::=arm64 -o "Dir::Etc::trusted=/dev/null"
    -o "Dir::Cache=$apt_root/var/cache/apt" -o "Dir::Cache::archives=$apt_root/var/cache/apt/archives" -o Debug::NoLocking=1 -o APT::Install-Recommends=false -o APT::Sandbox::User=root)
apt-get "${apt_opts[@]}" update -qq
# With an empty dpkg status every dependency is downloaded too.
apt-get "${apt_opts[@]}" install -y -qq --download-only "${packages[@]}" >/dev/null
# Dependencies only needed by a full system (systemd, PAM, TPM, user
# management): never run in the VM, so they are not unpacked. The library
# check below fails the build if a client still needs one of them.
skip='^(systemd|systemd-dev|udev|tpm-udev|libsystemd-shared|adduser|passwd|libsemanage.*|libpam-modules|libpam-modules-bin|libpam-runtime|procps|libproc2-0|libcryptsetup12|libdevmapper.*|libfdisk1|libkmod2|libapparmor1|libargon2-1|debconf|init-system-helpers|mount)$'
: > "$out/${name%.erofs}-packages.txt"
sources=()
for deb in "$apt_root"/var/cache/apt/archives/*.deb; do
    pkg=$(dpkg-deb -f "$deb" Package)
    if [[ $pkg =~ $skip ]]; then continue; fi
    dpkg-deb -x "$deb" "$rootfs"
    basename "$deb" >> "$out/${name%.erofs}-packages.txt"
    # Source: is empty (same name and version), `name` or `name (version)`.
    src=$(dpkg-deb -f "$deb" Source)
    ver=$(dpkg-deb -f "$deb" Version)
    if [[ $src =~ ^([^ ]+)\ \((.+)\)$ ]]; then
        src=${BASH_REMATCH[1]} ver=${BASH_REMATCH[2]}
    fi
    sources+=("${src:-$pkg}=$ver")
done
printf '%s\n' "${sources[@]}" | sort -u > "$out/${name%.erofs}-sources.txt"
if [ -n "${SOURCES_DIR:-}" ]; then
    mkdir -p "$SOURCES_DIR"
    mapfile -t source_packages < "$out/${name%.erofs}-sources.txt"
    (cd "$SOURCES_DIR" && apt-get "${apt_opts[@]}" source --download-only -qq "${source_packages[@]}")
fi

cd "$rootfs"
# Ubuntu is usr-merged: /bin, /sbin and /lib are links into /usr.
for d in bin sbin lib; do
    mkdir -p "usr/$d"
    if [ -d "$d" ] && [ ! -L "$d" ]; then
        cp -a "$d/." "usr/$d/"
        rm -rf "$d"
    fi
    ln -sfn "usr/$d" "$d"
done
# Documentation goes, but each package's copyright file (its license) stays,
# in the image and next to it.
licenses=$out/licenses/${name%.erofs}
rm -rf "$licenses"
mkdir -p "$licenses"
for f in usr/share/doc/*/copyright; do
    [ -f "$f" ] && cp "$f" "$licenses/$(basename "$(dirname "$f")")"
done
# The agent is not a package. Its notices: the crates linked into it (from
# vm/Cargo.lock) and musl, which its Rust target links statically.
# musl-COPYRIGHT is the file of musl 1.2.5, the one in Rust 1.100 (`strings`
# on the toolchain's self-contained/libc.a says which version it has).
{
    python3 "$here/../../scripts/third-party-licenses.py" --manifest-path "$here/../Cargo.toml" \
        --package cefiro-terminal-vm-agent --target aarch64-unknown-linux-musl
    printf '%s\nmusl libc — MIT\nhttps://musl.libc.org\n\n' "$(printf '=%.0s' {1..80})"
    cat "$here/musl-COPYRIGHT"
} > "$licenses/cefiro-terminal-vm-agent"
rm -rf usr/share/{doc,man,info,locale,lintian,bug,bash-completion} etc/init.d etc/systemd usr/lib/systemd var
for f in "$licenses"/*; do
    install -D -m 0644 "$f" "usr/share/doc/$(basename "$f")/copyright"
done
# glibc's iconv modules (20 MB): UTF-8 and Latin-1 are built in, nothing here needs more
rm -rf usr/lib/*/gconv
# Deterministic set of busybox applets not provided by the unpacked packages
# (never depend on the build host's busybox binary).
busybox_applets=(
    sh ash cat cp mv rm mkdir rmdir ln ls chmod chown sleep echo printf grep
    sed awk head tail wc cut tr sort uniq seq basename dirname base64 ps kill
    ping httpd dnsd netstat start-stop-daemon true false test '[' env id uname
    touch mktemp date which xargs tee find timeout dd stat readlink realpath
    sync hostname
)
for applet in "${busybox_applets[@]}"; do
    [ -e "usr/bin/$applet" ] || [ -e "usr/sbin/$applet" ] || ln -s busybox "usr/bin/$applet"
done
[ -e usr/bin/sh ] || ln -s busybox usr/bin/sh

# Every library the VPN clients and tools link must be in the image.
missing=0
libdirs=(usr/lib/aarch64-linux-gnu usr/lib usr/lib/ipsec usr/lib/aarch64-linux-gnu/libproxy)
bins=()
tools=(ip nft wg openvpn openconnect openfortivpn pppd swanctl)
case " ${EXTRA_PACKAGES:-} " in
    *" ocserv "*) tools+=(ocserv) ;;
esac
for tool in "${tools[@]}"; do
    for d in usr/sbin usr/bin; do [ -e "$d/$tool" ] && bins+=("$d/$tool") && continue 2; done
    echo "Falta $tool en la imagen" >&2
    missing=1
done
# Follow DT_NEEDED from the tools through every library they load.
queue=("${bins[@]}" usr/lib/ipsec/charon usr/lib/ipsec/plugins/*.so)
declare -A seen
while [ ${#queue[@]} -gt 0 ]; do
    bin=${queue[0]}
    queue=("${queue[@]:1}")
    for lib in $(readelf -d "$bin" | sed -n 's/.*Shared library: \[\(.*\)\]/\1/p'); do
        [ -n "${seen[$lib]:-}" ] && continue
        seen[$lib]=1
        found=
        for d in "${libdirs[@]}"; do [ -e "$d/$lib" ] && found="$d/$lib" && break; done
        if [ -n "$found" ]; then
            queue+=("$found")
        else
            echo "$bin necesita $lib, que no está en la imagen" >&2
            missing=1
        fi
    done
done
[ "$missing" = 0 ] || exit 1

install -m 0755 "$agent" usr/sbin/cefiro-terminal-vm-agent
mkdir -p proc sys dev run tmp var mnt root etc/openvpn etc/ppp
cat > etc/ppp/ip-up <<'PPPUP'
#!/bin/sh
exec /usr/sbin/cefiro-terminal-vm-agent ppp-up
PPPUP
cat > etc/ppp/ip-down <<'PPPDOWN'
#!/bin/sh
exec /usr/sbin/cefiro-terminal-vm-agent ppp-down
PPPDOWN
chmod 0755 etc/ppp/ip-up etc/ppp/ip-down
cat > etc/passwd <<'PASSWD'
root:x:0:0:root:/root:/bin/sh
nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin
PASSWD
cat > etc/group <<'GROUP'
root:x:0:
nogroup:x:65534:
GROUP
printf 'hosts: files dns\n' > etc/nsswitch.conf
printf '127.0.0.1 localhost cefiro-terminal-gw\n' > etc/hosts
: > etc/resolv.conf
echo "cefiro-terminal-gw $(date -u +%Y-%m-%d)" > etc/cefiro-terminal-release
# ca-certificates builds its bundle in postinst, which never runs here.
mkdir -p etc/ssl/certs usr/lib/ssl
cat usr/share/ca-certificates/mozilla/*.crt > etc/ssl/certs/ca-certificates.crt
ln -sfn /etc/ssl/certs/ca-certificates.crt usr/lib/ssl/cert.pem
[ -e usr/lib/ssl/certs ] || ln -sfn /etc/ssl/certs usr/lib/ssl/certs

cd "$out"
rm -f "$name"
# LZMA in 64 KiB clusters: half the size of LZ4 (ICU's data alone is 30 MB)
mkfs.erofs -zlzma -C65536 --all-root -T0 "$name" "$rootfs" >/dev/null
echo "Rootfs: $out/$name ($(du -h "$name" | cut -f1)), $(wc -l < "${name%.erofs}-packages.txt") paquetes"
