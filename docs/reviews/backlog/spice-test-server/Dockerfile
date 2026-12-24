# The guest: Alpine with the QXL driver, X and the SPICE agent, run from memory.
FROM --platform=linux/amd64 alpine:3.22 AS guest
RUN apk add --no-cache linux-firmware-none linux-lts eudev kmod util-linux-misc \
      xorg-server xf86-input-libinput xkeyboard-config setxkbmap xsetroot xrandr xterm xclip xdotool \
      font-dejavu font-misc-misc spice-vdagent cpio
COPY guest-init /init
# Only the modules it uses, and no 3D: what it carries is read under emulation.
RUN set -e; chmod +x /init; k="$(ls /lib/modules)"; mkdir -p /keep /out; cp /boot/vmlinuz-lts /out/; \
    for m in qxl virtio_pci virtio_console usbhid hid_generic xhci_pci evdev uinput psmouse; do \
      modprobe -S "$k" --show-depends "$m"; done | sed -n 's/^insmod \(.*ko[.a-z]*\).*/\1/p' > /modules; \
    ls /lib/modules/"$k"/modules.builtin* /lib/modules/"$k"/modules.order >> /modules; \
    sort -u /modules | cpio -pdm /keep; \
    rm -rf /lib/modules /boot /usr/lib/libLLVM* /usr/lib/libgallium* /usr/lib/llvm* /usr/share/icons /usr/share/locale; \
    cp -r /keep/lib/modules /lib/ || cp -r /keep/usr/lib/modules /lib/; depmod -a "$k"; rm -rf /keep; cd /; \
    find . -xdev \( -path ./proc -o -path ./sys -o -path ./dev -o -path ./out \) -prune -o -print \
      | cpio -o -H newc > /out/guest.cpio; ls -la /out; find /lib/modules -name '*.ko*' | wc -l

# The host: the QEMU and spice-server of Debian 12, those of TrueNAS 24.10.
FROM debian:12
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends qemu-system-x86 websockify spice-html5 \
 && rm -rf /var/lib/apt/lists/*
COPY --from=guest /out /guest
COPY start.sh /start.sh
RUN chmod +x /start.sh
EXPOSE 5900 5901 5910
CMD ["/start.sh"]
