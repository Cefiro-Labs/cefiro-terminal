#!/bin/sh
# Disposable SPICE server for Cefiro Terminal's opt-in tests: a VM as TrueNAS
# sets it up (QXL, USB tablet, agent channel) and its web display. KBD is the
# guest's keyboard layout; SPICE adds options to QEMU's -spice.
websockify --web /usr/share/spice-html5 --wrap-mode=ignore 0.0.0.0:5901 127.0.0.1:5900 >/dev/null 2>&1 &
exec qemu-system-x86_64 -machine q35 -m 1024 -nodefaults -display none \
  -object "secret,id=pw,data=${SPICE_PASS:-clave1}" \
  -spice "port=5900,addr=0.0.0.0,password-secret=pw${SPICE:+,$SPICE}" \
  -device qxl-vga,ram_size=134217728,vram_size=67108864,vgamem_mb=64 \
  -device nec-usb-xhci -device usb-tablet \
  -device virtio-serial-pci -chardev spicevmc,id=agent,name=vdagent \
  -device virtserialport,chardev=agent,name=com.redhat.spice.0 \
  -serial tcp:0.0.0.0:5910,server,nowait \
  -kernel /guest/vmlinuz-lts -initrd /guest/guest.cpio \
  -append "console=tty0 quiet kbd=${KBD:-es}"
