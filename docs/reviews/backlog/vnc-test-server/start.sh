#!/bin/sh
# Disposable TigerVNC for Cefiro Terminal's opt-in tests. SECURITY picks the
# security types (default: X509Vnc only).
set -e
mkdir -p /c
cd /c
if [ ! -f cert.pem ]; then
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
    -keyout key.pem -out cert.pem -days 2 -subj "/CN=tigervnc-test" 2>/dev/null
fi
echo "${VNCPASS:-clave1}" | vncpasswd -f > passwd
chmod 600 passwd
exec Xtigervnc :1 -rfbport 5901 -localhost=0 -geometry 800x600 -depth 24 \
  -SecurityTypes "${SECURITY:-X509Vnc}" -X509Cert /c/cert.pem -X509Key /c/key.pem \
  -PasswordFile /c/passwd -AcceptSetDesktopSize=1 -SendCutText=1 -AcceptCutText=1 -AlwaysShared ${EXTRA}
