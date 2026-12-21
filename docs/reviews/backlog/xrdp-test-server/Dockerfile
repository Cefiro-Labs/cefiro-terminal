# xrdp 0.10 with its graphics channel (MS-RDPEGFX), and a desktop that keeps moving.
FROM debian:trixie-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      xrdp xorgxrdp xterm x11-apps openssl dbus-x11 procps \
 && rm -rf /var/lib/apt/lists/*
# A throwaway key and user, for localhost only.
RUN openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=test \
      -keyout /etc/xrdp/key.pem -out /etc/xrdp/cert.pem \
 && chown xrdp /etc/xrdp/key.pem /etc/xrdp/cert.pem \
 && useradd -m -s /bin/bash ana && echo 'ana:s3cr3t' | chpasswd
COPY --chown=ana --chmod=755 xsession /home/ana/.xsession
EXPOSE 3389
CMD ["sh", "-c", "mkdir -p /run/xrdp/sockdir; xrdp-sesman; exec xrdp --nodaemon"]
