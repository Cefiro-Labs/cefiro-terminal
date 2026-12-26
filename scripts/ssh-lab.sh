#!/bin/bash
# Disposable OpenSSH lab for the optional tests: a target server and a jump
# host in containers, with throwaway keys and an adjustable delay.
#
#   scripts/ssh-lab.sh up <dir>       build, start and write <dir>/env
#   scripts/ssh-lab.sh delay <ms>     add <ms> of round-trip time to the target
#   scripts/ssh-lab.sh down <dir>     remove the containers, network, image and <dir>
#
# Then: set -a; . <dir>/env; set +a; cargo test real_openssh -- --ignored
# Nothing outside <dir> is read or written: no ~/.ssh, agent or Keychain.
set -euo pipefail
NET=cefiro-ssh-lab TARGET=cefiro-ssh-lab-target BASTION=cefiro-ssh-lab-bastion IMAGE=cefiro-ssh-lab:test

case "${1:-}" in
up)
  LAB=$(mkdir -p "$2" && cd "$2" && pwd -P)
  mkdir -p "$LAB/tmp" "$LAB/build"
  key() { ssh-keygen -q -t ed25519 -N "" -C "$1" -f "$LAB/$1"; }
  for k in user decoy cert user_ca host_ca target_host bastion_host; do [ -f "$LAB/$k" ] || key "$k"; done
  # The host certificate covers how the tests reach the target.
  ssh-keygen -q -s "$LAB/host_ca" -I target -h -n "127.0.0.1,$TARGET" "$LAB/target_host.pub"
  cp "$LAB"/{target_host,target_host-cert.pub,bastion_host,user.pub,user_ca.pub} "$LAB/build/"
  cat > "$LAB/build/sshd_config" <<CONF
Port 22
Port 2200
HostKey /etc/ssh/host_key
TrustedUserCAKeys /etc/ssh/user_ca.pub
PasswordAuthentication no
AllowAgentForwarding yes
AllowTcpForwarding yes
GatewayPorts no
AcceptEnv LANG LC_*
MaxSessions 50
Subsystem sftp /usr/lib/openssh/sftp-server
# One wrong key and it hangs up: shows which keys are offered.
Match LocalPort 2200
  MaxAuthTries 1
CONF
  cat > "$LAB/build/Dockerfile" <<'DOCKER'
FROM ubuntu:24.04
RUN apt-get update -q && DEBIAN_FRONTEND=noninteractive apt-get install -qy --no-install-recommends \
  openssh-server openssh-client iproute2 lrzsz procps && rm -rf /var/lib/apt/lists/* && rm /etc/ssh/ssh_host_*
ARG USER UID
RUN useradd -m -u $UID -s /bin/bash $USER && usermod -p '*' $USER \
 && mkdir -p /run/sshd /home/$USER/.ssh && chmod 700 /home/$USER/.ssh
COPY sshd_config user_ca.pub /etc/ssh/
COPY target_host bastion_host target_host-cert.pub /etc/ssh/
COPY user.pub /home/$USER/.ssh/authorized_keys
RUN chown -R $USER /home/$USER && chmod 600 /home/$USER/.ssh/authorized_keys /etc/ssh/*_host
DOCKER
  docker build -q --build-arg USER="$USER" --build-arg UID="$(id -u)" -t "$IMAGE" "$LAB/build" >/dev/null
  docker network inspect "$NET" >/dev/null 2>&1 || docker network create "$NET" >/dev/null
  # <dir>/tmp has the same path inside, as some tests compare both ends.
  docker run -d --name "$TARGET" --hostname target --network "$NET" --cap-add NET_ADMIN \
    -p 127.0.0.1::22 -p 127.0.0.1::2200 -v "$LAB/tmp:$LAB/tmp" "$IMAGE" sh -c \
    'cp /etc/ssh/target_host /etc/ssh/host_key; echo "HostCertificate /etc/ssh/target_host-cert.pub" | cat - /etc/ssh/sshd_config > /tmp/c; cp /etc/ssh/target_host-cert.pub /etc/ssh/host_key-cert.pub; exec /usr/sbin/sshd -D -e -f /tmp/c' >/dev/null
  docker run -d --name "$BASTION" --hostname bastion --network "$NET" -p 127.0.0.1::22 "$IMAGE" sh -c \
    'cp /etc/ssh/bastion_host /etc/ssh/host_key; exec /usr/sbin/sshd -D -e' >/dev/null
  port() { docker port "$1" "$2" | head -1 | sed 's/.*://'; }
  # A path as one word for the shell that reads the file: <dir> may have
  # spaces or other characters that mean something to it.
  quoted() {
    local quote="'" escaped="'\\''"
    printf "'%s'" "${1//$quote/$escaped}"
  }
  cat > "$LAB/env" <<ENV
CEFIRO_TERMINAL_SSHD_PORT=$(port "$TARGET" 22)
CEFIRO_TERMINAL_SSHD_STRICT_PORT=$(port "$TARGET" 2200)
CEFIRO_TERMINAL_SSHD_JUMP_PORT=$(port "$BASTION" 22)
CEFIRO_TERMINAL_SSHD_KEY=$(quoted "$LAB/user")
CEFIRO_TERMINAL_SSHD_CA=$(quoted "$LAB/host_ca.pub")
CEFIRO_TERMINAL_SSHD_LAB=$(quoted "$LAB")
TMPDIR=$(quoted "$LAB/tmp")
ENV
  cat "$LAB/env"
  ;;
delay)
  # On what the target sends, so it adds to the round trip once. The queue is
  # long enough not to drop packets by itself.
  docker exec "$TARGET" tc qdisc replace dev eth0 root netem delay "$2ms" limit 200000
  ;;
down)
  docker rm -f "$TARGET" "$BASTION" >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  docker image rm "$IMAGE" >/dev/null 2>&1 || true
  if [ -n "${2:-}" ] && [ -f "$2/env" ]; then rm -rf "$2"; fi
  ;;
*)
  sed -n '2,12p' "$0"
  exit 1
  ;;
esac
