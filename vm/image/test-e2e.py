#!/usr/bin/env python3
"""End-to-end test of the gateway VM under QEMU (Linux host, no Mac needed).

Boots vm/out/{Image,rootfs.erofs} with run-qemu.sh and drives cefiro-terminal-vm-agent over
its control protocol. Inside the VM it builds a fake "internet" namespace with
a WireGuard server and two web servers, then checks:

- a WireGuard gateway reaches the private web server through the tunnel and
  resolves names with the DNS server the VPN configuration gives;
- the kill switch: the gateway can never reach the internet directly, not
  even the VPN server's own address, and nothing leaks once the tunnel drops;
- several gateways at once, each isolated from the others;
- a `command` VPN runs in its own namespaces with a private resolv.conf;
- openconnect against ocserv (AnyConnect protocol) with password plus a TOTP
  code answered through the agent's prompt, and strongSwan (IKEv2, EAP and
  NAT traversal) against a second charon, both handing out the same subnet;
- after a (simulated) wake-up, gw_kick renews the tunnels and they work;
- the counter of openconnect's HOTP token, reported after each code it uses;
- full-tunnel OpenVPN with a server given by name and persist-tun: the name is
  resolved outside the tunnel at every reconnection, by the client only;
- openfortivpn starts and fails with a clear log against a server that is
  not a FortiGate;
- a VPN inside another: it comes up through it, a second one can go inside
  it, and with the outer tunnel down nothing of the inner one leaves another
  way, even when its server is reachable from the internet;
- split tunnelling and DNS rules in two tunnels that share the same subnet
  and DNS suffix, an IPv4 address written as IPv6 (`::ffff:…`) follows the
  same rules, and what is assigned to a failed tunnel stays blocked;
- a WireGuard gateway with two peers, one of them off, and `AllowedIPs`
  written with host bits;
- a VPN client can't write the kernel's settings of the VM from its sandbox;
- the round trip of a tunnel, up to date and with no DNS server to measure;
- IPsec from typed settings (protocol 2) as well as from a swanctl.conf.

The ocserv server is not part of the shipped image: the test boots a variant
built with EXTRA_PACKAGES=ocserv (ROOTFS, default $OUT/rootfs-test.erofs, or
the plain image, skipping the openconnect checks, when there is none).
Certificates come from the host's openssl.

Usage: OUT=/path/to/out ./test-e2e.py
"""

import base64
import hashlib
import hmac
import http.server
import json
import os
import re
import socket
import ssl
import struct
import tempfile
import subprocess
import sys
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = int(os.environ.get("PORT", "10240"))
OUT = os.environ.get("OUT", os.path.join(HERE, "..", "out"))
OTP_SECRET = bytes.fromhex("3132333435363738393031323334353637383930")


class Agent:
    def __init__(self):
        self.sock = socket.create_connection(("127.0.0.1", PORT), timeout=60)
        self.file = self.sock.makefile("rwb")

    def call(self, op, **args):
        self.file.write((json.dumps({"op": op, **args}) + "\n").encode())
        self.file.flush()
        line = self.file.readline()
        if not line:
            raise RuntimeError(f"{op}: connection closed")
        return json.loads(line)

    def ok(self, op, **args):
        r = self.call(op, **args)
        if not r.get("ok"):
            raise RuntimeError(f"{op} {args}: {r.get('error')}")
        return r

    def sh(self, script):
        # busybox sh runs its own applets first; `ip` must be iproute2's
        script = 'ip() { /usr/bin/ip "$@"; }\n' + script
        r = self.ok("exec", argv=["sh", "-c", script])
        if r["status"] != 0:
            raise RuntimeError(f"script failed ({r['status']}):\n{script}\n{r['stdout']}{r['stderr']}")
        return r["stdout"]


def hotp(secret, counter):
    mac = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    return "%06d" % ((struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1000000)


def totp(secret, t=None):
    return hotp(secret, int((time.time() if t is None else t) // 30))


def make_certs():
    """A test CA and a server certificate for vpn.test / 203.0.113.2."""
    d = tempfile.mkdtemp()

    def ossl(*args):
        subprocess.run(["openssl", *args], cwd=d, check=True, capture_output=True)

    ossl("req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem",
         "-days", "2", "-subj", "/CN=Cefiro Terminal test CA")
    ossl("req", "-newkey", "rsa:2048", "-nodes", "-keyout", "server.key", "-out", "server.csr",
         "-subj", "/CN=vpn.test")
    with open(os.path.join(d, "ext"), "w") as f:
        f.write("subjectAltName=DNS:vpn.test,IP:203.0.113.2\nextendedKeyUsage=serverAuth\n")
    ossl("x509", "-req", "-in", "server.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
         "-out", "server.pem", "-days", "2", "-extfile", "ext")
    der = subprocess.run(f"openssl x509 -in {d}/server.pem -pubkey -noout | openssl pkey -pubin -outform der",
                         shell=True, check=True, capture_output=True).stdout
    pin = "pin-sha256:" + base64.b64encode(hashlib.sha256(der).digest()).decode()
    files = {n: open(os.path.join(d, n)).read() for n in ("ca.pem", "server.pem", "server.key")}
    pw_hash = subprocess.run(["openssl", "passwd", "-6", "secreto"], check=True, capture_output=True,
                             text=True).stdout.strip()
    return files, pin, pw_hash


def put(agent, path, content):
    b64 = base64.b64encode(content.encode()).decode()
    agent.sh(f"mkdir -p $(dirname {path}); echo {b64} | base64 -d > {path}")


def wait_gateway(agent, gw, until, timeout=40):
    """Polls gw_list until `until(gateway)` holds; returns the gateway."""
    start = time.time()
    g = None
    while time.time() - start < timeout:
        g = {x["id"]: x for x in agent.ok("gw_list")["gateways"]}.get(gw)
        if g and until(g):
            return g
        time.sleep(0.5)
    return g


def gw_log(agent, gw):
    return "\n".join(agent.ok("gw_log", id=gw)["lines"][-15:])


OCSERV_CONF = """auth = "plain[passwd=/tmp/oc/passwd,otp=/tmp/oc/otp]"
tcp-port = 443
udp-port = 443
run-as-user = nobody
run-as-group = nogroup
socket-file = /tmp/oc/ocserv.sock
pid-file = /tmp/oc/ocserv.pid
server-cert = /tmp/oc/server.pem
server-key = /tmp/oc/server.key
isolate-workers = false
max-clients = 8
keepalive = 30
dpd = 60
try-mtu-discovery = false
device = vpns
ipv4-network = 10.77.0.0/24
dns = 10.66.0.1
route = default
cisco-client-compat = true
use-occtl = false
"""

SWAN_SERVER_CONF = """include /etc/strongswan.d/*.conf
charon {
  load = random nonce openssl aes sha1 sha2 hmac gmp pem pkcs1 pkcs8 x509 revocation constraints pubkey kernel-netlink socket-default vici updown attr eap-identity eap-mschapv2
  plugins {
    vici {
      socket = unix:///tmp/ss/charon.vici
    }
  }
  filelog {
    /tmp/ss/log {
      default = 1
    }
  }
}
"""

SWANCTL_SERVER = """connections {
  srv {
    local_addrs = 203.0.113.2
    pools = pool4
    send_certreq = no
    local {
      auth = pubkey
      certs = server.pem
      id = vpn.test
    }
    remote {
      auth = eap-mschapv2
      eap_id = %any
    }
    children {
      net {
        local_ts = 0.0.0.0/0
      }
    }
  }
}
pools {
  pool4 {
    # same /24 as ocserv's clients (both servers share the fake internet here)
    addrs = 10.77.0.200-10.77.0.220
    dns = 10.66.0.1
  }
}
secrets {
  eap-bob {
    id = bob
    secret = "clave-ipsec"
  }
}
"""

# What Cefiro Terminal generates for an IKEv2 + EAP gateway (ipsec_request in vm/vmm/src/vpn.rs).
SWANCTL_CLIENT = """connections {
  cefiro-terminal {
    version = 2
    remote_addrs = "203.0.113.2"
    vips = 0.0.0.0
    if_id_in = 82
    if_id_out = 82
    dpd_delay = 30s
    local {
      auth = eap
      eap_id = "bob"
    }
    remote {
      auth = pubkey
      id = "vpn.test"
    }
    children {
      cefiro-terminal {
        remote_ts = 0.0.0.0/0
        if_id_in = 82
        if_id_out = 82
        set_mark_out = 0/0x1
        updown = /usr/sbin/cefiro-terminal-vm-agent ipsec-updown
        start_action = start
        dpd_action = restart
      }
    }
  }
}
secrets {
  eap-cefiro-terminal {
    id = "bob"
    secret = "clave-ipsec"
  }
}
"""


def http_get(gw, host, port=80, path="/"):
    """GET through the agent's `connect`; returns (ok, body or error)."""
    a = Agent()
    r = a.call("connect", gw=gw, host=host, port=port)
    if not r.get("ok"):
        return False, r.get("error")
    a.file.write(f"GET {path} HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
    a.file.flush()
    data = a.file.read()
    return True, data.decode(errors="replace").split("\r\n\r\n", 1)[-1]


SETUP = r"""
set -e
cd /tmp
umask 077
wg genkey > s.key; wg pubkey < s.key > s.pub
wg genkey > c.key; wg pubkey < c.key > c.pub
# fake internet: namespace "inet" behind veth tnet0, 203.0.113.0/24
ip netns add inet
ip link add tnet0 type veth peer name eth0 netns inet
ip addr add 203.0.113.1/24 dev tnet0; ip link set tnet0 up
ip -n inet addr add 203.0.113.2/24 dev eth0
ip -n inet link set eth0 up; ip -n inet link set lo up
ip -n inet route add default via 203.0.113.1
# WireGuard server in "inet": 10.66.0.1, peer 10.66.0.2
ip -n inet link add wgs type wireguard
ip netns exec inet wg set wgs private-key s.key listen-port 51820 peer $(cat c.pub) allowed-ips 10.66.0.2/32
ip -n inet addr add 10.66.0.1/24 dev wgs; ip -n inet link set wgs up
# web servers: private (only via the tunnel) and public
mkdir -p www-priv www-pub
echo por-el-tunel > www-priv/index.html
echo internet-directo > www-pub/index.html
ip netns exec inet httpd -p 10.66.0.1:80 -h /tmp/www-priv
ip netns exec inet httpd -p 203.0.113.2:80 -h /tmp/www-pub
# let gateways reach the fake internet like they reach the uplink
nft insert rule ip cefiro_terminal forward iifname "rgw*" oifname tnet0 accept
nft add rule ip cefiro_terminal postrouting ip saddr 198.18.0.0/15 oifname tnet0 masquerade
cat s.pub; cat c.key
"""

# For `nested` and `split`: a second and a third WireGuard server in "inet",
# reachable from the internet at 203.0.113.2 and .3 (a VPN never carries what
# goes to its own server's address, so one inside it needs the other one), and a
# namespace "inet2" with a server that hands out the same private subnet as the
# first one. Prints their keys.
SETUP_MORE = r"""
set -e
cd /tmp
umask 077
ip -n inet addr add 203.0.113.3/24 dev eth0
for k in s2 c2 s3 c3 s4 c4; do wg genkey > $k.key; wg pubkey < $k.key > $k.pub; done
ip -n inet link add wgn type wireguard
ip netns exec inet wg set wgn private-key s2.key listen-port 51821 peer $(cat c2.pub) allowed-ips 10.88.0.2/32
ip -n inet addr add 10.88.0.1/24 dev wgn; ip -n inet link set wgn up
ip -n inet link add wgm type wireguard
ip netns exec inet wg set wgm private-key s3.key listen-port 51822 peer $(cat c3.pub) allowed-ips 10.99.0.2/32
ip -n inet addr add 10.99.0.1/24 dev wgm; ip -n inet link set wgm up
mkdir -p www-in www-in2 www-other
echo por-el-interior > www-in/index.html
echo por-el-tercero > www-in2/index.html
echo otra-red > www-other/index.html
ip netns exec inet httpd -p 10.88.0.1:80 -h /tmp/www-in
ip netns exec inet httpd -p 10.99.0.1:80 -h /tmp/www-in2
# another company: same 10.66.0.0/24 and web.corp, another network
ip netns add inet2
ip link add tnet1 type veth peer name eth0 netns inet2
ip addr add 203.0.114.1/24 dev tnet1; ip link set tnet1 up
ip -n inet2 addr add 203.0.114.2/24 dev eth0
ip -n inet2 link set eth0 up; ip -n inet2 link set lo up
ip -n inet2 route add default via 203.0.114.1
ip -n inet2 link add wgs type wireguard
ip netns exec inet2 wg set wgs private-key s4.key listen-port 51820 peer $(cat c4.pub) allowed-ips 10.66.0.2/32
ip -n inet2 addr add 10.66.0.1/24 dev wgs; ip -n inet2 link set wgs up
ip netns exec inet2 httpd -p 10.66.0.1:80 -h /tmp/www-other
nft insert rule ip cefiro_terminal forward iifname "rgw*" oifname tnet1 accept
nft add rule ip cefiro_terminal postrouting ip saddr 198.18.0.0/15 oifname tnet1 masquerade
# what must never leave a gateway outside its tunnel
nft add table ip leaks
nft add chain ip leaks forward '{ type filter hook forward priority -10; }'
nft add rule ip leaks forward ip daddr { 10.66.0.0/24, 10.88.0.0/24, 10.99.0.0/24 } counter comment private
nft add rule ip leaks forward udp dport { 51821, 51822 } counter comment inner
cat s2.pub c2.key s3.pub c3.key s4.pub c4.key
"""


def start_dns(agent, netns):
    """A DNS server at 10.66.0.1 in `netns` that knows web.corp. False without
    dnsmasq in the image (the test one has it: EXTRA_PACKAGES)."""
    if "yes" not in agent.sh("[ -x /usr/sbin/dnsmasq ] && echo yes || true"):
        return False
    agent.sh(f"ip netns exec {netns} dnsmasq -C /dev/null --no-resolv --no-hosts --address=/web.corp/10.66.0.1 "
             f"--listen-address=10.66.0.1 --bind-interfaces --user=root --group=root --pid-file=/tmp/dns-{netns}.pid")
    return True


def wg_config(server_pub, key, address, endpoint, dns="10.66.0.1", allowed="0.0.0.0/0"):
    return f"""[Interface]
PrivateKey = {key}
Address = {address}
{f"DNS = {dns}" if dns else ""}

[Peer]
PublicKey = {server_pub}
AllowedIPs = {allowed}
Endpoint = {endpoint}
PersistentKeepalive = 5
"""


def leaked(agent):
    """Packets that left a gateway outside its tunnel: (private networks, inner VPNs)."""
    chain = json.loads(agent.sh("nft -j list chain ip leaks forward"))
    return tuple(e["counter"]["packets"] for r in chain["nftables"] if "rule" in r
                 for e in r["rule"]["expr"] if "counter" in e)


def nested_and_split(agent, check, spub, ckey, has_dns):
    """VPNs inside one another, split tunnelling, DNS rules and latency."""
    s2, c2, s3, c3, s4, c4 = agent.sh(SETUP_MORE).split()
    states = lambda: {g["id"]: g for g in agent.ok("gw_list")["gateways"]}
    ping = agent.ok("ping")
    check("protocolo 2 con sus funciones", ping.get("protocol") == 2
          and {"nested", "routing", "ipsec_spec", "latency"} <= set(ping.get("features", [])), ping)

    # -- the round trip of a tunnel ("wg" is up, with a DNS server in it)
    if has_dns:
        g = wait_gateway(agent, "wg", lambda g: "rtt_us" in g.get("latency", {}), 30)
        lat = (g or {}).get("latency", {})
        check("latencia: medida con el DNS del túnel",
              lat.get("target") == "dns 10.66.0.1" and lat.get("rtt_us", 0) > 0 and lat.get("age_secs", 99) < 30, lat)

    # -- a VPN inside another. Its server also answers from the internet, so
    # a fallback outside the outer tunnel would work and show.
    agent.ok("gw_up", id="fuera", vpn={"type": "wireguard", "config": wg_config(
        s4, c4, "10.66.0.2/32", "203.0.114.2:51820", dns=None)})
    r = agent.call("gw_up", id="huerfana", parent="nadie",
                   vpn={"type": "wireguard", "config": wg_config(s2, c2, "10.88.0.2/32", "203.0.113.3:51821")})
    check("anidado: sin el gateway exterior no se crea", not r.get("ok") and "huerfana" not in states(), r)
    agent.ok("gw_up", id="dentro", parent="wg", vpn={"type": "wireguard", "config": wg_config(
        s2, c2, "10.88.0.2/32", "203.0.113.3:51821", dns=None)})
    g = wait_gateway(agent, "dentro", lambda g: g["state"] == "up", 20)
    check("anidado: la VPN interior conecta", bool(g) and g["state"] == "up" and g.get("parent") == "wg", g)
    ok, body = http_get("dentro", "10.88.0.1")
    check("anidado: web por la VPN interior", ok and "por-el-interior" in body, body)
    agent.ok("gw_up", id="mas-dentro", parent="dentro", vpn={"type": "wireguard", "config": wg_config(
        s3, c3, "10.99.0.2/32", "203.0.113.2:51822", dns=None)})
    ok, body = http_get("mas-dentro", "10.99.0.1")
    check("anidado: una tercera dentro de la segunda", ok and "por-el-tercero" in body, body)
    check("anidado: nada sale por fuera del túnel exterior", leaked(agent) == (0, 0), leaked(agent))
    ok, body = http_get("wg", "10.66.0.1")
    check("anidado: el exterior sigue sirviendo a lo suyo", ok and "por-el-tunel" in body, body)
    # Once the prober has looked at it: before that there is nothing either way.
    g = wait_gateway(agent, "dentro", lambda g: g.get("latency", {}).get("error"), 30)
    lat = (g or {}).get("latency", {})
    check("latencia: sin DNS en el túnel no hay medida",
          "no DNS server" in lat.get("error", "") and "rtt_us" not in lat and "target" not in lat, lat)

    # Parent failure, and back.
    idx = states()["wg"]["index"]
    agent.sh(f"ip -n rgw{idx} link set wg0 down")
    ok, err = http_get("dentro", "10.88.0.1")
    check("anidado: con el exterior caído, el interior no sale", not ok, err)
    time.sleep(6)  # longer than the keepalive: the inner one keeps trying
    check("anidado: ni sus paquetes por otro camino", leaked(agent) == (0, 0), leaked(agent))
    agent.ok("gw_down", id="mas-dentro")
    agent.ok("gw_down", id="dentro")
    check("anidado: el exterior sigue al quitar los interiores", "wg" in states(), states())
    agent.ok("gw_down", id="wg")
    agent.ok("gw_up", id="wg", vpn={"type": "wireguard", "config": wg_config(
        spub, ckey, "10.66.0.2/32", "203.0.113.2:51820")})
    agent.ok("gw_up", id="dentro", parent="wg", vpn={"type": "wireguard", "config": wg_config(
        s2, c2, "10.88.0.2/32", "203.0.113.3:51821", dns=None)})
    ok, body = http_get("dentro", "10.88.0.1")
    check("anidado: vuelve a conectar", ok and "por-el-interior" in body, body)
    kicked = agent.ok("gw_kick")["kicked"]
    ok, body = http_get("dentro", "10.88.0.1")
    check("anidado: sigue tras el reposo", ok and "por-el-interior" in body, f"{body} {kicked}")

    # -- split tunnelling with the same subnet and suffix in two tunnels
    split = {"routes": ["10.66.0.0/24"], "direct": True, "dns": [{"domain": "corp", "servers": ["10.66.0.1"]}]}
    start_dns(agent, "inet2")
    agent.ok("gw_down", id="fuera")
    agent.ok("gw_down", id="wg")  # and "dentro" with it
    check("anidado: al quitar el exterior se va el interior", "dentro" not in states(), states())
    agent.ok("gw_up", id="corp-a", routing=split, vpn={"type": "wireguard", "config": wg_config(
        spub, ckey, "10.66.0.2/32", "203.0.113.2:51820")})
    agent.ok("gw_up", id="corp-b", routing=split, vpn={"type": "wireguard", "config": wg_config(
        s4, c4, "10.66.0.2/32", "203.0.114.2:51820")})
    for gw, text in (("corp-a", "por-el-tunel"), ("corp-b", "otra-red")):
        ok, body = http_get(gw, "10.66.0.1")
        check(f"túnel dividido: {gw} llega a su red", ok and text in body, body)
        if has_dns:
            ok, body = http_get(gw, "web.corp")
            check(f"túnel dividido: web.corp es la de {gw}", ok and text in body, body)
    ok, body = http_get("corp-a", "203.0.113.2")
    check("túnel dividido: lo demás sale directo", ok and "internet-directo" in body, body)
    before = leaked(agent)
    ok, body = http_get("corp-a", "::ffff:10.66.0.1")
    check("túnel dividido: una dirección IPv4 escrita como IPv6 va por su túnel",
          ok and "por-el-tunel" in body and leaked(agent)[0] == before[0], f"{body} {leaked(agent)}")
    agent.ok("gw_up", id="solo", routing={"routes": ["10.66.0.0/24"]}, vpn={"type": "wireguard", "config": wg_config(
        s3, c3, "10.99.0.2/32", "203.0.113.3:51822", dns=None)})
    ok, err = http_get("solo", "203.0.113.2")
    check("túnel dividido: sin «directo», lo demás se rechaza", not ok and "outside the networks" in err, err)
    agent.ok("gw_down", id="solo")

    # -- two peers, one of them off, and networks written with host bits
    off = agent.sh("wg genkey | wg pubkey").strip()
    two = wg_config(s3, c3, "10.99.0.2/32", "203.0.113.3:51822", dns=None, allowed="10.99.0.1/24") + f"""
[Peer]
PublicKey = {off}
AllowedIPs = 10.98.0.1/24
Endpoint = 192.0.2.1:51820
"""
    r = agent.call("gw_up", id="dos", vpn={"type": "wireguard", "config": two})
    check("WireGuard: AllowedIPs con bits de host", r.get("ok"), r)
    if r.get("ok"):
        g = wait_gateway(agent, "dos", lambda g: g["state"] == "up", 20)
        check("WireGuard: activo con un par que no responde", bool(g) and g["state"] == "up", g)
        ok, body = http_get("dos", "10.99.0.1")
        check("WireGuard: web por el par que responde", ok and "por-el-tercero" in body, body)
        routes = agent.sh(f"ip -n rgw{states()['dos']['index']} route show dev wg0")
        check("WireGuard: rutas sin bits de host", "10.99.0.0/24" in routes and "10.98.0.0/24" in routes, routes)
        agent.ok("gw_down", id="dos")

    # 10.66.0.1 answers nowhere but in the tunnels, so a refusal alone says
    # nothing: what tells a leak is the count of its packets on the way out.
    before = leaked(agent)
    idx = states()["corp-a"]["index"]
    agent.sh(f"ip -n rgw{idx} link del wg0")
    ok, err = http_get("corp-a", "10.66.0.1")
    check("túnel dividido: caído, su red queda bloqueada", not ok and leaked(agent)[0] == before[0],
          f"{err} {leaked(agent)}")
    ok, err = http_get("corp-a", "web.corp")
    check("túnel dividido: caído, sus nombres también", not ok, err)
    check("túnel dividido: nada de su red sale directo", leaked(agent)[0] == before[0], leaked(agent))
    ok, body = http_get("corp-b", "10.66.0.1")
    check("túnel dividido: el otro túnel no se entera", ok and "otra-red" in body, body)
    agent.ok("gw_down", id="corp-a")
    agent.ok("gw_down", id="corp-b")
    # As it was, for the checks that follow.
    agent.ok("gw_up", id="wg", vpn={"type": "wireguard", "config": wg_config(
        spub, ckey, "10.66.0.2/32", "203.0.113.2:51820")})
    http_get("wg", "10.66.0.1")


def hotp_token(agent, check, certs, pin):
    """openconnect against a server on this machine that takes a code (as a
    second password, which ocserv doesn't ask for) and then refuses."""
    codes = []

    class Vpn(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
            code = re.search(r"<secondary_password>(\d+)<", body)
            if code:
                codes.append(code[1])
                self.send_error(403)
                return
            form = (b'<?xml version="1.0"?><config-auth client="vpn" type="auth-request"><auth id="main"><form '
                    b'method="post" action="/"><input type="password" name="secondary_password" label="Code:"/>'
                    b'</form></auth></config-auth>')
            self.send_response(200)
            self.send_header("Content-Type", "text/xml")
            self.send_header("Content-Length", str(len(form)))
            self.end_headers()
            self.wfile.write(form)

        def log_message(self, *_):
            pass

    d = tempfile.mkdtemp()
    for name in ("server.pem", "server.key"):
        with open(os.path.join(d, name), "w") as f:
            f.write(certs[name])
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(os.path.join(d, "server.pem"), os.path.join(d, "server.key"))
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Vpn)
    server.socket = tls.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    token = f"0x{OTP_SECRET.hex()}"
    for count in (1, 2):
        # 10.0.2.2: this machine, from QEMU's network.
        agent.ok("gw_up", id="hotp", vpn={"type": "openconnect", "protocol": "anyconnect",
                                          "server": f"10.0.2.2:{server.server_port}", "servercert": pin,
                                          "options": {"token_mode": "hotp", "token_secret": token}})
        g = wait_gateway(agent, "hotp", lambda g: g["state"].startswith("down"))
        check(f"openconnect: el contador HOTP tras {count} códigos", bool(g) and g.get("hotp_counter") == count
              and codes == [hotp(OTP_SECRET, i) for i in range(count)], f"{g} {codes}\n{gw_log(agent, 'hotp')}")
        token = f"0x{OTP_SECRET.hex()},{(g or {}).get('hotp_counter', 0)}"
        agent.ok("gw_down", id="hotp")
    server.shutdown()


OVPN_SERVER = """dev tun
proto udp4
local 203.0.113.2
port 1194
topology subnet
server 10.55.0.0 255.255.255.0
ca /tmp/ov/ca.pem
cert /tmp/ov/server.pem
key /tmp/ov/server.key
dh none
verify-client-cert none
script-security 3
auth-user-pass-verify /usr/bin/true via-env
duplicate-cn
keepalive 5 60
push "redirect-gateway def1"
push "dhcp-option DNS 10.66.0.1"
"""

# The DNS server the VM was given by its uplink, as the lab needs it: it knows
# the VPN server's name. And how many of the user's packets reach it.
OVPN_SETUP = r"""
set -e
dns=$(sed -n 's/^nameserver //p' /etc/resolv.conf)
ip netns exec inet dnsmasq -C /dev/null --no-resolv --no-hosts --address=/vpn.lab/203.0.113.2 \
    --listen-address=203.0.113.2 --bind-interfaces --user=root --group=root --pid-file=/tmp/dns-up.pid
nft add table ip updns
nft add chain ip updns pre '{ type nat hook prerouting priority -100; }'
nft add rule ip updns pre iifname "rgw*" ip daddr $dns meta l4proto { tcp, udp } th dport 53 dnat to 203.0.113.2
nft add chain ip updns seen '{ type filter hook prerouting priority -200; }'
nft add rule ip updns seen iifname "rgw*" ip daddr $dns udp dport 53 counter
nft add rule ip updns seen iifname "rgw*" ip daddr $dns tcp dport 53 counter
ip netns exec inet openvpn --daemon --config /tmp/ov/server.conf --log /tmp/ov/log
echo $dns
"""


def openvpn_by_name(agent, check, certs):
    """A full tunnel that must find its server again while its routes stay."""
    put(agent, "/tmp/ov/server.conf", OVPN_SERVER)
    for name in ("ca.pem", "server.pem", "server.key"):
        put(agent, f"/tmp/ov/{name}", certs[name])
    dns = agent.sh(OVPN_SETUP).strip()

    def asked():
        """Packets to the uplink's DNS server: (udp, tcp)."""
        chain = json.loads(agent.sh("nft -j list chain ip updns seen"))
        return tuple(e["counter"]["packets"] for r in chain["nftables"] if "rule" in r
                     for e in r["rule"]["expr"] if "counter" in e)

    conf = ("client\ndev tun\nproto udp4\nremote vpn.lab 1194\nnobind\npersist-tun\npersist-key\n"
            f"auth-user-pass auth.txt\n<ca>\n{certs['ca.pem']}</ca>\n")
    agent.ok("gw_up", id="ovpn", vpn={"type": "openvpn", "config": conf, "files": {"auth.txt": "alice\nsecreto\n"}})
    g = wait_gateway(agent, "ovpn", lambda g: g["state"] != "starting")
    ok, body = http_get("ovpn", "10.66.0.1")
    check("OpenVPN: web privada nada más estar activo", bool(g) and g["state"] == "up" and ok
          and "por-el-tunel" in body, f"{g} {body}\n{gw_log(agent, 'ovpn')}\n{agent.sh('tail -20 /tmp/ov/log')}")
    check("OpenVPN: DNS de la VPN", bool(g) and g["dns"] == ["10.66.0.1"], g)
    ok, err = http_get("ovpn", "203.0.113.2")
    check("OpenVPN: kill switch, el servidor VPN no es accesible directo", not ok, err)
    ok, err = http_get("ovpn", dns, 53)
    check("OpenVPN: kill switch, el DNS de fuera tampoco", not ok and asked()[1] == 0, f"{err} {asked()}")
    before = asked()[0]
    kicked = agent.ok("gw_kick")["kicked"]
    time.sleep(2)
    g = wait_gateway(agent, "ovpn", lambda g: g["state"] == "up", 40)
    ok, body = http_get("ovpn", "10.66.0.1")
    check("OpenVPN: tras el reposo vuelve a encontrar su servidor por el nombre", "ovpn" in kicked and ok
          and "por-el-tunel" in body and asked()[0] > before, f"{kicked} {g} {body} {asked()}\n{gw_log(agent, 'ovpn')}")
    agent.ok("gw_down", id="ovpn")


def main():
    env = dict(os.environ, PORT=str(PORT))
    test_rootfs = os.environ.get("ROOTFS", os.path.join(OUT, "rootfs-test.erofs"))
    with_ocserv = os.path.exists(test_rootfs)
    if with_ocserv:
        env["ROOTFS"] = test_rootfs
    qemu = subprocess.Popen([os.path.join(HERE, "run-qemu.sh")], env=env, stdin=subprocess.DEVNULL,
                            stdout=open("/tmp/cefiro-terminal-vm-console.log", "w"), stderr=subprocess.STDOUT)
    failures = []

    def check(name, cond, detail=""):
        print(("OK   " if cond else "FAIL ") + name + (f": {detail}" if detail and not cond else ""))
        if not cond:
            failures.append(name)

    try:
        start = time.time()
        agent = None
        while time.time() - start < 180:
            try:
                agent = Agent()
                agent.ok("ping")
                break
            except (OSError, RuntimeError, json.JSONDecodeError):
                agent = None
                time.sleep(1)
        if agent is None:
            raise RuntimeError("the VM did not answer (see /tmp/cefiro-terminal-vm-console.log)")
        print(f"VM lista en {time.time() - start:.1f} s")
        agent.ok("set_time", unix_ms=int(time.time() * 1000))

        spub, ckey = agent.sh(SETUP).split()
        # DNS for the gateway: a resolver inside the tunnel answering web.corp
        has_dns = start_dns(agent, "inet")
        wg_conf = f"""[Interface]
PrivateKey = {ckey}
Address = 10.66.0.2/32
DNS = 10.66.0.1

[Peer]
PublicKey = {spub}
AllowedIPs = 0.0.0.0/0
Endpoint = 203.0.113.2:51820
PersistentKeepalive = 5
"""
        agent.ok("gw_up", id="wg", vpn={"type": "wireguard", "config": wg_conf})
        ok, body = http_get("wg", "10.66.0.1")
        check("WireGuard: web privada por el túnel", ok and "por-el-tunel" in body, body)
        if has_dns:
            ok, body = http_get("wg", "web.corp")
            check("WireGuard: nombre resuelto con el DNS de la VPN", ok and "por-el-tunel" in body, body)
        else:
            print("SKIP DNS de la VPN (la imagen no trae dnsmasq)")
        state = {g["id"]: g["state"] for g in agent.ok("gw_list")["gateways"]}["wg"]
        check("estado del túnel: up tras el handshake", state == "up", state)
        ok, err = http_get("wg", "203.0.113.2")
        check("kill switch: ni siquiera el servidor VPN es accesible directo", not ok, err)

        agent.ok("gw_up", id="directo", vpn={"type": "none"})
        ok, body = http_get("directo", "203.0.113.2")
        check("gateway sin VPN: sale directo", ok and "internet-directo" in body, body)
        agent.sh("ip netns exec rgw0 httpd -p 198.18.0.2:80 -h /tmp/www-pub")
        ok, err = http_get("directo", "198.18.0.2")
        check("aislamiento: un gateway no llega a otro", not ok, err)
        ok, err = http_get("directo", "198.18.0.1", 1024)
        check("aislamiento: un gateway no llega a los servicios de la VM", not ok, err)

        roto = wg_conf.replace("203.0.113.2:51820", "192.0.2.1:51820")
        agent.ok("gw_up", id="roto", vpn={"type": "wireguard", "config": roto})
        state = {g["id"]: g["state"] for g in agent.ok("gw_list")["gateways"]}["roto"]
        check("estado del túnel: sin handshake no está up", state.startswith("connecting"), state)
        agent.ok("gw_down", id="roto")

        nested_and_split(agent, check, spub, ckey, has_dns)

        idx = {g["id"]: g["index"] for g in agent.ok("gw_list")["gateways"]}["wg"]
        agent.sh(f"ip -n rgw{idx} link del wg0")
        state = {g["id"]: g["state"] for g in agent.ok("gw_list")["gateways"]}["wg"]
        check("estado del túnel: down sin wg0", state.startswith("down"), state)
        ok, err = http_get("wg", "203.0.113.2")
        check("kill switch: túnel caído, nada sale por el enlace", not ok, err)
        before = leaked(agent)  # as above: only its packets on the way out tell a leak
        ok, err = http_get("wg", "10.66.0.1")
        check("kill switch: túnel caído, la red privada tampoco", not ok and leaked(agent)[0] == before[0],
              f"{err} {leaked(agent)}")

        # A client is root in its sandbox: of the kernel's settings it may only
        # write those of its own network (the value written is the one there).
        agent.ok("gw_up", id="cmd", vpn={"type": "command", "argv": [
            "sh", "-c", "echo nameserver 10.66.0.1 > /etc/resolv.conf; "
            "read v < /proc/sys/kernel/panic; echo $v > /proc/sys/kernel/panic && echo vm-settings-open; "
            "read v < /proc/sys/net/ipv4/ip_default_ttl; echo $v > /proc/sys/net/ipv4/ip_default_ttl "
            "&& echo net-settings-open; exec sleep 600"]})
        time.sleep(1)
        gws = {g["id"]: g for g in agent.ok("gw_list")["gateways"]}
        check("varios gateways a la vez", set(gws) == {"wg", "directo", "cmd"}, gws)
        check("VPN por orden: resolv.conf privado", gws["cmd"]["dns"] == ["10.66.0.1"], gws["cmd"])
        log = gw_log(agent, "cmd")
        check("VPN por orden: no escribe los ajustes del kernel de la VM, sí los de su red",
              "net-settings-open" in log and "vm-settings-open" not in log, log)
        root_resolv = agent.sh("cat /etc/resolv.conf")
        check("el resolv.conf de la VM no cambia", "10.66.0.1" not in root_resolv, root_resolv)

        certs, pin, pw_hash = make_certs()
        if with_ocserv:
            put(agent, "/tmp/oc/ocserv.conf", OCSERV_CONF)
            for name in ("server.pem", "server.key"):
                put(agent, f"/tmp/oc/{name}", certs[name])
            put(agent, "/tmp/oc/passwd", f"alice:*:{pw_hash}\n")
            put(agent, "/tmp/oc/otp", f"HOTP/T30/6 alice - {OTP_SECRET.hex()}\n")
            agent.sh("ip netns exec inet ocserv -c /tmp/oc/ocserv.conf > /tmp/oc/log 2>&1; sleep 1; "
                     "cat /tmp/oc/log; ip netns exec inet busybox netstat -ltn")
            agent.ok("gw_up", id="oc", vpn={"type": "openconnect", "protocol": "anyconnect",
                                            "server": "203.0.113.2", "user": "alice", "password": "secreto",
                                            "servercert": pin})
            g = wait_gateway(agent, "oc", lambda g: g.get("prompt") or g["state"] != "starting")
            check("openconnect: pide el código OTP", bool(g and g.get("prompt")), f"{g}\n{gw_log(agent, 'oc')}")
            if g and g.get("prompt"):
                agent.ok("gw_input", id="oc", text=totp(OTP_SECRET))
            g = wait_gateway(agent, "oc", lambda g: g["state"] != "starting")
            check("openconnect: túnel activo tras el OTP", bool(g) and g["state"] == "up",
                  f"{g}\n{gw_log(agent, 'oc')}")
            ok, body = http_get("oc", "10.66.0.1")
            check("openconnect: web privada por el túnel", ok and "por-el-tunel" in body, body)
            check("openconnect: DNS de la VPN", bool(g) and g["dns"] == ["10.66.0.1"], g)
            ok, err = http_get("oc", "203.0.113.2")
            check("openconnect: kill switch, el servidor VPN no es accesible directo", not ok, err)
            # Where openconnect listens for the browser's SAML answer is ::1.
            agent.sh(f"ip netns exec rgw{g['index']} httpd -p [::1]:29786 -h /tmp/www-pub")
            ok, body = http_get("oc", "::1", 29786)
            check("openconnect: se llega a su puerto local en ::1", ok and "internet-directo" in body, body)
        else:
            print("SKIP openconnect (no hay imagen de prueba con ocserv)")

        print("… servidor strongSwan")
        put(agent, "/tmp/ss/strongswan.conf", SWAN_SERVER_CONF)
        put(agent, "/tmp/ss/swanctl/swanctl.conf", SWANCTL_SERVER)
        put(agent, "/tmp/ss/swanctl/x509/server.pem", certs["server.pem"])
        put(agent, "/tmp/ss/swanctl/private/server.key", certs["server.key"])
        agent.sh("STRONGSWAN_CONF=/tmp/ss/strongswan.conf busybox start-stop-daemon -S -b -m -p /tmp/ss/nsrun.pid -x /usr/sbin/cefiro-terminal-vm-agent "
                 "-- nsrun /run/netns/inet -- /usr/lib/ipsec/charon; "
                 "for i in $(seq 50); do [ -S /tmp/ss/charon.vici ] && break; sleep 0.2; done; "
                 "SWANCTL_DIR=/tmp/ss/swanctl STRONGSWAN_CONF=/tmp/ss/strongswan.conf "
                 "swanctl --load-all --uri unix:///tmp/ss/charon.vici || { sleep 1; cat /tmp/ss/log; exit 1; }")
        print("… gateway IPsec")
        files = {"x509ca/ca.pem": base64.b64encode(certs["ca.pem"].encode()).decode()}
        agent.ok("gw_up", id="ipsec", vpn={"type": "ipsec", "config": SWANCTL_CLIENT, "files": files})
        g = wait_gateway(agent, "ipsec", lambda g: g["state"] != "starting")
        check("IPsec: túnel activo (IKEv2, EAP, NAT-T)", bool(g) and g["state"] == "up",
              f"{g}\n{gw_log(agent, 'ipsec')}\n{agent.sh('tail -20 /tmp/ss/log')}")
        ok, body = http_get("ipsec", "10.66.0.1")
        check("IPsec: web privada por el túnel", ok and "por-el-tunel" in body, body)
        check("IPsec: DNS de la VPN", bool(g) and g["dns"] == ["10.66.0.1"], g)
        ok, err = http_get("ipsec", "203.0.113.2")
        check("IPsec: kill switch, el servidor VPN no es accesible directo", not ok, err)
        # The same gateway from typed settings: the VM writes the swanctl.conf.
        agent.ok("gw_down", id="ipsec")
        spec = {"server": "203.0.113.2", "remote_id": "vpn.test", "ca": [certs["ca.pem"]],
                "auth": {"method": "eap", "user": "bob", "password": "clave-ipsec"}}
        agent.ok("gw_up", id="ipsec", vpn={"type": "ipsec", "spec": spec})
        g = wait_gateway(agent, "ipsec", lambda g: g["state"] != "starting")
        ok, body = http_get("ipsec", "10.66.0.1")
        check("IPsec: igual con los ajustes por campos", ok and "por-el-tunel" in body,
              f"{g} {body}\n{gw_log(agent, 'ipsec')}")
        bad = agent.call("gw_up", id="malo", vpn={"type": "ipsec", "spec": {**spec, "routes": ["10.0.0.0/99"]}})
        check("IPsec: la VM revisa los ajustes por campos", not bad.get("ok") and "prefix" in bad["error"], bad)
        if with_ocserv:
            idx = {x["id"]: x["index"] for x in agent.ok("gw_list")["gateways"]}
            oc_addr = agent.sh(f"ip -n rgw{idx['oc']} -4 -br addr show dev tun0")
            ss_addr = agent.sh(f"ip -n rgw{idx['ipsec']} -4 -br addr show dev ipsec0")
            check("openconnect e IPsec a la vez con la misma subred",
                  "10.77.0." in oc_addr and "10.77.0." in ss_addr, oc_addr + ss_addr)

        if with_ocserv:
            kicked = agent.ok("gw_kick")["kicked"]
            check("tras el reposo: openconnect se renueva", "oc" in kicked, kicked)
            time.sleep(2)
            g = wait_gateway(agent, "oc", lambda g: g["state"] == "up", 40)
            ok, body = http_get("oc", "10.66.0.1")
            check("tras el reposo: openconnect vuelve a funcionar", ok and "por-el-tunel" in body,
                  f"{body}\n{gw_log(agent, 'oc')}")

        hotp_token(agent, check, certs, pin)
        if has_dns:
            openvpn_by_name(agent, check, certs)
        else:
            print("SKIP OpenVPN (la imagen no trae dnsmasq)")

        agent.ok("gw_up", id="forti", vpn={"type": "openfortivpn", "server": "203.0.113.2:443",
                                           "user": "alice", "password": "x"})
        g = wait_gateway(agent, "forti", lambda g: g["state"].startswith("down"))
        log = gw_log(agent, "forti")
        check("openfortivpn: falla con un error claro ante un servidor que no es Fortinet",
              bool(g) and g["state"].startswith("down") and "ERROR" in log, f"{g}\n{log}")

        gws = [g["id"] for g in agent.ok("gw_list")["gateways"]]
        for gw in gws:
            agent.ok("gw_down", id=gw)
        left = agent.sh("ip netns list; ip -br link | grep rgw || true")
        check("gw_down limpia namespaces y veth", "rgw" not in left, left)
        try:
            agent.call("poweroff")
        except RuntimeError:
            pass  # the VM goes away before replying
    except Exception as e:  # noqa: BLE001
        failures.append(str(e))
        print(f"ERROR: {e}")
    finally:
        try:
            qemu.wait(timeout=15)
        except subprocess.TimeoutExpired:
            qemu.kill()
    print("\n" + ("Todo OK" if not failures else f"{len(failures)} fallos"))
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
