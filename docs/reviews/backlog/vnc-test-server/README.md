# TigerVNC for the opt-in VNC test

A disposable server with a new self-signed certificate on each start and the password `clave1`.

```bash
docker build -t cefiro-tigervnc:test docs/reviews/backlog/vnc-test-server
docker run -d --rm --name vnc-x509 -p 127.0.0.1:15901:5901 cefiro-tigervnc:test
docker run -d --rm --name vnc-anon -p 127.0.0.1:15902:5901 -e SECURITY=TLSVnc,VncAuth cefiro-tigervnc:test
CEFIRO_TERMINAL_TIGERVNC="15901 vnc-x509" CEFIRO_TERMINAL_TIGERVNC_ANON=15902 \
  cargo test against_tigervnc -- --ignored
docker stop vnc-x509 vnc-anon && docker rmi cefiro-tigervnc:test
```
