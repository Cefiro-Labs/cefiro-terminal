# IronRDP server for the opt-in RDP tests

Not part of the app. `ironrdp-server.patch` makes each connection follow `RDP_TEST_SCRIPT` (`cookie`, `redirect`
or `plain`, separated by commas); `ironrdp-acceptor.patch` prints what the client sent (`NEGO`, `CLUSTER`, `ARC`).

```bash
cd "$(mktemp -d)" && cp -R <repo>/docs/reviews/backlog/rdp-test-server/. .
for c in ironrdp-server-0.13.0 ironrdp-acceptor-0.10.0; do
  n=${c%-*}
  curl -sL "https://static.crates.io/crates/$n/$c.crate" | tar xz && mv "$c" "$n" && patch -d "$n" -p1 < "$n.patch"
done
cargo build
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -pkeyopt ec_param_enc:named_curve \
  -nodes -keyout key.pem -out cert.pem -days 2 -subj /CN=rdp-test
```

And from the repository (the tests keep their fingerprints in `$TMPDIR`):

```bash
CEFIRO_TERMINAL_RDP_SERVER="<dir>/target/debug/rdp-test-server <dir>/cert.pem <dir>/key.pem" \
  cargo test against_ironrdp -- --ignored --test-threads=1
```
