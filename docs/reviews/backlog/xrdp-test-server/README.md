# xrdp test server

For the opt-in test `against_xrdp`, and to try the RDP graphics channel by hand (`ana`, `s3cr3t`):

```bash
docker build -t cefiro-xrdp docs/reviews/backlog/xrdp-test-server
docker run -d --rm --name cefiro-xrdp -p 127.0.0.1:15903:3389 cefiro-xrdp
CEFIRO_TERMINAL_XRDP_PORT=15903 cargo test against_xrdp -- --ignored
docker exec cefiro-xrdp grep "codec session" /var/log/xrdp.log    # the codec it chose
docker rm -f cefiro-xrdp; docker rmi cefiro-xrdp
```
