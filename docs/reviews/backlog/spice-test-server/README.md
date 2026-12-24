# QEMU for the opt-in SPICE test

A disposable VM set up as TrueNAS sets up its own (QXL, USB tablet, agent channel, password
`clave1`), with its SPICE port, its web display (`websockify`) and a root shell of the guest on the
serial port. The guest is Alpine with X and `spice-vdagent`, on the Spanish keyboard.

```bash
docker build -t cefiro-spice:test docs/reviews/backlog/spice-test-server
docker run -d --rm --name spice -p 127.0.0.1:15900:5900 -p 127.0.0.1:15901:5901 \
  -p 127.0.0.1:15910:5910 cefiro-spice:test
CEFIRO_TERMINAL_SPICE="15900 15901 15910" cargo test against_qemu_spice -- --ignored
docker stop spice && docker rmi cefiro-spice:test
```

Without KVM the guest takes about a minute to start; the test waits for it.
`-e SPICE=streaming-video=all` sends the parts that change a lot as video.
