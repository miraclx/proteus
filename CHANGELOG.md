# Changelog

All notable changes to Proteus, newest first.

## v0.1.0

The first release: web requests from your own machine, for links you sign.

### New
- **Signed links.** `/s/<body>.<sig>` fetches the link's target with its signed method and headers, and streams the answer back with Range.
- **Signed bodies.** A link with `b` takes only the request body whose SHA-256 it names.
- **A URL on first run** that stays the same across restarts, through OpenTunnel; `PROTEUS_TUNNEL=off` serves on 127.0.0.1 instead.
- **Public https targets only.** A private, loopback or link-local address is refused, whether the link, a DNS answer or a redirect leads there.
- **`proteus --help` and `proteus --version`.**
