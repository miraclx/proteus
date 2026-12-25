# Changelog

All notable changes to Proteus, newest first.

## v0.1.0

The first release: web requests from your own machine, for links you sign.

### New
- **Signed links.** `/s/<body>.<sig>` fetches the link's target with its signed method and headers, and streams the answer back with Range.
- **Signed bodies.** A link with `b` takes only the request body whose SHA-256 it names.
- **HLS playlists relay whole.** A relayed playlist comes back with each entry signed as a link of its own, so every variant and segment is fetched through Proteus.
- **A name on the end.** `/s/<body>.<sig>/<name>` relays the same link, for clients that pick a format by the extension.
- **Header values travel byte for byte.** A signed header value's characters up to U+00FF go out as single bytes, as browsers send them, so a site that wants a no-break space (0xA0) in a header gets it.
- **A URL on first run** that stays the same across restarts, through OpenTunnel; `PROTEUS_TUNNEL=off` serves on 127.0.0.1 instead.
- **A secret made on first run**, 43 characters, saved readable by you only. A secret under 32 bytes is refused, from `RELAY_SECRET` or the file.
- **Public https targets only.** A private, loopback or link-local address is refused, whether the link, a DNS answer, a redirect or a playlist entry leads there.
- **`proteus --help` and `proteus --version`.**
- **A build for macOS or Linux** from the release page, or `cargo install --git https://github.com/miraclx/proteus`.
