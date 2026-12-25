# Changelog

All notable changes to Proteus, newest first.

## v0.2.0

Proteus hands back what the target sent, byte for byte, and rewrites a playlist only when the link asks.

### Changed
- **Answers come back as sent.** A playlist, by its content type or a `.m3u8` or `.m3u` path, comes back byte for byte like any other answer, `Content-Length` included, and the caller's `Accept-Encoding` reaches the target whole. A link signed for v0.1.0 that relied on its playlist coming back rewritten now needs `r: "hls"`.
- **A field Proteus does not know is refused.** A link whose claim carries anything beyond `u`, `m`, `h`, `exp`, `b` and `r` gets 400 `unknown field`, so a link never grants more than its signer meant. Earlier builds ignored such a field.

### New
- **`r: "hls"` relays an HLS stream whole.** A link signed with it gets its playlist back with each entry signed as a link of its own, and each entry's link carries the `r` on, so a master playlist's variants come back rewritten too.
- **`bad rewrite`.** A link whose `r` names anything but `hls` is refused with 400 `bad rewrite`.
- **A third test vector** in `vectors/capability.json`, a link with `r`.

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
