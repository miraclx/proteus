# Changelog

All notable changes to Proteus, newest first.

## v0.3.1 (unreleased)

Typing `proteus` while it already runs tells you its URL, rather than an error.

### Changed
- **A second start shows the running one.** When a Proteus already holds the port, `proteus` prints `proteus is already running`, its URL and where its secret comes from, then exits 0. It never prints the secret. It asks over a socket in `~/.config/proteus` that only your user can open and the tunnel can’t reach. Something else on the port still gets an error that names it.
- **The secret file holds the secret alone,** with no newline after it, so it copies as is. A file saved with a newline still loads, and is left as it is.

## v0.3.0

One link relays a whole stream: sign the folder it lives in, and Proteus rewrites only the entries that would leave it.

### New
- **Folder links.** A link signed with `p`, a folder URL ending in `/`, opens any file in that folder as `/s/<link>/<path>`, with the caller's query passed on. An HLS stream whose entries sit next to its playlist, or a DASH manifest whose segment templates the client fills in, plays through one link with no rewriting at all. A folder link takes `GET` and `HEAD` only.
- **A folder link holds to its folder.** The path is checked as the caller sent it, before anything decodes it: a `.` or `..` segment, a `;` or backslash, a byte outside visible ASCII, or a percent-encoded `.`, `/`, `\`, `;`, `%` or control character gets 400 `bad path`. The file it opens must then be on the folder's host and port, under the folder's path.
- **`r: "dash"` rewrites DASH manifests.** `BaseURL`, `Location`, segment templates, `SegmentURL` and `sourceURL` are rewritten like HLS entries; a template or `BaseURL` folder becomes a folder link for its folder, since the client builds each segment's address itself.
- **`r` takes a list.** `r: ["hls", "dash"]` rewrites either format.
- **`bad prefix` and `bad path`.** A `p` that is not a folder Proteus can open gets 400 `bad prefix`; a path it won't open gets 400 `bad path`.
- **Two more test vectors** in `vectors/capability.json`, folder links with `r`.

### Changed
- **Through a folder link, `r` rewrites only what would leave the folder.** An entry stays as written when the caller resolves it back through the same link to the same file. An entry elsewhere, one from `/`, and every entry of a manifest the target redirected out of the folder are rewritten; an entry inside the folder written as a full URL becomes a path through the same link. Through a link with `u`, `r` still rewrites every entry.
- **A name on a `u` link is one segment.** `/s/<link>/a/b` gets 400 `bad path`, where v0.2.0 answered 404.
- **A claim with neither `u` nor `p`** gets 400 `no target`, where v0.2.0 answered `bad payload`.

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
