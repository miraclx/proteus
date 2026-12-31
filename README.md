# Proteus

_I am that I am not._

Proteus makes web requests from a machine you own, so your servers can reach what their own IP can’t. Run it there,
sign a link to any address, and whatever opens the link reaches that address as that machine.

## Install

Download a build for macOS or Linux from [Releases](https://github.com/miraclx/proteus/releases), or build it with Rust:

    cargo install --git https://github.com/miraclx/proteus

## Use it

Ask a website who is calling. From your server:

```
$ curl https://api.ipify.org
198.51.100.23
```

Start Proteus on another machine. It prints a URL and a secret:

```
$ proteus
your secret   <a new random secret>   (saved to ~/.config/proteus/secret)
your url      https://proteus.k3v9q2m7xh4d.opentunnel.xyz
```

Run `proteus` again while it runs, say from a login item, and it shows the same URL and where the secret is saved, then
exits:

```
$ proteus
proteus is already running
your url      https://proteus.k3v9q2m7xh4d.opentunnel.xyz
your secret   saved in ~/.config/proteus/secret
```

Sign the same address with that secret, using the [`sign`](#links) function below, and open the link from your
server:

```js
const link = `${url}/s/${sign(secret, { u: "https://api.ipify.org" })}`;
```

```
$ curl "$link"
203.0.113.7
```

Same server, same question, and the website now sees the Proteus machine.

Some sites also want a header your app can’t send. Sign it into the link and Proteus sends it:

```js
const link = `${url}/s/${sign(secret, { u: "https://httpbin.org/headers", h: { Referer: "https://app.example/" } })}`;
```

```
$ curl "$link"
{
  "headers": {
    "Accept": "*/*",
    "Host": "httpbin.org",
    "Referer": "https://app.example/"
  }
}
```

Range requests pass through, so a client can resume or seek. Ask for the first 100 bytes of a 1 KiB file:

```js
const clip = `${url}/s/${sign(secret, { u: "https://httpbin.org/range/1024" })}`;
```

```
$ curl -s -r 0-99 -o /dev/null -w '%{http_code} %{size_download}\n' "$clip"
206 100
```

## Relay a whole stream

A video stream is a manifest and the many files it names: an HLS playlist and its segments, or a DASH manifest and
the segments a client builds from its templates. Sign the folder they live in with `p`, and the one link opens any
file in it, as `<link>/<path>`:

```js
const show = `${url}/s/${sign(secret, { p: "https://test-streams.mux.dev/x36xhzz/" })}`;
```

```
$ ffprobe -v error -select_streams v -show_entries stream=height -of csv=p=0 "$show/x36xhzz.m3u8" | grep . | sort -nu
184
288
480
720
1080
```

The client found five variants and their segments next to the playlist, and fetched each through the same link. A
DASH manifest’s templates work the same way: the client fills in `$Number$` and asks the folder link for the file.

```js
const bunny = `${url}/s/${sign(secret, { p: "https://dash.akamaized.net/akamai/bbb_30fps/" })}`;
```

```
$ curl -s "$bunny/bbb_30fps.mpd" | grep -o 'media="[^"]*"' | head -1
media="$RepresentationID$/$RepresentationID$_$Number$.m4v"
$ curl -s -o /dev/null -w '%{http_code} %{content_type}\n' "$bunny/bbb_30fps_320x180_200k/bbb_30fps_320x180_200k_1.m4v"
200 video/mp4
```

The link holds to its folder. A path that climbs out, in any spelling, is turned away:

```
$ curl -s --path-as-is "$bunny/../x"
bad path
```

Some manifests also name files outside their folder: on another host, from the site’s root, or up a level. Add
`r: "hls"` or `r: "dash"`, or `r: ["hls", "dash"]` for both, and Proteus rewrites each of those into a link of its
own while the rest stay as written. This DASH test stream keeps its media two folders up, in `../../Content/`:

```js
const tears = `${url}/s/${sign(secret, {
  p: "https://dash.akamaized.net/dash264/TestCasesIOP33/adapatationSetSwitching/5/",
  r: "dash",
})}`;
```

```
$ curl -s "$tears/manifest.mpd" | grep -o '<BaseURL>[^<]*' | cut -c1-24
<BaseURL>../eyJwIjoiaHR0
<BaseURL>video/h264/
<BaseURL>video/h265/
<BaseURL>audio/mp4a/
```

The first base became a folder link for `Content/`, and the three under it resolve through that. Played in VLC,
every request shows up in Proteus’s log:

```
INFO proteus: relayed method=GET target=dash.akamaized.net/dash264/TestCasesIOP33/adapatationSetSwitching/5/manifest.mpd status=200 ms=345
INFO proteus: relayed method=GET target=dash.akamaized.net/dash264/TestCasesIOP33/Content/video/h264/1000k/2second/tears_of_steel_1080p_1000k_h264_dash_track1_init.mp4 status=200 ms=181
INFO proteus: relayed method=GET target=dash.akamaized.net/dash264/TestCasesIOP33/Content/video/h264/1000k/2second/tears_of_steel_1080p_1000k_h264_dash_track1_1.m4s status=200 ms=138
```

A link to one file takes `r` too. Then every entry gets a link of its own, and each DASH template a folder link for
its folder.

## Why a link

A link opens anywhere a URL goes. Webhook fields, feed readers, media apps and `curl` take a URL and nothing else, so
a signed link works in all of them.

Headers travel inside the link, so the app that opens it needs no way to set them. [Pithos](https://github.com/miraclx/pithos)
works this way: it signs a link for each MovieBox video with the headers MovieBox asks for, and Stremio plays the link.

Each link is its own small permission: one target or one folder, the methods it names, and an optional time it stops. A `POST` to
the `GET` link from above is turned away:

```
$ curl -X POST "$clip"
method not allowed
```

## Your URL

The URL comes from [OpenTunnel](https://github.com/anomalyco/opentunnel) on first run and belongs to that machine. It
stays the same across restarts and reinstalls, and changes only if `~/.local/share/opentunnel/proteus` is lost.

Anyone can reach the URL, and only links signed with your secret get an answer. TLS ends on the machine running
Proteus.

## Reference

### Links

A link is `<url>/s/<body>.<sig>`. `body` is the base64url of a JSON object, and `sig` is the base64url of
`HMAC-SHA256(secret, body)`, both without padding.

| field | meaning |
| ----- | ------- |
| `u` | the target, an `https` URL; a link has `u` or `p` |
| `p` | a folder, an `https` URL ending in `/`, at least one folder deep, with no query; the link opens any file in it as `<link>/<path>`, and passes the caller’s query on |
| `m` | the method, or a list of them; absent means `GET`, and `GET` also allows `HEAD`; a link with `p` takes only `GET` and `HEAD` |
| `h` | headers to send to the target |
| `exp` | unix seconds after which the link is refused; absent means it never expires |
| `b` | base64url SHA-256 of the exact request body; any other body is refused before the target is contacted; not with `p` |
| `r` | `"hls"`, `"dash"`, or a list of both, to get a manifest back with each entry that would leave Proteus rewritten into a link of its own; absent means the answer comes back as sent |

A link with any other field is refused, so a link never grants more than its signer meant.

```js
import { createHash, createHmac } from "node:crypto";

export const sha256 = (body) => createHash("sha256").update(body).digest("base64url");

export function sign(secret, claim) {
  const body = Buffer.from(JSON.stringify(claim)).toString("base64url");
  return `${body}.${createHmac("sha256", secret).update(body).digest("base64url")}`;
}
```

Any language reproduces [`vectors/capability.json`](vectors/capability.json), which the tests assert.

A link with `u` may end in `/<name>`, such as `<url>/s/<body>.<sig>/video.m3u8`. Proteus ignores the name; it is
there for clients that pick a format by the extension. A name holds no `/`.

A link with `p` ends in the path of the file to open: `<url>/s/<body>.<sig>/720/index.m3u8` opens `720/index.m3u8`
inside the folder. Proteus reads that path as the caller sent it, and refuses it with `bad path` when it has a `.` or
`..` segment, a `;` or a backslash, a byte outside visible ASCII, or a percent-encoded `.`, `/`, `\`, `;`, `%` or
control character. The file it opens must then be on the folder’s host and port, with a path that starts with the
folder’s.

A body is signed by its hash. This link runs this one search and nothing else:

```js
const body = JSON.stringify({ q: "dune" });
const search = sign(secret, { u: "https://api.example/search", m: "POST", b: sha256(body) });
await fetch(`${url}/s/${search}`, { method: "POST", body });
```

Proteus sends the target the caller’s `Range`, `If-Range`, `Accept` and `Accept-Encoding`, for methods other than
`GET` and `HEAD` the body and its `Content-Type`, and through a link with `p` the query. A link with `r` cuts
`Accept-Encoding` to gzip, so Proteus can read the manifest it rewrites. A header the link signs wins over the
caller’s. A link can’t sign `Connection`, `Content-Length`, `Transfer-Encoding` or another header that describes the
connection. The target’s response headers come back as sent, except `Set-Cookie`, `Alt-Svc` and hop-by-hop headers.

With `r`, Proteus reads an HLS playlist, served as `application/vnd.apple.mpegurl` or `audio/mpegurl` or at a path
ending in `.m3u8` or `.m3u`, or a DASH manifest, served as `application/dash+xml` or at a path ending in `.mpd`. The
body decides in the end: a playlist starts with `#EXTM3U`, a manifest’s first element is `MPD`. An entry is each
address line and `URI` attribute in a playlist, and each `BaseURL`, `Location`, segment template, `SegmentURL` and
`sourceURL` in a manifest.

- Through a link with `p`, an entry stays as written when the caller, resolving it against the address it asked
  Proteus for, comes back through the same link to the same file. Every other entry is rewritten: a file elsewhere,
  one from `/`, and every entry of a manifest the target redirected out of the folder. An entry inside the folder
  written as a full URL becomes a path through the same link.
- Through a link with `u`, every entry is rewritten.

A rewritten file becomes a `GET` link for that file. A rewritten DASH `BaseURL` folder or template becomes a folder
link for its folder; a template at a host’s root stays as written. Each link Proteus writes carries the manifest
link’s headers, `exp` and `r`, and an entry on another host goes without `Cookie`, `Authorization` and
`Proxy-Authorization`. Any other answer to a link with `r`, a segment included, comes back as sent.

### Answers

Proteus passes the target’s answer through. When it refuses, the body is one line of plain text:

| status | body | when |
| ------ | ---- | ---- |
| 400 | `malformed`, `bad payload`, `unknown field`, `no target`, `bad method`, `bad header`, `bad rewrite`, `body unreadable` | the link or body can’t be read, the link carries a field Proteus does not know or signs a header it can’t, or its `r` names a format Proteus does not rewrite |
| 400 | `bad prefix` | the link’s `p` is not a folder it can open: no `/` at the end, the host’s root, a query, a user name, or not written the way a URL parser writes it |
| 400 | `bad path` | a link with `p` opened with no path, or a path that could leave the folder; a link with `u` opened with a name holding `/` |
| 403 | `bad signature` | the link was signed with another secret |
| 403 | `expired` | the link is past its `exp` |
| 403 | `target not allowed` | the target is a private, loopback or link-local address, named in the link, returned by DNS, or reached by a redirect |
| 403 | `body mismatch` | the body differs from `b` |
| 405 | `method not allowed` | the method is not in `m`; `Allow` lists the ones that are |
| 413 | `body too large` | a body checked against `b` is over 8 MiB |
| 502 | `target unreachable` | Proteus could not reach the target |
| 504 | `target timed out` | the target went quiet for 60 seconds |

`GET /healthz` answers `ok`.

### Settings

| variable | effect |
| -------- | ------ |
| `RELAY_SECRET` | the secret to use, at least 32 bytes (`openssl rand -base64 32` makes one); without it, Proteus uses `$XDG_CONFIG_HOME/proteus/secret` (`~/.config/proteus/secret`) and makes one there on first run |
| `PROTEUS_TUNNEL=off` | serve on `127.0.0.1` with no tunnel, to put your own in front |
| `PORT` | the local port, `8787` by default |
| `RUST_LOG` | log detail, `info` by default; logs go to stderr and name each target’s host and path, never its query |

## Contributing

Issues and pull requests are welcome. Before sending a change, run `cargo test`,
`cargo clippy --all-targets -- -D warnings` and `cargo +nightly fmt`.

## License

MIT or Apache-2.0, at your option.
