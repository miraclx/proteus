# Proteus

_I am that I am not._

Proteus fetches any link you sign, from wherever it runs.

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

Some sites also want a header your app can't send. Sign it into the link and Proteus sends it:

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

Proteus hands back what the target sent, byte for byte, whatever it is. An HLS playlist comes back that way too, its
entries written as the target wrote them:

```js
const playlist = `${url}/s/${sign(secret, { u: "https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8" })}`;
```

```
$ curl -s "$playlist" | head -3
#EXTM3U
#EXT-X-STREAM-INF:PROGRAM-ID=1,BANDWIDTH=2149280,CODECS="mp4a.40.2,avc1.64001f",RESOLUTION=1280x720,NAME="720"
url_0/193039199_mp4_h264_aac_hd_7.m3u8
```

To stream every variant and segment through Proteus as well, add `r: "hls"` to the link. When the answer is a
playlist, served as an HLS type or from a path ending in `.m3u8` or `.m3u`, Proteus signs each entry in it as a link of
its own, and each of those links carries the `r` on, so the variant playlists come back signed too:

```js
const stream = `${url}/s/${sign(secret, { u: "https://test-streams.mux.dev/x36xhzz/x36xhzz.m3u8", r: "hls" })}/stream.m3u8`;
```

```
$ ffprobe -v error -select_streams v -show_entries stream=height -of csv=p=0 "$stream" | grep . | sort -nu
184
288
480
720
1080
```

The `/stream.m3u8` on the end is a [name](#links) for clients that look for an extension.

`hls` is the one format `r` names. A DASH manifest comes back as sent, so its segments load from their own host; when
every request has to go through Proteus, relay the HLS or MP4 form.

## Why a link

A link opens anywhere a URL goes. Webhook fields, feed readers, media apps and `curl` take a URL and nothing else, so
a signed link works in all of them.

Headers travel inside the link, so the app that opens it needs no way to set them.

Each link is its own small permission: one target, the methods it names, and an optional time it stops. A `POST` to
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
| `u` | the target, an `https` URL |
| `m` | the method, or a list of them; absent means `GET`, and `GET` also allows `HEAD` |
| `h` | headers to send to the target |
| `exp` | unix seconds after which the link is refused; absent means it never expires |
| `b` | base64url SHA-256 of the exact request body; any other body is refused before the target is contacted |
| `r` | `"hls"` to get an HLS playlist back with its entries signed as links of their own; absent means the answer comes back as sent |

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

A link may end in `/<name>`, such as `<url>/s/<body>.<sig>/video.m3u8`. Proteus ignores the name; it is there for
clients that pick a format by the extension.

A body is signed by its hash. This link runs this one search and nothing else:

```js
const body = JSON.stringify({ q: "dune" });
const search = sign(secret, { u: "https://api.example/search", m: "POST", b: sha256(body) });
await fetch(`${url}/s/${search}`, { method: "POST", body });
```

Proteus sends the target the caller's `Range`, `If-Range`, `Accept` and `Accept-Encoding`, and for methods other than
`GET` and `HEAD` the body and its `Content-Type`. A link with `r` cuts `Accept-Encoding` to gzip, so Proteus can read
the playlist it rewrites. A header the link signs wins over the caller's. A
link can't sign `Connection`, `Content-Length`, `Transfer-Encoding` or another header that describes the connection.
The target's response headers come back as sent, except `Set-Cookie`, `Alt-Svc` and hop-by-hop headers.

With `r: "hls"`, an HLS playlist, served as `application/vnd.apple.mpegurl` or `audio/mpegurl` or at a path ending in
`.m3u8` or `.m3u`, comes back with each http and https entry replaced by a link Proteus signs: a `GET` of that entry
with the playlist link's headers, `exp` and `r`. An entry on another host goes without `Cookie`, `Authorization` and
`Proxy-Authorization`. Any other answer to that link, a segment included, comes back as sent.

### Answers

Proteus passes the target's answer through. When it refuses, the body is one line of plain text:

| status | body | when |
| ------ | ---- | ---- |
| 400 | `malformed`, `bad payload`, `unknown field`, `no target`, `bad method`, `bad header`, `bad rewrite`, `body unreadable` | the link or body can't be read, the link carries a field Proteus does not know or signs a header it can't, or its `r` names a format Proteus does not rewrite |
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
| `RUST_LOG` | log detail, `info` by default; logs go to stderr and name each target's host and path, never its query |

## Contributing

Issues and pull requests are welcome. Before sending a change, run `cargo test`,
`cargo clippy --all-targets -- -D warnings` and `cargo +nightly fmt`.

## License

MIT or Apache-2.0, at your option.
