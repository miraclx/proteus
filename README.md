# Proteus

_I am that I am not._

Proteus makes web requests from a machine you own, so your servers can reach what their own IP can't. A blocked CDN
plays; a region-locked API answers; a host that wants a header your app can't send gives it up.

## Install

    cargo install --git https://github.com/miraclx/proteus

Prebuilt binaries will come with the first release.

## Use it

Run it. You get a URL and a secret:

```
$ proteus
your secret   2b7Kqk8Jr4wVsdH9mQp0Zxg3Lt6Cn1Ue5Ro_8Aie0   (saved to ~/.config/proteus/secret)
your url      https://proteus.2w5oc6c.opentunnel.xyz
```

Sign a link for whatever your servers can't reach:

```js
const link = sign(secret, { u: "https://cdn.example/clip.mp4", h: { Referer: "https://player.example/" } });
// https://proteus.2w5oc6c.opentunnel.xyz/s/eyJ1Ijoi...
```

Open it. Proteus fetches `clip.mp4` from your machine, with the Referer the CDN wanted, and streams it back. It is a
plain URL: open it in a browser, drop it in a video player, `curl` it.

Different target? Sign another. The target rides in the link, so one node serves anything you sign:

```js
const inside = sign(secret, { u: "https://api.example/inside", m: "POST", h: { Authorization: "..." } });
```

## The link

`sign` builds `body.sig`: base64url of the payload, a dot, then base64url of `HMAC-SHA256(secret, body)`.

| field | meaning |
| ----- | ------- |
| `u` | target url (https) |
| `m` | method(s) allowed; absent means `GET` and `HEAD` |
| `h` | headers to send to the target |
| `exp` | unix seconds it expires; keep it past the end of a session |

A `POST` body is forwarded to the target; a `GET` link stays `GET`.

```js
import { createHmac } from "node:crypto";
const b64url = (b) => Buffer.from(b).toString("base64url");

export function sign(secret, { u, m, h, exp }) {
  const body = b64url(JSON.stringify({ u, m, h, exp }));
  return `${body}.${b64url(createHmac("sha256", secret).update(body).digest())}`;
}
```

Any language reproduces [`vectors/capability.json`](vectors/capability.json), which the tests assert.

## The node

First run generates the secret (`0600`) and opens a blind tunnel
([OpenTunnel](https://github.com/anomalyco/opentunnel)); the URL stays the same across restarts, and the tunnel never
sees the traffic. `GET /healthz` returns `ok`.

- `RELAY_SECRET` sets the secret yourself.
- `PROTEUS_TUNNEL=off` serves `127.0.0.1:8787` (`PORT` to change) to front it yourself.

## Contributing

Issues and PRs welcome. Before a change: `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo +nightly fmt`.

## License

MIT or Apache-2.0, at your option, unless a file says otherwise.
