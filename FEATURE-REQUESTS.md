# Feature requests

## Prefix-scoped capabilities

Today a capability signs one exact target URL, method allowlist, headers and expiry. A future option could sign a
base URL or path prefix and let the caller append a path and query, for example `/s/<cap>/<path>?query`, with Proteus
joining them and enforcing the signed prefix.

Worth evaluating separately for long-lived multi-request sessions where one capability covers a family of requests.
Needs explicit rules for path traversal, encoded separators, host-only versus path-prefix scope, query mutation,
and how allowed methods interact with appended requests. Current exact-URL capabilities are deliberate for lookup
APIs and Range-based video URLs.
