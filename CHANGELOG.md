# Changelog

All notable changes to Hulaoguan are documented here. Dates are
2026-12, the month the gateway was built and cut over to production.

## [0.1.0] — 2026-12-08 (first public release)

The gateway as it runs in production: stages 0–5, the log-flood fix
("fix A"), and the chunked whois decoding fix.

### Stage 0 — Skeleton (2026-12-06)

- Single stdio echo downstream, Streamable HTTP transport,
  `initialize` + `tools/list` + `tools/call` passthrough, no auth.
- Foundation pinned: tower-mcp `=0.30.2` (`http` + `http-client`
  features), tokio, axum, Rust 1.92.0.
- Acceptance target set: gateway overhead p50 < 50 ms.

### Stage 1 — Aggregation (2026-12-06)

- Parallel downstream connect; merged tool directory.
- Preset/tag filtering: `?preset=` selects a preset; ungranted
  presets yield an empty tool list.
- Tool names advertised as `server.tool` (tower-mcp 0.30.2 forbids
  `:` in advertised names); allow-lists keep `server:tool`.
- One `tools/call` times out after 5 s; a downstream failing
  3 times trips open for 30 s.
- Config loading from `mcp.json`-shaped files and presets files.

### Stage 2 — OAuth server (2026-12-06)

- OAuth 2.1 server: PKCE authorization-code flow, token storage,
  consent, admin endpoints. Hand-written storage and consent on top
  of the `oauth2` crate's protocol types.
- Issues access tokens only: no `id_token`, no userinfo endpoint.

### Stage 3 — Tailscale identity auth (2026-12-06)

- Whois over the local `tailscaled` Unix socket (2 s timeout):
  peer IP → MagicDNS name + stable node id.
- Short-name normalization, 60 s whois cache, mapping file
  re-read on change.
- Header-presence branching: a request with an `Authorization`
  header is Bearer-only; without one it is Tailscale-only. A bad
  Bearer token never falls back to Tailscale. All failures are
  fail-closed.
- Startup flags: `--enable-tailscale-auth`,
  `--tailscale-mapping-file`, `--tailscale-socket`.

### Stage 4 — Session management (2026-12-06)

- Journal-backed session store (one file per session, write-through
  memory map); sessions do not survive a restart.
- TTL 1800 s, cleanup every 60 s, capacity 1024 live sessions.
  Past capacity, a new `initialize` returns `503` with code `-32000`
  ("Session capacity exhausted").
- Per-session audit note (client id, granted tags, preset, auth
  method) on successful `initialize`.
- Test-only flags: `--session-ttl-secs`,
  `--session-cleanup-interval-secs`.

### Stage 5 — Hardening, peer verification, cutover (2026-12-07)

- musl static builds for x86_64 and aarch64 (zig 0.15.1 cross
  toolchain), wired into CI (`.github/workflows/build-musl.yml`).
- Peer verification against the old gateway: tool counts, session
  lifecycle (TTL expiry, capacity 1025th session → `503 -32000`,
  1024 DELETEs, RSS returning to baseline), and a head-to-head
  load run — 60,000 requests, zero freezes, against the old
  gateway freezing most of the time.
- Production cutover: the Rust gateway took over the main gateway
  port; the old gateway was retired.

### Fix A — log flood (2026-12-07/08)

- One `info!` log line per tool per `tools/list` request
  (`src/main.rs:647`) wrote ~63.8 KB per request and ~54.9 GB in
  14.35 hours. Changed to `tracing::debug!`. Journal growth fell
  from ~268 KB/min to ~7.3 KB/min (about 35×).

### Chunked whois decoding (2026-12-07/08)

- The Tailscale whois client only understood `Content-Length`
  bodies. Once a whois JSON passed 2048 bytes, `tailscaled`
  answered with `Transfer-Encoding: chunked` and the raw chunk
  frames corrupted the JSON parse, failing whois closed.
- Added `decode_chunked_body` (RFC 9112 §7.1) in
  `src/oauth/tailscale.rs`: chunk extensions and trailers accepted
  and ignored, decoded size capped, any malformed framing fails
  closed. Chunked now overrides `Content-Length` (RFC 9112 §6.1).
- 7 unit tests: single-chunk Wikipedia example, a 2070-byte
  production-shaped JSON round-trip, multiple chunks with extensions,
  trailers, empty body, malformed input failing closed, and
  over-capacity failing closed.

### CI — release asset names (2026-12-08)

- The release job uploaded both musl binaries under the same
  asset name (`rust-mcp-gateway`); the second upload failed with
  HTTP 404. The two binaries are now uploaded under distinct
  names (`rust-mcp-gateway-x86_64-musl`,
  `rust-mcp-gateway-aarch64-musl`).
