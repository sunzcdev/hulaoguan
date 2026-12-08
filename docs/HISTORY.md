# Build history (condensed)

How Hulaoguan was built, stage by stage, and how each stage was
verified. This is the short public record; the original working
notes (per-stage plans, progress logs, delivery reports, migration
runbooks) are not published.

## Acceptance bar

The bar the project holds itself to, set before stage 0:

- `tools/list` p50 < 50 ms, p99 < 200 ms.
- One call's overhead p50 < 100 ms.
- Any single request over 5 s counts as frozen.
- Steady-state RSS < 1 GB, growth < 50 MB/hour.

## Stage 0 — Skeleton (2026-12-06)

One stdio echo downstream, Streamable HTTP, `initialize` +
`tools/list` + `tools/call` passthrough, no auth. Verified
end-to-end against the echo downstream, with gateway overhead
measured against a direct-connect baseline (both numbers reported,
not just one).

Foundation decisions: tower-mcp `=0.30.2` (pinned, not chased),
tokio + axum, Rust 1.92.0. One early finding shaped the design:
in 0.30.2 `McpProxy` can only be served over stdio, while
`HttpTransport` only takes `McpRouter` — so stage 0 forwards
through a router instead of a proxy.

## Stage 1 — Aggregation (2026-12-06)

Twelve stub downstreams aggregated in parallel, preset/tag
filtering, config loading, 5 s call timeout, 3-failure/30 s
circuit breaker. Verified with stub tool lists (tool names real,
schemas placeholder, except one downstream whose 76-tool list was
pulled without credentials). A tower-mcp quirk found here:
advertised tool names may not contain `:`, so the gateway
advertises `server.tool` while allow-lists keep `server:tool`.

## Stage 2 — OAuth server (2026-12-06)

OAuth 2.1 with PKCE. The `oauth2` crate supplies only the
protocol skeleton (PKCE types, client/token newtypes); storage
and consent are hand-written. Deliberately no `openidconnect`:
the flow issues no `id_token` and has no userinfo endpoint.

## Stage 3 — Tailscale identity auth (2026-12-06)

Whois over the local `tailscaled` Unix socket (2 s timeout),
short-name normalization, 60 s cache, mapping-file reload on
change. The branching rule is by header *presence*, not by
validation result: a request with an `Authorization` header is
Bearer-only, without one it is Tailscale-only. Verified with a
fake `tailscaled` and a 9-round, 19-case self-test (including
bad-Bearer-must-401 and must-never-fall-back cases).

## Stage 4 — Sessions (2026-12-06)

Journal-backed session store (one file per session, write-through
memory map). The capacity count reads the live registry's length,
not a self-incrementing counter — the old gateway's counter only
ever grew and filled up in about five hours. Verified 8/8 by the
implementer (lifecycle, capacity, expiry, cancel, counts) and
independently re-verified before deployment.

## Stage 5 — Hardening, peer verification, cutover (2026-12-07)

### 1.1 musl static builds (the recipe)

- Toolchain: zig 0.15.1, downloaded by CI. Wrappers filter the
  `--target=<rust-triple>` flag out of what cc-rs/rustc pass,
  because zig rejects the `unknown` vendor field.
- `RUSTFLAGS="--cfg tokio_unstable -C link-self-contained=no"`
  (`--cfg tokio_unstable` is required at runtime;
  `-C link-self-contained=no` fixes the duplicate `_start` link
  error).
- `cargo build --release --locked --target
  x86_64-unknown-linux-musl` (and `aarch64-unknown-linux-musl`).
- Both binaries are static, single-file, under 50 MB.

Three pitfalls, all hit and fixed during the build:

1. `musl.cc`'s 32-bit cross compiler segfaults on a 64-bit-only
   kernel — abandoned for zig.
2. zig rejects Rust-style triples (`x86_64-unknown-linux-musl`) —
   wrappers strip `--target=*` and pin zig's own triple.
3. Rust's own `rcrt1.o` and zig's `crt1.o` both define `_start` —
   fixed with `-C link-self-contained=no`.

### 1.2 Peer verification

Session lifecycle (TTL expiry, capacity, 1024 DELETEs, RSS
returning to baseline), tool counts, and a head-to-head load run:
60,000 requests, zero freezes, against the old gateway freezing
most of the time. One bug found by the prober during this stage:
the whois client did not decode chunked bodies (see CHANGELOG).

### 1.3 Cutover

The Rust gateway took over the main gateway port with all three
presets verified green; the old gateway was retired the next day.
The gateway has run in production since, including the log-flood
fix (one `info!` per tool per `tools/list`, ~63.8 KB per request)
that cut journal growth about 35×.
