# Hulaoguan — a Rust MCP gateway

Hulaoguan (虎牢关) is a self-built MCP gateway in Rust. It sits in front of
a fleet of downstream MCP servers and exposes them as one Streamable HTTP
endpoint, with per-client presets, OAuth 2.1 authentication, Tailscale
identity authentication, and session management.

It was built to replace a Node.js gateway that froze under load: in a
head-to-head run, this gateway served 60,000 requests with zero freezes
while the old gateway froze most of the time. The gateway is a single
static binary (musl), under 50 MB, with no runtime dependencies.

> Status: v0.1.0 is the first public release. It covers stages 0–5 below:
> aggregation, OAuth, Tailscale auth, sessions, hardening, and a production
> cutover. The design, stage plans, and acceptance reports that led here
> are summarized in `CHANGELOG.md` and `docs/HISTORY.md`; the day-to-day
> working notes of the original build are intentionally not included.

## What it does

- **Aggregates downstream MCP servers** — stdio and HTTP downstreams are
  connected in parallel at startup and merged into one tool directory.
  Tool names are advertised as `server.tool`; allow-lists keep the
  original `server:tool` form.
- **Presets filter what a client sees** — a `?preset=` query selects a
  preset; each preset is a tag query plus an optional tool allow-list.
  A client that asks for a preset it was not granted gets an empty
  directory (initialize succeeds, `tools/list` returns zero tools).
- **OAuth 2.1 server** — PKCE authorization-code flow, hand-written
  storage and consent. It issues access tokens, not identity tokens:
  there is no `id_token` and no userinfo endpoint.
- **Two authentication paths, never mixed** — a request that carries an
  `Authorization` header is checked as a Bearer token only; a request
  without one is checked by Tailscale identity only (peer IP from the
  socket, resolved through the local `tailscaled` whois API). A bad
  Bearer token is rejected outright and never falls back to Tailscale.
  Any authentication failure closes the request (fail-closed).
- **Tailscale identity** — the peer IP is mapped to a MagicDNS short
  name and stable node id, looked up in a mapping file that grants
  `tag:` scopes (which presets' tags a client may see) and `preset:`
  scopes (which presets it may ask for). The mapping file is re-read
  when it changes; whois answers are cached for 60 seconds.
- **Sessions** — each session is journaled to disk (one file per
  session), with a 30-minute TTL, cleanup every 60 seconds, and a
  capacity of 1024 live sessions. Past capacity, a new `initialize`
  gets a `503` with code `-32000` instead of hanging.
- **Safety valves** — a single `tools/call` times out after 5 seconds;
  a downstream that fails 3 times is tripped open for 30 seconds.
  Chunked (`Transfer-Encoding: chunked`) whois bodies are decoded
  (RFC 9112 §7.1); malformed framing fails closed.

## Quickstart

Requires Rust 1.92.0 (pinned in CI; `rustup` toolchain `1.92.0`).

```bash
cargo build --release
```

The build needs `RUSTFLAGS="--cfg tokio_unstable"` (tokio-console
diagnostics are compiled in; without the flag the binary panics at
startup):

```bash
RUSTFLAGS="--cfg tokio_unstable" cargo build --release --locked
./target/release/rust-mcp-gateway --help
```

Run it:

```bash
./target/release/rust-mcp-gateway \
  --config config.example.json \
  --presets presets.example.json \
  --host 127.0.0.1 --port 18080 --no-auth
```

Then, from another terminal, check it answers:

```bash
curl -s http://127.0.0.1:18080/health
```

`/health` is public. Everything else requires a session: send an MCP
`initialize` first, then `tools/list` and `tools/call` on the same
session. The `tests/` directory has a minimal standard-library-only
client (`mcp_client.py`) that does exactly that.

`--no-auth` turns the Bearer gate off; it is for local try-out only.
With auth on (the default), every MCP request needs a Bearer token:
on first boot the gateway writes a random operator password to
`data-oauth-<port>/admin-bootstrap.json` (0600). Log in as `operator`
with it at `POST /admin/api/session/login`, then run the OAuth 2.1
flow (dynamic client registration → authorize → consent → token);
`tests/oauth_client.py` implements the whole flow against a running
gateway.

## Configuration

### Downstreams — `config.example.json`

```json
{
  "mcpServers": {
    "echo": {
      "type": "stdio",
      "command": "./target/release/echo-downstream",
      "tags": ["default"]
    },
    "github": {
      "type": "stdio",
      "command": "./target/release/stub-downstream",
      "args": ["--tools", "stubs/github.tools.json"],
      "tags": ["github"]
    },
    "search": {
      "type": "http",
      "url": "http://127.0.0.1:9103/mcp",
      "headers": { "Authorization": "Bearer <token>" },
      "tags": ["search"]
    }
  }
}
```

- `type` is `"stdio"` or `"http"`.
- stdio downstreams take `command`, `args`, and optional `env`.
- HTTP downstreams take `url` and optional static `headers`.
- `tags` decide which presets can see the downstream. Keep real
  credentials out of this file: the example ships with placeholders,
  and the real file is git-ignored.

### Presets — `presets.example.json`

```json
{
  "version": "1.0.0",
  "presets": {
    "default": { "tagQuery": ["default"] },
    "github-only": {
      "tagQuery": ["github"],
      "toolPolicy": { "allow": ["github:create_repository"] }
    }
  }
}
```

A preset selects downstreams by tag and may narrow further with a
tool allow-list. Clients are granted presets by the auth layer
(Bearer scopes or the Tailscale mapping file); an ungranted preset
yields an empty tool list, not an error.

### Tailscale auth — mapping file

Enable it with:

```bash
./target/release/rust-mcp-gateway \
  --config config.example.json --presets presets.example.json \
  --host 192.0.2.5 --port 8003 \
  --enable-tailscale-auth \
  --tailscale-mapping-file /etc/hulaoguan/tailscale-auth.json \
  --tailscale-socket /var/run/tailscale/tailscaled.sock
```

The mapping file maps a node short name or stable id to a client id
and scopes:

```json
{
  "version": 1,
  "nodes": {
    "gateway": {
      "clientId": "gateway",
      "scopes": ["tag:default", "preset:default"]
    }
  }
}
```

Without `--enable-tailscale-auth`, requests without an `Authorization`
header are rejected with `401 Missing Authorization header` (the
stage-2 behaviour is preserved). Bind to an internal address only;
never bind `0.0.0.0` for a production gateway.

## Stages (what was built, in order)

| Stage | What landed |
|---|---|
| 0 — Skeleton | Single stdio echo downstream, Streamable HTTP, `initialize` + `tools/list` + `tools/call` passthrough, no auth. Acceptance target: gateway overhead p50 < 50 ms. |
| 1 — Aggregation | Parallel downstream connect, merged tool directory, preset/tag filtering, config loading, 5 s call timeout, 3-failure/30 s circuit breaker. |
| 2 — OAuth server | OAuth 2.1 with PKCE, token storage, consent, admin endpoints. No `id_token`, no userinfo. |
| 3 — Tailscale auth | Whois over the local `tailscaled` socket (2 s timeout), short-name normalization, 60 s cache, mapping-file reload, header-presence branching, fail-closed. |
| 4 — Sessions | Journal-backed session store, 1800 s TTL, 60 s cleanup, 1024-session capacity gate (`503`, `-32000`), per-session audit note. |
| 5 — Hardening & cutover | musl static builds (x86_64 + aarch64, CI), peer verification against the old gateway (tool counts, session lifecycle, capacity), chunked whois decoding fix, production cutover. |

The acceptance bar the project holds itself to: `tools/list` p50
< 50 ms and p99 < 200 ms, one call's overhead p50 < 100 ms, any
request over 5 s counts as frozen, steady-state RSS < 1 GB growing
< 50 MB/hour.

## Tests

```bash
# Unit tests (including the chunked-body decoder cases)
RUSTFLAGS="--cfg tokio_unstable" cargo test --release --locked --offline

# Acceptance clients (build first, then point at a running gateway)
./target/release/acceptance-test --url http://127.0.0.1:18080 --n 200
./target/release/acceptance-test-stage1 --url http://127.0.0.1:18081
```

`tests/mcp_client.py` is a minimal standard-library-only client;
`tests/probe_latency.py` measures latency against a running gateway.
`tools/fake_tailscaled.py` is a fake tailscaled for testing Tailscale
auth without a tailnet. Stub tool lists live in `stubs/`; they are
placeholder schemas except for the tool names, which are real.

## Static builds (CI)

`.github/workflows/build-musl.yml` builds both targets on every push
to `main` (zig 0.15.1 cross toolchain, `cargo build --release
--locked --target <triple>`), verifies each binary (static, < 50 MB),
and publishes both to a per-commit release (`ci-<short-sha>`).
Artifacts are named `rust-mcp-gateway-x86_64-musl` and
`rust-mcp-gateway-aarch64-musl`.

To build the same binaries locally, see `docs/HISTORY.md` §1.1 for
the exact recipe (zig wrappers, `RUSTFLAGS`, and the three pitfalls:
32-bit musl-gcc segfaults, zig rejecting Rust triples, and the
duplicate `_start` link error).

## Repository layout

| Path | What it is |
|---|---|
| `src/` | Gateway: `main.rs` (CLI, layers), `config.rs`, `downstream.rs`, `oauth/` (server, Tailscale auth, sessions, rate limiting) |
| `src/bin/` | `echo-downstream`, `stub-downstream`, `acceptance-test`, `acceptance-test-stage1` |
| `config.example.json`, `presets.example.json` | Example configs (copy and fill in your own) |
| `stubs/`, `stubs-real/` | Stub tool lists for the acceptance suites |
| `tests/` | Minimal clients and probes |
| `tools/` | Fake tailscaled for testing, slowpoke stub |
| `.github/workflows/build-musl.yml` | musl CI (x86_64 + aarch64) |
| `SPEC.md` | Design spec, stages 0–4 (generic examples; no production values) |
| `docs/HISTORY.md` | Condensed build history: how each stage was verified |

## License

Apache License 2.0 — see `LICENSE`. Contributions are accepted under
the same license.
