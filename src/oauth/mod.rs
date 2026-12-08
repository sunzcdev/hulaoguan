//! Stage-2 OAuth 2.1 server (A line, Zhang Fei).
//!
//! Modules:
//! - `crypto`: random bytes, SHA-256 digests, b64url, constant-time
//!   comparison, scrypt admin passwords, PKCE S256 via the oauth2 crate.
//! - `store`: file-backed record store (clients, codes, auth requests,
//!   sessions, refresh families, lookups, admin), 600 files, 700 dirs,
//!   tmp+rename atomic writes, write-through in-memory cache.
//! - `admin`: operator account, admin session + CSRF guard, seeding
//!   from the test password file / first-boot bootstrap.
//! - `handlers`: discovery, DCR, authorize, consent page + consent,
//!   token, revoke, admin login/session.
//! - `middleware`: Bearer gate for the MCP routes (fail-closed).
//! - `tailscale`: Tailscale identity auth (stage 3): whois over the
//!   tailscaled unix socket + node mapping, branch by header presence.
//! - `ratelimit`: per-IP buckets.
//! - `session_store`: stage-4 MCP session journal (tower-mcp
//!   `SessionStore` trait): write-through map + per-session journal
//!   file, TTL sweep via the framework, capacity 1024.

pub mod admin;
pub mod crypto;
pub mod handlers;
pub mod middleware;
pub mod ratelimit;
pub mod session_store;
pub mod store;
pub mod tailscale;
