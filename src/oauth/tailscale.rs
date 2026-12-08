//! Tailscale identity authentication (stage 3, A line).
//!
//! Mirrors the 1MCP fork's `src/auth/tailscaleIdentity.ts` (PR #10,
//! merged 5bcd431d; the file is unchanged in the current checkout
//! 0190ffe0) plus the branching in `scopeAuthMiddleware.ts`:
//!
//! - Peer IP comes from the socket remote address ONLY. Never
//!   `X-Forwarded-For` (forgeable). The middleware reads it from
//!   axum's `ConnectInfo<SocketAddr>`, never from a header.
//! - Identity resolves through the tailscaled local API
//!   (`GET /localapi/v0/whois?addr=<ip>`) over the unix socket
//!   `/var/run/tailscale/tailscaled.sock`, 2000 ms timeout,
//!   `Host: local-tailscaled.sock`. Any failure (non-200, timeout,
//!   socket error, bad JSON, missing fields) yields `None` and the
//!   caller must reject the request (fail-closed).
//! - Identity is `Node.Name` + `StableID`. Short name = first label,
//!   lowercased. NEVER `LoginName`: every family node shares one
//!   tailnet login (`sunzcdev@github`), so it cannot distinguish nodes.
//! - The whois identity (not the grant) is cached per peer IP for
//!   60 s. The mapping file is re-read whenever its mtime changes, so
//!   mapping edits take effect without a restart.
//! - Mapping lookup order: short name, then full name, then StableID.
//! - Mapping file shape: `{ "version": 1, "nodes": { key:
//!   { "clientId", "scopes": [...] } } }`. A missing/unreadable
//!   mapping file yields an empty mapping (fail-closed), never a crash.
//!
//! Differences from the fork are recorded in SPEC.md stage 3 §5
//! (general decides); the mechanism itself is one-to-one.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant, UNIX_EPOCH};

use serde::Deserialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;

/// Default tailscaled local-API socket (production value).
pub const TAILSCALED_SOCKET_PATH: &str = "/var/run/tailscale/tailscaled.sock";
/// Whois timeout, ms (fork `TAILSCALE_WHOIS_TIMEOUT_MS`).
pub const TAILSCALE_WHOIS_TIMEOUT_MS: u64 = 2000;
/// Whois identity cache TTL per peer IP, ms (fork `cacheTtlMs` 60000).
pub const TAILSCALE_WHOIS_CACHE_TTL_MS: u64 = 60_000;
/// Cap on a whois response body; anything larger is a failure (null).
const WHOIS_MAX_BODY_BYTES: usize = 64 * 1024;

/// A Tailscale node's identity as returned by the local whois API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TailscaleNodeIdentity {
    /// Full MagicDNS name, e.g. `gateway.tail123456.ts.net.`
    pub name: String,
    /// Normalized short name, e.g. `gateway` (first label, lowercased).
    pub short_name: String,
    /// Stable node id, e.g. `n0Ab1Cd2Ef3Gh4Ij5Kl6M`.
    pub stable_id: String,
}

/// Strip an IPv6-mapped IPv4 prefix (`::ffff:192.0.2.1` -> `192.0.2.1`).
pub fn strip_ipv6_mapped_prefix(ip: &str) -> &str {
    ip.strip_prefix("::ffff:").unwrap_or(ip)
}

/// Normalize a MagicDNS name to its short node name: drop trailing dot,
/// take first label, lowercase. (Fork `normalizeTailscaleNodeName`.)
pub fn normalize_short_name(name: &str) -> String {
    let trimmed = name.strip_suffix('.').unwrap_or(name);
    trimmed
        .split('.')
        .next()
        .unwrap_or("")
        .to_lowercase()
}

/// Percent-encode a query value (unreserved set per RFC 3986). IPv6
/// literals carry `:` and `[`/`]`; those must not reach the query raw.
fn percent_encode_query(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for b in value.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(b as char)
            }
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Resolve a peer IP to its Tailscale node identity via the tailscaled
/// local API. Fail-closed: ANY failure returns `None`.
pub async fn whois_peer_ip(
    peer_ip: &str,
    socket_path: &Path,
    timeout_ms: u64,
) -> Option<TailscaleNodeIdentity> {
    let work = async {
        let mut stream = UnixStream::connect(socket_path).await.ok()?;
        let request = format!(
            "GET /localapi/v0/whois?addr={} HTTP/1.1\r\nHost: local-tailscaled.sock\r\nConnection: close\r\n\r\n",
            percent_encode_query(peer_ip)
        );
        stream.write_all(request.as_bytes()).await.ok()?;
        // Read headers + body. tailscaled answers with Content-Length
        // for small bodies, but with `Transfer-Encoding: chunked` once
        // the whois JSON reaches 2048 bytes (Go net/http threshold;
        // a production node's is 2070 bytes). Without chunked decoding the raw
        // chunk frames corrupt the JSON parse and whois fails closed.
        // With neither header, the body is whatever arrives before EOF.
        let mut buf: Vec<u8> = Vec::with_capacity(4096);
        let mut chunk = [0u8; 4096];
        let mut content_length: Option<usize> = None;
        let mut is_chunked = false;
        let mut header_end: Option<usize> = None;
        loop {
            if buf.len() > WHOIS_MAX_BODY_BYTES + 8192 {
                return None;
            }
            match stream.read(&mut chunk).await {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none() {
                        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
                            header_end = Some(pos + 4);
                            let head = String::from_utf8_lossy(&buf[..pos]);
                            let mut lines = head.lines();
                            let status = lines.next().unwrap_or("");
                            if !status.contains(" 200 ") && !status.ends_with(" 200") {
                                return None;
                            }
                            for line in lines {
                                if let Some((k, v)) = line.split_once(':') {
                                    if k.trim().eq_ignore_ascii_case("content-length") {
                                        content_length =
                                            v.trim().parse::<usize>().ok();
                                    } else if k
                                        .trim()
                                        .eq_ignore_ascii_case("transfer-encoding")
                                    {
                                        is_chunked = v
                                            .split(',')
                                            .any(|t| t.trim().eq_ignore_ascii_case("chunked"));
                                    }
                                }
                            }
                        }
                    }
                    // Chunked overrides Content-Length (RFC 9112 §6.1):
                    // never stop early on a length when chunked framing
                    // is in play, or the body would be truncated mid-frame.
                    if !is_chunked {
                        if let (Some(end), Some(want)) = (header_end, content_length) {
                            if buf.len() >= end + want {
                                break;
                            }
                        }
                    }
                }
                Err(_) => return None,
            }
        }
        let end = header_end?;
        let body: Vec<u8> = if is_chunked {
            decode_chunked_body(&buf[end..])?
        } else {
            let body_len = match content_length {
                Some(want) => want.min(buf.len().saturating_sub(end)),
                None => buf.len().saturating_sub(end),
            };
            if body_len > WHOIS_MAX_BODY_BYTES {
                return None;
            }
            buf[end..end + body_len].to_vec()
        };
        let parsed: serde_json::Value = serde_json::from_slice(&body).ok()?;
        let node = parsed.get("Node")?;
        let name = node.get("Name")?.as_str()?;
        let stable_id = node.get("StableID")?.as_str()?;
        if name.is_empty() || stable_id.is_empty() {
            return None;
        }
        Some(TailscaleNodeIdentity {
            name: name.to_string(),
            short_name: normalize_short_name(name),
            stable_id: stable_id.to_string(),
        })
    };
    match tokio::time::timeout(Duration::from_millis(timeout_ms), work).await {
        Ok(found) => found,
        Err(_) => None,
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// Decode a `Transfer-Encoding: chunked` body (RFC 9112 §7.1) into raw
/// bytes. Any malformed framing returns `None` (caller fails closed).
/// Chunk extensions (`;...`) and trailers after the final `0` chunk
/// are accepted and ignored; decoded size is capped at
/// `WHOIS_MAX_BODY_BYTES`.
fn decode_chunked_body(raw: &[u8]) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::new();
    let mut pos = 0;
    loop {
        let line_end = find_subslice(&raw[pos..], b"\r\n")? + pos;
        let line = &raw[pos..line_end];
        let size_field = line.split(|&b| b == b';').next()?;
        let size_text = std::str::from_utf8(size_field).ok()?.trim();
        if size_text.is_empty() {
            return None;
        }
        let size = usize::from_str_radix(size_text, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            break;
        }
        // Checked arithmetic: in a release build (overflow-checks off)
        // a crafted chunk size near usize::MAX would wrap the cap and
        // bounds checks and panic on the slice below. A chunk larger
        // than the cap is rejected outright, then the end offset is
        // computed with checked_add (OCR review 2026-12-08, Low).
        if size > WHOIS_MAX_BODY_BYTES {
            return None;
        }
        let end = match pos.checked_add(size).and_then(|e| e.checked_add(2)) {
            Some(e) => e,
            None => return None,
        };
        // `out.len() + size` cannot overflow here: both are at most
        // WHOIS_MAX_BODY_BYTES (64 KiB) after the check above.
        if out.len() + size > WHOIS_MAX_BODY_BYTES || raw.len() < end {
            return None;
        }
        out.extend_from_slice(&raw[pos..pos + size]);
        pos += size;
        if &raw[pos..pos + 2] != b"\r\n" {
            return None;
        }
        pos += 2;
    }
    Some(out)
}

/// One mapping entry: `{ "clientId": "...", "scopes": [...] }`.
#[derive(Debug, Clone, Deserialize)]
pub struct TailscaleAuthMapping {
    #[serde(rename = "clientId")]
    pub client_id: String,
    pub scopes: Vec<String>,
}

/// Whole mapping file: `{ "version": 1, "nodes": { key: mapping } }`.
#[derive(Debug, Clone, Deserialize)]
pub struct TailscaleMappingFile {
    #[allow(dead_code)]
    pub version: u32,
    pub nodes: HashMap<String, TailscaleAuthMapping>,
}

/// A resolved (clientId, scopes) grant plus the node it came from.
#[derive(Debug, Clone)]
pub struct ResolvedAuth {
    pub client_id: String,
    pub scopes: Vec<String>,
    /// Full MagicDNS node name.
    pub node_name: String,
    pub short_name: String,
    pub stable_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum MappingState {
    Unloaded,
    Ok,
    Missing,
    Invalid,
}

struct MappingCache {
    mapping: HashMap<String, TailscaleAuthMapping>,
    mtime_ms: i64,
    loaded: bool,
    state: MappingState,
}

/// Resolves a peer IP to a mapped (clientId, scopes) grant.
///
/// - The whois identity (not the grant) is cached per IP for
///   `cache_ttl_ms`; the mapping file is re-read whenever its mtime
///   changes. Any failure resolves to `None` (fail-closed).
pub struct TailscaleIdentityResolver {
    mapping_file: PathBuf,
    socket_path: PathBuf,
    timeout_ms: u64,
    cache_ttl: Duration,
    whois_cache: Mutex<HashMap<String, (TailscaleNodeIdentity, Instant)>>,
    mapping_cache: Mutex<MappingCache>,
}

impl TailscaleIdentityResolver {
    pub fn new(
        mapping_file: PathBuf,
        socket_path: PathBuf,
        timeout_ms: u64,
        cache_ttl_ms: u64,
    ) -> Self {
        Self {
            mapping_file,
            socket_path,
            timeout_ms,
            cache_ttl: Duration::from_millis(cache_ttl_ms),
            whois_cache: Mutex::new(HashMap::new()),
            mapping_cache: Mutex::new(MappingCache {
                mapping: HashMap::new(),
                mtime_ms: -1,
                loaded: false,
                state: MappingState::Unloaded,
            }),
        }
    }

    pub fn mapping_file(&self) -> &Path {
        &self.mapping_file
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    /// Load (or re-load on mtime change) the mapping now and report
    /// how many keys it holds plus the file's SHA-256 hex. Used once
    /// at startup so the B1 gate has its evidence in the log. A
    /// missing/invalid file yields 0 keys (fail-closed), never an error.
    pub fn preload(&self) -> (usize, Option<String>) {
        let mapping = self.load_mapping();
        let fingerprint = std::fs::read(&self.mapping_file)
            .ok()
            .map(|bytes| {
                use sha2::Digest;
                let mut hasher = sha2::Sha256::new();
                hasher.update(&bytes);
                hex_encode(&hasher.finalize())
            });
        (mapping.len(), fingerprint)
    }

    pub async fn resolve(
        &self,
        peer_ip: &str,
        bypass_cache: bool,
    ) -> Option<ResolvedAuth> {
        let ip = strip_ipv6_mapped_prefix(peer_ip.trim());
        if ip.is_empty() || ip.parse::<std::net::IpAddr>().is_err() {
            return None;
        }
        let identity = self.resolve_identity(ip, bypass_cache).await?;
        let mapping = self.load_mapping();
        let grant = lookup_mapping(&mapping, &identity)?;
        Some(ResolvedAuth {
            client_id: grant.client_id.clone(),
            scopes: grant.scopes.clone(),
            node_name: identity.name,
            short_name: identity.short_name,
            stable_id: identity.stable_id,
        })
    }

    async fn resolve_identity(
        &self,
        ip: &str,
        bypass_cache: bool,
    ) -> Option<TailscaleNodeIdentity> {
        if !bypass_cache {
            let cached = self.whois_cache.lock().ok()?.get(ip).cloned();
            if let Some((identity, expires_at)) = cached {
                if expires_at > Instant::now() {
                    return Some(identity);
                }
                self.whois_cache.lock().ok()?.remove(ip);
            }
        }
        let identity = whois_peer_ip(ip, &self.socket_path, self.timeout_ms).await?;
        self.whois_cache
            .lock()
            .ok()?
            .insert(ip.to_string(), (identity.clone(), Instant::now() + self.cache_ttl));
        Some(identity)
    }

    /// Read (or re-read on mtime change) the mapping file. Fail-closed:
    /// errors yield an empty mapping. Mapping-file problems are logged
    /// only on state transition, never per request.
    fn load_mapping(&self) -> HashMap<String, TailscaleAuthMapping> {
        let mut cache = match self.mapping_cache.lock() {
            Ok(c) => c,
            Err(_) => return HashMap::new(),
        };
        let mtime_ms = std::fs::metadata(&self.mapping_file)
            .and_then(|m| m.modified())
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_millis() as i64)
            .unwrap_or(-1);
        if mtime_ms < 0 {
            if cache.state != MappingState::Missing {
                tracing::warn!(
                    file = %self.mapping_file.display(),
                    "tailscale mapping file missing, failing closed (empty mapping)"
                );
            }
            cache.mapping = HashMap::new();
            cache.mtime_ms = -1;
            cache.loaded = true;
            cache.state = MappingState::Missing;
            return cache.mapping.clone();
        }
        if cache.loaded && mtime_ms == cache.mtime_ms {
            return cache.mapping.clone();
        }
        match std::fs::read_to_string(&self.mapping_file)
            .ok()
            .and_then(|text| serde_json::from_str::<TailscaleMappingFile>(&text).ok())
        {
            Some(parsed) => {
                let mut mapping: HashMap<String, TailscaleAuthMapping> = HashMap::new();
                for (key, entry) in parsed.nodes {
                    if entry.client_id.is_empty()
                        || !entry.scopes.iter().all(|s| !s.is_empty())
                    {
                        continue;
                    }
                    mapping.insert(key, entry);
                }
                cache.mapping = mapping;
                cache.mtime_ms = mtime_ms;
                cache.loaded = true;
                cache.state = MappingState::Ok;
                cache.mapping.clone()
            }
            None => {
                if cache.state != MappingState::Invalid {
                    tracing::warn!(
                        file = %self.mapping_file.display(),
                        "tailscale mapping file invalid, failing closed (empty mapping)"
                    );
                }
                cache.mapping = HashMap::new();
                cache.mtime_ms = mtime_ms;
                cache.loaded = true;
                cache.state = MappingState::Invalid;
                cache.mapping.clone()
            }
        }
    }
}

/// Look up a node identity in the mapping: short name, then full name,
/// then StableID. (Fork `lookupMapping`.)
pub fn lookup_mapping(
    mapping: &HashMap<String, TailscaleAuthMapping>,
    identity: &TailscaleNodeIdentity,
) -> Option<TailscaleAuthMapping> {
    mapping
        .get(&identity.short_name)
        .or_else(|| mapping.get(&identity.name))
        .or_else(|| mapping.get(&identity.stable_id))
        .cloned()
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn chunked(payload: &[u8]) -> Vec<u8> {
        // One chunk holding the whole payload, production-style.
        let mut raw = format!("{:x}\r\n", payload.len()).into_bytes();
        raw.extend_from_slice(payload);
        raw.extend_from_slice(b"\r\n0\r\n\r\n");
        raw
    }

    #[test]
    fn chunked_single_chunk_wikipedia() {
        let raw = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(raw).unwrap(), b"Wikipedia");
    }

    #[test]
    fn chunked_production_sized_json_round_trips() {
        // 2070-byte JSON body, the exact shape that 401'd in production:
        // a single 0x816 chunk, then the terminating 0 chunk.
        let mut json = vec![b'{'; 1];
        json.extend_from_slice(b"\"Node\":{\"Name\":\"gateway.tail123456.ts.net.\",\"StableID\":\"n0Ab1Cd2Ef3Gh4Ij5Kl6M\"}");
        json.resize(2069, b' ');
        json.push(b'}');
        assert_eq!(json.len(), 2070);
        let raw = chunked(&json);
        assert!(raw.starts_with(b"816\r\n"));
        assert_eq!(decode_chunked_body(&raw).unwrap(), json);
        // And the decoded bytes must parse as the whois JSON.
        let parsed: serde_json::Value = serde_json::from_slice(&json).unwrap();
        assert_eq!(parsed["Node"]["Name"], "gateway.tail123456.ts.net.");
    }

    #[test]
    fn chunked_multiple_chunks_and_extensions() {
        let raw = b"4;foo=bar\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        assert_eq!(decode_chunked_body(raw).unwrap(), b"Wikipedia");
    }

    #[test]
    fn chunked_trailers_ignored() {
        let raw = b"4\r\nWiki\r\n0\r\nX-Trailer: yes\r\n\r\n";
        assert_eq!(decode_chunked_body(raw).unwrap(), b"Wiki");
    }

    #[test]
    fn chunked_empty_body() {
        assert_eq!(decode_chunked_body(b"0\r\n\r\n").unwrap(), b"");
    }

    #[test]
    fn chunked_malformed_fails_closed() {
        // Bad hex size.
        assert!(decode_chunked_body(b"ZZ\r\nWiki\r\n0\r\n\r\n").is_none());
        // Truncated chunk data.
        assert!(decode_chunked_body(b"5\r\nWik").is_none());
        // Missing CRLF after chunk data.
        assert!(decode_chunked_body(b"4\r\nWikiXX0\r\n\r\n").is_none());
        // Empty size line.
        assert!(decode_chunked_body(b"\r\n0\r\n\r\n").is_none());
        // No terminator at all.
        assert!(decode_chunked_body(b"4\r\nWiki\r\n").is_none());
    }

    #[test]
    fn chunked_over_cap_fails_closed() {
        let big = vec![b'x'; WHOIS_MAX_BODY_BYTES + 1];
        assert!(decode_chunked_body(&chunked(&big)).is_none());
    }
}
