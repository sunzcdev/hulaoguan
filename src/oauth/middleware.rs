//! Bearer gate for the MCP routes (stage 2, fail-closed), plus the
//! Tailscale identity path (stage 3).
//!
//! Mirrors the 1MCP fork's `bearerAuth` + `scopeAuthMiddleware`:
//! - Branch by header PRESENCE, never by verification outcome: if an
//!   Authorization header is present, only the Bearer path runs — a
//!   bad Bearer is a direct 401 and never falls through to Tailscale.
//! - No header: the Tailscale path runs (when enabled). Peer IP comes
//!   from the socket remote address (`ConnectInfo<SocketAddr>`) ONLY;
//!   `X-Forwarded-For` is never read. The peer resolves through the
//!   tailscaled local whois API and the node mapping; any failure is a
//!   401 `invalid_token` ("无法识别 Tailscale 身份").
//! - No header and Tailscale not enabled -> 401 `invalid_token`
//!   ("缺少 Authorization 头", stage-2 behaviour preserved).
//! - Malformed header / unknown token / expired token / family revoked /
//!   token not in the family -> 401 `invalid_token`.
//! - Token's `resource` must equal the gateway issuer, else 401
//!   `invalid_token` ("令牌不是发给本资源的").
//! - 401 responses carry `WWW-Authenticate: Bearer ... resource_metadata`.
//! - On success the request carries `AuthInfo` (client id, granted
//!   scopes/tags/presets, resource, auth method) into the session
//!   extensions, where the stage-1 preset filter reads it. Both paths
//!   share that filter: the Rust equivalent of the fork's shared
//!   `processAuthenticated`.
//!
//! With `--no-auth` the gate is skipped (stage-1 regression only; the
//! gateway logs a loud warning at startup). Production form always runs
//! with auth on.

use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::header::CONTENT_LENGTH;
use axum::http::{Method, Request, Response, StatusCode};
use axum::middleware::Next;
use axum::response::IntoResponse;
use tower_mcp::transport::http::MCP_SESSION_ID_HEADER;

use super::crypto::fingerprint;
use super::session_store::{JournalSessionStore, SessionFamily, MAX_SESSIONS};
use super::store::{now_secs, Store};
use super::tailscale::TailscaleIdentityResolver;

/// Verified token identity, bridged into the MCP session extensions.
#[derive(Debug, Clone)]
pub struct AuthInfo {
    pub client_id: String,
    pub scopes: Vec<String>,
    pub granted_tags: Vec<String>,
    pub granted_presets: Vec<String>,
    pub resource: String,
    /// `"bearer"` or `"tailscale"`.
    pub auth_method: String,
    /// Tailscale path only: full MagicDNS node name.
    pub node_name: Option<String>,
    /// Tailscale path only: short node name.
    pub short_name: Option<String>,
    /// Tailscale path only: node StableID.
    pub stable_id: Option<String>,
}

pub struct BearerGate {
    pub store: Arc<Store>,
    pub issuer: String,
    pub enabled: bool,
    /// preset name -> its tagQuery tags. A `preset:` scope implies the
    /// tags of that preset (1MCP scopeAuthMiddleware semantics).
    pub preset_tags: Arc<std::collections::HashMap<String, Vec<String>>>,
    /// Stage 3: Tailscale identity resolver. `None` means Tailscale
    /// auth is off; a headerless request then 401s (stage-2 behaviour).
    pub tailscale: Option<Arc<TailscaleIdentityResolver>>,
}

/// WWW-Authenticate header for Bearer 401s. Header values must stay ASCII:
/// the error description shown to the user lives in the JSON body (Chinese),
/// while the header only repeats the ASCII error code. (Putting Chinese
/// text in this header made hyper reject the whole response with 500
/// "failed to parse header value" — found by the i18n verification run
/// 2026-12-08, which is why the description is NOT interpolated here.)
fn www_authenticate(issuer: &str) -> String {
    format!(
        "Bearer realm=\"rust-mcp-gateway\", error=\"invalid_token\", error_description=\"invalid_token\", resource_metadata=\"{issuer}.well-known/oauth-protected-resource\""
    )
}

fn unauthorized(issuer: &str, description: &str) -> Response<Body> {
    let body = serde_json::json!({
        "error": "invalid_token",
        "error_description": description,
    });
    (
        StatusCode::UNAUTHORIZED,
        [(
            axum::http::header::WWW_AUTHENTICATE,
            www_authenticate(issuer),
        )],
        axum::Json(body),
    )
        .into_response()
}

/// `tag:` scopes -> granted tags; `preset:` scopes -> granted
/// presets, plus the tags implied by each granted preset's tagQuery
/// (1MCP scopeAuthMiddleware semantics). Shared by the Bearer and
/// Tailscale paths: the Rust equivalent of the fork's shared
/// `processAuthenticated` scope step.
pub fn granted_from_scopes(
    scopes: &[String],
    preset_tags: &std::collections::HashMap<String, Vec<String>>,
) -> (Vec<String>, Vec<String>) {
    let mut granted_tags: Vec<String> = Vec::new();
    let mut granted_presets: Vec<String> = Vec::new();
    for scope in scopes {
        if let Some(tag) = scope.strip_prefix("tag:") {
            granted_tags.push(tag.to_string());
        } else if let Some(preset) = scope.strip_prefix("preset:") {
            granted_presets.push(preset.to_string());
        }
    }
    // A preset scope implies the tags of that preset's tagQuery.
    for preset in &granted_presets {
        if let Some(tags) = preset_tags.get(preset) {
            for t in tags {
                if !granted_tags.contains(t) {
                    granted_tags.push(t.clone());
                }
            }
        }
    }
    (granted_tags, granted_presets)
}

/// Verify a raw `tk-...` access token against the store. Returns the
/// AuthInfo on success, or an error description for the 401.
pub fn verify_access_token(
    store: &Store,
    issuer: &str,
    token: &str,
    preset_tags: &std::collections::HashMap<String, Vec<String>>,
) -> Result<AuthInfo, String> {
    let token_id = match token.strip_prefix("tk-") {
        Some(rest) if !rest.is_empty() => rest.to_string(),
        _ => return Err("访问令牌格式错误".to_string()),
    };
    let session_id = format!("sess-{token_id}");
    let session = match store.get_session(&session_id) {
        Some(s) => s,
        None => {
            tracing::info!(token = %fingerprint(token), "bearer verify: unknown session");
            return Err("未知的访问令牌".to_string());
        }
    };
    if session.expires_at <= now_secs() {
        return Err("令牌已过期".to_string());
    }
    if let Some(family_id) = &session.refresh_family_id {
        match store.get_family(family_id) {
            Some(fam) if fam.status == "active" => {
                if !fam.access_token_ids.contains(&token_id) {
                    return Err("令牌不属于当前有效的刷新令牌族".to_string());
                }
            }
            _ => return Err("刷新令牌族已被吊销".to_string()),
        }
    }
    if session.resource != issuer {
        return Err("令牌不是发给本资源的".to_string());
    }
    let (granted_tags, granted_presets) =
        granted_from_scopes(&session.scopes, preset_tags);
    Ok(AuthInfo {
        client_id: session.client_id,
        scopes: session.scopes,
        granted_tags,
        granted_presets,
        resource: session.resource,
        auth_method: "bearer".to_string(),
        node_name: None,
        short_name: None,
        stable_id: None,
    })
}

pub async fn bearer_middleware(
    gate: Arc<BearerGate>,
    mut req: Request<Body>,
    next: Next,
) -> Response<Body> {
    if !gate.enabled {
        return next.run(req).await;
    }
    // /health stays public (stage-1 behaviour; the B suite's --owned
    // readiness probe polls it for 200). Everything else under the
    // transport router is MCP and stays gated.
    if req.uri().path() == "/health" {
        return next.run(req).await;
    }
    let auth_header = req
        .headers()
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    // Branch by header PRESENCE (fork scopeAuthMiddleware): any
    // Authorization header at all takes the Bearer path; only a
    // headerless request may take the Tailscale path. A bad Bearer
    // therefore answers 401 here and never falls through.
    if let Some(header) = auth_header {
        let Some(token) = header.strip_prefix("Bearer ") else {
            return unauthorized(&gate.issuer, "Authorization 头格式错误");
        };
        if token.is_empty() {
            return unauthorized(&gate.issuer, "Authorization 头格式错误");
        }
        return match verify_access_token(&gate.store, &gate.issuer, token, &gate.preset_tags)
        {
            Ok(info) => {
                req.extensions_mut().insert(info);
                next.run(req).await
            }
            Err(desc) => unauthorized(&gate.issuer, &desc),
        };
    }
    // Headerless request: Tailscale path when enabled, else the
    // stage-2 missing-header 401.
    let Some(resolver) = &gate.tailscale else {
        return unauthorized(&gate.issuer, "缺少 Authorization 头");
    };
    // Peer IP is the socket remote address ONLY. Never a forwarded
    // header: `X-Forwarded-For` is not read anywhere on this path.
    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|ci| ci.0.ip().to_string());
    let Some(peer_ip) = peer_ip else {
        return unauthorized(&gate.issuer, "无法识别 Tailscale 身份");
    };
    let resolved = resolver.resolve(&peer_ip, false).await;
    let Some(resolved) = resolved else {
        tracing::info!(peer_ip = %peer_ip, "tailscale verify: identity not recognized");
        return unauthorized(&gate.issuer, "无法识别 Tailscale 身份");
    };
    // The fork's processAuthenticated sets the Tailscale admission's
    // resource to the expected resource by construction; the Rust
    // AuthInfo carries this instance's issuer the same way, and the
    // preset/tag filter below applies the shared scope semantics.
    let (granted_tags, granted_presets) =
        granted_from_scopes(&resolved.scopes, &gate.preset_tags);
    tracing::info!(
        client_id = %resolved.client_id,
        short_name = %resolved.short_name,
        peer_ip = %peer_ip,
        "tailscale verify: admitted"
    );
    let info = AuthInfo {
        client_id: resolved.client_id,
        scopes: resolved.scopes,
        granted_tags,
        granted_presets,
        resource: gate.issuer.clone(),
        auth_method: "tailscale".to_string(),
        node_name: Some(resolved.node_name),
        short_name: Some(resolved.short_name),
        stable_id: Some(resolved.stable_id),
    };
    req.extensions_mut().insert(info);
    next.run(req).await
}

/// Stage-4 capacity gate (SPEC §3, general-approved).
///
/// 1MCP's `SessionAdmissionCapacityError` path: a new session is refused
/// when the subscription-owner count is at 1024, with HTTP 503 + JSON-RPC
/// `{code: -32000, message: "会话容量已满。请释放一个会话后重试。", id: null}` (fork
/// `src/transport/http/routes/streamableHttpRoutes.ts` `sendSessionError`).
/// The framework's `max_sessions(1024)` backstop answers the same
/// situation with 503 plain text, so the gate lives here, in front of
/// the transport, and the framework limit stays as a backstop only.
///
/// Only NEW session creation is gated: a POST with no `mcp-session-id`
/// whose body is an `initialize` call. Everything else passes through
/// untouched — GET (SSE stream), DELETE (frees a slot; rejecting it at
/// capacity would be a bug), requests carrying a session id (existing
/// sessions keep working when full), and `/health`. A non-initialize
/// sessionless POST is also passed through: the transport owns its 400.
/// Runs AFTER the Bearer gate (auth first: a bad token gets 401 even
/// when the gateway is full) and BEFORE the preset layer.
pub async fn session_admission_middleware(
    store: Arc<JournalSessionStore>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    if req.method() != Method::POST
        || req.headers().contains_key(MCP_SESSION_ID_HEADER)
        || req.uri().path() == "/health"
    {
        return next.run(req).await;
    }
    // Peek at the body only when it is small enough to be an initialize
    // (Content-Length present and <= 64 KiB). Anything else passes
    // through untouched — the transport owns its parse errors.
    let Some(len) = req
        .headers()
        .get(CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<usize>().ok())
    else {
        return next.run(req).await;
    };
    if len > 65_536 {
        return next.run(req).await;
    }
    let (mut parts, body) = req.into_parts();
    let bytes = match axum::body::to_bytes(body, 65_536).await {
        Ok(b) => b,
        Err(_) => {
            // The client lied about the length or the body is truncated;
            // the transport would 400 it anyway. Answer the standard
            // JSON-RPC parse error rather than dropping the request.
            let err_body = serde_json::json!({
                "jsonrpc": "2.0",
                "error": {"code": -32700, "message": "Parse error"},
                "id": null,
            });
            return (StatusCode::BAD_REQUEST, axum::Json(err_body)).into_response();
        }
    };
    let is_initialize = serde_json::from_slice::<serde_json::Value>(&bytes)
        .ok()
        .and_then(|v| v.get("method").and_then(|m| m.as_str()).map(|m| m == "initialize"))
        .unwrap_or(false);
    let req = Request::from_parts(parts, Body::from(bytes));
    if !is_initialize {
        return next.run(req).await;
    }
    let count = store.len();
    if count >= MAX_SESSIONS {
        tracing::warn!(
            session_count = count,
            max_sessions = MAX_SESSIONS,
            "session admission: capacity exhausted, refusing initialize"
        );
        let body = serde_json::json!({
            "jsonrpc": "2.0",
            "error": {
                "code": -32000,
                "message": "会话容量已满。请释放一个会话后重试。"
            },
            "id": null,
        });
        return (StatusCode::SERVICE_UNAVAILABLE, axum::Json(body)).into_response();
    }
    tracing::debug!(
        session_count = count,
        max_sessions = MAX_SESSIONS,
        "session admission: admitted"
    );
    next.run(req).await
}

/// Stage-4 family note (SPEC §3).
///
/// After a successful `initialize`, merge the gateway-side family layer
/// (clientId / grantedTags / preset / authMethod) into the journal entry.
/// The transport only sets the `mcp-session-id` response header on a
/// successful initialize (framework `handlers.rs`), so header presence
/// on a 2xx response IS the initialize signal — no body parsing needed.
/// Runs innermost (inside the preset layer) so both `AuthInfo` and
/// `PresetName` are already in the request extensions.
pub async fn session_family_middleware(
    store: Arc<JournalSessionStore>,
    req: Request<Body>,
    next: Next,
) -> Response<Body> {
    let had_session = req.headers().contains_key(MCP_SESSION_ID_HEADER);
    // Capture identity before the transport runs; the response carries
    // only the session id.
    let pending_family = if had_session {
        None
    } else {
        let (client_id, granted_tags, auth_method) =
            match req.extensions().get::<AuthInfo>() {
                Some(info) => (
                    info.client_id.clone(),
                    info.granted_tags.clone(),
                    info.auth_method.clone(),
                ),
                // --no-auth: no AuthInfo was ever inserted.
                None => ("anonymous".to_string(), Vec::new(), "none".to_string()),
            };
        let preset = req
            .extensions()
            .get::<crate::PresetName>()
            .map(|p| p.0.clone())
            .unwrap_or_else(|| "default".to_string());
        Some(SessionFamily {
            client_id,
            granted_tags,
            preset,
            auth_method,
            transport: "streamable-http".to_string(),
        })
    };
    let resp = next.run(req).await;
    if let Some(family) = pending_family {
        if resp.status().is_success() {
            if let Some(session_id) = resp
                .headers()
                .get(MCP_SESSION_ID_HEADER)
                .and_then(|v| v.to_str().ok())
            {
                store.note_family(session_id, family);
            }
        }
    }
    resp
}
