//! OAuth 2.1 endpoint handlers (stage 2).
//!
//! Behaviour reference: the 1MCP family fork
//! (`sdkOAuthServerProvider.ts`, `operatorConsentRoutes.ts`,
//! `oauthRoutes.ts`, SDK `handlers/authorize|token|register|revoke`),
//! as frozen by the B-line contract (`tests/CONTRACT.md`). Where the
//! contract and the fork disagree, the contract wins and the deviation
//! is recorded in SPEC §6.
//!
//! Contract-driven points that differ from the fork (all in SPEC §6):
//! - `/authorize` validates up front and answers 400 directly (the
//!   suite does not follow the 303); the fork 303s first and validates
//!   on the consent page.
//! - `scope` is required and non-empty at authorize (A-05); the fork
//!   defaults an empty scope to all tags. (M-07 therefore SKIPs.)
//! - Code exchange always issues a refresh token (T-01/F), even when
//!   the client registered only `authorization_code`; the fork issues
//!   one only when `refresh_token` is in the client's grant_types.
//! - DCR accepts loopback redirect URIs only (R-02).
//! - Missing `code_verifier` -> `invalid_grant` (contract §4); the SDK
//!   answers `invalid_request`.
//! - `response_type != code` -> 400 `unsupported_response_type`; the
//!   SDK 302-redirects with the error.
//! - Rate limits are relaxed on test instances (SPEC §6.9): one suite
//!   run makes ~120 OAuth calls and ~27 DCRs, which would trip the
//!   1MCP defaults (100/15 min, 20/h) mid-run.
//! - Out-of-scope preset -> empty catalog (initialize still 200), not
//!   403 (M-07/M-08); enforced in the capability filter, not here.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{ConnectInfo, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Serialize;
use serde_json::{json, Value};
use uuid::Uuid;

use super::admin::{
    bootstrap_admin, cookie_map, create_admin_session, csrf_ok, header_value,
    iso8601, seed_admin_from_file, set_cookie_value, sign_in_html,
    validate_admin_session,
};
use super::crypto::{
    ct_eq, fingerprint, hex_encode, pkce_s256_matches, random_b64url, random_bytes, sha256_hex,
};
use super::ratelimit::{
    RateLimiter, ADMIN_LOGIN_FAIL_LIMIT, ADMIN_LOGIN_FAIL_WINDOW, OAUTH_WINDOW,
    REGISTER_WINDOW,
};
use super::store::{
    now_secs, AuthRequestRecord, ClientRecord, CodeRecord, FamilyRecord, RotationMode,
    SessionRecord, Store, ACCESS_TOKEN_TTL_SECS, AUTH_CODE_TTL_SECS,
    AUTH_REQUEST_TTL_SECS, REFRESH_FAMILY_TTL_SECS,
};
use super::crypto::verify_password;

pub struct OAuthState {
    pub store: Arc<Store>,
    pub issuer: String,
    pub available_tags: HashSet<String>,
    pub preset_names: HashSet<String>,
    /// preset name -> its tagQuery tags (a `preset:` scope implies these tags).
    pub preset_tags: HashMap<String, Vec<String>>,
    pub rotation: RotationMode,
    pub rate_limiter: RateLimiter,
    /// Per-IP rate limits (from the config file, or the production
    /// defaults in `oauth::ratelimit`: 100 OAuth / 15 min, 20 DCR / 1 h).
    pub oauth_limit: usize,
    pub register_limit: usize,
}

fn oauth_error(status: StatusCode, code: &str, description: &str) -> Response {
    (
        status,
        Json(json!({ "error": code, "error_description": description })),
    )
        .into_response()
}

fn client_ip(connect_info: ConnectInfo<SocketAddr>) -> String {
    connect_info.0.ip().to_string()
}

fn rate_check(
    state: &OAuthState,
    key: &str,
    limit: usize,
    window_secs: u64,
) -> Result<(), Response> {
    if state.rate_limiter.check(
        key,
        limit,
        std::time::Duration::from_secs(window_secs),
    ) {
        Ok(())
    } else {
        Err(oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "rate_limited",
            "Too many requests",
        ))
    }
}

fn parse_scopes(raw: &str) -> Vec<String> {
    raw.split_whitespace().map(|s| s.to_string()).collect()
}

/// Validate requested scopes against the known tags/presets.
fn validate_scopes(state: &OAuthState, scopes: &[String]) -> Result<(), Response> {
    for s in scopes {
        let ok = if let Some(tag) = s.strip_prefix("tag:") {
            state.available_tags.contains(tag)
        } else if let Some(preset) = s.strip_prefix("preset:") {
            state.preset_names.contains(preset)
        } else {
            false
        };
        if !ok {
            return Err(oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_scope",
                &format!("unknown scope {s}"),
            ));
        }
    }
    Ok(())
}

// ---------- URL helpers (no `url` crate; loopback URIs only) ----------

struct ParsedUrl {
    scheme: String,
    host: String,
    port: Option<u16>,
    path: String,
    query: String,
}

fn parse_url(raw: &str) -> Option<ParsedUrl> {
    let (scheme, rest) = raw.split_once("://")?;
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let (authority, tail) = match rest.split_once('/') {
        Some((a, t)) => (a, format!("/{t}")),
        None => (rest, "/".to_string()),
    };
    let (path, query) = match tail.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (tail, String::new()),
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        // IPv6 literal [::1]:port
        let (h, p) = stripped.split_once("]:")?;
        (format!("[{h}]"), p.parse::<u16>().ok())
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            (h.to_string(), Some(port))
        } else {
            (authority.to_string(), None)
        }
    } else {
        (authority.to_string(), None)
    };
    Some(ParsedUrl {
        scheme,
        host: host.to_ascii_lowercase(),
        port,
        path,
        query,
    })
}

fn is_loopback_host(host: &str) -> bool {
    host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host == "::1"
}

fn is_loopback_uri(raw: &str) -> bool {
    parse_url(raw).map(|u| is_loopback_host(&u.host)).unwrap_or(false)
}

/// redirect_uri match (RFC 8252 §7.3): exact match, except loopback hosts
/// may vary the port only — scheme, host, path and query must match.
fn redirect_uri_matches(presented: &str, registered: &str) -> bool {
    if presented == registered {
        return true;
    }
    let (Some(p), Some(r)) = (parse_url(presented), parse_url(registered)) else {
        return false;
    };
    if !is_loopback_host(&p.host) || !is_loopback_host(&r.host) {
        return false;
    }
    p.scheme == r.scheme && p.host == r.host && p.path == r.path && p.query == r.query
}

// ---------- discovery ----------

async fn discovery(State(state): State<Arc<OAuthState>>) -> impl IntoResponse {
    let mut scopes: Vec<String> = state
        .available_tags
        .iter()
        .map(|t| format!("tag:{t}"))
        .collect();
    let mut presets: Vec<String> = state
        .preset_names
        .iter()
        .map(|p| format!("preset:{p}"))
        .collect();
    scopes.sort();
    presets.sort();
    scopes.extend(presets);
    Json(json!({
        "issuer": state.issuer,
        "authorization_endpoint": format!("{}authorize", state.issuer),
        "token_endpoint": format!("{}token", state.issuer),
        "registration_endpoint": format!("{}register", state.issuer),
        "revocation_endpoint": format!("{}revoke", state.issuer),
        "response_types_supported": ["code"],
        "grant_types_supported": ["authorization_code", "refresh_token"],
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["client_secret_post", "none"],
        "revocation_endpoint_auth_methods_supported": ["client_secret_post"],
        "scopes_supported": scopes,
    }))
}

async fn protected_resource(State(state): State<Arc<OAuthState>>) -> impl IntoResponse {
    let mut scopes: Vec<String> = state
        .available_tags
        .iter()
        .map(|t| format!("tag:{t}"))
        .collect();
    scopes.sort();
    Json(json!({
        "resource": state.issuer,
        "authorization_servers": [state.issuer],
        "scopes_supported": scopes,
        "resource_name": "rust-mcp-gateway",
    }))
}

// ---------- DCR ----------

#[derive(Serialize)]
struct ClientInfo {
    client_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_secret: Option<String>,
    client_secret_expires_at: u64,
    client_id_issued_at: u64,
    redirect_uris: Vec<String>,
    grant_types: Vec<String>,
    response_types: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<String>,
    token_endpoint_auth_method: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    client_name: Option<String>,
}

async fn register(
    State(state): State<Arc<OAuthState>>,
    connect_info: ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let ip = client_ip(connect_info);
    if let Err(r) = rate_check(&state, &format!("register:{ip}"), state.register_limit, REGISTER_WINDOW.as_secs()) {
        return r;
    }
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Request body must be valid JSON",
        );
    };
    let redirect_uris: Vec<String> = value
        .get("redirect_uris")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    if redirect_uris.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_redirect_uri",
            "redirect_uris is required and must not be empty",
        );
    }
    for uri in &redirect_uris {
        if !is_loopback_uri(uri) {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_redirect_uri",
                "redirect_uris must be loopback URIs on this instance",
            );
        }
    }
    let grant_types: Vec<String> = value
        .get("grant_types")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| vec!["authorization_code".to_string()]);
    let response_types: Vec<String> = value
        .get("response_types")
        .and_then(|v| v.as_array())
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_else(|| vec!["code".to_string()]);
    let scope: Option<String> = value
        .get("scope")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());
    if let Some(s) = &scope {
        let scopes = parse_scopes(s);
        if let Err(r) = validate_scopes(&state, &scopes) {
            return r;
        }
    }
    let auth_method = value
        .get("token_endpoint_auth_method")
        .and_then(|v| v.as_str())
        .unwrap_or("client_secret_post")
        .to_string();
    let public = auth_method == "none";
    let client_id = Uuid::new_v4().to_string();
    let client_secret = if public {
        None
    } else {
        // 32 random bytes, hex (64 chars) — 1MCP's format (SPEC §7).
        Some(hex_encode(&random_bytes(32)))
    };
    let rec = ClientRecord {
        client_id: client_id.clone(),
        client_name: value
            .get("client_name")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string()),
        client_secret: client_secret.clone(),
        client_secret_expires_at: 0,
        redirect_uris: redirect_uris.clone(),
        grant_types: grant_types.clone(),
        response_types: response_types.clone(),
        scope: scope.clone(),
        client_id_issued_at: now_secs(),
    };
    if let Err(e) = state.store.put_client(rec) {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            &format!("storing client failed: {e}"),
        );
    }
    tracing::info!(client = %fingerprint(&client_id), "DCR registered client");
    (
        StatusCode::CREATED,
        Json(ClientInfo {
            client_id,
            client_secret,
            client_secret_expires_at: 0,
            client_id_issued_at: now_secs(),
            redirect_uris,
            grant_types,
            response_types,
            scope,
            token_endpoint_auth_method: auth_method,
            client_name: value
                .get("client_name")
                .and_then(|v| v.as_str())
                .map(|s| s.to_string()),
        }),
    )
        .into_response()
}

// ---------- authorize ----------

struct AuthorizeParams {
    client_id: String,
    redirect_uri: Option<String>,
    response_type: Option<String>,
    code_challenge: Option<String>,
    code_challenge_method: Option<String>,
    scope: Option<String>,
    state: Option<String>,
    resource: Option<String>,
}

fn params_from_map(m: &HashMap<String, String>) -> AuthorizeParams {
    AuthorizeParams {
        client_id: m.get("client_id").cloned().unwrap_or_default(),
        redirect_uri: m.get("redirect_uri").cloned(),
        response_type: m.get("response_type").cloned(),
        code_challenge: m.get("code_challenge").cloned(),
        code_challenge_method: m.get("code_challenge_method").cloned(),
        scope: m.get("scope").cloned(),
        state: m.get("state").cloned(),
        resource: m.get("resource").cloned(),
    }
}

/// Validate authorize params up front (contract A group: the authorize
/// endpoint itself answers >= 400; the suite does not follow the 303).
/// On success returns (client, redirect_uri, scopes).
fn validate_authorize(
    state: &OAuthState,
    p: &AuthorizeParams,
) -> Result<(ClientRecord, String, Vec<String>), Response> {
    let fail = |code: &str, desc: &str| {
        oauth_error(StatusCode::BAD_REQUEST, code, desc)
    };
    let client = match state.store.get_client(&p.client_id) {
        Some(c) => c,
        None => {
            return Err(fail("invalid_client", "Unknown client_id"));
        }
    };
    let redirect_uri = match &p.redirect_uri {
        Some(uri) => {
            if !client
                .redirect_uris
                .iter()
                .any(|r| redirect_uri_matches(uri, r))
            {
                return Err(fail(
                    "invalid_request",
                    "redirect_uri is not registered for this client",
                ));
            }
            uri.clone()
        }
        None => {
            if client.redirect_uris.len() == 1 {
                client.redirect_uris[0].clone()
            } else {
                return Err(fail(
                    "invalid_request",
                    "redirect_uri is required when the client has multiple registered URIs",
                ));
            }
        }
    };
    match &p.response_type {
        None => {
            return Err(fail("invalid_request", "response_type is required"));
        }
        Some(rt) if rt != "code" => {
            return Err(fail(
                "unsupported_response_type",
                "Only the authorization code flow is supported",
            ));
        }
        _ => {}
    }
    let challenge = match &p.code_challenge {
        Some(c) if !c.is_empty() => c.clone(),
        _ => {
            return Err(fail(
                "invalid_request",
                "code_challenge is required (PKCE S256)",
            ));
        }
    };
    match &p.code_challenge_method {
        Some(m) if m == "S256" => {}
        _ => {
            return Err(fail(
                "invalid_request",
                "code_challenge_method must be S256",
            ));
        }
    }
    let scopes = match &p.scope {
        Some(s) if !s.trim().is_empty() => parse_scopes(s),
        _ => {
            return Err(fail("invalid_scope", "scope must not be empty"));
        }
    };
    if let Err(r) = validate_scopes(state, &scopes) {
        return Err(r);
    }
    let _ = challenge;
    Ok((client, redirect_uri, scopes))
}

async fn authorize_get(
    State(state): State<Arc<OAuthState>>,
    connect_info: ConnectInfo<SocketAddr>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    authorize_impl(&state, client_ip(connect_info), params_from_map(&params)).await
}

async fn authorize_post(
    State(state): State<Arc<OAuthState>>,
    connect_info: ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let map: HashMap<String, String> =
        serde_urlencoded::from_bytes(&body).unwrap_or_default();
    authorize_impl(&state, client_ip(connect_info), params_from_map(&map)).await
}

async fn authorize_impl(
    state: &OAuthState,
    ip: String,
    params: AuthorizeParams,
) -> Response {
    if let Err(r) = rate_check(state, &format!("oauth:{ip}"), state.oauth_limit, OAUTH_WINDOW.as_secs()) {
        return r;
    }
    let (client, redirect_uri, scopes) = match validate_authorize(state, &params) {
        Ok(v) => v,
        Err(r) => return r,
    };
    let id = format!("code-{}", Uuid::new_v4());
    let rec = AuthRequestRecord {
        id: id.clone(),
        client_id: client.client_id,
        redirect_uri,
        code_challenge: params.code_challenge.unwrap_or_default(),
        state: params.state,
        resource: params.resource.unwrap_or_default(),
        scopes,
        expires_at: now_secs() + AUTH_REQUEST_TTL_SECS,
    };
    if let Err(e) = state.store.put_auth_request(rec) {
        return oauth_error(
            StatusCode::INTERNAL_SERVER_ERROR,
            "server_error",
            &format!("storing auth request failed: {e}"),
        );
    }
    (
        StatusCode::SEE_OTHER,
        [(header::LOCATION, format!("/admin/oauth/authorize?auth_request_id={id}"))],
    )
        .into_response()
}

// ---------- consent page + consent ----------

/// Escape text for interpolation into HTML text or a double-quoted
/// attribute value. The consent page renders attacker-controlled
/// values (the DCR client name, the redirect URI, the requested
/// scopes), so every interpolated value goes through this first;
/// the CSP (`default-src 'none'`) is defense in depth, not the fix
/// (OCR review 2026-12-08, Medium).
fn html_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn consent_csp(redirect_uri: &str) -> String {
    let mut csp = "default-src 'none'; form-action 'self'".to_string();
    if let Some(u) = parse_url(redirect_uri) {
        if is_loopback_host(&u.host) {
            let origin = match u.port {
                Some(p) => format!("{}://{}:{}", u.scheme, u.host, p),
                None => format!("{}://{}", u.scheme, u.host),
            };
            csp.push_str(&format!(" {origin}"));
        }
    }
    csp.push_str("; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'");
    csp
}

async fn consent_page(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    // Admin guard first (fail-closed).
    if !state.store.has_admin_account() {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "admin_setup_required",
            "No admin account has been set up",
        );
    }
    let Some(session) = validate_admin_session(&state.store, Some(&cookie_map(&headers))) else {
        return (
            StatusCode::UNAUTHORIZED,
            [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
            sign_in_html(),
        )
            .into_response();
    };
    let Some(id) = params.get("auth_request_id") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "auth_request_id is required",
        );
    };
    let Some(req) = state.store.get_auth_request(id) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Unknown or expired auth_request_id",
        );
    };
    let client = state
        .store
        .get_client(&req.client_id)
        .map(|c| c.client_name.unwrap_or_else(|| c.client_id.clone()))
        .unwrap_or_else(|| req.client_id.clone());
    let mut tag_boxes = String::new();
    let mut tags: Vec<String> = state.available_tags.iter().cloned().collect();
    tags.sort();
    for tag in &tags {
        let checked = if req.scopes.iter().any(|s| s == &format!("tag:{tag}")) {
            " checked"
        } else {
            ""
        };
        tag_boxes.push_str(&format!(
            "<label><input type=\"checkbox\" name=\"scopes\" value=\"tag:{}\"{checked}> tag:{}</label><br>\n",
            html_escape(tag),
            html_escape(tag)
        ));
    }
    let mut preset_boxes = String::new();
    let mut presets: Vec<String> = state.preset_names.iter().cloned().collect();
    presets.sort();
    for preset in &presets {
        let checked = if req
            .scopes
            .iter()
            .any(|s| s == &format!("preset:{preset}"))
        {
            " checked"
        } else {
            ""
        };
        preset_boxes.push_str(&format!(
            "<label><input type=\"checkbox\" name=\"scopes\" value=\"preset:{}\"{checked}> preset:{}</label><br>\n",
            html_escape(preset),
            html_escape(preset)
        ));
    }
    let scopes_display = req.scopes.join(" ");
    let html = format!(
        "<!doctype html><html><head><title>Approve access</title></head><body>\
        <h1>Approve access</h1>\
        <p>Client <b>{}</b> requests access to this gateway.</p>\
        <p>Redirect URI: <code>{}</code></p>\
        <p>Requested scopes: <code>{}</code></p>\
        <form method=\"post\" action=\"/admin/oauth/consent\">\
        <input type=\"hidden\" name=\"auth_request_id\" value=\"{}\">\
        <input type=\"hidden\" name=\"csrf_token\" value=\"{}\">\
        <h2>Tags</h2>{tag_boxes}<h2>Presets</h2>{preset_boxes}\
        <button type=\"submit\" name=\"action\" value=\"approve\">Approve</button> \
        <button type=\"submit\" name=\"action\" value=\"deny\">Deny</button>\
        </form></body></html>",
        html_escape(&client),
        html_escape(&req.redirect_uri),
        html_escape(&scopes_display),
        html_escape(&req.id),
        html_escape(&session.csrf_token)
    );
    (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8".to_string()),
            (
                header::CONTENT_SECURITY_POLICY,
                consent_csp(&req.redirect_uri),
            ),
        ],
        html,
    )
        .into_response()
}

/// Consent body: JSON or form; `scopes` may be a string or an array
/// (form checkboxes repeat the `scopes` key — collected by hand, since
/// a HashMap would drop all but one).
fn parse_consent_body(body: &[u8], content_type: Option<&str>) -> Option<Value> {
    if content_type.map(|c| c.contains("json")).unwrap_or(false) {
        return serde_json::from_slice(body).ok();
    }
    let text = String::from_utf8_lossy(body);
    let mut obj = json!({});
    let mut scopes: Vec<String> = Vec::new();
    for pair in text.split('&') {
        let Some((k, val)) = pair.split_once('=') else {
            continue;
        };
        let decoded = urlencoding_decode(val).ok()?;
        if k == "scopes" {
            scopes.push(decoded);
        } else {
            obj[k] = json!(decoded);
        }
    }
    if !scopes.is_empty() {
        obj["scopes"] = json!(scopes);
    }
    Some(obj)
}

fn urlencoding_decode(s: &str) -> Result<String, String> {
    let mut out = Vec::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => {
                let h = std::str::from_utf8(&bytes[i + 1..i + 3])
                    .map_err(|_| "bad percent-encoding".to_string())?;
                let b = u8::from_str_radix(h, 16).map_err(|_| "bad percent-encoding".to_string())?;
                out.push(b);
                i += 3;
            }
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "bad utf-8".to_string())
}

fn scopes_from_value(v: &Value) -> Vec<String> {
    match v.get("scopes") {
        Some(Value::String(s)) => parse_scopes(s),
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => Vec::new(),
    }
}

async fn consent_post(
    State(state): State<Arc<OAuthState>>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(connect_info);
    if let Err(r) = rate_check(&state, &format!("oauth:{ip}"), state.oauth_limit, OAUTH_WINDOW.as_secs()) {
        return r;
    }
    if !state.store.has_admin_account() {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "admin_setup_required",
            "No admin account has been set up",
        );
    }
    let Some(session) = validate_admin_session(&state.store, Some(&cookie_map(&headers))) else {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "admin_session_required",
            "A valid admin session is required",
        );
    };
    let ct = header_value(&headers, header::CONTENT_TYPE.as_str());
    let Some(value) = parse_consent_body(&body, ct.as_deref()) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Could not parse the consent body",
        );
    };
    let csrf = value
        .get("csrf_token")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    if !csrf_ok(&session, csrf) {
        return oauth_error(
            StatusCode::FORBIDDEN,
            "csrf_required",
            "A valid csrf_token is required",
        );
    }
    let auth_request_id = value
        .get("auth_request_id")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let Some(req) = state.store.get_auth_request(auth_request_id) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "Unknown or expired auth_request_id",
        );
    };
    let action = value
        .get("action")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let redirect_with = |query: &str| -> Response {
        let sep = if req.redirect_uri.contains('?') { "&" } else { "?" };
        (
            StatusCode::SEE_OTHER,
            [(
                header::LOCATION,
                format!("{}{}{}", req.redirect_uri, sep, query),
            )],
        )
            .into_response()
    };
    match action {
        "deny" => {
            state.store.delete_auth_request(auth_request_id);
            let mut q = "error=access_denied".to_string();
            if let Some(s) = &req.state {
                q.push_str(&format!("&state={s}"));
            }
            redirect_with(&q)
        }
        "approve" => {
            let granted = scopes_from_value(&value);
            if let Err(r) = validate_scopes(&state, &granted) {
                return r;
            }
            for s in &granted {
                if !req.scopes.contains(s) {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_scope",
                        "Granted scopes must be a subset of the requested scopes",
                    );
                }
            }
            let code = format!("code-{}", Uuid::new_v4());
            let rec = CodeRecord {
                code: code.clone(),
                client_id: req.client_id.clone(),
                redirect_uri: req.redirect_uri.clone(),
                resource: req.resource.clone(),
                scopes: granted,
                code_challenge: req.code_challenge.clone(),
                expires_at: now_secs() + AUTH_CODE_TTL_SECS,
            };
            if let Err(e) = state.store.put_code(rec) {
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &format!("storing code failed: {e}"),
                );
            }
            state.store.delete_auth_request(auth_request_id);
            let mut q = format!("code={code}");
            if let Some(s) = &req.state {
                q.push_str(&format!("&state={s}"));
            }
            redirect_with(&q)
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "action must be approve or deny",
        ),
    }
}

// ---------- token ----------

/// Authenticate a client (`client_secret_post`). Returns the client
/// record or an error response. Unknown client / missing or wrong
/// secret -> 400 `invalid_client`.
fn authenticate_client(
    state: &OAuthState,
    fields: &HashMap<String, String>,
) -> Result<ClientRecord, Response> {
    let fail = || {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client",
            "Client authentication failed",
        )
    };
    let Some(client_id) = fields.get("client_id") else {
        return Err(fail());
    };
    let Some(client) = state.store.get_client(client_id) else {
        return Err(fail());
    };
    match &client.client_secret {
        Some(secret) => {
            let presented = fields.get("client_secret").map(|s| s.as_str()).unwrap_or("");
            if !ct_eq(secret, presented) {
                return Err(fail());
            }
        }
        None => {}
    }
    Ok(client)
}

fn token_json(access_token: &str, refresh_token: &str, scope: &[String]) -> Value {
    json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": ACCESS_TOKEN_TTL_SECS,
        "scope": scope.join(" "),
        "refresh_token": refresh_token,
    })
}

fn new_access_token() -> (String, String) {
    let id = Uuid::new_v4().to_string();
    (format!("tk-{id}"), id)
}

fn new_refresh_token() -> String {
    format!("rf-{}", random_b64url(32))
}

/// Issue a brand-new family (code exchange): session + family + lookup.
fn issue_new_family(
    state: &OAuthState,
    client_id: &str,
    scopes: Vec<String>,
    resource: &str,
) -> Result<(String, String), String> {
    let (access_token, token_id) = new_access_token();
    let refresh_token = new_refresh_token();
    let family_id = format!("rf-{}", Uuid::new_v4());
    let now = now_secs();
    let session = SessionRecord {
        id: format!("sess-{token_id}"),
        client_id: client_id.to_string(),
        scopes: scopes.clone(),
        resource: resource.to_string(),
        expires_at: now + ACCESS_TOKEN_TTL_SECS,
        refresh_family_id: Some(family_id.clone()),
    };
    let family = FamilyRecord {
        family_id: family_id.clone(),
        client_id: client_id.to_string(),
        scope_ceiling: scopes,
        resource: resource.to_string(),
        current_token_digest: sha256_hex(&refresh_token),
        consumed_token_digests: Vec::new(),
        access_token_ids: vec![token_id],
        status: "active".to_string(),
        created_at: now,
        expires_at: now + REFRESH_FAMILY_TTL_SECS,
    };
    state.store.put_session(session)?;
    state.store.put_family(family)?;
    state
        .store
        .put_lookup(&sha256_hex(&refresh_token), &family_id)?;
    Ok((access_token, refresh_token))
}

/// Rotate a family (refresh grant). Returns the new token pair.
/// Old refresh becomes consumed; on replay the whole family is revoked
/// by the caller. `old_access_ids` are deleted only in RevokeOld mode.
fn rotate_family(
    state: &OAuthState,
    family: &FamilyRecord,
    old_refresh_token: &str,
    scopes: Vec<String>,
    rotation: RotationMode,
) -> Result<(String, String), String> {
    let (access_token, token_id) = new_access_token();
    let refresh_token = new_refresh_token();
    let now = now_secs();
    let old_access_ids = family.access_token_ids.clone();
    let mut updated = family.clone();
    updated.consumed_token_digests.push(sha256_hex(old_refresh_token));
    updated.current_token_digest = sha256_hex(&refresh_token);
    updated.scope_ceiling = scopes.clone();
    updated.access_token_ids = vec![token_id.clone()];
    if rotation == RotationMode::KeepOld {
        // PR-branch semantics: old access sessions stay until their TTL.
        updated.access_token_ids.extend(old_access_ids.iter().cloned());
    }
    let session = SessionRecord {
        id: format!("sess-{token_id}"),
        client_id: family.client_id.clone(),
        scopes,
        resource: family.resource.clone(),
        expires_at: now + ACCESS_TOKEN_TTL_SECS,
        refresh_family_id: Some(family.family_id.clone()),
    };
    state.store.put_session(session)?;
    state.store.put_family(updated)?;
    state
        .store
        .put_lookup(&sha256_hex(&refresh_token), &family.family_id)?;
    if rotation == RotationMode::RevokeOld {
        for id in &old_access_ids {
            state.store.delete_session(&format!("sess-{id}"));
        }
    }
    Ok((access_token, refresh_token))
}

async fn token(
    State(state): State<Arc<OAuthState>>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(connect_info);
    if let Err(r) = rate_check(&state, &format!("oauth:{ip}"), state.oauth_limit, OAUTH_WINDOW.as_secs()) {
        return r;
    }
    let ct = header_value(&headers, header::CONTENT_TYPE.as_str());
    let fields: HashMap<String, String> = if ct.map(|c| c.contains("json")).unwrap_or(false) {
        serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| {
                v.as_object().map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
            })
            .unwrap_or_default()
    } else {
        serde_urlencoded::from_bytes(&body).unwrap_or_default()
    };
    let client = match authenticate_client(&state, &fields) {
        Ok(c) => c,
        Err(r) => return r,
    };
    match fields.get("grant_type").map(|s| s.as_str()) {
        Some("authorization_code") => {
            let Some(code) = fields.get("code") else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "code is required",
                );
            };
            let Some(verifier) = fields.get("code_verifier") else {
                // Contract §4: missing verifier -> invalid_grant (the SDK
                // answers invalid_request; the contract wins).
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "code_verifier is required",
                );
            };
            let Some(code_rec) = state.store.get_code(code) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Unknown or expired authorization code",
                );
            };
            // PKCE is verified BEFORE the code is consumed: a failed
            // verifier does not burn the code.
            if !pkce_s256_matches(verifier, &code_rec.code_challenge) {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "code_verifier does not match code_challenge",
                );
            }
            if code_rec.client_id != client.client_id {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Authorization code was issued to a different client",
                );
            }
            let redirect_uri = fields.get("redirect_uri").map(|s| s.as_str()).unwrap_or("");
            if redirect_uri != code_rec.redirect_uri {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "redirect_uri does not match the authorization request",
                );
            }
            if let Some(resource) = fields.get("resource") {
                if resource != &code_rec.resource {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_target",
                        "resource does not match the authorization request",
                    );
                }
            }
            state.store.delete_code(code);
            let scopes = code_rec.scopes.clone();
            let resource = code_rec.resource.clone();
            match issue_new_family(&state, &client.client_id, scopes.clone(), &resource) {
                Ok((access_token, refresh_token)) => {
                    tracing::info!(
                        client = %fingerprint(&client.client_id),
                        access = %fingerprint(&access_token),
                        "code exchanged"
                    );
                    (StatusCode::OK, Json(token_json(&access_token, &refresh_token, &scopes)))
                        .into_response()
                }
                Err(e) => oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &format!("issuing tokens failed: {e}"),
                ),
            }
        }
        Some("refresh_token") => {
            let Some(refresh_token) = fields.get("refresh_token") else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    "refresh_token is required",
                );
            };
            let Some((family, current)) = state.store.lookup_refresh(refresh_token) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Unknown refresh token",
                );
            };
            if family.status != "active" {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Refresh family is revoked",
                );
            }
            if !current {
                // Replay of a consumed refresh token: revoke the whole
                // family, then invalid_grant (both branches agree).
                state.store.revoke_family(&family.family_id);
                tracing::info!(
                    family = %fingerprint(&family.family_id),
                    "refresh token replay detected, family revoked"
                );
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Refresh token replay detected",
                );
            }
            if family.client_id != client.client_id {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_grant",
                    "Refresh token was issued to a different client",
                );
            }
            let scopes = match fields.get("scope") {
                Some(s) => {
                    let requested = parse_scopes(s);
                    for r in &requested {
                        if !family.scope_ceiling.contains(r) {
                            return oauth_error(
                                StatusCode::BAD_REQUEST,
                                "invalid_scope",
                                "Requested scope exceeds the granted scope",
                            );
                        }
                    }
                    requested
                }
                None => family.scope_ceiling.clone(),
            };
            if let Some(resource) = fields.get("resource") {
                if resource != &family.resource {
                    return oauth_error(
                        StatusCode::BAD_REQUEST,
                        "invalid_target",
                        "resource does not match the refresh family",
                    );
                }
            }
            match rotate_family(&state, &family, refresh_token, scopes.clone(), state.rotation) {
                Ok((access_token, new_refresh)) => {
                    tracing::info!(
                        client = %fingerprint(&client.client_id),
                        access = %fingerprint(&access_token),
                        "refresh rotated"
                    );
                    (StatusCode::OK, Json(token_json(&access_token, &new_refresh, &scopes)))
                        .into_response()
                }
                Err(e) => oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    &format!("rotating tokens failed: {e}"),
                ),
            }
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "grant_type must be authorization_code or refresh_token",
        ),
    }
}

// ---------- revoke ----------

async fn revoke(
    State(state): State<Arc<OAuthState>>,
    connect_info: ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let ip = client_ip(connect_info);
    if let Err(r) = rate_check(&state, &format!("oauth:{ip}"), state.oauth_limit, OAUTH_WINDOW.as_secs()) {
        return r;
    }
    let ct = header_value(&headers, header::CONTENT_TYPE.as_str());
    let fields: HashMap<String, String> = if ct.map(|c| c.contains("json")).unwrap_or(false) {
        serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| {
                v.as_object().map(|o| {
                    o.iter()
                        .filter_map(|(k, v)| v.as_str().map(|s| (k.clone(), s.to_string())))
                        .collect()
                })
            })
            .unwrap_or_default()
    } else {
        serde_urlencoded::from_bytes(&body).unwrap_or_default()
    };
    let client = match authenticate_client(&state, &fields) {
        Ok(c) => c,
        Err(r) => return r,
    };
    let Some(token) = fields.get("token") else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            "token is required",
        );
    };
    let hint = fields.get("token_type_hint").map(|s| s.as_str());
    // RFC 7009 §2.1: unknown tokens still answer 200 (no disclosure).
    if hint == Some("refresh_token") || token.starts_with("rf-") {
        if let Some((family, _)) = state.store.lookup_refresh(token) {
            if family.client_id == client.client_id {
                state.store.revoke_family(&family.family_id);
            }
        }
    } else if token.starts_with("tk-") {
        let token_id = token.trim_start_matches("tk-");
        let session_id = format!("sess-{token_id}");
        if let Some(session) = state.store.get_session(&session_id) {
            if session.client_id == client.client_id {
                state.store.delete_session(&session_id);
            }
        }
    } else {
        // Unknown shape: try both lookups, silently.
        if let Some((family, _)) = state.store.lookup_refresh(token) {
            if family.client_id == client.client_id {
                state.store.revoke_family(&family.family_id);
            }
        }
    }
    (StatusCode::OK, Json(json!({}))).into_response()
}

// ---------- admin session ----------

async fn admin_login(
    State(state): State<Arc<OAuthState>>,
    connect_info: ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    let ip = client_ip(connect_info);
    let Ok(value) = serde_json::from_slice::<Value>(&body) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "admin_login_request_invalid",
            "Request body must be valid JSON",
        );
    };
    let username = value
        .get("username")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    let password = value
        .get("password")
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .to_string();
    if username.is_empty() || password.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "admin_login_request_invalid",
            "username and password are required",
        );
    }
    let fail_key = format!("admin_login_fail:{ip}:{username}");
    // Only failures consume the bucket: check the count, record on
    // failure, clear on success.
    if state.rate_limiter.count(&fail_key, ADMIN_LOGIN_FAIL_WINDOW)
        >= ADMIN_LOGIN_FAIL_LIMIT
    {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "admin_login_rate_limited",
            "Too many failed login attempts",
        );
    }
    let Some(account) = state.store.get_admin_account(&username) else {
        state.rate_limiter.record(&fail_key);
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "admin_login_failed",
            "Invalid username or password",
        );
    };
    if !verify_password(&password, &account.password_hash) {
        state.rate_limiter.record(&fail_key);
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "admin_login_failed",
            "Invalid username or password",
        );
    }
    state.rate_limiter.clear(&fail_key);
    let (session, token) = match create_admin_session(&state.store, &account.id) {
        Ok(v) => v,
        Err(e) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                &format!("creating admin session failed: {e}"),
            );
        }
    };
    (
        StatusCode::OK,
        [(
            header::SET_COOKIE,
            set_cookie_value(&token, session.expires_at, false),
        )],
        Json(json!({
            "authenticated": true,
            "account": {
                "id": account.id,
                "username": account.username,
                "role": account.role,
            },
            "csrfToken": session.csrf_token,
            "expiresAt": iso8601(session.expires_at),
        })),
    )
        .into_response()
}

async fn admin_session_info(
    State(state): State<Arc<OAuthState>>,
    headers: HeaderMap,
) -> Response {
    let Some(session) = validate_admin_session(&state.store, Some(&cookie_map(&headers))) else {
        return (StatusCode::OK, Json(json!({ "authenticated": false }))).into_response();
    };
    let account = state
        .store
        .get_admin_account_by_id(&session.account_id);
    (
        StatusCode::OK,
        Json(json!({
            "authenticated": true,
            "account": {
                "id": session.account_id,
                "username": account.as_ref().map(|a| a.username.clone()),
                "role": account.as_ref().map(|a| a.role.clone()),
            },
            "csrfToken": session.csrf_token,
            "expiresAt": iso8601(session.expires_at),
        })),
    )
        .into_response()
}

// ---------- router ----------

pub fn oauth_router(state: Arc<OAuthState>) -> Router {
    Router::new()
        .route(
            "/.well-known/oauth-authorization-server",
            get(discovery),
        )
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource),
        )
        .route("/register", post(register))
        .route("/authorize", get(authorize_get).post(authorize_post))
        .route("/oauth/authorize", get(authorize_get).post(authorize_post))
        .route("/admin/oauth/authorize", get(consent_page))
        .route("/admin/oauth/consent", post(consent_post))
        .route("/token", post(token))
        .route("/revoke", post(revoke))
        .route("/admin/api/session/login", post(admin_login))
        .route("/admin/api/session", get(admin_session_info))
        .with_state(state)
}

/// Ensure an admin account exists at startup. Prefers the password
/// file (test config); otherwise auto-bootstraps a random operator
/// password into `<data-dir>/admin-bootstrap.json` (0600) and returns
/// that path. Returns Ok(None) when the account already existed.
pub fn ensure_admin_account(
    store: &Store,
    data_dir: &std::path::Path,
    password_file: Option<&std::path::Path>,
) -> Result<Option<std::path::PathBuf>, String> {
    if let Some(path) = password_file {
        if seed_admin_from_file(store, path)? {
            tracing::info!("admin account seeded from password file");
            return Ok(None);
        }
        // A configured-but-unreadable password file must not fail
        // silently: the operator believes their password is in effect
        // while the gateway would bootstrap a random one instead
        // (OCR review 2026-12-08, Low). Warn loudly and fall through
        // to the bootstrap below.
        tracing::warn!(
            file = %path.display(),
            "admin password file configured but unreadable; falling back to random bootstrap password"
        );
    }
    if store.has_admin_account() {
        return Ok(None);
    }
    let path = bootstrap_admin(store, data_dir)?;
    tracing::info!(
        "admin account bootstrapped; credentials are in the bootstrap file (path only, no values logged)"
    );
    Ok(Some(path))
}
