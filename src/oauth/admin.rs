//! Admin identity: operator account, admin session + CSRF guard.
//!
//! Mirrors 1MCP (`adminIdentityService.ts`, `operatorConsentRoutes.ts`,
//! `adminRoutes.ts`):
//! - Cookie `1mcp_admin_session`, HttpOnly, SameSite=Strict, Path=/admin,
//!   Secure only on https (local test instances are plain http, so no
//!   Secure flag). Session token is 32 random bytes base64url, stored
//!   only as a SHA-256 hash; CSRF token is 32 random bytes base64url
//!   stored per session; CSRF comparison is timing-safe.
//! - Login: `POST /admin/api/session/login` JSON `{username, password}`
//!   -> 200 `{authenticated, account, csrfToken, expiresAt}` + Set-Cookie.
//! - Guard: no admin account -> 403 `admin_setup_required`; no/invalid
//!   session on GET -> 401 HTML "Sign in to approve access" (link to
//!   `/admin`); on consent POST, missing/invalid `csrf_token` in the body
//!   -> 403 `csrf_required`.
//!
//! Seeding (CONTRACT §7.2, general's 2026-12-06 11:05 ruling): the test
//! admin account comes from a config file
//! (`tests/.oauth-test-admin.json`, mode 600, test instances only).
//! The file's *path* is the only thing ever recorded or logged; its
//! value is never printed, never sent in chat, never copied across
//! machines. When the file is absent and no admin account exists yet,
//! a random operator password is generated and written to
//! `<data-dir>/admin-bootstrap.json` (0600).

use std::path::Path;

use axum::http::header;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::crypto::{
    ct_eq, hash_password, random_b64url_32, sha256_hex, verify_password,
};
use super::store::{now_secs, AdminAccount, AdminSession, Store, ADMIN_SESSION_TTL_SECS};

pub const ADMIN_COOKIE: &str = "1mcp_admin_session";
pub const ADMIN_USERNAME: &str = "operator";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminPasswordFile {
    pub username: Option<String>,
    pub password: String,
}

/// Seed the operator account from the password file when it exists.
/// Idempotent: re-running with the same file leaves the account as-is
/// (updates the hash if the file's password changed — operator rotation).
pub fn seed_admin_from_file(store: &Store, path: &Path) -> Result<bool, String> {
    let text = match std::fs::read_to_string(path) {
        Ok(t) => t,
        Err(_) => return Ok(false),
    };
    let parsed: AdminPasswordFile =
        serde_json::from_str(text.trim()).map_err(|e| format!("admin password file: {e}"))?;
    let username = parsed.username.unwrap_or_else(|| ADMIN_USERNAME.to_string());
    let hash = hash_password(&parsed.password)?;
    let existing = store.get_admin_account(&username);
    match existing {
        Some(acc) if verify_password(&parsed.password, &acc.password_hash) => Ok(true),
        Some(mut acc) => {
            acc.password_hash = hash;
            store.put_admin_account(acc)?;
            Ok(true)
        }
        None => {
            let acc = AdminAccount {
                id: format!("admin-{}", Uuid::new_v4()),
                username,
                role: "operator".to_string(),
                password_hash: hash,
                created_at: now_secs(),
            };
            store.put_admin_account(acc)?;
            Ok(true)
        }
    }
}

/// First-boot fallback: no password file and no admin account yet.
/// Generates a random operator password, writes it (0600) to
/// `<data-dir>/admin-bootstrap.json`, creates the account, and returns
/// the bootstrap file path (the path is the only thing to record).
pub fn bootstrap_admin(store: &Store, data_dir: &Path) -> Result<std::path::PathBuf, String> {
    let password = random_b64url_32();
    let path = data_dir.join("admin-bootstrap.json");
    let content = serde_json::to_string_pretty(&AdminPasswordFile {
        username: Some(ADMIN_USERNAME.to_string()),
        password: password.clone(),
    })
    .map_err(|e| e.to_string())?;
    std::fs::write(&path, content).map_err(|e| format!("write bootstrap: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
    }
    let hash = hash_password(&password)?;
    store.put_admin_account(AdminAccount {
        id: format!("admin-{}", Uuid::new_v4()),
        username: ADMIN_USERNAME.to_string(),
        role: "operator".to_string(),
        password_hash: hash,
        created_at: now_secs(),
    })?;
    Ok(path)
}

/// Create a fresh admin session (login success). Returns the session
/// record plus the raw session token (only the caller ever sees it, in
/// the Set-Cookie header — it is never logged).
pub fn create_admin_session(store: &Store, account_id: &str) -> Result<(AdminSession, String), String> {
    let token = random_b64url_32();
    let csrf = random_b64url_32();
    let now = now_secs();
    let rec = AdminSession {
        id: format!("admin-sess-{}", Uuid::new_v4()),
        account_id: account_id.to_string(),
        token_hash: sha256_hex(&token),
        csrf_token: csrf,
        created_at: now,
        expires_at: now + ADMIN_SESSION_TTL_SECS,
    };
    store.put_admin_session(rec.clone())?;
    Ok((rec, token))
}

/// Read the admin session token from a Cookie header value.
pub fn session_token_from_cookie(cookie_header: Option<&str>) -> Option<String> {
    let header = cookie_header?;
    for part in header.split(';') {
        let part = part.trim();
        if let Some(v) = part.strip_prefix(&format!("{ADMIN_COOKIE}=")) {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// Validate the admin session cookie; returns the live session or None.
pub fn validate_admin_session(store: &Store, cookie_header: Option<&str>) -> Option<AdminSession> {
    let token = session_token_from_cookie(cookie_header)?;
    store.get_admin_session(&token)
}

/// Build the Set-Cookie value for an admin session. `secure` is true
/// only when the runtime external URL is https (plain-http test
/// instances must NOT set Secure, or the browser drops the cookie).
pub fn set_cookie_value(token: &str, expires_at: u64, secure: bool) -> String {
    let expires = http_date(expires_at);
    let mut v = format!(
        "{ADMIN_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/admin; Expires={expires}"
    );
    if secure {
        v.push_str("; Secure");
    }
    v
}

/// Format a unix timestamp as an IMF-fixdate (RFC 7231) for Expires.
pub fn http_date(unix_secs: u64) -> String {
    // Days since epoch -> civil date (Howard Hinnant's algorithm).
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    let weekday = (days + 4).rem_euclid(7); // 1970-01-01 was Thursday
    const WD: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MO: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    format!(
        "{}, {:02} {} {} {:02}:{:02}:{:02} GMT",
        WD[weekday as usize],
        d,
        MO[(m - 1) as usize],
        y,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// ISO-8601 UTC timestamp for `expiresAt` in login responses.
pub fn iso8601(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs = unix_secs % 86_400;
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.000Z",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60
    )
}

/// Timing-safe CSRF check for the consent POST.
pub fn csrf_ok(session: &AdminSession, presented: &str) -> bool {
    !presented.is_empty() && ct_eq(&session.csrf_token, presented)
}

/// The 401 HTML body for "Sign in to approve access" (no session on a
/// guarded GET). Mirrors the 1MCP copy.
pub fn sign_in_html() -> String {
    "<!doctype html><html><head><title>Sign in to approve access</title></head><body><h1>Sign in to approve access</h1><p><a href=\"/admin\">Sign in to 1MCP</a> to continue.</p></body></html>"
        .to_string()
}

/// Extract a single header value (case-insensitive) from axum headers.
pub fn header_value(headers: &axum::http::HeaderMap, name: &str) -> Option<String> {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string())
}

/// Parse the Cookie header into a map.
pub fn cookie_map(headers: &axum::http::HeaderMap) -> String {
    headers
        .get(header::COOKIE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string()
}
