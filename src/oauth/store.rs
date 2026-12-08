//! File-backed OAuth record store (family semantics, 1MCP-shaped).
//!
//! Layout under the data dir (dir mode 700, files 600, tmp+rename writes):
//! - `clients/<client_id>.json` — DCR records
//! - `codes/<code>.json` — authorization codes (60 s, single-use)
//! - `auth_requests/<id>.json` — authorize requests awaiting consent (10 min)
//! - `sessions/sess-<tokenId>.json` — access-token sessions
//! - `families/refresh_family_<familyId>.json` — refresh families
//! - `lookups/refresh_lookup_<sha256(refresh)>.json` — digest -> family
//! - `admin/admin.json` — admin accounts + admin sessions
//!
//! All records are held in memory (write-through) behind one mutex; the
//! disk files are the source of truth at startup. Mutations take the lock,
//! update memory, then write the file, so a crash can only lose the very
//! last unflushed write (atomic rename keeps partial files out).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use super::crypto::{ct_eq, fingerprint, sha256_hex};

pub const ACCESS_TOKEN_TTL_SECS: u64 = 3600; // 1 hour (OCR review 2026-12-08 #5, general's call 2026-12-08: short token + refresh rotation; production :8003 keeps ~100y as historical legacy, the public tree does not follow it)
pub const REFRESH_FAMILY_TTL_SECS: u64 = 3_153_600_000; // refresh tokens are long-lived by design; compromise is handled by rotation + replay detection + family revocation, not by expiry
pub const AUTH_CODE_TTL_SECS: u64 = 60;
pub const AUTH_REQUEST_TTL_SECS: u64 = 600;
pub const ADMIN_SESSION_TTL_SECS: u64 = 86_400; // 24 h

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientRecord {
    pub client_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret: Option<String>,
    pub client_secret_expires_at: u64,
    pub redirect_uris: Vec<String>,
    #[serde(default)]
    pub grant_types: Vec<String>,
    #[serde(default)]
    pub response_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    pub client_id_issued_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CodeRecord {
    pub code: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub resource: String,
    pub scopes: Vec<String>,
    pub code_challenge: String,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuthRequestRecord {
    pub id: String,
    pub client_id: String,
    pub redirect_uri: String,
    pub code_challenge: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<String>,
    pub resource: String,
    pub scopes: Vec<String>,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionRecord {
    pub id: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    pub resource: String,
    pub expires_at: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_family_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FamilyRecord {
    pub family_id: String,
    pub client_id: String,
    pub scope_ceiling: Vec<String>,
    pub resource: String,
    pub current_token_digest: String,
    #[serde(default)]
    pub consumed_token_digests: Vec<String>,
    #[serde(default)]
    pub access_token_ids: Vec<String>,
    pub status: String, // "active" | "revoked"
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LookupRecord {
    pub family_id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminAccount {
    pub id: String,
    pub username: String,
    pub role: String,
    pub password_hash: String, // scrypt PHC string, never a clear password
    pub created_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminSession {
    pub id: String,
    pub account_id: String,
    pub token_hash: String, // sha256 hex of the session token
    pub csrf_token: String,
    pub created_at: u64,
    pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
struct AdminFile {
    #[serde(default)]
    accounts: Vec<AdminAccount>,
    #[serde(default)]
    sessions: Vec<AdminSession>,
}

/// Rotation semantics (the prototype fork; decided by the general via the
/// Decision Router after both prototypes run — see SPEC §3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RotationMode {
    /// Production 1MCP: refresh success deletes all pre-rotation access
    /// sessions of the family.
    RevokeOld,
    /// PR branch c1473a2b: normal rotation leaves old access sessions
    /// valid until their own TTL.
    KeepOld,
}

impl RotationMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s {
            "revoke-old" => Ok(RotationMode::RevokeOld),
            "keep-old" => Ok(RotationMode::KeepOld),
            other => Err(format!(
                "unknown --refresh-rotation {other:?} (want revoke-old|keep-old)"
            )),
        }
    }
}

struct StoreInner {
    clients: HashMap<String, ClientRecord>,
    codes: HashMap<String, CodeRecord>,
    auth_requests: HashMap<String, AuthRequestRecord>,
    sessions: HashMap<String, SessionRecord>,
    families: HashMap<String, FamilyRecord>,
    lookups: HashMap<String, LookupRecord>, // sha256(refresh) -> family
    admin: AdminFile,
}

pub struct Store {
    dir: PathBuf,
    inner: Mutex<StoreInner>,
}

fn read_dir_records<T: for<'de> Deserialize<'de>>(dir: &Path) -> HashMap<String, T> {
    let mut out = HashMap::new();
    let Ok(rd) = fs::read_dir(dir) else {
        return out;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(rec) = serde_json::from_str::<T>(&text) else {
            continue;
        };
        if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
            out.insert(stem.to_string(), rec);
        }
    }
    out
}

impl Store {
    pub fn open(dir: &Path) -> Result<Self, String> {
        for sub in [
            "clients",
            "codes",
            "auth_requests",
            "sessions",
            "families",
            "lookups",
            "admin",
        ] {
            let d = dir.join(sub);
            fs::create_dir_all(&d).map_err(|e| format!("create {}: {e}", d.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(&d, fs::Permissions::from_mode(0o700));
            }
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let admin: AdminFile = match fs::read_to_string(dir.join("admin/admin.json")) {
            Ok(text) => serde_json::from_str(&text).unwrap_or_default(),
            Err(_) => AdminFile::default(),
        };
        let inner = StoreInner {
            clients: read_dir_records(&dir.join("clients")),
            codes: read_dir_records(&dir.join("codes")),
            auth_requests: read_dir_records(&dir.join("auth_requests")),
            sessions: read_dir_records(&dir.join("sessions")),
            families: read_dir_records(&dir.join("families")),
            lookups: read_dir_records(&dir.join("lookups")),
            admin,
        };
        Ok(Store {
            dir: dir.to_path_buf(),
            inner: Mutex::new(inner),
        })
    }

    fn write_file(&self, sub: &str, name: &str, value: &impl Serialize) -> Result<(), String> {
        let dir = self.dir.join(sub);
        let text = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
        let tmp = dir.join(format!(".{name}.tmp-{}", std::process::id()));
        let final_path = dir.join(format!("{name}.json"));
        fs::write(&tmp, text).map_err(|e| format!("write {}: {e}", tmp.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        fs::rename(&tmp, &final_path)
            .map_err(|e| format!("rename {} -> {}: {e}", tmp.display(), final_path.display()))?;
        Ok(())
    }

    fn delete_file(&self, sub: &str, name: &str) {
        let _ = fs::remove_file(self.dir.join(sub).join(format!("{name}.json")));
    }

    // ---- clients ---------------------------------------------------
    pub fn put_client(&self, rec: ClientRecord) -> Result<(), String> {
        self.write_file("clients", &rec.client_id, &rec)?;
        self.inner
            .lock()
            .map_err(|e| e.to_string())?
            .clients
            .insert(rec.client_id.clone(), rec);
        Ok(())
    }

    pub fn get_client(&self, client_id: &str) -> Option<ClientRecord> {
        self.inner
            .lock()
            .ok()?
            .clients
            .get(client_id)
            .cloned()
    }

    // ---- authorization codes ---------------------------------------
    pub fn put_code(&self, rec: CodeRecord) -> Result<(), String> {
        self.write_file("codes", &rec.code, &rec)?;
        self.inner
            .lock()
            .map_err(|e| e.to_string())?
            .codes
            .insert(rec.code.clone(), rec);
        Ok(())
    }

    pub fn get_code(&self, code: &str) -> Option<CodeRecord> {
        let rec = self.inner.lock().ok()?.codes.get(code).cloned()?;
        if rec.expires_at <= now_secs() {
            return None;
        }
        Some(rec)
    }

    pub fn delete_code(&self, code: &str) {
        self.delete_file("codes", code);
        if let Ok(mut inner) = self.inner.lock() {
            inner.codes.remove(code);
        }
    }

    // ---- authorization requests (consent) --------------------------
    pub fn put_auth_request(&self, rec: AuthRequestRecord) -> Result<(), String> {
        self.write_file("auth_requests", &rec.id, &rec)?;
        self.inner
            .lock()
            .map_err(|e| e.to_string())?
            .auth_requests
            .insert(rec.id.clone(), rec);
        Ok(())
    }

    pub fn get_auth_request(&self, id: &str) -> Option<AuthRequestRecord> {
        let rec = self
            .inner
            .lock()
            .ok()?
            .auth_requests
            .get(id)
            .cloned()?;
        if rec.expires_at <= now_secs() {
            return None;
        }
        Some(rec)
    }

    pub fn delete_auth_request(&self, id: &str) {
        self.delete_file("auth_requests", id);
        if let Ok(mut inner) = self.inner.lock() {
            inner.auth_requests.remove(id);
        }
    }

    // ---- access-token sessions -------------------------------------
    pub fn put_session(&self, rec: SessionRecord) -> Result<(), String> {
        self.write_file("sessions", &rec.id, &rec)?;
        self.inner
            .lock()
            .map_err(|e| e.to_string())?
            .sessions
            .insert(rec.id.clone(), rec);
        Ok(())
    }

    pub fn get_session(&self, id: &str) -> Option<SessionRecord> {
        let rec = self.inner.lock().ok()?.sessions.get(id).cloned()?;
        if rec.expires_at <= now_secs() {
            return None;
        }
        Some(rec)
    }

    pub fn delete_session(&self, id: &str) {
        self.delete_file("sessions", id);
        if let Ok(mut inner) = self.inner.lock() {
            inner.sessions.remove(id);
        }
    }

    /// Delete expired authorization codes, auth requests, and access
    /// sessions (files + map entries). Returns the counts removed.
    /// Without this, expired records accumulate in memory and on disk
    /// forever: codes and auth requests are only deleted on their
    /// success path, and sessions only on explicit revocation
    /// (OCR review 2026-12-08, Low). Called periodically from main.
    pub fn sweep_expired(&self) -> (usize, usize, usize) {
        let now = now_secs();
        let (codes, requests, sessions) = match self.inner.lock() {
            Ok(inner) => (
                inner
                    .codes
                    .values()
                    .filter(|r| r.expires_at <= now)
                    .map(|r| r.code.clone())
                    .collect::<Vec<_>>(),
                inner
                    .auth_requests
                    .values()
                    .filter(|r| r.expires_at <= now)
                    .map(|r| r.id.clone())
                    .collect::<Vec<_>>(),
                inner
                    .sessions
                    .values()
                    .filter(|r| r.expires_at <= now)
                    .map(|r| r.id.clone())
                    .collect::<Vec<_>>(),
            ),
            Err(_) => return (0, 0, 0),
        };
        let (nc, nr, ns) = (codes.len(), requests.len(), sessions.len());
        for id in codes {
            self.delete_code(&id);
        }
        for id in requests {
            self.delete_auth_request(&id);
        }
        for id in sessions {
            self.delete_session(&id);
        }
        (nc, nr, ns)
    }

    // ---- refresh families ------------------------------------------
    pub fn put_family(&self, rec: FamilyRecord) -> Result<(), String> {
        self.write_file("families", &rec.family_id, &rec)?;
        self.inner
            .lock()
            .map_err(|e| e.to_string())?
            .families
            .insert(rec.family_id.clone(), rec);
        Ok(())
    }

    pub fn get_family(&self, family_id: &str) -> Option<FamilyRecord> {
        self.inner
            .lock()
            .ok()?
            .families
            .get(family_id)
            .cloned()
    }

    /// Look a refresh token up by its digest. Returns the family and
    /// whether the digest is the family's current token (vs consumed).
    pub fn lookup_refresh(&self, refresh_token: &str) -> Option<(FamilyRecord, bool)> {
        let digest = sha256_hex(refresh_token);
        let inner = self.inner.lock().ok()?;
        let lookup = inner.lookups.get(&digest)?;
        let fam = inner.families.get(&lookup.family_id)?.clone();
        if fam.status != "active" {
            return Some((fam, false));
        }
        let current = fam.current_token_digest == digest;
        Some((fam, current))
    }

    pub fn put_lookup(&self, digest: &str, family_id: &str) -> Result<(), String> {
        let rec = LookupRecord {
            family_id: family_id.to_string(),
        };
        let name = format!("refresh_lookup_{digest}");
        self.write_file("lookups", &name, &rec)?;
        self.inner
            .lock()
            .map_err(|e| e.to_string())?
            .lookups
            .insert(digest.to_string(), rec);
        Ok(())
    }

    /// Revoke a whole family: delete all its access sessions, its lookup
    /// files (current + consumed digests) and the family file itself.
    /// Used on refresh-token revocation and on replay detection.
    pub fn revoke_family(&self, family_id: &str) {
        let fam = match self.get_family(family_id) {
            Some(f) => f,
            None => return,
        };
        for token_id in &fam.access_token_ids {
            // Session records are keyed `sess-{token_id}`; deleting by
            // the bare token id silently no-ops (OCR review 2026-12-08,
            // Low). The family-status check still rejects the tokens,
            // but the dead records would otherwise linger forever.
            self.delete_session(&format!("sess-{token_id}"));
        }
        let mut digests = fam.consumed_token_digests.clone();
        digests.push(fam.current_token_digest.clone());
        for d in &digests {
            self.delete_file("lookups", &format!("refresh_lookup_{d}"));
        }
        self.delete_file("families", family_id);
        if let Ok(mut inner) = self.inner.lock() {
            inner.families.remove(family_id);
            for d in &digests {
                inner.lookups.remove(d);
            }
        }
        tracing::info!(family = %fingerprint(family_id), "refresh family revoked");
    }

    // ---- admin -----------------------------------------------------
    pub fn get_admin_account(&self, username: &str) -> Option<AdminAccount> {
        self.inner
            .lock()
            .ok()?
            .admin
            .accounts
            .iter()
            .find(|a| a.username == username)
            .cloned()
    }

    pub fn get_admin_account_by_id(&self, id: &str) -> Option<AdminAccount> {
        self.inner
            .lock()
            .ok()?
            .admin
            .accounts
            .iter()
            .find(|a| a.id == id)
            .cloned()
    }

    pub fn has_admin_account(&self) -> bool {
        self.inner
            .lock()
            .map(|i| !i.admin.accounts.is_empty())
            .unwrap_or(false)
    }

    fn save_admin(&self) -> Result<(), String> {
        let inner = self.inner.lock().map_err(|e| e.to_string())?;
        self.write_file("admin", "admin", &inner.admin)
    }

    pub fn put_admin_account(&self, rec: AdminAccount) -> Result<(), String> {
        {
            let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
            if let Some(slot) = inner
                .admin
                .accounts
                .iter_mut()
                .find(|a| a.username == rec.username)
            {
                *slot = rec.clone();
            } else {
                inner.admin.accounts.push(rec);
            }
        }
        self.save_admin()
    }

    pub fn put_admin_session(&self, rec: AdminSession) -> Result<(), String> {
        {
            let mut inner = self.inner.lock().map_err(|e| e.to_string())?;
            inner.admin.sessions.push(rec);
        }
        self.save_admin()
    }

    pub fn get_admin_session(&self, token: &str) -> Option<AdminSession> {
        let hash = sha256_hex(token);
        let rec = self
            .inner
            .lock()
            .ok()?
            .admin
            .sessions
            .iter()
            // Constant-time comparison, like every other secret/digest
            // comparison in this crate (OCR review 2026-12-08, Low).
            .find(|s| ct_eq(&s.token_hash, &hash))
            .cloned()?;
        if rec.expires_at <= now_secs() {
            return None;
        }
        Some(rec)
    }

    pub fn delete_admin_session(&self, token: &str) {
        let hash = sha256_hex(token);
        {
            let mut inner = match self.inner.lock() {
                Ok(i) => i,
                Err(_) => return,
            };
            inner.admin.sessions.retain(|s| s.token_hash != hash);
        }
        let _ = self.save_admin();
    }
}
