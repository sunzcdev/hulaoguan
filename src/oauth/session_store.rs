//! Stage-4 MCP session store (A line, Zhang Fei).
//!
//! Implements the tower-mcp [`SessionStore`] trait with a write-through
//! in-memory map plus a per-session journal file, so the live session
//! count, the TTL sweep and the (b)回收 path all share one source of truth.
//!
//! Journal layout (SPEC §3, general-approved): one file per session under
//! `<oauth-data-dir>/mcp-sessions/<sessionId>.json`:
//!
//! ```json
//! {"record": <tower-mcp SessionRecord verbatim>,
//!  "family": {"client_id": "...", "granted_tags": [...],
//!             "preset": "gbrain-memory", "auth_method": "tailscale",
//!             "transport": "streamable-http"}}
//! ```
//!
//! The `record` layer is written by the transport (create/save/delete);
//! the `family` layer is merged in by the family-note middleware after a
//! successful `initialize` (it is the only place that sees both the
//! authenticated `AuthInfo` and the `?preset=` value). `save()` preserves
//! an already-noted family, so the touch-on-every-request rewrite does
//! not drop it.
//!
//! Design decisions (SPEC §6):
//! - The capacity count is the live registry size (`len()`), not a
//!   separate increment-only counter. 1MCP's counter leaks in production
//!   (reserve on getOwner, release only on cleanupOwner; 2026-11-24 flood
//!   investigation: ~5 h to fill 1024, cleared only by watchdog restart).
//!   A live count cannot leak that way: DELETE and the TTL sweep remove
//!   the record, and the count falls with it.
//! - Sessions do not survive a restart: `open()` clears any residual
//!   journal files and logs how many it removed (design §5.4: restart
//!   clears, clients re-initialize).
//! - Files are 600, dirs 700, tmp+rename atomic writes — same rules as
//!   the OAuth store (`src/oauth/store.rs`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::RwLock;

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tower_mcp::session_store::{Result, SessionRecord, SessionStore, SessionStoreError};

/// Subscription-owner slot limit, mirroring 1MCP's
/// `MAX_SUBSCRIPTION_OWNERS = 1024` (fork
/// `src/core/server/sessionAdmission.ts`). Written as a constant, not a
/// knob — the limit is part of the behaviour contract, not a tuning dial.
pub const MAX_SESSIONS: usize = 1024;

/// Default idle-session TTL in seconds (30 minutes), mirroring
/// tower-mcp's `DEFAULT_SESSION_TTL` and design §5.4.
pub const DEFAULT_SESSION_TTL_SECS: u64 = 1800;

/// Default cleanup sweep interval in seconds, mirroring tower-mcp's
/// `DEFAULT_CLEANUP_INTERVAL` (60 s).
pub const DEFAULT_SESSION_CLEANUP_INTERVAL_SECS: u64 = 60;

/// Family (gateway-side) session metadata: the design §5.4 record fields
/// that tower-mcp's `SessionRecord` does not carry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionFamily {
    /// `AuthInfo.client_id` (Bearer: ticket client_id; Tailscale: mapped
    /// client_id; `--no-auth`: `"anonymous"`).
    pub client_id: String,
    /// Tags granted to this session's identity at initialize time.
    pub granted_tags: Vec<String>,
    /// `?preset=` value at initialize time (`""` = default preset).
    pub preset: String,
    /// `AuthInfo.auth_method`: `"bearer"` / `"tailscale"` / `"none"`.
    pub auth_method: String,
    /// Always `"streamable-http"` for this transport.
    pub transport: String,
}

/// One journal entry: the framework record plus the optional family layer.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct JournalEntry {
    record: SessionRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    family: Option<SessionFamily>,
}

/// Write-through journal session store.
///
/// The in-memory map is authoritative; the journal files mirror it for
///对照与排障 (and for the admission water-level check). All mutations
/// take the write lock, so a transport `save()` cannot interleave with a
/// family merge and drop the family layer.
pub struct JournalSessionStore {
    dir: PathBuf,
    inner: RwLock<HashMap<String, JournalEntry>>,
}

impl JournalSessionStore {
    /// Open (and create) the journal directory, clearing any residual
    /// files left by a previous process. Returns the store plus the number
    /// of residual files removed — sessions never survive a restart.
    pub fn open(dir: &Path) -> std::result::Result<(Self, usize), String> {
        fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        let mut cleared = 0usize;
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.flatten() {
                let path = entry.path();
                if path.extension().and_then(|e| e.to_str()) == Some("json")
                    && fs::remove_file(&path).is_ok()
                {
                    cleared += 1;
                }
            }
        }
        Ok((
            JournalSessionStore {
                dir: dir.to_path_buf(),
                inner: RwLock::new(HashMap::new()),
            },
            cleared,
        ))
    }

    /// Live session count (admission water level). Expired-but-unswept
    /// records still count — they are swept within one cleanup interval
    /// (60 s by default), the same staleness 1MCP's counter has.
    pub fn len(&self) -> usize {
        self.inner.read().map(|m| m.len()).unwrap_or(0)
    }

    /// Merge the family layer into a journal entry after a successful
    /// `initialize`. No-op (with a warn) if the record is not there yet —
    /// the transport persists the record before it answers, so that
    /// should not happen; never fabricate a record here.
    pub fn note_family(&self, session_id: &str, family: SessionFamily) {
        let mut map = match self.inner.write() {
            Ok(m) => m,
            Err(e) => {
                tracing::warn!(session_id = %session_id, error = %e, "journal lock poisoned; family not noted");
                return;
            }
        };
        let Some(entry) = map.get_mut(session_id) else {
            tracing::warn!(session_id = %session_id, "no journal entry for initialize; family not noted");
            return;
        };
        entry.family = Some(family);
        if let Err(e) = self.write_file_locked(entry) {
            tracing::warn!(session_id = %session_id, error = %e, "failed to write journal entry with family");
        }
    }

    fn file_path(&self, session_id: &str) -> PathBuf {
        self.dir.join(format!("{session_id}.json"))
    }

    /// Write one entry's file. Callers must hold the write lock (the
    /// entry is cloned out of the map first where needed).
    fn write_file_locked(&self, entry: &JournalEntry) -> std::result::Result<(), String> {
        let text = serde_json::to_string_pretty(entry).map_err(|e| e.to_string())?;
        let name = &entry.record.id;
        let tmp = self
            .dir
            .join(format!(".{name}.tmp-{}", std::process::id()));
        let final_path = self.file_path(name);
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

    fn delete_file(&self, session_id: &str) {
        // Idempotent: a missing file is not an error.
        let _ = fs::remove_file(self.file_path(session_id));
    }
}

#[async_trait]
impl SessionStore for JournalSessionStore {
    async fn create(&self, record: &mut SessionRecord) -> Result<()> {
        let mut map = self
            .inner
            .write()
            .map_err(|e| SessionStoreError::Backend(e.to_string()))?;
        // A colliding create never overwrites the existing session
        // (trait contract): regenerate the ID until it is unique.
        while map.contains_key(&record.id) {
            record.id = uuid::Uuid::new_v4().to_string();
        }
        let entry = JournalEntry {
            record: record.clone(),
            family: None,
        };
        self.write_file_locked(&entry)
            .map_err(SessionStoreError::Backend)?;
        map.insert(record.id.clone(), entry);
        Ok(())
    }

    async fn save(&self, record: &SessionRecord) -> Result<()> {
        let mut map = self
            .inner
            .write()
            .map_err(|e| SessionStoreError::Backend(e.to_string()))?;
        // Upsert, preserving a family layer noted earlier — the
        // transport's per-request touch must not drop it.
        let family = map.get(&record.id).and_then(|e| e.family.clone());
        let entry = JournalEntry {
            record: record.clone(),
            family,
        };
        self.write_file_locked(&entry)
            .map_err(SessionStoreError::Backend)?;
        map.insert(record.id.clone(), entry);
        Ok(())
    }

    async fn load(&self, id: &str) -> Result<Option<SessionRecord>> {
        let expired = {
            let map = self
                .inner
                .read()
                .map_err(|e| SessionStoreError::Backend(e.to_string()))?;
            match map.get(id) {
                Some(entry) => {
                    if entry.record.is_expired() {
                        true
                    } else {
                        return Ok(Some(entry.record.clone()));
                    }
                }
                None => return Ok(None),
            }
        };
        // Expired records must never be returned (trait contract); drop
        // the journal entry on the way out so the count falls too.
        if expired {
            let _ = self.delete(id).await;
        }
        Ok(None)
    }

    async fn delete(&self, id: &str) -> Result<()> {
        let mut map = self
            .inner
            .write()
            .map_err(|e| SessionStoreError::Backend(e.to_string()))?;
        map.remove(id);
        self.delete_file(id);
        Ok(())
    }
}
