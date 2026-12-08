//! Stage 1 config loading: oracle-shaped `mcp.json` + `presets.json`.
//!
//! Shapes are deliberately the same as the live 1MCP files so the gateway
//! can be pointed at a copy of the real config without conversion (router
//! decision Q1: keep JSON). No secret is resolved or invented here: header
//! values are passed through verbatim from the operator-supplied config
//! file. The stage-1 test config (`config.stage1-stub.json`) carries no
//! headers at all; the real config (with Bearer headers) lives only on
//! oracle and is never copied to this machine.

use std::collections::HashMap;
use std::path::Path;

use serde::Deserialize;
use tower_mcp::BoxError;

/// One downstream server entry from `mcp.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct ServerConfig {
    /// "http" or "stdio".
    #[serde(rename = "type")]
    pub kind: String,
    /// HTTP servers: full MCP endpoint URL.
    pub url: Option<String>,
    /// HTTP servers: static headers (e.g. Authorization). Passed through
    /// verbatim; stage-1 stub configs carry none.
    pub headers: Option<HashMap<String, String>>,
    /// stdio servers: program to spawn.
    pub command: Option<String>,
    /// stdio servers: argv.
    pub args: Option<Vec<String>>,
    /// stdio servers: extra environment.
    pub env: Option<HashMap<String, String>>,
    /// Backend tags (preset tagQuery matches against these).
    pub tags: Option<Vec<String>>,
    /// Disabled servers are skipped entirely.
    pub disabled: Option<bool>,
}

impl ServerConfig {
    pub fn enabled(&self) -> bool {
        !self.disabled.unwrap_or(false)
    }
    pub fn tags(&self) -> &[String] {
        self.tags.as_deref().unwrap_or(&[])
    }
}

/// Whole `mcp.json`: `{ "mcpServers": { name: ServerConfig } }`.
/// Stage 2 adds an optional top-level `oauth` section (ignored by
/// stage-1 binaries; read by the stage-2 gateway).
#[derive(Debug, Clone, Deserialize)]
pub struct McpConfig {
    #[serde(rename = "mcpServers")]
    pub servers: HashMap<String, ServerConfig>,
    #[serde(default)]
    pub oauth: Option<OAuthConfig>,
}

/// Stage-2 OAuth settings from the gateway config file.
/// `data_dir: null` means "derive from the port" (`data-oauth-<port>`).
#[derive(Debug, Clone, Deserialize)]
pub struct OAuthConfig {
    #[serde(default)]
    pub data_dir: Option<String>,
    #[serde(default)]
    pub admin_password_file: Option<String>,
    #[serde(default)]
    pub refresh_rotation: Option<String>,
    /// Stage-3 Tailscale identity auth. Absent means Tailscale auth
    /// is not configured (the `--enable-tailscale-auth` flag still
    /// has to be passed to switch it on).
    #[serde(default)]
    pub tailscale: Option<TailscaleConfig>,
    /// Stage-4 MCP session settings. Absent means the framework
    /// defaults (TTL 1800 s, cleanup 60 s). CLI flags win over the
    /// file, the file wins over the built-in defaults.
    #[serde(default)]
    pub session: Option<SessionSettings>,
    /// OAuth/DCR rate limits (per IP). Absent means the production
    /// defaults (100 OAuth calls / 15 min, 20 DCRs / 1 h, from
    /// `oauth::ratelimit`). Test-only overrides: a full B-suite run
    /// makes ~120 OAuth calls and ~27 DCRs from one IP, so the test
    /// deployment sets these higher. Production runs never set them
    /// (OCR review 2026-12-08, Medium: the relaxed hard-coded limits
    /// let an attacker mint 500 DCR clients per hour per IP).
    #[serde(default)]
    pub oauth_limit: Option<usize>,
    #[serde(default)]
    pub register_limit: Option<usize>,
}

/// Stage-4 MCP session settings from the gateway config file.
/// Test-only overrides: production runs never set these (the flags
/// exist so the B line can verify expiry with a short TTL without
/// waiting 30 minutes). Capacity 1024 is a constant, not a knob.
#[derive(Debug, Clone, Deserialize)]
pub struct SessionSettings {
    #[serde(default)]
    pub ttl_secs: Option<u64>,
    #[serde(default)]
    pub cleanup_interval_secs: Option<u64>,
}

/// Stage-3 Tailscale settings from the gateway config file. Every
/// field is optional; CLI flags win over the file, the file wins over
/// the built-in defaults (mapping `tailscale-auth.json`, socket
/// `/var/run/tailscale/tailscaled.sock`, cache TTL 60000 ms).
#[derive(Debug, Clone, Deserialize)]
pub struct TailscaleConfig {
    #[serde(default)]
    pub mapping_file: Option<String>,
    #[serde(default)]
    pub socket_path: Option<String>,
    #[serde(default)]
    pub cache_ttl_ms: Option<u64>,
}

/// `tagQuery` comes in two shapes in the live file: a bare list
/// (`"tagQuery": ["default"]`) or an object (`"tagQuery": {"tag": "x"}`).
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
pub enum TagQuery {
    List(Vec<String>),
    Object { tag: String },
}

impl TagQuery {
    pub fn tags(&self) -> Vec<String> {
        match self {
            TagQuery::List(v) => v.clone(),
            TagQuery::Object { tag } => vec![tag.clone()],
        }
    }
}

/// One preset from `presets.json`.
#[derive(Debug, Clone, Deserialize)]
pub struct PresetConfig {
    #[serde(rename = "tagQuery")]
    pub tag_query: Option<TagQuery>,
    #[serde(rename = "toolPolicy")]
    pub tool_policy: Option<ToolPolicy>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct ToolPolicy {
    pub allow: Vec<String>,
}

/// Whole `presets.json`: `{ "version": ..., "presets": { name: Preset } }`.
#[derive(Debug, Clone, Deserialize)]
pub struct PresetsConfig {
    pub presets: HashMap<String, PresetConfig>,
}

pub fn load_mcp_config(path: &Path) -> Result<McpConfig, BoxError> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

pub fn load_presets(path: &Path) -> Result<PresetsConfig, BoxError> {
    let text = std::fs::read_to_string(path)?;
    Ok(serde_json::from_str(&text)?)
}

/// A preset's effective visibility rule, resolved at startup:
/// backend tags that select servers + optional tool allow-list.
/// `allow == None` means "all tools of tag-matching servers".
#[derive(Debug, Clone)]
pub struct PresetRule {
    pub tags: Vec<String>,
    pub allow: Option<Vec<String>>,
}

impl PresetRule {
    pub fn from_config(cfg: &PresetConfig) -> Self {
        PresetRule {
            tags: cfg.tag_query.as_ref().map(|q| q.tags()).unwrap_or_default(),
            allow: cfg.tool_policy.as_ref().map(|p| p.allow.clone()),
        }
    }

    /// Does this preset admit `server` (by its tags)?
    pub fn admits_server(&self, server_tags: &[String]) -> bool {
        self.tags.iter().any(|t| server_tags.contains(t))
    }

    /// Does this preset admit the prefixed tool name `server:tool`?
    /// Tag match is checked by the caller via `admits_server`; this checks
    /// only the allow-list (if any).
    pub fn admits_tool(&self, prefixed_name: &str) -> bool {
        match &self.allow {
            None => true,
            Some(list) => list.iter().any(|n| n == prefixed_name),
        }
    }
}
