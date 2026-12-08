//! Stage 1 downstream clients: one long-lived MCP client per server,
//! with the router-decided isolation values (Q2):
//! connect (initialize) timeout 2s, per-call timeout 5s, circuit breaker
//! opens after 3 consecutive failures for 30s.
//!
//! A downstream that is down at startup is left out of the catalog (logged);
//! the gateway still starts and serves the rest. This matches the family
//! no-hot-reload rule: the downstream set only changes at restart.
//! A downstream that dies after startup is isolated per call: its tools
//! stay listed (startup snapshot catalog) but calls fail fast once the
//! breaker opens, and the other 11 downstreams are unaffected.

use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio::sync::Mutex;
use tower_mcp::client::{HttpClientTransport, McpClient, StdioClientTransport};
use tower_mcp::{BoxError, HttpClientConfig};
use tracing::{info, warn};

use crate::config::ServerConfig;

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
pub const CALL_TIMEOUT: Duration = Duration::from_secs(5);
pub const BREAKER_FAILURES: u32 = 3;
pub const BREAKER_OPEN: Duration = Duration::from_secs(30);

/// One connected downstream.
pub struct Downstream {
    pub name: String,
    client: McpClient,
    failures: Mutex<u32>,
    open_until: Mutex<Option<Instant>>,
}

impl Downstream {
    /// Connect to one server per its config. `name` is the `mcp.json` key
    /// (also the tool-name prefix). Times out after CONNECT_TIMEOUT.
    pub async fn connect(name: &str, cfg: &ServerConfig) -> Result<Self, BoxError> {
        let client = match cfg.kind.as_str() {
            "stdio" => {
                let command = cfg
                    .command
                    .as_ref()
                    .ok_or(format!("stdio server {name} has no command"))?;
                let args: Vec<&str> = cfg
                    .args
                    .as_deref()
                    .unwrap_or(&[])
                    .iter()
                    .map(|s| s.as_str())
                    .collect();
                // `env` was silently ignored (tower-mcp `spawn` takes no
                // env); build the command explicitly so per-downstream
                // env lands in the child. Without `env`, the child
                // inherits the gateway process environment (OCR review
                // 2026-12-08, Low).
                let mut cmd = tokio::process::Command::new(command);
                cmd.args(&args);
                if let Some(env) = &cfg.env {
                    for (k, v) in env {
                        cmd.env(k, v);
                    }
                }
                let transport = StdioClientTransport::spawn_command(&mut cmd).await?;
                McpClient::connect(transport).await?
            }
            "http" => {
                let url = cfg
                    .url
                    .as_ref()
                    .ok_or(format!("http server {name} has no url"))?;
                let mut http_cfg = HttpClientConfig::default();
                http_cfg.request_timeout = CALL_TIMEOUT;
                if let Some(headers) = &cfg.headers {
                    for (k, v) in headers {
                        http_cfg = http_cfg.header(k.clone(), v.clone());
                    }
                }
                let transport = HttpClientTransport::with_config(url.clone(), http_cfg);
                McpClient::connect(transport).await?
            }
            other => return Err(format!("server {name}: unknown type {other}").into()),
        };
        let init = tokio::time::timeout(
            CONNECT_TIMEOUT,
            client.initialize("rust-mcp-gateway", "0.1.0"),
        )
        .await??;
        info!(
            server = %name,
            downstream = %init.server_info.name,
            "downstream initialize ok"
        );
        Ok(Downstream {
            name: name.to_string(),
            client,
            failures: Mutex::new(0),
            open_until: Mutex::new(None),
        })
    }

    /// List this downstream's tools (startup discovery, 5s timeout).
    /// A downstream that answers tools/list with -32601 Method not found
    /// is treated as having zero tools (tower-mcp routers with no tools
    /// do not implement the method), not as a failure: the gateway still
    /// starts and the server is simply absent from the catalog.
    pub async fn list_tools(
        &self,
    ) -> Result<Vec<tower_mcp::protocol::ToolDefinition>, BoxError> {
        match tokio::time::timeout(CALL_TIMEOUT, self.client.list_tools()).await {
            Ok(Ok(listed)) => Ok(listed.tools),
            Ok(Err(tower_mcp::Error::JsonRpc(e)))
                if e.code == tower_mcp::ErrorCode::MethodNotFound as i32 =>
            {
                info!(server = %self.name, "downstream has no tools/list (zero tools)");
                Ok(vec![])
            }
            Ok(Err(e)) => Err(e.into()),
            Err(_) => Err(format!(
                "downstream {} list_tools timed out after 5s",
                self.name
            )
            .into()),
        }
    }

    /// Is the breaker open right now?
    pub async fn breaker_open(&self) -> bool {
        let mut guard = self.open_until.lock().await;
        match *guard {
            Some(until) if Instant::now() < until => true,
            Some(_) => {
                *guard = None;
                *self.failures.lock().await = 0;
                false
            }
            None => false,
        }
    }

    /// Call one tool on this downstream with timeout + breaker.
    /// On open breaker the call fails immediately without touching the
    /// downstream. Failures count toward the breaker; success resets it.
    pub async fn call_tool(
        &self,
        tool: &str,
        input: serde_json::Value,
    ) -> Result<tower_mcp::CallToolResult, BoxError> {
        if self.breaker_open().await {
            return Err(format!("downstream {} breaker open", self.name).into());
        }
        let res = tokio::time::timeout(CALL_TIMEOUT, self.client.call_tool(tool, input)).await;
        match res {
            Ok(Ok(out)) => {
                *self.failures.lock().await = 0;
                Ok(out)
            }
            Ok(Err(e)) => {
                self.record_failure().await;
                Err(e.into())
            }
            Err(_) => {
                self.record_failure().await;
                Err(format!("downstream {} call timed out after 5s", self.name).into())
            }
        }
    }

    async fn record_failure(&self) {
        // Lock order (open_until -> failures) matches breaker_open: both
        // methods always acquire open_until first, so the two locks can
        // never deadlock against each other. (Previously record_failure
        // took failures first and open_until second, the reverse of
        // breaker_open's expiry branch.)
        let mut open_guard = self.open_until.lock().await;
        let mut failures = self.failures.lock().await;
        *failures += 1;
        if *failures >= BREAKER_FAILURES {
            *open_guard = Some(Instant::now() + BREAKER_OPEN);
            warn!(
                server = %self.name,
                failures = *failures,
                "downstream breaker open for 30s"
            );
        }
    }
}

/// Shared handle to all connected downstreams, by server name.
pub type DownstreamPool = Arc<std::collections::HashMap<String, Arc<Downstream>>>;
