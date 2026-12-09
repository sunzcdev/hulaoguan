//! Rust MCP gateway, stage 1 (aggregation + preset).
//!
//! Twelve downstreams (per `mcp.json`), one merged tool catalog with
//! strict-prefixed names, preset/tag filtering per request
//! (`?preset=<name>`) via tower-mcp's session capability filter, and
//! per-downstream isolation (connect 2s / call 5s / breaker 3 failures
//! -> 30s).
//!
//! Separator note (found at first build, 2026-12-06): the design and the
//! presets allow-lists write the prefix as `server:tool`, but tower-mcp
//! 0.30.2's tool-name validation rejects ':' (only alphanumerics, '_',
//! '-', '.' and '/' are allowed, max 64 chars). The advertised name is
//! therefore `server.tool` ('.' separator); the presets allow-lists keep
//! their `server:tool` form and the gateway translates between the two
//! via the catalog map. The strict-prefix principle is
//! unchanged, only the separator character is forced by the framework.
//! A downstream tool name containing '.' fails startup (ambiguity guard);
//! none of the catalog tools contains one.
//!
//! Design: see SPEC.md (stages 0-4) and docs/HISTORY.md.
//! config keeps the live JSON shape; strict `server:tool` prefix;
//! stage-1 tests run against local stub downstreams.
//!
//! Serving model: the tool catalog is a startup snapshot (parallel
//! initialize + tools/list per downstream, 2s connect timeout each).
//! A downstream down at startup is left out (logged) and the gateway
//! still starts. `tools/list` is served from the in-memory catalog, so a
//! downstream dying mid-run cannot stall list; `tools/call` goes to the
//! downstream with a 5s timeout and breaker. No hot reload: the
//! downstream set only changes at restart.
//!
//! Listens on 127.0.0.1 only, test port 18081 by default. No auth in
//! stage 1 (auth is stage 2/3).

mod config;
mod downstream;
mod oauth;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;

use axum::extract::{ConnectInfo, Query};
use axum::http::Request;
use axum::middleware::{self, Next};
use axum::response::Response;
use tokio::task::JoinSet;
use tower_mcp::{
    BoxError, CapabilityFilter, CapabilityFilterContext, DenialBehavior, HttpTransport, McpRouter,
    ToolBuilder,
};
use tracing::{info, warn};
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt, Layer};

use config::{load_mcp_config, load_presets, PresetRule};
use downstream::{Downstream, DownstreamPool};
use oauth::handlers::{ensure_admin_account, oauth_router, OAuthState};
use oauth::middleware::{
    bearer_middleware, session_admission_middleware, session_family_middleware, AuthInfo,
    BearerGate,
};
use oauth::session_store::{
    JournalSessionStore, DEFAULT_SESSION_CLEANUP_INTERVAL_SECS, DEFAULT_SESSION_TTL_SECS,
    MAX_SESSIONS,
};
use tower_mcp::transport::http::SessionConfig;
use oauth::ratelimit::{RateLimiter, OAUTH_LIMIT, REGISTER_LIMIT};
use oauth::store::{RotationMode, Store};
use oauth::tailscale::{
    TailscaleIdentityResolver, TAILSCALE_WHOIS_CACHE_TTL_MS,
    TAILSCALE_WHOIS_TIMEOUT_MS, TAILSCALED_SOCKET_PATH,
};

/// Per-request preset, bridged from the `?preset=` query param into the
/// MCP session extensions so the capability filter can see it.
/// `pub(crate)` so the stage-4 family-note middleware can read it back
/// for the journal's family layer.
#[derive(Debug, Clone)]
pub(crate) struct PresetName(pub(crate) String);

/// Hand-rolled args: `--config <mcp.json> --presets <presets.json>
/// --host <ip> --port <n>`.
/// Defaults: config = `config.example.json` in the working directory,
/// presets = `presets.example.json`, host 127.0.0.1,
/// port 18081 (a test port; never 8003/3050).
/// Stage 2 (OAuth): `--oauth-data-dir <dir>` (default
/// `data-oauth-<port>`), `--refresh-rotation <revoke-old|keep-old>`
/// (default from config, else `revoke-old`),
/// `--admin-password-file <path>` (default from config),
/// `--no-auth` (Bearer gate off; stage-1 regression only).
/// Stage 3 (Tailscale): `--enable-tailscale-auth` (headerless requests
/// resolve the peer through the tailscaled local whois API),
/// `--tailscale-mapping-file <path>` (default `tailscale-auth.json`),
/// `--tailscale-socket <path>` (default `/var/run/tailscale/tailscaled.sock`;
/// override is the test seam for a fake whois socket).
/// Stage 4 (sessions): `--session-ttl-secs <n>` and
/// `--session-cleanup-interval-secs <n>` (defaults 1800 / 60; test-only
/// overrides, production runs never set them; capacity 1024 is a
/// constant, not a knob).
struct Args {
    config: PathBuf,
    presets: PathBuf,
    host: String,
    port: u16,
    oauth_data_dir: Option<PathBuf>,
    refresh_rotation: Option<String>,
    admin_password_file: Option<PathBuf>,
    no_auth: bool,
    enable_tailscale_auth: bool,
    tailscale_mapping_file: Option<PathBuf>,
    tailscale_socket: Option<PathBuf>,
    session_ttl_secs: Option<u64>,
    session_cleanup_interval_secs: Option<u64>,
}

fn parse_args() -> Result<Args, BoxError> {
    let mut config: Option<PathBuf> = None;
    let mut presets: Option<PathBuf> = None;
    let mut host = "127.0.0.1".to_string();
    let mut port: u16 = 18081;
    let mut oauth_data_dir: Option<PathBuf> = None;
    let mut refresh_rotation: Option<String> = None;
    let mut admin_password_file: Option<PathBuf> = None;
    let mut no_auth = false;
    let mut enable_tailscale_auth = false;
    let mut tailscale_mapping_file: Option<PathBuf> = None;
    let mut tailscale_socket: Option<PathBuf> = None;
    let mut session_ttl_secs: Option<u64> = None;
    let mut session_cleanup_interval_secs: Option<u64> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--config" => config = Some(PathBuf::from(it.next().ok_or("--config needs a path")?)),
            "--presets" => {
                presets = Some(PathBuf::from(it.next().ok_or("--presets needs a path")?))
            }
            "--host" => host = it.next().ok_or("--host needs an address")?,
            "--port" => {
                port = it
                    .next()
                    .ok_or("--port needs a number")?
                    .parse()
                    .map_err(|_| "--port needs a number")?;
            }
            "--oauth-data-dir" => {
                oauth_data_dir = Some(PathBuf::from(
                    it.next().ok_or("--oauth-data-dir needs a path")?,
                ))
            }
            "--refresh-rotation" => {
                refresh_rotation = Some(it.next().ok_or("--refresh-rotation needs a value")?)
            }
            "--admin-password-file" => {
                admin_password_file = Some(PathBuf::from(
                    it.next().ok_or("--admin-password-file needs a path")?,
                ))
            }
            "--no-auth" => no_auth = true,
            "--enable-tailscale-auth" => enable_tailscale_auth = true,
            "--tailscale-mapping-file" => {
                tailscale_mapping_file = Some(PathBuf::from(
                    it.next().ok_or("--tailscale-mapping-file needs a path")?,
                ))
            }
            "--tailscale-socket" => {
                tailscale_socket = Some(PathBuf::from(
                    it.next().ok_or("--tailscale-socket needs a path")?,
                ))
            }
            "--session-ttl-secs" => {
                session_ttl_secs = Some(
                    it.next()
                        .ok_or("--session-ttl-secs needs a number")?
                        .parse()
                        .map_err(|_| "--session-ttl-secs needs a number")?,
                )
            }
            "--session-cleanup-interval-secs" => {
                session_cleanup_interval_secs = Some(
                    it.next()
                        .ok_or("--session-cleanup-interval-secs needs a number")?
                        .parse()
                        .map_err(|_| "--session-cleanup-interval-secs needs a number")?,
                )
            }
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    Ok(Args {
        config: config.unwrap_or_else(|| PathBuf::from("config.example.json")),
        presets: presets.unwrap_or_else(|| PathBuf::from("presets.example.json")),
        host,
        port,
        oauth_data_dir,
        refresh_rotation,
        admin_password_file,
        no_auth,
        enable_tailscale_auth,
        tailscale_mapping_file,
        tailscale_socket,
        session_ttl_secs,
        session_cleanup_interval_secs,
    })
}

/// Axum middleware: read `?preset=` and insert it as a request extension.
/// No param means the `default` preset. Unknown names are passed through
/// and fail closed in the filter (empty allow set).
async fn preset_middleware(
    Query(params): Query<HashMap<String, String>>,
    mut req: Request<axum::body::Body>,
    next: Next,
) -> Response {
    let preset = params
        .get("preset")
        .cloned()
        .unwrap_or_else(|| "default".to_string());
    req.extensions_mut().insert(PresetName(preset));
    next.run(req).await
}

/// Instrumentation (§3.1, diagnostic build only): outermost middleware on
/// the MCP app, outside the Bearer gate. Logs one arrival line per request
/// and one completion line per response (status + elapsed). A request that
/// arrives but never completes leaves an arrival line with no matching
/// completion line — that is the wedge signature. No credential values are
/// logged (only header presence / session presence).
async fn xport_middleware(req: Request<axum::body::Body>, next: Next) -> Response {
    let started = std::time::Instant::now();
    let peer = req
        .extensions()
        .get::<ConnectInfo<std::net::SocketAddr>>()
        .map(|c| c.0.to_string())
        .unwrap_or_else(|| "?".to_string());
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    let has_auth = req.headers().contains_key(axum::http::header::AUTHORIZATION);
    let has_session = req.headers().contains_key("mcp-session-id");
    info!(%peer, %method, %path, %query, has_auth, has_session, "xport-arrival");
    let resp = next.run(req).await;
    let status = resp.status();
    let elapsed_ms = started.elapsed().as_millis();
    info!(%peer, %method, %path, %status, elapsed_ms, "xport-done");
    resp
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    // Instrumentation (§3): plain-text log — ANSI escape codes would break
    // field-value grep on the oracle log (e.g. `admitted=true`), so the
    // diagnostic build disables them. Formatting only; no behaviour change.
    // §3.3 tokio-console: task telemetry on loopback 127.0.0.1:6669
    // (console-subscriber; requires RUSTFLAGS="--cfg tokio_unstable").
    // OFF BY DEFAULT (2026-12-06 leak fix): console-subscriber retains
    // every completed tokio task's stats for 1h (DEFAULT_RETENTION), so
    // under sustained traffic RSS grows ~60 KiB/request and does not fall
    // back within the hour — stage-4 B-line probe: +380 MiB/h vs the
    // <50 MiB/h acceptance line. Enable only for a live debug session.
    let console_enabled = std::env::var_os("TOKIO_CONSOLE").is_some();
    let console_layer = if console_enabled {
        Some(
            console_subscriber::ConsoleLayer::builder()
                .server_addr(([127, 0, 0, 1], 6669))
                .spawn(),
        )
    } else {
        None
    };
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_filter(
                    tracing_subscriber::EnvFilter::try_from_default_env()
                        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
                ),
        )
        .with(console_layer)
        .init();

    // Instrumentation (§3, diagnostic build for the 18089 wedge re-run):
    // xport arrival/completion logging + per-tool list-filter logging +
    // tokio-console. Not a fix; behaviour is otherwise identical to the
    // clean build.
    info!("instrumented build 18089-wedge-20261206: xport + list-filter enabled; tokio-console={} (127.0.0.1:6669, set TOKIO_CONSOLE=1 to enable)", if console_enabled { "on" } else { "off" });

    let args = parse_args()?;
    let mcp_cfg = load_mcp_config(&args.config)?;
    let presets_cfg = load_presets(&args.presets)?;
    let rules: Arc<HashMap<String, PresetRule>> = Arc::new(
        presets_cfg
            .presets
            .iter()
            .map(|(name, cfg)| (name.clone(), PresetRule::from_config(cfg)))
            .collect(),
    );
    // Stage 2 (OAuth): issuer is the plain-http base of this instance.
    let issuer = format!("http://{}:{}/", args.host, args.port);
    let oauth_cfg = mcp_cfg.oauth.clone();
    let data_dir = args.oauth_data_dir.clone().unwrap_or_else(|| {
        oauth_cfg
            .as_ref()
            .and_then(|c| c.data_dir.clone())
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(format!("data-oauth-{}", args.port)))
    });
    let rotation_name = args
        .refresh_rotation
        .clone()
        .or_else(|| oauth_cfg.as_ref().and_then(|c| c.refresh_rotation.clone()))
        .unwrap_or_else(|| "revoke-old".to_string());
    let rotation = RotationMode::parse(&rotation_name)?;
    let admin_pw_file = args.admin_password_file.clone().or_else(|| {
        oauth_cfg
            .as_ref()
            .and_then(|c| c.admin_password_file.clone())
            .map(PathBuf::from)
    });
    let store = Arc::new(Store::open(&data_dir)?);
    let bootstrap_path =
        ensure_admin_account(&store, &data_dir, admin_pw_file.as_deref())?;
    if let Some(path) = &bootstrap_path {
        warn!(
            path = %path.display(),
            "admin account auto-bootstrapped; credentials live only in that file (0600)"
        );
    }
    if args.no_auth {
        warn!("--no-auth: Bearer gate is OFF (stage-1 regression only, never production)");
    }
    // Expired OAuth records (codes, auth requests, sessions) are
    // filtered on read but never removed; sweep them every 60 s so
    // they do not accumulate in memory and on disk forever
    // (OCR review 2026-12-08, Low). The MCP session store has its
    // own sweep inside tower-mcp.
    {
        let sweep_store = Arc::clone(&store);
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                interval.tick().await;
                let (codes, requests, sessions) = sweep_store.sweep_expired();
                if codes + requests + sessions > 0 {
                    info!(
                        codes,
                        requests,
                        sessions,
                        "oauth store sweep removed expired records"
                    );
                }
            }
        });
    }
    let available_tags: HashSet<String> = mcp_cfg
        .servers
        .values()
        .flat_map(|s| s.tags().to_vec())
        .collect();
    let preset_names: HashSet<String> = rules.keys().cloned().collect();
    let preset_tags: HashMap<String, Vec<String>> = rules
        .iter()
        .map(|(name, rule)| (name.clone(), rule.tags.clone()))
        .collect();
    let oauth_state = Arc::new(OAuthState {
        store: Arc::clone(&store),
        issuer: issuer.clone(),
        available_tags,
        preset_names,
        preset_tags: preset_tags.clone(),
        rotation,
        rate_limiter: RateLimiter::new(),
        // Production defaults from `oauth::ratelimit` (100 OAuth /
        // 15 min, 20 DCR / 1 h); the config file may raise them for
        // the test deployment only (OCR review 2026-12-08, Medium).
        oauth_limit: oauth_cfg
            .as_ref()
            .and_then(|c| c.oauth_limit)
            .unwrap_or(OAUTH_LIMIT),
        register_limit: oauth_cfg
            .as_ref()
            .and_then(|c| c.register_limit)
            .unwrap_or(REGISTER_LIMIT),
    });
    // Stage 3 (Tailscale): build the identity resolver only when the
    // flag is on (fork `--enable-tailscale-auth`). CLI wins over the
    // config file, the file wins over the built-in defaults. A
    // missing/invalid mapping file fails closed (empty mapping), never
    // a startup crash; preload logs the key count + SHA-256 so the B1
    // gate has its evidence.
    let tailscale_cfg = oauth_cfg.as_ref().and_then(|c| c.tailscale.clone());
    let tailscale = if args.enable_tailscale_auth {
        let mapping_file = args
            .tailscale_mapping_file
            .clone()
            .or_else(|| {
                tailscale_cfg
                    .as_ref()
                    .and_then(|c| c.mapping_file.clone())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from("tailscale-auth.json"));
        let socket_path = args
            .tailscale_socket
            .clone()
            .or_else(|| {
                tailscale_cfg
                    .as_ref()
                    .and_then(|c| c.socket_path.clone())
                    .map(PathBuf::from)
            })
            .unwrap_or_else(|| PathBuf::from(TAILSCALED_SOCKET_PATH));
        let cache_ttl_ms = tailscale_cfg
            .as_ref()
            .and_then(|c| c.cache_ttl_ms)
            .unwrap_or(TAILSCALE_WHOIS_CACHE_TTL_MS);
        let resolver = Arc::new(TailscaleIdentityResolver::new(
            mapping_file,
            socket_path,
            TAILSCALE_WHOIS_TIMEOUT_MS,
            cache_ttl_ms,
        ));
        let (keys, fingerprint) = resolver.preload();
        info!(
            keys,
            fingerprint = fingerprint.as_deref().unwrap_or("unreadable"),
            mapping_file = %resolver.mapping_file().display(),
            socket_path = %resolver.socket_path().display(),
            "stage 3 tailscale auth enabled"
        );
        Some(resolver)
    } else {
        info!("stage 3 tailscale auth off (no --enable-tailscale-auth)");
        None
    };
    // Stage 4 (sessions): TTL / cleanup interval from CLI > config file
    // > defaults (1800 s / 60 s). Capacity 1024 is a constant, not a
    // knob. The journal lives under the OAuth data dir
    // (`<data-dir>/mcp-sessions/`); residual files from a previous run
    // are cleared at startup — sessions never survive a restart.
    let session_settings = oauth_cfg.as_ref().and_then(|c| c.session.clone());
    let session_ttl_secs = args
        .session_ttl_secs
        .or_else(|| session_settings.as_ref().and_then(|s| s.ttl_secs))
        .unwrap_or(DEFAULT_SESSION_TTL_SECS);
    let session_cleanup_secs = args
        .session_cleanup_interval_secs
        .or_else(|| {
            session_settings
                .as_ref()
                .and_then(|s| s.cleanup_interval_secs)
        })
        .unwrap_or(DEFAULT_SESSION_CLEANUP_INTERVAL_SECS);
    let session_journal_dir = data_dir.join("mcp-sessions");
    let (session_store, cleared) = JournalSessionStore::open(&session_journal_dir)?;
    let session_store = Arc::new(session_store);
    if cleared > 0 {
        info!(
            cleared,
            journal_dir = %session_journal_dir.display(),
            "stage 4 session journal: cleared residual sessions from a previous run (sessions do not survive a restart)"
        );
    }
    info!(
        session_ttl_secs,
        session_cleanup_interval_secs = session_cleanup_secs,
        session_capacity = MAX_SESSIONS,
        journal_dir = %session_journal_dir.display(),
        "stage 4 session management enabled"
    );
    info!(
        servers = mcp_cfg.servers.len(),
        presets = rules.len(),
        issuer = %issuer,
        rotation = %rotation_name,
        data_dir = %data_dir.display(),
        tailscale_enabled = tailscale.is_some(),
        "stage 3 gateway starting"
    );

    // 1. Connect all enabled downstreams in parallel. One failure must not
    // stop the rest; failures are logged and the server is left out.
    let mut tasks: JoinSet<(String, Result<(Downstream, Vec<tower_mcp::protocol::ToolDefinition>), BoxError>)> =
        JoinSet::new();
    let mut server_tags: HashMap<String, Vec<String>> = HashMap::new();
    for (name, cfg) in mcp_cfg.servers.iter() {
        if !cfg.enabled() {
            info!(server = %name, "server disabled, skipping");
            continue;
        }
        server_tags.insert(name.clone(), cfg.tags().to_vec());
        let name = name.clone();
        let cfg = cfg.clone();
        tasks.spawn(async move {
            // One retry for a slow downstream: a server that is alive
            // but misses its startup deadline once (e.g. mingyu on a
            // probe restart, initialize or list_tools over its 2s/5s
            // timeout) gets a second attempt instead of being left
            // out of the catalog. The retry is bounded (one extra
            // connect + list_tools, same timeouts) and runs in
            // parallel with the other downstreams, so a genuinely
            // dead downstream only costs one extra timeout round.
            // Dropping a failed first attempt is clean: tower-mcp
            // kills the stdio child on drop (kill_on_drop) and the
            // HTTP client holds no process.
            let mut result = async {
                let ds = Downstream::connect(&name, &cfg).await?;
                let tools = ds.list_tools().await?;
                Ok::<_, BoxError>((ds, tools))
            }
            .await;
            if let Err(e) = &result {
                warn!(server = %name, error = %e, "downstream discovery failed, retrying once");
                result = async {
                    let ds = Downstream::connect(&name, &cfg).await?;
                    let tools = ds.list_tools().await?;
                    Ok::<_, BoxError>((ds, tools))
                }
                .await;
            }
            (name, result)
        });
    }
    let server_tags = Arc::new(server_tags);

    let mut pool_map: HashMap<String, Arc<Downstream>> = HashMap::new();
    // (prefixed name, server, tool def) in deterministic order.
    let mut catalog: Vec<(String, String, tower_mcp::protocol::ToolDefinition)> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let mut up = 0usize;
    let mut down = 0usize;
    while let Some(Ok((name, result))) = tasks.join_next().await {
        match result {
            Ok((ds, tools)) => {
                up += 1;
                info!(server = %name, tools = tools.len(), "downstream up");
                for def in tools {
                    // Advertised separator is '.' (see note at the top of
                    // main.rs): tower-mcp rejects ':' in tool names.
                    if def.name.contains('.') {
                        return Err(format!(
                            "server {name}: tool name {:?} contains '.', ambiguous with the '.' separator",
                            def.name
                        )
                        .into());
                    }
                    let prefixed = format!("{}.{}", name, def.name);
                    if !seen.insert(prefixed.clone()) {
                        return Err(format!(
                            "duplicate tool name in catalog: {prefixed}"
                        )
                        .into());
                    }
                    catalog.push((prefixed, name.clone(), def));
                }
                pool_map.insert(name, Arc::new(ds));
            }
            Err(e) => {
                down += 1;
                warn!(server = %name, error = %e, "downstream down at startup, left out");
            }
        }
    }
    catalog.sort_by(|a, b| a.0.cmp(&b.0));
    info!(up, down, tools = catalog.len(), "downstream discovery done");
    if catalog.is_empty() {
        return Err("no downstream up, refusing to serve an empty gateway".into());
    }
    let pool: DownstreamPool = Arc::new(pool_map);
    // Advertised name -> (server, colon form `server:tool` for allow-list
    // comparison). The filter never parses the advertised name.
    let tool_origin: Arc<HashMap<String, (String, String)>> = Arc::new(
        catalog
            .iter()
            .map(|(prefixed, server, def)| {
                (
                    prefixed.clone(),
                    (server.clone(), format!("{}:{}", server, def.name)),
                )
            })
            .collect(),
    );

    // 2. Build one router over the merged catalog. Each handler forwards
    // the raw JSON args to its downstream (breaker + 5s timeout inside).
    let mut router = McpRouter::new().server_info("rust-mcp-gateway", env!("CARGO_PKG_VERSION"));
    for (prefixed, server, def) in &catalog {
        let downstream = Arc::clone(
            pool.get(server)
                .ok_or(format!("catalog server {server} has no client"))?,
        );
        let tool_name = def.name.clone();
        let mut builder = ToolBuilder::try_new(prefixed.clone())?;
        if let Some(title) = &def.title {
            builder = builder.title(title.clone());
        }
        if let Some(desc) = &def.description {
            builder = builder.description(desc.clone());
        }
        if let Some(out) = &def.output_schema {
            builder = builder.output_schema(out.clone());
        }
        if def
            .annotations
            .as_ref()
            .and_then(|a| a.read_only_hint)
            .unwrap_or(false)
        {
            builder = builder.read_only();
        }
        builder = builder.input_schema(def.input_schema.clone());
        let tool = builder
            .handler(move |input: serde_json::Value| {
                let downstream = Arc::clone(&downstream);
                let tool_name = tool_name.clone();
                async move {
                    downstream.call_tool(&tool_name, input).await.map_err(|e| {
                        tower_mcp::Error::JsonRpc(tower_mcp::JsonRpcError::internal_error(
                            e.to_string(),
                        ))
                    })
                }
            })
            .build();
        router = router.tool(tool);
    }

    // 3. Preset/tag filter: a tool is visible iff its server's tags match
    // the request preset's tagQuery AND its colon form (`server:tool`) is
    // in the preset's allow-list (when the preset has one). Unknown preset
    // -> nothing. Denied direct calls fail with forbidden (design §5.1:
    // 403).
    // Stage 2 (OAuth) + stage 3 (Tailscale): when AuthInfo is present
    // (auth on), the token / Tailscale identity gates the request too
    // — the requested preset must be among the
    // granted presets (no preset scopes -> only `default`, fork fallback)
    // and the server's tags must intersect the granted tags (explicit
    // `tag:` scopes plus the tags implied by granted presets). A preset
    // outside the ticket yields an empty catalog (initialize still 200),
    // not a 403 (contract M-07/M-08).
    let rules_filter = Arc::clone(&rules);
    let tags_filter = Arc::clone(&server_tags);
    let origin_filter = Arc::clone(&tool_origin);
    let filter = CapabilityFilter::new_with_context(
        move |ctx: &CapabilityFilterContext<'_>, tool: &tower_mcp::Tool| {
            let preset = ctx
                .extension::<PresetName>()
                .map(|p| p.0.as_str())
                .unwrap_or("default");
            // Instrumentation (§3.2, diagnostic build only): log every
            // filter evaluation. The inner closure keeps the original
            // early-return shape; the log line is the only addition, so
            // filtering behaviour is identical to the clean build. A list
            // that dies mid-filter leaves its last evaluated tool in the
            // log; a list that dies after the filter leaves all 478 lines
            // and no xport-done line.
            let admitted = (|| {
                let Some(rule) = rules_filter.get(preset) else {
                    return false;
                };
                let Some((server, colon)) = origin_filter.get(&tool.name) else {
                    return false;
                };
                let server_tags = tags_filter.get(server).map(|v| v.as_slice()).unwrap_or(&[]);
                if let Some(auth) = ctx.extension::<AuthInfo>() {
                    let allowed: Vec<&str> = if auth.granted_presets.is_empty() {
                        vec!["default"]
                    } else {
                        auth.granted_presets.iter().map(|s| s.as_str()).collect()
                    };
                    if !allowed.contains(&preset) {
                        return false;
                    }
                    if !server_tags.iter().any(|t| auth.granted_tags.contains(t)) {
                        return false;
                    }
                }
                rule.admits_server(server_tags) && rule.admits_tool(colon)
            })();
            tracing::debug!(preset = preset, tool = %tool.name, admitted, "list-filter");
            admitted
        },
    )
    .denial_behavior(DenialBehavior::Unauthorized);
    router = router.tool_filter(filter);

    // 4. Serve over Streamable HTTP on the configured address, with the
    // preset middleware and the stage-2 Bearer gate in front of the MCP
    // routes, and the OAuth endpoints alongside. /health stays public.
    let gate = Arc::new(BearerGate {
        store: Arc::clone(&store),
        issuer: issuer.clone(),
        enabled: !args.no_auth,
        preset_tags: Arc::new(preset_tags),
        tailscale,
    });
    let gate_layer = Arc::clone(&gate);
    let admission_store = Arc::clone(&session_store);
    let family_store = Arc::clone(&session_store);
    // Stage 4: the transport's session layer is taken over, not
    // re-implemented — journal store + 30-min TTL + 60-s sweep +
    // 1024 cap (framework backstop) + AuthInfo client_id as principal.
    // Layer order (outermost first): xport -> Bearer gate -> admission
    // -> preset -> family-note -> transport. `.layer()` calls stack
    // innermost-first, so the code order below is reversed.
    let mcp_app = HttpTransport::new(router)
        .bridge_extension::<PresetName>()
        .bridge_extension::<AuthInfo>()
        .session_store(session_store)
        .session_config(SessionConfig {
            ttl: std::time::Duration::from_secs(session_ttl_secs),
            max_sessions: Some(MAX_SESSIONS),
            cleanup_interval: std::time::Duration::from_secs(session_cleanup_secs),
            ..Default::default()
        })
        .session_principal_from_extension::<AuthInfo>(|info| info.client_id.clone())
        // Origin validation stays ON (tower-mcp default): a request with
        // no Origin header (non-browser MCP clients) passes, localhost
        // origins pass, any other Origin is 403. Turning it off would
        // let a DNS-rebinding page drive the gateway as the victim's
        // own node, because Tailscale auth is source-IP-based and
        // carries no secret (OCR review 2026-12-08, High).
        .into_router()
        .layer(middleware::from_fn(move |req, next| {
            let store = Arc::clone(&family_store);
            async move { session_family_middleware(store, req, next).await }
        }))
        .layer(middleware::from_fn(preset_middleware))
        .layer(middleware::from_fn(move |req, next| {
            let store = Arc::clone(&admission_store);
            async move { session_admission_middleware(store, req, next).await }
        }))
        .layer(middleware::from_fn(move |req, next| {
            let gate = Arc::clone(&gate_layer);
            async move { bearer_middleware(gate, req, next).await }
        }))
        // Instrumentation (§3.1): xport is the outermost layer, outside
        // the Bearer gate — it sees every request before auth and every
        // response after, including /health and requests the gate rejects.
        .layer(middleware::from_fn(xport_middleware));
    let app = oauth_router(Arc::clone(&oauth_state)).merge(mcp_app);
    let listener = tokio::net::TcpListener::bind((args.host.as_str(), args.port)).await?;
    let addr = listener.local_addr()?;
    info!(%addr, "listening: POST/GET/DELETE /?preset=<name>  +  GET /health  +  OAuth /.well-known/oauth-authorization-server");
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .await?;
    Ok(())
}
