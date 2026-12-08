//! Stage 1 acceptance test.
//!
//! Talks to the gateway over Streamable HTTP as a plain MCP client
//! (tower-mcp `McpClient` + `HttpClientTransport`), one session per preset
//! (`?preset=<name>`), and checks the stage-1 acceptance lines:
//! - three presets' tools/list counts match the live presets file
//!   (gbrain-inbox 13, gbrain-memory 31, gbrain-ops 116) and every listed
//!   name is in that preset's allow-list;
//! - a call to an allowed tool reaches the right stub downstream (the
//!   stub echoes its server name); a call to a tool outside the preset's
//!   allow-list fails with forbidden;
//! - no `?preset=` (default preset) and unknown preset both list 0 tools
//!   (fail-closed);
//! - latency: tools/list p50 < 50ms, p99 < 200ms; single-call gateway
//!   overhead p50 < 100ms (gateway call p50 minus direct-stub baseline).
//!
//! Method: sequential calls, one session per leg; warmup 10 untimed,
//! timed 200 calls; percentile = nearest-rank. Exit 0 on pass, 1 on any
//! failure. `--report <path>` also writes the report to a file.
//! The kill-one-downstream isolation check is manual (kill a stub
//! process, re-run the calls leg) and recorded separately.

use std::collections::HashSet;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::json;
use tower_mcp::client::{HttpClientTransport, McpClient, StdioClientTransport};
use tower_mcp::BoxError;

struct Args {
    url: String,
    presets: PathBuf,
    stub: PathBuf,
    n: usize,
    warmup: usize,
    report: Option<PathBuf>,
}

fn parse_args() -> Result<Args, BoxError> {
    let mut url = "http://127.0.0.1:18081".to_string();
    let mut presets: Option<PathBuf> = None;
    let mut stub: Option<PathBuf> = None;
    let mut n = 200usize;
    let mut warmup = 10usize;
    let mut report: Option<PathBuf> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--url" => url = it.next().ok_or("--url needs a URL")?,
            "--presets" => presets = Some(PathBuf::from(it.next().ok_or("--presets needs a path")?)),
            "--stub" => stub = Some(PathBuf::from(it.next().ok_or("--stub needs a path")?)),
            "--n" => n = it.next().ok_or("--n needs a number")?.parse().map_err(|_| "--n needs a number")?,
            "--warmup" => warmup = it.next().ok_or("--warmup needs a number")?.parse().map_err(|_| "--warmup needs a number")?,
            "--report" => report = Some(PathBuf::from(it.next().ok_or("--report needs a path")?)),
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let presets = presets.unwrap_or_else(|| PathBuf::from("presets.oracle-20261206.json"));
    let stub = match stub {
        Some(p) => p,
        None => exe_dir
            .map(|d| d.join("stub-downstream"))
            .unwrap_or_else(|| PathBuf::from("target/release/stub-downstream")),
    };
    Ok(Args { url, presets, stub, n, warmup, report })
}

#[derive(Debug, Clone, Copy)]
struct Stats {
    min: Duration,
    p50: Duration,
    p99: Duration,
    max: Duration,
    mean: Duration,
}

fn stats(mut d: Vec<Duration>) -> Stats {
    d.sort();
    let n = d.len();
    let pct = |p: f64| d[((p / 100.0) * n as f64).ceil() as usize - 1];
    let sum: Duration = d.iter().sum();
    Stats {
        min: d[0],
        p50: pct(50.0),
        p99: pct(99.0),
        max: d[n - 1],
        mean: sum / (n as u32),
    }
}

fn fmt(d: Duration) -> String {
    format!("{:.3} ms", d.as_secs_f64() * 1000.0)
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args = parse_args()?;
    let mut failures: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    lines.push("# Rust MCP 网关 阶段 1 — 验收报告".to_string());
    lines.push(String::new());
    lines.push("- 客户端：tower-mcp McpClient；网关经 HttpClientTransport（Streamable HTTP），直连桩经 StdioClientTransport".to_string());
    lines.push(format!("- 网关 URL：{}；presets 文件：{}", args.url, args.presets.display()));
    lines.push(format!("- 方法：串行调用，单会话；warmup {} 次不计时，计时 {} 次；百分位 = nearest-rank", args.warmup, args.n));
    lines.push(String::new());

    // Expected allow-lists from the presets file (read-only reference).
    // Allow-list entries use the `server:tool` form; the gateway
    // advertises `server.tool` (tower-mcp rejects ':'), so translate.
    let presets_text = std::fs::read_to_string(&args.presets)?;
    let presets_json: serde_json::Value = serde_json::from_str(&presets_text)?;
    let allow = |name: &str| -> HashSet<String> {
        presets_json["presets"][name]["toolPolicy"]["allow"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|v| v.as_str().map(|s| s.replacen(':', ".", 1)))
                    .collect()
            })
            .unwrap_or_default()
    };

    // ---- 1. Three presets: counts + membership ----
    lines.push("## 1. 三 preset 的 tools/list 数量与 allow-list".to_string());
    let mut ops_client: Option<McpClient> = None;
    for preset in ["gbrain-inbox", "gbrain-memory", "gbrain-ops"] {
        let expected = allow(preset);
        let url = format!("{}?preset={}", args.url, preset);
        let client = McpClient::connect(HttpClientTransport::new(url)).await?;
        let init = client.initialize("acceptance-test-stage1", "0.1.0").await?;
        if init.server_info.name != "rust-mcp-gateway" {
            failures.push(format!("{preset}: server name is {:?}, want rust-mcp-gateway", init.server_info.name));
        }
        let listed = client.list_tools().await?;
        let names: HashSet<String> =
            listed.tools.iter().map(|t| t.name.clone()).collect();
        lines.push(format!(
            "- {preset}：{} 个工具（期望 {} 个）",
            names.len(),
            expected.len()
        ));
        if names.len() != expected.len() {
            failures.push(format!(
                "{preset}: listed {} tools, want {}",
                names.len(),
                expected.len()
            ));
        }
        for extra in names.difference(&expected) {
            failures.push(format!("{preset}: listed tool {extra} not in allow-list"));
        }
        for missing in expected.difference(&names) {
            failures.push(format!("{preset}: allow-listed tool {missing} not listed"));
        }
        if preset == "gbrain-ops" {
            ops_client = Some(client);
        }
    }

    let gw = ops_client.ok_or("gbrain-ops client missing")?;

    // ---- 2. Allowed call reaches the right stub; denied call fails ----
    lines.push(String::new());
    lines.push("## 2. tools/call：放行与拒绝".to_string());
    let r = gw.call_tool("gbrain.get_page", json!({})).await?;
    let payload: serde_json::Value =
        serde_json::from_str(&r.all_text()).unwrap_or(serde_json::Value::Null);
    lines.push(format!("- gbrain.get_page -> {}", r.all_text()));
    if r.is_error || payload["stub_server"] != "gbrain" || payload["tool"] != "get_page" {
        failures.push(format!(
            "gbrain.get_page wrong: is_error={} payload={:?}",
            r.is_error, payload
        ));
    }
    // github.get_me is in the gbrain-ops allow-list but NOT in gbrain-inbox's;
    // use a fresh gbrain-inbox session to prove the denial.
    let inbox = McpClient::connect(HttpClientTransport::new(format!(
        "{}?preset=gbrain-inbox",
        args.url
    )))
    .await?;
    inbox.initialize("acceptance-test-stage1", "0.1.0").await?;
    match inbox.call_tool("github.get_me", json!({})).await {
        Ok(r) => {
            failures.push(format!(
                "gbrain-inbox github.get_me should fail, got is_error={} text={:?}",
                r.is_error,
                r.all_text()
            ));
        }
        Err(e) => {
            lines.push(format!("- gbrain-inbox github.get_me 拒绝：{e}"));
        }
    }

    // ---- 3. Default / unknown preset list 0 tools ----
    lines.push(String::new());
    lines.push("## 3. default 与未知 preset（fail-closed）".to_string());
    for label in ["<no preset>", "preset=does-not-exist"] {
        let url = if label == "<no preset>" {
            args.url.clone()
        } else {
            format!("{}?preset=does-not-exist", args.url)
        };
        let client = McpClient::connect(HttpClientTransport::new(url)).await?;
        client.initialize("acceptance-test-stage1", "0.1.0").await?;
        let listed = client.list_tools().await?;
        lines.push(format!("- {label}：{} 个工具（期望 0 个）", listed.tools.len()));
        if !listed.tools.is_empty() {
            failures.push(format!("{label}: listed {} tools, want 0", listed.tools.len()));
        }
    }

    // ---- 4. Latency: tools/list + tools/call vs direct stub ----
    lines.push(String::new());
    lines.push("## 4. 延迟".to_string());
    let mut list_durations = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        gw.list_tools().await?;
        list_durations.push(t0.elapsed());
    }
    let list_stats = stats(list_durations);
    lines.push(format!(
        "- tools/list gbrain-ops（50 次）：min {} / p50 {} / p99 {} / max {}",
        fmt(list_stats.min),
        fmt(list_stats.p50),
        fmt(list_stats.p99),
        fmt(list_stats.max)
    ));
    if list_stats.p50 >= Duration::from_millis(50) {
        failures.push(format!("tools/list p50 = {}, want < 50 ms", fmt(list_stats.p50)));
    }
    if list_stats.p99 >= Duration::from_millis(200) {
        failures.push(format!("tools/list p99 = {}, want < 200 ms", fmt(list_stats.p99)));
    }

    for i in 0..args.warmup {
        gw.call_tool("gbrain.get_page", json!({"probe": i})).await?;
    }
    let mut gw_durations = Vec::with_capacity(args.n);
    for i in 0..args.n {
        let t0 = Instant::now();
        let r = gw.call_tool("gbrain.get_page", json!({"probe": i})).await?;
        gw_durations.push(t0.elapsed());
        if r.is_error {
            failures.push(format!("timed call {i} returned is_error"));
            break;
        }
    }
    let gw_stats = stats(gw_durations);
    lines.push(format!(
        "- 经网关 tools/call gbrain.get_page（n={}）：min {} / p50 {} / p99 {} / max {} / mean {}",
        args.n,
        fmt(gw_stats.min),
        fmt(gw_stats.p50),
        fmt(gw_stats.p99),
        fmt(gw_stats.max),
        fmt(gw_stats.mean)
    ));

    // Direct baseline: gbrain stub over stdio, same tool.
    let direct = McpClient::connect(
        StdioClientTransport::spawn(
            args.stub.to_str().ok_or("stub path is not UTF-8")?,
            &["--tools", "stubs/gbrain.tools.json"],
        )
        .await?,
    )
    .await?;
    direct.initialize("acceptance-test-stage1", "0.1.0").await?;
    for i in 0..args.warmup {
        direct.call_tool("get_page", json!({"probe": i})).await?;
    }
    let mut direct_durations = Vec::with_capacity(args.n);
    for i in 0..args.n {
        let t0 = Instant::now();
        direct.call_tool("get_page", json!({"probe": i})).await?;
        direct_durations.push(t0.elapsed());
    }
    let direct_stats = stats(direct_durations);
    lines.push(format!(
        "- 直连 gbrain 桩 tools/call（n={}）：min {} / p50 {} / p99 {} / max {}",
        args.n,
        fmt(direct_stats.min),
        fmt(direct_stats.p50),
        fmt(direct_stats.p99),
        fmt(direct_stats.max)
    ));
    let overhead_p50 = gw_stats.p50.saturating_sub(direct_stats.p50);
    lines.push(format!("- 网关引入的额外开销 p50 = {}", fmt(overhead_p50)));
    if overhead_p50 >= Duration::from_millis(100) {
        failures.push(format!("call overhead p50 = {}, want < 100 ms", fmt(overhead_p50)));
    }

    lines.push(String::new());
    if failures.is_empty() {
        lines.push("## 结论：通过（PASS）— 三 preset 13/31/116 对上，放行/拒绝/默认 0 工具全通，延迟在线内".to_string());
    } else {
        lines.push("## 结论：未通过（FAIL）".to_string());
        for f in &failures {
            lines.push(format!("- {f}"));
        }
    }

    let report = lines.join("\n");
    println!("{report}");
    if let Some(path) = &args.report {
        std::fs::write(path, format!("{report}\n"))?;
        println!("\n报告已写入 {}", path.display());
    }
    if failures.is_empty() {
        Ok(())
    } else {
        std::process::exit(1);
    }
}
