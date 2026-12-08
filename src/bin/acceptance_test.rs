//! Stage 0 acceptance test.
//!
//! Talks to the gateway over Streamable HTTP as a plain MCP client
//! (tower-mcp `McpClient` + `HttpClientTransport`), then measures the same
//! calls made directly against the downstream over stdio for a baseline.
//!
//! Method (written out so the numbers mean something):
//! - client: tower-mcp `McpClient`, gateway via `HttpClientTransport` at
//!   `--url` (default http://127.0.0.1:18080), direct via
//!   `StdioClientTransport` spawning `--downstream`.
//! - calls are sequential (no concurrency), one session per leg.
//! - `--warmup` calls first (default 10, untimed), then `--n` timed
//!   `tools/call` of `echo` with `{"text": "hello-stage0-<i>"}` (default 200).
//! - percentile = nearest-rank on the sorted durations
//!   (`p50 = sorted[ceil(0.50*n)-1]`); mean/min/max also reported.
//! - pass = functional checks all green AND gateway tools/call p50 < 50ms.
//!   Both the gateway end-to-end p50 and the gateway-minus-direct overhead
//!   p50 are reported; the gate is on the end-to-end p50 (the stricter
//!   reading of "p50 开销 < 50ms").
//!
//! Exit code 0 on pass, 1 on any failure. `--report <path>` also writes the
//! report to a file.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use serde_json::json;
use tower_mcp::client::{HttpClientTransport, McpClient, StdioClientTransport};
use tower_mcp::BoxError;

struct Args {
    url: String,
    downstream: PathBuf,
    n: usize,
    warmup: usize,
    report: Option<PathBuf>,
}

fn parse_args() -> Result<Args, BoxError> {
    let mut url = "http://127.0.0.1:18080".to_string();
    let mut downstream: Option<PathBuf> = None;
    let mut n = 200usize;
    let mut warmup = 10usize;
    let mut report: Option<PathBuf> = None;
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "--url" => url = it.next().ok_or("--url needs a URL")?,
            "--downstream" => downstream = Some(PathBuf::from(it.next().ok_or("--downstream needs a path")?)),
            "--n" => n = it.next().ok_or("--n needs a number")?.parse().map_err(|_| "--n needs a number")?,
            "--warmup" => warmup = it.next().ok_or("--warmup needs a number")?.parse().map_err(|_| "--warmup needs a number")?,
            "--report" => report = Some(PathBuf::from(it.next().ok_or("--report needs a path")?)),
            other => return Err(format!("unknown argument: {other}").into()),
        }
    }
    let downstream = match downstream {
        Some(p) => p,
        None => {
            let exe = std::env::current_exe()?;
            let dir = exe.parent().ok_or("test binary has no parent directory")?;
            dir.join("echo-downstream")
        }
    };
    Ok(Args { url, downstream, n, warmup, report })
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

async fn timed_calls(
    client: &McpClient,
    tool: &str,
    n: usize,
    warmup: usize,
) -> Result<Vec<Duration>, BoxError> {
    for i in 0..warmup {
        let r = client
            .call_tool(tool, json!({"text": format!("hello-stage0-warmup-{i}")}))
            .await?;
        if r.is_error {
            return Err("warmup call returned is_error".into());
        }
    }
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let t0 = Instant::now();
        let r = client
            .call_tool(tool, json!({"text": format!("hello-stage0-{i}")}))
            .await?;
        out.push(t0.elapsed());
        if r.is_error {
            return Err(format!("timed call {i} returned is_error").into());
        }
        if r.all_text() != format!("echo: hello-stage0-{i}") {
            return Err(format!("timed call {i} wrong payload: {:?}", r.all_text()).into());
        }
    }
    Ok(out)
}

#[tokio::main]
async fn main() -> Result<(), BoxError> {
    let args = parse_args()?;
    let mut failures: Vec<String> = Vec::new();
    let mut lines: Vec<String> = Vec::new();
    lines.push("# Rust MCP 网关 阶段 0 — 验收报告".to_string());
    lines.push(String::new());
    lines.push(format!("- 客户端：tower-mcp McpClient；网关经 HttpClientTransport（Streamable HTTP），直连经 StdioClientTransport"));
    lines.push(format!("- 网关 URL：{}；下游：{}", args.url, args.downstream.display()));
    lines.push(format!("- 方法：串行调用，单会话；warmup {} 次不计时，计时 {} 次；百分位 = nearest-rank（p50 = sorted[ceil(0.50*n)-1]）", args.warmup, args.n));
    lines.push(String::new());

    // ---- Leg 1: gateway over Streamable HTTP ----
    lines.push("## 1. 功能：经网关 initialize / list / call".to_string());
    let gw = McpClient::connect(HttpClientTransport::new(args.url.clone())).await?;
    let init = gw.initialize("acceptance-test", "0.1.0").await?;
    lines.push(format!("- initialize：server = {} {}", init.server_info.name, init.server_info.version));
    if init.server_info.name != "rust-mcp-gateway" {
        failures.push(format!("gateway server name is {:?}, want rust-mcp-gateway", init.server_info.name));
    }
    let listed = gw.list_tools().await?;
    let names: Vec<&str> = listed.tools.iter().map(|t| t.name.as_str()).collect();
    lines.push(format!("- tools/list：{} 个工具：{:?}", names.len(), names));
    if names != ["echo"] {
        failures.push(format!("gateway tools/list = {:?}, want [\"echo\"]", names));
    }
    let echo_def = listed.tools.iter().find(|t| t.name == "echo");
    match echo_def {
        Some(d) => {
            let has_text = d.input_schema.get("properties").and_then(|p| p.get("text")).is_some();
            lines.push(format!("- echo inputSchema 含 properties.text：{}", has_text));
            if !has_text {
                failures.push("gateway echo inputSchema lacks properties.text".to_string());
            }
        }
        None => failures.push("gateway tools/list has no echo tool".to_string()),
    }
    let r = gw.call_tool("echo", json!({"text": "hello-stage0"})).await?;
    lines.push(format!("- tools/call echo {{\"text\": \"hello-stage0\"}} -> {:?}", r.all_text()));
    if r.all_text() != "echo: hello-stage0" || r.is_error {
        failures.push(format!("gateway echo call wrong: is_error={} text={:?}", r.is_error, r.all_text()));
    }

    // ---- Latency: gateway ----
    let gw_durations = timed_calls(&gw, "echo", args.n, args.warmup).await?;
    let gw_stats = stats(gw_durations);
    lines.push(String::new());
    lines.push("## 2. 延迟：经网关 tools/call（串行）".to_string());
    lines.push(format!("- n={}：min {} / p50 {} / p99 {} / max {} / mean {}", args.n, fmt(gw_stats.min), fmt(gw_stats.p50), fmt(gw_stats.p99), fmt(gw_stats.max), fmt(gw_stats.mean)));
    if gw_stats.p50 >= Duration::from_millis(50) {
        failures.push(format!("gateway tools/call p50 = {}, want < 50 ms", fmt(gw_stats.p50)));
    }

    // ---- tools/list latency (extra) ----
    let mut list_durations = Vec::with_capacity(50);
    for _ in 0..50 {
        let t0 = Instant::now();
        gw.list_tools().await?;
        list_durations.push(t0.elapsed());
    }
    let list_stats = stats(list_durations);
    lines.push(format!("- tools/list（50 次）：min {} / p50 {} / p99 {} / max {}", fmt(list_stats.min), fmt(list_stats.p50), fmt(list_stats.p99), fmt(list_stats.max)));

    // ---- Leg 2: direct to downstream over stdio (baseline) ----
    lines.push(String::new());
    lines.push("## 3. 基线：直连下游 tools/call（stdio，无网关）".to_string());
    let direct = McpClient::connect(
        StdioClientTransport::spawn(args.downstream.to_str().ok_or("downstream path is not UTF-8")?, &[]).await?,
    )
    .await?;
    direct.initialize("acceptance-test", "0.1.0").await?;
    let direct_durations = timed_calls(&direct, "echo", args.n, args.warmup).await?;
    let direct_stats = stats(direct_durations);
    lines.push(format!("- n={}：min {} / p50 {} / p99 {} / max {} / mean {}", args.n, fmt(direct_stats.min), fmt(direct_stats.p50), fmt(direct_stats.p99), fmt(direct_stats.max), fmt(direct_stats.mean)));
    let overhead_p50 = gw_stats.p50.saturating_sub(direct_stats.p50);
    lines.push(format!("- 网关引入的额外开销 p50 = 网关 p50 - 直连 p50 = {}", fmt(overhead_p50)));

    lines.push(String::new());
    if failures.is_empty() {
        lines.push(format!("## 结论：通过（PASS）— 网关 tools/call p50 {} < 50 ms，initialize/list/call 全通", fmt(gw_stats.p50)));
    } else {
        lines.push("## 结论：未通过（FAIL）".to_string());
        for f in &failures {
            lines.push(format!("- {}", f));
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
