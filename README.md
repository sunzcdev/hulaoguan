# Hulaoguan（虎牢关）—— 一个 Rust MCP 网关

Hulaoguan（虎牢关）是自研的 Rust MCP 网关。它坐在一组下游 MCP 服务器前面，把它们聚合成一个 Streamable HTTP 端点，支持按客户端划分的预设、OAuth 2.1 鉴权、Tailscale 身份鉴权和会话管理。

它是为了替换一个负载下一再冻住的 Node.js 网关而建的：同场对比中，本网关跑了 60,000 次请求、零冻住，而旧网关多数时间都在冻住。网关是单个静态二进制（musl），不到 50 MB，没有运行时依赖。

> 状态：当前版本 v0.1.2（修版本号自报，见变更日志）。v0.1.1 是全中文版，v0.1.0 是首个公开版本，覆盖下面阶段 0–5：聚合、OAuth、Tailscale 鉴权、会话、加固与生产切流。走到这里的设计、阶段计划与验收报告见 `CHANGELOG.md` 与 `docs/HISTORY.md`；原始构建过程的工作笔记有意不收录。

## 功能

- **聚合下游 MCP 服务器** —— 启动时并行连接 stdio 与 HTTP 下游，合并成一个工具目录。工具名对外广告为 `server.tool`；allow-list 保持原来的 `server:tool` 形式。
- **预设决定客户端能看到什么** —— `?preset=` 查询参数选择预设；每个预设是一条 tag 查询加可选的工具 allow-list。客户端要了一个没授给它的预设，得到的是空目录（initialize 成功，`tools/list` 返回 0 个工具）。
- **OAuth 2.1 服务端** —— PKCE 授权码流程，存储与授权同意页均为手写。它只发访问令牌，不发身份令牌：没有 `id_token`，也没有 userinfo 端点。
- **两条鉴权路径，绝不混用** —— 带 `Authorization` 头的请求只按 Bearer 令牌校验；不带头的请求只按 Tailscale 身份校验（peer IP 取自 socket，经本地 `tailscaled` whois API 解析）。坏的 Bearer 令牌直接拒绝，绝不回落到 Tailscale。任何鉴权失败都关闭请求（fail-closed）。
- **Tailscale 身份** —— peer IP 映射到 MagicDNS 短名与稳定节点 id，在映射文件里查：映射文件授予 `tag:` 作用域（客户端能看到哪些预设的 tag）与 `preset:` 作用域（能要哪些预设）。映射文件变了就重读；whois 应答缓存 60 秒。
- **会话** —— 每个会话落盘记日志（每会话一个文件），TTL 30 分钟，每 60 秒清理一次，容量 1024 个存活会话。超过容量后，新的 `initialize` 返回 `503`、错误码 `-32000`，而不是挂住。
- **安全阀** —— 单次 `tools/call` 5 秒超时；一个下游连续失败 3 次就熔断 30 秒。分块（`Transfer-Encoding: chunked`）whois 响应体按 RFC 9112 §7.1 解码；分帧格式不对就fail-closed。

## 快速上手

需要 Rust 1.92.0（CI 中钉死；`rustup` 工具链 `1.92.0`）。

```bash
cargo build --release
```

构建需要 `RUSTFLAGS="--cfg tokio_unstable"`（tokio-console 诊断是编译进去的；不加这个 flag，二进制启动即 panic）：

```bash
RUSTFLAGS="--cfg tokio_unstable" cargo build --release --locked
./target/release/rust-mcp-gateway --help
```

运行：

```bash
./target/release/rust-mcp-gateway \
  --config config.example.json \
  --presets presets.example.json \
  --host 127.0.0.1 --port 18080 --no-auth
```

然后另开一个终端，确认它在应答：

```bash
curl -s http://127.0.0.1:18080/health
```

`/health` 是公开的。除此之外都需要一个会话：先发 MCP `initialize`，再在同一个会话上发 `tools/list` 与 `tools/call`。`tests/` 目录里有一个只用标准库的最小客户端（`mcp_client.py`），做的正是这件事。

`--no-auth` 关闭 Bearer 门禁，仅供本地试用。鉴权开启时（默认），每个 MCP 请求都需要 Bearer 令牌：首次启动时，网关把随机生成的 operator 口令写进 `data-oauth-<port>/admin-bootstrap.json`（0600）。用它以 `operator` 身份登录 `POST /admin/api/session/login`，再走 OAuth 2.1 流程（动态客户端注册 → 授权 → 授权同意 → 换令牌）；`tests/oauth_client.py` 对着运行中的网关实现了完整流程。

## 配置

### 下游 —— `config.example.json`

```json
{
  "mcpServers": {
    "echo": {
      "type": "stdio",
      "command": "./target/release/echo-downstream",
      "tags": ["default"]
    },
    "github": {
      "type": "stdio",
      "command": "./target/release/stub-downstream",
      "args": ["--tools", "stubs/github.tools.json"],
      "tags": ["github"]
    },
    "search": {
      "type": "http",
      "url": "http://127.0.0.1:9103/mcp",
      "headers": { "Authorization": "Bearer <token>" },
      "tags": ["search"]
    }
  }
}
```

- `type` 是 `"stdio"` 或 `"http"`。
- stdio 下游接受 `command`、`args` 与可选的 `env`。
- HTTP 下游接受 `url` 与可选的静态 `headers`。
- `tags` 决定哪些预设能看到该下游。真实凭据不要写进这个文件：示例自带占位符，真实文件已加入 git-ignored。

### 预设 —— `presets.example.json`

```json
{
  "version": "1.0.0",
  "presets": {
    "default": { "tagQuery": ["default"] },
    "github-only": {
      "tagQuery": ["github"],
      "toolPolicy": { "allow": ["github:create_repository"] }
    }
  }
}
```

预设按 tag 选择下游，还可以用工具 allow-list 进一步收窄。客户端的预设由鉴权层授予（Bearer 作用域或 Tailscale 映射文件）；没授到的预设返回空工具列表，不是报错。

### Tailscale 鉴权 —— 映射文件

这样开启：

```bash
./target/release/rust-mcp-gateway \
  --config config.example.json --presets presets.example.json \
  --host 192.0.2.5 --port 8003 \
  --enable-tailscale-auth \
  --tailscale-mapping-file /etc/hulaoguan/tailscale-auth.json \
  --tailscale-socket /var/run/tailscale/tailscaled.sock
```

映射文件把节点短名或稳定 id 映射到客户端 id 与作用域：

```json
{
  "version": 1,
  "nodes": {
    "gateway": {
      "clientId": "gateway",
      "scopes": ["tag:default", "preset:default"]
    }
  }
}
```

不加 `--enable-tailscale-auth` 时，不带 `Authorization` 头的请求会被以 `401 Missing Authorization header` 拒绝（保留阶段 2 的行为）。只绑定内网地址；生产网关绝不要绑定 `0.0.0.0`。

## 阶段（按构建顺序）

| 阶段 | 落地内容 |
|---|---|
| 0 — 骨架 | 单个 stdio echo 下游，Streamable HTTP，`initialize` + `tools/list` + `tools/call` 直通，无鉴权。验收目标：网关开销 p50 < 50 ms。 |
| 1 — 聚合 | 并行连接下游、合并工具目录、预设/tag 过滤、配置加载、单次调用 5 秒超时、连续失败 3 次熔断 30 秒。 |
| 2 — OAuth 服务端 | OAuth 2.1 与 PKCE、令牌存储、授权同意、管理端点。无 `id_token`，无 userinfo。 |
| 3 — Tailscale 鉴权 | 经本地 `tailscaled` socket 做 whois（2 秒超时）、短名规范化、60 秒缓存、映射文件重读、按 header 有无分支、fail-closed。 |
| 4 — 会话 | 落盘记日志的会话存储、1800 秒 TTL、60 秒清理、1024 会话容量门（`503`，`-32000`）、每会话审计备注。 |
| 5 — 加固与切流 | musl 静态构建（x86_64 + aarch64，CI），与旧网关逐项对照验证（工具数量、会话生命周期、容量），分块 whois 解码修法，生产切流。 |

本项目对自己的验收线：`tools/list` p50 < 50 ms、p99 < 200 ms，单次调用开销 p50 < 100 ms，任何超过 5 秒的请求都算冻住，稳态 RSS < 1 GB、增长 < 50 MB/小时。

## 测试

```bash
# 单元测试（含分块响应体解码器的用例）
RUSTFLAGS="--cfg tokio_unstable" cargo test --release --locked --offline

# 验收客户端（先构建，再指向运行中的网关）
./target/release/acceptance-test --url http://127.0.0.1:18080 --n 200
./target/release/acceptance-test-stage1 --url http://127.0.0.1:18081
```

`tests/mcp_client.py` 是只用标准库的最小客户端；`tests/probe_latency.py` 用于对着运行中的网关测延迟。`tools/fake_tailscaled.py` 是测试 Tailscale 鉴权用的假 tailscaled，不用真 tailnet。桩工具列表在 `stubs/` 里；除工具名是真实的之外，都是占位 schema。

## 静态构建（CI）

`.github/workflows/build-musl.yml` 在每次推送到 `main` 时构建两个目标（zig 0.15.1 交叉工具链，`cargo build --release --locked --target <triple>`），逐个验证二进制（静态、< 50 MB），并发布到每次提交的 release（`ci-<short-sha>`）。产物名为 `rust-mcp-gateway-x86_64-musl` 与 `rust-mcp-gateway-aarch64-musl`。

要在本地构建同样的二进制，精确步骤见 `docs/HISTORY.md` §1.1（zig 包装器、`RUSTFLAGS` 与三个坑：32 位 musl-gcc 段错误、zig 拒绝 Rust triple、重复的 `_start` 链接错误）。

## 仓库布局

| 路径 | 内容 |
|---|---|
| `src/` | 网关：`main.rs`（CLI、分层）、`config.rs`、`downstream.rs`、`oauth/`（服务端、Tailscale 鉴权、会话、限流） |
| `src/bin/` | `echo-downstream`、`stub-downstream`、`acceptance-test`、`acceptance-test-stage1` |
| `config.example.json`、`presets.example.json` | 示例配置（复制后填自己的） |
| `stubs/`、`stubs-real/` | 验收套件用的桩工具列表 |
| `tests/` | 最小客户端与探针 |
| `tools/` | 测试用假 tailscaled、slowpoke 桩 |
| `.github/workflows/build-musl.yml` | musl CI（x86_64 + aarch64） |
| `SPEC.md` | 设计规范，阶段 0–4（通用示例，不含生产值） |
| `docs/HISTORY.md` | 精简构建历史：每个阶段如何验证 |

## 许可证

Apache License 2.0 —— 见 `LICENSE`。贡献按同一许可证接受。
