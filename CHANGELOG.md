# 变更日志

Hulaoguan 的所有重要变更都记在这里。日期为 2026-12，即网关构建并切流到生产的月份。

## [0.1.2] — 2026-12-09

- 修版本号自报：`initialize` 返回的 `serverInfo.version` 之前写死为 `0.1.0`（`src/main.rs:586`），与 `Cargo.toml` 脱节；现改为 `env!("CARGO_PKG_VERSION")`，跟 `Cargo.toml` 走，实测自报 `0.1.2`。功能未变。

## [0.1.1] — 2026-12-08

- 全中文：README、SPEC、变更日志、构建历史已翻成中文；管理登录页、授权同意页与全部 OAuth／Bearer 错误提示均为中文（错误码仍为英文协议常量，如 `invalid_client`、`invalid_grant`）。

## [0.1.0] — 2026-12-08（首个公开版本）

即生产中运行的网关：阶段 0–5、日志泛滥修法（"fix A"）与分块 whois 解码修法。

### 阶段 0 — 骨架（2026-12-06）

- 单个 stdio echo 下游、Streamable HTTP 传输、`initialize` + `tools/list` + `tools/call` 直通，无鉴权。
- 地基钉死：tower-mcp `=0.30.2`（`http` + `http-client` 特性）、tokio、axum、Rust 1.92.0。
- 验收目标已定：网关开销 p50 < 50 ms。

### 阶段 1 — 聚合（2026-12-06）

- 并行连接下游；合并工具目录。
- 预设/tag 过滤：`?preset=` 选择预设；没授到的预设返回空工具列表。
- 工具名对外广告为 `server.tool`（tower-mcp 0.30.2 禁止广告名里出现 `:`）；allow-list 保持 `server:tool`。
- 单次 `tools/call` 5 秒超时；一个下游失败 3 次就熔断 30 秒。
- 从 `mcp.json` 形制的配置文件与预设文件加载配置。

### 阶段 2 — OAuth 服务端（2026-12-06）

- OAuth 2.1 服务端：PKCE 授权码流程、令牌存储、授权同意、管理端点。存储与授权同意均为手写，建在 `oauth2` crate 的协议类型之上。
- 只发访问令牌：无 `id_token`，无 userinfo 端点。

### 阶段 3 — Tailscale 身份鉴权（2026-12-06）

- 经本地 `tailscaled` Unix socket 做 whois（2 秒超时）：peer IP → MagicDNS 名 + 稳定节点 id。
- 短名规范化、60 秒 whois 缓存、映射文件变了就重读。
- 按 header 有无分支：带 `Authorization` 头的请求只走 Bearer；不带头的只走 Tailscale。坏的 Bearer 令牌绝不回落到 Tailscale。所有失败都fail-closed。
- 启动参数：`--enable-tailscale-auth`、`--tailscale-mapping-file`、`--tailscale-socket`。

### 阶段 4 — 会话管理（2026-12-06）

- 落盘记日志的会话存储（每会话一个文件，直写内存映射）；会话不跨重启保留。
- TTL 1800 秒，每 60 秒清理一次，容量 1024 个存活会话。超过容量后，新的 `initialize` 返回 `503`、错误码 `-32000`（"Session capacity exhausted"）。
- 每会话审计备注（客户端 id、授得的 tag、预设、鉴权方式），记在 `initialize` 成功时。
- 仅供测试的参数：`--session-ttl-secs`、`--session-cleanup-interval-secs`。

### 阶段 5 — 加固、逐项对照验证、切流（2026-12-07）

- x86_64 与 aarch64 的 musl 静态构建（zig 0.15.1 交叉工具链），接入 CI（`.github/workflows/build-musl.yml`）。
- 与旧网关逐项对照验证：工具数量、会话生命周期（TTL 过期、容量：第 1025 个会话 → `503 -32000`、1024 次 DELETE、RSS 回落基线），以及同场负载对比——60,000 次请求、零冻住，而旧网关多数时间都在冻住。
- 生产切流：Rust 网关接管了主网关端口；旧网关次日退役。

### 修法 A — 日志泛滥（2026-12-07/08）

- 每次 `tools/list` 请求、每个工具打一条 `info!` 日志（`src/main.rs:647`），每次请求写约 63.8 KB，14.35 小时写了约 54.9 GB。改为 `tracing::debug!`。日志增长从约 268 KB/分钟降到约 7.3 KB/分钟（约 35 倍）。

### 分块 whois 解码（2026-12-07/08）

- Tailscale whois 客户端只懂 `Content-Length` 响应体。whois JSON 一过 2048 字节，`tailscaled` 就以 `Transfer-Encoding: chunked` 应答，原始分块帧污染了 JSON 解析，whois fail-closed。
- 在 `src/oauth/tailscale.rs` 里加了 `decode_chunked_body`（RFC 9112 §7.1）：分块扩展与 trailer 接受后忽略，解码后大小设上限，任何格式不对的分帧都fail-closed。分块现已优先于 `Content-Length`（RFC 9112 §6.1）。
- 7 个单元测试：单分块 Wikipedia 示例、2070 字节生产形态 JSON 往返、多分块带扩展、trailer、空响应体、格式不对的输入fail-closed、超容量fail-closed。

### CI — release 产物名（2026-12-08）

- release 任务把两个 musl 二进制以同一个产物名（`rust-mcp-gateway`）上传；第二次上传以 HTTP 404 失败。两个二进制现在以不同的名字上传（`rust-mcp-gateway-x86_64-musl`、`rust-mcp-gateway-aarch64-musl`）。
