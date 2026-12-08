# 构建历史（精简版）

Hulaoguan 如何一步步建成、每个阶段如何验证。这是简短的公开记录；原始工作笔记（各阶段计划、进度日志、交付报告、迁移 runbook）不公开。

## 验收线

本项目对自己的验收线，阶段 0 之前已定：

- `tools/list` p50 < 50 ms，p99 < 200 ms。
- 单次调用开销 p50 < 100 ms。
- 任何单次请求超过 5 秒都算冻住。
- 稳态 RSS < 1 GB，增长 < 50 MB/小时。

## 阶段 0 — 骨架（2026-12-06）

单个 stdio echo 下游、Streamable HTTP、`initialize` + `tools/list` + `tools/call` 直通，无鉴权。对着 echo 下游端到端验证，网关开销与直连下游的基线对照测量（两个数都报，不只报一个）。

地基决策：tower-mcp `=0.30.2`（钉死，不追新）、tokio + axum、Rust 1.92.0。一个早期发现影响了设计：0.30.2 里 `McpProxy` 只能经 stdio 提供服务，而 `HttpTransport` 只接受 `McpRouter`——所以阶段 0 经路由器转发，而不是经代理。

## 阶段 1 — 聚合（2026-12-06）

12 个桩下游并行聚合、预设/tag 过滤、配置加载、单次调用 5 秒超时、失败 3 次熔断 30 秒。用桩工具列表验证（工具名是真实的，schema 是占位，只有一个下游的 76 个工具列表是无凭据拉到的）。这里发现一个 tower-mcp 的怪癖：广告的工具名里不能含 `:`，所以网关广告 `server.tool`，而 allow-list 保持 `server:tool`。

## 阶段 2 — OAuth 服务端（2026-12-06）

OAuth 2.1 与 PKCE。`oauth2` crate 只提供协议骨架（PKCE 类型、客户端/令牌 newtype）；存储与授权同意均为手写。特意不拉 `openidconnect`：流程不发 `id_token`，也没有 userinfo 端点。

## 阶段 3 — Tailscale 身份鉴权（2026-12-06）

经本地 `tailscaled` Unix socket 做 whois（2 秒超时）、短名规范化、60 秒缓存、映射文件变了就重读。分支规则按 header 的*有无*，不按校验结果：带 `Authorization` 头的请求只走 Bearer，不带头的只走 Tailscale。用假 `tailscaled` 与 9 轮 19 个用例的自测验证（含坏 Bearer 必须 401、绝不回落的用例）。

## 阶段 4 — 会话（2026-12-06）

落盘记日志的会话存储（每会话一个文件，直写内存映射）。容量计数读存活注册表的长度，不用自增计数器——旧网关的计数器只增不减，约 5 小时就满了。实现者自验 8/8（生命周期、容量、过期、取消、计数），部署前又独立复验过。

## 阶段 5 — 加固、逐项对照验证、切流（2026-12-07）

### 1.1 musl 静态构建（步骤）

- 工具链：zig 0.15.1，由 CI 下载。包装器把 cc-rs/rustc 传来的 `--target=<rust-triple>` 参数过滤掉，因为 zig 拒绝 `unknown` 厂商字段。
- `RUSTFLAGS="--cfg tokio_unstable -C link-self-contained=no"`（`--cfg tokio_unstable` 运行时必需；`-C link-self-contained=no` 修重复的 `_start` 链接错误）。
- `cargo build --release --locked --target
  x86_64-unknown-linux-musl`（以及 `aarch64-unknown-linux-musl`）。
- 两个二进制都是静态、单文件、不到 50 MB。

构建中踩到三个坑，都已修：

1. `musl.cc` 的 32 位交叉编译器在只支持 64 位的内核上段错误——改用 zig。
2. zig 拒绝 Rust 风格的 triple（`x86_64-unknown-linux-musl`）——包装器去掉 `--target=*`，钉死 zig 自己的 triple。
3. Rust 自带的 `rcrt1.o` 与 zig 的 `crt1.o` 都定义了 `_start`——用 `-C link-self-contained=no` 修好。

### 1.2 逐项对照验证

会话生命周期（TTL 过期、容量、1024 次 DELETE、RSS 回落基线）、工具数量，以及同场负载对比：60,000 次请求、零冻住，而旧网关多数时间都在冻住。本阶段探针发现一个 bug：whois 客户端不解码分块响应体（见 CHANGELOG）。

### 1.3 切流

Rust 网关接管主网关端口，三个预设全绿验证通过；旧网关次日退役。网关自此一直在生产运行，包括日志泛滥修法（每次 `tools/list`、每个工具一条 `info!`，每次请求约 63.8 KB），日志增长因此降了约 35 倍。
