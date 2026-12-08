# Rust MCP 网关 阶段 0–4 — SPEC（公开版）

> 公开版：已脱敏。内部工作记录（任务窗口、决策件、生产映射与端口、真实下游清单）已替换为通用示例。技术规则与验收线与实现一致。

- 批准：sun 2026-12-06 04:23 定走自研路线，阶段 0 已批开工
  - 重点：§七 阶段 0、§八 验收线
  - 路由器裁决：A（tower-mcp 地基＋分阶段实施，最小闭环先行），置信 1.0
- 日期：2026-12-06

## 1. 范围（只做阶段 0，不进阶段 1）

- 单一下游：stdio echo（简单优先）。不接 notes 以外的真下游，不接 12 下游。
- 传输：Streamable HTTP（对外）。
- 协议直通：initialize + tools/list + tools/call，直通下游，不做过滤、不做聚合。
- 无鉴权：鉴权是阶段 2、3 的活，本阶段不碰（无 Bearer、无 Tailscale、无 OAuth）。
- 单文件二进制：`cargo build --release` 产物。
- 代码落盘：`本仓库/`（本目录）。

## 2. 验收线（阶段 0 的）

1. 一个客户端能 initialize、list、call 通（端到端直通 echo 下游）。
2. p50 开销 < 50ms。
   - 测法必须写清：用的什么客户端、跑了多少次、怎么算的 p50。
   - 开销定义：网关侧直通一次 tools/call（或 tools/list）的耗时中位数；
     与直连下游的耗时对照，报告网关引入的额外开销与端到端 p50 两个数，
     不只报一个数蒙混。

## 3. 红线

- 只做阶段 0，不进阶段 1（不做 12 下游聚合、不做 preset/tag）。
- 不部署、不动生产、TS 网关（旧网关 生产端口 / 旧网关端口）不动。
- 不碰任何生产节点（只在本机跑）。
- 不写鉴权、不写 OAuth、不写会话 TTL/容量。

## 4. 环境与版本钉死

- 地基：tower-mcp，按设计钉 0.30.2，别追最新版。
- Rust 工具链：本机先查，有则用，没有再看 gateway；没有才用 rustup 装 stable。
  - 实测：本机 `~/.cargo/bin/cargo 1.92.0`、`rustc 1.92.0` 已装（`rustup show` 默认 toolchain 1.92.0），PATH 需加 `~/.cargo/bin`。无需新装。
- HTTP 服务：axum（与 tower-mcp 同生态）；异步运行时 tokio。

# Rust MCP 网关 阶段 1（聚合）— 规划

- 批准：sun 已批进阶段 1（维护者 2026-12-06 09:39 派活）
  - 重点：§七 阶段 1、§八 验收线、§二 现状基线、§五 preset/tag、§六 12 下游聚合
  - 方向已定（架构方 2026-12-06 04:44）：继续用阶段 0 的 Router 转发模式（McpRouter + 逐工具 Value 转发），McpProxy 在 0.30.2 只走 stdio，不等上游。
- 日期：2026-12-06

## 1. 范围（只做阶段 1，不进阶段 2）

- 12 下游客户端：notes、notes、notes、inbox、gpu-mcp、mail-mcp、chat-mcp、data-mcp、voice-mcp、github、graph-mcp、edge。
  - 下游配置以 gateway 现行 mcp.json 为准（经 ssh 只读，2026-12-06 实查 12 个，与设计 §二一致）；preset 以 gateway 现行 presets.json 为准（tagQuery + toolPolicy allow-list，只读）。
  - 类型：10 个 http + 2 个 stdio（notes 是 npx notes-mcp、edge 是 gateway 本机 python）。
- preset/tag 过滤：请求带 `?preset=<name>`（与 旧网关 同接口）；preset = tagQuery 选后端 + toolPolicy allow-list 滤工具；tools/list 合并平铺返回，tools/call 不在 allow-list 里 → 403；无 tag 交集 → 可见 0 个后端（fail-closed）。
- 配置加载：启动时加载，配置只在启动时读（绝不热加载）；配置文件与现行 mcp.json / presets.json 同形，降低迁移成本。
- 工具名命名空间：对外工具名带 `server:` 前缀（与 旧网关 同形，presets allow-list 用的就是 `notes:get_page` 这形）。
- 代码落盘：`本仓库/`（接阶段 0 的目录）。

### 实施中发现的偏差（2026-12-06，首构建实测）

- **分隔符 `:` 改 `.`**：tower-mcp 0.30.2 的工具名校验只允许字母数字、`_`、`-`、`.`、`/`（最长 64 字符），`:` 直接报 `Tool name ... contains invalid character ':'`，网关首构建因此起不来。改法：对外广告名用 `server.tool`（`.` 分隔），presets allow-list 保持 `server:tool` 原形，网关内用目录映射表双向翻译（filter 不解析广告名，查表得 `server:tool` 再对 allow-list）。严格前缀原则（路由器 Q3 A）不变，只换分隔符；199 个工具名里没有一个含 `.`，已加启动歧义 guard。验收的 部署基线 是数量口径，不受分隔符影响。
  - **已裁定（2026-12-06，维护者核里程碑 2 后）**：路由器裁 A（接受点号对外），置信 0.96，auto。裁决件 `决策记录-rust-stage1-separator-20261206.json`（维护者裁，sun 2026-12-06 09:54 授 Rust 中间决定权；概率 A 0.97 / B patch 上游放开冒号 0.01 / C 下划线 0.02）。统一推到阶段 5 切流前再定（上游放开则改回，否则客户端批量改名或网关侧兼容层）。并行计划 §三接口 1 已改。
  - **真联调与凭据不是“仍等架构方定”**（维护者纠正）：架构方 09:54 已批，维护者 09:55 已转我；我报里那句是旧状态，作废。真联调按已批的办（gateway 本机、测试端口只作客户端、只做 initialize/list + 只读调用），不用再等。
- **零工具下游不算掉线**：零工具桩的 tools/list 回 -32601 Method not found（tower-mcp 无工具的 router 不实现该方法）。网关把 -32601 按零工具处理（info 日志），不记为掉线；网关照常起、照常服务其余下游。notes、notes 两桩就是这种情况。
- **工具失败不走顶层 error，走 isError 结果（2026-12-06，gateway 真实例复核里 error:null 的根因，源码＋实测复现查实）**：下游协议层失败（挂／超时／回 JSON-RPC 错误）时，downstream.rs 把 tower-mcp 的 Err 转 BoxError（Display 全文保留），main.rs:262 再包成 JsonRpcError::internal_error（-32603）；tower-mcp 的 Tool::call_with_context 把一切 handler Err 转成 CallToolResult::error——线上响应是有 result、无 error 字段，详情在 result.content[0].text，isError:true。下游工具层失败（下游自己回 isError）时网关原样透传，详情在下游自己的 content 里。实测原始响应：`{"jsonrpc":"2.0","id":"c1","result":{"content":[{"type":"text","text":"JSON-RPC error: Transport error: Connection closed before the request was sent (code -32603)"}],"isError":true}}`。真正结构化丢的只有两点：下游 error 的 code 只剩文字里的 "(code N)"，data 被 Display 拍进文字。**已裁定（2026-12-06，维护者定）：这是 MCP 语义（工具失败走 isError 结果，不是顶层 JSON-RPC error），不是网关缺陷，不改代码；客户端一律读 isError + content[0].text 判工具失败，不要只读顶层 error 字段。** 框架级改顶层 error 得绕过 Tool::call_with_context，结构化可走 structured_content——两条口子都留着不动。

## 2. 验收线（既定验收线，sun 2026-12-06 04:23 定死的数值）

1. 三个 preset 的 tools/list 数量与部署基线一致。
2. 下游掉线隔离：挂 1 个不拖垮其余 11 个（掉线注入实测）。
3. 延迟仍按定死的验收线：tools/list p50 < 50ms、p99 < 200ms；单次调用开销 p50 < 100ms；单次请求超 5 秒算冻住。
4. 验收不过不进下一阶段。

## 3. 红线

- 阶段 5 之前不碰任何生产节点；本阶段只在本机/测试端口跑（网关只作客户端连下游，不改任何下游配置），TS 网关不动。
- 令牌迁移方向已定（见 §8），不在本阶段动。
- 凭据：只记位置，不经聊天传值；要凭据的下游先报维护者定，不自己绕路去拿凭据。
- 不写鉴权、不写 OAuth、不写会话 TTL/容量（那是阶段 2、3、4 的活）。

## 4. 估算

- 2–3 周。超估算 50% 就重估并报维护者。

## 5. 关键决策

1. 配置格式：**沿用现行 JSON 同形**（零迁移、验收直接对照）。
2. 掉线隔离：**保守值：connect 2 秒、单次调用 5 秒、连续 3 次失败熔断 30 秒**。实现补充：下游 list 并行拉取＋工具目录缓存，死下游不阻塞 tools/list；熔断期间该下游从 list 跳过、call 直接报错。
3. 命名空间：**严格前缀：一律 `server:tool`，同一 server 内重名则启动报错**。
4. 测试路子：**本地桩替身**。本机用桩下游模拟下游工具清单，先跑通聚合＋preset＋隔离逻辑；真下游联调后补。

# Rust MCP 网关 阶段 2（OAuth 服务端）— 实现方开发

- 批准：sun 2026-12-06 10:48 批进阶段 2；令牌迁移方向已定 B（计划窗口重发令牌），路由器裁，置信 1.0，auto，裁决件 `决策记录-rust-stage2-token-direction-20261206.json`
- 日期：2026-12-06

## 1. 范围（只做阶段 2 实现方，不进阶段 3/4/5）

- OAuth 2.1 服务端本体：授权码 + PKCE（S256）、刷新、吊销、DCR、令牌存储、consent 页（admin 会话 + CSRF）、Bearer 优先。
- 协议骨架用 `oauth2` crate（设计文档 定；PKCE 校验走其 `PkceCodeChallenge` 类型复算比对，令牌/客户端走其 newtype）；`openidconnect` 不拉——本项目流不发 id_token、无 userinfo，OIDC 服务端面为空，拉进来是死依赖（偏差，记于 §6）。
- 令牌存储与 consent 页自己写（本项目语义：DCR 永久注册、令牌文件 600、admin 会话 + CSRF、文件形态与 旧网关 同形：`sess-`／`refresh_family_`／`refresh_lookup_`／`code-`）。
- Bearer 校验接入 MCP 路：有头只走 Bearer，坏 Bearer 401 不穿透；无头 401（fail-closed；Tailscale 路是阶段 3 的活，本阶段不写、不用无头放行冒充它）。
- 只动 `src/` 与配置，不动 `tests/`、`deploy/`。端口 **18084**（本机 127.0.0.1）。
- 阶段 2 只落迁移方案、不执行重发；重发执行在阶段 5、归部署方。迁移方案落盘是 部署方的活（runbook），实现方只保证服务端具备重发所需的 DCR＋consent＋写盘＋验证能力。

## 2. 行为参照（旧网关 本项目 fork，生产 HEAD ；SDK 侧以 node_modules 的 @modelcontextprotocol/sdk 为准）

端点（挂在网关根上，与 旧网关 的 mcpAuthRouter 同形）：
- `GET /.well-known/oauth-authorization-server`（RFC 8414）：issuer、authorization_endpoint `/authorize`、token_endpoint `/token`、registration_endpoint `/register`、revocation_endpoint `/revoke`、response_types_supported `["code"]`、code_challenge_methods_supported `["S256"]`、token_endpoint_auth_methods_supported `["client_secret_post","none"]`、grant_types_supported `["authorization_code","refresh_token"]`、scopes_supported `tag:<tag>…`。
- `GET /.well-known/oauth-protected-resource`（RFC 9728）：resource、authorization_servers `[issuer]`、scopes_supported、resource_name。
- `POST /register`（DCR，JSON，201）：`client_id`（UUID）、`client_secret`（32 随机字节 hex，公开客户端 `token_endpoint_auth_method:"none"` 时不发）、`client_secret_expires_at: 0`（永不过期；SDK 默认 30 天，本项目 DCR 永久注册，见 §6 偏差）、`redirect_uris`、`grant_types`、`response_types`、`scope` 原样回。`redirect_uris` 校验（契约 R-02/R-03）：缺失或空 → 400；任一不是 loopback（`http://localhost|127.0.0.1|[::1]` 任意端口，或 `https` 同形）→ 400 `invalid_redirect_uri`（非 loopback 的 https 也拒——本机测试实例只认 loopback 回调）。限流 20 次/小时/IP（SDK 默认；旧网关 侧用的是服务端统一限流，见 §6）。
- `GET /authorize` 与 `GET /oauth/authorize`（同义，两个都挂）：先校验参数，错了直接 400（见下），对了才 303 到 `/admin/oauth/authorize?<原 query>`（旧网关 的 operatorConsentRoutes 同形，但校验前移——契约 A 组要求 authorize 端点本身对错参数回 ≥400，套件不跟随 303）。`POST /authorize`（表单）同。直接 400 的情形：未知 client_id → `invalid_client`；redirect_uri 未注册 → `invalid_request`；`response_type` 非 `code` → `unsupported_response_type`（OAuth 2.1 禁 implicit，契约 §4；SDK 本是 302 回调带错，契约要 400，契约赢）；缺 `code_challenge` 或 `code_challenge_method` 非 `S256` → `invalid_request`；scope 缺失或空串 → `invalid_scope`（契约 §3.4“scope 不可为空，否则 400”；旧网关 是空 scope 默认全部 tags，契约赢——因此 旧网关 §5 的无 scope 票在本套件 M-07 走 SKIP 分支，套件有显式 skip）；scope 里有未知 tag／preset → `invalid_scope`。校验通过才 303，同意页的勾选按请求 scopes 预勾。
- `GET /admin/oauth/authorize`（admin 会话守卫）：无 admin 账号 → 403 `admin_setup_required`；无有效会话 → 401 HTML `Sign in to approve access`（链向 `/admin`）；参数错分两段——client_id／redirect_uri 错（未知客户端、未注册 redirect_uri、多 redirect_uri 未指定）直接 400 `invalid_client`／`invalid_request`；response_type 非 `code`／缺 code_challenge／challenge 方法非 S256／scope 缺失，在 authorize 端点已先行 400（见上条，契约 A 组）。scope 校验：`tag:<tag>` 须是现行 tags、`preset:<preset>` 须是现行 preset，否则 400 `invalid_scope`；最终授权以同意页提交的 scopes 为准（须是请求 scopes 的子集，不升级）。
- 同意页（GET `/admin/oauth/authorize` 200 HTML）：hidden `auth_request_id`（`code-` 前缀，TTL 10 分钟）＋ `csrf_token`；tag 复选框（按请求 scopes 预勾选）＋ preset 复选框（请求里的 `preset:` 全列出、默认勾选）；CSP `default-src 'none'; form-action 'self' <回调源>; style-src 'unsafe-inline'; img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'`；表单 POST 到 `/admin/oauth/consent`。
- `POST /admin/oauth/consent`（admin 会话＋CSRF 守卫；JSON 或表单均接）：缺会话 → 401；CSRF 不对 → 403 `csrf_required`；`auth_request_id` 未知/过期 → 400 `invalid_request`；`action=deny` → 303 回调 `error=access_denied`；`action=approve` → 提交的 scopes 须是请求 scopes 的子集（否则 400 `invalid_scope`），发码 303 回调 `?code=<code>&state=<state>`。码 TTL 60 秒、一次性。
- `POST /token`（表单，`client_secret_post` 鉴客户端）：未知客户端／缺 secret／secret 错／secret 过期 → 400 `invalid_client`；`grant_type=authorization_code`：缺 code → 400 `invalid_request`，缺 code_verifier → 400 `invalid_grant`（契约 §4 把错／缺 verifier 都算 invalid_grant；SDK 缺 verifier 是 invalid_request，契约赢），PKCE 复算不符 → 400 `invalid_grant`（码不消费，可重试），码未知/过期/错客户端/redirect_uri 不符 → 400 `invalid_grant`，resource 与发码时不符 → 400 `invalid_target`；成功 → 200 `{access_token, token_type:"Bearer", expires_in:3153600000, scope, refresh_token}`——refresh_token 每次换票都发（建 family），不以 grant_types 含 `refresh_token` 为条件（契约 T-01/F 组要求：DCR 只注 `authorization_code` 也得发 refresh；旧网关 只在 grant_types 含 refresh_token 时发，契约赢，记 §6 偏差）；`grant_type=refresh_token`：refresh 未知/错客户端 → 400 `invalid_grant`，scope 超出 family 上限 → 400 `invalid_scope`，resource 不符 → 400 `invalid_target`，重放已消费 refresh → 全族吊销 ＋ 400 `invalid_grant`；其余 grant → 400 `unsupported_grant_type`。
- `POST /revoke`（RFC 7009，表单或 JSON，`client_secret_post` 鉴客户端）：refresh → 全族吊销（family 置 revoked＋删全部 access 会话）；access → 删该会话；未知 token 仍回 200 `{}`（不泄露存在性）。客户端鉴权失败 → 400 `invalid_client`。
- `POST /admin/api/session/login`（JSON `{username, password}`）：成功 → 200 `{authenticated:true, account, csrfToken, expiresAt}` ＋ `Set-Cookie: 1mcp_admin_session=<token>; HttpOnly; SameSite=Strict; Path=/admin`（http 实例不带 Secure）；失败 → 401；连续失败 5 次 → 429 `admin_login_rate_limited`。`GET /admin/api/session` → 200 当前会话或未认证形态。
- 令牌格式（与 旧网关 同形）：access `tk-<uuid>`（39 字符）；refresh `rf-<32 随机字节 base64url>`（46 字符）；family id `rf-<uuid>`；lookup 文件 `refresh_lookup_<sha256(refresh_token)>`；授权码 `code-<uuid>`；client id UUID（36 字符）。服务端只存 refresh 摘要（sha256 hex），不存 refresh 明文；access 会话文件 `sess-<tokenId>` 含 clientId、scopes、expires、resource、refreshFamilyId。
- 验票（verifyAccessToken 同算法）：剥 `tk-` 前缀 → 查 `sess-<tokenId>`，不存在 → 401 `invalid_token`；带 family 的须 family active 且 accessTokenIds 含该 tokenId，否则 401；resource 与 issuer 不符 → 401 `invalid_token`（`Token was not issued for this resource`）；过期 → 401 `invalid_token`。401 一律带 `WWW-Authenticate: Bearer realm=…, error="invalid_token", error_description="…", resource_metadata="<issuer>/.well-known/oauth-protected-resource"`。
- MCP 路 scope 门：token 的 `tag:` scope → grantedTags；`preset:` scope → grantedPresets，另把每个 granted preset 的 tagQuery tags 也并进 grantedTags（preset scope 蕴含其 preset 的 tags，旧网关 scopeAuthMiddleware 同理）；`?preset=` 请求的 preset 不在 grantedPresets 内（token 无 preset scope 时只认 `default`，与 fork 回退同形）→ 该请求看到空目录（initialize 仍 200，tools/list 0——契约 M-07/M-08 要求空结果、不 403）；后端可见须 tags 与 grantedTags 有交集（token 无 tag scope → 0 个后端，与 旧网关 §5 同形）；tools/call 越权仍按阶段 1 的 -32007 Unauthorized 拒（M-10）。
- 限流：authorize／token／revoke 100 次／15 分钟／IP；register 20 次／小时／IP；admin 登录失败限流见上。
- 管理员会话：cookie 名 `1mcp_admin_session`，会话 token 32 随机字节 base64url（存 sha256 摘要）、CSRF token 32 随机字节 base64url、TTL 24 小时；首次启动无 admin 账号时生成随机 operator 口令，只写进数据目录下的 `admin-bootstrap.json`（600，操作员从盘上读、不经聊天传），首次登录后请删。

## 3. 轮换语义

- 已定：A `revoke-old`（刷新成功后删轮换前 family 的全部旧 access 会话）。B `keep-old`（正常轮换不废旧票，旧票有效至自身 TTL）已否：泄露的旧票在 100 年 TTL 下约等于永不过期。
- 两版共有：旧 refresh 当场变 consumed，再用即 replay → 全族吊销 ＋ `invalid_grant`。
- 实现：`--refresh-rotation <revoke-old|keep-old>` 开关（默认 `revoke-old`）。

# Rust MCP 网关 阶段 3（Tailscale 身份鉴权）— 维护者定版（维护者，2026-12-06）

- 批准：sun 2026-12-06 批进阶段 3（架构方来令）；路由器裁 **A 进**（置信 0.8，review），裁决件 `决策记录-rust-stage3-go-20261206.json`。
- 日期：2026-12-06

## 1. 范围（只做阶段 3，不进阶段 4/5）

- Tailscale 身份鉴权：无票直连、按 Tailscale 身份授 preset；无票无身份一律 401 fail-closed。
- 阶段 2 的 Bearer 路原样保留、不受影响：有 Authorization 头只走 Bearer，坏 Bearer 401、绝不回落 Tailscale；无头才走 Tailscale。
- 只动 `src/` 与配置，不动 `tests/`、`deploy/`（B、部署方的地盘）。端口：实现方 **18087**（本机 127.0.0.1）、验收方 **18088**、gateway **18089**；18081/18084/18086 不动（阶段 1/2 留置与已停实例），18083 是干跑位。
- 阶段 5 之前不碰任何生产节点；生产网关 不动。

## 2. 行为参照（旧网关 ，合入 ；生产网关 2026-12-06 11:53 部署验收过）

行为以 fork 源码为准（gateway `~/projects/1mcp-serve`，HEAD ，维护者 2026-12-06 实读）：
- `src/auth/tailscaleIdentity.ts`（身份解析）、`src/sdk/legacy/transport/http/middlewares/scopeAuthMiddleware.ts`（分支与共享 helper `processAuthenticated`）、`src/commands/serve/index.ts`（`--enable-tailscale-auth` 开关）。
- 身份机制：peer IP（**socket remote address 唯一来源，绝不用 X-Forwarded-For**）→ tailscaled 本地 API `GET /localapi/v0/whois?addr=<peerIp>`（unix socket `/var/run/tailscale/tailscaled.sock`，超时 2000ms，Host 头 `local-tailscaled.sock`）→ `Node.Name`（MagicDNS，如 `gateway.tail123456.ts.net.`）＋ `StableID`；短名＝首标签小写。**绝不用 LoginName**（全家共用 同一 tailnet 登录账号，分不出节点）。whois 身份按 IP 缓存 60 秒（`cacheTtlMs` 60000）。
- 映射文件（`tailscale-auth.json`，version 1，`nodes`：{key → {clientId, scopes[]}}；key 是节点短名或 StableID，文件 600 权限，缺失／非法时空映射 fail-closed）：示例——`client-a`＝`tag:default`＋`preset:default`＋`tag:memory`＋`preset:memory`；`client-b`＝再加 `tag:ops`＋`preset:ops`。`tag:` scope 授标签，`preset:` scope 授 preset。
- 分支规则（**按 header PRESENCE 分支，不看校验结果**）：有 Authorization 头 → 只走 Bearer 路（SDK 的 bearer 校验先行，坏 Bearer 在里面 401，绝不回落 Tailscale）；无头 → 走 Tailscale 路（resolver 未启用时无头也走 Bearer 路）。两路共用 `processAuthenticated`：resource 校验（与 issuer 不符 → 401 `invalid_token`）、grantedScopes → grantedTags（`scopesToTags`）、`requestTagGrants.set(res, grantedTags)`、会话绑定、审计。
- Fail-closed：whois 任何失败（非 200、超时、socket 错、坏 JSON、缺字段）→ null → 401；映射里无此身份 → 401；无头无身份 → 401。whois 失败不降级、不放行、不回落 Bearer。
- 授权语义（与 Bearer 路同形）：token／身份的 `tag:` scope → grantedTags；`preset:` scope → grantedPresets，另把每个 granted preset 的 tagQuery tags 并进 grantedTags；`?preset=` 不在 grantedPresets 内 → 空目录（initialize 200、tools/list 0）；tools/call 越权 → -32007 Unauthorized 拒。

## 3. 验收线（架构方令：参照 旧网关 上线口径）

1. SPEC 阶段 3 节先落盘再动手（本节）。
2. B1 映射门槛：8 个 key 全覆盖、口径与生产映射文件一字一致（client-a／client-b／client-c／client-d × 短名＋StableID，inbox 不补）。（本条是阶段 3 验收当时的口径；2026-12-06 17:18 起生产映射变为 10 key，B1 门槛同步改为 10 key——4 agent 身份 inbox 仍不补、inbox 只在 2 个 probe key，见阶段 4 `prepare_config-stage4.sh`。）
3. 三 preset 部署基线 对基线：Tailscale 成功路四身份实测（各身份无票直连、计数与 allow-list 成员逐项一致）。
4. 坏 Bearer 401 不穿透、不回落 Tailscale；无头无身份 401；未知身份 401；whois 失败（socket 不可达／超时）401。
5. 越权 preset 被拒（`?preset=` 空目录、tools/call -32007）；安全复核由 验收方独立做（fail-closed 逐项、LoginName／X-Forwarded-For 冒充拒）。
6. 阶段 2 Bearer 回归：验收方套件全量重跑（OAuth 流程、轮换 A、坏 Bearer 401 均不受影响）。
7. 验收后测试实例停、端口关、无残留；生产网关 不动。

## 4. 红线

- 阶段 5 之前不碰任何生产节点；生产网关 不动；生产映射文件只读口径、不改。
- 测试实例另起端口（A 18087、B 18088、gateway 18089），验完即停、无残留。
- 凭据只记位置、不经聊天传值、不跨机复制；令牌值、secret、口令不打印、不落聊天、不进 git。
- 身份只认 Node.Name／StableID：绝不认 LoginName，绝不认 X-Forwarded-For；peer IP 只取 socket remote address。
- 无票无身份一律 401：whois 失败、映射无此身份、resolver 未启用时无头请求，一律不放行。

## 5. 偏差（与 旧网关 不同处，维护者裁，实现方填，2026-12-06）

### 5.0 启动参数（实现方定型，部署方照此起，维护者 2026-12-06 定）

冻结接口没定 CLI 形态，形态由 实现方定，部署方不猜：

- 开关：`--enable-tailscale-auth`（布尔旗标，无值；与 fork 同名）。不开 → 无头请求 401 `Missing Authorization header`（阶段 2 行为原样保留）；开了 → 无头走 Tailscale，有头只走 Bearer。
- 映射文件：`--tailscale-mapping-file <path>`；缺省 `tailscale-auth.json`（相对网关工作目录）。配置 `oauth.tailscale.mapping_file` 也可填；优先级 CLI ＞ 配置 ＞ 缺省。把 `tailscale-auth.json`（600 权限）放在网关工作目录，起时传 `--tailscale-mapping-file tailscale-auth.json`（不传也行，缺省即此路径）。
- Socket：`--tailscale-socket <path>`；缺省 `/var/run/tailscale/tailscaled.sock`（生产值）。配置 `oauth.tailscale.socket_path` 也可填；优先级同上。gateway 上不用传（缺省即对）。仅测试时指向假 whois socket（实现方自验、验收方套件用）。
- 缓存 TTL：配置 `oauth.tailscale.cache_ttl_ms`，缺省 60000 ms；whois 超时固定 2000 ms（与 fork 同值，无开关）。
- 完整起法（示例，部署方以自己部署脚本的配置路径为准，旗标拼写与缺省照此）：
  `rust-mcp-gateway --config config.example.json --presets presets.example.json --host 127.0.0.1 --port 18089 --enable-tailscale-auth --tailscale-mapping-file tailscale-auth.json`
  （数据目录缺省 `data-oauth-18089`；Bearer 路仍需 OAuth 数据目录与 admin 账号，见阶段 2 §8。）

### 5.1 其余偏差

1. **preset 未授 → 空目录，不 403**：`?preset=` 不在授得 presets 内时，initialize 仍 200、tools/list 0。fork 是 403 `insufficient_scope`。沿用阶段 2 契约 M-07/M-08（空结果、不 403），Tailscale 路与 Bearer 路同形。
2. **无 D6 preset 锁定**：fork 会把带 preset scope 但没带 `?preset=` 的请求锁到有效默认 preset；Rust 不另设锁——四个映射身份都授 `preset:default`，且 `preset_middleware` 缺省即 `default`，无头无参请求天然落在 default 上，可见结果与 fork 一致。
3. **无 continuation 重验器**：fork 给每个会话绑一个重验器（续用前 bypassCache 重查 whois、比 StableID＋grant）。Rust 网关每条 HTTP 请求都重新过 gate（whois 身份按 IP 缓存 60 秒），没有跨请求的会话鉴权状态可重验；节点改名／迁移后最多 60 秒即失去访问（缓存 TTL），与 fork 重验的收敛窗口同量级。
4. **whois 客户端手写最小 HTTP/1.1**：不用 Node `http.request`，用 tokio UnixStream 手写请求＋Content-Length 组帧。行为契约一致（仅 200 接受、2000 ms 超时、任何失败 → null）；不支持 chunked 分块传输——tailscaled 与假 whois 都回 Content-Length，若未来 tailscaled 改分块，本实现会 fail-closed（401），安全方向。
5. **resource 校验构造化**：Tailscale 准入的 AuthInfo 其 resource 直接取本实例 issuer（与 fork 给 Tailscale 准入合成 `resource: new URL(expectedResource)` 同形）；此路上没有 bearer token 可比对，不存在“票发给别的 resource”的情形。
6. **映射重读与 fork 一致**：mtime 变了重读、缺失／非法 → 空映射 fail-closed、问题只在状态变迁时记一次日志；lookup 顺序短名→全名→StableID 与 fork `lookupMapping` 一字一致。
7. **HEAD 漂移说明**：行为参照读的是当前 checkout （token 回旧票修法合入）， 是其祖先；tailscale 三文件自  起零 diff，参照未变。

---

# Rust MCP 网关 阶段 4（会话管理）— 实现方开发

- 批准：阶段 3 已全关账（2026-12-06 18:52，楔死修法三重验过＋独立验收方独立验 PASS，维护者核过、架构方抽查认）；阶段 4 是设计文档既定下一阶段（设计文档 `rust-mcp-gateway-selfbuild-design-20261206.md` §七，验收线见 §八）；并行计划 `本仓库/PHASE4-PARALLEL-PLAN.md`（维护者定）
- 日期：2026-12-06

## 1. 范围（只做阶段 4 实现方，不进阶段 5）

- 会话管理服务端本体：会话存储＋TTL 30 分钟轮询过期＋容量 1024＋(b) 回收＋静默丢边界＋落盘 journal。
- 只动 `src/` 与配置，不动 `tests/`、`deploy/`（B、部署方的地盘）。端口：实现方 **18090**（本机 127.0.0.1）；18081/18084/18087/18088/18089 不动。
- 阶段 3 的 Tailscale 鉴权与阶段 2 的 Bearer 路原样保留，不动；会话层只加在已鉴权后处理上（与鉴权共用已鉴权后处理，不另起鉴权逻辑）。
- B 的两件加固（① resolver 两把 std Mutex 换 tokio::sync::Mutex；② load_mapping 的文件 I/O 移出锁内）**这次不做**，列后续单项（见 §9）。
- 阶段 5 之前不碰任何生产节点；生产网关 不动。速率／负载测试只打测试实例，不打生产网关。

## 2. 行为参照（设计文档，一字不扩）

1. 会话记录：`sessionId` → {clientId, grantedTags, preset, createdAt, lastSeenAt, transport 句柄}；落盘 journal 与 旧网关 的 `sessions/server/` 同形（便于对照与排障）。
2. TTL 30 分钟：闲会话过期即删（轮询过期，与 旧网关 的 `expireIdleSessions` 同语义）；新建闲会话 TTL 实测 30 分钟级（复用 TTL 实施的验收方法，约 30.00005 分钟）。
3. 容量 1024：订阅-owner 槽位上限，到顶后新会话报 `SessionAdmissionCapacityError`（与现行同形）；计数器水位可查（探针＋日志）。
4. (b) 回收：transport-close（显式 close：客户端 DELETE、服务端断开、SSE 断开）→ 立即删会话记录（幂等）；静默丢的 streamable-HTTP 会话（GET SSE 流被取消、transport 未 close）仍只靠 TTL 回收——照搬 fork 既定边界，不自创语义。

## 3. 实现落点（框架＋现行实测，2026-12-06 钉死）

地基 tower-mcp 0.30.2（已钉版本）的 HttpTransport 自带会话层，阶段 4 是**接管它、而不是另写一套**：

- **TTL 与轮询（框架已有，不自写循环）**：`SessionConfig` 缺省 `DEFAULT_SESSION_TTL = 1800 秒`（30 分钟）、`DEFAULT_CLEANUP_INTERVAL = 60 秒`；`HttpTransport::into_router` 起服务即 spawn 清理任务（每 60 秒调 `cleanup_expired`：删本地过期会话＋调 `persistent.delete(id)`＋purge 该会话 events）。实现方配 `session_ttl(1800s)`、清理间隔保持 60 秒缺省——过期判定以 last touch＋TTL 为准，与 旧网关 `expireIdleSessions`（过期 id 列表 → `completeExplicitDelete`：删记录＋断 transport，幂等）同语义；触发节拍不同（60 秒轮询 vs 仓库过期回调），验收口径：过期后 60 秒内删（见 §6 偏差 3）。
- **会话存储（接 `SessionStore` trait）**：新写 `src/oauth/session_store.rs`（`JournalSessionStore`），实现 tower-mcp 的 `SessionStore` trait（`create`／`save`／`load`／`delete`），经 `HttpTransport::session_store` 接入。语义按 trait 契约：`create` 保 id 唯一（撞了重生 id）；`save` 按 id upsert；`load` 对未知／过期返 `None`（过期永不复活，顺手删 journal 文件）；`delete` 幂等（不存在不报错）。
  - 内存层：`tokio::sync::RwLock<HashMap<String, …>>`（只一处写，B 的 Mutex 加固单项另排，本次不动 resolver 的两把锁）。
  - 落盘 journal：数据目录下 `mcp-sessions/<sessionId>.json`（每实例一份，随 `--oauth-data-dir` 走，缺省 `data-oauth-<port>/mcp-sessions/`），文件 600、目录 700、tmp＋rename 原子写（与 OAuth store 同规矩）。文件内容双层：`{"record": <框架 SessionRecord 原样>, "family": {clientId, grantedTags, preset, authMethod, transport: "streamable-http"}}`；`lastSeenAt` 即 `record.last_accessed`（每次请求 touch 更新）。
  - 框架 `SessionRecord` 自带字段：`{id, protocol_version, client_info, client_capabilities, created_at, last_accessed, expires_at, principal}`；本项目字段（clientId／grantedTags／preset／authMethod）不在其中，故 journal 另存 `family` 层——`family` 层在 initialize 成功后由网关写（取当时已鉴权的 AuthInfo＋`?preset=`），此后只 touch 时间戳，不改身份。
  - **会话不跨重启恢复**：启动时 journal 目录有残留文件即清空并记数＋日志（设计文档：重启即清，客户端本来就是每调用新建会话）；`auto_reinitialize_sessions` 保持默认关——重启后旧 sessionId 一律 404，客户端重 initialize。
- **身份绑定（principal）**：走 `HttpTransport::session_principal_from_extension`，从已 bridge 进 MCP extensions 的 `AuthInfo` 取 `client_id`（Bearer 路是票的 client_id，Tailscale 路是映射的 client_id）绑成 principal。跨身份复用他人 sessionId 时 transport 视同未知 → 404（框架行为，见 §4 第 3 项）；`--no-auth` 形态下 principal 为空（匿名会话只配匿名请求，阶段 1 回归口径，不进生产）。
- **容量 1024（主点在自有 admission 层，框架只作后备）**：旧网关 现行（fork `src/core/server/sessionAdmission.ts`＋`src/transport/http/routes/streamableHttpRoutes.ts` `sendSessionError`，维护者 2026-12-06 实读）是：`MAX_SUBSCRIPTION_OWNERS = 1024` 计数器，满了抛 `SessionAdmissionCapacityError`（"Subscription owner admission limit exceeded"），线上回 **HTTP 503＋JSON-RPC `{jsonrpc: "2.0", error: {code: -32000, message: "Session capacity exhausted. Retry after a session is released."}, id: null}`**。框架缺省不同：`max_sessions(1024)` 满了在 `create` 回 `None` → handler 回 **503 纯文本 "Maximum session limit reached"**（body 不同，见 §6 偏差 1）。因此：
  - 主 enforcement 放在 axum 层：在 transport 之前，对无 `mcp-session-id` 的 initialize POST 查 journal store 计数，`≥1024` 即直接回 旧网关 同形 503 JSON（code -32000＋上文＋id null），不进 transport；每次 admission 判定记日志（`session_count`／`max_sessions=1024`／`admitted`）。
  - 框架 `max_sessions(1024)` 同设作后备——正常情况下主层先拦、后备永不触发；后备一旦触发即记 warn（计数漂移＝bug 信号），并报维护者。
  - 计数器水位可查：启动日志打 `session_capacity=1024`；每次 admission／create／delete 记 `session_count`；自验工具数 journal 目录文件数核对（水位＝文件数）。
- **(b) 回收（框架路径，逐项实测）**：客户端 DELETE → 框架 `handle_delete`：`remove_for(sessionId, principal)` 删本地会话＋调 `persistent.delete`（journal 文件删）＋200 OK；已删／未知 → 404 `-32005 session_not_found`（见 §4 第 3 项）。服务端断开／SSE 断开 → 框架 terminate 路径调 `persistent.delete`（编码时逐项核对哪几条 terminate 路径确会删 journal，偏差记入 §6）。GET SSE 流取消（静默丢）→ 只删流映射、不 close transport、不删会话记录，会话仍只靠 TTL 回收（§2 第 4 项边界，自验时实测确认：取消 GET 后同 sessionId 在 TTL 内仍可用）。

## 4. 验收线（既定验收线，并行计划）

1. SPEC 阶段 4 节先落盘再动手（本节，维护者核）。
2. 新建闲会话 TTL 实测 30 分钟（默认 TTL 1800 秒；短 TTL 机制先行验证，见 §5）。
3. DELETE 后重连 404（HTTP 404＋JSON-RPC `-32005 session_not_found`，与 transport 规范同形）。
4. 容量到顶报 `SessionAdmissionCapacityError` 同形：HTTP 503＋JSON-RPC `{code: -32000, message: "Session capacity exhausted. Retry after a session is released.", id: null}`（1024 槽位）。
5. 内存不随会话数线性涨（1024 会话满载稳态 RSS < 1GB；增长 < 50MB/小时；验收线）。
6. 阶段 3 验收套件＋Bearer 回归全量重跑（不退化）；三个 preset 的工具数与部署基线一致；Tailscale 与 Bearer 两路不受影响。
7. 验收后测试实例停、端口关、无残留；生产网关 不动。

## 5. 测试口子（只为验证，不进生产起法）

- `--session-ttl-secs <n>`（CLI＞配置 `oauth.session.ttl_secs`＞缺省 1800）：仅测试用，生产起法不传。验收方用短 TTL（如 5 秒）验过期机制，用默认 TTL 跑 30 分钟实测（约 30.00005 分钟，复用 TTL 实施的验收方法）；实现方自验同法。
- `--session-cleanup-interval-secs <n>`（配置 `oauth.session.cleanup_interval_secs`，缺省 60）：短 TTL 测试时与 TTL 同降（清理间隔须小于 TTL 才能及时看到过期），生产起法不传。
- 容量上限 1024 写死为常量（与 旧网关 的 `MAX_SUBSCRIPTION_OWNERS` 同形），不设开关。
- 完整起法（示例，部署方以自己部署脚本的配置路径为准）：
  `rust-mcp-gateway --config config.example.json --presets presets.example.json --host 127.0.0.1 --port 18090 --enable-tailscale-auth --tailscale-mapping-file tailscale-auth.json`
  （数据目录缺省 `data-oauth-18090`；Bearer 路仍需 OAuth 数据目录与 admin 账号，见阶段 2 §8。）

## 6. 偏差（与 旧网关／框架不同处，维护者裁，实现方填）

1. **容量到顶的 body**：框架缺省 503 纯文本 "Maximum session limit reached"；旧网关 现行 503 JSON-RPC -32000。实现方用自有 admission 层回 旧网关 同形（§3），框架 `max_sessions(1024)` 只作后备；后备触发即 bug 信号。
2. **journal 位置与内容**：旧网关 的 `sessions/server/` 在生产配置目录下，本次实查（gateway `~/.config/1mcp/sessions/server/`）放的是 refresh family 文件；其 MCP 会话记录以 `StreamableSessionRepository`（内存＋过期轮询）为准，未见同名落盘文件。Rust journal 以设计文档 字段落盘（`record`＋`family` 双层，见 §3），供对照排障与水位计数——字段级同形，不宣称与 fork 文件字节一致。
3. **TTL 触发节拍**：框架 60 秒轮询清理；旧网关 是仓库过期回调驱动 `expireIdleSessions`。语义同（过期即删），验收口径为过期后 60 秒内删。
4. **DELETE 二次**：已删 session 再 DELETE → 404 `-32005`（框架行为，与 transport 规范的 session_not_found 同形）；journal 侧 delete 幂等，不报错。
5. **无 D6 式重验器**：与阶段 3 §5.1 第 3 项同理——Rust 网关每条 HTTP 请求都重新过 gate（whois 身份按 IP 缓存 60 秒），没有跨请求的会话鉴权状态可重验；节点改名／迁移后最多 60 秒即失去访问（缓存 TTL），与 fork 重验的收敛窗口同量级。会话本身的 principal 绑定由框架在每次请求时比对（错身份视同未知 → 404）。
6. **静默丢边界照搬 fork §6**：GET SSE 流取消不删会话记录，只靠 TTL（§2 第 4 项）。

## 7. 红线

- 阶段 5 之前不碰任何生产节点；生产网关 不动；只在本机 127.0.0.1:18090 跑。
- 凭据只记位置、不经聊天传值、不跨机复制；令牌值、secret、口令不打印、不落聊天、不进 git。
- 不动 `tests/`、`deploy/`；验收方套件先定契约——验收方套件落盘后，实现方对着它复跑一轮。
- 速率／负载测试只打测试实例（18090），不打生产网关。

