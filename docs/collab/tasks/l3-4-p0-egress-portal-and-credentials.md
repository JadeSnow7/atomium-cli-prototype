---
schema_version: "0.2.1"
id: L3-4
risk: R2
assignee: Codex/l3-4
work_state: ready
branch: feat/l3-4-p0-egress-portal-and-credentials
base_commit: "d0c6a97e1e4e986799b617f33ab4364f84d6c161"
source_commit: "c81a5be97cd1c3fe7e77521cb2ec5e818bbdff71"
auth:
  impl_level: A1
  approved_decisions: [L3-A, L3-D, L3-E, L3-F, O-8]
  a3_dependencies: []
context_refs: ["ADR_0001", "L3_SPEC#§2,§5–7", "L3_3", "PROTO#§4.3,§5", "RES_GOV#§1–2"]
write_scope:
  - "crates/{atomiumd,atomium-vm-proto,atomium-guestd,atomium-gateway,atomium-runtime,atomium-cli}/**"
  - "crates/atomium-protocol/{src,tests,bindings}/**"
  - "packages/{protocol-types,atomium-client}/**"
  - "native-helpers/macos-vm-host/**"
  - "apps/desktop/**"
  - "scripts/test_e2e_daemon_client.mjs"
  - "Cargo.lock"
  - "docs/protocol-v2.md"
  - "docs/collab/tasks/l3-4-p0-egress-portal-and-credentials.md"
updated_at: "2026-12-02T19:12:38+08:00"
---

# L3-4 会话网关、门户与凭据

### 1. 验收条件

- P02：从摘要锁定的只读工具盘运行程序。根和工具盘拒绝写入，摘要错误时拒绝启动 Agent。
- P05、P06、P07：网关逐请求限制目标和源站，门户按宿主签发会话分派。取消和 panic 关闭既有连接。多次正常关闭后归还 helper 槽位。
- P10：宿主向固定 HTTPS 源站代填。设备授权 URL 经审批或 grant 打开。投影只读、无自动写回，已知材料在门户、持久状态和抢救候选中受保护。

### 2. 可行性与权限

实机为 macOS 26.7.3、arm64。Rust 以双作业构建并交叉编译 Linux aarch64 musl Guest，Swift helper 使用本地签名。Cargo 产物、锁定的 Debian 输入及本轮 VM 盘位于专用开发卷，所有测试使用 `TMPDIR=/tmp`。

固定源 TLS 使用 `tokio-rustls`、`ring` 与 `webpki-roots`。仅测试依赖 `rcgen` 生成临时证书。回环上游及测试信任根仅经 daemon 内部实机测试钩子放行。

### 3. 实现与证据边界

- 基线 `d0c6a97` 上的协议失败对照为未识别 `injected`。网关的额外失败对照表明仅限制 CONNECT 的端口仍会转发异名握手，现以 rustls 验证 ClientHello 的名称再交付 Guest 字节。
- fd 3 使用单个收帧器和帧级写锁。高位 ID 只分派给原 VM 的服务，正常收尾发送 Release。ReadOnlyExtract 无会话服务。原 L1 文件 socket 继续使用同一门户 RPC 实现。
- `Injected` 只将本地 Base URL 配给 Guest。投影模式允许 uid 1000 读取令牌。宿主先登记原始材料、JSON 叶值和常见 base64，再投送到只读 tmpfs。Agent 主动复制材料时，候选扫描和重启后的抢救使用已登记指纹拒绝发布。
- CLI、TypeScript 客户端及桌面使用通用 profile 类型。协议生成更新两份 TS 定义。仅 L3 消费新增代填变体。L3 保留旧 ApiKey 门面，拒绝 ADC 与宿主 Keychain 槽。
- Live 用例使用真实 Zero-NIC VZ、私有 TLS 源站、合成凭据和 mock opener。固定源模式直接检查宿主发出的请求与 Guest 接收的配置，本轮未采集 Guest 全内存镜像。供应商真实登录由 Owner 执行。业务验收夹具在测试内提供 L3-5 强探针准入证据，默认准入仍在必选探针不全时拒绝。

### 4. 验证证据

各行均对应 front matter 的完整 `source_commit`，命令在干净候选上执行。

| 验收项 | 环境 | 状态 | 证据 |
|---|---|---|---|
| Swift helper | mac | pass | `swift test --disable-sandbox --package-path native-helpers/macos-vm-host`，14 项通过。 |
| 协议与消费方 | mac | pass | `pnpm run gen:protocol && pnpm run check:protocol-sync`。两份 TS 绑定一致，跨层 E2E 检查 Injected profile 往返及危险头名拒绝。 |
| 引导与只读抢救 | mac | pass | `python3 crates/atomium-vm-proto/tests/macos/verify.py`，真实 Run 与 ReadOnlyExtract，Linux Guest 内测试、uid/gid 1000、原生 vsock 拒绝、抢救写入 EROFS、抢救前后磁盘摘要一致。 |
| 真实生命周期 | mac | pass | 同脚本加 `--lifecycle`，9 项通过（205.10 秒）。八台 VM 并发 panic RPC 实测 3156 ms。 |
| P02、P10 | mac | pass | Guest 从工具盘执行探针，对根、工具盘、投影文件的写入得到 EROFS。篡改工具盘或清单摘要均在执行前拒绝。投影通过控制流发放，Vault 内容保持相同，记录无刷新。重启后含复制令牌的保留盘请求被整体拒绝，候选数为 0。 |
| P05 | mac | pass | 本机临时 HTTPS 源验证唯一 Host 和宿主 Bearer。SSE 首块到达 Guest 后再通过独立请求触发第二块。伪造 Host、绝对请求目标和跨源重定向均遭拒。取消和 panic 后上游在 1 秒断言窗口内观察到 EOF。单元测试覆盖逐请求重验、非公网地址、上游代理失败 502 和 CONNECT 握手名称。 |
| P06、P07、O-8 | mac | pass | 两台 VM 分别持有自己的 grant；A 用尽查询配额不影响 B。审批及 grant 共触发 3 次受控 opener；一次百分号编码的已知值返回 -32014，Guest 管理 RPC 返回 -32601。连续 35 轮各开一个门户和网关连接成功。panic 计入至少两条活动门户流。旧 L1 限流回归单独重复 50/50 通过。 |
| 输出边界 | mac | pass | 合成代填值与投影值对真实 SQLite、保持打开的 WAL、RunRecord、持久 events、helper stdout/stderr 和 `L3_TEST_CANDIDATE_DIFF` 逐字节扫描，已知值、本机账号名及个人路径零命中。八 VM 套件另查 helper argv、实时事件与 daemon 测试日志。 |
| 本地门禁 | mac | pass | `TMPDIR=/tmp pnpm run ci:local` 重跑退出 0，含 Rust、TS、Python、Shell 和 daemon + 客户端 + CLI E2E。首轮既有 L1 管道用例等待 Python 子进程就绪超过其 2 秒时限，同一提交单项重跑及全套重跑均通过。 |
| 清场 | mac | pass | 本工作树 Cargo、Swift 构建目录、本轮专用媒体及夹具移除。清场后用 pgrep 确认 helper 与 VZ VM 进程数均为 0。 |

### 5. 评审记录

待集成人在上述代码提交上独立评审。

### 6. 交接

分支仅存在于本地。集成人可先从代码提交核对网关的源站限制及 fd 3 撤销路径，再核对任务卡与代码提交的差异。
