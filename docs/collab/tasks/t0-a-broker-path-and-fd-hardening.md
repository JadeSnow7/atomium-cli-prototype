---
schema_version: "0.2.1"
id: T0-a
risk: R2
assignee: Codex/t3-40f00994
work_state: ready
branch: fix/t0a-broker-path-and-fd-hardening
base_commit: "4499b9a4da54422c799d12032f1450e8ac319ce0"
source_commit: "dd7fd09da75446fc8eb9eec8eb139190d05bbec0"
auth:
  impl_level: A0
  approved_decisions: []
  a3_dependencies: []
context_refs: ["CORE#WorkspaceBroker", "DAEMON#workspaces", "PROTO#§2", "CHARTER#§4–5"]
write_scope:
  - crates/atomium-core/src/broker.rs
  - crates/atomium-core/src/broker/**
  - crates/atomiumd/src/rpc/workspaces.rs
  - docs/collab/tasks/t0-a-broker-path-and-fd-hardening.md
updated_at: "2026-11-30T21:19:49+08:00"
---

# T0-a WorkspaceBroker 路径与目录句柄加固

### 1. 目标与验收条件

- F1 正常宿主仓库可导入、生成候选、审批与导出，排除项留在宿主。
- R1 冻结、审批、提交及恢复共享保留名和折叠规则，拒绝大小写或 Unicode 等价异名、前缀冲突和重复目的地。
- R2 从验证过的目录和文件句柄读取并限量，拒绝链接、特殊节点和身份漂移。
- R3 提交、恢复前按事务整体核对路径、身份和内容，无法证实时隔离并保留备份。
- 环境为 macOS 26.7.3 arm64，工作树内运行 Rust、daemon/client E2E 及本地门禁。

### 2. 可行性确认与活跃偏差

1. 已有 Rust、libc 和本地测试入口，可在当前权限内完成。
2. 先用临时目录与合成清单检验名称等价、大小限制和恢复判据，覆盖无法在默认卷同时创建的等价名称。
3. 在 macOS 运行拒绝测试、正常仓库回归及完整门禁。独立评审另行签字。

活跃偏差：无。

### 3. 当前事实基线

- `C_code = dd7fd09da75446fc8eb9eec8eb139190d05bbec0`。冻结复制使用同一次有界读取的字节。名称策略使用 Unicode 17.0 的完整默认大小写折叠与 NFD，无新增运行时依赖。
- 审批与执行均核对候选清单、差异和实际目录项。导出用父目录句柄执行独占移动或交换，恢复先核对整份操作计划和文件身份。证据不足的未终结旧 journal 进入工作区隔离并保留备份。
- 旧工作区记录可能缺少导入时的根 inode。这类记录仍须通过目标基线校验，新导出会记录根和父目录身份。
- 本机临时目录为 APFS。实测大小写异名及 NFC/NFD 异名分别指向同一 inode。双拼写清单另有合成数据断言。

### 4. 验证证据

下表 C 指上列完整 `C_code`，所有门禁从干净 C 启动，完成后工作树仍干净。环境为 macOS 26.7.3 arm64、Rust 1.98.0、Node 26.5.0、pnpm 10.34.6。统一设置 `TMPDIR=/tmp`，关闭 Cargo 增量编译与 dev/test 调试信息以控制磁盘占用。

| 验收项 | 环境 | 状态 | source_commit | 命令与脱敏摘要 |
|---|---|---|---|---|
| 首轮失败先行 | mac | fail | 4499b9a + 测试 | `cargo test -p atomium-core --lib ::hardening::`，0 通过、7 失败。保留名、历史清单、仅大小写重命名、硬链接、替换、增长、恢复别名各有失败断言。 |
| 缓存内保留名补测 | mac | fail | ec06ec1 + 测试 | 普通缓存产物的排除断言通过，嵌套保留名拒绝断言失败，0 通过、1 失败。 |
| F1、R1–R3 | mac | pass | C | `cargo test --workspace`，277 通过、0 失败、0 忽略。其中 13 项 hardening 测试通过。RPC 断言覆盖拒绝原因及审批未写入。 |
| 格式、静态检查、二进制 | mac | pass | C | `cargo fmt --all -- --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo build -p atomiumd -p atomium-cli` 均退出 0。 |
| 跨层流程 | mac | pass | C | `node --test scripts/test_e2e_daemon_client.mjs`，真实 daemon、TS client 与 CLI，1 通过、0 跳过。 |
| 完整门禁 | mac | pass | C | `pnpm run ci:local` 退出 0。两套协议生成物同步，5 个包类型检查与构建通过，包测试 54 项、Python 21 项、Shell 9 个检查点通过。 |
| 输出边界 | mac | pass | C | workspace 套件含 SQLite/WAL 权限、RunRecord、双流日志与事件重放的脱敏断言。任务卡、变更新增行和交付日志核对个人路径，测试样本使用合成内容。 |
| Linux 原生、远程 CI | CI | unverified | C | 本轮证据来自本地 macOS。 |

### 5. 评审记录索引

Claude 设计一致性评审与 Gemini 关键假设核查待独立执行。

### 6. 下一步交接

集成人核对 C 与证据提交的单文件差异，再安排 Claude 设计一致性评审与 Gemini 独立核查。分支仅本地可见。
