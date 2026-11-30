---
schema_version: "0.2.1"
id: T0-a
risk: R2
assignee: Codex/t3-40f00994
work_state: in_progress
branch: fix/t0a-broker-path-and-fd-hardening
base_commit: "4499b9a4da54422c799d12032f1450e8ac319ce0"
source_commit: null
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
updated_at: "2026-11-30T00:00:00+08:00"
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

基线 4499b9a 以全路径扫描、重读和导出。审批创建尚未调用 Broker 路径规划。
执行授权限本地分支与本卡范围。

### 4. 验证证据

| 验收项 | 环境 | 状态 | source_commit | 命令与摘要 |
|---|---|---|---|---|
| F1、R1–R3 | mac | unverified | — | 等待干净提交验证 |

### 5. 评审记录索引

Claude 设计一致性评审与 Gemini 关键假设核查待独立执行。

### 6. 下一步交接

核对受测提交、任务卡差异与本地门禁结果，再交独立评审。
