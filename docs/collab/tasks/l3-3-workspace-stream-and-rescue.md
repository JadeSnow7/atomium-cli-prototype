---
schema_version: "0.2.1"
id: L3-3
risk: R2
assignee: Codex/l3-3
work_state: in_progress
branch: feat/l3-3-workspace-stream-and-rescue
base_commit: "edddececdc913393ce81cbdd027090c214e70d90"
source_commit: null
auth:
  impl_level: A1
  approved_decisions: [L3-A, L3-B, L3-C, L3-E, L3-F, O-8]
  a3_dependencies: []
context_refs: ["ADR_0001#L3-B,L3-C", "L3_SPEC#§3,§4,§6,§7", "PROTO#§4.3", T0_A, L3_1, L3_2]
write_scope:
  - "Cargo.toml"
  - "Cargo.lock"
  - "crates/atomium-protocol/**"
  - "packages/protocol-types/**"
  - "packages/atomium-client/**"
  - "apps/desktop/**"
  - "crates/atomium-cli/**"
  - "docs/protocol-v2.md"
  - "scripts/test_e2e_daemon_client.mjs"
  - "crates/atomium-vm-proto/**"
  - "crates/atomium-guestd/**"
  - "crates/atomium-core/**"
  - "crates/atomium-runtime/**"
  - "crates/atomiumd/**"
  - "native-helpers/macos-vm-host/**"
  - "docs/collab/tasks/l3-3-workspace-stream-and-rescue.md"
updated_at: "2026-12-02T16:40:00+08:00"
---

# L3-3 工作区冻结与显式抢救

### 1. 目标与验收条件

工作区 baseline 导入后保留执行位，正常冻结在 Broker 锁外收流。显式抢救复用保留盘槽位，通过只读核验和人工审批后导出。污染流整流拒绝，保留原盘。

### 2. 可行性确认与活跃偏差

目标机为 arm64 macOS 26.7.3。流边界和生命周期竞态可在本地 Rust 回归中验证。盘挂载、退出证据和八槽并发用签名 helper 与固定摘要的 Linux 夹具验证。验收采用两张独立盘区分污染流拒绝和合法候选发布。

### 3. 当前事实基线

基线 ATW1 对同一文件切换执行位返回相同摘要，乱序记录未在条目边界拒绝。基线工作区启动与显式抢救尚未接通。

### 4. 验证证据

| 验收项 | 环境 | 状态 | source_commit | 命令与脱敏摘要 |
| --- | --- | --- | --- | --- |
| 协议、CI、Swift、VZ | mac | unverified | — | 待在代码提交上复验 |

### 5. 评审记录索引

待集成人组织 R2 独立复核。

### 6. 下一步交接

核对候选提交与证据提交，并复核流权限、取消竞争与两证退出。
