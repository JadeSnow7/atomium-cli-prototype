---
schema_version: "0.2.1"
id: BROWSER-M0-PERF
risk: R2
assignee: Codex/browser-m0
work_state: in_progress
branch: codex/browser-m0-thin-image
base_commit: "f2bfed3"
source_commit: null
auth:
  impl_level: A1
  approved_decisions: [Q1, Q4]
  a3_dependencies: []
context_refs: [BROWSER_M0, BROWSER_SPEC, ADR_0002, CHARTER]
write_scope:
  - crates/atomium-guestd/src/linux.rs
  - crates/atomium-vm-proto/tests/macos_live.rs
  - crates/atomium-vm-proto/src/artifact.rs
  - crates/atomium-vm-proto/Cargo.toml
  - Cargo.lock
  - docs/collab/tasks/browser-m0-performance.md
  - docs/collab/INDEX.md
updated_at: "2026-12-07T22:27:00+08:00"
---

# BROWSER-M0-PERF · 空页内存归因与宿主制品封存

### 1. 目标与验收条件

在 M4 上区分启动 Chromium 前的 VM 开销、空页 Chromium 进程树和 Guest 系统内存。以真实 VZ XPC RSS 验收空闲内存。优化宿主校验和封存后，按原卡要求重新启动十台新 VM，计算最近秩 P95 和最大空闲 RSS。[M0 任务卡](browser-m0-thin-image.md)

### 2. 约束

沿用 2 vCPU / 2048 MiB、宿主文件缓存条件、30 秒空页静置、制品摘要和隔离检查。保留逐轮源文件校验、复制期间校验、重新打开后的校验及 helper 的独立校验。所有安全、字体及正常停机和断连回收用例继续执行。

### 3. 比较基线

原始十轮受测代码为 `31a7fe7`。冷启动 P95 3565.18 ms，宿主制品准备与封存中位数 1652.55 ms，最大空闲 RSS 819.67 MiB。

### 4. 验证证据

使用原任务卡的签名真机驱动。单轮诊断单独保存，正式验收仅统计十轮模式。

### 5. 评审

按代码与实际测量分别核对。

### 6. 交接

完整十轮结果和制品身份在复测后回填。
