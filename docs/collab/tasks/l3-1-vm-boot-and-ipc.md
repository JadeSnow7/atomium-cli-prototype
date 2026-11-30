---
schema_version: "0.2.1"
id: L3-1
risk: R2
assignee: Codex/l3-1
work_state: in_progress
branch: feat/l3-1-vm-proto-guestd-and-host
base_commit: "0cc79c931c3e5772025f85e10d724a8cabfad01c"
source_commit: null
auth:
  impl_level: A1
  approved_decisions: [L3-A, L3-B, L3-C, L3-E, L3-F]
  a3_dependencies: []
context_refs: ["CHARTER#§2,§5", "TASK_TPL", "ADR_0001", "L3_SPEC#§1,§2,§4,§6,§7", "L3_0"]
write_scope:
  - Cargo.toml
  - Cargo.lock
  - crates/atomium-vm-proto/**
  - crates/atomium-guestd/**
  - native-helpers/macos-vm-host/**
  - docs/collab/tasks/l3-1-vm-boot-and-ipc.md
updated_at: "2026-11-30T23:00:00+08:00"
---

# L3-1 可验证的每 VM 引导链

### 1. 目标与验收条件

- [ ] Darwin 控制连接校验首字节描述符、代际、时限与继承边界。
- [ ] 在物理 Mac 上用验真镜像启动 Zero-NIC VM，取得 Ping 并释放连接。
- [ ] 工作区流有界，保留盘禁止格式化，提取时拒写，篡改和越权设备在启动前拒绝。
- [ ] 宿主退出或断流后回收本代 VM、helper 及其 XPC。

### 2. 可行性确认与活跃偏差

物理机为 arm64，虚拟化可用，已装 Rust 与 Swift。musl 标准库需单独取得。
先实测 Darwin 描述符传递与 VZ 文件重开，再用临时合成盘验证读写挂载和进程回收。
本地可做工作区门禁、跨编译和原生联调。无活跃偏差。

### 3. 当前事实基线

ADR-0001 已批准引导架构。L3-0 原型结果记录在 L3_0，生产链证据须绑定本卡提交。
daemon 接入归 L3-2，Broker 发布归 L3-3。macOS 14 兼容性须另行实测。

### 4. 验证证据

| 验收项 | 环境 | 状态 | source_commit | 命令与摘要 |
|---|---|---|---|---|
| 生产引导链 | mac | unverified | — | 待绑定提交 |

### 5. 评审记录索引

Claude 设计一致性评审与 Gemini 独立核查待集成人登记。

### 6. 下一步交接

核对本卡绑定的代码提交、证据差异和 R2 评审状态。
