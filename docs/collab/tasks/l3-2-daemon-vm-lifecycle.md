---
schema_version: "0.2.1"
id: L3-2
risk: R2
assignee: Codex/l3-2
work_state: in_progress
branch: feat/l3-2-daemon-vm-lifecycle-and-panic
base_commit: "8e33f6092882a8c40195d51aa36b68c9a36e265c"
source_commit: null
auth:
  impl_level: A1
  approved_decisions: [L3-A, L3-B, L3-C, L3-E, L3-F]
  a3_dependencies: []
context_refs: ["CHARTER#§2,§5", "ADR_0001", "L3_SPEC#§1–4,§6–7", "L3_0", "L3_1", "P1_1#附录B,C.5"]
write_scope:
  - Cargo.toml
  - Cargo.lock
  - crates/atomium-core/**
  - crates/atomium-vm-proto/**
  - crates/atomium-runtime/**
  - crates/atomiumd/**
  - native-helpers/macos-vm-host/**
  - .github/workflows/ci.yml
  - docs/collab/tasks/l3-2-daemon-vm-lifecycle.md
updated_at: "2026-12-01T00:43:00+08:00"
---

# L3-2 宿主生命周期、配额与并行熔断

### 1. 目标与验收条件

L3 配置由 daemon 独占。缺少受信制品或有效探针时，业务启动返回 -32003，已锁存时返回 -32002。第九台在创建介质及 helper 前拒绝。熔断从 RPC 入口计时，五秒内逐台报告宿主两证。证据不全时继续隔离占位。

### 2. 可行性确认与活跃偏差

arm64 物理机支持 VZ，可以验证 fd 3、冷启动、并发熔断与进程回收。L3-0 的全机 XPC 集合差不能单独归因多台并行实例。本卡使用每台 VM 独占盘的打开引用确定 XPC，并同时记录进程启动身份。

### 3. 当前事实基线

受信启动方可用 `ATOMIUM_L3_MANIFEST` 或 `DaemonState::with_l3_linux_vm` 选择 L3。清单与同级制品由宿主部署，必填 SHA-256 为 helper、kernel、initrd、guestd，可选 tools。制品文件名依次为 `atomium-vm-host`、`Image`、`initrd.gz`、`guestd`、`tools.img`。封存 helper 严核签名和 virtualization 单项 entitlement。默认配置沿用现有入口。

宿主私有租约记录代际、helper/XPC 启动身份和盘的设备号、inode。fd 3 携带引导配置，客体只能接收内部命令。正常停机使用 Stopped、正常退出和空进程组。强杀要求先观测到本盘对应的独立 XPC，随后核验进程身份消失及介质无持有者。恢复在普通孤儿目录清理之前运行。

L3-2 接入 P01 引导正对照及必选项准入。完整业务探针依赖 L3-3 至 L3-5。实机生命周期夹具仅在测试构建注入全套准入结果，真实 VZ、文件封存、vsock、工作盘、RunExec 和 panic 仍走实际实现。

### 4. 验证证据

| 验收项 | 环境 | 状态 | source_commit | 命令及证据 |
|---|---|---|---|---|
| 全量门禁、生命周期拒绝与目标机验收 | mac | unverified | — | 待干净候选复验 |

### 5. 评审记录索引

待集成人安排 Claude 设计一致性评审、Gemini 关键假设核查。

### 6. 下一步交接

核对受测代码提交和证据提交间只有本卡差异，复核并行终止归因、未核实租约恢复、E-33 线性化点。远端 CI、macOS 14 和阶段十二项 live 验收另计。
