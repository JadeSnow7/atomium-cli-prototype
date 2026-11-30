---
schema_version: "0.2.1"
id: L3-2
risk: R2
assignee: Codex/l3-2
work_state: ready
branch: feat/l3-2-daemon-vm-lifecycle-and-panic
base_commit: "8e33f6092882a8c40195d51aa36b68c9a36e265c"
source_commit: "8d289e341364d9d49823dd3ce53362231f5d31cd"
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
updated_at: "2026-12-01T01:17:35+08:00"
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

以下命令均从干净的 C_code 执行，环境为 macOS 26.7.3（25G342）arm64、Rust 1.98.0、Swift 6.4.2、Node 26.5.0、pnpm 10.34.6。表内短 SHA 对应 frontmatter 的完整提交。

| 验收项 | 环境 | 状态 | source_commit | 命令及证据 |
|---|---|---|---|---|
| 仓库门禁 | mac | pass | 8d289e3 | `TMPDIR=/tmp pnpm run ci:local` 退出 0。格式、Clippy、协议同步、typecheck 和 build 通过。Rust 工作区 370 通过，4 个默认忽略项全部另行实机执行。JS/TS 包 54 项、Python 21 项、Shell 检查及 daemon/client/CLI E2E 通过。 |
| helper | mac | pass | 8d289e3 | `swift test --disable-sandbox --package-path native-helpers/macos-vm-host` 退出 0，14 项 XCTest 全部通过。测试副本严格验签，签名中只有 virtualization entitlement。 |
| 准入与零副作用 | mac | pass | 8d289e3 | 缺 helper、制品篡改、无效签名、P11 失败、探针等待超时均拒绝。RA-1 检查记录、资源租约、实例与运行目录、门户授权均为空。过期缓存保持失效，已锁存优先返回 -32002。 |
| 配额和探针 | mac | pass | 8d289e3 | 确定性测试将准备、运行、探针、提取和未核实项计入八席。八台真实运行时，第九个业务请求返回 -32016。生产探针进入独立 VM、完成正对照、归还槽位。十二项未齐时实际拒绝业务且 RA-1 通过。 |
| 准备中撤销 | mac | pass | 8d289e3 | 在真实 helper 的 Started 回调暂停，分别执行取消和 panic。两次启动均拒绝，RunExec 写入为 0。取消删除整个运行目录，panic 保留工作盘。中途撤销制品封存也会删除部分副本。 |
| 八台并行强杀 | mac | pass | 8d289e3 | `python3 crates/atomium-vm-proto/tests/macos/verify.py --lifecycle` 在物理机运行 3 项，132.61 s。8 台均运行后从 JSON-RPC 分派入口计时，强杀熔断 **2592 ms**，stopped_runs 为 8，cleanup_unverified 为 0。8 个 XPC 宿主身份各异，逐台核验 helper 已回收、进程组为空、XPC 已退出且介质无人持有。每盘 ext4 签名正确，目录只剩 workspace.ext4 和 lease.json。 |
| 独立终止证据与恢复 | mac | pass | 8d289e3 | 分别遮蔽进程组和 VZ 证据，均产生 CleanupUnverified，panic 返回对应 ID，盘与易失介质持续隔离且占位。隔离项拒绝提取状态转换。重新打开 daemon 后从宿主重新核验，保留工作盘并回收易失介质。另有一次单 VM 真强杀正对照。 |
| 锁序与描述符 | mac | pass | 8d289e3 | E-33 最后锁存读取回归通过。4 个接收线程与真实 helper、受控 opener 子进程、Seatbelt 探针并行传递 SCM_RIGHTS。继承正对照及 32 次 fork/exec 描述符见证通过。八路屏障的确定性 panic 用例识别出唯一未核实项。 |
| 隐私输出 | mac | pass | 8d289e3 | 内存随机金丝雀经 stdin 送入测试、作为 Guest 参数传递。SQLite、活跃 WAL、RunRecord、实时与回放事件、8 台 helper 的实际 argv、stdout/stderr、全进程测试日志和输出均零命中。既有门户测试验证已知凭据在 opener 前拒绝，并检查允许路径的 argv。 |
| L3-1 实机回归 | mac | pass | 8d289e3 | 同一锁定制品执行 `python3 crates/atomium-vm-proto/tests/macos/verify.py`，production_boot_handoff_freeze_and_rescue 通过，20.17 s。 |
| 清场 | mac | pass | 8d289e3 | 两次实机验证使用临时目录、锁定 Debian 包及隔离 musl 工具链。已删除合成介质、工具链、下载缓存和本次工作树构建产物。按名 pgrep 复核 helper 与 Virtualization.VirtualMachine 为 0，工作树无遗留测试目录。 |

红灯记录与候选证据分别核对。最初的进程锁测试实际观察到描述符接管期间仍可 spawn。最初的 L3 负向套件因生命周期接口尚不存在而编译失败。缓存过期用例在旧逻辑实际放行后转绿。预验中出现过挂盘拒绝和超时，最终夹具装入已配置熵设备所需的 virtio_rng 驱动。本次 SHA 的实机用例均一次通过。

实机制品 SHA-256 按内核、initrd、guestd、签名 helper 的顺序记录如下。

```text
0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65
32751e622e2cf344f328511a00aa4bcde0c5fab228124e628f46bf139a1bbb9e
4477e6d572c7dd617672a2b632da5dd4f5df520b3429fd2b068219e9c9abaf2c
c4ff06f7530ddb9a90c23412e8a3dc8da7f3fb7c11f0fc7cce20fc5f506f3454
```

### 5. 评审记录索引

待集成人安排 Claude 设计一致性评审、Gemini 关键假设核查。

### 6. 下一步交接

核对受测代码提交和证据提交间只有本卡差异，复核并行终止归因、未核实租约恢复、E-33 线性化点。远端 CI、macOS 14 和阶段十二项 live 验收另计。
