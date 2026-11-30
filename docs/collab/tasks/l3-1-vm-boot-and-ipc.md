---
schema_version: "0.2.1"
id: L3-1
risk: R2
assignee: Codex/l3-1
work_state: ready
branch: feat/l3-1-vm-proto-guestd-and-host
base_commit: "0cc79c931c3e5772025f85e10d724a8cabfad01c"
source_commit: "91dd52a77bcbe60ffa7823756b00c4d079b90419"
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
updated_at: "2026-11-30T23:57:03+08:00"
---

# L3-1 可验证的每 VM 引导链

### 1. 目标与验收条件

- [x] Darwin 控制连接校验首字节描述符、代际、时限与继承边界。
- [x] 在物理 Mac 上用验真镜像启动 Zero-NIC VM，取得 Ping 并释放连接。
- [x] 工作区流有界，保留盘禁止格式化，提取时拒写，篡改和越权设备在启动前拒绝。
- [x] 宿主退出或断流后回收本代 VM、helper 及其 XPC。

### 2. 可行性确认与活跃偏差

物理机为 arm64，虚拟化可用，已装 Rust 与 Swift。musl 标准库需单独取得。
先实测 Darwin 描述符传递与 VZ 文件重开，再用临时合成盘验证读写挂载和进程回收。
本地可做工作区门禁、跨编译和原生联调。无活跃偏差。

### 3. 当前事实基线

生产入口为 Swift 每 VM helper、Linux PID 1 和 Rust 宿主内部协议。内核与 initrd 使用已验真只读副本。私有工作盘须由调用方独占目录和租约。
每台 VM 配置 1 vCPU、512 MiB、1 个 vsock 和 1 个熵设备，无网卡和串口。运行实例与抢救实例使用不同代际。
VZ 配置和启动均在专属队列复核。32 项上限同时计入连接及未完成的交接。
本卡未接入产品 daemon。L3-2 管理会话配额与闸门，L3-3 负责 Broker 发布，L3-5 负责十二项准入。
macOS 14 和远端 CI 均待独立验证。

### 4. 验证证据

以下结果绑定 frontmatter 中的完整 C_code。宿主为 macOS 26.7.3（25G342）arm64，Rust 1.98.0，Swift 6.4.2。验证使用 TMPDIR=/tmp。

| 验收项 | 环境 | 状态 | source_commit | 命令与脱敏结果 |
|---|---|---|---|---|
| Rust 门禁 | mac | pass | 91dd52a | cargo fmt --all -- --check、cargo clippy --workspace --all-targets -- -D warnings、cargo test --workspace。完整重跑 296 通过，唯一默认忽略项另行实机执行。 |
| 仓库完整门禁 | mac | pass | 91dd52a | pnpm run ci:local 返回 0，协议同步、typecheck、build、Rust/TS/Python/Shell 与 daemon/client E2E 全部通过。 |
| 静态 guestd | mac | pass | 91dd52a | cargo build -p atomium-guestd --target aarch64-unknown-linux-musl --release。临时隔离 Rust 工具链加装 target，rust-lld 链接。ELF64 EM_AARCH64，无 PT_INTERP 或 PT_DYNAMIC，路径重映射扫描通过。 |
| 配置与连接表 | mac | pass | 91dd52a | swift build 与 swift test --disable-sandbox，包 macos-vm-host。14 项 XCTest，含多网卡、VirtioFS、剪贴板、可写提取盘、文件替换、别名、32 项上限与旧代际拒绝。 |
| fd 3 | mac / Linux Guest | pass | 91dd52a | 拆帧/粘包、意外 rights、短帧 EOF、慢速半帧 5 s 断流。观测 fd 对端 EOF。Darwin 四个接收线程与 32 次 fork/exec，另有故意继承正对照。 |
| 截断标志 | mac / Linux Guest | pass | 91dd52a | Darwin 生产缓冲覆盖内核最大批次，实传超量描述符验证全部关闭。在真实已收 fd 上注入 MSG_CTRUNC。Linux 测试由内核实际产生 MSG_CTRUNC 并检查零泄漏。 |
| 原生冷启动与拒绝 | mac | pass | 91dd52a | ad-hoc codesign 严格校验，导出 entitlements 仅 com.apple.security.virtualization。真实 helper 启动前拒错摘要及额外设备字段。正对照生产链取得 Pong，关闭交付 fd 后收到 Released。 |
| 工作区及降权 | mac | pass | 91dd52a | 新盘成功格式化。错代际拒绝。导入后成功执行非特权进程。RunProbe 在子进程核验 UID/GID 1000、无附加组、五项 capability 均零、NNP=1、seccomp=2、AF_VSOCK 和 io_uring_setup 均返回 EPERM。两套 musl 库测试也在该 Guest 内运行。 |
| 冻结与提取 | mac | pass | 91dd52a | 正常冻结封存并导出。对已格式化的同一盘重发初始化许可，实际拒绝且整盘摘要不变。新代际提取 VM 的块设备和挂载均只读，ext4 禁止日志重放，真实写探针返回 EROFS(30)。冻结与抢救流摘要相同。 |
| 宿主生死与资源回收 | mac | pass | 91dd52a | 分别触发控制 IPC 断开和父进程退出。父进程退出时由第三个进程继续持有端点。实测每台 helper 和该次新增的一个 VZ XPC 均消失并恢复启动前进程集合。 |
| 真实输出边界 | mac | pass | 91dd52a | 随机金丝雀仅在内存生成。通过 fd 3 发送被拒配置，扫描 helper 进程 argv 与 stdout/stderr，零命中。本卡执行面不产生 daemon SQLite/WAL、事件、RunRecord、候选或 opener argv。 |

首次全工作区运行中，既有 run_engine_integration 的子进程 PID 和代理等待超时。代理用例独立复跑通过，随后同代码、相同命令的全工作区复跑通过。
实机可复验入口为 `crates/atomium-vm-proto/tests/macos/verify.py`。它校验锁定的 Debian 包、重建 initrd、复制签名 helper、运行 opt-in 测试并清理专属临时目录。
本次临时镜像、盘、调试夹具及隔离工具链已删除。按进程名 pgrep 复核 helper、调试 VM、控制程序与 VZ XPC 均为 0 个。
正式联调耗时 21.88 s。内核、initrd、静态 guestd 和本次签名 helper 的 SHA-256 依次为

```text
0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65
3c692b3aaef38debf77eee6fc26744743e05b1de4942ee530f603e2f14d9e1ad
07e7ffab12f4744b0bf903c44895257889b3a23ccc9a430828745015940feffb
222e31af6d268df5a7bed6faa260f48f5be51febfd528d750725fcb1ce5cecf4
```

### 5. 评审记录索引

Claude 设计一致性评审与 Gemini 独立核查待集成人登记。

### 6. 下一步交接

集成人核对 C_code 与证据提交之间仅有本任务卡差异，再对生产 helper、fd 3 与 PID 1 信任边界安排 R2 复核。
