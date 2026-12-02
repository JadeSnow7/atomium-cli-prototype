---
schema_version: "0.2.1"
id: L3-3
risk: R2
assignee: Codex/l3-3
work_state: ready
branch: feat/l3-3-workspace-stream-and-rescue
base_commit: "edddececdc913393ce81cbdd027090c214e70d90"
source_commit: "769d7b637acc05ebd88906e1c7ebaac0895a3c05"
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
updated_at: "2026-12-02T17:59:00+08:00"
---

# L3-3 工作区冻结与显式抢救

### 1. 目标与验收条件

将绑定工作区的 L3 运行、正常冻结、强停后的显式抢救接入同一 Broker 审阅流程。合法盘与污染盘分开验收。污染盘内只要一项不合格，就拒收整流，不产生候选。

### 2. 可行性确认与活跃偏差

物理 Mac 为 Mac16,12，arm64，macOS 26.7.3（25G342）。Rust 1.98.0、Apple Swift 6.4.2、Node 26.5.0、pnpm 10.34.6、Python 3.15.0。八盘用例在空间充足的本地 APFS 卷运行，执行相同的宿主容量检查。

L3-2 业务测试夹具注入强探针的准入结果。启动、vsock、ext4、VZ 实例、熔断、抢救与 Broker 导出均走真实实现。阶段十二项强探针的生产准入由 L3-5 验收。

### 3. 当前事实基线

私有 ATW2 将执行位、路径、实际长度和内容摘要纳入清单。正常运行从 Broker baseline 导入，宿主在锁外收流并准备 diff，短暂持锁复核并提交候选。公开 v1.3 增加三个控制面方法及可缺省候选字段，旧候选解读为正常冻结。

抢救在原槽位分配新 VM 代际，只读挂原盘并复核文件身份、制品和两项退出证据。新写入的 Broker 元数据使用家目录相对路径；旧绝对路径记录仍可读。意外退出缺少最终凭据排除集证据时，原盘只能核实后丢弃或到期清理。缺少强停时刻时使用更早的可靠创建时间计算 TTL。

### 4. 验证证据

| 验收项 | 环境 | 状态 | source_commit | 命令与脱敏摘要 |
| --- | --- | --- | --- | --- |
| 协议与门户 | mac | pass | 769d7b63 | `pnpm run gen:protocol && pnpm run check:protocol-sync`。两处绑定同步、生成后无差异；旧候选默认值、新 DTO 必填 ID、控制面 allowlist 与门户拒绝测试通过。 |
| 全量本地门禁 | mac | pass | 769d7b63 | `TMPDIR=/tmp pnpm run ci:local` 退出 0。Rust 388 通过，8 项实机用例另跑；TS/JS 包测试 55 项、Python 21 项、daemon/client E2E 1 项通过，含 fmt、clippy、类型检查、构建与脚本门禁。 |
| Swift helper | mac | pass | 769d7b63 | `swift test --disable-sandbox --package-path native-helpers/macos-vm-host`，14 项 XCTest 通过。 |
| ATW2 / P09 | mac | pass | 769d7b63 | storage 与配额单测核对执行位和清单摘要、文件和总量限额、条目数、深度、路径、记录顺序、内容损坏、FIFO、链接、Unicode 17 折叠及任意层级保留名。 |
| L3-1 实机 | mac | pass | 769d7b63 | `python3 -B crates/atomium-vm-proto/tests/macos/verify.py` 配固定摘要包缓存。真 VM 内直接执行两个静态 musl 测试程序；普通文件与程序经冻结、抢救分别为 0600 与 0700。ro、noload、写入 EROFS(30)、原盘摘要和两类退出证据通过，20.29 秒。 |
| L3-2/3 实机 | mac | pass | 769d7b63 | 同一脚本加 `--lifecycle --fixture-parent` 指向本地 APFS 卷，7/7 通过，173.66 秒。覆盖正常退出、在位冻结、取消、panic、探针归还槽位与独立终止证明。 |
| 正常冻结与覆盖 | mac | pass | 769d7b63 | 暂停收流期间 `broker_lock.try_lock()` 成功；发布新候选时，同一事务使旧候选及其挂起审批失效。途中取消保住上一候选与审批，删除临时树。合法新增、删除、修改及执行位经审阅后导出。 |
| 8/8 保留盘 / P12 | mac | pass | 769d7b63 | 8 台实机在 2262 ms 内并行熔断，两证全齐。第九台拒绝，overlay 与 home 已清理。沿用原槽位、全新 helper 与代际仅提取 workspace，熔断保持锁存。只读提取前后校验原盘 SHA-256，发布后删除盘并释额。 |
| 抢救候选审批 | mac | pass | 769d7b63 | 宿主源目录在批准前保持基线。抢救标志、源盘 ID 与摘要可追溯；缺摘要请求遭拒，绑定正确的候选、基线和补丁后显式批准，宿主工作区更新。 |
| 污染、损坏与保留 | mac | pass | 769d7b63 | 独立污染盘同时写合法文件、保留名、符号链接与 O-8 合成材料，拒绝整流、零候选、原盘哈希不变。另逐项验证保留名、链接、路径或内容中的凭据和损坏 ext4，均可经核验显式丢弃。 |
| 并发、到期与重启 | mac | pass | 769d7b63 | 重复抢救及在途丢弃返 -32009。二次 panic 在 5 秒内撤销提取并保盘。注入时钟越过 24 小时，覆盖提取前 / 途中到期；未核实持盘仍占位。恢复单测覆盖旧 journal、未完成终止与最终凭据指纹。 |
| 持久化与输出隐私 | mac | pass | 769d7b63 | 拒收先于创建敏感条目；重启后仍可拒绝已登记材料。扫描实际 SQLite、活跃 WAL、RunRecord、实时/回放事件、helper argv / stdout / stderr 与实机测试输出。合成家目录另覆盖审批、导出 journal、回执和正常/抢救候选。历史数据库和 WAL 未作擦除迁移。 |
| 清场 | mac | pass | 769d7b63 | 实机镜像、下载包、测试盘、隔离构建目录和工作树构建产物已清理。移除本次添加的 musl 目标，按名称 pgrep 复核 helper 和 Virtualization.VirtualMachine 均为 0。 |

先写失败测试，实际观察到执行位变化未改变摘要、乱序未在记录边界拒绝、重启后接受已知凭据文件名、保留期被延长，以及审批持久化暴露合成家目录。实机回归另暴露旧夹具导入后自行 chmod，已改为直接执行导入程序并检查两种导出模式。

同一组实机使用以下 SHA-256。

| 制品 / 盘 | SHA-256 |
| --- | --- |
| Linux kernel | `0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65` |
| initrd | `896bdc2cc3643cbad6e0c24e1d1592b18567ee5f8a3cdae7cd76ee70e8d9230a` |
| 静态 Linux guestd | `1f2f2c75ab20055fc6be40918dbe4ae77ff3b2e119e0bc6e7c2e48c3d28d63a7` |
| 本地签名的 VM helper | `f5ee424e0a60a661987674033d2f3ccd5b3026d75a32abec6a3560745540d48c` |
| 8/8 合法抢救源盘 | `f626db12220513f4c030b1efed128e4e3c92837e47ab4856526ba52cd0089ed1` |

### 5. 评审记录索引

作者自检已完成。Claude 设计一致性评审和 Gemini 关键假设核查待集成人安排。远端 CI 与 macOS 14.x 本轮未运行。

### 6. 下一步交接

在本地分支复核 `source_commit` 和紧随其后的证据提交，后者仅修改本卡。R2 复核重点为取消与发布的锁序、强停中断后的保守 TTL、原盘身份与两证退出，以及审批三摘要导出。
