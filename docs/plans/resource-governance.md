# Atomium 磁盘与内存联合治理规格（Plane A & Plane B）

状态：**草案 / 工程治理与 L3 运行时对齐规格**（2026-12-02 · 代码基线为 `main` 的 `edddece`，已合入 [ADR-0001](../collab/adr/0001-l3-linux-vm-primary-isolation.md)、[L3-1](../collab/tasks/l3-1-vm-boot-and-ipc.md) 与 [L3-2](../collab/tasks/l3-2-daemon-vm-lifecycle.md)）  
关联文档：[AGENTS.md](../../AGENTS.md) · [product-spec.md](../product-spec.md) · [l3-linux-vm-isolation.md](l3-linux-vm-isolation.md) · [charter.md](../collab/charter.md)

---

## 0. 适用范围与核心区分

本规格解决多 Agent（Claude / Codex / Gemini）多 worktree 并行研发、以及 Phase 1 主力切换为每会话 Zero-NIC Linux VM（L3）后在 macOS 开发机上的磁盘与内存联合约束问题。

必须严格区分两本账：
1. **Plane A（研发工程面）**：多分支并行编译 Atomium 源码产生的 `target/debug`、Swift `.build`、worktree 与测试临时产物；通过工作树生命周期、Cargo 配置分层、并发节流与受管安装槽治理，**不影响最终产品分发形态**。
2. **Plane B（`atomiumd` 运行时面）**：守护进程在运行期为业务会话分配的 L3 Linux VM 内存、稀疏磁盘、受信制品封存副本、`WorkspaceBroker` 快照缓存、SQLite WAL 与日志；通过**宿主机内部三维准入账本、APFS CoW 封存去重、保留盘 TTL 核验回收与流式落盘**治理。

> **不可协商红线（对齐 `AGENTS.md` 与 `CHARTER`）**：  
> - 所有磁盘/内存配额与水位阈值均由 `atomiumd` 受信配置独自裁决，**RPC 严禁新增“跳过检查 / 放宽限制 / 关闭沙盒 / 任意宿主路径”参数**；  
> - 资源超限一律在创建运行目录、块盘和获取租约前 **Fail-Closed 拒绝**，严禁因此自动降级为 L1 或无沙盒模式；  
> - 容量不足时拒接新任务，**严禁提前丢弃既有用户的 `workspace.ext4` 保留盘**；  
> - 诊断、巡检输出、任务卡与日志严禁打印或落盘明文凭据或与任务无关的私人环境变量。

---

## 1. 实测瓶颈与 APFS ↔ 动态 Swap 耦合模型

### 1.1 目标开发机实测基线（Apple Silicon · 16 GiB 统一内存 · 228 GiB APFS 容器）

在目标开发机（macOS `26.7.3` `arm64`，10 核 CPU / 16 GiB RAM / `/System/Volumes/Data` 容量 `228 GiB`）上的两轮只读盘点显示空间已进入高危区间：

| 观测维度 | 2026-11-30 实测 | 2026-12-02 实测（`edddece`） | 根因归属 |
|---|---|---|---|
| **APFS 数据卷已用 / 可用** | `194 GiB` / **`4.6 GiB`（98%）** | `194 GiB` / **`3.9 GiB`（99%）** | 处于持续临界态，不足以支撑单次全量增量编译 + Swap 扩容 |
| **macOS 动态 Swap 占用** | 分配 `9.0 GiB`（已用 `8.11 GiB`） | 分配 **`10.0 GiB`**（已用 **`8.38 GiB`**） | 多个桌面端/编辑器与并行 Agent 常驻导致物理内存压满，Compressor 约 `~6.8 GiB` |
| **主工作树 `<repo_root>/target/debug`** | `16 GiB`（`deps/` `11 GiB` 含 `224,611` 个 `.o`；`incremental/` `4.8 GiB`） | **`18 GiB`** | macOS `dev` profile 默认 `split-debuginfo = "unpacked"` 叠加全依赖 `debug = 2` 及历史哈希测试二进制残留 |
| **归档与辅助目录 `.build`** | `macos-box-host/.build` `553 MiB`；`macos-browser-host/.build` `96 MiB` | `macos-box-host` `553 MiB`；`macos-browser-host` `96 MiB`；`macos-vm-host` `147 MiB` | 归档的 S1 原型构建目录仍在主工作树占位；`native-helpers` 各自独立 `.build` |
| **辅助 Worktree 占用** | 合计约 `12.6 GiB`（部分未合入） | 7 个 `~/.t3/worktrees/Atomium-cli-prototype/*` **已 100% 合入 `main` 且工作区干净**，其中 2 个含 `target`/`.build` 共 `~4.4 GiB`；`/private/tmp/atomium-gemini-*` 3 项已成 `prunable` 残片（`~143 MiB`） | 任务合并后仅关闭会话，未触发构建缓存回收与 `git worktree prune` |
| **全局工具链缓存** | `~/.cargo/registry` `717 MiB`；`~/.rustup` `1.6 GiB` | 同量级 | 全局下载缓存并非主因，**97%+ 压力集中在各 worktree 的 `target/debug`** |

### 1.2 APFS 容器与动态 Swap 死锁回路

在 macOS APFS 布局下，`/System/Volumes/VM`（存放 `swapfile0..N`）与 `/System/Volumes/Data` **共享同一 APFS 容器的可用块池**：
- 当物理内存（16 GiB）承压并触发并行 `rustc`/`ld` 或多台 L3 VM 时，内核必须同步扩展 `swapfile`；Swap 每增长 `1 GiB`，数据卷可用空间就同步减少 `1 GiB`。
- 当数据卷可用空间跌破 `~4 GiB` 时，并发编译极易出现双重死锁：**构建产物写满最后数 GiB 导致 `ENOSPC` / SQLite WAL 写入失败，同时 VM 分区无法扩容 Swap 触发 `memorystatus` 强杀工作进程**。

### 1.3 磁盘与内存联合准入不等式

任何新增重负载（新的并发构建进程或新的隔离会话）必须同时满足：

$$\text{Disk}_{\text{avail}} \ge \underbrace{D_{\text{swap\_headroom}}}_{4\,\text{GiB}} + \underbrace{D_{\text{os\_safety}}}_{4\,\text{GiB}} + \sum_{i \in \text{Active}} D_{\text{reserved}}(i) + D_{\text{peak\_delta}}(\text{new})$$

$$\text{Mem}_{\text{committed\_atomium}} + M_{\text{req}}(\text{new}) \le M_{\text{atomium\_cap}} \quad \land \quad \text{Pressure}_{\text{macOS}} \neq \text{Critical}$$

其中 `D_swap_headroom + D_os_safety = 8 GiB` 为不可侵占的宿主机安全底线。

### 1.4 四级联合水位状态机（16 GiB RAM / 228 GiB SSD 基线标定）

| 水位 | 触发条件（任一命中即取更严格档位） | Plane A（研发工程控制面） | Plane B（`atomiumd` 运行时控制面） |
|---|---|---|---|
| **Green** | `Disk_avail ≥ 20 GiB` 且 `Swap_used < 6 GiB` 且压力 `normal` | 最多允许 2 个活跃 worktree 保留热缓存；`CARGO_BUILD_JOBS=6`、`RUST_TEST_THREADS=4` | 正常准入（受 8 台硬限与 `M_atomium_cap` 约束） |
| **Yellow** | `12 GiB ≤ Disk_avail < 20 GiB` 或 `6 GiB ≤ Swap_used < 8 GiB` | 提示回收 `Merged-Cold` 缓存；节流至 `CARGO_BUILD_JOBS=4`、`RUST_TEST_THREADS=2` | 触发过期保留盘与孤儿 `staging` 异步 GC；限制并发重型会话 |
| **Orange** | `8 GiB ≤ Disk_avail < 12 GiB` 或 `Swap_used ≥ 8 GiB` 或压力 `warn` | 禁止并发双 `cargo` 构建；强制 `CARGO_BUILD_JOBS=2`、`RUST_TEST_THREADS=1` | **冻结新业务 VM 准入**，仅保留控制面查询、正常候选冻结导出与 `256 MiB` 救援槽只读提取 VM |
| **Red** | **`Disk_avail < 8 GiB`**（当前实测 `3.9 GiB`）或压力 `critical` | **`scripts/resource_doctor.sh env` 拒绝放行构建（退出码 `75`）**；仅允许只读盘点与缓存回收，严禁改写 `Cargo.toml` 触发重编 | `runs.start` 在创建目录、分配块盘与申请租约前 **Fail-Closed 快拒（`-32016`）**，保护已有保留盘不被损坏 |

---

## 2. Plane A · 研发工程与多 Worktree 控制机制

### 2.1 Worktree 五态分类与四项回收安全不变量

将每个工作树归类为五态之一：
- **Hot**：当前正在修改、构建与验证的主/特性分支（保留热缓存）；
- **Warm**：暂停中的未合入特性分支（空间紧张时可执行 Level 2 清理，**仅清 `target`/`.build`，完整保留源码与分支**）；
- **Review-Frozen**：独立评审只读工作树（默认只跑 `cargo check`，不生成完整测试二进制）；
- **Merged-Cold**：分支 `HEAD` 已被 `main` 祖先包含（`git merge-base --is-ancestor HEAD main`）且工作区干净（可自动安全回收构建缓存；移除目录须按 A3 由 Owner 确认）；
- **Prunable**：外部临时目录已消失（可通过 `git worktree prune` 清理 Git 元数据）。

任何自动化或人工回收脚本清理缓存前，必须逐项通过**四项安全不变量**（任一不满足即拒绝清理并输出原因）：
1. **工作区干净**：`git status --porcelain --untracked-files=all` 为空（保护未提交代码与实验原始结果）；
2. **零活动进程持有**：`lsof` 确认目标 `target/` 或 `.build/` 下无存活 `cargo`/`rustc`/`atomiumd`/`atomium-vm-host` 进程打开文件句柄；
3. **未绑定常驻 LaunchAgent**：`~/Library/LaunchAgents/io.atomium.daemon.plist` 不存在，或其内容不包含该工作树路径前缀；
4. **不触碰源码与独立证据**：默认跳过主工作树（除非显式传入 `--include-main`）与未合入分支（除非显式传入 `--include-unmerged`），且永不删除源码、`.git` 或已归档证据文件。

### 2.2 Cargo Profile 瘦身方案（`RG-1` · 须先腾出 ≥ 15 GiB 空间后实施）

根 [Cargo.toml](../../Cargo.toml) 在日常构建和测试中为工作区成员保留文件名和行号，macOS 将最终二进制的调试信息打包为 `.dSYM`。非工作区依赖省去调试信息。增量缓存仍会保留部分 `.o` 文件。

```toml
[profile.dev]
debug = "line-tables-only"
split-debuginfo = "packed"

[profile.dev.package."*"]
debug = 0

[profile.test]
debug = "line-tables-only"
split-debuginfo = "packed"

[profile.test.package."*"]
debug = 0

[profile.dev-lldb]
inherits = "dev"
debug = 2
split-debuginfo = "packed"
```

Cargo 的内置 `test` 继承 `dev`，包括 `package."*"` 覆盖。这里显式列出两者的调试设置，修改时应保持一致。需要在 LLDB 中查看工作区代码的局部变量时，可用 `cargo build --profile dev-lldb` 构建，非工作区依赖继续沿用 `debug = 0`。[Cargo Profiles](https://doc.rust-lang.org/cargo/reference/profiles.html#test)

RG-1 在 `174c1b6` 上对照测量，仅改变上述 profile。环境为 macOS 26.7.3 arm64、Rust 1.98.0、同一外置 APFS 卷，每组使用空 target，固定 `CARGO_BUILD_JOBS=4` 和 `RUST_TEST_THREADS=2`。每组各测一次，耗时为墙钟时间。

| 测量项 | 修改前 | 修改后 | 减少 |
|---|---:|---:|---:|
| 冷构建后 `debug/` 占用（`du -sk`） | 3,405,696 KiB | 2,878,376 KiB | 15.5% |
| `debug/` 下的 `.o` 文件 | 10,179 | 4,761 | 53.2% |
| `.dSYM` 路径（含符号链接） | 0 | 35 | — |
| `cargo test --workspace --no-run` 冷构建 | 134.51 s | 117.08 s | 13.0% |
| 更新 `crates/atomiumd/src/lib.rs` 时间戳后的 `cargo test -p atomiumd --lib --no-run` | 32.06 s | 27.28 s | 14.9% |

从整个工作区切换到单包测试后，两组各有 56 个包参与编译，因此最后一行也包含依赖编译时间。默认配置下，LLDB 将 `run_daemon` 解析到 `crates/atomiumd/src/state.rs:493:41`。同一工具链使用 `+crt-static` 为 `aarch64-unknown-linux-musl` 构建了静态 `atomium-guestd` 和配套 `.dwp`，`objdump -p` 显示无 `INTERP` 或 `NEEDED`。Ubuntu CI 单独验证 x86_64 musl。

`cargo build --profile dev-lldb -p atomium-cli` 与 `pnpm run ci:local` 均退出 0。跨层 E2E 通过工作树内的临时 `target` 符号链接读取本轮外置产物。

> **不共享全局 `CARGO_TARGET_DIR` 的原因**：多 worktree 共享同一 `target` 会因 Cargo 文件锁导致多 Agent 串行排队，且不同分支切换 feature flag 时互相冲刷缓存。优先保持「活跃工作树独立小体积 + 已结束工作树即时回收」。

### 2.3 编译/测试并发节流与 Check-First 分工

1. **只读巡检与并发注入工具**：使用 [scripts/resource_doctor.sh](../../scripts/resource_doctor.sh)：
   - `audit`：只读盘点磁盘、Swap、内存压力、plist 引用与全 worktree 状态；
   - `env`：按四级水位输出 `CARGO_BUILD_JOBS` 与 `RUST_TEST_THREADS`；处于 `Red` 水位时默认返回退出码 `75` 阻断编译；
   - `reclaim-caches --dry-run | --apply`：按五道安全门（主工作树 / 目录缺失 / LaunchAgent 引用 / 脏工作区 / 未合入分支 / 活动进程占用）安全回收可再生构建目录。
2. **Check-First 分工纪律**：R0 文档修改、方案复核与只读代码审查默认执行 `cargo check --workspace --all-targets`（跳过代码生成与链接），仅在目标验证与 `ci:local` 阶段产出可执行测试二进制。

### 2.4 LaunchAgent 受管二进制晋升槽（`RG-2`）

1. `launchagent print` 渲染固定的 `~/Library/Application Support/Atomium/bin/atomiumd`。程序、日志、socket、数据库、Vault、运行目录、Broker 和可选 L3 `manifest.json` 均使用绝对路径，拒绝 `target`、`.build` 与父目录组件。
2. `install --write` 从 CLI 同目录打开 `atomiumd` 及存在的 `atomium-portal`。构建目录可作晋升源。打开源目录和文件时禁止跟随末级符号链接，要求目录和普通可执行文件归当前用户或 root 所有，且组和其他人均不可写。
3. 在私有暂存目录复制可执行文件（`0755`），在 macOS 上核验暂存可执行文件的签名，再一次性发布 `bin/`（`0700`）。元数据 `manifest.json`（`0600`）仅含 `source_commit`、`sha256`、`cdhash`、`installed_at_ms` 与存在时的 `portal_sha256`。无法核实伴生二进制的构建提交时，`source_commit` 记为 `null`。同代发布可防止升级时遗留上版门户。安装仅输出后续 launchctl 命令。

---

## 3. Plane B · `atomiumd` 运行时磁盘与内存控制（对齐 `L3-1` / `L3-2`）

### 3.1 三维会话准入账本（`ResourceLedger`）

结合已合入的 `crates/atomiumd/src/l3/mod.rs`（`MAX_L3_VMS = 8`）与 `crates/atomiumd/src/session_engine.rs`（遵循 `C.5` 全局锁偏序 `spawn_gate -> opener_gate -> spawn_fd_lock`），将准入从“纯实例计数”升级为**实例数 + 内存承诺 + 宿主机可用磁盘**三维原子账本：

1. **内存承诺账本（`committed_vm_mib`）**：
   - 按 `L3-0` 实测（`results.json` `configured_mib` 与 `xpc_rss_kib = 151952`）对不同角色 VM 记账：
     - `Probing` / `Extracting`（只读提取 VM）：**`256 MiB`**；
     - 标准 musl CLI（如 Codex CLI）：**`512 MiB`**；
     - 重型动态运行时 CLI（如 Claude Code）：**`1536 MiB`**。
   - 守护进程常规内存顶：`M_atomium_cap = min(total_ram / 2, total_ram - 6 GiB)`（16 GiB 宿主机为 `8192 MiB` 上限，日常业务软顶 `6144 MiB`），并**常驻预留 `256 MiB` 独立救援配额给 `VmMode::Extract`**，防止 8 台满额或熔断后因账本耗尽而无法启动只读抢救 VM。
   - 准入前读取 macOS `kern.memorystatus_vm_pressure_level`（`1=Normal`、`2=Warn`、`4=Critical`）；处于 `Warn` / `Critical` 时拒绝新建业务会话（返回 `-32016`，`data.kind = "host_memory_pressure"`）。
2. **磁盘预检前移与底线提升**：
   - 当前 `crates/atomium-runtime/src/l3.rs` 第 199–202 行在 `seal` 复制全部制品**之后**才检查 `fstatvfs >= 1 GiB`。
   - 改造为在 `spawn_gate` 记账前及封存前即执行 `fstatvfs` 检查：要求 `runs_dir` 与 `broker_dir` 所在卷同时满足 `avail_bytes >= 8 GiB + session_disk_budget`（L3 会话为 `workspace.ext4` `1 GiB` + `overlay` `16 MiB` + `home` `16 MiB` + 非 CoW 兜底预留）；不足则直接拒绝，不创建任何目录或稀疏盘，也不写 SQLite 记录。
3. **资源配额释放不变量**：`ResourceLedger` 扣减发生在 `spawn_gate` 短临界区内；制备失败、取消或实例两证退出后通过 RAII / 终态收尾归还。**`CleanupUnverified` 隔离占位实例继续占用 VM 槽位与磁盘配额，直至重启或人工核验完结**。

### 3.2 L3 受信制品封存 APFS CoW 去重（消除 8 台 VM 写放大）

当前实现定位：`crates/atomium-vm-proto/src/artifact.rs` 第 186–214 行 `VerifiedArtifact::seal_while_active` 与 `crates/atomium-runtime/src/l3.rs` 第 112–191 行。每次启动一台 L3 VM，daemon 都会在私有暂存目录全量字节拷贝一份 `atomium-vm-host`、`Image`（`~36 MiB`）、`initrd.gz`（`~13 MiB`）及可选的 `tools.img`（`300–400+ MiB`，最高上限 `1 GiB`）。若并发启动 8 台带有 `tools.img` 的 VM，除 8 倍物理磁盘占用（`~3.5 GiB` 重复拷贝）外，还会引发数 GiB 的同步写入与 `fsync` 峰值。

优化机制（保持现有零信任 `O_NOFOLLOW` / 校验后防替换语义不变）：
1. 校验源制品目录与 `private` 运行目录的 `st_dev` 是否处于同一 APFS 卷。
2. 同卷下，优先对**已经打开并完成 SHA-256 校验的源文件 fd**调用 macOS `libc::fclonefileat(src_fd, dst_dir_fd, leaf_cstr, 0)`（内核级写时复制 CoW 克隆）：
   - APFS `clonefile` 生成全新的独立 inode 与 `nlink == 1`，不共享写入块，天然通过 `check_file`（`is_file && nlink == 1`）与 `set_permissions(0o400)` 封存；
   - 随后继续执行一次只读回读校验 `copy_hash` 核对摘要与 `(dev, ino)` 未变，**完全不削弱封存安全性**，但物理块占用与写入 I/O 降至 **0 增量**（`N` 台共享底层只读块）。
3. 跨卷或底层文件系统不支持 `ENOTSUP` 时，自动透明回退到现有的 `O_EXCL` 流式 `copy_hash` 路径。

### 3.3 保留盘（`VmPhase::Retained`）24h TTL 与宿主两证 GC

对照 [l3-linux-vm-isolation.md §4](l3-linux-vm-isolation.md) 与 `crates/atomiumd/src/l3/mod.rs` 中的 `Journal`（已持久化 `retained_at_ms` 与 `proof: Option<Termination>`）：
1. 易失介质（`overlay`、`home`、`tmp`）及已核验只读暂存介质在正常退出或强杀确认后**立即 `unlink`**；只有 `workspace.ext4` 在强停/熔断后转入 `VmPhase::Retained`。
2. 守护进程内置后台清理扫描器（每 10 分钟及重启恢复阶段运行）：
   - 强制全局上限：**最多 8 份活动/保留 `workspace.ext4`、逻辑总上限 `8 GiB`、保留 TTL ≤ 24 小时**；
   - **安全删除前置条件**：清理满 24h 的保留盘前，必须再次核验 `Journal.proof` 对当前 `generation` 满足 `group_empty && vz_stopped`、当前无活跃提取 VM 租用该盘、且当前未处于提取流程中；
   - 任何 `CleanupUnverified` 盘或缺少终止两证的盘，即使超过 24h 也**严禁物理删除**，继续保持隔离占位且计入配额，等待重启后由宿主重新核验进程组与 VZ 状态。

### 3.4 `WorkspaceBroker` 流式落盘与常驻存储封顶

1. **消除 Broker 256 MiB 堆内存尖峰**：
   - 定位 `crates/atomium-core/src/broker.rs` 第 169–172 行 `ScannedFile { entry: SnapshotFileEntry, bytes: Vec<u8> }`。当前全树扫描会把所有文件内容同时读入内存 `Vec`，并发导入或冻结时瞬间推高数百 MiB 内存与 Swap。
   - 改造方案：改为单遍流式处理——使用固定 **`64 KiB` 栈/复用缓冲区**边从源 fd（或 L3 vsock 流）读取、边更新逐文件 `Sha256`、边直接写入 `broker_dir/staging/<op_id>` 打开的相对目录 fd；内存仅保留 `Vec<SnapshotFileEntry>` 元数据（数千文件约 `1–2 MiB`），堆峰值下降 >99%。
   - 历史候选快照淘汰：每个 `workspace_id` 默认仅保留最近 5 个 `Invalidated`（已失效且未导出）候选快照目录，超限自动清理磁盘文件并保留 SQLite 脱敏摘要行。
2. **LaunchAgent 日志无界增长封顶**：
   - plist 指定 `ATOMIUM_LOG_DIR`，默认 `~/Library/Logs/Atomium`（`0700`）。标准输出及错误共用 `launchd-bootstrap.err.log`，仅作启动兜底。启动时超过 1 MiB 的兜底文件截断至零。
   - tracing 按事件轮转 `atomiumd.log`、`.1`、`.2`，总计最多三份，各限 10 MiB、权限 `0600`。启动时处理超长历史文件，拒绝重定向到链接，超长单条只写前 10 MiB。30 MiB 预算适用于这三份文件。
3. **SQLite WAL 有界化**：
   - 每个受管连接启用 WAL 后设置 `PRAGMA wal_autocheckpoint = 1000` 与 `PRAGMA journal_size_limit = 67108864`。64 MiB 限制 WAL 重置后的保留大小。大事务或长期读者可以使使用中的 WAL 暂时超出此值。
   - 空闲周期按 C.5 尝试获取 spawn_gate 并检查 L1 与 L3 注册表；锁竞争、熔断锁存或存在活跃会话时跳过。仅 Retained / CleanupUnverified 的 L3 表允许回收。释放全部内存锁后在阻塞线程执行 `PRAGMA wal_checkpoint(TRUNCATE)`，busy_timeout 为 250 ms；检查 SQLite 返回的 busy 状态，并收紧主库和辅助文件权限。

---

## 4. 分阶段任务卡拆解（RG-0..RG-3，每卡 ≤ 1 PR）与负向验证矩阵

按 [协作章程](../collab/charter.md) 与 [任务卡规范](../collab/task-card.md) 将落地拆分为四个互不阻塞的独立步骤：

| 阶段卡 | 范围与主要改动文件 | 授权 / 风险 | 最低正反验收标准（Negative Tests 必测） |
|---|---|---|---|
| **RG-0（本轮）** | 落盘本规格、`INDEX.md` 路由、[scripts/resource_doctor.sh](../../scripts/resource_doctor.sh)、[scripts/test_shell_scripts.sh](../../scripts/test_shell_scripts.sh)，并输出实机安全止血命令清单 | A0 落盘 + A3 外部清理清单 | `pnpm run test:scripts` 全绿；`resource_doctor.sh` 覆盖 `Red` 阻断（exit 75）、主工作树保护、未合入分支保护与 plist 引用保护 4 项负向测试 |
| **RG-1** | 根 `Cargo.toml` 开发 profile 分层（`line-tables-only` + `packed` + 依赖 `debug = 0` + `dev-lldb`） | A1 / R1 | **前提：磁盘可用空间 ≥ 15 GiB**；对比实测优化前后单 worktree `target/debug` 体积、`.o` 文件数量及冷/增量构建耗时；`cargo test --workspace` 与 LLDB 回溯行号可用 |
| **RG-2** | `crates/atomium-cli/src/launchagent.rs` 受管 `bin/` 安装槽、`atomiumd` 日志轮转（30 MiB 封顶）与 SQLite WAL 截断 | A1 / R2 | **负向**：plist 引用 `target` / `.build` 或晋升源权限不可信必须被拒；日志超 `10 MiB` 触发轮转且总占用 ≤ `30 MiB`，权限保持 `0600`；零明文凭据落入 `manifest.json` 与滚动日志 |
| **RG-3** | `crates/atomium-vm-proto/src/artifact.rs` APFS `fclonefileat`、`crates/atomiumd/src/l3/` `ResourceLedger` + 24h TTL 核验 GC、`crates/atomium-core/src/broker.rs` 流式落盘 *(若扩协议 `CapabilitiesReport` 须先提 A2)* | A1–A2 / R2 | **负向**：可用磁盘 `< 8 GiB + budget`、内存账本满或 `Warn/Critical` 压力下 `runs.start` 必返 `-32016` 且 RA-1 零残留目录/租约；`CleanupUnverified` 盘超 24h 仍拒绝删除且继续占位；`clonefile` 后篡改源文件或跨卷回退均可通过 `verify` 或按规则拒绝 |
