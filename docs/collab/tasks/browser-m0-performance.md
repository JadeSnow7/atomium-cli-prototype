---
schema_version: "0.2.1"
id: BROWSER-M0-PERF
risk: R2
assignee: Codex/browser-m0
work_state: ready
branch: codex/browser-m0-thin-image
base_commit: "f2bfed3"
source_commit: "27390b4addfd70f257ab2634d59d782d2238cc68"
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
updated_at: "2026-12-07T23:53:48+08:00"
---

# BROWSER-M0-PERF · 空页内存归因与宿主制品封存

### 1. 目标与验收条件

在 M4 上区分启动 Chromium 前的 VM 开销、空页 Chromium 进程树和 Guest 系统内存。以真实 VZ XPC RSS 验收空闲内存。优化宿主校验和封存后，按原卡要求重新启动十台新 VM，计算最近秩 P95 和最大空闲 RSS。[M0 任务卡](browser-m0-thin-image.md)

### 2. 约束

沿用 2 vCPU / 2048 MiB、宿主文件缓存条件、30 秒空页静置、制品摘要和隔离检查。保留逐轮源文件校验、复制期间校验、重新打开后的校验及 helper 的独立校验。所有安全、字体及正常停机和断连回收用例继续执行。

### 3. 比较基线

原始十轮受测代码为 `31a7fe7`。冷启动 P95 3565.18 ms，宿主制品准备与封存中位数 1652.55 ms，最大空闲 RSS 819.67 MiB。下文单轮诊断使用 `647b6b0`，当时宿主仍使用原有 SHA-256 实现。

#### 空页内存归因

M4 真机诊断将同一个 VZ XPC 与本轮工作盘 fd 关联，在 Chromium 启动前、空页静置 30 秒后分别读取其 RSS。Guest 同时提供启动前后的 `/proc/meminfo`。读完宿主空闲 RSS 后，再由 Guest PID 1 对所有用户进程读取 `smaps_rollup`。此次无进程消失或读取被拒。

| 同一台 VM 的观测（MiB） | Chromium 启动前 | 空页 30 秒 | 增量 |
| --- | ---: | ---: | ---: |
| 宿主专属 VZ XPC RSS | 211.44 | 800.41 | +588.97 |
| Guest 已占物理页（MemTotal − MemFree） | 70.79 | 651.84 | +581.05 |
| Guest 文件页缓存（Cached − Shmem） | 0.08 | 413.29 | +413.21 |
| Guest 匿名页（AnonPages） | 0.08 | 153.69 | +153.61 |
| Guest 共享内存（Shmem） | 8.86 | 15.57 | +6.71 |

同期 Guest 的可用内存估计（MemAvailable）减少 194.41 MiB。文件页是新增占用的最大类别。已触及的文件页会计入当前驻留量，450 MiB 验收仍使用宿主实际 RSS。

Chromium 共 10 个进程。按 PSS 将共享映射按比例分摊，浏览器主进程 132.63 MiB，3 个 renderer 合计 130.71 MiB，GPU 51.07 MiB，2 个 utility 合计 41.72 MiB，3 个 zygote 合计 36.97 MiB。总 PSS 393.11 MiB，其中映射文件 234.98 MiB、匿名页 152.80 MiB、共享内存 5.32 MiB。文件映射与上表的文件缓存重叠。该诊断能区分页的种类，未将文件页逐一归到具体文件，也不能从两套记账口径精确反推出 VZ 自身开销。

#### 宿主制品校验与封存

单轮诊断中，236163072 字节的浏览器根镜像先校验 392.10 ms，再封存 876.10 ms，合计 1268.20 ms，占宿主准备与封存阶段 1495.75 ms 的 84.8%。`27390b4` 在 Apple Silicon 上让 `copy_hash` 使用锁文件中已有的 `sha2 0.11.1`，该实现按 ARM SHA-256 指令支持选择压缩函数。原文件描述符首读、复制时的摘要、封存后重开复读、同步写盘及 Swift helper 独立校验均照常执行。[校验与封存实现](../../../crates/atomium-vm-proto/src/artifact.rs)

### 4. 验证证据

测试机为 Apple M4（Mac16,12、16 GiB），系统为 macOS 26.7.3（25G342）。每轮新建 VM 和 Profile，保留宿主文件缓存。计时起点早于全部制品准备，终点为收到空页 CDP 就绪响应。10 个样本的最近秩 P95 是最慢的一轮。空页静置 30 秒，采样前后分别确认页面及 renderer 存活，由持有该轮工作盘的唯一新增 VZ XPC 提供 RSS。

正式测量使用两个干净提交，先测优化版，再以相同 Guest 观测代码重测原校验实现。两组都使用 release 构建。单轮诊断独立于这两组。原验收、同日对照、优化版三组的 Chromium 根镜像、内核、签名 helper 摘要各自一致。增加 Guest 观测后，initrd 摘要由原验收的 `3adeeda9…` 变为 `96d83e27…`。同日对照和优化版的 initrd 完全相同。

| 指标 | 原验收 `31a7fe7`（10 轮） | 同日旧实现 `647b6b0`（10 轮） | 优化版 `27390b4`（10 轮） | 优化版验收 |
| --- | ---: | ---: | ---: | --- |
| 冷启动 P95 | 3565.18 ms | 2787.10 ms | **1700.94 ms** | 通过，≤ 2200 ms |
| 最大空闲 VZ XPC RSS | 819.67 MiB | 494.88 MiB | **436.20 MiB** | 通过，≤ 450 MiB |
| 空闲 VZ XPC RSS 中位数 | 811.97 MiB | 417.12 MiB | 415.09 MiB | 描述值 |
| 宿主准备与封存中位数 | 1652.55 ms | 1565.12 ms | 486.87 ms | 同日缩短 68.9% |
| 根镜像校验与封存合计中位数 | 无分项记录 | 1315.69 ms | 394.96 ms | 同日缩短 70.0% |

根镜像首次校验中位数从 390.97 降至 94.97 ms，随后封存从 920.11 降至 294.56 ms。上表的合计是先对每轮求和再取中位数。完成宿主封存后至 Guest 就绪的中位数为 563.80 / 586.30 ms，Guest 就绪至 CDP 为 482.99 / 476.56 ms（同日旧实现 / 优化版）。冷启动收益集中于宿主制品阶段。

| 各组内轮序 | 旧实现冷启动 ms | 优化版冷启动 ms | 旧实现空闲 RSS MiB | 优化版空闲 RSS MiB |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 2659.35 | 1700.94 | 61.91 | 377.48 |
| 2 | 2666.74 | 1510.27 | 431.12 | 410.23 |
| 3 | 2787.10 | 1562.72 | 483.03 | 428.41 |
| 4 | 2514.84 | 1520.10 | 425.52 | 397.36 |
| 5 | 2618.06 | 1535.51 | 408.72 | 430.41 |
| 6 | 2613.72 | 1489.20 | 65.25 | 406.64 |
| 7 | 2643.58 | 1698.27 | 494.88 | 70.91 |
| 8 | 2592.50 | 1547.71 | 198.25 | 423.45 |
| 9 | 2645.90 | 1649.07 | 429.22 | 436.20 |
| 10 | 2607.33 | 1565.71 | 54.20 | 419.95 |

优化版第 9 轮出现最大 RSS 436.20 MiB，第 7 轮最低为 70.91 MiB。十轮 Chromium PSS 范围 390.30–398.38 MiB，Guest 文件页缓存为 413.29–414.38 MiB，均未使用 Guest swap。第 7 轮仍有 3 个活动 renderer，其 PSS 连同其他 Chromium 进程合计 398.38 MiB。保留全部样本。优化版运行期间两次全机 `vm_stat` 之间记录到 589235 次压缩与 475502 次解压，两次均报告 16 KiB 页。该计数无法分摊到具体 VM。RSS 结果描述这批次的宿主驻留量，尚无证据表明校验提速降低了 Chromium 工作集。

### 5. 评审

两组均完成 10 次引导、5 次正常停机和 5 次上游断连回收。每轮均有 3 个真实 renderer，独立 UserNS、NNP=1、有效 capabilities 为 0、内外 seccomp 过滤数分别为 2 和 1。两组的 UserNS 禁用负对照均自行退出并拒绝 CDP 就绪，制品输入的 2 项拒绝与签名 helper 的 6 项拒绝均通过。每组 10 份字体样张有独立 PNG 产物。旧实现驱动因两条阈值失败退出 1；优化版驱动退出 0。

复核了 ARM SHA-256 分派和封存调用链。制品与存储回归 11 项通过，覆盖替换源 FD、错误摘要、硬链接、符号链接、权限、长度及中途撤销清理。完整 `pnpm run ci:local` 复跑退出 0。首次门禁中 `inherited_full_pipes_share_one_bounded_drain_deadline` 等待 Python 子进程标记超过两秒，单独复测 0.93 秒通过。两次门禁之间没有代码变更，日志分别保存在 `optimized/ci.log` 和 `optimized/ci-repeat.log`。

全套 L3 业务准入在签名夹具的启动门禁处拒绝，重复运行结果一致。另在同一提交、同一 Developer 卷上启动独立的正常 daemon，用 `privacy.probe` 读取逐项真机证据，得到 11/12。P11 记录 `host memory pressure prevents eight-VM probe`，其余 11 项通过。诊断期间读取的 macOS 内存压力等级为 2（警告），P11 要求等级为 1。八 VM 探针在预留前退出，后续业务准入未执行。M0 性能测量每轮只启动一台 VM，两项阈值已通过。原始日志为 `optimized/admission.log` 和 `optimized/admission-repeat.log`，逐项结果为 `optimized/probe-rows.json`。[P11 实现](../../../crates/atomiumd/src/l3/probe_lifecycle.rs)

### 6. 交接

原始报告在仓库根目录下。每份 `runtime-report.json` 记录代码提交、制品摘要、每轮耗时、进程及沙盒检查。原验收使用 `out/browser-m0/arm64/`，本轮单次诊断、对照十轮、优化十轮分别使用 `out/browser-m0/optimization/{memory-baseline,control,optimized}/`。诊断另保存宿主 `host-vmmap.json`；优化版目录另含只读采样 `host-memory-observations.jsonl`。两组统计分别计算，原报告和样张保留。

在相应干净提交上，将原 arm64 镜像及其同目录 `manifest.json` 分别复制至各组目录，执行下面的命令。驱动会把逐轮报告与 PNG 写入传入镜像的同级目录。

```sh
# 在 647b6b0 运行文件页与进程诊断，以及原校验实现的十轮对照
python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m0-smoke --browser-rootfs out/browser-m0/optimization/memory-baseline/browser-rootfs.img
python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m0 --browser-rootfs out/browser-m0/optimization/control/browser-rootfs.img
# 在 27390b4 运行优化版十轮
python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m0 --browser-rootfs out/browser-m0/optimization/optimized/browser-rootfs.img
```
