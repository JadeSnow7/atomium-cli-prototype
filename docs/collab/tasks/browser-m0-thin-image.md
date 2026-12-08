---
schema_version: "0.2.1"
id: BROWSER-M0
risk: R2
assignee: Codex/browser-m0
work_state: ready
branch: feat/browser-m0-thin-image
base_commit: "c5c2f1d6b2421c4e481f1e92390ca1a76de913f7"
source_commit: "32e9727612b5791895298d75a488b367d9ee13af"
auth:
  impl_level: A1
  approved_decisions: [Q1, Q2, Q3, Q4, Q5, L3-A, L3-B, L3-C, L3-E, L3-F]
  a3_dependencies: []
context_refs: [ADR_0002, "BROWSER_SPEC#§3,§6,§7", ADR_0001, L3_1, L3_5, "RES_GOV#§1,§3", CHARTER, TASK_TPL]
write_scope:
  - Cargo.lock
  - scripts/build_browser_rootfs.py
  - scripts/browser_rootfs/**
  - crates/atomium-vm-proto/Cargo.toml
  - crates/atomium-vm-proto/src/artifact.rs
  - crates/atomium-vm-proto/src/lib.rs
  - crates/atomium-vm-proto/tests/macos_live.rs
  - crates/atomium-vm-proto/tests/macos/verify.py
  - crates/atomium-runtime/src/l3.rs
  - crates/atomium-guestd/src/lib.rs
  - crates/atomium-guestd/src/linux.rs
  - crates/atomium-guestd/examples/browser_m0.rs
  - crates/atomiumd/src/l3/resources.rs
  - native-helpers/macos-vm-host/Sources/AtomiumVmCore/Protocol.swift
  - native-helpers/macos-vm-host/Sources/AtomiumVmCore/Configuration.swift
  - native-helpers/macos-vm-host/Tests/AtomiumVmCoreTests/CoreTests.swift
  - docs/plans/l3-headless-browser-sandbox.md
  - docs/collab/INDEX.md
  - docs/collab/adr/0002-l3-headless-browser-sandbox.md
  - docs/collab/tasks/browser-m0-performance.md
  - docs/collab/tasks/browser-m0-thin-image.md
updated_at: "2026-12-08T12:18:00+08:00"
---

# BROWSER-M0 · 在 Zero-NIC VM 中启动标准无头 Chromium

### 1. 目标与验收条件

本卡对应一个实现 PR。在签名的 Apple Silicon 夹具里，用一台 BrowserThin VM 和一份合成页面验证瘦镜像。测试驱动经有界 Guest 子进程持有 CDP 匿名管道。M1 才引入常驻 `browserd`、新传输通道和控制面方法。M0 的浏览器入口只供夹具调用，业务入口继续使用既有准入路径。

| 项目 | 可执行判据 |
| --- | --- |
| F1 · 双架构镜像 | 对 Debian `arm64`、`amd64` 分别锁定 Chromium、依赖包、字体及构建工具版本与摘要。各架构在两个干净目录重建，SHA-256 相同。每份 SquashFS 文件 ≤ 251658240 字节，保留分发所需许可。核对 ELF 架构、解释器、递归依赖及 ICU、pak、证书、字体缓存、无身份数据的种子 Profile。两个架构分别给出构建结果。 |
| F2 · 真实引导 | 受信夹具选择 2 vCPU / 2048 MiB；helper 校验最终 VZ 配置为 Zero-NIC。Guest PID 1 为浏览器子进程准备只读运行根，使加载器、动态库和字体在该进程内按镜像绝对路径可见；工作盘仍为第 0 盘。验证只读 SquashFS、256 MiB `/dev/shm`、128 MiB Profile tmpfs、Guest 无活动 swap。缺省 CLI 配置仍为 1 vCPU / 512 MiB。只读提取走原有单工作盘路径。 |
| F3 · 冷启动与内存 | 在有签名 helper 的 Apple Silicon 物理机串行运行 10 轮，每轮使用全新 VM 和易失 Profile。宿主用单调时钟从发出本轮启动请求（含本轮制品校验、封存、VM 引导）计时，到收到 `about:blank` 目标存在且 CDP `Browser.getVersion` 成功的即时回执为止。记录全部样本并注明宿主文件缓存条件。最近秩 P95 即排序第 10 项，须 ≤ 2200 ms。每轮另等空闲 30 s 后按该 VM 身份取宿主 VZ XPC RSS 与 Guest `after_idle.memory`，按 Owner 批准的方案 A 以两项正交硬阈值判定：（1）Guest Chromium 进程组总 PSS（`browser` + `renderer` + `gpu` + `utility` + `zygote`，含可能出现的 `browser_other`；要求零 `smaps_rollup` 权限拒绝、零 `vanished_processes`、renderer 组计数与 CDP `renderer_count` 一致、零 Guest swap）最大值 ≤ 450 MiB；（2）健康无压宿主机（每轮空闲前与 RSS 采样点均由测试程序化读取并强制断言 `kern.memorystatus_vm_pressure_level == 1`，非 1 或缺失即失败）未压缩宿主 VZ XPC 空闲 RSS 最大值 ≤ 900 MiB。缺样本、超时或关联不到 XPC 时该轮失败。 |
| F4 · 字体与回收 | 以合成离线页覆盖常用 GB2312 汉字、Regular/Bold、中英混排和约定的 Emoji 序列；核对测试字符覆盖、实际选用字体和渲染样张，缺字数为 0。关闭及异常终止各验一次，检查 Guest 后代退出、宿主 helper 进程组为空与 VZ 停止。 |
| R1 · 镜像与档位拒绝 | 错误摘要、架构不匹配、可写 Rootfs、角色错位或重复、未知 profile、在只读提取模式选择 BrowserThin 均须失败。测试证明拒绝发生在启动 Chromium 前，已有工作盘未被格式化或改写。 |
| R2 · 真实渲染器沙盒 | Guest PID 1 的夹具观察器在本轮 Chromium 后代中识别实际 renderer，仅回传判定与计数。核验 NNP=1、有效 capabilities=0，和经 `restrict_agent` 的对照进程比较 UserNS 标识/映射及额外 seccomp 过滤层或等价的 Chromium 内部沙盒证据。另由同一外层限制下的测试子进程分别验证 AF_VSOCK 被拒、写只读挂载返回 EROFS。配对夹具禁用 UserNS 后须拒绝浏览器就绪。零 `--no-sandbox`、零公开调试端口。 |

### 2. 可行性确认与偏差

构建需要锁定的 Linux 打包环境和两种架构的包。真机需要 arm64 macOS、Virtualization.framework、现有 virtualization entitlement 的测试 helper、Apple SDK 和 `aarch64-unknown-linux-musl` 工具链。开工先用小镜像验证浏览器子树的运行根与 UserNS，再计入完整字体和 Profile；只增补锁定内核实际所需的 SquashFS 模块依赖。实施者在目标机记录工具版本、磁盘水位及真机可用性。使用无账户的本地夹具即可完成本卡；如需授予新的系统权限，由 Owner 执行该 A3 步骤。

- **已批准的 A1 集成范围偏差（RG-3 语义统一与性能优化合并）**：PR #11 合并 `main`（含 PR #10 RG-1..3）时同步纳入 `crates/atomiumd/src/l3/resources.rs`（`VmRole::BrowserThin` 记账、2 台浏览器软限、Yellow 水位限 1 台及 256 MiB 救援预留，仅作与 RG-3 `VmRole` 对齐的账本底座，当前业务入口 `L3VmConfig::prepare_media` 显式拒绝浏览器角色，不构成 M3 业务准入开放）、`crates/atomium-vm-proto/{Cargo.toml,src/artifact.rs}` 与 `Cargo.lock`（复用既有 `sha2 0.11.1` 家族的 Apple Silicon 硬件 SHA-256 加速与 APFS CoW 封存）以及 `docs/collab/{INDEX.md,adr/0002-l3-headless-browser-sandbox.md,tasks/browser-m0-performance.md}`，以上路径均已补列于本卡 `write_scope` 并经 R2 复核。

### 3. 当前事实基线

- 在 `31a7fe7`，签名夹具通过私有 `VmSpec.profile` 选择 `BrowserThin`。Swift 的 `VmConfiguration.prepare/build/validate` 校验 Rootfs 摘要和只读角色、工作盘位置、2 vCPU、2048 MiB 和 Zero-NIC。业务 runtime 的运行与只读提取入口使用缺省档位。[私有协议](../../../crates/atomium-vm-proto/src/lib.rs) · [helper](../../../native-helpers/macos-vm-host/Sources/AtomiumVmCore/Configuration.swift) · [业务入口](../../../crates/atomium-runtime/src/l3.rs)
- 在私有挂载命名空间中，`browser_m0_mount_namespace` 将整棵 SquashFS 连同子挂载切为 Chromium 的根，并在降权前将进程根对准该挂载。此前仅绑定几个目录时，真实 Chromium 在创建 UserNS 时收到 `EPERM` 并退出。`browser_m0_renderers` 使用 CDP 返回的 renderer PID 独立核对 Linux 进程亲缘、UID 映射和 seccomp。[Guest PID 1](../../../crates/atomium-guestd/src/linux.rs)
- `build_browser_rootfs.py` 使用带摘要的 OCI 基础镜像、107 个构建工具依赖包及两份运行依赖锁。打包端检查 ELF、证书、字体及资源，分别从空目录构建两次。宿主端用已有的 `verify_opened_artifact`、`VerifiedArtifact::seal` 和 Swift helper 封存制品。这部分耗时计入冷启动。[构建入口](../../../scripts/build_browser_rootfs.py) · [打包检查](../../../scripts/browser_rootfs/build.py) · [制品封存](../../../crates/atomium-vm-proto/src/artifact.rs)
- 在健康无压宿主机（`kern.memorystatus_vm_pressure_level == 1`，也是 L3 P11 必选前提）下，Guest 内 Chromium 10 进程总 PSS 恒定约 `390–409 MiB`，叠加 SquashFS 解压后的 Guest 文件页缓存约 `413 MiB` 与 VZ/内核基线约 `211 MiB`，未压缩宿主 VZ XPC 真实驻留约 `800–821 MiB`（`27390b4` 的 `436.20 MiB` 是在 `pressure=2` 宿主机内存压缩下测得）。Owner 已批准「方案 A」：保持冷启动 P95 ≤ 2200 ms 不变，将 F3 空闲内存拆分为 Guest Chromium 总 PSS ≤ 450 MiB 与健康态未压缩宿主 VZ XPC 空闲 RSS ≤ 900 MiB 两项正交硬阈值，并同步至 `macos_live.rs`、`docs/plans/l3-headless-browser-sandbox.md` §7 M0 与本卡；不修改任何 L3 业务准入阈值或公开协议，历史 `31a7fe7`/`27390b4` 实测原样保留。
- 集成分支 `feat/browser-m0-thin-image` 已合并 `main`（含 RG-3）并统一 `VmRole::BrowserThin`（2 vCPU / 2048 MiB）、`ResourceLedger`（8 槽 / 2 台浏览器软限 / Yellow 限 1 台 / 256 MiB 救援预留）与 APFS CoW + Apple Silicon 硬件 SHA-256 封存。

### 4. 验证证据

#### 最终代码提交 `32e9727`（方案 A + RG-3 集成 + R2 压力/完整性加固全量验收）

**全部 5 项门禁与真机验收均在同一干净代码提交 `32e9727612b5791895298d75a488b367d9ee13af`（`L3_SOURCE_DIRTY=false`）上通过。** 2026-12-08 在 Apple M4（Mac16,12，16 GiB）、macOS 26.7.3（25G342）健康无压宿主机（系统数据卷可用 `26 GiB`，`swap_used = 3.64–3.80 GiB < 4 GiB`，逐轮程序化核验 `kern.memorystatus_vm_pressure_level == 1`，内置 NVMe `/tmp` 私有 `0700` 目录执行浏览器十轮）完成全量复验；浏览器根镜像沿用与 `31a7fe7` 逐字节一致的 arm64 制品（SHA-256 `5731c0bce1eabea2fb8ffdb112fb7bda47f29f25bce7aa54ae2625207b085c88`，236163072 字节），Guest 内核 SHA-256 `0c57da85c644612106cba32d3528151c73b752ad72eb0f20b898f677406e5e65`，`guestd` SHA-256 `d910c086c8d983ae83818b81807a78dc0a2efa0e9f23acbef14b262124290142`，浏览器 initrd SHA-256 `5640354afe407c695ab924ffbc84b6dbb685dc92989b6480301fa6e3515a9f00`，签名 release helper SHA-256 `41126845f570f789c7d920b03c8acbe3f9954500db429cd1471c91c31899b4b2`。

| 验收项 | 环境 | 状态 | `32e9727` 实测观测 |
| --- | --- | --- | --- |
| 1. 本地完整门禁 (`pnpm run ci:local`) | macOS 默认 `TMPDIR` | pass | `fmt --check`、`clippy --workspace --all-targets -- -D warnings`、`check:protocol-sync`、`typecheck`、`build` 全绿；Rust workspace 454 passed / 0 failed（含新增 4 项方案 A、压力 sysctl 与采样完整性正反单测）；TS（`protocol-types` 4、`agent-drivers` 28、`atomium-client` 15、`desktop` 7、`mobile` 1）、Python 21、Shell 脚本回归及跨层 E2E（1/1）全部通过。 |
| 2. Rust 跨卷 CoW (`storage --include-ignored`) | macOS + 外置卷 | pass | `cargo test --locked -p atomium-vm-proto --test storage -- --include-ignored` 13/13 通过（含跨卷回退、防 symlink/hardlink/篡改与中断清理）。 |
| 3. Swift helper 回归（含跨卷 CoW） | macOS + 外置卷 | pass | `swift test -j 2 --disable-sandbox --package-path native-helpers/macos-vm-host` 20/21 通过，1 项依赖外部签名夹具的 `testSignedFixtureBoot` 跳过，0 失败；`ArtifactCloneTests` 3/3（含 `testCrossVolumeFallback`）与 `VmRole::BrowserThin` 配置单测全部通过。 |
| 4. 物理 Mac 签名 L3 `P01–P12` | M4 真机 (`pressure=1`) | pass | `verify.py --admission` 12/12 通过（`startup wait_ms=48135`，`full refresh_ms=45939`，P11 正向 8 项/拒绝 4 项）；正常 daemon 启动 `P01..P12`、隐私矩阵切换、本地 HTTPS `P05` 与合成金丝雀日志/残留检查通过（`elapsed_ms=132014`）。 |
| 5. 物理 Mac 浏览器 M0 十轮（F2/F3/F4/R1/R2） | M4 真机内置 NVMe (`pressure=1/1`) | pass | `verify.py --browser-m0` 退出 0，`pass=true`，`thresholds_verified=true`，`thresholds_applied=true`，`host_pressure_healthy=true`，`max_host_pressure_level=1`，`sample_count=10`，`source_dirty=false`：冷启动最近秩 P95 **1641.23 ms**（≤ 2200 ms，中位数 1348.33 ms）；Guest Chromium 总 PSS 最大 **397.04 MiB**（`406567 KiB` ≤ 450 MiB，范围 388.98–397.04 MiB，0 权限拒绝、0 `vanished_processes`、3/3 renderer 计数一致、0 Guest swap）；健康无压态宿主 VZ XPC 空闲 RSS 最大 **823.80 MiB**（`843568 KiB` ≤ 900 MiB，全部 10 轮均在未压缩区间 808.33–823.80 MiB，中位数 812.18 MiB）。输入端拒绝 2/2、helper 拒绝 6/6（工作盘摘要不变、无 VM 残留）、10/10 真实 3-renderer 沙盒与首轮禁用 UserNS 负对照通过、10 份字体 PNG 缺字数为 0、5 次正常停机 + 5 次上游断连回收后 helper 进程组为空且 VZ XPC 恢复基线。 |

##### `32e9727` 浏览器 M0 十轮逐轮样本（内置 NVMe，逐轮程序化核验 `pressure=1/1`）

| 轮次 | 宿主完成封存 ms | Guest 就绪 ms | CDP 就绪 ms | Guest Chromium 总 PSS MiB | 空页 VZ XPC RSS MiB | 宿主压力（空前/采样） | 结束方式 |
| ---: | ---: | ---: | ---: | ---: | ---: | :---: | --- |
| 1 | 294.09 | 970.99 | 1471.62 | 389.58 (`398927 KiB`) | 808.33 (`827728 KiB`) | `1/1` | 正常停止 |
| 2 | 296.65 | 969.91 | 1561.12 | 392.30 (`401711 KiB`) | 823.80 (`843568 KiB`) | `1/1` | 上游断连 |
| 3 | 266.33 | 860.42 | 1315.31 | 397.04 (`406567 KiB`) | 819.20 (`838864 KiB`) | `1/1` | 正常停止 |
| 4 | 265.82 | 856.79 | 1338.76 | 389.47 (`398819 KiB`) | 811.03 (`830496 KiB`) | `1/1` | 上游断连 |
| 5 | 265.53 | 843.84 | 1302.58 | 389.50 (`398851 KiB`) | 811.19 (`830656 KiB`) | `1/1` | 正常停止 |
| 6 | 274.87 | 871.21 | 1341.08 | 388.98 (`398314 KiB`) | 809.59 (`829024 KiB`) | `1/1` | 上游断连 |
| 7 | 278.88 | 877.89 | 1348.39 | 392.36 (`401776 KiB`) | 813.17 (`832688 KiB`) | `1/1` | 正常停止 |
| 8 | 276.15 | 867.43 | 1348.27 | 390.46 (`399832 KiB`) | 813.53 (`833056 KiB`) | `1/1` | 上游断连 |
| 9 | 306.96 | 933.15 | 1466.06 | 389.39 (`398736 KiB`) | 810.45 (`829904 KiB`) | `1/1` | 正常停止 |
| 10 | 299.47 | 1011.26 | 1641.23 | 391.09 (`400478 KiB`) | 813.73 (`833264 KiB`) | `1/1` | 上游断连 |

十轮分段耗时中位数：宿主准备与封存 **277.51 ms**（其中 `browser-rootfs.img` 首次校验中位数 105.06 ms、APFS CoW 封存中位数 117.80 ms，合计中位数 222.58 ms）、随后至 Guest 就绪 **597.67 ms**、Guest 就绪至 CDP 就绪 **481.40 ms**。

##### 跨提交历史对照（保留 `31a7fe7` 与 `27390b4` 原实测记录）

| 指标 | 历史基线 `31a7fe7`（`pressure=1`） | 性能优化 `27390b4`（`pressure=2` 压缩态，见 [性能卡](browser-m0-performance.md)） | 最终提交 `32e9727`（APFS CoW + ARM SHA-256，程序化 `pressure=1/1`） | 方案 A 判据 |
| --- | ---: | ---: | ---: | --- |
| 冷启动最近秩 P95 | 3565.18 ms | 1700.94 ms | **1641.23 ms** | ≤ 2200 ms（pass） |
| 宿主准备与封存中位数 | 1652.55 ms | 486.87 ms | **277.51 ms** | 描述值（APFS CoW + 硬件 SHA-256） |
| Guest Chromium 总 PSS 最大值 | 未采集 | 398.38 MiB（范围 390.30–398.38） | **397.04 MiB**（范围 388.98–397.04） | ≤ 450 MiB，零权限拒绝、零 vanished、零 swap（pass） |
| 宿主 VZ XPC 空闲 RSS 最大值 | 819.67 MiB | 436.20 MiB（宿主 `pressure=2` 内存压缩） | **823.80 MiB**（10/10 轮 `808.33–823.80`，`pressure=1/1`） | ≤ 900 MiB 且 `pressure == 1`（pass） |
| 物理 Mac L3 `P01–P12` | 12/12 pass | P11 因 `pressure=2` 拒绝 | **12/12 pass** + 正常 daemon pass | 12/12（pass） |

#### 历史基线 `31a7fe7`（保留原实测记录）

**M0 的安全与镜像验收通过，F3 性能验收失败。** 2026-12-07 在 Apple M4（Mac16,12，16 GiB）、macOS 26.7.3（25G342）上，用干净提交 `31a7fe7` 和签名 release helper 串行启动 10 台 2 vCPU / 2048 MiB 的 Zero-NIC VM。Guest 为 Linux 6.12.117 arm64，Chromium Debian 包为 `156.0.8078.129-1~deb13u1`。每轮新建 VM 和易失 Profile，保留宿主文件缓存。所有轮次均在编译、压缩结束后运行。

| 验收项 | 环境 | 状态 | 该提交的观测 |
| --- | --- | --- | --- |
| F1 双架构打包 | Linux 容器，Apple Silicon 构建机 | pass | arm64 锁定 215 个包、amd64 锁定 217 个包。两个架构各从空目录重建两次，两份制品逐字节摘要一致且均低于 240 MiB。amd64 验证至制品与 ELF。 |
| F2 引导 | M4 真机 | pass | 10/10 进入 CDP 就绪。浏览器命名空间内的运行根为只读 SquashFS，实测共享内存 268435456 字节、Profile tmpfs 134217728 字节，Guest 无活动 swap。 |
| F3 冷启动 | M4 真机 | fail | 中位数 2692.03 ms，最近秩 P95（第 7 轮，排序第 10）为 3565.18 ms，门槛 2200 ms。 |
| F3 空页内存 | M4 真机 | fail | 空页静置 30 s，中位数 811.97 MiB，最大 819.67 MiB（第 5 轮），门槛 450 MiB。按该轮独有工作盘 fd 确认 VZ XPC 身份后读取 RSS，采样前后均核验原页面、浏览器及 renderer 存活。 |
| F4 字体与回收 | M4 真机 | pass | 空页采样后才加载字体页。每轮 CDP 均返回 Regular/Bold 各 12 个字形、Liberation Sans 27 个、Noto Color Emoji 6 个、Noto Sans CJK SC Regular 6763 个 GB2312 汉字。10 份 PNG 均已生成。5 次正常停机和 5 次上游控制连接断开后，helper 进程组为空、VZ XPC 集合恢复基线。 |
| R1 制品拒绝 | M4 真机 | pass | 输入端拒绝架构及摘要不符。签名 helper 拒绝错误根盘摘要、根盘可写、盘序错位、重复角色、未知 profile、提取模式选 BrowserThin。六次 helper 测试逐项比对工作盘摘要和 VZ 基线。 |
| R2 Chromium 内部沙盒 | M4 真机 | pass | 每轮观察 3 个实际 renderer，核实父子链、独立 UserNS、单 UID 映射 `1000 1000 1`、NNP=1、有效 capabilities=0。renderer 有 2 层 seccomp 过滤器，外层对照有 1 层。同一挂载命名空间下的限制进程打开 AF_VSOCK 获 EPERM，写只读 /usr 获 EROFS。10 轮均无 TCP 监听，首轮禁用 UserNS 后 Chromium 自行以状态 1 退出，未到达同一 CDP 就绪点。 |
| 本地完整门禁 | macOS | pass | `pnpm run ci:local` 退出 0，含 Rust、协议同步、TS/JS、Python、Shell、Seatbelt 和 CLI 端到端。任务卡指定的三个 Rust 包另测 50 项通过、4 项默认忽略。本机专用验收工作树位于 .codex 下，门户二进制构建在私有临时目录，以使用现有 Seatbelt 规则。 |
| Swift helper | macOS | pass | 16 项通过，1 项依赖外部签名夹具的 XCTest 跳过。浏览器测试另行签名并实际引导了 10 轮。 |
| 既有 P01–P12 | M4 真机 | pass | 私有测试介质放在 Developer 卷，原有准入条件全部保留。签名夹具启动等待 74611 ms，完整刷新 77476 ms，12/12 通过。P11 正向 8 项、拒绝 4 项。正常 daemon 另行启动，准入状态、本地 HTTPS、日志与临时介质回收均通过。 |

#### 镜像与十轮样本

| 架构 | SquashFS 压缩 | 字节 | 已核 ELF 数 | 两次重建的 SHA-256 |
| --- | --- | ---: | ---: | --- |
| arm64 | zstd，1 MiB，level 19 | 236163072 | 559 | `5731c0bce1eabea2fb8ffdb112fb7bda47f29f25bce7aa54ae2625207b085c88` |
| amd64 | xz，1 MiB | 223711232 | 562 | `4f5e0c128d36027524d05e9028cf4a62fed5f0a7256ed8a60368c4d2e5cd9283` |

下表三个时间列均为自同一宿主单调时钟起点以来的累计毫秒。起点早于本轮制品校验与封存。最后一列时间要求 CDP `Browser.getVersion` 成功且已有 `about:blank` 目标。

| 轮次 | 宿主完成封存 ms | Guest 就绪 ms | CDP 就绪 ms | 空页 VZ XPC RSS MiB | 结束方式 |
| ---: | ---: | ---: | ---: | ---: | --- |
| 1 | 1626.08 | 2254.03 | 2764.90 | 810.56 | 正常停止 |
| 2 | 1654.08 | 2202.95 | 2671.67 | 813.33 | 上游断连 |
| 3 | 1654.15 | 2211.74 | 2690.24 | 810.61 | 正常停止 |
| 4 | 1679.32 | 2198.25 | 2671.42 | 808.05 | 上游断连 |
| 5 | 1613.67 | 2190.44 | 2672.05 | 819.67 | 正常停止 |
| 6 | 1626.17 | 2174.87 | 2643.29 | 807.64 | 上游断连 |
| 7 | 1852.03 | 3004.43 | 3565.18 | 798.59 | 正常停止 |
| 8 | 1665.24 | 2214.95 | 2693.81 | 816.70 | 上游断连 |
| 9 | 1632.68 | 2220.72 | 2701.80 | 817.75 | 正常停止 |
| 10 | 1651.02 | 2195.60 | 2742.92 | 814.59 | 上游断连 |

十轮分段耗时的中位数为宿主制品准备与封存 1652.55 ms、随后至 Guest 就绪 553.65 ms、Guest 就绪至 CDP 就绪 479.98 ms。第 7 轮三段分别为 1852.03、1152.40、560.75 ms。以上测量口径为整台 VM 对应的 VZ XPC RSS，只做空页、合成字体及拒绝用例，未采集 Guest 各类内存的详细归因。

#### 复验命令与本地产物

使用仓库根目录、Python 3.11+、可用的本机 Docker 与 Apple Virtualization.framework。物理驱动默认下载并校验锁定的 Debian 包，也可在命令末尾指定本地包缓存目录。

```sh
python3 scripts/build_browser_rootfs.py --arch arm64 --out out/browser-m0/arm64
python3 scripts/build_browser_rootfs.py --arch amd64 --out out/browser-m0/amd64
python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m0 --browser-rootfs out/browser-m0/arm64/browser-rootfs.img
python3 crates/atomium-vm-proto/tests/macos/verify.py --admission --fixture-parent /Volumes/Developer
cargo test --locked -p atomium-vm-proto -p atomium-runtime -p atomium-guestd
swift test --disable-sandbox --package-path native-helpers/macos-vm-host
TMPDIR=/tmp pnpm run ci:local
```

`out/browser-m0/f1-31a7fe7.json` 记录两项打包命令及其输入。各架构目录含 `manifest.json` 与镜像。十轮原始记录在 `out/browser-m0/arm64/runtime-report.json`，包含代码、镜像、内核、initrd、helper 摘要以及逐轮的进程、挂载、字体和回收证据。`font-round-0.png` 至 `font-round-9.png` 是对应样张。性能驱动跑完十轮后因两条阈值失败退出 1。P01–P12 与正常 daemon 的完整输出在 `out/browser-m0/admission-developer-31a7fe7.log`。第一次在系统盘运行时，可用约 14 GiB，低于八 VM 工作卷预留的 16 GiB。独立诊断有 11/12 项通过，P11 拒绝预留。改用有约 90 GiB 空间的开发卷，仍检查系统盘预留与宿主内存压力。实机准入的合成凭据检查覆盖 SQLite/WAL、RunRecord、事件、加密快照和夹具输出，正常 daemon 另检查日志。浏览器十轮使用无凭据的本地页面。此前的 XZ 字体页烟测和 zstd 单轮诊断保存在 `out/browser-m0/experiments/`，独立于十轮统计。

### 5. 评审记录

- 历史开发轮次：Codex 完成作者自检与独立只读复核；对 `4b5edb6` 的复核覆盖完整根挂载、renderer 身份、UserNS 负对照、空页采样时序、上游断连与 helper 进程组回收，随后在 `31a7fe7` 与 `27390b4` 补齐打包压缩、Guest 内存归因及 ARM SHA-256 加速。
- PR #11 首轮独立 R2 评审（`00c4915` / `e29caba`）：Gemini 独立关键假设核查通过；Codex 与 GitHub Codex Connector 指出每轮 RSS 采样需程序化读取并强制断言 `kern.memorystatus_vm_pressure_level == 1`；Claude 设计一致性评审指出需补齐 RG-3 集成涉及文件的 `write_scope` 与 A1 范围偏差登记。
- R2 阻断项修复与全量复验（`32e9727`）：已逐轮程序化强制校验 `host_pressure == 1`、加固 `vanished_processes == 0` 与 renderer 计数一致性、在 `verify.py` 增加阈值漂移校验并补齐任务卡 `write_scope` / A1 偏差说明；同一干净提交通过全部 5 项全量验收，待三方独立 R2 复审签核。

### 6. 交接

1. 集成分支为 `feat/browser-m0-thin-image`，基线为 `c5c2f1d`（含 RG-1..3），最终受测代码提交 `C_code` 为 `32e9727612b5791895298d75a488b367d9ee13af`（双提交证据闭环，后续仅追加本任务卡 `C_doc`）。
2. arm64 镜像、F2–F4、R1–R2、方案 A 正交硬阈值（冷启动 P95 `1641.23 ms`、Guest Chromium 总 PSS 最大 `397.04 MiB`、健康态未压缩 VZ XPC 空闲 RSS 最大 `823.80 MiB` 且 10/10 轮 `pressure=1/1`）及物理 Mac L3 `P01–P12` 12/12 均在同一 `C_code` 上实测通过。amd64 提供已核对摘要与 ELF 的制品证据，未作硬件运行声明。
3. 历史实测（`31a7fe7` 与 [browser-m0-performance.md](browser-m0-performance.md) 中的 `27390b4`）原样保留以供对照。
4. M1 的常驻 `browserd`、`Purpose::Browser` / `ATBF` 通道与业务准入按后续任务卡实施，不在本 PR 范围。
