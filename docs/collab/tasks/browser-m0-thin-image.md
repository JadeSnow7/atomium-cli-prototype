---
schema_version: "0.2.1"
id: BROWSER-M0
risk: R2
assignee: Codex/browser-m0
work_state: ready
branch: codex/browser-m0-thin-image
base_commit: "174c1b6b58b9ff45dd3c0dd267bc152566540cc3"
source_commit: null
auth:
  impl_level: A1
  approved_decisions: [Q1, Q2, Q3, Q4, Q5, L3-A, L3-B, L3-C, L3-E, L3-F]
  a3_dependencies: []
context_refs: [ADR_0002, "BROWSER_SPEC#§3,§6,§7", ADR_0001, L3_1, L3_5, "RES_GOV#§1,§3", CHARTER, TASK_TPL]
write_scope:
  - scripts/build_browser_rootfs.py
  - scripts/browser_rootfs/**
  - crates/atomium-vm-proto/src/lib.rs
  - crates/atomium-vm-proto/tests/macos_live.rs
  - crates/atomium-vm-proto/tests/macos/verify.py
  - crates/atomium-runtime/src/l3.rs
  - crates/atomium-guestd/src/lib.rs
  - crates/atomium-guestd/src/linux.rs
  - crates/atomium-guestd/examples/browser_m0.rs
  - native-helpers/macos-vm-host/Sources/AtomiumVmCore/Protocol.swift
  - native-helpers/macos-vm-host/Sources/AtomiumVmCore/Configuration.swift
  - native-helpers/macos-vm-host/Tests/AtomiumVmCoreTests/CoreTests.swift
  - docs/plans/l3-headless-browser-sandbox.md
  - docs/collab/tasks/browser-m0-thin-image.md
updated_at: "2026-12-07T00:14:00+08:00"
---

# BROWSER-M0 · 在 Zero-NIC VM 中启动标准无头 Chromium

### 1. 目标与验收条件

本卡对应一个实现 PR。在签名的 Apple Silicon 夹具里，用一台 BrowserThin VM 和一份合成页面验证瘦镜像。测试驱动经有界 Guest 子进程持有 CDP 匿名管道。M1 才引入常驻 `browserd`、新传输通道和控制面方法。M0 的浏览器入口只供夹具调用，业务入口继续使用既有准入路径。

| 项目 | 可执行判据 |
| --- | --- |
| F1 · 双架构镜像 | 对 Debian `arm64`、`amd64` 分别锁定 Chromium、依赖包、字体及构建工具版本与摘要。各架构在两个干净目录重建，SHA-256 相同。每份 SquashFS 文件 ≤ 251658240 字节，保留分发所需许可。核对 ELF 架构、解释器、递归依赖及 ICU、pak、证书、字体缓存、无身份数据的种子 Profile。两个架构分别给出构建结果。 |
| F2 · 真实引导 | 受信夹具选择 2 vCPU / 2048 MiB；helper 校验最终 VZ 配置为 Zero-NIC。Guest PID 1 为浏览器子进程准备只读运行根，使加载器、动态库和字体在该进程内按镜像绝对路径可见；工作盘仍为第 0 盘。验证只读 SquashFS、256 MiB `/dev/shm`、128 MiB Profile tmpfs、Guest 无活动 swap。缺省 CLI 配置仍为 1 vCPU / 512 MiB。只读提取走原有单工作盘路径。 |
| F3 · 冷启动与内存 | 在有签名 helper 的 Apple Silicon 物理机串行运行 10 轮，每轮使用全新 VM 和易失 Profile。宿主用单调时钟从发出本轮启动请求（含本轮制品校验、封存、VM 引导）计时，到收到 `about:blank` 目标存在且 CDP `Browser.getVersion` 成功的即时回执为止。记录全部样本并注明宿主文件缓存条件。最近秩 P95 即排序第 10 项，须 ≤ 2200 ms。每轮另等空闲 30 s 后按该 VM 身份取 VZ XPC 的 RSS，最大值 ≤ 450 MiB。缺样本、超时或关联不到 XPC 时该轮失败。 |
| F4 · 字体与回收 | 以合成离线页覆盖常用 GB2312 汉字、Regular/Bold、中英混排和约定的 Emoji 序列；核对测试字符覆盖、实际选用字体和渲染样张，缺字数为 0。关闭及异常终止各验一次，检查 Guest 后代退出、宿主 helper 进程组为空与 VZ 停止。 |
| R1 · 镜像与档位拒绝 | 错误摘要、架构不匹配、可写 Rootfs、角色错位或重复、未知 profile、在只读提取模式选择 BrowserThin 均须失败。测试证明拒绝发生在启动 Chromium 前，已有工作盘未被格式化或改写。 |
| R2 · 真实渲染器沙盒 | Guest PID 1 的夹具观察器在本轮 Chromium 后代中识别实际 renderer，仅回传判定与计数。核验 NNP=1、有效 capabilities=0，和经 `restrict_agent` 的对照进程比较 UserNS 标识/映射及额外 seccomp 过滤层或等价的 Chromium 内部沙盒证据。另由同一外层限制下的测试子进程分别验证 AF_VSOCK 被拒、写只读挂载返回 EROFS。配对夹具禁用 UserNS 后须拒绝浏览器就绪。零 `--no-sandbox`、零公开调试端口。 |

### 2. 可行性确认与偏差

构建需要锁定的 Linux 打包环境和两种架构的包。真机需要 arm64 macOS、Virtualization.framework、现有 virtualization entitlement 的测试 helper、Apple SDK 和 `aarch64-unknown-linux-musl` 工具链。开工先用小镜像验证浏览器子树的运行根与 UserNS，再计入完整字体和 Profile；只增补锁定内核实际所需的 SquashFS 模块依赖。实施者在目标机记录工具版本、磁盘水位及真机可用性。使用无账户的本地夹具即可完成本卡；如需授予新的系统权限，由 Owner 执行该 A3 步骤。

### 3. 当前事实基线

- `VmSpec` 已有 `DiskRole::Rootfs`。Swift `VmConfiguration.prepare` 对该角色要求摘要和只读，`build/validate` 仍固定 1 vCPU / 512 MiB，仅对 tools 传入盘号。`L3VmConfig::prepare_media` 尚未生成浏览器盘。新盘必须绑定受信清单的同一代际，保留现行 artifact 校验与封存。[私有协议](../../../crates/atomium-vm-proto/src/lib.rs) · [helper](../../../native-helpers/macos-vm-host/Sources/AtomiumVmCore/Configuration.swift) · [宿主介质准备](../../../crates/atomium-runtime/src/l3.rs)
- `verify.py::make_image` 现为 arm64 L3 夹具；`main_entry` 挂载受信根、tools 与 tmpfs，`execute` 设置独立进程组和降权，结束时清理后代。新增浏览器挂载点与内核模块后重算 initrd 和 guestd 摘要。三维 ResourceLedger 与 APFS CoW 封存均属后续资源治理，M0 基准包括现有封存成本。[镜像夹具](../../../crates/atomium-vm-proto/tests/macos/verify.py) · [PID 1](../../../crates/atomium-guestd/src/linux.rs) · [封存](../../../crates/atomium-vm-proto/src/artifact.rs)

### 4. 验证证据

以下命令从仓库根目录执行。构建器断言大小和双构建摘要，真机驱动断言用例实际执行数和样本数，任一不满足须非零退出。十轮 RSS 等待合计 300 s，驱动为整套浏览器用例单设有界超时，每轮独立回收测试 VM。镜像可在 Linux 构建后按锁定摘要移交给 Mac，arm64 真机结果只用于该架构。

| 环境 / 项目 | 命令 | 状态 |
| --- | --- | --- |
| CI · 现有 Rust/Swift 回归 | `cargo test --locked -p atomium-vm-proto -p atomium-runtime -p atomium-guestd`；macOS 上 `swift test --disable-sandbox --package-path native-helpers/macos-vm-host` | unverified |
| CI · F1，待本卡新增 | `python3 scripts/build_browser_rootfs.py --arch arm64 --out ./out/browser-m0/arm64`；以 `--arch amd64 --out ./out/browser-m0/amd64` 重跑 | unverified |
| mac · F2–F4、R1–R2，待本卡扩展 | `python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m0 --browser-rootfs ./out/browser-m0/arm64/browser-rootfs.img`（从同目录取清单） | unverified |
| mac · 既有业务准入、双会话与提取 | `python3 crates/atomium-vm-proto/tests/macos/verify.py --admission`，单独记录 P01–P12 回归 | unverified |
| 集成门禁 | `pnpm run ci:local` | unverified |

在干净的 `C_code` 上记录 OS build、架构、构建锁与制品摘要、十轮耗时/RSS、渲染器与对照观测、各拒绝用例及双证回收结果。使用内存合成金丝雀，核查实际产生的日志、stdout/stderr、argv、快照和回归涉及的 SQLite/WAL、事件及 RunRecord，只记录扫描计数和摘要。回填证据限一次仅改本卡的 `C_doc`。[双提交规范](../charter.md)

### 5. 评审记录

待有 `C_code` 后登记作者自检、Claude 设计一致性评审、Gemini 独立核查及目标环境证据。目前无受测提交。

### 6. 交接

1. BROWSER-M0，R2，ready。计划分支 `codex/browser-m0-thin-image`，签发时尚未创建。
2. 代码基线 `174c1b6`，`source_commit: null`。签发的设计文件在当前工作树，切换工作树前确认可读。
3. 从 INDEX 进入 ADR_0002、BROWSER_SPEC §3/§7 和本卡。Q1、Q4 是本轮实际测量的决策。
4. L3-5 已合入。接入浏览器业务前仍须在后续卡完成浏览器专项准入。
5. 先核对 `VmConfiguration.prepare/build/validate`、`BootConfig::parse` 和 `verify.py::make_image`，以可复现镜像与单个离线 CDP 目标开始。
