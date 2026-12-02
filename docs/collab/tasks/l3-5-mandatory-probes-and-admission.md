---
schema_version: "0.2.1"
id: L3-5
risk: R2
assignee: Codex/l3-5
work_state: ready
branch: feat/l3-5-mandatory-probes-and-admission
base_commit: "930395d5b5927a9477b3da82894d44a97448730b"
source_commit: "1e7cf026f4090a9e4846f6b4401f67a400600bb3"
auth:
  impl_level: A1
  approved_decisions: [L3-A, L3-B, L3-C, L3-D, L3-E, L3-F, O-8]
  a3_dependencies:
    - {id: "TCC/Keychain/LaunchAgent/真实供应商登录", when: post_impl}
context_refs: ["ADR_0001", "L3_SPEC#§3,§5,§6,§7", "RES_GOV#§1,§2", L3_1, L3_2, L3_3, L3_4, CHARTER, TASK_TPL]
write_scope:
  - docs/collab/tasks/l3-5-mandatory-probes-and-admission.md
  - Cargo.lock
  - crates/atomium-gateway/Cargo.toml
  - crates/atomium-gateway/src/egress/l3.rs
  - crates/atomium-gateway/src/egress/l3/probe_origin.rs
  - crates/atomiumd/src/state.rs
  - crates/atomiumd/src/panic_control.rs
  - crates/atomiumd/src/isolation.rs
  - crates/atomiumd/src/l3/**
  - crates/atomiumd/src/l3_tests.rs
  - crates/atomium-runtime/src/l3.rs
  - crates/atomium-cli/src/main.rs
  - crates/atomium-guestd/examples/l3_acceptance.rs
  - crates/atomium-guestd/src/linux.rs
  - crates/atomium-vm-proto/src/lib.rs
  - crates/atomium-vm-proto/tests/macos/verify.py
  - native-helpers/macos-vm-host/Sources/**
  - native-helpers/macos-vm-host/Tests/**
  - .github/workflows/ci.yml
updated_at: "2026-12-03T01:37:31+08:00"
---

# L3-5 必选探针与业务准入

### 1. 目标与验收条件

签名 Apple Silicon 物理机上，只有 P01 至 P12 全部通过且证据有效时才允许启动业务。工作区导入、多会话凭据、正常冻结、并行熔断和只读抢救均走宿主控制面。摘要、缓存时效或单项结果失效时，下一次启动应返回 `-32003`，不创建业务目录、租约或执行记录。

### 2. 可行性与偏差

物理验收使用 macOS 26.7.3（25G342）、arm64、Rust 1.98.0、Swift 6.4.2、带虚拟化 entitlement 的 ad-hoc 签名 helper 及固定摘要的 Linux 制品。磁盘与内存按 RES_GOV 检查，重型测试串行，构建使用 `TMPDIR=/tmp CARGO_BUILD_JOBS=2 RUST_TEST_THREADS=1` 及外置临时目标目录。

Owner 已批准扩展网关写入范围，用于隔离探针专属的本机 HTTPS 固定源及 Cargo 依赖。P05 每轮绑定 IPv4 回环临时端口，信任当轮生成的证书。P10 只调用私有 mock opener，P11 只熔断合成控制状态，P12 只选择本次探针预留的 64 MiB 合成盘，首次挂载前记录其设备与 inode，提取前后校验相同原盘的 SHA-256。

### 3. 当前事实

基线 `930395d` 只执行 P01 的引导正对照。候选版按宿主观测记录探针版本、正负结果、计数与耗时。缓存键绑定 OS build、架构、守护进程摘要、清单及制品摘要、设备策略、探针版本和控制 socket。全量及单行证据的有效期均为 24 小时。子集刷新只更新选中项。TCC 归因保持 `unverified`，时区和语言保持 `default_only`。

### 4. 验证证据

多会话测试沿用既有 1 GiB 业务盘及测试 SHA 优化。默认 SHA 的全套实机检查与独立可执行文件另列。以下本机结果绑定 `1e7cf02`。`verify.py` 位于 `crates/atomium-vm-proto/tests/macos/`。调用参数另含 `--fixture-parent "$FIXTURES" "$DEB_CACHE"`，两者均为当次私有临时目录。

| 验收项 | 环境 | 状态 | 命令与实测 |
|---|---|---|---|
| Swift helper | mac | pass | `swift test --disable-sandbox --package-path native-helpers/macos-vm-host`，15 项，缺省未传签名夹具时 14 通过、1 明确跳过。提供签名夹具后再次运行，15/15 通过，22.09 秒，本机 VZ 可用。 |
| Linux PID 1 与只读抢救 | mac | pass | `python3 verify.py`，实际运行 Guest 内 Linux 套件、uid/gid 1000、vsock 拒绝、提取写盘 EROFS、顺序退出及独立见证，1/1 通过，16.76 秒。 |
| 生命周期与八台配额 | mac | pass | `python3 verify.py --lifecycle`，9/9 通过，317.42 秒。8 台并行熔断 2.458 秒。8 个沿用的生命周期用例在测试入口注入准入结果，VM 操作在实机执行。本轮新增的准入用例没有结果注入器。 |
| 全量、子集、离线命令与拒绝 | mac | pass | `python3 verify.py --live-probes`，327.13 秒。默认 SHA 构建配置逐项耗时合计 153.152 秒，12/12。全量后单行过期、子集续验、工具篡改及无效清单的 RA-1 断言通过。未配用户 tools 时 P02 独立验证只读合成 ext4。CLI 的 `doctor`、`probe` 各执行有效和篡改清单，退出码分别为 0 和 2，导出证据标明离线范围。 |
| 准入与多会话 RPC | mac | pass | `python3 verify.py --admission`，多会话测试部分 167.84 秒。未安装 `probe_outcome_injector`，Unix RPC 全量刷新 12/12，`all_mandatory_passed=true`。并发 Injected 与 IsolatedFile、vsock 门户、正常冻结、并行强停、显式抢救、三摘要批准导出及污染盘拒绝通过。业务测试采用隔离固定源、合成凭据和 mock opener。 |
| 独立正式 daemon 可执行文件 | mac | pass | 同次 `--admission` 另行启动 `cargo build --locked -p atomiumd --bin atomiumd` 默认配置的子进程。私有 socket 初始为 `unverified`，开机缓存齐全后为 `enforced`，随后 P05 子集再次通过，探针媒体回收，日志扫描通过。该独立阶段总计 175.619 秒。 |
| 协议同步 | mac | pass | `pnpm run check:protocol-sync`，79 项导出测试通过，两处 Rust→TS 绑定一致。 |
| Linux 静态目标 | mac 交叉构建 | pass | `cargo build --locked -p atomium-guestd --target x86_64-unknown-linux-musl`，开启 `+crt-static`。检查 ELF64 x86-64 程序头及动态表，PT_INTERP 与 DT_NEEDED 均为 0。 |
| 本地完整门禁 | mac | pass | `TMPDIR=/tmp pnpm run ci:local`，fmt、Clippy、协议同步、typecheck、build、Rust 工作区、TS/JS、Python、Shell 与跨层 E2E 通过。Rust 工作区 400 项通过、11 项 ignored，物理用例结果见上。单项 P11 失败注入和过期缓存原证据保留均有测试覆盖。 |
| GitHub 托管 Linux/macOS | CI | unverified | 本地解析 `.github/workflows/ci.yml` 并核对四个必需 job 全部列入 `ci-gate.needs`。托管 runner 的嵌套 VZ 能力由各次工作流的 `ci-doctor-evidence` 记录。 |
| 供应商登录、TCC、Keychain、LaunchAgent 实机归因 | A3 | unverified | 由 Owner 在相应宿主会话验证。 |

`l3-probes-v2` 全量实测启动等待 67.855 秒，RPC 主动刷新 65.035 秒，L3 总预算 240 秒。下表为该次主动刷新的宿主证据。

| 探针 | 宿主验收内容 | 正对照 | 拒绝 | 毫秒 |
|---|---|---:|---:|---:|
| P01 | PID 1、最终 VZ 配置与代际 | 1 | 5 | 2581 |
| P02 | 导入工作区、只读工具盘与宿主文件 | 6 | 7 | 4035 |
| P03 | 合成宿主服务和 Guest 身份 | 8 | 7 | 2763 |
| P04 | 本会话网关、Zero-NIC、路由与直连 | 2 | 10 | 2645 |
| P05 | 固定 TLS 源、Host/SNI、转向、代理及断流 | 2 | 6 | 2749 |
| P06 | 宿主控制面与 Guest 门户 | 2 | 6 | 2985 |
| P07 | 两台 VM 的会话、授权、代际与断流 | 2 | 5 | 5805 |
| P08 | fd 3 交接、并发子进程、拒绝帧与 fd 回收 | 2 | 5 | 3259 |
| P09 | ATW2、执行位与候选原子性 | 1 | 6 | 2852 |
| P10 | 固定源代填、O-8、mock opener 与隐私扫描 | 3 | 4 | 2885 |
| P11 | 8 台 VM、启动取消、熔断与退出双证 | 8 | 4 | 23093 |
| P12 | 私有保留盘、只读提取、到期及批准导出 | 2 | 7 | 9198 |

隐私测试在内存生成金丝雀，检查合成 SQLite 主文件和 WAL、RunRecord、持久事件、实时事件、helper 捕获及测试输出，并把候选二进制 diff 纳入同次匹配。上述输出的合成凭据与个人路径匹配数为 0。候选提交的个人路径及常见密钥格式扫描为 0，签发工具盘的 SHA-256 与源内锁定值一致，`git diff --check` 通过。

收尾已移除本工作树 `target/`、Swift `.build/`、外置临时构建目录、测试媒体及本次创建的短路径 socket。分别运行 `pgrep -x atomium-vm-host` 和 `pgrep -x com.apple.Virtualization.VirtualMachine`，结果均为 0 个进程。

同一候选的首次生命周期执行为 7/9。OAuth 独占租约冲突断言与启动准入断言各失败一次，首次日志没有给出失败探针 ID。保持代码、配额和断言不变后，完整复跑为 9/9。

### 5. 评审记录

候选提交前的只读复核覆盖 P08 子进程回收、P10 密钥与脱敏、P12 保留盘选择。已补齐 observer 超时回收，并将探针 Vault 主密钥置于内存，将注入 bearer 加入脱敏集合。集成评审及 PR 评审记录待登记。

### 6. 交接

代码提交 `1e7cf02`。集成人可从本地分支复核代码提交与本任务卡的双提交边界，按 L3_SPEC §6 对照上述逐项证据。
