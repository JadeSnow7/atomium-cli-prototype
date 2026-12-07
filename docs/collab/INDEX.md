# Atomium 上下文定位索引（INDEX）

> 规则：**本索引只保存路由（去哪找），不复述架构结论或实时任务状态；每种信息只保留单一权威位置。**

## 1. 稳定资源路由表

| 资源 ID | 关键词 / 主题 | 权威路径 | 信息职责 |
|---|---|---|---|
| `SPEC` | 红线、商业化、L1/L3/L2 定位、隐私口径、门户默认策略 | [product-spec.md](../product-spec.md) | 产品决策（D-01..D-15）、§2 永久红线、§6 隐私口径、§7 门户策略 |
| `ARCH` | 信任边界、`RuntimeBackend`、链式网关、双通道 5 项必测、路线 | [architecture-design.md](../architecture-design.md) | 系统分层、安全不变量与 Phase 1–4（P1.0–P1.3）验收基线 |
| `PROTO` | JSON-RPC、NDJSON、v1.3、错误码、状态机、`ts-rs` | [protocol-v2.md](../protocol-v2.md) · `crates/atomium-protocol/src/` | 线上契约真相源（已实现 §1–§4 vs v2 草案 §5–§6） |
| `CHARTER` | 角色、A0–A3、R0–R2、可行性三问、偏差审批、四段汇报 | [charter.md](charter.md) | 多模型协作权责、授权边界与 R2 独立评审签字规则 |
| `TASK_TPL` | 任务卡 YAML、双提交证据、5 行交接包 | [task-card.md](task-card.md) | 薄任务卡 Schema v0.2.1、6 节模板与交接规范 |
| `PROMPTS` | 技术负责人、实现负责人、独立评审角色卡 | [claude](prompts/claude-tech-lead.md) · [chatgpt](prompts/chatgpt-implementer.md) · [gemini](prompts/gemini-advisor.md) | 三角色各自拍板权与评审关注点 |
| `RUNTIME` | Seatbelt、SBPL、7 项强探针、IOKit、PTY、进程组回收 | `crates/atomium-runtime/src/` | 隔离后端渲染、探针判据与子进程生命周期真实实现 |
| `DAEMON` | 控制面、门户面、预检闸门、`daemon.panic`、双实例锁、脱敏 | `crates/atomiumd/src/` | 守护进程状态机、锁序、RPC 路由与凭据脱敏实现 |
| `CORE` | SQLite WAL、租约、`EncryptedVault`、`WorkspaceBroker`、导出恢复 | `crates/atomium-core/src/` | 持久化、独占/共享租约、加密存储与三阶段原子导出 |
| `GATEWAY` | 出网白名单、防走私、keep-alive 逐请求鉴权、在途撤销 | `crates/atomium-gateway/src/` | 沙箱独占代理网关实现 |
| `CLI_UI` | `doctor`、`launchagent`、TS client、Tauri 面板、跨层 E2E | `crates/atomium-cli/` · `packages/` · `apps/desktop/` · `scripts/test_e2e_daemon_client.mjs` | 客户端入口、桌面控制面与端到端回归入口 |
| `P1_1` | L1 LaunchAgent、强探针、PTY、`portal.sock`、`url.open`、`C.5` 锁序、`O-1..O-8`、`G` | [p1-1 任务卡与阶段规格](tasks/p1-1-l1-launchagent-probes-pty-portal.md) | P1.1 过渡期共享规格、附录 A/B/C/G 与既定裁决（原路径保留） |
| `ADR_0001` | L3 主路线、防降级、只读抢救、P0 凭据 | [0001-l3-linux-vm-primary-isolation.md](adr/0001-l3-linux-vm-primary-isolation.md) | Phase 1 切向 L3 轻量 Linux VM、只读抢救与 P0 凭据 A2 裁决 |
| `ADR_0002` | BrowserThin、HTTPS 出网、同 VM 本地应用、字体、下载审批 | [0002-l3-headless-browser-sandbox.md](adr/0002-l3-headless-browser-sandbox.md) | 浏览器 RFC 五项长期架构裁决与授权边界 |
| `BROWSER_SPEC` | 无头 Chromium、CDP、browserd、二进制帧、接管、IME | [l3-headless-browser-sandbox.md](../plans/l3-headless-browser-sandbox.md) | 浏览器沙盒跨 PR 设计、宿主与 Guest 契约及 M0–M3 验收目标 |
| `BROWSER_M0` | 瘦镜像、VM 档位、UserNS、冷启动与只读挂载 | [browser-m0-thin-image.md](tasks/browser-m0-thin-image.md) | 首个浏览器镜像与真机验证任务的写入范围和证据入口 |
| `BROWSER_M0_PERF` | 空页内存归因、宿主制品封存、M4 对照 | [browser-m0-performance.md](tasks/browser-m0-performance.md) | M0 性能优化与十轮复测 |
| `L3_SPEC` | fd 3 SCM_RIGHTS、VZ 连接表、8 台熔断、ext4 流、12 探针 | [l3-linux-vm-isolation.md](../plans/l3-linux-vm-isolation.md) | L3 阶段技术规格、B3–B8 硬契约、四层门禁与 `L3-0..L3-5` 拆卡 |
| `L3_0` | macOS 26.7.3 真机 MicroVM E-L3-1..5 原型与实测数据 | [l3-0-macos-vm-spike.md](tasks/l3-0-macos-vm-spike.md) · `docs/prototypes/l3-0/` | L3-0 原型实验卡与可复取夹具/脱敏实测结果归档 |
| `L3_1` | `atomium-vm-proto`、静态 `guestd`、`macos-vm-host`、`fd 3` 连接表 | [l3-1-vm-boot-and-ipc.md](tasks/l3-1-vm-boot-and-ipc.md) · `crates/atomium-vm-proto/` · `crates/atomium-guestd/` · `native-helpers/macos-vm-host/` | L3-1 可验证每 VM 引导链、首字节 `SCM_RIGHTS`、只读介质与进程回收实现 |
| `L3_2` | `SandboxInstance`、8 台配额、≤ 5 s 并行强杀、宿主两证与重启恢复 | [l3-2-daemon-vm-lifecycle.md](tasks/l3-2-daemon-vm-lifecycle.md) · `crates/atomium-runtime/src/l3.rs` · `crates/atomiumd/src/l3/` | L3-2 守护进程 VM 生命周期、无降级准入、锁偏序与保留盘隔离实现 |
| `L3_3` | ATW2 执行位与清单摘要、无锁流式冻结、8/8 原槽只读抢救与保留盘 TTL | [l3-3-workspace-stream-and-rescue.md](tasks/l3-3-workspace-stream-and-rescue.md) · `crates/atomium-vm-proto/src/workspace.rs` · `crates/atomiumd/src/l3/retained.rs` | L3-3 工作区 baseline 导入、正常候选冻结、只读提取 VM 抢救与家目录相对路径持久化实现 |
| `L3_4` | `fd 3` 拆路、会话 `vsock` 网关/门户、`CredentialSpec::Injected`、只读 `tmpfs` 投影与 `tools.img` | [l3-4-p0-egress-portal-and-credentials.md](tasks/l3-4-p0-egress-portal-and-credentials.md) · `crates/atomium-gateway/src/egress/l3.rs` · `crates/atomiumd/src/l3/{channel.rs,credentials.rs}` | L3-4 固定源 HTTPS 反代代填、ClientHello SNI 校验、只读 `tmpfs` 投影、单调 `O-8` 与只读工具盘实现 |
| `L3_5` | `P01..P12` 12 项强探针、开机无死锁准入、离线 `doctor` 与四层 CI | [l3-5-mandatory-probes-and-admission.md](tasks/l3-5-mandatory-probes-and-admission.md) · `crates/atomiumd/src/isolation.rs` · `crates/atomiumd/src/l3/probes.rs` · `.github/workflows/ci.yml` | L3-5 必选强探针正反实测、真实多会话准入闭环与 Linux/macOS CI 门禁实现 |
| `T0_A` | WorkspaceBroker Unicode 17 折叠、保留名与 openat 事务加固 | [t0-a-broker-path-and-fd-hardening.md](tasks/t0-a-broker-path-and-fd-hardening.md) | B1/B2 保留名拦截、目录 FD 锚定与导出恢复加固任务卡与证据 |
| `RES_GOV` | 磁盘/内存水位、APFS Swap 耦合、Worktree GC、L3 CoW 封存、准入账本 | [resource-governance.md](../plans/resource-governance.md) · `scripts/resource_doctor.sh` · `Cargo.toml` | 研发工程面与守护进程运行时磁盘/内存联合治理规格、RG-1 Profile 分层及安全巡检工具 |
| `RG_2` | LaunchAgent 受管槽、30 MiB 滚动日志、SQLite WAL 封顶与空闲截断 | [rg-2-managed-daemon-and-idle-wal.md](tasks/rg-2-managed-daemon-and-idle-wal.md) · `crates/atomium-cli/src/launchagent/` · `crates/atomiumd/src/logging.rs` | RG-2 受管二进制原子晋升、滚动日志与空闲 WAL 检查点任务卡与实测证据 |
| `RG_3` | L3 准入账本、`-32016` 水位拒绝、APFS CoW 封存、Broker 流式扫描与候选/代回收 | [rg-3-runtime-resources.md](tasks/rg-3-runtime-resources.md) · `crates/atomiumd/src/l3/resources.rs` · `crates/atomium-core/src/broker/{gc,staging}.rs` · `crates/atomium-vm-proto/src/artifact.rs` | RG-3 L3 内存/磁盘准入账本、CoW 封存、流式工作区处理与 Broker GC 任务卡与 R2 复验记录 |
| `S1_ARCHIVE` | 跨 UID 原生窗口、`L1-GUI`、`no-go`、`macos-box-host` | [s1-native-gui-box.md](../prototypes/s1-native-gui-box.md) · `native-helpers/macos-box-host/` | S1 实验历史证据与归档边界（非现行产品路线） |
| `MILESTONE` | 阶段里程碑、CI Job 与历史实测归档 | [DEVELOPMENT-STATUS.md](../../DEVELOPMENT-STATUS.md) | **仅作集成后里程碑快照**，不作实时任务状态源 |

## 2. 事实依据判定规则（区分“决定成立”与“实现/验证成立”）

- **系统应该怎样工作** → 看已接受的 `SPEC` / `ARCH` / `PROTO` / `docs/collab/adr/`（严格区分已生效条款与 `PROTO` §5–§6 v2 草案）。
- **当前代码实际做了什么** → 看指定 commit（或当前工作树）下的源码与测试，不可凭文档摘要推断。
- **某项行为是否通过验证** → 看绑定 `source_commit` × 环境（`CI` / `mac` / `A3`）的证据条目；代码或生效规格变动后对应项标 `stale`。
- **当前任务范围、写权限与下一步** → 看当前分支/worktree 对应的任务卡（或 PR 描述）与 5 行交接包。
- **是否评审中 / 已合并 / 已发布** → 直接以 GitHub PR、Git 提交历史与发布记录为准，任务卡不事后回写终态。
