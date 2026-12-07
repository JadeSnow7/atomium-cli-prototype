# Atomium 开发状态与验收基线

更新于 2026-12-03。主线基线为 `main @ 174c1b6`（已合入 PR #5 / #7 / #8 / #9）。协议 v1.3 包含 PR 1.1a、PR 1.1b、L3-3 与 L3-4 的增量扩展，保留 v1.2 的运行请求参数。按已批准的 ADR-0001，macOS Phase 1 的主隔离后端是每会话 Zero-NIC Linux MicroVM（L3），同 UID Seatbelt（L1）定位为开发 / CI 后备。当前 daemon 由宿主配置 `ATOMIUM_L3_MANIFEST` 选择 L3，选定后准入失败即拒绝运行。未配置清单的普通 macOS 启动仍走 L1。[产品规格](docs/product-spec.md) · [系统架构](docs/architecture-design.md) · [协议](docs/protocol-v2.md) · [ADR-0001](docs/collab/adr/0001-l3-linux-vm-primary-isolation.md)

§2、§4 和 §5 的 PR #4 历史小节保留协议 v1.2（`a4ae5f4`）在 macOS 26.7.3（25G342）arm64 上的复核记录。

---

## 1. 阶段交付

| 阶段 | 状态 | 核心交付 |
| --- | --- | --- |
| PR #1（Monorepo 基座） | 已合入 `main` | Rust Workspace + pnpm Monorepo；`ts-rs` 协议单一真相源；M0 Seatbelt 探针；Vault、租约、事件日志；Tauri v2 与 Expo 骨架；GitHub Actions `CI Gate` |
| PR #2（运行引擎与订阅并行） | 已合入 `main` | 可注入的 `MasterKeyProvider`；僵尸租约自愈；孤儿进程组清理；fail-closed 网关支持撤销在途连接和目的主机白名单；实时 `events.subscribe` 推送；token 刷新原子写回 |
| PR #3（Broker 与最小面板） | 已合入 `main` | `WorkspaceBroker`（导入时拒绝符号链接、特殊文件和路径穿越；确定性的 baseline / candidate / patch 摘要；复核基线后原子导出）；`workspace` / `candidate` / `approval` 全链路；最小 Desktop Panel |
| PR #4 / **协议 v1.2**（含 v1.1 迁移与安全加固） | 已合入 `main`（`a4ae5f4`） | 记录产品决策（product-spec）；确定协议 v1.2；`accounts.*` → `subscriptions.*`；删除地区和代理对齐字段；删除 RPC 中的无沙盒运行与任意宿主路径入口；时区和语言改为手动设置；补齐网关防走私、精确脱敏、崩溃可恢复导出与 Seatbelt realpath 修复 |
| **M4 / S1 原型**（原生窗口 GUI Box） | **已完成（判定：`no-go`）** | 交付 `native-helpers/macos-box-host`（`BoxCore`、`AtomiumBoxCtl`、`AtomiumBoxProbe`、`AtomiumBoxAgent`、`AtomiumBoxClip`、`AtomiumBoxOverlay`，接入 macOS CI）；在 macOS 26.6.2 (`25G83`) 实测 V1–V4 与 S2a–S2h/§4.9：跨 UID 原生窗口全部 `onscreen=0` 且画面透明无内容、`user/<uid>` Background 域被 `runningboardd` 拒绝启动 `.app`（Code 125）、V1 泄露宿主剪贴板并经 `responsible_pid` 继承终端 TCC、Electron 无法嵌套外层 `sandbox-exec`（`SIGTRAP` exit 5）。据此完成架构收敛（见 `docs/architecture-design.md`）：Phase 1 聚焦免 `sudo` L1 CLI 工作区与专用链式网关，Phase 2 引入 L3 轻量 Linux VM 容器与宿主机插件，统一采用 Tauri 主面板 |
| PR #5 / PR #7（P1.0 文档与模块收口） | 已合入 `main`（`cb8a448`、`b8b8606`） | 产品/架构/协议路线收敛、多模型协作章程 v0.1；`RuntimeBackend` 生命周期下沉与 `atomiumd` 按职责模块拆分 |
| PR #8 / **协议 v1.3**（PR 1.1a 强探针、熔断与 LaunchAgent） | 已合入 `main`（`3431436`） | 7 项启动前强探针与策略装载预检、IOKit 身份拦截、`privacy.matrix`/`probe`、5 秒端到端 `daemon.panic` 熔断锁存、DB+socket 双实例锁与用户态 `LaunchAgent` 生成器 |
| PR #9 · T0-a 工作区路径与句柄 | 已合入 `main`（`e8bd3d8`，代码 `dd7fd09`） | WorkspaceBroker 用 Unicode 17.0 完整默认大小写折叠与 NFD 检查保留名和异名冲突。读取锚定父目录与文件 FD，拒绝链接、特殊节点及身份漂移。导出提交与崩溃恢复先核对整份事务，证据不足时隔离工作区并保留备份。[T0-a](docs/collab/tasks/t0-a-broker-path-and-fd-hardening.md) |
| PR #9 · PR 1.1b 会话门户与授权 | 已合入 `main`（`ef61c22`，收尾代码 `28ce14c`） | `runs.start` 分配 `session_id`，原子持久化启动状态。控制面管理 grant 和待批请求，L1 专属 socket 与 shim 承载 `url.open`。门户执行 Allow / Ask / Deny、限速与配额，O-8 拦截原文及一次百分号解码命中的已知凭据。审计存脱敏 `UrlTarget` 与带 `sha256:` 前缀的 URL 摘要。E5-a / RA-6 经 Owner A2 批准后移，E5-b 单列 [A3]。[P1.1](docs/collab/tasks/p1-1-l1-launchagent-probes-pty-portal.md) |
| PR #9 · ADR-0001 与 L3-0 至 L3-5 | 已合入 `main`（`174c1b6`，合并前末次修复 `bf51e92`） | [ADR 与 L3-0 实验](docs/collab/tasks/l3-0-macos-vm-spike.md)（`ad10ff9`、`0cc79c9`）确立主路线。[L3-1](docs/collab/tasks/l3-1-vm-boot-and-ipc.md)（`91dd52a`）交付 `atomium-vm-proto`、静态 musl PID 1 `atomium-guestd` 与 Swift 6 VM helper，以 fd 3 帧首字节移交 `SCM_RIGHTS`。[L3-2](docs/collab/tasks/l3-2-daemon-vm-lifecycle.md)（`8d289e3`）交付清单准入、8 台配额、并行熔断、退出双证与重启恢复。[L3-3](docs/collab/tasks/l3-3-workspace-stream-and-rescue.md)（`769d7b6`）以有界 ATW2 流保留执行位，流式冻结期间释放 Broker 锁，新增元数据按家目录相对路径持久化。保留盘原槽只读抢救，候选须三摘要批准后导出。[L3-4](docs/collab/tasks/l3-4-p0-egress-portal-and-credentials.md)（`c81a5be`）交付 vsock 网关与门户、固定源代填、只读 tmpfs 投影、单调 O-8 守卫与只读 `tools.img`。[L3-5](docs/collab/tasks/l3-5-mandatory-probes-and-admission.md)（`1e7cf02`）交付 P01–P12 活体准入、24 小时缓存、离线制品校验及分层验证入口。 |
| PR #9 · RG-0 资源治理 | 已合入 `main`（`fd79f15`） | 工程面与运行时规格定义磁盘 / 内存四级联合水位及工作树五态回收规则。已交付 `resource_doctor.sh` 的 `audit`、`env`、`reclaim-caches` 与脚本回归。[资源治理规格](docs/plans/resource-governance.md) |

## 2. Astra 6.2 审核意见处理状态

| 审核项 | 状态 | 处理结果 |
| --- | --- | --- |
| S1 特权 helper destroy / manifest / 密码 argv | 已完成（本地分支 `fix/astra-s1`） | destroy 的 `--apply` 全部先打印计划并要求文字确认；provision 写 root-owned `manifest.json`；cleanup 按 manifest 的 GID 或 inode 和属主核对共享资源；`dscl` 与 `security` 密码改走 stdin，不再出现在 argv |
| Keychain 默认阻断 | 已完成（本地分支 `fix/astra-sandbox-gateway`） | `KeychainPolicy` 默认 `Deny`；只有显式弃用的 `HostKeychainSlot` 兼容模式映射为 `AllowLegacyHostSlot` |
| 网关 keep-alive / 逐请求策略 | 已完成（本地分支 `fix/astra-sandbox-gateway`） | 每个请求重新认证、检查 allowlist 与非公网地址；32 KiB 请求头上限、分段读取、拒绝 CL+chunked 走私与 `Upgrade`；CONNECT 只在建隧道前检查；撤销可中断在途转发 |
| 宿主路径凭据读取 | 已完成（本地分支 `fix/astra-host-read-redact`） | 协议 v1.2 删除 `SubscriptionCaptureRequest.source_file_path`；CLI 本地读取普通文件后提交 `raw_secret_b64`；daemon 不再接受该宿主路径 |
| OAuth 写回 confinement | 已完成（同上） | 写回读取限制在 run `$HOME` 内，逐级拒绝 symlink，最终 `O_NOFOLLOW|O_NONBLOCK` 打开，要求普通文件、同设备、非 hardlink、≤1 MiB；畸形或身份变化的 OAuth 不写回 Vault |
| 日志 / 事件 / RunRecord 脱敏 | 已完成（同上） | 精确凭据片段替换为 `<redacted:sha256:前12位hex>`，并补充常见 token 与高熵 base64 模式匹配；敏感 argv 值、单行长度和每流总量均受限 |
| 工作区单写入者（3a） | 已完成（本地分支 `fix/astra-workspace-export`） | `workspace:<id>` Exclusive 租约在 `runs.start` 原子获取；完成、取消、超时与僵尸租约回收都会释放；不同工作区仍可并行 |
| 每 run 独立工作副本（3b） | **后续项** | 本次不实现；M5 评估按 run 创建 APFS/ copy-on-write 工作副本，再由 Broker 合并 |
| 崩溃可恢复导出 | 已完成（同上） | journal 记录 prepare/commit/done_ops；daemon 启动自动回滚，并能推断崩溃前来不及写入 done_ops 的 rename/unlink；回滚失败或状态不确定标记 `export_inconsistent` 并拒绝后续导出（`-32018`）；导出后重新校验受影响文件 SHA-256 并返回 `post_verify_ok`；保留普通权限位并按候选的可执行状态调整，导出文件清除特殊权限位 |

### Gemini 复核与回归覆盖

| 项 | 已处理的边界 | 回归覆盖或实测范围 |
| --- | --- | --- |
| G1 | 在连接上游、转发响应头前检查 Connection 指定的字段 | 非法请求返回 400，上游没有收到连接；非法上游响应返回 502 |
| G2 | 代理目标拒绝 userinfo、反斜杠及百分号，比较规范化后的 Host 与目标主机、端口 | absolute-form、CONNECT、Host 冲突和默认端口 |
| G3 | 解析方括号 IPv6、过渡网段和带前导零的数字 IPv4，再匹配非公网策略 | 无名单与通配符名单拒绝受限字面量，精确名单可放行 IPv6 回环 |
| G4 | 严格检查头部与帧长度；验证 chunk-size 后转发；已开始的响应出错时断流 | 裸 LF、重复长度、HTTP/1.0、CONNECT 与上游错误 |
| E1 | journal 逐项持久化准备进度，回滚区分已准备与尚未操作的文件 | 首项、中间项、末项故障，缺少父目录，部分准备后重启及同审批重试 |
| E2 | 校验与回滚可续跑；候选状态和回执落库后才标记 committed | 重启补齐候选与回执，验证失败回滚，回滚失败阻断后续导出 |
| E3 | 每次尝试使用独立的 `exp-<UUIDv7>` 目录；审批 ID 关联 journal 和回执 | 普通权限、已有可执行文件、SUID 以及回滚后的重试 |
| E4 | 冻结检查工作区独占租约；启动进程前登记 pending，启动失败撤销登记 | 在启动钩子暂停时调用 freeze，确认被拒绝 |
| R1 | 仅采集敏感叶子的长值，在原文上合并脱敏范围，运行中更新投影片段 | 未知 Bearer、刷新、持久回放、实时推送与 RunRecord；不足 16 字节的凭据在捕获、刷新及历史快照启动时拒绝 |
| R2 | 连接拥有 RPC 帧缓冲，事件推送可打断等待而不丢帧前缀 | 订阅连接分 200 片发送约 600 KiB 请求并收到对应业务响应 |
| R3 | 超限帧测试接受 BrokenPipe / ConnectionReset，并验证连接关闭 | 合成错误分类和本机 Unix socket；Linux 实机本轮未运行 |
| R4 | CLI 取得源文件或 macOS Keychain 字节，按存储模式规范化后传入 daemon | mock 两种存储模式、真实 CLI 源文件路径；个人 Keychain 授权由用户手验 |
| S1 | Seatbelt 允许隔离目录祖先及系统符号链接的元数据读取，执行路径经规范化和转义 | 真实运行复现 Node lstat、HOME realpath 和三个系统链接的 EPERM；另测 metadata 与 data 的权限范围 |
| S2 | sysctl 默认全部放行并拒绝列出的身份项，新增 `hw.model` | 渲染规则和 macOS Node/Python 运行探针 |
| W1 | `security -i` 仅从 stdin 收到校验过的密码和路径，运行设超时 | 临时钥匙串创建、错误密码、正确密码解锁、argv 和搜索列表 |
| W2 | 检查 dscl 退出码以及两个输出流里的 DS Error / eDS；设置密码后读取账户属性 | 错误标记纯函数、无效账户的 authonly 探针；实际账户认证待手验 |
| W3 | 核对 manifest 资源身份，原子发布 root 所有的 0600 文件；移除销毁记录；处理 stdin EPIPE | 纯函数覆盖重建与过期记录；真实特权资源生命周期待手验 |
| 下游 | 审批目标由 daemon 决定，面板显示导出后校验结果，错误码 `-32018` 给出恢复指引，CI 覆盖 `fix/**` | 协议、客户端、面板和真实 daemon/CLI E2E |

## 3. 当前能力与已知差距

| 层 | 已具备（v1.3 / PR #9 基线） | 已知差距与对应阶段 |
| --- | --- | --- |
| 协议 | v1.2 的订阅、运行、事件、工作区、候选与审批保留。v1.3 新增 `daemon.capabilities`、`privacy.matrix` / `privacy.probe`、`daemon.panic` / `daemon.panic_clear` 及会话 ID。控制面提供 `grants.list/create/revoke`、`portals.pending/decide` 与 `workspaces.retained_list/rescue/retained_discard`。门户面专有 `portals.grants_self/invoke`。凭据支持 `CredentialSpec::Injected`，抢救候选带 `crash_consistent_only`。 | 通用托管多跳路由、交互式 PTY `sessions.*`（PR 1.1c）、容器 `boxes.*` 与高危裁决 `PresenceProof` 待实现。无头浏览器控制契约待 A2 评审。 |
| 运行时 | L3 校验制品 SHA-256、helper 签名与唯一虚拟化 entitlement。P01–P12 全部有效才准入，业务、探针、提取 VM 共用 8 个槽位。并行熔断以 5 秒为限，逐台核实 helper 进程组与 VZ XPC 退出，缺证即隔离占位。保留盘 TTL 为 24 小时，须核实终止方可只读提取或清理。Guest 业务进程以 uid/gid 1000 运行，启用 `no_new_privs`，Seccomp 拒绝创建原生 AF_VSOCK socket 与 io_uring。L1 有 7 项强探针、IOKit 拦截及用户态 LaunchAgent 生成器。Broker 已加固 Unicode 名称及目录 FD 遍历。 | Linux 原生隔离后端仍为 stub（`-32003`）。macOS 14.x 待实机验证。资源账本与 APFS CoW 制品封存待 RG-3。L1 的 LaunchAgent TCC 归因与 cdhash 登记待补证，双 fork 后 `setsid` 的孤儿可脱离宿主进程组（O-6）。L3 的终止边界覆盖整台 VM。可选 Mac VM（L2）属后续阶段。 |
| 网关 | L1 per-run 与 L3 会话 vsock 网关都支持白名单、keep-alive 逐请求重验、32 KiB 请求头上限、防走私帧校验及在途撤权断流。L1 检查非公网和过渡地址字面量，精确名单可放行。L3 校验解析所得地址并固定实际连接的 `SocketAddr`，检查 CONNECT 隧道的 TLS ClientHello SNI，支持固定 HTTPS 源站 Base URL 代填。 | L1 仅转发至调用方传入的上游，缺上游返回 `502`。跨后端、独立于系统代理的托管 HTTP CONNECT / SOCKS5 多跳链待实现，故障须返回 `502` 并拒绝回退直连。 |
| 凭据与并发 | Vault 使用 AES-256-GCM。L3 固定源代填只在宿主发往源站时加入真实凭据。另一模式向 Guest 的只读 tmpfs 投影真实令牌，Guest 可读，禁止自动写回。单调只增的 O-8 已知凭据集合用于门户 URL、Grant、日志脱敏、工作区冻结与保留盘抢救扫描。L1 支持受限 OAuth 刷新写回，投影模式对同一 OAuth 订阅使用独占租约。 | 三类真实供应商 CLI 的 Zero-NIC 兼容性待 E-L3-4 [A3] 分别验收。宿主共享使用时的 Singleflight 刷新锁与每会话 APFS CoW 工作副本属后续阶段。 |
| 控制面与门户 | `0600` 控制面 socket 与 DB / socket 双实例锁已落地。L1 门户使用 `<runs_dir>/p/<12hex>.s` 与 `atomium-portal` shim，L3 门户使用会话绑定的 virtio-vsock。监听器确定会话身份，两面互调专属方法返回 `-32601`。`url.open` 检查授权、配额与 O-8。 | 控制面对端 `LOCAL_PEERTOKEN` 代码签名白名单与 Phase 3 的 Touch ID / 移动端 P-256 `PresenceProof` 待实现。E5-b 真实默认浏览器唤起待 Owner 手验。 |
| 客户端 | 瘦 CLI 提供 `doctor`、`probe`、`capabilities`、`privacy`、`daemon launchagent`、`grant`、`portal` 和 `workspace retained-list/rescue/retained-discard`。已有 `@atomium/client`、Tauri v2 + React 桌面面板与 Expo 骨架。桌面审批显示抢救警告及基线、候选、补丁三项摘要。 | 桌面端待接门户实时审批、托管代理链配置与交互式会话流。LaunchAgent 受管二进制槽、L3 清单受管部署及移动端加密审批中继待落地。 |

## 4. `agy` 订阅隔离实测结论

详见 [docs/subscription-quickstart.md](docs/subscription-quickstart.md) 与 `scripts/verify_harness_switch.py`：在 IsolatedFile 模式下，把解码后的 JSON 投影进隔离 `$HOME` 并阻断 Keychain，`agy 1.5.16` 能静默认证；两个不同的 Google 订阅并行运行结果为 PASS，没有串号。

## 5. 测试覆盖与 CI Gate

```bash
pnpm run ci:local
swift build --disable-sandbox --package-path native-helpers/macos-browser-host
swift build --disable-sandbox --package-path native-helpers/macos-box-host
swift test --disable-sandbox --package-path native-helpers/macos-box-host
swift build --disable-sandbox --package-path native-helpers/macos-vm-host
swift test --disable-sandbox --package-path native-helpers/macos-vm-host
./scripts/resource_doctor.sh audit
# 支持 VZ 的物理 Mac，先构建上述 VM helper，再分别运行冒烟与全量准入
python3 crates/atomium-vm-proto/tests/macos/verify.py
python3 crates/atomium-vm-proto/tests/macos/verify.py --admission
```

| CI Job | 平台 | 覆盖内容 |
| --- | --- | --- |
| `rust-lint-and-protocol` | ubuntu | `cargo fmt --check`、`cargo clippy -D warnings`、`scripts/check_protocol_sync.sh` |
| `rust-test` | ubuntu、macos | 两端运行 `cargo test --workspace`。Ubuntu 另以 `+crt-static` 构建 `x86_64-unknown-linux-musl` 的 `atomium-guestd`，用 `readelf` 拒绝含 `INTERP` 或 `NEEDED` 的 ELF。macOS 构建并测试 `macos-vm-host`，将 `VZVirtualMachine.isSupported`、XCTest 输出与 Seatbelt `doctor --emit-evidence` 结果归入 `ci-doctor-evidence`，另构建 `macos-browser-host`、构建并测试 `macos-box-host`。 |
| `ts-js-workspace` | ubuntu、macos | `pnpm -r typecheck` / `build` / `test` |
| `scripts-and-e2e` | ubuntu、macos | Python 与 Shell 测试；跨层 E2E（macOS 上走真实 Seatbelt；Linux 上以 `ATOMIUM_DEV_UNSANDBOXED=1` 运行） |
| `ci-gate` | ubuntu | 汇总以上 Job，全绿才能合入 |

### PR #9（v1.3 / L3 主线，`174c1b6`）实测与待 [A3] 验证状态

2026-12-03 的里程碑交接记录报告了 `main @ 174c1b6` 在物理 Mac（macOS 26.7.3，25G342，arm64）上的以下复验结果。耗时按原测试阶段列出，本次文档审核未重跑 VM。

| 物理 Mac 复验 | 交接记录 |
| --- | --- |
| 快速冒烟 | `production_boot_handoff_freeze_and_rescue` 通过（19.81 秒）。PID 1 引导后业务进程 uid/gid 为 1000，原生 vsock 返回 EPERM，只读提取写盘返回 EROFS。冻结与抢救的工作区内容摘要相符，原盘提取前后摘要相同，退出见证通过。 |
| 在线准入与多会话 | `verify.py --admission` 的多会话测试共 150.87 秒，含开机强探针 54.83 秒、RPC 全量刷新 65.47 秒，两次均为 12/12。合成 Injected / IsolatedFile 并发、在位冻结、并行强停、只读抢救与污染盘拒绝通过。 |
| 独立正式 daemon | 同次 `--admission` 另起正式 `atomiumd` 子进程（216.39 秒），矩阵由 `unverified` 转为 `enforced`，P05 子集重跑通过。子进程输出扫描未命中测试金丝雀或个人路径。 |
| 离线制品 | 交接报告配置 `ATOMIUM_L3_MANIFEST` 后 `atomium-cli doctor` 的 `offline_artifact_digest` 通过。有效清单与篡改摘要的成对断言位于 `verify.py --live-probes`，覆盖离线 `doctor` 和 `probe`（分别对有效 / 篡改清单退出 0 / 2），文件隔离在离线报告中仍为 `unverified`。 |

各子卡的受测提交与证据见 §1 的任务卡链接。[L3-5 归档](docs/collab/tasks/l3-5-mandatory-probes-and-admission.md) 的物理 Mac 数据绑定 `1e7cf02`，其中快速冒烟为 16.76 秒、多会话测试为 167.84 秒、独立 daemon 为 175.619 秒。上表的主线复验耗时来自本次交接摘要。

远端 CI 在 `174c1b6` 的 main push 上完成，8 个 job（含汇总门禁）均成功。本次 macOS runner 的 artifact 记录 `vz_framework_supported=false`，VM helper 的 XCTest 共 16 项、跳过 1 项、失败 0 项。托管 runner 的 VZ 支持须按每次 artifact 判读。四层证据分别来自 Ubuntu CI、macOS CI、物理 Mac 与 Owner [A3]。[工作流](.github/workflows/ci.yml) · [Actions 运行 47096710611](https://github.com/JadeSnow7/atomium-cli-prototype/actions/runs/47096710611)

尚待验证的项目按环境单列。

- **[A3] E5-a / RA-6**　Owner 加载用户态 LaunchAgent，对照 TCC 归因并登记 `(os_build, atomiumd cdhash)`。这两项经 A2 批准后移至独立补证卡。
- **[A3] E5-b**　Owner 经 `url.open` 唤起真实宿主默认浏览器。当前门户实测使用 mock opener。
- **[A3] R4 / E-L3-4**　本人 Keychain 捕获与 Zero-NIC 下 Claude Code、Codex CLI、`agy` 的真实认证与交互均待 Owner 分项验证。§4 的历史 `agy` 结果仅覆盖当时的隔离环境。
- **macOS 14.x**　物理机兼容性为 `unverified`。14.0 是 API 候选下限。

### PR #4（v1.2，`a4ae5f4`）历史本机实测

- **网关与 Broker 基线。** `45172a9` 在嵌套沙箱的 CLI 测试中因套接字和原生探针权限返回失败（4 项通过、5 项失败）；在本机重跑 `pnpm run ci:local` 通过。第 1 组修复前 5 个解析单测和 3 个代理集成测试失败。第 2 组修复前 7 个 Broker 定向测试失败，freeze 的工作区租约测试也失败。SUID 端到端用例在旧实现上已通过；权限回归的失败证据来自真值表。
- **权限真值表。** 输入 `0600 / 0644 / 0744 / 4755`，候选为可执行时分别导出 `0700 / 0755 / 0744 / 0755`，候选为不可执行时分别导出 `0600 / 0644 / 0644 / 0644`。
- **凭据与 RPC。** 在旧行为上，短值捕获、历史短快照启动、刷新写回及恢复投影后输出共 4 项失败。API key 和 ADC 的历史短值测试分别失败。旧钥匙串模式在运行中无法观测当前槽位，stdout/stderr 从启动起仅保留摘要。订阅连接的分片 RPC 及 CLI 钥匙串规范化测试也先失败。整组门禁先因日志限额测试超时失败（28 通过、1 失败），调整输入行长并保留相同的 2,020,000 字节负载；下一次门禁发现两条“首次观察短值”用例失败（28 通过、2 失败）。修正观测与脱敏顺序后运行引擎 30 项全通过。事件回放使用协议实际提供的 `events.subscribe(after_seq)`。
- **Seatbelt realpath。** 原生 daemon 的默认运行目录中，Node 对 `/private/var/folders` 的 lstat 得到 EPERM；HOME 的 realpath 和 `ls -ld /var /tmp /etc` 均退出 1。修复后，用合成订阅在真实 daemon 中再次运行这三个探针，退出码依次为 0、0、0。Node 返回 workspace，realpath 返回隔离 HOME，ls 列出三个符号链接。`/bin/sh` 仍报告读取 `/private/var/select/sh` 时得到 `Operation not permitted`，随后正常完成 realpath。
- **Swift security 与 dscl。** 在随机命名的临时钥匙串上，通过 `security -i` 创建及解锁均退出 0，错误密码解锁退出 51 且保持锁定。`ps -ww` 观察到的 argv 只有 `/usr/bin/security -i`。结束时文件已删除，搜索列表与测试前一致。无效用户的 `dscl . -authonly` 会等待 stdin，随后退出 10 并返回 DS 错误标记。生产路径使用 `dscl -read` 核对 UID、GID 和 Comment。旧 ProcessRunner 的 EPIPE 测试被 signal 13 终止。普通用户目录 fixture 中有 4 条链接拒绝断言先失败；`keychain-init` 对 Box HOME 下的目录改用禁止跟随链接的目录句柄后通过。
- **下游。** 旧协议接受 `target_dir: null`；旧 daemon 对路径请求返回 -32012。修复后这两种请求均返回 -32602。客户端原先缺少错误分类方法，面板有 3 项回归失败。最终覆盖回执为 true、false 和旧回执省略该字段三种状态。第 6 组首次完整门禁中，等待上游请求与后代 PID 的两项测试超时（28 通过、2 失败）；相同源码单独复测各 1/1 通过。

以下为各组最终本机门禁。独立 E2E 在重新构建 `atomiumd` 与 `atomium-cli` 后执行，Swift 单独运行 `macos-box-host` 测试。

| 组 | `pnpm run ci:local` | 独立 E2E（通过/失败） | Swift（通过/失败） |
| --- | --- | --- | --- |
| 1 网关 | 通过 | 1 / 0 | 12 / 0 |
| 2 导出事务 | 通过 | 1 / 0 | 12 / 0 |
| 3 脱敏、RPC、CLI 捕获 | 通过 | 1 / 0 | 12 / 0 |
| 4 Seatbelt | 通过 | 1 / 0 | 12 / 0 |
| 5 Swift helper | 通过 | 1 / 0 | 20 / 0 |
| 6 下游与文档 | 通过 | 1 / 0 | 20 / 0 |

### PR #4（v1.2，`a4ae5f4`）历史本人检查（2026-11-27 Owner 确认处置）

1. **R4，个人 Keychain 访问 — 并入 Phase 1 凭据验证一并处理。** 在 P1.2 实测 `agy` 个人 OAuth 时随同手验：确认 `agy` 已登录本人订阅，启动 `cargo run -p atomiumd`，在另一终端执行 `cargo run -p atomium-cli -- subscription capture review_check --name "Keychain check"`，若 macOS 弹窗则核对请求进程为 CLI 后授权，再用 `cargo run -p atomium-cli -- subscription list` 核对该 ID、`snapshot_version` 和 `content_digest`（无需展示钥匙串明文；详见[订阅快速上手](docs/subscription-quickstart.md)）。
2. **W1–W3，真实 Box 账户与 manifest — 已关闭（随 S1 原型归档，不阻断 Phase 1）。** 对应 S1 跨用户原生窗口方案已在 macOS 26.6.2（`25G83`）实测判定 `no-go` 并归档（见 [docs/prototypes/s1-native-gui-box.md](docs/prototypes/s1-native-gui-box.md)），Phase 1–2 不再推进 `macos-box-host` 特权 Box 账户产品化流程；若未来在独立特权场景重启相关路径，再重新开启手工验收。

## 6. 下一步

1. **Owner 实机验收 [A3]。** 按 §5 补齐 E5-a / RA-6、E5-b 与 R4。E-L3-4 分别验收 Claude Code 的 API Key 固定源代填、Codex CLI 与 `agy` 的个人 OAuth，记录客户端版本、认证路径、真实对话和流式输出。
2. **资源治理 RG-1 至 RG-3。** RG-1 在可用空间达到 15 GiB 后调整 Cargo 调试符号并实测收益。RG-2 推进 LaunchAgent 受管二进制晋升槽、日志轮转与 WAL 截断，部署时同步处理受管 L3 清单。RG-3 实现三维 `ResourceLedger`、保留盘 TTL 核验回收、Broker 流式落盘及 APFS `fclonefileat` 制品封存去重。[资源治理规格](docs/plans/resource-governance.md)
3. **交互式会话、托管代理链与桌面联动。** PR 1.1c 推进 PTY 会话。P1.2 推进故障时返回 `502` 的托管 HTTP CONNECT / SOCKS5 多跳链。P1.3 在真实仓库串起交互编码、冻结、diff 审阅、三摘要抢救审批及导出，并接入桌面会话状态与门户实时审批。[阶段路线](docs/architecture-design.md)
4. **无头浏览器沙盒评估。** 依据 `docs/plans/l3-headless-browser-sandbox.md`（本地规划稿，待 A2 评审）核对 L3 隔离与宿主控制边界。Owner 批准后再立 ADR-0002 并拆卡。
