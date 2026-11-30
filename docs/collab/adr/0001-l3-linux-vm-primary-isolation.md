# ADR-0001 · Phase 1 以每会话 Linux VM 为主隔离后端

状态为 **Accepted**。本记录于 2026-11-30 固化 Owner 已批准的 A2 路线、工作区处置和 P0 凭据边界。生效范围是 macOS 上的 Phase 1 CLI 会话。基线 `4499b9a` 的实现仍是 L1。L3 的兼容性、性能和目标机隔离效果须以 [L3-0 实验卡](../tasks/l3-0-macos-vm-spike.md) 和后续实现卡的独立证据验收。

## 背景与效力

L1 与宿主共享内核、UID 和部分系统服务。已有 Seatbelt 探针、LaunchAgent 归因和后代回收各有独立的证据边界。Phase 1 将不可信 CLI 和整个后代树放进独立 Linux 内核，把宿主副作用收敛到可撤销的网关、门户和 WorkspaceBroker。代价是引入 VM 启动时间、内存、镜像供给以及 Linux 版客户端兼容性验证。

本 ADR 取代既有 SPEC / ARCH 中「Phase 1 主力 L1、Phase 2 才引入 L3、默认 VirtioFS / 虚拟网卡」的路线。已交付的 L1 证据按原平台和提交保留。产品永久红线、会话授权与人工出口审阅继续适用。实现卡若调整共享契约，须在同一 PR 同步阶段规格和相关领域正文。[产品规格](../../product-spec.md) · [系统架构](../../architecture-design.md) · [协作章程](../charter.md)

## 批准的决策

| 决策 | 生效边界 |
| --- | --- |
| **L3-A · 后端与准入** | Phase 1 主力为每会话独立 Linux VM。每台 VM 一个极薄 Swift 6 helper（`native-helpers/macos-vm-host`）独占一个 VZ 实例，Guest 以静态 Rust `crates/atomium-guestd` 作 PID 1。宿主 daemon 持有策略、凭据、可撤销句柄和审计权。L1 Seatbelt 保留为显式选定的 CI / 开发后备档。后端由受信宿主配置在 daemon 级确定，RPC 无选择、放宽或关闭隔离的参数。配置为 L3 时，后端缺失、配置或必选探针失败均返回 `-32003`。禁止自动改用 L1 或开发模式。已锁存的 panic 先拒绝准入。 |
| **L3-B · 工作区** | 运行 VM 的工作区使用每会话专有、定额的稀疏 `workspace.ext4` 块盘。导入与冻结使用有界 vsock 文件流，由宿主重算内容摘要。宿主源目录只由 WorkspaceBroker 接触。禁用默认可写 VirtioFS、宿主直接挂载 Guest 文件系统及 Guest 自报宿主路径。正常冻结先停写、验证流，之后仍走候选审阅、批准和受控导出。 |
| **L3-C · 熔断与显式抢救** | `daemon.panic` 或强杀撤销会话能力。原 VM 完全退出后销毁 overlay、home 等易失盘，**保留 workspace.ext4**。宿主核实原进程组身份已消失且 VZ 实例已终止、盘独占权可收回之后，用户才可在可信控制面显式请求抢救。宿主启动**全新 Zero-NIC 只读提取 VM**，以 `isReadOnly: true` 接入保留盘。原 VM 与提取 VM 永远互斥。提取 VM 只向 WorkspaceBroker 输出受限文件流，候选标注 `crash_consistent_only`，由用户审阅。即使提取成功也不得据此宣称应用一致、自动导出或恢复原会话。保留盘受宿主硬配额、到期清理与单次提取时限约束。未证实停止时隔离占位、拒绝挂载。 |
| **L3-D · P0 凭据** | P0 只支持两类路径。① 固定源站 Base URL 本地反代由宿主网关注入凭据，仅此路径可声称 Box 内零真实凭据。② Codex `--device-auth`（设备码）或由宿主捕获、向 Guest 的只读 tmpfs 做内存投影。后者的真实令牌存在 Guest 内存中，Guest 可读取。L3 提供 Guest 与宿主间的 VM 隔离。宿主侧 O-8 已知凭据金丝雀集合单调只增，覆盖已发放和轮换过的材料。MVP 禁止不可信 Guest 向宿主 Vault 自动 OAuth 写回，禁止回环回调中继（`port.expose`）。 |
| **L3-E · 网络** | 默认且在 MVP 中强制 `networkDevices = []`（Zero-NIC）。网关、门户和 Guest 管理走会话绑定的 `virtio-vsock`。无通用宿主转发。MVP 不提供 `tun0`。只有 E-L3-4 配对实验排除代理配置、认证和客户端架构问题并定位为纯客户端网络栈阻断，方可另起 A2。该实验结果本身不授权新增网络设备。 |
| **L3-F · 镜像与支持范围** | 基础镜像只含可分发的锁版本组件。Claude Code、`agy` 等闭源 CLI 不打入公开镜像。由用户侧从授权来源按锁定摘要拉取、验证，装入只读工具盘。镜像、内核和工具清单的变更须重新建证。macOS **14.0 仅为 API 候选下限**。须在 macOS 14 实机上以对应架构完成启动、设备、停止和隔离验证，才能承诺兼容性。 |

## 实施约束与重议

本次批准覆盖上述设计，不构成系统授权、真实账户登录、LaunchAgent / Keychain 实机操作或发布授权。不可用的设备码、投影刷新或闭源 Linux CLI 应逐项报告。L3-0 先在目标机给出五项实验的版本、对照与判定，之后才解锁正式实现卡。改变凭据流向、挂载权限、网络设备类别或公开协议边界，按 A2 重新裁决。[阶段技术规格](../../plans/l3-linux-vm-isolation.md) · [实验任务卡](../tasks/l3-0-macos-vm-spike.md)
