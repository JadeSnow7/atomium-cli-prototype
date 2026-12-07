# ADR-0002 · L3 无头浏览器的资源、网络与文件边界

状态为 **Accepted**。2026-12-07，Owner 确认了浏览器 RFC 中 Q1–Q5 的推荐项。五项裁决约束 M0–M3 的设计与拆卡。本文以 `main` 的 `174c1b6` 为代码基线，该版本已合入 L3-5。浏览器的镜像体积、冷启动、沙盒有效性和桌面交互性能均待对应里程碑验证。[浏览器阶段规格](../../plans/l3-headless-browser-sandbox.md) · [M0 实施卡](../tasks/browser-m0-thin-image.md)

## 背景与效力

每个会话使用独立的 Zero-NIC Linux VM。宿主 daemon 持有资源准入、网关授权、工作区和停止权。V1 在 Guest 内运行标准无头 Chromium，`browserd` 独占 CDP 匿名管道。宿主 Tauri 面板绘制可信外框和视口像素。该设计沿用 ADR-0001 的运行与只读抢救隔离、P0 凭据流向及宿主路径边界。[ADR-0001](0001-l3-linux-vm-primary-isolation.md) · [系统架构](../../architecture-design.md)

## 批准的决策

| 编号 | 生效决定与理由 |
| --- | --- |
| **Q1 · BrowserThin** | 每台 2 vCPU、2048 MiB。16 GiB 宿主机默认软限 2 台浏览器 VM，并与 CLI 共享全局 8 台硬限。宿主资源压力可以使可接纳数低于 2。daemon 从受信配置选档，helper 核验最终 VZ 配置。允许在同一会话、同一身份与出网策略内复用浏览器进程，任务间使用独立 BrowserContext，以减少重复启动。 |
| **Q2 · 浏览器出网** | 默认仅允许策略列出的公网 HTTPS 目的地（443）。未知域名先拒绝，用户可在可信控制面批准该会话的具体域名后重试。用户也可在创建策略时显式选择 `BrowserOpenPublicHttps`，允许公网 HTTPS 443。两档都校验实际连接地址并拒绝非公网地址、明文 HTTP 和非 443 端口，撤权须切断在途连接。用户拒绝或审批超时即维持拒绝。浏览器经专用会话策略使用 L3 代理，固定源代填及 CLI 文件投影的授权不能随浏览权限一起授予网页。 |
| **Q3 · 本地应用** | V1 由同 VM 的 Chromium 打开被选定的本地应用，通过同一视口呈现。Guest 内应用端点与代理、门户和控制服务须隔离。宿主不开放 HTTP/WS 转发，主 WebView 只载入打包资源。若以后引入独立 `macos-browser-host` 与 `port.expose`，新增能力另作 A2 裁决。 |
| **Q4 · 中文字体** | 镜像包含 Noto Sans SC Regular 和 Bold、Liberation 与裁剪的 Emoji 字体。保留中英文混排、常用汉字和 Emoji 的可读性。约 22 MiB 是字体预算估值；每个架构分别记录裁剪后的字节数、字体覆盖和实际渲染结果。 |
| **Q5 · 下载与导出** | 绑定工作区时，下载写入 Guest 的 `/workspace/tree/.atomium-downloads/`，受当前工作区单文件与总量剩余额度、文件数和保留名规则约束。下载完成后，经 ATW2 冻结、O-8 检查、候选审阅和明确批准，再由 WorkspaceBroker 导出。超额或中断不得发布半成品。未绑定工作区时禁用下载。此路径使宿主写入沿用同一套审批与恢复机制。 |

## 实现边界与证据

- Q1 的既有基础是 `Lifecycle::reserve` 的 8 台限额与 `VmConfiguration.build/validate` 的 1 vCPU、512 MiB 校验。BrowserThin 与三维资源账本分别按浏览器卡和资源治理规格落地。[L3 生命周期](../../../crates/atomiumd/src/l3/mod.rs) · [VZ 配置](../../../native-helpers/macos-vm-host/Sources/AtomiumVmCore/Configuration.swift) · [资源治理规格](../../plans/resource-governance.md)
- Q2 需要浏览器专用的请求与授权逻辑。现有 `Gateway::route` 对 CONNECT 和 absolute-form 请求分别处理，`Gateway::address` 校验连接地址。浏览器两档策略须覆盖所有可达分支，域名审批只对本次会话生效。Q5 的下游限额取工作区配置与 ATW2 硬上限的较小值，当前硬上限为每文件 16 MiB、合计 64 MiB、4096 个文件。[L3 网关](../../../crates/atomium-gateway/src/egress/l3.rs) · [凭据准备](../../../crates/atomiumd/src/l3/credentials.rs) · [冻结与候选发布](../../../crates/atomiumd/src/l3/workspace.rs)
- 首卡在隔离夹具中验证只读镜像、BrowserThin 和 Chromium 自身沙盒。后续卡分别验收采集与控制、桌面交互和浏览器专项准入。面向业务开放前，宿主须核验与实际制品绑定的现行 P01–P12 和浏览器专项探针，缺失或失败返回 `-32003`。真机系统授权与发布仍按章程 A3 执行。[M0 实施卡](../tasks/browser-m0-thin-image.md) · [准入实现](../../../crates/atomiumd/src/isolation.rs) · [协作章程](../charter.md)
