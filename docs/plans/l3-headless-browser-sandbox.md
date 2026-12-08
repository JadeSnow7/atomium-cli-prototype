# L3 瘦 Linux 无头浏览器沙盒与宿主机原生渲染架构设计（RFC）

Owner 于 2026-12-07 确认 Q1–Q5。首张 R2 任务卡覆盖 M0 离线实验。M1–M3 的接口、预算与探针均为待验证的工程设计，生产浏览器入口以 §6 完整准入为前提。[ADR-0002](../collab/adr/0002-l3-headless-browser-sandbox.md) · [M0 任务卡](../collab/tasks/browser-m0-thin-image.md)

源码基线为 `main` 的 `174c1b6`，已包含 L3-5。本文为跨 PR 阶段规格，稳定路由见 [协作索引](../collab/INDEX.md)。既有隔离不变量见 [ADR-0001](../collab/adr/0001-l3-linux-vm-primary-isolation.md) 和 [L3 阶段规格](l3-linux-vm-isolation.md)。

---

## 0. 执行摘要

V1 设计在每会话 Zero-NIC Linux MicroVM 内运行无头 Chromium，由 Guest 的静态 Rust `browserd` 独占 CDP 匿名管道。宿主 Tauri v2 面板绘制标签栏、地址栏与接管状态，只解码有界像素帧。自治期间默认关闭 Screencast，人类接管后按需出帧。

控制面使用现有 `atomiumd.sock` 的 JSON-RPC 2.0 NDJSON。拟建数据面通过会话绑定的 `Purpose::Browser`（7005）、宿主私有帧 socket 和 Tauri 二进制 Channel 传递压缩帧，CDP 事件自带的 Base64 在 Guest 解码。网页出网限于浏览器专用会话网关。上传经过单文件确认，下载进入绑定工作区等待审阅。V1 的本地预览也经 Chromium 像素流展示。

---

## 1. 现状调研与复用地图（Repo Reality Audit）

### 1.1 前置仓库事实盘点

下列事实均以 `174c1b6` 的源码与仓内任务卡为准。

1. **守护进程、客户端与沙盒生命周期现状**：
   - **控制面守护进程**：`crates/atomiumd`（Rust + Tokio）。核心状态位于 `DaemonState`（[state.rs](../../crates/atomiumd/src/state.rs)），控制面方法白名单 `CONTROL_METHODS` 与路由 `dispatch` 位于 [rpc/mod.rs](../../crates/atomiumd/src/rpc/mod.rs)，门户面经 `handle_portal_connection`（[transport.rs](../../crates/atomiumd/src/transport.rs)）物理隔离至 `dispatch_portal`（[rpc/portals.rs](../../crates/atomiumd/src/rpc/portals.rs)）。持久化基于 `crates/atomium-core` 的 SQLite WAL（`LeaseManager` / `ProfileStore` / `RunStore` / `ApprovalStore` / `WorkspaceBroker`）与 AES-256-GCM `EncryptedVault`。
   - **宿主机 UI 技术栈**：全平台唯一桌面控制面板为 `apps/desktop`（**Tauri v2 + React 18 + Vite 8 + TypeScript**）。Rust 侧 `DaemonBridge`（[apps/desktop/src-tauri/src/lib.rs](../../apps/desktop/src-tauri/src/lib.rs)）通过 `rpc_connect` / `rpc_send` 命令和 `atomium:rpc_recv` 字符串事件桥接 `atomiumd.sock`；前端 [App.tsx](../../apps/desktop/src/App.tsx) 通过 `@atomium/client` 的 `TauriIpcTransport` 通信。`native-helpers/macos-browser-host` 目前为 Swift 骨架（[main.swift](../../native-helpers/macos-browser-host/Sources/AtomiumBrowserHost/main.swift)）；`native-helpers/macos-box-host`（S1 跨 UID 原生窗口原型）已判定 `no-go` 归档。
   - **已有沙盒抽象层**：仓库已完成 **ADR-0001** 与 **L3-1..L3-5** 落地，**Phase 1 主力已是每会话 Zero-NIC Linux MicroVM（L3）**：
     - 宿主机：`BackendConfig::L3LinuxVm(L3VmConfig)`（[crates/atomium-runtime/src/l3.rs](../../crates/atomium-runtime/src/l3.rs)）+ `crate::l3::Lifecycle` / `SandboxInstance` / `L3LinuxVmBackend` / `Channel`（[crates/atomiumd/src/l3/](../../crates/atomiumd/src/l3/)）+ Swift 6 helper `native-helpers/macos-vm-host`（[Host.swift](../../native-helpers/macos-vm-host/Sources/AtomiumVmCore/Host.swift)、[Configuration.swift](../../native-helpers/macos-vm-host/Sources/AtomiumVmCore/Configuration.swift)）。
     - Guest 侧：静态链接 musl Rust 二进制 `crates/atomium-guestd` 作为 Linux `6.12.117+deb13-arm64` 内核的 `rdinit=/init`（PID 1），在 [crates/atomium-guestd/src/linux.rs](../../crates/atomium-guestd/src/linux.rs) 中挂载只读 `/`、可选只读 `/opt/tools`、`tmpfs`（`/run`、`/tmp`、`/home`）和独占 `workspace.ext4`（`/dev/vda` -> `/workspace`），并提供 `127.0.0.1:9180` -> `vsock:7002` 与 `/run/atomium/portal.sock` -> `vsock:7003` 本地桥。
     - L1 Seatbelt（`RuntimeBackend` trait，[backend.rs](../../crates/atomium-runtime/src/backend.rs)）退居 CI/开发后备；Linux 原生后端目前为 `linux_stub.rs`。
   - **进程生命周期与孤儿回收**：全局锁偏序 `C.5` 为 `spawn_gate -> opener_gate -> spawn_fd_lock`（[state.rs](../../crates/atomiumd/src/state.rs)、[rights.rs](../../crates/atomium-vm-proto/src/rights.rs)）。宿主侧以 `Identity { pid, start }`（[host.rs](../../crates/atomiumd/src/l3/host.rs)）同时追踪 helper 进程组与 VZ XPC 进程；`VmHost` 监听父进程退出并设 4 秒 `_exit(1)` 死线；`panic_at`（[panic_control.rs](../../crates/atomiumd/src/panic_control.rs)）实现 **≤ 5 s 并行强杀**与 `Termination { group_empty, vz_stopped }` 双证核验；Guest 侧 `atomium-guestd` 对子进程执行 `setpgid(0, 0)` + `kill(-pid, SIGKILL)` + `stop_writers()` + 20 ms 周期 `waitpid(-1, WNOHANG)`。

2. **协议与传输底座现状**：
   - 控制面 / 门户面：JSON-RPC 2.0 NDJSON over `0600` UDS，单帧上限 `MAX_RPC_FRAME_BYTES = 1 MiB`（[transport.rs](../../crates/atomiumd/src/transport.rs)），事件流仅有一种 `events.push`（`broadcast` 容量 `1024` + SQLite `after_seq` 补拉）。
   - 宿主 ↔ `macos-vm-host`（`fd 3`）：4 字节 BE 长度头 + JSON `Envelope { version, generation, message }`，`MAX_FRAME = 64 KiB`（[atomium-vm-proto/src/lib.rs](../../crates/atomium-vm-proto/src/lib.rs)），`SCM_RIGHTS` 严格附着于首字节、单帧至多 1 fd、在 `SPAWN_FD_LOCK` 内立即 `F_SETFD(FD_CLOEXEC)`（[rights.rs](../../crates/atomium-vm-proto/src/rights.rs)）。单 VM 连接表 `ConnectionTable`（[Configuration.swift](../../native-helpers/macos-vm-host/Sources/AtomiumVmCore/Configuration.swift)）、`channel.rs` 与 `guestd` `BRIDGES` 当前均硬限 **32 条**并发连接。
   - 宿主 ↔ Guest（`virtio-vsock`）：已占用端口 `Control = 7001`、`Gateway = 7002`、`Portal = 7003`、`Storage = 7004`；工作区流采用 `ATW2` 二进制格式（64 KiB chunk、≤ 4096 文件、单文件 ≤ 16 MiB、总量 ≤ 64 MiB，[workspace.rs](../../crates/atomium-vm-proto/src/workspace.rs)）。

3. **安全与边界复用现状**：
   - **Egress Fail-Closed**：[crates/atomium-gateway/src/egress/l3.rs](../../crates/atomium-gateway/src/egress/l3.rs) 已实现按会话绑定的 L3 网关：域名白名单（`host_matches_allowlist`）、IPv4/IPv6 非公网及过渡网段拦截、固定 `SocketAddr` 防 DNS Rebinding 建连、`CONNECT` 隧道先缓冲验证 TLS `ClientHello` SNI 与 ALPN（`authorized_client_hello`）、固定源站 `FixedOrigin` 反代代填、以及 `watch::Receiver<bool>` 瞬时撤权断流。
   - `Credentials::prepare` 为 CLI 建立会话网关或只读凭据投影，`project_credential` 在 Guest 写入投影。投影可被获授的 Guest 身份读取。宿主 `l3.known_credentials` 与工作区 `RetainedGuard` 过滤已知凭据；浏览器专用会话只复用拒绝和脱敏逻辑。[credentials.rs](../../crates/atomiumd/src/l3/credentials.rs) · [workspace.rs](../../crates/atomiumd/src/l3/workspace.rs)
   - **工作区导入导出与强探针**：`WorkspaceBroker` 实现符号链接/保留名（Unicode 17 折叠）/路径穿越拒绝与三阶段可恢复导出；[isolation.rs](../../crates/atomiumd/src/isolation.rs) 强制 `L3_IDS`（`P01`..`P12`）24h 强探针准入，任一失败返回 `-32003`。

4. **文档规范现状**：
   - 遵循中文为主、表格紧凑、明确区分“已生效实现”与“规划草案”的风格；所有公开类型变更须先改 `crates/atomium-protocol` -> `pnpm run gen:protocol` -> `pnpm run check:protocol-sync` 并追加 [docs/protocol-v2.md](../protocol-v2.md) 变更日志；涉及新增权限/网络能力/协议破坏性变更属 **A2** 边界。

### 1.2 模块复用、改造与新增地图

| 分类 | 模块路径 | 关键现有符号 / 职责 | 本方案动作与具体变更点 |
|---|---|---|---|
| **直接复用** | `crates/atomium-vm-proto/src/rights.rs` | `SPAWN_FD_LOCK`、`send_guarded`、`receive`、`adopt` | 复用 `fd 3` 首字节 `SCM_RIGHTS` 与 `FD_CLOEXEC` 并发安全传递机制 |
| **直接复用** | `crates/atomium-vm-proto/src/artifact.rs` | `verify_while_active`、`VerifiedArtifact::seal_while_active` | 复用打开文件的摘要、APFS `fclonefileat` CoW 与跨卷回退校验（RG-3 已合入，叠加 Apple Silicon 硬件 SHA-256 加速） |
| **直接复用** | `crates/atomium-core/src/broker.rs` | `WorkspaceBroker`、`PreparedCandidate`、三阶段恢复导出 | 复用路径净化与单文件哈希校验逻辑，支撑受控文件投递与下载转候选 |
| **直接复用** | `crates/atomiumd/src/panic_control.rs` | `panic_at`（≤ 5 s 并行强杀与双证回收） | 浏览器 VM 纳入 `state.l3.snapshot()`，浏览器负载需复测 5 秒熔断、释放与双证 |
| **直接复用** | `crates/atomiumd/src/redact.rs` & `l3/credentials.rs` | `SecretRedactor`、`l3.known_credentials` | 复用于剪贴板单向注入前的 O-8 已知凭据防误贴守卫与审计脱敏 |
| **需改造** | `crates/atomium-vm-proto/src/lib.rs` | `Purpose`、`VmRole`、`VmSpec`、`DiskRole`、`HostToGuest`、`GuestToHost` | 统一将 `VmRole::BrowserThin`（2 vCPU / 2048 MiB）纳入 `VmRole`；M1 续增 `Purpose::Browser = 7005`、`BrowserReady` / `UploadFile` 控制原语及 `ATBF` 二进制帧头编解码模块 `browser.rs` |
| **需改造** | `native-helpers/macos-vm-host/Sources/AtomiumVmCore/` | `Configuration.swift`、`Protocol.swift`、`Host.swift` | 统一按白名单 `VmRole` 校验 CPU 与内存（`BrowserThin` 为 2 vCPU / 2048 MiB，`Heavy` 为 1 vCPU / 1536 MiB，`Standard` 为 512 MiB，`Probe`/`Extract` 为 256 MiB）；M1 允许 `Purpose::Browser`（port `7005`）出向建连并扩展 `ConnectionTable` 分桶配额 |
| **需改造** | `crates/atomium-runtime/src/l3.rs` | `Manifest`、`L3VmConfig::prepare_media` | `Manifest` 增加可选 `browser_rootfs` 摘要字段（SHA-256 锁定 + `DiskRole::Rootfs` 只读挂盘）；前移磁盘容量检查并对接 `RG-3` 三维 `ResourceLedger` |
| **需改造** | `crates/atomium-guestd/src/linux.rs` | `main_entry`、`bridges`、`restrict_agent`、`execute` | 按介质角色挂载只读浏览器运行根与限额 tmpfs；M1 由 PID 1 向 browserd 交付预连接匿名私有 FD，Chromium 保持 AF_VSOCK 拒绝 |
| **需改造** | `crates/atomium-gateway/src/egress/l3.rs` | `Gateway::route`、`address`、`authorized_client_hello` | 新建无凭据浏览器策略，限制所有请求入口为公开 HTTPS，增加按会话的 Ask、撤权和并发预算 |
| **需改造** | `crates/atomiumd/src/l3/` & `rpc/` & `isolation.rs` | `channel.rs`、`mod.rs`、`CONTROL_METHODS`、`L3_IDS` | 新增 `browser.*` RPC 路由与会话状态管理；在 `channel.rs` 分发 `Purpose::Browser` 帧流至宿主机二进制中继；`isolation.rs` 扩展 `P13`–`P16` 浏览器强探针 |
| **需改造** | `crates/atomium-protocol/src/` & `packages/atomium-client/` | `ts-rs` 契约、`AtomiumClient`、`TauriIpcTransport` | 增量定义 `browser.*` 控制面类型与事件（零破坏性变更）；同步生成 `packages/protocol-types` 绑定 |
| **需改造** | `apps/desktop/`（Rust + React） | `src-tauri/src/lib.rs`（`DaemonBridge`）、`src/App.tsx` | Rust 侧新增二进制帧流消费命令（`Channel<tauri::ipc::Response>`，零 Base64）；前端新增 `BrowserViewportShell`（`<canvas>` + 原生外框 + IME/快捷键/拖拽桥） |
| **全新引入** | `crates/atomium-browserd/` | **Guest 侧浏览器控制守护进程（静态 musl Rust）** | 独占 Chromium `--remote-debugging-pipe`（fd 3/4）、按需 Screencast 与最新帧覆盖队列、人机输入仲裁器（`AGENT_AUTO`/`HUMAN_TAKEOVER`/`CO_PILOT`）、`FrameSource` trait（V1 `CdpScreencastSource`，V2 预留 `HeadlessWaylandSource`） |
| **全新引入** | `scripts/build_browser_rootfs.py` | 瘦 Linux 浏览器只读镜像构建工具 | 基于锁版本 Debian 13 制品构建 `browser-rootfs.img`（SquashFS），内置标准 Chromium、精简 CJK 字体、预热 Profile 种子，输出可复现 SHA-256 清单（`arm64` / `amd64`） |

### 1.3 仓库现有架构假设冲突与取舍建议

| 冲突项 | 仓库当前真实约束（文件与符号） | 浏览器沙盒需求 | 取舍与解决方案 |
|---|---|---|---|
| **C1 · VM 算力** | RG-3 已合入 `VmRole` 与三维 `ResourceLedger`（`Heavy` 1536 MiB、`Standard` 512 MiB、`Probe`/`Extract` 256 MiB，8 槽 + 256 MiB 救援预留） | 浏览器需要独立资源档 | daemon 和 helper 同验统一白名单 `VmRole::BrowserThin`（2 vCPU / 2048 MiB）。16 GiB 宿主默认软限 2 台（Yellow 水位限 1 台），与 CLI 共用 `MAX_L3_VMS = 8` 与 6144 MiB 业务软顶，保留 256 MiB `Extract` 救援配额与 APFS CoW 封存 |
| **C2 · 只读盘** | `DiskRole::Rootfs`、只读和摘要校验已存在。`L3VmConfig::prepare_media` 尚未装配浏览器盘。Swift 要求第零盘为 workspace | 动态 Chromium、字体与共享内存 | 用只读 SquashFS 运行根和 Guest 私有 tmpfs，重建含挂载点与模块闭包的 initrd。提取 VM 继续仅接原 workspace 盘 |
| **C3 · 内外沙盒** | `restrict_agent` 已加 NNP、降权、Seccomp 并阻断 AF_VSOCK；`execute` 收尾调用 `stop_writers` 清理整个 UID | 常驻控制器不能与同 UID CLI 共用清理或控制权限 | M0 采用单个离线短寿命探测进程树。M1 的专用浏览器会话隔开 CLI 进程、凭据投影与浏览器控制端，PID 1 收尾并执行 §6 的沙盒正反验证 |
| **C4 · 连接预算** | `ConnectionTable.reserve` 计入 pending + active，`Channel::new` 限入站，`bridge_permit` 限 Guest 本地桥；三处分别执行 32 槽限制 | 保障控制、存储、帧流在网页并发时可用 | M1 针对 BrowserThin 提议最多 96 槽，其中 Control/Storage/Browser 分别预留 2/2/4 槽、Portal 至多 8、Gateway 至多 80。定义各方向对照测试。禁用 QUIC 后 HTTP/1.1 或 HTTP/2 由 TLS 协商 |
| **C5 · 控制面帧长** | `MAX_RPC_FRAME_BYTES` 为 1 MiB，桌面现有事件转发字符串 | 大帧争用会阻塞控制与熔断 | 像素经 `vsock:7005` 与每会话私有 `frame.sock`；控制命令经 `atomiumd.sock` |
| **C6 · 主 WebView** | ADR-0001 L3-D 禁用 `port.expose`，ARCH §2.2 约束主 WebView 的来源 | 本地应用预览仍需受控 | 仅允许受信登记的同 VM 应用端点，由沙盒内 Chromium 渲染。§4.4 规定与公网会话、内部服务的隔离要求 |

---

## 2. 总体架构与核心数据流

### 2.1 分层架构图（宿主机层 / 隔离边界层 / 瘦 Linux 沙盒层）

```mermaid
flowchart TB
    subgraph HostUI["宿主机原生渲染壳 (apps/desktop · Tauri v2 + React 18)"]
        ChromeBar["可信原生外框 (标签栏 / 来源地址栏 / 模式条 / 急停按钮)"]
        Viewport["Canvas 视口 (ImageDecoder / createImageBitmap / HiDPI)"]
        InputBridge["输入桥 (IME compositionend / 快捷键映射 / 鼠标坐标逆变换)"]
        FileClip["显式桥 (单向粘贴 Cmd+V / 物理拖拽投递)"]
        TauriRust["Tauri Rust Host (DaemonBridge 控制面 + BrowserFrameBridge 二进制面)"]
    end

    subgraph ControlPlane["宿主机可信控制域 (atomiumd · Rust)"]
        AdminSock["atomiumd.sock (0600 JSON-RPC 2.0 NDJSON)"]
        FrameRelay["每会话帧中继 (0600 per-session frame.sock · 零 Base64)"]
        L3Engine["L3 Lifecycle & ResourceLedger (C.5 锁序 / ≤5s 熔断 / P01-P16 探针)"]
        O8Guard["O-8 已知凭据守卫 & 审计脱敏总线 (l3.known_credentials)"]
        Broker["WorkspaceBroker (冻结 / 审阅 / 导出)"]
        Gateway["atomium-gateway L3 (fail-closed / SNI 校验 / 防 DNS Rebinding)"]
    end

    subgraph Boundary["硬件虚拟化与最小 IPC 边界 (macOS Virtualization.framework)"]
        VmHost["macos-vm-host (Swift 6 · fd 3 SCM_RIGHTS · Zero-NIC)"]
        VsockCtrl["vsock:7001 Control / 7004 Storage"]
        VsockNet["vsock:7002 Gateway / 7003 Portal"]
        VsockBrw["vsock:7005 Browser (ATBF 原始二进制帧 + 控制信令)"]
    end

    subgraph Guest["瘦 Linux 沙盒 (Zero-NIC MicroVM · Linux 6.12 · 无 X11/Wayland)"]
        Guestd["atomium-guestd (PID 1 · 静态 Rust · 僵尸回收 · 本地桥)"]
        Browserd["atomium-browserd (UID 1000 · Seccomp · 无 AF_VSOCK)"]
        CdpPipe["匿名管道 fd 3/4 (--remote-debugging-pipe · NUL 分帧)"]
        Chromium["无头 Chromium (--headless=new --ozone-platform=headless · UserNS+Seccomp)"]
        Tmpfs["tmpfs (/dev/shm 256M · /run/browser-profile 128M · /run/atomium/uploads)"]
        DiskImg["浏览器只读 SquashFS / 独立工作区 ext4"]
    end

    ChromeBar & InputBridge & FileClip --> TauriRust
    TauriRust -- "JSON-RPC 2.0" --> AdminSock
    FrameRelay -- "ATBF 二进制帧" --> TauriRust
    TauriRust -- "Channel Raw Vec u8" --> Viewport

    AdminSock --> L3Engine
    L3Engine --> O8Guard & Broker & Gateway
    L3Engine <-->|"fd 3 SCM_RIGHTS"| VmHost
    FrameRelay <-->|"vsock fd"| VmHost
    Gateway <-->|"vsock:7002"| VsockNet

    VmHost --- VsockCtrl & VsockNet & VsockBrw
    VsockCtrl & VsockNet & VsockBrw --- Guestd

    Guestd -- "预连接私有 FD" --> Browserd
    Chromium -- "浏览器专用无凭据代理" --> Guestd
    Browserd <-->|"独占匿名管道"| CdpPipe
    CdpPipe <-->|"CDP"| Chromium
    Chromium --- Tmpfs & DiskImg
```

### 2.2 三种核心运行模式的数据流

#### 模式 A：`AGENT_AUTO`（AI 自治阶段 · 零编码开销）

```mermaid
sequenceDiagram
    participant Agent as "受信编排器的 AI 动作入口"
    participant Daemon as "atomiumd (状态机 + 网关)"
    participant Browserd as "Guest browserd"
    participant Chrome as "无头 Chromium"
    participant Shell as "apps/desktop 渲染壳"

    Note over Browserd,Chrome: 进入 AGENT_AUTO：强制调用 Page.stopScreencast，零视频编码开销
    Agent->>Daemon: "会话编排器提交具类型导航、点击或 AX 查询"
    Daemon->>Browserd: "ATBF CTRL (mode=AGENT_AUTO, action)"
    Browserd->>Chrome: "fd 3 写入 CDP 指令 (DOM / Accessibility / Input)"
    Chrome->>Daemon: "经浏览器专用代理与 vsock:7002 访问允许源"
    Chrome-->>Browserd: "fd 4 返回 CDP 响应 & 轻量元数据事件 (title/url/loading)"
    Browserd-->>Daemon: "仅回传结构化结果 + 元数据心跳 (无像素帧)"
    Daemon-->>Shell: "events.push 更新脱敏来源与运行状态；显式请求的单帧缩略图走像素通道"
    Note over Chrome,Daemon: 仅绑定工作区可下载，冻结后交 WorkspaceBroker 审阅
```

#### 模式 B：`HUMAN_TAKEOVER`（人类接管 · 低延迟像素流与受控桥接）

```mermaid
sequenceDiagram
    participant Human as "宿主机用户"
    participant Shell as "apps/desktop 渲染壳"
    participant Daemon as "atomiumd (O-8 守卫 + Broker)"
    participant Browserd as "Guest browserd (仲裁器 + 帧队列)"
    participant Chrome as "无头 Chromium"

    Human->>Shell: "点击接管 / 快捷键触发 HUMAN_TAKEOVER"
    Shell->>Daemon: "browser.set_mode(browser_id, human_takeover)"
    Daemon->>Browserd: "ATBF CTRL: SetMode(HUMAN_TAKEOVER) + Viewport(w,h,dpr)"
    Browserd->>Chrome: "Emulation.setDeviceMetricsOverride + Page.startScreencast(jpeg)"
    loop "有视觉变化时持续推帧"
        Chrome-->>Browserd: "Page.screencastFrame(sessionId, base64Data, metadata)"
        Browserd->>Chrome: "立即回复 Page.screencastFrameAck(sessionId) 防背压死锁"
        Browserd->>Browserd: "解码 Base64 -> 压缩 JPEG 写入长度=1 最新帧覆盖槽"
        Browserd-->>Daemon: "按消费者速率从槽位取出最新帧，经 vsock:7005 发 ATBF FRAME"
        Daemon-->>Shell: "frame.sock -> Tauri Raw Channel -> Canvas ImageDecoder 渲染"
    end
    Human->>Shell: "鼠标/滚轮/IME compositionend/显式 Cmd+V/拖拽单文件"
    Shell->>Daemon: "输入 RPC / 单向剪贴板(O-8检查) / Broker 校验单文件流"
    Daemon->>Browserd: "ATBF INPUT / UPLOAD_READY"
    Browserd->>Chrome: "Input.dispatchMouseEvent / Input.insertText / DOM.setFileInputFiles"
    Note over Chrome,Daemon: 网络仍走同一会话的浏览器网关，AI 读写均暂停
```

#### 模式 C：`V2 无头 Wayland 升级`（采集层平滑演进 · 上层协议不变）

```mermaid
flowchart LR
    subgraph GuestV2["Guest V2 (仅替换 FrameSource 实现，外层协议零破坏)"]
        Weston["极简无头 Wayland 合成器 (weston --backend=headless / cage-headless)"]
        ChromeW["Chromium (ozone-platform=wayland)"]
        WSource["HeadlessWaylandSource (合成器支持的输出接口待测)"]
        Enc["JPEG / WebP 编码"]
        Arb["browserd 仲裁器 + Latest-Frame-Wins 队列 (不变)"]
    end

    ChromeW -- "wl_surface 提交" --> Weston
    Weston -- "damage 区域 + shm 像素" --> WSource
    WSource -- "RawFrame" --> Enc
    Enc -- "EncodedFrame (JPEG/WebP)" --> Arb
    Arb -- "ATBF VideoFrame" --> Host["atomiumd / apps/desktop"]
    Host -- "ATBF INPUT" --> Arb
    Arb -- "CDP 输入控制" --> ChromeW
    ChromeW -- "HTTPS" --> Egress["会话网关"]
    ChromeW -- "下载" --> Downloads["绑定工作区 / 候选审阅"]
```

---

## 3. 瘦 Linux 沙盒运行时与镜像规范

### 3.1 底层沙盒形态选型与多架构兼容方案

#### 3.1.1 容器 vs MicroVM 选型论证（对齐 ADR-0001）

| 维度 | 裸容器（Docker / containerd） | L3 轻量 Linux MicroVM（本项目已落地基座） | 结论 |
|---|---|---|---|
| **macOS 宿主机** | macOS 上运行 Linux 容器仍需 Linux VM | 仓库已落地 Apple VZ、Zero-NIC 和 helper 生命周期。历史数据针对 CLI 夹具 | macOS 首发复用 L3，Chromium 启动时间与驻留内存由 M0 测量。[L3-0 结果](../prototypes/l3-0/results.json) |
| **共享内核风险** | 浏览器渲染器（V8/Blink）属最高危不可信代码执行面，共享宿主机内核面临内核提权逃逸 | 每会话独立 Linux 6.12 内核 + Zero-NIC，渲染器 0-day + Linux 内核提权双重突破后仍受 Hypervisor 拦截 | MicroVM 为不可信网页浏览提供决定性硬件边界 |
| **Linux 宿主机** | 原生容器会共享宿主内核 | 本仓 Linux 原生后端尚为 stub | 本次只产出 amd64 制品。Linux KVM 或容器执行后端需单独取证与裁决 |

#### 3.1.2 多架构（`arm64` / `amd64`）兼容方案

- 清单使用 Debian `arm64` / `amd64`，受信适配层显式映射 Rust 的 `aarch64` / `x86_64`，同时核对内核、Guest 二进制与浏览器 ELF 架构。M0 使用独立夹具清单。
- **二进制与镜像双轨产出**：
  - `atomium-guestd` 与 `atomium-browserd` 均使用纯静态 musl 目标编译：`aarch64-unknown-linux-musl` 与 `x86_64-unknown-linux-musl`；
  - `atomium-guestd/src/linux.rs` 的 Seccomp BPF 已同时覆盖 `aarch64` (`0xc00000b7`) 与 `x86_64` (`0xc000003e` + x32 拦截)，子进程继承该限制；
  - 内核与浏览器根镜像均从 Debian 13 (`trixie`) 官方对应架构仓库锁定精确版本与 SHA-256（`linux-image-*-arm64` / `linux-image-*-amd64` 及对应 `chromium` 包）。
- **版本支持承诺**：沿用 ADR-0001 L3-F 纪律，Apple Silicon (`arm64`) macOS 实机验证先落地；`amd64`（Intel Mac / Linux x86_64）在对应硬件跑通全套 `P01`–`P16` 探针后才可标注 `supported`。

### 3.2 瘦 Linux 浏览器镜像构建规范

基础 initrd 继续用静态 `/init`、BusyBox 与工作区工具。M0 在 `verify.py::make_image` 的固定内核上按内建模块或 `modules/order` 收齐 SquashFS 与所选解压依赖，建立挂载点并重算 initrd、guestd、helper 摘要。第零盘仍是 workspace，新增只读盘的索引由经校验的角色推导。[物理机夹具](../../crates/atomium-vm-proto/tests/macos/verify.py) · [VmConfiguration](../../native-helpers/macos-vm-host/Sources/AtomiumVmCore/Configuration.swift)

`browser-rootfs.img` 使用锁版本 Debian 13 标准 Chromium，逐架构锁定来源、版本、架构与 SHA-256。确定性文件顺序、UID/GID、时间戳、压缩参数与字体子集工具版本进入构建清单。裁掉桌面服务、包管理器和构建工具，保留运行时需要的共享库、资源包与许可证。Q4 选择 Noto Sans SC Regular + Bold、Liberation 和精简 Emoji，约 22 MiB 为估算值。构建时固定字符集、fontconfig 配置与缓存，M0 对样本文字逐字核对实际字体。

PID 1 把只读镜像挂在 `/opt/browser`，在专用进程的挂载命名空间将其置为运行根，在根内按需挂载 `/proc`、受限设备和下表 tmpfs。进入该根并关闭旧根目录 FD 后降权，再执行 `/usr/lib/chromium/chromium`。以同一根验证 ELF `PT_INTERP`、递归 `DT_NEEDED`、运行时动态加载库、资源包、字体与 CA 路径。Chromium 的实际启动与网页排版构成验收的一部分。

| 挂载点 | 文件系统 | 挂载选项 | 容量上限 | 用途与安全边界 |
|---|---|---|---|---|
| `/` | `initramfs` (bind-remount) | `ro` | — | 只读可信启动环境，不可篡改 |
| `/opt/browser` | `squashfs` (`browser-rootfs.img`) | `ro,nodev,nosuid` | 镜像锁定 | Chromium、动态库、`browserd`、字体、只读 Profile 种子 |
| `/dev/shm` | `tmpfs` | `rw,nosuid,nodev,noexec,size=256m` | `256 MiB` | Chromium 多进程 IPC/Renderer 共享内存；防共享内存耗尽拖垮 Guest |
| `/run/browser-profile` | `tmpfs` | `rw,nosuid,nodev,noexec,mode=0700` | `128 MiB` | 当前浏览器身份独占；会话结束销毁 Guest Profile |
| `/run/atomium/uploads` | `tmpfs` | `rw,nosuid,nodev,noexec,size=64m` | `64 MiB` | 宿主拖拽投递单文件只读暂存区（文件写入后 remount 或 `0444` 归属 root，UID 1000 只读不可篡改） |
| `/workspace` | `ext4`（第零盘） | `rw,nodev,nosuid` | `1 GiB` 稀疏盘 | 逻辑绑定由 Broker 判定。有盘并不等于已绑定，下载权限见 §5.5 |
| Swap | 禁用 | `/proc/swaps` 除标题外无设备行 | 0 | Guest 内由 `check_swap` 检查。[linux.rs](../../crates/atomium-guestd/src/linux.rs) |

PID 1 监督专用进程组，沿用 `waitpid` 收割与 VM 强停双证。M0 夹具的探测进程结束后验证其后代已退出。M1 为长驻控制器明确所有权、挂断、quiesce 和异常退出顺序，验证普通 `RunExec` 完成不会误杀另一条执行链。

### 3.3 Chromium 启动参数基线（V1）

生产阶段的 `browserd` 在上述受信运行根中使用锁版本 Chromium 的以下参数。M0 离线夹具只访问 `about:blank` 与固定本地样本，不连接出网代理。

```text
--headless=new
--ozone-platform=headless
--remote-debugging-pipe
--user-data-dir=/run/browser-profile/active
--proxy-server=http://127.0.0.1:9180
--proxy-bypass-list=<-loopback>
--disable-quic
--disable-gpu
--disable-background-networking
--disable-component-update
--disable-sync
--disable-default-apps
--disable-extensions
--no-first-run
--window-size=1280,800
```

此代理地址仅属于浏览器隔离网络环境，在其中提供专用无凭据代理。控制器通过 argv 数组传入各开关，包括含尖括号的 bypass 规则。强制代理和 Zero-NIC 共用，网页对回环目标的导航、子资源均受网关校验。UserNS 仅在浏览器 Guest 设置有限配额。沙盒启动失败或缺少 renderer 独立证据时拒绝通过，禁止传 `--no-sandbox`。

### 3.4 冷启动优化路径

1. 将镜像 SHA-256 校验、宿主私有封存、VZ 引导与 Chromium 就绪分别计时。基线 `VerifiedArtifact::seal_while_active` 使用复制与校验。RG-3 的 APFS clone 属后续优化，须验证绑定安全和实际物理盘占用。
2. 在镜像内放入可复现的空白 Profile 种子，锁定 Chromium 版本及字体配置。只读种子不含 Cookie、历史、令牌或设备标识。每次启动复制到新的 tmpfs 目录，以开关种子的对照记录收益。
3. M3 在同一会话、同一安全主体与同一出网策略内复用 Chromium 进程，每项任务用 `Target.createBrowserContext` 新建上下文，结束即 dispose。已使用的上下文和 VM 不跨会话交接。
4. V2 可评估无用户态数据的 VM 快照。重新进入网络前须检验目标平台恢复能力、介质摘要、全新会话代际与随机性。M0 的冷启动测量禁用快照和热池。

---

## 4. `browserd` 内部设计与协议定义

### 4.1 选型与运行身份

M1 新建 `crates/atomium-browserd`，静态 musl Rust。PID 1 为浏览器工作负载建立专用的文件、网络与进程视图，复用 `restrict_agent` 的 NNP、零 capabilities 和系统调用限制。在派生 browserd 前创建私有 `socketpair`，专门转接宿主发起的 `vsock:7005`。browserd 只继承一端，Chromium 只继承自己的 CDP 管道。禁止页面、工作区程序和其他 Guest 进程获得控制 FD（含通过 `/proc` 或调试附加），不能证明隔离时拒绝启动。

`guestd` 负责会话生命周期和撤销。V1 浏览器会话不混跑持有投影凭据或独立 `RunExec` 的 CLI。页面仅获得 §4.4 指定的网络与文件视图，不能读取门户 UDS、CLI home 或控制器 FD。

### 4.2 模块划分

```text
crates/atomium-browserd/src/
├── main.rs            # 接收预连接 FD、信号处理与会话生命周期
├── cdp_pipe.rs        # 独占 --remote-debugging-pipe (fd 3 写 / fd 4 读)、NUL(\0) 分帧与请求多路复用
├── frame_source.rs    # FrameSource 抽象 trait（解耦采集层）
├── cdp_source.rs      # V1 实现：CdpScreencastSource（按需开关 + 即时 Ack + Base64 解码）
├── frame_queue.rs     # 最新帧覆盖队列（Latest-Frame-Wins 容量=1 + 帧率/丢帧指标 + 背压解耦）
├── arbiter.rs         # 人机输入仲裁状态机（AGENT_AUTO / HUMAN_TAKEOVER / CO_PILOT）
├── input_dispatch.rs  # 键鼠/滚轮/IME insertText/文件 DOM.setFileInputFiles 映射器
└── protocol.rs        # ATBF 二进制帧读写与控制消息分派（复用 atomium-vm-proto::browser）
```

#### 4.2.1 CDP 匿名管道管理（`cdp_pipe.rs`）

1. `browserd` 在 spawn 前创建两对 `pipe2(O_CLOEXEC)`，保留父端。在子进程设置阶段只做描述符映射、关闭无关端与进程组设置等必要系统调用。Chromium 的 fd 3 读取命令，fd 4 写出响应。测试覆盖源 FD 数字恰为目标 FD 的情况。
2. CDP 管道按 NUL 分隔 JSON 消息。`cdp_pipe.rs` 维护独立读写任务：
   - 写任务：串行写入 JSON + `\0`，按单调递增 `cdp_id: u64` 匹配 `oneshot` 响应，单条命令超时默认 15 s；
   - 读任务增量扫描 NUL，单条 CDP 消息总长上限 `8 MiB`，达到上限仍未完帧则撤销连接并报告原因。按会话代际与 CDP target 分派，已撤销的请求不交付结果。
3. 零网络监听：不传 `--remote-debugging-port`，Guest 内没有任何 `127.0.0.1:9222` TCP 端口，从根源阻断恶意网页通过 DNS Rebinding 或本地脚本劫持 CDP。

#### 4.2.2 按需 Screencast 与防背压帧队列（`cdp_source.rs` + `frame_queue.rs`）

1. **按需出帧（零空载开销）**：
   - `AGENT_AUTO` 默认执行 `Page.stopScreencast`。无显式单次截图请求时，预期 Screencast 编码数与视频帧发送数均为 0；页面脚本仍可能耗用 CPU。
   - 当宿主机窗口最小化、切换标签页（`viewport_visible = false`）或断开 `frame.sock` 超过 2 s 时，自动下发 `Page.stopScreencast` 停帧。
2. **即时 Ack + 最新帧覆盖队列（Latest-Frame-Wins）**：
   - 读出有界的 `Page.screencastFrame` 并取得目标与 `sessionId` 后立即排入高优先级 `Page.screencastFrameAck`，不等待 Base64 解码、网络或宿主绘制。控制写端有界，写阻塞到期撤销会话。
   - 在 Guest 内将 `params.data` 解码为压缩图像。V1 捕获固定选 JPEG，其他 codec 仅在锁版本捕获源和宿主共同支持后协商。按 §4.3 的含元数据总长、图像头尺寸和像素预算检验。
   - 写入一个**单槽覆盖缓冲区（`LatestFrameSlot`）**：
     ```rust
     pub struct LatestFrameSlot {
         latest: Mutex<Option<EncodedFrame>>, // 永远只保留最新一帧
         notify: Notify,
         dropped_frames: AtomicU64,           // 覆盖计数，用于遥测与自适应降质
     }
     ```
     同时最多一个在途写入和一个待发送帧。新帧覆盖待发送槽，发送方递增丢帧计数。对内核缓冲与 Tauri 队列另设在途上限和写超时；不可抢占的慢帧超过时限即断开数据流，重连取新帧。
   - **动态质量与帧率自适应**：当连续 500 ms 内 `dropped_frames` 占比 > 30% 时，`CdpScreencastSource` 自动平滑下调 JPEG `quality`（默认 `80` -> `65` -> `50`）或 `everyNthFrame`（`1` -> `2`）；负载恢复后回升。

#### 4.2.3 人机输入仲裁状态机（`arbiter.rs`）

定义三种严格互斥模式：

| 状态 | 画面出帧策略 | 人类输入（鼠标/键盘/IME/拖拽） | AI Agent CDP 写指令（点击/输入/导航） | AI Agent 只读指令（DOM/AX 树/截图） |
|---|---|---|---|---|
| `AGENT_AUTO`（默认） | 关闭 Screencast（可选按需低频缩略图 ≤ 1 fps） | **拒绝**（返回 `mode_locked_agent_auto`，壳层提示点击接管） | **允许** | **允许** |
| `HUMAN_TAKEOVER` | 开启实时 Screencast（目标 30–60 fps） | **允许**（最高优先级，即时直通） | **拒绝**（返回 `busy_human_takeover`，AI 自动暂停等待归还） | **拒绝**（保护人类输入隐私，如登录密码/验证码阶段） |
| `CO_PILOT` | 开启实时 Screencast | **允许**，且触发 **1500 ms 人类优先静默窗** | 静默窗外允许（受人类可随时点击打断抢占，触发瞬切至静默窗） | **允许** |

**状态迁移与安全不变量**：

- 宿主收到接管请求即阻止新 AI 操作，递增 `control_epoch`。browserd 复核队列项并丢弃旧 epoch；已送入 Chromium 的指令无法撤回，待完成或超时关闭目标后才确认切换。此屏障生效前，壳层显示“接管中”。
- 人类主动释放接管（`HUMAN_TAKEOVER -> AGENT_AUTO`）时，仅交还控制权，**不回传**人类刚输入的明文按键记录给 AI 对话上下文。

#### 4.2.4 `FrameSource` 采集层抽象（V1 -> V2 无缝升级接口）

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PixelCodec { Jpeg = 1, Webp = 2 }

#[derive(Debug, Clone)]
pub struct ViewportConfig {
    pub css_width: u32,
    pub css_height: u32,
    pub dpr_x100: u16,     // 如 200 表示 2.0x DPR，避免浮点误差
    pub codec: PixelCodec,
    pub quality: u8,       // 40..=95
    pub max_fps: u8,       // 1..=60
}

#[derive(Debug, Clone)]
pub struct EncodedFrame {
    pub frame_seq: u64,
    pub captured_at_ms: i64,
    pub codec: PixelCodec,
    pub pixel_width: u32,
    pub pixel_height: u32,
    pub dpr_x100: u16,
    pub payload: Vec<u8>,  // 原始二进制 JPEG/WebP，无 Base64
}

#[async_trait]
pub trait FrameSource: Send + Sync {
    async fn start(&self, cfg: ViewportConfig) -> anyhow::Result<()>;
    async fn reconfigure(&self, cfg: ViewportConfig) -> anyhow::Result<()>;
    async fn stop(&self) -> anyhow::Result<()>;
    async fn capture_single_snapshot(&self, cfg: ViewportConfig) -> anyhow::Result<EncodedFrame>;
    fn subscribe_frames(&self) -> Arc<LatestFrameSlot>;
}
```

- **V1（`CdpScreencastSource`）**：调用 `Page.startScreencast` / `Page.stopScreencast` / `Page.captureScreenshot`，完全无合成器依赖。
- **V2（`HeadlessWaylandSource`）** 保留同一接口。使用 `weston --backend=headless`、Chromium Wayland 后端与该版本合成器实际支持的输出捕获接口。先在实验中确认可截帧、无桌面依赖、无新宿主设备与编码预算，再排实现。

### 4.3 协议定义（贴合仓库现有风格）

#### 4.3.1 宿主机控制面 RPC（增量扩展 `crates/atomium-protocol`）

拟增方法沿用 `<域>.<动词>`、snake_case、有界类型和控制面/门户白名单。生产 `browser.open` 在 §6 全套浏览器探针与配额就绪后才可用。M1、M2 的集成仅对专用夹具运行。协议变更同 PR 更新 Rust 类型、两处 TS 生成目录、`packages/protocol-types/src/index.ts`、CLI、TS 客户端、桌面、E2E 和变更日志。[现行协议](../protocol-v2.md)

| 方法 | 方向与通道 | 核心参数 -> 结果 | 约束说明 |
|---|---|---|---|
| `browser.open` | 宿主控制面 | `{ session_id, initial_url?, viewport } -> { browser_id, frame_socket_token, mode, control_epoch }` | daemon 绑定受信 BrowserThin 会话和代际，授予一次性短时帧连接令牌；模式和输入的来源身份从连接绑定取得 |
| `browser.set_mode` | 控制面 | `{ browser_id, mode: "agent_auto" \| "human_takeover" \| "co_pilot" }` -> `{ mode, control_epoch }` | 仅控制面可调用（门户面物理不可达），防止沙盒内 Agent 自抢控制权 |
| `browser.set_viewport` | 控制面 | `{ browser_id, css_width, css_height, dpr_x100, visible }` -> `{ applied: true }` | `visible=false` 自动停帧；宽高限 `[320..=3840] × [240..=2160]` |
| `browser.input` | 控制面 | `{ browser_id, control_epoch, event: BrowserInputEvent }` -> `{ accepted: bool }` | 支持 `mouse_move`/`mouse_down`/`mouse_up`/`wheel`/`key_event`/`ime_insert_text`/`clipboard_paste`；`clipboard_paste` 在 `atomiumd` 经 O-8 守卫检查，命中已知凭据返 `-32014` |
| `browser.navigate` | 控制面 | `{ browser_id, control_epoch, action, url? } -> { ok }` | 每次校验来源权限和目的策略，公网只接受 HTTPS:443。应用预览使用 §4.4 的独立端点授权 |
| `browser.stage_upload` | 本机可信桌面壳 | `{ browser_id, control_epoch, document_id, filename, size_bytes } -> { upload_id, expires_at_ms }` | 绑定原生手势、目标文档与 origin；上传仅走当前认证数据流。详见 §5.5 |
| `browser.close` | 控制面 | `{ browser_id }` -> `{ closed: true }` | 关闭 `browserd` 与 Chromium 进程组，销毁 `frame.sock` 与 `/run/browser-profile` |

`browser.attach` 在可信控制面上用 `browser_id` 重新签发帧连接令牌。帧端点固定在 daemon 的私有目录，权限 `0600`；Rust 壳把令牌作为有界握手的首项。daemon 校验本机对端身份、浏览器 ID、会话代际、使用次数及 TTL，失败即关闭 FD。令牌仅在宿主进程内存中传递。帧连接不受理导航或模式切换。Agent 来源只可发枚举中的高层动作，daemon 从经认证的编排上下文确定来源，Guest 与页面不能指定调用者身份或 CDP 方法。

`BrowserStateChanged` 的持久事件只记浏览器 ID、模式、epoch、加载状态、原因码和经 O-8 校验的最小来源信息。完整 URL、标题、表单、AX、截图、输入、文件内容、帧令牌不进入日志与可补拉事件。当前标签的可信壳展示数据走有界的瞬态元数据通道。

#### 4.3.2 内部二进制帧协议（`ATBF` · 承载于 `vsock:7005` 及宿主机 `frame.sock`）

新模块 `crates/atomium-vm-proto/src/browser.rs` 拟定义固定 **28 字节**大端帧头。每条连接从握手取得 `generation` 与角色，按方向独立校验序号单调递增。

| 偏移（字节） | 类型 | 字段及 V1 语义 |
|---|---|---|
| 0–3 | 4 bytes | ASCII `ATBF` |
| 4 | u8 | 版本 1 |
| 5 | u8 | 下表的 FrameType |
| 6–7 | u16 | flags，V1 固定 0 |
| 8–15 | u64 | 帧序号，首帧为 1，覆盖丢帧允许跳号 |
| 16–23 | u64 | 当前 `control_epoch`，与模式/目标同步 |
| 24–27 | u32 | 紧随帧头的完整 payload 长度 |

编解码共同测试向量为零载荷 `Ping`，序号 1、epoch 1。十六进制按字段分组为 `41544246 01 04 0000 0000000000000001 0000000000000001 00000000`。另测截短头、未知类型/flags、方向错误及大小上界。

- **帧类型（`FrameType`）与硬上限**：
  - `0x01` `ControlJson`（双向，上限 **`64 KiB`**，UTF-8 JSON，受 `generation` 与 `control_epoch` 校验）：模式切换、视口调整、输入指令、元数据事件。
  - `0x02` `VideoFrame`（Guest → Host）总载荷 ≤ 2 MiB，含 16 字节前缀（codec u8、宽 u16、高 u16、DPR×100 u16、覆盖计数 u32、保留 5 字节全零）及一个完整 JPEG/WebP。首版使用 JPEG。像素须 ≤ 3840×2160 并与当前授权视口相符。
  - `0x03` `UploadChunk` 仅在已确认投递后沿宿主壳 → daemon → Guest 方向发送。每包总 payload ≤ 64 KiB，包括一次性上传 ID、连续偏移和文件片段；开始、完成（含 SHA-256）及撤销用有类型控制消息，帧 socket 只受理指定上传事务。
  - `0x04` `Ping` / `0x05` `Pong`（上限 `64 B`）：5 s 保活心跳，超时 15 s 判定通道失活。
- **背压、断线重连与清理语义**：
  - 读满 28 字节头后先验类型、方向、长度、代际/epoch 和序号，再分配受限缓冲。尺寸、像素总数、JPEG/WebP 内部图像头与外层元数据须一致。超限、截断或非法流立即关闭并撤销在途上传。
  - 桌面断连后停帧，清理旧连接和上传令牌，暂停人类输入，保持当前仲裁归属。可信控制面重新签发令牌、同步最新 epoch、目标与视口后才恢复流。丢弃旧帧和旧输入，先送完整新帧。
  - **生命周期清理**。关闭、取消和熔断均撤销控制与在途流，清理 `frame.sock` 并释放 `conn_id`。正常停止走 quiesce、工作区冻结及退出双证。强停依 ADR-0001 留存工作盘，待用户显式请求后只读抢救。

### 4.4 浏览器出网策略与可信本地 Web App 预览

V1 将公网浏览和同 VM 应用预览作为互斥的浏览上下文。默认专用代理只接受允许域名的公网 HTTPS:443。命中未授权域名即拒绝，可信壳展示主机名并发起 Ask，批准者与请求来源分离；授权绑定会话、规范化域名、有效期，批准后重新校验并重试。拒绝、超时、撤权或 DNS 改为不可路由地址均关闭连接。显式启用的 `BrowserOpenPublicHttps` 策略同样检查 IP、端口和 SNI。所有请求形式包括 absolute-form 都受相同限制。既有 CLI `FixedOrigin` 代填、投影凭据与 `url.open` Grant 不接入浏览器。

网关验证每条 TLS 隧道的目的 IP 与 ClientHello SNI；隧道内路径和 HTTP/2 `:authority` 对它不可见。严格白名单还须在受管理 Chromium 对每个网络请求和重定向实施同一目标策略，验证跨 origin 连接合并及 service worker 子请求；无法保证限制时，关闭引起复用的能力或拒绝该浏览配置，不能仅凭地址栏或 CONNECT 认定域名授权已覆盖。

同 VM 应用仅经 Guest Chromium 渲染。由 daemon 将受信选定的单个应用实例、端点及生命周期绑定到预览会话，Guest 侧提供专用受限访问路径。专用网络视图拒绝任意回环、CLI 固定源、门户和其他服务，公网页面或其子资源不能访问预览端点。网络隔离、跨源访问与重定向的正反例通过后才启用本地预览。宿主主 WebView 只加载打包内容；如需独立宿主浏览器或 `port.expose`，须另提 A2。[ADR-0001](../collab/adr/0001-l3-linux-vm-primary-isolation.md) · [架构 §2.2](../architecture-design.md)

---

## 5. 宿主机渲染壳与跨边界交互设计

### 5.1 视口渲染管线选型（基于 `apps/desktop` Tauri v2 + React 18）

结合仓库已确立的 D-13 决策（全平台统一 `apps/desktop`，放弃另建 SwiftUI 主面板）：

```text
atomiumd (frame.sock, 0600)
   │  ATBF VideoFrame (原始 JPEG/WebP)
   ▼
apps/desktop/src-tauri (Rust · BrowserFrameBridge)
   │  1. 验 ATBF 长度、codec、图像内部像素尺寸、解码预算
   │  2. 维护 Rust 侧 Latest-Frame 覆盖缓冲（前端消费慢时直接丢弃旧帧）
   │  3. Channel<tauri::ipc::Response> 发送 Response::new(bytes)
   ▼
apps/desktop/src/components/BrowserViewportShell.tsx (React 18)
   │  4. new Blob([rawBytes], { type }) 后异步 createImageBitmap(blob)
   │     或支持时优先 `ImageDecoder`（WebCodecs API）
   │  5. `requestAnimationFrame` 内 `ctx.drawImage(bitmap, x, y, drawWidth, drawHeight)` 并立即 `bitmap.close()` 防 GPU 纹理泄漏
```

现有 `atomium:rpc_recv` 传 UTF-8 文本。数据面使用 Tauri 二进制 Channel。每个视口只允许一个已交给前端且尚未绘制的帧，前端渲染或丢弃后回报序号释放额度；其间 Rust 只替换最新候选。M2 在锁定的 Tauri/WKWebView 组合测试接收类型、内存和帧率。[Tauri Channels](https://v2.tauri.app/develop/calling-frontend/#channels)
当前桌面配置未声明 CSP。M2 在生产包中限制为打包前端、Tauri 所需的本地 IPC 来源与本地 Blob 图像，禁用远端脚本、子框架、外部导航与对象嵌入。验收要同时覆盖桌面 RPC 可用、远端内容与非信任窗口发起的特权命令被拒。[桌面配置](../../apps/desktop/src-tauri/tauri.conf.json)

### 5.2 HiDPI / DPR 同步与坐标映射公式

宿主机 Retina 屏（macOS `window.devicePixelRatio = 2`）与窗口缩放变化时，按以下不变量同步：

1. **防抖同步视口**：监听视口容器的 `ResizeObserver` 与 `matchMedia('(resolution: ...)')` DPR 变化，防抖 `120 ms` 后计算整像素逻辑尺寸 $W_{\text{css}}, H_{\text{css}}$ 与定点 DPR $D = \text{round}(\text{clamp}(\text{devicePixelRatio}, 1.0, 2.0) \times 100)$（V1 封顶 `2.0x` 控制单帧带宽），下发 `browser.set_viewport`。
2. **Canvas 物理像素对齐**：
   $$\text{canvas.width} = \lfloor W_{\text{css}} \cdot (D / 100) \rfloor, \qquad \text{canvas.height} = \lfloor H_{\text{css}} \cdot (D / 100) \rfloor$$
   Guest 侧 `browserd` 调用 `Emulation.setDeviceMetricsOverride({ width: W_css, height: H_css, deviceScaleFactor: D / 100, mobile: false })`。
3. **鼠标/触摸坐标逆变换（兼容渲染帧与当前容器短暂不一致时的等比居中/缩放）**：
   定义下式中的矩形为**实际绘制图像的内容矩形**（从 canvas 容器扣除等比缩放后的上下或左右留白）。在矩形外丢弃输入。当前帧的 CSS 视口尺寸取自该 target 与 epoch 的已确认视口配置，DPR 不再乘入输入坐标。
   $$x_{\text{cdp}} = \text{clamp}\!\left(\frac{e.\text{clientX} - x_0}{W_{\text{view}}} \cdot W_{\text{frame}},\ 0,\ W_{\text{frame}} - 1\right), \quad y_{\text{cdp}} = \text{clamp}\!\left(\frac{e.\text{clientY} - y_0}{H_{\text{view}}} \cdot H_{\text{frame}},\ 0,\ H_{\text{frame}} - 1\right)$$
   - 视口或 target 变化后先丢弃过期帧，待新配置回执与首帧对应再接收指针输入。移动事件可合并；按下和抬起须成对送达。

### 5.3 宿主代绘外框与 CDP 事件同步

宿主机壳由 React 可信 UI 绘制完整浏览器外框（完全不依赖沙盒内 Chrome UI），状态单向由 `browserd` 经 CDP 监听并脱敏推送：

- **标签栏**：`browserd` 订阅 `Target.setDiscoverTargets(true)`，仅上报 `type == "page"` 的目标列表（`target_id`、截断 ≤ 64 字 `title`、域名主机名、loading 状态），点击标签调用 `Target.activateTarget` 并自动切换 `FrameSource` 绑定的 CDP `sessionId`。
- 外框区分当前顶层页面的来源展示与用户主动打开的输入框。监听主 frame 导航，只以文本绘制截断、去控制字符的标题与规范化来源。网关放行状态由宿主确认。每项导航与后续请求都遵守 §4.4；页面标题、图标与 CDP 提供的字符串不能表示系统授权。
- **接管状态条与急停熔断**：顶栏常驻醒目色带（对齐 `BoxRecord.color` 概念）：蓝色 = `AGENT_AUTO`（附「接管」按钮）、琥珀色 = `HUMAN_TAKEOVER`（附「交还 AI」按钮）、青色 = `CO_PILOT`，右侧常驻红色「紧急熔断」按钮直连 `daemon.panic`。

### 5.4 中文 IME 桥接与跨平台快捷键转换

#### 5.4.1 中文 IME（输入法）桥接

`<canvas>` 本身不具备原生文本输入焦点与候选词光标锚定，采用「**隐藏可聚焦 `<textarea>` 代理层**」方案：

1. 视口旁使用有名称的可聚焦透明 `<textarea>`，候选框锚定到当前远端编辑光标或最近点击位置，随滚动和 DPR 变化更新。
2. **组字期（Composition）拦截**：
   - `compositionstart`：置位 `composing = true`，**彻底屏蔽**组字期间的 `keydown` / `keyup` 转发（防止拼音字母和候选数字被双重输入到远端页面，同时处理 macOS Safari/WKWebView 上 `keyCode === 229` 与 `isComposing` 时序差）；
   - `compositionupdate`：可选调用 `Input.imeSetComposition` 预览，V1 为保证跨站点兼容性（避免富文本编辑器光标错乱），默认保持本地系统候选框预览；
   - `compositionend` 仅提交一次非空 `e.data`（UTF-8 ≤4 KiB），经 `browser.input` 与 `Input.insertText` 送往绑定的焦点。随后消费同次提交产生的 input/beforeinput，清空代理文本框；失焦、切标签或换 epoch 时取消未完成组字。
3. **非组字普通按键**：经 `Input.dispatchKeyEvent`（`keyDown` / `rawKeyDown` + `char` + `keyUp`），精确透传 `code`、`key`、`windowsVirtualKeyCode` 与 `modifiers` 位掩码（`Alt=1, Ctrl=2, Meta=4, Shift=8`）。

#### 5.4.2 macOS / Linux 跨平台快捷键映射

由于 Guest 内运行的是 **Linux Chromium**（编辑快捷键为 `Ctrl+A/C/V/X/Z/Y`），而宿主机首发为 **macOS**（用户习惯 `Cmd+...`），在宿主机壳层的 `InputBridge` 执行确定性转换表：

| 宿主机快捷键（macOS） | 宿主机壳动作 | 转换后发往 Linux Guest | 说明 |
|---|---|---|---|
| `Cmd + A / X / Z / Shift+Z / F` | 拦截默认行为 | 映射 `Ctrl`，保留 Shift 修饰位 | 编辑仅影响 Guest；页面查找由可信外框消费 |
| **`Cmd + V`** | **拦截！绝不透传按键** | 触发 §5.5 **显式单向剪贴板注入** | 沙盒内无宿主剪贴板，由宿主读取纯文本经 O-8 检查后走 `Input.insertText` |
| `Cmd + C` | 映射至 Guest | `Ctrl+C` 仅作用于 Guest 剪贴板 | 宿主剪贴板由本机用户控制 |
| `Cmd + L / R / T / W / [` / `]` | 宿主机外框消费 | 分别对应聚焦地址栏、`browser.navigate(reload/back/forward)`、新建/关闭标签 | 保持宿主外框优先控制权 |
| `Cmd + Q / H / M / Tab` | **放行给宿主 OS** | 不发往 Guest | 永不劫持宿主机系统快捷键 |
| 接管键 / 紧急熔断按钮 | 壳层消费 | 接管单独调用 `browser.set_mode`，熔断调用 `daemon.panic` | 向用户分别显示仲裁切换与全局撤权结果 |

Linux 宿主机下 `Ctrl` 直接保持 `Ctrl`，仅对 `Ctrl+V` / `Ctrl+C` 应用同样的剪贴板边界策略。

### 5.5 显式单向剪贴板与受控单文件拖拽投递

#### 5.5.1 剪贴板

可信原生粘贴菜单或桌面壳物理快捷键只在 `HUMAN_TAKEOVER` 或 `CO_PILOT` 下读取宿主纯文本（UTF-8 与序列化后的完整 ControlJson 均须在 64 KiB 以内）。绑定 browser、epoch、当前 target 与焦点，daemon 执行 O-8 已知凭据检查，再交 `browserd` 调用 `Input.insertText`。拒绝时 Guest 收到零字节。审计仅记原因码与长度。HTML、图片、剪贴板读请求和 Guest → Host 写回一概拒绝。页面无宿主读取 API。

#### 5.5.2 单文件拖拽投递

1. Tauri Rust 处理原生拖入事件。一次仅接收一个普通文件，通过目录 FD 逐级锚定路径、拒绝 symlink 与敏感根（含密钥目录、Keychain、daemon 私有目录），对已打开的同一 FD 检查普通文件、链接数与大小。投递上限为 32 MiB；文件读取期间超限或发生变化即中止。使用 `workspace_names::reserved` 拒绝保留名，文件名只能是有界安全 basename。RPC 不接受宿主路径。
2. 壳层显示文件名、大小与目标 origin；用户确认后取得一次性 `upload_id`，绑定浏览器、代际、epoch、目标 frame/document 与确切文件选择器。改变导航、焦点、目标或撤权都作废句柄。
3. 宿主以 64 KiB 有界分片接收，在有硬配额的易失缓冲区完整校验长度、SHA-256 与跨分片的 O-8 命中。全部通过才向 Guest 发送任何文件字节。文件、路径、令牌不进入日志或候选目录。
4. PID 1 在私有 64 MiB tmpfs 中创建新文件，单文件 ≤32 MiB、最多四个活动投递且累计受挂载限额约束。完整后复核摘要，将只读文件交付已绑定的 CDP 目标。`browserd` 在同一目标和文档上确认文件输入节点，再调用 `DOM.setFileInputFiles`。失败、完成、撤权或 5 分钟 TTL 到期时回收。

#### 5.5.3 下载与工作区审阅

未绑定 Broker 工作区时，各 BrowserContext 默认拒绝下载。已绑定时，最终目录为 Guest 的 `/workspace/tree/.atomium-downloads/`。下载处理器先在同一块 ext4 上、导出树 `/workspace/tree` 之外的私有目录接收临时文件，受工作区剩余额度与 ATW2 上限约束（单文件 ≤16 MiB、整树 ≤64 MiB、≤4096 文件）。下载完成并通过检查后，经锚定的目录 FD 原子移入目标目录，拒绝保留名、覆盖、链接和越界路径。这样强杀时尚未发布的部分文件也不会进入只读抢救候选。

宿主在冻结时重验完整文件。候选经 `candidates.freeze`、用户审阅、摘要批准后受控导出。异常停机沿既有只读抢救流程。上传的 32 MiB 限额与工作区导出限额分别生效。[ATW2](../../crates/atomium-vm-proto/src/workspace.rs) · [Guest 导出树](../../crates/atomium-guestd/src/linux.rs) · [工作区接收与发布](../../crates/atomiumd/src/l3/workspace.rs) · [WorkspaceBroker](../../crates/atomium-core/src/broker.rs)

---

## 6. 威胁模型与安全加固清单

### 6.1 威胁模型矩阵与纵深防御

| 场景 | 防御边界 | 必须记录的正反证据 |
|---|---|---|
| T1 · Renderer 被攻陷 | 保持 Zero-NIC、只读运行根、NNP、能力清零、禁 AF_VSOCK 和 Chromium UserNS + Seccomp-BPF。内外过滤器分别取证 | M0/P13 对同一真实 renderer 与其外层对照进程记录 user namespace inode、UID 映射以及额外的 Seccomp 滤层或等效 Chromium 诊断，同时验证 NNP、CapEff、只读根与无 swap。禁用 UserNS 的夹具必须失败；只有 `Seccomp: 2` 无法区分继承的外层过滤器 |
| T2 · 本地控制通道被冒用 | CDP 仅用匿名管道，PID 1 与 browserd 用继承私有 FD；受信控制面与网页、CLI、Guest 门户分开 | P14 验证正确端点收发成功、无网络调试监听、其他非特权进程取不到控制 FD、任意 CDP/过期会话/重复令牌被拒 |
| T3 · 网页访问未授权网络 | 浏览器无 NIC；浏览器专用代理按 §4.4 校验公网 HTTPS、IP 与 TLS 隧道。隔离固定源、凭据投影和预览端点 | P15 在合成允许源成功，拒绝非白名单、明文 HTTP、非公网 IPv4/IPv6、重解析转私网、跨源重定向、回环内部服务及原生 UDP。全公网模式仍拒同组私网样本，撤权后在途隧道断开 |
| T4 · 网页或自动化读取宿主数据 | 物理手势、单向粘贴、显式单文件确认、O-8 与文档代际约束 | P16 用合成文本与文件验证正常粘贴、投递成功，非手势、跨文档、过期、符号链接、超限、跨分片凭据命中全部在交付前被拒，网页读取宿主剪贴板与反写成功数为 0 |
| T5 · 恶意帧与慢消费者 | 长度、类型、尺寸、像素预算及压缩图内部头在解码之前校验；保护控制线程、固定在途额度与单槽覆盖 | 2 MiB+1、伪造图像尺寸、未知 flags、截断、持续洪泛触发拒绝或限速；仍可熔断，宿主内存与解码队列有界 |
| T6 · 用户交互或凭据进入持久输出 | 空白种子、tmpfs、`RLIMIT_CORE=0`、Guest 禁 swap，Host 仅存最小受控元数据 | 以内存生成的合成金丝雀驱动输入，扫描 SQLite/WAL、RunRecord、持久/实时事件、快照、helper 日志、进程/opener argv、测试输出，匹配数须为 0。核对临时资料回收；Guest tmpfs 无法证明宿主内存物理擦除 |
| T7 · 浏览器孤儿、掉线或熔断 | PID 1 回收后代，断流即停帧撤销挂起事务；`panic_at` 同步撤销会话通道、终止 VM，按 `Termination` 双证判定 | P11 与浏览器混合负载下从熔断开始 ≤5 s 完成，拒绝旧代际 IO，无法核验停止时维持配额占位与只读抢救互斥 |

### 6.2 浏览器专项准入

`174c1b6` 仅实现 `P01..P12`。计划让浏览器配置在创建业务目录、租约及打开数据面之前同时通过这十二项及 `P13..P16`。P13 是内外层沙盒与只读镜像，P14 是控制管道，P15 是专用网关，P16 是人机和文件桥。缓存身份包含新镜像、可信 VM profile、设备与出网策略、探针版本等，沿用 24 h 有效期；摘要变更、过期、缺项或拒绝均返回 `-32003`。优化不可让 CLI 的旧证据替代浏览器证据。M0–M2 只用合成夹具，在完整准入、额度与停机证据就绪前不开放业务 `browser.open`。[现行准入](../../crates/atomiumd/src/isolation.rs) · [L3 探针](../../crates/atomiumd/src/l3/probes.rs)

---

## 7. 分阶段落地路线图与验收标准（M0–M3）

遵循 [docs/collab/charter.md](../collab/charter.md) 与 [docs/plans/l3-linux-vm-isolation.md](l3-linux-vm-isolation.md)「每卡 ≤ 1 PR、四层验证（`[CI] ubuntu` / `[CI] macos` / `[mac]` 物理机 / `[A3]`）」纪律，拆分为 4 个可独立验收的里程碑：

### M0：瘦 Linux 浏览器镜像、VM 规格分级与冷启动基准

本卡交付离线镜像构建、受信 BrowserThin 规格与物理 Mac 探测夹具。M0 使用固定动作驱动 CDP；`browserd` 产品实现从 M1 开始。验收细节、写范围和证据模板以 [M0 任务卡](../collab/tasks/browser-m0-thin-image.md) 为准。

- 两个架构分别验证锁定 SHA-256、ELF 架构、运行库闭包、字体样本和镜像 ≤240 MiB。
- 在 Apple Silicon 签名 helper 上串行启动十个全新 VM 与易失 Profile，宿主从启动请求（含制品校验、封存、引导）计到收到 `about:blank` 目标存在且 `Browser.getVersion` 成功的即时回执。按最近秩统计，P95 即第十项，须 ≤ 2200 ms。每轮再空闲 30 s 后，按两项正交硬阈值验收空闲内存（Owner 方案 A）：（1）Guest 内 Chromium 进程组总 PSS（`after_idle.memory.process_groups_kib` 汇总 `browser` + `renderer` + `gpu` + `utility` + `zygote`，含可能出现的 `browser_other`，且零 `smaps_rollup` 权限拒绝、零 `vanished_processes`、renderer 计数与 CDP 一致、零 Guest swap）十轮最大值 ≤ 450 MiB；（2）健康无压宿主机（每轮空闲前与 RSS 采样点均由测试程序化读取并强制校验 `kern.memorystatus_vm_pressure_level == 1`，非 1 或读取缺失即判失败）未压缩 VZ XPC 空闲 RSS（`max_idle_rss_kib`）十轮最大值 ≤ 900 MiB。
- 由 PID 1 观察器核验 §6 P13 的 renderer 和外层对照，另跑文件系统及 AF_VSOCK 拒绝反例、UserNS 不可用与介质篡改反例。amd64 构建只作为制品证据，运行结果标注对应硬件。

现有回归入口为 `cargo test --locked -p atomium-vm-proto -p atomium-runtime -p atomium-guestd` 和 `swift test --disable-sandbox --package-path native-helpers/macos-vm-host`。以下三个命令是 M0 待交付的验收入口，构建机分别生成两套制品，物理机驱动验证输入镜像同目录的锁清单；失败、样本不足或误跳过必须非零退出。

```bash
python3 scripts/build_browser_rootfs.py --arch arm64 --out ./out/browser-m0/arm64
python3 scripts/build_browser_rootfs.py --arch amd64 --out ./out/browser-m0/amd64
python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m0 --browser-rootfs ./out/browser-m0/arm64/browser-rootfs.img
```

### M1：`browserd` 守护进程、CDP 管道、`ATBF` 通道与按需出帧

- **核心交付**：
  1. 全新 crate `crates/atomium-browserd`：独占 `--remote-debugging-pipe`（fd 3/4）、`FrameSource` trait、`CdpScreencastSource`（按需开关 + 即时 Ack + SIMD Base64 解码）、`LatestFrameSlot`（容量 1 覆盖队列）、`Arbiter`（`AGENT_AUTO`/`HUMAN_TAKEOVER`/`CO_PILOT`）；
  2. `crates/atomium-vm-proto/src/browser.rs` 实现 `Purpose::Browser = 7005` 与 `ATBF` 二进制帧编解码；`macos-vm-host` 与 `atomiumd/src/l3/channel.rs` 实现 `ConnectionTable` 分桶扩容（96 槽位，Control/Browser 独立保底）与 `vsock:7005` 分发；
  3. `crates/atomium-protocol` 拟增加 `browser.*` 类型和脱敏 `BrowserStateChanged` 事件，图形功能在实验入口测试。把 Q2 的专用网络策略和真实允许/拒绝/撤权验证列入 M1–M3 集成依赖。
- **定量验收指标**：
  - `AGENT_AUTO` 模式下连续静置 60 s：**`ATBF VideoFrame` 发送数 = 0**，Guest CPU 占用 **< 2%**；
  - 在 1280×800@2x 固定滚动页上，实际到达 daemon 的有效帧 ≥30 fps。夹具按帧序号配对 Guest 采集与宿主接收时间，对两端单调时钟做标定并记录误差，抓帧到接收 P95 ≤45 ms。采样记录走夹具观测通道，保留 ATBF 头中的控制代际字段。
  - 模拟宿主机消费阻塞 2 秒（背压测试）：`browserd` 内存增长 **≤ 4 MiB**（验证 `LatestFrameSlot` O(1) 覆盖），恢复消费后 **≤ 100 ms** 显示最新画面且零积压旧帧；
  - 协议契约零漂移，负向测试覆盖：超大帧（> 2 MiB）断流、`AGENT_AUTO` 下拒人类输入、`HUMAN_TAKEOVER` 下拒 AI 写指令、无任何 `127.0.0.1:9222` 端口。
- **验收入口**（产品 crate 和 `--browser-m1` 均由 M1 实现）
  ```bash
  # 1. 协议生成与同步校验
  pnpm run gen:protocol && pnpm run check:protocol-sync

  # 2. browserd 单元测试（含状态机、LatestFrameSlot 背压、ATBF 畸形帧拒绝）
  cargo test -p atomium-browserd -p atomium-vm-proto -p atomiumd

  python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m1
  pnpm run ci:local
  ```

### M2：`apps/desktop` 宿主机原生渲染壳与跨边界安全交互

- **核心交付**：
  1. `apps/desktop/src-tauri` 新增 `BrowserFrameBridge`（消费 `atomiumd` 每会话 `0600` `frame.sock`，经 `Channel<tauri::ipc::Response>` 原始二进制推给前端）；
  2. `apps/desktop/src/components/BrowserViewportShell.tsx`：`<canvas>` + `createImageBitmap`/`ImageDecoder` 渲染管线、HiDPI/DPR 同步与坐标逆变换、可信原生外框（标签栏、来源地址栏、接管状态条、急停按钮）；
  3. 隐藏 `<textarea>` 中文 IME 桥接（`compositionend` -> `Input.insertText`）、macOS/Linux 快捷键转换表、显式单向 `Cmd+V` 剪贴板（含 `atomiumd` O-8 守卫）与受控单文件拖拽投递（`tauri://drag-drop` -> `ATBF UploadChunk` -> `DOM.setFileInputFiles`）。
- **定量验收指标**：
  - 视口交互延迟（宿主机点击/滚轮到画面响应）：**P95 ≤ 80 ms**；
  - Retina 2x 屏幕连续滚动 60 s：前端渲染帧率 **≥ 30 fps**，GPU 纹理句柄/内存无持续泄漏（`bitmap.close()` 后堆稳定）；
  - 中文输入法（macOS 原生拼音 / Rime）连续输入 200 字中英混排：**零双字、零丢字、零候选词错位**；
  - 合成金丝雀粘贴、指向合成敏感目录的拖拽、父分量符号链接、跨源导航、33 MiB 文件均在数据送入 Guest 前拒绝。无工作区禁下载；绑定后验证完整文件进入候选、超限/中断不发布。生产 CSP 拒绝外部资源直连。
- **验收入口**（现有命令需在 M2 加入浏览器用例。拟建 `--browser-m2` 打开隔离本地测试页，记录延迟/帧率；原生输入法在目标机人工复核候选位置与 200 字对照串）
  ```bash
  # 1. Tauri Rust 桥与前端单测、类型检查
  cargo test -p atomium-desktop-host
  pnpm --filter @atomium/desktop typecheck && pnpm --filter @atomium/desktop test && pnpm --filter @atomium/desktop build

  # M2 需扩展的跨层 E2E 与专用真机夹具
  node --test scripts/test_e2e_daemon_client.mjs
  python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m2
  ```

### M3：性能调优、安全强探针闭环与 V2 采集层预留

- **核心交付**：
  1. 在 RG-3 已合入的三维 `ResourceLedger` 基础上，完成 16 GiB 宿主默认软限两台 `VmRole::BrowserThin`（2 vCPU / 2048 MiB）、Yellow 水位限一台与全局八台上限的真实业务准入闭环，按受信宿主压力提前拒绝并保留 256 MiB 抢救能力。
  2. 同一会话、主体和策略内复用 Chromium，按任务新建并结束 BrowserContext。
  3. 在 `crates/atomiumd/src/isolation.rs` 与浏览器专用探针实现中绑定 `P13..P16` 和原有十二项，实现真实业务准入与撤销。
  4. 用测试 FrameSource 替换 V1 捕获源，检查控制 ABI/帧头及宿主渲染可复用。新增 Weston 依赖类别及引入实际合成器须另评估。
- **定量验收指标**：
  - 复用实例内新建隔离 `BrowserContext` 到可导航耗时 **P95 ≤ 50 ms**；
  - 满载 2 台 `BrowserThin` VM + 2 台 `CliStandard` VM 时触发 `daemon.panic`：**≤ 5.0 s** 内全部释放，无孤儿 Chromium/helper/VZ XPC，保留工作区盘无损；
  - 真实 daemon 在相同候选提交上重新执行 P01–P16，热缓存、任一项过期/失败、镜像篡改、撤权、两台浏览器加两台 CLI 熔断均要有正反证据。所有 §6 T6 输出边界扫描零明文。CLI 离线 doctor 仅验证制品与能力报告。
  - `pnpm run ci:local` 全绿。
拟扩展真实 Mac 的 `verify.py`，对照现有 `--admission`（L3-5）。浏览器专项入口 `--browser-m3` 须启动签名 helper 和正式 daemon，运行全套准入与混合熔断，输出实际执行数，缺硬件或缺任一用例不得计通过。

```bash
pnpm run ci:local
python3 crates/atomium-vm-proto/tests/macos/verify.py --admission
python3 crates/atomium-vm-proto/tests/macos/verify.py --browser-m3
```

---

## 8. 已裁决的工程权衡与复议条件

2026-12-07，Owner 确认下列五项。长期决策与理由以 [ADR-0002](../collab/adr/0002-l3-headless-browser-sandbox.md) 为准。

| 编号 | 决策 | 验收或复议触发条件 |
|---|---|---|
| Q1 | BrowserThin 为 2 vCPU / 2048 MiB。16 GiB 宿主默认软限两台，计入全局八台 | M0 量测单机资源、M3 验证混合满载/撤销与救援资源。压力过高可更早拒绝 |
| Q2 | 默认域名白名单 + Ask；用户可显式选择全公网 HTTPS | 两档均只放行公网 HTTPS:443，并在撤权后断流。Ask、浏览器策略和本地服务隔离须专门实现并验证 |
| Q3 | V1 使用 Guest Chromium 像素预览 | 未来有实测需求再评估独立进程直通与单独 A2 |
| Q4 | 中文字体采用 Noto Sans SC Regular + Bold、Liberation、精简 Emoji | 两个架构分别记录实际体积、字形覆盖及页面渲染结果 |
| Q5 | 绑定时只允许下载到 `/workspace/tree/.atomium-downloads/`，未绑定时默认禁下载 | 按 ATW2 与工作区更小配额验证，冻结后由用户审阅和批准导出 |

首卡记录实施假设和待测指标。未来涉及新外部依赖类别、额外宿主权限或破坏性公开协议变更的部分，按协作章程单独裁决。[M0 任务卡](../collab/tasks/browser-m0-thin-image.md) · [协作章程](../collab/charter.md)
