# 任务 P1.1：L1 用户态 LaunchAgent、边界强探针、交互式 PTY 与每会话 `portal.sock`

> 状态：**PR 1.1a（#8）已于 `93b6b09` 合入 `main @ 3431436`；PR 1.1b 阻断修复已通过本地门禁，等待本版本 R2 复核。E5-a 与 RA-6 证据登记按下文 Owner A2 授权后移**
> 修订记录：r1 草案（`2e67aa1`）→ r2（Claude 技术负责人修订）：细化三个 PR 的边界与协议骨架，补齐 `url.open` 首期白名单方案、R2 拒绝验收、E1–E5 的通过/失败判据与工程约束，并把 A1 取舍与 Owner 决策分开列出 → r3（2026-11-27，Owner 拍板 O-1～O-4 并合入 Gemini 独立核查 4 项加固）：改用原子 `O_CLOEXEC` PTY 创建防跨会话 fd 泄露；缩短 portal socket 为 `<runs_dir>/p/<12位hex>.s` 兼容 32 字符用户名；收紧 `redirect_uri`/`scope` 固定与 `query_preview` 非公开键名脱敏；明确 `p/` 仅 `file-read-metadata` 与 `open` shim 拒绝非 URL 参数 → r4（2026-11-27，Claude 按 A1 裁决 Codex 在 `db82f2d` 提出的全部开工前偏差，并记录 Owner A2 批准的 O-8）：RA-1 预检前移与 live/离线探针分离（E-16、E-17）；熔断串行化、5 秒端到端口径、幂等比较规则与 DB+socket 双锁（E-18～E-20）；E5 去 Seatbelt/TCC 混杂（E-21）；门户授权线性化与 RB-5 / 协议 §8 统一（E-22、E-23）；URL 原始预检、高熵脱敏、无覆盖发布与 `BROWSER`/`default-run`（E-24～E-26）；`url.open` argv 凭据守卫（O-8、RB-6b）；严格扁平 DTO、PTY 与 `setsid` 解耦、RC-1/RC-4/F-p 口径（E-27～E-29）；文档同步清单（附录 G）→ r5（2026-11-27，Claude 按 A1 吸纳 Gemini r4 复核与 Codex r4 复核及 E1–E4 实测（`40bd539`、`1ab8620`）的待确认项，并记录 Owner A2 批准的 O-6）：O-6 落为既定剩余限制（RC-1、§5、附录 G）；RA-5/C.2 精确白名单优先、1.1a 熔断快拒与预检竞态、锁文件不 unlink、日志排空计入 5 秒、live 探针配置路径与规范路径分测（E-30、E-31）；B.2 撤销墓碑只针对 `Allow`、`opener_gate` 与 panic 锁存的唯一线性化点、O-8 覆盖 8–15 字节并在守卫前 `refresh`、shim 在双锁后重建（E-32～E-34）；LaunchAgent 路径预算按 E4 修正为 73/97 字节；SBPL 信号规则改为 `(target same-sandbox)`，并固定跨 PR 锁序 `spawn_gate → opener_gate → spawn_fd_lock`（E-35、E-36）。

**风险档位**：R2　　**授权等级**：A1（增量协议与局部设计，见附录 E）＋ A2（O-1～O-3、O-6、O-8 已获 Owner 批准；O-5 经 E2 未触发；O-7 仅在 E5 触发时决定）＋ **含 A3 前置/实测项**（O-4：LaunchAgent 加载与 TCC 对照实测，Owner 已确认亲自执行）
**执行负责人**：ChatGPT（实现负责人）　　**评审者**：Claude（设计一致性）＋ Gemini（R2 关键假设独立核查）　　**集成人**：Claude

---

### 1. 目标

补齐 Phase 1 免 `sudo` L1 CLI Box 的运行与隔离基座，交付四件事：

1. `atomiumd` 可作为用户态 `LaunchAgent` 运行，不再经 `responsible_pid` 继承宿主终端的 TCC 授权。
2. 补齐身份信息拦截和启动前强探针。任一必选探针失败，就拒绝启动。
3. 跑通交互式 PTY 终端会话。
4. 建立物理隔离的每会话门户通道，首批插件是 `url.open`。

这些是 **P1.2** 的会话载体。P1.2 的内容是链式网关 v2，以及 Claude Code API Key、Codex CLI 个人 OAuth、`agy` 个人 OAuth 三项首轮凭据验证。

本任务分 3 个 PR，按依赖关系**串行**交付（理由见附录 E-1）。三个 PR 都绑定本任务卡，每个 PR 都要单独通过 `pnpm run ci:local`、评审和 Gemini 签字后再合并：

| PR | 一句话范围 | 依赖 | 主要触及文件 |
| --- | --- | --- | --- |
| **1.1a** | 强探针与 IOKit 拦截、隐私矩阵、紧急熔断、`LaunchAgent` 生成与单实例锁、客户端对未知事件的容忍 | P1.0（`main` @ `b8b8606`，含 `5aa78a3`） | `atomium-runtime/src/macos_seatbelt.rs`、`backend.rs`；`atomiumd/src/{state,transport,session_engine}.rs`、`rpc/mod.rs`；`atomium-cli`；`atomium-protocol` |
| **1.1b** | 每会话 `portal.sock`、Grant 模型、`url.open`（含守卫、模板、Ask 队列、脱敏审计、Box 侧入口） | 1.1a（SBPL 门户放行规则、探针框架、熔断） | `atomiumd/src/rpc/portals.rs`、`transport.rs`、`session_engine.rs`；新增 `atomiumd/src/portal/{url_open,grants,opener}.rs`；`atomium-cli`（`atomium-portal` 薄入口）；`atomium-protocol` |
| **1.1c** | 基于原子 `O_CLOEXEC` POSIX PTY 的交互式会话：`sessions.*`、attach 专属流、CLI raw mode 附着 | 1.1b（会话身份与门户的回收顺序） | `atomium-runtime/src/{backend,process}.rs`（PTY spawn）；`atomiumd/src/session_engine.rs`、`rpc/sessions.rs`、`transport.rs`；`atomium-cli`；`atomium-protocol` |

**不在本任务范围内**（各自另开任务卡）：
- 链式网关 v2、Base URL 反代，以及首轮 CLI 的真实登录与对话实测（P1.2）。
- `port.expose`，以及任何让宿主连回 Box 的本机回调中继（见附录 B.6）。
- `fs.*`、`clipboard.*`、`ssh.sign` 等其他插件（Phase 2/3）。
- `PresenceProof`（Phase 3）。
- Tauri 面板中的门户待批 UI（P1.3；本任务只提供控制面 RPC，并由 CLI 给出最小裁决命令）。

---

### 2. 验收条件

> 编号规则：`F-*` 是功能验收，`R*-*` 是 R2 拒绝验收。每条都写明验证位置：**[CI]** 表示 GitHub Actions 的 ubuntu 与 macOS 都跑；**[mac]** 表示 macOS 原生终端实跑（不在嵌套 `sandbox-exec` 中）；**[A3]** 表示由 Owner 本人执行。只在 Linux 或 mock 环境验证过的条目，必须写明“macOS 原生行为未验证”（章程 §5.5）。

#### 2.1 功能与协议结果

- [ ] **F-a1** [CI][mac] `daemon.capabilities`、`privacy.matrix`、`privacy.probe` 的返回结构符合附录 A.1。`privacy.matrix` 的每一项都带 `status`（线格式 `snake_case`：`enforced` / `default_only` / `host_visible` / `unverified`，见 E-38）、`probe_id` 和 `evidence_at_ms`。保护性声明（`enforced`）必须有当次证据支撑，无证据一律标为 `unverified`；设计上已知暴露的项可直接标为 `host_visible` 或 `default_only`（E-38）。
- [ ] **F-a2** [CI][mac] `daemon.panic` 在 5 秒内（8 个并发运行以内）完成以下全部动作：设置熔断锁存、撤销出网、关闭门户、终止进程组、清理目录、释放租约。5 秒按端到端计时：从收到请求开始，到返回响应为止，覆盖「锁存 → 撤销出网 → 关闭门户 → 终止进程组（含确认回调）→ 清理目录 → 释放租约」全程。网关和门户的关闭都要有完成信号，不能只发出通知就算完成，口径见 E-19。重复或并发调用必须幂等：比较的是最终 `latched = true`、各运行的最终状态，以及事件副作用（每个运行恰好一条 `StatusChanged{Stopped, reason: "daemon_panic"}`），**不比较**每次调用的 `elapsed_ms` 或当次的停止计数。如果遇到 SQLite 忙或清理失败，对应运行标为 `CleanupUnverified`，响应仍须在 5 秒内返回。`daemon.panic_clear` 解除锁存后，可以再次启动运行。
- [ ] **F-a3** [CI] `atomium daemon launchagent print` 生成的 plist 满足附录 C.2 的全部约束，并通过 `plutil -lint` 校验（仅 macOS job）。快照测试覆盖字段集合。
- [ ] **F-a4** [A3] 用户态 `LaunchAgent` 加载后，`atomiumd` 可以独立运行，`daemon.capabilities.launch_mode = "launch_agent"`，CLI 用默认发现路径就能连上（见 E5）。
- [ ] **F-b1** [CI][mac] Box 内进程通过 `ATOMIUM_PORTAL_SOCKET` 连到自己的门户，可以调用 `portals.grants_self` 和 `portals.invoke(url.open)`。命中会话 Grant 的 URL 通过注入的 opener 打开（CI 中为 mock）。未命中的 URL 进入 `portals.pending`，由控制面 `portals.decide` 放行后才打开。事件流依次记录 `PortalRequested` → `PortalDecided`（以及 `GrantChanged`）。
- [ ] **F-b2** [mac] 在 macOS 原生终端中，Box 内 `atomium-portal open https://example.com/`（以及经 `BROWSER` 或 PATH shim 的调用）在控制面批准后，确实拉起宿主默认浏览器（实测时只能用 `example.com` 这类无副作用的地址，见附录 B.5）。
- [ ] **F-c1** [CI][mac] `sh`、`python3 -i` 和一个模拟 TUI（交替屏、读取 `TIOCGWINSZ`）能在 L1 PTY 会话中正常回显和交互。`sessions.resize` 生效后，子进程能读到新尺寸并收到 `SIGWINCH`。
- [ ] **F-c2** [CI][mac] `sessions.detach` 后会话继续运行。再次 `sessions.attach(after_offset)` 时，从 1 MiB 环形缓冲区回放；超出缓冲的部分以 `sessions.gap` 告知。
- [ ] **F-c3** [CI] v1.2 的 `runs.*`、`workspaces.*`、`candidates.*`、`approvals.*` 以及 `scripts/test_e2e_daemon_client.mjs` 全部回归通过。
- [ ] **F-p** [CI] `crates/atomium-protocol` 只做附录 A 列出的增量。**既有结构体上新增的可选字段**一律带 `#[serde(default)]`；**新增 DTO 中的安全必填字段**（例如 `SessionStartRequest.pty`、`GrantCreateRequest.scope`、`PortalInvokeRequest.action`）缺失时仍然返回 `-32602`，不能用默认值补齐（E-29）。执行 `pnpm run gen:protocol` 后，`pnpm run check:protocol-sync` 零漂移。`@atomium/client`、`atomium-cli` 和 E2E 同步更新。`docs/protocol-v2.md` 追加 “§4.3 v1.2 → v1.3 增量变更日志”。

#### 2.2 R2 拒绝验收：PR 1.1a（强探针、熔断与 LaunchAgent）

- [ ] **RA-1 必选探针 Fail-Closed** [CI][mac]：通过测试钩子（仅在 `#[cfg(test)]` 或测试专用构造器中可用，不得暴露为 RPC 参数）让任意一项必选探针失败，或者让 SBPL 渲染出无法装载的策略。此时非开发模式下的 `runs.start` 和 `sessions.start`（后者从 1.1c 起）必须返回 `-32003`。探针失败时 `data = {kind: "isolation_probe_failed", failed_probe_ids: [...]}`，策略无法装载时 `data = {kind: "isolation_policy_unloadable"}`。两种情况都要满足四点：不创建 `runs_dir/<run_id>`、不残留租约、不写 `RunRecord`、不启动正式子进程。Linux 上没有后端时，仍然返回 `-32003`。
  - **预检顺序（E-16；r5 按 E-30 补充熔断快拒）**：在获取任何正式运行租约、创建 `runs_dir/<run_id>` 或写 `RunRecord` **之前**，依次完成三件事：⓪ 读取内存熔断锁存，已锁存就立即返回 `-32002`（`panic_latched`），不校验探针缓存、不重跑探针，也不 spawn 预检夹具；① 校验必选探针缓存（按 C.4 的规则，必要时同步重跑）；② 对**本次**渲染出的 SBPL 做可装载性预检。② 的做法：`run_id` 先只在内存中分配，用它算出目标路径（路径此时不必存在），渲染策略，再在一次性夹具中执行 `sandbox-exec -p <policy> /usr/bin/true`。夹具位于 daemon 私有的临时目录，不在 `runs_dir/<run_id>` 中，用完即删。只有退出码为 0，才视为可装载。夹具自带超时（沿用探针超时），超时即 `SIGKILL` 并回收。
  - **熔断二次复核与优先级（E-30）**：预检通过后，在 `spawn_gate` 内登记待启动运行时再次复核锁存（E-18），已锁存则返回 `-32002`，此时仍未产生任何正式副作用。**锁存优先于探针失败**：启动路径上任何一处观察到锁存都返回 `-32002`；预检失败、准备返回 `-32003` 之前也要再读一次锁存，已锁存就改为返回 `-32002`，避免熔断被 `-32003` 掩盖。
  - 两类失败分别使用**独立的测试注入点**：`ProbeOutcomeInjector` 让指定探针失败，`PolicyRenderInjector` 让渲染出的策略无法装载（例如注入非法 SBPL 语句）。各自断言 `data.kind` 和零副作用。两个注入点都只能在 `#[cfg(test)]` 或测试专用构造器中使用。
  - 预检通过后、正式 spawn 仍然失败的情况（例如竞态），不属于 RA-1 的零副作用承诺，走既有回滚路径，并且必须撤销本次出网网关、删除 `runs_dir/<run_id>`、释放租约。当 `RuntimeBackend::spawn` 返回错误时，`RunRecord` 的终态为既有的 `TaskStatus::Blocked`，`reason` 以 `spawn_failed:` 开头，同时恰好发出一条 `StatusChanged{Blocked, reason}`，`runs.start` 返回 `-32000`；当包装程序已启动、但策略在子进程内装载失败时，按既有退出路径记为 `Stopped`（`reason = "exited_with_code_…"`），租约和目录同样要释放。P1.1 不新增 `TaskStatus` 变体（E-37）。
- [ ] **RA-2 七项必选探针** [mac]（`doctor --emit-evidence` 留存证据）：
  1. `workspace_rw_allowed`
  2. `host_secret_read_denied`
  3. `direct_egress_denied`
  4. `unauthorized_localhost_denied`
  5. `control_socket_connect_denied`：在 Seatbelt 内对**真实控制面 socket 的规范化路径**和一个探针自建的金丝雀监听 socket 发起 `connect`，都必须失败，errno 为 `EPERM` 或 `EACCES`，证据中记录 errno。证据分两种，**互不替代**（E-17）：
     - **离线 `atomium-cli doctor`**：只用 doctor 自己的金丝雀 listener，验证探针机制端到端可用。证据标 `target = "canary"`，不能当作真实控制面 socket 已被阻断的证据。
     - **活守护进程 live 探针**：`atomiumd` 绑定并发布真实控制 socket 之后、开始处理任何 `runs.start` / `sessions.start` 之前执行。对真实 socket 按**配置路径**（`ATOMIUM_SOCKET` 原文，或默认的 `$TMPDIR/atomiumd.sock`）和**规范化路径**各连接一次；两者不同时分别留证，覆盖 `/tmp` → `/private/tmp` 与 `/var` → `/private/var` 两类别名；两者相同但位于 `/private/var` 或 `/private/tmp` 之下时，补测对应的 `/var` 或 `/tmp` 别名形式（E-31）。留证时标 `target = "control_socket"` 并记录每条路径的形式，并写入探针缓存。live 探针运行期间到达的启动请求要等待本轮探针结束（等待上限等于探针超时）；探针通过才继续，失败则按 RA-1 返回 `-32003`。只读方法（`daemon.capabilities`、`ping` 等）不受影响。
     - 先在宿主侧确认目标 listener 确实可连。`ENOENT`、`ECONNREFUSED` 或解释器启动失败都**不能**算作 Seatbelt 拒绝。
  6. `iokit_identity_denied`：判据见 E2。
  7. `pasteboard_read_denied`：Box 内 `pbpaste` 失败或输出为空，并且 pasteboard Mach 服务查询被拒。自动探针**不写入宿主剪贴板**；写入金丝雀做对照属于可选的 A3 手工步骤。
- [ ] **RA-3 熔断完整性** [CI(dev 模式)][mac]：先启动 2 个运行，其中一个停在 `before_spawn_hook` 上。调用 `daemon.panic` 后检查：
  - 所有进程组都已不存在（`kill(-pgid, 0)` 返回 `ESRCH`）。
  - 网关端口拒绝连接。
  - 运行状态为 `Stopped`（`reason = "daemon_panic"`）；清理未通过的标为 `CleanupUnverified`。
  - 停在钩子上的运行不会再被 spawn，租约已释放。
  - 锁存期间，`runs.start`、`sessions.start`、`grants.create` 返回 `-32002`（`data.kind = "panic_latched"`）。
  - daemon 重启后锁存仍然有效。
  - **串行化（E-18）**：用屏障构造以下三种交错，各跑一次：panic 先于待启动登记、panic 落在 `before_spawn_hook` 窗口内、panic 晚于 spawn 许可。断言结果分别是：启动被拒（`-32002`）、待启动运行被撤销且从未 spawn、已 spawn 的运行被正常终止。三种情况下都不存在「锁存之后仍 spawn」的执行序列。
  - **预检夹具竞态（E-30，r5）**：另用屏障构造两种交错：① panic 先于启动请求到达，断言返回 `-32002`，且没有 spawn 任何探针或预检夹具；② panic 落在 E-16 预检夹具 spawn 之后、夹具退出之前，断言启动返回 `-32002`（不是 `-32003`，也不是成功），满足 RA-1 的四点零副作用，夹具临时目录已删除，夹具进程已退出。
  - **幂等（E-19）**：并发发起 2 次 `daemon.panic`，之后再顺序调用 1 次。断言最终 `latched = true`，每个运行恰好一条 `Stopped` 事件，租约全部释放，所有调用返回的 `stopped_runs` 的并集等于全部运行。**不比较** `elapsed_ms` 和单次调用的计数。
  - **降级口径**：注入 SQLite 忙（`busy_timeout` 被耗尽）或清理失败时，受影响的运行出现在 `cleanup_unverified` 中，状态为 `CleanupUnverified`，响应仍在 5 秒内返回。
  - **日志收尾计入预算（E-30，r5）**：再构造一个持续写满 stdout/stderr 管道、且有孙进程继承管道写端的运行，断言 `daemon.panic` 仍在 5 秒内返回，两路读取任务在 E-19 ⑤′ 的限额内排空或被中止，不会退回到现有每路 2 秒的串行等待。
- [ ] **RA-4 单实例** [CI]：第二个 `atomiumd` 必须以非零码退出，**并且**不执行 `DaemonState::open` 和崩溃恢复，**不能**把第一个实例的控制 socket 原子 rename 覆盖掉（第一个实例依然可以 ping 通，DB 中也没有第二个实例的恢复痕迹）。以下三种情形分别测试（E-20）：
  1. 同一个 DB 目录、同一个 socket。
  2. 同一个 DB 目录、不同 socket。
  3. **不同 DB 目录、指向同一个控制面 socket**：模拟终端默认 DB 与 LaunchAgent DB 同时存在。同一 socket 再分别用规范化路径和 `/var` 别名各测一次（别名覆盖按 E-31，含 `/tmp` → `/private/tmp`）。
  - **锁文件保持同一 inode（E-30，r5）**：实例退出时**不** unlink 两把锁文件。测试断言第一个实例退出前后，两把锁文件的 `(dev, ino)` 不变；随后启动的新实例对同一 inode 加锁成功；在「旧实例正在退出、新实例同时启动」的交错下，不会出现两个实例分别持有新旧两个 inode 上的锁。同 UID 恶意进程主动删除锁文件不在本条防护范围内（同 UID 边界见 §5）。
- [ ] **RA-5 plist 生成器拒绝** [CI]：遇到以下任一输入，拒绝生成 plist：要求写入 `ATOMIUM_DEV_UNSANDBOXED`、使用相对路径、socket 路径超过 103 字节、环境变量键命中凭据样式（`*TOKEN*`、`*KEY*`、`*SECRET*`、`*PASSWORD*`、代理认证）、`ProgramArguments` 中含 shell 包装（`sh -c` 等）。
  - **判定优先级（E-30，r5）**：`EnvironmentVariables` 的键先按 C.2 的**精确允许列表**判定。键名与 7 个合法键之一逐字节相等（区分大小写）时放行，其中包括名字含 `KEY` 的 `ATOMIUM_USE_MACOS_KEYCHAIN`；其余所有键**一律拒绝**。凭据样式匹配只用来给出更具体的拒绝原因，不能放行任何键，也不能拒绝白名单中的键。
  - 测试覆盖：7 个白名单键都能生成 plist；非白名单的凭据样式键逐一做显式拒绝断言，至少包括 `*TOKEN*`、`*KEY*`（例如 `OPENAI_API_KEY`）、`*SECRET*`、`*PASSWORD*`，以及代理认证类键（例如 `HTTPS_PROXY`、`ALL_PROXY`、`PROXY_AUTHORIZATION`）；白名单键的大小写变体和前后缀变体（例如 `atomium_use_macos_keychain`、`ATOMIUM_USE_MACOS_KEYCHAIN_X`）也被拒绝。
- [ ] **RA-6 隐私矩阵诚实性** [CI]：`launch_mode != launch_agent` 时，TCC 项必须是 `HostVisible`。处于 `launch_agent` 模式、但当前 `os_build` 缺少 E5 证据登记时，TCC 项为 `Unverified`。任一探针缓存失效或探针失败时，对应项不得报为 `Enforced`。`privacy.probe` 只重跑部分 `probe_ids` 时，只能刷新这些探针自己的证据，**不能**把整份缓存标为新鲜。任一项失败、过期或配置变化，都会让 `all_mandatory_passed = false`，关联的隐私项也随之失效。E5 证据绑定 `(os_build, atomiumd 的 cdhash)`，两者任一变化，TCC 项都回到 `Unverified`（E-21）。

#### 2.3 R2 拒绝验收：PR 1.1b（双通道隔离五项必测 ＋ `url.open`）

- [ ] **RB-1 直连控制面被拒** [mac]：沿用 RA-2⑤，并在真实会话中复测。
- [ ] **RB-2 最小门户可见性** [mac]：同时启动会话 A 和 B。A 对 B 的 portal socket 发起 `connect`，必须得到 `EPERM` 或 `EACCES`，三种路径形式都要试：规范化路径、`/var` 与 `/private/var` 两种前缀、在 A 的可写 `TMPDIR` 中创建指向 B socket（以及指向 `atomiumd.sock`）的符号链接再连接。A 连接自己的 socket 必须成功。
- [ ] **RB-3 服务端静态绑定身份** [CI]：在 A 的门户连接上，请求载荷里夹带 `session_id`、`box_id`，或任何未知字段，都返回 `-32602`（`deny_unknown_fields`，见附录 E-6）。A 的会话上记一条 `PolicyDenied{category: "portal_spoofed_identity"}`。B 的 Grant 和 `uses_left` 保持不变，B 下没有出现任何事件。
- [ ] **RB-4 门户分发器物理裁剪** [CI]：经门户调用 `daemon.*`、`privacy.*`、`profiles.*`、`subscriptions.*`、`runs.*`、`sessions.*`、`workspaces.*`、`candidates.*`、`approvals.*`、`grants.*`、`portals.pending`、`portals.decide`、`events.subscribe`、`upstreams.*`，全部返回 `-32601`。在现有 `portal_dispatcher_physically_excludes_control_plane_methods` 测试上扩展即可。
- [ ] **RB-5 存量连接即时撤销** [CI]（语义见 E-23，`docs/protocol-v2.md` §8 在 PR 1.1b 中同步修订）：
  - **`grants.revoke`**：该 `grant_id` 立即失效。在同一会话共享的门户长连接上，下一次本应命中这个 Grant 的 `portals.invoke` 返回 `-32015`（`data.kind = "grant_revoked"`），mock opener 调用次数为 0。**连接保持可用**：同一连接上的后续调用，仍按其他有效 Grant 或 Ask 正常处理。测试要同时覆盖「另有一条有效 Allow 命中 → 打开」和「无其他命中 → `-32015`」两种情况。`-32015` 只针对被撤销的 **`Allow`** Grant（E-32，r5）：再测撤销一条 `Deny` Grant 和一条 `Ask` Grant，断言之后的请求按其余有效规则处理，没有其他命中时进入 Ask，**不**返回 `-32015`。
  - **`sessions.stop` / `runs.cancel` / `daemon.panic`**：1 秒内必须完成三件事：关闭存量门户连接（客户端读到 EOF）、listener 退出、socket 文件被 unlink。该会话所有待批请求以 `PortalDecided{decision: denied, decided_by: control_plane | panic}` 结束，opener 调用次数为 0。空闲连接、阻塞在 Ask 中的连接，以及停止之后才发起的新连接，都要测到。
  - **竞态**：用屏障让 `revoke`、`stop`、`panic` 分别与自动放行或 Ask 一次允许争抢 opener 启动闸门（E-22），两种先后顺序都要测。断言闸门的先后次序决定结果：撤销方先拿到闸门时，opener 调用次数为 0；opener 先拿到闸门时，计为已打开。
  - **`daemon.panic` 的唯一判定（E-33，r5）**：panic 的内存锁存在取 `opener_gate` 之前就已设置，所以 panic 与 opener 的胜负**不看**谁先取得闸门，而看 B.1 第 6 步规定的线性化点，即 opener 持闸门、提交事务之后、spawn 之前对锁存的最后一次读取。除上面的两种先后之外，再用屏障构造两种交错：opener 已持闸门并提交事务，panic 在这次最后读取**之前**设置锁存，断言 opener 调用次数为 0，且请求以 `decided_by: panic` 结束；panic 在这次读取**之后**才设置锁存，断言计为已打开（`opened: true`）。四种交错的预期都唯一确定。
- [ ] **RB-6 URL 硬性守卫** [CI]：下表中的每个输入都返回 `-32602`。同时满足：mock opener 调用次数为 0，事件中只出现 `PolicyDenied{category: "portal_invalid_url", detail: <原因码>}`，**不含原始 URL**。

  | 类别 | 用例（至少） |
  | --- | --- |
  | 非 https 或非字面前缀 | `http://`、`file://`、`javascript:`、`data:`、`ssh://`、`smb://`、`vscode://`、`x-custom:`、`https:example.com`、`https:/example.com`、`HTTPS://`（原始输入必须以小写字面量 `https://` 开头） |
  | userinfo | `https://u:p@h.example/`、`https://u@h.example/`、`https://@h.example/` |
  | IP 与非域名主机 | `https://127.0.0.1/`、`https://[::1]/`、`https://2130706433/`、`https://0x7f.1/`、`https://0177.0.0.1/`、`https://localhost/`、单标签主机 `https://intranet/`、末尾带点 `https://h.example./` |
  | 端口 | `:8443`、`:0`、`:80`；显式 `:443` **允许**，规范化后等同于隐式 443 |
  | 字符与长度 | NUL、`\t`、`\r\n`、空格、`\`、任意原始非 ASCII 字节、原始输入超过 4096 字节 |
  | 原始 authority / path 预检（E-24，在调用 `url` 2.5.9 之前执行） | authority 中出现 `@`，包括空 userinfo `https://@h.example/` 和 `https://:@h.example/`；原始路径中**整段**是点段，或整段是编码后的点段：`/a/../b`、`/a/./b`、`/a/%2e%2e/b`、`/a/.%2E/b`、`/a/%2E/b`（大小写不敏感）。解析器会先把这些折叠掉，所以必须按原始片段拒绝 |

- [ ] **RB-6b 已知凭据不进入宿主 argv** [CI]（O-8，见 B.1 第 3 步）：分别把以下内容放进 query 值、路径段和 fragment：当前会话投影的凭据、daemon 已知的上游代理认证材料，以及它们百分号编码一次后的形式。测试用的「凭据」只能是运行时生成、仅存在于内存的合成金丝雀，经测试用 Vault 注入，**绝不能使用真实凭据**。金丝雀长度至少取 8、15、16 和 ≥ 24 字节四档，其中 8 和 15 字节用于证明守卫不受 `SecretRedactor::add_secret_bytes` 16 字节阈值的影响（E-34，r5）。另测「投影文件在会话中被改写为新金丝雀（模拟 token 回写或 PTY 会话中静默刷新）、随后立即 `portals.invoke`」，断言新金丝雀同样被拒。要求如下：
  - 调用返回 `-32014`（`data.kind = "credential_in_url"`）。
  - mock opener 调用次数为 0。
  - `portals.pending` 中不出现这个请求。
  - 只记一条 `PolicyDenied{category: "portal_credential_in_url"}`，且不含 URL 和原因码以外的任何内容。
  - 对 SQLite（含 WAL）、tracing 日志和事件流做逐字节扫描，都找不到金丝雀。

  对照组：只命中 `SecretRedactor` **模式规则**（例如 40 字符 base64 形态的 `state`）、但不是已知凭据片段的 URL，不得被这条守卫拒绝。这类 URL 照常进入匹配或 Ask，只在审计中脱敏。

- [ ] **RB-7 模板/Grant 匹配边界** [CI]：以下情况都**不得**自动放行，而是进入 Ask：
  - 主机不是精确匹配：`auth.openai.com.evil.example`、`evilauth.openai.com`、`x.auth.openai.com`。
  - 路径前缀没有落在段边界上：`/oauthx` 不能匹配 `/oauth/`。
  - **原始**路径的某一段**内部**含 `%2f`、`%5c` 或 `%2e`（大小写不敏感，例如 `/oauth/a%2fb`、`/oauth/x%2ey`）。判断依据是原始输入，不是解析后的结果。如果整段都是编码点段，按 RB-6 硬拒绝。
  - 出现未列入白名单的 query 键，或固定参数（pin）值不一致。
  - 带 fragment。
  - `uses_left` 已耗尽（同时记 `GrantChanged{change: "exhausted"}`）或 Grant 已过期。
  - 某 `agent_kind` 的模板被签发给了其他 `agent_kind` 的会话。
  - **优先级**（E-22）：同一请求同时命中 `Deny` 和 `Allow` 时，结果为拒绝（`-32014`，`policy_denied`）；同时命中有效 `Allow` 和 `Ask` 时，结果为自动放行。四条路径都使用**合成 Grant** 测试，不启用 P1.2 才登记的模板（O-2 方案 A）。
- [ ] **RB-8 Ask 拒绝路径** [CI]：以下情况中 mock opener 调用次数都必须为 0：
  - 用户拒绝。
  - 超时（120 秒，测试中注入更短值）后记为 `AskTimeout`；超时之后再 `decide`，返回 `-32004`。120 秒从请求入队开始计时，到 `decide` 被处理为止，**不包含**之后 opener 最多 10 秒的执行时间。用注入时钟分别断言这两段时限。
  - 在门户面调用 `portals.decide`，返回 `-32601`。
  - 有请求待批时 daemon 重启，不得再打开；重启后该请求在 `pending` 中消失。
  - 同一会话已有 2 个待批请求时，第 3 个返回 `-32014`（`data.kind = "rate_limited"`）。
  - 超过令牌桶频控（见附录 B.4）时，返回 `-32014`（`rate_limited`）。
- [ ] **RB-9 审计脱敏** [CI]：构造一个 URL，在 query 值、query 键名、fragment、高熵路径段和 `reason` 中都放入 ≥ 24 字节的高熵金丝雀串。走完自动放行、Ask 允许、Ask 拒绝、非法这四条路径后，逐字节扫描 SQLite 文件（含 WAL）、捕获的 tracing 日志、`RunRecord` 和 `events.push` 实时流，**都找不到金丝雀**。只允许出现 `UrlTarget` 中的字段和 `sha256:` 摘要。
  - 金丝雀至少用三种形态：随机 base64url、随机十六进制、随机字母数字，长度都是 24 到 32 字节，**短于**现有通用 base64 正则 40 字符的起点。另外，每个金丝雀都要再测一次百分号编码后的形态。检测器口径见 B.5（E-25）。
  - 再加一组非法 URL 的解析错误用例，断言日志中只有原因码，不回显原始 URL。
  - 控制面的 `portals.pending.query_preview` 和 `reason_untrusted` 也做同样的金丝雀扫描：公开键的值同样要经过检测器，不能绕过。
- [ ] **RB-10 宿主唤起方式** [CI]：mock opener 断言以下几点：程序为 `/usr/bin/open`，`argv == ["-u", <规范化 URL>]`；没有 shell；环境变量已清空（只保留 `PATH=/usr/bin:/bin` 和 `HOME`）；stdin 为 null；超时 10 秒。CI 中任何测试都**不得**实际调用 `/usr/bin/open`：opener 通过 trait 注入，生产实现只在非测试构造器中装配。
- [ ] **RB-11 `SUN_LEN` Fail-Closed** [CI]：设置一个很长的 `ATOMIUM_RUNS_DIR`，使 portal socket 的规范化绝对路径超过 103 字节。此时 `runs.start` 返回 `-32003`（`data.kind = "portal_path_too_long"`），租约已释放，运行目录未创建，也不允许回退到其他目录。路径正好 103 字节时可以成功绑定和连接。
- [ ] **RB-12 socket 属主与权限** [CI]：portal socket 的权限为 `0600`，`p/` 目录为 `0700`，二者属主都是 daemon 的 UID。发布规则见 E-26，测试要覆盖以下情形：
  - **父目录核验**：如果 `p/` 本身是符号链接、属主不是 daemon 的 UID，或者权限比 `0700` 宽，会话启动返回 `-32003`（`portal_dir_insecure`），不修正，也不跟随链接。
  - **目标节点**：分别在目标路径上预置符号链接（指向 `atomiumd.sock` 或其他会话的 socket）、普通文件、目录和另一个活动 listener。四种情况下会话启动都失败，**预置节点原样保留**，其他 listener 仍可连接，而且全程**没有任何 `rename` 覆盖已有节点**。
  - **unlink 前核对**：停止时只 unlink 本进程自己 bind 的节点，依据是 bind 后记录的 `(dev, ino)`。如果节点被替换，就不删除，并记一条告警。

#### 2.4 R2 拒绝验收：PR 1.1c（PTY）

- [ ] **RC-1 收尾顺序与进程回收** [CI(dev)][mac]：测试程序依次派生以下进程：普通后台子进程、忽略 `SIGTERM` 的子进程、双重 fork 后调用 `setsid` 脱离的孙进程。执行 `sessions.stop`、`runs.cancel` 或 `daemon.panic` 后，必须按以下顺序收尾：
  1. 撤销出网网关。
  2. 关闭门户 listener 和存量连接。
  3. 对进程组和已追踪的后代进程发 `SIGTERM`，2 秒后发 `SIGKILL`。
  4. 确认上述进程全部消失。
  5. 清理运行目录，核验 `cleanup_verified`。
  6. 释放租约。

  顺序用测试钩子记录的时间戳来断言。
  - **`setsid` 孤儿孙进程（O-6，Owner 已于 2026-11-27 批准；E3 ⑥ 实证）**：macOS L1 **无法可靠捕获**双重 fork 后调用 `setsid`、并已重挂到 PID 1 的孤儿孙进程。E3 ⑥ 中，冻结首领后用 `proc_listchildpids` 递归追踪，仍会漏掉这类身份。这是 P1.1 的**既定剩余限制**，由 Phase 2 L3 VM 彻底解决。RC-1 对这类进程**不做「已回收」断言**：测试只记录它在收尾后是否仍然存活，并写入 §4 作为剩余限制的证据；夹具按自己独立记录的身份自行清理它，这一步不计入 daemon 的回收能力。普通后台子进程、忽略 `SIGTERM` 的子进程，以及前台/后台进程组中 daemon **可追踪**到的后代，仍然必须按下面的独立核验全部回收。
  - **进程核验独立于目录核验（E-28）**：第 4 步的「进程已消失」单独核验，结果记为 `processes_verified`，**不能**用第 5 步的目录 `cleanup_verified` 代替，也不能用一次 `kill(-pgid, 0)` 代替。daemon 要在会话生命周期内记录追踪到的每个后代进程的身份 `(pid, 进程开始时间)`：Darwin 用 `proc_pidinfo(PROC_PIDTBSDINFO)` 的 `pbi_start_tvsec/usec`，Linux 用 `/proc/<pid>/stat` 的 `starttime`。核验时，如果同一 PID 的开始时间已经不同，按「原进程已消失」处理（防止 PID 复用造成误判）。两项核验中任一项未通过，运行都标为 `CleanupUnverified`。测试钩子分别暴露两项结果，供断言。`processes_verified = true` 的含义限定为「daemon 追踪到的全部身份都已消失」，**不**表示没有逃逸的 `setsid` 孤儿进程；`privacy.matrix`、CLI 和文档都不得把它表述为「会话进程已全部回收」。
  - 现有进程组 helper 中 300 ms 的 TERM 等待，在 PTY 和熔断路径上统一改为 2 秒宽限，之后发 `SIGKILL`，并在核验结果返回后再进入第 5 步。
- [ ] **RC-2 只开放本会话的 tty** [mac]：会话内打开任意其他 `/dev/ttys*`（包括测试宿主终端的 tty）必须得到 `EPERM`，打开 `/dev/tty` 与本会话 slave 则成功。
  - **信号边界（E-35，r5）**：SBPL 信号规则为 `(allow signal (target same-sandbox))`。会话内 shell 对自己的后台子作业 `kill -TERM` 必须成功（返回 0）；会话 A 内的进程对会话 B 的进程、对 `atomiumd` 和对宿主终端进程发信号，都必须得到 `EPERM`。
- [ ] **RC-3 attach 独占与输入约束** [CI]：
  - 第二个 attach 返回 `-32009`，除非带 `takeover: true`；takeover 时，原连接收到 `sessions.detached` 后被关闭。
  - 来自非 attach 连接的 `sessions.input` 或 `sessions.resize` 返回 `-32002`。
  - 单帧解码后超过 64 KiB 的输入返回 `-32602`。
  - `cols` 或 `rows` 超出 `1..=1000` 时返回 `-32602`。
  - 已 `events.subscribe` 的连接再发 attach，返回 `-32002`；反过来，attach 连接再 subscribe 也返回 `-32002`。
- [ ] **RC-4 PTY 流与审计分离** [CI]：会话 30 秒内输出 50 MiB。期间要求：
  - **该会话新增事件行的序列化字节数**之和 ≤ 64 KiB，只含状态事件和一条 IO 摘要。另外**单独报告** DB 和 WAL 物理文件的增量，只报告、不设门槛（E-28）。
  - 其他 `events.subscribe` 客户端收不到任何 PTY 字节，也不出现 `Lagged`。
  - 并行运行的另一个 run 的 `LogLine` 推送延迟中位数增加 < 100 ms。
  - daemon 常驻内存的增量 ≤ 8 MiB。
- [ ] **RC-5 输入不落盘** [CI]：在 PTY 中输入金丝雀串，之后在 SQLite、tracing 日志和事件流中都找不到它。
- [ ] **RC-6 Linux / 开发模式** [CI]：没有后端时，`sessions.start` 返回 `-32003`。`ATOMIUM_DEV_UNSANDBOXED=1` 时 PTY 可用，并且每个会话都发出 `stream = "atomium"` 的警告 `LogLine`。

#### 2.5 R2 拒绝验收：LaunchAgent 与 TCC（A3）

- [ ] **RL-1** [A3]：判据见 E5（r4 按 E-21 修订）。对照组由终端直接启动，两组都由 daemon 自身执行同样的 `workspaces.import`，以 TCC 自身的归因证据判定，证明以 `LaunchAgent` 启动时，`atomiumd` 及其子进程不再继承终端的 TCC 授权。

#### 2.6 验证环境

- [ ] macOS 26.7.3（`25G342`，arm64）**原生终端**（不在嵌套的 `sandbox-exec` 或 AI 工具沙盒中）：运行 `TMPDIR=/tmp pnpm run ci:local`、`cargo run -p atomium-cli -- doctor --emit-evidence ./out/p1-1-doctor`、E1–E4，以及 [mac] 条目。
- [ ] Owner 本人执行 E5 和 [A3] 条目。
- [ ] GitHub Actions `ubuntu-latest` 与 `macos-latest` 的 CI Gate 全部通过。在 Linux 上，原生隔离仍然 fail-closed（返回 `-32003`），并且有 `ATOMIUM_DEV_UNSANDBOXED=1` 的测试覆盖。

---

### 3. 基线

- **起草基线**：`5aa78a3665b2935ad738db460e3b10accc0c86ae`（P1.0，`RuntimeBackend` 生命周期下沉与 `atomiumd` 模块拆分）。本任务卡 r1 位于 `2e67aa1`，r3 位于 `abb8ca8`，Codex 可行性确认与偏差申请位于 `db82f2d`，都在 `feat/p1-1-l1-session-portal` 分支上。
- **集成基线现状**（2026-11-28 已刷新）：
  - PR #5（合入提交 `cb8a4482e47c1dcfad20c74cf8b8935fc3055977`）、PR #7（合入提交 `b8b8606ba929bbe266a6e3823756be0ceb86a6dc`）与 **PR #8 / PR 1.1a**（源头提交 `93b6b09514df9ad4f72c83f939305a93b9bf07ca`，8/8 GitHub Actions CI Gate 与 `chatgpt-codex-connector` 0 findings 通过，Claude + Gemini 双签字，合入提交 `34314360abda4f9c32e65ea27e8487076a291a59`）均已合入 `main`。
  - **开工基线规则**：E1–E4 与 PR 1.1a 基于 `b8b8606` 完成；**PR 1.1b 基于 `main` 合入提交 `34314360abda4f9c32e65ea27e8487076a291a59` 在独立 worktree（分支 `feat/p1-1b-portal-url-open`）开展**。
- **依据的规格与 ADR**：
  - [docs/product-spec.md](../../product-spec.md) §2（红线）、§3、§6（隐私口径）、§7（`url.open`：“登录白名单域名允许，其余询问”）、§11、§12
  - [docs/architecture-design.md](../../architecture-design.md) §3.2、§3.4、§5.1（五项必测）、§5.2（五条铁律）、§7（P1.1）
  - [docs/protocol-v2.md](../../protocol-v2.md) §1、§2、§5–§9
  - [docs/collab/charter.md](../charter.md) v0.1
  - [docs/prototypes/s1-native-gui-box.md](../../prototypes/s1-native-gui-box.md) §4.8–§4.9（IOKit 规则参考）
- **起草时核对过的代码事实**（基于 `2e67aa1`，供评审复核）：
  - `macos_seatbelt.rs` 在 `(deny network*)` 之后只放行 `localhost:<proxy_port>`，没有任何 `iokit-*`、unix-socket 或 tty 规则。
  - `transport.rs::bind_socket` 的临时文件名为 `.s` 加 6 位十六进制，与目标 socket 在同一目录。
  - `state.rs` 的事件广播容量为 1024，`runs_dir` 默认是 DB 所在目录下的 `runs/`。
  - `rpc/portals.rs` 已经有物理分离的空门户分发器和对应测试。
  - 仓库中没有单实例锁。
  - `Cargo.lock` 中已有 `url` 与 `idna`，是间接依赖。

---

### 4. 验证证据

> 实施阶段按 PR 逐项回填。证据不得包含明文凭据，只能是摘要或本地 `out/` 中已脱敏的产物。

- PR 1.1a 首轮 R2 整改与本节同一提交，父提交为 `72af50abdfa40f4bd2eaed41c535960b8e9eae31`。源码及协议补丁的 SHA-256 为 `4066760ab8a82ab405aab574e3536dc9d907d2487f4a4d825ca28e321deb3773`，最终提交 SHA 记在本地 `out/p1-1a-validation/r2/revision.json`。本轮沿用 E-37 的 `Blocked` / `spawn_failed:`，并落实 E-38 的 `PrivacyStatus` 线格式与设计状态。
- E1–E4 实验记录（`40bd539`，2026-11-27，macOS 26.7.3 `25G342`，Darwin arm64）。原生前置命令 `sandbox-exec -p '(version 1)(allow default)' /usr/bin/true` 退出 0。以下脚本均在仓库根目录运行，策略来自当前 `macos_seatbelt.rs` 模板，实验增量随夹具留存。实验 listener、socket 节点和子进程已清理。
  - **E1 ①–⑦ 夹具通过**。执行 `python3 -B out/p1-1-exp/e1/run.py`、`python3 -B out/p1-1-exp/e1/supplement.py`。宿主对自身门户、外会话门户、模拟 `atomiumd.sock` 及其 `/var/../..` 别名均可连。模拟控制面按短临时名 bind、`0600`、rename 发布。Box 按原文 `path-literal` 连自身 `p/<12hex>.s` 并交换 NDJSON，连接其余目标（含两个 Box 内符号链接、两个 chdir 后的相对路径）均为 `EPERM=1`。`p/` 的 stat 成功，readdir 返回 `EPERM=1`，ls 同样报 Operation not permitted。Node 与 Python 启动及 stdout/stderr 正常，`com.apple.system.logger` 的 Mach lookup 返回 0 且端口有效。shim 的链接目录与目标都放行后可读、可执行，写 shim 被拒。只放行链接目录时也可执行，这与现有全局 `process-exec` 一致，读取仍被拒。实际默认 `$TMPDIR/atomiumd.sock` 不存在，别名证据来自 `/var/../..` 指向同一仓库内 listener，真实 `/var/folders` 控制面及 E-17 live 门禁留待 1.1a。证据 `out/p1-1-exp/e1/{results,supplement-results}.json`。
  - **E-16 预检通过**。执行 `python3 -B out/p1-1-exp/e1/preflight.py`，用未创建的本次运行目录渲染策略，在独立夹具工作目录执行 `sandbox-exec -p <sbpl> /usr/bin/true`，21 次退出均为 0。首个样本 **7.28 ms**，随后 20 次平均 **6.52 ms**。E1 门户策略另测 **7.52 ms / 6.37 ms**（首个样本 / 随后 20 次均值）。证据 `out/p1-1-exp/e1/preflight-results.json` 和 `out/p1-1-exp/e1/results.json`。
  - **E2 ①–③ 通过，④ 的隐私口径记录于此**。执行 `python3 -B out/p1-1-exp/e2/run.py`（内含 clang 编译及 IOKit/CoreFoundation 链接）。宿主正对照与第 0 步中，`ioreg -rd1 -c IOPlatformExpertDevice` 与 `IORegistryEntryCreateCFProperty` 均能读取两项属性，因此当前基线应说明该项 `HostVisible`。第 1 步加 `iokit-get-properties` 拒绝后，ioreg 仍枚举到设备且退出 0，两项值均缺失，C 直接查询两项均返回 NULL。Node 26.5.0、Python 3.15.0 启动正常，已安装的 Claude 2.1.332、Codex 0.172.0、agy 1.5.18 两步 `--version` 均退出 0，stdout/stderr 一致。仿 `node-machine-id` 的上游提取逻辑在运行时 PATH 下两步均找不到 ioreg，改用绝对路径时，第 0 步成功，第 1 步遇字段缺失产生 TypeError。已安装 CLI 版本探针无崩溃，未触发 O-5，无需试 user-client 变体。实际 `privacy.matrix` 字段、CLI 完整交互留待实现阶段验证。证据 `out/p1-1-exp/e2/results.json`，只记属性布尔值、状态和版本。
  - **E3 ⓪、②–⑤ 通过，① 部分失败，⑥ 失败并触发 O-6**。执行 `clang out/p1-1-exp/e3/probe.c -o out/p1-1-exp/e3/probe` 及 `python3 -B out/p1-1-exp/e3/run.py`。⓪ libc 的 master/slave 原子 `O_CLOEXEC` 均生效，`F_GETFD` 确认，无需回退。使用锁内 `ptsname`，并测得 `ptsname_r` 返回 0 同名。无 `process_group(0)` 时 `setsid` 和 `TIOCSCTTY` 成功，首领 PID、SID、PGID 一致。① sh 与 Python 均可回显和响应 Ctrl-C，前台作业退出，Python 收到 `KeyboardInterrupt`。sh 有基线选壳拒绝诊断，Python 3.15 pyrepl 受限后退回交互提示。现行 `target self` 下 shell 向后台子作业发 TERM 为 `EPERM=1`，替换为 `same-sandbox` 时返回 0，两个独立 sandbox 间的同类信号在对照中仍返回 `EPERM=1`。② 调整到 **119×41** 后收到 SIGWINCH 并读到新尺寸。③ 宿主以读写模式打开对照 tty，Box 打开同一外 tty 为 `EPERM=1`，自身 slave 与 `/dev/tty` 成功。④ `lsof -p` 核对独立 daemon 夹具在关 fd 后无残留，并发子会话未继承另一组 master/slave。⑤ 普通子进程 TERM 后消失，忽略 TERM 的子进程 KILL 后消失，另一次直接 KILL 两类均消失，均以 PID/start-time 核验。⑥ 双重 fork + setsid 的孙进程已重挂至 PID 1。用 Darwin SIGSTOP 冻结首领并以 `waitpid(WUNTRACED)` 确认后，`proc_listchildpids` 递归加 KILL 漏掉该身份，按独立记录补杀后消失。1.1c 待 Claude 裁决信号策略，O-6 待 Owner 裁决进程回收承诺。证据 `out/p1-1-exp/e3/results.json`。（r5 注：信号策略已按 E-35 裁决，O-6 已于 2026-11-27 获 Owner 批准。）
  - **E4 ①–③ 夹具通过**。执行 `python3 -B out/p1-1-exp/e4/run.py`。本机 `$TMPDIR` 含尾斜杠 **49 字节**。门户路径 / 同目录 `.sXXXXXX` 临时名预算（字节）为默认 `/var` **70 / 64**、规范化 `/private/var` **78 / 72**、LaunchAgent 8 字符用户及真实用户均 **73 / 67**、32 字符用户 **97 / 91**。C.1 的 72/96 应按实测预算修正为 73/97，结论仍低于 103。末尾保持规范门户文件名时，**103 字节**实 bind 成功，Seatbelt 内 Node、Python 从 `ATOMIUM_PORTAL_SOCKET` 连接并交换 NDJSON，**104 字节**由夹具在调用 bind 前拒绝。另一个较短 listener 上，规范路径、`/var/../..` 与 `/private/var/../../..` 形式在两种语言下均连接成功。实际 listener 位于仓库的 `out/` 内，真实 `/var/folders` bind 未做。证据 `out/p1-1-exp/e4/results.json`。
- 在 macOS 26.7.3 `25G342` arm64 原生环境执行 `pnpm run gen:protocol` 与 `TMPDIR=/tmp pnpm run ci:local`，均退出 0。格式检查、clippy `-D warnings`、协议同步、类型检查和构建全部通过。工作区执行 260 项 Rust、54 项 TS/JS、21 项 Python、9 项 Shell 检查及 1 项跨层 E2E，共 345 项。协议同步另执行 47 项绑定导出并确认零漂移。日志和计数见 `out/p1-1a-validation/r2/{ci-local.log,test-counts.json}`。
- `cargo run -p atomium-cli -- doctor --emit-evidence ./out/p1-1-doctor` 退出 0，七项必选探针全部通过。离线 socket 目标为 `canary`，宿主连接成功，Box 返回 `EPERM=1`。`192.0.2.1:80` 的宿主结果为 `connected`，Box 返回 `EPERM=1`。剪贴板宿主 Mach 查询返回 0，Box 返回 1100 且读取无内容。两份 JSON 产物通过本机实际硬件序列号和 UUID 的字面匹配、五类凭据形态、合成金丝雀及宿主 home 路径扫描，**零命中**。摘要含文件 SHA-256，见 `out/p1-1a-validation/r2/doctor-scan.json`。
- LaunchAgent 在独立临时 `HOME` 和 `umask 077` 下执行 `print`、`install --write`、`status`、`uninstall`，`plutil -lint` 退出 0。plist 含十个顶层字段、七个环境键，权限为 `0644`。stderr 列出本次继承的 `ATOMIUM_SOCKET`、`RUST_LOG`，并保留 cdhash 提示。新建 `LaunchAgents` 为 `0755`，已有组可写目录保留 `0775` 并警告。Atomium support 和 logs 为 `0700`。`RUST_LOG` 接受 `error`、`warn`、`info`，拒绝高详细度与模块过滤。plist 生成器和 daemon 均拒绝原文 96–103 B、规范形式 104–111 B 的路径，并指出超限的是规范形式。生成器接受原文 95 B、规范形式 103 B。未执行 `launchctl`。摘要见 `out/p1-1a-validation/r2/launchagent.json`。
- E-16 原生组件测试覆盖合法策略、非法策略与取消，三条路径均移除私有夹具。合法策略实测 11 ms。真实 daemon 中五次 Seatbelt `runs.start` 的策略装载预检均为 7 ms，五次运行均完成，daemon 日志的合成凭据金丝雀零命中。正式 spawn 失败回归确认返回 `-32000`、记录为 `Blocked`、只发出一条匹配原因的状态事件，租约、运行目录和代理监听均已回收。日志及摘要见 `out/p1-1a-validation/r2/{preflight-runtime.log,preflight-daemon.json,ci-local.log}`。
- E-31 使用真实 daemon 复验 `/var/folders`、`/tmp` 下的配置路径及规范路径四种组合，规范配置补测反向别名。十条控制 socket 记录及四条自建金丝雀记录的宿主连接全部成功，Box 全部返回 `EPERM=1`。live 报告记录控制 socket 与金丝雀。四种组合共通过十二个双锁冲突检查，原实例可达，异库冲突未创建第二个 DB。两类路径各验证一次实例退出后的并发启动，均仅一个竞争实例存活，两把锁的 inode 不变。摘要见 `out/p1-1a-validation/r2/{live,double-lock}.json`。
- daemon 自动生成七项均通过的启动缓存。指定 IOKit 复测仅刷新该项证据，全量缓存时间及其他项保持原值，未知 ID 返回 `-32602`。矩阵 11 项，终端 TCC、用户名及 ComputerName 为 `host_visible`，时区与语言为 `default_only`。LaunchAgent TCC 的 `unverified` 由单元测试覆盖。摘要见 `out/p1-1a-validation/r2/probe-cache.json`。
- 两个并发请求熔断八个忽略 `SIGTERM` 的运行。正常数据库端到端分别为 2049.50 ms（处理 8 个）与 2049.64 ms（处理 0 个），锁存写入成功，重启保留，可用 `panic_clear` 解除。持 SQLite 写锁时分别为 2890.28 ms 与 3298.13 ms，均如实返回 `latch_persisted=false`。处理八个运行的请求全部标记为 `CleanupUnverified`，运行读回一致。解锁后，每个运行恰好一条终止审计且租约全部释放。独立的 SQLite 锁延迟回归也验证了 RPC 在 5 秒内返回。摘要见 `out/p1-1a-validation/r2/{panic-busy-false,panic-busy-true}.json`。
  - **PR 1.1a 终审补修实测参数回填（`93b6b09`）**：为消除 CI 慢盘下 8 并发熔断 SQLite 抢锁与 `-wal`/`-shm` 权限硬化 `NotFound` TOCTOU，引入叶锁 `panic_finalize_gate` 串行化入库提交（队列等待预算 `1500 ms`、单次事务 `busy_timeout = 400 ms` ≤ 500 ms、遇外部写锁冷却 `200 ms` 让同波运行快速降级、`retry_cleanup` 首轮退避 `150 ms`）。说明：E-19 的「多个运行之间并发处理」覆盖进程组终止、管道排空与目录清理阶段；最后入库提交通过该叶锁串行化以防 8 路并发写入耗尽 `400 ms` 预算。`93b6b09` 本地全工作区 `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && TMPDIR=/tmp cargo test --workspace` 全数 **263** 项 Rust 测试通过（含新增 `concurrent_wal_open_close_does_not_fail_harden_toctou` 与 `eight_runs_with_busy_database_stay_within_five_seconds_and_recover`）。
- stdout/stderr 持续写入且后代继承写句柄时，熔断端到端为 2024.33 ms，产生一条日志截断及一条终止审计。清理全部通过，日志和审计的合成凭据金丝雀零命中。摘要见 `out/p1-1a-validation/r2/panic-pipes.json`。
- E5-a LaunchAgent 与 TCC 对照按 2026-11-30 A2 授权留待独立补证卡。E5-b 真实浏览器唤起单列 [A3]，待 Owner 实测。
- PR 1.1a（#8，`93b6b09`）CI Gate 运行链接（8/8 全部通过）：https://github.com/JadeSnow7/atomium-cli-prototype/actions/runs/46013618792/job/140556569848 ；PR 1.1b CI Gate 运行链接：`<pending>`


#### PR 1.1b 首轮本地实现验证（历史记录）

- macOS 26.7.3（`25G342`，arm64）原生环境。完整门禁退出 0，耗时 **56.80 s**。Rust 301 项、TS/JS 54 项、Python 21 项、Shell 检查 9 项、跨层 E2E 1 项均通过。协议同步额外导出 76 项绑定，零漂移。
- 离线 doctor 退出 0，**10/10** 必选探针通过，耗时 **4.56 s**。本会话金丝雀可连，外会话与符号链接金丝雀连接均返回 `EPERM=1`。两份 doctor JSON 扫描实际硬件标识、本机路径与凭据形态，零命中。
- 原生跨层 E2E 用时 **3627.82 ms**，其中双会话门户隔离、shim 和控制面往返用时 **1206.21 ms**。本会话 NDJSON 可用，外会话与真实控制 socket 的规范路径、`/var` 别名及 Box 临时目录中的符号链接都被 Seatbelt 拒绝。门户父目录可获取元数据且不可枚举。PATH 与 BROWSER 请求都进入 Ask，经控制面拒绝，并在订阅流收到裁决。
- 门户定向测试 **8/8** 通过，测试执行 **0.40 s**。四组 `opener_gate` 屏障场景按「取闸门前、事务提交后、最后读取后、spawn 后」计时，锁存分别用时 **68 / 23 / 17 / 17 μs**，场景端到端为 **2.568 / 6.890 / 5.864 / 4.133 ms**。独立夹具的熔断、两条连接 EOF 与 socket unlink 合计 **2.558 ms**。
- RB-6b/RB-9 夹具注入 8、15、16、28 字节合成凭据，覆盖运行中的 Vault 投影更新。SQLite、WAL、tracing、RunRecord、`events.push` 与待批视图逐字节扫描均为零命中。批准路径使用 mock opener。上游认证材料由夹具注入，当前网关上游接口接收 TCP 地址。
- 脱敏摘要在 `out/p1-1b-validation/summary.json` 和 `out/p1-1b-validation/doctor-scan.json`。RA-6 证据登记及 E5-b 的 LaunchAgent 浏览器唤起留待 Owner 流程。

#### PR 1.1b 阻断修复（2026-11-30）

`source_commit = 28ce14c31d2398f25abfc7da435348ad31d86f72`。本地分支 `fix/p1-1b-astra-ultra-closure` 基于 `main@0cc79c9` 合入 `feat/p1-1b-portal-url-open@d42f761`。`DEVELOPMENT-STATUS.md` 与该 main 基线逐字节一致。

| 回归项 | 修复前的失败证据 | 修复后的断言 |
| --- | --- | --- |
| Grant 消费截止点与余量 | 路由选中合成 Allow 后暂停。跨过截止点再恢复，未观察到 Ask | 到期、另一消费者已用完两种场景均进入 Ask，mock opener 调用 0 次，事务未改写余量和期限 |
| 控制面 `grants.create` | 旧实现触及夹具的 SQLite 写入拦截，返回 `-32000` | 40 个 Unix RPC 请求覆盖四种金丝雀长度、原始及一次百分号编码、五类 scope 字段。全部返回 `-32014 credential_in_grant`，每个请求一条原因码审计，Grant 数为 0。SQLite、WAL、事件流、tracing、RPC 响应均零命中 |
| `runs.start` 终态与写入失败 | 熔断后启动仍返回 Running。分别注入进程身份和状态写入故障，两次都返回成功 | 启动 RPC 实现返回与 `runs.get` 一致的已持久化终态。写入故障返回 `-32000`，进程身份已消失，清理已核验 |
| `allow_fragment` 兼容字段 | 显式 true 时触发自动允许 | 旧记录中的 true 对空 fragment 与非空 fragment 都转 Ask，无 fragment 的正向对照仍匹配 Allow |

首批 6 项测试先在合并基线上全部取得红灯。另在移除启动等待前验证了正常早退无法完成；随后在已持久化终态上持有独立 SQLite 写锁，捕获到多余启动写入导致的 `-32000`。最终提交的 7 项定向测试全部通过。进程用例使用本地开发后端，凭据用例使用运行时合成材料，宿主上游集合由夹具注入。

macOS 26.7.3（25G342，arm64）干净提交执行 `TMPDIR=/tmp pnpm run ci:local`，退出 0。Rust 工作区 340 项、TS/JS 54 项、Python 21 项、Shell 9 项和原生跨层 E2E 1 项通过。协议同步通过，包含 76 项绑定导出。执行 `TMPDIR=/tmp cargo run -p atomium-cli -- doctor --emit-evidence /tmp/p1-1b-doc-ev`，退出 0，10/10 探针通过，核对两份 JSON 后清理临时目录。本 worktree 的脱敏日志在 `out/p1-1b-closure/`，红灯对应 `red.log`、`early-red.log` 和 `terminal-read-red.log`，完整复跑对应 `code-28ce14c.log`。

Owner 于 2026-11-30 正式批准 A2 范围调整。E5-a（LaunchAgent 实机 TCC 对照）与 RA-6 的 `(os_build, atomiumd cdhash)` 证据登记允许后移至独立补证卡。当前 `privacy.matrix` 的 TCC 项在 `launch_agent` 为 `unverified`，在 `terminal` 和 `unknown` 为 `host_visible`，三个模式均有本地断言。E5-b 真实浏览器唤起单列 [A3]，尚待 Owner 执行。

---

### 5. 未验证部分与剩余限制

- **当前状态**（2026-11-30，按章程 §5.5 分开记录）：
  - **已合并（PR 1.1a）**：E1–E4 原生夹具实验、PR 1.1a 全量 CI Gate（`ubuntu-latest` + `macos-latest`，含 Linux 原生 `-32003` 与 dev 模式测试，8/8 通过 @ `93b6b09`）及 Claude + Gemini 双 R2 终审签字均已完成，合入 `main @ 34314360abda4f9c32e65ea27e8487076a291a59`。
  - **尚未验证 / 留待后续**：E5-a 与 RA-6 证据登记留待独立补证卡，配套失效行为随登记机制验证。E5-b 真实浏览器唤起待 Owner 执行 [A3]。PR 1.1b 本版本待 R2 独立复核与集成，PR 1.1c 待实现；工程演进项 I-6（将 E-16 策略预检下沉为 `RuntimeBackend` trait 方法，Phase 2 前）与 I-7（探针去 `python3` 依赖改用自带 probe helper，P1.2/分发前）。
- **O-6 既定剩余限制**（Owner 已于 2026-11-27 批准）：macOS L1 无法可靠捕获双重 fork 后调用 `setsid`、并已重挂到 PID 1 的孤儿孙进程（E3 ⑥）。对前台/后台进程组及 daemon 可追踪的后代，仍按 `(pid, 开始时间)` 独立核验 `processes_verified`；该项未通过或目录清理未通过，运行标为 `CleanupUnverified`。影响面（**推断，未实测**）：逃逸进程继承同一份 SBPL 约束；网关撤销后，它唯一放行的出网目标 `localhost:<proxy_port>` 不再有本运行的认证代理；但它可能继续读写授权的工作区副本，直至自行退出。彻底解决依赖 Phase 2 的 L3 VM。随 PR 1.1c 同步到文档（附录 G）。
- **O-8 之后的剩余风险**：守卫只能识别 daemon **已知**的凭据片段，也就是 Vault 投影材料和 `SecretRedactor` 中精确登记的值。Box 内自行生成或从别处获得的秘密无法识别。此外，规范 URL（已排除已知凭据）在 `/usr/bin/open` 存活期间（≤ 10 秒）仍然出现在它的 argv 中，同 UID 进程可以看到。
- **按设计保留的边界**（如实标注，不纳入 P1.1）：
  - L1 与宿主同 UID，宿主用户名在本机可见。需要跨 UID 时使用 L3。
  - `scutil --get ComputerName` 等系统服务查询，如果无法安全拦截，就在 `privacy.matrix` 中标为 `HostVisible`。
  - 同 UID 下的其他宿主进程仍然可以连接 `0600` 的控制面 socket，并调用 `portals.decide`。对端签名校验和 `PresenceProof` 分别在 Phase 1 后续和 Phase 3 落地。
  - PTY 实时字节流只作为显示通道，发给发起 attach 的可信控制端。它**不落盘、不做脱敏**，因为无法可靠地脱敏 TUI 字节流。在 `IsolatedFile` 模式下，Box 内持有投影凭据，CLI 自行打印凭据时会显示在用户自己的终端上。之后如果要录制会话，必须经过脱敏器，并另开任务。
  - `url.open` 只管第一跳。浏览器打开页面之后的跳转和登录交互由宿主浏览器负责，不在 Atomium 的控制范围内。
  - 在 L1 中，本机回环 OAuth 回调无法完成（见附录 B.6），留给 P1.2 实测，或另开 `port.expose` 任务。
- **依赖实验结果才能确定的限制**：
  - IOKit 拦截：E2 夹具通过，O-5 **未触发**。实际 `privacy.matrix` 字段待 1.1a 实现后验证。
  - `setsid` 孙进程逃逸：E3 ⑥ 已证实，O-6 **已批准**，见上方「O-6 既定剩余限制」。
  - LaunchAgent 模式下 daemon 失去对 TCC 受保护目录的访问：仍待 E5（Owner A3）→ O-7。

---

## 附加信息

### 附录 A：协议增量骨架（v1.2 → v1.3，全部向后兼容）

**兼容规则**（适用于 A.1–A.3）：
- 只新增方法、类型和可选字段，不删除、不重命名，也不改变既有语义。
- 所有新增的请求结构体都加 `#[serde(deny_unknown_fields)]`。
- 新增 ID 前缀 `preq-`（门户请求，UUIDv7），其余沿用现有前缀。
- 安全相关字段默认取最严格的值（protocol-v2 §9.4）。
- **新增的 `TaskEventPayload` 变体**：严格反序列化的旧客户端遇到未知 `type` 会失败。因此 **1.1a 先让 `atomium-cli` 和 `@atomium/client` 容忍并跳过未知事件 `type`**，1.1b 和 1.1c 才引入新变体（见 O-1）。
- 新增的方法要登记到 `daemon.capabilities.methods`。

#### A.1 PR 1.1a（控制面只读与熔断）

```text
// daemon.capabilities  {} → DaemonCapabilities
struct DaemonCapabilities {
  protocol_version: String,               // "1.3"
  daemon_version: String,
  launch_mode: LaunchMode,                // 启发式检测（ppid==1 且 XPC_SERVICE_NAME==Label），见 E5
  backend: CapabilitiesReport,            // 复用 v1.2 结构
  methods: Vec<String>, deprecated: Vec<String>,   // deprecated 至少含 "subscriptions.activate"
  portals: Vec<PortalKind>,               // 1.1a 为空；1.1b 起为 ["url.open"]
  panic_latched: bool,
  probe_cache: Option<ProbeCacheInfo>,
}
enum LaunchMode { LaunchAgent, Terminal, Unknown }
struct ProbeCacheInfo { os_build: String, sbpl_template_digest: String, probed_at_ms: i64, all_mandatory_passed: bool }

// 既有结构的可选增量
CapabilitiesReport += { os_build: Option<String>, sbpl_template_digest: Option<String> }
ProbeEvidence      += { mandatory: Option<bool>, evidence_at_ms: Option<i64> }

// privacy.matrix  {} → PrivacyMatrix
enum PrivacyStatus { Enforced, DefaultOnly, HostVisible, Unverified }
struct PrivacyItem { item_id: String, status: PrivacyStatus, probe_id: Option<String>, evidence_at_ms: Option<i64>, note: String }
struct PrivacyMatrix { items: Vec<PrivacyItem>, os_build: String, launch_mode: LaunchMode, evaluated_at_ms: i64 }
// 首批 item_id：host_files, keychain, tcc, clipboard, hostname_model, serial_uuid_iokit,
//               computer_name_scutil, network_lan_localhost, location, host_username, timezone_lang

// privacy.probe  PrivacyProbeRequest → PrivacyProbeResult（强制重跑并刷新缓存）
struct PrivacyProbeRequest { probe_ids: Option<Vec<String>> }   // None 表示全量；未知 id 返回 -32602
struct PrivacyProbeResult  { report: CapabilitiesReport, evidence: Vec<ProbeEvidence>, all_mandatory_passed: bool, probed_at_ms: i64 }

// daemon.panic  DaemonPanicRequest → DaemonPanicResult（幂等）
struct DaemonPanicRequest { reason: Option<String> }            // ≤ 256 字节，入库前经 redact
struct DaemonPanicResult  { latched: bool, latch_persisted: bool, stopped_runs: Vec<String>, revoked_grants: u32,
                            closed_portal_connections: u32, cleanup_unverified: Vec<String>, elapsed_ms: i64 }
                            // stopped_runs / 计数 / elapsed_ms 只反映本次调用；幂等比较规则见 E-19
                            // latch_persisted=false：内存锁存已生效、收尾照常执行，但持久化未成功（重复调用会重试）
// daemon.panic_clear  {} → { cleared: bool }
```

1.1a **不新增事件变体**。熔断沿用每个运行的 `StatusChanged{Stopped, reason: "daemon_panic"}`；探针失败通过 `-32003` 的 `data` 返回，不写事件（这时还没有 `run_id`）。

#### A.2 PR 1.1b（会话身份、Grant、门户）

```text
RunRecord += { session_id: Option<String> }    // P1.1 中 session 与 run 一一对应
TaskEvent += { session_id: Option<String> }    // 信封仍然以 run_id 为主键，见附录 E-2

enum PortalKind { #[serde(rename = "url.open")] UrlOpen }      // 后续插件追加变体
enum GrantMode  { Allow, Ask, Deny }
#[serde(tag = "portal")]
enum GrantScope { #[serde(rename = "url.open")] UrlOpen { host: String, path_prefix: String, query: UrlQueryPolicy } }
struct UrlQueryPolicy { allowed_keys: Vec<String>, pinned: Vec<QueryPin>, allow_fragment: bool /* 默认 false；保留线格式，带 fragment 一律不自动放行 */ }
struct QueryPin { key: String, value: String }  // 只允许固定公开参数（如 client_id、response_type）
                                                // 键名命中 code/state/token/code_challenge/nonce/*secret*/*password*
                                                // 时返回 -32602
enum GrantOrigin { Template { template_id: String, catalog_version: String }, User }
struct Grant {
  grant_id: String,                    // grant-<UUIDv7>
  session_id: Option<String>,          // P1.1 中必须填；None（全局或 Box 级）一律返回 -32602
  portal: PortalKind, scope: GrantScope, mode: GrantMode, origin: GrantOrigin,
  expires_at_ms: Option<i64>, uses_left: Option<u32>,
  #[serde(default = "true")] requires_presence: bool,   // url.open 在 P1.1 由服务端显式置 false，见附录 E-7
  created_at_ms: i64, revoked_at_ms: Option<i64>,
}
// 审计安全的 URL 视图（唯一允许落盘的 URL 形态）
struct UrlTarget { scheme: String, host: String, port: u16, path_redacted: String, url_digest: String,
                   query_key_count: u32, has_fragment: bool }
```

| 通道 | 方法 | 参数 → 结果 | 关键约束 |
| --- | --- | --- | --- |
| 门户面 | `portals.grants_self` | `{}` → `{session_id, grants: GrantSelfView[]}` | `GrantSelfView` 只含 `{grant_id, portal, mode, host, path_prefix, uses_left, expires_at_ms}` |
| 门户面 | `portals.invoke` | `PortalInvokeRequest{action: PortalAction, reason?}` → `PortalInvokeResult{request_id, outcome: opened\|denied\|timeout, decided_by}` | `PortalAction` 为邻接标签 `{portal: "url.open", params: {url}}`；`reason` ≤ 200 字节，在 UI 中标为“Box 自述（不可信）”；调用会阻塞，最长等于 Ask 超时 |
| 控制面 | `grants.list` | `{session_id?}` → `{grants}` | |
| 控制面 | `grants.create` | `GrantCreateRequest{session_id, portal, scope, mode, expires_at_ms?, uses_left?}` → `Grant` | `Allow` 必须满足 `uses_left ∈ 1..=5` 且 `expires_at_ms ≤ min(now+1h, 会话结束)`；host 必须是精确的小写 ASCII 域名，不能含 `*`、不能是 IP、不能是 `xn--` 标签；熔断锁存期间返回 `-32002` |
| 控制面 | `grants.revoke` | `{grant_id}` → `{revoked, grant}` | 幂等；在途连接的后续调用立即被拒 |
| 控制面 | `portals.pending` | `{session_id?}` → `{requests: PortalPendingView[]}` | 只存在内存中；`PortalPendingView = UrlTarget + {request_id, session_id, query_preview, reason_untrusted, requested_at_ms, expires_at_ms}` |
| 控制面 | `portals.decide` | `PortalDecideRequest{request_id, decision: allow_once\|deny}` → `{request_id, decision, opened}` | P1.1 不提供“记住此决定”，这属于新需求 |

**新增事件**（存储随频控有上界）：

```text
PortalRequested { request_id, session_id, portal, target: UrlTarget, route: auto_allow | ask | deny, grant_id: Option<String> }
PortalDecided   { request_id, decision: auto_allowed | allowed | denied | ask_timeout | revoked | rate_limited,
                  decided_by: template | grant | control_plane | timeout | panic | policy, opened: bool }
GrantChanged    { grant_id, session_id, change: created | revoked | exhausted | expired, uses_left: Option<u32> }
```

非法 URL 只记 `PolicyDenied{category: "portal_invalid_url", detail: <原因码>}`，不生成 `PortalRequested`。

**错误码**：沿用 protocol-v2 §7：
- `-32602`：参数非法。
- `-32014`：策略拒绝。`data.kind` 取 `policy_denied`、`rate_limited`、`credential_in_url` 或 `credential_in_grant`（O-8）。控制面创建 Grant 前检查 scope 所有字符串字段的原始与一次百分号解码形态，命中只记 `portal_credential_in_grant` 和原因码。
- `-32015`：显式撤销的 Allow 命中时 `data.kind = "grant_revoked"`，见 E-23。消费事务内复核发现自然到期或次数用尽时转 Ask。
- `-32004`：请求已不存在。
- `-32003`：门户无法安全建立。`data.kind` 取 `portal_path_too_long` 或 `portal_dir_insecure`。
- `-32002`：熔断锁存（`panic_latched`）。

`data.kind` 只是字符串取值，新增取值不改变 `atomium-protocol` 中的类型。

#### A.3 PR 1.1c（交互式会话）

```text
enum SessionKind  { Task, Terminal }          // Desktop 留到后续
enum SessionState { Starting, Running, Detached, Stopping, Stopped, Failed }
struct PtySize { cols: u16, rows: u16 }       // 取值 1..=1000
struct SessionRecord { session_id, run_id, profile_id, workspace_id: Option<String>, kind, state,
                       pty: Option<PtySize>, attached: bool, exit_code: Option<i32>, created_at_ms, updated_at_ms }
                       // box_id / harness_id / recipe_id / role / budget 留待后续，以可选字段追加
#[serde(deny_unknown_fields)]
struct SessionStartRequest {               // 线格式完全扁平；Serde 不支持 flatten + deny_unknown_fields，故显式列出同构字段（E-27）
  profile_id: String, program: String,
  #[serde(default)] args: Vec<String>, #[serde(default)] env: HashMap<String, String>,
  #[serde(default)] workspace_id: Option<String>, upstream_proxy_addr: Option<String>,
  #[serde(default)] allowed_egress_hosts: Vec<String>, timeout_ms: Option<i64>,
  pty: PtySize,                            // 必填，缺失返回 -32602
}
// daemon 侧：SessionStartRequest → (RunStartRequest, PtySize)，再走同一个（提取复用的）validate_run_request_security
// RunStartRequest 本身不加 deny_unknown_fields，保持 v1.2 runs.start 的反序列化行为不变
```

| 方法 | 参数 → 结果 | 说明 |
| --- | --- | --- |
| `sessions.start` | `SessionStartRequest` → `SessionRecord` | 与 `runs.start` 相同的 6 步生命周期，第 6 步改为 PTY spawn |
| `sessions.list` / `get` | `{}` / `{session_id}` → `{sessions}` / `SessionRecord` | `runs.start` 创建的运行以 `kind = task` 出现在列表中 |
| `sessions.attach` | `{session_id, after_offset?, takeover?: false}` → `{attach_id, replay_from_offset, pty}` | 之后**只在这条连接上**推送附录 C.3 的会话流通知 |
| `sessions.input` | `{session_id, data_b64}` → `{accepted_bytes}` | 只接受来自 attach 连接的输入；单帧解码后 ≤ 64 KiB；**从不记录** |
| `sessions.resize` | `{session_id, cols, rows}` → `{pty}` | 只接受来自 attach 连接的请求 |
| `sessions.detach` | `{session_id}` → `{detached}` | |
| `sessions.stop` | `{session_id, reason?}` → `SessionRecord` | 收尾顺序同 RC-1 |

新增事件：`SessionStateChanged{session_id, state, reason}`。会话结束时追加一条 `LogLine{stream: "atomium", line: "pty summary: bytes_in=…, bytes_out=…"}`，不新增变体。

---

### 附录 B：首期 `url.open` 方案（对初步思路的审查结论）

#### B.1 输入守卫（不可绕过，任何模板或 Grant 都不能放宽）

1. **按原始字节预检**：
   - 长度 ≤ 4096 字节。
   - 必须以小写字面量 `https://` 开头。
   - 不含 0x00–0x1F、0x7F、空格和 `\`，也不含任何非 ASCII 字节（合规客户端会做百分号编码，因此 IDN 只能以 `xn--` 形式出现）。
   - **原始 authority 与 path 预检**（E-24，在调用 `url` 2.5.9 之前执行）。原因：解析器会省略空 userinfo、折叠点段和编码点段（`src/parser.rs:860–931,1300–1326`，Codex 核对），解析之后就看不到这些特征了。
     - 原始 authority 是 `https://` 之后、到第一个 `/`、`?` 或 `#` 为止的子串。其中只要出现 `@` 就**硬拒绝**（`userinfo`），包括空 userinfo。
     - 原始 path 是 authority 之后、到第一个 `?` 或 `#` 为止的子串，按 `/` 切成片段：
       - 某段整段等于 `.` 或 `..`，或者大小写不敏感地整段等于 `%2e`、`.%2e`、`%2e.`、`%2e%2e`：**硬拒绝**（`dot_segment`）。
       - 某段内部含 `%2e`、`%2f` 或 `%5c`（大小写不敏感）：给该请求打上 `raw_path_encoded` 标记。带这个标记的请求**永不自动放行**，只能降级为 Ask（B.2）。
2. **用 WHATWG 解析器解析**（`url` crate）后，必须同时满足：
   - `scheme == "https"`。
   - `username` 与 `password` 都为空。
   - `host` 是 `Domain`：拒绝 `Ipv4` 和 `Ipv6`。解析器会把十进制、八进制、十六进制等数字形式统一归一成 `Ipv4`，所以这些形式也被一并拒绝。
   - 域名至少有 2 个标签，不以 `.` 结尾，且不是 `localhost`。
   - `port_or_known_default() == 443`。
   - 解析失败时只记原因码。**绝不**用 `Display` 或 `Debug` 输出原始输入，也不输出带输入的 `ParseError` 上下文。
3. **已知凭据红线守卫**（O-8，Owner A2 已批准）。这一步属于硬性守卫，在第 2 步之后、在任何匹配、Ask 入队或唤起 `/usr/bin/open -u` 之前执行：
   - **检查对象**：原始输入、规范 URL，以及规范 URL 经一次百分号解码后的形式。
   - **比对来源**：daemon 已知的凭据片段，包括本会话 `SecretRedactor` 中精确登记的值（来自当前会话投影的 Vault 凭据材料，含回写后的新 token），以及 daemon 全局已知的上游代理认证材料。只比对长度 ≥ 8 字节的片段，避免短值误报。
   - **8–15 字节覆盖**（E-34，r5）：现有 `SecretRedactor::add_secret_bytes` 只登记 ≥ 16 字节的值和片段（`crates/atomiumd/src/redact.rs:87–101`），8–15 字节的已知凭据（例如短的上游代理口令）会被漏掉。因此守卫**不得**只依赖 `SecretRedactor` 已登记的片段，要从同一批来源单独维护一个 ≥ 8 字节的已知片段集合（同样包含 JSON 叶子值和 base64 携带形态）。这个集合只存在于内存中，不序列化，不进入 `Debug` 输出。全局日志脱敏的 16 字节阈值**不变**。
   - **守卫前刷新**（E-34，r5）：每次执行这一步之前，先对本会话的 `RunLogRedactor` 调用 `refresh`，读取受限 `IsolatedFile` 投影的最新内容，并据此更新已知片段集合，再进行比对。这样，静默会话或 PTY 会话中 CLI 自行刷新、回写到投影文件的新 token，也在比对范围内。`refresh` 失败，或会话已被置为 `digest_only`（投影值未通过长度校验，无法证明集合完整）时，按 fail-closed 拒绝：返回 `-32014`（`policy_denied`），不打开，审计只记原因码。
   - **命中时**：立即拒绝，返回 `-32014`（`data.kind = "credential_in_url"`）。不进入 Ask 队列，内存中也不保留这个 URL。只记 `PolicyDenied{category: "portal_credential_in_url"}`，不含 URL。
   - **不触发拒绝的情况**：只命中 `SecretRedactor` 的**模式规则**，但不是已知片段（例如 OAuth `state`、`code_challenge` 这类高熵值），不触发这条守卫，只在审计中脱敏。
   - **效果**：从源头保证已知明文凭据不会进入宿主进程的命令行参数（product-spec §2、章程 §3 第 2 条）。剩余风险见 §5。
4. **只处理规范化后的结果**：匹配、审计摘要和传给 `open` 的参数，**全部使用解析后重新序列化的规范 URL**（`Url::as_str()`），避免校验器和 LaunchServices 对同一字符串解析结果不同。
5. **宿主唤起方式**：
   - 由 daemon 在宿主侧以 `Command::new("/usr/bin/open").args(["-u", canonical])` 直接传 argv。`-u` 强制按 URL 处理，即使字符串也能匹配到文件路径（已核对本机 `man open`）。
   - 清空环境变量，stdin 置为 null，超时 10 秒，**绝不经过 shell**。
   - opener 是可注入的 trait，CI 中只用 mock。RB-10 在跨平台可构建的「命令规格」层断言 argv、环境、stdin 和时限，mock 只消费这个规格。
   - `open` 本身是独立进程，不与 Vault 共享地址空间，满足架构 §5.2 第 4 条“进程外最小权限”。
6. **授权线性化**（E-22，替代 r3 中「单个 SQLite 事务」的写法）：采用「短 SQLite 写事务 + 显式串行化的 opener 启动闸门」。
   - **opener 启动闸门**：daemon 全局只有一个 `opener_gate` 互斥锁。持有闸门时依次做三件事：
     1. 在一个**短写事务**中校验：会话仍处于 `Running`；熔断未锁存（这里的检查只用于提前退出，panic 的胜负以下面的「最后读取」为准）；自动放行路径下 Grant 仍然有效，并扣减 `uses_left`；或者 Ask 路径下，该请求的一次性许可仍为「已批准、未消费」，然后把它标为已消费。
     2. 提交事务。
     3. 对内存熔断锁存做**最后一次** `SeqCst` 读取；未锁存才启动 opener 进程（只是 spawn）。

     做完这三件事就释放闸门。**opener 最多 10 秒的执行和退出等待都在闸门和事务之外进行。**
   - **撤销方也走闸门**：`grants.revoke`、`sessions.stop`、`runs.cancel` 和 `daemon.panic` 都要先取得同一个闸门，再写入失效状态。对 `grants.revoke`、`sessions.stop` 和 `runs.cancel` 来说，谁先取得闸门，谁就赢：撤销方先赢时，opener 不会启动；opener 先赢时，计为「已打开」。浏览器已经打开的页面无法撤回，这一点如实记录。
   - **`daemon.panic` 的唯一线性化点**（E-33，r5，取代 r4 中「熔断的内存锁存在取闸门之前就已生效，因此谁先取得闸门谁赢」的写法）：`daemon.panic` 在 `spawn_gate` 内设置内存锁存（`SeqCst` 原子写），快照后释放 `spawn_gate`，再去取 `opener_gate`（锁序见 C.5）。因此锁存可能在 opener 持有闸门期间生效。规定：**opener 持有闸门、事务提交之后、spawn 之前对锁存的最后一次读取，是 panic 与 opener 之间唯一的线性化点**。
     - 这次读取看到已锁存：不 spawn，opener 调用次数为 0，请求以 `PortalDecided{decision: denied, decided_by: panic, opened: false}` 结束。已提交的 `uses_left` 扣减或一次性许可消费不回滚，因为熔断随后会撤销该会话的全部 Grant，不存在复用。
     - 这次读取看到未锁存：spawn，计为「已打开」（`opened: true`），即使 panic 在 spawn 之后、闸门释放之前设置了锁存。panic 随后取得闸门时，这个请求已经结束，不再处理。
     - panic 在 opener 取得闸门**之前**就已设置锁存时，第 1 步的提前检查或最后读取必然看到锁存，结果同样是不 spawn。
     - `grants.revoke`、`sessions.stop`、`runs.cancel` 没有闸门之外的提前状态，仍以取得闸门的先后为准。
   - **120 秒 Ask 等待不持有事务，也不持有闸门。**
   - 已接入的门户连接和待批请求都由会话持有，停止时可以取消（RB-5）。

#### B.2 匹配规则（模板和用户 Grant 共用）

- **主机**：大小写归一后精确相等。禁止通配符，也不做子域继承。
- **路径**：对规范化路径按**段边界**做前缀匹配（`/oauth/` 不能匹配 `/oauthx`）。路径中含 `%2f`、`%5c`、`%2e` 时，一律不自动放行。
- **query**：出现的键必须全部在 `allowed_keys` 中，`pinned` 中的键必须存在且值完全相等。重复键视为不匹配。
- **fragment**：带 fragment 的 URL 转 Ask，包括存量与新建 Grant 显式设置 `allow_fragment = true` 的情况。
- 只要有一条不满足，结果都是**降级为 Ask**，不会变成拒绝。只有 B.1 的硬性守卫失败才是拒绝。
- **多条 Grant 的优先级**（E-22）：同一个请求可能命中本会话的多条 Grant，按以下顺序处理：
  1. 有效的 `Deny`：拒绝，返回 `-32014`（`policy_denied`）。
  2. 有效且 `uses_left > 0` 的 `Allow`：自动放行。如果有多条，取 `expires_at_ms` 最早的一条，相同时取 `grant_id` 字典序最小的一条。
  3. 被**显式 `revoke`** 的 **`Allow` Grant**（r5 限定，E-32）：返回 `-32015`（`grant_revoked`），不进入 Ask，避免撤销后立刻被同一目标反复请求（E-23）。被显式撤销的 `Deny` 或 `Ask` Grant **不留撤销墓碑**，直接退出匹配：请求按其余有效规则处理，没有其他命中时进入 Ask。否则撤销一条 `Deny` 反而会让该目标被永久以 `-32015` 拒绝，违背撤销的本意。
  4. 其他情况进入 Ask：命中的是 `Ask` Grant、`Allow` 已自然耗尽或到期、带 `raw_path_encoded` 标记，或者没有命中任何 Grant。
- **自然耗尽或到期**（B.3、RB-7）与**显式撤销 `Allow`** 的处理不同：前者降级为 Ask，后者返回 `-32015`。

#### B.3 按 `agent_kind` 和会话签发的默认 Grant 模板

- `agent_kind` 来自控制面写入的 Profile，Box 不能自报。模板在 `runs.start` 或 `sessions.start` 时实例化为**本会话的** `Grant`（`origin = Template`），会话结束时随之失效。
- 默认参数：`mode = Allow`，`uses_left = 3`，`expires_at_ms = 会话启动 + 15 分钟`。耗尽或过期后自动降级为 Ask。
- **只有 `CredentialSpec::OauthSnapshot` 类型的 Profile 才实例化 OAuth 模板**。API Key 和 ADC 类型的 Profile 不签发。

| `agent_kind` × 认证模式 | 模板（P1.1b 交付形态） | 待 P1.2 实测登记的内容 |
| --- | --- | --- |
| `codex` × 个人 OAuth | 主机精确为 `auth.openai.com`；路径前缀、`allowed_keys`、`pinned` **待实测**；初步候选为 `/oauth/`（授权端点）或设备码验证页路径（**推断，未验证**）；禁止 `*.openai.com` | 第一跳的完整 host 与 path，query 键集合，可以固定的公开参数（`client_id`、`response_type`），以及 `redirect_uri` 的形态（回环还是厂商托管页） |
| `antigravity` / `agy` × 个人 OAuth | 主机精确为 `accounts.google.com`；路径前缀 `/o/oauth2/`（同时覆盖 `/o/oauth2/auth` 和 `/o/oauth2/v2/auth`，**待实测**）；禁止 `*.google.com` | 同上；另外要确认 `agy` 是否有不依赖回环回调的登录方式 |
| `claude-code` × API Key | **不签发**，全部走 Ask | 将来接入个人 OAuth 时另行评估 |
| 其他所有情况 | 不签发，全部走 Ask | |

**对初步思路的关键修正：只限定主机和路径还不够。** 如果 Box 内的 CLI 已被攻陷，它可以在白名单主机和路径下，打开一个使用**攻击者自己 `client_id` 和 `redirect_uri`** 的授权链接（OAuth 授权钓鱼）。用户在宿主浏览器中点击“允许”后，等于把自己的账号授权给了攻击者的应用，而且这条授权链接本身是由白名单自动放行的。因此，自动放行的模板**必须固定 `client_id`**（取自应用画像目录中官方 CLI 的公开 client_id，不是凭据），还要固定 `response_type` 并列出 query 键白名单；若模板允许 `redirect_uri` 或 `scope`，`redirect_uri` 必须固定为精确的官方 HTTPS URI（严禁未固定或回环地址），`scope` 必须固定或按严格子集白名单校验，防止同 `client_id` 下的权限升级。缺少这些信息的模板**不得启用**，这正是 O-2 推荐方案 A 的依据。

#### B.4 Ask 流程与频控

- 命中 Ask 的请求只保存在 daemon **内存**中，包括完整的规范 URL，用于在批准后打开。完整 URL 绝不落盘。daemon 重启后，所有待批请求视为拒绝。
- `portals.invoke` 会阻塞等待裁决，**超时 120 秒**后记为 `ask_timeout`，不会打开。120 秒从入队开始计时，到裁决被处理为止，**不包含** opener 最多 10 秒的执行时间。
- **Ask 一次允许不需要预先存在 Grant**：`portals.decide(allow_once)` 只能由控制面人工发起。它在该待批请求上设置一个**一次性的内存许可**，不创建 Grant，也不扣减任何 `uses_left`。之后按 B.1 第 6 步经过闸门消费这个许可。
- 同一会话最多同时有 **2 个**待批请求；规范 URL 摘要相同的请求合并为一个。
- 每个会话的令牌桶：10 秒内最多 3 次调用，会话生命周期内最多 20 次。超出返回 `-32014`（`rate_limited`）。这样可以防止靠大量请求造成审批疲劳，也限制了事件表的增长。
- 控制面看到的待批视图 `query_preview`：只有公开的 OAuth 参数（`client_id`、`redirect_uri`、`response_type`、`scope`）显示值。这些值由 Box 控制，所以同样**不得绕过** `SecretRedactor`、B.5 的高熵检测器和单值 256 字节的上限。如果值与模板或 Grant 的 pin 完全相等，就显示目录中可信的 pin 值；**非公开键的键名本身也不原样透出**，仅输出 `other_keys_count` 或 `<key_sha256_12>=<val_sha256_12>`。这样用户能看清授权回调指向哪里，又不会在控制面日志/UI 中泄露 `state`、`code_challenge` 或高熵键名（与 RB-9 口径一致）。
- 自动放行同样会发出 `PortalRequested` 和 `PortalDecided`。CLI 和面板应当提示“已为会话 X 打开 `auth.openai.com/…`”，保证用户知情。

#### B.5 审计脱敏（对初步思路的补充）

初步思路是落盘时保留 `scheme://host/path`。这里需要补充：**路径和主机标签本身也可能被 Box 用来携带秘密**，例如 `/oauth/<token>` 或 `<secret>.example.com`；query 的**键名**同样可以携带秘密。所以：

- 允许落盘的 URL 形态**只有** `UrlTarget`：
  - `path_redacted` 先经过 `redact.rs` 的精确和模式脱敏，再经过下面的**专用高熵检测器**；总长截断到 256 字节。
  - 主机标签使用相同的检测器处理。
  - query 只记录 `query_key_count`，fragment 只记录 `has_fragment`。
  - `url_digest = sha256(规范化 URL)`。
- **专用高熵检测器**（E-25）。它**不依赖**现有通用 base64 正则的 40 字符起点，单独实现，并配有独立的金丝雀测试。
  - **切分**：路径段按 `/` 切，主机标签按 `.` 切，`reason` 和 `query_preview` 的值按不属于 `[A-Za-z0-9+/=_%-]` 的字符切成 token。
  - **两种形态都检测**：每个 token 先按原样检测一次，再在百分号解码一次后检测一次。
  - **判定规则**：满足以下任一条件，就把整个 token 替换为 `<seg:sha256:前12位hex>`：
    - 长度 ≥ 24 字节，并且 ① 符合 `[0-9a-fA-F]{24,}`、`[A-Za-z0-9+/]{24,}={0,2}` 或 `[A-Za-z0-9_-]{24,}` 之一，且至少含两类字符（小写、大写、数字、符号）；或 ② 按字符计算的 Shannon 熵 ≥ 3.5 bit/字符。
    - 命中 `SecretRedactor` 中精确登记的已知秘密，不论长度。
  - **误报**：误报只影响审计中显示的可读性，可以接受。
- `reason` 经过 `SecretRedactor` 和上面的检测器后再入库，并截断到 200 字节。tracing 日志只输出 `reason` 的长度和摘要。
- tracing 日志使用同一个 `UrlTarget` 的 `Display` 实现。代码评审时需要确认：不存在对原始 URL 的 `Debug` 或 `Display` 输出路径。
- 手工实测时只能打开 `https://example.com/` 这类无副作用的地址。真实厂商登录属于 P1.2，并且需要 Owner 交互式确认身份（A3）。

#### B.6 OAuth 本地回调边界（P1.1b 与 P1.2 的职责切分）

**事实**（来自 `2e67aa1` 的 SBPL 代码）：L1 策略中 `(deny network*)` 之后，只有出站 `localhost:<proxy_port>` 被重新放行。Box 内进程不能 `bind` 或 `listen` 任何 TCP 端口，宿主侧的浏览器也无法连回 Box。另外，macOS 的 L1 与宿主共享同一个网络栈、没有网络命名空间。所以即便放开 bind，监听的回环端口也会对宿主上所有同 UID 进程和其他会话可达，这在语义上已经等同于 `port.expose`。

| 登录方式 | 在 L1 下能否完成 | 归属 |
| --- | --- | --- |
| **宿主侧登录 + `subscriptions.capture` + `IsolatedFile` 投影**（v1.2 已实现，已实测两个 `agy` 订阅并行不串号） | 能。Box 内不发生登录 | **P1.2 中 Codex 与 `agy` 个人 OAuth 的推荐基线**，不依赖 `url.open` |
| 设备码流程（RFC 8628）：CLI 显示验证地址和用户码，再经网关轮询 token 端点 | 理论上能：`url.open` 只负责打开验证页，轮询经网关出网 | `url.open` 只负责第一跳（P1.1b）；CLI 是否支持这种方式、端点是否已列入网关白名单，属于 **P1.2 实测**（推断，未验证） |
| 授权页显示授权码，由用户粘贴回 CLI | 能：`url.open` 加 PTY 输入即可 | P1.1b 加 P1.1c 提供能力，P1.2 实测具体 CLI |
| 回环重定向（RFC 8252 §7.3，`redirect_uri = http://127.0.0.1:<port>/…`） | **不能**：Box 无法监听，宿主浏览器也无法回连；固定端口在多会话之间还会冲突（例如若 Codex 使用固定回调端口，**推断，待实测**） | **不属于 P1.1b**。需要另开 `port.expose`，或开一个由宿主监听、经门户转交给 Box 的“回调中继”任务，属于 A2（新增权限类别），见 O-3 |

**额外风险说明**：如果回环重定向的授权链接经过 `url.open` 被打开，而宿主上同时有其他进程监听同一个回环端口（例如宿主上直接运行的同款 CLI，或恶意进程），授权码可能被这个宿主进程截获。这也是模板不允许 `redirect_uri` 为回环地址、在 P1.1 中只服务于设备码页和授权码粘贴流程的原因之一。

#### B.7 Box 侧调用入口

- daemon 在会话环境中注入 `ATOMIUM_PORTAL_SOCKET=<规范化绝对路径>`。这个变量属于保留的 `ATOMIUM_*`，调用方不能覆盖。
- **`BROWSER` 归服务端所有**（E-26）：把 `BROWSER` 加入 `session_engine.rs::caller_env_key_allowed` 的保留键名单。调用方在 `env` 中传入 `BROWSER` 时，返回 `-32602`，与现有其他保留键的处理一致。daemon 自己注入 `BROWSER=<shim 目录>/atomium-portal-open`。
- **装配方式**（E-26）：
  - `atomium-portal` 是 `atomium-cli` crate 中的第二个 `[[bin]]`。它只包含门户客户端代码，不包含任何控制面客户端代码。
  - 在 `crates/atomium-cli/Cargo.toml` 的 `[package]` 中显式设置 `default-run = "atomium-cli"`，保证 `cargo run -p atomium-cli -- …`（包括 `doctor` 和 `daemon --socket`）的默认入口不变。CI 回归这两条命令。
  - daemon 启动时，在 `current_exe()` 的同级目录中定位 `atomium-portal`，并对路径做规范化。找不到时，`daemon.capabilities.portals` 为空并附说明，会话中不注入 shim，也不注入 `BROWSER`。
  - shim 目录是 daemon 私有的 `<runs_dir>/shim/`（`0700`，属主为 daemon 的 UID）。Box 与 daemon 同 UID，所以「Box 不可写」靠 SBPL 保证：只放行读取和执行，不放行写入。目录中有 `open`、`xdg-open`、`atomium-portal-open` 三个符号链接，都指向 `atomium-portal` 的规范化绝对路径。daemon 每次启动时重建这个目录，重建前先 `lstat` 核验，拒绝预置的异常节点。**重建必须在取得 E-20 的两把单实例锁之后执行**（E-34，r5；见 C.4 启动顺序），防止第二个实例在锁冲突退出之前，就改写第一个实例正在使用的 shim。
  - `atomium-portal` 按 `argv[0]` 的 basename 分派：`open`、`xdg-open`、`atomium-portal-open` 进入 shim 模式，`atomium-portal` 进入子命令模式。
  - shim 目录放到 `PATH` 最前。
- `open` / `xdg-open` shim 仅接受单个 `https://` URL（或 `-u` / `--` 引导的单个 URL），显式拒绝 `-a`、`-b`、`-e`、`-t`、`-R` 等非 URL 选项及本地文件路径，防止诱导宿主机按应用或路径语义解析。
- **`extra_read_paths` 放行**：shim 目录的精确路径和 `atomium-portal` 二进制的规范化路径，在 SBPL 中获得 `file-read*` 和 `process-exec`，不放行其他内容。符号链接要分别放行链接本身和它的目标，E1 中顺带验证。
- 各 CLI 实际怎样打开浏览器，在 P1.2 中逐一实测登记，P1.1 不承诺兼容性。例如：Node 的 `open` 包经 PATH 调用 `open`；Rust 的 `webbrowser` crate 在 macOS 上可能直接调用 LaunchServices，绕过 shim（**推断**）。

---

### 附录 C：工程约束

#### C.1 macOS `SUN_LEN`（`sun_path` 共 104 字节，含末尾 NUL，可用 103 字节）

- **已计算的事实**：在本机，按原文的布局 `runs_dir/<run_id>/portal.sock` 得到的规范化路径是 `/private/var/folders/…/T/runs/run-<36 位 UUID>/portal.sock`，共 **114 字节**；不规范化的 `/var/…` 形式也有 106 字节。**两者都超出上限**，所以原文的布局不可行。
- **A1 决定的布局**：`<runs_dir>/p/<12 位随机十六进制>.s`。E4 实测（r5 修正，原估算 72/96 少算 1 字节）：本机默认 `/var` 形式 **70 字节**，规范化 `/private/var` 形式 **78 字节**；LaunchAgent 路径下，8 字符用户名为 **73 字节**，macOS 32 字符长用户名（`<该用户主目录>/Library/Application Support/Atomium/runs/p/<12hex>.s`）为 **97 字节**，均 **≤ 103 字节**；同目录临时名 `.sXXXXXX` 的路径各短 6 字节（64 / 72 / 67 / 91 字节）。
  - `p/` 目录权限为 `0700`，属主是 daemon 的 UID。
  - Box 只有对**自己那一个 socket 的精确路径**发起 unix-socket 出站连接的权限，对 `p/` 目录本身没有 `file-read-data`（`readdir`）权限，看不到其他会话的 socket（如遍历需要，仅验证是否只需 `file-read-metadata`，见 E1）。
  - SBPL 中使用规范化路径，即 `/private/var/...`。
- **计算方式**：在会话启动的第 2 步，计算规范化后的绝对路径长度；超过 103 字节就 fail-closed，返回 `-32003`（`portal_path_too_long`），并释放租约、删除目录。daemon 启动时用最坏情况再算一遍；超限时，`daemon.capabilities.portals` 为空并附说明。不做任何静默截断或回退。Rust 标准库的 `UnixListener::bind` 遇到超长路径会返回错误，不会截断，但我们在调用它之前就要先检查。
- 控制面 socket 也遵守同样的上限：LaunchAgent 模式下的路径预算见 C.2。

#### C.2 用户态 `LaunchAgent` plist

| 键 | 约束 |
| --- | --- |
| 文件位置 | `~/Library/LaunchAgents/io.atomium.daemon.plist`，权限 `0644`，属主为当前用户（launchd 拒绝组或其他用户可写的 plist） |
| `Label` | `io.atomium.daemon` |
| `ProgramArguments` | 只有一项：`atomiumd` 的规范化绝对路径。不经 shell，不带任何参数，也不带凭据。目标位于 git worktree 的 `target/` 目录下时，CLI 给出警告：ad-hoc 签名的 cdhash 每次构建都会变化，TCC 记录会随之失效 |
| `EnvironmentVariables` | **只允许**以下键：`ATOMIUM_SOCKET`、`ATOMIUM_DB`、`ATOMIUM_VAULT_DIR`、`ATOMIUM_RUNS_DIR`、`ATOMIUM_BROKER_DIR`、`ATOMIUM_USE_MACOS_KEYCHAIN`、`RUST_LOG`（共 7 个）。**禁止** `ATOMIUM_DEV_UNSANDBOXED` 以及任何凭据类键（RA-5）。**判定顺序**（E-30，r5）：先按这 7 个键做逐字节精确匹配（区分大小写），命中就放行，因此 `ATOMIUM_USE_MACOS_KEYCHAIN` 不会被 `*KEY*` 凭据样式误拒；不在白名单中的键一律拒绝，凭据样式只用于给出更具体的拒绝原因 |
| 路径 | 全部写绝对路径。`ATOMIUM_SOCKET` 写成生成时用 `confstr(_CS_DARWIN_USER_TEMP_DIR)` 得到的 `<用户 T 目录>/atomiumd.sock`，这样与 CLI 默认的 `$TMPDIR/atomiumd.sock` 发现路径保持一致；launchd 不保证为 Agent 设置 `TMPDIR`（**推断，E5 核实**），不写死就可能退回到共享的 `/tmp`。DB、Vault、runs、broker 放在 `~/Library/Application Support/Atomium/`（`0700`），DB 文件名用 `atomium.sqlite`，以匹配 SBPL 中现有的显式拒绝正则 `Application Support/Atomium/(atomium\.sqlite\|vault)`。按 E4 实测（r5 修正），`runs/p/<12hex>.s` 的 portal 路径在 8 字符用户名下为 **73 字节**，32 字符用户名下为 **97 字节**，均 ≤ 103 字节 |
| `RunAtLoad` / `KeepAlive` | `true` / `{SuccessfulExit: false}`，`ThrottleInterval = 10`。`daemon.panic` **不会退出进程**，锁存状态持久化，因此不会因 launchd 重启而失效 |
| `LimitLoadToSessionType` | `Aqua`。`/usr/bin/open` 通过 LaunchServices 打开浏览器，需要位于 GUI 会话中 |
| `Umask` | `63`（即 `0o077`） |
| `StandardOutPath` / `StandardErrorPath` | `~/Library/Logs/Atomium/atomiumd.log`。内容只有经脱敏的 tracing 日志 |
| 禁止的键 | `Sockets`（不使用 launchd 的 socket 激活，保留 `bind_socket` 原子创建 `0600` socket 的语义）、`MachServices`、`inetdCompatibility`、`UserName`、`GroupName`、`ProcessType = Interactive` |
| 单实例（E-20） | daemon 启动时依次取得**两把**锁，都用 `flock(LOCK_EX \| LOCK_NB)`，并且都要在 `DaemonState::open` 和崩溃恢复**之前**、在 `bind_socket` 之前完成：① **DB 目录锁**：`<规范化 DB 目录>/atomiumd.lock`；② **控制面 socket 锁**：`<socket 父目录的规范化路径>/.<socket 文件名>.lock`，例如 `$TMPDIR/.atomiumd.sock.lock`。② 的路径由规范化后的 `atomiumd.sock` 路径推导，因此 `/var` 与 `/private/var` 两种写法会落到同一把锁上。锁文件的打开参数为 `O_CREAT \| O_NOFOLLOW \| O_CLOEXEC`，模式 `0600`；打开后用 `fstat` 核验它是普通文件、属主是当前 euid。任一把锁取不到，或核验失败，都以非零码退出，不触碰 DB 和 socket。两把锁在进程的整个生命周期内一直持有。**退出时不 unlink 锁文件**（E-30，r5）：锁文件长期保持同一 inode，锁随进程退出由内核释放；如果退出时 unlink，正在启动的新实例可能锁住旧 inode，而第三个实例新建一个 inode，两者同时「持锁」。这样可以同时消除两种覆盖：同一 DB 目录上的两个实例，以及「终端默认 DB 与 LaunchAgent DB 路径不同、却指向同一个控制面 socket」的两个实例 |
| CLI 命令 | `atomium daemon launchagent print`（只输出 plist）、`install --write`（只写文件，并打印需要 Owner 执行的 `launchctl bootstrap gui/$(id -u) <plist>`）、`status`（只读）、`uninstall`（打印 `bootout` 命令和需要删除的文件路径）。**CLI 和 CI 都不执行 `launchctl`**；首次在真实宿主上加载属于 A3 |

#### C.3 PTY 流与审计分离

- **事实**：事件广播通道的容量是 1024（`state.rs`），所有 `events.subscribe` 客户端共用这一个通道，而且 `LogLine` 会持久化到 SQLite（每个流上限 1 MiB）。如果 PTY 字节也走这条路径，会有三个后果：高吞吐的 TUI 输出让所有订阅者 `Lagged`，阻塞其他运行的审计推送，并且在 SQLite 中写入大量不可脱敏的字节流。
- **A1 决定**：
  1. PTY 读取任务**只把输出写入每个会话的内存环形缓冲区**（1 MiB）。即使客户端很慢，它也从不阻塞，所以 detach 期间子进程不会因为写满 PTY 缓冲区而卡住。超出缓冲区的旧数据被淘汰，并在客户端下次读取时发出 `sessions.gap`。
  2. attach 使用**专用连接**。这条连接上只推送会话流通知：`sessions.output{session_id, offset, data_b64}`（每块原始数据 ≤ 16 KiB，base64 后约 22 KiB，远小于 1 MiB 的帧上限）、`sessions.gap{lost_bytes, resume_offset}`、`sessions.exited{exit_code, state}`、`sessions.detached{reason}`。这些通知**不进入事件游标，不落盘，也不广播**（这是对 protocol-v2 §1“唯一推送是 `events.push`”的约定扩展，见 O-1）。
  3. 同一条连接不能既 subscribe 又 attach（RC-3），避免队头阻塞。
  4. SQLite 中只保存 `SessionStateChanged` 和一条 IO 字节数摘要。输入**永远不记录**，因为用户可能在终端里输入口令。
  5. 同一时间只允许一个 attach，`takeover` 会显式踢掉原来的 attach。
- **PTY 分配**（E-28）：
  - **首选**：`posix_openpt(O_RDWR | O_NOCTTY | O_CLOEXEC)` + `grantpt` + `unlockpt` + 可重入取名 + `open(slave, O_RDWR | O_NOCTTY | O_CLOEXEC)`。目的是避免多线程 Tokio 守护进程在并发 `fork/exec` 时，把 PTY fd 泄露给其他隔离会话。
  - **Darwin 已实测（E3 ⓪，r5）**：本机 `man posix_openpt(3)` 的 flags 只列出 `O_RDWR` 和 `O_NOCTTY`（Codex 核对），但 E3 ⓪ 在 macOS 26.7.3（`25G342`）上实测：`posix_openpt(O_CLOEXEC)` 和 `open(slave, O_CLOEXEC)` 都被接受，`fcntl(F_GETFD)` 确认 master 和 slave 都带有 `FD_CLOEXEC`，`ptsname_r` 可用（返回 0，结果与锁内 `ptsname` 同名）。因此 1.1c **在 Darwin 上采用原子 `O_CLOEXEC` 首选路径和 `ptsname_r`，不回退**。实现仍需在运行时对返回的 fd 断言 `FD_CLOEXEC`，断言失败时 PTY 分配 fail-closed（不静默继续）。下面的回退方案**只作为跨平台或降级兜底**保留（例如未来某个平台或系统版本不接受这个 flag）：
    - daemon 全局设一个 `spawn_fd_lock` 读写锁。分配 PTY 时，在写锁内调用不带 `O_CLOEXEC` 的 `posix_openpt` 和 `open`，并**立即**执行 `fcntl(FD_CLOEXEC)`。
    - daemon 中所有子进程的 spawn 都在读锁内进行，包括 Box、探针、策略预检夹具和 opener。
  - **取名**：使用 `ptsname_r`（E3 ⓪ 已确认 Darwin 可用）。如果 `libc` crate 版本在 Darwin 上没有暴露它，就改用 `ioctl(TIOCPTYGNAME)`，或在互斥锁保护下调用 `ptsname`。**禁止**在没有同步的情况下调用裸 `ptsname`，因为它不承诺线程安全。
- **Seatbelt 的 tty 规则**：把取得的具体 slave 设备路径渲染进本会话的 SBPL，**只**放行这个 slave 的精确路径和 `/dev/tty` 的 `file-read*`、`file-write*`、`file-ioctl`。**禁止**用正则放行 `/dev/ttys*`：同 UID 下，宿主其他终端的 tty 对用户可读写，这样放行会让 Box 能读取或注入宿主终端（RC-2）。
- **Seatbelt 的信号规则**（E-35，r5）：把 `macos_seatbelt.rs:136` 现行的 `(allow signal (target self))` 改为 `(allow signal (target same-sandbox))`。E3 ① 实证：`target self` 下，shell 向自己的后台子作业发 `SIGTERM` 返回 `EPERM=1`，作业控制不可用；改为 `same-sandbox` 后同一操作返回 0；对照中两个独立 sandbox 之间的同类信号仍然返回 `EPERM=1`。因此这项放宽只覆盖同一 Box 内部，不跨会话。daemon 和宿主进程不在任何 Box 的 sandbox 内，按规则语义同样不在放行范围内（**推断**，由 RC-2 的信号边界断言实测）。PR 1.1c 修改模板时，同时更新 `sbpl_template_digest`，使探针缓存失效并重跑（C.4）；RC-2 新增信号边界断言。这项规则对管道 stdio 的 `runs.start` 同样生效，因为两者共用同一份模板。
- **子进程初始化**：在 `pre_exec` 中只调用 async-signal-safe 的函数（`setsid`、`ioctl(TIOCSCTTY)`、仅对 fd `0/1/2` 执行 `dup2`，从而只清除这三个标准流 fd 的 `FD_CLOEXEC`），然后 exec `sandbox-exec`。进程组 ID 等于子进程 PID。
- **与进程组 helper 解耦**（E-28）：PTY 路径**不得**调用 `Command::process_group(0)`，因为它会先执行 `setpgid`，使子进程成为进程组组长，之后 `pre_exec` 里的 `setsid()` 就会返回 `EPERM`。做法：在 `RuntimeBackend` 中新增一个独立的 PTY 命令准备函数（stdio 指向 slave，会话和进程组由 `setsid` 建立），现有管道 stdio 加 `process_group(0)` 的路径保持不变。
- **读写调度**：PTY fd 的读写调度要有界。慢速 attach 客户端只能导致环形缓冲区淘汰旧数据，不能阻塞 PTY 读取。attach 带代次号：takeover 之后，旧代次的 `sessions.input` 和 `sessions.resize` 一律返回 `-32002`。

#### C.4 探针执行策略

- daemon 启动时跑一遍全量探针，按 `(os_build, sbpl_template_digest, backend 版本)` 缓存结果。会话启动时，只要缓存缺失、键已变化、结果超过 24 小时，或上次有任何失败，就同步重跑必选探针；任一项失败都返回 `-32003`。`privacy.probe` 强制重跑。
- 每个会话的 SBPL 都由同一个模板渲染而来，因此探针缓存针对的是“模板加系统版本”的组合有效性，不针对具体某个会话的路径。r3 曾认为「`sandbox-exec` 装载失败会让 spawn 失败」，但这不成立：同步 `spawn()` 只能确认 `sandbox-exec` 这个包装程序启动了，策略装载失败可能稍后才以子进程退出的形式出现（Codex 核对）。所以**本次渲染**出的策略还要在副作用发生之前，单独做一次可装载性预检（RA-1，E-16）。
- **启动顺序**（E-16、E-17）：
  1. 取得单实例双锁。
  2. `DaemonState::open` 与崩溃恢复；1.1b 起，在这一步之后重建 `<runs_dir>/shim/`（B.7，E-34）。第 1 步之前不得写入 DB、runs 目录、shim 目录或 socket 路径中的任何内容。
  3. 绑定并发布控制 socket。
  4. 运行包含 live `control_socket_connect_denied` 的全量探针。对配置路径和规范化路径分别探测（E-31，见 RA-2⑤）。
  5. 开始处理 `runs.start` / `sessions.start`。

  第 4 步进行期间，只读方法可以正常响应。启动请求仍按 RA-1 的顺序先快拒熔断锁存（E-30）；未锁存时才等待本轮探针结束。
- **部分重跑**：`privacy.probe` 只重跑部分探针时，只刷新那几项的证据，不刷新整份缓存的新鲜度（RA-6）。
- 各 PR 新增的探针：1.1b 新增 `own_portal_connect_allowed`（正向）、`foreign_portal_connect_denied`、`portal_symlink_bypass_denied`；1.1c 新增 `pty_alloc_allowed`（正向）、`foreign_tty_denied`。

#### C.5 跨 PR 锁序（E-36，r5）

- **固定锁序**：`spawn_gate`（1.1a，E-18）→ `opener_gate`（1.1b，E-22）→ `spawn_fd_lock`（1.1c 兜底，C.3）。任何代码路径如果需要同时持有其中多把锁，必须按这个顺序获取；**禁止**持有后面的锁去获取前面的锁。
- **`daemon.panic` 不嵌套持锁**：在 `spawn_gate` 内设置内存锁存并取出待启动和活动运行的快照，然后**释放** `spawn_gate`，再获取 `opener_gate` 使门户授权失效（线性化规则见 B.1 第 6 步、E-33）。
- **`spawn_fd_lock` 只是兜底**：E3 ⓪ 已实测 Darwin 接受原子 `O_CLOEXEC`，并且 `ptsname_r` 可用，所以 Darwin 上的首选路径不需要 `spawn_fd_lock`。只有在某个平台回退到非原子 PTY 分配时才启用它；启用后，所有子进程 spawn（Box、探针、E-16 预检夹具、opener）都在它的读锁内进行，并且遵守上面的锁序：在 `spawn_gate` 或 `opener_gate` 内 spawn 时，最后才获取它。
- **不持锁等待**：上述三把锁内都不得执行 `await` 长时间等待，包括 `before_spawn_hook`、120 秒 Ask、opener 的 10 秒执行、2 秒 TERM 宽限和日志排空。
- **独立叶锁 `panic_finalize_gate`（1.1a，`93b6b09` 补登）**：只负责串行化 `finish_record` 的 SQLite 终态提交，位于上述锁序链之外且严格作为**叶锁**使用（持锁前须释放 `spawn_gate`，锁内不得再获取上述任何闸门或内存锁，仅包裹单次 `busy_timeout <= 500 ms` 的有上限写库事务）。
- 1.1a 引入了 `spawn_gate` 与叶锁 `panic_finalize_gate`，实现中须保持该边界，避免 1.1b 和 1.1c 加锁时形成环。

---

### 附录 D：最小实验 E1–E5（写正式代码前，各做一次有上限的实验）

> 都在 macOS 26.7.3（`25G342`）的**原生终端**中运行。AI 工具自己的沙盒内无法嵌套 `sandbox-exec`。脚本和原始输出放在 gitignore 的 `out/p1-1-exp/` 下，任务卡只记录结论和摘要。**任一项失败都先提交偏差申请，并暂停受影响的 PR**，其余工作继续。

| 编号 | 时间上限 | 待验证假设 | 通过判据（全部满足） | 失败判据与后续 |
| --- | --- | --- | --- | --- |
| **E1** Seatbelt unix-socket 精确放行 | 0.5 天 | 在 `(deny network*)` 之后追加 `(allow network-outbound (remote unix-socket (path-literal "<规范化 portal 路径>")))`，可以只放行这一个 socket | ① 连自己的 portal 成功，NDJSON 收发正常；② 连真实 `atomiumd.sock`，按规范化路径和 `/var` 形式各试一次，都返回 `EPERM` 或 `EACCES`；③ 连另一个会话的 socket 被拒；④ 在 Box 可写的 `TMPDIR` 中创建指向 ②、③ 目标的**符号链接**再连接，被拒；⑤ 先 `chdir` 再用相对路径连接，被拒；⑥ 核验 `<runs_dir>/p/` 目录是否只需 `file-read-metadata`（不允许 `file-read-data`），确认在 Box 内对 `p/` 执行 `ls` / `readdir` 返回 `EPERM`；⑦ Node 和 Python 的日志与启动不受影响（`com.apple.system.logger` 仍然可用）。记录每种情况的 errno | ②–⑥ 中任意一项连接成功或可列目录：**阻断**，不得合入 1.1b。① 在试过所有 SBPL 变体后仍然失败：改评估备选方案，即把预先连好的 `socketpair` fd 继承给子进程（不需要路径，也不受 `SUN_LEN` 限制，但 PATH shim 等孙进程拿不到这个 fd），提交偏差申请 |
| **E2** IOKit 身份属性拦截 | 0.5 天 | 第 0 步先测**现有的** `(deny default)` 基线下能否读到 IOKit 属性；第 1 步加入 `(deny iokit-get-properties (iokit-property "IOPlatformSerialNumber") (iokit-property "IOPlatformUUID"))` | ① `ioreg -rd1 -c IOPlatformExpertDevice` 的输出里没有这两个值；② 一个最小程序（Swift、C，或 Python ctypes）调用 `IORegistryEntryCreateCFProperty` 读这两个键，返回 NULL；③ `node -e`、`python3 -c`，以及本机已安装的 `claude`、`codex`、`agy` 的 `--version` 都以退出码 0 结束，输出与不加规则时一致（`node-machine-id` 这类库会调用 `ioreg`，要专门观察它们会不会崩溃）；④ 把第 0 步的结论写入 `privacy.matrix` 的说明 | 属性仍然可读：按 S1 §4.9 试 `iokit-open` 的 user client 变体；仍然失败就触发 **O-5**。CLI 崩溃：记录崩溃的 CLI 和调用栈，触发 O-5 |
| **E3** Seatbelt 下的 PTY 与进程回收 | 1 天 | 按 `posix_openpt(O_CLOEXEC)` + `open(slave, O_CLOEXEC)`、`setsid`、`TIOCSCTTY`、只放行精确 slave 和 `/dev/tty` 的方式，交互和回收都能正常工作 | ⓪ **先测 flag**：测 Darwin 的 `posix_openpt` 是否接受 `O_CLOEXEC`，并用 `fcntl(F_GETFD)` 确认返回的 master 和 slave 都带有 `FD_CLOEXEC`。不接受或没有生效，就按 C.3 回退到 `spawn_fd_lock` 方案，⓪ 记为「已回退」，**不算失败**。同时记录实际采用的取名方式（`ptsname_r`、`TIOCPTYGNAME`，或互斥锁保护的 `ptsname`）。PTY 命令准备不得带 `process_group(0)`；如果 `setsid` 返回 `EPERM`，⓪ 记为失败。① `sh` 和 `python3 -i` 回显正常，Ctrl-C 能把 `SIGINT` 送到前台进程组；② `TIOCSWINSZ` 之后子进程能读到新尺寸，并收到 `SIGWINCH`；③ 打开其他 `/dev/ttys*` 返回 `EPERM`；④ 结束后 daemon 中没有残留的 PTY fd，且并发另一会话的子进程内继承不到当前会话的 PTY master/slave fd（用 `lsof -p` 检查）；⑤ 普通后台子进程和忽略 `SIGTERM` 的子进程，都能在 `SIGKILL` 之后被回收；⑥ 双重 fork 后调用 `setsid` 的孙进程：评估“停止前先 `SIGSTOP` 冻结，按 `proc_listchildpids` 或 `sysctl KERN_PROC` 递归追踪后代，再逐个终止”的方法能否可靠回收。验收依据是**会话期间独立记录的后代身份 `(pid, 开始时间)`**（RC-1），不能只看停止时的一次父子树采样，也不能用一次 `kill(-pgid, 0)` 代替 | ⓪ 和 ①–⑤ 中任一项失败：阻断 1.1c，提交偏差申请。⑥ 无法可靠回收：记为剩余限制，触发 **O-6**（v1.2 已有同类问题，这次只是明确记录下来） |
| **E4** portal 路径长度 | 0.25 天 | 附录 C.1 中的布局在默认路径和 LaunchAgent 路径下都 ≤ 103 字节，并且与 Seatbelt 的 `path-literal` 匹配 | ① 实测并列出以下几种情况的路径长度：默认 `$TMPDIR`、LaunchAgent 路径、32 字符的用户名、`/var` 与 `/private/var` 两种前缀；② 正好 103 字节的路径能 `bind` 并被 Seatbelt 内的进程连上；104 字节的路径在调用 `bind` 前就被我们的检查拒绝；③ Seatbelt 内 Node（`net.connect`）和 Python（`socket.AF_UNIX`）用注入的规范化路径都能连上；用非规范化路径连接的结果也要记录下来 | 布局在默认路径下超限：缩短目录名或随机名长度后重新测试。`path-literal` 与规范化路径匹配不上：阻断 1.1b，提交偏差申请 |
| **E5** LaunchAgent 与 TCC 对照（**A3，Owner 执行**；r4 按 E-21 修订判据，O-4 的授权范围**不变**，并且实测中**不再使用**开发模式） | 0.5 天 | 以 LaunchAgent 启动的 `atomiumd` 不再继承终端的 TCC 授权 | **分两步执行**：**E5-a**（PR 1.1a 完成 plist 生成器和状态报告后执行）做 ①②③⑤；**E5-b**（PR 1.1b 落地 opener 后补跑）做 ④。<br>准备：用 `install --write` 生成 plist，由 Owner 执行 `launchctl bootstrap`。在 `~/Documents/atomium-tcc-canary/` 中放一个无敏感内容的金丝雀文件。<br>① `daemon.capabilities.launch_mode = launch_agent`，CLI 用默认发现路径能连上。记录 launchd 下 `TMPDIR` 的实际取值，并用 `launchctl print gui/$(id -u)/io.atomium.daemon` 佐证这确实是 GUI 会话中的 job。`launch_mode` 的启发式判断只用于分类，**不能**代替这条证据。<br>② **对照组**：在已获得“完全磁盘访问”的终端中直接启动 daemon（非开发模式），由 daemon **自身**执行 `workspaces.import(source_dir = ~/Documents/atomium-tcc-canary)`，结果应当成功。<br>③ **实验组**：在 LaunchAgent 模式下执行**完全相同**的 `workspaces.import`。两组都是 daemon 进程本身在 Seatbelt 之外读取宿主文件，读取条件等价，排除了 Seatbelt 的干扰。判定依据是 TCC 自身的归因证据：在 `log stream --predicate 'subsystem == "com.apple.TCC"'` 的记录中，实验组请求方或责任方的身份是 `atomiumd`，而不是终端；或者弹出的授权窗口把请求主体标为 `atomiumd`；结果是导入被拒，或者出现针对 `atomiumd` 的授权请求。<br>④（E5-b）LaunchAgent 模式下，`url.open` 能用 `https://example.com/` 实际拉起浏览器。<br>⑤ 结论登记时一并绑定 `os_build` 和 `codesign -dvvv` 得到的 `atomiumd` cdhash（RA-6）。证据中不得包含金丝雀文件以外的个人数据 | ③ 实验组仍然导入成功，并且 TCC 日志把它归因到终端：TCC 项保持 `HostVisible`，P1.1a 的 TCC 目标未达成，交 Owner 决定。③ 导入被拒，或出现针对 `atomiumd` 的授权请求：TCC 目标达成，同时说明需要触发 **O-7**，即 LaunchAgent 模式下从 TCC 受保护目录导入需要单独授权。④ 失败：检查 `LimitLoadToSessionType`，阻断 F-b2。TCC 日志无法归因：E5 记为未验证，TCC 项保持 `Unverified` |

---

### 附录 E：A1 范围内的技术取舍（技术负责人决定，Owner 可事后查阅）

| # | 取舍 | 理由 | 被放弃的方案 |
| --- | --- | --- | --- |
| E-1 | 三个 PR 严格串行：1.1a → 1.1b → 1.1c。E3 实验可以与 1.1a 并行 | 1.1b 依赖 1.1a 的 SBPL 门户规则、探针框架和熔断；1.1b 与 1.1c 都要改 `session_engine.rs` 的回收顺序，并行写入的冲突代价高 | 让 1.1b 和 1.1c 并行开发 |
| E-2 | P1.1 中 session 与 run 一一对应。`runs.start` 也分配 `session_id` 并获得门户；事件信封仍然以 `run_id` 为主键，`session_id` 是可选字段 | 1.1b 不需要等 PTY 就能端到端验证门户；保留 v1.2 的事件游标和 E2E 不变 | 单独建一套 session 生命周期 |
| E-3 | portal socket 布局改为 `<runs_dir>/p/<12 位随机十六进制>.s`，超限时 fail-closed 返回 `-32003` | 已计算出原文的布局为 114 字节（且 `<runs_dir>/ps/<16hex>.sock` 在 32 字符 macOS 用户名下为 105 字节），均超出 `SUN_LEN`（103 字节）；改用 `p/<12hex>.s` 后，E4 实测 32 字符用户名下为 97 字节、8 字符用户名下为 73 字节（r5 按 E4 由 96/72 修正）。Seatbelt 按精确路径授权，socket 放在哪个目录不影响隔离。实现 PR 需要同步修改 architecture §5.1 和 protocol-v2 §2.4 中的路径描述 | 把 socket 放在 `/tmp` 短目录下（共享目录存在抢占和符号链接风险）；在 `bindat` 或 `chdir` 后用相对路径（daemon 是多线程的，不安全） |
| E-4 | 探针在启动时全量运行并按键缓存，缓存失效时在会话启动前同步重跑 | 每个会话都重跑 7 项以上探针要启动 7 次以上 `sandbox-exec`，延迟明显；缓存键覆盖了系统版本和策略模板的变化，装载失败本身也是 fail-closed | 每个会话都全量重跑 |
| E-5 | `GrantScope` 使用带类型的 tagged enum，而不是 `serde_json::Value` | 直接获得 schema 校验和 TS 类型，避免任意 JSON 绕过参数范围约束（架构 §5.2 第 3 条） | 使用草案中的 `Value` |
| E-6 | 门户请求使用 `deny_unknown_fields`。伪造 `session_id` 或 `box_id` 时直接返回 `-32602`，并记一条 `PolicyDenied` | 比“忽略伪造字段”更严格，而且能留下可检测的痕迹；两种做法都满足“绝不采信” | 忽略伪造字段后继续处理 |
| E-7 | 在 P1.1 中，Grant 只能限定到会话；禁止通配符主机、IP 和 IDN；`url.open` 的 `requires_presence` 由服务端显式置为 `false`（默认值仍然是 `true`） | 遵循最小权限原则；`PresenceProof` 要到 Phase 3 才有，如果把 `url.open` 的这一项置为 `true`，这个插件在 P1.1 就完全不可用。其他插件不继承这个例外 | 允许全局 Grant |
| E-8 | 使用 `url` crate（已经是 `Cargo.lock` 中的间接依赖）做规范化，宿主侧用 `/usr/bin/open -u` 直接传 argv，opener 通过 trait 注入 | 属于“一般依赖变化”；WHATWG 解析能统一处理各种数字形式的 IP；`-u` 避免字符串被当成文件路径；CI 中不产生真实副作用 | 自己写 URL 解析器；用 Swift helper 调 `NSWorkspace` |
| E-9 | 模板只签发给 `OauthSnapshot` 类型的 Profile，并且必须固定 `client_id`、`response_type`，同时列出 query 键白名单 | 防止 OAuth 授权钓鱼（见附录 B.3） | 只限定主机和路径 |
| E-10 | 待批请求只保存在内存中，重启即视为拒绝；`invoke` 阻塞最多 120 秒；每会话最多 2 个待批请求，并有令牌桶频控 | 完整 URL 不落盘；限制审批疲劳和事件增长 | 持久化待批队列 |
| E-11 | PTY 使用工作区已有的 `libc` 原子创建（`posix_openpt(O_CLOEXEC)` + `open(slave, O_CLOEXEC)`），不引入新的 PTY crate；输出只放环形缓冲区和 attach 专用连接；输入从不记录 | 不新增外部依赖类别；消除并发 `fork/exec` 跨会话 fd 泄露；避免拖累事件广播通道和 SQLite（附录 C.3） | 用 `portable-pty` 这类 crate；非原子的 `openpty`；PTY 字节走 `events.push` |
| E-12 | `daemon.panic` 的锁存状态持久化，提供 `daemon.panic_clear` 解除；收尾顺序为：设置锁存 → 撤销出网 → 关闭门户 → 终止进程组 → 清理目录 → 释放租约 | 防止自动化流程或 launchd 在熔断后立即重启会话；先切断外发和门户，可以防止进程在被终止的宽限期内继续外带数据 | 熔断后退出进程（会被 launchd 立刻拉起） |
| E-13 | 使用 `flock` 单实例锁；不使用 launchd 的 socket 激活；CLI 和 CI 都不执行 `launchctl` | 防止两个实例共用同一个 DB 或互相 rename 覆盖 socket；保持 `0600` 原子 socket 语义；首次加载属于 A3 | 使用 launchd 的 `Sockets` 激活 |
| E-14 | 1.1a 先让客户端容忍未知事件 `type`，再在 1.1b 和 1.1c 中引入新变体 | 让新增变体对仓库内的客户端真正不构成破坏 | 新变体与客户端修改放在同一个 PR |
| E-15 | 草案中的 A2 第 2 项（零新 crate 的 POSIX PTY）由技术负责人按 A1 结案 | 没有新增依赖类别，属于已批准架构内的实现选择 | — |

**r4 新增裁决**（2026-11-27，Claude 按 A1 裁决 Codex 在 `db82f2d` 提出的偏差申请；都在已批准的目标和授权范围之内，没有改变任何已接受的验收语义。唯一需要 Owner 扩展授权的 argv 凭据守卫已作为 O-8 获批，见附录 F）：

| # | 取舍 | 理由 | 被放弃的方案 |
| --- | --- | --- | --- |
| E-16 | **RA-1 预检前移**：在租约、run 目录和 `RunRecord` 之前，完成「必选探针缓存校验（必要时同步重跑）」与「本次渲染策略的可装载性预检」。预检的做法是：`run_id` 先只在内存中分配；渲染出含目标路径的 SBPL；在 daemon 私有临时夹具中执行 `sandbox-exec -p <policy> /usr/bin/true`。探针失败和策略失败分别用独立的测试注入点验证。预检之后、正式 spawn 时才出现的失败，仍然走回滚 | 同步 `spawn()` 只能证明包装程序启动了，策略装载失败可能稍后才出现。不前移就无法满足 RA-1 的零副作用。每次运行多一次约几十毫秒的 `sandbox-exec`（推断，E1 中顺带计时），代价可以接受。SBPL 中只有路径，不含凭据，所以经 argv 传入不违反红线 | 事后回滚（会改变 RA-1 的语义，需要交 Owner 决定）；只靠模板缓存 |
| E-17 | **离线 doctor 与 live 探针分离**：离线 `atomium-cli doctor` 只用自己的金丝雀 listener，证据标 `canary`。`atomiumd` 在绑定并发布真实控制 socket 之后、处理 `runs.start` / `sessions.start` 之前，对真实路径（规范化路径与 `/var` 形式）执行 `control_socket_connect_denied`，证据标 `control_socket`。live 探针进行期间，启动请求等待本轮结束 | 离线进程不知道真实 daemon 的 socket 在哪里。live 探针让 RA-2⑤ 和 RB-1 的证据指向真实目标。让启动请求等待、而不是新增错误码，可以避免改动 E2E 的就绪判断 | 用 doctor 的金丝雀结果代替真实证据；在 accept 之前完成探针（启动期间 ping 会挂起） |
| E-18 | **熔断串行化**：daemon 设一个 `spawn_gate` 互斥锁。`panic_latched` 检查加上待启动登记（每个待启动运行带一个取消令牌）在这把锁内完成；`before_spawn_hook` 在锁外执行，但运行已经登记，熔断看得到它；最终的 spawn 许可（再次检查锁存和令牌，然后 spawn，再移入 `active_runs`）也在**同一把锁内**完成。`daemon.panic` 在取得这把锁后才设置锁存，并取出待启动和活动运行的快照，之后取消令牌、执行收尾 | 锁存检查、登记和最终许可共用同一个串行化临界区，所以不存在「锁存之后仍然 spawn」的执行序列。钩子窗口中的待启动运行可以即时撤销。钩子不持锁，熔断就不会被它阻塞 | 整个启动过程都持锁（熔断会被钩子和探针阻塞）；只用原子标志、不加锁（存在 TOCTOU） |
| E-19 | **熔断的 5 秒口径与幂等**：5 秒从收到请求算到返回响应，按端到端计时，各段预算如下（推断，实现时实测）：① 内存锁存立即生效；② 锁存持久化在短事务中完成，熔断路径专用的 `busy_timeout` ≤ 500 ms，失败时 `latch_persisted = false`，收尾照常进行；③ 撤销出网与关闭门户等待完成信号（网关 `revoke()` 和门户 listener 都要提供可等待的完成句柄），上限 1 秒；④ 对进程组发 `SIGTERM`，2 秒后发 `SIGKILL`，并确认回调，≤ 500 ms；⑤′ stdout/stderr 读取任务在 `SIGKILL` 核验之后限时排空，两路**共享**一个 ≤ 250 ms 的限额，超时就中止读取任务并丢弃未读部分，不再按现有每路 2 秒串行等待（r5 按 E-30 补充；孙进程继承管道写端时管道可能永不 EOF）；⑤ 清理目录和释放租约同样受限于 ≤ 500 ms 的 `busy_timeout`。⑤′ 的限额计入 5 秒总预算，因中止而丢弃的日志不影响运行状态，只在审计中记一条截断说明。多个运行之间并发处理，每个运行内部按顺序处理。超出预算或写库失败的运行列入 `cleanup_unverified`，状态标为 `CleanupUnverified`（写库失败时先记在内存中，之后由后台重试或崩溃恢复补写）。熔断调用之间互斥：后到的调用等待正在进行的那次完成，只报告自己实际处理的运行。幂等性比较 `latched`、最终状态和事件副作用，不比较 `elapsed_ms` 或计数 | 现有 SQLite 的 5 秒 `busy_timeout` 加上两路日志各 2 秒的等待，在最坏情况下必然超过 5 秒；网关只发通知也不能证明真的切断了。必须给出完成信号，并给每段设置上限，5 秒的承诺才可验证 | 只计算到「发出信号」为止；比较整个响应体来判断幂等 |
| E-20 | **单实例双锁**：DB 目录锁（`<db_dir>/atomiumd.lock`）加控制面 socket 锁（由规范化 socket 路径推导出的 `.<sock>.lock`），都在 `DaemonState::open` 和崩溃恢复之前取得，持有整个进程生命周期 | DB 路径不同的两个实例可能指向同一个 socket（终端默认路径和 LaunchAgent 都使用 `$TMPDIR/atomiumd.sock`），只锁 DB 目录不能防止 socket 被 rename 覆盖。在打开状态之后才加锁，第二个实例已经可能执行了恢复 | 只用 DB 锁；用「先 `connect` 探测 socket 是否存活」代替锁（有竞态） |
| E-21 | **E5 去混杂**：对照组和实验组都由 daemon 进程自身执行 `workspaces.import(~/Documents/atomium-tcc-canary)`，读取条件等价，都不经过 Seatbelt，并且**不使用**开发模式。判定依据是 TCC 日志或授权窗口中的请求主体身份；证据绑定 `os_build` 和 `atomiumd` 的 cdhash；`url.open` 的步骤拆成 E5-b，在 1.1b 之后补跑 | r3 中对照组用开发模式，实验组用 Seatbelt，Seatbelt 本身就可能拒绝这条路径，结论无法归因到 TCC。新判据没有扩大 O-4 的范围，反而去掉了 A3 实测中的开发模式；它还把原来的 ③ 和 ⑤ 合并成同一个可观察事实 | 保留开发模式的对照；只看导入是否成功 |
| E-22 | **门户授权线性化**：「短 SQLite 写事务 + daemon 全局 `opener_gate`」。闸门内只做校验、扣减或消费一次性许可、提交事务和 spawn opener。120 秒 Ask 等待和 10 秒 opener 执行都在事务和闸门之外。`grants.revoke`、`sessions.stop`、`runs.cancel` 和 `daemon.panic` 都先取得闸门再使授权失效，谁先取得闸门谁赢。规则优先级为有效 `Deny` > 有效 `Allow` > 显式撤销 > `Ask`。Ask 一次允许不需要预先存在 Grant，只由控制面人工批准，生成一次性内存许可 | 单个事务管不到「事务提交」到「opener 启动」之间的撤销；让事务一直挂着等待，又会与租约和事件写入争用同一个库。闸门把线性化点放在可以测试的位置。opener spawn 的耗时很短，所以全局闸门的争用可以忽略（推断） | 长事务；每个会话一把闸门（熔断需要逐把获取，顺序复杂） |
| E-23 | **RB-5 与协议 §8 统一**：`grants.revoke` 只让该 `grant_id` 失效，后续本应命中它的调用返回 `-32015`（`grant_revoked`），**连接保持可用**。只有 `sessions.stop`、`runs.cancel` 和 `daemon.panic` 才会在 1 秒内关闭存量连接、退出 listener 并 unlink socket。Grant 的自然耗尽或到期降级为 Ask，与 B.3 一致。PR 1.1b 同步把 `docs/protocol-v2.md` §8 中的「失效后对应在途连接立即关闭」改为上述语义 | 门户连接按会话共享，一个连接上可能同时有多条 Grant 在用，撤销一条就断开整个连接，会误伤其他有效授权和 Ask。§8 中的这句话写于门户实现之前，与已接受的 RB-5 冲突，这里以 RB-5 为准。这只是文档措辞的修订，不是 `atomium-protocol` 的破坏性变更 | 撤销即断开连接；撤销后也降级为 Ask |
| E-24 | **URL 原始预检**：在调用 `url` 2.5.9 之前，原始 authority 中出现 `@` 就硬拒绝；原始 path 中整段是点段或编码点段的硬拒绝；段内含 `%2e`、`%2f`、`%5c` 的打上 `raw_path_encoded` 标记，只能走 Ask。匹配、摘要和 opener 使用同一个规范 URL | 解析器会省略空 userinfo、折叠点段，解析后再检查就看不出来了。分别保留「硬拒绝」与「降级 Ask」两种结果，与 RB-6 和 RB-7 原有的分档一致 | 只检查解析后的结果；自己写 URL 解析器 |
| E-25 | **专用高熵检测器**：对 ≥ 24 字节的 token 做形态加熵判定，原样和百分号解码一次后各检测一次，作用于 `reason`、路径段、主机标签和 `query_preview` 的值；公开键的值也不能绕过；解析错误绝不回显原始 URL | 现有通用 base64 规则从 40 字符起算，覆盖不到 RB-9 的 24 字节金丝雀；公开键的值同样由 Box 控制 | 把通用正则的阈值降到 24（会影响全局日志的脱敏行为） |
| E-26 | **门户 socket 无覆盖发布，`BROWSER` 与 bin 的装配**：portal socket 直接 `bind` 到最终路径（`bind` 遇到已有节点会返回 `EADDRINUSE`，不会覆盖），不做临时路径加 `rename`；bind 之前核验 `p/` 不是符号链接、属主是 daemon 的 UID、权限为 `0700`；目标路径必须通过 `lstat` 确认不存在；unlink 之前核对 `(dev, ino)`。控制面 socket 仍然使用临时路径加 `rename`，由 E-20 的 socket 锁保证互斥。`BROWSER` 加入服务端保留键；`atomium-cli` 设置 `default-run = "atomium-cli"`；shim 目录为 `<runs_dir>/shim/`，其中的符号链接指向 `current_exe()` 同级的 `atomium-portal`，并按 `argv[0]` 分派 | `rename` 会静默覆盖已有节点（Codex 核对 `transport.rs:16–41`）。`p/` 是 `0700` 的私有目录，bind 之前 Box 还不存在，所以直接 bind 后再 `chmod 0600` 没有可利用的时间窗口。`BROWSER` 目前允许由请求传入，必须改为服务端所有 | 临时路径加 `rename`；`renamex_np(RENAME_EXCL)`（可行，但没有必要） |
| E-27 | **严格扁平 DTO**：`SessionStartRequest` 显式列出与 `RunStartRequest` 同构的字段，再加上必填的 `pty`，并设置 `deny_unknown_fields`。daemon 把它拆成 `(RunStartRequest, PtySize)`，复用提取出来的 `validate_run_request_security`。另加一个字段一致性测试：`RunStartRequest` 序列化后的全部键，加上 `pty`，必须能被 `SessionStartRequest` 接受，防止两者的字段集合逐渐偏离。`RunStartRequest` 保持 v1.2 的行为 | Serde 不支持 `flatten` 与 `deny_unknown_fields` 同时使用（[serde 文档](https://serde.rs/attr-flatten.html)，Codex 引用）；线格式保持 A.3 原有的扁平形态 | 嵌套 `{run: {...}, pty}`（会改变线格式）；手写 `Value` 解码 |
| E-28 | **PTY 与回收**：PTY 命令准备与 `process_group(0)` 解耦；E3 实测 Darwin `O_CLOEXEC`，失败时回退到 `spawn_fd_lock` 下立即执行 `fcntl(FD_CLOEXEC)`；使用 `ptsname_r`、`TIOCPTYGNAME` 或互斥锁保护的 `ptsname`。RC-1 的进程核验独立于 `cleanup_verified`，用 `(pid, 开始时间)` 防止 PID 复用误判。RC-4 的门槛按该会话新增事件行的序列化字节数计算，DB/WAL 物理增量只单独报告 | `setsid` 不能由进程组组长调用，否则返回 `EPERM`；Darwin 手册没有承诺 `O_CLOEXEC` 和 `ptsname` 的线程安全；只核验目录，不能证明进程都已回收；WAL 的物理增长受检查点影响，不适合作为门槛 | 保留 `process_group(0)`；裸调用 `ptsname`；用物理文件增量做门槛 |
| E-29 | **F-p 的 `serde(default)` 范围**：只适用于**既有结构体上新增的可选字段**；新增 DTO 中的安全必填字段缺失时，仍然返回 `-32602`。补充说明：O-1 的客户端前向容忍，**不能**证明写入新事件之后还可以降级回 v1.2 的 daemon（SQLite 回放是严格反序列化的）。P1.1 不承诺 daemon 可以降级 | 防止有人以「新字段都要带 default」为由，弱化必填的安全参数 | — |

**r5 新增裁决**（2026-11-27，Claude 按 A1 裁决 Gemini r4 复核与 Codex r4 复核（`40bd539`）中待确认的事项，依据 E1–E4 原生夹具证据。都在已批准的目标和授权范围之内，没有放宽任何已接受的拒绝验收；O-6 涉及的剩余限制已由 Owner 按 A2 批准，见附录 F）：

| # | 取舍 | 理由 | 被放弃的方案 |
| --- | --- | --- | --- |
| E-30 | **1.1a 工程口径**：① RA-5 / C.2 先按 7 个键做逐字节精确白名单判定（含 `ATOMIUM_USE_MACOS_KEYCHAIN`），其余一律拒绝，凭据样式只用来给出拒绝原因；② 启动入口在 E-16 预检之前先快拒 `panic_latched`（`-32002`），在 `spawn_gate` 内二次复核，锁存优先于 `-32003`，预检夹具 spawn 与熔断的竞态纳入 RA-3；③ 双锁文件退出时不 unlink，保持同一 inode；④ `daemon.panic` 中 stdout/stderr 的排空或中止共享 ≤ 250 ms 限额，计入 E-19 的 5 秒总预算 | ① 「白名单 + 模式黑名单」两条规则对 `ATOMIUM_USE_MACOS_KEYCHAIN` 相互矛盾，定为白名单优先后结论唯一，且白名单之外全拒，比模式黑名单更严；② 锁存期间不应再 spawn 任何夹具，`-32003` 也不能掩盖熔断（Gemini r4 ①）；③ unlink 后新旧实例可能分别锁住不同 inode（Gemini r4 ①）；④ 孙进程继承管道写端时管道不会 EOF，现有两路各 2 秒的等待会耗尽预算（Gemini r4 ①） | 模式黑名单优先（会误拒合法键）；单独为 `KEYCHAIN` 开例外；锁存只在 `spawn_gate` 内检查；退出时清理锁文件；日志读取不设上限 |
| E-31 | **live 控制面探针的路径覆盖**：配置路径与规范化路径不同时分别探测并分别留证；相同但位于 `/private/*` 下时补测 `/var` 或 `/tmp` 别名。RA-4 的别名用例同样覆盖 `/tmp` → `/private/tmp` | Seatbelt 按路径规则匹配，配置路径（`ATOMIUM_SOCKET` 可能写成 `/tmp/...`）与规范化路径都是 Box 可能使用的连接形式；E1 的别名证据来自仓库内的 listener，真实 `/var/folders` 控制面留待 1.1a | 只测规范化路径 |
| E-32 | **撤销墓碑只针对 `Allow`**：B.2 第 3 项的 `-32015 grant_revoked` 只匹配被显式撤销的 `Allow` Grant；撤销 `Deny` 或 `Ask` Grant 后，这条 Grant 直接退出匹配，请求按其余有效规则或 Ask 处理 | 撤销的本意是收回授权。如果撤销 `Deny` 之后也留墓碑，该目标会被永久以 `-32015` 拒绝，与用户意图相反（Gemini r4 ②、Codex r4 ②） | 所有模式都留墓碑；撤销后一律回到 Ask |
| E-33 | **panic 与 opener 的唯一线性化点**：opener 持有 `opener_gate`、事务提交之后、spawn 之前对内存锁存做最后一次 `SeqCst` 读取，这是两者之间唯一的判定点。读到已锁存就不 spawn（`decided_by: panic`），读到未锁存就计为已打开。`revoke`、`stop`、`cancel` 仍以取得闸门的先后为准。RB-5 增加两种 panic 交错 | r4 的 B.1 第 6 步说「谁先取得闸门谁赢」，又说「熔断锁存在取闸门之前就已生效」；当 opener 已经持有闸门、panic 才设置锁存时，两句话给出不同结论（Codex r4 ①）。把判定点定在 spawn 之前的最后一次读取，结果唯一，也可以用屏障测试；它只会比 r4 更早阻止 opener，不会放宽 | 以取闸门先后为准（锁存提前生效时没有意义）；panic 在锁存前先取 `opener_gate`（会被正在进行的 opener spawn 阻塞，拖慢熔断） |
| E-34 | **O-8 工程约束与 shim 时序**：守卫单独维护 ≥ 8 字节的已知凭据片段集合，不受 `SecretRedactor::add_secret_bytes` 16 字节阈值影响；每次守卫前先对会话 `RunLogRedactor` 调用 `refresh` 读取最新的受限 `IsolatedFile` 投影；`refresh` 失败或会话处于 `digest_only` 时 fail-closed（`-32014`，`policy_denied`）；`<runs_dir>/shim/` 重建放在取得 E-20 双锁之后 | O-8 已批准的比对下限是 8 字节，现有脱敏器从 16 字节起登记（`redact.rs:87–101`，r5 核对）；静默或 PTY 会话中 CLI 回写的新 token，只有 `refresh` 之后才会进入比对集合（`redact.rs:225–252`）；无法确认集合完整时，按红线优先拒绝；shim 在锁之前重建，会让第二个实例改写第一个实例的 shim（Gemini r4 ③、Codex r4 ③） | 把全局脱敏阈值降到 8 字节（影响所有日志的脱敏行为）；只依赖已登记片段；`refresh` 失败时放行 |
| E-35 | **SBPL 信号规则改为 `(allow signal (target same-sandbox))`** | E3 ① 实证：`target self` 下 shell 向后台子作业发 `TERM` 为 `EPERM=1`，交互式作业控制不可用；`same-sandbox` 下返回 0；两个独立 sandbox 之间的同类信号在对照中仍为 `EPERM=1`。放宽范围只限于同一个 Box 内部，跨会话隔离不变 | 保留 `target self`（交互式 shell 不可用）；`(allow signal)` 不加目标限制（可向其他会话和宿主进程发信号） |
| E-36 | **跨 1.1a–1.1c 固定锁序** `spawn_gate → opener_gate → spawn_fd_lock`；`daemon.panic` 释放 `spawn_gate` 之后才取 `opener_gate`；锁内不做长等待。E3 ⓪ 已实测 Darwin 原子 `O_CLOEXEC` 生效且 `ptsname_r` 可用，所以 Darwin 采用原子首选路径，`spawn_fd_lock` 只作为跨平台或降级兜底 | 三把锁分属三个 PR，事先固定顺序可以避免后续 PR 形成锁环（Gemini r4 ①）；E3 ⓪ 的结果让 C.3 原来的「待实测」分支有了结论 | 每个 PR 各自决定锁序；Darwin 也默认启用 `spawn_fd_lock` |
| E-37 | **RA-1 正式 spawn 失败沿用 `TaskStatus::Blocked` + `spawn_failed:`**（2026-11-27，Claude A1 裁决，Gemini 独立复核通过）：不新增 `TaskStatus::Failed` 变体，正式 `spawn` 失败回滚时撤销网关、删除 `runs_dir/<run_id>`、释放租约，终态记 `Blocked`（`reason` 以 `spawn_failed:` 开头）并恰好发一条 `StatusChanged{Blocked}`，`runs.start` 返回 `-32000` | 附录 A.1 与 F-p 未列入 `TaskStatus` 增量；新增变体会破坏现有 CLI 严格反序列化、`--follow` 终态判定与导出审批阻断判断，且不在 O-1 仅针对 `payload.type` 的前向容忍范围内 | 新增 `TaskStatus::Failed`（破坏性变更，需 A2） |
| E-38 | **`PrivacyStatus` 统一 `snake_case` 与 `privacy.matrix` 诚实分类**（2026-11-27，Claude A1 裁决，Gemini 独立复核通过）：`PrivacyStatus` 合并前统一采用 `#[serde(rename_all = "snake_case")]`（`enforced` / `default_only` / `host_visible` / `unverified`），与 `TaskStatus`/`ProfileState`/`LaunchMode` 一致；`host_username` 与 `computer_name_scutil` 按 product-spec §6 如实标 `host_visible`，`timezone_lang` 标 `default_only`；`LaunchAgent` 下 `tcc` 保持 `unverified` 至 E5-a 后补登记机制 | 合并前改线格式为零成本，合并后则为破坏性变更；「无证据标 `unverified`」约束保护性声明（`enforced`），设计上已知暴露的项直报 `host_visible`/`default_only` 不构成过报 | 保留 PascalCase；将已知宿主可见项标为 `unverified` |
| E-39 | **PR 1.1b 首轮 A1 边界裁决**（2026-11-28，Claude A1 裁决，Gemini 独立复核一致）：① `GrantMode::Deny` 仅按精确 host + 路径段前缀匹配（忽略多余 query、fragment、`raw_path_encoded`）；已撤销 `Allow` tombstone 同样忽略 `raw_path_encoded` 并返回 `-32015 grant_revoked`；生效 `Allow` 保持严格校验（`!raw_path_encoded`、`allowed_keys`、`pinned`、`!fragment`）。② 弃用 `HostKeychainSlot` 会话启动为 `digest_only`，调用 `url.open` 按 E-34 失败封闭返回 `-32014 policy_denied`，在 `docs/protocol-v2.md` §4.3 与 `docs/product-spec.md` §12 明确记录。③ `portals.grants_self` 在 `opener_gate` 内完成会话激活与限速检查后即释放锁，再读取 SQLite `portal_grants`。④ `daemon.capabilities.methods` 仅列控制面方法（`CONTROL_METHODS`），不包含仅门户态的 `portals.grants_self` / `portals.invoke`（控制面调用返回 `-32601`）；门户就绪能力保留在 `portals: ["url.open"]` | ① 防止 Box 通过额外 query、`fragment` 或编码路径把 `Deny` / `-32015` 降级为 `Ask` 绕过拦截。② 保密边界优先于已弃用凭据槽兼容性。③ 遵守 C.5 `opener_gate` 内不做同步 SQLite 读取。④ 避免控制面客户端把不可调用的门户方法误判为支持方法 | `Deny` / revoked `Allow` 沿用严格 `ValidUrl::matches`；在 `opener_gate` 内读 SQLite；把 `BOX_METHODS` 暴露在 `daemon.capabilities.methods` |

---

### 附录 F：Owner 拍板记录（A2 / A3）

> O-1～O-4、O-6 与 O-8 已由 Owner 于 **2026-11-27** 确认批准（O-1～O-4 含并入的独立核查 4 项加固意见；O-6 与 O-8 的批准由协调线程转达给 Claude 落盘）。O-5 经 E2 未触发；O-7 仅在 E5 ③ 导入被拒时才触发决策。

| # | 等级 | 事项 | 已批准方案 / 触发条件 | 拍板状态 |
| --- | --- | --- | --- | --- |
| **O-1** | A2 | 协议 v1.3 增量包三处约定扩展：(a) 新增 `TaskEventPayload` 变体按非破坏处理、客户端须容忍未知事件 `type`；(b) `events.push` 之外新增仅在 attach 连接推送的 `sessions.*` 流通知；(c) 新增 ID 前缀 `preq-` | 批准全部三项。1.1a 先升级客户端容忍未知事件类型，1.1b/c 再引入新变体 | **已批准（2026-11-27）** |
| **O-2** | A2 | `url.open` 首期默认白名单形态 | 批准**方案 A**：1.1b 完整交付模板与 `client_id` 固定（及 `redirect_uri`/`scope` 收紧）机制，但 `codex` 与 `agy` 模板在 P1.2 实测登记确切首跳与 `client_id` 前保持空置禁用（期间全部走 Ask，`claude-code` 不签发） | **已批准方案 A（2026-11-27）** |
| **O-3** | A2 | OAuth 本地回调边界 | 批准：P1.1b 不包含回环回调、端口监听和回调中继；P1.2 中 Codex 与 `agy` 个人 OAuth 以「宿主登录 + `subscriptions.capture` + `IsolatedFile`」为基线；设备码与授权码粘贴在 P1.2 实测；回环回调另开任务 | **已批准（2026-11-27）** |
| **O-4** | **A3** | E5 真机实测配合（`launchctl bootstrap/bootout`、临时给终端授予“完全磁盘访问”做 TCC 对照后收回、`example.com` 测拉起浏览器、测从 `~/Documents` 导入） | 由 Owner 本人执行；实现方仅提供脚本与命令清单 | **已确认由 Owner 执行（2026-11-27）** |
| O-5 | A2（条件） | E2 失败：IOKit 属性无法拦截，或拦截后导致 CLI 崩溃 | 推荐：如实把 `privacy.matrix` 中的 `serial_uuid_iokit` 标为 `HostVisible`，并修订 product-spec §6 口径，不阻断 1.1a | **未触发**（E2 ①–③ 夹具通过，CLI 无崩溃，见 §4） |
| **O-6** | A2 | E3 ⑥ 已失败（触发）：双重 fork 后调用 `setsid`、并重挂到 PID 1 的孤儿孙进程无法可靠回收（冻结首领后用 `proc_listchildpids` 递归追踪仍会漏掉，见 §4） | 批准推荐方案：接受为 P1.1 既定剩余限制。对前台/后台进程组及可追踪后代，仍按 `(pid, 开始时间)` 独立核验 `processes_verified`；该项未通过或目录 `cleanup_verified = false` 时标为 `CleanupUnverified`；Phase 2 由 L3 VM 彻底解决。落点：RC-1、§5、附录 G（随 1.1c 同步文档） | **已批准（2026-11-27）** |
| O-7 | A2 / A3（条件） | E5 ③ 的实验组导入被拒（r4 按 E-21 把原 ③ 与 ⑤ 合并为同一个观察）：LaunchAgent 模式下无法从 TCC 受保护目录（`~/Documents` 等）导入 | 推荐：由 Owner 给 `atomiumd` 单独授予“文件与文件夹”权限（A3）并写入文档 | 待实验（仅 E5 ③ 导入被拒时决策） |
| **O-8** | A2 | `url.open` 的 argv 凭据红线守卫：B.1 把完整的规范 URL 作为宿主进程 `/usr/bin/open` 的 argv，而 RB-9 只扫描 Atomium 自己的审计，无法证明命令行中没有凭据（Codex 偏差申请「规范同步与凭据边界」） | 批准：在唤起 `/usr/bin/open -u` 之前的硬性守卫阶段（B.1 第 3 步），检查原始输入和规范 URL（含百分号解码一次后的形式）是否命中 daemon 已知的凭据片段（`SecretRedactor` 中精确登记的值，以及当前会话的 Vault 凭据材料）。**一旦命中，立即拒绝打开，返回 `-32014`（`data.kind = "credential_in_url"`）**，从源头保证已知明文凭据不进入宿主进程的命令行参数（product-spec §2）。验收见 RB-6b；无法识别的未知秘密作为剩余风险记录在 §5 | **已批准（2026-11-27）** |

---

### 附录 G：文档同步清单（随实现 PR 一起修改，不单独开 PR）

| 文档与章节 | 需同步的内容 | 随哪个 PR |
| --- | --- | --- |
| `docs/product-spec.md` §12 | 门户路径从旧的 `runs_dir/<session_id>/portal.sock` 改为 `<runs_dir>/p/<12hex>.s`（E-3）；`url.open` 增加已知凭据守卫（O-8） | 1.1b |
| `docs/architecture-design.md` §3.2 | `RuntimeBackend` 的现状更新到 P1.0 之后；新增 PTY 命令准备路径（E-28） | 1.1a（P1.0 现状部分）、1.1c（PTY 部分） |
| `docs/architecture-design.md` §5.1 | 门户路径（E-3）；live 探针与离线 doctor 的区别（E-17）；无覆盖发布（E-26） | 1.1a（探针部分）、1.1b（门户部分） |
| `docs/protocol-v2.md` §2.4 | 门户路径（E-3） | 1.1b |
| `docs/protocol-v2.md` §4.3 | 新增「v1.2 → v1.3 增量变更日志」，按 PR 逐段追加：1.1a 的方法与 `data.kind`；1.1b 的 Grant、门户、`preq-` 前缀、`-32014` 和 `-32015` 新增的 `kind`；1.1c 的 `sessions.*` 与 attach 流通知（O-1） | 1.1a / 1.1b / 1.1c |
| `docs/protocol-v2.md` §8 | Grant 失效与连接关闭的语义改为 E-23 的写法 | 1.1b |
| `docs/protocol-v2.md` §1 | 在「唯一推送是 `events.push`」后注明 attach 专用连接上的 `sessions.*` 流通知例外（O-1(b)） | 1.1c |
| `docs/architecture-design.md` §3.4 与 §7（P1.1 行）、`docs/protocol-v2.md` §8（`CleanupUnverified` 语义） | **O-6 既定剩余限制**（r5）：macOS L1 无法可靠捕获重挂到 PID 1 的 `setsid` 孤儿孙进程；对前台/后台进程组及可追踪后代，仍按 `(pid, 开始时间)` 独立核验 `processes_verified`，该项未通过或目录清理未通过时标 `CleanupUnverified`；由 Phase 2 L3 VM 彻底解决。§7 P1.1 行中「会话停止后子进程组收尾干净」相应限定为「可追踪的进程组与后代」 | 1.1c |
| `docs/architecture-design.md` §3.2 或 §3.4 | SBPL 信号规则由 `(target self)` 改为 `(target same-sandbox)`（E-35），注明 E3 ① 的实证，以及「同一 Box 内放行、跨会话仍拒绝」的边界 | 1.1c |

---

### 可行性确认（实现负责人开工前填写）

1. **当前环境与工具能否完成**：三 PR 的实现路径可行，1.1a 的完整开工仍有前置条件。
   - **命令实证（2026-11-27）**。`git status --short --branch`、`git rev-parse HEAD` 和 `git diff --name-status 5aa78a3 HEAD` 确认复核前工作树干净，`HEAD=abb8ca8`，与 P1.0 的差异只有本任务卡。`git ls-remote --heads origin main` 返回 `a4ae5f4`，本地 `main` 和 `origin/main` 同值，`5aa78a3` 尚非该 `main` 的祖先。正式实施按本卡 r3 第 155 行等待集成人确认 P1.0 合入及刷新基线。`uname -sm`、`sw_vers` 与 `command -v` 确认当前是 Darwin arm64、macOS 26.7.3（25G342），有 Cargo、Rust、Node、pnpm、`plutil`。读过本机 `man open` 和 `man posix_openpt`。本轮没有 E1–E5、CI 或原生 Seatbelt 运行证据。
   - **源码事实 → 实现判断**。1.1a 可在 `crates/atomium-runtime/src/backend.rs:68–75` 的探针接口、`crates/atomiumd/src/state.rs:328–387` 的启动入口及 `crates/atomiumd/src/rpc/mod.rs:41–77,144–158` 的控制面接入。1.1b 可沿用 `crates/atomiumd/src/transport.rs:56–72,275–314` 的 listener 身份绑定及 `crates/atomiumd/src/rpc/portals.rs:7–21,28–58` 的独立分发和拒绝测试。1.1c 可复用 `crates/atomiumd/src/rpc/sessions.rs:8–34` 与现有 run 生命周期，由 `RuntimeBackend` 持有子进程和 PTY，由 daemon 管会话、租约、授权及关闭顺序。当前两后端均为管道 stdio 加 `process_group(0)`，PTY 路径需要独立的 stdio/进程组准备，避免与 `setsid` 叠加（`crates/atomium-runtime/src/backend.rs:35–65,113–125`、`crates/atomium-runtime/src/macos_seatbelt.rs:364–376`、`crates/atomium-runtime/src/dev_unsandboxed.rs:39–64`）。
   - **双平台判断（静态）**。两平台已有 Rust、TS、脚本及 E2E 矩阵。macOS E2E 默认真 Seatbelt，Linux E2E 显式 dev，Linux 原生 `-32003` 需独立覆盖。`libc` 已由 runtime 使用，`url`/`idna`/`plist` 已锁定，未见必须引入新的依赖类别。Darwin `confstr`、IOKit、TCC、`proc_*`、生产 opener 与 `plutil` 测试需按平台隔离。Linux 用 mock opener、共享协议测试及 dev PTY，进程身份可复用 `/proc` 与 Darwin 分支的现有划分。第二个 CLI bin 落地时须维持现有 `cargo run -p atomium-cli -- …` 的选择（如设置 `default-run`），并回归 `daemon --socket`。（`.github/workflows/ci.yml:57–102,116–190`、`scripts/test_e2e_daemon_client.mjs:183–210,265–287`、`crates/atomium-runtime/src/lib.rs:21–30`、`crates/atomium-core/src/lease.rs:42–91`、`crates/atomium-runtime/Cargo.toml:1–13`、`Cargo.lock:1835,2159,2809,4451`、`crates/atomium-cli/Cargo.toml:1–7`、`crates/atomium-cli/src/main.rs:32–44,420–423`。）
2. **需要先做小实验的假设**（本卡 r3 第 470–488、512–518 行）。
   - **E1**。原生验证精确放行、已知存在的控制面及外会话 listener 拒绝、别名/符号链接/相对路径、父目录不可列举和 Node/Python 启动。先从宿主确认两个拒绝目标可连，`ENOENT`、`ECONNREFUSED`、解释器失败均不能计作 Seatbelt 拒绝。明确⑤是连接禁止目标的相对路径，⑥分别测目录的元数据和枚举，⑦缺失工具或启动退化不能算通过。1.1a 要验证控制面阻断，专属门户放行由 E1 过关后给 1.1b 验收（`crates/atomium-runtime/src/macos_seatbelt.rs:67–98,157–175,244–246`）。
   - **E2**。先用宿主正对照确认两个属性确实可读，再测既有基线、增量策略、直接属性查询和 CLI 生存性，证据仅留布尔结果和退出状态。探针程序或策略无法运行，不能把空输出认作拒绝。预先锁定已安装 CLI、版本和缺项状态，补记 `node-machine-id` 检查是否执行。E2 未通过时暂停受影响的 1.1a，按 O-5 裁决。S1 文档给的是实验规则（`docs/prototypes/s1-native-gui-box.md:118–130`），现策略仅见 sysctl 身份黑名单（`crates/atomium-runtime/src/macos_seatbelt.rs:145–156`）。
   - **E3**。可与 1.1a 并行。原生验收交互、窗口变化、tty 拒绝和 fd 生命周期。先验分配成功且 master/slave 在返回时已有 `FD_CLOEXEC`，再核对并发子进程 fd。Darwin 本机 `man posix_openpt(3)` 的 flags 表只列 `O_RDWR`、`O_NOCTTY`，`ptsname` 也未承诺线程安全，故需实测目标系统、并使用可重入取名或等效同步。验证后台子进程及忽略 TERM 的子进程实际退出。父子树采样无法证明已重挂父进程的后代全可发现是风险推断，⑥需以独立记录的后代身份验收，不能用一次 `kill(-pgid,0)` 代替；无法可靠回收走 O-6（`crates/atomium-runtime/src/process.rs:3–62`、`crates/atomium-core/src/lease.rs:42–99`）。
   - **E4**。路径字节预算命令实算通过，原生绑定及 SBPL 尚待测试。按示例布局，8/32 个 ASCII 字节用户名得 **73/97** 字节，均 ≤103。本机默认临时目录拼路径为 70 字节，规范化后 78，E2E 样式规范化后 97（按当前 Node 临时目录与 `scripts/test_e2e_daemon_client.mjs:186–188` 的前缀计算）。`.s` 加 6 hex 的临时叶长 8，门户最终叶长 14。仍需以规范化后的父目录按字节测最终路径和临时路径，验证 103 成功、104 预检失败，并完整跑 Node/Python 和 `/var` 两种写法。现 `bind_socket` 只绑定临时路径，不能拿它的 bind 成功代替最终连接成功（`crates/atomiumd/src/transport.rs:16–41`）。
   - **E5**。Owner A3。建议在 1.1a 完成生成器及状态报告后做发现路径/TCC/import，1.1b 具备 opener 后补实际拉起浏览器。对照的 TCC 读取须有等效执行条件或可单独归因的 TCC 证据，详见下方偏差。`launch_mode` 启发式只能做分类，需以实际 GUI job 与 TCC 记录佐证（本卡 r3 第 218、439–448、480、515 行）。
3. **验收条件能否实际验证，以及在哪个环境验证**。以下为可测性判断，证据按本卡 §4 的 PR、平台和提交回填，暂不勾选验收。
   - **F-a1 / RA-1 / RA-2 / RA-6**。双平台注入通过、单项失败、策略装载失败、缓存缺失/超期/键变化及强刷；断言 RPC 结构和无运行副作用，Linux 单独断言后端缺失。原生 `doctor` 给七项逐个留证，并对直接出网、localhost 和剪贴板判据排除网络不可达、程序缺失、读取错误等假阳性。当前 direct egress/localhost 仅凭非零退出与无成功标记判拒绝，且旧报告对 Keychain/定位存在非证据式推定（`crates/atomium-runtime/src/macos_seatbelt.rs:404–428,458–517,538–568`）。隐私矩阵用时钟/证据注入覆盖状态优先级，TCC 的目标机正例取自 E5。
   - **F-a2 / RA-3 / RA-4**。两平台用 dev/测试后端验证暂停在钩子、已运行、并发启动/清除、重启锁存和第二实例先失败且第一实例仍 ping。5 秒计时覆盖最多 8 个运行及真实关闭确认，原生复测进程组、网关、状态及租约。1.1a 测它拥有的入口，`grants.create` 与 `sessions.start` 分别到 1.1b/c 追加。现有收尾与锁范围缺口见下方。
   - **F-a3 / F-a4 / RA-5 / RL-1**。双平台用固定路径/环境输入核对生成的 plist 字段和拒绝矩阵，macOS `plutil -lint` 只校验语法。原生加载、默认发现及 TCC 对照按 E5 提交 Owner 证据（本卡 r3 第 47–48、74–76、143、433–448、480 行）。
   - **F-b1 / RB-1～RB-5**。双平台独立 listener + mock 测本会话调用、Ask、自动授权顺序、未知/嵌套字段、方法裁剪、撤销后同连接拒绝与停止后 1 秒内 EOF、任务退出及路径消失。原生用 E1 及真实会话复测路径隔离，F-b1 的自动允许用合成模板/显式 Grant，F-b2 的 `atomium-portal`、PATH、`BROWSER` 三入口只开无副作用地址。待裁决的撤销语义见下方（本卡 r3 第 49–50、80–84、512–515 行）。
   - **RB-6～RB-10**。双平台采用纯 URL 表驱动、计数 opener、注入时钟及重启测试。分别覆盖非法拒绝、合法不匹配进 Ask、过期/耗尽、拒绝/超时/重启/重复/并发频控，及四分支的落盘和推送金丝雀扫描。RB-10 需在跨平台可构建的命令规格层断言 argv、环境、stdin、时限及超时处理，mock 仅消费规格，CI 禁真实打开（本卡 r3 第 85–111、332–395 行）。
   - **RB-11 / RB-12**。双平台使用同一个 103 字节产品限制，断言无租约、无 run 目录、临界长度真的连通、UID/mode、预置符号链接/普通文件保持原样。E4 给原生证据（本卡 r3 第 112–113、423–431、479 行）。
   - **F-c1～F-c3 / RC-1～RC-6**。双平台 dev PTY 验 Shell/Python/TUI、SIGWINCH、detach/回放/缺口、takeover 后老连接失权及输入/尺寸/订阅边界；另外测 Linux 原生拒绝。原生 Seatbelt 验 RC-1、RC-2、F-c1/c2。RC-4 用固定吞吐负载、相同订阅与并行 run 的有/无 PTY 对照，区分 PTY 读慢型客户端与正常审计订阅者，观测服务端 Lagged 分支、同一平台 RSS 差值与延迟中位数。建议把 SQLite 增量定义为该会话新增事件行的序列化字节，另报 DB/WAL 物理增量。RC-5 的扫描对象是持久化及审计流，attach 可能合法回显同一字节（本卡 r3 第 51–53、117–139、192、450–460 行）。现有 E2E 覆盖 run、workspace、候选及审批链（`scripts/test_e2e_daemon_client.mjs:316–456`）。
   - **F-p**。双平台跑绑定生成/零漂移与旧帧回归；新旧事件混合时跳过未知 `payload.type` 仍推进 TS 游标，CLI 原等待循环已跳过解码失败。TS 当前只是类型断言且自动订阅，attach 需单独 transport；桌面事件格式化的穷举 switch 要随新增已知变体更新。现有 SQLite 回放严格反序列化，O-1 的客户端前向容忍不能证明写入新事件后可降级回 v1.2 daemon。建议明确 F-p 的 `serde(default)` 适用于旧结构的新增可选字段，新 DTO 必填安全字段缺失仍拒绝（`crates/atomium-protocol/src/lib.rs:114–161,166–182,268–289,464–490`、`crates/atomium-core/src/lease.rs:417–457`、`crates/atomium-cli/src/main.rs:305–329`、`packages/atomium-client/src/client.ts:105–118,250–258`、`apps/desktop/src/panelController.ts:93–107`、本卡 r3 第 54、201–209、512 行）。

### 偏差申请（发现规格问题时填写，暂停受影响部分）

**r5 实施偏差申请：RA-1 正式 spawn 失败的线上状态（已裁决 r6：A1，E-37，Claude，2026-11-27）**

- RA-1 要求本次策略预检通过后、正式 spawn 失败时沿用既有回滚并标为 `Failed`。基线 `e33f94f` 的 [`TaskStatus`](../../../crates/atomium-protocol/src/lib.rs#L80) 没有此变体，实施后的 [`spawn_failed` 分支](../../../crates/atomiumd/src/session_engine.rs#L637) 保留基线的 `Blocked`。F-p 限定协议增量为附录 A，A.1 未列 `TaskStatus` 增量。O-1 的前向容忍针对未知的 `payload.type`，已有 `status_changed` 中的新 `status` 值不在该约定内。
- 影响：增加 `Failed` 会改变 `RunRecord.status` 和既有事件的值域。直接保留 `Blocked` 会与 RA-1 的字面验收条件不一致。暂停正式 spawn 失败的状态与事件编码调整。前置门禁、回滚资源和其他验收项可继续实现。
- 方案：建议 Claude 按 A1 确认 RA-1 使用现有 `Blocked` 与 `spawn_failed` 原因，同时断言租约和目录已释放。若要求新增线上 `Failed`，需由 Owner 按 A2 裁决协议范围和客户端兼容约定。

> 开工前复核意见（Codex，`db82f2d`）。**r4 状态：全部已裁决**。A1 项由 Claude 裁决，见下方「r4 裁决汇总」与附录 E 的 E-16～E-29；需要 A2 的 argv 凭据边界已由 Owner 批准为 O-8。原文保留，不做改写。

- **1.1a 阻断项（RA-1）**〔**已裁决 r4**：E-16、E-17〕。源码事实是 `prepare_run_env`、租约和 `Prepared` 写入都早于真实命令 spawn，后端同步 `spawn()` 只确认执行了 `sandbox-exec` 包装程序，策略装载失败可能稍后以子进程退出呈现。缓存模板通过也不能证明每次渲染都可装载（`crates/atomiumd/src/session_engine.rs:217–239,350–380,413–504`、`crates/atomium-runtime/src/backend.rs:50–59`、`crates/atomium-runtime/src/macos_seatbelt.rs:284–292`）。因此当前路径不能满足 RA-1 的 `-32003` 与零运行副作用（本卡 r3 第 58、464–466 行）。建议由 Claude（A1）确认在租约/目录/记录之前验证必选探针和策略装载的方案，明确临时探针夹具与正式 run 的界线，用不同注入分别验证探针失败及本次策略渲染失败。若只能做到事后回滚而需改变 RA-1 语义，交 Owner（A2）。
- **1.1a 阻断项（F-a2、RA-3、RA-4 的关闭与锁范围）**〔**已裁决 r4**：E-18、E-19、E-20〕。挂起钩子现在位于登记 `active_runs` 前，且无锁存与 spawn 共用的临界区。正常退出分支先杀进程后撤网，网关 `revoke()` 只发通知，当前取消等待最多 5 秒后仍可能读回中间状态。SQLite 自带 5 秒 busy timeout，两路日志各可等 2 秒。按 DB 父目录加锁若置于状态打开之后，第二实例已可能执行恢复。终端默认 DB 与 LaunchAgent DB 路径不同却可指向同一控制 socket，单 DB 目录锁无法覆盖 C.2 声称的这类互斥。建议 A1 确认启动期先取锁，明确 DB 与 socket 的互斥域并分别测试；串行化锁存、待启动登记与最终 spawn 许可，使暂停点可撤销；网关/门户关闭有完成信号，收尾并发但按每会话核验顺序。明确 5 秒的计时范围及忙库/清理失败结果，重复调用幂等应比较锁存、状态与事件副作用，`elapsed_ms` 和本次处理计数需确认比较规则。（`crates/atomiumd/src/session_engine.rs:442–486,623–671,818–906`、`crates/atomiumd/src/state.rs:80–118,328–387`、`crates/atomium-gateway/src/egress.rs:25–37,84–137`、`crates/atomium-core/src/sqlite_security.rs:45–48`、本卡 r3 第 46、67–75、243–247、441–448 行。）
- **1.1a 探针和 E5 判据待澄清**〔**已裁决 r4**：E-17、E-21，RA-6 已补充部分重跑口径〕。当前 `doctor` 是独立进程直接调用后端，后端只拿合成夹具，不知道真实 daemon socket（`crates/atomium-cli/src/main.rs:383–418`、`crates/atomium-runtime/src/backend.rs:68–75`、`crates/atomium-runtime/src/macos_seatbelt.rs:379–402`）。建议真实 listener 绑定且准备就绪后再生成含真实路径的证据，在接收启动请求前完成该轮强探针；离线 `doctor` 的 canary 结果无法替代真实 socket 证据。部分强刷不能以通过子集覆盖完整缓存，失败/过期/配置变更应使关联项失效；`launch_mode` 的启发式不能代替 E5，需规定证据登记、失效和 RA-6/F-a1 状态优先级。E5 当前对照为 dev，实验组按 plist 禁 dev，Seatbelt 可能独立拒绝该路径。建议保持 O-4 授权范围，使用对照/实验组同等的宿主读取路径或用 TCC 自身的归因证据判定，并关联 OS build 与 daemon 身份。若需增加权限或改变验收，交 Owner。`url.open` 步骤依赖 1.1b，E5 整体无法在 1.1a 写代码前完成。（`crates/atomium-runtime/src/macos_seatbelt.rs:222–246`、本卡 r3 第 45、59–66、76、218、239–241、439–448、462–480、515 行。）
- **1.1b 阻断项（授权线性化）**〔**已裁决 r4**：E-22、E-23〕。B.1 的 SQLite 校验/扣减事务单独无法约束提交到实际 opener 启动之间的 `revoke` / `panic` / `stop`；持有事务等待 120 秒裁决或 10 秒 opener 会争用同库租约和事件写入。建议短写事务加显式串行的 opener 启动许可，覆盖自动允许、Ask 一次允许、撤销、stop 和 panic，用屏障确定谁先赢，长等待在事务外。监听器外还要有可取消的已接入连接与 pending，空闲、Ask 中和停止后的情况均可验证。RB-5 要求同连接下一请求 `-32015`，而协议状态机要求失效后在途连接立即关闭，B.3 对耗尽/到期又指定 Ask。需明确显式 revoke、自动失效及仍有其他匹配 Grant 时的行为，以及匹配 `Deny`/`Allow`/`Ask` 的优先级、无 Grant 的一次允许如何通过事务，和 120 秒等待是否另含 opener 时限。Claude 确认可兼容语义，涉及变更已接受边界时交 Owner。（`crates/atomiumd/src/transport.rs:58–72,278–314`、`crates/atomium-core/src/sqlite_security.rs:45–48`、`crates/atomium-core/src/lease.rs:209–218,417–424`、`docs/protocol-v2.md:26–30,224–225,232–239`、本卡 r3 第 84、101、283–301、345–380 行。）
- **1.1b 阻断项（RB-6/7/9/12）及落地建议**〔**已裁决 r4**：E-24、E-25、E-26〕。`url 2.5.9` 的 `src/parser.rs:860–931,1300–1326` 会省略空 userinfo、折叠编码点段。建议 A1 明确原始 authority 与原始 path 的前置标志检查，分别维持硬拒绝与降级 Ask，匹配/摘要/opener 使用同一规范 URL。RB-9 的 24 字节任意高熵 `reason` 不能只复用当前精确/形态匹配器（其通用 Base64 规则起点为 40），公开 query 键的值也仍由 Box 控制。应明确高熵/解码检查、原因摘要和预览的允许字段并保留独立金丝雀断言，避免原始载荷进入解析错误/日志；四分支用合成 Grant 测试，不启用待 P1.2 登记的模板。现 `rename` 可覆盖目标，portal 发布需独立保证拒绝已有异常节点且不误删其他 listener，配合 daemon 私有目录、无覆盖发布及崩溃回收。B.7 还需明确 `atomium-portal-open` 的实际安装入口；`BROWSER` 当前允许由请求提供，注入时要落实服务端拥有该键。（`Cargo.lock:4451–4460`、`crates/atomiumd/src/redact.rs:37–72,110–159`、`crates/atomiumd/src/transport.rs:16–41,291–312`、`crates/atomiumd/src/session_engine.rs:35–65,393–407`、`crates/atomium-runtime/src/macos_seatbelt.rs:84–98,284–310`、本卡 r3 第 85–113、332–395、410–430、513 行。）
- **1.1c 阻断项（A.3 与 RC-1）**〔**已裁决 r4**：E-27、E-28、E-29〕。Serde 的 [flatten 约束](https://serde.rs/attr-flatten.html) 不支持与 `deny_unknown_fields` 组合；建议在保持 A.3 扁平线格式的前提下以严格 DTO 或等效显式解码复用 `validate_run_request_security`，且保留 v1.2 `runs.start` 的反序列化行为。现进程组 helper 的 TERM 等待为 300 ms、无后代集、无返回核验结果，`cleanup_verified` 只看目录。RC-1 需要独立的进程核验、PID 复用保护和停止/取消/熔断顺序断言，E3 ⑥ 未通过时走 O-6。PTY fd 读写调度须有界，慢 attach 不能阻塞读环；以 attach 代次隔离 takeover 与输入/resize 竞态，并确认 start/stop 与 `runs.*` 的状态映射。建议在原生与 Linux dev 分别验证关闭/EOF、信号和进程组。（`crates/atomium-protocol/src/lib.rs:166–182,191–198`、`crates/atomiumd/src/session_engine.rs:67–112,818–834`、`crates/atomium-runtime/src/process.rs:3–62`、本卡 r3 第 117–139、203–207、305–326、450–460、478、517 行。）
- **规范同步与凭据边界**〔**已裁决 r4**：凭据边界为 O-8（Owner A2 已批准），规范同步见附录 G〕。实现 PR 应按 O-1 同步协议推送、前缀与增量记录，并按 E-3 同步路径。产品规格 §12、架构 §5.1、协议 §2.4 仍写旧门户路径，架构 §3.2 的 RuntimeBackend 现状也早于 P1.0。B.1 指定把完整规范 URL 作为宿主进程 argv，RB-9 的扫描只覆盖 Atomium 审计，无法证明命令行无凭据。需要在 1.1b 前裁决已知凭据进入 URL 时的拒绝边界及 argv 合同。扩大硬拒绝范围或改变唤起方式按章程分级审批，现有红线仍适用。（`docs/product-spec.md:29–36,118–122,180–181`、`docs/architecture-design.md:118–123,203–217`、`docs/protocol-v2.md:7–21,242–247`、本卡 r3 第 110–111、344–349、490、512 行。）

#### r4 裁决汇总（Claude，A1；2026-11-27）

| 偏差项 | 裁决 | 落点（正文条款） | 是否改变已接受的验收语义 |
| --- | --- | --- | --- |
| RA-1：预检顺序 | **采纳**：在副作用之前做探针校验和本次策略的可装载性预检，两类失败使用独立的注入点 | RA-1、C.4、E-16 | 否。这是在**兑现**原有的零副作用承诺 |
| RA-2⑤：doctor 与真实 socket | **采纳**：离线 doctor 只用金丝雀；live 探针在绑定之后、处理启动请求之前执行 | RA-2⑤、C.4、E-17 | 否 |
| F-a2 / RA-3：熔断序列化与 5 秒口径 | **采纳**：`spawn_gate` 同一临界区；按端到端计时并给出分段预算；幂等只比较最终状态和副作用；SQLite 忙时标 `CleanupUnverified`；新增 `latch_persisted` | F-a2、RA-3、A.1、E-18、E-19 | 否。这是在澄清原有口径 |
| RA-4：锁范围 | **采纳**：DB 目录锁加 socket 锁，都在 `DaemonState::open` 之前取得；三种情形分别测试 | RA-4、C.2、E-20 | 否。补上了 C.2 原本声称、但没有做到的互斥 |
| E5：TCC 归因混杂 | **采纳**：两组都由 daemon 自身执行 `workspaces.import`，读取条件等价，以 TCC 自身的归因为准，绑定 `os_build` 和 cdhash，拆成 E5-a 和 E5-b | E5、RA-6、O-7、E-21 | 否。O-4 的范围不变，实测中不再使用开发模式 |
| 1.1b：授权线性化 | **采纳**：短事务加 `opener_gate`；优先级 `Deny` > `Allow` > 显式撤销 > `Ask`；一次允许不需要 Grant；120 秒与 10 秒分开计时 | B.1 第 6 步、B.2、B.4、RB-5、RB-7、RB-8、E-22 | 否 |
| 1.1b：RB-5 与协议 §8 的冲突 | **以 RB-5 为准**：revoke 不断开连接，返回 `-32015`；stop、cancel 和 panic 才关闭连接。1.1b 中同步修订 §8 | RB-5、B.2、附录 G、E-23 | 否。修订的是协议文档中早于实现写成的措辞 |
| 1.1b：URL 原始边界 | **采纳**：原始 authority 中的 `@`、整段点段（含编码形式）硬拒绝，段内编码字符降级为 Ask | B.1 第 1 步、RB-6、RB-7、E-24 | 否。在原有分档内细化 |
| 1.1b：RB-9 高熵脱敏 | **采纳**：专用的 ≥ 24 字节检测器，原样和解码后各检测一次；`query_preview` 不能绕过；解析错误不回显 | B.4、B.5、RB-9、E-25 | 否 |
| 1.1b：无覆盖发布 | **采纳**：portal socket 直接 bind，不做 `rename`；核验父目录；unlink 前核对 `(dev, ino)` | RB-12、E-26 | 否 |
| 1.1b：`BROWSER` 与 shim 装配 | **采纳**：`BROWSER` 加入服务端保留键；`default-run = "atomium-cli"`；`<runs_dir>/shim/` 中的符号链接指向同级的 `atomium-portal`；`extra_read_paths` 精确放行 | B.7、E-26 | 否 |
| argv 凭据边界 | **交 Owner（A2），已批准为 O-8**：命中已知凭据片段就返回 `-32014`（`credential_in_url`） | B.1 第 3 步、RB-6b、附录 F、§5 | 是，扩大了硬拒绝范围，因此按 A2 处理并已获批 |
| 1.1c：严格扁平 DTO | **采纳**：显式列出同构字段，加 `deny_unknown_fields`，再加字段一致性测试；`runs.start` 保持兼容 | A.3、E-27 | 否 |
| 1.1c：PTY 与 `setsid` | **采纳**：与 `process_group(0)` 解耦；E3 实测 `O_CLOEXEC`，失败时回退到 `spawn_fd_lock`；使用可重入取名 | C.3、E3、E-28 | 否 |
| RC-1 / RC-4 / F-p 口径 | **采纳**：进程核验独立并防 PID 复用；RC-4 按事件行的序列化字节计算，物理增量单独报告；`serde(default)` 只用于既有结构体 | RC-1、RC-4、F-p、E-28、E-29 | 否。这是在澄清 |
| 规范同步 | **采纳**：按附录 G 随各实现 PR 同步 | 附录 G | 否 |

**保留的异议与推断**（章程 §6）：
- E-19 的分段预算、E-16 的预检耗时、E-22 中「全局闸门争用可以忽略」都是**推断**，由实现阶段实测并回填到 §4。如果实测与推断不符，提交新的偏差申请。
- 以上裁决都是设计决定，**没有任何运行证据**，macOS 原生行为未验证。

### 评审记录

| 评审者 | 针对提交 | 实际访问范围 | 结论 | 阻断项 / 建议 / 新需求 |
| --- | --- | --- | --- | --- |
| Claude（设计一致性） | r2（`2e67aa1` 上修订） | 读文档与仓库源码、实算路径、查 `man open`；未跑代码与 E1–E5 | r2 起草完成（不得自审） | 提出 B.3 `client_id` 固定、B.6 回调边界、C.1 缩路径、C.3 流分离 |
| Gemini（R2 关键假设核查） | r2 工作区修订稿 | 全文读卡并核对 `macos_seatbelt.rs`、`Cargo.lock`、macOS 26.7.3 `man open` 与路径长度；E1–E5 未跑 | 通过（4 项建议已并入 r3） | 无方向性阻断项；4 项加固建议（`O_CLOEXEC` PTY、`p/<12hex>.s`、`redirect_uri`/`scope` 与键名脱敏、`p/` metadata 与 shim 拒非 URL 参数）已合入 r3 |
| Codex（实现负责人复核与可行性确认） | `abb8ca8`（r3） | 读章程、角色提示、AGENTS、产品/架构/协议与 S1 相关段落，静态核对 runtime、daemon、protocol、core、CLI、TS 客户端/桌面端、E2E、CI 和锁文件；只读核验 git 基线、OS/工具、man 与路径字节数；未跑门禁或 E1–E5 | 三 PR 结构可行；正式 1.1a 待 P1.0 集成基线、RA-1 预检与 RA-3/4 并发口径及 E2 原生证据。macOS 原生行为未验证 | RA-1 策略装载晚于副作用，真实 socket 探针与离线 doctor 证据需分开；待 spawn、熔断及跨 DB 同 socket 须明确互斥；E5 有 Seatbelt/TCC 混杂；1.1b 待裁决撤销/Ask、URL 原始边界、审计和无覆盖发布，1.1c 待解决严格扁平解码及 PTY/后代回收，详见上方偏差申请。 |
| Claude（技术负责人 A1 裁决） | `db82f2d` 上的 r4 修订（未提交） | 读章程、角色提示词和本卡全文（含 Codex 的可行性确认与偏差申请）；只读核对 `crates/atomium-cli/Cargo.toml`（尚无 `default-run`，也没有第二个 bin）、`session_engine.rs::caller_env_key_allowed`（`BROWSER` 目前不在保留键中）、`RunStartRequest`（没有 `deny_unknown_fields`）、`Cargo.lock`（`url` 2.5.9）、`redact.rs::SecretRedactor`、`docs/protocol-v2.md` §7 与 §8；用 `git ls-remote` 和 `gh pr view 7` 核对基线。没有运行代码、门禁或 E1–E5 | r4 可执行定稿：Codex 的 7 项偏差全部裁决，16 个子项见「r4 裁决汇总」；O-8 已按 Owner 的 A2 批准落盘 | 新增 E-16～E-29、RB-6b、附录 G。**1.1a 和 E1–E4 的开工条件**：E1–E4 立即可开工；1.1a 的设计不再受阻，但实现提交必须等 PR #7 合入后 rebase，并刷新 §3 的基线 SHA。r4 由 Claude 撰写，需要 Gemini 对 E-16～E-29 与 O-8 做 R2 关键假设核查，Codex 复核是否可以实现 |
| Gemini（R2 关键假设核查，r4 复核） | r4 修订稿（刷新基线至 `main` `b8b8606`） | 通读 r4 全文（E-16～E-29、O-8、RB-6b、E5、附录 G），并实读 `crates/atomiumd/src/redact.rs`、`crates/atomium-runtime/src/macos_seatbelt.rs` 及 `git diff 5aa78a3..main`；未运行代码或 E1–E5 | 通过（无阻断项；附 4 项实现与实验留意点，macOS 原生行为待 E1–E5 实测） | ① **1.1a 并发与预算**：`runs.start`/`sessions.start` 须在 E-16 探针/策略预检之前先快拒 `panic_latched`（`-32002`）并在 `spawn_gate` 内二次复核，避免锁存期间仍 spawn 探针夹具或被 `-32003` 掩盖；跨 1.1a–1.1c 固定锁序 `spawn_gate → opener_gate → spawn_fd_lock`（`daemon.panic` 设锁存并快照后即释放 `spawn_gate`，再取 `opener_gate`）；`flock` 锁文件退出时不得 unlink（防 inode 分裂竞态）；`daemon.panic` 中 stdout/stderr 读取任务在 `SIGKILL` 核验后须限时排空/中止，避免 2 秒串行等管耗尽 5 秒预算；live 控制面探针在配置路径与规范路径不同时同时测别名（覆盖 `/tmp` → `/private/tmp` 与 `/var`）。② **1.1b 撤销语义澄清**：B.2 优先级第 3 项（`-32015 grant_revoked`）应仅匹配被显式 `revoke` 的 **`Allow` Grant**，避免撤销 `Deny`/`Ask` 规则后反而永久以 `-32015` 拒绝（建议 1.1b 落地时确认）。③ **1.1b O-8 与 `redact.rs` 衔接**：现有 `SecretRedactor::add_secret_bytes` 过滤阈值为 `>= 16` 字节，低于 O-8 规定的 `>= 8` 字节（短上游代理口令需单独纳入）；且 `url.open` 执行 O-8 前须先对会话 `RunLogRedactor` 触发 `refresh` 读取 `IsolatedFile` 最新投影，防静默/PTY 会话刷新后的新 token 绕过；`<runs_dir>/shim/` 重建必须在 E-20 双锁之后执行。④ **1.1c / E3 观察点**：`macos_seatbelt.rs:136` 当前为 `(allow signal (target self))`，E3 ① 需实测交互式 shell Ctrl-C 与子作业信号是否可用，或需评估 `(target same-sandbox)`。 |
| Codex（r4 复核与 E1–E4 最小实验） | `40bd539` | macOS 26.7.3 `25G342` arm64，原生 `sandbox-exec` 前置自检退出 0。核对 P1.0 基线及 E-16～E-29、O-8、附录 G、Gemini 四项提醒。运行 §4 所列 `out/p1-1-exp/` 夹具及证据断言 | 可启动 1.1a 已明确范围。E-16 用未创建的目标路径可装载，E-17 live 与离线证据分别接入，E-18～E-20 的闸门、预算、双锁有明确落点，E-21 等 Owner 的 E5。E-22～E-26、O-8 可在独立门户分发、授权事务及凭据读取处落地，E-27～E-29 的扁平 DTO、独立 PTY 准备与审计口径可实现。附录 G 的文档同步位置与当前源码和文档相符。E1/E4 夹具通过，E2 属性拒绝和 CLI 存活通过，E3 ① 子作业信号与 ⑥ 回收失败，O-5 未触发，O-6 已触发 | Gemini ①：锁存先快拒，spawn 前在闸门复核，锁序 `spawn_gate → opener_gate → spawn_fd_lock`，锁文件保持同一 inode，日志收尾共享总预算，真实配置路径及规范路径分别建证。需 Claude 确认 RA-5/C.2 显式允许 `ATOMIUM_USE_MACOS_KEYCHAIN` 与 `*KEY*` 模式拒绝的优先级；并将运行预检 spawn 与锁存竞态纳入 1.1a 测试。②：建议将撤销墓碑限定 `Allow`，需 Claude 确认；RB-5/E-22 还需统一 opener 先持闸门但 panic 已提前锁存时的胜负。③：O-8 需单独涵盖 8–15 字节已知凭据，对静默/PTY 会话在守卫前读取最新受限投影，shim 在双锁后重建。④：`same-sandbox` 对照修复同会话子作业信号，1.1c 策略待 A1，后代回收 O-6 待 Owner。E4 只需按证据更新字节预算，真实控制面 live、CI 门禁和 E5 未验证 |
| Claude（技术负责人 r5 修订） | `1ab8620` 上的 r5 修订（未提交） | 读章程与本卡全文（含 §4 的 E1–E4 证据、Gemini r4 复核与 Codex r4 复核）；只读核对 `crates/atomium-runtime/src/macos_seatbelt.rs:136`（现为 `(allow signal (target self))`）、`crates/atomiumd/src/redact.rs:87–101`（`add_secret_bytes` 的 16 字节阈值）与 `:225–252`（`RunLogRedactor::refresh`）、`crates/atomiumd/src/state.rs:359`（`ATOMIUM_USE_MACOS_KEYCHAIN` 读取）、`docs/architecture-design.md` §3.4 与 §7。没有运行代码、门禁或实验，没有修改其他文件，也没有勾选任何验收项 | **r5 定稿；PR 1.1a 的开工条件已全部满足**：基线已在 `main` `b8b8606`；E1–E4 的原生夹具证据已登记；Gemini r4 与 Codex r4 提出的全部待确认项都已裁决；所有触发的 Owner 决策（O-6）已批准；1.1a 不再有未决的规格歧义。剩余的 E5（A3）按设计在 1.1a 完成生成器和状态报告之后执行，不阻塞开工 | **修改范围**：头部状态与修订记录；RA-1、RA-2⑤、RA-3、RA-4、RA-5、RB-5、RB-6b、RC-1、RC-2；§5；B.1 第 3 步与第 6 步、B.2、B.7；C.1、C.2、C.3、C.4，新增 C.5；E-3；新增 E-30～E-36；附录 F（O-5 未触发、O-6 已批准）；附录 G（O-6 与信号规则）。**裁决摘要**：① O-6 按 Owner 批准落为既定剩余限制（`processes_verified` 只表示「可追踪身份已消失」）；② 1.1a：C.2 的 7 键精确白名单优先于 `*KEY*` 等凭据样式（E-30）；启动时在 E-16 之前快拒 `panic_latched`，在 `spawn_gate` 内复核，锁存优先于 `-32003`，预检夹具竞态纳入 RA-3；锁文件不 unlink；日志排空共享 ≤ 250 ms 并计入 5 秒；live 探针对配置路径与规范化路径分测（E-31）；③ 1.1b：撤销墓碑只针对 `Allow`（E-32）；panic 与 opener 以 spawn 前对锁存的最后一次 `SeqCst` 读取为唯一线性化点（E-33）；O-8 覆盖 8–15 字节，守卫前 `refresh`，`refresh` 失败 fail-closed，shim 在双锁后重建（E-34）；路径预算修正为 73/97 字节；④ 1.1c：信号规则改为 `(target same-sandbox)`（E-35）；锁序 `spawn_gate → opener_gate → spawn_fd_lock`，Darwin 用原子 `O_CLOEXEC` 与 `ptsname_r`，`spawn_fd_lock` 只作兜底（E-36）。**需要复核**：r5 由 Claude 撰写，E-30～E-36 需要 Gemini 做关键假设核查（重点是 E-33 的线性化点、E-34 的 fail-closed 分支、E-35 的信号边界），Codex 在 1.1a 实现时复核 E-30、E-31 能否实现。E-30 ④ 的 250 ms 与 E-19 的其他分段预算一样是**推断**，以实测为准 |
| Gemini（R2 关键假设核查，r5 复核） | r5 修订稿（基于 `1ab8620`） | 逐行核对 Claude r5 diff（E-30～E-36、O-6、RC-1/RC-2、B.1/B.2/B.7、C.1–C.5、§5、附录 F/G），并对照 `crates/atomiumd/src/redact.rs:225–250` 与 E1–E4 原始证据 `out/p1-1-exp/e{2,3}/results.json`；未改动代码或跑门禁 | **通过（无阻断项；批准进入 PR 1.1a 编码）** | ① **E-30/E-31（1.1a）**：7 键精确白名单优先于 `*KEY*` 模式、锁存先快拒再进 `spawn_gate` 且优先于 `-32003`、锁文件不 unlink、日志排空 ≤ 250 ms（总预算最坏 4.75s ≤ 5s，待实测）、live 探针分测配置与规范路径均严密无漏洞。② **E-32/E-33（1.1b）**：撤销墓碑仅限 `Allow` 无反例；以 `opener_gate` 内事务提交后、spawn 前最后一次 `SeqCst` 读取锁存作为 panic/opener 唯一线性化点，四种交错均确定无死锁；因 panic 随后立即撤销会话全部 Grant，不回滚已扣减配额无复用风险。③ **E-34（1.1b）**：`refresh` 失败或 `digest_only` 时 fail-closed 可防被攻陷 Box 借删除/破坏投影文件绕过 O-8；**唯一实现提醒**：无 `IsolatedFile` 投影的会话（`relative_path = None`，如 API Key）须按 `redact.rs:227` 返回 `Ok(())`，不得误判为 `refresh` 失败。④ **E-35/E-36（1.1c）**：`(target same-sandbox)` 有 E3 ① 同会话成功与跨会话 `EPERM=1` 实证，且仅在 1.1c 随 RC-2 边界测试一并落地并刷新 `sbpl_template_digest`；跨 PR 锁序无环。⑤ **O-6**：已准确按 Owner 2026-11-27 批准口径落入 RC-1、§5、附录 F 与附录 G。 |
| Gemini（R2 独立代码评审，PR 1.1a 首轮） | `b56e6ed`、`7246f1c` | 实读 `probes.rs`、`isolation.rs`、`panic_control.rs`、`instance_lock.rs`、`launchagent.rs`、`session_engine.rs`、`state.rs`、`egress.rs`、`store.rs`、`sqlite_security.rs`、`protocol/src/lib.rs`、`rpc/mod.rs`、CLI/TS/Desktop/E2E diff；未跑门禁 | **暂不合并（待修阻断与高优项）** | 提出 5 项具体发现（G-1～G-5）：① **G-1（阻断）** `direct_egress_denied` 强要求宿主直连 `1.1.1.1:80` 会误伤离线与企业代理环境；② **G-2** `launchagent` 不应 `chmod 0700` 宿主共享目录 `~/Library/LaunchAgents`；③ **G-3** `privacy.matrix` 三项设计暴露状态与 RA-6 E5 登记边界；④ **G-4** live 探针未把 `c.sock` 金丝雀纳入测连且 `notes` 误标离线；⑤ **G-5（② 阻断）** `pending_runs` 早于记录登记、熔断路径存在无预算上限的同步 `runs.get`、plist 未校验规范化 socket 路径 ≤ 103B。同时独立复核 Claude 裁决的 E-37、E-38 及 I-1～I-5 均合理无冲突。 |
| Claude（R2 设计一致性评审与 A1 裁决，PR 1.1a 首轮） | `b56e6ed`、`7246f1c` | 实读 `e33f94f..7246f1c` 全部重点源码与文档增量、`out/p1-1a-validation/` 与 `out/p1-1-doctor/` 证据，并对本机序列号/UUID 及常见凭据形态逐字扫描（0 命中）；未编译运行代码或执行 `launchctl` | **暂不合并（3 项阻断 + 10 项本轮建议；RA-1 偏差按 A1 裁决沿用 `Blocked`）** | **A1 裁决**：E-37（RA-1 正式 spawn 失败沿用 `Blocked`/`spawn_failed:`，不增 `Failed`）、E-38（`PrivacyStatus` 统一 `snake_case` + `host_username`/`computer_name_scutil`=`host_visible`、`timezone_lang`=`default_only`，E5 登记留待 E5-a 后）。**阻断**：B1（G-1 重做 `direct_egress_denied` 三分类纯函数+矩阵单测）、B2（G-5② 熔断改绝对截止时间并消除/限时 DB 读+补注入延迟测试）、B3（补 RA-1 正式 spawn 失败回滚单测）。**建议（本轮一并修）**：G-2、G-3、G-4、G-5①、G-5③、I-1（统一策略渲染，用户程序解析错返 `-32602`）、I-2（剪贴板宿主查询改进程内 FFI 且接受 `0`/`1102` 兼容无头 CI/SSH）、I-3（`daemon.panic`/`privacy.probe` 将 `Null` params 视同 `{}`）、I-4（限制 `RUST_LOG` 为 `error\|warn\|info` 并打印继承键）、I-5（`PrivacyStatus` `snake_case`）；I-6/I-7 记入 §5 后续演进。 |
| Gemini（R2 终审复核，PR 1.1a 次轮） | `e16d1ee` 及 B1 Python 3.9 超时修复 | 逐行核对 `72af50a..e16d1ee` 全部 15 文件改动，确认 B2/B3 与 10 项建议闭环；对 Claude 次轮检出的 B1 `/usr/bin/python3`（3.9.6）`socket.timeout` 遗漏已按精确建议改为 `except (TimeoutError, socket.timeout)` 并补系统 Python 3.9 超时单测 | **次轮通过（已由下方 `93b6b09` 终审签字并合入）** | 无剩余阻断项；仅记 1 条 1.1b 过渡提醒：`session_engine.rs:192-196` 在 1.1b 新增不同 `-32003` `kind` 前改为直接透传 `RpcErr`。 |
| Claude（R2 终审复核，PR 1.1a 次轮） | `e16d1ee` | 逐行读 `72af50a..e16d1ee` 全部 15 文件、`revision.json` 13 份产物 SHA 校验及真实序列号/UUID/用户名路径 0 命中扫描；实测本机 `/usr/bin/python3` 3.9.6 `socket.timeout` | **次轮通过（已由下方 `93b6b09` 增量复核并合入）** | B1 阻断已按要求改为 `except (TimeoutError, socket.timeout)` 并补 `/usr/bin/python3` 单测，已于下一行完成最终增量确认与合并；另 3 条非阻断观察（95B 单测覆盖、超时活动运行短期读态、`panic_gate` 超时 `-32000` 文档补充）留待后续。 |
| Claude（R2 终审复核，PR 1.1a 增量 `e16d1ee..93b6b09`） | `93b6b09514df9ad4f72c83f939305a93b9bf07ca` | 只读核对 `git diff e16d1ee..93b6b09`（共 7 个文件）及 `panic_control.rs` / `session_engine.rs` / `store.rs` / C.5 / E-19 上下文；未运行代码或修改文件 | **已合并（批准按 `93b6b09` 合入 `main @ 3431436`，签字评论 `https://github.com/JadeSnow7/atomium-cli-prototype/pull/8#issuecomment-7220286304`；A3 E5-a 目标环境验证按 §5.5 另计未验证）** | 0 阻断；确认 C.5 锁序、E-19 5 秒/≤500ms 口径、`retry_cleanup` 启停同步、权限硬化与红线均满足。附 3 条 1.1b 非阻断观察：① 重试记录保留原始 `cleanup_verified`/`status` 并断言 `runs.get` 终态；② C.5 补记叶锁、§4 回填 `1500/400/200/150 ms` 及串行提交说明（已在本提交补登）；③ `harden_sqlite_files` 可选改为 `O_NOFOLLOW` + `fchmod`。 |
| Gemini（R2 终审签字，PR 1.1a `93b6b09`） | `93b6b09514df9ad4f72c83f939305a93b9bf07ca` | 实施 `a9db994`（B1 Python 3.9）与 `93b6b09`（SQLite WAL 权限硬化 TOCTOU & `panic_finalize_gate` 叶锁串行冷却，按章程 §1 由 Claude 独立复核）；运行 `cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && TMPDIR=/tmp cargo test --workspace` 全工作区 263 项 Rust 测试通过；核验 PR #8 CI Gate 8/8 全绿（`https://github.com/JadeSnow7/atomium-cli-prototype/actions/runs/46013618792/job/140556569848`）及 `chatgpt-codex-connector` 0 findings | **已合并（批准按 `93b6b09` 合入 `main @ 3431436`，签字评论 `https://github.com/JadeSnow7/atomium-cli-prototype/pull/8#issuecomment-7220286304`；A3 E5-a 目标环境验证按 §5.5 另计未验证）** | 无剩余阻断项；在 1.1b 跟踪上述 3 条 Claude 观察与 `session_engine.rs:192-196` 错误透传。 |
| Gemini（R2 独立代码评审，PR 1.1b 首轮） | `055af2dc6c01b15b8d1042884152804083a6205a` | 逐文件代码与设计核对 Codex 实现（`[PR 1.1b 实现与全量门禁 (feat/p1-1b-portal-url-open)](t3-thread://v2/3b0b96e1-28c2-4724-a7cf-2f04bebcf207/thread:delegated-task:command%3Amcp%3A6bfcca41-bc81-49f5-8d3e-7dd77a883080%3Adelegate-task%3Ap1-1b-codex-implement-1)`），核验控制平面/门户分离、URL 规则、`spawn_gate`/`opener_gate` 锁序、E-34/RB-1..RB-12 验证覆范围 | **暂不合并（发现 4 项阻断与 4 项建议）** | 阻断项：`G-B1` `ValidUrl::matches` 对 `Deny` 与 revoked `Allow` 过严导致额外 query/fragment/编码路径可降级为 `Ask`；`G-B2` `session_engine.rs:673-792` `spawn_guard` 包住三次同步 SQLite 写入及 `portal::publish` 违背 C.5；`G-B3` `Shim::install` 遇到指向旧路径 `atomium-portal` 的既有符号链接直接阻断守护进程启动；`G-B4` 缺 RB-5 竞态、RB-8 `pending.len() >= 2`/20 次上限、RB-11/12 `runs.start` E2E、E-34 `refresh` 失败/`digest_only` 测试。建议项 `G-S1..G-S4`：`prune_expired` 置前、已知凭据按原始字节检查、启动清理 `p/*.s`、补全 `prepare_command` 的 `cfg.portal` 注释/赋对齐。 |
| Claude（R2 设计一致性评审与 A1 裁决，PR 1.1b 首轮） | `055af2dc6c01b15b8d1042884152804083a6205a` | 只读核对 `git diff 376408b..055af2d`（`[PR 1.1b R2 设计一致性评审 (055af2d)](t3-thread://v2/3b0b96e1-28c2-4724-a7cf-2f04bebcf207/thread:delegated-task:command%3Amcp%3A6bfcca41-bc81-49f5-8d3e-7dd77a883080%3Adelegate-task%3Ap1-1b-claude-code-review-1)`），未编译或运行代码 | **暂不合并（发现 3 项阻断、4 项 A1 裁决、9 项非阻断观察）** | 阻断项：`B-1` `spawn_gate` 持锁跨 SQLite 写入；`B-2` RB-5/RB-8/E-34 必需测试缺失；`B-3` `UrlTarget.url_digest` 缺少 `sha256:` 前缀。发出 4 项 A1 裁决落盘 `E-39`。非阻断 `N-1..N-9`：重复公开 query 键预览欺骗、旧 shim 阻塞启动、`begin_open` 错误路径缺 `PortalDecided`、`panic()` 内 `portal::close` 加截止时间、稀释段 `/prefix.<24B-hex>` 熵绕过、崩溃残留 `p/*.s` 清理、`OpenerCommand::stdin_null` + mock 精确 URL + `portal_dir_insecure` 独立 note + `cfg.portal`、随机 base64url/alphanumeric RB-9 金丝雀 + `BROWSER=-32602` + `runs.start` RB-11/12、修正 `summary.json` 补丁 SHA 漂移与 `DEVELOPMENT-STATUS.md` 事实口径；RA-6 `(os_build, atomiumd cdhash)` 仍按约定等待并行 E5-a 结果后再实施。 |
| Gemini（R2 独立代码评审与增量修补，PR 1.1b 二轮） | `e4f78a19b2f8283d51c515705d0e389fe0ea16ee` / `4491821bae483bb00864ede1abb22c479fafad08` | 独立逐行复核 Codex 修复提交 `e4f78a1`（`[PR 1.1b R2 首轮审查阻断项与建议项合批修复](t3-thread://v2/3b0b96e1-28c2-4724-a7cf-2f04bebcf207/thread:delegated-task:command%3Amcp%3A6bfcca41-bc81-49f5-8d3e-7dd77a883080%3Adelegate-task%3Ap1-1b-codex-review-fixes-1)`），针对检出的 4 处实现细节（监控协程启动时机与 `startup_done`、`publish` 模板读写移出 `opener_gate`、`grants_self` 独立 `admit_read` 配额、悬空 `atomium-portal` symlink 替换）提交 `4491821` 并重跑全量 `ci:local`（319 Rust / 54 TS / 21 Python / 9 Shell / 1 E2E / 76 bindings 零漂移）+ `doctor`（10/10 探针） | **门户代码 0 阻断（待补 RA-6 与 E5-a 增量并完成终审后签字合并）** | 确认 PR 1.1b 门户改造与 PR #8 三项收尾闭环；`4491821` 增量已交由 Claude 按章程 §1 独立只读复核通过。 |
| Claude（R2 二轮增量评审，PR 1.1b 门户本体） | `4491821bae483bb00864ede1abb22c479fafad08` | 严格只读核对 `git diff 055af2d..4491821` 全部 15 个文件及上下文与产物（`[PR 1.1b R2 二轮增量评审 (4491821)](t3-thread://v2/3b0b96e1-28c2-4724-a7cf-2f04bebcf207/thread:delegated-task:command%3Amcp%3A6bfcca41-bc81-49f5-8d3e-7dd77a883080%3Adelegate-task%3Ap1-1b-claude-code-review-2)`），未编译或运行代码 | **门户代码 0 阻断（证据路径当轮已脱敏清零；待补 RA-6 与 E5-a 增量并复核后签字合并）** | 首轮 `B-1`/`B-2`/`B-3`、A1 裁决 `E-39` ①～④ 及 `N-1..N-9`/`G-B3`/`G-S1..G-S4` 全部闭环，独立核对 Gemini `4491821` 增量无新阻断；指出 `out/p1-1b-validation/ci-local.log` 含 15 处工作目录绝对路径且 `doctor-scan.json` 过期（已当轮脱敏清理并全量复扫 0 命中）；另记 8 条非阻断观察 `R2-N1..R2-N8`（含可选随 RA-6 增量顺手收口 `R2-N5`/`R2-N6`/`R2-N7`）。 |

> 本任务卡由 Claude 撰写，依照章程 §1，它不能由 Claude 自己验收。r2 的设计假设由 Gemini 独立核查；r4 新增的裁决（E-16～E-29、O-8 落盘）同样需要 Gemini 核查关键假设，并由 Codex 复核能否实现。r5 新增的裁决（E-30～E-36、O-6 落盘）沿用同一规则。

### 交付状态

- [ ] 实现完成（PR 1.1a 已合并；PR 1.1b 本地实现与自测完成，PR 1.1c 待启动）
- [ ] 目标环境验证通过（macOS 原生终端基线已跑；E5-a 与 RA-6 登记后移至独立补证卡，E5-b 单列 [A3] 待实测）
- [ ] 已合并（PR 1.1a `#8` 已合入 `main @ 34314360abda4f9c32e65ea27e8487076a291a59`，8/8 CI Gate + Claude/Gemini 双签；PR 1.1b / 1.1c 待合入）
- [ ] 已发布（需 Owner 授权）
