---
schema_version: "0.2.1"
id: L3-0
risk: R2
assignee: Codex/l3-0-macos-vm-spike
work_state: ready
branch: spike/l3-0-macos-vm
base_commit: "4499b9a4da54422c799d12032f1450e8ac319ce0"
source_commit: null
auth:
  impl_level: A1
  approved_decisions: ["ADR-0001/L3-A", "ADR-0001/L3-B", "ADR-0001/L3-C", "ADR-0001/L3-D", "ADR-0001/L3-E", "ADR-0001/L3-F", "O-8"]
  a3_dependencies:
    - id: E-L3-4-owner-login
      when: before_merge
context_refs:
  - "docs/collab/adr/0001-l3-linux-vm-primary-isolation.md"
  - "docs/plans/l3-linux-vm-isolation.md"
  - "P1_1#附录 B.1、C.5"
  - "SPEC#§2,§6,§7"
  - "CHARTER#§2,§5"
  - "TASK_TPL"
write_scope:
  - "docs/prototypes/l3-0/**"
  - "docs/collab/tasks/l3-0-macos-vm-spike.md"
updated_at: "2026-11-30T21:04:00+08:00"
---

# L3-0 · 在真实 Mac 上裁定五项 VM 假设

### 1. 目标与验收条件

本卡至多产生一个实验 PR。只提交可重取的隔离夹具、运行入口和脱敏判定。大镜像、厂商二进制、运行盘和原始输出不入库。后续生产实现依赖 [阶段规格](../../plans/l3-linux-vm-isolation.md) 的解锁条件。

| 验收项 | 通过判据 | 失败判据与处置 |
| --- | --- | --- |
| [ ] E-L3-1 · 真 VZ 冷启动、镜像与设备 [CI][mac] | 同一签名构建从锁定内核和只读 rootfs 启动到静态 PID 1 握手，记录架构、OS build、签名/镜像摘要、冷启动时间与内存。宿主从已打开的对象验摘要、核对最终设备树为 Zero-NIC。换制品或增加设备均在 Agent 启动前被拒。显式选 L3 时返回 `-32003`、无 L1 会话。 | 启动失败、验后换物、未核对最终设备、发生降级或缺宿主正对照，阻断相关实现。14.x 实机缺席时单列 unverified，不能承诺 14.0。 |
| [ ] E-L3-2 · Darwin fd 3 与 vsock 生命周期 [CI][mac] | 真 `SOCK_STREAM` socketpair 按首字节附 `SCM_RIGHTS`。拆帧 / 连帧、部分发送均恰好移交一次。接收与并发 spawn 串行，非目标子进程无该 fd。用真实 VZ 连接双向传输，强引用存续到 `Release(conn_id)` 或 IPC EOF。满表拒新，断开后 fd 和表项回到基线。另记 `dup` 后提前释放对象的实测。 | `MSG_CTRUNC`、错位 rights、半帧超时或 EOF 未触发断流并关闭全部已收 fd，跨会话继承、串线、泄漏或强持有基线中断，均失败。单独的 `dup` 优化失败只记录，继续使用强持有基线。 |
| [ ] E-L3-3 · ext4 流式往返与抢救 [CI][mac] | 新稀疏盘由只读启动的 guestd 格式化，StorageReady 后导入，再启动写者。正常冻结时宿主逐文件重算 SHA-256、原子发布候选。在受控强停后销毁易失盘、保留 workspace，确认原进程组与 VZ 退出，再由显式请求在新 Zero-NIC VM 只读提取。两次整盘摘要相同，候选带 `crash_consistent_only`。记录镜像逻辑大小、实际占用、传输字节与耗时。 | 顺序错误、持 broker_lock 等待流、并发挂盘、超额/异常路径产生候选、原盘发生写入或未审批即导出，均失败。规定的拒绝夹具还须覆盖原 VM 状态不明、只读无法解析、到期和重复提取。 |
| [ ] E-L3-4 · 三类客户端在 Zero-NIC 下的出口与认证 [mac][A3] | 分格记录 Linux 原生 Codex、Claude Code、agy 的版本、架构、摘要、代理 / 认证方式和结果。固定源反代以受控源站验证代填、拒绝换源、撤权后流关闭。Agent 未得到真实凭据。Codex 设备码或宿主捕获的只读 tmpfs 投影完成最小交互，分别标明验证的是哪条路径。轮换后 O-8 仍拒绝旧/新金丝雀，Guest 写回及回环中继被拒。闭源工具只挂用户侧锁定的只读盘。 | 用同一客户端、版本、身份和源站做受控代理正对照，先核对代理配置、认证有效性、Linux ABI/架构与工具完整性，再定位网络栈。仅 `--version` 成功、缺授权、厂商拒绝或原因不明不能记该格 pass。只有纯网络栈阻断有实证才可提 `tun0` 的新 A2。其余失败只阻断对应兼容声明。 |
| [ ] E-L3-5 · 启动竞态、8 台配额与 panic [CI][mac] | 逐次覆盖准备中、VZ 启动回调中和 Agent 运行中。混合业务、探针和提取最多 8 台，第 9 台启动前被拒。并行熔断以宿主单调钟计从 RPC 入口到回应 ≤ 5 s，逐台记录 VZ 停止、helper 组消失、流关闭和余盘归属，迟到回调不复活。故意缺一项终止证据须得到未核实且不可提取。记录启动分布、峰值内存、每台强停耗时与总耗时。 | 串行强停累计超时、漏登记、配额提前归还、原盘被清除或仍在用就挂给提取 VM、把未核实报成功，均失败。保留隔离，停止相关实现。 |

所有拒绝使用合成资源，记录正对照、被拒边界与实际宿主副作用。对投影模式同时记录“真实令牌可在 Guest 内存中读取”。工作区和候选样本只用夹具文件。

### 2. 可行性确认与活跃偏差

- 实验需要支持 VZ 的物理 Mac、Swift 6、静态 Linux Rust 目标、授权启动镜像和相应 Linux CLI。执行者开工时核对 OS build、架构、签名与用户侧工具来源，14.x 和真实账号覆盖分别登记。CI 能承担协议与拒绝夹具。
- 启动 / 设备、fd 所有权、崩溃盘、客户端和并行强停分别由 E-L3-1..5 裁定。每项先用最小配对夹具跑一轮。不可判定时保留缺失证据和原因。
- Linux 与 macOS 的 CI 结果分列。真 VZ 在 [mac]。需要授权的签名、系统操作和真实登录由 Owner 在 [A3] 完成。活跃偏差为无。

### 3. 当前事实基线

设计基线为 `4499b9a` 的 [运行时接口](../../../crates/atomium-runtime/src/backend.rs) 与 [协作契约](../task-card.md)。生效决定见 [ADR-0001](../adr/0001-l3-linux-vm-primary-isolation.md)。本卡尚无实测代码提交，五项实验、macOS 14.x 与供应商兼容格均待验证。内存投影的源材料由宿主捕获，目标 tmpfs 位于 Guest。

### 4. 验证证据（双提交闭环）

| 验收项 | 环境 | 状态 | source_commit | 命令与脱敏产物摘要 |
| --- | --- | --- | --- | --- |
| E-L3-1 | CI / mac | unverified | null | 真启动及设备清单待录 |
| E-L3-2 | CI / mac | unverified | null | fd 基线、负例、连接寿命待录 |
| E-L3-3 | CI / mac | unverified | null | 盘与流摘要、抢救互斥待录 |
| E-L3-4 | mac / A3 | unverified | null | 每 CLI、每模式和配对对照待录 |
| E-L3-5 | CI / mac | unverified | null | 单台终态和端到端单调时钟待录 |

实验作者在干净 `C_code` 上运行夹具、记录精确命令与每个环境结果，扫描 SQLite/WAL、tracing、事件/推送、RunRecord、快照、候选、进程/opener argv 和测试输出。仅记录计数、摘要与拒绝码。入库证据至多追加一次仅改本卡的 `C_doc`。代码或生效规格变更后，受影响结果转为 stale。

### 5. 评审记录索引

| 角色 | 被审 SHA / 区间 | 实际访问范围 | 结论 | PR 评论 / 评审链接 |
| --- | --- | --- | --- | --- |
| Claude 设计一致性 / Gemini 独立核查 | 待定 | 待审 | 未签字 | 待唯一写者核对并登记 |

### 6. 下一步交接

1. 集成人确认包含本 ADR 与规格的可见提交。实验执行者在独立实验分支刷新实际 `base_commit`，先登记目标机、签名与 14.x 可用性，再建 E-L3-1 正反对照。表中分支是实验分支计划名。
2. 五项均给出可复核分类后由 R2 评审处理差异。凭据、设备或挂载边界变化先交 Owner。只按已取得证据签发所依赖的正式卡。
