---
schema_version: "0.2.1"
id: RG-3
risk: R2
assignee: Codex
branch: t3/fix-rg3-r2-blockers
work_state: ready
updated_at: "2026-12-07"
base_commit: "7e16ca6cea1b133cf6736a4aab9ffb7d1301f003"
source_commit: "8c6103dc8e8d2ceaa65bae5ba63568334909aa73"
auth:
  impl_level: A1
context_refs: ["RES_GOV#§3.1–3.4", "L3-5", "RG-2", "CHARTER#§5"]
write_scope:
  - crates/atomium-core/src/broker.rs
  - crates/atomium-core/src/broker/
  - crates/atomium-vm-proto/{src,tests}/
  - crates/atomiumd/src/l3/
  - native-helpers/macos-vm-host/{Sources,Tests}/
  - docs/plans/resource-governance.md
  - docs/collab/tasks/rg-3-runtime-resources.md
---

# RG-3 运行时资源治理验收

本卡记录 Apple Silicon、16 GiB 内存、macOS 26.7.3（25G342）、Rust 1.98.0 上的本地验收。本轮以 RG-3 原代码提交 `7e16ca6` 为基线。测试使用临时数据库、合成工作区、专用签名 Linux 夹具和外置 APFS 构建目录。

| 范围 | 已验证的行为 |
|---|---|
| VM 准入 | 普通业务、重型、探针与提取的内存承诺为 512、1536、256、256 MiB。私有启动协议与 Swift VZ 配置共享角色约束。业务软顶 6144 MiB，另预留 256 MiB 用于只读救援，最多八个槽位。 |
| 拒绝和回退 | 受控宿主样本覆盖两卷空间、内存不足、swap、水位、压力与八槽边界。橙色水位提前拦下 P11 的八个探针，也在制备前复核，只读救援仍需满足最低资源预算。业务 RPC 拒绝返回 `-32016` 和具体 `data.kind`。单测检查提前或延迟拒绝后，数据库、工作区绑定、租约与运行目录的状态。 |
| 保留与恢复 | 仅凭有效的同代进程组与 VZ 终止证据处理到期保留盘。24 小时后拒绝启动新的提取。缺证隔离实例在重启后仍占槽并保留原盘。清理扫描周期为十分钟。 |
| 制品封存 | Rust 和 Swift 都从已打开的源文件描述符克隆，在目标上独立复核摘要与文件身份。同卷测试验证修改源文件后封存内容保持独立，跨卷测试验证复制后的字节与摘要。 |
| Broker | 流式导入、冻结及大文件差异校验，按工作区保留最近五份已失效且无导出收据的候选目录。保留数据库摘要及受保护的内容。两个数据库共用 Broker 目录并使用相同 workspace ID 时，重开、替换与回收均保留对方的代。旧标记缺少归属时保留原树。导出解锁与周期任务会重试清理。已提交的操作仍向客户端报告成功。 |
| 工作区并发 | L1 在预检期间固定选中的代，获取写租约前重新核对代。并发导入引起代变更时，陈旧启动被拒，当前代可以重试。另以真实子进程及受控的 SQLite 租约到期，核验 supervisor 持锁直至运行结束，期间重新导入仍保留旧文件。 |
| 真实 VM | P01–P12 共 12/12 通过。启动等候 58,529 ms，全量刷新 58,609 ms。多会话 RPC 测试用时 146.39 秒。另行启动的 daemon 用时 130.502 秒，通过准入、矩阵转换、本地 HTTPS 与输出脱敏检查。 |

## R2 修复与复验

| 项目 | 本轮实测结果 |
|---|---|
| B-1 工作区拼写与回收 | 同库和共享目录双库均拒绝异拼 ID，原 baseline 和 working 字节保持完整。历史 `Foo`、`foo` 两条活跃记录在默认 APFS 上共用一个父目录，在区分大小写的 APFS 镜像上各占一个目录。两种布局重开并回收后均保留两份内容。另验证了异拼的待导出记录会保护旧代。 |
| B-2 控制面目录重叠 | 默认 APFS 上，控制面本身、子目录和父目录经原路径、大小写及 Unicode 分解别名导入均返回重叠错误，工作区目录尚未创建。扫描器另用已打开的真实目录验证嵌套控制面 inode 拒绝分支。本机未挂载 Linux bind mount。 |
| B-3 流式读取与候选 GC | 导入及大文件 diff 在首个 64 KiB 块后分别注入叶文件替换、增长、截断、等长改写及执行位翻转，全部拒绝且临时树与租约标记清空。多文件导入在首文件已写入两个目标后因第二文件超单文件限额、超总限额或符号链接而失败，目录均清空。GC 拒绝符号链接及 0755 候选目录，目标内容保持完整。无导出收据的持久化 Exported 候选经八次冻结后仍在。 |
| 同批加固 | 后台 GC 标志由 Drop 守卫释放；暂存回收处理租约并发消失，删除失败保留可重试标记。Rust 与 Swift 克隆后的打开或元数据读取失败会清理新目标。同卷篡改源后以新目标名封存，Rust 测试验证了回读摘要失败及目标清理。 |

## 历史导入内存测量

以下峰值来自 RG-3 原代码提交 `7e16ca6` 的验收，本轮未重测。

使用 `workspaces.import` 分别连接两个新启动的调试 daemon。输入为 16 个 8 MiB 的文件，第 i 个文件由值为 i 的字节填满（i 从 0 到 15）。每次等待 daemon 正常监听后仅导入一次，核对 16 个逐文件 SHA-256、128 MiB 总长度与树摘要，再通过 Darwin `wait4().ru_maxrss` 读取该 daemon 全进程的峰值。两个版本的树摘要相同，为 `sha256:034b467eb5b089d6dd58bdee0993bf3ac5cf96a9aaa9ab417017e4ed69e1608c`。

| 调试二进制 | daemon 峰值 RSS |
|---|---:|
| RG-2 基线 | 154,763,264 字节（147.6 MiB） |
| RG-3 原代码提交 `7e16ca6` | 19,005,440 字节（18.1 MiB） |

该负载的峰值 RSS 下降 87.7%。单次进程峰值包括运行时及文件清单开销。此项测量未单独采样分配器，也未测量多客户端同时冻结。

## 本轮门禁

- `RUST_TEST_THREADS=1 pnpm run ci:local` 完整重跑退出 0。工作区 Rust 通过 448 项，默认跳过 12 项，JS 包测试通过 55 项，Python 通过 21 项，Shell 检查和 daemon-client E2E 通过。首次运行中一项 daemon socket 检查等待 5 秒超时，同一测试程序单测通过，完整重跑沿用原超时。
- 构建使用私有外置 APFS 目录、两个 Cargo 编译作业和单 Rust 测试线程。以 `ATOMIUM_TEST_OTHER_VOLUME` 指向该卷运行 `cargo test -p atomium-vm-proto --test storage -- --include-ignored`，13/13 通过。Swift 运行 `swift test -j 2 --disable-sandbox --package-path native-helpers/macos-vm-host`，跨卷用例通过，XCTest 共 19 项通过、1 项独立签名启动夹具用例跳过，均无失败。
- 在干净的 `source_commit` 上运行 `python3 crates/atomium-vm-proto/tests/macos/verify.py --admission --fixture-parent "$BUILD_ROOT/vm-fixture" /tmp/atomium-deb-cache`，退出 0。真实 VM 与正常 daemon 结果见上表。
- 已卸载区分大小写的 APFS 测试镜像，清除外置构建根、工作树构建缓存与 E2E 链接。`pgrep -x atomium-vm-host` 无匹配。远端 CI 和独立评审签字尚未执行。
