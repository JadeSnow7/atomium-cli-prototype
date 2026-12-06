---
schema_version: "0.2.1"
id: RG-2
risk: R2
assignee: Codex
branch: t3/66ca7b67
work_state: ready
updated_at: "2026-12-04"
base_commit: "174c1b6b58b9ff45dd3c0dd267bc152566540cc3"
source_commit: "77602f8e39a18d9fb5304f55a9a20192782583eb"
auth:
  impl_level: A1
context_refs: ["RES_GOV#§2.4,§3.4", "P1_1#C.5", "CHARTER#§5"]
write_scope:
  - crates/atomium-cli/src/launchagent.rs
  - crates/atomium-cli/src/launchagent/managed.rs
  - crates/atomium-cli/tests/managed_launchagent.rs
  - crates/atomium-core/src/{lib,sqlite_security,store}.rs
  - crates/atomiumd/src/{lib,logging,state,l3/mod}.rs
  - crates/atomiumd/tests/instance_lock_integration.rs
  - docs/plans/resource-governance.md
  - docs/collab/tasks/rg-2-managed-daemon-and-idle-wal.md
---

# RG-2 受管守护进程与空闲 WAL 验收

受测版本为 `77602f8`，环境为 Apple Silicon、macOS 26.7.3（25G342）、Rust 1.98.0 和 pnpm 10.34.6。测试使用临时 HOME、私有数据库和合成凭据。

| 验收项 | macOS 实测结果 |
|---|---|
| 受管安装 | CLI 在临时 HOME 晋升 daemon、portal 与摘要清单，生成可通过 plutil 校验的 plist。真实签名升级成功；文本、未签名、签名损坏及权限不可信的源被拒，原槽和 plist 保留。 |
| 日志 | 并发写入和超长事件触发轮转，三份文件各不超过 10 MiB，权限为 0600。冲突启动时仍可截断超过 1 MiB 的 bootstrap 日志，存活实例仍响应。 |
| SQLite 配置和锁竞争 | 受管连接设置 1,000 页自动检查点，日志重置后的大小限制为 64 MiB。测试通过实际竞争验证 busy、解除竞争后 WAL 归零，并检查文件权限。 |
| 空闲判定 | 启动闸门、L1 预检/等待/活动表、L3 注册表及单实例锁竞争均跳过。运行、探针、提取、收尾或熔断时跳过，仅含 Retained 或 CleanupUnverified 的注册表通过空闲判定。释放内存锁后在阻塞线程访问 SQLite。 |
| 缺失与停止 | 单轮 SQLite 错误后周期继续，数据库恢复后成功回收。停止维护不再调度新检查点，已开始的短操作可以自然结束。 |
| 持久化脱敏 | 临时 daemon 捕获测试生成的身份材料；实例日志、数据库和活动 WAL 均未出现本轮原文及其编码请求。轮转文件另用脱敏事件检查。 |
| 实际 60 秒周期 | 单独启动相同生产源码的调试二进制（测试补充前的 `1f1a298`），保持另一 SQLite 连接打开并提交 1 MiB 数据。WAL 起始为 1,075,352 字节，启动后 60.62 秒归零，daemon 仍运行，原行长度仍为 1,048,576 字节。 |

## 重验入口

- 完整门禁在干净的 `source_commit` 上运行 `RUST_TEST_THREADS=1 pnpm run ci:local`，退出码为 0。Rust 格式和 Clippy、协议同步、工作区构建与测试、55 项 JS 包测试、21 项 Python 测试、Shell 检查和跨层 E2E 通过。需另备签名 VM 的忽略用例未计入该门禁。上一轮双线程门禁曾有一个原有 daemon 集成用例在 5 秒就绪期限内超时；单独复跑该用例通过。
- 安装和冲突启动使用 `cargo test -p atomium-cli --test managed_launchagent -p atomiumd --test instance_lock_integration`。空闲判定和周期测试使用 `cargo test -p atomiumd --lib wal_tests`。
- 重验真实周期时，用短临时路径分别指定 `HOME`、`ATOMIUM_DB`、`ATOMIUM_SOCKET` 和 `ATOMIUM_LOG_DIR`，启动测试 daemon。在另一连接提交含 1 MiB BLOB 的事务，保持连接打开，等待 WAL 长度归零并重新读取原行。保持连接打开可排除最后一个 SQLite 连接关闭触发的截断。

## 评审边界

Codex 独立只读评审覆盖受管槽、路径、轮转、空闲检查和测试；主线程核对实现并执行本机验收。正式 Claude / Gemini 合并签字、远端 CI 和 Owner 的真实 LaunchAgent/TCC 与订阅验证均待独立登记。
