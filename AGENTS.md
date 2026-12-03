# Atomium 共享上下文契约与开发规范

## 1. 启动读取顺序（按需加载）

1. **本文件**：掌握硬红线、门禁命令、写入纪律与审查规则。
2. **[docs/collab/INDEX.md](docs/collab/INDEX.md)**：按稳定资源 ID 定位规范、源码与事实依据。
3. **当前任务卡**（`docs/collab/tasks/<ID>.md`；R0/R1 无独立卡时读 PR 描述或交接包）。
4. **相关正文**：仅精读 `context_refs` 或本轮改动直接触及的规范章节、ADR 与源码。

## 2. 硬红线与授权边界（不可协商）

- **产品永久红线**（[docs/product-spec.md](docs/product-spec.md) §2，不可升级放行）：禁同供应商自动换号；禁账号池、多人共用或转售订阅；禁按代理对齐时区/语言/地区等身份伪装或绕过地区限制；永不提供 `host.exec` 类任意宿主命令/脚本门户。
- **隔离与宿主路径边界**：隔离由守护进程独自决定（无后端或必选探针失败返 `-32003`）；RPC 严禁**新增**“关闭沙盒”或“任意宿主路径”参数（唯一既有受控例外是控制面 `workspaces.import.source_dir`）。测试仅经 `DaemonState::with_unsandboxed_dev_mode(true)` 或 `ATOMIUM_DEV_UNSANDBOXED=1` 进入开发模式。
- **零明文凭据**：SQLite/WAL、日志、事件、快照、`RunRecord`、进程/opener argv、测试输出、任务卡与 PR 严禁明文凭据（只留摘要）。测试须用内存合成金丝雀，并覆盖上述真实输出边界做拒绝/脱敏断言（不可只扫被忽略的 `out/`）。
- **遗留隔离**：`legacy/` 与 `packages/agent-drivers/src/account-auth/` 已归档，新功能严禁依赖。
- **A2/A3 停机边界**（[docs/collab/charter.md](docs/collab/charter.md) §2）：A2（新增权限/外部依赖类别、越出已批架构、`crates/atomium-protocol` 破坏性变更、交付范围变化）暂停受影响部分等 Owner 批准；A3（`sudo`、系统授权、LaunchAgent/Keychain 实机交互、删账户或目录、对外发布）由 Owner 本人执行。

## 3. 验证与协议同步命令

- **完整门禁**：`pnpm run ci:local`（`fmt --check`、`clippy -D warnings`、协议同步、typecheck、build、Rust/TS/Python/Shell/E2E）
- **只改 Rust**：`cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace`
- **单项测试**：Rust `cargo test -p <crate> --lib|--test <target> <pat>`；TS `pnpm --filter <pkg> test` 或 `node --test packages/agent-drivers/src/<file>.test.mjs`；脚本 `pnpm run test:scripts`
- **跨层 E2E 与探针**：`cargo build -p atomiumd -p atomium-cli && node --test scripts/test_e2e_daemon_client.mjs`（Linux 需 `ATOMIUM_DEV_UNSANDBOXED=1`）；macOS 探针 `pnpm run doctor`
- **Swift helper**：`swift build --disable-sandbox --package-path native-helpers/<helper>`（`macos-box-host` 另含 `swift test`）
- **协议生成**（改 `crates/atomium-protocol` 必跑）：`pnpm run gen:protocol && pnpm run check:protocol-sync`。删改类型须同步清理 `crates/atomium-protocol/bindings/` 与 `packages/protocol-types/src/generated/` 旧文件并更新 `packages/protocol-types/src/index.ts`；破坏性变更（A2）须在 [docs/protocol-v2.md](docs/protocol-v2.md) 追加变更日志并同步 CLI、`@atomium/client`、`apps/desktop`、`scripts/test_e2e_daemon_client.mjs`。

## 4. 写入纪律与 Code Review Rules

- **写入纪律**：仅修改当前任务 `write_scope` 允许的路径；越界或规格冲突先提偏差申请（A1 交 Claude，A2 交 Owner）。`DEVELOPMENT-STATUS.md` 仅在阶段/里程碑合入后由集成人更新。

### Code Review Rules

1. 严查任何沙盒降级入口、新增宿主路径参数、符号链接逃逸、明文凭据/高熵秘密落盘或进入 argv。
2. 涉及 `crates/atomium-protocol` 时，核对两处 TS 生成目录、`packages/protocol-types/src/index.ts`、下游消费方及 `docs/protocol-v2.md` 变更日志同步。
3. 修改跨 PR 共享不变量（锁序、门户/网关边界、已批 `O-*`/`E-*` 规则）时，核对同一 PR 是否同步更新了对应阶段规格与领域文档。
4. 隔离、权限与门户变更必须具备**拒绝场景（Negative Test）**回归覆盖，不得仅有成功路径。
