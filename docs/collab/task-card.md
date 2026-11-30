# 任务卡模板（Schema v0.2.1）

> **粒度与冷热分离约定**：
> 1. R0/R1 普通任务可直接在交接说明或 PR 描述中填写核心字段；R2 高风险任务或跨会话复杂任务另存为 `docs/collab/tasks/<ID>.md`。
> 2. **每张落盘任务卡至多对应 1 个可合并 PR（≤ 1 PR / 卡，正文目标 ≤ 150 行）**，按最新有效状态覆盖维护，不追加多轮辩论流水账。
> 3. 跨 PR 共享的协议骨架、锁序不变量与文档同步清单存于阶段规格（`docs/plans/<slug>.md`；P1.1 过渡期沿用 `P1_1` 原路径）。若子任务经偏差审批修改了共享不变量，**必须在同一实现 PR 内同步更新阶段规格与领域文档**。
> 4. 禁止在任何字段中出现明文凭据；测试凭据须使用内存合成金丝雀。

```markdown
---
schema_version: "0.2.1"
id: <编号，如 P1-1B>
risk: R2                                  # R0 | R1 | R2
assignee: <tool>/<session-or-worktree>    # 执行负责人（Owner 专指用户本人）
work_state: ready                         # draft | ready | in_progress | blocked（评审/合并/发布态以 Git/PR 为准）
branch: <branch-name>
base_commit: "<40-char-sha>"              # 开始工作时基线提交
source_commit: null                       # 干净、可重取的受测代码提交 C_code；未就绪填 null
auth:
  impl_level: A1                          # 本卡实现所需等级 A0 | A1 | A2
  approved_decisions: []                  # 已获批的 A2 决策编号，如 ["O-8"]
  a3_dependencies:                        # 若依赖 Owner 执行 A3 步骤，标明 ID 与时点
    - id: "<如 E5-a>"
      when: before_merge                  # before_merge | post_impl
context_refs:
  - "<资源ID#章节，如 SPEC#§2,§7>"
write_scope:
  - "<仅由集成人/技术负责人派工时填写的仓库相对路径或 glob；协议变更须包含两处生成目录、index.ts 与消费者>"
updated_at: "YYYY-MM-DDTHH:MM:SS+08:00"
---

# 任务 <ID>：<一句话标题>

### 1. 目标与验收条件
- [ ] **F-1** `[CI][mac]` <用户可观察功能结果 1>
- [ ] **R-1** `[CI][mac]` <拒绝场景（R2 必填）：该被拒绝的行为确实被拒绝及断言边界>
- [ ] **验证环境**：<OS 版本、架构、关键依赖>

### 2. 可行性确认与活跃偏差
- **开工三问**（实现负责人开工前填写）：① 环境与工具能否完成；② 需先做小实验的假设；③ 验收条件验证位置与可行性。
- **活跃偏差**：（无则写“无”；发现规格问题时填写问题与证据、影响、方案及审批等级；已裁决偏差仅留 1 行结论与规格链接）

### 3. 当前事实基线
- **已验证事实（附 commit）**：
- **已生效决定**：
- **待验证假设**：
- **既定剩余限制**：

### 4. 验证证据（双提交闭环）
> 规则：在干净候选提交 `C_code` 上完成本地/目标环境验证后填写 `source_commit: <C_code>`；若写入仓库证据，**至多追加一次 `C_doc`**（仅改动指定任务卡/证据摘要，不为回填 GitHub Actions URL 再造 `C_doc2`）。

| 验收项 | 环境（`CI` / `mac` / `A3`） | 状态（`pass` / `fail` / `skipped` / `unverified` / `stale`） | `source_commit` | 命令与脱敏产物摘要（含输出边界扫描范围） |
|---|---|---|---|---|
|  |  |  |  |  |

### 5. 评审记录索引
> 评审者默认只读仓库，在 PR 评论输出「角色、被审 SHA/区间、查看范围、结论、阻断/建议/新需求」；唯一写者登记前须核验链接可打开且目标 SHA 匹配。

| 角色 | 被审 SHA / 区间 | 实际访问范围 | 结论 | PR 评论 / 评审链接 |
|---|---|---|---|---|
|  |  |  |  |  |

### 6. 下一步交接（Next Action）
1. <面向下一会话的具体可立即执行动作>
```

## 标准 5 行跨会话 / Worktree 交接包

```text
任务 <ID>，<风险档位>，<work_state>。分支 <branch>（本地 / 远端可见性说明）。
基线 <base_commit_short>，已提交进度 <head_or_progress_sha>（工作树状态与是否有 source_commit）。
按 AGENTS.md -> docs/collab/INDEX.md 读取本卡与 context_refs：<列出关键锚点与最新不变量提醒>。
前置依赖状态：<说明已合并前置 PR、待 Owner A3 项及合并前阻断条件>。
下一步：<第一条只读核对动作，再写从哪一步继续执行>。
```
