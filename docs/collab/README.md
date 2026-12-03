# 多模型协作体系

协作入口已升级至 **共享上下文契约 v0.2.1**。请按根 [AGENTS.md](../../AGENTS.md) 的 4 步读取顺序开展工作：

| 文件 | 用途 |
|---|---|
| [INDEX.md](INDEX.md) | **主定位索引**：稳定资源 ID 路由表与事实依据判定规则（开工必读） |
| [charter.md](charter.md) | 协作章程：角色、A0–A3 授权、R0–R2 评审、双提交证据、分歧与汇报规则 |
| [task-card.md](task-card.md) | 薄任务卡模板（Schema v0.2.1：YAML 元数据 + 6 节热状态 + 5 行交接包） |
| [prompts/claude-tech-lead.md](prompts/claude-tech-lead.md) | Claude 角色增量卡（技术负责人兼集成人） |
| [prompts/chatgpt-implementer.md](prompts/chatgpt-implementer.md) | ChatGPT 角色增量卡（实现负责人） |
| [prompts/gemini-advisor.md](prompts/gemini-advisor.md) | Gemini 角色增量卡（顾问兼独立评审） |

目录约定：ADR 放在 `adr/NNNN-标题.md`（仅重大长期决策）；跨 PR 阶段规格放在 `../plans/<阶段>.md`（P1.1 过渡期保留 `P1_1` 原路径）；落盘任务卡放在 `tasks/<ID>.md`（每卡 ≤ 1 个 PR）。
