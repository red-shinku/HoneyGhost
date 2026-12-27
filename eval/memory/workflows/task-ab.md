# A/B 任务实验协议（task utility）

评估「有记忆」与「无记忆」对真实任务完成效率的影响。当前不自动调度；可由人工在独立会话中执行，或用 DSH headless 自动化执行并记录。

## 输入

`assets/tasks.jsonl` 每行：

`{"id":"T-01","title":"...","kind":"locate|why|contract|risk|checklist","start_commit":"...","prompt":"...","success_criteria":["..."],"memory_expectations":["..."],"timebox_min":20}`

## 条件与公平性

- **memory 条件**：正常 agent 会话，保留 Hindsight 页面注入与记忆工具。
- **control 条件**：同一 agent/模型/工具集，但禁用记忆工具并关闭页面注入；不得给出任何来自记忆的提示。
- 两条件均从 `start_commit` 检出同一仓库状态开始，使用同一 `prompt`、同一时限（`timebox_min`）；每个任务新开会话，互不共享上下文。
- 任务执行顺序对两条件随机化；执行期间不得写入记忆或修改仓库共享状态；评审者对条件盲评（只看到结果与 `success_criteria`）。
- 记录所有运行（含超时/失败），不要只保留成功样本。

## 人工执行步骤

1. 固定环境：`git checkout <task.start_commit>` 并确认工作区干净；两条件使用同一模型、同一工具权限与同一时限；每个 task × condition 新开会话，不共享上下文。
2. 只把 `prompt` 字段交给执行 Agent；`title`、`success_criteria`、`memory_expectations` 都不得提供给执行者，也不要提实验分组或预期结论。
3. 切换插件开关（DSH 插件在会话启动时读取 `~/.hindsight/coding-agent.json`，改完必须新开会话）：
   - **memory**：bank 正常启用（不设 `disabled`），保持当前记忆与页面状态；实验期间不要刷新页面、不要跑合并、不要写入记忆。
   - **control**：在 `banks.<bank>` 临时加 `"disabled": true`（或顶层 `disabled`），新开会话确认没有记忆注入与记忆工具；结束后移除。
   - 为防会话写回污染记忆，实验期间把 `retainSessions` 临时改为 `false`（当前配置为 `true`）；结束后恢复。每组结束后检查 bank 的 documents/observations 是否异常增加，有写入则清理/回滚后再继续。
4. 随机化任务顺序，每任务两条件各跑一遍（5 个任务共 10 个会话）；超时、失败、放弃都记录。
5. 盲评：去掉 `condition` 标签后交评审；`success_criteria` 全部满足记 `success=true`；`steps` 用同一口径（工具调用次数）；`minutes` 用墙钟分钟数。
6. 汇总写入 `<run-dir>/task_results.json`（建议先用 `audit --run-id <id>` 建 run-dir，或沿用最近一次 `evaluate` 的 run-dir），再执行：
   ```sh
   ./eval/memory/run.sh score --run-id <run-id> --hindsight-home <path-to-.hindsight>
   ```
   确认后可用 `--write-baseline <date>` 把效用写进基线。

## 自动化执行（DSH headless）

- **subagent 不能跑 memory 条件**：DSH Hindsight 插件对 `origin === "subagent"` 跳过注入，记忆工具也返回 disabled；子 agent 实际只能得到 control 行为。自动化使用独立 DSH headless 会话。
- 准备隔离的 `DSH_HOME` 与 headless profile，挂载 `@vectorize-io/hindsight-coding-agents`；用 `HINDSIGHT_CONFIG` 指向两份插件配置副本：memory 为 `retainSessions:false`、`gitIngest:"none"`、`autoInject:"pages"`（页面 trigger 保持 manual），control 在此基础上加顶层 `disabled:true`。两端都不写记忆。
- 每个 task × condition 在 `start_commit` 的独立 worktree 中运行，仅把 `prompt` 传给 `dsh --profile <name> headless --json <prompt>`，超时取 `timebox_min`；从 NDJSON 的 `tool_call` 计数 `steps`，取 `final.text`，`minutes` 为墙钟。并发下若出现模型 transport 错误，归档为无效尝试后降并发重跑，不记为任务失败。
- 盲评：去掉来源标记，按任务随机将两份回答标成 A/B；用关闭记忆的独立 headless 会话依据 `success_criteria` 输出逐条 JSON 判定，全部满足且未超时记 `success=true`。
- 完成后按上文写 `task_results.json` 并 `score`；对比实验前后的 bank `/stats`（documents/nodes/observations/last_memory_write_at）确认无写回。

## 记录 task_results.json

写到 `<run-dir>/task_results.json`（JSON 数组），每个任务每个条件一行：

```json
[
  {"task_id": "T-01", "condition": "memory",  "success": true,  "steps": 12, "minutes": 18},
  {"task_id": "T-01", "condition": "control", "success": false, "steps": 21, "minutes": 25}
]
```

- `condition` 只能是 `memory` 或 `control`（大小写不敏感）。
- `success`：`success_criteria` 全部满足为 `true`，由盲评者判定。
- `steps`：agent 工具调用次数（同一实验内保持同一计数口径）。
- `minutes`：从开始到结束的墙钟分钟数。

## 计分

`score` 会读取 `task_results.json` 并输出：

- `utility` 指标：两条件各自的 `n / success_rate / avg_steps / avg_minutes`。
- check：`utility_memory_success_rate`（memory 成功率 >= control 成功率）与 `utility_memory_avg_steps`（memory 平均步骤 <= control 平均步骤）；任一条件缺数据时为 `unknown`。
- 无 `task_results.json` 时 utility 维度为 `unknown`（分数 `null`），不影响其他维度。

## 限制

- 不自动运行或调度；结果受任务代表性与评审者判断影响，宜每次选 5 个以上任务并重复多轮。
- 自动化 headless 与人工 TUI 的模型 provider/工具集可能不同；同一轮两条件保持一致，结果需注明执行 surface。
- A/B 只验证效用，不替代 `audit/retrieval/claims` 对记忆内容本身的检查。
