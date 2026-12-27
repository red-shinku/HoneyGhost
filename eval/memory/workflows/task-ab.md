# A/B 任务实验协议（task utility）

评估「有记忆」与「无记忆」对真实任务完成效率的影响。当前不自动调度，由人工在独立会话中执行并记录。

## 输入

`assets/tasks.jsonl` 每行：

`{"id":"T-01","title":"...","kind":"locate|why|contract|risk|checklist","start_commit":"...","prompt":"...","success_criteria":["..."],"memory_expectations":["..."],"timebox_min":20}`

## 条件与公平性

- **memory 条件**：正常 agent 会话，保留 Hindsight 页面注入与记忆工具。
- **control 条件**：同一 agent/模型/工具集，但禁用记忆工具并关闭页面注入；不得给出任何来自记忆的提示。
- 两条件均从 `start_commit` 检出同一仓库状态开始，使用同一 `prompt`、同一时限（`timebox_min`）；每个任务新开会话，互不共享上下文。
- 任务执行顺序对两条件随机化；执行期间不得写入记忆或修改仓库共享状态；评审者对条件盲评（只看到结果与 `success_criteria`）。
- 记录所有运行（含超时/失败），不要只保留成功样本。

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
- A/B 只验证效用，不替代 `audit/retrieval/claims` 对记忆内容本身的检查。
