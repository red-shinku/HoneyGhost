# 记忆质量评估（eval/memory）

只读评估 Hindsight 记忆库（bank `coding-agent::HoneyGhost`）当前质量；联网命令只发 GET 请求，不修改记忆、页面或服务端数据。评测资产与运行产物分离：资产进仓库并随代码评审，运行产物落本地。

## 目录

```
eval/memory/
  config.json             # bank、API、核心页、阈值、窗口
  rubrics.json            # 8 个维度的权重与说明
  run.sh                  # 统一入口（cd 仓库根，GOWORK=off go run .）
  runner/                 # Go 1.24 标准库实现，module hng-memory-eval
  workflows/accuracy.md   # agent 断言复核工作流
  workflows/task-ab.md    # A/B 任务实验协议
  workflows/pilot.md      # 内容与分级检索的离线试评
  assets/                 # 只读输入：claims.jsonl / queries.jsonl / tasks.jsonl
  baselines/              # 可选：人工确认后的基线快照
```

运行产物默认写到 `$HOME/.local/state/hng-memory-eval/runs/<run-id>/`，不会进仓库。`--results-dir` 替换基目录，仍按 `<results-dir>/<run-id>/` 落盘；同一 `--run-id` 复用目录，便于分步执行 `audit → retrieval → claims → score`。

## 命令

```sh
# 指向插件状态目录（不传 --hindsight-home 时默认取 $HINDSIGHT_HOME，否则 ~/.hindsight）
export HINDSIGHT_HOME=/path/to/.hindsight

# 一次跑完 audit + retrieval + claims + score
./eval/memory/run.sh evaluate --results-dir /tmp/mem-eval --run-id smoke

# 也可分步；复跑 score 不会重新请求检索
./eval/memory/run.sh audit     --run-id smoke --results-dir /tmp/mem-eval
./eval/memory/run.sh retrieval --run-id smoke --results-dir /tmp/mem-eval
./eval/memory/run.sh claims    --run-id smoke --results-dir /tmp/mem-eval
./eval/memory/run.sh sample    --run-id smoke --results-dir /tmp/mem-eval --limit 10
# 人工/agent 回填 <run-dir>/verdicts.json 后
./eval/memory/run.sh score     --run-id smoke --results-dir /tmp/mem-eval --strict
./eval/memory/run.sh score     --run-id smoke --results-dir /tmp/mem-eval --write-baseline 2026-12-26
```

通用参数：

| 参数 | 默认 | 说明 |
|---|---|---|
| `--repo` | 从 cwd 向上找 `.git` | 仓库根 |
| `--hindsight-home` | `$HINDSIGHT_HOME`，否则 `~/.hindsight` | 插件状态目录（含 `coding-agent.json` 与 `coding-agents-logs/`） |
| `--results-dir` | `config.results_dir`，否则 `$HOME/.local/state/hng-memory-eval/runs` | 运行产物基目录 |
| `--run-id` | UTC 时间戳 `YYYYMMDDTHHMMSSZ` | 复用同一 run 目录 |
| `--seed` | 0 | 预留，当前不参与抽样 |
| `--strict` | false | `score`/`evaluate` 有 fail 时退出码 1 |
| `--write-baseline` | 空 | 仅 `score`/`evaluate`：写 `eval/memory/baselines/<name>.json`，名称不能为空或含路径分隔符 |
| `--limit` | 全部 | `sample` 最多取前 N 条 `check.type=agent` 的断言 |

宿主 Go 1.24.4 可直接跑；`run.sh` 已强制 `GOWORK=off`（仓库根 `go.work` 要求 1.26.3）。

### 离线试评（pilot）

```sh
./eval/memory/run.sh pilot --results-dir /tmp/mem-eval --run-id pilot-demo
```

先在 `<results-dir>/<run-id>/` 准备 `content-review.json`（内容复核）或 `graded-retrieval.json`（分级检索）；两个输入分别可选，但至少提供一个。`pilot` 不联网，只输出同目录下的 `pilot.json`（`version: 1`）。不支持 `--strict` 或 `--write-baseline`，不参与 `score` / `evaluate` 或旧基线；旧指标口径不变。输入示例和判定规则见 [pilot 工作流](workflows/pilot.md)。

## 资产 schema（只读）

- `claims.jsonl`：`id、statement、category、scope、expect(present|absent)、check、truth、tags、weight、status、verified_at`。
  - `check.type=literal`：对页面正文做大小写敏感子串匹配；`match=all` 要求同一页包含全部 `literals`，`match=any` 要求同一页包含任一；`expect=absent` 要求任何页面都不包含任何 literal。
  - `check.type=agent`：机械判定不参与，交由 `sample → workflows/accuracy.md` 人工/agent 判定。
  - `weight` 缺省或 ≤0 按 1；`status` 当前不参与过滤。
- `queries.jsonl`：`id、query、type、expected_pages（确切页面名列表）、notes`。
- `tasks.jsonl`：`id、title、kind、start_commit、prompt、success_criteria、memory_expectations、timebox_min`；仅 `workflows/task-ab.md` 使用，runner 不读取。

## 指标口径

### audit.json

- `repo`：HEAD、HEAD 日期、HEAD 距今天数（按 UTC 天）、总提交数、`memory_start`（documents 最早 `created_at`）、记忆起点以来提交数（`git rev-list --count --since=<memory_start>`）。
- `availability`：`GET /health` 是否 `healthy` 与耗时 ms；失败时 `error` 非空，其余采集继续并记入 `errors`。
- `bank_stats`：`/stats` 的 total_nodes/total_documents/total_links/pending_operations/failed_operations/operations_by_status/last_consolidated_at/pending_consolidation/failed_consolidation/total_observations`；另算 `consolidation_lag_days` = 当前时间 − `last_consolidated_at`（天）。累计 `failed_operations` 仅作审计，不用于 check。
- `documents`：总数；`by_source` 按每个 `source:*` 标签分别计数（同一文档可同时落入多个来源），无来源标签记 `no_source`；`by_month` 按 `created_at` 的 `YYYY-MM`；文本长度总和与中位数（偶数取中间两数平均）。
- `pages`：从 `/knowledge-base/tree` 展平页面与 Initiatives 文件夹子页；从 `/mental-models` 取 `last_refreshed_at/last_refresh_failed_at/is_stale/tags/trigger`（列表缺少 trigger 时补拉详情）；正文取 `/knowledge-base/pages/{id}`，字符数按 Unicode rune 统计。
  - `age_days` = 当前时间 − `last_refreshed_at`（缺失回退页面 `timestamp`）。
  - `fresh_core_ratio` = 满足「age ≤ `core_page_age_days` 且无 `last_refresh_failed_at`（当 `config.require_refresh_cron=true` 时还要求 `refresh_cron` 非空）」的 core 页数 / `core_pages` 总数（缺页算不新鲜）。`require_refresh_cron` 缺省为 `true`，只有显式写 `false` 才关闭 cron 要求；关闭后 `missing_cron_pages` 仍在 `audit.pages` 中输出作为信息项。
  - `is_stale_pages` 仅为信息项（`is_stale` 是相对新记忆的陈旧标记，cron 刷新前常为 true，不直接判 fail）。
  - `stale_overdue_pages` = `is_stale==true` 且 `age_days > topic_page_age_days` 的页面数。
  - `paused_pages` = `last_refresh_failed_at` 非空的页面数。
  - `initiative_index_link_ratio` = 索引页正文中 `[[page:<node_id 或页面名>]]` 命中的子页数（去重后）/ Initiatives 文件夹子页数；索引页名称由 `config.initiative_index_page` 指定（为空时回退旧名 `Initiatives and enhancements`）；分子、分母与比例同时输出在 `pages.initiative_index.linked/children/link_ratio`；`links` 字段统计页面中 `[[page:...]]` 出现次数。
- `plugin_config`：解析 `<hindsight-home>/coding-agent.json` 的 bank 覆盖值，缺失回退顶层；`pages_disabled` 收集值为 `false` 或 `enabled:false/disabled:true` 的页面名；文件存在但未写 `retainSessions` 时按插件默认 `true`；文件不存在时为 `null`。
- `bank_config`：`/config` 的 `enable_auto_consolidation、enable_observations、mental_model_min_refresh_interval_seconds`。
- `operations`：pending/processing/failed 计数（优先取 `/operations?status=...` 列表 total，失败回退 stats）；`failed_operations_recent` = failed 列表中 `created_at` 落在最近 `windows.failed_ops_days`（默认 7）天内的条数；`failed_operations` 取最新 5 条（按 `created_at` 倒序，`error_message` 截断 240 字符，`page` 由 `mental_model_id` 映射页面名）；`processing_zombies` = processing 且 `created_at` 超过 24 小时的条数。
- `logs`：窗口 `windows.logs_days`（默认 30，按当前 UTC 时间）。
  - `usage`：按 bank 精确过滤；`turns`、`sessions`、`calls_total`、`calls_by_tool`、`credited_turns`、`credited_ratio`（`credited_turns / turns`，全部 turn 口径）、`turns_with_retrieval`（`calls` 含任一检索工具 `hindsight_search_knowledge_pages`、`hindsight_read_knowledge_page`、`hindsight_list_knowledge_pages`、`hindsight_reflect` 的 turn 数，同一 turn 同时调用检索与非检索工具时只计一次）、`credited_turns_with_retrieval`、`credited_ratio_retrieval`（`credited_turns_with_retrieval / turns_with_retrieval`，round4；`turns_with_retrieval=0` 时为 `null`，与插件 stats 的 `creditedTurnsWithRetrieval / turnsWithRetrieval` 同口径）、`sessions_with_calls`（有调用的去重 session 数）、`calls_per_session`（`calls_total/sessions`）。评分 check `usage_credited_ratio` 取 `credited_ratio_retrieval`（retrieval-turn 口径），`credited_ratio` 仍输出供参考。
  - `diag`：窗口内事件按时间升序归属到 bank。归属顺序：① 直接归属：事件 `bank` 字段优先，否则用 `session` 在 `usage.jsonl`（全部行，不受窗口限制）中的 session→bank 映射；② 上下文归属：无直接归属的注入结果事件（`inject_ok`、`inject_unchanged`、`inject_empty`）找同 harness、显式 `bank` 非空的最近 diag 事件，时间差 ≤10 秒采用其 bank，同样最近的候选指向不同 bank 时视为无法归属；若该事件带 `session`，把解析出的 session→bank 补入映射并迭代解析，使同 session 其余无直接归属事件也能归属；③ 序列配对：无直接归属的 `inject_pages`、`inject_pages_failed` 按时间顺序往后找第一个同 harness 的注入结果事件（`inject_ok`、`inject_unchanged`、`inject_empty`），距离 ≤5 分钟采用该结果事件最终归属的 bank。归到当前 bank 的事件计入 `event_counts`，其他 bank 忽略；仍无法归属的事件（含非注入事件）不计入本 bank，单列 `unattributed_events`（总数）与 `unattributed_event_counts`（按事件名计数）；`event_counts` 始终包含注入/刷新/保留/反思/deepen 的必需事件键，缺失补 0；`inject_chars` 统计 `inject_ok.chars` 的 count/sum/p50/p95（最近秩百分位）；`inject_attribution_complete` 在窗口内存在未归属的 `inject_pages`、`inject_pages_failed`、`inject_ok` 或 `inject_unchanged` 时为 `false`，此时 `inject_fail_ratio` 为 `null` 并写 `ratio_note: "unattributed injection events present"`；否则为 `true` 并按 `inject_pages_failed / (inject_ok + inject_unchanged + inject_pages_failed)` 计算（分母为 0 时为 `null`；`inject_empty` 不进入分母，但可作为上下文锚点或配对目标）。
  - 文件缺失时相关字段为 `null`，`notes` 说明原因。
- `llm`：`/llm-requests/stats?period=windows.llm_stats_period` 累计 bucket 数、请求数、tokens 的 input/output/total。注意 Hindsight 会按自身保留策略清理 `llm_requests`（实测约 24h），该指标只覆盖 API 当前保留窗口的数据。
- `errors`：非致命采集失败（接口、git、插件配置等）汇总。

### retrieval.json

读取 `queries.jsonl`，逐条调用 `GET /knowledge-base/search?q=<urlencoded>&limit=5`（与 agent 页面检索同源）；页面名取结果的 `name`（兼容 `page`）。`top1` = 第一名在 `expected_pages`；`recall5` = 前五至少一个命中；`mrr` = 第一个命中位置的倒数（未命中 0）；汇总 `n/top1_rate/recall5_rate/mrr`。

### claims.json

`type=literal` 逐条按上述子串规则在当前全部页面正文上判定：`hit=true` 计入覆盖度，`absent` 正确缺席也计入；`agent` 条目不参与机械统计。`missing_literals` 为未在任何页面出现的 literal（`present+all` 未命中时若全无命中列出全部 literal，否则列出全局缺失项，`note` 标出最佳页面；缺失列表为空时说明 literal 分散在不同页面）。按 `weight` 加权，输出总覆盖与 `by_category`。

### sample 与 verdicts

`sample` 只取 `check.type=agent` 条目，按 `statement` 检索前 5 页，写入 `packets/claims-review.json`（`instructions` 固定指向 `workflows/accuracy.md`，`items` 含 `id/statement/category/scope/truth/evidence`）。人工或 agent 按该工作流回填 `<run-dir>/verdicts.json`（数组，`{claim_id, covered, accurate, evidence_pages, note}`；两个布尔值都非空才算已判）。`verdict_coverage = covered 数/已判数`，`verdict_accuracy = accurate 数/已判数`。

## 评分规则

- 每个 check 有 `id/dimension/value/threshold/op/status`（`pass|fail|unknown`）：缺值或阈值时 `unknown`，不计分。浮点比较带 `1e-9` 容差。
- check 清单：
  - coverage：`claims_coverage >= literal_coverage_min`
  - accuracy：`verdict_accuracy >= literal_coverage_min`（无 verdicts 为 unknown）
  - freshness：`core_pages_fresh == 1`、`consolidation_lag_days <= consolidation_lag_days_max`、`stale_overdue_pages <= stale_pages_max`、`paused_pages <= paused_pages_max`
  - retrieval：`top1_rate >= top1_min`、`recall5_rate >= recall5_min`、`mrr >= mrr_min`
  - structure：`oversized_pages <= oversized_pages_max`、`stub_pages <= stub_pages_max`、`initiative_index_link_ratio >= initiative_index_link_ratio_min`、`missing_cron_pages <= missing_cron_pages_max`（仅当 `require_refresh_cron=true` 时生成，否则不加入 checks）
  - governance：`failed_operations_recent <= failed_ops_max`、`pending_consolidation <= pending_consolidation_max`、`inject_fail_ratio <= inject_fail_ratio_max`、`usage_credited_ratio >= usage_credited_min_ratio`（取 `usage.credited_ratio_retrieval`）、`calls_per_session >= usage_calls_min_per_session`、`retain_sessions == 1`（插件配置不可得为 unknown）
  - cost：`inject_chars_p95 <= inject_chars_p95_max`、`llm_tokens_30d <= llm_tokens_30d_max`
  - utility：有 `task_results.json` 时比较 `memory` 与 `control` 两组：成功率 `memory >= control`、平均步骤 `memory <= control`；否则 unknown。
- 维度分数 = 该维度已知 check 的平均（pass=1，fail=0）×100；无已知 check 为 `null`；总分 = 有分数维度按 `rubrics.json` 权重加权平均。
- 提供 verdicts 时：coverage 维度 = `literal coverage` 与 `verdict_coverage` 的平均 ×100；accuracy 维度以 `verdict_accuracy >= literal_coverage_min` 计分；未提供时 accuracy 为 `null`。
- `score` 以 `<run-dir>` 下已存在的 `audit.json/retrieval.json/claims.json` 为输入，缺失的检查为 unknown；输出 `scorecard.json` 与英文 `report.md`。**baseline**：默认扫描 `eval/memory/baselines/*.json` 取文件名最大者，报告总分变化与 pass/fail/unknown 变化的 check；`--write-baseline <name>` 在评分后写入本次 scorecard 与关键指标快照（重名会覆盖，写入前先取旧基线做对比）。
- `--strict`：任一 check 为 fail 时退出码 1，否则 0。

## 运行产物

`<run-dir>/` 下按需生成：`audit.json`、`retrieval.json`、`claims.json`、`packets/claims-review.json`、`scorecard.json`、`report.md`。输入文件：`verdicts.json`、`task_results.json`。离线试评的独立产物为 `pilot.json`。所有子命令都会打印 `run dir: <path>`。

## 已知限制

- accuracy 依赖人工/agent 回填 verdicts；literal 覆盖只证明页面包含字面量，不等于语义正确。
- 不提供自动调度；A/B 实验按 `workflows/task-ab.md` 执行（人工独立会话，或 DSH headless 自动化；subagent 只能得到 control 行为）。
- 日志指标依赖本机插件日志；全 turn 的 `credited_ratio` 会被未调用检索工具的 turn 稀释，评分使用 retrieval-turn 口径 `credited_ratio_retrieval`。diag 中缺少直接归属的注入事件按上下文锚点（同 harness、10 秒内）与序列配对（同 harness、5 分钟内）归属；超出窗口、跨 harness、无可用锚点或结果事件的事件仍无法归属，保留在 `unattributed_events` 与 `unattributed_event_counts`，不计入本 bank；若存在未归属的 `inject_pages`、`inject_pages_failed`、`inject_ok` 或 `inject_unchanged`，`inject_attribution_complete` 为 `false`、`inject_fail_ratio` 为 `null`（该 check 记为 unknown）。
- 页面字符数按 rune 计；文档长度使用接口 `text_length`；`status` 字段暂不参与过滤。
- 仅支持 `GET` 只读端点；不修改 Hindsight 服务或数据，不写入 `assets/`。
