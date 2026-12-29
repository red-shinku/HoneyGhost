# 记忆质量离线试评（pilot）

在仓库根目录创建运行目录，保存下列任一输入或两者，再运行 `pilot`：

```sh
mkdir -p /tmp/mem-eval/pilot-demo
# 将下面的 JSON 示例按各自文件名保存到该目录
./eval/memory/run.sh pilot --results-dir /tmp/mem-eval --run-id pilot-demo
```

输出同目录下的 `pilot.json`（`version: 1`），缺少输入的一侧为 `null`。不联网，不更新记忆或正式评测资产，不支持 `--strict` / `--write-baseline`，也不进入旧评分或基线。

## 内容复核：`content-review.json`

分别从知识页（`page`）和观察（`observation`）的本地快照独立抽样，不从查询输出反推样本。授权采集观察快照时，可在目标 bank 下用 `GET /memories/list?type=observation&state=valid` 分页取样，按观察 ID 核对详情。每条样本只复核容器里实际存在的一条断言；应记而未记的事实另记为覆盖缺口，不作为错误样本。两层独立汇总，无样本的层为 `null`。

`repository_revision` 应固定为具体提交；`current` 对照该提交的仓库事实，`historical` 对照断言所指时期的提交或原始材料，不因后来变化判为 `stale`。`verdict` 为 `correct`（正确）、`partial`（部分正确）、`wrong`（错误）、`stale`（现状断言已过时）、`unsupported`（缺乏支撑）或 `unknown`（未能判定）。`evidence` 与 `note` 均为字符串，至少一项非空；证据宜注明提交和文件位置。`contradiction` 与 `duplicate` 分别标注矛盾与重复，省略或填 `null` 表示未判，不等于 `false`。

准确度以已判样本为分母，`correct` 计 1、`partial` 计 0.5，其余已判计 0；缺乏支撑率（`unsupported`）使用同一分母。过时率只计算已判的 `current` 样本；矛盾率与重复率各自以该项已标注 `true` 或 `false` 的样本为分母。

```json
{
  "repository_revision": "HEAD",
  "samples": [
    {
      "sample_id": "s1",
      "container_id": "page-1",
      "kind": "page",
      "assertion": "记忆评估入口是 eval/memory/run.sh",
      "evidence": "HEAD:eval/memory/run.sh",
      "note": "正式复核请固定为具体提交",
      "temporality": "current",
      "verdict": "correct",
      "contradiction": false,
      "duplicate": null
    }
  ]
}
```

## 分级检索：`graded-retrieval.json`

从已采集的回放记录中填写 `ranked_hits`，数组顺序就是原始排名。`channel` 为 `page` 或 `observation`，分别统计。`qrels` 独立列出人工裁决，也应包含已知但未召回的正例：`0` 无关，`1` 部分相关，`2` 高度相关。

观察排名可从授权的 agent 工具采集，也可用 REST `POST /memories/recall`（请求体设 `"types": ["observation"]`）回放。另记采集时间、来源和 `budget` / `max_tokens` 设置；REST 回放不等同实际 agent 工具结果，也不能替代注入记录。采集由操作者在 `pilot` 之外完成。

- 同一事实可用 `fact_group` 归为等价组，无组时按 ID 单独计。命中优先使用同 ID 的裁决；无直接裁决的组内别名用组内最高等级。同组首个正例才产生收益，重复命中仍占原排名，也不会被改判为无关。
- `Recall@5` 是前五命中的已知正例组数除以全部已知正例组数。`nDCG@5` 只统计有已知正例且前五实际返回项均已判的查询。未判项不算无关，另以判定覆盖率反映缺口；无关率只在已判命中中计算。
- `injected` 只记录实际注入的片段，不能用排名替代。可选 `grade` 单独裁决，未判不计入相关率；该渠道没有任何注入记录时 `injection` 为 `null`。已确认注入为空用 `[]`。

```json
{
  "queries": [
    {
      "query_id": "q1",
      "channel": "page",
      "ranked_hits": [{"id": "page-alias", "fact_group": "eval-entry"}],
      "qrels": [{"id": "page-1", "grade": 2, "fact_group": "eval-entry"}],
      "injected": [{"id": "fragment-1", "grade": 2}]
    }
  ]
}
```
