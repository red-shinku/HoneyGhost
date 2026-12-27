# 断言准确性复核（accuracy）

用于把 `claims.jsonl` 中 `check.type=agent` 的断言判定为 `verdicts.json`，供 `score` 计算 `verdict_coverage` 与 `verdict_accuracy`。全程只读：不得修改 Hindsight 记忆/页面/配置，也不得修改 `assets/`。

## 输入

- `<run-dir>/packets/claims-review.json`（由 `sample` 生成）
- `<run-dir>/claims.json`（literal 断言的机械覆盖结果，作为参考）
- 仓库当前代码与 `truth.paths / truth.commit` 指向的证据

## 流程

1. 生成评审包：
   ```sh
   ./eval/memory/run.sh sample --run-id <run-id> --hindsight-home <hindsight-home>
   ```
2. 逐条审阅 `items`。先看 `evidence` 中的页面片段；不足时可只读调用知识页搜索/读页，或对照仓库 `truth.paths` 与 `truth.commit`。
3. 对每条填写：
   - `covered`（bool）：记忆是否已经覆盖该 `statement` 的核心事实（语义覆盖即可，不要求逐字；`scope=historical` 以 `truth.commit` 为准）。
   - `accurate`（bool）：记忆中的表述是否与仓库真值一致、无错误或过期；**未覆盖时记 `false`，并在 `note` 写明 `not covered`**。
   - `evidence_pages`（数组）：支撑判定的页面名。
   - `note`：一句话依据或缺口。
   - 两个布尔值都必须给出；缺一个的条目不计入「已判数」。
4. 将结果写成 `<run-dir>/verdicts.json`（JSON 数组）：
   ```json
   [
     {
       "claim_id": "C-010",
       "covered": true,
       "accurate": true,
       "evidence_pages": ["Conventions and patterns"],
       "note": "matches truth at d80e187"
     }
   ]
   ```
5. 运行评分：
   ```sh
   ./eval/memory/run.sh score --run-id <run-id> --strict
   ```
   `score` 会把 `verdict_coverage/verdict_accuracy` 写入 `scorecard.json` 与 `report.md`。

## 判定口径与注意

- `verdict_coverage = covered 数 / 已判数`，`verdict_accuracy = accurate 数 / 已判数`。
- 有 verdicts 时，coverage 维度分数为 `literal coverage` 与 `verdict_coverage` 的平均 ×100；accuracy 维度用 `verdict_accuracy >= literal_coverage_min` 判 pass/fail。
- 若评审包为空，不写 `verdicts.json`；`score` 中 accuracy 为 `unknown`（维度分 `null`）。
- 发现记忆与真值矛盾时，只记录在 `note`，不要在本流程里改记忆。确认后按项目流程单独写 `Correction: ...` 文档并更新对应资产。
- 不得因「记忆没写」而降低 `accurate` 以外字段的严谨性；未覆盖就保持 `covered=false、accurate=false`，避免把覆盖问题混成准确性问题。
