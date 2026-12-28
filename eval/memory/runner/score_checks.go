package main

import (
	"math"
	"sort"
)

func evalCheckStatus(value, threshold *float64, op string) string {
	if value == nil || threshold == nil {
		return "unknown"
	}
	switch op {
	case ">=":
		if *value >= *threshold-1e-9 {
			return "pass"
		}
		return "fail"
	case "<=":
		if *value <= *threshold+1e-9 {
			return "pass"
		}
		return "fail"
	case "==":
		if math.Abs(*value-*threshold) <= 1e-9 {
			return "pass"
		}
		return "fail"
	default:
		return "unknown"
	}
}

func newCheck(id, dimension string, value, threshold *float64, op, note string) Check {
	return Check{
		ID:        id,
		Dimension: dimension,
		Value:     value,
		Threshold: threshold,
		Op:        op,
		Status:    evalCheckStatus(value, threshold, op),
		Note:      note,
	}
}

func buildChecks(in scoreInputs, th Thresholds, requireRefreshCron bool) ([]Check, *VerdictMetrics, *UtilityMetrics) {
	checks := []Check{}
	verdicts := computeVerdictMetrics(in.verdicts, in.verdictsFound)
	utility := computeUtilityMetrics(in.taskResults, in.taskResultsFound)

	var pages *PagesReport
	var stats *BankStats
	var pluginCfg *PluginConfigReport
	var llm *LLMReport
	var audit = in.audit
	if audit != nil {
		pages = audit.Pages
		stats = audit.BankStats
		pluginCfg = audit.PluginConfig
		llm = audit.LLM
	}

	// 覆盖度
	var claimsCoverage *float64
	if in.claims != nil {
		claimsCoverage = in.claims.Coverage.Ratio
	}
	checks = append(checks, newCheck("claims_coverage", "coverage", claimsCoverage, floatPtr(th.LiteralCoverageMin), ">=", "weighted literal claim coverage"))

	// 准确性
	var verdictAccuracy *float64
	accuracyNote := "agent verdict accuracy"
	if verdicts == nil {
		accuracyNote = "verdicts.json not provided"
	} else {
		verdictAccuracy = verdicts.VerdictAccuracy
	}
	checks = append(checks, newCheck("verdict_accuracy", "accuracy", verdictAccuracy, floatPtr(th.LiteralCoverageMin), ">=", accuracyNote))

	// 新鲜度
	var freshCore *float64
	if pages != nil {
		freshCore = pages.FreshCoreRatio
	}
	checks = append(checks, newCheck("core_pages_fresh", "freshness", freshCore, floatPtr(1), "==", "fresh core pages ratio"))

	var lag *float64
	if stats != nil {
		lag = stats.ConsolidationLagDays
		if lag == nil && stats.LastConsolidatedAt != nil && audit != nil {
			if t, ok := parseTime(*stats.LastConsolidatedAt); ok {
				if now, ok2 := parseTime(audit.GeneratedAt); ok2 {
					lag = floatPtr(round2(daysSince(t, now)))
				}
			}
		}
	}
	checks = append(checks, newCheck("consolidation_lag_days", "freshness", lag, floatPtr(th.ConsolidationLagDaysMax), "<=", "days since last consolidation"))

	var staleOverdue, paused *float64
	if pages != nil {
		staleOverdue = floatPtr(float64(pages.StaleOverduePages))
		paused = floatPtr(float64(pages.PausedPages))
	}
	checks = append(checks, newCheck("stale_overdue_pages", "freshness", staleOverdue, floatPtr(float64(th.StalePagesMax)), "<=", "stale pages older than topic_page_age_days"))
	checks = append(checks, newCheck("paused_pages", "freshness", paused, floatPtr(float64(th.PausedPagesMax)), "<=", "pages with a refresh failure"))

	// 检索
	var top1, recall5, mrr *float64
	if in.retrieval != nil {
		top1 = in.retrieval.Metrics.Top1Rate
		recall5 = in.retrieval.Metrics.Recall5Rate
		mrr = in.retrieval.Metrics.MRR
	}
	checks = append(checks, newCheck("top1_rate", "retrieval", top1, floatPtr(th.Top1Min), ">=", "first result hits an expected page"))
	checks = append(checks, newCheck("recall5_rate", "retrieval", recall5, floatPtr(th.Recall5Min), ">=", "top 5 results hit an expected page"))
	checks = append(checks, newCheck("mrr", "retrieval", mrr, floatPtr(th.MRRMin), ">=", "mean reciprocal rank"))

	// 结构
	var oversized, stubs, indexRatio *float64
	if pages != nil {
		oversized = floatPtr(float64(len(pages.Oversized)))
		stubs = floatPtr(float64(len(pages.Stubs)))
		indexRatio = pages.InitiativeIndexLinkRatio
	}
	checks = append(checks, newCheck("oversized_pages", "structure", oversized, floatPtr(float64(th.OversizedPagesMax)), "<=", "pages above oversized_page_chars"))
	checks = append(checks, newCheck("stub_pages", "structure", stubs, floatPtr(float64(th.StubPagesMax)), "<=", "pages below stub_page_chars"))
	checks = append(checks, newCheck("initiative_index_link_ratio", "structure", indexRatio, floatPtr(th.InitiativeIndexLinkRatioMin), ">=", "index links to Initiatives children"))
	if requireRefreshCron {
		var missingCron *float64
		if pages != nil {
			missingCron = floatPtr(float64(pages.MissingCronPages))
		}
		checks = append(checks, newCheck("missing_cron_pages", "structure", missingCron, floatPtr(float64(th.MissingCronPagesMax)), "<=", "pages without refresh cron"))
	}

	// 治理
	var failedOpsRecent, pendingConsolidation, injectFailRatio, creditedRatio, callsPerSession *float64
	if stats != nil {
		pendingConsolidation = floatPtr(float64(stats.PendingConsolidation))
	}
	if audit != nil {
		if audit.Operations != nil && audit.Operations.FailedOperationsRecent != nil {
			failedOpsRecent = floatPtr(float64(*audit.Operations.FailedOperationsRecent))
		}
		injectFailRatio = audit.Logs.Diag.InjectFailRatio
		creditedRatio = audit.Logs.Usage.CreditedRatioRetrieval
		callsPerSession = audit.Logs.Usage.CallsPerSession
	}
	var retainValue *float64
	retainNote := "plugin config unavailable"
	if pluginCfg != nil && pluginCfg.RetainSessions != nil {
		if *pluginCfg.RetainSessions {
			retainValue = floatPtr(1)
		} else {
			retainValue = floatPtr(0)
		}
		retainNote = "1 = retainSessions enabled"
	}
	checks = append(checks, newCheck("failed_operations_recent", "governance", failedOpsRecent, floatPtr(float64(th.FailedOpsMax)), "<=", "failed Hindsight operations in the recent window"))
	checks = append(checks, newCheck("pending_consolidation", "governance", pendingConsolidation, floatPtr(float64(th.PendingConsolidationMax)), "<=", "pending consolidation items"))
	checks = append(checks, newCheck("inject_fail_ratio", "governance", injectFailRatio, floatPtr(th.InjectFailRatioMax), "<=", "failed injections / injection attempts"))
	checks = append(checks, newCheck("usage_credited_ratio", "governance", creditedRatio, floatPtr(th.UsageCreditedMinRatio), ">=", "credited retrieval turns / turns with retrieval calls"))
	checks = append(checks, newCheck("calls_per_session", "governance", callsPerSession, floatPtr(th.UsageCallsMinPerSession), ">=", "memory tool calls per session in window"))
	checks = append(checks, newCheck("retain_sessions", "governance", retainValue, floatPtr(1), "==", retainNote))

	// 成本
	var injectP95, llmTokens *float64
	if audit != nil && audit.Logs.Diag.InjectChars != nil {
		injectP95 = audit.Logs.Diag.InjectChars.P95
	}
	if llm != nil {
		llmTokens = floatPtr(llm.TokensTotal)
	}
	checks = append(checks, newCheck("inject_chars_p95", "cost", injectP95, floatPtr(th.InjectCharsP95Max), "<=", "p95 injected chars"))
	checks = append(checks, newCheck("llm_tokens_30d", "cost", llmTokens, floatPtr(th.LLMTokens30dMax), "<=", "LLM tokens in the stats window"))

	// 效用
	if utility.Present {
		var memRate, ctrlRate, memSteps, ctrlSteps *float64
		if utility.Memory != nil {
			memRate = utility.Memory.SuccessRate
			memSteps = utility.Memory.AvgSteps
		}
		if utility.Control != nil {
			ctrlRate = utility.Control.SuccessRate
			ctrlSteps = utility.Control.AvgSteps
		}
		checks = append(checks, newCheck("utility_memory_success_rate", "utility", memRate, ctrlRate, ">=", "memory success rate vs control"))
		checks = append(checks, newCheck("utility_memory_avg_steps", "utility", memSteps, ctrlSteps, "<=", "memory average steps vs control"))
	} else {
		checks = append(checks, newCheck("utility_memory_success_rate", "utility", nil, nil, ">=", "task_results.json not found"))
		checks = append(checks, newCheck("utility_memory_avg_steps", "utility", nil, nil, "<=", "task_results.json not found"))
	}

	return checks, verdicts, utility
}

func scoreDimensions(rubrics Rubrics, checks []Check, verdicts *VerdictMetrics, claimsCoverage *float64) []DimensionScore {
	byDim := map[string][]Check{}
	for _, check := range checks {
		byDim[check.Dimension] = append(byDim[check.Dimension], check)
	}
	seen := map[string]bool{}
	dims := []DimensionScore{}
	addDim := func(id string, weight float64, description string) {
		dim := DimensionScore{ID: id, Weight: weight, Description: description}
		for _, check := range byDim[id] {
			switch check.Status {
			case "pass":
				dim.Pass++
			case "fail":
				dim.Fail++
			default:
				dim.Unknown++
			}
		}
		known := dim.Pass + dim.Fail
		if id == "coverage" && verdicts != nil && verdicts.VerdictCoverage != nil {
			vals := []float64{}
			if claimsCoverage != nil {
				vals = append(vals, *claimsCoverage)
			}
			vals = append(vals, *verdicts.VerdictCoverage)
			sum := 0.0
			for _, v := range vals {
				sum += v
			}
			score := round2(sum / float64(len(vals)) * 100)
			dim.Score = &score
		} else if known > 0 {
			score := round2(float64(dim.Pass) / float64(known) * 100)
			dim.Score = &score
		}
		dims = append(dims, dim)
	}
	for _, rd := range rubrics.Dimensions {
		if seen[rd.ID] {
			continue
		}
		seen[rd.ID] = true
		addDim(rd.ID, rd.Weight, rd.Description)
	}
	extra := []string{}
	for dim := range byDim {
		if !seen[dim] {
			extra = append(extra, dim)
		}
	}
	sort.Strings(extra)
	for _, dim := range extra {
		addDim(dim, 0, "")
	}
	return dims
}

func totalScore(dims []DimensionScore) *float64 {
	sumWeight, sum := 0.0, 0.0
	for _, dim := range dims {
		if dim.Score == nil || dim.Weight <= 0 {
			continue
		}
		sumWeight += dim.Weight
		sum += dim.Weight * *dim.Score
	}
	if sumWeight == 0 {
		return nil
	}
	score := round2(sum / sumWeight)
	return &score
}

func buildSnapshot(in scoreInputs, verdicts *VerdictMetrics, utility *UtilityMetrics) map[string]any {
	snap := map[string]any{
		"head":                         nil,
		"head_age_days":                nil,
		"total_commits":                nil,
		"memory_start":                 nil,
		"commits_since_memory_start":   nil,
		"pages_total":                  nil,
		"core_fresh_ratio":             nil,
		"is_stale_pages":               nil,
		"stale_overdue_pages":          nil,
		"paused_pages":                 nil,
		"missing_cron_pages":           nil,
		"oversized_pages":              nil,
		"stub_pages":                   nil,
		"initiative_index_link_ratio":  nil,
		"consolidation_lag_days":       nil,
		"failed_operations":            nil,
		"failed_operations_recent":     nil,
		"pending_consolidation":        nil,
		"inject_fail_ratio":            nil,
		"inject_chars_p95":             nil,
		"llm_tokens_total":             nil,
		"usage_credited_ratio":         nil,
		"calls_per_session":            nil,
		"top1_rate":                    nil,
		"recall5_rate":                 nil,
		"mrr":                          nil,
		"claims_coverage":              nil,
		"verdict_coverage":             nil,
		"verdict_accuracy":             nil,
		"utility_memory_success_rate":  nil,
		"utility_control_success_rate": nil,
	}
	if in.audit != nil {
		snap["head"] = in.audit.Repo.Head
		snap["head_age_days"] = in.audit.Repo.HeadAgeDays
		snap["total_commits"] = in.audit.Repo.TotalCommits
		snap["memory_start"] = in.audit.Repo.MemoryStart
		snap["commits_since_memory_start"] = in.audit.Repo.CommitsSinceMemoryStart
		if in.audit.BankStats != nil {
			snap["consolidation_lag_days"] = in.audit.BankStats.ConsolidationLagDays
			snap["failed_operations"] = in.audit.BankStats.FailedOperations
			snap["pending_consolidation"] = in.audit.BankStats.PendingConsolidation
		}
		if in.audit.Operations != nil {
			snap["failed_operations_recent"] = in.audit.Operations.FailedOperationsRecent
		}
		if in.audit.Pages != nil {
			snap["pages_total"] = in.audit.Pages.Total
			snap["core_fresh_ratio"] = in.audit.Pages.FreshCoreRatio
			snap["is_stale_pages"] = in.audit.Pages.IsStalePages
			snap["stale_overdue_pages"] = in.audit.Pages.StaleOverduePages
			snap["paused_pages"] = in.audit.Pages.PausedPages
			snap["missing_cron_pages"] = in.audit.Pages.MissingCronPages
			snap["oversized_pages"] = len(in.audit.Pages.Oversized)
			snap["stub_pages"] = len(in.audit.Pages.Stubs)
			snap["initiative_index_link_ratio"] = in.audit.Pages.InitiativeIndexLinkRatio
		}
		snap["inject_fail_ratio"] = in.audit.Logs.Diag.InjectFailRatio
		if in.audit.Logs.Diag.InjectChars != nil {
			snap["inject_chars_p95"] = in.audit.Logs.Diag.InjectChars.P95
		}
		snap["usage_credited_ratio"] = in.audit.Logs.Usage.CreditedRatioRetrieval
		snap["calls_per_session"] = in.audit.Logs.Usage.CallsPerSession
		if in.audit.LLM != nil {
			snap["llm_tokens_total"] = in.audit.LLM.TokensTotal
		}
	}
	if in.retrieval != nil {
		snap["top1_rate"] = in.retrieval.Metrics.Top1Rate
		snap["recall5_rate"] = in.retrieval.Metrics.Recall5Rate
		snap["mrr"] = in.retrieval.Metrics.MRR
	}
	if in.claims != nil {
		snap["claims_coverage"] = in.claims.Coverage.Ratio
	}
	if verdicts != nil {
		snap["verdict_coverage"] = verdicts.VerdictCoverage
		snap["verdict_accuracy"] = verdicts.VerdictAccuracy
	}
	if utility != nil && utility.Present {
		if utility.Memory != nil {
			snap["utility_memory_success_rate"] = utility.Memory.SuccessRate
		}
		if utility.Control != nil {
			snap["utility_control_success_rate"] = utility.Control.SuccessRate
		}
	}
	return snap
}
