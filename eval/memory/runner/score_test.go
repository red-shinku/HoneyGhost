package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func passingAudit(now time.Time) *AuditReport {
	return &AuditReport{
		GeneratedAt:  now.Format(time.RFC3339),
		RunID:        "test",
		Availability: Availability{Healthy: true},
		BankStats: &BankStats{
			FailedOperations:     9,
			PendingConsolidation: 0,
			ConsolidationLagDays: floatPtr(1),
		},
		Operations: &OperationsReport{
			FailedOperationsRecent: intPtr(0),
			FailedOperations:       []FailedOperation{},
		},
		Pages: &PagesReport{
			Total:                    6,
			Oversized:                []PageBrief{},
			Stubs:                    []PageBrief{},
			FreshCoreRatio:           floatPtr(1),
			IsStalePages:             0,
			StaleOverduePages:        0,
			PausedPages:              0,
			MissingCronPages:         0,
			InitiativeIndexLinkRatio: floatPtr(1),
			InitiativeIndex:          InitiativeIndexInfo{Linked: 2, Children: 2},
		},
		PluginConfig: &PluginConfigReport{RetainSessions: boolPtr(true)},
		Logs: LogsReport{
			WindowDays: 30,
			Usage:      UsageReport{Available: true, CreditedRatio: floatPtr(0.3333), CreditedRatioRetrieval: floatPtr(0.5), CallsPerSession: floatPtr(2)},
			Diag: DiagReport{
				Available:       true,
				InjectFailRatio: floatPtr(0),
				InjectChars:     &CharStats{P95: floatPtr(1000)},
			},
		},
		LLM: &LLMReport{TokensTotal: 1000},
	}
}

func passingRetrieval() *RetrievalReport {
	return &RetrievalReport{
		Metrics: RetrievalMetrics{
			N:           2,
			Top1Rate:    floatPtr(1),
			Recall5Rate: floatPtr(1),
			MRR:         floatPtr(1),
		},
	}
}

func passingClaims() *ClaimsReport {
	return &ClaimsReport{
		Coverage: ClaimsCoverage{
			WeightedHitWeight: 9.5,
			TotalWeight:       10,
			Ratio:             floatPtr(0.95),
			ByCategory:        map[string]CoverageStat{},
		},
	}
}

func checkByID(t *testing.T, checks []Check, id string) Check {
	t.Helper()
	for _, check := range checks {
		if check.ID == id {
			return check
		}
	}
	t.Fatalf("check %s not found", id)
	return Check{}
}

func dimByID(t *testing.T, dims []DimensionScore, id string) DimensionScore {
	t.Helper()
	for _, dim := range dims {
		if dim.ID == id {
			return dim
		}
	}
	t.Fatalf("dimension %s not found", id)
	return DimensionScore{}
}

func TestRunScoreWithVerdicts(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	repo := t.TempDir()
	cfg := copyRealConfig(t, repo)
	runDir := filepath.Join(repo, "run1")
	if err := writeJSONFile(filepath.Join(runDir, "audit.json"), passingAudit(now)); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	if err := writeJSONFile(filepath.Join(runDir, "retrieval.json"), passingRetrieval()); err != nil {
		t.Fatalf("write retrieval: %v", err)
	}
	if err := writeJSONFile(filepath.Join(runDir, "claims.json"), passingClaims()); err != nil {
		t.Fatalf("write claims: %v", err)
	}
	verdicts := []Verdict{
		{ClaimID: "C1", Covered: boolPtr(true), Accurate: boolPtr(true)},
		{ClaimID: "C2", Covered: boolPtr(true), Accurate: boolPtr(true)},
		{ClaimID: "C3", Covered: boolPtr(false), Accurate: boolPtr(false)},
		{ClaimID: "C4", Covered: boolPtr(true), Accurate: boolPtr(false)},
		{ClaimID: "C5", Covered: nil, Accurate: boolPtr(true)},
	}
	if err := writeJSONFile(filepath.Join(runDir, "verdicts.json"), verdicts); err != nil {
		t.Fatalf("write verdicts: %v", err)
	}
	app := &App{RepoRoot: repo, Config: cfg, RunDir: runDir, RunID: "run1", Now: now}
	result, err := runScore(app)
	if err != nil {
		t.Fatalf("runScore: %v", err)
	}
	sc := result.Scorecard
	if sc.TotalScore == nil || *sc.TotalScore != 75.79 {
		t.Fatalf("total score = %v", sc.TotalScore)
	}
	for _, id := range []string{"coverage", "accuracy", "freshness", "retrieval", "structure", "governance", "cost"} {
		if dim := dimByID(t, sc.Dimensions, id); dim.Score == nil {
			t.Fatalf("dimension %s score nil", id)
		}
	}
	if dim := dimByID(t, sc.Dimensions, "coverage"); *dim.Score != 85 {
		t.Fatalf("coverage score = %v", *dim.Score)
	}
	if dim := dimByID(t, sc.Dimensions, "accuracy"); *dim.Score != 0 {
		t.Fatalf("accuracy score = %v", *dim.Score)
	}
	utilityDim := dimByID(t, sc.Dimensions, "utility")
	if utilityDim.Score != nil {
		t.Fatalf("utility score = %v", *utilityDim.Score)
	}
	if sc.Verdicts == nil || sc.Verdicts.Total != 5 || sc.Verdicts.Judged != 4 || sc.Verdicts.Covered != 3 || sc.Verdicts.Accurate != 2 {
		t.Fatalf("verdict metrics = %+v", sc.Verdicts)
	}
	if *sc.Verdicts.VerdictCoverage != 0.75 || *sc.Verdicts.VerdictAccuracy != 0.5 {
		t.Fatalf("verdict ratios = %+v", sc.Verdicts)
	}
	if c := checkByID(t, sc.Checks, "claims_coverage"); c.Status != "pass" {
		t.Fatalf("claims_coverage = %+v", c)
	}
	if c := checkByID(t, sc.Checks, "verdict_accuracy"); c.Status != "fail" || *c.Value != 0.5 {
		t.Fatalf("verdict_accuracy = %+v", c)
	}
	if c := checkByID(t, sc.Checks, "failed_operations_recent"); c.Status != "pass" || *c.Value != 0 {
		t.Fatalf("failed_operations_recent = %+v", c)
	}
	if c := checkByID(t, sc.Checks, "retain_sessions"); c.Status != "pass" {
		t.Fatalf("retain_sessions = %+v", c)
	}
	if c := checkByID(t, sc.Checks, "usage_credited_ratio"); c.Status != "pass" || c.Value == nil || *c.Value != 0.5 || c.Note != "credited retrieval turns / turns with retrieval calls" {
		t.Fatalf("usage_credited_ratio = %+v", c)
	}
	if !hasFailedChecks(sc.Checks) {
		t.Fatalf("expected failed checks")
	}
	report, err := os.ReadFile(result.ReportPath)
	if err != nil {
		t.Fatalf("read report: %v", err)
	}
	text := string(report)
	if !strings.Contains(text, "# Memory Quality Report") || !strings.Contains(text, "| coverage |") || !strings.Contains(text, "verdict_accuracy") {
		t.Fatalf("report missing expected content: %s", text[:200])
	}
	var onDisk Scorecard
	data, err := os.ReadFile(filepath.Join(runDir, "scorecard.json"))
	if err != nil {
		t.Fatalf("read scorecard: %v", err)
	}
	if err := json.Unmarshal(data, &onDisk); err != nil {
		t.Fatalf("decode scorecard: %v", err)
	}
	if onDisk.TotalScore == nil || *onDisk.TotalScore != 75.79 {
		t.Fatalf("scorecard on disk = %+v", onDisk.TotalScore)
	}
}

func TestRunScoreUtilityAndBaseline(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	repo := t.TempDir()
	cfg := copyRealConfig(t, repo)
	runDir := filepath.Join(repo, "run1")
	if err := writeJSONFile(filepath.Join(runDir, "audit.json"), passingAudit(now)); err != nil {
		t.Fatalf("write audit: %v", err)
	}
	if err := writeJSONFile(filepath.Join(runDir, "retrieval.json"), passingRetrieval()); err != nil {
		t.Fatalf("write retrieval: %v", err)
	}
	if err := writeJSONFile(filepath.Join(runDir, "claims.json"), passingClaims()); err != nil {
		t.Fatalf("write claims: %v", err)
	}
	tasks := []TaskResult{
		{TaskID: "T1", Condition: "memory", Success: true, Steps: 4, Minutes: 10},
		{TaskID: "T2", Condition: "memory", Success: true, Steps: 6, Minutes: 12},
		{TaskID: "T1", Condition: "control", Success: true, Steps: 8, Minutes: 20},
		{TaskID: "T2", Condition: "control", Success: false, Steps: 10, Minutes: 22},
	}
	if err := writeJSONFile(filepath.Join(runDir, "task_results.json"), tasks); err != nil {
		t.Fatalf("write tasks: %v", err)
	}
	app := &App{RepoRoot: repo, Config: cfg, RunDir: runDir, RunID: "run1", Now: now, BaselineNameSet: true, WriteBaseline: "2026-12-26"}
	result, err := runScore(app)
	if err != nil {
		t.Fatalf("runScore: %v", err)
	}
	sc := result.Scorecard
	if sc.TotalScore == nil || *sc.TotalScore != 100 {
		t.Fatalf("total score = %v", sc.TotalScore)
	}
	if dim := dimByID(t, sc.Dimensions, "accuracy"); dim.Score != nil {
		t.Fatalf("accuracy should be nil without verdicts, got %v", *dim.Score)
	}
	if dim := dimByID(t, sc.Dimensions, "utility"); dim.Score == nil || *dim.Score != 100 {
		t.Fatalf("utility score = %v", dim.Score)
	}
	if sc.Utility == nil || !sc.Utility.Present || sc.Utility.Tasks != 2 || sc.Utility.Memory == nil || sc.Utility.Control == nil {
		t.Fatalf("utility metrics = %+v", sc.Utility)
	}
	if *sc.Utility.Memory.SuccessRate != 1 || *sc.Utility.Control.SuccessRate != 0.5 || *sc.Utility.Memory.AvgSteps != 5 || *sc.Utility.Control.AvgSteps != 9 {
		t.Fatalf("utility values = %+v", sc.Utility)
	}
	if c := checkByID(t, sc.Checks, "utility_memory_success_rate"); c.Status != "pass" {
		t.Fatalf("utility success check = %+v", c)
	}
	if c := checkByID(t, sc.Checks, "utility_memory_avg_steps"); c.Status != "pass" {
		t.Fatalf("utility steps check = %+v", c)
	}
	if result.BaselinePath == "" {
		t.Fatalf("baseline path empty")
	}
	var baseline BaselineFile
	if err := readJSONFile(filepath.Join(repo, "eval", "memory", "baselines", "2026-12-26.json"), &baseline); err != nil {
		t.Fatalf("read baseline file: %v", err)
	}
	if baseline.TotalScore == nil || *baseline.TotalScore != 100 || baseline.Name != "2026-12-26" {
		t.Fatalf("baseline = %+v", baseline)
	}
	if baseline.Snapshot["claims_coverage"] != 0.95 {
		t.Fatalf("baseline snapshot claims_coverage = %v", baseline.Snapshot["claims_coverage"])
	}
	if baseline.Snapshot["usage_credited_ratio"] != 0.5 {
		t.Fatalf("baseline snapshot usage_credited_ratio = %v", baseline.Snapshot["usage_credited_ratio"])
	}

	// 第二次运行使用更差的检索结果，验证与最新 baseline 对比。
	runDir2 := filepath.Join(repo, "run2")
	if err := writeJSONFile(filepath.Join(runDir2, "audit.json"), passingAudit(now)); err != nil {
		t.Fatalf("write audit2: %v", err)
	}
	badRetrieval := passingRetrieval()
	badRetrieval.Metrics.Top1Rate = floatPtr(0)
	badRetrieval.Metrics.Recall5Rate = floatPtr(0)
	badRetrieval.Metrics.MRR = floatPtr(0)
	if err := writeJSONFile(filepath.Join(runDir2, "retrieval.json"), badRetrieval); err != nil {
		t.Fatalf("write retrieval2: %v", err)
	}
	if err := writeJSONFile(filepath.Join(runDir2, "claims.json"), passingClaims()); err != nil {
		t.Fatalf("write claims2: %v", err)
	}
	if err := writeJSONFile(filepath.Join(runDir2, "task_results.json"), tasks); err != nil {
		t.Fatalf("write tasks2: %v", err)
	}
	app2 := &App{RepoRoot: repo, Config: cfg, RunDir: runDir2, RunID: "run2", Now: now}
	result2, err := runScore(app2)
	if err != nil {
		t.Fatalf("runScore2: %v", err)
	}
	sc2 := result2.Scorecard
	if sc2.TotalScore == nil || *sc2.TotalScore != 81.25 {
		t.Fatalf("total score2 = %v", sc2.TotalScore)
	}
	if sc2.Baseline == nil || *sc2.Baseline.PreviousTotalScore != 100 || *sc2.Baseline.TotalScoreChange != -18.75 {
		t.Fatalf("baseline comparison = %+v", sc2.Baseline)
	}
	foundTop1 := false
	for _, change := range sc2.Baseline.ChangedChecks {
		if change.ID == "top1_rate" && change.From == "pass" && change.To == "fail" {
			foundTop1 = true
		}
	}
	if !foundTop1 {
		t.Fatalf("baseline changed checks = %+v", sc2.Baseline.ChangedChecks)
	}
	if c := checkByID(t, sc2.Checks, "top1_rate"); c.Status != "fail" {
		t.Fatalf("top1_rate = %+v", c)
	}

	app2.BaselineNameSet = true
	app2.WriteBaseline = "   "
	if _, err := runScore(app2); err == nil {
		t.Fatalf("expected empty baseline name error")
	}
}

func TestRunScoreMissingInputsUnknown(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	repo := t.TempDir()
	cfg := copyRealConfig(t, repo)
	runDir := filepath.Join(repo, "empty-run")
	app := &App{RepoRoot: repo, Config: cfg, RunDir: runDir, RunID: "empty", Now: now}
	result, err := runScore(app)
	if err != nil {
		t.Fatalf("runScore: %v", err)
	}
	sc := result.Scorecard
	if sc.TotalScore != nil {
		t.Fatalf("total score = %v, want nil", *sc.TotalScore)
	}
	if len(sc.Dimensions) != 8 {
		t.Fatalf("dimensions = %d", len(sc.Dimensions))
	}
	for _, dim := range sc.Dimensions {
		if dim.Score != nil {
			t.Fatalf("dimension %s should be nil", dim.ID)
		}
	}
	for _, check := range sc.Checks {
		if check.Status != "unknown" {
			t.Fatalf("check %s should be unknown, got %s", check.ID, check.Status)
		}
	}
	if sc.Baseline != nil {
		t.Fatalf("baseline should be nil")
	}
}

func TestBuildChecksRequireRefreshCron(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	audit := passingAudit(now)
	audit.Pages.MissingCronPages = 3
	in := scoreInputs{audit: audit}
	th := Thresholds{MissingCronPagesMax: 5}
	find := func(checks []Check, id string) (Check, bool) {
		for _, check := range checks {
			if check.ID == id {
				return check, true
			}
		}
		return Check{}, false
	}
	withCron, _, _ := buildChecks(in, th, true)
	if check, ok := find(withCron, "missing_cron_pages"); !ok || check.Value == nil || *check.Value != 3 {
		t.Fatalf("require=true missing_cron_pages = %+v ok=%v", check, ok)
	}
	withoutCron, _, _ := buildChecks(in, th, false)
	if _, ok := find(withoutCron, "missing_cron_pages"); ok {
		t.Fatalf("require=false should omit missing_cron_pages")
	}
}
