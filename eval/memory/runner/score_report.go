package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func formatFloat(v *float64) string {
	if v == nil {
		return "n/a"
	}
	if *v == math.Trunc(*v) && math.Abs(*v) < 1e15 {
		return strconv.FormatInt(int64(*v), 10)
	}
	return strconv.FormatFloat(*v, 'f', -1, 64)
}

func formatScore(v *float64) string {
	if v == nil {
		return "n/a"
	}
	return fmt.Sprintf("%.2f", *v)
}

func formatSigned(v *float64) string {
	if v == nil {
		return "n/a"
	}
	if *v > 0 {
		return fmt.Sprintf("+%.2f", *v)
	}
	return fmt.Sprintf("%.2f", *v)
}

func compareBaseline(current Scorecard, repoRoot string) (*BaselineComparison, error) {
	path, err := latestBaselinePath(repoRoot)
	if err != nil {
		return nil, err
	}
	if path == "" {
		return nil, nil
	}
	var baseline BaselineFile
	found, err := readJSONIfExists(path, &baseline)
	if err != nil {
		return nil, fmt.Errorf("baseline %s: %w", path, err)
	}
	if !found {
		return nil, nil
	}
	name := baseline.Name
	if name == "" {
		name = strings.TrimSuffix(filepath.Base(path), ".json")
	}
	comparison := &BaselineComparison{
		Name:               name,
		CreatedAt:          baseline.CreatedAt,
		PreviousTotalScore: baseline.TotalScore,
		ChangedChecks:      []CheckChange{},
	}
	if current.TotalScore != nil && baseline.TotalScore != nil {
		change := round2(*current.TotalScore - *baseline.TotalScore)
		comparison.TotalScoreChange = &change
	}
	baseChecks := make(map[string]Check, len(baseline.Checks))
	for _, check := range baseline.Checks {
		baseChecks[check.ID] = check
	}
	currentIDs := make(map[string]bool, len(current.Checks))
	for _, check := range current.Checks {
		currentIDs[check.ID] = true
		if prev, ok := baseChecks[check.ID]; ok {
			if prev.Status != check.Status {
				comparison.ChangedChecks = append(comparison.ChangedChecks, CheckChange{ID: check.ID, From: prev.Status, To: check.Status})
			}
		} else {
			comparison.ChangedChecks = append(comparison.ChangedChecks, CheckChange{ID: check.ID, From: "missing", To: check.Status})
		}
	}
	removed := []string{}
	for id := range baseChecks {
		if !currentIDs[id] {
			removed = append(removed, id)
		}
	}
	sort.Strings(removed)
	for _, id := range removed {
		comparison.ChangedChecks = append(comparison.ChangedChecks, CheckChange{ID: id, From: baseChecks[id].Status, To: "missing"})
	}
	return comparison, nil
}

func writeBaseline(app *App, sc *Scorecard, snapshot map[string]any, name string) (string, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return "", fmt.Errorf("--write-baseline requires a non-empty name")
	}
	if strings.ContainsAny(name, "/\\") || strings.Contains(name, "..") {
		return "", fmt.Errorf("invalid baseline name: %q", name)
	}
	file := &BaselineFile{
		Name:       name,
		CreatedAt:  sc.GeneratedAt,
		RunID:      sc.RunID,
		TotalScore: sc.TotalScore,
		Dimensions: sc.Dimensions,
		Checks:     sc.Checks,
		Verdicts:   sc.Verdicts,
		Utility:    sc.Utility,
		Snapshot:   snapshot,
	}
	path := filepath.Join(baselinesDir(app.RepoRoot), name+".json")
	if err := writeJSONFile(path, file); err != nil {
		return "", err
	}
	return path, nil
}

func renderReport(sc *Scorecard) string {
	var b strings.Builder
	b.WriteString("# Memory Quality Report\n\n")
	fmt.Fprintf(&b, "- Run ID: %s\n", sc.RunID)
	fmt.Fprintf(&b, "- Generated: %s\n", sc.GeneratedAt)
	fmt.Fprintf(&b, "- Total score: %s\n", formatScore(sc.TotalScore))
	if sc.Baseline == nil {
		b.WriteString("- Baseline: none\n")
	} else {
		fmt.Fprintf(&b, "- Baseline: %s (previous total %s, change %s)\n", sc.Baseline.Name, formatScore(sc.Baseline.PreviousTotalScore), formatSigned(sc.Baseline.TotalScoreChange))
	}

	b.WriteString("\n## Dimensions\n\n")
	b.WriteString("| Dimension | Weight | Score | Pass | Fail | Unknown |\n|---|---:|---:|---:|---:|---:|\n")
	for _, dim := range sc.Dimensions {
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d |\n", dim.ID, formatFloat(&dim.Weight), formatScore(dim.Score), dim.Pass, dim.Fail, dim.Unknown)
	}

	b.WriteString("\n## Checks\n\n")
	b.WriteString("| Check | Dimension | Value | Op | Threshold | Status |\n|---|---|---:|---|---:|---|\n")
	for _, check := range sc.Checks {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s |\n", check.ID, check.Dimension, formatFloat(check.Value), check.Op, formatFloat(check.Threshold), check.Status)
	}

	b.WriteString("\n## Failed checks\n\n")
	failed := []Check{}
	unknown := []string{}
	for _, check := range sc.Checks {
		if check.Status == "fail" {
			failed = append(failed, check)
		}
		if check.Status == "unknown" {
			unknown = append(unknown, check.ID)
		}
	}
	if len(failed) == 0 {
		b.WriteString("None.\n")
	} else {
		for _, check := range failed {
			line := fmt.Sprintf("- %s (%s): value %s %s %s", check.ID, check.Dimension, formatFloat(check.Value), check.Op, formatFloat(check.Threshold))
			if check.Note != "" {
				line += " - " + check.Note
			}
			b.WriteString(line + "\n")
		}
	}
	b.WriteString("\n## Unknown checks\n\n")
	if len(unknown) == 0 {
		b.WriteString("None.\n")
	} else {
		b.WriteString(strings.Join(unknown, ", ") + "\n")
	}

	b.WriteString("\n## Verdicts\n\n")
	if sc.Verdicts == nil {
		b.WriteString("No verdicts.json provided.\n")
	} else {
		fmt.Fprintf(&b, "- judged: %d / %d\n", sc.Verdicts.Judged, sc.Verdicts.Total)
		fmt.Fprintf(&b, "- verdict coverage: %s\n", formatFloat(sc.Verdicts.VerdictCoverage))
		fmt.Fprintf(&b, "- verdict accuracy: %s\n", formatFloat(sc.Verdicts.VerdictAccuracy))
	}

	b.WriteString("\n## Utility\n\n")
	if sc.Utility == nil || !sc.Utility.Present {
		b.WriteString("No task_results.json provided.\n")
	} else {
		fmt.Fprintf(&b, "- tasks: %d\n", sc.Utility.Tasks)
		writeCondition := func(label string, cm *ConditionMetrics) {
			if cm == nil {
				fmt.Fprintf(&b, "- %s: no tasks\n", label)
				return
			}
			fmt.Fprintf(&b, "- %s: n=%d success_rate=%s avg_steps=%s avg_minutes=%s\n", label, cm.N, formatFloat(cm.SuccessRate), formatFloat(cm.AvgSteps), formatFloat(cm.AvgMinutes))
		}
		writeCondition("memory", sc.Utility.Memory)
		writeCondition("control", sc.Utility.Control)
	}

	if sc.Baseline != nil {
		b.WriteString("\n## Baseline comparison\n\n")
		fmt.Fprintf(&b, "- total: %s -> %s (%s)\n", formatScore(sc.Baseline.PreviousTotalScore), formatScore(sc.TotalScore), formatSigned(sc.Baseline.TotalScoreChange))
		if len(sc.Baseline.ChangedChecks) == 0 {
			b.WriteString("- changed checks: none\n")
		} else {
			for _, change := range sc.Baseline.ChangedChecks {
				fmt.Fprintf(&b, "- %s: %s -> %s\n", change.ID, change.From, change.To)
			}
		}
	}
	return b.String()
}

type scoreResult struct {
	Scorecard    *Scorecard
	Snapshot     map[string]any
	ReportPath   string
	BaselinePath string
}

func runScore(app *App) (*scoreResult, error) {
	rubrics, err := loadRubrics(app.RepoRoot)
	if err != nil {
		return nil, err
	}
	inputs, err := loadScoreInputs(app.RunDir)
	if err != nil {
		return nil, err
	}
	checks, verdicts, utility := buildChecks(inputs, app.Config.Thresholds, app.Config.RequireRefreshCron)
	var claimsCoverage *float64
	if inputs.claims != nil {
		claimsCoverage = inputs.claims.Coverage.Ratio
	}
	dims := scoreDimensions(rubrics, checks, verdicts, claimsCoverage)
	total := totalScore(dims)
	sc := &Scorecard{
		GeneratedAt: app.Now.UTC().Format(time.RFC3339),
		RunID:       app.RunID,
		TotalScore:  total,
		Dimensions:  dims,
		Checks:      checks,
		Verdicts:    verdicts,
		Utility:     utility,
	}
	baseline, err := compareBaseline(*sc, app.RepoRoot)
	if err != nil {
		return nil, err
	}
	sc.Baseline = baseline
	snapshot := buildSnapshot(inputs, verdicts, utility)

	if err := writeJSONFile(filepath.Join(app.RunDir, "scorecard.json"), sc); err != nil {
		return nil, err
	}
	reportPath := filepath.Join(app.RunDir, "report.md")
	if err := os.MkdirAll(app.RunDir, 0o755); err != nil {
		return nil, err
	}
	if err := os.WriteFile(reportPath, []byte(renderReport(sc)), 0o644); err != nil {
		return nil, err
	}
	result := &scoreResult{Scorecard: sc, Snapshot: snapshot, ReportPath: reportPath}
	if app.BaselineNameSet {
		path, err := writeBaseline(app, sc, snapshot, app.WriteBaseline)
		if err != nil {
			return nil, err
		}
		result.BaselinePath = path
	}
	return result, nil
}

func hasFailedChecks(checks []Check) bool {
	for _, check := range checks {
		if check.Status == "fail" {
			return true
		}
	}
	return false
}

func printScoreSummary(sc *Scorecard, reportPath string) {
	fmt.Printf("total_score: %s\n", formatScore(sc.TotalScore))
	parts := make([]string, 0, len(sc.Dimensions))
	for _, dim := range sc.Dimensions {
		parts = append(parts, dim.ID+"="+formatScore(dim.Score))
	}
	fmt.Printf("dimensions: %s\n", strings.Join(parts, " "))
	failed := []string{}
	for _, check := range sc.Checks {
		if check.Status == "fail" {
			failed = append(failed, check.ID)
		}
	}
	if len(failed) == 0 {
		fmt.Println("failed_checks: none")
	} else {
		fmt.Printf("failed_checks: %s\n", strings.Join(failed, ", "))
	}
	fmt.Printf("report: %s\n", reportPath)
}
