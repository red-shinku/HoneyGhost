package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Check 是一个阈值检查项。
type Check struct {
	ID        string   `json:"id"`
	Dimension string   `json:"dimension"`
	Value     *float64 `json:"value"`
	Threshold *float64 `json:"threshold"`
	Op        string   `json:"op"`
	Status    string   `json:"status"`
	Note      string   `json:"note,omitempty"`
}

// DimensionScore 是一个评分维度的 0-100 分数。
type DimensionScore struct {
	ID          string   `json:"id"`
	Weight      float64  `json:"weight"`
	Score       *float64 `json:"score"`
	Pass        int      `json:"pass"`
	Fail        int      `json:"fail"`
	Unknown     int      `json:"unknown"`
	Description string   `json:"description,omitempty"`
}

// Verdict 对应 verdicts.json 的一行。
type Verdict struct {
	ClaimID       string   `json:"claim_id"`
	Covered       *bool    `json:"covered"`
	Accurate      *bool    `json:"accurate"`
	EvidencePages []string `json:"evidence_pages"`
	Note          string   `json:"note"`
}

type VerdictMetrics struct {
	Present         bool     `json:"present"`
	Total           int      `json:"total"`
	Judged          int      `json:"judged"`
	Covered         int      `json:"covered"`
	Accurate        int      `json:"accurate"`
	VerdictCoverage *float64 `json:"verdict_coverage"`
	VerdictAccuracy *float64 `json:"verdict_accuracy"`
}

// TaskResult 对应 A/B 协议产生的 task_results.json 的一行。
type TaskResult struct {
	TaskID    string  `json:"task_id"`
	Condition string  `json:"condition"`
	Success   bool    `json:"success"`
	Steps     float64 `json:"steps"`
	Minutes   float64 `json:"minutes"`
}

type ConditionMetrics struct {
	N           int      `json:"n"`
	SuccessRate *float64 `json:"success_rate"`
	AvgSteps    *float64 `json:"avg_steps"`
	AvgMinutes  *float64 `json:"avg_minutes"`
}

type UtilityMetrics struct {
	Present bool              `json:"present"`
	Tasks   int               `json:"tasks"`
	Memory  *ConditionMetrics `json:"memory"`
	Control *ConditionMetrics `json:"control"`
}

type CheckChange struct {
	ID   string `json:"id"`
	From string `json:"from"`
	To   string `json:"to"`
}

type BaselineComparison struct {
	Name               string        `json:"name"`
	CreatedAt          string        `json:"created_at,omitempty"`
	PreviousTotalScore *float64      `json:"previous_total_score"`
	TotalScoreChange   *float64      `json:"total_score_change"`
	ChangedChecks      []CheckChange `json:"changed_checks"`
}

// Scorecard 写入 <run-dir>/scorecard.json。
type Scorecard struct {
	GeneratedAt string              `json:"generated_at"`
	RunID       string              `json:"run_id"`
	TotalScore  *float64            `json:"total_score"`
	Dimensions  []DimensionScore    `json:"dimensions"`
	Checks      []Check             `json:"checks"`
	Verdicts    *VerdictMetrics     `json:"verdicts"`
	Utility     *UtilityMetrics     `json:"utility"`
	Baseline    *BaselineComparison `json:"baseline"`
}

// BaselineFile 是 eval/memory/baselines/ 下人工确认的基线快照。
type BaselineFile struct {
	Name       string           `json:"name"`
	CreatedAt  string           `json:"created_at"`
	RunID      string           `json:"run_id,omitempty"`
	TotalScore *float64         `json:"total_score"`
	Dimensions []DimensionScore `json:"dimensions"`
	Checks     []Check          `json:"checks"`
	Verdicts   *VerdictMetrics  `json:"verdicts,omitempty"`
	Utility    *UtilityMetrics  `json:"utility,omitempty"`
	Snapshot   map[string]any   `json:"snapshot"`
}

type scoreInputs struct {
	audit            *AuditReport
	retrieval        *RetrievalReport
	claims           *ClaimsReport
	verdicts         []Verdict
	verdictsFound    bool
	taskResults      []TaskResult
	taskResultsFound bool
}

func loadScoreInputs(runDir string) (scoreInputs, error) {
	var in scoreInputs
	var audit AuditReport
	if found, err := readJSONIfExists(filepath.Join(runDir, "audit.json"), &audit); err != nil {
		return in, err
	} else if found {
		in.audit = &audit
	}
	var retrieval RetrievalReport
	if found, err := readJSONIfExists(filepath.Join(runDir, "retrieval.json"), &retrieval); err != nil {
		return in, err
	} else if found {
		in.retrieval = &retrieval
	}
	var claims ClaimsReport
	if found, err := readJSONIfExists(filepath.Join(runDir, "claims.json"), &claims); err != nil {
		return in, err
	} else if found {
		in.claims = &claims
	}
	foundVerdicts, err := readJSONIfExists(filepath.Join(runDir, "verdicts.json"), &in.verdicts)
	if err != nil {
		return in, err
	}
	in.verdictsFound = foundVerdicts
	foundTasks, err := readJSONIfExists(filepath.Join(runDir, "task_results.json"), &in.taskResults)
	if err != nil {
		return in, err
	}
	in.taskResultsFound = foundTasks
	return in, nil
}

func computeVerdictMetrics(verdicts []Verdict, found bool) *VerdictMetrics {
	if !found {
		return nil
	}
	m := &VerdictMetrics{Present: true, Total: len(verdicts)}
	for _, v := range verdicts {
		if v.Covered == nil || v.Accurate == nil {
			continue
		}
		m.Judged++
		if *v.Covered {
			m.Covered++
		}
		if *v.Accurate {
			m.Accurate++
		}
	}
	if m.Judged > 0 {
		m.VerdictCoverage = floatPtr(round4(float64(m.Covered) / float64(m.Judged)))
		m.VerdictAccuracy = floatPtr(round4(float64(m.Accurate) / float64(m.Judged)))
	}
	return m
}

type conditionAgg struct {
	n       int
	success int
	steps   float64
	minutes float64
}

func (a *conditionAgg) add(r TaskResult) {
	a.n++
	if r.Success {
		a.success++
	}
	a.steps += r.Steps
	a.minutes += r.Minutes
}

func (a conditionAgg) metrics() *ConditionMetrics {
	if a.n == 0 {
		return nil
	}
	return &ConditionMetrics{
		N:           a.n,
		SuccessRate: floatPtr(round4(float64(a.success) / float64(a.n))),
		AvgSteps:    floatPtr(round2(a.steps / float64(a.n))),
		AvgMinutes:  floatPtr(round2(a.minutes / float64(a.n))),
	}
}

func computeUtilityMetrics(rows []TaskResult, found bool) *UtilityMetrics {
	if !found {
		return &UtilityMetrics{Present: false}
	}
	m := &UtilityMetrics{Present: true}
	var memAgg, ctrlAgg conditionAgg
	taskSet := make(map[string]struct{})
	for _, row := range rows {
		if strings.TrimSpace(row.TaskID) != "" {
			taskSet[row.TaskID] = struct{}{}
		}
		switch strings.ToLower(strings.TrimSpace(row.Condition)) {
		case "memory":
			memAgg.add(row)
		case "control":
			ctrlAgg.add(row)
		}
	}
	m.Tasks = len(taskSet)
	m.Memory = memAgg.metrics()
	m.Control = ctrlAgg.metrics()
	return m
}

func latestBaselinePath(repoRoot string) (string, error) {
	dir := baselinesDir(repoRoot)
	entries, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return "", nil
		}
		return "", fmt.Errorf("read baselines: %w", err)
	}
	names := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasSuffix(entry.Name(), ".json") {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		return "", nil
	}
	sort.Strings(names)
	return filepath.Join(dir, names[len(names)-1]), nil
}
