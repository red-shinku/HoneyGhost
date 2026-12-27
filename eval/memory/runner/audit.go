package main

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// DocumentsReport 按来源标签、创建月份与文本长度汇总文档。
type DocumentsReport struct {
	Total            int            `json:"total"`
	BySource         map[string]int `json:"by_source"`
	NoSource         int            `json:"no_source"`
	ByMonth          map[string]int `json:"by_month"`
	TextLengthSum    int            `json:"text_length_sum"`
	TextLengthMedian *float64       `json:"text_length_median"`
}

// RepoReport 记录作为真值锚点的 git 状态与记忆起点。
type RepoReport struct {
	Path                    string   `json:"path"`
	Head                    *string  `json:"head"`
	HeadDate                *string  `json:"head_date"`
	HeadAgeDays             *float64 `json:"head_age_days"`
	TotalCommits            *int     `json:"total_commits"`
	MemoryStart             *string  `json:"memory_start"`
	CommitsSinceMemoryStart *int     `json:"commits_since_memory_start"`
}

// Availability 记录 /health 探针结果。
type Availability struct {
	Healthy   bool    `json:"healthy"`
	Status    string  `json:"status,omitempty"`
	LatencyMS float64 `json:"latency_ms"`
	Error     *string `json:"error"`
}

// AuditReport 写入 <run-dir>/audit.json。
type AuditReport struct {
	GeneratedAt  string              `json:"generated_at"`
	RunID        string              `json:"run_id"`
	Repo         RepoReport          `json:"repo"`
	Availability Availability        `json:"availability"`
	BankStats    *BankStats          `json:"bank_stats"`
	Documents    *DocumentsReport    `json:"documents"`
	Pages        *PagesReport        `json:"pages"`
	PluginConfig *PluginConfigReport `json:"plugin_config"`
	BankConfig   *BankConfigInfo     `json:"bank_config"`
	Operations   *OperationsReport   `json:"operations"`
	Logs         LogsReport          `json:"logs"`
	LLM          *LLMReport          `json:"llm"`
	Errors       []string            `json:"errors,omitempty"`
}

func buildDocumentsReport(docs []apiDocument, total int) *DocumentsReport {
	report := &DocumentsReport{
		Total:    total,
		BySource: map[string]int{},
		ByMonth:  map[string]int{},
	}
	if report.Total < len(docs) {
		report.Total = len(docs)
	}
	lengths := make([]float64, 0, len(docs))
	for _, doc := range docs {
		hasSource := false
		for _, tag := range doc.Tags {
			if strings.HasPrefix(tag, "source:") {
				report.BySource[tag]++
				hasSource = true
			}
		}
		if !hasSource {
			report.NoSource++
		}
		month := "unknown"
		if t, ok := parseTime(doc.CreatedAt); ok {
			month = t.Format("2006-01")
		} else if len(doc.CreatedAt) >= 7 {
			month = doc.CreatedAt[:7]
		}
		report.ByMonth[month]++
		report.TextLengthSum += doc.TextLength
		lengths = append(lengths, float64(doc.TextLength))
	}
	if m := median(lengths); m != nil {
		v := round2(*m)
		report.TextLengthMedian = &v
	}
	return report
}

func earliestCreatedAt(docs []apiDocument) *string {
	var earliest time.Time
	var out *string
	for _, doc := range docs {
		t, ok := parseTime(doc.CreatedAt)
		if !ok {
			continue
		}
		if out == nil || t.Before(earliest) {
			earliest = t
			v := t.UTC().Format(time.RFC3339Nano)
			out = &v
		}
	}
	return out
}

func collectRepo(ctx context.Context, repoRoot string, memoryStart *string, now time.Time) (RepoReport, []string) {
	report := RepoReport{Path: repoRoot, MemoryStart: memoryStart}
	var errs []string
	run := func(args ...string) (string, error) {
		cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repoRoot}, args...)...)
		out, err := cmd.Output()
		if err != nil {
			if ee, ok := err.(*exec.ExitError); ok {
				return "", fmt.Errorf("git %s: %s", strings.Join(args, " "), strings.TrimSpace(string(ee.Stderr)))
			}
			return "", err
		}
		return strings.TrimSpace(string(out)), nil
	}

	head, err := run("rev-parse", "HEAD")
	if err != nil {
		errs = append(errs, err.Error())
	} else {
		report.Head = stringPtr(head)
		headDate, err := run("show", "-s", "--format=%cI", "HEAD")
		if err != nil {
			errs = append(errs, err.Error())
		} else {
			report.HeadDate = stringPtr(headDate)
			if t, ok := parseTime(headDate); ok {
				report.HeadAgeDays = floatPtr(round2(daysSince(t, now)))
			}
		}
	}

	if out, err := run("rev-list", "--count", "HEAD"); err != nil {
		errs = append(errs, err.Error())
	} else if n, convErr := strconv.Atoi(out); convErr == nil {
		report.TotalCommits = intPtr(n)
	} else {
		errs = append(errs, "parse total commits: "+convErr.Error())
	}

	if memoryStart != nil {
		if t, ok := parseTime(*memoryStart); ok {
			since := t.UTC().Format(time.RFC3339)
			if out, err := run("rev-list", "--count", "--since="+since, "HEAD"); err != nil {
				errs = append(errs, err.Error())
			} else if n, convErr := strconv.Atoi(out); convErr == nil {
				report.CommitsSinceMemoryStart = intPtr(n)
			} else {
				errs = append(errs, "parse commits since memory start: "+convErr.Error())
			}
		}
	}
	return report, errs
}

// runAudit 执行全部只读采集并写入 audit.json；接口或 git 失败记入 errors 并将对应段置空。
func runAudit(ctx context.Context, app *App) (*AuditReport, error) {
	now := app.Now
	report := &AuditReport{
		GeneratedAt: now.UTC().Format(time.RFC3339),
		RunID:       app.RunID,
	}
	var errs []string

	healthy, status, latency, err := app.Client.checkHealth(ctx)
	report.Availability = Availability{Healthy: healthy, Status: status, LatencyMS: latency}
	if err != nil {
		msg := err.Error()
		report.Availability.Error = &msg
		errs = append(errs, "health: "+msg)
	}

	stats, err := app.Client.fetchBankStats(ctx, now)
	if err != nil {
		errs = append(errs, "bank stats: "+err.Error())
	} else {
		report.BankStats = stats
	}

	docs, total, err := app.Client.listAllDocuments(ctx)
	var memoryStart *string
	if err != nil {
		errs = append(errs, "documents: "+err.Error())
	} else {
		report.Documents = buildDocumentsReport(docs, total)
		memoryStart = earliestCreatedAt(docs)
	}

	modelNames := map[string]string{}
	if roots, err := app.Client.fetchTree(ctx); err != nil {
		errs = append(errs, "knowledge-base tree: "+err.Error())
	} else {
		ds := flattenTree(roots)
		models, warnings, mmErr := app.Client.listAllMentalModels(ctx)
		errs = append(errs, warnings...)
		if mmErr != nil {
			errs = append(errs, "mental models: "+mmErr.Error())
		} else {
			for _, mm := range models {
				modelNames[mm.ID] = mm.Name
			}
		}
		bodies := make(map[string]string, len(ds.Pages))
		for _, node := range ds.Pages {
			detail, err := app.Client.fetchPageDetail(ctx, node.ID)
			if err != nil {
				errs = append(errs, fmt.Sprintf("page body %q: %v", node.Name, err))
				continue
			}
			bodies[node.ID] = detail.Body
		}
		pagesReport := buildPagesReport(ds, bodies, models, app.Config.CorePages, app.Config.InitiativeIndexPage, app.Config.RequireRefreshCron, app.Config.Thresholds, now)
		report.Pages = &pagesReport
	}

	pluginPath := filepath.Join(app.HindsightHome, "coding-agent.json")
	pluginCfg, err := loadPluginConfig(pluginPath, app.Config.Bank)
	if err != nil {
		errs = append(errs, "plugin config: "+err.Error())
	} else {
		report.PluginConfig = pluginCfg
	}

	bankCfg, err := app.Client.fetchBankConfig(ctx)
	if err != nil {
		errs = append(errs, "bank config: "+err.Error())
	} else {
		report.BankConfig = bankCfg
	}

	ops, opErrs := buildOperationsReport(ctx, app.Client, report.BankStats, modelNames, now, app.Config.Windows.FailedOpsDays)
	errs = append(errs, opErrs...)
	report.Operations = ops

	report.Logs = collectLogs(app.HindsightHome, app.Config.Bank, app.Config.Windows.LogsDays, now)

	llm, err := app.Client.fetchLLMReport(ctx, app.Config.Windows.LLMStatsPeriod)
	if err != nil {
		errs = append(errs, "llm stats: "+err.Error())
	} else {
		report.LLM = llm
	}

	repo, repoErrs := collectRepo(ctx, app.RepoRoot, memoryStart, now)
	errs = append(errs, repoErrs...)
	report.Repo = repo

	if len(errs) > 0 {
		report.Errors = errs
	}
	if err := writeJSONFile(filepath.Join(app.RunDir, "audit.json"), report); err != nil {
		return nil, err
	}
	return report, nil
}
