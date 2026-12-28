package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestRunAuditEndToEnd(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	cron := "0 18 * * *"
	emptyCron := ""
	failedAt := "2026-12-01T00:00:00Z"
	old := "2026-10-01T00:00:00Z"
	type testPage struct {
		id, name, mmID, timestamp string
		stale                     bool
		failedAt                  *string
		body                      string
		cron                      *string
	}
	pages := []testPage{
		{id: "kp-component", name: "Component map", mmID: "mm-component", timestamp: old, stale: true, body: strings.Repeat("x", 1200), cron: &cron},
		{id: "kp-conventions", name: "Conventions and patterns", mmID: "mm-conventions", timestamp: "2026-12-25T00:00:00Z", body: strings.Repeat("x", 1200), cron: &cron},
		{id: "kp-core", name: "Core concepts", mmID: "mm-core", timestamp: "2026-12-26T00:00:00Z", body: strings.Repeat("x", 1200), cron: &cron},
		{id: "kp-decisions", name: "Key decisions and rationale", mmID: "mm-decisions", timestamp: "2026-12-20T00:00:00Z", body: strings.Repeat("x", 1200), cron: &cron},
		{id: "kp-index", name: "Initiatives index", mmID: "mm-index", timestamp: "2026-12-20T00:00:00Z", body: "index [[page:kp-topic-a]] " + strings.Repeat("x", 1200), cron: &cron},
		{id: "kp-topic-a", name: "Topic A", mmID: "mm-topic-a", timestamp: "2026-12-24T00:00:00Z", body: strings.Repeat("y", 8100), cron: &cron},
		{id: "kp-topic-b", name: "Topic B", mmID: "mm-topic-b", timestamp: old, stale: true, failedAt: &failedAt, body: "tiny", cron: &emptyCron},
	}
	byID := map[string]testPage{}
	for _, p := range pages {
		byID[p.id] = p
	}
	docs := []apiDocument{
		{ID: "doc-1", CreatedAt: "2026-10-22T06:00:00Z", TextLength: 100, Tags: []string{"source:git-log", "source:git"}},
		{ID: "doc-2", CreatedAt: "2026-11-01T00:00:00Z", TextLength: 50, Tags: []string{"source:upload"}},
		{ID: "doc-3", CreatedAt: "2026-12-01T00:00:00Z", TextLength: 300, Tags: []string{}},
	}
	mmTopicA := "mm-topic-a"
	failedOps := []opItem{
		{ID: "f1", TaskType: "refresh_mental_model", MentalModelID: &mmTopicA, CreatedAt: now.Add(-24 * time.Hour).Format(time.RFC3339), ErrorMessage: stringPtr("boom1"), Status: "failed"},
		{ID: "f2", TaskType: "refresh_mental_model", CreatedAt: now.Add(-72 * time.Hour).Format(time.RFC3339), ErrorMessage: stringPtr("boom2"), Status: "failed"},
		{ID: "f3", TaskType: "refresh_mental_model", CreatedAt: now.Add(-240 * time.Hour).Format(time.RFC3339), ErrorMessage: stringPtr("old"), Status: "failed"},
	}
	processingOps := []opItem{
		{ID: "p1", TaskType: "refresh_mental_model", CreatedAt: now.Add(-48 * time.Hour).Format(time.RFC3339), Status: "processing"},
	}
	pendingOps := []opItem{
		{ID: "q1", TaskType: "retain", CreatedAt: now.Add(-1 * time.Hour).Format(time.RFC3339), Status: "pending"},
	}
	writeJSON := func(w http.ResponseWriter, v any) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(v)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		path := r.URL.Path
		switch {
		case path == "/health":
			writeJSON(w, map[string]any{"status": "healthy"})
		case strings.HasSuffix(path, "/llm-requests/stats"):
			writeJSON(w, map[string]any{
				"period": "30d",
				"buckets": []any{
					map[string]any{"time": "2026-12-25T00:00:00Z", "total": 10, "tokens": map[string]any{"input": 100, "output": 20, "total": 150}},
					map[string]any{"time": "2026-12-26T00:00:00Z", "total": 5, "tokens": map[string]any{"input": 50, "output": 10, "total": 70}},
				},
			})
		case strings.HasSuffix(path, "/stats"):
			writeJSON(w, map[string]any{
				"bank_id":               "coding-agent::HoneyGhost",
				"total_nodes":           100,
				"total_documents":       3,
				"total_links":           200,
				"pending_operations":    1,
				"failed_operations":     3,
				"operations_by_status":  map[string]int{"pending": 1, "processing": 1, "failed": 3, "completed": 10},
				"last_consolidated_at":  "2026-12-24T00:00:00Z",
				"pending_consolidation": 0,
				"failed_consolidation":  0,
				"total_observations":    5,
			})
		case strings.HasSuffix(path, "/documents"):
			limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
			offset, _ := strconv.Atoi(r.URL.Query().Get("offset"))
			if limit <= 0 {
				limit = 100
			}
			start := offset
			if start > len(docs) {
				start = len(docs)
			}
			end := start + limit
			if end > len(docs) {
				end = len(docs)
			}
			writeJSON(w, documentListResp{Items: docs[start:end], Total: len(docs), Limit: limit, Offset: offset})
		case strings.HasSuffix(path, "/knowledge-base/tree"):
			roots := []treeNode{
				{ID: "kp-component", Kind: "page", Name: "Component map", MentalModelID: stringPtr("mm-component"), Timestamp: &pages[0].timestamp, IsStale: boolPtr(true), Trigger: &modelTrigger{RefreshCron: &cron}},
				{ID: "kp-conventions", Kind: "page", Name: "Conventions and patterns", MentalModelID: stringPtr("mm-conventions"), Timestamp: &pages[1].timestamp, Trigger: &modelTrigger{RefreshCron: &cron}},
				{ID: "kp-core", Kind: "page", Name: "Core concepts", MentalModelID: stringPtr("mm-core"), Timestamp: &pages[2].timestamp, Trigger: &modelTrigger{RefreshCron: &cron}},
				{ID: "kp-decisions", Kind: "page", Name: "Key decisions and rationale", MentalModelID: stringPtr("mm-decisions"), Timestamp: &pages[3].timestamp, Trigger: &modelTrigger{RefreshCron: &cron}},
				{ID: "kp-index", Kind: "page", Name: "Initiatives index", MentalModelID: stringPtr("mm-index"), Timestamp: &pages[4].timestamp, Trigger: &modelTrigger{RefreshCron: &cron}},
				{ID: "kf-init", Kind: "folder", Name: "Initiatives", Children: []treeNode{
					{ID: "kp-topic-a", Kind: "page", Name: "Topic A", MentalModelID: stringPtr("mm-topic-a"), Timestamp: &pages[5].timestamp, Trigger: &modelTrigger{RefreshCron: &cron}},
					{ID: "kp-topic-b", Kind: "page", Name: "Topic B", MentalModelID: stringPtr("mm-topic-b"), Timestamp: &pages[6].timestamp, IsStale: boolPtr(true), LastRefreshFailedAt: &failedAt, Trigger: &modelTrigger{RefreshCron: &emptyCron}},
				}},
			}
			writeJSON(w, treeResp{Roots: roots})
		case strings.HasSuffix(path, "/mental-models"):
			items := []mentalModel{}
			for _, p := range pages {
				mm := mentalModel{
					ID:                  p.mmID,
					Name:                p.name,
					Tags:                []string{"knowledge:test"},
					LastRefreshedAt:     stringPtr(p.timestamp),
					LastRefreshFailedAt: p.failedAt,
					IsStale:             boolPtr(p.stale),
				}
				items = append(items, mm)
			}
			writeJSON(w, mmList{Items: items, Total: len(items), Limit: 100, Offset: 0})
		case strings.Contains(path, "/mental-models/"):
			id := path[strings.LastIndex(path, "/")+1:]
			for _, p := range pages {
				if p.mmID == id {
					writeJSON(w, mentalModel{
						ID:                  p.mmID,
						Name:                p.name,
						Tags:                []string{"knowledge:test"},
						LastRefreshedAt:     stringPtr(p.timestamp),
						LastRefreshFailedAt: p.failedAt,
						IsStale:             boolPtr(p.stale),
						Trigger:             &modelTrigger{RefreshCron: p.cron},
					})
					return
				}
			}
			http.NotFound(w, r)
		case strings.Contains(path, "/knowledge-base/pages/"):
			id := path[strings.LastIndex(path, "/")+1:]
			p, ok := byID[id]
			if !ok {
				http.NotFound(w, r)
				return
			}
			writeJSON(w, pageDetail{ID: p.id, Name: p.name, Body: p.body})
		case strings.HasSuffix(path, "/operations"):
			status := r.URL.Query().Get("status")
			items := []opItem{}
			switch status {
			case "failed":
				items = failedOps
			case "processing":
				items = processingOps
			case "pending":
				items = pendingOps
			}
			writeJSON(w, operationsResp{Total: len(items), Limit: 100, Offset: 0, Operations: items})
		case strings.HasSuffix(path, "/config"):
			writeJSON(w, map[string]any{
				"bank_id": "coding-agent::HoneyGhost",
				"config": map[string]any{
					"enable_auto_consolidation":                 true,
					"enable_observations":                       false,
					"mental_model_min_refresh_interval_seconds": 86400,
				},
			})
		default:
			t.Errorf("unexpected path %s", path)
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	repo := t.TempDir()
	cfg := copyRealConfig(t, repo)
	cfg.CorePages = []string{"Component map", "Conventions and patterns", "Core concepts", "Key decisions and rationale", "Initiatives index"}
	cfg.InitiativeIndexPage = "Initiatives index"
	cfg.RequireRefreshCron = true
	runGit := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		cmd.Env = append(os.Environ(), "GIT_AUTHOR_DATE=2026-12-20T00:00:00Z", "GIT_COMMITTER_DATE=2026-12-20T00:00:00Z")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v: %s", args, err, string(out))
		}
	}
	runGit("init", "-q")
	runGit("config", "user.email", "test@example.com")
	runGit("config", "user.name", "Test")
	writeFile(t, filepath.Join(repo, "README.md"), "test\n")
	runGit("add", "README.md")
	runGit("commit", "-q", "-m", "init")

	home := t.TempDir()
	writeFile(t, filepath.Join(home, "coding-agent.json"), "{\n"+
		"  \"disabled\": false,\n"+
		"  \"pages\": {\"Top Page\": true},\n"+
		"  \"banks\": {\n"+
		"    \"coding-agent::HoneyGhost\": {\n"+
		"      \"retainSessions\": false,\n"+
		"      \"gitIngest\": \"message\",\n"+
		"      \"autoInject\": \"pages\",\n"+
		"      \"pageTriggerType\": \"cron\",\n"+
		"      \"pageTriggerCron\": \"0 18 * * *\",\n"+
		"      \"pages\": {\"Disabled Page\": false}\n"+
		"    }\n"+
		"  }\n"+
		"}\n")
	logsDir := filepath.Join(home, "coding-agents-logs")
	writeFile(t, filepath.Join(logsDir, "usage.jsonl"),
		"{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"bank\":\"coding-agent::HoneyGhost\",\"turn\":1,\"calls\":[\"hindsight_search_knowledge_pages\",\"hindsight_read_knowledge_page\"],\"credited\":true}\n"+
			"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s1\",\"bank\":\"coding-agent::HoneyGhost\",\"turn\":2,\"calls\":[],\"credited\":false}\n"+
			"{\"ts\":\"2026-12-22T00:00:00Z\",\"session\":\"s2\",\"bank\":\"coding-agent::HoneyGhost\",\"turn\":1,\"calls\":[\"hindsight_reflect\"],\"credited\":false}\n"+
			"{\"ts\":\"2026-12-22T00:00:00Z\",\"session\":\"s3\",\"bank\":\"other\",\"turn\":1,\"calls\":[\"hindsight_search_knowledge_pages\"],\"credited\":false}\n")
	writeFile(t, filepath.Join(logsDir, "diag.jsonl"),
		"{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"event\":\"inject_ok\",\"chars\":100}\n"+
			"{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"event\":\"inject_ok\",\"chars\":300}\n"+
			"{\"ts\":\"2026-12-20T00:00:01Z\",\"harness\":\"dsh\",\"event\":\"inject_pages\"}\n"+
			"{\"ts\":\"2026-12-20T00:00:02Z\",\"harness\":\"dsh\",\"bank\":\"coding-agent::HoneyGhost\",\"event\":\"inject_empty\"}\n"+
			"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s2\",\"event\":\"inject_unchanged\"}\n"+
			"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s2\",\"event\":\"inject_pages_failed\"}\n"+
			"{\"ts\":\"2026-12-21T00:00:00Z\",\"bank\":\"coding-agent::HoneyGhost\",\"event\":\"pages_failed\"}\n"+
			"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s3\",\"event\":\"inject_ok\",\"chars\":999}\n"+
			"{\"ts\":\"2026-12-21T00:00:00Z\",\"event\":\"pages_ok\"}\n")

	runDir := filepath.Join(t.TempDir(), "audit-test")
	app := &App{
		RepoRoot:      repo,
		Config:        cfg,
		HindsightHome: home,
		RunDir:        runDir,
		RunID:         "audit-test",
		AssetsDir:     filepath.Join(repo, "eval", "memory", "assets"),
		Client:        newClient(server.URL, cfg.Bank),
		Now:           now,
	}
	report, err := runAudit(context.Background(), app)
	if err != nil {
		t.Fatalf("runAudit: %v", err)
	}
	if len(report.Errors) != 0 {
		t.Fatalf("audit errors: %v", report.Errors)
	}
	if !report.Availability.Healthy || report.Availability.Status != "healthy" {
		t.Fatalf("availability = %+v", report.Availability)
	}
	if report.BankStats == nil || report.BankStats.TotalNodes != 100 || report.BankStats.FailedOperations != 3 || report.BankStats.TotalDocuments != 3 {
		t.Fatalf("bank stats = %+v", report.BankStats)
	}
	if report.BankStats.ConsolidationLagDays == nil || *report.BankStats.ConsolidationLagDays != 2 {
		t.Fatalf("consolidation lag = %v", report.BankStats.ConsolidationLagDays)
	}
	if report.Documents == nil || report.Documents.Total != 3 || report.Documents.NoSource != 1 || report.Documents.TextLengthSum != 450 || report.Documents.TextLengthMedian == nil || *report.Documents.TextLengthMedian != 100 {
		t.Fatalf("documents = %+v", report.Documents)
	}
	if report.Documents.BySource["source:git-log"] != 1 || report.Documents.BySource["source:git"] != 1 || report.Documents.BySource["source:upload"] != 1 {
		t.Fatalf("doc sources = %v", report.Documents.BySource)
	}
	if report.Documents.ByMonth["2026-10"] != 1 || report.Documents.ByMonth["2026-11"] != 1 || report.Documents.ByMonth["2026-12"] != 1 {
		t.Fatalf("doc months = %v", report.Documents.ByMonth)
	}
	if report.Pages == nil || report.Pages.Total != 7 {
		t.Fatalf("pages = %+v", report.Pages)
	}
	if len(report.Pages.Oversized) != 1 || report.Pages.Oversized[0].Name != "Topic A" {
		t.Fatalf("oversized = %+v", report.Pages.Oversized)
	}
	if len(report.Pages.Stubs) != 1 || report.Pages.Stubs[0].Name != "Topic B" {
		t.Fatalf("stubs = %+v", report.Pages.Stubs)
	}
	if report.Pages.FreshCoreRatio == nil || *report.Pages.FreshCoreRatio != 0.8 {
		t.Fatalf("fresh core ratio = %v", report.Pages.FreshCoreRatio)
	}
	if report.Pages.IsStalePages != 2 || report.Pages.StaleOverduePages != 2 || report.Pages.PausedPages != 1 || report.Pages.MissingCronPages != 1 {
		t.Fatalf("page counters = is_stale:%d overdue:%d paused:%d missing_cron:%d", report.Pages.IsStalePages, report.Pages.StaleOverduePages, report.Pages.PausedPages, report.Pages.MissingCronPages)
	}
	if report.Pages.InitiativeIndexLinkRatio == nil || *report.Pages.InitiativeIndexLinkRatio != 0.5 || report.Pages.InitiativeIndex.Linked != 1 || report.Pages.InitiativeIndex.Children != 2 {
		t.Fatalf("index = %+v", report.Pages.InitiativeIndex)
	}
	if report.Pages.InitiativeIndex.Page != "Initiatives index" || !report.Pages.InitiativeIndex.IndexFound {
		t.Fatalf("index page = %+v", report.Pages.InitiativeIndex)
	}
	if report.PluginConfig == nil || report.PluginConfig.RetainSessions == nil || *report.PluginConfig.RetainSessions {
		t.Fatalf("plugin config = %+v", report.PluginConfig)
	}
	if report.PluginConfig.GitIngest == nil || *report.PluginConfig.GitIngest != "message" || len(report.PluginConfig.PagesDisabled) != 1 || report.PluginConfig.PagesDisabled[0] != "Disabled Page" {
		t.Fatalf("plugin config details = %+v", report.PluginConfig)
	}
	if report.PluginConfig.Disabled == nil || *report.PluginConfig.Disabled {
		t.Fatalf("plugin disabled = %v", report.PluginConfig.Disabled)
	}
	if report.BankConfig == nil || report.BankConfig.EnableAutoConsolidation == nil || !*report.BankConfig.EnableAutoConsolidation {
		t.Fatalf("bank config = %+v", report.BankConfig)
	}
	if report.BankConfig.EnableObservations == nil || *report.BankConfig.EnableObservations {
		t.Fatalf("enable observations = %v", report.BankConfig.EnableObservations)
	}
	if report.BankConfig.MentalModelMinRefreshIntervalSeconds == nil || *report.BankConfig.MentalModelMinRefreshIntervalSeconds != 86400 {
		t.Fatalf("min refresh interval = %v", report.BankConfig.MentalModelMinRefreshIntervalSeconds)
	}
	ops := report.Operations
	if ops == nil || ops.Pending == nil || *ops.Pending != 1 || ops.Processing == nil || *ops.Processing != 1 || ops.Failed == nil || *ops.Failed != 3 {
		t.Fatalf("operations counts = %+v", ops)
	}
	if ops.FailedOperationsRecent == nil || *ops.FailedOperationsRecent != 2 {
		t.Fatalf("failed_operations_recent = %v", ops.FailedOperationsRecent)
	}
	if ops.ProcessingZombies == nil || *ops.ProcessingZombies != 1 {
		t.Fatalf("zombies = %v", ops.ProcessingZombies)
	}
	if len(ops.FailedOperations) != 3 || ops.FailedOperations[0].ID != "f1" || ops.FailedOperations[0].Page != "Topic A" {
		t.Fatalf("failed operations = %+v", ops.FailedOperations)
	}
	usage := report.Logs.Usage
	if !usage.Available || *usage.Turns != 3 || *usage.Sessions != 2 || *usage.CallsTotal != 3 || *usage.CreditedTurns != 1 {
		t.Fatalf("usage = %+v", usage)
	}
	if usage.CallsPerSession == nil || *usage.CallsPerSession != 1.5 || usage.CreditedRatio == nil || *usage.CreditedRatio != 0.3333 {
		t.Fatalf("usage ratios = %+v", usage)
	}
	if usage.TurnsWithRetrieval == nil || *usage.TurnsWithRetrieval != 2 || usage.CreditedTurnsWithRetrieval == nil || *usage.CreditedTurnsWithRetrieval != 1 || usage.CreditedRatioRetrieval == nil || *usage.CreditedRatioRetrieval != 0.5 {
		t.Fatalf("usage retrieval ratios = %+v", usage)
	}
	if !report.Logs.Diag.Available || *report.Logs.Diag.InjectFailRatio != 0.25 || *report.Logs.Diag.UnattributedEvents != 1 {
		t.Fatalf("diag = %+v", report.Logs.Diag)
	}
	if report.Logs.Diag.EventCounts["inject_pages"] != 1 || report.Logs.Diag.EventCounts["inject_empty"] != 1 {
		t.Fatalf("diag paired event counts = %v", report.Logs.Diag.EventCounts)
	}
	if report.Logs.Diag.UnattributedEventCounts["pages_ok"] != 1 || report.Logs.Diag.InjectAttributionComplete == nil || !*report.Logs.Diag.InjectAttributionComplete || report.Logs.Diag.RatioNote != "" {
		t.Fatalf("diag attribution = %+v", report.Logs.Diag)
	}
	if report.LLM == nil || report.LLM.RequestsTotal != 15 || report.LLM.TokensInput != 150 || report.LLM.TokensOutput != 30 || report.LLM.TokensTotal != 220 || report.LLM.BucketCount != 2 {
		t.Fatalf("llm = %+v", report.LLM)
	}
	if report.Repo.Head == nil || report.Repo.HeadAgeDays == nil || *report.Repo.HeadAgeDays != 6 || report.Repo.TotalCommits == nil || *report.Repo.TotalCommits != 1 {
		t.Fatalf("repo = %+v", report.Repo)
	}
	if report.Repo.MemoryStart == nil || *report.Repo.MemoryStart != "2026-10-22T06:00:00Z" || report.Repo.CommitsSinceMemoryStart == nil || *report.Repo.CommitsSinceMemoryStart != 1 {
		t.Fatalf("repo memory start = %+v", report.Repo)
	}
	var onDisk AuditReport
	data, err := os.ReadFile(filepath.Join(runDir, "audit.json"))
	if err != nil {
		t.Fatalf("read audit.json: %v", err)
	}
	if err := json.Unmarshal(data, &onDisk); err != nil {
		t.Fatalf("decode audit.json: %v", err)
	}
	if onDisk.Operations == nil || onDisk.Operations.FailedOperationsRecent == nil || *onDisk.Operations.FailedOperationsRecent != 2 {
		t.Fatalf("audit.json missing failed_operations_recent")
	}
	if onDisk.Pages == nil || onDisk.Pages.StaleOverduePages != 2 || onDisk.Pages.PausedPages != 1 {
		t.Fatalf("audit.json missing page counters")
	}
}
