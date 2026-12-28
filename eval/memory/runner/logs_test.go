package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestLoadPluginConfigLayering(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "coding-agent.json")
	writeFile(t, path, "{\n"+
		"  \"retainSessions\": true,\n"+
		"  \"gitIngest\": \"diff\",\n"+
		"  \"disabled\": false,\n"+
		"  \"pages\": {\"Top Disabled\": false, \"Top Enabled\": true},\n"+
		"  \"banks\": {\n"+
		"    \"coding-agent::HoneyGhost\": {\n"+
		"      \"retainSessions\": false,\n"+
		"      \"autoInject\": \"none\",\n"+
		"      \"pages\": {\n"+
		"        \"Bank Disabled\": false,\n"+
		"        \"Obj Disabled\": {\"enabled\": false},\n"+
		"        \"Obj Disabled2\": {\"disabled\": true},\n"+
		"        \"Ok\": true\n"+
		"      }\n"+
		"    }\n"+
		"  }\n"+
		"}\n")
	report, err := loadPluginConfig(path, "coding-agent::HoneyGhost")
	if err != nil {
		t.Fatalf("loadPluginConfig: %v", err)
	}
	if report.RetainSessions == nil || *report.RetainSessions {
		t.Fatalf("retainSessions = %v", report.RetainSessions)
	}
	if report.GitIngest == nil || *report.GitIngest != "diff" {
		t.Fatalf("gitIngest fallback = %v", report.GitIngest)
	}
	if report.AutoInject == nil || *report.AutoInject != "none" {
		t.Fatalf("autoInject = %v", report.AutoInject)
	}
	if report.Disabled == nil || *report.Disabled {
		t.Fatalf("disabled = %v", report.Disabled)
	}
	want := []string{"Bank Disabled", "Obj Disabled", "Obj Disabled2"}
	if len(report.PagesDisabled) != len(want) {
		t.Fatalf("pages_disabled = %v", report.PagesDisabled)
	}
	for i, name := range want {
		if report.PagesDisabled[i] != name {
			t.Fatalf("pages_disabled[%d] = %s want %s", i, report.PagesDisabled[i], name)
		}
	}
	if report2, err := loadPluginConfig(filepath.Join(dir, "missing.json"), "bank"); err != nil || report2 != nil {
		t.Fatalf("missing file = %v, %v", report2, err)
	}

	// 文件存在但未显式设置 retainSessions 时使用插件默认值 true
	path2 := filepath.Join(dir, "defaults.json")
	writeFile(t, path2, "{}\n")
	report3, err := loadPluginConfig(path2, "bank")
	if err != nil || report3 == nil {
		t.Fatalf("defaults: %v %v", report3, err)
	}
	if report3.RetainSessions == nil || !*report3.RetainSessions {
		t.Fatalf("default retainSessions = %v", report3.RetainSessions)
	}
	if report3.PagesDisabled == nil || len(report3.PagesDisabled) != 0 {
		t.Fatalf("default pages_disabled = %v", report3.PagesDisabled)
	}
}

func TestCollectLogsMissingFiles(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	report := collectLogs(home, "bank", 30, now)
	if report.Usage.Available {
		t.Fatalf("usage should be unavailable")
	}
	if report.Usage.Turns != nil || report.Usage.CallsByTool != nil || report.Usage.CreditedRatio != nil || report.Usage.TurnsWithRetrieval != nil || report.Usage.CreditedTurnsWithRetrieval != nil || report.Usage.CreditedRatioRetrieval != nil {
		t.Fatalf("usage fields should be null: %+v", report.Usage)
	}
	if report.Diag.Available || report.Diag.EventCounts != nil || report.Diag.InjectFailRatio != nil || report.Diag.InjectChars != nil || report.Diag.UnattributedEventCounts != nil || report.Diag.InjectAttributionComplete != nil {
		t.Fatalf("diag fields should be null: %+v", report.Diag)
	}
	if len(report.Notes) != 2 {
		t.Fatalf("notes = %v", report.Notes)
	}
}

func TestCollectLogsWindowAndAttribution(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	logsDir := filepath.Join(home, "coding-agents-logs")
	usage := "{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"bank\":\"target\",\"turn\":1,\"calls\":[\"hindsight_search_knowledge_pages\",\"hindsight_read_knowledge_page\",\"non_retrieval\"],\"credited\":true}\n" +
		"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s1\",\"bank\":\"target\",\"turn\":2,\"calls\":[\"non_retrieval\"],\"credited\":false}\n" +
		"{\"ts\":\"2026-12-22T00:00:00Z\",\"session\":\"s2\",\"bank\":\"target\",\"turn\":1,\"calls\":[\"hindsight_list_knowledge_pages\",\"hindsight_reflect\"],\"credited\":false}\n" +
		"{\"ts\":\"2026-12-22T00:00:00Z\",\"session\":\"s3\",\"bank\":\"other\",\"turn\":1,\"calls\":[\"hindsight_search_knowledge_pages\"],\"credited\":false}\n" +
		"{\"ts\":\"2026-10-01T00:00:00Z\",\"session\":\"s4\",\"bank\":\"target\",\"turn\":1,\"calls\":[\"hindsight_search_knowledge_pages\"],\"credited\":false}\n"
	writeFile(t, filepath.Join(logsDir, "usage.jsonl"), usage)
	diag := "{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"event\":\"inject_ok\",\"chars\":100}\n" +
		"{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"event\":\"inject_ok\",\"chars\":300}\n" +
		"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s2\",\"event\":\"inject_unchanged\"}\n" +
		"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s2\",\"event\":\"inject_pages_failed\"}\n" +
		"{\"ts\":\"2026-12-21T00:00:00Z\",\"bank\":\"target\",\"event\":\"pages_failed\"}\n" +
		"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s3\",\"event\":\"inject_ok\",\"chars\":999}\n" +
		"{\"ts\":\"2026-12-21T00:00:00Z\",\"event\":\"pages_ok\"}\n" +
		"{\"ts\":\"2026-10-01T00:00:00Z\",\"bank\":\"target\",\"event\":\"inject_pages\"}\n"
	writeFile(t, filepath.Join(logsDir, "diag.jsonl"), diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Usage.Available || report.Usage.Turns == nil || *report.Usage.Turns != 3 {
		t.Fatalf("usage unavailable or turns wrong: %+v", report.Usage)
	}
	if *report.Usage.Sessions != 2 || *report.Usage.CallsTotal != 6 || *report.Usage.CreditedTurns != 1 {
		t.Fatalf("usage core metrics wrong: %+v", report.Usage)
	}
	if *report.Usage.SessionsWithCalls != 2 {
		t.Fatalf("sessions_with_calls = %d", *report.Usage.SessionsWithCalls)
	}
	if report.Usage.CallsPerSession == nil || *report.Usage.CallsPerSession != 3 {
		t.Fatalf("calls_per_session = %v", report.Usage.CallsPerSession)
	}
	if report.Usage.CreditedRatio == nil || *report.Usage.CreditedRatio != 0.3333 {
		t.Fatalf("credited_ratio = %v", report.Usage.CreditedRatio)
	}
	if report.Usage.TurnsWithRetrieval == nil || *report.Usage.TurnsWithRetrieval != 2 {
		t.Fatalf("turns_with_retrieval = %v", report.Usage.TurnsWithRetrieval)
	}
	if report.Usage.CreditedTurnsWithRetrieval == nil || *report.Usage.CreditedTurnsWithRetrieval != 1 {
		t.Fatalf("credited_turns_with_retrieval = %v", report.Usage.CreditedTurnsWithRetrieval)
	}
	if report.Usage.CreditedRatioRetrieval == nil || *report.Usage.CreditedRatioRetrieval != 0.5 {
		t.Fatalf("credited_ratio_retrieval = %v", report.Usage.CreditedRatioRetrieval)
	}
	if report.Usage.CallsByTool["hindsight_search_knowledge_pages"] != 1 || report.Usage.CallsByTool["hindsight_read_knowledge_page"] != 1 || report.Usage.CallsByTool["non_retrieval"] != 2 || report.Usage.CallsByTool["hindsight_list_knowledge_pages"] != 1 || report.Usage.CallsByTool["hindsight_reflect"] != 1 || report.Usage.CallsByTool["old"] != 0 {
		t.Fatalf("calls_by_tool = %v", report.Usage.CallsByTool)
	}
	if !report.Diag.Available || report.Diag.EventCounts == nil {
		t.Fatalf("diag unavailable")
	}
	if report.Diag.EventCounts["inject_ok"] != 2 || report.Diag.EventCounts["inject_unchanged"] != 1 || report.Diag.EventCounts["inject_pages_failed"] != 1 || report.Diag.EventCounts["pages_failed"] != 1 {
		t.Fatalf("event counts = %v", report.Diag.EventCounts)
	}
	if report.Diag.EventCounts["pages_ok"] != 0 {
		t.Fatalf("unattributed event leaked into bank counts: %v", report.Diag.EventCounts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 1 {
		t.Fatalf("unattributed = %v", report.Diag.UnattributedEvents)
	}
	if report.Diag.UnattributedEventCounts["pages_ok"] != 1 || len(report.Diag.UnattributedEventCounts) != 1 {
		t.Fatalf("unattributed_event_counts = %v", report.Diag.UnattributedEventCounts)
	}
	if report.Diag.InjectAttributionComplete == nil || !*report.Diag.InjectAttributionComplete || report.Diag.RatioNote != "" {
		t.Fatalf("inject attribution completeness = %v note=%q", report.Diag.InjectAttributionComplete, report.Diag.RatioNote)
	}
	if report.Diag.InjectChars == nil || *report.Diag.InjectChars.Count != 2 || *report.Diag.InjectChars.Sum != 400 {
		t.Fatalf("inject chars = %+v", report.Diag.InjectChars)
	}
	if *report.Diag.InjectChars.P50 != 100 || *report.Diag.InjectChars.P95 != 300 {
		t.Fatalf("inject chars percentiles = %v %v", *report.Diag.InjectChars.P50, *report.Diag.InjectChars.P95)
	}
	if report.Diag.InjectFailRatio == nil || *report.Diag.InjectFailRatio != 0.25 {
		t.Fatalf("inject_fail_ratio = %v", report.Diag.InjectFailRatio)
	}
}
func TestCollectLogsIncompleteInjectionAttribution(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		diag   string
		event  string
		counts int
	}{
		{
			name:   "unattributed inject_pages",
			diag:   "{\"ts\":\"2026-12-20T00:00:10Z\",\"harness\":\"h\",\"event\":\"inject_pages\"}\n",
			event:  "inject_pages",
			counts: 1,
		},
		{
			name:   "unattributed inject_pages_failed",
			diag:   "{\"ts\":\"2026-12-20T00:00:10Z\",\"harness\":\"h\",\"event\":\"inject_pages_failed\"}\n{\"ts\":\"2026-12-20T00:00:10Z\",\"harness\":\"h\",\"event\":\"inject_pages_failed\"}\n",
			event:  "inject_pages_failed",
			counts: 2,
		},
		{
			name:   "unattributed inject_ok",
			diag:   "{\"ts\":\"2026-12-20T00:00:10Z\",\"harness\":\"h\",\"event\":\"inject_ok\"}\n",
			event:  "inject_ok",
			counts: 1,
		},
		{
			name:   "unattributed inject_unchanged",
			diag:   "{\"ts\":\"2026-12-20T00:00:10Z\",\"harness\":\"h\",\"event\":\"inject_unchanged\"}\n",
			event:  "inject_unchanged",
			counts: 1,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			logsDir := filepath.Join(home, "coding-agents-logs")
			writeFile(t, filepath.Join(logsDir, "usage.jsonl"), "{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"bank\":\"target\",\"turn\":1,\"calls\":[],\"credited\":false}\n")
			writeFile(t, filepath.Join(logsDir, "diag.jsonl"), "{\"ts\":\"2026-12-20T00:00:00Z\",\"harness\":\"h\",\"session\":\"s1\",\"event\":\"inject_ok\",\"chars\":100}\n"+tc.diag)
			report := collectLogs(home, "target", 30, now)
			if !report.Diag.Available {
				t.Fatalf("diag unavailable")
			}
			if report.Diag.InjectFailRatio != nil {
				t.Fatalf("inject_fail_ratio = %v, want nil", *report.Diag.InjectFailRatio)
			}
			if report.Diag.InjectAttributionComplete == nil || *report.Diag.InjectAttributionComplete {
				t.Fatalf("inject_attribution_complete = %v", report.Diag.InjectAttributionComplete)
			}
			if report.Diag.RatioNote != "unattributed injection events present" {
				t.Fatalf("ratio_note = %q", report.Diag.RatioNote)
			}
			if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != tc.counts {
				t.Fatalf("unattributed_events = %v want %d", report.Diag.UnattributedEvents, tc.counts)
			}
			if report.Diag.UnattributedEventCounts[tc.event] != tc.counts {
				t.Fatalf("unattributed_event_counts = %v", report.Diag.UnattributedEventCounts)
			}
			if report.Diag.EventCounts["inject_ok"] != 1 {
				t.Fatalf("attributed inject_ok = %d", report.Diag.EventCounts["inject_ok"])
			}
		})
	}
}

func writeLogFixture(t *testing.T, home, usage, diag string) {
	t.Helper()
	logsDir := filepath.Join(home, "coding-agents-logs")
	if usage != "" {
		writeFile(t, filepath.Join(logsDir, "usage.jsonl"), usage)
	}
	if diag != "" {
		writeFile(t, filepath.Join(logsDir, "diag.jsonl"), diag)
	}
}

func TestCollectLogsRetrievalRatioNullWithoutRetrieval(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	writeLogFixture(t, home,
		`{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":["non_retrieval"],"credited":true}`+"\n",
		"")
	report := collectLogs(home, "target", 30, now)
	if !report.Usage.Available {
		t.Fatalf("usage unavailable")
	}
	if report.Usage.TurnsWithRetrieval == nil || *report.Usage.TurnsWithRetrieval != 0 || report.Usage.CreditedTurnsWithRetrieval == nil || *report.Usage.CreditedTurnsWithRetrieval != 0 {
		t.Fatalf("retrieval counts = %v %v", report.Usage.TurnsWithRetrieval, report.Usage.CreditedTurnsWithRetrieval)
	}
	if report.Usage.CreditedRatioRetrieval != nil {
		t.Fatalf("credited_ratio_retrieval = %v, want nil", *report.Usage.CreditedRatioRetrieval)
	}
	if report.Usage.CreditedRatio == nil || *report.Usage.CreditedRatio != 1 {
		t.Fatalf("credited_ratio = %v", report.Usage.CreditedRatio)
	}
}

func TestCollectLogsDiagSequencePairing(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	usage := `{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":[],"credited":false}` + "\n"
	diag := `{"ts":"2026-12-20T00:00:00Z","harness":"h","event":"inject_pages"}` + "\n" +
		`{"ts":"2026-12-20T00:00:30Z","harness":"h","bank":"target","event":"inject_ok","chars":100}` + "\n" +
		`{"ts":"2026-12-20T00:01:00Z","harness":"h","event":"inject_pages_failed"}` + "\n" +
		`{"ts":"2026-12-20T00:01:30Z","harness":"h","session":"s1","event":"inject_unchanged"}` + "\n" +
		`{"ts":"2026-12-20T00:02:00Z","harness":"h","event":"inject_pages"}` + "\n" +
		`{"ts":"2026-12-20T00:02:05Z","harness":"h","bank":"target","event":"session_start"}` + "\n" +
		`{"ts":"2026-12-20T00:02:10Z","harness":"h","event":"inject_empty"}` + "\n"
	writeLogFixture(t, home, usage, diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Diag.Available {
		t.Fatalf("diag unavailable")
	}
	counts := report.Diag.EventCounts
	if counts["inject_pages"] != 2 || counts["inject_pages_failed"] != 1 || counts["inject_ok"] != 1 || counts["inject_unchanged"] != 1 || counts["inject_empty"] != 1 || counts["session_start"] != 1 {
		t.Fatalf("event_counts = %v", counts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 0 {
		t.Fatalf("unattributed_events = %v", report.Diag.UnattributedEvents)
	}
	if report.Diag.InjectAttributionComplete == nil || !*report.Diag.InjectAttributionComplete || report.Diag.RatioNote != "" {
		t.Fatalf("inject attribution completeness = %v note=%q", report.Diag.InjectAttributionComplete, report.Diag.RatioNote)
	}
	if report.Diag.InjectFailRatio == nil || *report.Diag.InjectFailRatio != 0.3333 {
		t.Fatalf("inject_fail_ratio = %v", report.Diag.InjectFailRatio)
	}
	if report.Diag.InjectChars == nil || *report.Diag.InjectChars.Count != 1 || *report.Diag.InjectChars.Sum != 100 {
		t.Fatalf("inject chars = %+v", report.Diag.InjectChars)
	}
}

func TestCollectLogsDiagContextAnchor(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	usage := `{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":[],"credited":false}` + "\n"
	diag := `{"ts":"2026-12-20T00:00:00Z","harness":"h","bank":"target","event":"reflect_failed"}` + "\n" +
		`{"ts":"2026-12-20T00:00:05Z","harness":"h","session":"ghost","event":"inject_ok","chars":100}` + "\n" +
		`{"ts":"2026-12-20T00:00:10Z","harness":"h","session":"ghost2","event":"inject_empty"}` + "\n" +
		`{"ts":"2026-12-20T00:00:20Z","harness":"h","bank":"target","event":"session_start"}` + "\n" +
		`{"ts":"2026-12-20T00:00:25Z","harness":"h","session":"ghost","event":"inject_unchanged"}` + "\n"
	writeLogFixture(t, home, usage, diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Diag.Available {
		t.Fatalf("diag unavailable")
	}
	counts := report.Diag.EventCounts
	if counts["inject_ok"] != 1 || counts["inject_unchanged"] != 1 || counts["inject_empty"] != 1 || counts["reflect_failed"] != 1 || counts["session_start"] != 1 {
		t.Fatalf("event_counts = %v", counts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 0 {
		t.Fatalf("unattributed_events = %v", report.Diag.UnattributedEvents)
	}
	if report.Diag.InjectAttributionComplete == nil || !*report.Diag.InjectAttributionComplete || report.Diag.RatioNote != "" {
		t.Fatalf("inject attribution completeness = %v note=%q", report.Diag.InjectAttributionComplete, report.Diag.RatioNote)
	}
	if report.Diag.InjectFailRatio == nil || *report.Diag.InjectFailRatio != 0 {
		t.Fatalf("inject_fail_ratio = %v", report.Diag.InjectFailRatio)
	}
	if report.Diag.InjectChars == nil || *report.Diag.InjectChars.Count != 1 || *report.Diag.InjectChars.Sum != 100 {
		t.Fatalf("inject chars = %+v", report.Diag.InjectChars)
	}
}

func TestCollectLogsDiagSessionPropagation(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	usage := `{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":[],"credited":false}` + "\n"
	diag := `{"ts":"2026-12-20T00:00:00Z","harness":"h","bank":"target","event":"reflect_failed"}` + "\n" +
		`{"ts":"2026-12-20T00:00:05Z","harness":"h","session":"ghost","event":"inject_ok","chars":100}` + "\n" +
		`{"ts":"2026-12-20T00:01:00Z","harness":"h","event":"inject_pages"}` + "\n" +
		`{"ts":"2026-12-20T00:01:05Z","harness":"h","session":"ghost","event":"inject_unchanged"}` + "\n"
	writeLogFixture(t, home, usage, diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Diag.Available {
		t.Fatalf("diag unavailable")
	}
	counts := report.Diag.EventCounts
	if counts["reflect_failed"] != 1 || counts["inject_ok"] != 1 || counts["inject_pages"] != 1 || counts["inject_unchanged"] != 1 {
		t.Fatalf("event_counts = %v", counts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 0 {
		t.Fatalf("unattributed_events = %v", report.Diag.UnattributedEvents)
	}
	if report.Diag.InjectAttributionComplete == nil || !*report.Diag.InjectAttributionComplete || report.Diag.RatioNote != "" {
		t.Fatalf("inject attribution completeness = %v note=%q", report.Diag.InjectAttributionComplete, report.Diag.RatioNote)
	}
	if report.Diag.InjectFailRatio == nil || *report.Diag.InjectFailRatio != 0 {
		t.Fatalf("inject_fail_ratio = %v", report.Diag.InjectFailRatio)
	}
	if report.Diag.InjectChars == nil || *report.Diag.InjectChars.Count != 1 || *report.Diag.InjectChars.Sum != 100 {
		t.Fatalf("inject chars = %+v", report.Diag.InjectChars)
	}
}

func TestCollectLogsDiagHarnessIsolation(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	usage := `{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":[],"credited":false}` + "\n"
	diag := `{"ts":"2026-12-20T00:00:00Z","harness":"a","event":"inject_pages"}` + "\n" +
		`{"ts":"2026-12-20T00:00:05Z","harness":"b","bank":"target","event":"inject_ok","chars":100}` + "\n" +
		`{"ts":"2026-12-20T00:00:20Z","harness":"b","bank":"target","event":"reflect_failed"}` + "\n" +
		`{"ts":"2026-12-20T00:00:25Z","harness":"a","event":"inject_unchanged"}` + "\n"
	writeLogFixture(t, home, usage, diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Diag.Available {
		t.Fatalf("diag unavailable")
	}
	counts := report.Diag.EventCounts
	if counts["inject_ok"] != 1 || counts["reflect_failed"] != 1 || counts["inject_pages"] != 0 || counts["inject_unchanged"] != 0 {
		t.Fatalf("event_counts = %v", counts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 2 {
		t.Fatalf("unattributed_events = %v", report.Diag.UnattributedEvents)
	}
	if report.Diag.UnattributedEventCounts["inject_pages"] != 1 || report.Diag.UnattributedEventCounts["inject_unchanged"] != 1 {
		t.Fatalf("unattributed_event_counts = %v", report.Diag.UnattributedEventCounts)
	}
	if report.Diag.InjectAttributionComplete == nil || *report.Diag.InjectAttributionComplete {
		t.Fatalf("inject_attribution_complete = %v", report.Diag.InjectAttributionComplete)
	}
	if report.Diag.InjectFailRatio != nil {
		t.Fatalf("inject_fail_ratio = %v, want nil", *report.Diag.InjectFailRatio)
	}
	if report.Diag.RatioNote != "unattributed injection events present" {
		t.Fatalf("ratio_note = %q", report.Diag.RatioNote)
	}
}

func TestCollectLogsDiagOtherBankIgnored(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	usage := `{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":[],"credited":false}` + "\n"
	diag := `{"ts":"2026-12-20T00:00:00Z","harness":"h","bank":"other","event":"session_start"}` + "\n" +
		`{"ts":"2026-12-20T00:00:05Z","harness":"h","event":"inject_ok","chars":999}` + "\n" +
		`{"ts":"2026-12-20T00:00:10Z","harness":"h","event":"inject_pages"}` + "\n" +
		`{"ts":"2026-12-20T00:00:15Z","harness":"h","bank":"other","event":"inject_unchanged"}` + "\n" +
		`{"ts":"2026-12-20T00:00:30Z","harness":"h","bank":"target","event":"reflect_failed"}` + "\n"
	writeLogFixture(t, home, usage, diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Diag.Available {
		t.Fatalf("diag unavailable")
	}
	counts := report.Diag.EventCounts
	if counts["reflect_failed"] != 1 || counts["inject_ok"] != 0 || counts["inject_pages"] != 0 || counts["inject_unchanged"] != 0 || counts["session_start"] != 0 {
		t.Fatalf("event_counts = %v", counts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 0 {
		t.Fatalf("unattributed_events = %v", report.Diag.UnattributedEvents)
	}
	if report.Diag.InjectAttributionComplete == nil || !*report.Diag.InjectAttributionComplete || report.Diag.RatioNote != "" {
		t.Fatalf("inject attribution completeness = %v note=%q", report.Diag.InjectAttributionComplete, report.Diag.RatioNote)
	}
	if report.Diag.InjectFailRatio != nil {
		t.Fatalf("inject_fail_ratio = %v, want nil", report.Diag.InjectFailRatio)
	}
	if report.Diag.InjectChars == nil || *report.Diag.InjectChars.Count != 0 || *report.Diag.InjectChars.Sum != 0 {
		t.Fatalf("inject chars = %+v", report.Diag.InjectChars)
	}
}

func TestCollectLogsDiagContextTieConflict(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	usage := `{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":[],"credited":false}` + "\n"
	diag := `{"ts":"2026-12-20T00:00:00Z","harness":"h","bank":"target","event":"session_start"}` + "\n" +
		`{"ts":"2026-12-20T00:00:05Z","harness":"h","event":"inject_ok","chars":100}` + "\n" +
		`{"ts":"2026-12-20T00:00:10Z","harness":"h","bank":"other","event":"reflect_failed"}` + "\n"
	writeLogFixture(t, home, usage, diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Diag.Available {
		t.Fatalf("diag unavailable")
	}
	if report.Diag.EventCounts["inject_ok"] != 0 || report.Diag.EventCounts["session_start"] != 1 {
		t.Fatalf("event_counts = %v", report.Diag.EventCounts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 1 || report.Diag.UnattributedEventCounts["inject_ok"] != 1 {
		t.Fatalf("unattributed = %v %v", report.Diag.UnattributedEvents, report.Diag.UnattributedEventCounts)
	}
	if report.Diag.InjectAttributionComplete == nil || *report.Diag.InjectAttributionComplete || report.Diag.InjectFailRatio != nil {
		t.Fatalf("inject attribution = complete:%v ratio:%v", report.Diag.InjectAttributionComplete, report.Diag.InjectFailRatio)
	}
	if report.Diag.RatioNote != "unattributed injection events present" {
		t.Fatalf("ratio_note = %q", report.Diag.RatioNote)
	}
}

func TestCollectLogsDiagAttributionWindows(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	usage := `{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":[],"credited":false}` + "\n"
	diag := `{"ts":"2026-12-20T00:00:00Z","harness":"h","bank":"target","event":"session_start"}` + "\n" +
		`{"ts":"2026-12-20T00:00:11Z","harness":"h","event":"inject_ok","chars":50}` + "\n" +
		`{"ts":"2026-12-20T00:01:00Z","harness":"h","event":"inject_pages"}` + "\n" +
		`{"ts":"2026-12-20T00:06:01Z","harness":"h","bank":"target","event":"inject_ok","chars":70}` + "\n"
	writeLogFixture(t, home, usage, diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Diag.Available {
		t.Fatalf("diag unavailable")
	}
	if report.Diag.EventCounts["session_start"] != 1 || report.Diag.EventCounts["inject_ok"] != 1 || report.Diag.EventCounts["inject_pages"] != 0 {
		t.Fatalf("event_counts = %v", report.Diag.EventCounts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 2 || report.Diag.UnattributedEventCounts["inject_ok"] != 1 || report.Diag.UnattributedEventCounts["inject_pages"] != 1 {
		t.Fatalf("unattributed = %v %v", report.Diag.UnattributedEvents, report.Diag.UnattributedEventCounts)
	}
	if report.Diag.InjectAttributionComplete == nil || *report.Diag.InjectAttributionComplete || report.Diag.InjectFailRatio != nil {
		t.Fatalf("inject attribution = complete:%v ratio:%v", report.Diag.InjectAttributionComplete, report.Diag.InjectFailRatio)
	}
	if report.Diag.InjectChars == nil || *report.Diag.InjectChars.Count != 1 || *report.Diag.InjectChars.Sum != 70 {
		t.Fatalf("inject chars = %+v", report.Diag.InjectChars)
	}
}

func TestCollectLogsDiagUnattributedInjectEmpty(t *testing.T) {
	home := t.TempDir()
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	usage := `{"ts":"2026-12-20T00:00:00Z","session":"s1","bank":"target","turn":1,"calls":[],"credited":false}` + "\n"
	diag := `{"ts":"2026-12-20T00:00:00Z","harness":"h","session":"s1","event":"inject_ok","chars":100}` + "\n" +
		`{"ts":"2026-12-20T00:00:10Z","harness":"h","event":"inject_empty"}` + "\n"
	writeLogFixture(t, home, usage, diag)
	report := collectLogs(home, "target", 30, now)
	if !report.Diag.Available {
		t.Fatalf("diag unavailable")
	}
	if report.Diag.EventCounts["inject_ok"] != 1 || report.Diag.EventCounts["inject_empty"] != 0 {
		t.Fatalf("event_counts = %v", report.Diag.EventCounts)
	}
	if report.Diag.UnattributedEvents == nil || *report.Diag.UnattributedEvents != 1 || report.Diag.UnattributedEventCounts["inject_empty"] != 1 {
		t.Fatalf("unattributed = %v %v", report.Diag.UnattributedEvents, report.Diag.UnattributedEventCounts)
	}
	if report.Diag.InjectAttributionComplete == nil || !*report.Diag.InjectAttributionComplete || report.Diag.RatioNote != "" {
		t.Fatalf("inject attribution completeness = %v note=%q", report.Diag.InjectAttributionComplete, report.Diag.RatioNote)
	}
	if report.Diag.InjectFailRatio == nil || *report.Diag.InjectFailRatio != 0 {
		t.Fatalf("inject_fail_ratio = %v", report.Diag.InjectFailRatio)
	}
}
