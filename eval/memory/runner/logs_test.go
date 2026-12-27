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
	if report.Usage.Turns != nil || report.Usage.CallsByTool != nil || report.Usage.CreditedRatio != nil {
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
	usage := "{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"bank\":\"target\",\"turn\":1,\"calls\":[\"a\",\"b\"],\"credited\":true}\n" +
		"{\"ts\":\"2026-12-21T00:00:00Z\",\"session\":\"s1\",\"bank\":\"target\",\"turn\":2,\"calls\":[],\"credited\":false}\n" +
		"{\"ts\":\"2026-12-22T00:00:00Z\",\"session\":\"s2\",\"bank\":\"target\",\"turn\":1,\"calls\":[\"a\"],\"credited\":false}\n" +
		"{\"ts\":\"2026-12-22T00:00:00Z\",\"session\":\"s3\",\"bank\":\"other\",\"turn\":1,\"calls\":[\"x\"],\"credited\":false}\n" +
		"{\"ts\":\"2026-10-01T00:00:00Z\",\"session\":\"s4\",\"bank\":\"target\",\"turn\":1,\"calls\":[\"old\"],\"credited\":false}\n"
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
	if *report.Usage.Sessions != 2 || *report.Usage.CallsTotal != 3 || *report.Usage.CreditedTurns != 1 {
		t.Fatalf("usage core metrics wrong: %+v", report.Usage)
	}
	if *report.Usage.SessionsWithCalls != 2 {
		t.Fatalf("sessions_with_calls = %d", *report.Usage.SessionsWithCalls)
	}
	if report.Usage.CallsPerSession == nil || *report.Usage.CallsPerSession != 1.5 {
		t.Fatalf("calls_per_session = %v", report.Usage.CallsPerSession)
	}
	if report.Usage.CreditedRatio == nil || *report.Usage.CreditedRatio != 0.3333 {
		t.Fatalf("credited_ratio = %v", report.Usage.CreditedRatio)
	}
	if report.Usage.CallsByTool["a"] != 2 || report.Usage.CallsByTool["b"] != 1 || report.Usage.CallsByTool["old"] != 0 {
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
			diag:   "{\"ts\":\"2026-12-20T00:00:00Z\",\"event\":\"inject_pages\"}\n",
			event:  "inject_pages",
			counts: 1,
		},
		{
			name:   "unattributed inject_pages_failed",
			diag:   "{\"ts\":\"2026-12-20T00:00:00Z\",\"event\":\"inject_pages_failed\"}\n{\"ts\":\"2026-12-20T00:00:00Z\",\"event\":\"inject_pages_failed\"}\n",
			event:  "inject_pages_failed",
			counts: 2,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			home := t.TempDir()
			logsDir := filepath.Join(home, "coding-agents-logs")
			writeFile(t, filepath.Join(logsDir, "usage.jsonl"), "{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"bank\":\"target\",\"turn\":1,\"calls\":[],\"credited\":false}\n")
			writeFile(t, filepath.Join(logsDir, "diag.jsonl"), tc.diag+"{\"ts\":\"2026-12-20T00:00:00Z\",\"session\":\"s1\",\"event\":\"inject_ok\",\"chars\":100}\n")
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
