package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"time"
)

type pluginFields struct {
	RetainSessions  *bool                      `json:"retainSessions"`
	GitIngest       *string                    `json:"gitIngest"`
	AutoInject      *string                    `json:"autoInject"`
	PageTriggerType *string                    `json:"pageTriggerType"`
	PageTriggerCron *string                    `json:"pageTriggerCron"`
	Disabled        *bool                      `json:"disabled"`
	Pages           map[string]json.RawMessage `json:"pages"`
}

type pluginFile struct {
	pluginFields
	Banks map[string]json.RawMessage `json:"banks"`
}

// PluginConfigReport 是 coding-agent.json 按 bank 解析后的覆盖配置。
type PluginConfigReport struct {
	Path            string   `json:"path"`
	RetainSessions  *bool    `json:"retain_sessions"`
	GitIngest       *string  `json:"git_ingest"`
	AutoInject      *string  `json:"auto_inject"`
	PageTriggerType *string  `json:"page_trigger_type"`
	PageTriggerCron *string  `json:"page_trigger_cron"`
	PagesDisabled   []string `json:"pages_disabled"`
	Disabled        *bool    `json:"disabled"`
}

func disabledPageNames(pages map[string]json.RawMessage) []string {
	out := []string{}
	for name, raw := range pages {
		var b bool
		if err := json.Unmarshal(raw, &b); err == nil {
			if !b {
				out = append(out, name)
			}
			continue
		}
		var obj struct {
			Enabled  *bool `json:"enabled"`
			Disabled *bool `json:"disabled"`
		}
		if err := json.Unmarshal(raw, &obj); err == nil {
			if (obj.Enabled != nil && !*obj.Enabled) || (obj.Disabled != nil && *obj.Disabled) {
				out = append(out, name)
			}
		}
	}
	sort.Strings(out)
	return out
}

// loadPluginConfig 解析 <hindsightHome>/coding-agent.json；文件缺失返回 (nil, nil)。
func loadPluginConfig(path, bank string) (*PluginConfigReport, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var file pluginFile
	if err := json.Unmarshal(data, &file); err != nil {
		return nil, err
	}
	top := file.pluginFields
	var bankFields pluginFields
	if raw, ok := file.Banks[bank]; ok {
		if err := json.Unmarshal(raw, &bankFields); err != nil {
			return nil, err
		}
	}
	pages := bankFields.Pages
	if pages == nil {
		pages = top.Pages
	}
	retain := pickBool(bankFields.RetainSessions, top.RetainSessions)
	// 文件存在但缺少该键时使用插件默认值 true。
	if retain == nil {
		retain = boolPtr(true)
	}
	report := &PluginConfigReport{
		Path:            path,
		RetainSessions:  retain,
		GitIngest:       pickString(bankFields.GitIngest, top.GitIngest),
		AutoInject:      pickString(bankFields.AutoInject, top.AutoInject),
		PageTriggerType: pickString(bankFields.PageTriggerType, top.PageTriggerType),
		PageTriggerCron: pickString(bankFields.PageTriggerCron, top.PageTriggerCron),
		PagesDisabled:   disabledPageNames(pages),
		Disabled:        pickBool(bankFields.Disabled, top.Disabled),
	}
	return report, nil
}

type usageLine struct {
	TS       string   `json:"ts"`
	Harness  string   `json:"harness"`
	Session  string   `json:"session"`
	Bank     string   `json:"bank"`
	Turn     *int     `json:"turn"`
	Calls    []string `json:"calls"`
	Credited bool     `json:"credited"`
}

type diagLine struct {
	TS      string   `json:"ts"`
	Harness string   `json:"harness"`
	Event   string   `json:"event"`
	Level   string   `json:"level"`
	Session string   `json:"session"`
	Bank    string   `json:"bank"`
	Chars   *float64 `json:"chars"`
}

// UsageReport 汇总窗口内该 bank 的 usage.jsonl 记录。
type UsageReport struct {
	Available         bool           `json:"available"`
	Path              string         `json:"path"`
	WindowDays        int            `json:"window_days"`
	WindowStart       string         `json:"window_start"`
	Turns             *int           `json:"turns"`
	Sessions          *int           `json:"sessions"`
	CallsTotal        *int           `json:"calls_total"`
	CallsByTool       map[string]int `json:"calls_by_tool"`
	CreditedTurns     *int           `json:"credited_turns"`
	CreditedRatio     *float64       `json:"credited_ratio"`
	SessionsWithCalls *int           `json:"sessions_with_calls"`
	CallsPerSession   *float64       `json:"calls_per_session"`
	Note              string         `json:"note,omitempty"`
}

// CharStats 描述成功注入时的字符数分布。
type CharStats struct {
	Count *int     `json:"count"`
	Sum   *float64 `json:"sum"`
	P50   *float64 `json:"p50"`
	P95   *float64 `json:"p95"`
}

// DiagReport 汇总归属到该 bank 的 diag.jsonl 事件。
type DiagReport struct {
	Available                 bool           `json:"available"`
	Path                      string         `json:"path"`
	WindowDays                int            `json:"window_days"`
	WindowStart               string         `json:"window_start"`
	EventCounts               map[string]int `json:"event_counts"`
	InjectChars               *CharStats     `json:"inject_chars"`
	InjectFailRatio           *float64       `json:"inject_fail_ratio"`
	InjectAttributionComplete *bool          `json:"inject_attribution_complete"`
	RatioNote                 string         `json:"ratio_note,omitempty"`
	UnattributedEvents        *int           `json:"unattributed_events"`
	UnattributedEventCounts   map[string]int `json:"unattributed_event_counts"`
	Note                      string         `json:"note,omitempty"`
}

// LogsReport 组合两份本地插件日志摘要。
type LogsReport struct {
	WindowDays int         `json:"window_days"`
	Usage      UsageReport `json:"usage"`
	Diag       DiagReport  `json:"diag"`
	Notes      []string    `json:"notes,omitempty"`
}

var requiredDiagEvents = []string{
	"inject_ok",
	"inject_unchanged",
	"inject_pages",
	"inject_pages_failed",
	"pages_ok",
	"pages_failed",
	"retain_ok",
	"retain_failed",
	"reflect_failed",
	"deepen_started",
	"deepen_done",
}

func scanJSONL(path string, fn func([]byte) error) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 64*1024), 8*1024*1024)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}
		if err := fn(line); err != nil {
			return err
		}
	}
	return scanner.Err()
}

// collectLogs 读取 usage.jsonl 与 diag.jsonl；文件缺失时字段为 null 并写入 notes。
func collectLogs(hindsightHome, bank string, logsDays int, now time.Time) LogsReport {
	if logsDays <= 0 {
		logsDays = 30
	}
	start := now.Add(-time.Duration(logsDays) * 24 * time.Hour)
	logsDir := filepath.Join(hindsightHome, "coding-agents-logs")
	usagePath := filepath.Join(logsDir, "usage.jsonl")
	diagPath := filepath.Join(logsDir, "diag.jsonl")

	report := LogsReport{WindowDays: logsDays}
	report.Usage = UsageReport{
		Available:   false,
		Path:        usagePath,
		WindowDays:  logsDays,
		WindowStart: start.UTC().Format(time.RFC3339),
	}
	report.Diag = DiagReport{
		Available:   false,
		Path:        diagPath,
		WindowDays:  logsDays,
		WindowStart: start.UTC().Format(time.RFC3339),
	}
	notes := []string{}

	sessionBank := make(map[string]string)
	turns := 0
	credited := 0
	callsTotal := 0
	malformedUsage := 0
	sessionSet := make(map[string]struct{})
	sessionsWithCalls := make(map[string]struct{})
	callsByTool := make(map[string]int)

	usageErr := scanJSONL(usagePath, func(raw []byte) error {
		var line usageLine
		if err := json.Unmarshal(raw, &line); err != nil {
			malformedUsage++
			return nil
		}
		if line.Session != "" && line.Bank != "" {
			sessionBank[line.Session] = line.Bank
		}
		if line.Bank != bank {
			return nil
		}
		t, ok := parseTime(line.TS)
		if !ok {
			malformedUsage++
			return nil
		}
		if t.Before(start) {
			return nil
		}
		turns++
		if line.Session != "" {
			sessionSet[line.Session] = struct{}{}
		}
		if line.Credited {
			credited++
		}
		callsTotal += len(line.Calls)
		if line.Session != "" && len(line.Calls) > 0 {
			sessionsWithCalls[line.Session] = struct{}{}
		}
		for _, tool := range line.Calls {
			callsByTool[tool]++
		}
		return nil
	})
	if usageErr != nil {
		if os.IsNotExist(usageErr) {
			report.Usage.Note = "usage.jsonl not found"
			notes = append(notes, "usage.jsonl not found: "+usagePath)
		} else {
			report.Usage.Note = "usage.jsonl read failed: " + usageErr.Error()
			notes = append(notes, report.Usage.Note)
		}
	} else {
		report.Usage.Available = true
		report.Usage.Turns = intPtr(turns)
		report.Usage.Sessions = intPtr(len(sessionSet))
		report.Usage.CallsTotal = intPtr(callsTotal)
		report.Usage.CreditedTurns = intPtr(credited)
		report.Usage.SessionsWithCalls = intPtr(len(sessionsWithCalls))
		if callsByTool == nil {
			callsByTool = map[string]int{}
		}
		report.Usage.CallsByTool = callsByTool
		if turns > 0 {
			report.Usage.CreditedRatio = floatPtr(round4(float64(credited) / float64(turns)))
		}
		if len(sessionSet) > 0 {
			report.Usage.CallsPerSession = floatPtr(round2(float64(callsTotal) / float64(len(sessionSet))))
		}
		if malformedUsage > 0 {
			notes = append(notes, "usage.jsonl: skipped "+strconv.Itoa(malformedUsage)+" malformed lines")
		}
	}

	eventCounts := make(map[string]int, len(requiredDiagEvents))
	for _, ev := range requiredDiagEvents {
		eventCounts[ev] = 0
	}
	var injectChars []float64
	unattributed := 0
	unattributedCounts := make(map[string]int)
	malformedDiag := 0
	diagErr := scanJSONL(diagPath, func(raw []byte) error {
		var line diagLine
		if err := json.Unmarshal(raw, &line); err != nil {
			malformedDiag++
			return nil
		}
		t, ok := parseTime(line.TS)
		if !ok {
			malformedDiag++
			return nil
		}
		if t.Before(start) {
			return nil
		}
		ev := line.Event
		if ev == "" {
			ev = line.Level
		}
		if ev == "" {
			ev = "unknown"
		}
		b := line.Bank
		if b == "" && line.Session != "" {
			b = sessionBank[line.Session]
		}
		if b == "" {
			unattributed++
			unattributedCounts[ev]++
			return nil
		}
		if b != bank {
			return nil
		}
		eventCounts[ev]++
		if ev == "inject_ok" && line.Chars != nil {
			injectChars = append(injectChars, *line.Chars)
		}
		return nil
	})
	if diagErr != nil {
		if os.IsNotExist(diagErr) {
			report.Diag.Note = "diag.jsonl not found"
			notes = append(notes, "diag.jsonl not found: "+diagPath)
		} else {
			report.Diag.Note = "diag.jsonl read failed: " + diagErr.Error()
			notes = append(notes, report.Diag.Note)
		}
	} else {
		report.Diag.Available = true
		report.Diag.EventCounts = eventCounts
		report.Diag.UnattributedEvents = intPtr(unattributed)
		report.Diag.UnattributedEventCounts = unattributedCounts
		sum := 0.0
		for _, v := range injectChars {
			sum += v
		}
		stats := &CharStats{Count: intPtr(len(injectChars)), Sum: floatPtr(round2(sum))}
		if p := percentileNearest(injectChars, 0.5); p != nil {
			v := round2(*p)
			stats.P50 = &v
		}
		if p := percentileNearest(injectChars, 0.95); p != nil {
			v := round2(*p)
			stats.P95 = &v
		}
		report.Diag.InjectChars = stats
		complete := unattributedCounts["inject_pages"] == 0 && unattributedCounts["inject_pages_failed"] == 0
		report.Diag.InjectAttributionComplete = &complete
		if !complete {
			report.Diag.RatioNote = "unattributed injection events present"
		} else {
			denom := eventCounts["inject_ok"] + eventCounts["inject_unchanged"] + eventCounts["inject_pages_failed"]
			if denom > 0 {
				report.Diag.InjectFailRatio = floatPtr(round4(float64(eventCounts["inject_pages_failed"]) / float64(denom)))
			}
		}
		if malformedDiag > 0 {
			notes = append(notes, "diag.jsonl: skipped "+strconv.Itoa(malformedDiag)+" malformed lines")
		}
	}
	if len(notes) > 0 {
		report.Notes = notes
	}
	return report
}
