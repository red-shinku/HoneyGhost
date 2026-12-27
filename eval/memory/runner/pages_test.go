package main

import (
	"strings"
	"testing"
	"time"
)

func TestPageLinkPattern(t *testing.T) {
	body := "a [[page:kp-1]] b [[page:Page Name]] c [[page:kp-1]]"
	matches := pageLinkPattern.FindAllStringSubmatch(body, -1)
	if len(matches) != 3 {
		t.Fatalf("matches = %d", len(matches))
	}
	if matches[0][1] != "kp-1" || matches[1][1] != "Page Name" {
		t.Fatalf("matches = %v", matches)
	}
}

func TestBuildPagesReport(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	cron := "0 18 * * *"
	emptyCron := ""
	old := "2026-10-01T00:00:00Z"
	fresh := "2026-12-25T00:00:00Z"
	topicFresh := "2026-12-24T00:00:00Z"
	indexFresh := "2026-12-20T00:00:00Z"
	failedAt := "2026-12-01T00:00:00Z"
	roots := []treeNode{
		{ID: "kp-component", Kind: "page", Name: "Component map", Timestamp: &old, IsStale: boolPtr(true), Trigger: &modelTrigger{RefreshCron: &cron}},
		{ID: "kp-conventions", Kind: "page", Name: "Conventions and patterns", Timestamp: &fresh, IsStale: boolPtr(false), Trigger: &modelTrigger{RefreshCron: &cron}},
		{ID: "kp-index", Kind: "page", Name: "Initiatives index", Timestamp: &indexFresh, IsStale: boolPtr(false), Trigger: &modelTrigger{RefreshCron: &cron}},
		{ID: "kf-init", Kind: "folder", Name: "Initiatives", Children: []treeNode{
			{ID: "kp-topic-a", Kind: "page", Name: "Topic A", Timestamp: &topicFresh, IsStale: boolPtr(false), Trigger: &modelTrigger{RefreshCron: &cron}},
			{ID: "kp-topic-b", Kind: "page", Name: "Topic B", Timestamp: &old, IsStale: boolPtr(true), LastRefreshFailedAt: &failedAt, Trigger: &modelTrigger{RefreshCron: &emptyCron}},
		}},
	}
	ds := flattenTree(roots)
	if len(ds.Pages) != 5 || len(ds.InitiativesChildren) != 2 || !ds.InitiativesFolderFound {
		t.Fatalf("flatten = %+v", ds)
	}
	bodies := map[string]string{
		"kp-component":   strings.Repeat("x", 100),
		"kp-conventions": strings.Repeat("x", 100),
		"kp-index":       "index [[page:kp-topic-a]] [[page:kp-topic-a]]",
		"kp-topic-a":     strings.Repeat("y", 600),
		"kp-topic-b":     "tiny",
	}
	thresholds := Thresholds{
		CorePageAgeDays:    14,
		TopicPageAgeDays:   30,
		OversizedPageChars: 500,
		StubPageChars:      10,
	}
	core := []string{"Component map", "Conventions and patterns", "Initiatives index", "Missing page"}
	report := buildPagesReport(ds, bodies, nil, core, "Initiatives index", true, thresholds, now)
	if report.Total != 5 || report.TotalChars <= 0 || report.MedianChars == nil {
		t.Fatalf("totals = %+v", report)
	}
	if len(report.Oversized) != 1 || report.Oversized[0].Name != "Topic A" {
		t.Fatalf("oversized = %+v", report.Oversized)
	}
	if len(report.Stubs) != 1 || report.Stubs[0].Name != "Topic B" {
		t.Fatalf("stubs = %+v", report.Stubs)
	}
	if report.IsStalePages != 2 || report.StaleOverduePages != 2 || report.PausedPages != 1 || report.MissingCronPages != 1 {
		t.Fatalf("stale counters = is_stale:%d overdue:%d paused:%d missing_cron:%d", report.IsStalePages, report.StaleOverduePages, report.PausedPages, report.MissingCronPages)
	}
	if report.FreshCoreRatio == nil || *report.FreshCoreRatio != 0.5 {
		t.Fatalf("fresh core ratio = %v", report.FreshCoreRatio)
	}
	if len(report.MissingCorePages) != 1 || report.MissingCorePages[0] != "Missing page" {
		t.Fatalf("missing core = %v", report.MissingCorePages)
	}
	if report.InitiativeIndexLinkRatio == nil || *report.InitiativeIndexLinkRatio != 0.5 {
		t.Fatalf("index ratio = %v", report.InitiativeIndexLinkRatio)
	}
	if !report.InitiativeIndex.FolderFound || !report.InitiativeIndex.IndexFound || report.InitiativeIndex.Linked != 1 || report.InitiativeIndex.Children != 2 {
		t.Fatalf("index info = %+v", report.InitiativeIndex)
	}
	for _, item := range report.Items {
		if item.Name == "Initiatives index" && item.Links != 2 {
			t.Fatalf("index links = %d", item.Links)
		}
		if item.Name == "Component map" && (item.AgeDays == nil || *item.AgeDays <= 30) {
			t.Fatalf("component age = %v", item.AgeDays)
		}
	}
}

func TestBuildPagesReportDefaultIndexPageName(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	ts := "2026-12-25T00:00:00Z"
	ds := pageDataset{
		Pages: []treeNode{
			{ID: "kp-index", Kind: "page", Name: defaultInitiativeIndexPage, Timestamp: &ts},
		},
		InitiativesChildren:    []treeNode{{ID: "kp-a", Name: "Topic A"}},
		InitiativesFolderFound: true,
	}
	bodies := map[string]string{"kp-index": "[[page:kp-a]]"}
	report := buildPagesReport(ds, bodies, nil, nil, "", true, Thresholds{}, now)
	if report.InitiativeIndex.Page != defaultInitiativeIndexPage {
		t.Fatalf("index page name = %q", report.InitiativeIndex.Page)
	}
	if report.InitiativeIndexLinkRatio == nil || *report.InitiativeIndexLinkRatio != 1 || report.InitiativeIndex.Linked != 1 {
		t.Fatalf("default index ratio = %v info=%+v", report.InitiativeIndexLinkRatio, report.InitiativeIndex)
	}
}

func TestBuildPagesReportRequireRefreshCron(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	ts := "2026-12-25T00:00:00Z"
	failedAt := "2026-12-01T00:00:00Z"
	emptyCron := ""
	ds := pageDataset{
		Pages: []treeNode{
			{ID: "kp-nocron", Kind: "page", Name: "Fresh No Cron", Timestamp: &ts, Trigger: &modelTrigger{RefreshCron: &emptyCron}},
			{ID: "kp-failed", Kind: "page", Name: "Failed No Cron", Timestamp: &ts, LastRefreshFailedAt: &failedAt, Trigger: &modelTrigger{RefreshCron: &emptyCron}},
		},
		InitiativesChildren: []treeNode{},
	}
	bodies := map[string]string{"kp-nocron": "body", "kp-failed": "body"}
	core := []string{"Fresh No Cron", "Failed No Cron"}
	thresholds := Thresholds{CorePageAgeDays: 14, TopicPageAgeDays: 30}

	withCron := buildPagesReport(ds, bodies, nil, core, "", true, thresholds, now)
	if withCron.FreshCoreRatio == nil || *withCron.FreshCoreRatio != 0 {
		t.Fatalf("with require_refresh_cron fresh ratio = %v", withCron.FreshCoreRatio)
	}
	if withCron.MissingCronPages != 2 {
		t.Fatalf("with require_refresh_cron missing_cron_pages = %d", withCron.MissingCronPages)
	}
	withoutCron := buildPagesReport(ds, bodies, nil, core, "", false, thresholds, now)
	if withoutCron.FreshCoreRatio == nil || *withoutCron.FreshCoreRatio != 0.5 {
		t.Fatalf("without require_refresh_cron fresh ratio = %v", withoutCron.FreshCoreRatio)
	}
	if withoutCron.MissingCronPages != 2 {
		t.Fatalf("without require_refresh_cron missing_cron_pages = %d", withoutCron.MissingCronPages)
	}
}
