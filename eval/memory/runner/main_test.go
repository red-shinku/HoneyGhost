package main

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"
)

func TestFindRepoRoot(t *testing.T) {
	repo := t.TempDir()
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	sub := filepath.Join(repo, "a", "b")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatalf("mkdir sub: %v", err)
	}
	got, err := findRepoRoot(sub)
	if err != nil {
		t.Fatalf("findRepoRoot: %v", err)
	}
	if got != repo {
		t.Fatalf("root = %s want %s", got, repo)
	}
}

func TestNewAppDefaultsAndOverrides(t *testing.T) {
	now := time.Date(2026, 12, 26, 1, 2, 3, 0, time.UTC)
	repo := t.TempDir()
	copyRealConfig(t, repo)
	if err := os.MkdirAll(filepath.Join(repo, ".git"), 0o755); err != nil {
		t.Fatalf("mkdir .git: %v", err)
	}
	home := t.TempDir()
	results := t.TempDir()
	cf := commonFlags{repo: repo, hindsightHome: home, resultsDir: results, limit: -1}
	app, err := newApp(cf, false, now)
	if err != nil {
		t.Fatalf("newApp: %v", err)
	}
	if app.RunID != "20261226T010203Z" {
		t.Fatalf("default run id = %s", app.RunID)
	}
	if app.RunDir != filepath.Join(results, "20261226T010203Z") {
		t.Fatalf("run dir = %s", app.RunDir)
	}
	if app.Client.bank != "coding-agent::HoneyGhost" {
		t.Fatalf("bank = %s", app.Client.bank)
	}

	cf2 := commonFlags{repo: repo, hindsightHome: home, limit: -1}
	app2, err := newApp(cf2, false, now)
	if err != nil {
		t.Fatalf("newApp default results: %v", err)
	}
	if !regexp.MustCompile("^[0-9]{8}T[0-9]{6}Z$").MatchString(app2.RunID) {
		t.Fatalf("run id format = %s", app2.RunID)
	}
	if filepath.Base(app2.RunDir) != app2.RunID || !regexp.MustCompile("hng-memory-eval").MatchString(app2.RunDir) {
		t.Fatalf("default run dir = %s", app2.RunDir)
	}

	cf3 := commonFlags{repo: repo, hindsightHome: home, runID: "bad/id", limit: -1}
	if _, err := newApp(cf3, false, now); err == nil {
		t.Fatalf("expected invalid run id error")
	}

	missing := t.TempDir()
	if _, err := newApp(commonFlags{repo: missing, hindsightHome: home, runID: "x", limit: -1}, false, now); err == nil {
		t.Fatalf("expected missing config error")
	}
}

func TestRunScriptExecutable(t *testing.T) {
	info, err := os.Stat(filepath.Join("..", "run.sh"))
	if err != nil {
		t.Fatalf("stat run.sh: %v", err)
	}
	if info.Mode().Perm()&0o111 == 0 {
		t.Fatalf("run.sh is not executable: %v", info.Mode().Perm())
	}
}

func TestLoadConfigInitiativeIndexPage(t *testing.T) {
	repo := t.TempDir()
	cfgPath := filepath.Join(repo, "eval", "memory", "config.json")
	writeFile(t, cfgPath, "{\"bank\":\"b\",\"thresholds\":{},\"windows\":{}}\n")
	cfg, err := loadConfig(repo)
	if err != nil {
		t.Fatalf("loadConfig default: %v", err)
	}
	if cfg.InitiativeIndexPage != "Initiatives and enhancements" {
		t.Fatalf("default initiative index page = %q", cfg.InitiativeIndexPage)
	}
	writeFile(t, cfgPath, "{\"bank\":\"b\",\"initiative_index_page\":\"Initiatives index\",\"thresholds\":{},\"windows\":{}}\n")
	cfg2, err := loadConfig(repo)
	if err != nil {
		t.Fatalf("loadConfig custom: %v", err)
	}
	if cfg2.InitiativeIndexPage != "Initiatives index" {
		t.Fatalf("custom initiative index page = %q", cfg2.InitiativeIndexPage)
	}
}

func TestLoadConfigRequireRefreshCron(t *testing.T) {
	repo := t.TempDir()
	cfgPath := filepath.Join(repo, "eval", "memory", "config.json")
	writeFile(t, cfgPath, "{\"bank\":\"b\",\"thresholds\":{},\"windows\":{}}\n")
	cfg, err := loadConfig(repo)
	if err != nil {
		t.Fatalf("loadConfig absent: %v", err)
	}
	if !cfg.RequireRefreshCron {
		t.Fatalf("require_refresh_cron should default to true")
	}
	writeFile(t, cfgPath, "{\"bank\":\"b\",\"require_refresh_cron\":false,\"thresholds\":{},\"windows\":{}}\n")
	cfg2, err := loadConfig(repo)
	if err != nil {
		t.Fatalf("loadConfig false: %v", err)
	}
	if cfg2.RequireRefreshCron {
		t.Fatalf("require_refresh_cron should be false when explicitly set")
	}
	writeFile(t, cfgPath, "{\"bank\":\"b\",\"require_refresh_cron\":true,\"thresholds\":{},\"windows\":{}}\n")
	cfg3, err := loadConfig(repo)
	if err != nil {
		t.Fatalf("loadConfig true: %v", err)
	}
	if !cfg3.RequireRefreshCron {
		t.Fatalf("require_refresh_cron should be true when explicitly set")
	}
}
