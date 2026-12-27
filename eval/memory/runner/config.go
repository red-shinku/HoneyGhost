package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Config 对应 eval/memory/config.json。
type Config struct {
	Bank                string     `json:"bank"`
	APIURL              string     `json:"api_url"`
	CorePages           []string   `json:"core_pages"`
	InitiativeIndexPage string     `json:"initiative_index_page"`
	RequireRefreshCron  bool       `json:"require_refresh_cron"`
	Thresholds          Thresholds `json:"thresholds"`
	Windows             Windows    `json:"windows"`
	ResultsDir          string     `json:"results_dir"`
}

const defaultInitiativeIndexPage = "Initiatives and enhancements"

// Thresholds 保存 score 使用的全部通过阈值。
type Thresholds struct {
	CorePageAgeDays             float64 `json:"core_page_age_days"`
	TopicPageAgeDays            float64 `json:"topic_page_age_days"`
	OversizedPageChars          int     `json:"oversized_page_chars"`
	StubPageChars               int     `json:"stub_page_chars"`
	Top1Min                     float64 `json:"top1_min"`
	Recall5Min                  float64 `json:"recall5_min"`
	MRRMin                      float64 `json:"mrr_min"`
	LiteralCoverageMin          float64 `json:"literal_coverage_min"`
	FailedOpsMax                int     `json:"failed_ops_max"`
	PendingConsolidationMax     int     `json:"pending_consolidation_max"`
	ConsolidationLagDaysMax     float64 `json:"consolidation_lag_days_max"`
	StalePagesMax               int     `json:"stale_pages_max"`
	PausedPagesMax              int     `json:"paused_pages_max"`
	OversizedPagesMax           int     `json:"oversized_pages_max"`
	StubPagesMax                int     `json:"stub_pages_max"`
	MissingCronPagesMax         int     `json:"missing_cron_pages_max"`
	InitiativeIndexLinkRatioMin float64 `json:"initiative_index_link_ratio_min"`
	InjectFailRatioMax          float64 `json:"inject_fail_ratio_max"`
	InjectCharsP95Max           float64 `json:"inject_chars_p95_max"`
	LLMTokens30dMax             float64 `json:"llm_tokens_30d_max"`
	UsageCreditedMinRatio       float64 `json:"usage_credited_min_ratio"`
	UsageCallsMinPerSession     float64 `json:"usage_calls_min_per_session"`
}

// Windows 保存日志与 LLM 统计的采集窗口。
type Windows struct {
	LogsDays       int    `json:"logs_days"`
	FailedOpsDays  int    `json:"failed_ops_days"`
	LLMStatsPeriod string `json:"llm_stats_period"`
}

// RubricDimension 是一个评分维度及其权重。
type RubricDimension struct {
	ID          string  `json:"id"`
	Weight      float64 `json:"weight"`
	Description string  `json:"description"`
}

// Rubrics 对应 eval/memory/rubrics.json。
type Rubrics struct {
	Dimensions []RubricDimension `json:"dimensions"`
}

func memoryEvalDir(repoRoot string) string {
	return filepath.Join(repoRoot, "eval", "memory")
}

func assetsDir(repoRoot string) string {
	return filepath.Join(memoryEvalDir(repoRoot), "assets")
}

func baselinesDir(repoRoot string) string {
	return filepath.Join(memoryEvalDir(repoRoot), "baselines")
}

func loadConfig(repoRoot string) (Config, error) {
	path := filepath.Join(memoryEvalDir(repoRoot), "config.json")
	// 缺省为 true，只有显式写入 false 才关闭刷新 cron 要求。
	cfg := Config{RequireRefreshCron: true}
	found, err := readJSONIfExists(path, &cfg)
	if err != nil {
		return cfg, fmt.Errorf("load config: %w", err)
	}
	if !found {
		return cfg, fmt.Errorf("config not found: %s", path)
	}
	if cfg.Bank == "" {
		return cfg, fmt.Errorf("config: bank is required")
	}
	if cfg.APIURL == "" {
		cfg.APIURL = "http://localhost:8888"
	}
	if cfg.Windows.LogsDays <= 0 {
		cfg.Windows.LogsDays = 30
	}
	if strings.TrimSpace(cfg.InitiativeIndexPage) == "" {
		cfg.InitiativeIndexPage = defaultInitiativeIndexPage
	}
	if cfg.Windows.FailedOpsDays <= 0 {
		cfg.Windows.FailedOpsDays = 7
	}
	if cfg.Windows.LLMStatsPeriod == "" {
		cfg.Windows.LLMStatsPeriod = "30d"
	}
	return cfg, nil
}

func loadRubrics(repoRoot string) (Rubrics, error) {
	path := filepath.Join(memoryEvalDir(repoRoot), "rubrics.json")
	var r Rubrics
	found, err := readJSONIfExists(path, &r)
	if err != nil {
		return r, fmt.Errorf("load rubrics: %w", err)
	}
	if !found {
		return r, fmt.Errorf("rubrics not found: %s", path)
	}
	if len(r.Dimensions) == 0 {
		return r, fmt.Errorf("rubrics: dimensions is empty")
	}
	return r, nil
}

// findRepoRoot 从 start 向上查找 .git（目录或文件）。
func findRepoRoot(start string) (string, error) {
	dir, err := filepath.Abs(start)
	if err != nil {
		return "", err
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
			return dir, nil
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return "", fmt.Errorf("repository root not found from %s", start)
		}
		dir = parent
	}
}

func expandHome(path string) (string, error) {
	if path == "" {
		return path, nil
	}
	if path == "~" || len(path) >= 2 && path[:2] == "~/" {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		if path == "~" {
			return home, nil
		}
		return filepath.Join(home, path[2:]), nil
	}
	return path, nil
}
