package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round4(v float64) float64 {
	return math.Round(v*10000) / 10000
}

func floatPtr(v float64) *float64 { return &v }
func intPtr(v int) *int           { return &v }
func boolPtr(v bool) *bool        { return &v }
func stringPtr(v string) *string  { return &v }

// median 返回 vals 的中位数，偶数个取中间两数平均。
func median(vals []float64) *float64 {
	if len(vals) == 0 {
		return nil
	}
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	n := len(s)
	if n%2 == 1 {
		return floatPtr(s[n/2])
	}
	return floatPtr((s[n/2-1] + s[n/2]) / 2)
}

// percentileNearest 返回最近秩百分位（ceil(q*n)-1）。
func percentileNearest(vals []float64, q float64) *float64 {
	if len(vals) == 0 {
		return nil
	}
	s := append([]float64(nil), vals...)
	sort.Float64s(s)
	if q <= 0 {
		return floatPtr(s[0])
	}
	if q >= 1 {
		return floatPtr(s[len(s)-1])
	}
	idx := int(math.Ceil(q*float64(len(s)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(s) {
		idx = len(s) - 1
	}
	return floatPtr(s[idx])
}

// parseTime 接受带或不带小数秒的 RFC3339 时间。
func parseTime(s string) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" {
		return time.Time{}, false
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC(), true
		}
	}
	return time.Time{}, false
}

func daysSince(t, now time.Time) float64 {
	return now.Sub(t).Hours() / 24
}

// writeJSONFile 写入缩进 JSON 并创建父目录。
func writeJSONFile(path string, v any) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0o644)
}

// readJSONIfExists 将文件解析到 v；文件缺失时返回 found=false 而不是错误。
func readJSONIfExists(path string, v any) (bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return true, fmt.Errorf("%s: %w", path, err)
	}
	return true, nil
}

// readJSONFile 读取并解析 JSON 文件，文件缺失时返回错误。
func readJSONFile(path string, v any) error {
	found, err := readJSONIfExists(path, v)
	if err != nil {
		return err
	}
	if !found {
		return fmt.Errorf("file not found: %s", path)
	}
	return nil
}

func truncate(s string, n int) string {
	if n < 0 || len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}
