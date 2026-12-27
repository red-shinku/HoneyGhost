package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// QueryAsset 对应 assets/queries.jsonl 的一行。
type QueryAsset struct {
	ID            string   `json:"id"`
	Query         string   `json:"query"`
	Type          string   `json:"type"`
	ExpectedPages []string `json:"expected_pages"`
	Notes         string   `json:"notes"`
}

type RetrievalResult struct {
	Rank   int    `json:"rank"`
	Page   string `json:"page"`
	PageID string `json:"page_id"`
}

type RetrievalQueryResult struct {
	ID            string            `json:"id"`
	Query         string            `json:"query"`
	ExpectedPages []string          `json:"expected_pages"`
	Results       []RetrievalResult `json:"results"`
	Top1Hit       bool              `json:"top1_hit"`
	Recall5Hit    bool              `json:"recall5_hit"`
	MRR           float64           `json:"mrr"`
}

type RetrievalMetrics struct {
	N           int      `json:"n"`
	Top1Rate    *float64 `json:"top1_rate"`
	Recall5Rate *float64 `json:"recall5_rate"`
	MRR         *float64 `json:"mrr"`
}

type RetrievalReport struct {
	GeneratedAt string                 `json:"generated_at"`
	RunID       string                 `json:"run_id"`
	Metrics     RetrievalMetrics       `json:"metrics"`
	Queries     []RetrievalQueryResult `json:"queries"`
}

func evaluateRetrievalQuery(q QueryAsset, hits []searchHit) RetrievalQueryResult {
	expected := make(map[string]struct{})
	for _, p := range q.ExpectedPages {
		if p = strings.TrimSpace(p); p != "" {
			expected[p] = struct{}{}
		}
	}
	result := RetrievalQueryResult{
		ID:            q.ID,
		Query:         q.Query,
		ExpectedPages: append([]string{}, q.ExpectedPages...),
		Results:       []RetrievalResult{},
	}
	top := hits
	if len(top) > 5 {
		top = top[:5]
	}
	for i, hit := range top {
		page := hit.pageName()
		result.Results = append(result.Results, RetrievalResult{
			Rank:   i + 1,
			Page:   page,
			PageID: hit.pageID(),
		})
		if _, ok := expected[strings.TrimSpace(page)]; ok && !result.Recall5Hit {
			result.Recall5Hit = true
			result.MRR = round4(1 / float64(i+1))
		}
	}
	if len(result.Results) > 0 {
		_, result.Top1Hit = expected[strings.TrimSpace(result.Results[0].Page)]
	}
	return result
}

func buildRetrievalReport(queries []QueryAsset, results []RetrievalQueryResult) RetrievalReport {
	report := RetrievalReport{
		Metrics: RetrievalMetrics{N: len(results)},
		Queries: results,
	}
	if len(results) == 0 {
		return report
	}
	top1, recall, mrr := 0, 0, 0.0
	for _, r := range results {
		if r.Top1Hit {
			top1++
		}
		if r.Recall5Hit {
			recall++
		}
		mrr += r.MRR
	}
	n := float64(len(results))
	report.Metrics.Top1Rate = floatPtr(round4(float64(top1) / n))
	report.Metrics.Recall5Rate = floatPtr(round4(float64(recall) / n))
	report.Metrics.MRR = floatPtr(round4(mrr / n))
	return report
}

func readQueryAssets(path string) ([]QueryAsset, error) {
	queries := []QueryAsset{}
	err := scanJSONL(path, func(raw []byte) error {
		var q QueryAsset
		if err := json.Unmarshal(raw, &q); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		queries = append(queries, q)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return queries, nil
}

func runRetrieval(ctx context.Context, app *App) (*RetrievalReport, error) {
	path := filepath.Join(app.AssetsDir, "queries.jsonl")
	queries, err := readQueryAssets(path)
	if err != nil {
		return nil, fmt.Errorf("read queries: %w", err)
	}
	results := make([]RetrievalQueryResult, 0, len(queries))
	for _, q := range queries {
		hits, err := app.Client.searchPages(ctx, q.Query, 5)
		if err != nil {
			return nil, fmt.Errorf("query %s: %w", q.ID, err)
		}
		results = append(results, evaluateRetrievalQuery(q, hits))
	}
	report := buildRetrievalReport(queries, results)
	report.GeneratedAt = app.Now.UTC().Format(time.RFC3339)
	report.RunID = app.RunID
	if err := writeJSONFile(filepath.Join(app.RunDir, "retrieval.json"), &report); err != nil {
		return nil, err
	}
	return &report, nil
}
