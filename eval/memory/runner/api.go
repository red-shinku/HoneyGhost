package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// Client 是只读的 Hindsight HTTP 客户端。
type Client struct {
	baseURL string
	bank    string
	http    *http.Client
}

func newClient(baseURL, bank string) *Client {
	return &Client{
		baseURL: strings.TrimRight(baseURL, "/"),
		bank:    bank,
		http:    &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) bankPath(suffix string) string {
	return "/v1/default/banks/" + url.PathEscape(c.bank) + suffix
}

func (c *Client) getJSON(ctx context.Context, path string, query url.Values, out any) error {
	u := c.baseURL + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, truncate(strings.TrimSpace(string(body)), 200))
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("GET %s: decode: %w", path, err)
	}
	return nil
}

type healthResp struct {
	Status   string `json:"status"`
	Database string `json:"database"`
}

// checkHealth 返回健康状态与耗时；服务不可达时 err 非空。
func (c *Client) checkHealth(ctx context.Context) (healthy bool, status string, latencyMS float64, err error) {
	start := time.Now()
	hctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var hr healthResp
	err = c.getJSON(hctx, "/health", nil, &hr)
	latencyMS = round2(float64(time.Since(start).Microseconds()) / 1000)
	if err != nil {
		return false, "", latencyMS, err
	}
	return hr.Status == "healthy", hr.Status, latencyMS, nil
}

// BankStats 对应 /stats 中审计关心的字段；consolidation_lag_days 由本地计算。
type BankStats struct {
	BankID               string         `json:"bank_id"`
	TotalNodes           int            `json:"total_nodes"`
	TotalDocuments       int            `json:"total_documents"`
	TotalLinks           int            `json:"total_links"`
	PendingOperations    int            `json:"pending_operations"`
	FailedOperations     int            `json:"failed_operations"`
	OperationsByStatus   map[string]int `json:"operations_by_status"`
	LastConsolidatedAt   *string        `json:"last_consolidated_at"`
	PendingConsolidation int            `json:"pending_consolidation"`
	FailedConsolidation  int            `json:"failed_consolidation"`
	TotalObservations    int            `json:"total_observations"`
	ConsolidationLagDays *float64       `json:"consolidation_lag_days"`
}

func (c *Client) fetchBankStats(ctx context.Context, now time.Time) (*BankStats, error) {
	var stats BankStats
	if err := c.getJSON(ctx, c.bankPath("/stats"), nil, &stats); err != nil {
		return nil, err
	}
	if stats.OperationsByStatus == nil {
		stats.OperationsByStatus = map[string]int{}
	}
	if stats.LastConsolidatedAt != nil {
		if t, ok := parseTime(*stats.LastConsolidatedAt); ok {
			stats.ConsolidationLagDays = floatPtr(round2(daysSince(t, now)))
		}
	}
	return &stats, nil
}

// BankConfigInfo 保存质量检查用到的 bank 生效配置字段。
type BankConfigInfo struct {
	EnableAutoConsolidation              *bool    `json:"enable_auto_consolidation"`
	EnableObservations                   *bool    `json:"enable_observations"`
	MentalModelMinRefreshIntervalSeconds *float64 `json:"mental_model_min_refresh_interval_seconds"`
}

func (c *Client) fetchBankConfig(ctx context.Context) (*BankConfigInfo, error) {
	var env struct {
		Config map[string]json.RawMessage `json:"config"`
	}
	if err := c.getJSON(ctx, c.bankPath("/config"), nil, &env); err != nil {
		return nil, err
	}
	info := &BankConfigInfo{}
	if raw, ok := env.Config["enable_auto_consolidation"]; ok {
		var v bool
		if json.Unmarshal(raw, &v) == nil {
			info.EnableAutoConsolidation = &v
		}
	}
	if raw, ok := env.Config["enable_observations"]; ok {
		var v bool
		if json.Unmarshal(raw, &v) == nil {
			info.EnableObservations = &v
		}
	}
	if raw, ok := env.Config["mental_model_min_refresh_interval_seconds"]; ok {
		var v float64
		if json.Unmarshal(raw, &v) == nil {
			info.MentalModelMinRefreshIntervalSeconds = &v
		}
	}
	return info, nil
}

type apiDocument struct {
	ID         string   `json:"id"`
	CreatedAt  string   `json:"created_at"`
	TextLength int      `json:"text_length"`
	Tags       []string `json:"tags"`
}

type documentListResp struct {
	Items  []apiDocument `json:"items"`
	Total  int           `json:"total"`
	Limit  int           `json:"limit"`
	Offset int           `json:"offset"`
}

// listAllDocuments 分页拉取 /documents 并返回全部文档和接口报告的总数。
func (c *Client) listAllDocuments(ctx context.Context) ([]apiDocument, int, error) {
	const pageSize = 200
	var all []apiDocument
	total := -1
	offset := 0
	for i := 0; i < 1000; i++ {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(pageSize))
		q.Set("offset", strconv.Itoa(offset))
		var resp documentListResp
		if err := c.getJSON(ctx, c.bankPath("/documents"), q, &resp); err != nil {
			return nil, 0, err
		}
		all = append(all, resp.Items...)
		if total < 0 {
			total = resp.Total
		}
		offset += len(resp.Items)
		if len(resp.Items) == 0 {
			break
		}
		if resp.Total > 0 && offset >= resp.Total {
			break
		}
		if len(resp.Items) < pageSize {
			break
		}
	}
	if total < 0 {
		total = len(all)
	}
	if total < len(all) {
		total = len(all)
	}
	return all, total, nil
}
