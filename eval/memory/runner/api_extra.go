package main

import (
	"context"
	"net/url"
	"strconv"
)

type llmStatsResp struct {
	Period  string `json:"period"`
	Buckets []struct {
		Time   string `json:"time"`
		Total  int    `json:"total"`
		Tokens struct {
			Input  float64 `json:"input"`
			Output float64 `json:"output"`
			Total  float64 `json:"total"`
		} `json:"tokens"`
	} `json:"buckets"`
}

// LLMReport 汇总 /llm-requests/stats 各 bucket 的请求数与 token 数。
type LLMReport struct {
	Period        string  `json:"period"`
	BucketCount   int     `json:"bucket_count"`
	RequestsTotal int     `json:"requests_total"`
	TokensInput   float64 `json:"tokens_input"`
	TokensOutput  float64 `json:"tokens_output"`
	TokensTotal   float64 `json:"tokens_total"`
}

func (c *Client) fetchLLMReport(ctx context.Context, period string) (*LLMReport, error) {
	q := url.Values{}
	q.Set("period", period)
	var resp llmStatsResp
	if err := c.getJSON(ctx, c.bankPath("/llm-requests/stats"), q, &resp); err != nil {
		return nil, err
	}
	report := &LLMReport{Period: period, BucketCount: len(resp.Buckets)}
	for _, bucket := range resp.Buckets {
		report.RequestsTotal += bucket.Total
		report.TokensInput += bucket.Tokens.Input
		report.TokensOutput += bucket.Tokens.Output
		report.TokensTotal += bucket.Tokens.Total
	}
	return report, nil
}

type searchHit struct {
	ID      string  `json:"id"`
	Name    string  `json:"name"`
	Snippet string  `json:"snippet"`
	Page    string  `json:"page"`
	PageID  string  `json:"page_id"`
	Score   float64 `json:"score"`
}

func (h searchHit) pageName() string {
	if h.Name != "" {
		return h.Name
	}
	return h.Page
}

func (h searchHit) pageID() string {
	if h.ID != "" {
		return h.ID
	}
	return h.PageID
}

type searchResp struct {
	Results []searchHit `json:"results"`
	Pages   []searchHit `json:"pages"`
}

// searchPages 调用与 agent 页面检索同源的混合检索接口。
func (c *Client) searchPages(ctx context.Context, query string, limit int) ([]searchHit, error) {
	q := url.Values{}
	q.Set("q", query)
	q.Set("limit", strconv.Itoa(limit))
	var resp searchResp
	if err := c.getJSON(ctx, c.bankPath("/knowledge-base/search"), q, &resp); err != nil {
		return nil, err
	}
	if resp.Results != nil {
		return resp.Results, nil
	}
	if resp.Pages != nil {
		return resp.Pages, nil
	}
	return []searchHit{}, nil
}

type opItem struct {
	ID            string  `json:"id"`
	TaskType      string  `json:"task_type"`
	OperationType string  `json:"operation_type"`
	MentalModelID *string `json:"mental_model_id"`
	DocumentID    *string `json:"document_id"`
	Status        string  `json:"status"`
	ErrorMessage  *string `json:"error_message"`
	CreatedAt     string  `json:"created_at"`
	UpdatedAt     string  `json:"updated_at"`
	RetryCount    int     `json:"retry_count"`
}

type operationsResp struct {
	BankID     string   `json:"bank_id"`
	Total      int      `json:"total"`
	Limit      int      `json:"limit"`
	Offset     int      `json:"offset"`
	Operations []opItem `json:"operations"`
}

// listOperations 分页拉取指定状态的 /operations 并返回列表与总数。
func (c *Client) listOperations(ctx context.Context, status string) ([]opItem, int, error) {
	const pageSize = 100
	var all []opItem
	total := -1
	offset := 0
	for i := 0; i < 1000; i++ {
		q := url.Values{}
		q.Set("status", status)
		q.Set("limit", strconv.Itoa(pageSize))
		q.Set("offset", strconv.Itoa(offset))
		var resp operationsResp
		if err := c.getJSON(ctx, c.bankPath("/operations"), q, &resp); err != nil {
			return nil, 0, err
		}
		all = append(all, resp.Operations...)
		if total < 0 {
			total = resp.Total
		}
		offset += len(resp.Operations)
		if len(resp.Operations) == 0 {
			break
		}
		if resp.Total > 0 && offset >= resp.Total {
			break
		}
		if len(resp.Operations) < pageSize {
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

// listAllMentalModels 分页拉取 /mental-models，并对列表缺少 trigger 的项补拉详情。
func (c *Client) listAllMentalModels(ctx context.Context) ([]mentalModel, []string, error) {
	const pageSize = 100
	var all []mentalModel
	var warnings []string
	offset := 0
	for i := 0; i < 1000; i++ {
		q := url.Values{}
		q.Set("limit", strconv.Itoa(pageSize))
		q.Set("offset", strconv.Itoa(offset))
		var resp mmList
		if err := c.getJSON(ctx, c.bankPath("/mental-models"), q, &resp); err != nil {
			return nil, warnings, err
		}
		all = append(all, resp.Items...)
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
	for i := range all {
		if all[i].Trigger != nil {
			continue
		}
		detail, err := c.fetchMentalModel(ctx, all[i].ID)
		if err != nil {
			warnings = append(warnings, "mental model detail "+all[i].Name+": "+err.Error())
			continue
		}
		if detail.Trigger != nil {
			all[i].Trigger = detail.Trigger
		}
		if detail.LastRefreshedAt != nil {
			all[i].LastRefreshedAt = detail.LastRefreshedAt
		}
		if detail.LastRefreshFailedAt != nil {
			all[i].LastRefreshFailedAt = detail.LastRefreshFailedAt
		}
		if detail.IsStale != nil {
			all[i].IsStale = detail.IsStale
		}
		if len(detail.Tags) > 0 {
			all[i].Tags = detail.Tags
		}
		if detail.Content != nil && all[i].Content == nil {
			all[i].Content = detail.Content
		}
	}
	return all, warnings, nil
}

func (c *Client) fetchMentalModel(ctx context.Context, id string) (mentalModel, error) {
	var mm mentalModel
	err := c.getJSON(ctx, c.bankPath("/mental-models/"+url.PathEscape(id)), nil, &mm)
	return mm, err
}
