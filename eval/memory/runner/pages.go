package main

import (
	"context"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const initiativesFolderName = "Initiatives"

var pageLinkPattern = regexp.MustCompile("\\[\\[page:([^\\]]+)\\]\\]")

type modelTrigger struct {
	RefreshCron               *string  `json:"refresh_cron"`
	Mode                      *string  `json:"mode"`
	RefreshAfterConsolidation *bool    `json:"refresh_after_consolidation"`
	MinRefreshIntervalSeconds *float64 `json:"min_refresh_interval_seconds"`
}

type mentalModel struct {
	ID                  string        `json:"id"`
	Name                string        `json:"name"`
	Tags                []string      `json:"tags"`
	Content             *string       `json:"content"`
	Trigger             *modelTrigger `json:"trigger"`
	LastRefreshedAt     *string       `json:"last_refreshed_at"`
	LastRefreshFailedAt *string       `json:"last_refresh_failed_at"`
	IsStale             *bool         `json:"is_stale"`
	CreatedAt           *string       `json:"created_at"`
	SourceQuery         *string       `json:"source_query"`
}

type mmList struct {
	Items  []mentalModel `json:"items"`
	Total  int           `json:"total"`
	Limit  int           `json:"limit"`
	Offset int           `json:"offset"`
}

type treeNode struct {
	ID                  string        `json:"id"`
	Kind                string        `json:"kind"`
	Name                string        `json:"name"`
	ParentID            *string       `json:"parent_id"`
	MentalModelID       *string       `json:"mental_model_id"`
	Tags                []string      `json:"tags"`
	Timestamp           *string       `json:"timestamp"`
	IsStale             *bool         `json:"is_stale"`
	LastRefreshFailedAt *string       `json:"last_refresh_failed_at"`
	Trigger             *modelTrigger `json:"trigger"`
	Children            []treeNode    `json:"children"`
}

type treeResp struct {
	Roots []treeNode `json:"roots"`
}

type pageDetail struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Body      string   `json:"body"`
	Timestamp *string  `json:"timestamp"`
	Tags      []string `json:"tags"`
}

func (c *Client) fetchTree(ctx context.Context) ([]treeNode, error) {
	var resp treeResp
	if err := c.getJSON(ctx, c.bankPath("/knowledge-base/tree"), nil, &resp); err != nil {
		return nil, err
	}
	return resp.Roots, nil
}

func (c *Client) fetchPageDetail(ctx context.Context, id string) (pageDetail, error) {
	var p pageDetail
	err := c.getJSON(ctx, c.bankPath("/knowledge-base/pages/"+url.PathEscape(id)), nil, &p)
	return p, err
}

type pageDataset struct {
	Pages                  []treeNode
	InitiativesChildren    []treeNode
	InitiativesFolderFound bool
}

func flattenTree(roots []treeNode) pageDataset {
	ds := pageDataset{Pages: []treeNode{}, InitiativesChildren: []treeNode{}}
	var walk func(n treeNode, underInitiatives bool)
	walk = func(n treeNode, underInitiatives bool) {
		next := underInitiatives
		if n.Kind == "folder" {
			if n.Name == initiativesFolderName {
				next = true
				ds.InitiativesFolderFound = true
			}
		} else {
			ds.Pages = append(ds.Pages, n)
			if underInitiatives {
				ds.InitiativesChildren = append(ds.InitiativesChildren, n)
			}
		}
		for _, child := range n.Children {
			walk(child, next)
		}
	}
	for _, root := range roots {
		walk(root, false)
	}
	return ds
}

// PageInfo 是单个页面的审计记录。
type PageInfo struct {
	Name                string   `json:"name"`
	NodeID              string   `json:"node_id"`
	MentalModelID       *string  `json:"mental_model_id"`
	Tags                []string `json:"tags"`
	Chars               int      `json:"chars"`
	AgeDays             *float64 `json:"age_days"`
	IsStale             *bool    `json:"is_stale"`
	RefreshCron         *string  `json:"refresh_cron"`
	LastRefreshedAt     *string  `json:"last_refreshed_at"`
	LastRefreshFailedAt *string  `json:"last_refresh_failed_at"`
	Links               int      `json:"links"`
}

type PageBrief struct {
	Name  string `json:"name"`
	Chars int    `json:"chars"`
}

type InitiativeIndexInfo struct {
	Folder      string   `json:"folder"`
	FolderFound bool     `json:"folder_found"`
	Page        string   `json:"page"`
	IndexFound  bool     `json:"index_found"`
	Children    int      `json:"children"`
	Linked      int      `json:"linked"`
	LinkRatio   *float64 `json:"link_ratio"`
}

type PagesReport struct {
	Total                    int                 `json:"total"`
	TotalChars               int                 `json:"total_chars"`
	MedianChars              *float64            `json:"median_chars"`
	Oversized                []PageBrief         `json:"oversized"`
	Stubs                    []PageBrief         `json:"stubs"`
	Core                     []PageInfo          `json:"core"`
	MissingCorePages         []string            `json:"missing_core_pages"`
	FreshCoreRatio           *float64            `json:"fresh_core_ratio"`
	IsStalePages             int                 `json:"is_stale_pages"`
	StaleOverduePages        int                 `json:"stale_overdue_pages"`
	PausedPages              int                 `json:"paused_pages"`
	MissingCronPages         int                 `json:"missing_cron_pages"`
	InitiativeIndexLinkRatio *float64            `json:"initiative_index_link_ratio"`
	InitiativeIndex          InitiativeIndexInfo `json:"initiative_index"`
	Items                    []PageInfo          `json:"items"`
}

func pickString(primary, fallback *string) *string {
	if primary != nil {
		v := *primary
		return &v
	}
	if fallback != nil {
		v := *fallback
		return &v
	}
	return nil
}

func pickBool(primary, fallback *bool) *bool {
	if primary != nil {
		v := *primary
		return &v
	}
	if fallback != nil {
		v := *fallback
		return &v
	}
	return nil
}

func buildPagesReport(ds pageDataset, bodies map[string]string, models []mentalModel, corePages []string, initiativeIndexPage string, requireRefreshCron bool, thresholds Thresholds, now time.Time) PagesReport {
	if strings.TrimSpace(initiativeIndexPage) == "" {
		initiativeIndexPage = defaultInitiativeIndexPage
	}
	byID := make(map[string]mentalModel, len(models))
	byName := make(map[string]mentalModel, len(models))
	for _, mm := range models {
		byID[mm.ID] = mm
		byName[mm.Name] = mm
	}

	report := PagesReport{
		Oversized:        []PageBrief{},
		Stubs:            []PageBrief{},
		Core:             []PageInfo{},
		MissingCorePages: []string{},
		Items:            []PageInfo{},
		InitiativeIndex: InitiativeIndexInfo{
			Folder:      initiativesFolderName,
			FolderFound: ds.InitiativesFolderFound,
			Page:        initiativeIndexPage,
			Children:    len(ds.InitiativesChildren),
		},
	}

	charsList := make([]float64, 0, len(ds.Pages))
	for _, node := range ds.Pages {
		body := bodies[node.ID]
		chars := utf8.RuneCountInString(body)
		charsList = append(charsList, float64(chars))
		report.TotalChars += chars

		mm, mmOK := mentalModel{}, false
		if node.MentalModelID != nil {
			mm, mmOK = byID[*node.MentalModelID]
		}
		if !mmOK {
			mm, mmOK = byName[node.Name]
		}

		tags := make([]string, len(node.Tags))
		copy(tags, node.Tags)
		if len(tags) == 0 && mmOK && len(mm.Tags) > 0 {
			tags = append([]string{}, mm.Tags...)
		}

		lastRefreshed := node.Timestamp
		lastFailed := node.LastRefreshFailedAt
		isStale := node.IsStale
		var refreshCron *string
		if node.Trigger != nil && node.Trigger.RefreshCron != nil {
			refreshCron = node.Trigger.RefreshCron
		}
		if mmOK {
			lastRefreshed = pickString(mm.LastRefreshedAt, node.Timestamp)
			lastFailed = mm.LastRefreshFailedAt
			isStale = pickBool(mm.IsStale, node.IsStale)
			if mm.Trigger != nil && mm.Trigger.RefreshCron != nil {
				refreshCron = mm.Trigger.RefreshCron
			}
		}

		var age *float64
		if lastRefreshed != nil {
			if t, ok := parseTime(*lastRefreshed); ok {
				age = floatPtr(round2(daysSince(t, now)))
			}
		}
		links := len(pageLinkPattern.FindAllString(body, -1))

		info := PageInfo{
			Name:                node.Name,
			NodeID:              node.ID,
			MentalModelID:       node.MentalModelID,
			Tags:                tags,
			Chars:               chars,
			AgeDays:             age,
			IsStale:             isStale,
			RefreshCron:         refreshCron,
			LastRefreshedAt:     lastRefreshed,
			LastRefreshFailedAt: lastFailed,
			Links:               links,
		}
		report.Items = append(report.Items, info)
		if thresholds.OversizedPageChars > 0 && chars > thresholds.OversizedPageChars {
			report.Oversized = append(report.Oversized, PageBrief{Name: node.Name, Chars: chars})
		}
		if thresholds.StubPageChars > 0 && chars < thresholds.StubPageChars {
			report.Stubs = append(report.Stubs, PageBrief{Name: node.Name, Chars: chars})
		}
		if isStale != nil && *isStale {
			report.IsStalePages++
			if age != nil && *age > thresholds.TopicPageAgeDays {
				report.StaleOverduePages++
			}
		}
		if lastFailed != nil && strings.TrimSpace(*lastFailed) != "" {
			report.PausedPages++
		}
		if refreshCron == nil || strings.TrimSpace(*refreshCron) == "" {
			report.MissingCronPages++
		}
	}

	report.Total = len(report.Items)
	if m := median(charsList); m != nil {
		v := round2(*m)
		report.MedianChars = &v
	}

	byNameInfo := make(map[string]PageInfo, len(report.Items))
	for _, item := range report.Items {
		byNameInfo[item.Name] = item
	}
	if len(corePages) == 0 {
		report.FreshCoreRatio = nil
	} else {
		fresh := 0
		for _, name := range corePages {
			item, ok := byNameInfo[name]
			if !ok {
				report.MissingCorePages = append(report.MissingCorePages, name)
				continue
			}
			report.Core = append(report.Core, item)
			ageOK := item.AgeDays != nil && *item.AgeDays <= thresholds.CorePageAgeDays
			failedOK := item.LastRefreshFailedAt == nil || strings.TrimSpace(*item.LastRefreshFailedAt) == ""
			isFresh := ageOK && failedOK
			if requireRefreshCron {
				cronOK := item.RefreshCron != nil && strings.TrimSpace(*item.RefreshCron) != ""
				isFresh = isFresh && cronOK
			}
			if isFresh {
				fresh++
			}
		}
		ratio := round4(float64(fresh) / float64(len(corePages)))
		report.FreshCoreRatio = &ratio
	}

	indexInfo := &report.InitiativeIndex
	var indexPage *treeNode
	for i := range ds.Pages {
		if ds.Pages[i].Name == initiativeIndexPage {
			indexPage = &ds.Pages[i]
			break
		}
	}
	if indexPage != nil {
		indexInfo.IndexFound = true
	}
	if indexPage != nil && len(ds.InitiativesChildren) > 0 {
		targets := make(map[string]struct{})
		for _, m := range pageLinkPattern.FindAllStringSubmatch(bodies[indexPage.ID], -1) {
			target := strings.TrimSpace(m[1])
			if target != "" {
				targets[target] = struct{}{}
			}
		}
		linked := 0
		for _, child := range ds.InitiativesChildren {
			_, byID := targets[child.ID]
			_, byName := targets[child.Name]
			if byID || byName {
				linked++
			}
		}
		indexInfo.Linked = linked
		ratio := round4(float64(linked) / float64(len(ds.InitiativesChildren)))
		indexInfo.LinkRatio = &ratio
		report.InitiativeIndexLinkRatio = &ratio
	}
	return report
}

// fetchAllPageBodies 返回展平后的页面与 page id 到正文的映射。
func (c *Client) fetchAllPageBodies(ctx context.Context) (pageDataset, map[string]string, error) {
	roots, err := c.fetchTree(ctx)
	if err != nil {
		return pageDataset{}, nil, err
	}
	ds := flattenTree(roots)
	bodies := make(map[string]string, len(ds.Pages))
	for _, node := range ds.Pages {
		detail, err := c.fetchPageDetail(ctx, node.ID)
		if err != nil {
			return pageDataset{}, nil, fmt.Errorf("page body %q: %w", node.Name, err)
		}
		bodies[node.ID] = detail.Body
	}
	return ds, bodies, nil
}
