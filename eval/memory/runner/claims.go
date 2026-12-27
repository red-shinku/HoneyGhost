package main

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

// ClaimCheck 是 claims.jsonl 条目的机械或 agent 检查部分。
type ClaimCheck struct {
	Type     string   `json:"type"`
	Literals []string `json:"literals"`
	Match    string   `json:"match"`
}

// ClaimTruth 指向断言对应的仓库证据。
type ClaimTruth struct {
	Paths  []string `json:"paths"`
	Commit string   `json:"commit"`
	Note   string   `json:"note"`
}

// ClaimAsset 对应 assets/claims.jsonl 的一行。
type ClaimAsset struct {
	ID         string     `json:"id"`
	Statement  string     `json:"statement"`
	Category   string     `json:"category"`
	Scope      string     `json:"scope"`
	Expect     string     `json:"expect"`
	Check      ClaimCheck `json:"check"`
	Truth      ClaimTruth `json:"truth"`
	Tags       []string   `json:"tags"`
	Weight     float64    `json:"weight"`
	Status     string     `json:"status"`
	VerifiedAt string     `json:"verified_at"`
}

type ClaimItemResult struct {
	ID              string   `json:"id"`
	Expect          string   `json:"expect"`
	Type            string   `json:"type"`
	Hit             *bool    `json:"hit"`
	MatchedPages    []string `json:"matched_pages"`
	MissingLiterals []string `json:"missing_literals"`
	Note            string   `json:"note"`
}

type CoverageStat struct {
	WeightedHitWeight float64  `json:"weighted_hit_weight"`
	TotalWeight       float64  `json:"total_weight"`
	Ratio             *float64 `json:"ratio"`
}

type ClaimsCoverage struct {
	WeightedHitWeight float64                 `json:"weighted_hit_weight"`
	TotalWeight       float64                 `json:"total_weight"`
	Ratio             *float64                `json:"ratio"`
	ByCategory        map[string]CoverageStat `json:"by_category"`
}

type ClaimsReport struct {
	GeneratedAt string            `json:"generated_at"`
	RunID       string            `json:"run_id"`
	Coverage    ClaimsCoverage    `json:"coverage"`
	Items       []ClaimItemResult `json:"items"`
}

type claimPage struct {
	name string
	body string
}

func pageContainsAll(body string, literals []string) int {
	matched := 0
	for _, lit := range literals {
		if strings.Contains(body, lit) {
			matched++
		}
	}
	return matched
}

func literalFoundAnywhere(pages []claimPage, lit string) bool {
	for _, page := range pages {
		if strings.Contains(page.body, lit) {
			return true
		}
	}
	return false
}

func evaluateClaim(claim ClaimAsset, pages []claimPage) ClaimItemResult {
	result := ClaimItemResult{
		ID:              claim.ID,
		Expect:          claim.Expect,
		Type:            claim.Check.Type,
		MatchedPages:    []string{},
		MissingLiterals: []string{},
	}
	checkType := strings.ToLower(strings.TrimSpace(claim.Check.Type))
	if checkType != "literal" {
		result.Note = "unjudged: requires agent review"
		return result
	}
	literals := claim.Check.Literals
	if len(literals) == 0 {
		result.Hit = boolPtr(false)
		result.Note = "no literals configured"
		return result
	}
	expect := strings.ToLower(strings.TrimSpace(claim.Expect))
	match := strings.ToLower(strings.TrimSpace(claim.Check.Match))
	if match == "" {
		match = "all"
	}

	switch expect {
	case "present":
		if match == "any" {
			found := make(map[string]bool, len(literals))
			for _, page := range pages {
				hit := false
				for _, lit := range literals {
					if strings.Contains(page.body, lit) {
						found[lit] = true
						hit = true
					}
				}
				if hit {
					result.MatchedPages = append(result.MatchedPages, page.name)
				}
			}
			for _, lit := range literals {
				if !found[lit] {
					result.MissingLiterals = append(result.MissingLiterals, lit)
				}
			}
			hit := len(result.MatchedPages) > 0
			result.Hit = &hit
			if !hit {
				result.Note = "no page contains any literal"
			}
		} else {
			bestCount := 0
			var bestPage string
			for _, page := range pages {
				count := pageContainsAll(page.body, literals)
				if count == len(literals) {
					result.MatchedPages = append(result.MatchedPages, page.name)
				}
				if count > bestCount {
					bestCount = count
					bestPage = page.name
				}
			}
			if len(result.MatchedPages) > 0 {
				hit := true
				result.Hit = &hit
			} else {
				hit := false
				result.Hit = &hit
				if bestCount == 0 {
					result.MissingLiterals = append(result.MissingLiterals, literals...)
					result.Note = "no page contains any literal"
				} else {
					for _, lit := range literals {
						if !literalFoundAnywhere(pages, lit) {
							result.MissingLiterals = append(result.MissingLiterals, lit)
						}
					}
					if len(result.MissingLiterals) == 0 {
						result.Note = "no single page contains all literals (best page: " + bestPage + ")"
					} else {
						result.Note = "no single page contains all literals"
					}
				}
			}
		}
	case "absent":
		for _, page := range pages {
			contains := false
			for _, lit := range literals {
				if strings.Contains(page.body, lit) {
					contains = true
					break
				}
			}
			if contains {
				result.MatchedPages = append(result.MatchedPages, page.name)
			}
		}
		hit := len(result.MatchedPages) == 0
		result.Hit = &hit
		for _, lit := range literals {
			if !literalFoundAnywhere(pages, lit) {
				result.MissingLiterals = append(result.MissingLiterals, lit)
			}
		}
		if !hit {
			result.Note = "absent literals found in memory"
		}
	default:
		result.Note = "unknown expect value: " + claim.Expect
	}
	return result
}

func claimWeight(claim ClaimAsset) float64 {
	if claim.Weight <= 0 {
		return 1
	}
	return claim.Weight
}

func evaluateClaims(claims []ClaimAsset, pages []claimPage) ClaimsReport {
	report := ClaimsReport{
		Coverage: ClaimsCoverage{ByCategory: map[string]CoverageStat{}},
		Items:    []ClaimItemResult{},
	}
	catHit := map[string]float64{}
	catTotal := map[string]float64{}

	for _, claim := range claims {
		item := evaluateClaim(claim, pages)
		report.Items = append(report.Items, item)
		if item.Hit == nil {
			continue
		}
		w := claimWeight(claim)
		category := claim.Category
		if category == "" {
			category = "uncategorized"
		}
		report.Coverage.TotalWeight += w
		catTotal[category] += w
		if *item.Hit {
			report.Coverage.WeightedHitWeight += w
			catHit[category] += w
		}
	}
	if report.Coverage.TotalWeight > 0 {
		report.Coverage.Ratio = floatPtr(round4(report.Coverage.WeightedHitWeight / report.Coverage.TotalWeight))
	}
	for category, total := range catTotal {
		stat := CoverageStat{
			WeightedHitWeight: catHit[category],
			TotalWeight:       total,
		}
		if total > 0 {
			stat.Ratio = floatPtr(round4(catHit[category] / total))
		}
		report.Coverage.ByCategory[category] = stat
	}
	return report
}

func readClaimAssets(path string) ([]ClaimAsset, error) {
	claims := []ClaimAsset{}
	err := scanJSONL(path, func(raw []byte) error {
		var claim ClaimAsset
		if err := json.Unmarshal(raw, &claim); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
		claims = append(claims, claim)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return claims, nil
}

func runClaims(ctx context.Context, app *App) (*ClaimsReport, error) {
	path := filepath.Join(app.AssetsDir, "claims.jsonl")
	claims, err := readClaimAssets(path)
	if err != nil {
		return nil, fmt.Errorf("read claims: %w", err)
	}
	ds, bodies, err := app.Client.fetchAllPageBodies(ctx)
	if err != nil {
		return nil, err
	}
	pages := make([]claimPage, 0, len(ds.Pages))
	for _, node := range ds.Pages {
		pages = append(pages, claimPage{name: node.Name, body: bodies[node.ID]})
	}
	report := evaluateClaims(claims, pages)
	report.GeneratedAt = app.Now.UTC().Format(time.RFC3339)
	report.RunID = app.RunID
	if err := writeJSONFile(filepath.Join(app.RunDir, "claims.json"), &report); err != nil {
		return nil, err
	}
	return &report, nil
}
