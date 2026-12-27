package main

import (
	"testing"
)

func TestEvaluateClaims(t *testing.T) {
	pages := []claimPage{
		{name: "Page One", body: "alpha beta"},
		{name: "Page Two", body: "gamma delta"},
	}
	claims := []ClaimAsset{
		{ID: "C1", Category: "cat1", Expect: "present", Weight: 2, Check: ClaimCheck{Type: "literal", Literals: []string{"alpha", "beta"}, Match: "all"}},
		{ID: "C2", Category: "cat1", Expect: "present", Weight: 1, Check: ClaimCheck{Type: "literal", Literals: []string{"beta", "gamma"}, Match: "any"}},
		{ID: "C3", Category: "cat2", Expect: "absent", Weight: 3, Check: ClaimCheck{Type: "literal", Literals: []string{"zzz"}, Match: "any"}},
		{ID: "C4", Category: "cat2", Expect: "absent", Weight: 4, Check: ClaimCheck{Type: "literal", Literals: []string{"alpha"}, Match: "any"}},
		{ID: "C5", Category: "cat1", Expect: "present", Weight: 1, Check: ClaimCheck{Type: "literal", Literals: []string{"alpha", "epsilon"}, Match: "all"}},
		{ID: "C6", Category: "cat1", Expect: "present", Weight: 5, Check: ClaimCheck{Type: "agent"}},
		{ID: "C7", Category: "cat1", Expect: "present", Weight: 1, Check: ClaimCheck{Type: "literal", Literals: []string{"Alpha"}, Match: "any"}},
		{ID: "C8", Category: "cat1", Expect: "present", Weight: 1, Check: ClaimCheck{Type: "literal", Literals: []string{"alpha", "gamma"}, Match: "all"}},
	}
	report := evaluateClaims(claims, pages)
	if len(report.Items) != 8 {
		t.Fatalf("items = %d", len(report.Items))
	}
	byID := map[string]ClaimItemResult{}
	for _, item := range report.Items {
		byID[item.ID] = item
	}
	checkHit := func(id string, want bool) ClaimItemResult {
		t.Helper()
		item := byID[id]
		if item.Hit == nil || *item.Hit != want {
			t.Fatalf("%s hit = %v want %v", id, item.Hit, want)
		}
		return item
	}
	c1 := checkHit("C1", true)
	if len(c1.MatchedPages) != 1 || c1.MatchedPages[0] != "Page One" {
		t.Fatalf("C1 matched = %v", c1.MatchedPages)
	}
	c2 := checkHit("C2", true)
	if len(c2.MatchedPages) != 2 {
		t.Fatalf("C2 matched = %v", c2.MatchedPages)
	}
	c3 := checkHit("C3", true)
	if len(c3.MatchedPages) != 0 || len(c3.MissingLiterals) != 1 || c3.MissingLiterals[0] != "zzz" {
		t.Fatalf("C3 = %+v", c3)
	}
	c4 := checkHit("C4", false)
	if len(c4.MatchedPages) != 1 || c4.MatchedPages[0] != "Page One" {
		t.Fatalf("C4 matched = %v", c4.MatchedPages)
	}
	c5 := checkHit("C5", false)
	if len(c5.MissingLiterals) != 1 || c5.MissingLiterals[0] != "epsilon" {
		t.Fatalf("C5 missing = %v", c5.MissingLiterals)
	}
	c6 := byID["C6"]
	if c6.Hit != nil || c6.Type != "agent" {
		t.Fatalf("C6 = %+v", c6)
	}
	checkHit("C7", false)
	c8 := checkHit("C8", false)
	if len(c8.MissingLiterals) != 0 || c8.Note == "" {
		t.Fatalf("C8 = %+v", c8)
	}
	if report.Coverage.TotalWeight != 13 || report.Coverage.WeightedHitWeight != 6 {
		t.Fatalf("coverage weights = %+v", report.Coverage)
	}
	if report.Coverage.Ratio == nil || *report.Coverage.Ratio != 0.4615 {
		t.Fatalf("coverage ratio = %v", report.Coverage.Ratio)
	}
	if report.Coverage.ByCategory["cat1"].Ratio == nil || *report.Coverage.ByCategory["cat1"].Ratio != 0.5 {
		t.Fatalf("cat1 = %+v", report.Coverage.ByCategory["cat1"])
	}
	if report.Coverage.ByCategory["cat2"].Ratio == nil || *report.Coverage.ByCategory["cat2"].Ratio != 0.4286 {
		t.Fatalf("cat2 = %+v", report.Coverage.ByCategory["cat2"])
	}
}
