package main

import (
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadGradedRetrievalReplay(t *testing.T) {
	path := writeGradedRetrievalFixture(t, `{
	  "queries": [
	    {"query_id":"q1", "channel":"page",
	     "ranked_hits":[{"id":"relevant-but-inaccurate-alias", "fact_group":"fact-a"},
	                    {"id":"a"}, {"id":"b"}, {"id":"irrelevant"}, {"id":"a-partial"},
	                    {"id":"correct-but-late"}],
	     "qrels":[{"id":"a", "fact_group":"fact-a", "grade":2},
	              {"id":"a-partial", "fact_group":"fact-a", "grade":1},
	              {"id":"b", "grade":1}, {"id":"irrelevant", "grade":0},
	              {"id":"correct-but-late", "grade":2}],
	     "injected":[{"id":"snippet-r", "grade":1}, {"id":"snippet-i", "grade":0},
	                 {"id":"snippet-u"}]},
	    {"query_id":"q1", "channel":"observation",
	     "ranked_hits":[{"id":"unknown"}, {"id":"irrelevant"}, {"id":"relevant"}],
	     "qrels":[{"id":"irrelevant", "grade":0}, {"id":"relevant", "grade":2}]},
	    {"query_id":"q2", "channel":"observation",
	     "ranked_hits":[{"id":"partial"}],
	     "qrels":[{"id":"best", "grade":2}, {"id":"partial", "grade":1}]}
	  ]
	}`)
	report, err := loadGradedRetrieval(path)
	if err != nil {
		t.Fatal(err)
	}
	if report.NDCGAt5Policy != "fully_judged_top_5_with_known_positives" {
		t.Fatalf("unexpected nDCG policy: %q", report.NDCGAt5Policy)
	}
	page := report.Channels["page"]
	if page.Queries != 1 || page.RelevantGroups != 3 || page.RetrievedRelevantAt5 != 2 || page.NDCGQueriesAt5 != 1 ||
		page.HitsAt5 != 5 || page.JudgedHitsAt5 != 5 || page.IrrelevantHitsAt5 != 1 {
		t.Fatalf("unexpected page counters: %+v", page)
	}
	checkGradedRetrievalRatio(t, "page Recall@5", page.RecallAt5, 2.0/3)
	// 相关但不准确的别名仍按 qrels 得分；第 2、5 位不重复得分，b 仍在第 3 位。
	checkGradedRetrievalRatio(t, "page nDCG@5", page.NDCGAt5, (3+1/math.Log2(4))/(3+3/math.Log2(3)+1/math.Log2(4)))
	checkGradedRetrievalRatio(t, "page irrelevant-hit rate", page.IrrelevantHitRateAt5, 1.0/5)
	checkGradedRetrievalRatio(t, "page judgment coverage", page.JudgmentCoverageAt5, 1)
	injection := page.Injection
	if injection == nil || injection.Fragments != 3 || injection.JudgedFragments != 2 || injection.RelevantFragments != 1 {
		t.Fatalf("unexpected injection counters: %+v", injection)
	}
	checkGradedRetrievalRatio(t, "page injection relevance", injection.RelevanceRate, 1.0/2)

	observation := report.Channels["observation"]
	if observation.Queries != 2 || observation.RelevantGroups != 3 || observation.RetrievedRelevantAt5 != 2 || observation.NDCGQueriesAt5 != 1 ||
		observation.HitsAt5 != 4 || observation.JudgedHitsAt5 != 3 || observation.IrrelevantHitsAt5 != 1 || observation.Injection != nil {
		t.Fatalf("unexpected observation counters: %+v", observation)
	}
	checkGradedRetrievalRatio(t, "observation Recall@5", observation.RecallAt5, 2.0/3)
	checkGradedRetrievalRatio(t, "observation nDCG@5", observation.NDCGAt5, 1/(3+1/math.Log2(3)))
	checkGradedRetrievalRatio(t, "observation irrelevant-hit rate", observation.IrrelevantHitRateAt5, 1.0/3)
	checkGradedRetrievalRatio(t, "observation judgment coverage", observation.JudgmentCoverageAt5, 3.0/4)
}

func TestLoadGradedRetrievalNoMetricDenominator(t *testing.T) {
	path := writeGradedRetrievalFixture(t, `{"queries":[{
	  "query_id":"all-unknown", "channel":"observation",
	  "ranked_hits":[{"id":"unknown", "fact_group":"absent"}], "qrels":[],
	  "injected":[]
	}]}`)
	report, err := loadGradedRetrieval(path)
	if err != nil {
		t.Fatal(err)
	}
	page, ok := report.Channels["page"]
	if !ok || page != (GradedRetrievalMetrics{}) {
		t.Fatalf("unexpected empty page channel: %+v", page)
	}
	observation := report.Channels["observation"]
	if observation.RecallAt5 != nil || observation.NDCGAt5 != nil || observation.IrrelevantHitRateAt5 != nil ||
		observation.Injection == nil || observation.Injection.JudgedFragments != 0 || observation.Injection.RelevanceRate != nil {
		t.Fatalf("unexpected metrics without judgment denominators: %+v", observation)
	}
	checkGradedRetrievalRatio(t, "observation judgment coverage", observation.JudgmentCoverageAt5, 0)
}

func TestLoadGradedRetrievalEmptyRankingWithKnownPositive(t *testing.T) {
	path := writeGradedRetrievalFixture(t, `{"queries":[{
	  "query_id":"no-hits", "channel":"page", "ranked_hits":[],
	  "qrels":[{"id":"relevant", "grade":2}]
	}]}`)
	report, err := loadGradedRetrieval(path)
	if err != nil {
		t.Fatal(err)
	}
	page := report.Channels["page"]
	if page.RelevantGroups != 1 || page.NDCGQueriesAt5 != 1 || page.HitsAt5 != 0 || page.JudgmentCoverageAt5 != nil || page.IrrelevantHitRateAt5 != nil {
		t.Fatalf("unexpected empty ranking metrics: %+v", page)
	}
	checkGradedRetrievalRatio(t, "empty ranking Recall@5", page.RecallAt5, 0)
	checkGradedRetrievalRatio(t, "empty ranking nDCG@5", page.NDCGAt5, 0)
}

func TestLoadGradedRetrievalMissingFile(t *testing.T) {
	report, err := loadGradedRetrieval(filepath.Join(t.TempDir(), "graded-retrieval.json"))
	if err != nil || report != nil {
		t.Fatalf("missing fixture: got (%v, %v), want (nil, nil)", report, err)
	}
}

func TestLoadGradedRetrievalInvalidInput(t *testing.T) {
	const queryPrefix = `{"queries":[{"query_id":"q", "channel":"page", "ranked_hits":[], `
	for _, tt := range []struct{ name, input, wantErr string }{
		{"missing queries", `{}`, "queries must be an array"},
		{"extra object", `{"queries":[]} {}`, "expected a single JSON object"},
		{"unknown field", queryPrefix + `"qrels":[], "injectd": []}]}`, `unknown field "injectd"`},
		{"id with whitespace", queryPrefix + `"qrels":[{"id":"a ", "grade":1}]}]}`, "require valid id and grade"},
		{"invalid channel", `{"queries":[{"query_id":"q", "channel":"other"}]}`, "invalid query_id or channel"},
		{"missing grade", queryPrefix + `"qrels":[{"id":"a"}]}]}`, "require valid id and grade"},
		{"invalid grade", queryPrefix + `"qrels":[{"id":"a", "grade":3}]}]}`, "require valid id and grade"},
		{"repeated qrel", queryPrefix + `"qrels":[{"id":"a", "grade":0}, {"id":"a", "grade":2}]}]}`, "duplicate qrel id"},
		{"conflicting group", `{"queries":[{"query_id":"q", "channel":"page", "ranked_hits":[{"id":"a", "fact_group":"f1"}],
		                         "qrels":[{"id":"a", "fact_group":"f2", "grade":1}]}]}`, "fact_group conflicts"},
		{"conflicting duplicate hit", `{"queries":[{"query_id":"q", "channel":"page",
		                                "ranked_hits":[{"id":"a", "fact_group":"f1"}, {"id":"a", "fact_group":"f2"}], "qrels":[]}]}`, "fact_group conflicts"},
		{"empty injection id", queryPrefix + `"qrels":[], "injected":[{"grade":0}]}]}`, "invalid id or grade"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			report, err := loadGradedRetrieval(writeGradedRetrievalFixture(t, tt.input))
			if report != nil || err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("got (%v, %v), want error containing %q", report, err, tt.wantErr)
			}
		})
	}
}

func writeGradedRetrievalFixture(t *testing.T, input string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "graded-retrieval.json")
	if err := os.WriteFile(path, []byte(input), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func checkGradedRetrievalRatio(t *testing.T, name string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Fatalf("%s: got null, want %g", name, want)
	}
	if math.IsNaN(*got) || math.Abs(*got-want) > 1e-12 {
		t.Fatalf("%s: got %g, want %g", name, *got, want)
	}
}
