package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestEvaluateRetrievalQuery(t *testing.T) {
	hits := []searchHit{
		{Name: "B", ID: "b"},
		{Name: "C", ID: "c"},
		{Name: "A", ID: "a"},
	}
	q := QueryAsset{ID: "Q1", Query: "q", ExpectedPages: []string{"A", "C"}}
	r := evaluateRetrievalQuery(q, hits)
	if r.Top1Hit || !r.Recall5Hit || r.MRR != 0.5 {
		t.Fatalf("q1 = %+v", r)
	}
	if len(r.Results) != 3 || r.Results[0].Rank != 1 || r.Results[0].Page != "B" || r.Results[0].PageID != "b" {
		t.Fatalf("results = %+v", r.Results)
	}
	q2 := QueryAsset{ID: "Q2", Query: "q", ExpectedPages: []string{"A"}}
	r2 := evaluateRetrievalQuery(q2, []searchHit{{Name: "A", ID: "a"}})
	if !r2.Top1Hit || !r2.Recall5Hit || r2.MRR != 1 {
		t.Fatalf("q2 = %+v", r2)
	}
	q3 := QueryAsset{ID: "Q3", Query: "q", ExpectedPages: []string{"Z"}}
	r3 := evaluateRetrievalQuery(q3, hits)
	if r3.Top1Hit || r3.Recall5Hit || r3.MRR != 0 {
		t.Fatalf("q3 = %+v", r3)
	}
	six := []searchHit{{Name: "X"}, {Name: "X"}, {Name: "X"}, {Name: "X"}, {Name: "X"}, {Name: "A"}}
	r4 := evaluateRetrievalQuery(q2, six)
	if r4.Recall5Hit || len(r4.Results) != 5 {
		t.Fatalf("q4 should truncate to 5: %+v", r4)
	}
	report := buildRetrievalReport([]QueryAsset{q, q2, q3}, []RetrievalQueryResult{r, r2, r3})
	if report.Metrics.N != 3 || *report.Metrics.Top1Rate != 0.3333 || *report.Metrics.Recall5Rate != 0.6667 || *report.Metrics.MRR != 0.5 {
		t.Fatalf("metrics = %+v", report.Metrics)
	}
	var generated RetrievalReport
	var _ = generated
}

func TestSearchPagesResponseFields(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("unexpected method %s", r.Method)
		}
		if !strings.HasSuffix(r.URL.Path, "/knowledge-base/search") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		if r.URL.Query().Get("q") == "fallback" {
			_, _ = w.Write([]byte("{\"pages\":[{\"page\":\"Page Two\",\"page_id\":\"kp-2\",\"snippet\":\"s2\"}]}"))
			return
		}
		_, _ = w.Write([]byte("{\"results\":[{\"id\":\"kp-1\",\"name\":\"Page One\",\"snippet\":\"hello\"}]}"))
	}))
	defer server.Close()
	c := newClient(server.URL, "coding-agent::HoneyGhost")
	hits, err := c.searchPages(context.Background(), "q", 5)
	if err != nil || len(hits) != 1 {
		t.Fatalf("searchPages: %v %v", hits, err)
	}
	if hits[0].pageName() != "Page One" || hits[0].pageID() != "kp-1" || hits[0].Snippet != "hello" {
		t.Fatalf("hit = %+v", hits[0])
	}
	hits2, err := c.searchPages(context.Background(), "fallback", 5)
	if err != nil || len(hits2) != 1 || hits2[0].pageName() != "Page Two" || hits2[0].pageID() != "kp-2" {
		t.Fatalf("fallback hits = %+v err=%v", hits2, err)
	}
}

func TestRunRetrieval(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{\"results\":[{\"id\":\"kp-1\",\"name\":\"Page One\",\"snippet\":\"s\"}]}"))
	}))
	defer server.Close()
	repo := t.TempDir()
	assets := filepath.Join(repo, "eval", "memory", "assets")
	writeFile(t, filepath.Join(assets, "queries.jsonl"), "{\"id\":\"Q1\",\"query\":\"q\",\"expected_pages\":[\"Page One\"]}\n")
	runDir := filepath.Join(repo, "run")
	app := &App{
		RepoRoot:  repo,
		AssetsDir: assets,
		RunDir:    runDir,
		RunID:     "r1",
		Now:       time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC),
		Client:    newClient(server.URL, "coding-agent::HoneyGhost"),
	}
	report, err := runRetrieval(context.Background(), app)
	if err != nil {
		t.Fatalf("runRetrieval: %v", err)
	}
	if report.Metrics.N != 1 || *report.Metrics.Top1Rate != 1 || *report.Metrics.MRR != 1 {
		t.Fatalf("report = %+v", report)
	}
	data, err := os.ReadFile(filepath.Join(runDir, "retrieval.json"))
	if err != nil {
		t.Fatalf("read retrieval.json: %v", err)
	}
	var onDisk RetrievalReport
	if err := json.Unmarshal(data, &onDisk); err != nil {
		t.Fatalf("decode retrieval.json: %v", err)
	}
	if onDisk.RunID != "r1" || len(onDisk.Queries) != 1 || onDisk.Queries[0].ID != "Q1" {
		t.Fatalf("on disk = %+v", onDisk)
	}
}
