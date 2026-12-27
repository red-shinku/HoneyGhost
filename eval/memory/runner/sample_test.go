package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRunSample(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("{\"results\":[{\"id\":\"kp-1\",\"name\":\"Page One\",\"snippet\":\"snip\"}]}"))
	}))
	defer server.Close()
	repo := t.TempDir()
	assets := filepath.Join(repo, "eval", "memory", "assets")
	claims := "{\"id\":\"C1\",\"statement\":\"statement one\",\"category\":\"decision\",\"scope\":\"current\",\"expect\":\"present\",\"check\":{\"type\":\"agent\"},\"truth\":{\"paths\":[\"a.go\"],\"commit\":\"abc\"}}\n" +
		"{\"id\":\"C2\",\"statement\":\"statement two\",\"category\":\"risk\",\"scope\":\"current\",\"expect\":\"present\",\"check\":{\"type\":\"agent\"},\"truth\":{\"paths\":[\"b.go\"],\"commit\":\"abc\"}}\n" +
		"{\"id\":\"C3\",\"statement\":\"literal\",\"expect\":\"present\",\"check\":{\"type\":\"literal\",\"literals\":[\"x\"],\"match\":\"all\"}}\n"
	writeFile(t, filepath.Join(assets, "claims.jsonl"), claims)
	runDir := filepath.Join(repo, "run")
	app := &App{
		RepoRoot:  repo,
		AssetsDir: assets,
		RunDir:    runDir,
		RunID:     "r1",
		Now:       time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC),
		Client:    newClient(server.URL, "coding-agent::HoneyGhost"),
	}
	packet, err := runSample(context.Background(), app, 0)
	if err != nil {
		t.Fatalf("runSample: %v", err)
	}
	if len(packet.Items) != 2 || packet.Instructions != "workflows/accuracy.md" {
		t.Fatalf("packet = %+v", packet)
	}
	if packet.Items[0].ID != "C1" || len(packet.Items[0].Evidence) != 1 || packet.Items[0].Evidence[0].Page != "Page One" {
		t.Fatalf("item = %+v", packet.Items[0])
	}
	if _, err := os.Stat(filepath.Join(runDir, "packets", "claims-review.json")); err != nil {
		t.Fatalf("packet file: %v", err)
	}
	packet2, err := runSample(context.Background(), app, 1)
	if err != nil {
		t.Fatalf("runSample limit: %v", err)
	}
	if len(packet2.Items) != 1 || packet2.Items[0].ID != "C1" {
		t.Fatalf("limited packet = %+v", packet2)
	}
}
