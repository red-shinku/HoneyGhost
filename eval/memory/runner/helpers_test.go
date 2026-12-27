package main

import (
	"os"
	"path/filepath"
	"testing"
)

// copyRealConfig 把仓库真实的 config.json 与 rubrics.json 复制到临时仓库并加载配置。
func copyRealConfig(t *testing.T, repoRoot string) Config {
	t.Helper()
	dir := filepath.Join(repoRoot, "eval", "memory")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir config dir: %v", err)
	}
	for _, name := range []string{"config.json", "rubrics.json"} {
		data, err := os.ReadFile(filepath.Join("..", name))
		if err != nil {
			t.Fatalf("read ../%s: %v", name, err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	cfg, err := loadConfig(repoRoot)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	return cfg
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", filepath.Dir(path), err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
}
