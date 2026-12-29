package main

import (
	"fmt"
	"path/filepath"
	"time"
)

// PilotReport 保留两个独立的评估报告，不计算总分。
type PilotReport struct {
	Version         int                    `json:"version"`
	RunID           string                 `json:"run_id"`
	GeneratedAt     string                 `json:"generated_at"`
	ContentQuality  *ContentQualityReport  `json:"content_quality"`
	GradedRetrieval *GradedRetrievalReport `json:"graded_retrieval"`
}

func runPilot(app *App) (string, error) {
	const contentFile = "content-review.json"
	const retrievalFile = "graded-retrieval.json"
	content, err := loadContentQuality(filepath.Join(app.RunDir, contentFile))
	if err != nil {
		return "", fmt.Errorf("pilot: load %s: %w", contentFile, err)
	}
	graded, err := loadGradedRetrieval(filepath.Join(app.RunDir, retrievalFile))
	if err != nil {
		return "", fmt.Errorf("pilot: load %s: %w", retrievalFile, err)
	}
	if content == nil && graded == nil {
		return "", fmt.Errorf("pilot: run directory %s requires at least one of %s or %s", app.RunDir, contentFile, retrievalFile)
	}

	report := PilotReport{
		Version:         1,
		RunID:           app.RunID,
		GeneratedAt:     app.Now.UTC().Format(time.RFC3339),
		ContentQuality:  content,
		GradedRetrieval: graded,
	}
	path := filepath.Join(app.RunDir, "pilot.json")
	if err := writeJSONFile(path, report); err != nil {
		return "", fmt.Errorf("pilot: write %s: %w", path, err)
	}
	return path, nil
}
