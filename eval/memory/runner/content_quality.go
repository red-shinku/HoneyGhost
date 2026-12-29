package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

// contentReview 只接收从已存内容抽出的断言，不接收应记但未记的事实或检索结果。
type contentReview struct {
	RepositoryRevision string                `json:"repository_revision"`
	Samples            []contentReviewSample `json:"samples"`
}

type contentReviewSample struct {
	SampleID      string `json:"sample_id"`
	ContainerID   string `json:"container_id"`
	Kind          string `json:"kind"`
	Assertion     string `json:"assertion"`
	Evidence      string `json:"evidence"`
	Note          string `json:"note"`
	Temporality   string `json:"temporality"`
	Verdict       string `json:"verdict"`
	Contradiction *bool  `json:"contradiction"`
	Duplicate     *bool  `json:"duplicate"`
}

// ContentQualityReport 按存储层分别汇总断言；无样本的层为 null。
type ContentQualityReport struct {
	RepositoryRevision string                 `json:"repository_revision"`
	Page               *ContentQualityMetrics `json:"page"`
	Observation        *ContentQualityMetrics `json:"observation"`
}

// ContentQualityMetrics 不包含覆盖度、检索排名或跨层汇总。
type ContentQualityMetrics struct {
	Samples       int                         `json:"samples"`
	Verdicts      ContentQualityVerdictCounts `json:"verdicts"`
	Accuracy      ContentQualityAccuracy      `json:"accuracy"`
	Stale         ContentQualityRate          `json:"stale"`
	Unsupported   ContentQualityRate          `json:"unsupported"`
	Contradiction ContentQualityRate          `json:"contradiction"`
	Duplicate     ContentQualityRate          `json:"duplicate"`
}

type ContentQualityVerdictCounts struct {
	Correct     int `json:"correct"`
	Partial     int `json:"partial"`
	Wrong       int `json:"wrong"`
	Stale       int `json:"stale"`
	Unsupported int `json:"unsupported"`
	Unknown     int `json:"unknown"`
}

// ContentQualityAccuracy 的分数范围为 0–100，无已判样本时为 null。
type ContentQualityAccuracy struct {
	Score   *float64 `json:"score"`
	Judged  int      `json:"judged"`
	Unknown int      `json:"unknown"`
}

// ContentQualityRate 的比率范围为 0–1；unknown 只计适用但未标注的样本。
type ContentQualityRate struct {
	Ratio       *float64 `json:"ratio"`
	Numerator   int      `json:"numerator"`
	Denominator int      `json:"denominator"`
	Unknown     int      `json:"unknown"`
}

// loadContentQuality 读取一份本地人工评审文件；缺失文件时不生成报告。
func loadContentQuality(path string) (*ContentQualityReport, error) {
	file, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	defer file.Close()

	var review contentReview
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&review); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("expected a single JSON object")
		}
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if strings.TrimSpace(review.RepositoryRevision) == "" || review.Samples == nil {
		return nil, fmt.Errorf("%s: repository_revision and samples array are required", path)
	}

	report := &ContentQualityReport{RepositoryRevision: review.RepositoryRevision}
	seen := make(map[string]struct{}, len(review.Samples))
	for i, sample := range review.Samples {
		if err := sample.validate(); err != nil {
			return nil, fmt.Errorf("%s: samples[%d]: %w", path, i, err)
		}
		id := strings.TrimSpace(sample.SampleID)
		if _, exists := seen[id]; exists {
			return nil, fmt.Errorf("%s: samples[%d]: duplicate sample_id %q", path, i, id)
		}
		seen[id] = struct{}{}

		layer := &report.Page
		if sample.Kind == "observation" {
			layer = &report.Observation
		}
		if *layer == nil {
			*layer = &ContentQualityMetrics{}
		}
		(*layer).add(sample)
	}
	for _, metrics := range []*ContentQualityMetrics{report.Page, report.Observation} {
		if metrics != nil {
			metrics.finish()
		}
	}
	return report, nil
}

func (s contentReviewSample) validate() error {
	if strings.TrimSpace(s.SampleID) == "" || strings.TrimSpace(s.ContainerID) == "" || strings.TrimSpace(s.Assertion) == "" {
		return fmt.Errorf("sample_id, container_id, and assertion are required")
	}
	if strings.TrimSpace(s.Evidence) == "" && strings.TrimSpace(s.Note) == "" {
		return fmt.Errorf("evidence or note is required")
	}
	switch s.Kind {
	case "page", "observation":
	default:
		return fmt.Errorf("invalid kind %q", s.Kind)
	}
	switch s.Temporality {
	case "current", "historical":
	default:
		return fmt.Errorf("invalid temporality %q", s.Temporality)
	}
	switch s.Verdict {
	case "correct", "partial", "wrong", "stale", "unsupported", "unknown":
	default:
		return fmt.Errorf("invalid verdict %q", s.Verdict)
	}
	if s.Temporality == "historical" && s.Verdict == "stale" {
		return fmt.Errorf("stale verdict requires current temporality")
	}
	return nil
}

func (m *ContentQualityMetrics) add(s contentReviewSample) {
	m.Samples++
	switch s.Verdict {
	case "correct":
		m.Verdicts.Correct++
	case "partial":
		m.Verdicts.Partial++
	case "wrong":
		m.Verdicts.Wrong++
	case "stale":
		m.Verdicts.Stale++
	case "unsupported":
		m.Verdicts.Unsupported++
	case "unknown":
		m.Verdicts.Unknown++
	}

	// 历史断言参与正确率，但不属于过时率的适用范围。
	if s.Temporality == "current" {
		if s.Verdict == "unknown" {
			m.Stale.Unknown++
		} else {
			m.Stale.Denominator++
		}
	}
	m.Contradiction.addAnnotation(s.Contradiction)
	m.Duplicate.addAnnotation(s.Duplicate)
}

func (m *ContentQualityMetrics) finish() {
	judged := m.Samples - m.Verdicts.Unknown
	m.Accuracy = ContentQualityAccuracy{Judged: judged, Unknown: m.Verdicts.Unknown}
	if judged > 0 {
		score := (float64(m.Verdicts.Correct) + 0.5*float64(m.Verdicts.Partial)) / float64(judged) * 100
		m.Accuracy.Score = &score
	}
	m.Stale.Numerator = m.Verdicts.Stale
	m.Unsupported = ContentQualityRate{
		Numerator: m.Verdicts.Unsupported, Denominator: judged, Unknown: m.Verdicts.Unknown,
	}
	for _, rate := range []*ContentQualityRate{&m.Stale, &m.Unsupported, &m.Contradiction, &m.Duplicate} {
		if rate.Denominator > 0 {
			ratio := float64(rate.Numerator) / float64(rate.Denominator)
			rate.Ratio = &ratio
		}
	}
}

func (r *ContentQualityRate) addAnnotation(value *bool) {
	if value == nil {
		r.Unknown++
		return
	}
	r.Denominator++
	if *value {
		r.Numerator++
	}
}
