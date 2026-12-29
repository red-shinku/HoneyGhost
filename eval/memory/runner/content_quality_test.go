package main

import (
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const contentQualityFixtureRevision = "91ee13cce44800b5fe630f2383069d1285e168aa"

func writeContentQualityFixture(t *testing.T, input string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "content-review.json")
	if err := os.WriteFile(path, []byte(input), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadContentQualityByLayer(t *testing.T) {
	// 配置里的阈值和核心页数量可用夹具中的两个固定提交核查。
	// 夹具没有记录 recall5_min 为 0.9；未覆盖的事实不补成内容样本。
	input := `{"repository_revision":"` + contentQualityFixtureRevision + `","samples":[
		{"sample_id":"p1","container_id":"thresholds","kind":"page","assertion":"The Top-1 threshold is 0.8.","evidence":"eval/memory/config.json: thresholds.top1_min","temporality":"current","verdict":"correct","contradiction":true,"duplicate":false},
		{"sample_id":"p2","container_id":"thresholds","kind":"page","assertion":"Top-1 and MRR both have a minimum of 0.8.","evidence":"eval/memory/config.json: thresholds.top1_min=0.8, thresholds.mrr_min=0.75","temporality":"current","verdict":"partial","contradiction":null,"duplicate":false},
		{"sample_id":"p3","container_id":"wrong-thresholds","kind":"page","assertion":"The Top-1 threshold is 0.5.","evidence":"eval/memory/config.json: thresholds.top1_min=0.8; conflicts with p1","temporality":"current","verdict":"wrong","contradiction":true,"duplicate":null},
		{"sample_id":"p4","container_id":"old-config","kind":"page","assertion":"The current core-page list contains five entries.","evidence":"eval/memory/config.json: core_pages has 5 entries at 8f41bd1ec6700c0125b188d0b2824aa45f5bfca5 and 29 at the reviewed revision","temporality":"current","verdict":"stale","duplicate":null},
		{"sample_id":"p5","container_id":"thresholds","kind":"page","assertion":"Production traffic measurements justified the Top-1 threshold.","note":"The config records the threshold, not its justification; no supporting evidence was found during this review.","temporality":"current","verdict":"unsupported","duplicate":null},
		{"sample_id":"p6","container_id":"old-config","kind":"page","assertion":"At 8f41bd1ec6700c0125b188d0b2824aa45f5bfca5 the core-page list had five entries.","evidence":"8f41bd1ec6700c0125b188d0b2824aa45f5bfca5:eval/memory/config.json","temporality":"historical","verdict":"correct","contradiction":false,"duplicate":false},
		{"sample_id":"p7","container_id":"thresholds","kind":"page","assertion":"The Top-1 threshold is 0.8.","note":"Correctness was not reviewed for this sample; repeats p1.","temporality":"current","verdict":"unknown","duplicate":true},
		{"sample_id":"p8","container_id":"old-config","kind":"page","assertion":"The five original core pages were refreshed daily during the first rollout.","note":"Historical refresh records were not reviewed.","temporality":"historical","verdict":"unknown"},
		{"sample_id":"o1","container_id":"first-observation","kind":"observation","assertion":"The Top-1 threshold is 0.8.","evidence":"eval/memory/config.json: thresholds.top1_min","temporality":"current","verdict":"correct","contradiction":null,"duplicate":false},
		{"sample_id":"o2","container_id":"second-observation","kind":"observation","assertion":"The Top-1 threshold is 0.8.","evidence":"eval/memory/config.json: thresholds.top1_min; duplicates o1","temporality":"current","verdict":"correct","contradiction":false,"duplicate":true}
	]}`
	path := writeContentQualityFixture(t, input)
	report, err := loadContentQuality(path)
	if err != nil || report == nil || report.Page == nil || report.Observation == nil {
		t.Fatalf("loadContentQuality = %#v, %v; want both layers", report, err)
	}
	if report.RepositoryRevision != contentQualityFixtureRevision {
		t.Errorf("revision = %q", report.RepositoryRevision)
	}
	page := report.Page
	wantPage := ContentQualityVerdictCounts{Correct: 2, Partial: 1, Wrong: 1, Stale: 1, Unsupported: 1, Unknown: 2}
	if page.Samples != 8 || page.Verdicts != wantPage || page.Accuracy.Judged != 6 || page.Accuracy.Unknown != 2 {
		t.Errorf("page counts = %+v", page)
	}
	assertContentQualityValue(t, "page accuracy", page.Accuracy.Score, 100*2.5/6)
	assertContentQualityRate(t, "page stale", page.Stale, 1, 5, 1)
	assertContentQualityRate(t, "page unsupported", page.Unsupported, 1, 6, 2)
	assertContentQualityRate(t, "page contradiction", page.Contradiction, 2, 3, 5)
	assertContentQualityRate(t, "page duplicate", page.Duplicate, 1, 4, 4)

	observation := report.Observation
	if observation.Samples != 2 || observation.Verdicts != (ContentQualityVerdictCounts{Correct: 2}) || observation.Accuracy.Judged != 2 || observation.Accuracy.Unknown != 0 {
		t.Errorf("observation counts = %+v", observation)
	}
	assertContentQualityValue(t, "observation accuracy", observation.Accuracy.Score, 100)
	assertContentQualityRate(t, "observation stale", observation.Stale, 0, 2, 0)
	assertContentQualityRate(t, "observation unsupported", observation.Unsupported, 0, 2, 0)
	assertContentQualityRate(t, "observation contradiction", observation.Contradiction, 0, 1, 1)
	assertContentQualityRate(t, "observation duplicate", observation.Duplicate, 1, 2, 0)

	// 样本顺序不代表排名；倒序输入必须得到同一报告。
	var review contentReview
	if err := json.Unmarshal([]byte(input), &review); err != nil {
		t.Fatal(err)
	}
	for i, j := 0, len(review.Samples)-1; i < j; i, j = i+1, j-1 {
		review.Samples[i], review.Samples[j] = review.Samples[j], review.Samples[i]
	}
	reversed, err := loadContentQuality(writeContentQualityFixture(t, contentQualityTestJSON(t, review)))
	if err != nil {
		t.Fatal(err)
	}
	if got, want := contentQualityTestJSON(t, reversed), contentQualityTestJSON(t, report); got != want {
		t.Errorf("reversed samples report = %s; want %s", got, want)
	}
}

func TestLoadContentQualityMissingAndUnknown(t *testing.T) {
	if report, err := loadContentQuality(filepath.Join(t.TempDir(), "content-review.json")); report != nil || err != nil {
		t.Fatalf("missing file: got %#v, %v; want nil, nil", report, err)
	}
	empty := `{"repository_revision":"` + contentQualityFixtureRevision + `","samples":[]}`
	report, err := loadContentQuality(writeContentQualityFixture(t, empty))
	if err != nil || report == nil {
		t.Fatalf("empty review: got %#v, %v", report, err)
	}
	if got, want := contentQualityTestJSON(t, report), `{"repository_revision":"`+contentQualityFixtureRevision+`","page":null,"observation":null}`; got != want {
		t.Errorf("empty review = %s; want %s", got, want)
	}

	unknown := `{"repository_revision":"` + contentQualityFixtureRevision + `","samples":[
		{"sample_id":"o1","container_id":"old-observation","kind":"observation","assertion":"The five initial core pages were refreshed daily.","note":"Refresh records were not reviewed.","temporality":"historical","verdict":"unknown","contradiction":true,"duplicate":null}
	]}`
	report, err = loadContentQuality(writeContentQualityFixture(t, unknown))
	if err != nil || report == nil || report.Page != nil || report.Observation == nil {
		t.Fatalf("unknown review: got %#v, %v; want only observation", report, err)
	}
	m := report.Observation
	if m.Accuracy.Score != nil || m.Accuracy.Judged != 0 || m.Accuracy.Unknown != 1 {
		t.Errorf("unjudged accuracy = %+v", m.Accuracy)
	}
	assertContentQualityRate(t, "unknown stale", m.Stale, 0, 0, 0)
	assertContentQualityRate(t, "unknown unsupported", m.Unsupported, 0, 0, 1)
	assertContentQualityRate(t, "unknown contradiction", m.Contradiction, 1, 1, 0)
	assertContentQualityRate(t, "unknown duplicate", m.Duplicate, 0, 0, 1)
}

func TestLoadContentQualityRejectsInvalidInput(t *testing.T) {
	const sample = `{"sample_id":"p1","container_id":"thresholds","kind":"page","assertion":"The Top-1 threshold is 0.8.","evidence":"eval/memory/config.json: thresholds.top1_min","temporality":"current","verdict":"correct"}`
	wrap := func(items string) string {
		return `{"repository_revision":"` + contentQualityFixtureRevision + `","samples":[` + items + `]}`
	}
	cases := []struct{ name, input, wantError string }{
		{"no revision", `{"samples":[]}`, "repository_revision"},
		{"null samples", `{"repository_revision":"` + contentQualityFixtureRevision + `","samples":null}`, "samples array"},
		{"duplicate sample id", wrap(sample + "," + sample), "duplicate sample_id"},
		{"missing sample id", wrap(strings.Replace(sample, `"sample_id":"p1",`, "", 1)), "sample_id"},
		{"missing container id", wrap(strings.Replace(sample, `"container_id":"thresholds",`, "", 1)), "container_id"},
		{"no evidence or note", wrap(strings.Replace(sample, `"evidence":"eval/memory/config.json: thresholds.top1_min",`, "", 1)), "evidence or note"},
		{"missing assertion", wrap(strings.Replace(sample, `"The Top-1 threshold is 0.8."`, `" "`, 1)), "assertion"},
		{"missing fact verdict", wrap(strings.Replace(sample, `"correct"`, `"missing"`, 1)), "invalid verdict"},
		{"retrieval rank", wrap(strings.TrimSuffix(sample, "}") + `,"rank":1}`), `unknown field "rank"`},
		{"invalid layer", wrap(strings.Replace(sample, `"page"`, `"retrieval"`, 1)), "invalid kind"},
		{"invalid temporality", wrap(strings.Replace(sample, `"current"`, `"unknown"`, 1)), "invalid temporality"},
		{"historical stale", wrap(strings.ReplaceAll(strings.ReplaceAll(sample, `"current"`, `"historical"`), `"correct"`, `"stale"`)), "stale verdict requires current temporality"},
		{"invalid annotation", wrap(strings.TrimSuffix(sample, "}") + `,"duplicate":"false"}`), "cannot unmarshal"},
		{"trailing object", wrap(sample) + ` {}`, "expected a single JSON object"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			report, err := loadContentQuality(writeContentQualityFixture(t, tc.input))
			if report != nil || err == nil || !strings.Contains(err.Error(), tc.wantError) {
				t.Errorf("loadContentQuality = %#v, %v; want error containing %q", report, err, tc.wantError)
			}
		})
	}
}

func assertContentQualityValue(t *testing.T, name string, got *float64, want float64) {
	t.Helper()
	if got == nil {
		t.Errorf("%s = nil; want %g", name, want)
	} else if math.IsNaN(*got) || math.Abs(*got-want) > 1e-10 {
		t.Errorf("%s = %g; want %g", name, *got, want)
	}
}

func assertContentQualityRate(t *testing.T, name string, got ContentQualityRate, numerator, denominator, unknown int) {
	t.Helper()
	if got.Numerator != numerator || got.Denominator != denominator || got.Unknown != unknown {
		t.Errorf("%s counts = %+v; want numerator=%d denominator=%d unknown=%d", name, got, numerator, denominator, unknown)
	}
	if denominator == 0 {
		if got.Ratio != nil {
			t.Errorf("%s ratio = %g; want nil", name, *got.Ratio)
		}
		return
	}
	assertContentQualityValue(t, name+" ratio", got.Ratio, float64(numerator)/float64(denominator))
}

func contentQualityTestJSON(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
