package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"slices"
	"strings"
)

const gradedRetrievalK = 5

type gradedRetrievalInput struct {
	Queries []gradedRetrievalQuery `json:"queries"`
}

// ranked_hits 以数组顺序为排名；qrels 独立列出裁决，包括未召回的目标。
type gradedRetrievalQuery struct {
	QueryID    string                    `json:"query_id"`
	Channel    string                    `json:"channel"`
	RankedHits []gradedRetrievalHit      `json:"ranked_hits"`
	Qrels      []gradedRetrievalQrel     `json:"qrels"`
	Injected   []gradedRetrievalFragment `json:"injected"`
}

type gradedRetrievalHit struct {
	ID        string `json:"id"`
	FactGroup string `json:"fact_group"`
}

type gradedRetrievalQrel struct {
	gradedRetrievalHit
	Grade *int `json:"grade"`
}

type gradedRetrievalFragment struct {
	ID    string `json:"id"`
	Grade *int   `json:"grade"`
}

type GradedRetrievalReport struct {
	NDCGAt5Policy string                            `json:"ndcg_at_5_policy"`
	Channels      map[string]GradedRetrievalMetrics `json:"channels"`
}

type GradedRetrievalMetrics struct {
	Queries              int                       `json:"queries"`
	RecallAt5            *float64                  `json:"recall_at_5"`
	RelevantGroups       int                       `json:"relevant_groups"`
	RetrievedRelevantAt5 int                       `json:"retrieved_relevant_groups_at_5"`
	NDCGAt5              *float64                  `json:"ndcg_at_5"`
	NDCGQueriesAt5       int                       `json:"ndcg_queries_at_5"`
	IrrelevantHitRateAt5 *float64                  `json:"irrelevant_hit_rate_at_5"`
	JudgmentCoverageAt5  *float64                  `json:"judgment_coverage_at_5"`
	HitsAt5              int                       `json:"hits_at_5"`
	JudgedHitsAt5        int                       `json:"judged_hits_at_5"`
	IrrelevantHitsAt5    int                       `json:"irrelevant_hits_at_5"`
	Injection            *GradedRetrievalInjection `json:"injection"`
}

type GradedRetrievalInjection struct {
	Fragments         int      `json:"fragments"`
	JudgedFragments   int      `json:"judged_fragments"`
	RelevantFragments int      `json:"relevant_fragments"`
	RelevanceRate     *float64 `json:"relevance_rate"`
}

type gradedRetrievalAccumulator struct {
	GradedRetrievalMetrics
	ndcgSum float64
}

// 组 ID 与非分组命中 ID 属于不同命名空间。
type gradedRetrievalFact struct {
	id      string
	grouped bool
}

type gradedRetrievalJudgment struct {
	fact  gradedRetrievalFact
	grade int
}

// loadGradedRetrieval 只对给定输入做离线回放，不调用检索 API。
func loadGradedRetrieval(path string) (*GradedRetrievalReport, error) {
	file, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read graded retrieval %s: %w", path, err)
	}
	defer file.Close()
	var input gradedRetrievalInput
	decoder := json.NewDecoder(file)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&input); err != nil {
		return nil, fmt.Errorf("parse graded retrieval %s: %w", path, err)
	}
	if err := decoder.Decode(new(json.RawMessage)); err != io.EOF {
		if err == nil {
			err = fmt.Errorf("expected a single JSON object")
		}
		return nil, fmt.Errorf("parse graded retrieval %s: %w", path, err)
	}
	if input.Queries == nil {
		return nil, fmt.Errorf("graded retrieval %s: queries must be an array", path)
	}

	channels := map[string]*gradedRetrievalAccumulator{"page": {}, "observation": {}}
	seen := make(map[[2]string]bool)
	for i, query := range input.Queries {
		channel, ok := channels[query.Channel]
		if !ok || !validGradedRetrievalID(query.QueryID) {
			return nil, fmt.Errorf("graded retrieval %s: queries[%d]: invalid query_id or channel", path, i)
		}
		key := [2]string{query.QueryID, query.Channel}
		if seen[key] {
			return nil, fmt.Errorf("graded retrieval %s: duplicate query %q in channel %q", path, query.QueryID, query.Channel)
		}
		seen[key] = true
		if err := channel.add(query); err != nil {
			return nil, fmt.Errorf("graded retrieval %s: query %q in channel %q: %w", path, query.QueryID, query.Channel, err)
		}
	}

	// nDCG 只汇总前五个实际返回位置均有裁决、且有已知正例的 query。
	report := &GradedRetrievalReport{
		NDCGAt5Policy: "fully_judged_top_5_with_known_positives",
		Channels:      make(map[string]GradedRetrievalMetrics, len(channels)),
	}
	for name, channel := range channels {
		report.Channels[name] = channel.metrics()
	}
	return report, nil
}

func (a *gradedRetrievalAccumulator) add(query gradedRetrievalQuery) error {
	if query.RankedHits == nil || query.Qrels == nil {
		return fmt.Errorf("ranked_hits and qrels must be arrays")
	}
	// 同一命中 ID 的显式映射必须一致；命中映射不会改变 qrels 的事实组。
	groups := make(map[string]string)
	for i, hit := range query.RankedHits {
		if !validGradedRetrievalHit(hit) {
			return fmt.Errorf("ranked_hits[%d]: invalid id or fact_group", i)
		}
		if hit.FactGroup != "" {
			if previous := groups[hit.ID]; previous != "" && previous != hit.FactGroup {
				return fmt.Errorf("ranked_hits[%d]: fact_group conflicts for id %q", i, hit.ID)
			}
			groups[hit.ID] = hit.FactGroup
		}
	}
	byID := make(map[string]gradedRetrievalJudgment, len(query.Qrels))
	grades := make(map[gradedRetrievalFact]int, len(query.Qrels))
	for i, qrel := range query.Qrels {
		if !validGradedRetrievalHit(qrel.gradedRetrievalHit) || qrel.Grade == nil || !validGradedRetrievalGrade(*qrel.Grade) {
			return fmt.Errorf("qrels[%d]: require valid id and grade 0, 1, or 2", i)
		}
		if _, ok := byID[qrel.ID]; ok {
			return fmt.Errorf("duplicate qrel id %q", qrel.ID)
		}
		if group := groups[qrel.ID]; group != "" && group != qrel.FactGroup {
			return fmt.Errorf("qrels[%d]: fact_group conflicts for id %q", i, qrel.ID)
		}
		fact := gradedRetrievalFact{id: qrel.ID}
		if qrel.FactGroup != "" {
			fact = gradedRetrievalFact{id: qrel.FactGroup, grouped: true}
		}
		byID[qrel.ID] = gradedRetrievalJudgment{fact: fact, grade: *qrel.Grade}
		grades[fact] = max(grades[fact], *qrel.Grade)
	}

	ideal := make([]int, 0, len(grades))
	for _, grade := range grades {
		if grade > 0 {
			ideal = append(ideal, grade)
		}
	}
	a.Queries++
	a.RelevantGroups += len(ideal)

	top := min(gradedRetrievalK, len(query.RankedHits))
	a.HitsAt5 += top
	seen := make(map[gradedRetrievalFact]bool)
	judged := 0
	dcg := 0.0
	for i, hit := range query.RankedHits[:top] {
		judgment, ok := byID[hit.ID]
		// 优先采用命中的直接裁决；无直接裁决的别名使用组的最高裁决。
		if group := groups[hit.ID]; !ok && group != "" {
			mapped := gradedRetrievalFact{id: group, grouped: true}
			var grade int
			grade, ok = grades[mapped]
			judgment = gradedRetrievalJudgment{fact: mapped, grade: grade}
		}
		if !ok {
			continue
		}
		judged++
		if judgment.grade == 0 {
			a.IrrelevantHitsAt5++
			continue
		}
		// 同组只计首份正收益，不压缩排名，也不把重复命中改判成无关。
		if !seen[judgment.fact] {
			seen[judgment.fact] = true
			dcg += gradedRetrievalGain(judgment.grade, i)
		}
	}
	a.JudgedHitsAt5 += judged
	a.RetrievedRelevantAt5 += len(seen)
	if judged == top && len(ideal) > 0 {
		slices.Sort(ideal)
		idcg := 0.0
		for i := 0; i < min(gradedRetrievalK, len(ideal)); i++ {
			idcg += gradedRetrievalGain(ideal[len(ideal)-1-i], i)
		}
		a.ndcgSum += dcg / idcg
		a.NDCGQueriesAt5++
	}
	return a.addInjection(query.Injected)
}

func (a *gradedRetrievalAccumulator) addInjection(fragments []gradedRetrievalFragment) error {
	if fragments == nil {
		return nil
	}
	if a.Injection == nil {
		a.Injection = &GradedRetrievalInjection{}
	}
	a.Injection.Fragments += len(fragments)
	for i, fragment := range fragments {
		if !validGradedRetrievalID(fragment.ID) || (fragment.Grade != nil && !validGradedRetrievalGrade(*fragment.Grade)) {
			return fmt.Errorf("injected[%d]: invalid id or grade", i)
		}
		if fragment.Grade != nil {
			a.Injection.JudgedFragments++
			if *fragment.Grade > 0 {
				a.Injection.RelevantFragments++
			}
		}
	}
	return nil
}

func (a *gradedRetrievalAccumulator) metrics() GradedRetrievalMetrics {
	m := a.GradedRetrievalMetrics
	// Recall 以独立 qrels 的已知正例组为分母；其余位置比率不补齐到五条。
	m.RecallAt5 = gradedRetrievalRatio(float64(m.RetrievedRelevantAt5), m.RelevantGroups)
	m.NDCGAt5 = gradedRetrievalRatio(a.ndcgSum, m.NDCGQueriesAt5)
	m.IrrelevantHitRateAt5 = gradedRetrievalRatio(float64(m.IrrelevantHitsAt5), m.JudgedHitsAt5)
	m.JudgmentCoverageAt5 = gradedRetrievalRatio(float64(m.JudgedHitsAt5), m.HitsAt5)
	if m.Injection != nil {
		m.Injection.RelevanceRate = gradedRetrievalRatio(float64(m.Injection.RelevantFragments), m.Injection.JudgedFragments)
	}
	return m
}

func validGradedRetrievalHit(hit gradedRetrievalHit) bool {
	return validGradedRetrievalID(hit.ID) && (hit.FactGroup == "" || validGradedRetrievalID(hit.FactGroup))
}

func validGradedRetrievalID(id string) bool {
	return id != "" && strings.TrimSpace(id) == id
}

func validGradedRetrievalGrade(grade int) bool {
	return grade >= 0 && grade <= 2
}

func gradedRetrievalGain(grade, index int) float64 {
	return (math.Exp2(float64(grade)) - 1) / math.Log2(float64(index+2))
}

func gradedRetrievalRatio(numerator float64, denominator int) *float64 {
	if denominator == 0 {
		return nil
	}
	ratio := numerator / float64(denominator)
	return &ratio
}
