package main

import (
	"testing"
	"time"
)

func TestMedianAndPercentile(t *testing.T) {
	if got := median(nil); got != nil {
		t.Fatalf("median(nil) = %v", *got)
	}
	if got := median([]float64{3, 1, 2}); got == nil || *got != 2 {
		t.Fatalf("median odd = %v", got)
	}
	if got := median([]float64{4, 1, 3, 2}); got == nil || *got != 2.5 {
		t.Fatalf("median even = %v", got)
	}
	if got := percentileNearest(nil, 0.95); got != nil {
		t.Fatalf("percentile nil = %v", *got)
	}
	vals := []float64{10, 20, 30, 40}
	if got := percentileNearest(vals, 0.5); got == nil || *got != 20 {
		t.Fatalf("p50 = %v", got)
	}
	if got := percentileNearest(vals, 0.95); got == nil || *got != 40 {
		t.Fatalf("p95 = %v", got)
	}
}

func TestParseTime(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	if ts, ok := parseTime("2026-12-25T04:52:07.132855+00:00"); !ok {
		t.Fatalf("parse fractional failed")
	} else if d := daysSince(ts, now); d < 0.7 || d > 0.9 {
		t.Fatalf("daysSince = %v", d)
	}
	if _, ok := parseTime("not-a-time"); ok {
		t.Fatalf("expected failure")
	}
	if ts, ok := parseTime("2026-12-25T12:00:00+08:00"); !ok || !ts.Equal(time.Date(2026, 12, 25, 4, 0, 0, 0, time.UTC)) {
		t.Fatalf("timezone conversion failed: %v %v", ts, ok)
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("abcdef", 4); got != "a..." {
		t.Fatalf("truncate = %q", got)
	}
	if got := truncate("abc", 10); got != "abc" {
		t.Fatalf("truncate short = %q", got)
	}
}
