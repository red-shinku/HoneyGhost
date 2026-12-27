package main

import (
	"context"
	"sort"
	"strings"
	"time"
)

// FailedOperation 是一条失败操作的精简记录。
type FailedOperation struct {
	ID            string  `json:"id"`
	Page          string  `json:"page"`
	MentalModelID *string `json:"mental_model_id"`
	TaskType      string  `json:"task_type"`
	ErrorMessage  string  `json:"error_message"`
	CreatedAt     string  `json:"created_at"`
}

// OperationsReport 汇总 Hindsight 操作队列。
type OperationsReport struct {
	Pending                *int              `json:"pending"`
	Processing             *int              `json:"processing"`
	Failed                 *int              `json:"failed"`
	FailedOperationsRecent *int              `json:"failed_operations_recent"`
	FailedOperations       []FailedOperation `json:"failed_operations"`
	ProcessingZombies      *int              `json:"processing_zombies"`
}

func statusCount(status string, listTotal int, listErr error, stats *BankStats) *int {
	if listErr == nil {
		return intPtr(listTotal)
	}
	if stats != nil && stats.OperationsByStatus != nil {
		if v, ok := stats.OperationsByStatus[status]; ok {
			return intPtr(v)
		}
	}
	return nil
}

func buildOperationsReport(ctx context.Context, client *Client, stats *BankStats, modelNames map[string]string, now time.Time, failedOpsDays int) (*OperationsReport, []string) {
	if failedOpsDays <= 0 {
		failedOpsDays = 7
	}
	var errs []string
	report := &OperationsReport{FailedOperations: []FailedOperation{}}

	failedList, failedTotal, failedErr := client.listOperations(ctx, "failed")
	if failedErr != nil {
		errs = append(errs, "operations failed: "+failedErr.Error())
	}
	processingList, processingTotal, processingErr := client.listOperations(ctx, "processing")
	if processingErr != nil {
		errs = append(errs, "operations processing: "+processingErr.Error())
	}
	_, pendingTotal, pendingErr := client.listOperations(ctx, "pending")
	if pendingErr != nil {
		errs = append(errs, "operations pending: "+pendingErr.Error())
	}

	report.Pending = statusCount("pending", pendingTotal, pendingErr, stats)
	report.Processing = statusCount("processing", processingTotal, processingErr, stats)
	report.Failed = statusCount("failed", failedTotal, failedErr, stats)

	if failedErr == nil {
		cutoff := now.Add(-time.Duration(failedOpsDays) * 24 * time.Hour)
		recent := 0
		for _, op := range failedList {
			if t, ok := parseTime(op.CreatedAt); ok && !t.Before(cutoff) {
				recent++
			}
		}
		report.FailedOperationsRecent = intPtr(recent)
		sorted := append([]opItem(nil), failedList...)
		sort.SliceStable(sorted, func(i, j int) bool {
			ti, oki := parseTime(sorted[i].CreatedAt)
			tj, okj := parseTime(sorted[j].CreatedAt)
			if oki && okj && !ti.Equal(tj) {
				return ti.After(tj)
			}
			return sorted[i].CreatedAt > sorted[j].CreatedAt
		})
		limit := len(sorted)
		if limit > 5 {
			limit = 5
		}
		for _, op := range sorted[:limit] {
			page := ""
			if op.MentalModelID != nil {
				page = modelNames[*op.MentalModelID]
			}
			errMsg := ""
			if op.ErrorMessage != nil {
				errMsg = truncate(strings.TrimSpace(*op.ErrorMessage), 240)
			}
			report.FailedOperations = append(report.FailedOperations, FailedOperation{
				ID:            op.ID,
				Page:          page,
				MentalModelID: op.MentalModelID,
				TaskType:      op.TaskType,
				ErrorMessage:  errMsg,
				CreatedAt:     op.CreatedAt,
			})
		}
	}

	if processingErr == nil {
		zombies := 0
		for _, op := range processingList {
			t, ok := parseTime(op.CreatedAt)
			if !ok {
				continue
			}
			if now.Sub(t) > 24*time.Hour {
				zombies++
			}
		}
		report.ProcessingZombies = intPtr(zombies)
	}
	return report, errs
}
