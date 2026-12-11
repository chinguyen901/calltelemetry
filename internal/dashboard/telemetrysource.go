package dashboard

import (
	"context"
	"strings"
	"time"
)

// TelemetrySource implements Source (and therefore backs the Overview and
// Evaluations pages) from the in-memory TelemetryStore, for running without
// PostgreSQL.
type TelemetrySource struct {
	Store *TelemetryStore
}

func NewTelemetrySource(store *TelemetryStore) *TelemetrySource {
	return &TelemetrySource{Store: store}
}

func (s *TelemetrySource) Overview(ctx context.Context, window Window) (Overview, error) {
	result := NewOverview(window)
	events, err := s.Store.List(ctx, 0)
	if err != nil {
		return result, err
	}
	for _, event := range events {
		if event.ReceivedAt.Before(window.Start) || !event.ReceivedAt.Before(window.End) {
			continue
		}
		result.Totals.Add(event.AlertLevel, 1)
		if index := int(event.ReceivedAt.Sub(window.Start) / window.Step); index >= 0 && index < len(result.Series) {
			result.Series[index].Add(event.AlertLevel, 1)
		}
	}
	return result, nil
}

func (s *TelemetrySource) Evaluations(ctx context.Context, filter Filter) (Page, error) {
	query := strings.ToLower(filter.Search)
	matched := make([]Evaluation, 0)
	events, err := s.Store.List(ctx, 0)
	if err != nil {
		return Page{}, err
	}
	for _, event := range events {
		if event.ReceivedAt.Before(filter.Start) || !event.ReceivedAt.Before(filter.End) {
			continue
		}
		if filter.Action != "" && event.AlertLevel != filter.Action {
			continue
		}
		if query != "" {
			sourceIP := digString(event.Details, "normalized", "source_ip")
			if !strings.Contains(strings.ToLower(event.Caller), query) &&
				!strings.Contains(strings.ToLower(event.Called), query) &&
				!strings.Contains(strings.ToLower(sourceIP), query) {
				continue
			}
		}
		matched = append(matched, EvaluationOf(event))
	}
	total := int64(len(matched))
	start := min((filter.Page-1)*filter.Limit, len(matched))
	end := min(start+filter.Limit, len(matched))
	return Page{Items: matched[start:end], Total: total, Page: filter.Page, Limit: filter.Limit}, nil
}

func (s *TelemetrySource) Check(context.Context) error { return nil }

// EvaluationOf presents a reported call as a row of the Evaluations page.
func EvaluationOf(event TelemetryEvent) Evaluation {
	observedAt := event.ReceivedAt
	if parsed, err := time.Parse(time.RFC3339Nano, digString(event.Details, "checked_at")); err == nil {
		observedAt = parsed
	}
	var riskScore *int
	if value, ok := digFloat(event.Details, "analysis", "reputation_score"); ok {
		score := int(value)
		riskScore = &score
	}
	var durationMS int64
	if value, ok := digFloat(event.Details, "duration_seconds"); ok {
		durationMS = int64(value * 1000)
	}
	var reasonCodes []string
	if findings, ok := dig(event.Details, "analysis", "findings").([]any); ok {
		for _, entry := range findings {
			if finding, ok := entry.(map[string]any); ok {
				if code, ok := finding["code"].(string); ok {
					reasonCodes = append(reasonCodes, code)
				}
			}
		}
	}
	checks := map[string]string{}
	if raw, ok := dig(event.Details, "analysis", "checks").(map[string]any); ok {
		for name, value := range raw {
			if text, ok := value.(string); ok {
				checks[name] = text
			}
		}
	}
	return Evaluation{
		RequestID: digString(event.Details, "call_id"), Caller: event.Caller, Called: event.Called, Trunk: digString(event.Details, "trunk"),
		RecordedAt: event.ReceivedAt, ObservedAt: observedAt, Action: event.AlertLevel,
		RiskScore: riskScore, Status: "completed", PolicyVersion: "-",
		DurationMS: durationMS, ReasonCodes: reasonCodes, Checks: checks,
	}
}

// dig walks a chain of map keys through the loosely-typed details blob
// (decoded JSON, so nested objects are map[string]any). Returns nil if any
// step along the way isn't a map or the key is absent.
func dig(details map[string]any, path ...string) any {
	var current any = details
	for _, key := range path {
		asMap, ok := current.(map[string]any)
		if !ok {
			return nil
		}
		current = asMap[key]
	}
	return current
}

func digString(details map[string]any, path ...string) string {
	value, _ := dig(details, path...).(string)
	return value
}

func digFloat(details map[string]any, path ...string) (float64, bool) {
	value, ok := dig(details, path...).(float64)
	return value, ok
}
