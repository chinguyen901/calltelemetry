package dashboard

import (
	"context"
	"fmt"
	"math"
	"math/rand/v2"
	"slices"
	"strings"
	"time"
)

type Demo struct {
	records []Evaluation
}

func NewDemo(now time.Time) *Demo {
	random := rand.New(rand.NewPCG(406, 202))
	demo := &Demo{}
	trunks := []string{"carrier-a", "carrier-b", "sipp-lab", "contact-center"}
	verifyReasons := []string{
		"CLAIMED_NUMBER_CONFIRMED_FRAUD", "IDENTITY_VERIFICATION_FAILED",
		"PEER_CALL_RATE_HIGH", "CLAIMED_CALLER_RATE_HIGH",
	}
	for hour := 0; hour < 8*24; hour++ {
		shape := 49 + 13*math.Sin(float64(hour)*0.53) + 9*math.Cos(float64(hour)*1.23)
		count := int(shape) + random.IntN(24) - 8
		for i := 0; i < count; i++ {
			// Keep recent samples close together and spread each hour's remaining events.
			timestamp := now.Add(-time.Duration(hour)*time.Hour -
				time.Duration(i)*time.Hour/time.Duration(count) - time.Second)
			score := 0
			row := Evaluation{
				RequestID: fmt.Sprintf("req-%05d", 20000-len(demo.records)),
				Trunk:     trunks[random.IntN(len(trunks))], RecordedAt: timestamp,
				ObservedAt: timestamp.Add(-time.Second), Action: "allow", RiskScore: &score,
				Status: "complete", PolicyVersion: "v3", DurationMS: int64(6 + random.IntN(33)),
				ReasonCodes: []string{}, Checks: map[string]string{
					"peer_authorization": "clear", "reputation": "clear",
					"identity": "clear", "velocity": "clear",
				},
			}
			roll := random.IntN(100)
			switch {
			case roll < 3 || hour == 0 && i == 2:
				row.Action, score = "warning", 70
				row.ReasonCodes = []string{"PEER_UNAUTHORIZED"}
				row.Checks["peer_authorization"] = "match"
			case roll < 14 || hour == 0 && i == 1:
				row.Action = "verify"
				reason := random.IntN(len(verifyReasons))
				row.ReasonCodes = []string{verifyReasons[reason]}
				score = [...]int{45, 30, 20, 20}[reason]
				row.Checks[[...]string{"reputation", "identity", "velocity", "velocity"}[reason]] = "match"
			}
			demo.records = append(demo.records, row)
		}
	}
	return demo
}

func (d *Demo) Overview(_ context.Context, window Window) (Overview, error) {
	result := NewOverview(window)
	for _, row := range d.records {
		if row.RecordedAt.Before(window.Start) || !row.RecordedAt.Before(window.End) {
			continue
		}
		bucket := int(row.RecordedAt.Sub(window.Start) / window.Step)
		result.Series[bucket].Counts.Add(row.Action, 1)
		result.Totals.Add(row.Action, 1)
	}
	return result, nil
}

func (d *Demo) Evaluations(_ context.Context, filter Filter) (Page, error) {
	result := Page{Items: []Evaluation{}, Page: filter.Page, Limit: filter.Limit}
	search := strings.ToLower(filter.Search)
	offset := int64((filter.Page - 1) * filter.Limit)
	for _, row := range d.records {
		if row.RecordedAt.Before(filter.Start) || !row.RecordedAt.Before(filter.End) ||
			filter.Action != "" && row.Action != filter.Action {
			continue
		}
		if search != "" && !strings.Contains(strings.ToLower(row.Trunk), search) &&
			!strings.Contains(strings.ToLower(row.RequestID), search) &&
			!slices.ContainsFunc(row.ReasonCodes, func(code string) bool {
				return strings.Contains(strings.ToLower(code), search)
			}) {
			continue
		}
		if result.Total >= offset && len(result.Items) < filter.Limit {
			result.Items = append(result.Items, row)
		}
		result.Total++
	}
	return result, nil
}

func (d *Demo) Check(context.Context) error { return nil }
