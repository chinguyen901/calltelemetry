package dashboard

import (
	"context"
	"slices"
	"sync"

	"calltelemetry/internal/evaluation"
)

type DemoRules struct {
	trunks []TrunkFeatures
	mu     sync.Mutex
	rules  map[string][]evaluation.CallRule
	next   int64
}

func NewDemoRules() *DemoRules {
	return &DemoRules{
		trunks: []TrunkFeatures{
			{ID: "carrier-a", VerifyAt: 30, VelocityEnabled: true, IdentityEnabled: true},
			{ID: "carrier-b", VerifyAt: 45},
			{ID: "contact-center", VerifyAt: 30, IdentityEnabled: true, IdentityRequired: true},
			{ID: "sipp-lab", VerifyAt: 30, VelocityEnabled: true, VelocityRequired: true, RejectUnauthorized: true},
		},
		rules: map[string][]evaluation.CallRule{
			"carrier-a": {
				{ID: 1, Revision: 1, RuleSpec: evaluation.RuleSpec{
					Kind: evaluation.NumberRule, Pattern: "+1202555*", Trigger: evaluation.ScoreRule, Enabled: true,
				}},
				{ID: 2, Revision: 1, RuleSpec: evaluation.RuleSpec{
					Kind: evaluation.DomainRule, Pattern: "*.example.net", Trigger: evaluation.VerifyRule, Enabled: true,
				}},
			},
		},
		next: 3,
	}
}

func (d *DemoRules) Settings(context.Context) (Settings, error) {
	return Settings{Trunks: d.trunks, CanEdit: true}, nil
}

func (d *DemoRules) ListRules(_ context.Context, trunk string) ([]evaluation.CallRule, error) {
	if !d.hasTrunk(trunk) {
		return nil, ErrTrunkNotFound
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]evaluation.CallRule{}, d.rules[trunk]...), nil
}

func (d *DemoRules) SaveRule(_ context.Context, trunk string, rule evaluation.CallRule) (evaluation.CallRule, error) {
	if !d.hasTrunk(trunk) {
		return evaluation.CallRule{}, ErrTrunkNotFound
	}
	d.mu.Lock()
	defer d.mu.Unlock()

	stored := d.rules[trunk]
	index := slices.IndexFunc(stored, func(record evaluation.CallRule) bool { return record.ID == rule.ID })
	if rule.ID != 0 && (index == -1 || stored[index].Revision != rule.Revision) {
		return evaluation.CallRule{}, ErrRuleConflict
	}
	for _, record := range stored {
		if record.ID != rule.ID && record.Kind == rule.Kind && record.Pattern == rule.Pattern {
			return evaluation.CallRule{}, ErrRuleDuplicate
		}
	}
	if rule.ID == 0 {
		rule.ID, rule.Revision = d.next, 1
		d.next++
		d.rules[trunk] = append(stored, rule)
	} else {
		rule.Revision++
		stored[index] = rule
	}
	return rule, nil
}

func (d *DemoRules) hasTrunk(trunk string) bool {
	return slices.ContainsFunc(d.trunks, func(features TrunkFeatures) bool { return features.ID == trunk })
}
