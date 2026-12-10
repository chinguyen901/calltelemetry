package evaluation

import (
	"slices"
	"testing"
)

func TestCallRulesMatchEnabledPatternsAndPreferVerification(t *testing.T) {
	var rules RuleSet
	for _, rule := range []CallRule{
		{ID: 1, RuleSpec: RuleSpec{Kind: NumberRule, Pattern: "+12025550123", Trigger: ScoreRule, Enabled: true}},
		{ID: 2, RuleSpec: RuleSpec{Kind: NumberRule, Pattern: "+1202*", Trigger: VerifyRule, Enabled: true}},
		{ID: 3, RuleSpec: RuleSpec{Kind: NumberRule, Pattern: "+1202555*", Trigger: VerifyRule, Enabled: false}},
		{ID: 4, RuleSpec: RuleSpec{Kind: DomainRule, Pattern: "*.example.net", Trigger: VerifyRule, Enabled: true}},
		{ID: 5, RuleSpec: RuleSpec{Kind: DomainRule, Pattern: "*.voice.example.net", Trigger: VerifyRule, Enabled: true}},
		{ID: 6, RuleSpec: RuleSpec{Kind: DomainRule, Pattern: "voice.example.net", Trigger: VerifyRule, Enabled: true}},
	} {
		rules.Add(rule)
	}

	for _, test := range []struct {
		name   string
		number string
		hosts  []string
		want   []int64
	}{
		{"strongest number and domain wildcard", "+12025550123", []string{"pbx.example.net", "PBX.Voice.Example.NET."}, []int64{2, 5}},
		{"exact domain", "", []string{"voice.example.net", "pbx.voice.example.net"}, []int64{6}},
		{"suffix requires a label boundary and excludes apex", "+442079460000", []string{"example.net", "pbx.notexample.net"}, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			var ids []int64
			for _, rule := range rules.Match(test.number, test.hosts) {
				ids = append(ids, rule.ID)
			}
			if !slices.Equal(ids, test.want) {
				t.Fatalf("matched rule IDs %v, want %v", ids, test.want)
			}
		})
	}
}

func TestCallRuleVerificationPreservesPeerRejectionAndScoreGrouping(t *testing.T) {
	input := CheckInput{Observation: Request{Function: Admission}, Policy: &Policy{VerifyAt: 90, RejectUnauthorized: true}}
	checks := []Operation{PeerAuthorization, Reputation}
	results := map[Operation]CheckResult{
		PeerAuthorization: {Status: Clear},
		Reputation: {Status: Match, Findings: []Finding{
			{Code: "CLAIMED_NUMBER_REPUTATION_MATCH", Points: 20, Group: "caller_number"},
			{Code: "NUMBER_RULE_VERIFICATION_REQUIRED", Points: 20, Group: "caller_number", RequiresVerification: true},
		}},
	}
	response := responseFor(input, checks, results)
	if response.Action != "verify" || response.RiskScore == nil || *response.RiskScore != 20 {
		t.Fatalf("got decision %+v, want verify with a grouped score of 20", response.Decision)
	}
	results[PeerAuthorization] = StatusResult(Match, PeerUnauthorized)
	if response = responseFor(input, checks, results); response.Action != "warning" {
		t.Fatalf("got %q, want peer rejection to take precedence", response.Action)
	}
}
