package reputation

import (
	"context"
	"net/netip"
	"slices"
	"testing"
	"time"

	"calltelemetry/internal/evaluation"
)

func input(intel *evaluation.Intelligence, sip *evaluation.SIP, rules evaluation.RuleSet) evaluation.CheckInput {
	return evaluation.CheckInput{
		Policy:       &evaluation.Policy{Rules: rules},
		Intelligence: intel,
		Observation: evaluation.Request{
			Ingress: evaluation.Ingress{SourceIP: netip.MustParseAddr("203.0.113.9"), Transport: "udp"},
			SIP:     sip,
		},
	}
}

func codes(result evaluation.CheckResult) []string {
	var out []string
	for _, finding := range result.Findings {
		out = append(out, finding.Code)
	}
	return out
}

// Without a loaded threat-intelligence snapshot the check cannot decide, so it
// must report itself unavailable rather than silently clear the call.
func TestReputationWithoutIntelligenceIsUnavailable(t *testing.T) {
	result := Detector{}.Evaluate(context.Background(), input(nil, nil, evaluation.RuleSet{}))
	if result.Status != evaluation.Unavailable {
		t.Fatalf("status %q, want unavailable", result.Status)
	}
}

// Network indicators match on any enclosing prefix, and a confirmed-fraud
// number outranks a merely suspicious one.
func TestReputationMatchesNetworkNumberAndDomain(t *testing.T) {
	intel := &evaluation.Intelligence{
		Networks: map[netip.Prefix][]evaluation.Indicator{
			netip.MustParsePrefix("203.0.113.0/24"): {{Source: "feed", Confidence: 90}},
		},
		Numbers: map[string][]evaluation.Indicator{
			"+12025550123": {{Source: "low", Confidence: 80}, {Source: "case", Confidence: 75, ConfirmedFraud: true}},
		},
		Domains: map[string][]evaluation.Indicator{
			"bad.example": {{Source: "dns", Confidence: 100}},
		},
	}
	sip := &evaluation.SIP{ClaimedANIE164: "+12025550123", Domains: []string{"BAD.example."}}
	result := Detector{}.Evaluate(context.Background(), input(intel, sip, evaluation.RuleSet{}))
	want := []string{"PEER_IP_REPUTATION_MATCH", "CLAIMED_NUMBER_CONFIRMED_FRAUD", "CLAIMED_SIP_DOMAIN_REPUTATION_MATCH"}
	if result.Status != evaluation.Match || !slices.Equal(codes(result), want) {
		t.Fatalf("got %q %v, want match %v", result.Status, codes(result), want)
	}
	if result.Findings[1].Source != "case" || result.Findings[1].Points != 45 {
		t.Fatalf("number finding %+v, want the confirmed-fraud indicator worth 45", result.Findings[1])
	}
}

// Indicators below 70 confidence or already expired must be ignored, and a
// missing caller number is reported as an informational finding.
func TestReputationIgnoresWeakAndExpiredIndicators(t *testing.T) {
	intel := &evaluation.Intelligence{
		Networks: map[netip.Prefix][]evaluation.Indicator{
			netip.MustParsePrefix("203.0.113.9/32"): {{Source: "weak", Confidence: 69}},
			netip.MustParsePrefix("0.0.0.0/0"):      {{Source: "old", Confidence: 100, ExpiresAt: time.Now().Add(-time.Minute)}},
		},
	}
	result := Detector{}.Evaluate(context.Background(), input(intel, nil, evaluation.RuleSet{}))
	if result.Status != evaluation.Clear || !slices.Equal(codes(result), []string{"CALLER_NUMBER_MISSING"}) {
		t.Fatalf("got %q %v, want clear with CALLER_NUMBER_MISSING", result.Status, codes(result))
	}
}

// Dashboard call rules become findings tagged with their rule ID and
// revision, and a verify rule demands verification.
func TestReputationAppliesCallRules(t *testing.T) {
	var rules evaluation.RuleSet
	rules.Add(evaluation.CallRule{ID: 7, Revision: 3, RuleSpec: evaluation.RuleSpec{
		Kind: evaluation.NumberRule, Pattern: "+1202*", Trigger: evaluation.VerifyRule, Enabled: true,
	}})
	sip := &evaluation.SIP{ClaimedANIE164: "+12025550123"}
	result := Detector{}.Evaluate(context.Background(), input(&evaluation.Intelligence{}, sip, rules))
	if result.Status != evaluation.Match || len(result.Findings) != 1 {
		t.Fatalf("got %q %+v, want one rule finding", result.Status, result.Findings)
	}
	finding := result.Findings[0]
	if finding.Code != "NUMBER_RULE_VERIFICATION_REQUIRED" || finding.Source != "call_rule:7:3" || !finding.RequiresVerification {
		t.Fatalf("finding %+v, want a verification-required number rule from call_rule:7:3", finding)
	}
}
