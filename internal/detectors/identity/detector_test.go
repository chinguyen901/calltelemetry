package identity

import (
	"context"
	"testing"

	"calltelemetry/internal/evaluation"
)

// Covers the upstream-SBC evidence path (no local SHAKEN verification), where
// the detector only applies trunk policy to the verdict it was given.
func TestIdentityPolicyOnUpstreamEvidence(t *testing.T) {
	for _, test := range []struct {
		name     string
		evidence *evaluation.IdentityEvidence
		required bool
		claimed  string
		status   evaluation.CheckStatus
		code     string
	}{
		{"no evidence, optional", nil, false, "", evaluation.NotApplicable, "IDENTITY_EVIDENCE_MISSING"},
		{"no evidence, required", nil, true, "", evaluation.Unavailable, "IDENTITY_EVIDENCE_MISSING"},
		{"verifier unavailable", &evaluation.IdentityEvidence{Status: "unavailable"}, false, "", evaluation.Unavailable, "IDENTITY_VERIFIER_UNAVAILABLE"},
		{"verification failed", &evaluation.IdentityEvidence{Status: "failed"}, false, "", evaluation.Match, "IDENTITY_VERIFICATION_FAILED"},
		{"verified number differs from claim", &evaluation.IdentityEvidence{Status: "verified", Attestation: "A", VerifiedANIE164: "+12025550100"}, false, "+12025550123", evaluation.Match, "VERIFIED_NUMBER_MISMATCH"},
		{"verified number equals claim", &evaluation.IdentityEvidence{Status: "verified", Attestation: "A", VerifiedANIE164: "+12025550123"}, false, "+12025550123", evaluation.Clear, ""},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := evaluation.CheckInput{
				Policy: &evaluation.Policy{Identity: &evaluation.IdentityPolicy{Required: test.required}},
				Observation: evaluation.Request{
					Identity: test.evidence,
					SIP:      &evaluation.SIP{ClaimedANIE164: test.claimed},
				},
			}
			result := Detector{}.Evaluate(context.Background(), input)
			if result.Status != test.status {
				t.Fatalf("status %q, want %q", result.Status, test.status)
			}
			got := ""
			if len(result.Findings) > 0 {
				got = result.Findings[0].Code
			}
			if got != test.code {
				t.Fatalf("finding %q, want %q", got, test.code)
			}
			if result.Identity == nil {
				t.Fatal("identity summary is missing")
			}
		})
	}
}
