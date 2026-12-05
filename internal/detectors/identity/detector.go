// Package identity applies trunk policy to locally verified or trusted upstream identity evidence.
package identity

import (
	"context"

	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/shaken"
)

type Detector struct {
	Verifier *shaken.Verifier
}

func (d Detector) Evaluate(ctx context.Context, input evaluation.CheckInput) evaluation.CheckResult {
	evidence := input.Observation.Identity
	summary := &evaluation.IdentitySummary{Status: "missing"}
	if captured := input.Observation.SHAKEN; captured != nil {
		verified := d.Verifier.Verify(ctx, input.Scope, *captured, input.Observation.ObservedAt)
		evidence = &verified.Evidence
		summary.TrustProfile = verified.Profile
		summary.Reason = verified.Reason
	}
	if evidence != nil {
		summary.Status = evidence.Status
		summary.Attestation = evidence.Attestation
	}
	result := check(input, evidence, summary.Status)
	result.Identity = summary
	if summary.Reason != "" {
		result.Findings = append(result.Findings, evaluation.Finding{Code: summary.Reason})
	}
	return result
}

func check(input evaluation.CheckInput, evidence *evaluation.IdentityEvidence, status string) evaluation.CheckResult {
	switch status {
	case "missing", "unsupported":
		status := evaluation.NotApplicable
		if input.Policy.Identity.Required {
			status = evaluation.Unavailable
		}
		return evaluation.StatusResult(status, "IDENTITY_EVIDENCE_MISSING")
	case "unavailable":
		return evaluation.StatusResult(evaluation.Unavailable, "IDENTITY_VERIFIER_UNAVAILABLE")
	case "failed":
		return match("IDENTITY_VERIFICATION_FAILED", 30)
	}
	sip := input.Observation.SIP
	if sip != nil && sip.ClaimedANIE164 != "" && sip.ClaimedANIE164 != evidence.VerifiedANIE164 {
		return match("VERIFIED_NUMBER_MISMATCH", 15)
	}
	return evaluation.CheckResult{Status: evaluation.Clear}
}

func match(code string, points int) evaluation.CheckResult {
	return evaluation.CheckResult{
		Status:   evaluation.Match,
		Findings: []evaluation.Finding{{Code: code, Points: points, Group: "caller_number"}},
	}
}
