// Package reputation matches call evidence against cached threat indicators.
package reputation

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"calltelemetry/internal/evaluation"
)

type Detector struct{}

func (Detector) Evaluate(_ context.Context, input evaluation.CheckInput) evaluation.CheckResult {
	if input.Intelligence == nil {
		return evaluation.StatusResult(evaluation.Unavailable, "INTELLIGENCE_UNAVAILABLE")
	}
	now := time.Now()
	intel := input.Intelligence
	result := evaluation.CheckResult{Status: evaluation.Clear}
	add := func(hit evaluation.Indicator, code string, points int, group string) {
		if hit.Confidence == 0 {
			return
		}
		result.Status = evaluation.Match
		result.Findings = append(result.Findings, evaluation.Finding{
			Code: code, Source: hit.Source, Points: points, Group: group,
		})
	}

	address := input.Observation.Ingress.SourceIP.Unmap()
	var networkHit evaluation.Indicator
	for bits := address.BitLen(); bits >= 0; bits-- {
		prefix := netip.PrefixFrom(address, bits).Masked()
		networkHit = bestIndicator(intel.Networks[prefix], networkHit, now)
	}
	add(networkHit, "PEER_IP_REPUTATION_MATCH", 25, "ingress_peer")

	sip := input.Observation.SIP
	if sip == nil || sip.ClaimedANIE164 == "" {
		result.Findings = append(result.Findings, evaluation.Finding{Code: "CALLER_NUMBER_MISSING"})
	} else {
		numberHit := bestIndicator(intel.Numbers[sip.ClaimedANIE164], evaluation.Indicator{}, now)
		if numberHit.ConfirmedFraud {
			add(numberHit, "CLAIMED_NUMBER_CONFIRMED_FRAUD", 45, "caller_number")
		} else {
			add(numberHit, "CLAIMED_NUMBER_REPUTATION_MATCH", 20, "caller_number")
		}
	}

	if sip != nil {
		var domainHit evaluation.Indicator
		for _, claimed := range sip.Domains {
			domain, _ := evaluation.NormalizeDomain(claimed)
			domainHit = bestIndicator(intel.Domains[domain], domainHit, now)
		}
		add(domainHit, "CLAIMED_SIP_DOMAIN_REPUTATION_MATCH", 15, "signaling_domain")
		for _, rule := range input.Policy.Rules.Match(sip.ClaimedANIE164, sip.Domains) {
			group, code := "caller_number", "NUMBER_RULE"
			if rule.Kind == evaluation.DomainRule {
				group, code = "signaling_domain", "DOMAIN_RULE"
			}
			requireVerification := rule.Trigger == evaluation.VerifyRule
			if requireVerification {
				code += "_VERIFICATION_REQUIRED"
			} else {
				code += "_REPUTATION_MATCH"
			}
			result.Status = evaluation.Match
			result.Findings = append(result.Findings, evaluation.Finding{
				Code: code, Source: fmt.Sprintf("call_rule:%d:%d", rule.ID, rule.Revision), Points: rule.Points(),
				Group: group, RequiresVerification: requireVerification,
			})
		}
	}
	return result
}

func bestIndicator(indicators []evaluation.Indicator, best evaluation.Indicator, now time.Time) evaluation.Indicator {
	for _, candidate := range indicators {
		if candidate.Confidence < 70 || (!candidate.ExpiresAt.IsZero() && !now.Before(candidate.ExpiresAt)) {
			continue
		}
		if candidate.ConfirmedFraud && !best.ConfirmedFraud ||
			candidate.ConfirmedFraud == best.ConfirmedFraud && candidate.Confidence > best.Confidence {
			best = candidate
		}
	}
	return best
}
