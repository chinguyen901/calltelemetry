// Package peerauthorization compares the observed SIP socket with trunk policy.
package peerauthorization

import (
	"context"

	"calltelemetry/internal/evaluation"
)

type Detector struct{}

func (Detector) Evaluate(_ context.Context, input evaluation.CheckInput) evaluation.CheckResult {
	if input.Policy.Authorizes(input.Observation.Ingress) {
		return evaluation.CheckResult{Status: evaluation.Clear}
	}
	return evaluation.CheckResult{
		Status: evaluation.Match,
		Findings: []evaluation.Finding{
			{Code: evaluation.PeerUnauthorized, Points: 70, Group: "ingress_peer"},
		},
	}
}
