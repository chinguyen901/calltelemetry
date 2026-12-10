package evaluation

import "time"

type AuditRecord struct {
	Scope          Scope
	TransactionKey string
	ObservedAt     time.Time
	Response       Response
}

type Decision struct {
	Action    string `json:"action"`
	RiskScore *int   `json:"risk_score"`
}

type IdentitySummary struct {
	Status       string `json:"status"`
	Attestation  string `json:"attestation,omitempty"`
	TrustProfile string `json:"trust_profile,omitempty"`
	Reason       string `json:"reason,omitempty"`
}

type VelocityCounts struct {
	Caller10s *int64 `json:"caller_10s,omitempty"`
	Caller60s *int64 `json:"caller_60s,omitempty"`
	Peer60s   int64  `json:"peer_60s"`
}

type Response struct {
	RequestID     string                    `json:"request_id"`
	Function      Operation                 `json:"function"`
	Status        string                    `json:"status"`
	PolicyVersion string                    `json:"policy_version"`
	DurationMS    int64                     `json:"duration_ms"`
	ReasonCodes   []string                  `json:"reason_codes"`
	Checks        map[Operation]CheckStatus `json:"checks"`
	Findings      map[Operation][]Finding   `json:"findings,omitempty"`
	Identity      *IdentitySummary          `json:"identity,omitempty"`
	Velocity      *VelocityCounts           `json:"velocity,omitempty"`
	*Decision
}

func responseFor(input CheckInput, checks []Operation, results map[Operation]CheckResult) Response {
	response := Response{
		RequestID:     input.Observation.RequestID,
		Function:      input.Observation.Function,
		Status:        "complete",
		PolicyVersion: input.Policy.Version,
		ReasonCodes:   []string{},
		Checks:        make(map[Operation]CheckStatus, len(checks)),
		Findings:      make(map[Operation][]Finding),
	}
	reasons := make(map[string]bool)
	addReason := func(code string) {
		if !reasons[code] {
			reasons[code] = true
			response.ReasonCodes = append(response.ReasonCodes, code)
		}
	}
	admission := input.Observation.Function == Admission
	requiredMissing := false
	ruleRequiresVerification := false
	groups := make(map[string]int)
	for _, name := range checks {
		result := results[name]
		response.Checks[name] = result.Status
		if name == Identity {
			response.Identity = result.Identity
		}
		if name == Velocity {
			response.Velocity = result.Velocity
		}
		if result.Status == Timeout || result.Status == Unavailable {
			response.Status = "partial"
			if admission && requiredCheck(input.Policy, name) {
				requiredMissing = true
				if result.Status == Timeout {
					addReason("REQUIRED_CHECK_TIMEOUT")
				} else {
					addReason("REQUIRED_CHECK_UNAVAILABLE")
				}
			}
		}
		if len(result.Findings) > 0 {
			response.Findings[name] = result.Findings
		}
		for _, finding := range result.Findings {
			addReason(finding.Code)
			if result.Status == Match && finding.Points > groups[finding.Group] {
				groups[finding.Group] = finding.Points
			}
			if result.Status == Match && finding.RequiresVerification {
				ruleRequiresVerification = true
			}
		}
	}
	if !admission {
		return response
	}

	score := 0
	for _, points := range groups {
		score += points
	}
	score = min(score, 100)
	decision := &Decision{Action: "allow"}
	if !requiredMissing {
		decision.RiskScore = &score
	}
	unauthorized := response.Checks[PeerAuthorization] == Match
	switch {
	case unauthorized && input.Policy.RejectUnauthorized:
		decision.Action = "warning"
	case unauthorized || requiredMissing || ruleRequiresVerification || score >= input.Policy.VerifyAt:
		decision.Action = "verify"
	}
	response.Decision = decision
	return response
}

func requiredCheck(policy *Policy, name Operation) bool {
	switch name {
	case PeerAuthorization, Reputation:
		return true
	case Velocity:
		return policy.Velocity.Required
	case Identity:
		return policy.Identity.Required
	default:
		return false
	}
}
