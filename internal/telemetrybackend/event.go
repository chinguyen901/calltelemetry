// Package telemetrybackend screens Asterisk call metadata against a local
// blacklist, a raw STIR/SHAKEN verstat header, call-rate limits, call
// duration, and User-Agent patterns, then reports the verdict to the
// existing dashboard.
package telemetrybackend

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"calltelemetry/internal/telemetrybackend/modes"
	"calltelemetry/internal/telemetrybackend/reporting"
)

// StartEvent is reported by the Asterisk AGI bridge when a call begins.
type StartEvent struct {
	CallID            string    `json:"call_id"`
	Trunk             string    `json:"trunk"`
	ObservedAt        time.Time `json:"observed_at"`
	Caller            string    `json:"caller"`
	Called            string    `json:"called"`
	SourceIP          string    `json:"source_ip"`
	Transport         string    `json:"transport"`
	UserAgent         string    `json:"user_agent"`
	VerStat           string    `json:"verstat"`
	Attestation       string    `json:"attestation"`
	SipInstance       string    `json:"sip_instance"`
	From              string    `json:"from"`
	PAssertedIdentity string    `json:"p_asserted_identity"`
	Identity          string    `json:"identity"`
	Via               []string  `json:"via"`
}

func (e StartEvent) Validate() error {
	if !validIdentifier(e.CallID, 256) {
		return errors.New("call_id must be an identifier of 1 to 256 bytes")
	}
	if !validIdentifier(e.Trunk, 128) {
		return errors.New("trunk must be an identifier of 1 to 128 bytes")
	}
	if e.Caller != "" && len(e.Caller) > 64 {
		return errors.New("caller must be at most 64 bytes")
	}
	if e.Called != "" && len(e.Called) > 64 {
		return errors.New("called must be at most 64 bytes")
	}
	if e.SourceIP != "" {
		if _, err := netip.ParseAddr(e.SourceIP); err != nil {
			return errors.New("source_ip must be an IPv4 or IPv6 address")
		}
	}
	if len(e.UserAgent) > 256 || len(e.VerStat) > 256 {
		return errors.New("user_agent and verstat must each be at most 256 bytes")
	}
	if len(e.Attestation) > 256 || len(e.SipInstance) > 256 {
		return errors.New("attestation and sip_instance must each be at most 256 bytes")
	}
	if len(e.From) > 512 || len(e.PAssertedIdentity) > 512 || len(e.Identity) > 4096 {
		return errors.New("from and p_asserted_identity must each be at most 512 bytes, identity at most 4096")
	}
	for _, hop := range e.Via {
		if len(hop) > 512 {
			return errors.New("each via header must be at most 512 bytes")
		}
	}
	if len(e.Via) > 16 {
		return errors.New("via must have at most 16 entries")
	}
	return nil
}

// ExtractSIPDomain pulls the host out of a From header's SIP URI, such as
// `"Name" <sip:+84901234567@example.com>;tag=...` -> "example.com".
func ExtractSIPDomain(from string) string {
	_, after, ok := strings.Cut(from, "@")
	if !ok {
		return ""
	}
	for _, cut := range []string{">", ";", ":", " "} {
		if idx := strings.Index(after, cut); idx != -1 {
			after = after[:idx]
		}
	}
	return strings.TrimSpace(after)
}

// EndEvent is reported by the Asterisk AGI bridge from the hangup extension,
// once the call's duration is known.
type EndEvent struct {
	CallID      string  `json:"call_id"`
	DurationSec float64 `json:"duration_seconds"`
}

func (e EndEvent) Validate() error {
	if !validIdentifier(e.CallID, 256) {
		return errors.New("call_id must be an identifier of 1 to 256 bytes")
	}
	if e.DurationSec < 0 {
		return errors.New("duration_seconds must not be negative")
	}
	return nil
}

func validIdentifier(value string, limit int) bool {
	return len(value) > 0 && len(value) <= limit &&
		strings.IndexFunc(value, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) == -1
}

// Decision is the demo's proposed admission outcome for a call, mirroring
// the allow/verify/warning vocabulary the main SBC pipeline uses.
type Decision string

const (
	DecisionAllow   Decision = "allow"
	DecisionVerify  Decision = "verify"
	DecisionWarning Decision = "warning"
)

// Finding is one check outcome that contributed to a Verdict.
type Finding struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
	// Points overrides the code's fixed weight, for findings whose weight
	// depends on which third-party feed matched.
	Points int `json:"points,omitempty"`
	// Mode is "monitor" when the finding came from a monitored check, which
	// is recorded but never scored. Enforced findings leave it empty.
	Mode modes.Mode `json:"mode,omitempty"`
}

// Verdict is the backend's own record of a call's checks, independent of
// the wire shape it reports to the dashboard.
type Verdict struct {
	CallID            string   `json:"call_id"`
	Trunk             string   `json:"trunk"`
	Caller            string   `json:"caller"`
	Called            string   `json:"called"`
	SourceIP          string   `json:"source_ip"`
	UserAgent         string   `json:"user_agent"`
	VerStat           string   `json:"verstat"`
	Attestation       string   `json:"attestation"`
	SipInstance       string   `json:"sip_instance"`
	From              string   `json:"from"`
	PAssertedIdentity string   `json:"p_asserted_identity"`
	Identity          string   `json:"identity"`
	Via               []string `json:"via"`
	Score             int      `json:"score"`
	Decision          Decision `json:"decision"`
	// MonitorScore and MonitorDecision are what the call would have scored
	// with every monitored check enforced. They are set only when a
	// monitored check produced a finding.
	MonitorScore    int               `json:"monitor_score,omitempty"`
	MonitorDecision Decision          `json:"monitor_decision,omitempty"`
	Findings        []Finding         `json:"findings"`
	Checks          map[string]string `json:"checks"`
	DurationS       *float64          `json:"duration_seconds,omitempty"`
	// EvaluationMS is how long the start-of-call checks took together.
	EvaluationMS int64     `json:"evaluation_ms"`
	CheckedAt    time.Time `json:"checked_at"`
}

// points weighs each finding's contribution to a call's reputation score,
// the same role internal/evaluation's reputation detector plays in the main
// SBC pipeline, simplified to a flat per-code table for this demo.
var points = map[string]int{
	"NUMBER_BLACKLIST_MATCH":    100,
	"SOURCE_IP_BLACKLIST_MATCH": 100,
	"VERSTAT_FAILED":            40,
	"VERSTAT_MISSING":           15,
	"SUSPICIOUS_USER_AGENT":     20,
	"ABNORMAL_DURATION":         10,
	"ATTESTATION_GATEWAY":       15,
	// Rate rules (call_rate) are absent: each rule carries its own code and
	// points, see ratelimit.Rule.
	// Via headers are written by upstream proxies, so they weigh less than
	// evidence about the packet's own source.
	"VIA_MALFORMED":           10,
	"VIA_TOO_MANY_HOPS":       10,
	"VIA_SOURCE_MISMATCH":     10,
	"VIA_HOP_BLACKLIST_MATCH": 20,
	// CHECK_INCOMPLETE (a check timed out or failed) is deliberately absent:
	// it is shown on the dashboard but scores 0.
}

// ReservedCode reports codes the fixed checks use, which a rate rule must
// not reuse.
func ReservedCode(code string) bool {
	_, fixed := points[code]
	return fixed || code == "CHECK_INCOMPLETE" || code == "SOURCE_IP_FEED_MATCH"
}

// score sums the points of the enforced findings, or of every finding when
// includeMonitored is set, capped at 100.
func score(findings []Finding, includeMonitored bool) int {
	total := 0
	for _, finding := range findings {
		if finding.Mode == modes.Monitor && !includeMonitored {
			continue
		}
		if finding.Points != 0 {
			total += finding.Points
		} else {
			total += points[finding.Code]
		}
	}
	if total > 100 {
		total = 100
	}
	return total
}

// decide turns a score into a proposed decision against 2 configurable
// thresholds, the same shape as the main pipeline's TrunkFeatures.VerifyAt.
func decide(points, verifyAt, warningAt int) Decision {
	switch {
	case points >= warningAt:
		return DecisionWarning
	case points >= verifyAt:
		return DecisionVerify
	default:
		return DecisionAllow
	}
}

// scoreVerdict sets the verdict's score and decision from its enforced
// findings, and the monitor score and decision when a monitored check found
// something.
func scoreVerdict(v *Verdict, verifyAt, warningAt int) {
	v.Score = score(v.Findings, false)
	v.Decision = decide(v.Score, verifyAt, warningAt)
	v.MonitorScore, v.MonitorDecision = 0, ""
	if slices.ContainsFunc(v.Findings, func(f Finding) bool { return f.Mode == modes.Monitor }) {
		v.MonitorScore = score(v.Findings, true)
		v.MonitorDecision = decide(v.MonitorScore, verifyAt, warningAt)
	}
}

func analysisDetails(v Verdict) map[string]any {
	details := map[string]any{
		"checks":           v.Checks,
		"findings":         v.Findings,
		"reputation_score": v.Score,
		"decision":         v.Decision,
		"evaluation_ms":    v.EvaluationMS,
	}
	if v.MonitorDecision != "" {
		details["monitor_score"] = v.MonitorScore
		details["monitor_decision"] = v.MonitorDecision
	}
	return details
}

func toDashboardEvent(v Verdict) reporting.Event {
	details := map[string]any{
		"call_id":    v.CallID,
		"trunk":      v.Trunk,
		"checked_at": v.CheckedAt,
		"raw": map[string]any{
			"sip_headers": map[string]any{
				"From":                    v.From,
				"P-Asserted-Identity":     v.PAssertedIdentity,
				"Via":                     v.Via,
				"User-Agent":              v.UserAgent,
				"Identity":                v.Identity,
				"verstat":                 v.VerStat,
				"P-Attestation-Indicator": v.Attestation,
			},
		},
		"normalized": map[string]any{
			"caller_number": v.Caller,
			"source_ip":     v.SourceIP,
			"sip_domain":    ExtractSIPDomain(v.From),
			"via_count":     len(v.Via),
			"user_agent":    v.UserAgent,
			"verstat":       v.VerStat,
			"attestation":   v.Attestation,
			"sip_instance":  v.SipInstance,
		},
		"analysis": analysisDetails(v),
	}
	if v.DurationS != nil {
		details["duration_seconds"] = *v.DurationS
	}
	return reporting.Event{
		Caller: v.Caller, Called: v.Called,
		Analytics: reporting.Analytics{AlertLvl: string(v.Decision), Details: details},
	}
}

// toTrimmedDashboardEvent builds the same event without the raw/normalized
// SIP header detail — for partner fraud services (e.g. ScamGuard) that only
// need the call identity and the check outcomes, not the underlying headers.
func toTrimmedDashboardEvent(v Verdict) reporting.Event {
	details := map[string]any{
		"call_id":    v.CallID,
		"trunk":      v.Trunk,
		"checked_at": v.CheckedAt,
		"analysis":   analysisDetails(v),
	}
	if v.DurationS != nil {
		details["duration_seconds"] = *v.DurationS
	}
	return reporting.Event{
		Caller: v.Caller, Called: v.Called,
		Analytics: reporting.Analytics{AlertLvl: string(v.Decision), Details: details},
	}
}
