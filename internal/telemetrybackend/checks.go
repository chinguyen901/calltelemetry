package telemetrybackend

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"calltelemetry/internal/telemetrybackend/lists"
	"calltelemetry/internal/telemetrybackend/modes"
	"calltelemetry/internal/telemetrybackend/ratelimit"
	"calltelemetry/internal/telemetrybackend/runner"
	"calltelemetry/internal/telemetrybackend/verstat"
)

// Check names, which are also the keys of Verdict.Checks.
const (
	CheckNumberBlacklist = "number_blacklist"
	CheckIPBlacklist     = "ip_blacklist"
	CheckVerstat         = "verstat"
	CheckAttestation     = "attestation"
	CheckUserAgent       = "user_agent"
	CheckVia             = "via"
	// CheckCallRate applies every rate rule (ratelimit.Rule), including the
	// one that used to be the separate device_instance check.
	CheckCallRate = "call_rate"
	// CheckDuration runs at call end, not with the start-of-call checks.
	CheckDuration = "duration"
)

// CheckNames lists every start-of-call check in the order they are reported.
var CheckNames = []string{
	CheckNumberBlacklist, CheckIPBlacklist, CheckVerstat, CheckAttestation,
	CheckUserAgent, CheckVia, CheckCallRate,
}

// ModeCheckNames lists every check that has an off/monitor/enforce mode:
// the start-of-call checks and the call-end duration check.
var ModeCheckNames = append(append([]string{}, CheckNames...), CheckDuration)

// Timeouts bounds how long the start-of-call checks may take. Budget is the
// whole decision; each check also gets its own timeout (PerCheck, or Default)
// so one slow dependency cannot use up the budget of the others.
type Timeouts struct {
	Budget   time.Duration
	Default  time.Duration
	PerCheck map[string]time.Duration
}

// DefaultMaxViaHops allows a carrier, an SBC and a few internal proxies.
// Asterisk's AGI bridge reads at most 8 Via headers.
const DefaultMaxViaHops = 5

// DefaultTimeouts leaves ample room for one Redis round trip per check while
// staying well inside the time Asterisk's AGI bridge waits for an answer.
var DefaultTimeouts = Timeouts{Budget: 300 * time.Millisecond, Default: 150 * time.Millisecond}

func (t Timeouts) forCheck(name string) time.Duration {
	if timeout, ok := t.PerCheck[name]; ok && timeout > 0 {
		return timeout
	}
	return t.Default
}

type outcome = runner.Outcome[Finding]

func result(status string, findings ...Finding) outcome {
	return outcome{Status: status, Findings: findings}
}

// startChecks builds one runner check for each named start-of-call check.
// Each closes over the event only, so they can run in any order and at the
// same time.
func (e *Engine) startChecks(event StartEvent, verstatRaw string, names []string) []runner.Check[Finding] {
	source, sourceErr := netip.ParseAddr(event.SourceIP)
	source = source.Unmap()
	run := map[string]func(context.Context) outcome{
		CheckNumberBlacklist: func(context.Context) outcome {
			// The allowlist only exempts a value from its own blacklist check:
			// the caller number is an unverified claim, so every other check
			// still runs.
			if e.Blacklist.AllowsNumber(event.Caller) {
				return result("allowlisted")
			}
			if entry, hit := e.Blacklist.LookupNumber(event.Caller); hit {
				return result("match", Finding{Code: "NUMBER_BLACKLIST_MATCH", Detail: entry.Source})
			}
			return result("clear")
		},
		CheckIPBlacklist: func(context.Context) outcome {
			if sourceErr != nil {
				return result("not_applicable")
			}
			if e.Blacklist.AllowsIP(source) {
				return result("allowlisted")
			}
			if entry, hit := e.Blacklist.LookupIP(source); hit {
				finding := Finding{Code: "SOURCE_IP_BLACKLIST_MATCH", Detail: entry.Source}
				// Third-party feeds are weaker evidence than a manual
				// confirmation, so they carry their own code and weight.
				if entry.Points != 0 && entry.Points != points["SOURCE_IP_BLACKLIST_MATCH"] {
					finding.Code, finding.Points = "SOURCE_IP_FEED_MATCH", entry.Points
				}
				return result("match", finding)
			}
			return result("clear")
		},
		CheckVerstat: func(context.Context) outcome {
			classified := verstat.Classify(verstatRaw)
			switch classified {
			case verstat.Failed:
				return result(string(classified), Finding{Code: "VERSTAT_FAILED"})
			case verstat.Missing:
				return result(string(classified), Finding{Code: "VERSTAT_MISSING"})
			}
			return result(string(classified))
		},
		CheckAttestation: func(context.Context) outcome {
			// Unlike verstat, most deployments do not send this header yet, so
			// "missing" is shown but is not a finding: it would flag nearly
			// every call and swamp the signal.
			attestation := verstat.ClassifyAttestation(event.Attestation)
			if attestation == verstat.AttestationGateway {
				return result(string(attestation), Finding{Code: "ATTESTATION_GATEWAY"})
			}
			return result(string(attestation))
		},
		CheckUserAgent: func(context.Context) outcome {
			if pattern, hit := e.UserAgents.Match(event.UserAgent); hit {
				return result("match", Finding{Code: "SUSPICIOUS_USER_AGENT", Detail: pattern})
			}
			return result("clear")
		},
		CheckVia:      func(context.Context) outcome { return e.checkVia(event.Via, source) },
		CheckCallRate: func(ctx context.Context) outcome { return e.checkCallRate(ctx, event) },
	}
	checks := make([]runner.Check[Finding], 0, len(names))
	for _, name := range names {
		checks = append(checks, runner.Check[Finding]{Name: name, Timeout: e.Timeouts.forCheck(name), Run: run[name]})
	}
	return checks
}

// checkCallRate counts the call against every rate rule. Each rule that
// goes over its threshold adds a finding with the rule's own code and
// points; a monitored rule's finding is tagged and scores nothing.
func (e *Engine) checkCallRate(ctx context.Context, event StartEvent) outcome {
	rules, _ := e.RateRules.Rules()
	call := ratelimit.Call{
		CallID:      event.CallID,
		Caller:      lists.NormalizeNumber(event.Caller, e.CountryCode),
		Called:      lists.NormalizeNumber(event.Called, e.CountryCode),
		SourceIP:    event.SourceIP,
		SipInstance: event.SipInstance,
		UserAgent:   event.UserAgent,
	}
	matches, applied, err := ratelimit.Evaluate(ctx, e.Counter, rules, call, time.Now())
	switch {
	case err != nil:
		e.Logger.Warn("call rate check unavailable", "error", err)
		return result("unavailable")
	case !applied:
		return result("not_applicable")
	case len(matches) == 0:
		return result("clear")
	}
	findings := make([]Finding, 0, len(matches))
	for _, match := range matches {
		rule := match.Rule
		finding := Finding{
			Code:   rule.Code,
			Detail: fmt.Sprintf("%s: %d in %ds, limit %d", rule.Name, match.Count, rule.WindowSeconds, rule.Threshold),
			Points: rule.Points,
		}
		if rule.Mode == modes.Monitor {
			finding.Mode = modes.Monitor
		}
		findings = append(findings, finding)
	}
	return result("match", findings...)
}

// checkVia runs the Via header analysis and looks up every hop other than
// the packet's own source in the blacklist (the source has its own check).
func (e *Engine) checkVia(headers []string, source netip.Addr) outcome {
	if len(headers) == 0 {
		return result("not_applicable")
	}
	analysis := e.Via.Analyze(headers, source)
	var findings []Finding
	for _, code := range analysis.Findings {
		findings = append(findings, Finding{Code: code})
	}
	for _, hop := range analysis.Hops {
		address, ok := hop.Address()
		if !ok || address == source || e.Blacklist.AllowsIP(address) {
			continue
		}
		if entry, hit := e.Blacklist.LookupIP(address); hit {
			findings = append(findings, Finding{Code: "VIA_HOP_BLACKLIST_MATCH", Detail: address.String() + " (" + entry.Source + ")"})
			break // one listed hop is enough; more would only inflate the score
		}
	}
	if findings != nil {
		return result("match", findings...)
	}
	return result("clear")
}

// runStartChecks runs every start-of-call check that is not off, all at
// once, and records each status and finding on the verdict in CheckNames
// order. An off check reports status "off" and does no work at all, not even
// a Redis counter. A monitored check's findings are tagged so they never
// score. A check that timed out or failed adds a zero-point CHECK_INCOMPLETE
// finding, so the gap is visible on the dashboard without changing the
// decision.
func (e *Engine) runStartChecks(ctx context.Context, event StartEvent, verstatRaw string, verdict *Verdict) {
	started := time.Now()
	// Read each mode once, so a change made during the call applies whole.
	checkModes := make(map[string]modes.Mode, len(CheckNames))
	active := make([]string, 0, len(CheckNames))
	for _, name := range CheckNames {
		checkModes[name] = e.Modes.Mode(name)
		if checkModes[name] == modes.Off {
			verdict.Checks[name] = string(modes.Off)
			continue
		}
		active = append(active, name)
	}
	outcomes := runner.Run(ctx, e.Timeouts.Budget, e.Logger, e.startChecks(event, verstatRaw, active))
	for index, name := range active {
		outcome := outcomes[index]
		verdict.Checks[name] = outcome.Status
		findings := outcome.Findings
		if outcome.Status == runner.Timeout || outcome.Status == runner.Failed {
			findings = append(findings, Finding{Code: "CHECK_INCOMPLETE", Detail: name + " " + outcome.Status})
		}
		verdict.Findings = append(verdict.Findings, withMode(findings, checkModes[name])...)
	}
	verdict.EvaluationMS = time.Since(started).Milliseconds()
}

// withMode tags a monitored check's findings; enforced findings stay as they
// are, so verdicts look the same as before modes existed.
func withMode(findings []Finding, mode modes.Mode) []Finding {
	if mode != modes.Monitor {
		return findings
	}
	tagged := make([]Finding, len(findings))
	for index, finding := range findings {
		finding.Mode = modes.Monitor
		tagged[index] = finding
	}
	return tagged
}
