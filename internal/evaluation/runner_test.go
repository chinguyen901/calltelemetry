package evaluation

import (
	"context"
	"io"
	"log/slog"
	"net/netip"
	"sync"
	"testing"
	"time"
)

type fixed CheckResult

func (f fixed) Evaluate(context.Context, CheckInput) CheckResult { return CheckResult(f) }

type sleeper time.Duration

func (s sleeper) Evaluate(ctx context.Context, _ CheckInput) CheckResult {
	select {
	case <-time.After(time.Duration(s)):
	case <-ctx.Done():
	}
	return CheckResult{Status: Clear}
}

type panicking struct{}

func (panicking) Evaluate(context.Context, CheckInput) CheckResult { panic("boom") }

type blocking struct {
	release chan struct{}
	started sync.WaitGroup
}

func (b *blocking) Evaluate(context.Context, CheckInput) CheckResult {
	b.started.Done()
	<-b.release
	return CheckResult{Status: Clear}
}

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func admissionInput(policy *Policy) CheckInput {
	return CheckInput{
		Observation: Request{RequestID: "r", Function: Admission, Ingress: Ingress{SourceIP: netip.MustParseAddr("192.0.2.1"), Transport: "udp"}},
		Policy:      policy,
	}
}

func config(detectors map[Operation]Detector) map[Operation]DetectorConfig {
	out := make(map[Operation]DetectorConfig, len(detectors))
	for name, detector := range detectors {
		out[name] = DetectorConfig{Detector: detector, Concurrency: 4, Timeout: 50 * time.Millisecond}
	}
	return out
}

// Admission always runs peer authorization and reputation; velocity and
// identity run only when the trunk policy enables them.
func TestRunnerSelectsChecksFromPolicy(t *testing.T) {
	runner := NewRunner(config(map[Operation]Detector{
		PeerAuthorization: fixed{Status: Clear}, Reputation: fixed{Status: Clear},
		Velocity: fixed{Status: Clear}, Identity: fixed{Status: Clear},
	}), quiet)
	response := runner.Evaluate(context.Background(), admissionInput(&Policy{VerifyAt: 50}))
	if len(response.Checks) != 2 || response.Action != "allow" || *response.RiskScore != 0 {
		t.Fatalf("checks %v decision %+v, want two checks and allow/0", response.Checks, response.Decision)
	}
	response = runner.Evaluate(context.Background(), admissionInput(&Policy{VerifyAt: 50, Velocity: &VelocityPolicy{}, Identity: &IdentityPolicy{}}))
	if len(response.Checks) != 4 {
		t.Fatalf("checks %v, want velocity and identity added", response.Checks)
	}
}

// A slow detector degrades to timeout instead of delaying the decision, and a
// required check that times out forces verification with no risk score.
func TestRunnerTimesOutSlowRequiredCheck(t *testing.T) {
	runner := NewRunner(config(map[Operation]Detector{
		PeerAuthorization: fixed{Status: Clear}, Reputation: sleeper(time.Second),
	}), quiet)
	started := time.Now()
	response := runner.Evaluate(context.Background(), admissionInput(&Policy{VerifyAt: 50}))
	if elapsed := time.Since(started); elapsed > 500*time.Millisecond {
		t.Fatalf("evaluation took %v, the detector timeout is 50ms", elapsed)
	}
	if response.Checks[Reputation] != Timeout || response.Status != "partial" {
		t.Fatalf("checks %v status %q, want reputation timeout and partial", response.Checks, response.Status)
	}
	if response.Action != "verify" || response.RiskScore != nil {
		t.Fatalf("decision %+v, want verify without a score", response.Decision)
	}
}

// A panicking detector must be contained and reported, never crash the API.
func TestRunnerRecoversFromDetectorPanic(t *testing.T) {
	runner := NewRunner(config(map[Operation]Detector{
		PeerAuthorization: fixed{Status: Clear}, Reputation: panicking{},
	}), quiet)
	response := runner.Evaluate(context.Background(), admissionInput(&Policy{VerifyAt: 50}))
	if response.Checks[Reputation] != Unavailable || response.Findings[Reputation][0].Code != "CHECK_FAILED" {
		t.Fatalf("got %v %v, want reputation unavailable with CHECK_FAILED", response.Checks, response.Findings)
	}
}

// A detector with no free slot is reported saturated immediately; an
// unconfigured detector is reported unavailable.
func TestRunnerSaturationAndMissingDetector(t *testing.T) {
	slow := &blocking{release: make(chan struct{})}
	slow.started.Add(1)
	runner := NewRunner(map[Operation]DetectorConfig{
		PeerAuthorization: {Detector: slow, Concurrency: 1, Timeout: time.Second},
	}, quiet)
	done := make(chan Response)
	go func() { done <- runner.Evaluate(context.Background(), admissionInput(&Policy{VerifyAt: 50})) }()
	slow.started.Wait()
	second := runner.Evaluate(context.Background(), admissionInput(&Policy{VerifyAt: 50}))
	close(slow.release)
	<-done
	if second.Findings[PeerAuthorization][0].Code != "CHECK_SATURATED" {
		t.Fatalf("findings %v, want CHECK_SATURATED", second.Findings)
	}
	if second.Findings[Reputation][0].Code != "CHECK_UNAVAILABLE" {
		t.Fatalf("findings %v, want CHECK_UNAVAILABLE for the unconfigured detector", second.Findings)
	}
}

// Scores add across groups but only the strongest finding counts within a
// group, the total is capped at 100, and the trunk's verify threshold applies.
func TestResponseScoring(t *testing.T) {
	input := admissionInput(&Policy{VerifyAt: 60})
	checks := []Operation{PeerAuthorization, Reputation}
	results := map[Operation]CheckResult{
		PeerAuthorization: {Status: Clear},
		Reputation: {Status: Match, Findings: []Finding{
			{Code: "A", Points: 25, Group: "ingress_peer"},
			{Code: "B", Points: 20, Group: "caller_number"},
			{Code: "C", Points: 45, Group: "caller_number"},
		}},
	}
	response := responseFor(input, checks, results)
	if *response.RiskScore != 70 || response.Action != "verify" {
		t.Fatalf("decision %+v, want 25+45=70 and verify", response.Decision)
	}
	results[Reputation].Findings[0].Points = 90
	if response = responseFor(input, checks, results); *response.RiskScore != 100 {
		t.Fatalf("score %d, want capped at 100", *response.RiskScore)
	}
	diagnostic := input
	diagnostic.Observation.Function = Reputation
	if response = responseFor(diagnostic, []Operation{Reputation}, results); response.Decision != nil {
		t.Fatal("a diagnostic request must not carry a routing decision")
	}
}

func TestPolicyAuthorizes(t *testing.T) {
	policy := Policy{Peers: []Peer{{Network: netip.MustParsePrefix("2001:db8::/32"), Transport: "tls"}}}
	if !policy.Authorizes(Ingress{SourceIP: netip.MustParseAddr("2001:db8::5"), Transport: "tls"}) {
		t.Fatal("peer inside the IPv6 network was refused")
	}
	if policy.Authorizes(Ingress{SourceIP: netip.MustParseAddr("2001:db8::5"), Transport: "udp"}) {
		t.Fatal("peer on the wrong transport was authorized")
	}
}
