package telemetrybackend

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"

	"calltelemetry/internal/telemetrybackend/duration"
	"calltelemetry/internal/telemetrybackend/lists"
	"calltelemetry/internal/telemetrybackend/ratelimit"
	"calltelemetry/internal/telemetrybackend/reporting"
	"calltelemetry/internal/telemetrybackend/useragent"
	"calltelemetry/internal/telemetrybackend/verstat"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	blacklist, err := lists.LoadBlacklist(filepath.Join(t.TempDir(), "blacklist.json"))
	if err != nil {
		t.Fatalf("lists.LoadBlacklist: %v", err)
	}
	if err := blacklist.AddNumber("+19995550000", "test fixture"); err != nil {
		t.Fatalf("AddNumber: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dashboard := reporting.NewClient(nil, nil, "", logger) // no URLs: Submit is a no-op, no network calls
	return NewEngine(blacklist, ratelimit.Limiter{}, ratelimit.InstanceGuard{}, useragent.NewMatcher(nil),
		duration.Policy{MinSeconds: 1.5}, 30, 70, dashboard, logger)
}

func TestEngineHandleStartFlagsBlacklistedNumberAsWarning(t *testing.T) {
	engine := newTestEngine(t)
	verdict, err := engine.HandleStart(context.Background(), StartEvent{
		CallID: "call-1", Trunk: "demo", Caller: "+19995550000", Called: "100",
		SourceIP: "203.0.113.20", UserAgent: "Generic Softphone", VerStat: "TN-Validation-Passed",
	})
	if err != nil {
		t.Fatalf("HandleStart: %v", err)
	}
	if verdict.Decision != DecisionWarning {
		t.Fatalf("Decision = %q, want %q (score %d)", verdict.Decision, DecisionWarning, verdict.Score)
	}
	if verdict.Checks["number_blacklist"] != "match" {
		t.Fatalf("number_blacklist check = %q, want match", verdict.Checks["number_blacklist"])
	}
}

func TestEngineHandleStartClearCallIsAllow(t *testing.T) {
	engine := newTestEngine(t)
	verdict, err := engine.HandleStart(context.Background(), StartEvent{
		CallID: "call-2", Trunk: "demo", Caller: "+12025550101", Called: "100",
		SourceIP: "203.0.113.21", UserAgent: "Generic Softphone", VerStat: "TN-Validation-Passed",
		Attestation: "A",
	})
	if err != nil {
		t.Fatalf("HandleStart: %v", err)
	}
	if verdict.Decision != DecisionAllow {
		t.Fatalf("Decision = %q, want %q", verdict.Decision, DecisionAllow)
	}
	if verdict.Score != 0 {
		t.Fatalf("Score = %d, want 0", verdict.Score)
	}
	if len(verdict.Findings) != 0 {
		t.Fatalf("Findings = %+v, want none", verdict.Findings)
	}
}

func TestEngineHandleStartFlagsSuspiciousUserAgent(t *testing.T) {
	engine := newTestEngine(t)
	verdict, err := engine.HandleStart(context.Background(), StartEvent{
		CallID: "call-3", Trunk: "demo", Caller: "+12025550102", Called: "100",
		SourceIP: "203.0.113.22", UserAgent: "friendly-scanner", VerStat: "no-validation",
	})
	if err != nil {
		t.Fatalf("HandleStart: %v", err)
	}
	// A single weak signal (20 points) stays under the default verify_at (30)
	// threshold on its own — the finding is still recorded, it just doesn't
	// escalate the decision by itself.
	if verdict.Checks["user_agent"] != "match" {
		t.Fatalf("user_agent check = %q, want match", verdict.Checks["user_agent"])
	}
	if verdict.Score != 20 {
		t.Fatalf("Score = %d, want 20", verdict.Score)
	}
	if verdict.Decision != DecisionAllow {
		t.Fatalf("Decision = %q, want %q", verdict.Decision, DecisionAllow)
	}
}

func TestEngineHandleEndAddsAbnormalDurationToScore(t *testing.T) {
	engine := newTestEngine(t)
	if _, err := engine.HandleStart(context.Background(), StartEvent{
		CallID: "call-4", Trunk: "demo", Caller: "+12025550103", Called: "100",
		SourceIP: "203.0.113.23", UserAgent: "Generic Softphone", VerStat: "TN-Validation-Passed",
	}); err != nil {
		t.Fatalf("HandleStart: %v", err)
	}

	verdict, err := engine.HandleEnd(context.Background(), EndEvent{CallID: "call-4", DurationSec: 0.3})
	if err != nil {
		t.Fatalf("HandleEnd: %v", err)
	}
	if verdict.DurationS == nil || *verdict.DurationS != 0.3 {
		t.Fatalf("DurationS = %v, want 0.3", verdict.DurationS)
	}
	if verdict.Score != 10 {
		t.Fatalf("Score = %d, want 10", verdict.Score)
	}
	found := false
	for _, finding := range verdict.Findings {
		found = found || finding.Code == "ABNORMAL_DURATION"
	}
	if !found {
		t.Fatalf("Findings = %+v, want ABNORMAL_DURATION", verdict.Findings)
	}
}

func TestEngineHandleStartFallsBackToVerstatInFromHeader(t *testing.T) {
	engine := newTestEngine(t)
	verdict, err := engine.HandleStart(context.Background(), StartEvent{
		CallID: "call-5", Trunk: "demo", Caller: "+12025550105", Called: "100",
		SourceIP: "203.0.113.24", UserAgent: "Generic Softphone",
		// No dedicated VerStat header at all - only a `;verstat=` parameter
		// on From, the shape some real carriers actually send it in.
		From: `"Caller" <sip:+12025550105@10.22.7.20>;tag=1-1-1;verstat=TN-Validation-Failed`,
	})
	if err != nil {
		t.Fatalf("HandleStart: %v", err)
	}
	if verdict.Checks["verstat"] != string(verstat.Failed) {
		t.Fatalf("verstat check = %q, want %q", verdict.Checks["verstat"], verstat.Failed)
	}
	found := false
	for _, finding := range verdict.Findings {
		found = found || finding.Code == "VERSTAT_FAILED"
	}
	if !found {
		t.Fatalf("Findings = %+v, want VERSTAT_FAILED", verdict.Findings)
	}
}

func TestEngineHandleEndWithoutPendingStartStillSucceeds(t *testing.T) {
	engine := newTestEngine(t)
	verdict, err := engine.HandleEnd(context.Background(), EndEvent{CallID: "unknown-call", DurationSec: 5})
	if err != nil {
		t.Fatalf("HandleEnd: %v", err)
	}
	if verdict.CallID != "unknown-call" {
		t.Fatalf("CallID = %q, want unknown-call", verdict.CallID)
	}
}

func TestAddNetworkRejectsInvalidCIDR(t *testing.T) {
	engine := newTestEngine(t)
	if err := engine.AddNetwork("not-a-network", "test"); err == nil {
		t.Fatal("expected an error for an invalid network")
	}
}
