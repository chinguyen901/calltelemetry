package telemetrybackend

import (
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
)

func newTestEngine(t *testing.T) *Engine {
	t.Helper()
	blacklist, err := LoadBlacklist(filepath.Join(t.TempDir(), "blacklist.json"))
	if err != nil {
		t.Fatalf("LoadBlacklist: %v", err)
	}
	if err := blacklist.AddNumber("+19995550000", "test fixture"); err != nil {
		t.Fatalf("AddNumber: %v", err)
	}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	dashboard := NewDashboardClient("", logger) // no URL: Submit is a no-op, no network calls
	return NewEngine(blacklist, RateLimiter{}, NewUserAgentMatcher(nil),
		DurationPolicy{MinSeconds: 1.5}, dashboard, logger)
}

func TestEngineHandleStartFlagsBlacklistedNumberAsHigh(t *testing.T) {
	engine := newTestEngine(t)
	verdict, err := engine.HandleStart(context.Background(), StartEvent{
		CallID: "call-1", Trunk: "demo", Caller: "+19995550000", Called: "100",
		SourceIP: "203.0.113.20", UserAgent: "Generic Softphone", VerStat: "TN-Validation-Passed",
	})
	if err != nil {
		t.Fatalf("HandleStart: %v", err)
	}
	if verdict.AlertLevel != LevelHigh {
		t.Fatalf("AlertLevel = %q, want %q", verdict.AlertLevel, LevelHigh)
	}
	if verdict.Checks["number_blacklist"] != "match" {
		t.Fatalf("number_blacklist check = %q, want match", verdict.Checks["number_blacklist"])
	}
}

func TestEngineHandleStartClearCallIsLow(t *testing.T) {
	engine := newTestEngine(t)
	verdict, err := engine.HandleStart(context.Background(), StartEvent{
		CallID: "call-2", Trunk: "demo", Caller: "+12025550101", Called: "100",
		SourceIP: "203.0.113.21", UserAgent: "Generic Softphone", VerStat: "TN-Validation-Passed",
	})
	if err != nil {
		t.Fatalf("HandleStart: %v", err)
	}
	if verdict.AlertLevel != LevelLow {
		t.Fatalf("AlertLevel = %q, want %q", verdict.AlertLevel, LevelLow)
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
	if verdict.AlertLevel != LevelMedium {
		t.Fatalf("AlertLevel = %q, want %q", verdict.AlertLevel, LevelMedium)
	}
	if verdict.Checks["user_agent"] != "match" {
		t.Fatalf("user_agent check = %q, want match", verdict.Checks["user_agent"])
	}
}

func TestEngineHandleEndAddsAbnormalDurationAndRaisesAlertLevel(t *testing.T) {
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
	if verdict.AlertLevel != LevelMedium {
		t.Fatalf("AlertLevel = %q, want %q", verdict.AlertLevel, LevelMedium)
	}
	found := false
	for _, finding := range verdict.Findings {
		found = found || finding.Code == "ABNORMAL_DURATION"
	}
	if !found {
		t.Fatalf("Findings = %+v, want ABNORMAL_DURATION", verdict.Findings)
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
