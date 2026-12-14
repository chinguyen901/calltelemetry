package telemetrybackend

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"calltelemetry/internal/telemetrybackend/modes"
	"calltelemetry/internal/telemetrybackend/ratelimit"
)

func setMode(t *testing.T, engine *Engine, check string, mode modes.Mode) {
	t.Helper()
	if err := engine.Modes.Set(context.Background(), check, mode); err != nil {
		t.Fatal(err)
	}
}

// A blacklisted caller with a passing verstat: 100 points when enforced.
var blacklistedCall = StartEvent{
	CallID: "call-modes", Trunk: "demo", Caller: "+19995550000", Called: "100",
	SourceIP: "203.0.113.30", VerStat: "TN-Validation-Passed",
}

// F2: an off check does no work at all. The blacklisted number is not looked
// up, and the call-rate check never reaches Redis (which here would hang).
func TestCheckModeOffSkipsTheCheck(t *testing.T) {
	engine := newTestEngine(t)
	client := hangingRedis(t)
	engine.Limiter = ratelimit.Limiter{Client: client, WindowMillis: 60_000, CallerLimit: 10, IPLimit: 30}
	engine.Instances = ratelimit.InstanceGuard{Client: client, WindowMillis: 60_000, DistinctCallerLimit: 3}
	// Long enough that any Redis call would be unmistakable, even on a busy machine.
	engine.Timeouts = Timeouts{Budget: 5 * time.Second, Default: 5 * time.Second}
	setMode(t, engine, CheckNumberBlacklist, modes.Off)
	setMode(t, engine, CheckCallRate, modes.Off)
	setMode(t, engine, CheckDeviceInstance, modes.Off)

	started := time.Now()
	event := blacklistedCall
	event.SipInstance = "<urn:uuid:1>"
	verdict, err := engine.HandleStart(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed := time.Since(started); elapsed > time.Second {
		t.Fatalf("off Redis checks still waited %v", elapsed)
	}
	for _, name := range []string{CheckNumberBlacklist, CheckCallRate, CheckDeviceInstance} {
		if verdict.Checks[name] != "off" {
			t.Fatalf("checks %v, want %s off", verdict.Checks, name)
		}
	}
	if len(verdict.Checks) != len(CheckNames) || verdict.Checks[CheckIPBlacklist] != "clear" {
		t.Fatalf("checks %v, want every other check to still run", verdict.Checks)
	}
	if len(verdict.Findings) != 0 || verdict.Decision != DecisionAllow || verdict.MonitorDecision != "" {
		t.Fatalf("verdict %+v, want no findings and allow", verdict)
	}

	for _, name := range CheckNames {
		setMode(t, engine, name, modes.Off)
	}
	event.CallID = "call-all-off"
	if verdict, err = engine.HandleStart(context.Background(), event); err != nil || verdict.Decision != DecisionAllow {
		t.Fatalf("all checks off: %+v, %v", verdict, err)
	}
}

// F2: a monitored check runs and is recorded, but scores nothing. The verdict
// also carries what the call would have scored with the check enforced.
func TestCheckModeMonitorRecordsWithoutScoring(t *testing.T) {
	engine := newTestEngine(t)
	setMode(t, engine, CheckNumberBlacklist, modes.Monitor)
	verdict, err := engine.HandleStart(context.Background(), blacklistedCall)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Checks[CheckNumberBlacklist] != "match" || len(verdict.Findings) != 1 ||
		verdict.Findings[0] != (Finding{Code: "NUMBER_BLACKLIST_MATCH", Detail: "confirmed-fraud", Mode: modes.Monitor}) {
		t.Fatalf("verdict %+v, want one monitored blacklist finding", verdict)
	}
	if verdict.Score != 0 || verdict.Decision != DecisionAllow {
		t.Fatalf("score %d decision %s, want a monitored finding to score nothing", verdict.Score, verdict.Decision)
	}
	if verdict.MonitorScore != 100 || verdict.MonitorDecision != DecisionWarning {
		t.Fatalf("monitor score %d decision %s, want 100 warning", verdict.MonitorScore, verdict.MonitorDecision)
	}
	details := analysisDetails(verdict)
	if details["monitor_decision"] != DecisionWarning || details["monitor_score"] != 100 {
		t.Fatalf("analysis %v, want the monitor result reported to the dashboard", details)
	}

	// Enforced again on the next call, with no restart.
	setMode(t, engine, CheckNumberBlacklist, modes.Enforce)
	event := blacklistedCall
	event.CallID = "call-enforced"
	if verdict, err = engine.HandleStart(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	if verdict.Score != 100 || verdict.Decision != DecisionWarning || verdict.Findings[0].Mode != "" || verdict.MonitorDecision != "" {
		t.Fatalf("verdict %+v, want the enforced finding to score as before", verdict)
	}
	raw, _ := json.Marshal(verdict.Findings[0])
	if strings.Contains(string(raw), "mode") {
		t.Fatalf("an enforced finding must keep its old JSON shape: %s", raw)
	}
}

// F2: the call-end duration check has a mode too.
func TestCheckModeDuration(t *testing.T) {
	engine := newTestEngine(t)
	clean := StartEvent{CallID: "call-d", Trunk: "demo", Caller: "+12025550199", Called: "100",
		SourceIP: "203.0.113.31", VerStat: "TN-Validation-Passed"}
	for _, step := range []struct {
		mode   modes.Mode
		status string
		score  int
		shadow int
	}{
		{modes.Enforce, "match", 10, 0},
		{modes.Monitor, "match", 0, 10},
		{modes.Off, "off", 0, 0},
	} {
		setMode(t, engine, CheckDuration, step.mode)
		if _, err := engine.HandleStart(context.Background(), clean); err != nil {
			t.Fatal(err)
		}
		verdict, err := engine.HandleEnd(context.Background(), EndEvent{CallID: clean.CallID, DurationSec: 0.3})
		if err != nil {
			t.Fatal(err)
		}
		if verdict.Checks[CheckDuration] != step.status || verdict.Score != step.score || verdict.MonitorScore != step.shadow {
			t.Fatalf("%s: checks %v score %d monitor %d", step.mode, verdict.Checks, verdict.Score, verdict.MonitorScore)
		}
	}
	setMode(t, engine, CheckDuration, modes.Enforce)
	if _, err := engine.HandleStart(context.Background(), clean); err != nil {
		t.Fatal(err)
	}
	if verdict, _ := engine.HandleEnd(context.Background(), EndEvent{CallID: clean.CallID, DurationSec: 30}); verdict.Checks[CheckDuration] != "clear" {
		t.Fatalf("a normal call's duration check = %q, want clear", verdict.Checks[CheckDuration])
	}
}

type brokenModeStore struct{ *modes.FileStore }

func (brokenModeStore) SaveMode(context.Context, string, modes.Mode) error {
	return errors.New("database down")
}

func TestCheckModeAPI(t *testing.T) {
	engine := newTestEngine(t)
	call := func(method, target, contentType, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, target, strings.NewReader(body))
		request.Header.Set("Content-Type", contentType)
		response := httptest.NewRecorder()
		engine.Handler().ServeHTTP(response, request)
		return response
	}
	const jsonType = "application/json"

	response := call(http.MethodGet, "/v1/check-modes", jsonType, "")
	var listed struct{ Checks []modes.State }
	if err := json.Unmarshal(response.Body.Bytes(), &listed); err != nil || response.Code != http.StatusOK {
		t.Fatalf("GET = %d %s", response.Code, response.Body)
	}
	if len(listed.Checks) != len(ModeCheckNames) || listed.Checks[len(listed.Checks)-1].Check != CheckDuration ||
		listed.Checks[0].Mode != modes.Enforce {
		t.Fatalf("listed %+v, want every check, enforced", listed.Checks)
	}

	for _, step := range []struct {
		target, contentType, body string
		status                    int
	}{
		{"/v1/check-modes/via", jsonType, `{"mode":"monitor"}`, http.StatusOK},
		{"/v1/check-modes/via", jsonType, `{"mode":"shadow"}`, http.StatusBadRequest},
		{"/v1/check-modes/via", jsonType, `{"mode":"off","extra":1}`, http.StatusBadRequest},
		{"/v1/check-modes/no_such_check", jsonType, `{"mode":"off"}`, http.StatusNotFound},
		{"/v1/check-modes/via", "text/plain", `{"mode":"off"}`, http.StatusUnsupportedMediaType},
	} {
		if response := call(http.MethodPut, step.target, step.contentType, step.body); response.Code != step.status {
			t.Fatalf("PUT %s %s = %d %s, want %d", step.target, step.body, response.Code, response.Body, step.status)
		}
	}
	if engine.Modes.Mode(CheckVia) != modes.Monitor {
		t.Fatalf("via = %s, want only the valid request applied", engine.Modes.Mode(CheckVia))
	}

	registry, err := modes.NewRegistry(context.Background(), ModeCheckNames, nil, brokenModeStore{modes.NewFileStore("")})
	if err != nil {
		t.Fatal(err)
	}
	engine.Modes = registry
	if response := call(http.MethodPut, "/v1/check-modes/via", jsonType, `{"mode":"off"}`); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unsaved change = %d, want 503", response.Code)
	}
	if engine.Modes.Mode(CheckVia) != modes.Enforce {
		t.Fatal("a change that was not saved must not apply")
	}
}
