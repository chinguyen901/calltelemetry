package telemetrybackend

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"calltelemetry/internal/telemetrybackend/modes"
	"calltelemetry/internal/telemetrybackend/ratelimit"
)

func memoryEngine(t *testing.T) *Engine {
	t.Helper()
	engine := newTestEngine(t)
	engine.Counter = &ratelimit.MemoryCounter{}
	engine.CountryCode = "84"
	return engine
}

func startCall(t *testing.T, engine *Engine, event StartEvent) Verdict {
	t.Helper()
	if event.Trunk == "" {
		event.Trunk = "demo"
	}
	if event.VerStat == "" {
		event.VerStat = "TN-Validation-Passed"
	}
	verdict, err := engine.HandleStart(context.Background(), event)
	if err != nil {
		t.Fatal(err)
	}
	return verdict
}

func findingByCode(verdict Verdict, code string) (Finding, bool) {
	for _, finding := range verdict.Findings {
		if finding.Code == code {
			return finding, true
		}
	}
	return Finding{}, false
}

// F3: with no rules configured, the three default rules behave exactly like
// the fixed checks they replace, now also without Redis.
func TestDefaultRateRulesKeepTheOldChecks(t *testing.T) {
	engine := memoryEngine(t)
	var verdict Verdict
	for call := 1; call <= 11; call++ {
		verdict = startCall(t, engine, StartEvent{CallID: "burst-" + strconv.Itoa(call), Caller: "+84909000001", SourceIP: "192.0.2.50"})
	}
	finding, ok := findingByCode(verdict, "CALLER_RATE_HIGH")
	if !ok || finding.Points != 20 || verdict.Checks[CheckCallRate] != "match" {
		t.Fatalf("11th call from one number: %+v", verdict)
	}
	if finding.Detail != "Calls from one number: 11 in 60s, limit 10" {
		t.Fatalf("detail = %q", finding.Detail)
	}
	for index, caller := range []string{"+84909000011", "+84909000012", "+84909000013", "+84909000014"} {
		verdict = startCall(t, engine, StartEvent{CallID: "device-" + strconv.Itoa(index), Caller: caller,
			SourceIP: "192.0.2.51", SipInstance: "<urn:uuid:device>"})
	}
	if finding, ok := findingByCode(verdict, "INSTANCE_MULTIPLE_CALLERS"); !ok || finding.Points != 25 {
		t.Fatalf("4th number from one device: %+v", verdict.Findings)
	}
}

// F3: an operator's rules apply to the next call. Numbers are counted in
// their international form, and a monitored rule scores nothing.
func TestCustomRateRules(t *testing.T) {
	engine := memoryEngine(t)
	if _, err := engine.RateRules.Replace(context.Background(), []ratelimit.Rule{
		{Code: "WANGIRI_SCAN", Name: "Numbers dialled by one caller", Dimension: ratelimit.FieldCaller,
			Distinct: ratelimit.FieldCalled, WindowSeconds: 300, Threshold: 1, Points: 35},
		{Code: "CALLED_FLOOD", Dimension: ratelimit.FieldCalled, WindowSeconds: 60, Threshold: 1, Points: 50, Mode: modes.Monitor},
	}); err != nil {
		t.Fatal(err)
	}
	first := startCall(t, engine, StartEvent{CallID: "w1", Caller: "0909000002", Called: "0281234567", SourceIP: "192.0.2.60"})
	if first.Checks[CheckCallRate] != "clear" {
		t.Fatalf("first call: %v", first.Checks)
	}
	second := startCall(t, engine, StartEvent{CallID: "w2", Caller: "+84 909 000 002", Called: "+84281234567", SourceIP: "192.0.2.61"})
	if _, ok := findingByCode(second, "WANGIRI_SCAN"); ok {
		t.Fatal("0281234567 and +84281234567 are one number, not two")
	}
	flood, ok := findingByCode(second, "CALLED_FLOOD")
	if !ok || flood.Mode != modes.Monitor || second.Score != 0 || second.MonitorScore != 50 {
		t.Fatalf("monitored rule: %+v", second)
	}
	third := startCall(t, engine, StartEvent{CallID: "w3", Caller: "0909000002", Called: "0287654321", SourceIP: "192.0.2.62"})
	if scan, ok := findingByCode(third, "WANGIRI_SCAN"); !ok || scan.Points != 35 || third.Score != 35 {
		t.Fatalf("second distinct number dialled: %+v", third)
	}
	if _, ok := findingByCode(third, "CALLER_RATE_HIGH"); ok {
		t.Fatal("the saved list replaces the default rules")
	}
	// A call without a caller or called number has nothing to count.
	if verdict := startCall(t, engine, StartEvent{CallID: "w4", SourceIP: "192.0.2.63"}); verdict.Checks[CheckCallRate] != "not_applicable" {
		t.Fatalf("nothing to count: %v", verdict.Checks)
	}
}

type brokenRuleStore struct{ *ratelimit.FileStore }

func (brokenRuleStore) SaveRules(context.Context, []ratelimit.Rule) error {
	return errors.New("database down")
}

func TestRateRuleAPI(t *testing.T) {
	engine := memoryEngine(t)
	call := func(method, body string) (*httptest.ResponseRecorder, rateRulesView) {
		request := httptest.NewRequest(method, "/v1/rate-rules", strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		engine.Handler().ServeHTTP(response, request)
		var view rateRulesView
		_ = json.Unmarshal(response.Body.Bytes(), &view)
		return response, view
	}
	response, view := call(http.MethodGet, "")
	if response.Code != http.StatusOK || view.Saved || len(view.Rules) != 3 || len(view.Defaults) != 3 ||
		view.Counter != "memory" || len(view.Dimensions) != 5 || len(view.DistinctFields) != 3 {
		t.Fatalf("GET = %d %+v", response.Code, view)
	}
	valid := `{"rules":[{"code":"CALLS_PER_IP","dimension":"source_ip","window_seconds":10,"threshold":3,"points":15}]}`
	for _, step := range []struct {
		body   string
		status int
	}{
		{`{"rules":[{"code":"bad"}]}`, http.StatusBadRequest},
		{`{"rules":[{"code":"NUMBER_BLACKLIST_MATCH","dimension":"caller","window_seconds":10,"threshold":3}]}`, http.StatusBadRequest},
		{`{}`, http.StatusBadRequest},
		{`{"rules":[],"extra":1}`, http.StatusBadRequest},
		{valid, http.StatusOK},
	} {
		if response, _ := call(http.MethodPut, step.body); response.Code != step.status {
			t.Fatalf("PUT %s = %d %s, want %d", step.body, response.Code, response.Body, step.status)
		}
	}
	if _, view := call(http.MethodGet, ""); !view.Saved || len(view.Rules) != 1 || view.Rules[0].Mode != modes.Enforce ||
		view.Rules[0].Name != "calls per source IP" {
		t.Fatalf("after PUT: %+v", view)
	}
	if response, view := call(http.MethodDelete, ""); response.Code != http.StatusOK || view.Saved || len(view.Rules) != 3 {
		t.Fatalf("DELETE = %d %+v", response.Code, view)
	}

	set, err := ratelimit.NewRuleSet(context.Background(), DefaultRateRules(), brokenRuleStore{ratelimit.NewFileStore("")}, ReservedCode)
	if err != nil {
		t.Fatal(err)
	}
	engine.RateRules = set
	if response, _ := call(http.MethodPut, valid); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unsaved change = %d, want 503", response.Code)
	}
	if rules, _ := engine.RateRules.Rules(); len(rules) != 3 {
		t.Fatal("a change that was not saved must not apply")
	}
}

// F3 settings: the old limits still build the default rules; rate_rules
// replaces them; the counter follows redis_address unless chosen.
func TestLoadConfigRateRules(t *testing.T) {
	config, err := LoadConfig(writeConfig(t, `{"rate_limit":{"caller_limit":5},"instance_fraud":{"distinct_caller_limit":2}}`))
	if err != nil {
		t.Fatal(err)
	}
	rules := config.RateRuleDefaults()
	if len(rules) != 3 || rules[0].Threshold != 5 || rules[1].Threshold != 30 || rules[2].Threshold != 2 {
		t.Fatalf("legacy rules = %+v", rules)
	}
	if config.RateLimit.Counter != "memory" || !strings.HasSuffix(config.RateLimit.RulesFile, "rate-rules.json") {
		t.Fatalf("rate limit = %+v", config.RateLimit)
	}
	config, err = LoadConfig(writeConfig(t, `{"redis_address":"127.0.0.1:6379",
		"rate_rules":[{"code":"CALLS_PER_CALLER","dimension":"caller","window_seconds":30,"threshold":4,"points":10,"mode":"monitor"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if rules := config.RateRuleDefaults(); len(rules) != 1 || rules[0].Mode != modes.Monitor || config.RateLimit.Counter != "redis" {
		t.Fatalf("rate_rules = %+v, counter %s", rules, config.RateLimit.Counter)
	}
	if config, err = LoadConfig(writeConfig(t, `{"rate_rules":[]}`)); err != nil || len(config.RateRuleDefaults()) != 0 {
		t.Fatalf("an empty rate_rules means no rules: %v", err)
	}
	for _, bad := range []string{
		`{"rate_limit":{"caller_limit":5},"rate_rules":[]}`,
		`{"rate_rules":[{"code":"x","dimension":"caller","window_seconds":30,"threshold":4}]}`,
		`{"rate_rules":[{"code":"VIA_MALFORMED","dimension":"caller","window_seconds":30,"threshold":4}]}`,
		`{"rate_limit":{"counter":"redis"}}`,
		`{"rate_limit":{"counter":"disk"}}`,
		`{"rate_limit":{"max_memory_keys":10}}`,
	} {
		if _, err := LoadConfig(writeConfig(t, bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	_, err = LoadConfig(writeConfig(t, `{"checks":{"modes":{"device_instance":"off"}}}`))
	if err == nil || !strings.Contains(err.Error(), "INSTANCE_MULTIPLE_CALLERS") {
		t.Fatalf("device_instance in checks.modes: %v, want a pointer to the rule that replaced it", err)
	}
}
