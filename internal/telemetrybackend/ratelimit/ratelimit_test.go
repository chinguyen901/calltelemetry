package ratelimit

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"calltelemetry/internal/telemetrybackend/modes"
	"github.com/redis/go-redis/v9"
)

var (
	start = time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC)
	ctx   = context.Background()
)

func rule(code, dimension, distinct string, window, threshold int) Rule {
	return Rule{Code: code, Dimension: dimension, Distinct: distinct, WindowSeconds: window, Threshold: threshold, Points: 10}
}

func TestValidate(t *testing.T) {
	rules, err := Validate([]Rule{rule("CALLS_PER_CALLER", FieldCaller, "", 60, 5)}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if rules[0].Mode != modes.Enforce || rules[0].Name != "calls per caller" {
		t.Fatalf("defaults not filled: %+v", rules[0])
	}
	reserved := func(code string) bool { return code == "NUMBER_BLACKLIST_MATCH" }
	tooMany := make([]Rule, MaxRules+1)
	for _, bad := range []struct {
		name  string
		rules []Rule
	}{
		{"lower-case code", []Rule{rule("calls", FieldCaller, "", 60, 5)}},
		{"unknown dimension", []Rule{rule("CALLS", "trunk", "", 60, 5)}},
		{"unknown distinct", []Rule{rule("CALLS", FieldCaller, FieldUserAgent, 60, 5)}},
		{"distinct same as dimension", []Rule{rule("CALLS", FieldCaller, FieldCaller, 60, 5)}},
		{"zero window", []Rule{rule("CALLS", FieldCaller, "", 0, 5)}},
		{"window over a day", []Rule{rule("CALLS", FieldCaller, "", 86_401, 5)}},
		{"zero threshold", []Rule{rule("CALLS", FieldCaller, "", 60, 0)}},
		{"points over 100", []Rule{{Code: "CALLS", Dimension: FieldCaller, WindowSeconds: 60, Threshold: 5, Points: 101}}},
		{"bad mode", []Rule{{Code: "CALLS", Dimension: FieldCaller, WindowSeconds: 60, Threshold: 5, Mode: "loud"}}},
		{"duplicate code", []Rule{rule("CALLS", FieldCaller, "", 60, 5), rule("CALLS", FieldSourceIP, "", 60, 5)}},
		{"reserved code", []Rule{rule("NUMBER_BLACKLIST_MATCH", FieldCaller, "", 60, 5)}},
		{"too many rules", tooMany},
	} {
		_, err := Validate(bad.rules, reserved)
		var invalid ValidationError
		if !errors.As(err, &invalid) {
			t.Errorf("%s: got %v, want a ValidationError", bad.name, err)
		}
	}
}

// The default rules keep the codes, points and limits of the checks they
// replace.
func TestLegacyRules(t *testing.T) {
	rules, err := Validate(LegacyRules(60, 10, 30, 120, 3), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string][3]int{"CALLER_RATE_HIGH": {60, 10, 20}, "SOURCE_IP_RATE_HIGH": {60, 30, 20}, "INSTANCE_MULTIPLE_CALLERS": {120, 3, 25}}
	for _, rule := range rules {
		if got := [3]int{rule.WindowSeconds, rule.Threshold, rule.Points}; got != want[rule.Code] {
			t.Errorf("%s = %v, want %v", rule.Code, got, want[rule.Code])
		}
	}
	if rules[2].Dimension != FieldSipInstance || rules[2].Distinct != FieldCaller {
		t.Fatalf("instance rule = %+v", rules[2])
	}
}

// The memory counter counts distinct members in a sliding window: the same
// member twice counts once, and members older than the window drop out.
func TestMemoryCounterSlidingWindow(t *testing.T) {
	counter := &MemoryCounter{}
	count := func(at time.Duration, member string) int64 {
		t.Helper()
		counts, err := counter.Count(ctx, start.Add(at), []Entry{{Key: "k", Window: 10 * time.Second, Member: member}})
		if err != nil {
			t.Fatal(err)
		}
		return counts[0]
	}
	for _, step := range []struct {
		at     time.Duration
		member string
		want   int64
	}{
		{0, "a", 1},
		{time.Second, "a", 1}, // same Call-ID reported twice
		{2 * time.Second, "b", 2},
		{10 * time.Second, "c", 3}, // a was refreshed at 1 s, so still inside (0 s, 10 s]
		{11 * time.Second, "d", 3}, // a (1 s) is now exactly on the edge and leaves
		{30 * time.Second, "e", 1}, // everything else expired
		{30 * time.Second, "e", 1},
	} {
		if got := count(step.at, step.member); got != step.want {
			t.Fatalf("at %v adding %s: count %d, want %d", step.at, step.member, got, step.want)
		}
	}
}

// Windows nobody counts in any more are swept, and a full counter refuses
// new windows instead of dropping live ones.
func TestMemoryCounterBounded(t *testing.T) {
	counter := &MemoryCounter{MaxKeys: 2}
	for _, key := range []string{"a", "b"} {
		if _, err := counter.Count(ctx, start, []Entry{{Key: key, Window: time.Second, Member: "m"}}); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := counter.Count(ctx, start, []Entry{{Key: "c", Window: time.Second, Member: "m"}}); !errors.Is(err, ErrCounterFull) {
		t.Fatalf("third live window: %v, want ErrCounterFull", err)
	}
	if _, err := counter.Count(ctx, start.Add(2*time.Second), []Entry{{Key: "c", Window: time.Second, Member: "m"}}); err != nil {
		t.Fatalf("after the first two expired: %v", err)
	}
	if counter.Keys() != 1 {
		t.Fatalf("expired windows kept: %d", counter.Keys())
	}
}

func TestEvaluate(t *testing.T) {
	rules, err := Validate([]Rule{
		rule("CALLS_PER_CALLER", FieldCaller, "", 60, 2),
		rule("CALLS_PER_CALLER_STRICT", FieldCaller, "", 60, 1), // shares the counter above
		rule("CALLERS_PER_IP", FieldSourceIP, FieldCaller, 60, 2),
		rule("CALLS_PER_DEVICE", FieldSipInstance, "", 60, 1),
		{Code: "OFF_RULE", Dimension: FieldCalled, WindowSeconds: 60, Threshold: 1, Mode: modes.Off},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	counter := &MemoryCounter{}
	evaluate := func(call Call) []string {
		t.Helper()
		matches, applied, err := Evaluate(ctx, counter, rules, call, start)
		if err != nil || !applied {
			t.Fatalf("Evaluate: %v, applied %v", err, applied)
		}
		var codes []string
		for _, match := range matches {
			codes = append(codes, match.Rule.Code)
		}
		return codes
	}
	call := Call{CallID: "1", Caller: "+84901", Called: "100", SourceIP: "192.0.2.1"}
	if got := evaluate(call); got != nil {
		t.Fatalf("first call matched %v", got)
	}
	call.CallID = "2"
	if got := strings.Join(evaluate(call), ","); got != "CALLS_PER_CALLER_STRICT" {
		t.Fatalf("second call matched %s", got)
	}
	call.CallID, call.Caller = "3", "+84902"
	evaluate(call)
	call.CallID, call.Caller = "4", "+84903"
	if got := strings.Join(evaluate(call), ","); got != "CALLERS_PER_IP" {
		t.Fatalf("third distinct caller from one IP matched %s", got)
	}
	if counter.Keys() != 4 {
		t.Fatalf("%d counters, want 4: the two caller rules share one, the off rule and the absent device have none", counter.Keys())
	}
	if _, applied, _ := Evaluate(ctx, counter, rules, Call{CallID: "5"}, start); applied {
		t.Fatal("a call with none of the counted fields should not apply")
	}
	if _, _, err := Evaluate(ctx, RedisCounter{}, rules, call, start); err == nil {
		t.Fatal("Redis without a client must report an error, not a zero count")
	}
}

func TestRuleSetAndFileStore(t *testing.T) {
	path := filepath.Join(t.TempDir(), "rate-rules.json")
	defaults := LegacyRules(60, 10, 30, 60, 3)
	set, err := NewRuleSet(ctx, defaults, NewFileStore(path), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rules, saved := set.Rules(); saved || len(rules) != 3 {
		t.Fatalf("fresh set: %d rules, saved %v", len(rules), saved)
	}
	if _, err := set.Replace(ctx, []Rule{rule("bad", FieldCaller, "", 60, 1)}); err == nil {
		t.Fatal("an invalid list must be refused")
	}
	if _, err := set.Replace(ctx, []Rule{rule("ONLY_RULE", FieldCaller, "", 60, 1)}); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewRuleSet(ctx, defaults, NewFileStore(path), nil)
	if err != nil {
		t.Fatal(err)
	}
	if rules, saved := restarted.Rules(); !saved || len(rules) != 1 || rules[0].Code != "ONLY_RULE" {
		t.Fatalf("after restart: %+v, saved %v", rules, saved)
	}
	if _, err := restarted.Replace(ctx, []Rule{}); err != nil {
		t.Fatal(err)
	}
	if rules, saved := restarted.Rules(); !saved || len(rules) != 0 {
		t.Fatal("an empty saved list must stay empty, not fall back to the defaults")
	}
	if err := restarted.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if rules, saved := restarted.Rules(); saved || len(rules) != 3 {
		t.Fatalf("after reset: %d rules, saved %v", len(rules), saved)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("reset must remove the saved file")
	}
	if err := os.WriteFile(path, []byte(`{"rules":[{"code":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRuleSet(ctx, defaults, NewFileStore(path), nil); err == nil {
		t.Fatal("an invalid saved list must stop the start-up")
	}
}

func redisClient(t *testing.T) *redis.Client {
	t.Helper()
	url := os.Getenv("CALLTELEMETRY_TEST_REDIS_URL")
	if url == "" {
		t.Skip("set CALLTELEMETRY_TEST_REDIS_URL to run the Redis rate-limit tests")
	}
	options, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	client := redis.NewClient(options)
	t.Cleanup(func() { client.Close() })
	return client
}

// Integration: the Redis counter gives the same answers as the memory
// counter, with each key in its own window, in one round trip.
func TestRedisCounterMatchesMemoryCounter(t *testing.T) {
	counter := RedisCounter{Client: redisClient(t)}
	if counter.State(ctx) != "ready" || (RedisCounter{}).State(ctx) != "not_configured" {
		t.Fatal("unexpected Redis state")
	}
	memory := &MemoryCounter{}
	prefix := "calltelemetry:test:" + rand.Text() + ":"
	now := time.Now()
	for _, step := range []struct {
		at      time.Duration
		members [2]string
	}{
		{0, [2]string{"a", "x"}},
		{time.Second, [2]string{"a", "y"}},
		{2 * time.Second, [2]string{"b", "z"}},
		{4 * time.Second, [2]string{"c", "x"}}, // the short window has dropped x and y by now
	} {
		entries := []Entry{
			{Key: prefix + "long", Window: time.Minute, Member: step.members[0]},
			{Key: prefix + "short", Window: 2 * time.Second, Member: step.members[1]},
		}
		got, err := counter.Count(ctx, now.Add(step.at), entries)
		if err != nil {
			t.Fatal(err)
		}
		want, _ := memory.Count(ctx, now.Add(step.at), entries)
		if len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
			t.Fatalf("at %v: redis %v, memory %v", step.at, got, want)
		}
	}
}
