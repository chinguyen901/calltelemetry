package telemetrybackend

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"calltelemetry/internal/telemetrybackend/ratelimit"
	"github.com/redis/go-redis/v9"
)

func findingCodes(verdict Verdict) []string {
	var codes []string
	for _, finding := range verdict.Findings {
		codes = append(codes, finding.Code)
	}
	return codes
}

// hangingRedis accepts connections and never answers, like a Redis server
// that is overloaded or behind a dropped network path.
func hangingRedis(t *testing.T) *redis.Client {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var held []net.Conn
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			held = append(held, conn)
		}
	}()
	client := ratelimit.NewClient(listener.Addr().String()) // the production options
	t.Cleanup(func() {
		client.Close()
		listener.Close()
		for _, conn := range held {
			conn.Close()
		}
	})
	return client
}

// F1: a stuck dependency cannot delay the decision. Both Redis checks time
// out on their own timeout, every other check still reports, the gap is
// shown as CHECK_INCOMPLETE (0 points), and the decision comes from the
// checks that did finish.
func TestStartChecksTimeOutWithoutDelayingDecision(t *testing.T) {
	engine := newTestEngine(t)
	client := hangingRedis(t)
	engine.Limiter = ratelimit.Limiter{Client: client, WindowMillis: 60_000, CallerLimit: 10, IPLimit: 30}
	engine.Instances = ratelimit.InstanceGuard{Client: client, WindowMillis: 60_000, DistinctCallerLimit: 3}
	engine.Timeouts = Timeouts{Budget: 300 * time.Millisecond, Default: 40 * time.Millisecond}

	started := time.Now()
	verdict, err := engine.HandleStart(context.Background(), StartEvent{
		CallID: "call-timeout", Trunk: "demo", Caller: "+19995550000", Called: "100", SourceIP: "203.0.113.20",
		VerStat: "TN-Validation-Passed", SipInstance: "<urn:uuid:1>",
	})
	elapsed := time.Since(started)
	if err != nil {
		t.Fatal(err)
	}
	if elapsed > 200*time.Millisecond {
		t.Fatalf("decision took %v with 40ms check timeouts", elapsed)
	}
	if verdict.Checks[CheckCallRate] != "timeout" || verdict.Checks[CheckDeviceInstance] != "timeout" {
		t.Fatalf("checks %v, want both Redis checks timed out", verdict.Checks)
	}
	if verdict.Checks[CheckNumberBlacklist] != "match" || verdict.Decision != DecisionWarning {
		t.Fatalf("checks %v decision %s, want the blacklist match to still decide", verdict.Checks, verdict.Decision)
	}
	if got := findingCodes(verdict); !slices.Equal(got, []string{"NUMBER_BLACKLIST_MATCH", "CHECK_INCOMPLETE", "CHECK_INCOMPLETE"}) {
		t.Fatalf("findings %v", got)
	}
	if verdict.Score != 100 || verdict.EvaluationMS > 200 {
		t.Fatalf("score %d evaluation %dms", verdict.Score, verdict.EvaluationMS)
	}
}

// A per-check override gives one check more time than the default.
func TestStartChecksPerCheckTimeoutOverride(t *testing.T) {
	engine := newTestEngine(t)
	client := hangingRedis(t)
	engine.Limiter = ratelimit.Limiter{Client: client, WindowMillis: 60_000}
	engine.Timeouts = Timeouts{Budget: 300 * time.Millisecond, Default: 20 * time.Millisecond,
		PerCheck: map[string]time.Duration{CheckCallRate: 120 * time.Millisecond}}
	started := time.Now()
	verdict, _ := engine.HandleStart(context.Background(), StartEvent{CallID: "c", Trunk: "demo", Caller: "+84901234567", SourceIP: "203.0.113.20"})
	if elapsed := time.Since(started); elapsed < 100*time.Millisecond || verdict.Checks[CheckCallRate] != "timeout" {
		t.Fatalf("call_rate %q after %v, want a timeout after its own 120ms", verdict.Checks[CheckCallRate], elapsed)
	}
}

// Every start-of-call check reports a status, including the new Via check.
func TestStartChecksReportEveryCheck(t *testing.T) {
	verdict, err := newTestEngine(t).HandleStart(context.Background(), StartEvent{
		CallID: "call-all", Trunk: "demo", Caller: "+84901234567", SourceIP: "203.0.113.20",
		Via: []string{"SIP/2.0/UDP 203.0.113.20:5060;branch=z9hG4bK1"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range CheckNames {
		if verdict.Checks[name] == "" {
			t.Errorf("check %s has no status", name)
		}
	}
	if verdict.Checks[CheckVia] != "clear" {
		t.Errorf("via = %q, want clear for one hop matching the source", verdict.Checks[CheckVia])
	}
}

func TestViaCheckInEngine(t *testing.T) {
	engine := newTestEngine(t)
	if err := engine.Blacklist.AddNetwork(netip.MustParsePrefix("198.51.100.0/24"), "relay abuse"); err != nil {
		t.Fatal(err)
	}
	for _, test := range []struct {
		name   string
		via    []string
		status string
		codes  []string
	}{
		{"no Via headers", nil, "not_applicable", nil},
		{"newest hop is another public IP", []string{"SIP/2.0/UDP 192.0.2.77;branch=z9hG4bK1"}, "match", []string{"VIA_SOURCE_MISMATCH"}},
		{"an older hop is blacklisted", []string{"SIP/2.0/UDP 203.0.113.20;branch=z9hG4bK1", "SIP/2.0/UDP 198.51.100.9;branch=z9hG4bK2"}, "match", []string{"VIA_HOP_BLACKLIST_MATCH"}},
		{"malformed hop", []string{"SIP/2.0/UDP 203.0.113.20"}, "match", []string{"VIA_MALFORMED"}},
	} {
		t.Run(test.name, func(t *testing.T) {
			verdict, err := engine.HandleStart(context.Background(), StartEvent{
				CallID: "via-" + strings.ReplaceAll(test.name, " ", "-"), Trunk: "demo", Caller: "+84901234567", SourceIP: "203.0.113.20",
				VerStat: "TN-Validation-Passed", Via: test.via,
			})
			if err != nil {
				t.Fatal(err)
			}
			if verdict.Checks[CheckVia] != test.status || !slices.Equal(findingCodes(verdict), test.codes) {
				t.Fatalf("via %q findings %v, want %q %v", verdict.Checks[CheckVia], findingCodes(verdict), test.status, test.codes)
			}
		})
	}
}
