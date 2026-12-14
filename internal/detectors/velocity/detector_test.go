package velocity

import (
	"context"
	"crypto/rand"
	"net/netip"
	"os"
	"testing"

	"calltelemetry/internal/evaluation"
	"github.com/redis/go-redis/v9"
)

func velocityInput(policy *evaluation.Policy, caller, transaction string) evaluation.CheckInput {
	return evaluation.CheckInput{
		Scope:          evaluation.Scope{Tenant: "test", Trunk: rand.Text()},
		Policy:         policy,
		TransactionKey: transaction,
		Observation: evaluation.Request{
			Function: evaluation.Admission,
			Ingress:  evaluation.Ingress{SourceIP: netip.MustParseAddr("192.0.2.10"), Transport: "udp"},
			SIP:      &evaluation.SIP{ClaimedANIE164: caller},
		},
	}
}

var peers = []evaluation.Peer{{Network: netip.MustParsePrefix("192.0.2.0/24"), Transport: "udp"}}

// The detector must not touch Redis when velocity is off, when the peer is not
// authorized (to avoid counting spoofed traffic), or when Redis is missing.
func TestVelocitySkipsWithoutPolicyPeerOrStore(t *testing.T) {
	limits := &evaluation.VelocityPolicy{Caller10sLimit: 1, Caller60sLimit: 1, Peer60sLimit: 1}
	for _, test := range []struct {
		name   string
		policy *evaluation.Policy
		status evaluation.CheckStatus
		code   string
	}{
		{"disabled", &evaluation.Policy{Peers: peers}, evaluation.NotApplicable, "VELOCITY_DISABLED"},
		{"unauthorized peer", &evaluation.Policy{Velocity: limits}, evaluation.NotApplicable, "VELOCITY_PEER_UNAUTHORIZED"},
		{"no Redis client", &evaluation.Policy{Peers: peers, Velocity: limits}, evaluation.Unavailable, "VELOCITY_STORE_UNAVAILABLE"},
	} {
		t.Run(test.name, func(t *testing.T) {
			result := Detector{}.Evaluate(context.Background(), velocityInput(test.policy, "+12025550123", "tx"))
			if result.Status != test.status || result.Findings[0].Code != test.code {
				t.Fatalf("got %q %+v, want %q %s", result.Status, result.Findings, test.status, test.code)
			}
		})
	}
}

// Integration: needs CALLTELEMETRY_TEST_REDIS_URL. Counts distinct
// transactions, replays the same transaction idempotently, and flags the
// caller once its 10-second limit is reached.
func TestVelocityCountsAgainstRedis(t *testing.T) {
	url := os.Getenv("CALLTELEMETRY_TEST_REDIS_URL")
	if url == "" {
		t.Skip("set CALLTELEMETRY_TEST_REDIS_URL to run the Redis velocity test")
	}
	options, err := redis.ParseURL(url)
	if err != nil {
		t.Fatal(err)
	}
	client := redis.NewClient(options)
	defer client.Close()
	policy := &evaluation.Policy{Peers: peers, Velocity: &evaluation.VelocityPolicy{Caller10sLimit: 2, Caller60sLimit: 10, Peer60sLimit: 10}}
	caller := "+12025550199"
	base := velocityInput(policy, caller, "")
	detector := Detector{Client: client}

	first := base
	first.TransactionKey = rand.Text()
	if result := detector.Evaluate(context.Background(), first); result.Status != evaluation.Clear || *result.Velocity.Caller10s != 1 {
		t.Fatalf("first call: %q %+v", result.Status, result.Velocity)
	}
	if result := detector.Evaluate(context.Background(), first); *result.Velocity.Caller10s != 1 {
		t.Fatalf("replaying a transaction counted it twice: %+v", result.Velocity)
	}
	second := base
	second.TransactionKey = rand.Text()
	result := detector.Evaluate(context.Background(), second)
	if result.Status != evaluation.Match || result.Findings[0].Code != "CLAIMED_CALLER_RATE_HIGH" {
		t.Fatalf("second call: %q %+v, want CLAIMED_CALLER_RATE_HIGH", result.Status, result.Findings)
	}
}
