package ratelimit

import (
	"context"
	"crypto/rand"
	"os"
	"testing"

	"github.com/redis/go-redis/v9"
)

// Without Redis the counters report an error (so the caller marks the check
// unavailable) instead of pretending the count is zero.
func TestWithoutRedis(t *testing.T) {
	if _, _, err := (Limiter{}).Counts(context.Background(), "+84901234567", "192.0.2.1", "c1"); err == nil {
		t.Fatal("Limiter without a client returned no error")
	}
	if _, err := (InstanceGuard{}).Count(context.Background(), "urn:uuid:1", "+84901234567"); err == nil {
		t.Fatal("InstanceGuard without a client returned no error")
	}
	if state := (Limiter{}).Ping(context.Background()); state != "not_configured" {
		t.Fatalf("Ping() = %q, want not_configured", state)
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

// Integration: the caller and IP counters are independent, and the same
// Call-ID reported twice is counted once.
func TestLimiterCountsAgainstRedis(t *testing.T) {
	limiter := Limiter{Client: redisClient(t), WindowMillis: 60_000}
	ctx := context.Background()
	caller, ip := "+84"+rand.Text()[:9], "198.51.100."+rand.Text()[:3]
	if state := limiter.Ping(ctx); state != "ready" {
		t.Fatalf("Ping() = %q", state)
	}
	limiter.Counts(ctx, caller, ip, "call-1")
	callerCount, ipCount, err := limiter.Counts(ctx, caller, ip, "call-1")
	if err != nil || callerCount != 1 || ipCount != 1 {
		t.Fatalf("duplicate Call-ID counted: %d %d %v", callerCount, ipCount, err)
	}
	callerCount, ipCount, _ = limiter.Counts(ctx, "", ip, "call-2")
	if callerCount != 0 || ipCount != 2 {
		t.Fatalf("IP-only report: caller %d ip %d, want 0 and 2", callerCount, ipCount)
	}
}

// Integration: one device presenting many caller numbers is counted by
// distinct number, not by call.
func TestInstanceGuardCountsDistinctCallers(t *testing.T) {
	guard := InstanceGuard{Client: redisClient(t), WindowMillis: 60_000}
	ctx := context.Background()
	instance := "urn:uuid:" + rand.Text()
	for _, caller := range []string{"+84901000001", "+84901000001", "+84901000002"} {
		guard.Count(ctx, instance, caller)
	}
	count, err := guard.Count(ctx, instance, "+84901000003")
	if err != nil || count != 3 {
		t.Fatalf("Count() = %d, %v, want 3 distinct callers", count, err)
	}
}
