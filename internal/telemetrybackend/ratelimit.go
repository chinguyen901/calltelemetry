package telemetrybackend

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"time"

	"github.com/redis/go-redis/v9"
)

//go:embed ratelimit.lua
var ratelimitScript string

// RateLimiter counts distinct calls from a caller number and from a source
// IP within a sliding window, mirroring the sorted-set technique in
// internal/detectors/velocity but simplified to two independent counters.
type RateLimiter struct {
	Client       *redis.Client
	WindowMillis int64
	CallerLimit  int
	IPLimit      int
}

// Counts reports how many distinct calls (including this one) were seen
// from the caller number and from the source IP within the window. Either
// identifier may be empty, in which case its counter is skipped and
// reported as zero.
func (r RateLimiter) Counts(ctx context.Context, caller, sourceIP, callID string) (callerCount, ipCount int64, err error) {
	if r.Client == nil {
		return 0, 0, errRateLimitUnavailable
	}
	keys := make([]string, 0, 2)
	trackCaller, trackIP := caller != "", sourceIP != ""
	if trackCaller {
		keys = append(keys, "calltelemetry:agent:caller:"+digest(caller))
	}
	if trackIP {
		keys = append(keys, "calltelemetry:agent:ip:"+digest(sourceIP))
	}
	if len(keys) == 0 {
		return 0, 0, nil
	}
	now := time.Now().UnixMilli()
	reply, err := r.Client.Eval(ctx, ratelimitScript, keys, now, r.WindowMillis, callID).Int64Slice()
	if err != nil {
		return 0, 0, err
	}
	index := 0
	if trackCaller {
		callerCount = reply[index]
		index++
	}
	if trackIP {
		ipCount = reply[index]
	}
	return callerCount, ipCount, nil
}

// Ping reports whether the Redis store backing this rate limiter (and
// InstanceGuard, which shares the same client) is reachable, for the
// backend's own health check.
func (r RateLimiter) Ping(ctx context.Context) string {
	if r.Client == nil {
		return "not_configured"
	}
	if err := r.Client.Ping(ctx).Err(); err != nil {
		return "unavailable"
	}
	return "ready"
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

type rateLimitError string

func (e rateLimitError) Error() string { return string(e) }

const errRateLimitUnavailable = rateLimitError("rate limit store is unavailable")
