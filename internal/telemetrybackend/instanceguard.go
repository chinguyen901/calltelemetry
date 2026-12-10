package telemetrybackend

import (
	"context"
	"time"

	"github.com/redis/go-redis/v9"
)

// InstanceGuard flags a device (identified by its SIP +sip.instance value)
// that places calls using many distinct claimed caller numbers within a
// sliding window — one box, many spoofed caller IDs. It reuses the exact
// same ratelimit.lua script as RateLimiter: that script counts distinct ZSET
// members seen in the window, and calling it with member = caller number
// (instead of RateLimiter's member = call_id) turns "count of calls" into
// "count of distinct caller numbers" for free.
type InstanceGuard struct {
	Client              *redis.Client
	WindowMillis        int64
	DistinctCallerLimit int
}

// Count reports how many distinct caller numbers (including this one) were
// seen from this SIP instance within the window.
func (g InstanceGuard) Count(ctx context.Context, instance, caller string) (int64, error) {
	if g.Client == nil {
		return 0, errRateLimitUnavailable
	}
	if instance == "" || caller == "" {
		return 0, nil
	}
	key := "calltelemetry:agent:instance:" + digest(instance)
	now := time.Now().UnixMilli()
	reply, err := g.Client.Eval(ctx, ratelimitScript, []string{key}, now, g.WindowMillis, caller).Int64Slice()
	if err != nil {
		return 0, err
	}
	return reply[0], nil
}
