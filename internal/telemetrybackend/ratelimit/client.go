package ratelimit

import (
	"time"

	"github.com/redis/go-redis/v9"
)

// NewClient connects to the Redis server shared by Limiter and InstanceGuard.
// ContextTimeoutEnabled makes every command stop at its context deadline, so
// the per-check timeout set by the engine actually ends a slow Redis call
// rather than waiting for the socket read timeout below, which is only a
// backstop.
func NewClient(address string) *redis.Client {
	return redis.NewClient(&redis.Options{
		Addr: address, DialTimeout: 200 * time.Millisecond,
		ReadTimeout: 200 * time.Millisecond, WriteTimeout: 200 * time.Millisecond,
		PoolSize: 16, PoolTimeout: 100 * time.Millisecond,
		ContextTimeoutEnabled: true,
	})
}
