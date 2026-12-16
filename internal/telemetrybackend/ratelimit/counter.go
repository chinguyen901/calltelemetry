package ratelimit

import (
	"context"
	_ "embed"
	"errors"
	"sync"
	"time"

	"github.com/redis/go-redis/v9"
)

// Entry adds Member to the sliding window under Key and asks how many
// distinct members the window now holds.
type Entry struct {
	Key    string
	Window time.Duration
	Member string
}

// Counter keeps the sliding windows rate rules count in.
type Counter interface {
	// Count records every entry at now and returns, in order, how many
	// distinct members each entry's window holds afterwards.
	Count(ctx context.Context, now time.Time, entries []Entry) ([]int64, error)
	// Kind is "redis" or "memory".
	Kind() string
	// State is "ready", "unavailable" or, for memory, "not_configured"
	// (there is no Redis to reach), for the backend's health check.
	State(ctx context.Context) string
}

//go:embed ratelimit.lua
var countScript string

// RedisCounter keeps the windows in Redis sorted sets, so several backend
// instances share them and they survive a restart.
type RedisCounter struct{ Client *redis.Client }

func (c RedisCounter) Kind() string { return "redis" }

func (c RedisCounter) Count(ctx context.Context, now time.Time, entries []Entry) ([]int64, error) {
	if c.Client == nil {
		return nil, errUnavailable
	}
	if len(entries) == 0 {
		return nil, nil
	}
	keys := make([]string, len(entries))
	args := make([]any, 0, 1+2*len(entries))
	args = append(args, now.UnixMilli())
	for index, entry := range entries {
		keys[index] = entry.Key
		args = append(args, entry.Window.Milliseconds(), entry.Member)
	}
	return c.Client.Eval(ctx, countScript, keys, args...).Int64Slice()
}

func (c RedisCounter) State(ctx context.Context) string {
	if c.Client == nil {
		return "not_configured"
	}
	if err := c.Client.Ping(ctx).Err(); err != nil {
		return "unavailable"
	}
	return "ready"
}

// DefaultMaxMemoryKeys bounds MemoryCounter when no limit is configured.
const DefaultMaxMemoryKeys = 200_000

// ErrCounterFull is returned when MemoryCounter holds MaxKeys live windows.
// The rules then report unavailable rather than evicting live counts.
var ErrCounterFull = errors.New("in-memory rate counter is full")

// MemoryCounter keeps the windows in this process: no Redis needed, but the
// counts are lost on restart and not shared between backend instances.
type MemoryCounter struct {
	// MaxKeys bounds the number of windows held at once; 0 means
	// DefaultMaxMemoryKeys.
	MaxKeys int

	mu        sync.Mutex
	windows   map[string]*window
	lastSweep time.Time
}

// window holds each member's latest time, plus every addition in time
// order so expired members leave in O(1) amortized time.
type window struct {
	span    time.Duration
	latest  map[string]time.Time
	order   []stamp
	expires time.Time
}

type stamp struct {
	member string
	at     time.Time
}

const sweepEvery = 30 * time.Second

func (c *MemoryCounter) Kind() string { return "memory" }

func (c *MemoryCounter) State(context.Context) string { return "not_configured" }

func (c *MemoryCounter) Count(_ context.Context, now time.Time, entries []Entry) ([]int64, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.windows == nil {
		c.windows = map[string]*window{}
	}
	limit := c.MaxKeys
	if limit <= 0 {
		limit = DefaultMaxMemoryKeys
	}
	if now.Sub(c.lastSweep) >= sweepEvery || len(c.windows) >= limit {
		c.sweep(now)
	}
	counts := make([]int64, len(entries))
	for index, entry := range entries {
		w := c.windows[entry.Key]
		if w == nil {
			if len(c.windows) >= limit {
				return nil, ErrCounterFull
			}
			w = &window{latest: map[string]time.Time{}}
			c.windows[entry.Key] = w
		}
		w.span = entry.Window
		w.prune(now)
		w.latest[entry.Member] = now
		w.order = append(w.order, stamp{member: entry.Member, at: now})
		w.expires = now.Add(entry.Window)
		counts[index] = int64(len(w.latest))
	}
	return counts, nil
}

// prune drops members last seen at or before the window's start, matching
// the Redis script's exclusive lower bound.
func (w *window) prune(now time.Time) {
	since := now.Add(-w.span)
	drop := 0
	for drop < len(w.order) && !w.order[drop].at.After(since) {
		old := w.order[drop]
		if latest, ok := w.latest[old.member]; ok && latest.Equal(old.at) {
			delete(w.latest, old.member)
		}
		drop++
	}
	// Reslicing drops the head without copying; append reallocates (and
	// copies only the live part) once the remaining capacity runs out.
	w.order = w.order[drop:]
}

func (c *MemoryCounter) sweep(now time.Time) {
	c.lastSweep = now
	for key, w := range c.windows {
		if !now.Before(w.expires) {
			delete(c.windows, key)
		}
	}
}

// Keys reports how many windows are held, for tests.
func (c *MemoryCounter) Keys() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return len(c.windows)
}
