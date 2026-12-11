-- ARGV: now_ms, window_ms, member. KEYS: one sliding-window sorted set per
-- tracked dimension (e.g. caller number, source IP). Returns one count per
-- key: the number of distinct members seen in the trailing window,
-- including this one.
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local member = ARGV[3]
local since = now - window_ms

local counts = {}
for i, key in ipairs(KEYS) do
    redis.call('ZREMRANGEBYSCORE', key, '-inf', since)
    redis.call('ZADD', key, now, member)
    redis.call('PEXPIRE', key, window_ms)
    counts[i] = redis.call('ZCOUNT', key, '(' .. since, now)
end
return counts
