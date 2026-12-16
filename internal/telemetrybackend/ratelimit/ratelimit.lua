-- ARGV: now_ms, then one (window_ms, member) pair per key. KEYS: one
-- sliding-window sorted set per counter. Adds the member to each set (a
-- member already there, such as the same Call-ID reported twice, is only
-- refreshed) and returns one count per key: the distinct members seen in
-- that key's trailing window, this one included.
local now = tonumber(ARGV[1])

local counts = {}
for i, key in ipairs(KEYS) do
    local window_ms = tonumber(ARGV[2 * i])
    local member = ARGV[2 * i + 1]
    local since = now - window_ms
    redis.call('ZREMRANGEBYSCORE', key, '-inf', since)
    redis.call('ZADD', key, now, member)
    redis.call('PEXPIRE', key, window_ms)
    counts[i] = redis.call('ZCOUNT', key, '(' .. since, now)
end
return counts
