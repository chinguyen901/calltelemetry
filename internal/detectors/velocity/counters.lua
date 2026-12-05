local admission = ARGV[1] == '1'
local track_caller = ARGV[2] == '1'
local transaction = ARGV[3]

if admission then
    local previous = redis.call('GET', KEYS[1])
    if previous then
        return cjson.decode(previous)
    end
end

local clock = redis.call('TIME')
local now = tonumber(clock[1]) * 1000 + math.floor(tonumber(clock[2]) / 1000)
local since_10s = now - 10000
local since_60s = now - 60000

local function advance(key)
    redis.call('ZREMRANGEBYSCORE', key, '-inf', since_60s)
    redis.call('ZADD', key, now, transaction)
    redis.call('PEXPIRE', key, 60000)
end

if admission then
    advance(KEYS[3])
    if track_caller then
        advance(KEYS[2])
    end
end

local caller_10s = 0
local caller_60s = 0
if track_caller then
    caller_10s = redis.call('ZCOUNT', KEYS[2], '(' .. since_10s, now)
    caller_60s = redis.call('ZCOUNT', KEYS[2], '(' .. since_60s, now)
end
local peer_60s = redis.call('ZCOUNT', KEYS[3], '(' .. since_60s, now)
local counts = {caller_10s, caller_60s, peer_60s}
if admission then
    redis.call('SET', KEYS[1], cjson.encode(counts), 'PX', 120000)
end
return counts
