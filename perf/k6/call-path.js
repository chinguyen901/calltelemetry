// Load test for the call path: what Asterisk's AGI bridge sends for every
// call. Each iteration is one call: POST /v1/events/start (the decision the
// dialplan waits for), then POST /v1/events/end.
//
//   BASE_URL  backend address (default http://127.0.0.1:9070)
//   RATE      calls per second (default 100)
//   DURATION  test length (default 1m)
//
// Thresholds fail the run if the start decision is slower than the budget in
// docs/perf/README.md or if any request errors.
import http from 'k6/http'
import { check } from 'k6'
import { Trend } from 'k6/metrics'

const base = __ENV.BASE_URL || 'http://127.0.0.1:9070'
const startLatency = new Trend('call_start_ms', true)

export const options = {
  scenarios: {
    calls: {
      executor: 'constant-arrival-rate',
      rate: Number(__ENV.RATE || 100),
      timeUnit: '1s',
      duration: __ENV.DURATION || '1m',
      preAllocatedVUs: 50,
      maxVUs: 500,
    },
  },
  thresholds: {
    call_start_ms: ['p(95)<50', 'p(99)<100'],
    http_req_failed: ['rate<0.01'],
    checks: ['rate>0.99'],
  },
}

const params = { headers: { 'Content-Type': 'application/json' } }

// A pool of 5,000 callers and 1,000 source IPs, so the rate-limit counters see
// realistic spread instead of one hot key.
function pick(n) {
  return Math.floor(Math.random() * n)
}

export default function () {
  const callID = `perf-${__VU}-${__ITER}-${Date.now()}@k6`
  const start = http.post(`${base}/v1/events/start`, JSON.stringify({
    call_id: callID,
    trunk: 'perf',
    observed_at: new Date().toISOString(),
    caller: `+8490${String(1000000 + pick(5000))}`,
    called: '1000',
    source_ip: `10.${pick(4)}.${pick(250)}.${1 + pick(250)}`,
    transport: 'udp',
    user_agent: 'k6-perf',
    verstat: 'TN-Validation-Passed',
    via: ['SIP/2.0/UDP 10.0.0.1:5060;branch=z9hG4bK' + __VU + 'x' + __ITER],
  }), params)
  startLatency.add(start.timings.duration)
  check(start, { 'start returns a verdict': (r) => r.status === 200 && r.json('decision') !== undefined })

  const end = http.post(`${base}/v1/events/end`, JSON.stringify({ call_id: callID, duration_seconds: 30 }), params)
  check(end, { 'end accepted': (r) => r.status === 200 })
}
