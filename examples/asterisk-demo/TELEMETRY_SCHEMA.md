# Telemetry output JSON — field reference

`call_telemetry_backend` reports this exact JSON shape to the dashboard for every call — **twice
per call** (once at call start, once at hangup; see [Notes](#notes) for how to tell them apart).

```json
{
  "caller": "9002",
  "called": "100",
  "analytics": {
    "alert_lvl": "allow",
    "details": {
      "call_id": "1-21684@192.168.56.1",
      "trunk": "asterisk-demo",
      "checked_at": "2026-12-07T10:19:59.991265245Z",
      "duration_seconds": 4,
      "raw": {
        "sip_headers": {
          "From": "\"SIPp Demo\" <sip:9002@192.168.56.1>;tag=1",
          "P-Asserted-Identity": "<sip:9002@192.168.56.1>",
          "Via": ["SIP/2.0/UDP 192.168.56.1:7610;rport=7610;branch=z9hG4bK-..."],
          "User-Agent": "Generic Softphone 2.1",
          "Identity": "",
          "verstat": "TN-Validation-Passed",
          "P-Attestation-Indicator": ""
        }
      },
      "normalized": {
        "caller_number": "9002",
        "source_ip": "192.168.56.1",
        "sip_domain": "192.168.56.1",
        "via_count": 1,
        "user_agent": "Generic Softphone 2.1",
        "verstat": "TN-Validation-Passed",
        "attestation": "",
        "sip_instance": ""
      },
      "analysis": {
        "checks": {
          "number_blacklist": "clear", "ip_blacklist": "clear", "verstat": "passed",
          "user_agent": "clear", "attestation": "missing", "call_rate": "clear",
          "via": "clear"
        },
        "findings": null,
        "reputation_score": 0,
        "decision": "allow",
        "evaluation_ms": 1
      }
    }
  }
}
```

## Top level

| Field | Type | Meaning |
|---|---|---|
| `caller` | string | Claimed caller number — exact string as read off the SIP `From`/`P-Asserted-Identity` user part. Reported as received. For list matching only, the backend compares numbers in international form using `default_country_code`, so `0987654321` matches an entry for `+84987654321`. |
| `called` | string | Called extension/number dialed. |
| `analytics.alert_lvl` | `"allow"` \| `"verify"` \| `"warning"` | Same value as `analytics.details.analysis.decision`, duplicated at the top for convenience. |

## `analytics.details`

| Field | Type | Meaning |
|---|---|---|
| `call_id` | string | SIP `Call-ID` header — stable for the whole call, use this to correlate the "start" and "end" JSON for the same call. |
| `trunk` | string | Display label only (from the AGI bridge's own config) — not used in any check logic. |
| `checked_at` | ISO-8601 UTC timestamp | When the backend computed this specific verdict. |
| `duration_seconds` | float, **optional** | **Only present in the "end" report** (sent at hangup). Absent entirely in the "start" report — this is how you tell the two apart. |

### `raw.sip_headers` — unprocessed header strings, straight off the channel

| Field | Type | Notes |
|---|---|---|
| `From` | string | Full raw header. |
| `P-Asserted-Identity` | string | Full raw header, often empty if the peer doesn't send it. |
| `Via` | string[] | Every `Via` hop present, in order — `len(Via)` is what `via_count` below reports. |
| `User-Agent` | string | |
| `Identity` | string | Raw STIR/SHAKEN `Identity` header, if present — not verified here, just captured. |
| `verstat` | string | Raw value as found (dedicated `X-VerStat` header, or extracted from a `verstat=` param on `From`/`P-Asserted-Identity` if no dedicated header exists). |
| `P-Attestation-Indicator` | string | Raw value — `"A"`, `"B"`, `"C"`, or empty if not sent. |

### `normalized` — same data, derived/flattened for convenience

| Field | Type | Notes |
|---|---|---|
| `caller_number` | string | Same as top-level `caller`. |
| `source_ip` | string | IP only, port stripped. |
| `sip_domain` | string | Host part parsed out of the `From` header's SIP URI. |
| `via_count` | int | `len(raw.sip_headers.Via)`. |
| `user_agent` | string | Same as `raw.sip_headers["User-Agent"]`. |
| `verstat` | string | Same raw value as `raw.sip_headers.verstat` — **not yet classified**; see `analysis.checks.verstat` for the classified result. |
| `attestation` | string | Same raw value as `P-Attestation-Indicator` — again not yet classified. |
| `sip_instance` | string | Device-identity fingerprint parsed out of the `Contact` header's `+sip.instance` parameter (RFC 5626) — stable per physical device/softphone install, even if the caller number changes. Empty if the device didn't send one. |

### `analysis.checks` — one key per feature check, classified result

| Key | Possible values | Meaning |
|---|---|---|
| `number_blacklist` | `clear` \| `match` \| `allowlisted` | Caller number found in the confirmed blacklist. `allowlisted` = the number is on the allowlist, so this check was skipped. |
| `ip_blacklist` | `clear` \| `match` \| `allowlisted` \| `not_applicable` | Source IP found in the confirmed blacklist or an imported third-party source; the finding says which. `allowlisted` = the network is on the allowlist, so this check was skipped. `not_applicable` = `source_ip` wasn't a parseable IP. |
| `verstat` | `passed` \| `failed` \| `no_validation` \| `missing` | Classified from the raw verstat string. |
| `user_agent` | `clear` \| `match` | Matched a configured suspicious-UA pattern. |
| `attestation` | `full` \| `partial` \| `gateway` \| `missing` | STIR/SHAKEN attestation level: A/B/C/none. |
| `call_rate` | `clear` \| `match` \| `not_applicable` \| `unavailable` | Applies every call rate rule (see below). `not_applicable` = the call has none of the fields the rules count by; `unavailable` = the counter (Redis) couldn't be reached — check skipped, not failed. Before rate rules, `device_instance` was a separate check; it is now the `INSTANCE_MULTIPLE_CALLERS` rule. |

### `analysis.findings` — array, or `null`/absent if nothing fired

Each entry: `{"code": "...", "detail": "...", "points": 30}` (`detail` omitted if empty; `points` present only
where the code has no fixed weight). Possible `code` values and
their point weight toward `reputation_score`:

| Code | Points | Fires when |
|---|---|---|
| `NUMBER_BLACKLIST_MATCH` | 100 | `checks.number_blacklist = match` |
| `SOURCE_IP_BLACKLIST_MATCH` | 100 | source IP in a manually confirmed network |
| `SOURCE_IP_FEED_MATCH` | the finding's `points` | source IP in an imported third-party source; `detail` is the source ID |
| `VERSTAT_FAILED` | 40 | `checks.verstat = failed` |
| `VERSTAT_MISSING` | 15 | `checks.verstat = missing` |
| `SUSPICIOUS_USER_AGENT` | 20 | `checks.user_agent = match` |
| `CALLER_RATE_HIGH` | 20 | default rate rule: more than 10 calls from this caller number in 60 s |
| `SOURCE_IP_RATE_HIGH` | 20 | default rate rule: more than 30 calls from this source IP in 60 s |
| `ABNORMAL_DURATION` | 10 | call shorter (or longer) than the configured bounds — **only ever appears in the "end" report**, since duration isn't known until hangup |
| `ATTESTATION_GATEWAY` | 15 | `checks.attestation = gateway` |
| `INSTANCE_MULTIPLE_CALLERS` | 25 | default rate rule: one device (`sip_instance`) used more than 3 distinct caller numbers in 60 s |
| *(rule's `code`)* | rule's `points` | any call rate rule an operator added; `detail` is `<rule name>: <count> in <window>s, limit <threshold>` |
| `VIA_MALFORMED` | 10 | a Via hop is not `SIP/2.0/<transport> <host>[:port]` or has no `branch` |
| `VIA_TOO_MANY_HOPS` | 10 | more Via hops than `via.max_hops` (default 5) |
| `VIA_SOURCE_MISMATCH` | 10 | the newest Via names a public IP other than the packet's source (private/loopback/hostnames are skipped: NAT) |
| `VIA_HOP_BLACKLIST_MATCH` | 20 | an older Via hop's IP is on the blacklist; `detail` is `ip (source)` |
| `CHECK_INCOMPLETE` | 0 | a check timed out or failed (`detail` is e.g. `call_rate timeout`); shown, never scored |

A single call can carry multiple findings at once (points sum, capped at 100).

### Call rate rules

The `call_rate` check applies a list of rules. Each counts calls — or distinct values of a second
field — sharing one value of a field (`caller`, `called`, `source_ip`, `sip_instance`,
`user_agent`) within a sliding window, and flags the call that takes the count over `threshold`:

```json
{ "code": "WANGIRI_SCAN", "name": "Numbers dialled by one caller", "dimension": "caller",
  "distinct": "called", "window_seconds": 300, "threshold": 20, "points": 35, "mode": "enforce" }
```

Numbers are counted in international form (`default_country_code`). The defaults are the three rules
above, built from `rate_limit`/`instance_fraud` unless `rate_rules` is set in `backend.config.json`.
Operators edit the list on "Features & rules" (or `GET`/`PUT`/`DELETE /v1/rate-rules`); a saved list
replaces the configured one until it is reset. Each rule has its own off/monitor/enforce mode. The
counts live in Redis, or in the backend's memory when `redis_address` is empty
(`rate_limit.counter` chooses explicitly).

### Check modes (off / monitor / enforce)

Each check, `duration` included, has a mode. Defaults come from `checks.modes` in
`backend.config.json`; operators change them on the dashboard's "Features & rules" page (or
`PUT /v1/check-modes/{check}` on the backend), and the change applies to the next call.

- `enforce` (default): as described above.
- `monitor`: the check runs and its findings are listed with `"mode": "monitor"`, but they score
  nothing. When a monitored check found something, `analysis` also carries `monitor_score` and
  `monitor_decision`: what the call would have scored with every monitored check enforced.
- `off`: the check does not run at all (no lookups, no Redis counter) and `analysis.checks` shows
  `"off"` for it.

```json
"findings": [{ "code": "NUMBER_BLACKLIST_MATCH", "detail": "confirmed-fraud", "mode": "monitor" }],
"reputation_score": 0, "decision": "allow",
"monitor_score": 100, "monitor_decision": "warning"
```

Every check in `analysis.checks` runs at the same time, each under its own timeout
(`checks.timeout_ms`, default 150, or `checks.timeouts_ms.<check>`), and the decision is made within
`checks.budget_ms` (default 300). A check that ran out of time reports `timeout`; one that crashed
reports `failed`. `analysis.evaluation_ms` is how long the checks took together.

### `analysis.reputation_score` / `analysis.decision`

- `reputation_score`: int, 0–100 — sum of the enforced findings' points above, capped at 100.
- `decision`: `allow` if score `< verify_at`, `verify` if `verify_at ≤ score < warning_at`, `warning` if
  `score ≥ warning_at`. Thresholds are configurable (`backend.config.json`'s `scoring` block, defaults
  `verify_at: 30`, `warning_at: 70`).

## Notes

- **2 JSON objects per call, same `call_id`**: the "start" report (sent as soon as the INVITE
  arrives — no `duration_seconds`) and the "end" report (sent at hangup — has `duration_seconds`,
  and is the only point `ABNORMAL_DURATION` can appear). Match on `call_id` to pair them up; the
  "end" report is the complete/final verdict for that call.
- **The example at the top of this doc is the `dashboard_url` shape (full, with `raw`/`normalized`).**
  Any URL listed in `additional_report_urls` (`backend.config.json`) gets a **trimmed** version
  instead — same top-level shape, but `analytics.details` only has
  `call_id`/`trunk`/`checked_at`/`duration_seconds`/`analysis` — `raw` and `normalized` are left out
  entirely (no SIP header detail, just the call identity and check outcomes).
- Field names and the full JSON contract live in code at
  [`internal/telemetrybackend/event.go`](../../internal/telemetrybackend/event.go)
  (`toDashboardEvent` for the full shape, `toTrimmedDashboardEvent` for the report-URL shape) if
  anything here goes stale.
