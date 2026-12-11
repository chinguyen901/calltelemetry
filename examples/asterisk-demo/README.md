# Asterisk + call_telemetry_backend demo

`SIPp -> Asterisk -> call-telemetry-agi -> call-telemetry-backend -> dashboard-api -> dashboard`

A second, independent demo stack: Asterisk receives a call from SIPp, an AGI script
(`cmd/asterisk-agi`) reads the call's metadata off the live channel, and
`cmd/call-telemetry-backend` runs a few simple checks (number/IP blacklist, a raw
STIR/SHAKEN `verstat` header read, caller/IP call-rate limits, call duration, User-Agent)
and reports each verdict to the existing dashboard. Everything below runs **inside the
same WSL `Ubuntu-24.04` distro** this repo already uses for SIPp, so every hop stays on
loopback and nothing needs new networking configuration. This is a local demo only — none
of these services use TLS or authentication; do not expose them beyond loopback.

## 1. Install Asterisk and Redis

```sh
sudo apt-get update
sudo apt-get install -y asterisk redis-server
```

## 2. Build the two new binaries

Use a Linux `go` toolchain matching this repo's `go.mod` version (fetch the linux-amd64
tarball from [go.dev/dl](https://go.dev/dl/) if `apt`'s `golang-go` is older), run from the
repository root inside WSL:

```sh
go build -o /tmp/call-telemetry-backend ./cmd/call-telemetry-backend
go build -o /tmp/call-telemetry-agi ./cmd/asterisk-agi
```

## 3. Install the Asterisk and backend configuration

```sh
sudo cp examples/asterisk-demo/pjsip.conf /etc/asterisk/pjsip.conf
sudo cp examples/asterisk-demo/extensions.conf /etc/asterisk/extensions.conf
sudo mkdir -p /etc/call-telemetry
sudo cp /tmp/call-telemetry-agi /usr/share/asterisk/agi-bin/call-telemetry-agi
sudo chmod +x /usr/share/asterisk/agi-bin/call-telemetry-agi
sudo chown asterisk:asterisk /usr/share/asterisk/agi-bin/call-telemetry-agi
sudo cp examples/asterisk-demo/agi-bridge.config.json /etc/call-telemetry/agi-bridge.json
```

(On this repo's Debian/Ubuntu `asterisk` package, the AGI directory is
`/usr/share/asterisk/agi-bin`, not `/var/lib/asterisk/agi-bin` — confirm with
`grep astagidir /etc/asterisk/asterisk.conf` if a different distro puts it elsewhere.)

`examples/asterisk-demo/backend.config.json`'s `blacklist.file` is relative to wherever you
run `call-telemetry-backend` from; run it from `examples/asterisk-demo/` (or edit the path)
so `blacklist.json` is created next to the config.

**Verify once Asterisk is installed**: `extensions.conf`'s use of
`CHANNEL(pjsip,remote_addr)` and `PJSIP_HEADER(read,...)` are standard recipes, but confirm
they return the expected values on your installed Asterisk version (`asterisk -rvvv`, then
`core show channel <name>` during a test call). If a function name differs, set the value
into a channel variable earlier in the dialplan and have `call-telemetry-agi` read that
variable instead.

## 4. Start everything (separate terminals, in order)

```sh
redis-server --daemonize no                                   # 1. rate-limit store
(cd examples/asterisk-demo && /tmp/call-telemetry-backend \
  -config backend.config.json)                                # 2. checks + dashboard reporting
sudo asterisk -f                                               # 3. SIP + dialplan + AGI
go run ./cmd/dashboard-api -demo                                # 4. dashboard API (from repo root)
(cd dashboard && pnpm install && pnpm dev)                      # 5. dashboard UI
```

Open `http://localhost:5173/telemetry` in a Windows browser — WSL2 forwards that port
automatically, no extra networking setup needed.

## 5. Run each check with SIPp

From `examples/asterisk-demo/`, one scenario per check (each sends one INVITE, waits, then
hangs up on its own). SIPp injection CSVs live under `scenarios/`; see
[run-all-checks.sh](run-all-checks.sh) for the complete, runnable set (every check the
backend has, including attestation, device-instance fraud, and a Via-chain demo), or
[TESTING.md](TESTING.md) for a short per-feature reference table, or
[TELEMETRY_SCHEMA.md](TELEMETRY_SCHEMA.md) for a field-by-field reference of the JSON the backend
reports (useful when another service needs to consume it) — the highlights:

```sh
sipp -sf invite.xml -inf scenarios/clean.csv -i 127.0.0.1 -p 5061 127.0.0.1:5060 -m 1
sipp -sf invite.xml -inf scenarios/bad-ua.csv -i 127.0.0.1 -p 5061 127.0.0.1:5060 -m 1
sipp -sf invite-short.xml -inf scenarios/short-duration.csv -i 127.0.0.1 -p 5061 127.0.0.1:5060 -m 1
sipp -sf invite.xml -inf scenarios/verstat-failed.csv -i 127.0.0.1 -p 5061 127.0.0.1:5060 -m 1

# Call-rate check: 11 rapid calls reusing the same caller number (default
# caller_limit is 10 per 60s window).
sipp -sf invite.xml -inf scenarios/caller-rate-burst.csv -i 127.0.0.1 -p 5061 127.0.0.1:5060 -m 11 -r 15 -l 11
```

Each CSV's injection file starts with a `SEQUENTIAL` declaration line (required by SIPp);
`invite.xml`'s own hold time before BYE is fixed at 4000ms in the scenario file itself —
SIPp does not substitute `[fieldN]` placeholders inside a `<pause>` element's `milliseconds`
attribute, so the short-duration case uses the separate `invite-short.xml` (300ms) instead
of a CSV-driven value.

| Scenario | Check | Expected |
| --- | --- | --- |
| `scenarios/clean.csv` | Nothing matches | `alert_lvl: allow`, all checks `clear` |
| `scenarios/bad-ua.csv` | User-Agent `friendly-scanner` | `SUSPICIOUS_USER_AGENT`, `alert_lvl: allow` (score 20, below the verify threshold alone) |
| `scenarios/short-duration.csv` | Call hangs up after ~0.3s (below the 1.5s minimum) | `ABNORMAL_DURATION` added once the `end` event arrives |
| `scenarios/verstat-failed.csv` | `X-VerStat: TN-Validation-Failed` | `VERSTAT_FAILED`, `alert_lvl: verify` |
| 11x `scenarios/caller-rate-burst.csv` | Same caller number 11 times inside 60s | `CALLER_RATE_HIGH` on the 11th call |

Watch the dashboard's **Telemetry** page (polls every 4 seconds) or `call-telemetry-backend`'s
own stderr logs while each scenario runs.

## 6. Demonstrate the number blacklist "hậu kiểm" workflow

`scenarios/blacklisted.csv` uses caller `1099`, not yet blacklisted — run it first and note
it comes back `allow`. Then confirm the number as fraud after manual review and re-run the
exact same scenario:

```sh
sipp -sf invite.xml -inf scenarios/blacklisted.csv -i 127.0.0.1 -p 5061 127.0.0.1:5060 -m 1   # first pass: allow

curl -X POST http://127.0.0.1:9070/v1/blacklist/numbers \
  -H 'Content-Type: application/json' \
  -d '{"number": "1099", "reason": "confirmed during manual review"}'

sipp -sf invite.xml -inf scenarios/blacklisted.csv -i 127.0.0.1 -p 5061 127.0.0.1:5060 -m 1   # second pass: warning, NUMBER_BLACKLIST_MATCH
```

The same workflow applies to networks via `POST /v1/blacklist/networks` with
`{"network": "203.0.113.0/24", "reason": "..."}`.

## 7. PostgreSQL storage and third-party blacklists

Without `SCREENING_DATABASE_URL`, the backend keeps its lists in `blacklist.json` and the
dashboard's third-party sources are unavailable. With it, the lists live in PostgreSQL and
**Features & rules** offers the sources in `internal/telemetrybackend/feeds.go`:

1. **Download** fetches and validates a source in the background. Calls are not affected yet.
2. The preview shows what would be added, removed and rejected. **CSV** downloads those exact rows
   (`kind,value,source,points,expires_at`).
3. **Import** replaces that source's previous contents in one transaction. Manually confirmed
   entries are never touched.

| Source | Points | Default result on its own | Entries expire after |
| --- | --- | --- | --- |
| blocklist.de SIP | 30 | `verify` | 48 hours |
| Spamhaus DROP | 40 | `verify` | 7 days |
| VoIPBL | 10 | `allow` | 7 days |

A source set to update automatically keeps its old contents when a new download is less than half
the current size. Expired contents stop matching, so a dead source cannot flag calls forever.
Check each publisher's terms before commercial use; the dashboard marks the unconfirmed ones.

On a VM, `setup-database.sh` sets all of this up (see [DEPLOY.md](DEPLOY.md)).

The first start against an empty database copies `blacklist.json` over; after that the file is
ignored.

## Notes

- Without `DASHBOARD_CONSOLE_DATABASE_URL`, `dashboard-api` has no sign-in and keeps the last 500
  reports in memory. With it (and migration `006_dashboard_accounts.sql`), it requires accounts and
  keeps call history in PostgreSQL for `-history-days` (90 by default). Both services then need the
  same `DASHBOARD_INGEST_TOKEN` (32+ characters), or call reports are refused.
- `call-telemetry-backend` must run in the same network namespace as `dashboard-api` (i.e.
  inside this same WSL distro) so its requests to `/api/dashboard/telemetry` carry
  `Host: 127.0.0.1:8090` and pass `dashboard-api`'s existing local-only check.
- `backend.config.json` ships with `public_feed_url` empty. The public-feed downloader is
  real and works (verified by pointing it at FireHOL's `firehol_level1.netset` directly: it
  fetched and parsed 4,637 networks) — it's left disabled here only because that specific
  list includes `127.0.0.0/8` and `0.0.0.0/8` as bogon ranges, which would flag every
  loopback call in this demo and mask the other checks. Set `public_feed_url` back to
  `https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset`
  (or any other feed in the same one-CIDR-per-line format) to see it contribute real
  `SOURCE_IP_BLACKLIST_MATCH` findings against non-loopback source IPs.
