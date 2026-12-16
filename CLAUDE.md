# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

Authenticated SIP ingress risk evaluation for an SBC (session border controller). A call center's SBC
forwards INVITE metadata (never the real caller's true origin — only what the SBC itself observed) to a
Go evaluation service, which runs independent fraud/risk detectors concurrently and returns a proposed
`allow` / `verify` / `warning` decision within a bounded time budget. The SBC always owns the final
routing decision. See [README.md](README.md) for full operational setup (TLS/mTLS certs, policy
examples, SIPp lab) and [FRAUD_DETECTION_PLAN.md](FRAUD_DETECTION_PLAN.md) for the original design
rationale, including why claimed identity, authentication, and ingress evidence are modeled as distinct
trust levels rather than one "caller" field.

## Commands

Go 1.27.4+ is required. This workspace may use a project-local Go at `.\.tools\go\bin\go.exe` instead of
a PATH `go` — check for that path first on Windows.

Full test suite (see [docs/testing.md](docs/testing.md) for what each test checks):

```powershell
.\scripts	est.ps1              # gofmt, vet, unit tests + coverage (DB/Redis tests skip)
.\scripts	est.ps1 integration  # every Go test, -race, throwaway PostgreSQL+Redis (compose.test.yaml) via WSL Docker; fails on any skip
.\scripts	est.ps1 e2e          # dashboard build + Playwright smoke tests
.\scripts	est.ps1 all          # all three; Linux/CI: bash scripts/test.sh [unit|integration|e2e|all]
bash scripts/perf.sh            # k6 load test of the backend call path; record results in docs/perf/
```

On this machine Docker lives in WSL and neither Windows nor WSL can reach Docker-published loopback
ports, so integration tests run `go test` inside a container on the compose network.

```powershell
go build ./...                                  # build everything
go test ./...                                    # run all Go tests
go test ./internal/evaluation/... -run TestName  # run a single test
go vet ./...
```

A few tests require live infrastructure and self-skip otherwise:
- `internal/postgres/configuration_test.go` needs `CALLTELEMETRY_ADMIN_TEST_DATABASE_URL` pointed at a
  disposable, empty PostgreSQL database (it exercises real migrations/grants).
- `internal/postgres/screening_test.go` needs `CALLTELEMETRY_SCREENING_TEST_DATABASE_URL`, also a
  disposable, empty PostgreSQL database.
- `internal/postgres/console_test.go` needs `CALLTELEMETRY_CONSOLE_TEST_DATABASE_URL`, another
  disposable, empty PostgreSQL database.
- `internal/shaken/verifier_test.go`, `internal/parserapi/shaken_test.go`,
  `internal/evaluationapi/shaken_test.go` exercise STIR/SHAKEN JWS/registry parsing against fixtures (no
  live services needed).

Local infra and the four services (see [README.md](README.md#local-environment) for full TLS/policy
setup, which is required before any of these will serve real requests):

```powershell
docker compose up -d --wait
go run ./cmd/evaluation-api     # mutual-TLS admission decision API, defaults to :8080
go run ./cmd/admin-api          # separate mutual-TLS config-management API, defaults to :8091
go run ./cmd/sip-parser         # raw-SIP ingest (HTTPS and/or passive HEP3), defaults to :8081
go run ./cmd/dashboard-api -demo  # read-only dashboard API; -demo serves generated sample data
```

Dashboard (Vite + React + TanStack Query/Router/Table), from `dashboard/`:

```powershell
pnpm install
pnpm dev       # http://127.0.0.1:5173, proxies /api/dashboard to the dashboard-api
pnpm build     # tsc --noEmit type-check, then vite build
pnpm preview   # serve the build on :4173 through the same proxy
```

SIPp lab harness for generating/replaying synthetic INVITEs end-to-end (see
[README.md](README.md#generate-invites-with-sipp) for scenario setup):

```powershell
go run ./cmd/sipp-lab -scenario list
go run ./cmd/sipp-lab -scenario all -capture-only
```

## Change tracking (mandatory)

Every new feature and every architecture change gets a Markdown file under [docs/](docs/README.md), written
in the same commit as the code: `docs/features/NNNN-name.md` or `docs/architecture/NNNN-name.md`, using the
templates in `docs/README.md`, and listed in its index. When a feature is extended later, update its file's
**Lịch sử** section instead of adding a new one. One feature is one commit. Each feature also adds an entry
to [CHANGELOG.md](CHANGELOG.md), a row per new test in [docs/testing.md](docs/testing.md), Playwright tests
in `dashboard/e2e/` if it has UI, and a k6 run recorded in [docs/perf/](docs/perf/README.md) if it is on
the call path.

## Architecture

Four independent Go binaries under `cmd/`, each a thin `main.go` that wires config/TLS/DB/Redis and
calls into `internal/`. There is no shared HTTP framework — each service hand-rolls its own
`net/http.ServeMux` + mutual-TLS listener via `internal/mtls`.

**Request flow:** SBC → `sip-parser` (parses raw SIP, extracts claims) → `evaluation-api` (runs
detectors, scores, decides) → audit write to PostgreSQL (async) → `dashboard-api` reads audit records
for operators. `admin-api` is the separate control plane that mutates the policy PostgreSQL stores; the
evaluator never writes policy, only reads it.

### Evidence trust boundary (core design invariant)

The whole system is built around **not conflating evidence of different trust levels**. `evaluation.Request`
(`internal/evaluation/request.go`) keeps these strictly separate:
- `Ingress` — socket metadata the SBC itself observed (source IP/port/transport). High trust.
- `SIP` — claimed numbers/domains extracted from SIP headers (`From`, `P-Asserted-Identity`, etc.).
  These are **claims**, never treated as authenticated.
- `Identity` / `SHAKEN` — STIR/SHAKEN verification evidence, either pre-verified by an upstream SBC
  (`IdentityEvidence`) or raw signed headers + claims for passive verification by this service's own
  verifier (`SHAKENObservation`). A request may carry at most one of these two, enforced in
  `Request.Validate()`.

Findings/reasons in responses encode which evidence they came from (e.g. `CLAIMED_NUMBER_CONFIRMED_FRAUD`
vs. a verified-identity reason) so downstream consumers can't mistake a claim for a verified fact.

### Detector/runner model (`internal/evaluation`)

Detectors are decoupled, independently timed-out units implementing `Detector.Evaluate(ctx, CheckInput) CheckResult`:
`internal/detectors/{peerauthorization,reputation,velocity,identity}`. `Runner` (`runner.go`) dispatches
each configured detector on its own goroutine with a per-detector concurrency limit (bounded worker
pool via buffered channel) and timeout; `Evaluate` for an `admission` request fans out
peer-authorization + reputation always, plus velocity/identity only if the trunk's `Policy` enables
them, and collects whatever finished by the context deadline — a slow or saturated detector degrades to
a `timeout`/`unavailable` status rather than blocking the whole decision. Non-admission requests
(`peer_authorization`, `reputation`, `velocity`) run as a single diagnostic check with no routing
action/score. `internal/evaluation/response.go` turns collected `CheckResult`s into the final
score/action; `rules.go` implements the caller-number/domain pattern-matching engine that both the
reputation detector and the dashboard's rule tester share.

### Policy snapshots (`internal/postgres/snapshots.go`, `internal/evaluation/policy.go`)

The evaluator never queries PostgreSQL per-request. `postgres.StartSnapshots` loads a `Snapshot`
(policies + threat intelligence, keyed by tenant/trunk `Scope`) at startup and refreshes it every 10s in
the background; a snapshot is treated as stale and `/readyz` fails if no refresh has succeeded in 45s.
`admin-api` writes policy changes (trunks, peers, detector enable/require flags, indicators) and bumps a
trunk's `policy_version`; the evaluator picks these up on its next periodic refresh — there is no push
notification between the two services. Dashboard-authored call rules (`internal/dashboard/rules.go`,
`internal/postgres/dashboard_rules.go`) flow into the same snapshot refresh path.

### Audit writes are best-effort and async

`postgres.StartAuditWriter` (`internal/postgres/audit.go`) queues admission decisions through an
in-memory bounded channel and writes them in the background; diagnostic (non-admission) evaluations are
read-only and never queued. A full queue, a writer crash, or a DB error silently drops the audit record
— the admission decision to the SBC is never delayed or blocked by audit persistence. The dashboard's
call totals and history are only as complete as this queue.

### SBC authentication model (`internal/evaluationapi/access.go`, `internal/adminapi/access.go`)

Every service authenticates callers by **client certificate SHA-256 fingerprint**, not by issuer/CN —
access files (`examples/sbc-access.json`, `examples/admin-access.json`) map a fingerprint to one tenant
plus allowed trunks/operations (evaluation API) or read/write scope (admin API). mTLS termination and
fingerprint extraction is centralized in `internal/mtls`; each handler then looks up the fingerprint in
its loaded access file per request. Newly admin-managed trunks are inert for the evaluator until the
matching trunk is also granted in the SBC access file — these are two independently maintained trust
lists.

### sip-parser: pluggable per-trunk claim extraction (`internal/sipparser`)

`sip-parser` (`internal/parserapi`) sits in front of the evaluator, terminating either authenticated
HTTPS from an SBC or passive HEP3 UDP capture (CaptAgent), and turns raw SIP bytes into an
`evaluation.Request`. Per-trunk extraction logic is a swappable `sipparser.Factory` registered by name
(`"standard"` is built-in in `cmd/sip-parser`); a trunk's config selects its method by name, letting a
carrier-specific extraction strategy (see `examples/parsermethod/method.go`) be registered without
touching the shared SIP framing/transaction/access-check code in `internal/sipparser/parser.go`. HEP3
decisions have no synchronous caller to return a result to, so they're only visible later through the
evaluation audit.

### Passive STIR/SHAKEN verification (`internal/shaken`)

When an SBC can't verify SHAKEN itself, `sip-parser` forwards raw signed `Identity` headers + claims
(`SHAKENObservation`) and `evaluation-api`'s own `shaken.Verifier` (started via `shaken.Start`, config at
`SHAKEN_CONFIG_FILE`) does the verification: background-refreshed STI-PA trust lists/CA chains/
revocation (`download.go`, `registry.go`), JWS signature parsing (`jws.go`), and the actual ES256 +
attestation + freshness-window checks (`verifier.go`). This is deliberately decoupled from
`IdentityEvidence` (an upstream SBC's own pre-verified verdict) — a request can supply one or the other,
never both, and `internal/detectors/identity` treats both inputs through the same detector interface.

## Secondary demo: Asterisk + call_telemetry_backend

A second, independent stack for a user who already runs their own Asterisk (not the SBC pipeline
above) — simpler, no mTLS, PostgreSQL optional, deliberately decoupled from everything else in this repo.

**Flow:** SIPp/real calls → Asterisk → `cmd/asterisk-agi` (classic AGI bridge, invoked by the dialplan
once at call start and once from the hangup `h` extension) → `cmd/call-telemetry-backend` (runs the
checks) → reuses `dashboard-api`'s `/api/dashboard/telemetry` endpoint → dashboard's "Telemetry" page.

**Code:**
- `internal/telemetrybackend/` — one folder (Go package) per logic; the root only composes them:
  `handler.go` (the `Engine` composition root + plain unauthenticated HTTP API, intentionally — trusted
  local network only), `checks.go` (the 8 start-of-call checks as closures, run concurrently by
  `runner/` under per-check timeouts and a total `checks.budget_ms`; a check that times out or fails
  reports `timeout`/`failed` plus a 0-point `CHECK_INCOMPLETE` and never delays the decision),
  `listapi.go` (list/feed routes), `modeapi.go` (check-mode routes), `rateapi.go` (rate-rule routes), `event.go` (events, `Verdict`, the per-code scoring table),
  `config.go`. Sub-packages never import the root; only `feeds` imports `lists`, the file stores import `jsonfile`,
  and `ratelimit` imports `modes`.
  - `lists/` — in-memory blacklist/allowlist/feed matching (every write is saved to an `EntryStore`
    before it applies), JSON-file store, number matching via `default_country_code`.
  - `feeds/` — fixed catalog of third-party IP sources and their parsers (no user-supplied URLs),
    SSRF-guarded download, preview → CSV → import, auto-refresh, expiry; also `public_feed_url`.
  - `ratelimit/` — call rate rules (`Rule`: count calls, or distinct values of a second field, per
    `caller`/`called`/`source_ip`/`sip_instance`/`user_agent` in a sliding window; over `threshold` →
    the rule's own `code` and `points`, own off/monitor/enforce mode), evaluated by the `call_rate`
    check. Counter is Redis (one Lua round trip for all rules, mirrors `internal/detectors/velocity`)
    or in-memory (`MemoryCounter`, bounded). Defaults come from `rate_rules` or, without it, the legacy
    `rate_limit`/`instance_fraud` limits (same codes as the old fixed checks; `device_instance` is now
    the `INSTANCE_MULTIPLE_CALLERS` rule). Operators replace the list on the dashboard (`RuleSet`,
    saved to `rate-rules.json` or `migrations/008_rate_rules.sql`; reset returns to the config).
    `NewClient` sets `ContextTimeoutEnabled` — without it go-redis ignores context deadlines and the
    per-check timeouts do nothing.
  - `runner/` — generic concurrent check runner (mirrors `internal/evaluation.Runner`).
  - `modes/` — each check's `off`/`monitor`/`enforce` mode: config defaults (`checks.modes`) overlaid
    by operator choices saved to a `Store` (`check-modes.json`, or `postgres.Screening` via
    `migrations/007_check_modes.sql`). Off checks never reach the runner; monitored findings carry
    `"mode":"monitor"`, score nothing, and fill `monitor_score`/`monitor_decision`.
  - `jsonfile/` — the atomic JSON file writer both file stores use (retries the rename, for Windows).
  - `via/` — Via header check. PJSIP appends `received=<real source>` to the newest Via of every
    request it hands to AGI, so the newest hop is compared by its sent-by only.
  - `verstat/` — raw header-string classifier for verstat/attestation, **not** cryptographic (contrast
    with `internal/shaken`).
  - `useragent/`, `duration/` — two small checks.
  - `reporting/` — async client mirroring `internal/postgres.AuditWriter`'s never-block-the-caller queue.
  A new check goes in a new folder; see `docs/architecture/0001-backend-feature-folders.md`.
- `internal/postgres/screening.go` + `migrations/005_screening.sql` — PostgreSQL `EntryStore`/`FeedStore`,
  enabled by `SCREENING_DATABASE_URL`; feeds need it. Deliberately separate from `threat_indicators`,
  which only accepts E.164 and is reloaded whole by evaluation-api every 10s.
- `cmd/asterisk-agi/main.go` — implements the classic AGI text protocol directly (no library exists for
  it); reads `CHANNEL(pjsip,remote_addr)`, `PJSIP_HEADER(read,User-Agent)`,
  `PJSIP_HEADER(read,X-VerStat)` via `GET VARIABLE` commands.
- `internal/dashboard/telemetry.go` (new) + small additions to `internal/dashboard/api.go` and
  `cmd/dashboard-api/main.go` — an in-memory `TelemetryStore` ring buffer, the ingest/list routes, and a
  `-static <dir>` flag so `dashboard-api` can serve the dashboard's production build itself (no Node.js
  needed at runtime on a deployment target); `-bind`/`-allow-host` (or `DASHBOARD_BIND`/`DASHBOARD_ALLOW_HOST` in
  `dashboard.env`) serve it on an internal network address instead of loopback.
- `dashboard/src/telemetry.tsx` — the dashboard's "Telemetry" page, polls every 4s.
- `internal/dashboard/accounts.go` + `internal/postgres/console.go` — dashboard sign-in, roles
  (`viewer`/`operator`/`admin`, enforced centrally by `requiredRole`) and the change log, enabled by
  `DASHBOARD_CONSOLE_DATABASE_URL`. The backend's call reports then need `DASHBOARD_INGEST_TOKEN`.
- `internal/postgres/calls.go` — call history, one row per call (`migrations/006_dashboard_accounts.sql`).
  Call-IDs are caller-controlled, so a report only completes a call that is still open.
- `dashboard/src/account.tsx` — sign-in form, Account page, and `useCanEdit` for hiding controls.
- `dashboard/src/lists.tsx` — the third-party source and allowlist panels on "Features & rules";
  `modes.tsx` and `rates.tsx` — the check-mode and call-rate-rule panels on the same page.
- `examples/asterisk-demo/` — Asterisk config (`pjsip.conf`, `extensions.conf`), per-check SIPp scenarios
  and a runnable reference (`run-all-checks.sh`), and deployment packaging (`package.sh` builds static
  binaries + the dashboard's static build into `dist/call-telemetry-package/`; `install.sh` + the
  `systemd/` unit files install that package onto a target VM without touching its existing Asterisk
  dialplan; `setup-database.sh` adds PostgreSQL; `DEPLOY.md` has the full walkthrough).

Third-party matches score per source (`SOURCE_IP_FEED_MATCH`, 10–40 points), never the 100 of a
manually confirmed entry. The allowlist skips only the blacklist check, since caller numbers can be
spoofed. Mutating dashboard routes require a JSON content type to block cross-site form posts. The
backend's own API (port 9070) has no authentication and the dashboard has no TLS, so both stay on
loopback or a trusted network.

**Status (2026-12-05):** built and verified live end-to-end against a real Asterisk 20.6 + SIPp 3.7.2 +
Redis stack (a WSL Ubuntu-24.04 distro, standing in for the user's eventual separate Asterisk VM) — not
just unit tests. All of the originally requested checks were each confirmed in isolation via
`run-all-checks.sh`: number blacklist (hậu kiểm add-after-review workflow), STIR/SHAKEN verstat,
source-IP blacklist (hậu kiểm), call-rate by caller number, call-rate by source IP (these two verified
independent of each other — tripping one never trips the other), call duration, User-Agent, and the
public IP feed (a real fetch against FireHOL's `firehol_level1.netset` was confirmed working, but it's
disabled by default in `examples/asterisk-demo/backend.config.json` because that specific list's bogon
ranges include `127.0.0.0/8` and would otherwise flag every loopback call in this demo). The
`package.sh` → `install.sh` deployment flow was also run for real on the WSL stand-in (copied out of the
repo checkout first, to prove it doesn't depend on it) and installed cleanly as two systemd services.
Not yet done: installing onto the user's actual separate Asterisk VM — no access to it yet; `DEPLOY.md`
has the exact steps queued up for when that's available.
