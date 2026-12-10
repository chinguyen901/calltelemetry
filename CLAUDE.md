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

```powershell
go build ./...                                  # build everything
go test ./...                                    # run all Go tests
go test ./internal/evaluation/... -run TestName  # run a single test
go vet ./...
```

A few tests require live infrastructure and self-skip otherwise:
- `internal/postgres/configuration_test.go` needs `CALLTELEMETRY_ADMIN_TEST_DATABASE_URL` pointed at a
  disposable, empty PostgreSQL database (it exercises real migrations/grants).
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
above) — simpler, no mTLS, no PostgreSQL, deliberately decoupled from everything else in this repo.

**Flow:** SIPp/real calls → Asterisk → `cmd/asterisk-agi` (classic AGI bridge, invoked by the dialplan
once at call start and once from the hangup `h` extension) → `cmd/call-telemetry-backend` (runs the
checks) → reuses `dashboard-api`'s `/api/dashboard/telemetry` endpoint → dashboard's "Telemetry" page.

**Code:**
- `internal/telemetrybackend/*.go` — all check logic: `blacklist.go` (confirmed-fraud numbers/networks
  persisted to a local JSON file via the "hậu kiểm" add endpoints, plus a periodically refreshed public
  IP feed merged in separately), `ratelimit.go` (Redis sliding-window, mirrors
  `internal/detectors/velocity`'s technique but simplified to two independent counters: caller number
  and source IP), `verstat.go` (a raw header-string classifier, **not** cryptographic — contrast with
  `internal/shaken`), `useragent.go`, `duration.go`, `config.go`, `dashboard.go` (async client mirroring
  `internal/postgres.AuditWriter`'s never-block-the-caller queue), `handler.go` (the `Engine` composition
  root + plain unauthenticated HTTP API, intentionally — trusted local network only).
- `cmd/asterisk-agi/main.go` — implements the classic AGI text protocol directly (no library exists for
  it); reads `CHANNEL(pjsip,remote_addr)`, `PJSIP_HEADER(read,User-Agent)`,
  `PJSIP_HEADER(read,X-VerStat)` via `GET VARIABLE` commands.
- `internal/dashboard/telemetry.go` (new) + small additions to `internal/dashboard/api.go` and
  `cmd/dashboard-api/main.go` — an in-memory `TelemetryStore` ring buffer, the ingest/list routes, and a
  `-static <dir>` flag so `dashboard-api` can serve the dashboard's production build itself (no Node.js
  needed at runtime on a deployment target).
- `dashboard/src/telemetry.tsx` — the dashboard's "Telemetry" page, polls every 4s.
- `examples/asterisk-demo/` — Asterisk config (`pjsip.conf`, `extensions.conf`), per-check SIPp scenarios
  and a runnable reference (`run-all-checks.sh`), and deployment packaging (`package.sh` builds static
  binaries + the dashboard's static build into `dist/call-telemetry-package/`; `install.sh` + the
  `systemd/` unit files install that package onto a target VM without touching its existing Asterisk
  dialplan; `DEPLOY.md` has the full walkthrough).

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
