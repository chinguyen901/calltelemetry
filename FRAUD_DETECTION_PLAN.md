# Call Center Frontline Threat & Fraud Detection

Imported from [Create Fraud Detection Plan](chatgpt-conversation://6b045888-f0fc-83ec-8618-d7d82eea0f58).

Architecture plan · SIP INVITE intelligence · Fraud risk scoring · PostgreSQL schema

## 1. Project objectives and feasibility

The proposed system is a **real-time call security and fraud intelligence engine** positioned at the SIP ingress of a call center.

Its primary responsibility is to analyze an incoming call **before the call is connected to an agent**, correlate its signaling information with threat intelligence and historical fraud data, and generate a decision with supporting evidence.

The system should detect five major threat categories:

1. **Known malicious sources:** IP addresses, networks, domains, telephone numbers and entities associated with malicious activities.
2. **Caller ID spoofing:** Mismatches between claimed and authenticated identities, including STIR/SHAKEN verification where supported.
3. **Suspicious call origination:** Unexpected SIP peers, unrecognized trunks, abnormal signaling routes and network anomalies.
4. **Automated and abusive calling:** Robocalls, call bursts, sequential dialing, repeated failures and suspicious calling patterns.
5. **Historical fraud correlation:** Repeat offenders, previously reported calls and related infrastructure or identities.

### Critical technical distinction

A SIP INVITE does not necessarily reveal the true originating device, IP address, physical location or person behind a call.

For example:

The SBC can establish which adjacent peer delivered the INVITE. The original caller remains a separate attribution problem requiring carrier evidence, verified identity or other trusted records.

For example, if your SBC receives an INVITE from `203.0.113.20:5060`, you can reliably record that as the **immediate network source**, assuming the observation is made at the trusted ingress point. You cannot automatically conclude that the caller originated at `203.0.113.20`.

This distinction follows the SIP signaling model in [RFC 3261](https://www.rfc-editor.org/rfc/rfc3261.html) and the trust-domain model for asserted identity in [RFC 3325](https://www.rfc-editor.org/rfc/rfc3325.html).

## 2. What should be collected from the first INVITE?

I recommend representing the observations as five independent evidence groups rather than combining them into one *caller source* field.

| Evidence group | Data to collect | Reliability |
|--------|--------|--------|
| **Ingress transport** | Observed source/destination IP and port, protocol, matched trunk, TLS peer identity | High for immediate peer |
| **Claimed identity** | ANI, `From`, `P-Asserted-Identity`, `Remote-Party-ID`, `Privacy` | Depends on trust boundary |
| **Authentication** | SIP `Identity`, STIR/SHAKEN attestation, certificate and verification outcome | High when verified within scope |
| **Signaling path** | `Via`, `Route`, `Record-Route`, `Contact`, SIP domains | Untrusted until independently corroborated |
| **Behavioral history** | Call frequency, number reputation, previous outcomes, repeated patterns | Depends on data quality |

A particularly important rule is that `P-Asserted-Identity` should only receive privileged treatment when it comes from a correctly configured, trusted SIP domain. The existence of the header alone is not evidence of authenticity.

### Feasibility of IP geolocation, domain lookup and traceroute

| Technique | Feasible? | What it actually tells you |
|--------|--------|--------|
| GeoIP | Yes | Estimated geography of an observed IP address |
| ASN/BGP lookup | Yes | Network operator and advertised routing origin |
| RDAP/WHOIS | Yes | IP allocation and registry details |
| Reverse DNS | Yes | Associated PTR hostname, not authenticated caller identity |
| Domain DNS resolution | Yes | Current DNS records of a SIP hostname |
| Traceroute | Conditional | Forward network path from your probe to a reachable destination |
| STIR/SHAKEN | Conditional | Cryptographic validation of an asserted calling identity |
| Actual originating caller IP | Not generally | Requires cooperation from originating providers or trusted end-to-end network evidence |

**Traceroute should be an asynchronous investigation feature, not part of call admission.** It cannot reliably reconstruct the path that an INVITE previously traversed, particularly across SBCs, NAT, proxies or carrier networks.

IP geolocation also identifies the approximate location of network infrastructure, not necessarily the caller.

## 3. Recommended system architecture

**Carrier / SIP Trunk / PBX**

Incoming INVITE

**SBC / OpenSIPS / Kamailio**

Capture trusted socket metadata · Enforce SIP policy

**Go Frontline Detection Engine**

Authenticated HTTP JSON · Independent Go detector packages · Final decision within a one-second server budget

**Redis**

Rate limits, counters, intelligence cache

**PostgreSQL**

Trunks, rules, historical fraud, decisions

Allow

Verify

Warning

The SBC sends one normalized INVITE observation to the Go service and applies the returned decision. Feed ingestion, DNS/RDAP enrichment, traceroute and fraud investigations run outside the admission path. See [Go backend design](#10-go-backend-design) for the HTTP contract and timing.

I recommend retaining an established SIP edge implementation rather than making the detection engine responsible for all SIP protocol behavior. In particular, OpenSIPS already provides fraud-detection components and counters for call rates, concurrency and sequential calls, although the built-in fraud module is more oriented toward outbound toll-fraud scenarios and needs adaptation for inbound screening.

### 3.1 Passive STIR/SHAKEN verification

Use the existing ingress capture path for trunks that expose readable SIP INVITEs. The Evaluation API verifies the call independently and records the result for detection and audit. Call routing continues on the SBC or PBX's existing path.

```mermaid
flowchart TB
    Origin[Originating provider] -->|Signed SIP INVITE| Edge[Existing SBC or PBX]
    Edge -->|Live call| Callee[Callee]
    Edge -.->|Existing ingress tap| Capture[CaptAgent]
    Capture -->|HEP3| Parser[sip-parser]
    Parser -->|mTLS admission and captured SIP evidence| API[Evaluation API]
    Policy[Server-owned tenant and trunk trust profiles] --> API
    Registry[Selected public STI trust registry] -->|Signed CA list and CRL refresh| API
    API <-->|Public signing certificate on cache miss| Host[Signer certificate host]
    API --> Checks[Identity, peer, reputation, velocity, and call rules]
    Checks --> Audit[PostgreSQL evaluation audit]
```

```mermaid
sequenceDiagram
    participant O as Originating provider
    participant E as SBC / PBX
    participant P as CaptAgent + parser
    participant A as Evaluation API
    participant R as STI policy administrator
    participant C as Signer certificate host
    participant D as PostgreSQL audit

    A->>R: Refresh configured signed CA list and CRL in background
    R-->>A: Signed trust documents
    A->>A: Validate PA chains against the provisioned PA roots
    O->>E: Initial INVITE with full SHAKEN Identity
    E-->>P: Existing readable ingress copy
    P->>A: POST /v1/evaluations with normalized claims and captured SHAKEN evidence
    A->>A: Resolve authenticated tenant, trunk, and trust profile
    opt A supported signature needs a certificate fetch
        A->>C: Fetch the public chain at the Identity certificate URL
        C-->>A: Signing certificate and intermediates
    end
    A->>A: Check signature, certificate, revocation, time, and call binding
    A->>A: Combine outcome with the other admission checks
    A->>D: Queue decision, identity outcome, and diagnostic reason
    A-->>P: Admission result for observation
```

The parser preserves complete `Identity` values and `Date`. It extracts the caller URI number from `P-Asserted-Identity` when present or from `From` otherwise, plus the `To` and Request-URI numbers. The backend compares the signed claims against the captured addresses to bind the token to the call. `Privacy: id` and `Privacy: user` suppress the signed evidence at the parser. The capture feed must expose readable SIP and preserve `Identity`. [SIP transport security](https://www.rfc-editor.org/rfc/rfc3261.html#section-26.2.1) · [ATIS SHAKEN verification procedure](https://cstga.ca/wp-content/uploads/2025/11/ATIS-1000074.v003-SHAKEN.pdf)

Enable forwarding per HEP3 source and grant `accept_shaken_evidence` to the parser's mTLS certificate. The Evaluation API selects the registry by tenant/trunk from `SHAKEN_CONFIG_FILE`. Each registry profile pairs a signed public CA list and CRL with locally provisioned STI-PA roots. The backend validates the documents before publishing a trust snapshot. It uses unexpired snapshots during refresh failures and verifies signer chains against the approved STI CAs. Certificate requests use bounded public HTTPS without redirects. The verifier publishes the attestation after the signature and call binding pass. [Trust list format](https://www.sipforum.org/download/technical-report-on-operational-and-management-considerations-for-shaken-sti-certification-authorities-and-policy-administrators/?wpdmdl=3483) · [U.S. STI-PA endpoints](https://authenticate.iconectiv.com/release-2.7-information)

The identity detector treats absent or unsupported evidence as neutral when optional. A bad signature or revoked certificate yields failed verification. An unavailable registry or certificate fetch yields a partial evaluation while the other checks continue. Required evidence follows the existing `verify` fallback and null-score policy. A valid A/B/C attestation describes the signer's assertion and remains one input to the fraud assessment. See [configuration and scope](README.md#verify-stirshaken-from-passive-capture).

## 4. Database design

I have prepared a PostgreSQL 16+ reference schema containing **17 tables**, organized into six logical groups.

| Group | Tables | Purpose |
|--------|--------|--------|
| Carrier configuration | `tenants`, `sip_trunks`, `trunk_peers` | Establish authorized ingress relationships |
| SIP telemetry | `call_attempts`, `sip_header_hops`, `stir_verifications` | Preserve original observations and verification results |
| Intelligence | `ip_enrichments`, `intel_sources`, `threat_indicators` | Provider reputation, IP intelligence, phone and domain indicators |
| Detection policy | `detection_rules`, `policy_overrides`, `risk_assessments`, `risk_rule_hits` | Reproducible scoring and decisions |
| Historical fraud | `fraud_cases`, `fraud_case_evidence`, `call_outcomes` | Investigations and future feedback |
| Audit | `audit_events` | Change tracking and evidence accountability |

### Important design principle

Store network evidence and claimed identity in distinct fields. For example, a `call_attempts` record should distinguish:

```sql
-- Actual network observations
observed_source_ip       INET
observed_source_port     INTEGER
observed_destination_ip  INET
observed_destination_port INTEGER
transport                TEXT
trunk_id                 UUID

-- SIP header identities
from_uri                 TEXT
pai_uri                  TEXT
rpid_uri                 TEXT
ani_e164                 TEXT
selected_cli_e164        TEXT
selected_cli_source      TEXT

-- Transaction correlation
sip_call_id              TEXT
cseq_number              BIGINT
top_via_branch           TEXT
transaction_key          TEXT

-- Authentication metadata
identity_header_present  BOOLEAN
tls_peer_verified        BOOLEAN
```

This prevents downstream detection logic from inadvertently treating a SIP header value as a verified network observation.

The schema also includes indicator confidence, source provenance, expiry timestamps, policy versioning and analyst case feedback. Those are necessary to avoid permanently labeling legitimate callers as fraudulent.

## 5. Initial detection rules

The initial engine should be rule-based and explainable. A proposed scoring profile is:

| Rule | Example weight |
|--------|--------|
| Incoming source not authorized for trunk | +70 |
| Phone number associated with verified historical fraud | +45 |
| High-confidence, VoIP-relevant malicious IP signal | +25 |
| STIR signature validation failure on an expected supported route | +30 |
| Suspicious caller identity mismatch under a carrier-specific rule | +15 |
| Abnormal unique INVITE rate for a caller | +20 |
| Multiple failed calls to different destinations | +20 |

The weights are starting hypotheses, not calibrated probabilities. Related signals should not be double-counted.

Warning only when supported by high-confidence evidence and an approved enforcement policy.

A significant architectural improvement is to distinguish **transport authorization** from **fraud scoring**. Unknown or unauthorized SIP sources can be rejected by the SBC security policy, while suspicious calls arriving over legitimate carrier trunks may be sent to IVR verification or a monitored agent queue.

For STIR/SHAKEN, preserve the full verification outcome separately from attestation A/B/C. A missing signature is not equivalent to a C attestation, and even a valid A attestation does not establish that a call is harmless.

## 6. Detecting automated call generation

Checking IP:Port across SIP headers is useful for identifying suspicious signaling, but **call-generation detection requires temporal state**.

I recommend maintaining the following measures in Redis:

| Metric | Grouping | Window |
|--------|--------|--------|
| INVITE rate | Tenant + trunk + ANI | 10s, 1m |
| Peer call rate | Tenant + trunk + source IP | 1m |
| Distinct called numbers | Tenant + ANI + trunk | 5m |
| Failed call ratio | Tenant + ANI | 15m |
| Concurrent sessions | Trunk + ANI | Live |
| Repeated short calls | ANI + trunk | 1h |

An important implementation detail is to count **unique SIP transactions**, not UDP retransmissions of the same INVITE. Use `Call-ID`, `CSeq`, `Via` branch, `From` tag and ingress context for transaction correlation, with an appropriate TTL.

This produces more reliable evidence of automated activity than checking whether an IP:Port value appears in multiple headers.

## 7. Threat intelligence sources

The first version can use several independent sources, with each one assigned an explicit confidence and relevance policy.

| Source | Recommended usage |
|--------|--------|
| AbuseIPDB | Reputation and abuse reports for source IP addresses |
| Spamhaus DROP | Known hostile IP ranges and ASNs, subject to license conditions |
| MaxMind GeoLite2 / RIPEstat | Offline IP geography, ASN, routing context and network ownership |
| Twilio Lookup | Telephone number format, line type and supported carrier metadata |
| Internal confirmed fraud records | Caller number history, case evidence, indicators and repeat patterns |

These sources cover different problems. AbuseIPDB is a general IP abuse reporting service, not a dedicated telephony fraud authority. Twilio number metadata likewise does not authenticate the number asserted in an incoming SIP call.

For a call center, I would prioritize its own **verified historical fraud database** over broad generic IP blacklists when evaluating incoming calls carried by reputable SIP providers.

## 8. Implementation roadmap

| Phase | Deliverable |
|--------|--------|
| P0 — SIP capture and HTTP contract | Trusted socket observation, normalized INVITE JSON, Go function dispatch, request deadlines, and SBC transaction deduplication |
| P1 — Intelligence MVP | Go detectors for peer authorization and cached reputation, rule-based scoring, and PostgreSQL-backed policy snapshots |
| P2 — Behavioral detection | Redis counters, CDR correlation, historical fraud matching |
| P3 — Identity verification | Backend STIR/SHAKEN on readable passive SIP captures, per-trunk trust profiles, and trusted upstream verifier results |
| P4 — Enforcement | Monitor-only validation followed by controlled SIP/IVR routing and rejection |
| P5 — Advanced analytics | Fraud campaigns, related-entity correlation, analyst feedback and tuned scoring |

The real-time path should use locally cached or precomputed intelligence. External DNS lookups, threat API requests, traceroute and expensive investigative queries should not delay SIP call setup. A useful initial engineering target is p95 under 20 ms for locally cached scoring inside the one-second HTTP response budget. Validate both against the real traffic profile.

## 9. First implementation milestone

Deploy the Go detection engine alongside the existing SBC or SIP proxy in observation mode. Send first INVITE observations over HTTP, test the response deadline with peer authorization and cached reputation, then add Redis velocity and analyst-confirmed fraud history.

The database section above is the reference design. Before production, validate the DDL against PostgreSQL and establish migrations, row-level security, access controls and retention for phone numbers and SIP telemetry.

## 10. Go backend design

### 10.1 HTTP contract

`POST /v1/evaluations` accepts one SIP INVITE observation from an authenticated SBC or parser. The request supplies `function`, a public operation name from a fixed Go registry. Bind the client's mutual TLS identity to its tenant and allowed trunks, operations, and identity evidence types in server configuration. Select the policy and trust profile on the server for that tenant and trunk.

| `function` | Runs | Result |
|---|---|---|
| `admission` | The configured admission checks in parallel. Start with peer authorization and reputation, then enable velocity and identity checks as their data becomes available. | `allow`, `verify`, or `warning` plus the evidence used for the decision |
| `peer_authorization` | The observed socket peer and transport against the selected trunk policy | A check result |
| `reputation` | Cached indicators for the observed peer, claimed number, and relevant domains | A check result |
| `velocity` | A read of the current behavior counters once Redis is enabled | A check result |

The SBC uses `admission` for routing decisions. Diagnostic calls are read-only. During observation mode, the SBC records the proposed action and routes according to its existing policy.

Example request with normalized data from the first INVITE:

```json
{
  "request_id": "req-4107",
  "function": "admission",
  "observed_at": "2026-11-24T03:15:42.123Z",
  "ingress": {
    "trunk_id": "carrier-a",
    "source_ip": "203.0.113.20",
    "source_port": 5060,
    "transport": "udp"
  },
  "sip": {
    "call_id": "ab71@sbc.example",
    "cseq": 1,
    "via_branch": "z9hG4bK-55",
    "from_tag": "tag-12",
    "claimed_ani_e164": "+12025550123",
    "called_e164": "+12025550188"
  }
}
```

Require the request ID, operation, observation time, and ingress fields for every operation. Require SIP transaction identifiers for `admission` and the applicable lookup fields for diagnostics. A withheld or unavailable number can be omitted, with number-based checks reporting the appropriate evidence status. Carry trusted verifier results, TLS peer identity, or selected SIP fields as typed extensions when a detector requires them. The SBC supplies the observed SIP socket data. Treat SIP-provided identities and domains as claims and retain their provenance during scoring.

Accept `application/json` and start with a 64 KiB body limit and bounded lengths for individual fields. Validate the IP, port, transport, timestamps, and SIP identifiers. Return `400` for invalid input or an unknown function, `403` for an authenticated SBC outside its configured scope, `413` for an oversized body, `415` for an unsupported media type, and `503` when the service cannot start an evaluation. Transport authentication failures are handled by TLS. Use `Cache-Control: no-store` on responses.

### 10.2 Concurrent detection and the one-second deadline

Treat one second as the maximum server-side response budget from handler entry. Return as soon as the configured checks and scoring finish. The numbers below are starting limits to verify with load tests.

| Elapsed time from handler entry | What must finish |
|---|---|
| 0–100 ms | Read, validate and normalize the body, authorize the operation, and acquire request capacity |
| By 850 ms | Collect detector results within shorter per-detector deadlines |
| By 950 ms | Apply the pinned policy, serialize the bounded response and start writing it |
| By 1,000 ms | Finish writing the final HTTP response within the available transport budget |

1. At handler entry, calculate absolute deadlines and derive the evaluation context from `r.Context()`. Configure header timeouts and body read and response write deadlines. Use `http.ResponseController` where supported and enforce transport limits at the ingress proxy where needed. A context deadline bounds cooperative application work. Body reads and response writes require I/O deadlines too. [Go context](https://pkg.go.dev/context) and [Go HTTP response deadlines](https://pkg.go.dev/net/http#ResponseController).
2. Acquire a bounded request slot and pin an immutable policy and intelligence snapshot. Submit the checks concurrently to their own bounded goroutine pools with short dispatch budgets. Set per-dependency concurrency and I/O timeouts so a slow check cannot exhaust the service. A saturated individual detector reports `unavailable`. Whole-service overload returns `503` promptly.
3. Each detector takes a `context.Context` and the normalized, read-only evaluation input, and returns one typed result. Use a result channel sized for one result per scheduled detector. The handler collects results until all have arrived or the collection deadline fires, then cancels unfinished work and finalizes from the results collected by the cutoff. Treat detector failures as `unavailable` at the worker boundary and isolate panics there so a broken detector cannot take down the HTTP service.
4. The handler alone owns the response. Score against the pinned policy, group related signals, and emit one final JSON document. The SBC starts its one-second decision timer before dispatch and applies its local fallback at expiry, including during connection or network failures. Reserve transport time inside that budget by tuning the backend cutoffs against measured SBC-to-service latency.

PostgreSQL remains the source for policy, indicators, historical fraud, and durable audit records. Refresh indexed, versioned in-memory snapshots outside the request path and apply configured freshness limits. Redis serves short-lived behavior counters with its own timeouts. DNS, RDAP, traceroute, and external reputation queries run outside admission. Send audit events to a bounded background writer after assembling the decision. Use a service-lifetime context for database writes and track queue overflow and write failures. This initial design can lose queued events if the process exits before persistence.

### 10.3 Final decision and fallback

An HTTP `200` carries a completed evaluation or a final admission decision based on partial evidence. `status` is `complete` when every selected check returns `match`, `clear` or `not_applicable`. A selected check that returns `timeout` or `unavailable` makes the result `partial`. Policy determines which checks are required per trunk. Missing evidence for a required check returns `unavailable`. Missing identity evidence on a trunk that requires verification is one example.

| Condition | Decision |
|---|---|
| Required evidence available | Apply the configured rules and thresholds to choose `allow`, `verify`, or `warning`. Optional misses are reported with the result. |
| Required check times out or is unavailable | Default to `verify` for an authorized peer. An independently confirmed match on an explicit, approved hard-warning rule can still return `warning`. |
| Backend overloaded, unreachable, or the caller's deadline expires | The SBC enforces its local peer policy and sends an authorized call to its configured verification route. |

Example response when the policy requires velocity and that check times out:

```json
{
  "request_id": "req-4107",
  "function": "admission",
  "status": "partial",
  "action": "verify",
  "risk_score": null,
  "policy_version": "carrier-a-v3",
  "duration_ms": 853,
  "reason_codes": ["REQUIRED_CHECK_TIMEOUT"],
  "checks": {
    "peer_authorization": "clear",
    "reputation": "clear",
    "velocity": "timeout"
  }
}
```

A partial admission may include a score when all required evidence is present. Return a null score when missing required evidence makes scoring incomplete. Standalone diagnostic responses use the same status and check result fields and omit `action` and `risk_score`. HTTP errors include a stable error code for the SBC. [HTTP status semantics](https://www.rfc-editor.org/rfc/rfc9110.html#name-status-codes).

### 10.4 Retransmissions and state

Have the SBC coalesce retransmitted INVITEs against its pending transaction and reuse the first decision or fallback for that SIP transaction. Independently derive a backend transaction key from the server-resolved tenant and trunk scope plus the INVITE's `Call-ID`, `CSeq`, top `Via` branch, and `From` tag. The request ID is for tracing and can vary across retries.

When velocity is enabled, use a short Redis Lua operation to check the transaction marker, advance the admission counters on the first observation, and return the stored counter snapshot on a duplicate. Use a deduplication TTL that covers the configured SIP and HTTP retry window. If a Redis reply times out after the operation was sent, reuse the same transaction key for any subsequent attempt. The standalone `velocity` operation reads counters. [Redis scripting and atomic execution](https://redis.io/docs/latest/develop/interact/programmability/eval-intro/).

### 10.5 Separate detector packages and scaling

Implement each detection function in its own Go package. Start with one deployable evaluation API that wires the detector packages into the registry. The dispatcher calls the same detector implementation when it runs under `admission` or as a standalone check. The evaluation package owns check selection, scoring, and the final admission decision.

```text
cmd/
  evaluation-api/               Wires the HTTP API, evaluation runner, and detectors
internal/
  evaluationapi/                Authenticates and validates SBC requests
  evaluation/                   Defines the detector contract, runs checks, and applies policy
  detectors/
    peerauthorization/          Checks observed peers against trunk configuration
    reputation/                 Matches indicators in a cached snapshot
    velocity/                   Reads Redis counters and records unique admissions
    identity/                   Evaluates trusted verification results when P3 is enabled
```

[Go server project layout](https://go.dev/doc/modules/layout#server-project).

The runner uses a small contract for both local and remote detectors.

```go
type Detector interface {
    Evaluate(ctx context.Context, input CheckInput) CheckResult
}
```

`CheckInput` carries normalized call evidence, the policy version, and the operation mode. Supply the backend transaction key for stateful admission checks. `CheckResult` contains the check status, stable reason codes, and bounded evidence. Each detector owns its dependencies, tests, and state access. Detectors operate independently and report findings to the runner. The `velocity` package uses the same rules in both modes and updates Redis only for admission.

Give each detector its own concurrency limit, deadline, and latency and saturation metrics. A busy velocity detector can report `unavailable` while peer authorization and reputation still run. The runner aggregates whatever finishes by the cutoff in section 10.2.

When a detector needs its own replicas, expose its existing package through an authenticated, versioned internal HTTP endpoint and configure the registry to use an HTTP client that implements `Detector` for that check. The client sends the relevant evidence, required configuration version, transaction key where needed, and remaining time budget. The detector returns `unavailable` if it cannot serve the requested version. Use one remote attempt per evaluation and map transport failures to the existing check statuses. The SBC continues to call `POST /v1/evaluations`, and the evaluation API keeps ownership of the final response.

### 10.6 First backend build and acceptance checks

1. Build the Go HTTP contract, function registry, deadline-aware detector runner, and scoring path. Implement peer authorization and cached reputation as separate packages. Back the policy and reputation snapshots with PostgreSQL. Exercise `admission` and both diagnostics with replayed SBC payloads.
2. Exercise the PostgreSQL audit writer, Redis deduplication and velocity, and passive STIR/SHAKEN verification on one supported trunk. Check the capture for original signed INVITEs and measure signature coverage, verification outcomes, and certificate cache misses before requiring identity evidence.
3. Verify that a fast evaluation returns promptly, slow and failed detectors produce the expected partial decision, and saturation produces a timely `503`. Saturate one detector and confirm the other checks continue within budget. Run concurrent retransmissions and confirm velocity advances once per transaction. When moving a detector to a separate service, run the same contract checks against its local and HTTP implementations. Check malformed JSON, unauthorized trunks, client disconnects, Redis timeouts, missing identity evidence, and the SBC's fallback at its own deadline. Measure response latency and one-second deadline misses at both the handler and SBC under representative load.
