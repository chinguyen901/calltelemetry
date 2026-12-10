# Call Telemetry

Authenticated SIP ingress risk evaluation for an SBC. See the [architecture plan](FRAUD_DETECTION_PLAN.md) for the service contract and detection roadmap.

## Call dashboard

The local dashboard shows SIP admission activity, searchable evaluations, backend readiness, and per-trunk features and call rules. It uses Vite and React with TanStack Query, Router, and Table. See the [dashboard setup](dashboard/README.md) for demo and live modes.

## Local environment

Use Go 1.27.4 or later and a running Docker engine with Compose. On this Windows workspace, the Go executable is at `.\.tools\go\bin\go.exe`. [Official Go downloads](https://go.dev/dl/)

Start PostgreSQL and Redis, then apply the migration once to the local database and load the example policy.

```powershell
docker compose up -d --wait
Get-Content -Raw .\migrations\001_evaluation.sql | docker compose exec -T postgres psql -U call_telemetry -d call_telemetry -v ON_ERROR_STOP=1
Get-Content -Raw .\examples\dev-policy.sql | docker compose exec -T postgres psql -U call_telemetry -d call_telemetry -v ON_ERROR_STOP=1
```

The example SQL creates a local login that inherits the API's database privileges, plus a demo tenant, trunk, peer network, and confirmed fraud indicator. The database role for the API can read policy and intelligence and insert audit records. Use the administrative login for migrations. The management API uses a separate configuration role.

### SBC certificates and access

The API requires a PEM server certificate and key, a trusted SBC client CA bundle, and a JSON access file. The server certificate must cover the address the SBC connects to. Each grant maps the SHA-256 fingerprint of a client leaf certificate to one tenant and its allowed trunks and operations. Copy [the example access file](examples/sbc-access.json) to `.local/sbc-access.json` and replace the sample fingerprint. The fingerprint may include colons.

For a disposable local PKI, use OpenSSL 3 to generate a development CA and separate server and SBC certificates.

```powershell
New-Item -ItemType Directory -Path .local -Force | Out-Null
openssl req -x509 -newkey rsa:2048 -nodes -days 30 -subj /CN=CallTelemetryDevCA -keyout .local/ca.key -out .local/ca.pem
openssl req -new -newkey rsa:2048 -nodes -subj /CN=127.0.0.1 -addext subjectAltName=IP:127.0.0.1 -addext extendedKeyUsage=serverAuth -keyout .local/server.key -out .local/server.csr
openssl x509 -req -days 30 -in .local/server.csr -CA .local/ca.pem -CAkey .local/ca.key -CAcreateserial -copy_extensions copy -out .local/server.pem
openssl req -new -newkey rsa:2048 -nodes -subj /CN=demo-sbc -addext extendedKeyUsage=clientAuth -keyout .local/sbc.key -out .local/sbc.csr
openssl x509 -req -days 30 -in .local/sbc.csr -CA .local/ca.pem -CAkey .local/ca.key -CAserial .local/ca.srl -copy_extensions copy -out .local/sbc.pem
openssl x509 -in .local/sbc.pem -noout -fingerprint -sha256
```

### Start the API

```powershell
$env:GOMODCACHE = Join-Path $PWD ".cache\go-mod"
$env:DATABASE_URL = "postgres://calltelemetry_dev:calltelemetry_local_only@127.0.0.1:5432/call_telemetry?sslmode=disable"
$env:REDIS_URL = "redis://127.0.0.1:6379/0"
$env:TLS_CERT_FILE = ".local/server.pem"
$env:TLS_KEY_FILE = ".local/server.key"
$env:TLS_CLIENT_CA_FILE = ".local/ca.pem"
$env:SBC_ACCESS_FILE = ".local/sbc-access.json"
& .\.tools\go\bin\go.exe run ./cmd/evaluation-api
```

The API defaults to `https://127.0.0.1:8080`. Set `LISTEN_HOST` or `PORT` to change the listener. Policies are loaded at startup and refreshed every 10 seconds. A snapshot expires after 45 seconds without a successful refresh. Increment the trunk's `policy_version` when changing its policy or peer list.

Compose binds PostgreSQL and Redis to loopback and uses local named volumes. Set `POSTGRES_PORT`, `POSTGRES_PASSWORD`, or `REDIS_PORT` in the shell or Compose's `.env` file to override local defaults. PostgreSQL initializes its password when its data volume is first created.

## Evaluate an INVITE

With a curl build that accepts PEM client certificates, submit the sample observation over mutual TLS.

```powershell
curl.exe --cacert .local/ca.pem --cert .local/sbc.pem --key .local/sbc.key --header "Content-Type: application/json" --data-binary "@examples/invite.json" https://127.0.0.1:8080/v1/evaluations
```

| Route | Behavior |
| --- | --- |
| `GET /healthz` | Reports HTTP liveness |
| `GET /readyz` | Reports whether a current trunk policy snapshot is available |
| `POST /v1/evaluations` with `admission` | Runs the enabled checks and returns a proposed `allow`, `verify`, or `warning` decision |
| `POST /v1/evaluations` with `peer_authorization`, `reputation`, or `velocity` | Returns the requested check without a routing action or score |

For the sample policy and INVITE, the matched phone indicator yields `verify` with a risk score of 45 when the other checks are clear. The SBC owns routing and can log the proposal in observation mode. A trunk can explicitly allow `warning` for an unauthorized socket peer. Missing required evidence yields a partial result with a null score and defaults the proposed action to `verify`. The SBC applies its local fallback at its deadline.

Reputation checks use the observed socket IP, claimed ANI, and optional `sip.domains`. Indicators are tenant-scoped. They carry a source, confidence, and optional expiry. Confirmed fraud numbers are represented as phone indicators with `confirmed_fraud` set. Findings based on claimed evidence identify it as such.

Velocity checks use 10-second and 60-second caller windows and a 60-second peer window. Redis deduplicates admission observations for two minutes using the SIP transaction identifiers and server-resolved scope. Standalone velocity checks read the current windows. If Redis is unavailable, velocity checks report that status while the other detectors continue.

Identity checks can verify signed SIP observations from a passive HEP3 collector in the Evaluation API. They also accept an upstream verifier's `identity` object when the client's certificate grant permits it. See [passive STIR/SHAKEN verification](#verify-stirshaken-from-passive-capture).

Admission decisions are queued for PostgreSQL audit writes. The queue is bounded and in memory. Process failures, database write errors, or queue saturation can leave audit records missing. Diagnostic evaluations are read-only.

## Manage configuration

Run `admin-api` as a separate HTTPS service. It defaults to `https://127.0.0.1:8091`. Apply `migrations/003_admin.sql` after the evaluation migration, then grant `calltelemetry_admin` to a dedicated PostgreSQL login. Install the migration with the database administrator, for example:

```powershell
Get-Content -Raw .\migrations\003_admin.sql | docker compose exec -T postgres psql -U call_telemetry -d call_telemetry -v ON_ERROR_STOP=1
```

Issue a client certificate for each operator and grant its fingerprint in [the admin access file](examples/admin-access.json). Each grant names one existing tenant. Set `"write": false` for an operator who can read and export only. Set `ADMIN_DATABASE_URL` to the dedicated login's DSN and start the service:

```powershell
$env:ADMIN_TLS_CERT_FILE = ".local/server.pem"
$env:ADMIN_TLS_KEY_FILE = ".local/server.key"
$env:ADMIN_TLS_CLIENT_CA_FILE = ".local/ca.pem"
$env:ADMIN_ACCESS_FILE = ".local/admin-access.json"
& .\.tools\go\bin\go.exe run ./cmd/admin-api
```

Set `ADMIN_LISTEN_ADDR` to change the listener. The evaluator picks up changes on its usual ten-second snapshot refresh. The management API records successful changes with the tenant, certificate fingerprint, operation, and before and after versions.

| Method and route | Behavior |
| --- | --- |
| `GET /v1/config` | Read the tenant's configuration and its `ETag` |
| `PUT /v1/config/trunks/{trunk}` | Create a trunk or replace its thresholds, peer networks, and detector settings |
| `PATCH /v1/config/trunks/{trunk}/features` | Set `enabled` or `required` for velocity or identity |
| `GET /v1/config/export` | Download the versioned JSON bundle |
| `POST /v1/config/import` | Merge configuration, or replace the tenant's trunks, peers, and indicators with `?mode=replace` |

Each write takes the current configuration `ETag`, including its quotes, in `If-Match`. A missing header returns `428`. A stale tag returns `412`. To disable a required detector, set both `enabled` and `required` to false in the same patch. For example, `{"velocity":{"enabled":false,"required":false}}`. Newly managed trunks need the matching trunk grant in the SBC access file before the evaluator can accept observations for them.

Imports accept up to 8 MiB of JSON and use the same format as the export. For a trunk upsert, send one entry from the `trunks` array as the body. The management API assigns `policy_version` when settings or peers change.

```json
{
  "schema_version": 1,
  "trunks": [
    {
      "trunk_id": "carrier-a",
      "verify_at": 30,
      "reject_unauthorized_peer": false,
      "velocity": {
        "enabled": true,
        "required": false,
        "caller_10s_limit": 10,
        "caller_60s_limit": 30,
        "peer_60s_limit": 300
      },
      "identity": {"enabled": false, "required": false},
      "peers": [{"network": "203.0.113.0/24", "transport": "udp"}]
    }
  ],
  "indicators": [
    {
      "kind": "phone",
      "value": "+12025550123",
      "source": "confirmed-cases",
      "confidence": 95,
      "confirmed_fraud": true
    }
  ]
}
```

Merge upserts the supplied trunks and indicators. Each supplied trunk contains its full peer list. Indicators are keyed by kind, value, and source. Replace imports remove existing entries omitted from the bundle and require both arrays. An empty array clears that part of the configuration. Exports contain policy, peers, and threat indicators. TLS credentials, certificate grants, and call audit records are managed separately.

## Parse raw SIP from an SBC

The separate `sip-parser` process accepts initial SIP INVITEs over authenticated HTTPS or HEP3. It extracts SIP transaction fields and claims, combines them with observed socket metadata, and sends `admission` to the detection API. The HTTPS endpoint returns the decision to the SBC. HEP3 is a passive capture input, so its decisions are available through the evaluation audit.

### Configure the parser

Start with the database, API configuration, and local CA above. Issue a distinct client certificate for the parser's connection to the evaluation API. For the demo, both services can use the loopback server certificate.

```powershell
openssl req -new -newkey rsa:2048 -nodes -subj /CN=parser-demo -addext extendedKeyUsage=clientAuth -keyout .local/parser-demo.key -out .local/parser-demo.csr
openssl x509 -req -days 30 -in .local/parser-demo.csr -CA .local/ca.pem -CAkey .local/ca.key -CAserial .local/ca.srl -copy_extensions copy -out .local/parser-demo.pem
openssl x509 -in .local/parser-demo.pem -noout -fingerprint -sha256
Copy-Item .\examples\sip-parser.config.json .\.local\sip-parser.json
```

In the evaluation API's `SBC_ACCESS_FILE`, grant the **parser's backend certificate** `admission` for tenant `demo` and trunk `carrier-a`. In `.local/sip-parser.json`, set the fingerprint under `sbcs` to the **SBC's client certificate** fingerprint from the earlier setup. The parser resolves credential paths relative to its configuration file.

```powershell
$env:GOMODCACHE = Join-Path $PWD ".cache\go-mod"
& .\.tools\go\bin\go.exe run ./cmd/sip-parser -config .local/sip-parser.json
```

### Send an INVITE

Send `POST /v1/invites` with `Content-Type: application/sip` and the raw message as the request body. The parser expects SIP CRLF framing and accepts up to 64 KiB. The SBC supplies these HTTP headers.

| Header | Value |
| --- | --- |
| `X-Request-ID` | Request correlation ID |
| `X-SIP-Trunk-ID` | Trunk allowed by the SBC certificate grant |
| `X-SIP-Observed-At` | Time the SBC observed the INVITE, in RFC 3339 format |
| `X-SIP-Source-IP` | Source IP the SBC observed on its SIP socket |
| `X-SIP-Source-Port` | Source port the SBC observed on its SIP socket |
| `X-SIP-Transport` | `udp`, `tcp`, `tls`, `sctp`, `ws`, or `wss` |

```powershell
$observedAt = [DateTimeOffset]::UtcNow.ToString("o")
$requestID = [guid]::NewGuid().ToString()
$arguments = @(
  "--cacert", ".local/ca.pem", "--cert", ".local/sbc.pem", "--key", ".local/sbc.key",
  "--header", "Content-Type: application/sip", "--header", "X-Request-ID: $requestID",
  "--header", "X-SIP-Trunk-ID: carrier-a", "--header", "X-SIP-Observed-At: $observedAt",
  "--header", "X-SIP-Source-IP: 203.0.113.20", "--header", "X-SIP-Source-Port: 5060",
  "--header", "X-SIP-Transport: udp", "--data-binary", "@examples/invite.sip",
  "https://127.0.0.1:8081/v1/invites"
)
curl.exe @arguments
```

The parser takes the Call-ID, CSeq, top Via branch, and From tag from the INVITE. URI hosts become domain claims. It uses the SBC's HTTP metadata for the observed peer and transport. SIP `Privacy: id` or `Privacy: user` suppresses the parsed caller number and domain claims. The parser forwards fields for evaluation and discards raw SIP bytes and message bodies. [SIP message format](https://www.rfc-editor.org/rfc/rfc3261.html)

If the SBC also performs STIR/SHAKEN verification, enable `trust_identity_evidence` for that SBC in the parser's configuration and for the parser's certificate in the backend's access file. The SBC can then send `X-SIP-Identity-Status`, `X-SIP-Verified-ANI`, and `X-SIP-Attestation` as applicable. The raw SIP `Identity` header carries a signature and requires verification before producing those results.

### Receive HEP3 from CaptAgent

Add `hep3` to the top level of the parser configuration. Each source matches the UDP sender's actual IP, its HEP capture ID, and the key sent by CaptAgent. The matching entry selects a configured call center and trunk. The HEP key file is relative to the parser configuration unless given as an absolute path.

```json
{
  "hep3": {
    "listen_address": "127.0.0.1:9061",
    "sources": [
      {
        "capture_id": 2001,
        "source_ip": "127.0.0.1",
        "auth_key_file": "hep.key",
        "call_center_id": "demo",
        "trunk_id": "carrier-a"
      }
    ]
  }
}
```

Set CaptAgent's `transport_hep` profile to version `3`, protocol `udp`, and the parser's address and port. Use the configured capture ID and set `capture-password` to the contents of `hep.key`. Set `payload-compression` to `false`. The parser uses the HEP timestamp, captured source address and port, and captured IP protocol for evaluation. It accepts IPv4 and IPv6 SIP payloads and evaluates initial INVITEs only. HEP3 UDP carries the key and SIP payload in plaintext, so use loopback or a trusted private network. [HEP3 protocol specification](https://github.com/sipcapture/HEP/blob/master/docs/HEP3_rev12.pdf)

| Start option | Listens for | Configuration |
| --- | --- | --- |
| `-mode https` (default) | HTTPS on `listen_address` | Listener TLS and SBC grants |
| `-mode hep3` | UDP on `hep3.listen_address` | HEP3 sources. Backend mutual TLS still applies |
| `-mode both` | HTTPS and HEP3 UDP | Both listener configurations |

```sh
go run ./cmd/sip-parser -config .local/sip-parser.json -mode hep3
go run ./cmd/sip-parser -config .local/sip-parser.json -mode both
```

### Verify STIR/SHAKEN from passive capture

1. Use an existing tap or decrypted capture feed that can see readable ingress SIP before the signed addressing fields are rewritten. The feed needs the full SHAKEN `Identity` header, the caller URI from `P-Asserted-Identity` or `From`, the `To` and Request-URI numbers, and a recent capture timestamp. Retain `Date` when present. SIP over TLS on a packet-only mirror yields encrypted signaling. HEP3 decisions are written to the audit for monitoring. [Architecture and sequence](FRAUD_DETECTION_PLAN.md#31-passive-stirshaken-verification)
2. Copy [the trust profile template](examples/shaken.config.json) and select a profile for the tenant and trunk. Each profile takes a public STI Policy Administrator's signed CA-list and revocation-list URLs and a locally provisioned PA root PEM. Obtain the PA root through the authority's published distribution process and verify its fingerprint before provisioning. The example URLs are for the U.S. STI-PA. Relative PEM paths resolve from the configuration file. Set `SHAKEN_CONFIG_FILE` in the Evaluation API environment and restart the API to load changes to profile bindings or PA roots. [U.S. trust artifacts](https://authenticate.iconectiv.com/release-2.7-information)
3. Enable the trunk's existing `identity` detector. Add `"accept_shaken_evidence": true` to the parser backend certificate's grant in `SBC_ACCESS_FILE` and restart the Evaluation API when changing this grant. Set `"forward_shaken": true` on that source under `hep3.sources` and restart `sip-parser`. Start with `identity.required` set to `false` to measure coverage on the trunk.

The collector sends an optional `shaken` object with the original `identity` values, `date`, normalized `origin` candidates, `destination`, and `request_uri_number`. The Evaluation API selects the profile from its authenticated tenant and trunk binding. Private calls with `Privacy: id` or `Privacy: user` omit signed caller material. The API accepts one evidence source per admission. Existing HTTPS clients can still supply a separately authorized upstream `identity` verdict.

The API refreshes and authenticates public trust lists in the background. It checks the caller and destination against the signed token, verifies the signer chain and revocation status, and checks the ES256 signature. It uses a 60-second observation and signature freshness window and supports full `ppt=shaken` tokens for global telephone numbers on non-retargeted calls. Forwarded calls requiring a `div` chain, local numbers requiring a dial plan, and emergency URNs are outside this verification path. A temporary fetch failure or stale trust material yields `unavailable` while the other fraud checks continue.

Each audited identity result carries a status, optional verified A/B/C attestation, trust profile, and diagnostic reason. The dashboard's existing evaluation details show check outcomes and reason codes. The audit stores the decision and identity summary. SIP bodies, signed token bytes, and verified numbers are excluded from that summary.

### Set up another call center

Copy the call-center block in [the parser configuration template](examples/sip-parser.config.json). Configure its own backend client key pair, the allowed SBC fingerprints and trunks, and each trunk's parser method. Grant that backend client certificate the matching tenant and trunk scope in the evaluation API.

The `standard` method takes ordered `caller_sources`, `called_sources`, and `domain_sources` lists. Each source is a SIP header name or the special value `request-uri`. For example, a center that receives its caller number in `X-PBX-ANI` can use `["x-pbx-ani", "from"]`. The first usable global number wins. An empty list disables extraction for that field. Select asserted identity headers such as `P-Asserted-Identity` only on trunks with a matching SIP trust policy. The normalized number remains a caller claim. [SIP asserted identity trust model](https://www.rfc-editor.org/rfc/rfc3325.html)

For custom dialing or header rules, copy [the Go method template](examples/parsermethod/method.go) into a package under `internal/sipparser`, import it in `cmd/sip-parser`, and register its factory alongside `standard`. Set the trunk's `method` to the registry name. The example method adds a carrier-specific DID fallback for a configured `00` international dialing prefix. Each method shares the same SIP framing, transaction extraction, and SBC access checks.

```go
map[string]sipparser.Factory{
    "standard":             sipparser.NewStandard,
    "international-prefix": parsermethod.New,
}
```

## Generate INVITEs with SIPp

[The SIPp scenario](examples/sipp/invite.xml) sends a SIP INVITE with two Via hops, transaction identifiers, asserted and preferred identities, caller and called-party fields, diversion and history, a privacy setting, a placeholder Identity token, and SDP. [The scenario data](examples/sipp/scenarios.json) changes the caller, claimed domain, and SBC fixture metadata across 14 cases. The format uses SIPp's XML scenarios and sequential CSV injection. [SIPp scenario documentation](https://sipp.readthedocs.io/en/latest/scenarios/ownscenarios.html) · [SIPp keyword reference](https://sipp.readthedocs.io/en/latest/scenarios/keywords.html)

### Generate raw SIP files

From the project directory, with Go and SIPp available in the same environment:

```sh
go run ./cmd/sipp-lab -scenario list
go run ./cmd/sipp-lab -scenario all -capture-only
```

In this Windows workspace, you can use the workspace copy of SIPp and the Linux harness through Ubuntu WSL:

```powershell
wsl.exe -d Ubuntu-24.04 -- env LD_LIBRARY_PATH=.tools/sipp-linux/usr/lib/x86_64-linux-gnu .tools/sipp-lab-linux -sipp ./.tools/sipp-linux/usr/bin/sipp -scenario all -capture-only
```

The harness receives UDP from SIPp on loopback and writes the bytes unchanged under `.local/sipp`. It also checks that the shared SIP parser can read each capture.

### Forward scenarios to the detection backend

1. Start PostgreSQL, Redis, and the evaluation API with the demo schema and policy. Apply [the SIPp lab policy](examples/sipp/lab-policy.sql) to the demo database.
2. Copy [the SIPp parser profile](examples/sipp/parser.config.json) to `.local/sip-parser-lab.json` and set the SBC certificate fingerprint. Add `sipp-lab`, `sipp-pai`, `sipp-strict-id`, and `sipp-velocity` to the backend grant for `parser-demo.pem`. That grant needs `admission` and `trust_identity_evidence: true`.
3. Restart the API to load the grant and run `sip-parser -config .local/sip-parser-lab.json`. The parser and harness need to share a loopback network. When using WSL, run both in WSL or use mirrored networking.
4. Run `go run ./cmd/sipp-lab -scenario all`, or remove `-capture-only` from the WSL command above. Use `-scenario <name>` for one case.

The harness acts as the SBC for this lab. It attaches the configured synthetic observed IP and trusted verifier result out of band when it posts the raw bytes to `POST /v1/invites` over mutual TLS. SIPp packet fields remain claims. The placeholder SIP `Identity` token has no bearing on verifier status. The harness saves each backend response and checks its action, score, detector status, and expected reason code.

| Scenario | Expected check | Expected decision |
| --- | --- | --- |
| `clean` | Authorized peer, no matches | Allow, 0 |
| `wrong-peer` | `PEER_UNAUTHORIZED` from the fixture's observed IP | Warning, 70 |
| `peer-reputation` | `PEER_IP_REPUTATION_MATCH` | Verify, 25 |
| `confirmed-fraud` | `CLAIMED_NUMBER_CONFIRMED_FRAUD` from From | Verify, 45 |
| `domain-reputation` | `CLAIMED_SIP_DOMAIN_REPUTATION_MATCH` | Verify, 15 |
| `asserted-identity-claim` | `CLAIMED_NUMBER_CONFIRMED_FRAUD` from the P-Asserted-Identity profile | Verify, 45 |
| `privacy` | `CALLER_NUMBER_MISSING` after `Privacy: id` | Allow, 0 |
| `identity-verified` | Clear, verifier ANI matches the caller claim | Allow, 0 |
| `identity-failed` | `IDENTITY_VERIFICATION_FAILED` | Verify, 30 |
| `identity-mismatch` | `VERIFIED_NUMBER_MISMATCH` | Verify, 15 |
| `identity-required-missing` | `REQUIRED_CHECK_UNAVAILABLE` on the strict trunk | Verify, partial with a null score |
| `caller-velocity` | Second unique INVITE matches `CLAIMED_CALLER_RATE_HIGH` | Allow then verify, 0 then 20 |
| `peer-velocity` | Second caller on the same peer matches `PEER_CALL_RATE_HIGH` | Allow then verify, 0 then 20 |
| `retransmission` | One SIPp datagram forwarded twice with fresh HTTP request IDs and unchanged Redis counts | Allow twice, 0 |

Use fresh Redis windows for the exact count assertions in the velocity cases. If reusing the lab, allow 60 seconds for prior call counts to expire.

## Layout

| Path | Responsibility |
| --- | --- |
| `cmd/evaluation-api` | Service wiring and mutual TLS listener |
| `cmd/dashboard-api` | Local read-only dashboard API and demo data |
| `dashboard` | Vite and TanStack dashboard |
| `cmd/sip-parser` | Raw SIP ingest service |
| `cmd/sipp-lab` | Loopback SIPp capture and scenario assertions |
| `internal/evaluationapi` | Client scope, input validation, and request deadlines |
| `internal/parserapi` | SBC and trunk profile selection and backend forwarding |
| `internal/sipparser` | SIP framing, transaction identifiers, and configurable claim extraction |
| `internal/evaluation` | Call evidence, concurrent execution, and scoring |
| `internal/detectors` | Peer authorization, reputation, velocity, and identity |
| `internal/postgres` | Policy snapshots and background audit writes |
| `migrations` | PostgreSQL schema and runtime grants |
