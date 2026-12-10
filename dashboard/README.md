# Call Telemetry Dashboard

A local operations prototype inspired by the [Call Telemetry project for Cisco Unified Communications Manager](https://github.com/calltelemetry/calltelemetry). It shows the SIP admission decisions recorded by this workspace's Go evaluator. Scores range from 0 to 100, and a missing score remains unavailable. The action is what the evaluator proposed. The SBC owns the final routing decision.

## Run with sample data

Use Go 1.27.4 or later, Node.js 20.19+ or 22.12+, and pnpm. On this Windows workspace, the bundled Go executable is at `.\.tools\go\bin\go.exe`.

From the repository root:

```powershell
go run ./cmd/dashboard-api -demo
```

In a second terminal:

```powershell
cd dashboard
pnpm install
pnpm dev
```

Open [the dashboard](http://127.0.0.1:5173/). Demo records are generated relative to API startup and labeled as sample data. `pnpm build` type-checks and builds the frontend. `pnpm preview` serves the build on port 4173 through the same local API proxy.

## Configure call rules

Open **Features & rules** and select a trunk to see which admission features its policy requires or enables. Choose **Add rule** to select an evidence type, pattern, and trigger. Use **Edit** to change the pattern or trigger, or to disable the rule. **Test a match** checks saved enabled rules with the evaluator's matcher using sample inputs. Demo edits last until the demo API restarts.

| Match on | Examples | Matching behavior |
| --- | --- | --- |
| Caller number | `+12025550123`, `+1202555*` | Exact international number or trailing wildcard for the claimed caller number |
| SIP domain | `voice.example.net`, `*.example.net` | Exact domain or any subdomain of the given host. A wildcard excludes the host itself. |

**Add reputation score** contributes 20 points for a caller-number match or 15 for a domain match. Each evidence kind contributes its strongest score, so a rule and an existing indicator for the same kind do not stack. **Require verification** also proposes verification below the trunk's normal score threshold. Configured rejection of an unauthorized SIP peer takes precedence. When several enabled rules match, one rule per evidence kind applies. Verification takes priority over scoring, and exact or more specific patterns take priority within the same trigger.

Rules operate on the normalized caller and SIP domain claims supplied to the evaluator. The evaluation records the matching rule ID and revision in the reputation finding source. The number and domain match test reports rule effects independently of the other admission detectors.

## Connect to real audit data

1. Set up PostgreSQL and the evaluator using the [backend instructions](../README.md#local-environment).
2. Apply [migration 002](../migrations/002_dashboard.sql) to that database with your migration account. Create a distinct login for the dashboard and grant it membership in `calltelemetry_dashboard` using your normal database credential provisioning. For example, in psql as the database administrator:

   ```sql
   create role calltelemetry_dashboard_local login;
   grant calltelemetry_dashboard to calltelemetry_dashboard_local;
   ```

   Use psql's `\password calltelemetry_dashboard_local` command to set a password if the database uses password authentication.
3. Provide the tenant and the connection string for that login to the dashboard API process:

   ```powershell
   $env:DASHBOARD_TENANT = 'demo'
   $env:DASHBOARD_DATABASE_URL = '<read-only PostgreSQL connection string>'
   go run ./cmd/dashboard-api
   ```

The frontend continues to use the same local URL. For an evaluator readiness check, also set `DASHBOARD_EVALUATOR_URL` to the evaluator's HTTPS origin and set `DASHBOARD_TLS_CERT_FILE`, `DASHBOARD_TLS_KEY_FILE`, and `DASHBOARD_TLS_CA_FILE` to the dashboard probe's PEM files. The dashboard uses the client certificate only for the evaluator's `GET /readyz`. The probe needs a certificate trusted by the evaluator's client CA.

Apply [migration 004](../migrations/004_call_rules.sql) to expose features and rules in live mode. The existing dashboard database role can view rules and test matches. To enable editing, grant the rule editor role to the dashboard login:

```sql
grant calltelemetry_rule_editor to calltelemetry_dashboard_local;
```

The dashboard and evaluator use the same PostgreSQL database. The evaluator picks up saved rules on its policy snapshot refresh, normally within 10 seconds. A trunk removed through management configuration also removes its rules. Rule edits are scoped to the selected trunk and the dashboard's configured tenant.

The API serves one configured tenant and binds to `127.0.0.1:8090`. Vite proxies `/api/dashboard` from loopback only. If you run the API on another port using `-port`, set `DASHBOARD_API_ORIGIN` in the Vite process to match. This is a local operator prototype. The database connection and optional mutual TLS credentials stay in the Go process.

## API

| Route | Behavior |
| --- | --- |
| `GET /api/dashboard/overview` | Counts and time buckets grouped by proposed action |
| `GET /api/dashboard/evaluations` | Newest audit records first, with detail fields and server pagination |
| `GET /api/dashboard/status` | Data mode, audit access, and optional evaluator readiness |
| `GET /api/dashboard/features` | Available trunks, feature settings, and rule editing access |
| `GET /api/dashboard/rules?trunk=...` | Saved rules for the selected trunk |
| `POST /api/dashboard/rules` | Create a rule |
| `PUT /api/dashboard/rules/{id}` | Update a rule using its current revision |
| `POST /api/dashboard/rules/test` | Test enabled rules with a caller number, a SIP domain, or both |

Both data endpoints accept `range=1h\|24h\|7d`. The evaluations endpoint also accepts `action=allow\|verify\|warning`, `q` for trunk, request ID, or reason-code matches, and `page` and `limit` for pagination. The overview and list use the audit record's creation time for their rolling windows. The details also show when the SBC observed the INVITE. Call totals reflect persisted audit records and inherit the [audit writer's delivery behavior](../README.md#evaluate-an-invite).
