package postgres_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"calltelemetry/internal/adminapi"
	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/mtls"
	"calltelemetry/internal/postgres"
	"github.com/jackc/pgx/v5"
)

func TestAdminConfiguration(t *testing.T) {
	databaseURL := os.Getenv("CALLTELEMETRY_ADMIN_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set CALLTELEMETRY_ADMIN_TEST_DATABASE_URL to a disposable empty PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	setup, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close(context.Background())
	for _, name := range []string{"001_evaluation.sql", "003_admin.sql"} {
		sql, err := os.ReadFile(filepath.Join("..", "..", "migrations", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := setup.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	_, err = setup.Exec(ctx, `
		create role config_test_operator login;
		grant calltelemetry_admin to config_test_operator;
		create role config_test_evaluator login;
		grant calltelemetry_runtime to config_test_evaluator;
		insert into calltelemetry.tenants values ('demo'), ('other');
		insert into calltelemetry.sip_trunks (tenant_id, trunk_id, policy_version) values ('other', 'other-carrier', 'other-v1');`)
	if err != nil {
		t.Fatal(err)
	}
	operator := asRole(t, ctx, databaseURL, "config_test_operator")
	defer operator.Close()
	evaluator := asRole(t, ctx, databaseURL, "config_test_evaluator")
	defer evaluator.Close()

	logger := slog.New(slog.NewTextHandler(os.Stderr, nil))
	handler := adminapi.NewHandler(adminapi.Access{
		mtls.Fingerprint([]byte("writer")): {Tenant: "demo", Write: true},
		mtls.Fingerprint([]byte("reader")): {Tenant: "demo"},
		mtls.Fingerprint([]byte("other")):  {Tenant: "other"},
	}, operator, logger)
	request := func(actor, method, path, tag, body string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, path, strings.NewReader(body))
		req.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{{Raw: []byte(actor)}}}}
		if tag != "" {
			req.Header.Set("If-Match", tag)
		}
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, req)
		return response
	}
	must := func(response *httptest.ResponseRecorder, status int) *httptest.ResponseRecorder {
		t.Helper()
		if response.Code != status {
			t.Fatalf("got HTTP %d, want %d: %s", response.Code, status, response.Body.String())
		}
		return response
	}
	decode := func(response *httptest.ResponseRecorder) adminapi.Bundle {
		t.Helper()
		var config adminapi.Bundle
		if err := json.NewDecoder(response.Body).Decode(&config); err != nil {
			t.Fatal(err)
		}
		return config
	}

	const configURL = "/v1/config"
	const importURL = configURL + "/import"
	const featureURL = configURL + "/trunks/carrier-a/features"
	must(request("unknown", http.MethodGet, configURL, "", ""), http.StatusForbidden)
	initial := must(request("reader", http.MethodGet, configURL, "", ""), http.StatusOK)
	tag := initial.Header().Get("ETag")
	must(request("reader", http.MethodPost, importURL, tag, "{}"), http.StatusForbidden)
	must(request("writer", http.MethodPost, importURL, "", "{}"), http.StatusPreconditionRequired)

	const fixture = `{"schema_version":1,"trunks":[{"trunk_id":"carrier-a","verify_at":30,"velocity":{"enabled":false,"required":false,"caller_10s_limit":10,"caller_60s_limit":30,"peer_60s_limit":300},"identity":{"enabled":false,"required":false},"peers":[{"network":"203.0.113.0/24","transport":"udp"}]}],"indicators":[{"kind":"phone","value":"+12025550123","source":"test","confidence":80,"confirmed_fraud":true,"expires_at":null}]}`
	created := must(request("writer", http.MethodPost, importURL, tag, fixture), http.StatusOK)
	createdTag := created.Header().Get("ETag")
	before := decode(created)
	if len(before.Trunks) != 1 || len(before.Indicators) != 1 || before.Indicators[0].Source != "test" {
		t.Fatalf("unexpected imported bundle: %+v", before)
	}
	other := decode(must(request("other", http.MethodGet, configURL, "", ""), http.StatusOK))
	if len(other.Trunks) != 1 || other.Trunks[0].ID != "other-carrier" || len(other.Indicators) != 0 {
		t.Fatalf("export escaped the tenant scope: %+v", other)
	}
	must(request("writer", http.MethodPatch, featureURL, tag, `{"velocity":{"enabled":true}}`), http.StatusPreconditionFailed)

	updated := must(request("writer", http.MethodPatch, featureURL, createdTag,
		`{"velocity":{"enabled":true,"required":true},"identity":{"enabled":true}}`), http.StatusOK)
	updatedTag := updated.Header().Get("ETag")
	changed := decode(updated)
	if updatedTag == createdTag || changed.Trunks[0].PolicyVersion == before.Trunks[0].PolicyVersion {
		t.Fatal("feature update did not change the bundle and policy versions")
	}
	must(request("writer", http.MethodPatch, featureURL, updatedTag,
		`{"velocity":{"enabled":false}}`), http.StatusBadRequest)
	if got := must(request("writer", http.MethodGet, configURL, "", ""), http.StatusOK).Header().Get("ETag"); got != updatedTag {
		t.Fatalf("invalid feature edit changed ETag to %s", got)
	}

	snapshot, err := evaluator.LoadSnapshot(ctx)
	if err != nil {
		t.Fatal(err)
	}
	policy := snapshot.Policies[evaluation.Scope{Tenant: "demo", Trunk: "carrier-a"}]
	if policy == nil || policy.Velocity == nil || !policy.Velocity.Required || policy.Identity == nil ||
		len(policy.Peers) != 1 || len(snapshot.Intelligence["demo"].Numbers["+12025550123"]) != 1 {
		t.Fatalf("evaluator did not load managed configuration: %+v", policy)
	}

	results := make(chan int, 2)
	go func() {
		results <- request("writer", http.MethodPatch, featureURL, updatedTag, `{"velocity":{"required":false}}`).Code
	}()
	go func() {
		results <- request("writer", http.MethodPatch, featureURL, updatedTag, `{"identity":{"required":true}}`).Code
	}()
	statuses := []int{<-results, <-results}
	slices.Sort(statuses)
	if !slices.Equal(statuses, []int{http.StatusOK, http.StatusPreconditionFailed}) {
		t.Fatalf("concurrent writes returned %v", statuses)
	}

	exported := must(request("reader", http.MethodGet, configURL+"/export", "", ""), http.StatusOK)
	exportedTag := exported.Header().Get("ETag")
	payload, err := io.ReadAll(exported.Body)
	if err != nil || exported.Header().Get("Content-Disposition") == "" {
		t.Fatalf("export failed: %v", err)
	}
	if tag := must(request("writer", http.MethodPost, importURL+"?mode=replace", exportedTag, string(payload)), http.StatusOK).Header().Get("ETag"); tag != exportedTag {
		t.Fatalf("reimporting the export changed its version to %s", tag)
	}
	must(request("writer", http.MethodPost, importURL+"?mode=replace", exportedTag,
		`{"schema_version":1,"trunks":[]}`), http.StatusBadRequest)
	trunkBody, err := json.Marshal(before.Trunks[0])
	if err != nil {
		t.Fatal(err)
	}
	put := must(request("writer", http.MethodPut, configURL+"/trunks/carrier-a", exportedTag, string(trunkBody)), http.StatusOK)
	putTag := put.Header().Get("ETag")
	if got := decode(put).Trunks[0]; got.Velocity.Enabled || got.Identity.Enabled || got.PolicyVersion == before.Trunks[0].PolicyVersion {
		t.Fatalf("PUT did not apply the supplied settings with a new version: %+v", got)
	}
	empty := decode(must(request("writer", http.MethodPost, importURL+"?mode=replace", putTag,
		`{"schema_version":1,"trunks":[],"indicators":[]}`), http.StatusOK))
	if len(empty.Trunks) != 0 || len(empty.Indicators) != 0 {
		t.Fatal("replace left removed configuration in place")
	}

	var count int
	if err := setup.QueryRow(ctx, "select count(*) from calltelemetry.configuration_audit where tenant_id = 'demo'").Scan(&count); err != nil || count != 5 {
		t.Fatalf("expected five committed changes in the audit, got %d: %v", count, err)
	}
}

func asRole(t *testing.T, ctx context.Context, databaseURL, role string) *postgres.Store {
	t.Helper()
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	parsed.User = url.User(role)
	store, err := postgres.Open(ctx, parsed.String())
	if err != nil {
		t.Fatal(err)
	}
	return store
}
