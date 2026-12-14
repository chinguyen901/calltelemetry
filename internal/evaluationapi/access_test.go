package evaluationapi

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"calltelemetry/internal/evaluation"
)

var testFingerprint = func() string {
	sum := sha256.Sum256([]byte("sbc certificate"))
	return hex.EncodeToString(sum[:])
}()

func writeAccess(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "access.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// The SBC access file is the only list of who may call the evaluator, so any
// ambiguity (unknown field, duplicate certificate, missing scope) must refuse
// to start the service rather than guess.
func TestLoadAccess(t *testing.T) {
	valid := `[{"certificate_sha256":"` + testFingerprint + `","tenant_id":"demo","trunks":["carrier-a"],"operations":["admission"]}]`
	access, err := LoadAccess(writeAccess(t, valid))
	if err != nil {
		t.Fatal(err)
	}
	cert := &x509.Certificate{Raw: []byte("sbc certificate")}
	if entry, ok := access.client(&tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}); !ok || entry.Tenant != "demo" {
		t.Fatalf("granted certificate not found: %+v %v", entry, ok)
	}
	if _, ok := access.client(&tls.ConnectionState{}); ok {
		t.Fatal("an unauthenticated connection matched a grant")
	}

	grant := func(fields string) string {
		return `{"certificate_sha256":"` + testFingerprint + `",` + fields + `}`
	}
	for name, content := range map[string]string{
		"empty array":         `[]`,
		"unknown field":       `[` + grant(`"tenant_id":"demo","trunks":["a"],"operations":["admission"],"admin":true`) + `]`,
		"missing trunks":      `[` + grant(`"tenant_id":"demo","trunks":[],"operations":["admission"]`) + `]`,
		"internal operation":  `[` + grant(`"tenant_id":"demo","trunks":["a"],"operations":["identity"]`) + `]`,
		"bad fingerprint":     `[{"certificate_sha256":"abc","tenant_id":"demo","trunks":["a"],"operations":["admission"]}]`,
		"duplicate cert":      `[` + grant(`"tenant_id":"a","trunks":["a"],"operations":["admission"]`) + `,` + grant(`"tenant_id":"b","trunks":["b"],"operations":["admission"]`) + `]`,
		"two JSON documents":  valid + valid,
		"larger than one MiB": `[` + strings.Repeat(" ", 1<<20) + `]`,
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := LoadAccess(writeAccess(t, content)); err == nil {
				t.Fatal("expected the access file to be rejected")
			}
		})
	}
	if _, err := LoadAccess(""); err == nil {
		t.Fatal("an empty path must be rejected")
	}
}

// /readyz reports ready only once a policy snapshot with at least one trunk
// is loaded; an SBC without a client certificate is refused.
func TestReadinessAndUnauthenticatedEvaluation(t *testing.T) {
	var snapshot *evaluation.Snapshot
	handler := NewHandler(Dependencies{
		Access:          &Access{},
		CurrentSnapshot: func() *evaluation.Snapshot { return snapshot },
	})
	get := func(method, path string) int {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, httptest.NewRequest(method, path, nil))
		return response.Code
	}
	if code := get(http.MethodGet, "/readyz"); code != http.StatusServiceUnavailable {
		t.Fatalf("readyz without a snapshot returned %d", code)
	}
	snapshot = &evaluation.Snapshot{Policies: map[evaluation.Scope]*evaluation.Policy{{Tenant: "t", Trunk: "a"}: {}}}
	if code := get(http.MethodGet, "/readyz"); code != http.StatusOK {
		t.Fatalf("readyz with a policy returned %d", code)
	}
	if code := get(http.MethodPost, "/v1/evaluations"); code != http.StatusForbidden {
		t.Fatalf("evaluation without a client certificate returned %d", code)
	}
}
