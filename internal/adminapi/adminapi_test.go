package adminapi

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func validTrunk(id string) Trunk {
	return Trunk{
		ID: id, VerifyAt: 50,
		Velocity: Velocity{Caller10sLimit: 3, Caller60sLimit: 10, Peer60sLimit: 100},
		Peers:    []Peer{{Network: "192.0.2.0/24", Transport: "udp"}},
	}
}

// Trunk validation guards the evaluator against a policy it cannot apply.
func TestTrunkValidation(t *testing.T) {
	trunk := validTrunk("a")
	trunk.Peers = []Peer{{Network: "198.51.100.0/24", Transport: "tcp"}, {Network: "192.0.2.0/24", Transport: "udp"}}
	if err := trunk.validate(); err != nil {
		t.Fatalf("valid trunk rejected: %v", err)
	}
	if trunk.Peers[0].Network != "192.0.2.0/24" {
		t.Fatal("peers are not sorted after validation")
	}
	for name, mutate := range map[string]func(*Trunk){
		"verify_at zero":            func(t *Trunk) { t.VerifyAt = 0 },
		"verify_at above 100":       func(t *Trunk) { t.VerifyAt = 101 },
		"required but disabled":     func(t *Trunk) { t.Identity.Required = true },
		"zero velocity limit":       func(t *Trunk) { t.Velocity.Peer60sLimit = 0 },
		"peers null":                func(t *Trunk) { t.Peers = nil },
		"host bits in network":      func(t *Trunk) { t.Peers[0].Network = "192.0.2.1/24" },
		"unknown transport":         func(t *Trunk) { t.Peers[0].Transport = "http" },
		"duplicate peer":            func(t *Trunk) { t.Peers = append(t.Peers, t.Peers[0]) },
		"ID with surrounding space": func(t *Trunk) { t.ID = " a" },
	} {
		t.Run(name, func(t *testing.T) {
			trunk := validTrunk("a")
			mutate(&trunk)
			if err := trunk.validate(); err == nil {
				t.Fatal("expected an InvalidConfig error")
			}
		})
	}
}

func TestIndicatorValidation(t *testing.T) {
	for _, test := range []struct {
		indicator Indicator
		valid     bool
	}{
		{Indicator{Kind: "phone", Value: "+12025550123", Source: "s", Confidence: 90, ConfirmedFraud: true}, true},
		{Indicator{Kind: "peer_ip", Value: "203.0.113.0/24", Source: "s", Confidence: 80}, true},
		{Indicator{Kind: "peer_ip", Value: "203.0.113.7", Source: "s"}, true},
		{Indicator{Kind: "domain", Value: "bad.example", Source: "s"}, true},
		{Indicator{Kind: "phone", Value: "0901234567", Source: "s"}, false},
		{Indicator{Kind: "domain", Value: "bad.example", Source: "s", ConfirmedFraud: true}, false},
		{Indicator{Kind: "peer_ip", Value: "not-an-ip", Source: "s"}, false},
		{Indicator{Kind: "email", Value: "x", Source: "s"}, false},
		{Indicator{Kind: "phone", Value: "+12025550123", Source: "s", Confidence: 101}, false},
	} {
		if err := test.indicator.validate(); (err == nil) != test.valid {
			t.Errorf("%+v: validate() = %v, want valid=%v", test.indicator, err, test.valid)
		}
	}
}

// Merge keeps existing entries and overwrites those with the same key; replace
// demands both arrays so an omitted field cannot wipe a tenant's policy.
func TestBundleMergeAndReplaceRules(t *testing.T) {
	existing := Bundle{SchemaVersion: 1, Trunks: []Trunk{validTrunk("a"), validTrunk("b")}}
	changed := validTrunk("b")
	changed.VerifyAt = 90
	existing.merge(Bundle{Trunks: []Trunk{changed, validTrunk("c")}})
	existing.Sort()
	if len(existing.Trunks) != 3 || existing.Trunks[1].VerifyAt != 90 {
		t.Fatalf("merge result %+v", existing.Trunks)
	}
	if err := (&Bundle{SchemaVersion: 1, Trunks: []Trunk{}}).validate(true); err == nil {
		t.Fatal("replace without indicators was accepted")
	}
	if err := (&Bundle{SchemaVersion: 2}).validate(false); err == nil {
		t.Fatal("unknown schema version was accepted")
	}
	duplicate := Bundle{SchemaVersion: 1, Trunks: []Trunk{validTrunk("a"), validTrunk("a")}}
	if err := duplicate.validate(false); err == nil {
		t.Fatal("duplicate trunk IDs were accepted")
	}
}

// memoryStore mimics the PostgreSQL store's optimistic concurrency check.
type memoryStore struct{ bundle Bundle }

func (m *memoryStore) ReadConfiguration(context.Context, string) (Bundle, error) {
	return m.bundle, nil
}

func (m *memoryStore) UpdateConfiguration(_ context.Context, edit Edit) (Bundle, error) {
	tag, _ := m.bundle.ETag()
	if tag != edit.ExpectedETag {
		return Bundle{}, ErrStaleConfig
	}
	next := m.bundle
	next.Trunks = append([]Trunk(nil), m.bundle.Trunks...)
	if err := edit.Apply(&next); err != nil {
		return Bundle{}, err
	}
	m.bundle = next
	return next, nil
}

var (
	readerCert = &x509.Certificate{Raw: []byte("reader")}
	writerCert = &x509.Certificate{Raw: []byte("writer")}
)

func testHandler(t *testing.T) (http.Handler, *memoryStore) {
	t.Helper()
	store := &memoryStore{bundle: Bundle{SchemaVersion: 1, Trunks: []Trunk{validTrunk("a")}, Indicators: []Indicator{}}}
	access := Access{
		sha256.Sum256(readerCert.Raw): {Tenant: "demo"},
		sha256.Sum256(writerCert.Raw): {Tenant: "demo", Write: true},
	}
	return NewHandler(access, store, slog.New(slog.NewTextHandler(io.Discard, nil))), store
}

func call(handler http.Handler, cert *x509.Certificate, method, path, etag, body string) *httptest.ResponseRecorder {
	request := httptest.NewRequest(method, path, strings.NewReader(body))
	if cert != nil {
		request.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
	}
	if body != "" {
		request.Header.Set("Content-Type", "application/json")
	}
	if etag != "" {
		request.Header.Set("If-Match", etag)
	}
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

// The admin API enforces read/write grants, requires If-Match on every write,
// and rejects a write based on a stale ETag.
func TestAdminHandlerAccessAndOptimisticLocking(t *testing.T) {
	handler, store := testHandler(t)
	if response := call(handler, nil, http.MethodGet, "/v1/config", "", ""); response.Code != http.StatusForbidden {
		t.Fatalf("anonymous read returned %d", response.Code)
	}
	read := call(handler, readerCert, http.MethodGet, "/v1/config", "", "")
	etag := read.Header().Get("ETag")
	if read.Code != http.StatusOK || etag == "" {
		t.Fatalf("read returned %d without ETag", read.Code)
	}
	patch := `{"velocity":{"enabled":true}}`
	if response := call(handler, readerCert, http.MethodPatch, "/v1/config/trunks/a/features", etag, patch); response.Code != http.StatusForbidden {
		t.Fatalf("read-only certificate wrote: %d", response.Code)
	}
	if response := call(handler, writerCert, http.MethodPatch, "/v1/config/trunks/a/features", "", patch); response.Code != http.StatusPreconditionRequired {
		t.Fatalf("write without If-Match returned %d", response.Code)
	}
	response := call(handler, writerCert, http.MethodPatch, "/v1/config/trunks/a/features", etag, patch)
	if response.Code != http.StatusOK || !store.bundle.Trunks[0].Velocity.Enabled {
		t.Fatalf("feature patch returned %d: %s", response.Code, response.Body)
	}
	if response := call(handler, writerCert, http.MethodPatch, "/v1/config/trunks/a/features", etag, patch); response.Code != http.StatusPreconditionFailed {
		t.Fatalf("stale ETag returned %d", response.Code)
	}
}

func TestAdminHandlerRejectsBadWrites(t *testing.T) {
	handler, store := testHandler(t)
	etag, _ := store.bundle.ETag()
	trunk, _ := json.Marshal(validTrunk("other"))
	for name, test := range map[string]struct {
		method, path, body string
		want               int
	}{
		"trunk ID differs from route": {http.MethodPut, "/v1/config/trunks/a", string(trunk), http.StatusBadRequest},
		"unknown JSON field":          {http.MethodPut, "/v1/config/trunks/a", `{"verify_at":50,"extra":1}`, http.StatusBadRequest},
		"patch of missing trunk":      {http.MethodPatch, "/v1/config/trunks/zz/features", `{"identity":{"enabled":true}}`, http.StatusNotFound},
		"empty feature patch":         {http.MethodPatch, "/v1/config/trunks/a/features", `{}`, http.StatusBadRequest},
		"unknown import mode":         {http.MethodPost, "/v1/config/import?mode=wipe", `{"schema_version":1}`, http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			if response := call(handler, writerCert, test.method, test.path, etag, test.body); response.Code != test.want {
				t.Fatalf("returned %d, want %d: %s", response.Code, test.want, response.Body)
			}
		})
	}
	request := httptest.NewRequest(http.MethodPut, "/v1/config/trunks/a", strings.NewReader(`{}`))
	request.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{writerCert}}}
	request.Header.Set("If-Match", etag)
	request.Header.Set("Content-Type", "text/plain")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusUnsupportedMediaType {
		t.Fatalf("non-JSON content type returned %d", response.Code)
	}
}

func TestLoadAdminAccess(t *testing.T) {
	sum := sha256.Sum256([]byte("x"))
	dir := t.TempDir()
	write := func(content string) string {
		path := filepath.Join(dir, "access.json")
		os.WriteFile(path, []byte(content), 0o600)
		return path
	}
	access, err := LoadAccess(write(`[{"certificate_sha256":"` + hex.EncodeToString(sum[:]) + `","tenant_id":"demo","write":true}]`))
	if err != nil || !access[sum].Write {
		t.Fatalf("valid admin access rejected: %v", err)
	}
	for _, bad := range []string{`[]`, `[{"certificate_sha256":"00","tenant_id":"demo"}]`, `[{"certificate_sha256":"` + hex.EncodeToString(sum[:]) + `","tenant_id":" demo"}]`} {
		if _, err := LoadAccess(write(bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
