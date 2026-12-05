package evaluationapi

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	"calltelemetry/internal/detectors/identity"
	"calltelemetry/internal/detectors/peerauthorization"
	"calltelemetry/internal/detectors/reputation"
	"calltelemetry/internal/evaluation"
)

func TestCapturedIdentityGrantAndAdmissionAudit(t *testing.T) {
	cert := &x509.Certificate{Raw: []byte("test collector certificate")}
	fingerprint := sha256.Sum256(cert.Raw)
	entry := grant{
		Tenant: "demo", Trunks: []string{"carrier-a"}, Operations: []evaluation.Operation{evaluation.Admission},
		TrustIdentity: true,
	}
	access := &Access{grants: map[[sha256.Size]byte]grant{fingerprint: entry}}
	runner := evaluation.NewRunner(map[evaluation.Operation]evaluation.DetectorConfig{
		evaluation.PeerAuthorization: {Detector: peerauthorization.Detector{}, Concurrency: 2, Timeout: 50 * time.Millisecond},
		evaluation.Reputation:        {Detector: reputation.Detector{}, Concurrency: 2, Timeout: 50 * time.Millisecond},
		evaluation.Identity:          {Detector: identity.Detector{}, Concurrency: 2, Timeout: 50 * time.Millisecond},
	}, slog.New(slog.NewTextHandler(io.Discard, nil)))
	snapshot := &evaluation.Snapshot{
		Intelligence: map[string]*evaluation.Intelligence{"demo": {}},
		Policies: map[evaluation.Scope]*evaluation.Policy{
			{Tenant: "demo", Trunk: "carrier-a"}: {
				Version: "p1", VerifyAt: 30, Identity: &evaluation.IdentityPolicy{},
				Peers: []evaluation.Peer{{Network: netip.MustParsePrefix("192.0.2.0/24"), Transport: "udp"}},
			},
		},
	}
	var audit []evaluation.AuditRecord
	handler := NewHandler(Dependencies{
		Access: access, Runner: runner, CurrentSnapshot: func() *evaluation.Snapshot { return snapshot },
		RecordAdmission: func(record evaluation.AuditRecord) { audit = append(audit, record) },
	})
	sequence := uint32(1)
	observation := evaluation.Request{
		RequestID: "capture-1", Function: evaluation.Admission, ObservedAt: time.Now(),
		Ingress: evaluation.Ingress{TrunkID: "carrier-a", SourceIP: netip.MustParseAddr("192.0.2.1"), SourcePort: 5060, Transport: "udp"},
		SIP:     &evaluation.SIP{CallID: "call", CSeq: &sequence, ViaBranch: "z9hG4bK-branch", FromTag: "caller-tag"},
		SHAKEN:  &evaluation.SHAKENObservation{Identity: []string{"example;info=<https://ca.example/cert.pem>;ppt=shaken"}},
	}
	submit := func(input evaluation.Request) *httptest.ResponseRecorder {
		t.Helper()
		body, err := json.Marshal(input)
		if err != nil {
			t.Fatal(err)
		}
		request := httptest.NewRequest(http.MethodPost, "/v1/evaluations", bytes.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		request.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{cert}}}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	if response := submit(observation); response.Code != http.StatusForbidden || len(audit) != 0 {
		t.Fatalf("upstream identity grant authorized capture evidence: %d %s", response.Code, response.Body)
	}
	entry.AcceptSHAKEN = true
	access.grants[fingerprint] = entry
	if response := submit(observation); response.Code != http.StatusOK || len(audit) != 1 {
		t.Fatalf("authorized capture did not reach admission audit: %d %s", response.Code, response.Body)
	}
	result := audit[0].Response
	if result.Identity == nil || result.Identity.Status != "unavailable" || result.Identity.Reason != "SHAKEN_PROFILE_UNCONFIGURED" ||
		!slices.Contains(result.ReasonCodes, "SHAKEN_PROFILE_UNCONFIGURED") || result.Checks[evaluation.PeerAuthorization] != evaluation.Clear {
		t.Fatalf("missing trust profile obscured other detector results: %+v", result)
	}
	observation.SHAKEN = nil
	observation.Identity = &evaluation.IdentityEvidence{Status: "failed"}
	if response := submit(observation); response.Code != http.StatusOK || len(audit) != 2 {
		t.Fatalf("existing verifier path did not reach admission audit: %d %s", response.Code, response.Body)
	}
	result = audit[1].Response
	if result.Identity == nil || result.Identity.Status != "failed" || result.Action != "verify" ||
		result.RiskScore == nil || *result.RiskScore != 30 {
		t.Fatalf("existing identity scoring changed: %+v", result)
	}
}
