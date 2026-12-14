package evaluation

import (
	"net/netip"
	"strings"
	"testing"
	"time"
)

func validAdmission() Request {
	cseq := uint32(1)
	return Request{
		RequestID:  "req-1",
		Function:   Admission,
		ObservedAt: time.Date(2026, 12, 14, 0, 0, 0, 0, time.UTC),
		Ingress:    Ingress{TrunkID: "trunk-a", SourceIP: netip.MustParseAddr("192.0.2.10"), SourcePort: 5060, Transport: "udp"},
		SIP:        &SIP{CallID: "call@host", CSeq: &cseq, ViaBranch: "z9hG4bK-1", FromTag: "tag-1", ClaimedANIE164: "+12025550123"},
	}
}

// Request.Validate is the trust boundary for everything the SBC sends: every
// rejection below is input that must never reach a detector.
func TestRequestValidate(t *testing.T) {
	if err := validAdmission().Validate(); err != nil {
		t.Fatalf("valid admission rejected: %v", err)
	}
	for _, test := range []struct {
		name   string
		mutate func(*Request)
		want   string
	}{
		{"empty request ID", func(r *Request) { r.RequestID = "" }, "request_id"},
		{"request ID with whitespace", func(r *Request) { r.RequestID = "a b" }, "request_id"},
		{"internal-only operation", func(r *Request) { r.Function = Identity }, "function"},
		{"missing timestamp", func(r *Request) { r.ObservedAt = time.Time{} }, "observed_at"},
		{"scoped IPv6 address", func(r *Request) { r.Ingress.SourceIP = netip.MustParseAddr("fe80::1%eth0") }, "source_ip"},
		{"port zero", func(r *Request) { r.Ingress.SourcePort = 0 }, "source_port"},
		{"unknown transport", func(r *Request) { r.Ingress.Transport = "quic" }, "transport"},
		{"admission without SIP", func(r *Request) { r.SIP = nil }, "sip transaction"},
		{"admission without CSeq", func(r *Request) { r.SIP.CSeq = nil }, "cseq"},
		{"non-E.164 caller", func(r *Request) { r.SIP.ClaimedANIE164 = "0901234567" }, "claimed_ani_e164"},
		{"invalid domain", func(r *Request) { r.SIP.Domains = []string{"bad_domain"} }, "domains"},
		{"too many domains", func(r *Request) { r.SIP.Domains = strings.Split("a,b,c,d,e,f,g,h,i", ",") }, "eight"},
		{"verified identity without number", func(r *Request) { r.Identity = &IdentityEvidence{Status: "verified"} }, "verified_ani_e164"},
		{"failed identity with attestation", func(r *Request) { r.Identity = &IdentityEvidence{Status: "failed", Attestation: "A"} }, "verified identity"},
		{"both identity sources", func(r *Request) {
			r.Identity = &IdentityEvidence{Status: "missing"}
			r.SHAKEN = &SHAKENObservation{}
		}, "shaken evidence requires"},
		{"SHAKEN on a diagnostic request", func(r *Request) { r.Function = Reputation; r.SHAKEN = &SHAKENObservation{} }, "shaken evidence requires"},
	} {
		t.Run(test.name, func(t *testing.T) {
			request := validAdmission()
			test.mutate(&request)
			err := request.Validate()
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("error %v, want one mentioning %q", err, test.want)
			}
		})
	}
}

// Diagnostic operations may omit SIP evidence entirely.
func TestDiagnosticRequestMayOmitSIP(t *testing.T) {
	request := validAdmission()
	request.Function = PeerAuthorization
	request.SIP = nil
	if err := request.Validate(); err != nil {
		t.Fatalf("diagnostic request without SIP rejected: %v", err)
	}
}

func TestSHAKENObservationLimits(t *testing.T) {
	for _, test := range []struct {
		name     string
		evidence SHAKENObservation
		valid    bool
	}{
		{"complete", SHAKENObservation{Identity: []string{"eyJ.a.b;info=<https://cert>"}, Origin: []string{"+12025550123"}, Destination: "+12025550188"}, true},
		{"control character in header", SHAKENObservation{Identity: []string{"a\x00b"}}, false},
		{"non-E.164 origin", SHAKENObservation{Origin: []string{"12025550123"}}, false},
		{"too many identity headers", SHAKENObservation{Identity: []string{"a", "b", "c", "d", "e"}}, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if err := test.evidence.Validate(); (err == nil) != test.valid {
				t.Fatalf("Validate() = %v, want valid=%v", err, test.valid)
			}
		})
	}
}

func TestNumberAndDomainNormalization(t *testing.T) {
	for number, valid := range map[string]bool{"+12025550123": true, "+0123": false, "12025550123": false, "+1234567890123456": false} {
		if ValidNumber(number) != valid {
			t.Errorf("ValidNumber(%q) = %v, want %v", number, !valid, valid)
		}
	}
	if domain, ok := NormalizeDomain("PBX.Example.NET."); !ok || domain != "pbx.example.net" {
		t.Errorf("NormalizeDomain lowercases and strips the root dot, got %q %v", domain, ok)
	}
	if _, ok := NormalizeDomain("-bad.example"); ok {
		t.Error("NormalizeDomain accepted a label starting with a hyphen")
	}
}

// The transaction key must be stable for retransmissions and differ per trunk
// so velocity never counts one INVITE twice or merges two tenants.
func TestTransactionKey(t *testing.T) {
	sip := *validAdmission().SIP
	a := TransactionKey(Scope{"tenant", "trunk-a"}, sip)
	if a != TransactionKey(Scope{"tenant", "trunk-a"}, sip) {
		t.Fatal("transaction key is not deterministic")
	}
	if a == TransactionKey(Scope{"tenant", "trunk-b"}, sip) {
		t.Fatal("transaction key ignores the trunk")
	}
}
