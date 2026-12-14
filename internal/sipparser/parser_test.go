package sipparser

import (
	"errors"
	"slices"
	"strings"
	"testing"

	"calltelemetry/internal/evaluation"
)

// invite builds a CRLF-framed INVITE from header lines (LF-separated here for
// readability) and an optional body with a matching Content-Length.
func invite(headers string, extra ...string) []byte {
	lines := strings.Split(strings.TrimSpace(headers), "\n")
	lines = append(lines, extra...)
	return []byte(strings.Join(lines, "\r\n") + "\r\nContent-Length: 0\r\n\r\n")
}

const baseHeaders = `INVITE sip:+12025550188@call-center.example SIP/2.0
Via: SIP/2.0/UDP 192.0.2.55:5060;branch=z9hG4bK-55
From: "Caller" <sip:+12025550123@carrier.example>;tag=tag-12
To: <sip:+12025550188@call-center.example>
Call-ID: ab71@sbc.example
CSeq: 1 INVITE`

func standardParser(t *testing.T, options string) Parser {
	t.Helper()
	parser, err := NewStandard([]byte(options))
	if err != nil {
		t.Fatal(err)
	}
	return parser
}

// A well-formed INVITE yields its transaction identifiers plus the claimed
// caller, called number and domains from the default sources.
func TestParseInviteExtractsTransactionAndClaims(t *testing.T) {
	sip, err := ParseInvite(invite(baseHeaders), standardParser(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if sip.CallID != "ab71@sbc.example" || *sip.CSeq != 1 || sip.ViaBranch != "z9hG4bK-55" || sip.FromTag != "tag-12" {
		t.Fatalf("transaction fields %+v", sip)
	}
	if sip.ClaimedANIE164 != "+12025550123" || sip.CalledE164 != "+12025550188" {
		t.Fatalf("numbers %q -> %q", sip.ClaimedANIE164, sip.CalledE164)
	}
	if !slices.Equal(sip.Domains, []string{"call-center.example", "carrier.example"}) {
		t.Fatalf("domains %v", sip.Domains)
	}
}

// Privacy: id hides the caller's identity, so neither the number nor the
// domains may be forwarded as claims.
func TestParseInviteHonorsPrivacy(t *testing.T) {
	sip, err := ParseInvite(invite(baseHeaders, "Privacy: id"), standardParser(t, ""))
	if err != nil {
		t.Fatal(err)
	}
	if sip.ClaimedANIE164 != "" || sip.Domains != nil || sip.CalledE164 == "" {
		t.Fatalf("private call leaked claims: %+v", sip)
	}
}

// Every rejection below is a malformed or non-initial INVITE that must not be
// turned into an evaluation request.
func TestParseInviteRejectsBadMessages(t *testing.T) {
	parser := standardParser(t, "")
	for _, test := range []struct {
		name string
		raw  []byte
		want error
	}{
		{"LF-only framing", []byte(strings.ReplaceAll(string(invite(baseHeaders)), "\r\n", "\n")), ErrMalformed},
		{"not an INVITE", invite(strings.Replace(strings.Replace(baseHeaders, "INVITE sip", "OPTIONS sip", 1), "1 INVITE", "1 OPTIONS", 1)), ErrInviteRequired},
		{"re-INVITE with To tag", invite(strings.Replace(baseHeaders, "call-center.example>", "call-center.example>;tag=x", 1)), ErrInviteRequired},
		{"missing From tag", invite(strings.Replace(baseHeaders, ";tag=tag-12", "", 1)), ErrMalformed},
		{"duplicate Call-ID", invite(baseHeaders, "Call-ID: other"), ErrMalformed},
		{"body longer than Content-Length", append(invite(baseHeaders), "v=0"...), ErrMalformed},
		{"oversized message", append(invite(baseHeaders), make([]byte, MaxMessageBytes)...), ErrMalformed},
		{"control byte in header", invite(baseHeaders, "X-Bad: a\x01b"), ErrMalformed},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, err := ParseInvite(test.raw, parser); !errors.Is(err, test.want) {
				t.Fatalf("error %v, want %v", err, test.want)
			}
		})
	}
}

// Trunk options choose where claims come from: here P-Asserted-Identity is
// preferred for the caller, and visual separators in a tel URI are removed.
func TestStandardParserCustomSources(t *testing.T) {
	parser := standardParser(t, `{"caller_sources":["P-Asserted-Identity","from"],"domain_sources":["from"]}`)
	sip, err := ParseInvite(invite(baseHeaders, "P-Asserted-Identity: <tel:+1-202-555-0100>"), parser)
	if err != nil {
		t.Fatal(err)
	}
	if sip.ClaimedANIE164 != "+12025550100" || !slices.Equal(sip.Domains, []string{"carrier.example"}) {
		t.Fatalf("got caller %q domains %v", sip.ClaimedANIE164, sip.Domains)
	}
}

func TestNewStandardRejectsBadOptions(t *testing.T) {
	for _, options := range []string{
		`{"unknown":[]}`,
		`{"caller_sources":["bad header"]}`,
		`{"caller_sources":["a","b","c","d","e","f","g","h","i"]}`,
		`{} {}`,
	} {
		if _, err := NewStandard([]byte(options)); err == nil {
			t.Errorf("NewStandard(%s) accepted invalid options", options)
		}
	}
}

// With an Identity header present, the parser forwards the signed header and
// the numbers it independently extracted, for passive SHAKEN verification.
func TestParseInviteCollectsSHAKENEvidence(t *testing.T) {
	var evidence evaluation.SHAKENObservation
	raw := invite(baseHeaders, "Identity: eyJhbGciOiJFUzI1NiJ9.e30.sig;info=<https://cert.example/c.pem>", "Date: Mon, 14 Dec 2026 00:00:00 GMT")
	if _, err := ParseInviteWithSHAKEN(raw, standardParser(t, ""), &evidence); err != nil {
		t.Fatal(err)
	}
	if len(evidence.Identity) != 1 || evidence.Date == "" || !slices.Equal(evidence.Origin, []string{"+12025550123"}) ||
		evidence.Destination != "+12025550188" || evidence.RequestURI != "+12025550188" || evidence.Incomplete {
		t.Fatalf("evidence %+v", evidence)
	}
}
