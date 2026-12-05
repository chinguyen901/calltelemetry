package parserapi

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/sipparser"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestHEPForwardsSHAKENObservation(t *testing.T) {
	var observed evaluation.Request
	client := &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		if err := json.NewDecoder(r.Body).Decode(&observed); err != nil {
			return nil, err
		}
		w := httptest.NewRecorder()
		writeJSON(w, http.StatusOK, evaluation.Response{
			RequestID: observed.RequestID, Function: evaluation.Admission, Status: "complete",
			Decision: &evaluation.Decision{Action: "allow"},
		})
		return w.Result(), nil
	})}
	method, err := sipparser.NewStandard(nil)
	if err != nil {
		t.Fatal(err)
	}
	requestBackend := &backend{endpoint: "https://evaluation.example/v1/evaluations", client: client}
	keyHash := sha256.Sum256([]byte("test-key"))
	address := netip.MustParseAddr("127.0.0.1")
	service := Service{hepRoutes: map[hepSender]hepRoute{
		{IP: address, CaptureID: 2001}: {keyHash: keyHash, trunk: "carrier-a", parser: method, backend: requestBackend, forwardSHAKEN: true},
		{IP: address, CaptureID: 2002}: {keyHash: keyHash, trunk: "carrier-b", parser: method, backend: requestBackend},
	}}
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	const signed = "header.payload.signature;info=<https://ca.example/sp.pem>;alg=ES256;ppt=shaken"
	const date = "Tue, 24 Nov 2026 11:15:00 GMT"
	message := strings.Join([]string{
		"INVITE sip:+12025550188@example.com SIP/2.0",
		"Via: SIP/2.0/UDP 192.0.2.10;branch=z9hG4bK-test",
		"From: <sip:+12025550124@example.com>;tag=from-tag",
		"To: <tel:+12025550188>",
		"P-Asserted-Identity: <tel:+1-202-555-0123>, <sip:+12025550123@example.com>",
		"Call-ID: capture@example.com", "CSeq: 1 INVITE", "Date: " + date,
		"Identity: " + signed, "Content-Length: 0", "", "",
	}, "\r\n")
	send := func(captureID uint32, raw string) evaluation.Request {
		t.Helper()
		chunks := hepTestChunks()
		chunks[hepCaptureID] = binary.BigEndian.AppendUint32(nil, captureID)
		chunks[hepPayload] = []byte(raw)
		packet, err := decodeHEP(hepTestFrame(chunks))
		if err != nil {
			t.Fatal(err)
		}
		route, ok := service.authenticateHEP(hepSender{IP: address, CaptureID: packet.captureID}, packet.authKey)
		if !ok {
			t.Fatal("test HEP source was denied")
		}
		input := evaluation.Request{RequestID: "capture-id", Function: evaluation.Admission, ObservedAt: packet.observedAt,
			Ingress: evaluation.Ingress{TrunkID: route.trunk, SourceIP: packet.sourceIP, SourcePort: packet.sourcePort, Transport: packet.transport},
		}
		observed = evaluation.Request{}
		evaluateHEP(context.Background(), logger, route, input, packet.payload)
		if err := observed.Validate(); err != nil {
			t.Fatalf("expected valid forwarded observation: %v", err)
		}
		return observed
	}
	input := send(2001, message)
	proof := input.SHAKEN
	if proof == nil || len(proof.Identity) != 1 || proof.Identity[0] != signed || proof.Date != date ||
		len(proof.Origin) != 1 || proof.Origin[0] != "+12025550123" || proof.Destination != "+12025550188" ||
		proof.Destination != proof.RequestURI || input.SIP.ClaimedANIE164 != "+12025550124" {
		t.Fatalf("unexpected signed evidence or changed risk claim: %+v / %+v", proof, input.SIP)
	}
	private := send(2001, strings.Replace(message, "\r\nIdentity: ", "\r\nPrivacy: id\r\nIdentity: ", 1))
	if private.SHAKEN == nil || len(private.SHAKEN.Identity) != 0 || private.SIP.ClaimedANIE164 != "" {
		t.Fatalf("private caller evidence was forwarded: %+v", private)
	}
	if legacy := send(2002, message); legacy.SHAKEN != nil {
		t.Fatal("signed evidence was forwarded by a source that did not opt in")
	}
}
