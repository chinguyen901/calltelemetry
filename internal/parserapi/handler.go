package parserapi

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/mtls"
	"calltelemetry/internal/sipparser"
)

const (
	readBudget    = 150 * time.Millisecond
	backendBudget = 900 * time.Millisecond
	writeBudget   = time.Second
)

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/invites", s.receive)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (s *Service) receive(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	transport := http.NewResponseController(w)
	_ = transport.SetReadDeadline(started.Add(readBudget))
	_ = transport.SetWriteDeadline(started.Add(writeBudget))

	fingerprint, verified := mtls.PeerFingerprint(r.TLS)
	sbc, authorized := s.routes[fingerprint]
	if !verified || !authorized {
		writeError(w, http.StatusForbidden, "SBC_FORBIDDEN")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		writeError(w, http.StatusServiceUnavailable, "PARSER_OVERLOADED")
		return
	}

	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/sip" {
		writeError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE")
		return
	}
	input, err := metadata(r.Header)
	if err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_INGRESS_METADATA")
		return
	}
	parser, allowed := sbc.trunks[input.Ingress.TrunkID]
	if !allowed || (input.Identity != nil && !sbc.trustIdentity) {
		writeError(w, http.StatusForbidden, "SBC_FORBIDDEN")
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, sipparser.MaxMessageBytes))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE")
		} else {
			writeError(w, http.StatusBadRequest, "UNREADABLE_SIP_MESSAGE")
		}
		return
	}

	err = parseObservation(&input, raw, parser)
	if errors.Is(err, sipparser.ErrInviteRequired) {
		writeError(w, http.StatusBadRequest, "INITIAL_INVITE_REQUIRED")
		return
	}
	if errors.Is(err, sipparser.ErrMalformed) {
		writeError(w, http.StatusBadRequest, "INVALID_SIP_MESSAGE")
		return
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{
			"error_code": "INVALID_OBSERVATION", "message": err.Error(),
		})
		return
	}

	ctx, cancel := context.WithDeadline(r.Context(), started.Add(backendBudget))
	defer cancel()
	status, body, err := sbc.backend.evaluate(ctx, input)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		var networkError net.Error
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(ctx.Err(), context.DeadlineExceeded) ||
			(errors.As(err, &networkError) && networkError.Timeout()) {
			writeError(w, http.StatusGatewayTimeout, "EVALUATION_TIMEOUT")
		} else {
			writeError(w, http.StatusBadGateway, "EVALUATION_UNAVAILABLE")
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func parseObservation(input *evaluation.Request, raw []byte, parser sipparser.Parser) error {
	parsed, err := sipparser.ParseInviteWithSHAKEN(raw, parser, input.SHAKEN)
	if err != nil {
		return err
	}
	input.SIP = parsed
	return input.Validate()
}

func metadata(headers http.Header) (evaluation.Request, error) {
	var input evaluation.Request
	required := []string{
		"X-Request-ID", "X-SIP-Trunk-ID", "X-SIP-Observed-At",
		"X-SIP-Source-IP", "X-SIP-Source-Port", "X-SIP-Transport",
	}
	for _, name := range required {
		values := headers.Values(name)
		if len(values) != 1 || values[0] == "" {
			return input, errors.New("required metadata must be provided exactly once")
		}
	}
	observedAt, err := time.Parse(time.RFC3339Nano, headers.Get("X-SIP-Observed-At"))
	if err != nil {
		return input, err
	}
	address, err := netip.ParseAddr(headers.Get("X-SIP-Source-IP"))
	if err != nil {
		return input, err
	}
	port, err := strconv.ParseUint(headers.Get("X-SIP-Source-Port"), 10, 16)
	if err != nil {
		return input, err
	}
	input = evaluation.Request{
		RequestID: headers.Get("X-Request-ID"), Function: evaluation.Admission, ObservedAt: observedAt,
		Ingress: evaluation.Ingress{
			TrunkID: headers.Get("X-SIP-Trunk-ID"), SourceIP: address, SourcePort: uint16(port),
			Transport: headers.Get("X-SIP-Transport"),
		},
	}
	identity, err := verifierMetadata(headers)
	input.Identity = identity
	return input, err
}

func verifierMetadata(headers http.Header) (*evaluation.IdentityEvidence, error) {
	status := headers.Values("X-SIP-Identity-Status")
	attestation := headers.Values("X-SIP-Attestation")
	number := headers.Values("X-SIP-Verified-ANI")
	if len(status)+len(attestation)+len(number) == 0 {
		return nil, nil
	}
	if len(status) != 1 || status[0] == "" || len(attestation) > 1 || len(number) > 1 {
		return nil, errors.New("invalid verifier metadata")
	}
	return &evaluation.IdentityEvidence{
		Status: status[0], Attestation: headers.Get("X-SIP-Attestation"),
		VerifiedANIE164: headers.Get("X-SIP-Verified-ANI"),
	}, nil
}

func writeError(w http.ResponseWriter, status int, code string) {
	writeJSON(w, status, map[string]string{"error_code": code})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
