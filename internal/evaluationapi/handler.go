// Package evaluationapi exposes the evaluation service's HTTP boundary.
package evaluationapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"time"

	"calltelemetry/internal/evaluation"
)

const (
	maxEvaluationBody = 64 << 10
	preflightBudget   = 100 * time.Millisecond
	collectionBudget  = 850 * time.Millisecond
	responseBudget    = time.Second
)

type Dependencies struct {
	Access          *Access
	CurrentSnapshot func() *evaluation.Snapshot
	Runner          *evaluation.Runner
	RecordAdmission func(evaluation.AuditRecord)
}

type api struct {
	Dependencies
	slots chan struct{}
}

func NewHandler(deps Dependencies) http.Handler {
	s := &api{Dependencies: deps, slots: make(chan struct{}, 128)}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("POST /v1/evaluations", s.evaluate)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func (s *api) ready(w http.ResponseWriter, _ *http.Request) {
	snapshot := s.CurrentSnapshot()
	if snapshot == nil || len(snapshot.Policies) == 0 {
		writeError(w, http.StatusServiceUnavailable, "POLICY_UNAVAILABLE", "No current trunk policy is available")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *api) evaluate(w http.ResponseWriter, r *http.Request) {
	started := time.Now()
	transport := http.NewResponseController(w)
	_ = transport.SetReadDeadline(started.Add(preflightBudget))
	_ = transport.SetWriteDeadline(started.Add(responseBudget))

	client, authenticated := s.Access.client(r.TLS)
	if !authenticated {
		writeError(w, http.StatusForbidden, "SBC_FORBIDDEN", "SBC is outside its configured access scope")
		return
	}
	select {
	case s.slots <- struct{}{}:
		defer func() { <-s.slots }()
	default:
		writeError(w, http.StatusServiceUnavailable, "EVALUATION_OVERLOADED", "Evaluation capacity is exhausted")
		return
	}

	observation, ok := readObservation(w, r)
	if !ok {
		return
	}
	if !slices.Contains(client.Trunks, observation.Ingress.TrunkID) ||
		!slices.Contains(client.Operations, observation.Function) ||
		(observation.Identity != nil && !client.TrustIdentity) ||
		(observation.SHAKEN != nil && !client.AcceptSHAKEN) {
		writeError(w, http.StatusForbidden, "SBC_FORBIDDEN", "SBC is outside its configured access scope")
		return
	}
	if time.Since(started) >= preflightBudget {
		writeError(w, http.StatusServiceUnavailable, "EVALUATION_START_TIMEOUT", "Evaluation could not start in time")
		return
	}

	scope := evaluation.Scope{Tenant: client.Tenant, Trunk: observation.Ingress.TrunkID}
	snapshot := s.CurrentSnapshot()
	if snapshot == nil {
		writeError(w, http.StatusServiceUnavailable, "POLICY_UNAVAILABLE", "No current trunk policy is available")
		return
	}
	policy := snapshot.Policies[scope]
	if policy == nil {
		writeError(w, http.StatusForbidden, "SBC_FORBIDDEN", "SBC is outside its configured access scope")
		return
	}

	input := evaluation.CheckInput{
		Observation: observation, Scope: scope, Policy: policy, Intelligence: snapshot.Intelligence[scope.Tenant],
	}
	if observation.Function == evaluation.Admission {
		input.TransactionKey = evaluation.TransactionKey(scope, *observation.SIP)
	}
	ctx, cancel := context.WithDeadline(r.Context(), started.Add(collectionBudget))
	defer cancel()
	response := s.Runner.Evaluate(ctx, input)
	if r.Context().Err() != nil {
		return
	}
	response.DurationMS = time.Since(started).Milliseconds()
	if observation.Function == evaluation.Admission {
		s.RecordAdmission(evaluation.AuditRecord{
			Scope: scope, TransactionKey: input.TransactionKey, ObservedAt: observation.ObservedAt, Response: response,
		})
	}
	writeJSON(w, http.StatusOK, response)
}

func readObservation(w http.ResponseWriter, r *http.Request) (evaluation.Request, bool) {
	var observation evaluation.Request
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "UNSUPPORTED_MEDIA_TYPE", "Expected application/json")
		return observation, false
	}

	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxEvaluationBody))
	if err != nil {
		var sizeError *http.MaxBytesError
		if errors.As(err, &sizeError) {
			writeError(w, http.StatusRequestEntityTooLarge, "BODY_TOO_LARGE", "Request body exceeds 64 KiB")
			return observation, false
		}
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "Could not read request body")
		return observation, false
	}

	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&observation); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "Expected one SIP observation as JSON")
		return observation, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", "Expected one SIP observation as JSON")
		return observation, false
	}
	if err := observation.Validate(); err != nil {
		writeError(w, http.StatusBadRequest, "INVALID_REQUEST", err.Error())
		return observation, false
	}
	return observation, true
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]string{"error_code": code, "message": message})
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
