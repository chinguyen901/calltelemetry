package telemetrybackend

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"sync"
	"time"
)

const (
	pendingCallTTL = 5 * time.Minute
	maxRequestBody = 16 << 10
)

// Engine runs the configured checks for one call and reports verdicts to
// the dashboard. It is the composition root for the backend's detectors.
type Engine struct {
	Blacklist  *Blacklist
	Limiter    RateLimiter
	UserAgents UserAgentMatcher
	Duration   DurationPolicy
	Dashboard  *DashboardClient
	Logger     *slog.Logger

	mu      sync.Mutex
	pending map[string]pendingCall
}

type pendingCall struct {
	verdict   Verdict
	expiresAt time.Time
}

func NewEngine(blacklist *Blacklist, limiter RateLimiter, userAgents UserAgentMatcher,
	duration DurationPolicy, dashboard *DashboardClient, logger *slog.Logger) *Engine {
	return &Engine{
		Blacklist: blacklist, Limiter: limiter, UserAgents: userAgents, Duration: duration,
		Dashboard: dashboard, Logger: logger,
		pending: make(map[string]pendingCall),
	}
}

// HandleStart runs the number/IP blacklist, verstat, User-Agent, and
// call-rate checks, reports the resulting verdict to the dashboard, and
// caches it so HandleEnd can complete it with the call's duration.
func (e *Engine) HandleStart(ctx context.Context, event StartEvent) (Verdict, error) {
	if err := event.Validate(); err != nil {
		return Verdict{}, err
	}
	verdict := Verdict{
		CallID: event.CallID, Trunk: event.Trunk, Caller: event.Caller, Called: event.Called,
		SourceIP: event.SourceIP, UserAgent: event.UserAgent, VerStat: event.VerStat,
		Checks: map[string]string{}, CheckedAt: time.Now().UTC(),
	}

	if entry, hit := e.Blacklist.LookupNumber(event.Caller); hit {
		verdict.Findings = append(verdict.Findings, Finding{Code: "NUMBER_BLACKLIST_MATCH", Detail: entry.Source})
		verdict.Checks["number_blacklist"] = "match"
	} else {
		verdict.Checks["number_blacklist"] = "clear"
	}

	if address, err := netip.ParseAddr(event.SourceIP); err == nil {
		if entry, hit := e.Blacklist.LookupIP(address); hit {
			verdict.Findings = append(verdict.Findings, Finding{Code: "SOURCE_IP_BLACKLIST_MATCH", Detail: entry.Source})
			verdict.Checks["ip_blacklist"] = "match"
		} else {
			verdict.Checks["ip_blacklist"] = "clear"
		}
	} else {
		verdict.Checks["ip_blacklist"] = "not_applicable"
	}

	verstat := ClassifyVerStat(event.VerStat)
	verdict.Checks["verstat"] = string(verstat)
	switch verstat {
	case VerStatFailed:
		verdict.Findings = append(verdict.Findings, Finding{Code: "VERSTAT_FAILED"})
	case VerStatMissing:
		verdict.Findings = append(verdict.Findings, Finding{Code: "VERSTAT_MISSING"})
	}

	if pattern, hit := e.UserAgents.Match(event.UserAgent); hit {
		verdict.Findings = append(verdict.Findings, Finding{Code: "SUSPICIOUS_USER_AGENT", Detail: pattern})
		verdict.Checks["user_agent"] = "match"
	} else {
		verdict.Checks["user_agent"] = "clear"
	}

	callerCount, ipCount, err := e.Limiter.Counts(ctx, event.Caller, event.SourceIP, event.CallID)
	switch {
	case err != nil:
		e.Logger.Warn("call rate check unavailable", "error", err)
		verdict.Checks["call_rate"] = "unavailable"
	default:
		verdict.Checks["call_rate"] = "clear"
		if e.Limiter.CallerLimit > 0 && callerCount > int64(e.Limiter.CallerLimit) {
			verdict.Findings = append(verdict.Findings, Finding{Code: "CALLER_RATE_HIGH"})
			verdict.Checks["call_rate"] = "match"
		}
		if e.Limiter.IPLimit > 0 && ipCount > int64(e.Limiter.IPLimit) {
			verdict.Findings = append(verdict.Findings, Finding{Code: "SOURCE_IP_RATE_HIGH"})
			verdict.Checks["call_rate"] = "match"
		}
	}

	verdict.AlertLevel = classify(verdict.Findings)
	e.storePending(verdict)
	e.Dashboard.Submit(toDashboardEvent(verdict))
	return verdict, nil
}

// HandleEnd merges the call's duration into its cached verdict (from
// HandleStart) and reports the completed verdict to the dashboard again.
func (e *Engine) HandleEnd(_ context.Context, event EndEvent) (Verdict, error) {
	if err := event.Validate(); err != nil {
		return Verdict{}, err
	}
	verdict := e.takePending(event.CallID)
	verdict.CallID = event.CallID
	duration := event.DurationSec
	verdict.DurationS = &duration
	verdict.CheckedAt = time.Now().UTC()
	if reason, abnormal := e.Duration.Classify(duration); abnormal {
		verdict.Findings = append(verdict.Findings, Finding{Code: "ABNORMAL_DURATION", Detail: reason})
	}
	verdict.AlertLevel = raiseLevel(verdict.AlertLevel, verdict.Findings)
	e.Dashboard.Submit(toDashboardEvent(verdict))
	return verdict, nil
}

// AddNumber records a confirmed-fraud number for future calls (the manual
// "hậu kiểm" review workflow).
func (e *Engine) AddNumber(number, reason string) error {
	return e.Blacklist.AddNumber(number, reason)
}

// AddNetwork records a confirmed-fraud network for future calls.
func (e *Engine) AddNetwork(network, reason string) error {
	prefix, err := netip.ParsePrefix(network)
	if err != nil {
		return errors.New("network must be a CIDR, such as 203.0.113.0/24")
	}
	return e.Blacklist.AddNetwork(prefix, reason)
}

func (e *Engine) storePending(verdict Verdict) {
	e.mu.Lock()
	defer e.mu.Unlock()
	now := time.Now()
	for id, entry := range e.pending {
		if now.After(entry.expiresAt) {
			delete(e.pending, id)
		}
	}
	e.pending[verdict.CallID] = pendingCall{verdict: verdict, expiresAt: now.Add(pendingCallTTL)}
}

func (e *Engine) takePending(callID string) Verdict {
	e.mu.Lock()
	defer e.mu.Unlock()
	if entry, ok := e.pending[callID]; ok {
		delete(e.pending, callID)
		return entry.verdict
	}
	return Verdict{Checks: map[string]string{}}
}

// Handler returns the backend's plain HTTP API. It is deliberately
// unauthenticated: the backend is intended to run on the same trusted
// local network as Asterisk, not to be exposed to the internet.
func (e *Engine) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeTelemetryJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/events/start", func(w http.ResponseWriter, r *http.Request) {
		var event StartEvent
		if !decodeTelemetryBody(w, r, &event) {
			return
		}
		verdict, err := e.HandleStart(r.Context(), event)
		if err != nil {
			writeTelemetryError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeTelemetryJSON(w, http.StatusOK, verdict)
	})
	mux.HandleFunc("POST /v1/events/end", func(w http.ResponseWriter, r *http.Request) {
		var event EndEvent
		if !decodeTelemetryBody(w, r, &event) {
			return
		}
		verdict, err := e.HandleEnd(r.Context(), event)
		if err != nil {
			writeTelemetryError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeTelemetryJSON(w, http.StatusOK, verdict)
	})
	mux.HandleFunc("POST /v1/blacklist/numbers", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Number string `json:"number"`
			Reason string `json:"reason"`
		}
		if !decodeTelemetryBody(w, r, &input) {
			return
		}
		if err := e.AddNumber(input.Number, input.Reason); err != nil {
			writeTelemetryError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeTelemetryJSON(w, http.StatusCreated, map[string]string{"status": "added"})
	})
	mux.HandleFunc("POST /v1/blacklist/networks", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Network string `json:"network"`
			Reason  string `json:"reason"`
		}
		if !decodeTelemetryBody(w, r, &input) {
			return
		}
		if err := e.AddNetwork(input.Network, input.Reason); err != nil {
			writeTelemetryError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeTelemetryJSON(w, http.StatusCreated, map[string]string{"status": "added"})
	})
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func decodeTelemetryBody(w http.ResponseWriter, r *http.Request, destination any) bool {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeTelemetryError(w, http.StatusUnsupportedMediaType, "Send a JSON request body.")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
	if err != nil {
		writeTelemetryError(w, http.StatusRequestEntityTooLarge, "Request body is too large.")
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(destination); err != nil {
		writeTelemetryError(w, http.StatusBadRequest, "The request body is invalid.")
		return false
	}
	if _, err := decoder.Token(); err != io.EOF {
		writeTelemetryError(w, http.StatusBadRequest, "The request body is invalid.")
		return false
	}
	return true
}

func writeTelemetryError(w http.ResponseWriter, status int, message string) {
	writeTelemetryJSON(w, status, map[string]string{"message": message})
}

func writeTelemetryJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
