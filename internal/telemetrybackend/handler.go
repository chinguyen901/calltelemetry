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

	"calltelemetry/internal/telemetrybackend/duration"
	"calltelemetry/internal/telemetrybackend/feeds"
	"calltelemetry/internal/telemetrybackend/lists"
	"calltelemetry/internal/telemetrybackend/ratelimit"
	"calltelemetry/internal/telemetrybackend/reporting"
	"calltelemetry/internal/telemetrybackend/useragent"
	"calltelemetry/internal/telemetrybackend/verstat"
)

const (
	pendingCallTTL = 5 * time.Minute
	maxRequestBody = 16 << 10
	maxImportBody  = 4 << 20
)

// Engine runs the configured checks for one call and reports verdicts to
// the dashboard. It is the composition root for the backend's detectors.
type Engine struct {
	Blacklist  *lists.Blacklist
	Limiter    ratelimit.Limiter
	Instances  ratelimit.InstanceGuard
	UserAgents useragent.Matcher
	Duration   duration.Policy
	VerifyAt   int
	WarningAt  int
	Dashboard  *reporting.Client
	Logger     *slog.Logger
	// Feeds is nil unless PostgreSQL storage is configured.
	Feeds *feeds.Manager

	mu      sync.Mutex
	pending map[string]pendingCall
}

type pendingCall struct {
	verdict   Verdict
	expiresAt time.Time
}

func NewEngine(blacklist *lists.Blacklist, limiter ratelimit.Limiter, instances ratelimit.InstanceGuard, userAgents useragent.Matcher,
	durationPolicy duration.Policy, verifyAt, warningAt int, dashboard *reporting.Client, logger *slog.Logger) *Engine {
	return &Engine{
		Blacklist: blacklist, Limiter: limiter, Instances: instances, UserAgents: userAgents, Duration: durationPolicy,
		VerifyAt: verifyAt, WarningAt: warningAt,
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
	// Some carriers never send a dedicated verstat header at all, attaching
	// `;verstat=...` as a From/P-Asserted-Identity parameter instead. Prefer
	// the dedicated header when present; fall back to pulling it out of
	// whichever of those two headers actually carries it.
	verstatRaw := event.VerStat
	if verstatRaw == "" {
		verstatRaw = verstat.ExtractParam(event.From)
	}
	if verstatRaw == "" {
		verstatRaw = verstat.ExtractParam(event.PAssertedIdentity)
	}

	// Build the initial verdict with the raw verstat and attestation values, which will be classified later.
	verdict := Verdict{
		CallID: event.CallID, Trunk: event.Trunk, Caller: event.Caller, Called: event.Called,
		SourceIP: event.SourceIP, UserAgent: event.UserAgent, VerStat: verstatRaw,
		Attestation: event.Attestation, SipInstance: event.SipInstance,
		From: event.From, PAssertedIdentity: event.PAssertedIdentity, Identity: event.Identity, Via: event.Via,
		Checks: map[string]string{}, CheckedAt: time.Now().UTC(),
	}

	// The allowlist only exempts a value from its own blacklist check: the
	// caller number is an unverified claim, so every other check still runs.
	if e.Blacklist.AllowsNumber(event.Caller) {
		verdict.Checks["number_blacklist"] = "allowlisted"
	} else if entry, hit := e.Blacklist.LookupNumber(event.Caller); hit {
		verdict.Findings = append(verdict.Findings, Finding{Code: "NUMBER_BLACKLIST_MATCH", Detail: entry.Source})
		verdict.Checks["number_blacklist"] = "match"
	} else {
		verdict.Checks["number_blacklist"] = "clear"
	}

	if address, err := netip.ParseAddr(event.SourceIP); err != nil {
		verdict.Checks["ip_blacklist"] = "not_applicable"
	} else if e.Blacklist.AllowsIP(address) {
		verdict.Checks["ip_blacklist"] = "allowlisted"
	} else if entry, hit := e.Blacklist.LookupIP(address); hit {
		finding := Finding{Code: "SOURCE_IP_BLACKLIST_MATCH", Detail: entry.Source}
		// Third-party feeds are weaker evidence than a manual confirmation,
		// so they carry their own code and weight.
		if entry.Points != 0 && entry.Points != points["SOURCE_IP_BLACKLIST_MATCH"] {
			finding.Code, finding.Points = "SOURCE_IP_FEED_MATCH", entry.Points
		}
		verdict.Findings = append(verdict.Findings, finding)
		verdict.Checks["ip_blacklist"] = "match"
	} else {
		verdict.Checks["ip_blacklist"] = "clear"
	}

	// Check STIR/SHAKEN verstat and attestation. If verstat is missing or failed, add a finding; if attestation is "gateway", add a finding. Record the classified values in the checks.
	verstatResult := verstat.Classify(verstatRaw)
	verdict.Checks["verstat"] = string(verstatResult)
	switch verstatResult {
	case verstat.Failed:
		verdict.Findings = append(verdict.Findings, Finding{Code: "VERSTAT_FAILED"})
	case verstat.Missing:
		verdict.Findings = append(verdict.Findings, Finding{Code: "VERSTAT_MISSING"})
	}

	// Unlike verstat, most real deployments simply don't send this header at
	// all yet, so "missing" is shown for visibility but — unlike
	// verstat.AttestationGateway — isn't itself a finding; that would flag nearly
	// every call and swamp the signal.
	attestation := verstat.ClassifyAttestation(event.Attestation)
	verdict.Checks["attestation"] = string(attestation)
	if attestation == verstat.AttestationGateway {
		verdict.Findings = append(verdict.Findings, Finding{Code: "ATTESTATION_GATEWAY"})
	}

	// Check the user agent for suspicious patterns.
	if pattern, hit := e.UserAgents.Match(event.UserAgent); hit {
		verdict.Findings = append(verdict.Findings, Finding{Code: "SUSPICIOUS_USER_AGENT", Detail: pattern})
		verdict.Checks["user_agent"] = "match"
	} else {
		verdict.Checks["user_agent"] = "clear"
	}

	//Check the call rate for the caller and source IP. If either exceeds the configured limit, add a finding and mark the check as "match"; if both are within limits, mark the check as "clear". If the rate check is unavailable, mark it as "unavailable".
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

	// Check Device Instance (SIP instance) for multiple distinct callers. If the SIP instance is empty, mark the check as "not_applicable"; if the count of distinct callers exceeds the configured limit, add a finding and mark the check as "match"; if within limits, mark the check as "clear". If the instance check is unavailable, mark it as "unavailable".
	if event.SipInstance == "" {
		verdict.Checks["device_instance"] = "not_applicable"
	} else if callerCount, err := e.Instances.Count(ctx, event.SipInstance, event.Caller); err != nil {
		e.Logger.Warn("device instance check unavailable", "error", err)
		verdict.Checks["device_instance"] = "unavailable"
	} else {
		verdict.Checks["device_instance"] = "clear"
		if e.Instances.DistinctCallerLimit > 0 && callerCount > int64(e.Instances.DistinctCallerLimit) {
			verdict.Findings = append(verdict.Findings, Finding{Code: "INSTANCE_MULTIPLE_CALLERS"})
			verdict.Checks["device_instance"] = "match"
		}
	}

	// Compute the overall score and decision based on the findings and configured thresholds, store the verdict in the pending map, and submit it to the dashboard.
	verdict.Score = score(verdict.Findings)
	verdict.Decision = decide(verdict.Score, e.VerifyAt, e.WarningAt)
	e.storePending(verdict)
	e.Dashboard.Submit(toDashboardEvent(verdict), toTrimmedDashboardEvent(verdict))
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
	seconds := event.DurationSec
	verdict.DurationS = &seconds
	verdict.CheckedAt = time.Now().UTC()
	if reason, abnormal := e.Duration.Classify(seconds); abnormal {
		verdict.Findings = append(verdict.Findings, Finding{Code: "ABNORMAL_DURATION", Detail: reason})
	}
	verdict.Score = score(verdict.Findings)
	verdict.Decision = decide(verdict.Score, e.VerifyAt, e.WarningAt)
	e.Dashboard.Submit(toDashboardEvent(verdict), toTrimmedDashboardEvent(verdict))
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

// ImportBlacklist bulk-merges confirmed-fraud numbers and networks in one
// call — the same "hậu kiểm" semantics as AddNumber/AddNetwork, just many at
// once (e.g. a CSV/JSON upload from the dashboard, or another fraud-intel
// service pushing its own list).
func (e *Engine) ImportBlacklist(numbers, networks []lists.ImportEntry) (numbersResult, networksResult lists.ImportResult) {
	return e.Blacklist.ImportNumbers(numbers), e.Blacklist.ImportNetworks(networks)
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
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeTelemetryJSON(w, http.StatusOK, map[string]string{
			"status": "ok",
			"redis":  e.Limiter.Ping(r.Context()),
		})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, _ *http.Request) {
		var summary ConfigSummary
		summary.RateLimit.WindowSeconds = int(e.Limiter.WindowMillis / 1000)
		summary.RateLimit.CallerLimit = e.Limiter.CallerLimit
		summary.RateLimit.IPLimit = e.Limiter.IPLimit
		summary.InstanceFraud.WindowSeconds = int(e.Instances.WindowMillis / 1000)
		summary.InstanceFraud.DistinctCallerLimit = e.Instances.DistinctCallerLimit
		summary.Scoring.VerifyAt = e.VerifyAt
		summary.Scoring.WarningAt = e.WarningAt
		summary.Duration.MinSeconds = e.Duration.MinSeconds
		summary.Duration.MaxSeconds = e.Duration.MaxSeconds
		summary.UserAgentPatternCount = e.UserAgents.Count()
		_, _, feedCount := e.Blacklist.Snapshot()
		summary.BlacklistFeedNetworkCount = feedCount
		writeTelemetryJSON(w, http.StatusOK, summary)
	})
	mux.HandleFunc("POST /v1/events/start", func(w http.ResponseWriter, r *http.Request) {
		var event StartEvent
		if !decodeTelemetryBody(w, r, &event, maxRequestBody) {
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
		if !decodeTelemetryBody(w, r, &event, maxRequestBody) {
			return
		}
		verdict, err := e.HandleEnd(r.Context(), event)
		if err != nil {
			writeTelemetryError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeTelemetryJSON(w, http.StatusOK, verdict)
	})
	mux.HandleFunc("GET /v1/blacklist", func(w http.ResponseWriter, r *http.Request) {
		numbers, networks, feedNetworkCount := e.Blacklist.Snapshot()
		writeTelemetryJSON(w, http.StatusOK, map[string]any{
			"numbers": numbers, "networks": networks, "feed_network_count": feedNetworkCount,
		})
	})
	mux.HandleFunc("POST /v1/blacklist/numbers", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Number string `json:"number"`
			Reason string `json:"reason"`
		}
		if !decodeTelemetryBody(w, r, &input, maxRequestBody) {
			return
		}
		if err := e.AddNumber(input.Number, input.Reason); err != nil {
			e.writeListError(w, err)
			return
		}
		writeTelemetryJSON(w, http.StatusCreated, map[string]string{"status": "added"})
	})
	mux.HandleFunc("POST /v1/blacklist/networks", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Network string `json:"network"`
			Reason  string `json:"reason"`
		}
		if !decodeTelemetryBody(w, r, &input, maxRequestBody) {
			return
		}
		if err := e.AddNetwork(input.Network, input.Reason); err != nil {
			e.writeListError(w, err)
			return
		}
		writeTelemetryJSON(w, http.StatusCreated, map[string]string{"status": "added"})
	})
	mux.HandleFunc("POST /v1/blacklist/import", func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Numbers  []lists.ImportEntry `json:"numbers"`
			Networks []lists.ImportEntry `json:"networks"`
		}
		if !decodeTelemetryBody(w, r, &input, maxImportBody) {
			return
		}
		numbersResult, networksResult := e.ImportBlacklist(input.Numbers, input.Networks)
		writeTelemetryJSON(w, http.StatusOK, map[string]any{
			"numbers_added":  numbersResult.Added,
			"networks_added": networksResult.Added,
			"errors":         append(numbersResult.Errors, networksResult.Errors...),
		})
	})
	e.registerListRoutes(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		mux.ServeHTTP(w, r)
	})
}

func decodeTelemetryBody(w http.ResponseWriter, r *http.Request, destination any, limit int64) bool {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeTelemetryError(w, http.StatusUnsupportedMediaType, "Send a JSON request body.")
		return false
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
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
