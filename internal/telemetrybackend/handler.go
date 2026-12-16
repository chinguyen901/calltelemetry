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
	"calltelemetry/internal/telemetrybackend/modes"
	"calltelemetry/internal/telemetrybackend/ratelimit"
	"calltelemetry/internal/telemetrybackend/reporting"
	"calltelemetry/internal/telemetrybackend/useragent"
	"calltelemetry/internal/telemetrybackend/verstat"
	"calltelemetry/internal/telemetrybackend/via"
)

const (
	pendingCallTTL = 5 * time.Minute
	maxRequestBody = 16 << 10
	maxImportBody  = 4 << 20
)

// Engine runs the configured checks for one call and reports verdicts to
// the dashboard. It is the composition root for the backend's detectors.
type Engine struct {
	Blacklist *lists.Blacklist
	// Counter keeps the rate rules' sliding windows, in Redis or in memory.
	Counter ratelimit.Counter
	// RateRules is the call_rate check's rules. NewEngine starts with the
	// three default rules, kept in memory.
	RateRules *ratelimit.RuleSet
	// CountryCode normalizes caller and called numbers before counting,
	// like the blacklist does.
	CountryCode string
	UserAgents  useragent.Matcher
	Duration    duration.Policy
	VerifyAt    int
	WarningAt   int
	Dashboard   *reporting.Client
	Logger      *slog.Logger
	// Via is the Via header check's policy.
	Via via.Policy
	// Timeouts bounds the start-of-call checks; see DefaultTimeouts.
	Timeouts Timeouts
	// Feeds is nil unless PostgreSQL storage is configured.
	Feeds *feeds.Manager
	// Modes holds each check's off/monitor/enforce mode. NewEngine starts
	// with every check enforced and kept in memory.
	Modes *modes.Registry

	mu      sync.Mutex
	pending map[string]pendingCall
}

type pendingCall struct {
	verdict   Verdict
	expiresAt time.Time
}

func NewEngine(blacklist *lists.Blacklist, counter ratelimit.Counter, userAgents useragent.Matcher,
	durationPolicy duration.Policy, verifyAt, warningAt int, dashboard *reporting.Client, logger *slog.Logger) *Engine {
	// In-memory stores never fail to load, and the default rules are valid.
	registry, _ := modes.NewRegistry(context.Background(), ModeCheckNames, nil, modes.NewFileStore(""))
	rules, _ := ratelimit.NewRuleSet(context.Background(), DefaultRateRules(), ratelimit.NewFileStore(""), ReservedCode)
	return &Engine{
		Modes: registry, RateRules: rules,
		Blacklist: blacklist, Counter: counter, UserAgents: userAgents, Duration: durationPolicy,
		VerifyAt: verifyAt, WarningAt: warningAt,
		Dashboard: dashboard, Logger: logger,
		Via: via.Policy{MaxHops: DefaultMaxViaHops}, Timeouts: DefaultTimeouts,
		pending: make(map[string]pendingCall),
	}
}

// HandleStart runs every start-of-call check concurrently within the
// engine's time budget (see checks.go), reports the resulting verdict to the
// dashboard, and caches it so HandleEnd can complete it with the call's
// duration.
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

	e.runStartChecks(ctx, event, verstatRaw, &verdict)

	// Compute the overall score and decision based on the findings and configured thresholds, store the verdict in the pending map, and submit it to the dashboard.
	scoreVerdict(&verdict, e.VerifyAt, e.WarningAt)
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
	if mode := e.Modes.Mode(CheckDuration); mode == modes.Off {
		verdict.Checks[CheckDuration] = string(modes.Off)
	} else if reason, abnormal := e.Duration.Classify(seconds); abnormal {
		verdict.Checks[CheckDuration] = "match"
		verdict.Findings = append(verdict.Findings, withMode([]Finding{{Code: "ABNORMAL_DURATION", Detail: reason}}, mode)...)
	} else {
		verdict.Checks[CheckDuration] = "clear"
	}
	scoreVerdict(&verdict, e.VerifyAt, e.WarningAt)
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
			"status":       "ok",
			"redis":        e.Counter.State(r.Context()),
			"rate_counter": e.Counter.Kind(),
		})
	})
	mux.HandleFunc("GET /v1/config", func(w http.ResponseWriter, _ *http.Request) {
		var summary ConfigSummary
		rules, _ := e.RateRules.Rules()
		summary.RateLimit.Counter = e.Counter.Kind()
		summary.RateLimit.Rules = len(rules)
		summary.Scoring.VerifyAt = e.VerifyAt
		summary.Scoring.WarningAt = e.WarningAt
		summary.Duration.MinSeconds = e.Duration.MinSeconds
		summary.Duration.MaxSeconds = e.Duration.MaxSeconds
		summary.UserAgentPatternCount = e.UserAgents.Count()
		_, _, feedCount := e.Blacklist.Snapshot()
		summary.BlacklistFeedNetworkCount = feedCount
		summary.Via.MaxHops = e.Via.MaxHops
		summary.Checks.BudgetMS = int(e.Timeouts.Budget.Milliseconds())
		summary.Checks.TimeoutMS = int(e.Timeouts.Default.Milliseconds())
		summary.Checks.Names = CheckNames
		for name, timeout := range e.Timeouts.PerCheck {
			if summary.Checks.TimeoutsMS == nil {
				summary.Checks.TimeoutsMS = map[string]int{}
			}
			summary.Checks.TimeoutsMS[name] = int(timeout.Milliseconds())
		}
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
	e.registerModeRoutes(mux)
	e.registerRateRuleRoutes(mux)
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
