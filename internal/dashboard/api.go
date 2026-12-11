// Package dashboard exposes SIP admission audit activity and local rule settings.
package dashboard

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Window struct {
	Start, End time.Time
	Step       time.Duration
}

type Counts struct {
	Allow   int64 `json:"allow"`
	Verify  int64 `json:"verify"`
	Warning int64 `json:"warning"`
}

func (c *Counts) Add(action string, count int64) {
	switch action {
	case "allow":
		c.Allow += count
	case "verify":
		c.Verify += count
	case "warning":
		c.Warning += count
	}
}

type Bucket struct {
	Start time.Time `json:"start"`
	Counts
}

type Overview struct {
	From   time.Time `json:"from"`
	To     time.Time `json:"to"`
	Totals Counts    `json:"totals"`
	Series []Bucket  `json:"series"`
}

func NewOverview(window Window) Overview {
	result := Overview{
		From: window.Start, To: window.End,
		Series: make([]Bucket, int(window.End.Sub(window.Start)/window.Step)),
	}
	for i := range result.Series {
		result.Series[i].Start = window.Start.Add(time.Duration(i) * window.Step)
	}
	return result
}

type Evaluation struct {
	RequestID     string            `json:"request_id"`
	Caller        string            `json:"caller,omitempty"`
	Called        string            `json:"called,omitempty"`
	Trunk         string            `json:"trunk"`
	RecordedAt    time.Time         `json:"recorded_at"`
	ObservedAt    time.Time         `json:"observed_at"`
	Action        string            `json:"action"`
	RiskScore     *int              `json:"risk_score"`
	Status        string            `json:"status"`
	PolicyVersion string            `json:"policy_version"`
	DurationMS    int64             `json:"duration_ms"`
	ReasonCodes   []string          `json:"reason_codes"`
	Checks        map[string]string `json:"checks"`
}

type Filter struct {
	Window
	Action, Search string
	Page, Limit    int
}

type Page struct {
	Items []Evaluation `json:"items"`
	Total int64        `json:"total"`
	Page  int          `json:"page"`
	Limit int          `json:"limit"`
}

type Source interface {
	Overview(context.Context, Window) (Overview, error)
	Evaluations(context.Context, Filter) (Page, error)
	Check(context.Context) error
}

type Status struct {
	Mode      string    `json:"mode"`
	Tenant    string    `json:"tenant"`
	Audit     string    `json:"audit"`
	Evaluator string    `json:"evaluator"`
	Telemetry string    `json:"telemetry,omitempty"`
	Cache     string    `json:"cache,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

type Config struct {
	Mode, Tenant string
	Source       Source
	Rules        RuleStore
	Telemetry    TelemetryLog
	// Accounts enables sign-in; IngestToken then authenticates the backend
	// that reports calls.
	Accounts              AccountStore
	IngestToken           string
	Blacklist             BlacklistSource
	BackendConfig         BackendConfigSource
	CheckEvaluator        func(context.Context) string
	CheckTelemetryBackend func(context.Context) (telemetry, cache string)
	Logger                *slog.Logger
	// AllowedHosts are Host header values accepted besides 127.0.0.1 and
	// localhost, such as the internal address the dashboard is served on.
	// The check stops DNS rebinding, so list only addresses and names this
	// deployment controls.
	AllowedHosts []string
}

func NewHandler(config Config) http.Handler {
	mux := http.NewServeMux()
	config.registerRuleRoutes(mux)
	config.registerTelemetryRoutes(mux)
	config.registerBlacklistRoutes(mux)
	config.registerListRoutes(mux)
	config.registerBackendConfigRoutes(mux)
	guarded := config.registerAccountRoutes(mux)
	mux.HandleFunc("GET /api/dashboard/overview", func(w http.ResponseWriter, r *http.Request) {
		window, ok := requestWindow(r)
		if !ok {
			writeError(w, http.StatusBadRequest, "Choose a supported time range.")
			return
		}
		result, err := config.Source.Overview(r.Context(), window)
		config.respond(w, result, err)
	})
	mux.HandleFunc("GET /api/dashboard/evaluations", func(w http.ResponseWriter, r *http.Request) {
		filter, ok := requestFilter(r)
		if !ok {
			writeError(w, http.StatusBadRequest, "The evaluation filters are invalid.")
			return
		}
		result, err := config.Source.Evaluations(r.Context(), filter)
		config.respond(w, result, err)
	})
	mux.HandleFunc("GET /api/dashboard/status", func(w http.ResponseWriter, r *http.Request) {
		result := Status{Mode: config.Mode, Tenant: config.Tenant, Audit: "sample", Evaluator: "sample"}
		switch config.Mode {
		case "live":
			evaluator := make(chan string, 1)
			go func() { evaluator <- config.CheckEvaluator(r.Context()) }()
			result.Audit = "ready"
			if err := config.Source.Check(r.Context()); err != nil {
				config.Logger.Warn("dashboard audit source unavailable", "error", err)
				result.Audit = "unavailable"
			}
			result.Evaluator = <-evaluator
		case "telemetry":
			result.Audit, result.Evaluator = "", ""
			if config.CheckTelemetryBackend != nil {
				result.Telemetry, result.Cache = config.CheckTelemetryBackend(r.Context())
			}
		}
		result.CheckedAt = time.Now().UTC()
		writeJSON(w, http.StatusOK, result)
	})

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		host, _, err := net.SplitHostPort(r.Host)
		if err != nil {
			host = r.Host
		}
		if host != "127.0.0.1" && host != "localhost" && !slices.Contains(config.AllowedHosts, host) {
			writeError(w, http.StatusForbidden, "The dashboard API requires a local host.")
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 4*time.Second)
		defer cancel()
		guarded.ServeHTTP(w, r.WithContext(ctx))
	})
}

func requestWindow(r *http.Request) (Window, bool) {
	end := time.Now().UTC().Truncate(time.Microsecond)
	var duration, step time.Duration
	switch r.URL.Query().Get("range") {
	case "1h":
		duration, step = time.Hour, 5*time.Minute
	case "", "24h":
		duration, step = 24*time.Hour, time.Hour
	case "7d":
		duration, step = 7*24*time.Hour, 6*time.Hour
	case "30d":
		duration, step = 30*24*time.Hour, 24*time.Hour
	default:
		return Window{}, false
	}
	return Window{Start: end.Add(-duration), End: end, Step: step}, true
}

func requestFilter(r *http.Request) (Filter, bool) {
	window, validWindow := requestWindow(r)
	query := r.URL.Query()
	page, validPage := positive(query.Get("page"), 1, 10_000)
	limit, validLimit := positive(query.Get("limit"), 20, 50)
	action := query.Get("action")
	validAction := action == "" || action == "allow" || action == "verify" || action == "warning"
	search := strings.TrimSpace(query.Get("q"))
	return Filter{Window: window, Action: action, Search: search, Page: page, Limit: limit},
		validWindow && validPage && validLimit && validAction && len(search) <= 512 && !strings.ContainsRune(search, 0)
}

func positive(raw string, fallback, max int) (int, bool) {
	if raw == "" {
		return fallback, true
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil && n >= 1 && n <= max
}

func (c Config) respond(w http.ResponseWriter, result any, err error) {
	if err != nil {
		c.Logger.Warn("dashboard audit query failed", "error", err)
		writeError(w, http.StatusServiceUnavailable, "Audit data is temporarily unavailable.")
		return
	}
	writeJSON(w, http.StatusOK, result)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"message": message})
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}
