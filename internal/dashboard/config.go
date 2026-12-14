package dashboard

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

// BackendConfig mirrors internal/telemetrybackend.ConfigSummary closely
// enough to decode it — the actual running thresholds the backend checks
// calls against, for the dashboard's read-only "Features & rules" page.
type BackendConfig struct {
	RateLimit struct {
		WindowSeconds int `json:"window_seconds"`
		CallerLimit   int `json:"caller_limit"`
		IPLimit       int `json:"ip_limit"`
	} `json:"rate_limit"`
	InstanceFraud struct {
		WindowSeconds       int `json:"window_seconds"`
		DistinctCallerLimit int `json:"distinct_caller_limit"`
	} `json:"instance_fraud"`
	Scoring struct {
		VerifyAt  int `json:"verify_at"`
		WarningAt int `json:"warning_at"`
	} `json:"scoring"`
	Duration struct {
		MinSeconds float64 `json:"min_seconds"`
		MaxSeconds float64 `json:"max_seconds"`
	} `json:"duration"`
	UserAgentPatternCount     int `json:"user_agent_pattern_count"`
	BlacklistFeedNetworkCount int `json:"blacklist_feed_network_count"`
	// Via and Checks are zero when the backend is older than these fields.
	Via struct {
		MaxHops int `json:"max_hops"`
	} `json:"via"`
	Checks struct {
		BudgetMS   int            `json:"budget_ms"`
		TimeoutMS  int            `json:"timeout_ms"`
		Names      []string       `json:"names"`
		TimeoutsMS map[string]int `json:"timeouts_ms,omitempty"`
	} `json:"checks"`
}

// BackendConfigSource fetches the telemetry backend's own GET /v1/config —
// same trust boundary and client pattern as HTTPBlacklistSource.
type BackendConfigSource interface {
	Fetch(context.Context) (BackendConfig, error)
}

type HTTPBackendConfigSource struct {
	URL    string
	Client *http.Client
}

func NewHTTPBackendConfigSource(url string) *HTTPBackendConfigSource {
	return &HTTPBackendConfigSource{URL: url, Client: &http.Client{Timeout: 2 * time.Second}}
}

func (s *HTTPBackendConfigSource) Fetch(ctx context.Context) (BackendConfig, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return BackendConfig{}, err
	}
	response, err := s.Client.Do(request)
	if err != nil {
		return BackendConfig{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return BackendConfig{}, fmt.Errorf("telemetry backend returned %d", response.StatusCode)
	}
	var config BackendConfig
	if err := json.NewDecoder(response.Body).Decode(&config); err != nil {
		return BackendConfig{}, err
	}
	return config, nil
}

func (c Config) registerBackendConfigRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/dashboard/backend-config", func(w http.ResponseWriter, r *http.Request) {
		if c.BackendConfig == nil {
			writeError(w, http.StatusServiceUnavailable, "Backend configuration is not available.")
			return
		}
		config, err := c.BackendConfig.Fetch(r.Context())
		if err != nil {
			c.Logger.Warn("dashboard backend-config query failed", "error", err)
			writeError(w, http.StatusServiceUnavailable, "The backend configuration is temporarily unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, config)
	})
}
