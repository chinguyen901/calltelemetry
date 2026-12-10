package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

// BlacklistEntry mirrors internal/telemetrybackend.ListedNumber / ListedNetwork
// closely enough to decode either one: a confirmed hậu kiểm entry plus the
// pattern (number or CIDR) it was recorded under.
type BlacklistEntry struct {
	Number  string    `json:"number,omitempty"`
	Network string    `json:"network,omitempty"`
	Source  string    `json:"source"`
	Reason  string    `json:"reason,omitempty"`
	AddedAt time.Time `json:"added_at"`
}

type BlacklistSnapshot struct {
	Numbers          []BlacklistEntry `json:"numbers"`
	Networks         []BlacklistEntry `json:"networks"`
	FeedNetworkCount int              `json:"feed_network_count"`
}

// BlacklistSource fetches the current confirmed-fraud blacklist from
// wherever it actually lives — for this demo, cmd/call-telemetry-backend's
// own GET /v1/blacklist, since the backend (not dashboard-api) owns that
// file and its write access. Import forwards a bulk-add request body to the
// same backend's POST /v1/blacklist/import unchanged: dashboard-api is a
// thin pass-through here (not a second place that validates/writes the
// file), so this write path carries the exact same trust boundary as the
// backend's own unauthenticated hậu kiểm endpoints — trusted local network
// only, no new auth introduced by proxying it through the dashboard.
type BlacklistSource interface {
	Snapshot(context.Context) (BlacklistSnapshot, error)
	Import(ctx context.Context, body []byte) (statusCode int, response []byte, err error)
}

// HTTPBlacklistSource calls a telemetry backend's /v1/blacklist endpoints
// over plain local HTTP — both services run on the same trusted VM, the
// same trust boundary internal/telemetrybackend.DashboardClient already
// crosses in the other direction.
type HTTPBlacklistSource struct {
	BaseURL string
	Client  *http.Client
}

func NewHTTPBlacklistSource(baseURL string) *HTTPBlacklistSource {
	return &HTTPBlacklistSource{BaseURL: baseURL, Client: &http.Client{Timeout: 5 * time.Second}}
}

func (s *HTTPBlacklistSource) Snapshot(ctx context.Context) (BlacklistSnapshot, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.BaseURL+"/v1/blacklist", nil)
	if err != nil {
		return BlacklistSnapshot{}, err
	}
	response, err := s.Client.Do(request)
	if err != nil {
		return BlacklistSnapshot{}, err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return BlacklistSnapshot{}, fmt.Errorf("telemetry backend returned %d", response.StatusCode)
	}
	var snapshot BlacklistSnapshot
	if err := json.NewDecoder(response.Body).Decode(&snapshot); err != nil {
		return BlacklistSnapshot{}, err
	}
	return snapshot, nil
}

func (s *HTTPBlacklistSource) Import(ctx context.Context, body []byte) (int, []byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.BaseURL+"/v1/blacklist/import", bytes.NewReader(body))
	if err != nil {
		return 0, nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := s.Client.Do(request)
	if err != nil {
		return 0, nil, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(response.Body)
	if err != nil {
		return 0, nil, err
	}
	return response.StatusCode, data, nil
}

// maxBlacklistImportBody caps how large an import upload dashboard-api will
// forward in one request — generous enough for a large CSV/JSON blacklist.
const maxBlacklistImportBody = 4 << 20

func (c Config) registerBlacklistRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/dashboard/blacklist", func(w http.ResponseWriter, r *http.Request) {
		if c.Blacklist == nil {
			writeError(w, http.StatusServiceUnavailable, "Blacklist viewing is not configured.")
			return
		}
		snapshot, err := c.Blacklist.Snapshot(r.Context())
		if err != nil {
			c.Logger.Warn("dashboard blacklist query failed", "error", err)
			writeError(w, http.StatusServiceUnavailable, "The blacklist is temporarily unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, snapshot)
	})
	mux.HandleFunc("POST /api/dashboard/blacklist/import", func(w http.ResponseWriter, r *http.Request) {
		if c.Blacklist == nil {
			writeError(w, http.StatusServiceUnavailable, "Blacklist import is not configured.")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBlacklistImportBody))
		if err != nil {
			writeError(w, http.StatusRequestEntityTooLarge, "The import file is too large.")
			return
		}
		status, response, err := c.Blacklist.Import(r.Context(), body)
		if err != nil {
			c.Logger.Warn("dashboard blacklist import failed", "error", err)
			writeError(w, http.StatusServiceUnavailable, "The blacklist backend is temporarily unavailable.")
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write(response)
	})
}
