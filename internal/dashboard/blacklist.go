package dashboard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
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
	// Forward sends a request to the backend's /v1 API as-is and returns its
	// response, whose body the caller closes.
	Forward(ctx context.Context, method, path string, body io.Reader) (*http.Response, error)
}

// HTTPBlacklistSource calls a telemetry backend's /v1/blacklist endpoints
// over plain local HTTP — both services run on the same trusted VM, the
// same trust boundary internal/telemetrybackend/reporting.Client already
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

func (s *HTTPBlacklistSource) Forward(ctx context.Context, method, path string, body io.Reader) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, s.BaseURL+"/v1/"+path, body)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/json")
	return s.Client.Do(request)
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
		if !jsonRequest(w, r) {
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

// registerListRoutes passes the allowlist and third-party feed endpoints
// through to the telemetry backend, which owns their validation and storage.
func (c Config) registerListRoutes(mux *http.ServeMux) {
	for _, route := range []string{
		"DELETE blacklist",
		"GET allowlist", "POST allowlist", "DELETE allowlist",
		"GET feeds", "PUT feeds/{id}", "DELETE feeds/{id}",
		"POST feeds/{id}/preview", "GET feeds/{id}/previews/{preview}", "POST feeds/{id}/import",
		"GET check-modes", "PUT check-modes/{check}",
		"GET rate-rules", "PUT rate-rules", "DELETE rate-rules",
	} {
		method, path, _ := strings.Cut(route, " ")
		mux.HandleFunc(method+" /api/dashboard/"+path, c.forwardToBackend)
	}
}

func (c Config) forwardToBackend(w http.ResponseWriter, r *http.Request) {
	if c.Blacklist == nil {
		writeError(w, http.StatusServiceUnavailable, "The telemetry backend is not configured.")
		return
	}
	if r.Method != http.MethodGet && !jsonRequest(w, r) {
		return
	}
	// EscapedPath keeps an encoded slash in an ID from changing the route.
	path := strings.TrimPrefix(r.URL.EscapedPath(), "/api/dashboard/")
	if r.URL.RawQuery != "" {
		path += "?" + r.URL.RawQuery
	}
	response, err := c.Blacklist.Forward(r.Context(), r.Method, path, http.MaxBytesReader(w, r.Body, 16<<10))
	if err != nil {
		c.Logger.Warn("telemetry backend request failed", "method", r.Method, "error", err)
		writeError(w, http.StatusServiceUnavailable, "The telemetry backend is temporarily unavailable.")
		return
	}
	defer response.Body.Close()
	for _, name := range []string{"Content-Type", "Content-Disposition"} {
		if value := response.Header.Get(name); value != "" {
			w.Header().Set(name, value)
		}
	}
	w.WriteHeader(response.StatusCode)
	_, _ = io.Copy(w, response.Body)
}

// jsonRequest requires a JSON content type on requests that change something.
// Browsers only let another site send one after a CORS preflight, which this
// API never approves, so a page the operator visits can't submit changes.
func jsonRequest(w http.ResponseWriter, r *http.Request) bool {
	if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "Send a JSON request.")
		return false
	}
	return true
}
