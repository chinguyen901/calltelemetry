package dashboard

import (
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"sync"
	"time"
)

// TelemetryEvent is one verdict reported by an external backend (such as
// cmd/call-telemetry-backend) through the dashboard's ingest endpoint.
type TelemetryEvent struct {
	ReceivedAt time.Time      `json:"received_at"`
	Caller     string         `json:"caller"`
	Called     string         `json:"called"`
	AlertLevel string         `json:"alert_lvl"`
	Details    map[string]any `json:"details"`
}

// TelemetryIngest is the exact wire shape external backends POST.
type TelemetryIngest struct {
	Caller    string `json:"caller"`
	Called    string `json:"called"`
	Analytics struct {
		AlertLvl string         `json:"alert_lvl"`
		Details  map[string]any `json:"details"`
	} `json:"analytics"`
}

var ErrTelemetryInvalid = errors.New("caller, called, and analytics.alert_lvl are required")

// TelemetryStore is a thread-safe bounded ring buffer of recently ingested
// telemetry events. It is deliberately in-memory, not Postgres-backed, to
// keep the ingest endpoint free of new migrations for this demo.
type TelemetryStore struct {
	mu      sync.Mutex
	events  []TelemetryEvent
	next    int
	count   int
	maxSize int
}

func NewTelemetryStore(maxSize int) *TelemetryStore {
	if maxSize <= 0 {
		maxSize = 500
	}
	return &TelemetryStore{events: make([]TelemetryEvent, maxSize), maxSize: maxSize}
}

func (s *TelemetryStore) Record(ingest TelemetryIngest) (TelemetryEvent, error) {
	if ingest.Caller == "" || ingest.Called == "" || ingest.Analytics.AlertLvl == "" {
		return TelemetryEvent{}, ErrTelemetryInvalid
	}
	event := TelemetryEvent{
		ReceivedAt: time.Now().UTC(), Caller: ingest.Caller, Called: ingest.Called,
		AlertLevel: ingest.Analytics.AlertLvl, Details: ingest.Analytics.Details,
	}
	s.mu.Lock()
	s.events[s.next] = event
	s.next = (s.next + 1) % s.maxSize
	if s.count < s.maxSize {
		s.count++
	}
	s.mu.Unlock()
	return event, nil
}

// List returns the most recent events, newest first, up to limit.
func (s *TelemetryStore) List(limit int) []TelemetryEvent {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit <= 0 || limit > s.count {
		limit = s.count
	}
	result := make([]TelemetryEvent, 0, limit)
	for i := 0; i < limit; i++ {
		index := (s.next - 1 - i + s.maxSize) % s.maxSize
		result = append(result, s.events[index])
	}
	return result
}

func (c Config) registerTelemetryRoutes(mux *http.ServeMux) {
	mux.HandleFunc("POST /api/dashboard/telemetry", func(w http.ResponseWriter, r *http.Request) {
		if c.Telemetry == nil {
			writeError(w, http.StatusServiceUnavailable, "Telemetry ingest is not configured.")
			return
		}
		var ingest TelemetryIngest
		if mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mediaType != "application/json" {
			writeError(w, http.StatusUnsupportedMediaType, "Send a JSON telemetry event.")
			return
		}
		decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16<<10))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&ingest); err != nil || decoder.Decode(new(any)) != io.EOF {
			writeError(w, http.StatusBadRequest, "The telemetry event is invalid.")
			return
		}
		event, err := c.Telemetry.Record(ingest)
		if err != nil {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusCreated, event)
	})
	mux.HandleFunc("GET /api/dashboard/telemetry", func(w http.ResponseWriter, r *http.Request) {
		if c.Telemetry == nil {
			writeJSON(w, http.StatusOK, []TelemetryEvent{})
			return
		}
		limit, ok := positive(r.URL.Query().Get("limit"), 50, 500)
		if !ok {
			writeError(w, http.StatusBadRequest, "limit must be between 1 and 500.")
			return
		}
		writeJSON(w, http.StatusOK, c.Telemetry.List(limit))
	})
}
