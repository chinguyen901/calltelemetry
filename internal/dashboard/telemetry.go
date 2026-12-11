package dashboard

import (
	"context"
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

// Check reports whether the event has the fields every reader relies on.
func (i TelemetryIngest) Check() error {
	if i.Caller == "" || i.Called == "" || i.Analytics.AlertLvl == "" {
		return ErrTelemetryInvalid
	}
	return nil
}

// TelemetryLog keeps reported calls. List returns the newest first.
type TelemetryLog interface {
	Record(context.Context, TelemetryIngest) (TelemetryEvent, error)
	List(ctx context.Context, limit int) ([]TelemetryEvent, error)
}

// TelemetryStore is a thread-safe bounded ring buffer of recently ingested
// telemetry events, for running without PostgreSQL. postgres.CallHistory is
// the durable TelemetryLog.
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

func (s *TelemetryStore) Record(_ context.Context, ingest TelemetryIngest) (TelemetryEvent, error) {
	if err := ingest.Check(); err != nil {
		return TelemetryEvent{}, err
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
func (s *TelemetryStore) List(_ context.Context, limit int) ([]TelemetryEvent, error) {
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
	return result, nil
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
		event, err := c.Telemetry.Record(r.Context(), ingest)
		if errors.Is(err, ErrTelemetryInvalid) {
			writeError(w, http.StatusBadRequest, err.Error())
			return
		}
		if err != nil {
			c.Logger.Error("call history write failed", "error", err)
			writeError(w, http.StatusServiceUnavailable, "Call history is temporarily unavailable.")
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
		events, err := c.Telemetry.List(r.Context(), limit)
		if err != nil {
			c.Logger.Warn("call history query failed", "error", err)
			writeError(w, http.StatusServiceUnavailable, "Call history is temporarily unavailable.")
			return
		}
		writeJSON(w, http.StatusOK, events)
	})
}
