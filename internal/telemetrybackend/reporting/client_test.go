package reporting

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
)

func TestDashboardClientSendsFullEventToDashboardAndTrimmedToReportURLs(t *testing.T) {
	var mu sync.Mutex
	received := map[string]map[string]any{}
	authorization := map[string]string{}
	record := func(name string) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			var event map[string]any
			body, _ := io.ReadAll(r.Body)
			_ = json.Unmarshal(body, &event)
			mu.Lock()
			received[name] = event
			authorization[name] = r.Header.Get("Authorization")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		}))
	}
	dashboard := record("dashboard")
	defer dashboard.Close()
	scamguard := record("scamguard")
	defer scamguard.Close()

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	// An empty URL in either list must be silently skipped, not attempted.
	client := NewClient([]string{dashboard.URL, ""}, []string{"", scamguard.URL}, "secret", logger)
	full := Event{Caller: "9001", Called: "100", Analytics: Analytics{
		AlertLvl: "allow", Details: map[string]any{"call_id": "c1", "raw": map[string]any{"sip_headers": map[string]any{}}},
	}}
	trimmed := Event{Caller: "9001", Called: "100", Analytics: Analytics{
		AlertLvl: "allow", Details: map[string]any{"call_id": "c1"},
	}}
	client.Submit(full, trimmed)

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		count := len(received)
		mu.Unlock()
		if count == 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(received) != 2 {
		t.Fatalf("got %d destinations notified, want 2: %+v", len(received), received)
	}
	if authorization["dashboard"] != "Bearer secret" || authorization["scamguard"] != "" {
		t.Fatalf("authorization = %v, want the token sent to the dashboard only", authorization)
	}
	dashboardDetails := received["dashboard"]["analytics"].(map[string]any)["details"].(map[string]any)
	if _, hasRaw := dashboardDetails["raw"]; !hasRaw {
		t.Fatal("dashboard destination should receive the full event, including raw")
	}
	reportDetails := received["scamguard"]["analytics"].(map[string]any)["details"].(map[string]any)
	if _, hasRaw := reportDetails["raw"]; hasRaw {
		t.Fatal("report-URL destination should receive the trimmed event, without raw")
	}
}

func TestDashboardClientSubmitIsNoOpWithNoURLs(t *testing.T) {
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	client := NewClient(nil, nil, "", logger)
	client.Submit(Event{Caller: "9001", Called: "100"}, Event{Caller: "9001", Called: "100"})
	// Nothing to assert beyond "this doesn't panic or hang" — Submit returns
	// immediately when no destination is configured (see dashboard.go).
}
