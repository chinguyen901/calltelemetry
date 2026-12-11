package telemetrybackend

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"calltelemetry/internal/telemetrybackend/lists"
)

func TestFeedMatchScoresBelowConfirmedAndAllowlistWins(t *testing.T) {
	engine := newTestEngine(t)
	networks := []netip.Prefix{netip.MustParsePrefix("8.8.8.0/24")}
	engine.Blacklist.SetFeed("weak", 10, time.Now(), time.Time{}, networks)
	engine.Blacklist.SetFeed("strong", 40, time.Now(), time.Time{}, networks)
	call := StartEvent{CallID: "feed", Trunk: "demo", Caller: "+12025550101", SourceIP: "8.8.8.8", VerStat: "TN-Validation-Passed"}
	verdict, err := engine.HandleStart(context.Background(), call)
	if err != nil {
		t.Fatal(err)
	}
	if verdict.Score != 40 || verdict.Decision != DecisionVerify || verdict.Findings[0] != (Finding{Code: "SOURCE_IP_FEED_MATCH", Detail: "strong", Points: 40}) {
		t.Fatalf("verdict = %+v", verdict)
	}

	if err := engine.Blacklist.AddNetworkTo(lists.AllowList, netip.MustParsePrefix("8.8.8.8/32"), "our carrier"); err != nil {
		t.Fatal(err)
	}
	call.UserAgent = "sipvicious"
	verdict, _ = engine.HandleStart(context.Background(), call)
	if verdict.Checks["ip_blacklist"] != "allowlisted" || verdict.Score != 20 {
		t.Fatalf("allowlisted verdict = %+v, want only the User-Agent finding", verdict)
	}
}

// failingStore stores entries until fail is set, then refuses every save.
type failingStore struct {
	lists.EntryStore
	fail bool
}

func (s *failingStore) SaveEntries(ctx context.Context, list lists.EntryList, entries lists.Entries) error {
	if s.fail {
		return errors.New("disk is read-only")
	}
	return s.EntryStore.SaveEntries(ctx, list, entries)
}

func TestListAPI(t *testing.T) {
	engine := newTestEngine(t)
	store := &failingStore{EntryStore: lists.NewFileStore(filepath.Join(t.TempDir(), "blacklist.json"))}
	blacklist, err := lists.NewBlacklist(context.Background(), store, "84")
	if err != nil {
		t.Fatal(err)
	}
	if err := blacklist.AddNumber("+19995550000", "test fixture"); err != nil {
		t.Fatal(err)
	}
	engine.Blacklist = blacklist
	handler := engine.Handler()
	call := func(method, target, body string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(method, target, strings.NewReader(body))
		request.Header.Set("Content-Type", "application/json")
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	for _, step := range []struct {
		method, target, body string
		status               int
	}{
		{"POST", "/v1/allowlist", `{"number":"0987 654 321","reason":"head office"}`, http.StatusCreated},
		{"POST", "/v1/allowlist", `{"number":"1","network":"8.8.8.8/32"}`, http.StatusBadRequest},
		{"POST", "/v1/allowlist", `{"network":"nope"}`, http.StatusBadRequest},
		{"DELETE", "/v1/allowlist?number=%2B84987654321", "", http.StatusOK},
		{"DELETE", "/v1/allowlist?number=%2B84987654321", "", http.StatusNotFound},
		{"POST", "/v1/blacklist/numbers", `{"number":"8.8.8.8"}`, http.StatusBadRequest},
		{"DELETE", "/v1/blacklist?number=%2B19995550000", "", http.StatusOK},
		{"GET", "/v1/feeds", "", http.StatusServiceUnavailable},
	} {
		if response := call(step.method, step.target, step.body); response.Code != step.status {
			t.Errorf("%s %s = %d %s, want %d", step.method, step.target, response.Code, response.Body, step.status)
		}
	}

	engine.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	store.fail = true
	if response := call("POST", "/v1/blacklist/numbers", `{"number":"1099"}`); response.Code != http.StatusServiceUnavailable {
		t.Fatalf("unsaved change = %d", response.Code)
	}
	if _, hit := engine.Blacklist.LookupNumber("1099"); hit {
		t.Fatal("a change that was not saved must not take effect")
	}
}
