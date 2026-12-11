package feeds

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"testing"
	"time"

	"calltelemetry/internal/telemetrybackend/lists"
)

type memoryFeedStore struct {
	feeds    map[string]Imported
	networks map[string][]netip.Prefix
	events   []Event
	fail     error
}

func newMemoryFeedStore() *memoryFeedStore {
	return &memoryFeedStore{feeds: map[string]Imported{}, networks: map[string][]netip.Prefix{}}
}

func (s *memoryFeedStore) LoadFeeds(context.Context) ([]Imported, map[string][]netip.Prefix, error) {
	var feeds []Imported
	for _, feed := range s.feeds {
		feeds = append(feeds, feed)
	}
	return feeds, s.networks, nil
}

func (s *memoryFeedStore) ReplaceFeed(_ context.Context, feed Imported, networks []netip.Prefix, event Event) error {
	if s.fail != nil {
		return s.fail
	}
	s.feeds[feed.FeedID], s.networks[feed.FeedID] = feed, networks
	s.events = append(s.events, event)
	return nil
}

func (s *memoryFeedStore) SetFeedAutoRefresh(_ context.Context, id string, enabled bool) error {
	feed := s.feeds[id]
	feed.AutoRefresh = enabled
	s.feeds[id] = feed
	return s.fail
}

func (s *memoryFeedStore) RemoveFeed(_ context.Context, event Event) error {
	delete(s.feeds, event.FeedID)
	delete(s.networks, event.FeedID)
	s.events = append(s.events, event)
	return s.fail
}

func (s *memoryFeedStore) RecordFeedFailure(_ context.Context, event Event) error {
	s.events = append(s.events, event)
	return nil
}

type feedFixture struct {
	*Manager
	store *memoryFeedStore
	body  string
	err   error
}

func newFeedFixture(t *testing.T, store *memoryFeedStore) *feedFixture {
	t.Helper()
	blacklist, err := lists.LoadBlacklist("")
	if err != nil {
		t.Fatal(err)
	}
	fixture := &feedFixture{store: store}
	catalog := []Definition{{ID: "test", Points: 30, RefreshMinutes: 60, ExpiryHours: 48, url: "https://feed.example/list", parse: parseAddressLines}}
	download := func(context.Context, string) ([]byte, error) { return []byte(fixture.body), fixture.err }
	fixture.Manager, err = newFeedManager(context.Background(), catalog, blacklist, store, download, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	return fixture
}

func (f *feedFixture) status() Status { return f.List()[0] }

func (f *feedFixture) importBody(t *testing.T, body string, autoRefresh bool) {
	t.Helper()
	f.body = body
	if err := f.StartPreview("test"); err != nil {
		t.Fatal(err)
	}
	f.jobs.Wait()
	preview := f.status().Preview
	if preview == nil {
		t.Fatalf("no preview: %q", f.status().Error)
	}
	if err := f.StartImport("test", preview.ID, autoRefresh); err != nil {
		t.Fatal(err)
	}
	f.jobs.Wait()
}

func (f *feedFixture) listed(address string) bool {
	_, hit := f.blacklist.LookupIP(netip.MustParseAddr(address))
	return hit
}

func TestFeedParsersRejectUnsafeNetworks(t *testing.T) {
	parsed := parseAddressLines([]byte("# TOTAL\n8.8.8.8\r\n8.8.8.8/32\n\n9.9.0.0/16\n10.1.2.3\n127.0.0.0/8\n192.168.0.0/16\n1.0.0.0/7\n0.0.0.0/0\n::1\n2a00:1450::/32\nnonsense\n"))
	if got := fmt.Sprint(parsed.networks); got != "[8.8.8.8/32 9.9.0.0/16 2a00:1450::/32]" {
		t.Fatalf("networks = %s", got)
	}
	if len(parsed.rejected) != 7 {
		t.Fatalf("rejected = %q, want 7", parsed.rejected)
	}
	drop := parseSpamhausDrop([]byte(`{"cidr":"1.10.16.0/20","sblid":"SBL1","rir":"apnic"}` + "\n" + `{"type":"metadata","records":1}` + "\n<html>\n"))
	if fmt.Sprint(drop.networks) != "[1.10.16.0/20]" || len(drop.rejected) != 1 {
		t.Fatalf("drop = %+v", drop)
	}
}

func TestFeedPreviewHasNoEffectUntilImported(t *testing.T) {
	f := newFeedFixture(t, newMemoryFeedStore())
	f.body = "8.8.8.8\n8.8.4.4\n10.0.0.1\n"
	if err := f.StartPreview("test"); err != nil {
		t.Fatal(err)
	}
	f.jobs.Wait()
	preview := f.status().Preview
	if preview == nil || preview.Accepted != 2 || preview.Added != 2 || preview.Rejected != 1 {
		t.Fatalf("preview = %+v", preview)
	}
	if f.listed("8.8.8.8") || len(f.store.feeds) != 0 {
		t.Fatal("a preview must not affect calls or storage")
	}
	var out bytes.Buffer
	if err := f.WritePreviewCSV(&out, "test", preview.ID); err != nil || !strings.HasPrefix(out.String(), "kind,value,source,points,expires_at\nnetwork,8.8.4.4/32,test,30,") {
		t.Fatalf("csv = %q, %v", out.String(), err)
	}
	if err := f.StartImport("test", "stale", true); !errors.Is(err, ErrPreview) {
		t.Fatalf("import of an unknown preview = %v", err)
	}
	if err := f.StartImport("test", preview.ID, true); err != nil {
		t.Fatal(err)
	}
	f.jobs.Wait()
	if !f.listed("8.8.8.8") || f.status().Imported == nil || f.status().Imported.Entries != 2 || f.status().Preview != nil {
		t.Fatalf("status after import = %+v", f.status())
	}

	restarted := newFeedFixture(t, f.store)
	if !restarted.listed("8.8.8.8") {
		t.Fatal("an imported feed must survive a restart")
	}
}

func TestFeedImportFailureKeepsPreviousList(t *testing.T) {
	f := newFeedFixture(t, newMemoryFeedStore())
	f.importBody(t, "8.8.8.8\n", false)
	f.store.fail = errors.New("database is down")
	f.importBody(t, "9.9.9.9\n", false)
	if !f.listed("8.8.8.8") || f.listed("9.9.9.9") || f.status().Error == "" {
		t.Fatalf("status = %+v", f.status())
	}
}

func TestFeedAutomaticRefresh(t *testing.T) {
	f := newFeedFixture(t, newMemoryFeedStore())
	f.importBody(t, "8.8.8.1\n8.8.8.2\n8.8.8.3\n8.8.8.4\n", true)

	f.body = "9.9.9.9\n"
	f.tick(time.Now())
	f.jobs.Wait()
	if !f.listed("8.8.8.1") {
		t.Fatal("refreshed before the source was due")
	}

	due := time.Now().Add(61 * time.Minute)
	f.tick(due)
	f.jobs.Wait()
	if !f.listed("8.8.8.1") || f.listed("9.9.9.9") || f.status().Error == "" {
		t.Fatal("a refresh that lost most entries must keep the previous list and report why")
	}
	if last := f.store.events[len(f.store.events)-1]; last.Operation != AutoImport || last.Error == "" {
		t.Fatalf("last event = %+v", last)
	}

	f.body = "9.9.9.9\n8.8.8.2\n8.8.8.3\n"
	f.tick(due.Add(feedRetryDelay))
	f.jobs.Wait()
	if f.listed("8.8.8.1") || !f.listed("9.9.9.9") || f.status().Error != "" || !f.status().Imported.AutoRefresh {
		t.Fatalf("status after refresh = %+v", f.status())
	}

	if err := f.SetAutoRefresh(context.Background(), "test", false); err != nil {
		t.Fatal(err)
	}
	f.body = "1.1.1.1\n8.8.8.2\n8.8.8.3\n"
	f.tick(due.Add(48 * time.Hour))
	f.jobs.Wait()
	if f.listed("1.1.1.1") {
		t.Fatal("refreshed with auto-refresh off")
	}

	if err := f.Remove(context.Background(), "test"); err != nil {
		t.Fatal(err)
	}
	if f.listed("9.9.9.9") || len(f.store.feeds) != 0 {
		t.Fatal("a removed feed must stop affecting calls")
	}
	if err := f.Remove(context.Background(), "test"); !errors.Is(err, ErrNotImported) {
		t.Fatalf("second removal = %v", err)
	}
}
