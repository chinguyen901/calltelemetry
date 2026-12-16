package postgres_test

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"calltelemetry/internal/postgres"
	"calltelemetry/internal/telemetrybackend/feeds"
	"calltelemetry/internal/telemetrybackend/lists"
	"calltelemetry/internal/telemetrybackend/modes"
	"calltelemetry/internal/telemetrybackend/ratelimit"
	"github.com/jackc/pgx/v5"
)

func TestScreeningStorage(t *testing.T) {
	databaseURL := os.Getenv("CALLTELEMETRY_SCREENING_TEST_DATABASE_URL")
	if databaseURL == "" {
		t.Skip("set CALLTELEMETRY_SCREENING_TEST_DATABASE_URL to a disposable empty PostgreSQL database")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	setup, err := pgx.Connect(ctx, databaseURL)
	if err != nil {
		t.Fatal(err)
	}
	defer setup.Close(context.Background())
	for _, name := range []string{"001_evaluation.sql", "005_screening.sql", "007_check_modes.sql", "008_rate_rules.sql"} {
		sql, err := os.ReadFile(filepath.Join("..", "..", "migrations", name))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := setup.Exec(ctx, string(sql)); err != nil {
			t.Fatalf("apply %s: %v", name, err)
		}
	}
	// Use only the privileges the migration grants.
	if _, err := setup.Exec(ctx, `
		drop role if exists screening_test;
		create role screening_test login;
		grant calltelemetry_screening to screening_test;`); err != nil {
		t.Fatal(err)
	}
	store := asRole(t, ctx, databaseURL, "screening_test")
	defer store.Close()
	open := func(tenant string) (*postgres.Screening, *lists.Blacklist) {
		t.Helper()
		screening, err := store.Screening(ctx, tenant)
		if err != nil {
			t.Fatal(err)
		}
		blacklist, err := lists.NewBlacklist(ctx, screening, "84")
		if err != nil {
			t.Fatal(err)
		}
		return screening, blacklist
	}

	screening, blacklist := open("asterisk")
	file := filepath.Join(t.TempDir(), "blacklist.json")
	if err := os.WriteFile(file, []byte(`{"numbers":{"0987654321":{"reason":"seed"},"1099":{}},"networks":{"203.0.113.7/24":{}}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, want := range []int{3, 0} {
		if copied, err := blacklist.Seed(ctx, lists.NewFileStore(file)); err != nil || copied != want {
			t.Fatalf("Seed = %d, %v, want %d", copied, err, want)
		}
	}
	if removed, err := blacklist.Remove(lists.BlockList, "1099", netip.Prefix{}); err != nil || !removed {
		t.Fatalf("Remove = %v, %v", removed, err)
	}
	_, reopened := open("asterisk")
	if entry, hit := reopened.LookupNumber("+84987654321"); !hit || entry.Reason != "seed" || entry.Source != lists.ConfirmedSource {
		t.Fatalf("reloaded entry = %+v, %v", entry, hit)
	}
	if _, hit := reopened.LookupNumber("1099"); hit {
		t.Fatal("a removed number came back")
	}
	if _, hit := reopened.LookupIP(netip.MustParseAddr("203.0.113.20")); !hit {
		t.Fatal("seeded network was not reloaded")
	}

	// A feed the size of VoIPBL, replaced by a smaller one.
	networks := make([]netip.Prefix, 130_000)
	for i := range networks {
		networks[i] = netip.PrefixFrom(netip.AddrFrom4([4]byte{11, byte(i >> 16), byte(i >> 8), byte(i)}), 32)
	}
	now := time.Now().UTC().Truncate(time.Microsecond)
	feed := feeds.Imported{FeedID: "voipbl", AutoRefresh: true, ImportedAt: now, ExpiresAt: now.Add(time.Hour), SHA256: strings.Repeat("a", 64)}
	event := feeds.Event{FeedID: "voipbl", Operation: feeds.ManualImport}
	started := time.Now()
	if err := screening.ReplaceFeed(ctx, feed, networks, event); err != nil {
		t.Fatal(err)
	}
	t.Logf("imported %d networks in %s", len(networks), time.Since(started))
	if err := screening.ReplaceFeed(ctx, feed, append(networks[:5:5], networks[0]), event); err == nil {
		t.Fatal("a duplicate network should fail the import")
	}
	imported, loaded, err := screening.LoadFeeds(ctx)
	if err != nil || len(imported) != 1 || len(loaded["voipbl"]) != len(networks) || !imported[0].ImportedAt.Equal(now) {
		t.Fatalf("a failed import must leave the previous feed intact: %+v, %d, %v", imported, len(loaded["voipbl"]), err)
	}
	if err := screening.ReplaceFeed(ctx, feed, networks[:5], event); err != nil {
		t.Fatal(err)
	}
	if err := screening.SetFeedAutoRefresh(ctx, "voipbl", false); err != nil {
		t.Fatal(err)
	}
	if imported, loaded, err = screening.LoadFeeds(ctx); err != nil || len(loaded["voipbl"]) != 5 || imported[0].AutoRefresh {
		t.Fatalf("replaced feed = %+v, %v, %v", imported, loaded, err)
	}

	other, otherList := open("other")
	if numbers, networks, _ := otherList.Snapshot(); len(numbers)+len(networks) != 0 {
		t.Fatal("tenants must not see each other's entries")
	}
	if imported, _, err := other.LoadFeeds(ctx); err != nil || len(imported) != 0 {
		t.Fatalf("other tenant's feeds = %+v, %v", imported, err)
	}

	event.Operation = feeds.Removal
	if err := screening.RemoveFeed(ctx, event); err != nil {
		t.Fatal(err)
	}
	var entries, events int
	if err := setup.QueryRow(ctx, `select (select count(*) from calltelemetry.screening_feed_entries),
		(select count(*) from calltelemetry.screening_feed_events)`).Scan(&entries, &events); err != nil || entries != 0 || events != 3 {
		t.Fatalf("after removal: entries %d, events %d, %v", entries, events, err)
	}

	// Check modes are per tenant and an update replaces the saved mode.
	if err := screening.SaveMode(ctx, "via", modes.Monitor); err != nil {
		t.Fatal(err)
	}
	if err := screening.SaveMode(ctx, "via", modes.Off); err != nil {
		t.Fatal(err)
	}
	if saved, err := screening.LoadModes(ctx); err != nil || len(saved) != 1 || saved["via"] != modes.Off {
		t.Fatalf("saved modes = %v, %v", saved, err)
	}
	if saved, err := other.LoadModes(ctx); err != nil || len(saved) != 0 {
		t.Fatalf("other tenant's modes = %v, %v", saved, err)
	}
	if err := screening.SaveMode(ctx, "via", "loud"); err == nil {
		t.Fatal("the database must reject an unknown mode")
	}

	// Rate rules: none saved until a save, an empty list is a saved list,
	// tenants are separate, and a reset forgets the list.
	if _, saved, err := screening.LoadRules(ctx); err != nil || saved {
		t.Fatalf("fresh tenant: saved %v, %v", saved, err)
	}
	rules := ratelimit.LegacyRules(60, 10, 30, 60, 3)
	if err := screening.SaveRules(ctx, rules); err != nil {
		t.Fatal(err)
	}
	if err := screening.SaveRules(ctx, rules[:1]); err != nil {
		t.Fatal(err)
	}
	if loaded, saved, err := screening.LoadRules(ctx); err != nil || !saved || len(loaded) != 1 || loaded[0] != rules[0] {
		t.Fatalf("saved rules = %+v, %v, %v", loaded, saved, err)
	}
	if err := other.SaveRules(ctx, nil); err != nil {
		t.Fatal(err)
	}
	if loaded, saved, err := other.LoadRules(ctx); err != nil || !saved || len(loaded) != 0 {
		t.Fatalf("other tenant's empty list = %+v, %v, %v", loaded, saved, err)
	}
	if err := screening.ResetRules(ctx); err != nil {
		t.Fatal(err)
	}
	if _, saved, err := screening.LoadRules(ctx); err != nil || saved {
		t.Fatalf("after reset: saved %v, %v", saved, err)
	}
}
