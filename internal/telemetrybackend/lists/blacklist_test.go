package lists

import (
	"net/netip"
	"path/filepath"
	"testing"
	"time"
)

func TestBlacklistConfirmedEntriesPersistAndReload(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blacklist.json")

	blacklist, err := LoadBlacklist(path)
	if err != nil {
		t.Fatalf("LoadBlacklist on a missing file: %v", err)
	}
	if _, hit := blacklist.LookupNumber("+12025550123"); hit {
		t.Fatal("empty blacklist should not match any number")
	}

	if err := blacklist.AddNumber("+12025550123", "confirmed during manual review"); err != nil {
		t.Fatalf("AddNumber: %v", err)
	}
	if err := blacklist.AddNetwork(netip.MustParsePrefix("203.0.113.0/24"), "confirmed during manual review"); err != nil {
		t.Fatalf("AddNetwork: %v", err)
	}

	if entry, hit := blacklist.LookupNumber("+12025550123"); !hit || entry.Source != "confirmed-fraud" {
		t.Fatalf("LookupNumber after AddNumber = %+v, %v", entry, hit)
	}
	if _, hit := blacklist.LookupIP(netip.MustParseAddr("203.0.113.20")); !hit {
		t.Fatal("LookupIP should match an address inside an added network")
	}
	if _, hit := blacklist.LookupIP(netip.MustParseAddr("198.51.100.20")); hit {
		t.Fatal("LookupIP should not match an address outside any added network")
	}

	reloaded, err := LoadBlacklist(path)
	if err != nil {
		t.Fatalf("LoadBlacklist after persisting: %v", err)
	}
	if _, hit := reloaded.LookupNumber("+12025550123"); !hit {
		t.Fatal("confirmed number should survive a reload from disk")
	}
	if _, hit := reloaded.LookupIP(netip.MustParseAddr("203.0.113.20")); !hit {
		t.Fatal("confirmed network should survive a reload from disk")
	}
}

func TestBlacklistImportMergesAndCollectsPerEntryErrors(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blacklist.json")
	blacklist, err := LoadBlacklist(path)
	if err != nil {
		t.Fatalf("LoadBlacklist: %v", err)
	}
	if err := blacklist.AddNumber("+10000000001", "pre-existing"); err != nil {
		t.Fatalf("AddNumber: %v", err)
	}

	numbersResult := blacklist.ImportNumbers([]ImportEntry{
		{Pattern: "+12025550123", Reason: "imported"},
		{Pattern: "", Reason: "missing pattern should be rejected"},
	})
	if numbersResult.Added != 1 || len(numbersResult.Errors) != 1 {
		t.Fatalf("ImportNumbers result = %+v, want 1 added and 1 error", numbersResult)
	}
	networksResult := blacklist.ImportNetworks([]ImportEntry{
		{Pattern: "203.0.113.0/24", Reason: "imported"},
		{Pattern: "not-a-cidr", Reason: "invalid network should be rejected"},
	})
	if networksResult.Added != 1 || len(networksResult.Errors) != 1 {
		t.Fatalf("ImportNetworks result = %+v, want 1 added and 1 error", networksResult)
	}

	// The pre-existing entry (added before the import) must survive — Import
	// merges, it never replaces the confirmed list.
	if _, hit := blacklist.LookupNumber("+10000000001"); !hit {
		t.Fatal("a number added before Import should still be present after it")
	}
	if _, hit := blacklist.LookupNumber("+12025550123"); !hit {
		t.Fatal("ImportNumbers should have added the valid entry")
	}
	if _, hit := blacklist.LookupIP(netip.MustParseAddr("203.0.113.20")); !hit {
		t.Fatal("ImportNetworks should have added the valid entry")
	}

	reloaded, err := LoadBlacklist(path)
	if err != nil {
		t.Fatalf("LoadBlacklist after import: %v", err)
	}
	if _, hit := reloaded.LookupNumber("+12025550123"); !hit {
		t.Fatal("an imported number should survive a reload from disk")
	}
	if _, hit := reloaded.LookupIP(netip.MustParseAddr("203.0.113.20")); !hit {
		t.Fatal("an imported network should survive a reload from disk")
	}
}

func TestBlacklistFeedNetworksDoNotPersistAndConfirmedWinsOverFeed(t *testing.T) {
	path := filepath.Join(t.TempDir(), "blacklist.json")
	blacklist, err := LoadBlacklist(path)
	if err != nil {
		t.Fatalf("LoadBlacklist: %v", err)
	}

	blacklist.SetFeed("public-feed", 100, time.Now(), time.Time{}, []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")})
	if entry, hit := blacklist.LookupIP(netip.MustParseAddr("198.51.100.20")); !hit || entry.Source != "public-feed" {
		t.Fatalf("expected a public-feed hit, got %+v, %v", entry, hit)
	}

	if err := blacklist.AddNetwork(netip.MustParsePrefix("198.51.100.0/24"), "confirmed during manual review"); err != nil {
		t.Fatalf("AddNetwork: %v", err)
	}
	if entry, hit := blacklist.LookupIP(netip.MustParseAddr("198.51.100.20")); !hit || entry.Source != "confirmed-fraud" {
		t.Fatalf("a confirmed entry should win over an overlapping feed entry, got %+v, %v", entry, hit)
	}

	reloaded, err := LoadBlacklist(path)
	if err != nil {
		t.Fatalf("LoadBlacklist after persisting: %v", err)
	}
	if _, hit := reloaded.LookupIP(netip.MustParseAddr("203.0.113.1")); hit {
		t.Fatal("a feed-only network must not survive a reload; only confirmed entries persist")
	}
}
