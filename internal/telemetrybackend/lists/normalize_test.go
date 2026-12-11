package lists

import (
	"net/netip"
	"testing"
	"time"
)

func TestExpiredFeedStopsMatching(t *testing.T) {
	blacklist, _ := LoadBlacklist("")
	networks := []netip.Prefix{netip.MustParsePrefix("8.8.8.8/32")}
	blacklist.SetFeed("old", 30, time.Now(), time.Now().Add(-time.Second), networks)
	if _, hit := blacklist.LookupIP(netip.MustParseAddr("8.8.8.8")); hit {
		t.Fatal("an expired feed must not match")
	}
}

func TestNormalizeNumber(t *testing.T) {
	for raw, want := range map[string]string{
		"0987654321": "+84987654321", "84987654321": "+84987654321", "0084987654321": "+84987654321",
		"+84 987.654-321": "+84987654321", "02838123456": "+842838123456", "+12025550123": "+12025550123",
		"1099": "1099", "99999": "99999", "anonymous": "anonymous", "": "", "113": "113", "0": "0",
	} {
		if got := NormalizeNumber(raw, "84"); got != want {
			t.Errorf("NormalizeNumber(%q) = %q, want %q", raw, got, want)
		}
	}
	if got := NormalizeNumber("0987654321", ""); got != "0987654321" {
		t.Errorf("without a country code = %q", got)
	}
}
