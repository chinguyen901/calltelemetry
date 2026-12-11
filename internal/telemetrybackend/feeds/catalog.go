package feeds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"time"
)

// Definition describes one third-party IP blacklist. The catalog is
// fixed in code: letting an operator submit a URL would turn the backend into
// a way to reach arbitrary hosts, and each source needs its usage terms and
// score weight reviewed before it can influence calls.
type Definition struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Homepage    string `json:"homepage"`
	// Terms summarizes the source's published conditions. Where CommercialUse
	// is "unconfirmed" the publisher states none, so ask them before
	// shipping a commercial deployment that relies on the feed.
	Terms         string `json:"terms"`
	CommercialUse string `json:"commercial_use"`
	// Points is what a match adds to a call's score. Every feed stays below
	// the default warning threshold: being listed by a third party is a hint,
	// not the manual confirmation behind a blacklist match.
	Points         int `json:"points"`
	RefreshMinutes int `json:"refresh_minutes"`
	ExpiryHours    int `json:"expiry_hours"`

	url   string
	parse func([]byte) parsedFeed
}

func (d Definition) refreshEvery() time.Duration {
	return time.Duration(d.RefreshMinutes) * time.Minute
}

func (d Definition) lifetime() time.Duration {
	return time.Duration(d.ExpiryHours) * time.Hour
}

// Catalog lists the supported sources. Dataplane.org is deliberately
// absent: its SIP reports are licensed for non-commercial use only.
func Catalog() []Definition {
	return []Definition{
		{
			ID: "blocklist-de-sip", Name: "blocklist.de SIP",
			Description: "Addresses reported for attacking SIP, VoIP or Asterisk servers in the last 48 hours.",
			Homepage:    "https://www.blocklist.de/en/export.html",
			Terms:       "Free service; no commercial-use terms found on the publisher's site.", CommercialUse: "unconfirmed",
			Points: 30, RefreshMinutes: 60, ExpiryHours: 48,
			url: "https://lists.blocklist.de/lists/sip.txt", parse: parseAddressLines,
		},
		{
			ID: "spamhaus-drop", Name: "Spamhaus DROP",
			Description:   "Networks hijacked or leased by professional spam and cyber-crime operations.",
			Homepage:      "https://www.spamhaus.org/drop/terms/",
			Terms:         "Free of charge. © The Spamhaus Project SLU. Keep this credit, and do not use the name in marketing.",
			CommercialUse: "allowed",
			Points:        40, RefreshMinutes: 24 * 60, ExpiryHours: 7 * 24,
			url: "https://www.spamhaus.org/drop/drop_v4.json", parse: parseSpamhausDrop,
		},
		{
			ID: "voipbl", Name: "VoIPBL",
			Description: "Large community list of addresses reported for VoIP fraud. Entries can be old, so it scores low.",
			Homepage:    "https://voipbl.org/",
			Terms:       "Free service without warranty; commercial use is not addressed.", CommercialUse: "unconfirmed",
			Points: 10, RefreshMinutes: 24 * 60, ExpiryHours: 7 * 24,
			url: "https://voipbl.org/update/", parse: parseAddressLines,
		},
	}
}

// parsedFeed holds a download's usable networks, sorted and free of
// duplicates, and the lines that were refused.
type parsedFeed struct {
	networks []netip.Prefix
	rejected []string
}

func (p *parsedFeed) add(raw string) {
	prefix, err := parseFeedNetwork(raw)
	if err != nil {
		if len(raw) > 64 {
			raw = raw[:64]
		}
		p.rejected = append(p.rejected, fmt.Sprintf("%q: %v", raw, err))
		return
	}
	p.networks = append(p.networks, prefix)
}

func (p parsedFeed) sorted() parsedFeed {
	slices.SortFunc(p.networks, func(a, b netip.Prefix) int {
		if order := a.Addr().Compare(b.Addr()); order != 0 {
			return order
		}
		return a.Bits() - b.Bits()
	})
	p.networks = slices.Compact(p.networks)
	return p
}

// parseAddressLines reads one address or CIDR per line, '#' comments allowed.
func parseAddressLines(data []byte) parsedFeed {
	var result parsedFeed
	for line := range strings.Lines(string(data)) {
		if line = strings.TrimSpace(line); line != "" && line[0] != '#' {
			result.add(line)
		}
	}
	return result.sorted()
}

// parseSpamhausDrop reads one JSON object per line, one of them metadata.
func parseSpamhausDrop(data []byte) parsedFeed {
	var result parsedFeed
	for line := range bytes.Lines(data) {
		if line = bytes.TrimSpace(line); len(line) == 0 {
			continue
		}
		var row struct {
			Type string `json:"type"`
			CIDR string `json:"cidr"`
		}
		if err := json.Unmarshal(line, &row); err != nil {
			result.add(string(line))
			continue
		}
		if row.Type != "metadata" {
			result.add(row.CIDR)
		}
	}
	return result.sorted()
}

// specialNetworks never identify a remote caller on the public internet. A
// feed listing one (bogon lists commonly do) would flag internal calls.
var specialNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("169.254.0.0/16"), netip.MustParsePrefix("172.16.0.0/12"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix("192.168.0.0/16"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("224.0.0.0/3"), netip.MustParsePrefix("2001:db8::/32"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func parseFeedNetwork(raw string) (netip.Prefix, error) {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil {
		address, err := netip.ParseAddr(raw)
		if err != nil || address.Zone() != "" {
			return netip.Prefix{}, errors.New("not an address or network")
		}
		address = address.Unmap()
		prefix = netip.PrefixFrom(address, address.BitLen())
	}
	prefix = prefix.Masked()
	minimumBits := 8
	if prefix.Addr().Is6() {
		minimumBits = 16
		if !globalIPv6.Contains(prefix.Addr()) {
			return netip.Prefix{}, errors.New("not a public network")
		}
	}
	if prefix.Bits() < minimumBits {
		return netip.Prefix{}, errors.New("network is too broad")
	}
	for _, special := range specialNetworks {
		if special.Overlaps(prefix) {
			return netip.Prefix{}, errors.New("not a public network")
		}
	}
	return prefix, nil
}
