package telemetrybackend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// ListedEntry is one blacklisted number or network.
type ListedEntry struct {
	Source  string    `json:"source"`
	Reason  string    `json:"reason,omitempty"`
	AddedAt time.Time `json:"added_at"`
}

type persistedBlacklist struct {
	Numbers  map[string]ListedEntry `json:"numbers"`
	Networks map[string]ListedEntry `json:"networks"`
}

// Blacklist holds locally confirmed numbers and networks (persisted to a
// JSON file, mutated through the "hậu kiểm" add endpoints) plus networks
// merged in from a periodically refreshed public feed (kept in memory only).
type Blacklist struct {
	path string

	mu                sync.RWMutex
	confirmedNumbers  map[string]ListedEntry
	confirmedNetworks map[netip.Prefix]ListedEntry
	feedNetworks      map[netip.Prefix]ListedEntry
}

// LoadBlacklist reads the confirmed-entry file at path, or starts empty if
// it does not exist yet.
func LoadBlacklist(path string) (*Blacklist, error) {
	b := &Blacklist{
		path:              path,
		confirmedNumbers:  map[string]ListedEntry{},
		confirmedNetworks: map[netip.Prefix]ListedEntry{},
		feedNetworks:      map[netip.Prefix]ListedEntry{},
	}
	if path == "" {
		return b, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return b, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read blacklist file: %w", err)
	}
	var persisted persistedBlacklist
	if err := json.Unmarshal(raw, &persisted); err != nil {
		return nil, fmt.Errorf("decode blacklist file: %w", err)
	}
	for number, entry := range persisted.Numbers {
		b.confirmedNumbers[number] = entry
	}
	for network, entry := range persisted.Networks {
		prefix, err := netip.ParsePrefix(network)
		if err != nil {
			return nil, fmt.Errorf("decode blacklist file: invalid network %q", network)
		}
		b.confirmedNetworks[prefix] = entry
	}
	return b, nil
}

// LookupNumber reports the confirmed entry for a claimed caller number, if any.
func (b *Blacklist) LookupNumber(number string) (ListedEntry, bool) {
	if number == "" {
		return ListedEntry{}, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	entry, hit := b.confirmedNumbers[number]
	return entry, hit
}

// LookupIP reports the most specific confirmed or public-feed network
// matching address, confirmed entries winning ties.
func (b *Blacklist) LookupIP(address netip.Addr) (ListedEntry, bool) {
	if !address.IsValid() {
		return ListedEntry{}, false
	}
	address = address.Unmap()
	b.mu.RLock()
	defer b.mu.RUnlock()
	var best ListedEntry
	hit := false
	for bits := address.BitLen(); bits >= 0; bits-- {
		prefix := netip.PrefixFrom(address, bits).Masked()
		if entry, ok := b.confirmedNetworks[prefix]; ok {
			return entry, true
		}
		if entry, ok := b.feedNetworks[prefix]; ok && !hit {
			best, hit = entry, true
		}
	}
	return best, hit
}

// AddNumber records a number as confirmed fraud after manual review and
// persists it so the next call from that number is flagged.
func (b *Blacklist) AddNumber(number, reason string) error {
	if number == "" {
		return errors.New("number is required")
	}
	b.mu.Lock()
	b.confirmedNumbers[number] = ListedEntry{Source: "confirmed-fraud", Reason: reason, AddedAt: time.Now().UTC()}
	b.mu.Unlock()
	return b.persist()
}

// AddNetwork records a network as confirmed fraud after manual review.
func (b *Blacklist) AddNetwork(prefix netip.Prefix, reason string) error {
	if !prefix.IsValid() {
		return errors.New("network is required")
	}
	prefix = prefix.Masked()
	b.mu.Lock()
	b.confirmedNetworks[prefix] = ListedEntry{Source: "confirmed-fraud", Reason: reason, AddedAt: time.Now().UTC()}
	b.mu.Unlock()
	return b.persist()
}

// ReplaceFeedNetworks swaps in a freshly downloaded public feed, without
// touching the confirmed (locally reviewed) entries.
func (b *Blacklist) ReplaceFeedNetworks(prefixes []netip.Prefix, source string) {
	now := time.Now().UTC()
	feed := make(map[netip.Prefix]ListedEntry, len(prefixes))
	for _, prefix := range prefixes {
		feed[prefix.Masked()] = ListedEntry{Source: source, AddedAt: now}
	}
	b.mu.Lock()
	b.feedNetworks = feed
	b.mu.Unlock()
}

func (b *Blacklist) persist() error {
	if b.path == "" {
		return nil
	}
	b.mu.RLock()
	snapshot := persistedBlacklist{
		Numbers:  make(map[string]ListedEntry, len(b.confirmedNumbers)),
		Networks: make(map[string]ListedEntry, len(b.confirmedNetworks)),
	}
	for number, entry := range b.confirmedNumbers {
		snapshot.Numbers[number] = entry
	}
	for prefix, entry := range b.confirmedNetworks {
		snapshot.Networks[prefix.String()] = entry
	}
	b.mu.RUnlock()

	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(snapshot); err != nil {
		return fmt.Errorf("encode blacklist file: %w", err)
	}
	dir := filepath.Dir(b.path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return fmt.Errorf("create blacklist directory: %w", err)
		}
	}
	temp, err := os.CreateTemp(dir, ".blacklist-*.tmp")
	if err != nil {
		return fmt.Errorf("create blacklist temp file: %w", err)
	}
	defer os.Remove(temp.Name())
	if _, err := temp.Write(buffer.Bytes()); err != nil {
		temp.Close()
		return fmt.Errorf("write blacklist file: %w", err)
	}
	if err := temp.Close(); err != nil {
		return fmt.Errorf("write blacklist file: %w", err)
	}
	if err := os.Rename(temp.Name(), b.path); err != nil {
		return fmt.Errorf("replace blacklist file: %w", err)
	}
	return nil
}
