package lists

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"sync"
	"time"
)

const (
	ConfirmedSource = "confirmed-fraud"
	AllowedSource   = "allowlist"
	storeTimeout    = 2500 * time.Millisecond
)

// ErrStorage means a valid change could not be saved. The running
// lists are left exactly as they were.
var ErrStorage = errors.New("the change could not be saved")

// ListedEntry is one listed number or network.
type ListedEntry struct {
	Source  string    `json:"source"`
	Reason  string    `json:"reason,omitempty"`
	AddedAt time.Time `json:"added_at"`

	// Points is what a third-party feed's match adds to the score; zero for
	// manually confirmed entries, which have a fixed weight.
	Points int `json:"-"`
}

// EntryList names one of the two manually maintained lists.
type EntryList string

const (
	BlockList EntryList = "block"
	AllowList EntryList = "allow"
)

// Entries are the numbers and networks of one manually maintained list.
type Entries struct {
	Numbers  map[string]ListedEntry
	Networks map[netip.Prefix]ListedEntry
}

func NewEntries() Entries {
	return Entries{Numbers: map[string]ListedEntry{}, Networks: map[netip.Prefix]ListedEntry{}}
}

func (e Entries) merge(changes Entries) {
	maps.Copy(e.Numbers, changes.Numbers)
	maps.Copy(e.Networks, changes.Networks)
}

// lookupIP finds the most specific network containing address.
func (e Entries) lookupIP(address netip.Addr) (ListedEntry, bool) {
	for bits := address.BitLen(); bits >= 0; bits-- {
		if entry, ok := e.Networks[netip.PrefixFrom(address, bits).Masked()]; ok {
			return entry, true
		}
	}
	return ListedEntry{}, false
}

// EntryStore persists the two manually maintained lists: a local JSON file
// (NewFileStore) or PostgreSQL (internal/postgres).
type EntryStore interface {
	LoadEntries(context.Context) (block, allow Entries, err error)
	// SaveEntries adds or overwrites entries; it never removes any.
	SaveEntries(context.Context, EntryList, Entries) error
	// DeleteEntry removes a number, or a network when number is empty.
	DeleteEntry(ctx context.Context, list EntryList, number string, network netip.Prefix) error
}

// feedSet is one third-party source's networks. They expire together, so a
// feed that stops refreshing eventually stops affecting calls.
type feedSet struct {
	points    int
	addedAt   time.Time
	expiresAt time.Time // zero means never
	networks  map[netip.Prefix]struct{}
}

func (f feedSet) contains(address netip.Addr) bool {
	for bits := address.BitLen(); bits >= 0; bits-- {
		if _, ok := f.networks[netip.PrefixFrom(address, bits).Masked()]; ok {
			return true
		}
	}
	return false
}

// Blacklist answers every per-call list lookup from memory. Changes to the
// confirmed and allowed entries are saved to the store first and only then
// take effect, so an acknowledged change always survives a restart.
type Blacklist struct {
	store       EntryStore
	countryCode string
	writeMu     sync.Mutex // serializes each store write with its memory update

	mu    sync.RWMutex
	block Entries
	allow Entries
	feeds map[string]feedSet
}

// LoadBlacklist opens a file-backed blacklist, or starts empty if the file
// does not exist yet.
func LoadBlacklist(path string) (*Blacklist, error) {
	return NewBlacklist(context.Background(), NewFileStore(path), "")
}

// NewBlacklist loads the stored entries. countryCode is the one national
// numbers are assumed to belong to; see NormalizeNumber.
func NewBlacklist(ctx context.Context, store EntryStore, countryCode string) (*Blacklist, error) {
	block, allow, err := store.LoadEntries(ctx)
	if err != nil {
		return nil, err
	}
	for list, entries := range map[EntryList]Entries{BlockList: block, AllowList: allow} {
		respell(ctx, store, list, entries, countryCode)
	}
	return &Blacklist{store: store, countryCode: countryCode, block: block, allow: allow, feeds: map[string]feedSet{}}, nil
}

// respell moves entries saved before normalization existed (or under another
// country code) to their normalized number. The store is updated on a
// best-effort basis: matching only depends on the entries in memory.
func respell(ctx context.Context, store EntryStore, list EntryList, entries Entries, countryCode string) {
	changes := NewEntries()
	var replaced []string
	for number, entry := range entries.Numbers {
		if normalized := NormalizeNumber(number, countryCode); normalized != number {
			changes.Numbers[normalized] = entry
			replaced = append(replaced, number)
		}
	}
	if len(replaced) == 0 {
		return
	}
	saved := store.SaveEntries(ctx, list, changes) == nil
	for _, number := range replaced {
		delete(entries.Numbers, number)
		if saved {
			_ = store.DeleteEntry(ctx, list, number, netip.Prefix{})
		}
	}
	entries.merge(changes)
}

// Seed copies every entry of another store into this blacklist if it has
// none of its own yet, and reports how many were copied.
func (b *Blacklist) Seed(ctx context.Context, from EntryStore) (int, error) {
	if len(b.block.Numbers)+len(b.block.Networks)+len(b.allow.Numbers)+len(b.allow.Networks) > 0 {
		return 0, nil
	}
	block, allow, err := from.LoadEntries(ctx)
	if err != nil {
		return 0, err
	}
	copied := 0
	for list, source := range map[EntryList]Entries{BlockList: block, AllowList: allow} {
		changes := NewEntries()
		maps.Copy(changes.Networks, source.Networks)
		for number, entry := range source.Numbers {
			changes.Numbers[NormalizeNumber(number, b.countryCode)] = entry
		}
		size := len(changes.Numbers) + len(changes.Networks)
		if size == 0 {
			continue
		}
		if err := b.save(list, changes); err != nil {
			return copied, err
		}
		copied += size
	}
	return copied, nil
}

func (b *Blacklist) entries(list EntryList) Entries {
	if list == AllowList {
		return b.allow
	}
	return b.block
}

// LookupNumber reports the confirmed entry for a claimed caller number, if any.
func (b *Blacklist) LookupNumber(number string) (ListedEntry, bool) {
	return b.lookupNumber(BlockList, number)
}

// AllowsNumber reports whether a claimed caller number is on the allowlist.
// The number is only a claim, so this must never exempt a call from anything
// beyond the number blacklist.
func (b *Blacklist) AllowsNumber(number string) bool {
	_, hit := b.lookupNumber(AllowList, number)
	return hit
}

func (b *Blacklist) lookupNumber(list EntryList, number string) (ListedEntry, bool) {
	number = NormalizeNumber(number, b.countryCode)
	if number == "" {
		return ListedEntry{}, false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	entry, hit := b.entries(list).Numbers[number]
	return entry, hit
}

// LookupIP reports the most specific confirmed network containing address or,
// failing that, the highest-scoring unexpired feed that lists it.
func (b *Blacklist) LookupIP(address netip.Addr) (ListedEntry, bool) {
	if !address.IsValid() {
		return ListedEntry{}, false
	}
	address = address.Unmap()
	now := time.Now()
	b.mu.RLock()
	defer b.mu.RUnlock()
	if entry, hit := b.block.lookupIP(address); hit {
		return entry, true
	}
	var best ListedEntry
	hit := false
	for id, feed := range b.feeds {
		// Break ties by name so the same call always reports the same source.
		outranked := hit && (feed.points < best.Points || feed.points == best.Points && id > best.Source)
		expired := !feed.expiresAt.IsZero() && !now.Before(feed.expiresAt)
		if outranked || expired || !feed.contains(address) {
			continue
		}
		best, hit = ListedEntry{Source: id, AddedAt: feed.addedAt, Points: feed.points}, true
	}
	return best, hit
}

// AllowsIP reports whether address is inside an allowlisted network, such as
// the carrier trunk's own SBC range.
func (b *Blacklist) AllowsIP(address netip.Addr) bool {
	if !address.IsValid() {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	_, hit := b.allow.lookupIP(address.Unmap())
	return hit
}

// ListedNumber and ListedNetwork pair an entry with the pattern it was
// recorded under, for a flat, orderable list suitable for an API response.
type ListedNumber struct {
	Number string `json:"number"`
	ListedEntry
}

type ListedNetwork struct {
	Network string `json:"network"`
	ListedEntry
}

// Snapshot returns every confirmed (hậu kiểm) number and network, plus a
// count of the third-party feed networks — not the feeds' own entries, which
// can be large and aren't something a reviewer confirmed by hand.
func (b *Blacklist) Snapshot() (numbers []ListedNumber, networks []ListedNetwork, feedNetworkCount int) {
	numbers, networks = b.List(BlockList)
	b.mu.RLock()
	defer b.mu.RUnlock()
	for _, feed := range b.feeds {
		feedNetworkCount += len(feed.networks)
	}
	return numbers, networks, feedNetworkCount
}

// List returns the entries of one manually maintained list, in no set order.
func (b *Blacklist) List(list EntryList) (numbers []ListedNumber, networks []ListedNetwork) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	entries := b.entries(list)
	numbers = make([]ListedNumber, 0, len(entries.Numbers))
	networks = make([]ListedNetwork, 0, len(entries.Networks))
	for number, entry := range entries.Numbers {
		numbers = append(numbers, ListedNumber{Number: number, ListedEntry: entry})
	}
	for prefix, entry := range entries.Networks {
		networks = append(networks, ListedNetwork{Network: prefix.String(), ListedEntry: entry})
	}
	return numbers, networks
}

// AddNumber records a number as confirmed fraud after manual review and
// persists it so the next call from that number is flagged.
func (b *Blacklist) AddNumber(number, reason string) error {
	return b.AddNumberTo(BlockList, number, reason)
}

// AddNetwork records a network as confirmed fraud after manual review.
func (b *Blacklist) AddNetwork(prefix netip.Prefix, reason string) error {
	return b.AddNetworkTo(BlockList, prefix, reason)
}

// AddNumberTo adds a number to either manually maintained list.
func (b *Blacklist) AddNumberTo(list EntryList, number, reason string) error {
	number, err := listableNumber(number, b.countryCode)
	if err != nil {
		return err
	}
	changes := NewEntries()
	changes.Numbers[number] = newListedEntry(list, reason, time.Now().UTC())
	return b.save(list, changes)
}

// AddNetworkTo adds a network to either manually maintained list.
func (b *Blacklist) AddNetworkTo(list EntryList, prefix netip.Prefix, reason string) error {
	if !prefix.IsValid() {
		return errors.New("network is required")
	}
	changes := NewEntries()
	changes.Networks[prefix.Masked()] = newListedEntry(list, reason, time.Now().UTC())
	return b.save(list, changes)
}

func newListedEntry(list EntryList, reason string, addedAt time.Time) ListedEntry {
	source := ConfirmedSource
	if list == AllowList {
		source = AllowedSource
	}
	return ListedEntry{Source: source, Reason: reason, AddedAt: addedAt}
}

func (b *Blacklist) save(list EntryList, changes Entries) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	if err := b.store.SaveEntries(ctx, list, changes); err != nil {
		return fmt.Errorf("%w: %w", ErrStorage, err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.entries(list).merge(changes)
	return nil
}

// Remove deletes one number, or one exact network when number is empty, and
// reports whether it was listed.
func (b *Blacklist) Remove(list EntryList, number string, network netip.Prefix) (bool, error) {
	if number != "" {
		number = NormalizeNumber(number, b.countryCode)
	} else {
		network = network.Masked()
	}
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	b.mu.RLock()
	_, listed := b.entries(list).Numbers[number]
	if number == "" {
		_, listed = b.entries(list).Networks[network]
	}
	b.mu.RUnlock()
	if !listed {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), storeTimeout)
	defer cancel()
	if err := b.store.DeleteEntry(ctx, list, number, network); err != nil {
		return false, fmt.Errorf("%w: %w", ErrStorage, err)
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if number != "" {
		delete(b.entries(list).Numbers, number)
	} else {
		delete(b.entries(list).Networks, network)
	}
	return true, nil
}

// ImportEntry is one row of a bulk blacklist import — a number or a network
// pattern, same shape either way, plus the reason it's being added.
type ImportEntry struct {
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
}

// ImportResult summarizes a bulk import: how many entries were accepted, and
// an error per entry that was not.
type ImportResult struct {
	Added  int
	Errors []string
}

// ImportNumbers merges many confirmed-fraud numbers at once (same "hậu kiểm"
// semantics as AddNumber — nothing is removed), saving once at the end rather
// than once per entry.
func (b *Blacklist) ImportNumbers(entries []ImportEntry) ImportResult {
	var result ImportResult
	changes := NewEntries()
	now := time.Now().UTC()
	for _, entry := range entries {
		number, err := listableNumber(entry.Pattern, b.countryCode)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("invalid number %q: %v", entry.Pattern, err))
			continue
		}
		changes.Numbers[number] = newListedEntry(BlockList, entry.Reason, now)
		result.Added++
	}
	return b.saveImport(changes, result)
}

// ImportNetworks merges many confirmed-fraud networks at once; see
// ImportNumbers for the merge/persist semantics.
func (b *Blacklist) ImportNetworks(entries []ImportEntry) ImportResult {
	var result ImportResult
	changes := NewEntries()
	now := time.Now().UTC()
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry.Pattern)
		if err != nil {
			result.Errors = append(result.Errors, fmt.Sprintf("invalid network %q: %v", entry.Pattern, err))
			continue
		}
		changes.Networks[prefix.Masked()] = newListedEntry(BlockList, entry.Reason, now)
		result.Added++
	}
	return b.saveImport(changes, result)
}

func (b *Blacklist) saveImport(changes Entries, result ImportResult) ImportResult {
	if result.Added == 0 {
		return result
	}
	if err := b.save(BlockList, changes); err != nil {
		result.Added = 0
		result.Errors = append(result.Errors, ErrStorage.Error())
	}
	return result
}

// SetFeed swaps in one feed's networks without touching the confirmed
// entries or any other feed. Saving them is the caller's job.
func (b *Blacklist) SetFeed(id string, points int, addedAt, expiresAt time.Time, prefixes []netip.Prefix) {
	networks := make(map[netip.Prefix]struct{}, len(prefixes))
	for _, prefix := range prefixes {
		networks[prefix.Masked()] = struct{}{}
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.feeds[id] = feedSet{points: points, addedAt: addedAt, expiresAt: expiresAt, networks: networks}
}

func (b *Blacklist) RemoveFeed(id string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.feeds, id)
}

// CompareFeed reports a feed's current size and what replacing its networks
// would change. prefixes must be free of duplicates.
func (b *Blacklist) CompareFeed(id string, prefixes []netip.Prefix) (current, added, removed int) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	existing := b.feeds[id].networks
	kept := 0
	for _, prefix := range prefixes {
		if _, ok := existing[prefix]; ok {
			kept++
		}
	}
	return len(existing), len(prefixes) - kept, len(existing) - kept
}
