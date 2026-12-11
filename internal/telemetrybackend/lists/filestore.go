package lists

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
)

type persistedBlacklist struct {
	Numbers         map[string]ListedEntry `json:"numbers"`
	Networks        map[string]ListedEntry `json:"networks"`
	AllowedNumbers  map[string]ListedEntry `json:"allowed_numbers,omitempty"`
	AllowedNetworks map[string]ListedEntry `json:"allowed_networks,omitempty"`
}

func (p persistedBlacklist) clone() persistedBlacklist {
	copied := func(entries map[string]ListedEntry) map[string]ListedEntry {
		if entries == nil {
			return map[string]ListedEntry{}
		}
		return maps.Clone(entries)
	}
	return persistedBlacklist{
		Numbers: copied(p.Numbers), Networks: copied(p.Networks),
		AllowedNumbers: copied(p.AllowedNumbers), AllowedNetworks: copied(p.AllowedNetworks),
	}
}

func (p persistedBlacklist) list(list EntryList) (numbers, networks map[string]ListedEntry) {
	if list == AllowList {
		return p.AllowedNumbers, p.AllowedNetworks
	}
	return p.Numbers, p.Networks
}

// fileStore keeps the entries in one JSON file, rewritten atomically on each
// change. Blacklist serializes its writes.
type fileStore struct {
	path  string
	state persistedBlacklist
}

// NewFileStore stores entries in a JSON file that need not exist yet. An
// empty path keeps them in memory only.
func NewFileStore(path string) EntryStore { return &fileStore{path: path} }

func (s *fileStore) LoadEntries(context.Context) (block, allow Entries, err error) {
	block, allow = NewEntries(), NewEntries()
	if s.path == "" {
		return block, allow, nil
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return block, allow, nil
	}
	if err != nil {
		return block, allow, fmt.Errorf("read blacklist file: %w", err)
	}
	if err := json.Unmarshal(raw, &s.state); err != nil {
		return block, allow, fmt.Errorf("decode blacklist file: %w", err)
	}
	for list, entries := range map[EntryList]Entries{BlockList: block, AllowList: allow} {
		numbers, networks := s.state.list(list)
		maps.Copy(entries.Numbers, numbers)
		for network, entry := range networks {
			prefix, err := netip.ParsePrefix(network)
			if err != nil {
				return block, allow, fmt.Errorf("decode blacklist file: invalid network %q", network)
			}
			entries.Networks[prefix.Masked()] = entry
		}
	}
	return block, allow, nil
}

func (s *fileStore) SaveEntries(_ context.Context, list EntryList, changes Entries) error {
	next := s.state.clone()
	numbers, networks := next.list(list)
	maps.Copy(numbers, changes.Numbers)
	for prefix, entry := range changes.Networks {
		networks[prefix.String()] = entry
	}
	return s.write(next)
}

func (s *fileStore) DeleteEntry(_ context.Context, list EntryList, number string, network netip.Prefix) error {
	next := s.state.clone()
	numbers, networks := next.list(list)
	if number != "" {
		delete(numbers, number)
	} else {
		delete(networks, network.String())
	}
	return s.write(next)
}

func (s *fileStore) write(next persistedBlacklist) error {
	if s.path == "" {
		s.state = next
		return nil
	}
	var buffer bytes.Buffer
	encoder := json.NewEncoder(&buffer)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(next); err != nil {
		return fmt.Errorf("encode blacklist file: %w", err)
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create blacklist directory: %w", err)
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
	if err := os.Rename(temp.Name(), s.path); err != nil {
		return fmt.Errorf("replace blacklist file: %w", err)
	}
	s.state = next
	return nil
}
