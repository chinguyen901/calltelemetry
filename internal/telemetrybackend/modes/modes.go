// Package modes holds each check's run mode: off (not run), monitor (run and
// recorded, but never scored) or enforce (run and scored). Defaults come from
// the configuration; operators change them at run time and every change is
// saved to a Store before it applies, so a restart keeps it.
package modes

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"sync"

	"calltelemetry/internal/telemetrybackend/jsonfile"
)

// Mode is how one check takes part in a call's decision.
type Mode string

const (
	// Off skips the check entirely: no lookups and no counters.
	Off Mode = "off"
	// Monitor runs the check and records its findings, which score nothing.
	// The verdict also shows the score the call would have had if every
	// monitored check were enforced, so a new check can be tried safely.
	Monitor Mode = "monitor"
	// Enforce runs the check and scores its findings.
	Enforce Mode = "enforce"
)

// Parse accepts the three mode names.
func Parse(value string) (Mode, error) {
	switch mode := Mode(value); mode {
	case Off, Monitor, Enforce:
		return mode, nil
	}
	return "", errors.New(`mode must be "off", "monitor" or "enforce"`)
}

// Store keeps the operator-chosen modes, by check name.
type Store interface {
	LoadModes(ctx context.Context) (map[string]Mode, error)
	SaveMode(ctx context.Context, check string, mode Mode) error
}

// ErrUnknownCheck is returned by Set for a name the registry does not know.
var ErrUnknownCheck = errors.New("unknown check")

// State is one check's current mode and its configured default.
type State struct {
	Check   string `json:"check"`
	Mode    Mode   `json:"mode"`
	Default Mode   `json:"default"`
}

// Registry is the modes in effect. A nil Registry enforces every check.
type Registry struct {
	names    []string
	defaults map[string]Mode
	store    Store

	mu      sync.RWMutex // guards current and serializes Set
	current map[string]Mode
}

// NewRegistry loads the saved modes over the defaults. Checks missing from
// defaults are enforced; saved modes for checks that no longer exist are
// ignored.
func NewRegistry(ctx context.Context, names []string, defaults map[string]Mode, store Store) (*Registry, error) {
	registry := &Registry{names: slices.Clone(names), defaults: map[string]Mode{}, store: store, current: map[string]Mode{}}
	for _, name := range names {
		mode := Enforce
		if configured, ok := defaults[name]; ok {
			mode = configured
		}
		registry.defaults[name] = mode
		registry.current[name] = mode
	}
	saved, err := store.LoadModes(ctx)
	if err != nil {
		return nil, fmt.Errorf("load check modes: %w", err)
	}
	for name, mode := range saved {
		if _, known := registry.current[name]; known {
			if _, err := Parse(string(mode)); err == nil {
				registry.current[name] = mode
			}
		}
	}
	return registry, nil
}

// Mode returns a check's mode; Enforce for a nil registry or unknown name.
func (r *Registry) Mode(check string) Mode {
	if r == nil {
		return Enforce
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if mode, ok := r.current[check]; ok {
		return mode
	}
	return Enforce
}

// States lists every check's mode in registry order.
func (r *Registry) States() []State {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	states := make([]State, 0, len(r.names))
	for _, name := range r.names {
		states = append(states, State{Check: name, Mode: r.current[name], Default: r.defaults[name]})
	}
	return states
}

// Set saves a check's mode, then applies it. If saving fails nothing changes.
func (r *Registry) Set(ctx context.Context, check string, mode Mode) error {
	if _, err := Parse(string(mode)); err != nil {
		return err
	}
	if !slices.Contains(r.names, check) {
		return ErrUnknownCheck
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.store.SaveMode(ctx, check, mode); err != nil {
		return fmt.Errorf("save check mode: %w", err)
	}
	r.current[check] = mode
	return nil
}

// FileStore keeps the modes in a JSON file, written atomically. An empty
// path keeps them in memory only.
type FileStore struct {
	path string

	mu    sync.Mutex
	saved map[string]Mode
}

func NewFileStore(path string) *FileStore { return &FileStore{path: path, saved: map[string]Mode{}} }

func (s *FileStore) LoadModes(context.Context) (map[string]Mode, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return maps.Clone(s.saved), nil
	}
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]Mode{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read check modes file: %w", err)
	}
	var saved map[string]Mode
	if err := json.Unmarshal(raw, &saved); err != nil {
		return nil, fmt.Errorf("decode check modes file: %w", err)
	}
	if saved == nil {
		saved = map[string]Mode{}
	}
	s.saved = saved
	return maps.Clone(saved), nil
}

func (s *FileStore) SaveMode(_ context.Context, check string, mode Mode) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := maps.Clone(s.saved)
	next[check] = mode
	if s.path != "" {
		if err := jsonfile.Write(s.path, next); err != nil {
			return fmt.Errorf("save check modes file: %w", err)
		}
	}
	s.saved = next
	return nil
}
