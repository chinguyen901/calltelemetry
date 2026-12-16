package ratelimit

import (
	"context"
	"errors"
	"fmt"
	"os"
	"slices"
	"sync"

	"calltelemetry/internal/telemetrybackend/jsonfile"
)

// Store keeps the rule list an operator saved. Until one is saved, the
// configured defaults apply.
type Store interface {
	// LoadRules returns the saved list, and saved=false when there is none.
	LoadRules(ctx context.Context) (rules []Rule, saved bool, err error)
	SaveRules(ctx context.Context, rules []Rule) error
	// ResetRules forgets the saved list, so the defaults apply again.
	ResetRules(ctx context.Context) error
}

// RuleSet is the rate rules in effect: the configured defaults, or the list
// an operator saved, which replaces them whole.
type RuleSet struct {
	defaults []Rule
	store    Store
	reserved func(string) bool

	mu      sync.RWMutex // guards current and saved, and serializes changes
	current []Rule
	saved   bool
}

// NewRuleSet loads the saved list, if any, over the defaults. A saved list
// that is no longer valid stops the start-up rather than being dropped.
func NewRuleSet(ctx context.Context, defaults []Rule, store Store, reserved func(string) bool) (*RuleSet, error) {
	defaults, err := Validate(defaults, reserved)
	if err != nil {
		return nil, fmt.Errorf("default rate rules: %w", err)
	}
	set := &RuleSet{defaults: defaults, store: store, reserved: reserved, current: defaults}
	rules, saved, err := store.LoadRules(ctx)
	if err != nil {
		return nil, fmt.Errorf("load rate rules: %w", err)
	}
	if saved {
		if rules, err = Validate(rules, reserved); err != nil {
			return nil, fmt.Errorf("saved rate rules: %w", err)
		}
		set.current, set.saved = rules, true
	}
	return set, nil
}

// Rules returns the rules in effect and whether they are an operator's
// saved list rather than the defaults.
func (s *RuleSet) Rules() (rules []Rule, saved bool) {
	if s == nil {
		return nil, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return slices.Clone(s.current), s.saved
}

// Defaults returns the configured rules.
func (s *RuleSet) Defaults() []Rule {
	if s == nil {
		return nil
	}
	return slices.Clone(s.defaults)
}

// Replace validates and saves a new list, then applies it. A ValidationError
// or a failed save changes nothing.
func (s *RuleSet) Replace(ctx context.Context, rules []Rule) ([]Rule, error) {
	rules, err := Validate(rules, s.reserved)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.store.SaveRules(ctx, rules); err != nil {
		return nil, fmt.Errorf("save rate rules: %w", err)
	}
	s.current, s.saved = rules, true
	return slices.Clone(rules), nil
}

// Reset forgets the saved list and goes back to the defaults.
func (s *RuleSet) Reset(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.store.ResetRules(ctx); err != nil {
		return fmt.Errorf("reset rate rules: %w", err)
	}
	s.current, s.saved = s.defaults, false
	return nil
}

// FileStore keeps a saved rule list in a JSON file; no file means none was
// saved. An empty path keeps it in memory only.
type FileStore struct {
	path string

	mu    sync.Mutex
	rules []Rule
	saved bool
}

func NewFileStore(path string) *FileStore { return &FileStore{path: path} }

type savedRules struct {
	Rules []Rule `json:"rules"`
}

func (s *FileStore) LoadRules(context.Context) ([]Rule, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		return slices.Clone(s.rules), s.saved, nil
	}
	var file savedRules
	found, err := jsonfile.Read(s.path, &file)
	if err != nil {
		return nil, false, err
	}
	if !found {
		return nil, false, nil
	}
	if file.Rules == nil {
		file.Rules = []Rule{}
	}
	return file.Rules, true, nil
}

func (s *FileStore) SaveRules(_ context.Context, rules []Rule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		if err := jsonfile.Write(s.path, savedRules{Rules: rules}); err != nil {
			return err
		}
	}
	s.rules, s.saved = slices.Clone(rules), true
	return nil
}

func (s *FileStore) ResetRules(context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove rate rules file: %w", err)
		}
	}
	s.rules, s.saved = nil, false
	return nil
}
