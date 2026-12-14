package modes

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

var names = []string{"number_blacklist", "via", "duration"}

func TestRegistryDefaultsAndOverrides(t *testing.T) {
	ctx := context.Background()
	store := NewFileStore("")
	registry, err := NewRegistry(ctx, names, map[string]Mode{"via": Monitor}, store)
	if err != nil {
		t.Fatal(err)
	}
	if registry.Mode("number_blacklist") != Enforce || registry.Mode("via") != Monitor {
		t.Fatalf("defaults not applied: %+v", registry.States())
	}
	if registry.Mode("not_a_check") != Enforce {
		t.Fatal("unknown checks must be enforced")
	}
	if err := registry.Set(ctx, "duration", Off); err != nil {
		t.Fatal(err)
	}
	states := registry.States()
	if len(states) != 3 || states[2] != (State{Check: "duration", Mode: Off, Default: Enforce}) {
		t.Fatalf("states = %+v", states)
	}
	if err := registry.Set(ctx, "nope", Off); !errors.Is(err, ErrUnknownCheck) {
		t.Fatalf("unknown check: %v", err)
	}
	if err := registry.Set(ctx, "via", "loud"); err == nil {
		t.Fatal("an invalid mode must be rejected")
	}
	var nilRegistry *Registry
	if nilRegistry.Mode("via") != Enforce || nilRegistry.States() != nil {
		t.Fatal("a nil registry enforces every check")
	}
}

type failingStore struct{ *FileStore }

func (failingStore) SaveMode(context.Context, string, Mode) error { return errors.New("disk full") }

func TestRegistryKeepsModeWhenSaveFails(t *testing.T) {
	ctx := context.Background()
	registry, err := NewRegistry(ctx, names, nil, failingStore{NewFileStore("")})
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Set(ctx, "via", Off); err == nil {
		t.Fatal("a failed save must be reported")
	}
	if registry.Mode("via") != Enforce {
		t.Fatal("a mode that was not saved must not apply")
	}
}

func TestFileStoreSurvivesRestart(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "nested", "check-modes.json")
	registry, err := NewRegistry(ctx, names, nil, NewFileStore(path))
	if err != nil {
		t.Fatal(err)
	}
	if err := registry.Set(ctx, "via", Monitor); err != nil {
		t.Fatal(err)
	}
	if err := registry.Set(ctx, "duration", Off); err != nil {
		t.Fatal(err)
	}
	// A restart with a different configured default still uses the saved
	// operator choice; a saved mode for a removed check is ignored.
	if err := os.WriteFile(path, []byte(`{"via":"monitor","duration":"off","removed_check":"off","number_blacklist":"bogus"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	restarted, err := NewRegistry(ctx, names, map[string]Mode{"via": Off}, NewFileStore(path))
	if err != nil {
		t.Fatal(err)
	}
	if restarted.Mode("via") != Monitor || restarted.Mode("duration") != Off || restarted.Mode("number_blacklist") != Enforce {
		t.Fatalf("after restart: %+v", restarted.States())
	}
	if err := os.WriteFile(path, []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewRegistry(ctx, names, nil, NewFileStore(path)); err == nil {
		t.Fatal("a corrupt file must stop the start-up")
	}
}

func TestParse(t *testing.T) {
	for _, value := range []string{"off", "monitor", "enforce"} {
		if mode, err := Parse(value); err != nil || string(mode) != value {
			t.Fatalf("Parse(%q) = %q, %v", value, mode, err)
		}
	}
	for _, value := range []string{"", "Off", "shadow"} {
		if _, err := Parse(value); err == nil {
			t.Fatalf("Parse(%q) should fail", value)
		}
	}
}
