package telemetrybackend

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadConfigAppliesDefaultsAndResolvesRelativePaths(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backend.config.json")
	if err := os.WriteFile(path, []byte(`{
		"dashboard_url": "http://127.0.0.1:8090/api/dashboard/telemetry",
		"blacklist": {"file": "blacklist.json"}
	}`), 0o644); err != nil {
		t.Fatalf("write config fixture: %v", err)
	}

	config, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if config.ListenAddress != "127.0.0.1:9070" {
		t.Errorf("ListenAddress default = %q", config.ListenAddress)
	}
	if config.RateLimit.WindowSeconds != 60 || config.RateLimit.CallerLimit != 10 || config.RateLimit.IPLimit != 30 {
		t.Errorf("rate limit defaults = %+v", config.RateLimit)
	}
	if config.Duration.MinSeconds != 1.5 {
		t.Errorf("Duration.MinSeconds default = %v", config.Duration.MinSeconds)
	}
	if config.Blacklist.RefreshSeconds != 3600 {
		t.Errorf("Blacklist.RefreshSeconds default = %v", config.Blacklist.RefreshSeconds)
	}
	want := filepath.Join(dir, "blacklist.json")
	if config.Blacklist.File != want {
		t.Errorf("Blacklist.File = %q, want %q (resolved relative to the config file)", config.Blacklist.File, want)
	}
}

func TestLoadConfigRejectsUnknownFields(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "backend.config.json")
	if err := os.WriteFile(path, []byte(`{"unexpected_field": true}`), 0o644); err != nil {
		t.Fatalf("write config fixture: %v", err)
	}
	if _, err := LoadConfig(path); err == nil {
		t.Fatal("expected an error for an unknown configuration field")
	}
}

func writeConfig(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "backend.config.json")
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// F1 settings: the time budget and Via hop limit default sensibly, and
// values that could stall Asterisk or name unknown checks are refused.
func TestLoadConfigChecksAndVia(t *testing.T) {
	config, err := LoadConfig(writeConfig(t, `{}`))
	if err != nil {
		t.Fatal(err)
	}
	if timeouts := config.Timeouts(); timeouts.Budget != DefaultTimeouts.Budget || timeouts.Default != DefaultTimeouts.Default || config.Via.MaxHops != DefaultMaxViaHops {
		t.Fatalf("defaults: %+v, via %d", timeouts, config.Via.MaxHops)
	}
	config, err = LoadConfig(writeConfig(t, `{"checks":{"budget_ms":500,"timeout_ms":100,"timeouts_ms":{"call_rate":400}},"via":{"max_hops":8}}`))
	if err != nil {
		t.Fatal(err)
	}
	if timeouts := config.Timeouts(); timeouts.forCheck(CheckCallRate).Milliseconds() != 400 || timeouts.forCheck(CheckVia).Milliseconds() != 100 || config.Via.MaxHops != 8 {
		t.Fatalf("custom: %+v", timeouts)
	}
	for _, bad := range []string{
		`{"checks":{"budget_ms":5000}}`,
		`{"checks":{"budget_ms":5}}`,
		`{"checks":{"budget_ms":200,"timeout_ms":300}}`,
		`{"checks":{"timeouts_ms":{"no_such_check":10}}}`,
		`{"checks":{"timeouts_ms":{"call_rate":0}}}`,
		`{"via":{"max_hops":-1}}`,
		`{"via":{"max_hops":50}}`,
	} {
		if _, err := LoadConfig(writeConfig(t, bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

// F2 settings: default modes by check name, and a modes file next to the
// configuration unless one is named.
func TestLoadConfigCheckModes(t *testing.T) {
	path := writeConfig(t, `{"checks":{"modes":{"via":"monitor","duration":"off"}}}`)
	config, err := LoadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if config.Checks.Modes["via"] != "monitor" || config.Checks.Modes["duration"] != "off" {
		t.Fatalf("modes = %v", config.Checks.Modes)
	}
	if config.Checks.ModesFile != filepath.Join(filepath.Dir(path), "check-modes.json") {
		t.Fatalf("modes file = %s", config.Checks.ModesFile)
	}
	for _, bad := range []string{
		`{"checks":{"modes":{"no_such_check":"off"}}}`,
		`{"checks":{"modes":{"via":"shadow"}}}`,
	} {
		if _, err := LoadConfig(writeConfig(t, bad)); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}
