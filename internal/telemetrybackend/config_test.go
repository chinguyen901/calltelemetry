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
