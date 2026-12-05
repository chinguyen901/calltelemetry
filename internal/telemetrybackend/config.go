package telemetrybackend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

type blacklistSettings struct {
	File           string `json:"file"`
	PublicFeedURL  string `json:"public_feed_url"`
	RefreshSeconds int    `json:"refresh_seconds"`
}

type rateLimitSettings struct {
	WindowSeconds int `json:"window_seconds"`
	CallerLimit   int `json:"caller_limit"`
	IPLimit       int `json:"ip_limit"`
}

type durationSettings struct {
	MinSeconds float64 `json:"min_seconds"`
	MaxSeconds float64 `json:"max_seconds"`
}

type userAgentSettings struct {
	Patterns []string `json:"patterns"`
}

// Config is the backend's own JSON configuration, loaded with the same
// strict-decode pattern used by internal/parserapi/config.go.
type Config struct {
	ListenAddress string            `json:"listen_address"`
	RedisAddress  string            `json:"redis_address"`
	DashboardURL  string            `json:"dashboard_url"`
	Blacklist     blacklistSettings `json:"blacklist"`
	RateLimit     rateLimitSettings `json:"rate_limit"`
	Duration      durationSettings  `json:"duration"`
	UserAgent     userAgentSettings `json:"user_agent"`
}

// LoadConfig reads and validates the backend configuration at path,
// resolving relative blacklist file paths against the configuration
// file's own directory.
func LoadConfig(path string) (Config, error) {
	var config Config
	file, err := os.Open(path)
	if err != nil {
		return config, fmt.Errorf("open backend configuration: %w", err)
	}
	defer file.Close()
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return config, fmt.Errorf("read backend configuration: %w", err)
	}
	if len(raw) > limit {
		return config, errors.New("backend configuration exceeds 1 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, fmt.Errorf("decode backend configuration: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return config, errors.New("expected one backend configuration object")
	}

	dir := filepath.Dir(path)
	config.Blacklist.File = resolvePath(dir, config.Blacklist.File)

	if config.ListenAddress == "" {
		config.ListenAddress = "127.0.0.1:9070"
	}
	if config.RateLimit.WindowSeconds <= 0 {
		config.RateLimit.WindowSeconds = 60
	}
	if config.RateLimit.CallerLimit <= 0 {
		config.RateLimit.CallerLimit = 10
	}
	if config.RateLimit.IPLimit <= 0 {
		config.RateLimit.IPLimit = 30
	}
	if config.Duration.MinSeconds <= 0 {
		config.Duration.MinSeconds = 1.5
	}
	if config.Blacklist.RefreshSeconds <= 0 {
		config.Blacklist.RefreshSeconds = 3600
	}
	return config, nil
}

func resolvePath(dir, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}
