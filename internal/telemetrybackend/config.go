package telemetrybackend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"calltelemetry/internal/telemetrybackend/lists"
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

type instanceFraudSettings struct {
	WindowSeconds       int `json:"window_seconds"`
	DistinctCallerLimit int `json:"distinct_caller_limit"`
}

type scoringSettings struct {
	VerifyAt  int `json:"verify_at"`
	WarningAt int `json:"warning_at"`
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
	ListenAddress string `json:"listen_address"`
	RedisAddress  string `json:"redis_address"`
	DashboardURL  string `json:"dashboard_url"`
	// Tenant scopes this backend's rows when it shares a PostgreSQL database.
	Tenant string `json:"tenant"`
	// DefaultCountryCode, such as "84", lets numbers in national format match
	// their international form. Empty disables that conversion.
	DefaultCountryCode string `json:"default_country_code"`
	// AdditionalReportURLs receive the exact same verdict JSON as
	// DashboardURL, fanned out independently — e.g. a partner fraud service
	// like ScamGuard that wants its own copy of every call verdict.
	AdditionalReportURLs []string              `json:"additional_report_urls"`
	Blacklist            blacklistSettings     `json:"blacklist"`
	RateLimit            rateLimitSettings     `json:"rate_limit"`
	InstanceFraud        instanceFraudSettings `json:"instance_fraud"`
	Scoring              scoringSettings       `json:"scoring"`
	Duration             durationSettings      `json:"duration"`
	UserAgent            userAgentSettings     `json:"user_agent"`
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
	if config.Tenant == "" {
		config.Tenant = "asterisk"
	}
	if !validIdentifier(config.Tenant, 128) {
		return config, errors.New("tenant must be an identifier of 1 to 128 bytes")
	}
	if code := config.DefaultCountryCode; code != "" && !lists.ValidCountryCode(code) {
		return config, errors.New("default_country_code must be 1 to 3 digits, such as 84")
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
	if config.InstanceFraud.WindowSeconds <= 0 {
		config.InstanceFraud.WindowSeconds = 60
	}
	if config.InstanceFraud.DistinctCallerLimit <= 0 {
		config.InstanceFraud.DistinctCallerLimit = 3
	}
	if config.Scoring.VerifyAt <= 0 {
		config.Scoring.VerifyAt = 30
	}
	if config.Scoring.WarningAt <= 0 {
		config.Scoring.WarningAt = 70
	}
	if config.Duration.MinSeconds <= 0 {
		config.Duration.MinSeconds = 1.5
	}
	if config.Blacklist.RefreshSeconds <= 0 {
		config.Blacklist.RefreshSeconds = 3600
	}
	return config, nil
}

// ConfigSummary is a read-only view of the backend's actual running
// thresholds, for the dashboard's "Features & rules" page — there is no
// trunk/rule engine here, just the fixed checks this demo always runs plus
// their configured limits.
type ConfigSummary struct {
	RateLimit struct {
		WindowSeconds int `json:"window_seconds"`
		CallerLimit   int `json:"caller_limit"`
		IPLimit       int `json:"ip_limit"`
	} `json:"rate_limit"`
	InstanceFraud struct {
		WindowSeconds       int `json:"window_seconds"`
		DistinctCallerLimit int `json:"distinct_caller_limit"`
	} `json:"instance_fraud"`
	Scoring struct {
		VerifyAt  int `json:"verify_at"`
		WarningAt int `json:"warning_at"`
	} `json:"scoring"`
	Duration struct {
		MinSeconds float64 `json:"min_seconds"`
		MaxSeconds float64 `json:"max_seconds"`
	} `json:"duration"`
	UserAgentPatternCount     int `json:"user_agent_pattern_count"`
	BlacklistFeedNetworkCount int `json:"blacklist_feed_network_count"`
}

func resolvePath(dir, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}
