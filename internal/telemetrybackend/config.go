package telemetrybackend

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"time"

	"calltelemetry/internal/telemetrybackend/lists"
	"calltelemetry/internal/telemetrybackend/modes"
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

// checkSettings bounds the start-of-call checks, in milliseconds. The AGI
// bridge waits at most 2 s for the backend, so the budget stays well below.
type checkSettings struct {
	BudgetMS  int `json:"budget_ms"`
	TimeoutMS int `json:"timeout_ms"`
	// TimeoutsMS overrides TimeoutMS for single checks, by check name.
	TimeoutsMS map[string]int `json:"timeouts_ms"`
	// Modes sets the default off/monitor/enforce mode, by check name; checks
	// left out are enforced. Operators can override a default at run time.
	Modes map[string]modes.Mode `json:"modes"`
	// ModesFile keeps those overrides when PostgreSQL is not configured. A
	// relative path is resolved against the configuration file's directory.
	ModesFile string `json:"modes_file"`
}

type viaSettings struct {
	MaxHops int `json:"max_hops"`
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
	Checks               checkSettings         `json:"checks"`
	Via                  viaSettings           `json:"via"`
}

const maxCheckBudget = 1500 * time.Millisecond

// Timeouts converts the checks section into the engine's Timeouts.
func (c Config) Timeouts() Timeouts {
	timeouts := Timeouts{
		Budget:  time.Duration(c.Checks.BudgetMS) * time.Millisecond,
		Default: time.Duration(c.Checks.TimeoutMS) * time.Millisecond,
	}
	for name, ms := range c.Checks.TimeoutsMS {
		if timeouts.PerCheck == nil {
			timeouts.PerCheck = map[string]time.Duration{}
		}
		timeouts.PerCheck[name] = time.Duration(ms) * time.Millisecond
	}
	return timeouts
}

func (c *Config) validateChecks() error {
	if c.Checks.BudgetMS == 0 {
		c.Checks.BudgetMS = int(DefaultTimeouts.Budget / time.Millisecond)
	}
	if c.Checks.TimeoutMS == 0 {
		c.Checks.TimeoutMS = min(int(DefaultTimeouts.Default/time.Millisecond), c.Checks.BudgetMS)
	}
	budget := time.Duration(c.Checks.BudgetMS) * time.Millisecond
	if budget < 10*time.Millisecond || budget > maxCheckBudget {
		return fmt.Errorf("checks.budget_ms must be between 10 and %d", maxCheckBudget.Milliseconds())
	}
	if c.Checks.TimeoutMS < 1 || c.Checks.TimeoutMS > c.Checks.BudgetMS {
		return errors.New("checks.timeout_ms must be between 1 and checks.budget_ms")
	}
	for name, ms := range c.Checks.TimeoutsMS {
		if !slices.Contains(CheckNames, name) {
			return fmt.Errorf("checks.timeouts_ms: unknown check %q", name)
		}
		if ms < 1 || ms > c.Checks.BudgetMS {
			return fmt.Errorf("checks.timeouts_ms.%s must be between 1 and checks.budget_ms", name)
		}
	}
	for name, mode := range c.Checks.Modes {
		if !slices.Contains(ModeCheckNames, name) {
			return fmt.Errorf("checks.modes: unknown check %q", name)
		}
		if _, err := modes.Parse(string(mode)); err != nil {
			return fmt.Errorf("checks.modes.%s: %w", name, err)
		}
	}
	if c.Via.MaxHops == 0 {
		c.Via.MaxHops = DefaultMaxViaHops
	}
	if c.Via.MaxHops < 1 || c.Via.MaxHops > 20 {
		return errors.New("via.max_hops must be between 1 and 20")
	}
	return nil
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
	if config.Checks.ModesFile == "" {
		config.Checks.ModesFile = "check-modes.json"
	}
	config.Checks.ModesFile = resolvePath(dir, config.Checks.ModesFile)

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
	if err := config.validateChecks(); err != nil {
		return config, err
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
	Via                       struct {
		MaxHops int `json:"max_hops"`
	} `json:"via"`
	Checks struct {
		BudgetMS   int            `json:"budget_ms"`
		TimeoutMS  int            `json:"timeout_ms"`
		Names      []string       `json:"names"`
		TimeoutsMS map[string]int `json:"timeouts_ms,omitempty"`
	} `json:"checks"`
}

func resolvePath(dir, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}
