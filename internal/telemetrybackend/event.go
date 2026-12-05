// Package telemetrybackend screens Asterisk call metadata against a local
// blacklist, a raw STIR/SHAKEN verstat header, call-rate limits, call
// duration, and User-Agent patterns, then reports the verdict to the
// existing dashboard.
package telemetrybackend

import (
	"errors"
	"net/netip"
	"strings"
	"time"
	"unicode"
)

// StartEvent is reported by the Asterisk AGI bridge when a call begins.
type StartEvent struct {
	CallID     string    `json:"call_id"`
	Trunk      string    `json:"trunk"`
	ObservedAt time.Time `json:"observed_at"`
	Caller     string    `json:"caller"`
	Called     string    `json:"called"`
	SourceIP   string    `json:"source_ip"`
	Transport  string    `json:"transport"`
	UserAgent  string    `json:"user_agent"`
	VerStat    string    `json:"verstat"`
}

func (e StartEvent) Validate() error {
	if !validIdentifier(e.CallID, 256) {
		return errors.New("call_id must be an identifier of 1 to 256 bytes")
	}
	if !validIdentifier(e.Trunk, 128) {
		return errors.New("trunk must be an identifier of 1 to 128 bytes")
	}
	if e.Caller != "" && len(e.Caller) > 64 {
		return errors.New("caller must be at most 64 bytes")
	}
	if e.Called != "" && len(e.Called) > 64 {
		return errors.New("called must be at most 64 bytes")
	}
	if e.SourceIP != "" {
		if _, err := netip.ParseAddr(e.SourceIP); err != nil {
			return errors.New("source_ip must be an IPv4 or IPv6 address")
		}
	}
	if len(e.UserAgent) > 256 || len(e.VerStat) > 256 {
		return errors.New("user_agent and verstat must each be at most 256 bytes")
	}
	return nil
}

// EndEvent is reported by the Asterisk AGI bridge from the hangup extension,
// once the call's duration is known.
type EndEvent struct {
	CallID      string  `json:"call_id"`
	DurationSec float64 `json:"duration_seconds"`
}

func (e EndEvent) Validate() error {
	if !validIdentifier(e.CallID, 256) {
		return errors.New("call_id must be an identifier of 1 to 256 bytes")
	}
	if e.DurationSec < 0 {
		return errors.New("duration_seconds must not be negative")
	}
	return nil
}

func validIdentifier(value string, limit int) bool {
	return len(value) > 0 && len(value) <= limit &&
		strings.IndexFunc(value, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) == -1
}

// AlertLevel summarizes a Verdict for the dashboard.
type AlertLevel string

const (
	LevelLow    AlertLevel = "low"
	LevelMedium AlertLevel = "medium"
	LevelHigh   AlertLevel = "high"
)

// Finding is one check outcome that contributed to a Verdict.
type Finding struct {
	Code   string `json:"code"`
	Detail string `json:"detail,omitempty"`
}

// Verdict is the backend's own record of a call's checks, independent of
// the wire shape it reports to the dashboard.
type Verdict struct {
	CallID     string            `json:"call_id"`
	Trunk      string            `json:"trunk"`
	Caller     string            `json:"caller"`
	Called     string            `json:"called"`
	SourceIP   string            `json:"source_ip"`
	UserAgent  string            `json:"user_agent"`
	VerStat    string            `json:"verstat"`
	AlertLevel AlertLevel        `json:"alert_level"`
	Findings   []Finding         `json:"findings"`
	Checks     map[string]string `json:"checks"`
	DurationS  *float64          `json:"duration_seconds,omitempty"`
	CheckedAt  time.Time         `json:"checked_at"`
}

var severity = map[string]AlertLevel{
	"NUMBER_BLACKLIST_MATCH":    LevelHigh,
	"SOURCE_IP_BLACKLIST_MATCH": LevelHigh,
	"VERSTAT_FAILED":            LevelHigh,
	"VERSTAT_MISSING":           LevelMedium,
	"SUSPICIOUS_USER_AGENT":     LevelMedium,
	"CALLER_RATE_HIGH":          LevelMedium,
	"SOURCE_IP_RATE_HIGH":       LevelMedium,
	"ABNORMAL_DURATION":         LevelMedium,
}

// classify picks the highest alert level among the given findings, defaulting to low.
func classify(findings []Finding) AlertLevel {
	level := LevelLow
	for _, finding := range findings {
		if found, ok := severity[finding.Code]; ok && rank(found) > rank(level) {
			level = found
		}
	}
	return level
}

func rank(level AlertLevel) int {
	switch level {
	case LevelHigh:
		return 2
	case LevelMedium:
		return 1
	default:
		return 0
	}
}

func raiseLevel(current AlertLevel, findings []Finding) AlertLevel {
	candidate := classify(findings)
	if rank(candidate) > rank(current) {
		return candidate
	}
	return current
}

// DashboardEvent is the exact wire shape the dashboard's ingest endpoint accepts.
type DashboardEvent struct {
	Caller    string             `json:"caller"`
	Called    string             `json:"called"`
	Analytics DashboardAnalytics `json:"analytics"`
}

type DashboardAnalytics struct {
	AlertLvl string         `json:"alert_lvl"`
	Details  map[string]any `json:"details"`
}

func toDashboardEvent(v Verdict) DashboardEvent {
	details := map[string]any{
		"call_id":    v.CallID,
		"trunk":      v.Trunk,
		"source_ip":  v.SourceIP,
		"user_agent": v.UserAgent,
		"verstat":    v.VerStat,
		"checks":     v.Checks,
		"findings":   v.Findings,
		"checked_at": v.CheckedAt,
	}
	if v.DurationS != nil {
		details["duration_seconds"] = *v.DurationS
	}
	return DashboardEvent{
		Caller: v.Caller, Called: v.Called,
		Analytics: DashboardAnalytics{AlertLvl: string(v.AlertLevel), Details: details},
	}
}
