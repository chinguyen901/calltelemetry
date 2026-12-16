package ratelimit

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"

	"calltelemetry/internal/telemetrybackend/modes"
)

// Fields of a call that a rule can count by. A rule counts calls (or, with
// Distinct, distinct values of a second field) that share one value of its
// Dimension within a sliding window.
const (
	FieldCaller      = "caller"
	FieldCalled      = "called"
	FieldSourceIP    = "source_ip"
	FieldSipInstance = "sip_instance"
	FieldUserAgent   = "user_agent"
)

// Dimensions lists the fields a rule can group by, and DistinctFields the
// ones it can count distinct values of.
var (
	Dimensions     = []string{FieldCaller, FieldCalled, FieldSourceIP, FieldSipInstance, FieldUserAgent}
	DistinctFields = []string{FieldCaller, FieldCalled, FieldSourceIP}
)

// MaxRules bounds a rule list, which is evaluated on every call.
const MaxRules = 32

const maxWindowSeconds = 86_400

// Rule flags a call when more than Threshold calls (or distinct values of
// Distinct) shared its Dimension value in the last WindowSeconds, this call
// included. The finding carries Code and Points.
type Rule struct {
	Code          string     `json:"code"`
	Name          string     `json:"name"`
	Dimension     string     `json:"dimension"`
	Distinct      string     `json:"distinct,omitempty"`
	WindowSeconds int        `json:"window_seconds"`
	Threshold     int        `json:"threshold"`
	Points        int        `json:"points"`
	Mode          modes.Mode `json:"mode"`
}

var codePattern = regexp.MustCompile(`^[A-Z][A-Z0-9_]{2,47}$`)

// ValidationError is a rule list that cannot be used; its message says why.
type ValidationError struct{ message string }

func (e ValidationError) Error() string { return e.message }

func invalid(format string, args ...any) error {
	return ValidationError{message: fmt.Sprintf(format, args...)}
}

// Normalize fills the defaults a rule may leave out: an enforced mode and a
// name derived from what it counts.
func (r Rule) Normalize() Rule {
	r.Code = strings.TrimSpace(r.Code)
	r.Name = strings.TrimSpace(r.Name)
	if r.Mode == "" {
		r.Mode = modes.Enforce
	}
	if r.Name == "" {
		r.Name = r.Describe()
	}
	return r
}

// Describe says what the rule counts, such as "distinct callers per source IP".
func (r Rule) Describe() string {
	if r.Distinct == "" {
		return "calls per " + fieldLabel(r.Dimension)
	}
	return "distinct " + fieldLabel(r.Distinct) + "s per " + fieldLabel(r.Dimension)
}

func fieldLabel(field string) string {
	switch field {
	case FieldCaller:
		return "caller"
	case FieldCalled:
		return "called number"
	case FieldSourceIP:
		return "source IP"
	case FieldSipInstance:
		return "device"
	case FieldUserAgent:
		return "User-Agent"
	}
	return field
}

func (r Rule) validate() error {
	if !codePattern.MatchString(r.Code) {
		return invalid("code %q must be 3 to 48 capital letters, digits or underscores, starting with a letter", r.Code)
	}
	if len(r.Name) > 80 {
		return invalid("%s: name must be at most 80 characters", r.Code)
	}
	if !slices.Contains(Dimensions, r.Dimension) {
		return invalid("%s: dimension must be one of %s", r.Code, strings.Join(Dimensions, ", "))
	}
	if r.Distinct != "" && !slices.Contains(DistinctFields, r.Distinct) {
		return invalid("%s: distinct must be empty or one of %s", r.Code, strings.Join(DistinctFields, ", "))
	}
	if r.Distinct == r.Dimension {
		return invalid("%s: distinct must differ from dimension", r.Code)
	}
	if r.WindowSeconds < 1 || r.WindowSeconds > maxWindowSeconds {
		return invalid("%s: window_seconds must be between 1 and %d", r.Code, maxWindowSeconds)
	}
	if r.Threshold < 1 || r.Threshold > 1_000_000 {
		return invalid("%s: threshold must be between 1 and 1000000", r.Code)
	}
	if r.Points < 0 || r.Points > 100 {
		return invalid("%s: points must be between 0 and 100", r.Code)
	}
	if _, err := modes.Parse(string(r.Mode)); err != nil {
		return invalid("%s: %v", r.Code, err)
	}
	return nil
}

// Validate normalizes and checks a rule list. reserved reports codes that
// other checks already use, which a rule must not reuse; it may be nil.
func Validate(rules []Rule, reserved func(code string) bool) ([]Rule, error) {
	if len(rules) > MaxRules {
		return nil, invalid("at most %d rules", MaxRules)
	}
	normalized := make([]Rule, 0, len(rules))
	seen := map[string]bool{}
	for _, rule := range rules {
		rule = rule.Normalize()
		if err := rule.validate(); err != nil {
			return nil, err
		}
		if seen[rule.Code] {
			return nil, invalid("code %s is used by more than one rule", rule.Code)
		}
		if reserved != nil && reserved(rule.Code) {
			return nil, invalid("code %s already belongs to another check", rule.Code)
		}
		seen[rule.Code] = true
		normalized = append(normalized, rule)
	}
	return normalized, nil
}

// LegacyRules are the three rules the fixed checks used to apply, built from
// the rate_limit and instance_fraud settings, with their original codes and
// points, so a configuration from before rate rules behaves as it did.
func LegacyRules(windowSeconds, callerLimit, ipLimit, instanceWindowSeconds, distinctCallerLimit int) []Rule {
	return []Rule{
		{Code: "CALLER_RATE_HIGH", Name: "Calls from one number", Dimension: FieldCaller,
			WindowSeconds: windowSeconds, Threshold: callerLimit, Points: 20, Mode: modes.Enforce},
		{Code: "SOURCE_IP_RATE_HIGH", Name: "Calls from one source IP", Dimension: FieldSourceIP,
			WindowSeconds: windowSeconds, Threshold: ipLimit, Points: 20, Mode: modes.Enforce},
		{Code: "INSTANCE_MULTIPLE_CALLERS", Name: "Numbers used by one device", Dimension: FieldSipInstance,
			Distinct: FieldCaller, WindowSeconds: instanceWindowSeconds, Threshold: distinctCallerLimit, Points: 25, Mode: modes.Enforce},
	}
}

var errUnavailable = errors.New("rate counter is unavailable")
