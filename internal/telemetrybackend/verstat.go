package telemetrybackend

import "strings"

// VerStatResult classifies a raw verstat value read off a SIP header. This
// is deliberately a string read, not a cryptographic STIR/SHAKEN
// verification — see internal/shaken for the full verifier.
type VerStatResult string

const (
	VerStatPassed       VerStatResult = "passed"
	VerStatFailed       VerStatResult = "failed"
	VerStatNoValidation VerStatResult = "no_validation"
	VerStatMissing      VerStatResult = "missing"
)

// ClassifyVerStat reads the verstat token out of a header value such as
// "TN-Validation-Passed", ";verstat=TN-Validation-Failed", or a bare
// "passed"/"failed"/"no-validation".
func ClassifyVerStat(raw string) VerStatResult {
	value := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(value, "verstat="); idx != -1 {
		value = value[idx+len("verstat="):]
	}
	value = strings.Trim(value, `"`)
	switch {
	case value == "":
		return VerStatMissing
	case strings.Contains(value, "tn-validation-passed"), value == "passed":
		return VerStatPassed
	case strings.Contains(value, "tn-validation-failed"), value == "failed":
		return VerStatFailed
	case strings.Contains(value, "no-tn-validation"), strings.Contains(value, "no-validation"):
		return VerStatNoValidation
	default:
		return VerStatNoValidation
	}
}
