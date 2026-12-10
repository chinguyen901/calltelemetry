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

// ExtractVerStatParam pulls a `verstat=` parameter out of a raw header value
// such as `Caller <sip:...>;tag=1-1-1;verstat=TN-Validation-Passed`, the
// shape some carriers attach it to the From or P-Asserted-Identity header in
// rather than sending a dedicated header. Returns "" if the header carries
// no verstat parameter at all, so callers can tell "not present" apart from
// an empty value (ClassifyVerStat treats both as VerStatMissing, but a
// caller choosing between header sources needs the distinction).
func ExtractVerStatParam(header string) string {
	idx := strings.Index(strings.ToLower(header), "verstat=")
	if idx == -1 {
		return ""
	}
	rest := header[idx+len("verstat="):]
	if end := strings.IndexByte(rest, ';'); end != -1 {
		rest = rest[:end]
	}
	return strings.Trim(strings.TrimSpace(rest), `"`)
}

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
