package telemetrybackend

// DurationPolicy flags calls whose duration falls outside a configured
// range, e.g. abnormally short calls that hang up before any audio exchange.
type DurationPolicy struct {
	MinSeconds float64
	MaxSeconds float64 // zero means no upper bound
}

// Classify reports whether seconds falls outside the configured range, and
// a human-readable reason when it does.
func (p DurationPolicy) Classify(seconds float64) (string, bool) {
	switch {
	case p.MinSeconds > 0 && seconds < p.MinSeconds:
		return "below_minimum", true
	case p.MaxSeconds > 0 && seconds > p.MaxSeconds:
		return "above_maximum", true
	default:
		return "", false
	}
}
