package useragent

import "strings"

// DefaultSuspicious lists well-known SIP scanning/war-dialing
// tool signatures, for a believable default without any configuration.
var DefaultSuspicious = []string{
	"friendly-scanner", "sipvicious", "sipcli", "sip-scan", "sipsak", "pplsip", "VaxSIPUserAgent",
}

// Matcher reports whether a call's User-Agent header contains one
// of a configured set of substrings (case-insensitive).
type Matcher struct {
	patterns []string
}

func NewMatcher(extra []string) Matcher {
	patterns := make([]string, 0, len(DefaultSuspicious)+len(extra))
	patterns = append(patterns, DefaultSuspicious...)
	patterns = append(patterns, extra...)
	return Matcher{patterns: patterns}
}

// Count reports how many suspicious patterns (default + configured) are active.
func (m Matcher) Count() int {
	return len(m.patterns)
}

// Match returns the matched pattern and true if userAgent contains any
// configured suspicious substring.
func (m Matcher) Match(userAgent string) (string, bool) {
	if userAgent == "" {
		return "", false
	}
	lower := strings.ToLower(userAgent)
	for _, pattern := range m.patterns {
		if pattern != "" && strings.Contains(lower, strings.ToLower(pattern)) {
			return pattern, true
		}
	}
	return "", false
}
