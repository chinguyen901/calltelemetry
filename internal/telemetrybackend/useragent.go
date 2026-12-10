package telemetrybackend

import "strings"

// DefaultSuspiciousUserAgents lists well-known SIP scanning/war-dialing
// tool signatures, for a believable default without any configuration.
var DefaultSuspiciousUserAgents = []string{
	"friendly-scanner", "sipvicious", "sipcli", "sip-scan", "sipsak", "pplsip", "VaxSIPUserAgent",
}

// UserAgentMatcher reports whether a call's User-Agent header contains one
// of a configured set of substrings (case-insensitive).
type UserAgentMatcher struct {
	patterns []string
}

func NewUserAgentMatcher(extra []string) UserAgentMatcher {
	patterns := make([]string, 0, len(DefaultSuspiciousUserAgents)+len(extra))
	patterns = append(patterns, DefaultSuspiciousUserAgents...)
	patterns = append(patterns, extra...)
	return UserAgentMatcher{patterns: patterns}
}

// Count reports how many suspicious patterns (default + configured) are active.
func (m UserAgentMatcher) Count() int {
	return len(m.patterns)
}

// Match returns the matched pattern and true if userAgent contains any
// configured suspicious substring.
func (m UserAgentMatcher) Match(userAgent string) (string, bool) {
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
