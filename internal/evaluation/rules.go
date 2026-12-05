package evaluation

import (
	"errors"
	"strings"
)

const (
	NumberRule = "number"
	DomainRule = "domain"
	ScoreRule  = "score"
	VerifyRule = "verify"
)

type RuleSpec struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Trigger string `json:"trigger"`
	Enabled bool   `json:"enabled"`
}

type CallRule struct {
	ID       int64 `json:"id"`
	Revision int64 `json:"revision"`
	RuleSpec
}

func (r RuleSpec) Normalize() (RuleSpec, error) {
	r.Pattern = strings.TrimSpace(r.Pattern)
	switch r.Kind {
	case NumberRule:
		prefix, wildcard := strings.CutSuffix(r.Pattern, "*")
		// A prefix can consist of a single country-code digit.
		if !ValidNumber(prefix) && !(wildcard && len(prefix) == 2 && ValidNumber(prefix+"0")) {
			return r, errors.New("Enter an international caller number or a prefix ending in *, such as +1202555*.")
		}
	case DomainRule:
		host, wildcard := strings.CutPrefix(r.Pattern, "*.")
		domain, ok := NormalizeDomain(host)
		if !ok {
			return r, errors.New("Enter a SIP host or a wildcard such as *.example.net.")
		}
		r.Pattern = domain
		if wildcard {
			r.Pattern = "*." + domain
		}
	default:
		return r, errors.New("Choose caller number or SIP domain.")
	}
	if r.Trigger != ScoreRule && r.Trigger != VerifyRule {
		return r, errors.New("Choose a supported rule trigger.")
	}
	return r, nil
}

func (r CallRule) Points() int {
	if r.Kind == NumberRule {
		return 20
	}
	return 15
}

// RuleSet indexes enabled patterns. Build it before publishing a snapshot.
type RuleSet struct {
	numbers map[string]CallRule
	domains map[string]CallRule
}

func (s *RuleSet) Add(rule CallRule) {
	if !rule.Enabled {
		return
	}
	if rule.Kind == NumberRule {
		if s.numbers == nil {
			s.numbers = make(map[string]CallRule)
		}
		s.numbers[rule.Pattern] = rule
	} else {
		if s.domains == nil {
			s.domains = make(map[string]CallRule)
		}
		s.domains[rule.Pattern] = rule
	}
}

// Match returns at most one rule per evidence kind. Verification wins over
// scoring, and exact or more specific patterns win among rules with the same effect.
func (s RuleSet) Match(number string, domains []string) []CallRule {
	var matched []CallRule
	if len(s.numbers) > 0 && ValidNumber(number) {
		best := s.numbers[number]
		for i := len(number); i >= 2 && best.Trigger != VerifyRule; i-- {
			best = strongerRule(best, s.numbers[number[:i]+"*"])
		}
		if best.ID != 0 {
			matched = append(matched, best)
		}
	}

	if len(s.domains) > 0 {
		var best CallRule
		// Check exact matches across the claims before considering subdomain rules.
		for _, claim := range domains {
			if host, ok := NormalizeDomain(claim); ok {
				best = strongerRule(best, s.domains[host])
			}
		}
		if best.Trigger != VerifyRule {
			for _, claim := range domains {
				host, ok := NormalizeDomain(claim)
				if !ok {
					continue
				}
				_, suffix, found := strings.Cut(host, ".")
				for found {
					best = strongerRule(best, s.domains["*."+suffix])
					_, suffix, found = strings.Cut(suffix, ".")
				}
			}
		}
		if best.ID != 0 {
			matched = append(matched, best)
		}
	}
	return matched
}

func strongerRule(best, candidate CallRule) CallRule {
	if candidate.ID != 0 && (best.ID == 0 || candidate.Trigger == VerifyRule && best.Trigger != VerifyRule) {
		return candidate
	}
	if candidate.Trigger == best.Trigger && strings.HasPrefix(candidate.Pattern, "*.") &&
		strings.HasPrefix(best.Pattern, "*.") && len(candidate.Pattern) > len(best.Pattern) {
		return candidate
	}
	return best
}
