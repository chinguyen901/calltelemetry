package telemetrybackend

import "testing"

func TestUserAgentMatcher(t *testing.T) {
	matcher := NewUserAgentMatcher([]string{"my-custom-scanner"})
	for _, test := range []struct {
		name string
		ua   string
		want bool
	}{
		{"known scanner", "friendly-scanner", true},
		{"mixed case default pattern", "SIPVicious", true},
		{"custom pattern", "My-Custom-Scanner/1.0", true},
		{"clean softphone", "Generic Softphone 2.1", false},
		{"empty", "", false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, got := matcher.Match(test.ua); got != test.want {
				t.Fatalf("Match(%q) = %v, want %v", test.ua, got, test.want)
			}
		})
	}
}
