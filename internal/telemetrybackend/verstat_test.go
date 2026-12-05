package telemetrybackend

import "testing"

func TestClassifyVerStat(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  string
		want VerStatResult
	}{
		{"empty is missing", "", VerStatMissing},
		{"bare token", "TN-Validation-Passed", VerStatPassed},
		{"param form", `;verstat=TN-Validation-Failed`, VerStatFailed},
		{"quoted param", `verstat="no-validation"`, VerStatNoValidation},
		{"case insensitive", "tn-validation-passed", VerStatPassed},
		{"unknown value treated as no validation", "something-else", VerStatNoValidation},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := ClassifyVerStat(test.raw); got != test.want {
				t.Fatalf("ClassifyVerStat(%q) = %q, want %q", test.raw, got, test.want)
			}
		})
	}
}
