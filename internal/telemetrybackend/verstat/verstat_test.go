package verstat

import "testing"

func TestClassifyVerStat(t *testing.T) {
	for _, test := range []struct {
		name string
		raw  string
		want Result
	}{
		{"empty is missing", "", Missing},
		{"bare token", "TN-Validation-Passed", Passed},
		{"param form", `;verstat=TN-Validation-Failed`, Failed},
		{"quoted param", `verstat="no-validation"`, NoValidation},
		{"case insensitive", "tn-validation-passed", Passed},
		{"unknown value treated as no validation", "something-else", NoValidation},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := Classify(test.raw); got != test.want {
				t.Fatalf("Classify(%q) = %q, want %q", test.raw, got, test.want)
			}
		})
	}
}
