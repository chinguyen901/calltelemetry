package telemetrybackend

import "testing"

func TestDurationPolicyClassify(t *testing.T) {
	policy := DurationPolicy{MinSeconds: 1.5, MaxSeconds: 3600}
	for _, test := range []struct {
		name        string
		seconds     float64
		wantAbnorml bool
	}{
		{"too short", 0.3, true},
		{"normal", 120, false},
		{"too long", 4000, true},
		{"exactly at minimum is fine", 1.5, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, abnormal := policy.Classify(test.seconds); abnormal != test.wantAbnorml {
				t.Fatalf("Classify(%v) abnormal = %v, want %v", test.seconds, abnormal, test.wantAbnorml)
			}
		})
	}

	t.Run("zero max means unbounded", func(t *testing.T) {
		unbounded := DurationPolicy{MinSeconds: 1.5}
		if _, abnormal := unbounded.Classify(1_000_000); abnormal {
			t.Fatalf("expected no maximum to apply when MaxSeconds is zero")
		}
	})
}
