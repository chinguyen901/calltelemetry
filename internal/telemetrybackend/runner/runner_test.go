package runner

import (
	"context"
	"io"
	"log/slog"
	"testing"
	"time"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func fixed(name, status string) Check[string] {
	return Check[string]{Name: name, Timeout: time.Second, Run: func(context.Context) Outcome[string] {
		return Outcome[string]{Status: status, Findings: []string{name}}
	}}
}

func sleeping(name string, d time.Duration, timeout time.Duration) Check[string] {
	return Check[string]{Name: name, Timeout: timeout, Run: func(ctx context.Context) Outcome[string] {
		select {
		case <-time.After(d):
			return Outcome[string]{Status: "clear"}
		case <-ctx.Done():
			return Outcome[string]{Status: "unavailable"}
		}
	}}
}

// Outcomes come back in the order the checks were given, whatever order they
// finished in.
func TestRunKeepsCheckOrder(t *testing.T) {
	outcomes := Run(context.Background(), time.Second, quiet, []Check[string]{
		sleeping("slow", 30*time.Millisecond, time.Second), fixed("a", "match"), fixed("b", "clear"),
	})
	if outcomes[0].Status != "clear" || outcomes[1].Status != "match" || outcomes[2].Findings[0] != "b" {
		t.Fatalf("outcomes %+v", outcomes)
	}
}

// Checks run concurrently: three 50 ms checks take about 50 ms, not 150 ms.
func TestRunIsConcurrent(t *testing.T) {
	started := time.Now()
	Run(context.Background(), time.Second, quiet, []Check[string]{
		sleeping("a", 50*time.Millisecond, time.Second),
		sleeping("b", 50*time.Millisecond, time.Second),
		sleeping("c", 50*time.Millisecond, time.Second),
	})
	if elapsed := time.Since(started); elapsed > 120*time.Millisecond {
		t.Fatalf("three 50ms checks took %v", elapsed)
	}
}

// A check past its own timeout is reported as timeout even when it returned
// a status of its own after noticing the cancellation, and does not hold up
// the other checks.
func TestRunPerCheckTimeout(t *testing.T) {
	started := time.Now()
	outcomes := Run(context.Background(), time.Second, quiet, []Check[string]{
		sleeping("stuck", time.Hour, 20*time.Millisecond), fixed("ok", "clear"),
	})
	if outcomes[0].Status != Timeout || outcomes[1].Status != "clear" {
		t.Fatalf("outcomes %+v", outcomes)
	}
	if elapsed := time.Since(started); elapsed > 200*time.Millisecond {
		t.Fatalf("per-check timeout of 20ms took %v", elapsed)
	}
}

// A check that ignores its context entirely is abandoned when the call's
// budget runs out, so the decision is never later than the budget.
func TestRunBudgetAbandonsUncooperativeCheck(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	ignoring := Check[string]{Name: "ignores ctx", Timeout: time.Hour, Run: func(context.Context) Outcome[string] {
		<-release
		return Outcome[string]{Status: "clear"}
	}}
	started := time.Now()
	outcomes := Run(context.Background(), 30*time.Millisecond, quiet, []Check[string]{ignoring, fixed("ok", "match")})
	if outcomes[0].Status != Timeout || outcomes[1].Status != "match" {
		t.Fatalf("outcomes %+v", outcomes)
	}
	if elapsed := time.Since(started); elapsed > 200*time.Millisecond {
		t.Fatalf("budget of 30ms took %v", elapsed)
	}
}

// A panicking check is contained and reported as failed.
func TestRunRecoversPanic(t *testing.T) {
	outcomes := Run(context.Background(), time.Second, quiet, []Check[string]{
		{Name: "boom", Timeout: time.Second, Run: func(context.Context) Outcome[string] { panic("boom") }},
		fixed("ok", "clear"),
	})
	if outcomes[0].Status != Failed || outcomes[0].Findings != nil || outcomes[1].Status != "clear" {
		t.Fatalf("outcomes %+v", outcomes)
	}
}
