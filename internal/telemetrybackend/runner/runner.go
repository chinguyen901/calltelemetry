// Package runner runs a call's checks concurrently, each under its own
// timeout, and collects whatever finished before the call's overall budget
// ran out. It mirrors internal/evaluation's Runner for the SBC pipeline,
// simplified to one call at a time: a slow, stuck or panicking check degrades
// to a "timeout" or "failed" status instead of delaying the decision Asterisk
// is waiting for.
package runner

import (
	"context"
	"log/slog"
	"time"
)

// Statuses a check can end with besides its own (match, clear, ...).
const (
	Timeout = "timeout"
	Failed  = "failed"
)

// Outcome is one check's result. F is the caller's finding type.
type Outcome[F any] struct {
	Status   string
	Findings []F
}

// Check is one named unit of work. Run must honor ctx: it is cancelled when
// the check's timeout or the call's budget expires.
type Check[F any] struct {
	Name    string
	Timeout time.Duration
	Run     func(context.Context) Outcome[F]
}

type completed[F any] struct {
	index   int
	outcome Outcome[F]
}

// Run starts every check at once and returns one outcome per check, in the
// order given. It returns as soon as every check finished, or when budget
// elapses (or ctx ends), whichever comes first; a check still running then
// is reported as Timeout and its eventual result is discarded.
func Run[F any](ctx context.Context, budget time.Duration, logger *slog.Logger, checks []Check[F]) []Outcome[F] {
	ctx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()
	// Buffered so that a check finishing after the budget never blocks.
	results := make(chan completed[F], len(checks))
	for index, check := range checks {
		go func() {
			checkCtx, cancelCheck := context.WithTimeout(ctx, check.Timeout)
			defer cancelCheck()
			outcome := Outcome[F]{Status: Failed}
			defer func() {
				if recovered := recover(); recovered != nil {
					logger.Error("check panicked", "check", check.Name, "panic", recovered)
					outcome = Outcome[F]{Status: Failed}
				} else if checkCtx.Err() != nil {
					// The check returned, but only because its time ran out:
					// whatever it reported is not a real answer.
					outcome = Outcome[F]{Status: Timeout}
				}
				results <- completed[F]{index, outcome}
			}()
			outcome = check.Run(checkCtx)
		}()
	}

	outcomes := make([]Outcome[F], len(checks))
	done := make([]bool, len(checks))
	for range checks {
		select {
		case result := <-results:
			outcomes[result.index], done[result.index] = result.outcome, true
		case <-ctx.Done():
			for index, check := range checks {
				if !done[index] {
					outcomes[index] = Outcome[F]{Status: Timeout}
					logger.Warn("check did not finish within the call budget", "check", check.Name)
				}
			}
			return outcomes
		}
	}
	for index, outcome := range outcomes {
		if outcome.Status == Timeout {
			logger.Warn("check timed out", "check", checks[index].Name)
		}
	}
	return outcomes
}
