package evaluation

import (
	"context"
	"log/slog"
	"sync"
	"time"
)

type CheckStatus string

const (
	Match         CheckStatus = "match"
	Clear         CheckStatus = "clear"
	NotApplicable CheckStatus = "not_applicable"
	Timeout       CheckStatus = "timeout"
	Unavailable   CheckStatus = "unavailable"
)

const PeerUnauthorized = "PEER_UNAUTHORIZED"

type Finding struct {
	Code                 string `json:"code"`
	Source               string `json:"source,omitempty"`
	Points               int    `json:"points,omitempty"`
	Group                string `json:"-"`
	RequiresVerification bool   `json:"-"`
}

type CheckResult struct {
	Status   CheckStatus
	Findings []Finding
	Identity *IdentitySummary
	Velocity *VelocityCounts
}

func StatusResult(status CheckStatus, code string) CheckResult {
	return CheckResult{Status: status, Findings: []Finding{{Code: code}}}
}

type CheckInput struct {
	Observation    Request
	Scope          Scope
	Policy         *Policy
	Intelligence   *Intelligence
	TransactionKey string
}

type Detector interface {
	Evaluate(context.Context, CheckInput) CheckResult
}

type DetectorConfig struct {
	Detector    Detector
	Concurrency int
	Timeout     time.Duration
}

type worker struct {
	detector Detector
	slots    chan struct{}
	timeout  time.Duration
}

type Runner struct {
	registry map[Operation]worker
	logger   *slog.Logger
}

func NewRunner(config map[Operation]DetectorConfig, logger *slog.Logger) *Runner {
	registry := make(map[Operation]worker, len(config))
	for name, entry := range config {
		registry[name] = worker{
			detector: entry.Detector,
			slots:    make(chan struct{}, entry.Concurrency),
			timeout:  entry.Timeout,
		}
	}
	return &Runner{registry: registry, logger: logger}
}

type completedCheck struct {
	name       Operation
	result     CheckResult
	finishedAt time.Time
}

func (r *Runner) Evaluate(ctx context.Context, input CheckInput) Response {
	checks := selectedChecks(input)
	results := make(chan completedCheck, len(checks))
	for _, check := range checks {
		r.dispatch(ctx, input, check, results)
	}

	collected := make(map[Operation]CheckResult, len(checks))
	collectUntil, hasDeadline := ctx.Deadline()
	record := func(result completedCheck) {
		if !hasDeadline || !result.finishedAt.After(collectUntil) {
			collected[result.name] = result.result
		}
	}
collect:
	for range checks {
		select {
		case result := <-results:
			record(result)
		case <-ctx.Done():
			// Include results that had already finished by the collection cutoff.
			for range len(results) {
				record(<-results)
			}
			break collect
		}
	}
	for _, check := range checks {
		if _, ok := collected[check]; !ok {
			collected[check] = StatusResult(Timeout, "CHECK_TIMEOUT")
		}
	}
	return responseFor(input, checks, collected)
}

func selectedChecks(input CheckInput) []Operation {
	if input.Observation.Function != Admission {
		return []Operation{input.Observation.Function}
	}
	checks := []Operation{PeerAuthorization, Reputation}
	if input.Policy.Velocity != nil {
		checks = append(checks, Velocity)
	}
	if input.Policy.Identity != nil {
		checks = append(checks, Identity)
	}
	return checks
}

func (r *Runner) dispatch(ctx context.Context, input CheckInput, name Operation, results chan<- completedCheck) {
	entry, configured := r.registry[name]
	if !configured {
		results <- completedCheck{name, StatusResult(Unavailable, "CHECK_UNAVAILABLE"), time.Now()}
		return
	}
	select {
	case entry.slots <- struct{}{}:
	default:
		results <- completedCheck{name, StatusResult(Unavailable, "CHECK_SATURATED"), time.Now()}
		return
	}

	checkCtx, cancel := context.WithTimeout(ctx, entry.timeout)
	deadline, _ := checkCtx.Deadline()
	var once sync.Once
	publish := func(result CheckResult, finishedAt time.Time) {
		once.Do(func() { results <- completedCheck{name, result, finishedAt} })
	}
	stopTimer := context.AfterFunc(checkCtx, func() {
		publish(StatusResult(Timeout, "CHECK_TIMEOUT"), minTime(time.Now(), deadline))
	})
	go func() {
		defer func() { <-entry.slots }()
		defer cancel()
		defer stopTimer()
		result := StatusResult(Unavailable, "CHECK_UNAVAILABLE")
		defer func() {
			if recover() != nil {
				r.logger.Error("detector panicked", "detector", name)
				result = StatusResult(Unavailable, "CHECK_FAILED")
			}
			finishedAt := time.Now()
			if !finishedAt.Before(deadline) {
				result = StatusResult(Timeout, "CHECK_TIMEOUT")
				finishedAt = deadline
			}
			publish(result, finishedAt)
		}()
		if checkCtx.Err() == nil {
			result = entry.detector.Evaluate(checkCtx, input)
		}
	}()
}

func minTime(first, second time.Time) time.Time {
	if first.Before(second) {
		return first
	}
	return second
}
