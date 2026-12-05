// Package velocity measures unique SIP INVITE rates using Redis.
package velocity

import (
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"

	"calltelemetry/internal/evaluation"
	"github.com/redis/go-redis/v9"
)

//go:embed counters.lua
var counters string

type Detector struct {
	Client *redis.Client
}

func (d Detector) Evaluate(ctx context.Context, input evaluation.CheckInput) evaluation.CheckResult {
	policy := input.Policy.Velocity
	if policy == nil {
		return evaluation.StatusResult(evaluation.NotApplicable, "VELOCITY_DISABLED")
	}
	if !input.Policy.Authorizes(input.Observation.Ingress) {
		return evaluation.StatusResult(evaluation.NotApplicable, "VELOCITY_PEER_UNAUTHORIZED")
	}
	if d.Client == nil {
		return evaluation.StatusResult(evaluation.Unavailable, "VELOCITY_STORE_UNAVAILABLE")
	}

	caller := ""
	if sip := input.Observation.SIP; sip != nil {
		caller = sip.ClaimedANIE164
	}
	prefix := "calltelemetry:{" + digest(input.Scope.Tenant+"\x00"+input.Scope.Trunk) + "}:"
	keys := []string{
		prefix + "transaction:" + input.TransactionKey,
		prefix + "caller:" + digest(caller),
		prefix + "peer:" + digest(input.Observation.Ingress.SourceIP.Unmap().String()),
	}
	trackCaller := "0"
	if caller != "" {
		trackCaller = "1"
	}
	var reply *redis.Cmd
	if input.Observation.Function == evaluation.Admission {
		reply = d.Client.Eval(ctx, counters, keys, "1", trackCaller, input.TransactionKey)
	} else {
		reply = d.Client.EvalRO(ctx, counters, keys, "0", trackCaller, "")
	}
	counts, err := reply.Int64Slice()
	if errors.Is(err, context.DeadlineExceeded) {
		return evaluation.StatusResult(evaluation.Timeout, "VELOCITY_STORE_TIMEOUT")
	}
	if err != nil || len(counts) != 3 {
		return evaluation.StatusResult(evaluation.Unavailable, "VELOCITY_STORE_UNAVAILABLE")
	}

	result := evaluation.CheckResult{
		Status:   evaluation.Clear,
		Velocity: &evaluation.VelocityCounts{Peer60s: counts[2]},
	}
	if caller == "" {
		result.Findings = append(result.Findings, evaluation.Finding{Code: "VELOCITY_CALLER_NUMBER_MISSING"})
	} else {
		result.Velocity.Caller10s = &counts[0]
		result.Velocity.Caller60s = &counts[1]
	}
	if counts[0] >= int64(policy.Caller10sLimit) || counts[1] >= int64(policy.Caller60sLimit) {
		result.Status = evaluation.Match
		result.Findings = append(result.Findings, evaluation.Finding{
			Code: "CLAIMED_CALLER_RATE_HIGH", Points: 20, Group: "call_velocity",
		})
	}
	if counts[2] >= int64(policy.Peer60sLimit) {
		result.Status = evaluation.Match
		result.Findings = append(result.Findings, evaluation.Finding{
			Code: "PEER_CALL_RATE_HIGH", Points: 20, Group: "call_velocity",
		})
	}
	return result
}

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
