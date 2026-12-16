package ratelimit

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strconv"
	"time"

	"calltelemetry/internal/telemetrybackend/modes"
)

// Call is what rate rules count: one call's identifiers, already normalized
// by the caller (numbers in international form).
type Call struct {
	CallID      string
	Caller      string
	Called      string
	SourceIP    string
	SipInstance string
	UserAgent   string
}

func (c Call) field(name string) string {
	switch name {
	case FieldCaller:
		return c.Caller
	case FieldCalled:
		return c.Called
	case FieldSourceIP:
		return c.SourceIP
	case FieldSipInstance:
		return c.SipInstance
	case FieldUserAgent:
		return c.UserAgent
	}
	return ""
}

// Match is a rule the call went over, with the count it reached.
type Match struct {
	Rule  Rule
	Count int64
}

// Evaluate counts the call against every rule that is not off and returns
// the rules it went over. A rule whose fields this call lacks (no device
// instance, say) is skipped, and applied reports whether any rule counted.
// Rules that count the same thing in the same window share one counter, so
// changing a threshold or the points keeps the counts.
func Evaluate(ctx context.Context, counter Counter, rules []Rule, call Call, now time.Time) (matches []Match, applied bool, err error) {
	var entries []Entry
	slots := map[string]int{}
	ruleSlot := make([]int, len(rules))
	for index, rule := range rules {
		ruleSlot[index] = -1
		if rule.Mode == modes.Off {
			continue
		}
		value := call.field(rule.Dimension)
		member := call.CallID
		if rule.Distinct != "" {
			member = call.field(rule.Distinct)
		}
		if value == "" || member == "" {
			continue
		}
		key := counterKey(rule, value)
		slot, ok := slots[key]
		if !ok {
			slot = len(entries)
			slots[key] = slot
			entries = append(entries, Entry{Key: key, Window: time.Duration(rule.WindowSeconds) * time.Second, Member: member})
		}
		ruleSlot[index] = slot
	}
	if len(entries) == 0 {
		return nil, false, nil
	}
	counts, err := counter.Count(ctx, now, entries)
	if err != nil {
		return nil, true, err
	}
	for index, rule := range rules {
		if slot := ruleSlot[index]; slot >= 0 && counts[slot] > int64(rule.Threshold) {
			matches = append(matches, Match{Rule: rule, Count: counts[slot]})
		}
	}
	return matches, true, nil
}

// counterKey names one sliding window. Values are hashed so caller-supplied
// strings never shape the key.
func counterKey(rule Rule, value string) string {
	sum := sha256.Sum256([]byte(rule.Dimension + "\x00" + rule.Distinct + "\x00" + strconv.Itoa(rule.WindowSeconds) + "\x00" + value))
	return "calltelemetry:rate:" + hex.EncodeToString(sum[:])
}
