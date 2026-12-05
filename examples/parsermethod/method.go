// Package parsermethod demonstrates a call center's custom dialing rules.
package parsermethod

import (
	"encoding/json"
	"strings"

	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/sipparser"
	"github.com/emiago/sipgo/sip"
)

type internationalPrefix struct {
	base sipparser.Parser
}

// New uses the standard profile options and adds a carrier-specific DID fallback.
func New(options json.RawMessage) (sipparser.Parser, error) {
	base, err := sipparser.NewStandard(options)
	if err != nil {
		return nil, err
	}
	return internationalPrefix{base: base}, nil
}

func (p internationalPrefix) Extract(request *sip.Request) (sipparser.Claims, error) {
	claims, err := p.base.Extract(request)
	if err != nil || claims.Called != "" {
		return claims, err
	}
	header := request.GetHeader("x-carrier-did")
	if header == nil {
		return claims, nil
	}
	digits, hasPrefix := strings.CutPrefix(header.Value(), "00")
	if hasPrefix && evaluation.ValidNumber("+"+digits) {
		claims.Called = "+" + digits
	}
	return claims, nil
}
