// Package sipparser normalizes raw SIP INVITEs for the evaluation API.
package sipparser

import (
	"bytes"
	"encoding/json"
	"errors"
	"slices"
	"strings"

	"calltelemetry/internal/evaluation"
	"github.com/emiago/sipgo/sip"
)

const MaxMessageBytes = 64 << 10

var (
	ErrMalformed      = errors.New("malformed SIP message")
	ErrInviteRequired = errors.New("expected an initial SIP INVITE")
	headersParser     = sip.NewParser()
)

// Claims are selected SIP header values and URI components.
type Claims struct {
	Caller  string
	Called  string
	Domains []string
}

// Parser implements a call center's claim extraction and dialing rules.
// Registered parsers must be safe for concurrent use.
type Parser interface {
	Extract(*sip.Request) (Claims, error)
}

type Factory func(json.RawMessage) (Parser, error)

func ParseInvite(raw []byte, method Parser) (*evaluation.SIP, error) {
	return ParseInviteWithSHAKEN(raw, method, nil)
}

func ParseInviteWithSHAKEN(raw []byte, method Parser, evidence *evaluation.SHAKENObservation) (*evaluation.SIP, error) {
	if len(raw) > MaxMessageBytes || !validHeaderFraming(raw) {
		return nil, ErrMalformed
	}
	// Parse headers only so the declared body size never controls allocation.
	message, consumed, err := headersParser.ParseHeaders(raw, false)
	if err != nil {
		return nil, ErrMalformed
	}
	request, ok := message.(*sip.Request)
	if !ok || request.Method != sip.INVITE || !bytes.HasPrefix(raw, []byte("INVITE ")) {
		return nil, ErrInviteRequired
	}
	if request.SipVersion != "SIP/2.0" || len(request.GetHeaders("content-length")) > 1 {
		return nil, ErrMalformed
	}
	bodyBytes := len(raw) - consumed
	if size := request.ContentLength(); size != nil {
		if uint64(*size) != uint64(bodyBytes) {
			return nil, ErrMalformed
		}
	} else if bodyBytes != 0 {
		return nil, ErrMalformed
	}
	for _, name := range []string{"call-id", "from", "to", "cseq"} {
		if len(request.GetHeaders(name)) != 1 {
			return nil, ErrMalformed
		}
	}
	if _, count := parameter(request.To().Params, "tag"); count != 0 {
		return nil, ErrInviteRequired
	}

	via := request.Via()
	cseq := request.CSeq()
	if via == nil || cseq.MethodName != sip.INVITE {
		return nil, ErrMalformed
	}
	branch, branches := parameter(via.Params, "branch")
	tag, tags := parameter(request.From().Params, "tag")
	if branches != 1 || tags != 1 || branch == "" || tag == "" {
		return nil, ErrMalformed
	}
	sequence := cseq.SeqNo
	parsed := &evaluation.SIP{
		CallID: request.CallID().Value(), CSeq: &sequence, ViaBranch: branch, FromTag: tag,
	}
	private := hidesCaller(request)
	claims, err := method.Extract(request)
	if err != nil {
		return nil, ErrMalformed
	}
	parsed.CalledE164 = claims.Called
	if evidence != nil {
		*evidence = evaluation.SHAKENObservation{}
	}
	if !private {
		parsed.ClaimedANIE164 = claims.Caller
		parsed.Domains = claims.Domains
		if evidence != nil {
			*evidence = shakenObservation(request)
		}
	}
	return parsed, nil
}

func shakenObservation(request *sip.Request) evaluation.SHAKENObservation {
	var evidence evaluation.SHAKENObservation
	for _, value := range request.GetHeaders("identity") {
		evidence.Identity = append(evidence.Identity, strings.TrimSpace(value.Value()))
	}
	if len(evidence.Identity) == 0 {
		return evidence
	}
	dates := request.GetHeaders("date")
	if len(dates) > 1 {
		return evaluation.SHAKENObservation{Incomplete: true}
	}
	if len(dates) == 1 {
		evidence.Date = strings.TrimSpace(dates[0].Value())
	}
	callerHeader := "from"
	if len(request.GetHeaders("p-asserted-identity")) != 0 {
		callerHeader = "p-asserted-identity"
	}
	for _, value := range sourceValues(request, callerHeader) {
		if number := uriNumber(value.uri); number != "" && !slices.Contains(evidence.Origin, number) {
			evidence.Origin = append(evidence.Origin, number)
		}
	}
	evidence.Destination = uriNumber(&request.To().Address)
	evidence.RequestURI = uriNumber(&request.Recipient)
	if evidence.Validate() != nil {
		return evaluation.SHAKENObservation{Incomplete: true}
	}
	return evidence
}

func parameter(params sip.HeaderParams, name string) (string, int) {
	var value string
	count := 0
	for _, param := range params {
		if strings.EqualFold(strings.TrimSpace(param.K), name) {
			value = strings.TrimSpace(param.V)
			count++
		}
	}
	return value, count
}

func validHeaderFraming(raw []byte) bool {
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if end < 0 {
		return false
	}
	for i, b := range raw[:end] {
		switch b {
		case '\r':
			if raw[i+1] != '\n' {
				return false
			}
		case '\n':
			if i == 0 || raw[i-1] != '\r' {
				return false
			}
		default:
			if (b < ' ' && b != '\t') || b == 0x7f {
				return false
			}
		}
	}
	return true
}

func hidesCaller(request *sip.Request) bool {
	for _, header := range request.GetHeaders("privacy") {
		flags := strings.FieldsFunc(header.Value(), func(r rune) bool { return r == ';' || r == ',' })
		for _, flag := range flags {
			switch strings.ToLower(strings.TrimSpace(flag)) {
			case "id", "user":
				return true
			}
		}
	}
	return false
}
