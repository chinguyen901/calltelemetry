// Package evaluation defines the normalized call evidence used for evaluations.
package evaluation

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"time"
	"unicode"
)

type Operation string

const (
	Admission         Operation = "admission"
	PeerAuthorization Operation = "peer_authorization"
	Reputation        Operation = "reputation"
	Velocity          Operation = "velocity"
	Identity          Operation = "identity"
)

func (o Operation) Public() bool {
	switch o {
	case Admission, PeerAuthorization, Reputation, Velocity:
		return true
	default:
		return false
	}
}

type Request struct {
	RequestID  string             `json:"request_id"`
	Function   Operation          `json:"function"`
	ObservedAt time.Time          `json:"observed_at"`
	Ingress    Ingress            `json:"ingress"`
	SIP        *SIP               `json:"sip,omitempty"`
	Identity   *IdentityEvidence  `json:"identity,omitempty"`
	SHAKEN     *SHAKENObservation `json:"shaken,omitempty"`
}

// Ingress contains socket metadata captured by the SBC.
type Ingress struct {
	TrunkID    string     `json:"trunk_id"`
	SourceIP   netip.Addr `json:"source_ip"`
	SourcePort uint16     `json:"source_port"`
	Transport  string     `json:"transport"`
}

// SIP contains transaction identifiers and unverified number claims.
type SIP struct {
	CallID         string   `json:"call_id"`
	CSeq           *uint32  `json:"cseq"`
	ViaBranch      string   `json:"via_branch"`
	FromTag        string   `json:"from_tag"`
	ClaimedANIE164 string   `json:"claimed_ani_e164,omitempty"`
	CalledE164     string   `json:"called_e164,omitempty"`
	Domains        []string `json:"domains,omitempty"`
}

// IdentityEvidence carries the SBC verifier's result for this INVITE.
type IdentityEvidence struct {
	Status          string `json:"status"`
	Attestation     string `json:"attestation,omitempty"`
	VerifiedANIE164 string `json:"verified_ani_e164,omitempty"`
}

// SHAKENObservation carries the signed headers and the SIP numbers independently
// extracted by the capture parser. The numbers are still claims at this boundary.
type SHAKENObservation struct {
	Identity    []string `json:"identity,omitempty"`
	Date        string   `json:"date,omitempty"`
	Origin      []string `json:"origin,omitempty"`
	Destination string   `json:"destination,omitempty"`
	RequestURI  string   `json:"request_uri_number,omitempty"`
	Incomplete  bool     `json:"incomplete,omitempty"`
}

func (s SHAKENObservation) Validate() error {
	if len(s.Identity) > 4 || len(s.Origin) > 4 || len(s.Date) > 128 {
		return errors.New("shaken evidence exceeds its field limits")
	}
	size := 0
	for _, header := range s.Identity {
		size += len(header)
		if header == "" || size > 8<<10 || strings.ContainsFunc(header, func(r rune) bool {
			return r != '\t' && unicode.IsControl(r)
		}) {
			return errors.New("shaken.identity contains invalid header evidence")
		}
	}
	for _, number := range s.Origin {
		if !ValidNumber(number) {
			return errors.New("shaken.origin must contain E.164 numbers")
		}
	}
	for _, number := range []string{s.Destination, s.RequestURI} {
		if number != "" && !ValidNumber(number) {
			return errors.New("shaken destination numbers must be E.164")
		}
	}
	return nil
}

var e164 = regexp.MustCompile(`^\+[1-9][0-9]{1,14}$`)
var domainLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func ValidNumber(value string) bool {
	return e164.MatchString(value)
}

// NormalizeDomain accepts an ASCII DNS name, including IDNA A-labels.
func NormalizeDomain(value string) (string, bool) {
	value = strings.ToLower(strings.TrimSuffix(value, "."))
	if len(value) > 253 {
		return "", false
	}
	for _, label := range strings.Split(value, ".") {
		if !domainLabel.MatchString(label) {
			return "", false
		}
	}
	return value, true
}

func (r Request) Validate() error {
	if !validIdentifier(r.RequestID, 128) {
		return errors.New("request_id must be an identifier of 1 to 128 bytes")
	}
	if !r.Function.Public() {
		return errors.New("function is unknown")
	}
	if r.ObservedAt.IsZero() {
		return errors.New("observed_at must be an RFC 3339 timestamp")
	}
	if !validIdentifier(r.Ingress.TrunkID, 128) {
		return errors.New("ingress.trunk_id must be an identifier of 1 to 128 bytes")
	}
	if !r.Ingress.SourceIP.IsValid() || r.Ingress.SourceIP.Zone() != "" {
		return errors.New("ingress.source_ip must be an IPv4 or unscoped IPv6 address")
	}
	if r.Ingress.SourcePort == 0 {
		return errors.New("ingress.source_port must be between 1 and 65535")
	}
	switch r.Ingress.Transport {
	case "udp", "tcp", "tls", "sctp", "ws", "wss":
	default:
		return errors.New("ingress.transport must be udp, tcp, tls, sctp, ws, or wss")
	}
	if r.Identity != nil {
		if err := r.Identity.validate(); err != nil {
			return err
		}
	}
	if r.SHAKEN != nil {
		if r.Function != Admission || r.Identity != nil {
			return errors.New("shaken evidence requires admission without an upstream identity verdict")
		}
		if err := r.SHAKEN.Validate(); err != nil {
			return err
		}
	}
	if r.SIP == nil {
		if r.Function == Admission {
			return errors.New("sip transaction evidence is required for admission")
		}
		return nil
	}
	return r.SIP.validate(r.Function == Admission)
}

func (s SIP) validate(required bool) error {
	identifiers := []struct {
		name  string
		value string
	}{
		{"call_id", s.CallID},
		{"via_branch", s.ViaBranch},
		{"from_tag", s.FromTag},
	}
	for _, field := range identifiers {
		if (required || field.value != "") && !validIdentifier(field.value, 512) {
			return fmt.Errorf("sip.%s must be an identifier of 1 to 512 bytes", field.name)
		}
	}
	if s.CSeq == nil {
		if required {
			return errors.New("sip.cseq is required for admission")
		}
	} else if *s.CSeq >= 1<<31 {
		return errors.New("sip.cseq must be between 0 and 2147483647")
	}
	if s.ClaimedANIE164 != "" && !ValidNumber(s.ClaimedANIE164) {
		return errors.New("sip.claimed_ani_e164 must be an E.164 number")
	}
	if s.CalledE164 != "" && !ValidNumber(s.CalledE164) {
		return errors.New("sip.called_e164 must be an E.164 number")
	}
	if len(s.Domains) > 8 {
		return errors.New("sip.domains must contain at most eight domains")
	}
	for _, domain := range s.Domains {
		if _, valid := NormalizeDomain(domain); !valid {
			return errors.New("sip.domains must contain DNS names")
		}
	}
	return nil
}

func (e IdentityEvidence) validate() error {
	switch e.Status {
	case "verified":
		if !ValidNumber(e.VerifiedANIE164) {
			return errors.New("identity.verified_ani_e164 is required for a verified identity")
		}
		switch e.Attestation {
		case "", "A", "B", "C":
			return nil
		default:
			return errors.New("identity.attestation must be A, B, or C")
		}
	case "failed", "missing", "unsupported", "unavailable":
		if e.Attestation != "" || e.VerifiedANIE164 != "" {
			return errors.New("attestation and verified number require a verified identity")
		}
		return nil
	default:
		return errors.New("identity.status is unknown")
	}
}

func validIdentifier(value string, limit int) bool {
	return len(value) > 0 && len(value) <= limit &&
		strings.IndexFunc(value, func(r rune) bool {
			return unicode.IsSpace(r) || unicode.IsControl(r)
		}) == -1
}
