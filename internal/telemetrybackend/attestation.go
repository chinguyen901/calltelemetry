package telemetrybackend

import "strings"

// AttestationResult classifies a raw P-Attestation-Indicator value read off a
// SIP header. Like ClassifyVerStat, this is a string read, not cryptographic
// verification of a STIR/SHAKEN Identity header — see internal/shaken for that.
type AttestationResult string

const (
	AttestationFull    AttestationResult = "full"    // "A": carrier verified the caller and their right to the number
	AttestationPartial AttestationResult = "partial" // "B": carrier verified the caller, not their right to the number
	AttestationGateway AttestationResult = "gateway" // "C": no verification, call entered from outside the carrier's network
	AttestationMissing AttestationResult = "missing"
)

// ClassifyAttestation reads the attestation level out of a header value such
// as "A", "B", "C", or a longer form like "Attestation=A".
func ClassifyAttestation(raw string) AttestationResult {
	value := strings.ToLower(strings.TrimSpace(raw))
	if idx := strings.Index(value, "="); idx != -1 {
		value = value[idx+1:]
	}
	value = strings.Trim(value, `"`)
	switch value {
	case "":
		return AttestationMissing
	case "a":
		return AttestationFull
	case "b":
		return AttestationPartial
	case "c":
		return AttestationGateway
	default:
		return AttestationGateway
	}
}
