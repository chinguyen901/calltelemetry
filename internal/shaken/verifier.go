// Package shaken verifies full SHAKEN PASSporTs against configured STI trust profiles.
package shaken

import (
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"calltelemetry/internal/evaluation"
)

const freshness = time.Minute

type Verifier struct {
	profiles map[evaluation.Scope]*profile
	download downloadFunc
	mu       sync.Mutex
	cache    map[string]cachedChain
}

type cachedChain struct {
	certs   []*x509.Certificate
	expires time.Time
}

type Result struct {
	Evidence evaluation.IdentityEvidence
	Profile  string
	Reason   string
}

func newVerifier(download downloadFunc) *Verifier {
	return &Verifier{
		profiles: make(map[evaluation.Scope]*profile), download: download, cache: make(map[string]cachedChain),
	}
}

func (v *Verifier) Verify(ctx context.Context, scope evaluation.Scope, capture evaluation.SHAKENObservation, observedAt time.Time) Result {
	var selected *profile
	if v != nil {
		selected = v.profiles[scope]
	}
	var result Result
	switch {
	case capture.Incomplete:
		result = outcome("unsupported", "SHAKEN_INCOMPLETE_CAPTURE")
	case len(capture.Identity) == 0:
		result = outcome("missing", "SHAKEN_IDENTITY_MISSING")
	case selected == nil:
		result = outcome("unavailable", "SHAKEN_PROFILE_UNCONFIGURED")
	default:
		result = v.verifyCapture(ctx, selected, capture, observedAt, time.Now())
	}
	if selected != nil {
		result.Profile = selected.name
	}
	return result
}

func (v *Verifier) verifyCapture(ctx context.Context, selected *profile, capture evaluation.SHAKENObservation, observedAt, now time.Time) Result {
	if !freshAt(observedAt, now) {
		return outcome("unavailable", "SHAKEN_CAPTURE_TIME_OUTSIDE_WINDOW")
	}
	if len(capture.Origin) == 0 || capture.Destination == "" || capture.RequestURI == "" {
		return outcome("unsupported", "SHAKEN_CALL_NUMBERS_UNAVAILABLE")
	}
	if capture.RequestURI != capture.Destination {
		return outcome("unsupported", "SHAKEN_RETARGETED_CALL")
	}
	var date time.Time
	if capture.Date != "" {
		var err error
		date, err = http.ParseTime(capture.Date)
		if err != nil || !freshAt(date, observedAt) {
			return outcome("failed", "SHAKEN_INVALID_SIP_DATE")
		}
	}
	trust := selected.trust.Load()
	result := outcome("unsupported", "SHAKEN_NO_SUPPORTED_IDENTITY")
	for _, header := range capture.Identity {
		candidate := v.verifyIdentity(ctx, trust, header, capture, observedAt, date, now)
		if candidate.Evidence.Status == "verified" {
			return candidate
		}
		// A temporary error can hide a valid signature in a different Identity field.
		if result.Reason == "SHAKEN_NO_SUPPORTED_IDENTITY" ||
			(candidate.Evidence.Status == "unavailable" && result.Evidence.Status != "unavailable") ||
			(candidate.Evidence.Status == "failed" && result.Evidence.Status == "unsupported") {
			result = candidate
		}
	}
	return result
}

type claims struct {
	Origin      json.RawMessage `json:"orig"`
	Destination json.RawMessage `json:"dest"`
	IssuedAt    int64           `json:"iat"`
	Attestation string          `json:"attest"`
	OriginID    string          `json:"origid"`
}

var uuid = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

func (v *Verifier) verifyIdentity(ctx context.Context, trust *trustSnapshot, value string, capture evaluation.SHAKENObservation, observedAt, date, now time.Time) Result {
	tokenValue, parameters, valid := identityParameters(value)
	if !valid {
		return outcome("failed", "SHAKEN_INVALID_IDENTITY_HEADER")
	}
	if parameters["ppt"] != "shaken" || (parameters["alg"] != "" && parameters["alg"] != "ES256") {
		return outcome("unsupported", "SHAKEN_UNSUPPORTED_IDENTITY_TYPE")
	}
	token, err := compactJWS(tokenValue)
	if err != nil {
		return outcome("failed", "SHAKEN_INVALID_PASSPORT")
	}
	protected, err := token.header()
	if err != nil || protected.Type != "passport" || protected.Profile != "shaken" || protected.Algorithm != "ES256" ||
		protected.CertURL != parameters["info"] || !publicURL(protected.CertURL) {
		return outcome("failed", "SHAKEN_INVALID_PASSPORT_HEADER")
	}
	var payload claims
	var origin struct {
		TN string `json:"tn"`
	}
	var destination struct {
		TN []string `json:"tn"`
	}
	if _, err := decodeObject(token.payload, &payload); err != nil ||
		decodeJSONObject(payload.Origin, &origin) != nil || decodeJSONObject(payload.Destination, &destination) != nil ||
		!validClaimNumber(origin.TN) || len(destination.TN) == 0 || !uuid.MatchString(payload.OriginID) ||
		(payload.Attestation != "A" && payload.Attestation != "B" && payload.Attestation != "C") {
		return outcome("failed", "SHAKEN_INVALID_PASSPORT_CLAIMS")
	}
	for _, number := range destination.TN {
		if !validClaimNumber(number) {
			return outcome("failed", "SHAKEN_INVALID_PASSPORT_CLAIMS")
		}
	}
	issued := time.Unix(payload.IssuedAt, 0)
	if !freshAt(issued, observedAt) {
		return outcome("failed", "SHAKEN_STALE_PASSPORT")
	}
	verifiedANI := "+" + origin.TN
	if !slices.Contains(capture.Origin, verifiedANI) || !slices.Contains(destination.TN, strings.TrimPrefix(capture.Destination, "+")) {
		return outcome("failed", "SHAKEN_CALL_BINDING_MISMATCH")
	}
	if trust == nil || !now.Before(trust.expires) {
		return outcome("unavailable", "SHAKEN_TRUST_DATA_UNAVAILABLE")
	}
	certs, reason := v.certificates(ctx, protected.CertURL, now)
	if reason != "" {
		if reason == "SHAKEN_CERTIFICATE_INVALID" {
			return outcome("failed", reason)
		}
		return outcome("unavailable", reason)
	}
	leaf, valid := signingCertificate(certs[0])
	if !valid || !withinCertificate(leaf, issued) || (!date.IsZero() && !withinCertificate(leaf, date)) {
		return outcome("failed", "SHAKEN_CERTIFICATE_INVALID")
	}
	chains, err := certificateChains(leaf, certs[1:], trust.roots, observedAt)
	if err != nil {
		return outcome("unsupported", "SHAKEN_CERTIFICATE_UNTRUSTED")
	}
	if !slices.ContainsFunc(chains, func(chain []*x509.Certificate) bool { return unrevokedChain(chain, trust) }) {
		return outcome("failed", "SHAKEN_CERTIFICATE_REVOKED")
	}
	if !token.verify(leaf.PublicKey) {
		return outcome("failed", "SHAKEN_BAD_SIGNATURE")
	}
	return Result{Evidence: evaluation.IdentityEvidence{
		Status: "verified", Attestation: payload.Attestation, VerifiedANIE164: verifiedANI,
	}}
}

func outcome(status, reason string) Result {
	return Result{Evidence: evaluation.IdentityEvidence{Status: status}, Reason: reason}
}

func validClaimNumber(number string) bool { return evaluation.ValidNumber("+" + number) }

func freshAt(value, reference time.Time) bool {
	return !value.Before(reference.Add(-freshness)) && !value.After(reference.Add(freshness))
}

func withinCertificate(cert *x509.Certificate, at time.Time) bool {
	return !at.Before(cert.NotBefore) && !at.After(cert.NotAfter)
}

func identityParameters(value string) (string, map[string]string, bool) {
	token, rest, found := strings.Cut(value, ";")
	params := make(map[string]string)
	for found {
		var item string
		item, rest, found = strings.Cut(rest, ";")
		name, v, ok := strings.Cut(strings.TrimSpace(item), "=")
		name, v = strings.ToLower(strings.TrimSpace(name)), strings.TrimSpace(v)
		if _, duplicate := params[name]; !ok || duplicate || name == "" || v == "" {
			return "", nil, false
		}
		if name == "info" {
			if !strings.HasPrefix(v, "<") || !strings.HasSuffix(v, ">") {
				return "", nil, false
			}
			v = v[1 : len(v)-1]
		}
		params[name] = v
	}
	return strings.TrimSpace(token), params, strings.TrimSpace(token) != ""
}

var oidTNAuthList = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 26}

func signingCertificate(cert *x509.Certificate) (*x509.Certificate, bool) {
	if cert.IsCA || cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return nil, false
	}
	for _, extension := range cert.Extensions {
		if !extension.Id.Equal(oidTNAuthList) {
			continue
		}
		var entries []asn1.RawValue
		rest, err := asn1.Unmarshal(extension.Value, &entries)
		if err != nil || len(rest) != 0 || len(entries) != 1 || entries[0].Class != asn1.ClassContextSpecific ||
			entries[0].Tag != 0 || !entries[0].IsCompound {
			return nil, false
		}
		var spc string
		rest, err = asn1.UnmarshalWithParams(entries[0].Bytes, &spc, "ia5")
		if err != nil || len(rest) != 0 || spc == "" || len(spc) > 64 || strings.ContainsFunc(spc, func(r rune) bool {
			return (r < '0' || r > '9') && (r < 'A' || r > 'Z')
		}) {
			return nil, false
		}
		// x509 does not handle TNAuthList itself. Preserve all other critical checks.
		checked := *cert
		checked.UnhandledCriticalExtensions = slices.DeleteFunc(slices.Clone(cert.UnhandledCriticalExtensions), oidTNAuthList.Equal)
		return &checked, true
	}
	return nil, false
}

func unrevokedChain(chain []*x509.Certificate, trust *trustSnapshot) bool {
	for _, cert := range chain[:len(chain)-1] {
		if _, revoked := trust.revoked[revocationKey{string(cert.RawIssuer), cert.SerialNumber.String()}]; revoked {
			return false
		}
	}
	return true
}

func (v *Verifier) certificates(ctx context.Context, location string, now time.Time) ([]*x509.Certificate, string) {
	v.mu.Lock()
	entry := v.cache[location]
	v.mu.Unlock()
	if now.Before(entry.expires) {
		return entry.certs, ""
	}
	fetchCtx, cancel := context.WithTimeout(ctx, 450*time.Millisecond)
	defer cancel()
	data, err := v.download(fetchCtx, location, maxCertChain)
	if err != nil {
		return nil, "SHAKEN_CERTIFICATE_UNAVAILABLE"
	}
	certs, err := parseCertificates(data)
	if err != nil {
		return nil, "SHAKEN_CERTIFICATE_INVALID"
	}
	v.mu.Lock()
	if len(v.cache) >= 512 {
		oldest := location
		oldestExpiry := now.Add(6 * time.Minute)
		for key, cached := range v.cache {
			if cached.expires.Before(oldestExpiry) {
				oldest, oldestExpiry = key, cached.expires
			}
		}
		delete(v.cache, oldest)
	}
	v.cache[location] = cachedChain{certs, earliest(now.Add(5*time.Minute), certs[0].NotAfter)}
	v.mu.Unlock()
	return certs, ""
}
