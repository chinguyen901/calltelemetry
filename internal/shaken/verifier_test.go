package shaken

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"math/big"
	"net/http"
	"strings"
	"testing"
	"time"

	"calltelemetry/internal/evaluation"
)

const (
	listURL   = "https://pa.example/ca-list"
	crlURL    = "https://pa.example/crl"
	paCertURL = "https://pa.example/signing.pem"
	stiURL    = "https://ca.example/provider.pem"
)

type certificate struct {
	*x509.Certificate
	key *ecdsa.PrivateKey
}

type registryFixture struct {
	now        time.Time
	paRoot     certificate
	paSigner   certificate
	stiRoot    certificate
	stiIssuer  certificate
	stiSigner  certificate
	documents  map[string][]byte
	fetchCount map[string]int
}

func fixture(t *testing.T) *registryFixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	ca := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	pa := issue(t, now, "PA root", 1, ca, certificate{})
	paSigner := issue(t, now, "PA signer", 2, x509.KeyUsageDigitalSignature|x509.KeyUsageCRLSign, pa)
	sti := issue(t, now, "STI root", 3, ca, certificate{})
	issuer := issue(t, now, "STI issuer", 4, ca, sti)
	// SEQUENCE { [0] EXPLICIT IA5String "1234" }
	tnAuthList := pkix.Extension{Id: oidTNAuthList, Critical: true, Value: []byte{0x30, 0x08, 0xa0, 0x06, 0x16, 0x04, '1', '2', '3', '4'}}
	signer := issue(t, now, "SHAKEN 1234", 5, x509.KeyUsageDigitalSignature, issuer, tnAuthList)
	f := &registryFixture{
		now: now, paRoot: pa, paSigner: paSigner, stiRoot: sti, stiIssuer: issuer, stiSigner: signer,
		documents: map[string][]byte{paCertURL: paSigner.Raw, stiURL: pemChain(signer, issuer)}, fetchCount: make(map[string]int),
	}
	f.publish(t, 2, nil)
	return f
}

func (f *registryFixture) publish(t *testing.T, sequence int64, revoked []x509.RevocationListEntry) {
	t.Helper()
	token := sign(t, f.paSigner.key, jwsHeader{Algorithm: "ES256", Type: "JWT", CertURL: paCertURL}, caList{
		Version: "1.0", Sequence: &sequence, Expiry: f.now.Add(time.Hour).Unix(),
		Roots: []string{base64.StdEncoding.EncodeToString(f.stiRoot.Raw)},
	})
	f.documents[listURL], _ = json.Marshal(map[string]string{
		"protected": token.protected, "payload": token.payload, "signature": token.signature,
	})
	aia, err := asn1.Marshal([]struct {
		Method   asn1.ObjectIdentifier
		Location asn1.RawValue
	}{{oidCAIssuers, asn1.RawValue{Class: asn1.ClassContextSpecific, Tag: 6, Bytes: []byte(paCertURL)}}})
	if err != nil {
		t.Fatal(err)
	}
	f.documents[crlURL], err = x509.CreateRevocationList(rand.Reader, &x509.RevocationList{
		Number: big.NewInt(sequence), ThisUpdate: f.now.Add(-time.Minute), NextUpdate: f.now.Add(time.Hour),
		ExtraExtensions: []pkix.Extension{
			{Id: oidAIA, Value: aia},
			{Id: oidIssuingDP, Critical: true, Value: []byte{0x30, 3, 0x84, 1, 0xff}},
		},
		RevokedCertificateEntries: revoked,
	}, f.paSigner.Certificate, f.paSigner.key)
	if err != nil {
		t.Fatal(err)
	}
}

func issue(t *testing.T, now time.Time, name string, serial int64, usage x509.KeyUsage, parent certificate, extensions ...pkix.Extension) certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(key.X.Bytes())
	template := &x509.Certificate{
		SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: name}, SubjectKeyId: digest[:20],
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), KeyUsage: usage,
		BasicConstraintsValid: true, IsCA: usage&x509.KeyUsageCertSign != 0, ExtraExtensions: extensions,
	}
	if parent.Certificate == nil {
		parent = certificate{template, key}
	}
	data, err := x509.CreateCertificate(rand.Reader, template, parent.Certificate, &key.PublicKey, parent.key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(data)
	if err != nil {
		t.Fatal(err)
	}
	return certificate{cert, key}
}

func pemChain(certs ...certificate) []byte {
	var result []byte
	for _, cert := range certs {
		result = append(result, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return result
}

func sign(t *testing.T, key *ecdsa.PrivateKey, header jwsHeader, payload any) jws {
	t.Helper()
	encode := func(value any) string {
		data, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return base64.RawURLEncoding.EncodeToString(data)
	}
	token := jws{protected: encode(header), payload: encode(payload)}
	digest := sha256.Sum256([]byte(token.protected + "." + token.payload))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := make([]byte, 64)
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	token.signature = base64.RawURLEncoding.EncodeToString(signature)
	return token
}

func (f *registryFixture) capture(t *testing.T, issued time.Time, attestation string, signer *ecdsa.PrivateKey) evaluation.SHAKENObservation {
	t.Helper()
	token := sign(t, signer, jwsHeader{Algorithm: "ES256", Type: "passport", Profile: "shaken", CertURL: stiURL}, claims{
		Origin: json.RawMessage(`{"tn":"12025550123"}`), Destination: json.RawMessage(`{"tn":["12025550188"]}`),
		IssuedAt: issued.Unix(), Attestation: attestation, OriginID: "c3330e31-0861-4fee-85bf-0ad857eea327",
	})
	return evaluation.SHAKENObservation{
		Identity: []string{strings.Join([]string{token.protected, token.payload, token.signature}, ".") + ";info=<" + stiURL + ">;alg=ES256;ppt=shaken"},
		Date:     f.now.Format(http.TimeFormat), Origin: []string{"+12025550123"}, Destination: "+12025550188", RequestURI: "+12025550188",
	}
}

func TestRegistryAndCallVerification(t *testing.T) {
	f := fixture(t)
	download := func(_ context.Context, location string, _ int64) ([]byte, error) {
		f.fetchCount[location]++
		if data, exists := f.documents[location]; exists {
			return data, nil
		}
		return nil, errors.New("certificate host unavailable")
	}
	roots, err := rootPool([]*x509.Certificate{f.paRoot.Certificate})
	if err != nil {
		t.Fatal(err)
	}
	selected := &profile{name: "test-registry", config: profileConfig{CAListURL: listURL, CRLURL: crlURL}, paRoots: roots}
	v := newVerifier(download)
	scope := evaluation.Scope{Tenant: "contact-center", Trunk: "carrier"}
	v.profiles[scope] = selected
	ctx := context.Background()
	if err := selected.refresh(ctx, download, f.now); err != nil {
		t.Fatal(err)
	}

	valid := f.capture(t, f.now, "A", f.stiSigner.key)
	forged := f.capture(t, f.now, "A", f.paSigner.key)
	stale := f.capture(t, f.now.Add(-2*time.Minute), "A", f.stiSigner.key)
	wrongCaller := valid
	wrongCaller.Origin = []string{"+12025550127"}
	retargeted := valid
	retargeted.RequestURI = "+12025550199"
	multi := valid
	multi.Identity = append(append([]string{}, forged.Identity...), valid.Identity...)
	for _, tc := range []struct {
		name, status, reason string
		capture              evaluation.SHAKENObservation
	}{
		{"verified", "verified", "", valid},
		{"bad signature", "failed", "SHAKEN_BAD_SIGNATURE", forged},
		{"stale", "failed", "SHAKEN_STALE_PASSPORT", stale},
		{"wrong caller", "failed", "SHAKEN_CALL_BINDING_MISMATCH", wrongCaller},
		{"retargeted", "unsupported", "SHAKEN_RETARGETED_CALL", retargeted},
		{"multiple headers", "verified", "", multi},
		{"unsigned", "missing", "SHAKEN_IDENTITY_MISSING", evaluation.SHAKENObservation{}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := v.Verify(ctx, scope, tc.capture, f.now)
			if got.Evidence.Status != tc.status || got.Reason != tc.reason || got.Profile != selected.name {
				t.Fatalf("unexpected result: %+v", got)
			}
			if tc.status == "verified" && (got.Evidence.VerifiedANIE164 != "+12025550123" || got.Evidence.Attestation != "A") {
				t.Fatalf("unexpected signed evidence: %+v", got.Evidence)
			}
		})
	}
	if f.fetchCount[stiURL] != 1 {
		t.Fatalf("expected one signer certificate fetch, got %d", f.fetchCount[stiURL])
	}
	if got := v.Verify(ctx, evaluation.Scope{Tenant: "another-tenant", Trunk: scope.Trunk}, valid, f.now); got.Reason != "SHAKEN_PROFILE_UNCONFIGURED" {
		t.Fatalf("trust profile leaked between tenants: %+v", got)
	}
	otherScope := evaluation.Scope{Tenant: scope.Tenant, Trunk: "other-carrier"}
	otherProfile := &profile{name: "other-registry"}
	otherProfile.trust.Store(&trustSnapshot{roots: roots, expires: f.now.Add(time.Hour)})
	v.profiles[otherScope] = otherProfile
	if got := v.Verify(ctx, otherScope, valid, f.now); got.Reason != "SHAKEN_CERTIFICATE_UNTRUSTED" || got.Profile != otherProfile.name {
		t.Fatalf("cached certificate bypassed profile trust: %+v", got)
	}
	if got := newVerifier(func(context.Context, string, int64) ([]byte, error) {
		return nil, context.DeadlineExceeded
	}).verifyCapture(ctx, selected, valid, f.now, f.now); got.Evidence.Status != "unavailable" || got.Reason != "SHAKEN_CERTIFICATE_UNAVAILABLE" {
		t.Fatalf("certificate fetch failure was treated as caller fraud: %+v", got)
	}

	issuer, err := asn1.Marshal([]asn1.RawValue{{Class: asn1.ClassContextSpecific, Tag: 4, IsCompound: true, Bytes: f.stiSigner.RawIssuer}})
	if err != nil {
		t.Fatal(err)
	}
	f.publish(t, 3, []x509.RevocationListEntry{{
		SerialNumber: f.stiSigner.SerialNumber, RevocationTime: f.now.Add(-time.Minute),
		ExtraExtensions: []pkix.Extension{{Id: oidCertificateIssuer, Critical: true, Value: issuer}},
	}})
	if err := selected.refresh(ctx, download, f.now); err != nil {
		t.Fatal(err)
	}
	if got := v.Verify(ctx, scope, valid, f.now); got.Reason != "SHAKEN_CERTIFICATE_REVOKED" {
		t.Fatalf("cached signer ignored the refreshed revocation list: %+v", got)
	}
	f.publish(t, 2, nil)
	if err := selected.refresh(ctx, download, f.now); err == nil {
		t.Fatal("accepted a rolled-back CA list")
	}
	if got := v.Verify(ctx, scope, valid, f.now); got.Reason != "SHAKEN_CERTIFICATE_REVOKED" {
		t.Fatalf("failed refresh replaced the trusted snapshot: %+v", got)
	}
	if got := v.verifyCapture(ctx, selected, valid, f.now.Add(time.Hour), f.now.Add(time.Hour)); got.Reason != "SHAKEN_INVALID_SIP_DATE" {
		t.Fatalf("old SIP signaling passed the freshness check: %+v", got)
	}
	expired := f.capture(t, f.now.Add(time.Hour), "A", f.stiSigner.key)
	expired.Date = f.now.Add(time.Hour).Format(http.TimeFormat)
	if got := v.verifyCapture(ctx, selected, expired, f.now.Add(time.Hour), f.now.Add(time.Hour)); got.Reason != "SHAKEN_TRUST_DATA_UNAVAILABLE" {
		t.Fatalf("used expired trust material: %+v", got)
	}
}
