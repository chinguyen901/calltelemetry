package shaken

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"calltelemetry/internal/evaluation"
)

const (
	maxTrustDocument = 4 << 20
	maxCertChain     = 64 << 10
)

type profileConfig struct {
	CAListURL string `json:"ca_list_url"`
	CRLURL    string `json:"crl_url"`
	PARoots   string `json:"pa_roots_file"`
}

type config struct {
	Profiles map[string]profileConfig `json:"profiles"`
	Trunks   []struct {
		Tenant  string `json:"tenant_id"`
		Trunk   string `json:"trunk_id"`
		Profile string `json:"profile"`
	} `json:"trunks"`
}

type profile struct {
	name    string
	config  profileConfig
	paRoots *x509.CertPool
	trust   atomic.Pointer[trustSnapshot]
}

type trustSnapshot struct {
	roots      *x509.CertPool
	revoked    map[revocationKey]struct{}
	expires    time.Time
	crlUpdated time.Time
	sequence   int64
}

type revocationKey struct {
	issuer string
	serial string
}

// Start loads the server-owned trunk bindings and refreshes the public trust
// documents outside the request path. An empty path leaves verification disabled.
func Start(ctx context.Context, path string, logger *slog.Logger) (*Verifier, error) {
	if path == "" {
		return nil, nil
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open SHAKEN configuration: %w", err)
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, (1<<20)+1))
	if err != nil || len(data) > 1<<20 {
		return nil, errors.New("SHAKEN configuration is unreadable or exceeds 1 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var settings config
	if err := decoder.Decode(&settings); err != nil {
		return nil, fmt.Errorf("decode SHAKEN configuration: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF || len(settings.Trunks) == 0 {
		return nil, errors.New("SHAKEN configuration must contain one object with trunk bindings")
	}
	profiles := make(map[string]*profile, len(settings.Profiles))
	for name, settings := range settings.Profiles {
		if strings.TrimSpace(name) != name || name == "" || len(name) > 128 ||
			!publicURL(settings.CAListURL) || !publicURL(settings.CRLURL) || settings.PARoots == "" {
			return nil, fmt.Errorf("invalid SHAKEN profile %q", name)
		}
		rootPath := settings.PARoots
		if !filepath.IsAbs(rootPath) {
			rootPath = filepath.Join(filepath.Dir(path), rootPath)
		}
		data, err := os.ReadFile(rootPath)
		if err != nil {
			return nil, fmt.Errorf("read PA roots for SHAKEN profile %q: %w", name, err)
		}
		certs, err := parseCertificates(data)
		if err != nil {
			return nil, fmt.Errorf("invalid PA roots for SHAKEN profile %q: %w", name, err)
		}
		roots, err := rootPool(certs)
		if err != nil {
			return nil, fmt.Errorf("invalid PA roots for SHAKEN profile %q: %w", name, err)
		}
		profiles[name] = &profile{name: name, config: settings, paRoots: roots}
	}
	verifier := newVerifier(newDownloader())
	active := make(map[*profile]bool)
	for _, binding := range settings.Trunks {
		scope := evaluation.Scope{Tenant: binding.Tenant, Trunk: binding.Trunk}
		selected := profiles[binding.Profile]
		if scope.Tenant == "" || scope.Trunk == "" || selected == nil || verifier.profiles[scope] != nil {
			return nil, fmt.Errorf("invalid or duplicate SHAKEN binding for %q/%q", scope.Tenant, scope.Trunk)
		}
		verifier.profiles[scope] = selected
		active[selected] = true
	}
	for selected := range active {
		go selected.refreshLoop(ctx, verifier.download, logger)
	}
	return verifier, nil
}

func (p *profile) refreshLoop(ctx context.Context, download downloadFunc, logger *slog.Logger) {
	for ctx.Err() == nil {
		refreshCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
		err := p.refresh(refreshCtx, download, time.Now())
		cancel()
		delay := 10 * time.Minute
		if err != nil && ctx.Err() == nil {
			logger.Warn("SHAKEN trust refresh failed", "profile", p.name, "error", err)
			delay = time.Minute
		}
		timer := time.NewTimer(delay)
		select {
		case <-timer.C:
		case <-ctx.Done():
			timer.Stop()
			return
		}
	}
}

type caList struct {
	Version  string   `json:"version"`
	Sequence *int64   `json:"sequence"`
	Expiry   int64    `json:"exp"`
	Roots    []string `json:"trustList"`
}

func (p *profile) refresh(ctx context.Context, download downloadFunc, now time.Time) error {
	list, listSignerExpiry, err := p.loadCAList(ctx, download, now)
	if err != nil {
		return err
	}
	var roots []*x509.Certificate
	for _, item := range list.Roots {
		data := []byte(strings.TrimSpace(item))
		if !bytes.HasPrefix(data, []byte("-----BEGIN")) {
			data, err = base64.StdEncoding.DecodeString(string(data))
			if err != nil {
				return errors.New("invalid STI-CA list certificate encoding")
			}
		}
		certs, err := parseCertificates(data)
		if err != nil || len(certs) != 1 {
			return errors.New("invalid STI-CA list root entry")
		}
		roots = append(roots, certs[0])
	}
	pool, err := rootPool(roots)
	if err != nil {
		return err
	}
	crl, crlSignerExpiry, err := p.loadCRL(ctx, download, now)
	if err != nil {
		return err
	}
	revoked, err := revocationEntries(crl)
	if err != nil {
		return err
	}
	if current := p.trust.Load(); current != nil && (*list.Sequence < current.sequence || crl.ThisUpdate.Before(current.crlUpdated)) {
		return errors.New("STI trust document rollback")
	}
	p.trust.Store(&trustSnapshot{
		roots: pool, revoked: revoked, sequence: *list.Sequence, crlUpdated: crl.ThisUpdate,
		expires: earliest(time.Unix(list.Expiry, 0), crl.NextUpdate, listSignerExpiry, crlSignerExpiry),
	})
	return nil
}

func (p *profile) loadCAList(ctx context.Context, download downloadFunc, now time.Time) (caList, time.Time, error) {
	var list caList
	data, err := download(ctx, p.config.CAListURL, maxTrustDocument)
	if err != nil {
		return list, time.Time{}, fmt.Errorf("fetch STI-CA list: %w", err)
	}
	var token jws
	if data = bytes.TrimSpace(data); bytes.HasPrefix(data, []byte("{")) {
		var flat struct {
			Protected string `json:"protected"`
			Payload   string `json:"payload"`
			Signature string `json:"signature"`
		}
		if err := decodeJSONObject(data, &flat); err != nil {
			return list, time.Time{}, errors.New("invalid flattened CA list JWS")
		}
		token = jws{flat.Protected, flat.Payload, flat.Signature}
	} else {
		token, err = compactJWS(string(data))
		if err != nil {
			return list, time.Time{}, err
		}
	}
	protected, err := token.header()
	if err != nil || protected.Algorithm != "ES256" || !strings.EqualFold(protected.Type, "JWT") || !publicURL(protected.CertURL) {
		return list, time.Time{}, errors.New("invalid protected CA list header")
	}
	signer, expiry, err := p.paSigner(ctx, download, protected.CertURL, now)
	if err != nil || signer.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !token.verify(signer.PublicKey) {
		return list, time.Time{}, errors.New("CA list signature or PA certificate chain invalid")
	}
	if _, err := decodeObject(token.payload, &list); err != nil || list.Version != "1.0" || list.Sequence == nil ||
		*list.Sequence < 0 || !now.Before(time.Unix(list.Expiry, 0)) || len(list.Roots) == 0 {
		return list, time.Time{}, errors.New("invalid, expired, or unsupported CA list")
	}
	return list, expiry, nil
}

func (p *profile) paSigner(ctx context.Context, download downloadFunc, location string, now time.Time) (*x509.Certificate, time.Time, error) {
	data, err := download(ctx, location, maxCertChain)
	if err != nil {
		return nil, time.Time{}, err
	}
	certs, err := parseCertificates(data)
	if err != nil {
		return nil, time.Time{}, err
	}
	chains, err := certificateChains(certs[0], certs[1:], p.paRoots, now)
	if err != nil {
		return nil, time.Time{}, err
	}
	var expiry time.Time
	for _, chain := range chains {
		validUntil := chain[0].NotAfter
		for _, cert := range chain[1:] {
			validUntil = earliest(validUntil, cert.NotAfter)
		}
		if validUntil.After(expiry) {
			expiry = validUntil
		}
	}
	return certs[0], expiry, nil
}

var (
	oidAIA               = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 1, 1}
	oidCAIssuers         = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 48, 2}
	oidCertificateIssuer = asn1.ObjectIdentifier{2, 5, 29, 29}
	oidDeltaCRL          = asn1.ObjectIdentifier{2, 5, 29, 27}
	oidIssuingDP         = asn1.ObjectIdentifier{2, 5, 29, 28}
)

func (p *profile) loadCRL(ctx context.Context, download downloadFunc, now time.Time) (*x509.RevocationList, time.Time, error) {
	data, err := download(ctx, p.config.CRLURL, maxTrustDocument)
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("fetch STI-PA CRL: %w", err)
	}
	if block, rest := pem.Decode(data); block != nil && block.Type == "X509 CRL" && len(bytes.TrimSpace(rest)) == 0 {
		data = block.Bytes
	}
	crl, err := x509.ParseRevocationList(data)
	if err != nil || !now.Before(crl.NextUpdate) || now.Before(crl.ThisUpdate) {
		return nil, time.Time{}, errors.New("invalid, stale, or future STI-PA CRL")
	}
	for _, extension := range crl.Extensions {
		if !extension.Id.Equal(oidAIA) {
			continue
		}
		var descriptions []struct {
			Method   asn1.ObjectIdentifier
			Location asn1.RawValue
		}
		rest, err := asn1.Unmarshal(extension.Value, &descriptions)
		if err != nil || len(rest) != 0 {
			break
		}
		for _, description := range descriptions {
			location := string(description.Location.Bytes)
			if !description.Method.Equal(oidCAIssuers) || description.Location.Class != asn1.ClassContextSpecific ||
				description.Location.Tag != 6 || !publicURL(location) {
				continue
			}
			signer, expiry, err := p.paSigner(ctx, download, location, now)
			if err == nil && signer.KeyUsage&x509.KeyUsageCRLSign != 0 && bytes.Equal(crl.RawIssuer, signer.RawSubject) &&
				bytes.Equal(crl.AuthorityKeyId, signer.SubjectKeyId) &&
				signer.CheckSignature(crl.SignatureAlgorithm, crl.RawTBSRevocationList, crl.Signature) == nil {
				return crl, expiry, nil
			}
		}
	}
	return nil, time.Time{}, errors.New("CRL signature or PA certificate chain invalid")
}

func revocationEntries(crl *x509.RevocationList) (map[revocationKey]struct{}, error) {
	for _, extension := range crl.Extensions {
		switch {
		case extension.Id.Equal(oidDeltaCRL):
			return nil, errors.New("delta STI CRL is unsupported")
		case extension.Id.Equal(oidIssuingDP):
			var point asn1.RawValue
			rest, err := asn1.Unmarshal(extension.Value, &point)
			if err != nil || len(rest) != 0 || point.Tag != asn1.TagSequence || point.Class != asn1.ClassUniversal {
				return nil, errors.New("invalid CRL issuing distribution point")
			}
			for fields := point.Bytes; len(fields) != 0; {
				var field asn1.RawValue
				fields, err = asn1.Unmarshal(fields, &field)
				if err != nil || field.Class != asn1.ClassContextSpecific || (field.Tag != 0 && field.Tag != 4) {
					return nil, errors.New("unsupported scoped STI CRL")
				}
			}
		case extension.Critical:
			return nil, errors.New("unsupported critical STI CRL extension")
		}
	}
	entries := make(map[revocationKey]struct{}, len(crl.RevokedCertificateEntries))
	issuer := string(crl.RawIssuer)
	for _, entry := range crl.RevokedCertificateEntries {
		for _, extension := range entry.Extensions {
			if !extension.Id.Equal(oidCertificateIssuer) {
				if extension.Critical {
					return nil, errors.New("unsupported critical STI CRL entry extension")
				}
				continue
			}
			var names []asn1.RawValue
			rest, err := asn1.Unmarshal(extension.Value, &names)
			if err != nil || len(rest) != 0 || len(names) != 1 || names[0].Class != asn1.ClassContextSpecific || names[0].Tag != 4 {
				return nil, errors.New("invalid CRL certificate issuer name")
			}
			issuer = string(names[0].Bytes)
		}
		entries[revocationKey{issuer, entry.SerialNumber.String()}] = struct{}{}
	}
	return entries, nil
}

func parseCertificates(data []byte) ([]*x509.Certificate, error) {
	trimmed := bytes.TrimSpace(data)
	if !bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		cert, err := x509.ParseCertificate(data)
		if err != nil {
			return nil, err
		}
		return []*x509.Certificate{cert}, nil
	}
	data = trimmed
	var certs []*x509.Certificate
	for len(data) != 0 {
		block, rest := pem.Decode(data)
		if block == nil || block.Type != "CERTIFICATE" || len(certs) == 32 {
			return nil, errors.New("invalid PEM certificate chain")
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, err
		}
		certs = append(certs, cert)
		data = bytes.TrimSpace(rest)
	}
	return certs, nil
}

func rootPool(certs []*x509.Certificate) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	for _, root := range certs {
		if !bytes.Equal(root.RawSubject, root.RawIssuer) || root.CheckSignatureFrom(root) != nil {
			return nil, errors.New("trust anchor must be a self-signed CA")
		}
		pool.AddCert(root)
	}
	return pool, nil
}

func certificateChains(leaf *x509.Certificate, intermediates []*x509.Certificate, roots *x509.CertPool, at time.Time) ([][]*x509.Certificate, error) {
	pool := x509.NewCertPool()
	for _, cert := range intermediates {
		pool.AddCert(cert)
	}
	return leaf.Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: pool, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	})
}

func earliest(first time.Time, times ...time.Time) time.Time {
	for _, value := range times {
		if value.Before(first) {
			first = value
		}
	}
	return first
}
