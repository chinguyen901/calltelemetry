// Package mtls loads TLS credentials and identifies authenticated peers.
package mtls

import (
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
)

func ServerConfig(certFile, keyFile, clientCAFile string) (*tls.Config, error) {
	config, roots, err := loadConfig(certFile, keyFile, clientCAFile)
	if err != nil {
		return nil, err
	}
	config.ClientAuth = tls.RequireAndVerifyClientCert
	config.ClientCAs = roots
	return config, nil
}

func ClientConfig(certFile, keyFile, serverCAFile string) (*tls.Config, error) {
	config, roots, err := loadConfig(certFile, keyFile, serverCAFile)
	if err != nil {
		return nil, err
	}
	config.RootCAs = roots
	return config, nil
}

func loadConfig(certFile, keyFile, caFile string) (*tls.Config, *x509.CertPool, error) {
	certificate, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, nil, fmt.Errorf("load TLS key pair: %w", err)
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, nil, fmt.Errorf("read TLS CA bundle: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, nil, errors.New("TLS CA bundle must contain a PEM certificate")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{certificate},
	}, roots, nil
}

func Fingerprint(raw []byte) [sha256.Size]byte {
	return sha256.Sum256(raw)
}

func ParseFingerprint(value string) ([sha256.Size]byte, error) {
	raw, err := hex.DecodeString(strings.ReplaceAll(value, ":", ""))
	if err != nil || len(raw) != sha256.Size {
		return [sha256.Size]byte{}, errors.New("expected a SHA-256 certificate fingerprint")
	}
	return [sha256.Size]byte(raw), nil
}

func PeerFingerprint(state *tls.ConnectionState) ([sha256.Size]byte, bool) {
	if state == nil || len(state.VerifiedChains) == 0 || len(state.VerifiedChains[0]) == 0 {
		return [sha256.Size]byte{}, false
	}
	return Fingerprint(state.VerifiedChains[0][0].Raw), true
}
