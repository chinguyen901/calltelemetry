package mtls

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeCertificate creates a self-signed certificate and its key in dir and
// returns the certificate path, key path, and DER bytes.
func writeCertificate(t *testing.T, dir string) (string, string, []byte) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600)
	os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600)
	return certPath, keyPath, der
}

// The server must demand and verify a client certificate; the client must pin
// the given CA. Both refuse anything below TLS 1.2.
func TestServerAndClientConfig(t *testing.T) {
	cert, key, _ := writeCertificate(t, t.TempDir())
	server, err := ServerConfig(cert, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	if server.ClientAuth != tls.RequireAndVerifyClientCert || server.ClientCAs == nil || server.MinVersion != tls.VersionTLS12 {
		t.Fatalf("server config does not require verified client certificates: %+v", server)
	}
	client, err := ClientConfig(cert, key, cert)
	if err != nil {
		t.Fatal(err)
	}
	if client.RootCAs == nil || len(client.Certificates) != 1 {
		t.Fatal("client config is missing its CA pool or certificate")
	}
}

func TestConfigRejectsMissingOrEmptyFiles(t *testing.T) {
	dir := t.TempDir()
	cert, key, _ := writeCertificate(t, dir)
	empty := filepath.Join(dir, "empty.pem")
	os.WriteFile(empty, []byte("not a certificate"), 0o600)
	for name, args := range map[string][3]string{
		"missing key pair": {filepath.Join(dir, "none.pem"), key, cert},
		"missing CA":       {cert, key, filepath.Join(dir, "none.pem")},
		"CA without PEM":   {cert, key, empty},
	} {
		if _, err := ServerConfig(args[0], args[1], args[2]); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}

// Access files list fingerprints in either plain hex or colon-separated form.
func TestParseFingerprint(t *testing.T) {
	sum := sha256.Sum256([]byte("certificate"))
	plain := hex.EncodeToString(sum[:])
	var colon []string
	for i := 0; i < len(plain); i += 2 {
		colon = append(colon, strings.ToUpper(plain[i:i+2]))
	}
	for _, value := range []string{plain, strings.Join(colon, ":")} {
		got, err := ParseFingerprint(value)
		if err != nil || got != sum {
			t.Fatalf("ParseFingerprint(%q) = %x, %v", value, got, err)
		}
	}
	for _, bad := range []string{"", "abcd", plain + "00", "zz" + plain[2:]} {
		if _, err := ParseFingerprint(bad); err == nil {
			t.Errorf("ParseFingerprint(%q) accepted an invalid fingerprint", bad)
		}
	}
}

// Only the leaf of a verified chain identifies the peer; an unverified
// connection has no identity at all.
func TestPeerFingerprint(t *testing.T) {
	_, _, der := writeCertificate(t, t.TempDir())
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := PeerFingerprint(nil); ok {
		t.Fatal("nil connection state produced a fingerprint")
	}
	if _, ok := PeerFingerprint(&tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}); ok {
		t.Fatal("an unverified peer certificate produced a fingerprint")
	}
	got, ok := PeerFingerprint(&tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{leaf}}})
	if !ok || got != sha256.Sum256(der) {
		t.Fatal("verified leaf fingerprint is wrong")
	}
}
