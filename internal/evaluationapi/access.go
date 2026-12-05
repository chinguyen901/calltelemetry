package evaluationapi

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/mtls"
)

type Access struct {
	grants map[[sha256.Size]byte]grant
}

type grant struct {
	Fingerprint   string                 `json:"certificate_sha256"`
	Tenant        string                 `json:"tenant_id"`
	Trunks        []string               `json:"trunks"`
	Operations    []evaluation.Operation `json:"operations"`
	TrustIdentity bool                   `json:"trust_identity_evidence"`
	AcceptSHAKEN  bool                   `json:"accept_shaken_evidence"`
}

func LoadAccess(path string) (*Access, error) {
	if path == "" {
		return nil, errors.New("SBC_ACCESS_FILE is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open SBC access file: %w", err)
	}
	defer file.Close()
	const maxAccessFile = 1 << 20
	payload, err := io.ReadAll(io.LimitReader(file, maxAccessFile+1))
	if err != nil {
		return nil, fmt.Errorf("read SBC access file: %w", err)
	}
	if len(payload) > maxAccessFile {
		return nil, errors.New("SBC access file exceeds 1 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(payload))
	decoder.DisallowUnknownFields()
	var grants []grant
	if err := decoder.Decode(&grants); err != nil || len(grants) == 0 {
		return nil, errors.New("SBC access file must contain a nonempty JSON array of grants")
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("SBC access file must contain one JSON value")
	}

	access := &Access{grants: make(map[[sha256.Size]byte]grant, len(grants))}
	for i, entry := range grants {
		fingerprint, err := mtls.ParseFingerprint(entry.Fingerprint)
		if err != nil {
			return nil, fmt.Errorf("SBC grant %d has an invalid certificate SHA-256 fingerprint", i+1)
		}
		if entry.Tenant == "" || len(entry.Trunks) == 0 || len(entry.Operations) == 0 {
			return nil, fmt.Errorf("SBC grant %d requires a tenant, trunks, and operations", i+1)
		}
		for _, op := range entry.Operations {
			if !op.Public() {
				return nil, fmt.Errorf("SBC grant %d contains an unknown operation", i+1)
			}
		}
		if _, exists := access.grants[fingerprint]; exists {
			return nil, fmt.Errorf("SBC grant %d duplicates a certificate fingerprint", i+1)
		}
		access.grants[fingerprint] = entry
	}
	return access, nil
}

func (a *Access) client(state *tls.ConnectionState) (grant, bool) {
	fingerprint, ok := mtls.PeerFingerprint(state)
	if !ok {
		return grant{}, false
	}
	entry, ok := a.grants[fingerprint]
	return entry, ok
}
