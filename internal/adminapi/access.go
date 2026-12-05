package adminapi

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"calltelemetry/internal/mtls"
)

type Grant struct {
	Fingerprint string `json:"certificate_sha256"`
	Tenant      string `json:"tenant_id"`
	Write       bool   `json:"write"`
}

type Access map[[sha256.Size]byte]Grant

func LoadAccess(path string) (Access, error) {
	if path == "" {
		return nil, errors.New("ADMIN_ACCESS_FILE is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open admin access file: %w", err)
	}
	defer file.Close()

	const maxFileSize = 1 << 20
	data, err := io.ReadAll(io.LimitReader(file, maxFileSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxFileSize {
		return nil, errors.New("admin access file exceeds 1 MiB")
	}
	var grants []Grant
	if err := decodeJSON(data, &grants); err != nil || len(grants) == 0 {
		return nil, errors.New("admin access file must be a nonempty JSON array of grants")
	}
	access := make(Access, len(grants))
	for index, grant := range grants {
		fingerprint, err := mtls.ParseFingerprint(grant.Fingerprint)
		if err != nil || !validText(grant.Tenant, 128) {
			return nil, fmt.Errorf("invalid certificate fingerprint or tenant in admin grant %d", index+1)
		}
		if _, exists := access[fingerprint]; exists {
			return nil, fmt.Errorf("duplicate certificate fingerprint in admin grant %d", index+1)
		}
		access[fingerprint] = grant
	}
	return access, nil
}

func decodeJSON(body []byte, into any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(into); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("expected one JSON value")
	}
	return nil
}
