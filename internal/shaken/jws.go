package shaken

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
)

type jws struct {
	protected string
	payload   string
	signature string
}

type jwsHeader struct {
	Algorithm string `json:"alg"`
	Type      string `json:"typ"`
	Profile   string `json:"ppt"`
	CertURL   string `json:"x5u"`
}

func compactJWS(value string) (jws, error) {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return jws{}, errors.New("expected a full JWS")
	}
	return jws{parts[0], parts[1], parts[2]}, nil
}

func (j jws) header() (jwsHeader, error) {
	var header jwsHeader
	fields, err := decodeObject(j.protected, &header)
	if err != nil || fields["crit"] || fields["b64"] {
		return header, errors.New("invalid or unsupported JWS protected header")
	}
	return header, nil
}

func (j jws) verify(publicKey any) bool {
	key, ok := publicKey.(*ecdsa.PublicKey)
	if !ok || key.Curve != elliptic.P256() {
		return false
	}
	sig, err := base64.RawURLEncoding.Strict().DecodeString(j.signature)
	if err != nil || len(sig) != 64 {
		return false
	}
	digest := sha256.Sum256([]byte(j.protected + "." + j.payload))
	return ecdsa.Verify(key, digest[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
}

func decodeObject(segment string, value any) (map[string]bool, error) {
	data, err := base64.RawURLEncoding.Strict().DecodeString(segment)
	if err != nil {
		return nil, errors.New("invalid JWS JSON encoding")
	}
	fields, err := objectFields(data)
	if err != nil {
		return nil, err
	}
	return fields, json.Unmarshal(data, value)
}

func decodeJSONObject(data []byte, value any) error {
	if _, err := objectFields(data); err != nil {
		return err
	}
	return json.Unmarshal(data, value)
}

func objectFields(data []byte) (map[string]bool, error) {
	if !json.Valid(data) {
		return nil, errors.New("invalid JWS JSON encoding")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	if token, err := decoder.Token(); err != nil || token != json.Delim('{') {
		return nil, errors.New("JWS JSON must be an object")
	}
	fields := make(map[string]bool)
	for decoder.More() {
		token, err := decoder.Token()
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(token.(string))
		if fields[key] {
			return nil, errors.New("duplicate JWS field")
		}
		fields[key] = true
		var item json.RawMessage
		if err := decoder.Decode(&item); err != nil {
			return nil, err
		}
	}
	return fields, nil
}
