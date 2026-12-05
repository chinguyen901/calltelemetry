// Package parserapi receives SBC observations and forwards parsed INVITEs.
package parserapi

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"

	"calltelemetry/internal/mtls"
	"calltelemetry/internal/sipparser"
)

type credentials struct {
	CertFile string `json:"certificate_file"`
	KeyFile  string `json:"key_file"`
	CAFile   string `json:"ca_file"`
}

type parserSettings struct {
	Method  string          `json:"method"`
	Options json.RawMessage `json:"options"`
}

type sbcSettings struct {
	Fingerprint   string   `json:"certificate_sha256"`
	Trunks        []string `json:"trunks"`
	TrustIdentity bool     `json:"trust_identity_evidence"`
}

type centerSettings struct {
	ID      string                    `json:"id"`
	Backend backendSettings           `json:"backend"`
	Trunks  map[string]parserSettings `json:"trunks"`
	SBCs    []sbcSettings             `json:"sbcs"`
}

type settings struct {
	ListenAddress string           `json:"listen_address"`
	TLS           credentials      `json:"tls"`
	Centers       []centerSettings `json:"call_centers"`
	HEP3          *hepSettings     `json:"hep3"`
}

type route struct {
	trunks        map[string]sipparser.Parser
	backend       *backend
	trustIdentity bool
}

type Service struct {
	Address    string
	TLSConfig  *tls.Config
	HEPAddress netip.AddrPort

	routes    map[[sha256.Size]byte]route
	hepRoutes map[hepSender]hepRoute
	slots     chan struct{}
}

func Load(path, mode string, methods map[string]sipparser.Factory) (*Service, error) {
	if mode != "https" && mode != "hep3" && mode != "both" {
		return nil, errors.New("mode must be https, hep3, or both")
	}
	httpsEnabled := mode != "hep3"
	hepEnabled := mode != "https"
	config, err := readSettings(path)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(path)
	service := &Service{
		routes: make(map[[sha256.Size]byte]route), slots: make(chan struct{}, 128),
	}
	if httpsEnabled {
		if config.ListenAddress == "" {
			config.ListenAddress = "127.0.0.1:8081"
		}
		if _, _, err := net.SplitHostPort(config.ListenAddress); err != nil {
			return nil, fmt.Errorf("invalid listen_address: %w", err)
		}
		certFile, keyFile, caFile := config.TLS.paths(dir)
		service.TLSConfig, err = mtls.ServerConfig(certFile, keyFile, caFile)
		if err != nil {
			return nil, fmt.Errorf("configure parser listener TLS: %w", err)
		}
		service.Address = config.ListenAddress
	}
	if hepEnabled && config.HEP3 == nil {
		return nil, errors.New("HEP3 mode requires a hep3 configuration")
	}
	centers := make(map[string]route)
	backendClients := make(map[[sha256.Size]byte]bool)
	for _, center := range config.Centers {
		if _, exists := centers[center.ID]; center.ID == "" || exists {
			return nil, errors.New("call center IDs must be nonempty and unique")
		}
		client, fingerprint, err := newBackend(dir, center.Backend)
		if err != nil {
			return nil, fmt.Errorf("call center %q backend: %w", center.ID, err)
		}
		if backendClients[fingerprint] {
			return nil, fmt.Errorf("call center %q must use a distinct backend client certificate", center.ID)
		}
		backendClients[fingerprint] = true
		parsers, err := configureTrunks(center, methods)
		if err != nil {
			return nil, fmt.Errorf("call center %q: %w", center.ID, err)
		}
		configured := route{trunks: parsers, backend: client}
		centers[center.ID] = configured
		if httpsEnabled && (!hepEnabled || len(center.SBCs) > 0) {
			if err := service.addSBCRoutes(center.SBCs, configured); err != nil {
				return nil, fmt.Errorf("call center %q: %w", center.ID, err)
			}
		}
	}
	if httpsEnabled && len(service.routes) == 0 {
		return nil, errors.New("HTTPS mode requires at least one SBC grant")
	}
	if hepEnabled {
		if err := service.configureHEP(dir, *config.HEP3, centers); err != nil {
			return nil, fmt.Errorf("configure HEP3 listener: %w", err)
		}
	}
	return service, nil
}

func configureTrunks(center centerSettings, methods map[string]sipparser.Factory) (map[string]sipparser.Parser, error) {
	if len(center.Trunks) == 0 {
		return nil, errors.New("at least one trunk is required")
	}
	parsers := make(map[string]sipparser.Parser, len(center.Trunks))
	for trunk, config := range center.Trunks {
		if trunk == "" {
			return nil, errors.New("trunk IDs must be nonempty")
		}
		factory, exists := methods[config.Method]
		if !exists {
			return nil, fmt.Errorf("trunk %q uses unknown parser method %q", trunk, config.Method)
		}
		parser, err := factory(config.Options)
		if err != nil {
			return nil, fmt.Errorf("configure parser for trunk %q: %w", trunk, err)
		}
		parsers[trunk] = parser
	}
	return parsers, nil
}

func (s *Service) addSBCRoutes(sbcs []sbcSettings, center route) error {
	if len(sbcs) == 0 {
		return errors.New("at least one SBC grant is required")
	}
	for _, sbc := range sbcs {
		fingerprint, err := mtls.ParseFingerprint(sbc.Fingerprint)
		if err != nil {
			return err
		}
		if _, exists := s.routes[fingerprint]; exists {
			return errors.New("each SBC certificate must belong to exactly one grant")
		}
		if len(sbc.Trunks) == 0 {
			return errors.New("each SBC grant requires at least one allowed trunk")
		}
		assigned := route{trunks: make(map[string]sipparser.Parser), backend: center.backend, trustIdentity: sbc.TrustIdentity}
		for _, trunk := range sbc.Trunks {
			parser, exists := center.trunks[trunk]
			if !exists {
				return fmt.Errorf("SBC grant refers to unconfigured trunk %q", trunk)
			}
			assigned.trunks[trunk] = parser
		}
		s.routes[fingerprint] = assigned
	}
	return nil
}

func readSettings(path string) (settings, error) {
	var config settings
	file, err := os.Open(path)
	if err != nil {
		return config, fmt.Errorf("open parser configuration: %w", err)
	}
	defer file.Close()
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil {
		return config, fmt.Errorf("read parser configuration: %w", err)
	}
	if len(raw) > limit {
		return config, errors.New("parser configuration exceeds 1 MiB")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&config); err != nil {
		return config, fmt.Errorf("decode parser configuration: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return config, errors.New("expected one parser configuration object")
	}
	if len(config.Centers) == 0 {
		return config, errors.New("at least one call center is required")
	}
	return config, nil
}

func (c credentials) paths(dir string) (cert, key, ca string) {
	return resolvePath(dir, c.CertFile), resolvePath(dir, c.KeyFile), resolvePath(dir, c.CAFile)
}

func resolvePath(dir, path string) string {
	if path == "" || filepath.IsAbs(path) {
		return path
	}
	return filepath.Join(dir, path)
}
