package parserapi

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"sync"

	"calltelemetry/internal/evaluation"
	"calltelemetry/internal/sipparser"
)

type hepSettings struct {
	ListenAddress string              `json:"listen_address"`
	Sources       []hepSourceSettings `json:"sources"`
}

type hepSourceSettings struct {
	CaptureID     *uint32 `json:"capture_id"`
	SourceIP      string  `json:"source_ip"`
	AuthKeyFile   string  `json:"auth_key_file"`
	CallCenterID  string  `json:"call_center_id"`
	TrunkID       string  `json:"trunk_id"`
	ForwardSHAKEN bool    `json:"forward_shaken"`
}

type hepSender struct {
	IP        netip.Addr
	CaptureID uint32
}

type hepRoute struct {
	keyHash       [sha256.Size]byte
	trunk         string
	parser        sipparser.Parser
	backend       *backend
	forwardSHAKEN bool
}

func (s *Service) configureHEP(dir string, config hepSettings, centers map[string]route) error {
	if config.ListenAddress == "" {
		config.ListenAddress = "127.0.0.1:9061"
	}
	address, err := netip.ParseAddrPort(config.ListenAddress)
	if err != nil || address.Port() == 0 || address.Addr().IsMulticast() {
		return errors.New("listen_address must be an IP address with a nonzero UDP port")
	}
	if len(config.Sources) == 0 {
		return errors.New("at least one HEP3 source is required")
	}
	routes := make(map[hepSender]hepRoute, len(config.Sources))
	for index, source := range config.Sources {
		ip, err := netip.ParseAddr(source.SourceIP)
		if err != nil || ip.Zone() != "" || ip.IsUnspecified() || ip.IsMulticast() || source.CaptureID == nil {
			return fmt.Errorf("sources[%d] requires a sender IP and capture_id", index)
		}
		sender := hepSender{IP: ip.Unmap(), CaptureID: *source.CaptureID}
		if _, exists := routes[sender]; exists {
			return fmt.Errorf("sources[%d] duplicates a sender IP and capture_id", index)
		}
		center := centers[source.CallCenterID]
		parser, exists := center.trunks[source.TrunkID]
		if !exists {
			return fmt.Errorf("sources[%d] refers to an unconfigured call center or trunk", index)
		}
		keyHash, err := hepKeyHash(resolvePath(dir, source.AuthKeyFile))
		if err != nil {
			return fmt.Errorf("sources[%d] auth_key_file: %w", index, err)
		}
		routes[sender] = hepRoute{keyHash: keyHash, trunk: source.TrunkID, parser: parser, backend: center.backend, forwardSHAKEN: source.ForwardSHAKEN}
	}
	s.HEPAddress = address
	s.hepRoutes = routes
	return nil
}

func hepKeyHash(path string) ([sha256.Size]byte, error) {
	var empty [sha256.Size]byte
	if path == "" {
		return empty, errors.New("path is required")
	}
	file, err := os.Open(path)
	if err != nil {
		return empty, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maxHEPSize+1))
	if err != nil {
		return empty, err
	}
	key := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	if len(raw) > maxHEPSize || len(key) == 0 {
		return empty, errors.New("key must be nonempty and fit in a HEP3 frame")
	}
	return sha256.Sum256(key), nil
}

func (s *Service) authenticateHEP(sender hepSender, key []byte) (hepRoute, bool) {
	route, exists := s.hepRoutes[sender]
	if !exists {
		return hepRoute{}, false
	}
	digest := sha256.Sum256(key)
	return route, subtle.ConstantTimeCompare(route.keyHash[:], digest[:]) == 1
}

// ServeHEP reads one HEP3 frame per UDP datagram. Cancellation closes the listener
// and waits for admitted packets to finish or cancel their backend requests.
func (s *Service) ServeHEP(ctx context.Context, conn *net.UDPConn, logger *slog.Logger) error {
	var workers sync.WaitGroup
	defer workers.Wait()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	buffer := make([]byte, maxHEPSize+1)
	for {
		n, peer, err := conn.ReadFromUDPAddrPort(buffer)
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("read HEP3 datagram: %w", err)
		}
		packet, err := decodeHEP(buffer[:n])
		if err != nil {
			logger.Debug("HEP3 datagram ignored", "peer", peer, "reason", err)
			continue
		}
		sender := hepSender{IP: peer.Addr().Unmap().WithZone(""), CaptureID: packet.captureID}
		route, allowed := s.authenticateHEP(sender, packet.authKey)
		if !allowed {
			logger.Debug("HEP3 sender denied", "peer", peer, "capture_id", packet.captureID)
			continue
		}
		if !bytes.HasPrefix(packet.payload, []byte("INVITE ")) {
			continue
		}
		select {
		case s.slots <- struct{}{}:
		default:
			logger.Debug("HEP3 INVITE dropped while parser is busy", "capture_id", packet.captureID)
			continue
		}
		input := evaluation.Request{
			RequestID: "hep-" + rand.Text(), Function: evaluation.Admission, ObservedAt: packet.observedAt,
			Ingress: evaluation.Ingress{
				TrunkID: route.trunk, SourceIP: packet.sourceIP, SourcePort: packet.sourcePort,
				Transport: packet.transport,
			},
		}
		raw := slices.Clone(packet.payload)
		captureID := packet.captureID
		workers.Go(func() {
			defer func() { <-s.slots }()
			evaluateHEP(ctx, logger.With("capture_id", captureID, "trunk_id", route.trunk), route, input, raw)
		})
	}
}

func evaluateHEP(ctx context.Context, logger *slog.Logger, route hepRoute, input evaluation.Request, raw []byte) {
	if route.forwardSHAKEN {
		input.SHAKEN = &evaluation.SHAKENObservation{}
	}
	if err := parseObservation(&input, raw, route.parser); err != nil {
		logger.Debug("HEP3 INVITE ignored", "reason", err)
		return
	}
	logger = logger.With("request_id", input.RequestID, "call_id", input.SIP.CallID)
	ctx, cancel := context.WithTimeout(ctx, backendBudget)
	defer cancel()
	status, _, err := route.backend.evaluate(ctx, input)
	if err != nil {
		logger.Warn("HEP3 evaluation failed", "error", err)
		return
	}
	if status != http.StatusOK {
		logger.Warn("HEP3 evaluation rejected", "backend_status", status)
		return
	}
	logger.Info("HEP3 INVITE evaluated", "backend_status", status, "observed_at", input.ObservedAt)
}
