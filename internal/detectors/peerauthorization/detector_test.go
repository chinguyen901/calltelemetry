package peerauthorization

import (
	"context"
	"net/netip"
	"testing"

	"calltelemetry/internal/evaluation"
)

// The detector must only clear a call whose socket matches one of the trunk's
// configured peers on both network and transport.
func TestDetectorAuthorizesOnlyConfiguredPeerAndTransport(t *testing.T) {
	policy := &evaluation.Policy{Peers: []evaluation.Peer{
		{Network: netip.MustParsePrefix("192.0.2.0/24"), Transport: "udp"},
	}}
	for _, test := range []struct {
		name      string
		ip        string
		transport string
		want      evaluation.CheckStatus
	}{
		{"configured network and transport", "192.0.2.10", "udp", evaluation.Clear},
		{"IPv4-mapped IPv6 address is unmapped first", "::ffff:192.0.2.10", "udp", evaluation.Clear},
		{"right network, wrong transport", "192.0.2.10", "tcp", evaluation.Match},
		{"outside every network", "198.51.100.1", "udp", evaluation.Match},
	} {
		t.Run(test.name, func(t *testing.T) {
			input := evaluation.CheckInput{Policy: policy, Observation: evaluation.Request{
				Ingress: evaluation.Ingress{SourceIP: netip.MustParseAddr(test.ip), Transport: test.transport},
			}}
			result := Detector{}.Evaluate(context.Background(), input)
			if result.Status != test.want {
				t.Fatalf("status %q, want %q", result.Status, test.want)
			}
			if test.want == evaluation.Match {
				if len(result.Findings) != 1 || result.Findings[0].Code != evaluation.PeerUnauthorized || result.Findings[0].Points != 70 {
					t.Fatalf("findings %+v, want one PEER_UNAUTHORIZED worth 70 points", result.Findings)
				}
			}
		})
	}
}
