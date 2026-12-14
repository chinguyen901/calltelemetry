// Package via checks the Via headers of an inbound INVITE. Each Via is one
// hop the request claims to have passed through, newest first, so they are
// claims written by upstream proxies: this package only looks for shapes
// that are rare in legitimate carrier traffic, never treats a hop as proof.
package via

import (
	"net/netip"
	"strconv"
	"strings"
)

// Hop is one parsed Via entry, such as
// "SIP/2.0/UDP 203.0.113.5:5060;branch=z9hG4bK776;rport".
type Hop struct {
	Transport string
	Host      string
	Port      int
	Branch    string
	// Received is the received= parameter a proxy adds when it saw the
	// packet come from another address than the one the hop claims.
	Received string
}

// Address returns the hop's IP literal: received= when present, otherwise
// the sent-by host. ok is false for a hostname.
func (h Hop) Address() (netip.Addr, bool) {
	for _, value := range []string{h.Received, h.Host} {
		if address, ok := parseIP(value); ok {
			return address, true
		}
	}
	return netip.Addr{}, false
}

// SentBy returns the address the hop claims for itself, ignoring received=.
func (h Hop) SentBy() (netip.Addr, bool) {
	return parseIP(h.Host)
}

func parseIP(value string) (netip.Addr, bool) {
	address, err := netip.ParseAddr(strings.Trim(value, "[]"))
	if err != nil {
		return netip.Addr{}, false
	}
	return address.Unmap(), true
}

// Parse reads one Via value. ok is false when it is not
// "SIP/2.0/<transport> <host>[:<port>]" followed by parameters.
func Parse(value string) (Hop, bool) {
	protocol, rest, found := strings.Cut(strings.TrimSpace(value), " ")
	parts := strings.Split(protocol, "/")
	if !found || len(parts) != 3 || !strings.EqualFold(parts[0], "SIP") || parts[1] != "2.0" || parts[2] == "" {
		return Hop{}, false
	}
	hop := Hop{Transport: strings.ToUpper(parts[2])}
	params := strings.Split(strings.TrimSpace(rest), ";")
	sentBy := strings.TrimSpace(params[0])
	if sentBy == "" || strings.ContainsAny(sentBy, " \t") {
		return Hop{}, false
	}
	host, port, err := splitHostPort(sentBy)
	if err != nil {
		return Hop{}, false
	}
	hop.Host, hop.Port = host, port
	for _, param := range params[1:] {
		name, value, _ := strings.Cut(strings.TrimSpace(param), "=")
		switch strings.ToLower(name) {
		case "branch":
			hop.Branch = value
		case "received":
			hop.Received = value
		}
	}
	return hop, true
}

// splitHostPort accepts host, host:port, [v6] and [v6]:port.
func splitHostPort(value string) (string, int, error) {
	host, portText := value, ""
	if strings.HasPrefix(value, "[") {
		end := strings.Index(value, "]")
		if end < 0 {
			return "", 0, strconv.ErrSyntax
		}
		host, portText = value[:end+1], strings.TrimPrefix(value[end+1:], ":")
		if value[end+1:] != "" && !strings.HasPrefix(value[end+1:], ":") {
			return "", 0, strconv.ErrSyntax
		}
	} else if strings.Count(value, ":") == 1 {
		host, portText, _ = strings.Cut(value, ":")
	} else if strings.Count(value, ":") > 1 {
		return "", 0, strconv.ErrSyntax // a bare IPv6 address must be bracketed
	}
	if host == "" || host == "[]" {
		return "", 0, strconv.ErrSyntax
	}
	if portText == "" {
		return host, 0, nil
	}
	port, err := strconv.Atoi(portText)
	if err != nil || port < 1 || port > 65535 {
		return "", 0, strconv.ErrSyntax
	}
	return host, port, nil
}

// Split turns the header values Asterisk returned into one value per hop: a
// single Via header line may carry several comma-separated hops.
func Split(headers []string) []string {
	var hops []string
	for _, header := range headers {
		for _, value := range strings.Split(header, ",") {
			if value = strings.TrimSpace(value); value != "" {
				hops = append(hops, value)
			}
		}
	}
	return hops
}

// Finding codes, scored in internal/telemetrybackend/event.go.
const (
	Malformed      = "VIA_MALFORMED"
	TooManyHops    = "VIA_TOO_MANY_HOPS"
	SourceMismatch = "VIA_SOURCE_MISMATCH"
)

// Policy holds the check's one threshold.
type Policy struct {
	MaxHops int
}

// Result is what Analyze found, plus the parsed hops so the caller can run
// its own lookups (such as the IP blacklist) on their addresses.
type Result struct {
	Hops     []Hop
	Findings []string
}

// Analyze checks the hops against the address the packet actually came from:
//   - VIA_MALFORMED: a hop is not a valid RFC 3261 Via or has no branch.
//     Real stacks always send both; hand-rolled scanners often do not.
//   - VIA_TOO_MANY_HOPS: more hops than the policy allows.
//   - VIA_SOURCE_MISMATCH: the newest hop's sent-by is a public IP other
//     than the one the packet came from. Private, loopback and hostname
//     values are skipped, because NAT rewrites the source without touching
//     Via. received= is ignored on this hop: Asterisk (PJSIP) adds
//     received=<real source> to it on every request, so it never differs.
func (p Policy) Analyze(headers []string, source netip.Addr) Result {
	var result Result
	malformed := false
	for _, value := range Split(headers) {
		hop, ok := Parse(value)
		if !ok || hop.Branch == "" {
			malformed = true
		}
		if ok {
			result.Hops = append(result.Hops, hop)
		}
	}
	if malformed {
		result.Findings = append(result.Findings, Malformed)
	}
	if p.MaxHops > 0 && len(Split(headers)) > p.MaxHops {
		result.Findings = append(result.Findings, TooManyHops)
	}
	if len(result.Hops) > 0 && source.IsValid() {
		if address, ok := result.Hops[0].SentBy(); ok && public(address) && address != source.Unmap() {
			result.Findings = append(result.Findings, SourceMismatch)
		}
	}
	return result
}

func public(address netip.Addr) bool {
	return address.IsGlobalUnicast() && !address.IsPrivate()
}
