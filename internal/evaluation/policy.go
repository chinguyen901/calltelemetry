package evaluation

import (
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

type Scope struct {
	Tenant string
	Trunk  string
}

type Peer struct {
	Network   netip.Prefix
	Transport string
}

type VelocityPolicy struct {
	Required       bool
	Caller10sLimit int
	Caller60sLimit int
	Peer60sLimit   int
}

type IdentityPolicy struct {
	Required bool
}

type Policy struct {
	Version            string
	Peers              []Peer
	VerifyAt           int
	RejectUnauthorized bool
	Velocity           *VelocityPolicy
	Identity           *IdentityPolicy
	Rules              RuleSet
}

func (p Policy) Authorizes(ingress Ingress) bool {
	for _, peer := range p.Peers {
		if peer.Transport == ingress.Transport && peer.Network.Contains(ingress.SourceIP.Unmap()) {
			return true
		}
	}
	return false
}

type Indicator struct {
	Source         string
	Confidence     int
	ConfirmedFraud bool
	ExpiresAt      time.Time
}

type Intelligence struct {
	Networks map[netip.Prefix][]Indicator
	Numbers  map[string][]Indicator
	Domains  map[string][]Indicator
}

// Snapshot is immutable once published.
type Snapshot struct {
	LoadedAt     time.Time
	Policies     map[Scope]*Policy
	Intelligence map[string]*Intelligence
}

func TransactionKey(scope Scope, sip SIP) string {
	parts := []string{scope.Tenant, scope.Trunk, sip.CallID, strconv.FormatUint(uint64(*sip.CSeq), 10), sip.ViaBranch, sip.FromTag}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}
