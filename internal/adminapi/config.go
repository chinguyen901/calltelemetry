package adminapi

import (
	"cmp"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"

	"calltelemetry/internal/evaluation"
)

const SchemaVersion = 1

var (
	ErrTenantNotFound = errors.New("tenant does not exist")
	ErrTrunkNotFound  = errors.New("trunk does not exist")
	ErrStaleConfig    = errors.New("configuration has changed")
)

type InvalidConfig string

func (e InvalidConfig) Error() string { return string(e) }

type Bundle struct {
	SchemaVersion int         `json:"schema_version"`
	Trunks        []Trunk     `json:"trunks"`
	Indicators    []Indicator `json:"indicators"`
}

type Trunk struct {
	ID                 string   `json:"trunk_id"`
	PolicyVersion      string   `json:"policy_version,omitempty"`
	VerifyAt           int      `json:"verify_at"`
	RejectUnauthorized bool     `json:"reject_unauthorized_peer"`
	Velocity           Velocity `json:"velocity"`
	Identity           Feature  `json:"identity"`
	Peers              []Peer   `json:"peers"`
}

type Feature struct {
	Enabled  bool `json:"enabled"`
	Required bool `json:"required"`
}

type Velocity struct {
	Feature
	Caller10sLimit int `json:"caller_10s_limit"`
	Caller60sLimit int `json:"caller_60s_limit"`
	Peer60sLimit   int `json:"peer_60s_limit"`
}

type Peer struct {
	Network   string `json:"network"`
	Transport string `json:"transport"`
}

type Indicator struct {
	Kind           string     `json:"kind"`
	Value          string     `json:"value"`
	Source         string     `json:"source"`
	Confidence     int        `json:"confidence"`
	ConfirmedFraud bool       `json:"confirmed_fraud"`
	ExpiresAt      *time.Time `json:"expires_at"`
}

type IndicatorKey struct {
	Kind, Value, Source string
}

func (i Indicator) Key() IndicatorKey { return IndicatorKey{i.Kind, i.Value, i.Source} }

func (b Bundle) ETag() (string, error) {
	data, err := json.Marshal(b)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%q", fmt.Sprintf("%x", sha256.Sum256(data))), nil
}

func (b *Bundle) Sort() {
	for i := range b.Trunks {
		sortPeers(b.Trunks[i].Peers)
	}
	slices.SortFunc(b.Trunks, func(a, b Trunk) int { return cmp.Compare(a.ID, b.ID) })
	slices.SortFunc(b.Indicators, func(a, b Indicator) int {
		return cmp.Or(cmp.Compare(a.Kind, b.Kind), cmp.Compare(a.Value, b.Value), cmp.Compare(a.Source, b.Source))
	})
}

func sortPeers(peers []Peer) {
	slices.SortFunc(peers, func(a, b Peer) int {
		return cmp.Or(cmp.Compare(a.Network, b.Network), cmp.Compare(a.Transport, b.Transport))
	})
}

func (b *Bundle) validate(replace bool) error {
	if b.SchemaVersion != SchemaVersion {
		return InvalidConfig("schema_version must be 1")
	}
	if replace && (b.Trunks == nil || b.Indicators == nil) {
		return InvalidConfig("replace import requires both trunks and indicators arrays")
	}
	trunks := make(map[string]struct{}, len(b.Trunks))
	for i := range b.Trunks {
		trunk := &b.Trunks[i]
		if err := trunk.validate(); err != nil {
			return InvalidConfig(fmt.Sprintf("trunks[%d]: %s", i, err))
		}
		if _, exists := trunks[trunk.ID]; exists {
			return InvalidConfig(fmt.Sprintf("trunks[%d] duplicates a trunk ID", i))
		}
		trunks[trunk.ID] = struct{}{}
	}
	indicators := make(map[IndicatorKey]struct{}, len(b.Indicators))
	for i := range b.Indicators {
		indicator := &b.Indicators[i]
		if err := indicator.validate(); err != nil {
			return InvalidConfig(fmt.Sprintf("indicators[%d]: %s", i, err))
		}
		key := indicator.Key()
		if _, exists := indicators[key]; exists {
			return InvalidConfig(fmt.Sprintf("indicators[%d] duplicates an indicator key", i))
		}
		indicators[key] = struct{}{}
	}
	return nil
}

func (t *Trunk) validate() error {
	switch {
	case !validText(t.ID, 128):
		return InvalidConfig("invalid trunk_id")
	case t.VerifyAt < 1 || t.VerifyAt > 100:
		return InvalidConfig("verify_at must be between 1 and 100")
	case t.Velocity.Required && !t.Velocity.Enabled:
		return InvalidConfig("required velocity must be enabled")
	case t.Identity.Required && !t.Identity.Enabled:
		return InvalidConfig("required identity must be enabled")
	case !validLimit(t.Velocity.Caller10sLimit) || !validLimit(t.Velocity.Caller60sLimit) || !validLimit(t.Velocity.Peer60sLimit):
		return InvalidConfig("velocity limits must be positive 32-bit integers")
	case t.Peers == nil:
		return InvalidConfig("peers must be an array")
	}
	peers := make(map[Peer]struct{}, len(t.Peers))
	for i, peer := range t.Peers {
		prefix, err := netip.ParsePrefix(peer.Network)
		if err != nil || prefix != prefix.Masked() || (prefix.Addr().Is4In6() && prefix.Bits() < 96) {
			return InvalidConfig(fmt.Sprintf("peers[%d] must have a valid CIDR network", i))
		}
		switch peer.Transport {
		case "udp", "tcp", "tls", "sctp", "ws", "wss":
		default:
			return InvalidConfig(fmt.Sprintf("peers[%d] has an unsupported transport", i))
		}
		peer.Network = prefix.String()
		if _, exists := peers[peer]; exists {
			return InvalidConfig(fmt.Sprintf("peers[%d] duplicates a network and transport", i))
		}
		peers[peer] = struct{}{}
		t.Peers[i] = peer
	}
	sortPeers(t.Peers)
	return nil
}

func (i *Indicator) validate() error {
	switch {
	case !validText(i.Source, 128) || !validText(i.Value, 254):
		return InvalidConfig("invalid indicator value or source")
	case i.Confidence < 0 || i.Confidence > 100:
		return InvalidConfig("confidence must be between 0 and 100")
	case i.ConfirmedFraud && i.Kind != "phone":
		return InvalidConfig("confirmed_fraud requires a phone indicator")
	}
	switch i.Kind {
	case "peer_ip":
		prefix, err := netip.ParsePrefix(i.Value)
		if err != nil {
			addr, addrErr := netip.ParseAddr(i.Value)
			if addrErr != nil || addr.Zone() != "" {
				return InvalidConfig("peer_ip requires an IP address or CIDR")
			}
		} else if prefix.Addr().Is4In6() && prefix.Bits() < 96 {
			return InvalidConfig("invalid IPv4-mapped indicator prefix")
		}
	case "phone":
		if !evaluation.ValidNumber(i.Value) {
			return InvalidConfig("phone requires an E.164 number")
		}
	case "domain":
		if _, ok := evaluation.NormalizeDomain(i.Value); !ok {
			return InvalidConfig("invalid domain indicator")
		}
	default:
		return InvalidConfig("kind must be peer_ip, phone, or domain")
	}
	if i.ExpiresAt != nil {
		utc := i.ExpiresAt.UTC().Truncate(time.Microsecond)
		if utc.Year() < 1 || utc.Year() > 9999 {
			return InvalidConfig("expires_at is outside the supported timestamp range")
		}
		i.ExpiresAt = &utc
	}
	return nil
}

func validText(value string, maximum int) bool {
	return len(value) > 0 && len(value) <= maximum && strings.TrimSpace(value) == value && !strings.ContainsFunc(value, unicode.IsControl)
}

func validLimit(limit int) bool { return limit >= 1 && limit <= math.MaxInt32 }

func (b *Bundle) putTrunk(trunk Trunk) {
	index := slices.IndexFunc(b.Trunks, func(value Trunk) bool { return trunk.ID == value.ID })
	if index == -1 {
		b.Trunks = append(b.Trunks, trunk)
		return
	}
	b.Trunks[index] = trunk
}

func (b *Bundle) merge(incoming Bundle) {
	trunks := make(map[string]Trunk, len(b.Trunks)+len(incoming.Trunks))
	for _, trunk := range b.Trunks {
		trunks[trunk.ID] = trunk
	}
	for _, trunk := range incoming.Trunks {
		trunks[trunk.ID] = trunk
	}
	b.Trunks = make([]Trunk, 0, len(trunks))
	for _, trunk := range trunks {
		b.Trunks = append(b.Trunks, trunk)
	}
	indicators := make(map[IndicatorKey]Indicator, len(b.Indicators)+len(incoming.Indicators))
	for _, indicator := range b.Indicators {
		indicators[indicator.Key()] = indicator
	}
	for _, indicator := range incoming.Indicators {
		indicators[indicator.Key()] = indicator
	}
	b.Indicators = make([]Indicator, 0, len(indicators))
	for _, indicator := range indicators {
		b.Indicators = append(b.Indicators, indicator)
	}
}
