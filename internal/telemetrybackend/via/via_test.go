package via

import (
	"net/netip"
	"slices"
	"testing"
)

func TestParse(t *testing.T) {
	for _, test := range []struct {
		value string
		want  Hop
		ok    bool
	}{
		{"SIP/2.0/UDP 203.0.113.5:5060;branch=z9hG4bK776;rport", Hop{Transport: "UDP", Host: "203.0.113.5", Port: 5060, Branch: "z9hG4bK776"}, true},
		{"SIP/2.0/tls proxy.example.net;branch=z9hG4bKa;received=198.51.100.7", Hop{Transport: "TLS", Host: "proxy.example.net", Branch: "z9hG4bKa", Received: "198.51.100.7"}, true},
		{"SIP/2.0/TCP [2001:db8::1]:5061;branch=z9hG4bKb", Hop{Transport: "TCP", Host: "[2001:db8::1]", Port: 5061, Branch: "z9hG4bKb"}, true},
		{"SIP/2.0/UDP 203.0.113.5", Hop{Transport: "UDP", Host: "203.0.113.5"}, true},
		{"SIP/1.0/UDP 203.0.113.5;branch=x", Hop{}, false},
		{"203.0.113.5:5060;branch=x", Hop{}, false},
		{"SIP/2.0/UDP 203.0.113.5:99999;branch=x", Hop{}, false},
		{"SIP/2.0/UDP 2001:db8::1;branch=x", Hop{}, false},
		{"SIP/2.0/UDP ;branch=x", Hop{}, false},
	} {
		got, ok := Parse(test.value)
		if ok != test.ok || got != test.want {
			t.Errorf("Parse(%q) = %+v %v, want %+v %v", test.value, got, ok, test.want, test.ok)
		}
	}
}

func TestSplitSeparatesCommaJoinedHops(t *testing.T) {
	got := Split([]string{"SIP/2.0/UDP a;branch=z9hG4bK1, SIP/2.0/UDP b;branch=z9hG4bK2", " ", "SIP/2.0/UDP c;branch=z9hG4bK3"})
	if len(got) != 3 || got[1] != "SIP/2.0/UDP b;branch=z9hG4bK2" {
		t.Fatalf("Split = %q", got)
	}
}

func TestAnalyze(t *testing.T) {
	source := netip.MustParseAddr("203.0.113.5")
	policy := Policy{MaxHops: 3}
	for _, test := range []struct {
		name    string
		headers []string
		want    []string
	}{
		{"one matching hop", []string{"SIP/2.0/UDP 203.0.113.5:5060;branch=z9hG4bK1"}, nil},
		{"no Via headers", nil, nil},
		{"NAT: private sent-by is not a mismatch", []string{"SIP/2.0/UDP 192.168.1.20:5060;branch=z9hG4bK1"}, nil},
		{"hostname sent-by is not compared", []string{"SIP/2.0/UDP pbx.example.net;branch=z9hG4bK1"}, nil},
		// As Asterisk passes it on: PJSIP appends rport and received=<real
		// source> to the newest Via of every request, so only sent-by counts.
		{"Asterisk-annotated spoofed hop", []string{"SIP/2.0/UDP 198.51.100.9:5060;rport=15082;received=203.0.113.5;branch=z9hG4bK1"}, []string{SourceMismatch}},
		{"Asterisk-annotated honest hop", []string{"SIP/2.0/UDP 203.0.113.5:15083;rport=15083;received=203.0.113.5;branch=z9hG4bK1"}, nil},
		{"public sent-by from another address", []string{"SIP/2.0/UDP 198.51.100.9;branch=z9hG4bK1"}, []string{SourceMismatch}},
		{"only the newest hop is compared", []string{"SIP/2.0/UDP 203.0.113.5;branch=z9hG4bK1", "SIP/2.0/UDP 198.51.100.9;branch=z9hG4bK2"}, nil},
		{"missing branch", []string{"SIP/2.0/UDP 203.0.113.5"}, []string{Malformed}},
		{"garbage hop", []string{"hello"}, []string{Malformed}},
		{"too many hops", []string{"SIP/2.0/UDP 203.0.113.5;branch=z9hG4bK1, SIP/2.0/UDP a;branch=z9hG4bK2, SIP/2.0/UDP b;branch=z9hG4bK3, SIP/2.0/UDP c;branch=z9hG4bK4"}, []string{TooManyHops}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := policy.Analyze(test.headers, source).Findings; !slices.Equal(got, test.want) {
				t.Fatalf("findings %v, want %v", got, test.want)
			}
		})
	}
	if got := (Policy{}).Analyze([]string{"SIP/2.0/UDP 203.0.113.5;branch=z9hG4bK1, SIP/2.0/UDP a;branch=z9hG4bK2"}, source).Findings; got != nil {
		t.Fatalf("MaxHops 0 must disable the hop limit, got %v", got)
	}
}

func TestHopAddress(t *testing.T) {
	for value, want := range map[string]string{
		"SIP/2.0/UDP [2001:db8::1]:5061;branch=z9hG4bK1":                       "2001:db8::1",
		"SIP/2.0/UDP host.example;branch=z9hG4bK1;received=::ffff:203.0.113.5": "203.0.113.5",
		"SIP/2.0/UDP host.example;branch=z9hG4bK1":                             "",
	} {
		hop, _ := Parse(value)
		address, ok := hop.Address()
		if (want == "") == ok || (ok && address.String() != want) {
			t.Errorf("Address(%q) = %v %v, want %q", value, address, ok, want)
		}
	}
}
