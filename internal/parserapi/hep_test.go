package parserapi

import (
	"bytes"
	"encoding/binary"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"calltelemetry/internal/sipparser"
)

func TestDecodeHEP(t *testing.T) {
	for _, family := range []struct {
		name string
		id   byte
		ip   netip.Addr
	}{
		{"IPv4", 2, netip.MustParseAddr("192.0.2.10")},
		{"IPv6", 10, netip.MustParseAddr("2001:db8::10")},
	} {
		t.Run(family.name, func(t *testing.T) {
			chunks := hepTestChunks()
			chunks[hepFamily] = []byte{family.id}
			if family.id == 2 {
				chunks[hepIPv4Source] = family.ip.AsSlice()
			} else {
				delete(chunks, hepIPv4Source)
				delete(chunks, hepIPv4Destination)
				chunks[hepIPv6Source] = family.ip.AsSlice()
				chunks[hepIPv6Destination] = netip.MustParseAddr("2001:db8::20").AsSlice()
			}
			packet, err := decodeHEP(hepTestFrame(chunks))
			if err != nil {
				t.Fatal(err)
			}
			if packet.captureID != 2001 || packet.sourcePort != 5062 || packet.sourceIP != family.ip || packet.transport != "udp" ||
				!packet.observedAt.Equal(time.Unix(1_700_000_000, 123_456_000)) ||
				!bytes.Equal(packet.payload, chunks[hepPayload]) || !bytes.Equal(packet.authKey, chunks[hepAuthKey]) {
				t.Errorf("unexpected decoded packet: %+v", packet)
			}
		})
	}
}

func TestDecodeHEPRejectsInvalidFrames(t *testing.T) {
	valid := hepTestFrame(hepTestChunks())
	duplicate := binary.BigEndian.AppendUint16(append([]byte{}, valid...), 0)
	duplicate = binary.BigEndian.AppendUint16(duplicate, hepCaptureID)
	duplicate = binary.BigEndian.AppendUint16(duplicate, 10)
	duplicate = binary.BigEndian.AppendUint32(duplicate, 2002)
	binary.BigEndian.PutUint16(duplicate[4:6], uint16(len(duplicate)))
	badChunkLength := bytes.Clone(valid)
	binary.BigEndian.PutUint16(badChunkLength[10:12], 5)
	missingAuth := hepTestChunks()
	delete(missingAuth, hepAuthKey)
	badTime := hepTestChunks()
	badTime[hepMicroseconds] = binary.BigEndian.AppendUint32(nil, 1_000_000)
	for name, raw := range map[string][]byte{
		"short header": valid[:4], "wrong frame length": valid[:len(valid)-1],
		"short chunk": badChunkLength, "duplicate capture ID": duplicate,
		"missing auth": hepTestFrame(missingAuth), "bad timestamp": hepTestFrame(badTime),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := decodeHEP(raw); err == nil {
				t.Fatal("invalid frame accepted")
			}
		})
	}
}

func TestHEPSourceAuthentication(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hep.key"), []byte("test-key\r\n"), 0600); err != nil {
		t.Fatal(err)
	}
	var service Service
	id := uint32(2001)
	config := hepSettings{Sources: []hepSourceSettings{{
		CaptureID: &id, SourceIP: "127.0.0.1", AuthKeyFile: "hep.key", CallCenterID: "demo", TrunkID: "carrier-a",
	}}}
	client := &backend{}
	method, err := sipparser.NewStandard(nil)
	if err != nil {
		t.Fatal(err)
	}
	centers := map[string]route{"demo": {trunks: map[string]sipparser.Parser{"carrier-a": method}, backend: client}}
	if err := service.configureHEP(dir, config, centers); err != nil {
		t.Fatal(err)
	}
	sender := hepSender{IP: netip.MustParseAddr("127.0.0.1"), CaptureID: id}
	if got, ok := service.authenticateHEP(sender, []byte("test-key")); !ok || got.trunk != "carrier-a" || got.backend != client {
		t.Fatal("configured source was not routed to carrier-a")
	}
	if _, ok := service.authenticateHEP(sender, []byte("wrong-key")); ok {
		t.Fatal("wrong key was accepted")
	}
	if _, ok := service.authenticateHEP(hepSender{IP: sender.IP, CaptureID: id + 1}, []byte("test-key")); ok {
		t.Fatal("wrong capture ID was accepted")
	}
	if _, ok := service.authenticateHEP(hepSender{IP: netip.MustParseAddr("127.0.0.2"), CaptureID: id}, []byte("test-key")); ok {
		t.Fatal("wrong sender was accepted")
	}
}

func hepTestChunks() map[uint16][]byte {
	return map[uint16][]byte{
		hepFamily: {2}, hepIPProtocol: {17}, hepProtocol: {1},
		hepIPv4Source: {192, 0, 2, 10}, hepIPv4Destination: {192, 0, 2, 20},
		hepSourcePort: binary.BigEndian.AppendUint16(nil, 5062), hepDestinationPort: binary.BigEndian.AppendUint16(nil, 5060),
		hepSeconds: binary.BigEndian.AppendUint32(nil, 1_700_000_000), hepMicroseconds: binary.BigEndian.AppendUint32(nil, 123_456),
		hepCaptureID: binary.BigEndian.AppendUint32(nil, 2001),
		hepAuthKey:   []byte("test-key"), hepPayload: []byte("INVITE sip:example.test SIP/2.0\r\n"),
	}
}

func hepTestFrame(chunks map[uint16][]byte) []byte {
	raw := []byte("HEP3\x00\x00")
	for kind, data := range chunks {
		raw = binary.BigEndian.AppendUint16(raw, 0)
		raw = binary.BigEndian.AppendUint16(raw, kind)
		raw = binary.BigEndian.AppendUint16(raw, uint16(hepChunkHeader+len(data)))
		raw = append(raw, data...)
	}
	binary.BigEndian.PutUint16(raw[4:6], uint16(len(raw)))
	return raw
}
