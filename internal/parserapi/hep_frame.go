package parserapi

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"time"
)

const (
	maxHEPSize     = 65535
	hepHeaderSize  = 6
	hepChunkHeader = 6

	hepFamily            = 0x01
	hepIPProtocol        = 0x02
	hepIPv4Source        = 0x03
	hepIPv4Destination   = 0x04
	hepIPv6Source        = 0x05
	hepIPv6Destination   = 0x06
	hepSourcePort        = 0x07
	hepDestinationPort   = 0x08
	hepSeconds           = 0x09
	hepMicroseconds      = 0x0a
	hepProtocol          = 0x0b
	hepCaptureID         = 0x0c
	hepAuthKey           = 0x0e
	hepPayload           = 0x0f
	hepCompressedPayload = 0x10
)

type hepPacket struct {
	captureID  uint32
	authKey    []byte
	payload    []byte
	sourceIP   netip.Addr
	sourcePort uint16
	transport  string
	observedAt time.Time
}

// decodeHEP returns slices of the datagram for the key and the SIP payload.
func decodeHEP(raw []byte) (hepPacket, error) {
	var packet hepPacket
	if len(raw) < hepHeaderSize || string(raw[:4]) != "HEP3" || int(binary.BigEndian.Uint16(raw[4:6])) != len(raw) {
		return packet, errors.New("invalid HEP3 header or frame length")
	}
	var chunks [hepCompressedPayload + 1][]byte
	for remaining := raw[hepHeaderSize:]; len(remaining) > 0; {
		if len(remaining) < hepChunkHeader {
			return packet, errors.New("truncated HEP3 chunk header")
		}
		vendor := binary.BigEndian.Uint16(remaining[:2])
		kind := binary.BigEndian.Uint16(remaining[2:4])
		size := int(binary.BigEndian.Uint16(remaining[4:6]))
		if size < hepChunkHeader || size > len(remaining) {
			return packet, errors.New("invalid HEP3 chunk length")
		}
		if vendor == 0 && kind >= hepFamily && kind <= hepCompressedPayload {
			if chunks[kind] != nil {
				return packet, errors.New("duplicate HEP3 chunk")
			}
			chunks[kind] = remaining[hepChunkHeader:size]
		}
		remaining = remaining[size:]
	}
	if len(chunks[hepProtocol]) != 1 || chunks[hepProtocol][0] != 1 {
		return packet, errors.New("expected a SIP payload")
	}
	if len(chunks[hepPayload]) == 0 || chunks[hepCompressedPayload] != nil || len(chunks[hepAuthKey]) == 0 {
		return packet, errors.New("an uncompressed SIP payload and HEP3 auth key are required")
	}
	if len(chunks[hepFamily]) != 1 || len(chunks[hepIPProtocol]) != 1 || len(chunks[hepCaptureID]) != 4 ||
		len(chunks[hepSeconds]) != 4 || len(chunks[hepMicroseconds]) != 4 ||
		len(chunks[hepSourcePort]) != 2 || len(chunks[hepDestinationPort]) != 2 {
		return packet, errors.New("missing or invalid HEP3 metadata")
	}
	switch chunks[hepFamily][0] {
	case 2:
		if len(chunks[hepIPv4Source]) != 4 || len(chunks[hepIPv4Destination]) != 4 {
			return packet, errors.New("invalid HEP3 IPv4 addresses")
		}
		packet.sourceIP = netip.AddrFrom4([4]byte(chunks[hepIPv4Source]))
	case 10:
		if len(chunks[hepIPv6Source]) != 16 || len(chunks[hepIPv6Destination]) != 16 {
			return packet, errors.New("invalid HEP3 IPv6 addresses")
		}
		packet.sourceIP = netip.AddrFrom16([16]byte(chunks[hepIPv6Source])).Unmap()
	default:
		return packet, errors.New("unsupported HEP3 IP address family")
	}
	switch chunks[hepIPProtocol][0] {
	case 6:
		packet.transport = "tcp"
	case 17:
		packet.transport = "udp"
	case 132:
		packet.transport = "sctp"
	default:
		return packet, errors.New("unsupported captured transport")
	}
	packet.sourcePort = binary.BigEndian.Uint16(chunks[hepSourcePort])
	seconds := binary.BigEndian.Uint32(chunks[hepSeconds])
	microseconds := binary.BigEndian.Uint32(chunks[hepMicroseconds])
	if packet.sourcePort == 0 || microseconds >= 1_000_000 {
		return packet, errors.New("invalid captured source port or timestamp")
	}
	packet.observedAt = time.Unix(int64(seconds), int64(microseconds)*1000).UTC()
	packet.captureID = binary.BigEndian.Uint32(chunks[hepCaptureID])
	packet.authKey = chunks[hepAuthKey]
	packet.payload = chunks[hepPayload]
	return packet, nil
}
