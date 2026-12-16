// Package packet decodes the parts of a frame Neighbor Discovery depends
// on: the link-layer addresses, the IPv6 header with its hop limit, and the
// chain of extension headers in front of the upper-layer protocol, which is
// where tricks against RA guards hide. Fragments are put back together by
// a Reassembler. Frames that carry anything but IPv6 are reported as
// ErrNotIPv6 and skipped.
package packet

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/betulaydurmuss/ravenring/internal/pcap"
)

// Errors callers count rather than fail on.
var (
	// ErrNotIPv6 marks a frame that carries something other than IPv6.
	ErrNotIPv6 = errors.New("not an IPv6 packet")
	// ErrShort marks a frame cut off inside a header.
	ErrShort = errors.New("frame too short")
	// ErrLink marks a link type this package does not decode.
	ErrLink = errors.New("unsupported link type")
)

// Extension header and upper-layer protocol numbers.
const (
	HopByHop = 0
	Routing  = 43
	Fragment = 44
	ESP      = 50
	AH       = 51
	ICMPv6   = 58
	NoNext   = 59
	DestOpts = 60
	Mobility = 135
)

// MAC is an Ethernet address.
type MAC [6]byte

func (m MAC) String() string {
	b := make([]byte, 0, 17)
	for i, x := range m {
		if i > 0 {
			b = append(b, ':')
		}
		b = append(b, hex.EncodeToString([]byte{x})...)
	}
	return string(b)
}

// IsZero reports whether m is all zeros.
func (m MAC) IsZero() bool { return m == MAC{} }

// MarshalText writes the colon form, so JSON carries a readable string.
func (m MAC) MarshalText() ([]byte, error) { return []byte(m.String()), nil }

// UnmarshalText reads what ParseMAC accepts.
func (m *MAC) UnmarshalText(b []byte) error {
	v, err := ParseMAC(string(b))
	if err != nil {
		return err
	}
	*m = v
	return nil
}

// ParseMAC reads six hex bytes separated by colons or dashes.
func ParseMAC(s string) (MAC, error) {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == ':' || r == '-' })
	if len(parts) != 6 {
		return MAC{}, fmt.Errorf("bad MAC address %q", s)
	}
	var m MAC
	for i, p := range parts {
		if len(p) != 2 {
			return MAC{}, fmt.Errorf("bad MAC address %q", s)
		}
		b, err := hex.DecodeString(p)
		if err != nil {
			return MAC{}, fmt.Errorf("bad MAC address %q", s)
		}
		m[i] = b[0]
	}
	return m, nil
}

// Frag is the fragment header of a packet.
type Frag struct {
	ID     uint32 `json:"id"`
	Offset int    `json:"offset"` // in bytes
	More   bool   `json:"more"`
}

// Packet is one decoded IPv6 packet.
type Packet struct {
	// SrcMAC and DstMAC are set when HasMAC is: Ethernet frames carry
	// both, Linux cooked captures only the source.
	SrcMAC, DstMAC MAC
	HasMAC         bool
	Src, Dst       netip.Addr
	HopLimit       uint8
	FlowLabel      uint32
	// Ext lists the extension headers in front of the upper layer, in
	// order. A fragment header is listed too.
	Ext []uint8
	// Frag is set for a fragment. In a decoded fragment Proto is the next
	// header the fragment header names and Payload the fragment's data.
	// After reassembly Frag stays set, Fragments counts the pieces, and the
	// chain is parsed through to the upper layer.
	Frag      *Frag
	Fragments int
	// Proto is the upper-layer protocol, or what the chain ended on.
	Proto uint8
	// Payload holds the upper-layer bytes as captured; Cut is set when the
	// capture kept fewer than the IP header promises.
	Payload []byte
	Cut     bool
}

// Decode reads one frame of the given link type.
func Decode(link pcap.LinkType, b []byte) (Packet, error) {
	var p Packet
	var ip []byte
	switch link {
	case pcap.LinkEthernet:
		if len(b) < 14 {
			return p, ErrShort
		}
		copy(p.DstMAC[:], b[0:6])
		copy(p.SrcMAC[:], b[6:12])
		p.HasMAC = true
		et := binary.BigEndian.Uint16(b[12:14])
		b = b[14:]
		// 802.1Q, 802.1ad and the old QinQ tag type may be stacked.
		for et == 0x8100 || et == 0x88a8 || et == 0x9100 {
			if len(b) < 4 {
				return p, ErrShort
			}
			et = binary.BigEndian.Uint16(b[2:4])
			b = b[4:]
		}
		if et != 0x86dd {
			return p, ErrNotIPv6
		}
		ip = b
	case pcap.LinkNull, pcap.LinkLoop:
		if len(b) < 4 {
			return p, ErrShort
		}
		ip = b[4:]
	case pcap.LinkRaw, pcap.LinkIPv6:
		ip = b
	case pcap.LinkIPv4:
		return p, ErrNotIPv6
	case pcap.LinkLinuxSLL:
		if len(b) < 16 {
			return p, ErrShort
		}
		if binary.BigEndian.Uint16(b[4:6]) == 6 {
			copy(p.SrcMAC[:], b[6:12])
			p.HasMAC = true
		}
		if binary.BigEndian.Uint16(b[14:16]) != 0x86dd {
			return p, ErrNotIPv6
		}
		ip = b[16:]
	case pcap.LinkSLL2:
		if len(b) < 20 {
			return p, ErrShort
		}
		if b[11] == 6 {
			copy(p.SrcMAC[:], b[12:18])
			p.HasMAC = true
		}
		if binary.BigEndian.Uint16(b[0:2]) != 0x86dd {
			return p, ErrNotIPv6
		}
		ip = b[20:]
	default:
		return p, fmt.Errorf("%w: %s", ErrLink, link)
	}
	if len(ip) < 1 || ip[0]>>4 != 6 {
		if len(ip) == 0 {
			return p, ErrShort
		}
		return p, ErrNotIPv6
	}
	if len(ip) < 40 {
		return p, ErrShort
	}
	p.FlowLabel = binary.BigEndian.Uint32(ip[0:4]) & 0xfffff
	p.HopLimit = ip[7]
	p.Src = netip.AddrFrom16([16]byte(ip[8:24]))
	p.Dst = netip.AddrFrom16([16]byte(ip[24:40]))
	rest := ip[40:]
	if n := int(binary.BigEndian.Uint16(ip[4:6])); n > 0 {
		if n < len(rest) {
			rest = rest[:n] // drop Ethernet padding
		} else if n > len(rest) {
			p.Cut = true
		}
	}
	return p, p.chain(ip[6], rest)
}

// chain walks the extension headers starting with next over b. It stops at
// a fragment header, whose data the Reassembler takes from there.
func (p *Packet) chain(next uint8, b []byte) error {
	for {
		switch next {
		case HopByHop, Routing, DestOpts, Mobility:
			if len(b) < 2 {
				return ErrShort
			}
			n := (int(b[1]) + 1) * 8
			if len(b) < n {
				return ErrShort
			}
			p.Ext = append(p.Ext, next)
			next, b = b[0], b[n:]
		case AH:
			if len(b) < 2 {
				return ErrShort
			}
			n := (int(b[1]) + 2) * 4
			if len(b) < n {
				return ErrShort
			}
			p.Ext = append(p.Ext, next)
			next, b = b[0], b[n:]
		case Fragment:
			if len(b) < 8 {
				return ErrShort
			}
			p.Ext = append(p.Ext, next)
			off := binary.BigEndian.Uint16(b[2:4])
			p.Frag = &Frag{
				ID:     binary.BigEndian.Uint32(b[4:8]),
				Offset: int(off &^ 7),
				More:   off&1 != 0,
			}
			p.Proto, p.Payload = b[0], b[8:]
			return nil
		default:
			p.Proto, p.Payload = next, b
			return nil
		}
	}
}

// ExtNames names the extension headers for people.
func ExtNames(ext []uint8) []string {
	out := make([]string, len(ext))
	for i, e := range ext {
		out[i] = ExtName(e)
	}
	return out
}

// ExtName names one extension header or protocol.
func ExtName(e uint8) string {
	switch e {
	case HopByHop:
		return "hop-by-hop"
	case Routing:
		return "routing"
	case Fragment:
		return "fragment"
	case ESP:
		return "esp"
	case AH:
		return "ah"
	case DestOpts:
		return "destination options"
	case Mobility:
		return "mobility"
	case ICMPv6:
		return "icmpv6"
	case NoNext:
		return "no next header"
	}
	return fmt.Sprintf("protocol %d", e)
}
