// Package ndp reads and writes the ICMPv6 messages of Neighbor Discovery
// (RFC 4861): router solicitations and advertisements, neighbor
// solicitations and advertisements, and redirects, with the options they
// carry, including those added later for DNS (RFC 8106), routes
// (RFC 4191), NAT64 prefixes (RFC 8781) and captive portals (RFC 8910).
package ndp

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"

	"github.com/betulaydurmuss/ravenring/internal/packet"
)

// ErrNotND marks an ICMPv6 message that is not part of Neighbor Discovery.
var ErrNotND = errors.New("not a neighbor discovery message")

// ErrShort marks a message cut off before the end of its fixed part.
var ErrShort = errors.New("message too short")

// Type is the ICMPv6 type of a Neighbor Discovery message.
type Type uint8

// Message types.
const (
	RS       Type = 133
	RA       Type = 134
	NS       Type = 135
	NA       Type = 136
	Redirect Type = 137
)

func (t Type) String() string {
	switch t {
	case RS:
		return "RS"
	case RA:
		return "RA"
	case NS:
		return "NS"
	case NA:
		return "NA"
	case Redirect:
		return "Redirect"
	}
	return fmt.Sprintf("type %d", uint8(t))
}

// MarshalText writes the short name.
func (t Type) MarshalText() ([]byte, error) { return []byte(t.String()), nil }

// Pref is a router or route preference (RFC 4191).
type Pref int8

// Preferences, in the order they rank.
const (
	PrefLow      Pref = -1
	PrefMedium   Pref = 0
	PrefHigh     Pref = 1
	PrefReserved Pref = 2
)

func prefFrom(bits uint8) Pref {
	switch bits & 3 {
	case 1:
		return PrefHigh
	case 3:
		return PrefLow
	case 2:
		return PrefReserved
	}
	return PrefMedium
}

func (p Pref) bits() uint8 {
	switch p {
	case PrefHigh:
		return 1
	case PrefLow:
		return 3
	case PrefReserved:
		return 2
	}
	return 0
}

func (p Pref) String() string {
	switch p {
	case PrefHigh:
		return "high"
	case PrefLow:
		return "low"
	case PrefReserved:
		return "reserved"
	}
	return "medium"
}

// ParsePref reads high, medium, low or reserved.
func ParsePref(s string) (Pref, error) {
	for _, p := range []Pref{PrefLow, PrefMedium, PrefHigh, PrefReserved} {
		if p.String() == s {
			return p, nil
		}
	}
	return 0, fmt.Errorf("preference %q is not high, medium or low", s)
}

// MarshalText writes the name.
func (p Pref) MarshalText() ([]byte, error) { return []byte(p.String()), nil }

// Infinity is the lifetime that never runs out.
const Infinity = 0xffffffff

// Prefix is a prefix information option.
type Prefix struct {
	Prefix    netip.Prefix `json:"prefix"`
	OnLink    bool         `json:"onLink"`
	Auto      bool         `json:"auto"`
	Valid     uint32       `json:"valid"`
	Preferred uint32       `json:"preferred"`
}

// Route is a route information option.
type Route struct {
	Prefix   netip.Prefix `json:"prefix"`
	Pref     Pref         `json:"pref"`
	Lifetime uint32       `json:"lifetime"`
}

// Msg is one Neighbor Discovery message. Fields that do not belong to its
// type stay zero.
type Msg struct {
	Type Type  `json:"type"`
	Code uint8 `json:"code"`

	// Router advertisement.
	CurHopLimit    uint8  `json:"curHopLimit,omitempty"`
	Managed        bool   `json:"managed,omitempty"`
	Other          bool   `json:"other,omitempty"`
	HomeAgent      bool   `json:"homeAgent,omitempty"`
	Proxy          bool   `json:"proxy,omitempty"`
	Pref           Pref   `json:"pref"`
	RouterLifetime uint16 `json:"routerLifetime,omitempty"`
	Reachable      uint32 `json:"reachable,omitempty"`
	Retrans        uint32 `json:"retrans,omitempty"`

	// Neighbor solicitation and advertisement, redirect.
	Target    netip.Addr `json:"target,omitzero"`
	Dest      netip.Addr `json:"dest,omitzero"`
	Router    bool       `json:"router,omitempty"`
	Solicited bool       `json:"solicited,omitempty"`
	Override  bool       `json:"override,omitempty"`

	// Options.
	SLLA          packet.MAC   `json:"slla,omitzero"`
	TLLA          packet.MAC   `json:"tlla,omitzero"`
	HasSLLA       bool         `json:"-"`
	HasTLLA       bool         `json:"-"`
	MTU           uint32       `json:"mtu,omitempty"`
	Prefixes      []Prefix     `json:"prefixes,omitempty"`
	Routes        []Route      `json:"routes,omitempty"`
	RDNSS         []netip.Addr `json:"rdnss,omitempty"`
	RDNSSLifetime uint32       `json:"rdnssLifetime,omitempty"`
	DNSSL         []string     `json:"dnssl,omitempty"`
	DNSSLLifetime uint32       `json:"dnsslLifetime,omitempty"`
	PREF64        netip.Prefix `json:"pref64,omitzero"`
	PREF64Life    uint32       `json:"pref64Lifetime,omitempty"`
	Captive       string       `json:"captive,omitempty"`
	Nonce         []byte       `json:"nonce,omitempty"`
	// Redirected is set when a redirect carries the start of the packet
	// that caused it.
	Redirected bool `json:"redirected,omitempty"`
	// Unknown lists option types this package does not read.
	Unknown []uint8 `json:"unknown,omitempty"`

	// BadOptions is set when an option has length zero or runs past the
	// message; reading stops there.
	BadOptions bool `json:"badOptions,omitempty"`
	// BadChecksum is set when the checksum does not match. It is only
	// checked when the message was captured whole.
	BadChecksum bool `json:"badChecksum,omitempty"`
}

// Option types.
const (
	OptSLLA       = 1
	OptTLLA       = 2
	OptPrefix     = 3
	OptRedirected = 4
	OptMTU        = 5
	OptNonce      = 14
	OptRoute      = 24
	OptRDNSS      = 25
	OptDNSSL      = 31
	OptCaptive    = 37
	OptPREF64     = 38
)

// IsND reports whether an ICMPv6 type belongs to Neighbor Discovery.
func IsND(t uint8) bool { return t >= uint8(RS) && t <= uint8(Redirect) }

// Parse reads an ICMPv6 message. src and dst are the IPv6 addresses it
// travelled between, which the checksum covers; cut says the capture kept
// only part of it, so the checksum is not checked.
func Parse(b []byte, src, dst netip.Addr, cut bool) (Msg, error) {
	if len(b) < 4 {
		return Msg{}, ErrShort
	}
	if !IsND(b[0]) {
		return Msg{}, ErrNotND
	}
	m := Msg{Type: Type(b[0]), Code: b[1]}
	var opts int
	switch m.Type {
	case RS:
		opts = 8
	case RA:
		opts = 16
	case NS, NA:
		opts = 24
	case Redirect:
		opts = 40
	}
	if len(b) < opts {
		return Msg{}, fmt.Errorf("%w: %s needs %d bytes, has %d", ErrShort, m.Type, opts, len(b))
	}
	switch m.Type {
	case RA:
		m.CurHopLimit = b[4]
		f := b[5]
		m.Managed, m.Other, m.HomeAgent, m.Proxy = f&0x80 != 0, f&0x40 != 0, f&0x20 != 0, f&0x04 != 0
		m.Pref = prefFrom(f >> 3)
		m.RouterLifetime = binary.BigEndian.Uint16(b[6:8])
		m.Reachable = binary.BigEndian.Uint32(b[8:12])
		m.Retrans = binary.BigEndian.Uint32(b[12:16])
	case NS:
		m.Target = addr(b[8:24])
	case NA:
		f := b[4]
		m.Router, m.Solicited, m.Override = f&0x80 != 0, f&0x40 != 0, f&0x20 != 0
		m.Target = addr(b[8:24])
	case Redirect:
		m.Target = addr(b[8:24])
		m.Dest = addr(b[24:40])
	}
	m.options(b[opts:])
	if !cut && checksum(b, src, dst) != 0 {
		m.BadChecksum = true
	}
	return m, nil
}

func addr(b []byte) netip.Addr { return netip.AddrFrom16([16]byte(b)) }

func (m *Msg) options(b []byte) {
	for len(b) >= 2 {
		kind, n := b[0], int(b[1])*8
		if n == 0 || n > len(b) {
			m.BadOptions = true
			return
		}
		v := b[2:n]
		switch kind {
		case OptSLLA, OptTLLA:
			if len(v) >= 6 {
				var mac packet.MAC
				copy(mac[:], v[:6])
				if kind == OptSLLA {
					m.SLLA, m.HasSLLA = mac, true
				} else {
					m.TLLA, m.HasTLLA = mac, true
				}
			}
		case OptPrefix:
			if len(v) >= 30 && v[0] <= 128 {
				m.Prefixes = append(m.Prefixes, Prefix{
					Prefix:    netip.PrefixFrom(addr(v[14:30]), int(v[0])),
					OnLink:    v[1]&0x80 != 0,
					Auto:      v[1]&0x40 != 0,
					Valid:     binary.BigEndian.Uint32(v[2:6]),
					Preferred: binary.BigEndian.Uint32(v[6:10]),
				})
			}
		case OptMTU:
			if len(v) >= 6 {
				m.MTU = binary.BigEndian.Uint32(v[2:6])
			}
		case OptRoute:
			if len(v) >= 6 && v[0] <= 128 {
				var a [16]byte
				copy(a[:], v[6:])
				m.Routes = append(m.Routes, Route{
					Prefix:   netip.PrefixFrom(netip.AddrFrom16(a), int(v[0])),
					Pref:     prefFrom(v[1] >> 3),
					Lifetime: binary.BigEndian.Uint32(v[2:6]),
				})
			}
		case OptRDNSS:
			if len(v) >= 6 {
				m.RDNSSLifetime = binary.BigEndian.Uint32(v[2:6])
				for a := v[6:]; len(a) >= 16; a = a[16:] {
					m.RDNSS = append(m.RDNSS, addr(a[:16]))
				}
			}
		case OptDNSSL:
			if len(v) >= 6 {
				m.DNSSLLifetime = binary.BigEndian.Uint32(v[2:6])
				m.DNSSL = append(m.DNSSL, domains(v[6:])...)
			}
		case OptPREF64:
			if len(v) >= 14 {
				x := binary.BigEndian.Uint16(v[0:2])
				if bits, ok := plcBits[x&7]; ok {
					var a [16]byte
					copy(a[:12], v[2:14])
					m.PREF64 = netip.PrefixFrom(netip.AddrFrom16(a), bits).Masked()
					m.PREF64Life = uint32(x>>3) * 8
				}
			}
		case OptCaptive:
			m.Captive = strings.TrimRight(string(v), "\x00")
		case OptNonce:
			m.Nonce = append([]byte(nil), v...)
		case OptRedirected:
			m.Redirected = true
		default:
			m.Unknown = append(m.Unknown, kind)
		}
		b = b[n:]
	}
	if len(b) != 0 {
		m.BadOptions = true
	}
}

// plcBits maps the PREF64 prefix length code to a prefix length.
var plcBits = map[uint16]int{0: 96, 1: 64, 2: 56, 3: 48, 4: 40, 5: 32}

// domains reads DNS names in wire form until the zero padding.
func domains(b []byte) []string {
	var out []string
	var labels []string
	for len(b) > 0 {
		n := int(b[0])
		b = b[1:]
		if n == 0 {
			if len(labels) == 0 {
				break
			}
			out = append(out, strings.Join(labels, "."))
			labels = nil
			continue
		}
		if n > 63 || n > len(b) {
			break
		}
		labels = append(labels, string(b[:n]))
		b = b[n:]
	}
	return out
}

// checksum returns the ones' complement sum over the pseudo header and b;
// zero means the checksum in b is right.
func checksum(b []byte, src, dst netip.Addr) uint16 {
	var sum uint32
	add := func(p []byte) {
		for len(p) >= 2 {
			sum += uint32(binary.BigEndian.Uint16(p))
			p = p[2:]
		}
		if len(p) == 1 {
			sum += uint32(p[0]) << 8
		}
	}
	s, d := src.As16(), dst.As16()
	add(s[:])
	add(d[:])
	var l [8]byte
	binary.BigEndian.PutUint32(l[0:4], uint32(len(b))) //nolint:gosec // messages stay small
	l[7] = packet.ICMPv6
	add(l[:])
	add(b)
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	return ^uint16(sum) //nolint:gosec // folded to 16 bits above
}

// SolicitedNode is the solicited-node multicast group of an address.
func SolicitedNode(a netip.Addr) netip.Addr {
	b := a.As16()
	g := [16]byte{0xff, 0x02, 10: 0, 11: 1, 12: 0xff, 13: b[13], 14: b[14], 15: b[15]}
	return netip.AddrFrom16(g)
}

// AllNodes and AllRouters are the link-scope multicast groups.
var (
	AllNodes   = netip.MustParseAddr("ff02::1")
	AllRouters = netip.MustParseAddr("ff02::2")
)
