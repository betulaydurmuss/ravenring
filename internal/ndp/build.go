package ndp

import (
	"encoding/binary"
	"net/netip"
	"strings"
)

// Marshal writes m as an ICMPv6 message from src to dst with its checksum
// set. Options come in a fixed order; raw is appended after them as is,
// for tests that need malformed options.
func Marshal(m Msg, src, dst netip.Addr, raw ...[]byte) []byte {
	b := []byte{byte(m.Type), m.Code, 0, 0}
	switch m.Type {
	case RS:
		b = append(b, 0, 0, 0, 0)
	case RA:
		f := m.Pref.bits() << 3
		f |= flag(m.Managed, 0x80) | flag(m.Other, 0x40) | flag(m.HomeAgent, 0x20) | flag(m.Proxy, 0x04)
		b = append(b, m.CurHopLimit, f)
		b = binary.BigEndian.AppendUint16(b, m.RouterLifetime)
		b = binary.BigEndian.AppendUint32(b, m.Reachable)
		b = binary.BigEndian.AppendUint32(b, m.Retrans)
	case NS:
		b = append(b, 0, 0, 0, 0)
		b = append16(b, m.Target)
	case NA:
		b = append(b, flag(m.Router, 0x80)|flag(m.Solicited, 0x40)|flag(m.Override, 0x20), 0, 0, 0)
		b = append16(b, m.Target)
	case Redirect:
		b = append(b, 0, 0, 0, 0)
		b = append16(b, m.Target)
		b = append16(b, m.Dest)
	}
	if m.HasSLLA || !m.SLLA.IsZero() {
		b = append(b, OptSLLA, 1)
		b = append(b, m.SLLA[:]...)
	}
	if m.HasTLLA || !m.TLLA.IsZero() {
		b = append(b, OptTLLA, 1)
		b = append(b, m.TLLA[:]...)
	}
	if m.MTU != 0 {
		b = append(b, OptMTU, 1, 0, 0)
		b = binary.BigEndian.AppendUint32(b, m.MTU)
	}
	for _, p := range m.Prefixes {
		b = append(b, OptPrefix, 4, uint8(p.Prefix.Bits()), flag(p.OnLink, 0x80)|flag(p.Auto, 0x40)) //nolint:gosec // 0..128
		b = binary.BigEndian.AppendUint32(b, p.Valid)
		b = binary.BigEndian.AppendUint32(b, p.Preferred)
		b = append(b, 0, 0, 0, 0)
		b = append16(b, p.Prefix.Masked().Addr())
	}
	for _, r := range m.Routes {
		a := r.Prefix.Masked().Addr().As16()
		// The prefix takes 0, 8 or 16 bytes.
		n := (r.Prefix.Bits() + 63) / 64 * 8
		b = append(b, OptRoute, uint8(1+n/8), uint8(r.Prefix.Bits()), r.Pref.bits()<<3) //nolint:gosec // small
		b = binary.BigEndian.AppendUint32(b, r.Lifetime)
		b = append(b, a[:n]...)
	}
	if len(m.RDNSS) > 0 {
		b = append(b, OptRDNSS, uint8(1+2*len(m.RDNSS)), 0, 0) //nolint:gosec // a handful of servers
		b = binary.BigEndian.AppendUint32(b, m.RDNSSLifetime)
		for _, a := range m.RDNSS {
			b = append16(b, a)
		}
	}
	if len(m.DNSSL) > 0 {
		var names []byte
		for _, d := range m.DNSSL {
			for _, l := range strings.Split(strings.Trim(d, "."), ".") {
				names = append(names, uint8(len(l))) //nolint:gosec // labels are short
				names = append(names, l...)
			}
			names = append(names, 0)
		}
		body := pad(append(binary.BigEndian.AppendUint32([]byte{0, 0}, m.DNSSLLifetime), names...))
		b = append(b, OptDNSSL, uint8((len(body)+2)/8)) //nolint:gosec // short
		b = append(b, body...)
	}
	if m.PREF64.IsValid() {
		plc := uint16(0)
		for code, bits := range plcBits {
			if bits == m.PREF64.Bits() {
				plc = code
			}
		}
		b = append(b, OptPREF64, 2)
		b = binary.BigEndian.AppendUint16(b, uint16(m.PREF64Life/8)<<3|plc) //nolint:gosec // scaled lifetime is 13 bits
		a := m.PREF64.Masked().Addr().As16()
		b = append(b, a[:12]...)
	}
	if m.Captive != "" {
		body := pad([]byte(m.Captive))
		b = append(b, OptCaptive, uint8((len(body)+2)/8)) //nolint:gosec // short
		b = append(b, body...)
	}
	if len(m.Nonce) > 0 {
		body := pad(m.Nonce)
		b = append(b, OptNonce, uint8((len(body)+2)/8)) //nolint:gosec // short
		b = append(b, body...)
	}
	for _, r := range raw {
		b = append(b, r...)
	}
	binary.BigEndian.PutUint16(b[2:4], checksum(b, src, dst))
	return b
}

// pad fills an option body with zeros so that, with its two-byte header,
// it ends on a multiple of eight.
func pad(body []byte) []byte {
	for (len(body)+2)%8 != 0 {
		body = append(body, 0)
	}
	return body
}

func flag(on bool, bit uint8) uint8 {
	if on {
		return bit
	}
	return 0
}

func append16(b []byte, a netip.Addr) []byte {
	x := a.As16()
	return append(b, x[:]...)
}
