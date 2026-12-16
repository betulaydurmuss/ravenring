package packet

import (
	"encoding/binary"
	"net/netip"
)

// ExtHeader is an extension header to put in a built packet: its type and
// its size in bytes, a multiple of eight. Options headers are filled with
// padding.
type ExtHeader struct {
	Type uint8
	Size int
}

// Frame describes an Ethernet frame carrying IPv6, for tests and the demo.
type Frame struct {
	SrcMAC, DstMAC MAC
	// VLAN adds an 802.1Q tag when not zero.
	VLAN     uint16
	Src, Dst netip.Addr
	HopLimit uint8
	Ext      []ExtHeader
	Proto    uint8
	Payload  []byte
}

// Build returns the frame's bytes.
func Build(f Frame) []byte {
	body := append(exts(f.Ext, f.Proto), f.Payload...)
	first := f.Proto
	if len(f.Ext) > 0 {
		first = f.Ext[0].Type
	}
	return frame(f, first, body)
}

// BuildFragments splits everything after the IPv6 header into fragments
// carrying at most size bytes of data each (rounded down to a multiple of
// eight), and returns one frame per fragment.
func BuildFragments(f Frame, size int, id uint32) [][]byte {
	size &^= 7
	if size < 8 {
		size = 8
	}
	first := f.Proto
	if len(f.Ext) > 0 {
		first = f.Ext[0].Type
	}
	data := append(exts(f.Ext, f.Proto), f.Payload...)
	var out [][]byte
	for off := 0; off < len(data); off += size {
		end := min(off+size, len(data))
		h := make([]byte, 8, 8+end-off)
		h[0] = first
		v := uint16(off) //nolint:gosec // offsets stay below 64 KiB
		if end < len(data) {
			v |= 1
		}
		binary.BigEndian.PutUint16(h[2:4], v)
		binary.BigEndian.PutUint32(h[4:8], id)
		out = append(out, frame(f, Fragment, append(h, data[off:end]...)))
	}
	return out
}

func exts(hs []ExtHeader, proto uint8) []byte {
	var b []byte
	for i, h := range hs {
		size := max(h.Size&^7, 8)
		x := make([]byte, size)
		x[0] = proto
		if i+1 < len(hs) {
			x[0] = hs[i+1].Type
		}
		x[1] = uint8(size/8 - 1) //nolint:gosec // sizes stay below 2 KiB
		if h.Type == HopByHop || h.Type == DestOpts {
			// One PadN option covers the rest.
			x[2], x[3] = 1, uint8(size-4) //nolint:gosec // as above
		}
		b = append(b, x...)
	}
	return b
}

func frame(f Frame, next uint8, body []byte) []byte {
	b := make([]byte, 0, 18+40+len(body))
	b = append(b, f.DstMAC[:]...)
	b = append(b, f.SrcMAC[:]...)
	if f.VLAN != 0 {
		b = binary.BigEndian.AppendUint16(b, 0x8100)
		b = binary.BigEndian.AppendUint16(b, f.VLAN)
	}
	b = binary.BigEndian.AppendUint16(b, 0x86dd)
	b = append(b, 0x60, 0, 0, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(body))) //nolint:gosec // frames stay small
	b = append(b, next, f.HopLimit)
	src, dst := f.Src.As16(), f.Dst.As16()
	b = append(b, src[:]...)
	b = append(b, dst[:]...)
	return append(b, body...)
}

// MulticastMAC is the Ethernet address an IPv6 multicast group maps to.
func MulticastMAC(a netip.Addr) MAC {
	b := a.As16()
	return MAC{0x33, 0x33, b[12], b[13], b[14], b[15]}
}
