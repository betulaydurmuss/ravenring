package packet

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"testing"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/pcap"
)

var (
	macA = MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	ll1  = netip.MustParseAddr("fe80::1")
	all  = netip.MustParseAddr("ff02::1")
	t0   = time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
)

func icmpFrame() Frame {
	return Frame{SrcMAC: macA, DstMAC: MulticastMAC(all), Src: ll1, Dst: all, HopLimit: 255, Proto: ICMPv6, Payload: []byte{134, 0, 0, 0, 64, 0, 7, 8}}
}

func TestEthernetAndVLAN(t *testing.T) {
	for _, vlan := range []uint16{0, 10} {
		f := icmpFrame()
		f.VLAN = vlan
		p, err := Decode(pcap.LinkEthernet, Build(f))
		if err != nil {
			t.Fatal(err)
		}
		if !p.HasMAC || p.SrcMAC != macA || p.DstMAC.String() != "33:33:00:00:00:01" {
			t.Fatalf("macs %v %v", p.SrcMAC, p.DstMAC)
		}
		if p.Src != ll1 || p.Dst != all || p.HopLimit != 255 || p.Proto != ICMPv6 || len(p.Payload) != 8 || p.Payload[0] != 134 || p.Frag != nil {
			t.Fatalf("%+v", p)
		}
	}
}

func TestPaddingAndCut(t *testing.T) {
	b := Build(icmpFrame())
	padded := append(append([]byte{}, b...), 0, 0, 0, 0)
	p, err := Decode(pcap.LinkEthernet, padded)
	if err != nil || len(p.Payload) != 8 || p.Cut {
		t.Fatalf("padding kept: %d %v", len(p.Payload), err)
	}
	p, err = Decode(pcap.LinkEthernet, b[:len(b)-3])
	if err != nil || len(p.Payload) != 5 || !p.Cut {
		t.Fatalf("cut: %d %v %v", len(p.Payload), p.Cut, err)
	}
}

func TestOtherLinks(t *testing.T) {
	ip := Build(icmpFrame())[14:]
	sll := make([]byte, 16)
	binary.BigEndian.PutUint16(sll[4:6], 6)
	copy(sll[6:], macA[:])
	binary.BigEndian.PutUint16(sll[14:], 0x86dd)
	sll2 := make([]byte, 20)
	binary.BigEndian.PutUint16(sll2[0:2], 0x86dd)
	sll2[11] = 6
	copy(sll2[12:], macA[:])
	cases := []struct {
		link pcap.LinkType
		b    []byte
		mac  bool
	}{
		{pcap.LinkRaw, ip, false},
		{pcap.LinkIPv6, ip, false},
		{pcap.LinkNull, append([]byte{30, 0, 0, 0}, ip...), false},
		{pcap.LinkLinuxSLL, append(sll, ip...), true},
		{pcap.LinkSLL2, append(sll2, ip...), true},
	}
	for _, c := range cases {
		p, err := Decode(c.link, c.b)
		if err != nil || p.Src != ll1 || p.HasMAC != c.mac || (c.mac && p.SrcMAC != macA) {
			t.Fatalf("%s: %+v %v", c.link, p, err)
		}
	}
}

func TestSkips(t *testing.T) {
	v4 := make([]byte, 34)
	binary.BigEndian.PutUint16(v4[12:], 0x0800)
	v4[14] = 0x45
	cases := []struct {
		link pcap.LinkType
		b    []byte
		want error
	}{
		{pcap.LinkEthernet, v4, ErrNotIPv6},
		{pcap.LinkRaw, []byte{0x45, 0, 0}, ErrNotIPv6},
		{pcap.LinkIPv4, []byte{0x45}, ErrNotIPv6},
		{pcap.LinkEthernet, make([]byte, 10), ErrShort},
		{pcap.LinkRaw, []byte{0x60, 0, 0}, ErrShort},
		{pcap.LinkRaw, nil, ErrShort},
		{pcap.LinkType(147), []byte{1}, ErrLink},
	}
	for i, c := range cases {
		if _, err := Decode(c.link, c.b); !errors.Is(err, c.want) {
			t.Fatalf("%d: %v", i, err)
		}
	}
}

func TestExtensionChain(t *testing.T) {
	f := icmpFrame()
	f.Ext = []ExtHeader{{HopByHop, 8}, {DestOpts, 24}}
	p, err := Decode(pcap.LinkEthernet, Build(f))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Ext, []uint8{HopByHop, DestOpts}) || p.Proto != ICMPv6 || p.Payload[0] != 134 {
		t.Fatalf("%+v", p)
	}
	if got := ExtNames(p.Ext); !slices.Equal(got, []string{"hop-by-hop", "destination options"}) {
		t.Fatal(got)
	}
	// A header that claims more than the frame holds.
	b := Build(f)
	if _, err := Decode(pcap.LinkEthernet, b[:14+40+12]); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
}

func decodeAll(t *testing.T, frames [][]byte) []Packet {
	t.Helper()
	var out []Packet
	for _, b := range frames {
		p, err := Decode(pcap.LinkEthernet, b)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func TestReassembly(t *testing.T) {
	f := icmpFrame()
	f.Payload = make([]byte, 100)
	f.Payload[0] = 134
	f.Ext = []ExtHeader{{DestOpts, 64}}
	parts := decodeAll(t, BuildFragments(f, 48, 7))
	if len(parts) != 4 {
		t.Fatalf("%d fragments", len(parts))
	}
	// The ICMPv6 header is in the second fragment: the first one alone
	// shows nothing but a destination options header.
	if parts[0].Frag == nil || parts[0].Frag.Offset != 0 || !parts[0].Frag.More || parts[0].Proto != DestOpts {
		t.Fatalf("first %+v", parts[0])
	}
	r := NewReassembler(0)
	order := []int{2, 0, 3, 1}
	var whole Packet
	for i, n := range order {
		p, ok := r.Add(t0, parts[n])
		// The caller's buffer is reused for the next frame: pieces are kept
		// as copies.
		clear(parts[n].Payload)
		if ok != (i == len(order)-1) {
			t.Fatalf("piece %d: ok=%v", n, ok)
		}
		whole = p
	}
	if whole.Fragments != 4 || whole.Frag == nil || whole.Proto != ICMPv6 || len(whole.Payload) != 100 || whole.Payload[0] != 134 {
		t.Fatalf("%+v", whole)
	}
	if !slices.Equal(whole.Ext, []uint8{Fragment, DestOpts}) || whole.SrcMAC != macA || r.Waiting() != 0 {
		t.Fatalf("%v %v %d", whole.Ext, whole.SrcMAC, r.Waiting())
	}
	// A whole packet goes straight through.
	if p, ok := r.Add(t0, decodeAll(t, [][]byte{Build(icmpFrame())})[0]); !ok || p.Frag != nil {
		t.Fatal("unfragmented")
	}
}

func TestReassemblyDrops(t *testing.T) {
	f := icmpFrame()
	f.Payload = make([]byte, 64)
	parts := decodeAll(t, BuildFragments(f, 32, 9))
	r := NewReassembler(2)
	// Overlap: the same piece twice.
	r.Add(t0, parts[0])
	if _, ok := r.Add(t0, parts[0]); ok || r.Dropped != 1 || r.Waiting() != 0 {
		t.Fatalf("overlap %d %d", r.Dropped, r.Waiting())
	}
	// Timeout: a piece older than a minute is dropped when a new packet
	// starts.
	r.Add(t0, parts[0])
	other := decodeAll(t, BuildFragments(f, 32, 10))
	r.Add(t0.Add(2*time.Minute), other[0])
	if r.Dropped != 2 || r.Waiting() != 1 {
		t.Fatalf("timeout %d %d", r.Dropped, r.Waiting())
	}
	// Limit: a third waiting packet pushes the oldest out.
	r.Add(t0.Add(2*time.Minute), decodeAll(t, BuildFragments(f, 32, 11))[0])
	r.Add(t0.Add(2*time.Minute), decodeAll(t, BuildFragments(f, 32, 12))[0])
	if r.Waiting() != 2 || r.Dropped != 3 {
		t.Fatalf("limit %d %d", r.Dropped, r.Waiting())
	}
}

func TestMAC(t *testing.T) {
	m, err := ParseMAC("00-00-5E-00-53-01")
	if err != nil || m != macA || m.String() != "00:00:5e:00:53:01" || m.IsZero() {
		t.Fatal(m, err)
	}
	for _, bad := range []string{"", "00:00:5e:00:53", "00:00:5e:00:53:zz", "000:0:5e:00:53:01"} {
		if _, err := ParseMAC(bad); err == nil {
			t.Fatal(bad)
		}
	}
	var back MAC
	text, _ := m.MarshalText()
	if err := back.UnmarshalText(text); err != nil || back != m {
		t.Fatal(back, err)
	}
	if back.UnmarshalText([]byte("x")) == nil {
		t.Fatal("bad text accepted")
	}
}
