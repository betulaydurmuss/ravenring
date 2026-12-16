// Package demo writes a made-up capture for trying ravenring without a
// capture of one's own: three minutes of an office link, 2001:db8:10::/64,
// with its router and a standby, eighteen hosts coming up and talking, and
// an intruder working through the usual Neighbor Discovery attacks: a
// rogue router with its own prefix and DNS server, an impostor withdrawing
// the default route, an advertisement flood, a fragmented advertisement
// aimed past RA guard, a stolen address and answers to every duplicate
// address probe. Policy is the policy the link is meant to follow. Every
// address is from the documentation ranges.
package demo

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"math/rand/v2"
	"net/netip"
	"sort"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/ndp"
	"github.com/betulaydurmuss/ravenring/internal/packet"
	"github.com/betulaydurmuss/ravenring/internal/pcap"
)

// Start is when the demo capture begins.
var Start = time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)

// Length is how long the demo capture runs.
const Length = 180 * time.Second

// Policy is the policy of the demo link.
const Policy = `# The office link of the demo capture.
router fe80::1 mac 00:00:5e:00:53:01 name core-gw pref medium
router fe80::2 mac 00:00:5e:00:53:02 name standby pref low
prefix 2001:db8:10::/64
prefix 2001:db8:9::/64
dns 2001:db8:10::53
domain corp.example
mtu 1500
hoplimit 64
managed no
other yes
`

// Frame is one captured frame, At after Start.
type Frame struct {
	At   time.Duration
	Data []byte
}

// MAC returns the documentation MAC address 00:00:5e:00:53:n.
func MAC(n byte) packet.MAC { return packet.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, n} }

// EUI64 returns the address a host with MAC m forms in prefix p.
func EUI64(p netip.Prefix, m packet.MAC) netip.Addr {
	b := p.Masked().Addr().As16()
	b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15] = m[0]^0x02, m[1], m[2], 0xff, 0xfe, m[3], m[4], m[5]
	return netip.AddrFrom16(b)
}

var (
	link   = netip.MustParsePrefix("2001:db8:10::/64")
	old    = netip.MustParsePrefix("2001:db8:9::/64")
	ll     = netip.MustParsePrefix("fe80::/64")
	dnsSrv = netip.MustParseAddr("2001:db8:10::53")
)

type node struct {
	mac    packet.MAC
	ll     netip.Addr
	global netip.Addr
}

type gen struct {
	rng    *rand.Rand
	frames []Frame
	fragID uint32
}

func (g *gen) emit(at time.Duration, f packet.Frame) {
	if at < 0 || at >= Length {
		return
	}
	g.frames = append(g.frames, Frame{At: at, Data: packet.Build(f)})
}

func dstMAC(dst netip.Addr, to packet.MAC) packet.MAC {
	if dst.IsMulticast() {
		return packet.MulticastMAC(dst)
	}
	return to
}

// nd sends a Neighbor Discovery message.
func (g *gen) nd(at time.Duration, from packet.MAC, src, dst netip.Addr, to packet.MAC, m ndp.Msg) {
	g.emit(at, packet.Frame{
		SrcMAC: from, DstMAC: dstMAC(dst, to), Src: src, Dst: dst, HopLimit: 255,
		Proto: packet.ICMPv6, Payload: ndp.Marshal(m, src, dst),
	})
}

func sec(f float64) time.Duration { return time.Duration(f * float64(time.Second)) }

func (g *gen) jitter(d float64) time.Duration { return sec((g.rng.Float64() - 0.5) * d) }

// ra is the gateway's advertisement at a moment in the capture.
func gwRA(at time.Duration) ndp.Msg {
	m := ndp.Msg{
		Type: ndp.RA, CurHopLimit: 64, Other: true, RouterLifetime: 1800, SLLA: MAC(1), HasSLLA: true, MTU: 1500,
		Prefixes: []ndp.Prefix{{Prefix: link, OnLink: true, Auto: true, Valid: 86400, Preferred: 14400}},
		RDNSS:    []netip.Addr{dnsSrv}, RDNSSLifetime: 1200,
		DNSSL: []string{"corp.example"}, DNSSLLifetime: 1200,
	}
	// The old prefix is being retired: its lifetimes run down, then end.
	switch {
	case at < sec(150):
		left := 7200 - 30*int(at/time.Second)
		m.Prefixes = append(m.Prefixes, ndp.Prefix{Prefix: old, OnLink: true, Auto: true, Valid: uint32(max(left, 0)), Preferred: 0}) //nolint:gosec // between 0 and 7200
	case at < sec(165):
		m.Prefixes = append(m.Prefixes, ndp.Prefix{Prefix: old, OnLink: true, Auto: true, Valid: 0, Preferred: 0})
	}
	return m
}

func standbyRA(at time.Duration) ndp.Msg {
	m := ndp.Msg{
		Type: ndp.RA, CurHopLimit: 64, Other: true, Pref: ndp.PrefLow, RouterLifetime: 600, SLLA: MAC(2), HasSLLA: true, MTU: 1500,
		Prefixes: []ndp.Prefix{{Prefix: link, OnLink: true, Auto: true, Valid: 86400, Preferred: 14400}},
		RDNSS:    []netip.Addr{dnsSrv}, RDNSSLifetime: 1200,
	}
	// Someone lowers the standby's MTU for half a minute.
	if at >= sec(100) && at < sec(130) {
		m.MTU = 1480
	}
	return m
}

// Frames builds the demo capture and returns its frames in time order.
func Frames() []Frame {
	g := &gen{rng: rand.New(rand.NewPCG(3, 2026))} //nolint:gosec // a fixed demo, not secrets
	gw := node{MAC(1), netip.MustParseAddr("fe80::1"), netip.MustParseAddr("2001:db8:10::1")}
	standby := node{MAC(2), netip.MustParseAddr("fe80::2"), netip.MustParseAddr("2001:db8:10::2")}
	intruder := node{MAC(0xee), netip.MustParseAddr("fe80::bad"), netip.MustParseAddr("2001:db8:10::bad")}

	// Hosts: half use EUI-64 addresses, half random ones.
	var hosts []node
	for i := range 18 {
		m := MAC(byte(0x10 + i))
		h := node{mac: m, ll: EUI64(ll, m), global: EUI64(link, m)}
		if i%2 == 1 {
			b := link.Addr().As16()
			for j := 8; j < 16; j++ {
				b[j] = byte(g.rng.UintN(256))
			}
			b[8] &^= 0x02
			h.global = netip.AddrFrom16(b)
		}
		hosts = append(hosts, h)
	}

	// The routers advertise all along.
	for t := 0.5; t < 180; t += 4 {
		at := sec(t) + g.jitter(0.6)
		g.nd(at, gw.mac, gw.ll, ndp.AllNodes, packet.MAC{}, gwRA(at))
	}
	for t := 2.0; t < 180; t += 10 {
		at := sec(t) + g.jitter(1)
		g.nd(at, standby.mac, standby.ll, ndp.AllNodes, packet.MAC{}, standbyRA(at))
	}

	// Hosts come up over the first half minute: duplicate address
	// detection, solicitations, the gateway's answer, then address
	// resolution and a little traffic for the rest of the capture.
	for i, h := range hosts {
		g.join(sec(1+float64(i)*1.6)+g.jitter(0.5), h, gw)
		for t := 30 + g.rng.Float64()*20; t < 178; t += 15 + g.rng.Float64()*20 {
			g.resolve(sec(t), h, gw)
		}
	}

	// 45–75 s: a laptop with sharing turned on advertises itself as a
	// router, with its own prefix, DNS server and search domain.
	for t := 45.0; t < 75; t += 3 {
		m := ndp.Msg{
			Type: ndp.RA, CurHopLimit: 64, Pref: ndp.PrefHigh, RouterLifetime: 1800, SLLA: intruder.mac, HasSLLA: true,
			Prefixes: []ndp.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:bad::/64"), OnLink: true, Auto: true, Valid: 86400, Preferred: 86400}},
			RDNSS:    []netip.Addr{netip.MustParseAddr("2001:db8:bad::53")}, RDNSSLifetime: 1800,
			DNSSL: []string{"corp-example.net"}, DNSSLLifetime: 1800,
		}
		g.nd(sec(t)+g.jitter(0.2), intruder.mac, intruder.ll, ndp.AllNodes, packet.MAC{}, m)
	}

	// 80 s: it withdraws the gateway in the gateway's name.
	for i := range 3 {
		m := gwRA(sec(80))
		m.RouterLifetime = 0
		m.SLLA = intruder.mac
		g.nd(sec(80+float64(i)*0.8), intruder.mac, gw.ll, ndp.AllNodes, packet.MAC{}, m)
	}

	// 90–92 s: a flood of advertisements from random addresses.
	for i := range 400 {
		b := [16]byte{0: 0xfe, 1: 0x80}
		binary.BigEndian.PutUint64(b[8:], g.rng.Uint64())
		src := netip.AddrFrom16(b)
		// Flood tools make up locally administered MAC addresses.
		from := packet.MAC{0x02, byte(g.rng.UintN(256)), byte(g.rng.UintN(256)), byte(g.rng.UintN(256)), byte(g.rng.UintN(256)), byte(g.rng.UintN(256))}
		pfx := netip.MustParsePrefix(fmt.Sprintf("2001:db8:f%03x:%x::/64", g.rng.UintN(4096), g.rng.UintN(65536)))
		m := ndp.Msg{
			Type: ndp.RA, CurHopLimit: 64, Pref: ndp.PrefHigh, RouterLifetime: 9000, SLLA: from, HasSLLA: true,
			Prefixes: []ndp.Prefix{{Prefix: pfx, OnLink: true, Auto: true, Valid: Infinity, Preferred: Infinity}},
		}
		g.nd(sec(90)+time.Duration(i)*5*time.Millisecond, from, src, ndp.AllNodes, packet.MAC{}, m)
	}

	// 110 s: an advertisement split into fragments behind a long
	// destination options header, so the first fragment shows no ICMPv6.
	for i := range 2 {
		m := ndp.Msg{
			Type: ndp.RA, CurHopLimit: 64, Pref: ndp.PrefHigh, RouterLifetime: 1800, SLLA: intruder.mac, HasSLLA: true,
			Prefixes: []ndp.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:bad::/64"), OnLink: true, Auto: true, Valid: 86400, Preferred: 86400}},
		}
		f := packet.Frame{
			SrcMAC: intruder.mac, DstMAC: packet.MulticastMAC(ndp.AllNodes), Src: intruder.ll, Dst: ndp.AllNodes, HopLimit: 255,
			Ext: []packet.ExtHeader{{Type: packet.DestOpts, Size: 256}}, Proto: packet.ICMPv6, Payload: ndp.Marshal(m, intruder.ll, ndp.AllNodes),
		}
		g.fragID++
		for j, b := range packet.BuildFragments(f, 200, 0x5eed0000+g.fragID) {
			g.frames = append(g.frames, Frame{At: sec(110+float64(i)*6) + time.Duration(j)*time.Millisecond, Data: b})
		}
	}

	// 125 s: the intruder claims the gateway's global address.
	for i := range 4 {
		m := ndp.Msg{Type: ndp.NA, Target: gw.global, Override: true, TLLA: intruder.mac, HasTLLA: true}
		g.nd(sec(125+float64(i)*2), intruder.mac, gw.global, ndp.AllNodes, packet.MAC{}, m)
	}

	// 140–150 s: three late hosts cannot get an address: the intruder
	// answers each duplicate address probe.
	for i := range 3 {
		m := MAC(byte(0x40 + i))
		at := sec(140 + float64(i)*3)
		target := EUI64(link, m)
		g.nd(at, m, netip.IPv6Unspecified(), ndp.SolicitedNode(target), packet.MAC{}, ndp.Msg{Type: ndp.NS, Target: target, Nonce: []byte{1, 2, 3, 4, 5, byte(i)}})
		g.nd(at+sec(0.05), intruder.mac, target, ndp.AllNodes, packet.MAC{},
			ndp.Msg{Type: ndp.NA, Target: target, Override: true, TLLA: intruder.mac, HasTLLA: true})
	}

	// 155 s: a workstation with forwarding on answers as a router.
	ws := hosts[9]
	g.nd(sec(155), ws.mac, ws.global, gw.global, gw.mac, ndp.Msg{Type: ndp.NA, Target: ws.global, Router: true, Solicited: true, Override: true, TLLA: ws.mac, HasTLLA: true})

	// 160 s: the intruder, from an address it never advertised, tells a
	// host to send a route its way.
	g.nd(sec(160), intruder.mac, intruder.global, hosts[2].global, hosts[2].mac,
		ndp.Msg{Type: ndp.Redirect, Target: intruder.ll, Dest: netip.MustParseAddr("2001:db8:99::10"), TLLA: intruder.mac, HasTLLA: true})

	// 170 s: an advertisement routed in from elsewhere.
	far := netip.MustParseAddr("2001:db8:dead::1")
	g.emit(sec(170), packet.Frame{
		SrcMAC: gw.mac, DstMAC: packet.MulticastMAC(ndp.AllNodes), Src: far, Dst: ndp.AllNodes, HopLimit: 61,
		Proto: packet.ICMPv6, Payload: ndp.Marshal(ndp.Msg{Type: ndp.RA, CurHopLimit: 64, RouterLifetime: 1800}, far, ndp.AllNodes),
	})

	// 172 s: an advertisement in the standby's name, with the standby's
	// MAC address in its option but sent from the intruder's.
	g.nd(sec(172), intruder.mac, standby.ll, ndp.AllNodes, packet.MAC{}, standbyRA(sec(172)))

	sort.SliceStable(g.frames, func(i, j int) bool { return g.frames[i].At < g.frames[j].At })
	return g.frames
}

// Infinity is the lifetime that never runs out.
const Infinity = ndp.Infinity

// join is a host coming up: DAD for its link-local and global addresses,
// a router solicitation and the gateway's answer.
func (g *gen) join(at time.Duration, h, gw node) {
	for i, a := range []netip.Addr{h.ll, h.global} {
		t := at + sec(float64(i)*1.1)
		g.nd(t, h.mac, netip.IPv6Unspecified(), ndp.SolicitedNode(a), packet.MAC{}, ndp.Msg{Type: ndp.NS, Target: a, Nonce: []byte{h.mac[5], byte(i), 7, 7, 7, 7}})
	}
	for i := range 3 {
		t := at + sec(0.4+float64(i)*1.3)
		g.nd(t, h.mac, h.ll, ndp.AllRouters, packet.MAC{}, ndp.Msg{Type: ndp.RS, SLLA: h.mac, HasSLLA: true})
		if i == 0 {
			g.nd(t+sec(0.2), gw.mac, gw.ll, ndp.AllNodes, packet.MAC{}, gwRA(t))
		}
	}
}

// resolve is a host finding the gateway's address and the gateway the
// host's, then a ping between them.
func (g *gen) resolve(at time.Duration, h, gw node) {
	g.nd(at, h.mac, h.global, ndp.SolicitedNode(gw.global), packet.MAC{}, ndp.Msg{Type: ndp.NS, Target: gw.global, SLLA: h.mac, HasSLLA: true})
	g.nd(at+sec(0.002), gw.mac, gw.global, h.global, h.mac, ndp.Msg{Type: ndp.NA, Target: gw.global, Router: true, Solicited: true, Override: true, TLLA: gw.mac, HasTLLA: true})
	g.emit(at+sec(0.004), packet.Frame{SrcMAC: h.mac, DstMAC: gw.mac, Src: h.global, Dst: gw.global, HopLimit: 64, Proto: packet.ICMPv6, Payload: []byte{128, 0, 0, 0, 0, 1, 0, 1}})
	g.emit(at+sec(0.005), packet.Frame{SrcMAC: gw.mac, DstMAC: h.mac, Src: gw.global, Dst: h.global, HopLimit: 64, Proto: packet.ICMPv6, Payload: []byte{129, 0, 0, 0, 0, 1, 0, 1}})
	if g.rng.IntN(3) == 0 {
		g.nd(at+sec(5), gw.mac, gw.ll, h.ll, h.mac, ndp.Msg{Type: ndp.NS, Target: h.ll, SLLA: gw.mac, HasSLLA: true})
		g.nd(at+sec(5.001), h.mac, h.ll, gw.ll, gw.mac, ndp.Msg{Type: ndp.NA, Target: h.ll, Solicited: true, TLLA: h.mac, HasTLLA: true})
	}
	// Some web traffic, which the audit skips.
	g.emit(at+sec(0.01), packet.Frame{SrcMAC: h.mac, DstMAC: gw.mac, Src: h.global, Dst: netip.MustParseAddr("2001:db8:ffff::80"), HopLimit: 64, Proto: 6, Payload: make([]byte, 20)})
}

// WritePcap writes the demo capture as a classic pcap file and returns the
// number of frames.
func WritePcap(w io.Writer) (int, error) {
	pw, err := pcap.NewWriter(w, pcap.LinkEthernet)
	if err != nil {
		return 0, err
	}
	frames := Frames()
	for _, f := range frames {
		if err := pw.Write(Start.Add(f.At), f.Data); err != nil {
			return 0, err
		}
	}
	return len(frames), nil
}

// Replay hands the demo frames to fn in step with a clock running speed
// times faster than real time, returning after the last frame or when ctx
// is done. It is the live source for the panel's demo mode.
func Replay(ctx context.Context, speed float64, fn func(pcap.Packet)) {
	if speed <= 0 {
		speed = 1
	}
	begin := time.Now()
	for _, f := range Frames() {
		due := begin.Add(time.Duration(float64(f.At) / speed))
		if wait := time.Until(due); wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		} else if ctx.Err() != nil {
			return
		}
		fn(pcap.Packet{Time: Start.Add(f.At), Data: f.Data, OrigLen: len(f.Data), Link: pcap.LinkEthernet})
	}
}
