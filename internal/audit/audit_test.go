package audit

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/ndp"
	"github.com/betulaydurmuss/ravenring/internal/packet"
	"github.com/betulaydurmuss/ravenring/internal/policy"
)

var (
	t0      = time.Date(2026, 11, 3, 9, 0, 0, 0, time.UTC)
	gw      = netip.MustParseAddr("fe80::1")
	backup  = netip.MustParseAddr("fe80::2")
	evil    = netip.MustParseAddr("fe80::bad")
	gwMAC   = mac(1)
	bkMAC   = mac(2)
	evilMAC = mac(0xee)
	pfx     = netip.MustParsePrefix("2001:db8:10::/64")
	dns     = netip.MustParseAddr("2001:db8:10::53")
)

func mac(n byte) packet.MAC { return packet.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, n} }

func at(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

// goodRA is what the link's router sends.
func goodRA() ndp.Msg {
	return ndp.Msg{
		Type: ndp.RA, CurHopLimit: 64, Other: true, RouterLifetime: 1800, SLLA: gwMAC, HasSLLA: true, MTU: 1500,
		Prefixes: []ndp.Prefix{{Prefix: pfx, OnLink: true, Auto: true, Valid: 86400, Preferred: 14400}},
		RDNSS:    []netip.Addr{dns}, RDNSSLifetime: 600,
	}
}

func pkt(src, dst netip.Addr, from packet.MAC, m ndp.Msg) packet.Packet {
	return packet.Packet{SrcMAC: from, HasMAC: true, Src: src, Dst: dst, HopLimit: 255, Proto: packet.ICMPv6, Payload: ndp.Marshal(m, src, dst)}
}

func raFrom(src netip.Addr, from packet.MAC, m ndp.Msg) packet.Packet {
	m.SLLA, m.HasSLLA = from, true
	return pkt(src, ndp.AllNodes, from, m)
}

const officePolicy = `
router fe80::1 mac 00:00:5e:00:53:01 name core-gw pref medium
router fe80::2 mac 00:00:5e:00:53:02 name backup pref low
prefix 2001:db8:10::/64
dns 2001:db8:10::53
domain corp.example
mtu 1500
hoplimit 64
managed no
other yes
`

func withPolicy(t *testing.T) *Auditor {
	t.Helper()
	p, err := policy.Load(strings.NewReader(officePolicy), "office.policy")
	if err != nil {
		t.Fatal(err)
	}
	return New(Options{Policy: p})
}

func codes(a *Auditor) map[string]Finding {
	out := map[string]Finding{}
	for _, f := range a.Findings() {
		out[f.Code+" "+f.Subject] = f
	}
	return out
}

func has(t *testing.T, a *Auditor, code, subject, text string) Finding {
	t.Helper()
	f, ok := codes(a)[code+" "+subject]
	if !ok {
		t.Fatalf("no %s for %s in %v", code, subject, keys(a))
	}
	if !strings.Contains(f.Text, text) {
		t.Fatalf("%s: %q lacks %q", code, f.Text, text)
	}
	return f
}

func keys(a *Auditor) []string {
	var k []string
	for c := range codes(a) {
		k = append(k, c)
	}
	return k
}

func TestCleanLink(t *testing.T) {
	a := withPolicy(t)
	for i := range 5 {
		a.Feed(at(float64(i*4)), raFrom(gw, gwMAC, goodRA()))
	}
	m := goodRA()
	m.Pref, m.RouterLifetime = ndp.PrefLow, 600
	a.Feed(at(1), raFrom(backup, bkMAC, m))
	if fs := a.Findings(); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
	rs := a.Routers()
	if len(rs) != 2 || rs[0].Addr != gw || rs[0].Status != StatusAllowed || rs[0].Name != "core-gw" || rs[0].RAs != 5 {
		t.Fatalf("%+v", rs)
	}
	if iv := rs[0].Interval; iv.Min != 4*time.Second || iv.Max != 4*time.Second || iv.Samples != 4 {
		t.Fatalf("%+v", iv)
	}
	if len(rs[0].MACs) != 1 || rs[0].MACs[0] != gwMAC || len(rs[0].Points) != 5 || rs[0].Points[0].Mark != "" {
		t.Fatalf("%+v", rs[0])
	}
	ps := a.Prefixes()
	if len(ps) != 1 || ps[0].Prefix != pfx || ps[0].Status != StatusAllowed || ps[0].Count != 6 || len(ps[0].Routers) != 2 {
		t.Fatalf("%+v", ps)
	}
	s := a.Summarize()
	if s.Verdict != VerdictClean || s.Routers != 2 || s.Allowed != 2 || s.Policy != "office.policy" {
		t.Fatalf("%+v", s)
	}
	st := a.Stats()
	if st.ND != 6 || st.ByType["RA"] != 6 || st.Duration() != 16*time.Second {
		t.Fatalf("%+v", st)
	}
}

func TestRogueRouter(t *testing.T) {
	a := withPolicy(t)
	a.Feed(at(0), raFrom(gw, gwMAC, goodRA()))
	m := goodRA()
	m.Pref = ndp.PrefHigh
	m.Prefixes = []ndp.Prefix{{Prefix: netip.MustParsePrefix("2001:db8:bad::/64"), OnLink: true, Auto: true, Valid: 3600, Preferred: 3600}}
	m.RDNSS = []netip.Addr{netip.MustParseAddr("2001:db8:bad::53")}
	m.DNSSL = []string{"evil.example"}
	a.Feed(at(2), raFrom(evil, evilMAC, m))
	has(t, a, "rogue-router", "fe80::bad", "the policy does not list it")
	has(t, a, "rogue-prefix", "2001:db8:bad::/64", "fe80::bad announced")
	has(t, a, "rogue-dns", "2001:db8:bad::53", "DNS server")
	has(t, a, "rogue-dns", "evil.example", "search domain")
	r, _ := a.Router(evil)
	if r.Status != StatusUnlisted || r.Worst != Bad || r.Findings != 4 || r.Points[0].Mark == "" {
		t.Fatalf("%+v", r)
	}
	if s := a.Summarize(); s.Verdict != VerdictAttack || s.Unlisted != 1 || s.Codes[0].Level != Bad {
		t.Fatalf("%+v", s)
	}
	// Using the gateway's MAC under another address is named.
	a.Feed(at(3), raFrom(netip.MustParseAddr("fe80::99"), gwMAC, goodRA()))
	has(t, a, "rogue-router", "fe80::99", "MAC address of core-gw")
}

func TestImpersonation(t *testing.T) {
	a := withPolicy(t)
	a.Feed(at(0), raFrom(gw, gwMAC, goodRA()))
	a.Feed(at(1), raFrom(gw, evilMAC, goodRA()))
	has(t, a, "router-spoof", "fe80::1", "not 00:00:5e:00:53:01")
	kill := goodRA()
	kill.RouterLifetime = 0
	a.Feed(at(2), raFrom(gw, evilMAC, kill))
	has(t, a, "router-kill", "fe80::1", "set its router lifetime to zero")
	r, _ := a.Router(gw)
	// The record keeps the real router's state.
	if r.RAs != 1 || r.Spoofed != 2 || len(r.Impostors) != 1 || r.RA.RouterLifetime != 1800 || len(r.Points) != 3 || r.Points[2].Mark != "router-kill" {
		t.Fatalf("%+v", r)
	}
	if _, ok := codes(a)["router-leaving fe80::1"]; ok {
		t.Fatal("an impostor's lifetime zero read as the router leaving")
	}
	// The router really leaving is only info.
	a.Feed(at(3), raFrom(gw, gwMAC, kill))
	if f := has(t, a, "router-leaving", "fe80::1", "zero"); f.Level != Info {
		t.Fatal(f.Level)
	}
}

func TestPreferenceAndDrift(t *testing.T) {
	a := withPolicy(t)
	m := goodRA()
	m.Pref, m.MTU, m.Managed, m.CurHopLimit = ndp.PrefHigh, 1400, true, 32
	a.Feed(at(0), raFrom(gw, gwMAC, m))
	has(t, a, "high-pref", "fe80::1", "allows it medium")
	has(t, a, "policy-drift", "fe80::1", "MTU 1400 instead of 1500, hop limit 32 instead of 64, managed flag on")
}

func TestNoPolicy(t *testing.T) {
	a := New(Options{})
	a.Feed(at(0), raFrom(gw, gwMAC, goodRA()))
	a.Feed(at(1), raFrom(backup, bkMAC, goodRA()))
	has(t, a, "new-router", "fe80::2", "began advertising after fe80::1")
	a.Feed(at(2), raFrom(gw, evilMAC, goodRA()))
	has(t, a, "router-spoof", "fe80::1", "before it came from 00:00:5e:00:53:01")
	// The impostor's MAC is not learned: it is caught again.
	kill := goodRA()
	kill.RouterLifetime = 0
	a.Feed(at(3), raFrom(gw, evilMAC, kill))
	has(t, a, "router-kill", "fe80::1", "not 00:00:5e:00:53:01 as before")
	if r, _ := a.Router(gw); r.Status != StatusSeen || len(r.MACs) != 1 {
		t.Fatalf("%+v", r)
	}
	if ps := a.Prefixes(); ps[0].Status != StatusSeen {
		t.Fatal(ps[0].Status)
	}
}

func TestMessageRules(t *testing.T) {
	a := New(Options{})
	p := raFrom(gw, gwMAC, goodRA())
	p.HopLimit = 64
	a.Feed(at(0), p)
	has(t, a, "hop-limit", "fe80::1", "hop limit 64")

	g := netip.MustParseAddr("2001:db8:10::1")
	a.Feed(at(1), raFrom(g, gwMAC, goodRA()))
	has(t, a, "not-link-local", "2001:db8:10::1", "non-link-local")

	frag := raFrom(gw, gwMAC, goodRA())
	frag.Frag, frag.Fragments, frag.Ext = &packet.Frag{ID: 1}, 2, []uint8{packet.Fragment, packet.DestOpts}
	a.Feed(at(2), frag)
	has(t, a, "ra-guard-evasion", "fe80::1", "in 2 fragments, behind fragment, destination options")

	mm := raFrom(gw, gwMAC, goodRA())
	mm.SrcMAC = evilMAC
	a.Feed(at(3), mm)
	has(t, a, "mac-mismatch", "fe80::1", "from 00:00:5e:00:53:ee but names 00:00:5e:00:53:01")

	bad := raFrom(gw, gwMAC, goodRA())
	bad.Payload[20] ^= 1
	a.Feed(at(4), bad)
	has(t, a, "malformed", "fe80::1", "a bad checksum")
	a.Feed(at(4.5), packet.Packet{Src: gw, Dst: ndp.AllNodes, HopLimit: 255, Proto: packet.ICMPv6, Payload: []byte{134, 0, 0, 0, 1}})
	has(t, a, "malformed", "fe80::1", "too short")

	m := goodRA()
	m.MTU = 1000
	m.Prefixes = []ndp.Prefix{{Prefix: pfx, Valid: 100, Preferred: 200}, {Prefix: netip.MustParsePrefix("2001:db8:20::/64"), Valid: 0}}
	a.Feed(at(5), raFrom(gw, gwMAC, m))
	has(t, a, "bad-mtu", "fe80::1", "MTU of 1000")
	has(t, a, "bad-lifetimes", "2001:db8:10::/64", "preferred lifetime 3m20s above valid lifetime 1m40s")
	has(t, a, "prefix-kill", "2001:db8:20::/64", "valid lifetime of zero")
	if ps := a.Prefixes(); !ps[1].Killed {
		t.Fatalf("%+v", ps)
	}
	st := a.Stats()
	if st.Fragmented != 1 || st.BadChecksum != 1 {
		t.Fatalf("%+v", st)
	}
}

func TestFlood(t *testing.T) {
	a := withPolicy(t)
	a.Feed(at(0), raFrom(gw, gwMAC, goodRA()))
	for i := range 300 {
		src := netip.MustParseAddr(fmt.Sprintf("fe80::f:%x", i+1))
		m := goodRA()
		m.Prefixes = []ndp.Prefix{{Prefix: netip.MustParsePrefix(fmt.Sprintf("2001:db8:f%03x::/64", i)), OnLink: true, Auto: true, Valid: 3600, Preferred: 3600}}
		a.Feed(at(1+float64(i)*0.005), raFrom(src, mac(byte(i)), m))
	}
	f := has(t, a, "ra-flood", "link", "advertisements from up to")
	if f.Count < 250 {
		t.Fatal(f.Count)
	}
	// The flood is one finding, not hundreds; even the sources seen just
	// before it was recognised are folded into it.
	n := 0
	for _, x := range a.Findings() {
		if x.Code == "rogue-router" || x.Code == "rogue-prefix" {
			n++
		}
	}
	if n != 0 {
		t.Fatalf("%d rogue findings", n)
	}
	// Flood sources are counted, not kept.
	if s := a.Stats(); s.FloodRAs < 250 || len(a.Routers()) != 1 || len(a.Prefixes()) != 1 {
		t.Fatalf("flood %d, routers %d", s.FloodRAs, len(a.Routers()))
	}
	// After a quiet spell a new burst is a new episode with fresh text.
	for i := range 30 {
		a.Feed(at(60+float64(i)*0.01), raFrom(gw, gwMAC, goodRA()))
	}
	if g := has(t, a, "ra-flood", "link", "in this flood number 2"); g.Count != f.Count+10 {
		t.Fatal(g.Count, f.Count)
	}
}

func TestInconsistent(t *testing.T) {
	a := withPolicy(t)
	a.Feed(at(0), raFrom(gw, gwMAC, goodRA()))
	m := goodRA()
	m.Pref, m.MTU, m.Other = ndp.PrefLow, 1480, false
	a.Feed(at(1), raFrom(backup, bkMAC, m))
	f := has(t, a, "inconsistent", "fe80::1 and fe80::2", "fe80::2 and fe80::1 disagree: MTU 1480 against 1500, other flag off against on")
	if f.Kind != KindLink {
		t.Fatal(f.Kind)
	}
}

func TestChangesAndPoints(t *testing.T) {
	a := New(Options{})
	a.Feed(at(0), raFrom(gw, gwMAC, goodRA()))
	m := goodRA()
	m.Managed, m.RDNSS = true, nil
	a.Feed(at(4), raFrom(gw, gwMAC, m))
	r, _ := a.Router(gw)
	got := map[string]string{}
	for _, c := range r.Changes {
		got[c.Field] = c.From + " -> " + c.To
	}
	if got["managed"] != "off -> on" || got["DNS"] != "2001:db8:10::53 -> none" || len(got) != 2 {
		t.Fatal(got)
	}
	for i := range maxPoints + 10 {
		a.Feed(at(10+float64(i)), raFrom(gw, gwMAC, goodRA()))
	}
	r, _ = a.Router(gw)
	if len(r.Points) > maxPoints || len(r.Points) < maxPoints/2 {
		t.Fatal(len(r.Points))
	}
}

func na(target netip.Addr, from packet.MAC, override, router bool) packet.Packet {
	m := ndp.Msg{Type: ndp.NA, Target: target, Override: override, Router: router, TLLA: from, HasTLLA: true}
	return pkt(target, ndp.AllNodes, from, m)
}

func dadProbe(target netip.Addr, from packet.MAC) packet.Packet {
	return pkt(netip.IPv6Unspecified(), ndp.SolicitedNode(target), from, ndp.Msg{Type: ndp.NS, Target: target})
}

func TestNeighbors(t *testing.T) {
	a := New(Options{})
	h := netip.MustParseAddr("2001:db8:10::200:5eff:fe00:5310")
	hMAC := mac(0x10)
	a.Feed(at(0), pkt(h, ndp.SolicitedNode(gw), hMAC, ndp.Msg{Type: ndp.NS, Target: gw, SLLA: hMAC, HasSLLA: true}))
	a.Feed(at(0.1), na(h, hMAC, true, false))
	// Another MAC takes the address over.
	a.Feed(at(10), na(h, evilMAC, true, false))
	has(t, a, "na-spoof", h.String(), "belonged to 00:00:5e:00:53:10; 00:00:5e:00:53:ee claimed it")
	// The owner taking it back still names the newcomer.
	a.Feed(at(10.5), na(h, hMAC, true, false))
	has(t, a, "na-spoof", h.String(), "belonged to 00:00:5e:00:53:10; 00:00:5e:00:53:ee claimed it")
	n, ok := a.Neighbor(h)
	if !ok || n.Scope != "global" || n.IID != "eui-64" || len(n.MACs) != 2 || n.MACs[0].Count != 3 {
		t.Fatalf("%+v", n)
	}
	if owners := a.MACOwner(evilMAC); len(owners) != 1 || owners[0] != h {
		t.Fatal(owners)
	}

	// The router flag from a host that never advertised.
	a.Feed(at(11), na(netip.MustParseAddr("fe80::77"), mac(0x77), false, true))
	has(t, a, "na-router", "fe80::77", "never advertised")
	// From a router it is fine.
	a.Feed(at(12), raFrom(gw, gwMAC, goodRA()))
	a.Feed(at(13), na(gw, gwMAC, false, true))
	if _, ok := codes(a)["na-router fe80::1"]; ok {
		t.Fatal("router flagged")
	}

	// Duplicate address detection answered once is a collision; the same
	// MAC answering three probes is a denial of service.
	for i := range 3 {
		target := netip.MustParseAddr(fmt.Sprintf("2001:db8:10::%x", 0x100+i))
		a.Feed(at(20+float64(i)), dadProbe(target, mac(byte(0x20+i))))
		a.Feed(at(20.2+float64(i)), na(target, evilMAC, true, false))
	}
	has(t, a, "dad-collision", "2001:db8:10::100", "00:00:5e:00:53:20 tried to use")
	has(t, a, "dad-dos", evilMAC.String(), "3 addresses")
	if n, _ := a.Neighbor(netip.MustParseAddr("2001:db8:10::100")); n.DAD != 1 || n.IID != "low" {
		t.Fatalf("%+v", n)
	}
	// An answer long after the probe is not a defence.
	late := netip.MustParseAddr("2001:db8:10::300")
	a.Feed(at(30), dadProbe(late, mac(0x30)))
	a.Feed(at(40), na(late, mac(0x31), true, false))
	if _, ok := codes(a)["dad-collision "+late.String()]; ok {
		t.Fatal("late answer counted")
	}

	// Redirects from routers pass, from anyone else they are flagged.
	red := ndp.Msg{Type: ndp.Redirect, Target: backup, Dest: netip.MustParseAddr("2001:db8:99::1")}
	a.Feed(at(50), pkt(gw, h, gwMAC, red))
	a.Feed(at(51), pkt(evil, h, evilMAC, red))
	if _, ok := codes(a)["redirect fe80::1"]; ok {
		t.Fatal("router redirect flagged")
	}
	has(t, a, "redirect", "fe80::bad", "never advertised")

	// Many solicitations.
	for i := range 60 {
		src := netip.MustParseAddr(fmt.Sprintf("fe80::c:%x", i+1))
		a.Feed(at(60+float64(i)*0.1), pkt(src, ndp.AllRouters, mac(byte(i)), ndp.Msg{Type: ndp.RS, SLLA: mac(byte(i)), HasSLLA: true}))
	}
	has(t, a, "rs-storm", "link", "router solicitations within ten seconds")
}

func TestAddressKinds(t *testing.T) {
	cases := map[string][2]string{
		"fe80::200:5eff:fe00:5301": {"link-local", "eui-64"},
		"fd00::1":                  {"unique-local", "low"},
		"2001:db8::a1b2:c3d4:e5f6": {"global", "random"},
	}
	for s, want := range cases {
		a := netip.MustParseAddr(s)
		if Scope(a) != want[0] || IID(a) != want[1] {
			t.Fatal(s, Scope(a), IID(a))
		}
	}
	m, ok := EUI64MAC(netip.MustParseAddr("fe80::200:5eff:fe00:5301"))
	if !ok || m != gwMAC {
		t.Fatal(m)
	}
	if _, ok := EUI64MAC(netip.MustParseAddr("fe80::1")); ok {
		t.Fatal("low IID read as EUI-64")
	}
}

func TestLearn(t *testing.T) {
	a := New(Options{})
	m := goodRA()
	m.DNSSL = []string{"corp.example"}
	a.Feed(at(0), raFrom(gw, gwMAC, m))
	b := goodRA()
	b.Pref = ndp.PrefLow
	a.Feed(at(1), raFrom(backup, bkMAC, b))
	// A router hiding its advertisement from RA guard is left out; the
	// gateway, impersonated, is not to blame and stays.
	hidden := raFrom(evil, evilMAC, goodRA())
	hidden.Ext = []uint8{packet.DestOpts}
	a.Feed(at(2), hidden)
	a.Feed(at(3), raFrom(gw, evilMAC, goodRA()))
	p, skipped := a.Learn()
	if len(p.Routers) != 2 || p.Routers[0].Addr != gw || !p.Routers[0].HasMAC || p.Routers[0].MaxPref != ndp.PrefMedium {
		t.Fatalf("%+v", p.Routers)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "fe80::bad left out: ra-guard-evasion finding") {
		t.Fatal(skipped)
	}
	if len(p.Prefixes) != 1 || p.Prefixes[0] != pfx || len(p.DNS) != 1 || len(p.Domains) != 1 || p.MTU != 1500 || p.HopLimit != 64 {
		t.Fatalf("%+v", p)
	}
	if p.Managed == nil || *p.Managed || p.Other == nil || !*p.Other {
		t.Fatalf("%+v", p)
	}
	// The learned policy finds nothing wrong with the routers it came from.
	var text strings.Builder
	_ = policy.Format(&text, p, "")
	pol, err := policy.Load(strings.NewReader(text.String()), "learned")
	if err != nil {
		t.Fatal(err, text.String())
	}
	b2 := New(Options{Policy: pol})
	b2.Feed(at(0), raFrom(gw, gwMAC, m))
	b2.Feed(at(1), raFrom(backup, bkMAC, b))
	if fs := b2.Findings(); len(fs) != 0 {
		t.Fatalf("%+v", fs)
	}
}

func TestLimits(t *testing.T) {
	a := New(Options{MaxFindings: 2, MaxNeighbors: 3, MaxPrefixes: 1})
	for i := range 5 {
		p := raFrom(netip.MustParseAddr(fmt.Sprintf("2001:db8::%d", i+1)), mac(byte(i)), goodRA())
		p.HopLimit = 1
		a.Feed(at(float64(i*20)), p)
	}
	m := goodRA()
	m.Prefixes = append(m.Prefixes, ndp.Prefix{Prefix: netip.MustParsePrefix("2001:db8:99::/64"), Valid: 1})
	a.Feed(at(200), raFrom(gw, gwMAC, m))
	for i := range 5 {
		a.Feed(at(300), na(netip.MustParseAddr(fmt.Sprintf("2001:db8:5::%d", i+1)), mac(byte(i)), false, false))
	}
	if len(a.Findings()) != 2 || len(a.Neighbors()) != 3 || len(a.Prefixes()) != 1 || a.Stats().Dropped == 0 {
		t.Fatalf("%d findings, %d neighbors, %d prefixes, dropped %d", len(a.Findings()), len(a.Neighbors()), len(a.Prefixes()), a.Stats().Dropped)
	}
	if CheckFor("nope").Title != "nope" || CheckFor("ra-flood").Level != Bad {
		t.Fatal("catalog")
	}
	// Not ICMPv6, or ICMPv6 that is not Neighbor Discovery.
	a.Feed(at(400), packet.Packet{Src: gw, Dst: backup, Proto: 6})
	a.Feed(at(400), packet.Packet{Src: gw, Dst: backup, Proto: packet.ICMPv6, Payload: []byte{128, 0, 0, 0}})
	if s := a.Stats(); s.ICMPv6 != 12 || s.Packets != 13 {
		t.Fatalf("%+v", s)
	}
}
