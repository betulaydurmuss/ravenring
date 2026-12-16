package policy

import (
	"net/netip"
	"strings"
	"testing"

	"github.com/betulaydurmuss/ravenring/internal/ndp"
	"github.com/betulaydurmuss/ravenring/internal/packet"
)

const sample = `
# office link
router fe80::1 mac 00:00:5e:00:53:01 name core-gw
router fe80::2 name backup pref low   # standby
prefix 2001:db8:10::/64
prefix 2001:db8:20::/48
dns 2001:db8:10::53
domain Corp.Example.
mtu 1500
hoplimit 64
managed no
other yes
`

func TestLoad(t *testing.T) {
	p, err := Load(strings.NewReader(sample), "office.policy")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Routers) != 2 || p.MTU != 1500 || p.HopLimit != 64 || p.Managed == nil || *p.Managed || p.Other == nil || !*p.Other {
		t.Fatalf("%+v", p)
	}
	r, ok := p.Router(netip.MustParseAddr("fe80::1%eth0"))
	if !ok || !r.HasMAC || r.MAC.String() != "00:00:5e:00:53:01" || r.Label() != "core-gw" || r.MaxPref != ndp.PrefHigh || r.Line != 3 {
		t.Fatalf("%+v", r)
	}
	b, _ := p.Router(netip.MustParseAddr("fe80::2"))
	if b.HasMAC || b.MaxPref != ndp.PrefLow {
		t.Fatalf("%+v", b)
	}
	if _, ok := p.Router(netip.MustParseAddr("fe80::3")); ok {
		t.Fatal("unknown router found")
	}
	if m, ok := p.RouterByMAC(r.MAC); !ok || m.Addr != r.Addr {
		t.Fatal("by mac")
	}
	if _, ok := p.RouterByMAC(packet.MAC{1}); ok {
		t.Fatal("unknown mac found")
	}
	for x, want := range map[string]bool{
		"2001:db8:10::/64": true, "2001:db8:20:5::/64": true, "2001:db8:20::/48": true,
		"2001:db8::/32": false, "2001:db8:11::/64": false,
	} {
		if p.PrefixAllowed(netip.MustParsePrefix(x)) != want {
			t.Fatal(x)
		}
	}
	if !p.DNSAllowed(netip.MustParseAddr("2001:db8:10::53")) || p.DNSAllowed(netip.MustParseAddr("2001:db8:10::54")) {
		t.Fatal("dns")
	}
	if !p.DomainAllowed("corp.example.") || p.DomainAllowed("evil.example") {
		t.Fatal("domain")
	}
	if (Router{Addr: netip.MustParseAddr("fe80::9")}).Label() != "fe80::9" {
		t.Fatal("label")
	}
}
