package policy

import (
	"net/netip"
	"reflect"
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

func TestFormatRoundTrip(t *testing.T) {
	p, err := Load(strings.NewReader(sample), "a")
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := Format(&b, p, "learned from x.pcap\nreview before use"); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(b.String(), "# learned from x.pcap\n# review before use\n\nrouter fe80::1 mac 00:00:5e:00:53:01 name core-gw\nrouter fe80::2 name backup pref low\n") {
		t.Fatal(b.String())
	}
	q, err := Load(strings.NewReader(b.String()), "a")
	if err != nil {
		t.Fatal(err)
	}
	for i := range q.Routers {
		q.Routers[i].Line = p.Routers[i].Line
	}
	if !reflect.DeepEqual(p, q) {
		t.Fatalf("\n%+v\n%+v", p, q)
	}
	// An empty policy writes nothing but the comment.
	b.Reset()
	empty, _ := Load(strings.NewReader(""), "e")
	_ = Format(&b, empty, "")
	if b.String() != "" {
		t.Fatal(b.String())
	}
}

func TestLoadErrors(t *testing.T) {
	cases := map[string]string{
		"router":                               "needs an address",
		"router 10.0.0.1":                      "not an IPv6 address",
		"router 2001:db8::1":                   "link-local",
		"router fe80::1\nrouter fe80::1":       "listed twice",
		"router fe80::1 mac":                   "needs a value",
		"router fe80::1 mac zz":                "bad MAC",
		"router fe80::1 pref urgent":           "not high, medium or low",
		"router fe80::1 pref reserved":         "not high, medium or low",
		"router fe80::1 color red":             "unknown setting",
		"prefix 2001:db8::1/64":                "host bits",
		"prefix 10.0.0.0/8":                    "not an IPv6 prefix",
		"prefix 2001:db8::/64 2001:db8:1::/64": "one value",
		"dns 10.0.0.53":                        "not an IPv6 address",
		"mtu 900":                              "at least 1280",
		"hoplimit 0":                           "1 to 255",
		"hoplimit 300":                         "1 to 255",
		"managed maybe":                        "yes or no",
		"gateway fe80::1":                      "unknown statement",
		"domain":                               "one value",
	}
	for text, want := range cases {
		_, err := Load(strings.NewReader(text), "p")
		if err == nil || !strings.Contains(err.Error(), want) || !strings.HasPrefix(err.Error(), "p:") {
			t.Fatalf("%q: %v", text, err)
		}
	}
	_, err := Load(strings.NewReader("prefix 2001:db8::/64\n\nmtu x"), "file")
	if err == nil || !strings.HasPrefix(err.Error(), "file:3:") {
		t.Fatal(err)
	}
}
