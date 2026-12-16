package ndp

import (
	"encoding/json"
	"errors"
	"net/netip"
	"reflect"
	"strings"
	"testing"

	"github.com/betulaydurmuss/ravenring/internal/packet"
)

var (
	ll1  = netip.MustParseAddr("fe80::1")
	host = netip.MustParseAddr("fe80::200:5eff:fe00:5310")
	mac  = packet.MAC{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
)

func roundTrip(t *testing.T, m Msg, src, dst netip.Addr) Msg {
	t.Helper()
	b := Marshal(m, src, dst)
	if len(b)%8 != 0 && m.Type != RS {
		t.Fatalf("%s: length %d", m.Type, len(b))
	}
	got, err := Parse(b, src, dst, false)
	if err != nil {
		t.Fatal(err)
	}
	if got.BadChecksum || got.BadOptions {
		t.Fatalf("%s: %+v", m.Type, got)
	}
	return got
}

func TestRouterAdvertisement(t *testing.T) {
	m := Msg{
		Type: RA, CurHopLimit: 64, Managed: true, Other: true, Pref: PrefHigh, RouterLifetime: 1800,
		Reachable: 30000, Retrans: 1000, SLLA: mac, HasSLLA: true, MTU: 1500,
		Prefixes: []Prefix{
			{Prefix: netip.MustParsePrefix("2001:db8:10::/64"), OnLink: true, Auto: true, Valid: 86400, Preferred: 14400},
			{Prefix: netip.MustParsePrefix("2001:db8:20::/48"), OnLink: true, Valid: Infinity, Preferred: Infinity},
		},
		Routes: []Route{
			{Prefix: netip.MustParsePrefix("::/0"), Pref: PrefLow, Lifetime: 600},
			{Prefix: netip.MustParsePrefix("2001:db8:30::/48"), Pref: PrefHigh, Lifetime: 600},
			{Prefix: netip.MustParsePrefix("2001:db8:40:1:2::/80"), Pref: PrefMedium, Lifetime: 60},
		},
		RDNSS:         []netip.Addr{netip.MustParseAddr("2001:db8:10::53"), netip.MustParseAddr("2001:db8:10::54")},
		RDNSSLifetime: 600,
		DNSSL:         []string{"corp.example", "lab.example.org"},
		DNSSLLifetime: 600,
		PREF64:        netip.MustParsePrefix("64:ff9b::/96"),
		PREF64Life:    1800,
		Captive:       "https://portal.example/api",
	}
	got := roundTrip(t, m, ll1, AllNodes)
	if !reflect.DeepEqual(got, m) {
		t.Fatalf("\n got %+v\nwant %+v", got, m)
	}
	// Each preference survives.
	for _, p := range []Pref{PrefLow, PrefMedium, PrefHigh, PrefReserved} {
		if got := roundTrip(t, Msg{Type: RA, Pref: p}, ll1, AllNodes); got.Pref != p {
			t.Fatal(p, got.Pref)
		}
	}
}

func TestOtherTypes(t *testing.T) {
	cases := []Msg{
		{Type: RS, SLLA: mac, HasSLLA: true},
		{Type: NS, Target: host, SLLA: mac, HasSLLA: true, Nonce: []byte{1, 2, 3, 4, 5, 6}},
		{Type: NA, Target: host, Router: true, Solicited: true, Override: true, TLLA: mac, HasTLLA: true},
		{Type: Redirect, Target: ll1, Dest: netip.MustParseAddr("2001:db8:99::1"), TLLA: mac, HasTLLA: true},
	}
	for _, m := range cases {
		if got := roundTrip(t, m, host, ll1); !reflect.DeepEqual(got, m) {
			t.Fatalf("\n got %+v\nwant %+v", got, m)
		}
	}
}

func TestChecksumAndCut(t *testing.T) {
	b := Marshal(Msg{Type: NS, Target: host}, host, ll1)
	if m, _ := Parse(b, host, ll1, false); m.BadChecksum {
		t.Fatal("good checksum refused")
	}
	// The same bytes claimed by another source fail.
	if m, _ := Parse(b, ll1, ll1, false); !m.BadChecksum {
		t.Fatal("wrong pseudo header accepted")
	}
	b[10] ^= 0xff
	if m, _ := Parse(b, host, ll1, false); !m.BadChecksum {
		t.Fatal("changed byte accepted")
	}
	// A cut message is not checked.
	if m, _ := Parse(b, host, ll1, true); m.BadChecksum {
		t.Fatal("cut message checked")
	}
}

func TestBadAndUnknownOptions(t *testing.T) {
	zero := Marshal(Msg{Type: RA}, ll1, AllNodes, []byte{OptMTU, 0, 0, 0, 0, 0, 0, 0})
	if m, _ := Parse(zero, ll1, AllNodes, false); !m.BadOptions {
		t.Fatal("zero-length option accepted")
	}
	long := Marshal(Msg{Type: RA}, ll1, AllNodes, []byte{OptMTU, 2, 0, 0, 0, 0, 5, 220})
	if m, _ := Parse(long, ll1, AllNodes, false); !m.BadOptions {
		t.Fatal("overrunning option accepted")
	}
	odd := Marshal(Msg{Type: RA}, ll1, AllNodes, []byte{200, 1, 0, 0, 0, 0, 0, 0}, []byte{7})
	m, _ := Parse(odd, ll1, AllNodes, false)
	if !m.BadOptions || !reflect.DeepEqual(m.Unknown, []uint8{200}) {
		t.Fatalf("%+v", m)
	}
	red := Marshal(Msg{Type: Redirect, Target: ll1, Dest: host}, ll1, host, []byte{OptRedirected, 1, 0, 0, 0, 0, 0, 0})
	if m, _ := Parse(red, ll1, host, false); !m.Redirected || m.BadOptions {
		t.Fatalf("%+v", m)
	}
}

func TestShortAndNotND(t *testing.T) {
	if _, err := Parse([]byte{128, 0, 0, 0, 0, 0, 0, 0}, ll1, host, false); !errors.Is(err, ErrNotND) {
		t.Fatal(err)
	}
	if _, err := Parse([]byte{134, 0}, ll1, host, false); !errors.Is(err, ErrShort) {
		t.Fatal(err)
	}
	if _, err := Parse(make([]byte, 12), ll1, host, false); !errors.Is(err, ErrNotND) {
		t.Fatal(err)
	}
	b := Marshal(Msg{Type: RA}, ll1, host)
	if _, err := Parse(b[:12], ll1, host, true); !errors.Is(err, ErrShort) || !strings.Contains(err.Error(), "RA needs 16") {
		t.Fatal(err)
	}
}

func TestDomains(t *testing.T) {
	got := domains([]byte{3, 'f', 'o', 'o', 0, 1, 'a', 1, 'b', 0, 0, 0, 0})
	if !reflect.DeepEqual(got, []string{"foo", "a.b"}) {
		t.Fatal(got)
	}
	// A label longer than what is left ends the list.
	if got := domains([]byte{9, 'x'}); got != nil {
		t.Fatal(got)
	}
}

func TestHelpers(t *testing.T) {
	if g := SolicitedNode(netip.MustParseAddr("2001:db8::abcd:1234:5678")); g.String() != "ff02::1:ff34:5678" {
		t.Fatal(g)
	}
	if p, err := ParsePref("high"); err != nil || p != PrefHigh {
		t.Fatal(p, err)
	}
	if _, err := ParsePref("urgent"); err == nil {
		t.Fatal("bad preference accepted")
	}
	if Type(140).String() != "type 140" || RA.String() != "RA" || !IsND(135) || IsND(128) {
		t.Fatal("type names")
	}
	b, _ := json.Marshal(Msg{Type: NA, Target: host, TLLA: mac})
	if !strings.Contains(string(b), `"type":"NA"`) || !strings.Contains(string(b), `"tlla":"00:00:5e:00:53:01"`) || strings.Contains(string(b), "slla") {
		t.Fatal(string(b))
	}
}
