package ndp

import (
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
