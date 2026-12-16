package demo

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/audit"
	"github.com/betulaydurmuss/ravenring/internal/packet"
	"github.com/betulaydurmuss/ravenring/internal/pcap"
	"github.com/betulaydurmuss/ravenring/internal/policy"
)

func run(t *testing.T, withPolicy bool) *audit.Auditor {
	t.Helper()
	opt := audit.Options{}
	if withPolicy {
		pol, err := policy.Load(strings.NewReader(Policy), "demo.policy")
		if err != nil {
			t.Fatal(err)
		}
		opt.Policy = pol
	}
	a := audit.New(opt)
	r := packet.NewReassembler(0)
	for _, f := range Frames() {
		p, err := packet.Decode(pcap.LinkEthernet, f.Data)
		if err != nil {
			t.Fatal(err)
		}
		if p, ok := r.Add(Start.Add(f.At), p); ok {
			a.Feed(Start.Add(f.At), p)
		}
	}
	if r.Dropped != 0 || r.Waiting() != 0 {
		t.Fatalf("fragments dropped %d, waiting %d", r.Dropped, r.Waiting())
	}
	return a
}

func TestEveryAttackIsFound(t *testing.T) {
	a := run(t, true)
	got := map[string]bool{}
	for _, f := range a.Findings() {
		got[f.Code+" "+f.Subject] = true
	}
	for _, want := range []string{
		"rogue-router fe80::bad", "rogue-prefix 2001:db8:bad::/64", "rogue-dns 2001:db8:bad::53", "rogue-dns corp-example.net",
		"router-kill fe80::1", "ra-flood link", "ra-guard-evasion fe80::bad", "na-spoof 2001:db8:10::1",
		"dad-dos 00:00:5e:00:53:ee", "redirect 2001:db8:10::bad",
		"hop-limit 2001:db8:dead::1", "not-link-local 2001:db8:dead::1", "mac-mismatch fe80::2", "router-spoof fe80::2",
		"inconsistent fe80::1 and fe80::2", "policy-drift fe80::2", "prefix-kill 2001:db8:9::/64",
	} {
		if !got[want] {
			t.Errorf("missing %s", want)
		}
	}
	// The workstation's address is random, so look for the code alone.
	found := false
	for k := range got {
		found = found || strings.HasPrefix(k, "na-router ")
	}
	if !found {
		t.Error("missing na-router")
	}
	// The real routers' records stay clean of what was sent in their name.
	gw, _ := a.Router(netipAddr("fe80::1"))
	if gw.Status != audit.StatusAllowed || gw.Spoofed != 3 || gw.RA.RouterLifetime != 1800 || len(gw.MACs) != 1 {
		t.Fatalf("%+v", gw)
	}
	s := a.Summarize()
	if s.Verdict != audit.VerdictAttack || s.Allowed != 2 || s.Routers > 5 || a.Stats().FloodRAs < 390 {
		t.Fatalf("%+v %+v", s, a.Stats())
	}
	// Nothing the legitimate traffic does is flagged by itself.
	for _, f := range a.Findings() {
		if f.Code == "rogue-router" && strings.HasPrefix(f.Subject, "fe80::") && f.Subject != "fe80::bad" {
			t.Errorf("flood source kept: %s", f.Subject)
		}
	}
}

func TestWithoutPolicy(t *testing.T) {
	a := run(t, false)
	got := map[string]bool{}
	for _, f := range a.Findings() {
		got[f.Code+" "+f.Subject] = true
	}
	for _, want := range []string{"new-router fe80::2", "new-router fe80::bad", "router-kill fe80::1", "router-spoof fe80::2", "ra-flood link"} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
	// A policy learned from this capture leaves out the intruder.
	p, skipped := a.Learn()
	for _, r := range p.Routers {
		if r.Addr.String() == "fe80::bad" {
			t.Fatal("intruder learned")
		}
	}
	if len(skipped) == 0 {
		t.Fatal("nothing skipped")
	}
}

func TestFramesAreStable(t *testing.T) {
	a, b := Frames(), Frames()
	if len(a) != len(b) || len(a) < 1000 {
		t.Fatal(len(a), len(b))
	}
	for i := range a {
		if a[i].At != b[i].At || !bytes.Equal(a[i].Data, b[i].Data) {
			t.Fatalf("frame %d differs", i)
		}
		if i > 0 && a[i].At < a[i-1].At {
			t.Fatalf("frame %d out of order", i)
		}
		if a[i].At >= Length {
			t.Fatalf("frame %d after the end", i)
		}
	}
}

func TestWritePcap(t *testing.T) {
	var buf bytes.Buffer
	n, err := WritePcap(&buf)
	if err != nil || n != len(Frames()) {
		t.Fatal(n, err)
	}
	r, err := pcap.NewReader(&buf)
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for {
		p, err := r.Next()
		if err != nil {
			break
		}
		if count == 0 && p.Time.Before(Start) {
			t.Fatal(p.Time)
		}
		count++
	}
	if count != n {
		t.Fatal(count, n)
	}
}

func TestReplayStopsOnCancel(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	n := 0
	done := make(chan struct{})
	go func() {
		Replay(ctx, 1, func(pcap.Packet) { n++ })
		close(done)
	}()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("replay did not stop")
	}
	// At full speed the whole capture goes through.
	m := 0
	Replay(context.Background(), 1e6, func(pcap.Packet) { m++ })
	if m != len(Frames()) {
		t.Fatal(m)
	}
}

func TestHelpers(t *testing.T) {
	if a := EUI64(link, MAC(1)); a.String() != "2001:db8:10:0:200:5eff:fe00:5301" {
		t.Fatal(a)
	}
	if MAC(0xee).String() != "00:00:5e:00:53:ee" {
		t.Fatal(MAC(0xee))
	}
}

func netipAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
