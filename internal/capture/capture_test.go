package capture

import (
	"bytes"
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/audit"
	"github.com/betulaydurmuss/ravenring/internal/demo"
	"github.com/betulaydurmuss/ravenring/internal/ndp"
	"github.com/betulaydurmuss/ravenring/internal/packet"
	"github.com/betulaydurmuss/ravenring/internal/pcap"
	"github.com/betulaydurmuss/ravenring/internal/policy"
)

func demoFile(t *testing.T) *bytes.Buffer {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return &buf
}

func demoOptions(t *testing.T) audit.Options {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	return audit.Options{Policy: p}
}

func TestReadFromAndView(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), demoFile(t)); err != nil {
		t.Fatal(err)
	}
	v := c.View()
	if v.Info.Format != "pcap" || v.Info.Link != "ethernet" || v.Info.Frames != len(demo.Frames()) || v.Info.Stats.ND == 0 || v.Info.Stats.Fragmented != 2 {
		t.Fatalf("info %+v", v.Info)
	}
	if v.Summary.Verdict != audit.VerdictAttack || len(v.Routers) != v.Summary.Routers || len(v.Findings) == 0 || len(v.Prefixes) != v.Summary.Prefixes {
		t.Fatalf("summary %+v", v.Summary)
	}
	again := c.View()
	if again.Info.Version != v.Info.Version || &again.Routers[0] != &v.Routers[0] {
		t.Fatal("view not cached between calls")
	}
	r, ok := c.Router(netip.MustParseAddr("fe80::1"))
	if !ok || r.Name != "core-gw" || r.Status != audit.StatusAllowed {
		t.Fatalf("router %+v", r)
	}
	if _, ok := c.Router(netip.MustParseAddr("fe80::99")); ok {
		t.Fatal("router that never advertised")
	}
	ns := c.Neighbors()
	if len(ns) != v.Summary.Neighbors {
		t.Fatal(len(ns))
	}
	if n, ok := c.Neighbor(ns[0].Addr); !ok || n.Addr != ns[0].Addr {
		t.Fatal("neighbor")
	}
	if _, ok := c.Neighbor(netip.MustParseAddr("2001:db8::dead")); ok {
		t.Fatal("unknown neighbor")
	}
	p, skipped := c.Learn()
	if len(p.Routers) == 0 || len(skipped) == 0 {
		t.Fatal(p, skipped)
	}
	if s.Get(c.Info().ID) != c || s.Get("nope") != nil || len(s.Infos()) != 1 || s.Policy() == nil {
		t.Fatal("set lookup")
	}
}

func TestSkippedFramesAreCounted(t *testing.T) {
	c := New("1", "x", "x", audit.Options{})
	src, dst := netip.MustParseAddr("fe80::1"), ndp.AllNodes
	frame := packet.Build(packet.Frame{Src: src, Dst: dst, HopLimit: 255, Proto: packet.ICMPv6, Payload: ndp.Marshal(ndp.Msg{Type: ndp.RA, RouterLifetime: 60}, src, dst)})
	v4 := append([]byte{}, frame...)
	v4[12], v4[13] = 0x08, 0x00
	c.Add(pcap.Packet{Time: time.Unix(1, 0), Data: frame, Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(2, 0), Data: v4, Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(3, 0), Data: frame[:20], Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(4, 0), Data: frame, Link: pcap.LinkType(999)})
	in := c.Info()
	if in.Stats.ND != 1 || in.Skipped["not-ipv6"] != 1 || in.Skipped["truncated"] != 1 || in.Skipped["link-type"] != 1 || in.Frames != 4 {
		t.Fatalf("%+v", in)
	}
	// A fragment whose other half never comes is held, then counted.
	f := packet.Frame{Src: src, Dst: dst, HopLimit: 255, Proto: packet.ICMPv6, Payload: make([]byte, 64)}
	parts := packet.BuildFragments(f, 32, 1)
	c.Add(pcap.Packet{Time: time.Unix(5, 0), Data: parts[0], Link: pcap.LinkEthernet})
	c.Add(pcap.Packet{Time: time.Unix(500, 0), Data: packet.BuildFragments(f, 32, 2)[0], Link: pcap.LinkEthernet})
	if in := c.Info(); in.FragmentsDropped != 1 {
		t.Fatalf("%+v", in)
	}
}

func TestReadFromBadInput(t *testing.T) {
	c := New("1", "x", "x", audit.Options{})
	if err := c.ReadFrom(context.Background(), bytes.NewReader([]byte("not a capture at all, sorry"))); err == nil {
		t.Fatal("want an error")
	}
	// A cut-off file keeps what was read and reports the cut.
	full := demoFile(t).Bytes()
	c = New("2", "x", "x", audit.Options{})
	if err := c.ReadFrom(context.Background(), bytes.NewReader(full[:len(full)/2])); err == nil {
		t.Fatal("want a truncation error")
	}
	if c.Info().Frames == 0 {
		t.Fatal("packets before the cut were lost")
	}
	c.SetError(context.Canceled)
	c.SetLive(true)
	if in := c.Info(); in.Error == "" || !in.Live {
		t.Fatalf("%+v", in)
	}
}

func TestSubscribeCoalesces(t *testing.T) {
	s := NewSet(audit.Options{})
	ch, stop := s.Subscribe()
	defer stop()
	c := s.Add("a", "a")
	for range 10 {
		c.SetLive(true)
	}
	select {
	case <-ch:
	case <-time.After(time.Second):
		t.Fatal("no change signal")
	}
	select {
	case <-ch:
		t.Fatal("signals were not coalesced")
	default:
	}
	stop()
	c.SetLive(false)
	select {
	case <-ch:
		t.Fatal("signal after stop")
	default:
	}
}

func TestConcurrentReaders(t *testing.T) {
	s := NewSet(demoOptions(t))
	c := s.Add("live", "demo")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan struct{})
	go func() {
		defer close(done)
		demo.Replay(ctx, 200, c.Add)
	}()
	deadline := time.After(3 * time.Second)
	for {
		v := c.View()
		if len(v.Routers) > 0 {
			c.Router(v.Routers[0].Addr)
			c.Neighbors()
			c.Learn()
		}
		_ = s.Infos()
		select {
		case <-deadline:
			cancel()
			<-done
			return
		case <-done:
			return
		default:
		}
		time.Sleep(5 * time.Millisecond)
	}
}
