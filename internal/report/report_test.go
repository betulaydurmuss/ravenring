package report

import (
	"bytes"
	"context"
	"encoding/json"
	"net/netip"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/audit"
	"github.com/betulaydurmuss/ravenring/internal/capture"
	"github.com/betulaydurmuss/ravenring/internal/demo"
	"github.com/betulaydurmuss/ravenring/internal/policy"
)

func demoCapture(t *testing.T) *capture.Capture {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	c := capture.New("1", "demo.pcap", "demo.pcap", audit.Options{Policy: p})
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	if err := c.ReadFrom(context.Background(), &buf); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestAuditTable(t *testing.T) {
	v := demoCapture(t).View()
	var b strings.Builder
	if err := Audit(&b, v, Options{Format: Table}); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{"policy demo.policy: under attack", "4 routers (2 not in the policy)", "400 flood advertisements not kept",
		"LEVEL", "router-kill", "fe80::bad", "ra-flood", "na-spoof", "dad-dos", "inconsistent"} {
		if !strings.Contains(out, want) {
			t.Fatalf("missing %q in\n%s", want, out)
		}
	}
	// Worst first.
	if strings.Index(out, "bad ") > strings.Index(out, "warn ") {
		t.Fatal("warnings before bad findings")
	}
}

func TestFilters(t *testing.T) {
	v := demoCapture(t).View()
	fs := Pick(v.Findings, Options{Level: audit.Warn})
	for _, f := range fs {
		if f.Level == audit.Info {
			t.Fatal(f)
		}
	}
	if got := Pick(v.Findings, Options{Code: "rogue-dns"}); len(got) != 2 {
		t.Fatal(got)
	}
	if got := Pick(v.Findings, Options{Limit: 3}); len(got) != 3 {
		t.Fatal(len(got))
	}
	var b strings.Builder
	if err := Audit(&b, v, Options{Format: Table, Code: "high-pref"}); err != nil || !strings.Contains(b.String(), "No findings.") {
		t.Fatal(b.String(), err)
	}
	for _, o := range []Options{{Format: "xml"}, {Format: Table, Level: "loud"}, {Format: Table, Code: "nope"}, {Format: Table, Limit: -1}} {
		if o.Check() == nil {
			t.Fatalf("%+v accepted", o)
		}
	}
}

func TestAuditJSONAndMarkdown(t *testing.T) {
	v := demoCapture(t).View()
	var b bytes.Buffer
	if err := Audit(&b, v, Options{Format: JSON, Level: audit.Bad}); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Summary  audit.Summary
		Findings []audit.Finding
	}
	if err := json.Unmarshal(b.Bytes(), &got); err != nil || got.Summary.Verdict != audit.VerdictAttack || len(got.Findings) != got.Summary.Levels[audit.Bad] {
		t.Fatalf("%v %+v", err, got.Summary)
	}
	var m strings.Builder
	if err := Audit(&m, v, Options{Format: Markdown, Limit: 2}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# Neighbor Discovery audit: demo.pcap", "## Routers", "| `fe80::1` |", "## Findings", "*What to do:*"} {
		if !strings.Contains(m.String(), want) {
			t.Fatalf("missing %q in\n%s", want, m.String())
		}
	}
}

func TestRouters(t *testing.T) {
	v := demoCapture(t).View()
	for _, f := range []string{Table, Markdown, JSON} {
		var b strings.Builder
		if err := Routers(&b, v.Routers, f); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(b.String(), "fe80::bad") || !strings.Contains(b.String(), "core-gw") {
			t.Fatalf("%s:\n%s", f, b.String())
		}
	}
	if Routers(&strings.Builder{}, nil, "csv") == nil {
		t.Fatal("bad format accepted")
	}
}

func TestRouter(t *testing.T) {
	c := demoCapture(t)
	v := c.View()
	r, _ := c.Router(netip.MustParseAddr("fe80::1"))
	var b strings.Builder
	if err := Router(&b, r, v.Findings, Table); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"fe80::1 (core-gw)", "3 advertisements in its name came from 00:00:5e:00:53:ee", "LATEST ADVERTISEMENT", "router lifetime   1800 s",
		"2001:db8:10::/64 LA valid 24h00m preferred 4h00m", "DNS servers", "CHANGES", "router-kill"} {
		if !strings.Contains(b.String(), want) {
			t.Fatalf("missing %q in\n%s", want, b.String())
		}
	}
	var m strings.Builder
	if err := Router(&m, r, v.Findings, Markdown); err != nil || !strings.Contains(m.String(), "| router lifetime | 1800 s |") {
		t.Fatal(m.String(), err)
	}
	var j bytes.Buffer
	if err := Router(&j, r, v.Findings, JSON); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Addr        string
		FindingList []audit.Finding
	}
	if err := json.Unmarshal(j.Bytes(), &got); err != nil || got.Addr != "fe80::1" || len(got.FindingList) == 0 {
		t.Fatal(err, got)
	}
	// A router with nothing against it and every option set.
	quiet := audit.Router{Addr: netip.MustParseAddr("fe80::9"), Status: audit.StatusSeen}
	quiet.RA.PREF64 = netip.MustParsePrefix("64:ff9b::/96")
	quiet.RA.Captive = "https://portal.example"
	quiet.RA.Unknown = []uint8{200}
	b.Reset()
	if err := Router(&b, quiet, nil, Table); err != nil || !strings.Contains(b.String(), "None.") || !strings.Contains(b.String(), "NAT64 prefix") || !strings.Contains(b.String(), "captive portal") {
		t.Fatal(b.String(), err)
	}
}

func TestNeighborsAndChecks(t *testing.T) {
	ns := demoCapture(t).Neighbors()
	for _, f := range []string{Table, Markdown, JSON} {
		var b strings.Builder
		if err := Neighbors(&b, ns, f); err != nil || !strings.Contains(b.String(), "2001:db8:10::1") {
			t.Fatal(f, err)
		}
		b.Reset()
		if err := Checks(&b, f); err != nil || !strings.Contains(b.String(), "ra-guard-evasion") {
			t.Fatal(f, err)
		}
	}
	if Neighbors(&strings.Builder{}, ns, "csv") == nil || Checks(&strings.Builder{}, "csv") == nil {
		t.Fatal("bad format accepted")
	}
}

func TestHelpers(t *testing.T) {
	cases := map[time.Duration]string{0: "0s", 250 * time.Millisecond: "250ms", 4200 * time.Millisecond: "4.2s", 125 * time.Second: "2m05s", 3 * time.Hour: "3h00m", 72 * time.Hour: "3d"}
	for d, want := range cases {
		if Dur(d) != want {
			t.Fatal(d, Dur(d))
		}
	}
	if Life(0xffffffff) != "infinite" || Life(90) != "1m30s" {
		t.Fatal(Life(90))
	}
	if plural(1, "prefix") != "1 prefix" || plural(2, "prefix") != "2 prefixes" || plural(0, "router") != "0 routers" {
		t.Fatal("plural")
	}
	if mdEscape("a|b_c") != `a\|b\_c` {
		t.Fatal(mdEscape("a|b_c"))
	}
}
