// Package audit follows the Neighbor Discovery traffic of a link: the
// routers that advertise and what they announce, the prefixes, the
// neighbors and the link-layer addresses behind them. It checks every
// message against the rules of RFC 4861 and its companions and, when one
// is given, against a policy, and records findings.
package audit

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/ndp"
	"github.com/betulaydurmuss/ravenring/internal/packet"
	"github.com/betulaydurmuss/ravenring/internal/policy"
)

// Options sets the policy and the limits.
type Options struct {
	// Policy is the expected state of the link; nil audits without one.
	Policy *policy.Policy
	// Limits; zero means the default.
	MaxRouters   int // 256
	MaxNeighbors int // 4096
	MaxPrefixes  int // 512
	MaxFindings  int // 512
}

// Thresholds.
const (
	maxPoints     = 400              // RA marks kept per router for the timeline
	maxChanges    = 64               // changes kept per router
	maxIntervals  = 256              // gaps kept per router
	maxMACs       = 8                // MAC addresses kept per router or neighbor
	maxRouterPfx  = 64               // prefixes listed per router
	floodRate     = 20               // advertisements within floodWindow
	floodWindow   = time.Second      //
	floodSources  = 10               // distinct routers within sourceWindow
	sourceWindow  = 10 * time.Second //
	floodQuiet    = 10 * time.Second // a flood ends after this much calm
	rsStorm       = 50               // solicitations within sourceWindow
	claimWindow   = 5 * time.Minute  // how long an address stays bound to a MAC
	dadWindow     = 2 * time.Second  // how long after a probe an answer counts
	dadDosTargets = 3                // probes one MAC answered before dad-dos
)

// Status of a router.
const (
	StatusAllowed  = "allowed"  // listed in the policy
	StatusUnlisted = "unlisted" // a policy is set and does not list it
	StatusSeen     = "seen"     // no policy
)

// Point is one advertisement on a router's timeline.
type Point struct {
	At       time.Time `json:"at"`
	Lifetime uint16    `json:"lifetime"`
	Pref     ndp.Pref  `json:"pref"`
	// Mark is empty for an advertisement with nothing wrong, else the
	// worst finding it raised.
	Mark string `json:"mark,omitempty"`
}

// Change is a setting a router changed between two advertisements.
type Change struct {
	At    time.Time `json:"at"`
	Field string    `json:"field"`
	From  string    `json:"from"`
	To    string    `json:"to"`
}

// Interval summarises the gaps between a router's advertisements.
type Interval struct {
	Min     time.Duration `json:"min"`
	Median  time.Duration `json:"median"`
	Max     time.Duration `json:"max"`
	Samples int           `json:"samples"`
}

// Router is everything known about one advertising address.
type Router struct {
	Addr   netip.Addr   `json:"addr"`
	MACs   []packet.MAC `json:"macs"`
	Name   string       `json:"name,omitempty"`
	Status string       `json:"status"`
	First  time.Time    `json:"first"`
	Last   time.Time    `json:"last"`
	RAs    int          `json:"ras"`
	// Kills counts advertisements with a router lifetime of zero.
	Kills int `json:"kills"`
	// Impostors lists the other MAC addresses that sent advertisements in
	// this router's name; Spoofed counts those advertisements, which are
	// marked on the timeline but leave the rest of the record alone.
	Impostors []packet.MAC `json:"impostors"`
	Spoofed   int          `json:"spoofed"`
	// RA is the latest advertisement.
	RA       ndp.Msg        `json:"ra"`
	Prefixes []netip.Prefix `json:"prefixes"`
	Interval Interval       `json:"interval"`
	Changes  []Change       `json:"changes"`
	Points   []Point        `json:"points"`
	// Worst is the highest level of the findings about this router.
	Worst    string `json:"worst,omitempty"`
	Findings int    `json:"findings"`
}

// Prefix is a prefix seen in advertisements.
type Prefix struct {
	Prefix    netip.Prefix `json:"prefix"`
	Routers   []netip.Addr `json:"routers"`
	First     time.Time    `json:"first"`
	Last      time.Time    `json:"last"`
	Count     int          `json:"count"`
	OnLink    bool         `json:"onLink"`
	Auto      bool         `json:"auto"`
	Valid     uint32       `json:"valid"`
	Preferred uint32       `json:"preferred"`
	// Status is allowed, unlisted or seen, as for routers.
	Status string `json:"status"`
	// Killed is set once an advertisement gave it a valid lifetime of zero.
	Killed bool `json:"killed"`
}

// MACSeen is one link-layer address an IPv6 address was seen with.
type MACSeen struct {
	MAC   packet.MAC `json:"mac"`
	First time.Time  `json:"first"`
	Last  time.Time  `json:"last"`
	Count int        `json:"count"`
}

// Neighbor is an address seen in Neighbor Discovery.
type Neighbor struct {
	Addr netip.Addr `json:"addr"`
	// Scope is link-local, unique-local or global.
	Scope string `json:"scope"`
	// IID says how the interface identifier was made: eui-64 (from the
	// MAC), low (set by hand, like ::1) or random.
	IID      string    `json:"iid"`
	MACs     []MACSeen `json:"macs"`
	First    time.Time `json:"first"`
	Last     time.Time `json:"last"`
	Messages int       `json:"messages"`
	IsRouter bool      `json:"isRouter"`
	// DAD counts duplicate address detection probes for this address.
	DAD int `json:"dad"`
}

// Finding is one problem, counted each time it is seen again.
type Finding struct {
	Code    string    `json:"code"`
	Level   string    `json:"level"`
	Title   string    `json:"title"`
	Kind    string    `json:"kind"`
	Subject string    `json:"subject"`
	Text    string    `json:"text"`
	First   time.Time `json:"first"`
	Last    time.Time `json:"last"`
	Count   int       `json:"count"`
	// Router is the advertising address the finding concerns, if any.
	Router string `json:"router,omitempty"`
}

// Stats counts what the auditor was given.
type Stats struct {
	Packets     int            `json:"packets"`
	ICMPv6      int            `json:"icmpv6"`
	ND          int            `json:"nd"`
	ByType      map[string]int `json:"byType"`
	Fragmented  int            `json:"fragmented"`
	BadChecksum int            `json:"badChecksum"`
	// FloodRAs counts advertisements from new sources during a flood,
	// which are not kept as routers.
	FloodRAs int `json:"floodRAs"`
	// Dropped counts routers, prefixes, neighbors and findings not kept
	// because a limit was reached.
	Dropped int       `json:"dropped"`
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
}

type routerState struct {
	r      Router
	gaps   []time.Duration
	hasRA  bool
	prefix map[netip.Prefix]bool
}

type claim struct {
	mac packet.MAC
	at  time.Time
}

type probe struct {
	mac packet.MAC
	at  time.Time
}

// Auditor holds the state of one link. It is not safe for concurrent use.
type Auditor struct {
	opt       Options
	pol       *policy.Policy
	routers   map[netip.Addr]*routerState
	prefixes  map[netip.Prefix]*Prefix
	neighbors map[netip.Addr]*Neighbor
	findings  map[string]*Finding
	stats     Stats

	// baseline is the first router seen when there is no policy.
	baseline netip.Addr
	// routerMACs holds every MAC address that sent an advertisement.
	routerMACs map[packet.MAC]bool

	raTimes  []time.Time // recent advertisements, for flood detection
	srcTimes map[netip.Addr]time.Time
	floodAt  time.Time // last advertisement seen during a flood
	// The current flood: advertisements, most sources at once, and how
	// many floods there were.
	floodN, floodSrc, floods int
	rsTimes                  []time.Time

	claims   map[netip.Addr]claim
	owners   map[netip.Addr]packet.MAC // the first MAC to claim each address
	probes   map[netip.Addr]probe
	defended map[packet.MAC]map[netip.Addr]bool
}

// New returns an auditor.
func New(opt Options) *Auditor {
	def := func(v *int, d int) {
		if *v <= 0 {
			*v = d
		}
	}
	def(&opt.MaxRouters, 256)
	def(&opt.MaxNeighbors, 4096)
	def(&opt.MaxPrefixes, 512)
	def(&opt.MaxFindings, 512)
	return &Auditor{
		opt: opt, pol: opt.Policy,
		routers: map[netip.Addr]*routerState{}, prefixes: map[netip.Prefix]*Prefix{},
		neighbors: map[netip.Addr]*Neighbor{}, findings: map[string]*Finding{},
		stats:      Stats{ByType: map[string]int{}},
		routerMACs: map[packet.MAC]bool{}, srcTimes: map[netip.Addr]time.Time{},
		claims: map[netip.Addr]claim{}, owners: map[netip.Addr]packet.MAC{}, probes: map[netip.Addr]probe{}, defended: map[packet.MAC]map[netip.Addr]bool{},
	}
}

// Policy returns the policy the auditor checks against, or nil.
func (a *Auditor) Policy() *policy.Policy { return a.pol }

// Feed takes one IPv6 packet, after reassembly.
func (a *Auditor) Feed(at time.Time, p packet.Packet) {
	a.stats.Packets++
	if a.stats.Start.IsZero() || at.Before(a.stats.Start) {
		a.stats.Start = at
	}
	if at.After(a.stats.End) {
		a.stats.End = at
	}
	if p.Proto != packet.ICMPv6 {
		return
	}
	a.stats.ICMPv6++
	if len(p.Payload) == 0 || !ndp.IsND(p.Payload[0]) {
		return
	}
	m, err := ndp.Parse(p.Payload, p.Src, p.Dst, p.Cut)
	if err != nil {
		a.stats.ND++
		a.add(at, "malformed", KindAddress, p.Src.String(), "", "%s sent a Neighbor Discovery message too short to read: %v.", p.Src, err)
		return
	}
	a.stats.ND++
	a.stats.ByType[m.Type.String()]++
	if p.Frag != nil {
		a.stats.Fragmented++
	}
	if m.BadChecksum {
		a.stats.BadChecksum++
	}
	mac := p.SrcMAC
	if m.HasSLLA {
		mac = m.SLLA
	}
	if p.HopLimit != 255 {
		a.add(at, "hop-limit", KindAddress, p.Src.String(), routerOf(m, p),
			"%s %s arrived with hop limit %d instead of 255.", m.Type, p.Src, p.HopLimit)
	}
	if m.BadChecksum || m.BadOptions || m.Code != 0 {
		what := []string{}
		if m.BadChecksum {
			what = append(what, "a bad checksum")
		}
		if m.BadOptions {
			what = append(what, "options that do not parse")
		}
		if m.Code != 0 {
			what = append(what, fmt.Sprintf("code %d", m.Code))
		}
		a.add(at, "malformed", KindAddress, p.Src.String(), routerOf(m, p), "%s from %s had %s.", m.Type, p.Src, strings.Join(what, " and "))
	}
	switch m.Type {
	case ndp.RA:
		a.ra(at, p, m, mac)
	case ndp.RS:
		a.rs(at, p, mac)
	case ndp.NS:
		a.ns(at, p, m, mac)
	case ndp.NA:
		a.na(at, p, m)
	case ndp.Redirect:
		a.redirect(at, p, m)
	}
}

func routerOf(m ndp.Msg, p packet.Packet) string {
	if m.Type == ndp.RA {
		return p.Src.String()
	}
	return ""
}

// add records a finding; a later one with the same code and subject
// counts up and replaces the text.
func (a *Auditor) add(at time.Time, code, kind, subject, router, format string, args ...any) {
	key := code + "|" + subject
	f := a.findings[key]
	if f == nil {
		if len(a.findings) >= a.opt.MaxFindings {
			a.stats.Dropped++
			return
		}
		c := CheckFor(code)
		f = &Finding{Code: code, Level: c.Level, Title: c.Title, Kind: kind, Subject: subject, First: at, Router: router}
		a.findings[key] = f
	}
	f.Count++
	f.Text = fmt.Sprintf(format, args...)
	if router != "" {
		if x, err := netip.ParseAddr(router); err == nil {
			if rs := a.routers[x]; rs != nil {
				a.worsen(&rs.r, f.Level)
			}
		}
	}
	if at.After(f.Last) {
		f.Last = at
	}
	if at.Before(f.First) {
		f.First = at
	}
}

// worsen raises a router's worst level.
func (a *Auditor) worsen(r *Router, level string) {
	if r.Worst == "" || Rank(level) > Rank(r.Worst) {
		r.Worst = level
	}
}

// ---- router advertisements ----

func (a *Auditor) ra(at time.Time, p packet.Packet, m ndp.Msg, mac packet.MAC) {
	src := p.Src.WithZone("")
	flooding := a.flood(at, src)
	marks := []string{}
	mark := func(code string) { marks = append(marks, code) }

	if !src.IsLinkLocalUnicast() {
		a.add(at, "not-link-local", KindRouter, src.String(), src.String(), "%s sent a router advertisement from a non-link-local address.", src)
		mark("not-link-local")
	}
	if p.HopLimit != 255 {
		mark("hop-limit")
	}
	if p.Frag != nil || len(p.Ext) > 0 {
		how := fmt.Sprintf("behind %s", strings.Join(packet.ExtNames(p.Ext), ", "))
		if p.Frag != nil {
			how = fmt.Sprintf("in %d fragments, behind %s", p.Fragments, strings.Join(packet.ExtNames(p.Ext), ", "))
		}
		a.add(at, "ra-guard-evasion", KindRouter, src.String(), src.String(), "%s sent a router advertisement %s.", src, how)
		mark("ra-guard-evasion")
	}
	if p.HasMAC && m.HasSLLA && p.SrcMAC != m.SLLA {
		a.add(at, "mac-mismatch", KindRouter, src.String(), src.String(),
			"%s sent its advertisement from %s but names %s as its link-layer address.", src, p.SrcMAC, m.SLLA)
		mark("mac-mismatch")
	}

	if flooding && a.routers[src] == nil {
		// Flood sources are counted in the flood finding, not kept.
		a.stats.FloodRAs++
		return
	}
	rs := a.router(at, src, mac)
	if rs == nil {
		return
	}
	// A frame from another MAC than the one named counts as that MAC.
	if p.HasMAC && !p.SrcMAC.IsZero() && p.SrcMAC != mac {
		mac = p.SrcMAC
	}
	impostor := a.identity(at, rs, src, mac, m, flooding, mark)
	if m.RouterLifetime == 0 {
		rs.r.Kills++
		if impostor {
			mark("router-kill")
		} else if !flooding && rs.r.Status != StatusUnlisted {
			a.add(at, "router-leaving", KindRouter, src.String(), src.String(), "%s announced a router lifetime of zero.", src)
		}
	}
	a.contents(at, src, m, flooding, mark)
	if rs.r.Status != StatusUnlisted && !impostor {
		a.consistency(at, src, m)
	}
	a.remember(at, rs, m, mac, impostor, marks)
}

// flood tracks the rate of advertisements and sources and reports whether
// the link is in a flood now.
func (a *Auditor) flood(at time.Time, src netip.Addr) bool {
	a.raTimes = append(a.raTimes, at)
	n := 0
	for n < len(a.raTimes) && at.Sub(a.raTimes[n]) > floodWindow {
		n++
	}
	a.raTimes = a.raTimes[n:]
	a.srcTimes[src] = at
	if len(a.srcTimes) > floodSources*4 || len(a.srcTimes)%32 == 0 {
		for s, t := range a.srcTimes {
			if at.Sub(t) > sourceWindow {
				delete(a.srcTimes, s)
			}
		}
	}
	sources := 0
	for _, t := range a.srcTimes {
		if at.Sub(t) <= sourceWindow {
			sources++
		}
	}
	if len(a.raTimes) > floodRate || sources > floodSources {
		if a.floodAt.IsZero() || at.Sub(a.floodAt) > floodQuiet {
			a.floods++
			a.floodN, a.floodSrc = 0, 0
			a.fold(at)
		}
		a.floodN++
		a.floodSrc = max(a.floodSrc, sources)
		what := "flood"
		if a.floods > 1 {
			what = fmt.Sprintf("flood number %d", a.floods)
		}
		a.add(at, "ra-flood", KindLink, "link", "", "%d advertisements from up to %d sources within ten seconds in this %s.", a.floodN, a.floodSrc, what)
		a.floodAt = at
		return true
	}
	return !a.floodAt.IsZero() && at.Sub(a.floodAt) <= time.Second
}

// fold moves the sources that appeared just before a flood was recognised
// into the flood: their routers, prefixes and findings were its start.
func (a *Auditor) fold(at time.Time) {
	since := at.Add(-floodWindow)
	gone := map[string]bool{}
	for addr, rs := range a.routers {
		if rs.r.Status != StatusAllowed && rs.r.RAs == 1 && !rs.r.First.Before(since) {
			gone[addr.String()] = true
			delete(a.routers, addr)
			a.stats.FloodRAs++
		}
	}
	for x, p := range a.prefixes {
		if p.Count == 1 && !p.First.Before(since) && len(p.Routers) == 1 && gone[p.Routers[0].String()] {
			delete(a.prefixes, x)
		}
	}
	for k, f := range a.findings {
		if gone[f.Router] && f.Count == 1 {
			delete(a.findings, k)
		}
	}
}

// router returns the state for src, creating it within the limit.
func (a *Auditor) router(at time.Time, src netip.Addr, mac packet.MAC) *routerState {
	rs := a.routers[src]
	if rs != nil {
		return rs
	}
	if len(a.routers) >= a.opt.MaxRouters {
		a.stats.Dropped++
		return nil
	}
	rs = &routerState{r: Router{Addr: src, First: at, MACs: []packet.MAC{}, Impostors: []packet.MAC{}, Prefixes: []netip.Prefix{}, Changes: []Change{}, Points: []Point{}}, prefix: map[netip.Prefix]bool{}}
	rs.r.Status = StatusSeen
	if a.pol != nil {
		rs.r.Status = StatusUnlisted
		if pr, ok := a.pol.Router(src); ok {
			rs.r.Status, rs.r.Name = StatusAllowed, pr.Name
		}
	}
	a.routers[src] = rs
	return rs
}

// identity checks who sent the advertisement against the policy or, with
// none, against what was seen first. It reports an impostor.
func (a *Auditor) identity(at time.Time, rs *routerState, src netip.Addr, mac packet.MAC, m ndp.Msg, flooding bool, mark func(string)) bool {
	if a.pol != nil {
		pr, ok := a.pol.Router(src)
		if !ok {
			if !flooding {
				who := ""
				if other, ok := a.pol.RouterByMAC(mac); ok {
					who = fmt.Sprintf(" It uses the MAC address of %s.", other.Label())
				}
				a.add(at, "rogue-router", KindRouter, src.String(), src.String(),
					"%s (%s) advertised itself as a router with preference %s and lifetime %d s; the policy does not list it.%s", src, mac, m.Pref, m.RouterLifetime, who)
			}
			mark("rogue-router")
			return false
		}
		if pr.HasMAC && !mac.IsZero() && mac != pr.MAC {
			if m.RouterLifetime == 0 {
				a.add(at, "router-kill", KindRouter, src.String(), src.String(),
					"An advertisement in the name of %s from %s, not %s, set its router lifetime to zero.", pr.Label(), mac, pr.MAC)
			} else {
				a.add(at, "router-spoof", KindRouter, src.String(), src.String(),
					"An advertisement in the name of %s came from %s, not %s.", pr.Label(), mac, pr.MAC)
				mark("router-spoof")
			}
			return true
		}
		if m.Pref != ndp.PrefReserved && m.Pref > pr.MaxPref {
			a.add(at, "high-pref", KindRouter, src.String(), src.String(),
				"%s announced preference %s; the policy allows it %s.", pr.Label(), m.Pref, pr.MaxPref)
			mark("high-pref")
		}
		a.drift(at, src, pr, m, mark)
		return false
	}
	// No policy: the first router and the first MAC of each router are
	// taken as they are.
	if !a.baseline.IsValid() {
		a.baseline = src
	}
	if len(rs.r.MACs) > 0 && !mac.IsZero() && !slices.Contains(rs.r.MACs, mac) {
		if m.RouterLifetime == 0 {
			a.add(at, "router-kill", KindRouter, src.String(), src.String(),
				"An advertisement in the name of %s from %s, not %s as before, set its router lifetime to zero.", src, mac, rs.r.MACs[0])
		} else {
			a.add(at, "router-spoof", KindRouter, src.String(), src.String(),
				"An advertisement in the name of %s came from %s; before it came from %s.", src, mac, rs.r.MACs[0])
			mark("router-spoof")
		}
		return true
	}
	if src != a.baseline && !flooding {
		a.add(at, "new-router", KindRouter, src.String(), src.String(),
			"%s (%s) began advertising after %s, with preference %s.", src, mac, a.baseline, m.Pref)
		mark("new-router")
	}
	return false
}

// drift compares a listed router's advertisement with the policy.
func (a *Auditor) drift(at time.Time, src netip.Addr, pr policy.Router, m ndp.Msg, mark func(string)) {
	var diffs []string
	if a.pol.MTU != 0 && m.MTU != 0 && m.MTU != a.pol.MTU {
		diffs = append(diffs, fmt.Sprintf("MTU %d instead of %d", m.MTU, a.pol.MTU))
	}
	if a.pol.HopLimit != 0 && m.CurHopLimit != 0 && m.CurHopLimit != a.pol.HopLimit {
		diffs = append(diffs, fmt.Sprintf("hop limit %d instead of %d", m.CurHopLimit, a.pol.HopLimit))
	}
	if a.pol.Managed != nil && m.Managed != *a.pol.Managed {
		diffs = append(diffs, fmt.Sprintf("managed flag %s", onOff(m.Managed)))
	}
	if a.pol.Other != nil && m.Other != *a.pol.Other {
		diffs = append(diffs, fmt.Sprintf("other flag %s", onOff(m.Other)))
	}
	if len(diffs) > 0 {
		a.add(at, "policy-drift", KindRouter, src.String(), src.String(), "%s announced %s.", pr.Label(), strings.Join(diffs, ", "))
		mark("policy-drift")
	}
}

func onOff(b bool) string {
	if b {
		return "on"
	}
	return "off"
}

// contents checks the prefixes, DNS and MTU an advertisement carries.
func (a *Auditor) contents(at time.Time, src netip.Addr, m ndp.Msg, flooding bool, mark func(string)) {
	for _, x := range m.Prefixes {
		a.prefix(at, src, x)
		if x.Preferred > x.Valid {
			a.add(at, "bad-lifetimes", KindPrefix, x.Prefix.String(), src.String(),
				"%s announced %s with preferred lifetime %s above valid lifetime %s.", src, x.Prefix, life(x.Preferred), life(x.Valid))
			mark("bad-lifetimes")
		}
		if x.Valid == 0 {
			a.add(at, "prefix-kill", KindPrefix, x.Prefix.String(), src.String(), "%s announced %s with a valid lifetime of zero.", src, x.Prefix)
			mark("prefix-kill")
		}
		if a.pol != nil && !a.pol.PrefixAllowed(x.Prefix) && !flooding {
			a.add(at, "rogue-prefix", KindPrefix, x.Prefix.String(), src.String(), "%s announced %s, which the policy does not list.", src, x.Prefix)
			mark("rogue-prefix")
		}
	}
	if a.pol != nil && !flooding {
		for _, d := range m.RDNSS {
			if !a.pol.DNSAllowed(d) {
				a.add(at, "rogue-dns", KindRouter, d.String(), src.String(), "%s handed out DNS server %s, which the policy does not list.", src, d)
				mark("rogue-dns")
			}
		}
		for _, d := range m.DNSSL {
			if !a.pol.DomainAllowed(d) {
				a.add(at, "rogue-dns", KindRouter, d, src.String(), "%s handed out search domain %s, which the policy does not list.", src, d)
				mark("rogue-dns")
			}
		}
	}
	if m.MTU != 0 && m.MTU < 1280 {
		a.add(at, "bad-mtu", KindRouter, src.String(), src.String(), "%s announced an MTU of %d.", src, m.MTU)
		mark("bad-mtu")
	}
}

func (a *Auditor) prefix(at time.Time, src netip.Addr, x ndp.Prefix) {
	key := x.Prefix.Masked()
	p := a.prefixes[key]
	if p == nil {
		if len(a.prefixes) >= a.opt.MaxPrefixes {
			a.stats.Dropped++
			return
		}
		p = &Prefix{Prefix: key, First: at, Routers: []netip.Addr{}, Status: StatusSeen}
		if a.pol != nil {
			p.Status = StatusUnlisted
			if a.pol.PrefixAllowed(key) {
				p.Status = StatusAllowed
			}
		}
		a.prefixes[key] = p
	}
	p.Count++
	p.Last = at
	p.OnLink, p.Auto, p.Valid, p.Preferred = x.OnLink, x.Auto, x.Valid, x.Preferred
	if x.Valid == 0 {
		p.Killed = true
	}
	if !slices.Contains(p.Routers, src) && len(p.Routers) < maxMACs {
		p.Routers = append(p.Routers, src)
	}
}

// consistency compares an advertisement with the latest one of every
// other router in good standing (RFC 4861 6.2.7).
func (a *Auditor) consistency(at time.Time, src netip.Addr, m ndp.Msg) {
	for addr, other := range a.routers {
		if addr == src || !other.hasRA || other.r.Status == StatusUnlisted {
			continue
		}
		o := other.r.RA
		var diffs []string
		cmp := func(name string, x, y uint32) {
			if x != 0 && y != 0 && x != y {
				diffs = append(diffs, fmt.Sprintf("%s %d against %d", name, x, y))
			}
		}
		cmp("hop limit", uint32(m.CurHopLimit), uint32(o.CurHopLimit))
		cmp("MTU", m.MTU, o.MTU)
		cmp("reachable time", m.Reachable, o.Reachable)
		cmp("retransmit timer", m.Retrans, o.Retrans)
		if m.Managed != o.Managed {
			diffs = append(diffs, fmt.Sprintf("managed flag %s against %s", onOff(m.Managed), onOff(o.Managed)))
		}
		if m.Other != o.Other {
			diffs = append(diffs, fmt.Sprintf("other flag %s against %s", onOff(m.Other), onOff(o.Other)))
		}
		for _, x := range m.Prefixes {
			for _, y := range o.Prefixes {
				if x.Prefix == y.Prefix && x.Valid != 0 && y.Valid != 0 && (x.OnLink != y.OnLink || x.Auto != y.Auto) {
					diffs = append(diffs, fmt.Sprintf("%s flags differ", x.Prefix))
				}
			}
		}
		if len(diffs) == 0 {
			continue
		}
		pair := []string{src.String(), addr.String()}
		sort.Strings(pair)
		a.add(at, "inconsistent", KindLink, pair[0]+" and "+pair[1], src.String(),
			"%s and %s disagree: %s.", src, addr, strings.Join(diffs, ", "))
	}
}

// remember stores the advertisement in the router's history.
func (a *Auditor) remember(at time.Time, rs *routerState, m ndp.Msg, mac packet.MAC, impostor bool, marks []string) {
	r := &rs.r
	if impostor {
		r.Spoofed++
		if !slices.Contains(r.Impostors, mac) && len(r.Impostors) < maxMACs {
			r.Impostors = append(r.Impostors, mac)
		}
		a.point(r, at, m, marks)
		return
	}
	if rs.hasRA {
		gap := at.Sub(r.Last)
		if len(rs.gaps) >= maxIntervals {
			rs.gaps = rs.gaps[1:]
		}
		rs.gaps = append(rs.gaps, gap)
		a.changes(at, rs, m)
	}
	if !mac.IsZero() && !slices.Contains(r.MACs, mac) && len(r.MACs) < maxMACs {
		r.MACs = append(r.MACs, mac)
	}
	for _, x := range m.Prefixes {
		if !rs.prefix[x.Prefix] && len(r.Prefixes) < maxRouterPfx {
			rs.prefix[x.Prefix] = true
			r.Prefixes = append(r.Prefixes, x.Prefix)
		}
	}
	r.RAs++
	r.Last = at
	r.RA = m
	rs.hasRA = true
	a.point(r, at, m, marks)
	for _, x := range r.MACs {
		a.routerMACs[x] = true
	}
}

// point adds an advertisement to the router's timeline.
func (a *Auditor) point(r *Router, at time.Time, m ndp.Msg, marks []string) {
	worst := ""
	for _, c := range marks {
		if worst == "" || Rank(CheckFor(c).Level) > Rank(CheckFor(worst).Level) {
			worst = c
		}
		a.worsen(r, CheckFor(c).Level)
	}
	if len(r.Points) >= maxPoints {
		// Keep every other point; the timeline stays readable.
		kept := r.Points[:0]
		for i, pt := range r.Points {
			if i%2 == 0 || pt.Mark != "" {
				kept = append(kept, pt)
			}
		}
		r.Points = kept
	}
	r.Points = append(r.Points, Point{At: at, Lifetime: m.RouterLifetime, Pref: m.Pref, Mark: worst})
}

func (a *Auditor) changes(at time.Time, rs *routerState, m ndp.Msg) {
	o := rs.r.RA
	add := func(field, from, to string) {
		if from == to {
			return
		}
		if len(rs.r.Changes) >= maxChanges {
			rs.r.Changes = rs.r.Changes[1:]
		}
		rs.r.Changes = append(rs.r.Changes, Change{At: at, Field: field, From: from, To: to})
	}
	add("hop limit", fmt.Sprint(o.CurHopLimit), fmt.Sprint(m.CurHopLimit))
	add("managed", onOff(o.Managed), onOff(m.Managed))
	add("other", onOff(o.Other), onOff(m.Other))
	add("preference", o.Pref.String(), m.Pref.String())
	if (o.RouterLifetime == 0) != (m.RouterLifetime == 0) || absDiff(o.RouterLifetime, m.RouterLifetime) > o.RouterLifetime/2 {
		add("router lifetime", fmt.Sprintf("%d s", o.RouterLifetime), fmt.Sprintf("%d s", m.RouterLifetime))
	}
	add("MTU", fmt.Sprint(o.MTU), fmt.Sprint(m.MTU))
	add("prefixes", prefixList(o.Prefixes), prefixList(m.Prefixes))
	add("DNS", addrList(o.RDNSS), addrList(m.RDNSS))
}

func absDiff(x, y uint16) uint16 {
	if x > y {
		return x - y
	}
	return y - x
}

func prefixList(ps []ndp.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.Prefix.String()
	}
	slices.Sort(s)
	return orNone(strings.Join(s, ", "))
}

func addrList(as []netip.Addr) string {
	s := make([]string, len(as))
	for i, x := range as {
		s[i] = x.String()
	}
	slices.Sort(s)
	return orNone(strings.Join(s, ", "))
}

func orNone(s string) string {
	if s == "" {
		return "none"
	}
	return s
}

// life writes a lifetime in seconds for people.
func life(s uint32) string {
	if s == ndp.Infinity {
		return "infinite"
	}
	return (time.Duration(s) * time.Second).String()
}

// ---- solicitations, advertisements, redirects ----

func (a *Auditor) rs(at time.Time, p packet.Packet, mac packet.MAC) {
	a.rsTimes = append(a.rsTimes, at)
	n := 0
	for n < len(a.rsTimes) && at.Sub(a.rsTimes[n]) > sourceWindow {
		n++
	}
	a.rsTimes = a.rsTimes[n:]
	if len(a.rsTimes) > rsStorm {
		a.add(at, "rs-storm", KindLink, "link", "", "%d router solicitations within ten seconds.", len(a.rsTimes))
	}
	if p.Src.IsValid() && !p.Src.IsUnspecified() {
		a.neighbor(at, p.Src, mac, false)
	}
}

func (a *Auditor) ns(at time.Time, p packet.Packet, m ndp.Msg, mac packet.MAC) {
	if p.Src.IsUnspecified() {
		// Duplicate address detection: someone wants m.Target.
		a.probes[m.Target] = probe{mac: p.SrcMAC, at: at}
		if n := a.neighbor(at, m.Target, packet.MAC{}, false); n != nil {
			n.DAD++
		}
		if len(a.probes) > a.opt.MaxNeighbors {
			for t, pr := range a.probes {
				if at.Sub(pr.at) > dadWindow {
					delete(a.probes, t)
				}
			}
		}
		return
	}
	a.neighbor(at, p.Src, mac, false)
}

func (a *Auditor) na(at time.Time, p packet.Packet, m ndp.Msg) {
	mac := p.SrcMAC
	if m.HasTLLA {
		mac = m.TLLA
	}
	t := m.Target
	if pr, ok := a.probes[t]; ok && at.Sub(pr.at) <= dadWindow && mac != pr.mac && !mac.IsZero() {
		delete(a.probes, t)
		set := a.defended[mac]
		if set == nil {
			set = map[netip.Addr]bool{}
			a.defended[mac] = set
		}
		set[t] = true
		if len(set) >= dadDosTargets {
			a.add(at, "dad-dos", KindMAC, mac.String(), "", "%s answered the duplicate address detection of %d addresses, most recently %s.", mac, len(set), t)
		} else {
			a.add(at, "dad-collision", KindAddress, t.String(), "", "%s tried to use %s, which %s answers for.", pr.mac, t, mac)
		}
		return
	}
	if old, ok := a.claims[t]; ok && old.mac != mac && !mac.IsZero() && at.Sub(old.at) <= claimWindow && m.Override {
		owner, other := a.owners[t], mac
		if owner == mac {
			other = old.mac
		}
		a.add(at, "na-spoof", KindAddress, t.String(), "", "%s belonged to %s; %s claimed it with the override flag, and the two take turns.",
			t, owner, other)
	}
	if !mac.IsZero() {
		if _, ok := a.owners[t]; !ok && len(a.owners) < a.opt.MaxNeighbors {
			a.owners[t] = mac
		}
		a.claims[t] = claim{mac: mac, at: at}
		if len(a.claims) > a.opt.MaxNeighbors {
			for x, c := range a.claims {
				if at.Sub(c.at) > claimWindow {
					delete(a.claims, x)
				}
			}
		}
	}
	if m.Router && !a.routerMACs[mac] && !a.listedMAC(mac) {
		a.add(at, "na-router", KindAddress, t.String(), "", "%s (%s) set the router flag but never advertised itself as a router.", t, mac)
	}
	a.neighbor(at, t, mac, m.Router)
}

func (a *Auditor) listedMAC(m packet.MAC) bool {
	if a.pol == nil {
		return false
	}
	_, ok := a.pol.RouterByMAC(m)
	return ok
}

func (a *Auditor) redirect(at time.Time, p packet.Packet, m ndp.Msg) {
	src := p.Src.WithZone("")
	rs := a.routers[src]
	if rs == nil || !rs.hasRA {
		a.add(at, "redirect", KindAddress, src.String(), "", "%s sent a redirect for %s to %s but never advertised itself as a router.", src, m.Dest, m.Target)
	}
}

// neighbor records that addr was seen with mac.
func (a *Auditor) neighbor(at time.Time, addr netip.Addr, mac packet.MAC, router bool) *Neighbor {
	addr = addr.WithZone("")
	if !addr.Is6() || addr.IsMulticast() || addr.IsUnspecified() {
		return nil
	}
	n := a.neighbors[addr]
	if n == nil {
		if len(a.neighbors) >= a.opt.MaxNeighbors {
			a.stats.Dropped++
			return nil
		}
		n = &Neighbor{Addr: addr, Scope: Scope(addr), IID: IID(addr), First: at, MACs: []MACSeen{}}
		a.neighbors[addr] = n
	}
	n.Messages++
	if at.After(n.Last) {
		n.Last = at
	}
	n.IsRouter = n.IsRouter || router
	if mac.IsZero() {
		return n
	}
	for i := range n.MACs {
		if n.MACs[i].MAC == mac {
			n.MACs[i].Count++
			n.MACs[i].Last = at
			return n
		}
	}
	if len(n.MACs) < maxMACs {
		n.MACs = append(n.MACs, MACSeen{MAC: mac, First: at, Last: at, Count: 1})
	}
	return n
}

// Scope names the scope of a unicast address.
func Scope(a netip.Addr) string {
	switch {
	case a.IsLinkLocalUnicast():
		return "link-local"
	case a.IsPrivate():
		return "unique-local"
	}
	return "global"
}

// IID says how an address's interface identifier was made.
func IID(a netip.Addr) string {
	b := a.As16()
	iid := binary.BigEndian.Uint64(b[8:])
	switch {
	case iid>>24&0xffff == 0xfffe:
		return "eui-64"
	case iid>>16 == 0:
		return "low"
	}
	return "random"
}

// EUI64MAC returns the MAC address an EUI-64 interface identifier was
// made from.
func EUI64MAC(a netip.Addr) (packet.MAC, bool) {
	if IID(a) != "eui-64" {
		return packet.MAC{}, false
	}
	b := a.As16()
	return packet.MAC{b[8] ^ 0x02, b[9], b[10], b[13], b[14], b[15]}, true
}
