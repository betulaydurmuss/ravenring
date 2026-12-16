package audit

import (
	"cmp"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/ndp"
	"github.com/betulaydurmuss/ravenring/internal/packet"
	"github.com/betulaydurmuss/ravenring/internal/policy"
)

// Stats returns the counters.
func (a *Auditor) Stats() Stats {
	s := a.stats
	s.ByType = make(map[string]int, len(a.stats.ByType))
	for k, v := range a.stats.ByType {
		s.ByType[k] = v
	}
	return s
}

func statusRank(s string) int {
	switch s {
	case StatusAllowed:
		return 0
	case StatusSeen:
		return 1
	}
	return 2
}

// Routers returns a copy of every router: listed ones first, then in the
// order they appeared.
func (a *Auditor) Routers() []Router {
	out := make([]Router, 0, len(a.routers))
	for _, rs := range a.routers {
		out = append(out, a.snapshot(rs))
	}
	slices.SortFunc(out, func(x, y Router) int {
		return cmp.Or(cmp.Compare(statusRank(x.Status), statusRank(y.Status)), x.First.Compare(y.First), x.Addr.Compare(y.Addr))
	})
	return out
}

// Router returns one router.
func (a *Auditor) Router(addr netip.Addr) (Router, bool) {
	rs := a.routers[addr.WithZone("")]
	if rs == nil {
		return Router{}, false
	}
	return a.snapshot(rs), true
}

func (a *Auditor) snapshot(rs *routerState) Router {
	r := rs.r
	r.MACs = slices.Clone(r.MACs)
	r.Impostors = slices.Clone(r.Impostors)
	r.Prefixes = slices.Clone(r.Prefixes)
	r.Changes = slices.Clone(r.Changes)
	r.Points = slices.Clone(r.Points)
	if len(rs.gaps) > 0 {
		g := slices.Clone(rs.gaps)
		slices.Sort(g)
		r.Interval = Interval{Min: g[0], Median: g[len(g)/2], Max: g[len(g)-1], Samples: len(g)}
	}
	addr := r.Addr.String()
	r.Findings = 0
	for _, f := range a.findings {
		if f.Router == addr {
			r.Findings++
		}
	}
	return r
}

// Prefixes returns every prefix, listed ones first, then by first sight.
func (a *Auditor) Prefixes() []Prefix {
	out := make([]Prefix, 0, len(a.prefixes))
	for _, p := range a.prefixes {
		x := *p
		x.Routers = slices.Clone(p.Routers)
		out = append(out, x)
	}
	slices.SortFunc(out, func(x, y Prefix) int {
		return cmp.Or(cmp.Compare(statusRank(x.Status), statusRank(y.Status)), x.First.Compare(y.First), x.Prefix.Addr().Compare(y.Prefix.Addr()))
	})
	return out
}

// Neighbors returns every neighbor sorted by address.
func (a *Auditor) Neighbors() []Neighbor {
	out := make([]Neighbor, 0, len(a.neighbors))
	for _, n := range a.neighbors {
		x := *n
		x.MACs = slices.Clone(n.MACs)
		out = append(out, x)
	}
	slices.SortFunc(out, func(x, y Neighbor) int { return x.Addr.Compare(y.Addr) })
	return out
}

// Neighbor returns one neighbor.
func (a *Auditor) Neighbor(addr netip.Addr) (Neighbor, bool) {
	n := a.neighbors[addr.WithZone("")]
	if n == nil {
		return Neighbor{}, false
	}
	x := *n
	x.MACs = slices.Clone(n.MACs)
	return x, true
}

// Findings returns every finding, worst first, then most recent first.
func (a *Auditor) Findings() []Finding {
	out := make([]Finding, 0, len(a.findings))
	for _, f := range a.findings {
		out = append(out, *f)
	}
	slices.SortFunc(out, func(x, y Finding) int {
		return cmp.Or(cmp.Compare(Rank(y.Level), Rank(x.Level)), y.Last.Compare(x.Last), cmp.Compare(x.Code, y.Code), cmp.Compare(x.Subject, y.Subject))
	})
	return out
}

// CodeCount is how often one finding code occurred.
type CodeCount struct {
	Code  string `json:"code"`
	Title string `json:"title"`
	Level string `json:"level"`
	// Subjects counts the distinct things it was about, Events how often
	// it was seen in all.
	Subjects int `json:"subjects"`
	Events   int `json:"events"`
}

// Verdicts of a link.
const (
	VerdictClean     = "clean"
	VerdictAttention = "attention"
	VerdictAttack    = "attack"
)

// Summary is the state of the link in numbers.
type Summary struct {
	Verdict   string         `json:"verdict"`
	Routers   int            `json:"routers"`
	Allowed   int            `json:"allowed"`
	Unlisted  int            `json:"unlisted"`
	Prefixes  int            `json:"prefixes"`
	Neighbors int            `json:"neighbors"`
	Levels    map[string]int `json:"levels"`
	Codes     []CodeCount    `json:"codes"`
	Policy    string         `json:"policy,omitempty"`
}

// Summarize counts routers, prefixes, neighbors and findings.
func (a *Auditor) Summarize() Summary {
	s := Summary{Levels: map[string]int{Info: 0, Warn: 0, Bad: 0}, Codes: []CodeCount{}, Prefixes: len(a.prefixes), Neighbors: len(a.neighbors)}
	if a.pol != nil {
		s.Policy = a.pol.Source
	}
	for _, rs := range a.routers {
		s.Routers++
		switch rs.r.Status {
		case StatusAllowed:
			s.Allowed++
		case StatusUnlisted:
			s.Unlisted++
		}
	}
	byCode := map[string]*CodeCount{}
	for _, f := range a.findings {
		s.Levels[f.Level]++
		c := byCode[f.Code]
		if c == nil {
			c = &CodeCount{Code: f.Code, Title: f.Title, Level: f.Level}
			byCode[f.Code] = c
		}
		c.Subjects++
		c.Events += f.Count
	}
	for _, c := range byCode {
		s.Codes = append(s.Codes, *c)
	}
	slices.SortFunc(s.Codes, func(x, y CodeCount) int {
		return cmp.Or(cmp.Compare(Rank(y.Level), Rank(x.Level)), cmp.Compare(y.Events, x.Events), cmp.Compare(x.Code, y.Code))
	})
	switch {
	case s.Levels[Bad] > 0:
		s.Verdict = VerdictAttack
	case s.Levels[Warn] > 0:
		s.Verdict = VerdictAttention
	default:
		s.Verdict = VerdictClean
	}
	return s
}

// culprit lists the findings that blame the router itself, rather than
// someone acting in its name.
var culprit = map[string]bool{
	"rogue-router": true, "not-link-local": true, "hop-limit": true,
	"ra-guard-evasion": true, "bad-mtu": true, "malformed": true,
}

// Learn writes a policy from what was seen: every router that advertised
// with nothing wrong in what it sent itself, the prefixes, DNS servers and
// domains those routers handed out, and the settings they all agree on.
// Routers left out are returned with the reason.
func (a *Auditor) Learn() (*policy.Policy, []string) {
	blamed := map[string]string{}
	for _, f := range a.Findings() {
		if culprit[f.Code] && f.Router != "" && blamed[f.Router] == "" {
			blamed[f.Router] = f.Code + " finding"
		}
	}
	p := &policy.Policy{Routers: []policy.Router{}, Prefixes: []netip.Prefix{}, DNS: []netip.Addr{}, Domains: []string{}}
	var skipped []string
	var mtus, hops []uint32
	var managed, other []bool
	for _, r := range a.Routers() {
		why := blamed[r.Addr.String()]
		switch {
		case why != "":
		case r.RAs == 0:
			why = "only others spoke in its name"
		case r.RA.RouterLifetime == 0 && r.Kills == r.RAs:
			why = "never offered itself as a default router"
		}
		if why != "" {
			skipped = append(skipped, fmt.Sprintf("%s left out: %s", r.Addr, why))
			continue
		}
		pr := policy.Router{Addr: r.Addr, Name: r.Name, MaxPref: maxPref(r.Points)}
		if len(r.MACs) == 1 {
			pr.MAC, pr.HasMAC = r.MACs[0], true
		}
		p.Routers = append(p.Routers, pr)
		for _, x := range r.RA.Prefixes {
			if x.Valid != 0 && !slices.Contains(p.Prefixes, x.Prefix) {
				p.Prefixes = append(p.Prefixes, x.Prefix)
			}
		}
		for _, d := range r.RA.RDNSS {
			if !slices.Contains(p.DNS, d) {
				p.DNS = append(p.DNS, d)
			}
		}
		for _, d := range r.RA.DNSSL {
			if !slices.Contains(p.Domains, d) {
				p.Domains = append(p.Domains, d)
			}
		}
		if r.RA.MTU != 0 {
			mtus = append(mtus, r.RA.MTU)
		}
		if r.RA.CurHopLimit != 0 {
			hops = append(hops, uint32(r.RA.CurHopLimit))
		}
		managed = append(managed, r.RA.Managed)
		other = append(other, r.RA.Other)
	}
	if v, ok := same(mtus); ok && v >= 1280 {
		p.MTU = v
	}
	if v, ok := same(hops); ok {
		p.HopLimit = uint8(v) //nolint:gosec // came from a uint8
	}
	if v, ok := same(managed); ok {
		p.Managed = &v
	}
	if v, ok := same(other); ok {
		p.Other = &v
	}
	return p, skipped
}

// maxPref is the highest preference a router used in its own clean
// advertisements; medium when there were none.
func maxPref(pts []Point) ndp.Pref {
	best, any := ndp.PrefLow, false
	for _, pt := range pts {
		if pt.Mark == "" && pt.Pref != ndp.PrefReserved {
			any = true
		}
	}
	if !any {
		return ndp.PrefMedium
	}
	for _, pt := range pts {
		if pt.Mark == "" && pt.Pref != ndp.PrefReserved && pt.Pref > best {
			best = pt.Pref
		}
	}
	return best
}

func same[T comparable](v []T) (T, bool) {
	var zero T
	if len(v) == 0 {
		return zero, false
	}
	for _, x := range v[1:] {
		if x != v[0] {
			return zero, false
		}
	}
	return v[0], true
}

// MACOwner says which neighbors a MAC address was seen with, for the
// panel's search.
func (a *Auditor) MACOwner(m packet.MAC) []netip.Addr {
	var out []netip.Addr
	for addr, n := range a.neighbors {
		for _, s := range n.MACs {
			if s.MAC == m {
				out = append(out, addr)
				break
			}
		}
	}
	slices.SortFunc(out, func(x, y netip.Addr) int { return x.Compare(y) })
	return out
}

// Duration is the time between the first and last packet.
func (s Stats) Duration() time.Duration {
	if s.Start.IsZero() {
		return 0
	}
	return s.End.Sub(s.Start)
}
