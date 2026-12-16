package audit

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/packet"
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
