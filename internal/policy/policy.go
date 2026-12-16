// Package policy reads and writes the description of what a link is
// supposed to look like: which routers may advertise, the prefixes, DNS
// servers and search domains they may hand out, and the settings every
// advertisement should agree on.
//
// The format is one statement per line; # starts a comment:
//
//	router fe80::1 mac 00:00:5e:00:53:01 name core-gw pref medium
//	prefix 2001:db8:10::/64
//	dns 2001:db8:10::53
//	domain corp.example
//	mtu 1500
//	hoplimit 64
//	managed no
//	other yes
package policy

import (
	"bufio"
	"fmt"
	"io"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/betulaydurmuss/ravenring/internal/ndp"
	"github.com/betulaydurmuss/ravenring/internal/packet"
)

// Router is a router allowed to send advertisements.
type Router struct {
	Addr netip.Addr `json:"addr"`
	// MAC, when HasMAC is set, is the only link-layer address it may use.
	MAC    packet.MAC `json:"mac,omitzero"`
	HasMAC bool       `json:"hasMac"`
	Name   string     `json:"name,omitempty"`
	// MaxPref is the highest preference it may announce.
	MaxPref ndp.Pref `json:"maxPref"`
	Line    int      `json:"line"`
}

// Label is the router's name, or its address when it has none.
func (r Router) Label() string {
	if r.Name != "" {
		return r.Name
	}
	return r.Addr.String()
}

// Policy is the expected state of one link.
type Policy struct {
	Source   string         `json:"source"`
	Routers  []Router       `json:"routers"`
	Prefixes []netip.Prefix `json:"prefixes"`
	DNS      []netip.Addr   `json:"dns"`
	Domains  []string       `json:"domains"`
	// MTU and HopLimit are zero when the policy does not say.
	MTU      uint32 `json:"mtu,omitempty"`
	HopLimit uint8  `json:"hopLimit,omitempty"`
	// Managed and Other are nil when the policy does not say.
	Managed *bool `json:"managed,omitempty"`
	Other   *bool `json:"other,omitempty"`
}

// Load reads a policy. Errors name the source and line.
func Load(r io.Reader, source string) (*Policy, error) {
	p := &Policy{Source: source, Routers: []Router{}, Prefixes: []netip.Prefix{}, DNS: []netip.Addr{}, Domains: []string{}}
	sc := bufio.NewScanner(r)
	n := 0
	for sc.Scan() {
		n++
		line, _, _ := strings.Cut(sc.Text(), "#")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		if err := p.statement(f, n); err != nil {
			return nil, fmt.Errorf("%s:%d: %w", source, n, err)
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("%s: %w", source, err)
	}
	return p, nil
}

func (p *Policy) statement(f []string, line int) error {
	one := func() (string, error) {
		if len(f) != 2 {
			return "", fmt.Errorf("%s takes one value", f[0])
		}
		return f[1], nil
	}
	switch f[0] {
	case "router":
		return p.router(f[1:], line)
	case "prefix":
		v, err := one()
		if err != nil {
			return err
		}
		x, err := netip.ParsePrefix(v)
		if err != nil || !x.Addr().Is6() || x.Addr().Is4In6() {
			return fmt.Errorf("%q is not an IPv6 prefix", v)
		}
		if x != x.Masked() {
			return fmt.Errorf("prefix %s has host bits set; did you mean %s?", x, x.Masked())
		}
		if !slices.Contains(p.Prefixes, x) {
			p.Prefixes = append(p.Prefixes, x)
		}
	case "dns":
		v, err := one()
		if err != nil {
			return err
		}
		a, err := netip.ParseAddr(v)
		if err != nil || !a.Is6() {
			return fmt.Errorf("%q is not an IPv6 address", v)
		}
		if !slices.Contains(p.DNS, a) {
			p.DNS = append(p.DNS, a)
		}
	case "domain":
		v, err := one()
		if err != nil {
			return err
		}
		v = strings.ToLower(strings.TrimSuffix(v, "."))
		if !slices.Contains(p.Domains, v) {
			p.Domains = append(p.Domains, v)
		}
	case "mtu":
		v, err := one()
		if err != nil {
			return err
		}
		x, err := strconv.ParseUint(v, 10, 32)
		if err != nil || x < 1280 {
			return fmt.Errorf("mtu %q must be a number of at least 1280", v)
		}
		p.MTU = uint32(x)
	case "hoplimit":
		v, err := one()
		if err != nil {
			return err
		}
		x, err := strconv.ParseUint(v, 10, 8)
		if err != nil || x == 0 {
			return fmt.Errorf("hoplimit %q must be 1 to 255", v)
		}
		p.HopLimit = uint8(x)
	case "managed", "other":
		v, err := one()
		if err != nil {
			return err
		}
		var b bool
		switch v {
		case "yes":
			b = true
		case "no":
		default:
			return fmt.Errorf("%s takes yes or no, not %q", f[0], v)
		}
		if f[0] == "managed" {
			p.Managed = &b
		} else {
			p.Other = &b
		}
	default:
		return fmt.Errorf("unknown statement %q", f[0])
	}
	return nil
}

func (p *Policy) router(f []string, line int) error {
	if len(f) == 0 {
		return fmt.Errorf("router needs an address")
	}
	a, err := netip.ParseAddr(f[0])
	if err != nil || !a.Is6() {
		return fmt.Errorf("%q is not an IPv6 address", f[0])
	}
	if !a.IsLinkLocalUnicast() {
		return fmt.Errorf("router %s: advertisements come from link-local addresses", a)
	}
	a = a.WithZone("")
	if _, ok := p.Router(a); ok {
		return fmt.Errorf("router %s is listed twice", a)
	}
	r := Router{Addr: a, MaxPref: ndp.PrefHigh, Line: line}
	f = f[1:]
	for len(f) > 0 {
		if len(f) < 2 {
			return fmt.Errorf("router %s: %s needs a value", a, f[0])
		}
		k, v := f[0], f[1]
		f = f[2:]
		switch k {
		case "mac":
			m, err := packet.ParseMAC(v)
			if err != nil {
				return err
			}
			r.MAC, r.HasMAC = m, true
		case "name":
			r.Name = v
		case "pref":
			pr, err := ndp.ParsePref(v)
			if err != nil || pr == ndp.PrefReserved {
				return fmt.Errorf("router %s: preference %q is not high, medium or low", a, v)
			}
			r.MaxPref = pr
		default:
			return fmt.Errorf("router %s: unknown setting %q", a, k)
		}
	}
	p.Routers = append(p.Routers, r)
	return nil
}

// Router returns the allowed router with this address.
func (p *Policy) Router(a netip.Addr) (Router, bool) {
	a = a.WithZone("")
	for _, r := range p.Routers {
		if r.Addr == a {
			return r, true
		}
	}
	return Router{}, false
}

// RouterByMAC returns the allowed router that uses this link-layer address.
func (p *Policy) RouterByMAC(m packet.MAC) (Router, bool) {
	for _, r := range p.Routers {
		if r.HasMAC && r.MAC == m {
			return r, true
		}
	}
	return Router{}, false
}

// PrefixAllowed reports whether x is a listed prefix or lies inside one.
func (p *Policy) PrefixAllowed(x netip.Prefix) bool {
	for _, a := range p.Prefixes {
		if a.Bits() <= x.Bits() && a.Contains(x.Addr()) {
			return true
		}
	}
	return false
}

// DNSAllowed reports whether a is a listed DNS server.
func (p *Policy) DNSAllowed(a netip.Addr) bool { return slices.Contains(p.DNS, a) }

// DomainAllowed reports whether d is a listed search domain.
func (p *Policy) DomainAllowed(d string) bool {
	return slices.Contains(p.Domains, strings.ToLower(strings.TrimSuffix(d, ".")))
}

// Format writes p in the form Load reads, with a comment on top.
func Format(w io.Writer, p *Policy, comment string) error {
	var b strings.Builder
	for _, l := range strings.Split(strings.TrimSpace(comment), "\n") {
		if l != "" {
			fmt.Fprintf(&b, "# %s\n", l)
		}
	}
	if b.Len() > 0 {
		b.WriteString("\n")
	}
	for _, r := range p.Routers {
		fmt.Fprintf(&b, "router %s", r.Addr)
		if r.HasMAC {
			fmt.Fprintf(&b, " mac %s", r.MAC)
		}
		if r.Name != "" {
			fmt.Fprintf(&b, " name %s", r.Name)
		}
		if r.MaxPref != ndp.PrefHigh {
			fmt.Fprintf(&b, " pref %s", r.MaxPref)
		}
		b.WriteString("\n")
	}
	for _, x := range p.Prefixes {
		fmt.Fprintf(&b, "prefix %s\n", x)
	}
	for _, a := range p.DNS {
		fmt.Fprintf(&b, "dns %s\n", a)
	}
	for _, d := range p.Domains {
		fmt.Fprintf(&b, "domain %s\n", d)
	}
	if p.MTU != 0 {
		fmt.Fprintf(&b, "mtu %d\n", p.MTU)
	}
	if p.HopLimit != 0 {
		fmt.Fprintf(&b, "hoplimit %d\n", p.HopLimit)
	}
	yn := func(v bool) string {
		if v {
			return "yes"
		}
		return "no"
	}
	if p.Managed != nil {
		fmt.Fprintf(&b, "managed %s\n", yn(*p.Managed))
	}
	if p.Other != nil {
		fmt.Fprintf(&b, "other %s\n", yn(*p.Other))
	}
	_, err := io.WriteString(w, b.String())
	return err
}
