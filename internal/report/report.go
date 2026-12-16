// Package report writes what the auditor found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/audit"
	"github.com/betulaydurmuss/ravenring/internal/capture"
	"github.com/betulaydurmuss/ravenring/internal/ndp"
	"github.com/betulaydurmuss/ravenring/internal/packet"
)

// Formats.
const (
	Table    = "table"
	JSON     = "json"
	Markdown = "markdown"
)

func checkFormat(f string) error {
	switch f {
	case Table, JSON, Markdown:
		return nil
	}
	return fmt.Errorf("format %q is not table, json or markdown", f)
}

// Options filter the findings of an audit.
type Options struct {
	Format string
	// Level keeps findings at this level or worse.
	Level string
	// Code keeps one kind of finding.
	Code  string
	Limit int
}

// Check reports options that make no sense.
func (o Options) Check() error {
	if err := checkFormat(o.Format); err != nil {
		return err
	}
	switch o.Level {
	case "", audit.Info, audit.Warn, audit.Bad:
	default:
		return fmt.Errorf("level %q is not info, warn or bad", o.Level)
	}
	if o.Code != "" && audit.CheckFor(o.Code).Why == "" {
		return fmt.Errorf("no finding is called %q; see ravenring checks", o.Code)
	}
	if o.Limit < 0 {
		return fmt.Errorf("limit %d is negative", o.Limit)
	}
	return nil
}

// Pick returns the findings the options keep.
func Pick(fs []audit.Finding, o Options) []audit.Finding {
	out := []audit.Finding{}
	for _, f := range fs {
		if o.Level != "" && audit.Rank(f.Level) < audit.Rank(o.Level) {
			continue
		}
		if o.Code != "" && f.Code != o.Code {
			continue
		}
		out = append(out, f)
		if o.Limit > 0 && len(out) == o.Limit {
			break
		}
	}
	return out
}

func writeJSON(w io.Writer, v any) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(v)
}

// Audit writes the summary and the findings of a capture.
func Audit(w io.Writer, v capture.View, o Options) error {
	if err := o.Check(); err != nil {
		return err
	}
	fs := Pick(v.Findings, o)
	switch o.Format {
	case JSON:
		return writeJSON(w, struct {
			Info     capture.Info    `json:"info"`
			Summary  audit.Summary   `json:"summary"`
			Findings []audit.Finding `json:"findings"`
		}{v.Info, v.Summary, fs})
	case Markdown:
		return auditMarkdown(w, v, fs)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "%s\n%s\n\n", headline(v), counts(v))
	if len(fs) == 0 {
		b.WriteString("No findings.\n")
		_, err := io.WriteString(w, b.String())
		return err
	}
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "LEVEL\tFINDING\tSUBJECT\tSEEN\tLAST\tDETAIL")
	for _, f := range fs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\n", f.Level, f.Code, f.Subject, f.Count, clock(f.Last), f.Text)
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func headline(v capture.View) string {
	s := v.Summary
	pol := "no policy"
	if s.Policy != "" {
		pol = "policy " + s.Policy
	}
	return fmt.Sprintf("%s  %s  %s over %s, %s: %s", v.Info.Name, v.Info.Link, plural(v.Info.Frames, "frame"), Dur(v.Info.Stats.Duration()), pol, verdictText(s.Verdict))
}

func verdictText(v string) string {
	switch v {
	case audit.VerdictAttack:
		return "under attack"
	case audit.VerdictAttention:
		return "needs attention"
	}
	return "clean"
}

func counts(v capture.View) string {
	s, st := v.Summary, v.Info.Stats
	routers := plural(s.Routers, "router")
	if s.Unlisted > 0 {
		routers += fmt.Sprintf(" (%d not in the policy)", s.Unlisted)
	}
	nd := make([]string, 0, 5)
	for _, t := range []ndp.Type{ndp.RA, ndp.RS, ndp.NS, ndp.NA, ndp.Redirect} {
		if n := st.ByType[t.String()]; n > 0 {
			nd = append(nd, fmt.Sprintf("%d %s", n, t))
		}
	}
	line := fmt.Sprintf("%s, %s, %s; %s", routers, plural(s.Prefixes, "prefix"), plural(s.Neighbors, "neighbor"), orDash(strings.Join(nd, ", ")))
	if st.FloodRAs > 0 {
		line += fmt.Sprintf("; %d flood advertisements not kept", st.FloodRAs)
	}
	return line + fmt.Sprintf("\nfindings: %d bad, %d warn, %d info", s.Levels[audit.Bad], s.Levels[audit.Warn], s.Levels[audit.Info])
}

func auditMarkdown(w io.Writer, v capture.View, fs []audit.Finding) error {
	var b strings.Builder
	fmt.Fprintf(&b, "# Neighbor Discovery audit: %s\n\n", mdEscape(v.Info.Name))
	fmt.Fprintf(&b, "%s\n\n%s\n", mdEscape(headline(v)), mdEscape(strings.ReplaceAll(counts(v), "\n", "\n\n")))
	if len(v.Routers) > 0 {
		b.WriteString("\n## Routers\n\n| Router | MAC | Status | Advertisements | Lifetime | Preference | Prefixes |\n|---|---|---|---|---|---|---|\n")
		for _, r := range v.Routers {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %d | %d s | %s | %s |\n", r.Addr, macs(r.MACs), r.Status, r.RAs, r.RA.RouterLifetime, r.RA.Pref, mdEscape(prefixes(r.Prefixes)))
		}
	}
	b.WriteString("\n## Findings\n\n")
	if len(fs) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range fs {
		c := audit.CheckFor(f.Code)
		fmt.Fprintf(&b, "### %s: %s\n\n**%s** `%s`, seen %d times, last at %s.\n\n%s\n\n%s\n\n*What to do:* %s\n\n",
			f.Level, mdEscape(f.Title), f.Code, mdEscape(f.Subject), f.Count, clock(f.Last), mdEscape(f.Text), mdEscape(c.Why), mdEscape(c.Fix))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Routers writes one line per router.
func Routers(w io.Writer, rs []audit.Router, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, rs)
	case Markdown:
		var b strings.Builder
		b.WriteString("| Router | Name | MAC | Status | RAs | Interval | Lifetime | Preference | Prefixes | Worst |\n|---|---|---|---|---|---|---|---|---|---|\n")
		for _, r := range rs {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %d | %s | %d s | %s | %s | %s |\n",
				r.Addr, orDash(mdEscape(r.Name)), macs(r.MACs), r.Status, r.RAs, interval(r), r.RA.RouterLifetime, r.RA.Pref, mdEscape(prefixes(r.Prefixes)), orDash(r.Worst))
		}
		_, err := io.WriteString(w, b.String())
		return err
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ROUTER\tNAME\tMAC\tSTATUS\tRAS\tINTERVAL\tLIFETIME\tPREF\tPREFIXES\tWORST")
	for _, r := range rs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%ds\t%s\t%s\t%s\n",
			r.Addr, orDash(r.Name), macs(r.MACs), r.Status, r.RAs, interval(r), r.RA.RouterLifetime, r.RA.Pref, prefixes(r.Prefixes), orDash(r.Worst))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Router writes one router in full: its latest advertisement, its history
// and the findings about it.
func Router(w io.Writer, r audit.Router, fs []audit.Finding, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	mine := []audit.Finding{}
	for _, f := range fs {
		if f.Router == r.Addr.String() {
			mine = append(mine, f)
		}
	}
	if format == JSON {
		return writeJSON(w, struct {
			audit.Router
			FindingList []audit.Finding `json:"findingList"`
		}{r, mine})
	}
	md := format == Markdown
	var b strings.Builder
	head := func(s string) {
		if md {
			fmt.Fprintf(&b, "\n## %s\n\n", s)
		} else {
			fmt.Fprintf(&b, "\n%s\n", strings.ToUpper(s))
		}
	}
	title := r.Addr.String()
	if r.Name != "" {
		title += " (" + r.Name + ")"
	}
	if md {
		fmt.Fprintf(&b, "# %s\n\n", mdEscape(title))
	} else {
		fmt.Fprintf(&b, "%s\n", title)
	}
	fmt.Fprintf(&b, "%s, %s from %s, first %s, last %s", r.Status, plural(r.RAs, "advertisement"), macs(r.MACs), clock(r.First), clock(r.Last))
	if r.Interval.Samples > 0 {
		fmt.Fprintf(&b, ", every %s (%s to %s)", Dur(r.Interval.Median), Dur(r.Interval.Min), Dur(r.Interval.Max))
	}
	b.WriteString("\n")
	if r.Spoofed > 0 {
		fmt.Fprintf(&b, "%s in its name came from %s\n", plural(r.Spoofed, "advertisement"), macs(r.Impostors))
	}
	head("Latest advertisement")
	rows := raRows(r.RA)
	if md {
		b.WriteString("| Field | Value |\n|---|---|\n")
		for _, x := range rows {
			fmt.Fprintf(&b, "| %s | %s |\n", x[0], mdEscape(x[1]))
		}
	} else {
		tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		for _, x := range rows {
			fmt.Fprintf(tw, "  %s\t%s\n", x[0], x[1])
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}
	if len(r.Changes) > 0 {
		head("Changes")
		for _, c := range r.Changes {
			fmt.Fprintf(&b, "- %s %s: %s -> %s\n", clock(c.At), c.Field, mdOr(md, c.From), mdOr(md, c.To))
		}
	}
	head("Findings")
	if len(mine) == 0 {
		b.WriteString("None.\n")
	}
	for _, f := range mine {
		fmt.Fprintf(&b, "- %s %s (%dx, last %s): %s\n", f.Level, f.Code, f.Count, clock(f.Last), mdOr(md, f.Text))
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func interval(r audit.Router) string {
	if r.Interval.Samples == 0 {
		return "-"
	}
	return Dur(r.Interval.Median)
}

func mdOr(md bool, s string) string {
	if md {
		return mdEscape(s)
	}
	return s
}

// raRows lays out an advertisement's fields.
func raRows(m ndp.Msg) [][2]string {
	flags := []string{}
	for _, f := range []struct {
		on   bool
		name string
	}{{m.Managed, "managed"}, {m.Other, "other"}, {m.HomeAgent, "home agent"}, {m.Proxy, "proxy"}} {
		if f.on {
			flags = append(flags, f.name)
		}
	}
	rows := [][2]string{
		{"router lifetime", fmt.Sprintf("%d s", m.RouterLifetime)},
		{"preference", m.Pref.String()},
		{"flags", orDash(strings.Join(flags, ", "))},
		{"hop limit", unset(uint32(m.CurHopLimit))},
		{"reachable time", ms(m.Reachable)},
		{"retransmit timer", ms(m.Retrans)},
		{"MTU", unset(m.MTU)},
	}
	for _, p := range m.Prefixes {
		fl := []string{}
		if p.OnLink {
			fl = append(fl, "L")
		}
		if p.Auto {
			fl = append(fl, "A")
		}
		rows = append(rows, [2]string{"prefix", fmt.Sprintf("%s %s valid %s preferred %s", p.Prefix, orDash(strings.Join(fl, "")), Life(p.Valid), Life(p.Preferred))})
	}
	for _, rt := range m.Routes {
		rows = append(rows, [2]string{"route", fmt.Sprintf("%s %s for %s", rt.Prefix, rt.Pref, Life(rt.Lifetime))})
	}
	if len(m.RDNSS) > 0 {
		rows = append(rows, [2]string{"DNS servers", fmt.Sprintf("%s for %s", addrs(m.RDNSS), Life(m.RDNSSLifetime))})
	}
	if len(m.DNSSL) > 0 {
		rows = append(rows, [2]string{"search domains", fmt.Sprintf("%s for %s", strings.Join(m.DNSSL, ", "), Life(m.DNSSLLifetime))})
	}
	if m.PREF64.IsValid() {
		rows = append(rows, [2]string{"NAT64 prefix", fmt.Sprintf("%s for %s", m.PREF64, Life(m.PREF64Life))})
	}
	if m.Captive != "" {
		rows = append(rows, [2]string{"captive portal", m.Captive})
	}
	if len(m.Unknown) > 0 {
		types := make([]string, len(m.Unknown))
		for i, t := range m.Unknown {
			types[i] = strconv.Itoa(int(t))
		}
		rows = append(rows, [2]string{"unknown options", "type " + strings.Join(types, ", ")})
	}
	return rows
}

func unset(v uint32) string {
	if v == 0 {
		return "unspecified"
	}
	return fmt.Sprint(v)
}

func ms(v uint32) string {
	if v == 0 {
		return "unspecified"
	}
	return fmt.Sprintf("%d ms", v)
}

// Neighbors writes one line per neighbor.
func Neighbors(w io.Writer, ns []audit.Neighbor, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, ns)
	case Markdown:
		var b strings.Builder
		b.WriteString("| Address | Scope | Interface ID | MAC | Messages | DAD | Router |\n|---|---|---|---|---|---|---|\n")
		for _, n := range ns {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s | %d | %d | %s |\n", n.Addr, n.Scope, n.IID, seenMACs(n.MACs), n.Messages, n.DAD, yes(n.IsRouter))
		}
		_, err := io.WriteString(w, b.String())
		return err
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ADDRESS\tSCOPE\tIID\tMAC\tMESSAGES\tDAD\tROUTER")
	for _, n := range ns {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\n", n.Addr, n.Scope, n.IID, seenMACs(n.MACs), n.Messages, n.DAD, yes(n.IsRouter))
	}
	if err := tw.Flush(); err != nil {
		return err
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "-"
}

// Checks writes the catalog of findings.
func Checks(w io.Writer, format string) error {
	if err := checkFormat(format); err != nil {
		return err
	}
	switch format {
	case JSON:
		return writeJSON(w, audit.Checks)
	case Markdown:
		var b strings.Builder
		b.WriteString("| Code | Level | Finding | What it means |\n|---|---|---|---|\n")
		for _, c := range audit.Checks {
			fmt.Fprintf(&b, "| `%s` | %s | %s | %s |\n", c.Code, c.Level, mdEscape(c.Title), mdEscape(c.Why))
		}
		_, err := io.WriteString(w, b.String())
		return err
	}
	var b strings.Builder
	for _, c := range audit.Checks {
		fmt.Fprintf(&b, "%-17s %-4s  %s\n", c.Code, c.Level, c.Title)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func macs(ms []packet.MAC) string {
	s := make([]string, len(ms))
	for i, m := range ms {
		s[i] = m.String()
	}
	return orDash(strings.Join(s, ", "))
}

func seenMACs(ms []audit.MACSeen) string {
	s := make([]string, len(ms))
	for i, m := range ms {
		s[i] = m.MAC.String()
	}
	return orDash(strings.Join(s, ", "))
}

func prefixes[T fmt.Stringer](ps []T) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	slices.Sort(s)
	return orDash(strings.Join(s, ", "))
}

func addrs[T fmt.Stringer](as []T) string { return prefixes(as) }

func orDash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func mdEscape(s string) string {
	return strings.NewReplacer("|", "\\|", "*", "\\*", "_", "\\_", "`", "\\`", "<", "&lt;").Replace(s)
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	if strings.HasSuffix(noun, "x") {
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

func clock(t time.Time) string {
	if t.IsZero() {
		return "-"
	}
	return t.UTC().Format(time.TimeOnly)
}

// Life writes a lifetime in seconds for people.
func Life(s uint32) string {
	if s == ndp.Infinity {
		return "infinite"
	}
	return Dur(time.Duration(s) * time.Second)
}

// Dur writes a duration short and readable.
func Dur(d time.Duration) string {
	switch {
	case d <= 0:
		return "0s"
	case d < time.Second:
		return fmt.Sprintf("%dms", d.Milliseconds())
	case d < time.Minute:
		return fmt.Sprintf("%.1fs", d.Seconds())
	case d < time.Hour:
		return fmt.Sprintf("%dm%02ds", int(d.Minutes()), int(d.Seconds())%60)
	case d < 48*time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	}
	return fmt.Sprintf("%dd", int(d.Hours()/24))
}
