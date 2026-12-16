// Package report writes what the auditor found as a table for the
// terminal, as JSON, or as Markdown for a ticket.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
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
				r.Addr, orDash(mdEscape(r.Name)), macs(r.MACs), r.Status, r.RAs, Dur(r.Interval.Median), r.RA.RouterLifetime, r.RA.Pref, mdEscape(prefixes(r.Prefixes)), orDash(r.Worst))
		}
		_, err := io.WriteString(w, b.String())
		return err
	}
	var b strings.Builder
	tw := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "ROUTER\tNAME\tMAC\tSTATUS\tRAS\tINTERVAL\tLIFETIME\tPREF\tPREFIXES\tWORST")
	for _, r := range rs {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\t%ds\t%s\t%s\t%s\n",
			r.Addr, orDash(r.Name), macs(r.MACs), r.Status, r.RAs, Dur(r.Interval.Median), r.RA.RouterLifetime, r.RA.Pref, prefixes(r.Prefixes), orDash(r.Worst))
	}
	if err := tw.Flush(); err != nil {
		return err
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
