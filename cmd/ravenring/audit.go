package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/betulaydurmuss/ravenring/internal/audit"
	"github.com/betulaydurmuss/ravenring/internal/capture"
	"github.com/betulaydurmuss/ravenring/internal/demo"
	"github.com/betulaydurmuss/ravenring/internal/policy"
	"github.com/betulaydurmuss/ravenring/internal/report"
)

func init() {
	register(command{"audit", "check the Neighbor Discovery in captures, against a policy if given", auditCmd})
	register(command{"routers", "list the routers that advertised", routersCmd})
	register(command{"router", "show everything one router advertised", routerCmd})
	register(command{"neighbors", "list the addresses seen on the link", neighborsCmd})
	register(command{"learn", "write a policy from a capture of a healthy link", learnCmd})
	register(command{"policy", "check a policy file or print an example", policyCmd})
	register(command{"checks", "list the findings ravenring can raise", checksCmd})
}

// loadPolicy reads the policy file named, or returns nil for none.
func loadPolicy(name string) (*policy.Policy, error) {
	if name == "" {
		return nil, nil
	}
	f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return policy.Load(f, filepath.Base(name))
}

// load reads capture files into one capture, "-" meaning standard input.
func load(ctx context.Context, names []string, opt audit.Options, stdin io.Reader) (*capture.Capture, error) {
	label := "stdin"
	if len(names) == 1 && names[0] != "-" {
		label = filepath.Base(names[0])
	} else if len(names) > 1 {
		label = fmt.Sprintf("%d captures", len(names))
	}
	c := capture.New("1", label, strings.Join(names, ", "), opt)
	for _, name := range names {
		if err := readOne(ctx, c, name, stdin); err != nil {
			return nil, err
		}
	}
	return c, nil
}

// readOne adds one file to c. A file that breaks off part way keeps what
// was read and only warns.
func readOne(ctx context.Context, c *capture.Capture, name string, stdin io.Reader) error {
	r := stdin
	if name != "-" {
		f, err := os.Open(name) //nolint:gosec // reading the file the user named is the point
		if err != nil {
			return err
		}
		defer f.Close()
		r = f
	}
	before := c.Info().Frames
	if err := c.ReadFrom(ctx, r); err != nil {
		if c.Info().Frames == before {
			return fmt.Errorf("%s: %w", name, err)
		}
		c.SetError(fmt.Errorf("%s: %w", name, err))
	}
	return nil
}

// captureFlags are the flags every command that reads captures takes.
type captureFlags struct {
	policy *string
}

func addCaptureFlags(fs interface {
	String(name, value, usage string) *string
}) captureFlags {
	return captureFlags{policy: fs.String("policy", "", "policy file naming the routers, prefixes and DNS servers allowed")}
}

func (cf captureFlags) open(args []string, stderr io.Writer) (*capture.Capture, error) {
	p, err := loadPolicy(*cf.policy)
	if err != nil {
		return nil, err
	}
	names, err := expand(args)
	if err != nil {
		return nil, err
	}
	c, err := load(context.Background(), names, audit.Options{Policy: p}, os.Stdin)
	if err != nil {
		return nil, err
	}
	if e := c.Info().Error; e != "" {
		fmt.Fprintf(stderr, "ravenring: stopped early: %s\n", e)
	}
	return c, nil
}

func auditCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("audit", stderr, "capture.pcap[ng]... (- for stdin)")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	level := fs.String("level", "", "list only findings at this level or worse: info, warn or bad")
	code := fs.String("code", "", "list only this finding, as ravenring checks names it")
	limit := fs.Int("limit", 0, "list at most this many findings (0 for all)")
	failOn := fs.String("fail-on", "", "exit 1 when there is a finding at this level or worse: warn or bad")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	o := report.Options{Format: *format, Level: *level, Code: *code, Limit: *limit}
	if err := o.Check(); err != nil {
		return err
	}
	if *failOn != "" && *failOn != audit.Warn && *failOn != audit.Bad {
		return fmt.Errorf("fail-on %q: want warn or bad", *failOn)
	}
	c, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	v := c.View()
	if err := report.Audit(stdout, v, o); err != nil {
		return err
	}
	if *failOn != "" && len(report.Pick(v.Findings, report.Options{Level: *failOn})) > 0 {
		return errFailed
	}
	return nil
}

func routersCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("routers", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	c, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	return report.Routers(stdout, c.View().Routers, *format)
}

func routerCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("router", stderr, "-ip address capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	ip := fs.String("ip", "", "link-local address of the router, as routers lists it")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 || *ip == "" {
		fs.Usage()
		return errUsage
	}
	addr, err := netip.ParseAddr(*ip)
	if err != nil || !addr.Is6() {
		return fmt.Errorf("-ip %q is not an IPv6 address", *ip)
	}
	c, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	r, ok := c.Router(addr)
	if !ok {
		return errors.New("no router advertisement came from that address; run routers to list them")
	}
	return report.Router(stdout, r, c.View().Findings, *format)
}

func neighborsCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("neighbors", stderr, "capture.pcap[ng]...")
	cf := addCaptureFlags(fs)
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	c, err := cf.open(fs.Args(), stderr)
	if err != nil {
		return err
	}
	return report.Neighbors(stdout, c.Neighbors(), *format)
}

func learnCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("learn", stderr, "capture.pcap[ng]...")
	out := fs.String("o", "", "write the policy to this file instead of standard output")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() == 0 {
		fs.Usage()
		return errUsage
	}
	names, err := expand(fs.Args())
	if err != nil {
		return err
	}
	c, err := load(context.Background(), names, audit.Options{}, os.Stdin)
	if err != nil {
		return err
	}
	p, skipped := c.Learn()
	for _, s := range skipped {
		fmt.Fprintf(stderr, "ravenring: %s\n", s)
	}
	if len(p.Routers) == 0 {
		return errors.New("no router to trust in this capture: nothing to learn")
	}
	comment := "Learned by ravenring from " + c.Info().Name + ".\nReview it before use: it trusts every router that behaved."
	if *out == "" {
		return policy.Format(stdout, p, comment)
	}
	var b strings.Builder
	if err := policy.Format(&b, p, comment); err != nil {
		return err
	}
	if err := os.WriteFile(*out, []byte(b.String()), 0o600); err != nil {
		return err
	}
	_, err = fmt.Fprintf(stdout, "wrote a policy with %s and %s to %s\n", count(len(p.Routers), "router"), count(len(p.Prefixes), "prefix"), *out)
	return err
}

func policyCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("policy", stderr, "")
	check := fs.String("check", "", "check a policy file and print it as ravenring reads it")
	example := fs.Bool("example", false, "print the policy of the demo capture as an example")
	if err := fs.Parse(args); err != nil {
		return err
	}
	switch {
	case *check != "":
		p, err := loadPolicy(*check)
		if err != nil {
			return err
		}
		return policy.Format(stdout, p, fmt.Sprintf("%s: %s, %s, %s, %s.", p.Source, count(len(p.Routers), "router"), count(len(p.Prefixes), "prefix"), count(len(p.DNS), "DNS server"), count(len(p.Domains), "domain")))
	case *example:
		_, err := io.WriteString(stdout, demo.Policy)
		return err
	}
	fs.Usage()
	return errUsage
}

func checksCmd(args []string, stdout, stderr io.Writer) error {
	fs := newFlags("checks", stderr, "")
	format := fs.String("format", "table", "output: table, json or markdown")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return report.Checks(stdout, *format)
}

// count writes n with its noun, plural when n is not one.
func count(n int, noun string) string {
	switch {
	case n == 1:
		return "1 " + noun
	case strings.HasSuffix(noun, "x"):
		return fmt.Sprintf("%d %ses", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
