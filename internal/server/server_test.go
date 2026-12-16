package server

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/betulaydurmuss/ravenring/internal/audit"
	"github.com/betulaydurmuss/ravenring/internal/capture"
	"github.com/betulaydurmuss/ravenring/internal/demo"
	"github.com/betulaydurmuss/ravenring/internal/policy"
)

func demoBytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	if _, err := demo.WritePcap(&buf); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func newTest(t *testing.T, token string, maxUpload int64) (*httptest.Server, *capture.Set) {
	t.Helper()
	p, err := policy.Load(strings.NewReader(demo.Policy), "demo.policy")
	if err != nil {
		t.Fatal(err)
	}
	set := capture.NewSet(audit.Options{Policy: p})
	c := set.Add("demo.pcap", "demo.pcap")
	if err := c.ReadFrom(context.Background(), bytes.NewReader(demoBytes(t))); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(Options{Set: set, Token: token, MaxUpload: maxUpload, Heartbeat: 50 * time.Millisecond, Meta: Meta{Version: "test", Mode: "files"}}))
	t.Cleanup(srv.Close)
	return srv, set
}

func get(t *testing.T, url string, v any) *http.Response {
	t.Helper()
	resp, err := http.Get(url)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if v != nil {
		if err := json.NewDecoder(resp.Body).Decode(v); err != nil {
			t.Fatalf("%s: %v", url, err)
		}
	}
	return resp
}

func TestAPI(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	var meta struct {
		Version  string
		Uploads  bool
		Policy   bool
		Captures []capture.Info
	}
	resp := get(t, srv.URL+"/api/meta", &meta)
	if meta.Version != "test" || meta.Uploads || !meta.Policy || len(meta.Captures) != 1 {
		t.Fatalf("%+v", meta)
	}
	if resp.Header.Get("Content-Security-Policy") == "" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatal("headers")
	}
	var v struct {
		Summary  struct{ Verdict string }
		Routers  []struct{ Addr, Status string }
		Findings []struct{ Code string }
	}
	get(t, srv.URL+"/api/captures/1", &v)
	if v.Summary.Verdict != "attack" || len(v.Routers) != 4 || len(v.Findings) == 0 {
		t.Fatalf("%+v", v)
	}
	var r struct {
		Addr        string
		Name        string
		FindingList []struct{ Code string }
	}
	get(t, srv.URL+"/api/captures/1/routers/fe80::bad", &r)
	if r.Addr != "fe80::bad" || len(r.FindingList) < 3 {
		t.Fatalf("%+v", r)
	}
	var ns []struct{ Addr string }
	get(t, srv.URL+"/api/captures/1/neighbors", &ns)
	if len(ns) < 20 {
		t.Fatal(len(ns))
	}
	var n struct {
		Addr        string
		EUI64Mac    string
		FindingList []struct{ Code string }
	}
	get(t, srv.URL+"/api/captures/1/neighbors/2001:db8:10::1", &n)
	if n.Addr != "2001:db8:10::1" || len(n.FindingList) == 0 || n.EUI64Mac != "" {
		t.Fatalf("%+v", n)
	}
	get(t, srv.URL+"/api/captures/1/neighbors/2001:db8:10:0:200:5eff:fe00:5310", &n)
	if n.EUI64Mac != "00:00:5e:00:53:10" {
		t.Fatalf("%+v", n)
	}
	var d Draft
	get(t, srv.URL+"/api/captures/1/learn", &d)
	if !strings.Contains(d.Text, "router fe80::1") || strings.Contains(d.Text, "fe80::bad") || len(d.Skipped) == 0 {
		t.Fatalf("%+v", d)
	}
	var pv struct {
		Policy struct{ Routers []struct{ Name string } }
		Text   string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if len(pv.Policy.Routers) != 2 || !strings.Contains(pv.Text, "core-gw") {
		t.Fatalf("%+v", pv)
	}
	var checks []struct{ Code string }
	get(t, srv.URL+"/api/checks", &checks)
	if len(checks) != len(audit.Checks) {
		t.Fatal(len(checks))
	}
	for path, code := range map[string]int{
		"/api/captures/9":                          http.StatusNotFound,
		"/api/captures/9/neighbors":                http.StatusNotFound,
		"/api/captures/1/routers/fe80::99":         http.StatusNotFound,
		"/api/captures/1/routers/192.0.2.1":        http.StatusBadRequest,
		"/api/captures/1/neighbors/2001:db8::beef": http.StatusNotFound,
		"/api/captures/1/neighbors/x":              http.StatusBadRequest,
		"/api/captures/1/report?format=pdf":        http.StatusBadRequest,
		"/healthz":                                 http.StatusOK,
		"/":                                        http.StatusOK,
	} {
		if r := get(t, srv.URL+path, nil); r.StatusCode != code {
			t.Errorf("%s: %d, want %d", path, r.StatusCode, code)
		}
	}
}

func TestNoPolicy(t *testing.T) {
	set := capture.NewSet(audit.Options{})
	srv := httptest.NewServer(New(Options{Set: set}))
	defer srv.Close()
	var pv struct {
		Policy *struct{}
		Text   string
	}
	get(t, srv.URL+"/api/policy", &pv)
	if pv.Policy != nil || pv.Text != "" {
		t.Fatalf("%+v", pv)
	}
}

func TestReport(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	resp, err := http.Get(srv.URL + "/api/captures/1/report")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if !strings.HasPrefix(string(b), "# Neighbor Discovery audit: demo.pcap") || !strings.Contains(resp.Header.Get("Content-Disposition"), `filename="ravenring-demo.md"`) {
		t.Fatalf("%s %s", resp.Header.Get("Content-Disposition"), b[:40])
	}
	r := get(t, srv.URL+"/api/captures/1/report?format=json", nil)
	if r.Header.Get("Content-Type") != "application/json" {
		t.Fatal(r.Header.Get("Content-Type"))
	}
	r = get(t, srv.URL+"/api/captures/1/report?format=table", nil)
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "text/plain") {
		t.Fatal(r.Header.Get("Content-Type"))
	}
}

func TestToken(t *testing.T) {
	srv, _ := newTest(t, "s3cret", 0)
	if r := get(t, srv.URL+"/api/meta", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("no token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=wrong", nil); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong token: %d", r.StatusCode)
	}
	if r := get(t, srv.URL+"/api/meta?token=s3cret", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("query token: %d", r.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/meta", nil)
	req.Header.Set("Authorization", "Bearer s3cret")
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("bearer: %v %v", resp, err)
	}
	resp.Body.Close()
	// The page itself needs no token; it asks for one.
	if r := get(t, srv.URL+"/", nil); r.StatusCode != http.StatusOK {
		t.Fatalf("page: %d", r.StatusCode)
	}
}

func post(t *testing.T, url string, body []byte) (int, map[string]any) {
	t.Helper()
	resp, err := http.Post(url, "application/octet-stream", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&m)
	return resp.StatusCode, m
}

func TestUpload(t *testing.T) {
	srv, set := newTest(t, "", 64<<20)
	code, m := post(t, srv.URL+"/api/captures?name=../../etc/other%20one.pcap", demoBytes(t))
	if code != http.StatusCreated || m["name"] != "other_one.pcap" || m["id"] != "2" {
		t.Fatalf("%d %v", code, m)
	}
	if len(set.Infos()) != 2 {
		t.Fatal("capture not added")
	}
	code, _ = post(t, srv.URL+"/api/captures?name=x", []byte("plain text, not packets"))
	if code != http.StatusUnsupportedMediaType || len(set.Infos()) != 2 {
		t.Fatalf("text upload: %d, %d captures", code, len(set.Infos()))
	}

	small, _ := newTest(t, "", 1000)
	if code, _ := post(t, small.URL+"/api/captures", demoBytes(t)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("too large: %d", code)
	}
	off, _ := newTest(t, "", 0)
	if code, _ := post(t, off.URL+"/api/captures", demoBytes(t)); code != http.StatusForbidden {
		t.Fatalf("uploads off: %d", code)
	}
}

func TestPolicyCheck(t *testing.T) {
	srv, _ := newTest(t, "", 0)
	code, m := post(t, srv.URL+"/api/policy/check", []byte("router fe80::1 name gw\nprefix 2001:db8:1::/64\n"))
	if code != http.StatusOK || m["ok"] != true || m["policy"] == nil {
		t.Fatalf("%d %v", code, m)
	}
	code, m = post(t, srv.URL+"/api/policy/check", []byte("router fe80::1\nmtu 900\n"))
	if code != http.StatusOK || m["ok"] != false || !strings.HasPrefix(m["error"].(string), "policy:2:") {
		t.Fatalf("%d %v", code, m)
	}
	if code, _ := post(t, srv.URL+"/api/policy/check", bytes.Repeat([]byte("#"), 70<<10)); code != http.StatusRequestEntityTooLarge {
		t.Fatalf("long body: %d", code)
	}
}

func TestStream(t *testing.T) {
	srv, set := newTest(t, "", 0)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/stream", nil)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.Header.Get("Content-Type") != "text/event-stream" {
		t.Fatal(resp.Header.Get("Content-Type"))
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	var events []string
	beat := false
	added := false
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "event: ") {
			events = append(events, strings.TrimPrefix(line, "event: "))
			if !added {
				added = true
				set.Add("second", "x")
			}
		}
		if strings.HasPrefix(line, ": beat") {
			beat = true
		}
		if len(events) >= 2 && beat {
			break
		}
	}
	if len(events) < 2 || events[0] != "hello" || events[1] != "captures" || !beat {
		t.Fatalf("events %v beat %v", events, beat)
	}
}

func TestSafeName(t *testing.T) {
	cases := map[string]string{"": "capture", "a b.pcap": "a_b.pcap", `..\..\x.pcap`: "x.pcap", "/": "capture", strings.Repeat("a", 100): strings.Repeat("a", 80)}
	for in, want := range cases {
		if got := safeName(in); got != want {
			t.Errorf("safeName(%q) = %q, want %q", in, got, want)
		}
	}
}
