package darwin

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const target = "http://127.0.0.1:7317"
const dns = "mac.tail1234.ts.net"

// fakeTS emulates the tailscale CLI over a small mutable state.
type fakeTS struct {
	backend   string
	control   string
	certs     bool
	statusErr bool
	serve     string // JSON of `serve status --json`
	calls     []string
	serveFail bool
	hang      bool
}

func (f *fakeTS) Run(ctx context.Context, c Cmd) (Result, error) {
	f.calls = append(f.calls, strings.Join(c.Args, " "))
	if f.hang {
		<-ctx.Done()
		return Result{}, ErrTimeout
	}
	switch strings.Join(c.Args[:min(2, len(c.Args))], " ") {
	case "status --json":
		if f.statusErr {
			return Result{ExitCode: 1, Stderr: []byte("failed to connect to local tailscaled; it doesn't appear to be running")}, nil
		}
		certs := "[]"
		if f.certs {
			certs = `["` + dns + `"]`
		}
		return Result{Stdout: []byte(fmt.Sprintf(`{"Version":"1.102.4","BackendState":%q,"Health":["no coordination server"],"CertDomains":%s,
			"CurrentTailnet":{"Name":"me@example.com","MagicDNSEnabled":true},"Self":{"DNSName":"%s.","UserID":7},
			"User":{"7":{"LoginName":"me@example.com"}}}`, f.backend, certs, dns))}, nil
	case "debug prefs":
		return Result{Stdout: []byte(fmt.Sprintf(`{"ControlURL":%q,"WantRunning":true}`, f.control))}, nil
	case "serve status":
		if f.serveFail {
			return Result{ExitCode: 1, Stderr: []byte("boom")}, nil
		}
		if f.serve == "" {
			return Result{Stdout: []byte("{}")}, nil
		}
		return Result{Stdout: []byte(f.serve)}, nil
	case "serve --bg":
		if f.serveFail {
			return Result{ExitCode: 1, Stderr: []byte("serve is disabled on your tailnet")}, nil
		}
		tgt := c.Args[len(c.Args)-1]
		f.serve = `{"TCP":{"443":{"HTTPS":true}},"Web":{"` + dns + `:443":{"Handlers":{"/":{"Proxy":"` + tgt + `"}}}}}`
		return Result{}, nil
	case "serve --https=443":
		f.serve = ""
		return Result{}, nil
	}
	return Result{ExitCode: 2, Stderr: []byte("unexpected: " + strings.Join(c.Args, " "))}, nil
}

func (f *fakeTS) writes() (n int) {
	for _, c := range f.calls {
		if strings.HasPrefix(c, "serve --") {
			n++
		}
	}
	return
}

func newTS(t *testing.T, f *fakeTS) Tailscale {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "tailscale")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return Tailscale{Run: f, Bin: bin, Timeout: time.Second}
}

func healthyTS() *fakeTS {
	return &fakeTS{backend: "Running", control: "https://controlplane.tailscale.com", certs: true}
}

func TestLocateUsesOnlyFixedCandidates(t *testing.T) {
	if _, err := (Tailscale{Candidates: []string{"/nonexistent/tailscale"}}).Locate(); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "tailscale")
	_ = os.WriteFile(bin, []byte("x"), 0o755)
	if got, err := (Tailscale{Candidates: []string{"/nonexistent/x", bin}}).Locate(); err != nil || got != bin {
		t.Fatalf("%q %v", got, err)
	}
	// a PATH entry is never consulted
	t.Setenv("PATH", dir)
	if _, err := (Tailscale{Candidates: []string{}}).Locate(); err == nil {
		t.Fatal("found tailscale through PATH")
	}
	if _, err := (Tailscale{Bin: "tailscale"}).Locate(); err == nil {
		t.Fatal("relative Bin accepted")
	}
}

func TestStatusAssessment(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		mod   func(*fakeTS)
		level Level
		sub   string
	}{
		{"no serve", func(f *fakeTS) {}, LevelDegraded, "not set up"},
		{"ours", func(f *fakeTS) { f.serve = oursJSON(target) }, LevelHealthy, ""},
		{"disconnected", func(f *fakeTS) { f.backend = "NeedsLogin"; f.serve = oursJSON(target) }, LevelDegraded, "not connected (NeedsLogin)"},
		{"no cert", func(f *fakeTS) { f.certs = false; f.serve = oursJSON(target) }, LevelDegraded, "HTTPS certificates"},
		{"foreign control", func(f *fakeTS) { f.control = "https://headscale.example.com"; f.serve = oursJSON(target) }, LevelDegraded, "non-standard control"},
		{"service down", func(f *fakeTS) { f.statusErr = true }, LevelUnavailable, "not running"},
		{"funnel", func(f *fakeTS) { f.serve = oursJSON(target, true) }, LevelUnavailable, "Funnel"},
		{"serve probe failing", func(f *fakeTS) { f.serveFail = true }, LevelDegraded, "could not read"},
		{"other route", func(f *fakeTS) { f.serve = oursJSON("http://127.0.0.1:9999") }, LevelDegraded, "not set up"},
	}
	for _, tc := range cases {
		f := healthyTS()
		tc.mod(f)
		lvl, detail := newTS(t, f).Status(ctx, target).Assess()
		if lvl != tc.level || !strings.Contains(detail, tc.sub) {
			t.Errorf("%s: got %s %q, want %s containing %q", tc.name, lvl, detail, tc.level, tc.sub)
		}
	}
	// not installed
	if lvl, _ := (Tailscale{Candidates: []string{}}).Status(ctx, target).Assess(); lvl != LevelUnavailable {
		t.Errorf("not installed: %s", lvl)
	}
	// a hanging CLI is cut off by the timeout and reported, not waited for
	f := healthyTS()
	f.hang = true
	ts := newTS(t, f)
	ts.Timeout = 50 * time.Millisecond
	start := time.Now()
	info := ts.Status(ctx, target)
	if lvl, _ := info.Assess(); lvl != LevelUnavailable || time.Since(start) > 2*time.Second {
		t.Errorf("hang: %s after %s", lvl, time.Since(start))
	}
}

func oursJSON(tgt string, funnel ...bool) string {
	s := `{"TCP":{"443":{"HTTPS":true}},"Web":{"` + dns + `:443":{"Handlers":{"/":{"Proxy":"` + tgt + `"}}}}`
	if len(funnel) > 0 && funnel[0] {
		s += `,"AllowFunnel":{"` + dns + `:443":true}`
	}
	return s + "}"
}

func TestStatusFields(t *testing.T) {
	info := newTS(t, healthyTS()).Status(context.Background(), target)
	if info.Login != "me@example.com" || info.DNSName != dns || !info.MagicDNS || !info.HTTPSCert || !info.ControlStandard || info.Version != "1.102.4" || len(info.Warnings) != 1 {
		t.Fatalf("%+v", info)
	}
}

func TestEnsureServeIsIdempotentAndNeverFunnel(t *testing.T) {
	ctx := context.Background()
	f := healthyTS()
	ts := newTS(t, f)
	changed, err := ts.EnsureServe(ctx, target)
	if err != nil || !changed {
		t.Fatalf("first: %v %v", changed, err)
	}
	var serveCmd string
	for _, c := range f.calls {
		if strings.HasPrefix(c, "serve --bg") {
			serveCmd = c
		}
	}
	if serveCmd != "serve --bg --https=443 --yes "+target {
		t.Fatalf("command = %q", serveCmd)
	}
	for _, c := range f.calls {
		if strings.Contains(c, "funnel") {
			t.Fatalf("Vector ran a funnel command: %q", c)
		}
	}
	for i := 0; i < 3; i++ {
		if changed, err := ts.EnsureServe(ctx, target); err != nil || changed {
			t.Fatalf("repeat: %v %v", changed, err)
		}
	}
	if f.writes() != 1 {
		t.Fatalf("serve was written %d times", f.writes())
	}
}

func TestEnsureServeRefusals(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name string
		mod  func(*fakeTS)
		want string
		is   error
	}{
		{"foreign root", func(f *fakeTS) { f.serve = oursJSON("http://127.0.0.1:3000") }, "another service", ErrServeConflict},
		{"funnel on", func(f *fakeTS) { f.serve = oursJSON(target, true) }, "funnel is enabled", nil},
		{"disconnected", func(f *fakeTS) { f.backend = "Stopped" }, "not connected", nil},
		{"service down", func(f *fakeTS) { f.statusErr = true }, "not running", nil},
		{"foreign control", func(f *fakeTS) { f.control = "https://hs.example.org" }, "non-standard", nil},
		{"cli failure", func(f *fakeTS) {}, "", nil},
	} {
		f := healthyTS()
		tc.mod(f)
		ts := newTS(t, f)
		if tc.name == "cli failure" {
			f.serveFail = false
			g := &failServe{fakeTS: f}
			ts.Run = g
		}
		changed, err := ts.EnsureServe(ctx, target)
		if err == nil || changed || (tc.want != "" && !strings.Contains(err.Error(), tc.want)) || (tc.is != nil && !errors.Is(err, tc.is)) {
			t.Errorf("%s: %v changed=%v", tc.name, err, changed)
		}
		if tc.name != "cli failure" && f.writes() != 0 {
			t.Errorf("%s: changed Serve despite refusing: %v", tc.name, f.calls)
		}
	}
	// the foreign route is untouched
	f := healthyTS()
	f.serve = oursJSON("http://127.0.0.1:3000")
	before := f.serve
	_, _ = newTS(t, f).EnsureServe(ctx, target)
	if f.serve != before {
		t.Fatal("a foreign serve route was modified")
	}
}

type failServe struct{ *fakeTS }

func (f *failServe) Run(ctx context.Context, c Cmd) (Result, error) {
	if len(c.Args) > 1 && c.Args[0] == "serve" && c.Args[1] == "--bg" {
		return Result{ExitCode: 1, Stderr: []byte("Serve is not enabled on your tailnet.")}, nil
	}
	return f.fakeTS.Run(ctx, c)
}

func TestEnsureServeVerifiesTheResult(t *testing.T) {
	// the CLI says success but the configuration is not in place
	f := healthyTS()
	ts := newTS(t, f)
	ts.Run = &noopServe{f}
	if _, err := ts.EnsureServe(context.Background(), target); err == nil || !strings.Contains(err.Error(), "not in place") {
		t.Fatalf("%v", err)
	}
}

type noopServe struct{ *fakeTS }

func (n *noopServe) Run(ctx context.Context, c Cmd) (Result, error) {
	if len(c.Args) > 1 && c.Args[0] == "serve" && c.Args[1] == "--bg" {
		return Result{}, nil
	}
	return n.fakeTS.Run(ctx, c)
}

func TestRemoveServeOnlyRemovesOurRoute(t *testing.T) {
	ctx := context.Background()
	f := healthyTS()
	f.serve = oursJSON(target)
	if gone, err := newTS(t, f).RemoveServe(ctx, target); err != nil || !gone || f.serve != "" {
		t.Fatalf("remove ours: %v %v %q", gone, err, f.serve)
	}
	if gone, err := newTS(t, f).RemoveServe(ctx, target); err != nil || gone {
		t.Fatalf("remove again: %v %v", gone, err)
	}
	f = healthyTS()
	f.serve = oursJSON("http://127.0.0.1:3000")
	before := f.serve
	if gone, err := newTS(t, f).RemoveServe(ctx, target); err != nil || gone || f.serve != before || f.writes() != 0 {
		t.Fatalf("foreign: %v %v", gone, err)
	}
	// Tailscale being absent is not an error for uninstall
	if gone, err := (Tailscale{Candidates: []string{}}).RemoveServe(ctx, target); err != nil || gone {
		t.Fatalf("absent: %v %v", gone, err)
	}
}

func TestValidateTarget(t *testing.T) {
	for _, ok := range []string{"http://127.0.0.1:7317", "http://[::1]:7317", "http://127.0.0.1:7317/"} {
		if err := ValidateTarget(ok); err != nil {
			t.Errorf("%q: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "https://127.0.0.1:7317", "http://0.0.0.0:7317", "http://192.168.1.2:7317", "http://example.com:80", "http://127.0.0.1", "http://127.0.0.1:7317/x", "http://127.0.0.1:7317?a=b", "http://u:p@127.0.0.1:7317", "file:///etc/passwd", "unix:/tmp/s", "7317", "http://localhost:7317"} {
		if err := ValidateTarget(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestIsStandardControl(t *testing.T) {
	for u, want := range map[string]bool{
		"https://controlplane.tailscale.com": true, "https://controlplane.tailscale.com/": true, "https://login.tailscale.com": true, "https://CONTROLPLANE.tailscale.com:443": true,
		"http://controlplane.tailscale.com": false, "https://controlplane.tailscale.com.evil.example": false, "https://evil.example/controlplane.tailscale.com": false,
		"https://headscale.example.com": false, "": false, "controlplane.tailscale.com": false, "https://controlplane.tailscale.com:8443": false,
	} {
		if got := IsStandardControl(u); got != want {
			t.Errorf("IsStandardControl(%q) = %v", u, got)
		}
	}
}

func TestParseServeAndRoot(t *testing.T) {
	c, err := ParseServe([]byte(oursJSON("http://localhost:7317")))
	if err != nil {
		t.Fatal(err)
	}
	if ours, _ := c.Root(dns, target); !ours { // localhost normalises to 127.0.0.1
		t.Fatal("localhost proxy not recognised")
	}
	if ours, other := c.Root("other.ts.net", target); ours || other != "" {
		t.Fatalf("other host: %v %q", ours, other)
	}
	c, _ = ParseServe([]byte(`{"TCP":{"443":{"HTTPS":true}},"Web":{"` + dns + `:443":{"Handlers":{"/":{"Path":"/Users/x/public"}}}}}`))
	if ours, other := c.Root(dns, target); ours || other != "a directory" {
		t.Fatalf("%v %q", ours, other)
	}
	c, _ = ParseServe([]byte(`{"Web":{"` + dns + `:443":{"Handlers":{"/api":{"Proxy":"` + target + `"}}}}}`))
	if ours, _ := c.Root(dns, target); ours {
		t.Fatal("a sub-path is not the root route")
	}
	if c, err := ParseServe(nil); err != nil || c.Any() {
		t.Fatalf("empty: %v", err)
	}
	if _, err := ParseServe([]byte("not json")); err == nil {
		t.Fatal("garbage accepted")
	}
}

func TestProbeCaches(t *testing.T) {
	f := healthyTS()
	now := time.Unix(100, 0)
	p := &Probe{T: newTS(t, f), Target: func() string { return target }, TTL: 10 * time.Second, Now: func() time.Time { return now }}
	for i := 0; i < 5; i++ {
		p.Info(context.Background())
	}
	n := len(f.calls)
	if n != 3 { // status, prefs, serve once
		t.Fatalf("calls = %d, want 3: %v", n, f.calls)
	}
	now = now.Add(11 * time.Second)
	p.Info(context.Background())
	if len(f.calls) != 6 {
		t.Fatalf("after expiry: %d calls", len(f.calls))
	}
}
