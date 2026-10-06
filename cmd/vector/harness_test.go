package main

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/daemon"
	"github.com/samiol29/vector/internal/platform/darwin"
	"github.com/samiol29/vector/internal/store"
)

const (
	tsDNS   = "mac.tail1234.ts.net"
	tsLogin = "me@example.com"
)

// sys is the fake machine the CLI runs on: launchd, the Keychain and Tailscale answer from memory, and "launchctl
// bootstrap" really starts a daemon in this process, so install and uninstall are exercised end to end.
type sys struct {
	t    *testing.T
	data string
	mem  *auth.MemSecrets

	mu     sync.Mutex
	calls  []string
	loaded bool
	d      *daemon.Daemon
	cancel context.CancelFunc
	done   chan error

	kc map[string]string // security: service/account -> text

	// tailscale
	tsBackend string
	tsControl string
	tsCerts   bool
	tsDown    bool
	tsServe   string
	tsFunnel  bool
}

func (s *sys) env(k string) string {
	switch k {
	case "VECTOR_HOME":
		return s.data
	}
	return ""
}

func (s *sys) record(c darwin.Cmd) {
	s.mu.Lock()
	s.calls = append(s.calls, filepath.Base(c.Path)+" "+strings.Join(c.Args, " "))
	s.mu.Unlock()
}

func (s *sys) count(prefix string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		if strings.HasPrefix(c, prefix) {
			n++
		}
	}
	return n
}

func (s *sys) Run(_ context.Context, c darwin.Cmd) (darwin.Result, error) {
	s.record(c)
	switch filepath.Base(c.Path) {
	case "launchctl":
		return s.launchctl(c)
	case "security":
		return s.security(c)
	case "tailscale":
		return s.tailscale(c)
	}
	s.t.Fatalf("the CLI ran an unexpected program: %s", c.Path)
	return darwin.Result{}, nil
}

func (s *sys) startDaemon() {
	d, err := daemon.New(daemon.Options{Env: s.env, Version: "test", Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Secrets: s.mem,
		LoginEnv: []string{"PATH=/usr/bin:/bin"}, ClaudeSettings: filepath.Join(s.data, "no-claude-settings.json"), ClaudeProjects: filepath.Join(s.data, "no-projects")})
	if err != nil {
		s.t.Errorf("fake launchd could not start the daemon: %v", err)
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- d.Run(ctx) }()
	s.d, s.cancel, s.done = d, cancel, done
}

func (s *sys) stopDaemon() {
	if s.cancel == nil {
		return
	}
	s.cancel()
	<-s.done
	s.d, s.cancel, s.done = nil, nil, nil
}

func (s *sys) launchctl(c darwin.Cmd) (darwin.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch c.Args[0] {
	case "print":
		if !s.loaded {
			return darwin.Result{ExitCode: 113, Stderr: []byte("Could not find service \"dev.vector.daemon\" in domain for user gui: 501\n")}, nil
		}
		return darwin.Result{Stdout: []byte("gui/501/dev.vector.daemon = {\n\tstate = running\n\tpid = " + fmt.Sprint(os.Getpid()) + "\n}\n")}, nil
	case "bootstrap":
		if s.loaded {
			return darwin.Result{ExitCode: 5, Stderr: []byte("Bootstrap failed: 5: Input/output error\n")}, nil
		}
		if b, err := os.ReadFile(c.Args[2]); err != nil || !strings.Contains(string(b), "<string>dev.vector.daemon</string>") {
			return darwin.Result{ExitCode: 5, Stderr: []byte("not a LaunchAgent")}, nil
		}
		s.loaded = true
		s.startDaemon()
	case "bootout":
		s.loaded = false
		s.mu.Unlock()
		s.stopDaemon()
		s.mu.Lock()
	case "kickstart":
		s.mu.Unlock()
		s.stopDaemon()
		s.mu.Lock()
		s.startDaemon()
	}
	return darwin.Result{}, nil
}

func (s *sys) security(c darwin.Cmd) (darwin.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.kc == nil {
		s.kc = map[string]string{}
	}
	flag := func(args []string, name string) string {
		for i, a := range args {
			if a == name && i+1 < len(args) {
				return args[i+1]
			}
		}
		return ""
	}
	switch c.Args[0] {
	case "-i":
		f := strings.Fields(string(c.Stdin))
		s.kc[flag(f, "-s")+"/"+flag(f, "-a")] = flag(f, "-w")
	case "find-generic-password":
		v, ok := s.kc[flag(c.Args, "-s")+"/"+flag(c.Args, "-a")]
		if !ok {
			return darwin.Result{ExitCode: 44}, nil
		}
		if _, err := hex.DecodeString(v); err != nil {
			s.t.Errorf("the Keychain holds a non-hex secret %q", v)
		}
		return darwin.Result{Stdout: []byte(v + "\n")}, nil
	case "delete-generic-password":
		k := flag(c.Args, "-s") + "/" + flag(c.Args, "-a")
		if _, ok := s.kc[k]; !ok {
			return darwin.Result{ExitCode: 44}, nil
		}
		delete(s.kc, k)
	}
	return darwin.Result{}, nil
}

func (s *sys) tailscale(c darwin.Cmd) (darwin.Result, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := strings.Join(c.Args, " ")
	switch {
	case a == "status --json":
		if s.tsDown {
			return darwin.Result{ExitCode: 1, Stderr: []byte("failed to connect to local tailscaled")}, nil
		}
		certs := "[]"
		if s.tsCerts {
			certs = `["` + tsDNS + `"]`
		}
		return darwin.Result{Stdout: []byte(fmt.Sprintf(`{"Version":"1.102.4","BackendState":%q,"CertDomains":%s,"CurrentTailnet":{"Name":%q,"MagicDNSEnabled":true},
			"Self":{"DNSName":"%s.","UserID":7},"User":{"7":{"LoginName":%q}}}`, s.tsBackend, certs, tsLogin, tsDNS, tsLogin))}, nil
	case a == "debug prefs":
		return darwin.Result{Stdout: []byte(fmt.Sprintf(`{"ControlURL":%q}`, s.tsControl))}, nil
	case a == "serve status --json":
		if s.tsServe == "" {
			return darwin.Result{Stdout: []byte("{}")}, nil
		}
		out := s.tsServe
		if s.tsFunnel {
			out = strings.TrimSuffix(out, "}") + `,"AllowFunnel":{"` + tsDNS + `:443":true}}`
		}
		return darwin.Result{Stdout: []byte(out)}, nil
	case strings.HasPrefix(a, "serve --bg --https=443 --yes "):
		tgt := c.Args[len(c.Args)-1]
		s.tsServe = `{"TCP":{"443":{"HTTPS":true}},"Web":{"` + tsDNS + `:443":{"Handlers":{"/":{"Proxy":"` + tgt + `"}}}}}`
	case a == "serve --https=443 off":
		s.tsServe = ""
	default:
		s.t.Errorf("unexpected tailscale call: %s", a)
		return darwin.Result{ExitCode: 2}, nil
	}
	return darwin.Result{}, nil
}

// rig is one test installation: a home directory, a data directory, a fake machine and an app wired to them.
type rig struct {
	t        *testing.T
	home     string
	data     string
	bin      string
	sys      *sys
	app      *app
	out, err *bytes.Buffer
	port     int
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func newRig(t *testing.T) *rig {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "vc")
	if err != nil {
		t.Fatal(err)
	}
	d, _ = filepath.EvalSymlinks(d)
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	r := &rig{t: t, home: filepath.Join(d, "home"), data: filepath.Join(d, "data"), port: freePort(t), out: &bytes.Buffer{}, err: &bytes.Buffer{}}
	for _, p := range []string{r.home, filepath.Join(d, "bin"), filepath.Join(d, "tsbin")} {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	r.bin = filepath.Join(d, "bin", "vector")
	if err := os.WriteFile(r.bin, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	tsBin := filepath.Join(d, "tsbin", "tailscale")
	_ = os.WriteFile(tsBin, []byte("#!/bin/sh\n"), 0o755)
	r.sys = &sys{t: t, data: r.data, mem: &auth.MemSecrets{}, tsBackend: "Running", tsControl: "https://controlplane.tailscale.com", tsCerts: true}
	t.Cleanup(func() { r.sys.mu.Lock(); l := r.sys.loaded; r.sys.mu.Unlock(); _ = l; r.sys.stopDaemon() })
	r.app = &app{out: r.out, err: r.err, in: strings.NewReader(""), env: r.sys.env, run: r.sys, userHome: r.home, now: time.Now,
		exe: func() (string, error) { return r.bin, nil }, settle: 20 * time.Second, stop: 20 * time.Second, tsBin: tsBin,
		secrets: func(config.Paths) auth.SecretStore { return r.sys.mem }}
	r.app.sigCtx = func() (context.Context, context.CancelFunc) { return context.WithCancel(context.Background()) }
	return r
}

// writeConfig writes config.toml with a free port; extra is appended verbatim.
func (r *rig) writeConfig(extra string) {
	r.t.Helper()
	if err := os.MkdirAll(r.data, 0o700); err != nil {
		r.t.Fatal(err)
	}
	body := fmt.Sprintf("owner_login = %q\nlisten = \"127.0.0.1:%d\"\n%s", tsLogin, r.port, extra)
	if err := os.WriteFile(filepath.Join(r.data, "config.toml"), []byte(body), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) target() string { return fmt.Sprintf("http://127.0.0.1:%d", r.port) }

// do runs one command and returns its exit code with output captured (and reset for the next call).
func (r *rig) do(f func(*app, []string) int, args ...string) (int, string, string) {
	r.t.Helper()
	r.out.Reset()
	r.err.Reset()
	code := f(r.app, args)
	return code, r.out.String(), r.err.String()
}

func (r *rig) install(args ...string) (int, string, string) {
	return r.do((*app).cmdInstall, append([]string{"--binary", r.bin}, args...)...)
}

func (r *rig) settingsPath() string { return filepath.Join(r.home, ".claude", "settings.json") }

func mustContain(t *testing.T, what, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			t.Errorf("%s lacks %q:\n%s", what, sub, s)
		}
	}
}

func mustNotContain(t *testing.T, what, s string, subs ...string) {
	t.Helper()
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			t.Errorf("%s must not contain %q:\n%s", what, sub, s)
		}
	}
}

func authFileSecrets(dir string) auth.FileSecrets { return auth.FileSecrets{Dir: dir} }

// openAdmin opens the rig's database for writing, the way an admin command does.
func openAdmin(t *testing.T, r *rig) (*store.Store, *auth.Service, int) {
	t.Helper()
	p, err := r.app.paths()
	if err != nil {
		t.Fatal(err)
	}
	st, err := r.app.openRW(context.Background(), p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return st, auth.New(st, r.sys.mem, nil), 0
}

func insertDevice(t *testing.T, st *store.Store, id, ref string) {
	t.Helper()
	err := st.Write(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
		return store.Devices.Insert(ctx, tx, store.Device{ID: id, Name: "iPhone " + id, Platform: "ios", ScopesJSON: `["observe","approve"]`, PushKeyRef: ref, PairedAt: time.Now().UnixMilli()})
	})
	if err != nil {
		t.Fatal(err)
	}
}
