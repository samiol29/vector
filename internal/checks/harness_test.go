package checks_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

var bg = context.Background()

type txT = *sql.Tx

// ---------------------------------------------------------------- fake clock

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c       *fakeClock
	ch      chan time.Time
	at      time.Time
	stopped bool
	fired   bool
}

func (t *fakeTimer) C() <-chan time.Time { return t.ch }
func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.stopped && !t.fired
	t.stopped = true
	return was
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }
func (c *fakeClock) NewTimer(d time.Duration) checks.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, ch: make(chan time.Time, 1), at: c.now.Add(d)}
	c.timers = append(c.timers, t)
	return t
}
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			t.ch <- c.now
		}
	}
}
func (c *fakeClock) armed() (n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			n++
		}
	}
	return
}

type pub struct {
	mu sync.Mutex
	ev []contract.EventEnvelope
}

func (p *pub) Publish(e contract.EventEnvelope) { p.mu.Lock(); p.ev = append(p.ev, e); p.mu.Unlock() }
func (p *pub) of(typ string) (out []contract.EventEnvelope) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.ev {
		if e.Type == typ {
			out = append(out, e)
		}
	}
	return
}

type notif struct {
	mu   sync.Mutex
	runs []store.CheckRun
}

func (n *notif) CheckFailed(_ context.Context, _ checks.Definition, r store.CheckRun) {
	n.mu.Lock()
	n.runs = append(n.runs, r)
	n.mu.Unlock()
}
func (n *notif) count() int { n.mu.Lock(); defer n.mu.Unlock(); return len(n.runs) }

// ---------------------------------------------------------------- environment

type env struct {
	t    *testing.T
	st   *store.Store
	clk  *fakeClock
	pub  *pub
	n    *notif
	r    *checks.Runner
	bin  string // directory for test scripts (also on the login PATH)
	proj string // a project directory
}

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func newEnv(t *testing.T, mod ...func(*checks.Config)) *env {
	t.Helper()
	st, err := store.Open(bg, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, clk: &fakeClock{now: time.Now().Truncate(time.Millisecond)}, pub: &pub{}, n: &notif{}, bin: realDir(t), proj: realDir(t)}
	cfg := checks.Config{Store: st, Clock: e.clk, Publisher: e.pub, Notifier: e.n, KillGrace: 2 * time.Second,
		Env: []string{"PATH=" + e.bin + ":/usr/bin:/bin", "HOME=/nonexistent-home", "LOGIN_ONLY=from-login-shell"}}
	for _, m := range mod {
		m(&cfg)
	}
	e.r = checks.New(cfg)
	t.Cleanup(func() { e.r.Close(); _ = st.Close() })
	return e
}

// script writes an executable shell script (the shebang is the script's business; argv[0] is its path).
func (e *env) script(name, body string) string {
	e.t.Helper()
	p := filepath.Join(e.bin, name)
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		e.t.Fatal(err)
	}
	return p
}

func ptr[T any](v T) *T { return &v }

func (e *env) load(cs ...checks.CheckConfig) {
	e.t.Helper()
	if err := e.r.Reload(bg, []checks.ProjectConfig{{Path: e.proj, Name: "MIL", Checks: cs}}); err != nil {
		e.t.Fatal(err)
	}
}

func chk(name string, timeout int, argv ...string) checks.CheckConfig {
	return checks.CheckConfig{Name: name, Kind: "test", Argv: argv, TimeoutS: timeout}
}

func (e *env) run(id string) string {
	e.t.Helper()
	rid, err := e.r.Run(bg, id, contract.CheckTriggerPhone)
	if err != nil {
		e.t.Fatal(err)
	}
	return rid
}

func (e *env) row(id string) store.CheckRun {
	e.t.Helper()
	r, err := store.CheckRuns.Get(bg, e.st.Read(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) waitState(id string, states ...contract.CheckState) store.CheckRun {
	e.t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		r, err := store.CheckRuns.Get(bg, e.st.Read(), id)
		if err == nil {
			for _, s := range states {
				if r.State == s {
					return r
				}
			}
		}
		if time.Now().After(deadline) {
			e.t.Fatalf("run %s did not reach %v (now %v)", id, states, r.State)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func tail(r store.CheckRun) string {
	if r.OutputTail == nil {
		return ""
	}
	return *r.OutputTail
}

// waitFile waits for a script to signal it is running.
func waitFile(t *testing.T, p string) string {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
			return strings.TrimSpace(string(b))
		}
		if time.Now().After(deadline) {
			t.Fatalf("%s never appeared", p)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

func waitDead(t *testing.T, pid int) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for alive(pid) {
		// a zombie that nobody reaps still answers kill(0); the child of a killed group is reparented to init and reaped
		if time.Now().After(deadline) {
			t.Fatalf("process %d survived", pid)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n, err := strconv.Atoi(s)
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func (e *env) count(q string, args ...any) (n int) {
	e.t.Helper()
	if err := e.st.Read().QueryRowContext(bg, q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return
}

type ctxT = context.Context
