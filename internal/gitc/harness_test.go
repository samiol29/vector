package gitc_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/gitc"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

var bg = context.Background()

// ---------------------------------------------------------------- real git in temp repositories

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir()) // macOS: /var → /private/var; git reports the real path
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func git(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "protocol.file.allow=always", "-c", "init.defaultBranch=main", "-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_AUTHOR_DATE=2026-01-01T00:00:00Z", "GIT_COMMITTER_DATE=2026-01-01T00:00:00Z")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func write(t *testing.T, dir, name, content string) {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

// newRepo makes a repository with one commit containing a.txt and b.txt.
func newRepo(t *testing.T) string {
	t.Helper()
	d := realDir(t)
	git(t, d, "init", "-q")
	write(t, d, "a.txt", "a\n")
	write(t, d, "b.txt", "b\n")
	git(t, d, "add", ".")
	git(t, d, "commit", "-q", "-m", "first")
	return d
}

// ---------------------------------------------------------------- recording runner

type recRunner struct {
	inner gitc.Runner
	mu    sync.Mutex
	ops   []gitc.Op
}

func (r *recRunner) Run(ctx context.Context, op gitc.Op) ([]byte, error) {
	r.mu.Lock()
	r.ops = append(r.ops, op)
	r.mu.Unlock()
	return r.inner.Run(ctx, op)
}

func (r *recRunner) recorded() []gitc.Op {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]gitc.Op(nil), r.ops...)
}

func (r *recRunner) count(bin, sub string) (n int) {
	for _, o := range r.recorded() {
		if o.Bin() == bin && strings.Contains(strings.Join(o.Args(), " "), sub) {
			n++
		}
	}
	return
}

// ---------------------------------------------------------------- fake clock

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	c       *fakeClock
	at      time.Time
	f       func()
	stopped bool
	fired   bool
}

func (t *fakeTimer) Stop() bool {
	t.c.mu.Lock()
	defer t.c.mu.Unlock()
	was := !t.stopped && !t.fired
	t.stopped = true
	return was
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *fakeClock) AfterFunc(d time.Duration, f func()) gitc.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{c: c, at: c.now.Add(d), f: f}
	c.timers = append(c.timers, t)
	return t
}

func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	var due []*fakeTimer
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			due = append(due, t)
		}
	}
	c.mu.Unlock()
	for _, t := range due {
		t.f()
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
func (p *pub) count(typ string) (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.ev {
		if e.Type == typ {
			n++
		}
	}
	return
}

// ---------------------------------------------------------------- environment

type env struct {
	t   *testing.T
	st  *store.Store
	clk *fakeClock
	pub *pub
	c   *gitc.Collector
}

func newEnv(t *testing.T, r gitc.Runner, mod ...func(*gitc.Config)) *env {
	t.Helper()
	st, err := store.Open(bg, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, clk: &fakeClock{now: time.Now().Truncate(time.Millisecond)}, pub: &pub{}}
	cfg := gitc.Config{Store: st, Runner: r, Clock: e.clk, Publisher: e.pub}
	for _, m := range mod {
		m(&cfg)
	}
	e.c = gitc.New(cfg)
	t.Cleanup(func() { e.c.Close(); _ = st.Close() })
	return e
}

// register resolves cwd and stores the project and repository the way a session would.
func (e *env) register(cwd string) (store.Repository, store.Project) {
	e.t.Helper()
	rp, ok := e.c.Resolve(bg, cwd)
	if !ok || rp.Repo == nil {
		e.t.Fatalf("%s did not resolve to a repository: %+v", cwd, rp)
	}
	var repo store.Repository
	var proj store.Project
	now := e.clk.Now().UnixMilli()
	err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		r := *rp.Repo
		r.ID = "REPO-" + filepath.Base(rp.Path)
		var err error
		if repo, err = store.Repositories.Upsert(ctx, tx, r); err != nil {
			return err
		}
		rid := repo.ID
		proj, err = store.Projects.Upsert(ctx, tx, store.Project{ID: "PROJ-" + filepath.Base(rp.Path), Name: rp.Name, Path: rp.Path, RepositoryID: &rid, ApprovalPolicy: contract.ApprovalPolicyRemoteAllowed, CreatedAt: now, UpdatedAt: now})
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return repo, proj
}

func (e *env) state(repoID string) store.GitState {
	e.t.Helper()
	g, err := store.GitStates.ByRepository(bg, e.st.Read(), repoID)
	if err != nil {
		e.t.Fatal(err)
	}
	return g
}

func (e *env) collect(repoID string) store.GitState {
	e.t.Helper()
	if err := e.c.CollectNow(bg, repoID); err != nil {
		e.t.Fatal(err)
	}
	return e.state(repoID)
}

func (e *env) session(id string, status contract.SessionStatus, projectID string) {
	e.t.Helper()
	now := e.clk.Now().UnixMilli()
	s := store.Session{ID: id, ClaudeSessionID: "c-" + id, Status: status, ProjectID: &projectID, StartedAt: now, LastEventAt: now, DiscoveredVia: "hook"}
	if status == contract.SessionStatusEnded {
		s.EndedAt = &now
	}
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error { return store.Sessions.Insert(ctx, tx, s) }); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) setPRTracking(projectID string, on bool) {
	e.t.Helper()
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		return store.Projects.UpdateSettings(ctx, tx, projectID, store.ProjectSettings{PRTracking: &on}, e.clk.Now().UnixMilli())
	}); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) quiesce() {
	e.t.Helper()
	ctx, cancel := context.WithTimeout(bg, 10*time.Second)
	defer cancel()
	if err := e.c.Quiesce(ctx); err != nil {
		e.t.Fatal(err)
	}
}

var _ = sessions.PathResolver{}

type txT = *sql.Tx

func gitErr(dir string, args ...string) error {
	cmd := exec.Command("git", append([]string{"-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null", "GIT_EDITOR=true")
	_, err := cmd.CombinedOutput()
	return err
}

// registerRaw stores a repository row for root without running git (git may be unavailable).
func (e *env) registerRaw(root string) (string, store.Project) {
	e.t.Helper()
	id := "RAW-" + filepath.Base(root)
	now := e.clk.Now().UnixMilli()
	var proj store.Project
	err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		if _, err := store.Repositories.Upsert(ctx, tx, store.Repository{ID: id, RootPath: root, FirstSeenAt: now, LastSeenAt: now}); err != nil {
			return err
		}
		rid := id
		var err error
		proj, err = store.Projects.Upsert(ctx, tx, store.Project{ID: "P-" + id, Name: "raw", Path: root, RepositoryID: &rid, ApprovalPolicy: contract.ApprovalPolicyRemoteAllowed, CreatedAt: now, UpdatedAt: now})
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return id, proj
}

func (e *env) stateErr(repoID string) (store.GitState, error) {
	return store.GitStates.ByRepository(bg, e.st.Read(), repoID)
}

func jsonUnmarshal(s string, v any) error { return json.Unmarshal([]byte(s), v) }
