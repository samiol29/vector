package gitc_test

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/gitc"
)

const oid = "0123456789abcdef0123456789abcdef01234567"

// fakeGit answers every git op with a clean repository and can block status per root.
type fakeGit struct {
	mu       sync.Mutex
	status   map[string]int // root → number of status runs
	gate     map[string]chan struct{}
	entered  map[string]chan struct{}
	inflight atomic.Int32
	peak     atomic.Int32
}

func newFakeGit() *fakeGit {
	return &fakeGit{status: map[string]int{}, gate: map[string]chan struct{}{}, entered: map[string]chan struct{}{}}
}

func (f *fakeGit) block(root string) (entered chan struct{}, release func()) {
	f.mu.Lock()
	defer f.mu.Unlock()
	g, en := make(chan struct{}), make(chan struct{}, 16)
	f.gate[root], f.entered[root] = g, en
	return en, func() { close(g) }
}

func (f *fakeGit) runs(root string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.status[root] }

func (f *fakeGit) Run(ctx context.Context, op gitc.Op) ([]byte, error) {
	a := strings.Join(op.Args(), " ")
	switch {
	case strings.Contains(a, "--absolute-git-dir"):
		return []byte(op.Dir() + "/.git\n"), nil
	case strings.Contains(a, " status "):
		f.mu.Lock()
		f.status[op.Dir()]++
		g, en := f.gate[op.Dir()], f.entered[op.Dir()]
		f.mu.Unlock()
		n := f.inflight.Add(1)
		defer f.inflight.Add(-1)
		for {
			p := f.peak.Load()
			if n <= p || f.peak.CompareAndSwap(p, n) {
				break
			}
		}
		if g != nil {
			en <- struct{}{}
			select {
			case <-g:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		return []byte("# branch.oid " + oid + "\x00# branch.head main\x00"), nil
	case strings.Contains(a, " log "):
		return []byte(oid + "\x00subject\x001767225600\n"), nil
	}
	return nil, &gitc.ExitError{Code: 1}
}

func wait(t *testing.T, cond func() bool, what string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRapidTriggersCoalesceIntoOneCollection(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg)
	root := realDir(t)
	id, _ := e.registerRaw(root)
	for i := 0; i < 50; i++ {
		if err := e.c.Refresh(bg, id, gitc.ReasonTool); err != nil {
			t.Fatal(err)
		}
	}
	if fg.runs(root) != 0 || e.clk.armed() != 1 || e.c.Pending() != 1 {
		t.Fatalf("one debounce timer, nothing run yet: runs=%d armed=%d", fg.runs(root), e.clk.armed())
	}
	e.clk.Advance(1900 * time.Millisecond)
	if fg.runs(root) != 0 {
		t.Fatal("collected before the 2 s debounce elapsed")
	}
	e.clk.Advance(100 * time.Millisecond)
	e.quiesce()
	if fg.runs(root) != 1 {
		t.Fatalf("50 triggers must collect once, got %d", fg.runs(root))
	}
	if e.state(id).Error != nil {
		t.Fatal("state")
	}
}

func TestTriggerDuringACollectionRerunsOnceAfterTheDebounce(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg)
	root := realDir(t)
	id, _ := e.registerRaw(root)
	entered, release := fg.block(root)
	_ = e.c.Refresh(bg, id, gitc.ReasonManual)
	<-entered // the first collection is running and blocked
	for i := 0; i < 20; i++ {
		_ = e.c.Refresh(bg, id, gitc.ReasonTool)
		_ = e.c.Refresh(bg, id, gitc.ReasonManual)
	}
	if fg.runs(root) != 1 {
		t.Fatalf("a repository never has two collections at once: %d", fg.runs(root))
	}
	release()
	e.quiesce()
	if e.clk.armed() != 1 {
		t.Fatalf("the dirty repository must be rescheduled behind the debounce: armed=%d", e.clk.armed())
	}
	if fg.runs(root) != 1 {
		t.Fatal("rerun must wait for the debounce")
	}
	e.clk.Advance(2 * time.Second)
	e.quiesce()
	if fg.runs(root) != 2 {
		t.Fatalf("exactly one catch-up run, got %d", fg.runs(root))
	}
	if fg.peak.Load() != 1 {
		t.Fatalf("peak concurrency %d", fg.peak.Load())
	}
}

func TestImmediateTriggerOverridesAPendingDebounce(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg)
	root := realDir(t)
	id, _ := e.registerRaw(root)
	_ = e.c.Refresh(bg, id, gitc.ReasonTool)
	_ = e.c.Refresh(bg, id, gitc.ReasonManual)
	e.quiesce()
	wait(t, func() bool { return fg.runs(root) == 1 }, "the immediate collection")
	e.clk.Advance(5 * time.Second)
	e.quiesce()
	if fg.runs(root) != 1 {
		t.Fatalf("the superseded timer must not fire a second run: %d", fg.runs(root))
	}
}

func TestDifferentRepositoriesProgressIndependently(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg)
	slow, fast := realDir(t), realDir(t)
	slowID, _ := e.registerRaw(slow)
	fastID, _ := e.registerRaw(fast)
	entered, release := fg.block(slow)
	_ = e.c.Refresh(bg, slowID, gitc.ReasonManual)
	<-entered
	_ = e.c.Refresh(bg, fastID, gitc.ReasonManual)
	wait(t, func() bool { return fg.runs(fast) == 1 }, "the other repository to finish while one is blocked")
	if _, err := e.stateErr(fastID); err != nil {
		wait(t, func() bool { _, err := e.stateErr(fastID); return err == nil }, "state write")
	}
	release()
	e.quiesce()
}

func TestParallelismIsBounded(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg, func(c *gitc.Config) { c.MaxParallel = 2 })
	var roots []string
	var releases []func()
	for i := 0; i < 5; i++ {
		r := realDir(t)
		id, _ := e.registerRaw(r)
		roots = append(roots, r)
		_, rel := fg.block(r)
		releases = append(releases, rel)
		_ = e.c.Refresh(bg, id, gitc.ReasonManual)
	}
	wait(t, func() bool { return fg.inflight.Load() == 2 }, "two collections to start")
	time.Sleep(20 * time.Millisecond)
	if fg.inflight.Load() > 2 {
		t.Fatalf("%d concurrent git processes with MaxParallel=2", fg.inflight.Load())
	}
	for _, r := range releases {
		r()
	}
	e.quiesce()
	for _, r := range roots {
		if fg.runs(r) != 1 {
			t.Fatalf("%s ran %d times", r, fg.runs(r))
		}
	}
	if fg.peak.Load() > 2 {
		t.Fatalf("peak %d", fg.peak.Load())
	}
}

func TestStaleResultIsNeverPresentedAsCurrent(t *testing.T) {
	// the state written by a run is serialised per repository, and a trigger during a run forces a later run, so the
	// final stored state always comes from a collection that started after the last trigger
	fg := newFakeGit()
	e := newEnv(t, fg)
	root := realDir(t)
	id, _ := e.registerRaw(root)
	entered, release := fg.block(root)
	_ = e.c.Refresh(bg, id, gitc.ReasonManual)
	<-entered
	first := e.clk.Now()
	e.clk.Advance(3 * time.Second)
	_ = e.c.Refresh(bg, id, gitc.ReasonTool) // newer than the running collection
	release()
	e.quiesce()
	e.clk.Advance(2 * time.Second)
	e.quiesce()
	g := e.state(id)
	if g.CollectedAt <= first.UnixMilli() {
		t.Fatalf("stored state is older than the newest trigger: %d <= %d", g.CollectedAt, first.UnixMilli())
	}
}

func TestRefreshRejectsUnknownReasonsAndRepositories(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg)
	root := realDir(t)
	id, _ := e.registerRaw(root)
	for _, bad := range []string{"", "git status; rm -rf /", "$(touch x)", "TOOL", "--exec=sh"} {
		if err := e.c.Refresh(bg, id, bad); !errors.Is(err, gitc.ErrBadReason) {
			t.Errorf("reason %q: %v", bad, err)
		}
	}
	for _, bad := range []string{"", "nope", "/etc", "../../x", id + "x"} {
		if err := e.c.Refresh(bg, bad, gitc.ReasonManual); !errors.Is(err, gitc.ErrUnknownRepo) {
			t.Errorf("repo %q: %v", bad, err)
		}
	}
	if e.c.Pending() != 0 || fg.runs(root) != 0 {
		t.Fatal("a rejected refresh scheduled work")
	}
}

func TestObserveTriggersOnlyForEditWriteBashAndSessionStart(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg)
	root := realDir(t)
	_, proj := e.registerRaw(root)
	e.session("S1", contract.SessionStatusWorking, proj.ID)
	sid := "S1"
	ev := func(typ string, data any) contract.EventEnvelope {
		b, _ := json.Marshal(data)
		return contract.EventEnvelope{Type: typ, SessionID: &sid, Data: b}
	}
	for _, tool := range []string{"Read", "Grep", "WebFetch", "Agent"} {
		e.c.Observe(ev("tool.succeeded", contract.DataToolSucceeded{Tool: tool}))
	}
	e.c.Observe(ev("tool.failed", contract.DataToolFailed{Tool: "Bash"}))
	e.c.Observe(ev("session.ended", contract.DataSessionEnded{Reason: "x"}))
	e.c.Observe(contract.EventEnvelope{Type: "tool.succeeded", Data: json.RawMessage(`{"tool":"Bash"}`)}) // no session
	e.c.Observe(contract.EventEnvelope{Type: "tool.succeeded", SessionID: &sid, Data: json.RawMessage(`garbage`)})
	if e.c.Pending() != 0 {
		t.Fatal("an unrelated event armed a collection")
	}
	for _, tool := range []string{"Edit", "Write", "Bash"} {
		e.c.Observe(ev("tool.succeeded", contract.DataToolSucceeded{Tool: tool}))
	}
	if e.c.Pending() != 1 || e.clk.armed() != 1 {
		t.Fatalf("pending=%d", e.c.Pending())
	}
	e.clk.Advance(2 * time.Second)
	e.quiesce()
	if fg.runs(root) != 1 {
		t.Fatal(fg.runs(root))
	}
	e.c.Observe(ev("session.started", contract.DataSessionStarted{Source: "startup"}))
	if e.c.Pending() != 1 {
		t.Fatal("session.started must schedule a collection")
	}
}

func TestPeriodicSchedule(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg)
	working, idle, old := realDir(t), realDir(t), realDir(t)
	_, pw := e.registerRaw(working)
	_, pi := e.registerRaw(idle)
	_, po := e.registerRaw(old)
	e.session("W", contract.SessionStatusWorking, pw.ID)
	e.session("I", contract.SessionStatusIdle, pi.ID)
	e.session("E", contract.SessionStatusEnded, po.ID)
	tick := func() { e.c.Tick(bg); e.quiesce() }
	tick()
	if fg.runs(working) != 1 || fg.runs(idle) != 1 {
		t.Fatalf("first pass collects every repository with a recent session: %d %d", fg.runs(working), fg.runs(idle))
	}
	if fg.runs(old) != 1 {
		t.Fatalf("a session that ended within 24 h still counts: %d", fg.runs(old))
	}
	e.clk.Advance(29 * time.Second)
	tick()
	if fg.runs(working) != 1 {
		t.Fatal("too early for the 30 s schedule")
	}
	e.clk.Advance(2 * time.Second)
	tick()
	if fg.runs(working) != 2 || fg.runs(idle) != 1 {
		t.Fatalf("working repo every 30 s, idle repo every 5 min: %d %d", fg.runs(working), fg.runs(idle))
	}
	e.clk.Advance(5 * time.Minute)
	tick()
	if fg.runs(idle) != 2 {
		t.Fatalf("idle repo after 5 min: %d", fg.runs(idle))
	}
}

func TestPeriodicSkipsRepositoriesWithoutRecentSessions(t *testing.T) {
	fg := newFakeGit()
	e := newEnv(t, fg)
	root := realDir(t)
	e.registerRaw(root)
	e.c.Tick(bg)
	e.quiesce()
	if fg.runs(root) != 0 {
		t.Fatal("a repository with no sessions is not polled")
	}
}

func TestRunStopsAtShutdownAndDropsTimers(t *testing.T) {
	fg := newFakeGit()
	ticks := make(chan time.Time)
	var stopped atomic.Bool
	e := newEnv(t, fg, func(c *gitc.Config) {
		c.NewTicker = func(time.Duration) (<-chan time.Time, func()) { return ticks, func() { stopped.Store(true) } }
	})
	root := realDir(t)
	id, _ := e.registerRaw(root)
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { e.c.Run(ctx); close(done) }()
	_ = e.c.Refresh(bg, id, gitc.ReasonTool)
	cancel()
	<-done
	if !stopped.Load() {
		t.Fatal("ticker")
	}
	e.c.Close()
	e.clk.Advance(time.Hour)
	if fg.runs(root) != 0 {
		t.Fatal("a collection started after Close")
	}
	if err := e.c.Refresh(bg, id, gitc.ReasonManual); err != nil {
		t.Fatal(err)
	}
	if fg.runs(root) != 0 {
		t.Fatal("a closed collector scheduled work")
	}
}
