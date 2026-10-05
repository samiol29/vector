package ingest_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/claude/adapter/claudehooks202610"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ingest"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

var ctx = context.Background()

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

type insp map[[2]int64]bool

func (i insp) Alive(pid int, start int64) bool { return i[[2]int64{int64(pid), start}] }

type env struct {
	st    *store.Store
	mgr   *sessions.Manager
	pipe  *ingest.Pipeline
	live  *sessions.Liveness
	pub   *pub
	spool string
	insp  insp
	stop  func()
}

func newEnv(t *testing.T, toolEvents ingest.ToolEvents) *env {
	t.Helper()
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{st: st, pub: &pub{}, insp: insp{}}
	e.mgr = sessions.NewManager(sessions.Config{Inspector: e.insp})
	e.pipe = ingest.New(ingest.Config{Store: st, Adapter: claudehooks202610.New(adapter.DefaultConfig()), Sessions: e.mgr, Publisher: e.pub, ToolEvents: toolEvents, BatchWindow: time.Millisecond})
	e.live = &sessions.Liveness{Store: st, Manager: e.mgr, Inspector: e.insp, Publisher: e.pub}
	rctx, cancel := context.WithCancel(ctx)
	go e.pipe.Run(rctx)
	e.stop = func() { cancel(); e.pipe.Wait(); _ = st.Close() }
	t.Cleanup(e.stop)
	d, _ := os.MkdirTemp("/tmp", "sp")
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	e.spool = filepath.Join(d, "spool")
	return e
}

func (e *env) deps(runID string, clock time.Time) ingest.RecoveryDeps {
	return ingest.RecoveryDeps{Store: e.st, Pipeline: e.pipe, Sessions: e.mgr, Liveness: e.live, Emitter: ingest.Emitter{Store: e.st, Publisher: e.pub},
		SpoolDir: e.spool, RunID: runID, Version: "1.0.0", Now: func() time.Time { return clock }}
}

func frame(hook string, payload map[string]any, mono int64, pid int, at time.Time) ipc.Frame {
	payload["hook_event_name"] = hook
	raw, _ := json.Marshal(payload)
	ts := contract.FromTime(at)
	start := int64(1000)
	return ipc.Frame{V: 1, Type: contract.IPCFrameTypeHook, Event: &hook, Raw: raw, ShimTS: &ts, ShimMono: &mono, PPID: &pid, PPIDStart: &start}
}

func spoolFrame(t *testing.T, dir string, f ipc.Frame, at time.Time) {
	t.Helper()
	b, err := ipc.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	if err := ipc.SpoolAppend(dir, b, at); err != nil {
		t.Fatal(err)
	}
}

func count(t *testing.T, st *store.Store, q string, args ...any) (n int) {
	t.Helper()
	if err := st.Read().QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// "kill -9 daemon with spool backlog of 10k frames" (§20.1 Mac restart).
func TestKillNineWithATenThousandFrameSpoolBacklog(t *testing.T) {
	e := newEnv(t, nil)
	t0 := time.Date(2026, 10, 5, 9, 0, 0, 0, time.UTC)
	// a previous daemon run that never shut down cleanly
	if err := e.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return store.DaemonRuns.Start(ctx, tx, store.DaemonRun{ID: "run-old", Version: "0.9", StartedAt: t0.UnixMilli()})
	}); err != nil {
		t.Fatal(err)
	}
	sessionsN, perSession := 20, 500 // 10 000 frames (the spec scenario)
	if raceOn {
		perSession = 100 // the race detector makes replay ~15x slower
	}
	var mono int64
	for s := 0; s < sessionsN; s++ {
		id := fmt.Sprintf("s%02d", s)
		pid := 5000 + s
		e.insp[[2]int64{int64(pid), 1000}] = true
		mono++
		spoolFrame(t, e.spool, frame("SessionStart", map[string]any{"session_id": id, "cwd": "/Users/me/dev/p", "source": "startup"}, mono, pid, t0), t0)
	}
	for i := 1; i < perSession; i++ {
		for s := 0; s < sessionsN; s++ {
			id := fmt.Sprintf("s%02d", s)
			mono++
			at := t0.Add(time.Duration(mono) * time.Millisecond)
			var f ipc.Frame
			switch i % 3 {
			case 0:
				f = frame("PostToolUse", map[string]any{"session_id": id, "cwd": "/Users/me/dev/p", "tool_name": "Bash", "tool_input": map[string]any{"command": fmt.Sprint("c", i)}}, mono, 5000+s, at)
			case 1:
				f = frame("PreToolUse", map[string]any{"session_id": id, "cwd": "/Users/me/dev/p", "tool_name": "Bash", "tool_input": map[string]any{"command": fmt.Sprint("c", i)}}, mono, 5000+s, at)
			default:
				f = frame("Stop", map[string]any{"session_id": id, "cwd": "/Users/me/dev/p"}, mono, 5000+s, at)
			}
			spoolFrame(t, e.spool, f, at)
		}
	}
	if n, _ := ipc.SpoolPending(e.spool); n != sessionsN*perSession {
		t.Fatalf("spool holds %d frames", n)
	}
	start := time.Now()
	res, err := ingest.Recover(ctx, e.deps("run-new", t0.Add(time.Hour)))
	elapsed := time.Since(start)
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("replayed %d spooled frames in %v", sessionsN*perSession, elapsed)
	if !res.Crashed || res.PreviousRunID != "run-old" || res.Spool.Frames != sessionsN*perSession || res.Spool.Skipped != 0 {
		t.Fatalf("%+v", res)
	}
	if n, _ := ipc.SpoolPending(e.spool); n != 0 {
		t.Fatalf("%d frames left in the spool", n)
	}
	if left, _ := filepath.Glob(filepath.Join(e.spool, "*.jsonl")); len(left) != 0 {
		t.Fatalf("spool files not deleted: %v", left)
	}
	if got := count(t, e.st, `SELECT count(*) FROM sessions`); got != sessionsN {
		t.Fatalf("sessions %d", got)
	}
	// every frame became exactly one event
	if got := count(t, e.st, `SELECT count(*) FROM events WHERE type IN ('session.started','tool.started','tool.succeeded','turn.completed')`); got != sessionsN*perSession {
		t.Fatalf("events %d, want %d", got, sessionsN*perSession)
	}
	// per-session order is preserved: sequence numbers follow the frames' monotonic order
	rows, err := e.st.Read().QueryContext(ctx, `SELECT s.claude_session_id, e.seq, e.occurred_at FROM events e JOIN sessions s ON s.id=e.session_id ORDER BY e.seq`)
	if err != nil {
		t.Fatal(err)
	}
	lastAt := map[string]int64{}
	for rows.Next() {
		var id string
		var seq, at int64
		_ = rows.Scan(&id, &seq, &at)
		if at < lastAt[id] {
			t.Fatalf("session %s: events out of order (%d after %d)", id, at, lastAt[id])
		}
		lastAt[id] = at
	}
	_ = rows.Close()
	if e.pub.count(contract.EventTypeDaemonStarted) != 1 || e.pub.count(contract.EventTypeDaemonCrashRecovered) != 1 {
		t.Fatalf("daemon events: started=%d crash=%d", e.pub.count(contract.EventTypeDaemonStarted), e.pub.count(contract.EventTypeDaemonCrashRecovered))
	}
	old, _ := store.DaemonRuns.Previous(ctx, e.st.Read(), "run-new")
	if old.CrashDetectedAt == nil {
		t.Fatal("crash not recorded on the previous run")
	}
	// the sessions' processes are alive in the fake process table: none lost
	if res.Lost != 0 {
		t.Fatalf("lost %d", res.Lost)
	}
}

func TestCleanShutdownIsNotACrash(t *testing.T) {
	e := newEnv(t, nil)
	t0 := time.Now()
	if err := e.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.DaemonRuns.Start(ctx, tx, store.DaemonRun{ID: "run-old", Version: "0.9", StartedAt: t0.UnixMilli() - 5000}); err != nil {
			return err
		}
		return store.DaemonRuns.MarkCleanShutdown(ctx, tx, "run-old", t0.UnixMilli()-1000)
	}); err != nil {
		t.Fatal(err)
	}
	res, err := ingest.Recover(ctx, e.deps("run-new", t0))
	if err != nil || res.Crashed {
		t.Fatalf("%+v %v", res, err)
	}
	if e.pub.count(contract.EventTypeDaemonCrashRecovered) != 0 || e.pub.count(contract.EventTypeDaemonStarted) != 1 {
		t.Fatal("a clean restart must not report a crash")
	}
	// the very first run ever has no predecessor and is not a crash either
	e2 := newEnv(t, nil)
	if res, err := ingest.Recover(ctx, e2.deps("first", t0)); err != nil || res.Crashed || res.PreviousRunID != "" {
		t.Fatalf("%+v %v", res, err)
	}
}

func TestRestartReleasesPendingRequestsAndFixesWaitingSessions(t *testing.T) {
	e := newEnv(t, nil)
	t0 := time.Date(2026, 10, 5, 9, 0, 0, 0, time.UTC)
	e.insp[[2]int64{4242, 1000}] = true
	if err := e.pipe.Process(ctx, frame("SessionStart", map[string]any{"session_id": "S", "cwd": "/p", "source": "startup"}, 1, 4242, t0), ipc.MetaOf(frame("SessionStart", map[string]any{"session_id": "S", "cwd": "/p", "source": "startup"}, 1, 4242, t0), t0)); err != nil {
		t.Fatal(err)
	}
	s, _ := store.Sessions.ByClaudeID(ctx, e.st.Read(), "S")
	if err := e.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for _, id := range []string{"P1", "P2"} {
			if err := store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: id, SessionID: s.ID, ToolName: "Bash", InputSummary: `{}`, InputHash: id, State: contract.PermissionStatePending, HoldSeconds: 60, RequestedAt: 1, ExpiresAt: 2}); err != nil {
				return err
			}
		}
		_, _, err := e.mgr.PermissionRequested(ctx, tx, s.ID, t0)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	res, err := ingest.Recover(ctx, e.deps("run2", t0.Add(time.Minute)))
	if err != nil {
		t.Fatal(err)
	}
	sort.Strings(res.Released)
	if strings.Join(res.Released, ",") != "P1,P2" {
		t.Fatalf("released %v", res.Released)
	}
	p, _ := store.PermissionRequests.Get(ctx, e.st.Read(), "P1")
	if p.State != contract.PermissionStateReleased || *p.ReleaseReason != contract.ReleaseReasonDaemonRestart {
		t.Fatalf("%+v", p)
	}
	if got, _ := store.Sessions.ByID(ctx, e.st.Read(), s.ID); got.Status != contract.SessionStatusWorking {
		t.Fatalf("a session waiting on a released request is now waiting on the native prompt, i.e. working: %s", got.Status)
	}
}

func TestRecoveryMarksSessionsOfDeadProcessesLost(t *testing.T) {
	e := newEnv(t, nil)
	t0 := time.Date(2026, 10, 5, 9, 0, 0, 0, time.UTC)
	e.insp[[2]int64{4242, 1000}] = true
	e.insp[[2]int64{4343, 1000}] = true
	for i, pid := range []int{4242, 4343} {
		f := frame("SessionStart", map[string]any{"session_id": fmt.Sprint("S", i), "cwd": "/p", "source": "startup"}, int64(i+1), pid, t0)
		if err := e.pipe.Process(ctx, f, ipc.MetaOf(f, t0)); err != nil {
			t.Fatal(err)
		}
	}
	delete(e.insp, [2]int64{4343, 1000}) // Claude exited while the daemon was down
	res, err := ingest.Recover(ctx, e.deps("run2", t0.Add(time.Minute)))
	if err != nil || res.Lost != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if a, _ := store.Sessions.ByClaudeID(ctx, e.st.Read(), "S1"); a.Status != contract.SessionStatusLost {
		t.Fatalf("S1: %s", a.Status)
	}
	if a, _ := store.Sessions.ByClaudeID(ctx, e.st.Read(), "S0"); a.Status != contract.SessionStatusIdle {
		t.Fatalf("S0: %s", a.Status)
	}
}

type failingSink struct{ tool string }

func (f failingSink) OnToolEvent(_ context.Context, _ *sql.Tx, ev ingest.ToolEvent) error {
	if ev.Tool == f.tool {
		return fmt.Errorf("cannot correlate")
	}
	return nil
}

// A frame that can never be applied must not wedge the spool: replay skips it and finishes.
func TestPoisonFrameInTheSpoolIsSkippedNotRetriedForever(t *testing.T) {
	e := newEnv(t, failingSink{tool: "Boom"})
	t0 := time.Date(2026, 10, 5, 9, 0, 0, 0, time.UTC)
	e.insp[[2]int64{4242, 1000}] = true
	spoolFrame(t, e.spool, frame("SessionStart", map[string]any{"session_id": "S", "cwd": "/p", "source": "startup"}, 1, 4242, t0), t0)
	spoolFrame(t, e.spool, frame("PostToolUse", map[string]any{"session_id": "S", "cwd": "/p", "tool_name": "Boom", "tool_input": map[string]any{}}, 2, 4242, t0), t0)
	spoolFrame(t, e.spool, frame("PostToolUse", map[string]any{"session_id": "S", "cwd": "/p", "tool_name": "Bash", "tool_input": map[string]any{}}, 3, 4242, t0), t0)
	res, err := ingest.Recover(ctx, e.deps("run1", t0))
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := ipc.SpoolPending(e.spool); n != 0 {
		t.Fatalf("poison frame wedged the spool: %d left", n)
	}
	if got := count(t, e.st, `SELECT count(*) FROM events WHERE type='tool.succeeded'`); got != 1 {
		t.Fatalf("tool.succeeded events: %d (the poison frame must be dropped, its neighbour kept)", got)
	}
	if _, _, failed := e.pipe.Stats(); failed != 1 {
		t.Fatalf("failed=%d", failed)
	}
	_ = res
}

func TestRecoveryRunsTheTranscriptBackfill(t *testing.T) {
	e := newEnv(t, nil)
	root := t.TempDir()
	proj := filepath.Join(root, "p")
	_ = os.MkdirAll(proj, 0o755)
	pd := filepath.Join(root, "claude", strings.NewReplacer("/", "-", ".", "-", "_", "-").Replace(proj))
	_ = os.MkdirAll(pd, 0o755)
	_ = os.WriteFile(filepath.Join(pd, "lonely.jsonl"), []byte("x"), 0o600)
	d := e.deps("run1", time.Now())
	d.Backfill = &sessions.Backfill{Store: e.st, Manager: e.mgr, Root: filepath.Join(root, "claude"), Resolver: sessions.PathResolver{}, Publisher: e.pub}
	res, err := ingest.Recover(ctx, d)
	if err != nil || res.Backfill.Created != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	if s, err := store.Sessions.ByClaudeID(ctx, e.st.Read(), "lonely"); err != nil || s.Status != contract.SessionStatusStale {
		t.Fatalf("%+v %v", s, err)
	}
}
