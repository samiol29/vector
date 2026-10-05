package sessions_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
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

// fakeInspector is a controllable process table.
type fakeInspector struct {
	mu    sync.Mutex
	alive map[[2]int64]bool
}

func newInspector() *fakeInspector { return &fakeInspector{alive: map[[2]int64]bool{}} }
func (f *fakeInspector) set(pid, start int64, alive bool) {
	f.mu.Lock()
	f.alive[[2]int64{pid, start}] = alive
	f.mu.Unlock()
}
func (f *fakeInspector) Alive(pid int, start int64) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.alive[[2]int64{int64(pid), start}]
}

type recorder struct {
	mu      sync.Mutex
	events  []contract.EventEnvelope
	changes []sessions.StatusChange
}

func (r *recorder) Publish(e contract.EventEnvelope) {
	r.mu.Lock()
	r.events = append(r.events, e)
	r.mu.Unlock()
}
func (r *recorder) change(c sessions.StatusChange) {
	r.mu.Lock()
	r.changes = append(r.changes, c)
	r.mu.Unlock()
}
func (r *recorder) types() (out []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, e := range r.events {
		out = append(out, e.Type)
	}
	return
}

type rig struct {
	t     *testing.T
	st    *store.Store
	mgr   *sessions.Manager
	pipe  *ingest.Pipeline
	insp  *fakeInspector
	rec   *recorder
	mono  atomic.Int64
	nowMu sync.Mutex
	now   time.Time
	pid   int
	cwd   string
}

type rigOpts struct {
	toolEvents ingest.ToolEvents
	adapterCfg *adapter.Config
}

func newRig(t *testing.T, o ...rigOpts) *rig {
	t.Helper()
	var opt rigOpts
	if len(o) > 0 {
		opt = o[0]
	}
	s, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	insp := newInspector()
	mgr := sessions.NewManager(sessions.Config{Inspector: insp})
	rec := &recorder{}
	cfg := adapter.DefaultConfig()
	if opt.adapterCfg != nil {
		cfg = *opt.adapterCfg
	}
	pipe := ingest.New(ingest.Config{Store: s, Adapter: claudehooks202610.New(cfg), Sessions: mgr, Publisher: rec, OnChange: rec.change, ToolEvents: opt.toolEvents, BatchWindow: time.Millisecond})
	rctx, cancel := context.WithCancel(ctx)
	go pipe.Run(rctx)
	t.Cleanup(func() { cancel(); pipe.Wait(); _ = s.Close() })
	r := &rig{t: t, st: s, mgr: mgr, pipe: pipe, insp: insp, rec: rec, now: time.Date(2026, 10, 5, 9, 0, 0, 0, time.UTC), pid: 4242, cwd: "/Users/me/dev/mil"}
	insp.set(int64(r.pid), 1000, true)
	return r
}

// send delivers one hook frame synchronously (committed on return).
func (r *rig) send(hook, claudeID string, extra map[string]any) {
	r.t.Helper()
	r.sendAs(hook, claudeID, extra, r.pid, 1000, "", r.mono.Add(1))
}

func (r *rig) sendAs(hook, claudeID string, extra map[string]any, pid int, start int64, bridge string, mono int64) {
	r.t.Helper()
	p := map[string]any{"hook_event_name": hook, "session_id": claudeID, "cwd": r.cwd, "transcript_path": "/Users/me/.claude/projects/p/" + claudeID + ".jsonl"}
	for k, v := range extra {
		p[k] = v
	}
	raw, _ := json.Marshal(p)
	r.nowMu.Lock()
	r.now = r.now.Add(time.Second)
	at := r.now
	r.nowMu.Unlock()
	ev := hook
	ts := contract.FromTime(at)
	fr := ipc.Frame{V: 1, Type: contract.IPCFrameTypeHook, Event: &ev, Raw: raw, ShimTS: &ts, ShimMono: &mono, PPID: &pid, PPIDStart: &start}
	if bridge != "" {
		fr.BridgeSessionID = &bridge
	}
	m := ipc.MetaOf(fr, at)
	if err := r.pipe.Process(ctx, fr, m); err != nil {
		r.t.Fatalf("%s: %v", hook, err)
	}
}

func (r *rig) session(claudeID string) store.Session {
	r.t.Helper()
	s, err := store.Sessions.ByClaudeID(ctx, r.st.Read(), claudeID)
	if err != nil {
		r.t.Fatalf("session %s: %v", claudeID, err)
	}
	return s
}

func (r *rig) status(claudeID string) contract.SessionStatus { return r.session(claudeID).Status }

func (r *rig) count(q string, args ...any) (n int) {
	r.t.Helper()
	if err := r.st.Read().QueryRowContext(ctx, q, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return n
}

func str(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}
