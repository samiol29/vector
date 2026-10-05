package sessions_test

import (
	"context"
	"database/sql"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

func (r *rig) liveness() (*sessions.Liveness, *[]sessions.LostInfo) {
	var lost []sessions.LostInfo
	return &sessions.Liveness{Store: r.st, Manager: r.mgr, Inspector: r.insp, Publisher: r.rec, OnLost: func(i sessions.LostInfo) { lost = append(lost, i) }, OnChange: r.rec.change}, &lost
}

func TestCrashedClaudeProcessMarksTheSessionLostAndAbandonsItsRequests(t *testing.T) {
	r := newRig(t)
	live, lost := r.liveness()
	bridge := "session_01Ug"
	r.sendAs("SessionStart", "S", map[string]any{"source": "startup"}, r.pid, 1000, bridge, r.mono.Add(1))
	r.send("UserPromptSubmit", "S", nil)
	r.send("SubagentStart", "S", map[string]any{"agent_id": "a1", "agent_type": "Explore"})
	sid := r.session("S").ID
	if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: "P1", SessionID: sid, ToolName: "Bash", InputSummary: `{}`, InputHash: "h", State: contract.PermissionStatePending, HoldSeconds: 60, RequestedAt: 1, ExpiresAt: 2}); err != nil {
			return err
		}
		_, _, err := r.mgr.PermissionRequested(ctx, tx, sid, r.now)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	now := r.now.Add(20 * time.Second)
	res, err := live.Sweep(ctx, now)
	if err != nil || len(res.Lost) != 0 || res.Checked != 1 {
		t.Fatalf("a live process must not be touched: %+v %v", res, err)
	}
	r.insp.set(int64(r.pid), 1000, false) // kill -9
	res, err = live.Sweep(ctx, now)
	if err != nil || len(res.Lost) != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	s := r.session("S")
	if s.Status != contract.SessionStatusLost || sessions.WasStatus(*s.StatusReason) != contract.SessionStatusAwaitingPermission || s.BridgeSessionID != nil || s.CurrentActivity != nil {
		t.Fatalf("%+v", s)
	}
	info := (*lost)[0]
	if info.Was != contract.SessionStatusAwaitingPermission || len(info.Abandoned) != 1 || info.Abandoned[0] != "P1" || info.Project != "mil" {
		t.Fatalf("%+v", info)
	}
	p, _ := store.PermissionRequests.Get(ctx, r.st.Read(), "P1")
	if p.State != contract.PermissionStateAbandoned || *p.ReleaseReason != contract.ReleaseReasonSessionGone {
		t.Fatalf("request %+v", p)
	}
	subs, _ := store.Subagents.BySession(ctx, r.st.Read(), sid)
	if subs[0].Status != contract.SubagentStatusPartial {
		t.Fatal("running subagent not marked partial")
	}
	ev := r.rec.events[len(r.rec.events)-1]
	if ev.Type != contract.EventTypeSessionProcessLost || ev.Severity != contract.SeverityWarning || !strings.Contains(string(ev.Data), `"last_status":"awaiting_permission"`) {
		t.Fatalf("event %+v", ev)
	}
	// idempotent: nothing more to do
	if res, _ = live.Sweep(ctx, now); len(res.Lost) != 0 || len(*lost) != 1 {
		t.Fatalf("second sweep: %+v", res)
	}
	// "lost ── any hook event ──► (previous live state)"; the held request is gone, so the turn is working
	r.sendAs("PostToolUse", "S", bash("ls"), 7777, 2000, "", r.mono.Add(1))
	if got := r.session("S"); got.Status != contract.SessionStatusWorking {
		t.Fatalf("after resuming: %s", got.Status)
	}
}

func TestPIDReuseCountsAsDead(t *testing.T) {
	r := newRig(t)
	live, lost := r.liveness()
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	// the OS recycled pid 4242 for an unrelated process: same number, different start time
	r.insp.set(int64(r.pid), 2000, true)
	r.insp.set(int64(r.pid), 1000, false)
	if res, _ := live.Sweep(ctx, r.now); len(res.Lost) != 1 || len(*lost) != 1 {
		t.Fatalf("a recycled pid kept the session alive: %+v", res)
	}
}

func TestSystemInspector(t *testing.T) {
	insp := sessions.SystemInspector{}
	self := os.Getpid()
	start, err := ipc.ProcessStartUS(self)
	if err != nil || start <= 0 {
		t.Fatalf("own start time: %d %v", start, err)
	}
	if !insp.Alive(self, start) {
		t.Fatal("own process reported dead")
	}
	if !insp.Alive(self, 0) {
		t.Fatal("unknown start time: pid alone decides")
	}
	if insp.Alive(self, start+1_000_000) {
		t.Fatal("a different start time must read as dead (PID reuse guard)")
	}
	if insp.Alive(0, 0) || insp.Alive(-5, 0) || insp.Alive(2_000_000_000, 0) {
		t.Fatal("impossible pids reported alive")
	}
	if !insp.Alive(1, 0) { // launchd: exists but we may lack permission to signal it (EPERM still means alive)
		t.Fatal("pid 1 must read as alive")
	}
}

func TestOneProcessHostingSeveralSessionsLosesThemAllAtOnce(t *testing.T) {
	r := newRig(t)
	live, lost := r.liveness()
	for _, id := range []string{"A", "B", "C"} {
		r.sendAs("SessionStart", id, map[string]any{"source": "startup"}, r.pid, 1000, "session_rc", r.mono.Add(1))
		r.send("UserPromptSubmit", id, nil)
	}
	r.insp.set(int64(r.pid), 1000, false)
	res, _ := live.Sweep(ctx, r.now)
	if len(res.Lost) != 3 || len(*lost) != 3 {
		t.Fatalf("lost %d", len(res.Lost))
	}
	for _, id := range []string{"A", "B", "C"} {
		if s := r.session(id); s.Status != contract.SessionStatusLost || s.BridgeSessionID != nil {
			t.Fatalf("%s: %s bridge=%v", id, s.Status, s.BridgeSessionID)
		}
	}
}

func TestContendedSessionIsOnlyLostWhenEveryProcessIsGone(t *testing.T) {
	r := newRig(t)
	live, _ := r.liveness()
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	r.insp.set(8888, 5000, true)
	r.sendAs("PreToolUse", "S", bash("ls"), 8888, 5000, "", r.mono.Add(1)) // second live process, same session id
	if !r.session("S").Contended {
		t.Fatal("not contended")
	}
	if res, _ := live.Sweep(ctx, r.now); len(res.Lost) != 0 || len(res.Uncontend) != 0 {
		t.Fatalf("both alive: %+v", res)
	}
	r.insp.set(int64(r.pid), 1000, false) // the first terminal closed
	res, _ := live.Sweep(ctx, r.now)
	if len(res.Lost) != 0 || len(res.Uncontend) != 1 || r.session("S").Contended || r.status("S") != contract.SessionStatusWorking {
		t.Fatalf("one process left: %+v contended=%v status=%s", res, r.session("S").Contended, r.status("S"))
	}
	r.insp.set(8888, 5000, false)
	if res, _ = live.Sweep(ctx, r.now); len(res.Lost) != 1 {
		t.Fatalf("all processes gone: %+v", res)
	}
}

func TestSessionsWithoutAKnownProcessUseTheTimeBasedFallbacks(t *testing.T) {
	r := newRig(t)
	live, _ := r.liveness()
	base := time.Date(2026, 10, 5, 9, 0, 0, 0, time.UTC)
	mk := func(id string, status contract.SessionStatus, quiet time.Duration) {
		last := base.Add(-quiet).UnixMilli()
		if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			return store.Sessions.Insert(ctx, tx, store.Session{ID: id, ClaudeSessionID: id, Status: status, StartedAt: last, LastEventAt: last, DiscoveredVia: "transcript_stat"})
		}); err != nil {
			t.Fatal(err)
		}
	}
	mk("working-11m", contract.SessionStatusWorking, 11*time.Minute)
	mk("working-5m", contract.SessionStatusWorking, 5*time.Minute)
	mk("idle-7h", contract.SessionStatusIdle, 7*time.Hour)
	mk("idle-5h", contract.SessionStatusIdle, 5*time.Hour)
	mk("needs-7h", contract.SessionStatusNeedsInput, 7*time.Hour)
	mk("awaiting-7h", contract.SessionStatusAwaitingPermission, 7*time.Hour)
	res, err := live.Sweep(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]contract.SessionStatus{
		"working-11m": contract.SessionStatusLost, "working-5m": contract.SessionStatusWorking, "idle-7h": contract.SessionStatusStale,
		"idle-5h": contract.SessionStatusIdle, "needs-7h": contract.SessionStatusStale, "awaiting-7h": contract.SessionStatusAwaitingPermission,
	}
	for id, st := range want {
		if got := r.status(id); got != st {
			t.Errorf("%s: %s want %s", id, got, st)
		}
	}
	if len(res.Lost) != 1 || len(res.Stale) != 2 {
		t.Fatalf("%+v", res)
	}
	// stale is display only: it is reversible by any event and never alerts
	s := r.session("idle-7h")
	if sessions.WasStatus(*s.StatusReason) != contract.SessionStatusIdle {
		t.Fatalf("reason %s", *s.StatusReason)
	}
}

func TestASessionThatSpeaksMidSweepIsLeftAlone(t *testing.T) {
	r := newRig(t)
	live, lost := r.liveness()
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	r.send("UserPromptSubmit", "S", nil)
	r.insp.set(int64(r.pid), 1000, false)
	// between the sweep's read and its write transaction a hook frame arrives
	live.Inspector = &hookingInspector{inner: r.insp, onAlive: func() {
		r.sendAs("PreToolUse", "S", bash("x"), r.pid, 1000, "", r.mono.Add(1))
	}}
	res, err := live.Sweep(ctx, r.now)
	if err != nil || len(res.Lost) != 0 || res.Skipped != 1 || len(*lost) != 0 {
		t.Fatalf("%+v %v", res, err)
	}
	if r.status("S") != contract.SessionStatusWorking {
		t.Fatalf("status %s", r.status("S"))
	}
}

type hookingInspector struct {
	inner   sessions.ProcessInspector
	onAlive func()
}

func (h *hookingInspector) Alive(pid int, start int64) bool {
	ok := h.inner.Alive(pid, start)
	if h.onAlive != nil {
		h.onAlive()
		h.onAlive = nil
	}
	return ok
}

func TestRunSweepsImmediatelyOnWake(t *testing.T) {
	r := newRig(t)
	lostCh := make(chan sessions.LostInfo, 4)
	live := &sessions.Liveness{Store: r.st, Manager: r.mgr, Inspector: r.insp, Publisher: r.rec, OnLost: func(i sessions.LostInfo) { lostCh <- i }}
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	r.insp.set(int64(r.pid), 1000, false)
	wake := make(chan struct{}, 1)
	rctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { live.Run(rctx, wake); close(done) }()
	wake <- struct{}{} // the 10 s ticker would take far longer
	select {
	case info := <-lostCh:
		if info.Was != contract.SessionStatusIdle {
			t.Fatalf("%+v", info)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("wake did not trigger an immediate liveness sweep")
	}
	cancel()
	<-done
}
