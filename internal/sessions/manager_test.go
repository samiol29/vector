package sessions_test

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ingest"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

func bash(cmd string) map[string]any {
	return map[string]any{"tool_name": "Bash", "tool_use_id": "toolu_1", "tool_input": map[string]any{"command": cmd}, "permission_mode": "default"}
}

func TestSessionLifecycleFollowsTheHookStream(t *testing.T) {
	r := newRig(t)
	r.send("SessionStart", "s1", map[string]any{"source": "startup", "model": "claude-sonnet-5-5", "session_title": "fix auth flow"})
	s := r.session("s1")
	if s.Status != contract.SessionStatusIdle || str(s.Model) != "claude-sonnet-5-5" || str(s.Title) != "fix auth flow" || str(s.CWD) != r.cwd || str(s.StartSource) != "startup" || s.DiscoveredVia != "hook" {
		t.Fatalf("after SessionStart: %+v", s)
	}
	if s.PID == nil || *s.PID != 4242 || *s.PIDStartUS != 1000 || s.ProjectID == nil || s.BridgeSessionID != nil {
		t.Fatalf("binding/project: pid=%v project=%v bridge=%v", s.PID, s.ProjectID, s.BridgeSessionID)
	}
	r.send("UserPromptSubmit", "s1", map[string]any{"prompt": "SECRETPROMPT fix it", "permission_mode": "default"})
	if r.status("s1") != contract.SessionStatusWorking {
		t.Fatal("prompt must start work")
	}
	r.send("PreToolUse", "s1", bash("npm test"))
	if s = r.session("s1"); s.Status != contract.SessionStatusWorking || str(s.CurrentActivity) != "Bash: npm test" {
		t.Fatalf("activity %q status %s", str(s.CurrentActivity), s.Status)
	}
	r.send("PostToolUse", "s1", bash("npm test"))
	r.send("Stop", "s1", map[string]any{"last_assistant_message": "done"})
	if s = r.session("s1"); s.Status != contract.SessionStatusIdle || s.CurrentActivity != nil {
		t.Fatalf("after Stop: %s activity=%v", s.Status, s.CurrentActivity)
	}
	r.send("Notification", "s1", map[string]any{"notification_type": "idle_prompt", "message": "Claude is waiting for your input"})
	if s = r.session("s1"); s.Status != contract.SessionStatusNeedsInput || str(s.StatusReason) != "idle_prompt" {
		t.Fatalf("idle_prompt: %s %s", s.Status, str(s.StatusReason))
	}
	r.send("UserPromptSubmit", "s1", map[string]any{"prompt": "next"})
	r.send("StopFailure", "s1", map[string]any{"error": "rate_limit"})
	if s = r.session("s1"); s.Status != contract.SessionStatusErrored || str(s.StatusReason) != "rate_limit" {
		t.Fatalf("StopFailure: %s %s", s.Status, str(s.StatusReason))
	}
	r.send("UserPromptSubmit", "s1", map[string]any{"prompt": "retry"})
	if r.status("s1") != contract.SessionStatusWorking {
		t.Fatal("errored ──(next prompt)──► working")
	}
	r.send("SessionEnd", "s1", map[string]any{"reason": "prompt_input_exit"})
	if s = r.session("s1"); s.Status != contract.SessionStatusEnded || str(s.EndReason) != "prompt_input_exit" || s.EndedAt == nil {
		t.Fatalf("SessionEnd: %+v", s)
	}
	// no prompt text anywhere in the database
	if n := r.count(`SELECT count(*) FROM events WHERE data LIKE '%SECRETPROMPT%'`) + r.count(`SELECT count(*) FROM raw_hook_events WHERE frame LIKE '%SECRETPROMPT%'`); n != 0 {
		t.Fatalf("prompt text stored %d times", n)
	}
	want := []string{"session.started", "prompt.submitted", "tool.started", "tool.succeeded", "turn.completed", "attention.needed", "prompt.submitted", "turn.failed", "prompt.submitted", "session.ended"}
	got := r.rec.types()
	// mode.changed does not appear: the mode never changed
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("event stream\n got %v\nwant %v", got, want)
	}
	for i, e := range r.rec.events {
		if e.Seq != int64(i+1) || e.SessionID == nil || *e.SessionID != s.ID || e.Source.ClaudeSessionID == nil || *e.Source.ClaudeSessionID != "s1" {
			t.Fatalf("event %d envelope: %+v", i, e)
		}
	}
	if len(r.rec.changes) < 6 {
		t.Fatalf("status changes %v", r.rec.changes)
	}
}

func TestModeObservationsRecordChangesOnly(t *testing.T) {
	r := newRig(t)
	r.send("SessionStart", "s1", map[string]any{"source": "startup"}) // carries no mode
	if r.session("s1").PermissionMode != nil {
		t.Fatal("no mode yet")
	}
	r.send("UserPromptSubmit", "s1", map[string]any{"permission_mode": "default"})
	r.send("PreToolUse", "s1", bash("ls"))
	r.send("PostToolUse", "s1", bash("ls"))
	first := *r.session("s1").PermissionModeObservedAt
	r.send("PreToolUse", "s1", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}, "permission_mode": "acceptEdits"}) // Shift+Tab happened
	r.send("Stop", "s1", map[string]any{"permission_mode": "acceptEdits"})
	s := r.session("s1")
	if *s.PermissionMode != contract.PermissionModeAcceptEdits || *s.PermissionModeObservedAt <= first {
		t.Fatalf("mode %v observed %v (first %v)", *s.PermissionMode, *s.PermissionModeObservedAt, first)
	}
	obs, _ := store.ModeObservations.Recent(ctx, r.st.Read(), s.ID, 10)
	if len(obs) != 2 || obs[0].Mode != "acceptEdits" || !obs[0].Changed || obs[1].Mode != "default" || obs[1].Changed {
		t.Fatalf("observations (first sighting + the change, not every event): %+v", obs)
	}
	var changed []contract.EventEnvelope
	for _, e := range r.rec.events {
		if e.Type == contract.EventTypeModeChanged {
			changed = append(changed, e)
		}
	}
	if len(changed) != 1 || !strings.Contains(string(changed[0].Data), `"from":"default"`) || !strings.Contains(string(changed[0].Data), `"to":"acceptEdits"`) {
		t.Fatalf("mode.changed events: %v", changed)
	}
}

func TestClearResumeForkLineageAndCompactKeepsTheSession(t *testing.T) {
	r := newRig(t)
	r.send("SessionStart", "A", map[string]any{"source": "startup"})
	r.send("UserPromptSubmit", "A", nil)
	// /compact: same session id, no new session, no lineage, state untouched
	r.send("PreCompact", "A", map[string]any{"trigger": "manual"})
	r.send("SessionStart", "A", map[string]any{"source": "compact", "model": "m"})
	if got := r.count(`SELECT count(*) FROM sessions`); got != 1 {
		t.Fatalf("compact created a session: %d sessions", got)
	}
	if a := r.session("A"); a.Status != contract.SessionStatusWorking || str(a.StartSource) != "startup" {
		t.Fatalf("compact changed A: %s start=%s", a.Status, str(a.StartSource))
	}
	if types := r.rec.types(); types[len(types)-1] != contract.EventTypeContextCompacted || types[len(types)-2] != contract.EventTypeContextCompacting {
		t.Fatalf("compact events: %v", types)
	}
	// /clear: SessionEnd(clear) then SessionStart(clear) with a NEW session id on the same process
	r.send("SessionEnd", "A", map[string]any{"reason": "clear"})
	r.send("SessionStart", "B", map[string]any{"source": "clear"})
	a, b := r.session("A"), r.session("B")
	if a.Status != contract.SessionStatusEnded || str(a.EndReason) != "clear" || b.PredecessorSessionID == nil || *b.PredecessorSessionID != a.ID {
		t.Fatalf("clear lineage: A=%s B.pred=%v", a.Status, b.PredecessorSessionID)
	}
	// resume in the same process links to the last session seen there; fork likewise
	r.send("SessionStart", "C", map[string]any{"source": "resume"})
	r.send("SessionStart", "D", map[string]any{"source": "fork"})
	c, d := r.session("C"), r.session("D")
	if *c.PredecessorSessionID != b.ID || *d.PredecessorSessionID != c.ID {
		t.Fatalf("C.pred=%v (want B) D.pred=%v (want C)", str(c.PredecessorSessionID), str(d.PredecessorSessionID))
	}
	// startup has no predecessor even when the process hosted others
	r.send("SessionStart", "E", map[string]any{"source": "startup"})
	if r.session("E").PredecessorSessionID != nil {
		t.Fatal("startup must not link a predecessor")
	}
	// a different process starts fresh
	r.sendAs("SessionStart", "F", map[string]any{"source": "clear"}, 9999, 5, "", r.mono.Add(1))
	if r.session("F").PredecessorSessionID != nil {
		t.Fatal("no predecessor on a process that hosted nothing before")
	}
}

func TestBridgeIdIsLatchedSharedAndClearedWithTheProcess(t *testing.T) {
	r := newRig(t)
	bridge := "session_01Ug"
	r.sendAs("SessionStart", "A", map[string]any{"source": "startup"}, r.pid, 1000, "", r.mono.Add(1)) // RC not connected yet (OBSERVED)
	if r.session("A").BridgeSessionID != nil {
		t.Fatal("no bridge id at SessionStart")
	}
	r.sendAs("UserPromptSubmit", "A", nil, r.pid, 1000, bridge, r.mono.Add(1)) // first frame that carries it
	if str(r.session("A").BridgeSessionID) != bridge {
		t.Fatal("bridge id not latched")
	}
	r.sendAs("Stop", "A", nil, r.pid, 1000, "", r.mono.Add(1)) // a frame that omits it must not clear it
	r.sendAs("SessionEnd", "A", map[string]any{"reason": "clear"}, r.pid, 1000, "", r.mono.Add(1))
	if str(r.session("A").BridgeSessionID) != bridge {
		t.Fatal("a frame omitting the bridge id cleared it")
	}
	// a new session in the same process inherits the latch although its SessionStart carries none
	r.sendAs("SessionStart", "B", map[string]any{"source": "clear"}, r.pid, 1000, "", r.mono.Add(1))
	if str(r.session("B").BridgeSessionID) != bridge {
		t.Fatalf("session in the same process did not inherit the bridge id: %s", str(r.session("B").BridgeSessionID))
	}
	// after a daemon restart the in-memory latch is gone; it is recovered from the database
	fresh := sessions.NewManager(sessions.Config{Inspector: r.insp})
	r.mgr = fresh
	r.sendAs("UserPromptSubmit", "B", nil, r.pid, 1000, "", r.mono.Add(1))
	_ = fresh
	// a different process has its own (absent) latch
	r.insp.set(7777, 2000, true)
	r.sendAs("SessionStart", "C", map[string]any{"source": "startup"}, 7777, 2000, "", r.mono.Add(1))
	if r.session("C").BridgeSessionID != nil {
		t.Fatal("bridge id leaked to another process")
	}
	// the process ends: the id is cleared on its sessions
	if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error { return r.mgr.ProcessGone(ctx, tx, int64(r.pid), 1000) }); err != nil {
		t.Fatal(err)
	}
	if r.session("B").BridgeSessionID != nil {
		t.Fatal("bridge id survived the process")
	}
}

func TestProcessChangeContendedAndPIDReuse(t *testing.T) {
	r := newRig(t)
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	// resumed in another terminal after the first process died: rebinding, not contended
	r.insp.set(4242, 1000, false)
	r.insp.set(5555, 3000, true)
	r.sendAs("UserPromptSubmit", "S", nil, 5555, 3000, "", r.mono.Add(1))
	s := r.session("S")
	if *s.PID != 5555 || *s.PIDStartUS != 3000 || s.Contended {
		t.Fatalf("rebinding: pid=%d contended=%v", *s.PID, s.Contended)
	}
	if got := r.rec.types(); got[len(got)-1] != contract.EventTypeSessionProcessChanged && !contains(got, contract.EventTypeSessionProcessChanged) {
		t.Fatalf("no session.process_changed: %v", got)
	}
	// two live processes report the same session: contended, both bindings remembered, the row keeps the newest
	r.insp.set(6666, 4000, true)
	r.sendAs("PreToolUse", "S", bash("ls"), 6666, 4000, "", r.mono.Add(1))
	s = r.session("S")
	if !s.Contended || *s.PID != 6666 {
		t.Fatalf("contended=%v pid=%d", s.Contended, *s.PID)
	}
	// the same PID number with a different start time is a different process (PID reuse)
	r.insp.set(6666, 4001, true)
	r.sendAs("PostToolUse", "S", bash("ls"), 6666, 4001, "", r.mono.Add(1))
	s = r.session("S")
	if *s.PIDStartUS != 4001 || !s.Contended {
		t.Fatalf("pid reuse not treated as a new process: start=%d contended=%v", *s.PIDStartUS, s.Contended)
	}
}

func contains(ss []string, s string) bool {
	for _, x := range ss {
		if x == s {
			return true
		}
	}
	return false
}

func TestOutOfOrderFramesRecordEventsButNeverRollBackState(t *testing.T) {
	r := newRig(t)
	r.sendAs("SessionStart", "S", map[string]any{"source": "startup"}, r.pid, 1000, "", 100)
	r.sendAs("UserPromptSubmit", "S", nil, r.pid, 1000, "", 200)
	r.sendAs("Stop", "S", nil, r.pid, 1000, "", 300)
	before := len(r.rec.events)
	r.sendAs("PreToolUse", "S", bash("late"), r.pid, 1000, "", 250) // spooled earlier, delivered later
	if r.status("S") != contract.SessionStatusIdle {
		t.Fatalf("an older frame rolled the session back to %s", r.status("S"))
	}
	if s := r.session("S"); s.CurrentActivity != nil {
		t.Fatalf("an older frame set the activity: %s", *s.CurrentActivity)
	}
	if len(r.rec.events) != before+1 || r.rec.events[before].Type != contract.EventTypeToolStarted {
		t.Fatal("the late frame's event must still be recorded")
	}
	r.sendAs("UserPromptSubmit", "S", nil, r.pid, 1000, "", 400)
	if r.status("S") != contract.SessionStatusWorking {
		t.Fatal("newer frames apply normally")
	}
}

func TestParseErrorsAndUnknownEventsAreStoredWithoutTouchingState(t *testing.T) {
	r := newRig(t)
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	r.send("UserPromptSubmit", "S", nil)
	r.send("PreToolUse", "S", map[string]any{"tool_name": ""}) // missing tool_name
	r.send("TaskCompleted", "S", nil)
	if r.status("S") != contract.SessionStatusWorking {
		t.Fatalf("status %s", r.status("S"))
	}
	got := r.rec.types()
	if !contains(got, contract.EventTypeHookParseError) || !contains(got, contract.EventTypeClaudeUnknownEvent) {
		t.Fatalf("events %v", got)
	}
	if n := r.count(`SELECT count(*) FROM raw_hook_events WHERE parse_status='parse_error'`); n != 1 {
		t.Fatalf("parse_error raw frames: %d", n)
	}
	if n := r.count(`SELECT count(*) FROM raw_hook_events WHERE parse_status='unknown_event'`); n != 1 {
		t.Fatalf("unknown_event raw frames: %d", n)
	}
	// session-less parse error: no session row appears out of nowhere
	before := r.count(`SELECT count(*) FROM sessions`)
	r.send("PreToolUse", "", map[string]any{"tool_name": "Bash"})
	if r.count(`SELECT count(*) FROM sessions`) != before {
		t.Fatal("a frame without a session id created a session")
	}
}

func TestInternalSubagentStopIsDroppedRealOnesAreTracked(t *testing.T) {
	r := newRig(t)
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	r.send("SubagentStart", "S", map[string]any{"agent_id": "a1", "agent_type": "general-purpose"})
	r.send("SubagentStop", "S", map[string]any{"agent_id": "aInternal", "agent_type": "", "last_assistant_message": "SECRETSUGGESTION"})
	subs, _ := store.Subagents.BySession(ctx, r.st.Read(), r.session("S").ID)
	if len(subs) != 1 || subs[0].Status != contract.SubagentStatusRunning {
		t.Fatalf("subagents %+v", subs)
	}
	if contains(r.rec.types(), contract.EventTypeSubagentCompleted) {
		t.Fatal("the internal SubagentStop produced an event")
	}
	if n := r.count(`SELECT count(*) FROM raw_hook_events WHERE parse_status='dropped'`); n != 1 {
		t.Fatalf("dropped raw frames: %d", n)
	}
	if n := r.count(`SELECT count(*) FROM raw_hook_events WHERE frame LIKE '%SECRETSUGGESTION%'`); n != 0 {
		t.Fatal("the internal event's message was stored")
	}
	r.send("SubagentStop", "S", map[string]any{"agent_id": "a1", "agent_type": "general-purpose"})
	subs, _ = store.Subagents.BySession(ctx, r.st.Read(), r.session("S").ID)
	if subs[0].Status != contract.SubagentStatusCompleted || subs[0].EndedAt == nil {
		t.Fatalf("%+v", subs[0])
	}
	// a subagent still running at SessionEnd is partial (§2.4 U6)
	r.send("SubagentStart", "S", map[string]any{"agent_id": "a2", "agent_type": "Explore"})
	r.send("SessionEnd", "S", map[string]any{"reason": "other"})
	subs, _ = store.Subagents.BySession(ctx, r.st.Read(), r.session("S").ID)
	if subs[1].Status != contract.SubagentStatusPartial {
		t.Fatalf("%+v", subs[1])
	}
}

func TestPermissionHooksDriveAwaitingPermission(t *testing.T) {
	r := newRig(t)
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	r.send("UserPromptSubmit", "S", nil)
	sid := r.session("S").ID
	insert := func(id string) {
		if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			return store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: id, SessionID: sid, ToolName: "Bash", InputSummary: `{}`, InputHash: "h" + id, State: contract.PermissionStatePending, HoldSeconds: 60, RequestedAt: 1, ExpiresAt: 2})
		}); err != nil {
			t.Fatal(err)
		}
	}
	settle := func(id string, to contract.PermissionState, kind sessions.SettleKind) {
		if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			if _, err := store.PermissionRequests.Transition(ctx, tx, id, to, nil, 5); err != nil {
				return err
			}
			_, _, err := r.mgr.PermissionSettled(ctx, tx, sid, kind, r.now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	request := func() {
		if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, _, err := r.mgr.PermissionRequested(ctx, tx, sid, r.now)
			return err
		}); err != nil {
			t.Fatal(err)
		}
	}
	insert("P1")
	request()
	if r.status("S") != contract.SessionStatusAwaitingPermission {
		t.Fatal("not awaiting")
	}
	// parallel tool calls: a PreToolUse for another call must not hide the pending request
	r.send("PreToolUse", "S", bash("second"))
	if r.status("S") != contract.SessionStatusAwaitingPermission {
		t.Fatal("PreToolUse hid a pending permission request")
	}
	insert("P2")
	request()
	settle("P1", contract.PermissionStateDelivered, sessions.SettleResolved)
	if r.status("S") != contract.SessionStatusAwaitingPermission {
		t.Fatal("P2 is still pending")
	}
	settle("P2", contract.PermissionStateDelivered, sessions.SettleResolved)
	if r.status("S") != contract.SessionStatusWorking {
		t.Fatalf("after the last decision the turn continues: %s", r.status("S"))
	}
	// deny+interrupt / native deny: no Stop follows, the decision itself ends the turn (§6.2)
	insert("P3")
	request()
	settle("P3", contract.PermissionStateDelivered, sessions.SettleInterrupted)
	if r.status("S") != contract.SessionStatusIdle {
		t.Fatalf("interrupt must end the turn: %s", r.status("S"))
	}
	// PostToolUse while a request is pending keeps awaiting; with none pending the turn is working
	insert("P4")
	request()
	r.send("PostToolUse", "S", bash("x"))
	if r.status("S") != contract.SessionStatusAwaitingPermission {
		t.Fatal("PostToolUse of another call hid a pending request")
	}
}

func TestLostAndStaleSessionsComeBackInTheirPreviousState(t *testing.T) {
	r := newRig(t)
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	r.send("UserPromptSubmit", "S", nil)
	s := r.session("S")
	s.Status = contract.SessionStatusLost
	reason := sessions.LostReason(contract.SessionStatusWorking)
	s.StatusReason = &reason
	if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error { return store.Sessions.Update(ctx, tx, s) }); err != nil {
		t.Fatal(err)
	}
	r.send("PostToolUse", "S", bash("x")) // "lost ── any hook event ──► (previous live state)"
	if got := r.session("S"); got.Status != contract.SessionStatusWorking || got.StatusReason != nil {
		t.Fatalf("%s %v", got.Status, got.StatusReason)
	}
	// a session discovered from a transcript file (stale) wakes up as idle on its first real event
	if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return store.Sessions.Insert(ctx, tx, store.Session{ID: "T1", ClaudeSessionID: "T", Status: contract.SessionStatusStale, StartedAt: 1, LastEventAt: 1, DiscoveredVia: "transcript_stat"})
	}); err != nil {
		t.Fatal(err)
	}
	r.send("Notification", "T", map[string]any{"notification_type": "permission_prompt", "message": "m"})
	if got := r.session("T"); got.Status != contract.SessionStatusIdle {
		t.Fatalf("stale session woke up as %s", got.Status)
	}
}

func TestRawFramesAreStoredRedactedAndWithoutContent(t *testing.T) {
	r := newRig(t)
	tok := "ghp_" + strings.Repeat("aB3dE5fG7h", 4)
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	r.send("PostToolUse", "S", map[string]any{"tool_name": "Write", "tool_input": map[string]any{"file_path": "/a", "content": "SECRETFILE"},
		"tool_response": map[string]any{"stdout": "SECRETOUT " + tok}, "x_new_field": "kept " + tok})
	var frames []string
	rows, _ := r.st.Read().QueryContext(ctx, `SELECT frame FROM raw_hook_events ORDER BY received_at`)
	for rows.Next() {
		var f string
		_ = rows.Scan(&f)
		frames = append(frames, f)
	}
	_ = rows.Close()
	if len(frames) != 2 {
		t.Fatalf("frames %d", len(frames))
	}
	all := strings.Join(frames, "\n")
	for _, bad := range []string{"SECRETFILE", "SECRETOUT", tok} {
		if strings.Contains(all, bad) {
			t.Errorf("%q persisted in raw_hook_events", bad)
		}
	}
	if n := r.count(`SELECT count(*) FROM raw_hook_events WHERE parse_status='unknown_fields'`); n != 1 {
		t.Fatalf("unknown-field frame not flagged: %d", n)
	}
}

func TestPipelineBatchesConcurrentFramesAndIsolatesFailures(t *testing.T) {
	failTool := "Boom"
	r := newRig(t, rigOpts{toolEvents: toolSink(func(ev ingest.ToolEvent) error {
		if ev.Tool == failTool {
			return fmt.Errorf("sink exploded")
		}
		return nil
	})})
	r.send("SessionStart", "S", map[string]any{"source": "startup"})
	var wg sync.WaitGroup
	for i := 0; i < 150; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r.send("PostToolUse", "S", map[string]any{"tool_name": "Bash", "tool_use_id": fmt.Sprint(i), "tool_input": map[string]any{"command": fmt.Sprint("c", i)}})
		}()
	}
	wg.Wait()
	if n := r.count(`SELECT count(*) FROM events WHERE type='tool.succeeded'`); n != 150 {
		t.Fatalf("stored %d of 150", n)
	}
	// one failing frame inside a batch loses only itself, including its partial writes
	var mu sync.Mutex
	var errs []error
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			tool := "Bash"
			if i == 7 {
				tool = failTool
			}
			p := map[string]any{"hook_event_name": "PostToolUse", "session_id": "S", "cwd": r.cwd, "tool_name": tool, "tool_input": map[string]any{"command": fmt.Sprint("d", i)}}
			rawB, _ := jsonMarshal(p)
			ev := "PostToolUse"
			mono := r.mono.Add(1)
			fr := ipcFrame(ev, rawB, mono, r.pid)
			if err := r.pipe.Process(ctx, fr, ipcMeta(fr, time.Now())); err != nil {
				mu.Lock()
				errs = append(errs, err)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if len(errs) != 1 {
		t.Fatalf("expected exactly one failed frame, got %v", errs)
	}
	if n := r.count(`SELECT count(*) FROM events WHERE type='tool.succeeded'`); n != 150+19 {
		t.Fatalf("neighbours of the failing frame were lost: %d", n)
	}
	processed, dropped, failed := r.pipe.Stats()
	if dropped != 0 || failed != 1 || processed < 170 {
		t.Fatalf("stats processed=%d dropped=%d failed=%d", processed, dropped, failed)
	}
}

type toolSink func(ingest.ToolEvent) error

func (f toolSink) OnToolEvent(_ context.Context, _ *sql.Tx, ev ingest.ToolEvent) error { return f(ev) }
