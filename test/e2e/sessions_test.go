//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

func TestHappyPath(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	c := startClaude(t, d)
	proj := newProject(t)
	s := newSession(t, 1, proj)

	for _, r := range []reply{s.start(c, "startup"), c.call("UserPromptSubmit", s.p("UserPromptSubmit", map[string]any{"prompt": "do the thing"}))} {
		if r.Exit != 0 || r.Stdout != "" {
			t.Fatalf("an observation hook must exit 0 and print nothing: %+v", r)
		}
	}
	s.tool(c, "Bash", map[string]any{"command": "ls"}, "toolu_1")
	c.call("Stop", s.p("Stop", map[string]any{"last_assistant_message": "done", "stop_hook_active": false}))
	st.wait(20*time.Second, nil, "turn.completed")
	c.call("SessionEnd", s.p("SessionEnd", map[string]any{"reason": "prompt_input_exit"}))
	st.wait(20*time.Second, nil, "session.ended")

	// events arrive in sequence order, once each, for this session only
	var last int64
	var types []string
	for _, e := range st.all() {
		if e.Seq <= last {
			t.Fatalf("event %d after %d: stream out of order or duplicated", e.Seq, last)
		}
		last = e.Seq
		types = append(types, e.Type)
	}
	want := []string{"session.started", "prompt.submitted", "tool.started", "tool.succeeded", "turn.completed", "session.ended"}
	i := 0
	for _, ty := range types {
		if i < len(want) && ty == want[i] {
			i++
		}
	}
	if i != len(want) {
		t.Fatalf("event order %v does not contain %v in order", types, want)
	}
	snap := ph.snapshot()
	var found bool
	for _, x := range snap.Sessions {
		if x.ClaudeSessionID == s.id {
			found = true
			if x.Status != contract.SessionStatusEnded {
				t.Errorf("status = %s", x.Status)
			}
		}
	}
	if !found {
		t.Fatalf("session missing from the snapshot: %+v", snap.Sessions)
	}
	// the prompt itself never reaches the store or the stream
	for _, e := range st.all() {
		if strings.Contains(string(e.Data), "do the thing") {
			t.Fatalf("prompt text leaked into %s", e.Type)
		}
	}
}

func sessionStatus(ph *phone, claudeID string) (contract.SessionSummary, bool) {
	for _, x := range ph.snapshot().Sessions {
		if x.ClaudeSessionID == claudeID {
			return x, true
		}
	}
	return contract.SessionSummary{}, false
}

func TestFiveConcurrentSessionsStayIsolatedAndOrdered(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	proj := newProject(t)
	type run struct {
		c *claude
		s *session
	}
	var runs []run
	for i := 1; i <= 5; i++ {
		runs = append(runs, run{startClaude(t, d), newSession(t, i, proj)})
	}
	done := make(chan struct{}, len(runs))
	for _, r := range runs {
		go func() {
			defer func() { done <- struct{}{} }()
			r.s.start(r.c, "startup")
			for n := 0; n < 4; n++ {
				r.s.tool(r.c, "Bash", map[string]any{"command": fmt.Sprintf("echo %d", n)}, fmt.Sprintf("toolu_%d", n))
			}
		}()
	}
	for range runs {
		<-done
	}
	until(t, "every tool event", 30*time.Second, func() bool { return len(st.ofType("tool.succeeded")) == 20 })
	bySession := map[string][]contract.EventEnvelope{}
	var last int64
	for _, e := range st.all() {
		if e.Seq <= last {
			t.Fatalf("stream order broken at %d", e.Seq)
		}
		last = e.Seq
		if e.SessionID != nil {
			bySession[*e.SessionID] = append(bySession[*e.SessionID], e)
		}
	}
	if len(bySession) != 5 {
		t.Fatalf("events for %d sessions, want 5", len(bySession))
	}
	for id, evs := range bySession {
		started, ok := 0, true
		for _, e := range evs {
			if e.Type == "session.started" {
				started++
			}
			if e.Type == "tool.succeeded" && started == 0 {
				ok = false
			}
		}
		if started != 1 || !ok {
			t.Errorf("session %s: %d starts, ordering ok=%v", id, started, ok)
		}
	}
	if n := len(ph.snapshot().Sessions); n != 5 {
		t.Fatalf("snapshot lists %d sessions, want 5", n)
	}
}

func TestClearResumeAndForkLineage(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	c := startClaude(t, d)
	proj := newProject(t)

	a := newSession(t, 1, proj)
	a.start(c, "startup")
	// /clear ends the session with reason "clear" and starts a new one
	c.call("SessionEnd", a.p("SessionEnd", map[string]any{"reason": "clear"}))
	b := newSession(t, 2, proj)
	b.start(c, "clear")
	// a fork is a fresh id started from a resume
	f := newSession(t, 3, proj)
	f.start(c, "resume")
	until(t, "three sessions", 20*time.Second, func() bool { return len(st.ofType("session.started")) == 3 })

	first, _ := sessionStatus(ph, a.id)
	if first.Status != contract.SessionStatusEnded || first.EndReason == nil || *first.EndReason != "clear" {
		t.Fatalf("the cleared session: %+v", first)
	}
	for _, x := range []*session{b, f} {
		if got, ok := sessionStatus(ph, x.id); !ok || got.Status == contract.SessionStatusEnded {
			t.Fatalf("session %s should be live: %+v %v", x.id, got, ok)
		}
	}
	srcs := map[string]bool{}
	for _, e := range st.ofType("session.started") {
		var ds contract.DataSessionStarted
		_ = jsonUnmarshal(e.Data, &ds)
		srcs[ds.Source] = true
	}
	for _, want := range []string{"startup", "clear", "resume"} {
		if !srcs[want] {
			t.Errorf("no session.started with source %q (%v)", want, srcs)
		}
	}
}

func TestRemoteControlBridgeIDIsExposed(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	c := startClaude(t, d)
	proj := newProject(t)
	s := newSession(t, 1, proj)
	r := <-c.send("SessionStart", s.p("SessionStart", map[string]any{"source": "startup"}), "session_01UgTestBridgeId")
	if r.Exit != 0 {
		t.Fatal(r)
	}
	until(t, "the bridge id", 20*time.Second, func() bool {
		x, ok := sessionStatus(ph, s.id)
		return ok && x.BridgeSessionID != nil && *x.BridgeSessionID == "session_01UgTestBridgeId" && x.RemoteControlURL != nil && strings.Contains(*x.RemoteControlURL, "session_01UgTestBridgeId")
	})
}

func TestSubagentNestingAndStopFailure(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	c := startClaude(t, d)
	s := newSession(t, 1, newProject(t))
	s.start(c, "startup")
	c.call("SubagentStart", s.p("SubagentStart", map[string]any{"agent_id": "a0000000000000001", "agent_type": "general-purpose"}))
	c.call("PreToolUse", s.p("PreToolUse", map[string]any{"tool_name": "Read", "tool_input": map[string]any{"file_path": "/tmp/x"}, "tool_use_id": "toolu_sub", "agent_id": "a0000000000000001"}))
	c.call("SubagentStop", s.p("SubagentStop", map[string]any{"agent_id": "a0000000000000001", "agent_type": "general-purpose", "agent_transcript_path": "/tmp/t.jsonl"}))
	st.wait(20*time.Second, nil, "subagent.started")
	st.wait(20*time.Second, nil, "subagent.completed")
	c.call("StopFailure", s.p("StopFailure", map[string]any{"error": "rate_limit", "error_type": "rate_limit", "error_details": "429"}))
	e := st.wait(20*time.Second, nil, "turn.failed")
	var df contract.DataTurnFailed
	_ = jsonUnmarshal(e.Data, &df)
	if df.ErrorType == "" {
		t.Fatalf("turn.failed carries no error type: %s", e.Data)
	}
	x, _ := sessionStatus(ph, s.id)
	if x.Status == contract.SessionStatusWorking {
		t.Fatalf("a failed turn must not leave the session working: %s", x.Status)
	}
}

func TestSchemaDriftIsRecordedNotFatal(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	c := startClaude(t, d)
	s := newSession(t, 1, newProject(t))
	s.start(c, "startup")
	// a required field renamed, and an event the adapter has never heard of
	bad := s.p("PreToolUse", map[string]any{"tool_nom": "Bash", "tool_input": map[string]any{"command": "ls"}, "tool_use_id": "toolu_x"})
	if r := c.call("PreToolUse", bad); r.Exit != 0 || r.Stdout != "" {
		t.Fatalf("drift must never break Claude: %+v", r)
	}
	if r := c.call("BrandNewEvent", s.p("BrandNewEvent", map[string]any{"novel": true})); r.Exit != 0 || r.Stdout != "" {
		t.Fatalf("an unknown event must be harmless: %+v", r)
	}
	st.wait(20*time.Second, nil, "hook.parse_error")
	st.wait(20*time.Second, nil, "claude.unknown_event")
	// and the daemon still works afterwards
	s.tool(c, "Bash", map[string]any{"command": "ls"}, "toolu_ok")
	st.wait(20*time.Second, nil, "tool.succeeded")
	code, b := ph.get("/health")
	if code != 200 || !strings.Contains(string(b), "parse_errors_24h") {
		t.Fatalf("health: %d %s", code, b)
	}
}

func TestManySessionsKeepPerSessionOrder(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	proj := newProject(t)
	const sessions, tools = 10, 15
	done := make(chan struct{}, sessions)
	for i := 1; i <= sessions; i++ {
		c, s := startClaude(t, d), newSession(t, i, proj)
		go func() {
			defer func() { done <- struct{}{} }()
			s.start(c, "startup")
			for n := 0; n < tools; n++ {
				pre := c.send("PreToolUse", s.p("PreToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": fmt.Sprintf("c%d", n)}, "tool_use_id": fmt.Sprintf("t%d", n)}), "")
				<-pre
				<-c.send("PostToolUse", s.p("PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": fmt.Sprintf("c%d", n)}, "tool_use_id": fmt.Sprintf("t%d", n), "tool_response": map[string]any{}}), "")
			}
		}()
	}
	for i := 0; i < sessions; i++ {
		<-done
	}
	until(t, "all events", 60*time.Second, func() bool { return len(st.ofType("tool.succeeded")) == sessions*tools })
	var last int64
	started := map[string]bool{}
	for _, e := range st.all() {
		if e.Seq <= last {
			t.Fatalf("seq %d after %d", e.Seq, last)
		}
		last = e.Seq
		if e.SessionID == nil {
			continue
		}
		if e.Type == "session.started" {
			started[*e.SessionID] = true
		} else if strings.HasPrefix(e.Type, "tool.") && !started[*e.SessionID] {
			t.Fatalf("%s before its session started", e.Type)
		}
	}
	if got := len(ph.snapshot().Sessions); got != sessions {
		t.Fatalf("snapshot has %d sessions, want %d (no leakage or loss)", got, sessions)
	}
}

func TestClaudeExitWithoutSessionEndIsLostThenProcessChanged(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	c1 := startClaude(t, d)
	s := newSession(t, 1, newProject(t))
	s.start(c1, "startup")
	s.tool(c1, "Bash", map[string]any{"command": "ls"}, "toolu_1")
	st.wait(20*time.Second, nil, "tool.succeeded")

	c1.kill()                                            // no SessionEnd: the terminal was closed
	st.wait(30*time.Second, nil, "session.process_lost") // within one 10 s sweep
	if x, _ := sessionStatus(ph, s.id); x.Status != contract.SessionStatusLost {
		t.Fatalf("status after the process died: %s", x.Status)
	}

	// `claude --resume` in a new terminal: same session id, new process
	c2 := startClaude(t, d)
	s.start(c2, "resume")
	st.wait(20*time.Second, nil, "session.process_changed")
	until(t, "the session to come back", 20*time.Second, func() bool {
		x, ok := sessionStatus(ph, s.id)
		return ok && x.Status != contract.SessionStatusLost && x.Status != contract.SessionStatusEnded
	})
}

func jsonUnmarshal(raw json.RawMessage, v any) error { return json.Unmarshal(raw, v) }
