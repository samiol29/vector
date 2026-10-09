//go:build e2e

package e2e

import (
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

func TestStreamResumesWithoutGapOrDuplicate(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	c := startClaude(t, d)
	s := newSession(t, 1, newProject(t))
	s.start(c, "startup")
	s.tool(c, "Bash", map[string]any{"command": "a"}, "t1")
	st.wait(20*time.Second, nil, "tool.succeeded")
	seen := st.all()
	cursor := seen[len(seen)-1].Seq
	st.cancel() // the phone loses the network

	for i := 0; i < 5; i++ { // things happen while it is away
		s.tool(c, "Bash", map[string]any{"command": fmt.Sprintf("away-%d", i)}, fmt.Sprintf("away%d", i))
	}
	back := ph.stream(fmt.Sprint(cursor))
	until(t, "the missed events", 20*time.Second, func() bool { return len(back.ofType("tool.succeeded")) == 5 })
	prev := cursor
	for _, e := range back.all() {
		if e.Seq != prev+1 {
			t.Fatalf("gap or duplicate: %d after %d", e.Seq, prev)
		}
		prev = e.Seq
	}
	if len(back.resetsSeen()) != 0 {
		t.Fatal("a valid cursor must not produce a reset")
	}
}

func TestACursorTheServerCannotHonourForcesAResetAndASnapshot(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	c := startClaude(t, d)
	s := newSession(t, 1, newProject(t))
	s.start(c, "startup")
	snap := ph.snapshot()
	st := ph.stream(fmt.Sprint(snap.LastSeq + 100000)) // from the future: another database, or a restored backup
	until(t, "a reset", 15*time.Second, func() bool { return len(st.resetsSeen()) == 1 })
	if r := st.resetsSeen()[0]; r.LastSeq < snap.LastSeq || r.LastSeq != ph.snapshot().LastSeq {
		t.Fatalf("reset says last_seq %d, snapshot says %d", r.LastSeq, ph.snapshot().LastSeq)
	}
	// the client refetches the snapshot and resumes from its last_seq
	again := ph.stream(fmt.Sprint(snap.LastSeq))
	s.tool(c, "Bash", map[string]any{"command": "x"}, "tx")
	again.wait(20*time.Second, nil, "tool.succeeded")
	if len(again.resetsSeen()) != 0 {
		t.Fatal("resuming from last_seq must not reset")
	}
}

func TestRevokedDeviceLosesTheTokenAndTheStreamAtOnce(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	if code, _ := ph.get("/snapshot"); code != 200 {
		t.Fatal("snapshot")
	}
	if out, code := d.cli("revoke", ph.id); code != 0 {
		t.Fatalf("revoke: %d %s", code, out)
	}
	if code, _ := ph.get("/snapshot"); code != 401 {
		t.Fatalf("a revoked device's token must stop working, got %d", code)
	}
	select {
	case <-st.closed:
	case <-time.After(15 * time.Second):
		t.Fatal("the revoked device's stream stayed open")
	}
	// it cannot sign its way back in either
	_, b := d.call("", "POST", "/auth/challenge", contract.ChallengeRequest{DeviceID: ph.id, Purpose: contract.ChallengePurposeSession}, nil)
	var ch contract.Challenge
	_ = json.Unmarshal(b, &ch)
	code, _ := d.call("", "POST", "/auth/session", contract.SessionRequest{DeviceID: ph.id, Challenge: ch.Challenge, IssuedAt: time.Now().Unix(), Signature: sig64(ph.dev, []byte("x"))}, nil)
	if code == 200 {
		t.Fatal("a revoked device obtained a session")
	}
}

func TestCleanShutdownReleasesHeldRequestsAndExitsZero(t *testing.T) {
	h := newHeld(t, opts{})
	ch, id := h.request(t, "held-at-shutdown", nil)
	if code := h.d.stop(); code != 0 {
		t.Fatalf("SIGTERM exit code %d\n%s", code, h.d.logs.String())
	}
	r := waitReply(t, ch)
	if r.Stdout != "" || r.Exit != 0 {
		t.Fatalf("a held shim must be released to the native prompt: %+v", r)
	}
	h.d.restart()
	h.ph.login()
	if p := h.ph.detail(id).Permission; p.State != contract.PermissionStateReleased {
		t.Fatalf("after a clean stop the request is %s", p.State)
	}
}

func TestMacRestartKeepsEveryHookReplaysTheSpoolAndReleasesPendingRequests(t *testing.T) {
	h := newHeld(t, opts{})
	h.s.tool(h.c, "Bash", map[string]any{"command": "before"}, "tb")
	h.st.wait(20*time.Second, nil, "tool.succeeded")
	ch, id := h.request(t, "pending-at-crash", nil)
	h.d.kill9()
	waitReply(t, ch)

	// Claude keeps working while the daemon is down: every hook spools
	const backlog = 300
	for i := 0; i < backlog; i++ {
		<-h.c.send("PostToolUse", h.s.p("PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": fmt.Sprintf("down-%d", i)}, "tool_use_id": fmt.Sprintf("d%d", i), "tool_response": map[string]any{}}), "")
	}
	h.d.restart() // launchd bootstrap
	h.ph.login()
	_ = h.ph.stream("")
	until(t, "the spool to replay", 60*time.Second, func() bool {
		return len(h.ph.eventsOf("tool.succeeded")) >= backlog+1 // the one from before the crash plus every spooled hook
	})
	p := h.ph.detail(id).Permission
	if p.State != contract.PermissionStateReleased || p.ReleaseReason == nil || *p.ReleaseReason != contract.ReleaseReasonDaemonRestart {
		t.Fatalf("pending request after a crash: %+v", p)
	}
	if len(h.ph.eventsOf("daemon.crash_recovered")) == 0 {
		t.Fatal("a crash must be recorded as daemon.crash_recovered")
	}
	if code, _ := h.ph.get("/snapshot"); code != 200 {
		t.Fatal("snapshot after restart")
	}
}

// eventsOf returns the tool summaries of events of one type, newest page first (enough for the scenario).
func (p *phone) eventsOf(typ string) []string {
	p.t.Helper()
	var out []string
	before := ""
	for page := 0; page < 20; page++ {
		path := "/events?type=" + typ + "&limit=200"
		if before != "" {
			path += "&before_seq=" + before
		}
		code, b := p.get(path)
		var l contract.EventList
		if code != 200 || json.Unmarshal(b, &l) != nil {
			p.t.Fatalf("events: %d %s", code, b)
		}
		if len(l.Events) == 0 {
			break
		}
		for _, e := range l.Events {
			out = append(out, summaryOf(e))
		}
		before = fmt.Sprint(l.Events[len(l.Events)-1].Seq)
	}
	return out
}

func summaryOf(e contract.EventEnvelope) string {
	var m struct {
		Summary string `json:"summary"`
	}
	_ = json.Unmarshal(e.Data, &m)
	return m.Summary
}
