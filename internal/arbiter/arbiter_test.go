package arbiter_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/arbiter"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/store"
)

func jsonEq(t *testing.T, got json.RawMessage, want string) {
	t.Helper()
	var a, b any
	if err := json.Unmarshal(got, &a); err != nil {
		t.Fatalf("output is not JSON: %q", got)
	}
	_ = json.Unmarshal([]byte(want), &b)
	ga, _ := json.Marshal(a)
	gb, _ := json.Marshal(b)
	if string(ga) != string(gb) {
		t.Fatalf("\n got %s\nwant %s", ga, gb)
	}
}

const (
	allowOnce = `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}`
	denyOut   = `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied from Vector"}}}`
)

// ---------------------------------------------------------------- hold conditions (§7.2)

func TestHeldRequestIsPendingWithSpecDefaults(t *testing.T) {
	e := newEnv(t)
	h := e.begin("Bash", bashInput, "default", nil)
	if h.err != nil {
		t.Fatal(h.err)
	}
	if h.ps.HoldSeconds() != 60 {
		t.Fatalf("hold %d", h.ps.HoldSeconds())
	}
	r := e.req(h.id)
	if r.State != contract.PermissionStatePending || r.HoldSeconds != 60 || r.ExpiresAt-r.RequestedAt != 60_000 || r.ToolName != "Bash" || r.InputHash == "" {
		t.Fatalf("%+v", r)
	}
	if e.sessionStatus() != contract.SessionStatusAwaitingPermission {
		t.Fatalf("session %s", e.sessionStatus())
	}
	if e.pub.count("permission.requested") != 1 {
		t.Fatalf("%v", e.pub.types())
	}
	e.notif.mu.Lock()
	n := len(e.notif.requests)
	e.notif.mu.Unlock()
	_ = n
}

func TestHoldIsClamped(t *testing.T) {
	for _, c := range []struct{ hold, max, want int }{{0, 0, 60}, {90, 0, 90}, {500, 0, 120}, {100, 80, 80}, {30, 500, 30}} {
		e := newEnv(t, func(cfg *arbiter.Config) { cfg.Policy.HoldSeconds, cfg.Policy.HoldSecondsMax = c.hold, c.max })
		h := e.begin("Bash", bashInput, "default", nil)
		if h.err != nil || h.ps.HoldSeconds() != c.want {
			t.Errorf("%+v: hold %v err %v", c, h.ps, h.err)
		}
	}
}

func TestReleasedImmediately(t *testing.T) {
	cases := []struct {
		name   string
		setup  func(e *env)
		opts   []envOpt
		reason contract.ReleaseReason
	}{
		{"owner at the desk", func(e *env) { e.pres.active.Store(true) }, nil, contract.ReleaseReasonPresence},
		{"no deliverable alert route", func(e *env) { e.routes.ok.Store(false) }, nil, contract.ReleaseReasonNoDevice},
		{"never_remote", nil, []envOpt{func(c *arbiter.Config) { c.Policy.NeverRemote = []string{"Bash(npm install *)"} }}, contract.ReleaseReasonNeverRemote},
		{"project is native_only", func(e *env) { e.setPolicy(contract.ApprovalPolicyNativeOnly) }, nil, contract.ReleaseReasonPolicy},
		{"storage degraded", func(e *env) { e.st.MarkCorruptForTest(errors.New("disk")) }, nil, contract.ReleaseReasonDegraded},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t, c.opts...)
			// the first frame creates the session and its project; the policy needs both to exist
			if c.setup != nil {
				e.seed()
				c.setup(e)
			}
			h := e.begin("Bash", bashInput, "default", nil)
			if !errors.Is(h.err, arbiter.ErrNoDecision) {
				t.Fatalf("expected no decision, got %v", h.err)
			}
			if c.reason == contract.ReleaseReasonDegraded {
				return // nothing can be stored, which is the point
			}
			id := e.latestRequestID()
			r := e.req(id)
			if r.State != contract.PermissionStateReleased || r.ReleaseReason == nil || *r.ReleaseReason != c.reason || r.HoldSeconds != 0 {
				t.Fatalf("%+v", r)
			}
			if e.arb.Held() != 0 || e.clk.active() != 0 {
				t.Fatal("an immediately released request must not be held or timed")
			}
			if e.sessionStatus() == contract.SessionStatusAwaitingPermission {
				t.Fatal("a request that was never held must not make the session awaiting_permission")
			}
			if e.pub.count("permission.released") != 1 {
				t.Fatalf("%v", e.pub.types())
			}
		})
	}
}

func TestUnavailablePresenceOrRoutesNeverHold(t *testing.T) {
	e := newEnv(t, func(c *arbiter.Config) { c.Presence, c.Routes = nil, nil })
	if h := e.begin("Bash", bashInput, "default", nil); !errors.Is(h.err, arbiter.ErrNoDecision) {
		t.Fatalf("%v", h.err)
	}
	e2 := newEnv(t, func(c *arbiter.Config) { c.Routes = nil })
	if h := e2.begin("Bash", bashInput, "default", nil); !errors.Is(h.err, arbiter.ErrNoDecision) {
		t.Fatalf("a daemon with no alert-route source (phase 12 not wired) must not hold: %v", h.err)
	}
}

func (e *env) seed() {
	e.t.Helper()
	f, m := e.frame("SessionStart", false, map[string]any{"source": "startup"})
	if err := e.pipe.Process(bg, f, m); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) setPolicy(p contract.ApprovalPolicy) {
	e.t.Helper()
	s, err := store.Sessions.ByClaudeID(bg, e.st.Read(), claudeSession)
	if err != nil || s.ProjectID == nil {
		e.t.Fatalf("session has no project: %v %+v", err, s)
	}
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		return store.Projects.UpdateSettings(ctx, tx, *s.ProjectID, store.ProjectSettings{ApprovalPolicy: &p}, e.clk.Now().UnixMilli())
	}); err != nil {
		e.t.Fatal(err)
	}
}

// ---------------------------------------------------------------- malformed input fails closed

func TestMalformedRequestsGetNoDecisionAndNoRow(t *testing.T) {
	e := newEnv(t)
	bad := []struct {
		name string
		f    func() (ipc.Frame, ipc.Meta)
	}{
		{"tool_input is not an object", func() (ipc.Frame, ipc.Meta) {
			return e.frame("PermissionRequest", true, map[string]any{"tool_name": "Bash", "tool_input": "ls"})
		}},
		{"no tool_name", func() (ipc.Frame, ipc.Meta) {
			return e.frame("PermissionRequest", true, map[string]any{"tool_input": map[string]any{"command": "ls"}})
		}},
		{"no tool_input", func() (ipc.Frame, ipc.Meta) {
			return e.frame("PermissionRequest", true, map[string]any{"tool_name": "Bash"})
		}},
		{"wrong hook name", func() (ipc.Frame, ipc.Meta) {
			return e.frame("PreToolUse", true, map[string]any{"tool_name": "Bash", "tool_input": map[string]any{"command": "ls"}})
		}},
		{"garbage raw", func() (ipc.Frame, ipc.Meta) {
			f, m := e.frame("PermissionRequest", true, map[string]any{})
			f.Raw = json.RawMessage(`[1,2,3]`)
			return f, m
		}},
	}
	for _, c := range bad {
		f, m := c.f()
		ps, err := e.arb.BeginPermission(bg, f, m, ipc.PeerCred{})
		if ps != nil || !errors.Is(err, arbiter.ErrNoDecision) {
			t.Errorf("%s: %v %v", c.name, ps, err)
		}
	}
	if n := e.count(`SELECT count(*) FROM permission_requests`); n != 0 {
		t.Fatalf("%d rows for malformed requests", n)
	}
	if e.arb.Held() != 0 {
		t.Fatal("held")
	}
}

func TestIngestFailureMeansNoDecision(t *testing.T) {
	e := newEnv(t)
	f, m := e.permFrame("Bash", bashInput, "default", nil)
	e.cancelPl() // the pipeline is gone: the frame cannot be recorded
	e.pipe.Wait()
	ctx, cancel := context.WithTimeout(bg, 200*time.Millisecond)
	defer cancel()
	ps, err := e.arb.BeginPermission(ctx, f, m, ipc.PeerCred{})
	if ps != nil || !errors.Is(err, arbiter.ErrNoDecision) || e.arb.Held() != 0 {
		t.Fatalf("%v %v", ps, err)
	}
}

func TestStorageFailureWhilePersistingMeansNoDecision(t *testing.T) {
	e := newEnv(t)
	e.seed()
	e.st.MarkCorruptForTest(errors.New("disk full"))
	h := e.begin("Bash", bashInput, "default", nil)
	if !errors.Is(h.err, arbiter.ErrNoDecision) || e.arb.Held() != 0 {
		t.Fatalf("%v", h.err)
	}
}

// ---------------------------------------------------------------- the five decisions (§7.3)

func TestPhoneDenyWins(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	if _, err := p.decide(h.id, dopts{kind: contract.DecisionKindDeny, purpose: contract.KeyPurposeDevice}); err != nil {
		t.Fatal(err)
	}
	jsonEq(t, h.result(t), denyOut)
	r := e.req(h.id)
	if r.State != contract.PermissionStateDelivered || r.ReleaseReason != nil {
		t.Fatalf("%+v", r)
	}
	if e.decisions() != 1 || e.pub.count("permission.delivered") != 1 {
		t.Fatal("exactly one durable decision and one event expected")
	}
	if e.sessionStatus() != contract.SessionStatusWorking {
		t.Fatalf("after a decision the turn continues: %s", e.sessionStatus())
	}
	e.notif.mu.Lock()
	defer e.notif.mu.Unlock()
	if len(e.notif.requests) != 1 {
		t.Fatalf("the phone was not notified of the held request")
	}
}

func TestPhoneDenyInterruptReturnsSessionToIdle(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	note := "use pnpm instead"
	if _, err := p.decide(h.id, dopts{kind: contract.DecisionKindDenyInterrupt, purpose: contract.KeyPurposeDevice, note: &note}); err != nil {
		t.Fatal(err)
	}
	jsonEq(t, h.result(t), `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied from Vector: use pnpm instead","interrupt":true}}}`)
	if e.sessionStatus() != contract.SessionStatusIdle {
		t.Fatalf("deny+interrupt emits no Stop, so the decision itself returns the session to idle: %s", e.sessionStatus())
	}
}

func TestPhoneAllowWins(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	if _, err := p.decide(h.id, dopts{}); err != nil {
		t.Fatal(err)
	}
	jsonEq(t, h.result(t), allowOnce)
}

func TestAllowForSessionForcesSessionDestination(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", addRules) // the suggestion says destination: localSettings
	if _, err := p.decide(h.id, dopts{kind: contract.DecisionKindAllowSessionRule}); err != nil {
		t.Fatal(err)
	}
	jsonEq(t, h.result(t), `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[
		{"type":"addRules","behavior":"allow","destination":"session","rules":[{"toolName":"Bash","ruleContent":"npm install:*"}]}]}}}`)
}

func TestAllowAcceptEditsOnlySetsThatMode(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Edit", map[string]any{"file_path": "/tmp/x.go", "old_string": "a", "new_string": "b"}, "default", nil)
	if _, err := p.decide(h.id, dopts{kind: contract.DecisionKindAllowAcceptEdits}); err != nil {
		t.Fatal(err)
	}
	jsonEq(t, h.result(t), `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"acceptEdits","destination":"session"}]}}}`)
}

func TestUnsupportedDecisionsAreRejectedWithoutBurningTheChallenge(t *testing.T) {
	cases := []struct {
		name  string
		tool  string
		mode  string
		sugg  any
		input map[string]any
		kind  contract.DecisionKind
	}{
		{"session rule without suggestions", "Bash", "default", nil, bashInput, contract.DecisionKindAllowSessionRule},
		{"session rule from a setMode suggestion", "Bash", "default", []any{map[string]any{"type": "setMode", "mode": "bypassPermissions", "destination": "session"}}, bashInput, contract.DecisionKindAllowSessionRule},
		{"session rule from a deny rule", "Bash", "default", []any{map[string]any{"type": "addRules", "behavior": "deny", "rules": []any{map[string]any{"toolName": "Bash"}}}}, bashInput, contract.DecisionKindAllowSessionRule},
		{"session rule suggestion without rules", "Bash", "default", []any{map[string]any{"type": "addRules", "behavior": "allow"}}, bashInput, contract.DecisionKindAllowSessionRule},
		{"session rule suggestion is not an array", "Bash", "default", map[string]any{"type": "addRules"}, bashInput, contract.DecisionKindAllowSessionRule},
		{"session rule suggestion carries a secret", "Bash", "default", []any{map[string]any{"type": "addRules", "behavior": "allow", "rules": []any{map[string]any{"toolName": "Bash", "ruleContent": "curl -H 'Authorization: Bearer abcdefghijklmnopqrstuvwxyz123456' x"}}}}, bashInput, contract.DecisionKindAllowSessionRule},
		{"accept edits for a Bash request", "Bash", "default", nil, bashInput, contract.DecisionKindAllowAcceptEdits},
		{"accept edits in plan mode", "Edit", "plan", nil, map[string]any{"file_path": "/a"}, contract.DecisionKindAllowAcceptEdits},
		{"accept edits when already acceptEdits", "Edit", "acceptEdits", nil, map[string]any{"file_path": "/a"}, contract.DecisionKindAllowAcceptEdits},
		{"accept edits in bypass mode", "Write", "bypassPermissions", nil, map[string]any{"file_path": "/a"}, contract.DecisionKindAllowAcceptEdits},
		{"unknown kind", "Bash", "default", nil, bashInput, contract.DecisionKind("allow_forever")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			p := e.pair()
			h := e.begin(c.tool, c.input, c.mode, c.sugg)
			if h.err != nil {
				t.Fatal(h.err)
			}
			ch := p.challenge(h.id)
			_, err := p.decide(h.id, dopts{kind: c.kind, challenge: ch})
			if err == nil {
				t.Fatal("unsupported decision accepted")
			}
			if e.decisions() != 0 || e.req(h.id).State != contract.PermissionStatePending || e.usedChallenges() != 0 {
				t.Fatal("a rejected decision changed state or burned its challenge")
			}
			// the request is still answerable with the same challenge
			if _, err := p.decide(h.id, dopts{challenge: ch}); err != nil {
				t.Fatalf("challenge unusable after a rejection: %v", err)
			}
			jsonEq(t, h.result(t), allowOnce)
		})
	}
}

// ---------------------------------------------------------------- native answers (§7.2 c, e)

func TestNativeAllowWinsAndCorrelatesOutcome(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	e.toolEvent("PostToolUse", "Bash", bashInput)
	h.none(t)
	r := e.req(h.id)
	if r.State != contract.PermissionStateReleased || *r.ReleaseReason != contract.ReleaseReasonNativeAnswered || r.Outcome == nil || *r.Outcome != contract.PermissionOutcomeSucceeded {
		t.Fatalf("%+v", r)
	}
	if e.sessionStatus() == contract.SessionStatusAwaitingPermission {
		t.Fatal("session still awaiting")
	}
	// a phone decision that arrives afterwards is 409 and is never recorded as an approval
	_, err := p.decide(h.id, dopts{})
	wantAuthErr(t, err, 409, contract.ErrorCodeConflict)
	if e.decisions() != 0 {
		t.Fatal("native answer turned into a phone approval")
	}
	if e.pub.count("permission.released") != 1 || e.pub.count("permission.outcome") != 1 {
		t.Fatalf("%v", e.pub.types())
	}
}

func TestNativeAnswerMatchesOnlyTheSameToolCall(t *testing.T) {
	e := newEnv(t)
	h := e.begin("Bash", bashInput, "default", nil)
	e.toolEvent("PostToolUse", "Bash", map[string]any{"command": "something else"}) // other input
	e.toolEvent("PostToolUse", "Read", bashInput)                                   // other tool
	if e.req(h.id).State != contract.PermissionStatePending {
		t.Fatal("an unrelated tool call released the request")
	}
	e.clk.Advance(61 * time.Second)
	h.none(t)
}

func TestNativeAnswerFailureOutcome(t *testing.T) {
	e := newEnv(t)
	h := e.begin("Bash", bashInput, "default", nil)
	e.toolEvent("PostToolUseFailure", "Bash", bashInput)
	h.none(t)
	if r := e.req(h.id); r.Outcome == nil || *r.Outcome != contract.PermissionOutcomeFailed {
		t.Fatalf("%+v", r)
	}
}

func TestDeliveredRequestGetsOutcomeWithinWindowOnly(t *testing.T) {
	for _, c := range []struct {
		name    string
		wait    time.Duration
		hook    string
		input   map[string]any
		outcome *contract.PermissionOutcome
	}{
		{"success", 5 * time.Second, "PostToolUse", bashInput, outcomeP(contract.PermissionOutcomeSucceeded)},
		{"failure", 5 * time.Second, "PostToolUseFailure", bashInput, outcomeP(contract.PermissionOutcomeFailed)},
		{"too late", 121 * time.Second, "PostToolUse", bashInput, nil},
		{"different input", 5 * time.Second, "PostToolUse", map[string]any{"command": "other"}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			p := e.pair()
			h := e.begin("Bash", bashInput, "default", nil)
			if _, err := p.decide(h.id, dopts{}); err != nil {
				t.Fatal(err)
			}
			h.result(t)
			e.clk.Jump(c.wait)
			e.toolEvent(c.hook, "Bash", c.input)
			got := e.req(h.id).Outcome
			if (got == nil) != (c.outcome == nil) || (got != nil && *got != *c.outcome) {
				t.Fatalf("outcome %v, want %v", got, c.outcome)
			}
			if r := e.req(h.id); r.State != contract.PermissionStateDelivered {
				t.Fatalf("outcome correlation must not change a delivered request: %s", r.State)
			}
		})
	}
}

func outcomeP(o contract.PermissionOutcome) *contract.PermissionOutcome { return &o }

func TestNativeDenyKillsTheShim(t *testing.T) {
	for _, c := range []struct {
		name   string
		alive  bool
		reason contract.ReleaseReason
	}{{"claude still running", true, contract.ReleaseReasonNativeDeny}, {"claude gone too", false, contract.ReleaseReasonShimDisconnected}} {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			p := e.pair()
			e.insp.alive.Store(c.alive)
			h := e.begin("Bash", bashInput, "default", nil)
			h.cancel() // the IPC server cancels the wait context when the shim's socket closes
			h.none(t)
			r := e.req(h.id)
			if r.State != contract.PermissionStateAbandoned || *r.ReleaseReason != c.reason {
				t.Fatalf("%+v", r)
			}
			if e.sessionStatus() != contract.SessionStatusIdle {
				t.Fatalf("native deny emits no Stop: %s", e.sessionStatus())
			}
			_, err := p.decide(h.id, dopts{})
			wantAuthErr(t, err, 409, contract.ErrorCodeConflict)
			if e.arb.Held() != 0 || e.decisions() != 0 || e.pub.count("permission.abandoned") != 1 {
				t.Fatal("state not cleaned up")
			}
		})
	}
}

// ---------------------------------------------------------------- timing

func TestTimeoutFallsBackToNative(t *testing.T) {
	e := newEnv(t)
	h := e.begin("Bash", bashInput, "default", nil)
	e.clk.Advance(59 * time.Second)
	select {
	case <-h.out:
		t.Fatal("released before the hold ended")
	case <-time.After(30 * time.Millisecond):
	}
	e.clk.Advance(time.Second)
	h.none(t)
	r := e.req(h.id)
	if r.State != contract.PermissionStateReleased || *r.ReleaseReason != contract.ReleaseReasonTimeout || e.decisions() != 0 {
		t.Fatalf("%+v", r)
	}
	if e.sessionStatus() == contract.SessionStatusAwaitingPermission || e.arb.Held() != 0 {
		t.Fatal("not cleaned up")
	}
}

func TestPhoneDecisionJustBeforeTimeout(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	e.clk.Advance(58 * time.Second)
	if _, err := p.decide(h.id, dopts{}); err != nil {
		t.Fatalf("a decision inside the window must be accepted: %v", err)
	}
	e.clk.Advance(5 * time.Second) // the timer would fire now, but the decision already won
	jsonEq(t, h.result(t), allowOnce)
	if e.req(h.id).State != contract.PermissionStateDelivered {
		t.Fatal("state")
	}
}

func TestPhoneDecisionJustAfterTimeout(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	ch := p.challenge(h.id)
	e.clk.Advance(60 * time.Second)
	h.none(t)
	// the challenge expires with the request (min(expires_at, now+90 s)), so the auth layer answers 410 before the arbiter's 409
	_, err := p.decide(h.id, dopts{challenge: ch})
	wantAuthErr(t, err, 410, contract.ErrorCodeChallengeExpired)
	if e.decisions() != 0 || e.usedChallenges() != 0 || e.req(h.id).State != contract.PermissionStateReleased {
		t.Fatal("a late decision must neither be stored nor change state")
	}
}

func TestExpiredBeforeTheTimerFiredIsRefused(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	ch := p.challenge(h.id)
	e.clk.Jump(61 * time.Second) // expired by the clock; the timer has not run yet
	_, err := p.decide(h.id, dopts{challenge: ch})
	wantAuthErr(t, err, 410, contract.ErrorCodeChallengeExpired)
	if e.decisions() != 0 {
		t.Fatal("decided after expiry")
	}
	e.clk.Fire()
	h.none(t)
	if r := e.req(h.id); *r.ReleaseReason != contract.ReleaseReasonTimeout {
		t.Fatalf("%+v", r)
	}
}

func TestStaleChallengeIsRejected(t *testing.T) {
	e := newEnv(t, func(c *arbiter.Config) { c.Policy.HoldSeconds = 120 })
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	ch := p.challenge(h.id) // lives 90 s although the hold is 120 s
	e.clk.Jump(91 * time.Second)
	_, err := p.decide(h.id, dopts{challenge: ch})
	wantAuthErr(t, err, 410, contract.ErrorCodeChallengeExpired)
	if e.req(h.id).State != contract.PermissionStatePending || e.decisions() != 0 {
		t.Fatal("a stale challenge changed state")
	}
	if _, err := p.decide(h.id, dopts{}); err != nil { // a fresh challenge works
		t.Fatal(err)
	}
}

// ---------------------------------------------------------------- presence and route changes

func TestOwnerBecomesActiveWhileHeld(t *testing.T) {
	e := newEnv(t)
	h1 := e.begin("Bash", bashInput, "default", nil)
	h2 := e.begin("Bash", map[string]any{"command": "ls"}, "default", nil)
	e.pres.set(true)
	h1.none(t)
	h2.none(t)
	for _, id := range []string{h1.id, h2.id} {
		if r := e.req(id); r.State != contract.PermissionStateReleased || *r.ReleaseReason != contract.ReleaseReasonPresence {
			t.Fatalf("%+v", r)
		}
	}
	if e.arb.Held() != 0 || e.sessionStatus() == contract.SessionStatusAwaitingPermission {
		t.Fatal("not cleaned up")
	}
}

func TestOwnerBecomesAwayAndRouteLossLeaveHeldRequestsAlone(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	e.pres.set(false)
	e.arb.OnPresence(false)
	e.routes.ok.Store(false) // §15: in-flight holds expire normally; only new requests stop being held
	select {
	case <-h.out:
		t.Fatal("a route change released an in-flight request")
	case <-time.After(30 * time.Millisecond):
	}
	if _, err := p.decide(h.id, dopts{}); err != nil {
		t.Fatalf("an in-flight request is still decidable: %v", err)
	}
	jsonEq(t, h.result(t), allowOnce)
	h2 := e.begin("Bash", map[string]any{"command": "ls"}, "default", nil)
	if !errors.Is(h2.err, arbiter.ErrNoDecision) {
		t.Fatal("a new request must not be held without a route")
	}
}

func TestSessionGoneAbandonsHeldRequests(t *testing.T) {
	e := newEnv(t)
	h := e.begin("Bash", bashInput, "default", nil)
	f, m := e.frame("SessionEnd", false, map[string]any{"reason": "other"})
	if err := e.pipe.Process(bg, f, m); err != nil {
		t.Fatal(err)
	}
	s, _ := store.Sessions.ByClaudeID(bg, e.st.Read(), claudeSession)
	e.arb.OnStatusChange(statusChange(s.ID, contract.SessionStatusEnded))
	h.none(t)
	if r := e.req(h.id); r.State != contract.PermissionStateAbandoned || *r.ReleaseReason != contract.ReleaseReasonSessionGone {
		t.Fatalf("%+v", r)
	}
}

// ---------------------------------------------------------------- auth boundaries

func TestWrongRequestAndWrongDevice(t *testing.T) {
	e := newEnv(t)
	p, other := e.pair(), e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	// statement for another request id than the URL
	h2 := e.begin("Bash", map[string]any{"command": "ls"}, "default", nil)
	ch := p.challenge(h.id)
	_, err := p.decide(h.id, dopts{challenge: ch, urlID: h2.id})
	wantAuthErr(t, err, 422, contract.ErrorCodeInvalid)
	// statement naming a different device than the bearer
	_, err = p.decide(h.id, dopts{challenge: ch, deviceID: other.id})
	wantAuthErr(t, err, 401, contract.ErrorCodeUnauthorized)
	// a challenge issued to another device for this request
	otherCh := other.challenge(h.id)
	_, err = p.decide(h.id, dopts{challenge: otherCh})
	if err == nil {
		t.Fatal("another device's challenge accepted")
	}
	// a challenge for a different request
	_, err = p.decide(h.id, dopts{challenge: p.challenge(h2.id)})
	if err == nil {
		t.Fatal("a challenge for another request accepted")
	}
	// an observe-only device cannot decide
	obs := e.pair(contract.ScopeObserve)
	_, err = obs.decide(h.id, dopts{challenge: ch})
	wantAuthErr(t, err, 403, contract.ErrorCodeForbidden)
	// wrong input hash
	_, err = p.decide(h.id, dopts{inputHash: "sha256:" + fmt.Sprintf("%064d", 7)})
	wantAuthErr(t, err, 422, contract.ErrorCodeInputChanged)
	// an Allow signed with the device key
	_, err = p.decide(h.id, dopts{purpose: contract.KeyPurposeDevice})
	wantAuthErr(t, err, 422, contract.ErrorCodeWrongKey)
	// unknown request
	_, err = p.decide("nope", dopts{challenge: ch, inputHash: "sha256:00"})
	if err == nil {
		t.Fatal("unknown request accepted")
	}
	if e.decisions() != 0 || e.req(h.id).State != contract.PermissionStatePending || e.req(h2.id).State != contract.PermissionStatePending {
		t.Fatal("a rejected decision changed state")
	}
}

func TestDuplicateAndConflictingDecisions(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	ch := p.challenge(h.id)
	v1, err := p.decide(h.id, dopts{challenge: ch, idem: "same"})
	if err != nil || v1.Replay {
		t.Fatalf("%v", err)
	}
	// same key + same statement: replay, the arbiter is not invoked again
	v2, err := p.decide(h.id, dopts{challenge: ch, idem: "same"})
	if err != nil || !v2.Replay {
		t.Fatalf("replay: %v %+v", err, v2.Replay)
	}
	// a second, different decision with a new key loses the compare-and-set
	_, err = p.decide(h.id, dopts{kind: contract.DecisionKindDeny, purpose: contract.KeyPurposeDevice})
	wantAuthErr(t, err, 409, contract.ErrorCodeConflict)
	if e.decisions() != 1 {
		t.Fatalf("%d decisions", e.decisions())
	}
	jsonEq(t, h.result(t), allowOnce)
	if e.pub.count("permission.delivered") != 1 {
		t.Fatal("events duplicated")
	}
}

func TestDecisionForARequestThisDaemonIsNotHoldingIsRefused(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	id := h.id
	// "daemon restart": a different arbiter instance has no shim to answer for this pending row
	e2 := arbiter.New(arbiter.Config{Store: e.st, Sessions: e.mgr, Adapter: claudehooksAdapter(), Ingest: &lateIngest{}, Clock: e.clk})
	ch := p.challenge(id)
	in := p.principal()
	_ = in
	e.arbOverride(e2)
	_, err := p.decide(id, dopts{challenge: ch})
	e.arbOverride(e.arb)
	wantAuthErr(t, err, 409, contract.ErrorCodeConflict)
	if e.decisions() != 0 || e.usedChallenges() != 0 || e.req(id).State != contract.PermissionStatePending {
		t.Fatal("a decision nobody can deliver was recorded")
	}
}

// ---------------------------------------------------------------- concurrency

func TestConcurrentDecisionsFromManyClients(t *testing.T) {
	e := newEnv(t)
	const n = 10
	phones := make([]*phone, n)
	for i := range phones {
		phones[i] = e.pair()
	}
	h := e.begin("Bash", bashInput, "default", nil)
	chs := make([]string, n)
	for i, p := range phones {
		chs[i] = p.challenge(h.id)
	}
	var wins, conflicts int
	var mu sync.Mutex
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range phones {
		wg.Add(1)
		go func() {
			defer wg.Done()
			kind := contract.DecisionKindAllowOnce
			purpose := contract.KeyPurposeApproval
			if i%2 == 1 {
				kind, purpose = contract.DecisionKindDeny, contract.KeyPurposeDevice
			}
			<-start
			_, err := phones[i].decide(h.id, dopts{kind: kind, purpose: purpose, challenge: chs[i]})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				wins++
			} else if status, ok := authErr(err); ok && status == 409 {
				conflicts++
			} else {
				t.Errorf("unexpected: %v", err)
			}
		}()
	}
	close(start)
	wg.Wait()
	if wins != 1 || conflicts != n-1 {
		t.Fatalf("wins=%d conflicts=%d", wins, conflicts)
	}
	out := h.result(t)
	if out == nil || e.decisions() != 1 || e.usedChallenges() != 1 {
		t.Fatalf("decisions=%d used challenges=%d", e.decisions(), e.usedChallenges())
	}
	d, _ := store.PermissionDecisions.ByRequest(bg, e.st.Read(), h.id)
	jsonEq(t, out, d.HookOutput) // the hook got exactly the stored decision
	if e.pub.count("permission.delivered") != 1 {
		t.Fatal("duplicate events")
	}
}

// §7.4 / §7.2: a phone decision and a native answer race; exactly one wins, and what the shim gets matches the database.
func TestPhoneDecisionRacesNativeAnswer(t *testing.T) {
	for i := 0; i < 40; i++ {
		e := newEnv(t)
		p := e.pair()
		h := e.begin("Bash", bashInput, "default", nil)
		ch := p.challenge(h.id)
		var derr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; _, derr = p.decide(h.id, dopts{challenge: ch}) }()
		go func() { defer wg.Done(); <-start; e.toolEvent("PostToolUse", "Bash", bashInput) }()
		close(start)
		wg.Wait()
		out := h.result(t)
		r := e.req(h.id)
		switch r.State {
		case contract.PermissionStateDelivered:
			if derr != nil || out == nil || e.decisions() != 1 {
				t.Fatalf("iter %d: delivered but err=%v out=%s decisions=%d", i, derr, out, e.decisions())
			}
		case contract.PermissionStateReleased:
			if *r.ReleaseReason != contract.ReleaseReasonNativeAnswered || out != nil || e.decisions() != 0 {
				t.Fatalf("iter %d: native won but out=%s decisions=%d reason=%v", i, out, e.decisions(), r.ReleaseReason)
			}
			wantAuthErr(t, derr, 409, contract.ErrorCodeConflict)
			if e.usedChallenges() != 0 {
				t.Fatalf("iter %d: the losing decision burned its challenge", i)
			}
		default:
			t.Fatalf("iter %d: state %s", i, r.State)
		}
	}
}

// the decision and the timer fire together: whoever commits first is the one authoritative outcome
func TestPhoneDecisionRacesTimeout(t *testing.T) {
	for i := 0; i < 40; i++ {
		e := newEnv(t)
		p := e.pair()
		h := e.begin("Bash", bashInput, "default", nil)
		ch := p.challenge(h.id)
		e.clk.Jump(59*time.Second + 990*time.Millisecond)
		var derr error
		var wg sync.WaitGroup
		start := make(chan struct{})
		wg.Add(2)
		go func() { defer wg.Done(); <-start; _, derr = p.decide(h.id, dopts{challenge: ch}) }()
		go func() { defer wg.Done(); <-start; e.clk.Advance(20 * time.Millisecond) }()
		close(start)
		wg.Wait()
		out := h.result(t)
		r := e.req(h.id)
		switch r.State {
		case contract.PermissionStateDelivered:
			if derr != nil || out == nil || e.decisions() != 1 {
				t.Fatalf("iter %d: %v %s", i, derr, out)
			}
		case contract.PermissionStateReleased:
			if *r.ReleaseReason != contract.ReleaseReasonTimeout || out != nil || e.decisions() != 0 || derr == nil {
				t.Fatalf("iter %d: %+v out=%s derr=%v", i, r, out, derr)
			}
		default:
			t.Fatalf("iter %d: %s", i, r.State)
		}
	}
}

func TestIndependentRequestsOfOneSession(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h1 := e.begin("Bash", bashInput, "default", nil)
	h2 := e.begin("Bash", map[string]any{"command": "ls"}, "default", nil)
	if _, err := p.decide(h1.id, dopts{kind: contract.DecisionKindDeny, purpose: contract.KeyPurposeDevice}); err != nil {
		t.Fatal(err)
	}
	jsonEq(t, h1.result(t), denyOut)
	if e.sessionStatus() != contract.SessionStatusAwaitingPermission {
		t.Fatal("the second request is still pending: the session stays awaiting_permission")
	}
	select {
	case <-h2.out:
		t.Fatal("deciding one request released the other")
	case <-time.After(30 * time.Millisecond):
	}
	if _, err := p.decide(h2.id, dopts{}); err != nil {
		t.Fatal(err)
	}
	jsonEq(t, h2.result(t), allowOnce)
}

func TestNotifierFailureNeverApproves(t *testing.T) {
	e := newEnv(t)
	e.notif.panics = true
	h := e.begin("Bash", bashInput, "default", nil)
	if h.err != nil {
		t.Fatal(h.err)
	}
	e.arb.Close()
	e.clk.Advance(60 * time.Second)
	h.none(t)
}

// §6.4: after a daemon restart pending rows are released (daemon_restart); a phone decision for one is a conflict.
func TestDecisionAfterRestartRecovery(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	h := e.begin("Bash", bashInput, "default", nil)
	ch := p.challenge(h.id)
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := store.PermissionRequests.ReleaseAllPending(ctx, tx, contract.ReleaseReasonDaemonRestart, e.clk.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.arb.Wake(h.id) // the old process's waiter (a real restart has none)
	h.none(t)
	_, err := p.decide(h.id, dopts{challenge: ch})
	wantAuthErr(t, err, 409, contract.ErrorCodeConflict)
	if e.decisions() != 0 || e.usedChallenges() != 0 {
		t.Fatal("recovered request was decided")
	}
}

// liveness abandons rows in the database directly (session lost); the waiter must notice via Wake and print nothing.
func TestLivenessAbandonWakesTheWaiter(t *testing.T) {
	e := newEnv(t)
	h := e.begin("Bash", bashInput, "default", nil)
	s, _ := store.Sessions.ByClaudeID(bg, e.st.Read(), claudeSession)
	var ids []string
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		var err error
		ids, err = store.PermissionRequests.AbandonPendingBySession(ctx, tx, s.ID, "session_gone", e.clk.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	e.arb.Wake(ids...)
	h.none(t)
	if e.decisions() != 0 {
		t.Fatal("decision")
	}
}
