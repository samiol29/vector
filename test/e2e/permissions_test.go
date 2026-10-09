//go:build e2e

package e2e

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// held builds a daemon with a paired, reachable phone (stream open, route announced) and a Claude session.
type held struct {
	d  *daemon
	ph *phone
	st *stream
	c  *claude
	s  *session
}

func newHeld(t *testing.T, o opts) *held {
	t.Helper()
	d := startDaemon(t, o)
	ph := d.pairPhone("")
	st := ph.stream("")
	ph.announce()
	c := startClaude(t, d)
	s := newSession(t, 1, newProject(t))
	s.start(c, "startup")
	return &held{d: d, ph: ph, st: st, c: c, s: s}
}

var suggestion = []map[string]any{{"type": "addRules", "behavior": "allow", "destination": "localSettings", "rules": []map[string]any{{"toolName": "Bash", "ruleContent": "ls:*"}}}}

// request sends a PermissionRequest and returns the shim's eventual reply plus the pending request's id.
func (h *held) request(t *testing.T, cmd string, sugg any) (<-chan reply, string) {
	t.Helper()
	ch := h.s.permission(h.c, "Bash", map[string]any{"command": cmd}, "", sugg)
	e := h.st.wait(20*time.Second, func(e contract.EventEnvelope) bool {
		var dr contract.DataPermissionRequested
		_ = json.Unmarshal(e.Data, &dr)
		return strings.Contains(dr.Summary, cmd)
	}, "permission.requested")
	var dr contract.DataPermissionRequested
	_ = json.Unmarshal(e.Data, &dr)
	return ch, dr.RequestID
}

func (h *held) state(id string) contract.Permission { return h.ph.detail(id).Permission }

func TestHoldThenSignedAllowReachesTheShim(t *testing.T) {
	h := newHeld(t, opts{})
	ch, id := h.request(t, "ls -la", nil)
	d := h.ph.detail(id)
	if d.Challenge == nil || d.Permission.State != contract.PermissionStatePending {
		t.Fatalf("%+v", d)
	}
	if code, b := h.ph.decide(d, contract.DecisionKindAllowOnce, contract.KeyPurposeApproval, nil); code != 200 {
		t.Fatalf("allow: %d %s", code, b)
	}
	r := waitReply(t, ch)
	dec := decisionJSON(t, r.Stdout)
	if r.Exit != 0 || dec["behavior"] != "allow" {
		t.Fatalf("the hook output must be an allow: %+v", r)
	}
	if h.state(id).State != contract.PermissionStateDelivered {
		t.Fatalf("state %s", h.state(id).State)
	}
	// a second decision for the same request loses the race
	if code, _ := h.ph.decide(h.ph.detail(id), contract.DecisionKindDeny, contract.KeyPurposeDevice, nil); code != 409 && code != 410 {
		t.Fatalf("a second decision must be refused, got %d", code)
	}
	if out, code := h.d.cli("audit", "verify"); code != 0 || !strings.Contains(out, "OK") {
		t.Fatalf("audit verify: %d %s", code, out)
	}
}

func TestHoldThenSignedDenyInterrupt(t *testing.T) {
	h := newHeld(t, opts{})
	ch, id := h.request(t, "rm -rf build", nil)
	if code, b := h.ph.decide(h.ph.detail(id), contract.DecisionKindDenyInterrupt, contract.KeyPurposeDevice, nil); code != 200 {
		t.Fatalf("%d %s", code, b)
	}
	dec := decisionJSON(t, waitReply(t, ch).Stdout)
	if dec["behavior"] != "deny" || dec["interrupt"] != true {
		t.Fatalf("%v", dec)
	}
}

func TestAllowSignedWithTheDeviceKeyIsRefusedAndTheRequestStaysHeld(t *testing.T) {
	h := newHeld(t, opts{})
	ch, id := h.request(t, "make deploy", nil)
	code, b := h.ph.decide(h.ph.detail(id), contract.DecisionKindAllowOnce, contract.KeyPurposeDevice, nil)
	if code != 422 || !strings.Contains(string(b), "wrong_key") {
		t.Fatalf("%d %s", code, b)
	}
	if h.state(id).State != contract.PermissionStatePending {
		t.Fatal("a refused decision must leave the request pending")
	}
	select {
	case r := <-ch:
		t.Fatalf("the shim returned early: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	if code, _ := h.ph.decide(h.ph.detail(id), contract.DecisionKindDeny, contract.KeyPurposeDevice, nil); code != 200 {
		t.Fatalf("a valid decision after a refused one: %d", code)
	}
	waitReply(t, ch)
}

func TestInputChangedAndTamperedStatementsAreRefused(t *testing.T) {
	h := newHeld(t, opts{})
	ch, id := h.request(t, "echo hi", nil)
	d := h.ph.detail(id)
	if code, b := h.ph.decide(d, contract.DecisionKindDeny, contract.KeyPurposeDevice, func(s statement) { s["input_hash"] = "sha256:" + strings.Repeat("0", 64) }); code != 422 || !strings.Contains(string(b), "input_changed") {
		t.Fatalf("%d %s", code, b)
	}
	if code, _ := h.ph.decide(d, contract.DecisionKindDeny, contract.KeyPurposeDevice, func(s statement) { s["request_id"] = "01JAAAAAAAAAAAAAAAAAAAAAAA" }); code != 422 && code != 404 {
		t.Fatalf("a statement for another request: %d", code)
	}
	if code, _ := h.ph.decide(d, contract.DecisionKindDeny, contract.KeyPurposeDevice, func(s statement) { s["issued_at"] = time.Now().Unix() - 3600 }); code != 422 {
		t.Fatalf("a stale statement: %d", code)
	}
	if h.state(id).State != contract.PermissionStatePending {
		t.Fatal("refused attempts must not resolve the request")
	}
	if code, _ := h.ph.decide(d, contract.DecisionKindDeny, contract.KeyPurposeDevice, nil); code != 200 {
		t.Fatal("the untouched challenge must still work after rejected attempts")
	}
	waitReply(t, ch)
	if out, _ := h.d.cli("audit", "export"); !strings.Contains(out, "input_changed") && !strings.Contains(out, `"result":"invalid"`) {
		t.Fatalf("rejected attempts must be audited:\n%s", out)
	}
}

func TestDuplicatePostWithTheSameKeyReplaysTheResult(t *testing.T) {
	h := newHeld(t, opts{})
	ch, id := h.request(t, "pwd", nil)
	d := h.ph.detail(id)
	c1, b1 := h.ph.decide(d, contract.DecisionKindDeny, contract.KeyPurposeDevice, func(s statement) { s["issued_at"] = int64(1) + time.Now().Unix() - 1 })
	waitReply(t, ch)
	c2, b2 := h.ph.decide(d, contract.DecisionKindDeny, contract.KeyPurposeDevice, func(s statement) { s["issued_at"] = int64(1) + time.Now().Unix() - 1 })
	if c1 != 200 || c2 != 200 {
		t.Fatalf("%d %s / %d %s", c1, b1, c2, b2)
	}
	out, code := h.d.cli("audit", "verify")
	if code != 0 || !strings.Contains(out, "1 signed") {
		t.Fatalf("exactly one decision must be recorded for a replayed POST:\n%s", out)
	}
}

func TestTimeoutFallsBackToTheNativePrompt(t *testing.T) {
	h := newHeld(t, opts{hold: 2})
	ch, id := h.request(t, "sleep 1", nil)
	start := time.Now()
	r := waitReply(t, ch)
	if r.Stdout != "" || r.Exit != 0 {
		t.Fatalf("a timeout prints nothing: %+v", r)
	}
	if el := time.Since(start); el < 1500*time.Millisecond || el > 15*time.Second {
		t.Fatalf("held for %s, want about 2 s", el)
	}
	p := h.state(id)
	if p.State != contract.PermissionStateReleased || p.ReleaseReason == nil || *p.ReleaseReason != contract.ReleaseReasonTimeout {
		t.Fatalf("%+v", p)
	}
	// a decision after expiry is refused with the current state
	if code, _ := h.ph.decide(contractDetail(h.ph.detail(id), p), contract.DecisionKindDeny, contract.KeyPurposeDevice, nil); code != 409 && code != 410 {
		t.Fatalf("decision after expiry: %d", code)
	}
}

func contractDetail(d contract.PermissionDetail, p contract.Permission) contract.PermissionDetail {
	if d.Challenge == nil {
		d.Challenge = &contract.Challenge{Challenge: strings.Repeat("A", 43)}
	}
	d.Permission = p
	return d
}

func TestOwnerAtTheDeskIsNeverHeld(t *testing.T) {
	h := newHeld(t, opts{presence: "active"})
	start := time.Now()
	ch := h.s.permission(h.c, "Bash", map[string]any{"command": "ls"}, "", nil)
	r := waitReply(t, ch)
	if r.Stdout != "" || r.Exit != 0 || time.Since(start) > 5*time.Second {
		t.Fatalf("hold 0 expected: %+v after %s", r, time.Since(start))
	}
	until(t, "released(presence)", 10*time.Second, func() bool {
		for _, p := range h.ph.snapshotPermissions() {
			if p.ReleaseReason != nil && *p.ReleaseReason == contract.ReleaseReasonPresence {
				return true
			}
		}
		return false
	})
}

func (p *phone) snapshotPermissions() []contract.Permission {
	p.t.Helper()
	code, b := p.get("/permissions?state=recent")
	var l contract.PermissionList
	if code != 200 || json.Unmarshal(b, &l) != nil {
		p.t.Fatalf("permissions: %d %s", code, b)
	}
	return l.Permissions
}

func TestNoReachablePhoneMeansNoHold(t *testing.T) {
	cases := map[string]func(d *daemon) *phone{
		"nothing paired":       func(d *daemon) *phone { return nil },
		"paired but no stream": func(d *daemon) *phone { return d.pairPhone("") },
		"read-only device":     func(d *daemon) *phone { p := d.pairPhone("observe"); p.stream(""); p.announce(); return p },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			d := startDaemon(t, opts{})
			setup(d)
			c := startClaude(t, d)
			s := newSession(t, 1, newProject(t))
			s.start(c, "startup")
			start := time.Now()
			r := waitReply(t, s.permission(c, "Bash", map[string]any{"command": "ls"}, "", nil))
			if r.Stdout != "" || r.Exit != 0 || time.Since(start) > 5*time.Second {
				t.Fatalf("%+v after %s: with nobody to ask, the native prompt must appear at once", r, time.Since(start))
			}
		})
	}
}

// Route `foreground` (free team) is "an open authenticated stream": the phone decides in the app's own approvals screen, so
// notification authorisation only matters for the `apns` route (internal/notify/route.go). The spec's "notifications unauthorised
// -> hold 0" therefore applies to route apns; with the stream open the request is held.
func TestAnOpenStreamAloneIsAReachablePhone(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	if code, _ := d.call(ph.token, "PUT", "/push/capabilities", contract.Capabilities{NotificationsAuthorized: false, ForegroundStream: true}, nil); code != 200 {
		t.Fatal("capabilities")
	}
	h := &held{d: d, ph: ph, st: st, c: startClaude(t, d), s: newSession(t, 1, newProject(t))}
	h.s.start(h.c, "startup")
	ch, id := h.request(t, "still-held", nil)
	if code, _ := ph.decide(ph.detail(id), contract.DecisionKindDeny, contract.KeyPurposeDevice, nil); code != 200 {
		t.Fatal("deny")
	}
	waitReply(t, ch)
}

func TestNativeAnswerDuringTheHoldReleasesTheShim(t *testing.T) {
	h := newHeld(t, opts{})
	ch, id := h.request(t, "touch native", nil)
	// the owner answered at the Mac: Claude runs the very same tool call
	h.s.tool(h.c, "Bash", map[string]any{"command": "touch native"}, "toolu_native")
	r := waitReply(t, ch)
	if r.Stdout != "" || r.Exit != 0 {
		t.Fatalf("%+v", r)
	}
	until(t, "released(native_answered)", 10*time.Second, func() bool {
		p := h.state(id)
		return p.State == contract.PermissionStateReleased && p.ReleaseReason != nil && *p.ReleaseReason == contract.ReleaseReasonNativeAnswered
	})
}

func TestTwoConcurrentRequestsOfOneSessionAreIndependent(t *testing.T) {
	h := newHeld(t, opts{})
	ch1, id1 := h.request(t, "first-command", nil)
	ch2, id2 := h.request(t, "second-command", nil)
	if id1 == id2 {
		t.Fatal("distinct requests share an id")
	}
	if code, _ := h.ph.decide(h.ph.detail(id2), contract.DecisionKindDeny, contract.KeyPurposeDevice, nil); code != 200 {
		t.Fatal("deny second")
	}
	if dec := decisionJSON(t, waitReply(t, ch2).Stdout); dec["behavior"] != "deny" {
		t.Fatalf("%v", dec)
	}
	select {
	case r := <-ch1:
		t.Fatalf("the first request was resolved by the second's decision: %+v", r)
	case <-time.After(300 * time.Millisecond):
	}
	if code, _ := h.ph.decide(h.ph.detail(id1), contract.DecisionKindAllowOnce, contract.KeyPurposeApproval, nil); code != 200 {
		t.Fatal("allow first")
	}
	if dec := decisionJSON(t, waitReply(t, ch1).Stdout); dec["behavior"] != "allow" {
		t.Fatalf("%v", dec)
	}
}

func TestSuggestionsDecideWhatIsOffered(t *testing.T) {
	h := newHeld(t, opts{})
	_, withID := h.request(t, "with-suggestion", suggestion)
	if !offers(h.state(withID), contract.DecisionKindAllowSessionRule) {
		t.Fatalf("a valid addRules suggestion must offer allow_session_rule: %+v", h.state(withID).Offered)
	}
	_, badID := h.request(t, "bad-suggestion", "this is not a suggestion list")
	if offers(h.state(badID), contract.DecisionKindAllowSessionRule) {
		t.Fatal("malformed suggestions must hide allow_session_rule")
	}
	if code, b := h.ph.decide(h.ph.detail(badID), contract.DecisionKindAllowSessionRule, contract.KeyPurposeApproval, nil); code != 422 {
		t.Fatalf("an unoffered kind must be refused: %d %s", code, b)
	}
}

func offers(p contract.Permission, k contract.DecisionKind) bool {
	for _, o := range p.Offered {
		if o == k {
			return true
		}
	}
	return false
}

func TestDaemonKilledMidHoldLeavesTheShimQuiet(t *testing.T) {
	h := newHeld(t, opts{})
	ch, _ := h.request(t, "long-running", nil)
	h.d.kill9()
	r := waitReply(t, ch)
	if r.Stdout != "" || r.Exit != 0 {
		t.Fatalf("a crash must mean no decision (the native prompt), never an approval: %+v", r)
	}
}
