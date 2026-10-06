package api_test

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"errors"
	"github.com/samiol29/vector/internal/api"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/canonjson"
	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

type decOpts struct {
	kind      contract.DecisionKind
	purpose   contract.KeyPurpose
	signer    *ecdsa.PrivateKey
	challenge string
	inputHash string
	issuedAt  int64
	note      *string
	idem      string
	mutate    func(map[string]any)
}

// challengeFor reads GET /permissions/{id} like the app does.
func (p *phone) challengeFor(id string) string {
	p.e.t.Helper()
	var d contract.PermissionDetail
	strict(p.e.t, p.get("/permissions/"+id), &d)
	if d.Challenge == nil {
		p.e.t.Fatalf("no challenge for %s", id)
	}
	return d.Challenge.Challenge
}

func (p *phone) decide(id string, o decOpts) resp {
	p.e.t.Helper()
	if o.kind == "" {
		o.kind = contract.DecisionKindAllowOnce
	}
	if o.purpose == "" {
		o.purpose = contract.KeyPurposeApproval
	}
	if o.signer == nil {
		o.signer = p.app
	}
	if o.challenge == "" {
		o.challenge = p.challengeFor(id)
	}
	if o.inputHash == "" {
		o.inputHash = "sha256:" + strings.Repeat("ab", 32)
	}
	if o.issuedAt == 0 {
		o.issuedAt = p.e.clk.Now().Unix()
	}
	if o.idem == "" {
		o.idem = "idem-" + o.challenge
	}
	m := map[string]any{"v": 1, "typ": "vector.decision", "device_id": p.id, "key": string(o.purpose), "request_id": id, "kind": string(o.kind),
		"input_hash": o.inputHash, "note_sha256": nil, "challenge": o.challenge, "issued_at": o.issuedAt}
	if o.note != nil {
		m["note_sha256"] = devicekey.NoteHash(*o.note)
	}
	if o.mutate != nil {
		o.mutate(m)
	}
	raw, _ := json.Marshal(m)
	body := contract.DecisionRequest{Statement: base64.RawURLEncoding.EncodeToString(raw), Signature: sig64(o.signer, raw), Note: o.note}
	return p.do("POST", "/permissions/"+id+"/decision", body, map[string]string{"Idempotency-Key": o.idem})
}

func decEnv(t *testing.T) (*env, *phone) {
	e := newEnv(t)
	p := e.pair()
	e.seedSession("S1", contract.SessionStatusAwaitingPermission, "", e.clk.Now().UnixMilli())
	e.seedRequest("R1", "S1", 5*time.Minute)
	return e, p
}

func TestDecisionHappyPath(t *testing.T) {
	e, p := decEnv(t)
	r := p.decide("R1", decOpts{})
	var res contract.DecisionResult
	strict(t, r, &res)
	if res.Permission.State != contract.PermissionStateDelivered || res.Permission.Decision == nil || res.Permission.Decision.Kind != contract.DecisionKindAllowOnce {
		t.Fatalf("%+v", res.Permission)
	}
	if res.Permission.Decision.DeviceName == nil || *res.Permission.Decision.DeviceName != "Test iPhone" {
		t.Fatalf("%+v", res.Permission.Decision)
	}
	if len(e.arb.settled) != 1 || e.arb.settled[0] != "R1" {
		t.Fatalf("arbiter not told: %v", e.arb.settled)
	}
	if e.auditCount("permission.decision", "ok") != 1 {
		t.Fatal("accepted decision not audited")
	}
	if len(res.Permission.Offered) != 0 {
		t.Fatal("a delivered request offers nothing")
	}
}

func TestDecisionDenyWithDeviceKey(t *testing.T) {
	_, p := decEnv(t)
	r := p.decide("R1", decOpts{kind: contract.DecisionKindDeny, purpose: contract.KeyPurposeDevice, signer: p.dev})
	if r.Code != 200 {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}

func TestDecisionWithNote(t *testing.T) {
	_, p := decEnv(t)
	n := "please use pnpm"
	r := p.decide("R1", decOpts{kind: contract.DecisionKindDeny, purpose: contract.KeyPurposeDevice, signer: p.dev, note: &n})
	var res contract.DecisionResult
	strict(t, r, &res)
	if res.Permission.Decision.Note == nil || *res.Permission.Decision.Note != n {
		t.Fatalf("%+v", res.Permission.Decision)
	}
}

// docs/api.md §4.1: every rejection has a precise code and is audited, including the statement that was sent.
func TestDecisionRejections(t *testing.T) {
	cases := []struct {
		name   string
		o      func(p *phone) decOpts
		status int
		code   contract.ErrorCode
		event  bool
	}{
		{"allow signed with the device key", func(p *phone) decOpts { return decOpts{purpose: contract.KeyPurposeDevice, signer: p.dev} }, 422, contract.ErrorCodeWrongKey, true},
		{"bad signature", func(p *phone) decOpts { return decOpts{signer: newKey()} }, 422, contract.ErrorCodeBadSignature, true},
		{"unknown challenge", func(p *phone) decOpts { return decOpts{challenge: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"} }, 410, contract.ErrorCodeChallengeExpired, true},
		{"input changed", func(p *phone) decOpts { return decOpts{inputHash: "sha256:" + strings.Repeat("cd", 32)} }, 422, contract.ErrorCodeInputChanged, true},
		{"clock", func(p *phone) decOpts { return decOpts{issuedAt: p.e.clk.Now().Unix() - 600} }, 422, contract.ErrorCodeClock, true},
		{"statement for another request", func(p *phone) decOpts {
			return decOpts{mutate: func(m map[string]any) { m["request_id"] = "R2" }}
		}, 422, contract.ErrorCodeInvalid, false},
		{"statement for another device", func(p *phone) decOpts {
			return decOpts{mutate: func(m map[string]any) { m["device_id"] = "someone-else" }}
		}, 401, contract.ErrorCodeUnauthorized, false},
		{"unknown kind", func(p *phone) decOpts {
			return decOpts{mutate: func(m map[string]any) { m["kind"] = "allow_forever" }}
		}, 422, contract.ErrorCodeInvalid, false},
		{"smuggled mode", func(p *phone) decOpts {
			return decOpts{mutate: func(m map[string]any) { m["mode"] = "bypassPermissions" }}
		}, 422, contract.ErrorCodeInvalid, false},
		{"note committed but not sent", func(p *phone) decOpts {
			return decOpts{mutate: func(m map[string]any) { m["note_sha256"] = devicekey.NoteHash("x") }}
		}, 422, contract.ErrorCodeInvalid, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e, p := decEnv(t)
			e.seedRequest("R2", "S1", time.Minute)
			r := p.decide("R1", c.o(p))
			if r.Code != c.status || r.errCode(t) != c.code {
				t.Fatalf("got %d %s, want %d %s", r.Code, r.Body, c.status, c.code)
			}
			if got := e.count(`SELECT count(*) FROM permission_decisions`); got != 0 {
				t.Fatalf("a rejected decision was stored")
			}
			if st := e.count(`SELECT count(*) FROM permission_requests WHERE id='R1' AND state='pending'`); st != 1 {
				t.Fatal("a rejected decision changed the request")
			}
			if len(e.arb.settled) != 0 {
				t.Fatal("arbiter released a hold for a rejected decision")
			}
			if e.count(`SELECT count(*) FROM audit_log WHERE action='permission.decision' AND result<>'ok'`) != 1 {
				t.Fatal("rejected attempt not audited")
			}
			hasEvent := false
			for _, ty := range e.emit.types() {
				if ty == "device.signature_rejected" {
					hasEvent = true
				}
			}
			if hasEvent != c.event {
				t.Fatalf("device.signature_rejected emitted=%v, want %v", hasEvent, c.event)
			}
		})
	}
}

func TestDecisionChallengeSingleUse(t *testing.T) {
	_, p := decEnv(t)
	ch := p.challengeFor("R1")
	if r := p.decide("R1", decOpts{challenge: ch, signer: newKey()}); r.Code != 422 {
		t.Fatalf("%d", r.Code)
	}
	// the rejected attempt must not have burned the challenge
	if r := p.decide("R1", decOpts{challenge: ch}); r.Code != 200 {
		t.Fatalf("challenge burned by a failed attempt: %d %s", r.Code, r.Body)
	}
}

func TestDecisionChallengeExpires(t *testing.T) {
	_, p := decEnv(t)
	ch := p.challengeFor("R1")
	p.e.clk.Advance(91 * time.Second)
	r := p.decide("R1", decOpts{challenge: ch})
	if r.Code != 410 || r.errCode(t) != contract.ErrorCodeChallengeExpired {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}

func TestDecisionRequiresIdempotencyKeyAndFields(t *testing.T) {
	_, p := decEnv(t)
	body := contract.DecisionRequest{Statement: "x", Signature: "y"}
	if r := p.do("POST", "/permissions/R1/decision", body, nil); r.Code != 400 {
		t.Fatalf("missing key: %d", r.Code)
	}
	if r := p.do("POST", "/permissions/R1/decision", body, map[string]string{"Idempotency-Key": strings.Repeat("k", 129)}); r.Code != 400 {
		t.Fatalf("long key: %d", r.Code)
	}
	if r := p.do("POST", "/permissions/R1/decision", contract.DecisionRequest{}, map[string]string{"Idempotency-Key": "k"}); r.Code != 400 {
		t.Fatalf("empty body: %d", r.Code)
	}
	if r := p.do("POST", "/permissions/R1/decision", "{not json", map[string]string{"Idempotency-Key": "k"}); r.Code != 400 {
		t.Fatalf("malformed: %d", r.Code)
	}
	if r := p.do("POST", "/permissions/R1/decision", body, map[string]string{"Idempotency-Key": "k"}); r.Code != 422 {
		t.Fatalf("garbage statement: %d", r.Code)
	}
}

func TestDecisionIdempotentReplay(t *testing.T) {
	e, p := decEnv(t)
	ch := p.challengeFor("R1")
	first := p.decide("R1", decOpts{challenge: ch, idem: "same-key"})
	if first.Code != 200 {
		t.Fatalf("%d %s", first.Code, first.Body)
	}
	second := p.decide("R1", decOpts{challenge: ch, idem: "same-key"})
	if second.Code != 200 || string(second.Body) != string(first.Body) {
		t.Fatalf("replay differs:\n%s\n%s", first.Body, second.Body)
	}
	if e.arb.applied != 1 || len(e.arb.settled) != 1 {
		t.Fatalf("replay re-ran the arbiter: applied=%d settled=%d", e.arb.applied, len(e.arb.settled))
	}
	// the same key with a different statement is refused, not replayed
	e.seedRequest("R2", "S1", time.Minute)
	other := p.decide("R2", decOpts{idem: "same-key"})
	if other.Code != 422 || other.errCode(t) != contract.ErrorCodeInvalid {
		t.Fatalf("key reuse across requests: %d %s", other.Code, other.Body)
	}
	if e.count(`SELECT count(*) FROM permission_requests WHERE id='R2' AND state='pending'`) != 1 {
		t.Fatal("R2 was decided by a replayed key")
	}
}

func TestDecisionConflictCarriesCurrentState(t *testing.T) {
	e, p := decEnv(t)
	ch := p.challengeFor("R1")
	if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
		_, err := store.PermissionRequests.Transition(ctx, tx, "R1", contract.PermissionStateReleased, relPtr(contract.ReleaseReasonNativeAnswered), e.clk.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r := p.decide("R1", decOpts{challenge: ch})
	if r.Code != 409 || r.errCode(t) != contract.ErrorCodeConflict {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	var er contract.ErrorResponse
	r.json(t, &er)
	var cur contract.Permission
	if err := json.Unmarshal(er.Error.Current, &cur); err != nil || cur.State != contract.PermissionStateReleased || cur.ReleaseReason == nil || *cur.ReleaseReason != contract.ReleaseReasonNativeAnswered {
		t.Fatalf("current: %s (%v)", er.Error.Current, err)
	}
	if e.auditCount("permission.decision", "conflict") != 1 {
		t.Fatal("lost race not audited")
	}
	// the challenge survives a lost race (auth.md): once the request is pending again it can still be used
	if e.count(`SELECT count(*) FROM auth_challenges WHERE used_at IS NOT NULL`) != 1 { // only the session challenge from login
		t.Fatal("a 409 burned the decision challenge")
	}
}

// §20.1 "two concurrent requests", "decision race": N phones/tabs decide the same request at once; exactly one wins.
func TestDecisionRace(t *testing.T) {
	e, p := decEnv(t)
	const n = 8
	chs := make([]string, n)
	for i := range chs {
		chs[i] = p.challengeFor("R1")
		e.clk.Advance(0)
	}
	// the decision limiter allows 10/min per device, so spread across devices
	var phones []*phone
	for i := 0; i < n; i++ {
		phones = append(phones, e.pair())
	}
	var codes [n]int
	var wg sync.WaitGroup
	start := make(chan struct{})
	phoneChallenges := make([]string, n)
	for i := range phones {
		phoneChallenges[i] = phones[i].challengeFor("R1") // all challenges are issued while the request is still pending
	}
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ph := phones[i]
			ch := phoneChallenges[i]
			<-start
			codes[i] = ph.decide("R1", decOpts{challenge: ch}).Code
		}(i)
	}
	close(start)
	wg.Wait()
	wins, conflicts := 0, 0
	for _, c := range codes {
		switch c {
		case 200:
			wins++
		case 409:
			conflicts++
		default:
			t.Fatalf("unexpected status %d in %v", c, codes)
		}
	}
	if wins != 1 || conflicts != n-1 {
		t.Fatalf("wins=%d conflicts=%d codes=%v", wins, conflicts, codes)
	}
	if e.count(`SELECT count(*) FROM permission_decisions`) != 1 || e.arb.applied != 1 {
		t.Fatal("more than one decision stored")
	}
}

func TestDecisionScopeAndAvailability(t *testing.T) {
	e, _ := decEnv(t)
	observer := e.pair(contract.ScopeObserve)
	body := contract.DecisionRequest{Statement: "x", Signature: "y"}
	if r := observer.do("POST", "/permissions/R1/decision", body, map[string]string{"Idempotency-Key": "k"}); r.Code != 403 {
		t.Fatalf("observe-only device decided: %d", r.Code)
	}
	// no arbiter running: never pretend to decide
	e2 := newEnv(t, func(c *apiCfg) { c.Arbiter = nil })
	p2 := e2.pair()
	e2.seedSession("S1", contract.SessionStatusAwaitingPermission, "", e2.clk.Now().UnixMilli())
	e2.seedRequest("R1", "S1", time.Minute)
	if r := p2.decide("R1", decOpts{}); r.Code != 503 || r.errCode(t) != contract.ErrorCodeUnavailable {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
}

func TestDecisionsRateLimited(t *testing.T) {
	e, p := decEnv(t)
	var last resp
	ch := p.challengeFor("R1")
	for i := 0; i < 14; i++ {
		last = p.decide("R1", decOpts{signer: newKey(), challenge: ch}) // each is rejected (bad signature) but counts
		if last.Code == 429 {
			break
		}
		e.clk.Advance(0)
	}
	if last.Code != 429 || last.Header.Get("Retry-After") == "" {
		t.Fatalf("decision flood not limited: %d", last.Code)
	}
}

func TestWritesReturn503WhenStorageDegraded(t *testing.T) {
	e, p := decEnv(t)
	ch := p.challengeFor("R1")
	e.st.MarkCorruptForTest(fmt.Errorf("disk"))
	if r := p.decide("R1", decOpts{challenge: ch}); r.Code != 503 || r.errCode(t) != contract.ErrorCodeUnavailable {
		t.Fatalf("%d %s", r.Code, r.Body)
	}
	if r := p.get("/snapshot"); r.Code != 200 {
		t.Fatalf("reads must keep working: %d", r.Code)
	}
	if r := p.do("PUT", "/settings/notifications", contract.NotificationSettings{}, nil); r.Code == 500 {
		t.Fatalf("degraded write answered 500")
	}
}

// ---------------------------------------------------------------- admin

func (p *phone) adminChallenge(action, target string) string {
	p.e.t.Helper()
	r := p.do("POST", "/admin/challenge", contract.AdminChallengeRequest{Action: action, Target: target}, nil)
	var ch contract.Challenge
	strict(p.e.t, r, &ch)
	return ch.Challenge
}

func (p *phone) adminStatement(action, target string, params any, challenge string, signer *ecdsa.PrivateKey) (string, string) {
	raw, _ := json.Marshal(params)
	h, err := canonjson.Hash(raw)
	if err != nil {
		p.e.t.Fatal(err)
	}
	st := map[string]any{"v": 1, "typ": "vector.admin", "key": "approval", "device_id": p.id, "action": action, "target": target, "params_sha256": h, "challenge": challenge, "issued_at": p.e.clk.Now().Unix()}
	b, _ := json.Marshal(st)
	return base64.RawURLEncoding.EncodeToString(b), sig64(signer, b)
}

func TestProjectSettingsSigned(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	proj, _ := e.seedProject()
	settings := contract.ProjectSettings{Pinned: boolp(true), ApprovalPolicy: policyp(contract.ApprovalPolicyNativeOnly)}
	ch := p.adminChallenge("project.settings", proj.ID)
	stmt, sig := p.adminStatement("project.settings", proj.ID, settings, ch, p.app)
	r := p.do("PUT", "/projects/"+proj.ID+"/settings", contract.ProjectSettingsRequest{Settings: settings, Statement: stmt, Signature: sig}, nil)
	var pv contract.Project
	strict(t, r, &pv)
	if !pv.Pinned || pv.ApprovalPolicy != contract.ApprovalPolicyNativeOnly {
		t.Fatalf("%+v", pv)
	}
	if e.auditCount("admin.project.settings", "ok") != 1 {
		t.Fatal("not audited")
	}
	// the same statement cannot be replayed
	if r := p.do("PUT", "/projects/"+proj.ID+"/settings", contract.ProjectSettingsRequest{Settings: settings, Statement: stmt, Signature: sig}, nil); r.Code != 410 {
		t.Fatalf("replayed admin statement: %d %s", r.Code, r.Body)
	}
}

func TestProjectSettingsRejections(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	proj, _ := e.seedProject()
	settings := contract.ProjectSettings{Pinned: boolp(true)}
	tampered := contract.ProjectSettings{Pinned: boolp(true), ApprovalPolicy: policyp(contract.ApprovalPolicyRemoteAllowed)}
	put := func(s contract.ProjectSettings, stmt, sig string) resp {
		return p.do("PUT", "/projects/"+proj.ID+"/settings", contract.ProjectSettingsRequest{Settings: s, Statement: stmt, Signature: sig}, nil)
	}
	ch := p.adminChallenge("project.settings", proj.ID)
	stmt, sig := p.adminStatement("project.settings", proj.ID, settings, ch, p.app)
	if r := put(tampered, stmt, sig); r.Code != 422 { // body no longer matches the signed params hash
		t.Fatalf("tampered settings: %d %s", r.Code, r.Body)
	}
	stmt, sig = p.adminStatement("project.settings", proj.ID, settings, p.adminChallenge("project.settings", proj.ID), p.dev)
	if r := put(settings, stmt, sig); r.Code != 422 || r.errCode(t) != contract.ErrorCodeBadSignature {
		t.Fatalf("device-key admin signature: %d %s", r.Code, r.Body)
	}
	stmt, sig = p.adminStatement("project.settings", "other", settings, p.adminChallenge("project.settings", "other"), p.app)
	if r := put(settings, stmt, sig); r.Code != 422 {
		t.Fatalf("statement for another target: %d %s", r.Code, r.Body)
	}
	if r := p.do("PUT", "/projects/"+proj.ID+"/settings", contract.ProjectSettingsRequest{Settings: contract.ProjectSettings{ApprovalPolicy: policyp("anything_goes")}, Statement: "a", Signature: "b"}, nil); r.Code != 422 {
		t.Fatalf("unknown policy: %d", r.Code)
	}
	if r := p.do("PUT", "/projects/nope/settings", contract.ProjectSettingsRequest{Settings: settings, Statement: "a", Signature: "b"}, nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
	if r := p.do("POST", "/admin/challenge", contract.AdminChallengeRequest{Action: "shell.exec", Target: "x"}, nil); r.Code != 422 {
		t.Fatalf("unknown admin action: %d", r.Code)
	}
	if e.count(`SELECT count(*) FROM projects WHERE id=? AND pinned=1`, proj.ID) != 0 {
		t.Fatal("a rejected admin action changed the project")
	}
	if e.count(`SELECT count(*) FROM audit_log WHERE action='admin.project.settings' AND result<>'ok'`) < 3 {
		t.Fatal("rejections not audited")
	}
}

func TestPrivacySettingsSigned(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	s := contract.PrivacySettings{PromptPreviewChars: 80, TurnPreviewChars: 100, LiveActivityLabels: contract.LabelModeNone, RetentionEventsDays: 14}
	stmt, sig := p.adminStatement("settings.privacy", "privacy", s, p.adminChallenge("settings.privacy", "privacy"), p.app)
	var got contract.PrivacySettings
	strict(t, p.do("PUT", "/settings/privacy", contract.PrivacySettingsRequest{Settings: s, Statement: stmt, Signature: sig}, nil), &got)
	if got != s {
		t.Fatalf("%+v", got)
	}
	var sv contract.SettingsView
	strict(t, p.get("/settings"), &sv)
	if sv.Privacy != s {
		t.Fatalf("not persisted: %+v", sv.Privacy)
	}
	bad := s
	bad.RetentionEventsDays = 0
	stmt, sig = p.adminStatement("settings.privacy", "privacy", bad, p.adminChallenge("settings.privacy", "privacy"), p.app)
	if r := p.do("PUT", "/settings/privacy", contract.PrivacySettingsRequest{Settings: bad, Statement: stmt, Signature: sig}, nil); r.Code != 422 {
		t.Fatalf("out-of-range privacy setting accepted: %d", r.Code)
	}
}

func TestNotificationSettings(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	qh := "22:00-07:00"
	n := contract.NotificationSettings{TurnCompletedMinSeconds: 30, QuietHoursAllowPermissions: true, Kinds: map[string]bool{"turn_completed": false}, QuietHours: &qh}
	var got contract.NotificationSettings
	strict(t, p.do("PUT", "/settings/notifications", n, nil), &got)
	if got.TurnCompletedMinSeconds != 30 || got.Kinds["turn_completed"] {
		t.Fatalf("%+v", got)
	}
	for _, bad := range []contract.NotificationSettings{
		{TurnCompletedMinSeconds: -1}, {TurnCompletedMinSeconds: 999999}, {Kinds: map[string]bool{"launch_missiles": true}}, {QuietHours: strp("25:00-07:00")}, {QuietHours: strp("nope")},
	} {
		if r := p.do("PUT", "/settings/notifications", bad, nil); r.Code != 422 {
			t.Errorf("%+v accepted: %d", bad, r.Code)
		}
	}
	if e.auditCount("admin.settings.notifications", "ok") != 1 {
		t.Fatal("setting change not audited")
	}
}

func TestRevokeDeviceSignedKillsEverything(t *testing.T) {
	e := newEnv(t)
	admin := e.pair()
	victim := e.pair()
	stmt, sig := admin.adminStatement("device.revoke", victim.id, map[string]any{}, admin.adminChallenge("device.revoke", victim.id), admin.app)
	var ack contract.Ack
	strict(t, admin.do("DELETE", "/devices/"+victim.id, contract.AdminActionRequest{Statement: stmt, Signature: sig}, nil), &ack)
	if !ack.Ok {
		t.Fatal("not ok")
	}
	if r := victim.get("/auth/me"); r.Code != 401 {
		t.Fatalf("revoked device's token still works: %d", r.Code)
	}
	var dl contract.DeviceList
	strict(t, admin.get("/devices"), &dl)
	revoked := 0
	for _, d := range dl.Devices {
		if d.RevokedAt != nil {
			revoked++
		}
	}
	if revoked != 1 {
		t.Fatalf("%+v", dl)
	}
	found := false
	for _, ty := range e.emit.types() {
		found = found || ty == "device.revoked"
	}
	if !found {
		t.Fatal("device.revoked not emitted")
	}
	if r := admin.do("DELETE", "/devices/nope", contract.AdminActionRequest{Statement: "a", Signature: "b"}, nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
	// unsigned or device-key-signed revocation is refused
	other := e.pair()
	stmt, sig = admin.adminStatement("device.revoke", other.id, map[string]any{}, admin.adminChallenge("device.revoke", other.id), admin.dev)
	if r := admin.do("DELETE", "/devices/"+other.id, contract.AdminActionRequest{Statement: stmt, Signature: sig}, nil); r.Code != 422 {
		t.Fatalf("%d", r.Code)
	}
	if r := other.get("/auth/me"); r.Code != 200 {
		t.Fatal("device was revoked by a bad signature")
	}
}

// ---------------------------------------------------------------- checks

func seedCheck(t *testing.T, e *env, remote bool) string {
	t.Helper()
	proj, _ := e.seedProject()
	id := "PROJ1/test"
	if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
		return store.CheckDefinitions.Replace(ctx, tx, []store.CheckDefinition{{ID: id, ProjectID: proj.ID, Name: "test", Kind: contract.CheckKindTest, ArgvJSON: `["true"]`, TimeoutS: 5, RemoteTrigger: remote, ConfigHash: "h"}})
	}); err != nil {
		t.Fatal(err)
	}
	return id
}

func TestRunCheck(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	id := seedCheck(t, e, true)
	path := "/checks/" + strings.ReplaceAll(id, "/", "%2F") + "/run"
	if r := p.do("POST", path, "{}", nil); r.Code != 400 {
		t.Fatalf("missing Idempotency-Key: %d", r.Code)
	}
	hdr := map[string]string{"Idempotency-Key": "run-1"}
	var first contract.RunCheckResponse
	strict(t, p.do("POST", path, "{}", hdr), &first)
	if first.Run.State != contract.CheckStateRunning || first.Run.Trigger != contract.CheckTriggerPhone {
		t.Fatalf("%+v", first)
	}
	var again contract.RunCheckResponse
	strict(t, p.do("POST", path, "{}", hdr), &again)
	if again.Run.ID != first.Run.ID || e.checks.runs != 1 {
		t.Fatalf("replay started a second run: runs=%d", e.checks.runs)
	}
	if r := p.do("POST", path, `{"x":1}`, hdr); r.Code != 422 {
		t.Fatalf("same key, different body: %d", r.Code)
	}
	if r := p.do("POST", path, "", map[string]string{"Idempotency-Key": "run-2"}); r.Code != 400 {
		t.Fatalf("empty body: %d", r.Code)
	}
	e.checks.busy = true
	if r := p.do("POST", path, "{}", map[string]string{"Idempotency-Key": "run-3"}); r.Code != 409 {
		t.Fatalf("busy check: %d", r.Code)
	}
	if r := p.do("POST", "/checks/nope/run", "{}", hdr); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
}

func TestRunCheckRefusesNonRemoteChecks(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	id := seedCheck(t, e, false)
	r := p.do("POST", "/checks/"+strings.ReplaceAll(id, "/", "%2F")+"/run", "{}", map[string]string{"Idempotency-Key": "k"})
	if r.Code != 403 || e.checks.runs != 0 {
		t.Fatalf("remote_trigger=false was not enforced: %d runs=%d", r.Code, e.checks.runs)
	}
}

func TestCancelRun(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	id := seedCheck(t, e, true)
	var run contract.RunCheckResponse
	strict(t, p.do("POST", "/checks/"+strings.ReplaceAll(id, "/", "%2F")+"/run", "{}", map[string]string{"Idempotency-Key": "k"}), &run)
	var ack contract.Ack
	strict(t, p.do("POST", "/checks/runs/"+run.Run.ID+"/cancel", nil, nil), &ack)
	if len(e.checks.cancel) != 1 {
		t.Fatal("runner not told to cancel")
	}
	if err := e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE check_runs SET state='passed' WHERE id=?`, run.Run.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if r := p.do("POST", "/checks/runs/"+run.Run.ID+"/cancel", nil, nil); r.Code != 409 {
		t.Fatalf("cancelling a finished run: %d", r.Code)
	}
	if r := p.do("POST", "/checks/runs/nope/cancel", nil, nil); r.Code != 404 {
		t.Fatalf("%d", r.Code)
	}
}

// ---------------------------------------------------------------- push registration

func TestPushRegistration(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	reg := contract.PushAPNsRequest{Kind: contract.PushKindAlert, Token: strings.Repeat("ab", 32), Environment: contract.PushEnvironmentSandbox, Topic: "dev.example.vector"}
	var ack contract.Ack
	strict(t, p.do("POST", "/push/apns", reg, nil), &ack)
	strict(t, p.do("POST", "/push/apns", reg, nil), &ack) // the app registers on every launch
	if e.count(`SELECT count(*) FROM apns_registrations WHERE invalidated_at IS NULL`) != 1 {
		t.Fatal("re-registering must be a no-op")
	}
	reg2 := reg
	reg2.Token = strings.Repeat("cd", 32)
	strict(t, p.do("POST", "/push/apns", reg2, nil), &ack)
	if e.count(`SELECT count(*) FROM apns_registrations WHERE invalidated_at IS NULL`) != 1 {
		t.Fatal("a new token must supersede the old one")
	}
	strict(t, p.do("DELETE", "/push/apns", reg2, nil), &ack)
	if e.count(`SELECT count(*) FROM apns_registrations WHERE invalidated_at IS NULL`) != 0 {
		t.Fatal("unregister")
	}
	for _, bad := range []contract.PushAPNsRequest{{Kind: "la_update", Token: "ab", Environment: "sandbox", Topic: "t"}, {Kind: "alert", Token: "zz", Environment: "sandbox", Topic: "t"},
		{Kind: "alert", Token: "ab", Environment: "moon", Topic: "t"}, {Kind: "alert", Token: "ab", Environment: "sandbox"}} {
		if r := p.do("POST", "/push/apns", bad, nil); r.Code != 422 {
			t.Errorf("%+v: %d", bad, r.Code)
		}
	}
	// free team: no [apns] configured
	e2 := newEnv(t, func(c *apiCfg) { c.APNsConfigured = false })
	p2 := e2.pair()
	if r := p2.do("POST", "/push/apns", reg, nil); r.Code != 409 {
		t.Fatalf("route apns unavailable must say so: %d", r.Code)
	}
}

func TestLiveActivityRegistration(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	other := e.pair()
	la := contract.PushLiveActivityRequest{LiveActivityID: "LA1", ActivityID: "ACT-1", UpdateToken: strings.Repeat("ab", 20), Environment: contract.PushEnvironmentSandbox}
	var ack contract.Ack
	strict(t, p.do("POST", "/push/live-activity", la, nil), &ack)
	if e.count(`SELECT count(*) FROM live_activities WHERE id='LA1' AND state='active'`) != 1 || e.count(`SELECT count(*) FROM apns_registrations WHERE kind='la_update' AND invalidated_at IS NULL`) != 1 {
		t.Fatal("not registered")
	}
	la.UpdateToken = strings.Repeat("cd", 20) // ActivityKit rotated the token
	strict(t, p.do("POST", "/push/live-activity", la, nil), &ack)
	if e.count(`SELECT count(*) FROM apns_registrations WHERE kind='la_update' AND invalidated_at IS NULL`) != 1 {
		t.Fatal("rotation must supersede")
	}
	if r := other.do("POST", "/push/live-activity", la, nil); r.Code != 404 {
		t.Fatalf("another device's activity: %d", r.Code)
	}
	strict(t, p.do("DELETE", "/push/live-activity", la, nil), &ack)
	if e.count(`SELECT count(*) FROM live_activities WHERE id='LA1' AND state='ended' AND end_reason='user_dismissed'`) != 1 {
		t.Fatal("activity not ended")
	}
}

type capSink struct {
	mu  sync.Mutex
	got map[string]contract.Capabilities
}

func (c *capSink) OnCapabilities(id string, cp contract.Capabilities) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.got[id] = cp
}

func TestCapabilities(t *testing.T) {
	sink := &capSink{got: map[string]contract.Capabilities{}}
	e := newEnv(t, func(c *apiCfg) { c.Capabilities = sink })
	p := e.pair()
	var ack contract.Ack
	strict(t, p.do("PUT", "/push/capabilities", contract.Capabilities{NotificationsAuthorized: true, ForegroundStream: true}, nil), &ack)
	if !sink.got[p.id].NotificationsAuthorized {
		t.Fatal("capabilities not forwarded")
	}
}

// ---------------------------------------------------------------- request hygiene

func TestMalformedAndOversizeBodies(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	for _, c := range []struct{ name, body string }{{"empty", ""}, {"not json", "{nope"}, {"null", "null"}, {"array", "[1]"}, {"trailing", `{"device_id":"x","purpose":"session"} {}`}, {"wrong type", `{"device_id":5}`}} {
		r := e.do(req{method: "POST", path: "/auth/challenge", body: c.body})
		if r.Code != 400 || r.errCode(t) != contract.ErrorCodeBadRequest {
			t.Errorf("%s: %d %s", c.name, r.Code, r.Body)
		}
		e.clk.Advance(time.Minute)
	}
	big := `{"device_id":"` + strings.Repeat("a", 64<<10) + `"}`
	r := p.do("PUT", "/settings/notifications", big, nil)
	if r.Code != 413 || r.errCode(t) != contract.ErrorCodeBadRequest {
		t.Fatalf("oversize body: %d %s", r.Code, r.Body)
	}
	ok := `{"turn_completed_min_seconds":1,"quiet_hours_allow_permissions":false,"lock_screen_redact":false,"live_activity_enabled":false,"kinds":{},"future_member":"ignored"}`
	if r := p.do("PUT", "/settings/notifications", ok, nil); r.Code != 200 {
		t.Fatalf("unknown members must be ignored: %d %s", r.Code, r.Body)
	}
	// a body exactly at the limit is read (and then rejected as malformed), not refused for size
	atLimit := `{"x":"` + strings.Repeat("a", 64<<10-8) + `"}`
	if r := p.do("PUT", "/settings/notifications", atLimit, nil); r.Code == 413 {
		t.Fatalf("64 KiB body refused for size")
	}
}

func TestErrorBodiesAreCanonical(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	for _, r := range []resp{e.get("", "/snapshot"), p.get("/sessions/none"), p.get("/sessions?status=x"), e.do(req{method: "GET", path: "/snapshot", hdr: map[string]string{"Tailscale-User-Login": "x@y"}})} {
		var er contract.ErrorResponse
		if err := json.Unmarshal(r.Body, &er); err != nil || !er.Error.Code.Valid() || er.Error.Message == "" {
			t.Errorf("%d: %s", r.Code, r.Body)
		}
		if r.Header.Get("Cache-Control") != "no-store" || r.Header.Get("X-Content-Type-Options") != "nosniff" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
			t.Errorf("headers: %v", r.Header)
		}
		if strings.Contains(string(r.Body), "sql") || strings.Contains(string(r.Body), "goroutine") {
			t.Errorf("internal detail leaked: %s", r.Body)
		}
	}
}

func TestPairLoginLogoutFlow(t *testing.T) {
	e := newEnv(t)
	p := e.pair()
	var me contract.Me
	strict(t, p.get("/auth/me"), &me)
	if !me.TokenExpiresAt.After(e.clk.Now()) {
		t.Fatal("expiry")
	}
	if got := e.emit.types(); len(got) == 0 || got[0] != "device.paired" {
		t.Fatalf("events %v", got)
	}
	var ack contract.Ack
	strict(t, p.do("POST", "/auth/logout", nil, nil), &ack)
	if r := p.get("/auth/me"); r.Code != 401 {
		t.Fatalf("token survived logout: %d", r.Code)
	}
	p.login() // the phone re-signs a challenge; there is no refresh token
	if r := p.get("/auth/me"); r.Code != 200 {
		t.Fatal(r.Code)
	}
	// a challenge can be used once
	r := e.do(req{method: "POST", path: "/auth/challenge", body: contract.ChallengeRequest{DeviceID: p.id, Purpose: contract.ChallengePurposeSession}})
	var ch contract.Challenge
	r.json(t, &ch)
	iat := e.clk.Now().Unix()
	body := contract.SessionRequest{DeviceID: p.id, Challenge: ch.Challenge, IssuedAt: iat, Signature: sig64(p.dev, devicekey.SessionMessage(p.id, ch.Challenge, iat))}
	if r := e.do(req{method: "POST", path: "/auth/session", body: body}); r.Code != 200 {
		t.Fatalf("%d", r.Code)
	}
	if r := e.do(req{method: "POST", path: "/auth/session", body: body}); r.Code != 410 && r.Code != 401 {
		t.Fatalf("challenge replay accepted: %d", r.Code)
	}
	// admin purposes are not available unauthenticated
	r = e.do(req{method: "POST", path: "/auth/challenge", body: contract.ChallengeRequest{DeviceID: p.id, Purpose: contract.ChallengePurposeAdmin}})
	if r.Code != 422 {
		t.Fatalf("%d", r.Code)
	}
}

var _ = atomic.Int32{}
var _ = http.StatusOK

func boolp(b bool) *bool                                         { return &b }
func strp(s string) *string                                      { return &s }
func policyp(p contract.ApprovalPolicy) *contract.ApprovalPolicy { return &p }

// errors from the real runner map to the documented statuses
type errChecks struct{ run, cancel error }

func (e errChecks) Run(contextT, string, contract.CheckTrigger) (string, error) { return "", e.run }
func (e errChecks) Cancel(contextT, string) error                               { return e.cancel }

func TestCheckRunnerErrorsMapToStatuses(t *testing.T) {
	cases := []struct {
		err  error
		code int
	}{{checks.ErrNotRemote, 403}, {checks.ErrUnknownCheck, 404}, {checks.ErrClosed, 503}, {api.ErrCheckBusy, 409}, {errors.New("boom"), 500}}
	for _, c := range cases {
		e := newEnv(t, func(cfg *apiCfg) { cfg.Checks = errChecks{run: c.err} })
		p := e.pair()
		id := seedCheck(t, e, true)
		r := p.do("POST", "/checks/"+strings.ReplaceAll(id, "/", "%2F")+"/run", "{}", map[string]string{"Idempotency-Key": "k"})
		if r.Code != c.code {
			t.Errorf("%v → %d %s", c.err, r.Code, r.Body)
		}
	}
	for _, c := range []struct {
		err  error
		code int
	}{{checks.ErrUnknownRun, 404}, {checks.ErrNotCancellable, 409}} {
		e := newEnv(t, func(cfg *apiCfg) { cfg.Checks = errChecks{cancel: c.err} })
		p := e.pair()
		id := seedCheck(t, e, true)
		now := time.Now().UnixMilli()
		_ = e.st.WriteNow(e.ctx, func(ctx contextT, tx txT) error {
			return store.CheckRuns.Insert(ctx, tx, store.CheckRun{ID: "RUNX", CheckID: &id, ProjectID: "PROJ1", Trigger: contract.CheckTriggerPhone, State: contract.CheckStateRunning, StartedAt: &now})
		})
		if r := p.do("POST", "/checks/runs/RUNX/cancel", nil, nil); r.Code != c.code {
			t.Errorf("%v → %d %s", c.err, r.Code, r.Body)
		}
	}
}
