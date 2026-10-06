package auth_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/auth/challenge"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/auth/tokens"
	"github.com/samiol29/vector/internal/canonjson"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

// ---------------------------------------------------------------- harness

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type env struct {
	t       *testing.T
	ctx     context.Context
	st      *store.Store
	svc     *auth.Service
	secrets *auth.MemSecrets
	clk     *clock
}

func newEnv(t *testing.T) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	clk := &clock{t: time.Now().Truncate(time.Millisecond)}
	sec := &auth.MemSecrets{}
	return &env{t: t, ctx: ctx, st: st, svc: auth.New(st, sec, clk.Now), secrets: sec, clk: clk}
}

type phone struct {
	e        *env
	dev, app *ecdsa.PrivateKey
	id       string
	token    string
	pushKey  string
}

func x963(k *ecdsa.PrivateKey) []byte {
	b, err := k.PublicKey.ECDH()
	if err != nil {
		panic(err)
	}
	return b.Bytes()
}

func sign(k *ecdsa.PrivateKey, msg []byte) []byte {
	h := sha256.Sum256(msg)
	sig, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		panic(err)
	}
	return sig
}

func sig64(k *ecdsa.PrivateKey, msg []byte) string {
	return base64.StdEncoding.EncodeToString(sign(k, msg))
}

func newKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	return k
}

func (e *env) pairRequest(code string, dev, app *ecdsa.PrivateKey) contract.PairRequest {
	msg := devicekey.PairingMessage(code, x963(dev), x963(app))
	return contract.PairRequest{
		Code: code, DeviceName: "Test iPhone", Model: "iPhone13,2", OsVersion: "27.0", AppVersion: "1.0",
		DeviceKey:   contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(dev)), AccessControl: "privateKeyUsage"},
		ApprovalKey: contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(app)), AccessControl: "privateKeyUsage+biometryCurrentSet"},
		Proofs:      contract.PairProofs{DeviceSig: sig64(dev, msg), ApprovalSig: sig64(app, msg)},
	}
}

// pairPhone pairs a fresh phone with the given scopes and logs it in.
func (e *env) pairPhone(scopes ...contract.Scope) *phone {
	e.t.Helper()
	ic, err := e.svc.NewPairingCode(e.ctx, scopes)
	if err != nil {
		e.t.Fatal(err)
	}
	p := &phone{e: e, dev: newKey(), app: newKey()}
	resp, err := e.svc.Pair(e.ctx, e.pairRequest(ic.Code, p.dev, p.app), auth.Origin{})
	if err != nil {
		e.t.Fatalf("pair: %v", err)
	}
	p.id, p.pushKey = resp.DeviceID, resp.PushKey
	p.login()
	return p
}

func (p *phone) login() {
	p.e.t.Helper()
	ch, err := p.e.svc.IssueChallenge(p.e.ctx, p.id, contract.ChallengePurposeSession)
	if err != nil {
		p.e.t.Fatal(err)
	}
	iat := p.e.clk.Now().Unix()
	resp, err := p.e.svc.Session(p.e.ctx, contract.SessionRequest{DeviceID: p.id, Challenge: ch.Challenge, IssuedAt: iat,
		Signature: sig64(p.dev, devicekey.SessionMessage(p.id, ch.Challenge, iat))}, auth.Origin{})
	if err != nil {
		p.e.t.Fatalf("session: %v", err)
	}
	p.token = resp.AccessToken
}

func (p *phone) principal() tokens.Principal {
	p.e.t.Helper()
	pr, err := p.e.svc.Authenticate(p.e.ctx, p.token)
	if err != nil {
		p.e.t.Fatalf("authenticate: %v", err)
	}
	return pr
}

func wantErr(t *testing.T, err error, status int, code contract.ErrorCode) {
	t.Helper()
	ae, ok := auth.AsError(err)
	if !ok {
		t.Fatalf("want auth error %d/%s, got %v", status, code, err)
	}
	if ae.Status != status || ae.Code != code {
		t.Fatalf("want %d/%s, got %d/%s (%s)", status, code, ae.Status, ae.Code, ae.Message)
	}
}

func (e *env) auditCount(action, result string) int {
	e.t.Helper()
	var n int
	if err := e.st.Read().QueryRowContext(e.ctx, `SELECT count(*) FROM audit_log WHERE action=? AND result=?`, action, result).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

// seedRequest inserts a pending permission request on a fresh session.
func (e *env) seedRequest(id string) store.PermissionRequest {
	e.t.Helper()
	now := e.clk.Now()
	r := store.PermissionRequest{ID: id, SessionID: "S-" + id, ToolName: "Bash", InputSummary: `{"command":"npm install zod"}`,
		InputHash: "sha256:" + strings.Repeat("ab", 32), RiskFlags: "[]", State: contract.PermissionStatePending, HoldSeconds: 45,
		RequestedAt: now.UnixMilli(), ExpiresAt: now.Add(45 * time.Second).UnixMilli()}
	err := e.st.WriteNow(e.ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.Sessions.Insert(ctx, tx, store.Session{ID: r.SessionID, ClaudeSessionID: r.SessionID, Status: contract.SessionStatusAwaitingPermission, StartedAt: 1, LastEventAt: 1, DiscoveredVia: "hook"}); err != nil {
			return err
		}
		return store.PermissionRequests.Insert(ctx, tx, r)
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// apply is a minimal arbiter: CAS pending→delivered then insert the decision row.
func (e *env) apply(key string) auth.ApplyDecision {
	return func(ctx context.Context, tx *sql.Tx, v auth.Verified) *auth.Error {
		ok, err := store.PermissionRequests.Transition(ctx, tx, v.Request.ID, contract.PermissionStateDelivered, nil, e.clk.Now().UnixMilli())
		if err != nil {
			return &auth.Error{Status: 500, Code: contract.ErrorCodeInternal, Message: err.Error()}
		}
		if !ok {
			return &auth.Error{Status: http.StatusConflict, Code: contract.ErrorCodeConflict, Message: "request already resolved"}
		}
		row := v.Row("D-"+v.Request.ID, `{"hookSpecificOutput":{}}`, key, e.clk.Now())
		if err := store.PermissionDecisions.Insert(ctx, tx, row); err != nil {
			return &auth.Error{Status: 500, Code: contract.ErrorCodeInternal, Message: err.Error()}
		}
		return nil
	}
}

// decisionCall builds a signed decision for req using signer (device or approval key).
type decisionOpts struct {
	kind      contract.DecisionKind
	keyPurp   contract.KeyPurpose
	signer    *ecdsa.PrivateKey
	deviceID  string
	inputHash string
	note      *string
	noteHash  *string
	issuedAt  int64
	challenge string
	mutate    func(map[string]any)
}

func (p *phone) challengeFor(req store.PermissionRequest) string {
	p.e.t.Helper()
	ch, err := p.e.svc.IssueDecisionChallenge(p.e.ctx, p.principal(), req.ID, time.UnixMilli(req.ExpiresAt))
	if err != nil {
		p.e.t.Fatal(err)
	}
	return ch.Challenge
}

func (p *phone) decision(req store.PermissionRequest, o decisionOpts) auth.DecisionInput {
	p.e.t.Helper()
	if o.kind == "" {
		o.kind = contract.DecisionKindAllowOnce
	}
	if o.keyPurp == "" {
		o.keyPurp = contract.KeyPurposeApproval
	}
	if o.signer == nil {
		o.signer = p.app
	}
	if o.deviceID == "" {
		o.deviceID = p.id
	}
	if o.inputHash == "" {
		o.inputHash = req.InputHash
	}
	if o.issuedAt == 0 {
		o.issuedAt = p.e.clk.Now().Unix()
	}
	if o.challenge == "" {
		o.challenge = p.challengeFor(req)
	}
	if o.note != nil && o.noteHash == nil {
		h := devicekey.NoteHash(*o.note)
		o.noteHash = &h
	}
	m := map[string]any{"v": 1, "typ": "vector.decision", "device_id": o.deviceID, "key": string(o.keyPurp), "request_id": req.ID, "kind": string(o.kind),
		"input_hash": o.inputHash, "note_sha256": nil, "challenge": o.challenge, "issued_at": o.issuedAt}
	if o.noteHash != nil {
		m["note_sha256"] = *o.noteHash
	}
	if o.mutate != nil {
		o.mutate(m)
	}
	raw, _ := json.Marshal(m)
	return auth.DecisionInput{Principal: p.principal(), RequestID: req.ID, Statement: base64.RawURLEncoding.EncodeToString(raw), Signature: sig64(o.signer, raw), Note: o.note, IdempotencyKey: "idem-" + o.challenge}
}

// ---------------------------------------------------------------- pairing

func TestPairHappyPath(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	d, err := store.Devices.Get(e.ctx, e.st.Read(), p.id)
	if err != nil || !d.Active() || len(d.Scopes()) != 4 {
		t.Fatalf("device %+v err=%v", d, err)
	}
	keys, _ := store.DeviceKeys.ByDevice(e.ctx, e.st.Read(), p.id)
	if len(keys) != 2 {
		t.Fatalf("keys=%d", len(keys))
	}
	pk, err := e.secrets.Get(d.PushKeyRef)
	if err != nil || len(pk) != 32 || base64.StdEncoding.EncodeToString(pk) != p.pushKey {
		t.Fatalf("push key not stored consistently: %v", err)
	}
	if e.auditCount("auth.pair", "ok") != 1 {
		t.Fatal("pairing not audited")
	}
}

func TestPairRejections(t *testing.T) {
	e := newEnv(t)
	ic, _ := e.svc.NewPairingCode(e.ctx, nil)
	dev, app := newKey(), newKey()
	good := func() contract.PairRequest { return e.pairRequest(ic.Code, dev, app) }

	mut := func(name string, f func(*contract.PairRequest), status int, code contract.ErrorCode) {
		r := good()
		f(&r)
		_, err := e.svc.Pair(e.ctx, r, auth.Origin{})
		t.Run(name, func(t *testing.T) { wantErr(t, err, status, code) })
	}
	mut("approval key not biometry gated", func(r *contract.PairRequest) { r.ApprovalKey.AccessControl = "privateKeyUsage" }, 422, contract.ErrorCodeInvalid)
	mut("device key requires biometry", func(r *contract.PairRequest) { r.DeviceKey.AccessControl = "privateKeyUsage+biometryCurrentSet" }, 422, contract.ErrorCodeInvalid)
	mut("device proof forged", func(r *contract.PairRequest) { r.Proofs.DeviceSig = sig64(newKey(), []byte("x")) }, 422, contract.ErrorCodeBadSignature)
	mut("approval proof forged", func(r *contract.PairRequest) { r.Proofs.ApprovalSig = sig64(newKey(), []byte("x")) }, 422, contract.ErrorCodeBadSignature)
	mut("proofs swapped", func(r *contract.PairRequest) {
		r.Proofs.DeviceSig, r.Proofs.ApprovalSig = r.Proofs.ApprovalSig, r.Proofs.DeviceSig
	}, 422, contract.ErrorCodeBadSignature)
	mut("same key twice", func(r *contract.PairRequest) { r.ApprovalKey.PublicKey = r.DeviceKey.PublicKey }, 422, contract.ErrorCodeInvalid)
	mut("garbage key", func(r *contract.PairRequest) { r.DeviceKey.PublicKey = "AAAA" }, 422, contract.ErrorCodeInvalid)
	mut("empty name", func(r *contract.PairRequest) { r.DeviceName = "" }, 422, contract.ErrorCodeInvalid)
	mut("wrong code", func(r *contract.PairRequest) {
		r.Code = "ABCDEFGHJK"
		msg := devicekey.PairingMessage(r.Code, x963(dev), x963(app))
		r.Proofs = contract.PairProofs{DeviceSig: sig64(dev, msg), ApprovalSig: sig64(app, msg)}
	}, 403, contract.ErrorCodeForbidden)
	mut("malformed code", func(r *contract.PairRequest) { r.Code = "short" }, 403, contract.ErrorCodeForbidden)

	// none of the rejections consumed the code: the right request still works, once.
	if _, err := e.svc.Pair(e.ctx, good(), auth.Origin{}); err != nil {
		t.Fatalf("code was burned by a rejected attempt: %v", err)
	}
	_, err := e.svc.Pair(e.ctx, good(), auth.Origin{})
	wantErr(t, err, 403, contract.ErrorCodeForbidden) // single use
	if e.auditCount("auth.pair", "bad_signature") != 3 || e.auditCount("auth.pair", "denied") < 3 {
		t.Fatal("rejected pairing attempts must be audited")
	}
}

func TestPairingCodeExpiresAndIsReplacedByANewOne(t *testing.T) {
	e := newEnv(t)
	first, _ := e.svc.NewPairingCode(e.ctx, nil)
	second, _ := e.svc.NewPairingCode(e.ctx, nil)
	dev, app := newKey(), newKey()
	_, err := e.svc.Pair(e.ctx, e.pairRequest(first.Code, dev, app), auth.Origin{})
	wantErr(t, err, 403, contract.ErrorCodeForbidden) // replaced
	e.clk.Advance(auth.PairingCodeTTL + time.Second)
	_, err = e.svc.Pair(e.ctx, e.pairRequest(second.Code, dev, app), auth.Origin{})
	wantErr(t, err, 403, contract.ErrorCodeForbidden) // expired
}

func TestNormalizeCode(t *testing.T) {
	for in, want := range map[string]string{"abcdefghjk": "ABCDEFGHJK", "ABCDE-FGHJK": "ABCDEFGHJK", "0123456789": "0123456789", "OIl1O0Il10": "0111001110"} {
		if got, ok := auth.NormalizeCode(in); !ok || got != want {
			t.Errorf("%q → %q,%v want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "ABCDEFGHJ", "ABCDEFGHJKM", "ABCDEFGHJU", "ABCDEFGHJ!"} {
		if _, ok := auth.NormalizeCode(in); ok {
			t.Errorf("%q should be rejected", in)
		}
	}
}

func TestCodesAreRandomAndWellFormed(t *testing.T) {
	e := newEnv(t)
	seen := map[string]bool{}
	for i := 0; i < 50; i++ {
		ic, err := e.svc.NewPairingCode(e.ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		if n, ok := auth.NormalizeCode(ic.Code); !ok || n != ic.Code || seen[ic.Code] {
			t.Fatalf("bad or repeated code %q", ic.Code)
		}
		seen[ic.Code] = true
	}
	if _, err := e.svc.NewPairingCode(e.ctx, []contract.Scope{"root"}); err == nil {
		t.Fatal("unknown scope accepted")
	}
}

func TestObserveOnlyDeviceGetsOnlyObserve(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone(contract.ScopeObserve)
	pr := p.principal()
	if !pr.Has(contract.ScopeObserve) || pr.Has(contract.ScopeApprove) || pr.Has(contract.ScopeAdmin) {
		t.Fatalf("scopes=%v", pr.Scopes)
	}
}

// ---------------------------------------------------------------- sessions and tokens

func TestSessionRejections(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	issue := func() string {
		ch, err := e.svc.IssueChallenge(e.ctx, p.id, contract.ChallengePurposeSession)
		if err != nil {
			t.Fatal(err)
		}
		return ch.Challenge
	}
	req := func(ch string, iat int64, k *ecdsa.PrivateKey) contract.SessionRequest {
		return contract.SessionRequest{DeviceID: p.id, Challenge: ch, IssuedAt: iat, Signature: sig64(k, devicekey.SessionMessage(p.id, ch, iat))}
	}
	now := e.clk.Now().Unix()

	_, err := e.svc.Session(e.ctx, req(issue(), now, p.app), auth.Origin{}) // approval key must not log in
	wantErr(t, err, 401, contract.ErrorCodeBadSignature)
	_, err = e.svc.Session(e.ctx, req(issue(), now, newKey()), auth.Origin{})
	wantErr(t, err, 401, contract.ErrorCodeBadSignature)
	_, err = e.svc.Session(e.ctx, req(issue(), now-int64(auth.ClockSkew/time.Second)-5, p.dev), auth.Origin{})
	wantErr(t, err, 401, contract.ErrorCodeClock)
	_, err = e.svc.Session(e.ctx, req(issue(), now+int64(auth.ClockSkew/time.Second)+5, p.dev), auth.Origin{})
	wantErr(t, err, 401, contract.ErrorCodeClock)
	_, err = e.svc.Session(e.ctx, req(strings.Repeat("A", 43), now, p.dev), auth.Origin{}) // never issued
	wantErr(t, err, 410, contract.ErrorCodeChallengeExpired)
	_, err = e.svc.Session(e.ctx, req("short", now, p.dev), auth.Origin{})
	wantErr(t, err, 410, contract.ErrorCodeChallengeExpired)

	ch := issue() // single use
	if _, err := e.svc.Session(e.ctx, req(ch, now, p.dev), auth.Origin{}); err != nil {
		t.Fatal(err)
	}
	_, err = e.svc.Session(e.ctx, req(ch, now, p.dev), auth.Origin{})
	wantErr(t, err, 410, contract.ErrorCodeChallengeExpired)

	ch = issue() // expiry
	e.clk.Advance(challenge.SessionTTL + time.Second)
	_, err = e.svc.Session(e.ctx, req(ch, e.clk.Now().Unix(), p.dev), auth.Origin{})
	wantErr(t, err, 410, contract.ErrorCodeChallengeExpired)

	// A challenge issued for another device is unusable here, and clock/signature failures did not burn good ones.
	other := e.pairPhone()
	chO, _ := e.svc.IssueChallenge(e.ctx, other.id, contract.ChallengePurposeSession)
	_, err = e.svc.Session(e.ctx, contract.SessionRequest{DeviceID: p.id, Challenge: chO.Challenge, IssuedAt: e.clk.Now().Unix(),
		Signature: sig64(p.dev, devicekey.SessionMessage(p.id, chO.Challenge, e.clk.Now().Unix()))}, auth.Origin{})
	wantErr(t, err, 401, contract.ErrorCodeInvalid)
	chBad := issue()
	_, _ = e.svc.Session(e.ctx, req(chBad, e.clk.Now().Unix()-1000, p.dev), auth.Origin{})
	if _, err := e.svc.Session(e.ctx, req(chBad, e.clk.Now().Unix(), p.dev), auth.Origin{}); err != nil {
		t.Fatalf("a clock rejection burned the challenge: %v", err)
	}
	if e.auditCount("auth.session", "bad_signature") < 2 || e.auditCount("auth.session", "challenge_expired") < 3 {
		t.Fatal("rejected sessions must be audited")
	}
}

func TestChallengeForUnknownDeviceLooksNormalButNeverVerifies(t *testing.T) {
	e := newEnv(t)
	ch, err := e.svc.IssueChallenge(e.ctx, "01NOSUCHDEVICE", contract.ChallengePurposeSession)
	if err != nil || len(ch.Challenge) != 43 {
		t.Fatalf("ch=%+v err=%v", ch, err)
	}
	_, err = e.svc.Session(e.ctx, contract.SessionRequest{DeviceID: "01NOSUCHDEVICE", Challenge: ch.Challenge, IssuedAt: e.clk.Now().Unix(), Signature: sig64(newKey(), []byte("x"))}, auth.Origin{})
	wantErr(t, err, 401, contract.ErrorCodeUnauthorized)
	for _, pur := range []contract.ChallengePurpose{contract.ChallengePurposeDecision, contract.ChallengePurposeAdmin, contract.ChallengePurposePair, contract.ChallengePurposeRekey} {
		_, err = e.svc.IssueChallenge(e.ctx, "x", pur)
		wantErr(t, err, 422, contract.ErrorCodeInvalid)
	}
}

func TestTokenLifetimeLogoutAndRevocation(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	if _, err := e.svc.Authenticate(e.ctx, "vtk_"+strings.Repeat("A", 43)); !errors.Is(err, tokens.ErrUnauthorized) {
		t.Fatalf("unknown token: %v", err)
	}
	for _, bad := range []string{"", "nope", "vtk_short"} {
		if _, err := e.svc.Authenticate(e.ctx, bad); !errors.Is(err, tokens.ErrUnauthorized) {
			t.Fatalf("%q: %v", bad, err)
		}
	}
	// token expires after 15 minutes
	e.clk.Advance(tokens.TTL - time.Second)
	if _, err := e.svc.Authenticate(e.ctx, p.token); err != nil {
		t.Fatal(err)
	}
	e.clk.Advance(2 * time.Second)
	if _, err := e.svc.Authenticate(e.ctx, p.token); !errors.Is(err, tokens.ErrUnauthorized) {
		t.Fatal("expired token accepted")
	}
	// logout
	p.login()
	if err := e.svc.Logout(e.ctx, p.principal()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(e.ctx, p.token); !errors.Is(err, tokens.ErrUnauthorized) {
		t.Fatal("token usable after logout")
	}
	// revoking the device kills tokens at once and blocks a new login
	p.login()
	if err := e.svc.RevokeDevice(e.ctx, p.id, "stolen"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(e.ctx, p.token); !errors.Is(err, tokens.ErrUnauthorized) {
		t.Fatal("token usable after device revocation")
	}
	ch, _ := e.svc.IssueChallenge(e.ctx, p.id, contract.ChallengePurposeSession)
	iat := e.clk.Now().Unix()
	_, err := e.svc.Session(e.ctx, contract.SessionRequest{DeviceID: p.id, Challenge: ch.Challenge, IssuedAt: iat, Signature: sig64(p.dev, devicekey.SessionMessage(p.id, ch.Challenge, iat))}, auth.Origin{})
	wantErr(t, err, 401, contract.ErrorCodeUnauthorized)
	if _, err := e.secrets.Get("push-key:" + p.id); err == nil {
		t.Fatal("push key survived revocation")
	}
}

func TestParseBearer(t *testing.T) {
	tok := "vtk_" + strings.Repeat("A", 43)
	for h, ok := range map[string]bool{"Bearer " + tok: true, "bearer " + tok: true, "Bearer  " + tok + " ": true, "Basic " + tok: false, tok: false, "Bearer vtk_x": false, "Bearer abc": false, "": false} {
		if got, k := tokens.ParseBearer(h); k != ok || (ok && got != tok) {
			t.Errorf("%q → %q,%v", h, got, k)
		}
	}
}

// ---------------------------------------------------------------- decisions (§11.3)

func TestDecisionHappyPaths(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	cases := []struct {
		kind   contract.DecisionKind
		key    contract.KeyPurpose
		signer *ecdsa.PrivateKey
	}{
		{contract.DecisionKindAllowOnce, contract.KeyPurposeApproval, p.app},
		{contract.DecisionKindAllowSessionRule, contract.KeyPurposeApproval, p.app},
		{contract.DecisionKindAllowAcceptEdits, contract.KeyPurposeApproval, p.app},
		{contract.DecisionKindDeny, contract.KeyPurposeDevice, p.dev}, // Deny: device key, no Face ID
		{contract.DecisionKindDeny, contract.KeyPurposeApproval, p.app},
		{contract.DecisionKindDenyInterrupt, contract.KeyPurposeDevice, p.dev},
	}
	for i, c := range cases {
		req := e.seedRequest(fmt.Sprintf("R%d", i))
		note := "because"
		in := p.decision(req, decisionOpts{kind: c.kind, keyPurp: c.key, signer: c.signer, note: &note})
		v, err := e.svc.Decide(e.ctx, in, e.apply(in.IdempotencyKey))
		if err != nil || v.Replay || v.Statement.Kind != c.kind {
			t.Fatalf("%s/%s: v=%+v err=%v", c.kind, c.key, v, err)
		}
		row, err := store.PermissionDecisions.ByRequest(e.ctx, e.st.Read(), req.ID)
		if err != nil || row.Note == nil || *row.Note != note {
			t.Fatalf("decision row: %+v err=%v", row, err)
		}
	}
	if e.auditCount("permission.decision", "ok") != len(cases) {
		t.Fatal("decisions not audited")
	}
}

func TestDecisionRejectionMatrix(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	observe := e.pairPhone(contract.ScopeObserve)
	other := e.pairPhone()

	type tc struct {
		name   string
		status int
		code   contract.ErrorCode
		build  func(req store.PermissionRequest) auth.DecisionInput
	}
	long := strings.Repeat("x", 201)
	tests := []tc{
		{"observe-only device (403)", 403, contract.ErrorCodeForbidden, func(r store.PermissionRequest) auth.DecisionInput {
			return observe.decision(r, decisionOpts{})
		}},
		{"statement names another device (401)", 401, contract.ErrorCodeUnauthorized, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{deviceID: other.id, signer: other.app})
		}},
		{"allow signed with device key (422 wrong_key)", 422, contract.ErrorCodeWrongKey, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{keyPurp: contract.KeyPurposeDevice, signer: p.dev})
		}},
		{"allow_session_rule with device key (422 wrong_key)", 422, contract.ErrorCodeWrongKey, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{kind: contract.DecisionKindAllowSessionRule, keyPurp: contract.KeyPurposeDevice, signer: p.dev})
		}},
		{"signed by a different key (422 bad_signature)", 422, contract.ErrorCodeBadSignature, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{signer: newKey()})
		}},
		{"signed with the device key but claims approval (422 bad_signature)", 422, contract.ErrorCodeBadSignature, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{signer: p.dev})
		}},
		{"another phone's key (422 bad_signature)", 422, contract.ErrorCodeBadSignature, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{signer: other.app})
		}},
		{"signature over different bytes (422 bad_signature)", 422, contract.ErrorCodeBadSignature, func(r store.PermissionRequest) auth.DecisionInput {
			in := p.decision(r, decisionOpts{})
			in.Signature = sig64(p.app, []byte("something else"))
			return in
		}},
		{"signature not base64 (422 bad_signature)", 422, contract.ErrorCodeBadSignature, func(r store.PermissionRequest) auth.DecisionInput {
			in := p.decision(r, decisionOpts{})
			in.Signature = "!!!"
			return in
		}},
		{"statement for another request (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			in := p.decision(r, decisionOpts{})
			in.RequestID = "SOMEONE-ELSE"
			return in
		}},
		{"challenge for another request (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			o := e.seedRequest("X-" + r.ID)
			return p.decision(r, decisionOpts{challenge: p.challengeFor(o)})
		}},
		{"challenge for another device (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{challenge: other.challengeFor(r)})
		}},
		{"challenge never issued (410)", 410, contract.ErrorCodeChallengeExpired, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{challenge: strings.Repeat("Z", 43)})
		}},
		{"skewed issued_at, past (422 clock)", 422, contract.ErrorCodeClock, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{issuedAt: e.clk.Now().Unix() - 400})
		}},
		{"skewed issued_at, future (422 clock)", 422, contract.ErrorCodeClock, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{issuedAt: e.clk.Now().Unix() + 400})
		}},
		{"input_hash mismatch (422 input_changed)", 422, contract.ErrorCodeInputChanged, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{inputHash: "sha256:" + strings.Repeat("00", 32)})
		}},
		{"note sent but not committed (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			in := p.decision(r, decisionOpts{})
			n := "sneaky"
			in.Note = &n
			return in
		}},
		{"note differs from note_sha256 (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			n := "committed"
			in := p.decision(r, decisionOpts{note: &n})
			m := "swapped"
			in.Note = &m
			return in
		}},
		{"note_sha256 without a note (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			h := devicekey.NoteHash("x")
			return p.decision(r, decisionOpts{noteHash: &h})
		}},
		{"note over 200 characters (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{note: &long})
		}},
		{"unsigned garbage statement (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			in := p.decision(r, decisionOpts{})
			in.Statement = base64.RawURLEncoding.EncodeToString([]byte(`{"v":1}`))
			return in
		}},
		{"statement not base64url (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			in := p.decision(r, decisionOpts{})
			in.Statement = "@@@"
			return in
		}},
		{"wrong typ (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{mutate: func(m map[string]any) { m["typ"] = "mc.decision" }})
		}},
		{"unknown extra member (422)", 422, contract.ErrorCodeInvalid, func(r store.PermissionRequest) auth.DecisionInput {
			return p.decision(r, decisionOpts{mutate: func(m map[string]any) { m["extra"] = 1 }})
		}},
	}
	for i, c := range tests {
		t.Run(c.name, func(t *testing.T) {
			req := e.seedRequest(fmt.Sprintf("M%02d", i))
			in := c.build(req)
			before := e.auditCount("permission.decision", "ok")
			_, err := e.svc.Decide(e.ctx, in, func(context.Context, *sql.Tx, auth.Verified) *auth.Error {
				t.Error("arbiter ran for a rejected decision")
				return nil
			})
			wantErr(t, err, c.status, c.code)
			got, _ := store.PermissionRequests.Get(e.ctx, e.st.Read(), req.ID)
			if got.State != contract.PermissionStatePending {
				t.Fatalf("rejected decision changed state to %s", got.State)
			}
			if e.auditCount("permission.decision", "ok") != before {
				t.Fatal("rejected decision audited as ok")
			}
		})
	}
	// every rejection above is in the audit log with a reason
	var n int
	_ = e.st.Read().QueryRowContext(e.ctx, `SELECT count(*) FROM audit_log WHERE action='permission.decision' AND result<>'ok' AND detail LIKE '%reason%'`).Scan(&n)
	if n < len(tests)-2 { // the 410-for-unknown-device style rows are included; allow slack for none
		t.Fatalf("only %d rejected attempts audited, want ≥ %d", n, len(tests)-2)
	}
}

func TestNoTokenIsUnauthorized(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.Authenticate(e.ctx, ""); !errors.Is(err, tokens.ErrUnauthorized) {
		t.Fatal("empty bearer accepted")
	}
}

func TestChallengeIsSingleUseAndNotBurnedByARejectedAttempt(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	req := e.seedRequest("R1")
	ch := p.challengeFor(req)

	bad := p.decision(req, decisionOpts{challenge: ch, issuedAt: e.clk.Now().Unix() - 999}) // clock failure after consume
	_, err := e.svc.Decide(e.ctx, bad, e.apply("k1"))
	wantErr(t, err, 422, contract.ErrorCodeClock)

	good := p.decision(req, decisionOpts{challenge: ch})
	if _, err := e.svc.Decide(e.ctx, good, e.apply("k2")); err != nil {
		t.Fatalf("challenge was burned by a rejected attempt: %v", err)
	}
	// replay with a fresh idempotency key and the same challenge: used
	req2 := e.seedRequest("R2")
	_ = req2
	again := p.decision(req, decisionOpts{challenge: ch})
	again.IdempotencyKey = "k3"
	_, err = e.svc.Decide(e.ctx, again, e.apply("k3"))
	wantErr(t, err, 410, contract.ErrorCodeChallengeExpired)
}

func TestExpiredChallengeAndExpiredRequest(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	req := e.seedRequest("R1")
	in := p.decision(req, decisionOpts{})
	e.clk.Advance(challenge.DecisionMaxTTL + time.Second)
	_, err := e.svc.Decide(e.ctx, in, e.apply("k"))
	wantErr(t, err, 410, contract.ErrorCodeChallengeExpired)

	// the challenge never outlives the request, and an expired request gets none
	short := store.PermissionRequest{ID: "R2", ExpiresAt: e.clk.Now().Add(10 * time.Second).UnixMilli()}
	ch, err := e.svc.IssueDecisionChallenge(e.ctx, p.principal(), short.ID, time.UnixMilli(short.ExpiresAt))
	if err != nil || ch.ExpiresAt.Sub(e.clk.Now()) > 10*time.Second+time.Millisecond {
		t.Fatalf("challenge outlives the request: %+v err=%v", ch, err)
	}
	_, err = e.svc.IssueDecisionChallenge(e.ctx, p.principal(), "R3", e.clk.Now().Add(-time.Second))
	wantErr(t, err, 410, contract.ErrorCodeGone)
	far, _ := e.svc.IssueDecisionChallenge(e.ctx, p.principal(), "R4", e.clk.Now().Add(time.Hour))
	if far.ExpiresAt.Sub(e.clk.Now()) > challenge.DecisionMaxTTL+time.Millisecond {
		t.Fatal("challenge longer than 90 s")
	}
}

func TestDecidedRequestIs409AndLosingARaceKeepsTheChallenge(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	req := e.seedRequest("R1")
	// the owner answered natively first
	err := e.st.WriteNow(e.ctx, func(ctx context.Context, tx *sql.Tx) error {
		reason := contract.ReleaseReasonNativeAnswered
		_, err := store.PermissionRequests.Transition(ctx, tx, req.ID, contract.PermissionStateReleased, &reason, e.clk.Now().UnixMilli())
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	ch := p.challengeFor(req)
	in := p.decision(req, decisionOpts{challenge: ch})
	_, err = e.svc.Decide(e.ctx, in, e.apply("k"))
	wantErr(t, err, 409, contract.ErrorCodeConflict)
	if e.auditCount("permission.decision", "conflict") != 1 {
		t.Fatal("conflict not audited")
	}
	// the challenge survived the rolled-back apply
	var used sql.NullInt64
	h, _ := challenge.Hash(ch)
	_ = e.st.Read().QueryRowContext(e.ctx, `SELECT used_at FROM auth_challenges WHERE nonce_hash=?`, h).Scan(&used)
	if used.Valid {
		t.Fatal("a 409 burned the challenge")
	}
}

func TestIdempotencyReplay(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	req := e.seedRequest("R1")
	in := p.decision(req, decisionOpts{})
	in.IdempotencyKey = "key-1"
	v1, err := e.svc.Decide(e.ctx, in, e.apply("key-1"))
	if err != nil || v1.Replay {
		t.Fatal(err)
	}
	// identical replay returns the original and does not touch the arbiter
	v2, err := e.svc.Decide(e.ctx, in, func(context.Context, *sql.Tx, auth.Verified) *auth.Error {
		t.Error("arbiter re-ran on replay")
		return nil
	})
	if err != nil || !v2.Replay || v2.Prior.RequestID != req.ID {
		t.Fatalf("replay: %+v err=%v", v2, err)
	}
	// same key, different body → 422
	other := p.decision(req, decisionOpts{kind: contract.DecisionKindDeny, keyPurp: contract.KeyPurposeDevice, signer: p.dev})
	other.IdempotencyKey = "key-1"
	_, err = e.svc.Decide(e.ctx, other, e.apply("key-1"))
	wantErr(t, err, 422, contract.ErrorCodeInvalid)
	// same key from another device → 422
	q := e.pairPhone()
	req2 := e.seedRequest("R2")
	in3 := q.decision(req2, decisionOpts{})
	in3.IdempotencyKey = "key-1"
	_, err = e.svc.Decide(e.ctx, in3, e.apply("key-1"))
	wantErr(t, err, 422, contract.ErrorCodeInvalid)
}

func TestRevokedKeyIsRejectedButHistoryStillVerifies(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	req := e.seedRequest("R1")
	in := p.decision(req, decisionOpts{})
	if _, err := e.svc.Decide(e.ctx, in, e.apply(in.IdempotencyKey)); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.RevokeDevice(e.ctx, p.id, "lost phone"); err != nil {
		t.Fatal(err)
	}
	// the (still unexpired) token is dead, so the signature can no longer even be presented
	if _, err := e.svc.Authenticate(e.ctx, p.token); !errors.Is(err, tokens.ErrUnauthorized) {
		t.Fatal("revoked device authenticates")
	}
	// historical decision re-verifies offline against the stored public key
	row, err := store.PermissionDecisions.ByRequest(e.ctx, e.st.Read(), req.ID)
	if err != nil {
		t.Fatal(err)
	}
	key, err := store.DeviceKeys.Get(e.ctx, e.st.Read(), row.SigningKeyID)
	if err != nil || key.RevokedAt == nil {
		t.Fatalf("signing key row: %+v err=%v", key, err)
	}
	pub, err := devicekey.ParsePublicKey(key.PublicKey)
	if err != nil || !devicekey.Verify(pub, row.Statement, row.Signature) {
		t.Fatal("historical decision no longer verifies after revocation")
	}
	st, err := devicekey.ParseDecisionStatement(row.Statement)
	if err != nil || st.RequestID != req.ID {
		t.Fatalf("stored statement: %+v err=%v", st, err)
	}
}

func TestRevokedKeyWithLiveTokenIsRejected(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	pr := p.principal() // keep the principal across the key revocation to prove the key check itself holds
	req := e.seedRequest("R1")
	in := p.decision(req, decisionOpts{})
	if err := e.st.WriteNow(e.ctx, func(ctx context.Context, tx *sql.Tx) error {
		_, err := store.DeviceKeys.RevokeAllForDevice(ctx, tx, p.id, "device_revoked", e.clk.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	in.Principal = pr
	_, err := e.svc.Decide(e.ctx, in, e.apply("k"))
	wantErr(t, err, 422, contract.ErrorCodeBadSignature)
}

func TestApplyInternalErrorAbortsTheJob(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	req := e.seedRequest("R1")
	in := p.decision(req, decisionOpts{})
	_, err := e.svc.Decide(e.ctx, in, func(context.Context, *sql.Tx, auth.Verified) *auth.Error {
		return &auth.Error{Status: 500, Code: contract.ErrorCodeInternal, Message: "boom"}
	})
	wantErr(t, err, 500, contract.ErrorCodeInternal)
	got, _ := store.PermissionRequests.Get(e.ctx, e.st.Read(), req.ID)
	if got.State != contract.PermissionStatePending {
		t.Fatal("state changed")
	}
}

// ---------------------------------------------------------------- admin statements

type adminOpts struct {
	action, target string
	params         string
	signer         *ecdsa.PrivateKey
	key            contract.KeyPurpose
	deviceID       string
	challenge      string
	issuedAt       int64
	paramsHash     string
}

func (p *phone) admin(o adminOpts) auth.AdminInput {
	p.e.t.Helper()
	if o.action == "" {
		o.action = "revoke_device"
	}
	if o.target == "" {
		o.target = "TARGET"
	}
	if o.params == "" {
		o.params = `{"reason":"test"}`
	}
	if o.signer == nil {
		o.signer = p.app
	}
	if o.key == "" {
		o.key = contract.KeyPurposeApproval
	}
	if o.deviceID == "" {
		o.deviceID = p.id
	}
	if o.issuedAt == 0 {
		o.issuedAt = p.e.clk.Now().Unix()
	}
	if o.paramsHash == "" {
		o.paramsHash, _ = canonjson.Hash([]byte(o.params))
	}
	if o.challenge == "" {
		ch, err := p.e.svc.IssueAdminChallenge(p.e.ctx, p.principal(), o.action, o.target)
		if err != nil {
			p.e.t.Fatal(err)
		}
		o.challenge = ch.Challenge
	}
	raw, _ := json.Marshal(map[string]any{"v": 1, "typ": "vector.admin", "device_id": o.deviceID, "key": string(o.key), "action": o.action, "target": o.target,
		"params_sha256": o.paramsHash, "challenge": o.challenge, "issued_at": o.issuedAt})
	return auth.AdminInput{Principal: p.principal(), Action: o.action, Target: o.target, Params: json.RawMessage(o.params),
		Statement: base64.RawURLEncoding.EncodeToString(raw), Signature: sig64(o.signer, raw)}
}

func okApply(ctx context.Context, tx *sql.Tx, v auth.AdminVerified) *auth.Error { return nil }

func TestAdminHappyPathRunsApplyAndAudits(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	victim := e.pairPhone()
	in := p.admin(adminOpts{target: victim.id})
	err := e.svc.Admin(e.ctx, in, func(ctx context.Context, tx *sql.Tx, v auth.AdminVerified) *auth.Error {
		if err := e.svc.RevokeDeviceTx(ctx, tx, victim.id, "admin"); err != nil {
			return &auth.Error{Status: 500, Code: contract.ErrorCodeInternal, Message: err.Error()}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.Authenticate(e.ctx, victim.token); err == nil {
		t.Fatal("victim still authenticated")
	}
	if e.auditCount("admin.revoke_device", "ok") != 1 {
		t.Fatal("admin action not audited")
	}
}

func TestAdminRejections(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	observe := e.pairPhone(contract.ScopeObserve, contract.ScopeApprove)
	other := e.pairPhone()
	run := func(name string, in auth.AdminInput, status int, code contract.ErrorCode) {
		t.Run(name, func(t *testing.T) {
			err := e.svc.Admin(e.ctx, in, func(context.Context, *sql.Tx, auth.AdminVerified) *auth.Error {
				t.Error("apply ran for a rejected admin call")
				return nil
			})
			wantErr(t, err, status, code)
		})
	}
	run("no admin scope", func() auth.AdminInput {
		return observe.admin(adminOpts{challenge: strings.Repeat("Q", 43)}) // scope is checked before the challenge
	}(), 403, contract.ErrorCodeForbidden)
	run("device key instead of approval key", p.admin(adminOpts{signer: p.dev}), 422, contract.ErrorCodeBadSignature)
	run("statement claims device key", p.admin(adminOpts{key: contract.KeyPurposeDevice, signer: p.dev}), 422, contract.ErrorCodeInvalid)
	run("another phone's approval key", p.admin(adminOpts{signer: other.app}), 422, contract.ErrorCodeBadSignature)
	run("another device in statement", p.admin(adminOpts{deviceID: other.id, signer: other.app}), 401, contract.ErrorCodeUnauthorized)
	run("params hash mismatch", p.admin(adminOpts{paramsHash: "sha256:" + strings.Repeat("11", 32)}), 422, contract.ErrorCodeInvalid)
	run("skewed clock", p.admin(adminOpts{issuedAt: e.clk.Now().Unix() - 999}), 422, contract.ErrorCodeClock)
	run("challenge never issued", p.admin(adminOpts{challenge: strings.Repeat("Q", 43)}), 410, contract.ErrorCodeChallengeExpired)

	// action/target in the call differ from the signed statement
	in := p.admin(adminOpts{action: "revoke_device", target: "A"})
	in.Target = "B"
	run("target swapped after signing", in, 422, contract.ErrorCodeInvalid)
	in = p.admin(adminOpts{action: "revoke_device", target: "A"})
	in.Action = "lockdown"
	run("action swapped after signing", in, 422, contract.ErrorCodeInvalid)

	// a challenge bound to one target cannot authorise another
	chA, _ := e.svc.IssueAdminChallenge(e.ctx, p.principal(), "revoke_device", "A")
	run("challenge for another target", p.admin(adminOpts{action: "revoke_device", target: "B", challenge: chA.Challenge}), 422, contract.ErrorCodeInvalid)
	// and a decision challenge cannot authorise an admin action
	dch := p.challengeFor(e.seedRequest("RX"))
	run("decision challenge reused for admin", p.admin(adminOpts{challenge: dch}), 422, contract.ErrorCodeInvalid)

	// the params are bound: a signature over one body does not cover another
	in = p.admin(adminOpts{params: `{"pinned":true}`})
	in.Params = json.RawMessage(`{"pinned":false}`)
	run("params swapped after signing", in, 422, contract.ErrorCodeInvalid)

	// canonical equivalence: key order and spacing do not matter
	ok := p.admin(adminOpts{params: `{"b":2,"a":1}`})
	ok.Params = json.RawMessage(`{ "a" : 1, "b" : 2 }`)
	if err := e.svc.Admin(e.ctx, ok, okApply); err != nil {
		t.Fatalf("canonically equal params rejected: %v", err)
	}
	// replay of a consumed challenge
	re := p.admin(adminOpts{})
	if err := e.svc.Admin(e.ctx, re, okApply); err != nil {
		t.Fatal(err)
	}
	run("replay", re, 410, contract.ErrorCodeChallengeExpired)
}

func TestAdminChallengeNeedsAdminScope(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone(contract.ScopeObserve)
	_, err := e.svc.IssueAdminChallenge(e.ctx, p.principal(), "revoke_device", "x")
	wantErr(t, err, 403, contract.ErrorCodeForbidden)
	q := e.pairPhone()
	_, err = e.svc.IssueAdminChallenge(e.ctx, q.principal(), "", "x")
	wantErr(t, err, 422, contract.ErrorCodeInvalid)
}

func TestAdminApplyFailureRollsBack(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	victim := e.pairPhone()
	in := p.admin(adminOpts{target: victim.id})
	err := e.svc.Admin(e.ctx, in, func(ctx context.Context, tx *sql.Tx, v auth.AdminVerified) *auth.Error {
		_ = e.svc.RevokeDeviceTx(ctx, tx, victim.id, "admin")
		return &auth.Error{Status: 409, Code: contract.ErrorCodeConflict, Message: "nope"}
	})
	wantErr(t, err, 409, contract.ErrorCodeConflict)
	if _, err := e.svc.Authenticate(e.ctx, victim.token); err != nil {
		t.Fatal("rolled-back admin action still revoked the device")
	}
}

// ---------------------------------------------------------------- re-key, lockdown

func TestRekeyApproval(t *testing.T) {
	e := newEnv(t)
	p := e.pairPhone()
	q := e.pairPhone() // pair first: issuing a pairing code burns every outstanding code, re-key codes included
	oldKey := p.app
	ic, err := e.svc.NewRekeyCode(e.ctx, p.id)
	if err != nil {
		t.Fatal(err)
	}
	fresh := newKey()
	req := func(code string, ac string, signer *ecdsa.PrivateKey, pub *ecdsa.PrivateKey) contract.RekeyRequest {
		return contract.RekeyRequest{Code: code, ApprovalKey: contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(pub)), AccessControl: ac},
			Proof: sig64(signer, devicekey.RekeyMessage(code, x963(pub)))}
	}
	const gated = "privateKeyUsage+biometryCurrentSet"
	wantErr(t, e.svc.RekeyApproval(e.ctx, p.principal(), req(ic.Code, "privateKeyUsage", fresh, fresh), auth.Origin{}), 422, contract.ErrorCodeInvalid)
	wantErr(t, e.svc.RekeyApproval(e.ctx, p.principal(), req(ic.Code, gated, newKey(), fresh), auth.Origin{}), 422, contract.ErrorCodeBadSignature)
	wantErr(t, e.svc.RekeyApproval(e.ctx, p.principal(), req(ic.Code, gated, p.dev, p.dev), auth.Origin{}), 422, contract.ErrorCodeInvalid) // registering the device key again
	wantErr(t, e.svc.RekeyApproval(e.ctx, p.principal(), req("ABCDEFGHJK", gated, fresh, fresh), auth.Origin{}), 403, contract.ErrorCodeForbidden)

	// a code issued for one device does not work for another
	wantErr(t, e.svc.RekeyApproval(e.ctx, q.principal(), req(ic.Code, gated, fresh, fresh), auth.Origin{}), 403, contract.ErrorCodeForbidden)

	if err := e.svc.RekeyApproval(e.ctx, p.principal(), req(ic.Code, gated, fresh, fresh), auth.Origin{}); err != nil {
		t.Fatal(err)
	}
	third := newKey()
	wantErr(t, e.svc.RekeyApproval(e.ctx, p.principal(), req(ic.Code, gated, third, third), auth.Origin{}), 403, contract.ErrorCodeForbidden) // single use
	wantErr(t, e.svc.RekeyApproval(e.ctx, p.principal(), req(ic.Code, gated, fresh, fresh), auth.Origin{}), 422, contract.ErrorCodeInvalid)   // already registered

	// the old approval key is dead for Allow; the new one works
	r1 := e.seedRequest("R1")
	_, err = e.svc.Decide(e.ctx, p.decision(r1, decisionOpts{signer: oldKey}), e.apply("a"))
	wantErr(t, err, 422, contract.ErrorCodeBadSignature)
	in := p.decision(r1, decisionOpts{signer: fresh})
	if _, err := e.svc.Decide(e.ctx, in, e.apply("b")); err != nil {
		t.Fatalf("new approval key rejected: %v", err)
	}
	// the device key (login) is untouched
	p.login()
	// and the old key row is kept as history, marked rekey
	keys, _ := store.DeviceKeys.ByDevice(e.ctx, e.st.Read(), p.id)
	var revoked int
	for _, k := range keys {
		if k.RevokedAt != nil && k.RevokedReason != nil && *k.RevokedReason == "rekey" {
			revoked++
		}
	}
	if revoked != 1 {
		t.Fatalf("expected the old approval key marked rekey, keys=%+v", keys)
	}
	if _, err := e.svc.NewRekeyCode(e.ctx, "nope"); err == nil {
		t.Fatal("re-key code issued for an unknown device")
	}
}

func TestLockdown(t *testing.T) {
	e := newEnv(t)
	a, b := e.pairPhone(), e.pairPhone()
	ic, _ := e.svc.NewPairingCode(e.ctx, nil)
	n, err := e.svc.Lockdown(e.ctx)
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	for _, p := range []*phone{a, b} {
		if _, err := e.svc.Authenticate(e.ctx, p.token); err == nil {
			t.Fatal("token survived lockdown")
		}
	}
	_, err = e.svc.Pair(e.ctx, e.pairRequest(ic.Code, newKey(), newKey()), auth.Origin{})
	wantErr(t, err, 403, contract.ErrorCodeForbidden) // outstanding code burned
	if e.auditCount("admin.lockdown", "ok") != 1 {
		t.Fatal("lockdown not audited")
	}
	if n2, _ := e.svc.Lockdown(e.ctx); n2 != 0 {
		t.Fatal("lockdown must be idempotent")
	}
}

// ---------------------------------------------------------------- challenge package

func TestChallengePackage(t *testing.T) {
	e := newEnv(t)
	now := e.clk.Now()
	var iss challenge.Issued
	if err := e.st.WriteNow(e.ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		iss, err = challenge.Issue(ctx, tx, challenge.Spec{DeviceID: "", Purpose: contract.ChallengePurposePair, TTL: time.Minute, Now: now})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if len(iss.Value) != 43 {
		t.Fatalf("value %q", iss.Value)
	}
	// the raw value is never stored, only its hash
	var raw int
	_ = e.st.Read().QueryRowContext(e.ctx, `SELECT count(*) FROM auth_challenges WHERE hex(nonce_hash)=? OR nonce_hash=?`, strings.ToUpper(iss.Value), iss.Value).Scan(&raw)
	if raw != 0 {
		t.Fatal("raw challenge stored")
	}
	for _, ttl := range []time.Duration{0, -time.Second, 2 * time.Minute} {
		err := e.st.WriteNow(e.ctx, func(ctx context.Context, tx *sql.Tx) error {
			_, err := challenge.Issue(ctx, tx, challenge.Spec{Purpose: contract.ChallengePurposePair, TTL: ttl, Now: now})
			return err
		})
		if err == nil {
			t.Fatalf("ttl %v accepted", ttl)
		}
	}
	for _, bad := range []string{"", "short", strings.Repeat("!", 43), strings.Repeat("A", 44)} {
		if _, err := challenge.Hash(bad); err == nil {
			t.Fatalf("%q hashed", bad)
		}
	}
}

func TestFileSecrets(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "secrets")
	fs := auth.FileSecrets{Dir: dir}
	if _, err := fs.Get("push-key:D1"); err == nil {
		t.Fatal("missing secret must be an error")
	}
	key := []byte("0123456789abcdef0123456789abcdef")
	if err := fs.Put("push-key:D1", key); err != nil {
		t.Fatal(err)
	}
	if st, _ := os.Stat(dir); st.Mode().Perm() != 0o700 {
		t.Fatalf("dir mode %v", st.Mode())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*"))
	if len(files) != 1 {
		t.Fatal(files)
	}
	if st, _ := os.Stat(files[0]); st.Mode().Perm() != 0o600 || strings.Contains(files[0], "D1") {
		t.Fatalf("mode %v name %s (the reference must not appear in the file name)", st.Mode(), files[0])
	}
	got, err := fs.Get("push-key:D1")
	if err != nil || string(got) != string(key) {
		t.Fatal(err)
	}
	if err := fs.Put("push-key:D1", []byte("new")); err != nil {
		t.Fatal(err)
	}
	if got, _ := fs.Get("push-key:D1"); string(got) != "new" {
		t.Fatal("replace")
	}
	_ = os.Chmod(files[0], 0o644)
	if _, err := fs.Get("push-key:D1"); err == nil {
		t.Fatal("a group/world readable secret file must be refused")
	}
	_ = os.Chmod(files[0], 0o600)
	if err := fs.Delete("push-key:D1"); err != nil {
		t.Fatal(err)
	}
	if err := fs.Delete("push-key:D1"); err != nil {
		t.Fatal("deleting twice is fine")
	}
	if fs.Put("", key) == nil || fs.Put(strings.Repeat("x", 300), key) == nil {
		t.Fatal("bad references")
	}
}
