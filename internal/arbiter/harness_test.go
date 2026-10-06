package arbiter_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/arbiter"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/claude/adapter/claudehooks202610"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ingest"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

var bg = context.Background()

// ---------------------------------------------------------------- fake clock

type fakeClock struct {
	mu     sync.Mutex
	now    time.Time
	timers []*fakeTimer
}

type fakeTimer struct {
	clk     *fakeClock
	c       chan time.Time
	at      time.Time
	stopped bool
	fired   bool
}

func (t *fakeTimer) C() <-chan time.Time { return t.c }
func (t *fakeTimer) Stop() bool {
	t.clk.mu.Lock()
	defer t.clk.mu.Unlock()
	wasActive := !t.stopped && !t.fired
	t.stopped = true
	return wasActive
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.now }

func (c *fakeClock) NewTimer(d time.Duration) arbiter.Timer {
	c.mu.Lock()
	defer c.mu.Unlock()
	t := &fakeTimer{clk: c, c: make(chan time.Time, 1), at: c.now.Add(d)}
	c.timers = append(c.timers, t)
	return t
}

// Advance moves time and fires every timer that came due.
func (c *fakeClock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.fireLocked()
	c.mu.Unlock()
}

// Jump moves time without firing timers (a timer that is late: the instant between "expired" and "released").
func (c *fakeClock) Jump(d time.Duration) { c.mu.Lock(); c.now = c.now.Add(d); c.mu.Unlock() }

// Fire fires the timers that are due at the current time.
func (c *fakeClock) Fire() { c.mu.Lock(); c.fireLocked(); c.mu.Unlock() }

func (c *fakeClock) fireLocked() {
	for _, t := range c.timers {
		if !t.stopped && !t.fired && !t.at.After(c.now) {
			t.fired = true
			t.c <- c.now
		}
	}
}

func (c *fakeClock) active() (n int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, t := range c.timers {
		if !t.stopped && !t.fired {
			n++
		}
	}
	return
}

// ---------------------------------------------------------------- other fakes

type fakePresence struct {
	active atomic.Bool
	mu     sync.Mutex
	subs   []chan bool
}

func (p *fakePresence) Active() bool { return p.active.Load() }
func (p *fakePresence) Subscribe() <-chan bool {
	ch := make(chan bool, 4)
	p.mu.Lock()
	p.subs = append(p.subs, ch)
	p.mu.Unlock()
	return ch
}
func (p *fakePresence) set(v bool) {
	p.active.Store(v)
	p.mu.Lock()
	for _, ch := range p.subs {
		ch <- v
	}
	p.mu.Unlock()
}

type fakeRoutes struct{ ok atomic.Bool }

func (r *fakeRoutes) Deliverable(context.Context) bool { return r.ok.Load() }

type insp struct{ alive atomic.Bool }

func (i *insp) Alive(int, int64) bool { return i.alive.Load() }

type pub struct {
	mu sync.Mutex
	ev []contract.EventEnvelope
}

func (p *pub) Publish(e contract.EventEnvelope) { p.mu.Lock(); p.ev = append(p.ev, e); p.mu.Unlock() }
func (p *pub) types() (out []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.ev {
		out = append(out, e.Type)
	}
	return
}
func (p *pub) count(typ string) (n int) {
	for _, t := range p.types() {
		if t == typ {
			n++
		}
	}
	return
}

type lateIngest struct {
	p atomic.Pointer[ingest.Pipeline]
}

func (l *lateIngest) Process(ctx context.Context, f ipc.Frame, m ipc.Meta) error {
	return l.p.Load().Process(ctx, f, m)
}

type notifier struct {
	mu       sync.Mutex
	requests []arbiter.RequestInfo
	resolved []string
	panics   bool
}

func (n *notifier) Requested(_ context.Context, r arbiter.RequestInfo) {
	n.mu.Lock()
	n.requests = append(n.requests, r)
	n.mu.Unlock()
	if n.panics {
		panic("notifier exploded")
	}
}
func (n *notifier) Resolved(_ context.Context, id string, _ contract.PermissionState, _ *contract.ReleaseReason) {
	n.mu.Lock()
	n.resolved = append(n.resolved, id)
	n.mu.Unlock()
}

// ---------------------------------------------------------------- environment

type env struct {
	t         *testing.T
	st        *store.Store
	clk       *fakeClock
	pres      *fakePresence
	routes    *fakeRoutes
	insp      *insp
	pub       *pub
	notif     *notifier
	mgr       *sessions.Manager
	pipe      *ingest.Pipeline
	arb       *arbiter.Arbiter
	svc       *auth.Service
	cancelPl  context.CancelFunc
	mono      atomic.Int64
	changes   []sessions.StatusChange
	chMu      sync.Mutex
	decideVia *arbiter.Arbiter
}

type envOpt func(*arbiter.Config)

func newEnv(t *testing.T, opts ...envOpt) *env {
	t.Helper()
	st, err := store.Open(bg, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, st: st, clk: &fakeClock{now: time.Now().Truncate(time.Millisecond)}, pres: &fakePresence{}, routes: &fakeRoutes{}, insp: &insp{}, pub: &pub{}, notif: &notifier{}}
	e.routes.ok.Store(true) // an away owner with a reachable phone: the request is held unless a test says otherwise
	e.mgr = sessions.NewManager(sessions.Config{Inspector: e.insp})
	late := &lateIngest{}
	cfg := arbiter.Config{Store: st, Sessions: e.mgr, Adapter: claudehooks202610.New(adapter.DefaultConfig()), Ingest: late, Presence: e.pres, Routes: e.routes,
		Inspector: e.insp, Publisher: e.pub, Notifier: e.notif, Clock: e.clk, OnChange: func(c sessions.StatusChange) { e.chMu.Lock(); e.changes = append(e.changes, c); e.chMu.Unlock() }}
	for _, o := range opts {
		o(&cfg)
	}
	e.arb = arbiter.New(cfg)
	e.pipe = ingest.New(ingest.Config{Store: st, Adapter: cfg.Adapter, Sessions: e.mgr, Publisher: e.pub, ToolEvents: e.arb, BatchWindow: time.Millisecond})
	late.p.Store(e.pipe)
	pctx, cancel := context.WithCancel(bg)
	e.cancelPl = cancel
	go e.pipe.Run(pctx)
	rctx, rcancel := context.WithCancel(bg)
	go e.arb.Run(rctx)
	t.Cleanup(func() {
		rcancel()
		cancel()
		e.pipe.Wait()
		e.arb.Close()
		_ = st.Close()
	})
	e.svc = auth.New(st, &auth.MemSecrets{}, e.clk.Now)
	return e
}

// ---------------------------------------------------------------- frames

const claudeSession = "11111111-1111-4111-8111-111111111111"

func (e *env) frame(hook string, perm bool, payload map[string]any) (ipc.Frame, ipc.Meta) {
	payload["hook_event_name"] = hook
	payload["session_id"] = claudeSession
	if _, ok := payload["cwd"]; !ok {
		payload["cwd"] = "/tmp/vector-arbiter-test"
	}
	raw, _ := json.Marshal(payload)
	now := e.clk.Now()
	f := ipc.NewHookFrame(ipc.HookInfo{Event: hook, Permission: perm, Raw: raw, Now: now, MonoNS: e.mono.Add(1_000_000), PPID: 4242, PPIDStartUS: 1000})
	return f, ipc.MetaOf(f, now)
}

func (e *env) permFrame(tool string, input map[string]any, mode string, suggestions any) (ipc.Frame, ipc.Meta) {
	p := map[string]any{"tool_name": tool, "tool_input": input, "permission_mode": mode}
	if suggestions != nil {
		p["permission_suggestions"] = suggestions
	}
	return e.frame("PermissionRequest", true, p)
}

var bashInput = map[string]any{"command": "npm install zod", "description": "install"}

var addRules = []any{map[string]any{"type": "addRules", "behavior": "allow", "destination": "localSettings", "rules": []any{map[string]any{"toolName": "Bash", "ruleContent": "npm install:*"}}}}

// held is one running PermissionRequest as the IPC server sees it.
type held struct {
	e      *env
	ps     ipc.PermissionSession
	err    error
	out    chan json.RawMessage
	cancel context.CancelFunc
	id     string
}

// begin sends a permission request and, when it is held, starts Wait in the background.
func (e *env) begin(tool string, input map[string]any, mode string, suggestions any) *held {
	e.t.Helper()
	f, m := e.permFrame(tool, input, mode, suggestions)
	ctx, cancel := context.WithCancel(bg)
	h := &held{e: e, out: make(chan json.RawMessage, 1), cancel: cancel}
	h.ps, h.err = e.arb.BeginPermission(ctx, f, m, ipc.PeerCred{})
	if h.err != nil {
		cancel()
		return h
	}
	go func() { h.out <- h.ps.Wait(ctx) }()
	h.id = e.latestRequestID()
	e.waitTimer(e.arb.Held())
	return h
}

func (e *env) waitTimer(n int) {
	e.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for e.clk.active() < n {
		if time.Now().After(deadline) {
			e.t.Fatalf("expected %d armed timers, have %d", n, e.clk.active())
		}
		time.Sleep(time.Millisecond)
	}
}

func (e *env) latestRequestID() string {
	var id string
	if err := e.st.Read().QueryRowContext(bg, `SELECT id FROM permission_requests ORDER BY rowid DESC LIMIT 1`).Scan(&id); err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (h *held) result(t *testing.T) json.RawMessage {
	t.Helper()
	select {
	case o := <-h.out:
		return o
	case <-time.After(5 * time.Second):
		t.Fatal("Wait did not return")
		return nil
	}
}

func (h *held) none(t *testing.T) {
	t.Helper()
	if o := h.result(t); o != nil {
		t.Fatalf("expected no decision, got %s", o)
	}
}

func (e *env) req(id string) store.PermissionRequest {
	e.t.Helper()
	r, err := store.PermissionRequests.Get(bg, e.st.Read(), id)
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

func (e *env) count(q string, args ...any) (n int) {
	e.t.Helper()
	if err := e.st.Read().QueryRowContext(bg, q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return
}

func (e *env) sessionStatus() contract.SessionStatus {
	s, err := store.Sessions.ByClaudeID(bg, e.st.Read(), claudeSession)
	if err != nil {
		e.t.Fatal(err)
	}
	return s.Status
}

// toolEvent sends PostToolUse / PostToolUseFailure through the real ingest pipeline.
func (e *env) toolEvent(hook, tool string, input map[string]any) {
	e.t.Helper()
	f, m := e.frame(hook, false, map[string]any{"tool_name": tool, "tool_input": input, "tool_use_id": "toolu_1"})
	if err := e.pipe.Process(bg, f, m); err != nil {
		e.t.Fatal(err)
	}
}

// ---------------------------------------------------------------- phones (software P-256 keys behind the real auth path)

type phone struct {
	e        *env
	dev, app *ecdsa.PrivateKey
	id       string
	token    string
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
	s, err := ecdsa.SignASN1(rand.Reader, k, h[:])
	if err != nil {
		panic(err)
	}
	return s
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

func (e *env) pair(scopes ...contract.Scope) *phone {
	e.t.Helper()
	ic, err := e.svc.NewPairingCode(bg, scopes)
	if err != nil {
		e.t.Fatal(err)
	}
	p := &phone{e: e, dev: newKey(), app: newKey()}
	msg := devicekey.PairingMessage(ic.Code, x963(p.dev), x963(p.app))
	resp, err := e.svc.Pair(bg, contract.PairRequest{Code: ic.Code, DeviceName: "Test iPhone", Model: "iPhone13,2", OsVersion: "27.0", AppVersion: "1.0",
		DeviceKey:   contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(p.dev)), AccessControl: "privateKeyUsage"},
		ApprovalKey: contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(p.app)), AccessControl: "privateKeyUsage+biometryCurrentSet"},
		Proofs:      contract.PairProofs{DeviceSig: sig64(p.dev, msg), ApprovalSig: sig64(p.app, msg)}}, auth.Origin{})
	if err != nil {
		e.t.Fatal(err)
	}
	p.id = resp.DeviceID
	ch, err := e.svc.IssueChallenge(bg, p.id, contract.ChallengePurposeSession)
	if err != nil {
		e.t.Fatal(err)
	}
	iat := e.clk.Now().Unix()
	sr, err := e.svc.Session(bg, contract.SessionRequest{DeviceID: p.id, Challenge: ch.Challenge, IssuedAt: iat, Signature: sig64(p.dev, devicekey.SessionMessage(p.id, ch.Challenge, iat))}, auth.Origin{})
	if err != nil {
		e.t.Fatal(err)
	}
	p.token = sr.AccessToken
	return p
}

func (p *phone) principal() auth.DecisionInput {
	pr, err := p.e.svc.Authenticate(bg, p.token)
	if err != nil {
		p.e.t.Fatalf("authenticate: %v", err)
	}
	return auth.DecisionInput{Principal: pr}
}

func (p *phone) challenge(id string) string {
	p.e.t.Helper()
	r := p.e.req(id)
	ch, err := p.e.svc.IssueDecisionChallenge(bg, p.principal().Principal, id, time.UnixMilli(r.ExpiresAt))
	if err != nil {
		p.e.t.Fatal(err)
	}
	return ch.Challenge
}

type dopts struct {
	kind      contract.DecisionKind
	purpose   contract.KeyPurpose
	signer    *ecdsa.PrivateKey
	challenge string
	urlID     string
	inputHash string
	deviceID  string
	idem      string
	note      *string
}

// decide drives the real auth.Decide with the arbiter's ApplyDecision, then Settled, exactly like the API does.
func (p *phone) decide(id string, o dopts) (auth.Verified, error) {
	p.e.t.Helper()
	if o.kind == "" {
		o.kind = contract.DecisionKindAllowOnce
	}
	if o.purpose == "" {
		o.purpose = contract.KeyPurposeApproval
	}
	if o.signer == nil {
		o.signer = p.app
		if o.purpose == contract.KeyPurposeDevice {
			o.signer = p.dev
		}
	}
	if o.challenge == "" {
		o.challenge = p.challenge(id)
	}
	if o.inputHash == "" {
		o.inputHash = p.e.req(id).InputHash
	}
	if o.deviceID == "" {
		o.deviceID = p.id
	}
	if o.urlID == "" {
		o.urlID = id
	}
	if o.idem == "" {
		o.idem = "idem-" + o.challenge
	}
	m := map[string]any{"v": 1, "typ": "vector.decision", "device_id": o.deviceID, "key": string(o.purpose), "request_id": id, "kind": string(o.kind),
		"input_hash": o.inputHash, "note_sha256": nil, "challenge": o.challenge, "issued_at": p.e.clk.Now().Unix()}
	if o.note != nil {
		m["note_sha256"] = devicekey.NoteHash(*o.note)
	}
	raw, _ := json.Marshal(m)
	in := p.principal()
	in.RequestID, in.Statement, in.Signature, in.Note, in.IdempotencyKey = o.urlID, base64.RawURLEncoding.EncodeToString(raw), sig64(o.signer, raw), o.note, o.idem
	via := p.e.arb
	if p.e.decideVia != nil {
		via = p.e.decideVia
	}
	v, err := p.e.svc.Decide(bg, in, via.ApplyDecision)
	if err == nil && !v.Replay {
		via.Settled(bg, v)
	}
	return v, err
}

func wantAuthErr(t *testing.T, err error, status int, code contract.ErrorCode) {
	t.Helper()
	ae, ok := auth.AsError(err)
	if !ok || ae.Status != status || ae.Code != code {
		t.Fatalf("want %d %s, got %v", status, code, err)
	}
}

func (e *env) usedChallenges() int {
	return e.count(`SELECT count(*) FROM auth_challenges WHERE purpose='decision' AND used_at IS NOT NULL`)
}

func (e *env) decisions() int { return e.count(`SELECT count(*) FROM permission_decisions`) }

var _ = sql.ErrNoRows

type txT = *sql.Tx

func claudehooksAdapter() adapter.Adapter { return claudehooks202610.New(adapter.DefaultConfig()) }

func statusChange(sessionID string, to contract.SessionStatus) sessions.StatusChange {
	return sessions.StatusChange{SessionID: sessionID, To: to}
}

func authErr(err error) (int, bool) {
	ae, ok := auth.AsError(err)
	if !ok {
		return 0, false
	}
	return ae.Status, true
}

// arbOverride swaps the arbiter the phones' decide() talks to (a "restarted daemon" with no held requests).
func (e *env) arbOverride(a *arbiter.Arbiter) { e.decideVia = a }
