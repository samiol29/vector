package api_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/api"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

const owner = "owner@example.com"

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

// fakeArbiter is the minimal arbiter the API needs: CAS pending→delivered plus the decision row.
type fakeArbiter struct {
	clk     *clock
	mu      sync.Mutex
	applied int
	settled []string
}

func (a *fakeArbiter) ApplyDecision(ctx context.Context, tx *sql.Tx, v auth.Verified) *auth.Error {
	ok, err := store.PermissionRequests.Transition(ctx, tx, v.Request.ID, contract.PermissionStateDelivered, nil, a.clk.Now().UnixMilli())
	if err != nil {
		return &auth.Error{Status: 500, Code: contract.ErrorCodeInternal, Message: err.Error()}
	}
	if !ok {
		return &auth.Error{Status: http.StatusConflict, Code: contract.ErrorCodeConflict, Message: "request already resolved"}
	}
	row := v.Row("D-"+v.Request.ID, `{"hookSpecificOutput":{}}`, v.IdempotencyKey, a.clk.Now())
	if err := store.PermissionDecisions.Insert(ctx, tx, row); err != nil {
		return &auth.Error{Status: 500, Code: contract.ErrorCodeInternal, Message: err.Error()}
	}
	a.mu.Lock()
	a.applied++
	a.mu.Unlock()
	return nil
}

func (a *fakeArbiter) Settled(_ context.Context, v auth.Verified) {
	a.mu.Lock()
	a.settled = append(a.settled, v.Request.ID)
	a.mu.Unlock()
}

type fakeChecks struct {
	mu     sync.Mutex
	runs   int
	busy   bool
	cancel []string
	st     *store.Store
}

func (f *fakeChecks) Run(ctx context.Context, checkID string, trig contract.CheckTrigger) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.busy {
		return "", api.ErrCheckBusy
	}
	f.runs++
	id := events.NewID(time.Now())
	now := time.Now().UnixMilli()
	err := f.st.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		def, err := store.CheckDefinitions.Get(ctx, tx, checkID)
		if err != nil {
			return err
		}
		return store.CheckRuns.Insert(ctx, tx, store.CheckRun{ID: id, CheckID: &checkID, ProjectID: def.ProjectID, Trigger: trig, State: contract.CheckStateRunning, StartedAt: &now})
	})
	return id, err
}

func (f *fakeChecks) Cancel(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.cancel = append(f.cancel, id)
	return nil
}

type recEmitter struct {
	mu  sync.Mutex
	got []string
	dat []any
}

func (r *recEmitter) Emit(_ context.Context, typ string, data any, _ ...events.Option) (contract.EventEnvelope, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.got = append(r.got, typ)
	r.dat = append(r.dat, data)
	return contract.EventEnvelope{}, nil
}

func (r *recEmitter) types() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string{}, r.got...)
}

type env struct {
	t       *testing.T
	ctx     context.Context
	st      *store.Store
	svc     *auth.Service
	secrets *auth.MemSecrets
	clk     *clock
	srv     *api.Server
	arb     *fakeArbiter
	checks  *fakeChecks
	emit    *recEmitter
	cfg     api.Config
}

type opt func(*api.Config)

func newEnv(t *testing.T, opts ...opt) *env {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	return buildEnv(t, st, opts...)
}

func buildEnv(t *testing.T, st *store.Store, opts ...opt) *env {
	t.Helper()
	clk := &clock{t: time.Now().Truncate(time.Millisecond)}
	sec := &auth.MemSecrets{}
	svc := auth.New(st, sec, clk.Now)
	e := &env{t: t, ctx: context.Background(), st: st, svc: svc, secrets: sec, clk: clk, arb: &fakeArbiter{clk: clk}, checks: &fakeChecks{st: st}, emit: &recEmitter{}}
	e.cfg = api.Config{Store: st, Auth: svc, Arbiter: e.arb, Checks: e.checks, Emitter: e.emit, OwnerLogin: owner, Version: "test", Now: clk.Now, APNsConfigured: true}
	for _, o := range opts {
		o(&e.cfg)
	}
	e.srv = api.New(e.cfg)
	return e
}

// ---------------------------------------------------------------- requests

type resp struct {
	Code   int
	Header http.Header
	Body   []byte
}

func (r resp) json(t *testing.T, v any) {
	t.Helper()
	if err := json.Unmarshal(r.Body, v); err != nil {
		t.Fatalf("decode %s: %v", r.Body, err)
	}
}

func (r resp) errCode(t *testing.T) contract.ErrorCode {
	t.Helper()
	var er contract.ErrorResponse
	if err := json.Unmarshal(r.Body, &er); err != nil || er.Error.Code == "" {
		t.Fatalf("not an error body (status %d): %s", r.Code, r.Body)
	}
	return er.Error.Code
}

type req struct {
	method, path string
	body         any
	token        string
	hdr          map[string]string
	remote       string
}

func (e *env) do(r req) resp {
	e.t.Helper()
	var rd io.Reader
	switch b := r.body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	case []byte:
		rd = bytes.NewReader(b)
	default:
		raw, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(raw)
	}
	hr := httptest.NewRequest(r.method, api.BasePath+r.path, rd)
	hr.RemoteAddr = "127.0.0.1:50000"
	if r.remote != "" {
		hr.RemoteAddr = r.remote
	}
	hr.Header.Set("Tailscale-User-Login", owner)
	if r.token != "" {
		hr.Header.Set("Authorization", "Bearer "+r.token)
	}
	for k, v := range r.hdr {
		if v == "" {
			hr.Header.Del(k)
		} else {
			hr.Header.Set(k, v)
		}
	}
	if strings.HasPrefix(r.path, "/stream") { // a stream never ends by itself; give it a moment, then hang up
		ctx, cancel := context.WithTimeout(hr.Context(), 300*time.Millisecond)
		defer cancel()
		hr = hr.WithContext(ctx)
	}
	w := httptest.NewRecorder()
	e.srv.ServeHTTP(w, hr)
	return resp{Code: w.Code, Header: w.Header(), Body: w.Body.Bytes()}
}

func (e *env) get(token, path string) resp { return e.do(req{method: "GET", path: path, token: token}) }

// ---------------------------------------------------------------- phones

type phone struct {
	e        *env
	dev, app *ecdsa.PrivateKey
	id       string
	token    string
	scopes   []contract.Scope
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

func pairRequest(code string, dev, app *ecdsa.PrivateKey) contract.PairRequest {
	msg := devicekey.PairingMessage(code, x963(dev), x963(app))
	return contract.PairRequest{Code: code, DeviceName: "Test iPhone", Model: "iPhone13,2", OsVersion: "27.0", AppVersion: "1.0",
		DeviceKey:   contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(dev)), AccessControl: "privateKeyUsage"},
		ApprovalKey: contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(app)), AccessControl: "privateKeyUsage+biometryCurrentSet"},
		Proofs:      contract.PairProofs{DeviceSig: sig64(dev, msg), ApprovalSig: sig64(app, msg)}}
}

var allScopes = []contract.Scope{contract.ScopeObserve, contract.ScopeApprove, contract.ScopeChecks, contract.ScopeAdmin}

// pair registers a phone through the service (the pairing code is shown on the Mac, never over the API) and logs it
// in through the HTTP API, so the session path is exercised too.
func (e *env) pair(scopes ...contract.Scope) *phone {
	e.t.Helper()
	if len(scopes) == 0 {
		scopes = allScopes
	}
	ic, err := e.svc.NewPairingCode(e.ctx, scopes)
	if err != nil {
		e.t.Fatal(err)
	}
	p := &phone{e: e, dev: newKey(), app: newKey(), scopes: scopes}
	r := e.do(req{method: "POST", path: "/auth/pair", body: pairRequest(ic.Code, p.dev, p.app)})
	if r.Code != 200 {
		e.t.Fatalf("pair: %d %s", r.Code, r.Body)
	}
	var pr contract.PairResponse
	r.json(e.t, &pr)
	p.id = pr.DeviceID
	p.login()
	return p
}

func (p *phone) login() {
	p.e.t.Helper()
	r := p.e.do(req{method: "POST", path: "/auth/challenge", body: contract.ChallengeRequest{DeviceID: p.id, Purpose: contract.ChallengePurposeSession}})
	if r.Code != 200 {
		p.e.t.Fatalf("challenge: %d %s", r.Code, r.Body)
	}
	var ch contract.Challenge
	r.json(p.e.t, &ch)
	iat := p.e.clk.Now().Unix()
	r = p.e.do(req{method: "POST", path: "/auth/session", body: contract.SessionRequest{DeviceID: p.id, Challenge: ch.Challenge, IssuedAt: iat, Signature: sig64(p.dev, devicekey.SessionMessage(p.id, ch.Challenge, iat))}})
	if r.Code != 200 {
		p.e.t.Fatalf("session: %d %s", r.Code, r.Body)
	}
	var sr contract.SessionResponse
	r.json(p.e.t, &sr)
	p.token = sr.AccessToken
}

func (p *phone) get(path string) resp { return p.e.get(p.token, path) }
func (p *phone) do(method, path string, body any, hdr map[string]string) resp {
	return p.e.do(req{method: method, path: path, body: body, token: p.token, hdr: hdr})
}

// ---------------------------------------------------------------- fixtures

func (e *env) seedProject() (store.Project, store.Repository) {
	e.t.Helper()
	var proj store.Project
	var repo store.Repository
	now := e.clk.Now().UnixMilli()
	err := e.st.WriteNow(e.ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		repo, err = store.Repositories.Upsert(ctx, tx, store.Repository{ID: "REPO1", RootPath: "/tmp/mil", FirstSeenAt: now, LastSeenAt: now})
		if err != nil {
			return err
		}
		rid := repo.ID
		proj, err = store.Projects.Upsert(ctx, tx, store.Project{ID: "PROJ1", Name: "MIL", RepositoryID: &rid, Path: "/tmp/mil", ApprovalPolicy: contract.ApprovalPolicyRemoteAllowed, CreatedAt: now, UpdatedAt: now})
		if err != nil {
			return err
		}
		br := "main"
		return store.GitStates.Upsert(ctx, tx, store.GitState{RepositoryID: repo.ID, Branch: &br, Staged: 1, Unstaged: 2, CollectedAt: now})
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return proj, repo
}

func (e *env) seedSession(id string, status contract.SessionStatus, projectID string, lastEvent int64) store.Session {
	e.t.Helper()
	s := store.Session{ID: id, ClaudeSessionID: "claude-" + id, Status: status, StartedAt: lastEvent - 1000, LastEventAt: lastEvent, DiscoveredVia: "hook"}
	if projectID != "" {
		s.ProjectID = &projectID
	}
	if status == contract.SessionStatusEnded {
		s.EndedAt = &lastEvent
	}
	if err := e.st.WriteNow(e.ctx, func(ctx context.Context, tx *sql.Tx) error { return store.Sessions.Insert(ctx, tx, s) }); err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) seedRequest(id, sessionID string, expiresIn time.Duration) store.PermissionRequest {
	e.t.Helper()
	now := e.clk.Now()
	r := store.PermissionRequest{ID: id, SessionID: sessionID, ToolName: "Bash", InputSummary: `{"command":"npm install zod"}`,
		InputHash: "sha256:" + strings.Repeat("ab", 32), RiskFlags: `["network"]`, State: contract.PermissionStatePending, HoldSeconds: 45,
		RequestedAt: now.UnixMilli(), ExpiresAt: now.Add(expiresIn).UnixMilli()}
	if err := e.st.WriteNow(e.ctx, func(ctx context.Context, tx *sql.Tx) error { return store.PermissionRequests.Insert(ctx, tx, r) }); err != nil {
		e.t.Fatal(err)
	}
	return r
}

// addEvent stores an event and publishes it, like the ingest pipeline does.
func (e *env) addEvent(sessionID string) contract.EventEnvelope {
	e.t.Helper()
	opts := []events.Option{}
	if sessionID != "" {
		opts = append(opts, events.WithSession(sessionID))
	}
	ev, err := events.New("tool.started", contract.DataToolStarted{Tool: "Bash", Summary: "npm test"}, opts...)
	if err != nil {
		e.t.Fatal(err)
	}
	var seq int64
	if err := e.st.Write(e.ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		seq, err = store.Events.Insert(ctx, tx, ev)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	env := ev.Envelope(seq)
	e.srv.Broker().Publish(env)
	return env
}

func (e *env) count(q string, args ...any) int {
	e.t.Helper()
	var n int
	if err := e.st.Read().QueryRowContext(e.ctx, q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) auditCount(action, result string) int {
	return e.count(`SELECT count(*) FROM audit_log WHERE action=? AND result=?`, action, result)
}

type (
	contextT = context.Context
	txT      = *sql.Tx
)

func relPtr(r contract.ReleaseReason) *contract.ReleaseReason { return &r }

func nullIfEmpty(s string) any {
	if s == "" {
		return nil
	}
	return s
}

type apiCfg = api.Config
