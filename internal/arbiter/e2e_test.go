package arbiter_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/api"
	"github.com/samiol29/vector/internal/arbiter"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/hookshim"
	"github.com/samiol29/vector/internal/ipc"
)

// lazyRoutes lets the arbiter be built before the API server that answers "is there a reachable phone?".
type lazyRoutes struct {
	mu sync.Mutex
	r  arbiter.Routes
}

func (l *lazyRoutes) Deliverable(ctx context.Context) bool {
	l.mu.Lock()
	r := l.r
	l.mu.Unlock()
	return r != nil && r.Deliverable(ctx)
}

type e2e struct {
	*env
	stmts map[string][]byte // signed statements by challenge, so a replay is byte-identical
	ts    *httptest.Server
	srv   *api.Server
	sock  string
	home  string
	phone *phone
}

// newE2E wires the real chain: shim → Unix socket → ipc server → arbiter/ingest → SQLite ← REST API ← signed decision.
func newE2E(t *testing.T, hold int) *e2e {
	t.Helper()
	routes := &lazyRoutes{}
	e := newEnv(t, func(c *arbiter.Config) {
		c.Clock = arbiter.RealClock{}
		c.Routes = routes
		c.Policy.HoldSeconds = hold
	})
	e.svc = auth.New(e.st, &auth.MemSecrets{}, time.Now) // one real clock for challenges, tokens and holds
	e.pres.active.Store(false)
	d, _ := os.MkdirTemp("/tmp", "e2e")
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	x := &e2e{env: e, home: d, sock: filepath.Join(d, "vector.sock")}
	x.srv = api.New(api.Config{Store: e.st, Auth: e.svc, Arbiter: e.arb, OwnerLogin: "owner@example.com", Version: "test", Broker: nil,
		AlertRoute: func(string) contract.AlertRoute { return contract.AlertRouteForeground }})
	routes.mu.Lock()
	routes.r = x.srv
	routes.mu.Unlock()
	x.ts = httptest.NewServer(x.srv)
	t.Cleanup(x.ts.Close)
	srv, err := ipc.Listen(x.sock, ipc.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(bg)
	go func() { _ = srv.Serve(ctx, arbiter.Handler{Hooks: e.pipe, Arbiter: e.arb}) }()
	t.Cleanup(func() { cancel(); srv.Close() })
	x.phone = e.pair()
	return x
}

// shim runs the real `vector hook` for one payload and returns what it printed.
func (x *e2e) shim(hook string, payload map[string]any) <-chan string {
	payload["hook_event_name"] = hook
	payload["session_id"] = claudeSession
	payload["cwd"] = "/tmp/vector-e2e"
	raw, _ := json.Marshal(payload)
	out := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		code := hookshim.Run(hookshim.Options{Event: hook, Stdin: bytes.NewReader(raw), Stdout: &buf,
			Env: func(k string) string { return map[string]string{"VECTOR_HOME": x.home, "VECTOR_SOCKET": x.sock}[k] }})
		if code != 0 {
			buf.WriteString("EXIT NON-ZERO")
		}
		out <- buf.String()
	}()
	return out
}

func (x *e2e) api(method, path string, body any, hdr map[string]string) (int, []byte) {
	x.t.Helper()
	var rd *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	} else {
		rd = bytes.NewReader(nil)
	}
	r, _ := http.NewRequest(method, x.ts.URL+api.BasePath+path, rd)
	r.Header.Set("Tailscale-User-Login", "owner@example.com")
	r.Header.Set("Authorization", "Bearer "+x.phone.token)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		x.t.Fatal(err)
	}
	defer resp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

// waitPending waits for the request to appear in the inbox the way the app sees it.
func (x *e2e) waitPending() contract.PermissionDetail {
	x.t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		_, body := x.api("GET", "/permissions", nil, nil)
		var l contract.PermissionList
		_ = json.Unmarshal(body, &l)
		if len(l.Permissions) == 1 {
			code, b := x.api("GET", "/permissions/"+l.Permissions[0].ID, nil, nil)
			var d contract.PermissionDetail
			if code != 200 || json.Unmarshal(b, &d) != nil || d.Challenge == nil {
				x.t.Fatalf("detail %d %s", code, b)
			}
			return d
		}
		time.Sleep(5 * time.Millisecond)
	}
	x.t.Fatal("request never appeared in the inbox")
	return contract.PermissionDetail{}
}

func (x *e2e) postDecision(d contract.PermissionDetail, kind contract.DecisionKind, purpose contract.KeyPurpose) (int, []byte) {
	// The statement is cached per (challenge, kind, key): a retry of the same decision is byte-identical (same issued_at), as the app's is.
	cacheKey := d.Challenge.Challenge + string(kind) + string(purpose)
	if x.stmts == nil {
		x.stmts = map[string][]byte{}
	}
	st, ok := x.stmts[cacheKey]
	if !ok {
		st, _ = json.Marshal(map[string]any{"v": 1, "typ": "vector.decision", "device_id": x.phone.id, "key": string(purpose), "request_id": d.Permission.ID, "kind": string(kind),
			"input_hash": d.Permission.InputHash, "note_sha256": nil, "challenge": d.Challenge.Challenge, "issued_at": time.Now().Unix()})
		x.stmts[cacheKey] = st
	}
	signer := x.phone.app
	if purpose == contract.KeyPurposeDevice {
		signer = x.phone.dev
	}
	return x.api("POST", "/permissions/"+d.Permission.ID+"/decision", contract.DecisionRequest{Statement: base64.RawURLEncoding.EncodeToString(st), Signature: sig64(signer, st)},
		map[string]string{"Idempotency-Key": "e2e-" + d.Challenge.Challenge})
}

func TestEndToEndAllowFromThePhone(t *testing.T) {
	x := newE2E(t, 30)
	out := x.shim("PermissionRequest", map[string]any{"tool_name": "Bash", "tool_input": bashInput, "permission_mode": "default"})
	d := x.waitPending()
	if len(d.Permission.Offered) != 3 || d.Permission.State != contract.PermissionStatePending {
		t.Fatalf("%+v", d.Permission)
	}
	code, body := x.postDecision(d, contract.DecisionKindAllowOnce, contract.KeyPurposeApproval)
	if code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	var res contract.DecisionResult
	_ = json.Unmarshal(body, &res)
	if res.Permission.State != contract.PermissionStateDelivered {
		t.Fatalf("%+v", res.Permission)
	}
	select {
	case got := <-out:
		jsonEq(t, json.RawMessage(strings.TrimSpace(got)), allowOnce)
	case <-time.After(5 * time.Second):
		t.Fatal("the shim never got the decision")
	}
	// the identical POST again (same Idempotency-Key and bytes) is a replay of the original, not a second decision
	if code, _ = x.postDecision(d, contract.DecisionKindAllowOnce, contract.KeyPurposeApproval); code != 200 {
		t.Fatalf("replay: %d", code)
	}
	if x.decisions() != 1 {
		t.Fatalf("%d decisions", x.decisions())
	}
}

func TestEndToEndDenyWithDeviceKeyAndAllowWithDeviceKeyRefused(t *testing.T) {
	x := newE2E(t, 30)
	out := x.shim("PermissionRequest", map[string]any{"tool_name": "Bash", "tool_input": bashInput, "permission_mode": "default"})
	d := x.waitPending()
	if code, _ := x.postDecision(d, contract.DecisionKindAllowOnce, contract.KeyPurposeDevice); code != 422 {
		t.Fatalf("allow signed with the device key: %d", code)
	}
	d2 := x.waitPending() // a fresh challenge
	if code, body := x.postDecision(d2, contract.DecisionKindDeny, contract.KeyPurposeDevice); code != 200 {
		t.Fatalf("%d %s", code, body)
	}
	jsonEq(t, json.RawMessage(strings.TrimSpace(<-out)), denyOut)
}

func TestEndToEndTimeoutPrintsNothing(t *testing.T) {
	x := newE2E(t, 1)
	out := x.shim("PermissionRequest", map[string]any{"tool_name": "Bash", "tool_input": bashInput, "permission_mode": "default"})
	x.waitPending()
	select {
	case got := <-out:
		if got != "" {
			t.Fatalf("a timed-out request must print nothing, got %q", got)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("shim still waiting")
	}
	if r := x.req(x.latestRequestID()); r.State != contract.PermissionStateReleased || *r.ReleaseReason != contract.ReleaseReasonTimeout {
		t.Fatalf("%+v", r)
	}
}

func TestEndToEndNativeAnswerReleasesTheShim(t *testing.T) {
	x := newE2E(t, 30)
	out := x.shim("PermissionRequest", map[string]any{"tool_name": "Bash", "tool_input": bashInput, "permission_mode": "default"})
	d := x.waitPending()
	x.toolEvent("PostToolUse", "Bash", bashInput)
	select {
	case got := <-out:
		if got != "" {
			t.Fatalf("native answered: nothing may be printed, got %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("shim not released")
	}
	if code, _ := x.postDecision(d, contract.DecisionKindAllowOnce, contract.KeyPurposeApproval); code != 409 && code != 410 {
		t.Fatalf("a decision after the native answer: %d", code)
	}
	if x.decisions() != 0 {
		t.Fatal("native answer became a phone approval")
	}
}

func TestEndToEndOwnerAtDeskIsNeverHeld(t *testing.T) {
	x := newE2E(t, 30)
	x.pres.set(true)
	start := time.Now()
	out := x.shim("PermissionRequest", map[string]any{"tool_name": "Bash", "tool_input": bashInput, "permission_mode": "default"})
	select {
	case got := <-out:
		if got != "" || time.Since(start) > 2*time.Second {
			t.Fatalf("%q after %v", got, time.Since(start))
		}
	case <-time.After(5 * time.Second):
		t.Fatal("held although the owner is at the desk")
	}
}

var _ = devicekey.NoteHash
