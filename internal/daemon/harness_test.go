package daemon_test

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/api"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/daemon"
	"github.com/samiol29/vector/internal/health"
	"github.com/samiol29/vector/internal/hookshim"
	"github.com/samiol29/vector/internal/presence"
	"github.com/samiol29/vector/internal/sessions"
)

var bg = context.Background()

const owner = "owner@example.com"

type fakePresence struct {
	mu   sync.Mutex
	idle time.Duration
}

func (f *fakePresence) Idle(context.Context) (time.Duration, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.idle, nil
}

type aliveAll struct{}

func (aliveAll) Alive(int, int64) bool { return true }

// rig is one daemon over a temporary VECTOR_HOME. Restart tests build several over the same home.
type rig struct {
	t    *testing.T
	home string
	d    *daemon.Daemon
	pres *fakePresence
	proj string // a git repository
	cfg  string

	secrets   *auth.MemSecrets
	tailscale func(context.Context) health.Tailscale
}

func realDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func git(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", append([]string{"-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "-c", "init.defaultBranch=main", "-C", dir}, args...)...)
	cmd.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
}

func shortHome(t *testing.T) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "vh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	r, _ := filepath.EvalSymlinks(d)
	return r
}

func newRig(t *testing.T, mutateConfig func(r *rig) string) *rig {
	t.Helper()
	r := &rig{t: t, home: shortHome(t), pres: &fakePresence{idle: 10 * time.Minute}, proj: realDir(t), secrets: &auth.MemSecrets{}}
	git(t, r.proj, "init", "-q")
	_ = os.WriteFile(filepath.Join(r.proj, "a.txt"), []byte("a\n"), 0o644)
	git(t, r.proj, "add", ".")
	git(t, r.proj, "commit", "-q", "-m", "first")
	r.cfg = filepath.Join(r.home, "config.toml")
	content := fmt.Sprintf("owner_login = %q\n[[project]]\npath = %q\nname = \"MIL\"\n", owner, r.proj)
	if mutateConfig != nil {
		content = mutateConfig(r)
	}
	r.writeConfig(content)
	return r
}

func (r *rig) writeConfig(s string) {
	r.t.Helper()
	if err := os.WriteFile(r.cfg, []byte(s), 0o600); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) env() func(string) string {
	m := map[string]string{"VECTOR_HOME": r.home}
	return func(k string) string { return m[k] }
}

// start builds and starts a daemon on an ephemeral loopback port.
func (r *rig) start() *daemon.Daemon {
	r.t.Helper()
	d, err := r.build()
	if err != nil {
		r.t.Fatal(err)
	}
	if err := d.Start(bg); err != nil {
		_ = d.Shutdown(bg)
		r.t.Fatal(err)
	}
	r.d = d
	r.t.Cleanup(func() { _ = d.Shutdown(bg) })
	return d
}

func (r *rig) build() (*daemon.Daemon, error) {
	return daemon.New(daemon.Options{Env: r.env(), Version: "test", Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		PresenceSource: r.pres, LoginEnv: []string{"PATH=/usr/bin:/bin", "HOME=" + r.home}, Inspector: aliveAll{}, ListenOverride: "127.0.0.1:0",
		Secrets: r.secretStore(), Tailscale: r.tailscale, ClaudeSettings: filepath.Join(r.home, "claude-settings.json"), ClaudeProjects: filepath.Join(r.home, "claude-projects")})
}

// ---------------------------------------------------------------- http

type phone struct {
	r        *rig
	dev, app *ecdsa.PrivateKey
	id       string
	token    string
}

func x963(k *ecdsa.PrivateKey) []byte {
	b, _ := k.PublicKey.ECDH()
	return b.Bytes()
}

func sig64(k *ecdsa.PrivateKey, m []byte) string {
	h := sha256.Sum256(m)
	s, _ := ecdsa.SignASN1(rand.Reader, k, h[:])
	return base64.StdEncoding.EncodeToString(s)
}

func (r *rig) call(token, method, path string, body any, hdr map[string]string) (int, []byte) {
	r.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, "http://"+r.d.Addr()+api.BasePath+path, rd)
	req.Header.Set("Tailscale-User-Login", owner)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // closed on the next line
	if err != nil {
		r.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

func (r *rig) pair() *phone {
	r.t.Helper()
	ic, err := r.d.Auth().NewPairingCode(bg, nil)
	if err != nil {
		r.t.Fatal(err)
	}
	p := &phone{r: r}
	p.dev, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.app, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	msg := devicekey.PairingMessage(ic.Code, x963(p.dev), x963(p.app))
	code, b := r.call("", "POST", "/auth/pair", contract.PairRequest{Code: ic.Code, DeviceName: "Test iPhone", Model: "iPhone13,2", OsVersion: "27", AppVersion: "1",
		DeviceKey:   contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(p.dev)), AccessControl: "privateKeyUsage"},
		ApprovalKey: contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(p.app)), AccessControl: "privateKeyUsage+biometryCurrentSet"},
		Proofs:      contract.PairProofs{DeviceSig: sig64(p.dev, msg), ApprovalSig: sig64(p.app, msg)}}, nil)
	if code != 200 {
		r.t.Fatalf("pair %d %s", code, b)
	}
	var pr contract.PairResponse
	_ = json.Unmarshal(b, &pr)
	p.id = pr.DeviceID
	p.login()
	return p
}

func (p *phone) login() {
	p.r.t.Helper()
	_, b := p.r.call("", "POST", "/auth/challenge", contract.ChallengeRequest{DeviceID: p.id, Purpose: contract.ChallengePurposeSession}, nil)
	var ch contract.Challenge
	_ = json.Unmarshal(b, &ch)
	iat := time.Now().Unix()
	code, b := p.r.call("", "POST", "/auth/session", contract.SessionRequest{DeviceID: p.id, Challenge: ch.Challenge, IssuedAt: iat, Signature: sig64(p.dev, devicekey.SessionMessage(p.id, ch.Challenge, iat))}, nil)
	if code != 200 {
		p.r.t.Fatalf("session %d %s", code, b)
	}
	var sr contract.SessionResponse
	_ = json.Unmarshal(b, &sr)
	p.token = sr.AccessToken
}

func (p *phone) get(path string) (int, []byte) { return p.r.call(p.token, "GET", path, nil, nil) }

func (p *phone) decide(d contract.PermissionDetail, kind contract.DecisionKind, purpose contract.KeyPurpose) (int, []byte) {
	st, _ := json.Marshal(map[string]any{"v": 1, "typ": "vector.decision", "device_id": p.id, "key": string(purpose), "request_id": d.Permission.ID, "kind": string(kind),
		"input_hash": d.Permission.InputHash, "note_sha256": nil, "challenge": d.Challenge.Challenge, "issued_at": time.Now().Unix()})
	signer := p.app
	if purpose == contract.KeyPurposeDevice {
		signer = p.dev
	}
	return p.r.call(p.token, "POST", "/permissions/"+d.Permission.ID+"/decision", contract.DecisionRequest{Statement: base64.RawURLEncoding.EncodeToString(st), Signature: sig64(signer, st)},
		map[string]string{"Idempotency-Key": "k-" + d.Challenge.Challenge})
}

// ---------------------------------------------------------------- SSE

type sseClient struct {
	t      *testing.T
	ch     chan contract.EventEnvelope
	resets chan contract.StreamReset
	cancel context.CancelFunc
	resp   *http.Response
	done   chan struct{}
}

func (p *phone) stream(lastID string) *sseClient {
	p.r.t.Helper()
	ctx, cancel := context.WithCancel(bg)
	req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+p.r.d.Addr()+api.BasePath+"/stream", nil)
	req.Header.Set("Tailscale-User-Login", owner)
	req.Header.Set("Authorization", "Bearer "+p.token)
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // closed by the stream goroutine and t.Cleanup
	if err != nil || resp.StatusCode != 200 {
		cancel()
		p.r.t.Fatalf("stream: %v %v", err, resp)
	}
	c := &sseClient{t: p.r.t, ch: make(chan contract.EventEnvelope, 4096), resets: make(chan contract.StreamReset, 4), cancel: cancel, resp: resp, done: make(chan struct{})}
	go func() {
		defer close(c.done)
		defer close(c.ch)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
		var event, data string
		for sc.Scan() {
			line := sc.Text()
			switch {
			case strings.HasPrefix(line, "event: "):
				event = line[7:]
			case strings.HasPrefix(line, "data: "):
				data = line[6:]
			case line == "":
				switch event {
				case "ev":
					var e contract.EventEnvelope
					if json.Unmarshal([]byte(data), &e) == nil {
						c.ch <- e
					}
				case "reset":
					var rs contract.StreamReset
					_ = json.Unmarshal([]byte(data), &rs)
					c.resets <- rs
				}
				event, data = "", ""
			}
		}
	}()
	p.r.t.Cleanup(func() { cancel(); _ = resp.Body.Close() })
	return c
}

// next returns the next event matching types ("" = any), skipping others, within the deadline.
func (c *sseClient) next(types ...string) contract.EventEnvelope {
	c.t.Helper()
	deadline := time.After(20 * time.Second)
	for {
		select {
		case e, ok := <-c.ch:
			if !ok {
				c.t.Fatal("stream closed while waiting for " + strings.Join(types, ","))
			}
			if len(types) == 0 {
				return e
			}
			for _, ty := range types {
				if e.Type == ty {
					return e
				}
			}
		case <-deadline:
			c.t.Fatalf("no %v event", types)
		}
	}
}

// ---------------------------------------------------------------- hooks through the real shim

func fixture(t *testing.T, name string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "test", "fixtures", "hooks", name))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// shim runs the real `vector hook` with a Phase 0 fixture, its cwd and session id replaced.
func (r *rig) shim(hook string, payload map[string]any) <-chan string {
	payload["cwd"] = r.proj
	payload["session_id"] = "00000000-0000-4000-8000-0000000000aa"
	raw, _ := json.Marshal(payload)
	out := make(chan string, 1)
	go func() {
		var buf bytes.Buffer
		code := hookshim.Run(hookshim.Options{Event: hook, Stdin: bytes.NewReader(raw), Stdout: &buf, Env: r.env()})
		if code != 0 {
			buf.WriteString("EXIT NON-ZERO")
		}
		out <- buf.String()
	}()
	return out
}

func (r *rig) shimSync(hook string, payload map[string]any) string {
	r.t.Helper()
	select {
	case s := <-r.shim(hook, payload):
		return s
	case <-time.After(30 * time.Second):
		r.t.Fatal("shim did not finish")
		return ""
	}
}

func (r *rig) count(q string, args ...any) (n int) {
	r.t.Helper()
	if err := r.d.Store().Read().QueryRowContext(bg, q, args...).Scan(&n); err != nil {
		r.t.Fatal(err)
	}
	return
}

func (r *rig) waitFor(what string, cond func() bool) {
	r.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			r.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

var _ = presence.Active
var _ = sessions.PathResolver{}
var _ = fmt.Sprint

type sql2 = sql.Tx

func alive(pid int) bool { return syscall.Kill(pid, 0) == nil }

// secretStore avoids handing the daemon a typed-nil interface when a test removes the store.
func (r *rig) secretStore() auth.SecretStore {
	if r.secrets == nil {
		return nil
	}
	return r.secrets
}
