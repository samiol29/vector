//go:build e2e || e2eios

package e2e

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/contract"
)

// phone is a software iPhone: two real P-256 keys, the real pairing and session protocol, the real SSE stream.
type phone struct {
	t        *testing.T
	d        *daemon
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

func (d *daemon) call(token, method, path string, body any, hdr map[string]string) (int, []byte) {
	d.t.Helper()
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d/api/v1%s", d.port, path), rd)
	req.Header.Set("Tailscale-User-Login", owner)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		d.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, b
}

// pairPhone pairs through the real CLI code and protocol.
func (d *daemon) pairPhone(scopes string) *phone {
	d.t.Helper()
	args := []string{"pair", "--json", "--no-qr"}
	if scopes != "" {
		args = append(args, "--scopes", scopes)
	}
	out, code := d.cli(args...)
	var pc struct{ Code string }
	if code != 0 || json.Unmarshal([]byte(out), &pc) != nil || pc.Code == "" {
		d.t.Fatalf("vector pair: %d %s", code, out)
	}
	p := &phone{t: d.t, d: d}
	p.dev, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	p.app, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	msg := devicekey.PairingMessage(pc.Code, x963(p.dev), x963(p.app))
	st, b := d.call("", "POST", "/auth/pair", contract.PairRequest{Code: pc.Code, DeviceName: "E2E iPhone", Model: "iPhone13,2", OsVersion: "27", AppVersion: "1",
		DeviceKey:   contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(p.dev)), AccessControl: "privateKeyUsage"},
		ApprovalKey: contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(p.app)), AccessControl: "privateKeyUsage+biometryCurrentSet"},
		Proofs:      contract.PairProofs{DeviceSig: sig64(p.dev, msg), ApprovalSig: sig64(p.app, msg)}}, nil)
	if st != 200 {
		d.t.Fatalf("pair %d %s", st, b)
	}
	var pr contract.PairResponse
	_ = json.Unmarshal(b, &pr)
	p.id = pr.DeviceID
	p.login()
	return p
}

func (p *phone) login() {
	p.t.Helper()
	_, b := p.d.call("", "POST", "/auth/challenge", contract.ChallengeRequest{DeviceID: p.id, Purpose: contract.ChallengePurposeSession}, nil)
	var ch contract.Challenge
	_ = json.Unmarshal(b, &ch)
	iat := time.Now().Unix()
	code, b := p.d.call("", "POST", "/auth/session", contract.SessionRequest{DeviceID: p.id, Challenge: ch.Challenge, IssuedAt: iat, Signature: sig64(p.dev, devicekey.SessionMessage(p.id, ch.Challenge, iat))}, nil)
	if code != 200 {
		p.t.Fatalf("session %d %s", code, b)
	}
	var sr contract.SessionResponse
	_ = json.Unmarshal(b, &sr)
	p.token = sr.AccessToken
}

func (p *phone) get(path string) (int, []byte) { return p.d.call(p.token, "GET", path, nil, nil) }

// announce tells the daemon the phone is reachable with the stream open (what the app does on connect).
func (p *phone) announce() {
	p.t.Helper()
	if code, b := p.d.call(p.token, "PUT", "/push/capabilities", contract.Capabilities{NotificationsAuthorized: true, ForegroundStream: true}, nil); code != 200 {
		p.t.Fatalf("capabilities %d %s", code, b)
	}
}

func (p *phone) snapshot() contract.Snapshot {
	p.t.Helper()
	code, b := p.get("/snapshot")
	var s contract.Snapshot
	if code != 200 || json.Unmarshal(b, &s) != nil {
		p.t.Fatalf("snapshot %d %s", code, b)
	}
	return s
}

func (p *phone) detail(id string) contract.PermissionDetail {
	p.t.Helper()
	code, b := p.get("/permissions/" + id)
	var d contract.PermissionDetail
	if code != 200 || json.Unmarshal(b, &d) != nil {
		p.t.Fatalf("permission %s: %d %s", id, code, b)
	}
	return d
}

type statement map[string]any

// decide signs and posts a decision; tamper may alter the statement before signing.
func (p *phone) decide(d contract.PermissionDetail, kind contract.DecisionKind, purpose contract.KeyPurpose, tamper func(statement)) (int, []byte) {
	p.t.Helper()
	challenge := strings.Repeat("A", 43) // a resolved request has no live challenge: sign with a made-up one, which must be refused
	if d.Challenge != nil {
		challenge = d.Challenge.Challenge
	}
	st := statement{"v": 1, "typ": "vector.decision", "device_id": p.id, "key": string(purpose), "request_id": d.Permission.ID, "kind": string(kind),
		"input_hash": d.Permission.InputHash, "challenge": challenge, "issued_at": time.Now().Unix()}
	if tamper != nil {
		tamper(st)
	}
	raw, _ := json.Marshal(st)
	signer := p.app
	if purpose == contract.KeyPurposeDevice {
		signer = p.dev
	}
	return p.d.call(p.token, "POST", "/permissions/"+d.Permission.ID+"/decision", contract.DecisionRequest{Statement: base64.RawURLEncoding.EncodeToString(raw), Signature: sig64(signer, raw)},
		map[string]string{"Idempotency-Key": "k-" + challenge + string(kind)})
}

// ---------------------------------------------------------------- stream

type stream struct {
	t      *testing.T
	mu     sync.Mutex
	events []contract.EventEnvelope
	at     []time.Time // arrival time of events[i]
	resets []contract.StreamReset
	beats  int
	closed chan struct{}
	cancel context.CancelFunc
}

func (p *phone) stream(lastID string) *stream {
	p.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	req, _ := http.NewRequestWithContext(ctx, "GET", fmt.Sprintf("http://127.0.0.1:%d/api/v1/stream", p.d.port), nil)
	req.Header.Set("Tailscale-User-Login", owner)
	req.Header.Set("Authorization", "Bearer "+p.token)
	if lastID != "" {
		req.Header.Set("Last-Event-ID", lastID)
	}
	resp, err := http.DefaultClient.Do(req) //nolint:bodyclose // closed by t.Cleanup below
	if err != nil || resp.StatusCode != 200 {
		cancel()
		p.t.Fatalf("stream: %v %v", err, resp)
	}
	s := &stream{t: p.t, closed: make(chan struct{}), cancel: cancel}
	go func() {
		defer close(s.closed)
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
				s.mu.Lock()
				switch event {
				case "ev":
					var e contract.EventEnvelope
					if json.Unmarshal([]byte(data), &e) == nil {
						s.events = append(s.events, e)
						s.at = append(s.at, time.Now())
					}
				case "reset":
					var r contract.StreamReset
					_ = json.Unmarshal([]byte(data), &r)
					s.resets = append(s.resets, r)
				case "hb":
					s.beats++
				}
				s.mu.Unlock()
				event, data = "", ""
			}
		}
	}()
	p.t.Cleanup(func() { cancel(); _ = resp.Body.Close() })
	return s
}

func (s *stream) all() []contract.EventEnvelope {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]contract.EventEnvelope(nil), s.events...)
}

func (s *stream) ofType(types ...string) (out []contract.EventEnvelope) {
	for _, e := range s.all() {
		for _, ty := range types {
			if e.Type == ty {
				out = append(out, e)
			}
		}
	}
	return
}

// wait returns the first event of one of the types that satisfies pred.
func (s *stream) wait(d time.Duration, pred func(contract.EventEnvelope) bool, types ...string) contract.EventEnvelope {
	s.t.Helper()
	var got contract.EventEnvelope
	until(s.t, strings.Join(types, "|"), d, func() bool {
		for _, e := range s.ofType(types...) {
			if pred == nil || pred(e) {
				got = e
				return true
			}
		}
		return false
	})
	return got
}

func (s *stream) resetsSeen() []contract.StreamReset {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]contract.StreamReset(nil), s.resets...)
}

// arrivals returns each event of the type with the moment the client read it.
func (s *stream) arrivals(typ string) (evs []contract.EventEnvelope, at []time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, e := range s.events {
		if e.Type == typ {
			evs, at = append(evs, e), append(at, s.at[i])
		}
	}
	return
}
