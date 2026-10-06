package audit_test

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
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/audit"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/auth/devicekey"
	"github.com/samiol29/vector/internal/canonjson"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

var bg = context.Background()

type txT = *sql.Tx

type env struct {
	t        *testing.T
	st       *store.Store
	svc      *auth.Service
	now      time.Time
	dev, app *ecdsa.PrivateKey
	id       string
	tok      string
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

func newEnv(t *testing.T) *env {
	t.Helper()
	st, err := store.Open(bg, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	e := &env{t: t, st: st, now: time.Now().Truncate(time.Millisecond)}
	e.svc = auth.New(st, &auth.MemSecrets{}, func() time.Time { return e.now })
	e.dev, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e.app, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ic, err := e.svc.NewPairingCode(bg, nil)
	if err != nil {
		t.Fatal(err)
	}
	msg := devicekey.PairingMessage(ic.Code, x963(e.dev), x963(e.app))
	resp, err := e.svc.Pair(bg, contract.PairRequest{Code: ic.Code, DeviceName: "Test iPhone", Model: "m", OsVersion: "27", AppVersion: "1",
		DeviceKey:   contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(e.dev)), AccessControl: "privateKeyUsage"},
		ApprovalKey: contract.KeyRegistration{PublicKey: base64.StdEncoding.EncodeToString(x963(e.app)), AccessControl: "privateKeyUsage+biometryCurrentSet"},
		Proofs:      contract.PairProofs{DeviceSig: sig64(e.dev, msg), ApprovalSig: sig64(e.app, msg)}}, auth.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	e.id = resp.DeviceID
	ch, _ := e.svc.IssueChallenge(bg, e.id, contract.ChallengePurposeSession)
	iat := e.now.Unix()
	sr, err := e.svc.Session(bg, contract.SessionRequest{DeviceID: e.id, Challenge: ch.Challenge, IssuedAt: iat, Signature: sig64(e.dev, devicekey.SessionMessage(e.id, ch.Challenge, iat))}, auth.Origin{})
	if err != nil {
		t.Fatal(err)
	}
	e.tok = sr.AccessToken
	return e
}

func (e *env) principal() auth.DecisionInput {
	p, err := e.svc.Authenticate(bg, e.tok)
	if err != nil {
		e.t.Fatal(err)
	}
	return auth.DecisionInput{Principal: p}
}

// decide makes one accepted decision (the arbiter's job is a two-line stand-in) and one rejected attempt.
func (e *env) decide(n int) {
	e.t.Helper()
	rid := fmt.Sprintf("REQ%d", n)
	sid := fmt.Sprintf("S%d", n)
	hash := "sha256:" + strings.Repeat("ab", 32)
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		if err := store.Sessions.Insert(ctx, tx, store.Session{ID: sid, ClaudeSessionID: sid, Status: contract.SessionStatusAwaitingPermission, StartedAt: 1, LastEventAt: 1, DiscoveredVia: "hook"}); err != nil {
			return err
		}
		return store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: rid, SessionID: sid, ToolName: "Bash", InputSummary: `{}`, InputHash: hash, State: contract.PermissionStatePending, HoldSeconds: 60,
			RequestedAt: e.now.UnixMilli(), ExpiresAt: e.now.Add(time.Minute).UnixMilli()})
	}); err != nil {
		e.t.Fatal(err)
	}
	p := e.principal().Principal
	ch, err := e.svc.IssueDecisionChallenge(bg, p, rid, e.now.Add(time.Minute))
	if err != nil {
		e.t.Fatal(err)
	}
	mk := func(signer *ecdsa.PrivateKey, challenge string) auth.DecisionInput {
		m, _ := json.Marshal(map[string]any{"v": 1, "typ": "vector.decision", "device_id": e.id, "key": "approval", "request_id": rid, "kind": "allow_once", "input_hash": hash, "note_sha256": nil, "challenge": challenge, "issued_at": e.now.Unix()})
		return auth.DecisionInput{Principal: p, RequestID: rid, Statement: base64.RawURLEncoding.EncodeToString(m), Signature: sig64(signer, m), IdempotencyKey: "k" + challenge}
	}
	// a rejected attempt: signed with the wrong key
	if _, err := e.svc.Decide(bg, mk(e.dev, ch.Challenge), nil); err == nil {
		e.t.Fatal("rejection expected")
	}
	apply := func(ctx context.Context, tx txT, v auth.Verified) *auth.Error {
		if ok, err := store.PermissionRequests.Transition(ctx, tx, rid, contract.PermissionStateDelivered, nil, e.now.UnixMilli()); err != nil || !ok {
			return &auth.Error{Status: http.StatusConflict, Code: contract.ErrorCodeConflict, Message: "x"}
		}
		if err := store.PermissionDecisions.Insert(ctx, tx, v.Row("D"+rid, `{"hookSpecificOutput":{}}`, v.IdempotencyKey, e.now)); err != nil {
			return &auth.Error{Status: 500, Code: contract.ErrorCodeInternal, Message: err.Error()}
		}
		return nil
	}
	if _, err := e.svc.Decide(bg, mk(e.app, ch.Challenge), apply); err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) admin() {
	e.t.Helper()
	p := e.principal().Principal
	ch, err := e.svc.IssueAdminChallenge(bg, p, "settings.privacy", "privacy")
	if err != nil {
		e.t.Fatal(err)
	}
	params := json.RawMessage(`{"retention_events_days":14}`)
	hash, _ := canonjson.Hash(params)
	m, _ := json.Marshal(map[string]any{"v": 1, "typ": "vector.admin", "key": "approval", "device_id": e.id, "action": "settings.privacy", "target": "privacy", "params_sha256": hash, "challenge": ch.Challenge, "issued_at": e.now.Unix()})
	in := auth.AdminInput{Principal: p, Action: "settings.privacy", Target: "privacy", Params: params, Statement: base64.RawURLEncoding.EncodeToString(m), Signature: sig64(e.app, m)}
	if err := e.svc.Admin(bg, in, func(context.Context, txT, auth.AdminVerified) *auth.Error { return nil }); err != nil {
		e.t.Fatal(err)
	}
}

func export(t *testing.T, e *env, since time.Time) (string, int) {
	t.Helper()
	var b bytes.Buffer
	n, err := audit.Export(bg, e.st.Read(), since, e.now, &b)
	if err != nil {
		t.Fatal(err)
	}
	return b.String(), n
}

func verify(t *testing.T, e *env, s string) (audit.Report, error) {
	t.Helper()
	return audit.VerifyExport(bg, strings.NewReader(s), audit.StoreKeys{Q: e.st.Read()})
}

func TestEmptyAuditLog(t *testing.T) {
	st, _ := store.Open(bg, store.Options{Path: filepath.Join(t.TempDir(), "v.db")})
	defer st.Close()
	var b bytes.Buffer
	n, err := audit.Export(bg, st.Read(), time.Time{}, time.Now(), &b)
	if err != nil || n != 0 {
		t.Fatal(n, err)
	}
	lines := strings.Split(strings.TrimSpace(b.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"header"`) || !strings.Contains(lines[1], `"count":0`) {
		t.Fatalf("an empty log still exports a header and a trailer:\n%s", b.String())
	}
	rep, err := audit.VerifyExport(bg, strings.NewReader(b.String()), nil)
	if err != nil || !rep.OK() || rep.Rows != 0 {
		t.Fatalf("%+v %v", rep, err)
	}
	if r, err := audit.VerifyStore(bg, st.Read()); err != nil || !r.OK() || r.Rows != 0 {
		t.Fatalf("%+v %v", r, err)
	}
}

func TestExportContainsEveryRowOnce(t *testing.T) {
	e := newEnv(t)
	e.decide(1)
	e.admin()
	w := audit.Writer{Store: e.st, Now: func() time.Time { return e.now }}
	if err := w.Record(bg, audit.Entry{Action: "config.reload", Result: "error", Detail: map[string]any{"error": "bad token ghp_abcdefghijklmnopqrstuvwxyz0123456789"}}); err != nil {
		t.Fatal(err)
	}
	var total int
	_ = e.st.Read().QueryRowContext(bg, `SELECT count(*) FROM audit_log`).Scan(&total)
	out, n := export(t, e, time.Time{})
	if n != total || total < 5 {
		t.Fatalf("exported %d of %d", n, total)
	}
	ids := map[string]bool{}
	for _, l := range strings.Split(strings.TrimSpace(out), "\n")[1 : n+1] {
		var row struct{ ID string }
		_ = json.Unmarshal([]byte(l), &row)
		if ids[row.ID] {
			t.Fatal("duplicate row")
		}
		ids[row.ID] = true
	}
	if strings.Contains(out, "ghp_abcdefghijklmnopqrstuvwxyz") {
		t.Fatal("a secret written through the audit writer was exported")
	}
	rep, err := verify(t, e, out)
	if err != nil || !rep.OK() || rep.Rows != n || rep.Verified < 2 || rep.RejectedAttempts != 1 {
		t.Fatalf("%+v %v", rep, err)
	}
	// the export changed nothing
	var after int
	_ = e.st.Read().QueryRowContext(bg, `SELECT count(*) FROM audit_log`).Scan(&after)
	if after != total {
		t.Fatal("export wrote to the log")
	}
}

func TestExportSince(t *testing.T) {
	e := newEnv(t)
	w := audit.Writer{Store: e.st}
	for i := 0; i < 3; i++ {
		w.Now = func() time.Time { return e.now.Add(time.Duration(i) * 48 * time.Hour) }
		if err := w.Record(bg, audit.Entry{Action: fmt.Sprintf("x.%d", i), Result: "ok"}); err != nil {
			t.Fatal(err)
		}
	}
	_, all := export(t, e, time.Time{})
	_, recent := export(t, e, e.now.Add(24*time.Hour))
	if all < 3 || recent != 2 {
		t.Fatalf("%d %d", all, recent)
	}
	got, err := audit.ParseSince("30d", e.now)
	if err != nil || !got.Equal(e.now.Add(-30*24*time.Hour)) {
		t.Fatal(got, err)
	}
	for _, in := range []string{"2h", "15m", "2026-01-02T03:04:05Z", ""} {
		if _, err := audit.ParseSince(in, e.now); err != nil {
			t.Errorf("%q: %v", in, err)
		}
	}
	for _, in := range []string{"x", "d", "-5d", "5y", "99999999d"} {
		if _, err := audit.ParseSince(in, e.now); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestLargeExport(t *testing.T) {
	e := newEnv(t)
	w := audit.Writer{Store: e.st, Now: func() time.Time { return e.now }}
	if err := e.st.Write(bg, func(ctx context.Context, tx txT) error {
		for i := 0; i < 20000; i++ {
			if err := w.RecordTx(ctx, tx, audit.Entry{Action: "auth.session", Result: "ok", DeviceID: e.id, Detail: map[string]any{"i": i}}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	n, err := audit.Export(bg, e.st.Read(), time.Time{}, e.now, &b)
	if err != nil || n < 20000 {
		t.Fatal(n, err)
	}
	rep, err := audit.VerifyExport(bg, &b, nil)
	if err != nil || !rep.OK() || rep.Rows != n {
		t.Fatalf("%+v %v", rep, err)
	}
}

func TestTamperedExportsAreDetected(t *testing.T) {
	e := newEnv(t)
	e.decide(1)
	e.decide(2)
	e.admin()
	out, _ := export(t, e, time.Time{})
	lines := strings.Split(strings.TrimSuffix(out, "\n"), "\n")
	join := func(l []string) string { return strings.Join(l, "\n") + "\n" }
	if rep, err := verify(t, e, out); err != nil || !rep.OK() {
		t.Fatalf("baseline: %+v %v", rep, err)
	}
	find := func(prefix string) int {
		for i, l := range lines {
			if strings.Contains(l, prefix) && strings.Contains(l, `"result":"ok"`) && strings.Contains(l, `"statement"`) {
				return i
			}
		}
		t.Fatal("no signed row")
		return -1
	}
	i := find(`permission.decision`)
	tamper := func(name string, mutate func(l []string) []string) {
		t.Helper()
		cp := append([]string(nil), lines...)
		rep, err := verify(t, e, join(mutate(cp)))
		if err == nil && rep.OK() {
			t.Errorf("%s: not detected", name)
		}
	}
	tamper("result flipped", func(l []string) []string {
		l[i] = strings.Replace(l[i], `"result":"ok"`, `"result":"denied"`, 1)
		return l
	})
	tamper("action changed", func(l []string) []string {
		l[i] = strings.Replace(l[i], `permission.decision`, `permission.nothing`, 1)
		return l
	})
	tamper("a row removed", func(l []string) []string { return append(l[:i], l[i+1:]...) })
	tamper("a row duplicated", func(l []string) []string { return append(l[:i+1], append([]string{l[i]}, l[i+1:]...)...) })
	tamper("rows swapped", func(l []string) []string { l[1], l[2] = l[2], l[1]; return l })
	tamper("trailer dropped", func(l []string) []string { return l[:len(l)-1] })
	tamper("header dropped", func(l []string) []string { return l[1:] })
	tamper("count altered", func(l []string) []string {
		l[len(l)-1] = strings.Replace(l[len(l)-1], `"count":`, `"count":9`, 1)
		return l
	})
	// the signature itself: flip it, and fix up the digest so only the cryptographic check can catch it
	var row map[string]any
	_ = json.Unmarshal([]byte(lines[i]), &row)
	detail := row["detail"].(map[string]any)
	orig := detail["signature"].(string)
	raw, _ := base64.StdEncoding.DecodeString(orig)
	raw[len(raw)-1] ^= 0x01
	detail["signature"] = base64.StdEncoding.EncodeToString(raw)
	forged, _ := json.Marshal(row)
	cp := append([]string(nil), lines...)
	cp[i] = string(forged)
	resealed := reseal(cp)
	rep, err := verify(t, e, resealed)
	if err != nil || rep.OK() || !strings.Contains(rep.Failures[0].Reason, "signature") {
		t.Fatalf("a re-sealed export with a forged signature must still fail verification: %+v %v", rep, err)
	}
	// a statement changed to approve something else, with the digest fixed up
	detail["signature"] = orig
	stmt, _ := base64.RawURLEncoding.DecodeString(detail["statement"].(string))
	detail["statement"] = base64.RawURLEncoding.EncodeToString(bytes.Replace(stmt, []byte("allow_once"), []byte("allow_sess"), 1))
	forged, _ = json.Marshal(row)
	cp[i] = string(forged)
	if rep, err := verify(t, e, reseal(cp)); err != nil || rep.OK() {
		t.Fatalf("a tampered statement must fail: %+v %v", rep, err)
	}
	// an attacker who also swaps in their own embedded key is caught by the resolver, because the device's registered keys differ
	atk, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	detail["statement"] = base64.RawURLEncoding.EncodeToString(stmt)
	m := stmt
	detail["signature"] = sig64(atk, m)
	row["signed"] = map[string]any{"key_purpose": "approval", "public_key": base64.StdEncoding.EncodeToString(x963(atk))}
	forged, _ = json.Marshal(row)
	cp[i] = string(forged)
	if rep, err := verify(t, e, reseal(cp)); err != nil || rep.OK() {
		t.Fatalf("a swapped-in key must not verify against the registered keys: %+v %v", rep, err)
	}
	if rep, err := audit.VerifyExport(bg, strings.NewReader(reseal(cp)), nil); err != nil || !rep.OK() {
		t.Log("without a resolver only internal consistency can be checked (documented): ", rep.OK())
	}
}

// reseal recomputes header/trailer digests the way a forger would.
func reseal(lines []string) string {
	body := strings.Join(lines[:len(lines)-1], "\n") + "\n"
	sum := sha256.Sum256([]byte(body))
	var tr map[string]any
	_ = json.Unmarshal([]byte(lines[len(lines)-1]), &tr)
	tr["sha256"] = fmt.Sprintf("%x", sum)
	b, _ := json.Marshal(tr)
	return body + string(b) + "\n"
}

func TestMalformedExports(t *testing.T) {
	e := newEnv(t)
	e.admin()
	good, _ := export(t, e, time.Time{})
	for name, in := range map[string]string{
		"empty":               "",
		"not json":            "hello\n",
		"binary":              "\x00\x01\x02\n",
		"no trailing newline": strings.TrimSuffix(good, "\n"),
		"unknown line type":   strings.Replace(good, `"type":"audit"`, `"type":"mystery"`, 1),
		"wrong version":       strings.Replace(good, `"version":1`, `"version":2`, 1),
		"data after trailer":  good + `{"type":"audit"}` + "\n",
		"row without id":      strings.Replace(good, `"id":"`, `"idx":"`, 1),
		"huge line":           "{\"type\":\"header\",\"version\":1,\"pad\":\"" + strings.Repeat("a", 2<<20) + "\"}\n",
		"two headers":         strings.SplitN(good, "\n", 2)[0] + "\n" + good,
		"truncated mid-line":  good[:len(good)/2],
	} {
		if _, err := verify(t, e, in); err == nil || !errors.Is(err, audit.ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestVerifyStore(t *testing.T) {
	e := newEnv(t)
	e.decide(1)
	e.decide(2)
	e.admin()
	rep, err := audit.VerifyStore(bg, e.st.Read())
	if err != nil || !rep.OK() || rep.Verified != 3 {
		t.Fatalf("%+v %v", rep, err)
	}
	// historical decisions still verify after the device is revoked (its keys are kept)
	if err := e.svc.RevokeDevice(bg, e.id, "lost"); err != nil {
		t.Fatal(err)
	}
	if rep, err := audit.VerifyStore(bg, e.st.Read()); err != nil || !rep.OK() || rep.Verified != 3 {
		t.Fatalf("after revocation: %+v %v", rep, err)
	}
	// corrupt one stored statement
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE permission_decisions SET kind='deny' WHERE request_id='REQ1'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	rep, err = audit.VerifyStore(bg, e.st.Read())
	if err != nil || rep.OK() || len(rep.Failures) != 1 || !strings.Contains(rep.Failures[0].Reason, "does not match") {
		t.Fatalf("%+v %v", rep, err)
	}
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE permission_decisions SET signature=x'00' WHERE request_id='REQ2'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if rep, _ := audit.VerifyStore(bg, e.st.Read()); len(rep.Failures) != 2 {
		t.Fatalf("%+v", rep)
	}
}

func TestWriterRequiresAResultAndRedacts(t *testing.T) {
	e := newEnv(t)
	w := audit.Writer{Store: e.st}
	if err := w.Record(bg, audit.Entry{Action: "x"}); err == nil {
		t.Fatal("a row without a result is meaningless")
	}
	if err := w.Record(bg, audit.Entry{Action: "config.reload", Result: "error", Detail: map[string]any{"error": "password=hunter2hunter2 in file"}}); err != nil {
		t.Fatal(err)
	}
	var d string
	_ = e.st.Read().QueryRowContext(bg, `SELECT detail FROM audit_log WHERE action='config.reload'`).Scan(&d)
	if strings.Contains(d, "hunter2") {
		t.Fatal(d)
	}
}

func FuzzVerifyExport(f *testing.F) {
	f.Add("{\"type\":\"header\",\"version\":1}\n{\"type\":\"trailer\",\"count\":0,\"sha256\":\"x\"}\n")
	f.Fuzz(func(t *testing.T, in string) {
		_, _ = audit.VerifyExport(context.Background(), strings.NewReader(in), nil)
	})
}
