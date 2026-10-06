package apns_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/test/fakeapns"
)

type keys struct {
	mu sync.Mutex
	m  map[contract.PushEnvironment]apns.Key
}

func (k *keys) Key(e contract.PushEnvironment) (apns.Key, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	v, ok := k.m[e]
	return v, ok
}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type rig struct {
	t      *testing.T
	fake   *fakeapns.Server
	c      *apns.Client
	clk    *clock
	sleeps []time.Duration
	ks     *keys
	priv   *ecdsa.PrivateKey
}

const tokenHex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func newRig(t *testing.T) *rig {
	t.Helper()
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f := fakeapns.New()
	t.Cleanup(f.Close)
	clk := &clock{t: time.Now()}
	f.Now = clk.Now
	f.Trust("KEYID12345", "TEAMID1234", &priv.PublicKey)
	r := &rig{t: t, fake: f, clk: clk, priv: priv}
	r.ks = &keys{m: map[contract.PushEnvironment]apns.Key{contract.PushEnvironmentSandbox: {ID: "KEYID12345", TeamID: "TEAMID1234", Private: priv}}}
	r.c = apns.New(apns.Config{Keys: r.ks, HTTP: f.Client(), Now: clk.Now,
		URL:   func(contract.PushEnvironment) string { return f.URL },
		Sleep: func(_ context.Context, d time.Duration) error { r.sleeps = append(r.sleeps, d); return nil }})
	return r
}

func req() apns.Request {
	return apns.Request{Env: contract.PushEnvironmentSandbox, Token: tokenHex, Topic: "dev.example.vector", PushType: "alert", Priority: 10, CollapseID: "perm-1",
		Payload: []byte(`{"aps":{"alert":{"title":"Vector","body":"New update"},"mutable-content":1}}`)}
}

func TestSendAcceptedByTheFake(t *testing.T) {
	r := newRig(t)
	resp, err := r.c.Send(context.Background(), req())
	if err != nil || !resp.OK() || resp.APNsID == "" {
		t.Fatalf("%+v %v", resp, err)
	}
	got := r.fake.Accepted()
	if len(got) != 1 {
		t.Fatalf("%+v", r.fake.Received())
	}
	g := got[0]
	if g.Proto != "HTTP/2.0" || g.Token != tokenHex || g.KeyID != "KEYID12345" || g.TeamID != "TEAMID1234" ||
		g.Headers.Get("apns-topic") != "dev.example.vector" || g.Headers.Get("apns-push-type") != "alert" || g.Headers.Get("apns-priority") != "10" ||
		g.Headers.Get("apns-collapse-id") != "perm-1" || g.Headers.Get("apns-expiration") != "0" {
		t.Fatalf("%+v", g)
	}
	if st := r.c.State(contract.PushEnvironmentSandbox); st != contract.APNsStateOk {
		t.Fatal(st)
	}
	if _, ok := r.c.LastSuccess(contract.PushEnvironmentSandbox); !ok {
		t.Fatal("last success")
	}
}

func TestProviderTokenRefreshCadence(t *testing.T) {
	r := newRig(t)
	send := func() { _, _ = r.c.Send(context.Background(), req()) }
	send()
	r.clk.add(39 * time.Minute)
	send()
	r.clk.add(2 * time.Minute) // 41 minutes: past the 40-minute refresh
	send()
	acc := r.fake.Accepted()
	if len(acc) != 3 {
		t.Fatalf("%d", len(acc))
	}
	if !acc[0].JWTIssued.Equal(acc[1].JWTIssued) {
		t.Fatal("the token must be reused inside 40 minutes (Apple rejects refreshes more often than every 20)")
	}
	if !acc[2].JWTIssued.After(acc[1].JWTIssued) {
		t.Fatal("the token must be regenerated after 40 minutes")
	}
	if age, ok := r.c.JWTAge(contract.PushEnvironmentSandbox); !ok || age != 0 {
		t.Fatalf("%v %v", age, ok)
	}
}

func TestExpiredProviderTokenIsRegeneratedAndRetriedOnce(t *testing.T) {
	r := newRig(t)
	r.fake.Reply(fakeapns.Reply{Status: 403, Reason: "ExpiredProviderToken"})
	resp, err := r.c.Send(context.Background(), req())
	if err != nil || !resp.OK() {
		t.Fatalf("%+v %v", resp, err)
	}
	if n := len(r.fake.Received()); n != 2 {
		t.Fatalf("%d requests", n)
	}
	// a second expiry in a row is not retried again
	r.fake.Reply(fakeapns.Reply{Status: 403, Reason: "ExpiredProviderToken"}, fakeapns.Reply{Status: 403, Reason: "ExpiredProviderToken"})
	resp, err = r.c.Send(context.Background(), req())
	if err != nil || resp.Status != 403 || len(r.fake.Received()) != 4 {
		t.Fatalf("%+v %v %d", resp, err, len(r.fake.Received()))
	}
}

func TestRejectedKeyMarksTheEnvironmentUnhealthyAndStopsSending(t *testing.T) {
	r := newRig(t)
	r.fake.Reply(fakeapns.Reply{Status: 403, Reason: "InvalidProviderToken"})
	if _, err := r.c.Send(context.Background(), req()); !errors.Is(err, apns.ErrKeyRejected) {
		t.Fatalf("%v", err)
	}
	if r.c.State(contract.PushEnvironmentSandbox) != contract.APNsStateKeyRejected {
		t.Fatal("state")
	}
	before := len(r.fake.Received())
	if _, err := r.c.Send(context.Background(), req()); !errors.Is(err, apns.ErrKeyRejected) || len(r.fake.Received()) != before {
		t.Fatalf("a rejected key must stop all sends: %v", err)
	}
	r.c.ResetKey(contract.PushEnvironmentSandbox) // `vector apns import` with a good key
	if resp, err := r.c.Send(context.Background(), req()); err != nil || !resp.OK() {
		t.Fatalf("%+v %v", resp, err)
	}
}

func TestWrongKeyIsRejectedByTheFake(t *testing.T) {
	r := newRig(t)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	r.ks.mu.Lock()
	r.ks.m[contract.PushEnvironmentSandbox] = apns.Key{ID: "KEYID12345", TeamID: "TEAMID1234", Private: other}
	r.ks.mu.Unlock()
	if _, err := r.c.Send(context.Background(), req()); !errors.Is(err, apns.ErrKeyRejected) {
		t.Fatalf("%v", err)
	}
	r2 := newRig(t)
	r2.ks.mu.Lock()
	r2.ks.m[contract.PushEnvironmentSandbox] = apns.Key{ID: "KEYID12345", TeamID: "WRONGTEAM1", Private: r2.priv}
	r2.ks.mu.Unlock()
	if _, err := r2.c.Send(context.Background(), req()); !errors.Is(err, apns.ErrKeyRejected) {
		t.Fatalf("wrong team id: %v", err)
	}
}

func TestDeadTokensAreReportedForInvalidation(t *testing.T) {
	for _, c := range []struct {
		status int
		reason string
	}{{400, "BadDeviceToken"}, {410, "Unregistered"}} {
		r := newRig(t)
		r.fake.Reply(fakeapns.Reply{Status: c.status, Reason: c.reason})
		resp, err := r.c.Send(context.Background(), req())
		if err != nil || !resp.Invalidates() || resp.Reason != c.reason {
			t.Fatalf("%+v %v", resp, err)
		}
	}
	for _, c := range []struct {
		status int
		reason string
	}{{400, "PayloadEmpty"}, {403, "Forbidden"}, {500, ""}} {
		if (apns.Response{Status: c.status, Reason: c.reason}).Invalidates() {
			t.Errorf("%d %s must not invalidate", c.status, c.reason)
		}
	}
}

func TestPayloadTooLargeIsReportedNotRetried(t *testing.T) {
	r := newRig(t)
	r.fake.Reply(fakeapns.Reply{Status: 413, Reason: "PayloadTooLarge"})
	resp, err := r.c.Send(context.Background(), req())
	if err != nil || !resp.TooLarge() || len(r.fake.Received()) != 1 {
		t.Fatalf("%+v %v", resp, err)
	}
}

func TestServerErrorsRetryAtOneFiveThirtySeconds(t *testing.T) {
	r := newRig(t)
	r.fake.Reply(fakeapns.Reply{Status: 503, Reason: "ServiceUnavailable"}, fakeapns.Reply{Status: 500, Reason: "InternalServerError"})
	resp, err := r.c.Send(context.Background(), req())
	if err != nil || !resp.OK() {
		t.Fatalf("%+v %v", resp, err)
	}
	if len(r.sleeps) != 2 || r.sleeps[0] != time.Second || r.sleeps[1] != 5*time.Second {
		t.Fatalf("%v", r.sleeps)
	}
	r2 := newRig(t)
	r2.fake.Reply(fakeapns.Reply{Status: 500}, fakeapns.Reply{Status: 500}, fakeapns.Reply{Status: 500}, fakeapns.Reply{Status: 500})
	if _, err := r2.c.Send(context.Background(), req()); err == nil || len(r2.sleeps) != 3 || r2.sleeps[2] != 30*time.Second {
		t.Fatalf("gives up after the third retry: %v %v", err, r2.sleeps)
	}
}

func TestNetworkFailureRetriesAndRespectsCancellation(t *testing.T) {
	r := newRig(t)
	r.fake.Close()
	if _, err := r.c.Send(context.Background(), req()); err == nil || len(r.sleeps) != 3 {
		t.Fatalf("%v %v", err, r.sleeps)
	}
	r2 := newRig(t)
	r2.fake.Close()
	r2.c = apns.New(apns.Config{Keys: r2.ks, HTTP: r2.fake.Client(), Now: r2.clk.Now, URL: func(contract.PushEnvironment) string { return r2.fake.URL },
		Sleep: func(ctx context.Context, _ time.Duration) error { return context.Canceled }})
	if _, err := r2.c.Send(context.Background(), req()); !errors.Is(err, context.Canceled) {
		t.Fatalf("%v", err)
	}
}

func TestThrottlingBacksOffPerTokenExponentially(t *testing.T) {
	r := newRig(t)
	other := strings.Repeat("ab", 32)
	throttle := func() {
		r.fake.Reply(fakeapns.Reply{Status: 429, Reason: "TooManyRequests"})
		resp, err := r.c.Send(context.Background(), req())
		if err != nil || !resp.Throttled() {
			t.Fatalf("%+v %v", resp, err)
		}
	}
	throttle() // backoff 2 s
	n := len(r.fake.Received())
	if _, err := r.c.Send(context.Background(), req()); !errors.Is(err, apns.ErrBackoff) || len(r.fake.Received()) != n {
		t.Fatalf("a throttled token must not be sent to: %v", err)
	}
	o := req()
	o.Token = other
	if resp, err := r.c.Send(context.Background(), o); err != nil || !resp.OK() {
		t.Fatalf("another token is unaffected: %+v %v", resp, err)
	}
	r.clk.add(2 * time.Second)
	throttle() // 4 s
	r.clk.add(3 * time.Second)
	if _, err := r.c.Send(context.Background(), req()); !errors.Is(err, apns.ErrBackoff) {
		t.Fatalf("backoff must have doubled: %v", err)
	}
	for i := 0; i < 12; i++ { // keeps doubling up to the cap
		r.clk.add(11 * time.Minute)
		throttle()
	}
	r.clk.add(9 * time.Minute)
	if _, err := r.c.Send(context.Background(), req()); !errors.Is(err, apns.ErrBackoff) {
		t.Fatalf("capped backoff is 10 minutes: %v", err)
	}
	r.clk.add(2 * time.Minute)
	if resp, err := r.c.Send(context.Background(), req()); err != nil || !resp.OK() {
		t.Fatalf("%+v %v", resp, err)
	}
	// a success resets the ladder
	r.fake.Reply(fakeapns.Reply{Status: 429})
	_, _ = r.c.Send(context.Background(), req())
	r.clk.add(3 * time.Second)
	if resp, err := r.c.Send(context.Background(), req()); err != nil || !resp.OK() {
		t.Fatalf("after a success the backoff starts over at 2 s: %+v %v", resp, err)
	}
}

func TestNotConfiguredIsDormant(t *testing.T) {
	r := newRig(t)
	if _, err := r.c.Send(context.Background(), apns.Request{Env: contract.PushEnvironmentProduction, Token: tokenHex, Topic: "t", PushType: "alert", Priority: 5, Payload: []byte(`{"aps":{}}`)}); !errors.Is(err, apns.ErrNotConfigured) {
		t.Fatalf("%v", err)
	}
	if r.c.State(contract.PushEnvironmentProduction) != contract.APNsStateNotConfigured || r.c.Configured(contract.PushEnvironmentProduction) {
		t.Fatal("state")
	}
	var nilClient *apns.Client
	if nilClient.Configured(contract.PushEnvironmentSandbox) {
		t.Fatal("a nil client is the free-tier client")
	}
	if len(r.fake.Received()) != 0 {
		t.Fatal("nothing may be sent without a key")
	}
	if _, err := apns.New(apns.Config{}).Send(context.Background(), req()); !errors.Is(err, apns.ErrNotConfigured) {
		t.Fatalf("%v", err)
	}
}

func TestRequestValidation(t *testing.T) {
	r := newRig(t)
	bad := map[string]func(*apns.Request){
		"environment": func(q *apns.Request) { q.Env = "moon" },
		"token":       func(q *apns.Request) { q.Token = "not hex/../x" },
		"empty token": func(q *apns.Request) { q.Token = "" },
		"topic":       func(q *apns.Request) { q.Topic = "" },
		"push type":   func(q *apns.Request) { q.PushType = "background" },
		"priority":    func(q *apns.Request) { q.Priority = 7 },
		"collapse id": func(q *apns.Request) { q.CollapseID = strings.Repeat("c", 65) },
		"empty body":  func(q *apns.Request) { q.Payload = nil },
		"not json":    func(q *apns.Request) { q.Payload = []byte("{nope") },
		"huge body":   func(q *apns.Request) { q.Payload = []byte(`{"aps":{"x":"` + strings.Repeat("a", 5000) + `"}}`) },
	}
	for name, mod := range bad {
		q := req()
		mod(&q)
		if _, err := r.c.Send(context.Background(), q); !errors.Is(err, apns.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if len(r.fake.Received()) != 0 {
		t.Fatal("an invalid request reached the network")
	}
}

func TestParseP8(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	p := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	if k, err := apns.ParseP8(p); err != nil || !k.Equal(priv) {
		t.Fatalf("%v", err)
	}
	p384, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	der, _ = x509.MarshalPKCS8PrivateKey(p384)
	for _, bad := range [][]byte{nil, []byte("junk"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("x")}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})} {
		if _, err := apns.ParseP8(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFakeURLOverride(t *testing.T) {
	if f := apns.FakeURL(func(string) string { return "" }); f != nil {
		t.Fatal("no override without the variable")
	}
	f := apns.FakeURL(func(k string) string {
		if k == "VECTOR_APNS_FAKE_URL" {
			return "https://127.0.0.1:9"
		}
		return ""
	})
	if f == nil || f(contract.PushEnvironmentProduction) != "https://127.0.0.1:9" {
		t.Fatal("override")
	}
}

func TestConcurrentSendsShareOneProviderToken(t *testing.T) {
	r := newRig(t)
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			q := req()
			q.CollapseID = ""
			if resp, err := r.c.Send(context.Background(), q); err != nil || !resp.OK() {
				t.Errorf("%+v %v", resp, err)
			}
		}()
	}
	wg.Wait()
	issued := map[int64]bool{}
	for _, g := range r.fake.Accepted() {
		issued[g.JWTIssued.Unix()] = true
	}
	if len(issued) != 1 || len(r.fake.Accepted()) != 20 {
		t.Fatalf("%v", issued)
	}
}
