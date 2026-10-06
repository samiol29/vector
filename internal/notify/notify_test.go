package notify_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/arbiter"
	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/notify"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
	"github.com/samiol29/vector/test/fakeapns"
)

var bg = context.Background()

type txT = *sql.Tx

type presence struct{ active bool }

func (p *presence) Active() bool { return p.active }

type settings struct {
	mu sync.Mutex
	v  contract.SettingsView
}

func (s *settings) View() contract.SettingsView { s.mu.Lock(); defer s.mu.Unlock(); return s.v }
func (s *settings) set(f func(*contract.NotificationSettings)) {
	s.mu.Lock()
	f(&s.v.Notifications)
	s.mu.Unlock()
}

type routes map[string]contract.AlertRoute

func (r routes) Route(id string) contract.AlertRoute {
	if v, ok := r[id]; ok {
		return v
	}
	return contract.AlertRouteNone
}

type pub struct {
	mu sync.Mutex
	ev []contract.EventEnvelope
}

func (p *pub) Publish(e contract.EventEnvelope) { p.mu.Lock(); p.ev = append(p.ev, e); p.mu.Unlock() }
func (p *pub) count(t string) (n int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, e := range p.ev {
		if e.Type == t {
			n++
		}
	}
	return
}

type rig struct {
	t       *testing.T
	st      *store.Store
	fake    *fakeapns.Server
	client  *apns.Client
	svc     *notify.Service
	sec     *auth.MemSecrets
	caps    *notify.Capabilities
	routes  routes
	pres    *presence
	set     *settings
	pub     *pub
	now     time.Time
	devices []string
	keys    map[string][]byte
	proj    store.Project
	topic   string
}

type keysrc struct{ k apns.Key }

func (k keysrc) Key(contract.PushEnvironment) (apns.Key, bool) { return k.k, true }

func newRig(t *testing.T, free bool) *rig {
	t.Helper()
	st, err := store.Open(bg, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	f := fakeapns.New()
	t.Cleanup(f.Close)
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	f.Trust("KEYID12345", "TEAMID1234", &priv.PublicKey)
	r := &rig{t: t, st: st, fake: f, sec: &auth.MemSecrets{}, caps: &notify.Capabilities{}, routes: routes{}, pres: &presence{}, pub: &pub{}, keys: map[string][]byte{}, topic: "dev.example.vector",
		now: time.Date(2026, 10, 6, 14, 0, 0, 0, time.UTC), set: &settings{}}
	r.set.v.Notifications = contract.NotificationSettings{TurnCompletedMinSeconds: 120, QuietHoursAllowPermissions: true, Kinds: map[string]bool{}}
	r.client = apns.New(apns.Config{Keys: keysrc{apns.Key{ID: "KEYID12345", TeamID: "TEAMID1234", Private: priv}}, HTTP: f.Client(), URL: func(contract.PushEnvironment) string { return f.URL },
		Sleep: func(context.Context, time.Duration) error { return nil }})
	var sender notify.Sender = r.client
	if free {
		sender = nil
	}
	r.svc = notify.New(notify.Config{Store: st, Sender: sender, Keys: r.sec, Presence: r.pres, Settings: r.set, Routes: r.routes, Caps: r.caps, Topic: r.topic, Publish: r.pub,
		Now: func() time.Time { return r.now }, Location: time.UTC})
	r.proj = r.seedProject()
	return r
}

func (r *rig) seedProject() store.Project {
	var p store.Project
	now := r.now.UnixMilli()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		var err error
		p, err = store.Projects.Upsert(ctx, tx, store.Project{ID: "PROJ1", Name: "MIL", Path: "/tmp/mil", ApprovalPolicy: contract.ApprovalPolicyRemoteAllowed, CreatedAt: now, UpdatedAt: now})
		if err != nil {
			return err
		}
		pid := p.ID
		return store.Sessions.Insert(ctx, tx, store.Session{ID: "S1", ClaudeSessionID: "c1", ProjectID: &pid, Status: contract.SessionStatusWorking, StartedAt: now, LastEventAt: now, DiscoveredVia: "hook"})
	}); err != nil {
		r.t.Fatal(err)
	}
	return p
}

// device adds a paired phone on the given route with an alert registration and a push key.
func (r *rig) device(id string, route contract.AlertRoute, scopes ...contract.Scope) {
	r.t.Helper()
	if len(scopes) == 0 {
		scopes = []contract.Scope{contract.ScopeObserve, contract.ScopeApprove}
	}
	sj, _ := json.Marshal(scopes)
	key := bytes.Repeat([]byte{byte(len(r.devices) + 1)}, notify.PushKeyBytes)
	ref := "push-key:" + id
	_ = r.sec.Put(ref, key)
	r.keys[id] = key
	now := r.now.UnixMilli()
	tok := strings.Repeat(string(rune('a'+len(r.devices))), 64)
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		if err := store.Devices.Insert(ctx, tx, store.Device{ID: id, Name: "iPhone", Platform: "ios", ScopesJSON: string(sj), PushKeyRef: ref, PairedAt: now}); err != nil {
			return err
		}
		_, err := store.APNsRegistrations.Register(ctx, tx, store.APNsRegistration{ID: "reg-" + id, DeviceID: id, Kind: "alert", Token: tok, Environment: contract.PushEnvironmentSandbox, Topic: r.topic}, now)
		return err
	}); err != nil {
		r.t.Fatal(err)
	}
	r.routes[id] = route
	r.devices = append(r.devices, id)
}

func (r *rig) pending(id string) {
	r.t.Helper()
	now := r.now.UnixMilli()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		return store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: id, SessionID: "S1", ToolName: "Bash", InputSummary: `{}`, InputHash: "h", State: contract.PermissionStatePending, HoldSeconds: 60, RequestedAt: now, ExpiresAt: now + 60000})
	}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) info(id string) arbiter.RequestInfo {
	return arbiter.RequestInfo{ID: id, SessionID: "S1", ProjectID: "PROJ1", Tool: "Bash", Summary: "npm install zod", ExpiresAt: r.now.Add(60 * time.Second)}
}

func (r *rig) wait() { r.svc.Wait() }

func (r *rig) notifRows() []store.Notification {
	rows, err := store.Notifications.Recent(bg, r.st.Read(), 100)
	if err != nil {
		r.t.Fatal(err)
	}
	return rows
}

type wirePayload struct {
	Aps struct {
		Alert             struct{ Title, Body string }
		MutableContent    int    `json:"mutable-content"`
		Category          string `json:"category"`
		ThreadID          string `json:"thread-id"`
		InterruptionLevel string `json:"interruption-level"`
		Badge             int    `json:"badge"`
	} `json:"aps"`
	Vector contract.PushEnvelope `json:"vector"`
}

func (r *rig) open(rec fakeapns.Received, device string) (wirePayload, contract.PushPlaintext) {
	r.t.Helper()
	var w wirePayload
	if err := json.Unmarshal(rec.Body, &w); err != nil {
		r.t.Fatal(err)
	}
	p, err := notify.Open(r.keys[device], device, w.Vector)
	if err != nil {
		r.t.Fatalf("cannot decrypt for %s: %v", device, err)
	}
	return w, p
}

func TestPermissionAlertOnTheWire(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.caps.OnCapabilities("D1", contract.Capabilities{TimeSensitiveAllowed: true, NotificationsAuthorized: true, APNSRegistered: true})
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	got := r.fake.Accepted()
	if len(got) != 1 {
		t.Fatalf("%+v", r.fake.Received())
	}
	rec := got[0]
	h := rec.Headers
	if h.Get("apns-push-type") != "alert" || h.Get("apns-topic") != "dev.example.vector" || h.Get("apns-priority") != "10" || h.Get("apns-collapse-id") != "perm-R1" ||
		h.Get("apns-expiration") != itoa(r.now.Add(60*time.Second).Unix()) {
		t.Fatalf("%v", h)
	}
	w, p := r.open(rec, "D1")
	if w.Aps.Alert.Title != "Vector" || w.Aps.Alert.Body != "New update" || w.Aps.MutableContent != 1 || w.Aps.Category != "PERMISSION" || w.Aps.ThreadID != "S1" ||
		w.Aps.InterruptionLevel != "time-sensitive" || w.Aps.Badge != 1 {
		t.Fatalf("%+v", w.Aps)
	}
	if p.K != "permission_needed" || p.T != "Permission needed · MIL" || p.B != "Bash: npm install zod" || p.U == nil || *p.U != "vector://permissions/R1" || p.Rid == nil || *p.Rid != "R1" ||
		p.Counts.Awaiting != 1 || p.Counts.Working != 1 {
		t.Fatalf("%+v", p)
	}
	// §11.3: nothing but the placeholder is plaintext on the wire
	for _, leak := range []string{"Bash", "npm", "zod", "MIL", "Permission", "R1", "permissions/"} {
		if strings.Contains(string(rec.Body), leak) && leak != "R1" {
			t.Errorf("plaintext %q on the wire: %s", leak, rec.Body)
		}
	}
	// the ciphertext is bound to its device
	if _, err := notify.Open(r.keys["D1"], "D2", w.Vector); err == nil {
		t.Fatal("a payload must not decrypt for another device id")
	}
	if _, err := notify.Open(bytes.Repeat([]byte{9}, 32), "D1", w.Vector); err == nil {
		t.Fatal("wrong key")
	}
	rows := r.notifRows()
	if len(rows) != 1 || rows[0].DeliveredCount != 1 || rows[0].LastAPNsStatus == nil || *rows[0].LastAPNsStatus != 200 || rows[0].SuppressedReason != nil {
		t.Fatalf("%+v", rows)
	}
}

func itoa(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestFreeTeamLevelsAndNoTimeSensitive(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.caps.OnCapabilities("D1", contract.Capabilities{TimeSensitiveAllowed: false})
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	w, _ := r.open(r.fake.Accepted()[0], "D1")
	if w.Aps.InterruptionLevel != "active" {
		t.Fatalf("without the capability alerts are .active: %s", w.Aps.InterruptionLevel)
	}
}

func TestDedupe(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.pending("R1")
	for i := 0; i < 5; i++ {
		r.svc.Requested(bg, r.info("R1"))
	}
	r.wait()
	if n := len(r.fake.Accepted()); n != 1 {
		t.Fatalf("%d pushes for one request", n)
	}
	if len(r.notifRows()) != 1 {
		t.Fatal("rows")
	}
}

func TestOnlyApnsRouteDevicesAreSent(t *testing.T) {
	r := newRig(t, false)
	r.device("DF", contract.AlertRouteForeground)
	r.device("DN", contract.AlertRouteNone)
	r.device("DA", contract.AlertRouteAPNS)
	r.device("DO", contract.AlertRouteAPNS, contract.ScopeObserve) // no approve scope
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	got := r.fake.Accepted()
	if len(got) != 1 {
		t.Fatalf("%d", len(got))
	}
	if _, p := r.open(got[0], "DA"); p.K != "permission_needed" {
		t.Fatal("wrong device")
	}
	// a non-permission alert reaches the observe-only apns device too
	r.svc.Observe(contract.EventEnvelope{ID: "E1", Type: "turn.failed", SessionID: ptr("S1"), ProjectID: ptr("PROJ1"), Data: json.RawMessage(`{"error_type":"rate_limit"}`)})
	r.wait()
	if n := len(r.fake.Accepted()); n != 3 {
		t.Fatalf("%d", n)
	}
}

func ptr[T any](v T) *T { return &v }

func TestFreeTeamSendsNothingRemotely(t *testing.T) {
	r := newRig(t, true)
	r.device("D1", contract.AlertRouteForeground)
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.svc.CheckFailed(bg, checks.Definition{ProjectName: "MIL", Name: "test"}, store.CheckRun{ID: "RUN1", ProjectID: "PROJ1", Trigger: contract.CheckTriggerPhone, State: contract.CheckStateFailed})
	r.wait()
	if len(r.fake.Received()) != 0 {
		t.Fatal("nothing may leave the Mac without APNs")
	}
	if len(r.notifRows()) != 2 {
		t.Fatal("the decision is still recorded (dedupe) on the free team")
	}
	rt := notify.Router{Caps: r.caps, Store: r.st, Streams: func(id string) int { return map[string]int{"D1": 1}[id] }}
	if rt.Route("D1") != contract.AlertRouteForeground || rt.Route("D2") != contract.AlertRouteNone {
		t.Fatal("without an APNs client the route is foreground or none")
	}
}

func TestRouteDerivation(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	rt := notify.Router{Caps: r.caps, Store: r.st, APNs: r.client, Streams: func(string) int { return 0 }}
	if rt.Route("D1") != contract.AlertRouteNone {
		t.Fatal("no capabilities reported yet")
	}
	r.caps.OnCapabilities("D1", contract.Capabilities{APNSRegistered: true, NotificationsAuthorized: false})
	if rt.Route("D1") != contract.AlertRouteNone {
		t.Fatal("notifications not authorised")
	}
	r.caps.OnCapabilities("D1", contract.Capabilities{APNSRegistered: true, NotificationsAuthorized: true})
	if rt.Route("D1") != contract.AlertRouteAPNS {
		t.Fatal("apns")
	}
	r.caps.Forget("D1")
	rt.Streams = func(string) int { return 1 }
	if rt.Route("D1") != contract.AlertRouteForeground {
		t.Fatal("foreground")
	}
	r.caps.OnCapabilities("D1", contract.Capabilities{APNSRegistered: true, NotificationsAuthorized: true})
	// APNs reported unhealthy (key rejected) takes the route away
	r.fake.Reply(fakeapns.Reply{Status: 403, Reason: "InvalidProviderToken"})
	_, _ = r.client.Send(bg, apns.Request{Env: contract.PushEnvironmentSandbox, Token: strings.Repeat("a", 64), Topic: "t", PushType: "alert", Priority: 5, Payload: []byte(`{"aps":{}}`)})
	if rt.Route("D1") != contract.AlertRouteForeground {
		t.Fatalf("a rejected key must end route apns: %s", rt.Route("D1"))
	}
}

func TestSuppression(t *testing.T) {
	type tc struct {
		name   string
		setup  func(r *rig)
		fire   func(r *rig)
		reason string
	}
	turn := func(ms int64) func(r *rig) {
		return func(r *rig) {
			r.svc.Observe(contract.EventEnvelope{ID: "T" + itoa(ms), Type: "turn.completed", SessionID: ptr("S1"), ProjectID: ptr("PROJ1"), Data: json.RawMessage(`{"duration_ms":` + itoa(ms) + `}`)})
		}
	}
	quiet := func(r *rig) {
		q := "13:00-15:00"
		r.set.set(func(n *contract.NotificationSettings) { n.QuietHours = &q })
	}
	cases := []tc{
		{"turn below threshold", nil, turn(60_000), "disabled"},
		{"turn at the desk", func(r *rig) { r.pres.active = true }, turn(200_000), "presence"},
		{"turn in quiet hours", quiet, turn(200_000), "quiet_hours"},
		{"kind disabled", func(r *rig) { r.set.set(func(n *contract.NotificationSettings) { n.Kinds["turn_failed"] = false }) }, func(r *rig) {
			r.svc.Observe(contract.EventEnvelope{ID: "F1", Type: "turn.failed", SessionID: ptr("S1"), Data: json.RawMessage(`{"error_type":"x"}`)})
		}, "disabled"},
		{"turn failed in quiet hours", quiet, func(r *rig) {
			r.svc.Observe(contract.EventEnvelope{ID: "F1", Type: "turn.failed", SessionID: ptr("S1"), Data: json.RawMessage(`{"error_type":"x"}`)})
		}, "quiet_hours"},
		{"check failed in quiet hours", quiet, func(r *rig) {
			r.svc.CheckFailed(bg, checks.Definition{ProjectName: "MIL", Name: "t"}, store.CheckRun{ID: "C1", ProjectID: "PROJ1", Trigger: contract.CheckTriggerPhone, State: contract.CheckStateTimedOut})
		}, "quiet_hours"},
		{"session lost in quiet hours", quiet, func(r *rig) {
			r.svc.Observe(contract.EventEnvelope{ID: "L1", Type: "session.process_lost", SessionID: ptr("S1"), Data: json.RawMessage(`{"last_status":"working"}`)})
		}, "quiet_hours"},
		{"permission in quiet hours when the owner disallows it", func(r *rig) {
			quiet(r)
			r.set.set(func(n *contract.NotificationSettings) { n.QuietHoursAllowPermissions = false })
		}, func(r *rig) { r.pending("R1"); r.svc.Requested(bg, r.info("R1")) }, "quiet_hours"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t, false)
			r.device("D1", contract.AlertRouteAPNS)
			if c.setup != nil {
				c.setup(r)
			}
			c.fire(r)
			r.wait()
			rows := r.notifRows()
			if len(rows) != 1 || rows[0].SuppressedReason == nil || *rows[0].SuppressedReason != c.reason {
				t.Fatalf("%+v", rows)
			}
			if len(r.fake.Received()) != 0 {
				t.Fatal("a suppressed notification was sent")
			}
		})
	}
}

func TestPermissionsAreNotSuppressedByQuietHoursByDefault(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	q := "13:00-15:00"
	r.set.set(func(n *contract.NotificationSettings) { n.QuietHours = &q })
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	if len(r.fake.Accepted()) != 1 {
		t.Fatal("permission_needed bypasses quiet hours (§13.2)")
	}
	// the window wraps midnight
	r2 := newRig(t, false)
	r2.device("D1", contract.AlertRouteAPNS)
	wrap := "22:00-07:00"
	r2.set.set(func(n *contract.NotificationSettings) { n.QuietHours = &wrap })
	r2.now = time.Date(2026, 10, 6, 23, 30, 0, 0, time.UTC)
	r2.svc.Observe(contract.EventEnvelope{ID: "F", Type: "turn.failed", SessionID: ptr("S1"), Data: json.RawMessage(`{"error_type":"x"}`)})
	r2.wait()
	if rows := r2.notifRows(); len(rows) != 1 || rows[0].SuppressedReason == nil {
		t.Fatal("23:30 is inside 22:00-07:00")
	}
	r2.now = time.Date(2026, 10, 7, 7, 0, 0, 0, time.UTC)
	r2.svc.Observe(contract.EventEnvelope{ID: "F2", Type: "turn.failed", SessionID: ptr("S1"), Data: json.RawMessage(`{"error_type":"x"}`)})
	r2.wait()
	if len(r2.fake.Accepted()) != 1 {
		t.Fatal("07:00 is outside the window")
	}
}

func TestTurnCompletedDeliveredWhenAwayAndLongEnough(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.svc.Observe(contract.EventEnvelope{ID: "T1", Type: "turn.completed", SessionID: ptr("S1"), ProjectID: ptr("PROJ1"), Data: json.RawMessage(`{"duration_ms":180000,"message_preview":"SECRET TEXT FROM CLAUDE"}`)})
	r.wait()
	got := r.fake.Accepted()
	if len(got) != 1 {
		t.Fatal("not delivered")
	}
	_, p := r.open(got[0], "D1")
	if strings.Contains(p.B, "SECRET") || strings.Contains(string(got[0].Body), "SECRET") || p.T != "Turn completed · MIL" || got[0].Headers.Get("apns-collapse-id") != "" {
		t.Fatalf("a message preview never leaves the Mac: %+v", p)
	}
}

func TestDaemonCrashRateLimitAndSessionLost(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	crash := func(id string) {
		r.svc.Observe(contract.EventEnvelope{ID: id, Type: "daemon.crash_recovered", Data: json.RawMessage(`{}`)})
		r.wait()
	}
	crash("X1")
	crash("X2")
	if len(r.fake.Accepted()) != 1 {
		t.Fatal("daemon_crash is limited to 1 per hour")
	}
	if got := r.fake.Accepted()[0].Headers.Get("apns-collapse-id"); got != "crash" {
		t.Fatal(got)
	}
	r.now = r.now.Add(61 * time.Minute)
	crash("X3")
	if len(r.fake.Accepted()) != 2 {
		t.Fatal("allowed again after an hour")
	}
	// session lost: only for a session that was working or awaiting
	for i, st := range []string{"idle", "ended", "needs_input"} {
		r.svc.Observe(contract.EventEnvelope{ID: "L" + itoa(int64(i)), Type: "session.process_lost", SessionID: ptr("S1"), Data: json.RawMessage(`{"last_status":"` + st + `"}`)})
	}
	r.wait()
	if len(r.fake.Accepted()) != 2 {
		t.Fatal("session_lost fires only when the session was working or awaiting_permission")
	}
	r.svc.Observe(contract.EventEnvelope{ID: "L9", Type: "session.process_lost", SessionID: ptr("S1"), Data: json.RawMessage(`{"last_status":"awaiting_permission"}`)})
	r.wait()
	acc := r.fake.Accepted()
	if len(acc) != 3 || acc[2].Headers.Get("apns-collapse-id") != "lost-S1" {
		t.Fatal("session_lost uses collapse id lost-<session>")
	}
}

func TestCheckFailureRouting(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	def := checks.Definition{ID: "MIL/test", ProjectName: "MIL", Name: "test"}
	run := func(id string, trig contract.CheckTrigger, st contract.CheckState) {
		r.svc.CheckFailed(bg, def, store.CheckRun{ID: id, ProjectID: "PROJ1", Trigger: trig, State: st})
	}
	run("a", contract.CheckTriggerObservedClaude, contract.CheckStateFailed)
	run("b", contract.CheckTriggerPhone, contract.CheckStatePassed)
	run("c", contract.CheckTriggerPhone, contract.CheckStateCancelled)
	run("d", contract.CheckTriggerPhone, contract.CheckStateObserved)
	r.wait()
	if len(r.fake.Received()) != 0 || len(r.notifRows()) != 0 {
		t.Fatal("only a real failed/timed_out run notifies")
	}
	run("e", contract.CheckTriggerPhone, contract.CheckStateFailed)
	run("e", contract.CheckTriggerPhone, contract.CheckStateFailed) // the same run delivered twice
	run("f", contract.CheckTriggerSchedule, contract.CheckStateTimedOut)
	r.wait()
	acc := r.fake.Accepted()
	if len(acc) != 2 {
		t.Fatalf("%d", len(acc))
	}
	var titles []string
	for _, a := range acc {
		w, p := r.open(a, "D1")
		if w.Aps.Category != "CHECK" || p.K != "check_failed" || a.Headers.Get("apns-collapse-id") != "" {
			t.Fatalf("%+v %+v", w.Aps, p)
		}
		titles = append(titles, p.T+"|"+p.B)
	}
	joined := strings.Join(titles, ",")
	if !strings.Contains(joined, "Check failed · MIL|test failed") || !strings.Contains(joined, "Check timed out · MIL|test timed out") {
		t.Fatal(joined)
	}
}

func TestResolvedReplacesTheOriginalOnlyIfItWasDelivered(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.pending("R1")
	reason := contract.ReleaseReasonTimeout
	r.svc.Resolved(bg, "R1", contract.PermissionStateReleased, &reason) // nothing was ever sent for R1
	r.wait()
	if len(r.fake.Received()) != 0 {
		t.Fatal("a resolution for an alert that never went out must not be sent")
	}
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	r.svc.Resolved(bg, "R1", contract.PermissionStateReleased, &reason)
	r.svc.Resolved(bg, "R1", contract.PermissionStateReleased, &reason)
	r.wait()
	acc := r.fake.Accepted()
	if len(acc) != 2 {
		t.Fatalf("%d", len(acc))
	}
	res := acc[1]
	if res.Headers.Get("apns-collapse-id") != "perm-R1" || res.Headers.Get("apns-priority") != "5" {
		t.Fatalf("%v", res.Headers)
	}
	w, p := r.open(res, "D1")
	if w.Aps.InterruptionLevel != "passive" || p.K != "permission_resolved" || p.B != "Timed out — answer in Claude app" {
		t.Fatalf("%+v %+v", w.Aps, p)
	}
}

func TestLockScreenRedaction(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.set.set(func(n *contract.NotificationSettings) { n.LockScreenRedact = true })
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	_, p := r.open(r.fake.Accepted()[0], "D1")
	if p.B != "MIL" || p.T != "Permission needed" || strings.Contains(p.B, "npm") {
		t.Fatalf("with redaction the body is only the project label: %+v", p)
	}
}

func TestBadgeCountsPendingAndNeedsInput(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.pending("R1")
	r.pending("R2")
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO sessions(id,claude_session_id,status,started_at,last_event_at,discovered_via) VALUES('S2','c2','needs_input',1,1,'hook'),('S3','c3','needs_input',1,1,'hook')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	w, _ := r.open(r.fake.Accepted()[0], "D1")
	if w.Aps.Badge != 4 {
		t.Fatalf("badge %d", w.Aps.Badge)
	}
}

func TestPayloadTooLargeIsResentReduced(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.fake.Reply(fakeapns.Reply{Status: 413, Reason: "PayloadTooLarge"})
	r.pending("R1")
	in := r.info("R1")
	in.Summary = strings.Repeat("x", 500)
	r.svc.Requested(bg, in)
	r.wait()
	all := r.fake.Received()
	if len(all) != 2 || all[1].Rejected != "" {
		t.Fatalf("%d", len(all))
	}
	_, p := r.open(all[1], "D1")
	if len(p.B) > 60 {
		t.Fatalf("the resend must carry a reduced body: %d", len(p.B))
	}
	if rows := r.notifRows(); rows[0].DeliveredCount != 1 {
		t.Fatal("recorded as delivered")
	}
}

func TestDeadTokenInvalidatesTheRegistration(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.fake.Reply(fakeapns.Reply{Status: 410, Reason: "Unregistered"})
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	regs, _ := store.APNsRegistrations.Active(bg, r.st.Read(), "D1", "alert")
	if len(regs) != 0 {
		t.Fatal("the registration must be invalidated")
	}
	if r.pub.count("push.registration_invalidated") != 1 {
		t.Fatal("the app must be told")
	}
	if rows := r.notifRows(); rows[0].FailedCount != 1 || rows[0].LastAPNsStatus == nil || *rows[0].LastAPNsStatus != 410 {
		t.Fatalf("%+v", rows[0])
	}
}

func TestDeliveryFailuresAreRecordedNotFatal(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	r.fake.Reply(fakeapns.Reply{Status: 403, Reason: "InvalidProviderToken"})
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	if rows := r.notifRows(); rows[0].FailedCount != 1 || rows[0].DeliveredCount != 0 {
		t.Fatalf("%+v", rows[0])
	}
	// no push key
	r2 := newRig(t, false)
	r2.device("D1", contract.AlertRouteAPNS)
	_ = r2.sec.Delete("push-key:D1")
	r2.pending("R1")
	r2.svc.Requested(bg, r2.info("R1"))
	r2.wait()
	if len(r2.fake.Received()) != 0 || r2.notifRows()[0].FailedCount != 1 {
		t.Fatal("a device without its push key gets nothing, and the failure is recorded")
	}
}

func TestRevokedDeviceReceivesNothing(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		return store.Devices.Revoke(ctx, tx, "D1", "lost", r.now.UnixMilli())
	}); err != nil {
		t.Fatal(err)
	}
	r.pending("R1")
	r.svc.Requested(bg, r.info("R1"))
	r.wait()
	if len(r.fake.Received()) != 0 {
		t.Fatal("a revoked device must receive no further pushes")
	}
}

// Nobody can ask the service to send arbitrary text: the only exported ways in are the typed seams.
func TestNoGenericSendSurface(t *testing.T) {
	allowed := map[string]bool{"Requested": true, "Resolved": true, "CheckFailed": true, "Observe": true, "Wait": true}
	typ := reflect.TypeOf(&notify.Service{})
	for i := 0; i < typ.NumMethod(); i++ {
		if !allowed[typ.Method(i).Name] {
			t.Errorf("unexpected exported method %s", typ.Method(i).Name)
		}
	}
	for _, f := range []string{"Send", "Notify", "Push", "Deliver", "Emit"} {
		if _, ok := typ.MethodByName(f); ok {
			t.Errorf("%s must not exist", f)
		}
	}
}

func TestObserveIgnoresOtherEvents(t *testing.T) {
	r := newRig(t, false)
	r.device("D1", contract.AlertRouteAPNS)
	for _, ty := range []string{"tool.started", "permission.requested", "check.finished", "session.started", "git.changed", "device.revoked"} {
		r.svc.Observe(contract.EventEnvelope{ID: "E" + ty, Type: ty, SessionID: ptr("S1"), Data: json.RawMessage(`{}`)})
	}
	r.wait()
	if len(r.notifRows()) != 0 || len(r.fake.Received()) != 0 {
		t.Fatal("only the §13.2 event types may notify")
	}
}

func TestQuietHoursParsing(t *testing.T) {
	for _, bad := range []string{"", "nope", "25:00-07:00", "10:00", "10:00-10:00", "1:00-2:00", "aa:bb-cc:dd"} {
		b := bad
		if _, ok := notify.ParseQuietHours(&b); ok {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, ok := notify.ParseQuietHours(nil); ok {
		t.Fatal("nil")
	}
	s := "00:30-07:30"
	q, ok := notify.ParseQuietHours(&s)
	if !ok || !q.Contains(time.Date(2026, 1, 1, 0, 30, 0, 0, time.UTC)) || q.Contains(time.Date(2026, 1, 1, 7, 30, 0, 0, time.UTC)) || q.Contains(time.Date(2026, 1, 1, 0, 29, 0, 0, time.UTC)) {
		t.Fatal("window edges")
	}
}
