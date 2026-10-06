package liveactivity_test

import (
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
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/liveactivity"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
	"github.com/samiol29/vector/test/fakeapns"
)

var bg = context.Background()

type txT = *sql.Tx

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

type routes map[string]contract.AlertRoute

func (r routes) Route(id string) contract.AlertRoute { return r[id] }

type keysrc struct{ k apns.Key }

func (k keysrc) Key(contract.PushEnvironment) (apns.Key, bool) { return k.k, true }

type rig struct {
	t      *testing.T
	st     *store.Store
	fake   *fakeapns.Server
	svc    *liveactivity.Service
	clk    *clock
	routes routes
	mode   contract.LabelMode
	cfg    liveactivity.Config
	client *apns.Client
}

func newRig(t *testing.T) *rig {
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
	clk := &clock{t: time.Date(2026, 10, 6, 14, 0, 0, 0, time.UTC)}
	f.Now = clk.Now
	client := apns.New(apns.Config{Keys: keysrc{apns.Key{ID: "KEYID12345", TeamID: "TEAMID1234", Private: priv}}, HTTP: f.Client(), Now: clk.Now, URL: func(contract.PushEnvironment) string { return f.URL },
		Sleep: func(context.Context, time.Duration) error { return nil }})
	r := &rig{t: t, st: st, fake: f, clk: clk, routes: routes{}, mode: contract.LabelModeName, client: client}
	r.cfg = liveactivity.Config{Store: st, Sender: client, Routes: r.routes, Topic: "dev.example.vector", MacName: "MacBook", Now: clk.Now,
		Privacy: func() contract.LabelMode { return r.mode }, Alias: func(id string) string { return map[string]string{"P1": "Project A"}[id] }}
	r.svc = liveactivity.New(r.cfg)
	r.seed()
	return r
}

func (r *rig) seed() {
	now := r.clk.Now().UnixMilli()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		for _, p := range []store.Project{{ID: "P1", Name: "MIL", Path: "/p1"}, {ID: "P2", Name: "Secret Client Project", Path: "/p2"}} {
			p.ApprovalPolicy, p.CreatedAt, p.UpdatedAt = contract.ApprovalPolicyRemoteAllowed, now, now
			if _, err := store.Projects.Upsert(ctx, tx, p); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) session(id, project string, st contract.SessionStatus, age time.Duration) {
	r.t.Helper()
	at := r.clk.Now().Add(-age).UnixMilli()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		pid := project
		return store.Sessions.Insert(ctx, tx, store.Session{ID: id, ClaudeSessionID: "c" + id, ProjectID: &pid, Status: st, StartedAt: at, LastEventAt: at, DiscoveredVia: "hook"})
	}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) setStatus(id string, st contract.SessionStatus) {
	r.t.Helper()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE sessions SET status=?, last_event_at=? WHERE id=?`, string(st), r.clk.Now().UnixMilli(), id)
		return err
	}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) pending(id string) {
	r.t.Helper()
	now := r.clk.Now().UnixMilli()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		return store.PermissionRequests.Insert(ctx, tx, store.PermissionRequest{ID: id, SessionID: "S1", ToolName: "Bash", InputSummary: `{}`, InputHash: "h", State: contract.PermissionStatePending, HoldSeconds: 60, RequestedAt: now, ExpiresAt: now + 60000})
	}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *rig) clearPending() {
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE permission_requests SET state='released', release_reason='timeout', resolved_at=1`)
		return err
	}); err != nil {
		r.t.Fatal(err)
	}
}

// device pairs a phone on route apns that can start and update remote activities.
func (r *rig) device(id string, mod ...func(*contract.Capabilities)) {
	r.t.Helper()
	now := r.clk.Now().UnixMilli()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		if err := store.Devices.Insert(ctx, tx, store.Device{ID: id, Name: "iPhone", Platform: "ios", ScopesJSON: `["observe","approve"]`, PushKeyRef: "k", PairedAt: now}); err != nil {
			return err
		}
		_, err := store.APNsRegistrations.Register(ctx, tx, store.APNsRegistration{ID: "pts-" + id, DeviceID: id, Kind: "la_push_to_start", Token: strings.Repeat("ab", 20), Environment: contract.PushEnvironmentSandbox, Topic: "dev.example.vector.push-type.liveactivity"}, now)
		return err
	}); err != nil {
		r.t.Fatal(err)
	}
	c := contract.Capabilities{ActivitiesEnabled: true, RemoteActivityAvailable: true, FrequentPushesEnabled: true, NotificationsAuthorized: true, APNSRegistered: true}
	for _, m := range mod {
		m(&c)
	}
	r.routes[id] = contract.AlertRouteAPNS
	r.svc.OnCapabilities(id, c)
}

// postToken is the app reporting the activity's update token after a push-to-start.
func (r *rig) postToken(device string) store.LiveActivity {
	r.t.Helper()
	a, err := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), device)
	if err != nil {
		r.t.Fatalf("no activity: %v", err)
	}
	id := a.ID
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := store.APNsRegistrations.Register(ctx, tx, store.APNsRegistration{ID: "upd-" + id, DeviceID: device, Kind: "la_update", Token: strings.Repeat("cd", 20), Environment: contract.PushEnvironmentSandbox,
			Topic: "x", LiveActivityID: &id}, r.clk.Now().UnixMilli())
		return err
	}); err != nil {
		r.t.Fatal(err)
	}
	return a
}

func (r *rig) refresh() {
	r.t.Helper()
	if err := r.svc.Refresh(bg); err != nil {
		r.t.Fatal(err)
	}
	r.svc.Process(bg)
}

func (r *rig) pushes() []fakeapns.Received { return r.fake.Accepted() }

type apsDoc struct {
	Aps struct {
		Timestamp      int64                             `json:"timestamp"`
		Event          string                            `json:"event"`
		ContentState   contract.LiveActivityContentState `json:"content-state"`
		AttributesType string                            `json:"attributes-type"`
		Attributes     contract.LiveActivityAttributes   `json:"attributes"`
		Alert          map[string]string                 `json:"alert"`
		StaleDate      int64                             `json:"stale-date"`
		Dismissal      int64                             `json:"dismissal-date"`
		InputPushToken int                               `json:"input-push-token"`
	} `json:"aps"`
}

func doc(t *testing.T, rec fakeapns.Received) apsDoc {
	t.Helper()
	var d apsDoc
	if err := json.Unmarshal(rec.Body, &d); err != nil {
		t.Fatal(err)
	}
	return d
}

// ---------------------------------------------------------------- aggregate and content rules

func TestBuildAggregateAndRows(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusAwaitingPermission, time.Minute)
	r.session("S2", "P2", contract.SessionStatusWorking, 5*time.Minute)
	r.session("S3", "P1", contract.SessionStatusNeedsInput, 2*time.Minute)
	r.session("S4", "P1", contract.SessionStatusLost, 10*time.Minute)
	r.session("S5", "P1", contract.SessionStatusErrored, 3*time.Hour) // too old to count as failed
	r.session("S6", "P2", contract.SessionStatusIdle, time.Minute)
	r.session("S7", "P2", contract.SessionStatusStale, time.Minute)
	r.pending("R1")
	r.pending("R2")
	a, err := liveactivity.Build(bg, r.st.Read(), r.clk.Now(), contract.LabelModeName, nil)
	if err != nil {
		t.Fatal(err)
	}
	if a.Working != 2 || a.Awaiting != 2 || a.NeedsInput != 1 || a.Failed != 1 || !a.Live() {
		t.Fatalf("%+v", a)
	}
	if len(a.Rows) != 3 || a.Rows[0].Status != "awaiting" || a.Rows[1].Status != "needs_input" || a.Rows[2].Status != "failed" {
		t.Fatalf("most urgent first, at most 3: %+v", a.Rows)
	}
	if a.Rows[0].Label != "MIL" {
		t.Fatal(a.Rows[0])
	}
	empty := newRig(t)
	if e, _ := liveactivity.Build(bg, empty.st.Read(), empty.clk.Now(), contract.LabelModeName, nil); e.Live() || len(e.Rows) != 0 {
		t.Fatal("an idle Mac has no live aggregate")
	}
}

func TestLabelModes(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.session("S2", "P2", contract.SessionStatusWorking, 2*time.Minute)
	labels := func(m contract.LabelMode) []string {
		a, _ := liveactivity.Build(bg, r.st.Read(), r.clk.Now(), m, func(id string) string { return map[string]string{"P1": "Project A"}[id] })
		var out []string
		for _, row := range a.Rows {
			out = append(out, row.Label)
		}
		return out
	}
	if got := labels(contract.LabelModeName); strings.Join(got, "|") != "Secret Client Project|MIL" && strings.Join(got, "|") != "MIL|Secret Client Project" {
		t.Fatal(got)
	}
	if got := labels(contract.LabelModeAlias); strings.Join(got, "|") != "|Project A" && strings.Join(got, "|") != "Project A|" {
		t.Fatalf("alias mode shows only configured aliases: %v", got)
	}
	for _, l := range labels(contract.LabelModeNone) {
		if l != "" {
			t.Fatal("none shows status only")
		}
	}
	for _, l := range labels(contract.LabelMode("surprise")) {
		if l != "" {
			t.Fatal("an unknown mode must reveal nothing")
		}
	}
}

func TestLabelsAreSanitisedAndBounded(t *testing.T) {
	r := newRig(t)
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE projects SET name=? WHERE id='P1'`, "tok ghp_abcdefghijklmnopqrstuvwxyz0123456789\nnew "+strings.Repeat("日", 100))
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	a, _ := liveactivity.Build(bg, r.st.Read(), r.clk.Now(), contract.LabelModeName, nil)
	l := a.Rows[0].Label
	if strings.Contains(l, "ghp_abcdefghijklmnopqrstuvwxyz") || strings.Contains(l, "\n") || len([]rune(l)) > liveactivity.MaxLabelRunes {
		t.Fatalf("%q", l)
	}
}

// §11.3: "Live Activity content-state schema contains only the allowed fields; test fails if any string field outside
// label is added; payload ≤ 4 KB with maximum rows."
func TestContentStateSchemaIsClosed(t *testing.T) {
	allowedTop := map[string]reflect.Kind{"V": reflect.Int, "Working": reflect.Int, "Awaiting": reflect.Int, "NeedsInput": reflect.Int, "Failed": reflect.Int, "Rows": reflect.Slice, "UpdatedAt": reflect.Struct}
	ty := reflect.TypeOf(contract.LiveActivityContentState{})
	if ty.NumField() != len(allowedTop) {
		t.Fatalf("content state has %d fields", ty.NumField())
	}
	for i := 0; i < ty.NumField(); i++ {
		f := ty.Field(i)
		if k, ok := allowedTop[f.Name]; !ok || f.Type.Kind() != k {
			t.Errorf("unexpected content-state field %s %s", f.Name, f.Type)
		}
	}
	row := reflect.TypeOf(contract.LiveActivityRow{})
	strs := 0
	for i := 0; i < row.NumField(); i++ {
		f := row.Field(i)
		if f.Type.Kind() == reflect.String {
			strs++
			if f.Name != "Label" && f.Name != "Status" {
				t.Errorf("string field %s outside label/status", f.Name)
			}
		}
	}
	if row.NumField() != 3 || strs != 2 {
		t.Fatalf("a row is (label, status, since): %d fields", row.NumField())
	}
	attrs := reflect.TypeOf(contract.LiveActivityAttributes{})
	if attrs.NumField() != 2 {
		t.Fatal("attributes are the activity id and the Mac label only")
	}
}

func TestPayloadsFitAndCarryNothingElse(t *testing.T) {
	now := time.Date(2026, 10, 6, 14, 0, 0, 0, time.UTC)
	long := strings.Repeat("😀", liveactivity.MaxLabelRunes) // worst case: 4 bytes per rune
	a := liveactivity.Aggregate{Working: 9, Awaiting: 9, NeedsInput: 9, Failed: 9, Rows: []liveactivity.Row{
		{Label: long, Status: "awaiting", Since: now}, {Label: long, Status: "needs_input", Since: now}, {Label: long, Status: "failed", Since: now}}}
	for name, f := range map[string]func() ([]byte, error){
		"start": func() ([]byte, error) {
			return liveactivity.StartPayload("01JA9Z6Q0Y6S8M3K2B1V7T4XQH", "MacBook", a, now)
		},
		"update": func() ([]byte, error) { return liveactivity.UpdatePayload(a, now) },
		"end":    func() ([]byte, error) { return liveactivity.EndPayload(a, now) },
	} {
		b, err := f()
		if err != nil || len(b) > 4096 || len(b) > 2000 {
			t.Fatalf("%s: %d bytes %v", name, len(b), err)
		}
		var d map[string]map[string]json.RawMessage
		_ = json.Unmarshal(b, &d)
		allowed := map[string]bool{"timestamp": true, "event": true, "content-state": true, "stale-date": true, "dismissal-date": true, "attributes-type": true, "attributes": true, "alert": true, "input-push-token": true}
		for k := range d["aps"] {
			if !allowed[k] {
				t.Errorf("%s: unexpected aps key %s", name, k)
			}
		}
	}
	u, _ := liveactivity.UpdatePayload(a, now)
	for _, banned := range []string{"command", "path", "branch", "tool", "prompt", "message", "file"} {
		if strings.Contains(string(u), banned) {
			t.Errorf("%q in the content state", banned)
		}
	}
	b := a
	b.Rows = nil
	h1, h2 := liveactivity.Hash(a), liveactivity.Hash(a)
	if h1 != h2 || h1 == liveactivity.Hash(b) { // the hash is deterministic and sees the rows
		t.Fatal("hash")
	}
}

// ---------------------------------------------------------------- lifecycle

func TestStartRules(t *testing.T) {
	type tc struct {
		name  string
		setup func(r *rig)
		want  int
	}
	live := func(r *rig) { r.session("S1", "P1", contract.SessionStatusWorking, time.Minute) }
	cases := []tc{
		{"away, live session, token", func(r *rig) { live(r); r.device("D1"); r.svc.OnPresence(false) }, 1},
		{"owner at the Mac", func(r *rig) { live(r); r.device("D1") }, 0},
		{"nothing live", func(r *rig) {
			r.session("S1", "P1", contract.SessionStatusIdle, time.Minute)
			r.device("D1")
			r.svc.OnPresence(false)
		}, 0},
		{"only an ended session", func(r *rig) {
			r.session("S1", "P1", contract.SessionStatusEnded, time.Minute)
			r.device("D1")
			r.svc.OnPresence(false)
		}, 0},
		{"activities disabled", func(r *rig) {
			live(r)
			r.device("D1", func(c *contract.Capabilities) { c.ActivitiesEnabled = false })
			r.svc.OnPresence(false)
		}, 0},
		{"remote activities unavailable", func(r *rig) {
			live(r)
			r.device("D1", func(c *contract.Capabilities) { c.RemoteActivityAvailable = false })
			r.svc.OnPresence(false)
		}, 0},
		{"device not on route apns", func(r *rig) {
			live(r)
			r.device("D1")
			r.routes["D1"] = contract.AlertRouteForeground
			r.svc.OnPresence(false)
		}, 0},
		{"awaiting permission counts as live", func(r *rig) {
			r.session("S1", "P1", contract.SessionStatusAwaitingPermission, time.Minute)
			r.device("D1")
			r.svc.OnPresence(false)
		}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := newRig(t)
			c.setup(r)
			r.refresh()
			if n := len(r.pushes()); n != c.want {
				t.Fatalf("%d pushes, want %d", n, c.want)
			}
		})
	}
}

func TestStartPushShape(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.device("D1")
	r.svc.OnPresence(false)
	r.refresh()
	got := r.pushes()
	if len(got) != 1 {
		t.Fatal(len(got))
	}
	h := got[0].Headers
	if h.Get("apns-push-type") != "liveactivity" || h.Get("apns-topic") != "dev.example.vector.push-type.liveactivity" || h.Get("apns-priority") != "10" {
		t.Fatalf("%v", h)
	}
	d := doc(t, got[0])
	a, err := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), "D1")
	if err != nil {
		t.Fatal(err)
	}
	if d.Aps.Event != "start" || d.Aps.AttributesType != "VectorAttributes" || d.Aps.Attributes.VectorActivityID != a.ID || d.Aps.Attributes.MacName != "MacBook" || d.Aps.InputPushToken != 1 ||
		d.Aps.Alert["title"] != "Vector" || d.Aps.StaleDate != r.clk.Now().Add(6*time.Minute).Unix() || d.Aps.ContentState.Working != 1 || len(d.Aps.ContentState.Rows) != 1 || d.Aps.ContentState.V != 1 {
		t.Fatalf("%+v", d.Aps)
	}
	if a.State != "starting" || a.StartedVia != contract.StartedViaPushToStart || time.UnixMilli(a.RotateAt).Sub(r.clk.Now()) != 7*time.Hour+45*time.Minute {
		t.Fatalf("%+v", a)
	}
	// another pass changes nothing: one activity per device, no second start
	r.svc.Process(bg)
	if len(r.pushes()) != 1 {
		t.Fatal("a second activity was started")
	}
}

func TestFreeTeamNeverSends(t *testing.T) {
	r := newRig(t)
	c := r.cfg
	c.Sender = nil
	r.svc = liveactivity.New(c)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.device("D1")
	r.svc.OnCapabilities("D1", contract.Capabilities{ActivitiesEnabled: true, RemoteActivityAvailable: true})
	r.svc.OnPresence(false)
	r.refresh()
	if len(r.fake.Received()) != 0 {
		t.Fatal("the free team has no remote Live Activity")
	}
}

func TestUpdatesAreCoalescedAndPrioritised(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.session("S2", "P2", contract.SessionStatusIdle, time.Minute)
	r.device("D1")
	r.svc.OnPresence(false)
	r.refresh()
	r.postToken("D1")
	n := func() int { return len(r.pushes()) }
	r.refresh()
	r.refresh()
	if n() != 1 {
		t.Fatalf("unchanged state is not re-sent: %d", n())
	}
	r.clk.add(10 * time.Second)
	r.setStatus("S2", contract.SessionStatusWorking)
	r.refresh()
	if n() != 1 {
		t.Fatal("at most one update per 30 s")
	}
	r.clk.add(21 * time.Second)
	r.svc.Process(bg) // the newest state goes out once the interval has passed
	if n() != 2 {
		t.Fatalf("%d", n())
	}
	u := r.pushes()[1]
	d := doc(t, u)
	if d.Aps.Event != "update" || u.Headers.Get("apns-priority") != "5" || d.Aps.ContentState.Working != 2 || d.Aps.StaleDate != r.clk.Now().Add(6*time.Minute).Unix() {
		t.Fatalf("a working-count change is a priority-5 update: %v %+v", u.Headers, d.Aps)
	}
	if u.Headers.Get("apns-topic") != "dev.example.vector.push-type.liveactivity" || u.Headers.Get("apns-push-type") != "liveactivity" {
		t.Fatal("update headers")
	}
	// awaiting 0 → 1 is the high-priority case, and so is 1 → 0
	r.clk.add(31 * time.Second)
	r.pending("R1")
	r.refresh()
	if p := r.pushes()[2].Headers.Get("apns-priority"); n() != 3 || p != "10" {
		t.Fatalf("awaiting 0→1: n=%d prio=%s", n(), p)
	}
	r.clk.add(31 * time.Second)
	r.clearPending()
	r.refresh()
	if p := r.pushes()[3].Headers.Get("apns-priority"); n() != 4 || p != "10" {
		t.Fatalf("awaiting 1→0: n=%d prio=%s", n(), p)
	}
	// heartbeat: an unchanged state is re-sent every 5 minutes at priority 5
	r.clk.add(4 * time.Minute)
	r.svc.Process(bg)
	if n() != 4 {
		t.Fatal("too early for the heartbeat")
	}
	r.clk.add(61 * time.Second)
	r.svc.Process(bg)
	if p := r.pushes()[4].Headers.Get("apns-priority"); n() != 5 || p != "5" {
		t.Fatalf("heartbeat: n=%d prio=%s", n(), p)
	}
}

func TestLowPushBudgetStretchesTheInterval(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.session("S2", "P2", contract.SessionStatusIdle, time.Minute)
	r.device("D1", func(c *contract.Capabilities) { c.FrequentPushesEnabled = false })
	r.svc.OnPresence(false)
	r.refresh()
	r.postToken("D1")
	r.clk.add(31 * time.Second)
	r.setStatus("S2", contract.SessionStatusWorking)
	r.refresh()
	if len(r.pushes()) != 1 {
		t.Fatal("frequent_pushes_enabled=false: 120 s between updates")
	}
	r.clk.add(90 * time.Second)
	r.svc.Process(bg)
	if len(r.pushes()) != 2 {
		t.Fatal("sent after 120 s")
	}
}

func TestThrottlingDoublesTheIntervalAndResets(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.session("S2", "P2", contract.SessionStatusIdle, time.Minute)
	r.device("D1")
	r.svc.OnPresence(false)
	r.refresh()
	r.postToken("D1")
	r.clk.add(31 * time.Second)
	r.setStatus("S2", contract.SessionStatusWorking)
	r.fake.Reply(fakeapns.Reply{Status: 429, Reason: "TooManyRequests"})
	r.refresh() // throttled: interval 30 → 60 s
	before := len(r.fake.Received())
	r.clk.add(31 * time.Second)
	r.svc.Process(bg)
	if len(r.fake.Received()) != before {
		t.Fatal("after a 429 the interval doubles")
	}
	r.clk.add(30 * time.Second)
	r.svc.Process(bg)
	if len(r.fake.Received()) != before+1 {
		t.Fatal("sent after the doubled interval")
	}
	// the token itself also backs off (apns client): that is a transport-level limit, not asserted here
}

func TestEndConditions(t *testing.T) {
	setup := func() *rig {
		r := newRig(t)
		r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
		r.device("D1")
		r.svc.OnPresence(false)
		r.refresh()
		r.postToken("D1")
		return r
	}
	t.Run("all idle for 10 minutes", func(t *testing.T) {
		r := setup()
		r.setStatus("S1", contract.SessionStatusIdle)
		r.refresh()
		r.clk.add(9 * time.Minute)
		r.svc.Process(bg)
		if a, err := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), "D1"); err != nil || a.State == "ended" {
			t.Fatal("ended too early")
		}
		r.clk.add(61 * time.Second)
		r.svc.Process(bg)
		if _, err := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), "D1"); err == nil {
			t.Fatal("not ended")
		}
		end := r.pushes()[len(r.pushes())-1]
		d := doc(t, end)
		if d.Aps.Event != "end" || d.Aps.Dismissal != r.clk.Now().Add(15*time.Minute).Unix() || end.Headers.Get("apns-priority") != "5" {
			t.Fatalf("%+v %v", d.Aps, end.Headers)
		}
		last, _ := store.LiveActivities.LastEnded(bg, r.st.Read(), "D1")
		if last.EndReason == nil || *last.EndReason != "idle" {
			t.Fatal(last)
		}
	})
	t.Run("owner back at the Mac for 5 minutes", func(t *testing.T) {
		r := setup()
		r.svc.OnPresence(true)
		r.clk.add(4 * time.Minute)
		r.svc.Process(bg)
		if _, err := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), "D1"); err != nil {
			t.Fatal("ended before 5 minutes")
		}
		r.clk.add(61 * time.Second)
		r.svc.Process(bg)
		if _, err := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), "D1"); err == nil {
			t.Fatal("not ended")
		}
		if last, _ := store.LiveActivities.LastEnded(bg, r.st.Read(), "D1"); *last.EndReason != "presence" {
			t.Fatal(*last.EndReason)
		}
	})
	t.Run("rotation at 7h45 starts a fresh activity", func(t *testing.T) {
		r := setup()
		first, _ := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), "D1")
		r.clk.add(7*time.Hour + 45*time.Minute)
		r.svc.Process(bg)
		if last, _ := store.LiveActivities.LastEnded(bg, r.st.Read(), "D1"); last.ID != first.ID || *last.EndReason != "rotate" {
			t.Fatalf("%+v", last)
		}
		r.svc.Process(bg) // the next pass starts the replacement
		second, err := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), "D1")
		if err != nil || second.ID == first.ID || second.State != "starting" {
			t.Fatalf("%+v %v", second, err)
		}
		if d := doc(t, r.pushes()[len(r.pushes())-1]); d.Aps.Event != "start" {
			t.Fatal(d.Aps.Event)
		}
	})
}

func TestDismissedActivityIsNotRestartedInTheSameAwayEpisode(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.device("D1")
	r.svc.OnPresence(false)
	r.refresh()
	a := r.postToken("D1")
	// the owner swipes it away: the app reports it (DELETE /push/live-activity ends the row as user_dismissed)
	r.clk.add(time.Minute)
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		return store.LiveActivities.End(ctx, tx, a.ID, "user_dismissed", r.clk.Now().UnixMilli())
	}); err != nil {
		t.Fatal(err)
	}
	r.clk.add(time.Minute)
	r.refresh()
	if len(r.pushes()) != 1 {
		t.Fatal("restarted although dismissed in this away episode")
	}
	// a new away episode (active, then away again) allows a new activity
	r.svc.OnPresence(true)
	r.clk.add(time.Minute)
	r.svc.OnPresence(false)
	r.refresh()
	if len(r.pushes()) != 2 {
		t.Fatal("a new away episode must start a new activity")
	}
}

func TestDeadTokenIsInvalidated(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.device("D1")
	r.svc.OnPresence(false)
	r.fake.Reply(fakeapns.Reply{Status: 410, Reason: "Unregistered"})
	r.refresh()
	regs, _ := store.APNsRegistrations.Active(bg, r.st.Read(), "D1", "la_push_to_start")
	if len(regs) != 0 {
		t.Fatal("the push-to-start registration must be invalidated")
	}
	if _, err := store.LiveActivities.ActiveForDevice(bg, r.st.Read(), "D1"); err == nil {
		t.Fatal("a refused start leaves no activity record")
	}
	r.refresh()
	if len(r.fake.Received()) != 1 {
		t.Fatal("no token, no pushes")
	}
}

func TestRevokedDeviceGetsNothingAndItsActivityEnds(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.device("D1")
	r.svc.OnPresence(false)
	r.refresh()
	r.postToken("D1")
	sent := len(r.fake.Received())
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		if err := store.Devices.Revoke(ctx, tx, "D1", "lost", r.clk.Now().UnixMilli()); err != nil {
			return err
		}
		_, err := store.APNsRegistrations.InvalidateAllForDevice(ctx, tx, "D1", "device_revoked", r.clk.Now().UnixMilli())
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r.svc.OnDeviceRevoked(bg, "D1")
	r.clk.add(time.Minute)
	r.setStatus("S1", contract.SessionStatusNeedsInput)
	r.refresh()
	if len(r.fake.Received()) != sent {
		t.Fatal("a revoked device receives no further pushes")
	}
	if last, err := store.LiveActivities.LastEnded(bg, r.st.Read(), "D1"); err != nil || *last.EndReason != "device_revoked" {
		t.Fatalf("%+v %v", last, err)
	}
}

func TestRestartResumesWithoutResending(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.device("D1")
	r.svc.OnPresence(false)
	r.refresh()
	r.postToken("D1")
	r.clk.add(time.Minute)
	svc2 := liveactivity.New(r.cfg)
	svc2.OnCapabilities("D1", contract.Capabilities{ActivitiesEnabled: true, RemoteActivityAvailable: true, FrequentPushesEnabled: true})
	svc2.OnPresence(false)
	if err := svc2.Refresh(bg); err != nil {
		t.Fatal(err)
	}
	svc2.Process(bg)
	if len(r.pushes()) != 1 {
		t.Fatalf("a restarted daemon re-sent an unchanged state: %d", len(r.pushes()))
	}
	// and the stored state lets it continue: a change goes out
	r.setStatus("S1", contract.SessionStatusNeedsInput)
	if err := svc2.Refresh(bg); err != nil {
		t.Fatal(err)
	}
	svc2.Process(bg)
	if len(r.pushes()) != 2 {
		t.Fatal("update after restart")
	}
}

func TestRunProcessesOnSignalAndStops(t *testing.T) {
	r := newRig(t)
	r.session("S1", "P1", contract.SessionStatusWorking, time.Minute)
	r.device("D1")
	r.svc.OnPresence(false)
	ctx, cancel := context.WithCancel(bg)
	done := make(chan struct{})
	go func() { r.svc.Run(ctx); close(done) }()
	if err := r.svc.Refresh(bg); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for len(r.pushes()) == 0 && time.Now().Before(deadline) {
		time.Sleep(2 * time.Millisecond)
	}
	if len(r.pushes()) != 1 {
		t.Fatal("the worker did not react to the state change")
	}
	cancel()
	<-done
}
