package config_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
)

const specExample = `
owner_login = "you@example.com"
listen = "127.0.0.1:7317"
public_host = "mbp.tail1234.ts.net"
mac_label = "MacBook"

[approval]
hold_seconds = 60
hold_seconds_max = 120
presence_idle_seconds = 90
presence_marker = "~/.vector-present"
never_remote = ["Bash(git push *)", "Bash(sudo *)"]

[apns]
team_id = "ABCDE12345"
bundle_id = "dev.yourname.vector"
production_key_id = "KEY1234567"
sandbox_key_id = "KEY7654321"

[notifications]
turn_completed_min_seconds = 120
quiet_hours = "00:30-07:30"
quiet_hours_allow_permissions = true
lock_screen_redact = false

[live_activity]
enabled = true
min_update_interval_seconds = 30
heartbeat_seconds = 300
stale_after_seconds = 360
end_after_idle_seconds = 600
end_after_presence_seconds = 300

[privacy]
prompt_preview_chars = 0
turn_preview_chars = 200
live_activity_labels = "name"
retention_events_days = 30

[[project]]
path = "/Users/me/dev/mil"
name = "MIL"
alias = "Project A"
pr_tracking = true

  [[project.check]]
  name = "test"
  kind = "test"
  argv = ["npm", "test", "--silent"]
  timeout_s = 600

  [[project.check]]
  name = "typecheck"
  kind = "typecheck"
  argv = ["npx", "tsc", "--noEmit"]
  timeout_s = 300
`

const minimal = `owner_login = "you@example.com"`

func TestSpecExampleParses(t *testing.T) {
	c, err := config.Parse([]byte(specExample), "/h")
	if err != nil {
		t.Fatal(err)
	}
	if c.OwnerLogin != "you@example.com" || c.Listen != "127.0.0.1:7317" || c.APNs == nil || c.APNs.BundleID != "dev.yourname.vector" || c.Approval.HoldSeconds != 60 ||
		*c.Notifications.QuietHours != "00:30-07:30" || len(c.Projects) != 1 || len(c.Projects[0].Checks) != 2 || !c.Projects[0].PRTracking || c.Projects[0].Alias != "Project A" {
		t.Fatalf("%+v", c)
	}
	if !strings.HasSuffix(c.Approval.PresenceMarker, "/.vector-present") || strings.HasPrefix(c.Approval.PresenceMarker, "~") {
		t.Fatalf("~ must be expanded: %q", c.Approval.PresenceMarker)
	}
	if got := c.CheckProjects(); len(got) != 1 || got[0].Checks[1].Argv[0] != "npx" {
		t.Fatalf("%+v", got)
	}
	if c.ProjectNames()["/Users/me/dev/mil"] != "MIL" || c.Aliases()["MIL"] != "Project A" {
		t.Fatal("derived maps")
	}
}

func TestDefaults(t *testing.T) {
	c, err := config.Parse([]byte(minimal), "/h")
	if err != nil {
		t.Fatal(err)
	}
	if c.Listen != "127.0.0.1:7317" || c.Approval.HoldSeconds != 60 || c.Approval.HoldSecondsMax != 120 || c.Approval.PresenceIdleSeconds != 90 || *c.Notifications.TurnCompletedMinSeconds != 120 ||
		!c.QuietAllowsPermissions() || !c.LiveActivityEnabled() || c.LiveActivity.HeartbeatS != 300 || c.LiveActivity.StaleAfterS != 360 || c.Privacy.LiveActivityLabels != "name" ||
		c.Privacy.RetentionEventsDays != 30 || *c.Privacy.PromptPreviewChars != 0 || c.APNs != nil {
		t.Fatalf("%+v", c)
	}
	if len(c.Approval.NeverRemote) != 2 {
		t.Fatalf("never_remote defaults to the spec's example list: %v", c.Approval.NeverRemote)
	}
	e, err := config.Parse([]byte("owner_login = \"a@b\"\n[approval]\nnever_remote = []"), "/h")
	if err != nil || len(e.Approval.NeverRemote) != 0 {
		t.Fatalf("an explicit empty list stays empty: %v %v", e, err)
	}
	z, err := config.Parse([]byte("owner_login = \"a@b\"\n[notifications]\nturn_completed_min_seconds = 0\n[privacy]\nturn_preview_chars = 0"), "/h")
	if err != nil || *z.Notifications.TurnCompletedMinSeconds != 0 || *z.Privacy.TurnPreviewChars != 0 {
		t.Fatalf("an explicit 0 is meaningful for these two: %v", err)
	}
	off, _ := config.Parse([]byte("owner_login = \"a@b\"\n[live_activity]\nenabled = false"), "/h")
	if off.LiveActivityEnabled() {
		t.Fatal("enabled = false")
	}
}

func TestMalformedAndUnknown(t *testing.T) {
	for name, in := range map[string]string{
		"not toml":        "owner_login = ",
		"wrong type":      "owner_login = 5",
		"unclosed table":  "[approval\nhold_seconds = 1",
		"duplicate key":   "owner_login = \"a\"\nowner_login = \"b\"",
		"unknown key":     "owner_login = \"a@b\"\nsurprise = 1",
		"unknown section": "owner_login = \"a@b\"\n[telemetry]\nurl = \"x\"",
		"unknown nested":  "owner_login = \"a@b\"\n[[project]]\npath = \"/x\"\nrun = \"rm -rf /\"",
		"binary":          "\x00\x01\x02",
	} {
		if c, err := config.Parse([]byte(in), "/h"); err == nil || c != nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := config.Parse([]byte("owner_login = \"a@b\"\nsurprise = 1"), "/h"); err == nil || !strings.Contains(err.Error(), "surprise") {
		t.Fatalf("%v", err)
	}
}

func mod(repl ...string) string {
	s := specExample
	for i := 0; i+1 < len(repl); i += 2 {
		if !strings.Contains(s, repl[i]) {
			panic("fixture drift: " + repl[i])
		}
		s = strings.Replace(s, repl[i], repl[i+1], 1)
	}
	return s
}

func TestInvalidValues(t *testing.T) {
	cases := map[string]string{
		"owner login missing":      strings.Replace(specExample, `owner_login = "you@example.com"`, "", 1),
		"owner login with space":   mod(`you@example.com`, `you @example.com`),
		"listen not loopback":      mod(`127.0.0.1:7317`, `0.0.0.0:7317`),
		"listen public ip":         mod(`127.0.0.1:7317`, `100.64.0.5:7317`),
		"listen hostname":          mod(`127.0.0.1:7317`, `localhost:7317`),
		"listen no port":           mod(`127.0.0.1:7317`, `127.0.0.1`),
		"listen bad port":          mod(`127.0.0.1:7317`, `127.0.0.1:99999`),
		"public host junk":         mod(`mbp.tail1234.ts.net`, `bad host!`),
		"hold zero":                mod(`hold_seconds = 60`, `hold_seconds = -1`),
		"hold over max":            mod(`hold_seconds = 60`, `hold_seconds = 121`),
		"hold max over 120":        mod(`hold_seconds_max = 120`, `hold_seconds_max = 600`),
		"presence idle tiny":       mod(`presence_idle_seconds = 90`, `presence_idle_seconds = 1`),
		"presence marker relative": mod(`"~/.vector-present"`, `"marker"`),
		"never remote empty entry": mod(`"Bash(sudo *)"]`, `""]`),
		"apns bad team":            mod(`ABCDE12345`, `short`),
		"apns bad bundle":          mod(`dev.yourname.vector`, `not a bundle`),
		"apns bad key id":          mod(`KEY1234567`, `bad`),
		"apns no key":              mod("production_key_id = \"KEY1234567\"\nsandbox_key_id = \"KEY7654321\"", ""),
		"quiet hours junk":         mod(`00:30-07:30`, `midnight-ish`),
		"quiet hours same":         mod(`00:30-07:30`, `01:00-01:00`),
		"min seconds huge":         mod(`turn_completed_min_seconds = 120`, `turn_completed_min_seconds = 999999`),
		"heartbeat above stale":    mod(`heartbeat_seconds = 300`, `heartbeat_seconds = 400`),
		"update interval tiny":     mod(`min_update_interval_seconds = 30`, `min_update_interval_seconds = 1`),
		"labels unknown":           mod(`"name"`, `"everything"`),
		"retention zero":           mod(`retention_events_days = 30`, `retention_events_days = 0`),
		"hold explicitly zero":     mod(`hold_seconds = 60`, `hold_seconds = 0`),
		"retention huge":           mod(`retention_events_days = 30`, `retention_events_days = 4000`),
		"preview huge":             mod(`turn_preview_chars = 200`, `turn_preview_chars = 5000`),
		"project path relative":    mod(`"/Users/me/dev/mil"`, `"dev/mil"`),
		"alias multiline":          mod(`"Project A"`, `"a\nb"`),
		"check shell":              mod(`argv = ["npm", "test", "--silent"]`, `argv = ["sh", "-c", "npm test"]`),
		"check relative exe":       mod(`argv = ["npm", "test", "--silent"]`, `argv = ["./test.sh"]`),
		"check timeout zero":       mod(`timeout_s = 600`, `timeout_s = 0`),
		"check bad kind":           mod(`kind = "test"`, `kind = "deploy"`),
	}
	for name, in := range cases {
		if c, err := config.Parse([]byte(in), "/h"); err == nil || c != nil {
			t.Errorf("%s accepted", name)
		} else {
			var ce *config.Error
			if !errors.As(err, &ce) {
				t.Errorf("%s: %T %v", name, err, err)
			}
		}
	}
}

func TestEveryProblemIsReported(t *testing.T) {
	in := `listen = "0.0.0.0:1"
[approval]
hold_seconds = 500
[[project]]
path = "rel"
[[project]]
path = "/a"
name = "dup"
[[project]]
path = "/b"
name = "dup"`
	_, err := config.Parse([]byte(in), "/h")
	var ce *config.Error
	if !errors.As(err, &ce) || len(ce.Problems) < 5 {
		t.Fatalf("%v", err)
	}
	for _, want := range []string{"owner_login", "listen", "approval.hold_seconds", "project[0].path", "duplicate project name"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("missing %q: %v", want, err)
		}
	}
}

func TestDuplicateProjectPathsAndCheckIDs(t *testing.T) {
	in := `owner_login = "a@b"
[[project]]
path = "/a"
name = "A"
[[project]]
path = "/a/"
name = "B"`
	if _, err := config.Parse([]byte(in), "/h"); err == nil || !strings.Contains(err.Error(), "duplicate project path") {
		t.Fatalf("%v", err)
	}
	in = `owner_login = "a@b"
[[project]]
path = "/a"
name = "A"
[[project.check]]
name = "t"
argv = ["make"]
timeout_s = 5
[[project.check]]
name = "t"
argv = ["make"]
timeout_s = 5`
	if _, err := config.Parse([]byte(in), "/h"); err == nil || !strings.Contains(err.Error(), "duplicate check id") {
		t.Fatalf("%v", err)
	}
}

func TestLoadFile(t *testing.T) {
	d := t.TempDir()
	p := filepath.Join(d, "config.toml")
	if _, err := config.Load(p, d); err == nil {
		t.Fatal("missing file")
	}
	_ = os.WriteFile(p, []byte(minimal), 0o600)
	if c, err := config.Load(p, d); err != nil || c.OwnerLogin == "" {
		t.Fatal(err)
	}
	_ = os.WriteFile(p, []byte(strings.Repeat("#", 2<<20)), 0o600)
	if _, err := config.Load(p, d); err == nil {
		t.Fatal("oversize file")
	}
}

func TestResolvePathsAndRuntime(t *testing.T) {
	env := func(m map[string]string) config.Env { return func(k string) string { return m[k] } }
	p, err := config.ResolvePaths(env(map[string]string{"VECTOR_HOME": "/v"}))
	if err != nil || p.Config != "/v/config.toml" || p.DB != "/v/vector.db" || p.Socket != "/v/vector.sock" || p.Spool != "/v/spool" || p.Settings != "/v/settings.json" {
		t.Fatalf("%+v %v", p, err)
	}
	p, _ = config.ResolvePaths(env(map[string]string{"VECTOR_HOME": "/v", "VECTOR_CONFIG": "/etc/x.toml", "VECTOR_SOCKET": "/tmp/s.sock"}))
	if p.Config != "/etc/x.toml" || p.Socket != "/tmp/s.sock" {
		t.Fatalf("%+v", p)
	}
	if _, err := config.ResolvePaths(env(map[string]string{"VECTOR_SOCKET": "/" + strings.Repeat("a", 120)})); err == nil {
		t.Fatal("socket path over 100 bytes")
	}
	o, err := config.ParseRuntime(env(map[string]string{"VECTOR_LOG_LEVEL": "debug", "VECTOR_DEV_INSECURE_LOCAL": "1"}))
	if err != nil || !o.DevInsecureLocal || o.LogLevel != "debug" {
		t.Fatalf("%+v %v", o, err)
	}
	if o, _ := config.ParseRuntime(env(map[string]string{"VECTOR_DEV_INSECURE_LOCAL": "true"})); o.DevInsecureLocal {
		t.Fatal("only the value 1 enables the dev switch")
	}
	if _, err := config.ParseRuntime(env(map[string]string{"VECTOR_LOG_LEVEL": "trace"})); err == nil {
		t.Fatal("log level")
	}
}

// ---------------------------------------------------------------- reload

type applier struct {
	name       string
	prepareErr error
	commitErr  error
	mu         sync.Mutex
	prepared   int
	committed  int
	rolledBack int
	seenOwner  string
}

func (a *applier) Name() string { return a.name }
func (a *applier) Prepare(n *config.Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.prepared++
	return a.prepareErr
}
func (a *applier) Commit(_, n *config.Config) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.commitErr != nil {
		return a.commitErr
	}
	a.committed++
	a.seenOwner = n.OwnerLogin
	return nil
}
func (a *applier) Rollback(_, _ *config.Config) { a.mu.Lock(); a.rolledBack++; a.mu.Unlock() }

func newManager(t *testing.T, content string) (*config.Manager, string) {
	t.Helper()
	d := t.TempDir()
	p := filepath.Join(d, "config.toml")
	_ = os.WriteFile(p, []byte(content), 0o600)
	m := config.NewManager(p, d)
	if _, err := m.Load(); err != nil {
		t.Fatal(err)
	}
	return m, p
}

func TestReloadAppliesEverywhereOrNowhere(t *testing.T) {
	m, p := newManager(t, minimal)
	a1, a2 := &applier{name: "a1"}, &applier{name: "a2"}
	m.Register(a1)
	m.Register(a2)
	_ = os.WriteFile(p, []byte(`owner_login = "other@example.com"`), 0o600)
	if err := m.Reload(); err != nil {
		t.Fatal(err)
	}
	if m.Current().OwnerLogin != "other@example.com" || a1.seenOwner != "other@example.com" || a2.seenOwner != "other@example.com" || m.State().LastError != "" {
		t.Fatal("applied")
	}
}

func TestFailedReloadChangesNothing(t *testing.T) {
	m, p := newManager(t, specExample)
	a1, a2 := &applier{name: "a1"}, &applier{name: "a2"}
	m.Register(a1)
	m.Register(a2)
	before := m.Current()
	bad := map[string]string{
		"malformed":   "owner_login = ",
		"invalid":     `owner_login = "x@y"` + "\n" + `listen = "0.0.0.0:80"`,
		"unknown key": `owner_login = "x@y"` + "\nfoo = 1",
		"bad check":   strings.Replace(specExample, `argv = ["npm", "test", "--silent"]`, `argv = ["bash", "-c", "x"]`, 1),
	}
	for name, content := range bad {
		_ = os.WriteFile(p, []byte(content), 0o600)
		if err := m.Reload(); err == nil {
			t.Fatalf("%s: accepted", name)
		}
		if m.Current() != before {
			t.Fatalf("%s: the active configuration changed", name)
		}
		if a1.prepared+a1.committed+a2.committed != 0 || m.State().LastError == "" {
			t.Fatalf("%s: a subsystem was touched or the failure is not visible: %+v", name, m.State())
		}
	}
	_ = os.Remove(p)
	if err := m.Reload(); err == nil || m.Current() != before {
		t.Fatal("a missing file is a failed reload too")
	}
	// the failure is cleared by the next good reload
	_ = os.WriteFile(p, []byte(specExample), 0o600)
	if err := m.Reload(); err != nil || m.State().LastError != "" || m.State().LastOK.IsZero() {
		t.Fatalf("%v %+v", err, m.State())
	}
}

func TestRejectedByASubsystemChangesNothing(t *testing.T) {
	m, p := newManager(t, minimal)
	ok, no := &applier{name: "ok"}, &applier{name: "no", prepareErr: errors.New("nope")}
	m.Register(ok)
	m.Register(no)
	before := m.Current()
	_ = os.WriteFile(p, []byte(`owner_login = "other@example.com"`), 0o600)
	err := m.Reload()
	if err == nil || !strings.Contains(err.Error(), "no rejected") || m.Current() != before || ok.committed != 0 || ok.prepared != 1 {
		t.Fatalf("%v", err)
	}
}

func TestCommitFailureRollsEveryoneBack(t *testing.T) {
	m, p := newManager(t, minimal)
	a1, a2, a3 := &applier{name: "a1"}, &applier{name: "a2", commitErr: errors.New("database is locked")}, &applier{name: "a3"}
	m.Register(a1)
	m.Register(a2)
	m.Register(a3)
	before := m.Current()
	_ = os.WriteFile(p, []byte(`owner_login = "other@example.com"`), 0o600)
	err := m.Reload()
	if err == nil || m.Current() != before {
		t.Fatalf("%v", err)
	}
	if a1.committed != 1 || a1.rolledBack != 1 || a2.rolledBack != 1 || a3.committed != 0 || a3.rolledBack != 0 {
		t.Fatalf("a1=%+v a2=%+v a3=%+v", a1, a2, a3)
	}
	if !strings.Contains(m.State().LastError, "previous configuration kept") {
		t.Fatal(m.State().LastError)
	}
}

func TestRestartRequiredKeys(t *testing.T) {
	m, p := newManager(t, specExample)
	_ = os.WriteFile(p, []byte(strings.Replace(strings.Replace(specExample, "127.0.0.1:7317", "127.0.0.1:7400", 1), "KEY1234567", "KEYXXXXXXX", 1)), 0o600)
	if err := m.Reload(); err != nil {
		t.Fatal(err)
	}
	rr := m.State().RestartRequired
	if len(rr) != 2 || rr[0] != "listen" || rr[1] != "apns" {
		t.Fatalf("%v", rr)
	}
}

func TestConcurrentReloadAndRead(t *testing.T) {
	m, p := newManager(t, minimal)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(2)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if j%2 == 0 {
					_ = os.WriteFile(p, []byte(`owner_login = "a@b"`), 0o600)
				} else {
					_ = os.WriteFile(p, []byte(`owner_login = `), 0o600)
				}
				_ = m.Reload()
			}
		}(i)
		go func() {
			defer wg.Done()
			for j := 0; j < 200; j++ {
				if c := m.Current(); c == nil || c.OwnerLogin == "" || c.Listen == "" {
					t.Error("a reader saw a partial configuration")
					return
				}
			}
		}()
	}
	wg.Wait()
}

// ---------------------------------------------------------------- phone settings overlay

func TestSettingsOverlay(t *testing.T) {
	m, _ := newManager(t, specExample)
	sp := filepath.Join(t.TempDir(), "settings.json")
	s := config.NewSettings(m, sp)
	v := s.View()
	if v.Approval.HoldSeconds != 60 || v.Privacy.RetentionEventsDays != 30 || v.Notifications.TurnCompletedMinSeconds != 120 || !v.Notifications.Kinds["permission_needed"] || len(v.Approval.NeverRemote) != 2 {
		t.Fatalf("%+v", v)
	}
	qh := "22:00-06:00"
	n := contract.NotificationSettings{TurnCompletedMinSeconds: 30, QuietHours: &qh, Kinds: map[string]bool{"turn_completed": false}, LockScreenRedact: true}
	if err := s.PutNotifications(n); err != nil {
		t.Fatal(err)
	}
	if err := s.PutPrivacy(contract.PrivacySettings{PromptPreviewChars: 10, TurnPreviewChars: 20, LiveActivityLabels: contract.LabelModeNone, RetentionEventsDays: 7}); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(sp); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v %v", st, err)
	}
	s2 := config.NewSettings(m, sp) // a restart
	v = s2.View()
	if v.Notifications.TurnCompletedMinSeconds != 30 || v.Notifications.Kinds["turn_completed"] || !v.Notifications.Kinds["turn_failed"] || !v.Notifications.LockScreenRedact || v.Privacy.RetentionEventsDays != 7 || v.Privacy.LiveActivityLabels != contract.LabelModeNone {
		t.Fatalf("%+v", v)
	}
	if err := s.PutPrivacy(contract.PrivacySettings{RetentionEventsDays: 0}); err == nil {
		t.Fatal("out of range")
	}
	if err := s.PutNotifications(contract.NotificationSettings{TurnCompletedMinSeconds: -5}); err == nil {
		t.Fatal("out of range")
	}
	if config.NewSettings(m, "/nonexistent/x/settings.json").View().Approval.HoldSeconds != 60 {
		t.Fatal("missing overlay")
	}
}

func TestCorruptOverlayIsIgnoredAndReported(t *testing.T) {
	m, _ := newManager(t, minimal)
	sp := filepath.Join(t.TempDir(), "settings.json")
	for _, content := range []string{"{nope", `{"privacy":{"retention_events_days":0,"live_activity_labels":"name"}}`, `{"notifications":{"turn_completed_min_seconds":-9}}`} {
		_ = os.WriteFile(sp, []byte(content), 0o600)
		s := config.NewSettings(m, sp)
		if s.LoadErr == "" || s.View().Privacy.RetentionEventsDays != 30 || s.View().Notifications.TurnCompletedMinSeconds != 120 {
			t.Fatalf("%q: %q %+v", content, s.LoadErr, s.View())
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte(specExample))
	f.Add([]byte(minimal))
	f.Add([]byte("[[project]]\npath=\"/a\"\n[[project.check]]\nname=\"x\"\nargv=[\"sh\"]"))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := config.Parse(in, "/h")
		if err == nil {
			if c.OwnerLogin == "" || config.ValidateListen(c.Listen) != nil {
				t.Fatal("an accepted config must satisfy the invariants")
			}
			for _, p := range c.CheckProjects() {
				for _, ck := range p.Checks {
					if len(ck.Argv) == 0 || ck.Argv[0] == "sh" || ck.Argv[0] == "bash" {
						t.Fatal("shell check accepted")
					}
				}
			}
		}
	})
}

func TestDevPresenceSwitch(t *testing.T) {
	env := func(v string) config.Env {
		return func(k string) string { return map[string]string{"VECTOR_DEV_PRESENCE": v}[k] }
	}
	o, err := config.ParseRuntime(env("away"))
	if err != nil && strings.Contains(err.Error(), "release builds") {
		return // release build: the switch does not exist
	}
	if err != nil || o.DevPresence != "away" {
		t.Fatalf("%+v %v", o, err)
	}
	if _, err := config.ParseRuntime(env("sometimes")); err == nil {
		t.Fatal("bad value accepted")
	}
	if o, err := config.ParseRuntime(env("")); err != nil || o.DevPresence != "" {
		t.Fatal("empty must be off")
	}
}
