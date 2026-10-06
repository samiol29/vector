package health_test

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/health"
	"github.com/samiol29/vector/internal/presence"
	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

var bg = context.Background()

type apnsFake struct {
	conf  map[contract.PushEnvironment]bool
	state map[contract.PushEnvironment]contract.APNsState
}

func (a apnsFake) Configured(e contract.PushEnvironment) bool { return a.conf[e] }
func (a apnsFake) State(e contract.PushEnvironment) contract.APNsState {
	if s, ok := a.state[e]; ok {
		return s
	}
	return contract.APNsStateNotConfigured
}
func (apnsFake) JWTAge(contract.PushEnvironment) (time.Duration, bool)  { return 90 * time.Second, true }
func (apnsFake) LastSuccess(contract.PushEnvironment) (time.Time, bool) { return time.Time{}, false }

type rig struct {
	t   *testing.T
	st  *store.Store
	now time.Time
	d   health.Deps
	cfg *config.Manager
	cp  string
}

func newRig(t *testing.T) *rig {
	t.Helper()
	st, err := store.Open(bg, store.Options{Path: filepath.Join(t.TempDir(), "v.db"), Writer: writer.Config{BatchWindow: time.Millisecond}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	dir := t.TempDir()
	cp := filepath.Join(dir, "config.toml")
	_ = os.WriteFile(cp, []byte(`owner_login = "a@b"`), 0o600)
	m := config.NewManager(cp, dir)
	if _, err := m.Load(); err != nil {
		t.Fatal(err)
	}
	r := &rig{t: t, st: st, now: time.Now(), cfg: m, cp: cp}
	r.d = health.Deps{Store: st, Version: "9.9.9", Now: func() time.Time { return r.now }, Config: m,
		Presence: func() presence.Snapshot { return presence.Snapshot{State: presence.Away, Idle: 200 * time.Second} },
		OnAC:     func() bool { return true },
		Hooks:    func() (bool, []string) { return true, nil },
		Tailscale: func(context.Context) health.Tailscale {
			return health.Tailscale{Serve: contract.ServeStateOk, MagicDNS: "mbp.tail1.ts.net"}
		},
		IPCServing:     func() bool { return true },
		Streams:        func() int { return 2 },
		Checks:         func() int { return 3 },
		APNsConfigured: func() bool { return false },
		LiveActivityOn: func() bool { return true }}
	return r
}

func (r *rig) fill() contract.Health {
	r.t.Helper()
	var h contract.Health
	h.Claude.HooksMissing = []string{}
	health.New(r.d).Fill(bg, &h)
	return h
}

func state(h contract.Health, name string) contract.ComponentState {
	c, ok := h.Components[name]
	if !ok {
		return "<absent>"
	}
	return c.State
}

func TestHealthyFreeTeamInstallation(t *testing.T) {
	r := newRig(t)
	h := r.fill()
	for _, c := range []string{"store", "presence", "hooks", "ipc", "api", "sse", "sessions", "git", "gh", "checks", "notifications", "config", "audit", "devices", "retention", "permissions", "tailscale"} {
		if state(h, c) != contract.ComponentStateHealthy {
			t.Errorf("%s: %s %v", c, state(h, c), h.Components[c].Detail)
		}
	}
	if state(h, "apns") != contract.ComponentStateUnsupported || state(h, "live_activity") != contract.ComponentStateUnsupported {
		t.Fatal("APNs and remote Live Activity are unsupported on the free team, not failures")
	}
	if h.Degraded != nil {
		t.Fatalf("an unsupported capability must not degrade the daemon: %v", h.Components)
	}
	if h.Mac.Presence != contract.PresenceStateAway || h.Mac.HIDIdleS != 200 || !h.Mac.OnAC || h.Tailscale.Serve != contract.ServeStateOk || h.Tailscale.Magicdns == nil || h.Push.APNS.Production != contract.APNsStateNotConfigured {
		t.Fatalf("%+v", h)
	}
	if !strings.Contains(*h.Components["apns"].Detail, "Remote Control") {
		t.Fatal("say what the closed-app alert is")
	}
}

func TestDegradedAndUnavailableStates(t *testing.T) {
	r := newRig(t)
	cases := []struct {
		name   string
		mod    func()
		comp   string
		want   contract.ComponentState
		global bool
	}{
		{"store writes failing", func() { r.st.MarkCorruptForTest(fmt.Errorf("disk")) }, "store", contract.ComponentStateUnavailable, true},
		{"presence unknown", func() {
			r.d.Presence = func() presence.Snapshot { return presence.Snapshot{State: presence.Unknown} }
		}, "presence", contract.ComponentStateDegraded, true},
		{"hooks missing", func() { r.d.Hooks = func() (bool, []string) { return true, []string{"Stop"} } }, "hooks", contract.ComponentStateDegraded, true},
		{"hooks not installed", func() { r.d.Hooks = func() (bool, []string) { return false, []string{"Stop", "PreToolUse"} } }, "hooks", contract.ComponentStateUnavailable, true},
		{"socket down", func() { r.d.IPCServing = func() bool { return false } }, "ipc", contract.ComponentStateUnavailable, true},
		{"funnel on", func() {
			r.d.Tailscale = func(context.Context) health.Tailscale {
				return health.Tailscale{Serve: contract.ServeStateOk, Funnel: true}
			}
		}, "tailscale", contract.ComponentStateUnavailable, true},
		{"serve not configured", func() {
			r.d.Tailscale = func(context.Context) health.Tailscale {
				return health.Tailscale{Serve: contract.ServeStateNotConfigured}
			}
		}, "tailscale", contract.ComponentStateDegraded, true},
		{"apns key rejected", func() {
			r.d.APNsConfigured = func() bool { return true }
			r.d.APNs = apnsFake{conf: map[contract.PushEnvironment]bool{"sandbox": true}, state: map[contract.PushEnvironment]contract.APNsState{"sandbox": contract.APNsStateKeyRejected}}
		}, "apns", contract.ComponentStateUnavailable, true},
		{"apns configured without key", func() { r.d.APNsConfigured = func() bool { return true }; r.d.APNs = apnsFake{} }, "apns", contract.ComponentStateDegraded, true},
		{"apns healthy", func() {
			r.d.APNsConfigured = func() bool { return true }
			r.d.APNs = apnsFake{conf: map[contract.PushEnvironment]bool{"sandbox": true}, state: map[contract.PushEnvironment]contract.APNsState{"sandbox": contract.APNsStateOk}}
		}, "apns", contract.ComponentStateHealthy, false},
		{"live activity disabled", func() {
			r.d.APNsConfigured = func() bool { return true }
			r.d.APNs = apnsFake{conf: map[contract.PushEnvironment]bool{"sandbox": true}, state: map[contract.PushEnvironment]contract.APNsState{"sandbox": contract.APNsStateOk}}
			r.d.LiveActivityOn = func() bool { return false }
		}, "live_activity", contract.ComponentStateUnsupported, false},
	}
	for _, c := range cases {
		r = newRig(t)
		c.mod()
		h := r.fill()
		if state(h, c.comp) != c.want {
			t.Errorf("%s: %s=%s, want %s (%v)", c.name, c.comp, state(h, c.comp), c.want, h.Components[c.comp].Detail)
		}
		if (h.Degraded != nil) != c.global {
			t.Errorf("%s: degraded flag %v, want %v", c.name, h.Degraded != nil, c.global)
		}
	}
}

func TestGitAndGhStates(t *testing.T) {
	r := newRig(t)
	now := time.Now().UnixMilli()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx *sqlTx) error {
		for i, e := range []*string{nil, strp("git: boom"), strp("gh: not authenticated (run gh auth login)")} {
			id := fmt.Sprintf("R%d", i)
			if _, err := store.Repositories.Upsert(ctx, tx, store.Repository{ID: id, RootPath: "/r" + id, FirstSeenAt: now, LastSeenAt: now}); err != nil {
				return err
			}
			if err := store.GitStates.Upsert(ctx, tx, store.GitState{RepositoryID: id, CollectedAt: now, Error: e}); err != nil {
				return err
			}
		}
		_, err := store.Projects.Upsert(ctx, tx, store.Project{ID: "P", Name: "p", Path: "/p", PRTracking: true, ApprovalPolicy: contract.ApprovalPolicyRemoteAllowed, CreatedAt: now, UpdatedAt: now})
		return err
	}); err != nil {
		t.Fatal(err)
	}
	h := r.fill()
	if state(h, "git") != contract.ComponentStateDegraded || state(h, "gh") != contract.ComponentStateDegraded {
		t.Fatalf("%v", h.Components)
	}
	if !strings.Contains(*h.Components["gh"].Detail, "local git is unaffected") {
		t.Fatal(*h.Components["gh"].Detail)
	}
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx *sqlTx) error {
		_, err := tx.ExecContext(ctx, `UPDATE git_states SET error='git is not installed' WHERE repository_id='R1'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if h := r.fill(); state(h, "git") != contract.ComponentStateUnavailable {
		t.Fatal("git missing")
	}
}

func TestConfigReloadFailureIsVisibleAndRedacted(t *testing.T) {
	r := newRig(t)
	_ = os.WriteFile(r.cp, []byte("owner_login = ghp_abcdefghijklmnopqrstuvwxyz0123456789"), 0o600)
	if err := r.cfg.Reload(); err == nil {
		t.Fatal("expected failure")
	}
	h := r.fill()
	c := h.Components["config"]
	if c.State != contract.ComponentStateDegraded || c.Detail == nil || !strings.Contains(*c.Detail, "previous configuration is still active") {
		t.Fatalf("%+v", c)
	}
	if strings.Contains(*c.Detail, "ghp_abcdefghijklmnopqrstuvwxyz") {
		t.Fatal("a secret leaked into health")
	}
	_ = os.WriteFile(r.cp, []byte(`owner_login = "a@b"`), 0o600)
	if err := r.cfg.Reload(); err != nil || state(r.fill(), "config") != contract.ComponentStateHealthy {
		t.Fatal("recovered")
	}
}

func TestNotificationAndRetentionSignals(t *testing.T) {
	r := newRig(t)
	now := r.now.UnixMilli()
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx *sqlTx) error {
		if _, err := store.Notifications.InsertIfNew(ctx, tx, store.Notification{ID: "N1", Kind: "turn_failed", DedupeKey: "d", Title: "t", Body: "b", CreatedAt: now, FailedCount: 3}); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO events(id,schema,type,severity,occurred_at,received_at,source_kind,source_name,data) VALUES('E1','vector.event/1','tool.started','info',1,1,'daemon','x','{}')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	h := r.fill()
	if state(h, "notifications") != contract.ComponentStateDegraded || h.Push.Failures24h != 3 || state(h, "retention") != contract.ComponentStateDegraded {
		t.Fatalf("%v failures=%d", h.Components, h.Push.Failures24h)
	}
}

func TestHealthNeverContainsSecrets(t *testing.T) {
	r := newRig(t)
	now := time.Now().UnixMilli()
	secret := "SECRETSECRETSECRET1234567890"
	if err := r.st.WriteNow(bg, func(ctx context.Context, tx *sqlTx) error {
		if err := store.Devices.Insert(ctx, tx, store.Device{ID: "D", Name: secret, Platform: "ios", ScopesJSON: `["observe"]`, PushKeyRef: secret, PairedAt: now}); err != nil {
			return err
		}
		_, err := store.PermissionRequests.Get(ctx, tx, "none")
		_ = err
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(r.fill())
	if strings.Contains(string(b), secret) {
		t.Fatalf("%s", b)
	}
	// every free-text field is redacted and bounded
	r.d.Hooks = func() (bool, []string) { return true, []string{"Stop"} }
	for _, c := range r.fill().Components {
		if c.Detail != nil && len(*c.Detail) > 200 {
			t.Fatal("unbounded detail")
		}
	}
}

func TestSettingsProbe(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "settings.json")
	hook := func(cmd string) any {
		return []any{map[string]any{"hooks": []any{map[string]any{"type": "command", "command": cmd}}}}
	}
	doc := map[string]any{"apiKeyHelper": "echo SECRET", "hooks": map[string]any{"Stop": hook("/usr/local/bin/vector hook Stop"), "PreToolUse": hook("/opt/other/tool run"), "SessionStart": hook("vector hook SessionStart")}}
	b, _ := json.Marshal(doc)
	_ = os.WriteFile(p, b, 0o600)
	installed, missing := health.SettingsProbe(p)()
	has := func(s string) bool {
		for _, m := range missing {
			if m == s {
				return true
			}
		}
		return false
	}
	if !installed || has("Stop") || has("SessionStart") || !has("PreToolUse") || !has("PermissionRequest") {
		t.Fatalf("%v %v", installed, missing)
	}
	if i, m := health.SettingsProbe(filepath.Join(dir, "none.json"))(); i || len(m) != 15 {
		t.Fatalf("%v %d", i, len(m))
	}
	_ = os.WriteFile(p, []byte("{broken"), 0o600)
	if i, _ := health.SettingsProbe(p)(); i {
		t.Fatal("unparseable settings are not installed hooks")
	}
}

func strp(s string) *string { return &s }

type sqlTx = sql.Tx
