// Package health builds the daemon's health report (spec §14, phase 13): the fixed `Health` document of GET /health plus
// a per-subsystem `components` map whose states are healthy, degraded, unavailable or unsupported. `unsupported` is a
// capability this installation cannot have (APNs on the free Apple Personal Team); it is never counted as a failure.
//
// Everything reported is a count, a state or a short fixed phrase. No token, key, pairing code, command output, payload or
// transcript text is ever read into a health document; the one free-text field (a configuration error) is redacted and
// truncated.
package health

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/config"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/presence"
	"github.com/samiol29/vector/internal/redact"
	"github.com/samiol29/vector/internal/store"
)

// APNsState is the part of apns.Client health needs.
type APNsState interface {
	Configured(env contract.PushEnvironment) bool
	State(env contract.PushEnvironment) contract.APNsState
	JWTAge(env contract.PushEnvironment) (time.Duration, bool)
	LastSuccess(env contract.PushEnvironment) (time.Time, bool)
}

// Tailscale is what the serve probe reports.
type Tailscale struct {
	Serve    contract.ServeState
	Funnel   bool
	MagicDNS string
	// State and Detail, when set, replace the state derived from Serve: the probe knows more than the three Serve
	// values (a disconnected tailnet, a missing certificate, an unusable service). Detail is a short fixed phrase.
	State  contract.ComponentState
	Detail string
}

// Deps are the daemon facts a report needs. Every function is optional: a missing probe reports the component as
// unavailable or unknown rather than guessing.
type Deps struct {
	Store     *store.Store
	Version   string
	StartedAt time.Time
	Now       func() time.Time

	Presence   func() presence.Snapshot
	OnAC       func() bool
	LastWake   func() *time.Time
	Config     *config.Manager
	Settings   *config.Settings
	SpoolDir   string
	Hooks      func() (installed bool, missing []string)
	Tailscale  func(ctx context.Context) Tailscale
	IPCServing func() bool
	Streams    func() int
	Checks     func() int // configured checks
	APNs       APNsState  // nil = no APNs client at all
	// APNsConfigured reports whether config.toml has an [apns] section.
	APNsConfigured func() bool
	LiveActivityOn func() bool
}

// Reporter implements api.HealthSource.
type Reporter struct {
	d  Deps
	mu sync.Mutex
	ac struct {
		at  time.Time
		val bool
	}
}

// New builds a Reporter.
func New(d Deps) *Reporter {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &Reporter{d: d}
}

func comp(state contract.ComponentState, detail string) contract.HealthComponent {
	c := contract.HealthComponent{State: state}
	if detail != "" {
		d := redact.String(detail)
		if len(d) > 200 {
			d = d[:200]
		}
		c.Detail = &d
	}
	return c
}

// Fill implements api.HealthSource: it completes the Health the API started (daemon, sessions, routes).
func (r *Reporter) Fill(ctx context.Context, h *contract.Health) {
	d := r.d
	now := d.Now()
	q := d.Store.Read()
	comps := map[string]contract.HealthComponent{}

	// daemon
	if d.SpoolDir != "" {
		if n, err := ipc.SpoolPending(d.SpoolDir); err == nil {
			h.Daemon.SpoolPending = n
		}
	}
	switch {
	case d.Store.State().Degraded:
		comps["store"] = comp(contract.ComponentStateUnavailable, "database writes are failing; reads still work (degraded mode: permission requests are not held)")
	default:
		comps["store"] = comp(contract.ComponentStateHealthy, "")
	}

	// mac
	if d.Presence != nil {
		s := d.Presence()
		h.Mac.Presence = contract.PresenceStateActive
		if s.State == presence.Away {
			h.Mac.Presence = contract.PresenceStateAway
		}
		h.Mac.HIDIdleS = int(s.Idle.Seconds())
		if s.State == presence.Unknown {
			comps["presence"] = comp(contract.ComponentStateDegraded, "no recent HID idle reading; treated as at the desk, so nothing is held")
		} else {
			comps["presence"] = comp(contract.ComponentStateHealthy, string(s.State))
		}
	}
	h.Mac.OnAC = r.onAC()
	if d.LastWake != nil {
		if t := d.LastWake(); t != nil {
			h.Mac.LastWakeAt = contract.FromTime(*t).Ptr()
		}
	}

	// tailscale
	if d.Tailscale != nil {
		t := d.Tailscale(ctx)
		h.Tailscale = contract.HealthTailscale{Serve: t.Serve, Funnel: t.Funnel}
		if t.MagicDNS != "" {
			m := t.MagicDNS
			h.Tailscale.Magicdns = &m
		}
		switch {
		case t.State != "":
			comps["tailscale"] = comp(t.State, t.Detail)
		case t.Funnel:
			comps["tailscale"] = comp(contract.ComponentStateUnavailable, "Funnel is on: the daemon must never be public")
		case t.Serve == contract.ServeStateOk:
			comps["tailscale"] = comp(contract.ComponentStateHealthy, "")
		case t.Serve == contract.ServeStateNotConfigured:
			comps["tailscale"] = comp(contract.ComponentStateDegraded, "tailscale serve is not set up yet")
		default:
			comps["tailscale"] = comp(contract.ComponentStateUnavailable, "tailscale serve reports an error")
		}
	} else {
		h.Tailscale.Serve = contract.ServeStateNotConfigured
		comps["tailscale"] = comp(contract.ComponentStateDegraded, "tailscale serve status is not probed")
	}

	// claude hooks
	if d.Hooks != nil {
		installed, missing := d.Hooks()
		h.Claude.HooksInstalled, h.Claude.HooksMissing = installed, append([]string{}, missing...)
	}
	switch {
	case d.Hooks == nil:
		comps["hooks"] = comp(contract.ComponentStateDegraded, "hook installation is not probed")
	case !h.Claude.HooksInstalled && len(h.Claude.HooksMissing) > 0:
		comps["hooks"] = comp(contract.ComponentStateUnavailable, "hooks are not installed")
	case len(h.Claude.HooksMissing) > 0:
		comps["hooks"] = comp(contract.ComponentStateDegraded, "some hooks are missing")
	case h.Claude.ParseErrors24h > 0 || h.Claude.UnknownEvents24h > 0:
		comps["hooks"] = comp(contract.ComponentStateDegraded, "hook payloads are being rejected or unrecognised: Claude Code may have changed")
	default:
		comps["hooks"] = comp(contract.ComponentStateHealthy, "")
	}

	// ipc, api, sse
	if d.IPCServing != nil && !d.IPCServing() {
		comps["ipc"] = comp(contract.ComponentStateUnavailable, "the hook socket is not listening")
	} else {
		comps["ipc"] = comp(contract.ComponentStateHealthy, "")
	}
	comps["api"] = comp(contract.ComponentStateHealthy, "")
	if d.Streams != nil {
		comps["sse"] = comp(contract.ComponentStateHealthy, itoa(d.Streams())+" open streams")
	}

	r.sessions(ctx, q, h, comps)
	r.git(ctx, q, comps)
	if d.Checks != nil {
		comps["checks"] = comp(contract.ComponentStateHealthy, itoa(d.Checks())+" configured")
	}
	r.notifications(ctx, q, now, h, comps)
	r.apns(h, comps)
	r.config(comps)
	r.audit(ctx, q, comps)
	r.devices(ctx, q, comps)
	r.retention(ctx, q, now, comps)

	// permissions
	if pend, err := store.PermissionRequests.Pending(ctx, q); err == nil {
		comps["permissions"] = comp(contract.ComponentStateHealthy, itoa(len(pend))+" pending")
	}

	h.Components = comps
	bad := false
	for _, c := range comps {
		if c.State == contract.ComponentStateDegraded || c.State == contract.ComponentStateUnavailable {
			bad = true
		}
	}
	if bad {
		t := true
		h.Degraded = &t
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

var acRE = regexp.MustCompile(`Now drawing from 'AC Power'`)

// onAC asks `pmset -g ps` (a constant argv) at most every 30 s.
func (r *Reporter) onAC() bool {
	if r.d.OnAC != nil {
		return r.d.OnAC()
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if now := r.d.Now(); now.Sub(r.ac.at) < 30*time.Second && !r.ac.at.IsZero() {
		return r.ac.val
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "pmset", "-g", "ps").Output()
	r.ac.at, r.ac.val = r.d.Now(), err == nil && acRE.Match(out)
	return r.ac.val
}

func (r *Reporter) sessions(ctx context.Context, q store.Querier, h *contract.Health, comps map[string]contract.HealthComponent) {
	state, detail := contract.ComponentStateHealthy, itoa(h.Sessions.Live)+" live"
	if h.Sessions.Lost > 0 {
		state, detail = contract.ComponentStateDegraded, detail+", "+itoa(h.Sessions.Lost)+" lost"
	}
	comps["sessions"] = comp(state, detail)
}

func (r *Reporter) git(ctx context.Context, q store.Querier, comps map[string]contract.HealthComponent) {
	var total, gitErr, ghErr, missing int
	rows, err := q.QueryContext(ctx, `SELECT error FROM git_states`)
	if err != nil {
		comps["git"] = comp(contract.ComponentStateUnavailable, "cannot read repository state")
		return
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var e *string
		_ = rows.Scan(&e)
		total++
		switch {
		case e == nil:
		case strings.HasPrefix(*e, "gh"):
			ghErr++
		default:
			gitErr++
			if strings.Contains(*e, "not installed") {
				missing++
			}
		}
	}
	switch {
	case missing > 0:
		comps["git"] = comp(contract.ComponentStateUnavailable, "git is not installed")
	case gitErr > 0:
		comps["git"] = comp(contract.ComponentStateDegraded, itoa(gitErr)+" of "+itoa(total)+" repositories cannot be read")
	default:
		comps["git"] = comp(contract.ComponentStateHealthy, itoa(total)+" repositories")
	}
	var tracking int
	_ = q.QueryRowContext(ctx, `SELECT count(*) FROM projects WHERE pr_tracking=1`).Scan(&tracking)
	switch {
	case tracking == 0:
		comps["gh"] = comp(contract.ComponentStateHealthy, "not used: no project tracks pull requests")
	case ghErr > 0:
		comps["gh"] = comp(contract.ComponentStateDegraded, itoa(ghErr)+" repositories report a gh problem; local git is unaffected")
	default:
		comps["gh"] = comp(contract.ComponentStateHealthy, "")
	}
}

func (r *Reporter) notifications(ctx context.Context, q store.Querier, now time.Time, h *contract.Health, comps map[string]contract.HealthComponent) {
	since := now.Add(-24 * time.Hour).UnixMilli()
	var delivered, failed int
	_ = q.QueryRowContext(ctx, `SELECT COALESCE(sum(delivered_count),0), COALESCE(sum(failed_count),0) FROM notifications WHERE created_at>=?`, since).Scan(&delivered, &failed)
	h.Push.Failures24h = failed
	var last *int64
	_ = q.QueryRowContext(ctx, `SELECT max(last_success_at) FROM apns_registrations`).Scan(&last)
	if last != nil {
		h.Push.LastSuccessAt = contract.FromMillis(*last).Ptr()
	}
	switch {
	case failed > 0 && delivered == 0:
		comps["notifications"] = comp(contract.ComponentStateDegraded, itoa(failed)+" failed deliveries in 24 h and none delivered")
	default:
		comps["notifications"] = comp(contract.ComponentStateHealthy, "")
	}
	// live activity block of the push health
	var la struct {
		state, via *string
		upd, rot   *int64
	}
	_ = q.QueryRowContext(ctx, `SELECT state, started_via, last_update_at, rotate_at FROM live_activities WHERE state<>'ended' ORDER BY started_at DESC LIMIT 1`).Scan(&la.state, &la.via, &la.upd, &la.rot)
	h.Push.LiveActivity.State = contract.LiveActivityStateNone
	if la.state != nil {
		switch *la.state {
		case "active", "starting":
			h.Push.LiveActivity.State = contract.LiveActivityStateActive
			if la.via != nil && *la.via == "app" {
				h.Push.LiveActivity.State = contract.LiveActivityStateLocalActive
			}
		case "ending":
			h.Push.LiveActivity.State = contract.LiveActivityStateEnding
		}
		if la.via != nil {
			v := contract.StartedVia(*la.via)
			h.Push.LiveActivity.StartedVia = &v
		}
		if la.upd != nil {
			h.Push.LiveActivity.LastUpdateAt = contract.FromMillis(*la.upd).Ptr()
		}
		if la.rot != nil {
			h.Push.LiveActivity.RotateAt = contract.FromMillis(*la.rot).Ptr()
		}
	}
}

func (r *Reporter) apns(h *contract.Health, comps map[string]contract.HealthComponent) {
	d := r.d
	configured := d.APNsConfigured != nil && d.APNsConfigured()
	h.Push.APNS = contract.HealthAPNs{Production: contract.APNsStateNotConfigured, Sandbox: contract.APNsStateNotConfigured}
	if d.APNs != nil {
		h.Push.APNS.Production = d.APNs.State(contract.PushEnvironmentProduction)
		h.Push.APNS.Sandbox = d.APNs.State(contract.PushEnvironmentSandbox)
		for _, env := range []contract.PushEnvironment{contract.PushEnvironmentProduction, contract.PushEnvironmentSandbox} {
			if age, ok := d.APNs.JWTAge(env); ok {
				s := int(age.Seconds())
				h.Push.APNS.JWTAgeS = &s
			}
		}
	}
	switch {
	case !configured:
		// the free Personal Team cannot use APNs (§0.1): a normal, healthy-for-us state
		comps["apns"] = comp(contract.ComponentStateUnsupported, "not configured (free Apple Personal Team); Claude Remote Control is the closed-app alert")
		if d.LiveActivityOn != nil && !d.LiveActivityOn() {
			comps["live_activity"] = comp(contract.ComponentStateUnsupported, "disabled in config")
		} else {
			comps["live_activity"] = comp(contract.ComponentStateUnsupported, "remote Live Activity needs APNs; the app runs a local activity while open")
		}
	case h.Push.APNS.Production == contract.APNsStateKeyRejected || h.Push.APNS.Sandbox == contract.APNsStateKeyRejected:
		comps["apns"] = comp(contract.ComponentStateUnavailable, "APNs rejected the provider key; re-import it with `vector apns import`")
		comps["live_activity"] = comp(contract.ComponentStateUnavailable, "depends on APNs")
	case h.Push.APNS.Production == contract.APNsStateNotConfigured && h.Push.APNS.Sandbox == contract.APNsStateNotConfigured:
		comps["apns"] = comp(contract.ComponentStateDegraded, "[apns] is configured but no provider key is imported")
		comps["live_activity"] = comp(contract.ComponentStateDegraded, "depends on APNs")
	default:
		comps["apns"] = comp(contract.ComponentStateHealthy, "")
		if d.LiveActivityOn != nil && !d.LiveActivityOn() {
			comps["live_activity"] = comp(contract.ComponentStateUnsupported, "disabled in config")
		} else {
			comps["live_activity"] = comp(contract.ComponentStateHealthy, "")
		}
	}
}

func (r *Reporter) config(comps map[string]contract.HealthComponent) {
	m := r.d.Config
	if m == nil {
		return
	}
	st := m.State()
	switch {
	case st.LastError != "":
		comps["config"] = comp(contract.ComponentStateDegraded, "the last reload failed and the previous configuration is still active: "+st.LastError)
	case len(st.RestartRequired) > 0:
		comps["config"] = comp(contract.ComponentStateDegraded, "restart required to apply: "+strings.Join(st.RestartRequired, ", "))
	case r.d.Settings != nil && r.d.Settings.LoadErr != "":
		comps["config"] = comp(contract.ComponentStateDegraded, r.d.Settings.LoadErr)
	default:
		comps["config"] = comp(contract.ComponentStateHealthy, "")
	}
}

func (r *Reporter) audit(ctx context.Context, q store.Querier, comps map[string]contract.HealthComponent) {
	var n int
	if err := q.QueryRowContext(ctx, `SELECT count(*) FROM audit_log`).Scan(&n); err != nil {
		comps["audit"] = comp(contract.ComponentStateUnavailable, "the audit log cannot be read")
		return
	}
	comps["audit"] = comp(contract.ComponentStateHealthy, itoa(n)+" records")
}

func (r *Reporter) devices(ctx context.Context, q store.Querier, comps map[string]contract.HealthComponent) {
	devs, err := store.Devices.List(ctx, q)
	if err != nil {
		comps["devices"] = comp(contract.ComponentStateUnavailable, "cannot read devices")
		return
	}
	active := 0
	for _, d := range devs {
		if d.Active() {
			active++
		}
	}
	comps["devices"] = comp(contract.ComponentStateHealthy, itoa(active)+" paired")
}

func (r *Reporter) retention(ctx context.Context, q store.Querier, now time.Time, comps map[string]contract.HealthComponent) {
	days := 30
	if r.d.Config != nil && r.d.Config.Current() != nil {
		days = r.d.Config.Current().Privacy.RetentionEventsDays
	}
	var oldest *int64
	if err := q.QueryRowContext(ctx, `SELECT min(received_at) FROM events`).Scan(&oldest); err != nil {
		comps["retention"] = comp(contract.ComponentStateUnavailable, "cannot read events")
		return
	}
	if oldest != nil && now.Sub(time.UnixMilli(*oldest)) > time.Duration(2*days)*24*time.Hour {
		comps["retention"] = comp(contract.ComponentStateDegraded, "the pruner is behind: events older than twice the retention window exist")
		return
	}
	comps["retention"] = comp(contract.ComponentStateHealthy, "")
}

// ---------------------------------------------------------------- Claude hook installation probe (read-only)

// subscribed is §2.2's list of hook events.
var subscribed = []string{"SessionStart", "SessionEnd", "UserPromptSubmit", "PreToolUse", "PostToolUse", "PostToolUseFailure", "PermissionRequest", "PermissionDenied",
	"Notification", "Stop", "StopFailure", "SubagentStart", "SubagentStop", "CwdChanged", "PreCompact"}

// SettingsProbe reads ~/.claude/settings.json (hook entries only; nothing else is retained) and reports which of the
// subscribed events have a `vector hook` command.
func SettingsProbe(path string) func() (bool, []string) {
	return func() (bool, []string) {
		b, err := os.ReadFile(path)
		if err != nil {
			return false, append([]string(nil), subscribed...)
		}
		var doc struct {
			Hooks map[string][]struct {
				Hooks []struct {
					Command string   `json:"command"`
					Args    []string `json:"args"`
				} `json:"hooks"`
			} `json:"hooks"`
		}
		if json.Unmarshal(b, &doc) != nil {
			return false, append([]string(nil), subscribed...)
		}
		var missing []string
		for _, ev := range subscribed {
			found := false
			for _, g := range doc.Hooks[ev] {
				for _, h := range g.Hooks {
					if strings.Contains(filepath.Base(strings.Fields(h.Command + " x")[0]), "vector") && (strings.Contains(h.Command, " hook") || containsStr(h.Args, "hook")) {
						found = true
					}
				}
			}
			if !found {
				missing = append(missing, ev)
			}
		}
		return len(missing) < len(subscribed), missing
	}
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}
