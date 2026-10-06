package api

import (
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/store"
)

// buildHealth assembles GET /health (§14). The API fills what the store knows (daemon, sessions, routes, parse
// errors); Config.Health fills the rest (presence, Tailscale, Claude install, APNs, Live Activity). A storage fault
// degrades the answer instead of failing it: reads keep working and the flag says so.
func (s *Server) buildHealth(c *call) (contract.Health, *apiError) {
	now := s.now()
	q := s.st.Read()
	h := contract.Health{
		Daemon:    contract.HealthDaemon{Version: s.cfg.Version, StartedAt: contract.FromTime(s.cfg.StartedAt), UptimeS: int(now.Sub(s.cfg.StartedAt).Seconds()), DB: contract.DaemonDBOk},
		Mac:       contract.HealthMac{Presence: contract.PresenceStateAway},
		Tailscale: contract.HealthTailscale{Serve: contract.ServeStateNotConfigured},
		Claude:    contract.HealthClaude{HooksMissing: []string{}},
		Push: contract.HealthPush{
			APNS:         contract.HealthAPNs{Production: contract.APNsStateNotConfigured, Sandbox: contract.APNsStateNotConfigured},
			LiveActivity: contract.HealthLiveActivity{State: contract.LiveActivityStateNone},
		},
	}
	if h.Daemon.UptimeS < 0 {
		h.Daemon.UptimeS = 0
	}
	if s.st.Degraded() {
		h.Daemon.DB = contract.DaemonDBDegraded
		t := true
		h.Degraded = &t
	}
	since := now.Add(-24 * time.Hour).UnixMilli()
	if n, err := store.Events.CountTypeSince(c.ctx, q, "hook.parse_error", since); err == nil {
		h.Claude.ParseErrors24h = n
	}
	if n, err := store.Events.CountTypeSince(c.ctx, q, "claude.unknown_event", since); err == nil {
		h.Claude.UnknownEvents24h = n
	}
	counts, err := store.Sessions.CountByStatus(c.ctx, q)
	if err != nil {
		return h, errInternal("internal error")
	}
	for st, n := range counts {
		if st != contract.SessionStatusEnded {
			h.Sessions.Live += n
		}
	}
	h.Sessions.Working = counts[contract.SessionStatusWorking]
	h.Sessions.AwaitingPermission = counts[contract.SessionStatusAwaitingPermission]
	h.Sessions.Lost = counts[contract.SessionStatusLost]

	devs, err := store.Devices.List(c.ctx, q)
	if err != nil {
		return h, errInternal("internal error")
	}
	for _, d := range devs {
		if !d.Active() {
			continue
		}
		switch s.route(d.ID) {
		case contract.AlertRouteAPNS:
			h.Push.Routes.APNS++
		case contract.AlertRouteForeground:
			h.Push.Routes.Foreground++
		default:
			h.Push.Routes.None++
		}
		if regs, err := store.APNsRegistrations.Active(c.ctx, q, d.ID, "alert"); err == nil {
			h.Push.AlertRegistrations += len(regs)
		}
	}
	if s.cfg.Health != nil {
		s.cfg.Health.Fill(c.ctx, &h)
	}
	if h.Claude.HooksMissing == nil {
		h.Claude.HooksMissing = []string{}
	}
	return h, nil
}
