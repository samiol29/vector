package api

import (
	"context"
	"net/http"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// emit publishes a daemon event best-effort: an event that cannot be stored must never fail the request that caused it.
func (s *Server) emit(c *call, typ string, data any, opts ...events.Option) {
	if s.cfg.Emitter == nil {
		return
	}
	if _, err := s.cfg.Emitter.Emit(c.ctx, typ, data, opts...); err != nil {
		s.log.Warn("api: emit event", "type", typ, "err", err)
	}
}

// POST /auth/pair
func (c *call) pair() *apiError {
	var req contract.PairRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	resp, err := c.s.auth.Pair(c.ctx, req, c.origin)
	if err != nil {
		return fromAuth(err)
	}
	purpose := string(contract.KeyPurposeApproval)
	c.s.emit(c, "device.paired", contract.DataDevice{DeviceName: req.DeviceName, KeyPurpose: &purpose})
	return c.json(http.StatusOK, resp)
}

// POST /auth/challenge
func (c *call) challenge() *apiError {
	var req contract.ChallengeRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	if req.DeviceID == "" || len(req.DeviceID) > 64 {
		return errInvalid("device_id is required")
	}
	if !c.s.lim.Challenges.Allow(req.DeviceID) {
		e := errRate(6)
		c.s.deny(c.r, "", "api.rate_limited", e, map[string]any{"route": "POST /auth/challenge", "scope": "device_id"})
		return e
	}
	ch, err := c.s.auth.IssueChallenge(c.ctx, req.DeviceID, req.Purpose)
	if err != nil {
		return fromAuth(err)
	}
	return c.json(http.StatusOK, ch)
}

// POST /auth/session
func (c *call) session() *apiError {
	var req contract.SessionRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	resp, err := c.s.auth.Session(c.ctx, req, c.origin)
	if err != nil {
		return fromAuth(err)
	}
	return c.json(http.StatusOK, resp)
}

// POST /auth/rekey-approval
func (c *call) rekeyApproval() *apiError {
	var req contract.RekeyRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	if err := c.s.auth.RekeyApproval(c.ctx, c.p, req, c.origin); err != nil {
		return fromAuth(err)
	}
	purpose := string(contract.KeyPurposeApproval)
	c.s.emit(c, "device.approval_rekeyed", contract.DataDevice{DeviceName: c.p.Device.Name, KeyPurpose: &purpose})
	return c.ack()
}

// POST /auth/logout
func (c *call) logout() *apiError {
	if err := c.s.auth.Logout(c.ctx, c.p); err != nil {
		return fromAuth(err)
	}
	c.s.broker.DisconnectToken(c.p.TokenID)
	return c.ack()
}

// GET /auth/me
func (c *call) me() *apiError {
	v := newViews(c.ctx, c.s.st.Read())
	d, keys, err := v.deviceView(c.p.Device, c.s.route(c.p.DeviceID))
	if err != nil {
		return errInternal("internal error")
	}
	return c.json(http.StatusOK, contract.Me{Device: d, Scopes: d.Scopes, ApprovalKey: v.keyStatus(keys, contract.KeyPurposeApproval),
		DeviceKey: v.keyStatus(keys, contract.KeyPurposeDevice), TokenExpiresAt: contract.FromTime(c.p.ExpiresAt)})
}

// route is the alert route for a device (§0.1).
func (s *Server) route(deviceID string) contract.AlertRoute {
	if s.cfg.AlertRoute != nil {
		return s.cfg.AlertRoute(deviceID)
	}
	if s.broker.Streams(deviceID) > 0 {
		return contract.AlertRouteForeground
	}
	return contract.AlertRouteNone
}

// Deliverable implements arbiter.Routes (§7.2): is there a device with the approve scope, an unrevoked approval key and
// an alert route other than `none`? Request holds depend on it, so a daemon with no reachable phone never holds.
func (s *Server) Deliverable(ctx context.Context) bool {
	q := s.st.Read()
	devs, err := store.Devices.List(ctx, q)
	if err != nil {
		return false
	}
	for _, d := range devs {
		if !d.Active() || !d.HasScope(contract.ScopeApprove) || s.route(d.ID) == contract.AlertRouteNone {
			continue
		}
		if _, err := store.DeviceKeys.Active(ctx, q, d.ID, contract.KeyPurposeApproval); err == nil {
			return true
		}
	}
	return false
}
