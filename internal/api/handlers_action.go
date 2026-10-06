package api

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"database/sql"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// signatureRejections are the decision failures that raise device.signature_rejected (§9.2).
var signatureRejections = map[contract.ErrorCode]string{
	contract.ErrorCodeBadSignature:     "bad_signature",
	contract.ErrorCodeWrongKey:         "wrong_key",
	contract.ErrorCodeChallengeExpired: "challenge_expired",
	contract.ErrorCodeInputChanged:     "input_changed",
	contract.ErrorCodeClock:            "clock",
}

func (c *call) writable() *apiError {
	if c.s.st.Degraded() {
		return errUnavailable("storage is degraded; writes are unavailable")
	}
	return nil
}

// POST /permissions/{id}/decision (§7.3.1, §7.4). Verification, challenge consumption and the arbiter's compare-and-set
// run in one writer job inside auth.Decide; a 409 therefore leaves the challenge usable and carries the request's
// current state.
func (c *call) decide() *apiError {
	id, e := c.idParam("id")
	if e != nil {
		return e
	}
	key, e := idempotencyKey(c.r)
	if e != nil {
		return e
	}
	var req contract.DecisionRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	if req.Statement == "" || req.Signature == "" {
		return errBad("statement and signature are required")
	}
	if c.s.cfg.Arbiter == nil {
		return errUnavailable("the permission arbiter is not running")
	}
	if e := c.writable(); e != nil {
		return e
	}
	if !c.s.lim.Decisions.Allow(c.p.DeviceID) {
		e := errRate(6)
		c.s.deny(c.r, c.p.DeviceID, "api.rate_limited", e, map[string]any{"route": "POST /permissions/{id}/decision", "scope": "decisions"})
		return e
	}
	in := auth.DecisionInput{Principal: c.p, RequestID: id, Statement: req.Statement, Signature: req.Signature, Note: req.Note, IdempotencyKey: key, Origin: c.origin}
	v, err := c.s.auth.Decide(c.ctx, in, c.s.cfg.Arbiter.ApplyDecision)
	if err != nil {
		ae := fromAuth(err)
		if reason, ok := signatureRejections[ae.code]; ok {
			c.s.emit(c, "device.signature_rejected", contract.DataSignatureRejected{Device: c.p.Device.Name, Reason: reason})
		}
		if ae.status == http.StatusConflict {
			if r, gerr := store.PermissionRequests.Get(c.ctx, c.s.st.Read(), id); gerr == nil {
				ae.current = newViews(c.ctx, c.s.st.Read()).permission(r)
			}
		}
		return ae
	}
	if !v.Replay {
		c.s.cfg.Arbiter.Settled(c.ctx, v)
	}
	r, err := store.PermissionRequests.Get(c.ctx, c.s.st.Read(), id)
	if err != nil {
		return errInternal("internal error")
	}
	return c.json(http.StatusOK, contract.DecisionResult{Permission: newViews(c.ctx, c.s.st.Read()).permission(r)})
}

// POST /checks/{check_id}/run
func (c *call) runCheck() *apiError {
	id := c.r.PathValue("check_id")
	key, e := idempotencyKey(c.r)
	if e != nil {
		return e
	}
	body, e := readBody(c.r)
	if e != nil {
		return e
	}
	var empty map[string]json.RawMessage
	if e := decodeBytes(body, &empty); e != nil {
		return e
	}
	def, err := store.CheckDefinitions.Get(c.ctx, c.s.st.Read(), id)
	if err != nil {
		return notFoundErr(err, "check")
	}
	if !def.RemoteTrigger {
		return errForbidden("this check cannot be triggered remotely")
	}
	if c.s.cfg.Checks == nil {
		return errUnavailable("the check runner is not running")
	}
	cacheKey := c.p.DeviceID + "|" + id + "|" + key
	if ent, found, mismatch := c.s.idem.lookup(cacheKey, body); found {
		if mismatch {
			return errInvalid("Idempotency-Key was used with a different request")
		}
		setCommon(c.w)
		c.w.WriteHeader(ent.status)
		_, _ = c.w.Write(ent.resp)
		return nil
	}
	if e := c.writable(); e != nil {
		return e
	}
	runID, err := c.s.cfg.Checks.Run(c.ctx, id, contract.CheckTriggerPhone)
	if err != nil {
		switch {
		case errors.Is(err, ErrCheckBusy):
			return errConflict("the check is already running", nil)
		case errors.Is(err, checks.ErrNotRemote):
			return errForbidden("this check cannot be triggered remotely")
		case errors.Is(err, checks.ErrUnknownCheck):
			return errNotFound("no such check")
		case errors.Is(err, checks.ErrClosed), errors.Is(err, store.ErrDegraded):
			return errUnavailable("the check runner is not available")
		}
		c.s.log.Error("api: run check", "check", id, "err", err)
		return errInternal("internal error")
	}
	run, err := store.CheckRuns.Get(c.ctx, c.s.st.Read(), runID)
	if err != nil {
		return errInternal("internal error")
	}
	b, _ := json.Marshal(contract.RunCheckResponse{Run: checkRunView(run)})
	b = append(b, '\n')
	c.s.idem.store(cacheKey, body, http.StatusOK, b)
	setCommon(c.w)
	c.w.WriteHeader(http.StatusOK)
	_, _ = c.w.Write(b)
	return nil
}

// POST /checks/runs/{id}/cancel
func (c *call) cancelRun() *apiError {
	id, e := c.idParam("id")
	if e != nil {
		return e
	}
	run, err := store.CheckRuns.Get(c.ctx, c.s.st.Read(), id)
	if err != nil {
		return notFoundErr(err, "check run")
	}
	if c.s.cfg.Checks == nil {
		return errUnavailable("the check runner is not running")
	}
	if run.State != contract.CheckStateQueued && run.State != contract.CheckStateRunning {
		return errConflict("the run already finished", checkRunView(run))
	}
	if err := c.s.cfg.Checks.Cancel(c.ctx, id); err != nil {
		switch {
		case errors.Is(err, checks.ErrUnknownRun):
			return errNotFound("no such check run")
		case errors.Is(err, checks.ErrNotCancellable):
			return errConflict("the run already finished", nil)
		}
		c.s.log.Error("api: cancel run", "run", id, "err", err)
		return errInternal("internal error")
	}
	return c.ack()
}

// ---------------------------------------------------------------- admin

// adminActions is the closed set of signed admin actions (docs/api.md §4.2).
var adminActions = map[string]bool{"project.settings": true, "settings.privacy": true, "device.revoke": true}

// POST /admin/challenge
func (c *call) adminChallenge() *apiError {
	var req contract.AdminChallengeRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	if !adminActions[req.Action] {
		return errInvalid("unknown admin action")
	}
	if !c.s.lim.Challenges.Allow(c.p.DeviceID) {
		e := errRate(6)
		c.s.deny(c.r, c.p.DeviceID, "api.rate_limited", e, map[string]any{"route": "POST /admin/challenge", "scope": "challenges"})
		return e
	}
	ch, err := c.s.auth.IssueAdminChallenge(c.ctx, c.p, req.Action, req.Target)
	if err != nil {
		return fromAuth(err)
	}
	return c.json(http.StatusOK, ch)
}

// settingsParam extracts the raw `settings` member: the signed params hash covers exactly these bytes (canonicalised).
func settingsParam(raw []byte) (json.RawMessage, *apiError) {
	var env struct {
		Settings json.RawMessage `json:"settings"`
	}
	if e := decodeBytes(raw, &env); e != nil {
		return nil, e
	}
	if len(env.Settings) == 0 {
		return nil, errBad("settings is required")
	}
	return env.Settings, nil
}

// PUT /projects/{id}/settings
func (c *call) putProjectSettings() *apiError {
	id, e := c.idParam("id")
	if e != nil {
		return e
	}
	raw, e := readBody(c.r)
	if e != nil {
		return e
	}
	var req contract.ProjectSettingsRequest
	if e := decodeBytes(raw, &req); e != nil {
		return e
	}
	params, e := settingsParam(raw)
	if e != nil {
		return e
	}
	if req.Statement == "" || req.Signature == "" {
		return errBad("statement and signature are required")
	}
	if req.Settings.ApprovalPolicy != nil && !req.Settings.ApprovalPolicy.Valid() {
		return errInvalid("unknown approval_policy")
	}
	if _, err := store.Projects.ByID(c.ctx, c.s.st.Read(), id); err != nil {
		return notFoundErr(err, "project")
	}
	if e := c.writable(); e != nil {
		return e
	}
	in := auth.AdminInput{Principal: c.p, Action: "project.settings", Target: id, Params: params, Statement: req.Statement, Signature: req.Signature, Origin: c.origin}
	err := c.s.auth.Admin(c.ctx, in, func(ctx context.Context, tx *sql.Tx, _ auth.AdminVerified) *auth.Error {
		ps := store.ProjectSettings{Pinned: req.Settings.Pinned, PRTracking: req.Settings.PrTracking, ApprovalPolicy: req.Settings.ApprovalPolicy}
		if err := store.Projects.UpdateSettings(ctx, tx, id, ps, c.s.now().UnixMilli()); err != nil {
			return &auth.Error{Status: http.StatusInternalServerError, Code: contract.ErrorCodeInternal, Message: err.Error()}
		}
		return nil
	})
	if err != nil {
		return fromAuth(err)
	}
	p, err := store.Projects.ByID(c.ctx, c.s.st.Read(), id)
	if err != nil {
		return errInternal("internal error")
	}
	pv, err := newViews(c.ctx, c.s.st.Read()).projectView(p)
	if err != nil {
		return errInternal("internal error")
	}
	return c.json(http.StatusOK, pv)
}

// PUT /settings/notifications (admin scope, no signature)
func (c *call) putNotifications() *apiError {
	var n contract.NotificationSettings
	if e := decode(c.r, &n); e != nil {
		return e
	}
	if e := validateNotifications(&n); e != nil {
		return e
	}
	if err := c.s.cfg.Settings.PutNotifications(n); err != nil {
		return errInternal("internal error")
	}
	c.s.auditOK(c, "settings.notifications", "notifications")
	return c.json(http.StatusOK, c.s.cfg.Settings.View().Notifications)
}

// PUT /settings/privacy (approval-key signed)
func (c *call) putPrivacy() *apiError {
	raw, e := readBody(c.r)
	if e != nil {
		return e
	}
	var req contract.PrivacySettingsRequest
	if e := decodeBytes(raw, &req); e != nil {
		return e
	}
	params, e := settingsParam(raw)
	if e != nil {
		return e
	}
	if req.Statement == "" || req.Signature == "" {
		return errBad("statement and signature are required")
	}
	if e := validatePrivacy(req.Settings); e != nil {
		return e
	}
	if e := c.writable(); e != nil {
		return e
	}
	in := auth.AdminInput{Principal: c.p, Action: "settings.privacy", Target: "privacy", Params: params, Statement: req.Statement, Signature: req.Signature, Origin: c.origin}
	if err := c.s.auth.Admin(c.ctx, in, func(context.Context, *sql.Tx, auth.AdminVerified) *auth.Error { return nil }); err != nil {
		return fromAuth(err)
	}
	if err := c.s.cfg.Settings.PutPrivacy(req.Settings); err != nil {
		return errInternal("internal error")
	}
	return c.json(http.StatusOK, c.s.cfg.Settings.View().Privacy)
}

// GET /devices
func (c *call) listDevices() *apiError {
	list, err := store.Devices.List(c.ctx, c.s.st.Read())
	if err != nil {
		return errInternal("internal error")
	}
	v := newViews(c.ctx, c.s.st.Read())
	out := contract.DeviceList{Devices: make([]contract.Device, 0, len(list))}
	for _, d := range list {
		route := contract.AlertRouteNone
		if d.Active() {
			route = c.s.route(d.ID)
		}
		dv, _, err := v.deviceView(d, route)
		if err != nil {
			return errInternal("internal error")
		}
		out.Devices = append(out.Devices, dv)
	}
	return c.json(http.StatusOK, out)
}

// DELETE /devices/{id}: body {statement, signature} (AdminActionRequest); params_sha256 is the hash of {}.
func (c *call) revokeDevice() *apiError {
	id, e := c.idParam("id")
	if e != nil {
		return e
	}
	var req contract.AdminActionRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	if req.Statement == "" || req.Signature == "" {
		return errBad("statement and signature are required")
	}
	target, err := store.Devices.Get(c.ctx, c.s.st.Read(), id)
	if err != nil {
		return notFoundErr(err, "device")
	}
	if e := c.writable(); e != nil {
		return e
	}
	in := auth.AdminInput{Principal: c.p, Action: "device.revoke", Target: id, Params: json.RawMessage(`{}`), Statement: req.Statement, Signature: req.Signature, Origin: c.origin}
	err = c.s.auth.Admin(c.ctx, in, func(ctx context.Context, tx *sql.Tx, _ auth.AdminVerified) *auth.Error {
		if err := c.s.auth.RevokeDeviceTx(ctx, tx, id, "revoked_by_admin"); err != nil {
			return &auth.Error{Status: http.StatusInternalServerError, Code: contract.ErrorCodeInternal, Message: err.Error()}
		}
		return nil
	})
	if err != nil {
		return fromAuth(err)
	}
	c.s.broker.DisconnectDevice(id)
	if c.s.cfg.OnDeviceRevoked != nil {
		c.s.cfg.OnDeviceRevoked(c.ctx, id)
	}
	c.s.emit(c, "device.revoked", contract.DataDevice{DeviceName: target.Name})
	return c.ack()
}

// auditOK records a successful unsigned admin change.
func (s *Server) auditOK(c *call, action, target string) {
	err := s.auth.RecordAttempt(c.ctx, auth.Attempt{DeviceID: c.p.DeviceID, Action: "admin." + action, Target: target, Result: "ok", Origin: c.origin})
	if err != nil {
		s.log.Warn("api: audit", "err", err)
	}
}

// ---------------------------------------------------------------- push registration

func validHex(s string, max int) bool {
	if s == "" || len(s) > max {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (c *call) needAPNs() *apiError {
	if !c.s.cfg.APNsConfigured {
		return errConflict("APNs is not configured (route apns is unavailable on this Mac)", nil)
	}
	return nil
}

// POST|DELETE /push/apns
func (c *call) pushAPNs(remove bool) *apiError {
	var req contract.PushAPNsRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	if req.Kind != contract.PushKindAlert && req.Kind != contract.PushKindLAPushToStart {
		return errInvalid("kind must be alert or la_push_to_start")
	}
	if !req.Environment.Valid() || !validHex(req.Token, 512) || req.Topic == "" || len(req.Topic) > 200 {
		return errInvalid("token must be hex, environment sandbox or production, topic is required")
	}
	if e := c.needAPNs(); e != nil {
		return e
	}
	if e := c.writable(); e != nil {
		return e
	}
	now := c.s.now().UnixMilli()
	err := c.s.st.WriteNow(c.ctx, func(ctx context.Context, tx *sql.Tx) error {
		if remove {
			regs, err := store.APNsRegistrations.Active(ctx, tx, c.p.DeviceID, string(req.Kind))
			if err != nil {
				return err
			}
			for _, r := range regs {
				if r.Token == req.Token {
					if err := store.APNsRegistrations.Invalidate(ctx, tx, r.ID, "unregistered_by_app", now); err != nil {
						return err
					}
				}
			}
			return nil
		}
		_, err := store.APNsRegistrations.Register(ctx, tx, store.APNsRegistration{ID: events.NewID(c.s.now()), DeviceID: c.p.DeviceID, Kind: string(req.Kind), Token: req.Token,
			Environment: req.Environment, Topic: req.Topic}, now)
		return err
	})
	if err != nil {
		return fromAuth(err)
	}
	return c.ack()
}

// POST|DELETE /push/live-activity
func (c *call) pushLiveActivity(remove bool) *apiError {
	var req contract.PushLiveActivityRequest
	if e := decode(c.r, &req); e != nil {
		return e
	}
	if !isULIDish(req.LiveActivityID) || !isULIDish(req.ActivityID) || !req.Environment.Valid() || !validHex(req.UpdateToken, 512) {
		return errInvalid("live_activity_id, activity_id, environment and a hex update_token are required")
	}
	if e := c.needAPNs(); e != nil {
		return e
	}
	if e := c.writable(); e != nil {
		return e
	}
	now := c.s.now()
	var notYours bool
	err := c.s.st.WriteNow(c.ctx, func(ctx context.Context, tx *sql.Tx) error {
		la, err := store.LiveActivities.Get(ctx, tx, req.LiveActivityID)
		switch {
		case errors.Is(err, store.ErrNotFound):
			if remove {
				return nil
			}
			act := req.ActivityID
			la = store.LiveActivity{ID: req.LiveActivityID, DeviceID: c.p.DeviceID, ActivityID: &act, StartedVia: contract.StartedViaApp, State: "active",
				StartedAt: now.UnixMilli(), RotateAt: now.Add(7*time.Hour + 45*time.Minute).UnixMilli()}
			if err := store.LiveActivities.Insert(ctx, tx, la); err != nil {
				return err
			}
		case err != nil:
			return err
		case la.DeviceID != c.p.DeviceID:
			notYours = true
			return nil
		}
		if remove {
			regs, err := store.APNsRegistrations.Active(ctx, tx, c.p.DeviceID, "la_update")
			if err != nil {
				return err
			}
			for _, r := range regs {
				if r.LiveActivityID != nil && *r.LiveActivityID == la.ID && r.Token == req.UpdateToken {
					if err := store.APNsRegistrations.Invalidate(ctx, tx, r.ID, "unregistered_by_app", now.UnixMilli()); err != nil {
						return err
					}
				}
			}
			if la.State != "ended" {
				return store.LiveActivities.End(ctx, tx, la.ID, "user_dismissed", now.UnixMilli())
			}
			return nil
		}
		if la.ActivityID == nil || *la.ActivityID != req.ActivityID {
			act := req.ActivityID
			la.ActivityID = &act
			if err := store.LiveActivities.Update(ctx, tx, la); err != nil {
				return err
			}
		}
		id := la.ID
		_, err = store.APNsRegistrations.Register(ctx, tx, store.APNsRegistration{ID: events.NewID(now), DeviceID: c.p.DeviceID, Kind: "la_update", Token: req.UpdateToken,
			Environment: req.Environment, Topic: "live-activity", LiveActivityID: &id}, now.UnixMilli())
		return err
	})
	if err != nil {
		return fromAuth(err)
	}
	if notYours {
		return errNotFound("no such live activity")
	}
	return c.ack()
}

// PUT /push/capabilities
func (c *call) putCapabilities() *apiError {
	var cap contract.Capabilities
	if e := decode(c.r, &cap); e != nil {
		return e
	}
	if c.s.cfg.Capabilities != nil {
		c.s.cfg.Capabilities.OnCapabilities(c.p.DeviceID, cap)
	}
	return c.ack()
}
