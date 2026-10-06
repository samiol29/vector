package notify

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/arbiter"
	"github.com/samiol29/vector/internal/checks"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Sender is apns.Client's Send; nil means APNs is not configured (the free team): nothing is ever sent.
type Sender interface {
	Send(ctx context.Context, r apns.Request) (apns.Response, error)
}

// PushKeys returns a device's AES push key by its Keychain reference (auth.SecretStore satisfies it).
type PushKeys interface {
	Get(ref string) ([]byte, error)
}

// Presence is internal/presence's Active.
type Presence interface{ Active() bool }

// SettingsView is the notification part of GET /settings (api.SettingsStore satisfies it).
type SettingsView interface{ View() contract.SettingsView }

// Routes gives a device's alert route (Router satisfies it).
type Routes interface {
	Route(deviceID string) contract.AlertRoute
}

// Publisher receives committed events.
type Publisher interface {
	Publish(e contract.EventEnvelope)
}

// Config wires a Service. Store, Settings and Routes are required; Sender nil is the free-tier configuration.
type Config struct {
	Store    *store.Store
	Sender   Sender
	Keys     PushKeys
	Presence Presence
	Settings SettingsView
	Routes   Routes
	Caps     *Capabilities // for time_sensitive_allowed
	Topic    string        // the app's bundle id (apns-topic for alerts)
	Publish  Publisher
	Now      func() time.Time
	Location *time.Location
	NewID    func(time.Time) string
	Logger   *slog.Logger
}

// Service implements arbiter.Notifier and checks.Notifier and observes events.
type Service struct {
	cfg Config
	log *slog.Logger
	wg  sync.WaitGroup
}

// New builds a Service.
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Location == nil {
		cfg.Location = time.Local
	}
	if cfg.NewID == nil {
		cfg.NewID = events.NewID
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{cfg: cfg, log: cfg.Logger}
}

// Wait blocks until in-flight deliveries finish (shutdown, tests).
func (s *Service) Wait() { s.wg.Wait() }

var (
	_ arbiter.Notifier = (*Service)(nil)
	_ checks.Notifier  = (*Service)(nil)
)

// ---------------------------------------------------------------- typed entry points

func (s *Service) project(ctx context.Context, id string) string {
	if id == "" {
		return ""
	}
	if p, err := store.Projects.ByID(ctx, s.cfg.Store.Read(), id); err == nil {
		return p.Name
	}
	return ""
}

// Requested implements arbiter.Notifier: a request entered `pending` with hold > 0 (§13.2 permission_needed).
func (s *Service) Requested(ctx context.Context, r arbiter.RequestInfo) {
	name := r.ProjectName
	if name == "" {
		name = s.project(ctx, r.ProjectID)
	}
	body := clip(r.Tool, 40)
	if r.Summary != "" {
		body = clip(r.Tool+": "+r.Summary, maxBody)
	}
	s.handle(ctx, Intent{Kind: PermissionNeeded, DedupeKey: "permission_needed:" + r.ID, SessionID: r.SessionID, ProjectID: r.ProjectID, Project: name, RequestID: r.ID,
		Title: withProject("Permission needed", name), Body: body, Link: link("permissions", r.ID), Collapse: "perm-" + r.ID, Expires: r.ExpiresAt})
}

// Resolved implements arbiter.Notifier: a request this phone was alerted about is no longer waiting. It replaces the
// original alert (same collapse id) and is only sent if the original was delivered.
func (s *Service) Resolved(ctx context.Context, id string, state contract.PermissionState, reason *contract.ReleaseReason) {
	r, err := store.PermissionRequests.Get(ctx, s.cfg.Store.Read(), id)
	if err != nil {
		return
	}
	orig, err := s.notification(ctx, "permission_needed:"+id)
	if err != nil || orig.DeliveredCount == 0 {
		return
	}
	body := "No longer waiting"
	switch {
	case state == contract.PermissionStateDelivered:
		body = "Delivered to Claude Code"
	case state == contract.PermissionStateAbandoned:
		body = "The session ended"
	case reason != nil:
		switch *reason {
		case contract.ReleaseReasonTimeout:
			body = "Timed out — answer in Claude app"
		case contract.ReleaseReasonNativeAnswered:
			body = "Answered in the terminal"
		case contract.ReleaseReasonPresence:
			body = "Answered at the Mac"
		}
	}
	proj := ""
	sid := r.SessionID
	if sess, err := store.Sessions.ByID(ctx, s.cfg.Store.Read(), sid); err == nil && sess.ProjectID != nil {
		proj = s.project(ctx, *sess.ProjectID)
	}
	s.handle(ctx, Intent{Kind: PermissionResolved, DedupeKey: "permission_resolved:" + id, SessionID: sid, Project: proj, RequestID: id,
		Title: withProject("Permission resolved", proj), Body: body, Link: link("permissions", id), Collapse: "perm-" + id, Expires: s.cfg.Now().Add(5 * time.Minute)})
}

// CheckFailed implements checks.Notifier. Only a real run that failed or timed out notifies (§12.2); passive
// observations, cancellations and successes never do, whatever the caller passes.
func (s *Service) CheckFailed(ctx context.Context, def checks.Definition, run store.CheckRun) {
	if run.Trigger == contract.CheckTriggerObservedClaude || (run.State != contract.CheckStateFailed && run.State != contract.CheckStateTimedOut) {
		return
	}
	verb := "failed"
	if run.State == contract.CheckStateTimedOut {
		verb = "timed out"
	}
	s.handle(ctx, Intent{Kind: CheckFailed, DedupeKey: "check_failed:" + run.ID, ProjectID: run.ProjectID, Project: def.ProjectName,
		Title: withProject("Check "+verb, def.ProjectName), Body: clip(def.Name+" "+verb, maxBody), Link: link("projects", run.ProjectID)})
}

// Observe turns the event types of §13.2 into alerts. Everything else is ignored.
func (s *Service) Observe(e contract.EventEnvelope) {
	switch e.Type {
	case contract.EventTypeTurnCompleted, contract.EventTypeTurnFailed, contract.EventTypeSessionProcessLost, contract.EventTypeDaemonCrashRecovered:
	default:
		return
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		s.observe(ctx, e)
	}()
}

func (s *Service) observe(ctx context.Context, e contract.EventEnvelope) {
	sid, pid := "", ""
	if e.SessionID != nil {
		sid = *e.SessionID
	}
	if e.ProjectID != nil {
		pid = *e.ProjectID
	}
	name := s.project(ctx, pid)
	switch e.Type {
	case contract.EventTypeTurnCompleted:
		var d contract.DataTurnCompleted
		_ = jsonUnmarshal(e.Data, &d)
		dur := time.Duration(0)
		if d.DurationMs != nil {
			dur = time.Duration(*d.DurationMs) * time.Millisecond
		}
		// no message preview: it is local-only (§9.2)
		s.handle(ctx, Intent{Kind: TurnCompleted, DedupeKey: "turn_completed:" + e.ID, SessionID: sid, ProjectID: pid, Project: name, Duration: dur,
			Title: withProject("Turn completed", name), Body: "Claude finished", Link: link("sessions", sid)})
	case contract.EventTypeTurnFailed:
		var d contract.DataTurnFailed
		_ = jsonUnmarshal(e.Data, &d)
		s.handle(ctx, Intent{Kind: TurnFailed, DedupeKey: "turn_failed:" + e.ID, SessionID: sid, ProjectID: pid, Project: name,
			Title: withProject("Turn failed", name), Body: clip("Error: "+d.ErrorType, maxBody), Link: link("sessions", sid)})
	case contract.EventTypeSessionProcessLost:
		var d contract.DataSessionProcessLost
		_ = jsonUnmarshal(e.Data, &d)
		if d.LastStatus != contract.SessionStatusWorking && d.LastStatus != contract.SessionStatusAwaitingPermission {
			return // §13.2: only a session that was working or awaiting
		}
		s.handle(ctx, Intent{Kind: SessionLost, DedupeKey: "session_lost:" + e.ID, SessionID: sid, ProjectID: pid, Project: name,
			Title: withProject("Session lost", name), Body: "Claude Code stopped responding", Link: link("sessions", sid), Collapse: "lost-" + sid})
	case contract.EventTypeDaemonCrashRecovered:
		s.handle(ctx, Intent{Kind: DaemonCrash, DedupeKey: "daemon_crash:" + e.ID, Title: "Vector restarted", Body: "The daemon recovered from a crash", Link: "vector://sessions", Collapse: "crash"})
	}
}

// ---------------------------------------------------------------- decision and delivery

func (s *Service) notification(ctx context.Context, dedupe string) (store.Notification, error) {
	var id string
	if err := s.cfg.Store.Read().QueryRowContext(ctx, `SELECT id FROM notifications WHERE dedupe_key=?`, dedupe).Scan(&id); err != nil {
		return store.Notification{}, err
	}
	return store.Notifications.Get(ctx, s.cfg.Store.Read(), id)
}

// handle records the notification (dedupe), applies suppression, and delivers to the devices on route apns.
func (s *Service) handle(ctx context.Context, in Intent) {
	defer func() {
		if r := recover(); r != nil {
			s.log.Error("notify: panic", "kind", in.Kind, "panic", r)
		}
	}()
	now := s.cfg.Now()
	settings := s.cfg.Settings.View().Notifications
	n := store.Notification{ID: s.cfg.NewID(now), Kind: string(in.Kind), DedupeKey: in.DedupeKey, SessionID: nz(in.SessionID), ProjectID: nz(in.ProjectID), PermissionRequestID: nz(in.RequestID),
		Title: in.Title, Body: in.Body, CollapseID: nz(in.Collapse), InterruptionLevel: level(in.Kind, false), CreatedAt: now.UnixMilli()}
	reason := s.suppression(in, settings, now)
	if reason == "" && in.Kind == DaemonCrash {
		if c, err := store.Notifications.CountSince(ctx, s.cfg.Store.Read(), string(DaemonCrash), now.Add(-DaemonCrashEvery).UnixMilli()); err == nil && c > 0 {
			reason = SuppressedRateLimit
		}
	}
	if reason != "" {
		n.SuppressedReason = &reason
	}
	var fresh bool
	if err := s.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		var err error
		fresh, err = store.Notifications.InsertIfNew(ctx, tx, n)
		return err
	}); err != nil {
		s.log.Warn("notify: record", "err", err)
		return
	}
	if !fresh || reason != "" {
		return // a repeat of an event already notified, or suppressed (and recorded as such)
	}
	if s.cfg.Sender == nil {
		return // free team: remote delivery is dormant; the app renders local notifications from the stream (§13.7)
	}
	s.deliver(ctx, in, n)
}

func nz(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

type target struct {
	device store.Device
	reg    store.APNsRegistration
}

func (s *Service) targets(ctx context.Context, in Intent) []target {
	q := s.cfg.Store.Read()
	devs, err := store.Devices.List(ctx, q)
	if err != nil {
		return nil
	}
	var out []target
	for _, d := range devs {
		if !d.Active() || !d.HasScope(contract.ScopeObserve) {
			continue
		}
		if (in.Kind == PermissionNeeded || in.Kind == PermissionResolved) && !d.HasScope(contract.ScopeApprove) {
			continue
		}
		if s.cfg.Routes.Route(d.ID) != contract.AlertRouteAPNS {
			continue
		}
		regs, err := store.APNsRegistrations.Active(ctx, q, d.ID, "alert")
		if err != nil || len(regs) == 0 {
			continue
		}
		out = append(out, target{d, regs[len(regs)-1]})
	}
	return out
}

func (s *Service) counts(ctx context.Context) (working, awaiting, badge int) {
	q := s.cfg.Store.Read()
	c, err := store.Sessions.CountByStatus(ctx, q)
	if err != nil {
		return 0, 0, 0
	}
	pend, _ := store.PermissionRequests.Pending(ctx, q)
	return c[contract.SessionStatusWorking], len(pend), len(pend) + c[contract.SessionStatusNeedsInput]
}

func (s *Service) deliver(ctx context.Context, in Intent, n store.Notification) {
	// deliveries outlive the caller's context (an event observer returns long before APNs answers) but not 30 s
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
	targets := s.targets(ctx, in)
	if len(targets) == 0 {
		cancel()
		return
	}
	var pending sync.WaitGroup
	pending.Add(len(targets))
	s.wg.Add(1)
	go func() { defer s.wg.Done(); pending.Wait(); cancel() }()
	working, awaiting, badge := s.counts(ctx)
	redactBody := s.cfg.Settings.View().Notifications.LockScreenRedact
	for _, t := range targets {
		t := t
		s.wg.Add(1)
		go func() {
			defer s.wg.Done()
			defer pending.Done()
			s.deliverOne(ctx, in, n, t, working, awaiting, badge, redactBody)
		}()
	}
}

func (s *Service) plaintext(in Intent, working, awaiting int, redactBody, reduced bool) contract.PushPlaintext {
	title, body := in.Title, in.Body
	if redactBody { // lock-screen redaction: the encrypted body is reduced to the project label (§13.2)
		title, body = in.Kind.plainTitle(), in.Project
	}
	if reduced {
		body = clip(body, 40)
	}
	p := contract.PushPlaintext{K: string(in.Kind), T: title, B: body, Counts: contract.PushCounts{Working: working, Awaiting: awaiting}}
	if in.Link != "" {
		l := in.Link
		p.U = &l
	}
	if in.RequestID != "" {
		r := in.RequestID
		p.Rid = &r
	}
	return p
}

func (k Kind) plainTitle() string {
	switch k {
	case PermissionNeeded:
		return "Permission needed"
	case PermissionResolved:
		return "Permission resolved"
	case TurnCompleted:
		return "Turn completed"
	case TurnFailed:
		return "Turn failed"
	case SessionLost:
		return "Session lost"
	case CheckFailed:
		return "Check failed"
	}
	return "Vector"
}

func (s *Service) deliverOne(ctx context.Context, in Intent, n store.Notification, t target, working, awaiting, badge int, redactBody bool) {
	key, err := s.pushKey(t.device)
	if err != nil {
		s.fail(ctx, n, 0, "no push key: "+err.Error())
		return
	}
	ts := false
	if s.cfg.Caps != nil {
		if c, ok := s.cfg.Caps.Get(t.device.ID); ok {
			ts = c.TimeSensitiveAllowed
		}
	}
	lvl := level(in.Kind, ts)
	for attempt := 0; attempt < 2; attempt++ {
		body, err := Payload(in, s.plaintext(in, working, awaiting, redactBody, attempt == 1), key, t.device.ID, lvl, badge)
		if err != nil {
			s.fail(ctx, n, 0, "payload: "+err.Error())
			return
		}
		exp := in.Expires
		if exp.IsZero() {
			exp = s.cfg.Now().Add(time.Hour)
		}
		resp, err := s.cfg.Sender.Send(ctx, apns.Request{Env: t.reg.Environment, Token: t.reg.Token, Topic: s.topic(t.reg), PushType: "alert", Priority: priority(lvl), Expiration: exp,
			CollapseID: in.Collapse, Payload: body})
		switch {
		case err != nil:
			s.fail(ctx, n, 0, err.Error())
			return
		case resp.TooLarge() && attempt == 0:
			continue // §13.1: resend with a reduced body
		case resp.OK():
			id := resp.APNsID
			s.record(ctx, n.ID, &id, resp.Status, nil, true)
			return
		case resp.Invalidates():
			s.invalidate(ctx, t.reg, resp.Reason)
			s.fail(ctx, n, resp.Status, resp.Reason)
			return
		default:
			s.fail(ctx, n, resp.Status, resp.Reason)
			return
		}
	}
}

func (s *Service) topic(r store.APNsRegistration) string {
	if r.Topic != "" {
		return r.Topic
	}
	return s.cfg.Topic
}

func (s *Service) pushKey(d store.Device) ([]byte, error) {
	if s.cfg.Keys == nil {
		return nil, errors.New("no key store")
	}
	k, err := s.cfg.Keys.Get(d.PushKeyRef)
	if err != nil {
		return nil, err
	}
	if len(k) != PushKeyBytes {
		return nil, fmt.Errorf("push key is %d bytes", len(k))
	}
	return k, nil
}

func (s *Service) fail(ctx context.Context, n store.Notification, status int, why string) {
	s.log.Warn("notify: delivery failed", "kind", n.Kind, "status", status)
	s.record(ctx, n.ID, nil, status, &why, false)
}

func (s *Service) record(ctx context.Context, id string, apnsID *string, status int, reason *string, ok bool) {
	if reason != nil {
		r := clip(*reason, 200)
		reason = &r
	}
	if err := s.cfg.Store.Write(context.WithoutCancel(ctx), func(ctx context.Context, tx *sql.Tx) error {
		return store.Notifications.RecordDelivery(ctx, tx, id, apnsID, status, reason, ok)
	}); err != nil {
		s.log.Warn("notify: record delivery", "err", err)
	}
}

// invalidate retires a registration APNs says is dead and tells the app (push.registration_invalidated, §9.2).
func (s *Service) invalidate(ctx context.Context, reg store.APNsRegistration, reason string) {
	now := s.cfg.Now()
	var env *contract.EventEnvelope
	err := s.cfg.Store.Write(context.WithoutCancel(ctx), func(ctx context.Context, tx *sql.Tx) error {
		if err := store.APNsRegistrations.Invalidate(ctx, tx, reg.ID, reason, now.UnixMilli()); err != nil {
			return err
		}
		ev, err := events.New(contract.EventTypePushRegistrationInvalidated, contract.DataPushInvalidated{Kind: reg.Kind, Reason: reason},
			events.WithTimes(now, now), events.WithSource(contract.EventSource{Kind: contract.SourceKindDaemon, Name: "notify"}))
		if err != nil {
			return err
		}
		seq, err := store.Events.Insert(ctx, tx, ev)
		if err != nil {
			return err
		}
		e := ev.Envelope(seq)
		env = &e
		return nil
	})
	if err != nil {
		s.log.Warn("notify: invalidate", "err", err)
		return
	}
	if env != nil && s.cfg.Publish != nil {
		s.cfg.Publish.Publish(*env)
	}
}
