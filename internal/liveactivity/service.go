package liveactivity

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/apns"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Sender is apns.Client's Send; nil is the free-team configuration (nothing is ever sent).
type Sender interface {
	Send(ctx context.Context, r apns.Request) (apns.Response, error)
}

// Routes gives a device's alert route; only `apns` devices get remote activities.
type Routes interface {
	Route(deviceID string) contract.AlertRoute
}

// Config wires a Service. Store and Routes are required.
type Config struct {
	Store   *store.Store
	Sender  Sender
	Routes  Routes
	Topic   string // the app's bundle id; pushes go to "<Topic>.push-type.liveactivity"
	MacName string
	// Privacy returns privacy.live_activity_labels; Alias maps a project id to its configured alias.
	Privacy func() contract.LabelMode
	Alias   func(projectID string) string
	Now     func() time.Time
	NewID   func(time.Time) string
	Logger  *slog.Logger
	Timing  Timing // zero values mean the spec defaults
}

// Timing are the `[live_activity]` knobs of §18.1.
type Timing struct {
	MinInterval, Heartbeat, StaleAfter, EndAfterIdle, EndAfterPresence time.Duration
}

func (t Timing) or(d Timing) Timing {
	pick := func(a, b time.Duration) time.Duration {
		if a > 0 {
			return a
		}
		return b
	}
	return Timing{pick(t.MinInterval, d.MinInterval), pick(t.Heartbeat, d.Heartbeat), pick(t.StaleAfter, d.StaleAfter), pick(t.EndAfterIdle, d.EndAfterIdle), pick(t.EndAfterPresence, d.EndAfterPresence)}
}

var defaultTiming = Timing{BaseInterval, Heartbeat, StaleAfter, EndAfterIdle, EndAfterPresent}

// SetTiming replaces the timing knobs (config reload).
func (s *Service) SetTiming(t Timing) {
	s.mu.Lock()
	s.cfg.Timing = t
	s.mu.Unlock()
}

func (s *Service) timing() Timing {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg.Timing.or(defaultTiming)
}

// Service implements the spec's LiveActivities interface (OnStateChange, OnPresence, OnCapabilities).
type Service struct {
	cfg  Config
	log  *slog.Logger
	wake chan struct{}

	mu        sync.Mutex // guards everything below
	agg       Aggregate
	haveAgg   bool
	active    bool      // presence: the owner is at the Mac
	sinceAt   time.Time // when presence last changed
	idleSince time.Time // since when nothing live was happening (zero while something is)
	caps      map[string]contract.Capabilities
	dev       map[string]*devState

	proc sync.Mutex // one Process pass at a time (sends can take seconds)
}

type devState struct {
	lastSent     time.Time
	lastHash     string
	lastAwaiting int
	lastNeeds    int
	interval     time.Duration
	last429      time.Time
	pending      bool
}

// New builds a Service. Until OnPresence is called the owner is assumed to be at the Mac (no activity is started).
func New(cfg Config) *Service {
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.NewID == nil {
		cfg.NewID = events.NewID
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.Privacy == nil {
		cfg.Privacy = func() contract.LabelMode { return contract.LabelModeName }
	}
	return &Service{cfg: cfg, log: cfg.Logger, wake: make(chan struct{}, 1), active: true, caps: map[string]contract.Capabilities{}, dev: map[string]*devState{}}
}

func (s *Service) signal() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// OnStateChange records the newest aggregate; Process sends what it implies. It never blocks.
func (s *Service) OnStateChange(a Aggregate) {
	now := s.cfg.Now()
	s.mu.Lock()
	s.agg, s.haveAgg = a, true
	if a.Live() {
		s.idleSince = time.Time{}
	} else if s.idleSince.IsZero() {
		s.idleSince = now
	}
	s.mu.Unlock()
	s.signal()
}

// Refresh rebuilds the aggregate from the store and applies it (called after a session or permission change).
func (s *Service) Refresh(ctx context.Context) error {
	a, err := Build(ctx, s.cfg.Store.Read(), s.cfg.Now(), s.cfg.Privacy(), s.cfg.Alias)
	if err != nil {
		return err
	}
	s.OnStateChange(a)
	return nil
}

// OnPresence records the owner's presence (internal/presence): away starts an episode, active ends it.
func (s *Service) OnPresence(active bool) {
	s.mu.Lock()
	if active != s.active {
		s.active, s.sinceAt = active, s.cfg.Now()
	}
	s.mu.Unlock()
	s.signal()
}

// OnCapabilities records what the app reported (api.CapabilitySink).
func (s *Service) OnCapabilities(deviceID string, c contract.Capabilities) {
	s.mu.Lock()
	s.caps[deviceID] = c
	s.mu.Unlock()
	s.signal()
}

// OnDeviceRevoked ends the device's activity in the daemon's records. Revocation already invalidated its tokens, so
// nothing can be pushed any more; the activity goes stale on the Lock Screen within six minutes and the app ends it
// on its next run (§11.3: a revoked device receives no further pushes).
func (s *Service) OnDeviceRevoked(ctx context.Context, deviceID string) {
	if a, err := store.LiveActivities.ActiveForDevice(ctx, s.cfg.Store.Read(), deviceID); err == nil {
		_ = s.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			return store.LiveActivities.End(ctx, tx, a.ID, "device_revoked", s.cfg.Now().UnixMilli())
		})
	}
	s.mu.Lock()
	delete(s.caps, deviceID)
	delete(s.dev, deviceID)
	s.mu.Unlock()
}

// Run processes whenever something changed and once a minute for time-driven steps, until ctx ends.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-s.wake:
		case <-t.C:
		}
		s.Process(ctx)
	}
}

// Process runs one pass over every eligible device: start, update (coalesced), heartbeat, end, rotate.
func (s *Service) Process(ctx context.Context) {
	s.proc.Lock()
	defer s.proc.Unlock()
	if s.cfg.Sender == nil {
		return // free team: the app drives a local activity
	}
	s.mu.Lock()
	have := s.haveAgg
	s.mu.Unlock()
	if !have {
		return
	}
	devs, err := store.Devices.List(ctx, s.cfg.Store.Read())
	if err != nil {
		s.log.Warn("liveactivity: devices", "err", err)
		return
	}
	for _, d := range devs {
		if !d.Active() || s.cfg.Routes.Route(d.ID) != contract.AlertRouteAPNS {
			continue
		}
		s.mu.Lock()
		caps, ok := s.caps[d.ID]
		s.mu.Unlock()
		if !ok || !caps.ActivitiesEnabled || !caps.RemoteActivityAvailable {
			continue
		}
		s.device(ctx, d, caps)
	}
}

func (s *Service) state(id string) *devState {
	st := s.dev[id]
	if st == nil {
		st = &devState{interval: s.cfg.Timing.or(defaultTiming).MinInterval}
		s.dev[id] = st
	}
	return st
}

func (s *Service) device(ctx context.Context, d store.Device, caps contract.Capabilities) {
	q := s.cfg.Store.Read()
	now := s.cfg.Now()
	s.mu.Lock()
	agg, active, sinceAt, idleSince := s.agg, s.active, s.sinceAt, s.idleSince
	st := s.state(d.ID)
	tm := s.cfg.Timing.or(defaultTiming)
	base := tm.MinInterval
	if !caps.FrequentPushesEnabled && base < LowBudget {
		base = LowBudget
	}
	if st.last429.IsZero() || now.Sub(st.last429) >= ThrottleReset {
		st.interval, st.last429 = base, time.Time{}
	} else if st.interval < base {
		st.interval = base
	}
	s.mu.Unlock()

	act, err := store.LiveActivities.ActiveForDevice(ctx, q, d.ID)
	has := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		s.log.Warn("liveactivity: activity", "err", err)
		return
	}
	updReg := s.registration(ctx, d.ID, "la_update", act.ID, has)
	if has && act.State == "starting" && updReg != nil { // the app posted the update token: the activity is running
		act.State = "active"
		_ = s.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error { return store.LiveActivities.Update(ctx, tx, act) })
	}

	switch {
	case !has:
		if s.shouldStart(ctx, d.ID, agg, active, sinceAt) {
			s.start(ctx, d, agg, now)
		}
	case s.shouldEnd(act, agg, active, sinceAt, idleSince, now) != "":
		s.end(ctx, d, act, updReg, agg, s.shouldEnd(act, agg, active, sinceAt, idleSince, now), now)
	case updReg != nil:
		s.update(ctx, d, act, updReg, agg, st, now)
	}
}

func (s *Service) registration(ctx context.Context, deviceID, kind, activityID string, has bool) *store.APNsRegistration {
	regs, err := store.APNsRegistrations.Active(ctx, s.cfg.Store.Read(), deviceID, kind)
	if err != nil {
		return nil
	}
	for i := len(regs) - 1; i >= 0; i-- {
		if kind != "la_update" || (has && regs[i].LiveActivityID != nil && *regs[i].LiveActivityID == activityID) {
			return &regs[i]
		}
	}
	return nil
}

// shouldStart is the push-to-start rule (§13.3): away, at least one session working/awaiting/needs_input, a start token,
// and the owner has not dismissed the activity during this away episode.
func (s *Service) shouldStart(ctx context.Context, deviceID string, agg Aggregate, active bool, awaySince time.Time) bool {
	if active || !agg.Live() {
		return false
	}
	if s.registration(ctx, deviceID, "la_push_to_start", "", false) == nil {
		return false
	}
	if last, err := store.LiveActivities.LastEnded(ctx, s.cfg.Store.Read(), deviceID); err == nil && last.EndReason != nil && *last.EndReason == "user_dismissed" &&
		last.EndedAt != nil && !time.UnixMilli(*last.EndedAt).Before(awaySince) {
		return false
	}
	return true
}

// shouldEnd returns the end reason, or "".
func (s *Service) shouldEnd(act store.LiveActivity, agg Aggregate, active bool, sinceAt, idleSince, now time.Time) string {
	tm := s.timing()
	switch {
	case !now.Before(time.UnixMilli(act.RotateAt)):
		return "rotate"
	case !agg.Live() && !idleSince.IsZero() && now.Sub(idleSince) >= tm.EndAfterIdle:
		return "idle"
	case active && !sinceAt.IsZero() && now.Sub(sinceAt) >= tm.EndAfterPresence:
		return "presence"
	}
	return ""
}

func (s *Service) push(ctx context.Context, reg store.APNsRegistration, body []byte, priority int) (apns.Response, error) {
	return s.cfg.Sender.Send(ctx, apns.Request{Env: reg.Environment, Token: reg.Token, Topic: s.cfg.Topic + ".push-type.liveactivity", PushType: "liveactivity", Priority: priority, Payload: body})
}

func (s *Service) start(ctx context.Context, d store.Device, agg Aggregate, now time.Time) {
	reg := s.registration(ctx, d.ID, "la_push_to_start", "", false)
	if reg == nil {
		return
	}
	id := s.cfg.NewID(now)
	body, err := startPayload(id, s.cfg.MacName, agg, now, s.timing().StaleAfter)
	if err != nil {
		return
	}
	resp, err := s.push(ctx, *reg, body, 10)
	if !s.handle(ctx, *reg, resp, err, nil) {
		return
	}
	hash := Hash(agg)
	la := store.LiveActivity{ID: id, DeviceID: d.ID, StartedVia: contract.StartedViaPushToStart, State: "starting", ContentHash: &hash, LastUpdateAt: ptr(now.UnixMilli()), LastPriority: ptr(10),
		StartedAt: now.UnixMilli(), RotateAt: now.Add(RotateAfter).UnixMilli()}
	if err := s.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error { return store.LiveActivities.Insert(ctx, tx, la) }); err != nil {
		s.log.Warn("liveactivity: record start", "err", err)
		return
	}
	s.mu.Lock()
	st := s.state(d.ID)
	st.lastSent, st.lastHash, st.lastAwaiting, st.lastNeeds, st.pending = now, hash, agg.Awaiting, agg.NeedsInput, false
	s.mu.Unlock()
}

func (s *Service) update(ctx context.Context, d store.Device, act store.LiveActivity, reg *store.APNsRegistration, agg Aggregate, st *devState, now time.Time) {
	hash := Hash(agg)
	s.mu.Lock()
	lastHash, lastSent, interval := st.lastHash, st.lastSent, st.interval
	lastAw, lastNeeds := st.lastAwaiting, st.lastNeeds
	if lastHash == "" && act.ContentHash != nil { // after a restart the stored hash stands in
		lastHash = *act.ContentHash
	}
	if lastSent.IsZero() && act.LastUpdateAt != nil {
		lastSent = time.UnixMilli(*act.LastUpdateAt)
	}
	s.mu.Unlock()
	changed := hash != lastHash
	if !changed && now.Sub(lastSent) < s.timing().Heartbeat {
		return // unchanged: skip (§13.3), until the 5-minute heartbeat
	}
	if changed && now.Sub(lastSent) < interval {
		s.mu.Lock()
		st.pending = true // the newest state goes out when the interval has passed (Process runs every minute and on change)
		s.mu.Unlock()
		return
	}
	prio := 5
	if (lastAw == 0) != (agg.Awaiting == 0) || (lastNeeds == 0) != (agg.NeedsInput == 0) {
		prio = 10 // awaiting or needsInput crossed zero: the only changes worth the high-priority budget
	}
	body, err := updatePayload(agg, now, s.timing().StaleAfter)
	if err != nil {
		return
	}
	resp, err := s.push(ctx, *reg, body, prio)
	if resp.Throttled() {
		s.mu.Lock()
		st.last429, st.lastSent = now, now // the attempt counts: the next one waits the (doubled) interval
		st.interval *= 2
		if st.interval > MaxInterval {
			st.interval = MaxInterval
		}
		s.mu.Unlock()
		return
	}
	if !s.handle(ctx, *reg, resp, err, &act) {
		return
	}
	act.ContentHash, act.LastUpdateAt, act.LastPriority = &hash, ptr(now.UnixMilli()), &prio
	_ = s.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error { return store.LiveActivities.Update(ctx, tx, act) })
	s.mu.Lock()
	st.lastSent, st.lastHash, st.lastAwaiting, st.lastNeeds, st.pending = now, hash, agg.Awaiting, agg.NeedsInput, false
	s.mu.Unlock()
}

func (s *Service) end(ctx context.Context, d store.Device, act store.LiveActivity, reg *store.APNsRegistration, agg Aggregate, reason string, now time.Time) {
	if reg != nil {
		if body, err := EndPayload(agg, now); err == nil {
			resp, err := s.push(ctx, *reg, body, 5)
			s.handle(ctx, *reg, resp, err, nil) // a failed end push still ends the daemon's record; the stale date covers the rest
		}
	}
	if err := s.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return store.LiveActivities.End(ctx, tx, act.ID, reason, now.UnixMilli())
	}); err != nil {
		s.log.Warn("liveactivity: record end", "err", err)
	}
	s.mu.Lock()
	delete(s.dev, d.ID)
	s.mu.Unlock()
	// rotation continues immediately with a push-to-start on the next pass (the signal below), if still wanted
	if reason == "rotate" {
		s.signal()
	}
}

// handle interprets an APNs answer; it reports whether the push was accepted. A dead token is invalidated (§13.1).
func (s *Service) handle(ctx context.Context, reg store.APNsRegistration, resp apns.Response, err error, act *store.LiveActivity) bool {
	switch {
	case err != nil:
		s.log.Warn("liveactivity: push failed", "err", err)
		return false
	case resp.OK():
		return true
	case resp.Invalidates():
		_ = s.cfg.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
			return store.APNsRegistrations.Invalidate(ctx, tx, reg.ID, resp.Reason, s.cfg.Now().UnixMilli())
		})
	default:
		s.log.Warn("liveactivity: push refused", "status", resp.Status, "reason", resp.Reason)
	}
	return false
}

func ptr[T any](v T) *T { return &v }
