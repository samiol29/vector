// Package arbiter is the permission arbiter (spec §7): it decides whether a PermissionRequest hook is held for the
// phone, holds it for a bounded window, and releases it with exactly one authoritative outcome.
//
// Principles it enforces (§7.1): the native prompt stays authoritative and is never delayed by Vector; every failure
// of any kind ends as "no decision" (the hook output is nil and the native dialog answers), never as an Allow; an Allow
// exists only as a decision row that the auth service verified (approval key, single-use challenge, input hash) and that
// won a compare-and-set on the request row. All state lives in SQLite; the in-memory table only remembers which requests
// this process is currently holding a shim for.
//
// Everything the arbiter touches is an interface (presence, alert route, clock, frame ingest, notifier), so it is tested
// with fakes and a fake clock; no test sleeps.
package arbiter

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/samiol29/vector/internal/auth"
	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/ingest"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

// Spec limits (§7.2, §7.4).
const (
	DefaultHold        = 60
	MaxHold            = 120
	CorrelationWindow  = 120 * time.Second
	storeOpTimeout     = 5 * time.Second
	hookRequestEvent   = "PermissionRequest"
	nativeAnsweredNote = "native_answered"
)

// ErrNoDecision means "do not hold this request": the shim prints nothing and the native prompt answers.
var ErrNoDecision = errors.New("arbiter: no decision")

// Presence is the desk-presence source (internal/presence).
type Presence interface {
	Active() bool
	Subscribe() <-chan bool
}

// Routes reports whether any device could be told about a held request right now: a device with the approve scope, an
// unrevoked approval key and an alert route other than `none` (§7.2).
type Routes interface {
	Deliverable(ctx context.Context) bool
}

// FrameIngest records the PermissionRequest frame like any hook frame (session creation, raw capture, mode
// observation) and returns once it has committed. ingest.Pipeline satisfies it.
type FrameIngest interface {
	Process(ctx context.Context, f ipc.Frame, m ipc.Meta) error
}

// Publisher receives committed events (the SSE broker).
type Publisher interface {
	Publish(e contract.EventEnvelope)
}

// Notifier tells the phone about a held request (phase 12). Calls run on their own goroutine after the request is
// committed; a Notifier that fails or is absent changes nothing: the request is simply answered or released as usual.
type Notifier interface {
	Requested(ctx context.Context, r RequestInfo)
	Resolved(ctx context.Context, requestID string, state contract.PermissionState, reason *contract.ReleaseReason)
}

// RequestInfo is what a notification needs.
type RequestInfo struct {
	ID, SessionID, ProjectID, ProjectName, Tool, Summary string
	ExpiresAt                                            time.Time
}

// Policy is the `[approval]` config block (§18.1).
type Policy struct {
	HoldSeconds    int      // default 60
	HoldSecondsMax int      // default and ceiling 120
	NeverRemote    []string // patterns, see NeverRemote
}

func (p Policy) hold() int {
	max := p.HoldSecondsMax
	if max <= 0 || max > MaxHold {
		max = MaxHold
	}
	h := p.HoldSeconds
	if h <= 0 {
		h = DefaultHold
	}
	if h > max {
		h = max
	}
	return h
}

// Config wires an Arbiter. Store, Sessions, Adapter and Ingest are required; a nil Presence or Routes means "never hold".
type Config struct {
	Store     *store.Store
	Sessions  *sessions.Manager
	Adapter   adapter.Adapter
	Ingest    FrameIngest
	Presence  Presence
	Routes    Routes
	Inspector sessions.ProcessInspector // classifies a vanished shim as native_deny (process alive) or shim_disconnected
	Policy    Policy
	Publisher Publisher
	OnChange  func(sessions.StatusChange)
	Notifier  Notifier
	Clock     Clock
	Logger    *slog.Logger
	NewID     func(time.Time) string
}

// Arbiter implements ipc.Handler's permission half, api.Arbiter and ingest.ToolEvents.
type Arbiter struct {
	cfg Config
	log *slog.Logger
	pol atomic.Pointer[policyState]

	mu    sync.Mutex
	held  map[string]*entry
	stash map[string]*post // events and status changes of a committed-but-not-yet-published settle, by request id
	late  post             // the same for native-answer correlation, flushed by AfterCommit
	wakes []string
	wg    sync.WaitGroup
}

type policyState struct {
	p     Policy
	never NeverRemote
}

type entry struct {
	id, sessionID, tool, hash string
	expires                   time.Time
	hold                      int
	sess                      store.Session
	wake                      chan struct{}
}

type post struct {
	envs    []contract.EventEnvelope
	changes []sessions.StatusChange
}

// New builds an Arbiter.
func New(cfg Config) *Arbiter {
	if cfg.Clock == nil {
		cfg.Clock = RealClock{}
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.DiscardHandler)
	}
	if cfg.NewID == nil {
		cfg.NewID = events.NewID
	}
	a := &Arbiter{cfg: cfg, log: cfg.Logger, held: map[string]*entry{}, stash: map[string]*post{}}
	a.SetPolicy(cfg.Policy)
	return a
}

// SetPolicy replaces the hold policy and never_remote list (config reload); requests already held are unaffected.
func (a *Arbiter) SetPolicy(p Policy) {
	a.pol.Store(&policyState{p: p, never: NewNeverRemote(p.NeverRemote)})
}

// Close waits for in-flight notifier calls.
func (a *Arbiter) Close() { a.wg.Wait() }

// Held reports how many requests this process is holding a shim for.
func (a *Arbiter) Held() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.held)
}

// ---------------------------------------------------------------- request path (ipc.Handler)

// BeginPermission is called by the IPC server for a permission_request frame. Any error means "no decision".
func (a *Arbiter) BeginPermission(ctx context.Context, f ipc.Frame, m ipc.Meta, _ ipc.PeerCred) (ps ipc.PermissionSession, err error) {
	defer func() {
		if r := recover(); r != nil {
			a.log.Error("arbiter: panic in BeginPermission", "panic", r)
			ps, err = nil, ErrNoDecision
		}
	}()
	hook := ""
	if f.Event != nil {
		hook = *f.Event
	}
	if hook != hookRequestEvent {
		return nil, ErrNoDecision
	}
	facts := a.cfg.Adapter.Normalize(hook, f.Raw, m, nil).Facts
	if facts.ParseError || facts.Dropped || facts.UnknownEvent || !facts.HasToolInput || facts.ToolName == "" || facts.ClaudeSessionID == "" || facts.ToolInput.InputHash == "" {
		return nil, ErrNoDecision // §15: a PermissionRequest that does not parse gets no decision
	}
	if err := a.cfg.Ingest.Process(ctx, f, m); err != nil {
		return nil, fmt.Errorf("%w: record frame: %w", ErrNoDecision, err)
	}
	sess, err := store.Sessions.ByClaudeID(ctx, a.cfg.Store.Read(), facts.ClaudeSessionID)
	if err != nil {
		return nil, fmt.Errorf("%w: session: %w", ErrNoDecision, err)
	}
	now := a.cfg.Clock.Now()
	reason := a.releaseReason(ctx, facts, sess)
	hold := 0
	if reason == "" {
		hold = a.pol.Load().p.hold()
	}
	req := store.PermissionRequest{ID: a.cfg.NewID(now), SessionID: sess.ID, AgentID: strPtr(facts.AgentID), ToolName: facts.ToolName,
		InputSummary: string(facts.ToolInput.Detail), InputHash: facts.ToolInput.InputHash, ModeAtRequest: strPtr(facts.PermissionMode),
		Suggestions: rawPtr(facts.Suggestions), RiskFlags: flagsJSON(facts.RiskFlags), HoldSeconds: hold, RequestedAt: now.UnixMilli(), ExpiresAt: now.Add(time.Duration(hold) * time.Second).UnixMilli()}
	if len(req.InputSummary) == 0 {
		req.InputSummary = "{}"
	}

	if reason != "" {
		req.State, req.ReleaseReason, req.ResolvedAt = contract.PermissionStateReleased, &reason, ptr(now.UnixMilli())
		var p post
		if err := a.cfg.Store.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
			if err := store.PermissionRequests.Insert(ctx, tx, req); err != nil {
				return err
			}
			return a.addEvent(ctx, tx, &p, sess, now, contract.EventTypePermissionReleased, contract.DataPermissionReleased{RequestID: req.ID, Reason: reason})
		}); err != nil {
			a.log.Warn("arbiter: record released request", "err", err)
		} else {
			a.flush(&p)
		}
		return nil, ErrNoDecision
	}

	// Held. Register before the write so a decision that races the SSE event always finds the entry; remove on failure.
	e := &entry{id: req.ID, sessionID: sess.ID, tool: req.ToolName, hash: req.InputHash, hold: hold, expires: time.UnixMilli(req.ExpiresAt), sess: sess, wake: make(chan struct{}, 1)}
	a.mu.Lock()
	a.held[e.id] = e
	a.mu.Unlock()
	req.State = contract.PermissionStatePending
	var p post
	werr := a.cfg.Store.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if err := store.PermissionRequests.Insert(ctx, tx, req); err != nil {
			return err
		}
		ch, changed, err := a.cfg.Sessions.PermissionRequested(ctx, tx, sess.ID, now)
		if err != nil {
			return err
		}
		if changed {
			p.changes = append(p.changes, ch)
		}
		return a.addEvent(ctx, tx, &p, sess, now, contract.EventTypePermissionRequested,
			contract.DataPermissionRequested{RequestID: req.ID, Tool: req.ToolName, Summary: facts.ToolInput.Summary, HoldSeconds: hold})
	})
	if werr != nil {
		a.forget(e.id)
		a.log.Warn("arbiter: persist held request", "err", werr)
		return nil, fmt.Errorf("%w: %w", ErrNoDecision, werr)
	}
	a.flush(&p)
	a.notify(func(n Notifier, c context.Context) {
		n.Requested(c, RequestInfo{ID: e.id, SessionID: sess.ID, ProjectID: deref(sess.ProjectID), Tool: e.tool, Summary: facts.ToolInput.Summary, ExpiresAt: e.expires})
	})
	return &heldSession{a: a, e: e}, nil
}

// releaseReason applies the hold conditions of §7.2 in order; "" means hold.
func (a *Arbiter) releaseReason(ctx context.Context, facts adapter.Facts, sess store.Session) contract.ReleaseReason {
	switch {
	case a.cfg.Store.Degraded():
		return contract.ReleaseReasonDegraded
	case a.cfg.Presence == nil || a.cfg.Presence.Active():
		return contract.ReleaseReasonPresence // unavailable presence is treated as at the desk (internal/presence)
	case a.cfg.Routes == nil || !a.cfg.Routes.Deliverable(ctx):
		return contract.ReleaseReasonNoDevice
	case a.nativeOnly(ctx, sess):
		return contract.ReleaseReasonPolicy
	case a.pol.Load().never.Matches(facts.ToolName, facts.ToolInput.Detail):
		return contract.ReleaseReasonNeverRemote
	}
	return ""
}

func (a *Arbiter) nativeOnly(ctx context.Context, sess store.Session) bool {
	if sess.ProjectID == nil {
		return false
	}
	p, err := store.Projects.ByID(ctx, a.cfg.Store.Read(), *sess.ProjectID)
	if err != nil {
		return true // cannot read the policy: do not hold
	}
	return p.ApprovalPolicy != contract.ApprovalPolicyRemoteAllowed
}

type heldSession struct {
	a *Arbiter
	e *entry
}

func (h *heldSession) HoldSeconds() int { return h.e.hold }

// Wait blocks until the request is decided, released or abandoned and returns the hook output; nil means "no
// decision". The server cancels ctx when the shim goes away.
func (h *heldSession) Wait(ctx context.Context) (out json.RawMessage) {
	a, e := h.a, h.e
	defer a.forget(e.id)
	defer func() {
		if r := recover(); r != nil {
			a.log.Error("arbiter: panic in Wait", "panic", r)
			out = nil
		}
	}()
	timer := a.cfg.Clock.NewTimer(e.expires.Sub(a.cfg.Clock.Now()))
	defer timer.Stop()
	for {
		select {
		case <-e.wake:
			if o, done := a.resolved(e.id); done {
				return o
			}
		case <-timer.C():
			a.settle(e, contract.PermissionStateReleased, contract.ReleaseReasonTimeout, sessions.SettleResolved)
			o, _ := a.resolved(e.id) // a decision that committed first still wins
			return o
		case <-ctx.Done():
			a.shimClosed(e)
			return nil
		}
	}
}

// resolved reads the request's authoritative state. done is false while it is still pending. Only a delivered request
// yields output, and only the stored, validated hook output of its one decision row.
func (a *Arbiter) resolved(id string) (json.RawMessage, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	r, err := store.PermissionRequests.Get(ctx, a.cfg.Store.Read(), id)
	if err != nil {
		return nil, false
	}
	switch r.State {
	case contract.PermissionStatePending:
		return nil, false
	case contract.PermissionStateDelivered:
		d, err := store.PermissionDecisions.ByRequest(ctx, a.cfg.Store.Read(), id)
		if err != nil || ipc.ValidateHookOutput([]byte(d.HookOutput)) != nil {
			return nil, true
		}
		return json.RawMessage(d.HookOutput), true
	}
	return nil, true
}

func (a *Arbiter) forget(id string) {
	a.mu.Lock()
	delete(a.held, id)
	delete(a.stash, id)
	a.mu.Unlock()
}

func (a *Arbiter) heldEntry(id string) *entry {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.held[id]
}

// settle moves a still-pending request to a final state (compare-and-set). It reports whether this call won.
func (a *Arbiter) settle(e *entry, to contract.PermissionState, reason contract.ReleaseReason, kind sessions.SettleKind) bool {
	ctx, cancel := context.WithTimeout(context.Background(), storeOpTimeout)
	defer cancel()
	now := a.cfg.Clock.Now()
	var p post
	won := false
	err := a.cfg.Store.WriteNow(ctx, func(ctx context.Context, tx *sql.Tx) error {
		ok, err := store.PermissionRequests.Transition(ctx, tx, e.id, to, &reason, now.UnixMilli())
		if err != nil || !ok {
			return err
		}
		won = true
		ch, changed, err := a.cfg.Sessions.PermissionSettled(ctx, tx, e.sessionID, kind, now)
		if err != nil {
			return err
		}
		if changed {
			p.changes = append(p.changes, ch)
		}
		if to == contract.PermissionStateAbandoned {
			return a.addEvent(ctx, tx, &p, e.sess, now, contract.EventTypePermissionAbandoned, contract.DataPermissionAbandoned{RequestID: e.id, Reason: string(reason)})
		}
		return a.addEvent(ctx, tx, &p, e.sess, now, contract.EventTypePermissionReleased, contract.DataPermissionReleased{RequestID: e.id, Reason: reason})
	})
	if err != nil {
		a.log.Warn("arbiter: settle", "id", e.id, "to", to, "err", err)
		return false // the row stays pending; the shim gets no decision and a restart releases it (§6.4)
	}
	if won {
		a.flush(&p)
		a.notify(func(n Notifier, c context.Context) { n.Resolved(c, e.id, to, &reason) })
	}
	return won
}

// shimClosed handles §7.2 e: the shim vanished. A native Deny SIGTERMs it while Claude Code lives on; a crash takes
// Claude Code with it. With the process still alive it is recorded as native_deny, otherwise shim_disconnected.
func (a *Arbiter) shimClosed(e *entry) {
	reason := contract.ReleaseReasonShimDisconnected
	if a.cfg.Inspector != nil && e.sess.PID != nil {
		start := int64(0)
		if e.sess.PIDStartUS != nil {
			start = *e.sess.PIDStartUS
		}
		if a.cfg.Inspector.Alive(int(*e.sess.PID), start) {
			reason = contract.ReleaseReasonNativeDeny
		}
	}
	a.settle(e, contract.PermissionStateAbandoned, reason, sessions.SettleInterrupted)
}

// ---------------------------------------------------------------- decision path (api.Arbiter)

func conflict(msg string) *auth.Error {
	return &auth.Error{Status: http.StatusConflict, Code: contract.ErrorCodeConflict, Message: msg}
}

func internalErr(err error) *auth.Error {
	return &auth.Error{Status: http.StatusInternalServerError, Code: contract.ErrorCodeInternal, Message: err.Error()}
}

// ApplyDecision runs inside the auth service's verification transaction, after the signature, challenge, hash and note
// checks passed (§7.3.1 step 5). It performs the compare-and-set and stores the decision. Returning an error rolls the
// transaction back, so a rejected or lost decision never consumes its challenge.
func (a *Arbiter) ApplyDecision(ctx context.Context, tx *sql.Tx, v auth.Verified) *auth.Error {
	now := a.cfg.Clock.Now()
	req := v.Request
	if req.State != contract.PermissionStatePending {
		return conflict("request already resolved")
	}
	if a.heldEntry(req.ID) == nil {
		return conflict("request is no longer held by the daemon") // e.g. the daemon restarted: nothing is waiting for it
	}
	if !now.Before(time.UnixMilli(req.ExpiresAt)) {
		return conflict("request expired")
	}
	out, err := BuildOutput(req, v.Statement.Kind, v.Note)
	if err != nil {
		return &auth.Error{Status: http.StatusUnprocessableEntity, Code: contract.ErrorCodeInvalid, Message: err.Error()}
	}
	won, err := store.PermissionRequests.Transition(ctx, tx, req.ID, contract.PermissionStateDelivered, nil, now.UnixMilli())
	if err != nil {
		return internalErr(err)
	}
	if !won {
		return conflict("request already resolved")
	}
	if err := store.PermissionDecisions.Insert(ctx, tx, v.Row(a.cfg.NewID(now), string(out), v.IdempotencyKey, now)); err != nil {
		return internalErr(err)
	}
	sess, err := store.Sessions.ByID(ctx, tx, req.SessionID)
	if err != nil {
		return internalErr(err)
	}
	kind := sessions.SettleResolved
	if v.Statement.Kind == contract.DecisionKindDenyInterrupt {
		kind = sessions.SettleInterrupted
	}
	var p post
	ch, changed, err := a.cfg.Sessions.PermissionSettled(ctx, tx, req.SessionID, kind, now)
	if err != nil {
		return internalErr(err)
	}
	if changed {
		p.changes = append(p.changes, ch)
	}
	name := v.Statement.DeviceID
	if d, err := store.Devices.Get(ctx, tx, name); err == nil {
		name = d.Name
	}
	if err := a.addEvent(ctx, tx, &p, sess, now, contract.EventTypePermissionDelivered, contract.DataPermissionDelivered{RequestID: req.ID, Kind: v.Statement.Kind, Device: name}); err != nil {
		return internalErr(err)
	}
	a.mu.Lock()
	a.stash[req.ID] = &p
	a.mu.Unlock()
	return nil
}

// Settled runs after the decision committed: it publishes its events and wakes the waiting shim, which reads the
// stored decision. It never produces output itself.
func (a *Arbiter) Settled(_ context.Context, v auth.Verified) {
	a.mu.Lock()
	p := a.stash[v.Request.ID]
	delete(a.stash, v.Request.ID)
	e := a.held[v.Request.ID]
	a.mu.Unlock()
	if p != nil {
		a.flush(p)
	}
	if e != nil {
		wake(e)
	}
	a.notify(func(n Notifier, c context.Context) {
		n.Resolved(c, v.Request.ID, contract.PermissionStateDelivered, nil)
	})
}

// ---------------------------------------------------------------- native answers (ingest.ToolEvents)

// OnToolEvent is called inside the ingest transaction for PostToolUse / PostToolUseFailure (§7.2 c, §7.4). A pending
// request for the same tool call was answered natively first: it is released as native_answered. Otherwise a delivered
// (or native-answered) request still waiting for its outcome gets it. Correlation is by session, tool name and the hash
// of the canonical tool_input (U4); nothing here reads transcripts or tool output.
func (a *Arbiter) OnToolEvent(ctx context.Context, tx *sql.Tx, ev ingest.ToolEvent) error {
	if ev.SessionID == "" || ev.InputHash == "" {
		return nil
	}
	outcome := contract.PermissionOutcomeSucceeded
	if ev.Failed {
		outcome = contract.PermissionOutcomeFailed
	}
	now := ev.At
	if now.IsZero() {
		now = a.cfg.Clock.Now()
	}
	sess, err := store.Sessions.ByID(ctx, tx, ev.SessionID)
	if err != nil {
		return err
	}
	pending, err := store.PermissionRequests.PendingMatching(ctx, tx, ev.SessionID, ev.Tool, ev.InputHash)
	if err != nil {
		return err
	}
	var p post
	var wakeIDs []string
	target := ""
	if len(pending) > 0 {
		r := pending[0] // one PostToolUse answers one tool call: the oldest identical request
		reason := contract.ReleaseReasonNativeAnswered
		ok, err := store.PermissionRequests.Transition(ctx, tx, r.ID, contract.PermissionStateReleased, &reason, now.UnixMilli())
		if err != nil {
			return err
		}
		if ok {
			target = r.ID
			wakeIDs = append(wakeIDs, r.ID)
			ch, changed, err := a.cfg.Sessions.PermissionSettled(ctx, tx, ev.SessionID, sessions.SettleResolved, now)
			if err != nil {
				return err
			}
			if changed {
				p.changes = append(p.changes, ch)
			}
			if err := a.addEvent(ctx, tx, &p, sess, now, contract.EventTypePermissionReleased, contract.DataPermissionReleased{RequestID: r.ID, Reason: reason}); err != nil {
				return err
			}
		}
	} else if r, err := store.PermissionRequests.AwaitingOutcome(ctx, tx, ev.SessionID, ev.Tool, ev.InputHash, now.Add(-CorrelationWindow).UnixMilli()); err == nil {
		target = r.ID
	} else if !errors.Is(err, store.ErrNotFound) {
		return err
	}
	if target != "" {
		if ok, err := store.PermissionRequests.SetOutcome(ctx, tx, target, outcome); err != nil {
			return err
		} else if ok {
			if err := a.addEvent(ctx, tx, &p, sess, now, contract.EventTypePermissionOutcome, contract.DataPermissionOutcome{RequestID: target, Outcome: outcome}); err != nil {
				return err
			}
		}
	}
	a.mu.Lock()
	a.late.envs = append(a.late.envs, p.envs...)
	a.late.changes = append(a.late.changes, p.changes...)
	a.wakes = append(a.wakes, wakeIDs...)
	a.mu.Unlock()
	return nil
}

// AfterCommit (ingest.ToolEventsCommitted) publishes what OnToolEvent recorded and wakes the released waiters, now that
// the transaction is visible. Events from a rolled-back batch are dropped by a later call only if they were never
// committed; here the batch did commit.
func (a *Arbiter) AfterCommit() {
	a.mu.Lock()
	p, ids := a.late, a.wakes
	a.late, a.wakes = post{}, nil
	entries := make([]*entry, 0, len(ids))
	for _, id := range ids {
		if e := a.held[id]; e != nil {
			entries = append(entries, e)
		}
	}
	a.mu.Unlock()
	a.flush(&p)
	for _, e := range entries {
		wake(e)
	}
}

// ---------------------------------------------------------------- other release triggers

// Run reacts to presence changes until ctx ends: when the owner returns to the Mac every held request is released to
// the native prompt (§7.2 d). Becoming away needs no action: new requests are simply held from then on.
func (a *Arbiter) Run(ctx context.Context) {
	if a.cfg.Presence == nil {
		return
	}
	ch := a.cfg.Presence.Subscribe()
	for {
		select {
		case <-ctx.Done():
			return
		case active, ok := <-ch:
			if !ok {
				return
			}
			if active {
				a.OnPresence(true)
			}
		}
	}
}

// OnPresence releases every held request when the owner is active (§7.2 d).
func (a *Arbiter) OnPresence(active bool) {
	if !active {
		return
	}
	for _, e := range a.snapshotHeld() {
		a.settle(e, contract.PermissionStateReleased, contract.ReleaseReasonPresence, sessions.SettleResolved)
		wake(e)
	}
}

// ReleaseAll releases every held request to the native prompt with the given reason (clean shutdown: §6.4 treats a
// pending request as released(daemon_restart) anyway; doing it before the sockets close keeps the rows truthful).
func (a *Arbiter) ReleaseAll(reason contract.ReleaseReason) {
	for _, e := range a.snapshotHeld() {
		a.settle(e, contract.PermissionStateReleased, reason, sessions.SettleResolved)
		wake(e)
	}
}

// OnSessionGone abandons what a session still has pending (SessionEnd, process lost; §7.2 f) and wakes the waiters.
func (a *Arbiter) OnSessionGone(sessionID string) {
	for _, e := range a.snapshotHeld() {
		if e.sessionID == sessionID {
			a.settle(e, contract.PermissionStateAbandoned, contract.ReleaseReasonSessionGone, sessions.SettleResolved)
			wake(e)
		}
	}
}

// OnStatusChange is an ingest/liveness OnChange hook: a session that ended or was lost abandons its held requests.
func (a *Arbiter) OnStatusChange(c sessions.StatusChange) {
	if c.To == contract.SessionStatusEnded || c.To == contract.SessionStatusLost {
		a.OnSessionGone(c.SessionID)
	}
}

// Wake re-evaluates requests whose rows were changed elsewhere (liveness abandons them in the database directly).
func (a *Arbiter) Wake(ids ...string) {
	for _, id := range ids {
		if e := a.heldEntry(id); e != nil {
			wake(e)
		}
	}
}

func (a *Arbiter) snapshotHeld() []*entry {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]*entry, 0, len(a.held))
	for _, e := range a.held {
		out = append(out, e)
	}
	return out
}

func wake(e *entry) {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

// ---------------------------------------------------------------- helpers

// addEvent stores an event inside tx and queues its envelope for publication after commit.
func (a *Arbiter) addEvent(ctx context.Context, tx *sql.Tx, p *post, sess store.Session, now time.Time, typ string, data any) error {
	opts := []events.Option{events.WithSession(sess.ID), events.WithTimes(now, now), events.WithID(a.cfg.NewID(now))}
	if sess.ProjectID != nil {
		opts = append(opts, events.WithProject(*sess.ProjectID))
	}
	opts = append(opts, events.WithSource(contract.EventSource{Kind: contract.SourceKindDaemon, Name: "arbiter"}))
	ev, err := events.New(typ, data, opts...)
	if err != nil {
		return err
	}
	seq, err := store.Events.Insert(ctx, tx, ev)
	if err != nil {
		return err
	}
	p.envs = append(p.envs, ev.Envelope(seq))
	return nil
}

func (a *Arbiter) flush(p *post) {
	if a.cfg.Publisher != nil {
		for _, e := range p.envs {
			a.cfg.Publisher.Publish(e)
		}
	}
	if a.cfg.OnChange != nil {
		for _, c := range p.changes {
			a.cfg.OnChange(c)
		}
	}
}

func (a *Arbiter) notify(f func(Notifier, context.Context)) {
	if a.cfg.Notifier == nil {
		return
	}
	a.wg.Add(1)
	go func() {
		defer a.wg.Done()
		defer func() {
			if r := recover(); r != nil {
				a.log.Error("arbiter: notifier panic", "panic", r)
			}
		}()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		f(a.cfg.Notifier, ctx)
	}()
}

func strPtr(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func rawPtr(r json.RawMessage) *string {
	if len(r) == 0 || string(r) == "null" {
		return nil
	}
	s := string(r)
	return &s
}

func ptr[T any](v T) *T { return &v }

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func flagsJSON(f []string) string {
	if len(f) == 0 {
		return "[]"
	}
	b, _ := json.Marshal(f)
	return string(b)
}
