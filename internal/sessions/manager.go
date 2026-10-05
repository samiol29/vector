package sessions

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"time"

	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/claude/minimize"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/store"
)

// ResolvedProject is the project (and optional git repository) a working directory belongs to. Resolution
// can touch the filesystem (git rev-parse), so it happens before the write transaction, in the ingest path.
type ResolvedProject struct {
	Path string // project root: the repository root for git directories, else the cwd itself
	Name string
	Repo *store.Repository
}

// PathResolver treats the working directory itself as the project (non-git directories are projects too, §8).
// The git collector (phase 10) supplies a resolver that finds repository roots.
type PathResolver struct{}

// Resolve implements the ingest project-resolution contract.
func (PathResolver) Resolve(_ context.Context, cwd string) (ResolvedProject, bool) {
	if cwd == "" {
		return ResolvedProject{}, false
	}
	return ResolvedProject{Path: cwd, Name: filepath.Base(cwd)}, true
}

// Config configures a Manager.
type Config struct {
	Inspector ProcessInspector // default: the real macOS inspector
	NewID     func(time.Time) string
}

// Manager applies hook frames to the session model. It holds a little in-memory state (ordering guard,
// process bindings, the Remote Control id latch) that is rebuilt from the database and from the next
// frames after a restart; the database is authoritative.
type Manager struct {
	cfg Config

	mu       sync.Mutex
	lastMono map[string]int64            // session id -> newest shim_mono applied
	bindings map[string]map[procKey]bool // session id -> every process seen reporting it ("both bindings kept", §6.1)
	bridge   map[procKey]string          // process -> latched Remote Control id
}

type procKey struct{ pid, start int64 }

// NewManager returns a Manager.
func NewManager(cfg Config) *Manager {
	if cfg.Inspector == nil {
		cfg.Inspector = SystemInspector{}
	}
	if cfg.NewID == nil {
		cfg.NewID = events.NewID
	}
	return &Manager{cfg: cfg, lastMono: map[string]int64{}, bindings: map[string]map[procKey]bool{}, bridge: map[procKey]string{}}
}

// Frame is one adapter result ready to be applied.
type Frame struct {
	Result      adapter.Result
	Meta        ipc.Meta
	Project     *ResolvedProject // nil when the event has no usable cwd
	Raw         json.RawMessage  // StorableRaw output (already redacted, content dropped)
	ParseStatus string           // ok | parse_error | unknown_event | dropped
}

// StatusChange reports a session status transition (for notifications and the Live Activity aggregate).
type StatusChange struct {
	SessionID string
	Project   string
	From, To  contract.SessionStatus
	Reason    string
	At        time.Time
}

// Outcome is what Apply produced; the ingest pipeline publishes it after the transaction commits.
type Outcome struct {
	SessionID string
	Created   bool
	Events    []contract.EventEnvelope
	Changes   []StatusChange
}

// Apply records one frame inside the caller's write transaction: it creates or updates the session, stores
// every event, and returns what to publish after commit.
func (m *Manager) Apply(ctx context.Context, tx *sql.Tx, f Frame) (Outcome, error) {
	var out Outcome
	facts := f.Result.Facts
	now := f.Meta.ReceivedAt
	if now.IsZero() {
		now = time.Now()
	}
	// Raw capture first: it must exist even for frames that produce nothing else.
	if len(f.Raw) > 0 {
		if err := store.RawHookEvents.Insert(ctx, tx, store.RawHookEvent{ID: m.cfg.NewID(now), ReceivedAt: now.UnixMilli(), HookEvent: facts.Hook, Frame: string(f.Raw), ParseStatus: orStr(f.ParseStatus, "ok")}); err != nil {
			return out, err
		}
	}
	if facts.Dropped {
		return out, nil
	}
	var sess store.Session
	known := false
	if facts.ClaudeSessionID != "" {
		s, err := store.Sessions.ByClaudeID(ctx, tx, facts.ClaudeSessionID)
		switch {
		case err == nil:
			sess, known = s, true
		case errors.Is(err, store.ErrNotFound):
		default:
			return out, err
		}
	}
	// Frames that identify no session, or carry nothing the model can act on (parse errors, unknown events),
	// only record their events, linked to the session if it is already known.
	if facts.ParseError || facts.UnknownEvent || facts.ClaudeSessionID == "" {
		for _, e := range f.Result.Events {
			if known {
				e.SessionID, e.ProjectID = sess.ID, deref(sess.ProjectID)
			}
			env, err := m.insert(ctx, tx, e, sess.ClaudeSessionID)
			if err != nil {
				return out, err
			}
			out.Events = append(out.Events, env)
		}
		if known {
			out.SessionID = sess.ID
		}
		return out, nil
	}

	prevStatus := sess.Status
	if !known {
		sess = m.newSession(facts, now)
		out.Created, prevStatus = true, ""
	}
	// Event ordering inside a session is by (shim_mono, arrival): an older frame (spool replay, slow shim)
	// still records its events but must not roll the session's state back.
	outdated := m.noteMono(sess.ID, f.Meta.ShimMono)

	var derived []events.Event
	var observations []store.ModeObservation
	if !outdated {
		if f.Project != nil {
			pid, err := m.resolveProject(ctx, tx, *f.Project, now)
			if err != nil {
				return out, err
			}
			sess.ProjectID = &pid
		}
		// A lost or stale session that speaks again is alive again, in the state it was in.
		if !out.Created && (sess.Status == contract.SessionStatusLost || sess.Status == contract.SessionStatusStale) {
			sess.Status = RestoreStatus(sess.Status, deref(sess.StatusReason))
			sess.StatusReason = nil
		}
		d, err := m.bindProcess(ctx, tx, &sess, facts, now, out.Created)
		if err != nil {
			return out, err
		}
		derived = append(derived, d...)
		d, observations = m.observeMode(&sess, facts, now)
		derived = append(derived, d...)
		m.updateIdentityFields(&sess, facts)

		if sig, ok := signalFor(facts); ok {
			pending := 0
			if !out.Created {
				if pending, err = store.PermissionRequests.CountPendingBySession(ctx, tx, sess.ID); err != nil {
					return out, err
				}
			}
			m.applyTransition(&sess, Next(sess.Status, Input{Signal: sig, PendingPermissions: pending}), sig, facts, now)
		}
		m.applyActivity(&sess, facts)
	}
	if ms := now.UnixMilli(); ms > sess.LastEventAt {
		sess.LastEventAt = ms
	}

	// The session row first: observations, subagents and events reference it by foreign key.
	if out.Created {
		if err := store.Sessions.Insert(ctx, tx, sess); err != nil {
			return out, err
		}
	} else if err := store.Sessions.Update(ctx, tx, sess); err != nil {
		return out, err
	}
	out.SessionID = sess.ID
	for _, o := range observations {
		o.SessionID = sess.ID
		if err := store.ModeObservations.Insert(ctx, tx, o); err != nil {
			return out, err
		}
	}
	if err := m.trackSubagent(ctx, tx, sess.ID, facts, now); err != nil {
		return out, err
	}
	if prevStatus != sess.Status {
		out.Changes = append(out.Changes, StatusChange{SessionID: sess.ID, From: prevStatus, To: sess.Status, Reason: deref(sess.StatusReason), At: now})
	}
	all := append(append([]events.Event{}, f.Result.Events...), derived...)
	for _, e := range all {
		e.SessionID, e.ProjectID = sess.ID, deref(sess.ProjectID)
		env, err := m.insert(ctx, tx, e, sess.ClaudeSessionID)
		if err != nil {
			return out, err
		}
		out.Events = append(out.Events, env)
	}
	return out, nil
}

func (m *Manager) insert(ctx context.Context, tx *sql.Tx, e events.Event, claudeSessionID string) (contract.EventEnvelope, error) {
	seq, err := store.Events.Insert(ctx, tx, e)
	if err != nil {
		return contract.EventEnvelope{}, fmt.Errorf("sessions: insert %s: %w", e.Type, err)
	}
	env := e.Envelope(seq)
	if env.Source.ClaudeSessionID == nil && claudeSessionID != "" { // derived events carry it too (§9.1)
		c := claudeSessionID
		env.Source.ClaudeSessionID = &c
	}
	return env, nil
}

func (m *Manager) newSession(f adapter.Facts, now time.Time) store.Session {
	ms := now.UnixMilli()
	s := store.Session{ID: m.cfg.NewID(now), ClaudeSessionID: f.ClaudeSessionID, Status: contract.SessionStatusIdle, StartedAt: ms, LastEventAt: ms, DiscoveredVia: "hook"}
	if f.ObservedAt > 0 {
		s.StartedAt = f.ObservedAt
	}
	if f.StartSource != "" {
		src := f.StartSource
		s.StartSource = &src
	}
	return s
}

func (m *Manager) noteMono(sessionID string, mono int64) (outdated bool) {
	if mono <= 0 {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if mono < m.lastMono[sessionID] {
		return true
	}
	m.lastMono[sessionID] = mono
	return false
}

func (m *Manager) resolveProject(ctx context.Context, tx *sql.Tx, rp ResolvedProject, now time.Time) (string, error) {
	ms := now.UnixMilli()
	var repoID *string
	if rp.Repo != nil {
		r := *rp.Repo
		if r.ID == "" {
			r.ID = m.cfg.NewID(now)
		}
		r.FirstSeenAt, r.LastSeenAt = ms, ms
		stored, err := store.Repositories.Upsert(ctx, tx, r)
		if err != nil {
			return "", err
		}
		repoID = &stored.ID
	}
	p, err := store.Projects.Upsert(ctx, tx, store.Project{ID: m.cfg.NewID(now), Name: rp.Name, Path: rp.Path, RepositoryID: repoID, CreatedAt: ms, UpdatedAt: ms})
	if err != nil {
		return "", err
	}
	return p.ID, nil
}

// updateIdentityFields copies the descriptive fields an event carries onto the session row.
func (m *Manager) updateIdentityFields(s *store.Session, f adapter.Facts) {
	cwd := f.Cwd
	if f.Hook == "CwdChanged" && f.NewCwd != "" {
		cwd = f.NewCwd
	}
	if cwd != "" {
		s.CWD = &cwd
	}
	if f.TranscriptPath != "" {
		tp := f.TranscriptPath
		s.TranscriptPath = &tp
	}
	if f.Model != "" {
		model := f.Model
		s.Model = &model
	}
	if f.Title != "" {
		title := f.Title
		s.Title = &title
	}
}

// signalFor maps a hook event to a state-machine signal. PermissionRequest is deliberately absent: the
// arbiter decides whether the request is held and then calls PermissionRequested.
func signalFor(f adapter.Facts) (Signal, bool) {
	switch f.Hook {
	case "SessionStart":
		if f.StartSource == "compact" {
			return 0, false
		}
		return SigSessionStart, true
	case "SessionEnd":
		return SigSessionEnd, true
	case "UserPromptSubmit":
		return SigPrompt, true
	case "PreToolUse":
		return SigPreTool, true
	case "PostToolUse", "PostToolUseFailure":
		return SigPostTool, true
	case "Stop":
		return SigStop, true
	case "StopFailure":
		return SigStopFailure, true
	case "Notification":
		switch f.NotificationType {
		case "idle_prompt", "agent_needs_input", "elicitation_dialog":
			return SigNeedsInput, true
		}
	}
	return 0, false
}

func (m *Manager) applyTransition(s *store.Session, next contract.SessionStatus, sig Signal, f adapter.Facts, now time.Time) {
	prev := s.Status
	s.Status = next
	reason := ""
	switch next {
	case contract.SessionStatusNeedsInput:
		reason = f.NotificationType
	case contract.SessionStatusErrored:
		reason = f.ErrorType
	case contract.SessionStatusEnded:
		er := f.EndReason
		s.EndReason = &er
		ms := now.UnixMilli()
		s.EndedAt = &ms
		reason = er
	}
	if reason != "" {
		s.StatusReason = &reason
	} else {
		s.StatusReason = nil
	}
	if prev == contract.SessionStatusEnded && next != contract.SessionStatusEnded {
		s.EndedAt, s.EndReason = nil, nil // resumed
	}
	if sig == SigSessionStart && f.StartSource != "" {
		src := f.StartSource
		s.StartSource = &src
	}
}

func (m *Manager) applyActivity(s *store.Session, f adapter.Facts) {
	switch f.Hook {
	case "PreToolUse":
		a := minimize.Activity(f.ToolName, f.ToolInput.Summary)
		s.CurrentActivity = &a
	case "Stop", "StopFailure", "SessionEnd":
		s.CurrentActivity = nil
	}
}

// observeMode records the permission mode an event carried (§2.1, §8): the observation timestamp always
// moves; an observation row (and, after the first, a mode.changed event) exists only when the mode differs
// from the previous one. The rows are returned, not inserted: the session may not exist yet.
func (m *Manager) observeMode(s *store.Session, f adapter.Facts, now time.Time) ([]events.Event, []store.ModeObservation) {
	if f.PermissionMode == "" {
		return nil, nil
	}
	mode := contract.PermissionMode(f.PermissionMode)
	ms := now.UnixMilli()
	prev := s.PermissionMode
	s.PermissionMode, s.PermissionModeObservedAt = &mode, &ms
	if prev != nil && *prev == mode {
		return nil, nil
	}
	obs := store.ModeObservation{ID: m.cfg.NewID(now), Mode: f.PermissionMode, ObservedAt: ms, ViaEvent: f.Hook, Changed: prev != nil}
	if prev == nil {
		return nil, []store.ModeObservation{obs}
	}
	from := string(*prev)
	e, err := events.New(contract.EventTypeModeChanged, contract.DataModeChanged{From: &from, To: f.PermissionMode}, events.WithTimes(now, now),
		events.WithSource(contract.EventSource{Kind: contract.SourceKindDaemon, Name: "sessions"}))
	if err != nil {
		return nil, []store.ModeObservation{obs}
	}
	return []events.Event{e}, []store.ModeObservation{obs}
}

// trackSubagent keeps the subagents table in step with SubagentStart/Stop and closes the books at SessionEnd.
func (m *Manager) trackSubagent(ctx context.Context, tx *sql.Tx, sessionID string, f adapter.Facts, now time.Time) error {
	ms := now.UnixMilli()
	switch f.Hook {
	case "SubagentStart":
		var at *string
		if f.AgentType != "" {
			t := f.AgentType
			at = &t
		}
		return store.Subagents.Start(ctx, tx, store.Subagent{ID: m.cfg.NewID(now), SessionID: sessionID, AgentID: f.AgentID, AgentType: at, StartedAt: ms})
	case "SubagentStop":
		_, err := store.Subagents.Stop(ctx, tx, sessionID, f.AgentID, ms)
		return err
	case "SessionEnd":
		_, err := store.Subagents.MarkPartial(ctx, tx, sessionID, ms) // SubagentStart without a Stop within the session lifetime (§2.4 U6)
		return err
	}
	return nil
}

// ---------------------------------------------------------------- permission hooks (called by the arbiter)

// SettleKind says how a permission request stopped waiting.
type SettleKind int

const (
	// SettleResolved: a decision was delivered, the owner answered natively, or the request timed out; the
	// turn continues (unless another request is still pending).
	SettleResolved SettleKind = iota
	// SettleInterrupted: deny+interrupt or a native deny: no Stop will follow, so the session returns to idle.
	SettleInterrupted
)

// PermissionRequested moves the session to awaiting_permission after the arbiter persisted a pending request.
func (m *Manager) PermissionRequested(ctx context.Context, tx *sql.Tx, sessionID string, now time.Time) (StatusChange, bool, error) {
	return m.settle(ctx, tx, sessionID, now, Input{Signal: SigPermissionRequested}, true)
}

// PermissionSettled updates the session after a request left the pending state (the request row is already updated).
func (m *Manager) PermissionSettled(ctx context.Context, tx *sql.Tx, sessionID string, kind SettleKind, now time.Time) (StatusChange, bool, error) {
	sig := SigPermissionResolved
	if kind == SettleInterrupted {
		sig = SigPermissionInterrupted
	}
	return m.settle(ctx, tx, sessionID, now, Input{Signal: sig}, false)
}

func (m *Manager) settle(ctx context.Context, tx *sql.Tx, sessionID string, now time.Time, in Input, requested bool) (StatusChange, bool, error) {
	s, err := store.Sessions.ByID(ctx, tx, sessionID)
	if err != nil {
		return StatusChange{}, false, err
	}
	if in.PendingPermissions, err = store.PermissionRequests.CountPendingBySession(ctx, tx, sessionID); err != nil {
		return StatusChange{}, false, err
	}
	prev := s.Status
	if !IsLive(prev) && prev != contract.SessionStatusEnded {
		prev = RestoreStatus(prev, deref(s.StatusReason))
	}
	next := Next(prev, in)
	if next == s.Status {
		return StatusChange{}, false, nil
	}
	s.Status, s.StatusReason = next, nil
	if ms := now.UnixMilli(); ms > s.LastEventAt {
		s.LastEventAt = ms
	}
	if err := store.Sessions.Update(ctx, tx, s); err != nil {
		return StatusChange{}, false, err
	}
	return StatusChange{SessionID: sessionID, From: prev, To: next, At: now}, true, nil
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func orStr(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
