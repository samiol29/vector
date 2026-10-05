package sessions

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"golang.org/x/sys/unix"

	"github.com/samiol29/vector/internal/claude/adapter"
	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/store"
)

// ProcessInspector answers "is this process still the one that reported the session?" (§6.3).
type ProcessInspector interface {
	// Alive reports whether pid exists AND, when startUS is non-zero, still has that start time. A recycled
	// PID (same number, different start time) is dead for our purposes.
	Alive(pid int, startUS int64) bool
}

// SystemInspector is the real macOS inspector: kill(pid, 0) plus the kinfo_proc start time.
type SystemInspector struct{}

// Alive implements ProcessInspector.
func (SystemInspector) Alive(pid int, startUS int64) bool {
	if pid <= 0 {
		return false
	}
	if err := unix.Kill(pid, 0); err != nil && !errors.Is(err, unix.EPERM) {
		return false // ESRCH: gone
	}
	if startUS == 0 {
		return true
	}
	cur, err := ipc.ProcessStartUS(pid)
	if err != nil {
		return false
	}
	return cur == startUS
}

// bindProcess records the (pid, start time) that reported the session, the lineage of brand-new sessions,
// the contended flag, and the Remote Control id latch (§6.1).
func (m *Manager) bindProcess(ctx context.Context, tx *sql.Tx, s *store.Session, f adapter.Facts, now time.Time, created bool) ([]events.Event, error) {
	if f.PID <= 0 {
		return nil, nil
	}
	pid, start := int64(f.PID), f.PIDStartUS
	key := procKey{pid, start}
	var derived []events.Event

	if created && (f.StartSource == "clear" || f.StartSource == "resume" || f.StartSource == "fork") {
		// Lineage: the predecessor is the last session seen on this process (compact never creates a session).
		prev, err := store.Sessions.ByProcess(ctx, tx, pid, start)
		if err != nil {
			return nil, err
		}
		for _, p := range prev {
			if p.ID != s.ID {
				id := p.ID
				s.PredecessorSessionID = &id
				break
			}
		}
	}

	m.mu.Lock()
	if m.bindings[s.ID] == nil {
		m.bindings[s.ID] = map[procKey]bool{}
	}
	m.bindings[s.ID][key] = true
	m.mu.Unlock()

	switch {
	case s.PID == nil:
		s.PID, s.PIDStartUS = &pid, &start
	case *s.PID != pid || deref64(s.PIDStartUS) != start:
		oldPID, oldStart := *s.PID, deref64(s.PIDStartUS)
		// The same Claude session id now reports from another process: resumed elsewhere, or two live
		// processes at once (contended). Both bindings are remembered; the row keeps the newest.
		s.Contended = m.cfg.Inspector.Alive(int(oldPID), oldStart)
		s.BridgeSessionID = nil // the old process's Remote Control link no longer applies
		s.PID, s.PIDStartUS = &pid, &start
		e, err := events.New(contract.EventTypeSessionProcessChanged, contract.DataSessionProcessChanged{OldPID: int(oldPID), NewPID: int(pid)},
			events.WithTimes(now, now), events.WithSource(contract.EventSource{Kind: contract.SourceKindDaemon, Name: "sessions"}))
		if err == nil {
			derived = append(derived, e)
		}
	}

	return derived, m.latchBridge(ctx, tx, s, key, f.BridgeSessionID)
}

// latchBridge implements the §6.1 rule: the Remote Control id is latched onto the process from the first
// frame that carries one, survives frames that omit it (SessionStart and SessionEnd do, OBSERVED), is shared
// by every session of that process, and is cleared only when the process ends or changes.
func (m *Manager) latchBridge(ctx context.Context, tx *sql.Tx, s *store.Session, key procKey, frameBridge string) error {
	m.mu.Lock()
	cur, have := m.bridge[key]
	m.mu.Unlock()
	if frameBridge == "" && !have {
		// after a restart the in-memory latch is empty: recover it from the database
		b, err := store.Sessions.BridgeForProcess(ctx, tx, key.pid, key.start)
		if err != nil {
			return err
		}
		if b != "" {
			cur, have = b, true
			m.mu.Lock()
			m.bridge[key] = b
			m.mu.Unlock()
		}
	}
	if frameBridge != "" {
		if !have || cur != frameBridge {
			m.mu.Lock()
			m.bridge[key] = frameBridge
			m.mu.Unlock()
		}
		cur = frameBridge
		have = true
		// sessions sharing the process inherit the id (one RC server hosts many sessions)
		if _, err := store.Sessions.SetBridgeForProcess(ctx, tx, key.pid, key.start, &frameBridge); err != nil {
			return err
		}
	}
	if have && (s.BridgeSessionID == nil || *s.BridgeSessionID != cur) {
		b := cur
		s.BridgeSessionID = &b
	}
	return nil
}

// ProcessGone forgets the process's latch and bindings and clears the Remote Control id of its sessions.
func (m *Manager) ProcessGone(ctx context.Context, tx *sql.Tx, pid, start int64) error {
	key := procKey{pid, start}
	m.mu.Lock()
	delete(m.bridge, key)
	for id, set := range m.bindings {
		delete(set, key)
		if len(set) == 0 {
			delete(m.bindings, id)
		}
	}
	m.mu.Unlock()
	_, err := store.Sessions.SetBridgeForProcess(ctx, tx, pid, start, nil)
	return err
}

// LiveBindings returns the processes known to report a session (primary plus any contended ones).
func (m *Manager) liveBindings(s store.Session) []procKey {
	m.mu.Lock()
	defer m.mu.Unlock()
	set := map[procKey]bool{}
	for k := range m.bindings[s.ID] {
		set[k] = true
	}
	if s.PID != nil {
		set[procKey{*s.PID, deref64(s.PIDStartUS)}] = true
	}
	out := make([]procKey, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	return out
}

func deref64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
