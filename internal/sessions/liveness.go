package sessions

import (
	"context"
	"database/sql"
	"log/slog"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/events"
	"github.com/samiol29/vector/internal/store"
)

// Timing rules of §6.3.
const (
	SweepInterval      = 10 * time.Second
	NoProcessLostAfter = 10 * time.Minute // a "working" session with no known process and no events
	StaleAfter         = 6 * time.Hour    // quiet session with no known process: display only
)

// LostInfo describes a session the sweep declared lost.
type LostInfo struct {
	SessionID string
	Project   string
	Was       contract.SessionStatus
	Abandoned []string // permission requests abandoned with it (§7.2 f)
	Event     contract.EventEnvelope
}

// SweepResult is what one liveness sweep changed.
type SweepResult struct {
	Lost       []LostInfo
	Stale      []string
	Uncontend  []string
	Checked    int
	Skipped    int // changed under us between the read and the write transaction
	Envelopes  []contract.EventEnvelope
	Abandoned  []string
	StatusDiff []StatusChange
}

// Publisher receives committed events.
type Publisher interface {
	Publish(e contract.EventEnvelope)
}

// Liveness checks that the processes behind sessions still exist (§6.3).
type Liveness struct {
	Store     *store.Store
	Manager   *Manager
	Inspector ProcessInspector
	Publisher Publisher
	// OnLost is called after commit for every lost session (the daemon alerts when Was was working or
	// awaiting_permission, and tells the arbiter the requests were abandoned).
	OnLost   func(LostInfo)
	OnChange func(StatusChange)
	Logger   *slog.Logger
}

// Sweep inspects every non-ended session and applies the rules of §6.3.
func (l *Liveness) Sweep(ctx context.Context, now time.Time) (SweepResult, error) {
	var res SweepResult
	insp := l.Inspector
	if insp == nil {
		insp = SystemInspector{}
	}
	all, err := store.Sessions.NotEnded(ctx, l.Store.Read())
	if err != nil {
		return res, err
	}
	type verdict struct {
		s      store.Session
		lost   bool
		stale  bool
		single bool // contended session down to one live process
	}
	var todo []verdict
	for _, s := range all {
		if s.Status == contract.SessionStatusLost || s.Status == contract.SessionStatusStale {
			continue
		}
		res.Checked++
		bindings := l.Manager.liveBindings(s)
		quiet := now.Sub(time.UnixMilli(s.LastEventAt))
		if len(bindings) > 0 {
			alive := 0
			for _, b := range bindings {
				if insp.Alive(int(b.pid), b.start) {
					alive++
				}
			}
			switch {
			case alive == 0:
				todo = append(todo, verdict{s: s, lost: true})
			case s.Contended && alive == 1:
				todo = append(todo, verdict{s: s, single: true})
			}
			continue
		}
		// no known process (the U3 fallback)
		switch {
		case s.Status == contract.SessionStatusWorking && quiet > NoProcessLostAfter:
			todo = append(todo, verdict{s: s, lost: true})
		case quiet > StaleAfter && (s.Status == contract.SessionStatusIdle || s.Status == contract.SessionStatusNeedsInput || s.Status == contract.SessionStatusErrored):
			todo = append(todo, verdict{s: s, stale: true})
		}
	}
	if len(todo) == 0 {
		return res, nil
	}
	err = l.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		for _, v := range todo {
			cur, err := store.Sessions.ByID(ctx, tx, v.s.ID)
			if err != nil {
				return err
			}
			// A session that spoke up between our read and this write is alive: leave it alone.
			if cur.Status != v.s.Status || cur.LastEventAt != v.s.LastEventAt {
				res.Skipped++
				continue
			}
			switch {
			case v.lost:
				info, err := l.markLost(ctx, tx, cur, now)
				if err != nil {
					return err
				}
				res.Lost = append(res.Lost, info)
				res.Abandoned = append(res.Abandoned, info.Abandoned...)
				res.Envelopes = append(res.Envelopes, info.Event)
				res.StatusDiff = append(res.StatusDiff, StatusChange{SessionID: cur.ID, From: cur.Status, To: contract.SessionStatusLost, At: now})
			case v.stale:
				reason := StaleReason(cur.Status)
				prev := cur.Status
				cur.Status, cur.StatusReason = contract.SessionStatusStale, &reason
				if err := store.Sessions.Update(ctx, tx, cur); err != nil {
					return err
				}
				res.Stale = append(res.Stale, cur.ID)
				res.StatusDiff = append(res.StatusDiff, StatusChange{SessionID: cur.ID, From: prev, To: contract.SessionStatusStale, Reason: reason, At: now})
			case v.single:
				cur.Contended = false
				if err := store.Sessions.Update(ctx, tx, cur); err != nil {
					return err
				}
				res.Uncontend = append(res.Uncontend, cur.ID)
			}
		}
		return nil
	})
	if err != nil {
		return res, err
	}
	for _, e := range res.Envelopes {
		if l.Publisher != nil {
			l.Publisher.Publish(e)
		}
	}
	for _, c := range res.StatusDiff {
		if l.OnChange != nil {
			l.OnChange(c)
		}
	}
	for _, info := range res.Lost {
		if l.OnLost != nil {
			l.OnLost(info)
		}
	}
	return res, nil
}

func (l *Liveness) markLost(ctx context.Context, tx *sql.Tx, s store.Session, now time.Time) (LostInfo, error) {
	was := s.Status
	abandoned, err := store.PermissionRequests.AbandonPendingBySession(ctx, tx, s.ID, "session_gone", now.UnixMilli())
	if err != nil {
		return LostInfo{}, err
	}
	reason := LostReason(was)
	s.Status, s.StatusReason, s.CurrentActivity = contract.SessionStatusLost, &reason, nil
	if s.PID != nil {
		if err := l.Manager.ProcessGone(ctx, tx, *s.PID, deref64(s.PIDStartUS)); err != nil {
			return LostInfo{}, err
		}
		s.BridgeSessionID = nil
	}
	s.Contended = false
	if err := store.Sessions.Update(ctx, tx, s); err != nil {
		return LostInfo{}, err
	}
	if _, err := store.Subagents.MarkPartial(ctx, tx, s.ID, now.UnixMilli()); err != nil {
		return LostInfo{}, err
	}
	e, err := events.New(contract.EventTypeSessionProcessLost, contract.DataSessionProcessLost{LastStatus: was}, events.WithTimes(now, now),
		events.WithSession(s.ID), events.WithSource(contract.EventSource{Kind: contract.SourceKindDaemon, Name: "liveness"}))
	if err != nil {
		return LostInfo{}, err
	}
	if s.ProjectID != nil {
		e.ProjectID = *s.ProjectID
	}
	env, err := l.Manager.insert(ctx, tx, e, s.ClaudeSessionID)
	if err != nil {
		return LostInfo{}, err
	}
	name := ""
	if s.ProjectID != nil {
		if p, err := store.Projects.ByID(ctx, tx, *s.ProjectID); err == nil {
			name = p.Name
		}
	}
	return LostInfo{SessionID: s.ID, Project: name, Was: was, Abandoned: abandoned, Event: env}, nil
}

// Run sweeps every SweepInterval and immediately whenever wake is signalled, until ctx is done.
func (l *Liveness) Run(ctx context.Context, wake <-chan struct{}) {
	log := l.Logger
	if log == nil {
		log = slog.Default()
	}
	t := time.NewTicker(SweepInterval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-wake:
		}
		if _, err := l.Sweep(ctx, time.Now()); err != nil && ctx.Err() == nil {
			log.Warn("sessions: liveness sweep failed", "err", err)
		}
	}
}
