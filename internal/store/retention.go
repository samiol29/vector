package store

import (
	"context"
	"database/sql"
	"fmt"
	"log/slog"
	"time"
)

// Retention holds the pruning horizons (§8 "Retention", defaults below). audit_log, permission_requests,
// permission_decisions and device_keys (revoked keys included) are never pruned.
type Retention struct {
	EventsDays          int           // 30
	RawHookHours        int           // 72
	RawHookMaxRows      int           // 100 000: a safety cap on top of the 72 h window so heavy use cannot blow the DB size budget
	CheckRunsDays       int           // 90 ...
	CheckRunsKeep       int           // ... or the newest 200 per check, whichever keeps more
	NotificationsDays   int           // 30
	ChallengeGrace      time.Duration // 24 h after expiry
	TokenGrace          time.Duration // 24 h after expiry
	APNsInvalidatedDays int           // 30
	LiveActivitiesDays  int           // 30
	EndedSessionsDays   int           // 180
	Batch               int           // rows per delete batch, default 500
}

// DefaultRetention returns the spec defaults.
func DefaultRetention() Retention {
	return Retention{EventsDays: 30, RawHookHours: 72, RawHookMaxRows: 100_000, CheckRunsDays: 90, CheckRunsKeep: 200, NotificationsDays: 30,
		ChallengeGrace: 24 * time.Hour, TokenGrace: 24 * time.Hour, APNsInvalidatedDays: 30, LiveActivitiesDays: 30, EndedSessionsDays: 180, Batch: 500}
}

func (r *Retention) normalize() {
	d := DefaultRetention()
	if r.EventsDays <= 0 {
		r.EventsDays = d.EventsDays
	}
	if r.RawHookHours <= 0 {
		r.RawHookHours = d.RawHookHours
	}
	if r.RawHookMaxRows <= 0 {
		r.RawHookMaxRows = d.RawHookMaxRows
	}
	if r.CheckRunsDays <= 0 {
		r.CheckRunsDays = d.CheckRunsDays
	}
	if r.CheckRunsKeep <= 0 {
		r.CheckRunsKeep = d.CheckRunsKeep
	}
	if r.NotificationsDays <= 0 {
		r.NotificationsDays = d.NotificationsDays
	}
	if r.ChallengeGrace <= 0 {
		r.ChallengeGrace = d.ChallengeGrace
	}
	if r.TokenGrace <= 0 {
		r.TokenGrace = d.TokenGrace
	}
	if r.APNsInvalidatedDays <= 0 {
		r.APNsInvalidatedDays = d.APNsInvalidatedDays
	}
	if r.LiveActivitiesDays <= 0 {
		r.LiveActivitiesDays = d.LiveActivitiesDays
	}
	if r.EndedSessionsDays <= 0 {
		r.EndedSessionsDays = d.EndedSessionsDays
	}
	if r.Batch <= 0 {
		r.Batch = d.Batch
	}
}

// PruneStats counts rows deleted per category.
type PruneStats map[string]int64

func (s PruneStats) total() (n int64) {
	for _, v := range s {
		n += v
	}
	return n
}

const day = 24 * time.Hour

// Prune applies the retention policy in small batches, each its own writer job so request-path writes
// interleave with it. It returns when every category is exhausted or ctx is cancelled.
func (s *Store) Prune(ctx context.Context, now time.Time, r Retention) (PruneStats, error) {
	r.normalize()
	ms := func(d time.Duration) int64 { return now.Add(-d).UnixMilli() }
	nowMs := now.UnixMilli()
	stats := PruneStats{}
	type step struct {
		name string
		run  func(ctx context.Context, tx *sql.Tx) (int64, error)
		// progress, when set, reports how many rows were handled (>= deleted); it drives the batch loop.
		progress func(ctx context.Context, tx *sql.Tx) (deleted, handled int64, err error)
	}
	steps := []step{
		{name: "events", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return Events.DeleteBefore(ctx, tx, ms(time.Duration(r.EventsDays)*day), r.Batch)
		}},
		{name: "raw_hook_events", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return RawHookEvents.DeleteBefore(ctx, tx, ms(time.Duration(r.RawHookHours)*time.Hour), r.Batch)
		}},
		{name: "raw_hook_events_cap", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return RawHookEvents.DeleteBeyond(ctx, tx, r.RawHookMaxRows, r.Batch)
		}},
		{name: "check_runs", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return CheckRuns.Prune(ctx, tx, ms(time.Duration(r.CheckRunsDays)*day), r.CheckRunsKeep, r.Batch)
		}},
		{name: "notifications", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return Notifications.DeleteBefore(ctx, tx, ms(time.Duration(r.NotificationsDays)*day), r.Batch)
		}},
		{name: "auth_challenges", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return Challenges.DeleteExpired(ctx, tx, nowMs, r.ChallengeGrace.Milliseconds(), r.Batch)
		}},
		{name: "access_tokens", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return AccessTokens.DeleteExpired(ctx, tx, nowMs, r.TokenGrace.Milliseconds(), r.Batch)
		}},
		{name: "pairing_codes", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return PairingCodes.DeleteExpired(ctx, tx, nowMs, r.ChallengeGrace.Milliseconds(), r.Batch)
		}},
		{name: "apns_registrations", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return APNsRegistrations.DeleteInvalidatedBefore(ctx, tx, ms(time.Duration(r.APNsInvalidatedDays)*day), r.Batch)
		}},
		{name: "live_activities", run: func(ctx context.Context, tx *sql.Tx) (int64, error) {
			return LiveActivities.DeleteEndedBefore(ctx, tx, ms(time.Duration(r.LiveActivitiesDays)*day), r.Batch)
		}},
		{name: "sessions", progress: func(ctx context.Context, tx *sql.Tx) (int64, int64, error) {
			return pruneSessions(ctx, tx, ms(time.Duration(r.EndedSessionsDays)*day), r.Batch)
		}},
	}
	for _, st := range steps {
		for {
			if err := ctx.Err(); err != nil {
				return stats, err
			}
			var deleted, handled int64
			err := s.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
				var err error
				if st.progress != nil {
					deleted, handled, err = st.progress(ctx, tx)
				} else {
					deleted, err = st.run(ctx, tx)
					handled = deleted
				}
				return err
			})
			if err != nil {
				return stats, fmt.Errorf("store: prune %s: %w", st.name, err)
			}
			stats[st.name] += deleted
			if handled < int64(r.Batch) {
				break
			}
		}
	}
	return stats, nil
}

// pruneSessions deletes the children of ended sessions older than cutoff, then the sessions themselves,
// except those referenced by permission_requests: permission records are kept forever (§8), and their FK to
// sessions means the (otherwise empty) session row stays behind as a tombstone. Only sessions that still
// have something to prune are selected, so tombstones never block the queue. It returns the number of
// session rows deleted and the number of sessions handled.
func pruneSessions(ctx context.Context, tx *sql.Tx, cutoffMs int64, batch int) (deleted, handled int64, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT id FROM sessions s WHERE status='ended' AND ended_at<?
		AND (NOT EXISTS (SELECT 1 FROM permission_requests p WHERE p.session_id=s.id)
		     OR EXISTS (SELECT 1 FROM events e WHERE e.session_id=s.id)
		     OR EXISTS (SELECT 1 FROM subagents a WHERE a.session_id=s.id)
		     OR EXISTS (SELECT 1 FROM permission_mode_observations m WHERE m.session_id=s.id))
		ORDER BY ended_at LIMIT ?`, cutoffMs, batch)
	if err != nil {
		return 0, 0, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			_ = rows.Close()
			return 0, 0, err
		}
		ids = append(ids, id)
	}
	_ = rows.Close()
	for _, id := range ids {
		for _, q := range []string{
			`DELETE FROM events WHERE session_id=?`,
			`DELETE FROM subagents WHERE session_id=?`,
			`DELETE FROM permission_mode_observations WHERE session_id=?`,
			`UPDATE check_runs SET session_id=NULL WHERE session_id=?`,
			`UPDATE sessions SET predecessor_session_id=NULL WHERE predecessor_session_id=?`,
		} {
			if _, err := tx.ExecContext(ctx, q, id); err != nil {
				return deleted, handled, err
			}
		}
		res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id=? AND NOT EXISTS (SELECT 1 FROM permission_requests WHERE session_id=?)`, id, id)
		if err != nil {
			return deleted, handled, err
		}
		n, _ := res.RowsAffected()
		deleted += n
		handled++
	}
	return deleted, handled, nil
}

// MaintenanceOptions drives the hourly housekeeping loop (§8, §15).
type MaintenanceOptions struct {
	Interval  time.Duration // default 1 h
	Retention Retention
	// RetentionFn, when set, is consulted every round instead of Retention (config reload changes it).
	RetentionFn func() Retention
	Logger      *slog.Logger
	OnPruned    func(PruneStats)
	OnCorrupt   func(error) // quick_check failed: the daemon switches to degraded mode and may call RecoverFromCorruption
	Checkpoint  bool        // run a PASSIVE WAL checkpoint each round
	Now         func() time.Time
}

// RunMaintenance prunes, checks integrity and checkpoints every Interval until ctx is done.
func (s *Store) RunMaintenance(ctx context.Context, o MaintenanceOptions) {
	if o.Interval <= 0 {
		o.Interval = time.Hour
	}
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	t := time.NewTicker(o.Interval)
	defer t.Stop()
	for {
		s.maintainOnce(ctx, o)
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

func (s *Store) maintainOnce(ctx context.Context, o MaintenanceOptions) {
	if err := s.QuickCheck(ctx); err != nil {
		o.Logger.Error("store: integrity check failed", "err", err)
		s.markCorrupt(err)
		if o.OnCorrupt != nil {
			o.OnCorrupt(err)
		}
		return
	}
	if s.Degraded() {
		return
	}
	ret := o.Retention
	if o.RetentionFn != nil {
		ret = o.RetentionFn()
	}
	stats, err := s.Prune(ctx, o.Now(), ret)
	if err != nil {
		o.Logger.Warn("store: prune", "err", err)
	} else if stats.total() > 0 {
		o.Logger.Info("store: pruned", "rows", stats.total(), "detail", map[string]int64(stats))
		if o.OnPruned != nil {
			o.OnPruned(stats)
		}
	}
	if o.Checkpoint {
		if err := s.Checkpoint(ctx, "PASSIVE"); err != nil {
			o.Logger.Warn("store: checkpoint", "err", err)
		}
	}
}

func (s *Store) markCorrupt(err error) {
	w, _ := s.writerAndReader()
	w.MarkDegraded("corrupt", err)
}
