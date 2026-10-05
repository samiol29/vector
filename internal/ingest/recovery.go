package ingest

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

// RecoveryDeps are the pieces daemon restart recovery (§6.4) drives.
type RecoveryDeps struct {
	Store         *store.Store
	Pipeline      *Pipeline // must already be running
	Sessions      *sessions.Manager
	Liveness      *sessions.Liveness
	Backfill      *sessions.Backfill // optional
	Emitter       Emitter
	SpoolDir      string
	RunID         string
	Version       string
	ClaudeVersion string
	Now           func() time.Time
	Logger        *slog.Logger
	// SpoolBatch is how many frames a replay commits at a time (default 200).
	SpoolBatch int
}

// RecoveryResult says what recovery found and did.
type RecoveryResult struct {
	Crashed       bool // the previous daemon did not shut down cleanly: send the "restarted after a crash" alert
	PreviousRunID string
	Released      []string // pending permission requests released with reason daemon_restart
	Spool         ipc.ReplayStats
	Lost          int
	Stale         int
	Backfill      sessions.BackfillResult
}

// Recover performs the §6.4 start-up sequence. The order differs from the spec's numbering in one harmless
// way: pending requests are released first (nothing can still be holding them after a restart, so doing it
// before the spool replay costs nothing and keeps replayed frames from racing a stale `awaiting_permission`).
//
//  1. record whether the previous run crashed, and start this run;
//  2. release every request that was pending: its shim already saw the socket close and returned no
//     decision, so the native prompt is the only path left (reason daemon_restart);
//  3. replay spool/*.jsonl through the normal ingest path, deleting each file after its frames commit;
//  4. liveness sweep over all non-ended sessions;
//  5. transcript-stat backfill (names and mtimes only, never content).
func Recover(ctx context.Context, d RecoveryDeps) (RecoveryResult, error) {
	var res RecoveryResult
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	log := d.Logger
	if log == nil {
		log = slog.Default()
	}
	t := now()
	if d.SpoolBatch == 0 {
		d.SpoolBatch = 200
	}

	// 1. crash detection
	prev, err := store.DaemonRuns.Previous(ctx, d.Store.Read(), d.RunID)
	if err == nil {
		res.PreviousRunID = prev.ID
		res.Crashed = prev.CleanShutdownAt == nil
	} else if !errors.Is(err, store.ErrNotFound) {
		return res, err
	}
	if err := d.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		if res.Crashed && prev.CrashDetectedAt == nil {
			if err := store.DaemonRuns.MarkCrash(ctx, tx, prev.ID, t.UnixMilli()); err != nil {
				return err
			}
		}
		cv := (*string)(nil)
		if d.ClaudeVersion != "" {
			cv = &d.ClaudeVersion
		}
		return store.DaemonRuns.Start(ctx, tx, store.DaemonRun{ID: d.RunID, Version: d.Version, StartedAt: t.UnixMilli(), ClaudeCodeVersion: cv})
	}); err != nil {
		return res, err
	}
	v := d.Version
	if _, err := d.Emitter.Emit(ctx, contract.EventTypeDaemonStarted, contract.DataDaemon{Version: &v}); err != nil {
		log.Warn("recovery: emit daemon.started", "err", err)
	}
	if res.Crashed {
		if _, err := d.Emitter.Emit(ctx, contract.EventTypeDaemonCrashRecovered, contract.DataDaemon{Version: &v}); err != nil {
			log.Warn("recovery: emit daemon.crash_recovered", "err", err)
		}
	}

	// 2. pending requests
	if err := d.Store.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		ids, err := store.PermissionRequests.ReleaseAllPending(ctx, tx, contract.ReleaseReasonDaemonRestart, t.UnixMilli())
		if err != nil {
			return err
		}
		res.Released = ids
		// Sessions that were waiting on one of them are now waiting on the native prompt: the turn is in flight.
		rows, err := store.Sessions.List(ctx, tx, store.SessionFilter{Statuses: []contract.SessionStatus{contract.SessionStatusAwaitingPermission}, Limit: 500})
		if err != nil {
			return err
		}
		for _, s := range rows {
			if _, _, err := d.Sessions.PermissionSettled(ctx, tx, s.ID, sessions.SettleResolved, t); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		return res, err
	}

	// 3. spool replay
	if d.SpoolDir != "" {
		res.Spool, err = ipc.ReplaySpoolBatch(ctx, d.SpoolDir, d.SpoolBatch, func(frames []ipc.Frame) error {
			return d.Pipeline.ProcessBatch(ctx, frames, now())
		})
		if err != nil {
			return res, err
		}
	}

	// 4. liveness
	if d.Liveness != nil {
		sw, err := d.Liveness.Sweep(ctx, now())
		if err != nil {
			return res, err
		}
		res.Lost, res.Stale = len(sw.Lost), len(sw.Stale)
	}

	// 5. backfill
	if d.Backfill != nil {
		if bf, berr := d.Backfill.Run(ctx); berr != nil {
			log.Warn("recovery: transcript backfill", "err", berr) // best effort: never blocks start-up
		} else {
			res.Backfill = bf
		}
	}
	return res, nil
}
