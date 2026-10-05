// Package writer owns the only write connection to the Vector database (§6.5, §17).
//
// Every mutation is a job executed by one goroutine. Consecutive jobs are coalesced into a single SQLite
// transaction (at most MaxBatch jobs or BatchWindow after the first job), each inside its own savepoint so
// one failing job rolls back alone. Callers get their result only after the batch commits.
//
// If the database becomes unavailable (disk full, I/O error, corruption, read-only) the writer enters a
// degraded state: submissions fail fast with ErrDegraded and a probe retries every RetryInterval until a
// real write succeeds again (§15 "Database unavailable").
package writer

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"modernc.org/sqlite"
)

// Errors returned to callers.
var (
	ErrClosed   = errors.New("writer: closed")
	ErrDegraded = errors.New("writer: database unavailable (degraded)")
)

// Config tunes the writer; zero values take the spec defaults.
type Config struct {
	QueueSize     int           // default 4096 (§6.5)
	MaxBatch      int           // default 50
	BatchWindow   time.Duration // default 20 ms
	RetryInterval time.Duration // degraded-state probe interval, default 30 s (§15)
	// OnState is called (from the writer goroutine) whenever the degraded state changes.
	OnState func(State)
}

func (c *Config) defaults() {
	if c.QueueSize == 0 {
		c.QueueSize = 4096
	}
	if c.MaxBatch == 0 {
		c.MaxBatch = 50
	}
	if c.BatchWindow == 0 {
		c.BatchWindow = 20 * time.Millisecond
	}
	if c.RetryInterval == 0 {
		c.RetryInterval = 30 * time.Second
	}
}

// State describes the writer's health.
type State struct {
	Degraded bool
	Reason   string // "disk_full", "io_error", "corrupt", "readonly", "cant_open"
	Since    time.Time
	LastErr  string
}

// Job is a unit of work run inside a transaction.
type Job func(ctx context.Context, tx *sql.Tx) error

type request struct {
	ctx    context.Context
	fn     Job
	urgent bool
	done   chan error
	raw    string // non-empty: execute outside a transaction
}

// Writer serialises all writes.
type Writer struct {
	db   *sql.DB
	cfg  Config
	jobs chan *request
	quit chan struct{}
	wg   sync.WaitGroup

	closeOnce sync.Once
	closed    atomic.Bool

	mu    sync.Mutex
	state State

	// Stats for tests and health.
	commits atomic.Int64
	jobsRun atomic.Int64
}

// New starts a writer on db, which must have been opened with MaxOpenConns(1).
func New(db *sql.DB, cfg Config) *Writer {
	cfg.defaults()
	w := &Writer{db: db, cfg: cfg, jobs: make(chan *request, cfg.QueueSize), quit: make(chan struct{})}
	w.wg.Add(1)
	go w.loop()
	return w
}

// Do runs fn in a transaction (batched with neighbours) and waits for the commit.
func (w *Writer) Do(ctx context.Context, fn Job) error { return w.submit(ctx, fn, false) }

// DoNow is like Do but commits immediately instead of waiting for more jobs to batch (latency-sensitive
// writes such as permission decisions).
func (w *Writer) DoNow(ctx context.Context, fn Job) error { return w.submit(ctx, fn, true) }

func (w *Writer) submit(ctx context.Context, fn Job, urgent bool) error {
	if w.closed.Load() {
		return ErrClosed
	}
	if s := w.State(); s.Degraded {
		return fmt.Errorf("%w: %s", ErrDegraded, s.Reason)
	}
	r := &request{ctx: ctx, fn: fn, urgent: urgent, done: make(chan error, 1)}
	select {
	case w.jobs <- r:
	case <-ctx.Done():
		return ctx.Err()
	case <-w.quit:
		return ErrClosed
	}
	select {
	case err := <-r.done:
		return err
	case <-w.quit:
		// The loop drains on close, so a result normally still arrives.
		select {
		case err := <-r.done:
			return err
		case <-time.After(5 * time.Second):
			return ErrClosed
		}
	}
}

// Exec runs a statement that SQLite does not allow inside a transaction (PRAGMA wal_checkpoint, ...) on the
// writer's connection, serialised with the job loop by running it between batches.
func (w *Writer) Exec(ctx context.Context, query string) error {
	done := make(chan error, 1)
	r := &request{ctx: ctx, urgent: true, done: done, raw: query}
	select {
	case w.jobs <- r:
	case <-ctx.Done():
		return ctx.Err()
	case <-w.quit:
		return ErrClosed
	}
	return <-done
}

// State returns the current health.
func (w *Writer) State() State {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.state
}

// Stats reports how many commits and jobs have run (tests, diagnostics).
func (w *Writer) Stats() (commits, jobs int64) { return w.commits.Load(), w.jobsRun.Load() }

// Close drains queued jobs, stops the goroutine and closes the database.
func (w *Writer) Close() error {
	var err error
	w.closeOnce.Do(func() {
		w.closed.Store(true)
		close(w.quit)
		w.wg.Wait()
		err = w.db.Close()
	})
	return err
}

func (w *Writer) setState(s State) {
	w.mu.Lock()
	changed := w.state.Degraded != s.Degraded
	w.state = s
	w.mu.Unlock()
	if changed && w.cfg.OnState != nil {
		w.cfg.OnState(s)
	}
}

func (w *Writer) loop() {
	defer w.wg.Done()
	for {
		select {
		case r := <-w.jobs:
			w.runBatch(r)
		case <-w.quit:
			// Drain what is already queued so callers blocked in submit get answers.
			for {
				select {
				case r := <-w.jobs:
					w.runBatch(r)
				default:
					return
				}
			}
		}
	}
}

type outcome struct {
	req *request
	err error
}

func (w *Writer) runBatch(first *request) {
	ctx := context.Background()
	if first.raw != "" {
		_, err := w.db.ExecContext(first.ctx, first.raw)
		first.done <- err
		if err != nil {
			w.noteError(err)
		}
		return
	}
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		w.fail(first, err)
		return
	}
	var results []outcome
	// fatal is set when a job failed because the database itself is unavailable (disk full, I/O error, ...).
	// SQLite may then have rolled the whole transaction back on its own, so nothing in this batch can be
	// reported as committed.
	var fatal error
	exec := func(r *request) {
		if err := r.ctx.Err(); err != nil {
			results = append(results, outcome{r, err})
			return
		}
		err := w.runJob(tx, r)
		results = append(results, outcome{r, err})
		w.jobsRun.Add(1)
		if err != nil && Classify(err) != "" {
			fatal = err
		}
	}
	exec(first)
	if !first.urgent && fatal == nil {
		timer := time.NewTimer(w.cfg.BatchWindow)
	collect:
		for len(results) < w.cfg.MaxBatch {
			select {
			case r := <-w.jobs:
				if r.raw != "" { // cannot run inside a transaction; finish this batch, then run it alone
					defer w.runBatch(r)
					break collect
				}
				exec(r)
				if r.urgent || fatal != nil {
					break collect
				}
			case <-timer.C:
				break collect
			case <-w.quit:
				break collect
			}
		}
		timer.Stop()
	}
	if fatal != nil {
		_ = tx.Rollback()
		for _, o := range results {
			if o.err != nil {
				o.req.done <- o.err
			} else {
				o.req.done <- fmt.Errorf("writer: batch aborted, nothing committed: %w", fatal)
			}
		}
		w.noteError(fatal)
		return
	}
	if err := tx.Commit(); err != nil {
		_ = tx.Rollback()
		for _, o := range results {
			o.req.done <- fmt.Errorf("writer: commit: %w", err)
		}
		w.noteError(err)
		return
	}
	w.commits.Add(1)
	for _, o := range results {
		o.req.done <- o.err
		if o.err != nil {
			w.noteError(o.err)
		}
	}
}

// runJob executes one job inside a savepoint so its failure does not poison the batch.
func (w *Writer) runJob(tx *sql.Tx, r *request) (err error) {
	if _, err := tx.ExecContext(r.ctx, "SAVEPOINT job"); err != nil {
		return err
	}
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("writer: job panicked: %v", p)
		}
		if err != nil {
			_, _ = tx.ExecContext(context.Background(), "ROLLBACK TO job")
		}
		_, _ = tx.ExecContext(context.Background(), "RELEASE job")
	}()
	return r.fn(r.ctx, tx)
}

func (w *Writer) fail(r *request, err error) {
	r.done <- fmt.Errorf("writer: begin: %w", err)
	w.noteError(err)
}

// noteError enters the degraded state when err means the database itself is unavailable.
func (w *Writer) noteError(err error) {
	reason := Classify(err)
	if reason == "" || w.State().Degraded {
		return
	}
	w.setState(State{Degraded: true, Reason: reason, Since: time.Now(), LastErr: err.Error()})
	w.wg.Add(1)
	go w.probe()
}

// MarkDegraded forces the degraded state from outside (an integrity check found corruption). A "corrupt"
// state never clears by itself: the file must be replaced (store.RecoverFromCorruption).
func (w *Writer) MarkDegraded(reason string, err error) {
	if w.State().Degraded {
		return
	}
	msg := ""
	if err != nil {
		msg = err.Error()
	}
	w.setState(State{Degraded: true, Reason: reason, Since: time.Now(), LastErr: msg})
	w.wg.Add(1)
	go w.probe()
}

// probe retries a real write every RetryInterval until the database accepts writes again.
func (w *Writer) probe() {
	defer w.wg.Done()
	t := time.NewTicker(w.cfg.RetryInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			if w.State().Reason == "corrupt" {
				continue // a damaged file is not fixed by retrying
			}
			if err := w.tryWrite(); err == nil {
				w.setState(State{})
				return
			}
		case <-w.quit:
			return
		}
	}
}

func (w *Writer) tryWrite() error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := w.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO schema_meta(key,value) VALUES('write_probe',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`, time.Now().Format(time.RFC3339Nano)); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

// Classify maps a SQLite error to a degraded-state reason, or "" if the error is an ordinary failure
// (constraint violation, bad SQL, ...) that must not mark the database unavailable.
func Classify(err error) string {
	var se *sqlite.Error
	if !errors.As(err, &se) {
		return ""
	}
	switch se.Code() & 0xff {
	case 13: // SQLITE_FULL
		return "disk_full"
	case 10: // SQLITE_IOERR
		return "io_error"
	case 11, 26: // SQLITE_CORRUPT, SQLITE_NOTADB
		return "corrupt"
	case 8: // SQLITE_READONLY
		return "readonly"
	case 14: // SQLITE_CANTOPEN
		return "cant_open"
	}
	return ""
}
