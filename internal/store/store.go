// Package store is Vector's persistence layer: SQLite in WAL mode via the pure-Go modernc driver, one
// writer goroutine (internal/store/writer) and a pool of read-only connections (§4.1, §6.5, §8).
//
// Repositories are stateless values whose methods take a Querier, so the same query code runs on a read
// connection or inside a writer transaction.
package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" driver

	"github.com/samiol29/vector/internal/store/writer"
)

// Querier is satisfied by *sql.DB, *sql.Tx and *sql.Conn.
type Querier interface {
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

// ErrNotFound is returned by repository lookups that match no row.
var ErrNotFound = errors.New("store: not found")

// Options configures Open.
type Options struct {
	Path      string        // database file; its directory is created with mode 0700
	ReadConns int           // read pool size, default 4
	Writer    writer.Config // batching and degraded-state tuning
	// NoRecovery makes a corrupt database an error instead of setting it aside. Admin tools use it so that a CLI
	// can never rename the file out from under a running daemon.
	NoRecovery bool
}

// Recovery describes a corrupt database that Open set aside.
type Recovery struct {
	Reason      string
	CorruptPath string // the renamed database file
	AuditExport string // JSONL export of audit_log from the old file, empty if it was unreadable
}

// Store owns the writer and the read pool.
type Store struct {
	opts Options
	path string

	mu sync.RWMutex // guards w and r during corruption recovery
	w  *writer.Writer
	r  *sql.DB

	recovered *Recovery
	readOnly  bool
}

func dsn(path, query string) string {
	u := url.URL{Path: path}
	return "file:" + u.EscapedPath() + "?" + query
}

func readDSN(path string) string {
	return dsn(path, "mode=ro&_pragma=busy_timeout(5000)&_pragma=query_only(1)&_pragma=foreign_keys(1)")
}

// Open opens (creating if needed) the database, applies migrations and starts the writer. A corrupt
// database is renamed aside and replaced by a fresh one; see Store.Recovered.
func Open(ctx context.Context, opts Options) (*Store, error) {
	if opts.Path == "" {
		return nil, errors.New("store: empty path")
	}
	if opts.ReadConns == 0 {
		opts.ReadConns = 4
	}
	if err := os.MkdirAll(filepath.Dir(opts.Path), 0o700); err != nil {
		return nil, fmt.Errorf("store: create data dir: %w", err)
	}
	s := &Store{opts: opts, path: opts.Path}
	wdb, rec, err := openWriteDB(ctx, opts.Path, opts.NoRecovery)
	if err != nil {
		return nil, err
	}
	s.recovered = rec
	rdb, err := openReadPool(opts.Path, opts.ReadConns)
	if err != nil {
		_ = wdb.Close()
		return nil, err
	}
	s.w = writer.New(wdb, opts.Writer)
	s.r = rdb
	return s, nil
}

// ErrReadOnly is returned by writes on a store opened with OpenReadOnly.
var ErrReadOnly = errors.New("store: opened read-only")

// OpenReadOnly opens an existing database for reading only: no migrations, no writer, no recovery. It is what
// `vector status`, `doctor` and `audit` use, so they can run beside a live daemon and never change anything.
func OpenReadOnly(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: empty path")
	}
	if st, err := os.Stat(path); err != nil {
		return nil, fmt.Errorf("store: %w", err)
	} else if st.IsDir() {
		return nil, fmt.Errorf("store: %s is a directory", path)
	}
	r, err := openReadPool(path, 2)
	if err != nil {
		return nil, err
	}
	if err := r.PingContext(context.Background()); err != nil {
		_ = r.Close()
		return nil, fmt.Errorf("store: %w", err)
	}
	return &Store{path: path, r: r, readOnly: true}, nil
}

// openWriteDB returns a migrated write connection, recovering from a corrupt file if necessary.
func openWriteDB(ctx context.Context, path string, noRecovery bool) (*sql.DB, *Recovery, error) {
	db, err := writer.OpenDB(ctx, path)
	if err == nil {
		return db, nil, nil
	}
	if !writer.IsCorrupt(err) || noRecovery {
		return nil, nil, err
	}
	rec, rerr := setAsideCorrupt(path, "corrupt")
	if rerr != nil {
		return nil, nil, fmt.Errorf("store: database is corrupt (%w) and could not be set aside: %w", err, rerr)
	}
	db, err = writer.OpenDB(ctx, path)
	if err != nil {
		return nil, nil, fmt.Errorf("store: recreate database after corruption: %w", err)
	}
	return db, rec, nil
}

func openReadPool(path string, n int) (*sql.DB, error) {
	db, err := sql.Open("sqlite", readDSN(path))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(n)
	db.SetMaxIdleConns(n)
	db.SetConnMaxLifetime(0)
	return db, nil
}

// setAsideCorrupt exports the audit log (best effort) and renames the database files out of the way (§15).
func setAsideCorrupt(path, reason string) (*Recovery, error) {
	stamp := time.Now().UTC().Format("20060102T150405Z")
	rec := &Recovery{Reason: reason, CorruptPath: path + ".corrupt-" + stamp}
	rec.AuditExport = exportAuditBestEffort(path, path+".corrupt-"+stamp+".audit.jsonl")
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if _, err := os.Stat(path + suffix); err == nil {
			if err := os.Rename(path+suffix, rec.CorruptPath+suffix); err != nil {
				return nil, err
			}
		}
	}
	return rec, nil
}

func exportAuditBestEffort(dbPath, outPath string) string {
	db, err := sql.Open("sqlite", readDSN(dbPath))
	if err != nil {
		return ""
	}
	defer func() { _ = db.Close() }()
	rows, err := db.QueryContext(context.Background(), `SELECT id, at, actor_kind, device_id, action, target, result, detail, remote_addr, ts_user_login FROM audit_log ORDER BY at`)
	if err != nil {
		return ""
	}
	defer func() { _ = rows.Close() }()
	f, err := os.OpenFile(outPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }()
	n := 0
	for rows.Next() {
		var id, actor, action, result, detail string
		var at int64
		var device, target, addr, login sql.NullString
		if rows.Scan(&id, &at, &actor, &device, &action, &target, &result, &detail, &addr, &login) != nil {
			break
		}
		line, _ := json.Marshal(map[string]any{"id": id, "at": at, "actor_kind": actor, "device_id": device.String, "action": action,
			"target": target.String, "result": result, "detail": json.RawMessage(detail), "remote_addr": addr.String, "ts_user_login": login.String})
		if _, err := f.Write(append(line, '\n')); err != nil {
			break
		}
		n++
	}
	if n == 0 {
		_ = f.Close()
		_ = os.Remove(outPath)
		return ""
	}
	return outPath
}

// Recovered reports a corrupt database that Open replaced, or nil.
func (s *Store) Recovered() *Recovery { return s.recovered }

// Path returns the database file path.
func (s *Store) Path() string { return s.path }

func (s *Store) writerAndReader() (*writer.Writer, *sql.DB) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.w, s.r
}

// Write runs fn in the batched write transaction and waits for the commit.
func (s *Store) Write(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if s.readOnly {
		return ErrReadOnly
	}
	w, _ := s.writerAndReader()
	return w.Do(ctx, fn)
}

// WriteNow is Write without waiting for the batch window (decisions, other latency-sensitive writes).
func (s *Store) WriteNow(ctx context.Context, fn func(ctx context.Context, tx *sql.Tx) error) error {
	if s.readOnly {
		return ErrReadOnly
	}
	w, _ := s.writerAndReader()
	return w.DoNow(ctx, fn)
}

// Read returns the read-only pool. Never write through it; the connections are query_only.
func (s *Store) Read() Querier {
	_, r := s.writerAndReader()
	return r
}

// State reports the writer's health (degraded flag, reason, since).
func (s *Store) State() writer.State {
	if s.readOnly {
		return writer.State{}
	}
	w, _ := s.writerAndReader()
	return w.State()
}

// Degraded is the "database unavailable" flag the arbiter and API consult (§15).
func (s *Store) Degraded() bool { return s.State().Degraded }

// QuickCheck runs PRAGMA quick_check on a read connection and returns an error if the file is damaged.
func (s *Store) QuickCheck(ctx context.Context) error {
	_, r := s.writerAndReader()
	rows, err := r.QueryContext(ctx, `PRAGMA quick_check`)
	if err != nil {
		return err
	}
	defer func() { _ = rows.Close() }()
	var problems []string
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			return err
		}
		if line != "ok" {
			problems = append(problems, line)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if len(problems) > 0 {
		return &writer.CorruptError{Detail: strings.Join(problems, "; ")}
	}
	return nil
}

// Checkpoint forces a WAL checkpoint ("PASSIVE", "FULL", "RESTART" or "TRUNCATE"). It runs on the writer's
// connection between batches, because SQLite does not allow it inside a transaction.
func (s *Store) Checkpoint(ctx context.Context, mode string) error {
	switch mode {
	case "PASSIVE", "FULL", "RESTART", "TRUNCATE":
	default:
		return fmt.Errorf("store: invalid checkpoint mode %q", mode)
	}
	if s.readOnly {
		return ErrReadOnly
	}
	w, _ := s.writerAndReader()
	return w.Exec(ctx, `PRAGMA wal_checkpoint(`+mode+`)`)
}

// RecoverFromCorruption sets the damaged database aside, creates a fresh one and swaps it in. Pending
// permission requests are not carried over (the daemon already releases them on restart, §6.4).
func (s *Store) RecoverFromCorruption(ctx context.Context) (*Recovery, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readOnly {
		return nil, ErrReadOnly
	}
	_ = s.w.Close()
	_ = s.r.Close()
	rec, err := setAsideCorrupt(s.path, "corrupt")
	if err != nil {
		return nil, err
	}
	wdb, err := writer.OpenDB(ctx, s.path)
	if err != nil {
		return nil, err
	}
	rdb, err := openReadPool(s.path, s.opts.ReadConns)
	if err != nil {
		_ = wdb.Close()
		return nil, err
	}
	s.w, s.r = writer.New(wdb, s.opts.Writer), rdb
	s.recovered = rec
	return rec, nil
}

// Close drains the writer and closes all connections.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.readOnly {
		return s.r.Close()
	}
	werr := s.w.Close()
	rerr := s.r.Close()
	return errors.Join(werr, rerr)
}

// ErrDegraded is the writer's "database unavailable" error, re-exported so the API can answer 503 (§15) without
// importing the writer package.
var ErrDegraded = writer.ErrDegraded
