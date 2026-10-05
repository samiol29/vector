package store_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/store"
	"github.com/samiol29/vector/internal/store/writer"
)

func openAt(t testing.TB, path string, w writer.Config) *store.Store {
	t.Helper()
	if w.BatchWindow == 0 {
		w.BatchWindow = 2 * time.Millisecond
	}
	s, err := store.Open(context.Background(), store.Options{Path: path, Writer: w})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func openTest(t testing.TB) *store.Store {
	t.Helper()
	return openAt(t, filepath.Join(t.TempDir(), "vector.db"), writer.Config{})
}

func write(t testing.TB, s *store.Store, fn func(ctx context.Context, tx *sql.Tx) error) {
	t.Helper()
	if err := s.Write(context.Background(), fn); err != nil {
		t.Fatal(err)
	}
}

func TestOpenCreatesPrivateDirectoryAndMigratedWALDatabase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Application Support", "Vector") // spaces: the real default path has one
	s := openAt(t, filepath.Join(dir, "vector.db"), writer.Config{})
	st, err := os.Stat(dir)
	if err != nil || st.Mode().Perm() != 0o700 {
		t.Fatalf("data dir: %v %v", err, st)
	}
	var mode string
	if err := s.Read().QueryRowContext(context.Background(), `PRAGMA journal_mode`).Scan(&mode); err != nil || mode != "wal" {
		t.Fatalf("journal_mode=%q err=%v", mode, err)
	}
	var n int
	_ = s.Read().QueryRowContext(context.Background(), `SELECT count(*) FROM sqlite_master WHERE type='table'`).Scan(&n)
	if n < 20 {
		t.Fatalf("schema not applied: %d tables", n)
	}
	if err := s.QuickCheck(context.Background()); err != nil {
		t.Fatal(err)
	}
	// reopening is a no-op migration
	_ = s.Close()
	s2 := openAt(t, filepath.Join(dir, "vector.db"), writer.Config{})
	if s2.Recovered() != nil || s2.Degraded() {
		t.Fatal("clean reopen must not report recovery or degradation")
	}
}

func TestReadPoolCannotWrite(t *testing.T) {
	s := openTest(t)
	_, err := s.Read().ExecContext(context.Background(), `INSERT INTO schema_meta(key,value) VALUES('x','y')`)
	if err == nil {
		t.Fatal("write through the read pool succeeded")
	}
	if !strings.Contains(strings.ToLower(err.Error()), "readonly") && !strings.Contains(strings.ToLower(err.Error()), "read-only") && !strings.Contains(err.Error(), "query_only") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestOneWriterManyReadersSeeConsistentSnapshotsWithoutBusyErrors(t *testing.T) {
	s := openTest(t)
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	var written atomic.Int64
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; ctx.Err() == nil; i++ {
			err := s.Write(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
				// two statements that must always be visible together
				if _, err := tx.ExecContext(ctx, `INSERT INTO schema_meta(key,value) VALUES(?,?)`, fmt.Sprintf("a%d", i), "x"); err != nil {
					return err
				}
				_, err := tx.ExecContext(ctx, `INSERT INTO schema_meta(key,value) VALUES(?,?)`, fmt.Sprintf("b%d", i), "x")
				return err
			})
			if err != nil {
				t.Errorf("write: %v", err)
				return
			}
			written.Add(1)
		}
	}()
	var reads atomic.Int64
	for r := 0; r < 8; r++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ctx.Err() == nil {
				var a, b int
				// one statement = one snapshot: the counts of a* and b* keys must be equal
				err := s.Read().QueryRowContext(context.Background(), `SELECT sum(key LIKE 'a%'), sum(key LIKE 'b%') FROM schema_meta WHERE key GLOB '[ab][0-9]*'`).Scan(&a, &b)
				if err != nil && !errors.Is(err, sql.ErrNoRows) {
					// sum() over zero rows is NULL: tolerate only that
					if !strings.Contains(err.Error(), "converting NULL") {
						t.Errorf("read: %v", err)
						return
					}
					continue
				}
				if a != b {
					t.Errorf("torn read: a=%d b=%d", a, b)
					return
				}
				reads.Add(1)
			}
		}()
	}
	wg.Wait()
	if written.Load() < 50 || reads.Load() < 100 {
		t.Fatalf("too little concurrency exercised: %d writes, %d reads", written.Load(), reads.Load())
	}
}

func walSize(path string) int64 {
	st, err := os.Stat(path + "-wal")
	if err != nil {
		return 0
	}
	return st.Size()
}

func TestWALCheckpointTruncatesTheLog(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vector.db")
	s := openAt(t, path, writer.Config{})
	for i := 0; i < 200; i++ {
		write(t, s, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO schema_meta(key,value) VALUES(?,?)`, fmt.Sprint("k", i), strings.Repeat("v", 2000))
			return err
		})
	}
	if walSize(path) == 0 {
		t.Fatal("expected a non-empty WAL before the checkpoint")
	}
	if err := s.Checkpoint(context.Background(), "TRUNCATE"); err != nil {
		t.Fatal(err)
	}
	if got := walSize(path); got != 0 {
		t.Fatalf("WAL is %d bytes after TRUNCATE checkpoint", got)
	}
	if err := s.Checkpoint(context.Background(), "BOGUS"); err == nil {
		t.Fatal("invalid checkpoint mode accepted")
	}
}

func TestGarbageFileIsSetAsideAndAFreshDatabaseIsCreated(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vector.db")
	if err := os.WriteFile(path, []byte(strings.Repeat("this is not a sqlite database ", 400)), 0o600); err != nil {
		t.Fatal(err)
	}
	s := openAt(t, path, writer.Config{})
	rec := s.Recovered()
	if rec == nil || rec.Reason != "corrupt" {
		t.Fatalf("recovery=%+v", rec)
	}
	if _, err := os.Stat(rec.CorruptPath); err != nil {
		t.Fatalf("corrupt file not preserved: %v", err)
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO schema_meta(key,value) VALUES('ok','1')`)
		return err
	})
}

func TestCorruptDatabaseWithReadableAuditLogExportsItBeforeRecovery(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vector.db")
	s := openAt(t, path, writer.Config{})
	for i := 0; i < 3; i++ {
		write(t, s, func(ctx context.Context, tx *sql.Tx) error {
			return store.Audit.Insert(ctx, tx, store.AuditRecord{ID: fmt.Sprint("A", i), At: int64(1000 + i), ActorKind: "cli", Action: "device.revoke", Result: "ok", Detail: `{"n":1}`})
		})
	}
	// Fill the events table so it spans several pages, then damage one of its index pages only.
	for i := 0; i < 400; i++ {
		write(t, s, func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO events(id,schema,type,severity,occurred_at,received_at,source_kind,source_name,data) VALUES(?,?,?,?,?,?,?,?,?)`,
				fmt.Sprintf("E%04d", i), "vector.event/1", "tool.started", "info", i, i, "daemon", "d", `{"tool":"x","summary":"`+strings.Repeat("s", 300)+`"}`)
			return err
		})
	}
	if err := s.Checkpoint(context.Background(), "TRUNCATE"); err != nil {
		t.Fatal(err)
	}
	var pg, pageSize int
	if err := s.Read().QueryRowContext(context.Background(), `SELECT min(pageno) FROM dbstat WHERE name='events_type' AND pagetype='leaf'`).Scan(&pg); err != nil {
		t.Skipf("dbstat unavailable in this SQLite build: %v", err)
	}
	_ = s.Read().QueryRowContext(context.Background(), `PRAGMA page_size`).Scan(&pageSize)
	_ = s.Close()

	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err != nil {
		t.Fatal(err)
	}
	garbage := make([]byte, 64)
	for i := range garbage {
		garbage[i] = 0xFF
	}
	if _, err := f.WriteAt(garbage, int64(pg-1)*int64(pageSize)+8); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	s2 := openAt(t, path, writer.Config{})
	rec := s2.Recovered()
	if rec == nil {
		t.Fatal("corruption was not detected")
	}
	if rec.AuditExport == "" {
		t.Fatal("audit log was readable but was not exported")
	}
	b, err := os.ReadFile(rec.AuditExport)
	if err != nil || strings.Count(string(b), "\n") != 3 || !strings.Contains(string(b), `"action":"device.revoke"`) {
		t.Fatalf("export: %v %q", err, b)
	}
	var n int
	_ = s2.Read().QueryRowContext(context.Background(), `SELECT count(*) FROM audit_log`).Scan(&n)
	if n != 0 {
		t.Fatalf("fresh database should be empty, has %d audit rows", n)
	}
}

func TestRuntimeCorruptionDegradesThenRecoverFromCorruptionSwapsInAFreshDatabase(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vector.db")
	s := openAt(t, path, writer.Config{RetryInterval: 20 * time.Millisecond})
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.Audit.Insert(ctx, tx, store.AuditRecord{ID: "A1", At: 1, ActorKind: "daemon", Action: "x", Result: "ok"})
	})
	s.MarkCorruptForTest(errors.New("simulated integrity failure"))
	if !s.Degraded() || s.State().Reason != "corrupt" {
		t.Fatalf("state=%+v", s.State())
	}
	time.Sleep(80 * time.Millisecond) // a probe must NOT clear a corrupt state
	if !s.Degraded() {
		t.Fatal("corrupt state cleared itself")
	}
	if err := s.Write(context.Background(), func(context.Context, *sql.Tx) error { return nil }); !errors.Is(err, writer.ErrDegraded) {
		t.Fatalf("write while corrupt: %v", err)
	}
	rec, err := s.RecoverFromCorruption(context.Background())
	if err != nil || rec.AuditExport == "" {
		t.Fatalf("recover: %v %+v", err, rec)
	}
	if s.Degraded() {
		t.Fatal("still degraded after recovery")
	}
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.Audit.Insert(ctx, tx, store.AuditRecord{ID: "A2", At: 2, ActorKind: "daemon", Action: "x", Result: "ok"})
	})
}

func TestDiskFullDegradesButReadsKeepWorking(t *testing.T) {
	path := filepath.Join(t.TempDir(), "vector.db")
	s := openAt(t, path, writer.Config{RetryInterval: 30 * time.Millisecond})
	write(t, s, func(ctx context.Context, tx *sql.Tx) error {
		return store.Audit.Insert(ctx, tx, store.AuditRecord{ID: "A1", At: 1, ActorKind: "daemon", Action: "x", Result: "ok"})
	})
	var pages int
	_ = s.Read().QueryRowContext(context.Background(), `PRAGMA page_count`).Scan(&pages)
	s.SetMaxPagesForTest(t, pages+4)
	var err error
	for i := 0; i < 300 && err == nil; i++ {
		err = s.Write(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
			_, e := tx.ExecContext(ctx, `INSERT INTO schema_meta(key,value) VALUES(?,?)`, fmt.Sprint("fill", i), strings.Repeat("x", 3000))
			return e
		})
	}
	if err == nil {
		t.Fatal("never filled the database")
	}
	deadline := time.Now().Add(2 * time.Second)
	for !s.Degraded() && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if !s.Degraded() || s.State().Reason != "disk_full" {
		t.Fatalf("state=%+v", s.State())
	}
	// reads still serve data (§15: "reads serve the last in-memory snapshot")
	var n int
	if err := s.Read().QueryRowContext(context.Background(), `SELECT count(*) FROM audit_log`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("read while degraded: %d %v", n, err)
	}
	s.SetMaxPagesForTest(t, 1_000_000)
	deadline = time.Now().Add(3 * time.Second)
	for s.Degraded() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if s.Degraded() {
		t.Fatal("did not recover")
	}
}
