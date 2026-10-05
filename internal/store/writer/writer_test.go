package writer_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	_ "modernc.org/sqlite"

	"github.com/samiol29/vector/internal/store/writer"
)

func newDB(t *testing.T, extra string) *sql.DB {
	t.Helper()
	dsn := "file:" + filepath.Join(t.TempDir(), "w.db") + "?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)" + extra
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(`CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT NOT NULL UNIQUE, pad BLOB)`); err != nil {
		t.Fatal(err)
	}
	return db
}

func count(t *testing.T, db *sql.DB) int {
	t.Helper()
	var n int
	if err := db.QueryRow(`SELECT count(*) FROM t`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestConcurrentJobsAreBatchedIntoFewTransactions(t *testing.T) {
	db := newDB(t, "")
	w := writer.New(db, writer.Config{BatchWindow: 30 * time.Millisecond})
	defer w.Close()
	const n = 300
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := w.Do(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO t(v) VALUES(?)`, fmt.Sprint("job", i))
				return err
			}); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if got := count(t, db); got != n {
		t.Fatalf("rows=%d", got)
	}
	commits, jobs := w.Stats()
	if jobs != n || commits >= n/5 {
		t.Fatalf("expected batching: %d jobs in %d commits", jobs, commits)
	}
}

func TestBatchSizeIsCapped(t *testing.T) {
	db := newDB(t, "")
	w := writer.New(db, writer.Config{MaxBatch: 10, BatchWindow: time.Second})
	defer w.Close()
	var wg sync.WaitGroup
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = w.Do(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO t(v) VALUES(?)`, fmt.Sprint("c", i))
				return err
			})
		}()
	}
	wg.Wait()
	if commits, _ := w.Stats(); commits < 10 {
		t.Fatalf("batch cap ignored: %d commits for 100 jobs with MaxBatch 10", commits)
	}
}

func TestFailingJobRollsBackAloneAndNeighboursCommit(t *testing.T) {
	db := newDB(t, "")
	w := writer.New(db, writer.Config{BatchWindow: 50 * time.Millisecond})
	defer w.Close()
	insert := func(v string) writer.Job {
		return func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO t(v) VALUES(?)`, v)
			return err
		}
	}
	errs := make([]error, 3)
	var wg sync.WaitGroup
	for i, job := range []writer.Job{
		insert("a"),
		func(ctx context.Context, tx *sql.Tx) error { // writes then fails: its write must vanish
			if _, err := tx.ExecContext(ctx, `INSERT INTO t(v) VALUES('half-written')`); err != nil {
				return err
			}
			return errors.New("boom")
		},
		insert("b"),
	} {
		wg.Add(1)
		go func() { defer wg.Done(); errs[i] = w.Do(context.Background(), job) }()
		time.Sleep(5 * time.Millisecond) // keep submission order so all three share a batch
	}
	wg.Wait()
	if errs[0] != nil || errs[2] != nil || errs[1] == nil || errs[1].Error() != "boom" {
		t.Fatalf("errs=%v", errs)
	}
	var vs []string
	rows, _ := db.Query(`SELECT v FROM t ORDER BY id`)
	for rows.Next() {
		var v string
		_ = rows.Scan(&v)
		vs = append(vs, v)
	}
	_ = rows.Close()
	if fmt.Sprint(vs) != "[a b]" {
		t.Fatalf("rows=%v (half-written leaked or neighbour lost)", vs)
	}
	// A constraint violation is an ordinary error: the writer must not turn degraded.
	if err := w.Do(context.Background(), insert("a")); err == nil || w.State().Degraded {
		t.Fatalf("duplicate insert: err=%v degraded=%v", err, w.State().Degraded)
	}
}

func TestPanickingJobIsContained(t *testing.T) {
	db := newDB(t, "")
	w := writer.New(db, writer.Config{})
	defer w.Close()
	err := w.Do(context.Background(), func(context.Context, *sql.Tx) error { panic("kaboom") })
	if err == nil {
		t.Fatal("expected error from panicking job")
	}
	if err := w.Do(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `INSERT INTO t(v) VALUES('after')`)
		return e
	}); err != nil {
		t.Fatalf("writer unusable after panic: %v", err)
	}
}

func TestDoNowCommitsWithoutWaitingForTheBatchWindow(t *testing.T) {
	db := newDB(t, "")
	w := writer.New(db, writer.Config{BatchWindow: 2 * time.Second})
	defer w.Close()
	start := time.Now()
	if err := w.DoNow(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO t(v) VALUES('urgent')`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > time.Second {
		t.Fatalf("DoNow took %v with a 2 s batch window", d)
	}
}

func TestSequentialSubmissionsKeepOrder(t *testing.T) {
	db := newDB(t, "")
	w := writer.New(db, writer.Config{})
	defer w.Close()
	for i := 0; i < 100; i++ {
		_ = w.Do(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO t(id,v) VALUES(?,?)`, i+1, fmt.Sprint(i))
			return err
		})
	}
	var last int
	_ = db.QueryRow(`SELECT max(id) FROM t`).Scan(&last)
	if last != 100 || count(t, db) != 100 {
		t.Fatalf("last=%d", last)
	}
}

func TestCancelledContextSkipsTheJob(t *testing.T) {
	db := newDB(t, "")
	w := writer.New(db, writer.Config{})
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	var ran atomic.Bool
	err := w.Do(ctx, func(context.Context, *sql.Tx) error { ran.Store(true); return nil })
	if !errors.Is(err, context.Canceled) || ran.Load() {
		t.Fatalf("err=%v ran=%v", err, ran.Load())
	}
}

func TestDiskFullDegradesFailsFastAndRecovers(t *testing.T) {
	db := newDB(t, "")
	var states []writer.State
	var mu sync.Mutex
	w := writer.New(db, writer.Config{RetryInterval: 50 * time.Millisecond, OnState: func(s writer.State) { mu.Lock(); states = append(states, s); mu.Unlock() }})
	defer w.Close()
	var pages int
	_ = db.QueryRow(`PRAGMA page_count`).Scan(&pages)
	if _, err := db.Exec(fmt.Sprintf(`PRAGMA max_page_count=%d`, pages+6)); err != nil { // simulate a nearly full disk
		t.Fatal(err)
	}
	var fullErr error
	for i := 0; i < 200 && fullErr == nil; i++ {
		fullErr = w.Do(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO t(v,pad) VALUES(?,?)`, fmt.Sprint("fill", i), make([]byte, 3000))
			return err
		})
	}
	if fullErr == nil {
		t.Fatal("never hit SQLITE_FULL")
	}
	t.Logf("fullErr: %v (classify=%q)", fullErr, writer.Classify(fullErr))
	deadline := time.Now().Add(2 * time.Second)
	for !w.State().Degraded && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if s := w.State(); !s.Degraded || s.Reason != "disk_full" {
		t.Fatalf("state=%+v", s)
	}
	err := w.Do(context.Background(), func(context.Context, *sql.Tx) error { t.Error("job ran while degraded"); return nil })
	if !errors.Is(err, writer.ErrDegraded) {
		t.Fatalf("want ErrDegraded, got %v", err)
	}
	// "free disk space": the probe must notice and clear the state by itself.
	if _, err := db.Exec(`PRAGMA max_page_count=1000000`); err != nil {
		t.Fatal(err)
	}
	deadline = time.Now().Add(3 * time.Second)
	for w.State().Degraded && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if w.State().Degraded {
		t.Fatal("writer did not recover after space was freed")
	}
	if err := w.Do(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
		_, e := tx.ExecContext(ctx, `INSERT INTO t(v) VALUES('recovered')`)
		return e
	}); err != nil {
		t.Fatalf("write after recovery: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(states) != 2 || !states[0].Degraded || states[1].Degraded {
		t.Fatalf("state callbacks: %+v", states)
	}
}

func TestCloseDrainsQueuedJobs(t *testing.T) {
	db := newDB(t, "")
	w := writer.New(db, writer.Config{BatchWindow: 5 * time.Millisecond})
	var wg sync.WaitGroup
	for i := 0; i < 50; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_ = w.Do(context.Background(), func(ctx context.Context, tx *sql.Tx) error {
				_, err := tx.ExecContext(ctx, `INSERT INTO t(v) VALUES(?)`, fmt.Sprint("d", i))
				return err
			})
		}()
	}
	wg.Wait()
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if err := w.Do(context.Background(), func(context.Context, *sql.Tx) error { return nil }); !errors.Is(err, writer.ErrClosed) {
		t.Fatalf("after close: %v", err)
	}
}

func TestClassify(t *testing.T) {
	if writer.Classify(errors.New("plain")) != "" || writer.Classify(nil) != "" {
		t.Fatal("non-sqlite errors must not classify")
	}
}
