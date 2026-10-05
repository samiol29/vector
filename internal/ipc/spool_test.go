package ipc_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/samiol29/vector/internal/ipc"
)

func line(t testing.TB, ev string, i int) []byte {
	t.Helper()
	b, err := ipc.Marshal(hook(ev, i))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func collect(dst *[]string) func(ipc.Frame) error {
	return func(f ipc.Frame) error { *dst = append(*dst, string(f.Raw)); return nil }
}

func TestSpoolAppendAndReplayInOrderThenDelete(t *testing.T) {
	dir := filepath.Join(shortDir(t), "spool")
	day1 := time.Date(2026, 10, 4, 23, 59, 0, 0, time.UTC)
	day2 := day1.Add(2 * time.Minute)
	for i := 0; i < 3; i++ {
		if err := ipc.SpoolAppend(dir, line(t, "Stop", i), day1); err != nil {
			t.Fatal(err)
		}
	}
	for i := 3; i < 5; i++ {
		_ = ipc.SpoolAppend(dir, line(t, "Stop", i), day2)
	}
	if n, _ := ipc.SpoolPending(dir); n != 5 {
		t.Fatalf("pending=%d", n)
	}
	st, _ := os.Stat(dir)
	if st.Mode().Perm() != 0o700 {
		t.Fatalf("spool dir mode %v", st.Mode())
	}
	files, _ := filepath.Glob(filepath.Join(dir, "*.jsonl"))
	if len(files) != 2 {
		t.Fatalf("files=%v", files)
	}
	if fi, _ := os.Stat(files[0]); fi.Mode().Perm() != 0o600 {
		t.Fatalf("spool file mode %v", fi.Mode())
	}
	var got []string
	stats, err := ipc.ReplaySpool(context.Background(), dir, collect(&got))
	if err != nil || stats.Frames != 5 || stats.Files != 2 || stats.Skipped != 0 {
		t.Fatalf("%+v %v", stats, err)
	}
	if strings.Join(got, ",") != `{"i":0},{"i":1},{"i":2},{"i":3},{"i":4}` {
		t.Fatalf("order: %v", got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.jsonl")); len(left) != 0 {
		t.Fatalf("files not deleted after commit: %v", left)
	}
	if n, _ := ipc.SpoolPending(dir); n != 0 {
		t.Fatal("pending after replay")
	}
}

func TestReplayFailureKeepsOnlyUncommittedFrames(t *testing.T) {
	dir := filepath.Join(shortDir(t), "spool")
	now := time.Now()
	for i := 0; i < 6; i++ {
		_ = ipc.SpoolAppend(dir, line(t, "Stop", i), now)
	}
	boom := errors.New("db down")
	var first []string
	_, err := ipc.ReplaySpool(context.Background(), dir, func(f ipc.Frame) error {
		if len(first) == 3 {
			return boom
		}
		first = append(first, string(f.Raw))
		return nil
	})
	if !errors.Is(err, boom) || len(first) != 3 {
		t.Fatalf("err=%v first=%v", err, first)
	}
	var second []string
	stats, err := ipc.ReplaySpool(context.Background(), dir, collect(&second))
	if err != nil || stats.Frames != 3 {
		t.Fatalf("%+v %v", stats, err)
	}
	// nothing lost, nothing repeated across the two attempts
	if strings.Join(append(first, second...), ",") != `{"i":0},{"i":1},{"i":2},{"i":3},{"i":4},{"i":5}` {
		t.Fatalf("first=%v second=%v", first, second)
	}
}

func TestReplayToleratesTruncatedMalformedAndOversizeLines(t *testing.T) {
	dir := filepath.Join(shortDir(t), "spool")
	_ = os.MkdirAll(dir, 0o700)
	var b strings.Builder
	b.Write(line(t, "Stop", 1))
	b.WriteString("garbage line\n")
	b.WriteString(`{"v":9,"type":"hook","event":"Stop","raw":{}}` + "\n")
	b.WriteString(`{"v":1,"type":"hook","event":"Stop","raw":{"x":"` + strings.Repeat("a", ipc.MaxFrameBytes+5) + `"}}` + "\n")
	b.Write(line(t, "Stop", 2))
	b.WriteString(`{"v":1,"type":"hook","event":"St`) // shim killed mid-write: no newline
	_ = os.WriteFile(filepath.Join(dir, "20261005.jsonl"), []byte(b.String()), 0o600)
	var got []string
	stats, err := ipc.ReplaySpool(context.Background(), dir, collect(&got))
	if err != nil || stats.Frames != 2 || stats.Skipped != 3 || len(got) != 2 {
		t.Fatalf("%+v %v %v", stats, err, got)
	}
	if left, _ := filepath.Glob(filepath.Join(dir, "*.jsonl")); len(left) != 0 {
		t.Fatalf("damaged spool file must still be removed once its good frames are delivered: %v", left)
	}
}

func TestReplayOfAMissingSpoolIsANoOp(t *testing.T) {
	stats, err := ipc.ReplaySpool(context.Background(), filepath.Join(shortDir(t), "nope"), func(ipc.Frame) error { t.Fatal("called"); return nil })
	if err != nil || stats.Frames != 0 {
		t.Fatalf("%+v %v", stats, err)
	}
}

// The core safety property of the lock protocol: appends racing with replay-and-delete lose nothing and
// duplicate nothing.
func TestNoFrameIsLostOrDuplicatedWhenAppendsRaceWithReplay(t *testing.T) {
	dir := filepath.Join(shortDir(t), "spool")
	const writers, perWriter = 6, 400
	var wg sync.WaitGroup
	var stop atomic.Bool
	seen := map[string]int{}
	var mu sync.Mutex
	deliver := func(f ipc.Frame) error {
		mu.Lock()
		seen[string(f.Raw)]++
		mu.Unlock()
		return nil
	}
	var replayWG sync.WaitGroup
	replayWG.Add(1)
	go func() {
		defer replayWG.Done()
		for !stop.Load() {
			if _, err := ipc.ReplaySpool(context.Background(), dir, deliver); err != nil {
				t.Errorf("replay: %v", err)
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	now := time.Now()
	for w := 0; w < writers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < perWriter; i++ {
				b, _ := ipc.Marshal(hookFrame("Stop", fmt.Sprintf(`{"w":%d,"i":%d}`, w, i)))
				if err := ipc.SpoolAppend(dir, b, now); err != nil {
					t.Errorf("append: %v", err)
					return
				}
			}
		}()
	}
	wg.Wait()
	stop.Store(true)
	replayWG.Wait()
	if _, err := ipc.ReplaySpool(context.Background(), dir, deliver); err != nil { // drain the rest
		t.Fatal(err)
	}
	if len(seen) != writers*perWriter {
		t.Fatalf("delivered %d distinct frames, want %d (lost %d)", len(seen), writers*perWriter, writers*perWriter-len(seen))
	}
	for k, n := range seen {
		if n != 1 {
			t.Fatalf("frame %s delivered %d times", k, n)
		}
	}
}

func TestBusyLockFallsBackToAPrivateFileWithinTheShimBudget(t *testing.T) {
	dir := filepath.Join(shortDir(t), "spool")
	now := time.Now()
	_ = ipc.SpoolAppend(dir, line(t, "Stop", 0), now)
	shared := filepath.Join(dir, now.UTC().Format("20060102")+".jsonl")
	f, err := os.Open(shared)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX); err != nil { // a long replay holds the lock
		t.Fatal(err)
	}
	start := time.Now()
	if err := ipc.SpoolAppend(dir, line(t, "Stop", 1), now); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 200*time.Millisecond {
		t.Fatalf("blocked %v behind the replay lock", d)
	}
	private, _ := filepath.Glob(filepath.Join(dir, "*."+fmt.Sprint(os.Getpid())+".jsonl"))
	if len(private) != 1 {
		t.Fatalf("no private fallback file: %v", private)
	}
	_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
	var got []string
	if _, err := ipc.ReplaySpool(context.Background(), dir, collect(&got)); err != nil || len(got) != 2 {
		t.Fatalf("%v %v", got, err)
	}
}

func TestSpoolRejectsUnterminatedLines(t *testing.T) {
	if err := ipc.SpoolAppend(shortDir(t), []byte(`{"v":1}`), time.Now()); err == nil {
		t.Fatal("accepted a line without a newline")
	}
}

func TestBatchedReplayDeliversBatchesAndKeepsAFailedBatchWhole(t *testing.T) {
	dir := filepath.Join(shortDir(t), "spool")
	now := time.Now()
	for i := 0; i < 10; i++ {
		_ = ipc.SpoolAppend(dir, line(t, "Stop", i), now)
	}
	var sizes []int
	boom := errors.New("db down")
	_, err := ipc.ReplaySpoolBatch(context.Background(), dir, 4, func(fs []ipc.Frame) error {
		sizes = append(sizes, len(fs))
		if len(sizes) == 2 {
			return boom // the second batch (frames 4..7) fails as a unit
		}
		return nil
	})
	if !errors.Is(err, boom) || len(sizes) != 2 || sizes[0] != 4 || sizes[1] != 4 {
		t.Fatalf("err=%v sizes=%v", err, sizes)
	}
	var got []string
	stats, err := ipc.ReplaySpool(context.Background(), dir, collect(&got))
	if err != nil || stats.Frames != 6 || got[0] != `{"i":4}` || got[5] != `{"i":9}` {
		t.Fatalf("remaining after the failed batch: %+v %v %v", stats, err, got)
	}
	// a final partial batch is delivered too
	for i := 0; i < 5; i++ {
		_ = ipc.SpoolAppend(dir, line(t, "Stop", i), now)
	}
	sizes = nil
	_, _ = ipc.ReplaySpoolBatch(context.Background(), dir, 4, func(fs []ipc.Frame) error { sizes = append(sizes, len(fs)); return nil })
	if len(sizes) != 2 || sizes[0] != 4 || sizes[1] != 1 {
		t.Fatalf("sizes %v", sizes)
	}
}
