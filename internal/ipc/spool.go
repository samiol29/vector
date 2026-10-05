package ipc

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Spool: when the daemon is down, shims append frames to <home>/spool/<yyyymmdd>.jsonl (§5.3, §6.4).
//
// Concurrency between many shims and the replayer uses flock on the file itself:
//   - a shim takes LOCK_SH (non-blocking, ~20 ms budget), re-checks that its open file is still the file at
//     the path, and appends one whole line with a single write;
//   - the replayer takes LOCK_EX, reads every frame, and deletes the file while still holding the lock.
//
// A shim that raced with the deletion notices (the path no longer names its file) and reopens, so no frame
// can be appended to an already-deleted inode. If the lock stays busy the shim falls back to a private file
// (<day>.<pid>.jsonl), which needs no lock, and the next replay picks it up.

const lockBudget = 20 * time.Millisecond

// SpoolAppend appends one newline-terminated frame line. It is safe for concurrent use by many processes.
func SpoolAppend(dir string, line []byte, now time.Time) error {
	if len(line) == 0 || line[len(line)-1] != '\n' {
		return errors.New("ipc: spool line must be newline-terminated")
	}
	day := now.UTC().Format("20060102")
	shared := filepath.Join(dir, day+".jsonl")
	for attempt := 0; attempt < 3; attempt++ {
		f, err := openSpool(dir, shared)
		if err != nil {
			return err
		}
		locked := lockShared(f)
		if !locked {
			_ = f.Close()
			break // busy replay: use the private file below
		}
		fi, ferr := f.Stat()
		pi, perr := os.Stat(shared)
		if ferr != nil || perr != nil || !os.SameFile(fi, pi) {
			_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
			_ = f.Close()
			continue // replayer deleted it under us: reopen
		}
		_, werr := f.Write(line)
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN)
		cerr := f.Close()
		if werr != nil {
			return werr
		}
		return cerr
	}
	private := filepath.Join(dir, fmt.Sprintf("%s.%d.jsonl", day, os.Getpid()))
	f, err := openSpool(dir, private)
	if err != nil {
		return err
	}
	_, werr := f.Write(line)
	return errors.Join(werr, f.Close())
}

func openSpool(dir, path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if errors.Is(err, os.ErrNotExist) {
		if merr := os.MkdirAll(dir, 0o700); merr != nil {
			return nil, merr
		}
		f, err = os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	}
	return f, err
}

func lockShared(f *os.File) bool {
	deadline := time.Now().Add(lockBudget)
	for {
		err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB)
		if err == nil {
			return true
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return false
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(time.Millisecond)
	}
}

// ReplayStats reports what a replay did.
type ReplayStats struct {
	Files   int
	Frames  int // delivered to fn and committed
	Skipped int // malformed, oversize or truncated lines
}

// ReplaySpool delivers every spooled frame to fn in file order (then append order within a file) and deletes
// each file after its last frame was accepted (§6.4 step 2). fn returning nil means "committed": it must not
// return nil for a frame that could still be lost. If fn fails, the frames not yet committed stay in the
// file (already-delivered ones are removed) and the error is returned, so a retry neither loses nor repeats
// anything.
func ReplaySpool(ctx context.Context, dir string, fn func(Frame) error) (ReplayStats, error) {
	return ReplaySpoolBatch(ctx, dir, 1, func(fs []Frame) error {
		for _, f := range fs {
			if err := fn(f); err != nil {
				return err
			}
		}
		return nil
	})
}

// ReplaySpoolBatch is ReplaySpool delivering up to n frames per call. fn must treat a nil return as "the
// whole batch is committed"; on error the entire failing batch stays in the file (so fn should be
// all-or-nothing, or idempotent).
func ReplaySpoolBatch(ctx context.Context, dir string, n int, fn func([]Frame) error) (ReplayStats, error) {
	if n < 1 {
		n = 1
	}
	var st ReplayStats
	names, err := spoolFiles(dir)
	if err != nil {
		return st, err
	}
	for _, name := range names {
		if err := ctx.Err(); err != nil {
			return st, err
		}
		if err := replayOne(ctx, filepath.Join(dir, name), n, fn, &st); err != nil {
			return st, err
		}
	}
	return st, nil
}

func spoolFiles(dir string) ([]string, error) {
	entries, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".jsonl") {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names) // yyyymmdd order; per-pid private files sort with their day
	return names, nil
}

func replayOne(ctx context.Context, path string, n int, fn func([]Frame) error, st *ReplayStats) error {
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	for { // exclusive lock; shims back off to private files meanwhile
		err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			break
		}
		if !errors.Is(err, unix.EWOULDBLOCK) && !errors.Is(err, unix.EINTR) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Millisecond):
		}
	}
	defer func() { _ = unix.Flock(int(f.Fd()), unix.LOCK_UN) }()
	if cur, err := os.Stat(path); err != nil {
		return nil // already replayed by someone else
	} else if fi, _ := f.Stat(); !os.SameFile(fi, cur) {
		return nil
	}

	br := bufio.NewReaderSize(f, 64<<10)
	var rest [][]byte // lines not yet committed (only populated after a failure)
	var batchFrames []Frame
	var batchLines [][]byte
	var failure error
	flush := func() {
		if len(batchFrames) == 0 || failure != nil {
			return
		}
		if ferr := fn(batchFrames); ferr != nil {
			failure = ferr
			rest = append(rest, batchLines...)
		} else {
			st.Frames += len(batchFrames)
		}
		batchFrames, batchLines = nil, nil
	}
	for {
		line, rerr := readSpoolLine(br)
		if len(line) > 0 {
			switch {
			case failure != nil:
				rest = append(rest, line)
			default:
				if fr, ok := decodeSpoolLine(line); !ok {
					st.Skipped++
				} else {
					batchFrames = append(batchFrames, fr)
					batchLines = append(batchLines, line)
					if len(batchFrames) >= n {
						flush()
					}
				}
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				break
			}
			st.Skipped++ // oversize line was consumed
			continue
		}
		if failure == nil {
			if err := ctx.Err(); err != nil {
				failure = err
				rest = append(rest, batchLines...)
				batchFrames, batchLines = nil, nil
			}
		}
	}
	flush()
	if failure != nil {
		if err := rewrite(f, rest); err != nil {
			return errors.Join(failure, err)
		}
		return failure
	}
	st.Files++
	return os.Remove(path)
}

// readSpoolLine returns the next line (without newline); ErrFrameTooLarge-sized lines are dropped.
func readSpoolLine(br *bufio.Reader) ([]byte, error) {
	var line []byte
	tooLarge := false
	for {
		chunk, err := br.ReadSlice('\n')
		if !tooLarge {
			if len(line)+len(chunk) > MaxFrameBytes {
				tooLarge, line = true, nil
			} else {
				line = append(line, chunk...)
			}
		}
		switch {
		case err == nil:
			if tooLarge {
				return nil, ErrFrameTooLarge
			}
			return bytes.TrimRight(line, "\r\n"), nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		case errors.Is(err, io.EOF):
			// A final line with no newline is a shim killed mid-write: drop it.
			return nil, io.EOF
		default:
			return nil, err
		}
	}
}

func decodeSpoolLine(line []byte) (Frame, bool) {
	fr, err := NewReader(bytes.NewReader(append(append([]byte{}, line...), '\n'))).ReadFrame()
	return fr, err == nil && fr.Type != "ping"
}

// rewrite replaces the file's content with the uncommitted lines (all other data is already delivered).
func rewrite(f *os.File, lines [][]byte) error {
	if err := f.Truncate(0); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	w := bufio.NewWriter(f)
	for _, l := range lines {
		_, _ = w.Write(l)
		_ = w.WriteByte('\n')
	}
	if err := w.Flush(); err != nil {
		return err
	}
	return f.Sync()
}

// SpoolPending counts frames waiting in the spool (the `spool_pending` health field). It counts newline
// bytes, so it is cheap and approximate if a shim is mid-write.
func SpoolPending(dir string) (int, error) {
	names, err := spoolFiles(dir)
	if err != nil {
		return 0, err
	}
	total := 0
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(dir, n))
		if err != nil {
			continue
		}
		total += bytes.Count(b, []byte{'\n'})
	}
	return total, nil
}
