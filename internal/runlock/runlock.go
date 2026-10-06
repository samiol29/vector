// Package runlock keeps two daemons from running on one data directory. The daemon holds an exclusive flock on
// <home>/vector.lock for its whole life and writes its pid into the file; the kernel drops the lock when the process
// dies, so a crash never leaves a stale lock behind (a stale pid in the file is simply ignored). The CLI reads the
// same file to find the daemon it should signal and to tell "running" from "stopped".
package runlock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// FileName is the lock file inside the Vector home.
const FileName = "vector.lock"

// ErrHeld means another process holds the lock; Info.PID is its pid when it could be read.
var ErrHeld = errors.New("runlock: another daemon is running on this data directory")

// Path returns the lock file for a home directory.
func Path(home string) string { return filepath.Join(home, FileName) }

// Lock is a held lock.
type Lock struct{ f *os.File }

// Acquire takes the lock without blocking. The file is created 0600 in home (which must already be private).
func Acquire(home string) (*Lock, error) {
	if err := os.MkdirAll(home, 0o700); err != nil {
		return nil, fmt.Errorf("runlock: %w", err)
	}
	f, err := os.OpenFile(Path(home), os.O_RDWR|os.O_CREATE, 0o600) //nolint:gosec // path is <home>/vector.lock, built from the resolved Vector home
	if err != nil {
		return nil, fmt.Errorf("runlock: %w", err)
	}
	if err := unix.Flock(int(f.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil { //nolint:gosec // fd fits in int
		_ = f.Close()
		if errors.Is(err, unix.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			if info := Read(home); info.PID > 0 {
				return nil, fmt.Errorf("%w (pid %d)", ErrHeld, info.PID)
			}
			return nil, ErrHeld
		}
		return nil, fmt.Errorf("runlock: %w", err)
	}
	if err := f.Truncate(0); err == nil {
		_, _ = f.WriteAt([]byte(strconv.Itoa(os.Getpid())+"\n"), 0)
	}
	return &Lock{f: f}, nil
}

// Release drops the lock. The file stays (removing it would race a successor), with the pid blanked.
func (l *Lock) Release() {
	if l == nil || l.f == nil {
		return
	}
	_ = l.f.Truncate(0)
	_ = l.f.Close() // closing releases the flock
	l.f = nil
}

// Info is what the CLI learns about the daemon.
type Info struct {
	Running bool // the lock is held by a live process
	PID     int  // the holder's pid, 0 when unknown
}

// Read reports whether a daemon holds the lock. It never takes the lock for longer than the probe.
func Read(home string) Info {
	f, err := os.Open(Path(home)) //nolint:gosec // see Acquire
	if err != nil {
		return Info{}
	}
	defer func() { _ = f.Close() }()
	buf := make([]byte, 32)
	n, _ := f.Read(buf)
	pid, _ := strconv.Atoi(strings.TrimSpace(string(buf[:n])))
	if err := unix.Flock(int(f.Fd()), unix.LOCK_SH|unix.LOCK_NB); err == nil { //nolint:gosec // fd fits in int
		_ = unix.Flock(int(f.Fd()), unix.LOCK_UN) //nolint:gosec // fd fits in int
		return Info{}                             // nobody holds it: any pid in the file is stale
	}
	if pid < 2 {
		pid = 0
	}
	return Info{Running: true, PID: pid}
}
