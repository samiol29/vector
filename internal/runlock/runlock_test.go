package runlock

import (
	"errors"
	"os"
	"testing"
)

func TestAcquireExcludesAndReleases(t *testing.T) {
	home := t.TempDir()
	if Read(home).Running {
		t.Fatal("running before anything started")
	}
	l, err := Acquire(home)
	if err != nil {
		t.Fatal(err)
	}
	info := Read(home)
	if !info.Running || info.PID != os.Getpid() {
		t.Fatalf("info = %+v", info)
	}
	if _, err := Acquire(home); !errors.Is(err, ErrHeld) {
		t.Fatalf("second acquire = %v, want ErrHeld", err)
	}
	l.Release()
	if Read(home).Running {
		t.Fatal("still running after release")
	}
	l2, err := Acquire(home)
	if err != nil {
		t.Fatalf("re-acquire: %v", err)
	}
	l2.Release()
	l2.Release() // idempotent
}

func TestStalePIDIsIgnored(t *testing.T) {
	home := t.TempDir()
	if err := os.WriteFile(Path(home), []byte("424242\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if info := Read(home); info.Running || info.PID != 0 {
		t.Fatalf("stale pid reported as running: %+v", info)
	}
	l, err := Acquire(home)
	if err != nil {
		t.Fatalf("acquire over a stale pid file: %v", err)
	}
	l.Release()
}

func TestGarbageInLockFile(t *testing.T) {
	home := t.TempDir()
	_ = os.WriteFile(Path(home), []byte("not a pid"), 0o600)
	if Read(home).Running {
		t.Fatal("garbage reported as running")
	}
}
