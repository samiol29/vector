package sessions

import (
	"errors"
	"io/fs"
	"sync/atomic"
	"testing"
	"time"
)

func TestDirListerAbandonsAStuckListing(t *testing.T) {
	release := make(chan struct{})
	defer close(release)
	var calls atomic.Int32
	l := newDirLister(func(string) ([]fs.DirEntry, error) {
		calls.Add(1)
		<-release // a read held behind a macOS privacy prompt
		return nil, nil
	})
	l.timeout = 20 * time.Millisecond
	if _, err := l.dirs("/Users/x/Desktop"); !errors.Is(err, errListStuck) {
		t.Fatalf("first listing = %v, want errListStuck", err)
	}
	start := time.Now()
	if _, err := l.dirs("/other"); !errors.Is(err, errListStuck) || time.Since(start) > 10*time.Millisecond {
		t.Fatalf("later listings must fail at once, got %v after %s", err, time.Since(start))
	}
	if calls.Load() != 1 {
		t.Fatalf("a stuck lister kept issuing reads: %d", calls.Load())
	}
	if _, ok := DecodeProjectDir("-Users-x-Desktop-p", l.dirs); ok {
		t.Fatal("decoded through a stuck listing")
	}
}
