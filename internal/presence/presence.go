// Package presence decides whether the owner is at the Mac (spec §7.2, §14, §19 phase 8).
//
// Presence is `HIDIdleTime` from `ioreg -c IOHIDSystem`, polled every 5 s, plus an optional marker file
// (`~/.vector-present`) that a Shortcut or screen-lock listener can create while the owner is present. The owner is
// *active* when the marker exists or HID idle time is below `presence_idle_seconds` (default 90 s). Anything the
// package cannot establish (ioreg missing, unparseable output, no successful reading for three polls) is *unknown*,
// and unknown counts as active: the arbiter then holds nothing and the native prompt appears at once (§7.1 principle 2).
//
// The platform boundary is a Source (idle time) and a marker check, both injected; nothing here spawns anything but the
// one fixed `ioreg` argv, and nothing takes input from the network.
package presence

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"sync"
	"time"
)

// Defaults from §7.2 and §18.1.
const (
	DefaultIdleThreshold = 90 * time.Second
	DefaultInterval      = 5 * time.Second
	// staleAfterPolls is how many consecutive intervals without a good reading turn the last answer into "unknown".
	staleAfterPolls = 3
)

// State is the classified presence.
type State string

const (
	Active  State = "active"  // at the desk: marker present or HID idle below the threshold
	Away    State = "away"    // idle at least the threshold and no marker
	Unknown State = "unknown" // no trustworthy reading; treated as Active by Active()
)

// Source reads HID idle time. It is the platform boundary: tests supply a fake, the daemon supplies IOReg.
type Source interface {
	Idle(ctx context.Context) (time.Duration, error)
}

// Runner executes a fixed command and returns its stdout.
type Runner func(ctx context.Context, name string, args ...string) ([]byte, error)

// ExecRunner is the production Runner.
func ExecRunner(ctx context.Context, name string, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, name, args...).Output()
}

// IOReg reads HIDIdleTime through `ioreg -c IOHIDSystem`. The argv is a constant.
type IOReg struct {
	Run     Runner        // default ExecRunner
	Timeout time.Duration // default 2 s
}

// ErrNoReading means the output held no usable HIDIdleTime.
var ErrNoReading = errors.New("presence: no HIDIdleTime in ioreg output")

// Idle implements Source.
func (r IOReg) Idle(ctx context.Context) (time.Duration, error) {
	run, timeout := r.Run, r.Timeout
	if run == nil {
		run = ExecRunner
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out, err := run(ctx, "ioreg", "-c", "IOHIDSystem")
	if err != nil {
		return 0, fmt.Errorf("presence: ioreg: %w", err)
	}
	return ParseHIDIdle(out)
}

var hidKey = []byte(`"HIDIdleTime" = `)

// ParseHIDIdle extracts HIDIdleTime (nanoseconds) from ioreg output. The first well-formed value wins; a value that is
// not an unsigned decimal integer, or does not fit a duration, is rejected rather than guessed at.
func ParseHIDIdle(out []byte) (time.Duration, error) {
	for _, line := range bytes.Split(out, []byte("\n")) {
		i := bytes.Index(line, hidKey)
		if i < 0 {
			continue
		}
		v := bytes.TrimSpace(line[i+len(hidKey):])
		ns, err := strconv.ParseUint(string(v), 10, 63)
		if err != nil {
			continue
		}
		return time.Duration(ns), nil
	}
	return 0, ErrNoReading
}

// Config configures a Monitor.
type Config struct {
	Source        Source
	IdleThreshold time.Duration // presence_idle_seconds, default 90 s
	Interval      time.Duration // default 5 s
	MarkerPath    string        // presence_marker; empty disables the marker
	Now           func() time.Time
	// MarkerExists is the marker probe (default: os.Stat). Injected so tests need no files.
	MarkerExists func(path string) bool
	// NewTicker creates the poll ticker (default time.NewTicker); tests drive time by hand.
	NewTicker func(d time.Duration) (<-chan time.Time, func())
}

// Snapshot is the detail behind the boolean, for GET /health (§14).
type Snapshot struct {
	State  State
	Idle   time.Duration // last good HID idle reading (0 when none)
	Marker bool
	At     time.Time // when the last good reading was taken
}

// Monitor polls presence. Reads are safe from any goroutine.
type Monitor struct {
	cfg Config

	mu      sync.RWMutex
	snap    Snapshot
	lastOK  time.Time
	subs    []chan bool
	started bool
	closed  bool
}

// New builds a Monitor. Until the first poll completes the state is Unknown (and so Active).
func New(cfg Config) *Monitor {
	if cfg.IdleThreshold <= 0 {
		cfg.IdleThreshold = DefaultIdleThreshold
	}
	if cfg.Interval <= 0 {
		cfg.Interval = DefaultInterval
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.MarkerExists == nil {
		cfg.MarkerExists = func(p string) bool { _, err := os.Stat(p); return err == nil }
	}
	if cfg.NewTicker == nil {
		cfg.NewTicker = func(d time.Duration) (<-chan time.Time, func()) {
			t := time.NewTicker(d)
			return t.C, t.Stop
		}
	}
	return &Monitor{cfg: cfg, snap: Snapshot{State: Unknown}}
}

// Active reports whether the owner should be treated as at the Mac. Unknown is active: with no trustworthy signal the
// arbiter must not hold a request.
func (m *Monitor) Active() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.activeLocked()
}

func (m *Monitor) activeLocked() bool { return m.currentLocked().State != Away }

// State returns the classified state, applying the staleness rule at call time.
func (m *Monitor) State() Snapshot {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.currentLocked()
}

func (m *Monitor) currentLocked() Snapshot {
	s := m.snap
	if s.State == Unknown {
		return s
	}
	if m.cfg.Now().Sub(m.lastOK) > staleAfterPolls*m.cfg.Interval {
		return Snapshot{State: Unknown}
	}
	return s
}

// SetThreshold changes presence_idle_seconds (config reload); the next poll uses it.
func (m *Monitor) SetThreshold(d time.Duration) {
	if d <= 0 {
		return
	}
	m.mu.Lock()
	m.cfg.IdleThreshold = d
	m.mu.Unlock()
}

// SetMarker changes the marker file path (config reload); empty disables it.
func (m *Monitor) SetMarker(path string) {
	m.mu.Lock()
	m.cfg.MarkerPath = path
	m.mu.Unlock()
}

// Subscribe returns a channel that receives the new Active() value whenever it changes. It holds at most one pending
// value (the newest), so a slow receiver never blocks the poller. The channel is closed when the Monitor stops.
func (m *Monitor) Subscribe() <-chan bool {
	ch := make(chan bool, 1)
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		close(ch)
		return ch
	}
	m.subs = append(m.subs, ch)
	return ch
}

// Run polls until ctx ends, then closes every subscription. It returns immediately if called twice.
func (m *Monitor) Run(ctx context.Context) {
	m.mu.Lock()
	if m.started {
		m.mu.Unlock()
		return
	}
	m.started = true
	m.mu.Unlock()
	defer m.shutdown()

	tick, stop := m.cfg.NewTicker(m.cfg.Interval)
	defer stop()
	m.Poll(ctx)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick:
			m.Poll(ctx)
		}
	}
}

func (m *Monitor) shutdown() {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.closed = true
	for _, ch := range m.subs {
		close(ch)
	}
	m.subs = nil
}

// Poll takes one reading now. A failed reading keeps the previous state until it goes stale.
func (m *Monitor) Poll(ctx context.Context) {
	m.mu.RLock()
	markerPath, threshold := m.cfg.MarkerPath, m.cfg.IdleThreshold
	m.mu.RUnlock()
	marker := markerPath != "" && m.cfg.MarkerExists(markerPath)
	idle, err := m.cfg.Source.Idle(ctx)
	if ctx.Err() != nil {
		return
	}
	now := m.cfg.Now()

	m.mu.Lock()
	before := m.activeLocked()
	switch {
	case err == nil && idle >= 0:
		m.lastOK = now
		st := Away
		if marker || idle < threshold {
			st = Active
		}
		m.snap = Snapshot{State: st, Idle: idle, Marker: marker, At: now}
	case marker:
		// no HID reading, but the owner said they are here
		m.lastOK = now
		m.snap = Snapshot{State: Active, Marker: true, At: now}
	}
	after := m.activeLocked()
	if before != after && !m.closed {
		for _, ch := range m.subs { // non-blocking, and done under the lock so shutdown cannot close a channel mid-send
			publish(ch, after)
		}
	}
	m.mu.Unlock()
}

// publish keeps only the newest value in a one-slot channel.
func publish(ch chan bool, v bool) {
	for {
		select {
		case ch <- v:
			return
		default:
			select {
			case <-ch:
			default:
			}
		}
	}
}
