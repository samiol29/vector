package presence

import (
	"context"
	"errors"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type fakeSource struct {
	mu   sync.Mutex
	idle time.Duration
	err  error
	n    atomic.Int64
}

func (f *fakeSource) set(idle time.Duration, err error) {
	f.mu.Lock()
	f.idle, f.err = idle, err
	f.mu.Unlock()
}

func (f *fakeSource) Idle(context.Context) (time.Duration, error) {
	f.n.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.idle, f.err
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

type rig struct {
	m      *Monitor
	src    *fakeSource
	clk    *fakeClock
	marker atomic.Bool
}

func newRig(markerPath string) *rig {
	r := &rig{src: &fakeSource{}, clk: &fakeClock{t: time.Unix(1_800_000_000, 0)}}
	r.m = New(Config{Source: r.src, MarkerPath: markerPath, Now: r.clk.Now, MarkerExists: func(string) bool { return r.marker.Load() }})
	return r
}

func (r *rig) poll(idle time.Duration, err error) {
	r.src.set(idle, err)
	r.clk.add(5 * time.Second)
	r.m.Poll(context.Background())
}

func TestClassification(t *testing.T) {
	cases := []struct {
		idle   time.Duration
		active bool
	}{{0, true}, {time.Second, true}, {89*time.Second + 999*time.Millisecond, true}, {90 * time.Second, false}, {192 * time.Second, false}, {24 * time.Hour, false}}
	for _, c := range cases {
		r := newRig("")
		r.poll(c.idle, nil)
		if r.m.Active() != c.active {
			t.Errorf("idle %v: active=%v, want %v", c.idle, r.m.Active(), c.active)
		}
		want := Active
		if !c.active {
			want = Away
		}
		if s := r.m.State(); s.State != want || s.Idle != c.idle {
			t.Errorf("idle %v: %+v", c.idle, s)
		}
	}
}

func TestCustomThreshold(t *testing.T) {
	r := newRig("")
	r.m = New(Config{Source: r.src, IdleThreshold: 10 * time.Second, Now: r.clk.Now})
	r.poll(10*time.Second, nil)
	if r.m.Active() {
		t.Fatal("10 s idle with a 10 s threshold is away")
	}
}

func TestUnknownBeforeFirstPollCountsAsActive(t *testing.T) {
	r := newRig("")
	if !r.m.Active() || r.m.State().State != Unknown {
		t.Fatalf("%+v", r.m.State())
	}
}

func TestTransitionsNotifySubscribers(t *testing.T) {
	r := newRig("")
	ch := r.m.Subscribe()
	recv := func() (bool, bool) {
		select {
		case v := <-ch:
			return v, true
		case <-time.After(50 * time.Millisecond):
			return false, false
		}
	}
	r.poll(time.Second, nil) // unknown → active: Active() did not change
	if _, ok := recv(); ok {
		t.Fatal("no change, no notification")
	}
	r.poll(120*time.Second, nil)
	if v, ok := recv(); !ok || v {
		t.Fatalf("active→away: %v %v", v, ok)
	}
	r.poll(200*time.Second, nil)
	if _, ok := recv(); ok {
		t.Fatal("away→away must not notify")
	}
	r.poll(time.Second, nil) // the first key press after wake
	if v, ok := recv(); !ok || !v {
		t.Fatalf("away→active: %v %v", v, ok)
	}
}

func TestSlowSubscriberKeepsOnlyNewest(t *testing.T) {
	r := newRig("")
	ch := r.m.Subscribe()
	r.poll(120*time.Second, nil) // away
	r.poll(time.Second, nil)     // active
	r.poll(120*time.Second, nil) // away
	if v := <-ch; v {
		t.Fatal("a slow receiver must see the newest value")
	}
	select {
	case v := <-ch:
		t.Fatalf("stale value queued: %v", v)
	default:
	}
}

func TestMarkerFile(t *testing.T) {
	r := newRig("/home/x/.vector-present")
	r.poll(500*time.Second, nil)
	if r.m.Active() {
		t.Fatal("idle without marker is away")
	}
	r.marker.Store(true)
	r.poll(500*time.Second, nil)
	if !r.m.Active() || !r.m.State().Marker {
		t.Fatalf("marker must force active: %+v", r.m.State())
	}
	r.marker.Store(false)
	r.poll(500*time.Second, nil)
	if r.m.Active() {
		t.Fatal("marker removed")
	}
	// marker disabled: the probe is never consulted
	r2 := newRig("")
	r2.marker.Store(true)
	r2.poll(500*time.Second, nil)
	if r2.m.Active() {
		t.Fatal("empty marker path must disable the marker")
	}
}

func TestMarkerCoversUnavailableHID(t *testing.T) {
	r := newRig("/m")
	r.marker.Store(true)
	r.poll(0, errors.New("ioreg missing"))
	if !r.m.Active() || r.m.State().State != Active {
		t.Fatalf("%+v", r.m.State())
	}
}

func TestRealMarkerFile(t *testing.T) {
	path := t.TempDir() + "/.vector-present"
	m := New(Config{Source: &fakeSource{idle: time.Hour}, MarkerPath: path})
	m.Poll(context.Background())
	if m.Active() {
		t.Fatal("no file")
	}
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m.Poll(context.Background())
	if !m.Active() {
		t.Fatal("file present")
	}
}

func TestFailuresKeepStateThenGoUnknownAndConservative(t *testing.T) {
	r := newRig("")
	r.poll(300*time.Second, nil) // away
	if r.m.Active() {
		t.Fatal("setup")
	}
	r.poll(0, errors.New("boom")) // one failed poll: keep the last answer
	if r.m.Active() || r.m.State().State != Away {
		t.Fatalf("%+v", r.m.State())
	}
	for i := 0; i < 3; i++ {
		r.poll(0, ErrNoReading)
	}
	if s := r.m.State(); s.State != Unknown || !r.m.Active() {
		t.Fatalf("stale reading must become unknown and active: %+v", s)
	}
	r.poll(300*time.Second, nil) // recovers
	if r.m.Active() {
		t.Fatal("recovery")
	}
}

func TestNegativeIdleIsRejected(t *testing.T) {
	r := newRig("")
	r.poll(-time.Second, nil)
	if r.m.State().State != Unknown {
		t.Fatalf("%+v", r.m.State())
	}
}

func TestParseHIDIdle(t *testing.T) {
	real, err := os.ReadFile("testdata/ioreg_hididle.txt")
	if err != nil {
		t.Fatal(err)
	}
	if d, err := ParseHIDIdle(real); err != nil || d != 169807541*time.Nanosecond {
		t.Fatalf("%v %v", d, err)
	}
	good := map[string]time.Duration{
		`    | |   "HIDIdleTime" = 0`:                         0,
		"junk\n  \"HIDIdleTime\" = 192000000000\nmore":        192 * time.Second,
		"\"HIDIdleTime\" = 5000000000\n\"HIDIdleTime\" = 1":   5 * time.Second,
		"\"HIDIdleTime\" = bad\n\"HIDIdleTime\" = 7000000000": 7 * time.Second, // a malformed line is skipped, not fatal
		"  \"HIDIdleTime\" = 9223372036854775807":             time.Duration(9223372036854775807),
	}
	for in, want := range good {
		if d, err := ParseHIDIdle([]byte(in)); err != nil || d != want {
			t.Errorf("%q: %v %v", in, d, err)
		}
	}
	for _, in := range []string{"", "no such key", `"HIDIdleTime" = `, `"HIDIdleTime" = -5`, `"HIDIdleTime" = 1.5`, `"HIDIdleTime" = 0x10`, `"HIDIdleTime" = 99999999999999999999`, `"HIDIdleTimeX" = 5`, "\x00\xff\xfe"} {
		if d, err := ParseHIDIdle([]byte(in)); err == nil {
			t.Errorf("%q accepted as %v", in, d)
		}
	}
}

func TestIORegSource(t *testing.T) {
	var gotName string
	var gotArgs []string
	src := IOReg{Run: func(_ context.Context, name string, args ...string) ([]byte, error) {
		gotName, gotArgs = name, args
		return []byte(`"HIDIdleTime" = 3000000000`), nil
	}}
	d, err := src.Idle(context.Background())
	if err != nil || d != 3*time.Second {
		t.Fatalf("%v %v", d, err)
	}
	if gotName != "ioreg" || len(gotArgs) != 2 || gotArgs[0] != "-c" || gotArgs[1] != "IOHIDSystem" {
		t.Fatalf("the argv is fixed: %s %v", gotName, gotArgs)
	}
	fail := IOReg{Run: func(context.Context, string, ...string) ([]byte, error) { return nil, errors.New("exec: not found") }}
	if _, err := fail.Idle(context.Background()); err == nil {
		t.Fatal("command failure must be an error")
	}
	garbage := IOReg{Run: func(context.Context, string, ...string) ([]byte, error) { return []byte("<html>"), nil }}
	if _, err := garbage.Idle(context.Background()); !errors.Is(err, ErrNoReading) {
		t.Fatalf("%v", err)
	}
	hang := IOReg{Timeout: 20 * time.Millisecond, Run: func(ctx context.Context, _ string, _ ...string) ([]byte, error) {
		<-ctx.Done()
		return nil, ctx.Err()
	}}
	start := time.Now()
	if _, err := hang.Idle(context.Background()); err == nil || time.Since(start) > time.Second {
		t.Fatalf("a hung ioreg must time out: %v", err)
	}
}

// the production Runner against the real ioreg: only checks the plumbing on a Mac, never the idle value
func TestExecRunnerSmoke(t *testing.T) {
	if _, err := os.Stat("/usr/sbin/ioreg"); err != nil {
		t.Skip("no ioreg")
	}
	if d, err := (IOReg{}).Idle(context.Background()); err != nil || d < 0 {
		t.Fatalf("%v %v", d, err)
	}
}

type manualTicker struct{ c chan time.Time }

func TestRunLifecycle(t *testing.T) {
	src := &fakeSource{idle: time.Hour}
	tk := &manualTicker{c: make(chan time.Time)}
	var stopped atomic.Bool
	clk := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	m := New(Config{Source: src, Now: clk.Now, NewTicker: func(d time.Duration) (<-chan time.Time, func()) {
		if d != DefaultInterval {
			t.Errorf("interval %v", d)
		}
		return tk.c, func() { stopped.Store(true) }
	}})
	sub := m.Subscribe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { m.Run(ctx); close(done) }()

	if v := <-sub; v {
		t.Fatal("the immediate first poll must classify away")
	}
	if src.n.Load() != 1 {
		t.Fatalf("polls before the first tick: %d", src.n.Load())
	}
	src.set(time.Second, nil)
	clk.add(5 * time.Second)
	tk.c <- clk.Now()
	if v := <-sub; !v {
		t.Fatal("tick must re-poll")
	}
	m.Run(ctx) // a second Run is a no-op and returns at once

	n := src.n.Load()
	cancel()
	<-done
	if !stopped.Load() {
		t.Fatal("ticker not stopped")
	}
	if _, ok := <-sub; ok {
		t.Fatal("subscriptions must close on shutdown")
	}
	time.Sleep(20 * time.Millisecond)
	if src.n.Load() != n {
		t.Fatal("polling continued after shutdown")
	}
	if late := m.Subscribe(); func() bool { _, ok := <-late; return ok }() {
		t.Fatal("subscribing after shutdown must yield a closed channel")
	}
	m.Poll(context.Background()) // must not panic or send on a closed channel
}

func TestPollAbortedByCancelledContextChangesNothing(t *testing.T) {
	r := newRig("")
	r.poll(300*time.Second, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r.src.set(0, ctx.Err())
	r.m.Poll(ctx)
	if r.m.State().State != Away {
		t.Fatalf("%+v", r.m.State())
	}
}

func TestConcurrentReadsAndPolls(t *testing.T) {
	r := newRig("/m")
	var wg sync.WaitGroup
	stop := make(chan struct{})
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ch := r.m.Subscribe()
			for {
				select {
				case <-stop:
					return
				case <-ch:
				default:
					_ = r.m.Active()
					_ = r.m.State()
				}
			}
		}()
	}
	for i := 0; i < 400; i++ {
		r.marker.Store(i%7 == 0)
		idle := time.Second
		if i%3 == 0 {
			idle = time.Hour
		}
		var err error
		if i%11 == 0 {
			err = errors.New("x")
		}
		r.poll(idle, err)
	}
	close(stop)
	wg.Wait()
}
