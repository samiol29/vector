package sessions

import (
	"context"
	"time"
)

// WakeThreshold and WakeInterval are the §6.3 values: a 5 s ticker; a gap of more than 30 s between wall
// clock and monotonic clock means the Mac slept.
const (
	WakeInterval  = 5 * time.Second
	WakeThreshold = 30 * time.Second
)

// WakeDetector notices that the machine slept. macOS's monotonic clock stops during sleep while the wall
// clock does not (OBSERVED, Phase 0: 69.7 s asleep showed as mono_gap 5.0 s vs wall_gap 74.7 s), so the
// difference between the two gaps is the time spent asleep.
type WakeDetector struct {
	Threshold time.Duration
	Interval  time.Duration

	started  bool
	lastWall int64     // unix nanoseconds, no monotonic reading
	lastMono time.Time // carries a monotonic reading
	clock    func() time.Time
}

// NewWakeDetector returns a detector with the spec defaults.
func NewWakeDetector() *WakeDetector {
	return &WakeDetector{Threshold: WakeThreshold, Interval: WakeInterval, clock: time.Now}
}

// Observe records one tick and returns how long the machine slept since the previous tick (0 if it did not).
// wall must be the wall-clock time and mono a time.Time carrying a monotonic reading (time.Now() does).
func (d *WakeDetector) Observe(wall int64, mono time.Time) time.Duration {
	if !d.started {
		d.started, d.lastWall, d.lastMono = true, wall, mono
		return 0
	}
	wallGap := time.Duration(wall - d.lastWall)
	monoGap := mono.Sub(d.lastMono)
	d.lastWall, d.lastMono = wall, mono
	if slept := wallGap - monoGap; slept > d.Threshold {
		return slept
	}
	return 0
}

// Run ticks every Interval and calls onWake(slept) after each detected sleep, until ctx is done.
func (d *WakeDetector) Run(ctx context.Context, onWake func(slept time.Duration)) {
	if d.clock == nil {
		d.clock = time.Now
	}
	t := time.NewTicker(d.Interval)
	defer t.Stop()
	d.Observe(d.clock().UnixNano(), d.clock())
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := d.clock()
			if slept := d.Observe(now.UnixNano(), now); slept > 0 {
				onWake(slept)
			}
		}
	}
}
