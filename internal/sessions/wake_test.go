package sessions_test

import (
	"testing"
	"time"

	"github.com/samiol29/vector/internal/sessions"
)

func TestWakeDetectorUsesTheGapBetweenWallAndMonotonicTime(t *testing.T) {
	d := sessions.NewWakeDetector()
	base := time.Now() // carries a monotonic reading
	wall := base.UnixNano()
	tick := func(wallAdvance, monoAdvance time.Duration) time.Duration {
		wall += int64(wallAdvance)
		base = base.Add(monoAdvance) // advances the monotonic reading too
		return d.Observe(wall, base)
	}
	if got := d.Observe(wall, base); got != 0 {
		t.Fatalf("first tick must only record: %v", got)
	}
	for i := 0; i < 5; i++ {
		if got := tick(5*time.Second, 5*time.Second); got != 0 {
			t.Fatalf("normal tick reported a wake: %v", got)
		}
	}
	// OBSERVED in Phase 0: 74.7 s of wall time passed while the monotonic clock advanced 5.0 s
	got := tick(74*time.Second+700*time.Millisecond, 5*time.Second)
	if got < 69*time.Second || got > 70*time.Second {
		t.Fatalf("slept %v, want ≈69.7 s", got)
	}
	if got := tick(5*time.Second, 5*time.Second); got != 0 {
		t.Fatalf("the tick after a wake is normal again: %v", got)
	}
	// a small clock adjustment (NTP step) below the threshold is not a sleep
	if got := tick(5*time.Second+20*time.Second, 5*time.Second); got != 0 {
		t.Fatalf("20 s skew reported as a wake: %v", got)
	}
	// exactly at the threshold is not a wake, just over is
	if got := tick(35*time.Second, 5*time.Second); got != 0 {
		t.Fatalf("30 s gap: %v", got)
	}
	if got := tick(35*time.Second+time.Millisecond, 5*time.Second); got == 0 {
		t.Fatal("30.001 s gap must count")
	}
	// a backwards wall-clock jump never reports a wake
	if got := tick(-10*time.Second, 5*time.Second); got != 0 {
		t.Fatalf("negative gap: %v", got)
	}
}
