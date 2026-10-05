// Package ratelimit provides the per-device and per-IP limits of §11.2 (60 requests/min, 10 decisions/min,
// 10 challenges/min) as token buckets with an injectable clock.
package ratelimit

import (
	"sync"
	"time"
)

// Limiter is a set of independent token buckets keyed by string. A bucket holds up to burst tokens and
// refills at perMinute/60 tokens per second; Allow takes one token.
type Limiter struct {
	perMinute float64
	burst     float64
	now       func() time.Time
	maxKeys   int

	mu      sync.Mutex
	buckets map[string]*bucket
}

type bucket struct {
	tokens float64
	last   time.Time
}

// New returns a Limiter allowing perMinute requests per key per minute (burst = perMinute).
func New(perMinute int, now func() time.Time) *Limiter {
	if now == nil {
		now = time.Now
	}
	return &Limiter{perMinute: float64(perMinute), burst: float64(perMinute), now: now, maxKeys: 10000, buckets: map[string]*bucket{}}
}

// Allow reports whether key may proceed, consuming a token if so.
func (l *Limiter) Allow(key string) bool {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		if len(l.buckets) >= l.maxKeys {
			l.gc(now)
		}
		b = &bucket{tokens: l.burst, last: now}
		l.buckets[key] = b
	}
	if el := now.Sub(b.last).Seconds(); el > 0 {
		b.tokens += el * l.perMinute / 60
		if b.tokens > l.burst {
			b.tokens = l.burst
		}
		b.last = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// gc drops buckets that have been idle long enough to be full again; if none qualify it drops the oldest half
// so a flood of distinct keys cannot grow memory without bound.
func (l *Limiter) gc(now time.Time) {
	idle := time.Duration(60/l.perMinute*l.burst*float64(time.Second)) + time.Second
	for k, b := range l.buckets {
		if now.Sub(b.last) > idle {
			delete(l.buckets, k)
		}
	}
	if len(l.buckets) >= l.maxKeys {
		n := 0
		for k := range l.buckets {
			delete(l.buckets, k)
			if n++; n >= l.maxKeys/2 {
				break
			}
		}
	}
}

// Set bundles the limits the API applies.
type Set struct {
	Requests    *Limiter // per device: any authenticated request
	Decisions   *Limiter // per device: POST /permissions/{id}/decision
	Challenges  *Limiter // per device: challenge issuance
	ChallengeIP *Limiter // per remote address: unauthenticated challenge issuance
}

// DefaultSet returns the §11.2 limits.
func DefaultSet(now func() time.Time) *Set {
	return &Set{Requests: New(60, now), Decisions: New(10, now), Challenges: New(10, now), ChallengeIP: New(10, now)}
}
