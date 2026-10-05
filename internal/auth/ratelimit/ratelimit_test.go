package ratelimit

import (
	"fmt"
	"testing"
	"time"
)

type fakeClock struct{ t time.Time }

func (c *fakeClock) now() time.Time { return c.t }

func TestBucketBurstsThenRefills(t *testing.T) {
	c := &fakeClock{t: time.Unix(1000, 0)}
	l := New(10, c.now)
	for i := 0; i < 10; i++ {
		if !l.Allow("dev") {
			t.Fatalf("request %d denied within burst", i)
		}
	}
	if l.Allow("dev") {
		t.Fatal("11th request in the same instant allowed")
	}
	c.t = c.t.Add(6 * time.Second) // 10/min = one token per 6 s
	if !l.Allow("dev") || l.Allow("dev") {
		t.Fatal("expected exactly one token after 6 s")
	}
	c.t = c.t.Add(time.Hour) // never exceeds the burst
	n := 0
	for l.Allow("dev") {
		if n++; n > 100 {
			break
		}
	}
	if n != 10 {
		t.Fatalf("burst after a long idle = %d, want 10", n)
	}
}

func TestKeysAreIndependent(t *testing.T) {
	c := &fakeClock{t: time.Unix(1000, 0)}
	l := New(2, c.now)
	l.Allow("a")
	l.Allow("a")
	if l.Allow("a") || !l.Allow("b") {
		t.Fatal("limits leaked between keys")
	}
}

func TestMemoryIsBoundedUnderKeyFlood(t *testing.T) {
	c := &fakeClock{t: time.Unix(1000, 0)}
	l := New(5, c.now)
	l.maxKeys = 100
	for i := 0; i < 5000; i++ {
		l.Allow(fmt.Sprint("ip-", i))
	}
	if len(l.buckets) > 100 {
		t.Fatalf("buckets=%d, cap 100", len(l.buckets))
	}
}

func TestDefaultSetMatchesSpec(t *testing.T) {
	c := &fakeClock{t: time.Unix(1000, 0)}
	s := DefaultSet(c.now)
	count := func(l *Limiter) int {
		n := 0
		for l.Allow("k") && n < 1000 {
			n++
		}
		return n
	}
	if got := []int{count(s.Requests), count(s.Decisions), count(s.Challenges), count(s.ChallengeIP)}; fmt.Sprint(got) != "[60 10 10 10]" {
		t.Fatalf("limits = %v, want [60 10 10 10] (§11.2)", got)
	}
}
