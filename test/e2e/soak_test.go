//go:build e2e && soak

package e2e

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
)

// TestSoak runs the real daemon against fakeclaude sessions at a realistic rate and checks for leaks and unbounded tables (spec §19, phase 17).
//
//	make soak                          # 2 minutes, a smoke run
//	make soak SOAK_DURATION=72h        # the release gate
//
// Each session works at VECTOR_SOAK_RATE tool calls per second (default 0.5, about one every two seconds), asks permission every
// 40th call (the phone denies it with a real signature) and ends and restarts every 200 calls so session churn and lineage are exercised.
// A session count of VECTOR_SOAK_SESSIONS (default 3) matches the E14 working-day profile.
func TestSoak(t *testing.T) {
	dur := envDuration("VECTOR_SOAK_DURATION", 2*time.Minute)
	rate := envFloat("VECTOR_SOAK_RATE", 0.5)
	nsess := int(envFloat("VECTOR_SOAK_SESSIONS", 3))
	d := startDaemon(t, opts{hold: 30})
	ph := d.pairPhone("")
	st := ph.stream("")
	ph.announce()
	proj := newProject(t)

	var sent, perms, failures atomic.Int64
	deadline := time.Now().Add(dur)
	var wg sync.WaitGroup
	for i := 1; i <= nsess; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, s := startClaude(t, d), newSession(t, i, proj)
			s.start(c, "startup")
			for n := 0; time.Now().Before(deadline); n++ {
				time.Sleep(time.Duration(float64(time.Second) / rate))
				id := fmt.Sprintf("s%d_%d", i, n)
				input := map[string]any{"command": "echo " + id}
				switch {
				case n%40 == 39:
					ch := s.permission(c, "Bash", input, id, nil)
					denyOwn(t, ph, id, &failures)
					if r := waitReply(t, ch); r.Exit != 0 {
						t.Logf("permission shim exit %d: %q %q", r.Exit, r.Stdout, r.Stderr)
						failures.Add(1)
					}
					perms.Add(1)
				case n%200 == 199:
					c.call("SessionEnd", s.p("SessionEnd", map[string]any{"reason": "other"}))
					s = newSession(t, i*1000+n, proj)
					s.start(c, "startup")
				default:
					pre, post := s.tool(c, "Bash", input, id)
					if pre.Exit != 0 || post.Exit != 0 || post.Stdout != "" {
						failures.Add(1)
					}
					sent.Add(1)
				}
			}
		}()
	}

	pid := d.cmd.Process.Pid
	type sample struct {
		at  time.Duration
		rss int64
		db  int64
	}
	var samples []sample
	start := time.Now()
	stop := make(chan struct{})
	sampled := make(chan struct{})
	go func() {
		defer close(sampled)
		tick := time.NewTicker(max(dur/60, 5*time.Second))
		defer tick.Stop()
		for {
			select {
			case <-stop:
				return
			case <-tick.C:
				s := sample{time.Since(start), rssBytes(t, pid), dbBytes(d)}
				samples = append(samples, s)
				t.Logf("t=%-8v rss=%5.1f MiB db=%6.2f MiB tools=%d perms=%d", s.at.Round(time.Second), float64(s.rss)/(1<<20), float64(s.db)/(1<<20), sent.Load(), perms.Load())
			}
		}
	}()
	wg.Wait()
	close(stop)
	<-sampled

	// Nothing lost: every PostToolUse that the shim acknowledged reached the stream.
	until(t, "every tool event on the stream", 60*time.Second, func() bool { return int64(len(st.ofType("tool.succeeded"))) >= sent.Load() })
	if got := int64(len(st.ofType("tool.succeeded"))); got != sent.Load() {
		t.Errorf("tool.succeeded events %d, hooks sent %d", got, sent.Load())
	}
	if n := failures.Load(); n != 0 {
		t.Errorf("%d hook calls exited non-zero or printed on an async event", n)
	}
	var last int64
	for _, e := range st.all() {
		if e.Seq <= last {
			t.Fatalf("stream order broken at seq %d after %d", e.Seq, last)
		}
		last = e.Seq
	}
	if len(st.resetsSeen()) != 0 {
		t.Errorf("the stream was reset %d times during the soak", len(st.resetsSeen()))
	}

	// Leaks: compare the second half's resident set with the first sample after warm-up. Go's heap settles, so growth must be bounded.
	if len(samples) >= 6 {
		base, end := samples[len(samples)/4].rss, samples[len(samples)-1].rss
		t.Logf("RSS after warm-up %.1f MiB, at the end %.1f MiB", float64(base)/(1<<20), float64(end)/(1<<20))
		if grew := end - base; grew > 20<<20 {
			t.Errorf("RSS grew %d MiB after warm-up: a leak", grew>>20)
		}
		for _, s := range samples {
			if s.rss >= budgetRSSBytes {
				t.Errorf("RSS %d MiB at %v exceeds %d MiB", s.rss>>20, s.at, budgetRSSBytes>>20)
			}
		}
	}
	if db := dbBytes(d); db >= budgetDBBytes {
		t.Errorf("DB %d MiB >= %d MiB", db>>20, budgetDBBytes>>20)
	}
	if code := d.stop(); code != 0 {
		t.Errorf("the daemon exited %d on SIGTERM", code)
	}
}

// denyOwn finds this session's pending request (its summary carries the unique tool_use marker) and denies it with the approval key, as a
// user tapping Deny would. Each session decides only its own request, so concurrent sessions never race for one.
func denyOwn(t *testing.T, ph *phone, marker string, failures *atomic.Int64) {
	t.Helper()
	for range 200 {
		for _, p := range ph.snapshot().PendingPermissions {
			if p.State != contract.PermissionStatePending || !strings.Contains(string(p.InputSummary), marker) {
				continue
			}
			if code, b := ph.decide(ph.detail(p.ID), contract.DecisionKindDeny, contract.KeyPurposeApproval, nil); code != 200 {
				t.Logf("decision on %s: %d %s", p.ID, code, b)
				failures.Add(1)
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Logf("no pending request carrying %q", marker)
	failures.Add(1)
}

func envDuration(k string, def time.Duration) time.Duration {
	if v := os.Getenv(k); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func envFloat(k string, def float64) float64 {
	if v := os.Getenv(k); v != "" {
		if f, err := strconv.ParseFloat(v, 64); err == nil {
			return f
		}
	}
	return def
}
