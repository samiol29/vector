//go:build e2e || e2eios

package e2e

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Phase 17 budgets (spec §19) and the listener item of the §11.3 checklist, checked against the real daemon binary.

const (
	budgetShimP99     = 15 * time.Millisecond
	budgetIngestP95   = 150 * time.Millisecond
	budgetRSSBytes    = 60 << 20
	budgetDBBytes     = 200 << 20
	budgetSamplesFast = 200
)

func percentile(d []time.Duration, p float64) time.Duration {
	if len(d) == 0 {
		return 0
	}
	s := append([]time.Duration(nil), d...)
	sort.Slice(s, func(i, j int) bool { return s[i] < s[j] })
	i := int(float64(len(s))*p+0.9999999) - 1
	return s[max(0, min(i, len(s)-1))]
}

// rssBytes is the resident set of pid as `ps` reports it (KiB).
func rssBytes(t testing.TB, pid int) int64 {
	t.Helper()
	out, err := exec.Command("ps", "-o", "rss=", "-p", strconv.Itoa(pid)).Output()
	if err != nil {
		t.Fatalf("ps: %v", err)
	}
	kb, err := strconv.ParseInt(strings.TrimSpace(string(out)), 10, 64)
	if err != nil {
		t.Fatalf("ps output %q: %v", out, err)
	}
	return kb << 10
}

// dbBytes is the database plus its WAL and shared-memory files.
func dbBytes(d *daemon) int64 {
	var n int64
	for _, suffix := range []string{"", "-wal", "-shm"} {
		if fi, err := os.Stat(filepath.Join(d.home, "vector.db"+suffix)); err == nil {
			n += fi.Size()
		}
	}
	return n
}

// §11.3: `lsof -iTCP -sTCP:LISTEN` shows only 127.0.0.1:<port> for the daemon (and never a wildcard).
func TestDaemonListensOnLoopbackOnly(t *testing.T) {
	if _, err := exec.LookPath("lsof"); err != nil {
		t.Skip("lsof not installed")
	}
	d := startDaemon(t, opts{})
	out, err := exec.Command("lsof", "-a", "-p", strconv.Itoa(d.cmd.Process.Pid), "-iTCP", "-sTCP:LISTEN", "-P", "-n", "-Fn").Output()
	if err != nil && len(out) == 0 {
		t.Fatalf("lsof: %v", err)
	}
	var addrs []string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(l, "n") {
			addrs = append(addrs, l[1:])
		}
	}
	want := fmt.Sprintf("127.0.0.1:%d", d.port)
	if len(addrs) != 1 || addrs[0] != want {
		t.Fatalf("daemon listens on %v, want only [%s]", addrs, want)
	}
}

func TestPerformanceBudgets(t *testing.T) {
	d := startDaemon(t, opts{})
	ph := d.pairPhone("")
	st := ph.stream("")
	proj := newProject(t)

	// Ten live sessions, as the RSS budget is defined.
	type run struct {
		c *claude
		s *session
	}
	var runs []run
	for i := 1; i <= 10; i++ {
		r := run{startClaude(t, d), newSession(t, i, proj)}
		r.s.start(r.c, "startup")
		runs = append(runs, r)
	}

	// Warm up the shim and the daemon, then measure one async hook at a time.
	var shim, ingest []time.Duration
	r := runs[0]
	for n := 0; n < budgetSamplesFast+20; n++ {
		id := fmt.Sprintf("perf_%d", n)
		input := map[string]any{"command": "echo " + id}
		r.c.call("PreToolUse", r.s.p("PreToolUse", map[string]any{"tool_name": "Bash", "tool_input": input, "tool_use_id": id}))
		before := len(st.ofType("tool.succeeded"))
		rep := r.c.call("PostToolUse", r.s.p("PostToolUse", map[string]any{"tool_name": "Bash", "tool_input": input, "tool_use_id": id, "tool_response": map[string]any{}}))
		until(t, "the tool.succeeded event", 10*time.Second, func() bool { return len(st.ofType("tool.succeeded")) > before })
		if n < 20 {
			continue
		}
		if rep.Exit != 0 || rep.Stdout != "" {
			t.Fatalf("an async hook must exit 0 and print nothing: exit=%d stdout=%q", rep.Exit, rep.Stdout)
		}
		shim = append(shim, time.Duration(rep.MS)*time.Millisecond)
		evs, at := st.arrivals("tool.succeeded")
		i := len(evs) - 1
		ingest = append(ingest, at[i].Sub(evs[i].ReceivedAt.Time))
	}
	// Spread the load over every session so RSS reflects ten sessions with history.
	for _, r := range runs {
		for n := 0; n < 30; n++ {
			r.s.tool(r.c, "Bash", map[string]any{"command": fmt.Sprintf("echo %d", n)}, fmt.Sprintf("load_%d", n))
		}
	}

	shimP99, ingestP95 := percentile(shim, 0.99), percentile(ingest, 0.95)
	rss, db := rssBytes(t, d.cmd.Process.Pid), dbBytes(d)
	t.Logf("shim wall p50=%v p99=%v (budget %v)", percentile(shim, 0.5), shimP99, budgetShimP99)
	t.Logf("ingest->SSE p50=%v p95=%v (budget %v)", percentile(ingest, 0.5), ingestP95, budgetIngestP95)
	t.Logf("daemon RSS %.1f MiB (budget %d MiB), DB %.2f MiB (budget %d MiB)", float64(rss)/(1<<20), budgetRSSBytes>>20, float64(db)/(1<<20), budgetDBBytes>>20)

	// The shim's wall time as fakeclaude reports it includes spawning the process, which is what Claude Code pays.
	if shimP99 >= budgetShimP99 {
		t.Errorf("shim wall time p99 %v >= %v", shimP99, budgetShimP99)
	}
	if ingestP95 >= budgetIngestP95 {
		t.Errorf("ingest-to-SSE p95 %v >= %v", ingestP95, budgetIngestP95)
	}
	if rss >= budgetRSSBytes {
		t.Errorf("daemon RSS %d MiB >= %d MiB with 10 live sessions", rss>>20, budgetRSSBytes>>20)
	}
	if db >= budgetDBBytes {
		t.Errorf("DB %d MiB >= %d MiB", db>>20, budgetDBBytes>>20)
	}
}
