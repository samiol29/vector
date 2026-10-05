package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/ipc"
)

type collector struct {
	mu     sync.Mutex
	frames []ipc.Frame
	perm   json.RawMessage
}

func (c *collector) Hook(_ context.Context, f ipc.Frame, _ ipc.Meta) {
	c.mu.Lock()
	c.frames = append(c.frames, f)
	c.mu.Unlock()
}

type held struct{ out json.RawMessage }

func (held) HoldSeconds() int                       { return 60 }
func (h held) Wait(context.Context) json.RawMessage { return h.out }
func (c *collector) BeginPermission(_ context.Context, _ ipc.Frame, _ ipc.Meta, _ ipc.PeerCred) (ipc.PermissionSession, error) {
	return held{c.perm}, nil
}

func buildBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "vector")
	if out, err := exec.CommandContext(t.Context(), "go", "build", "-o", bin, ".").CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func shortHome(t *testing.T) string {
	d, err := os.MkdirTemp("/tmp", "vh")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

// The real binary, spawned the way Claude Code spawns hooks (exec form, stdin payload, no TTY).
func TestHookSubcommandEndToEnd(t *testing.T) {
	bin := buildBinary(t)
	home := shortHome(t)
	col := &collector{perm: json.RawMessage(`{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied from Vector"}}}`)}
	srv, err := ipc.Listen(filepath.Join(home, "vector.sock"), ipc.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(t.Context(), col) }()
	defer srv.Close()
	env := append(os.Environ(), "VECTOR_HOME="+home, "CLAUDE_CODE_BRIDGE_SESSION_ID=session_01Ug")

	run := func(event, stdin string) (string, string, int) {
		cmd := exec.CommandContext(t.Context(), bin, "hook", event)
		cmd.Env, cmd.Stdin = env, strings.NewReader(stdin)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		code := 0
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		return out.String(), errb.String(), code
	}
	out, errs, code := run("PreToolUse", `{"session_id":"s1","tool_name":"Bash"}`)
	if out != "" || errs != "" || code != 0 {
		t.Fatalf("event: stdout=%q stderr=%q code=%d", out, errs, code)
	}
	out, errs, code = run("PermissionRequest", `{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"npm install zod"}}`)
	if code != 0 || errs != "" || !strings.Contains(out, `"behavior":"deny"`) || strings.Count(out, "\n") != 0 {
		t.Fatalf("permission: stdout=%q stderr=%q code=%d", out, errs, code)
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		col.mu.Lock()
		n := len(col.frames)
		col.mu.Unlock()
		if n == 1 || time.Now().After(deadline) {
			if n != 1 {
				t.Fatalf("frames=%d", n)
			}
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// Daemon gone: events are spooled, permission requests print nothing, exit code stays 0.
	srv.Close()
	out, errs, code = run("Stop", `{"session_id":"s1"}`)
	if out != "" || errs != "" || code != 0 {
		t.Fatalf("daemon down: %q %q %d", out, errs, code)
	}
	if n, _ := ipc.SpoolPending(filepath.Join(home, "spool")); n != 1 {
		t.Fatalf("spooled=%d", n)
	}
	out, _, code = run("PermissionRequest", `{"session_id":"s1","tool_name":"Bash"}`)
	if out != "" || code != 0 {
		t.Fatalf("permission with daemon down: %q %d", out, code)
	}
}

// Startup cost matters: the shim runs on every hook event (§19 budget: p99 < 15 ms, enforced in phase 17).
func TestHookStartupLatency(t *testing.T) {
	if testing.Short() {
		t.Skip("short mode")
	}
	bin := buildBinary(t)
	home := shortHome(t)
	srv, err := ipc.Listen(filepath.Join(home, "vector.sock"), ipc.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(t.Context(), &collector{}) }()
	defer srv.Close()
	env := append(os.Environ(), "VECTOR_HOME="+home)
	payload := `{"session_id":"s","hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"echo hi"},"tool_response":{"stdout":"` + strings.Repeat("x", 2000) + `"}}`
	const n = 200
	var ds []time.Duration
	for i := 0; i < n; i++ {
		cmd := exec.CommandContext(t.Context(), bin, "hook", "PostToolUse")
		cmd.Env, cmd.Stdin = env, strings.NewReader(payload)
		start := time.Now()
		if err := cmd.Run(); err != nil {
			t.Fatal(err)
		}
		ds = append(ds, time.Since(start))
	}
	sort.Slice(ds, func(i, j int) bool { return ds[i] < ds[j] })
	p50, p99 := ds[n/2], ds[n*99/100]
	t.Logf("vector hook: p50=%v p95=%v p99=%v max=%v", p50, ds[n*95/100], p99, ds[n-1])
	if p99 > 40*time.Millisecond { // loose CI guard; the 15 ms budget is checked on a quiet machine in phase 17
		t.Fatalf("hook startup p99 %v is far over budget", p99)
	}
}
