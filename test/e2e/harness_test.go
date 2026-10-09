//go:build e2e || e2eios

// Package e2e runs the real binaries against each other: `vector daemon` (a subprocess with its own data directory, socket and port),
// `fakeclaude` (a stand-in Claude Code that runs the real `vector hook` shim) and a software "phone" speaking the real HTTP/SSE API with
// real P-256 signatures. Nothing is mocked inside the daemon; the only dev switches are the ones the spec allows in non-release builds
// (VECTOR_DEV_PRESENCE, VECTOR_DEV_MEMORY_SECRETS).
package e2e

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

var vectorBin, fakeBin string

const owner = "owner@example.com"

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "vector-e2e-bin")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	root, _ := filepath.Abs("../..")
	vectorBin, fakeBin = filepath.Join(dir, "vector"), filepath.Join(dir, "fakeclaude")
	for out, pkg := range map[string]string{vectorBin: "./cmd/vector", fakeBin: "./test/fakeclaude"} {
		c := exec.Command("go", "build", "-o", out, pkg)
		c.Dir = root
		if b, err := c.CombinedOutput(); err != nil {
			fmt.Fprintf(os.Stderr, "build %s: %v\n%s", pkg, err, b)
			os.Exit(1)
		}
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = l.Close() }()
	return l.Addr().(*net.TCPAddr).Port
}

func until(t *testing.T, what string, d time.Duration, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// ---------------------------------------------------------------- daemon

type opts struct {
	presence string // "away" (default) | "active"
	hold     int    // approval.hold_seconds (default 60)
	extra    string // appended to config.toml
	loopback bool   // VECTOR_DEV_INSECURE_LOCAL=1: no Tailscale header on loopback (the iOS Simulator reaches the daemon directly)
}

type daemon struct {
	t        *testing.T
	home     string
	userHome string
	port     int
	opts     opts
	cmd      *exec.Cmd
	exited   chan struct{}
	logs     *syncBuf
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) { s.mu.Lock(); defer s.mu.Unlock(); return s.b.Write(p) }
func (s *syncBuf) String() string              { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

func startDaemon(t *testing.T, o opts) *daemon {
	t.Helper()
	home, err := os.MkdirTemp("/tmp", "e2e")
	if err != nil {
		t.Fatal(err)
	}
	uh := filepath.Join(home, "user")
	_ = os.MkdirAll(filepath.Join(uh, ".claude"), 0o755)
	if o.presence == "" {
		o.presence = "away"
	}
	if o.hold == 0 {
		o.hold = 60
	}
	d := &daemon{t: t, home: filepath.Join(home, "v"), userHome: uh, port: freePort(t), opts: o}
	_ = os.MkdirAll(d.home, 0o700)
	cfg := fmt.Sprintf("owner_login = %q\nlisten = \"127.0.0.1:%d\"\n[approval]\nhold_seconds = %d\nhold_seconds_max = %d\n%s", owner, d.port, o.hold, max(o.hold, 120), o.extra)
	if err := os.WriteFile(filepath.Join(d.home, "config.toml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		d.stop()
		if t.Failed() {
			t.Logf("daemon log:\n%s", d.logs.String())
		}
		_ = os.RemoveAll(home)
	})
	d.start()
	return d
}

func (d *daemon) env() []string {
	e := append(os.Environ(), "VECTOR_HOME="+d.home, "HOME="+d.userHome, "VECTOR_DEV_PRESENCE="+d.opts.presence, "VECTOR_DEV_MEMORY_SECRETS=1")
	if d.opts.loopback {
		e = append(e, "VECTOR_DEV_INSECURE_LOCAL=1")
	}
	return e
}

func (d *daemon) start() {
	d.t.Helper()
	d.logs = &syncBuf{}
	d.cmd = exec.Command(vectorBin, "daemon")
	d.cmd.Env = d.env()
	d.cmd.Stderr, d.cmd.Stdout = d.logs, d.logs
	if err := d.cmd.Start(); err != nil {
		d.t.Fatal(err)
	}
	d.exited = make(chan struct{})
	go func() { _ = d.cmd.Wait(); close(d.exited) }()
	until(d.t, "the daemon to listen", 30*time.Second, func() bool {
		a, b := dial("unix", filepath.Join(d.home, "vector.sock")), dial("tcp", fmt.Sprintf("127.0.0.1:%d", d.port))
		return a && b
	})
}

func dial(network, addr string) bool {
	c, err := net.DialTimeout(network, addr, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// stop is a clean SIGTERM; it returns the exit code.
func (d *daemon) stop() int {
	if d.cmd == nil || d.cmd.Process == nil {
		return 0
	}
	select {
	case <-d.exited:
	default:
		_ = d.cmd.Process.Signal(syscall.SIGTERM)
		select {
		case <-d.exited:
		case <-time.After(40 * time.Second):
			_ = d.cmd.Process.Kill()
			<-d.exited
		}
	}
	return d.cmd.ProcessState.ExitCode()
}

// kill9 is a crash.
func (d *daemon) kill9() {
	_ = d.cmd.Process.Signal(syscall.SIGKILL)
	<-d.exited
}

func (d *daemon) restart() { d.start() }

func (d *daemon) cli(args ...string) (string, int) {
	d.t.Helper()
	c := exec.Command(vectorBin, args...)
	c.Env = d.env()
	var out bytes.Buffer
	c.Stdout, c.Stderr = &out, &out
	err := c.Run()
	code := 0
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	}
	return out.String(), code
}

// ---------------------------------------------------------------- fakeclaude

type reply struct {
	ID     string `json:"id"`
	Stdout string `json:"stdout"`
	Stderr string `json:"stderr"`
	Exit   int    `json:"exit"`
	MS     int64  `json:"ms"`
}

type claude struct {
	t       *testing.T
	cmd     *exec.Cmd
	in      io.WriteCloser
	mu      sync.Mutex
	waiters map[string]chan reply
	n       int
	dead    chan struct{}
	once    sync.Once
}

func startClaude(t *testing.T, d *daemon) *claude {
	t.Helper()
	c := &claude{t: t, waiters: map[string]chan reply{}, dead: make(chan struct{})}
	c.cmd = exec.Command(fakeBin, "--vector", vectorBin, "--home", d.home)
	c.cmd.Env = append(os.Environ(), "VECTOR_HOME="+d.home)
	in, _ := c.cmd.StdinPipe()
	c.in = in
	out, _ := c.cmd.StdoutPipe()
	if err := c.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() {
		sc := bufio.NewScanner(out)
		sc.Buffer(make([]byte, 0, 1<<20), 8<<20)
		for sc.Scan() {
			var r reply
			if json.Unmarshal(sc.Bytes(), &r) != nil {
				continue
			}
			c.mu.Lock()
			w := c.waiters[r.ID]
			delete(c.waiters, r.ID)
			c.mu.Unlock()
			if w != nil {
				w <- r
			}
		}
		close(c.dead)
	}()
	t.Cleanup(c.kill)
	return c
}

// send runs one hook through the real shim and returns a channel for its result.
func (c *claude) send(event string, payload map[string]any, bridge string) <-chan reply {
	c.t.Helper()
	c.mu.Lock()
	c.n++
	id := fmt.Sprint(c.n)
	ch := make(chan reply, 1)
	c.waiters[id] = ch
	c.mu.Unlock()
	b, _ := json.Marshal(map[string]any{"id": id, "event": event, "payload": payload, "bridge": bridge})
	if _, err := c.in.Write(append(b, '\n')); err != nil {
		c.t.Fatalf("fakeclaude is gone: %v", err)
	}
	return ch
}

func (c *claude) call(event string, payload map[string]any) reply {
	c.t.Helper()
	select {
	case r := <-c.send(event, payload, ""):
		return r
	case <-time.After(60 * time.Second):
		c.t.Fatalf("%s hook did not return", event)
		return reply{}
	}
}

// kill ends the process without any SessionEnd: Claude crashed or the terminal closed.
func (c *claude) kill() {
	c.once.Do(func() {
		if c.cmd.Process != nil {
			_ = c.cmd.Process.Kill()
		}
		_ = c.in.Close()
		_ = c.cmd.Wait() // reap it: a zombie still answers kill(pid, 0) as alive
	})
}

// ---------------------------------------------------------------- one Claude session

type session struct {
	id, cwd string
}

func newProject(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"init", "-q"}, {"-c", "user.name=T", "-c", "user.email=t@example.com", "-c", "commit.gpgsign=false", "commit", "-q", "--allow-empty", "-m", "first"}} {
		c := exec.Command("git", append([]string{"-C", dir}, args...)...)
		c.Env = append(os.Environ(), "GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
		if b, err := c.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %v %s", args, err, b)
		}
	}
	return dir
}

func newSession(t *testing.T, n int, cwd string) *session {
	return &session{id: fmt.Sprintf("00000000-0000-4000-8000-%012d", n), cwd: cwd}
}

func (s *session) p(event string, extra map[string]any) map[string]any {
	m := map[string]any{"hook_event_name": event, "session_id": s.id, "cwd": s.cwd, "permission_mode": "default",
		"transcript_path": filepath.Join(s.cwd, ".claude", s.id+".jsonl"), "prompt_id": "00000000-0000-4000-8000-0000000000aa"}
	for k, v := range extra {
		m[k] = v
	}
	return m
}

func (s *session) start(c *claude, source string) reply {
	return c.call("SessionStart", s.p("SessionStart", map[string]any{"source": source, "model": "claude-sonnet-5-5"}))
}

func (s *session) tool(c *claude, name string, input map[string]any, toolUseID string) (reply, reply) {
	pre := c.call("PreToolUse", s.p("PreToolUse", map[string]any{"tool_name": name, "tool_input": input, "tool_use_id": toolUseID}))
	post := c.call("PostToolUse", s.p("PostToolUse", map[string]any{"tool_name": name, "tool_input": input, "tool_use_id": toolUseID, "tool_response": map[string]any{"stdout": "ok"}, "duration_ms": 12}))
	return pre, post
}

func (s *session) permission(c *claude, tool string, input map[string]any, toolUseID string, suggestions any) <-chan reply {
	extra := map[string]any{"tool_name": tool, "tool_input": input}
	if suggestions != nil {
		extra["permission_suggestions"] = suggestions
	}
	return c.send("PermissionRequest", s.p("PermissionRequest", extra), "")
}

func waitReply(t *testing.T, ch <-chan reply) reply {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(30 * time.Second):
		t.Fatal("the shim never returned")
		return reply{}
	}
}

func decisionJSON(t *testing.T, stdout string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(stdout), &m); err != nil {
		t.Fatalf("shim output is not JSON: %q", stdout)
	}
	hso, _ := m["hookSpecificOutput"].(map[string]any)
	dec, _ := hso["decision"].(map[string]any)
	return dec
}
