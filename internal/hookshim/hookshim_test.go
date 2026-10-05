package hookshim_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/hookshim"
	"github.com/samiol29/vector/internal/ipc"
)

func shortDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "hs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

type handler struct {
	mu      sync.Mutex
	hooks   []ipc.Frame
	permReq chan ipc.Frame
	session func() ipc.PermissionSession
}

func (h *handler) Hook(_ context.Context, f ipc.Frame, _ ipc.Meta) {
	h.mu.Lock()
	h.hooks = append(h.hooks, f)
	h.mu.Unlock()
}
func (h *handler) BeginPermission(_ context.Context, f ipc.Frame, _ ipc.Meta, _ ipc.PeerCred) (ipc.PermissionSession, error) {
	if h.permReq != nil {
		h.permReq <- f
	}
	if h.session == nil {
		return nil, errors.New("not held")
	}
	return h.session(), nil
}
func (h *handler) frames() []ipc.Frame {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]ipc.Frame(nil), h.hooks...)
}

type session struct {
	hold int
	out  json.RawMessage
	wait time.Duration
}

func (s session) HoldSeconds() int { return s.hold }
func (s session) Wait(ctx context.Context) json.RawMessage {
	select {
	case <-time.After(s.wait):
		return s.out
	case <-ctx.Done():
		return nil
	}
}

type rig struct {
	dir    string
	env    map[string]string
	h      *handler
	stdout *bytes.Buffer
	stderr *bytes.Buffer
}

// newRig starts a daemon (unless down) and returns options for running the shim against it.
func newRig(t *testing.T, daemon bool) *rig {
	t.Helper()
	dir := shortDir(t)
	r := &rig{dir: dir, env: map[string]string{"VECTOR_HOME": dir, "CLAUDE_CODE_BRIDGE_SESSION_ID": "session_01Ug"}, h: &handler{}, stdout: &bytes.Buffer{}, stderr: &bytes.Buffer{}}
	if daemon {
		srv, err := ipc.Listen(filepath.Join(dir, "vector.sock"), ipc.ServerOptions{})
		if err != nil {
			t.Fatal(err)
		}
		go func() { _ = srv.Serve(t.Context(), r.h) }()
		t.Cleanup(func() { _ = srv.Close() })
	}
	return r
}

func (r *rig) run(event, stdin string, mod func(*hookshim.Options)) (int, time.Duration) {
	o := hookshim.Options{Event: event, Stdin: strings.NewReader(stdin), Stdout: r.stdout, Stderr: r.stderr, Env: func(k string) string { return r.env[k] }}
	if mod != nil {
		mod(&o)
	}
	start := time.Now()
	code := hookshim.Run(o)
	return code, time.Since(start)
}

func waitFrames(t *testing.T, h *handler, n int) []ipc.Frame {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for len(h.frames()) < n {
		if time.Now().After(deadline) {
			t.Fatalf("got %d frames, want %d", len(h.frames()), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
	return h.frames()
}

func TestEventIsDeliveredToTheDaemonWithShimContext(t *testing.T) {
	r := newRig(t, true)
	code, d := r.run("PreToolUse", `{"session_id":"s1","tool_name":"Bash","tool_input":{"command":"ls"}}`, nil)
	if code != 0 || r.stdout.Len() != 0 || r.stderr.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, r.stdout, r.stderr)
	}
	if d > 500*time.Millisecond {
		t.Fatalf("shim took %v", d)
	}
	f := waitFrames(t, r.h, 1)[0]
	if *f.Event != "PreToolUse" || string(f.Type) != "hook" || *f.BridgeSessionID != "session_01Ug" || *f.PPID != os.Getppid() || f.ShimMono == nil || *f.ShimMono <= 0 || f.ShimTS == nil {
		t.Fatalf("frame %+v", f)
	}
	if f.PPIDStart == nil || *f.PPIDStart <= 0 {
		t.Fatalf("ppid_start must come from kinfo_proc: %v", f.PPIDStart)
	}
	if !strings.Contains(string(f.Raw), `"tool_name":"Bash"`) || f.Truncated != nil {
		t.Fatalf("raw=%s truncated=%v", f.Raw, f.Truncated)
	}
	if f.ClaudeCodeRemote != nil {
		t.Fatal("claude_code_remote must be null when the variable is unset")
	}
}

func TestDaemonDownSpoolsTheFrameAndStaysSilent(t *testing.T) {
	r := newRig(t, false)
	code, d := r.run("Stop", `{"session_id":"s1"}`, nil)
	if code != 0 || r.stdout.Len() != 0 || r.stderr.Len() != 0 {
		t.Fatalf("code=%d stdout=%q stderr=%q", code, r.stdout, r.stderr)
	}
	if d > 500*time.Millisecond {
		t.Fatalf("spooling took %v", d)
	}
	var got []ipc.Frame
	stats, err := ipc.ReplaySpool(context.Background(), filepath.Join(r.dir, "spool"), func(f ipc.Frame) error { got = append(got, f); return nil })
	if err != nil || stats.Frames != 1 || *got[0].Event != "Stop" {
		t.Fatalf("%+v %v %+v", stats, err, got)
	}
}

func TestDebugLogOnlyWhenAsked(t *testing.T) {
	r := newRig(t, false)
	r.run("Stop", `{}`, nil)
	if _, err := os.Stat(filepath.Join(r.dir, "logs", "shim.log")); !os.IsNotExist(err) {
		t.Fatal("shim wrote a log without VECTOR_DEBUG=1")
	}
	r.env["VECTOR_DEBUG"] = "1"
	r.run("Stop", `{}`, nil)
	b, err := os.ReadFile(filepath.Join(r.dir, "logs", "shim.log"))
	if err != nil || !strings.Contains(string(b), "spooling") {
		t.Fatalf("%v %q", err, b)
	}
	if r.stderr.Len() != 0 {
		t.Fatal("even with VECTOR_DEBUG=1 diagnostics go to the log file, never stderr")
	}
}

const allow = `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}`

func TestPermissionDecisionIsPrintedExactlyOnce(t *testing.T) {
	r := newRig(t, true)
	r.h.permReq = make(chan ipc.Frame, 1)
	r.h.session = func() ipc.PermissionSession {
		return session{hold: 30, out: json.RawMessage(" " + allow + "\n"), wait: 20 * time.Millisecond}
	}
	code, _ := r.run("PermissionRequest", `{"tool_name":"Bash","tool_input":{"command":"npm install zod"}}`, nil)
	if code != 0 || r.stdout.String() != allow || r.stderr.Len() != 0 {
		t.Fatalf("code=%d stdout=%q", code, r.stdout)
	}
	f := <-r.h.permReq
	if string(f.Type) != "permission_request" || *f.Event != "PermissionRequest" {
		t.Fatalf("frame %+v", f)
	}
}

func TestEveryNoDecisionPathPrintsNothingAndExitsZero(t *testing.T) {
	t.Run("daemon down", func(t *testing.T) {
		r := newRig(t, false)
		code, _ := r.run("PermissionRequest", `{"tool_name":"Bash"}`, nil)
		if code != 0 || r.stdout.Len() != 0 {
			t.Fatalf("%d %q", code, r.stdout)
		}
		if _, err := os.Stat(filepath.Join(r.dir, "spool")); !os.IsNotExist(err) {
			t.Fatal("permission requests must never be spooled (a decision replayed later is meaningless)")
		}
	})
	t.Run("daemon releases", func(t *testing.T) {
		r := newRig(t, true)
		r.h.session = func() ipc.PermissionSession { return session{hold: 30, out: nil, wait: 10 * time.Millisecond} }
		code, _ := r.run("PermissionRequest", `{"tool_name":"Bash"}`, nil)
		if code != 0 || r.stdout.Len() != 0 {
			t.Fatalf("%d %q", code, r.stdout)
		}
	})
	t.Run("daemon does not hold", func(t *testing.T) {
		r := newRig(t, true) // handler returns an error => immediate empty response
		_, d := r.run("PermissionRequest", `{"tool_name":"Bash"}`, nil)
		if r.stdout.Len() != 0 || d > time.Second {
			t.Fatalf("%q %v", r.stdout, d)
		}
	})
	t.Run("daemon killed mid-hold", func(t *testing.T) {
		dir := shortDir(t)
		ln, err := net.Listen("unix", filepath.Join(dir, "vector.sock"))
		if err != nil {
			t.Fatal(err)
		}
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = ipc.WriteReply(c, ipc.PermissionAck(30))
			time.Sleep(30 * time.Millisecond)
			_ = c.Close() // kill -9 equivalent: connection drops with no response
		}()
		var out, errb bytes.Buffer
		code := hookshim.Run(hookshim.Options{Event: "PermissionRequest", Stdin: strings.NewReader(`{"tool_name":"Bash"}`), Stdout: &out, Stderr: &errb, Env: func(k string) string {
			return map[string]string{"VECTOR_HOME": dir}[k]
		}})
		if code != 0 || out.Len() != 0 || errb.Len() != 0 {
			t.Fatalf("%d %q %q", code, out.String(), errb.String())
		}
	})
	t.Run("daemon sends an invalid decision", func(t *testing.T) {
		dir := shortDir(t)
		ln, _ := net.Listen("unix", filepath.Join(dir, "vector.sock"))
		defer ln.Close()
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			_ = ipc.WriteReply(c, ipc.Reply{V: 1, Type: "permission_response", Output: json.RawMessage(
				`{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"userSettings","rules":[]}]}}}`)})
		}()
		var out bytes.Buffer
		code := hookshim.Run(hookshim.Options{Event: "PermissionRequest", Stdin: strings.NewReader(`{}`), Stdout: &out, Env: func(k string) string { return map[string]string{"VECTOR_HOME": dir}[k] }})
		if code != 0 || out.Len() != 0 {
			t.Fatalf("shim printed an invalid decision: %d %q", code, out.String())
		}
	})
}

func TestShimWaitIsBoundedByTheServerHoldAndTheHardCap(t *testing.T) {
	// A daemon that acks hold=0 then goes silent: the shim must give up after hold + slop, not the hard cap.
	dir := shortDir(t)
	ln, _ := net.Listen("unix", filepath.Join(dir, "vector.sock"))
	defer ln.Close()
	silent := func(ack bool) {
		go func() {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			defer c.Close()
			if ack {
				_ = ipc.WriteReply(c, ipc.PermissionAck(0))
			}
			time.Sleep(3 * time.Second)
		}()
	}
	env := func(k string) string { return map[string]string{"VECTOR_HOME": dir}[k] }
	silent(true)
	var out bytes.Buffer
	start := time.Now()
	hookshim.Run(hookshim.Options{Event: "PermissionRequest", Stdin: strings.NewReader(`{}`), Stdout: &out, Env: env, PermissionSlop: 150 * time.Millisecond, HardCap: 10 * time.Second})
	if d := time.Since(start); d > 1500*time.Millisecond || out.Len() != 0 {
		t.Fatalf("waited %v beyond hold+slop", d)
	}
	silent(false) // no ack at all: only the hard cap applies
	start = time.Now()
	hookshim.Run(hookshim.Options{Event: "PermissionRequest", Stdin: strings.NewReader(`{}`), Stdout: &out, Env: env, HardCap: 300 * time.Millisecond})
	if d := time.Since(start); d < 250*time.Millisecond || d > 2*time.Second {
		t.Fatalf("hard cap not honoured: %v", d)
	}
}

func TestHookEventsNeverWaitOnASlowDaemon(t *testing.T) {
	dir := shortDir(t)
	ln, _ := net.Listen("unix", filepath.Join(dir, "vector.sock"))
	defer ln.Close()
	go func() { // accepts and never reads
		c, err := ln.Accept()
		if err == nil {
			time.Sleep(2 * time.Second)
			_ = c.Close()
		}
	}()
	var out bytes.Buffer
	start := time.Now()
	code := hookshim.Run(hookshim.Options{Event: "PostToolUse", Stdin: strings.NewReader(`{"session_id":"s"}`), Stdout: &out, Env: func(k string) string { return map[string]string{"VECTOR_HOME": dir}[k] }})
	if code != 0 || time.Since(start) > 500*time.Millisecond {
		t.Fatalf("code=%d after %v", code, time.Since(start))
	}
}

func TestOversizeInputIsTruncatedToOneValidFrame(t *testing.T) {
	r := newRig(t, true)
	big := `{"session_id":"s1","hook_event_name":"PreToolUse","tool_name":"Write","tool_input":{"file_path":"/a/b.txt","content":"` + strings.Repeat("A", 3<<20) + `"}}`
	code, _ := r.run("PreToolUse", big, nil)
	if code != 0 {
		t.Fatal(code)
	}
	f := waitFrames(t, r.h, 1)[0]
	if f.Truncated == nil || !*f.Truncated {
		t.Fatal("truncated flag not set")
	}
	var m map[string]any
	if err := json.Unmarshal(f.Raw, &m); err != nil {
		t.Fatalf("truncated payload must stay valid JSON: %v", err)
	}
	if m["session_id"] != "s1" || m["tool_name"] != "Write" {
		t.Fatalf("identity fields lost: %v", m)
	}
	if line, _ := ipc.Marshal(f); len(line) > ipc.MaxFrameBytes {
		t.Fatalf("frame %d bytes", len(line))
	}
	ti := m["tool_input"].(map[string]any)
	if ti["file_path"] != "/a/b.txt" || !strings.Contains(ti["content"].(string), "truncated") {
		t.Fatalf("tool_input %v", ti)
	}
}

func TestGarbageStdinStillProducesAFrameWithoutLeakingContent(t *testing.T) {
	r := newRig(t, true)
	for _, in := range []string{"", "not json at all", "[1,2,3]", "\x00\xff\xfe", `{"unterminated":`} {
		if code, _ := r.run("Notification", in, nil); code != 0 {
			t.Fatalf("code=%d for %q", code, in)
		}
	}
	fs := waitFrames(t, r.h, 5)
	for i, f := range fs {
		if !strings.HasPrefix(string(f.Raw), `{"_invalid_stdin_bytes":`) {
			t.Errorf("%d: raw=%s", i, f.Raw)
		}
		if strings.Contains(string(f.Raw), "json") || strings.Contains(string(f.Raw), "unterminated") {
			t.Errorf("input content leaked into the frame: %s", f.Raw)
		}
	}
}

func TestRunNeverExitsNonZeroOrPanics(t *testing.T) {
	r := newRig(t, false)
	if code, _ := r.run("Stop", `{}`, func(o *hookshim.Options) {
		o.Dial = func(string, string, time.Duration) (net.Conn, error) { panic("boom") }
	}); code != 0 {
		t.Fatalf("panic leaked: %d", code)
	}
	if code, _ := r.run("Stop", `{}`, func(o *hookshim.Options) { o.Stdin = errReader{} }); code != 0 {
		t.Fatalf("stdin error: %d", code)
	}
	if code, _ := r.run("Stop", `{}`, func(o *hookshim.Options) { o.Stdout = errWriter{} }); code != 0 {
		t.Fatalf("stdout error: %d", code)
	}
	r.env["VECTOR_SOCKET"] = "/tmp/" + strings.Repeat("x", 120)
	if code, _ := r.run("Stop", `{}`, nil); code != 0 {
		t.Fatalf("bad socket path: %d", code)
	}
	if code, _ := r.run("../../etc/passwd\n", `{}`, nil); code != 0 {
		t.Fatalf("hostile event name: %d", code)
	}
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("pipe closed") }

type errWriter struct{}

func (errWriter) Write([]byte) (int, error) { return 0, io.ErrClosedPipe }

func TestHostileEventNamesAreNormalised(t *testing.T) {
	r := newRig(t, true)
	r.run("Pre/../Tool\nUse", `{}`, nil)
	r.run(strings.Repeat("A", 200), `{}`, nil)
	for _, f := range waitFrames(t, r.h, 2) {
		if *f.Event != "Unknown" {
			t.Fatalf("event %q", *f.Event)
		}
	}
}
