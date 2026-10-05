package ipc_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/ipc"
)

func hook(event string, i int) ipc.Frame {
	f := hookFrame(event, fmt.Sprintf(`{"i":%d}`, i))
	return f
}

func TestSocketAndDirectoryArePrivate(t *testing.T) {
	dir := filepath.Join(shortDir(t), "run")
	if err := os.MkdirAll(dir, 0o755); err != nil { // pre-existing, too permissive
		t.Fatal(err)
	}
	srv, err := ipc.Listen(filepath.Join(dir, "v.sock"), ipc.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	ds, _ := os.Stat(dir)
	ss, _ := os.Stat(srv.Path())
	if ds.Mode().Perm() != 0o700 || ss.Mode().Perm() != 0o600 || ss.Mode()&os.ModeSocket == 0 {
		t.Fatalf("dir=%v socket=%v", ds.Mode(), ss.Mode())
	}
}

func TestListenRefusesLongPathNonSocketFileAndSecondDaemon(t *testing.T) {
	d := shortDir(t)
	if _, err := ipc.Listen(filepath.Join(d, strings.Repeat("x", 95)+".sock"), ipc.ServerOptions{}); err == nil || !strings.Contains(err.Error(), "100 bytes") {
		t.Fatalf("long path: %v", err)
	}
	file := filepath.Join(d, "notasocket")
	_ = os.WriteFile(file, []byte("x"), 0o600)
	if _, err := ipc.Listen(file, ipc.ServerOptions{}); err == nil {
		t.Fatal("replaced a regular file")
	}
	if b, _ := os.ReadFile(file); string(b) != "x" {
		t.Fatal("regular file was damaged")
	}
	first, err := ipc.Listen(filepath.Join(d, "v.sock"), ipc.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = first.Serve(t.Context(), newRecorder()) }()
	if _, err := ipc.Listen(filepath.Join(d, "v.sock"), ipc.ServerOptions{}); !errors.Is(err, ipc.ErrAlreadyRunning) {
		t.Fatalf("second daemon: %v", err)
	}
	first.Close()
}

func TestStaleSocketFromACrashedDaemonIsReplaced(t *testing.T) {
	path := filepath.Join(shortDir(t), "v.sock")
	ln, err := net.Listen("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false) // simulate kill -9: the file stays, nobody listens
	_ = ln.Close()
	if _, err := os.Stat(path); err != nil {
		t.Fatal("stale socket file missing")
	}
	srv, err := ipc.Listen(path, ipc.ServerOptions{})
	if err != nil {
		t.Fatalf("stale socket not replaced: %v", err)
	}
	srv.Close()
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatal("Close must remove the socket file")
	}
}

func TestHookFramesArriveInOrderPerConnectionAndFromManyConnections(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{})
	c := dial(t, ts.path)
	for i := 0; i < 100; i++ {
		if err := ipc.WriteFrame(c, hook("PostToolUse", i)); err != nil {
			t.Fatal(err)
		}
	}
	waitFor(t, "100 frames", func() bool { return ts.rec.hookCount() == 100 })
	for i, f := range ts.rec.hooks {
		if string(f.Raw) != fmt.Sprintf(`{"i":%d}`, i) {
			t.Fatalf("frame %d out of order: %s", i, f.Raw)
		}
	}
	var wg sync.WaitGroup
	for g := 0; g < 40; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cc := dial(t, ts.path)
			for i := 0; i < 20; i++ {
				_ = ipc.WriteFrame(cc, hook("Stop", i))
			}
		}()
	}
	wg.Wait()
	waitFor(t, "800 more", func() bool { return ts.rec.hookCount() == 900 })
	m := ts.rec.metas[0]
	if m.PPID != 4242 || m.BridgeSessionID != "session_01Ug" || m.ReceivedAt.IsZero() {
		t.Fatalf("meta %+v", m)
	}
}

func TestPingPong(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{Version: "9.9.9"})
	c := dial(t, ts.path)
	if err := ipc.WriteFrame(c, ipc.Frame{V: 1, Type: contract.IPCFrameTypePing}); err != nil {
		t.Fatal(err)
	}
	rp, err := ipc.NewReader(c).ReadReply()
	if err != nil || rp.Type != contract.IPCReplyTypePong || *rp.DaemonVersion != "9.9.9" {
		t.Fatalf("%+v %v", rp, err)
	}
}

func expectClosed(t *testing.T, c net.Conn) {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := io.Copy(io.Discard, c) // drain anything already sent (e.g. an ack), then expect EOF
	if err != nil && !strings.Contains(fmt.Sprint(err), "reset") {
		t.Fatalf("connection not closed: %v", err)
	}
}

func TestBadFramesCloseTheConnectionAndNeverReachTheHandler(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{})
	for name, payload := range map[string]string{
		"unknown version": `{"v":2,"type":"hook","event":"Stop","raw":{}}` + "\n",
		"garbage":         "not json\n",
		"missing raw":     `{"v":1,"type":"hook","event":"Stop"}` + "\n",
		"oversize":        `{"v":1,"type":"hook","event":"Stop","raw":{"x":"` + strings.Repeat("a", ipc.MaxFrameBytes) + `"}}` + "\n",
	} {
		c := dial(t, ts.path)
		_, _ = c.Write([]byte(payload))
		expectClosed(t, c)
		_ = name
	}
	if ts.rec.hookCount() != 0 {
		t.Fatal("a bad frame reached the handler")
	}
}

func TestSlowClientIsDropped(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{ReadTimeout: 150 * time.Millisecond})
	c := dial(t, ts.path)
	_, _ = c.Write([]byte(`{"v":1,"type":"hook","ev`)) // never finishes the line
	start := time.Now()
	expectClosed(t, c)
	if time.Since(start) > 2*time.Second {
		t.Fatal("slow client held a connection too long")
	}
}

func TestPeerCredentialsAreChecked(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{})
	c := dial(t, ts.path)
	_ = ipc.WriteFrame(c, hook("Stop", 1))
	waitFor(t, "frame", func() bool { return ts.rec.hookCount() == 1 })
	pc, err := ipc.PeerOf(c)
	if err != nil || pc.UID != uint32(os.Getuid()) {
		t.Fatalf("PeerOf: %+v %v", pc, err)
	}
	// A server that disallows our UID (stand-in for "another user") drops the connection untouched.
	other := startServer(t, ipc.ServerOptions{AllowUID: func(uid uint32) bool { return uid != uint32(os.Getuid()) }})
	c2 := dial(t, other.path)
	_ = ipc.WriteFrame(c2, hook("Stop", 2))
	expectClosed(t, c2)
	if other.rec.hookCount() != 0 {
		t.Fatal("frame from a disallowed UID reached the handler")
	}
}

func readReplies(t *testing.T, c net.Conn, n int) []ipc.Reply {
	t.Helper()
	_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
	r := ipc.NewReader(c)
	var out []ipc.Reply
	for i := 0; i < n; i++ {
		rp, err := r.ReadReply()
		if err != nil {
			t.Fatalf("reply %d: %v", i, err)
		}
		out = append(out, rp)
	}
	return out
}

func permFrame() ipc.Frame {
	f := hookFrame("PermissionRequest", `{"tool_name":"Bash"}`)
	f.Type = contract.IPCFrameTypePermissionRequest
	return f
}

const allowOut = `{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}`

func TestPermissionRequestAckThenResponse(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{})
	c := dial(t, ts.path)
	if err := ipc.WriteFrame(c, permFrame()); err != nil {
		t.Fatal(err)
	}
	p := <-ts.rec.perms
	acks := readReplies(t, c, 1)
	if acks[0].Type != contract.IPCReplyTypePermissionAck || *acks[0].HoldSeconds != 2 {
		t.Fatalf("ack %+v", acks[0])
	}
	p.out <- json.RawMessage(allowOut)
	resp := readReplies(t, c, 1)[0]
	if resp.Type != contract.IPCReplyTypePermissionResponse || string(resp.Output) != allowOut {
		t.Fatalf("response %+v", resp)
	}
	if len(ts.rec.peers) != 1 || ts.rec.peers[0].UID != uint32(os.Getuid()) {
		t.Fatalf("peers %+v", ts.rec.peers)
	}
}

func TestPermissionNotHeldAnswersImmediatelyWithNoDecision(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{})
	ts.rec.begin = func(context.Context, ipc.Frame, ipc.Meta, ipc.PeerCred) (ipc.PermissionSession, error) {
		return nil, fmt.Errorf("presence active")
	}
	c := dial(t, ts.path)
	_ = ipc.WriteFrame(c, permFrame())
	resp := readReplies(t, c, 1)[0]
	if resp.Type != contract.IPCReplyTypePermissionResponse || resp.Output != nil {
		t.Fatalf("%+v", resp)
	}
}

func TestShimDisappearingCancelsTheHeldRequest(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{})
	c := dial(t, ts.path)
	_ = ipc.WriteFrame(c, permFrame())
	p := <-ts.rec.perms
	_ = readReplies(t, c, 1) // ack
	_ = c.Close()            // Claude Code killed the shim (native Deny, §7.2 e)
	select {
	case <-p.ctxDone:
	case <-time.After(3 * time.Second):
		t.Fatal("arbiter was not told the shim went away")
	}
}

func TestServerNeverSendsAnInvalidDecision(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{})
	for _, bad := range []string{
		`{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"type":"addRules","behavior":"allow","destination":"localSettings","rules":[]}]}}}`,
		`{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"type":"setMode","mode":"bypassPermissions","destination":"session"}]}}}`,
		`{"decision":"allow"}`,
	} {
		c := dial(t, ts.path)
		_ = ipc.WriteFrame(c, permFrame())
		p := <-ts.rec.perms
		_ = readReplies(t, c, 1)
		p.out <- json.RawMessage(bad)
		resp := readReplies(t, c, 1)[0]
		if resp.Output != nil {
			t.Fatalf("server forwarded an invalid output: %s", resp.Output)
		}
	}
}

func TestConnectionLimitAndShutdown(t *testing.T) {
	ts := startServer(t, ipc.ServerOptions{MaxConns: 2})
	var conns []net.Conn
	for i := 0; i < 2; i++ {
		c := dial(t, ts.path)
		_ = ipc.WriteFrame(c, permFrame()) // each holds a connection open
		conns = append(conns, c)
	}
	waitFor(t, "2 held", func() bool { return len(ts.rec.perms) == 2 })
	extra := dial(t, ts.path)
	_ = ipc.WriteFrame(extra, hook("Stop", 1))
	expectClosed(t, extra)
	ts.cancel()
	select {
	case <-ts.done:
	case <-time.After(3 * time.Second):
		t.Fatal("Serve did not return after cancel")
	}
	for _, c := range conns {
		expectClosed(t, c)
	}
	if _, err := os.Stat(ts.path); !os.IsNotExist(err) {
		t.Fatal("socket file left behind")
	}
}
