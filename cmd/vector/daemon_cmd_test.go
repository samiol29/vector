package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/hookshim"
	"github.com/samiol29/vector/internal/runlock"
)

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// startDaemonCmd runs `vector daemon` in this process until the returned stop function is called.
func (r *rig) startDaemonCmd() (stop func() int) {
	r.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan int, 1)
	var errb bytes.Buffer
	app2 := *r.app
	app2.sigCtx = func() (context.Context, context.CancelFunc) { return ctx, cancel }
	app2.err = &errb
	go func() { done <- app2.cmdDaemon(nil) }()
	waitFor(r.t, "the daemon to be listening", func() bool {
		return runlock.Read(r.data).Running && dialOK("unix", filepath.Join(r.data, "vector.sock")) && dialOK("tcp", fmt.Sprintf("127.0.0.1:%d", r.port))
	})
	return func() int {
		cancel()
		select {
		case c := <-done:
			return c
		case <-time.After(30 * time.Second):
			r.t.Fatal("the daemon did not stop")
			return -1
		}
	}
}

func TestDaemonCommandRefusesMissingOrInvalidConfiguration(t *testing.T) {
	r := newRig(t)
	code, _, errs := r.do((*app).cmdDaemon)
	if code != exitUsage || !strings.Contains(errs, "no configuration at") || !strings.Contains(errs, "vector install") {
		t.Fatalf("%d %s", code, errs)
	}
	if _, err := os.Stat(r.data); err == nil {
		t.Fatal("a daemon that could not read its config created a data directory")
	}
	_ = os.MkdirAll(r.data, 0o700)
	for name, content := range map[string]string{
		"not toml": "owner_login = ", "unknown key": "owner_login = \"a@b.c\"\nbackdoor = true\n", "public": "owner_login = \"a@b.c\"\nlisten = \"0.0.0.0:7317\"\n",
	} {
		_ = os.WriteFile(filepath.Join(r.data, "config.toml"), []byte(content), 0o600)
		code, _, errs := r.do((*app).cmdDaemon)
		if code != exitUsage || !strings.Contains(errs, "config") {
			t.Errorf("%s: %d %s", name, code, errs)
		}
		if _, err := os.Stat(filepath.Join(r.data, "vector.db")); err == nil {
			t.Errorf("%s: a database was created for an invalid configuration", name)
		}
	}
	if code, _, _ := r.do((*app).cmdDaemon, "extra"); code != exitUsage {
		t.Fatal("stray argument")
	}
	// an explicit VECTOR_CONFIG that does not exist is an error, never a silent fall back to the default file
	r.writeConfig("")
	base := r.sys.env
	r.app.env = func(k string) string {
		if k == "VECTOR_CONFIG" {
			return filepath.Join(r.data, "other.toml")
		}
		return base(k)
	}
	if code, _, errs := r.do((*app).cmdDaemon); code != exitUsage || !strings.Contains(errs, "other.toml") {
		t.Fatalf("%d %s", code, errs)
	}
}

func TestDaemonCommandRunsOnceAndStopsCleanly(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	stop := r.startDaemonCmd()

	// a second daemon on the same data directory is refused with its own exit code and does not disturb the first
	code, _, errs := r.do((*app).cmdDaemon)
	if code != exitNoDaemon || !strings.Contains(errs, "another daemon is running") {
		t.Fatalf("second daemon: %d %s", code, errs)
	}
	if !runlock.Read(r.data).Running || !dialOK("unix", filepath.Join(r.data, "vector.sock")) {
		t.Fatal("the first daemon was disturbed")
	}
	if c := stop(); c != exitOK {
		t.Fatalf("graceful stop exit code = %d", c)
	}
	if runlock.Read(r.data).Running {
		t.Fatal("lock held after stop")
	}
	if dialOK("unix", filepath.Join(r.data, "vector.sock")) || dialOK("tcp", fmt.Sprintf("127.0.0.1:%d", r.port)) {
		t.Fatal("still listening after stop")
	}
	// and it can start again
	stop = r.startDaemonCmd()
	if c := stop(); c != exitOK {
		t.Fatalf("restart stop = %d", c)
	}
}

func TestDaemonCommandHandlesStaleRuntimeState(t *testing.T) {
	r := newRig(t)
	r.writeConfig("")
	sock := filepath.Join(r.data, "vector.sock")
	// a stale socket (nobody listening) and a stale lock file naming a dead pid
	l, err := (&net.ListenConfig{}).Listen(context.Background(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	l.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = l.Close()
	if _, err := os.Lstat(sock); err != nil {
		t.Fatal("setup: no stale socket")
	}
	_ = os.WriteFile(filepath.Join(r.data, "vector.lock"), []byte("999999\n"), 0o600)
	stop := r.startDaemonCmd()
	if !dialOK("unix", sock) {
		t.Fatal("stale socket not replaced")
	}
	if c := stop(); c != exitOK {
		t.Fatal(c)
	}

	// something that is not a socket at the socket path is never deleted
	_ = os.Remove(sock)
	_ = os.WriteFile(sock, []byte("precious"), 0o600)
	code, _, errs := r.do((*app).cmdDaemon)
	if code != exitFail || !strings.Contains(errs, "not a socket") {
		t.Fatalf("%d %s", code, errs)
	}
	if b, _ := os.ReadFile(sock); string(b) != "precious" {
		t.Fatal("a regular file at the socket path was removed")
	}
	if runlock.Read(r.data).Running {
		t.Fatal("a daemon that failed to start holds the lock")
	}
}

// ---------------------------------------------------------------- the real binary

func TestBinaryDaemonLifecycle(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and runs the real binary")
	}
	bin := buildBinary(t)
	home := shortHome(t)
	userHome := filepath.Join(home, "user")
	_ = os.MkdirAll(userHome, 0o755)
	data := filepath.Join(home, "data")
	_ = os.MkdirAll(data, 0o700)
	port := freePort(t)
	_ = os.WriteFile(filepath.Join(data, "config.toml"), []byte(fmt.Sprintf("owner_login = \"me@example.com\"\nlisten = \"127.0.0.1:%d\"\n", port)), 0o600)
	env := append(os.Environ(), "VECTOR_HOME="+data, "HOME="+userHome)
	cmdOf := func(args ...string) *exec.Cmd {
		c := exec.CommandContext(t.Context(), bin, args...)
		c.Env = env
		return c
	}
	exit := func(err error) int {
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return ee.ExitCode()
		}
		if err != nil {
			t.Fatal(err)
		}
		return 0
	}

	// no configuration: exit 2
	empty := shortHome(t)
	c := cmdOf("daemon")
	c.Env = append(os.Environ(), "VECTOR_HOME="+empty, "HOME="+userHome)
	var eb bytes.Buffer
	c.Stderr = &eb
	if code := exit(c.Run()); code != exitUsage || !strings.Contains(eb.String(), "no configuration") {
		t.Fatalf("no config: %d %s", code, eb.String())
	}

	// start
	d := cmdOf("daemon")
	var derr bytes.Buffer
	d.Stderr = &derr
	if err := d.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan error, 1)
	go func() { exited <- d.Wait() }()
	t.Cleanup(func() { _ = d.Process.Kill() })
	waitFor(t, "the real daemon", func() bool {
		return dialOK("unix", filepath.Join(data, "vector.sock")) && dialOK("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	})

	// a real hook shim reaches it over the socket
	h := cmdOf("hook", "SessionStart")
	h.Stdin = strings.NewReader(`{"session_id":"s1","hook_event_name":"SessionStart","cwd":"/tmp","source":"startup"}`)
	if err := h.Run(); err != nil {
		t.Fatalf("hook: %v", err)
	}
	_ = hookshim.Options{}

	// a second daemon: exit 3
	c = cmdOf("daemon")
	eb.Reset()
	c.Stderr = &eb
	if code := exit(c.Run()); code != exitNoDaemon || !strings.Contains(eb.String(), "another daemon is running") {
		t.Fatalf("second daemon: %d %s", code, eb.String())
	}

	// status sees it; machine-readable
	c = cmdOf("status", "--json")
	var sb bytes.Buffer
	c.Stdout = &sb
	if code := exit(c.Run()); code != 0 {
		t.Fatalf("status exit %d\n%s", code, sb.String())
	}
	var doc statusDoc
	if err := json.Unmarshal(sb.Bytes(), &doc); err != nil || !doc.Daemon.Running || doc.Daemon.API != "listening" || !doc.Config.Valid {
		t.Fatalf("%v %+v", err, doc)
	}

	// checks reload over a real SIGHUP; then an invalid file is refused and the daemon is still fine
	c = cmdOf("checks", "reload")
	sb.Reset()
	c.Stdout = &sb
	if code := exit(c.Run()); code != 0 || !strings.Contains(sb.String(), "Reloaded") {
		t.Fatalf("reload exit %d\n%s", code, sb.String())
	}
	_ = os.WriteFile(filepath.Join(data, "config.toml"), []byte("owner_login = \n"), 0o600)
	c = cmdOf("checks", "reload")
	if code := exit(c.Run()); code != exitUsage {
		t.Fatalf("invalid reload exit %d", code)
	}
	// the daemon itself, sent SIGHUP with an invalid file, keeps running on the old configuration
	_ = d.Process.Signal(syscall.SIGHUP)
	waitFor(t, "the failed reload to be audited", func() bool {
		c := cmdOf("audit", "export")
		var b bytes.Buffer
		c.Stdout = &b
		_ = c.Run()
		return strings.Contains(b.String(), `"result":"error"`)
	})
	if !dialOK("tcp", fmt.Sprintf("127.0.0.1:%d", port)) {
		t.Fatal("the daemon stopped answering after a rejected reload")
	}

	// graceful stop on SIGTERM, exit 0
	_ = d.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-exited:
		if code := exit(err); code != 0 {
			t.Fatalf("SIGTERM exit = %d\n%s", code, derr.String())
		}
	case <-time.After(30 * time.Second):
		t.Fatal("no exit on SIGTERM")
	}
	if runlock.Read(data).Running {
		t.Fatal("lock held after the process exited")
	}
	if !strings.Contains(derr.String(), "ready") {
		t.Fatalf("no readiness log:\n%s", derr.String())
	}
	mustNotContain(t, "daemon log", derr.String(), "PRIVATE", "token")
}
