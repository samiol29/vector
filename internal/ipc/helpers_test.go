package ipc_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/ipc"
)

// shortDir returns a short temp directory: t.TempDir() paths can exceed the 100-byte socket limit.
func shortDir(t testing.TB) string {
	t.Helper()
	d, err := os.MkdirTemp("/tmp", "vt")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

type recorder struct {
	mu      sync.Mutex
	hooks   []ipc.Frame
	metas   []ipc.Meta
	perms   chan *fakePerm
	begin   func(ctx context.Context, f ipc.Frame, m ipc.Meta, peer ipc.PeerCred) (ipc.PermissionSession, error)
	peers   []ipc.PeerCred
	hookSig chan struct{}
}

func newRecorder() *recorder {
	return &recorder{perms: make(chan *fakePerm, 16), hookSig: make(chan struct{}, 4096)}
}

func (r *recorder) Hook(_ context.Context, f ipc.Frame, m ipc.Meta) {
	r.mu.Lock()
	r.hooks = append(r.hooks, f)
	r.metas = append(r.metas, m)
	r.mu.Unlock()
	r.hookSig <- struct{}{}
}

func (r *recorder) BeginPermission(ctx context.Context, f ipc.Frame, m ipc.Meta, peer ipc.PeerCred) (ipc.PermissionSession, error) {
	r.mu.Lock()
	r.peers = append(r.peers, peer)
	r.mu.Unlock()
	if r.begin != nil {
		return r.begin(ctx, f, m, peer)
	}
	p := &fakePerm{hold: 2, out: make(chan json.RawMessage, 1), ctxDone: make(chan struct{})}
	r.perms <- p
	return p, nil
}

func (r *recorder) hookCount() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.hooks) }

type fakePerm struct {
	hold    int
	out     chan json.RawMessage
	ctxDone chan struct{}
}

func (p *fakePerm) HoldSeconds() int { return p.hold }
func (p *fakePerm) Wait(ctx context.Context) json.RawMessage {
	select {
	case o := <-p.out:
		return o
	case <-ctx.Done():
		close(p.ctxDone)
		return nil
	}
}

type testServer struct {
	*ipc.Server
	rec    *recorder
	path   string
	cancel context.CancelFunc
	done   chan struct{}
}

func startServer(t testing.TB, opts ipc.ServerOptions) *testServer {
	t.Helper()
	path := filepath.Join(shortDir(t), "vector.sock")
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelError}))
	}
	srv, err := ipc.Listen(path, opts)
	if err != nil {
		t.Fatal(err)
	}
	ts := &testServer{Server: srv, rec: newRecorder(), path: path, done: make(chan struct{})}
	ctx, cancel := context.WithCancel(context.Background())
	ts.cancel = cancel
	go func() { _ = srv.Serve(ctx, ts.rec); close(ts.done) }()
	t.Cleanup(func() { cancel(); <-ts.done })
	return ts
}

func dial(t testing.TB, path string) *net.UnixConn {
	t.Helper()
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c.(*net.UnixConn)
}

func waitFor(t testing.TB, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
