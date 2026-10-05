package ingest_test

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/hookshim"
	"github.com/samiol29/vector/internal/ipc"
	"github.com/samiol29/vector/internal/store"
)

type chainHandler struct{ *ingestPipeline }

// ingestPipeline adapts the Pipeline to ipc.Handler for the test: permission requests are not held.
type ingestPipeline struct {
	hook func(context.Context, ipc.Frame, ipc.Meta)
}

func (h chainHandler) Hook(c context.Context, f ipc.Frame, m ipc.Meta) { h.hook(c, f, m) }
func (chainHandler) BeginPermission(context.Context, ipc.Frame, ipc.Meta, ipc.PeerCred) (ipc.PermissionSession, error) {
	return nil, context.Canceled // "not held": the shim prints nothing, the native prompt takes over
}

// Real Claude Code 2.1.289 payloads (test/fixtures/hooks) travel the whole chain: real shim → Unix socket →
// ingest pipeline → adapter → session manager → SQLite.
func TestRealHookPayloadsTravelTheWholeChain(t *testing.T) {
	e := newEnv(t, nil)
	dir, _ := os.MkdirTemp("/tmp", "ch")
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	srv, err := ipc.Listen(filepath.Join(dir, "vector.sock"), ipc.ServerOptions{})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx, chainHandler{&ingestPipeline{hook: e.pipe.Hook}}) }()
	defer srv.Close()

	files, _ := filepath.Glob("../../test/fixtures/hooks/*.*.json")
	sent := 0
	for _, f := range files {
		if filepath.Base(f) == "MANIFEST.json" {
			continue
		}
		raw, _ := os.ReadFile(f)
		hook := strings.SplitN(filepath.Base(f), ".", 2)[0]
		var out strings.Builder
		code := hookshim.Run(hookshim.Options{Event: hook, Stdin: strings.NewReader(string(raw)), Stdout: &out,
			Env: func(k string) string { return map[string]string{"VECTOR_HOME": dir}[k] }})
		if code != 0 {
			t.Fatalf("%s: exit %d", f, code)
		}
		if hook == "PermissionRequest" && out.Len() != 0 {
			t.Fatalf("a request that is not held must produce no output, got %q", out.String())
		}
		if hook != "PermissionRequest" {
			sent++
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		processed, _, _ := e.pipe.Stats()
		if int(processed) >= sent || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if processed, dropped, failed := e.pipe.Stats(); int(processed) != sent || dropped != 0 || failed != 0 {
		t.Fatalf("processed %d/%d dropped=%d failed=%d", processed, sent, dropped, failed)
	}
	if n := count(t, e.st, `SELECT count(*) FROM events WHERE type='hook.parse_error' OR type='claude.unknown_event'`); n != 0 {
		t.Fatalf("real payloads produced %d parse/unknown events", n)
	}
	if n := count(t, e.st, `SELECT count(*) FROM events WHERE unknown_fields IS NOT NULL`); n != 0 {
		t.Fatalf("real payloads produced %d events with unknown fields: the adapter's schema is out of date", n)
	}
	for typ, want := range map[string]int{
		contract.EventTypeSessionStarted: 2, contract.EventTypeSessionEnded: 2, contract.EventTypeToolStarted: 1, contract.EventTypeToolSucceeded: 1,
		contract.EventTypeToolFailed: 1, contract.EventTypeContextCompacted: 1, contract.EventTypeContextCompacting: 1, contract.EventTypeCwdChanged: 1,
		contract.EventTypeSubagentStarted: 1, contract.EventTypeSubagentCompleted: 1, contract.EventTypeAttentionNeeded: 2, contract.EventTypeTurnCompleted: 1,
		contract.EventTypePromptSubmitted: 1,
	} {
		if got := count(t, e.st, `SELECT count(*) FROM events WHERE type=?`, typ); got != want {
			t.Errorf("%s: %d events, want %d", typ, got, want)
		}
	}
	if n := count(t, e.st, `SELECT count(*) FROM raw_hook_events WHERE parse_status='dropped'`); n != 1 {
		t.Fatalf("the internal SubagentStop must be the one dropped frame, got %d", n)
	}
	// the fixtures' placeholder session ids are distinct: every session is bound to this test process's ppid
	s, err := store.Sessions.List(ctx, e.st.Read(), store.SessionFilter{})
	if err != nil || len(s) == 0 {
		t.Fatalf("%v %d", err, len(s))
	}
	for _, sess := range s {
		if sess.PID == nil || sess.PIDStartUS == nil || *sess.PIDStartUS <= 0 {
			t.Fatalf("session %s lacks a kinfo_proc-backed process binding: %+v", sess.ClaudeSessionID, sess)
		}
	}
}
