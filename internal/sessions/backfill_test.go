package sessions_test

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/sessions"
	"github.com/samiol29/vector/internal/store"
)

var encRe = regexp.MustCompile(`[^A-Za-z0-9]`)

func encode(p string) string { return encRe.ReplaceAllString(p, "-") }

func mkdirs(t *testing.T, paths ...string) {
	t.Helper()
	for _, p := range paths {
		if err := os.MkdirAll(p, 0o755); err != nil {
			t.Fatal(err)
		}
	}
}

func listDirs(path string) ([]string, error) {
	es, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, e := range es {
		if e.IsDir() {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

func TestDecodeProjectDirIsOnlyReturnedWhenUnambiguous(t *testing.T) {
	root, _ := filepath.EvalSymlinks(t.TempDir())
	// dashes in real directory names make the encoding ambiguous in general
	unique := filepath.Join(root, "dev", "my-app", "src")
	mkdirs(t, unique)
	if got, ok := sessions.DecodeProjectDir(encode(unique), listDirs); !ok || got != unique {
		t.Fatalf("unique path: %q %v", got, ok)
	}
	// "a-b" (one directory) and "a/b" (two) encode identically: ambiguous => no cwd
	mkdirs(t, filepath.Join(root, "amb", "a-b"), filepath.Join(root, "amb", "a", "b"))
	if got, ok := sessions.DecodeProjectDir(encode(filepath.Join(root, "amb", "a-b")), listDirs); ok {
		t.Fatalf("ambiguous name decoded to %q", got)
	}
	// the directory no longer exists
	if got, ok := sessions.DecodeProjectDir(encode(filepath.Join(root, "gone", "x")), listDirs); ok {
		t.Fatalf("missing path decoded to %q", got)
	}
	// dots and underscores encode to dashes too
	dotted := filepath.Join(root, "dev", "my.app_v2")
	mkdirs(t, dotted)
	if got, ok := sessions.DecodeProjectDir(encode(dotted), listDirs); !ok || got != dotted {
		t.Fatalf("dotted: %q %v", got, ok)
	}
	for _, bad := range []string{"", "no-leading-dash", "-", "--"} {
		if _, ok := sessions.DecodeProjectDir(bad, listDirs); ok {
			t.Errorf("%q decoded", bad)
		}
	}
}

func TestBackfillDiscoversRecentUnknownTranscriptsWithoutReadingThem(t *testing.T) {
	r := newRig(t)
	root, _ := filepath.EvalSymlinks(t.TempDir())
	proj := filepath.Join(root, "work", "proj")
	other := filepath.Join(root, "work", "a-b")
	mkdirs(t, proj, other, filepath.Join(root, "work", "a", "b"))
	claude := filepath.Join(root, "claude-projects")
	pd := filepath.Join(claude, encode(proj))
	ad := filepath.Join(claude, encode(other)) // ambiguous
	mkdirs(t, pd, ad)
	now := time.Date(2026, 10, 5, 12, 0, 0, 0, time.UTC)
	write := func(dir, name string, age time.Duration, content string, mode os.FileMode) {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), mode); err != nil {
			t.Fatal(err)
		}
		mt := now.Add(-age)
		_ = os.Chtimes(p, mt, mt)
	}
	// unreadable files prove the backfill never opens them
	write(pd, "recent-1.jsonl", 2*time.Hour, "SECRETTRANSCRIPT", 0o000)
	write(pd, "recent-2.jsonl", time.Hour, "SECRETTRANSCRIPT", 0o000)
	write(pd, "old.jsonl", 30*time.Hour, "SECRETTRANSCRIPT", 0o000)
	write(pd, "known.jsonl", time.Hour, "x", 0o600)
	write(pd, "notes.txt", time.Hour, "x", 0o600)
	write(ad, "ambiguous.jsonl", time.Hour, "x", 0o600)
	// "known" already exists as a session
	if err := r.st.Write(ctx, func(ctx context.Context, tx *sql.Tx) error {
		return store.Sessions.Insert(ctx, tx, store.Session{ID: "K", ClaudeSessionID: "known", Status: contract.SessionStatusIdle, StartedAt: 1, LastEventAt: 1})
	}); err != nil {
		t.Fatal(err)
	}
	bf := &sessions.Backfill{Store: r.st, Manager: r.mgr, Root: claude, Resolver: sessions.PathResolver{}, Publisher: r.rec, Now: func() time.Time { return now }}
	res, err := bf.Run(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Scanned != 4 || res.Created != 3 || res.CwdDecoded != 1 /* the ambiguous directory must not decode */ {
		t.Fatalf("%+v", res)
	}
	s := r.session("recent-1")
	if s.Status != contract.SessionStatusStale || s.DiscoveredVia != "transcript_stat" || str(s.CWD) != proj || s.ProjectID == nil || s.PID != nil {
		t.Fatalf("%+v", s)
	}
	if !strings.HasSuffix(str(s.TranscriptPath), "recent-1.jsonl") || s.LastEventAt != now.Add(-2*time.Hour).UnixMilli() {
		t.Fatalf("transcript/mtime: %s %d", str(s.TranscriptPath), s.LastEventAt)
	}
	if amb := r.session("ambiguous"); amb.CWD != nil || amb.ProjectID != nil {
		t.Fatalf("ambiguous directory must record no cwd: %+v", amb)
	}
	if n := r.count(`SELECT count(*) FROM sessions WHERE claude_session_id='old'`); n != 0 {
		t.Fatal("a transcript older than 24 h was backfilled")
	}
	if n := r.count(`SELECT count(*) FROM events WHERE type='session.discovered'`); n != 3 {
		t.Fatalf("session.discovered events: %d", n)
	}
	if n := r.count(`SELECT count(*) FROM events WHERE data LIKE '%SECRETTRANSCRIPT%'`) + r.count(`SELECT count(*) FROM sessions WHERE title LIKE '%SECRET%'`); n != 0 {
		t.Fatal("transcript content reached the database")
	}
	// idempotent: a second run discovers nothing new
	res, _ = bf.Run(ctx)
	if res.Created != 0 {
		t.Fatalf("second run created %d", res.Created)
	}
	// a stale discovered session wakes up on its first real event
	r.send("Notification", "recent-1", map[string]any{"notification_type": "permission_prompt", "message": "m"})
	if r.status("recent-1") != contract.SessionStatusIdle {
		t.Fatal("discovered session did not come alive")
	}
}
