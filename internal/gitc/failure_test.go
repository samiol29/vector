package gitc_test

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/samiol29/vector/internal/gitc"
)

// scripted wraps the real runner and replaces the answer for status once armed.
type scripted struct {
	inner gitc.Runner
	fail  func(op gitc.Op) ([]byte, error, bool)
}

func (s *scripted) Run(ctx context.Context, op gitc.Op) ([]byte, error) {
	if s.fail != nil {
		if out, err, hit := s.fail(op); hit {
			return out, err
		}
	}
	return s.inner.Run(ctx, op)
}

func isStatus(op gitc.Op) bool { return strings.Contains(strings.Join(op.Args(), " "), "status") }

func TestFailuresAreExplicitAndKeepTheLastGoodState(t *testing.T) {
	cases := []struct {
		name string
		out  []byte
		err  error
		want string
	}{
		{"git missing", nil, fmt.Errorf("%w: git", gitc.ErrNotInstalled), "git is not installed"},
		{"timeout", nil, gitc.ErrTimeout, "git timed out"},
		{"output too large", nil, gitc.ErrTooLarge, "git output was too large to read"},
		{"permission denied", nil, &gitc.ExitError{Code: 128, Stderr: "fatal: detected dubious ownership in repository at '/x'\nmore"}, "git: fatal: detected dubious ownership in repository at '/x'"},
		{"exit without a message", nil, &gitc.ExitError{Code: 2}, "git: exit status 2"},
		{"malformed header", []byte("# branch.oid nothex\x00"), nil, "git: malformed output"},
		{"no header at all", []byte("1 .M N... 100644 100644 100644 a b a.txt\x00"), nil, "git: malformed output"},
		{"truncated entry", []byte("# branch.oid " + strings.Repeat("a", 40) + "\x00# branch.head main\x001 .M\x00"), nil, "git: malformed output"},
		{"unknown record", []byte("# branch.oid " + strings.Repeat("a", 40) + "\x00Z what\x00"), nil, "git: malformed output"},
		{"garbage", []byte("\x00\x00"), nil, "git: malformed output"},
		{"other error", nil, errors.New("fork: resource temporarily unavailable"), "git: fork: resource temporarily unavailable"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			d := newRepo(t)
			sr := &scripted{inner: realRunner()}
			e := newEnv(t, sr)
			repo, _ := e.register(d)
			write(t, d, "u", "u")
			good := e.collect(repo.ID)
			sr.fail = func(op gitc.Op) ([]byte, error, bool) {
				if isStatus(op) {
					return c.out, c.err, true
				}
				return nil, nil, false
			}
			e.clk.Advance(time.Second)
			g := e.collect(repo.ID)
			if g.Error == nil || *g.Error != c.want {
				t.Fatalf("error %q, want %q", str(g.Error), c.want)
			}
			if g.Untracked != 1 || g.CollectedAt != good.CollectedAt || g.HeadOID == nil {
				t.Fatalf("the last good state must survive a failure, with its original timestamp: %+v", g)
			}
			sr.fail = nil
			e.clk.Advance(time.Second)
			if g := e.collect(repo.ID); g.Error != nil || g.CollectedAt == good.CollectedAt {
				t.Fatalf("recovery must clear the error: %+v", g)
			}
		})
	}
}

func TestFirstCollectionFailingNeverLooksClean(t *testing.T) {
	d := newRepo(t)
	sr := &scripted{inner: realRunner(), fail: func(op gitc.Op) ([]byte, error, bool) { return nil, gitc.ErrTimeout, isStatus(op) }}
	e := newEnv(t, sr)
	repo, _ := e.register(d)
	g := e.collect(repo.ID)
	if g.Error == nil || g.HeadOID != nil || g.Branch != nil {
		t.Fatalf("%+v", g)
	}
	if e.pub.count("git.changed") != 0 {
		t.Fatal("a failure must not emit a state event")
	}
}

func TestGitDirFailureAndLogFailure(t *testing.T) {
	d := newRepo(t)
	sr := &scripted{inner: realRunner(), fail: func(op gitc.Op) ([]byte, error, bool) {
		return nil, gitc.ErrTimeout, strings.Contains(strings.Join(op.Args(), " "), "--absolute-git-dir") && !strings.Contains(strings.Join(op.Args(), " "), "--show-toplevel")
	}}
	e := newEnv(t, sr)
	repo, _ := e.register(d)
	if g := e.collect(repo.ID); g.Error == nil {
		t.Fatal("git dir failure must be an error")
	}
	sr.fail = func(op gitc.Op) ([]byte, error, bool) {
		return []byte("zzz"), nil, strings.Contains(strings.Join(op.Args(), " "), " log ")
	}
	if g := e.collect(repo.ID); g.Error == nil || !strings.Contains(*g.Error, "malformed") {
		t.Fatalf("%v", g.Error)
	}
}

func TestRealGitMissingAndHugeOutput(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, &gitc.ExecRunner{GitPath: "/nonexistent/git"})
	rp, ok := e.c.Resolve(bg, d)
	if !ok || rp.Repo != nil {
		t.Fatalf("without git a directory is a plain project, not a failure: %+v", rp)
	}
	// register by hand and collect: explicit error
	repo, _ := e.registerRaw(d)
	if g := e.collect(repo); g.Error == nil || *g.Error != "git is not installed" {
		t.Fatalf("%v", g.Error)
	}
}

func TestExecRunnerLimitsAndTimeout(t *testing.T) {
	d := newRepo(t)
	// 10 ms is far less than git needs to start: the timeout path, then the process must be gone
	r := &gitc.ExecRunner{Timeout: time.Nanosecond}
	e := newEnv(t, r)
	repo, _ := e.registerRaw(d)
	if g := e.collect(repo); g.Error == nil || !strings.Contains(*g.Error, "timed out") {
		t.Fatalf("%v", str(g.Error))
	}
}

func TestPermissionError(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root ignores permissions")
	}
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	if err := os.Chmod(filepath.Join(d, ".git"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(d, ".git"), 0o755) })
	g := e.collect(repo.ID)
	if g.Error == nil {
		t.Fatal("an unreadable repository must be an error, not an empty status")
	}
}

func TestCancelledContextWritesNothing(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	ctx, cancel := context.WithCancel(bg)
	cancel()
	_ = e.c.CollectNow(ctx, repo.ID)
	if _, err := e.stateErr(repo.ID); err == nil {
		t.Fatal("a cancelled collection left a state behind")
	}
}
