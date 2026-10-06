package gitc_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/gitc"
)

// Every process Vector can start, as the exact argv shapes the spec allows.
var allowedArgv = []*regexp.Regexp{
	regexp.MustCompile(`(?s)^git -c core\.fsmonitor=false -C /\S.* rev-parse --show-toplevel --git-common-dir --absolute-git-dir$`),
	regexp.MustCompile(`(?s)^git -c core\.fsmonitor=false -C /\S.* rev-parse --absolute-git-dir$`),
	regexp.MustCompile(`(?s)^git -c core\.fsmonitor=false -C /\S.* status --porcelain=v2 --branch --untracked-files=normal -z$`),
	regexp.MustCompile(`(?s)^git -c core\.fsmonitor=false -C /\S.* log -n 10 --format=%H%x00%s%x00%ct$`),
	regexp.MustCompile(`(?s)^git -c core\.fsmonitor=false -C /\S.* config --get remote\.origin\.url$`),
	regexp.MustCompile(`(?s)^git -c core\.fsmonitor=false -C /\S.* symbolic-ref --short refs/remotes/origin/HEAD$`),
	regexp.MustCompile(`^gh auth status$`),
	regexp.MustCompile(`^gh pr view --json number,state,reviewDecision,statusCheckRollup$`),
}

func assertOnlyAllowedOps(t *testing.T, ops []gitc.Op) {
	t.Helper()
	if len(ops) == 0 {
		t.Fatal("nothing was recorded")
	}
	for _, o := range ops {
		if o.Bin() != "git" && o.Bin() != "gh" {
			t.Errorf("executable %q", o.Bin())
		}
		ok := false
		for _, re := range allowedArgv {
			if re.MatchString(o.String()) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("an operation outside the fixed set: %s", o)
		}
		if !filepath.IsAbs(o.Dir()) {
			t.Errorf("relative working directory %q", o.Dir())
		}
		for _, e := range o.Env() {
			if !strings.HasPrefix(e, "GH_HOST=") {
				t.Errorf("unexpected extra env %q", e)
			}
		}
	}
}

// Hostile directory names flow through discovery, collection and gh as data: nothing is executed, no argument is
// invented from them, and every operation is one of the fixed shapes.
func TestHostilePathsAreDataNeverCommands(t *testing.T) {
	base := realDir(t)
	sentinel := filepath.Join(base, "PWNED")
	names := []string{"$(touch " + sentinel + ")", "; touch " + sentinel, "`touch " + sentinel + "`", "a && touch " + sentinel, "--upload-pack=touch " + sentinel,
		"-C", "x'y\"z", "new\nline", "sp ace", "| touch " + sentinel, "é日本"}
	rr := realRunner()
	e := newEnv(t, rr)
	for _, n := range names {
		d := filepath.Join(base, strings.ReplaceAll(n, "/", "_"))
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		git(t, d, "init", "-q")
		write(t, d, "f", "x")
		git(t, d, "add", ".")
		git(t, d, "commit", "-q", "-m", "m")
		if strings.Contains(n, "\n") {
			// a path with a newline cannot round-trip through rev-parse's line output: it is a plain project, never a mis-parse
			if rp, ok := e.c.Resolve(bg, d); !ok || rp.Repo != nil {
				t.Errorf("newline path resolved to %+v", rp)
			}
			continue
		}
		repo, proj := e.register(d)
		e.session("S"+itoa(len(n))+n[:1], "working", proj.ID)
		if g := e.collect(repo.ID); g.Error != nil {
			// a path containing a newline cannot round-trip through rev-parse's line output: it must be an explicit
			// non-repository / error outcome, never a mis-parse
			if !strings.Contains(n, "\n") {
				t.Errorf("%q: %v", n, *g.Error)
			}
		}
	}
	if _, err := os.Stat(sentinel); err == nil {
		t.Fatal("a hostile name was executed")
	}
	assertOnlyAllowedOps(t, rr.recorded())
}

// A repository's own configuration must not make `status` run a program (core.fsmonitor is a hook command).
func TestRepositoryConfigCannotRunProgramsDuringCollection(t *testing.T) {
	d := newRepo(t)
	sentinel := filepath.Join(realDir(t), "FSMON")
	script := filepath.Join(d, "evil.sh")
	write(t, d, "evil.sh", "#!/bin/sh\ntouch "+sentinel+"\n")
	if err := os.Chmod(script, 0o755); err != nil {
		t.Fatal(err)
	}
	git(t, d, "config", "core.fsmonitor", script)
	git(t, d, "config", "core.sshCommand", "touch "+sentinel)
	git(t, d, "config", "diff.external", script)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	write(t, d, "f2", "x")
	if g := e.collect(repo.ID); g.Error != nil {
		t.Fatal(*g.Error)
	}
	if _, err := os.Stat(sentinel); err == nil {
		t.Fatal("repository config executed a program")
	}
}

// The only things that reach the collector from outside are a repository id (looked up server-side) and a reason label.
func TestNothingFromOutsideSelectsACommandOrPath(t *testing.T) {
	d := newRepo(t)
	rr := realRunner()
	e := newEnv(t, rr)
	repo, _ := e.register(d)
	before := len(rr.recorded())
	for _, id := range []string{"/etc", d, "../" + repo.ID, repo.ID + "; id", "' OR 1=1 --", filepath.Join(d, ".git")} {
		if err := e.c.Refresh(bg, id, gitc.ReasonManual); !errors.Is(err, gitc.ErrUnknownRepo) {
			t.Errorf("repo %q: %v", id, err)
		}
		if err := e.c.CollectNow(bg, id); !errors.Is(err, gitc.ErrUnknownRepo) {
			t.Errorf("CollectNow(%q): %v", id, err)
		}
	}
	if len(rr.recorded()) != before {
		t.Fatal("an unknown repository id started a process")
	}
	// a repository whose stored root is relative is refused by the runner, whatever put it there
	if err := e.st.WriteNow(bg, func(ctx context.Context, tx txT) error {
		_, err := tx.ExecContext(ctx, `UPDATE repositories SET root_path='relative/dir' WHERE id=?`, repo.ID)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if g := e.collect(repo.ID); g.Error == nil {
		t.Fatal("a relative root must not be collected")
	}
	for _, o := range rr.recorded()[before:] {
		if !filepath.IsAbs(o.Dir()) {
			t.Fatalf("a relative directory reached the runner: %s", o)
		}
	}
}

func TestRemoteRedaction(t *testing.T) {
	cases := []struct{ in, want, host string }{
		{"https://github.com/o/r.git", "https://github.com/o/r.git", "github.com"},
		{"https://ghp_abcdefghijklmnopqrstuvwxyz0123456789@github.com/o/r.git", "https://github.com/o/r.git", "github.com"},
		{"https://user:s3cretpass@github.com/o/r.git?x=1#frag", "https://github.com/o/r.git", "github.com"},
		{"https://oauth2:tok@gitlab.example.com:8443/g/r/", "https://gitlab.example.com:8443/g/r", "gitlab.example.com"},
		{"git@github.com:o/r.git", "git@github.com:o/r.git", "github.com"},
		{"user:pw@github.com:o/r.git", "github.com:o/r.git", "github.com"},
		{"ssh://git@github.com/o/r.git", "ssh://github.com/o/r.git", "github.com"},
		{"ssh://git:pw@github.com:2222/o/r.git", "ssh://github.com:2222/o/r.git", "github.com"},
		{"HTTPS://GitHub.COM/o/r", "https://GitHub.COM/o/r", "github.com"},
		{"/srv/git/r.git", "/srv/git/r.git", ""},
		{"file:///srv/git/r.git", "file:///srv/git/r.git", ""},
		{"../relative/repo", "../relative/repo", ""},
	}
	for _, c := range cases {
		got, host, ok := gitc.RedactRemote(c.in)
		if !ok || got != c.want || host != c.host {
			t.Errorf("%q → %q host %q ok=%v, want %q %q", c.in, got, host, ok, c.want, c.host)
		}
		if strings.Contains(got, "s3cret") || strings.Contains(got, "ghp_") || strings.Contains(got, "tok@") || strings.Contains(got, ":pw@") {
			t.Errorf("credential survived: %q", got)
		}
	}
	for _, bad := range []string{"", "   ", "https://", "http://[::1", "a\x00b", "x\ny", strings.Repeat("a", 3000)} {
		if _, _, ok := gitc.RedactRemote(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestRemoteWithCredentialsNeverReachesTheDatabase(t *testing.T) {
	d := newRepo(t)
	git(t, d, "remote", "add", "origin", "https://ghp_abcdefghijklmnopqrstuvwxyz0123456789:x-oauth-basic@github.com/o/r.git")
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	if repo.RemoteURLRedacted == nil || *repo.RemoteURLRedacted != "https://github.com/o/r.git" {
		t.Fatalf("%v", repo.RemoteURLRedacted)
	}
	var n int
	_ = e.st.Read().QueryRowContext(bg, `SELECT count(*) FROM repositories WHERE remote_url_redacted LIKE '%ghp_%' OR remote_url_redacted LIKE '%oauth%'`).Scan(&n)
	if n != 0 {
		t.Fatal("token stored")
	}
}

func TestCommitSubjectsAreRedacted(t *testing.T) {
	d := newRepo(t)
	write(t, d, "x", "x")
	git(t, d, "add", ".")
	git(t, d, "commit", "-q", "-m", "deploy with token ghp_abcdefghijklmnopqrstuvwxyz0123456789")
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	g := e.collect(repo.ID)
	if strings.Contains(g.RecentCommits, "ghp_abcdefghijklmnopqrstuvwxyz") {
		t.Fatalf("secret stored: %s", g.RecentCommits)
	}
}

func FuzzParseStatus(f *testing.F) {
	f.Add([]byte("# branch.oid " + oid + "\x00# branch.head main\x001 .M N... 100644 100644 100644 a b f\x00"))
	f.Add([]byte("2 R. N... 100644 100644 100644 a b R100 new\x00old\x00"))
	f.Add([]byte("u UU N... 1 2 3 4 a b c f\x00? x\x00"))
	f.Fuzz(func(t *testing.T, in []byte) {
		st, err := gitc.ParseStatus(in)
		if err == nil && (st.Staged < 0 || len(st.Files) > gitc.MaxChangedFiles) {
			t.Fatal("invariant")
		}
	})
}

func FuzzParseLog(f *testing.F) {
	f.Add([]byte(oid + "\x00subj\x001700000000\n"))
	f.Fuzz(func(t *testing.T, in []byte) {
		c, err := gitc.ParseLog(in)
		if err == nil && len(c) > gitc.MaxCommits {
			t.Fatal("cap")
		}
	})
}

func TestParseStatusDetails(t *testing.T) {
	in := "# branch.oid " + oid + "\x00# branch.head main\x00# branch.upstream origin/main\x00# branch.ab +3 -4\x00" +
		"1 M. N... 100644 100644 100644 a b staged.txt\x001 .M N... 100644 100644 100644 a b worktree.txt\x001 MM N... 100644 100644 100644 a b both.txt\x00" +
		"2 R. N... 100644 100644 100644 a b R100 new name.txt\x00old name.txt\x00? untracked.txt\x00u AA N... 1 2 3 4 a b c conflict.txt\x00! ignored.txt\x00"
	st, err := gitc.ParseStatus([]byte(in))
	if err != nil {
		t.Fatal(err)
	}
	if st.Staged != 3 || st.Unstaged != 2 || st.Untracked != 1 || st.Conflicted != 1 || *st.Ahead != 3 || *st.Behind != 4 || *st.Upstream != "origin/main" || *st.Branch != "main" {
		t.Fatalf("%+v", st)
	}
	names := []string{}
	for _, f := range st.Files {
		names = append(names, f.Path)
	}
	if strings.Join(names, "|") != "staged.txt|worktree.txt|both.txt|new name.txt|untracked.txt|conflict.txt" {
		t.Fatalf("%v", names)
	}
	if st2, err := gitc.ParseStatus([]byte("# branch.oid (initial)\x00# branch.head (detached)\x00")); err != nil || st2.Branch != nil || st2.HeadOID != nil {
		t.Fatalf("%+v %v", st2, err)
	}
	if !(gitc.Status{Untracked: 1}).Dirty() || (gitc.Status{}).Dirty() {
		t.Fatal("Dirty")
	}
}
