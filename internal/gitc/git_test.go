package gitc_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/samiol29/vector/internal/contract"
	"github.com/samiol29/vector/internal/gitc"
	"github.com/samiol29/vector/internal/store"
)

func realRunner() *recRunner { return &recRunner{inner: &gitc.ExecRunner{}} }

func changed(t *testing.T, g store.GitState) map[string]string {
	t.Helper()
	var fs []gitc.File
	if err := json.Unmarshal([]byte(g.ChangedFiles), &fs); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{}
	for _, f := range fs {
		m[f.Path] = f.XY
	}
	return m
}

func str(p *string) string {
	if p == nil {
		return "<nil>"
	}
	return *p
}

func TestCleanRepository(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	g := e.collect(repo.ID)
	if g.Error != nil || g.Staged+g.Unstaged+g.Untracked+g.Conflicted != 0 || g.Operation != nil || g.Branch == nil || *g.Branch != "main" || g.HeadOID == nil || len(*g.HeadOID) != 40 {
		t.Fatalf("%+v", g)
	}
	if g.Upstream != nil || g.Ahead != nil || g.Behind != nil {
		t.Fatalf("no upstream: ahead/behind must be absent, not zero: %+v", g)
	}
	var commits []gitc.Commit
	_ = json.Unmarshal([]byte(g.RecentCommits), &commits)
	if len(commits) != 1 || commits[0].Subject != "first" || commits[0].At != 1767225600000 {
		t.Fatalf("%+v", commits)
	}
	if g.ChangedFiles != "[]" {
		t.Fatal(g.ChangedFiles)
	}
}

func TestChangeKinds(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	write(t, d, "a.txt", "changed\n") // unstaged modification
	write(t, d, "new.txt", "n\n")     // staged addition
	git(t, d, "add", "new.txt")
	git(t, d, "mv", "b.txt", "renamed.txt") // staged rename
	write(t, d, "untracked.txt", "u\n")     // untracked
	write(t, d, "c.txt", "c\n")             // staged then modified: counts in both
	git(t, d, "add", "c.txt")
	write(t, d, "c.txt", "c2\n")
	g := e.collect(repo.ID)
	if g.Staged != 3 || g.Unstaged != 2 || g.Untracked != 1 || g.Conflicted != 0 {
		t.Fatalf("staged=%d unstaged=%d untracked=%d conflicted=%d files=%s", g.Staged, g.Unstaged, g.Untracked, g.Conflicted, g.ChangedFiles)
	}
	m := changed(t, g)
	if m["a.txt"] != ".M" || m["new.txt"] != "A." || m["renamed.txt"] != "R." || m["untracked.txt"] != "??" || m["c.txt"] != "AM" {
		t.Fatalf("%v", m)
	}
	if _, ok := m["b.txt"]; ok {
		t.Fatal("a rename lists the new path only")
	}
	// deletion, staged and unstaged
	git(t, d, "rm", "-qf", "a.txt")
	os.Remove(filepath.Join(d, "renamed.txt"))
	g = e.collect(repo.ID)
	m = changed(t, g)
	if m["a.txt"] != "D." || m["renamed.txt"] != "RD" {
		t.Fatalf("%v", m)
	}
}

func TestUnusualFileNames(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	names := []string{"with space.txt", "tab\there.txt", "new\nline.txt", "quo\"te.txt", "ünï-çødé.txt", "-leading-dash.txt", "$(touch PWNED).txt", "semi;colon.txt", "back`tick`.txt", "日本語.txt"}
	for _, n := range names {
		write(t, d, n, "x")
	}
	g := e.collect(repo.ID)
	m := changed(t, g)
	for _, n := range names {
		if m[n] != "??" {
			t.Errorf("%q missing or mangled in %v", n, m)
		}
	}
	if g.Untracked != len(names) {
		t.Fatalf("untracked %d", g.Untracked)
	}
	if _, err := os.Stat(filepath.Join(d, "PWNED")); err == nil {
		t.Fatal("a file name was executed")
	}
}

func TestChangedFilesAreCappedButCountsAreExact(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	for i := 0; i < 250; i++ {
		write(t, d, "many-"+itoa(i)+".txt", "x")
	}
	g := e.collect(repo.ID)
	if g.Untracked != 250 || len(changed(t, g)) != gitc.MaxChangedFiles {
		t.Fatalf("untracked=%d listed=%d", g.Untracked, len(changed(t, g)))
	}
}

func itoa(i int) string { b, _ := json.Marshal(i); return string(b) }

func TestDetachedHeadAndUnusualBranchNames(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	git(t, d, "checkout", "-q", "-b", "feature/ünï-çødé.v1.2")
	if g := e.collect(repo.ID); g.Branch == nil || *g.Branch != "feature/ünï-çødé.v1.2" {
		t.Fatalf("%s", str(g.Branch))
	}
	git(t, d, "checkout", "-q", "--detach")
	g := e.collect(repo.ID)
	if g.Branch != nil || g.HeadOID == nil || g.Error != nil {
		t.Fatalf("detached HEAD has no branch but a head: %+v", g)
	}
}

func TestRepositoryWithoutCommits(t *testing.T) {
	d := realDir(t)
	git(t, d, "init", "-q")
	write(t, d, "x", "x")
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	g := e.collect(repo.ID)
	if g.Error != nil || g.HeadOID != nil || g.Untracked != 1 || g.RecentCommits != "[]" || g.Branch == nil || *g.Branch != "main" {
		t.Fatalf("%+v", g)
	}
}

func TestAheadBehind(t *testing.T) {
	up := realDir(t)
	git(t, up, "init", "-q", "--bare")
	d := realDir(t)
	git(t, d, "clone", "-q", up, ".")
	write(t, d, "a", "1")
	git(t, d, "add", ".")
	git(t, d, "commit", "-q", "-m", "one")
	git(t, d, "push", "-q", "-u", "origin", "HEAD:main")
	git(t, d, "branch", "-q", "--set-upstream-to=origin/main")
	write(t, d, "b", "2")
	git(t, d, "add", ".")
	git(t, d, "commit", "-q", "-m", "local only")
	other := realDir(t)
	git(t, other, "clone", "-q", up, ".")
	write(t, other, "c", "3")
	git(t, other, "add", ".")
	git(t, other, "commit", "-q", "-m", "remote only 1")
	write(t, other, "d", "4")
	git(t, other, "add", ".")
	git(t, other, "commit", "-q", "-m", "remote only 2")
	git(t, other, "push", "-q", "origin", "HEAD:main")
	git(t, d, "fetch", "-q")
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	g := e.collect(repo.ID)
	if g.Upstream == nil || *g.Upstream != "origin/main" || g.Ahead == nil || *g.Ahead != 1 || g.Behind == nil || *g.Behind != 2 {
		t.Fatalf("upstream=%s ahead=%v behind=%v", str(g.Upstream), g.Ahead, g.Behind)
	}
	if repo.RemoteURLRedacted == nil || *repo.RemoteURLRedacted != up {
		t.Fatalf("remote %v", repo.RemoteURLRedacted)
	}
}

func TestOperationDetection(t *testing.T) {
	t.Run("merge conflict", func(t *testing.T) {
		d := newRepo(t)
		git(t, d, "checkout", "-q", "-b", "side")
		write(t, d, "a.txt", "side\n")
		git(t, d, "commit", "-q", "-am", "side")
		git(t, d, "checkout", "-q", "main")
		write(t, d, "a.txt", "main\n")
		git(t, d, "commit", "-q", "-am", "main")
		_ = tryGit(d, "merge", "side")
		e := newEnv(t, realRunner())
		repo, _ := e.register(d)
		g := e.collect(repo.ID)
		if g.Operation == nil || *g.Operation != "merge" || g.Conflicted != 1 || changed(t, g)["a.txt"] != "UU" {
			t.Fatalf("op=%s conflicted=%d %s", str(g.Operation), g.Conflicted, g.ChangedFiles)
		}
		git(t, d, "merge", "--abort")
		if g := e.collect(repo.ID); g.Operation != nil || g.Conflicted != 0 {
			t.Fatalf("%+v", g)
		}
	})
	t.Run("rebase", func(t *testing.T) {
		d := newRepo(t)
		git(t, d, "checkout", "-q", "-b", "side")
		write(t, d, "a.txt", "side\n")
		git(t, d, "commit", "-q", "-am", "side")
		git(t, d, "checkout", "-q", "main")
		write(t, d, "a.txt", "main\n")
		git(t, d, "commit", "-q", "-am", "main")
		git(t, d, "checkout", "-q", "side")
		_ = tryGit(d, "rebase", "main")
		e := newEnv(t, realRunner())
		repo, _ := e.register(d)
		if g := e.collect(repo.ID); g.Operation == nil || *g.Operation != "rebase" {
			t.Fatalf("%s", str(g.Operation))
		}
	})
	t.Run("cherry-pick", func(t *testing.T) {
		d := newRepo(t)
		git(t, d, "checkout", "-q", "-b", "side")
		write(t, d, "a.txt", "side\n")
		git(t, d, "commit", "-q", "-am", "side")
		git(t, d, "checkout", "-q", "main")
		write(t, d, "a.txt", "main\n")
		git(t, d, "commit", "-q", "-am", "main")
		_ = tryGit(d, "cherry-pick", "side")
		e := newEnv(t, realRunner())
		repo, _ := e.register(d)
		if g := e.collect(repo.ID); g.Operation == nil || *g.Operation != "cherry-pick" {
			t.Fatalf("%s", str(g.Operation))
		}
	})
	t.Run("bisect", func(t *testing.T) {
		d := newRepo(t)
		write(t, d, "a.txt", "2\n")
		git(t, d, "commit", "-q", "-am", "second")
		git(t, d, "bisect", "start")
		e := newEnv(t, realRunner())
		repo, _ := e.register(d)
		if g := e.collect(repo.ID); g.Operation == nil || *g.Operation != "bisect" {
			t.Fatalf("%s", str(g.Operation))
		}
	})
}

func tryGit(dir string, args ...string) error {
	return gitErr(dir, args...)
}

func TestLockedIndexDoesNotBlockOrFail(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	write(t, d, ".git/index.lock", "") // another git process holds the index
	write(t, d, "a.txt", "changed\n")
	g := e.collect(repo.ID)
	if g.Error != nil || g.Unstaged != 1 {
		t.Fatalf("GIT_OPTIONAL_LOCKS=0: a read-only status must not need the lock: %+v", g)
	}
	if _, err := os.Stat(filepath.Join(d, ".git/index.lock")); err != nil {
		t.Fatal("the collector touched somebody else's lock")
	}
}

// §12.1: the collector is read-only. The repository, its config and refs are byte-identical after collections.
func TestCollectionNeverMutatesTheRepository(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	write(t, d, "x.txt", "x")
	before := tree(t, filepath.Join(d, ".git"))
	for i := 0; i < 3; i++ {
		e.collect(repo.ID)
	}
	after := tree(t, filepath.Join(d, ".git"))
	if before != after {
		t.Fatalf("the .git directory changed:\n%s\n---\n%s", before, after)
	}
}

func tree(t *testing.T, root string) string {
	t.Helper()
	var b strings.Builder
	_ = filepath.Walk(root, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			t.Errorf("walk %s: %v", p, err)
			return nil
		}
		if info.IsDir() {
			return nil
		}
		data, _ := os.ReadFile(p)
		rel, _ := filepath.Rel(root, p)
		b.WriteString(rel + ":" + itoa(len(data)) + ":" + info.ModTime().String() + "\n")
		return nil
	})
	return b.String()
}

func TestCollectionRecordsEventsOnlyOnChange(t *testing.T) {
	d := newRepo(t)
	e := newEnv(t, realRunner())
	repo, _ := e.register(d)
	e.collect(repo.ID)
	if e.pub.count("git.changed") != 1 {
		t.Fatalf("first collection: %d", e.pub.count("git.changed"))
	}
	e.clk.Advance(1)
	e.collect(repo.ID)
	if e.pub.count("git.changed") != 1 {
		t.Fatal("an unchanged repository must not emit git.changed again")
	}
	write(t, d, "z.txt", "z")
	e.collect(repo.ID)
	if e.pub.count("git.changed") != 2 {
		t.Fatal("a change must emit git.changed")
	}
	var data contract.DataGitChanged
	e.pub.mu.Lock()
	last := e.pub.ev[len(e.pub.ev)-1]
	e.pub.mu.Unlock()
	_ = json.Unmarshal(last.Data, &data)
	if data.Untracked != 1 || data.Branch == nil || *data.Branch != "main" || last.ProjectID == nil {
		t.Fatalf("%+v project=%v", data, last.ProjectID)
	}
	if n := e.count(`SELECT count(*) FROM events WHERE type='git.changed'`); n != 2 {
		t.Fatalf("persisted %d", n)
	}
}

func (e *env) count(q string, args ...any) (n int) {
	e.t.Helper()
	if err := e.st.Read().QueryRowContext(bg, q, args...).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return
}
